//go:build linux && amd64

package pathmon

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"
	"syscall"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/perf"
	"github.com/cilium/ebpf/rlimit"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
	"sandbox-net/internal/event"
)

type Interface struct {
	Name        string `json:"name"`
	Index       int    `json:"ifindex"`
	Type        string `json:"type"`
	MTU         int    `json:"mtu"`
	PeerIndex   int    `json:"parent_ifindex,omitempty"`
	MasterIndex int    `json:"master_ifindex,omitempty"`
}

type Route struct {
	Interface int    `json:"ifindex"`
	Gateway   string `json:"gateway,omitempty"`
	Source    string `json:"source,omitempty"`
}

type Site struct {
	Node       string    `json:"node"`
	BootID     string    `json:"boot_id"`
	NetNS      uint64    `json:"interface_netns"`
	Interface  Interface `json:"interface"`
	Routes     []Route   `json:"routes"`
	RouteError string    `json:"route_error,omitempty"`
}

func describe(dev netlink.Link, peer netip.Addr) (Site, error) {
	a := dev.Attrs()
	s := Site{Interface: Interface{a.Name, a.Index, dev.Type(), a.MTU, a.ParentIndex, a.MasterIndex}}
	s.Node = os.Getenv("NODE_NAME")
	var err error
	if s.Node == "" {
		s.Node, err = os.Hostname()
		if err != nil {
			return s, err
		}
	}
	id, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return s, err
	}
	s.BootID = strings.TrimSpace(string(id))
	var stat syscall.Stat_t
	if err := syscall.Stat("/proc/self/ns/net", &stat); err != nil {
		return s, err
	}
	s.NetNS = stat.Ino
	routes, err := netlink.RouteGet(net.IP(peer.AsSlice()))
	if err != nil {
		s.RouteError = err.Error()
		return s, nil
	}
	for _, r := range routes {
		row := Route{Interface: r.LinkIndex}
		if r.Gw != nil {
			row.Gateway = r.Gw.String()
		}
		if r.Src != nil {
			row.Source = r.Src.String()
		}
		s.Routes = append(s.Routes, row)
	}
	return s, nil
}

func filter(peer netip.AddrPort) (pathPacketFilter, error) {
	a := peer.Addr().Unmap()
	if !a.IsValid() || a.IsUnspecified() || a.IsMulticast() || a.Zone() != "" || peer.Port() == 0 {
		return pathPacketFilter{}, errors.New("a unicast address and nonzero port are required")
	}
	f := pathPacketFilter{Port: peer.Port(), Family: 6}
	copy(f.Address[:], a.AsSlice())
	if a.Is4() {
		f.Family = 4
	}
	return f, nil
}

type packet struct {
	Type        string    `json:"event_type"`
	Version     int       `json:"schema_version"`
	Source      string    `json:"source"`
	Timestamp   time.Time `json:"timestamp"`
	BootNS      uint64    `json:"boot_timestamp_ns"`
	Node        string    `json:"node"`
	BootID      string    `json:"boot_id"`
	InterfaceNS uint64    `json:"interface_netns"`
	Ifname      string    `json:"ifname"`
	Ifindex     uint32    `json:"ifindex"`
	Direction   string    `json:"direction"`
	SrcIP       string    `json:"src_ip"`
	DstIP       string    `json:"dst_ip"`
	SrcPort     uint16    `json:"src_port"`
	DstPort     uint16    `json:"dst_port"`
	Protocol    string    `json:"protocol"`
	Seq         uint32    `json:"seq"`
	Ack         uint32    `json:"ack"`
	Flags       []string  `json:"tcp_flags"`
	PacketLen   uint32    `json:"packet_len"`
	DataLen     uint32    `json:"tcp_data_len"`
	GSOSegs     uint32    `json:"gso_segs"`
}

func decode(raw []byte, site Site, epoch time.Time) (packet, error) {
	var p packet
	var w pathPacketEvent
	size := binary.Size(w)
	if len(raw) < size || len(raw) > size+7 {
		return p, fmt.Errorf("packet wire size %d", len(raw))
	}
	if err := binary.Read(bytes.NewReader(raw[:size]), binary.LittleEndian, &w); err != nil {
		return p, err
	}
	if int(w.Ifindex) != site.Interface.Index || (w.Direction != 1 && w.Direction != 2) {
		return p, errors.New("packet outside attached interface or direction")
	}
	src, dst := netip.AddrFrom16(w.Src), netip.AddrFrom16(w.Dst)
	switch w.Family {
	case 4:
		src = netip.AddrFrom4([4]byte(w.Src[:4]))
		dst = netip.AddrFrom4([4]byte(w.Dst[:4]))
	case 6:
	default:
		return p, errors.New("invalid address family")
	}
	dir := "ingress"
	if w.Direction == 2 {
		dir = "egress"
	}
	flags := []string{}
	for i, f := range []string{"FIN", "SYN", "RST", "PSH", "ACK", "URG", "ECE", "CWR", "AE"} {
		if w.Flags&(1<<i) != 0 {
			flags = append(flags, f)
		}
	}
	return packet{Type: "packet_observation", Version: 1, Source: "tc/" + dir, Timestamp: epoch.Add(time.Duration(w.BootNs)).UTC(),
		BootNS: w.BootNs, Node: site.Node, BootID: site.BootID, InterfaceNS: site.NetNS,
		Ifname: site.Interface.Name, Ifindex: w.Ifindex, Direction: dir, SrcIP: src.String(), DstIP: dst.String(),
		SrcPort: w.Sport, DstPort: w.Dport, Protocol: "TCP", Seq: w.Seq, Ack: w.Ack, Flags: flags, PacketLen: w.PacketLen, DataLen: w.DataLen, GSOSegs: w.GsoSegs}, nil
}

// 一次会话绑定接口实例；删除或重命名即结束，避免同名的新接口继承旧观测身份。
func Run(ctx context.Context, name string, peer netip.AddrPort, output, logs io.Writer) (retErr error) {
	f, err := filter(peer)
	if err != nil {
		return err
	}
	if name == "" {
		return errors.New("interface name required")
	}
	done := make(chan struct{})
	defer close(done)
	updates := make(chan netlink.LinkUpdate, 32)
	subErr := make(chan error, 1)
	err = netlink.LinkSubscribeWithOptions(updates, done, netlink.LinkSubscribeOptions{ErrorCallback: func(e error) {
		select {
		case subErr <- e:
		default:
		}
	}})
	if err != nil {
		return err
	}
	dev, err := netlink.LinkByName(name)
	if err != nil {
		return err
	}
	site, err := describe(dev, peer.Addr())
	if err != nil {
		return err
	}
	epoch, err := event.BootEpoch()
	if err != nil {
		return err
	}
	if err = rlimit.RemoveMemlock(); err != nil {
		return err
	}
	var objects pathObjects
	if err = loadPathObjects(&objects, nil); err != nil {
		return fmt.Errorf("load TC probes: %w", err)
	}
	defer objects.Close()
	if err = objects.Filter.Put(uint32(0), f); err != nil {
		return err
	}
	reader, err := perf.NewReader(objects.Packets, 16*os.Getpagesize())
	if err != nil {
		return err
	}
	defer reader.Close()
	var hooks []link.Link
	detach := func() error {
		var errs []error
		for _, hook := range hooks {
			errs = append(errs, hook.Close())
		}
		hooks = nil
		return errors.Join(errs...)
	}
	defer func() { retErr = errors.Join(retErr, detach()) }()
	for _, opts := range []link.TCXOptions{
		{Interface: site.Interface.Index, Program: objects.PacketIn, Attach: ebpf.AttachTCXIngress},
		{Interface: site.Interface.Index, Program: objects.PacketOut, Attach: ebpf.AttachTCXEgress},
	} {
		hook, e := link.AttachTCX(opts)
		if e != nil {
			return fmt.Errorf("attach TCX to %s: %w", name, e)
		}
		hooks = append(hooks, hook)
	}
	log := json.NewEncoder(logs)
	if err = log.Encode(map[string]any{"ready": true, "endpoint": peer.String(), "site": site}); err != nil {
		return err
	}
	out := json.NewEncoder(output)
	var lost, bad, written, readErrors, writeErrors uint64
	flushed := false
	defer func() {
		retErr = errors.Join(retErr, detach())
		stats := map[string]any{"perf_lost_samples": lost, "decode_errors": bad, "output_events": written,
			"read_errors": readErrors, "output_errors": writeErrors, "flush_completed": flushed}
		for k, field := range []string{"short_headers", "skipped_fragments", "unsupported_ipv6", "selected", "helper_output_failures"} {
			var values []uint64
			if e := objects.Counts.Lookup(uint32(k), &values); e != nil {
				stats[field] = nil
				retErr = errors.Join(retErr, e)
				continue
			}
			var total uint64
			for _, v := range values {
				total += v
			}
			stats[field] = total
		}
		retErr = errors.Join(retErr, log.Encode(map[string]any{"stats": stats}))
	}()
	draining := false
	for {
		if !draining {
			select {
			case <-ctx.Done():
				if err = detach(); err != nil {
					return err
				}
				if err = reader.Flush(); err != nil {
					return err
				}
				draining = true
			case e := <-subErr:
				return fmt.Errorf("interface watch: %w", e)
			case u, ok := <-updates:
				if !ok {
					return errors.New("interface watch stopped")
				}
				if int(u.Index) == site.Interface.Index && (u.Header.Type == unix.RTM_DELLINK || u.Attrs().Name != name) {
					return errors.New("observed interface changed")
				}
			default:
			}
		}
		reader.SetDeadline(time.Now().Add(250 * time.Millisecond))
		r, e := reader.Read()
		if errors.Is(e, perf.ErrFlushed) && draining {
			flushed = true
			return nil
		}
		if errors.Is(e, os.ErrDeadlineExceeded) {
			continue
		}
		if e != nil {
			readErrors++
			return e
		}
		lost += r.LostSamples
		if r.LostSamples > 0 {
			continue
		}
		item, e := decode(r.RawSample, site, epoch)
		if e != nil {
			bad++
			continue
		}
		if e = out.Encode(item); e != nil {
			writeErrors++
			return e
		}
		written++
	}
}
