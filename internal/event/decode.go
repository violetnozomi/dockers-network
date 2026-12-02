package event

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"time"

	"golang.org/x/sys/unix"
	"sandbox-net/internal/bpf"
)

type Decoder struct {
	Node      string
	BootID    string
	SessionID string
	BootEpoch time.Time
}

// BootEpoch 用两次启动时钟读数夹住墙钟，取区间中点，降低顺序采样的误差。
func BootEpoch() (time.Time, error) {
	var before, wall, after unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_BOOTTIME, &before); err != nil {
		return time.Time{}, err
	}
	if err := unix.ClockGettime(unix.CLOCK_REALTIME, &wall); err != nil {
		return time.Time{}, err
	}
	if err := unix.ClockGettime(unix.CLOCK_BOOTTIME, &after); err != nil {
		return time.Time{}, err
	}
	midpoint := before.Nano() + (after.Nano()-before.Nano())/2
	return time.Unix(0, wall.Nano()-midpoint).UTC(), nil
}

var wireSize = binary.Size(bpf.ProbeRetransEvent{})
var socketWireSize = binary.Size(bpf.ProbeSocketEvent{})

func (d Decoder) Decode(sample []byte) (Event, error) {
	if len(sample) >= socketWireSize && len(sample) <= socketWireSize+7 {
		var wire bpf.ProbeSocketEvent
		if _, err := binary.Decode(sample, binary.LittleEndian, &wire); err != nil {
			return Event{}, err
		}
		return d.socketEvent(wire)
	}
	var wire bpf.ProbeRetransEvent
	// perf 可能在 payload 后附带最多 7 字节的对齐数据。
	if len(sample) < wireSize || len(sample) > wireSize+7 {
		return Event{}, fmt.Errorf("unexpected perf sample size %d (ABI %d)", len(sample), wireSize)
	}
	if _, err := binary.Decode(sample[:wireSize], binary.LittleEndian, &wire); err != nil {
		return Event{}, err
	}
	return d.base(wire)
}

func (d Decoder) base(wire bpf.ProbeRetransEvent) (Event, error) {
	var src, dst netip.Addr
	var family string
	switch wire.Family {
	case unix.AF_INET:
		src = netip.AddrFrom4([4]byte(wire.SrcAddr[:4]))
		dst = netip.AddrFrom4([4]byte(wire.DstAddr[:4]))
		family = "IPv4"
	case unix.AF_INET6:
		src = netip.AddrFrom16(wire.SrcAddr)
		dst = netip.AddrFrom16(wire.DstAddr)
		family = "IPv6"
	default:
		return Event{}, fmt.Errorf("unknown address family %d", wire.Family)
	}
	state, phase := classify(wire.State)
	var handshake string
	switch wire.Flags & 0x12 {
	case 0x02:
		handshake = "syn"
	case 0x12:
		handshake = "syn_ack"
	}
	return Event{
		Type:            "tcp_retransmit",
		Source:          RetransSource,
		Timestamp:       d.BootEpoch.Add(time.Duration(wire.BootNs)).UTC(),
		BootNS:          wire.BootNs,
		SrcIP:           src.String(),
		DstIP:           dst.String(),
		SrcPort:         wire.SrcPort,
		DstPort:         wire.DstPort,
		Protocol:        "TCP",
		State:           state,
		Phase:           phase,
		Flags:           flags(wire.Flags),
		HandshakeSignal: handshake,
		Family:          family,
		Node:            d.Node,
		BootID:          d.BootID,
		IDSource:        "unknown",
	}, nil
}

var roles = [...]string{"unknown", "active", "passive"}
var observations = [...]string{"history_unknown", "open_started", "established", "closed", "closed_before_established", "duplicate", "transition"}

func (d Decoder) socketEvent(wire bpf.ProbeSocketEvent) (Event, error) {
	if wire.Version != 2 || (wire.Kind != 1 && wire.Kind != 2) ||
		int(wire.Role) >= len(roles) || int(wire.Observation) >= len(observations) {
		return Event{}, fmt.Errorf("invalid socket ABI version=%d kind=%d role=%d observation=%d", wire.Version, wire.Kind, wire.Role, wire.Observation)
	}
	item, err := d.base(wire.Sample)
	if err != nil {
		return Event{}, err
	}
	item.NetNS = wire.Netns
	item.OpenRole = roles[wire.Role]
	if wire.Generation != 0 {
		if d.SessionID == "" || item.NetNS == 0 {
			return Event{}, fmt.Errorf("socket generation without session or network namespace")
		}
		item.ConnectionID = fmt.Sprintf("%s.%d", d.SessionID, wire.Generation)
		item.IDSource = "socket_generation"
	}
	if wire.Kind == 2 {
		item.Type, item.Source = "tcp_state_change", StateSource
		item.OldState, _ = classify(wire.OldState)
		item.NewState = item.State
		item.Observation = observations[wire.Observation]
		if item.OpenRole == "active" && item.Observation == "established" {
			item.ConnectNS = &wire.ConnectNs
		}
	}
	return item, nil
}
