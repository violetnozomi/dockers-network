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

func (d Decoder) Decode(sample []byte) (Event, error) {
	var wire bpf.ProbeRetransEvent
	// perf 可能在 payload 后附带最多 7 字节的对齐数据。
	if len(sample) < wireSize || len(sample) > wireSize+7 {
		return Event{}, fmt.Errorf("unexpected perf sample size %d (ABI %d)", len(sample), wireSize)
	}
	if _, err := binary.Decode(sample[:wireSize], binary.LittleEndian, &wire); err != nil {
		return Event{}, err
	}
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
	return Event{
		Type:      "tcp_retransmit",
		Source:    "tcp/tcp_retransmit_skb",
		Timestamp: d.BootEpoch.Add(time.Duration(wire.BootNs)).UTC(),
		BootNS:    wire.BootNs,
		SrcIP:     src.String(),
		DstIP:     dst.String(),
		SrcPort:   wire.SrcPort,
		DstPort:   wire.DstPort,
		Protocol:  "TCP",
		State:     state,
		Phase:     phase,
		Flags:     flags(wire.Flags),
		Family:    family,
		Node:      d.Node,
	}, nil
}
