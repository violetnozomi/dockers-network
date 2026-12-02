package event

import (
	"encoding/binary"
	"net/netip"
	"reflect"
	"testing"
	"time"

	"github.com/cilium/ebpf/btf"
	"golang.org/x/sys/unix"
	"sandbox-net/internal/bpf"
)

func TestWireMatchesELF(t *testing.T) {
	spec, err := bpf.LoadProbe()
	if err != nil {
		t.Fatal(err)
	}
	var layout *btf.Struct
	if err := spec.Types.TypeByName("retrans_event", &layout); err != nil {
		t.Fatal(err)
	}
	if layout.Size != 48 || wireSize != int(layout.Size) {
		t.Fatalf("ELF=%d Go=%d", layout.Size, wireSize)
	}
	// 独立的 ABI 固定值。Go 与 C 即便一起意外移动字段，也会在这里暴露。
	expected := map[string]uint32{"boot_ns": 0, "src_addr": 8, "dst_addr": 24, "src_port": 40, "dst_port": 42, "state": 44, "family": 45, "flags": 46}
	for _, m := range layout.Members {
		off, ok := expected[m.Name]
		if !ok || uint32(m.Offset) != off*8 {
			t.Fatalf("%s: offset %d bits", m.Name, m.Offset)
		}
		delete(expected, m.Name)
	}
	if len(expected) != 0 {
		t.Fatalf("missing fields: %v", expected)
	}
}

func TestDecodeWire(t *testing.T) {
	epoch := time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)
	d := Decoder{Node: "test-node", BootEpoch: epoch}
	for _, tc := range []struct {
		family          byte
		src, dst, label string
	}{
		{2, "10.23.45.67", "192.0.2.199", "IPv4"},
		{10, "2001:db8:1234:5678:9abc:def0:1234:abcd", "fd35:1111:2222:3333:4444:5555:6666:789a", "IPv6"},
	} {
		t.Run(tc.label, func(t *testing.T) {
			wire := make([]byte, 48)
			binary.LittleEndian.PutUint64(wire[0:8], 987654321)
			copy(wire[8:24], netip.MustParseAddr(tc.src).AsSlice())
			copy(wire[24:40], netip.MustParseAddr(tc.dst).AsSlice())
			// 人工编码主机序端口 0x1234、0xabcd，与生成结构体无关。
			copy(wire[40:], []byte{0x34, 0x12, 0xcd, 0xab, 2, tc.family, 0x12, 0})
			for pad := 0; pad <= 7; pad++ {
				row, err := d.Decode(append(wire, make([]byte, pad)...))
				if err != nil {
					t.Fatal(err)
				}
				if row.SrcIP != tc.src || row.DstIP != tc.dst || row.Family != tc.label || row.SrcPort != 0x1234 || row.DstPort != 0xabcd ||
					row.BootNS != 987654321 || !row.Timestamp.Equal(epoch.Add(987654321)) || row.Timestamp.Location() != time.UTC ||
					row.Node != "test-node" || row.Protocol != "TCP" || row.Type != "tcp_retransmit" || row.Source != "tcp/tcp_retransmit_skb" ||
					row.State != "SYN_SENT" || row.Phase != "handshake" || !reflect.DeepEqual(row.Flags, []string{"SYN", "ACK"}) {
					t.Fatalf("padding=%d: %+v", pad, row)
				}
			}
		})
	}
}

func TestMalformedRecords(t *testing.T) {
	for _, sample := range [][]byte{nil, make([]byte, 47), make([]byte, 56), make([]byte, 48)} {
		if _, err := (Decoder{}).Decode(sample); err == nil {
			t.Fatalf("accepted malformed sample of %d bytes", len(sample))
		}
	}
}

func TestStatesAndFlags(t *testing.T) {
	for code, want := range map[uint8]string{0: "other", 1: "established", 2: "handshake", 3: "handshake", 4: "closing", 5: "closing", 6: "closing", 7: "other", 8: "closing", 9: "closing", 10: "other", 11: "closing", 12: "handshake", 13: "other", 213: "other"} {
		name, phase := classify(code)
		if phase != want || (code == 7 && name != "CLOSE") || (code == 213 && name != "UNKNOWN(213)") {
			t.Errorf("%d: %s/%s", code, name, phase)
		}
	}
	all := []string{"FIN", "SYN", "RST", "PSH", "ACK", "URG", "ECE", "CWR", "AE"}
	for i, name := range all {
		if got := flags(1 << i); !reflect.DeepEqual(got, []string{name}) {
			t.Errorf("bit %d: %v", i, got)
		}
	}
	if !reflect.DeepEqual(flags(511), all) || !reflect.DeepEqual(flags(0), []string{}) {
		t.Fatal("combined or empty flags")
	}
}

func TestBootClockCalibration(t *testing.T) {
	before := time.Now()
	epoch, err := BootEpoch()
	if err != nil {
		t.Fatal(err)
	}
	var boot unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_BOOTTIME, &boot); err != nil {
		t.Fatal(err)
	}
	got := epoch.Add(time.Duration(boot.Nano()))
	after := time.Now()
	if got.Before(before.Add(-time.Millisecond)) || got.After(after.Add(time.Millisecond)) {
		t.Fatalf("%s outside %s .. %s", got, before, after)
	}
}
