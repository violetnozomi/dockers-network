package event

import (
	"encoding/binary"
	"net/netip"
	"testing"

	"github.com/cilium/ebpf/btf"
	"sandbox-net/internal/bpf"
)

func TestSocketABIAndObservedDuration(t *testing.T) {
	spec, err := bpf.LoadProbe()
	if err != nil {
		t.Fatal(err)
	}
	var layout *btf.Struct
	if err := spec.Types.TypeByName("socket_event", &layout); err != nil {
		t.Fatal(err)
	}
	offsets := map[string]uint32{"sample": 0, "generation": 48, "connect_ns": 56, "netns": 64, "version": 68, "kind": 69, "old_state": 70, "role": 71, "observation": 72, "reserved": 73}
	if layout.Size != 80 || socketWireSize != 80 {
		t.Fatal(layout.Size, socketWireSize)
	}
	for _, m := range layout.Members {
		off, found := offsets[m.Name]
		if !found || uint32(m.Offset) != off*8 {
			t.Fatal(m.Name, m.Offset)
		}
		delete(offsets, m.Name)
	}
	if len(offsets) != 0 {
		t.Fatal(offsets)
	}

	sample := make([]byte, 87)
	binary.LittleEndian.PutUint64(sample, 1000)
	copy(sample[8:], netip.MustParseAddr("2001:db8:1:2:3:4:5:6").AsSlice())
	copy(sample[24:], netip.MustParseAddr("2001:db8:1:2:3:4:5:7").AsSlice())
	binary.LittleEndian.PutUint16(sample[40:], 31987)
	binary.LittleEndian.PutUint16(sample[42:], 80)
	sample[44], sample[45] = 1, 10
	binary.LittleEndian.PutUint64(sample[48:], 7)
	binary.LittleEndian.PutUint64(sample[56:], 99)
	binary.LittleEndian.PutUint32(sample[64:], 12345)
	copy(sample[68:], []byte{2, 2, 2, 1, 2})
	d := Decoder{Node: "node", BootID: "boot", SessionID: "session-a"}
	for pad := 0; pad <= 7; pad++ {
		item, err := d.Decode(sample[:80+pad])
		if err != nil || item.Type != "tcp_state_change" || item.Source != StateSource || item.BootID != "boot" ||
			item.ConnectionID != "session-a.7" || item.NetNS != 12345 || item.IDSource != "socket_generation" ||
			item.OldState != "SYN_SENT" || item.State != "ESTABLISHED" || item.NewState != item.State || item.OpenRole != "active" ||
			item.Observation != "established" || item.ConnectNS == nil || *item.ConnectNS != 99 ||
			item.DstIP != "2001:db8:1:2:3:4:5:7" || len(item.Flags) != 0 {
			t.Fatalf("pad %d: %+v %v", pad, item, err)
		}
	}

	// 同四元组和序号重现时，新探针会话拥有自己的身份空间。
	d.SessionID = "session-b"
	sample[70], sample[71] = 3, 2
	passive, err := d.Decode(sample)
	if err != nil || passive.ConnectionID != "session-b.7" || passive.ConnectNS != nil || passive.OpenRole != "passive" {
		t.Fatal(passive, err)
	}
	// 重放的跨 CPU 样本可以逆序到达，耗时已由内核同代状态记录，解码器没有可回退的状态。
	binary.LittleEndian.PutUint64(sample, 800)
	binary.LittleEndian.PutUint64(sample[48:], 0)
	copy(sample[68:], []byte{2, 2, 1, 0, 0})
	sample[44] = 7
	late, err := d.Decode(sample)
	if err != nil || late.ConnectionID != "" || late.ConnectNS != nil || late.Observation != "history_unknown" || late.NewState != "CLOSE" {
		t.Fatal(late, err)
	}
	sample[44], sample[70], sample[72] = 7, 7, 5
	repeated, err := d.Decode(sample)
	if err != nil || repeated.Observation != "duplicate" || repeated.ConnectNS != nil || repeated.ConnectionID != "" {
		t.Fatal(repeated, err)
	}
}

func TestRejectUnknownSocketFormat(t *testing.T) {
	wire := make([]byte, 80)
	wire[45], wire[68], wire[69] = 2, 2, 2
	for _, offset := range []int{68, 69, 71, 72} {
		bad := append([]byte(nil), wire...)
		bad[offset] = 222
		if _, err := (Decoder{}).Decode(bad); err == nil {
			t.Fatal(offset)
		}
	}
	for _, sz := range []int{56, 63, 79, 88} {
		if _, err := (Decoder{}).Decode(make([]byte, sz)); err == nil {
			t.Fatal(sz)
		}
	}
	wire[69], wire[46] = 1, 18
	item, err := (Decoder{}).Decode(wire)
	if err != nil || item.Source != RetransSource || item.HandshakeSignal != "syn_ack" || item.OldState != "" {
		t.Fatal(item, err)
	}
}
