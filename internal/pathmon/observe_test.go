//go:build linux && amd64

package pathmon

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/cilium/ebpf/rlimit"
)

func TestPacketContract(t *testing.T) {
	ip := netip.MustParseAddr("2001:db8:1234:5678:abcd:ef01:2222:6789")
	w := pathPacketEvent{BootNs: 99, Src: ip.As16(), Dst: netip.IPv6Loopback().As16(), Family: 6, Ifindex: 4, Direction: 2, Seq: 0xffffffff, Flags: 0x112, DataLen: 19}
	var buf bytes.Buffer
	if err := binary.Write(&buf, binary.LittleEndian, w); err != nil {
		t.Fatal(err)
	}
	if buf.Len() != 72 {
		t.Fatalf("wire size %d", buf.Len())
	}
	site := Site{Node: "n", BootID: "boot", Interface: Interface{Index: 4}}
	raw := buf.Bytes()
	got, err := decode(append(append([]byte{}, raw...), make([]byte, 7)...), site, time.Unix(0, 0))
	if err != nil || got.SrcIP != ip.String() || got.Seq != w.Seq || got.DataLen != 19 ||
		got.Timestamp.UnixNano() != 99 || got.Source != "tc/egress" || len(got.Flags) != 3 || got.Flags[2] != "AE" {
		t.Fatalf("packet %+v: %v", got, err)
	}
	for _, bad := range [][]byte{raw[:71], append(append([]byte{}, raw...), make([]byte, 8)...)} {
		if _, err := decode(bad, site, time.Time{}); err == nil {
			t.Fatal("accepted incorrect wire size")
		}
	}
	site.Interface.Index++
	if _, err := decode(raw, site, time.Time{}); err == nil {
		t.Fatal("accepted another interface")
	}
}

func TestFilterRequiresExactEndpoint(t *testing.T) {
	for _, endpoint := range []string{"0.0.0.0:80", "192.0.2.1:0", "[ff02::2]:8080"} {
		if _, e := filter(netip.MustParseAddrPort(endpoint)); e == nil {
			t.Fatalf("accepted %s", endpoint)
		}
	}
	f, e := filter(netip.MustParseAddrPort("192.0.2.1:18180"))
	if e != nil || f.Address != [16]byte{192, 0, 2, 1} || f.Family != 4 || f.Port != 18180 {
		t.Fatalf("bad IPv4 filter %+v %v", f, e)
	}
}

// 使用内核的 BPF_PROG_TEST_RUN，输入仅是测试内存中的固定协议首部。
func TestKernelHeaderFilter(t *testing.T) {
	if os.Getenv("SANDBOX_NET_BPF_TEST") != "1" {
		t.Skip("requires explicit kernel test environment")
	}
	if e := rlimit.RemoveMemlock(); e != nil {
		t.Fatal(e)
	}
	var obj pathObjects
	if e := loadPathObjects(&obj, nil); e != nil {
		t.Fatal(e)
	}
	defer obj.Close()
	peer := netip.MustParseAddr("2001:db8::1234:abcd")
	f, _ := filter(netip.AddrPortFrom(peer, 18180))
	if e := obj.Filter.Put(uint32(0), f); e != nil {
		t.Fatal(e)
	}
	// Ethernet / IPv6 / TCP SYN; 只改变单个字段即可区分各条过滤分支。
	packet := make([]byte, 14+40+20)
	binary.BigEndian.PutUint16(packet[12:14], 0x86dd)
	packet[14] = 0x60
	packet[20] = 6
	packet[21] = 64
	binary.BigEndian.PutUint16(packet[18:20], 20)
	copy(packet[22:38], netip.IPv6Loopback().AsSlice())
	copy(packet[38:54], peer.AsSlice())
	binary.BigEndian.PutUint16(packet[54:56], 40200)
	binary.BigEndian.PutUint16(packet[56:58], 18180)
	packet[66] = 5 << 4
	packet[67] = 2
	run := func(b []byte) {
		t.Helper()
		rc, _, e := obj.PacketIn.Test(b)
		if e != nil || rc != ^uint32(0) {
			t.Fatalf("program returned %d %v", rc, e)
		}
	}
	run(packet)
	packet[53] ^= 1
	run(packet)
	packet[53] ^= 1
	packet[57] ^= 1
	run(packet)
	packet[57] ^= 1
	packet[20] = 44
	run(packet)
	packet[20] = 60
	run(packet)
	packet[20] = 6
	run(packet[:60])
	for key, want := range map[uint32]uint64{0: 1, 1: 1, 2: 1, 3: 1} {
		var counters []uint64
		if err := obj.Counts.Lookup(key, &counters); err != nil {
			t.Fatal(err)
		}
		var got uint64
		for _, v := range counters {
			got += v
		}
		if got != want {
			t.Fatalf("counter %d=%d want %d", key, got, want)
		}
	}
}
