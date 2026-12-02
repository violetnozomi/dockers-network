//go:build ignore

// 单次对照实验，只读取指定 Retina ELF 的首条 IPv6 样本，独立于采集器二进制。
// 运行方式见 docs/source-analysis.md。字段偏移来自该 ELF 自身的 BTF。
package main

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"os"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/perf"
)

func sample(path string) error {
	spec, err := ebpf.LoadCollectionSpec(path)
	if err != nil {
		return err
	}
	var layout *btf.Struct
	if err := spec.Types.TypeByName("tcpretrans_event", &layout); err != nil {
		return err
	}
	offset := map[string]int{}
	for _, field := range layout.Members {
		offset[field.Name] = int(field.Offset.Bytes())
	}
	for _, name := range []string{"af", "src_ip6", "dst_ip6", "src_port", "dst_port"} {
		if _, ok := offset[name]; !ok {
			return fmt.Errorf("missing Retina field %s", name)
		}
	}
	objects, err := ebpf.NewCollection(spec)
	if err != nil {
		return err
	}
	defer objects.Close()
	reader, err := perf.NewReader(objects.Maps["retina_tcpretrans_events"], 16*os.Getpagesize())
	if err != nil {
		return err
	}
	defer reader.Close()
	hook, err := link.Tracepoint("tcp", "tcp_retransmit_skb", objects.Programs["retina_tcp_retransmit_skb"], nil)
	if err != nil {
		return err
	}
	defer hook.Close()
	fmt.Println("Retina probe ready")
	reader.SetDeadline(time.Now().Add(time.Minute))
	for {
		rec, err := reader.Read()
		if err != nil {
			return err
		}
		b := rec.RawSample
		if len(b) < int(layout.Size) || b[offset["af"]] != 6 {
			continue
		}
		src := netip.AddrFrom16([16]byte(b[offset["src_ip6"]:]))
		dst := netip.AddrFrom16([16]byte(b[offset["dst_ip6"]:]))
		fmt.Printf("Retina IPv6 src=%s dst=%s sport=%d dport=%d\n", src, dst,
			binary.LittleEndian.Uint16(b[offset["src_port"]:]), binary.LittleEndian.Uint16(b[offset["dst_port"]:]))
		return nil
	}
}

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: compare-retina original.o")
		os.Exit(2)
	}
	if err := sample(os.Args[1]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
