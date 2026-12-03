//go:build linux && amd64

// 在当前测试 Pod 的命名空间核对 TCX 链接 ID，仅调用内核查询接口。
package main

import (
	"encoding/json"
	"log"
	"os"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/vishvananda/netlink"
)

func main() {
	dev, err := netlink.LinkByName("eth0")
	if err != nil {
		log.Fatal(err)
	}
	ids := map[string][]link.ID{"ingress": {}, "egress": {}}
	for name, attach := range map[string]ebpf.AttachType{"ingress": ebpf.AttachTCXIngress, "egress": ebpf.AttachTCXEgress} {
		result, err := link.QueryPrograms(link.QueryOptions{Target: dev.Attrs().Index, Attach: attach})
		if err != nil {
			log.Fatal(err)
		}
		for _, program := range result.Programs {
			id, ok := program.LinkID()
			if !ok {
				log.Fatal("kernel did not return TCX link IDs")
			}
			ids[name] = append(ids[name], id)
		}
	}
	if err := json.NewEncoder(os.Stdout).Encode(ids); err != nil {
		log.Fatal(err)
	}
}
