# 源码调研与 IPv6 对照

本次先取得并阅读以下源码，再实现独立探针。Retina 使用工作区已有检出，另外两个仓库按下表版本从 GitHub 源码归档取得，提交号经 GitHub 提交接口核对。Cilium 版本由本项目 go.mod 固定。Gadget 选择 Retina 探针注释引用的修订，便于直接对照两份实现。

| 仓库 | 实际阅读的提交 | 在本项目中的用途 |
|---|---|---|
| Microsoft Retina | `fd99e74551745ed141c5a9808814d1fca82d0e12` | TCP 观测点、两代上下文、skb 控制块、perf 队列和时钟。 |
| Cilium eBPF v0.18.0 | `e3234a15a707cc0b79b78acee40773895350d5d7` | 实际运行依赖，同时提供 bpf2go。该版本 go.mod 最低 Go 1.23.0，工具链建议为 Go 1.24.1。实测 1.24.13。[上游 go.mod](https://github.com/cilium/ebpf/blob/e3234a15a707cc0b79b78acee40773895350d5d7/go.mod) |
| Inspektor Gadget | `c414fc11f4689c17f25a453be82811fd2e1da9f0` | 对照 TCP 连接身份保存、协议栈执行上下文和读取标志的方式。 |

## Retina 的实际调用链

| 读过的文件 | 函数与观察 |
|---|---|
| `pkg/plugin/tcpretrans/_cprog/tcpretrans.c` | `retina_tcp_retransmit_skb` 取启动时间，按 `bpf_core_type_exists` 选择 `READ_TP_FIELDS` 的上下文，再从 socket 拿地址，从 skb 的 TCP 控制块拿 flags，调用 `bpf_perf_event_output`。原探针未检查最后这个返回值。[探针](https://github.com/microsoft/retina/blob/fd99e74551745ed141c5a9808814d1fca82d0e12/pkg/plugin/tcpretrans/_cprog/tcpretrans.c) |
| `pkg/plugin/tcpretrans/tcpretrans_linux.go` | `init → registry.Add` 注册构造函数。`Init` 加载对象、挂载、再创建 Reader。`Start → run` 启动两个 worker 和一个 `readEvents`。Reader 将 `LostSamples` 和队列满分别计数。`processRecord → handleTCPRetransEvent` 用 unsafe 转换样本并创建 Hubble Flow，保留标志，未把采到的 state 放进该 Flow。`Stop` 释放 Reader、链接和对象。[插件](https://github.com/microsoft/retina/blob/fd99e74551745ed141c5a9808814d1fca82d0e12/pkg/plugin/tcpretrans/tcpretrans_linux.go) |
| `pkg/plugin/tcpretrans/types_linux.go` | `tcpretrans` 的字段保存对象指针、`*perf.Reader`、hook 列表、`chan perf.Record`、WaitGroup 和可选的下游。只有 worker 纳入这个 WaitGroup。[类型](https://github.com/microsoft/retina/blob/fd99e74551745ed141c5a9808814d1fca82d0e12/pkg/plugin/tcpretrans/types_linux.go) |
| `pkg/plugin/tcpretrans/tcpretrans_x86_bpfel.go` | bpf2go 生成 64 字节记录和 6 字节尾填充，用 `go:embed` 嵌入 ELF。`loadTcpretransObjects → loadTcpretrans → LoadAndAssign`。对象上的标签把 Go 字段对应到 ELF 符号。[生成文件](https://github.com/microsoft/retina/blob/fd99e74551745ed141c5a9808814d1fca82d0e12/pkg/plugin/tcpretrans/tcpretrans_x86_bpfel.go) |
| `pkg/plugin/tcpretrans/tcpretrans_linux_test.go` | `buildTestRecord` 在 Go 内存里制造记录，`TestHandleTCPRetransEvent_IPv6` 用已经填好的 16 字节数组验证用户态解析。另有短记录、未知 AF、标志位和满队列测试。这种 IPv6 测试覆盖不到内核复制长度。[用户态测试](https://github.com/microsoft/retina/blob/fd99e74551745ed141c5a9808814d1fca82d0e12/pkg/plugin/tcpretrans/tcpretrans_linux_test.go) |
| `pkg/plugin/tcpretrans/tcpretrans_ebpf_test.go` | `loadTestObjects` 真正加载对象，`TestBPFLoadAndVerify`、`TestBPFTracepointAttach`、`TestBPFPerfReaderCreate`、`TestBPFStopAfterInitWithoutStart` 分别验证内核接受对象、挂载、打开 Reader 及只初始化后释放。[内核测试](https://github.com/microsoft/retina/blob/fd99e74551745ed141c5a9808814d1fca82d0e12/pkg/plugin/tcpretrans/tcpretrans_ebpf_test.go) |
| `pkg/plugin/common/common_linux.go` | `NewPerfReader` 用页数乘页面大小调用 `perf.NewReader`，在 ENOMEM 时逐步减半。sandbox-net 固定 16 页并直接报告创建错误。[公共代码](https://github.com/microsoft/retina/blob/fd99e74551745ed141c5a9808814d1fca82d0e12/pkg/plugin/common/common_linux.go) |
| `pkg/plugin/registry/registry.go` 和 `pkg/managers/pluginmanager/pluginmanager.go` | `Add/Get` 管理名字到构造函数的映射。管理器 `Start → Reconcile` 依次 Generate、Compile、Stop、Init，随后在 errgroup 中 `Start(ctx)`。tcpretrans 的前两个方法是空操作，因为探针已预编译。独立单探针程序直接使用生成入口。[注册表](https://github.com/microsoft/retina/blob/fd99e74551745ed141c5a9808814d1fca82d0e12/pkg/plugin/registry/registry.go) · [管理器](https://github.com/microsoft/retina/blob/fd99e74551745ed141c5a9808814d1fca82d0e12/pkg/managers/pluginmanager/pluginmanager.go) |
| `internal/ktime/ktime_unix.go` | `calculateMonotonicOffset` 用墙钟减 `CLOCK_BOOTTIME` 求偏移。我们改为前后两次 BOOTTIME 夹住 REALTIME 读数，同时保留原始启动时间。[时钟](https://github.com/microsoft/retina/blob/fd99e74551745ed141c5a9808814d1fca82d0e12/internal/ktime/ktime_unix.go) |

Retina 该提交的运行时依赖是 Cilium eBPF v0.22.0，其 tcpretrans 生成指令单独指定 bpf2go v0.18.0。本项目两者使用同一个 v0.18.0。我们沿用了有界非阻塞投递，将 Reader 建立移到挂载之前，给 Reader 增加明确的退出通知，由生产者关闭队列，worker 处理完积压再退出。[Retina 模块版本](https://github.com/microsoft/retina/blob/fd99e74551745ed141c5a9808814d1fca82d0e12/go.mod)

## Cilium eBPF 的实际实现

- `examples/tracepoint_in_c/main.go` 的 `go:generate` 运行 bpf2go，`main` 用生成对象和 `link.Tracepoint`。`cmd/bpf2go/main.go` 调用 `gen.Compile` 启动 Clang，随后读回 ELF，对指定 BTF 类型执行 `gen.Generate`。对应实现位于 `cmd/bpf2go/gen/compile.go` 与 `gen/output.go`。本项目用同一条链路导出 `ProbeRetransEvent`。[C 示例](https://github.com/cilium/ebpf/blob/e3234a15a707cc0b79b78acee40773895350d5d7/examples/tracepoint_in_c/main.go) · [生成器入口](https://github.com/cilium/ebpf/blob/e3234a15a707cc0b79b78acee40773895350d5d7/cmd/bpf2go/main.go)
- `examples/tracepoint_in_go/main.go` 先创建 perf 数组和 Reader，通过关闭 Reader 中断读取，再创建程序并挂载。`link/tracepoint.go` 的 `Tracepoint` 从 tracefs 查 EventID，打开 perf 事件并交给 `attachPerfEvent`。失败时关临时资源，返回的 Link 由调用者关闭。[Go 示例](https://github.com/cilium/ebpf/blob/e3234a15a707cc0b79b78acee40773895350d5d7/examples/tracepoint_in_go/main.go) · [挂载实现](https://github.com/cilium/ebpf/blob/e3234a15a707cc0b79b78acee40773895350d5d7/link/tracepoint.go)
- `perf/reader.go` 中 `NewReaderWithOptions` 针对在线 CPU 建立 mmap 环、注册 epoll，克隆 Map 引用，然后 `Resume` 将各 CPU 的事件文件描述符装入数组。`readRecord` 先读宿主序的 8 字节 perf 头部（type u32、misc u16、size u16）。SAMPLE 随后是 u32 长度和数据，LOST 随后是 u64 ID 和 u64 丢失数。`Read` 每次创建新 Record 再调用 `ReadInto`，可把本次的 RawSample 交给 worker。把同一块 ReadInto 缓冲复用于并行处理则需要复制。[Reader 与二进制格式](https://github.com/cilium/ebpf/blob/e3234a15a707cc0b79b78acee40773895350d5d7/perf/reader.go)
- `Reader.Close → Poller.Close → wakeWaitForClose` 通过 eventfd 唤醒阻塞的 epoll，然后才获取 Reader 内部锁，释放环、perf 事件和 Map 引用。这解释了为什么调用方必须先 Close 再等待 Reader。`collection.go` 的 `LoadAndAssign` 在失败时清理临时 loader，成功后转交对象所有权。`prog.go`、`map.go`、`link/perf_event.go` 各自的 `Close` 管理不同内核引用，生命周期不能互相替代。[唤醒实现](https://github.com/cilium/ebpf/blob/e3234a15a707cc0b79b78acee40773895350d5d7/internal/epoll/poller.go) · [加载和所有权](https://github.com/cilium/ebpf/blob/e3234a15a707cc0b79b78acee40773895350d5d7/collection.go)
- `btf/core.go` 的 `CORERelocate` 和 `coreCalculateFixup` 将类型、字段偏移和字段大小变为目标内核的值，基本类型名匹配允许本地使用 flavor 后缀。这使同一份 ELF 能覆盖两次实验的内核。[重定位实现](https://github.com/cilium/ebpf/blob/e3234a15a707cc0b79b78acee40773895350d5d7/btf/core.go)

## Inspektor Gadget 的连接与身份

`gadgets/trace_tcpretrans/program.bpf.c` 的 `ig_tcpretrans` 取 sk/skb 后交给 `__trace_tcp_retrans`。该函数以整个 v6 数组为目的读取地址，从 TCP 控制块取 flags，并尝试用 socket 和 netns 查询身份映射。单独的 loss probe 使用另一个事件类型。本阶段只产生 Tracepoint 重传事件。[重传探针](https://github.com/inspektor-gadget/inspektor-gadget/blob/c414fc11f4689c17f25a453be82811fd2e1da9f0/gadgets/trace_tcpretrans/program.bpf.c)

`gadgets/trace_tcp/program.bpf.c` 把 tcp_v4/v6_connect 的进入和返回、connect 系统调用的进出、tcp_set_state、accept 和 close 挂到相应处理函数。`gadgets/trace_tcp/ebpf/common.h` 定义连接端点加 netns 的 `tuple_key_t`，用 `tcp_tid_fd` 及 `tcp_tid_sock` 暂存线程内短期关系。`fill_tuple` 和 `fill_event` 分别组织连接键和输出记录。[探针注册](https://github.com/inspektor-gadget/inspektor-gadget/blob/c414fc11f4689c17f25a453be82811fd2e1da9f0/gadgets/trace_tcp/program.bpf.c) · [连接键和短期映射](https://github.com/inspektor-gadget/inspektor-gadget/blob/c414fc11f4689c17f25a453be82811fd2e1da9f0/gadgets/trace_tcp/ebpf/common.h)

`gadgets/trace_tcp/ebpf/connect.h` 的 `enter_tcp_connect` 保存 tid→sk。`exit_tcp_connect` 成功时取 sk 和 fd，将原进程信息存到 `tuplepid`。`handle_tcp_set_state` 看到 ESTABLISHED/CLOSE 时按 tuple 取回身份，发事件并删除映射。`handle_sys_connect_x` 在系统调用退出时清理线程临时项。状态转换或重传可能发生在软中断等其他上下文，这就是不能把当时的 PID 当作连接创建者的原因。第一阶段只保留已知身份字段 node，并为下一阶段保存端点、事件来源和启动时间。[身份存取与清理](https://github.com/inspektor-gadget/inspektor-gadget/blob/c414fc11f4689c17f25a453be82811fd2e1da9f0/gadgets/trace_tcp/ebpf/connect.h)

## Retina IPv6 复制长度的三层证据

1. **宏展开。** 已对照 Retina 自带的 `pkg/plugin/lib/common/libbpf/_src/bpf_core_read.h` 第 393 行，以及构建用的 Ubuntu libbpf 1.3.0 头文件第 316 行。两者的 `___read` 都使用 `sizeof(*(dst))`。对 `__u8 address[16]` 传 `address`，`*address` 是一个字节。传 `&address`，解引用所得是整个数组，长度为 16。两种表达式的首地址相同。[Retina 的宏](https://github.com/microsoft/retina/blob/fd99e74551745ed141c5a9808814d1fca82d0e12/pkg/plugin/lib/common/libbpf/_src/bpf_core_read.h#L393)
2. **实际编译。** 用 Clang 18 对固定提交原始 C 和只添加两个 `&` 的临时副本生成 LLVM 中间表示。向 `bpf_probe_read_kernel`（helper 113）提交的最后三次读取长度，原版为 `1, 1, 1`，候选版为 `16, 16, 1`。前两次读取源、目的 IPv6，最后一次读取原版 flags。
3. **真实事件。** 在第三次独立的 7.0 虚拟机实验中，同时挂载原始 Retina ELF 和本项目 ELF。按相同端口对应同一条实验连接，原始记录两端均为 `2000::`，本项目记录为 `2001:db8:4a7a:5d56:9abc:def0:1111:2345` 和 `2001:db8:4a7a:5d56:abcd:ef01:2222:6789`。首字节 0x20 留在原版记录，其余保持零初始化。这验证了指定提交、这个探针和该实验下的截断行为。[对照原始结果](results/ipv6-comparison.json)

可在本项目根目录复查。以下假定 Retina 位于同级目录，并且已经检出表中的提交。临时目录承载候选源码，参考仓库保持原状。

```bash
r=$(cd ../retina && pwd)
lab=$(mktemp -d)
src="$r/pkg/plugin/tcpretrans/_cprog/tcpretrans.c"
inc=(-I"$r/pkg/plugin/lib/_amd64" -I"$r/pkg/plugin/lib/common/libbpf/_src")
sed -e 's/BPF_CORE_READ_INTO(event.src_ip6/BPF_CORE_READ_INTO(\&event.src_ip6/' \
    -e 's/BPF_CORE_READ_INTO(event.dst_ip6/BPF_CORE_READ_INTO(\&event.dst_ip6/' \
    "$src" > "$lab/candidate.c"
clang-18 -O2 -g -target bpfel "${inc[@]}" -S -emit-llvm "$src" -o "$lab/original.ll"
clang-18 -O2 -g -target bpfel "${inc[@]}" -S -emit-llvm "$lab/candidate.c" -o "$lab/candidate.ll"
grep 'i64 113 to ptr' "$lab/original.ll" | tail -3
grep 'i64 113 to ptr' "$lab/candidate.ll" | tail -3
clang-18 -O2 -g -target bpfel "${inc[@]}" -c "$src" -o "$lab/original.o"
go build -o "$lab/compare-retina" ./tests/integration/compare_retina.go
```

在独立实验机的一终端运行 `sudo "$lab/compare-retina" "$lab/original.o"`，见到 ready 后在另一终端运行 `sudo ./scripts/test-retransmission.sh --output-dir artifacts/ab-01`。比较程序从上游 ELF 的 BTF 查字段偏移并输出第一条 IPv6 样本。在独占实验机上按源、目的端口与 D 的 JSON 对应。它有一分钟读取期限。该双探针实验与采集开销的测量分别运行。

## 来源及修改

本项目探针的 tracepoint 类型选择和 skb 控制块的取法参考 MIT 许可的 Microsoft Retina，许可证保留上游署名。主要改动为统一的字节数组、完整 IPv6、按内核字段宽度读 flags、必需字段失败与 helper 失败分开计数、48 字节 ABI。Go 采集器独立实现，调用 Cilium 的 MIT 许可库。Inspektor Gadget 的 GPL 源码用于对照研究，本项目没有复制其连接映射实现。libbpf 头文件来自系统开发包。[本项目许可证](../LICENSE) · [Cilium 许可证](https://github.com/cilium/ebpf/blob/e3234a15a707cc0b79b78acee40773895350d5d7/LICENSE)

## 路径观测使用的实现

接口查询、链路订阅和路由查询使用 `github.com/vishvananda/netlink v1.3.1`，固定提交 `17daef607c6442d47b0565343cf8a69f985a4cb7`。其间接依赖 netns v0.0.5 的提交为 `4c46424d73b556b3ea4bc5a7cec9e7376dcb2a73`。两个 Go 包均采用 Apache-2.0。TCX 链接由 Cilium eBPF v0.18.0 管理，解析以太网/IP/TCP 首部的 C 探针由本项目实现。[链路 API](https://github.com/vishvananda/netlink/blob/17daef607c6442d47b0565343cf8a69f985a4cb7/link_linux.go) · [路由 API](https://github.com/vishvananda/netlink/blob/17daef607c6442d47b0565343cf8a69f985a4cb7/route_linux.go) · [TCX 挂载](https://github.com/cilium/ebpf/blob/e3234a15a707cc0b79b78acee40773895350d5d7/link/tcx.go) · [许可证](../LICENSES/netlink-netns-Apache-2.0.txt)

NAT 读取调用系统的 conntrack-tools。实验节点的版本为 1.4.7，命令使用 libnetfilter_conntrack 的精确 GET，保存同一条目里的 original/reply。命令的原始 XML 和本项目的字段映射分别归档。[Netfilter 项目](https://www.netfilter.org/projects/conntrack-tools/) · [解析与观察入口](../controlplane/nat.py)

Kubernetes 元数据访问调用官方 kubectl v1.32.2，实际构建对应提交 `67a30c0adcf52bd3f56ff0893ce19966be12991f`。身份监视器使用它的 API 客户端发出分页 List 和带不透明 resourceVersion 的 Watch；版本过期或重连时按项目历史模型保存不确定区间。kind v0.27.0 在实验中创建独立 Kubernetes 实例。项目构建脚本核对 kubectl 的 SHA-256，实验固定节点镜像摘要。[官方 Kubernetes 源码与许可](https://github.com/kubernetes/kubernetes/tree/67a30c0adcf52bd3f56ff0893ce19966be12991f) · [Kubernetes API 语义](https://kubernetes.io/docs/reference/using-api/api-concepts/) · [kind 发布版本](https://github.com/kubernetes-sigs/kind/releases/tag/v0.27.0)
