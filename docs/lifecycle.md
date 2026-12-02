# TCP 生命周期与本地连接标识

`--lifecycle` 同时挂载 `sock/inet_sock_set_state` 和 `tcp/tcp_retransmit_skb`。前者记录 TCP socket 的状态通知，后者记录内核重传处理。默认命令继续只挂载原重传探针。节点采集器使用 Downward API 提供的 `NODE_NAME`，独立运行时使用主机名。启动时从 `/proc/sys/kernel/random/boot_id` 读取节点启动 ID，并从 `/proc/sys/kernel/random/uuid` 取得本次采集器的随机会话 ID。

```sh
make build
sudo env NODE_NAME=test-node ./bin/sandbox-net --lifecycle > events.jsonl 2> collector.log
```

## 从内核字段到 JSON

两种模式使用同一份 bpf2go 生成的 ELF。兼容模式只加载原重传程序，使用 48 字节的 `retrans_event`。生命周期模式使用两个独立的 perf 事件数组，各自输出 80 字节的 `socket_event`。解码器按实际尺寸和内部版本、类型解码，最多容纳 7 个 perf 对齐字节，并校验样本来源与读取器一致。两种 wire 记录和对外 JSON 是不同层的契约。[探针实现](../internal/bpf/c/lifecycle.h) · [生成绑定](../internal/bpf/probe_x86_bpfel.go) · [ABI 测试](../internal/event/lifecycle_test.go)

| 80 字节载荷的偏移 | 类型和含义 |
|---|---|
| 0…47 | 原 `retrans_event`，含启动纳秒、地址、端口、socket 状态、地址族和 TCP flags。状态记录在此保存新状态并将 flags 置零。 |
| 48、56 | 两个小端 u64，分别为本次内核代际序号、观测到的主动建连纳秒。 |
| 64 | 小端 u32，socket 对应网络命名空间的 inode 编号。 |
| 68…72 | 五个 u8，依次为版本 2、类型（1 重传、2 状态）、旧状态、主动或被动角色、此次观测分类。 |
| 73…79 | 七字节保留位，发送时清零。 |

状态探针按 CO-RE（按目标内核类型信息重定位字段）读取 tracepoint 上下文。协议筛选只接受 TCP，地址族只接受 IPv4/IPv6。它检查所需字段读取结果，按完整 16 字节复制 IPv6。两个目标内核的上下文使用 u16 保存协议，程序也按目标字段宽度处理旧的一字节形式。包头地址以网络字节序存储，端口已经由 Linux 转为主机序。主动 `SYN_SENT` 刚出现时本地端口可能是 0；采用原始读数，可在同一代际后续事件中取得已分配端口。[Linux 定义](https://github.com/torvalds/linux/blob/e8f897f4afef0031fe618a8e94127a0934896aba/include/trace/events/sock.h#L140) · [IPv4 connect 的分配顺序](https://github.com/torvalds/linux/blob/e8f897f4afef0031fe618a8e94127a0934896aba/net/ipv4/tcp_ipv4.c#L280)

| JSON 字段 | 含义与使用范围 |
|---|---|
| `event_type`、`source` | `tcp_retransmit` 对应 `tcp/tcp_retransmit_skb`，`tcp_state_change` 对应 `sock/inet_sock_set_state`。原重传字段及语义保留。 |
| `node`、`boot_id`、`boot_timestamp_ns`、`timestamp` | 节点、系统启动实例、包含挂起的启动时钟纳秒、启动时校准的 UTC。节点内按启动实例和纳秒排序。 |
| `src_ip`、`src_port`、`dst_ip`、`dst_port` | 当前 socket 的本地与对端，两个端点各自产生本机方向的事件。 |
| `old_state`、`new_state`、`tcp_state`、`phase` | 状态通知同时给出旧、新状态，`tcp_state` 和 `phase` 描述新状态。重传记录保留重传当时的状态快照。 |
| `open_role`、`observation` | 角色取 `active`、`passive`、`unknown`。原始状态行分别标注 `open_started`、`established`、`closed`、`closed_before_established`、`transition`、`duplicate`、`history_unknown`。 |
| `observed_connect_ns` | 只在已跟踪同一主动代际首次进入 ESTABLISHED 时输出，为当前启动纳秒减去已观测 SYN_SENT 的启动纳秒。用户态 connect 调用另有调度、系统调用进出及超时边界。 |
| `netns_inode`、`connection_id`、`connection_id_source` | 命名空间来自 socket 的 `skc_net.net → ns.inum`。有连续的本地代际时 ID 为 `<本次会话 UUID>.<序号>`，来源为 `socket_generation`。证据不足时无 ID，来源为 `unknown`。 |
| `tcp_flags`、`handshake_signal` | 原重传标志照常输出，带 SYN 的重传另标 `syn` 或 `syn_ack`。状态通知的标志为空数组。独立服务端 `tcp_retransmit_synack` 尚无采集，不据此估计全部服务端 SYN-ACK 重传。 |

## 代际边界

两个实测内核上，Cilium 的 `features.HaveProgramHelper(ebpf.TracePoint, asm.FnGetSocketCookie)` 都报告该类型不支持 socket cookie。上游普通 tracepoint 的 helper 分派与 BTF tracing 类型不同。本实现使用有界内核 LRU（最近最少使用）哈希表，以 socket 内核地址与网络命名空间作为私有查找键。输出中只带会话、顺序分配的代际和可读 inode。两台节点、两个采集进程、连接两端各有自己的标识；同内核的容器化测试节点可能分别观测到同一流量。任务关联仍需独立的 Pod/容器身份依据。[Linux helper 分派](https://github.com/torvalds/linux/blob/e8f897f4afef0031fe618a8e94127a0934896aba/kernel/trace/bpf_trace.c#L1763) · [Cilium helper 探测](https://github.com/cilium/ebpf/blob/e3234a15a707cc0b79b78acee40773895350d5d7/features/prog.go)

- 观测到 `CLOSE → SYN_SENT` 开启新的主动代际。后续状态需衔接，地址、端口需相符。首次主动分配源端口时允许由 0 变为实际值。重传只查同一 socket、命名空间、状态和端点，当前执行线程或 cgroup 不进入归因。
- 被动子 socket 常在 `SYN_RECV → ESTABLISHED` 才首次通知。没有已知主动代际并能读到 `sk_socket == NULL` 时建立被动代际。已知的主动同时打开保留其主动角色，缺少边界的非常规连接保留未知。被动端没有主动建连耗时。[Linux TCP 状态处理](https://github.com/torvalds/linux/blob/e8f897f4afef0031fe618a8e94127a0934896aba/net/ipv4/tcp_input.c#L6714) · [子 socket 初始化](https://github.com/torvalds/linux/blob/e8f897f4afef0031fe618a8e94127a0934896aba/net/core/sock.c#L2381)
- 重复的相同状态通知 `old_state == new_state` 保留为原始事实，已确认边界不会再次生成成功记录。晚于当前链才送达用户态的样本保持原启动时间。探针内若看到比本代最近状态更早的时间戳，或者所见旧状态与前序状态不连续，保留未知记录。已知的字段读取失败会在能恢复私有键时终止原代际。
- 已在采集器启动前建立的连接，后续状态继续输出，无法还原起点。看到 CLOSE 表示内核通知进入相应状态。已见建立的代际标记 `closed`，未见建立的主动代际标记 `closed_before_established`。拒绝、超时和应用主动中止都需要额外证据。
- 默认最多保存 8192 个 socket，状态更新间隔上限为 24 小时，可通过 `--connection-capacity`、`--connection-ttl` 调整。关闭时删除，表满由内核按 LRU 回收，下一次状态访问时清除过期记录。冷记录数量受容量限制。停采时统计实际驻留、已过期和尚处握手的条目。LRU 的逐次淘汰数未知，驻留总数也无法代表整机全部在线连接。
- 未见到关键通知、超时或容量淘汰会截断连续性。本地代际是依据可见内核状态的关联证据。它不提供 Pod UID、进程 PID、跨节点统一流 ID 或挂载前的历史。

## 两个读取器的丢失与退出

每个观测源独占 perf Map 和读取器。所有读取器就绪后挂载，状态探针先挂，随后才启动重传跟踪。每个源单独统计 `read_samples`、`perf_lost_samples`、`queue_drops`、`decode_errors`、`output_events`、`output_errors`、`helper_output_failures`、`field_read_failures`、`identity_read_failures` 和 `read_errors`。前八项在顶层保留跨来源汇总。内核 helper 输出失败与 perf 丢失通知可能重叠。内核计数读取失败时返回错误并输出 null。统计写至 stderr 的 `stats` 行。

停止时先摘下所有探针，再对每个 perf Reader 调用 Flush。读线程在 `perf.ErrFlushed` 前消费剩余样本和丢失通知；Flush 异常时 Close 唤醒该读取器并返回错误。所有生产者退出后关闭共享队列，worker 排空，最后读取内核计数和驻留状态。一个读取器或输出端出错同样会停止并回收其余来源。每个来源分别报告 `flush_completed`。断开的输出端会造成输出错误，已完全写出的 JSON 文本保持逐行完整。一个一直不读的开放管道可能阻塞写入，强制结束会缺少最终统计。[读取流程](../internal/collector/reader.go) · [Cilium Flush](https://github.com/cilium/ebpf/blob/e3234a15a707cc0b79b78acee40773895350d5d7/perf/reader.go#L462)

## 源码核对和复现

Linux 上游 v6.8 提交 `e8f897f4afef0031fe618a8e94127a0934896aba`；v7.0 提交 `028ef9c96e96197026887c0f092424679298aae8`。tracefs 文件保存的是下方 Ubuntu 实验内核的实际 ABI。状态调用点用调用时的旧值和传入的新值填充 tracepoint。Retina 固定在 `fd99e74551745ed141c5a9808814d1fca82d0e12`，核对了两代重传上下文。Inspektor Gadget 固定在 `c414fc11f4689c17f25a453be82811fd2e1da9f0`，核对了进程上下文保存身份、状态路径找回身份以及 SYN_SENT 源端口仍可为 0 的实现。生命周期跟踪按本项目 ABI 独立编写。[Linux 调用点](https://github.com/torvalds/linux/blob/e8f897f4afef0031fe618a8e94127a0934896aba/net/ipv4/af_inet.c#L1356) · [v7.0 状态定义](https://github.com/torvalds/linux/blob/028ef9c96e96197026887c0f092424679298aae8/include/trace/events/sock.h) · [Retina 重传](https://github.com/microsoft/retina/blob/fd99e74551745ed141c5a9808814d1fca82d0e12/pkg/plugin/tcpretrans/_cprog/tcpretrans.c) · [Gadget 状态处理](https://github.com/inspektor-gadget/inspektor-gadget/blob/c414fc11f4689c17f25a453be82811fd2e1da9f0/gadgets/trace_tcp/ebpf/connect.h#L96)

```sh
make generate
make build
go test -race ./internal/event ./internal/collector
sudo ./scripts/test-lifecycle.sh --output-dir artifacts/lifecycle-01
```

实验需要 Linux x86_64、内核 BTF、perf/BPF 和创建网络命名空间的权限、iproute2、veth、sch_netem、Python 3。脚本在两对新建 veth 和网络命名空间中运行，只修改这些设备的 qdisc。输出包含本轮命名空间的原始 JSONL、每个来源的实际 tracefs 格式，以及实验参数和两类关闭结果。连接故障的交叉验证来自客户端的 `ECONNREFUSED` 和两秒应用截止。单独的状态通知不区分这两种情况。实验范围为同内核隔离网络；集群与性能记录见项目实验文档。[复现脚本](../tests/integration/lifecycle.py) · [本次验收](mvp-verification.md)

两次独立 QEMU 实验使用相同的 amd64 二进制，均为 2 个虚拟 CPU、1024 MiB 内存且未接入外部网卡。主采集会话的结果如下。两次都观察到不同命名空间的并发连接在相同四元组下各自重用两轮，产生四个不同主动代际。另开的压力会话均有四个关闭状态因容量淘汰而无代际；300 ms 超时会话均有两条历史在后续状态访问时过期。两轮的读、解码、内核字段及输出失败计数均为零，两个来源都报告完成 Flush。原始 JSONL 同时包含主会话和压力、超时会话。

| 内核 | 状态事件 | 重传事件 | 停采驻留 / 正在握手 | 本次原始证据 |
|---|---:|---:|---:|---|
| 6.8.0-31-generic | 99 | 12 | 3 / 1 | [报告](results/mvp/lifecycle-linux-6.8/report.json) · [原始事件](results/mvp/lifecycle-linux-6.8/target-events.jsonl) · [tracefs](results/mvp/lifecycle-linux-6.8/tracepoints.txt) · [环境](results/mvp/lifecycle-linux-6.8/environment.json) |
| 7.0.0-38-generic | 97 | 14 | 3 / 1 | [报告](results/mvp/lifecycle-linux-7.0/report.json) · [原始事件](results/mvp/lifecycle-linux-7.0/target-events.jsonl) · [tracefs](results/mvp/lifecycle-linux-7.0/tracepoints.txt) · [环境](results/mvp/lifecycle-linux-7.0/environment.json) |
