# 第一阶段的架构与数据契约

## 观测对象

在 Linux TCP 协议栈里，发送端会对等待确认的数据执行重传处理。`__tcp_retransmit_skb` 内的静态跟踪点能同时看到 socket（连接状态）和 sk_buff（内核保存的报文描述）。Linux v6.17 的实现把返回错误也传给跟踪点，然后返回给调用者。一次事件的计数单位是执行到这个观测点一次。成功上网线的段数、丢包数和丢包原因各有自己的证据来源。独立的服务端 SYN-ACK 重传观测点属于后续工作。[Linux 调用点](https://github.com/torvalds/linux/blob/v6.17/net/ipv4/tcp_output.c) · [上下文字段](https://github.com/torvalds/linux/blob/v6.17/include/trace/events/tcp.h)

Tracepoint 是内核作者定义的事件，名称表达协议语义，内部结构仍可能改名或扩展。Kprobe 是在指定内核函数上动态安装的探针，更依赖函数名、参数和是否被内联。XDP（驱动接收早期的快速数据路径）适合观察入口数据，TC（流量控制）适合在接口收发处处理包。单看接口上的两个相似报文，还需推断内核是否执行了重传；本阶段直接消费协议栈提供的信号。实验中的 tc 承担注入已知故障的职责。

```text
TCP 协议栈 → tcp_retransmit_skb → C 探针
    → 当前 CPU 的 perf 内核环形缓冲 → 单个 Go Reader
    → 有界队列（默认 500 条原始样本）
    → 两个 worker 解码 → 互斥写 stdout → JSON Lines
```

## 48 字节的事件布局

编译目标为 x86 小端。`struct retrans_event` 的自然对齐为 8 字节，末尾恰好落在 8 的倍数上。BTF 与 Go 类型共同接受测试。表内偏移以字节计，单字节值没有字节序差异。[C 定义](../internal/bpf/c/tcpretrans.bpf.c) · [从 ELF 生成的 Go 类型](../internal/bpf/probe_x86_bpfel.go) · [布局与字节夹具测试](../internal/event/decode_test.go)

| 偏移 | C 字段 | 类型与对齐 | 来源、字节序和用户态解释 |
|---|---|---|---|
| 0 | boot_ns | __u64，对齐 8 | `bpf_ktime_get_boot_ns()`，启动以来纳秒，包含挂起。小端解码为 uint64，同时用于派生 UTC。 |
| 8 | src_addr | __u8[16]，对齐 1 | socket 的本地接收地址。网络序字节。IPv4 占前 4 字节，其余清零。IPv6 占满 16 字节。 |
| 24 | dst_addr | __u8[16]，对齐 1 | socket 的远端地址，以同样方式送入 `netip.AddrFrom4/16`。 |
| 40 | src_port | __u16，对齐 2 | Tracepoint 的 sport。Linux 填充上下文时已做 ntohs，Go 按主机小端解码一次。 |
| 42 | dst_port | __u16，对齐 2 | Tracepoint 的 dport，与源端口相同。 |
| 44 | state | __u8，对齐 1 | 上下文的 int state 快照。先完整读取 int，再保存 Linux TCP 状态枚举值。 |
| 45 | family | __u8，对齐 1 | socket 的 skc_family。先读完整 __u16，保留 AF_INET=2 / AF_INET6=10。 |
| 46 | flags | __u16，对齐 2 | 从 skb 的 TCP 控制块读取。旧内核取 1 字节、保留为零的高字节，新内核取主机序 2 字节。位 0…8 对应 FIN、SYN、RST、PSH、ACK、URG、ECE、CWR、AE。 |

本阶段使用全长 IPv6 地址数组也承载 IPv4，省去了把一个小端整数重新解释为网络序地址的步骤。bpf2go 从 ELF 中的类型签名生成 `ProbeRetransEvent`。用户态按这个类型解码，只接受 48…55 字节。额外至多 7 字节来自 perf 样本对齐，解码只消费前 48 字节。

## 内核兼容与字段获取

CO-RE（一次编译，在加载时按目标类型重定位）需要编译器在 ELF 中记录字段路径与本地类型，加载器查目标内核 BTF，改写指令中的偏移和字段大小。C 文件只声明会用到的内核字段，`preserve_access_index` 保留访问路径。`bpf_core_type_exists` 选择新专用上下文或旧共享上下文。`___new`、`___old`、`___local` 用来区分本地声明，匹配目标 BTF 时按基本类型名查找。读取 socket、skb 上不可直接解引用的地址，通过 `bpf_probe_read_kernel` 或基于它的 CO-RE 宏完成。

以 IPv6 为例，传给 `BPF_CORE_READ_INTO` 的目的指针指向整个 16 字节数组。对于标志位，内核可能在重传时才给克隆的 skb 组装真正的 TCP 首部，原始 skb 的 TCP 控制块更适合取标志。程序在加载时对 `skb->cb` 的偏移、`tcp_skb_cb.tcp_flags` 的偏移和宽度分别重定位。读取必需字段失败时计数并舍弃该样本，避免生成大量地址为零的伪事件。

## 缓冲、计数和终止

Perf Event Array 是由 CPU 编号索引的 BPF Map，槽位指向相应 CPU 的 perf 事件。事件载荷写入槽位关联的内存映射环。启动时每个在线 CPU 配置 16 页数据区，实际还有元数据页。一个 Reader 通过 epoll 同时等多个环，内核生产者写自己的 CPU 环。全局事件顺序需要借助时间戳重建。[Cilium Reader](https://github.com/cilium/ebpf/blob/e3234a15a707cc0b79b78acee40773895350d5d7/perf/reader.go)

| stderr 的统计字段 | 增加位置及含义 |
|---|---|
| read_samples | Reader 取得一条原始 sample，包括随后被丢弃或解析失败的样本。 |
| perf_lost_samples | 已读到的 PERF_RECORD_LOST 报告中的数量。结束时仍在内核中的报告可能未消费。 |
| queue_drops | 原始样本已经进用户态，但当时有界队列已满。Reader 立即继续取下一条。 |
| decode_errors | worker 收到无法按 ABI 或地址族解释的样本。 |
| output_events | 一个完整 JSON 值及换行成功写入输出。 |
| output_errors | 受输出故障影响的已解码样本。包括首次写失败和后续已入队、遇到相同不可用输出端的样本。 |
| helper_output_failures | 内核中 perf 输出辅助函数返回负数的次数。例如环无空间或当前 CPU 没有可用 perf 项。 |
| field_read_failures | 内核读取必需字段失败、必需指针缺失或字段宽度无法解释的次数。 |

后两项用一个逐 CPU 的计数 Map，在卸载探针后读出求和。读取失败时对应项为 `null`，进程返回错误。`helper_output_failures` 与 `perf_lost_samples` 可能反映同一环溢出，分别保留。可核对的用户态恒等式为 `read_samples = queue_drops + decode_errors + output_events + output_errors`。输出故障可能使最后一行只写出一部分。成功计数表示 writer 接收完整记录，磁盘持久性取决于输出设备。

首次停止信号触发摘探针、关闭 Reader、等待唯一生产者退出、排空用户态队列、等待 worker、输出统计、释放程序和 Map。采集边界是已进入用户态队列的样本；未读的内核记录可能丢失。常规退出没有排空超时，仍然打开却停止读取的管道会使写入等待。首次信号后恢复系统默认信号行为，第二次停止信号可以强制结束，代价是未完成的队列和最终统计。

## 阶段、时间与后续关联

`SYN_SENT/SYN_RECV/NEW_SYN_RECV` 归入 handshake，`ESTABLISHED` 归入 established。`FIN_WAIT1/2、TIME_WAIT、CLOSE_WAIT、LAST_ACK、CLOSING` 归入 closing。`CLOSE、LISTEN、BOUND_INACTIVE` 和未知值归入 other。阶段描述事件发生时的 socket 状态。例如 CLOSE 可能伴随不同路径，单靠这个值无法解释正常与异常关闭。

UTC 通过一次启动时校准获得，保留原始启动时间能独立检查事件次序。读取两个时钟的时间差、宿主时钟跳变和节点间校时误差都会影响跨节点比较。重启会重置启动时钟。下一阶段可在连接创建、关闭处采集 socket 身份与时间，按节点及启动实例关联，再增加网络命名空间和历史任务映射。当前四元组可能复用，命名空间也可能地址重叠，身份关联不能只依赖四元组或重传发生时的当前进程。
