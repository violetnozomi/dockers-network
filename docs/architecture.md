# sandbox-net 代码架构

节点采集器默认观察 TCP（传输控制协议）重传。启用 `--lifecycle` 后，还会观察连接两端的状态变化，区分主动握手、被动建立、关闭和缺失历史。Go 进程输出逐行 JSON，保留内核观测时刻、节点名称和本次节点启动标识 `boot_id`。

完整部署由节点采集器、Pod 元数据监视器、单实例证据服务和可信任务执行器组成。沙箱任务以 Pod UID 和唯一的 run ID 标记。在接到投诉时，可先按任务查时间线，再下钻到 socket、接口和采集质量。下图箭头代表运行时的信息流。

```mermaid
flowchart TD
    accTitle: 一次任务如何留下可回溯的网络证据
    accDescr: 任务执行器创建任务 Pod 并记录其真实结果。监视器向证据服务提交 Pod 历史。节点采集器和可选路径观测器通过上报进程写入证据服务。规则和只读模型工具从持久化数据生成诊断。
    runner["任务执行器"] --> pod["带 run_id 的任务 Pod"]
    pod -->|访问| target["测试服务"]
    runner -->|任务结果和短时身份绑定| api["证据服务 / SQLite"]
    kapi["Kubernetes API"] --> watch["Pod List/Watch"]
    watch -->|UID 历史和观察空窗| api
    trace["状态与重传探针"] --> go_col["节点 Go 采集器"]
    go_col --> ship["有界事件上报"]
    runner -->|核对运行中的 Pod UID 和网络命名空间| path_obs["限时 TCX 和精确 Conntrack GET"]
    path_obs -->|报文头与映射快照| api
    ship --> api
    api --> rules["按任务与时间窗查询、规则诊断"]
    rules --> user_query["操作者或只读模型工具"]
```

## Go 数据面模块与依赖

实线从 Go 包指向它直接导入的项目包。虚线表示构建时从 C 源码生成探针和 Go 绑定。运行时一条事件经过的路径见下节。

```mermaid
flowchart LR
    accTitle: sandbox-net 的代码依赖
    accDescr: 命令行入口调用采集器。采集器依赖事件包和探针绑定，事件包依赖绑定中生成的记录类型。路径观察程序依赖事件包校准时钟，两个 C 源文件在构建时分别生成各自的内核目标文件和绑定。
    cli["cmd/collector"] --> collector["internal/collector"]
    collector --> event["internal/event"]
    collector --> bpf["internal/bpf"]
    event --> bpf
    path_cli["cmd/path-observer"] --> path["internal/pathmon"]
    path --> event
    path_c["observe.bpf.c"] -.->|bpf2go| path
    probe["tcpretrans.bpf.c"] -.->|bpf2go| bpf
```

| 模块 | 负责什么 | 源码入口 |
|---|---|---|
| 命令行入口 | 读取工作协程数和队列容量，把停止信号传给采集器，指定事件和日志的输出位置。 | [main.go](../cmd/collector/main.go) |
| 内核探针 | `trace_retransmit` 从连接和待重传报文读取字段，状态探针按网络命名空间维护连接代际。两类定长记录各有自己的 perf 缓冲区。 | [重传探针](../internal/bpf/c/tcpretrans.bpf.c) · [状态探针](../internal/bpf/c/lifecycle.h) |
| 探针绑定 | `make generate` 调用 bpf2go，从同一份 C 定义生成内核目标文件和 Go 类型 `ProbeRetransEvent`、`ProbeSocketEvent`。生成的 Go 文件用 `go:embed` 将目标文件嵌入采集器。 | [生成脚本](../scripts/generate.sh) · [生成的 Go 绑定](../internal/bpf/probe_x86_bpfel.go) |
| 采集器生命周期 | `Run` 校准时钟，加载探针，先打开 perf 读取器再挂载跟踪点，成功后报告 `ready`。停采时汇总内核计数。 | [collector.go](../internal/collector/collector.go) |
| 事件处理流水线 | 每个来源对应一个读取协程，向共享有界队列投递样本。`collect` 管理工作协程、串行写出 JSON，并在所有生产者退出后关闭队列。 | [reader.go](../internal/collector/reader.go) |
| 事件解码与输出字段 | `Decoder.Decode` 将二进制记录转换为 `Event`，补上节点和时间。`Event` 定义 JSON 字段，同包的映射表解释 TCP 状态、阶段和标志位。 | [decode.go](../internal/event/decode.go) · [event.go](../internal/event/event.go) |

## 观测对象

在 Linux TCP 协议栈里，发送端会对等待确认的数据执行重传处理。`__tcp_retransmit_skb` 内的静态跟踪点能同时看到 socket（连接状态）和 sk_buff（内核保存的报文描述）。Linux v6.17 的实现把返回错误也传给跟踪点，然后返回给调用者。一次事件的计数单位是执行到这个观测点一次。成功上网线的段数、丢包数和丢包原因各有自己的证据来源。独立的服务端 SYN-ACK 重传观测点属于后续工作。[Linux 调用点](https://github.com/torvalds/linux/blob/v6.17/net/ipv4/tcp_output.c) · [上下文字段](https://github.com/torvalds/linux/blob/v6.17/include/trace/events/tcp.h)

Tracepoint 是内核作者定义的事件，名称表达协议语义，内部结构仍可能改名或扩展。Kprobe 是在指定内核函数上动态安装的探针，更依赖函数名、参数和是否被内联。XDP（驱动接收早期的快速数据路径）适合观察入口数据，TC（流量控制）适合在接口收发处处理包。单看接口上的两个相似报文，还需推断内核是否执行了重传；本阶段直接消费协议栈提供的信号。实验中的 tc 承担注入已知故障的职责。

```text
TCP 协议栈 → 重传跟踪点 / 可选的连接状态跟踪点
    → 各来源独立的逐 CPU perf 缓冲 → 每个来源一个 Go 读取器
    → 有界队列（默认 500 条原始样本）
    → 工作协程解码（默认 2 个）→ 互斥写入标准输出 → 每行一个 JSON 事件
```

下游从标准输出读取事件。启动就绪标记 `ready`、退出时的 `stats` 汇总和错误信息写到标准错误。多个工作协程共享输出端，同一节点同一次启动内可按 `boot_timestamp_ns` 还原观测的时间顺序。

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

重传记录使用全长 IPv6 地址数组也承载 IPv4，省去了把一个小端整数重新解释为网络序地址的步骤。bpf2go 从 ELF 中的类型签名生成 `ProbeRetransEvent`。默认重传模式按这个类型解码，接受 48…55 字节。额外至多 7 字节来自 perf 样本对齐，解码只消费前 48 字节。

## 连接生命周期与公开身份

启用 `--lifecycle` 后，重传与状态跟踪点分别输出 80 字节的第 2 版记录。前 48 字节沿用重传布局，后续为本地代际、握手纳秒数、网络命名空间编号、版本、事件种类、旧状态、角色、观测结果和保留字节。Go 根据版本、尺寸和来源验证后输出 `tcp_retransmit` 或 `tcp_state_change`。状态事件中的 `old_state`、`new_state` 描述同一端的变化。[内核定义](../internal/bpf/c/lifecycle.h) · [解码入口](../internal/event/decode.go)

主动端实际观测到 `CLOSE → SYN_SENT → ESTABLISHED` 时才给出 `observed_connect_ns`，单位是两次内核状态通知间的纳秒。被动子 socket 首次从 `SYN_RECV` 进入 `ESTABLISHED` 且内核字段支持判断时，单独记为 passive。仅看到关闭或连续性被打断时保留原始事件，记录未知历史。默认最多保留 8192 个局部代际，超时默认 24 小时。内核映射用 socket 地址和网络命名空间找回历史，公开的 `connection_id` 由本次采集会话标识与递增代际组成。节点重启、采集器重启、网络命名空间不同的记录要分别处理。[生命周期字段和实测](lifecycle.md) · [验收记录](mvp-verification.md)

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

首次停止信号或任一来源出错时，协调者先摘除所有探针，让各读取器刷新现有记录。所有生产者退出后关闭队列，等工作协程写完，再汇总统计、释放内核对象。`by_source` 单列读取错误和 `flush_completed`。刷新失败或读错误可能使内核记录缺失。常规退出没有排空超时，仍然打开却停止读取的管道会使写入等待。首次信号后恢复系统默认信号行为，第二次停止信号可以强制结束，代价是未完成的队列和最终统计。

## 阶段、时间与后续关联

`SYN_SENT/SYN_RECV/NEW_SYN_RECV` 归入 handshake，`ESTABLISHED` 归入 established。`FIN_WAIT1/2、TIME_WAIT、CLOSE_WAIT、LAST_ACK、CLOSING` 归入 closing。`CLOSE、LISTEN、BOUND_INACTIVE` 和未知值归入 other。阶段描述事件发生时的 socket 状态。例如 CLOSE 可能伴随不同路径，单靠这个值无法解释正常与异常关闭。

UTC 通过一次启动时校准获得，保留原始启动时间能独立检查事件次序。读取两个时钟的时间差、宿主时钟跳变和节点间校时误差都会影响跨节点比较。重启会重置启动时钟。启用连接状态探针时，应优先使用同一节点启动、采集会话和本地代际还原连接。当前四元组可能复用，命名空间也可能地址重叠，身份关联不能只依赖四元组或重传发生时的当前进程。

## 包路径与地址转换

按节点、接口和端口选择的路径探针是独立的可执行程序。其 72 字节记录解释为 `packet_observation`。观测点以节点、启动 ID、接口网络命名空间、ifindex 和方向标识；同方向的完整端点、TCP seq/ack、标志及数据长度用于查找匹配记录。此处的接口命名空间与 socket 所属的命名空间分别保存。精确五元组的 conntrack 快照独立保存 original/reply，再核对地址转换前后的报文。[路径与 NAT](packet-path.md) · [读取 conntrack](../controlplane/nat.py)

在两节点 Flannel VXLAN 实验中，实际路由跨越两侧 veth、`cni0` 和 `flannel.1`，底层 `eth0` 上另外观测到 UDP 封装。内层 TCP 和外层隧道分开记录，再按已观察到的序列核对。另一次在同时运行真实 Pod Watch 的实验里，将包头与 NAT 快照写入证据服务，删除任务 Pod 后按同一时间窗回查，并保存了各观测点的证据 ID。[Flannel 复现与证据](flannel.md) · [删除后的实际查询](results/mvp/flannel/task-history/task-query.json)

私有实验的 `task.py observe` 接受 run ID、当前 Pod UID、精确 TCP 端点和 1–120 秒期限。操作者核对运行时（CRI）身份，只把对应网络命名空间文件只读挂入一次性助手。助手打开文件并复核 inode、内核启动 ID，再进入该命名空间，由已有 Go 观察器通过 Netlink 定位 `eth0`，挂载 TCX 入向与出向链接。Go 进程自行计时，到期先摘除这两个链接，再排空 perf 数据。正常截止和操作端中断均按助手的完整容器 ID 清理。一次最多保存 256 条任务报文，另列超限数量。观测结束，按实际出现的最多八个原始四元组读取节点 Conntrack。GET 已过期会在会话中列出缺失。[按需入口](../scripts/task_observe.py) · [内核链接清理实验](../tests/integration/live_task.py)

## 证据服务、历史与诊断

```text
采集器标准输出 → 节点上报进程 → HTTPS /v1/events → SQLite 写事务
Pod List/Watch → 历史快照 /v1/pods + 连续性 /v1/coverage ────┘
任务进程的实际结果 + 短时 CRI 绑定 ──────────────────────────┘
run_id + UTC 区间 → 时间线 / 连接 / 质量 → 规则诊断 → 可选只读模型工具
```

常驻上报进程从 `sandbox-settings.tcp-ports` 读取应用 TCP 端口。它先排除任一端使用证据传输端口的连接，再对两端应用端口做白名单匹配，通过后才进入有界队列。过滤位于用户态，节点级内核计数包含过滤前的事件。重试使用同一事件 ID，数据库已确认的同内容重放只算一条。队列满、服务拒绝和失去确认分别计数；进程突然停止时内存中的未确认数据可能丢失。工作时每 15 秒上报传输心跳，结束时附两路内核累计统计，数据库按各层口径保留。配置文件中应为证据服务和被测应用使用不同的端口。[上报实现](../controlplane/shipper.py)

证据服务使用单实例 SQLite 及预写日志（WAL）。原始事件、Pod 的观察历史、元数据间断、启动时钟范围、任务和最近一次诊断持久化保存。经容器运行时（CRI）核对的 Pod UID 和网络命名空间短时绑定，需与节点、启动 ID、socket 命名空间、稳定标签及连续观察窗一致才确认到 Pod。只靠地址、节点和时间找到的归属保留为候选，有歧义或缺口时返回未知。删除和同名重建都保留各自的 UID 边界。[存储](../controlplane/store.py) · [历史查询](../controlplane/evidence_query.py)

实验故障还可带上经任务 UID 和接口核对的限时丢包队列收据，区分人工注入和仅有重传的事实。诊断规则引用数据库中的证据 ID。规则路径可离线演示；模型只能在当前任务与时间窗内查询已采集的数据，最终选择还会按已有诊断和证据核验。[接口与数据契约](evidence-mvp.md) · [诊断工具](diagnosis-tools.md)

连接和诊断接口的 `nat_paths` 从已归属的映射快照出发。正向查 original 与反向 reply，返回方向对调。原始地址一侧必须位于快照节点的同一次启动，并匹配同一历史 Pod UID。双方报文须在任务窗口和快照附近，序号、确认号、标志及 TCP 数据长度一致。结果保留两端证据 ID、接口和方向，关联仅为候选。冲突映射、重复观测、不同握手初始序号、时钟异常和限额均保留为歧义，缺少配对报文时记录缺项。SQLite 为报文端点和快照范围建立索引，原始记录继续用于回查。[映射关联](../controlplane/nat_paths.py)

质量接口的 `collector_coverage` 按节点与 boot ID 计算。将实际挂载区间与半开查询窗口相交，合并重叠区间，给出覆盖纳秒数、空窗和状态。心跳记录传输状态，没有连续区间的心跳只能支持时点证据。不同启动的区间分别计算。节点报告存在丢失时，即便时间覆盖完整，诊断也会单独提示丢失。只读诊断 Agent 把首次服务端返回的纳秒级区间固定到后续所有读取和审计。模型失败时返回同一次规则判断。[查询实现](../controlplane/evidence_query.py) · [只读工具](../controlplane/assistant.py)

## Kubernetes 任务与权限

Kubernetes Watch 是 Pod 历史的唯一来源。分页 List 完成后接续该快照的 resourceVersion，watch 重连或出现 410 时记录不确定窗，并与持久化活动 UID 集合重新核对。任务适配器只访问本实验的固定服务。运行时绑定由拥有实验节点权限的执行器核对两次 sandbox UID、启动实例、进程与网络命名空间，限定其有效区间。工作 Pod 不持有证据服务的写凭据。节点采集器、受限监视器与证据服务的权限及存储边界见[部署文档](kubernetes.md)。[监视器](../controlplane/watch.py) · [任务执行器](../scripts/task.py)

## 维护约定

代码改动影响下表任一项时，在同一次提交中更新对应章节，让读者能从文档找到实际运行的代码。

| 代码改动 | 文档同步位置 |
|---|---|
| 新增、拆分或移动模块，改变包依赖、探针生成方式或事件传递路径 | 更新模块依赖图、源码入口和受影响的数据流。 |
| 改变观测点、内核字段、二进制布局或对外 JSON 字段 | 更新观测对象、事件布局以及从内核字段到输出字段的说明。 |
| 改变队列、工作协程、丢失计数、时间换算或停止顺序 | 更新对应的默认值、统计口径和退出行为。 |
| 实现新的身份关联，或验证新的内核兼容路径 | 将已实现的部分写入对应模块和数据流，验证环境与结果链接到[实验记录](experiments.md)。 |
