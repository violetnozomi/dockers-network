# 实验方法、实测结果与边界

本页保留第一阶段重传采集器的原始实验。当前版本的双内核、两节点 Kubernetes、Flannel、受控故障与删除回溯在[本次验收矩阵](mvp-verification.md)中单独列出。

2026-12-02 的测试覆盖普通 Linux 用户态、两个 x86_64 内核，以及一次同连接的双探针对照。下表计数只包含实验客户端到服务端方向、精确匹配地址和端口的样本。每轮所有连接都完成了数据传输和对端应用层确认。

| 用例与验收条件 | Linux 6.8.0-31-generic | Linux 7.0.0-38-generic |
|---|---:|---:|
| A 正常传输，记录实际事件数 | 0 | 0 |
| B 建连前丢包，SYN_SENT / handshake / SYN | 2 / 2 符合 | 2 / 2 符合 |
| C 建连后丢数据，ESTABLISHED / established / ACK | 8 / 8 符合 | 8 / 8 符合 |
| D 多非零字节 IPv6，完整匹配两端地址，且握手分类正确 | 2 / 2 符合 | 2 / 2 符合 |
| A–D 期间 Reader 读取 / JSON 成功输出 | 12 / 12 | 12 / 12 |
| 正常 SIGTERM 退出耗时 | 37 ms | 120 ms |
| 无流量时 SIGINT 退出耗时 | 35 ms | 67 ms |

两次完整运行的 helper 输出失败、字段读取失败、perf 报告丢失、用户队列丢弃、解析失败、输出失败均为 0。A 的判定条件是完成正常通信并记录观察值，允许非零重传。一次内核重传处理可能涉及多个段，协议栈也可能返回错误。拿 tcpdump、ss 或 nstat 对照时，应先对齐接口、方向、时间窗以及各工具的计数单位。

- 6.8 的报告给出配置的地址、端口、采集统计和退出结果。[报告](results/linux-6.8/report.json) · [目标连接的 JSON Lines](results/linux-6.8/target-events.jsonl)
- 7.0 的报告和事件采用相同格式，可按原始启动时间核查。[报告](results/linux-7.0/report.json) · [目标连接的 JSON Lines](results/linux-7.0/target-events.jsonl)
- 另一轮单独挂载固定提交的原始 Retina ELF，验证了它的 IPv6 地址截断，按端口与同时运行的 sandbox-net 对照。[同连接的原始结果](results/ipv6-comparison.json) · [编译和复现步骤](source-analysis.md)

## 测试环境

宿主为 Ubuntu 24.04 x86_64，内核 7.0.0-38。普通账号能读取 `/sys/kernel/btf/vmlinux`，但有效 capabilities 为零，无法直接读取 tracefs 事件，也无免密 sudo。本次用临时解包的 Go 1.24.13、Clang/LLVM 18.1.3 和 libbpf 1.3.0 构建。没有改宿主的网络接口、iptables、Docker 网络或 Kubernetes 配置。

真实网络测试在 QEMU 8.2.2 中启动 Ubuntu 发行内核，使用软件模拟的两颗虚拟 CPU、768 MiB 内存和无外部网卡配置。虚拟机中挂载 proc、sysfs、tracefs，加载**对应版本**的 veth 和 sch_netem 模块，以 root 运行仓库中的 Python 实验驱动。相同的静态 Go 二进制进入两台来宾机。ELF 的 SHA-256 为 `fd762d3b1f0e4b5ab1c45e566c9ce0b497d6fa19368f14bdc142d148c66f162d`，两机二进制的 SHA-256 为 `089cf82e17e2650db9808e8192626499b47852d04f1ad025655d449639bc4602`。另取一个无 Git 元数据的干净目录，去掉已生成的 Go 文件、ELF 及可执行文件，从 C 开始重建，三个产物与本次交付分别逐字节相同。Make 构建使用 -trimpath 和 -buildvcs=false，避免工作目录和外层 Git 状态进入产物。可在具备相应权限的普通 Linux 机器直接复现同一套实验。

## 网络实验的控制方法

```text
专用 Client netns / lab0 ─── veth ─── lab1 / 专用 Server netns
                  ↑ 仅在此接口临时安装根 netem qdisc
```

1. `lab.py` 创建随机名称的两个 netns，veth 两端从创建时起就在其中。配置本轮专属 IPv4 小网段、文档用途的 IPv6 前缀、每个场景独立的端口和静态邻居，避免 ARP / 邻居发现也被丢包干扰。退出清理只删除本轮成功创建的资源。不同连接的客户端源端口显式绑定，实验报告保存预期四元组。[驱动](../tests/integration/lab.py)
2. 在开始采集前先传 2 MiB 并等服务端确认，作为无探针基线。采集器写出 ready 后重复传输，记录 A。流量端之间使用真实 TCP socket，发送端测从发送正文到收到确认的耗时。[双端程序](../tests/integration/traffic.py)
3. B 在 connect 前对客户端虚拟接口启用 100% 丢包。在 JSON 中看见匹配四元组、正确源、IPv4、SYN_SENT、handshake、有 SYN 且没有 ACK/FIN/RST，才撤销丢包，等连接建立并验证数据。脚本给观察设置了 12 秒期限，超时会判失败。
4. C 先让客户端告知父进程 connected。父进程才设丢包并通过标准输入发出 send，保证握手已完成。等目标连接报告 ESTABLISHED、established、带 ACK 且没有 SYN/FIN/RST 后恢复链路。这把“丢握手包”和“丢正文”分成可以独立验证的场景。
5. D 在同一对接口使用完整 IPv6 地址重复握手实验，既校验地址字符串，也校验源、端口、地址族、事件来源、状态和标志。本轮 IPv6 两端有多个不同的非零字节，仅保留第一个字节会使实验直接失败。
6. 停止采集器并读取最终统计，再启动一个空闲采集器，发送 SIGINT 验证阻塞读取能结束。运行时输出先存私有临时目录，成功后才写指定的新结果目录。报告里 B/D 的 `transfer_seconds` 从建连后的发送正文开始计时，不包含 SYN 重试时间。

从仓库根目录运行。准备编译工具和依赖的方法见 [README](../README.md)。

```bash
make generate
make build
make test
go test -race ./...
sudo ./scripts/test-retransmission.sh --output-dir artifacts/my-run
```

## 用户态过载和退出实验 E

普通账号的 `go test ./...`、`go test -race ./...` 通过。测试不加载内核程序，BTF 布局测试只打开嵌入的 ELF。`go vet ./...` 通过。`go mod verify` 返回 `all modules verified`。

| 用例 | 实际验证 |
|---|---|
| `TestWireMatchesELF / TestDecodeWire` | 逐字段比较 ELF 偏移，独立手写字节夹具验证大小端、两种地址族、0…7 字节对齐尾部、端口、启动时间和 UTC。 |
| `TestMalformedRecords / TestStatesAndFlags / TestBootClockCalibration` | 截断、过长、未知地址族；九个标志及组合；已知和未知状态；启动时钟与墙钟校准。 |
| `TestOverloadAndDrain` | 一个 worker、容量 1、堵住第一次写入。3 条原始样本中成功输出 2 条，队列丢弃 1 条。人为输入的 perf 丢失通知为 5，单独报告。释放输出前协调者仍等待队列排空。 |
| `TestCancelBlockedRead / TestWorkersJSONAndReadFailure` | 等待读取器确实进入阻塞后取消。四个 worker 对 160 条有效和一条损坏记录进行处理，逐行反序列化检查无交错、无重复；不可恢复的读错误传回调用者。 |
| `TestOutputFailureWakesReader / TestInvalidConfigBeforeKernel` | 注入写错误能让等数据的 Reader 醒来、结束并报告输出失败。非法配置在任何特权系统调用前返回。 |

合成过载用例中的 5 是测试输入。真实内核实验的 `perf_lost_samples` 另见原始报告。此轮没有压满真实内核环来比较 helper 失败和 perf 丢失的重叠比例。

```bash
go test -v -run '^TestOverloadAndDrain$' ./internal/collector
go test -run '^$' -bench '^BenchmarkPipeline$' -benchtime=1s -count=1 ./internal/collector
```

基准实测为 **854,347 条输出事件/秒**，宿主处理器为 Intel Core i9-14900K。[用户态测试与基准原始输出](results/userspace.txt)

本轮 1,042 次迭代，每次输入 1,000 条已有的 48 字节样本，两个 worker，队列 1,000，JSON 写 `io.Discard`。每批断言 1,000 条全部输出。数字覆盖 Go 队列、解码、JSON 编码和互斥写入。实际内核捕获、磁盘和终端开销需分别测量。

## 资源及传输时间

| 来宾内核 | 同窗内采集器 CPU 时间 / 观测时长 | 单核占用估计 | 进程峰值常驻内存 | 无探针传 2 MiB | 开探针后 A 传 2 MiB |
|---|---|---:|---:|---:|---:|
| 6.8 | 0.02 s / 6.61 s | 0.30% | 48.63 MiB | 14.63 ms | 9.85 ms |
| 7.0 | 0.03 s / 7.05 s | 0.43% | 53.94 MiB | 20.38 ms | 18.41 ms |

CPU 来自 `/proc/<pid>/stat`，在 ready 后及采集结束前对同一进程取两次差值，受时钟 tick 分辨率影响。它主要反映用户态采集进程；探针执行时间也可能记在触发事件的其他上下文中。内存为 `VmHWM`。两组 A 的单次传输耗时都比对应基线短。每种内核只有一对短传输，且使用软件模拟 CPU，调度和缓存预热都可能影响顺序测量。这些数值可核对实验过程，估计生产吞吐损失还需要在目标硬件进行多轮、交替顺序的持续负载测量。

## 审查发现与已处理问题

- **验证器拒绝初版探针。** 原先直接解引用经过 CO-RE 改写的 Tracepoint 上下文。7.0 实际加载返回 `dereference of modified ctx ptr R4 off=8 disallowed`。改为通过 `BPF_CORE_READ_INTO` 读取这些字段并检查返回值后，两种内核均真实挂载并发出事件。
- **IPv6 与新内核标志宽度。** 固定上游的 IPv6 复制长度已在编译指令和双探针对照中核实。独立内核审查还发现 7.0 的 `tcp_skb_cb.tcp_flags` 使用 16 位。现在按 BTF 宽度取值，经典八位和 AE 位都有解码测试。
- **停止语义。** Go 审查确认了 Reader 的唤醒和队列排空路径，提出输出管道保持打开但无人读取的边界。首次信号仍等待排空，第二次信号可强制结束。磁盘满等已返回的写错误会主动终止采集。
- **实验可复现性。** 测试审查指出固定四元组可能混入并发实验、不同 CPU 采样窗口会失真，以及标志断言太宽松。现在每轮使用独立地址和端口，CPU 数据按同窗采样，B/C/D 用明确标志组合验收。输出目录在成功后发布，Make 追踪探针源文件，避免改 C 后验证旧 ELF。

已实测的系统范围是上述两个 x86_64 Linux 内核。ARM64、其他发行内核、CPU 热插拔、大规模容器负载、真实产生 AE 位的连接及长期墙钟漂移仍待验证。下一阶段最有价值的是采集连接创建和状态转换，用同一命名空间中先后复用四元组的连接来检验身份键，再进入容器及任务历史关联。
