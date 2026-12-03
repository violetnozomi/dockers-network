# MVP 验收记录

本页归档截至 `76400cb` 的实际运行。后续端口、实时观测、窗口覆盖、并发性能和模型结果见[封版验收](release-verification.md)。旧版本的实验记录保留在[第一阶段报告](experiments.md)。环境、原始事件和计数分别保存在各实验目录。

## 节点采集器

| 实际执行 | 结果与边界 |
|---|---|
| 修改前的基线，提交 `3b469b9` | Go 单测、竞争检测通过。Linux 7.0.0-38 独立虚拟机中，正常传输、IPv4 握手丢包、已建立连接丢包、IPv6 握手丢包分别有 0、2、8、2 条重传。该提交没有 Python 控制面测试。[当次报告](results/mvp/baseline.json) |
| 新二进制的默认重传模式 | 同一旧实验在 Linux 6.8.0-31 分别读到 1、2、7、2 条，在 7.0.0-38 读到 0、2、8、2 条。6.8 的无注入组也出现过一次重传。两次各读出并写完 12 条，正常停止和空闲停止均通过。[6.8](results/mvp/retrans-linux-6.json) · [7.0](results/mvp/retrans-linux-7.json) |
| 新生命周期模式 | 两个独立内核实测 IPv4/IPv6 建连、关闭、拒绝、超时、握手及已建立后的重传、四元组复用、相同四元组跨命名空间、容量淘汰与超时、启动前与停止时已有连接。两次实验各存档 159 条原始样本，含容量与超时子实验。内核、跟踪点格式、事件和检查项见[6.8](results/mvp/lifecycle-linux-6.8/) 和 [7.0](results/mvp/lifecycle-linux-7.0/)。 |
| 三次成对开启与关闭采集 | 7.0 的独立 QEMU 虚拟机，2 个虚拟 CPU、768 MiB 内存，每次发送 2 MiB。关采集的有效载荷吞吐依次为 74.5、100.6、102.2 MiB/s，开采集为 97.9、95.7、166.4 MiB/s。开启时峰值常驻内存为 59,080–59,216 KiB，CPU 使用时间按系统时钟滴答记录为 0.03、0.01、0.02 秒。三对短传输的波动不足以估算生产开销。[逐轮计数及时间](results/mvp/benchmark.json) |

在具备所需权限的独立 Linux 实验机执行。脚本只在自己创建的网络命名空间设置丢包规则。

```sh
make build
sudo ./scripts/test-retransmission.sh --output-dir artifacts/retrans-run
sudo ./scripts/test-lifecycle.sh --output-dir artifacts/lifecycle-run
mkdir -p artifacts
sudo python3 tests/integration/benchmark.py --collector bin/sandbox-net --output artifacts/benchmark.json
```

## 证据服务与只读工具

- Python 测试覆盖事件重放与冲突、持久化后重新打开、并发写入、Pod 删除与 IP 重用、时钟误差、watch 中断、CRI 归因、观测质量、缺失证据、按时间窗查询和清理。[服务测试](../tests/controlplane/test_evidence.py)
- 本机 HTTP 实验经命令行上报进程重放同一条拒绝事件两次，服务持久化一条。只读工具经真实 HTTP 和本机固定模型响应调用两轮，最终只可引用已存证据。另有越权参数、虚构引用和调用上限测试。外部模型供应商未实测。[协议测试](../tests/controlplane/test_roundtrip.py) · [输入与重试边界](../tests/controlplane/test_delivery.py)
- SQLite 写入实测为 4 个并发客户端、每轮新写 200 条再重放 200 条，共三轮。单机回环新写约 742–817 请求/秒，重放约 2240–2462 请求/秒。依赖版本、CPU 时间、内存与每轮结果见[原始记录](results/mvp/evidence-wal-benchmark.json)。

## 两节点 kindnet 路径与 NAT

两台 Kubernetes v1.32.2 节点运行于同一 Linux 7.0.0-38 宿主，分别有独立网络命名空间。实际 CNI 是 kindnet 的 PTP 与 host-local，veth 和底层 eth0 的 MTU 为 1500。表内按指定实验源端口筛选，每行独立建立连接。[网络配置、接口、路由和原始结果](results/mvp/kind-path/report.json)

| 场景 | 实测交叉证据 |
|---|---|
| 同节点与跨节点 | 应用收到回显。同节点目标一侧记录 10 次报文观测，跨节点两个宿主 veth 各 10 次。 |
| 指定端口无监听 | 应用得到连接拒绝，目标接口抓到 SYN 和 RST。 |
| 实验目标 veth 临时丢包 | 应用超时，源、目标两个宿主 veth 各见 3 次 SYN，注入位置的队列报告丢弃 3 次。撤销规则后回显恢复。 |
| Service 目的地址转换（DNAT） | 原始目标 `10.96.124.44:18180`，reply 源为 `10.244.1.36:18180`。翻译前后的 SYN 序号同为 `2229159146`。单独读取的连接跟踪快照与两个接口的报文相符。 |
| 非常规报文解析 | 在该内核通过 BPF 程序测试入口送入固定 IPv6 报文，验证完整地址和端口匹配、分片、扩展头及截断计数。这项输入由测试构造。 |

本轮保存 78 条内核包头记录。四个观察实例均报告已刷新，perf 通知丢失和辅助函数失败均为 0。命令、清理范围及复现方式见[路径实验](packet-path.md)。

## 按任务注入故障、删除与回查

两节点 kindnet 集群各自有独立网络命名空间，共享一个宿主内核。实验在一个代表节点挂载全内核跟踪点，避免把重复观测说成两个独立内核的确认。以下使用 Kubernetes 返回的 Pod UID、实际 socket 错误、记录时间窗及运行时绑定逐项核对。[六轮任务摘要](results/mvp/kubernetes/summary.json)

| 验收 | 实际证据 |
|---|---|
| 同节点、跨节点和名称解析 | 六个不同 run ID 覆盖同节点 TCP、跨节点 Pod IP HTTP、Service HTTP、无监听端口、DNS、受控超时。任务 Pod 删除后按原窗口再次查询。 |
| 明确区分拒绝和超时 | 拒绝任务收到真实 `ECONNREFUSED`。另一次在任务 Pod 的 `eth0` 上只对测试目的 IP 与端口注入丢包，应用在 3 秒超时。该 run 的 2 条握手重传、2 条状态事件由短时 CRI 绑定确认到 Pod；实验收据记录计数从 0 到 3 并撤销规则。[拒绝](results/mvp/kubernetes/refused.json) · [超时原始时间线和删除后查询](results/mvp/kubernetes/timeout.json) |
| 重建同名 Pod，真实复用 IP | 248 个已完成的短任务驱动分配器自然轮转。两个先后使用 `10.244.1.33` 的同名 Pod 有不同 UID，第一个被拒绝，第二个连接成功，各自的原始证据 ID 可分别回查。[分配器、UID 和查询结果](results/mvp/kubernetes/ip-reuse.json) |
| 元数据中断与恢复 | 停止监视器后有 5 条内核事件记为 `metadata_gap`。重新列表后保存旧 UID 的删除和新 UID 的快照。[实际间断](results/mvp/kubernetes/watch-gap.json) |
| 故障实验中断清理 | 在目标队列已装好时给任务执行器发送 SIGTERM，实测退出码 143，队列恢复为 `noqueue`，随后任务 Pod 被删除。[信号与队列序列](results/mvp/kubernetes/sigterm.json) |

证据服务使用单副本和持久卷，容器运行时的限时绑定确认到 Pod 级。在生产网络、多物理机时钟漂移、持续高负载、主动安全策略和真实外部模型服务上的表现需要单独验证。

随后从新的私有 state 再执行了一次 `make demo`。程序自行构建镜像、创建两节点集群、运行六项任务并按原 run ID 完成删除后回查，退出码为 0。结束时核对两个节点容器、私有 kubeconfig、凭据及本次外置节点存储均已清理。[一键入口运行记录](results/mvp/kubernetes/clean-demo.json)

## 两节点 Flannel VXLAN

在独立的 Kubernetes v1.32.2 / Flannel v0.25.7 集群执行了同节点和跨节点通信、握手故障、拒绝、恢复与 Service DNAT。源和目标节点上的宿主 veth、网桥 `cni0`、隧道口 `flannel.1` 的 MTU 为 1450，底层 `eth0` 为 1500。主轮保存 200 条 TC 内层观测，另有 33 条底层 UDP 8472、VNI 1 的实测包头可用内层端点及 TCP 序列号核对。受控故障队列报告 3 次丢弃。Service 转换前后捕获的 SYN 序号为 `3765797821`。[复现和原始拓扑](flannel.md) · [外层样本](results/mvp/flannel/vxlan-outer.jsonl)

在同集群的另一个独立命名空间，以真实 Pod Watch 记录身份，写入 206 条 TC 观测及确切的 NAT 快照。删除源 Pod 后按同一 run ID 与 UTC 窗口回查，返回相同的 98 个身份相关证据 ID，这次查询没有截断。返回的跨节点候选路径包含两边的 veth、网桥和隧道设备。地址与时间得到的任务归属在本轮保持候选等级。[按任务回查的原始结果](results/mvp/flannel/task-history/task-query.json)

## 构建与检查

`make generate` 实际重新生成了两个 eBPF 目标文件及其 Go 绑定，`make build` 编译两个节点命令。Go 单测、竞争检测及 `go vet ./...` 通过；`make test` 还运行了 39 个 Python 测试。普通宿主账号执行 `make check-env` 时编译条件及内核类型信息通过，读取 tracefs 和挂载探针所需的权限项返回非零。实际挂载验证在上述隔离虚拟机和实验节点中完成。
