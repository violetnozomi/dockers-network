# sandbox-net

sandbox-net 用来回答一个具体问题：某次 Agent 沙箱任务访问服务失败时，连接停在哪一步，Pod 删除后还能找到哪些证据？任务在 Kubernetes 的独立命名空间执行受控 DNS、TCP 或 HTTP 请求。节点上的 eBPF 探针采集 TCP 状态与重传，证据服务按任务运行标识 `run_id` 和时间窗返回连接、原始时间线、观测质量、诊断及待查项。确定性诊断可离线运行。

例如，在一次跨节点实验中，任务 Pod 返回连接超时。内核记录了握手阶段重传，实验队列记录了 3 个丢弃，容器运行时的短时身份绑定确认了连接属于哪个 Pod。任务删除后仍可按原 run ID 查询。项目已在两种真实 Linux 内核及使用 kindnet、Flannel VXLAN 的两节点 Kubernetes 实验集群验证，交付范围为可复现的最小可用版本。[验收矩阵与原始证据](docs/mvp-verification.md)

## 一次运行任务、诊断与删除回溯

在 Linux amd64 实验机上准备 Docker、Go 1.23+、Python 3.10+、OpenSSL、kind v0.27.0 和官方 kubectl v1.32.2。路径观察器使用支持 TCX 的 Linux 内核。下例在私有 kubeconfig 下创建新的两节点集群，执行任务、保存记录，并自动清理集群。结果目录需为新的路径，已完成的运行保存在 `runs/`。本机磁盘较小时，可设置 `LAB_STORAGE` 指向容量充足的专用文件系统。

```bash
make build
make test
make test-race
make demo LAB_STATE=artifacts/demo-01
```

需要保留集群交互查询时，可分步执行。独立的读、写凭据与 TLS 证书由部署脚本生成；`down` 清理本轮集群。也可单独运行节点采集器。[部署、权限及排障](docs/kubernetes.md) · [诊断接口](docs/evidence-mvp.md) · [可选模型工具](docs/diagnosis-tools.md)

```bash
make image
python3 scripts/cluster_lab.py up --state artifacts/lab-01
python3 scripts/task.py run --state artifacts/lab-01 --mode timeout --target pod --placement cross --bind-netns
# RUN_ID 使用上一步返回的 run_id。此时任务 Pod 已删除。
python3 scripts/task.py query --state artifacts/lab-01 --run-id "$RUN_ID"
python3 scripts/cluster_lab.py down --state artifacts/lab-01
```

## 实际 Agent 端口与按任务观测

常驻采集器默认上报 TCP/18080、18081。用 `SANDBOX_NET_PORTS` 提供逗号分隔的应用端口。证据服务的 TCP/8443 是保留端口，上报连接双向排除。下面的实验还增加 TCP/8080 测试服务入口，运行原有六项任务和一次带限时观测的 HTTP 请求。

```bash
make demo LAB_STATE=artifacts/release-01 SANDBOX_NET_PORTS=80,443,8080,18080,18081 LAB_SERVICE_PORT=8080
```

需要手工观测时，先执行 `make image`，并用下面的 `up` 保留实验集群。常驻状态、实时观测与历史诊断统一从 `scripts/task.py` 进入。

```bash
python3 scripts/cluster_lab.py up --state artifacts/live-01 --ports 443,8080,18080,18081 --service-port 8080
python3 scripts/task.py collector --state artifacts/live-01
python3 scripts/task.py run --state artifacts/live-01 --mode http --target service --placement same --port 8080 --seconds 5
python3 scripts/task.py query --state artifacts/live-01 --run-id "$RUN_ID"
python3 scripts/cluster_lab.py down --state artifacts/live-01
```

`run` 输出运行标识。对于仍在运行的现有任务，用 `observe --state ... --run-id ... --pod-uid ... --endpoint IP:端口 --seconds 10`。历史 `query` 可使用已保存的运行窗口或显式 `--start` 和 `--end`。部署权限、复现实验和封版测试见[操作说明](docs/kubernetes.md)及[封版验收](docs/release-verification.md)。

## 单独构建和运行节点采集器

在本项目根目录执行。运行目标为 Linux x86_64。构建使用 Go 1.23 及以上版本，实测 Go 1.24.13、Clang/LLVM 18.1.3、libbpf 开发头文件 1.3.0 和 GNU Make 4.3。Go 模块和 bpf2go 都固定为 `github.com/cilium/ebpf v0.18.0`。内核需要可读的 BTF（描述内核类型和字段的二进制信息）、对应的 Tracepoint、perf 和 eBPF 权限。

Ubuntu 24.04 上的一种准备方式如下。安装后在当前终端加入对应 Go 工具链。

```bash
sudo apt-get install golang-1.24-go clang-18 llvm-18 libbpf-dev build-essential iproute2 python3 kmod
export PATH="/usr/lib/go-1.24/bin:$PATH"
export BPF2GO_CC=clang-18 BPF2GO_STRIP=llvm-strip-18
make check-env
make generate
make build
make test
make test-race
```

`check-env` 分项列出编译条件、宿主机类型信息、观测权限和实验权限。普通账号可能可以构建和跑单测，同时在权限项得到非零退出码。采集器二进制已嵌入 ELF（编译后的探针目标文件），目标机运行时只需要二进制和内核条件。发布源码带有真正由 bpf2go 生成的 Go 文件和 `.o`。仅使用随源码提供的探针时，也可用 `go build -o bin/sandbox-net ./cmd/collector`。修改 C 后执行 `make generate`，常规 Make 目标也会检查生成依赖。

```bash
./bin/sandbox-net --help
sudo ./bin/sandbox-net --lifecycle --workers 2 --queue-size 500 > events.jsonl 2> collector.log
```

标准错误中的 `ready` 表示探针已挂载、perf 已可以接收事件。正常停止可按 Ctrl+C 或发送 SIGTERM，`collector.log` 最后有一行 `stats` 汇总。每个 worker 保留原始时刻，输出顺序可能不同于采集顺序。同一节点同一次启动内可按 `boot_timestamp_ns` 排序。采集器优先读取 `NODE_NAME`，在 Kubernetes 中通过 Downward API 注入，独立运行时回退到主机名。建议从宿主机初始时间命名空间启动。

## 在隔离环境里重现

```bash
make build
sudo make integration-test
# 保存一轮的报告和目标事件。传入一个尚未使用的结果目录。
sudo ./scripts/test-retransmission.sh --output-dir artifacts/run-01
make clean
```

实验使用两端都在新网络命名空间内的一对 veth（虚拟网线）。流量控制工具 tc 的 netem 丢包规则只挂在实验客户端接口上。每轮使用独立的实验地址和端口。脚本会撤销自己创建的命名空间。裸机上探针能观察共享内核的其他连接，保存到实验结果中的样本按本轮四元组筛选。第一阶段的两份报告来自无外部网卡的虚拟机。`make clean` 清理构建的可执行文件，生成的源码、ELF 和实验记录可继续使用。

## 阅读顺序

| 要回答的问题 | 入口 |
|---|---|
| 各模块如何依赖，从内核到 JSON 经过哪些代码，事件如何布局、丢失如何计数 | [代码架构与数据契约](docs/architecture.md) |
| 连接生命周期、代际和两种内核的真实事件 | [生命周期](docs/lifecycle.md) |
| 如何验证跨节点接口、地址转换及其证据边界 | [路径与 NAT](docs/packet-path.md) |
| Flannel 的 veth、网桥、隧道和底层 UDP 如何对上同一条连接 | [Flannel 实测](docs/flannel.md) |
| 从 main 走到内核和 JSON，再走到关闭流程，Go 与 C++ 如何对照 | [逐段源码讲解](docs/code-walkthrough.md) |
| 三份上游的固定版本、实际文件、函数，以及 IPv6 对照证据 | [源码调研](docs/source-analysis.md) |
| 实验 A–E 的步骤、数字、误差和验证范围 | [第一阶段实验记录](docs/experiments.md) |

项目自写用户态代码采用 MIT 许可证。内核探针可按 MIT 或 GPL-2.0-only 使用。上游参考、复用部分和修改在源码调研中列出。分发时可随附仓库内的依赖署名。[项目许可证](LICENSE) · [第三方许可文本](LICENSES/)
