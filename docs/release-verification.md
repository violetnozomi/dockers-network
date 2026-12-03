# 封版验收

本次从功能分支基准 `76400cb` 开发。在 Linux amd64 上重新构建二进制和实验镜像 `sandbox-net:mvp-v2`。集群采用 Kubernetes v1.32.2、kind v0.27.0、kindnet 和两个共享 Linux 7.0.0-38 内核的节点。稳定性结论限定在这些环境。前一版的 Linux 6.8 和 Flannel VXLAN 原始实验可单独查阅。[上版验收矩阵](mvp-verification.md)

## 实测矩阵

| 验收项 | 本轮输入与输出 |
|---|---|
| 构建、单测、竞争与静态检查 | `make build`、`make test`、`make test-race`、`go vet ./...` 通过。另用 `-count=1` 实际重新执行 Go 普通和数据竞争测试。45 个 Python 测试覆盖纳秒窗口复用、模型失败回退、重传、端口过滤、地址转换候选及节点覆盖。[运行输出](results/release/checks.txt) |
| 常驻 TCP 端口过滤 | 本轮配置为 80、443、8080、18080、18081。实际任务访问新增 Service 端口 8080，读到 11 条任务接口记录和 1 次精确连接跟踪快照。删除任务后，20 个事实 ID 可原样回查。证据库内常驻 TCP 记录在 18080、18081、8080 上均有样本，8443 为 0。单测另构造上报连接的临时端口恰好命中白名单的两个方向。[常驻状态](results/release/resident.json) · [任务全记录](results/release/agent-port.json) · [节点计数](results/release/quality-window.json) |
| 限时与中断释放 | 在任务网络命名空间通过内核 TCX 查询读出链接 ID。开始时两个方向均为空。发 SIGTERM 时实际看到入向 105、出向 106，退出码 143，两个方向恢复为空。5 秒会话实际为 107、108，到期排空并退出，两个方向再次为空。同一已删除 Pod 的实时请求被拒绝，历史读取返回 11 条报文。[原始内核查询](results/release/tcx-links.json) |
| 任务创建到历史回查 | 新集群执行 7 个任务，包括同节点、跨节点、Service、DNS、拒绝、受控超时和新增端口。每项在删除真实 Pod 后用原运行标识及窗口回查。超时任务有 2 次握手重传，故障队列计数从 0 到 3。另一个任务返回连接拒绝并保留直接证据。[七项任务](results/release/tasks.json) · [超时](results/release/timeout.json) · [拒绝](results/release/refused.json) |
| 两节点地址转换 | 独立测试命名空间产生 78 条接口报文。服务 `10.96.109.3:18180` 对应后端 `10.244.1.14:18180`。连接跟踪 GET 和两侧报文共同支持正向握手序号 `4011565099`，共得到 10 组双向报文指纹配对。同一任务删除前后的 39 个相关证据 ID 一致。结果保留候选等级。[连接跟踪原文](results/release/dnat/conntrack-raw.txt) · [接口原始行](results/release/dnat/events.jsonl) · [候选配对与删除回查](results/release/dnat/task-query.json) |
| 采集质量窗口 | 在专用集群结束常驻采集会话并读回最终统计。原任务窗口在收到最终统计前为 unknown，收到后为 complete。将起点移到实际挂载前 2 秒，同一份统计得到 partial，返回精确的 2 秒缺口和 `collector_window_incomplete`。脚本恢复节点采集标签。[实际窗口及计数](results/release/quality-window.json) |
| 身份历史与 Watch 中断 | 248 个短 Pod 使分配器自然重用 `10.244.1.19`。同名旧、新 Pod 的 UID、运行标识及拒绝或成功证据分别保留。停止监视器的另一次实测中，5 条内核记录因元数据间断而保留为未归属。[IP 重用](results/release/ip-reuse.json) · [Watch 中断](results/release/watch-gap.json) |

诊断工具定稿后，重新构建镜像并在同一私有集群滚动部署。证据服务、监视器和常驻采集 Pod 的实际镜像 ID 均为 `sha256:a6c588f90a352bdedfbae757916e4ca71c64d90bc9fa78f1c0a3edb053d20b56`。在该镜像上又执行了上述 7 个任务。各任务的诊断事实 ID 集合在删除前后分别一致，本轮新增端口任务为 22 个。早一轮的任务数据用于重启后的真实模型回查。[已部署镜像](results/release/sealed/image.json) · [最终七项任务](results/release/sealed/tasks.json) · [七次运行原始 JSON 行](results/release/sealed/runs.jsonl)

两个专用集群运行结束后均执行清理。按实际集群名称核对了节点容器、网络、节点数据目录、临时 kubeconfig 和凭据。按需观察助手和临时模型进程也已退出。[清理记录](results/release/cleanup.json)

## 并发性能

独立 QEMU 虚拟机使用软件虚拟化、2 个虚拟 CPU、768 MiB 内存、Linux 7.0.0-38，无外部网卡。客户端启动 4 个并发工作线程，每次新建 TCP 连接、发送 256 KiB，并核对对端回执中的字节数。每个条件持续 30 秒，三对试验交替调整开关顺序。开启组运行带生命周期探针的节点采集器，JSON 输出到 `/dev/null`。此表衡量这台虚拟机中的节点采集路径，远端 HTTP 投递和数据库写入要另行计量。原始记录同时保存客户端 CPU、常驻内存、各线程连接数和两路内核统计。[逐轮数据](results/release/benchmark.json) · [复现脚本](../tests/integration/benchmark.py)

| 轮次 | 关闭 / 开启采集吞吐（MiB/s） | 开启后吞吐下降 | 采集器 CPU 时间（秒） | 采集器峰值常驻内存（KiB） | 读出 / 写出事件 |
|---|---:|---:|---:|---:|---:|
| 1 | 48.02 / 31.01 | 35.4% | 13.17 | 81,276 | 39,243 / 39,243 |
| 2 | 49.54 / 31.70 | 36.0% | 13.19 | 89,372 | 40,182 / 40,182 |
| 3 | 50.44 / 35.14 | 30.3% | 13.00 | 81,976 | 44,309 / 44,309 |

关闭和开启组的吞吐均值分别为 49.33、32.62 MiB/s，样本标准差分别为 1.22、2.21 MiB/s。三轮的 perf 丢失、用户态队列丢弃、输出辅助函数失败和解码错误均为 0。状态跟踪另记录了 3、0、9 次不连续转换，这些连接保留历史不完整的解释。该结果适用于短连接持续创建的负载，不能外推生产物理机的开销。

## 复现

常规 Go 工具链、固定版本的镜像及权限见 README。目录名在每次实验中取新值。以下独立集群允许检查每一步原始输出。完成后用相同 state 清理。如磁盘较小，为 `up` 指定 `--node-storage /path/to/private-storage`。[构建环境](../README.md) · [部署与权限](kubernetes.md)

```sh
make build test test-race
go vet ./...
make image
STATE=artifacts/release-lab
python3 scripts/cluster_lab.py up --state "$STATE" --ports 80,443,8080,18080,18081 --service-port 8080
python3 scripts/task.py collector --state "$STATE"
python3 scripts/task.py demo --state "$STATE"
python3 tests/integration/live_task.py --state "$STATE" --output artifacts/tcx-links.json
# RUN_ID 取 demo 中新增 8080 端口、位于 worker 的那项任务。
python3 tests/integration/collector_window.py --state "$STATE" --run-id "$RUN_ID" --output artifacts/quality-window.json
python3 scripts/task_watch_gap.py --state "$STATE"
python3 scripts/task_reuse.py --state "$STATE"
python3 scripts/cluster_lab.py down --state "$STATE"
```

跨节点地址转换实验在上述集群仍运行时执行。用其私有 kubeconfig、独占 context 及已校验的 Python 镜像复现。[两节点实验命令](packet-path.md#在独占的两节点-kind-集群复现)

在独立且具备 eBPF 和网络命名空间权限的 Linux 实验机，运行并发对照。

```sh
mkdir -p artifacts
sudo python3 tests/integration/benchmark.py --collector bin/sandbox-net --rounds 3 --seconds 30 --connections 4 --output artifacts/sustained.json
```

## 审查范围

- 核对内核字段读取的返回值、IPv6 地址宽度、命名空间与 socket 代际，以及 TCX 探针的包头读取和继续执行语义。常驻采集器 SHA-256 为 `29c581703a3e30efc1a0ea6e8c749c3fd1cc72333d7f96b292f909d847df999e`，与基准归档的双内核采集器一致。[生命周期边界](lifecycle.md)
- 核对 Go 摘钩、排空、关闭队列和回收 goroutine 的次序。按需测量由任务 UID、启动标识、命名空间文件和接口约束。查询已删除的 Pod 不会重新挂探针。[实际链接变化](results/release/tcx-links.json)
- 核对地址复用、资源版本过期后重新列表、时钟不一致和幂等重放。单个连接跟踪快照不能恢复精确 NAT 生命周期。采样缺失、重传或重新使用同一四元组会降低关联强度。[关联与误差规则](evidence-mvp.md)
- 自动部署和受控故障限于本项目创建的私有实验。两个节点共享宿主内核。多物理机、多租户长稳和生产服务等级目标需要独立验证。

## 真实模型的只读诊断

在本机的 RTX 4090 D 上加载 Qwen2.5-1.5B-Instruct 权重，使用 PyTorch 2.11.0、Transformers 5.2.0 和 bfloat16 推理。回环 HTTP 适配器将该模型生成的函数名和参数传给项目原有 Agent。实验按本轮声明的函数名和只读工具的空参数 Schema 约束输出格式，`finish` 的候选种类与证据 ID 由模型生成并由项目验证。模型进程只处理当前任务的证据投影，不持有集群或证据写入凭据。[固定版本权重](https://huggingface.co/Qwen/Qwen2.5-1.5B-Instruct/tree/989aa7980e4cf806f80c7fef2b1adb7bc71aa306) · [实验适配器](../tests/integration/local_model.py)

真实拒绝任务 `run-f8098f76d97a47638a70e2aa22d7522f` 的原时间窗为 05:59:26.599811 至 05:59:33.024356 UTC。模型读取时间线、连接和采集质量后，选择了 `connection_refused` 和 `unestablished_close`，分别引用同一任务的适配器错误与内核状态事件。对默认 24 小时窗口，模型最终选择空数组。外部供应商的尝试曾出现超时和单步返回多个工具，未得到经校验的外部最终诊断。这个案例验证了真实权重、工具与引用核验，未测量跨任务的诊断准确率。[生成文本、工具审计和证据 ID](results/release/model-run.json)

复现本地推理可使用已下载的上述固定版本、兼容 CUDA 的 PyTorch、Transformers 和 Jinja2 3.1 或以上版本。第一条命令在独立终端启动实验适配器。第二个终端使用实际证据服务的只读凭据及任务原窗口。部署本项目的其他功能无需安装模型依赖。

```sh
python3 tests/integration/local_model.py --weights "$WEIGHTS" --port 17831
# 在另一个终端，SANDBOX_NET_URL、SANDBOX_NET_READ_TOKEN 和 SANDBOX_NET_CA 指向实验服务。
SANDBOX_NET_MODEL_URL=http://127.0.0.1:17831/v1 SANDBOX_NET_MODEL=Qwen2.5-1.5B-Instruct SANDBOX_NET_MODEL_KEY='' \
  python3 -m controlplane.assistant "$RUN_ID" --start "$START" --end "$END" --with-model
```
