# sandbox-net

一个可独立运行的 Linux TCP 重传采集器。它用 eBPF（由内核验证并执行的小程序）监听 `tcp/tcp_retransmit_skb`，将宿主机和同一内核中容器的 TCP 重传处理事件逐行写成 JSON。每行带有节点、启动时钟、UTC 时间、地址族、源和目的地址及端口、连接状态、阶段、标志和观测点。它适合回答“哪个连接在建连或传数据时发生了重传处理”。确认链路丢包原因还需结合两端记录、路由或抓包证据。

同一份 x86_64 二进制已在 Linux 6.8.0-31 和 7.0.0-38 的真实协议栈中通过网络命名空间实验。两个内核分别覆盖旧、新 Tracepoint 上下文。第一阶段覆盖单节点采集，容器、Pod 和任务身份将在后续阶段关联。[原始实验与适用范围](docs/experiments.md)

## 构建和运行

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

`check-env` 分项列出编译条件、宿主机类型信息、观测权限和实验权限。普通账号可能可以构建和跑单测，同时在权限项得到非零退出码。生产二进制已嵌入 ELF（编译后的探针目标文件），目标机运行时只需要二进制和内核条件。发布源码带有真正由 bpf2go 生成的 Go 文件和 `.o`。仅使用随源码提供的探针时，也可用 `go build -o bin/sandbox-net ./cmd/collector`。修改 C 后执行 `make generate`，常规 Make 目标也会检查生成依赖。

```bash
./bin/sandbox-net --help
sudo ./bin/sandbox-net --workers 2 --queue-size 500 > events.jsonl 2> collector.log
```

标准错误中的 `ready` 表示探针已挂载、perf 已可以接收事件。正常停止可按 Ctrl+C 或发送 SIGTERM，`collector.log` 最后有一行 `stats` 汇总。每个 worker 保留原始时刻，输出顺序可能不同于采集顺序。同一节点同一次启动内可按 `boot_timestamp_ns` 排序。进程当前主机名写入 `node`，在容器内运行时需要注意主机名的含义。建议从宿主机初始时间命名空间启动。

## 在隔离环境里重现

```bash
make build
sudo make integration-test
# 保存一轮的报告和目标事件。传入一个尚未使用的结果目录。
sudo ./scripts/test-retransmission.sh --output-dir artifacts/run-01
make clean
```

实验使用两端都在新网络命名空间内的一对 veth（虚拟网线）。流量控制工具 tc 的 netem 丢包规则只挂在实验客户端接口上。每轮使用独立的实验地址和端口。脚本会撤销自己创建的命名空间。裸机上探针能观察共享内核的其他连接，保存到实验结果中的样本按本轮四元组筛选。两次实测都在无外部网卡的虚拟机中完成。`make clean` 清理构建的可执行文件，生成的源码、ELF 和实验记录可继续使用。

## 阅读顺序

| 要回答的问题 | 入口 |
|---|---|
| 各模块如何依赖，从内核到 JSON 经过哪些代码，事件如何布局、丢失如何计数 | [代码架构与数据契约](docs/architecture.md) |
| 从 main 走到内核和 JSON，再走到关闭流程，Go 与 C++ 如何对照 | [逐段源码讲解](docs/code-walkthrough.md) |
| 三份上游的固定版本、实际文件、函数，以及 IPv6 对照证据 | [源码调研](docs/source-analysis.md) |
| 实验 A–E 的步骤、数字、误差和验证范围 | [实验记录](docs/experiments.md) |

项目自写用户态代码采用 MIT 许可证。内核探针可按 MIT 或 GPL-2.0-only 使用。上游参考、复用部分和修改在源码调研中列出。分发时可随附仓库内的依赖署名。[项目许可证](LICENSE) · [第三方许可文本](LICENSES/)
