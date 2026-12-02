# MVP 验收记录

本页记录本开发分支上的实际运行。旧版本的实验记录保留在[第一阶段报告](experiments.md)。环境、原始事件和计数分别保存在各实验目录。

## 节点采集器

| 实际执行 | 结果与边界 |
|---|---|
| 修改前的基线，提交 `3b469b9` | Go 单测、竞争检测通过。Linux 7.0.0-38 独立虚拟机中，正常传输、IPv4 握手丢包、已建立连接丢包、IPv6 握手丢包分别有 0、2、8、2 条重传。该提交没有 Python 控制面测试。[当次报告](results/mvp/baseline.json) |
| 新二进制的默认重传模式 | 同一旧实验在 Linux 6.8.0-31 分别读到 1、2、7、2 条，在 7.0.0-38 读到 0、2、8、2 条。6.8 的无注入组也出现过一次重传。两次各读出并写完 12 条，正常停止和空闲停止均通过。[6.8](results/mvp/retrans-linux-6.json) · [7.0](results/mvp/retrans-linux-7.json) |
| 新生命周期模式 | 两个独立内核实测 IPv4/IPv6 建连、关闭、拒绝、超时、握手及已建立后的重传、四元组复用、相同四元组跨命名空间、容量淘汰与超时、启动前与停止时已有连接。两次实验各存档 159 条原始样本，含容量与超时子实验。内核、跟踪点格式、事件和检查项见[6.8](results/mvp/lifecycle-linux-6.8/) 和 [7.0](results/mvp/lifecycle-linux-7.0/)。 |
| 三次成对开启与关闭采集 | 7.0 的独立 QEMU 虚拟机，2 个虚拟 CPU、768 MiB 内存，每次发送 2 MiB。关采集的有效载荷吞吐依次为 70.9、214.9、230.1 MiB/s，开采集为 126.6、217.2、210.0 MiB/s。开启时峰值常驻内存为 59,072–59,168 KiB，CPU 使用时间按系统时钟滴答记录为 0.03、0.02、0.00 秒。三对短传输的波动不足以估算生产开销。[逐轮计数及时间](results/mvp/benchmark.json) |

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
