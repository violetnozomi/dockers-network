# 从 Pod 接口到连接跟踪

`path-observer` 需要 Linux amd64、TCX 挂载能力（Linux 6.6 引入）、可读内核信息和相应的网络与 eBPF 权限。启动时给出所在网络命名空间里的确切设备名和一个 TCP 端点。程序通过 Netlink 查设备、MTU、到目标的路由，订阅链路变化，在这个设备的入口和出口各安装一个 TCX 链接。设备删除、重命名或失去监听时结束该次观测。[设备与链接](../internal/pathmon/observe.go)

```sh
# 在拥有目标接口的实验节点网络命名空间执行。DEV、IP 和 PORT 取自实际任务。
sudo ./bin/path-observer --interface "$DEV" --endpoint "$IP:$PORT" > packets.jsonl
# IPv6 端点写成 "[地址]:端口"。将归档投递到同一证据服务会得到稳定的事件 ID。
python3 -m controlplane.shipper < packets.jsonl
# 原始五元组由一次 TCP 应用连接给出，conntrack-tools 和 Python 需在相应节点命名空间可用。
sudo python3 -m controlplane.nat "$SRC_IP" "$SRC_PORT" "$SERVICE_IP" "$SERVICE_PORT" > nat.jsonl
python3 -m controlplane.shipper < nat.jsonl
```

过滤条件在内核执行，要求源端或目的端同时匹配给定地址和端口。探针只读取协议首部，记录方向、接口、节点、节点启动 ID、接口网络命名空间、五元组、序列号、确认号、TCP 标志、skb 长度、TCP 数据长度及 GSO 分段数。地址和 TCP 数值按网络字节序读取。普通 IPv4、IPv6 以及至多两层 VLAN 标签可解析；分片、部分 IPv6 扩展头和截断报文单独计数。方向以挂载设备为准，Pod 发往宿主 veth 的流量在宿主端表现为 ingress。程序始终继续执行后续分类器。[内核代码](../internal/pathmon/c/observe.bpf.c)

`ready` 行包含本次接口与路由信息。停止后输出已选择、perf 通知丢失、辅助函数失败、解码及输出计数。头部截断和跳过计数还可包含该接口上不属于筛选连接的报文。分段与聚合会改变不同接口上观察到的长度；跨节点比较还受时钟误差影响。查询服务用同方向五元组、seq/ack、标志、TCP 数据长度和短时间窗寻找候选观测点。重复重传可能具有相同签名。某处缺少样本时，需要结合采样覆盖、队列和对端返回继续判断。[Linux 分段机制](https://docs.kernel.org/networking/segmentation-offloads.html)

NAT 查询使用 conntrack-tools 按确切原始五元组读取当时的 original/reply 元组，随后对照实际 SYN 序列。查询失败、表项超时或地址已重用时，不向其他会话外推。IPv4 集群的实测见[完整现场](results/mvp/kind-path/report.json)、[78 条报文观测](results/mvp/kind-path/events.jsonl)、[原始连接跟踪输出](results/mvp/kind-path/conntrack-raw.txt)和[可上报的 NAT 事件](results/mvp/kind-path/nat-event.json)。

## 在独占的两节点 kind 集群复现

路径脚本要求两个 Docker 节点的集群标签与显式 context 一致，只操作新建的随机命名空间、该空间的 veth、探针链接及临时文件。准备已固定的 amd64 Python 镜像后导入本次 kind 集群。实验实际先后覆盖同节点、跨节点、拒绝、跨节点受控丢包、恢复和 Service 地址转换，生成完整原始输出。

```sh
docker pull python:3.12-slim@sha256:57cd7c3a7a273101a6485ba99423ee568157882804b1124b4dd04266317710de
# kind 导入本地标签，运行脚本会核对容器实际执行的镜像 ID。
docker tag python@sha256:57cd7c3a7a273101a6485ba99423ee568157882804b1124b4dd04266317710de sandbox-net-path-python:verified
kind load docker-image sandbox-net-path-python:verified --name "$LAB_CLUSTER"
make integration-path CONTEXT="kind-$LAB_CLUSTER" RESULTS=artifacts/new-path-run PATH_IMAGE=sandbox-net-path-python:verified
```

报告保存实际 CNI 配置、节点路由、Pod 两端 ifindex、底层设备、MTU 和观测点。kindnet 的本次路径使用点对点 veth 和节点间路由。遇到有 bridge 或 VXLAN 的拓扑时，脚本根据设备类型和实际路由在相应设备增加内层观测点。进入隧道后，底层 UDP 头与内层的 TCP 五元组分别解释。


`make integration-path` 同时运行受限于本次命名空间的真实 Pod List/Watch。它将采集结果写入临时证据服务，按 run ID 查询，删除 Pod，再核对同一时间窗的证据集合。归档的两节点验证中，两次查询返回相同的 98 个证据 ID，包含 NAT 快照和横跨两个节点的接口观测。[删除回查](results/mvp/flannel/task-history/task-query.json)

要复现底层 VXLAN（虚拟可扩展局域网）帧与内层 TCP 的对应关系，可运行 `make integration-flannel LAB_STORAGE=/path/to/private-scratch RESULTS=artifacts/new-flannel-run`。它在新建、独占的集群内使用固定版本的 Flannel。离线资产和设备条件见[Flannel 实验](flannel.md)。
