# Flannel VXLAN 两节点实验

本实验在独立的 Linux amd64 kind 集群中创建两个节点，用固定版本 Flannel 建立 Kubernetes Pod 网络。两个节点容器共享宿主内核，每个节点有自己的网络命名空间和 containerd。节点间的底层网络是一座专门为本轮创建的 Docker bridge。Pod 中的服务只在这套实验网络里访问。

## 复现条件

需要 Docker、kind v0.27.0、kubectl v1.32.2、Python 3 和已构建的 `bin/path-observer`。实验用节点镜像固定为 `kindest/node:v1.32.2@sha256:f226345927d7e348497136874b6d207e0b32cc52154ad8323129352923a3142f`，流量生成使用 linux/amd64 的 `python:3.12-slim`，配置 SHA-256 为 `25c5b8011a3425a140bf5fa73be0feabd3c0d5b323eecb19dc02437a368ae075`。节点或宿主有 tcpdump 时可以捕获限定长度的内外层包头。宿主需要支持 VXLAN、bridge、veth 和 tc netem。

```sh
make build
docker pull --platform=linux/amd64 'kindest/node:v1.32.2@sha256:f226345927d7e348497136874b6d207e0b32cc52154ad8323129352923a3142f'
docker pull --platform=linux/amd64 'python:3.12-slim@sha256:57cd7c3a7a273101a6485ba99423ee568157882804b1124b4dd04266317710de'
if ! docker image inspect python:3.12-slim >/dev/null 2>&1; then
  docker tag sha256:25c5b8011a3425a140bf5fa73be0feabd3c0d5b323eecb19dc02437a368ae075 python:3.12-slim
fi
python3 scripts/flannel_lab.py --scratch-parent /path/to/private-large-disk --output-dir artifacts/flannel-run-01
```

临时目录须提前存在并有数 GiB 可用空间。脚本自行创建唯一 Docker 网络、集群、kubeconfig 及两份临时 containerd 数据目录，也负责清理。它从固定 kind 镜像复制控制面所需的预置镜像，再将两份数据目录分别挂入节点。Flannel 使用原发布清单，默认 VXLAN 将 Pod CIDR 设为 `10.244.0.0/16`。kind 默认网络插件在创建时关闭。标准 CNI bridge 二进制只在本次节点缺少它时，从发行版压缩包取出。[实验入口](../scripts/flannel_lab.py) · [Flannel v0.25.7](https://github.com/flannel-io/flannel/releases/tag/v0.25.7) · [CNI 插件 v1.6.2](https://github.com/containernetworking/plugins/releases/tag/v1.6.2)

本次宿主没有加载 `br_netfilter`。Flannel v0.26.5 的启动代码要求相应 sysctl 已存在，本次选用 v0.25.7 验证实际可达性。两个节点的 sysctl 检查也记录在结果中。NetworkPolicy、跨物理机时钟误差、同桥 Service hairpin、其他 Flannel 版本或其他 CNI 的语义均需独立验证。[上游 v0.26.5 检查](https://github.com/flannel-io/flannel/blob/v0.26.5/main.go#L265)

可在联网机器准备离线目录。将上游 `kube-flannel.yml`、标准 `cni-plugins-linux-amd64-v1.6.2.tgz` 放入该目录，以 docker save 格式保存 `docker.io/flannel/flannel:v0.25.7` 和 `docker.io/flannel/flannel-cni-plugin:v1.5.1-flannel2`，文件名分别为 `flannel.tar` 和 `flannel-cni-plugin.tar`，运行时追加 `--assets /path/to/assets`。脚本校验清单、标准插件压缩包及两张 amd64 镜像的内容标识。两组平台镜像发布摘要分别为 `sha256:bcddcaf4340e060a4a9ca2bc1a80df1b8ed94e452f78424c5bbcf4fbaa6d3221` 和 `sha256:6e700d30d2c9316b4f54f9d0b1423a2d15290bf082f5d1fbd87f9f25173a374c`。

## 采集位置和证据

路径实验按实际 Pod 接口的对端索引找宿主 veth，读取接口所属 bridge，再查询去远端 Pod 地址的路由。tc 探针记录这些位置上筛选后的 TCP 包头。底层接口上的 tcpdump 过滤本实验对端节点、UDP 8472、VXLAN 标志及内层 IPv4 TCP 服务端口 18180。实验限制内外 IPv4 均为标准 20 字节头，抓取上限为 104 字节，止于内层 TCP 固定头部。导出的外层记录包含两端地址、VXLAN 网络标识、长度、内层 TCP 序列号等字段。样本只保留与 tc 内层地址、端口和序列号均匹配的记录。[路径和故障脚本](../tests/integration/path_cluster.py)

服务目标地址转换通过源节点 Conntrack original/reply 元组和转换前后同序列号的 SYN 核对。跨节点故障只在新建目标 Pod 的专属宿主 veth 上挂载临时 netem qdisc，采集其丢弃计数，删除 qdisc 后重试。各采集位置可能受 GSO/GRO、采样、发送时机及挂点方向影响，事件条数不等于上网线的报文数。

## 实测与原始记录

2026 年 12 月 2 日 UTC，独立 Kubernetes v1.32.2 双节点集群运行在 Linux 7.0.0-38-generic。控制平面节点位于底层 `172.18.0.3`，工作节点为 `172.18.0.2`。客户端 Pod `10.244.0.2` 的宿主对端是 `vethb95c49ca`，服务端 `10.244.1.2` 对应 `veth5b18ada8`。两端均查到 bridge `cni0`，到远端 Pod 的路由选中 VXLAN 设备 `flannel.1`。这三个位置的 MTU 均为 1450，去远端节点的底层设备 `eth0` 为 1500。[拓扑、接口及路由](results/mvp/flannel/report.json) · [Flannel 节点公告](results/mvp/flannel/flannel.json)

| 流量 | 应用结果 | 客户端节点 / 服务端节点的匹配 TC 记录 |
|---|---|---:|
| 同节点 Pod IP | 成功 | 0 / 10 |
| 跨节点 Pod IP | 成功 | 30 / 30 |
| 关闭的监听端口 | 拒绝，目标 veth 观察到 RST | 0 / 2 |
| 跨节点目标 veth 注入故障 | 应用超时，qdisc 计数增加 3 | 9 / 9 |
| 撤销故障后再次连接 | 成功 | 30 / 30 |
| 通过 ClusterIP 跨节点 | 成功 | 20 / 30 |

主轮保存 200 条 TC 观测，33 条底层 UDP 8472、VNI 1 记录通过内层 TCP 地址、端口、序列号核对，其中客户端节点发往服务端节点 18 条，反向 15 条。源节点 Conntrack 记录客户端 `10.244.0.2:28776` 访问 `10.96.112.154:18180`，reply 源为 `10.244.1.2:18180`。转换前后的 SYN 均带序列号 3765797821。[TC 原始事件](results/mvp/flannel/events.jsonl) · [VXLAN 内外层头部字段](results/mvp/flannel/vxlan-outer.jsonl) · [Conntrack 原始输出](results/mvp/flannel/conntrack-raw.txt) · [结构化 NAT 事件](results/mvp/flannel/nat-event.json)

同一集群的第二轮使用另一个专用 namespace 检验任务历史。按 `run_id=sandbox-net-path-f92bef4f4b-client` 查询，删除 Pod 前后的 98 个证据 ID 相同，结果未截断。证据包括 TC、客户端任务结果、Conntrack。跨节点匹配标记为候选。该轮原始样本与主轮分别保存在各自目录；复现脚本直接在一次路径实验中启用 `--task-evidence`。两个实验命名空间、节点容器、专用 Docker bridge 和节点数据目录均已清理。[任务回溯](results/mvp/flannel/task-history/task-query.json) · [该轮路径报告](results/mvp/flannel/task-history/report.json) · [该轮原始 TC 事件](results/mvp/flannel/task-history/events.jsonl)
