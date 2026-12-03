# Kubernetes 部署与任务实验

这个实验创建独立的双节点 kind 集群。一个任务命令生成唯一的 `sandbox-net/run-id`，将固定程序放入任务 Pod；另一个 Pod 提供 DNS 名称固定的测试服务。可信的本地执行器读取任务输出、对照 Kubernetes 返回的 Pod UID 和节点后投递证据，随后按 UID 前置条件删除任务 Pod。删除前后的诊断使用同一 UTC 区间。

## 环境和构建

需要 Linux amd64、可用的 Docker、Python 3.10+、Go 1.23+、OpenSSL、kind v0.27.0 和官方 linux/amd64 kubectl v1.32.2。节点要能读 `/sys/kernel/btf/vmlinux`、tracefs 的 `sock/inet_sock_set_state` 与 `tcp/tcp_retransmit_skb`，并允许特权采集。集群依赖 kind 版 Kubernetes v1.32.2、该节点镜像内的 kindnet 和本地卷制备程序。本次实测为 containerd 2.0.2、Linux 7.0.0-38、IPv4、PTP 虚拟网卡和 1500 字节 MTU。上游发布页提供对应镜像摘要和工具下载。[kind 版本与节点镜像](https://github.com/kubernetes-sigs/kind/releases/tag/v0.27.0) · [kubectl 下载与检查](https://kubernetes.io/docs/tasks/tools/install-kubectl-linux/)

```bash
python3 scripts/cluster_lab.py build
lab_dir="$(mktemp -d)/run"
python3 scripts/cluster_lab.py demo --state "$lab_dir"
```

构建命令从当前源码编译 `sandbox-net`、`path-observer`，校验 kubectl 的 SHA-256，再把这三份二进制和 Python 源码装入指定摘要的 Python 3.12 镜像。镜像内没有额外的 pip 依赖。`demo` 使用私有 kubeconfig 和新建的随机集群名，执行正常任务、拒绝和握手超时，完成后删除集群。本地 `runs/` 保存每个任务的原始回执和查询结果。kind 默认会在 Docker 数据分区保存并解压节点镜像、系统 Pod 和任务镜像，需要为两节点预留数 GiB 空间，且满足 kubelet 的磁盘可用率要求。若 Docker 根分区可用比例很低而另有足够空间，可给 `up` 或 `demo` 加 `--node-storage /已有的专用临时文件系统`。脚本在该文件系统下新建带本次集群名的目录，复制节点镜像预装的 containerd 数据，给这两个实验节点设置 250 MiB 的磁盘硬驱逐阈值，并在销毁时核对所有者标记后清理。

## 分步复现

```bash
lab_dir="$(mktemp -d)/run"
python3 scripts/cluster_lab.py up --state "$lab_dir"
python3 scripts/task.py demo --state "$lab_dir"
python3 scripts/task.py run --mode refused --target pod --placement same --bind-netns --state "$lab_dir"
# 将下面的参数换成 run 输出中的真实 run_id。
python3 scripts/task.py query --run-id 'run-0123456789abcdef0123456789abcdef' --state "$lab_dir"
python3 scripts/task_watch_gap.py --state "$lab_dir"
python3 scripts/task_reuse.py --state "$lab_dir"
python3 scripts/cluster_lab.py down --state "$lab_dir"
```

`run` 支持 `tcp`、`http`、`dns`、`refused` 和 `timeout`。`--target service` 选择测试 Service 的 ClusterIP，`--target pod` 通过同 namespace 的 headless Service 解析实际测试 Pod IP。服务开放 18080，18081 用于测试连接拒绝。`--placement same|cross` 相对于固定在 worker 上的服务选择客户端节点。`timeout` 固定访问该服务 Pod 的 18080，执行前后检查 CRI（容器运行时接口）的 sandbox UID、PID、进程启动时间、节点启动 ID 和网络命名空间 inode。

超时实验通过只读核验后的命名空间文件描述符进入一次性客户端 Pod，在 `eth0` 创建独占队列。`flower` 过滤器仅将发往测试 Pod 的 IPv4/TCP 18080 流量导入 `netem loss 100%`。其余流量走普通队列。执行器记录活动区间、过滤条件、实际丢弃计数和撤销后的队列状态。丢包注入由拥有本机 Docker 权限的实验操作者运行；任务容器以非 root 启动，去除全部 Linux capabilities，只读根文件系统，没有 Kubernetes 令牌、证据服务令牌或节点文件挂载。

`task_watch_gap.py` 缩容本实验的单个 watcher，在停机期间放行一个已有 Pod，再删除并同名重建。恢复 watcher 后检查旧 UID 的补记删除、新 UID 的同步记录以及真实内核事件的 `metadata_gap`。`task_reuse.py` 适用于 kindnet 默认的 IPv4 host-local 地址分配器。它在另一个自动生成的 namespace 中运行最多 260 个短任务，并行度最多 8，让地址池自行轮转；它只读地址分配记录。这项测试需要独占该实验 worker 的新 Pod 分配。两项试验均自行清理所建资源。

## 身份、持久化和访问

- `sandbox-net-system` 运行一个 SQLite 证据服务、一个 watcher 以及节点 DaemonSet。服务和 watcher 分别使用自己的持久卷。服务只监听集群内部 HTTPS 8443，API 读写令牌分开，证书和令牌在每次部署时生成。执行器通过仅绑定 `127.0.0.1` 的临时端口转发访问，校验证书。实验自签名证书有效期为 7 天。
- watcher 的 ServiceAccount 只有生成的任务 namespace 内 Pod 的 `list`、`watch` 权限。通过挂载的 kubeconfig 使用自动轮换的投影 tokenFile 和集群 CA。每次完整分页 LIST 核对所有页的同一 `resourceVersion`，成功后记 SYNC，并为此前活动、此次缺席的 UID 补 DELETED。随后从该资源版本 WATCH，每次只在投递完成后推进；BOOKMARK 只推进版本。正常服务端 12 秒超时续接原游标，提前 EOF、410 或投递失败触发 gap 和重新列表。心跳过期也会失去覆盖。删除回执记录发现时间；间断期间的真实删除时刻仍存在不确定性。[Kubernetes API 的版本、分页与 watch](https://kubernetes.io/docs/reference/using-api/api-concepts/)
- SQLite 检查点在同一事务内保存活动 UID 和单个未确认快照，重启会复用原时间戳投递，再完成全量对账。证据服务保留 Pod 历史，字段包括 node、hostNetwork、全部 Pod IP、init/普通/临时容器的运行时 ID 和任务标签。只依赖地址及时间的匹配保留候选等级。短期 CRI 绑定仅覆盖两次确认间的稳定窗口，时间误差默认向前后各扩 1 秒。
- 节点采集器需要读取节点 tracepoint、perf 和 BTF，部署使用 privileged，关闭 ServiceAccount 自动挂载。Downward API 提供 `NODE_NAME`。DaemonSet 的 `sandbox-net/observe=true` 只选择显式指定的节点。本实验中两个 kind 节点共用宿主内核和全局 tracepoint，所以只给 worker 贴标签，避免同一内核事件重复。不同独立内核的实际节点可逐台选择。采集器代表所在观测节点，跨逻辑节点的 socket 归属根据能够核对的证据决定。
- 本实验网络插件为 kindnet。任务适配器的允许清单和权限限制由代码、Pod 安全设置实现。此环境未验证 Kubernetes NetworkPolicy 的强制隔离。若改用其他集群，需另行审查已有网络插件、策略能力、动态卷、RBAC、证书与观测节点；本项目的自动化只操作自己创建且校验过的 kind 集群。[Kubernetes NetworkPolicy](https://kubernetes.io/docs/concepts/services-networking/network-policies/)

## 常驻与按需操作

`cluster_lab.py up --ports 80,443,8080,18080,18081 --service-port 8080` 在创建私有集群时写入 `sandbox-settings` ConfigMap。集合至少包含一个有效 TCP 端口，不能包含证据服务使用的端口。单独部署时设置同名 ConfigMap 中的 `tcp-ports` 键并让 DaemonSet 重新创建 Pod，新进程才会读取新值。现有部署中 Service 和后端都使用 8443。如更改传输端口，应为这条链路统一预留专用端口。可选实验 Service 把额外端口转发给原 TCP/18080 后端。

| 操作 | 对象与结果 |
|---|---|
| `task.py collector --state DIR` | 查看常驻采集器的已配置端口和 DaemonSet 就绪数。 |
| `task.py run --state DIR --mode http --target service --placement same --port 8080 --seconds 5` | 在任务真正发请求前挂载观察器，同时保存连接、接口记录和可读到的连接跟踪快照。集成任务允许 1–20 秒。 |
| `task.py observe --state DIR --run-id RUN --pod-uid UID --endpoint IP:PORT --seconds 10` | 观察已有运行中任务的未来报文。接受 IPv4 或括号包裹的 IPv6 地址，限时 1–120 秒，拒绝已删除、身份改变或共享宿主网络的 Pod。 |
| `task.py query --state DIR --run-id RUN` | 从证据库读取历史诊断。本地有任务记录时采用原窗口，也可指定两个 UTC 边界。任务 Pod 可以已删除。 |

实时入口仅对通过私有 kubeconfig、集群 UID 和命名空间 UID 校验的本项目 kind 实验开放。助手采用只读根文件系统、独立 PID 空间、Docker 默认安全过滤和 `no-new-privileges`。它只挂入一个已核实的网络命名空间文件，为进入该空间、TCX 和 perf 读取显式保留 SYS_ADMIN、NET_ADMIN、BPF、PERFMON 四项能力。助手不携带 Kubernetes 或证据服务令牌，操作者在助手退出后负责上报。路径探针仅观察包头，结束时释放自己创建的链接。可选的受控故障由独立实验脚本实施。[操作实现](../scripts/task_observe.py)

## 排查

使用私有 kubeconfig 可查看 `sandbox-net-system` 的 Pod、`deployment/pod-watcher` 日志、`daemonset/node-collector` 日志及 PVC 状态。`node-collector` 的 `ready` 表示探针已挂载。若任务正常但证据报告缺少质量样本，先核对查询区间、15 秒量级的采样节奏以及退出统计。若 watcher 未就绪，查看系统 namespace 的 `pod-watch-client` 挂载、任务 namespace 的 RoleBinding 和服务 TLS；watcher 就绪文件只在已确认完整列表后建立。若出现 `Pending` 和磁盘压力，检查 Docker 分区可用空间与 StorageClass。

本次双节点实验给出了可核对的原始 UID、时间范围、直接探测、内核事件与故障队列收据。[实测结果](results/mvp/kubernetes/summary.json) · [握手超时任务](results/mvp/kubernetes/timeout.json) · [watch 中断](results/mvp/kubernetes/watch-gap.json) · [真实 IP 复用](results/mvp/kubernetes/ip-reuse.json)
