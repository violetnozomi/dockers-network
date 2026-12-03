# 任务证据服务

服务把节点事件、任务探测、Pod 快照和监视覆盖写入同一个 SQLite 数据库。删除 Pod 后仍能用原任务 ID 和时间区间查询。HTTP API 使用 v1，SQLite 文件格式使用独立的版本号。没有模型密钥时，诊断直接使用规则。[服务入口](../controlplane/server.py) · [存储](../controlplane/store.py) · [历史查询](../controlplane/evidence_query.py) · [规则](../controlplane/diagnosis.py)

## 启动和查询

本机运行需要 Python 3.10 或更高版本及标准库 SQLite 模块。第一条命令在前台运行。第二组命令在另一个终端执行。

~~~sh
mkdir -p artifacts/local-evidence
python3 -m controlplane.server --db artifacts/local-evidence/evidence.sqlite
~~~

~~~sh
curl --fail --silent http://127.0.0.1:8080/healthz
curl --fail --silent http://127.0.0.1:8080/v1/tasks
~~~

集群使用单副本 Deployment、集群内部的 HTTPS Service 和持久卷。服务端从环境读取不同的写入令牌 SANDBOX_NET_INGEST_TOKEN 和读取令牌 SANDBOX_NET_READ_TOKEN，客户端以 HTTP Bearer 令牌访问对应接口。监听非回环地址时必须同时配置两种令牌与 TLS 证书。实验任务 Pod 通过标准输出返回探测结果，持有写入凭证的任务运行器核对 UID 与 run ID 后代为提交。节点采集器、元数据监视器和任务运行器均属于可信写入方。读取令牌的访问范围是该实验库中的任务。[部署清单](../deploy/) · [集群实验入口](../scripts/cluster_lab.py) · [任务运行器](../scripts/task.py)

已设置服务地址、读取令牌和 CA（验证服务证书的证书颁发机构）时，下面的命令查询一个任务。将变量换为同一次实验记录中的值。代码中的 start 和 end 采用带时区的 RFC 3339 时间，推荐 UTC 的 Z 写法。查询区间包含起点，排除终点。

~~~sh
curl --fail --silent --cacert "$SANDBOX_NET_CA" \
  -H "Authorization: Bearer $SANDBOX_NET_READ_TOKEN" \
  --get "$SANDBOX_NET_URL/v1/tasks/$RUN_ID/diagnosis" \
  --data-urlencode "start=$START" --data-urlencode "end=$END" \
  --data-urlencode "limit=100" | python3 -m json.tool
~~~

| 接口 | 请求与主要返回字段 |
|---|---|
| POST /v1/events | 每次写入一个观测。event_id 相同且 JSON 内容相同返回 200，新建返回 201，同 ID 内容冲突返回 409。原始对象可从时间线读回。 |
| POST /v1/pods | 每次写入一个 Pod 快照。uid、namespace、name、node、ips、container_ids、run_id、host_network、observed_at、resource_version、action 构成输入。待调度 Pod 的 node 可为空。action 为 ADDED、MODIFIED、DELETED 或 SYNC。 |
| POST /v1/coverage | source 为 kubernetes/watch，namespace 为监视范围（全局用 *），status 为 ready 或 gap，observed_at 为观察时间，reason 可选。即使状态持续为 ready，也需按监视频率提交心跳。 |
| GET /v1/tasks | tasks 列出观测活动与查询时间相交的 run_id、first_seen、last_seen。 |
| GET /v1/tasks/{run_id}/timeline | events 提供 event_id、raw 和 attribution，unassigned 列出在相关端点发现但归属不确定的事件。pods 提供含 UID、容器 ID、action、valid_from 和 valid_until 的历史。 |
| GET /v1/tasks/{run_id}/connections | connections 列出节点、boot ID、连接标识、端点、具体状态和证据 ID。sampled_paths 提供有限的接口观测点。nat_paths 给出连接跟踪快照与转换前后报文的候选关系。 |
| GET /v1/tasks/{run_id}/quality | quality 含各级身份数量、metadata_coverage 的窗口缺口、collector_samples 的原始计数、collector_coverage 的节点与启动实例区间覆盖、跨时钟误差界限和未归属事件。 |
| GET /v1/tasks/{run_id}/diagnosis | facts、candidates、checks、missing_evidence、unverified_causes、quality、connections、sampled_paths、nat_paths 共同给出当前结论及依据。 |
| GET /healthz | 返回服务存活状态。 |

所有任务读取接口允许 start、end、limit。默认时间窗为最近 24 小时，一次查询至多 24 小时。limit 默认为 100，最大为 200。UTC 精度保留至纳秒；同一节点、同一启动实例内按 boot_timestamp_ns 恢复观察顺序。不同节点的先后受时钟校准影响。顶层 truncated 表示达到事件、快照、观测点、查询字节或质量记录上限，进一步查询时缩小时间范围。未知任务返回 404，已知任务的空窗口有正常的空结果和缺失证据说明。

## v1 事件和身份

事件公用 event_id、event_type、timestamp、node、source。内核、TC（流量控制）、Conntrack（连接跟踪）事件携带 boot_id、boot_timestamp_ns 和 TCP 端点。所有对象可声明 api_version 为 v1。每个请求体上限为 24 KiB。原采集器保留公共 JSON 语义，转发器补稳定的重试 ID。[节点转发器](../controlplane/shipper.py) · [生命周期事件字段](lifecycle.md)

| event_type | 可核查的证据 |
|---|---|
| tcp_state_change、tcp_retransmit | socket 本地和远端端点、状态、角色、观测时间。只有 connection_id_source 为 socket_generation 的 ID 可在同 node、boot_id 内归组。没有代际的每条观察单列。 |
| task_probe | 可信任务运行器报告 run_id、pod_uid、outcome，可带目的端点和错误详情。started、finished、success、refused、timeout、dns_error、route_error、error 表达一次实际操作的结果。 |
| pod_netns_binding | source 为 cri/netns。任务运行器在同一沙箱前后核对容器运行时接口（CRI）报告的 sandbox ID、UID、PID、进程启动时刻及网络命名空间；写入 node、boot_id、netns_inode 和有限的 [timestamp, valid_until) 区间，最长一小时。 |
| packet_observation | TC 样本记录方向、接口、五元组、seq/ack、TCP 标志和长度。接口网络命名空间用 interface_netns 表示。 |
| conntrack_observation | source 为 netfilter/conntrack_get。查询发生时记录 observer_netns 和内核返回的 original、reply。服务校验顶层原始 TCP 端点及 translated 与二者的对应关系。事实仅适用本次读取的节点、命名空间及时刻。 |
| lab_fault_observation | 可信实验工具提交 lab/tc-netem 收据，给出源任务 UID、目标 Pod UID、目的 IP/端口、网络命名空间、出方向接口、flower 过滤器及 netem 队列的计数前后值和移除状态。可在与实际测量时段相交的窗口查询。 |
| collector_quality | stats 保留采集源及传输环节的计数。时间窗内的节点样本及覆盖此窗口的已完成会话均可出现，scope 为 node_boot。运行期间还没有最终内核计数时，质量标记为不完整。 |

历史归属使用每个 Pod UID 的快照观察时刻，区间截止于下一条同 UID 快照。乱序写入会在事务中切分既有区间。删除产生历史墓碑。resourceVersion 作为不透明标识，重试同一 Watch 更新不会重新打开区间。relist 的 SYNC 只从实际观察时刻开始生效。标签变更、同一 run_id 复用、同 IP 重叠、共享宿主网络及同时刻的冲突更新会保留原始证据，并暴露相应的不确定性。

| attribution.level | 含义 |
|---|---|
| task_reported、binding_record、experiment_record | 受信任运行器提交的任务结果、沙箱绑定收据、具名实验队列计数。可在 timeline 找到原始输入。 |
| confirmed | socket 的 node、boot_id、netns_inode 与单一 CRI 绑定相合，保守时钟区间完整落在绑定、Pod 身份和监视覆盖内。确认粒度为 Pod 沙箱；同一 Pod 的多个容器共享网络命名空间。 |
| ip_time_candidate | socket 本地地址或实际观测到的包端点与同节点历史 Pod IP 和时间相合，保留端点方向、UID 及快照版本。包的源和目的端点分别检查，Conntrack 查 original 源端点。 |
| unknown、ambiguous | 缺少完整窗口、跨越 Pod 或绑定边界、主机网络共享、节点时钟分歧或多个 UID/绑定竞争。诊断以这些事件的 ID 和原因说明缺口。 |

默认节点时钟误差界限为正负一秒，可通过 --clock-skew-ms 设置。服务还检查同一 boot 的 UTC 与启动时钟差值是否明显变化。短任务恰好发生在心跳、身份或绑定边界时，可信任务探测仍可作为直接证据，socket 归属可能保持不确定。监视心跳默认 90 秒后失效，可通过 --watch-ttl-seconds 设置。监视中断期间生成的数据会留在库中；已有端点的未归属样本能在 unassigned 中读到。尚无任何任务或地址线索的节点事件不会出现在某个任务的查询结果中。

## 阅读诊断

connection_refused 必须引用运行器收到的连接拒绝。probe_timeout 仅说明操作超过其截止时间。handshake_retransmission 和 established_retransmission 根据内核报告的 TCP 状态给出对应观察。单次 CLOSE、缺少重传或某个采样点缺失都不能判定健康、策略丢弃或丢包位置。解析错误及不可达错误限于任务实际收到的结果。candidates 的 direct、candidate、unknown 对应该观察的证据等级。全窗口结论的 assessment_confidence 在采集不完整、只有候选归属或缺少对端证据时为 limited；完全没有任务事实时为 unknown。进一步查因需查看 checks 和 missing_evidence。实验队列收据引用实际测量时段的计数增量，其范围限指定目标和队列。

sampled_paths 按有方向的 TCP 五元组、序号、确认号、标志及 TCP 数据长度查找短窗口内的观测点。接口总长度可随链路层变化。重传可能复用签名，分片及网卡的分段/合并可能改变可见形态。路径结果标为 candidate，并给出 anchor_id、points 和时间容差。地址转换前后的签名不同，需要以原始 Conntrack 记录与两侧观测交叉核对。[真实 kind 路径记录](results/mvp/kind-path/report.json) · [原始 Conntrack 输出](results/mvp/kind-path/conntrack-raw.txt)

## 存储、容量和复现

单进程、多请求线程连接同一个 SQLite WAL（预写日志）库。写入使用 BEGIN IMMEDIATE，客户端收到成功响应时事务已提交。HTTP 同时处理至多 16 个请求，套接字超时 10 秒。查询使用单一读事务，限制快照、候选事件、输出字节及 SQL 执行时间。达到查询工作时限或数据库忙、已满时返回 503。读者可缩小时间窗，写入方可用相同 event_id 重试。节点转发器对内核、用户态队列和 HTTP 未确认量分别计数；这些量可能重叠。

默认保留七天，按观测 UTC 清理，启动时和运行期间每分钟执行。超过保留期或比服务器提前超过五分钟的新输入会被拒绝。已结束的身份区间和旧任务结果会清理；有近期监视覆盖的活动 Pod 可以保留一条跨保留边界的快照。每个已知任务保存最近一次规则诊断，后续查询根据当时的数据重算。数据库默认页数上限相当于 512 MiB，实验部署指定 128 MiB。WAL、共享内存文件和文件系统开销另计，持久卷需要相应空间；清理会将页交给 SQLite 复用。文件格式 v2 会在一个事务中为实验 v1 旧库补全任务 UID 和节点会话时间，失败时回滚。[数据库实现与升级](../controlplane/store.py)

~~~sh
python3 -m unittest discover -s tests/controlplane -p 'test_evidence*.py' -v
python3 tests/controlplane/bench_evidence.py --trials 3 --writers 4 --events 200
~~~

证据层 25 项测试覆盖乱序历史、同名重建与地址复用、节点和命名空间区分、CRI 绑定及冲突、时钟边界、监视缺口、跨节点 TC 签名、Conntrack 元组、旧库原位升级、保留边界上的冲突墓碑、实验队列收据、写入重试、查询裁剪与 HTTP 读写分权。连接拒绝用例另在主机回环接口上绑定一个未监听 TCP 端口，实际取得 ConnectionRefusedError，再核对 Pod 删除后的诊断记录。其余身份和节点样本使用合成输入。[证据层测试](../tests/controlplane/test_evidence.py)

2026-12-02 UTC 在 Linux 7.0.0-38、Python 3.13.12、SQLite 3.51.1 上运行三轮本机回环 HTTP 实验。每轮用四个客户端同时写入 200 条不同的合成任务事件，再原样重放 200 条。每轮最终均保留 200 行。新写入吞吐为 742–817 请求/秒，重复投递为 2240–2462 请求/秒；两阶段服务器 CPU 时间分别为 0.157–0.173 秒和 0.132–0.140 秒，进程峰值常驻内存为 19.8–20.2 MiB。以上范围限此主机的小批量明文 HTTP 与新建数据库；TLS、集群存储、探针开销需要分别测量。[原始三轮数据](results/mvp/evidence-wal-benchmark.json) · [基准脚本](../tests/controlplane/bench_evidence.py)


`nat_paths[].matches` 按方向列出 TCP 序号、确认号、标志及数据长度。`original_side_ids` 和 `translated_side_ids` 引用 `points` 里的真实接口记录。`snapshot_id` 可在同一任务时间线查到原始 original/reply 元组。快照时间半径为 5 秒加节点时钟误差，配对误差为两倍节点误差、最少 1 毫秒。所有查找均裁剪到任务窗口。内核快照只描述该次 GET 所见的映射，`candidate` 表示找到可核对的报文。`ambiguous` 列出冲突或截断等原因，`incomplete` 表示缺少配对。各接口的多次观测和重传不会被折算成唯一的包数。[地址转换查询实录](results/release/dnat/task-query.json)

`collector_coverage[].covered_ns` 计算记录区间并集与查询窗口的交集。每个节点、启动实例独立给出 `complete`、`partial` 或 `unknown`，并列出最多 16 个缺口。覆盖状态说明采集会话的时间范围，丢失和未确认计数另列。只有时点心跳、时钟冲突或仅局部覆盖时，规则在缺失证据中给出 `collector_window_incomplete`。[实际窗口对照](results/release/quality-window.json)
