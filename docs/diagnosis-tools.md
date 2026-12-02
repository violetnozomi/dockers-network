# 离线诊断与只读工具

在可访问证据服务的终端设置 `SANDBOX_NET_URL`、`SANDBOX_NET_READ_TOKEN` 和私有证书颁发机构文件 `SANDBOX_NET_CA`。本机回环演示可使用 HTTP。运行 ID 由任务入口生成；开始和结束时间使用 UTC，结束时刻排除在查询区间之外。

```sh
python3 -m controlplane.assistant "$RUN_ID" --start "$START" --end "$END"
```

默认直接查询任务诊断。结果给出原始观测、候选解释及其证据 ID、身份归因等级、缺失证据和检查建议。例如，任务进程实际收到连接拒绝和内核观察到握手重传是两种独立事实。对应来源的统计与身份覆盖决定可作多强的解释。[诊断接口](evidence-mvp.md)

需要模型参与时，配置 `SANDBOX_NET_MODEL_URL`（兼容聊天补全接口的基地址，通常以 `/v1` 结束）、`SANDBOX_NET_MODEL`、`SANDBOX_NET_MODEL_KEY`，私有模型可另设 `SANDBOX_NET_MODEL_CA`。用同一命令追加 `--with-model`。只有启用此选项，才向选定服务发送这个任务的候选解释和工具结果摘要。密钥从环境读取。

模型可调用 `task_timeline`、`task_connections`、`task_quality`，由程序固定 run ID、时间窗及条数。最多进行 5 轮，每次模型请求超时 6 秒。每次工具调用写审计行到标准错误。`finish` 只接受已有的候选名称和已返回的证据 ID；最终答复使用服务端的确定性事实和建议。模型不可用或返回无效引用时，命令返回规则诊断，并标记 `rules_fallback`。[工具入口](../controlplane/assistant.py) · [回环 HTTP 协议测试](../tests/controlplane/test_roundtrip.py)
