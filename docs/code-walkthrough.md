# 按一次采集的实际执行顺序读源码

本页保留第一阶段重传采集器的逐段讲解。当前多来源读取、连接代际和停采顺序见[代码架构](architecture.md)。

可以开两个编辑器窗口，一边看 `cmd/collector/main.go`，另一边跟进当前调用。下面沿一条实际握手重传的路径，讲清谁调用谁、哪些对象拥有资源，以及停止时由谁收尾。实验中的完整 JSON 可与代码逐字段对照。[真实的事件流](results/linux-7.0/target-events.jsonl)

## 1. 操作系统启动 main

**位置与调用**　Go 运行时进入 `cmd/collector/main.go` 的 `main()`，这个函数没有参数和返回值。进程的参数通过标准库 `flag` 读取，标准输出和标准错误由操作系统提供。[入口](../cmd/collector/main.go)

`var cfg collector.Config` 得到一个零初始化的结构体，类似 C++ 的 `Config cfg{}`。两个 `flag.IntVar` 将参数绑定到 `&cfg.Workers` 和 `&cfg.QueueSize`。`&` 取地址，后续 `flag.Parse()` 通过这些指针写入值。默认分别是 2 和 500。位置参数触发用法提示。命令行里的 `> events.jsonl` 由 shell 把标准输出重定向到文件，采集器只需要接收一个 `io.Writer`。

`signal.NotifyContext` 返回 `ctx` 和 `stop`。Go 中 `:=` 近似 C++ 的 `auto`，这里还能同时接收两个返回值。`context.Context` 封装取消通知，可以沿调用链传播。主函数将它和配置、两个输出端传给 `collector.Run`。另一条 goroutine 在首次取消后恢复默认信号处理，使下游迟迟不读取管道时仍能用第二次信号结束进程。主函数最后等这项清理完成，只有错误会带来非零退出码。

## 2. Run 检查配置并校准时钟

**位置与调用**　`main → collector.Run(ctx, cfg, output, logs) → event.BootEpoch()`。`Run` 返回 error，`BootEpoch` 返回 `(time.Time, error)`。`cfg` 按值传递。`io.Writer` 是只有写入方法的 Go 接口，实际对象可以是文件、管道或测试缓冲区。[初始化](../internal/collector/collector.go) · [时钟](../internal/event/decode.go)

`Run` 先拒绝非正的 worker 数和队列容量，然后取得节点主机名。这样无效配置在普通用户环境也能验证，还不会留下内核对象。`BootEpoch` 连续读取 `CLOCK_BOOTTIME → CLOCK_REALTIME → CLOCK_BOOTTIME`，用两次启动时钟的中点估计墙钟读数对应的启动时刻。函数检查每一次系统调用的 error，然后返回 UTC 形式的启动纪元。后续每条事件只需做一次加法。

内核时间包含系统挂起时间，使用同一基准才能跨挂起正确换算。在初始时间命名空间中运行，单次校准仍会受两次读数间调度及后续墙钟调整影响。精确到纳秒的输出格式仅表示分辨率。

## 3. 把 ELF 变成程序和 Map

**位置与调用**　`Run → rlimit.RemoveMemlock → bpf.LoadProbeObjects(&objects, nil)`。生成的加载入口接收输出对象的指针和可选加载参数，成功返回 nil。[Go 生成入口](../internal/bpf/probe_x86_bpfel.go) · [C 构建命令](../scripts/generate.sh)

编译时，`make generate` 启动 bpf2go，调用 Clang 生成含 BTF 的 ELF，生成 Go 类型及 `go:embed` 指令。运行时 `LoadProbe` 从嵌入的字节读取 `CollectionSpec`，`LoadAndAssign` 创建 Map，应用目标内核的 CO-RE 重定位，加载程序并通过内核验证器，最后把句柄填进 `objects`。`rlimit.RemoveMemlock` 处理仍使用锁页内存配额的内核，实际权限不足会返回错误。

`ProbeObjects` **嵌入**生成的程序、Map 和变量结构体，因此可以直接访问 `objects.TraceRetransmit`、`objects.Events`、`objects.Failures`。这种字段提升可类比 C++ 中通过成员复用已有对象；Go 的嵌入也能提升方法，并不建立 C++ 虚基类的继承层次。BPF Map 由内核管理，与 Go 进程内的 `map` 是两套独立机制。

加载成功后立即登记 `defer` 清理。`defer func() { err = errors.Join(err, objects.Close()) }()` 是一个捕获命名返回值的闭包，离开 `Run` 前执行。它实现了类似 C++ RAII 的“所有者退出就释放”，具体作用域是整个函数。把登记点放在成功获取句柄之后，后面的任一步失败也会关闭这些句柄。加载本身中途失败则由 Cilium 的临时 loader 回收。

## 4. 先建 Reader，再挂载 Tracepoint

**位置与调用**　`Run → perf.NewReader(objects.Events, 16*os.Getpagesize()) → link.Tracepoint("tcp", "tcp_retransmit_skb", objects.TraceRetransmit, nil)`。前者返回 Reader，后者返回 Link，两者都可能返回错误。[初始化顺序](../internal/collector/collector.go)

Map 创建成功时，其 CPU 槽位还需要填入有效的 perf 事件。Reader 为在线 CPU 创建并映射内核缓冲区，将对应句柄登记到 Map 中。等这步成功后，Link 才把程序接到真正的内核事件上。这样即便 worker 还未开始调度，初始事件也已经有环可写。

创建 Reader 失败，已有 BPF 对象由 defer 清理。挂载失败，调用者立即关闭 Reader，再离开函数释放对象。挂载成功，stderr 写出 `ready`，`Run` 把 Reader 和 Link 的关闭职责交给 `collect`。没有将 Map 固定到文件系统。

## 5. 启动一个读取者和若干处理者

**位置与调用**　`Run → collect(ctx, cfg, reader, hook, decoder, output)`，返回 `(Stats, error)`。`Decoder{Node: node, BootEpoch: epoch}` 是构造一个具体值的结构体字面量，这个程序不需要额外的工厂。[并发实现](../internal/collector/reader.go)

`make(chan []byte, cfg.QueueSize)` 分配有容量上限的 channel。通道元素 `[]byte` 是 slice，可把它理解为含指针、长度、容量的连续内存视图。与 C++ 的 vector 对象不同，复制 slice 会共享底层数组。`perf.Reader.Read` 每次创建独立的 Record，因此把这一条的 RawSample 交给另一条 goroutine 是安全的。如果改成对同一个 Record 调用 `ReadInto`，下一次读取可能覆盖 worker 尚未解析的字节。

`workers.Add(1)` 在 `go func()` 之前登记任务，函数入口用 `defer workers.Done()` 保证退出时扣减。goroutine 由 Go 运行时调度到操作系统线程，两个 worker 无需对应两条固定内核线程。`for sample := range queue` 在暂时空队列上等待，在“通道已关闭且已排空”时结束。这让停止信号和队列末尾具有不同的含义。

这里的 `recordReader` 接口只要求 `Read` 和 `Close` 两个方法。Go 用方法集合判断是否实现接口，无须像 C++ 那样显式继承抽象基类。生产环境传 `*perf.Reader`，单测传一个可以人为阻塞和唤醒的读取器，两者走同一条采集路径。

## 6. 一次 TCP 重传进入 C 探针

**位置与调用**　协议栈触发 `trace_retransmit(void *ctx)`，参数是跟踪点上下文，返回整数 0。成功路径经 `submit(ctx, &event)` 输出记录，内核消费程序返回值后继续自己的 TCP 流程。[内核探针](../internal/bpf/c/tcpretrans.bpf.c)

1. `SEC("tracepoint/tcp/tcp_retransmit_skb")` 把函数放进相应的 ELF 节，`SEC(".maps")` 放置 Map 的 BTF 描述。`__uint` / `__type` 写入 Map 类型信息，真正的 Map 在加载期间创建。函数入口建立清零的栈记录并取启动时钟。
2. `bpf_core_type_exists` 根据目标内核的 BTF 选上下文。`READ_CONTEXT` 用有类型的指针读取 sk、skb、state、两个端口。`BPF_CORE_READ_INTO` 的最后一步会调用有受控读取语义的 helper，检查返回值能发现失败。把探针当普通 C 指针程序来写，可能在加载时被验证器拒绝；这次实验就暴露了这个差别。
3. socket 的 `skc_family` 决定读哪种地址。IPv4 从 `skc_rcv_saddr/skc_daddr` 各取 4 字节。IPv6 传 `&event.src_addr` 和 `&event.dst_addr`，令宏读满 16 字节。源端口和目的端口直接沿用上下文中已经转换的主机值。
4. `skb->cb` 是 TCP 使用的控制缓冲。计算其地址，并按 `tcp_skb_cb` 解释。`bpf_core_field_size` 决定读取旧内核的 1 字节或新内核的 2 字节。新内核还可保留精确拥塞通知的 AE 位。失败统一进入 `read_error`，避免把字段读取失败表示成正常的零值。
5. `submit` 调用 `bpf_perf_event_output`，`BPF_F_CURRENT_CPU` 选择当前 CPU 槽位。辅助函数返回负数时递增相应的逐 CPU 计数。`__noinline` 同时让记录类型出现在函数 BTF 中，生成工具可以从实际 C 布局提取类型。`_Static_assert` 在编译时核对大小。

## 7. Reader 从 perf 环取记录并投递

**位置与调用**　读取 goroutine 调用 `readEvents(reader, queue, &stats)`。它拥有队列的唯一发送端，返回 nil 或读错误。`reader.Read()` 可能一直等待，也可能得到丢失通知。[读取循环](../internal/collector/reader.go)

Cilium 已解析 perf 头部。`LostSamples > 0` 是一条内核丢失通知，只更新 `perf_lost_samples`。拿到原始样本，先增加 `read_samples`，再尝试 `select`。发送分支立即可用时进队列，不能立即发送时执行 `default`，累加 `queue_drops`。如果此处阻塞等待，一个慢输出端可能让读者长期停止读取内核环。代价是当前实现明确允许丢弃，并将发生位置报告出来。

对使用 C++ 的读者，channel 提供同步和所有权交接，`select` 可在多个通信事件之间等待。这里带 default 是一次非阻塞尝试；协调者不带 default 的 select 则负责等待“取消、读取结束、输出故障”三种事件之一。

## 8. Worker 解码并写出一行 JSON

**位置与调用**　worker 用 `decoder.Decode(sample)` 得到 `(Event, error)`，随后调用 `encoder.Encode(item)`。方法接收者 `(d Decoder)` 相当于显式指定 C++ 成员函数所作用的对象，这里按值接收只读校准信息。[字节解码](../internal/event/decode.go) · [状态和标志](../internal/event/event.go)

`binary.Decode` 按小端把样本前部解码到生成类型。IPv4 用 `netip.AddrFrom4`，IPv6 用 `AddrFrom16`，地址按网络序字节原样传入。`classify` 用状态枚举做索引，未知数值随 `UNKNOWN(n)` 保留。`flags` 逐位检查，空标志输出 JSON 空数组。时间用 `BootEpoch.Add(time.Duration(wire.BootNs)).UTC()` 计算，同时保存原数值。`Event` 字段旁的 Go 结构体标签决定 JSON 键名。

多个 worker 可以同时解码。它们共用一个 JSON Encoder，在同一把 `sync.Mutex` 内写出整个对象与换行。吞吐受到单个输出设备的限制，队列容量不会随写入速度降低而无限增长。首次写入出错，worker 保存错误并关闭 `outputFailed` 通知协调者。后续已解码的积压样本累计为输出失败。`sync/atomic.Uint64` 使各 worker 的解码失败、输出完成和输出失败计数可以安全相加，含义类似 C++ 的 `std::atomic<uint64_t>`。Reader 独占的计数只由它更新。

## 9. 停止、排空与资源回收

**位置与调用**　`collect` 的 select 收到信号、读端终止或输出端故障，依次调用 `hook.Close()` 和 `reader.Close()`。前者停止继续触发探针，后者唤醒正等在 epoll 上的读取者。等 `<-readerDone` 确认生产者退出，再 `workers.Wait()` 等队列排空。WaitGroup 在这里相当于等待一组任务全部完成的同步点。[采集协调者](../internal/collector/reader.go)

`readEvents` 已用 `defer close(queue)` 将关闭权留给唯一生产者。读取 goroutine 写好 `readErr` 后才关闭 `readerDone`，协调者收到关闭通知后读该值。由此避免多个 worker 争相关闭队列、生产者向已关闭通道发送、或停止时把缓冲中的已读事件直接丢掉。

`Run` 此时仍拥有计数 Map。`sumPerCPU` 用 `Lookup` 读出一个 Go slice，累加各 CPU 的数值，再输出 stderr 统计。最后触发对象的 defer。`errors.Join` 同时保留采集、卸载以及输出期间发生的错误。终止时点、内核剩余样本和输出管道堵塞的约定见[架构说明](architecture.md)。

## 10. 用一个故障回到源码

先看 `TestOverloadAndDrain`。测试让首条记录停在受控 writer，第二条占满容量为 1 的队列，第三条必走队列满分支。再向 Reader 输入一条含 5 的丢失通知。取消后先确认 Reader 已关闭，然后允许写入，断言最终输出 2、队列丢弃 1、perf 报告 5。测试反映的三类数字可逐条推导。`TestWorkersJSONAndReadFailure` 用 Go `map[uint64]bool` 记录已见时间戳，类似 C++ 的 unordered_map，能查出多 worker 下的重复、丢失和 JSON 行交错。[并发测试](../internal/collector/collector_test.go)

再看集成实验 C。客户端先建连并报告 connected，父进程才设置丢包规则、允许发送正文。只有采集器输出匹配两端地址、端口、ESTABLISHED 和 ACK 的事件，脚本才撤销丢包。这条链路把命令行、真实协议栈、C、perf、Go 和输出文件连在一起。最后把[真实事件](results/linux-7.0/target-events.jsonl)中的五元组与[独立记录的实验端点](results/linux-7.0/report.json)核对。[实验驱动](../tests/integration/lab.py) · [TCP 两端](../tests/integration/traffic.py)
