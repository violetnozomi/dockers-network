package collector

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/perf"
	"github.com/cilium/ebpf/rlimit"
	"sandbox-net/internal/bpf"
	"sandbox-net/internal/event"
)

type Config struct {
	Workers   int
	QueueSize int
}

func Run(ctx context.Context, cfg Config, output, logs io.Writer) (err error) {
	if cfg.Workers < 1 || cfg.QueueSize < 1 {
		return errors.New("workers and queue-size must be positive")
	}
	node, err := os.Hostname()
	if err != nil {
		return err
	}
	epoch, err := event.BootEpoch()
	if err != nil {
		return fmt.Errorf("calibrate boot clock: %w", err)
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		return fmt.Errorf("prepare BPF memory accounting: %w", err)
	}
	var objects bpf.ProbeObjects
	if err := bpf.LoadProbeObjects(&objects, nil); err != nil {
		return fmt.Errorf("load BPF objects: %w", err)
	}
	defer func() { err = errors.Join(err, objects.Close()) }()

	reader, err := perf.NewReader(objects.Events, 16*os.Getpagesize())
	if err != nil {
		return fmt.Errorf("create perf reader: %w", err)
	}
	hook, err := link.Tracepoint("tcp", "tcp_retransmit_skb", objects.TraceRetransmit, nil)
	if err != nil {
		return errors.Join(fmt.Errorf("attach tcp_retransmit_skb: %w", err), reader.Close())
	}
	fmt.Fprintln(logs, "ready")
	stats, runErr := collect(ctx, cfg, reader, hook, event.Decoder{Node: node, BootEpoch: epoch}, output)
	// 必须在释放 Map 之前读。读取失败时保留 null，避免误报零丢失。
	var helperErr, fieldErr error
	stats.HelperFailures, helperErr = sumPerCPU(objects.Failures, 0)
	stats.FieldFailures, fieldErr = sumPerCPU(objects.Failures, 1)
	fmt.Fprint(logs, "stats ")
	logErr := json.NewEncoder(logs).Encode(stats)
	return errors.Join(runErr, helperErr, fieldErr, logErr)
}

func sumPerCPU(counters *ebpf.Map, key uint32) (*uint64, error) {
	var counts []uint64
	if err := counters.Lookup(key, &counts); err != nil {
		return nil, fmt.Errorf("read per-CPU counter %d: %w", key, err)
	}
	var total uint64
	for _, count := range counts {
		total += count
	}
	return &total, nil
}
