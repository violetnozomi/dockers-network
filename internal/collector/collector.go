package collector

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"strings"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/perf"
	"github.com/cilium/ebpf/rlimit"
	"golang.org/x/sys/unix"
	"sandbox-net/internal/bpf"
	"sandbox-net/internal/event"
)

type Config struct {
	Workers            int
	QueueSize          int
	Lifecycle          bool
	ConnectionCapacity uint
	ConnectionTTL      time.Duration
}

func nodeName() (string, error) {
	if node := strings.TrimSpace(os.Getenv("NODE_NAME")); node != "" {
		return node, nil
	}
	return os.Hostname()
}

func kernelUUID(name string) (string, error) {
	raw, err := os.ReadFile("/proc/sys/kernel/random/" + name)
	if err != nil {
		return "", err
	}
	id := strings.TrimSpace(string(raw))
	if len(id) != 36 {
		return "", fmt.Errorf("invalid kernel %s", name)
	}
	return id, nil
}

type probe struct{ source, program, events string }

func selectProbes(spec *ebpf.CollectionSpec, lifecycle bool) []probe {
	if lifecycle {
		delete(spec.Programs, "trace_retransmit")
		return []probe{
			{event.StateSource, "trace_state", "state_events"},
			{event.RetransSource, "trace_retransmit_tracked", "events"},
		}
	}
	delete(spec.Programs, "trace_state")
	delete(spec.Programs, "trace_retransmit_tracked")
	for _, name := range []string{"connections", "state_events", "sequence"} {
		delete(spec.Maps, name)
	}
	return []probe{{event.RetransSource, "trace_retransmit", "events"}}
}

func attach(objects *ebpf.Collection, probes []probe) (inputs []input, err error) {
	defer func() {
		if err != nil {
			for _, in := range inputs {
				if in.hook != nil {
					err = errors.Join(err, in.hook.Close())
				}
				err = errors.Join(err, in.reader.Close())
			}
		}
	}()
	for _, p := range probes {
		reader, e := perf.NewReader(objects.Maps[p.events], 16*os.Getpagesize())
		if e != nil {
			return inputs, fmt.Errorf("create %s reader: %w", p.source, e)
		}
		inputs = append(inputs, input{source: p.source, reader: reader})
	}
	for i, p := range probes {
		group, name, _ := strings.Cut(p.source, "/")
		hook, e := link.Tracepoint(group, name, objects.Programs[p.program], nil)
		if e != nil {
			return inputs, fmt.Errorf("attach %s: %w", p.source, e)
		}
		inputs[i].hook = hook
	}
	return inputs, nil
}

func Run(ctx context.Context, cfg Config, output, logs io.Writer) error {
	if cfg.Workers < 1 || cfg.QueueSize < 1 {
		return errors.New("workers and queue-size must be positive")
	}
	if cfg.Lifecycle && (cfg.ConnectionCapacity == 0 || cfg.ConnectionCapacity > math.MaxUint32 || cfg.ConnectionTTL <= 0) {
		return errors.New("connection-capacity must fit a positive uint32 and connection-ttl must be positive")
	}
	var decoder event.Decoder
	var err error
	if decoder.Node, err = nodeName(); err != nil {
		return err
	}
	if decoder.BootID, err = kernelUUID("boot_id"); err != nil {
		return err
	}
	if decoder.SessionID, err = kernelUUID("uuid"); err != nil {
		return err
	}
	if decoder.BootEpoch, err = event.BootEpoch(); err != nil {
		return fmt.Errorf("calibrate boot clock: %w", err)
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		return fmt.Errorf("prepare BPF memory accounting: %w", err)
	}
	spec, err := bpf.LoadProbe()
	if err != nil {
		return err
	}
	probes := selectProbes(spec, cfg.Lifecycle)
	if cfg.Lifecycle {
		spec.Maps["connections"].MaxEntries = uint32(cfg.ConnectionCapacity)
		if err := spec.Variables["history_ttl_ns"].Set(uint64(cfg.ConnectionTTL)); err != nil {
			return fmt.Errorf("set generation timeout: %w", err)
		}
	}
	objects, err := ebpf.NewCollection(spec)
	if err != nil {
		return fmt.Errorf("load BPF objects: %w", err)
	}
	defer objects.Close()
	inputs, err := attach(objects, probes)
	if err != nil {
		return err
	}
	started := time.Now().UTC()
	fmt.Fprintln(logs, "ready")
	stats, runErr := collect(ctx, cfg, inputs, decoder, output)
	stats.Node, stats.BootID, stats.Session = decoder.Node, decoder.BootID, decoder.SessionID
	stats.StartedAt = started
	// 必须在摘除探针且释放 Map 之前读取。读失败的指标为 null。
	kernelErr := kernelStats(&stats, objects, cfg)
	fmt.Fprint(logs, "stats ")
	logErr := json.NewEncoder(logs).Encode(stats)
	return errors.Join(runErr, kernelErr, logErr)
}

type TrackerStats struct {
	Capacity        uint32  `json:"capacity"`
	TTLNS           uint64  `json:"ttl_ns"`
	AtStop          *uint64 `json:"resident_at_stop"`
	PendingAtStop   *uint64 `json:"handshakes_pending_at_stop"`
	ExpiredAtStop   *uint64 `json:"expired_at_stop"`
	WriteFailures   *uint64 `json:"map_write_failures"`
	ExpiredOnAccess *uint64 `json:"expired_on_access"`
	Discontinuities *uint64 `json:"state_discontinuities"`
	Replaced        *uint64 `json:"replaced_at_new_open"`
}

func kernelStats(stats *Stats, objects *ebpf.Collection, cfg Config) error {
	counters := objects.Maps["failures"]
	var errs []error
	counter := func(key uint32) *uint64 {
		count, err := sumPerCPU(counters, key)
		errs = append(errs, err)
		return count
	}
	r := stats.BySource[event.RetransSource]
	r.HelperFailures, r.FieldFailures = counter(0), counter(1)
	stats.HelperFailures, stats.FieldFailures = r.HelperFailures, r.FieldFailures
	if cfg.Lifecycle {
		r.IdentityFailures = counter(2)
		s := stats.BySource[event.StateSource]
		s.HelperFailures, s.FieldFailures, s.IdentityFailures = counter(3), counter(4), counter(5)
		stats.HelperFailures = sumKnown(r.HelperFailures, s.HelperFailures)
		stats.FieldFailures = sumKnown(r.FieldFailures, s.FieldFailures)
		m := objects.Maps["connections"]
		t := &TrackerStats{Capacity: m.MaxEntries(), TTLNS: uint64(cfg.ConnectionTTL), WriteFailures: counter(6), ExpiredOnAccess: counter(7),
			Discontinuities: counter(8), Replaced: counter(9)}
		stats.Tracker = t
		errs = append(errs, t.snapshot(m))
	}
	return errors.Join(errs...)
}

func (t *TrackerStats) snapshot(m *ebpf.Map) error {
	var clock unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_BOOTTIME, &clock); err != nil {
		return err
	}
	var resident, pending, expired uint64
	var key bpf.ProbeSocketKey
	var h bpf.ProbeHistory
	iter := m.Iterate()
	for iter.Next(&key, &h) {
		resident++
		if uint64(clock.Nano())-h.LastNs > t.TTLNS {
			expired++
		} else if h.Established == 0 {
			pending++
		}
	}
	if err := iter.Err(); err != nil {
		return fmt.Errorf("read remaining socket histories: %w", err)
	}
	t.AtStop, t.PendingAtStop, t.ExpiredAtStop = &resident, &pending, &expired
	return nil
}

func sumKnown(a, b *uint64) *uint64 {
	if a == nil || b == nil {
		return nil
	}
	total := *a + *b
	return &total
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
