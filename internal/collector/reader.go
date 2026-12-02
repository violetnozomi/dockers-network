package collector

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cilium/ebpf/perf"
	"sandbox-net/internal/event"
)

// Flush 唤醒 Read，使其交付摘钩时各 CPU 环里剩余的记录，最终返回 perf.ErrFlushed。
type recordReader interface {
	Read() (perf.Record, error)
	Flush() error
	Close() error
}

type input struct {
	source string
	reader recordReader
	hook   io.Closer
}

type Counters struct {
	ReadSamples     uint64  `json:"read_samples"`
	PerfLostSamples uint64  `json:"perf_lost_samples"`
	QueueDrops      uint64  `json:"queue_drops"`
	DecodeErrors    uint64  `json:"decode_errors"`
	OutputEvents    uint64  `json:"output_events"`
	OutputErrors    uint64  `json:"output_errors"`
	HelperFailures  *uint64 `json:"helper_output_failures"`
	FieldFailures   *uint64 `json:"field_read_failures"`
}

type SourceStats struct {
	Counters
	IdentityFailures *uint64 `json:"identity_read_failures"`
	ReadErrors       uint64  `json:"read_errors"`
	FlushCompleted   bool    `json:"flush_completed"`
}

type Stats struct {
	Counters
	Node      string                  `json:"node"`
	BootID    string                  `json:"boot_id"`
	Session   string                  `json:"collector_session"`
	StartedAt time.Time               `json:"started_at"`
	EndedAt   time.Time               `json:"ended_at"`
	BySource  map[string]*SourceStats `json:"by_source"`
	Tracker   *TrackerStats           `json:"tracker,omitempty"`
}

type stream struct {
	input
	stats   SourceStats
	bad     atomic.Uint64
	readErr error
	closed  bool
}

type sample struct {
	stream *stream
	data   []byte
}

// 每次 Read 返回独立的 RawSample，队列满只丢本条，下一次 perf 损失通知仍可消费。
func (s *stream) read(queue chan<- sample) {
	for {
		record, err := s.reader.Read()
		switch {
		case errors.Is(err, perf.ErrFlushed):
			s.stats.FlushCompleted = true
			return
		case errors.Is(err, os.ErrClosed):
			return
		case err != nil:
			s.stats.ReadErrors++
			s.readErr = fmt.Errorf("read %s: %w", s.source, err)
			return
		case record.LostSamples != 0:
			s.stats.PerfLostSamples += record.LostSamples
		default:
			s.stats.ReadSamples++
			select {
			case queue <- sample{s, record.RawSample}:
			default:
				s.stats.QueueDrops++
			}
		}
	}
}

// collect 接管各个 reader 和 hook。只有协调者在全部生产者退出后关闭共享队列。
func collect(ctx context.Context, cfg Config, inputs []input, decoder event.Decoder, output io.Writer) (Stats, error) {
	queue := make(chan sample, cfg.QueueSize)
	encoder := json.NewEncoder(output)
	var writerMu sync.Mutex
	var outputErr error
	outputFailed := make(chan struct{})
	var workers sync.WaitGroup
	for range cfg.Workers {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for raw := range queue {
				item, err := decoder.Decode(raw.data)
				s := raw.stream
				if err != nil || item.Source != s.source {
					s.bad.Add(1)
					continue
				}
				writerMu.Lock()
				if outputErr == nil {
					outputErr = encoder.Encode(item)
					if outputErr != nil {
						close(outputFailed)
					}
				}
				if outputErr == nil {
					s.stats.OutputEvents++
				} else {
					s.stats.OutputErrors++
				}
				writerMu.Unlock()
			}
		}()
	}

	streams := make([]*stream, len(inputs))
	var producers sync.WaitGroup
	firstDone := make(chan struct{}, 1)
	for i, in := range inputs {
		s := &stream{input: in}
		streams[i] = s
		producers.Add(1)
		go func() {
			defer producers.Done()
			s.read(queue)
			select {
			case firstDone <- struct{}{}:
			default:
			}
		}()
	}
	select {
	case <-ctx.Done():
	case <-firstDone:
	case <-outputFailed:
	}

	ended := time.Now().UTC()
	var cleanup []error
	for _, s := range streams {
		cleanup = append(cleanup, s.hook.Close())
	}
	for _, s := range streams {
		if err := s.reader.Flush(); err != nil {
			// Flush 失败时必须另行唤醒阻塞的 Read。
			cleanup = append(cleanup, fmt.Errorf("flush %s: %w", s.source, err), s.reader.Close())
			s.closed = true
		}
	}
	producers.Wait()
	close(queue)
	for _, s := range streams {
		if !s.closed {
			cleanup = append(cleanup, s.reader.Close())
		}
	}
	workers.Wait()
	stats := Stats{EndedAt: ended, BySource: make(map[string]*SourceStats, len(inputs))}
	for _, s := range streams {
		count := &s.stats
		count.DecodeErrors = s.bad.Load()
		stats.BySource[s.source] = count
		stats.ReadSamples += count.ReadSamples
		stats.PerfLostSamples += count.PerfLostSamples
		stats.QueueDrops += count.QueueDrops
		stats.DecodeErrors += count.DecodeErrors
		stats.OutputErrors += count.OutputErrors
		stats.OutputEvents += count.OutputEvents
		cleanup = append(cleanup, s.readErr)
	}
	return stats, errors.Join(append(cleanup, outputErr)...)
}
