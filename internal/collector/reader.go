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

	"github.com/cilium/ebpf/perf"
	"sandbox-net/internal/event"
)

// 运行时由 *perf.Reader 实现，测试时可用同样支持 Close 唤醒的内存读取器。
type recordReader interface {
	Read() (perf.Record, error)
	Close() error
}

type Stats struct {
	ReadSamples     uint64  `json:"read_samples"`
	PerfLostSamples uint64  `json:"perf_lost_samples"`
	QueueDrops      uint64  `json:"queue_drops"`
	DecodeErrors    uint64  `json:"decode_errors"`
	OutputEvents    uint64  `json:"output_events"`
	OutputErrors    uint64  `json:"output_errors"`
	HelperFailures  *uint64 `json:"helper_output_failures"`
	FieldFailures   *uint64 `json:"field_read_failures"`
}

// 每次 Read 返回独立的 RawSample；若改用 ReadInto 复用切片，就不能把它直接交给 worker。
func readEvents(reader recordReader, queue chan<- []byte, stats *Stats) error {
	defer close(queue) // 唯一的发送者关闭队列，worker 可安全排空。
	for {
		record, err := reader.Read()
		if err != nil {
			if errors.Is(err, os.ErrClosed) {
				return nil
			}
			return fmt.Errorf("read perf: %w", err)
		}
		if record.LostSamples != 0 {
			stats.PerfLostSamples += record.LostSamples
			continue
		}
		stats.ReadSamples++
		select {
		case queue <- record.RawSample:
		default:
			stats.QueueDrops++
		}
	}
}

// collect 接管已创建的探针链接和 reader，两者分别只关闭一次。
func collect(ctx context.Context, cfg Config, reader recordReader, hook io.Closer, decoder event.Decoder, output io.Writer) (Stats, error) {
	queue := make(chan []byte, cfg.QueueSize)
	encoder := json.NewEncoder(output)
	var writerMu sync.Mutex
	var outputErr error
	outputFailed := make(chan struct{})
	var decodedBad, written, writeFailed atomic.Uint64
	var workers sync.WaitGroup
	for range cfg.Workers {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for sample := range queue {
				item, err := decoder.Decode(sample)
				if err != nil {
					decodedBad.Add(1)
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
					written.Add(1)
				} else {
					writeFailed.Add(1)
				}
				writerMu.Unlock()
			}
		}()
	}

	var stats Stats
	var readErr error
	readerDone := make(chan struct{})
	go func() {
		readErr = readEvents(reader, queue, &stats)
		close(readerDone)
	}()
	select {
	case <-ctx.Done():
	case <-readerDone:
	case <-outputFailed:
	}
	// 先摘探针，再唤醒 Reader。等待生产者和消费者之后才读它们的最终统计。
	detachErr := hook.Close()
	closeErr := reader.Close()
	<-readerDone
	workers.Wait()
	stats.DecodeErrors = decodedBad.Load()
	stats.OutputEvents = written.Load()
	stats.OutputErrors = writeFailed.Load()
	return stats, errors.Join(readErr, outputErr, detachErr, closeErr)
}
