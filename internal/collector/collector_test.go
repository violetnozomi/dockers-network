package collector

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"os"
	"testing"
	"time"

	"github.com/cilium/ebpf/perf"
	"sandbox-net/internal/event"
)

type readResult struct {
	record perf.Record
	err    error
}
type testReader struct {
	input                    chan readResult
	waiting, flushed, closed chan struct{}
	hookClosed               chan struct{}
}

func newReader() *testReader {
	return &testReader{input: make(chan readResult), waiting: make(chan struct{}, 1), flushed: make(chan struct{}), closed: make(chan struct{}), hookClosed: make(chan struct{})}
}

func (r *testReader) Read() (perf.Record, error) {
	select {
	case r.waiting <- struct{}{}:
	default:
	}
	select {
	case v := <-r.input:
		return v.record, v.err
	case <-r.closed:
		return perf.Record{}, os.ErrClosed
	case <-r.flushed:
		return perf.Record{}, perf.ErrFlushed
	}
}

func (r *testReader) Flush() error {
	select {
	case <-r.hookClosed:
		close(r.flushed)
		return nil
	default:
		return errors.New("flush before detach")
	}
}

func (r *testReader) Close() error {
	close(r.closed)
	select {
	case <-r.hookClosed:
		return nil
	default:
		return errors.New("reader closed before detach")
	}
}

type closeFunc func() error

func (f closeFunc) Close() error { return f() }

type outcome struct {
	stats Stats
	err   error
}

func start(ctx context.Context, cfg Config, r *testReader, w io.Writer) <-chan outcome {
	done := make(chan outcome, 1)
	go func() {
		hook := closeFunc(func() error { close(r.hookClosed); return nil })
		s, err := collect(ctx, cfg, []input{{event.RetransSource, r, hook}}, event.Decoder{Node: "node", BootEpoch: time.Unix(0, 0)}, w)
		done <- outcome{s, err}
	}()
	return done
}

func await[T any](t *testing.T, c <-chan T) T {
	t.Helper()
	select {
	case v := <-c:
		return v
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for lifecycle event")
		var zero T
		return zero
	}
}

func raw(n uint64) []byte {
	b := make([]byte, 48)
	binary.LittleEndian.PutUint64(b, n)
	b[44], b[45], b[46] = 1, 2, 16
	return b
}

type gateWriter struct {
	entered, allow chan struct{}
	buf            bytes.Buffer
}

func (w *gateWriter) Write(b []byte) (int, error) {
	select {
	case <-w.entered:
	default:
		close(w.entered)
	}
	<-w.allow
	return w.buf.Write(b)
}

func TestOverloadAndDrain(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r := newReader()
	w := &gateWriter{entered: make(chan struct{}), allow: make(chan struct{})}
	done := start(ctx, Config{Workers: 1, QueueSize: 1}, r, w)
	r.input <- readResult{record: perf.Record{RawSample: raw(1)}}
	await(t, w.entered)
	for _, n := range []uint64{2, 3} {
		r.input <- readResult{record: perf.Record{RawSample: raw(n)}}
	}
	r.input <- readResult{record: perf.Record{LostSamples: 5}}
	cancel()
	await(t, r.closed)
	select {
	case <-done:
		t.Fatal("returned before draining queued work")
	default:
	}
	close(w.allow)
	got := await(t, done)
	s := got.stats
	if got.err != nil || s.ReadSamples != 3 || s.PerfLostSamples != 5 || s.QueueDrops != 1 || s.OutputEvents != 2 || s.OutputErrors+s.DecodeErrors != 0 {
		t.Fatalf("stats=%+v err=%v", s, got.err)
	}
	t.Logf("input=%d perf_lost=%d queue_drop=%d emitted=%d", s.ReadSamples, s.PerfLostSamples, s.QueueDrops, s.OutputEvents)
}

func TestCancelBlockedRead(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	r := newReader()
	done := start(ctx, Config{Workers: 2, QueueSize: 5}, r, io.Discard)
	await(t, r.waiting)
	cancel()
	got := await(t, done)
	if got.err != nil || got.stats.ReadSamples != 0 {
		t.Fatalf("%+v", got)
	}
}

func TestWorkersJSONAndReadFailure(t *testing.T) {
	const total = 160
	r := newReader()
	var output bytes.Buffer
	done := start(context.Background(), Config{Workers: 4, QueueSize: total + 1}, r, &output)
	for n := 1; n <= total; n++ {
		r.input <- readResult{record: perf.Record{RawSample: raw(uint64(n))}}
	}
	r.input <- readResult{record: perf.Record{RawSample: []byte{1}}}
	readErr := errors.New("test read error")
	r.input <- readResult{err: readErr}
	got := await(t, done)
	if !errors.Is(got.err, readErr) || got.stats.OutputEvents != total || got.stats.DecodeErrors != 1 || got.stats.ReadSamples != total+1 || got.stats.QueueDrops != 0 {
		t.Fatalf("%+v", got)
	}
	lines := bytes.Split(bytes.TrimSuffix(output.Bytes(), []byte("\n")), []byte("\n"))
	if len(lines) != total {
		t.Fatalf("JSON lines: %d", len(lines))
	}
	seen := map[uint64]bool{}
	for _, line := range lines {
		var item event.Event
		if err := json.Unmarshal(line, &item); err != nil {
			t.Fatal(err)
		}
		if item.BootNS < 1 || item.BootNS > total || seen[item.BootNS] {
			t.Fatalf("invalid/duplicate %d", item.BootNS)
		}
		seen[item.BootNS] = true
	}
}

type brokenWriter struct{ err error }

func (w brokenWriter) Write([]byte) (int, error) { return 0, w.err }

func TestOutputFailureWakesReader(t *testing.T) {
	r := newReader()
	cause := errors.New("output unavailable")
	done := start(context.Background(), Config{Workers: 2, QueueSize: 5}, r, brokenWriter{cause})
	r.input <- readResult{record: perf.Record{RawSample: raw(1)}}
	got := await(t, done)
	if !errors.Is(got.err, cause) || got.stats.OutputErrors != 1 || got.stats.OutputEvents != 0 {
		t.Fatalf("%+v", got)
	}
}

func TestInvalidConfigBeforeKernel(t *testing.T) {
	for _, cfg := range []Config{{Workers: 0, QueueSize: 1}, {Workers: 1, QueueSize: -1}} {
		if err := Run(context.Background(), cfg, io.Discard, io.Discard); err == nil {
			t.Fatalf("accepted %+v", cfg)
		}
	}
}

type batchReader struct {
	remaining int
	sample    []byte
}

func (r *batchReader) Read() (perf.Record, error) {
	if r.remaining == 0 {
		return perf.Record{}, os.ErrClosed
	}
	r.remaining--
	return perf.Record{RawSample: r.sample}, nil
}
func (*batchReader) Close() error { return nil }
func (*batchReader) Flush() error { return nil }

func BenchmarkPipeline(b *testing.B) {
	const batch = 1000
	sample := raw(12345)
	d := event.Decoder{BootEpoch: time.Unix(0, 0), Node: "bench"}
	for i := 0; i < b.N; i++ {
		r := &batchReader{batch, sample}
		stats, err := collect(context.Background(), Config{Workers: 2, QueueSize: batch}, []input{{event.RetransSource, r, closeFunc(func() error { return nil })}}, d, io.Discard)
		if err != nil || stats.OutputEvents != batch {
			b.Fatal(err, stats)
		}
	}
	b.ReportMetric(float64(b.N)*batch/b.Elapsed().Seconds(), "events/s")
}
