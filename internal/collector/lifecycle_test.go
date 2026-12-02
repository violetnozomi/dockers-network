package collector

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"testing"

	"github.com/cilium/ebpf/perf"
	"sandbox-net/internal/event"
)

// 模拟 perf 环中尚未触发唤醒的最后一批记录。
type tailReader struct {
	*testReader
	tail     []perf.Record
	flushErr error
}

func (r *tailReader) Read() (perf.Record, error) {
	record, err := r.testReader.Read()
	if errors.Is(err, perf.ErrFlushed) && len(r.tail) > 0 {
		record = r.tail[0]
		r.tail = r.tail[1:]
		return record, nil
	}
	return record, err
}

func (r *tailReader) Flush() error {
	if r.flushErr != nil {
		return r.flushErr
	}
	return r.testReader.Flush()
}

func makeInput(source string, r *tailReader) input {
	return input{source, r, closeFunc(func() error { close(r.hookClosed); return nil })}
}

func stateSample() []byte {
	raw := append(raw(10), make([]byte, 32)...)
	raw[68], raw[69], raw[70] = 2, 2, 2
	return raw
}

func TestMultipleReadersFlushBySource(t *testing.T) {
	r := &tailReader{testReader: newReader(), tail: []perf.Record{{LostSamples: 11}, {RawSample: raw(5)}}}
	s := &tailReader{testReader: newReader(), tail: []perf.Record{{LostSamples: 17}, {RawSample: stateSample()}, {RawSample: raw(9)}}}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan outcome, 1)
	var out bytes.Buffer
	go func() {
		stats, err := collect(ctx, Config{Workers: 4, QueueSize: 32}, []input{makeInput(event.RetransSource, r), makeInput(event.StateSource, s)}, event.Decoder{}, &out)
		done <- outcome{stats, err}
	}()
	await(t, r.waiting)
	await(t, s.waiting)
	cancel()
	got := await(t, done)
	rs, ss := got.stats.BySource[event.RetransSource], got.stats.BySource[event.StateSource]
	if got.err != nil || !rs.FlushCompleted || !ss.FlushCompleted || rs.PerfLostSamples != 11 || ss.PerfLostSamples != 17 ||
		ss.DecodeErrors != 1 || ss.OutputEvents != 1 || rs.OutputEvents != 1 || got.stats.ReadSamples != 3 || got.stats.PerfLostSamples != 28 {
		t.Fatal(got, rs, ss)
	}
	dec := json.NewDecoder(&out)
	var event1, event2 event.Event
	if dec.Decode(&event1) != nil || dec.Decode(&event2) != nil || event1.Source == event2.Source || dec.Decode(&event1) != io.EOF {
		t.Fatal(event1, event2)
	}
}

func TestErrorInOneSourceStopsAndDrainsOther(t *testing.T) {
	r := &tailReader{testReader: newReader(), flushErr: errors.New("flush failed")}
	s := &tailReader{testReader: newReader(), tail: []perf.Record{{RawSample: stateSample()}}}
	done := make(chan outcome, 1)
	go func() {
		stats, err := collect(context.Background(), Config{Workers: 2, QueueSize: 10},
			[]input{makeInput(event.StateSource, s), makeInput(event.RetransSource, r)}, event.Decoder{}, io.Discard)
		done <- outcome{stats, err}
	}()
	cause := errors.New("perf unavailable")
	r.input <- readResult{err: cause}
	got := await(t, done)
	failed := got.stats.BySource[event.RetransSource]
	other := got.stats.BySource[event.StateSource]
	if !errors.Is(got.err, cause) || !errors.Is(got.err, r.flushErr) || failed.ReadErrors != 1 || failed.FlushCompleted ||
		other.OutputEvents != 1 || !other.FlushCompleted {
		t.Fatal(got, failed, other)
	}
}

func TestDownwardAPINode(t *testing.T) {
	t.Setenv("NODE_NAME", "worker-02")
	got, err := nodeName()
	if err != nil || got != "worker-02" {
		t.Fatal(got, err)
	}
}
