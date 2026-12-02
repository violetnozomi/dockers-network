package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"sandbox-net/internal/collector"
)

func main() {
	var cfg collector.Config
	flag.IntVar(&cfg.Workers, "workers", 2, "number of event processing workers")
	flag.IntVar(&cfg.QueueSize, "queue-size", 500, "maximum queued perf samples")
	flag.BoolVar(&cfg.Lifecycle, "lifecycle", false, "trace TCP state changes and correlate local socket generations")
	flag.UintVar(&cfg.ConnectionCapacity, "connection-capacity", 8192, "maximum local socket generations in lifecycle mode")
	flag.DurationVar(&cfg.ConnectionTTL, "connection-ttl", 24*time.Hour, "discard generation continuity after this much time between transitions")
	flag.Parse()
	if flag.NArg() != 0 {
		flag.Usage()
		os.Exit(2)
	}
	// 当下游关闭管道时，保留写错误、排空队列并报告统计。
	signal.Ignore(syscall.SIGPIPE)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	// 首次信号要求排空。如果下游一直不读管道，用户仍可用第二次信号强制结束。
	signalsRestored := make(chan struct{})
	go func() {
		<-ctx.Done()
		stop()
		close(signalsRestored)
	}()
	err := collector.Run(ctx, cfg, os.Stdout, os.Stderr)
	stop()
	<-signalsRestored
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
