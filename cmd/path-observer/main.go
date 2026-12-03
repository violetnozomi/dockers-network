//go:build linux && amd64

package main

import (
	"context"
	"flag"
	"fmt"
	"net/netip"
	"os"
	"os/signal"
	"syscall"
	"time"

	"sandbox-net/internal/pathmon"
)

func main() {
	dev := flag.String("interface", "", "interface in the current network namespace")
	endpoint := flag.String("endpoint", "", "exact TCP endpoint, IP:port or [IPv6]:port")
	duration := flag.Duration("duration", 0, "end and detach after this interval (up to 2m); 0 waits for a signal")
	flag.Parse()
	peer, err := netip.ParseAddrPort(*endpoint)
	if err != nil || *dev == "" || flag.NArg() != 0 || *duration < 0 || *duration > 2*time.Minute {
		flag.Usage()
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if *duration > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, *duration)
		defer cancel()
	}
	if err := pathmon.Run(ctx, *dev, peer, os.Stdout, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
