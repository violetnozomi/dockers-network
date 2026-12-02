.PHONY: check-env generate build test test-controlplane test-race integration-test clean

bpf_outputs := internal/bpf/probe_x86_bpfel.go internal/bpf/probe_x86_bpfel.o
sources := $(wildcard cmd/collector/*.go internal/collector/*.go internal/event/*.go) internal/bpf/generate.go $(bpf_outputs)

check-env:
	./scripts/check-env.sh

generate:
	go generate ./internal/bpf

# 两个文件由同一次 bpf2go 生成，改 C 或生成脚本后不会误测旧探针。
$(bpf_outputs) &: internal/bpf/c/tcpretrans.bpf.c internal/bpf/c/lifecycle.h scripts/generate.sh go.mod
	go generate ./internal/bpf

build: bin/sandbox-net

bin/sandbox-net: Makefile go.mod go.sum $(sources)
	mkdir -p bin
	CGO_ENABLED=0 go build -buildvcs=false -trimpath -o $@ ./cmd/collector

test: $(bpf_outputs) test-controlplane
	go test ./...

test-controlplane:
	python3 -m unittest discover -s tests/controlplane -v

test-race: $(bpf_outputs)
	go test -race ./...

integration-test: bin/sandbox-net
	./scripts/test-retransmission.sh

clean:
	rm -f bin/sandbox-net
