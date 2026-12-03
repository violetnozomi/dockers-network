.PHONY: check-env generate build test test-controlplane test-race integration-test integration-lifecycle integration-path integration-flannel image demo clean

bpf_outputs := internal/bpf/probe_x86_bpfel.go internal/bpf/probe_x86_bpfel.o
sources := $(wildcard cmd/collector/*.go internal/collector/*.go internal/event/*.go) internal/bpf/generate.go $(bpf_outputs)
path_outputs := internal/pathmon/path_x86_bpfel.go internal/pathmon/path_x86_bpfel.o

check-env:
	./scripts/check-env.sh

generate:
	go generate ./internal/bpf ./internal/pathmon

# 两个文件由同一次 bpf2go 生成，改 C 或生成脚本后不会误测旧探针。
$(bpf_outputs) &: internal/bpf/c/tcpretrans.bpf.c internal/bpf/c/lifecycle.h scripts/generate.sh go.mod
	go generate ./internal/bpf

$(path_outputs) &: internal/pathmon/c/observe.bpf.c scripts/generate-path.sh go.mod
	go generate ./internal/pathmon

build: bin/sandbox-net bin/path-observer

bin/sandbox-net: Makefile go.mod go.sum $(sources)
	mkdir -p bin
	CGO_ENABLED=0 go build -buildvcs=false -trimpath -o $@ ./cmd/collector

bin/path-observer: Makefile go.mod go.sum $(wildcard cmd/path-observer/*.go internal/pathmon/*.go internal/event/*.go) $(bpf_outputs) $(path_outputs)
	mkdir -p bin
	CGO_ENABLED=0 go build -buildvcs=false -trimpath -o $@ ./cmd/path-observer

test: $(bpf_outputs) $(path_outputs) test-controlplane
	go test ./...

test-controlplane:
	python3 -m unittest discover -s tests/controlplane -v

test-race: $(bpf_outputs) $(path_outputs)
	go test -race ./...

integration-test: bin/sandbox-net
	./scripts/test-retransmission.sh

integration-lifecycle: bin/sandbox-net
	./scripts/test-lifecycle.sh

# CONTEXT 必须是操作人明确提供的独占 kind 集群；结果目录必须不存在。
export CONTEXT RESULTS PATH_IMAGE
integration-path: bin/path-observer
	python3 tests/integration/path_cluster.py --context "$$CONTEXT" --output-dir "$${RESULTS:-artifacts/path-run}" --image "$${PATH_IMAGE:-docker.io/library/python:3.12-slim}" --task-evidence

export FLANNEL_ASSETS
integration-flannel: bin/path-observer
	@set -- --scratch-parent "$${LAB_STORAGE:?set LAB_STORAGE to a private scratch filesystem}" --output-dir "$${RESULTS:-artifacts/flannel-run}"; \
	if [ -n "$$FLANNEL_ASSETS" ]; then set -- "$$@" --assets "$$FLANNEL_ASSETS"; fi; \
	python3 scripts/flannel_lab.py "$$@"

image: $(bpf_outputs) $(path_outputs)
	python3 scripts/cluster_lab.py build

export LAB_STATE LAB_STORAGE SANDBOX_NET_PORTS LAB_SERVICE_PORT
demo: image
	@set -- demo --state "$${LAB_STATE:-artifacts/demo-run}"; \
	if [ -n "$$LAB_STORAGE" ]; then set -- "$$@" --node-storage "$$LAB_STORAGE"; fi; \
	if [ -n "$$LAB_SERVICE_PORT" ]; then set -- "$$@" --service-port "$$LAB_SERVICE_PORT"; fi; \
	python3 scripts/cluster_lab.py "$$@"

clean:
	rm -f bin/sandbox-net bin/path-observer
