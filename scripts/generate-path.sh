#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../internal/pathmon"
export GOPACKAGE=pathmon
includes=(-I"${BPF_INCLUDE:-/usr/include}")
multiarch=$(gcc -print-multiarch)
if [[ -d "/usr/include/$multiarch" ]]; then includes+=(-I"/usr/include/$multiarch"); fi
exec go run github.com/cilium/ebpf/cmd/bpf2go -target amd64 -tags linux -type packet_event -type packet_filter path c/observe.bpf.c -- -Wall -Werror "${includes[@]}"
