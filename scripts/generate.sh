#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../internal/bpf"
export GOPACKAGE=bpf
# Linux UAPI 的 asm/types.h 在 Debian / Ubuntu 的多架构目录里。
includes=(-I"${BPF_INCLUDE:-/usr/include}")
multiarch=$(gcc -print-multiarch)
if [[ -d /usr/include/"$multiarch" ]]; then
    includes+=(-I"/usr/include/$multiarch")
fi
exec go run github.com/cilium/ebpf/cmd/bpf2go -target amd64 -tags linux \
    -type retrans_event -type socket_event Probe c/tcpretrans.bpf.c -- -mcpu=v3 -Wall -Werror "${includes[@]}"
