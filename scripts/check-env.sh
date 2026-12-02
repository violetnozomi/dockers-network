#!/usr/bin/env bash
set -u
missing=0
check() {
    local label=$1
    shift
    if "$@"; then
        printf 'OK    %s\n' "$label"
    else
        printf 'CHECK %s\n' "$label"
        missing=1
    fi
}
kernel=$(uname -r)
printf 'Linux %s, arch %s, uid %s\n' "$kernel" "$(uname -m)" "$(id -u)"
check 'Linux x86_64' test "$(uname -s)-$(uname -m)" = Linux-x86_64
for tool in go gcc make python3 ip tc "${BPF2GO_STRIP:-llvm-strip}"; do
    check "$tool" command -v "$tool"
done
check 'Go >= 1.23.0' python3 -c 'import re, subprocess; v=subprocess.check_output(["go","env","GOVERSION"],text=True); print(v.strip()); exit(tuple(map(int,re.search(r"go(\d+)\.(\d+)",v).groups())) < (1,23))'
check 'Clang BPF target and libbpf headers' bash -c '
    inc=$1
    printf "#include <linux/bpf.h>\n#include <bpf/bpf_helpers.h>\n#include <bpf/bpf_core_read.h>\n" |
    "$2" -target bpfel -x c -I"$inc" -I"/usr/include/$(gcc -print-multiarch)" -c -o /dev/null -
' _ "${BPF_INCLUDE:-/usr/include}" "${BPF2GO_CC:-clang}"
check 'kernel BTF' test -r /sys/kernel/btf/vmlinux
for point in tcp/tcp_retransmit_skb sock/inet_sock_set_state; do
    check "readable tracepoint $point" bash -c 'test -r "/sys/kernel/tracing/events/$1/id" || test -r "/sys/kernel/debug/tracing/events/$1/id"' _ "$point"
done
check 'readable node boot ID' test -r /proc/sys/kernel/random/boot_id
check 'capabilities for tracing and the namespace lab' python3 - <<'PY'
import re
caps = int(re.search(r"^CapEff:\s*(\w+)", open("/proc/self/status").read(), re.M)[1], 16)
has = lambda bit: bool(caps & (1 << bit))
tracing = has(21) or (has(38) and has(39))
lab = has(21) and has(12)
print("tracing: %s (CAP_BPF=%d CAP_PERFMON=%d CAP_SYS_ADMIN=%d)" %
      ("available" if tracing else "missing", has(39), has(38), has(21)))
print("netns/netem lab: %s (CAP_SYS_ADMIN=%d CAP_NET_ADMIN=%d)" %
      ("available" if lab else "missing", has(21), has(12)))
exit(not (tracing and lab))
PY
check 'netem kernel module or built-in support' bash -c '
    test -d /sys/module/sch_netem || modinfo sch_netem >/dev/null 2>&1 ||
    grep -qsE "^CONFIG_NET_SCH_NETEM=(y|m)$" "/boot/config-$(uname -r)"
'
exit "$missing"
