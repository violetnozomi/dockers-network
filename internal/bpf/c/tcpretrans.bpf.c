// SPDX-License-Identifier: (GPL-2.0-only OR MIT)
// Tracepoint 和 skb 控制块的读取参考 Microsoft Retina（MIT），见 docs/source-analysis.md。
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>

// 这里只描述实际访问的字段。真实偏移由加载器根据目标内核的 BTF 重定位。
#pragma clang attribute push(__attribute__((preserve_access_index)), apply_to = record)
struct trace_event_raw_tcp_retransmit_skb___new {
	const void *skbaddr, *skaddr;
	int state;
	__u16 sport, dport;
};
struct trace_event_raw_tcp_event_sk_skb___old {
	const void *skbaddr, *skaddr;
	int state;
	__u16 sport, dport;
};
struct trace_event_raw_inet_sock_set_state {
	const void *skaddr;
	int oldstate, newstate;
	__u16 sport, dport, family, protocol;
	__u8 saddr[4], daddr[4], saddr_v6[16], daddr_v6[16];
};
struct ns_common { unsigned int inum; };
struct net { struct ns_common ns; };
struct in6_addr___local {
	union { __u8 u6_addr8[16]; } in6_u;
};
struct sock_common {
	__u16 skc_family;
	struct { struct net *net; } skc_net;
	__be32 skc_rcv_saddr, skc_daddr;
	struct in6_addr___local skc_v6_rcv_saddr, skc_v6_daddr;
};
struct socket;
struct sock { struct sock_common __sk_common; struct socket *sk_socket; };
struct sk_buff { char cb[48]; };
struct tcp_skb_cb { __u16 tcp_flags; };
#pragma clang attribute pop

struct retrans_event {
	__u64 boot_ns;
	__u8 src_addr[16], dst_addr[16];
	__u16 src_port, dst_port;
	__u8 state, family;
	__u16 flags;
};
_Static_assert(sizeof(struct retrans_event) == 48, "unexpected event ABI");

struct {
	__uint(type, BPF_MAP_TYPE_PERF_EVENT_ARRAY);
	__uint(key_size, sizeof(__u32));
	__uint(value_size, sizeof(__u32));
} events SEC(".maps"), state_events SEC(".maps");

enum failure_kind {
	OUTPUT_FAILURE, FIELD_READ_FAILURE, RETRANS_ID_FAILURE,
	STATE_OUTPUT_FAILURE, STATE_FIELD_FAILURE, STATE_ID_FAILURE,
	TRACKER_WRITE_FAILURE, TRACKER_EXPIRED, TRACKER_DISCONTINUITY,
	TRACKER_REPLACED, FAILURE_COUNT
};
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, FAILURE_COUNT);
	__type(key, __u32);
	__type(value, __u64);
} failures SEC(".maps");

static __always_inline void count_failure(__u32 key)
{
	__u64 *count = bpf_map_lookup_elem(&failures, &key);
	if (count)
		__sync_fetch_and_add(count, 1);
}

// 通过函数签名将记录类型保留在 BTF 中，bpf2go 从同一类型生成 Go 布局。
static __noinline int submit(void *ctx, struct retrans_event *event)
{
	if (bpf_perf_event_output(ctx, &events, BPF_F_CURRENT_CPU, event, sizeof(*event)) < 0)
		count_failure(OUTPUT_FAILURE);
	return 0;
}

#include "lifecycle.h"

// 两种上下文的字段含义相同，字段偏移分别重定位。端口已经由内核转换为主机序。
#define READ_CONTEXT(type) do {                         \
	const struct type *tp = ctx;                    \
	int state;                                     \
	if (BPF_CORE_READ_INTO(&sk, tp, skaddr) ||      \
	    BPF_CORE_READ_INTO(&skb, tp, skbaddr) ||    \
	    BPF_CORE_READ_INTO(&state, tp, state) ||    \
	    BPF_CORE_READ_INTO(&event.src_port, tp, sport) || \
	    BPF_CORE_READ_INTO(&event.dst_port, tp, dport))   \
		goto read_error;                         \
	event.state = state;                           \
} while (0)

static __always_inline int retransmit(void *ctx, int track)
{
	struct retrans_event event = { .boot_ns = bpf_ktime_get_boot_ns() };
	const struct sock *sk;
	const struct sk_buff *skb;
	__u16 family;

	if (bpf_core_type_exists(struct trace_event_raw_tcp_retransmit_skb___new))
		READ_CONTEXT(trace_event_raw_tcp_retransmit_skb___new);
	else
		READ_CONTEXT(trace_event_raw_tcp_event_sk_skb___old);

	if (!sk || !skb || BPF_CORE_READ_INTO(&family, sk, __sk_common.skc_family))
		goto read_error;
	event.family = family;
	switch (family) {
	case 2: // Linux AF_INET，地址的四个字节已是网络序。
		if (bpf_core_read(event.src_addr, sizeof(__be32), &sk->__sk_common.skc_rcv_saddr) ||
		    bpf_core_read(event.dst_addr, sizeof(__be32), &sk->__sk_common.skc_daddr))
			goto read_error;
		break;
	case 10: // 指向整个数组，宏的 sizeof(*(dst)) 才等于 16。
		if (BPF_CORE_READ_INTO(&event.src_addr, sk, __sk_common.skc_v6_rcv_saddr.in6_u.u6_addr8) ||
		    BPF_CORE_READ_INTO(&event.dst_addr, sk, __sk_common.skc_v6_daddr.in6_u.u6_addr8))
			goto read_error;
		break;
	default:
		return 0;
	}

	// 重传队列中的 skb 未必有已组装的 TCP 首部。cb 的位置和 tcp_flags 的位置分别重定位。
	const struct tcp_skb_cb *cb = (const void *)&skb->cb[0];
	switch (bpf_core_field_size(struct tcp_skb_cb, tcp_flags)) {
	case 1: // 旧内核只有八个标志，零初始化的高字节继续保持为零。
		if (bpf_core_read(&event.flags, 1, &cb->tcp_flags))
			goto read_error;
		break;
	case 2: // 支持 Accurate ECN 的内核还保存第九个 AE 位。
		if (BPF_CORE_READ_INTO(&event.flags, cb, tcp_flags))
			goto read_error;
		break;
	default:
		goto read_error;
	}
	if (track)
		return tracked_retransmit(ctx, sk, &event);
	return submit(ctx, &event);

read_error:
	count_failure(FIELD_READ_FAILURE);
	return 0;
}

SEC("tracepoint/tcp/tcp_retransmit_skb")
int trace_retransmit(void *ctx) { return retransmit(ctx, 0); }

SEC("tracepoint/tcp/tcp_retransmit_skb")
int trace_retransmit_tracked(void *ctx) { return retransmit(ctx, 1); }

char LICENSE[] SEC("license") = "Dual MIT/GPL";
