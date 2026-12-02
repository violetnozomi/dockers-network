// SPDX-License-Identifier: (GPL-2.0-only OR MIT)
enum wire_kind { RETRANS = 1, STATE = 2 };
enum open_role { UNKNOWN, ACTIVE, PASSIVE };
enum observation {
	HISTORY_UNKNOWN, OPEN_STARTED, ESTABLISHED, CLOSED,
	CLOSED_BEFORE_ESTABLISHED, DUPLICATE, TRANSITION
};
struct socket_event {
	struct retrans_event sample;
	__u64 generation, connect_ns;
	__u32 netns;
	__u8 version, kind, old_state, role, observation;
	__u8 reserved[7];
};
_Static_assert(sizeof(struct socket_event) == 80, "unexpected socket ABI");

// 地址只作内核 Map 的私有键，从不作为事件字段或公开的连接标识。
struct socket_key { __u64 address; __u32 netns, padding; };
struct history {
	__u64 generation, start_ns, last_ns;
	__u8 src_addr[16], dst_addr[16];
	__u16 src_port, dst_port;
	__u8 family, state, role, established;
};
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 8192);
	__type(key, struct socket_key);
	__type(value, struct history);
} connections SEC(".maps");
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} sequence SEC(".maps");

static __always_inline __u32 netns_inode(const struct sock *sk, __u32 failure)
{
	struct net *net = 0;
	__u32 inode = 0;
	if (bpf_core_field_exists(sk->__sk_common.skc_net.net) &&
	    !BPF_CORE_READ_INTO(&net, sk, __sk_common.skc_net.net) && net &&
	    !BPF_CORE_READ_INTO(&inode, net, ns.inum) && inode)
		return inode;
	count_failure(failure);
	return 0;
}

static __noinline int submit_socket(void *ctx, struct socket_event *e)
{
	long rc;
	if (e->kind == RETRANS)
		rc = bpf_perf_event_output(ctx, &events, BPF_F_CURRENT_CPU, e, sizeof(*e));
	else
		rc = bpf_perf_event_output(ctx, &state_events, BPF_F_CURRENT_CPU, e, sizeof(*e));
	if (rc < 0)
		count_failure(e->kind == RETRANS ? OUTPUT_FAILURE : STATE_OUTPUT_FAILURE);
	return 0;
}

enum { TCP_EST = 1, TCP_SENT = 2, TCP_RECV = 3, TCP_CLOSED = 7, TCP_NEW_RECV = 12 };
const volatile __u64 history_ttl_ns = 24ULL * 60 * 60 * 1000000000ULL;

static __always_inline int same_endpoints(const struct history *h, const struct retrans_event *s)
{
	// inet_hash_connect 可能在 SYN_SENT 通知之后才给主动连接分配本地端口。
	return h->family == s->family && h->dst_port == s->dst_port &&
		(h->src_port == s->src_port || (!h->src_port && h->state == TCP_SENT)) &&
		!__builtin_memcmp(h->src_addr, s->src_addr, 16) &&
		!__builtin_memcmp(h->dst_addr, s->dst_addr, 16);
}

static __always_inline int tracked_retransmit(void *ctx, const struct sock *sk, struct retrans_event *s)
{
	struct socket_event e = { .sample = *s, .version = 2, .kind = RETRANS };
	e.netns = netns_inode(sk, RETRANS_ID_FAILURE);
	if (e.netns) {
		struct socket_key key = { .address = (__u64)sk, .netns = e.netns };
		const struct history *h = bpf_map_lookup_elem(&connections, &key);
		if (h && s->boot_ns >= h->last_ns && s->boot_ns - h->last_ns <= history_ttl_ns &&
		    s->state == h->state && same_endpoints(h, s)) {
			e.generation = h->generation;
			e.role = h->role;
		}
	}
	return submit_socket(ctx, &e);
}

static __always_inline void forget(const struct socket_key *key)
{
	if (bpf_map_delete_elem(&connections, key))
		count_failure(TRACKER_WRITE_FAILURE);
}

static __always_inline void start_generation(const struct socket_key *key, struct socket_event *e, __u8 role)
{
	__u32 zero = 0;
	__u64 *seq = bpf_map_lookup_elem(&sequence, &zero);
	if (!seq) {
		count_failure(TRACKER_WRITE_FAILURE);
		return;
	}
	struct history h = {
		.generation = __sync_fetch_and_add(seq, 1) + 1,
		.start_ns = e->sample.boot_ns, .last_ns = e->sample.boot_ns,
		.src_port = e->sample.src_port, .dst_port = e->sample.dst_port,
		.family = e->sample.family, .state = e->sample.state, .role = role,
		.established = e->sample.state == TCP_EST,
	};
	__builtin_memcpy(h.src_addr, e->sample.src_addr, 16);
	__builtin_memcpy(h.dst_addr, e->sample.dst_addr, 16);
	if (bpf_map_update_elem(&connections, key, &h, BPF_ANY)) {
		count_failure(TRACKER_WRITE_FAILURE);
		return;
	}
	e->generation = h.generation;
	e->role = role;
	e->observation = h.established ? ESTABLISHED : OPEN_STARTED;
}

static __always_inline void track_transition(const struct sock *sk, struct socket_event *e)
{
	struct retrans_event *s = &e->sample;
	struct socket_key key = { .address = (__u64)sk, .netns = e->netns };
	struct history *h = bpf_map_lookup_elem(&connections, &key);
	if (h && s->boot_ns < h->last_ns)
		return; // 迟到的通知不能回退当前代际。
	if (h && s->boot_ns - h->last_ns > history_ttl_ns) {
		forget(&key);
		count_failure(TRACKER_EXPIRED);
		h = 0;
	}
	if (e->old_state == TCP_CLOSED && s->state == TCP_SENT) {
		if (h) {
			forget(&key);
			count_failure(TRACKER_REPLACED);
		}
		start_generation(&key, e, ACTIVE);
		return;
	}
	if (h && (h->state != e->old_state || !same_endpoints(h, s))) {
		// 缺失中间转换或再次通知同一终态时，无法区分重用与重复。
		// 丢弃旧链，不在这条记录上另造一次被动建连成功。
		forget(&key);
		count_failure(TRACKER_DISCONTINUITY);
		return;
	}
	if (!h) {
		// 常规被动子连接在 accept 前尚未关联用户 socket。同开或中途启动时保留歧义。
		if ((e->old_state == TCP_RECV || e->old_state == TCP_NEW_RECV) && s->state == TCP_EST) {
			struct socket *socket;
			if (BPF_CORE_READ_INTO(&socket, sk, sk_socket))
				count_failure(STATE_ID_FAILURE);
			else if (!socket)
				start_generation(&key, e, PASSIVE);
		} else if (e->old_state == s->state)
			e->observation = DUPLICATE;
		return;
	}
	e->generation = h->generation;
	e->role = h->role;
	if (e->old_state == s->state) {
		e->observation = DUPLICATE;
		return;
	}
	if (s->state == TCP_CLOSED) {
		e->observation = h->established ? CLOSED : CLOSED_BEFORE_ESTABLISHED;
		forget(&key);
		return;
	}
	e->observation = TRANSITION;
	if (s->state == TCP_EST && !h->established) {
		e->observation = ESTABLISHED;
		if (h->role == ACTIVE)
			e->connect_ns = s->boot_ns - h->start_ns;
		h->established = 1;
	}
	h->src_port = s->src_port;
	h->last_ns = s->boot_ns;
	h->state = s->state;
}

SEC("tracepoint/sock/inet_sock_set_state")
int trace_state(struct trace_event_raw_inet_sock_set_state *ctx)
{
	struct socket_event e = {
		.sample.boot_ns = bpf_ktime_get_boot_ns(), .version = 2, .kind = STATE,
	};
	const struct sock *sk;
	__u16 protocol = 0, family;
	int old, new;
	switch (bpf_core_field_size(ctx->protocol)) {
	case 1:
		if (bpf_core_read(&protocol, 1, &ctx->protocol))
			goto read_error;
		break;
	case 2:
		if (BPF_CORE_READ_INTO(&protocol, ctx, protocol))
			goto read_error;
		break;
	default:
		goto read_error;
	}
	if (protocol != 6)
		return 0;
	if (BPF_CORE_READ_INTO(&family, ctx, family))
		goto read_error;
	e.sample.family = family;
	if (family == 2) {
		if (bpf_core_read(e.sample.src_addr, 4, &ctx->saddr) ||
		    bpf_core_read(e.sample.dst_addr, 4, &ctx->daddr))
			goto read_error;
	} else if (family == 10) {
		if (BPF_CORE_READ_INTO(&e.sample.src_addr, ctx, saddr_v6) ||
		    BPF_CORE_READ_INTO(&e.sample.dst_addr, ctx, daddr_v6))
			goto read_error;
	} else
		return 0;
	if (BPF_CORE_READ_INTO(&sk, ctx, skaddr) || !sk ||
	    BPF_CORE_READ_INTO(&old, ctx, oldstate) || BPF_CORE_READ_INTO(&new, ctx, newstate) ||
	    BPF_CORE_READ_INTO(&e.sample.src_port, ctx, sport) || BPF_CORE_READ_INTO(&e.sample.dst_port, ctx, dport))
		goto read_error;
	e.old_state = old;
	e.sample.state = new;
	e.netns = netns_inode(sk, STATE_ID_FAILURE);
	if (e.netns)
		track_transition(sk, &e);
	return submit_socket(ctx, &e);
read_error:
	count_failure(STATE_FIELD_FAILURE);
	// 无法解释的转换打断此前的连续性。能识别内核私有键时同时终止代际。
	if (!BPF_CORE_READ_INTO(&sk, ctx, skaddr) && sk) {
		struct socket_key key = { .address = (__u64)sk, .netns = netns_inode(sk, STATE_ID_FAILURE) };
		if (key.netns && bpf_map_lookup_elem(&connections, &key)) {
			forget(&key);
			count_failure(TRACKER_DISCONTINUITY);
		}
	}
	return 0;
}
