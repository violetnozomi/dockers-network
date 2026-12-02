// SPDX-License-Identifier: (GPL-2.0-only OR MIT)
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

struct packet_filter {
    __u8 address[16];
    __u16 port;
    __u8 family, pad;
};

struct packet_event {
    __u64 boot_ns;
    __u8 src[16], dst[16];
    __u32 seq, ack, ifindex, packet_len, data_len, gso_segs;
    __u16 sport, dport, flags;
    __u8 family, direction;
};
_Static_assert(sizeof(struct packet_event) == 72, "packet event ABI");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct packet_filter);
} filter SEC(".maps");
struct {
    __uint(type, BPF_MAP_TYPE_PERF_EVENT_ARRAY);
    __uint(key_size, 4);
    __uint(value_size, 4);
} packets SEC(".maps");

enum count_key { SHORT_HEADER, SKIPPED_FRAGMENT, UNSUPPORTED_IPV6, SELECTED, OUTPUT_FAILURE };
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 5);
    __type(key, __u32);
    __type(value, __u64);
} counts SEC(".maps");

static __always_inline void count(__u32 k)
{
    __u64 *v = bpf_map_lookup_elem(&counts, &k);
    if (v)
        __sync_fetch_and_add(v, 1);
}

struct ip4_header {
    __u8 vhl, tos;
    __be16 length, id, frag;
    __u8 ttl, proto;
    __be16 sum;
    __u8 src[4], dst[4];
};
struct ip6_header {
    __be32 version;
    __be16 length;
    __u8 next, hops, src[16], dst[16];
};
struct tcp_header {
    __be16 sport, dport;
    __be32 seq, ack;
    __u8 offset, flags;
    __be16 window, sum, urgent;
};

static __noinline void emit(struct __sk_buff *skb, struct packet_event *e)
{
    count(SELECTED);
    if (bpf_perf_event_output(skb, &packets, BPF_F_CURRENT_CPU, e, sizeof(*e)) < 0)
        count(OUTPUT_FAILURE);
}

// 固定长度读取止于 TCP 首部。TCX_NEXT 继续执行后续分类器。
static __always_inline int observe(struct __sk_buff *skb, __u8 direction)
{
    struct packet_event e = {};
    __u32 key = 0, pos = 14, tcp_bytes;
    const struct packet_filter *f = bpf_map_lookup_elem(&filter, &key);
    __be16 ether;
    if (!f || !f->port)
        return -1;
    if (bpf_skb_load_bytes(skb, 12, &ether, sizeof(ether)))
        goto short_header;
    #pragma unroll
    for (int i = 0; i < 2; i++) {
        if (ether != bpf_htons(0x8100) && ether != bpf_htons(0x88a8))
            break;
        if (bpf_skb_load_bytes(skb, pos+2, &ether, sizeof(ether)))
            goto short_header;
        pos += 4;
    }
    if (ether == bpf_htons(0x0800) && f->family == 4) {
        struct ip4_header ip;
        if (bpf_skb_load_bytes(skb, pos, &ip, sizeof(ip)))
            goto short_header;
        if (ip.proto != 6)
            return -1;
        if (ip.frag & bpf_htons(0x3fff)) {
            count(SKIPPED_FRAGMENT);
            return -1;
        }
        __u32 ihl = (ip.vhl & 15) * 4, total = bpf_ntohs(ip.length);
        if (ip.vhl >> 4 != 4 || ihl < 20 || total < ihl || pos + total > skb->len)
            goto short_header;
        __builtin_memcpy(e.src, ip.src, 4);
        __builtin_memcpy(e.dst, ip.dst, 4);
        pos += ihl;
        tcp_bytes = total - ihl;
        e.family = 4;
    } else if (ether == bpf_htons(0x86dd) && f->family == 6) {
        struct ip6_header ip;
        if (bpf_skb_load_bytes(skb, pos, &ip, sizeof(ip)))
            goto short_header;
        if ((bpf_ntohl(ip.version) >> 28) != 6)
            goto short_header;
        if (ip.next != 6 || !ip.length) {
            if (ip.next == 44)
                count(SKIPPED_FRAGMENT);
            else if (ip.next == 0 || ip.next == 43 || ip.next == 60 || ip.next == 51 || !ip.length)
                count(UNSUPPORTED_IPV6);
            return -1;
        }
        __builtin_memcpy(e.src, ip.src, 16);
        __builtin_memcpy(e.dst, ip.dst, 16);
        pos += 40;
        tcp_bytes = bpf_ntohs(ip.length);
        if (pos + tcp_bytes > skb->len)
            goto short_header;
        e.family = 6;
    } else {
        return -1;
    }
    struct tcp_header tcp;
    if (tcp_bytes < sizeof(tcp) || bpf_skb_load_bytes(skb, pos, &tcp, sizeof(tcp)))
        goto short_header;
    __u32 hlen = (tcp.offset >> 4) * 4;
    if (hlen < 20 || hlen > tcp_bytes)
        goto short_header;
    e.sport = bpf_ntohs(tcp.sport);
    e.dport = bpf_ntohs(tcp.dport);
    if (!((e.sport == f->port && !__builtin_memcmp(e.src, f->address, 16)) ||
          (e.dport == f->port && !__builtin_memcmp(e.dst, f->address, 16))))
        return -1;
    e.boot_ns = bpf_ktime_get_boot_ns();
    e.ifindex = skb->ifindex;
    e.direction = direction;
    e.flags = tcp.flags | ((tcp.offset & 1) << 8);
    e.seq = bpf_ntohl(tcp.seq);
    e.ack = bpf_ntohl(tcp.ack);
    e.packet_len = skb->len;
    e.data_len = tcp_bytes - hlen;
    e.gso_segs = skb->gso_segs;
    emit(skb, &e);
    return -1;
short_header:
    count(SHORT_HEADER);
    return -1;
}
SEC("tcx/ingress") int packet_in(struct __sk_buff *skb) { return observe(skb, 1); }
SEC("tcx/egress") int packet_out(struct __sk_buff *skb) { return observe(skb, 2); }
char LICENSE[] SEC("license") = "Dual MIT/GPL";
