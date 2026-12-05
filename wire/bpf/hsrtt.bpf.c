// Handshake round trip time, measured on the server's own network interface by two TC programs.
//
// egress  : the server sends SYN-ACK, so remember when, keyed by the connection.
// ingress : the client's first ACK arrives, so the gap since the SYN-ACK is one network round trip
//           (server to client and back). The entry is deleted so a later ACK on the same connection is ignored.
//
// Nothing here parses the HTTP request or the client's clock: only the server's monotonic clock is read, twice.
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/pkt_cls.h>
#include <linux/tcp.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>

#define PROTO_TCP 6 /* IPPROTO_TCP lives in a userspace header the BPF build does not include */

struct conn {
    __u32 server;
    __u32 client;
    __u16 sport;
    __u16 cport;
};

struct event {
    __u32 client;
    __u16 cport;
    __u16 sport;
    __u64 rtt_ns;
};

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 4096);
    __type(key, struct conn);
    __type(value, __u64);
} synack_at SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 16);
} events SEC(".maps");

static __always_inline struct tcphdr *tcp_of(struct __sk_buff *skb, struct iphdr **ip_out) {
    void *data = (void *)(long)skb->data;
    void *end = (void *)(long)skb->data_end;
    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > end || eth->h_proto != bpf_htons(ETH_P_IP))
        return 0;
    struct iphdr *ip = (void *)(eth + 1);
    if ((void *)(ip + 1) > end || ip->protocol != PROTO_TCP || ip->ihl < 5)
        return 0;
    struct tcphdr *tcp = (void *)ip + ip->ihl * 4;
    if ((void *)(tcp + 1) > end)
        return 0;
    *ip_out = ip;
    return tcp;
}

SEC("tc")
int hs_egress(struct __sk_buff *skb) {
    struct iphdr *ip;
    struct tcphdr *tcp = tcp_of(skb, &ip);
    if (!tcp || !tcp->syn || !tcp->ack)
        return TC_ACT_OK;
    struct conn key = {.server = ip->saddr, .client = ip->daddr, .sport = tcp->source, .cport = tcp->dest};
    __u64 now = bpf_ktime_get_ns();
    bpf_map_update_elem(&synack_at, &key, &now, BPF_ANY);
    return TC_ACT_OK;
}

SEC("tc")
int hs_ingress(struct __sk_buff *skb) {
    struct iphdr *ip;
    struct tcphdr *tcp = tcp_of(skb, &ip);
    if (!tcp || !tcp->ack || tcp->syn || tcp->rst)
        return TC_ACT_OK;
    struct conn key = {.server = ip->daddr, .client = ip->saddr, .sport = tcp->dest, .cport = tcp->source};
    __u64 *sent = bpf_map_lookup_elem(&synack_at, &key);
    if (!sent)
        return TC_ACT_OK;
    __u64 rtt = bpf_ktime_get_ns() - *sent;
    bpf_map_delete_elem(&synack_at, &key);
    struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e)
        return TC_ACT_OK;
    e->client = key.client;
    e->cport = bpf_ntohs(key.cport);
    e->sport = bpf_ntohs(key.sport);
    e->rtt_ns = rtt;
    bpf_ringbuf_submit(e, 0);
    return TC_ACT_OK;
}

char LICENSE[] SEC("license") = "GPL";
