// SPDX-License-Identifier: GPL-2.0
// AEGIS - Network Monitor eBPF Program
//
// Tracks TCP/UDP connections, DNS queries, and socket operations for
// containerized workloads. Correlates all traffic to cgroup IDs for
// Kubernetes pod attribution. Feeds into NetworkPolicy/CiliumNetworkPolicy
// synthesis.

#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <linux/in.h>
#include <linux/in6.h>
#include <linux/socket.h>
#include <linux/types.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_core_read.h>

#define MAX_COMM_LEN 16
#define MAX_ENTRIES 10240
#define DNS_PORT 53
#define MAX_DNS_NAME 128

// Network event types
enum net_event_type {
    NET_EVENT_CONNECT    = 1,
    NET_EVENT_ACCEPT     = 2,
    NET_EVENT_CLOSE      = 3,
    NET_EVENT_BIND       = 4,
    NET_EVENT_LISTEN     = 5,
    NET_EVENT_DNS_QUERY  = 6,
    NET_EVENT_SENDMSG    = 7,
    NET_EVENT_RECVMSG    = 8,
};

// Protocol type
enum net_proto {
    PROTO_TCP  = 6,
    PROTO_UDP  = 17,
    PROTO_ICMP = 1,
};

// Network event emitted to userspace
struct net_event {
    __u64 timestamp_ns;
    __u64 cgroup_id;
    __u32 pid;
    __u32 tid;
    __u32 uid;
    __u32 event_type;     // enum net_event_type

    // Source
    __u32 saddr_v4;
    __u32 daddr_v4;
    __u8  saddr_v6[16];
    __u8  daddr_v6[16];
    __u16 sport;
    __u16 dport;

    __u8  protocol;       // TCP/UDP/ICMP
    __u8  ip_version;     // 4 or 6
    __u16 _pad;

    __u64 bytes_sent;
    __u64 bytes_recv;

    char comm[MAX_COMM_LEN];
};

// DNS query event (supplementary)
struct dns_event {
    __u64 timestamp_ns;
    __u64 cgroup_id;
    __u32 pid;
    __u32 tid;
    __u16 query_type;  // A=1, AAAA=28, CNAME=5, etc.
    __u16 query_len;
    char  query_name[MAX_DNS_NAME];
    char  comm[MAX_COMM_LEN];
};

// Connect args saved between enter/exit
struct connect_args {
    __u64 timestamp_ns;
    __u32 pid;
    __u32 tid;
    __u32 uid;
    __u32 fd;
    __u64 addr_ptr;
    __u32 addrlen;
    char  comm[MAX_COMM_LEN];
};

// Map: perf output for network events
struct {
    __uint(type, BPF_MAP_TYPE_PERF_EVENT_ARRAY);
    __uint(key_size, sizeof(__u32));
    __uint(value_size, sizeof(__u32));
} net_events SEC(".maps");

// Map: perf output for DNS events
struct {
    __uint(type, BPF_MAP_TYPE_PERF_EVENT_ARRAY);
    __uint(key_size, sizeof(__u32));
    __uint(value_size, sizeof(__u32));
} dns_events SEC(".maps");

// Map: connection tracking (keyed by pid_tgid + fd)
struct conn_key {
    __u64 pid_tgid;
    __u32 fd;
    __u32 _pad;
};

struct conn_info {
    __u32 saddr_v4;
    __u32 daddr_v4;
    __u16 sport;
    __u16 dport;
    __u8  protocol;
    __u8  ip_version;
    __u16 _pad;
    __u64 bytes_sent;
    __u64 bytes_recv;
    __u64 cgroup_id;
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, MAX_ENTRIES);
    __type(key, struct conn_key);
    __type(value, struct conn_info);
} connections SEC(".maps");

// Map: inflight connect() calls
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, MAX_ENTRIES);
    __type(key, __u64);
    __type(value, struct connect_args);
} connect_inflight SEC(".maps");

// Map: per-cgroup connection counts
struct cgroup_net_stats {
    __u64 total_connections;
    __u64 total_bytes_sent;
    __u64 total_bytes_recv;
    __u64 unique_dst_ips;
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 4096);
    __type(key, __u64);
    __type(value, struct cgroup_net_stats);
} cgroup_stats SEC(".maps");

// Map: traced cgroups filter
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 4096);
    __type(key, __u64);
    __type(value, __u8);
} traced_cgroups SEC(".maps");

static __always_inline int should_trace(void)
{
    __u64 cgroup_id = bpf_get_current_cgroup_id();
    __u8 *val = bpf_map_lookup_elem(&traced_cgroups, &cgroup_id);
    return val != NULL;
}

// ──────────────────────────────────────────────
// Kprobe: tcp_connect (outbound TCP connections)
// ──────────────────────────────────────────────

SEC("kprobe/tcp_connect")
int kprobe_tcp_connect(struct pt_regs *ctx)
{
    if (!should_trace())
        return 0;

    struct sock *sk = (struct sock *)PT_REGS_PARM1(ctx);
    if (!sk)
        return 0;

    struct net_event event = {};
    event.timestamp_ns = bpf_ktime_get_ns();
    event.cgroup_id = bpf_get_current_cgroup_id();
    event.event_type = NET_EVENT_CONNECT;
    event.protocol = PROTO_TCP;

    __u64 pid_tgid = bpf_get_current_pid_tgid();
    event.pid = pid_tgid >> 32;
    event.tid = (__u32)pid_tgid;

    __u64 uid_gid = bpf_get_current_uid_gid();
    event.uid = uid_gid;

    // Read socket addresses
    __u16 family = 0;
    BPF_CORE_READ_INTO(&family, sk, __sk_common.skc_family);

    if (family == AF_INET) {
        event.ip_version = 4;
        BPF_CORE_READ_INTO(&event.saddr_v4, sk, __sk_common.skc_rcv_saddr);
        BPF_CORE_READ_INTO(&event.daddr_v4, sk, __sk_common.skc_daddr);
        BPF_CORE_READ_INTO(&event.sport, sk, __sk_common.skc_num);
        __u16 dport = 0;
        BPF_CORE_READ_INTO(&dport, sk, __sk_common.skc_dport);
        event.dport = bpf_ntohs(dport);
    } else if (family == AF_INET6) {
        event.ip_version = 6;
        BPF_CORE_READ_INTO(&event.saddr_v6, sk, __sk_common.skc_v6_rcv_saddr);
        BPF_CORE_READ_INTO(&event.daddr_v6, sk, __sk_common.skc_v6_daddr);
        BPF_CORE_READ_INTO(&event.sport, sk, __sk_common.skc_num);
        __u16 dport = 0;
        BPF_CORE_READ_INTO(&dport, sk, __sk_common.skc_dport);
        event.dport = bpf_ntohs(dport);
    }

    bpf_get_current_comm(&event.comm, sizeof(event.comm));

    // Update cgroup stats
    struct cgroup_net_stats *stats = bpf_map_lookup_elem(&cgroup_stats, &event.cgroup_id);
    if (stats) {
        __sync_fetch_and_add(&stats->total_connections, 1);
    } else {
        struct cgroup_net_stats new_stats = { .total_connections = 1 };
        bpf_map_update_elem(&cgroup_stats, &event.cgroup_id, &new_stats, BPF_ANY);
    }

    bpf_perf_event_output(ctx, &net_events, BPF_F_CURRENT_CPU,
                          &event, sizeof(event));

    return 0;
}

// ──────────────────────────────────────────────
// Kprobe: inet_csk_accept (inbound TCP connections)
// ──────────────────────────────────────────────

SEC("kretprobe/inet_csk_accept")
int kretprobe_inet_csk_accept(struct pt_regs *ctx)
{
    if (!should_trace())
        return 0;

    struct sock *sk = (struct sock *)PT_REGS_RC(ctx);
    if (!sk)
        return 0;

    struct net_event event = {};
    event.timestamp_ns = bpf_ktime_get_ns();
    event.cgroup_id = bpf_get_current_cgroup_id();
    event.event_type = NET_EVENT_ACCEPT;
    event.protocol = PROTO_TCP;

    __u64 pid_tgid = bpf_get_current_pid_tgid();
    event.pid = pid_tgid >> 32;
    event.tid = (__u32)pid_tgid;

    __u16 family = 0;
    BPF_CORE_READ_INTO(&family, sk, __sk_common.skc_family);

    if (family == AF_INET) {
        event.ip_version = 4;
        BPF_CORE_READ_INTO(&event.saddr_v4, sk, __sk_common.skc_rcv_saddr);
        BPF_CORE_READ_INTO(&event.daddr_v4, sk, __sk_common.skc_rcv_saddr);
        BPF_CORE_READ_INTO(&event.sport, sk, __sk_common.skc_num);
        __u16 dport = 0;
        BPF_CORE_READ_INTO(&dport, sk, __sk_common.skc_dport);
        event.dport = bpf_ntohs(dport);
    } else if (family == AF_INET6) {
        event.ip_version = 6;
        BPF_CORE_READ_INTO(&event.saddr_v6, sk, __sk_common.skc_v6_rcv_saddr);
        BPF_CORE_READ_INTO(&event.daddr_v6, sk, __sk_common.skc_v6_daddr);
        BPF_CORE_READ_INTO(&event.sport, sk, __sk_common.skc_num);
        __u16 dport = 0;
        BPF_CORE_READ_INTO(&dport, sk, __sk_common.skc_dport);
        event.dport = bpf_ntohs(dport);
    }

    bpf_get_current_comm(&event.comm, sizeof(event.comm));

    bpf_perf_event_output(ctx, &net_events, BPF_F_CURRENT_CPU,
                          &event, sizeof(event));

    return 0;
}

// ──────────────────────────────────────────────
// Kprobe: udp_sendmsg (outbound UDP, including DNS)
// ──────────────────────────────────────────────

SEC("kprobe/udp_sendmsg")
int kprobe_udp_sendmsg(struct pt_regs *ctx)
{
    if (!should_trace())
        return 0;

    struct sock *sk = (struct sock *)PT_REGS_PARM1(ctx);
    if (!sk)
        return 0;

    struct net_event event = {};
    event.timestamp_ns = bpf_ktime_get_ns();
    event.cgroup_id = bpf_get_current_cgroup_id();
    event.event_type = NET_EVENT_SENDMSG;
    event.protocol = PROTO_UDP;

    __u64 pid_tgid = bpf_get_current_pid_tgid();
    event.pid = pid_tgid >> 32;
    event.tid = (__u32)pid_tgid;

    __u16 family = 0;
    BPF_CORE_READ_INTO(&family, sk, __sk_common.skc_family);

    if (family == AF_INET) {
        event.ip_version = 4;
        BPF_CORE_READ_INTO(&event.saddr_v4, sk, __sk_common.skc_rcv_saddr);
        BPF_CORE_READ_INTO(&event.daddr_v4, sk, __sk_common.skc_daddr);
        BPF_CORE_READ_INTO(&event.sport, sk, __sk_common.skc_num);
        __u16 dport = 0;
        BPF_CORE_READ_INTO(&dport, sk, __sk_common.skc_dport);
        event.dport = bpf_ntohs(dport);
    }

    bpf_get_current_comm(&event.comm, sizeof(event.comm));

    bpf_perf_event_output(ctx, &net_events, BPF_F_CURRENT_CPU,
                          &event, sizeof(event));

    return 0;
}

// ──────────────────────────────────────────────
// Kprobe: tcp_close (connection teardown tracking)
// ──────────────────────────────────────────────

SEC("kprobe/tcp_close")
int kprobe_tcp_close(struct pt_regs *ctx)
{
    if (!should_trace())
        return 0;

    struct sock *sk = (struct sock *)PT_REGS_PARM1(ctx);
    if (!sk)
        return 0;

    struct net_event event = {};
    event.timestamp_ns = bpf_ktime_get_ns();
    event.cgroup_id = bpf_get_current_cgroup_id();
    event.event_type = NET_EVENT_CLOSE;
    event.protocol = PROTO_TCP;

    __u64 pid_tgid = bpf_get_current_pid_tgid();
    event.pid = pid_tgid >> 32;
    event.tid = (__u32)pid_tgid;

    __u16 family = 0;
    BPF_CORE_READ_INTO(&family, sk, __sk_common.skc_family);

    if (family == AF_INET) {
        event.ip_version = 4;
        BPF_CORE_READ_INTO(&event.saddr_v4, sk, __sk_common.skc_rcv_saddr);
        BPF_CORE_READ_INTO(&event.daddr_v4, sk, __sk_common.skc_daddr);
        BPF_CORE_READ_INTO(&event.sport, sk, __sk_common.skc_num);
        __u16 dport = 0;
        BPF_CORE_READ_INTO(&dport, sk, __sk_common.skc_dport);
        event.dport = bpf_ntohs(dport);
    }

    // Read bytes transferred from socket
    BPF_CORE_READ_INTO(&event.bytes_sent, sk, sk_wmem_queued);
    BPF_CORE_READ_INTO(&event.bytes_recv, sk, sk_backlog.len);

    bpf_get_current_comm(&event.comm, sizeof(event.comm));

    // Update cgroup byte counters
    struct cgroup_net_stats *stats = bpf_map_lookup_elem(&cgroup_stats, &event.cgroup_id);
    if (stats) {
        __sync_fetch_and_add(&stats->total_bytes_sent, event.bytes_sent);
        __sync_fetch_and_add(&stats->total_bytes_recv, event.bytes_recv);
    }

    bpf_perf_event_output(ctx, &net_events, BPF_F_CURRENT_CPU,
                          &event, sizeof(event));

    return 0;
}

// ──────────────────────────────────────────────
// Socket filter: capture DNS query names
// ──────────────────────────────────────────────

SEC("cgroup_skb/egress")
int cgroup_dns_filter(struct __sk_buff *skb)
{
    // Only process UDP packets to port 53
    void *data = (void *)(long)skb->data;
    void *data_end = (void *)(long)skb->data_end;

    struct iphdr *ip = data;
    if ((void *)(ip + 1) > data_end)
        return 1; // pass through

    if (ip->protocol != IPPROTO_UDP)
        return 1;

    struct udphdr *udp = (struct udphdr *)((void *)ip + (ip->ihl * 4));
    if ((void *)(udp + 1) > data_end)
        return 1;

    __u16 dest_port = bpf_ntohs(udp->dest);
    if (dest_port != DNS_PORT)
        return 1;

    // This is a DNS query - extract the query name
    struct dns_event event = {};
    event.timestamp_ns = bpf_ktime_get_ns();
    event.cgroup_id = bpf_get_current_cgroup_id();

    __u64 pid_tgid = bpf_get_current_pid_tgid();
    event.pid = pid_tgid >> 32;
    event.tid = (__u32)pid_tgid;

    bpf_get_current_comm(&event.comm, sizeof(event.comm));

    // DNS header starts after UDP header
    unsigned char *dns_data = (unsigned char *)(udp + 1);
    if ((void *)(dns_data + 12) > data_end)
        return 1;

    // Skip DNS header (12 bytes), read QNAME
    unsigned char *qname_start = dns_data + 12;
    int name_len = 0;

    // Parse DNS label format into dotted notation
    #pragma unroll
    for (int i = 0; i < 64; i++) {
        unsigned char *label_ptr = qname_start + name_len;
        if ((void *)(label_ptr + 1) > data_end)
            break;

        unsigned char label_len = *label_ptr;
        if (label_len == 0)
            break;

        if (name_len > 0 && name_len < MAX_DNS_NAME - 1) {
            event.query_name[name_len] = '.';
            name_len++;
        }

        // Copy label bytes
        for (int j = 0; j < label_len && j < 63; j++) {
            unsigned char *ch = label_ptr + 1 + j;
            if ((void *)(ch + 1) > data_end)
                goto done;
            if (name_len < MAX_DNS_NAME - 1) {
                event.query_name[name_len] = *ch;
                name_len++;
            }
        }
        name_len = name_len; // advance past label length byte
        qname_start = label_ptr + 1 + label_len;
        name_len = qname_start - (dns_data + 12);
    }

done:
    event.query_len = name_len;

    // Read query type (2 bytes after null terminator)
    unsigned char *qtype_ptr = qname_start + 1;
    if ((void *)(qtype_ptr + 2) <= data_end) {
        event.query_type = (qtype_ptr[0] << 8) | qtype_ptr[1];
    }

    bpf_perf_event_output(skb, &dns_events, BPF_F_CURRENT_CPU,
                          &event, sizeof(event));

    return 1; // always pass through
}

char LICENSE[] SEC("license") = "GPL";
__u32 _version SEC("version") = 1;
