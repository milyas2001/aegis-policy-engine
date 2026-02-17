// SPDX-License-Identifier: GPL-2.0
// AEGIS - Syscall Monitor eBPF Program
//
// Traces all syscalls made by containerized workloads, correlating them
// to cgroup IDs (i.e., Kubernetes pods). Emits events to userspace via
// a perf ring buffer for behavioral profile construction.

#include <linux/bpf.h>
#include <linux/ptrace.h>
#include <linux/sched.h>
#include <linux/types.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

#define MAX_COMM_LEN 16
#define MAX_ARGS 6
#define TASK_COMM_LEN 16
#define MAX_ENTRIES 10240

// Syscall event structure emitted to userspace
struct syscall_event {
    __u64 timestamp_ns;
    __u64 cgroup_id;
    __u32 pid;
    __u32 tid;
    __u32 uid;
    __u32 gid;
    __u32 syscall_nr;
    __s64 ret;
    __u64 args[MAX_ARGS];
    char comm[MAX_COMM_LEN];
    __u8 is_enter; // 1 = enter, 0 = exit
};

// Configuration: filter by cgroup ID (0 = trace all)
struct config {
    __u64 target_cgroup_id;
    __u32 filter_enabled;
    __u32 _pad;
};

// Map: per-CPU array for config
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct config);
} aegis_config SEC(".maps");

// Map: perf event output for syscall events
struct {
    __uint(type, BPF_MAP_TYPE_PERF_EVENT_ARRAY);
    __uint(key_size, sizeof(__u32));
    __uint(value_size, sizeof(__u32));
} syscall_events SEC(".maps");

// Map: per-syscall invocation counter (indexed by syscall number)
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, MAX_ENTRIES);
    __type(key, __u64);   // (cgroup_id << 32) | syscall_nr
    __type(value, __u64); // count
} syscall_counts SEC(".maps");

// Map: store enter args for correlation on exit
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, MAX_ENTRIES);
    __type(key, __u64);   // pid_tgid
    __type(value, struct syscall_event);
} inflight SEC(".maps");

// Map: set of allowed cgroup IDs to trace
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 4096);
    __type(key, __u64);
    __type(value, __u8);
} traced_cgroups SEC(".maps");

static __always_inline int should_trace(void)
{
    __u64 cgroup_id = bpf_get_current_cgroup_id();
    __u32 key = 0;
    struct config *cfg;

    cfg = bpf_map_lookup_elem(&aegis_config, &key);
    if (!cfg)
        return 1; // default: trace everything

    if (!cfg->filter_enabled)
        return 1;

    // Check if this cgroup is in our traced set
    __u8 *val = bpf_map_lookup_elem(&traced_cgroups, &cgroup_id);
    if (val)
        return 1;

    // Or check specific target
    if (cfg->target_cgroup_id != 0 && cfg->target_cgroup_id == cgroup_id)
        return 1;

    return 0;
}

static __always_inline void update_syscall_count(__u64 cgroup_id, __u32 syscall_nr)
{
    __u64 key = (cgroup_id << 32) | syscall_nr;
    __u64 *count = bpf_map_lookup_elem(&syscall_counts, &key);
    if (count) {
        __sync_fetch_and_add(count, 1);
    } else {
        __u64 init_val = 1;
        bpf_map_update_elem(&syscall_counts, &key, &init_val, BPF_ANY);
    }
}

// Tracepoint: raw_syscalls/sys_enter
SEC("tracepoint/raw_syscalls/sys_enter")
int tracepoint_sys_enter(struct trace_event_raw_sys_enter *ctx)
{
    if (!should_trace())
        return 0;

    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 pid = pid_tgid >> 32;
    __u32 tid = (__u32)pid_tgid;
    __u64 uid_gid = bpf_get_current_uid_gid();

    struct syscall_event event = {};
    event.timestamp_ns = bpf_ktime_get_ns();
    event.cgroup_id = bpf_get_current_cgroup_id();
    event.pid = pid;
    event.tid = tid;
    event.uid = (__u32)uid_gid;
    event.gid = uid_gid >> 32;
    event.syscall_nr = ctx->id;
    event.is_enter = 1;

    // Capture syscall arguments
    event.args[0] = ctx->args[0];
    event.args[1] = ctx->args[1];
    event.args[2] = ctx->args[2];
    event.args[3] = ctx->args[3];
    event.args[4] = ctx->args[4];
    event.args[5] = ctx->args[5];

    bpf_get_current_comm(&event.comm, sizeof(event.comm));

    // Store for exit correlation
    bpf_map_update_elem(&inflight, &pid_tgid, &event, BPF_ANY);

    // Update per-cgroup syscall counter
    update_syscall_count(event.cgroup_id, event.syscall_nr);

    // Emit enter event
    bpf_perf_event_output(ctx, &syscall_events, BPF_F_CURRENT_CPU,
                          &event, sizeof(event));

    return 0;
}

// Tracepoint: raw_syscalls/sys_exit
SEC("tracepoint/raw_syscalls/sys_exit")
int tracepoint_sys_exit(struct trace_event_raw_sys_exit *ctx)
{
    __u64 pid_tgid = bpf_get_current_pid_tgid();

    struct syscall_event *enter_event = bpf_map_lookup_elem(&inflight, &pid_tgid);
    if (!enter_event)
        return 0;

    struct syscall_event event = *enter_event;
    event.ret = ctx->ret;
    event.is_enter = 0;
    event.timestamp_ns = bpf_ktime_get_ns();

    bpf_perf_event_output(ctx, &syscall_events, BPF_F_CURRENT_CPU,
                          &event, sizeof(event));

    bpf_map_delete_elem(&inflight, &pid_tgid);

    return 0;
}

// kprobe alternative for finer-grained tracing of specific syscalls
SEC("kprobe/__x64_sys_execve")
int kprobe_execve(struct pt_regs *ctx)
{
    if (!should_trace())
        return 0;

    struct syscall_event event = {};
    event.timestamp_ns = bpf_ktime_get_ns();
    event.cgroup_id = bpf_get_current_cgroup_id();

    __u64 pid_tgid = bpf_get_current_pid_tgid();
    event.pid = pid_tgid >> 32;
    event.tid = (__u32)pid_tgid;

    __u64 uid_gid = bpf_get_current_uid_gid();
    event.uid = (__u32)uid_gid;
    event.gid = uid_gid >> 32;

    event.syscall_nr = 59; // __NR_execve on x86_64
    event.is_enter = 1;

    bpf_get_current_comm(&event.comm, sizeof(event.comm));

    // Read filename pointer from first arg
    event.args[0] = PT_REGS_PARM1(ctx);

    bpf_perf_event_output(ctx, &syscall_events, BPF_F_CURRENT_CPU,
                          &event, sizeof(event));

    return 0;
}

SEC("kprobe/__x64_sys_clone")
int kprobe_clone(struct pt_regs *ctx)
{
    if (!should_trace())
        return 0;

    struct syscall_event event = {};
    event.timestamp_ns = bpf_ktime_get_ns();
    event.cgroup_id = bpf_get_current_cgroup_id();

    __u64 pid_tgid = bpf_get_current_pid_tgid();
    event.pid = pid_tgid >> 32;
    event.tid = (__u32)pid_tgid;

    event.syscall_nr = 56; // __NR_clone
    event.is_enter = 1;
    event.args[0] = PT_REGS_PARM1(ctx); // clone flags

    bpf_get_current_comm(&event.comm, sizeof(event.comm));

    bpf_perf_event_output(ctx, &syscall_events, BPF_F_CURRENT_CPU,
                          &event, sizeof(event));

    return 0;
}

char LICENSE[] SEC("license") = "GPL";
__u32 _version SEC("version") = 1;
