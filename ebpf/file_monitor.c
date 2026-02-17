// SPDX-License-Identifier: GPL-2.0
// AEGIS - File Access Monitor eBPF Program
//
// Tracks file open, read, write, unlink, rename, chmod, and chown
// operations by containerized workloads. Resolves file paths via
// dentry walking. Feeds into AppArmor and seccomp profile synthesis.

#include <linux/bpf.h>
#include <linux/ptrace.h>
#include <linux/sched.h>
#include <linux/fs.h>
#include <linux/dcache.h>
#include <linux/types.h>
#include <linux/stat.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

#define MAX_COMM_LEN 16
#define MAX_PATH_LEN 256
#define MAX_PATH_DEPTH 20
#define MAX_ENTRIES 10240

// File event types
enum file_event_type {
    FILE_EVENT_OPEN    = 1,
    FILE_EVENT_READ    = 2,
    FILE_EVENT_WRITE   = 3,
    FILE_EVENT_CLOSE   = 4,
    FILE_EVENT_UNLINK  = 5,
    FILE_EVENT_RENAME  = 6,
    FILE_EVENT_CHMOD   = 7,
    FILE_EVENT_CHOWN   = 8,
    FILE_EVENT_MKDIR   = 9,
    FILE_EVENT_RMDIR   = 10,
    FILE_EVENT_MMAP    = 11,
    FILE_EVENT_EXEC    = 12,
};

// File event emitted to userspace
struct file_event {
    __u64 timestamp_ns;
    __u64 cgroup_id;
    __u32 pid;
    __u32 tid;
    __u32 uid;
    __u32 gid;
    __u32 event_type;    // enum file_event_type
    __u32 flags;         // open flags (O_RDONLY, O_WRONLY, etc.)
    __u32 mode;          // file mode / permissions
    __s32 ret;           // return value (fd or error)
    __u64 inode;
    __u64 dev;
    __u64 size;
    char  path[MAX_PATH_LEN];
    char  comm[MAX_COMM_LEN];
};

// Map: perf output for file events
struct {
    __uint(type, BPF_MAP_TYPE_PERF_EVENT_ARRAY);
    __uint(key_size, sizeof(__u32));
    __uint(value_size, sizeof(__u32));
} file_events SEC(".maps");

// Map: inflight openat calls (store args between enter/exit)
struct open_args {
    __u64 timestamp_ns;
    __u64 cgroup_id;
    __u32 pid;
    __u32 tid;
    __u32 uid;
    __u32 gid;
    __u32 flags;
    __u32 mode;
    char  path[MAX_PATH_LEN];
    char  comm[MAX_COMM_LEN];
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, MAX_ENTRIES);
    __type(key, __u64);
    __type(value, struct open_args);
} open_inflight SEC(".maps");

// Map: per-cgroup file access counters
struct file_access_key {
    __u64 cgroup_id;
    __u32 event_type;
    __u32 _pad;
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, MAX_ENTRIES);
    __type(key, struct file_access_key);
    __type(value, __u64);
} file_access_counts SEC(".maps");

// Map: per-cgroup unique paths accessed (for profiling)
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, MAX_ENTRIES);
    __type(key, __u64);   // hash of (cgroup_id, path)
    __type(value, __u8);  // marker
} unique_paths SEC(".maps");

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

static __always_inline void update_file_count(__u64 cgroup_id, __u32 event_type)
{
    struct file_access_key key = {
        .cgroup_id = cgroup_id,
        .event_type = event_type,
    };
    __u64 *count = bpf_map_lookup_elem(&file_access_counts, &key);
    if (count) {
        __sync_fetch_and_add(count, 1);
    } else {
        __u64 init_val = 1;
        bpf_map_update_elem(&file_access_counts, &key, &init_val, BPF_ANY);
    }
}

// Resolve file path from dentry by walking parent chain
static __always_inline int resolve_path_from_dentry(struct dentry *dentry, char *buf, int buflen)
{
    // We build path in reverse by reading each dentry name
    // This is a simplified approach; full path resolution needs
    // multiple iterations bounded by MAX_PATH_DEPTH.
    struct dentry *d = dentry;
    int pos = buflen - 1;
    buf[pos] = '\0';

    #pragma unroll
    for (int i = 0; i < MAX_PATH_DEPTH; i++) {
        struct dentry *parent = NULL;
        BPF_CORE_READ_INTO(&parent, d, d_parent);

        if (!parent || parent == d)
            break;

        struct qstr d_name;
        BPF_CORE_READ_INTO(&d_name, d, d_name);

        unsigned int name_len = d_name.len;
        if (name_len == 0 || name_len > 255)
            break;

        // Bounds check
        if (pos < (int)(name_len + 1))
            break;

        pos -= name_len;

        // Read the name
        const unsigned char *name = d_name.name;
        bpf_probe_read_kernel(&buf[pos], name_len & 0xFF, name);

        pos--;
        buf[pos] = '/';

        d = parent;
    }

    // If we didn't start at root, prepend /
    if (pos > 0) {
        // Shift to beginning
        int len = buflen - pos;
        #pragma unroll
        for (int i = 0; i < MAX_PATH_LEN && i < len; i++) {
            buf[i] = buf[pos + i];
        }
    }

    return 0;
}

// ──────────────────────────────────────────────
// Tracepoint: sys_enter_openat
// ──────────────────────────────────────────────

SEC("tracepoint/syscalls/sys_enter_openat")
int tracepoint_sys_enter_openat(struct trace_event_raw_sys_enter *ctx)
{
    if (!should_trace())
        return 0;

    __u64 pid_tgid = bpf_get_current_pid_tgid();

    struct open_args args = {};
    args.timestamp_ns = bpf_ktime_get_ns();
    args.cgroup_id = bpf_get_current_cgroup_id();
    args.pid = pid_tgid >> 32;
    args.tid = (__u32)pid_tgid;

    __u64 uid_gid = bpf_get_current_uid_gid();
    args.uid = (__u32)uid_gid;
    args.gid = uid_gid >> 32;

    // args: dirfd, pathname, flags, mode
    const char *pathname = (const char *)ctx->args[1];
    args.flags = (__u32)ctx->args[2];
    args.mode = (__u32)ctx->args[3];

    bpf_probe_read_user_str(args.path, sizeof(args.path), pathname);
    bpf_get_current_comm(&args.comm, sizeof(args.comm));

    bpf_map_update_elem(&open_inflight, &pid_tgid, &args, BPF_ANY);

    return 0;
}

// ──────────────────────────────────────────────
// Tracepoint: sys_exit_openat
// ──────────────────────────────────────────────

SEC("tracepoint/syscalls/sys_exit_openat")
int tracepoint_sys_exit_openat(struct trace_event_raw_sys_exit *ctx)
{
    __u64 pid_tgid = bpf_get_current_pid_tgid();

    struct open_args *args = bpf_map_lookup_elem(&open_inflight, &pid_tgid);
    if (!args)
        return 0;

    struct file_event event = {};
    event.timestamp_ns = args->timestamp_ns;
    event.cgroup_id = args->cgroup_id;
    event.pid = args->pid;
    event.tid = args->tid;
    event.uid = args->uid;
    event.gid = args->gid;
    event.event_type = FILE_EVENT_OPEN;
    event.flags = args->flags;
    event.mode = args->mode;
    event.ret = ctx->ret;

    __builtin_memcpy(event.path, args->path, MAX_PATH_LEN);
    __builtin_memcpy(event.comm, args->comm, MAX_COMM_LEN);

    update_file_count(event.cgroup_id, FILE_EVENT_OPEN);

    bpf_perf_event_output(ctx, &file_events, BPF_F_CURRENT_CPU,
                          &event, sizeof(event));

    bpf_map_delete_elem(&open_inflight, &pid_tgid);

    return 0;
}

// ──────────────────────────────────────────────
// LSM: file_open (more reliable than tracepoint)
// ──────────────────────────────────────────────

SEC("lsm/file_open")
int BPF_PROG(lsm_file_open, struct file *file, int ret)
{
    if (ret != 0)
        return ret;

    if (!should_trace())
        return 0;

    struct file_event event = {};
    event.timestamp_ns = bpf_ktime_get_ns();
    event.cgroup_id = bpf_get_current_cgroup_id();
    event.event_type = FILE_EVENT_OPEN;

    __u64 pid_tgid = bpf_get_current_pid_tgid();
    event.pid = pid_tgid >> 32;
    event.tid = (__u32)pid_tgid;

    __u64 uid_gid = bpf_get_current_uid_gid();
    event.uid = (__u32)uid_gid;
    event.gid = uid_gid >> 32;

    bpf_get_current_comm(&event.comm, sizeof(event.comm));

    // Read file info
    unsigned int f_flags = 0;
    BPF_CORE_READ_INTO(&f_flags, file, f_flags);
    event.flags = f_flags;

    // Read inode info
    struct inode *inode = NULL;
    BPF_CORE_READ_INTO(&inode, file, f_inode);
    if (inode) {
        BPF_CORE_READ_INTO(&event.inode, inode, i_ino);
        BPF_CORE_READ_INTO(&event.size, inode, i_size);
        unsigned short i_mode = 0;
        BPF_CORE_READ_INTO(&i_mode, inode, i_mode);
        event.mode = i_mode;
    }

    // Resolve path from dentry
    struct dentry *dentry = NULL;
    BPF_CORE_READ_INTO(&dentry, file, f_path.dentry);
    if (dentry) {
        resolve_path_from_dentry(dentry, event.path, MAX_PATH_LEN);
    }

    bpf_perf_event_output(ctx, &file_events, BPF_F_CURRENT_CPU,
                          &event, sizeof(event));

    return 0;
}

// ──────────────────────────────────────────────
// Kprobe: vfs_unlink (file deletion tracking)
// ──────────────────────────────────────────────

SEC("kprobe/vfs_unlink")
int kprobe_vfs_unlink(struct pt_regs *ctx)
{
    if (!should_trace())
        return 0;

    struct dentry *dentry = (struct dentry *)PT_REGS_PARM2(ctx);
    if (!dentry)
        return 0;

    struct file_event event = {};
    event.timestamp_ns = bpf_ktime_get_ns();
    event.cgroup_id = bpf_get_current_cgroup_id();
    event.event_type = FILE_EVENT_UNLINK;

    __u64 pid_tgid = bpf_get_current_pid_tgid();
    event.pid = pid_tgid >> 32;
    event.tid = (__u32)pid_tgid;

    __u64 uid_gid = bpf_get_current_uid_gid();
    event.uid = (__u32)uid_gid;
    event.gid = uid_gid >> 32;

    bpf_get_current_comm(&event.comm, sizeof(event.comm));

    // Read inode
    struct inode *inode = NULL;
    BPF_CORE_READ_INTO(&inode, dentry, d_inode);
    if (inode) {
        BPF_CORE_READ_INTO(&event.inode, inode, i_ino);
    }

    resolve_path_from_dentry(dentry, event.path, MAX_PATH_LEN);

    update_file_count(event.cgroup_id, FILE_EVENT_UNLINK);

    bpf_perf_event_output(ctx, &file_events, BPF_F_CURRENT_CPU,
                          &event, sizeof(event));

    return 0;
}

// ──────────────────────────────────────────────
// Kprobe: vfs_write (write tracking)
// ──────────────────────────────────────────────

SEC("kprobe/vfs_write")
int kprobe_vfs_write(struct pt_regs *ctx)
{
    if (!should_trace())
        return 0;

    struct file *file = (struct file *)PT_REGS_PARM1(ctx);
    if (!file)
        return 0;

    struct file_event event = {};
    event.timestamp_ns = bpf_ktime_get_ns();
    event.cgroup_id = bpf_get_current_cgroup_id();
    event.event_type = FILE_EVENT_WRITE;

    __u64 pid_tgid = bpf_get_current_pid_tgid();
    event.pid = pid_tgid >> 32;
    event.tid = (__u32)pid_tgid;

    __u64 uid_gid = bpf_get_current_uid_gid();
    event.uid = (__u32)uid_gid;
    event.gid = uid_gid >> 32;

    bpf_get_current_comm(&event.comm, sizeof(event.comm));

    // Size of the write
    event.size = (__u64)PT_REGS_PARM3(ctx);

    // Read inode
    struct inode *inode = NULL;
    BPF_CORE_READ_INTO(&inode, file, f_inode);
    if (inode) {
        BPF_CORE_READ_INTO(&event.inode, inode, i_ino);
    }

    // Resolve path
    struct dentry *dentry = NULL;
    BPF_CORE_READ_INTO(&dentry, file, f_path.dentry);
    if (dentry) {
        resolve_path_from_dentry(dentry, event.path, MAX_PATH_LEN);
    }

    update_file_count(event.cgroup_id, FILE_EVENT_WRITE);

    bpf_perf_event_output(ctx, &file_events, BPF_F_CURRENT_CPU,
                          &event, sizeof(event));

    return 0;
}

// ──────────────────────────────────────────────
// Kprobe: vfs_read (read tracking)
// ──────────────────────────────────────────────

SEC("kprobe/vfs_read")
int kprobe_vfs_read(struct pt_regs *ctx)
{
    if (!should_trace())
        return 0;

    struct file *file = (struct file *)PT_REGS_PARM1(ctx);
    if (!file)
        return 0;

    struct file_event event = {};
    event.timestamp_ns = bpf_ktime_get_ns();
    event.cgroup_id = bpf_get_current_cgroup_id();
    event.event_type = FILE_EVENT_READ;

    __u64 pid_tgid = bpf_get_current_pid_tgid();
    event.pid = pid_tgid >> 32;
    event.tid = (__u32)pid_tgid;

    __u64 uid_gid = bpf_get_current_uid_gid();
    event.uid = (__u32)uid_gid;
    event.gid = uid_gid >> 32;

    bpf_get_current_comm(&event.comm, sizeof(event.comm));

    event.size = (__u64)PT_REGS_PARM3(ctx);

    struct inode *inode = NULL;
    BPF_CORE_READ_INTO(&inode, file, f_inode);
    if (inode) {
        BPF_CORE_READ_INTO(&event.inode, inode, i_ino);
    }

    struct dentry *dentry = NULL;
    BPF_CORE_READ_INTO(&dentry, file, f_path.dentry);
    if (dentry) {
        resolve_path_from_dentry(dentry, event.path, MAX_PATH_LEN);
    }

    update_file_count(event.cgroup_id, FILE_EVENT_READ);

    bpf_perf_event_output(ctx, &file_events, BPF_F_CURRENT_CPU,
                          &event, sizeof(event));

    return 0;
}

// ──────────────────────────────────────────────
// Kprobe: security_file_mprotect (mmap PROT_EXEC tracking)
// ──────────────────────────────────────────────

SEC("kprobe/security_mmap_file")
int kprobe_security_mmap_file(struct pt_regs *ctx)
{
    if (!should_trace())
        return 0;

    struct file *file = (struct file *)PT_REGS_PARM1(ctx);
    if (!file)
        return 0;

    unsigned long prot = PT_REGS_PARM2(ctx);

    // Only track executable mappings
    if (!(prot & 0x4)) // PROT_EXEC
        return 0;

    struct file_event event = {};
    event.timestamp_ns = bpf_ktime_get_ns();
    event.cgroup_id = bpf_get_current_cgroup_id();
    event.event_type = FILE_EVENT_MMAP;

    __u64 pid_tgid = bpf_get_current_pid_tgid();
    event.pid = pid_tgid >> 32;
    event.tid = (__u32)pid_tgid;

    __u64 uid_gid = bpf_get_current_uid_gid();
    event.uid = (__u32)uid_gid;
    event.gid = uid_gid >> 32;

    event.flags = prot;

    bpf_get_current_comm(&event.comm, sizeof(event.comm));

    struct dentry *dentry = NULL;
    BPF_CORE_READ_INTO(&dentry, file, f_path.dentry);
    if (dentry) {
        resolve_path_from_dentry(dentry, event.path, MAX_PATH_LEN);
    }

    update_file_count(event.cgroup_id, FILE_EVENT_MMAP);

    bpf_perf_event_output(ctx, &file_events, BPF_F_CURRENT_CPU,
                          &event, sizeof(event));

    return 0;
}

// ──────────────────────────────────────────────
// Kprobe: chmod tracking
// ──────────────────────────────────────────────

SEC("tracepoint/syscalls/sys_enter_fchmodat")
int tracepoint_sys_enter_fchmodat(struct trace_event_raw_sys_enter *ctx)
{
    if (!should_trace())
        return 0;

    struct file_event event = {};
    event.timestamp_ns = bpf_ktime_get_ns();
    event.cgroup_id = bpf_get_current_cgroup_id();
    event.event_type = FILE_EVENT_CHMOD;

    __u64 pid_tgid = bpf_get_current_pid_tgid();
    event.pid = pid_tgid >> 32;
    event.tid = (__u32)pid_tgid;

    __u64 uid_gid = bpf_get_current_uid_gid();
    event.uid = (__u32)uid_gid;
    event.gid = uid_gid >> 32;

    const char *pathname = (const char *)ctx->args[1];
    event.mode = (__u32)ctx->args[2];

    bpf_probe_read_user_str(event.path, sizeof(event.path), pathname);
    bpf_get_current_comm(&event.comm, sizeof(event.comm));

    update_file_count(event.cgroup_id, FILE_EVENT_CHMOD);

    bpf_perf_event_output(ctx, &file_events, BPF_F_CURRENT_CPU,
                          &event, sizeof(event));

    return 0;
}

char LICENSE[] SEC("license") = "GPL";
__u32 _version SEC("version") = 1;
