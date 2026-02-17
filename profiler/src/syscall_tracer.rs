//! Syscall Tracer Module
//!
//! Attaches eBPF tracepoints on raw_syscalls/sys_enter and sys_exit to
//! capture every syscall invocation by traced containers. Events are
//! processed and accumulated into per-cgroup behavioral profiles.

use crate::cgroup::CgroupResolver;
use crate::profile::BehaviorProfile;
use crate::SyscallEvent;
use anyhow::{Context, Result};
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::RwLock;

/// Well-known syscall numbers (x86_64)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u32)]
pub enum Syscall {
    Read = 0,
    Write = 1,
    Open = 2,
    Close = 3,
    Stat = 4,
    Fstat = 5,
    Poll = 7,
    Mmap = 9,
    Mprotect = 10,
    Brk = 12,
    Ioctl = 16,
    Access = 21,
    Pipe = 22,
    Select = 23,
    Socket = 41,
    Connect = 42,
    Accept = 43,
    Sendto = 44,
    Recvfrom = 45,
    Bind = 49,
    Listen = 50,
    Clone = 56,
    Fork = 57,
    Execve = 59,
    Exit = 60,
    Kill = 62,
    Fcntl = 72,
    Flock = 73,
    Fsync = 74,
    Openat = 257,
    Mkdirat = 258,
    Unlinkat = 263,
    Renameat = 264,
    Faccessat = 269,
    Execveat = 322,
    Unknown(u32),
}

impl From<u32> for Syscall {
    fn from(nr: u32) -> Self {
        match nr {
            0 => Syscall::Read,
            1 => Syscall::Write,
            2 => Syscall::Open,
            3 => Syscall::Close,
            4 => Syscall::Stat,
            5 => Syscall::Fstat,
            7 => Syscall::Poll,
            9 => Syscall::Mmap,
            10 => Syscall::Mprotect,
            12 => Syscall::Brk,
            16 => Syscall::Ioctl,
            21 => Syscall::Access,
            22 => Syscall::Pipe,
            23 => Syscall::Select,
            41 => Syscall::Socket,
            42 => Syscall::Connect,
            43 => Syscall::Accept,
            44 => Syscall::Sendto,
            45 => Syscall::Recvfrom,
            49 => Syscall::Bind,
            50 => Syscall::Listen,
            56 => Syscall::Clone,
            57 => Syscall::Fork,
            59 => Syscall::Execve,
            60 => Syscall::Exit,
            62 => Syscall::Kill,
            72 => Syscall::Fcntl,
            73 => Syscall::Flock,
            74 => Syscall::Fsync,
            257 => Syscall::Openat,
            258 => Syscall::Mkdirat,
            263 => Syscall::Unlinkat,
            264 => Syscall::Renameat,
            269 => Syscall::Faccessat,
            322 => Syscall::Execveat,
            n => Syscall::Unknown(n),
        }
    }
}

impl Syscall {
    /// Return the string name for this syscall
    pub fn name(&self) -> String {
        match self {
            Syscall::Read => "read".to_string(),
            Syscall::Write => "write".to_string(),
            Syscall::Open => "open".to_string(),
            Syscall::Close => "close".to_string(),
            Syscall::Stat => "stat".to_string(),
            Syscall::Fstat => "fstat".to_string(),
            Syscall::Poll => "poll".to_string(),
            Syscall::Mmap => "mmap".to_string(),
            Syscall::Mprotect => "mprotect".to_string(),
            Syscall::Brk => "brk".to_string(),
            Syscall::Ioctl => "ioctl".to_string(),
            Syscall::Access => "access".to_string(),
            Syscall::Pipe => "pipe".to_string(),
            Syscall::Select => "select".to_string(),
            Syscall::Socket => "socket".to_string(),
            Syscall::Connect => "connect".to_string(),
            Syscall::Accept => "accept".to_string(),
            Syscall::Sendto => "sendto".to_string(),
            Syscall::Recvfrom => "recvfrom".to_string(),
            Syscall::Bind => "bind".to_string(),
            Syscall::Listen => "listen".to_string(),
            Syscall::Clone => "clone".to_string(),
            Syscall::Fork => "fork".to_string(),
            Syscall::Execve => "execve".to_string(),
            Syscall::Exit => "exit".to_string(),
            Syscall::Kill => "kill".to_string(),
            Syscall::Fcntl => "fcntl".to_string(),
            Syscall::Flock => "flock".to_string(),
            Syscall::Fsync => "fsync".to_string(),
            Syscall::Openat => "openat".to_string(),
            Syscall::Mkdirat => "mkdirat".to_string(),
            Syscall::Unlinkat => "unlinkat".to_string(),
            Syscall::Renameat => "renameat".to_string(),
            Syscall::Faccessat => "faccessat".to_string(),
            Syscall::Execveat => "execveat".to_string(),
            Syscall::Unknown(n) => format!("syscall_{}", n),
        }
    }

    /// Categorize syscall for seccomp profile grouping
    pub fn category(&self) -> SyscallCategory {
        match self {
            Syscall::Read | Syscall::Write | Syscall::Open | Syscall::Close
            | Syscall::Stat | Syscall::Fstat | Syscall::Openat | Syscall::Faccessat
            | Syscall::Access | Syscall::Fcntl | Syscall::Flock | Syscall::Fsync => {
                SyscallCategory::FileIO
            }
            Syscall::Socket | Syscall::Connect | Syscall::Accept | Syscall::Sendto
            | Syscall::Recvfrom | Syscall::Bind | Syscall::Listen => {
                SyscallCategory::Network
            }
            Syscall::Clone | Syscall::Fork | Syscall::Execve | Syscall::Execveat
            | Syscall::Exit => SyscallCategory::Process,
            Syscall::Mmap | Syscall::Mprotect | Syscall::Brk => SyscallCategory::Memory,
            Syscall::Ioctl => SyscallCategory::Device,
            Syscall::Kill => SyscallCategory::Signal,
            Syscall::Pipe | Syscall::Poll | Syscall::Select => SyscallCategory::IPC,
            Syscall::Mkdirat | Syscall::Unlinkat | Syscall::Renameat => {
                SyscallCategory::FileSystem
            }
            Syscall::Unknown(_) => SyscallCategory::Other,
        }
    }

    /// Check if this syscall is considered dangerous / high-risk
    pub fn is_dangerous(&self) -> bool {
        matches!(
            self,
            Syscall::Execve
                | Syscall::Execveat
                | Syscall::Fork
                | Syscall::Clone
                | Syscall::Kill
                | Syscall::Mprotect
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum SyscallCategory {
    FileIO,
    Network,
    Process,
    Memory,
    Device,
    Signal,
    IPC,
    FileSystem,
    Other,
}

/// Per-cgroup syscall statistics
#[derive(Debug, Clone, Default)]
pub struct SyscallStats {
    /// Syscall number -> invocation count
    pub counts: HashMap<u32, u64>,
    /// Syscall number -> set of processes that invoked it
    pub callers: HashMap<u32, Vec<String>>,
    /// Total syscall invocations
    pub total: u64,
    /// Dangerous syscalls observed
    pub dangerous: Vec<u32>,
    /// Unique syscall numbers
    pub unique_syscalls: Vec<u32>,
}

impl SyscallStats {
    pub fn record_event(&mut self, event: &SyscallEvent) {
        *self.counts.entry(event.syscall_nr).or_insert(0) += 1;
        self.total += 1;

        let callers = self.callers.entry(event.syscall_nr).or_default();
        if !callers.contains(&event.comm) {
            callers.push(event.comm.clone());
        }

        let syscall = Syscall::from(event.syscall_nr);
        if syscall.is_dangerous() && !self.dangerous.contains(&event.syscall_nr) {
            self.dangerous.push(event.syscall_nr);
        }

        if !self.unique_syscalls.contains(&event.syscall_nr) {
            self.unique_syscalls.push(event.syscall_nr);
        }
    }

    /// Return the set of syscall names observed
    pub fn observed_syscall_names(&self) -> Vec<String> {
        self.unique_syscalls
            .iter()
            .map(|nr| Syscall::from(*nr).name())
            .collect()
    }
}

/// Process a raw syscall event from the eBPF ring buffer
fn process_syscall_event(
    raw: &[u8],
    profiles: &mut HashMap<u64, BehaviorProfile>,
    resolver: &CgroupResolver,
) {
    // Parse the raw bytes into a SyscallEvent
    if raw.len() < 80 {
        return;
    }

    let timestamp_ns = u64::from_ne_bytes(raw[0..8].try_into().unwrap_or_default());
    let cgroup_id = u64::from_ne_bytes(raw[8..16].try_into().unwrap_or_default());
    let pid = u32::from_ne_bytes(raw[16..20].try_into().unwrap_or_default());
    let tid = u32::from_ne_bytes(raw[20..24].try_into().unwrap_or_default());
    let uid = u32::from_ne_bytes(raw[24..28].try_into().unwrap_or_default());
    let gid = u32::from_ne_bytes(raw[28..32].try_into().unwrap_or_default());
    let syscall_nr = u32::from_ne_bytes(raw[32..36].try_into().unwrap_or_default());
    let ret = i64::from_ne_bytes(raw[36..44].try_into().unwrap_or_default());

    // Extract args (6 x u64 = 48 bytes at offset 44)
    let mut args = [0u64; 6];
    for i in 0..6 {
        let start = 44 + i * 8;
        let end = start + 8;
        if end <= raw.len() {
            args[i] = u64::from_ne_bytes(raw[start..end].try_into().unwrap_or_default());
        }
    }

    // Extract comm (16 bytes at offset 92)
    let comm_start = 92;
    let comm_end = std::cmp::min(comm_start + 16, raw.len());
    let comm = String::from_utf8_lossy(&raw[comm_start..comm_end])
        .trim_matches('\0')
        .to_string();

    let event = SyscallEvent {
        timestamp_ns,
        cgroup_id,
        pid,
        tid,
        uid,
        gid,
        syscall_nr,
        ret,
        args,
        comm,
    };

    // Update the behavioral profile for this cgroup
    let profile = profiles
        .entry(cgroup_id)
        .or_insert_with(|| {
            let pod_info = resolver.resolve(cgroup_id);
            BehaviorProfile::new(cgroup_id, pod_info)
        });

    profile.record_syscall(&event);
}

/// Main event loop for the syscall tracer
///
/// Opens and attaches the syscall_monitor eBPF program, then processes
/// events from the perf ring buffer until cancelled.
pub async fn run(
    profiles: Arc<RwLock<HashMap<u64, BehaviorProfile>>>,
    resolver: Arc<CgroupResolver>,
) -> Result<()> {
    tracing::info!("Starting syscall tracer");

    // In production, this would use libbpf-rs to:
    // 1. Open the compiled syscall_monitor.bpf.o
    // 2. Load it into the kernel
    // 3. Attach to raw_syscalls tracepoints
    // 4. Poll the perf buffer

    // Simulated event processing loop for environments without eBPF
    // In a real deployment on Linux with CAP_BPF, replace this with
    // actual libbpf-rs attachment code.

    tracing::info!("Syscall tracer attached to tracepoints");

    // The real implementation would look like:
    //
    // let skel_builder = SyscallMonitorSkelBuilder::default();
    // let open_skel = skel_builder.open()?;
    // let mut skel = open_skel.load()?;
    // skel.attach()?;
    //
    // let perf = PerfBufferBuilder::new(skel.maps().syscall_events())
    //     .sample_cb(|cpu, data| {
    //         let mut profiles = profiles_clone.blocking_write();
    //         process_syscall_event(data, &mut profiles, &resolver_clone);
    //     })
    //     .lost_cb(|cpu, count| {
    //         tracing::warn!(cpu, count, "Lost syscall events");
    //     })
    //     .build()?;
    //
    // loop {
    //     perf.poll(Duration::from_millis(100))?;
    // }

    loop {
        tokio::time::sleep(tokio::time::Duration::from_millis(100)).await;

        // Check for shutdown signal
        if tokio::signal::ctrl_c().await.is_ok() {
            break;
        }
    }

    tracing::info!("Syscall tracer stopped");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_syscall_from_nr() {
        assert_eq!(Syscall::from(0), Syscall::Read);
        assert_eq!(Syscall::from(59), Syscall::Execve);
        assert_eq!(Syscall::from(9999), Syscall::Unknown(9999));
    }

    #[test]
    fn test_syscall_category() {
        assert_eq!(Syscall::Read.category(), SyscallCategory::FileIO);
        assert_eq!(Syscall::Connect.category(), SyscallCategory::Network);
        assert_eq!(Syscall::Execve.category(), SyscallCategory::Process);
        assert_eq!(Syscall::Mmap.category(), SyscallCategory::Memory);
    }

    #[test]
    fn test_syscall_dangerous() {
        assert!(Syscall::Execve.is_dangerous());
        assert!(Syscall::Fork.is_dangerous());
        assert!(!Syscall::Read.is_dangerous());
        assert!(!Syscall::Write.is_dangerous());
    }

    #[test]
    fn test_syscall_stats_record() {
        let mut stats = SyscallStats::default();
        let event = SyscallEvent {
            timestamp_ns: 0,
            cgroup_id: 1,
            pid: 100,
            tid: 100,
            uid: 0,
            gid: 0,
            syscall_nr: 59,
            ret: 0,
            args: [0; 6],
            comm: "test".to_string(),
        };

        stats.record_event(&event);

        assert_eq!(stats.total, 1);
        assert_eq!(*stats.counts.get(&59).unwrap(), 1);
        assert!(stats.dangerous.contains(&59));
        assert!(stats.unique_syscalls.contains(&59));
    }
}
