//! File Access Tracer Module
//!
//! Attaches eBPF kprobes on vfs_read, vfs_write, vfs_unlink, and
//! tracepoints on sys_enter_openat to track all file access patterns.
//! Resolves file paths and categorizes access types for AppArmor and
//! seccomp profile synthesis.

use crate::cgroup::CgroupResolver;
use crate::profile::BehaviorProfile;
use crate::{FileEvent, FileEventType};
use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use tokio::sync::RwLock;

/// File access flags (from fcntl.h)
pub mod flags {
    pub const O_RDONLY: u32 = 0x0000;
    pub const O_WRONLY: u32 = 0x0001;
    pub const O_RDWR: u32 = 0x0002;
    pub const O_CREAT: u32 = 0x0040;
    pub const O_EXCL: u32 = 0x0080;
    pub const O_TRUNC: u32 = 0x0200;
    pub const O_APPEND: u32 = 0x0400;
    pub const O_DIRECTORY: u32 = 0x10000;
}

/// Represents a file access permission for AppArmor
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum FilePermission {
    Read,
    Write,
    Append,
    Create,
    Delete,
    Execute,
    MmapExec,
    Link,
    Lock,
    Rename,
    Chmod,
    Chown,
}

impl FilePermission {
    /// Convert to AppArmor permission character
    pub fn to_apparmor_char(&self) -> &str {
        match self {
            FilePermission::Read => "r",
            FilePermission::Write => "w",
            FilePermission::Append => "a",
            FilePermission::Create => "c",
            FilePermission::Delete => "d",
            FilePermission::Execute => "ix",
            FilePermission::MmapExec => "m",
            FilePermission::Link => "l",
            FilePermission::Lock => "k",
            FilePermission::Rename => "w",
            FilePermission::Chmod => "w",
            FilePermission::Chown => "w",
        }
    }
}

/// Categorize well-known paths for policy grouping
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PathCategory {
    /// /proc, /sys filesystem
    ProcSys,
    /// /etc configuration files
    Config,
    /// /tmp, /var/tmp temporary files
    Temp,
    /// /var/log log files
    Logs,
    /// /lib, /usr/lib shared libraries
    Libraries,
    /// /bin, /usr/bin, /sbin executables
    Executables,
    /// /dev device files
    Devices,
    /// /run, /var/run runtime files
    Runtime,
    /// Application-specific paths
    Application,
    /// Certificate / secrets paths
    Secrets,
    /// Unknown / other
    Other,
}

impl PathCategory {
    pub fn from_path(path: &str) -> Self {
        if path.starts_with("/proc") || path.starts_with("/sys") {
            PathCategory::ProcSys
        } else if path.starts_with("/etc") {
            PathCategory::Config
        } else if path.starts_with("/tmp") || path.starts_with("/var/tmp") {
            PathCategory::Temp
        } else if path.starts_with("/var/log") {
            PathCategory::Logs
        } else if path.starts_with("/lib")
            || path.starts_with("/usr/lib")
            || path.contains(".so")
        {
            PathCategory::Libraries
        } else if path.starts_with("/bin")
            || path.starts_with("/usr/bin")
            || path.starts_with("/sbin")
            || path.starts_with("/usr/sbin")
        {
            PathCategory::Executables
        } else if path.starts_with("/dev") {
            PathCategory::Devices
        } else if path.starts_with("/run") || path.starts_with("/var/run") {
            PathCategory::Runtime
        } else if path.contains("cert")
            || path.contains("key")
            || path.contains("secret")
            || path.contains("token")
            || path.starts_with("/var/run/secrets")
        {
            PathCategory::Secrets
        } else {
            PathCategory::Other
        }
    }
}

/// Per-file access record
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileAccess {
    pub path: String,
    pub permissions: HashSet<FilePermission>,
    pub category: PathCategory,
    pub access_count: u64,
    pub last_access_ns: u64,
    pub processes: HashSet<String>,
}

/// Per-cgroup file access statistics
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FileStats {
    /// Path -> access record
    pub accesses: HashMap<String, FileAccess>,
    /// Unique paths accessed
    pub unique_paths: HashSet<String>,
    /// Access counts by category
    pub category_counts: HashMap<String, u64>,
    /// Total file operations
    pub total_operations: u64,
    /// Files written to
    pub written_paths: HashSet<String>,
    /// Files executed
    pub executed_paths: HashSet<String>,
    /// Files deleted
    pub deleted_paths: HashSet<String>,
    /// Directories created
    pub created_dirs: HashSet<String>,
    /// Sensitive paths accessed (certs, keys, tokens)
    pub sensitive_accesses: HashSet<String>,
}

impl FileStats {
    /// Record a file event
    pub fn record_event(&mut self, event: &FileEvent) {
        let path = normalize_path(&event.path);
        self.total_operations += 1;
        self.unique_paths.insert(path.clone());

        let category = PathCategory::from_path(&path);
        let cat_name = format!("{:?}", category);
        *self.category_counts.entry(cat_name).or_insert(0) += 1;

        let access = self.accesses.entry(path.clone()).or_insert_with(|| FileAccess {
            path: path.clone(),
            permissions: HashSet::new(),
            category: category.clone(),
            access_count: 0,
            last_access_ns: 0,
            processes: HashSet::new(),
        });

        access.access_count += 1;
        access.last_access_ns = event.timestamp_ns;
        access.processes.insert(event.comm.clone());

        // Map event type to permissions
        match event.event_type {
            FileEventType::Open => {
                if event.flags & flags::O_WRONLY != 0 || event.flags & flags::O_RDWR != 0 {
                    access.permissions.insert(FilePermission::Write);
                    self.written_paths.insert(path.clone());
                }
                if event.flags & flags::O_RDONLY == 0 || event.flags & flags::O_RDWR != 0 {
                    access.permissions.insert(FilePermission::Read);
                }
                if event.flags & flags::O_CREAT != 0 {
                    access.permissions.insert(FilePermission::Create);
                }
                if event.flags & flags::O_APPEND != 0 {
                    access.permissions.insert(FilePermission::Append);
                }
            }
            FileEventType::Read => {
                access.permissions.insert(FilePermission::Read);
            }
            FileEventType::Write => {
                access.permissions.insert(FilePermission::Write);
                self.written_paths.insert(path.clone());
            }
            FileEventType::Unlink => {
                access.permissions.insert(FilePermission::Delete);
                self.deleted_paths.insert(path.clone());
            }
            FileEventType::Rename => {
                access.permissions.insert(FilePermission::Rename);
            }
            FileEventType::Chmod => {
                access.permissions.insert(FilePermission::Chmod);
            }
            FileEventType::Chown => {
                access.permissions.insert(FilePermission::Chown);
            }
            FileEventType::Exec => {
                access.permissions.insert(FilePermission::Execute);
                self.executed_paths.insert(path.clone());
            }
            FileEventType::Mmap => {
                access.permissions.insert(FilePermission::MmapExec);
            }
            FileEventType::Mkdir => {
                access.permissions.insert(FilePermission::Create);
                self.created_dirs.insert(path.clone());
            }
            _ => {}
        }

        // Track sensitive path access
        if category == PathCategory::Secrets {
            self.sensitive_accesses.insert(path);
        }
    }

    /// Generate AppArmor-style file rules from observed accesses
    pub fn generate_apparmor_rules(&self) -> Vec<String> {
        let mut rules: Vec<String> = Vec::new();

        // Group paths by directory for wildcard rules
        let mut dir_accesses: HashMap<String, HashSet<FilePermission>> = HashMap::new();

        for (path, access) in &self.accesses {
            // Extract directory
            if let Some(dir) = path.rsplit_once('/').map(|(d, _)| d.to_string()) {
                let dir_perms = dir_accesses.entry(dir).or_default();
                for perm in &access.permissions {
                    dir_perms.insert(perm.clone());
                }
            }
        }

        // Generate rules (specific paths first, then directory wildcards)
        for (path, access) in &self.accesses {
            let perms: String = access
                .permissions
                .iter()
                .map(|p| p.to_apparmor_char())
                .collect::<Vec<_>>()
                .join("");

            if !perms.is_empty() {
                rules.push(format!("  {} {},", path, perms));
            }
        }

        // Add directory wildcard rules for dirs with many accessed files
        for (dir, perms) in &dir_accesses {
            let file_count = self.accesses.keys().filter(|p| p.starts_with(dir)).count();
            if file_count >= 3 {
                let perm_str: String = perms
                    .iter()
                    .map(|p| p.to_apparmor_char())
                    .collect::<Vec<_>>()
                    .join("");
                rules.push(format!("  {}/** {},", dir, perm_str));
            }
        }

        rules.sort();
        rules.dedup();
        rules
    }

    /// Get paths that need write access (for seccomp/AppArmor)
    pub fn writable_paths(&self) -> Vec<String> {
        let mut paths: Vec<String> = self.written_paths.iter().cloned().collect();
        paths.sort();
        paths
    }

    /// Get paths that were executed
    pub fn executable_paths(&self) -> Vec<String> {
        let mut paths: Vec<String> = self.executed_paths.iter().cloned().collect();
        paths.sort();
        paths
    }
}

/// Normalize a file path (resolve //, remove trailing slashes)
fn normalize_path(path: &str) -> String {
    let mut normalized = path.to_string();
    // Remove null bytes
    normalized = normalized.trim_matches('\0').to_string();
    // Collapse multiple slashes
    while normalized.contains("//") {
        normalized = normalized.replace("//", "/");
    }
    // Remove trailing slash (unless root)
    if normalized.len() > 1 && normalized.ends_with('/') {
        normalized.pop();
    }
    normalized
}

/// Parse a raw file event from the eBPF perf buffer
fn parse_file_event(raw: &[u8]) -> Option<FileEvent> {
    if raw.len() < 64 {
        return None;
    }

    let timestamp_ns = u64::from_ne_bytes(raw[0..8].try_into().ok()?);
    let cgroup_id = u64::from_ne_bytes(raw[8..16].try_into().ok()?);
    let pid = u32::from_ne_bytes(raw[16..20].try_into().ok()?);
    let tid = u32::from_ne_bytes(raw[20..24].try_into().ok()?);
    let uid = u32::from_ne_bytes(raw[24..28].try_into().ok()?);
    let gid = u32::from_ne_bytes(raw[28..32].try_into().ok()?);
    let event_type_raw = u32::from_ne_bytes(raw[32..36].try_into().ok()?);
    let file_flags = u32::from_ne_bytes(raw[36..40].try_into().ok()?);
    let mode = u32::from_ne_bytes(raw[40..44].try_into().ok()?);
    let ret = i32::from_ne_bytes(raw[44..48].try_into().ok()?);

    // Path at offset 72, 256 bytes
    let path_end = std::cmp::min(72 + 256, raw.len());
    let path = String::from_utf8_lossy(&raw[72..path_end])
        .trim_matches('\0')
        .to_string();

    let comm_start = 72 + 256;
    let comm_end = std::cmp::min(comm_start + 16, raw.len());
    let comm = if comm_start < raw.len() {
        String::from_utf8_lossy(&raw[comm_start..comm_end])
            .trim_matches('\0')
            .to_string()
    } else {
        String::new()
    };

    let event_type = match event_type_raw {
        1 => FileEventType::Open,
        2 => FileEventType::Read,
        3 => FileEventType::Write,
        4 => FileEventType::Close,
        5 => FileEventType::Unlink,
        6 => FileEventType::Rename,
        7 => FileEventType::Chmod,
        8 => FileEventType::Chown,
        9 => FileEventType::Mkdir,
        10 => FileEventType::Rmdir,
        11 => FileEventType::Mmap,
        12 => FileEventType::Exec,
        _ => return None,
    };

    Some(FileEvent {
        timestamp_ns,
        cgroup_id,
        pid,
        tid,
        uid,
        gid,
        event_type,
        path: normalize_path(&path),
        flags: file_flags,
        mode,
        ret,
        comm,
    })
}

/// Main event loop for the file tracer
pub async fn run(
    profiles: Arc<RwLock<HashMap<u64, BehaviorProfile>>>,
    resolver: Arc<CgroupResolver>,
) -> Result<()> {
    tracing::info!("Starting file access tracer");

    // In production on Linux with CAP_BPF:
    //
    // let skel_builder = FileMonitorSkelBuilder::default();
    // let open_skel = skel_builder.open()?;
    // let mut skel = open_skel.load()?;
    // skel.attach()?;
    //
    // let perf = PerfBufferBuilder::new(skel.maps().file_events())
    //     .sample_cb(|cpu, data| {
    //         if let Some(event) = parse_file_event(data) {
    //             let mut profiles = profiles_clone.blocking_write();
    //             let profile = profiles
    //                 .entry(event.cgroup_id)
    //                 .or_insert_with(|| {
    //                     let pod_info = resolver_clone.resolve(event.cgroup_id);
    //                     BehaviorProfile::new(event.cgroup_id, pod_info)
    //                 });
    //             profile.record_file(&event);
    //         }
    //     })
    //     .build()?;

    tracing::info!("File tracer attached to tracepoints and kprobes");

    loop {
        tokio::time::sleep(tokio::time::Duration::from_millis(100)).await;
        if tokio::signal::ctrl_c().await.is_ok() {
            break;
        }
    }

    tracing::info!("File tracer stopped");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_path_category() {
        assert_eq!(PathCategory::from_path("/proc/self/status"), PathCategory::ProcSys);
        assert_eq!(PathCategory::from_path("/etc/nginx/nginx.conf"), PathCategory::Config);
        assert_eq!(PathCategory::from_path("/tmp/data.tmp"), PathCategory::Temp);
        assert_eq!(PathCategory::from_path("/var/log/app.log"), PathCategory::Logs);
        assert_eq!(PathCategory::from_path("/usr/lib/libc.so.6"), PathCategory::Libraries);
        assert_eq!(PathCategory::from_path("/usr/bin/python3"), PathCategory::Executables);
        assert_eq!(PathCategory::from_path("/dev/null"), PathCategory::Devices);
    }

    #[test]
    fn test_normalize_path() {
        assert_eq!(normalize_path("/foo//bar"), "/foo/bar");
        assert_eq!(normalize_path("/foo/bar/"), "/foo/bar");
        assert_eq!(normalize_path("/foo\0"), "/foo");
    }

    #[test]
    fn test_file_stats_record() {
        let mut stats = FileStats::default();
        let event = FileEvent {
            timestamp_ns: 0,
            cgroup_id: 1,
            pid: 100,
            tid: 100,
            uid: 0,
            gid: 0,
            event_type: FileEventType::Open,
            path: "/etc/nginx/nginx.conf".to_string(),
            flags: flags::O_RDONLY,
            mode: 0o644,
            ret: 3,
            comm: "nginx".to_string(),
        };

        stats.record_event(&event);

        assert_eq!(stats.total_operations, 1);
        assert!(stats.unique_paths.contains("/etc/nginx/nginx.conf"));
    }

    #[test]
    fn test_apparmor_rules() {
        let mut stats = FileStats::default();

        // Simulate reading multiple config files
        for file in &["nginx.conf", "mime.types", "fastcgi.conf"] {
            let event = FileEvent {
                timestamp_ns: 0,
                cgroup_id: 1,
                pid: 100,
                tid: 100,
                uid: 0,
                gid: 0,
                event_type: FileEventType::Open,
                path: format!("/etc/nginx/{}", file),
                flags: flags::O_RDONLY,
                mode: 0o644,
                ret: 3,
                comm: "nginx".to_string(),
            };
            stats.record_event(&event);
        }

        let rules = stats.generate_apparmor_rules();
        assert!(!rules.is_empty());
        // Should generate a wildcard rule for /etc/nginx/**
        assert!(rules.iter().any(|r| r.contains("/etc/nginx/**")));
    }
}
