//! AEGIS Profiler Library
//!
//! Provides eBPF-based behavioral profiling of Kubernetes workloads.
//! Traces syscalls, network connections, and file access patterns,
//! then constructs behavioral profiles used for security policy synthesis.

pub mod cgroup;
pub mod file_tracer;
pub mod network_tracer;
pub mod profile;
pub mod syscall_tracer;

use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use tokio::sync::RwLock;

/// Top-level profiler configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProfilerConfig {
    /// Kubernetes namespace to target (empty = all)
    pub target_namespace: String,
    /// Specific pod label selector
    pub label_selector: String,
    /// Profiling duration in seconds (0 = continuous)
    pub duration_secs: u64,
    /// Whether to attach syscall tracer
    pub enable_syscall_tracing: bool,
    /// Whether to attach network tracer
    pub enable_network_tracing: bool,
    /// Whether to attach file tracer
    pub enable_file_tracing: bool,
    /// Sampling rate (1.0 = 100%, 0.1 = 10%)
    pub sampling_rate: f64,
    /// Output format: json, yaml, or grpc
    pub output_format: OutputFormat,
    /// gRPC endpoint for synthesizer
    pub synthesizer_endpoint: String,
    /// Prometheus metrics port
    pub metrics_port: u16,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum OutputFormat {
    Json,
    Yaml,
    Grpc,
}

impl Default for ProfilerConfig {
    fn default() -> Self {
        Self {
            target_namespace: String::new(),
            label_selector: String::new(),
            duration_secs: 300,
            enable_syscall_tracing: true,
            enable_network_tracing: true,
            enable_file_tracing: true,
            sampling_rate: 1.0,
            output_format: OutputFormat::Json,
            synthesizer_endpoint: "http://localhost:50051".to_string(),
            metrics_port: 9090,
        }
    }
}

/// The central profiler manager that coordinates all tracers
pub struct Profiler {
    config: ProfilerConfig,
    /// Map of cgroup_id -> behavioral profile (thread-safe)
    profiles: Arc<RwLock<HashMap<u64, profile::BehaviorProfile>>>,
    /// Cgroup resolver for pod attribution
    cgroup_resolver: Arc<cgroup::CgroupResolver>,
}

impl Profiler {
    pub fn new(config: ProfilerConfig) -> Result<Self> {
        let cgroup_resolver = Arc::new(cgroup::CgroupResolver::new()?);

        Ok(Self {
            config,
            profiles: Arc::new(RwLock::new(HashMap::new())),
            cgroup_resolver,
        })
    }

    /// Start all configured tracers and begin profiling
    pub async fn start(&self) -> Result<()> {
        tracing::info!(
            namespace = %self.config.target_namespace,
            duration = self.config.duration_secs,
            "Starting AEGIS profiler"
        );

        let mut handles = Vec::new();

        if self.config.enable_syscall_tracing {
            let profiles = self.profiles.clone();
            let resolver = self.cgroup_resolver.clone();
            handles.push(tokio::spawn(async move {
                if let Err(e) = syscall_tracer::run(profiles, resolver).await {
                    tracing::error!(error = %e, "Syscall tracer failed");
                }
            }));
        }

        if self.config.enable_network_tracing {
            let profiles = self.profiles.clone();
            let resolver = self.cgroup_resolver.clone();
            handles.push(tokio::spawn(async move {
                if let Err(e) = network_tracer::run(profiles, resolver).await {
                    tracing::error!(error = %e, "Network tracer failed");
                }
            }));
        }

        if self.config.enable_file_tracing {
            let profiles = self.profiles.clone();
            let resolver = self.cgroup_resolver.clone();
            handles.push(tokio::spawn(async move {
                if let Err(e) = file_tracer::run(profiles, resolver).await {
                    tracing::error!(error = %e, "File tracer failed");
                }
            }));
        }

        // Wait for profiling duration or until cancelled
        if self.config.duration_secs > 0 {
            tokio::time::sleep(tokio::time::Duration::from_secs(self.config.duration_secs)).await;
            tracing::info!("Profiling duration elapsed, collecting results");
        } else {
            // Run forever until ctrl-c
            tokio::signal::ctrl_c().await?;
            tracing::info!("Received shutdown signal");
        }

        Ok(())
    }

    /// Export all collected profiles
    pub async fn export_profiles(&self) -> Result<Vec<profile::BehaviorProfile>> {
        let profiles = self.profiles.read().await;
        Ok(profiles.values().cloned().collect())
    }

    /// Get profile for a specific cgroup ID
    pub async fn get_profile(&self, cgroup_id: u64) -> Option<profile::BehaviorProfile> {
        let profiles = self.profiles.read().await;
        profiles.get(&cgroup_id).cloned()
    }

    /// Get all tracked cgroup IDs
    pub async fn tracked_cgroups(&self) -> Vec<u64> {
        let profiles = self.profiles.read().await;
        profiles.keys().cloned().collect()
    }
}

/// Shared event types across tracers
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyscallEvent {
    pub timestamp_ns: u64,
    pub cgroup_id: u64,
    pub pid: u32,
    pub tid: u32,
    pub uid: u32,
    pub gid: u32,
    pub syscall_nr: u32,
    pub ret: i64,
    pub args: [u64; 6],
    pub comm: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkEvent {
    pub timestamp_ns: u64,
    pub cgroup_id: u64,
    pub pid: u32,
    pub tid: u32,
    pub uid: u32,
    pub event_type: NetworkEventType,
    pub src_addr: String,
    pub dst_addr: String,
    pub src_port: u16,
    pub dst_port: u16,
    pub protocol: Protocol,
    pub bytes_sent: u64,
    pub bytes_recv: u64,
    pub comm: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum NetworkEventType {
    Connect,
    Accept,
    Close,
    Bind,
    Listen,
    DnsQuery,
    SendMsg,
    RecvMsg,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub enum Protocol {
    TCP,
    UDP,
    ICMP,
    Unknown(u8),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileEvent {
    pub timestamp_ns: u64,
    pub cgroup_id: u64,
    pub pid: u32,
    pub tid: u32,
    pub uid: u32,
    pub gid: u32,
    pub event_type: FileEventType,
    pub path: String,
    pub flags: u32,
    pub mode: u32,
    pub ret: i32,
    pub comm: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub enum FileEventType {
    Open,
    Read,
    Write,
    Close,
    Unlink,
    Rename,
    Chmod,
    Chown,
    Mkdir,
    Rmdir,
    Mmap,
    Exec,
}
