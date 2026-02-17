//! Behavioral Profile Builder
//!
//! Aggregates syscall, network, and file access events into a comprehensive
//! behavioral profile for each Kubernetes workload (keyed by cgroup ID).
//! Profiles are serialized and sent to the synthesizer for policy generation.

use crate::cgroup::PodInfo;
use crate::file_tracer::FileStats;
use crate::network_tracer::NetworkStats;
use crate::syscall_tracer::SyscallStats;
use crate::{FileEvent, NetworkEvent, SyscallEvent};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use uuid::Uuid;

/// A complete behavioral profile for a single workload/container.
///
/// This is the primary data structure passed to the synthesizer for
/// automated policy generation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BehaviorProfile {
    /// Unique profile identifier
    pub id: String,
    /// Cgroup ID of the traced workload
    pub cgroup_id: u64,
    /// Kubernetes pod metadata (if resolved)
    pub pod_info: Option<PodInfo>,
    /// Profile creation timestamp
    pub created_at: DateTime<Utc>,
    /// Last update timestamp
    pub updated_at: DateTime<Utc>,
    /// Profiling duration in seconds
    pub duration_secs: f64,
    /// Profile status
    pub status: ProfileStatus,
    /// Syscall behavioral data
    pub syscall_profile: SyscallProfile,
    /// Network behavioral data
    pub network_profile: NetworkProfile,
    /// File access behavioral data
    pub file_profile: FileProfile,
    /// Computed risk score (0.0 - 1.0)
    pub risk_score: f64,
    /// Risk factors identified
    pub risk_factors: Vec<RiskFactor>,
    /// MITRE ATT&CK technique mappings
    pub mitre_mappings: Vec<MitreMapping>,
    /// Labels from Kubernetes metadata
    pub labels: HashMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum ProfileStatus {
    Collecting,
    Analyzing,
    Complete,
    Stale,
}

/// Syscall behavioral profile
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SyscallProfile {
    /// Unique syscall names observed
    pub observed_syscalls: Vec<String>,
    /// Syscall invocation counts
    pub syscall_counts: HashMap<String, u64>,
    /// Total syscall invocations
    pub total_invocations: u64,
    /// Dangerous syscalls detected
    pub dangerous_syscalls: Vec<String>,
    /// Unique processes (comm names) observed
    pub processes: HashSet<String>,
    /// Syscall frequency (per second)
    pub frequency_per_sec: f64,
    /// Category breakdown
    pub category_breakdown: HashMap<String, u64>,
    /// Internal stats (not serialized to output)
    #[serde(skip)]
    pub stats: SyscallStats,
}

/// Network behavioral profile
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NetworkProfile {
    /// Unique outbound destination IPs
    pub egress_ips: Vec<String>,
    /// Unique outbound destination ports
    pub egress_ports: Vec<u16>,
    /// Unique listening (ingress) ports
    pub ingress_ports: Vec<u16>,
    /// CIDR blocks inferred from traffic
    pub inferred_cidrs: Vec<String>,
    /// DNS domains queried
    pub dns_domains: Vec<String>,
    /// Total connections
    pub total_connections: u64,
    /// Total bytes transferred
    pub total_bytes: u64,
    /// Protocol distribution
    pub protocols: HashMap<String, u64>,
    /// Egress rules (port, protocol) pairs
    pub egress_rules: Vec<NetworkRule>,
    /// Ingress rules (port, protocol) pairs
    pub ingress_rules: Vec<NetworkRule>,
    /// Internal stats
    #[serde(skip)]
    pub stats: NetworkStats,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkRule {
    pub port: u16,
    pub protocol: String,
    pub cidr: Option<String>,
    pub dns_name: Option<String>,
}

/// File access behavioral profile
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FileProfile {
    /// Read-only paths
    pub read_paths: Vec<String>,
    /// Written paths
    pub write_paths: Vec<String>,
    /// Executed paths
    pub exec_paths: Vec<String>,
    /// Deleted paths
    pub deleted_paths: Vec<String>,
    /// AppArmor rules derived from access patterns
    pub apparmor_rules: Vec<String>,
    /// Sensitive paths accessed
    pub sensitive_paths: Vec<String>,
    /// Total file operations
    pub total_operations: u64,
    /// Path category breakdown
    pub category_breakdown: HashMap<String, u64>,
    /// Internal stats
    #[serde(skip)]
    pub stats: FileStats,
}

/// Risk factor identified during profiling
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RiskFactor {
    pub category: RiskCategory,
    pub severity: RiskSeverity,
    pub description: String,
    pub evidence: String,
    pub mitre_technique: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum RiskCategory {
    PrivilegeEscalation,
    ContainerEscape,
    LateralMovement,
    DataExfiltration,
    CryptoMining,
    ReverseShell,
    SensitiveFileAccess,
    UnauthorizedNetwork,
    ExcessivePermissions,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, PartialOrd)]
pub enum RiskSeverity {
    Low,
    Medium,
    High,
    Critical,
}

/// MITRE ATT&CK mapping
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MitreMapping {
    pub technique_id: String,
    pub technique_name: String,
    pub tactic: String,
    pub evidence: String,
    pub confidence: f64,
}

impl BehaviorProfile {
    /// Create a new profile for a cgroup
    pub fn new(cgroup_id: u64, pod_info: Option<PodInfo>) -> Self {
        let now = Utc::now();
        let labels = pod_info
            .as_ref()
            .map(|p| p.labels.clone())
            .unwrap_or_default();

        Self {
            id: Uuid::new_v4().to_string(),
            cgroup_id,
            pod_info,
            created_at: now,
            updated_at: now,
            duration_secs: 0.0,
            status: ProfileStatus::Collecting,
            syscall_profile: SyscallProfile::default(),
            network_profile: NetworkProfile::default(),
            file_profile: FileProfile::default(),
            risk_score: 0.0,
            risk_factors: Vec::new(),
            mitre_mappings: Vec::new(),
            labels,
        }
    }

    /// Record a syscall event into this profile
    pub fn record_syscall(&mut self, event: &SyscallEvent) {
        self.updated_at = Utc::now();
        self.syscall_profile.stats.record_event(event);
        self.syscall_profile.total_invocations = self.syscall_profile.stats.total;
        self.syscall_profile.processes.insert(event.comm.clone());
    }

    /// Record a network event into this profile
    pub fn record_network(&mut self, event: &NetworkEvent) {
        self.updated_at = Utc::now();
        self.network_profile.stats.record_event(event);
        self.network_profile.total_connections = self.network_profile.stats.total_connections;
    }

    /// Record a file event into this profile
    pub fn record_file(&mut self, event: &FileEvent) {
        self.updated_at = Utc::now();
        self.file_profile.stats.record_event(event);
        self.file_profile.total_operations = self.file_profile.stats.total_operations;
    }

    /// Finalize the profile: compute derived fields, risk scores, MITRE mappings
    pub fn finalize(&mut self) {
        self.status = ProfileStatus::Analyzing;

        let start = self.created_at.timestamp_nanos_opt().unwrap_or(0) as f64;
        let end = self.updated_at.timestamp_nanos_opt().unwrap_or(0) as f64;
        self.duration_secs = (end - start) / 1_000_000_000.0;

        // Finalize syscall profile
        self.syscall_profile.observed_syscalls =
            self.syscall_profile.stats.observed_syscall_names();
        self.syscall_profile.dangerous_syscalls = self
            .syscall_profile
            .stats
            .dangerous
            .iter()
            .map(|nr| crate::syscall_tracer::Syscall::from(*nr).name())
            .collect();
        for (nr, count) in &self.syscall_profile.stats.counts {
            let name = crate::syscall_tracer::Syscall::from(*nr).name();
            self.syscall_profile.syscall_counts.insert(name, *count);
        }
        if self.duration_secs > 0.0 {
            self.syscall_profile.frequency_per_sec =
                self.syscall_profile.total_invocations as f64 / self.duration_secs;
        }

        // Finalize network profile
        self.network_profile.egress_ips =
            self.network_profile.stats.dst_ips.iter().cloned().collect();
        self.network_profile.egress_ports =
            self.network_profile.stats.dst_ports.iter().cloned().collect();
        self.network_profile.ingress_ports =
            self.network_profile.stats.listen_ports.iter().cloned().collect();
        self.network_profile.inferred_cidrs = self.network_profile.stats.infer_cidr_blocks();
        self.network_profile.dns_domains =
            self.network_profile.stats.dns_domains.iter().cloned().collect();
        self.network_profile.protocols = self.network_profile.stats.protocol_counts.clone();
        self.network_profile.total_bytes =
            self.network_profile.stats.total_bytes_sent + self.network_profile.stats.total_bytes_recv;

        // Build network rules
        for (port, proto) in self.network_profile.stats.egress_rules() {
            self.network_profile.egress_rules.push(NetworkRule {
                port,
                protocol: proto,
                cidr: None,
                dns_name: None,
            });
        }
        for (port, proto) in self.network_profile.stats.ingress_rules() {
            self.network_profile.ingress_rules.push(NetworkRule {
                port,
                protocol: proto,
                cidr: None,
                dns_name: None,
            });
        }

        // Finalize file profile
        self.file_profile.write_paths = self.file_profile.stats.writable_paths();
        self.file_profile.exec_paths = self.file_profile.stats.executable_paths();
        self.file_profile.deleted_paths =
            self.file_profile.stats.deleted_paths.iter().cloned().collect();
        self.file_profile.apparmor_rules = self.file_profile.stats.generate_apparmor_rules();
        self.file_profile.sensitive_paths =
            self.file_profile.stats.sensitive_accesses.iter().cloned().collect();
        self.file_profile.category_breakdown = self.file_profile.stats.category_counts.clone();

        // Read-only = accessed but not written
        self.file_profile.read_paths = self
            .file_profile
            .stats
            .unique_paths
            .difference(&self.file_profile.stats.written_paths)
            .cloned()
            .collect();

        // Compute risk score and mappings
        self.compute_risk_score();
        self.compute_mitre_mappings();

        self.status = ProfileStatus::Complete;
    }

    /// Compute an aggregate risk score based on observed behaviors
    fn compute_risk_score(&mut self) {
        let mut score = 0.0;
        let mut factors = Vec::new();

        // Dangerous syscalls
        if !self.syscall_profile.dangerous_syscalls.is_empty() {
            let severity = if self.syscall_profile.dangerous_syscalls.contains(&"execve".to_string()) {
                score += 0.15;
                RiskSeverity::Medium
            } else {
                score += 0.05;
                RiskSeverity::Low
            };
            factors.push(RiskFactor {
                category: RiskCategory::ExcessivePermissions,
                severity,
                description: "Dangerous syscalls detected".to_string(),
                evidence: format!(
                    "Syscalls: {:?}",
                    self.syscall_profile.dangerous_syscalls
                ),
                mitre_technique: Some("T1059".to_string()),
            });
        }

        // Sensitive file access
        if !self.file_profile.sensitive_paths.is_empty() {
            score += 0.2;
            factors.push(RiskFactor {
                category: RiskCategory::SensitiveFileAccess,
                severity: RiskSeverity::High,
                description: "Sensitive file paths accessed".to_string(),
                evidence: format!("Paths: {:?}", self.file_profile.sensitive_paths),
                mitre_technique: Some("T1552".to_string()),
            });
        }

        // Excessive outbound connections
        if self.network_profile.egress_ips.len() > 50 {
            score += 0.15;
            factors.push(RiskFactor {
                category: RiskCategory::DataExfiltration,
                severity: RiskSeverity::Medium,
                description: "Excessive unique outbound destinations".to_string(),
                evidence: format!(
                    "{} unique IPs contacted",
                    self.network_profile.egress_ips.len()
                ),
                mitre_technique: Some("T1041".to_string()),
            });
        }

        // Outbound to non-standard ports
        let suspicious_ports: Vec<u16> = self
            .network_profile
            .egress_ports
            .iter()
            .filter(|p| !matches!(**p, 80 | 443 | 53 | 8080 | 8443 | 5432 | 3306 | 6379 | 27017))
            .cloned()
            .collect();
        if !suspicious_ports.is_empty() {
            score += 0.1;
            factors.push(RiskFactor {
                category: RiskCategory::UnauthorizedNetwork,
                severity: RiskSeverity::Medium,
                description: "Outbound connections to non-standard ports".to_string(),
                evidence: format!("Ports: {:?}", suspicious_ports),
                mitre_technique: Some("T1571".to_string()),
            });
        }

        // File deletion activity
        if !self.file_profile.deleted_paths.is_empty() {
            score += 0.05;
            factors.push(RiskFactor {
                category: RiskCategory::ExcessivePermissions,
                severity: RiskSeverity::Low,
                description: "File deletion detected".to_string(),
                evidence: format!("{} files deleted", self.file_profile.deleted_paths.len()),
                mitre_technique: Some("T1070".to_string()),
            });
        }

        self.risk_score = score.min(1.0);
        self.risk_factors = factors;
    }

    /// Map observed behaviors to MITRE ATT&CK techniques
    fn compute_mitre_mappings(&mut self) {
        let mut mappings = Vec::new();

        // T1059 - Command and Scripting Interpreter
        if self.syscall_profile.dangerous_syscalls.contains(&"execve".to_string()) {
            mappings.push(MitreMapping {
                technique_id: "T1059".to_string(),
                technique_name: "Command and Scripting Interpreter".to_string(),
                tactic: "Execution".to_string(),
                evidence: "execve syscall observed".to_string(),
                confidence: 0.7,
            });
        }

        // T1552 - Unsecured Credentials
        if !self.file_profile.sensitive_paths.is_empty() {
            mappings.push(MitreMapping {
                technique_id: "T1552".to_string(),
                technique_name: "Unsecured Credentials".to_string(),
                tactic: "Credential Access".to_string(),
                evidence: format!(
                    "Accessed sensitive paths: {:?}",
                    self.file_profile.sensitive_paths
                ),
                confidence: 0.6,
            });
        }

        // T1046 - Network Service Discovery
        if self.network_profile.egress_ports.len() > 10 {
            mappings.push(MitreMapping {
                technique_id: "T1046".to_string(),
                technique_name: "Network Service Discovery".to_string(),
                tactic: "Discovery".to_string(),
                evidence: format!(
                    "{} unique ports contacted",
                    self.network_profile.egress_ports.len()
                ),
                confidence: 0.5,
            });
        }

        // T1071 - Application Layer Protocol
        if self.network_profile.dns_domains.len() > 20 {
            mappings.push(MitreMapping {
                technique_id: "T1071".to_string(),
                technique_name: "Application Layer Protocol".to_string(),
                tactic: "Command and Control".to_string(),
                evidence: format!(
                    "{} unique DNS domains queried",
                    self.network_profile.dns_domains.len()
                ),
                confidence: 0.4,
            });
        }

        // T1041 - Exfiltration Over C2 Channel
        if self.network_profile.total_bytes > 100_000_000 {
            mappings.push(MitreMapping {
                technique_id: "T1041".to_string(),
                technique_name: "Exfiltration Over C2 Channel".to_string(),
                tactic: "Exfiltration".to_string(),
                evidence: format!(
                    "{} bytes transferred",
                    self.network_profile.total_bytes
                ),
                confidence: 0.3,
            });
        }

        self.mitre_mappings = mappings;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_new_profile() {
        let profile = BehaviorProfile::new(12345, None);
        assert_eq!(profile.cgroup_id, 12345);
        assert!(matches!(profile.status, ProfileStatus::Collecting));
        assert_eq!(profile.risk_score, 0.0);
    }

    #[test]
    fn test_finalize_empty_profile() {
        let mut profile = BehaviorProfile::new(1, None);
        profile.finalize();
        assert!(matches!(profile.status, ProfileStatus::Complete));
        assert_eq!(profile.risk_score, 0.0);
    }

    #[test]
    fn test_risk_score_dangerous_syscalls() {
        let mut profile = BehaviorProfile::new(1, None);
        let event = SyscallEvent {
            timestamp_ns: 0,
            cgroup_id: 1,
            pid: 1,
            tid: 1,
            uid: 0,
            gid: 0,
            syscall_nr: 59, // execve
            ret: 0,
            args: [0; 6],
            comm: "test".to_string(),
        };
        profile.record_syscall(&event);
        profile.finalize();

        assert!(profile.risk_score > 0.0);
        assert!(!profile.risk_factors.is_empty());
    }
}
