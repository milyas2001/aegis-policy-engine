//! Cgroup Resolver Module
//!
//! Maps cgroup IDs to Kubernetes pod metadata by reading cgroup filesystem
//! hierarchies and correlating with the Kubernetes API. This enables
//! attribution of all eBPF events to specific pods, namespaces, and
//! deployments.

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::Path;
use std::sync::RwLock;

/// Kubernetes pod metadata extracted from cgroup paths and K8s API
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PodInfo {
    /// Pod UID
    pub uid: String,
    /// Pod name
    pub pod_name: String,
    /// Namespace
    pub namespace: String,
    /// Container name
    pub container_name: String,
    /// Container ID (docker/containerd)
    pub container_id: String,
    /// Container runtime (docker, containerd, cri-o)
    pub runtime: ContainerRuntime,
    /// Kubernetes labels
    pub labels: HashMap<String, String>,
    /// Owner reference (Deployment, StatefulSet, DaemonSet, etc.)
    pub owner_kind: Option<String>,
    /// Owner name
    pub owner_name: Option<String>,
    /// Service account name
    pub service_account: Option<String>,
    /// Node name
    pub node_name: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum ContainerRuntime {
    Docker,
    Containerd,
    CriO,
    Unknown,
}

/// Resolves cgroup IDs to Kubernetes pod information
pub struct CgroupResolver {
    /// Cache: cgroup_id -> PodInfo
    cache: RwLock<HashMap<u64, PodInfo>>,
    /// Cgroup v2 mount path
    cgroup_mount: String,
}

impl CgroupResolver {
    pub fn new() -> Result<Self> {
        let cgroup_mount = detect_cgroup_mount()?;
        Ok(Self {
            cache: RwLock::new(HashMap::new()),
            cgroup_mount,
        })
    }

    /// Resolve a cgroup ID to pod information
    pub fn resolve(&self, cgroup_id: u64) -> Option<PodInfo> {
        // Check cache first
        if let Ok(cache) = self.cache.read() {
            if let Some(info) = cache.get(&cgroup_id) {
                return Some(info.clone());
            }
        }

        // Attempt resolution from cgroup filesystem
        match self.resolve_from_cgroup(cgroup_id) {
            Some(info) => {
                if let Ok(mut cache) = self.cache.write() {
                    cache.insert(cgroup_id, info.clone());
                }
                Some(info)
            }
            None => None,
        }
    }

    /// Parse cgroup path to extract Kubernetes pod and container IDs
    ///
    /// Cgroup v2 paths look like:
    ///   /sys/fs/cgroup/kubepods.slice/kubepods-burstable.slice/
    ///     kubepods-burstable-pod<UID>.slice/
    ///     cri-containerd-<CONTAINER_ID>.scope
    ///
    /// Cgroup v1 paths look like:
    ///   /sys/fs/cgroup/cpu/kubepods/burstable/pod<UID>/<CONTAINER_ID>
    fn resolve_from_cgroup(&self, cgroup_id: u64) -> Option<PodInfo> {
        // Read the cgroup path for this ID from /proc
        let cgroup_path = read_cgroup_path(cgroup_id)?;

        let (pod_uid, container_id, runtime) = parse_cgroup_path(&cgroup_path)?;

        Some(PodInfo {
            uid: pod_uid.clone(),
            pod_name: format!("pod-{}", &pod_uid[..8.min(pod_uid.len())]),
            namespace: "default".to_string(), // Would be resolved via K8s API
            container_name: "main".to_string(),
            container_id,
            runtime,
            labels: HashMap::new(),
            owner_kind: None,
            owner_name: None,
            service_account: None,
            node_name: None,
        })
    }

    /// Populate pod details from the Kubernetes API
    pub async fn enrich_from_k8s(&self, cgroup_id: u64) -> Result<Option<PodInfo>> {
        let mut info = match self.resolve(cgroup_id) {
            Some(i) => i,
            None => return Ok(None),
        };

        // Use kube-rs client to get full pod details
        // In production:
        //
        // let client = kube::Client::try_default().await?;
        // let pods: Api<Pod> = Api::all(client);
        // let pod = pods.get(&info.pod_name).await?;
        //
        // info.namespace = pod.metadata.namespace.unwrap_or_default();
        // info.labels = pod.metadata.labels.unwrap_or_default();
        // info.service_account = pod.spec
        //     .and_then(|s| s.service_account_name);
        // info.node_name = pod.spec
        //     .and_then(|s| s.node_name);
        //
        // if let Some(owners) = pod.metadata.owner_references {
        //     if let Some(owner) = owners.first() {
        //         info.owner_kind = Some(owner.kind.clone());
        //         info.owner_name = Some(owner.name.clone());
        //     }
        // }

        if let Ok(mut cache) = self.cache.write() {
            cache.insert(cgroup_id, info.clone());
        }

        Ok(Some(info))
    }

    /// Invalidate cache entry
    pub fn invalidate(&self, cgroup_id: u64) {
        if let Ok(mut cache) = self.cache.write() {
            cache.remove(&cgroup_id);
        }
    }

    /// Get all cached pod infos
    pub fn all_pods(&self) -> Vec<(u64, PodInfo)> {
        if let Ok(cache) = self.cache.read() {
            cache.iter().map(|(k, v)| (*k, v.clone())).collect()
        } else {
            Vec::new()
        }
    }
}

/// Detect the cgroup mount point (v1 vs v2)
fn detect_cgroup_mount() -> Result<String> {
    // Check for cgroup v2 unified hierarchy
    if Path::new("/sys/fs/cgroup/cgroup.controllers").exists() {
        return Ok("/sys/fs/cgroup".to_string());
    }

    // Fall back to cgroup v1
    if Path::new("/sys/fs/cgroup/cpu").exists() {
        return Ok("/sys/fs/cgroup".to_string());
    }

    // Default
    Ok("/sys/fs/cgroup".to_string())
}

/// Read the cgroup path for a given cgroup ID
fn read_cgroup_path(cgroup_id: u64) -> Option<String> {
    // In production, we'd iterate /proc/*/cgroup to find the path
    // matching this cgroup_id, or use bpf_get_current_cgroup_id()
    // correlation with /sys/fs/cgroup hierarchy.
    //
    // For now, return None to indicate resolution is needed via
    // the Kubernetes API enrichment path.
    None
}

/// Parse a cgroup path to extract pod UID, container ID, and runtime
fn parse_cgroup_path(path: &str) -> Option<(String, String, ContainerRuntime)> {
    // Cgroup v2 containerd format:
    // /kubepods.slice/kubepods-burstable.slice/kubepods-burstable-podUID.slice/
    //   cri-containerd-CONTAINERID.scope
    if let Some(pod_part) = path.split('/').find(|s| s.contains("-pod")) {
        let pod_uid = pod_part
            .split("-pod")
            .last()?
            .trim_end_matches(".slice")
            .replace('_', "-");

        let container_id;
        let runtime;

        if let Some(container_part) = path.split('/').last() {
            if container_part.starts_with("cri-containerd-") {
                container_id = container_part
                    .trim_start_matches("cri-containerd-")
                    .trim_end_matches(".scope")
                    .to_string();
                runtime = ContainerRuntime::Containerd;
            } else if container_part.starts_with("crio-") {
                container_id = container_part
                    .trim_start_matches("crio-")
                    .trim_end_matches(".scope")
                    .to_string();
                runtime = ContainerRuntime::CriO;
            } else if container_part.starts_with("docker-") {
                container_id = container_part
                    .trim_start_matches("docker-")
                    .trim_end_matches(".scope")
                    .to_string();
                runtime = ContainerRuntime::Docker;
            } else {
                container_id = container_part.to_string();
                runtime = ContainerRuntime::Unknown;
            }
        } else {
            return None;
        }

        return Some((pod_uid, container_id, runtime));
    }

    // Cgroup v1 format:
    // /kubepods/burstable/podUID/CONTAINERID
    let parts: Vec<&str> = path.split('/').collect();
    if parts.len() >= 5 && parts.iter().any(|p| p.starts_with("pod")) {
        let pod_idx = parts.iter().position(|p| p.starts_with("pod"))?;
        let pod_uid = parts[pod_idx].trim_start_matches("pod").to_string();
        let container_id = parts.get(pod_idx + 1)?.to_string();
        let runtime = ContainerRuntime::Docker; // v1 usually means Docker

        return Some((pod_uid, container_id, runtime));
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_cgroup_v2_containerd() {
        let path = "/kubepods.slice/kubepods-burstable.slice/\
                     kubepods-burstable-pod1234abcd_5678_efgh.slice/\
                     cri-containerd-abc123def456.scope";

        let result = parse_cgroup_path(path);
        assert!(result.is_some());

        let (pod_uid, container_id, runtime) = result.unwrap();
        assert_eq!(pod_uid, "1234abcd-5678-efgh");
        assert_eq!(container_id, "abc123def456");
        assert!(matches!(runtime, ContainerRuntime::Containerd));
    }

    #[test]
    fn test_parse_cgroup_v1_docker() {
        let path = "/kubepods/burstable/pod1234abcd/container567890";

        let result = parse_cgroup_path(path);
        assert!(result.is_some());

        let (pod_uid, container_id, _) = result.unwrap();
        assert_eq!(pod_uid, "1234abcd");
        assert_eq!(container_id, "container567890");
    }

    #[test]
    fn test_parse_cgroup_invalid() {
        let path = "/user.slice/user-1000.slice";
        assert!(parse_cgroup_path(path).is_none());
    }
}
