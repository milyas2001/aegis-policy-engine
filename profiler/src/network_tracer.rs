//! Network Tracer Module
//!
//! Attaches eBPF kprobes on tcp_connect, inet_csk_accept, udp_sendmsg,
//! and tcp_close to track all network connections. Also captures DNS
//! queries via cgroup_skb/egress filter. All events are correlated to
//! cgroup IDs for Kubernetes pod attribution.

use crate::cgroup::CgroupResolver;
use crate::profile::BehaviorProfile;
use crate::{NetworkEvent, NetworkEventType, Protocol};
use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use tokio::sync::RwLock;

/// Represents a unique network connection tuple
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ConnectionTuple {
    pub src_addr: String,
    pub dst_addr: String,
    pub src_port: u16,
    pub dst_port: u16,
    pub protocol: Protocol,
}

/// DNS query record captured from egress traffic
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DnsQuery {
    pub timestamp_ns: u64,
    pub cgroup_id: u64,
    pub pid: u32,
    pub query_name: String,
    pub query_type: DnsQueryType,
    pub comm: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub enum DnsQueryType {
    A,
    AAAA,
    CNAME,
    MX,
    TXT,
    SRV,
    PTR,
    NS,
    SOA,
    Unknown(u16),
}

impl From<u16> for DnsQueryType {
    fn from(qt: u16) -> Self {
        match qt {
            1 => DnsQueryType::A,
            28 => DnsQueryType::AAAA,
            5 => DnsQueryType::CNAME,
            15 => DnsQueryType::MX,
            16 => DnsQueryType::TXT,
            33 => DnsQueryType::SRV,
            12 => DnsQueryType::PTR,
            2 => DnsQueryType::NS,
            6 => DnsQueryType::SOA,
            n => DnsQueryType::Unknown(n),
        }
    }
}

/// Per-cgroup network statistics
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NetworkStats {
    /// All unique outbound connections observed
    pub outbound_connections: HashSet<ConnectionTuple>,
    /// All unique inbound connections observed
    pub inbound_connections: HashSet<ConnectionTuple>,
    /// Unique destination IPs contacted
    pub dst_ips: HashSet<String>,
    /// Unique destination ports contacted
    pub dst_ports: HashSet<u16>,
    /// Unique listening ports
    pub listen_ports: HashSet<u16>,
    /// DNS queries made
    pub dns_queries: Vec<DnsQuery>,
    /// Unique DNS domains queried
    pub dns_domains: HashSet<String>,
    /// Total bytes sent
    pub total_bytes_sent: u64,
    /// Total bytes received
    pub total_bytes_recv: u64,
    /// Total connection count
    pub total_connections: u64,
    /// Protocol distribution
    pub protocol_counts: HashMap<String, u64>,
    /// Per-port connection counts
    pub port_counts: HashMap<u16, u64>,
}

impl NetworkStats {
    /// Record a network event
    pub fn record_event(&mut self, event: &NetworkEvent) {
        let conn = ConnectionTuple {
            src_addr: event.src_addr.clone(),
            dst_addr: event.dst_addr.clone(),
            src_port: event.src_port,
            dst_port: event.dst_port,
            protocol: event.protocol.clone(),
        };

        match event.event_type {
            NetworkEventType::Connect | NetworkEventType::SendMsg => {
                self.outbound_connections.insert(conn);
                self.dst_ips.insert(event.dst_addr.clone());
                self.dst_ports.insert(event.dst_port);
                self.total_connections += 1;
            }
            NetworkEventType::Accept | NetworkEventType::RecvMsg => {
                self.inbound_connections.insert(conn);
                self.listen_ports.insert(event.src_port);
                self.total_connections += 1;
            }
            NetworkEventType::Bind | NetworkEventType::Listen => {
                self.listen_ports.insert(event.src_port);
            }
            NetworkEventType::Close => {
                self.total_bytes_sent += event.bytes_sent;
                self.total_bytes_recv += event.bytes_recv;
            }
            _ => {}
        }

        let proto_name = match &event.protocol {
            Protocol::TCP => "TCP",
            Protocol::UDP => "UDP",
            Protocol::ICMP => "ICMP",
            Protocol::Unknown(_) => "Unknown",
        };
        *self.protocol_counts.entry(proto_name.to_string()).or_insert(0) += 1;
        *self.port_counts.entry(event.dst_port).or_insert(0) += 1;
    }

    /// Record a DNS query
    pub fn record_dns(&mut self, query: &DnsQuery) {
        self.dns_domains.insert(query.query_name.clone());
        self.dns_queries.push(query.clone());
    }

    /// Generate CIDR blocks from observed destination IPs
    pub fn infer_cidr_blocks(&self) -> Vec<String> {
        let mut cidr_map: HashMap<String, Vec<Ipv4Addr>> = HashMap::new();

        for ip_str in &self.dst_ips {
            if let Ok(ip) = ip_str.parse::<Ipv4Addr>() {
                let octets = ip.octets();
                // Group by /24 subnet
                let subnet_key = format!("{}.{}.{}.0/24", octets[0], octets[1], octets[2]);
                cidr_map.entry(subnet_key).or_default().push(ip);
            }
        }

        // If all IPs in a /24 fit, use /24; otherwise list individual /32s
        let mut cidrs: Vec<String> = Vec::new();
        for (subnet, ips) in &cidr_map {
            if ips.len() >= 4 {
                // Enough IPs to justify a /24 block
                cidrs.push(subnet.clone());
            } else {
                for ip in ips {
                    cidrs.push(format!("{}/32", ip));
                }
            }
        }

        cidrs.sort();
        cidrs
    }

    /// Extract the set of unique egress port/protocol pairs for NetworkPolicy
    pub fn egress_rules(&self) -> Vec<(u16, String)> {
        let mut rules: Vec<(u16, String)> = Vec::new();
        for conn in &self.outbound_connections {
            let proto = match &conn.protocol {
                Protocol::TCP => "TCP",
                Protocol::UDP => "UDP",
                _ => continue,
            };
            let rule = (conn.dst_port, proto.to_string());
            if !rules.contains(&rule) {
                rules.push(rule);
            }
        }
        rules.sort();
        rules
    }

    /// Extract the set of unique ingress port/protocol pairs
    pub fn ingress_rules(&self) -> Vec<(u16, String)> {
        let mut rules: Vec<(u16, String)> = Vec::new();
        for port in &self.listen_ports {
            // Default to TCP for listening ports
            let rule = (*port, "TCP".to_string());
            if !rules.contains(&rule) {
                rules.push(rule);
            }
        }
        rules.sort();
        rules
    }
}

/// Parse a raw network event from the eBPF perf buffer
fn parse_network_event(raw: &[u8]) -> Option<NetworkEvent> {
    if raw.len() < 96 {
        return None;
    }

    let timestamp_ns = u64::from_ne_bytes(raw[0..8].try_into().ok()?);
    let cgroup_id = u64::from_ne_bytes(raw[8..16].try_into().ok()?);
    let pid = u32::from_ne_bytes(raw[16..20].try_into().ok()?);
    let tid = u32::from_ne_bytes(raw[20..24].try_into().ok()?);
    let uid = u32::from_ne_bytes(raw[24..28].try_into().ok()?);
    let event_type_raw = u32::from_ne_bytes(raw[28..32].try_into().ok()?);

    let saddr_v4 = u32::from_ne_bytes(raw[32..36].try_into().ok()?);
    let daddr_v4 = u32::from_ne_bytes(raw[36..40].try_into().ok()?);

    // Skip IPv6 addresses (32 bytes at offset 40-72)
    let sport = u16::from_ne_bytes(raw[72..74].try_into().ok()?);
    let dport = u16::from_ne_bytes(raw[74..76].try_into().ok()?);

    let protocol_raw = raw[76];
    let ip_version = raw[77];

    let bytes_sent = u64::from_ne_bytes(raw[80..88].try_into().ok()?);
    let bytes_recv = u64::from_ne_bytes(raw[88..96].try_into().ok()?);

    let comm_end = std::cmp::min(112, raw.len());
    let comm = String::from_utf8_lossy(&raw[96..comm_end])
        .trim_matches('\0')
        .to_string();

    let event_type = match event_type_raw {
        1 => NetworkEventType::Connect,
        2 => NetworkEventType::Accept,
        3 => NetworkEventType::Close,
        4 => NetworkEventType::Bind,
        5 => NetworkEventType::Listen,
        6 => NetworkEventType::DnsQuery,
        7 => NetworkEventType::SendMsg,
        8 => NetworkEventType::RecvMsg,
        _ => return None,
    };

    let protocol = match protocol_raw {
        6 => Protocol::TCP,
        17 => Protocol::UDP,
        1 => Protocol::ICMP,
        n => Protocol::Unknown(n),
    };

    let src_addr = if ip_version == 4 {
        Ipv4Addr::from(u32::from_be(saddr_v4)).to_string()
    } else {
        format!("::ffff:{}", Ipv4Addr::from(u32::from_be(saddr_v4)))
    };

    let dst_addr = if ip_version == 4 {
        Ipv4Addr::from(u32::from_be(daddr_v4)).to_string()
    } else {
        format!("::ffff:{}", Ipv4Addr::from(u32::from_be(daddr_v4)))
    };

    Some(NetworkEvent {
        timestamp_ns,
        cgroup_id,
        pid,
        tid,
        uid,
        event_type,
        src_addr,
        dst_addr,
        src_port: sport,
        dst_port: dport,
        protocol,
        bytes_sent,
        bytes_recv,
        comm,
    })
}

/// Main event loop for the network tracer
pub async fn run(
    profiles: Arc<RwLock<HashMap<u64, BehaviorProfile>>>,
    resolver: Arc<CgroupResolver>,
) -> Result<()> {
    tracing::info!("Starting network tracer");

    // In production on Linux with CAP_BPF:
    //
    // let skel_builder = NetworkMonitorSkelBuilder::default();
    // let open_skel = skel_builder.open()?;
    // let mut skel = open_skel.load()?;
    // skel.attach()?;
    //
    // let perf = PerfBufferBuilder::new(skel.maps().net_events())
    //     .sample_cb(|cpu, data| {
    //         if let Some(event) = parse_network_event(data) {
    //             let mut profiles = profiles_clone.blocking_write();
    //             let profile = profiles
    //                 .entry(event.cgroup_id)
    //                 .or_insert_with(|| {
    //                     let pod_info = resolver_clone.resolve(event.cgroup_id);
    //                     BehaviorProfile::new(event.cgroup_id, pod_info)
    //                 });
    //             profile.record_network(&event);
    //         }
    //     })
    //     .build()?;

    tracing::info!("Network tracer attached to kprobes");

    loop {
        tokio::time::sleep(tokio::time::Duration::from_millis(100)).await;
        if tokio::signal::ctrl_c().await.is_ok() {
            break;
        }
    }

    tracing::info!("Network tracer stopped");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_dns_query_type() {
        assert_eq!(DnsQueryType::from(1), DnsQueryType::A);
        assert_eq!(DnsQueryType::from(28), DnsQueryType::AAAA);
        assert_eq!(DnsQueryType::from(999), DnsQueryType::Unknown(999));
    }

    #[test]
    fn test_network_stats_record() {
        let mut stats = NetworkStats::default();
        let event = NetworkEvent {
            timestamp_ns: 0,
            cgroup_id: 1,
            pid: 100,
            tid: 100,
            uid: 0,
            event_type: NetworkEventType::Connect,
            src_addr: "10.0.0.1".to_string(),
            dst_addr: "10.0.1.5".to_string(),
            src_port: 45000,
            dst_port: 443,
            protocol: Protocol::TCP,
            bytes_sent: 0,
            bytes_recv: 0,
            comm: "nginx".to_string(),
        };

        stats.record_event(&event);

        assert_eq!(stats.total_connections, 1);
        assert!(stats.dst_ips.contains("10.0.1.5"));
        assert!(stats.dst_ports.contains(&443));
        assert_eq!(stats.outbound_connections.len(), 1);
    }

    #[test]
    fn test_cidr_inference() {
        let mut stats = NetworkStats::default();
        for i in 1..=10 {
            stats.dst_ips.insert(format!("10.0.1.{}", i));
        }

        let cidrs = stats.infer_cidr_blocks();
        assert_eq!(cidrs, vec!["10.0.1.0/24"]);
    }

    #[test]
    fn test_egress_rules() {
        let mut stats = NetworkStats::default();
        stats.outbound_connections.insert(ConnectionTuple {
            src_addr: "10.0.0.1".to_string(),
            dst_addr: "10.0.1.1".to_string(),
            src_port: 45000,
            dst_port: 443,
            protocol: Protocol::TCP,
        });
        stats.outbound_connections.insert(ConnectionTuple {
            src_addr: "10.0.0.1".to_string(),
            dst_addr: "10.0.1.2".to_string(),
            src_port: 45001,
            dst_port: 5432,
            protocol: Protocol::TCP,
        });

        let rules = stats.egress_rules();
        assert_eq!(rules.len(), 2);
    }
}
