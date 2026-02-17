<p align="center"><img src=".github/assets/logo.svg" width="120" height="120"/></p>
<h1 align="center">AEGIS</h1>
<p align="center"><strong>Autonomous eBPF security policy synthesizer for Kubernetes.</strong><br/>Profile workloads at kernel level, synthesize least-privilege policies with AI,<br/>and formally verify them with Z3.</p>
<p align="center">
<a href="#"><img src="https://img.shields.io/github/actions/workflow/status/milyas2001/aegis/ci.yml?branch=main&style=flat&logo=githubactions&logoColor=white&label=Build" alt="Build"></a>
<a href="#"><img src="https://img.shields.io/github/v/release/milyas2001/aegis?style=flat" alt="Release"></a>
<a href="#"><img src="https://img.shields.io/github/stars/milyas2001/aegis?style=flat" alt="Stars"></a>
<a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-green?style=flat" alt="Apache-2.0"></a>
</p>
<p align="center">
<a href="#features">Features</a> · <a href="#architecture-details">Architecture</a> · <a href="#quick-start">Quick Start</a> · <a href="CONTRIBUTING.md">Contributing</a>
</p>
<br/>
<p align="center"><img src=".github/assets/dashboard.svg" width="800"/></p>
<p align="center"><em>AEGIS — Security policy dashboard with compliance scoring, eBPF trace timeline, and MITRE ATT&CK threat map</em></p>

---

## Table of Contents

- [Overview](#overview)
- [Architecture](#architecture)
- [Features](#features)
- [Components](#components)
- [Quick Start](#quick-start)
  - [Prerequisites](#prerequisites)
  - [Build from Source](#build-from-source)
  - [Deploy to Kubernetes](#deploy-to-kubernetes)
  - [Profile a Workload](#profile-a-workload)
- [Architecture Details](#architecture-details)
  - [eBPF Programs](#ebpf-programs)
  - [Policy Synthesis Pipeline](#policy-synthesis-pipeline)
  - [Generated Policy Types](#generated-policy-types)
  - [Formal Verification](#formal-verification)
  - [MITRE ATT&CK Mapping](#mitre-attck-mapping)
- [Development](#development)
  - [Running Tests](#running-tests)
  - [E2E Testing with Kind](#e2e-testing-with-kind)
- [Project Structure](#project-structure)
- [Contributing](#contributing)
- [License](#license)

---

## Overview

AEGIS is a self-learning Kubernetes security system that profiles workload behavior using eBPF, synthesizes least-privilege security policies with AI assistance, formally verifies them with Z3, and autonomously remediates drift.

## Architecture

```
                    AEGIS Architecture

    +------------------+     +-------------------+     +------------------+
    |   eBPF Profiler   | --> | Policy Synthesizer| --> | Formal Verifier  |
    |   (Rust + C)      |     |   (Go + Claude)   |     |   (Python + Z3)  |
    +------------------+     +-------------------+     +------------------+
           |                         |                         |
           v                         v                         v
    +------------------+     +-------------------+     +------------------+
    | Kernel Tracing   |     | 5 Policy Types    |     | Liveness Check   |
    | - Syscalls       |     | - NetworkPolicy   |     | Consistency Check|
    | - Network (TCP/  |     | - CiliumPolicy    |     | CIS/NIST/NSA/PSS |
    |   UDP/DNS)       |     | - Seccomp         |     | Compliance Score |
    | - File I/O       |     | - AppArmor        |     +------------------+
    +------------------+     | - Tetragon        |              |
                             +-------------------+              v
                                      |              +------------------+
                                      +------------> | K8s Operator     |
                                                     | CRD Lifecycle    |
                                                     | Drift Detection  |
                                                     +------------------+
                                                              |
                                                              v
                                                     +------------------+
                                                     | React Dashboard  |
                                                     | D3.js Graphs     |
                                                     | MITRE ATT&CK    |
                                                     +------------------+
```

## Features

- **eBPF Behavioral Profiling** -- Kernel-level tracing of syscalls, network connections, DNS queries, and file access using tracepoints, kprobes, and LSM hooks
- **AI-Assisted Policy Synthesis** -- Generates 5 policy types (NetworkPolicy, CiliumNetworkPolicy, Seccomp, AppArmor, Tetragon TracingPolicy) with Claude-powered optimization
- **Formal Verification with Z3** -- SMT solver proves policies won't break applications (liveness), don't conflict (consistency), and meet CIS/NIST/NSA/PSS benchmarks (compliance)
- **Kubernetes Operator** -- CRD-driven lifecycle management with automated drift detection and remediation
- **Interactive Dashboard** -- D3.js force-directed attack surface graph, MITRE ATT&CK mapping, policy viewer, profiling timeline

## Components

| Component | Language | Description |
|-----------|----------|-------------|
| `ebpf/` | C | eBPF programs for syscall, network, and file tracing |
| `profiler/` | Rust | Userspace profiler using libbpf-rs, cgroup-to-pod resolution |
| `synthesizer/` | Go | Policy generator, Claude AI integration, REST/gRPC API |
| `synthesizer/internal/verifier/` | Python | Z3 formal verification for liveness, consistency, compliance |
| `operator/` | Go | Kubernetes operator with BehaviorProfile and SecurityPolicy CRDs |
| `dashboard/` | TypeScript | React + D3.js visualization dashboard |
| `deploy/` | YAML/HCL | Helm chart, CRDs, Dockerfiles, CI/CD |

## Quick Start

### Prerequisites

- Linux kernel 5.15+ (for eBPF)
- Kubernetes 1.28+
- Rust 1.77+, Go 1.22+, Node.js 20+, Python 3.11+
- clang/LLVM (for eBPF compilation)
- Docker or Podman
- Helm 3.x

### Build from Source

```bash
# Clone the repository
git clone https://github.com/milyas2001/aegis.git
cd aegis

# Install development dependencies
make dev-setup

# Build all components
make all

# Run the dashboard locally
cd dashboard && npm run dev
```

### Deploy to Kubernetes

```bash
# Install CRDs
kubectl apply -f deploy/crds/

# Deploy with Helm
helm install aegis deploy/helm/aegis/ \
  --namespace aegis-system \
  --create-namespace \
  --set enforcementMode=audit

# Verify deployment
kubectl get pods -n aegis-system
```

### Profile a Workload

```yaml
# Create a BehaviorProfile to start profiling
apiVersion: aegis.io/v1alpha1
kind: BehaviorProfile
metadata:
  name: my-app-profile
  namespace: default
spec:
  podRef:
    name: my-app-pod
  profilingDuration: "5m"
  tracers:
    syscall: true
    network: true
    file: true
  autoSynthesize: true
  enforcementMode: audit
```

```bash
kubectl apply -f profile.yaml

# Watch the profiling progress
kubectl get behaviorprofiles -w

# View generated policies
kubectl get securitypolicies
```

## Architecture Details

### eBPF Programs

Three eBPF programs attach to different kernel subsystems:

- **syscall_monitor.c** -- Uses `tracepoint/raw_syscalls/sys_enter` and `sys_exit` for universal syscall capture, plus `kprobe/__x64_sys_execve` and `kprobe/__x64_sys_clone` for fine-grained process tracking
- **network_monitor.c** -- Uses `kprobe/tcp_connect`, `kretprobe/inet_csk_accept`, `kprobe/udp_sendmsg`, `kprobe/tcp_close` for connection tracking, plus `cgroup_skb/egress` for DNS query name extraction
- **file_monitor.c** -- Uses `tracepoint/syscalls/sys_enter_openat`, `lsm/file_open`, `kprobe/vfs_unlink`, `kprobe/vfs_write`, `kprobe/vfs_read`, `kprobe/security_mmap_file` for comprehensive file access tracking

### Policy Synthesis Pipeline

```
BehaviorProfile --> Optimizer --> 5 Generators --> Z3 Verifier --> SecurityPolicy CR
                      |                              |
                      v                              v
                 Claude AI                    Liveness Check
                 Analysis                     Consistency Check
                                              Compliance Score
```

### Generated Policy Types

1. **Kubernetes NetworkPolicy** -- Standard L3/L4 network segmentation with ingress/egress rules
2. **CiliumNetworkPolicy** -- L7-aware network policy with DNS FQDN rules and HTTP method filtering
3. **Seccomp Profile** -- OCI-compatible syscall filter with conditional rules (clone flags, socket families)
4. **AppArmor Profile** -- Mandatory access control with file rules, network rules, capability restrictions
5. **Tetragon TracingPolicy** -- Runtime enforcement with kprobes for file access, execve, and network monitoring

### Formal Verification

The Z3 verifier checks three properties:

- **Liveness** -- Every observed behavior (syscall, port, file path) is permitted by the generated policies. Proves policies won't break the application.
- **Consistency** -- No cross-policy conflicts (e.g., seccomp allows a syscall but AppArmor denies the operation it enables). Detects redundant rules.
- **Compliance** -- Policies meet CIS Kubernetes Benchmark, NIST SP 800-190, NSA Hardening Guide, and Pod Security Standards. Returns a 0-100 compliance score.

### MITRE ATT&CK Mapping

AEGIS maps observed behaviors to MITRE ATT&CK techniques:

| Technique | Detection Signal |
|-----------|-----------------|
| T1059 - Command Interpreter | execve of shells (bash, sh, python) |
| T1552 - Unsecured Credentials | Read access to /etc/shadow, SSH keys |
| T1046 - Network Service Discovery | Port scanning patterns, many unique IPs |
| T1071 - Application Layer Protocol | Non-standard egress on ports 443, 8443 |
| T1041 - Exfiltration Over C2 | Large outbound data volumes |

## Development

### Running Tests

```bash
# All tests
make test

# Component-specific tests
cargo test --manifest-path profiler/Cargo.toml --lib
cd synthesizer && go test ./... -v -race
cd operator && go test ./... -v -race
cd synthesizer/internal/verifier && python -m pytest test_verifier.py -v
cd dashboard && npm run build
```

### E2E Testing with Kind

```bash
# Create a Kind cluster
make kind-cluster

# Run E2E tests
make e2e-test
```

## Project Structure

```
aegis/
├── ebpf/                          # eBPF C programs
│   ├── syscall_monitor.c          # Syscall tracing
│   ├── network_monitor.c          # Network + DNS tracing
│   └── file_monitor.c             # File access tracing
├── profiler/                      # Rust userspace profiler
│   └── src/
│       ├── lib.rs                 # Core types
│       ├── main.rs                # CLI entry point
│       ├── syscall_tracer.rs      # Syscall processing
│       ├── network_tracer.rs      # Network stats + CIDR inference
│       ├── file_tracer.rs         # File stats + AppArmor rules
│       ├── profile.rs             # BehaviorProfile + risk scoring
│       └── cgroup.rs              # Cgroup-to-pod resolution
├── synthesizer/                   # Go policy synthesizer
│   ├── cmd/main.go                # Entry point
│   └── internal/
│       ├── generator/             # 5 policy generators + pipeline
│       ├── ai/                    # Claude API + rule optimizer
│       ├── api/                   # HTTP REST server
│       └── verifier/              # Python Z3 verification
│           ├── z3_bridge.py       # Core Z3 encoding
│           ├── liveness.py        # Liveness verification
│           ├── consistency.py     # Cross-policy consistency
│           ├── compliance.py      # CIS/NIST/NSA/PSS compliance
│           └── test_verifier.py   # Verification tests
├── operator/                      # Kubernetes operator
│   ├── cmd/main.go                # Operator entry point
│   ├── api/v1alpha1/              # CRD type definitions
│   └── controllers/               # Reconciliation controllers
├── dashboard/                     # React + D3.js web UI
│   └── src/
│       ├── App.tsx                # Main application
│       └── components/
│           ├── AttackSurface.tsx   # Force-directed graph
│           ├── PolicyViewer.tsx    # Policy display + copy
│           ├── ProfileTimeline.tsx # D3.js timeline chart
│           └── MitreMapping.tsx    # ATT&CK heatmap + matrix
├── deploy/
│   ├── helm/aegis/                # Helm chart
│   ├── crds/                      # CRD YAML definitions
│   └── docker/                    # Multi-stage Dockerfiles
├── tests/                         # E2E test fixtures
├── .github/workflows/ci.yml       # CI/CD pipeline
├── Makefile                       # Build orchestration
└── Cargo.toml                     # Rust workspace root
```

## Contributing

We welcome contributions of all kinds. Please read our [Contributing Guide](CONTRIBUTING.md) to get started. By participating in this project, you agree to abide by our [Code of Conduct](CODE_OF_CONDUCT.md).

## License

Apache License 2.0. See [LICENSE](LICENSE) for details.
