# Security Policy

## Supported Versions

| Version | Supported |
|---------|-----------|
| 0.1.x   | Yes       |

As AEGIS is in early development, security patches are applied to the latest release only.

## Reporting a Vulnerability

**Do not open a public GitHub issue for security vulnerabilities.**

If you discover a security vulnerability in AEGIS, please report it responsibly through one of the following channels:

### Email

Send a detailed report to:

**security@aegis-project.dev**

### GitHub Security Advisories

You can also report vulnerabilities privately through GitHub's built-in advisory system:

1. Go to [https://github.com/milyas2001/aegis/security/advisories](https://github.com/milyas2001/aegis/security/advisories)
2. Click **"New draft security advisory"**
3. Fill in the details and submit

### What to Include

Please include as much of the following information as possible:

- **Description** of the vulnerability
- **Affected component** (eBPF programs, profiler, synthesizer, verifier, operator, dashboard, deploy)
- **Steps to reproduce** the issue
- **Impact assessment** (what an attacker could achieve)
- **Suggested fix** (if you have one)
- **Your environment** (kernel version, Kubernetes version, AEGIS version)

### Response Timeline

| Action | Timeframe |
|--------|-----------|
| Acknowledgment of report | Within 48 hours |
| Initial assessment | Within 7 days |
| Patch development | Depends on severity |
| Public disclosure | Coordinated with reporter |

### Severity Classification

We use the following severity levels:

- **Critical** -- Remote code execution, container escape, privilege escalation via eBPF
- **High** -- Policy bypass, unauthorized access to profiling data, credential exposure
- **Medium** -- Denial of service, information disclosure of non-sensitive data
- **Low** -- Minor issues with limited security impact

### Scope

The following areas are in scope for security reports:

- eBPF programs (syscall_monitor, network_monitor, file_monitor)
- Rust profiler and its kernel interactions
- Go synthesizer and its API endpoints
- Python Z3 verifier
- Kubernetes operator and CRD handling
- Dashboard authentication and authorization
- Helm chart and deployment configurations
- CI/CD pipeline security
- Supply chain security (dependencies, container images)

### Recognition

We are grateful to security researchers who help keep AEGIS safe. With your permission, we will acknowledge your contribution in the release notes and in a SECURITY_ACKNOWLEDGMENTS.md file.

## Security Best Practices for Deployment

- Always run AEGIS in `audit` mode before switching to `enforce` mode
- Restrict RBAC permissions for the AEGIS operator service account
- Use network policies to limit the AEGIS synthesizer API exposure
- Rotate API keys for the Claude AI integration regularly
- Review generated security policies before applying them in production
- Monitor the AEGIS operator logs for drift detection alerts
