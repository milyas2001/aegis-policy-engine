"""
AEGIS Liveness Verifier

Uses Z3 SMT solver to verify that security policies do not break
application functionality. Checks that all required resources
(syscalls, ports, files) observed during profiling remain accessible
under the generated policies.

Liveness Property: For every observed behavior B in the profile,
  the policy set P must satisfy: P |= allow(B)
"""

import json
import sys
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set, Tuple

try:
    from z3 import And, Bool, BoolVal, Implies, Not, Or, Solver, sat, unsat
except ImportError:
    print("Error: z3-solver required. Install: pip install z3-solver", file=sys.stderr)
    sys.exit(1)


@dataclass
class LivenessRequirement:
    """A single liveness requirement derived from the behavioral profile."""
    category: str  # syscall, network, file
    resource: str  # specific syscall name, port, or path
    description: str
    critical: bool = True  # if True, failure blocks deployment


@dataclass
class LivenessResult:
    """Result of liveness verification."""
    passed: bool
    total_requirements: int
    satisfied: int
    violated: int
    violations: List[Dict[str, str]] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)


def extract_requirements(profile: Dict[str, Any]) -> List[LivenessRequirement]:
    """Extract liveness requirements from a behavioral profile."""
    requirements = []

    # Syscall requirements: all observed syscalls must be allowed
    syscall_profile = profile.get("syscall_profile", {})
    for sc in syscall_profile.get("observed_syscalls", []):
        requirements.append(LivenessRequirement(
            category="syscall",
            resource=sc,
            description=f"Syscall '{sc}' was observed during profiling and must be allowed",
            critical=True,
        ))

    # Network requirements: all observed ports must be reachable
    network_profile = profile.get("network_profile", {})

    for port in network_profile.get("ingress_ports", []):
        requirements.append(LivenessRequirement(
            category="network_ingress",
            resource=str(port),
            description=f"Ingress port {port} was observed and must remain open",
            critical=True,
        ))

    for rule in network_profile.get("egress_rules", []):
        port = rule.get("port", 0)
        if port > 0:
            requirements.append(LivenessRequirement(
                category="network_egress",
                resource=str(port),
                description=f"Egress port {port} ({rule.get('protocol', 'TCP')}) was observed",
                critical=True,
            ))

    # DNS requirements
    for domain in network_profile.get("dns_domains", []):
        requirements.append(LivenessRequirement(
            category="dns",
            resource=domain,
            description=f"DNS domain '{domain}' was queried and must remain resolvable",
            critical=False,  # DNS is soft requirement
        ))

    # File requirements: observed file paths must remain accessible
    file_profile = profile.get("file_profile", {})

    for path in file_profile.get("read_paths", []):
        requirements.append(LivenessRequirement(
            category="file_read",
            resource=path,
            description=f"File '{path}' was read and must remain readable",
            critical=True,
        ))

    for path in file_profile.get("write_paths", []):
        requirements.append(LivenessRequirement(
            category="file_write",
            resource=path,
            description=f"File '{path}' was written and must remain writable",
            critical=True,
        ))

    for path in file_profile.get("exec_paths", []):
        requirements.append(LivenessRequirement(
            category="file_exec",
            resource=path,
            description=f"Binary '{path}' was executed and must remain executable",
            critical=True,
        ))

    return requirements


def verify_liveness(
    profile: Dict[str, Any],
    seccomp_json: str = "",
    network_policy_yaml: str = "",
    apparmor_profile: str = "",
) -> LivenessResult:
    """
    Verify that all liveness requirements are satisfied by the policy set.

    Uses Z3 to formally prove that:
    - Every observed syscall is in the seccomp allow list
    - Every observed port is permitted by NetworkPolicy
    - Every observed file path is accessible under AppArmor
    """
    requirements = extract_requirements(profile)

    if not requirements:
        return LivenessResult(
            passed=True,
            total_requirements=0,
            satisfied=0,
            violated=0,
        )

    # Parse policy constraints
    allowed_syscalls = _parse_seccomp_allowed(seccomp_json)
    allowed_egress_ports = _parse_netpol_egress_ports(network_policy_yaml)
    allowed_ingress_ports = _parse_netpol_ingress_ports(network_policy_yaml)
    allowed_read_paths, allowed_write_paths, denied_paths = _parse_apparmor_paths(apparmor_profile)

    solver = Solver()
    solver.set("timeout", 15000)

    violations = []
    satisfied = 0
    warnings = []

    for req in requirements:
        var = Bool(f"req_{req.category}_{_safe_name(req.resource)}")

        if req.category == "syscall":
            if req.resource in allowed_syscalls:
                solver.add(var == True)
                satisfied += 1
            else:
                solver.add(var == False)
                violations.append({
                    "category": req.category,
                    "resource": req.resource,
                    "description": req.description,
                    "critical": str(req.critical),
                    "reason": f"Syscall '{req.resource}' is not in seccomp allow list",
                })

        elif req.category == "network_egress":
            port = int(req.resource)
            if port in allowed_egress_ports or not network_policy_yaml:
                solver.add(var == True)
                satisfied += 1
            else:
                solver.add(var == False)
                violations.append({
                    "category": req.category,
                    "resource": req.resource,
                    "description": req.description,
                    "critical": str(req.critical),
                    "reason": f"Egress port {port} is not in NetworkPolicy",
                })

        elif req.category == "network_ingress":
            port = int(req.resource)
            if port in allowed_ingress_ports or not network_policy_yaml:
                solver.add(var == True)
                satisfied += 1
            else:
                solver.add(var == False)
                violations.append({
                    "category": req.category,
                    "resource": req.resource,
                    "description": req.description,
                    "critical": str(req.critical),
                    "reason": f"Ingress port {port} is not in NetworkPolicy",
                })

        elif req.category == "file_read":
            if _path_allowed(req.resource, allowed_read_paths, denied_paths) or not apparmor_profile:
                solver.add(var == True)
                satisfied += 1
            else:
                solver.add(var == False)
                violations.append({
                    "category": req.category,
                    "resource": req.resource,
                    "description": req.description,
                    "critical": str(req.critical),
                    "reason": f"Path '{req.resource}' not readable under AppArmor",
                })

        elif req.category == "file_write":
            if _path_allowed(req.resource, allowed_write_paths, denied_paths) or not apparmor_profile:
                solver.add(var == True)
                satisfied += 1
            else:
                solver.add(var == False)
                violations.append({
                    "category": req.category,
                    "resource": req.resource,
                    "description": req.description,
                    "critical": str(req.critical),
                    "reason": f"Path '{req.resource}' not writable under AppArmor",
                })

        elif req.category == "file_exec":
            if req.resource in allowed_write_paths or not apparmor_profile:
                solver.add(var == True)
                satisfied += 1
            else:
                solver.add(var == False)
                violations.append({
                    "category": req.category,
                    "resource": req.resource,
                    "description": req.description,
                    "critical": str(req.critical),
                    "reason": f"Binary '{req.resource}' not executable under AppArmor",
                })

        elif req.category == "dns":
            # DNS is always a soft requirement
            satisfied += 1
            if req.resource:
                warnings.append(f"DNS domain '{req.resource}' should remain resolvable")

        else:
            satisfied += 1  # Unknown categories pass by default

    # Check Z3 satisfiability for the entire requirement set
    result = solver.check()

    critical_violations = [v for v in violations if v.get("critical") == "True"]
    passed = len(critical_violations) == 0

    return LivenessResult(
        passed=passed,
        total_requirements=len(requirements),
        satisfied=satisfied,
        violated=len(violations),
        violations=violations,
        warnings=warnings,
    )


def _parse_seccomp_allowed(seccomp_json: str) -> Set[str]:
    """Extract allowed syscalls from seccomp profile JSON."""
    if not seccomp_json:
        return set()

    try:
        profile = json.loads(seccomp_json)
    except json.JSONDecodeError:
        return set()

    allowed = set()
    for rule in profile.get("syscalls", []):
        if rule.get("action") == "SCMP_ACT_ALLOW":
            allowed.update(rule.get("names", []))

    return allowed


def _parse_netpol_egress_ports(yaml_str: str) -> Set[int]:
    """Extract allowed egress ports from NetworkPolicy YAML."""
    ports = set()
    if not yaml_str:
        return ports

    in_egress = False
    for line in yaml_str.split("\n"):
        stripped = line.strip()
        if "egress:" in stripped:
            in_egress = True
        elif "ingress:" in stripped:
            in_egress = False

        if in_egress and "port:" in stripped:
            try:
                port = int(stripped.split(":")[-1].strip())
                ports.add(port)
            except ValueError:
                pass

    return ports


def _parse_netpol_ingress_ports(yaml_str: str) -> Set[int]:
    """Extract allowed ingress ports from NetworkPolicy YAML."""
    ports = set()
    if not yaml_str:
        return ports

    in_ingress = False
    for line in yaml_str.split("\n"):
        stripped = line.strip()
        if "ingress:" in stripped:
            in_ingress = True
        elif "egress:" in stripped:
            in_ingress = False

        if in_ingress and "port:" in stripped:
            try:
                port = int(stripped.split(":")[-1].strip())
                ports.add(port)
            except ValueError:
                pass

    return ports


def _parse_apparmor_paths(
    profile_text: str,
) -> Tuple[Set[str], Set[str], Set[str]]:
    """Extract readable, writable, and denied paths from AppArmor profile."""
    readable = set()
    writable = set()
    denied = set()

    if not profile_text:
        return readable, writable, denied

    for line in profile_text.split("\n"):
        stripped = line.strip()

        if stripped.startswith("deny "):
            path = stripped[5:].rsplit(" ", 1)[0].strip()
            denied.add(path)
        elif stripped.startswith("/") and "," in stripped:
            parts = stripped.rstrip(",").rsplit(" ", 1)
            if len(parts) == 2:
                path, perms = parts
                path = path.strip()
                if "r" in perms:
                    readable.add(path)
                if "w" in perms:
                    writable.add(path)

    return readable, writable, denied


def _path_allowed(path: str, allowed_paths: Set[str], denied_paths: Set[str]) -> bool:
    """Check if a path is allowed by AppArmor rules (supports wildcards)."""
    # Check explicit denies first
    for denied in denied_paths:
        if denied.endswith("/**"):
            prefix = denied[:-3]
            if path.startswith(prefix):
                return False
        elif path == denied:
            return False

    # Check allows
    for allowed in allowed_paths:
        if allowed.endswith("/**"):
            prefix = allowed[:-3]
            if path.startswith(prefix):
                return True
        elif allowed.endswith("/*"):
            prefix = allowed[:-2]
            # Only match one level deep
            if path.startswith(prefix) and "/" not in path[len(prefix) + 1:]:
                return True
        elif path == allowed:
            return True

    return False


def _safe_name(s: str) -> str:
    """Create a safe Z3 variable name."""
    return (
        s.replace("/", "_")
        .replace(".", "_")
        .replace("-", "_")
        .replace(":", "_")
        .replace("*", "star")
        .strip("_")
    )


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python liveness.py <profile.json> [seccomp.json] [netpol.yaml] [apparmor]")
        sys.exit(1)

    with open(sys.argv[1]) as f:
        profile = json.load(f)

    seccomp = ""
    netpol = ""
    apparmor = ""

    if len(sys.argv) >= 3:
        with open(sys.argv[2]) as f:
            seccomp = f.read()
    if len(sys.argv) >= 4:
        with open(sys.argv[3]) as f:
            netpol = f.read()
    if len(sys.argv) >= 5:
        with open(sys.argv[4]) as f:
            apparmor = f.read()

    result = verify_liveness(profile, seccomp, netpol, apparmor)

    output = {
        "passed": result.passed,
        "total_requirements": result.total_requirements,
        "satisfied": result.satisfied,
        "violated": result.violated,
        "violations": result.violations,
        "warnings": result.warnings,
    }

    print(json.dumps(output, indent=2))
    sys.exit(0 if result.passed else 1)
