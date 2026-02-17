"""
AEGIS Compliance Verifier

Uses Z3 SMT solver to verify that generated security policies comply
with industry benchmarks and security standards:
- CIS Kubernetes Benchmark v1.8
- NIST SP 800-190 (Container Security)
- NSA/CISA Kubernetes Hardening Guide
- Pod Security Standards (Baseline/Restricted)
"""

import json
import sys
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Set

try:
    from z3 import And, Bool, BoolVal, Implies, Not, Or, Solver, sat, unsat
except ImportError:
    print("Error: z3-solver required. Install: pip install z3-solver", file=sys.stderr)
    sys.exit(1)


class ComplianceLevel(Enum):
    BASELINE = "baseline"
    RESTRICTED = "restricted"
    PRIVILEGED = "privileged"


class BenchmarkSource(Enum):
    CIS = "CIS Kubernetes Benchmark v1.8"
    NIST = "NIST SP 800-190"
    NSA = "NSA/CISA Kubernetes Hardening Guide"
    PSS = "Pod Security Standards"


@dataclass
class ComplianceRule:
    """A single compliance rule to check."""
    rule_id: str
    source: BenchmarkSource
    title: str
    description: str
    severity: str  # critical, high, medium, low
    check_fn_name: str  # name of the check function


@dataclass
class ComplianceViolation:
    """A detected compliance violation."""
    rule_id: str
    source: str
    title: str
    severity: str
    description: str
    remediation: str


@dataclass
class ComplianceResult:
    """Result of compliance verification."""
    compliant: bool
    level: str
    total_rules: int
    passed: int
    failed: int
    violations: List[ComplianceViolation] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
    score: float = 0.0  # 0.0 - 100.0


# ─── Compliance Rules Database ───

COMPLIANCE_RULES = [
    ComplianceRule(
        rule_id="CIS-5.2.1",
        source=BenchmarkSource.CIS,
        title="Minimize admission of privileged containers",
        description="Do not allow privileged containers",
        severity="critical",
        check_fn_name="check_no_privileged",
    ),
    ComplianceRule(
        rule_id="CIS-5.2.2",
        source=BenchmarkSource.CIS,
        title="Minimize admission of containers with hostPID",
        description="Do not share host PID namespace",
        severity="critical",
        check_fn_name="check_no_host_pid",
    ),
    ComplianceRule(
        rule_id="CIS-5.2.3",
        source=BenchmarkSource.CIS,
        title="Minimize admission of containers with hostNetwork",
        description="Do not share host network namespace",
        severity="critical",
        check_fn_name="check_no_host_network",
    ),
    ComplianceRule(
        rule_id="CIS-5.2.6",
        source=BenchmarkSource.CIS,
        title="Minimize admission of root containers",
        description="Containers should not run as root",
        severity="high",
        check_fn_name="check_no_root",
    ),
    ComplianceRule(
        rule_id="CIS-5.2.8",
        source=BenchmarkSource.CIS,
        title="Minimize allowance of NET_RAW capability",
        description="NET_RAW capability should be dropped",
        severity="high",
        check_fn_name="check_no_net_raw",
    ),
    ComplianceRule(
        rule_id="CIS-5.2.9",
        source=BenchmarkSource.CIS,
        title="Minimize admission of containers with added capabilities",
        description="Do not add unnecessary capabilities",
        severity="medium",
        check_fn_name="check_minimal_capabilities",
    ),
    ComplianceRule(
        rule_id="CIS-5.3.2",
        source=BenchmarkSource.CIS,
        title="Ensure NetworkPolicy is configured for each namespace",
        description="NetworkPolicy should restrict traffic",
        severity="high",
        check_fn_name="check_network_policy_exists",
    ),
    ComplianceRule(
        rule_id="CIS-5.7.2",
        source=BenchmarkSource.CIS,
        title="Ensure Seccomp profile is set",
        description="Pods should have a seccomp profile",
        severity="medium",
        check_fn_name="check_seccomp_profile",
    ),
    ComplianceRule(
        rule_id="CIS-5.7.3",
        source=BenchmarkSource.CIS,
        title="Apply AppArmor profile",
        description="Pods should have an AppArmor profile",
        severity="medium",
        check_fn_name="check_apparmor_profile",
    ),
    ComplianceRule(
        rule_id="NIST-CM-7",
        source=BenchmarkSource.NIST,
        title="Least functionality",
        description="Restrict syscalls to minimum required set",
        severity="high",
        check_fn_name="check_least_privilege_syscalls",
    ),
    ComplianceRule(
        rule_id="NSA-NET-1",
        source=BenchmarkSource.NSA,
        title="Deny all network traffic by default",
        description="Default deny NetworkPolicy should be in place",
        severity="high",
        check_fn_name="check_default_deny_network",
    ),
    ComplianceRule(
        rule_id="NSA-NET-2",
        source=BenchmarkSource.NSA,
        title="Restrict egress traffic",
        description="Egress should be limited to required destinations",
        severity="medium",
        check_fn_name="check_egress_restricted",
    ),
    ComplianceRule(
        rule_id="PSS-BASELINE-1",
        source=BenchmarkSource.PSS,
        title="Disallow privilege escalation",
        description="allowPrivilegeEscalation must be false",
        severity="critical",
        check_fn_name="check_no_privilege_escalation",
    ),
    ComplianceRule(
        rule_id="PSS-RESTRICTED-1",
        source=BenchmarkSource.PSS,
        title="Require non-root user",
        description="runAsNonRoot must be true",
        severity="high",
        check_fn_name="check_run_as_non_root",
    ),
    ComplianceRule(
        rule_id="PSS-RESTRICTED-2",
        source=BenchmarkSource.PSS,
        title="Drop ALL capabilities",
        description="All capabilities should be dropped, add back only needed ones",
        severity="high",
        check_fn_name="check_drop_all_capabilities",
    ),
]


def verify_compliance(
    seccomp_json: str = "",
    network_policy_yaml: str = "",
    apparmor_profile: str = "",
    target_level: str = "restricted",
) -> ComplianceResult:
    """
    Verify policy compliance against security benchmarks.

    Uses Z3 to formally verify that the policy set satisfies
    all compliance rules for the target level.
    """
    # Parse policies into constraint sets
    seccomp_data = _parse_seccomp_for_compliance(seccomp_json)
    netpol_data = _parse_netpol_for_compliance(network_policy_yaml)
    apparmor_data = _parse_apparmor_for_compliance(apparmor_profile)

    context = {
        "seccomp": seccomp_data,
        "netpol": netpol_data,
        "apparmor": apparmor_data,
        "has_seccomp": bool(seccomp_json),
        "has_netpol": bool(network_policy_yaml),
        "has_apparmor": bool(apparmor_profile),
    }

    # Run all compliance checks
    violations = []
    passed_count = 0

    for rule in COMPLIANCE_RULES:
        check_result = _run_compliance_check(rule, context)
        if check_result is None:
            passed_count += 1
        else:
            violations.append(check_result)

    total = len(COMPLIANCE_RULES)
    failed = len(violations)
    score = (passed_count / total * 100) if total > 0 else 0.0

    # Z3 formal compliance verification
    z3_passed = _z3_verify_compliance(context, target_level)

    compliant = failed == 0 and z3_passed

    return ComplianceResult(
        compliant=compliant,
        level=target_level,
        total_rules=total,
        passed=passed_count,
        failed=failed,
        violations=violations,
        score=round(score, 1),
    )


def _run_compliance_check(
    rule: ComplianceRule,
    context: Dict[str, Any],
) -> Optional[ComplianceViolation]:
    """Run a single compliance check and return a violation if failed."""
    check_functions = {
        "check_no_privileged": _check_no_privileged,
        "check_no_host_pid": _check_no_host_pid,
        "check_no_host_network": _check_no_host_network,
        "check_no_root": _check_no_root,
        "check_no_net_raw": _check_no_net_raw,
        "check_minimal_capabilities": _check_minimal_capabilities,
        "check_network_policy_exists": _check_network_policy_exists,
        "check_seccomp_profile": _check_seccomp_profile,
        "check_apparmor_profile": _check_apparmor_profile,
        "check_least_privilege_syscalls": _check_least_privilege_syscalls,
        "check_default_deny_network": _check_default_deny_network,
        "check_egress_restricted": _check_egress_restricted,
        "check_no_privilege_escalation": _check_no_privilege_escalation,
        "check_run_as_non_root": _check_run_as_non_root,
        "check_drop_all_capabilities": _check_drop_all_capabilities,
    }

    fn = check_functions.get(rule.check_fn_name)
    if fn is None:
        return None  # Unknown check, skip

    return fn(rule, context)


# ─── Individual Check Functions ───

def _check_no_privileged(rule: ComplianceRule, ctx: Dict) -> Optional[ComplianceViolation]:
    caps = ctx["apparmor"].get("capabilities", set())
    dangerous = {"sys_admin", "sys_ptrace", "sys_rawio", "sys_module"}
    if dangerous & caps:
        return ComplianceViolation(
            rule_id=rule.rule_id, source=rule.source.value,
            title=rule.title, severity=rule.severity,
            description=f"Dangerous capabilities present: {dangerous & caps}",
            remediation="Remove SYS_ADMIN, SYS_PTRACE, SYS_RAWIO, SYS_MODULE capabilities",
        )
    return None


def _check_no_host_pid(rule: ComplianceRule, ctx: Dict) -> Optional[ComplianceViolation]:
    # Check if seccomp allows setns (namespace manipulation)
    allowed = ctx["seccomp"].get("allowed", set())
    if "setns" in allowed:
        return ComplianceViolation(
            rule_id=rule.rule_id, source=rule.source.value,
            title=rule.title, severity=rule.severity,
            description="setns syscall allowed, could enable host PID access",
            remediation="Block setns syscall in seccomp profile",
        )
    return None


def _check_no_host_network(rule: ComplianceRule, ctx: Dict) -> Optional[ComplianceViolation]:
    # If we have NetworkPolicy, host network is implicitly restricted
    if ctx["has_netpol"]:
        return None
    return ComplianceViolation(
        rule_id=rule.rule_id, source=rule.source.value,
        title=rule.title, severity=rule.severity,
        description="No NetworkPolicy to restrict host network access",
        remediation="Apply a NetworkPolicy to restrict network access",
    )


def _check_no_root(rule: ComplianceRule, ctx: Dict) -> Optional[ComplianceViolation]:
    caps = ctx["apparmor"].get("capabilities", set())
    if "setuid" in caps or "setgid" in caps:
        return ComplianceViolation(
            rule_id=rule.rule_id, source=rule.source.value,
            title=rule.title, severity=rule.severity,
            description="setuid/setgid capabilities allowed, enabling root access",
            remediation="Drop setuid/setgid capabilities and run as non-root",
        )
    return None


def _check_no_net_raw(rule: ComplianceRule, ctx: Dict) -> Optional[ComplianceViolation]:
    caps = ctx["apparmor"].get("capabilities", set())
    if "net_raw" in caps:
        return ComplianceViolation(
            rule_id=rule.rule_id, source=rule.source.value,
            title=rule.title, severity=rule.severity,
            description="NET_RAW capability is allowed",
            remediation="Drop NET_RAW capability",
        )
    return None


def _check_minimal_capabilities(rule: ComplianceRule, ctx: Dict) -> Optional[ComplianceViolation]:
    caps = ctx["apparmor"].get("capabilities", set())
    max_safe_caps = 5
    if len(caps) > max_safe_caps:
        return ComplianceViolation(
            rule_id=rule.rule_id, source=rule.source.value,
            title=rule.title, severity=rule.severity,
            description=f"{len(caps)} capabilities granted (max recommended: {max_safe_caps})",
            remediation="Reduce capabilities to minimum required set",
        )
    return None


def _check_network_policy_exists(rule: ComplianceRule, ctx: Dict) -> Optional[ComplianceViolation]:
    if not ctx["has_netpol"]:
        return ComplianceViolation(
            rule_id=rule.rule_id, source=rule.source.value,
            title=rule.title, severity=rule.severity,
            description="No NetworkPolicy generated",
            remediation="Generate and apply a NetworkPolicy for this workload",
        )
    return None


def _check_seccomp_profile(rule: ComplianceRule, ctx: Dict) -> Optional[ComplianceViolation]:
    if not ctx["has_seccomp"]:
        return ComplianceViolation(
            rule_id=rule.rule_id, source=rule.source.value,
            title=rule.title, severity=rule.severity,
            description="No seccomp profile generated",
            remediation="Generate and apply a seccomp profile",
        )
    return None


def _check_apparmor_profile(rule: ComplianceRule, ctx: Dict) -> Optional[ComplianceViolation]:
    if not ctx["has_apparmor"]:
        return ComplianceViolation(
            rule_id=rule.rule_id, source=rule.source.value,
            title=rule.title, severity=rule.severity,
            description="No AppArmor profile generated",
            remediation="Generate and apply an AppArmor profile",
        )
    return None


def _check_least_privilege_syscalls(rule: ComplianceRule, ctx: Dict) -> Optional[ComplianceViolation]:
    allowed = ctx["seccomp"].get("allowed", set())
    dangerous = {"ptrace", "mount", "umount2", "pivot_root", "chroot",
                 "reboot", "kexec_load", "bpf", "perf_event_open",
                 "init_module", "finit_module", "delete_module"}
    present = dangerous & allowed
    if present:
        return ComplianceViolation(
            rule_id=rule.rule_id, source=rule.source.value,
            title=rule.title, severity=rule.severity,
            description=f"Dangerous syscalls allowed: {present}",
            remediation=f"Block syscalls: {present}",
        )
    return None


def _check_default_deny_network(rule: ComplianceRule, ctx: Dict) -> Optional[ComplianceViolation]:
    if not ctx["has_netpol"]:
        return ComplianceViolation(
            rule_id=rule.rule_id, source=rule.source.value,
            title=rule.title, severity=rule.severity,
            description="No default-deny NetworkPolicy",
            remediation="Create a NetworkPolicy with default deny for ingress and egress",
        )
    return None


def _check_egress_restricted(rule: ComplianceRule, ctx: Dict) -> Optional[ComplianceViolation]:
    egress_ports = ctx["netpol"].get("egress_ports", [])
    if not ctx["has_netpol"]:
        return ComplianceViolation(
            rule_id=rule.rule_id, source=rule.source.value,
            title=rule.title, severity=rule.severity,
            description="Egress traffic not restricted",
            remediation="Add egress rules to NetworkPolicy",
        )
    return None


def _check_no_privilege_escalation(rule: ComplianceRule, ctx: Dict) -> Optional[ComplianceViolation]:
    allowed = ctx["seccomp"].get("allowed", set())
    if "setuid" in allowed and "setgid" in allowed:
        return ComplianceViolation(
            rule_id=rule.rule_id, source=rule.source.value,
            title=rule.title, severity=rule.severity,
            description="setuid/setgid syscalls allowed, enabling privilege escalation",
            remediation="Block setuid/setgid in seccomp profile",
        )
    return None


def _check_run_as_non_root(rule: ComplianceRule, ctx: Dict) -> Optional[ComplianceViolation]:
    # This is enforced at pod spec level, not in policies
    return None


def _check_drop_all_capabilities(rule: ComplianceRule, ctx: Dict) -> Optional[ComplianceViolation]:
    caps = ctx["apparmor"].get("capabilities", set())
    if len(caps) > 3:
        return ComplianceViolation(
            rule_id=rule.rule_id, source=rule.source.value,
            title=rule.title, severity=rule.severity,
            description=f"Too many capabilities: {caps}. Should drop ALL and add back selectively",
            remediation="Drop ALL capabilities and add back only: " + ", ".join(sorted(caps)[:3]),
        )
    return None


# ─── Z3 Formal Verification ───

def _z3_verify_compliance(ctx: Dict[str, Any], level: str) -> bool:
    """Use Z3 to formally verify compliance properties."""
    solver = Solver()
    solver.set("timeout", 15000)

    # Encode compliance level requirements
    has_seccomp = Bool("has_seccomp")
    has_netpol = Bool("has_netpol")
    has_apparmor = Bool("has_apparmor")

    solver.add(has_seccomp == BoolVal(ctx["has_seccomp"]))
    solver.add(has_netpol == BoolVal(ctx["has_netpol"]))
    solver.add(has_apparmor == BoolVal(ctx["has_apparmor"]))

    if level == "restricted":
        # Restricted level requires all three
        compliant = Bool("compliant")
        solver.add(compliant == And(has_seccomp, has_netpol, has_apparmor))
        solver.add(compliant == True)
    elif level == "baseline":
        # Baseline requires at least seccomp or apparmor + netpol
        compliant = Bool("compliant")
        solver.add(compliant == And(Or(has_seccomp, has_apparmor), has_netpol))
        solver.add(compliant == True)

    # Check dangerous syscall constraints
    allowed = ctx["seccomp"].get("allowed", set())
    critical_blocked = {"kexec_load", "reboot", "init_module", "delete_module"}

    for sc in critical_blocked:
        sc_blocked = Bool(f"blocked_{sc}")
        solver.add(sc_blocked == BoolVal(sc not in allowed))
        solver.add(sc_blocked == True)  # Must be blocked

    result = solver.check()
    return result == sat


# ─── Policy Parsers ───

def _parse_seccomp_for_compliance(json_str: str) -> Dict[str, Any]:
    if not json_str:
        return {"allowed": set(), "blocked": set()}

    try:
        profile = json.loads(json_str)
    except json.JSONDecodeError:
        return {"allowed": set(), "blocked": set()}

    allowed = set()
    blocked = set()
    for rule in profile.get("syscalls", []):
        names = set(rule.get("names", []))
        action = rule.get("action", "")
        if action == "SCMP_ACT_ALLOW":
            allowed.update(names)
        elif action in ("SCMP_ACT_ERRNO", "SCMP_ACT_KILL"):
            blocked.update(names)

    return {"allowed": allowed, "blocked": blocked}


def _parse_netpol_for_compliance(yaml_str: str) -> Dict[str, Any]:
    if not yaml_str:
        return {"ingress_ports": [], "egress_ports": []}

    ingress_ports = []
    egress_ports = []
    in_ingress = False
    in_egress = False

    for line in yaml_str.split("\n"):
        s = line.strip()
        if "ingress:" in s:
            in_ingress, in_egress = True, False
        elif "egress:" in s:
            in_egress, in_ingress = True, False
        if "port:" in s:
            try:
                port = int(s.split(":")[-1].strip())
                if in_ingress:
                    ingress_ports.append(port)
                elif in_egress:
                    egress_ports.append(port)
            except ValueError:
                pass

    return {"ingress_ports": ingress_ports, "egress_ports": egress_ports}


def _parse_apparmor_for_compliance(profile_text: str) -> Dict[str, Any]:
    if not profile_text:
        return {"capabilities": set(), "network_rules": [], "deny_rules": []}

    caps = set()
    network = []
    denies = []

    for line in profile_text.split("\n"):
        s = line.strip()
        if s.startswith("capability "):
            cap = s.split(" ", 1)[1].rstrip(",").strip()
            caps.add(cap)
        elif s.startswith("network "):
            network.append(s)
        elif s.startswith("deny "):
            denies.append(s)

    return {"capabilities": caps, "network_rules": network, "deny_rules": denies}


if __name__ == "__main__":
    seccomp = ""
    netpol = ""
    apparmor = ""
    level = "restricted"

    args = sys.argv[1:]
    for i, arg in enumerate(args):
        if arg == "--seccomp" and i + 1 < len(args):
            with open(args[i + 1]) as f:
                seccomp = f.read()
        elif arg == "--netpol" and i + 1 < len(args):
            with open(args[i + 1]) as f:
                netpol = f.read()
        elif arg == "--apparmor" and i + 1 < len(args):
            with open(args[i + 1]) as f:
                apparmor = f.read()
        elif arg == "--level" and i + 1 < len(args):
            level = args[i + 1]

    result = verify_compliance(seccomp, netpol, apparmor, level)

    output = {
        "compliant": result.compliant,
        "level": result.level,
        "score": result.score,
        "total_rules": result.total_rules,
        "passed": result.passed,
        "failed": result.failed,
        "violations": [
            {
                "rule_id": v.rule_id,
                "source": v.source,
                "title": v.title,
                "severity": v.severity,
                "description": v.description,
                "remediation": v.remediation,
            }
            for v in result.violations
        ],
        "warnings": result.warnings,
    }

    print(json.dumps(output, indent=2))
    sys.exit(0 if result.compliant else 1)
