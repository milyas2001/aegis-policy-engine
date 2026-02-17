"""
AEGIS Consistency Verifier

Uses Z3 SMT solver to verify that multiple security policies do not
contradict each other. Checks that:
1. Seccomp and AppArmor don't conflict on syscall/file access
2. NetworkPolicy and CiliumNetworkPolicy don't contradict
3. No policy allows what another explicitly denies
4. Cross-policy implications are satisfied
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
class ConsistencyViolation:
    """A detected inconsistency between policies."""
    policy_a: str
    policy_b: str
    resource: str
    conflict_type: str  # "allow_deny", "redundant", "missing_dependency"
    description: str
    severity: str  # "error", "warning", "info"


@dataclass
class ConsistencyResult:
    """Result of consistency verification."""
    consistent: bool
    total_checks: int
    violations: List[ConsistencyViolation] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
    redundancies: List[str] = field(default_factory=list)


def verify_consistency(
    seccomp_json: str = "",
    network_policy_yaml: str = "",
    cilium_policy_yaml: str = "",
    apparmor_profile: str = "",
    tetragon_yaml: str = "",
) -> ConsistencyResult:
    """
    Verify mutual consistency across all policy types.

    Checks:
    1. No allow/deny conflicts between seccomp and AppArmor
    2. NetworkPolicy and CiliumNetworkPolicy are compatible
    3. Tetragon enforcement doesn't conflict with other policies
    4. Cross-policy dependencies are met
    """
    result = ConsistencyResult(consistent=True, total_checks=0)

    # Parse all policies
    seccomp_allowed, seccomp_blocked = _parse_seccomp(seccomp_json)
    apparmor_allowed, apparmor_denied = _parse_apparmor_access(apparmor_profile)
    netpol_ingress, netpol_egress = _parse_network_policy(network_policy_yaml)
    cilium_ingress, cilium_egress = _parse_cilium_policy(cilium_policy_yaml)
    tetragon_blocked = _parse_tetragon_blocked(tetragon_yaml)

    # ─── Check 1: Seccomp vs AppArmor syscall consistency ───

    # If seccomp blocks a syscall needed for AppArmor-allowed file access
    file_syscalls = {"read", "write", "open", "openat", "close", "stat",
                     "fstat", "lstat", "access", "faccessat"}

    if apparmor_allowed and seccomp_blocked:
        result.total_checks += 1
        blocked_file_syscalls = file_syscalls & seccomp_blocked

        if blocked_file_syscalls and apparmor_allowed:
            for sc in blocked_file_syscalls:
                result.violations.append(ConsistencyViolation(
                    policy_a="seccomp",
                    policy_b="apparmor",
                    resource=sc,
                    conflict_type="allow_deny",
                    description=(
                        f"Seccomp blocks syscall '{sc}' but AppArmor allows "
                        f"file access that requires it"
                    ),
                    severity="error",
                ))
                result.consistent = False

    # If AppArmor allows network but seccomp blocks socket
    net_syscalls = {"socket", "connect", "bind", "listen", "accept",
                    "sendto", "recvfrom", "sendmsg", "recvmsg"}

    if apparmor_profile and "network" in apparmor_profile:
        result.total_checks += 1
        blocked_net_syscalls = net_syscalls & seccomp_blocked

        if blocked_net_syscalls:
            for sc in blocked_net_syscalls:
                result.violations.append(ConsistencyViolation(
                    policy_a="seccomp",
                    policy_b="apparmor",
                    resource=sc,
                    conflict_type="allow_deny",
                    description=(
                        f"Seccomp blocks '{sc}' but AppArmor allows network access"
                    ),
                    severity="error",
                ))
                result.consistent = False

    # ─── Check 2: NetworkPolicy vs CiliumNetworkPolicy ───

    if netpol_ingress and cilium_ingress:
        result.total_checks += 1

        # Check for port mismatches
        netpol_ports = set(netpol_ingress)
        cilium_ports = set(cilium_ingress)

        only_in_netpol = netpol_ports - cilium_ports
        only_in_cilium = cilium_ports - netpol_ports

        if only_in_netpol:
            result.violations.append(ConsistencyViolation(
                policy_a="NetworkPolicy",
                policy_b="CiliumNetworkPolicy",
                resource=f"ports:{only_in_netpol}",
                conflict_type="missing_dependency",
                description=(
                    f"NetworkPolicy allows ingress ports {only_in_netpol} "
                    f"but CiliumNetworkPolicy does not"
                ),
                severity="warning",
            ))

        if only_in_cilium:
            result.warnings.append(
                f"CiliumNetworkPolicy allows ports {only_in_cilium} "
                f"not in base NetworkPolicy"
            )

    if netpol_egress and cilium_egress:
        result.total_checks += 1
        netpol_eports = set(netpol_egress)
        cilium_eports = set(cilium_egress)

        only_in_netpol = netpol_eports - cilium_eports
        if only_in_netpol:
            result.warnings.append(
                f"Egress ports {only_in_netpol} in NetworkPolicy but not CiliumNetworkPolicy"
            )

    # ─── Check 3: Tetragon vs seccomp conflicts ───

    if tetragon_blocked and seccomp_allowed:
        result.total_checks += 1

        # Tetragon blocks something seccomp allows
        conflicts = tetragon_blocked & seccomp_allowed
        if conflicts:
            for item in conflicts:
                result.violations.append(ConsistencyViolation(
                    policy_a="tetragon",
                    policy_b="seccomp",
                    resource=item,
                    conflict_type="allow_deny",
                    description=(
                        f"Tetragon blocks '{item}' but seccomp allows it"
                    ),
                    severity="warning",
                ))

    # ─── Check 4: Seccomp internal consistency ───

    if seccomp_allowed and seccomp_blocked:
        result.total_checks += 1
        internal_conflict = seccomp_allowed & seccomp_blocked

        if internal_conflict:
            for sc in internal_conflict:
                result.violations.append(ConsistencyViolation(
                    policy_a="seccomp",
                    policy_b="seccomp",
                    resource=sc,
                    conflict_type="allow_deny",
                    description=(
                        f"Seccomp both allows and blocks syscall '{sc}'"
                    ),
                    severity="error",
                ))
                result.consistent = False

    # ─── Check 5: AppArmor internal consistency ───

    if apparmor_allowed and apparmor_denied:
        result.total_checks += 1
        path_conflicts = apparmor_allowed & apparmor_denied

        if path_conflicts:
            for path in path_conflicts:
                result.violations.append(ConsistencyViolation(
                    policy_a="apparmor",
                    policy_b="apparmor",
                    resource=path,
                    conflict_type="allow_deny",
                    description=(
                        f"AppArmor both allows and denies path '{path}'"
                    ),
                    severity="error",
                ))
                result.consistent = False

    # ─── Z3 formal verification of merged constraints ───

    result.total_checks += 1
    z3_result = _z3_verify_consistency(
        seccomp_allowed, seccomp_blocked,
        apparmor_allowed, apparmor_denied,
        netpol_ingress, netpol_egress,
    )

    if not z3_result:
        result.consistent = False
        result.violations.append(ConsistencyViolation(
            policy_a="combined",
            policy_b="combined",
            resource="all",
            conflict_type="unsatisfiable",
            description="Z3 solver found the combined policy set is unsatisfiable",
            severity="error",
        ))

    # Check for redundancies
    _check_redundancies(result, seccomp_allowed, seccomp_blocked,
                        apparmor_allowed, netpol_ingress)

    return result


def _z3_verify_consistency(
    seccomp_allowed: Set[str],
    seccomp_blocked: Set[str],
    apparmor_allowed: Set[str],
    apparmor_denied: Set[str],
    netpol_ingress: List[int],
    netpol_egress: List[int],
) -> bool:
    """Use Z3 to formally verify policy set consistency."""
    solver = Solver()
    solver.set("timeout", 15000)

    # Encode seccomp constraints
    for sc in seccomp_allowed:
        var = Bool(f"sc_allow_{sc}")
        solver.add(var == True)

    for sc in seccomp_blocked:
        var = Bool(f"sc_block_{sc}")
        solver.add(var == True)

        # A syscall cannot be both allowed and blocked
        allow_var = Bool(f"sc_allow_{sc}")
        solver.add(Not(And(allow_var, var)))

    # Encode AppArmor constraints
    for path in apparmor_allowed:
        safe = path.replace("/", "_").replace(".", "_").replace("*", "star")
        var = Bool(f"aa_allow_{safe}")
        solver.add(var == True)

    for path in apparmor_denied:
        safe = path.replace("/", "_").replace(".", "_").replace("*", "star")
        var = Bool(f"aa_deny_{safe}")
        solver.add(var == True)

        allow_var = Bool(f"aa_allow_{safe}")
        solver.add(Not(And(allow_var, var)))

    # Encode cross-policy implications
    # If AppArmor allows file access, seccomp must allow file syscalls
    if apparmor_allowed:
        for sc in ["openat", "read", "write", "close"]:
            sc_var = Bool(f"sc_allow_{sc}")
            # File access implies these syscalls
            if sc not in seccomp_blocked:
                solver.add(sc_var == True)

    # Check satisfiability
    result = solver.check()
    return result == sat


def _check_redundancies(
    result: ConsistencyResult,
    seccomp_allowed: Set[str],
    seccomp_blocked: Set[str],
    apparmor_allowed: Set[str],
    netpol_ingress: List[int],
) -> None:
    """Detect redundant rules across policies."""
    # If seccomp blocks a syscall, AppArmor deny for related files is redundant
    if "openat" in seccomp_blocked and "open" in seccomp_blocked:
        if apparmor_allowed:
            result.redundancies.append(
                "AppArmor file rules are redundant: seccomp blocks all file open syscalls"
            )

    if "socket" in seccomp_blocked:
        if netpol_ingress:
            result.redundancies.append(
                "NetworkPolicy is redundant: seccomp blocks socket syscall"
            )


def _parse_seccomp(json_str: str) -> Tuple[Set[str], Set[str]]:
    """Parse seccomp JSON into allowed/blocked sets."""
    allowed = set()
    blocked = set()

    if not json_str:
        return allowed, blocked

    try:
        profile = json.loads(json_str)
    except json.JSONDecodeError:
        return allowed, blocked

    default_action = profile.get("defaultAction", "SCMP_ACT_ERRNO")
    is_default_block = default_action in (
        "SCMP_ACT_ERRNO", "SCMP_ACT_KILL", "SCMP_ACT_KILL_PROCESS"
    )

    for rule in profile.get("syscalls", []):
        names = set(rule.get("names", []))
        action = rule.get("action", default_action)

        if action == "SCMP_ACT_ALLOW":
            allowed.update(names)
        elif action in ("SCMP_ACT_ERRNO", "SCMP_ACT_KILL", "SCMP_ACT_KILL_PROCESS"):
            blocked.update(names)

    return allowed, blocked


def _parse_apparmor_access(profile_text: str) -> Tuple[Set[str], Set[str]]:
    """Parse AppArmor profile into allowed/denied path sets."""
    allowed = set()
    denied = set()

    if not profile_text:
        return allowed, denied

    for line in profile_text.split("\n"):
        stripped = line.strip()
        if stripped.startswith("deny "):
            parts = stripped[5:].rstrip(",").rsplit(" ", 1)
            if parts:
                denied.add(parts[0].strip())
        elif stripped.startswith("/"):
            parts = stripped.rstrip(",").rsplit(" ", 1)
            if parts:
                allowed.add(parts[0].strip())

    return allowed, denied


def _parse_network_policy(yaml_str: str) -> Tuple[List[int], List[int]]:
    """Parse NetworkPolicy YAML into ingress/egress port lists."""
    ingress_ports = []
    egress_ports = []

    if not yaml_str:
        return ingress_ports, egress_ports

    in_ingress = False
    in_egress = False

    for line in yaml_str.split("\n"):
        stripped = line.strip()
        if "ingress:" in stripped:
            in_ingress = True
            in_egress = False
        elif "egress:" in stripped:
            in_egress = True
            in_ingress = False

        if "port:" in stripped:
            try:
                port = int(stripped.split(":")[-1].strip())
                if in_ingress:
                    ingress_ports.append(port)
                elif in_egress:
                    egress_ports.append(port)
            except ValueError:
                pass

    return ingress_ports, egress_ports


def _parse_cilium_policy(yaml_str: str) -> Tuple[List[int], List[int]]:
    """Parse CiliumNetworkPolicy YAML into ingress/egress port lists."""
    return _parse_network_policy(yaml_str)  # Same port extraction logic


def _parse_tetragon_blocked(yaml_str: str) -> Set[str]:
    """Parse Tetragon policy to find blocked syscalls/actions."""
    blocked = set()

    if not yaml_str:
        return blocked

    for line in yaml_str.split("\n"):
        stripped = line.strip()
        if "action: Sigkill" in stripped or "action: Signal" in stripped:
            # Find the nearest "call:" above this line
            pass
        if "call:" in stripped:
            call_name = stripped.split(":")[-1].strip().strip('"')
            if call_name.startswith("sys_"):
                blocked.add(call_name[4:])  # Remove sys_ prefix

    return blocked


if __name__ == "__main__":
    seccomp = ""
    netpol = ""
    cilium = ""
    apparmor = ""
    tetragon = ""

    args = sys.argv[1:]
    for i, arg in enumerate(args):
        if arg == "--seccomp" and i + 1 < len(args):
            with open(args[i + 1]) as f:
                seccomp = f.read()
        elif arg == "--netpol" and i + 1 < len(args):
            with open(args[i + 1]) as f:
                netpol = f.read()
        elif arg == "--cilium" and i + 1 < len(args):
            with open(args[i + 1]) as f:
                cilium = f.read()
        elif arg == "--apparmor" and i + 1 < len(args):
            with open(args[i + 1]) as f:
                apparmor = f.read()
        elif arg == "--tetragon" and i + 1 < len(args):
            with open(args[i + 1]) as f:
                tetragon = f.read()

    result = verify_consistency(seccomp, netpol, cilium, apparmor, tetragon)

    output = {
        "consistent": result.consistent,
        "total_checks": result.total_checks,
        "violations": [
            {
                "policy_a": v.policy_a,
                "policy_b": v.policy_b,
                "resource": v.resource,
                "conflict_type": v.conflict_type,
                "description": v.description,
                "severity": v.severity,
            }
            for v in result.violations
        ],
        "warnings": result.warnings,
        "redundancies": result.redundancies,
    }

    print(json.dumps(output, indent=2))
    sys.exit(0 if result.consistent else 1)
