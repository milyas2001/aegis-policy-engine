"""
AEGIS Z3 Bridge - SMT Solver Integration for Policy Verification

Provides the core Z3 constraint encoding for Kubernetes security policies.
Encodes security policies (seccomp, NetworkPolicy, AppArmor) as logical
formulas and checks satisfiability for liveness, consistency, and compliance.
"""

import json
import sys
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Set, Tuple

try:
    from z3 import (
        And,
        Bool,
        BoolSort,
        Implies,
        Int,
        IntSort,
        Not,
        Or,
        Solver,
        String,
        StringSort,
        sat,
        unsat,
        unknown,
    )
except ImportError:
    print("Warning: z3-solver not installed. Install with: pip install z3-solver", file=sys.stderr)
    sys.exit(1)


class VerificationStatus(Enum):
    PASSED = "passed"
    FAILED = "failed"
    UNKNOWN = "unknown"
    ERROR = "error"


@dataclass
class VerificationResult:
    """Result of a verification check."""
    status: VerificationStatus
    property_name: str
    description: str
    errors: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
    model: Optional[str] = None  # counterexample if failed
    duration_ms: float = 0.0


@dataclass
class PolicyModel:
    """Z3-encoded representation of a security policy set."""
    # Syscall constraints
    allowed_syscalls: Set[str] = field(default_factory=set)
    blocked_syscalls: Set[str] = field(default_factory=set)

    # Network constraints
    allowed_egress_ports: Set[int] = field(default_factory=set)
    allowed_ingress_ports: Set[int] = field(default_factory=set)
    allowed_egress_cidrs: Set[str] = field(default_factory=set)
    blocked_egress_cidrs: Set[str] = field(default_factory=set)

    # File constraints
    readable_paths: Set[str] = field(default_factory=set)
    writable_paths: Set[str] = field(default_factory=set)
    executable_paths: Set[str] = field(default_factory=set)
    denied_paths: Set[str] = field(default_factory=set)

    # Capabilities
    allowed_capabilities: Set[str] = field(default_factory=set)

    # Metadata
    pod_name: str = ""
    namespace: str = ""
    enforcement_mode: str = "enforce"


class Z3PolicyEncoder:
    """Encodes security policies as Z3 constraints for formal verification."""

    def __init__(self):
        self.solver = Solver()
        self.solver.set("timeout", 30000)  # 30-second timeout

    def encode_seccomp(self, profile_json: str) -> PolicyModel:
        """Parse a seccomp profile JSON and extract constraints."""
        model = PolicyModel()

        try:
            profile = json.loads(profile_json)
        except json.JSONDecodeError:
            return model

        default_action = profile.get("defaultAction", "SCMP_ACT_ERRNO")

        for rule in profile.get("syscalls", []):
            names = rule.get("names", [])
            action = rule.get("action", default_action)

            if action in ("SCMP_ACT_ALLOW",):
                model.allowed_syscalls.update(names)
            elif action in ("SCMP_ACT_ERRNO", "SCMP_ACT_KILL", "SCMP_ACT_KILL_PROCESS"):
                model.blocked_syscalls.update(names)

        return model

    def encode_network_policy(self, policy_yaml: str) -> PolicyModel:
        """Parse a NetworkPolicy and extract network constraints."""
        model = PolicyModel()

        # Simple YAML parsing for the fields we care about
        # In production, use a proper YAML parser
        lines = policy_yaml.split("\n")
        in_egress = False
        in_ingress = False

        for line in lines:
            stripped = line.strip()

            if "- port:" in stripped or "port:" in stripped:
                try:
                    port = int(stripped.split(":")[-1].strip())
                    if in_egress:
                        model.allowed_egress_ports.add(port)
                    elif in_ingress:
                        model.allowed_ingress_ports.add(port)
                except ValueError:
                    pass

            if "cidr:" in stripped:
                cidr = stripped.split(":")[-1].strip().strip('"')
                if in_egress:
                    model.allowed_egress_cidrs.add(cidr)

            if "egress:" in stripped:
                in_egress = True
                in_ingress = False
            elif "ingress:" in stripped:
                in_ingress = True
                in_egress = False

        return model

    def encode_apparmor(self, profile_text: str) -> PolicyModel:
        """Parse an AppArmor profile and extract file/network constraints."""
        model = PolicyModel()

        for line in profile_text.split("\n"):
            stripped = line.strip()

            # Skip comments and empty lines
            if not stripped or stripped.startswith("#") or stripped.startswith("//"):
                continue

            # File rules: path permissions,
            if stripped.startswith("/") or stripped.startswith("deny /"):
                is_deny = stripped.startswith("deny")
                if is_deny:
                    stripped = stripped[5:].strip()

                parts = stripped.rstrip(",").rsplit(" ", 1)
                if len(parts) == 2:
                    path, perms = parts[0].strip(), parts[1].strip()

                    if is_deny:
                        model.denied_paths.add(path)
                    else:
                        if "r" in perms:
                            model.readable_paths.add(path)
                        if "w" in perms:
                            model.writable_paths.add(path)
                        if "x" in perms or "ix" in perms or "rix" in perms:
                            model.executable_paths.add(path)

            # Capability rules
            if stripped.startswith("capability "):
                cap = stripped.split(" ", 1)[1].rstrip(",").strip()
                model.allowed_capabilities.add(cap)

            # Network rules
            if stripped.startswith("network "):
                parts = stripped.split()
                if len(parts) >= 3 and parts[1] in ("inet", "inet6"):
                    # Network access is allowed
                    pass

        return model

    def merge_models(self, *models: PolicyModel) -> PolicyModel:
        """Merge multiple policy models into a unified constraint set."""
        merged = PolicyModel()

        for m in models:
            merged.allowed_syscalls.update(m.allowed_syscalls)
            merged.blocked_syscalls.update(m.blocked_syscalls)
            merged.allowed_egress_ports.update(m.allowed_egress_ports)
            merged.allowed_ingress_ports.update(m.allowed_ingress_ports)
            merged.allowed_egress_cidrs.update(m.allowed_egress_cidrs)
            merged.blocked_egress_cidrs.update(m.blocked_egress_cidrs)
            merged.readable_paths.update(m.readable_paths)
            merged.writable_paths.update(m.writable_paths)
            merged.executable_paths.update(m.executable_paths)
            merged.denied_paths.update(m.denied_paths)
            merged.allowed_capabilities.update(m.allowed_capabilities)

        return merged

    def build_z3_constraints(self, model: PolicyModel) -> List:
        """Build Z3 constraint formulas from a policy model."""
        constraints = []

        # Create Z3 variables for each syscall
        syscall_vars = {}
        all_syscalls = model.allowed_syscalls | model.blocked_syscalls
        for sc in all_syscalls:
            syscall_vars[sc] = Bool(f"syscall_{sc}")

        # Constraint: allowed syscalls must be satisfiable
        for sc in model.allowed_syscalls:
            if sc in syscall_vars:
                constraints.append(syscall_vars[sc] == True)

        # Constraint: blocked syscalls must not be allowed
        for sc in model.blocked_syscalls:
            if sc in syscall_vars:
                constraints.append(syscall_vars[sc] == False)

        # Create Z3 variables for ports
        for port in model.allowed_egress_ports:
            port_var = Bool(f"egress_port_{port}")
            constraints.append(port_var == True)

        for port in model.allowed_ingress_ports:
            port_var = Bool(f"ingress_port_{port}")
            constraints.append(port_var == True)

        # File path constraints
        for path in model.readable_paths:
            path_var = Bool(f"file_read_{_sanitize_path(path)}")
            constraints.append(path_var == True)

        for path in model.writable_paths:
            path_var = Bool(f"file_write_{_sanitize_path(path)}")
            constraints.append(path_var == True)

        for path in model.denied_paths:
            # Denied paths must not be readable or writable
            read_var = Bool(f"file_read_{_sanitize_path(path)}")
            write_var = Bool(f"file_write_{_sanitize_path(path)}")
            constraints.append(Not(read_var))
            constraints.append(Not(write_var))

        return constraints

    def check_satisfiability(self, constraints: List) -> Tuple[VerificationStatus, Optional[str]]:
        """Check if a set of constraints is satisfiable."""
        solver = Solver()
        solver.set("timeout", 30000)

        for c in constraints:
            solver.add(c)

        result = solver.check()

        if result == sat:
            model_str = str(solver.model())
            return VerificationStatus.PASSED, model_str
        elif result == unsat:
            return VerificationStatus.FAILED, None
        else:
            return VerificationStatus.UNKNOWN, None


def _sanitize_path(path: str) -> str:
    """Sanitize a file path for use as a Z3 variable name."""
    return (
        path.replace("/", "_")
        .replace(".", "_")
        .replace("-", "_")
        .replace("*", "star")
        .strip("_")
    )


def verify_policies(
    seccomp_json: str = "",
    network_policy_yaml: str = "",
    apparmor_profile: str = "",
) -> Dict[str, Any]:
    """
    Main entry point: verify a set of policies for internal consistency.

    Returns a dict with verification results.
    """
    encoder = Z3PolicyEncoder()

    models = []
    if seccomp_json:
        models.append(encoder.encode_seccomp(seccomp_json))
    if network_policy_yaml:
        models.append(encoder.encode_network_policy(network_policy_yaml))
    if apparmor_profile:
        models.append(encoder.encode_apparmor(apparmor_profile))

    if not models:
        return {
            "status": "error",
            "message": "No policies provided for verification",
        }

    merged = encoder.merge_models(*models)
    constraints = encoder.build_z3_constraints(merged)

    status, model = encoder.check_satisfiability(constraints)

    return {
        "status": status.value,
        "satisfiable": status == VerificationStatus.PASSED,
        "model": model,
        "stats": {
            "allowed_syscalls": len(merged.allowed_syscalls),
            "blocked_syscalls": len(merged.blocked_syscalls),
            "egress_ports": len(merged.allowed_egress_ports),
            "ingress_ports": len(merged.allowed_ingress_ports),
            "readable_paths": len(merged.readable_paths),
            "writable_paths": len(merged.writable_paths),
            "denied_paths": len(merged.denied_paths),
            "total_constraints": len(constraints),
        },
    }


if __name__ == "__main__":
    # CLI usage: python z3_bridge.py <seccomp.json> [network-policy.yaml] [apparmor-profile]
    import sys

    seccomp = ""
    netpol = ""
    apparmor = ""

    if len(sys.argv) >= 2:
        with open(sys.argv[1]) as f:
            seccomp = f.read()
    if len(sys.argv) >= 3:
        with open(sys.argv[2]) as f:
            netpol = f.read()
    if len(sys.argv) >= 4:
        with open(sys.argv[3]) as f:
            apparmor = f.read()

    result = verify_policies(seccomp, netpol, apparmor)
    print(json.dumps(result, indent=2))
