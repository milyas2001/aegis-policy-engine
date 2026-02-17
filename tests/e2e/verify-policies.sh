#!/usr/bin/env bash
# AEGIS E2E Policy Verification Script
# Validates that AEGIS correctly profiles a workload and generates valid policies

set -euo pipefail

NAMESPACE="${NAMESPACE:-aegis-test}"
PROFILE_NAME="${PROFILE_NAME:-test-nginx-profile}"
TIMEOUT="${TIMEOUT:-300}"

echo "=== AEGIS E2E Policy Verification ==="
echo "Namespace: ${NAMESPACE}"
echo "Profile:   ${PROFILE_NAME}"
echo "Timeout:   ${TIMEOUT}s"
echo ""

# ── Wait for BehaviorProfile completion ──────────────────────────────
echo "[1/6] Waiting for BehaviorProfile to complete..."
elapsed=0
while [ $elapsed -lt $TIMEOUT ]; do
    phase=$(kubectl get behaviorprofile "${PROFILE_NAME}" -n "${NAMESPACE}" -o jsonpath='{.status.phase}' 2>/dev/null || echo "NotFound")

    case "${phase}" in
        "Complete")
            echo "  BehaviorProfile completed successfully."
            break
            ;;
        "Failed")
            echo "  ERROR: BehaviorProfile failed."
            kubectl describe behaviorprofile "${PROFILE_NAME}" -n "${NAMESPACE}"
            exit 1
            ;;
        *)
            echo "  Phase: ${phase} (${elapsed}s elapsed)"
            sleep 5
            elapsed=$((elapsed + 5))
            ;;
    esac
done

if [ $elapsed -ge $TIMEOUT ]; then
    echo "  ERROR: Timed out waiting for BehaviorProfile completion."
    exit 1
fi

# ── Validate profile data ───────────────────────────────────────────
echo ""
echo "[2/6] Validating profile data..."
risk_score=$(kubectl get behaviorprofile "${PROFILE_NAME}" -n "${NAMESPACE}" -o jsonpath='{.status.riskScore}')
syscall_count=$(kubectl get behaviorprofile "${PROFILE_NAME}" -n "${NAMESPACE}" -o jsonpath='{.status.observedSyscalls}')

echo "  Risk Score:       ${risk_score}"
echo "  Unique Syscalls:  ${syscall_count}"

if [ "${syscall_count}" -eq 0 ]; then
    echo "  WARNING: No syscalls observed. eBPF may not be available."
fi

# ── Check SecurityPolicy creation ────────────────────────────────────
echo ""
echo "[3/6] Checking SecurityPolicy creation..."
sp_count=$(kubectl get securitypolicies -n "${NAMESPACE}" --no-headers 2>/dev/null | wc -l)
echo "  SecurityPolicies found: ${sp_count}"

if [ "${sp_count}" -eq 0 ]; then
    echo "  WARNING: No SecurityPolicies created. Auto-synthesis may be disabled."
fi

# List all security policies
kubectl get securitypolicies -n "${NAMESPACE}" -o wide 2>/dev/null || true

# ── Validate generated policies ──────────────────────────────────────
echo ""
echo "[4/6] Validating generated policies..."

# Check if NetworkPolicy was created
np_count=$(kubectl get networkpolicy -n "${NAMESPACE}" -l app.kubernetes.io/managed-by=aegis --no-headers 2>/dev/null | wc -l)
echo "  NetworkPolicies (AEGIS-managed): ${np_count}"

# ── Verification results ─────────────────────────────────────────────
echo ""
echo "[5/6] Checking verification results..."
for sp in $(kubectl get securitypolicies -n "${NAMESPACE}" -o jsonpath='{.items[*].metadata.name}' 2>/dev/null); do
    verified=$(kubectl get securitypolicy "${sp}" -n "${NAMESPACE}" -o jsonpath='{.status.verified}')
    phase=$(kubectl get securitypolicy "${sp}" -n "${NAMESPACE}" -o jsonpath='{.status.phase}')
    echo "  ${sp}: phase=${phase} verified=${verified}"
done

# ── Summary ──────────────────────────────────────────────────────────
echo ""
echo "[6/6] E2E Test Summary"
echo "  +--------------------------+--------+"
echo "  | Check                    | Status |"
echo "  +--------------------------+--------+"

check_pass() {
    local name=$1
    local condition=$2
    if [ "${condition}" = "true" ]; then
        printf "  | %-24s | PASS   |\n" "${name}"
    else
        printf "  | %-24s | FAIL   |\n" "${name}"
    fi
}

check_pass "Profile Created" "$([ "${phase}" = "Complete" ] && echo true || echo false)"
check_pass "Syscalls Observed" "$([ "${syscall_count:-0}" -gt 0 ] && echo true || echo false)"
check_pass "Policies Generated" "$([ "${sp_count:-0}" -gt 0 ] && echo true || echo false)"
check_pass "NetworkPolicy Applied" "$([ "${np_count:-0}" -gt 0 ] && echo true || echo false)"

echo "  +--------------------------+--------+"
echo ""
echo "=== E2E Verification Complete ==="
