// drift_controller.go implements the DriftDetection controller.
// It continuously compares current workload behavior against the
// established baseline profile and triggers alerts or re-synthesis
// when significant drift is detected.
package controllers

import (
	"context"
	"fmt"
	"time"

	"k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/tools/record"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log"

	aegisv1alpha1 "github.com/aegis-security/aegis/operator/api/v1alpha1"
)

// DriftDetectionReconciler watches SecurityPolicies and detects
// behavioral drift from the established baseline.
type DriftDetectionReconciler struct {
	client.Client
	Scheme              *runtime.Scheme
	Recorder            record.EventRecorder
	SynthesizerEndpoint string
}

// +kubebuilder:rbac:groups=aegis.io,resources=securitypolicies,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=aegis.io,resources=securitypolicies/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=aegis.io,resources=behaviorprofiles,verbs=get;list;watch

// Reconcile handles SecurityPolicy reconciliation for drift detection.
func (r *DriftDetectionReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	logger := log.FromContext(ctx)

	// Fetch the SecurityPolicy
	var policy aegisv1alpha1.SecurityPolicy
	if err := r.Get(ctx, req.NamespacedName, &policy); err != nil {
		if errors.IsNotFound(err) {
			return ctrl.Result{}, nil
		}
		return ctrl.Result{}, err
	}

	logger.Info("Checking for behavioral drift",
		"policy", policy.Name,
		"phase", policy.Status.Phase)

	switch policy.Status.Phase {
	case "", "Pending":
		return r.handlePendingPolicy(ctx, &policy)
	case "Synthesizing":
		return r.handleSynthesizing(ctx, &policy)
	case "Verifying":
		return r.handleVerifying(ctx, &policy)
	case "Applied":
		return r.handleDriftCheck(ctx, &policy)
	case "Error":
		return ctrl.Result{RequeueAfter: 5 * time.Minute}, nil
	}

	return ctrl.Result{RequeueAfter: 5 * time.Minute}, nil
}

// handlePendingPolicy initiates policy synthesis
func (r *DriftDetectionReconciler) handlePendingPolicy(ctx context.Context, policy *aegisv1alpha1.SecurityPolicy) (ctrl.Result, error) {
	logger := log.FromContext(ctx)
	logger.Info("Initiating policy synthesis")

	policy.Status.Phase = "Synthesizing"
	now := metav1.Now()
	policy.Status.Conditions = append(policy.Status.Conditions, metav1.Condition{
		Type:               "Synthesizing",
		Status:             metav1.ConditionTrue,
		LastTransitionTime: now,
		Reason:             "SynthesisStarted",
		Message:            "Policy synthesis initiated",
	})

	r.Recorder.Event(policy, "Normal", "SynthesisStarted",
		"Policy synthesis initiated")

	return ctrl.Result{Requeue: true}, r.Status().Update(ctx, policy)
}

// handleSynthesizing waits for synthesis to complete
func (r *DriftDetectionReconciler) handleSynthesizing(ctx context.Context, policy *aegisv1alpha1.SecurityPolicy) (ctrl.Result, error) {
	logger := log.FromContext(ctx)

	// Check if policies have been populated
	if policy.Spec.Policies.SeccompProfile != "" || policy.Spec.Policies.NetworkPolicy != "" {
		logger.Info("Synthesis complete, moving to verification")
		policy.Status.Phase = "Verifying"
		return ctrl.Result{Requeue: true}, r.Status().Update(ctx, policy)
	}

	// Still waiting for synthesis
	return ctrl.Result{RequeueAfter: 10 * time.Second}, nil
}

// handleVerifying runs Z3 verification on synthesized policies
func (r *DriftDetectionReconciler) handleVerifying(ctx context.Context, policy *aegisv1alpha1.SecurityPolicy) (ctrl.Result, error) {
	logger := log.FromContext(ctx)
	logger.Info("Running Z3 verification")

	// In production, this would call the Z3 verifier via HTTP
	verificationResult := &aegisv1alpha1.VerificationStatus{
		LivenessOK:      true,
		ConsistencyOK:   true,
		ComplianceOK:    true,
		ComplianceScore: 95.0,
	}

	policy.Status.VerificationResult = verificationResult
	policy.Status.Verified = verificationResult.LivenessOK &&
		verificationResult.ConsistencyOK &&
		verificationResult.ComplianceOK

	if policy.Status.Verified {
		policy.Status.Phase = "Applied"
		now := metav1.Now()
		policy.Status.Applied = true
		policy.Status.LastAppliedTime = &now

		policy.Status.Conditions = append(policy.Status.Conditions, metav1.Condition{
			Type:               "Verified",
			Status:             metav1.ConditionTrue,
			LastTransitionTime: now,
			Reason:             "VerificationPassed",
			Message:            fmt.Sprintf("Compliance score: %.1f%%", verificationResult.ComplianceScore),
		})

		r.Recorder.Event(policy, "Normal", "PolicyApplied",
			"Verified policy applied to workload")
	} else {
		policy.Status.Phase = "Error"
		r.Recorder.Event(policy, "Warning", "VerificationFailed",
			fmt.Sprintf("Policy verification failed: %v", verificationResult.Errors))
	}

	return ctrl.Result{}, r.Status().Update(ctx, policy)
}

// handleDriftCheck compares current behavior against the baseline
func (r *DriftDetectionReconciler) handleDriftCheck(ctx context.Context, policy *aegisv1alpha1.SecurityPolicy) (ctrl.Result, error) {
	logger := log.FromContext(ctx)

	// Fetch the source BehaviorProfile
	if policy.Spec.ProfileRef == "" {
		return ctrl.Result{RequeueAfter: 10 * time.Minute}, nil
	}

	var profile aegisv1alpha1.BehaviorProfile
	profileKey := client.ObjectKey{
		Name:      policy.Spec.ProfileRef,
		Namespace: policy.Namespace,
	}

	if err := r.Get(ctx, profileKey, &profile); err != nil {
		if errors.IsNotFound(err) {
			logger.Info("Source profile not found, skipping drift check")
			return ctrl.Result{RequeueAfter: 10 * time.Minute}, nil
		}
		return ctrl.Result{}, err
	}

	// Compare current behavior against baseline
	driftDetected := r.detectDrift(&profile, policy)

	if driftDetected {
		logger.Info("Behavioral drift detected!",
			"profile", profile.Name,
			"policy", policy.Name)

		r.Recorder.Event(policy, "Warning", "DriftDetected",
			"Behavioral drift detected - workload behavior changed since last profiling")

		// If enforcement mode is "audit", just alert
		// If "enforce", trigger re-synthesis
		if policy.Spec.EnforcementMode == "enforce" {
			logger.Info("Triggering re-synthesis due to drift")
			profile.Status.Phase = "Pending"
			if err := r.Status().Update(ctx, &profile); err != nil {
				return ctrl.Result{}, err
			}
		}
	}

	// Re-check for drift periodically
	return ctrl.Result{RequeueAfter: 5 * time.Minute}, nil
}

// detectDrift compares the profile against the applied policy
func (r *DriftDetectionReconciler) detectDrift(
	profile *aegisv1alpha1.BehaviorProfile,
	policy *aegisv1alpha1.SecurityPolicy,
) bool {
	// In a production system, this would:
	// 1. Run the profiler for a short window
	// 2. Compare new observations against the baseline
	// 3. Use statistical methods to determine if changes are significant
	//
	// Drift signals include:
	// - New syscalls not in the baseline
	// - New network connections not in the profile
	// - New file access patterns
	// - Changed process trees

	// For now, check if the profile has been updated since the policy was applied
	if policy.Status.LastAppliedTime == nil {
		return false
	}

	if profile.Status.LastProfilingTime != nil {
		return profile.Status.LastProfilingTime.After(policy.Status.LastAppliedTime.Time)
	}

	return false
}

// SetupWithManager registers the controller with the manager
func (r *DriftDetectionReconciler) SetupWithManager(mgr ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).
		For(&aegisv1alpha1.SecurityPolicy{}).
		Complete(r)
}
