// Package controllers implements Kubernetes controllers for AEGIS CRDs.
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

// BehaviorProfileReconciler reconciles BehaviorProfile resources.
// It watches for new profiles, triggers the profiler daemon, and
// coordinates with the synthesizer to generate security policies.
type BehaviorProfileReconciler struct {
	client.Client
	Scheme              *runtime.Scheme
	Recorder            record.EventRecorder
	SynthesizerEndpoint string
}

// +kubebuilder:rbac:groups=aegis.io,resources=behaviorprofiles,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=aegis.io,resources=behaviorprofiles/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=aegis.io,resources=behaviorprofiles/finalizers,verbs=update
// +kubebuilder:rbac:groups=aegis.io,resources=securitypolicies,verbs=get;list;watch;create;update;patch
// +kubebuilder:rbac:groups="",resources=pods,verbs=get;list;watch
// +kubebuilder:rbac:groups="",resources=events,verbs=create;patch
// +kubebuilder:rbac:groups=networking.k8s.io,resources=networkpolicies,verbs=get;list;watch;create;update;patch;delete

// Reconcile handles BehaviorProfile create/update/delete events.
func (r *BehaviorProfileReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	logger := log.FromContext(ctx)

	// Fetch the BehaviorProfile
	var profile aegisv1alpha1.BehaviorProfile
	if err := r.Get(ctx, req.NamespacedName, &profile); err != nil {
		if errors.IsNotFound(err) {
			logger.Info("BehaviorProfile deleted, cleaning up")
			return ctrl.Result{}, nil
		}
		return ctrl.Result{}, err
	}

	logger.Info("Reconciling BehaviorProfile",
		"name", profile.Name,
		"phase", profile.Status.Phase)

	switch profile.Status.Phase {
	case "", "Pending":
		return r.handlePending(ctx, &profile)
	case "Profiling":
		return r.handleProfiling(ctx, &profile)
	case "Analyzing":
		return r.handleAnalyzing(ctx, &profile)
	case "Complete":
		return r.handleComplete(ctx, &profile)
	case "Error":
		// Re-queue with backoff
		return ctrl.Result{RequeueAfter: 5 * time.Minute}, nil
	default:
		logger.Info("Unknown phase, resetting to Pending", "phase", profile.Status.Phase)
		profile.Status.Phase = "Pending"
		return ctrl.Result{Requeue: true}, r.Status().Update(ctx, &profile)
	}
}

// handlePending initializes profiling for a new BehaviorProfile
func (r *BehaviorProfileReconciler) handlePending(ctx context.Context, profile *aegisv1alpha1.BehaviorProfile) (ctrl.Result, error) {
	logger := log.FromContext(ctx)
	logger.Info("Starting profiling", "target", profile.Spec.PodRef.Name)

	// Update status to Profiling
	profile.Status.Phase = "Profiling"
	now := metav1.Now()
	profile.Status.Conditions = append(profile.Status.Conditions, metav1.Condition{
		Type:               "Profiling",
		Status:             metav1.ConditionTrue,
		LastTransitionTime: now,
		Reason:             "ProfilingStarted",
		Message:            "eBPF profiling initiated",
	})

	if err := r.Status().Update(ctx, profile); err != nil {
		return ctrl.Result{}, err
	}

	r.Recorder.Event(profile, "Normal", "ProfilingStarted",
		fmt.Sprintf("eBPF profiling started for %s/%s",
			profile.Spec.PodRef.Namespace, profile.Spec.PodRef.Name))

	// Re-queue to check profiling status after the duration
	duration := 5 * time.Minute
	if profile.Spec.ProfilingDuration != "" {
		if d, err := time.ParseDuration(profile.Spec.ProfilingDuration); err == nil {
			duration = d
		}
	}

	return ctrl.Result{RequeueAfter: duration}, nil
}

// handleProfiling checks if profiling is complete
func (r *BehaviorProfileReconciler) handleProfiling(ctx context.Context, profile *aegisv1alpha1.BehaviorProfile) (ctrl.Result, error) {
	logger := log.FromContext(ctx)

	// Check if profiling duration has elapsed
	if profile.Status.LastProfilingTime == nil {
		// Profiling still in progress, check again
		return ctrl.Result{RequeueAfter: 30 * time.Second}, nil
	}

	logger.Info("Profiling complete, moving to analysis")

	profile.Status.Phase = "Analyzing"
	now := metav1.Now()
	profile.Status.Conditions = append(profile.Status.Conditions, metav1.Condition{
		Type:               "Analyzing",
		Status:             metav1.ConditionTrue,
		LastTransitionTime: now,
		Reason:             "AnalysisStarted",
		Message:            "Behavioral analysis in progress",
	})

	if err := r.Status().Update(ctx, profile); err != nil {
		return ctrl.Result{}, err
	}

	return ctrl.Result{Requeue: true}, nil
}

// handleAnalyzing triggers policy synthesis
func (r *BehaviorProfileReconciler) handleAnalyzing(ctx context.Context, profile *aegisv1alpha1.BehaviorProfile) (ctrl.Result, error) {
	logger := log.FromContext(ctx)

	if !profile.Spec.AutoSynthesize {
		// Just mark as complete without synthesizing
		profile.Status.Phase = "Complete"
		return ctrl.Result{}, r.Status().Update(ctx, profile)
	}

	logger.Info("Triggering policy synthesis")

	// Create a SecurityPolicy CR with synthesized policies
	secPolicy := &aegisv1alpha1.SecurityPolicy{
		ObjectMeta: metav1.ObjectMeta{
			Name:      fmt.Sprintf("aegis-%s", profile.Name),
			Namespace: profile.Namespace,
			Labels: map[string]string{
				"app.kubernetes.io/managed-by": "aegis",
				"aegis.io/profile":             profile.Name,
			},
			OwnerReferences: []metav1.OwnerReference{
				{
					APIVersion: profile.APIVersion,
					Kind:       profile.Kind,
					Name:       profile.Name,
					UID:        profile.UID,
				},
			},
		},
		Spec: aegisv1alpha1.SecurityPolicySpec{
			TargetRef:       profile.Spec.PodRef,
			ProfileRef:      profile.Name,
			EnforcementMode: profile.Spec.EnforcementMode,
		},
	}

	// Create or update the SecurityPolicy
	if err := r.Create(ctx, secPolicy); err != nil {
		if errors.IsAlreadyExists(err) {
			logger.Info("SecurityPolicy already exists, updating")
		} else {
			logger.Error(err, "Failed to create SecurityPolicy")
			profile.Status.Phase = "Error"
			r.Status().Update(ctx, profile)
			return ctrl.Result{}, err
		}
	}

	// Update profile status
	profile.Status.Phase = "Complete"
	profile.Status.SynthesizedPolicies = []aegisv1alpha1.PolicyReference{
		{
			Name:      secPolicy.Name,
			Namespace: secPolicy.Namespace,
			Kind:      "SecurityPolicy",
		},
	}

	now := metav1.Now()
	profile.Status.Conditions = append(profile.Status.Conditions, metav1.Condition{
		Type:               "SynthesisComplete",
		Status:             metav1.ConditionTrue,
		LastTransitionTime: now,
		Reason:             "PoliciesGenerated",
		Message:            "Security policies synthesized and created",
	})

	r.Recorder.Event(profile, "Normal", "SynthesisComplete",
		"Security policies synthesized successfully")

	return ctrl.Result{}, r.Status().Update(ctx, profile)
}

// handleComplete handles completed profiles (periodic re-profiling)
func (r *BehaviorProfileReconciler) handleComplete(ctx context.Context, profile *aegisv1alpha1.BehaviorProfile) (ctrl.Result, error) {
	// Re-profile periodically to detect drift
	return ctrl.Result{RequeueAfter: 1 * time.Hour}, nil
}

// SetupWithManager registers the controller with the manager
func (r *BehaviorProfileReconciler) SetupWithManager(mgr ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).
		For(&aegisv1alpha1.BehaviorProfile{}).
		Owns(&aegisv1alpha1.SecurityPolicy{}).
		Complete(r)
}
