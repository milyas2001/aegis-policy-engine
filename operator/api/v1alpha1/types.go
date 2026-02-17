// Package v1alpha1 defines the AEGIS custom resource types.
package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

var (
	GroupVersion  = schema.GroupVersion{Group: "aegis.io", Version: "v1alpha1"}
	SchemeBuilder = runtime.NewSchemeBuilder(addKnownTypes)
	AddToScheme   = SchemeBuilder.AddToScheme
)

func addKnownTypes(scheme *runtime.Scheme) error {
	scheme.AddKnownTypes(GroupVersion,
		&BehaviorProfile{},
		&BehaviorProfileList{},
		&SecurityPolicy{},
		&SecurityPolicyList{},
	)
	metav1.AddToGroupVersion(scheme, GroupVersion)
	return nil
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:shortName=bp
// +kubebuilder:printcolumn:name="Pod",type=string,JSONPath=`.spec.podRef.name`
// +kubebuilder:printcolumn:name="Namespace",type=string,JSONPath=`.spec.podRef.namespace`
// +kubebuilder:printcolumn:name="Status",type=string,JSONPath=`.status.phase`
// +kubebuilder:printcolumn:name="Risk",type=string,JSONPath=`.status.riskScore`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`

// BehaviorProfile represents the observed behavioral profile of a workload.
type BehaviorProfile struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   BehaviorProfileSpec   `json:"spec,omitempty"`
	Status BehaviorProfileStatus `json:"status,omitempty"`
}

// BehaviorProfileSpec defines the desired profiling configuration.
type BehaviorProfileSpec struct {
	// PodRef identifies the target pod
	PodRef PodReference `json:"podRef"`

	// ProfilingDuration is how long to profile (e.g., "5m", "1h")
	ProfilingDuration string `json:"profilingDuration,omitempty"`

	// Tracers specifies which tracers to enable
	Tracers TracerConfig `json:"tracers,omitempty"`

	// AutoSynthesize triggers automatic policy synthesis when profiling completes
	AutoSynthesize bool `json:"autoSynthesize,omitempty"`

	// EnforcementMode: "audit" or "enforce"
	EnforcementMode string `json:"enforcementMode,omitempty"`
}

// PodReference identifies a pod or set of pods
type PodReference struct {
	Name          string            `json:"name,omitempty"`
	Namespace     string            `json:"namespace"`
	LabelSelector map[string]string `json:"labelSelector,omitempty"`
}

// TracerConfig specifies which eBPF tracers to enable
type TracerConfig struct {
	Syscall bool `json:"syscall,omitempty"`
	Network bool `json:"network,omitempty"`
	File    bool `json:"file,omitempty"`
}

// BehaviorProfileStatus reflects the current state of profiling.
type BehaviorProfileStatus struct {
	// Phase: Pending, Profiling, Analyzing, Complete, Error
	Phase string `json:"phase,omitempty"`

	// RiskScore computed from the profile (0.0-1.0)
	RiskScore string `json:"riskScore,omitempty"`

	// ObservedSyscalls lists unique syscalls observed
	ObservedSyscalls []string `json:"observedSyscalls,omitempty"`

	// ObservedPorts lists unique network ports observed
	ObservedPorts []int32 `json:"observedPorts,omitempty"`

	// SynthesizedPolicies lists generated policy references
	SynthesizedPolicies []PolicyReference `json:"synthesizedPolicies,omitempty"`

	// Conditions for standard Kubernetes condition handling
	Conditions []metav1.Condition `json:"conditions,omitempty"`

	// LastProfilingTime is when the last profiling run completed
	LastProfilingTime *metav1.Time `json:"lastProfilingTime,omitempty"`

	// MitreMappings lists MITRE ATT&CK techniques detected
	MitreMappings []MitreMapping `json:"mitreMappings,omitempty"`
}

// PolicyReference points to a generated SecurityPolicy
type PolicyReference struct {
	Name      string `json:"name"`
	Namespace string `json:"namespace"`
	Kind      string `json:"kind"` // SecurityPolicy, NetworkPolicy, etc.
}

// MitreMapping represents a MITRE ATT&CK technique mapping
type MitreMapping struct {
	TechniqueID   string  `json:"techniqueId"`
	TechniqueName string  `json:"techniqueName"`
	Tactic        string  `json:"tactic"`
	Confidence    float64 `json:"confidence"`
}

// +kubebuilder:object:root=true

// BehaviorProfileList contains a list of BehaviorProfiles.
type BehaviorProfileList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []BehaviorProfile `json:"items"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:shortName=sp
// +kubebuilder:printcolumn:name="Target",type=string,JSONPath=`.spec.targetRef.name`
// +kubebuilder:printcolumn:name="Status",type=string,JSONPath=`.status.phase`
// +kubebuilder:printcolumn:name="Verified",type=boolean,JSONPath=`.status.verified`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`

// SecurityPolicy represents the generated security policy bundle.
type SecurityPolicy struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   SecurityPolicySpec   `json:"spec,omitempty"`
	Status SecurityPolicyStatus `json:"status,omitempty"`
}

// SecurityPolicySpec defines the generated policy content.
type SecurityPolicySpec struct {
	// TargetRef identifies the workload this policy applies to
	TargetRef PodReference `json:"targetRef"`

	// ProfileRef points to the source BehaviorProfile
	ProfileRef string `json:"profileRef"`

	// EnforcementMode: "audit" or "enforce"
	EnforcementMode string `json:"enforcementMode,omitempty"`

	// Policies contains the generated policy manifests
	Policies PolicyBundle `json:"policies"`
}

// PolicyBundle contains all generated policy types
type PolicyBundle struct {
	// TetragonPolicy YAML
	Tetragon string `json:"tetragon,omitempty"`

	// NetworkPolicy YAML
	NetworkPolicy string `json:"networkPolicy,omitempty"`

	// CiliumNetworkPolicy YAML
	CiliumNetworkPolicy string `json:"ciliumNetworkPolicy,omitempty"`

	// Seccomp profile JSON
	SeccompProfile string `json:"seccompProfile,omitempty"`

	// AppArmor profile text
	AppArmorProfile string `json:"appArmorProfile,omitempty"`
}

// SecurityPolicyStatus reflects the current state of the policy.
type SecurityPolicyStatus struct {
	// Phase: Pending, Synthesizing, Verifying, Applied, Error
	Phase string `json:"phase,omitempty"`

	// Verified indicates Z3 verification passed
	Verified bool `json:"verified,omitempty"`

	// VerificationResult contains details
	VerificationResult *VerificationStatus `json:"verificationResult,omitempty"`

	// Applied indicates the policy has been applied to the cluster
	Applied bool `json:"applied,omitempty"`

	// Conditions
	Conditions []metav1.Condition `json:"conditions,omitempty"`

	// LastAppliedTime
	LastAppliedTime *metav1.Time `json:"lastAppliedTime,omitempty"`
}

// VerificationStatus contains Z3 verification details
type VerificationStatus struct {
	LivenessOK    bool     `json:"livenessOk"`
	ConsistencyOK bool     `json:"consistencyOk"`
	ComplianceOK  bool     `json:"complianceOk"`
	ComplianceScore float64 `json:"complianceScore"`
	Errors        []string `json:"errors,omitempty"`
	Warnings      []string `json:"warnings,omitempty"`
}

// +kubebuilder:object:root=true

// SecurityPolicyList contains a list of SecurityPolicies.
type SecurityPolicyList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []SecurityPolicy `json:"items"`
}
