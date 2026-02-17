// pipeline.go orchestrates the end-to-end policy generation pipeline:
// profile ingestion -> AI-assisted synthesis -> formal verification -> output
package generator

import (
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"time"
)

// BehaviorProfile is the input from the eBPF profiler (matches Rust struct)
type BehaviorProfile struct {
	ID          string            `json:"id"`
	CgroupID    uint64            `json:"cgroup_id"`
	PodName     string            `json:"pod_name"`
	Namespace   string            `json:"namespace"`
	PodLabels   map[string]string `json:"pod_labels"`
	GeneratedAt string            `json:"generated_at"`
	RiskScore   float64           `json:"risk_score"`
	DurationSec float64           `json:"duration_secs"`

	SyscallProfile SyscallProfileData  `json:"syscall_profile"`
	NetworkProfile NetworkProfileData  `json:"network_profile"`
	FileProfile    FileProfileData     `json:"file_profile"`

	RiskFactors   []RiskFactor    `json:"risk_factors"`
	MitreMappings []MitreMapping  `json:"mitre_mappings"`
}

type SyscallProfileData struct {
	ObservedSyscalls []string          `json:"observed_syscalls"`
	SyscallCounts    map[string]uint64 `json:"syscall_counts"`
	TotalInvocations uint64            `json:"total_invocations"`
	DangerousSyscalls []string         `json:"dangerous_syscalls"`
	Processes        []string          `json:"processes"`
	FrequencyPerSec  float64           `json:"frequency_per_sec"`
}

type NetworkProfileData struct {
	EgressIPs      []string       `json:"egress_ips"`
	EgressPorts    []uint16       `json:"egress_ports"`
	IngressPorts   []uint16       `json:"ingress_ports"`
	InferredCIDRs  []string       `json:"inferred_cidrs"`
	DNSDomains     []string       `json:"dns_domains"`
	TotalConn      uint64         `json:"total_connections"`
	TotalBytes     uint64         `json:"total_bytes"`
	Protocols      map[string]uint64 `json:"protocols"`
	EgressRules    []NetworkRule  `json:"egress_rules"`
	IngressRules   []NetworkRule  `json:"ingress_rules"`
}

type NetworkRule struct {
	Port     uint16 `json:"port"`
	Protocol string `json:"protocol"`
	CIDR     string `json:"cidr,omitempty"`
	DNSName  string `json:"dns_name,omitempty"`
}

type FileProfileData struct {
	ReadPaths      []string          `json:"read_paths"`
	WritePaths     []string          `json:"write_paths"`
	ExecPaths      []string          `json:"exec_paths"`
	DeletedPaths   []string          `json:"deleted_paths"`
	AppArmorRules  []string          `json:"apparmor_rules"`
	SensitivePaths []string          `json:"sensitive_paths"`
	TotalOps       uint64            `json:"total_operations"`
	CategoryBreak  map[string]uint64 `json:"category_breakdown"`
}

type RiskFactor struct {
	Category    string `json:"category"`
	Severity    string `json:"severity"`
	Description string `json:"description"`
	Evidence    string `json:"evidence"`
}

type MitreMapping struct {
	TechniqueID   string  `json:"technique_id"`
	TechniqueName string  `json:"technique_name"`
	Tactic        string  `json:"tactic"`
	Evidence      string  `json:"evidence"`
	Confidence    float64 `json:"confidence"`
}

// PipelineConfig configures the synthesis pipeline
type PipelineConfig struct {
	ClaudeAPIKey string
	VerifierPath string
	OutputDir    string
	LogLevel     string
}

// PolicyOutput contains all generated policies for a workload
type PolicyOutput struct {
	ProfileID     string `json:"profile_id"`
	PodName       string `json:"pod_name"`
	Namespace     string `json:"namespace"`
	GeneratedAt   string `json:"generated_at"`

	TetragonYAML       string `json:"tetragon_yaml,omitempty"`
	NetworkPolicyYAML  string `json:"network_policy_yaml,omitempty"`
	CiliumPolicyYAML   string `json:"cilium_policy_yaml,omitempty"`
	SeccompJSON        string `json:"seccomp_json,omitempty"`
	AppArmorProfile    string `json:"apparmor_profile,omitempty"`

	VerificationResult *VerificationResult `json:"verification,omitempty"`
}

// VerificationResult from Z3 SMT solver
type VerificationResult struct {
	Passed       bool     `json:"passed"`
	LivenessOK   bool     `json:"liveness_ok"`
	ConsistencyOK bool   `json:"consistency_ok"`
	ComplianceOK bool    `json:"compliance_ok"`
	Errors       []string `json:"errors,omitempty"`
	Warnings     []string `json:"warnings,omitempty"`
}

// Pipeline orchestrates policy generation
type Pipeline struct {
	config          PipelineConfig
	tetragonGen     *TetragonGenerator
	networkGen      *NetworkPolicyGenerator
	ciliumGen       *CiliumGenerator
	seccompGen      *SeccompGenerator
	apparmorGen     *AppArmorGenerator
}

// NewPipeline creates a new synthesis pipeline
func NewPipeline(cfg PipelineConfig) *Pipeline {
	genCfg := GeneratorConfig{
		EnforcementMode: "audit",
		ClusterWide:     false,
	}

	return &Pipeline{
		config:      cfg,
		tetragonGen: NewTetragonGenerator(genCfg),
		networkGen:  NewNetworkPolicyGenerator(genCfg),
		ciliumGen:   NewCiliumGenerator(genCfg),
		seccompGen:  NewSeccompGenerator(genCfg),
		apparmorGen: NewAppArmorGenerator(genCfg),
	}
}

// Synthesize generates all policies from a behavioral profile
func (p *Pipeline) Synthesize(profile *BehaviorProfile) (*PolicyOutput, error) {
	log.Printf("Synthesizing policies for %s/%s (profile: %s)",
		profile.Namespace, profile.PodName, profile.ID)

	output := &PolicyOutput{
		ProfileID:   profile.ID,
		PodName:     profile.PodName,
		Namespace:   profile.Namespace,
		GeneratedAt: time.Now().UTC().Format(time.RFC3339),
	}

	// Generate Tetragon TracingPolicy
	tetragonPolicy, err := p.tetragonGen.Generate(profile)
	if err != nil {
		log.Printf("Warning: Tetragon generation failed: %v", err)
	} else {
		yaml, err := tetragonPolicy.RenderYAML()
		if err == nil {
			output.TetragonYAML = yaml
		}
	}

	// Generate NetworkPolicy
	netPolicy, err := p.networkGen.Generate(profile)
	if err != nil {
		log.Printf("Warning: NetworkPolicy generation failed: %v", err)
	} else {
		yaml, err := netPolicy.RenderYAML()
		if err == nil {
			output.NetworkPolicyYAML = yaml
		}
	}

	// Generate CiliumNetworkPolicy
	ciliumPolicy, err := p.ciliumGen.Generate(profile)
	if err != nil {
		log.Printf("Warning: CiliumNetworkPolicy generation failed: %v", err)
	} else {
		yaml, err := ciliumPolicy.RenderYAML()
		if err == nil {
			output.CiliumPolicyYAML = yaml
		}
	}

	// Generate seccomp profile
	seccompProfile, err := p.seccompGen.Generate(profile)
	if err != nil {
		log.Printf("Warning: seccomp generation failed: %v", err)
	} else {
		jsonStr, err := seccompProfile.RenderJSON()
		if err == nil {
			output.SeccompJSON = jsonStr
		}
	}

	// Generate AppArmor profile
	apparmorProfile, err := p.apparmorGen.Generate(profile)
	if err != nil {
		log.Printf("Warning: AppArmor generation failed: %v", err)
	} else {
		output.AppArmorProfile = apparmorProfile.Render()
	}

	// Write outputs to disk
	if p.config.OutputDir != "" {
		p.writeOutputs(output)
	}

	log.Printf("Policy synthesis complete for %s/%s", profile.Namespace, profile.PodName)
	return output, nil
}

// writeOutputs writes generated policies to the output directory
func (p *Pipeline) writeOutputs(output *PolicyOutput) {
	dir := filepath.Join(p.config.OutputDir, output.Namespace, output.PodName)
	if err := os.MkdirAll(dir, 0755); err != nil {
		log.Printf("Failed to create output dir %s: %v", dir, err)
		return
	}

	writeFile := func(name, content string) {
		if content == "" {
			return
		}
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(content), 0644); err != nil {
			log.Printf("Failed to write %s: %v", path, err)
		} else {
			log.Printf("Written: %s", path)
		}
	}

	writeFile("tetragon-policy.yaml", output.TetragonYAML)
	writeFile("network-policy.yaml", output.NetworkPolicyYAML)
	writeFile("cilium-policy.yaml", output.CiliumPolicyYAML)
	writeFile("seccomp-profile.json", output.SeccompJSON)
	writeFile("apparmor-profile", output.AppArmorProfile)

	// Write summary
	summary, _ := json.MarshalIndent(map[string]interface{}{
		"profile_id":   output.ProfileID,
		"pod_name":     output.PodName,
		"namespace":    output.Namespace,
		"generated_at": output.GeneratedAt,
		"verification": output.VerificationResult,
	}, "", "  ")
	writeFile("summary.json", string(summary))
}

// SynthesizeFromJSON parses a JSON profile and synthesizes policies
func (p *Pipeline) SynthesizeFromJSON(data []byte) (*PolicyOutput, error) {
	var profile BehaviorProfile
	if err := json.Unmarshal(data, &profile); err != nil {
		return nil, fmt.Errorf("failed to parse profile JSON: %w", err)
	}
	return p.Synthesize(&profile)
}
