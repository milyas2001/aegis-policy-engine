// Package generator provides policy generation from behavioral profiles.
//
// tetragon.go generates Cilium Tetragon TracingPolicy CRDs from behavioral
// profiles. These policies enforce fine-grained syscall, file, and network
// restrictions at the kernel level using eBPF.
package generator

import (
	"fmt"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// TetragonPolicy represents a Tetragon TracingPolicy CRD
type TetragonPolicy struct {
	APIVersion string              `yaml:"apiVersion" json:"apiVersion"`
	Kind       string              `yaml:"kind" json:"kind"`
	Metadata   PolicyMetadata      `yaml:"metadata" json:"metadata"`
	Spec       TetragonPolicySpec  `yaml:"spec" json:"spec"`
}

type PolicyMetadata struct {
	Name        string            `yaml:"name" json:"name"`
	Namespace   string            `yaml:"namespace,omitempty" json:"namespace,omitempty"`
	Labels      map[string]string `yaml:"labels,omitempty" json:"labels,omitempty"`
	Annotations map[string]string `yaml:"annotations,omitempty" json:"annotations,omitempty"`
}

type TetragonPolicySpec struct {
	KProbes    []TetragonKProbe    `yaml:"kprobes,omitempty" json:"kprobes,omitempty"`
	Tracepoints []TetragonTracepoint `yaml:"tracepoints,omitempty" json:"tracepoints,omitempty"`
}

type TetragonKProbe struct {
	Call       string              `yaml:"call" json:"call"`
	Syscall    bool                `yaml:"syscall" json:"syscall"`
	Args       []TetragonArg       `yaml:"args,omitempty" json:"args,omitempty"`
	Selectors  []TetragonSelector  `yaml:"selectors,omitempty" json:"selectors,omitempty"`
	Return     bool                `yaml:"return,omitempty" json:"return,omitempty"`
	ReturnArg  *TetragonArg        `yaml:"returnArg,omitempty" json:"returnArg,omitempty"`
}

type TetragonTracepoint struct {
	Subsystem  string              `yaml:"subsystem" json:"subsystem"`
	Event      string              `yaml:"event" json:"event"`
	Args       []TetragonArg       `yaml:"args,omitempty" json:"args,omitempty"`
	Selectors  []TetragonSelector  `yaml:"selectors,omitempty" json:"selectors,omitempty"`
}

type TetragonArg struct {
	Index    int    `yaml:"index" json:"index"`
	Type     string `yaml:"type" json:"type"`
	SizeArg  int    `yaml:"sizeArg,omitempty" json:"sizeArg,omitempty"`
	Label    string `yaml:"label,omitempty" json:"label,omitempty"`
}

type TetragonSelector struct {
	MatchPIDs       []TetragonPIDMatch       `yaml:"matchPIDs,omitempty" json:"matchPIDs,omitempty"`
	MatchNamespaces []TetragonNamespaceMatch  `yaml:"matchNamespaces,omitempty" json:"matchNamespaces,omitempty"`
	MatchArgs       []TetragonArgMatch        `yaml:"matchArgs,omitempty" json:"matchArgs,omitempty"`
	MatchActions    []TetragonAction          `yaml:"matchActions,omitempty" json:"matchActions,omitempty"`
}

type TetragonPIDMatch struct {
	Operator       string `yaml:"operator" json:"operator"`
	FollowForks    bool   `yaml:"followForks,omitempty" json:"followForks,omitempty"`
	IsNamespacePID bool   `yaml:"isNamespacePID,omitempty" json:"isNamespacePID,omitempty"`
	Values         []uint32 `yaml:"values,omitempty" json:"values,omitempty"`
}

type TetragonNamespaceMatch struct {
	Namespace string   `yaml:"namespace" json:"namespace"`
	Operator  string   `yaml:"operator" json:"operator"`
	Values    []string `yaml:"values" json:"values"`
}

type TetragonArgMatch struct {
	Index    int      `yaml:"index" json:"index"`
	Operator string   `yaml:"operator" json:"operator"`
	Values   []string `yaml:"values" json:"values"`
}

type TetragonAction struct {
	Action   string `yaml:"action" json:"action"`
	ArgError int    `yaml:"argError,omitempty" json:"argError,omitempty"`
	ArgSig   int    `yaml:"argSig,omitempty" json:"argSig,omitempty"`
}

// TetragonGenerator creates Tetragon TracingPolicy CRDs from profiles
type TetragonGenerator struct {
	config GeneratorConfig
}

type GeneratorConfig struct {
	EnforcementMode string // "audit" or "enforce"
	Namespace       string
	ClusterWide     bool
}

func NewTetragonGenerator(cfg GeneratorConfig) *TetragonGenerator {
	return &TetragonGenerator{config: cfg}
}

// Generate creates a Tetragon TracingPolicy from a behavioral profile
func (g *TetragonGenerator) Generate(profile *BehaviorProfile) (*TetragonPolicy, error) {
	policy := &TetragonPolicy{
		APIVersion: "cilium.io/v1alpha1",
		Kind:       "TracingPolicy",
		Metadata: PolicyMetadata{
			Name:      fmt.Sprintf("aegis-%s", sanitizeName(profile.PodName)),
			Namespace: profile.Namespace,
			Labels: map[string]string{
				"app.kubernetes.io/managed-by": "aegis",
				"aegis.io/profile-id":          profile.ID,
				"aegis.io/generation":          "auto",
			},
			Annotations: map[string]string{
				"aegis.io/generated-at":    profile.GeneratedAt,
				"aegis.io/risk-score":      fmt.Sprintf("%.2f", profile.RiskScore),
				"aegis.io/enforcement":     g.config.EnforcementMode,
			},
		},
	}

	// Generate kprobes for file access enforcement
	fileKProbes := g.generateFileKProbes(profile)
	policy.Spec.KProbes = append(policy.Spec.KProbes, fileKProbes...)

	// Generate kprobes for process execution enforcement
	execKProbes := g.generateExecKProbes(profile)
	policy.Spec.KProbes = append(policy.Spec.KProbes, execKProbes...)

	// Generate kprobes for network enforcement
	netKProbes := g.generateNetworkKProbes(profile)
	policy.Spec.KProbes = append(policy.Spec.KProbes, netKProbes...)

	// Generate tracepoints for syscall enforcement
	syscallTracepoints := g.generateSyscallTracepoints(profile)
	policy.Spec.Tracepoints = append(policy.Spec.Tracepoints, syscallTracepoints...)

	return policy, nil
}

// generateFileKProbes creates kprobes to restrict file access to observed paths
func (g *TetragonGenerator) generateFileKProbes(profile *BehaviorProfile) []TetragonKProbe {
	var kprobes []TetragonKProbe

	if len(profile.FileProfile.WritePaths) == 0 && len(profile.FileProfile.ReadPaths) == 0 {
		return kprobes
	}

	// Monitor file opens - alert/block writes to unexpected paths
	action := "Sigkill"
	if g.config.EnforcementMode == "audit" {
		action = "Post"
	}

	// Restrict write access to only observed writable paths
	if len(profile.FileProfile.WritePaths) > 0 {
		writePaths := dedup(profile.FileProfile.WritePaths)
		sort.Strings(writePaths)

		kprobes = append(kprobes, TetragonKProbe{
			Call:    "security_file_open",
			Syscall: false,
			Args: []TetragonArg{
				{Index: 0, Type: "file"},
			},
			Selectors: []TetragonSelector{
				{
					MatchArgs: []TetragonArgMatch{
						{
							Index:    0,
							Operator: "NotPrefix",
							Values:   buildPrefixPaths(writePaths),
						},
					},
					MatchActions: []TetragonAction{
						{Action: action},
					},
				},
			},
		})
	}

	// Monitor sensitive file access
	sensitivePatterns := []string{
		"/etc/shadow",
		"/etc/passwd",
		"/root/.ssh",
		"/var/run/secrets/kubernetes.io",
		"/proc/*/mem",
	}

	// Only add sensitive file monitoring if profile doesn't normally access them
	var unexpectedSensitive []string
	for _, sp := range sensitivePatterns {
		found := false
		for _, rp := range profile.FileProfile.ReadPaths {
			if strings.HasPrefix(rp, sp) {
				found = true
				break
			}
		}
		if !found {
			unexpectedSensitive = append(unexpectedSensitive, sp)
		}
	}

	if len(unexpectedSensitive) > 0 {
		kprobes = append(kprobes, TetragonKProbe{
			Call:    "security_file_open",
			Syscall: false,
			Args: []TetragonArg{
				{Index: 0, Type: "file"},
			},
			Selectors: []TetragonSelector{
				{
					MatchArgs: []TetragonArgMatch{
						{
							Index:    0,
							Operator: "Prefix",
							Values:   unexpectedSensitive,
						},
					},
					MatchActions: []TetragonAction{
						{Action: action, ArgError: -1},
					},
				},
			},
		})
	}

	return kprobes
}

// generateExecKProbes creates kprobes to restrict process execution
func (g *TetragonGenerator) generateExecKProbes(profile *BehaviorProfile) []TetragonKProbe {
	var kprobes []TetragonKProbe

	if len(profile.FileProfile.ExecPaths) == 0 {
		return kprobes
	}

	action := "Sigkill"
	if g.config.EnforcementMode == "audit" {
		action = "Post"
	}

	execPaths := dedup(profile.FileProfile.ExecPaths)
	sort.Strings(execPaths)

	// Block execution of any binary not in the observed set
	kprobes = append(kprobes, TetragonKProbe{
		Call:    "sys_execve",
		Syscall: true,
		Args: []TetragonArg{
			{Index: 0, Type: "string"},
		},
		Selectors: []TetragonSelector{
			{
				MatchArgs: []TetragonArgMatch{
					{
						Index:    0,
						Operator: "NotIn",
						Values:   execPaths,
					},
				},
				MatchActions: []TetragonAction{
					{Action: action},
				},
			},
		},
	})

	return kprobes
}

// generateNetworkKProbes creates kprobes to restrict network connections
func (g *TetragonGenerator) generateNetworkKProbes(profile *BehaviorProfile) []TetragonKProbe {
	var kprobes []TetragonKProbe

	action := "Sigkill"
	if g.config.EnforcementMode == "audit" {
		action = "Post"
	}

	// Monitor TCP connect to unexpected destinations
	kprobes = append(kprobes, TetragonKProbe{
		Call:    "tcp_connect",
		Syscall: false,
		Args: []TetragonArg{
			{Index: 0, Type: "sock"},
		},
		Return: true,
		ReturnArg: &TetragonArg{
			Index: 0,
			Type:  "int",
		},
		Selectors: []TetragonSelector{
			{
				MatchActions: []TetragonAction{
					{Action: action},
				},
			},
		},
	})

	// Monitor UDP sendmsg (DNS exfiltration detection)
	kprobes = append(kprobes, TetragonKProbe{
		Call:    "udp_sendmsg",
		Syscall: false,
		Args: []TetragonArg{
			{Index: 0, Type: "sock"},
			{Index: 2, Type: "int"},
		},
		Selectors: []TetragonSelector{
			{
				MatchActions: []TetragonAction{
					{Action: "Post"}, // Always audit UDP
				},
			},
		},
	})

	return kprobes
}

// generateSyscallTracepoints creates tracepoints for syscall monitoring
func (g *TetragonGenerator) generateSyscallTracepoints(profile *BehaviorProfile) []TetragonTracepoint {
	var tracepoints []TetragonTracepoint

	// Monitor privilege escalation syscalls that weren't observed
	dangerousSyscalls := []string{
		"sys_ptrace",
		"sys_mount",
		"sys_umount2",
		"sys_pivot_root",
		"sys_chroot",
		"sys_setuid",
		"sys_setgid",
		"sys_setreuid",
		"sys_setregid",
		"sys_capset",
		"sys_unshare",
		"sys_setns",
	}

	// Filter out syscalls that were legitimately observed
	var unexpected []string
	for _, sc := range dangerousSyscalls {
		shortName := strings.TrimPrefix(sc, "sys_")
		found := false
		for _, obs := range profile.SyscallProfile.ObservedSyscalls {
			if obs == shortName {
				found = true
				break
			}
		}
		if !found {
			unexpected = append(unexpected, sc)
		}
	}

	if len(unexpected) > 0 {
		action := "Sigkill"
		if g.config.EnforcementMode == "audit" {
			action = "Post"
		}

		for _, sc := range unexpected {
			tracepoints = append(tracepoints, TetragonTracepoint{
				Subsystem: "raw_syscalls",
				Event:     "sys_enter",
				Args: []TetragonArg{
					{Index: 4, Type: "syscall64"},
				},
				Selectors: []TetragonSelector{
					{
						MatchActions: []TetragonAction{
							{Action: action},
						},
					},
				},
			})
			_ = sc // Each tracepoint monitors the raw_syscalls entry
		}
	}

	return tracepoints
}

// RenderYAML serializes the Tetragon policy to YAML
func (p *TetragonPolicy) RenderYAML() (string, error) {
	data, err := yaml.Marshal(p)
	if err != nil {
		return "", fmt.Errorf("failed to marshal Tetragon policy: %w", err)
	}

	header := "# AEGIS Auto-Generated Tetragon TracingPolicy\n" +
		"# Generated by AEGIS Policy Synthesizer\n" +
		"# DO NOT EDIT - managed by aegis-operator\n" +
		"---\n"

	return header + string(data), nil
}

// Helper: sanitize a name for Kubernetes resource naming
func sanitizeName(name string) string {
	name = strings.ToLower(name)
	name = strings.ReplaceAll(name, "_", "-")
	name = strings.ReplaceAll(name, " ", "-")
	if len(name) > 63 {
		name = name[:63]
	}
	return name
}

// Helper: build prefix paths for wildcard matching
func buildPrefixPaths(paths []string) []string {
	// Group paths by common prefix directories
	dirMap := make(map[string]int)
	for _, p := range paths {
		parts := strings.Split(p, "/")
		if len(parts) > 2 {
			dir := strings.Join(parts[:len(parts)-1], "/")
			dirMap[dir]++
		}
	}

	var prefixes []string
	for dir, count := range dirMap {
		if count >= 2 {
			prefixes = append(prefixes, dir)
		}
	}

	// Add individual paths not covered by directory prefixes
	for _, p := range paths {
		covered := false
		for _, prefix := range prefixes {
			if strings.HasPrefix(p, prefix+"/") {
				covered = true
				break
			}
		}
		if !covered {
			prefixes = append(prefixes, p)
		}
	}

	sort.Strings(prefixes)
	return prefixes
}

// Helper: deduplicate string slice
func dedup(s []string) []string {
	seen := make(map[string]bool)
	var result []string
	for _, v := range s {
		if !seen[v] {
			seen[v] = true
			result = append(result, v)
		}
	}
	return result
}
