// seccomp.go generates OCI seccomp profiles from behavioral profiles.
// Produces JSON seccomp profiles compatible with Kubernetes
// securityContext.seccompProfile and the SeccompProfile CRD.
package generator

import (
	"encoding/json"
	"fmt"
	"sort"
)

// SeccompProfile represents an OCI seccomp profile
type SeccompProfile struct {
	DefaultAction string          `json:"defaultAction"`
	Architectures []string        `json:"architectures"`
	ListenerPath  string          `json:"listenerPath,omitempty"`
	ListenerMeta  string          `json:"listenerMetadata,omitempty"`
	Syscalls      []SeccompRule   `json:"syscalls"`
}

type SeccompRule struct {
	Names  []string        `json:"names"`
	Action string          `json:"action"`
	Args   []SeccompArg    `json:"args,omitempty"`
	Comment string         `json:"comment,omitempty"`
}

type SeccompArg struct {
	Index    int    `json:"index"`
	Value    uint64 `json:"value"`
	ValueTwo uint64 `json:"valueTwo,omitempty"`
	Op       string `json:"op"`
}

// SeccompProfileCRD wraps a seccomp profile in a Kubernetes CRD
type SeccompProfileCRD struct {
	APIVersion string              `json:"apiVersion" yaml:"apiVersion"`
	Kind       string              `json:"kind" yaml:"kind"`
	Metadata   PolicyMetadata      `json:"metadata" yaml:"metadata"`
	Spec       SeccompProfileCRDSpec `json:"spec" yaml:"spec"`
}

type SeccompProfileCRDSpec struct {
	DefaultAction string          `json:"defaultAction" yaml:"defaultAction"`
	Architectures []string        `json:"architectures" yaml:"architectures"`
	Syscalls      []SeccompRule   `json:"syscalls" yaml:"syscalls"`
}

// SeccompGenerator creates seccomp profiles from behavioral profiles
type SeccompGenerator struct {
	config GeneratorConfig
}

func NewSeccompGenerator(cfg GeneratorConfig) *SeccompGenerator {
	return &SeccompGenerator{config: cfg}
}

// baseSyscalls returns the minimum set of syscalls needed by virtually
// all Linux containers (libc, dynamic linker, signal handling)
func baseSyscalls() []string {
	return []string{
		"access", "arch_prctl", "brk", "capget", "capset",
		"clock_getres", "clock_gettime", "clock_nanosleep",
		"clone", "clone3", "close", "close_range",
		"dup", "dup2", "dup3",
		"epoll_create", "epoll_create1", "epoll_ctl", "epoll_pwait", "epoll_wait",
		"eventfd", "eventfd2",
		"exit", "exit_group",
		"faccessat", "faccessat2", "fadvise64",
		"fallocate", "fchdir", "fchmod", "fchmodat", "fchown", "fchownat",
		"fcntl", "fdatasync", "flock",
		"fstat", "fstatfs", "fsync", "ftruncate",
		"futex", "get_robust_list",
		"getcwd", "getdents64", "getegid", "geteuid", "getgid",
		"getgroups", "getpeername", "getpgid", "getpgrp", "getpid",
		"getppid", "getpriority", "getrandom", "getresgid", "getresuid",
		"getrlimit", "getsockname", "getsockopt", "gettid", "gettimeofday",
		"getuid",
		"ioctl",
		"lseek", "lstat",
		"madvise", "memfd_create",
		"mmap", "mprotect", "mremap", "msync", "munmap",
		"nanosleep", "newfstatat",
		"openat",
		"pipe", "pipe2", "poll", "ppoll",
		"prctl", "pread64", "preadv", "prlimit64",
		"pselect6", "pwrite64", "pwritev",
		"read", "readlink", "readlinkat", "readv",
		"recvfrom", "recvmmsg", "recvmsg",
		"rseq",
		"rt_sigaction", "rt_sigprocmask", "rt_sigreturn",
		"sched_getaffinity", "sched_yield",
		"select",
		"sendmsg", "sendmmsg", "sendto",
		"set_robust_list", "set_tid_address", "setitimer",
		"setsockopt",
		"shutdown",
		"sigaltstack",
		"socket", "socketpair",
		"stat", "statfs", "statx", "symlink", "symlinkat",
		"tgkill",
		"umask", "uname", "unlink", "unlinkat",
		"wait4", "waitid",
		"write", "writev",
	}
}

// Generate creates a seccomp profile from a behavioral profile
func (g *SeccompGenerator) Generate(profile *BehaviorProfile) (*SeccompProfile, error) {
	// Determine default action based on enforcement mode
	defaultAction := "SCMP_ACT_ERRNO"
	if g.config.EnforcementMode == "audit" {
		defaultAction = "SCMP_ACT_LOG"
	}

	seccomp := &SeccompProfile{
		DefaultAction: defaultAction,
		Architectures: []string{
			"SCMP_ARCH_X86_64",
			"SCMP_ARCH_X86",
			"SCMP_ARCH_AARCH64",
		},
	}

	// Merge base syscalls with observed syscalls
	allowedSyscalls := mergeAndDedup(
		baseSyscalls(),
		profile.SyscallProfile.ObservedSyscalls,
	)
	sort.Strings(allowedSyscalls)

	// Primary allow rule for all observed syscalls
	seccomp.Syscalls = append(seccomp.Syscalls, SeccompRule{
		Names:   allowedSyscalls,
		Action:  "SCMP_ACT_ALLOW",
		Comment: "Observed syscalls from AEGIS behavioral profiling",
	})

	// Add conditional rules for dangerous syscalls with argument filtering
	conditionalRules := g.generateConditionalRules(profile)
	seccomp.Syscalls = append(seccomp.Syscalls, conditionalRules...)

	// Explicit deny for known-dangerous syscalls never observed
	deniedSyscalls := g.computeDeniedSyscalls(allowedSyscalls)
	if len(deniedSyscalls) > 0 {
		seccomp.Syscalls = append(seccomp.Syscalls, SeccompRule{
			Names:   deniedSyscalls,
			Action:  "SCMP_ACT_ERRNO",
			Comment: "Dangerous syscalls not observed - blocked",
		})
	}

	return seccomp, nil
}

// GenerateCRD wraps the seccomp profile in a Kubernetes SeccompProfile CRD
func (g *SeccompGenerator) GenerateCRD(profile *BehaviorProfile) (*SeccompProfileCRD, error) {
	seccomp, err := g.Generate(profile)
	if err != nil {
		return nil, err
	}

	crd := &SeccompProfileCRD{
		APIVersion: "security-profiles-operator.x-k8s.io/v1beta1",
		Kind:       "SeccompProfile",
		Metadata: PolicyMetadata{
			Name:      fmt.Sprintf("aegis-%s", sanitizeName(profile.PodName)),
			Namespace: profile.Namespace,
			Labels: map[string]string{
				"app.kubernetes.io/managed-by": "aegis",
				"aegis.io/profile-id":          profile.ID,
			},
			Annotations: map[string]string{
				"aegis.io/generated-at": profile.GeneratedAt,
				"aegis.io/syscall-count": fmt.Sprintf("%d",
					len(profile.SyscallProfile.ObservedSyscalls)),
			},
		},
		Spec: SeccompProfileCRDSpec{
			DefaultAction: seccomp.DefaultAction,
			Architectures: seccomp.Architectures,
			Syscalls:      seccomp.Syscalls,
		},
	}

	return crd, nil
}

// generateConditionalRules creates fine-grained rules with argument filtering
func (g *SeccompGenerator) generateConditionalRules(profile *BehaviorProfile) []SeccompRule {
	var rules []SeccompRule

	// clone/clone3: restrict clone flags
	// Only allow clone for threading (CLONE_THREAD) if fork/clone was observed
	for _, sc := range profile.SyscallProfile.ObservedSyscalls {
		if sc == "clone" {
			rules = append(rules, SeccompRule{
				Names:  []string{"clone"},
				Action: "SCMP_ACT_ALLOW",
				Args: []SeccompArg{
					{
						Index: 0,
						Value: 0x00010000, // CLONE_THREAD
						Op:    "SCMP_CMP_MASKED_EQ",
					},
				},
				Comment: "Allow clone only for threading",
			})
			break
		}
	}

	// socket: restrict address families
	for _, sc := range profile.SyscallProfile.ObservedSyscalls {
		if sc == "socket" {
			// Allow AF_INET (2), AF_INET6 (10), AF_UNIX (1)
			rules = append(rules, SeccompRule{
				Names:  []string{"socket"},
				Action: "SCMP_ACT_ALLOW",
				Args: []SeccompArg{
					{
						Index: 0,
						Value: 2, // AF_INET
						Op:    "SCMP_CMP_EQ",
					},
				},
				Comment: "Allow AF_INET sockets",
			})
			rules = append(rules, SeccompRule{
				Names:  []string{"socket"},
				Action: "SCMP_ACT_ALLOW",
				Args: []SeccompArg{
					{
						Index: 0,
						Value: 10, // AF_INET6
						Op:    "SCMP_CMP_EQ",
					},
				},
				Comment: "Allow AF_INET6 sockets",
			})
			rules = append(rules, SeccompRule{
				Names:  []string{"socket"},
				Action: "SCMP_ACT_ALLOW",
				Args: []SeccompArg{
					{
						Index: 0,
						Value: 1, // AF_UNIX
						Op:    "SCMP_CMP_EQ",
					},
				},
				Comment: "Allow AF_UNIX sockets",
			})
			break
		}
	}

	return rules
}

// computeDeniedSyscalls identifies dangerous syscalls to explicitly block
func (g *SeccompGenerator) computeDeniedSyscalls(allowed []string) []string {
	dangerous := []string{
		"acct",
		"add_key",
		"bpf",
		"clock_adjtime",
		"clock_settime",
		"create_module",
		"delete_module",
		"finit_module",
		"get_kernel_syms",
		"get_mempolicy",
		"init_module",
		"ioperm",
		"iopl",
		"kcmp",
		"kexec_file_load",
		"kexec_load",
		"keyctl",
		"lookup_dcookie",
		"mbind",
		"mount",
		"move_pages",
		"nfsservctl",
		"open_by_handle_at",
		"perf_event_open",
		"personality",
		"pivot_root",
		"process_vm_readv",
		"process_vm_writev",
		"ptrace",
		"query_module",
		"quotactl",
		"reboot",
		"request_key",
		"set_mempolicy",
		"setns",
		"settimeofday",
		"stime",
		"swapon",
		"swapoff",
		"sysfs",
		"_sysctl",
		"umount",
		"umount2",
		"unshare",
		"uselib",
		"userfaultfd",
		"ustat",
		"vm86",
		"vm86old",
	}

	allowedSet := make(map[string]bool)
	for _, s := range allowed {
		allowedSet[s] = true
	}

	var denied []string
	for _, d := range dangerous {
		if !allowedSet[d] {
			denied = append(denied, d)
		}
	}

	sort.Strings(denied)
	return denied
}

// mergeAndDedup merges two string slices and removes duplicates
func mergeAndDedup(a, b []string) []string {
	seen := make(map[string]bool)
	var result []string
	for _, s := range a {
		if !seen[s] {
			seen[s] = true
			result = append(result, s)
		}
	}
	for _, s := range b {
		if !seen[s] {
			seen[s] = true
			result = append(result, s)
		}
	}
	return result
}

// RenderJSON serializes the seccomp profile to JSON
func (p *SeccompProfile) RenderJSON() (string, error) {
	data, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return "", fmt.Errorf("failed to marshal seccomp profile: %w", err)
	}
	return string(data), nil
}
