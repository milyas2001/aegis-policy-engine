// optimizer.go provides rule-based policy optimization that runs
// independently of the AI layer. Applies deterministic transformations
// to reduce policy size, merge redundant rules, and tighten permissions.
package ai

import (
	"fmt"
	"sort"
	"strings"
)

// PolicyOptimizer applies deterministic optimizations to generated policies
type PolicyOptimizer struct {
	maxRulesPerPolicy int
	mergeThreshold    int // number of entries before collapsing to wildcard
}

// NewPolicyOptimizer creates a new optimizer
func NewPolicyOptimizer() *PolicyOptimizer {
	return &PolicyOptimizer{
		maxRulesPerPolicy: 100,
		mergeThreshold:    5,
	}
}

// OptimizeSyscallList removes redundant syscalls and adds implied ones
func (o *PolicyOptimizer) OptimizeSyscallList(syscalls []string) []string {
	// Implied syscall groups: if openat is present, open is implied
	implications := map[string][]string{
		"openat":     {"open"},
		"clone3":     {"clone"},
		"epoll_pwait": {"epoll_wait"},
		"preadv":     {"readv"},
		"pwritev":    {"writev"},
		"ppoll":      {"poll"},
		"pselect6":   {"select"},
		"faccessat2": {"faccessat", "access"},
		"fchmodat":   {"fchmod", "chmod"},
		"fchownat":   {"fchown", "chown"},
		"renameat2":  {"renameat", "rename"},
		"dup3":       {"dup2", "dup"},
		"pipe2":      {"pipe"},
		"accept4":    {"accept"},
		"eventfd2":   {"eventfd"},
	}

	syscallSet := make(map[string]bool)
	for _, sc := range syscalls {
		syscallSet[sc] = true
	}

	// Add implied syscalls
	for trigger, implied := range implications {
		if syscallSet[trigger] {
			for _, imp := range implied {
				syscallSet[imp] = true
			}
		}
	}

	// Convert back to sorted slice
	result := make([]string, 0, len(syscallSet))
	for sc := range syscallSet {
		result = append(result, sc)
	}
	sort.Strings(result)

	return result
}

// OptimizeFilePaths consolidates individual file paths into directory wildcards
func (o *PolicyOptimizer) OptimizeFilePaths(paths []string) []string {
	// Group paths by directory
	dirCounts := make(map[string][]string)
	for _, p := range paths {
		dir := dirOf(p)
		dirCounts[dir] = append(dirCounts[dir], p)
	}

	var result []string
	usedWildcard := make(map[string]bool)

	// If a directory has >= threshold entries, use wildcard
	for dir, files := range dirCounts {
		if len(files) >= o.mergeThreshold {
			result = append(result, dir+"/**")
			usedWildcard[dir] = true
		}
	}

	// Add individual paths not covered by wildcards
	for _, p := range paths {
		dir := dirOf(p)
		if !usedWildcard[dir] {
			result = append(result, p)
		}
	}

	sort.Strings(result)
	return dedupStrings(result)
}

// OptimizeCIDRBlocks merges individual IPs into CIDR blocks
func (o *PolicyOptimizer) OptimizeCIDRBlocks(cidrs []string) []string {
	// Group /32 addresses by /24 subnet
	subnet24 := make(map[string]int)
	var nonV4 []string

	for _, cidr := range cidrs {
		if strings.HasSuffix(cidr, "/32") {
			ip := strings.TrimSuffix(cidr, "/32")
			parts := strings.Split(ip, ".")
			if len(parts) == 4 {
				subnet := fmt.Sprintf("%s.%s.%s.0/24", parts[0], parts[1], parts[2])
				subnet24[subnet]++
			} else {
				nonV4 = append(nonV4, cidr)
			}
		} else {
			nonV4 = append(nonV4, cidr)
		}
	}

	var result []string

	// Merge subnets with enough hosts
	mergedSubnets := make(map[string]bool)
	for subnet, count := range subnet24 {
		if count >= o.mergeThreshold {
			result = append(result, subnet)
			mergedSubnets[subnet] = true
		}
	}

	// Add individual IPs not covered by merged subnets
	for _, cidr := range cidrs {
		if strings.HasSuffix(cidr, "/32") {
			ip := strings.TrimSuffix(cidr, "/32")
			parts := strings.Split(ip, ".")
			if len(parts) == 4 {
				subnet := fmt.Sprintf("%s.%s.%s.0/24", parts[0], parts[1], parts[2])
				if !mergedSubnets[subnet] {
					result = append(result, cidr)
				}
			}
		}
	}

	result = append(result, nonV4...)
	sort.Strings(result)
	return dedupStrings(result)
}

// OptimizeDNSDomains consolidates subdomains into wildcard patterns
func (o *PolicyOptimizer) OptimizeDNSDomains(domains []string) []string {
	// Group by base domain
	baseDomains := make(map[string][]string)
	for _, d := range domains {
		base := getBase(d)
		baseDomains[base] = append(baseDomains[base], d)
	}

	var result []string
	for base, subs := range baseDomains {
		if len(subs) >= 3 {
			// Use wildcard pattern
			result = append(result, "*."+base)
		} else {
			result = append(result, subs...)
		}
	}

	sort.Strings(result)
	return dedupStrings(result)
}

// ValidateConsistency checks that policies don't conflict with each other
func (o *PolicyOptimizer) ValidateConsistency(
	seccompSyscalls []string,
	apparmorNetRules []string,
	networkPolicyPorts []int,
) []string {
	var issues []string

	// Check: if NetworkPolicy allows a port, AppArmor must allow network
	if len(networkPolicyPorts) > 0 && len(apparmorNetRules) == 0 {
		issues = append(issues,
			"NetworkPolicy allows traffic but AppArmor has no network rules")
	}

	// Check: if seccomp blocks socket(), NetworkPolicy is pointless
	hasSocket := false
	for _, sc := range seccompSyscalls {
		if sc == "socket" {
			hasSocket = true
			break
		}
	}
	if !hasSocket && len(networkPolicyPorts) > 0 {
		issues = append(issues,
			"NetworkPolicy allows ports but seccomp blocks socket syscall")
	}

	// Check: if seccomp blocks openat/open, file rules are pointless
	hasOpen := false
	for _, sc := range seccompSyscalls {
		if sc == "openat" || sc == "open" {
			hasOpen = true
			break
		}
	}
	if !hasOpen {
		issues = append(issues,
			"seccomp blocks file open syscalls - AppArmor file rules are redundant")
	}

	return issues
}

// dirOf extracts the directory from a file path
func dirOf(path string) string {
	idx := strings.LastIndex(path, "/")
	if idx <= 0 {
		return "/"
	}
	return path[:idx]
}

// getBase extracts the base domain (last 2 parts)
func getBase(domain string) string {
	parts := strings.Split(domain, ".")
	if len(parts) <= 2 {
		return domain
	}
	return strings.Join(parts[len(parts)-2:], ".")
}

// dedupStrings removes duplicate strings from a sorted slice
func dedupStrings(s []string) []string {
	if len(s) == 0 {
		return s
	}
	result := []string{s[0]}
	for i := 1; i < len(s); i++ {
		if s[i] != s[i-1] {
			result = append(result, s[i])
		}
	}
	return result
}
