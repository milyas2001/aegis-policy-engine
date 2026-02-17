// apparmor.go generates AppArmor security profiles from behavioral
// profiles. Produces profiles that restrict file access, capabilities,
// network access, and signal handling based on observed behavior.
package generator

import (
	"fmt"
	"sort"
	"strings"
)

// AppArmorProfile represents a complete AppArmor profile
type AppArmorProfile struct {
	Name         string
	ProfileName  string
	Namespace    string
	Flags        []string
	Includes     []string
	Capabilities []string
	FileRules    []AppArmorFileRule
	NetworkRules []AppArmorNetworkRule
	SignalRules  []AppArmorSignalRule
	DenyRules    []string
	Comments     []string
}

// AppArmorFileRule represents a file access rule
type AppArmorFileRule struct {
	Path        string
	Permissions string
	Comment     string
}

// AppArmorNetworkRule represents a network access rule
type AppArmorNetworkRule struct {
	Domain   string // inet, inet6, unix
	Type     string // stream, dgram
	Protocol string // tcp, udp
}

// AppArmorSignalRule represents a signal rule
type AppArmorSignalRule struct {
	Action string // send, receive
	Signal string // hup, int, term, kill, etc.
	Peer   string // target profile
}

// AppArmorGenerator creates AppArmor profiles from behavioral profiles
type AppArmorGenerator struct {
	config GeneratorConfig
}

func NewAppArmorGenerator(cfg GeneratorConfig) *AppArmorGenerator {
	return &AppArmorGenerator{config: cfg}
}

// Generate creates an AppArmor profile from a behavioral profile
func (g *AppArmorGenerator) Generate(profile *BehaviorProfile) (*AppArmorProfile, error) {
	profileName := fmt.Sprintf("aegis-%s-%s",
		sanitizeName(profile.Namespace),
		sanitizeName(profile.PodName))

	aa := &AppArmorProfile{
		Name:        profileName,
		ProfileName: profileName,
		Namespace:   profile.Namespace,
		Flags:       []string{"attach_disconnected", "mediate_deleted"},
		Includes: []string{
			"<tunables/global>",
		},
		Comments: []string{
			"AEGIS Auto-Generated AppArmor Profile",
			fmt.Sprintf("Profile ID: %s", profile.ID),
			fmt.Sprintf("Pod: %s/%s", profile.Namespace, profile.PodName),
			fmt.Sprintf("Risk Score: %.2f", profile.RiskScore),
			"DO NOT EDIT - managed by aegis-operator",
		},
	}

	// Generate capability rules
	aa.Capabilities = g.generateCapabilities(profile)

	// Generate file rules from observed access patterns
	aa.FileRules = g.generateFileRules(profile)

	// Generate network rules from observed connections
	aa.NetworkRules = g.generateNetworkRules(profile)

	// Generate signal rules
	aa.SignalRules = g.generateSignalRules(profile)

	// Generate deny rules for sensitive operations
	aa.DenyRules = g.generateDenyRules(profile)

	return aa, nil
}

// generateCapabilities determines required Linux capabilities
func (g *AppArmorGenerator) generateCapabilities(profile *BehaviorProfile) []string {
	caps := make(map[string]bool)

	// Analyze syscalls to determine needed capabilities
	for _, sc := range profile.SyscallProfile.ObservedSyscalls {
		switch sc {
		case "bind":
			// Check if binding to privileged ports
			for _, port := range profile.NetworkProfile.IngressPorts {
				if port < 1024 {
					caps["net_bind_service"] = true
					break
				}
			}
		case "chown", "fchown", "fchownat", "lchown":
			caps["chown"] = true
		case "setuid", "setreuid", "setresuid":
			caps["setuid"] = true
		case "setgid", "setregid", "setresgid":
			caps["setgid"] = true
		case "kill":
			caps["kill"] = true
		case "mknod":
			caps["mknod"] = true
		case "setpcap":
			caps["setpcap"] = true
		case "fsetxattr", "setxattr", "lsetxattr":
			caps["fsetid"] = true
		}
	}

	var result []string
	for cap := range caps {
		result = append(result, cap)
	}
	sort.Strings(result)
	return result
}

// generateFileRules creates file access rules from observed patterns
func (g *AppArmorGenerator) generateFileRules(profile *BehaviorProfile) []AppArmorFileRule {
	var rules []AppArmorFileRule

	// Standard container runtime requirements
	standardRules := []AppArmorFileRule{
		{Path: "/proc/*/attr/{apparmor/,}current", Permissions: "r", Comment: "AppArmor self-inspection"},
		{Path: "/proc/*/fd/", Permissions: "r", Comment: "Process fd listing"},
		{Path: "/proc/*/status", Permissions: "r", Comment: "Process status"},
		{Path: "/proc/*/cmdline", Permissions: "r", Comment: "Process cmdline"},
		{Path: "/proc/sys/kernel/hostname", Permissions: "r", Comment: "Hostname"},
		{Path: "/dev/null", Permissions: "rw", Comment: "Null device"},
		{Path: "/dev/zero", Permissions: "r", Comment: "Zero device"},
		{Path: "/dev/urandom", Permissions: "r", Comment: "Random device"},
		{Path: "/dev/random", Permissions: "r", Comment: "Random device"},
		{Path: "/etc/ld.so.cache", Permissions: "r", Comment: "Dynamic linker cache"},
		{Path: "/etc/ld.so.preload", Permissions: "r", Comment: "Preload config"},
		{Path: "/usr/lib/**", Permissions: "rm", Comment: "Shared libraries"},
		{Path: "/lib/**", Permissions: "rm", Comment: "Shared libraries"},
	}
	rules = append(rules, standardRules...)

	// Add observed read-only paths
	readDirs := make(map[string]int)
	for _, path := range profile.FileProfile.ReadPaths {
		dir := pathDir(path)
		readDirs[dir]++
	}

	for dir, count := range readDirs {
		if count >= 3 {
			// Use wildcard for directories with many reads
			rules = append(rules, AppArmorFileRule{
				Path:        dir + "/**",
				Permissions: "r",
				Comment:     "Observed read-only directory",
			})
		}
	}

	// Add individual read paths not covered by wildcards
	for _, path := range profile.FileProfile.ReadPaths {
		dir := pathDir(path)
		if readDirs[dir] < 3 {
			rules = append(rules, AppArmorFileRule{
				Path:        path,
				Permissions: "r",
				Comment:     "Observed read access",
			})
		}
	}

	// Add observed write paths
	writeDirs := make(map[string]int)
	for _, path := range profile.FileProfile.WritePaths {
		dir := pathDir(path)
		writeDirs[dir]++
	}

	for dir, count := range writeDirs {
		if count >= 3 {
			rules = append(rules, AppArmorFileRule{
				Path:        dir + "/**",
				Permissions: "rw",
				Comment:     "Observed writable directory",
			})
		}
	}

	for _, path := range profile.FileProfile.WritePaths {
		dir := pathDir(path)
		if writeDirs[dir] < 3 {
			rules = append(rules, AppArmorFileRule{
				Path:        path,
				Permissions: "rw",
				Comment:     "Observed write access",
			})
		}
	}

	// Add observed executable paths
	for _, path := range profile.FileProfile.ExecPaths {
		rules = append(rules, AppArmorFileRule{
			Path:        path,
			Permissions: "rix",
			Comment:     "Observed executable",
		})
	}

	// Temp directories
	rules = append(rules, AppArmorFileRule{
		Path:        "/tmp/**",
		Permissions: "rwk",
		Comment:     "Temporary files",
	})

	// Sort and deduplicate
	sort.Slice(rules, func(i, j int) bool {
		return rules[i].Path < rules[j].Path
	})

	return deduplicateFileRules(rules)
}

// generateNetworkRules creates network access rules
func (g *AppArmorGenerator) generateNetworkRules(profile *BehaviorProfile) []AppArmorNetworkRule {
	var rules []AppArmorNetworkRule

	protocolsSeen := make(map[string]bool)
	for _, sc := range profile.SyscallProfile.ObservedSyscalls {
		if sc == "socket" || sc == "connect" || sc == "accept" ||
			sc == "bind" || sc == "listen" || sc == "sendto" || sc == "recvfrom" {
			protocolsSeen["inet"] = true
		}
	}

	// TCP connections observed
	if len(profile.NetworkProfile.EgressRules) > 0 || len(profile.NetworkProfile.IngressPorts) > 0 {
		rules = append(rules, AppArmorNetworkRule{
			Domain: "inet",
			Type:   "stream",
		})
		rules = append(rules, AppArmorNetworkRule{
			Domain: "inet6",
			Type:   "stream",
		})
	}

	// UDP connections observed (DNS, etc.)
	for _, r := range profile.NetworkProfile.EgressRules {
		if strings.EqualFold(r.Protocol, "UDP") {
			rules = append(rules, AppArmorNetworkRule{
				Domain: "inet",
				Type:   "dgram",
			})
			rules = append(rules, AppArmorNetworkRule{
				Domain: "inet6",
				Type:   "dgram",
			})
			break
		}
	}

	// Unix sockets (common for container runtimes)
	rules = append(rules, AppArmorNetworkRule{
		Domain: "unix",
		Type:   "stream",
	})

	return rules
}

// generateSignalRules creates signal handling rules
func (g *AppArmorGenerator) generateSignalRules(profile *BehaviorProfile) []AppArmorSignalRule {
	var rules []AppArmorSignalRule

	// Allow sending signals to self
	rules = append(rules, AppArmorSignalRule{
		Action: "receive",
		Signal: "exists",
		Peer:   "unconfined",
	})

	// If kill() was observed, allow sending signals
	for _, sc := range profile.SyscallProfile.ObservedSyscalls {
		if sc == "kill" || sc == "tgkill" || sc == "tkill" {
			rules = append(rules, AppArmorSignalRule{
				Action: "send",
				Signal: "exists",
				Peer:   fmt.Sprintf("%s", profile.PodName),
			})
			break
		}
	}

	return rules
}

// generateDenyRules creates explicit deny rules for sensitive operations
func (g *AppArmorGenerator) generateDenyRules(profile *BehaviorProfile) []string {
	var denies []string

	// Always deny access to sensitive system files unless observed
	sensitiveFiles := []string{
		"/etc/shadow",
		"/etc/gshadow",
		"/etc/sudoers",
		"/etc/sudoers.d/**",
		"/proc/kcore",
		"/proc/kmem",
		"/sys/firmware/**",
		"/sys/kernel/security/**",
	}

	for _, sf := range sensitiveFiles {
		allowed := false
		for _, rp := range profile.FileProfile.ReadPaths {
			if strings.HasPrefix(rp, strings.TrimSuffix(sf, "/**")) {
				allowed = true
				break
			}
		}
		if !allowed {
			denies = append(denies, fmt.Sprintf("deny %s rwklx,", sf))
		}
	}

	// Deny mount operations unless observed
	if !contains(profile.SyscallProfile.ObservedSyscalls, "mount") {
		denies = append(denies, "deny mount,")
	}

	// Deny ptrace unless observed
	if !contains(profile.SyscallProfile.ObservedSyscalls, "ptrace") {
		denies = append(denies, "deny ptrace,")
	}

	sort.Strings(denies)
	return denies
}

// Render outputs the complete AppArmor profile as a string
func (p *AppArmorProfile) Render() string {
	var b strings.Builder

	// Header comments
	for _, c := range p.Comments {
		b.WriteString(fmt.Sprintf("# %s\n", c))
	}
	b.WriteString("\n")

	// Includes
	for _, inc := range p.Includes {
		b.WriteString(fmt.Sprintf("#include %s\n", inc))
	}
	b.WriteString("\n")

	// Profile declaration
	flags := strings.Join(p.Flags, ",")
	b.WriteString(fmt.Sprintf("profile %s flags=(%s) {\n", p.ProfileName, flags))

	// Abstraction includes
	b.WriteString("  #include <abstractions/base>\n")
	b.WriteString("  #include <abstractions/nameservice>\n")
	b.WriteString("\n")

	// Capabilities
	if len(p.Capabilities) > 0 {
		b.WriteString("  # Capabilities\n")
		for _, cap := range p.Capabilities {
			b.WriteString(fmt.Sprintf("  capability %s,\n", cap))
		}
		b.WriteString("\n")
	}

	// Network rules
	if len(p.NetworkRules) > 0 {
		b.WriteString("  # Network access\n")
		for _, nr := range p.NetworkRules {
			b.WriteString(fmt.Sprintf("  network %s %s,\n", nr.Domain, nr.Type))
		}
		b.WriteString("\n")
	}

	// Signal rules
	if len(p.SignalRules) > 0 {
		b.WriteString("  # Signal handling\n")
		for _, sr := range p.SignalRules {
			if sr.Peer != "" {
				b.WriteString(fmt.Sprintf("  signal (%s) peer=%s,\n", sr.Action, sr.Peer))
			} else {
				b.WriteString(fmt.Sprintf("  signal (%s),\n", sr.Action))
			}
		}
		b.WriteString("\n")
	}

	// File rules
	if len(p.FileRules) > 0 {
		b.WriteString("  # File access rules\n")
		for _, fr := range p.FileRules {
			if fr.Comment != "" {
				b.WriteString(fmt.Sprintf("  %s %s, # %s\n", fr.Path, fr.Permissions, fr.Comment))
			} else {
				b.WriteString(fmt.Sprintf("  %s %s,\n", fr.Path, fr.Permissions))
			}
		}
		b.WriteString("\n")
	}

	// Deny rules
	if len(p.DenyRules) > 0 {
		b.WriteString("  # Explicit deny rules\n")
		for _, dr := range p.DenyRules {
			b.WriteString(fmt.Sprintf("  %s\n", dr))
		}
		b.WriteString("\n")
	}

	b.WriteString("}\n")

	return b.String()
}

// pathDir returns the directory portion of a path
func pathDir(path string) string {
	idx := strings.LastIndex(path, "/")
	if idx <= 0 {
		return "/"
	}
	return path[:idx]
}

// contains checks if a string slice contains a value
func contains(s []string, v string) bool {
	for _, item := range s {
		if item == v {
			return true
		}
	}
	return false
}

// deduplicateFileRules removes duplicate file rules by path
func deduplicateFileRules(rules []AppArmorFileRule) []AppArmorFileRule {
	seen := make(map[string]bool)
	var result []AppArmorFileRule
	for _, r := range rules {
		key := r.Path + ":" + r.Permissions
		if !seen[key] {
			seen[key] = true
			result = append(result, r)
		}
	}
	return result
}
