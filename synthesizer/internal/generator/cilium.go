// cilium.go generates CiliumNetworkPolicy resources with L7 rules
// from behavioral profiles. Extends standard NetworkPolicy with
// HTTP path/method filtering, DNS-based FQDN rules, and Kafka topic
// restrictions.
package generator

import (
	"fmt"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// CiliumNetworkPolicy represents a CiliumNetworkPolicy CRD
type CiliumNetworkPolicy struct {
	APIVersion string                  `yaml:"apiVersion" json:"apiVersion"`
	Kind       string                  `yaml:"kind" json:"kind"`
	Metadata   PolicyMetadata          `yaml:"metadata" json:"metadata"`
	Spec       CiliumNetworkPolicySpec `yaml:"spec" json:"spec"`
}

type CiliumNetworkPolicySpec struct {
	EndpointSelector CiliumEndpointSelector `yaml:"endpointSelector" json:"endpointSelector"`
	Ingress          []CiliumIngressRule     `yaml:"ingress,omitempty" json:"ingress,omitempty"`
	Egress           []CiliumEgressRule      `yaml:"egress,omitempty" json:"egress,omitempty"`
}

type CiliumEndpointSelector struct {
	MatchLabels map[string]string `yaml:"matchLabels" json:"matchLabels"`
}

type CiliumIngressRule struct {
	FromEndpoints []CiliumEndpointSelector `yaml:"fromEndpoints,omitempty" json:"fromEndpoints,omitempty"`
	FromCIDR      []string                 `yaml:"fromCIDR,omitempty" json:"fromCIDR,omitempty"`
	ToPorts       []CiliumPortRule         `yaml:"toPorts,omitempty" json:"toPorts,omitempty"`
}

type CiliumEgressRule struct {
	ToEndpoints []CiliumEndpointSelector `yaml:"toEndpoints,omitempty" json:"toEndpoints,omitempty"`
	ToCIDR      []string                 `yaml:"toCIDR,omitempty" json:"toCIDR,omitempty"`
	ToFQDNs     []CiliumFQDNRule         `yaml:"toFQDNs,omitempty" json:"toFQDNs,omitempty"`
	ToPorts     []CiliumPortRule         `yaml:"toPorts,omitempty" json:"toPorts,omitempty"`
}

type CiliumPortRule struct {
	Ports []CiliumPort       `yaml:"ports" json:"ports"`
	Rules *CiliumL7Rules     `yaml:"rules,omitempty" json:"rules,omitempty"`
}

type CiliumPort struct {
	Port     string `yaml:"port" json:"port"`
	Protocol string `yaml:"protocol" json:"protocol"`
}

type CiliumL7Rules struct {
	HTTP  []CiliumHTTPRule  `yaml:"http,omitempty" json:"http,omitempty"`
	Kafka []CiliumKafkaRule `yaml:"kafka,omitempty" json:"kafka,omitempty"`
	DNS   []CiliumDNSRule   `yaml:"dns,omitempty" json:"dns,omitempty"`
}

type CiliumHTTPRule struct {
	Method  string            `yaml:"method,omitempty" json:"method,omitempty"`
	Path    string            `yaml:"path,omitempty" json:"path,omitempty"`
	Headers map[string]string `yaml:"headers,omitempty" json:"headers,omitempty"`
}

type CiliumKafkaRule struct {
	APIKey     string `yaml:"apiKey,omitempty" json:"apiKey,omitempty"`
	APIVersion string `yaml:"apiVersion,omitempty" json:"apiVersion,omitempty"`
	Topic      string `yaml:"topic,omitempty" json:"topic,omitempty"`
}

type CiliumDNSRule struct {
	MatchName    string `yaml:"matchName,omitempty" json:"matchName,omitempty"`
	MatchPattern string `yaml:"matchPattern,omitempty" json:"matchPattern,omitempty"`
}

type CiliumFQDNRule struct {
	MatchName    string `yaml:"matchName,omitempty" json:"matchName,omitempty"`
	MatchPattern string `yaml:"matchPattern,omitempty" json:"matchPattern,omitempty"`
}

// CiliumGenerator creates CiliumNetworkPolicy CRDs from profiles
type CiliumGenerator struct {
	config GeneratorConfig
}

func NewCiliumGenerator(cfg GeneratorConfig) *CiliumGenerator {
	return &CiliumGenerator{config: cfg}
}

// Generate creates a CiliumNetworkPolicy from a behavioral profile
func (g *CiliumGenerator) Generate(profile *BehaviorProfile) (*CiliumNetworkPolicy, error) {
	policy := &CiliumNetworkPolicy{
		APIVersion: "cilium.io/v2",
		Kind:       "CiliumNetworkPolicy",
		Metadata: PolicyMetadata{
			Name:      fmt.Sprintf("aegis-cilium-%s", sanitizeName(profile.PodName)),
			Namespace: profile.Namespace,
			Labels: map[string]string{
				"app.kubernetes.io/managed-by": "aegis",
				"aegis.io/profile-id":          profile.ID,
				"aegis.io/policy-type":         "cilium",
			},
			Annotations: map[string]string{
				"aegis.io/generated-at": profile.GeneratedAt,
				"aegis.io/risk-score":   fmt.Sprintf("%.2f", profile.RiskScore),
			},
		},
		Spec: CiliumNetworkPolicySpec{
			EndpointSelector: CiliumEndpointSelector{
				MatchLabels: profile.PodLabels,
			},
		},
	}

	// Generate ingress rules
	policy.Spec.Ingress = g.generateIngress(profile)

	// Generate egress rules with L7 visibility
	policy.Spec.Egress = g.generateEgress(profile)

	return policy, nil
}

// generateIngress creates Cilium ingress rules
func (g *CiliumGenerator) generateIngress(profile *BehaviorProfile) []CiliumIngressRule {
	var rules []CiliumIngressRule

	if len(profile.NetworkProfile.IngressPorts) == 0 {
		return rules
	}

	var ports []CiliumPort
	for _, port := range profile.NetworkProfile.IngressPorts {
		ports = append(ports, CiliumPort{
			Port:     fmt.Sprintf("%d", port),
			Protocol: "TCP",
		})
	}

	// Add L7 HTTP rules for HTTP ports
	var httpRules []CiliumHTTPRule
	for _, port := range profile.NetworkProfile.IngressPorts {
		if port == 80 || port == 8080 || port == 8443 || port == 443 {
			// Allow standard HTTP methods observed
			httpRules = append(httpRules,
				CiliumHTTPRule{Method: "GET"},
				CiliumHTTPRule{Method: "POST"},
				CiliumHTTPRule{Method: "PUT"},
				CiliumHTTPRule{Method: "DELETE"},
				CiliumHTTPRule{Method: "HEAD"},
			)
			break
		}
	}

	portRule := CiliumPortRule{
		Ports: ports,
	}
	if len(httpRules) > 0 {
		portRule.Rules = &CiliumL7Rules{
			HTTP: httpRules,
		}
	}

	rule := CiliumIngressRule{
		ToPorts: []CiliumPortRule{portRule},
	}

	// Add from-endpoint selectors if we know the source
	if profile.Namespace != "" {
		rule.FromEndpoints = []CiliumEndpointSelector{
			{
				MatchLabels: map[string]string{
					"k8s:io.kubernetes.pod.namespace": profile.Namespace,
				},
			},
		}
	}

	rules = append(rules, rule)
	return rules
}

// generateEgress creates Cilium egress rules with DNS-based FQDN filtering
func (g *CiliumGenerator) generateEgress(profile *BehaviorProfile) []CiliumEgressRule {
	var rules []CiliumEgressRule

	// DNS egress rule - allow observed domains
	if len(profile.NetworkProfile.DNSDomains) > 0 {
		var dnsRules []CiliumDNSRule
		var fqdnRules []CiliumFQDNRule

		domains := dedup(profile.NetworkProfile.DNSDomains)
		sort.Strings(domains)

		for _, domain := range domains {
			// Use wildcard for subdomains
			if strings.Count(domain, ".") >= 2 {
				baseDomain := getBaseDomain(domain)
				dnsRules = append(dnsRules, CiliumDNSRule{
					MatchPattern: fmt.Sprintf("*.%s", baseDomain),
				})
				fqdnRules = append(fqdnRules, CiliumFQDNRule{
					MatchPattern: fmt.Sprintf("*.%s", baseDomain),
				})
			} else {
				dnsRules = append(dnsRules, CiliumDNSRule{
					MatchName: domain,
				})
				fqdnRules = append(fqdnRules, CiliumFQDNRule{
					MatchName: domain,
				})
			}
		}

		// DNS query egress (port 53)
		dnsEgress := CiliumEgressRule{
			ToPorts: []CiliumPortRule{
				{
					Ports: []CiliumPort{
						{Port: "53", Protocol: "UDP"},
						{Port: "53", Protocol: "TCP"},
					},
					Rules: &CiliumL7Rules{
						DNS: deduplicateDNSRules(dnsRules),
					},
				},
			},
		}
		rules = append(rules, dnsEgress)

		// FQDN-based egress for observed domains
		fqdnEgress := CiliumEgressRule{
			ToFQDNs: deduplicateFQDNRules(fqdnRules),
			ToPorts: g.buildEgressPorts(profile),
		}
		rules = append(rules, fqdnEgress)
	}

	// CIDR-based egress for observed IP ranges
	if len(profile.NetworkProfile.InferredCIDRs) > 0 {
		cidrEgress := CiliumEgressRule{
			ToCIDR:  profile.NetworkProfile.InferredCIDRs,
			ToPorts: g.buildEgressPorts(profile),
		}
		rules = append(rules, cidrEgress)
	}

	// Allow kube-dns
	kubeDNSRule := CiliumEgressRule{
		ToEndpoints: []CiliumEndpointSelector{
			{
				MatchLabels: map[string]string{
					"k8s:k8s-app":                    "kube-dns",
					"k8s:io.kubernetes.pod.namespace": "kube-system",
				},
			},
		},
		ToPorts: []CiliumPortRule{
			{
				Ports: []CiliumPort{
					{Port: "53", Protocol: "UDP"},
					{Port: "53", Protocol: "TCP"},
				},
			},
		},
	}
	rules = append(rules, kubeDNSRule)

	return rules
}

// buildEgressPorts creates port rules from profile egress data
func (g *CiliumGenerator) buildEgressPorts(profile *BehaviorProfile) []CiliumPortRule {
	var portRules []CiliumPortRule

	portMap := make(map[string][]CiliumPort)
	for _, rule := range profile.NetworkProfile.EgressRules {
		proto := strings.ToUpper(rule.Protocol)
		key := proto
		portMap[key] = append(portMap[key], CiliumPort{
			Port:     fmt.Sprintf("%d", rule.Port),
			Protocol: proto,
		})
	}

	for _, ports := range portMap {
		// Deduplicate
		seen := make(map[string]bool)
		var dedupPorts []CiliumPort
		for _, p := range ports {
			key := fmt.Sprintf("%s:%s", p.Port, p.Protocol)
			if !seen[key] {
				seen[key] = true
				dedupPorts = append(dedupPorts, p)
			}
		}

		portRules = append(portRules, CiliumPortRule{
			Ports: dedupPorts,
		})
	}

	return portRules
}

// getBaseDomain extracts the base domain from a subdomain
func getBaseDomain(domain string) string {
	parts := strings.Split(domain, ".")
	if len(parts) <= 2 {
		return domain
	}
	return strings.Join(parts[len(parts)-2:], ".")
}

// deduplicateDNSRules removes duplicate DNS rules
func deduplicateDNSRules(rules []CiliumDNSRule) []CiliumDNSRule {
	seen := make(map[string]bool)
	var result []CiliumDNSRule
	for _, r := range rules {
		key := r.MatchName + ":" + r.MatchPattern
		if !seen[key] {
			seen[key] = true
			result = append(result, r)
		}
	}
	return result
}

// deduplicateFQDNRules removes duplicate FQDN rules
func deduplicateFQDNRules(rules []CiliumFQDNRule) []CiliumFQDNRule {
	seen := make(map[string]bool)
	var result []CiliumFQDNRule
	for _, r := range rules {
		key := r.MatchName + ":" + r.MatchPattern
		if !seen[key] {
			seen[key] = true
			result = append(result, r)
		}
	}
	return result
}

// RenderYAML serializes the CiliumNetworkPolicy to YAML
func (p *CiliumNetworkPolicy) RenderYAML() (string, error) {
	data, err := yaml.Marshal(p)
	if err != nil {
		return "", fmt.Errorf("failed to marshal CiliumNetworkPolicy: %w", err)
	}

	header := "# AEGIS Auto-Generated CiliumNetworkPolicy\n" +
		"# Includes L7 HTTP, DNS FQDN, and CIDR-based egress rules\n" +
		"# DO NOT EDIT - managed by aegis-operator\n" +
		"---\n"

	return header + string(data), nil
}
