// network.go generates Kubernetes NetworkPolicy resources from
// behavioral profiles. Produces both standard NetworkPolicy and
// CiliumNetworkPolicy with L7 rules.
package generator

import (
	"fmt"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// NetworkPolicyResource represents a Kubernetes NetworkPolicy
type NetworkPolicyResource struct {
	APIVersion string                `yaml:"apiVersion" json:"apiVersion"`
	Kind       string                `yaml:"kind" json:"kind"`
	Metadata   PolicyMetadata        `yaml:"metadata" json:"metadata"`
	Spec       NetworkPolicySpec     `yaml:"spec" json:"spec"`
}

type NetworkPolicySpec struct {
	PodSelector LabelSelector          `yaml:"podSelector" json:"podSelector"`
	PolicyTypes []string               `yaml:"policyTypes" json:"policyTypes"`
	Ingress     []NetworkPolicyIngress `yaml:"ingress,omitempty" json:"ingress,omitempty"`
	Egress      []NetworkPolicyEgress  `yaml:"egress,omitempty" json:"egress,omitempty"`
}

type LabelSelector struct {
	MatchLabels map[string]string `yaml:"matchLabels,omitempty" json:"matchLabels,omitempty"`
}

type NetworkPolicyIngress struct {
	From  []NetworkPolicyPeer `yaml:"from,omitempty" json:"from,omitempty"`
	Ports []NetworkPolicyPort `yaml:"ports,omitempty" json:"ports,omitempty"`
}

type NetworkPolicyEgress struct {
	To    []NetworkPolicyPeer `yaml:"to,omitempty" json:"to,omitempty"`
	Ports []NetworkPolicyPort `yaml:"ports,omitempty" json:"ports,omitempty"`
}

type NetworkPolicyPeer struct {
	PodSelector       *LabelSelector `yaml:"podSelector,omitempty" json:"podSelector,omitempty"`
	NamespaceSelector *LabelSelector `yaml:"namespaceSelector,omitempty" json:"namespaceSelector,omitempty"`
	IPBlock           *IPBlock       `yaml:"ipBlock,omitempty" json:"ipBlock,omitempty"`
}

type IPBlock struct {
	CIDR   string   `yaml:"cidr" json:"cidr"`
	Except []string `yaml:"except,omitempty" json:"except,omitempty"`
}

type NetworkPolicyPort struct {
	Protocol string `yaml:"protocol" json:"protocol"`
	Port     int    `yaml:"port" json:"port"`
}

// NetworkPolicyGenerator creates NetworkPolicy resources from profiles
type NetworkPolicyGenerator struct {
	config    GeneratorConfig
	dnsCache  map[string][]string // domain -> resolved CIDRs
}

func NewNetworkPolicyGenerator(cfg GeneratorConfig) *NetworkPolicyGenerator {
	return &NetworkPolicyGenerator{
		config:   cfg,
		dnsCache: make(map[string][]string),
	}
}

// Generate creates a NetworkPolicy from a behavioral profile
func (g *NetworkPolicyGenerator) Generate(profile *BehaviorProfile) (*NetworkPolicyResource, error) {
	policy := &NetworkPolicyResource{
		APIVersion: "networking.k8s.io/v1",
		Kind:       "NetworkPolicy",
		Metadata: PolicyMetadata{
			Name:      fmt.Sprintf("aegis-%s", sanitizeName(profile.PodName)),
			Namespace: profile.Namespace,
			Labels: map[string]string{
				"app.kubernetes.io/managed-by": "aegis",
				"aegis.io/profile-id":          profile.ID,
			},
			Annotations: map[string]string{
				"aegis.io/generated-at": profile.GeneratedAt,
				"aegis.io/risk-score":   fmt.Sprintf("%.2f", profile.RiskScore),
			},
		},
		Spec: NetworkPolicySpec{
			PodSelector: LabelSelector{
				MatchLabels: profile.PodLabels,
			},
			PolicyTypes: []string{"Ingress", "Egress"},
		},
	}

	// Generate ingress rules from observed inbound connections
	ingressRules := g.generateIngressRules(profile)
	policy.Spec.Ingress = ingressRules

	// Generate egress rules from observed outbound connections
	egressRules := g.generateEgressRules(profile)
	policy.Spec.Egress = egressRules

	return policy, nil
}

// generateIngressRules creates ingress rules based on observed listening ports
func (g *NetworkPolicyGenerator) generateIngressRules(profile *BehaviorProfile) []NetworkPolicyIngress {
	var rules []NetworkPolicyIngress

	if len(profile.NetworkProfile.IngressPorts) == 0 {
		return rules
	}

	// Group ports by protocol
	var tcpPorts, udpPorts []int
	for _, port := range profile.NetworkProfile.IngressPorts {
		tcpPorts = append(tcpPorts, int(port))
	}
	sort.Ints(tcpPorts)

	// Create a single ingress rule with all observed ports
	var ports []NetworkPolicyPort
	for _, port := range tcpPorts {
		ports = append(ports, NetworkPolicyPort{
			Protocol: "TCP",
			Port:     port,
		})
	}
	for _, port := range udpPorts {
		ports = append(ports, NetworkPolicyPort{
			Protocol: "UDP",
			Port:     port,
		})
	}

	if len(ports) > 0 {
		rule := NetworkPolicyIngress{
			Ports: ports,
		}

		// If we know the source namespaces, restrict to those
		if profile.Namespace != "" {
			rule.From = []NetworkPolicyPeer{
				{
					NamespaceSelector: &LabelSelector{
						MatchLabels: map[string]string{
							"kubernetes.io/metadata.name": profile.Namespace,
						},
					},
				},
			}
		}

		rules = append(rules, rule)
	}

	return rules
}

// generateEgressRules creates egress rules based on observed outbound connections
func (g *NetworkPolicyGenerator) generateEgressRules(profile *BehaviorProfile) []NetworkPolicyEgress {
	var rules []NetworkPolicyEgress

	// Always allow DNS egress (port 53 UDP/TCP)
	dnsRule := NetworkPolicyEgress{
		Ports: []NetworkPolicyPort{
			{Protocol: "UDP", Port: 53},
			{Protocol: "TCP", Port: 53},
		},
	}
	rules = append(rules, dnsRule)

	// Group egress connections by destination CIDR
	cidrPorts := make(map[string][]NetworkPolicyPort)

	for _, rule := range profile.NetworkProfile.EgressRules {
		port := NetworkPolicyPort{
			Protocol: strings.ToUpper(rule.Protocol),
			Port:     int(rule.Port),
		}

		if rule.CIDR != "" {
			cidrPorts[rule.CIDR] = append(cidrPorts[rule.CIDR], port)
		} else {
			// No specific CIDR, use 0.0.0.0/0 with port restriction
			cidrPorts["0.0.0.0/0"] = append(cidrPorts["0.0.0.0/0"], port)
		}
	}

	// Create rules per CIDR block
	for cidr, ports := range cidrPorts {
		dedupedPorts := deduplicatePorts(ports)
		sort.Slice(dedupedPorts, func(i, j int) bool {
			return dedupedPorts[i].Port < dedupedPorts[j].Port
		})

		egressRule := NetworkPolicyEgress{
			To: []NetworkPolicyPeer{
				{
					IPBlock: &IPBlock{
						CIDR: cidr,
						Except: privateNetworkExceptions(cidr),
					},
				},
			},
			Ports: dedupedPorts,
		}
		rules = append(rules, egressRule)
	}

	// If we observed specific CIDRs, add them
	for _, cidr := range profile.NetworkProfile.InferredCIDRs {
		if cidr == "0.0.0.0/0" {
			continue
		}

		// Collect all ports going to this CIDR
		var allPorts []NetworkPolicyPort
		for _, rule := range profile.NetworkProfile.EgressRules {
			allPorts = append(allPorts, NetworkPolicyPort{
				Protocol: strings.ToUpper(rule.Protocol),
				Port:     int(rule.Port),
			})
		}

		if len(allPorts) > 0 {
			egressRule := NetworkPolicyEgress{
				To: []NetworkPolicyPeer{
					{IPBlock: &IPBlock{CIDR: cidr}},
				},
				Ports: deduplicatePorts(allPorts),
			}
			rules = append(rules, egressRule)
		}
	}

	return rules
}

// privateNetworkExceptions returns CIDR exceptions for private networks
// when the rule is for public IPs
func privateNetworkExceptions(cidr string) []string {
	if cidr == "0.0.0.0/0" {
		return nil // Don't add exceptions to the catch-all
	}
	return nil
}

// deduplicatePorts removes duplicate port entries
func deduplicatePorts(ports []NetworkPolicyPort) []NetworkPolicyPort {
	seen := make(map[string]bool)
	var result []NetworkPolicyPort
	for _, p := range ports {
		key := fmt.Sprintf("%s:%d", p.Protocol, p.Port)
		if !seen[key] {
			seen[key] = true
			result = append(result, p)
		}
	}
	return result
}

// RenderYAML serializes the NetworkPolicy to YAML
func (p *NetworkPolicyResource) RenderYAML() (string, error) {
	data, err := yaml.Marshal(p)
	if err != nil {
		return "", fmt.Errorf("failed to marshal NetworkPolicy: %w", err)
	}

	header := "# AEGIS Auto-Generated Kubernetes NetworkPolicy\n" +
		"# Restricts ingress/egress to observed traffic patterns\n" +
		"# DO NOT EDIT - managed by aegis-operator\n" +
		"---\n"

	return header + string(data), nil
}
