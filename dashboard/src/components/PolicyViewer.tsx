import React, { useState } from 'react';

interface Props {
  profile: {
    podName: string;
    namespace: string;
    syscalls: string[];
    egressPorts: number[];
    ingressPorts: number[];
    filePaths: string[];
    dnsDomains: string[];
  };
}

type PolicyType = 'networkpolicy' | 'seccomp' | 'apparmor' | 'tetragon' | 'cilium';

export function PolicyViewer({ profile }: Props) {
  const [activePolicy, setActivePolicy] = useState<PolicyType>('networkpolicy');

  const policies: { id: PolicyType; label: string; lang: string }[] = [
    { id: 'networkpolicy', label: 'NetworkPolicy', lang: 'yaml' },
    { id: 'cilium', label: 'CiliumNetworkPolicy', lang: 'yaml' },
    { id: 'seccomp', label: 'Seccomp', lang: 'json' },
    { id: 'apparmor', label: 'AppArmor', lang: 'text' },
    { id: 'tetragon', label: 'Tetragon', lang: 'yaml' },
  ];

  const generateNetworkPolicy = (): string => {
    const ingressPorts = profile.ingressPorts.map(p => `      - protocol: TCP\n        port: ${p}`).join('\n');
    const egressPorts = profile.egressPorts.map(p => `      - protocol: TCP\n        port: ${p}`).join('\n');

    return `# AEGIS Auto-Generated Kubernetes NetworkPolicy
# Pod: ${profile.namespace}/${profile.podName}
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: aegis-${profile.podName}
  namespace: ${profile.namespace}
  labels:
    app.kubernetes.io/managed-by: aegis
spec:
  podSelector:
    matchLabels:
      app: ${profile.podName.split('-')[0]}
  policyTypes:
    - Ingress
    - Egress
  ingress:
    - ports:
${ingressPorts}
  egress:
    - ports:
      - protocol: UDP
        port: 53
      - protocol: TCP
        port: 53
    - ports:
${egressPorts}`;
  };

  const generateSeccomp = (): string => {
    const syscallList = profile.syscalls.map(s => `    "${s}"`).join(',\n');
    return `{
  "defaultAction": "SCMP_ACT_ERRNO",
  "architectures": [
    "SCMP_ARCH_X86_64",
    "SCMP_ARCH_AARCH64"
  ],
  "syscalls": [
    {
      "names": [
${syscallList}
      ],
      "action": "SCMP_ACT_ALLOW",
      "comment": "Observed syscalls from AEGIS profiling"
    },
    {
      "names": [
        "ptrace", "mount", "umount2", "pivot_root",
        "reboot", "kexec_load", "bpf", "perf_event_open",
        "init_module", "delete_module", "unshare"
      ],
      "action": "SCMP_ACT_ERRNO",
      "comment": "Dangerous syscalls - blocked"
    }
  ]
}`;
  };

  const generateAppArmor = (): string => {
    const fileRules = profile.filePaths.map(p => {
      if (p.includes('log')) return `  ${p} rw, # Log file`;
      if (p.includes('/dev/')) return `  ${p} rw, # Device`;
      if (p.includes('/proc/')) return `  ${p} r, # Proc filesystem`;
      return `  ${p} r, # Config/static file`;
    }).join('\n');

    return `# AEGIS Auto-Generated AppArmor Profile
# Pod: ${profile.namespace}/${profile.podName}

#include <tunables/global>

profile aegis-${profile.namespace}-${profile.podName} flags=(attach_disconnected,mediate_deleted) {
  #include <abstractions/base>
  #include <abstractions/nameservice>

  # Network access
  network inet stream,
  network inet6 stream,
  network inet dgram,
  network unix stream,

  # File access rules
  /usr/lib/** rm, # Shared libraries
  /lib/** rm, # Shared libraries
  /dev/null rw, # Null device
  /dev/urandom r, # Random device
${fileRules}
  /tmp/** rwk, # Temporary files

  # Explicit deny rules
  deny /etc/shadow rwklx,
  deny /proc/kcore rwklx,
  deny /sys/firmware/** rwklx,
  deny mount,
  deny ptrace,
}`;
  };

  const generateTetragon = (): string => {
    return `# AEGIS Auto-Generated Tetragon TracingPolicy
# Pod: ${profile.namespace}/${profile.podName}
---
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: aegis-${profile.podName}
  namespace: ${profile.namespace}
  labels:
    app.kubernetes.io/managed-by: aegis
spec:
  kprobes:
    - call: security_file_open
      syscall: false
      args:
        - index: 0
          type: file
      selectors:
        - matchArgs:
            - index: 0
              operator: Prefix
              values:
                - /etc/shadow
                - /proc/kcore
                - /root/.ssh
          matchActions:
            - action: Sigkill
    - call: sys_execve
      syscall: true
      args:
        - index: 0
          type: string
      selectors:
        - matchArgs:
            - index: 0
              operator: NotIn
              values:${profile.filePaths.filter(p => p.startsWith('/usr/') || p.startsWith('/bin/')).map(p => `\n                - ${p}`).join('')}
          matchActions:
            - action: Sigkill
    - call: tcp_connect
      syscall: false
      args:
        - index: 0
          type: sock
      return: true
      returnArg:
        index: 0
        type: int
      selectors:
        - matchActions:
            - action: Post`;
  };

  const generateCilium = (): string => {
    const dnsRules = profile.dnsDomains.map(d => `        - matchName: "${d}"`).join('\n');
    const egressPorts = profile.egressPorts.map(p => `            - port: "${p}"\n              protocol: TCP`).join('\n');

    return `# AEGIS Auto-Generated CiliumNetworkPolicy
# Pod: ${profile.namespace}/${profile.podName}
---
apiVersion: cilium.io/v2
kind: CiliumNetworkPolicy
metadata:
  name: aegis-cilium-${profile.podName}
  namespace: ${profile.namespace}
  labels:
    app.kubernetes.io/managed-by: aegis
spec:
  endpointSelector:
    matchLabels:
      app: ${profile.podName.split('-')[0]}
  ingress:
    - toPorts:
        - ports:${profile.ingressPorts.map(p => `\n            - port: "${p}"\n              protocol: TCP`).join('')}
  egress:
    - toPorts:
        - ports:
            - port: "53"
              protocol: UDP
          rules:
            dns:
${dnsRules}
    - toFQDNs:
${dnsRules}
      toPorts:
        - ports:
${egressPorts}
    - toEndpoints:
        - matchLabels:
            k8s:k8s-app: kube-dns
            k8s:io.kubernetes.pod.namespace: kube-system
      toPorts:
        - ports:
            - port: "53"
              protocol: UDP`;
  };

  const policyContent: Record<PolicyType, string> = {
    networkpolicy: generateNetworkPolicy(),
    seccomp: generateSeccomp(),
    apparmor: generateAppArmor(),
    tetragon: generateTetragon(),
    cilium: generateCilium(),
  };

  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between">
        <h2 className="text-lg font-semibold text-white">Generated Security Policies</h2>
        <div className="flex items-center gap-2">
          <span className="badge badge-green">Verified</span>
          <span className="badge badge-blue">5 policies</span>
        </div>
      </div>

      <div className="flex gap-2 flex-wrap">
        {policies.map(p => (
          <button
            key={p.id}
            onClick={() => setActivePolicy(p.id)}
            className={`px-3 py-1.5 text-sm rounded-lg transition-colors ${
              activePolicy === p.id
                ? 'bg-aegis-600/20 text-aegis-400 border border-aegis-600/50'
                : 'bg-dark-card text-gray-400 border border-dark-border hover:text-gray-200'
            }`}
          >
            {p.label}
          </button>
        ))}
      </div>

      <div className="card p-0 overflow-hidden">
        <div className="flex items-center justify-between px-4 py-2 bg-dark-surface border-b border-dark-border">
          <span className="text-xs text-gray-500 font-mono">
            {policies.find(p => p.id === activePolicy)?.label}
          </span>
          <button
            onClick={() => navigator.clipboard.writeText(policyContent[activePolicy])}
            className="text-xs text-gray-500 hover:text-gray-300 transition-colors"
          >
            Copy
          </button>
        </div>
        <pre className="p-4 text-sm font-mono text-gray-300 overflow-x-auto leading-relaxed max-h-[600px] overflow-y-auto">
          <code>{policyContent[activePolicy]}</code>
        </pre>
      </div>
    </div>
  );
}
