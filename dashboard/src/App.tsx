import React, { useState } from 'react';
import { AttackSurface } from './components/AttackSurface';
import { PolicyViewer } from './components/PolicyViewer';
import { ProfileTimeline } from './components/ProfileTimeline';
import { MitreMapping } from './components/MitreMapping';

type Tab = 'attack-surface' | 'policies' | 'timeline' | 'mitre';

const DEMO_PROFILE = {
  id: 'prof-abc123',
  podName: 'nginx-deployment-7d4b8c96',
  namespace: 'production',
  riskScore: 0.35,
  status: 'Complete',
  duration: 300,
  syscalls: ['read', 'write', 'openat', 'close', 'socket', 'connect', 'bind', 'listen', 'accept', 'sendto', 'recvfrom', 'epoll_wait', 'clone', 'mmap', 'mprotect', 'brk', 'futex', 'stat', 'fstat'],
  egressPorts: [443, 5432, 6379, 53],
  ingressPorts: [80, 443],
  dnsDomains: ['api.example.com', 'db.internal.svc', 'redis.internal.svc', 'kube-dns.kube-system.svc'],
  filePaths: ['/etc/nginx/nginx.conf', '/var/log/nginx/access.log', '/var/log/nginx/error.log', '/usr/share/nginx/html/index.html', '/proc/self/status', '/dev/null', '/tmp/nginx.pid'],
  mitreTechniques: [
    { id: 'T1059', name: 'Command and Scripting Interpreter', tactic: 'Execution', confidence: 0.7 },
    { id: 'T1071', name: 'Application Layer Protocol', tactic: 'Command and Control', confidence: 0.4 },
    { id: 'T1046', name: 'Network Service Discovery', tactic: 'Discovery', confidence: 0.3 },
  ],
  networkNodes: [
    { id: 'pod', label: 'nginx', type: 'pod' as const, risk: 0.35 },
    { id: 'svc-api', label: 'api.example.com', type: 'external' as const, risk: 0.2 },
    { id: 'svc-db', label: 'PostgreSQL', type: 'service' as const, risk: 0.1 },
    { id: 'svc-redis', label: 'Redis', type: 'service' as const, risk: 0.05 },
    { id: 'svc-dns', label: 'kube-dns', type: 'service' as const, risk: 0.0 },
    { id: 'ingress', label: 'Ingress', type: 'ingress' as const, risk: 0.5 },
    { id: 'internet', label: 'Internet', type: 'external' as const, risk: 0.8 },
  ],
  networkLinks: [
    { source: 'internet', target: 'ingress', port: 443, protocol: 'HTTPS' },
    { source: 'ingress', target: 'pod', port: 80, protocol: 'HTTP' },
    { source: 'pod', target: 'svc-api', port: 443, protocol: 'HTTPS' },
    { source: 'pod', target: 'svc-db', port: 5432, protocol: 'TCP' },
    { source: 'pod', target: 'svc-redis', port: 6379, protocol: 'TCP' },
    { source: 'pod', target: 'svc-dns', port: 53, protocol: 'UDP' },
  ],
};

export default function App() {
  const [activeTab, setActiveTab] = useState<Tab>('attack-surface');

  const tabs: { id: Tab; label: string }[] = [
    { id: 'attack-surface', label: 'Attack Surface' },
    { id: 'policies', label: 'Policies' },
    { id: 'timeline', label: 'Timeline' },
    { id: 'mitre', label: 'MITRE ATT&CK' },
  ];

  const riskColor = DEMO_PROFILE.riskScore > 0.7 ? 'text-red-400' : DEMO_PROFILE.riskScore > 0.4 ? 'text-yellow-400' : 'text-green-400';
  const riskBadge = DEMO_PROFILE.riskScore > 0.7 ? 'badge-red' : DEMO_PROFILE.riskScore > 0.4 ? 'badge-yellow' : 'badge-green';

  return (
    <div className="min-h-screen bg-dark-bg">
      {/* Header */}
      <header className="border-b border-dark-border bg-dark-card/80 backdrop-blur-sm sticky top-0 z-50">
        <div className="max-w-screen-2xl mx-auto px-6 py-4">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-4">
              <div className="flex items-center gap-2">
                <svg className="w-8 h-8 text-aegis-500" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
                  <path d="M12 2L3 7v6c0 5.55 3.84 10.74 9 12 5.16-1.26 9-6.45 9-12V7l-9-5z" />
                  <path d="M9 12l2 2 4-4" />
                </svg>
                <h1 className="text-xl font-bold text-white tracking-tight">AEGIS</h1>
              </div>
              <span className="text-sm text-gray-500">Autonomous eBPF Security Policy Synthesizer</span>
            </div>
            <div className="flex items-center gap-4">
              <span className={`badge ${riskBadge}`}>
                Risk: {(DEMO_PROFILE.riskScore * 100).toFixed(0)}%
              </span>
              <span className="badge badge-green">
                {DEMO_PROFILE.status}
              </span>
            </div>
          </div>
        </div>
      </header>

      {/* Stats Bar */}
      <div className="border-b border-dark-border bg-dark-surface">
        <div className="max-w-screen-2xl mx-auto px-6 py-3">
          <div className="grid grid-cols-5 gap-6">
            <StatCard label="Pod" value={DEMO_PROFILE.podName} sub={DEMO_PROFILE.namespace} />
            <StatCard label="Syscalls" value={String(DEMO_PROFILE.syscalls.length)} sub="unique observed" />
            <StatCard label="Egress Ports" value={DEMO_PROFILE.egressPorts.join(', ')} sub="outbound" />
            <StatCard label="Ingress Ports" value={DEMO_PROFILE.ingressPorts.join(', ')} sub="listening" />
            <StatCard label="DNS Domains" value={String(DEMO_PROFILE.dnsDomains.length)} sub="queried" />
          </div>
        </div>
      </div>

      {/* Tab Navigation */}
      <div className="border-b border-dark-border">
        <div className="max-w-screen-2xl mx-auto px-6">
          <nav className="flex gap-1">
            {tabs.map(tab => (
              <button
                key={tab.id}
                onClick={() => setActiveTab(tab.id)}
                className={`px-4 py-3 text-sm font-medium border-b-2 transition-colors ${
                  activeTab === tab.id
                    ? 'border-aegis-500 text-aegis-400'
                    : 'border-transparent text-gray-400 hover:text-gray-200 hover:border-gray-600'
                }`}
              >
                {tab.label}
              </button>
            ))}
          </nav>
        </div>
      </div>

      {/* Content */}
      <main className="max-w-screen-2xl mx-auto px-6 py-6">
        {activeTab === 'attack-surface' && (
          <AttackSurface nodes={DEMO_PROFILE.networkNodes} links={DEMO_PROFILE.networkLinks} />
        )}
        {activeTab === 'policies' && (
          <PolicyViewer profile={DEMO_PROFILE} />
        )}
        {activeTab === 'timeline' && (
          <ProfileTimeline profile={DEMO_PROFILE} />
        )}
        {activeTab === 'mitre' && (
          <MitreMapping techniques={DEMO_PROFILE.mitreTechniques} />
        )}
      </main>
    </div>
  );
}

function StatCard({ label, value, sub }: { label: string; value: string; sub: string }) {
  return (
    <div>
      <div className="text-xs text-gray-500 uppercase tracking-wider">{label}</div>
      <div className="text-sm font-medium text-white truncate mt-0.5">{value}</div>
      <div className="text-xs text-gray-600">{sub}</div>
    </div>
  );
}
