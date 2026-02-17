import React, { useState, useEffect, useRef } from 'react';
import * as d3 from 'd3';

interface Technique {
  id: string;
  name: string;
  tactic: string;
  confidence: number;
}

interface Props {
  techniques: Technique[];
}

const MITRE_TACTICS = [
  { id: 'initial-access', name: 'Initial Access', color: '#ef4444' },
  { id: 'execution', name: 'Execution', color: '#f97316' },
  { id: 'persistence', name: 'Persistence', color: '#f59e0b' },
  { id: 'privilege-escalation', name: 'Privilege Escalation', color: '#eab308' },
  { id: 'defense-evasion', name: 'Defense Evasion', color: '#84cc16' },
  { id: 'credential-access', name: 'Credential Access', color: '#22c55e' },
  { id: 'discovery', name: 'Discovery', color: '#14b8a6' },
  { id: 'lateral-movement', name: 'Lateral Movement', color: '#06b6d4' },
  { id: 'collection', name: 'Collection', color: '#3b82f6' },
  { id: 'command-and-control', name: 'Command and Control', color: '#6366f1' },
  { id: 'exfiltration', name: 'Exfiltration', color: '#8b5cf6' },
  { id: 'impact', name: 'Impact', color: '#a855f7' },
];

const FULL_TECHNIQUE_DB: Record<string, { tactic: string; techniques: { id: string; name: string }[] }> = {
  'Initial Access': {
    tactic: 'initial-access',
    techniques: [
      { id: 'T1190', name: 'Exploit Public-Facing Application' },
      { id: 'T1133', name: 'External Remote Services' },
      { id: 'T1078', name: 'Valid Accounts' },
    ],
  },
  'Execution': {
    tactic: 'execution',
    techniques: [
      { id: 'T1059', name: 'Command and Scripting Interpreter' },
      { id: 'T1610', name: 'Deploy Container' },
      { id: 'T1203', name: 'Exploitation for Client Execution' },
      { id: 'T1053', name: 'Scheduled Task/Job' },
    ],
  },
  'Persistence': {
    tactic: 'persistence',
    techniques: [
      { id: 'T1098', name: 'Account Manipulation' },
      { id: 'T1136', name: 'Create Account' },
      { id: 'T1543', name: 'Create or Modify System Process' },
    ],
  },
  'Privilege Escalation': {
    tactic: 'privilege-escalation',
    techniques: [
      { id: 'T1611', name: 'Escape to Host' },
      { id: 'T1068', name: 'Exploitation for Privilege Escalation' },
    ],
  },
  'Defense Evasion': {
    tactic: 'defense-evasion',
    techniques: [
      { id: 'T1070', name: 'Indicator Removal' },
      { id: 'T1036', name: 'Masquerading' },
      { id: 'T1027', name: 'Obfuscated Files or Information' },
    ],
  },
  'Credential Access': {
    tactic: 'credential-access',
    techniques: [
      { id: 'T1552', name: 'Unsecured Credentials' },
      { id: 'T1110', name: 'Brute Force' },
    ],
  },
  'Discovery': {
    tactic: 'discovery',
    techniques: [
      { id: 'T1046', name: 'Network Service Discovery' },
      { id: 'T1057', name: 'Process Discovery' },
      { id: 'T1083', name: 'File and Directory Discovery' },
      { id: 'T1082', name: 'System Information Discovery' },
    ],
  },
  'Lateral Movement': {
    tactic: 'lateral-movement',
    techniques: [
      { id: 'T1021', name: 'Remote Services' },
      { id: 'T1570', name: 'Lateral Tool Transfer' },
    ],
  },
  'Collection': {
    tactic: 'collection',
    techniques: [
      { id: 'T1560', name: 'Archive Collected Data' },
      { id: 'T1005', name: 'Data from Local System' },
    ],
  },
  'Command and Control': {
    tactic: 'command-and-control',
    techniques: [
      { id: 'T1071', name: 'Application Layer Protocol' },
      { id: 'T1105', name: 'Ingress Tool Transfer' },
      { id: 'T1572', name: 'Protocol Tunneling' },
    ],
  },
  'Exfiltration': {
    tactic: 'exfiltration',
    techniques: [
      { id: 'T1041', name: 'Exfiltration Over C2 Channel' },
      { id: 'T1567', name: 'Exfiltration Over Web Service' },
    ],
  },
  'Impact': {
    tactic: 'impact',
    techniques: [
      { id: 'T1485', name: 'Data Destruction' },
      { id: 'T1489', name: 'Service Stop' },
      { id: 'T1496', name: 'Resource Hijacking' },
    ],
  },
};

export function MitreMapping({ techniques }: Props) {
  const [selectedTactic, setSelectedTactic] = useState<string | null>(null);
  const [hoveredTechnique, setHoveredTechnique] = useState<string | null>(null);
  const heatmapRef = useRef<SVGSVGElement>(null);

  const detectedIds = new Set(techniques.map(t => t.id));

  const getTechniqueConfidence = (id: string): number => {
    const found = techniques.find(t => t.id === id);
    return found ? found.confidence : 0;
  };

  const confidenceColor = (confidence: number): string => {
    if (confidence >= 0.7) return 'bg-red-900/60 border-red-600/50 text-red-300';
    if (confidence >= 0.4) return 'bg-yellow-900/60 border-yellow-600/50 text-yellow-300';
    if (confidence > 0) return 'bg-blue-900/60 border-blue-600/50 text-blue-300';
    return 'bg-dark-surface border-dark-border text-gray-600';
  };

  const confidenceLabel = (confidence: number): string => {
    if (confidence >= 0.7) return 'High';
    if (confidence >= 0.4) return 'Medium';
    if (confidence > 0) return 'Low';
    return 'None';
  };

  // Heatmap visualization
  useEffect(() => {
    if (!heatmapRef.current) return;

    const width = 900;
    const height = 120;
    const margin = { top: 10, right: 20, bottom: 30, left: 20 };
    const innerW = width - margin.left - margin.right;

    d3.select(heatmapRef.current).selectAll('*').remove();

    const svg = d3.select(heatmapRef.current)
      .attr('viewBox', `0 0 ${width} ${height}`);

    const g = svg.append('g')
      .attr('transform', `translate(${margin.left},${margin.top})`);

    const cellWidth = innerW / MITRE_TACTICS.length;
    const cellHeight = 60;

    // Calculate max techniques per tactic for the heatmap
    const tacticData = MITRE_TACTICS.map(tactic => {
      const tacticName = tactic.name;
      const db = FULL_TECHNIQUE_DB[tacticName];
      const matchedTechniques = db ? db.techniques.filter(t => detectedIds.has(t.id)) : [];
      const maxConfidence = matchedTechniques.reduce((max, t) => {
        const conf = getTechniqueConfidence(t.id);
        return conf > max ? conf : max;
      }, 0);
      return {
        ...tactic,
        count: matchedTechniques.length,
        maxConfidence,
      };
    });

    // Color scale
    const colorScale = d3.scaleLinear<string>()
      .domain([0, 0.3, 0.7, 1])
      .range(['#1f2937', '#1e3a5f', '#854d0e', '#991b1b']);

    // Draw cells
    g.selectAll('rect')
      .data(tacticData)
      .join('rect')
      .attr('x', (_, i) => i * cellWidth + 1)
      .attr('y', 0)
      .attr('width', cellWidth - 2)
      .attr('height', cellHeight)
      .attr('rx', 4)
      .attr('fill', d => colorScale(d.maxConfidence))
      .attr('stroke', d => d.count > 0 ? d.color : '#374151')
      .attr('stroke-width', d => d.count > 0 ? 1.5 : 0.5)
      .attr('opacity', 0.9)
      .style('cursor', 'pointer')
      .on('click', (_, d) => setSelectedTactic(d.name === selectedTactic ? null : d.name));

    // Count labels
    g.selectAll('.count')
      .data(tacticData)
      .join('text')
      .attr('class', 'count')
      .attr('x', (_, i) => i * cellWidth + cellWidth / 2)
      .attr('y', cellHeight / 2 - 4)
      .attr('text-anchor', 'middle')
      .attr('dominant-baseline', 'central')
      .attr('fill', d => d.count > 0 ? '#e5e7eb' : '#4b5563')
      .attr('font-size', '16')
      .attr('font-weight', '700')
      .text(d => d.count > 0 ? d.count : '-');

    // Tactic labels
    g.selectAll('.tactic-label')
      .data(tacticData)
      .join('text')
      .attr('class', 'tactic-label')
      .attr('x', (_, i) => i * cellWidth + cellWidth / 2)
      .attr('y', cellHeight + 16)
      .attr('text-anchor', 'middle')
      .attr('fill', '#6b7280')
      .attr('font-size', '8')
      .text(d => d.name.length > 12 ? d.name.slice(0, 11) + '..' : d.name);

  }, [techniques, selectedTactic]);

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <h2 className="text-lg font-semibold text-white">MITRE ATT&CK Mapping</h2>
        <div className="flex items-center gap-3">
          <span className="badge badge-red">{techniques.filter(t => t.confidence >= 0.7).length} High</span>
          <span className="badge badge-yellow">{techniques.filter(t => t.confidence >= 0.4 && t.confidence < 0.7).length} Medium</span>
          <span className="badge badge-blue">{techniques.filter(t => t.confidence > 0 && t.confidence < 0.4).length} Low</span>
        </div>
      </div>

      {/* Heatmap Overview */}
      <div className="card">
        <h3 className="text-sm font-medium text-gray-400 mb-3">Tactic Coverage Heatmap</h3>
        <svg ref={heatmapRef} className="w-full" />
      </div>

      {/* Detected Techniques Detail */}
      <div className="card">
        <h3 className="text-sm font-medium text-gray-400 mb-4">Detected Techniques</h3>
        <div className="space-y-3">
          {techniques.map(tech => (
            <div
              key={tech.id}
              className={`p-4 rounded-lg border transition-all ${confidenceColor(tech.confidence)} ${
                hoveredTechnique === tech.id ? 'ring-1 ring-white/20' : ''
              }`}
              onMouseEnter={() => setHoveredTechnique(tech.id)}
              onMouseLeave={() => setHoveredTechnique(null)}
            >
              <div className="flex items-center justify-between">
                <div className="flex items-center gap-3">
                  <span className="font-mono text-xs opacity-70">{tech.id}</span>
                  <span className="text-sm font-medium">{tech.name}</span>
                </div>
                <div className="flex items-center gap-3">
                  <span className="text-xs opacity-70">{tech.tactic}</span>
                  <div className="flex items-center gap-2">
                    <div className="w-24 h-1.5 bg-black/30 rounded-full overflow-hidden">
                      <div
                        className={`h-full rounded-full transition-all ${
                          tech.confidence >= 0.7 ? 'bg-red-500' :
                          tech.confidence >= 0.4 ? 'bg-yellow-500' : 'bg-blue-500'
                        }`}
                        style={{ width: `${tech.confidence * 100}%` }}
                      />
                    </div>
                    <span className="text-xs font-mono w-10 text-right">
                      {(tech.confidence * 100).toFixed(0)}%
                    </span>
                  </div>
                </div>
              </div>

              {hoveredTechnique === tech.id && (
                <div className="mt-3 pt-3 border-t border-white/10 text-xs opacity-80 space-y-1">
                  <p>
                    <span className="font-medium">Confidence:</span> {confidenceLabel(tech.confidence)} -
                    Based on observed behavioral patterns during eBPF profiling.
                  </p>
                  <p>
                    <span className="font-medium">Mitigation:</span> AEGIS-generated policies restrict
                    the attack surface for this technique through syscall filtering, network segmentation,
                    and file access controls.
                  </p>
                </div>
              )}
            </div>
          ))}
        </div>
      </div>

      {/* Full ATT&CK Matrix */}
      <div className="card">
        <h3 className="text-sm font-medium text-gray-400 mb-4">ATT&CK Matrix (Container)</h3>
        <div className="overflow-x-auto">
          <div className="grid grid-cols-12 gap-1 min-w-[1200px]">
            {Object.entries(FULL_TECHNIQUE_DB).map(([tacticName, data]) => (
              <div key={tacticName} className="space-y-1">
                <div
                  className={`text-[9px] font-semibold text-center py-1.5 rounded cursor-pointer transition-colors ${
                    selectedTactic === tacticName
                      ? 'bg-aegis-600/20 text-aegis-400 border border-aegis-600/40'
                      : 'bg-dark-surface text-gray-400 border border-dark-border'
                  }`}
                  onClick={() => setSelectedTactic(tacticName === selectedTactic ? null : tacticName)}
                >
                  {tacticName.length > 14 ? tacticName.slice(0, 13) + '..' : tacticName}
                </div>
                {data.techniques.map(tech => {
                  const conf = getTechniqueConfidence(tech.id);
                  const isDetected = detectedIds.has(tech.id);
                  return (
                    <div
                      key={tech.id}
                      className={`text-[8px] p-1 rounded border transition-all cursor-default ${
                        isDetected
                          ? confidenceColor(conf)
                          : 'bg-dark-bg border-dark-border text-gray-700 hover:text-gray-500'
                      }`}
                      title={`${tech.id}: ${tech.name}${isDetected ? ` (${(conf * 100).toFixed(0)}%)` : ''}`}
                    >
                      <div className="font-mono">{tech.id}</div>
                      <div className="truncate">{tech.name}</div>
                    </div>
                  );
                })}
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* Risk Summary */}
      <div className="grid grid-cols-3 gap-4">
        <div className="card">
          <div className="text-xs text-gray-500 uppercase tracking-wider">Attack Vectors</div>
          <div className="text-2xl font-bold text-white mt-1">{techniques.length}</div>
          <div className="text-xs text-gray-600 mt-1">techniques detected</div>
        </div>
        <div className="card">
          <div className="text-xs text-gray-500 uppercase tracking-wider">Tactics Covered</div>
          <div className="text-2xl font-bold text-white mt-1">
            {new Set(techniques.map(t => t.tactic)).size}
          </div>
          <div className="text-xs text-gray-600 mt-1">of 12 total</div>
        </div>
        <div className="card">
          <div className="text-xs text-gray-500 uppercase tracking-wider">Avg Confidence</div>
          <div className="text-2xl font-bold text-white mt-1">
            {techniques.length > 0
              ? (techniques.reduce((a, t) => a + t.confidence, 0) / techniques.length * 100).toFixed(0)
              : 0}%
          </div>
          <div className="text-xs text-gray-600 mt-1">detection certainty</div>
        </div>
      </div>
    </div>
  );
}
