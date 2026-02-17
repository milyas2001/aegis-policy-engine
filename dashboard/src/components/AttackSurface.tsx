import React, { useEffect, useRef } from 'react';
import * as d3 from 'd3';

interface NetworkNode {
  id: string;
  label: string;
  type: 'pod' | 'service' | 'external' | 'ingress';
  risk: number;
}

interface NetworkLink {
  source: string;
  target: string;
  port: number;
  protocol: string;
}

interface Props {
  nodes: NetworkNode[];
  links: NetworkLink[];
}

interface SimNode extends d3.SimulationNodeDatum {
  id: string;
  label: string;
  type: 'pod' | 'service' | 'external' | 'ingress';
  risk: number;
}

interface SimLink extends d3.SimulationLinkDatum<SimNode> {
  port: number;
  protocol: string;
}

export function AttackSurface({ nodes, links }: Props) {
  const svgRef = useRef<SVGSVGElement>(null);
  const containerRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!svgRef.current || !containerRef.current) return;

    const container = containerRef.current;
    const width = container.clientWidth;
    const height = 560;

    // Clear previous render
    d3.select(svgRef.current).selectAll('*').remove();

    const svg = d3.select(svgRef.current)
      .attr('width', width)
      .attr('height', height)
      .attr('viewBox', `0 0 ${width} ${height}`);

    // Defs for gradients and markers
    const defs = svg.append('defs');

    // Arrow marker
    defs.append('marker')
      .attr('id', 'arrowhead')
      .attr('viewBox', '0 -5 10 10')
      .attr('refX', 30)
      .attr('refY', 0)
      .attr('markerWidth', 6)
      .attr('markerHeight', 6)
      .attr('orient', 'auto')
      .append('path')
      .attr('d', 'M0,-5L10,0L0,5')
      .attr('fill', '#4b5563');

    // Glow filter
    const filter = defs.append('filter')
      .attr('id', 'glow')
      .attr('x', '-50%')
      .attr('y', '-50%')
      .attr('width', '200%')
      .attr('height', '200%');
    filter.append('feGaussianBlur')
      .attr('stdDeviation', '3')
      .attr('result', 'coloredBlur');
    const feMerge = filter.append('feMerge');
    feMerge.append('feMergeNode').attr('in', 'coloredBlur');
    feMerge.append('feMergeNode').attr('in', 'SourceGraphic');

    // Radial gradient for background
    const bgGrad = defs.append('radialGradient')
      .attr('id', 'bg-gradient')
      .attr('cx', '50%')
      .attr('cy', '50%')
      .attr('r', '50%');
    bgGrad.append('stop').attr('offset', '0%').attr('stop-color', '#0f1923');
    bgGrad.append('stop').attr('offset', '100%').attr('stop-color', '#0a0e17');

    svg.append('rect')
      .attr('width', width)
      .attr('height', height)
      .attr('fill', 'url(#bg-gradient)')
      .attr('rx', 12);

    // Grid pattern
    const gridGroup = svg.append('g').attr('opacity', 0.05);
    for (let x = 0; x < width; x += 40) {
      gridGroup.append('line')
        .attr('x1', x).attr('y1', 0)
        .attr('x2', x).attr('y2', height)
        .attr('stroke', '#6b7280');
    }
    for (let y = 0; y < height; y += 40) {
      gridGroup.append('line')
        .attr('x1', 0).attr('y1', y)
        .attr('x2', width).attr('y2', y)
        .attr('stroke', '#6b7280');
    }

    // Prepare simulation data
    const simNodes: SimNode[] = nodes.map(n => ({ ...n }));
    const simLinks: SimLink[] = links.map(l => ({
      source: l.source,
      target: l.target,
      port: l.port,
      protocol: l.protocol,
    }));

    // Force simulation
    const simulation = d3.forceSimulation<SimNode>(simNodes)
      .force('link', d3.forceLink<SimNode, SimLink>(simLinks)
        .id(d => d.id)
        .distance(140))
      .force('charge', d3.forceManyBody().strength(-400))
      .force('center', d3.forceCenter(width / 2, height / 2))
      .force('collision', d3.forceCollide().radius(50));

    // Draw links
    const linkGroup = svg.append('g');
    const link = linkGroup.selectAll<SVGLineElement, SimLink>('line')
      .data(simLinks)
      .join('line')
      .attr('stroke', '#374151')
      .attr('stroke-width', 1.5)
      .attr('stroke-dasharray', (d: SimLink) => d.protocol === 'UDP' ? '5,5' : 'none')
      .attr('marker-end', 'url(#arrowhead)');

    // Link labels
    const linkLabels = linkGroup.selectAll<SVGTextElement, SimLink>('text')
      .data(simLinks)
      .join('text')
      .attr('font-size', '10')
      .attr('fill', '#6b7280')
      .attr('text-anchor', 'middle')
      .text((d: SimLink) => `${d.protocol}:${d.port}`);

    // Draw nodes
    const nodeGroup = svg.append('g');
    const node = nodeGroup.selectAll<SVGGElement, SimNode>('g')
      .data(simNodes)
      .join('g')
      .style('cursor', 'pointer');

    // Node type to color mapping
    const typeColor = (type: string, risk: number): string => {
      if (risk > 0.6) return '#ef4444';
      if (risk > 0.3) return '#f59e0b';
      switch (type) {
        case 'pod': return '#22c55e';
        case 'service': return '#3b82f6';
        case 'external': return '#a855f7';
        case 'ingress': return '#f97316';
        default: return '#6b7280';
      }
    };

    const nodeRadius = (type: string): number => {
      switch (type) {
        case 'pod': return 28;
        case 'ingress': return 22;
        case 'external': return 20;
        default: return 20;
      }
    };

    // Outer glow ring
    node.append('circle')
      .attr('r', (d: SimNode) => nodeRadius(d.type) + 6)
      .attr('fill', 'none')
      .attr('stroke', (d: SimNode) => typeColor(d.type, d.risk))
      .attr('stroke-width', 1)
      .attr('opacity', 0.3)
      .attr('filter', 'url(#glow)');

    // Main node circle
    node.append('circle')
      .attr('r', (d: SimNode) => nodeRadius(d.type))
      .attr('fill', '#111827')
      .attr('stroke', (d: SimNode) => typeColor(d.type, d.risk))
      .attr('stroke-width', 2);

    // Node icon (shield for pod, server for service, globe for external)
    node.append('text')
      .attr('text-anchor', 'middle')
      .attr('dominant-baseline', 'central')
      .attr('font-size', (d: SimNode) => d.type === 'pod' ? '16' : '14')
      .attr('fill', (d: SimNode) => typeColor(d.type, d.risk))
      .text((d: SimNode) => {
        switch (d.type) {
          case 'pod': return '\u229A';      // circled ring
          case 'service': return '\u2630';   // trigram
          case 'external': return '\u2609';  // sun
          case 'ingress': return '\u21B7';   // arrow
          default: return '\u25CF';
        }
      });

    // Node labels
    node.append('text')
      .attr('text-anchor', 'middle')
      .attr('y', (d: SimNode) => nodeRadius(d.type) + 16)
      .attr('font-size', '11')
      .attr('font-weight', '500')
      .attr('fill', '#d1d5db')
      .text((d: SimNode) => d.label);

    // Risk label
    node.append('text')
      .attr('text-anchor', 'middle')
      .attr('y', (d: SimNode) => nodeRadius(d.type) + 28)
      .attr('font-size', '9')
      .attr('fill', (d: SimNode) => typeColor(d.type, d.risk))
      .text((d: SimNode) => d.risk > 0 ? `risk: ${(d.risk * 100).toFixed(0)}%` : '');

    // Drag behavior
    const drag = d3.drag<SVGGElement, SimNode>()
      .on('start', (event, d) => {
        if (!event.active) simulation.alphaTarget(0.3).restart();
        d.fx = d.x;
        d.fy = d.y;
      })
      .on('drag', (event, d) => {
        d.fx = event.x;
        d.fy = event.y;
      })
      .on('end', (event, d) => {
        if (!event.active) simulation.alphaTarget(0);
        d.fx = null;
        d.fy = null;
      });

    node.call(drag);

    // Tick function
    simulation.on('tick', () => {
      link
        .attr('x1', (d: SimLink) => (d.source as SimNode).x ?? 0)
        .attr('y1', (d: SimLink) => (d.source as SimNode).y ?? 0)
        .attr('x2', (d: SimLink) => (d.target as SimNode).x ?? 0)
        .attr('y2', (d: SimLink) => (d.target as SimNode).y ?? 0);

      linkLabels
        .attr('x', (d: SimLink) => (((d.source as SimNode).x ?? 0) + ((d.target as SimNode).x ?? 0)) / 2)
        .attr('y', (d: SimLink) => (((d.source as SimNode).y ?? 0) + ((d.target as SimNode).y ?? 0)) / 2 - 8);

      node.attr('transform', (d: SimNode) => `translate(${d.x ?? 0},${d.y ?? 0})`);
    });

    return () => {
      simulation.stop();
    };
  }, [nodes, links]);

  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between">
        <h2 className="text-lg font-semibold text-white">Attack Surface Graph</h2>
        <div className="flex items-center gap-4 text-xs text-gray-500">
          <span className="flex items-center gap-1.5">
            <span className="w-2.5 h-2.5 rounded-full bg-green-500" /> Pod
          </span>
          <span className="flex items-center gap-1.5">
            <span className="w-2.5 h-2.5 rounded-full bg-blue-500" /> Service
          </span>
          <span className="flex items-center gap-1.5">
            <span className="w-2.5 h-2.5 rounded-full bg-purple-500" /> External
          </span>
          <span className="flex items-center gap-1.5">
            <span className="w-2.5 h-2.5 rounded-full bg-orange-500" /> Ingress
          </span>
        </div>
      </div>
      <div ref={containerRef} className="card p-0 overflow-hidden">
        <svg ref={svgRef} className="w-full" style={{ minHeight: '560px' }} />
      </div>
    </div>
  );
}
