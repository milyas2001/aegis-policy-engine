import React, { useEffect, useRef } from 'react';
import * as d3 from 'd3';

interface Props {
  profile: {
    podName: string;
    duration: number;
    syscalls: string[];
    egressPorts: number[];
  };
}

export function ProfileTimeline({ profile }: Props) {
  const chartRef = useRef<SVGSVGElement>(null);

  useEffect(() => {
    if (!chartRef.current) return;

    const width = 900;
    const height = 300;
    const margin = { top: 20, right: 30, bottom: 40, left: 50 };
    const innerW = width - margin.left - margin.right;
    const innerH = height - margin.top - margin.bottom;

    d3.select(chartRef.current).selectAll('*').remove();

    const svg = d3.select(chartRef.current)
      .attr('viewBox', `0 0 ${width} ${height}`);

    const g = svg.append('g')
      .attr('transform', `translate(${margin.left},${margin.top})`);

    // Generate synthetic timeline data
    const timePoints = 60;
    const data = Array.from({ length: timePoints }, (_, i) => ({
      time: i * (profile.duration / timePoints),
      syscalls: Math.floor(50 + Math.random() * 200 + (i > 40 ? 100 : 0)),
      network: Math.floor(5 + Math.random() * 30),
      fileOps: Math.floor(10 + Math.random() * 50),
    }));

    const x = d3.scaleLinear()
      .domain([0, profile.duration])
      .range([0, innerW]);

    const y = d3.scaleLinear()
      .domain([0, d3.max(data, d => d.syscalls) ?? 300])
      .nice()
      .range([innerH, 0]);

    // Grid lines
    g.append('g')
      .attr('opacity', 0.1)
      .call(d3.axisLeft(y).tickSize(-innerW).tickFormat(() => ''))
      .call(g => g.select('.domain').remove());

    // Area fills
    const syscallArea = d3.area<typeof data[0]>()
      .x(d => x(d.time))
      .y0(innerH)
      .y1(d => y(d.syscalls))
      .curve(d3.curveMonotoneX);

    g.append('path')
      .datum(data)
      .attr('fill', 'rgba(34, 197, 94, 0.1)')
      .attr('d', syscallArea);

    // Lines
    const syscallLine = d3.line<typeof data[0]>()
      .x(d => x(d.time))
      .y(d => y(d.syscalls))
      .curve(d3.curveMonotoneX);

    const networkLine = d3.line<typeof data[0]>()
      .x(d => x(d.time))
      .y(d => y(d.network * 5))
      .curve(d3.curveMonotoneX);

    const fileLine = d3.line<typeof data[0]>()
      .x(d => x(d.time))
      .y(d => y(d.fileOps * 3))
      .curve(d3.curveMonotoneX);

    g.append('path')
      .datum(data)
      .attr('fill', 'none')
      .attr('stroke', '#22c55e')
      .attr('stroke-width', 2)
      .attr('d', syscallLine);

    g.append('path')
      .datum(data)
      .attr('fill', 'none')
      .attr('stroke', '#3b82f6')
      .attr('stroke-width', 1.5)
      .attr('d', networkLine);

    g.append('path')
      .datum(data)
      .attr('fill', 'none')
      .attr('stroke', '#f59e0b')
      .attr('stroke-width', 1.5)
      .attr('d', fileLine);

    // Axes
    g.append('g')
      .attr('transform', `translate(0,${innerH})`)
      .call(d3.axisBottom(x).ticks(10).tickFormat(d => `${d}s`))
      .call(g => g.select('.domain').attr('stroke', '#374151'))
      .call(g => g.selectAll('.tick line').attr('stroke', '#374151'))
      .call(g => g.selectAll('.tick text').attr('fill', '#9ca3af').attr('font-size', '10'));

    g.append('g')
      .call(d3.axisLeft(y).ticks(5))
      .call(g => g.select('.domain').attr('stroke', '#374151'))
      .call(g => g.selectAll('.tick line').attr('stroke', '#374151'))
      .call(g => g.selectAll('.tick text').attr('fill', '#9ca3af').attr('font-size', '10'));

    // Axis labels
    g.append('text')
      .attr('x', innerW / 2)
      .attr('y', innerH + 35)
      .attr('text-anchor', 'middle')
      .attr('fill', '#6b7280')
      .attr('font-size', '11')
      .text('Time (seconds)');

    g.append('text')
      .attr('transform', 'rotate(-90)')
      .attr('x', -innerH / 2)
      .attr('y', -40)
      .attr('text-anchor', 'middle')
      .attr('fill', '#6b7280')
      .attr('font-size', '11')
      .text('Events / sec');

  }, [profile]);

  const events = [
    { time: '0s', event: 'Profiling started', type: 'info' },
    { time: '2s', event: 'eBPF tracers attached', type: 'info' },
    { time: '5s', event: 'First syscall batch captured', type: 'success' },
    { time: '12s', event: 'Network connections established', type: 'success' },
    { time: '30s', event: 'DNS queries captured', type: 'success' },
    { time: '45s', event: 'File access patterns stabilized', type: 'info' },
    { time: '200s', event: 'Anomalous execve detected', type: 'warning' },
    { time: '300s', event: 'Profiling complete', type: 'info' },
  ];

  return (
    <div className="space-y-6">
      <h2 className="text-lg font-semibold text-white">Profiling Timeline</h2>

      <div className="card">
        <h3 className="text-sm font-medium text-gray-400 mb-4">System Call Frequency Over Time</h3>
        <div className="flex items-center gap-6 mb-2 text-xs text-gray-500">
          <span className="flex items-center gap-1.5">
            <span className="w-3 h-0.5 bg-green-500 rounded" /> Syscalls
          </span>
          <span className="flex items-center gap-1.5">
            <span className="w-3 h-0.5 bg-blue-500 rounded" /> Network
          </span>
          <span className="flex items-center gap-1.5">
            <span className="w-3 h-0.5 bg-yellow-500 rounded" /> File I/O
          </span>
        </div>
        <svg ref={chartRef} className="w-full" />
      </div>

      <div className="card">
        <h3 className="text-sm font-medium text-gray-400 mb-4">Event Log</h3>
        <div className="space-y-3">
          {events.map((e, i) => (
            <div key={i} className="flex items-start gap-3">
              <span className="text-xs text-gray-600 font-mono w-12 text-right flex-shrink-0 pt-0.5">
                {e.time}
              </span>
              <div className={`w-2 h-2 rounded-full mt-1.5 flex-shrink-0 ${
                e.type === 'success' ? 'bg-green-500' :
                e.type === 'warning' ? 'bg-yellow-500' : 'bg-blue-500'
              }`} />
              <span className="text-sm text-gray-300">{e.event}</span>
            </div>
          ))}
        </div>
      </div>

      <div className="grid grid-cols-3 gap-4">
        <div className="card">
          <div className="text-xs text-gray-500 uppercase tracking-wider">Total Syscalls</div>
          <div className="text-2xl font-bold text-white mt-1">14,832</div>
          <div className="text-xs text-gray-600 mt-1">{profile.syscalls.length} unique</div>
        </div>
        <div className="card">
          <div className="text-xs text-gray-500 uppercase tracking-wider">Network Events</div>
          <div className="text-2xl font-bold text-white mt-1">1,247</div>
          <div className="text-xs text-gray-600 mt-1">{profile.egressPorts.length} egress ports</div>
        </div>
        <div className="card">
          <div className="text-xs text-gray-500 uppercase tracking-wider">Profiling Duration</div>
          <div className="text-2xl font-bold text-white mt-1">{profile.duration}s</div>
          <div className="text-xs text-gray-600 mt-1">5 minutes</div>
        </div>
      </div>
    </div>
  );
}
