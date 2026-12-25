'use client';

import React, { useRef, useEffect, useState } from 'react';
import { PacketLog } from '@/lib/types';
import { Terminal, Filter, ArrowDownCircle, ShieldCheck, ShieldAlert } from 'lucide-react';

interface TerminalPacketFeedProps {
  packets: PacketLog[];
}

export function TerminalPacketFeed({ packets }: TerminalPacketFeedProps) {
  const containerRef = useRef<HTMLDivElement>(null);
  const [filter, setFilter] = useState<'ALL' | 'DROP' | 'ALLOW'>('ALL');
  const [autoScroll, setAutoScroll] = useState<boolean>(true);
  const [history, setHistory] = useState<PacketLog[]>([]);

  // Accumulate packets into history
  useEffect(() => {
    if (packets && packets.length > 0) {
      setHistory((prev) => {
        const existingTs = new Set(prev.slice(-30).map((p) => `${p.timestamp}-${p.src_ip}-${p.src_port}`));
        const newUnique = packets.filter((p) => !existingTs.has(`${p.timestamp}-${p.src_ip}-${p.src_port}`));
        const merged = [...prev, ...newUnique];
        return merged.slice(-150);
      });
    }
  }, [packets]);

  // Auto scroll to bottom
  useEffect(() => {
    if (autoScroll && containerRef.current) {
      containerRef.current.scrollTop = containerRef.current.scrollHeight;
    }
  }, [history, autoScroll]);

  const filtered = history.filter((p) => {
    if (filter === 'DROP') return p.action === 'DROPPED';
    if (filter === 'ALLOW') return p.action !== 'DROPPED';
    return true;
  });

  return (
    <div className="relative w-full h-full min-h-[220px] bg-obsidian-950/80 border border-cyan-500/20 rounded-md backdrop-blur-md p-3.5 shadow-xl flex flex-col justify-between">
      {/* Corner HUD Ticks */}
      <div className="absolute top-0 left-0 w-2.5 h-2.5 border-t-2 border-l-2 border-cyan-400" />
      <div className="absolute top-0 right-0 w-2.5 h-2.5 border-t-2 border-r-2 border-cyan-400" />

      {/* Header */}
      <div className="flex items-center justify-between pb-1.5 border-b border-cyan-500/10 font-mono text-xs">
        <div className="flex items-center gap-1.5 font-bold uppercase text-slate-200">
          <Terminal className="w-4 h-4 text-cyan-400" />
          <span>Kernel Packet Stream Terminal</span>
        </div>

        {/* Filter and Auto-scroll controls */}
        <div className="flex items-center gap-2">
          <div className="flex items-center gap-1 text-[10px]">
            {(['ALL', 'DROP', 'ALLOW'] as const).map((f) => (
              <button
                key={f}
                onClick={() => setFilter(f)}
                className={`px-1.5 py-0.5 rounded font-bold transition-all border ${
                  filter === f
                    ? f === 'DROP'
                      ? 'bg-red-950/80 border-red-500 text-red-400'
                      : 'bg-cyan-950/80 border-cyan-400 text-cyan-300'
                    : 'bg-obsidian-900 border-slate-800 text-slate-500 hover:text-slate-300'
                }`}
              >
                {f}
              </button>
            ))}
          </div>

          <button
            onClick={() => setAutoScroll(!autoScroll)}
            title={autoScroll ? 'Lock Scrolling' : 'Enable Auto-scroll'}
            className={`p-1 rounded border transition-colors ${
              autoScroll
                ? 'bg-cyan-950/60 border-cyan-500/40 text-cyan-400'
                : 'bg-obsidian-900 border-slate-800 text-slate-500'
            }`}
          >
            <ArrowDownCircle className="w-3 h-3" />
          </button>
        </div>
      </div>

      {/* Terminal Lines Container */}
      <div
        ref={containerRef}
        className="flex-1 w-full overflow-y-auto max-h-[160px] my-1 font-mono text-[11px] space-y-1 scrollbar-thin select-text"
      >
        {filtered.length === 0 ? (
          <div className="text-slate-500 py-6 text-center text-[10px]">
            AWAITING KERNEL PACKET INGESTION FEED...
          </div>
        ) : (
          filtered.map((pkt, idx) => {
            const d = new Date(pkt.timestamp * 1000);
            const timeStr =
              d.toTimeString().split(' ')[0] +
              '.' +
              String(d.getMilliseconds()).padStart(3, '0');
            const isDrop = pkt.action === 'DROPPED';

            return (
              <div
                key={idx}
                className="flex items-center gap-2 py-0.5 px-1 hover:bg-slate-900/50 rounded leading-tight"
              >
                <span className="text-slate-500 text-[10px] select-none">{timeStr}</span>
                <span
                  className={`px-1 py-0.2 rounded text-[9px] font-bold tracking-wider ${
                    isDrop
                      ? 'bg-red-950 text-red-400 border border-red-500/50 shadow-neon-red'
                      : 'bg-emerald-950/70 text-emerald-400 border border-emerald-500/30'
                  }`}
                >
                  {isDrop ? '[DROP]' : '[ALLOW]'}
                </span>
                <span className="text-cyan-400 font-semibold text-[10px]">
                  {pkt.proto || 'RAW'}
                </span>
                <span className="text-slate-300 text-[10px] truncate max-w-[200px]">
                  {pkt.src_ip}{pkt.src_port ? `:${pkt.src_port}` : ''} → {pkt.dst_ip}{pkt.dst_port ? `:${pkt.dst_port}` : ''}
                </span>
                {pkt.flags && (
                  <span className="text-amber-400/90 text-[10px] hidden md:inline">
                    [{pkt.flags}]
                  </span>
                )}
                <span className="text-slate-500 text-[10px] ml-auto select-none">
                  {pkt.size}B
                </span>
              </div>
            );
          })
        )}
      </div>

      {/* Terminal Footer */}
      <div className="pt-1 border-t border-cyan-500/10 font-mono text-[9px] text-slate-500 flex justify-between">
        <span>LOG BUFFER: {filtered.length} FRAMES</span>
        <span>PACKET INSPECTION: L3/L4 REALTIME</span>
      </div>
    </div>
  );
}
