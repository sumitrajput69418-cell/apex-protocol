'use client';

import React, { useState } from 'react';
import { SecurityEvent } from '@/lib/types';
import { Database } from 'lucide-react';

const sevClass = (r: number) =>
  r >= 70 ? 'text-red-400' : r >= 40 ? 'text-amber-400' : 'text-emerald-400';

export function EventHistoryTable({ events, total }: { events: SecurityEvent[]; total: number }) {
  const [open, setOpen] = useState<number | null>(null);

  return (
    <div className="relative w-full h-full min-h-[240px] bg-obsidian-950/80 border border-cyan-500/20 rounded-md backdrop-blur-md p-3.5 shadow-xl flex flex-col font-mono text-xs">
      <div className="absolute top-0 left-0 w-2.5 h-2.5 border-t-2 border-l-2 border-cyan-400" />
      <div className="absolute top-0 right-0 w-2.5 h-2.5 border-t-2 border-r-2 border-cyan-400" />
      <div className="flex items-center justify-between pb-1.5 border-b border-cyan-500/10">
        <div className="flex items-center gap-1.5 font-bold uppercase text-slate-200">
          <Database className="w-4 h-4 text-cyan-400" />
          <span>Attack History (SQLite)</span>
        </div>
        <span className="px-2 py-0.5 rounded text-[10px] font-bold border bg-cyan-950/40 border-cyan-500/30 text-cyan-400">
          {Math.max(total, events.length)} EVENTS
        </span>
      </div>

      <div className="flex-1 overflow-y-auto max-h-[190px] my-1 scrollbar-thin">
        {events.length === 0 ? (
          <div className="h-full min-h-[100px] flex items-center justify-center text-slate-500 text-[11px] uppercase tracking-wider">
            No stored events
          </div>
        ) : (
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="text-[10px] text-slate-500 border-b border-slate-800">
                <th className="py-1 px-1">#</th>
                <th className="py-1 px-1">TIME</th>
                <th className="py-1 px-1">SOURCE</th>
                <th className="py-1 px-1">TYPE</th>
                <th className="py-1 px-1">RISK</th>
                <th className="py-1 px-1">ACTION</th>
              </tr>
            </thead>
            <tbody>
              {events.map((e) => (
                <React.Fragment key={e.id}>
                  <tr
                    onClick={() => setOpen(open === e.id ? null : e.id)}
                    className="cursor-pointer hover:bg-slate-900/60 border-b border-slate-900"
                  >
                    <td className="py-1 px-1 text-slate-500">{e.id}</td>
                    <td className="py-1 px-1 text-slate-400">{new Date(e.timestamp * 1000).toTimeString().slice(0, 8)}</td>
                    <td className="py-1 px-1 text-slate-200">{e.source_ip ?? '-'}</td>
                    <td className="py-1 px-1 text-cyan-300">{e.attack_type}</td>
                    <td className={`py-1 px-1 font-bold ${sevClass(e.risk_score)}`}>{e.risk_score}</td>
                    <td className="py-1 px-1 text-emerald-300 text-[10px]">{e.action_taken}</td>
                  </tr>
                  {open === e.id && (
                    <tr>
                      <td colSpan={6} className="px-2 py-1.5 bg-slate-950 text-[11px] text-slate-300 leading-snug">
                        {e.reason}
                        <div className="text-[10px] text-slate-500 mt-1">
                          confidence {e.confidence}% · stat {e.stat_score.toFixed(2)} · ML {e.ml_score.toFixed(2)} · z {e.z_score.toFixed(1)} · {e.traffic_mode}
                        </div>
                      </td>
                    </tr>
                  )}
                </React.Fragment>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </div>
  );
}
