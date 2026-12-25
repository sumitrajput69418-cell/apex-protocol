'use client';

import React from 'react';
import { ActiveBan } from '@/lib/types';
import { Lock, Unlock, ShieldAlert, Timer } from 'lucide-react';

interface QuarantineTableProps {
  bans: ActiveBan[];
  onUnban: (ip: string) => Promise<unknown>;
}

export function QuarantineTable({ bans, onUnban }: QuarantineTableProps) {
  return (
    <div className="relative w-full h-full min-h-[220px] bg-obsidian-950/80 border border-cyan-500/20 rounded-md backdrop-blur-md p-3.5 shadow-xl flex flex-col justify-between">
      {/* Corner HUD Ticks */}
      <div className="absolute top-0 left-0 w-2.5 h-2.5 border-t-2 border-l-2 border-cyan-400" />
      <div className="absolute top-0 right-0 w-2.5 h-2.5 border-t-2 border-r-2 border-cyan-400" />

      {/* Header */}
      <div className="flex items-center justify-between pb-1.5 border-b border-cyan-500/10 font-mono text-xs">
        <div className="flex items-center gap-1.5 font-bold uppercase text-slate-200">
          <Lock className="w-4 h-4 text-red-400" />
          <span>Active Firewall Quarantine Table</span>
        </div>
        <div className="flex items-center gap-2">
          <span
            className={`px-2 py-0.5 rounded font-mono text-[10px] font-bold border ${
              bans.length > 0
                ? 'bg-red-950/60 border-red-500/40 text-red-400 shadow-neon-red'
                : 'bg-cyan-950/40 border-cyan-500/30 text-cyan-400'
            }`}
          >
            {bans.length} ACTIVE BANS
          </span>
        </div>
      </div>

      {/* Scrollable Table Content */}
      <div className="flex-1 w-full overflow-y-auto max-h-[160px] my-1 font-mono text-xs scrollbar-thin">
        {bans.length === 0 ? (
          <div className="flex flex-col items-center justify-center h-full min-h-[100px] text-slate-500 gap-1.5">
            <ShieldAlert className="w-6 h-6 text-slate-600" />
            <span className="text-[11px] tracking-wider uppercase font-semibold">
              NO ACTIVE BANS // SYSTEM NOMINAL
            </span>
          </div>
        ) : (
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="text-[10px] text-slate-500 border-b border-slate-800">
                <th className="py-1 px-2">HOST IP</th>
                <th className="py-1 px-2">DETECTION VECTOR</th>
                <th className="py-1 px-2">TTL COUNTDOWN</th>
                <th className="py-1 px-2 text-right">ACTION</th>
              </tr>
            </thead>
            <tbody>
              {bans.map((ban) => {
                const totalTtl = ban.initial_ttl || 300;
                const remaining = ban.remaining_ttl || 0;
                const percentage = Math.max(0, Math.min(100, (remaining / totalTtl) * 100));

                return (
                  <tr
                    key={ban.ip}
                    className="border-b border-slate-800/60 hover:bg-obsidian-900/60 transition-colors"
                  >
                    <td className="py-1.5 px-2 font-bold text-red-400 drop-shadow-[0_0_6px_rgba(239,68,68,0.4)]">
                      {ban.ip}
                    </td>
                    <td className="py-1.5 px-2 text-slate-300 text-[11px] max-w-[140px] truncate" title={ban.reason}>
                      {ban.reason}
                    </td>
                    <td className="py-1.5 px-2">
                      <div className="flex items-center gap-2">
                        <div className="w-20 bg-obsidian-900 border border-slate-800 rounded-full h-1.5 overflow-hidden">
                          <div
                            className="bg-amber-400 h-full rounded-full transition-all duration-300"
                            style={{ width: `${percentage}%` }}
                          />
                        </div>
                        <span className="text-[10px] text-amber-400 font-bold flex items-center gap-0.5">
                          <Timer className="w-2.5 h-2.5" />
                          {remaining}s
                        </span>
                      </div>
                    </td>
                    <td className="py-1.5 px-2 text-right">
                      <button
                        onClick={() => onUnban(ban.ip)}
                        className="flex items-center gap-1 ml-auto px-2 py-0.5 rounded text-[10px] font-bold text-cyan-400 bg-cyan-950/40 border border-cyan-500/40 hover:bg-cyan-500 hover:text-black transition-all active:scale-95"
                      >
                        <Unlock className="w-2.5 h-2.5" />
                        RELEASE
                      </button>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        )}
      </div>

      {/* Footer Safety Tag */}
      <div className="pt-1 border-t border-cyan-500/10 font-mono text-[9px] text-slate-500 flex justify-between">
        <span>SAFETY RAILS: RFC 1918 & 127.0.0.1 IMMUNE</span>
        <span>SUPERVISOR: OS KERNEL FIREWALL</span>
      </div>
    </div>
  );
}
