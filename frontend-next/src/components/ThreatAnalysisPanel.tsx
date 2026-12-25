'use client';

import React from 'react';
import { TelemetryFrame } from '@/lib/types';
import { Brain, Gauge, Info } from 'lucide-react';

const ACTION_TEXT: Record<string, string> = {
  MONITOR: 'Monitor - no action needed',
  ALERT: 'Alert - analyst should investigate',
  QUARANTINE: 'Quarantine source host',
  ALERT_ONLY_WHITELISTED: 'Alert only - host is whitelisted',
};

const riskColor = (r: number) => (r >= 70 ? 'text-red-400' : r >= 40 ? 'text-amber-400' : 'text-emerald-400');
const barColor = (r: number) => (r >= 70 ? 'bg-red-500' : r >= 40 ? 'bg-amber-400' : 'bg-emerald-500');

export function ThreatAnalysisPanel({ telemetry }: { telemetry: TelemetryFrame }) {
  const live = telemetry.threat;
  const ev = telemetry.latest_event; // an attack lasts ~200 ms on the wire, so keep the last incident on screen
  const ml = telemetry.ml;
  const risk = live?.risk_score ?? 0;

  return (
    <div className="relative w-full h-full min-h-[240px] bg-obsidian-950/80 border border-cyan-500/20 rounded-md backdrop-blur-md p-3.5 shadow-xl flex flex-col gap-2 font-mono text-xs">
      <div className="absolute top-0 left-0 w-2.5 h-2.5 border-t-2 border-l-2 border-cyan-400" />
      <div className="absolute top-0 right-0 w-2.5 h-2.5 border-t-2 border-r-2 border-cyan-400" />

      <div className="flex items-center justify-between pb-1.5 border-b border-cyan-500/10">
        <div className="flex items-center gap-1.5 font-bold uppercase text-slate-200">
          <Gauge className="w-4 h-4 text-cyan-400" />
          <span>Threat Analysis</span>
        </div>
        <span className="text-[10px] text-slate-500">
          {telemetry.mode === 'synthetic' ? 'SIMULATED TRAFFIC' : 'LIVE CAPTURE'}
        </span>
      </div>

      {/* Live risk */}
      <div>
        <div className="flex items-baseline justify-between">
          <span className="text-[10px] text-slate-500 uppercase">Current risk</span>
          <span className={`text-lg font-bold ${riskColor(risk)}`}>{risk}<span className="text-[10px] text-slate-500"> /100</span></span>
        </div>
        <div className="h-1.5 bg-slate-800 rounded overflow-hidden">
          <div className={`h-full ${barColor(risk)} transition-all duration-150`} style={{ width: `${risk}%` }} />
        </div>
      </div>

      {/* Last incident */}
      {ev ? (
        <div className="flex-1 border border-slate-800 rounded p-2 bg-slate-950/60 space-y-1">
          <div className="flex items-center justify-between">
            <span className="font-bold text-slate-100">{ev.attack_label}</span>
            <span className={`font-bold ${riskColor(ev.risk_score)}`}>{ev.risk_score}/100</span>
          </div>
          <div className="text-[10px] text-slate-400">
            #{ev.id} · {ev.source_ip ?? 'multiple sources'} · confidence <span className="text-cyan-300">{ev.confidence}%</span>
          </div>
          <div className="flex items-start gap-1 text-[11px] text-slate-300 leading-snug">
            <Info className="w-3 h-3 mt-0.5 shrink-0 text-cyan-400" />
            <span className="max-h-[72px] overflow-y-auto scrollbar-thin">{ev.reason}</span>
          </div>
          <div className="text-[10px]">
            <span className="text-slate-500">RECOMMENDED: </span>
            <span className="text-amber-300">{ACTION_TEXT[ev.recommended_action] ?? ev.recommended_action}</span>
            <span className="text-slate-500"> · TAKEN: </span>
            <span className="text-emerald-300">{ev.action_taken}</span>
          </div>
        </div>
      ) : (
        <div className="flex-1 flex items-center justify-center text-slate-500 text-[11px] uppercase tracking-wider border border-slate-800 rounded">
          No threats detected yet
        </div>
      )}

      {/* Engines */}
      <div className="grid grid-cols-2 gap-2 text-[10px]">
        <div className="border border-slate-800 rounded p-1.5">
          <div className="text-slate-500 uppercase">Statistical engine</div>
          <div className="text-cyan-300 font-bold">{(live?.stat_score ?? 0).toFixed(2)}</div>
        </div>
        <div className="border border-slate-800 rounded p-1.5">
          <div className="flex items-center gap-1 text-slate-500 uppercase"><Brain className="w-3 h-3" />Isolation Forest</div>
          {ml?.trained ? (
            <div className="text-cyan-300 font-bold">{(live?.ml_score ?? 0).toFixed(2)}</div>
          ) : (
            <div className="text-amber-300">learning {ml?.training_progress ?? 0}%</div>
          )}
        </div>
      </div>
    </div>
  );
}
