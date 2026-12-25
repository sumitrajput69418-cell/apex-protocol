'use client';

import React from 'react';
import { TelemetryFrame } from '@/lib/types';
import { formatNumber, formatInteger } from '@/lib/utils';
import {
  Shield,
  Gauge,
  TrendingUp,
  AlertTriangle,
  Lock,
  Layers,
  Activity,
  Cpu,
} from 'lucide-react';

interface HostDefenseKPIsProps {
  telemetry: TelemetryFrame;
}

export function HostDefenseKPIs({ telemetry }: HostDefenseKPIsProps) {
  const score = Math.max(0, Math.min(100, Math.round(telemetry.posture_score || 100)));
  const absZ = Math.abs(telemetry.z_score || 0);

  // SVG circular gauge calculation (Radius 50 -> Perimeter ~ 314.15)
  const radius = 50;
  const circumference = 2 * Math.PI * radius;
  const strokeDashoffset = circumference - (score / 100) * circumference;

  const isCritical = telemetry.status === 'critical' || telemetry.is_anomaly || score < 45;
  const isWarning = telemetry.status === 'warning' || score < 80;

  const statusColor = isCritical
    ? '#ef4444'
    : isWarning
    ? '#f59e0b'
    : '#00f0ff';

  const statusGlow = isCritical
    ? 'rgba(239, 68, 68, 0.45)'
    : isWarning
    ? 'rgba(245, 158, 11, 0.4)'
    : 'rgba(0, 240, 255, 0.35)';

  return (
    <div className="flex flex-col gap-3 h-full">
      {/* 1. Shield Health Posture Dial Card */}
      <div className="relative bg-obsidian-950/80 border border-cyan-500/20 rounded-md backdrop-blur-md p-4 shadow-xl flex flex-col items-center">
        {/* HUD Corner Ticks */}
        <div className="absolute top-0 left-0 w-2.5 h-2.5 border-t-2 border-l-2 border-cyan-400" />
        <div className="absolute top-0 right-0 w-2.5 h-2.5 border-t-2 border-r-2 border-cyan-400" />

        <div className="w-full flex items-center justify-between mb-2 font-mono text-xs">
          <span className="text-slate-400 uppercase tracking-wider flex items-center gap-1.5 font-semibold">
            <Shield className="w-3.5 h-3.5 text-cyan-400" />
            Shield Health Gauge
          </span>
          <span
            className="text-[10px] font-bold px-2 py-0.5 rounded border"
            style={{
              color: statusColor,
              borderColor: `${statusColor}66`,
              backgroundColor: `${statusColor}15`,
            }}
          >
            {isCritical ? 'CRITICAL' : isWarning ? 'WARNING' : 'OPTIMAL'}
          </span>
        </div>

        {/* Circular SVG Gauge */}
        <div className="relative w-36 h-36 my-1 flex items-center justify-center">
          <svg className="w-full h-full transform -rotate-90">
            {/* Background Track */}
            <circle
              cx="72"
              cy="72"
              r={radius}
              stroke="rgba(255, 255, 255, 0.08)"
              strokeWidth="9"
              fill="transparent"
            />
            {/* Value Arc */}
            <circle
              cx="72"
              cy="72"
              r={radius}
              stroke={statusColor}
              strokeWidth="9"
              strokeDasharray={circumference}
              strokeDashoffset={strokeDashoffset}
              strokeLinecap="round"
              fill="transparent"
              style={{
                transition: 'stroke-dashoffset 0.4s ease, stroke 0.3s ease',
                filter: `drop-shadow(0 0 8px ${statusGlow})`,
              }}
            />
          </svg>

          {/* Centered Metric Score */}
          <div className="absolute inset-0 flex flex-col items-center justify-center font-mono">
            <span
              className="font-display font-extrabold text-3xl tracking-tight"
              style={{ color: statusColor, textShadow: `0 0 12px ${statusGlow}` }}
            >
              {score}
            </span>
            <span className="text-[10px] text-slate-400 tracking-wider">
              POSTURE / 100
            </span>
          </div>
        </div>

        {/* Calibration Warm-up status */}
        <div className="w-full mt-2 pt-2 border-t border-cyan-500/10 font-mono text-[11px] flex justify-between items-center">
          <span className="text-slate-400 flex items-center gap-1">
            <Cpu className="w-3 h-3 text-cyan-400" />
            CALIBRATION:
          </span>
          {telemetry.is_warmed_up ? (
            <span className="text-emerald-400 font-bold">CALIBRATED (50/50)</span>
          ) : (
            <span className="text-amber-400 font-bold">
              WARMING ({telemetry.warm_up_progress || 0}%)
            </span>
          )}
        </div>
      </div>

      {/* 2. Influx PPS & Z-Score Dual KPI Cards */}
      <div className="grid grid-cols-2 gap-2">
        {/* Influx PPS */}
        <div className="bg-obsidian-950/80 border border-cyan-500/20 rounded-md backdrop-blur-md p-3 shadow-lg flex flex-col">
          <div className="flex items-center justify-between text-slate-400 font-mono text-[10px] uppercase">
            <span>INFLUX PPS</span>
            <Activity className="w-3 h-3 text-cyan-400" />
          </div>
          <div
            className="font-mono text-2xl font-bold mt-1"
            style={{ color: statusColor }}
          >
            {formatNumber(telemetry.pps, 1)}
          </div>
          <span className="text-slate-500 text-[9px] font-mono mt-auto">
            MODE: {telemetry.mode?.toUpperCase() || 'SYNTHETIC'}
          </span>
        </div>

        {/* Instantaneous Z-Score */}
        <div className="bg-obsidian-950/80 border border-cyan-500/20 rounded-md backdrop-blur-md p-3 shadow-lg flex flex-col">
          <div className="flex items-center justify-between text-slate-400 font-mono text-[10px] uppercase">
            <span>Z-SCORE</span>
            <TrendingUp className="w-3 h-3 text-cyan-400" />
          </div>
          <div
            className="font-mono text-2xl font-bold mt-1"
            style={{ color: statusColor }}
          >
            {telemetry.z_score >= 0 ? '+' : ''}
            {formatNumber(telemetry.z_score, 2)}σ
          </div>
          <span className="text-slate-500 text-[9px] font-mono mt-auto">
            {absZ > 3.0 ? 'OUTLIER DETECTED' : absZ > 1.8 ? 'ELEVATED DRIFT' : 'NOMINAL MOMENT'}
          </span>
        </div>
      </div>

      {/* 3. Rolling Moments (mu & sigma) & Quarantined Rules */}
      <div className="bg-obsidian-950/80 border border-cyan-500/20 rounded-md backdrop-blur-md p-3.5 shadow-lg flex flex-col gap-2.5 font-mono text-xs">
        <div className="text-slate-400 text-[11px] font-semibold flex items-center justify-between pb-1.5 border-b border-cyan-500/10">
          <span className="flex items-center gap-1.5 uppercase">
            <Layers className="w-3.5 h-3.5 text-cyan-400" />
            Statistical Moments
          </span>
          <span className="text-[10px] text-cyan-400">O(1) Welford</span>
        </div>

        <div className="grid grid-cols-2 gap-2 text-slate-300">
          <div className="p-2 rounded bg-obsidian-900/60 border border-slate-800">
            <div className="text-[10px] text-slate-500">MEAN (μ)</div>
            <div className="text-sm font-bold text-slate-200">
              {formatNumber(telemetry.mu, 2)}
            </div>
          </div>
          <div className="p-2 rounded bg-obsidian-900/60 border border-slate-800">
            <div className="text-[10px] text-slate-500">STD DEV (σ)</div>
            <div className="text-sm font-bold text-slate-200">
              {formatNumber(telemetry.sigma, 2)}
            </div>
          </div>
        </div>

        {/* Secondary Threat Indicators: SYN Ratio & Port Entropy */}
        <div className="grid grid-cols-2 gap-2 text-slate-300 pt-1">
          <div>
            <div className="text-[10px] text-slate-500">SYN RATIO</div>
            <div className={`text-xs font-bold ${telemetry.syn_ratio > 0.6 ? 'text-red-400' : 'text-slate-200'}`}>
              {(telemetry.syn_ratio * 100).toFixed(1)}%
            </div>
          </div>
          <div>
            <div className="text-[10px] text-slate-500">PORT ENTROPY</div>
            <div className={`text-xs font-bold ${telemetry.port_entropy > 3.5 ? 'text-amber-400' : 'text-slate-200'}`}>
              {formatNumber(telemetry.port_entropy, 2)} bits
            </div>
          </div>
        </div>

        {/* Quarantined Rule Count Banner */}
        <div className="mt-1 pt-2 border-t border-cyan-500/10 flex items-center justify-between">
          <span className="text-slate-400 text-[11px] flex items-center gap-1.5">
            <Lock className="w-3.5 h-3.5 text-red-400" />
            QUARANTINED RULES:
          </span>
          <span
            className={`font-bold px-2 py-0.5 rounded text-[11px] ${
              (telemetry.active_bans?.length || 0) > 0
                ? 'bg-red-950/60 text-red-400 border border-red-500/40 shadow-neon-red'
                : 'bg-cyan-950/40 text-cyan-400 border border-cyan-500/20'
            }`}
          >
            {telemetry.active_bans?.length || 0} ACTIVE
          </span>
        </div>
      </div>
    </div>
  );
}
