'use client';

import React, { useState, useEffect } from 'react';
import { TelemetryFrame, ConnectionState } from '@/lib/types';
import { soundSynth } from '@/lib/sound';
import {
  Shield,
  Activity,
  Zap,
  Flame,
  Search,
  RotateCcw,
  Volume2,
  VolumeX,
  Wifi,
  WifiOff,
  Clock,
  Radio,
} from 'lucide-react';

interface HeaderProps {
  telemetry: TelemetryFrame;
  connectionState: ConnectionState;
  onBurst: () => Promise<unknown>;
  onSynFlood: () => Promise<unknown>;
  onPortScan: () => Promise<unknown>;
  onFlush: () => Promise<unknown>;
  isSimulating: string | null;
}

export function Header({
  telemetry,
  connectionState,
  onBurst,
  onSynFlood,
  onPortScan,
  onFlush,
  isSimulating,
}: HeaderProps) {
  const [soundEnabled, setSoundEnabled] = useState(false);
  const [currentTime, setCurrentTime] = useState('');

  // Clock ticking
  useEffect(() => {
    const updateTime = () => {
      const now = new Date();
      setCurrentTime(
        now.toISOString().replace('T', ' ').substring(0, 19) + ' UTC'
      );
    };
    updateTime();
    const interval = setInterval(updateTime, 1000);
    return () => clearInterval(interval);
  }, []);

  const handleToggleSound = () => {
    const next = soundSynth.toggle();
    setSoundEnabled(next);
  };

  const getStatusBadge = () => {
    if (telemetry.status === 'critical' || telemetry.is_anomaly) {
      return (
        <div className="flex items-center gap-1.5 px-3 py-1 bg-red-950/60 border border-red-500/50 rounded text-red-400 font-mono text-xs font-bold shadow-neon-red animate-pulse">
          <span className="w-2 h-2 rounded-full bg-red-500 shadow-neon-red" />
          CRITICAL IPS ENGAGED
        </div>
      );
    }
    if (telemetry.status === 'warning') {
      return (
        <div className="flex items-center gap-1.5 px-3 py-1 bg-amber-950/60 border border-amber-500/50 rounded text-amber-400 font-mono text-xs font-bold shadow-neon-amber">
          <span className="w-2 h-2 rounded-full bg-amber-500 shadow-neon-amber" />
          ELEVATED THREAT
        </div>
      );
    }
    return (
      <div className="flex items-center gap-1.5 px-3 py-1 bg-cyan-950/60 border border-cyan-500/40 rounded text-cyan-300 font-mono text-xs font-bold shadow-neon-cyan">
        <span className="w-2 h-2 rounded-full bg-cyan-400 shadow-neon-cyan animate-pulse" />
        NOMINAL POSTURE
      </div>
    );
  };

  return (
    <header className="relative w-full bg-obsidian-900/90 border border-cyan-500/20 rounded-md backdrop-blur-md px-4 py-3 mb-4 shadow-2xl flex flex-wrap items-center justify-between gap-4">
      {/* Top glowing edge line */}
      <div className="absolute top-0 left-0 right-0 h-[2px] bg-gradient-to-r from-transparent via-cyan-400 to-transparent" />

      {/* Brand & Posture Group */}
      <div className="flex items-center gap-4">
        <div className="flex items-center gap-2.5">
          <div className="p-2 rounded bg-cyan-950/50 border border-cyan-500/40 shadow-neon-cyan">
            <Shield className="w-5 h-5 text-cyan-400" />
          </div>
          <div>
            <div className="flex items-center gap-2">
              <h1 className="font-display font-extrabold text-base tracking-widest text-cyan-400 uppercase drop-shadow-[0_0_8px_rgba(0,240,255,0.4)]">
                APEX PROTOCOL
              </h1>
              <span className="text-[10px] font-mono px-1.5 py-0.2 rounded bg-slate-800/80 text-slate-300 border border-slate-700">
                v2.0 NEXT-GEN
              </span>
            </div>
            <p className="text-[10px] font-mono text-slate-400 tracking-wider">
              AUTONOMOUS HOST & EDGE REACTIVE IPS ENGINE
            </p>
          </div>
        </div>

        {/* Engine Posture Badge */}
        <div className="hidden sm:block">{getStatusBadge()}</div>
      </div>

      {/* Live System Clock & Delta-t */}
      <div className="hidden lg:flex items-center gap-5 font-mono text-xs text-slate-300">
        <div className="flex items-center gap-2 px-2.5 py-1 rounded bg-obsidian-950/60 border border-cyan-500/10">
          <Clock className="w-3.5 h-3.5 text-cyan-400" />
          <span className="text-slate-400 text-[11px]">{currentTime || 'SYNCING...'}</span>
        </div>

        <div className="flex items-center gap-2 px-2.5 py-1 rounded bg-obsidian-950/60 border border-cyan-500/10">
          <Radio className="w-3.5 h-3.5 text-cyan-400 animate-pulse" />
          <span className="text-slate-400 text-[11px]">Δt:</span>
          <span className="text-cyan-300 font-bold">{Number(telemetry.delta_t_ms || 200).toFixed(1)} ms</span>
          <span className="text-[10px] text-slate-500">[5 Hz]</span>
        </div>

        {/* WebSocket Connection State */}
        <div
          className={`flex items-center gap-1.5 px-2.5 py-1 rounded font-mono text-[11px] font-semibold border ${
            connectionState === 'LIVE STREAMING'
              ? 'bg-emerald-950/40 border-emerald-500/40 text-emerald-400'
              : connectionState === 'CONNECTING'
              ? 'bg-amber-950/40 border-amber-500/40 text-amber-400 animate-pulse'
              : 'bg-red-950/40 border-red-500/40 text-red-400'
          }`}
        >
          {connectionState === 'LIVE STREAMING' ? (
            <Wifi className="w-3.5 h-3.5" />
          ) : (
            <WifiOff className="w-3.5 h-3.5" />
          )}
          <span>{connectionState}</span>
        </div>
      </div>

      {/* Sound Synthesizer & Manual Injection Buttons */}
      <div className="flex items-center gap-2 flex-wrap">
        {/* Audio Toggle */}
        <button
          onClick={handleToggleSound}
          title={soundEnabled ? 'Synthesizer Active' : 'Synthesizer Muted'}
          className={`flex items-center gap-1.5 px-2.5 py-1.5 rounded font-mono text-xs font-semibold border transition-all ${
            soundEnabled
              ? 'bg-cyan-950/60 border-cyan-400 text-cyan-300 shadow-neon-cyan'
              : 'bg-obsidian-950/50 border-slate-700 text-slate-400 hover:text-slate-200'
          }`}
        >
          {soundEnabled ? <Volume2 className="w-3.5 h-3.5 text-cyan-400" /> : <VolumeX className="w-3.5 h-3.5" />}
          <span className="text-[11px]">{soundEnabled ? 'AUDIO FX' : 'MUTED'}</span>
        </button>

        {/* Injection Action Buttons */}
        <div className="flex items-center gap-1.5">
          <button
            onClick={() => onBurst()}
            disabled={isSimulating !== null}
            className="flex items-center gap-1 px-2.5 py-1.5 rounded font-mono text-xs font-bold text-cyan-400 bg-cyan-950/40 border border-cyan-500/50 hover:bg-cyan-500 hover:text-black hover:shadow-neon-cyan transition-all active:scale-95 disabled:opacity-50"
          >
            <Zap className="w-3.5 h-3.5" />
            <span>BURST SPIKE</span>
          </button>

          <button
            onClick={() => onSynFlood()}
            disabled={isSimulating !== null}
            className="flex items-center gap-1 px-2.5 py-1.5 rounded font-mono text-xs font-bold text-amber-400 bg-amber-950/40 border border-amber-500/50 hover:bg-amber-500 hover:text-black hover:shadow-neon-amber transition-all active:scale-95 disabled:opacity-50"
          >
            <Flame className="w-3.5 h-3.5" />
            <span>SYN FLOOD</span>
          </button>

          <button
            onClick={() => onPortScan()}
            disabled={isSimulating !== null}
            className="flex items-center gap-1 px-2.5 py-1.5 rounded font-mono text-xs font-bold text-amber-300 bg-yellow-950/30 border border-yellow-500/50 hover:bg-yellow-400 hover:text-black hover:shadow-neon-amber transition-all active:scale-95 disabled:opacity-50"
          >
            <Search className="w-3.5 h-3.5" />
            <span>PORT SCAN</span>
          </button>

          <button
            onClick={() => onFlush()}
            disabled={isSimulating !== null}
            className="flex items-center gap-1 px-2.5 py-1.5 rounded font-mono text-xs font-bold text-red-400 bg-red-950/40 border border-red-500/50 hover:bg-red-500 hover:text-white hover:shadow-neon-red transition-all active:scale-95 disabled:opacity-50"
          >
            <RotateCcw className="w-3.5 h-3.5" />
            <span>FLUSH RULES</span>
          </button>
        </div>
      </div>
    </header>
  );
}
