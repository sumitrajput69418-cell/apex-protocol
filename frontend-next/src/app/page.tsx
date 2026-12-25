'use client';

import React from 'react';
import dynamic from 'next/dynamic';
import { useTelemetry } from '@/hooks/useTelemetry';
import { Header } from '@/components/Header';
import { HostDefenseKPIs } from '@/components/HostDefenseKPIs';
import { GaussianDistribution } from '@/components/GaussianDistribution';
import { SparklineChart } from '@/components/SparklineChart';
import { QuarantineTable } from '@/components/QuarantineTable';
import { TerminalPacketFeed } from '@/components/TerminalPacketFeed';
import { ThreatAnalysisPanel } from '@/components/ThreatAnalysisPanel';
import { EventHistoryTable } from '@/components/EventHistoryTable';
import { FirewallApprovalPanel } from '@/components/FirewallApprovalPanel';

// Dynamically import 3D R3F Tesseract with SSR disabled
const TesseractCore = dynamic(
  () => import('@/components/TesseractCore').then((mod) => mod.TesseractCore),
  {
    ssr: false,
    loading: () => (
      <div className="w-full h-full min-h-[380px] bg-obsidian-950/80 border border-cyan-500/20 rounded-md flex items-center justify-center font-mono text-xs text-cyan-400/70 animate-pulse">
        SPINNING UP 3D GYROSCOPIC TESSERACT ENGINE...
      </div>
    ),
  }
);

export default function CyberCommandDashboard() {
  const {
    telemetry,
    connectionState,
    ppsHistory,
    isSimulating,
    triggerBurst,
    triggerSynFlood,
    triggerPortScan,
    flushFirewall,
    unbanIp,
    events,
    confirmOsBlock,
    rejectOsBlock,
  } = useTelemetry();

  return (
    <main className="min-h-screen p-3 md:p-5 flex flex-col justify-between max-w-[1920px] mx-auto select-none">
      {/* 1. MASTER COMMAND HEADER */}
      <Header
        telemetry={telemetry}
        connectionState={connectionState}
        onBurst={triggerBurst}
        onSynFlood={triggerSynFlood}
        onPortScan={triggerPortScan}
        onFlush={flushFirewall}
        isSimulating={isSimulating}
      />

      {/* 2. PRIMARY DECK (3-COLUMN GRID) */}
      <section className="grid grid-cols-1 lg:grid-cols-12 gap-4 mb-4 items-stretch">
        {/* Left Panel: Host Defense KPIs */}
        <div className="lg:col-span-3 flex flex-col">
          <HostDefenseKPIs telemetry={telemetry} />
        </div>

        {/* Center Stage: 3D Holographic Gyro Tesseract */}
        <div className="lg:col-span-6 flex flex-col min-h-[420px]">
          <TesseractCore telemetry={telemetry} />
        </div>

        {/* Right Panel: Real-time Gaussian Normal Distribution PDF */}
        <div className="lg:col-span-3 flex flex-col">
          <GaussianDistribution telemetry={telemetry} />
        </div>
      </section>

      {/* 2b. AI THREAT ANALYSIS + PERSISTED ATTACK HISTORY */}
      <section className="grid grid-cols-1 lg:grid-cols-2 gap-4 mb-4 items-stretch">
        <ThreatAnalysisPanel telemetry={telemetry} />
        <EventHistoryTable events={events} total={telemetry.events_total ?? 0} />
      </section>

      {/* 2c. OPTIONAL REAL-FIREWALL APPROVAL (hidden unless enabled) */}
      <FirewallApprovalPanel
        mode={telemetry.firewall?.mode ?? 'off'}
        pending={telemetry.firewall?.pending ?? []}
        onConfirm={confirmOsBlock}
        onReject={rejectOsBlock}
      />

      {/* 3. LOWER DECK (3-COLUMN GRID) */}
      <section className="grid grid-cols-1 lg:grid-cols-3 gap-4 items-stretch">
        {/* Live 60 FPS Ingestion Sparkline */}
        <div className="flex flex-col min-h-[240px]">
          <SparklineChart ppsHistory={ppsHistory} telemetry={telemetry} />
        </div>

        {/* Active Firewall Quarantine Table */}
        <div className="flex flex-col min-h-[240px]">
          <QuarantineTable
            bans={telemetry.active_bans || []}
            onUnban={unbanIp}
          />
        </div>

        {/* Terminal Packet Feed */}
        <div className="flex flex-col min-h-[240px]">
          <TerminalPacketFeed packets={telemetry.recent_packets || []} />
        </div>
      </section>
    </main>
  );
}
