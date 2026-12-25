'use client';

import React, { useRef, useEffect } from 'react';
import { TelemetryFrame } from '@/lib/types';
import { formatNumber } from '@/lib/utils';
import { LineChart, Activity } from 'lucide-react';

interface SparklineChartProps {
  ppsHistory: number[];
  telemetry: TelemetryFrame;
}

export function SparklineChart({ ppsHistory, telemetry }: SparklineChartProps) {
  const canvasRef = useRef<HTMLCanvasElement>(null);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;

    const width = (canvas.width = canvas.clientWidth);
    const height = (canvas.height = canvas.clientHeight);

    ctx.clearRect(0, 0, width, height);

    const padding = 16;
    const buffer = ppsHistory.length > 0 ? ppsHistory : [telemetry.pps || 0];

    // Determine Y-scale range
    const maxVal = Math.max(
      120,
      ...buffer,
      (telemetry.mu || 0) + (telemetry.sigma || 0) * 3.8
    );
    const minVal = 0;

    const getY = (val: number) => {
      return (
        height -
        padding -
        ((val - minVal) / (maxVal - minVal || 1)) * (height - padding * 2)
      );
    };

    const getX = (idx: number, total: number) => {
      const maxPoints = Math.max(80, total);
      return padding + (idx / (maxPoints - 1)) * (width - padding * 2);
    };

    // 1. Grid Lines
    ctx.strokeStyle = 'rgba(255, 255, 255, 0.04)';
    ctx.lineWidth = 1;
    for (let g = 0; g <= 4; g++) {
      const gy = padding + (g / 4) * (height - padding * 2);
      ctx.beginPath();
      ctx.moveTo(padding, gy);
      ctx.lineTo(width - padding, gy);
      ctx.stroke();
    }

    // 2. Rolling Mean (mu) Reference Line
    const muY = getY(telemetry.mu || 0);
    ctx.save();
    ctx.strokeStyle = 'rgba(148, 163, 184, 0.6)';
    ctx.lineWidth = 1;
    ctx.setLineDash([4, 4]);
    ctx.beginPath();
    ctx.moveTo(padding, muY);
    ctx.lineTo(width - padding, muY);
    ctx.stroke();

    ctx.font = '9px JetBrains Mono, monospace';
    ctx.fillStyle = '#94a3b8';
    ctx.textAlign = 'right';
    ctx.fillText(`μ = ${formatNumber(telemetry.mu, 1)}`, width - padding - 4, muY - 4);
    ctx.restore();

    // 3. Dynamic +3.0 Sigma Anomaly Baseline Line
    const thresholdVal = (telemetry.mu || 0) + 3.0 * (telemetry.sigma || 0);
    const thresholdY = getY(thresholdVal);
    ctx.save();
    ctx.strokeStyle = '#ef4444';
    ctx.lineWidth = 1.2;
    ctx.setLineDash([6, 3]);
    ctx.beginPath();
    ctx.moveTo(padding, thresholdY);
    ctx.lineTo(width - padding, thresholdY);
    ctx.stroke();

    ctx.font = '9px JetBrains Mono, monospace';
    ctx.fillStyle = '#ef4444';
    ctx.textAlign = 'right';
    ctx.fillText(`+3.0σ = ${formatNumber(thresholdVal, 1)}`, width - padding - 4, thresholdY - 4);
    ctx.restore();

    // 4. Ingestion Sparkline Curve
    if (buffer.length >= 2) {
      const totalPoints = buffer.length;
      let lineColor = '#00f0ff';
      if (telemetry.is_anomaly || Math.abs(telemetry.z_score) > 3.0) {
        lineColor = '#ef4444';
      } else if (Math.abs(telemetry.z_score) > 1.8) {
        lineColor = '#f59e0b';
      }

      // Gradient Fill Under Path
      ctx.save();
      ctx.beginPath();
      ctx.moveTo(getX(0, totalPoints), height - padding);
      for (let i = 0; i < totalPoints; i++) {
        ctx.lineTo(getX(i, totalPoints), getY(buffer[i]));
      }
      ctx.lineTo(getX(totalPoints - 1, totalPoints), height - padding);
      ctx.closePath();

      const gradient = ctx.createLinearGradient(0, 0, 0, height);
      gradient.addColorStop(0, `${lineColor}33`);
      gradient.addColorStop(1, 'transparent');
      ctx.fillStyle = gradient;
      ctx.fill();
      ctx.restore();

      // Stroke Line
      ctx.save();
      ctx.beginPath();
      ctx.strokeStyle = lineColor;
      ctx.lineWidth = 2;
      ctx.shadowColor = lineColor;
      ctx.shadowBlur = 8;
      for (let i = 0; i < totalPoints; i++) {
        const x = getX(i, totalPoints);
        const y = getY(buffer[i]);
        if (i === 0) ctx.moveTo(x, y);
        else ctx.lineTo(x, y);
      }
      ctx.stroke();
      ctx.restore();

      // Pulsing Head Point
      const lastX = getX(totalPoints - 1, totalPoints);
      const lastY = getY(buffer[totalPoints - 1]);
      ctx.save();
      ctx.fillStyle = lineColor;
      ctx.shadowColor = lineColor;
      ctx.shadowBlur = 10;
      ctx.beginPath();
      ctx.arc(lastX, lastY, 4, 0, Math.PI * 2);
      ctx.fill();
      ctx.restore();
    }
  }, [ppsHistory, telemetry]);

  return (
    <div className="relative w-full h-full min-h-[220px] bg-obsidian-950/80 border border-cyan-500/20 rounded-md backdrop-blur-md p-3.5 shadow-xl flex flex-col justify-between">
      {/* Corner HUD Ticks */}
      <div className="absolute top-0 left-0 w-2.5 h-2.5 border-t-2 border-l-2 border-cyan-400" />
      <div className="absolute top-0 right-0 w-2.5 h-2.5 border-t-2 border-r-2 border-cyan-400" />

      {/* Header */}
      <div className="flex items-center justify-between pb-1.5 border-b border-cyan-500/10 font-mono text-xs">
        <div className="flex items-center gap-1.5 font-bold uppercase text-slate-200">
          <LineChart className="w-4 h-4 text-cyan-400" />
          <span>Live Ingestion Sparkline [60 FPS]</span>
        </div>
        <div className="flex items-center gap-3 text-[10px]">
          <span className="flex items-center gap-1 text-slate-400">
            <span className="w-2 h-0.5 bg-slate-400 inline-block" /> MEAN (μ)
          </span>
          <span className="flex items-center gap-1 text-red-400 font-bold">
            <span className="w-2 h-0.5 bg-red-400 inline-block" /> 3.0σ ANOMALY BASELINE
          </span>
        </div>
      </div>

      {/* Canvas */}
      <div className="relative flex-1 w-full my-1 min-h-[140px]">
        <canvas ref={canvasRef} className="w-full h-full block" />
      </div>

      {/* Footer stats */}
      <div className="flex items-center justify-between pt-1 border-t border-cyan-500/10 font-mono text-[10px] text-slate-400">
        <div>BUFFER: {ppsHistory.length} ROLLING TICKS</div>
        <div className="text-cyan-400 font-bold">
          LIVE: {formatNumber(telemetry.pps, 1)} PPS
        </div>
      </div>
    </div>
  );
}
