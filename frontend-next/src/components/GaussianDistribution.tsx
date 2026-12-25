'use client';

import React, { useRef, useEffect, useState, useMemo } from 'react';
import { TelemetryFrame } from '@/lib/types';
import { formatNumber } from '@/lib/utils';
import { BarChart3, Info, AlertOctagon } from 'lucide-react';

interface GaussianDistributionProps {
  telemetry: TelemetryFrame;
}

export function GaussianDistribution({ telemetry }: GaussianDistributionProps) {
  const canvasRef = useRef<HTMLCanvasElement>(null);
  const [selectedSigma, setSelectedSigma] = useState<number>(3.0);
  const [hoveredZ, setHoveredZ] = useState<number | null>(null);

  // Standard Normal PDF calculation: f(z) = 1/sqrt(2*pi) * e^(-z^2 / 2)
  const gaussianPdf = (z: number) => {
    return (1 / Math.sqrt(2 * Math.PI)) * Math.exp(-0.5 * z * z);
  };

  const peak = gaussianPdf(0);
  const zMin = -4.5;
  const zMax = 4.5;

  // Real-time canvas render
  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;

    const width = (canvas.width = canvas.clientWidth);
    const height = (canvas.height = canvas.clientHeight);

    ctx.clearRect(0, 0, width, height);

    const paddingX = 24;
    const paddingY = 24;

    const getX = (z: number) =>
      paddingX + ((z - zMin) / (zMax - zMin)) * (width - paddingX * 2);

    const getY = (p: number) =>
      height - paddingY - (p / peak) * (height - paddingY * 2);

    // 1. Grid lines and axes
    ctx.strokeStyle = 'rgba(255, 255, 255, 0.05)';
    ctx.lineWidth = 1;
    ctx.beginPath();
    ctx.moveTo(paddingX, height - paddingY);
    ctx.lineTo(width - paddingX, height - paddingY);
    ctx.stroke();

    // 2. Shaded Rejection Zones (|Z| > selectedSigma)
    ctx.save();
    ctx.fillStyle = 'rgba(239, 68, 68, 0.25)';

    // Left Tail (-4.5 to -selectedSigma)
    ctx.beginPath();
    ctx.moveTo(getX(zMin), height - paddingY);
    for (let z = zMin; z <= -selectedSigma; z += 0.05) {
      ctx.lineTo(getX(z), getY(gaussianPdf(z)));
    }
    ctx.lineTo(getX(-selectedSigma), height - paddingY);
    ctx.closePath();
    ctx.fill();

    // Right Tail (+selectedSigma to +4.5)
    ctx.beginPath();
    ctx.moveTo(getX(selectedSigma), height - paddingY);
    for (let z = selectedSigma; z <= zMax; z += 0.05) {
      ctx.lineTo(getX(z), getY(gaussianPdf(z)));
    }
    ctx.lineTo(getX(zMax), height - paddingY);
    ctx.closePath();
    ctx.fill();
    ctx.restore();

    // 3. Bell Curve Line
    ctx.save();
    ctx.beginPath();
    ctx.strokeStyle = '#00f0ff';
    ctx.lineWidth = 2;
    ctx.shadowColor = '#00f0ff';
    ctx.shadowBlur = 8;
    for (let z = zMin; z <= zMax; z += 0.05) {
      const x = getX(z);
      const y = getY(gaussianPdf(z));
      if (z === zMin) ctx.moveTo(x, y);
      else ctx.lineTo(x, y);
    }
    ctx.stroke();
    ctx.restore();

    // 4. Sigma Ticks & Vertical Reference Lines
    const sigmaMarks = [-3, -2, -1, 0, 1, 2, 3];
    ctx.font = '9px JetBrains Mono, monospace';
    ctx.textAlign = 'center';

    sigmaMarks.forEach((s) => {
      const sx = getX(s);
      ctx.save();
      ctx.strokeStyle = Math.abs(s) === 3 ? 'rgba(239, 68, 68, 0.5)' : 'rgba(255, 255, 255, 0.15)';
      ctx.setLineDash(Math.abs(s) === 3 ? [3, 3] : [2, 4]);
      ctx.beginPath();
      ctx.moveTo(sx, getY(gaussianPdf(s)));
      ctx.lineTo(sx, height - paddingY);
      ctx.stroke();

      ctx.fillStyle = Math.abs(s) === 3 ? '#ef4444' : '#64748b';
      ctx.fillText(`${s > 0 ? '+' : ''}${s}σ`, sx, height - paddingY + 12);
      ctx.restore();
    });

    // 5. Dynamic Instantaneous Z-Score Needle
    const currentZ = telemetry.z_score || 0;
    const clampedZ = Math.max(zMin, Math.min(zMax, currentZ));
    const needleX = getX(clampedZ);
    const isAnomaly = Math.abs(currentZ) > selectedSigma;
    const needleColor = isAnomaly ? '#ef4444' : (Math.abs(currentZ) > 1.8 ? '#f59e0b' : '#00f0ff');

    ctx.save();
    ctx.strokeStyle = needleColor;
    ctx.lineWidth = 2.5;
    ctx.shadowColor = needleColor;
    ctx.shadowBlur = 12;
    ctx.beginPath();
    ctx.moveTo(needleX, 10);
    ctx.lineTo(needleX, height - paddingY);
    ctx.stroke();

    // Needle Head
    ctx.fillStyle = needleColor;
    ctx.beginPath();
    ctx.arc(needleX, 10, 4, 0, Math.PI * 2);
    ctx.fill();

    // Indicator label above needle
    ctx.font = 'bold 10px JetBrains Mono, monospace';
    ctx.fillStyle = needleColor;
    ctx.textAlign = 'center';
    ctx.fillText(`Z=${currentZ >= 0 ? '+' : ''}${currentZ.toFixed(2)}`, needleX, 24);
    ctx.restore();
  }, [telemetry.z_score, selectedSigma]);

  return (
    <div className="relative w-full h-full min-h-[380px] bg-obsidian-950/80 border border-cyan-500/20 rounded-md backdrop-blur-md p-4 shadow-xl flex flex-col justify-between">
      {/* Corner HUD Ticks */}
      <div className="absolute top-0 left-0 w-2.5 h-2.5 border-t-2 border-l-2 border-cyan-400" />
      <div className="absolute top-0 right-0 w-2.5 h-2.5 border-t-2 border-r-2 border-cyan-400" />

      {/* Header */}
      <div className="flex items-center justify-between pb-2 border-b border-cyan-500/10 font-mono text-xs">
        <div className="flex items-center gap-1.5 font-bold uppercase text-slate-200">
          <BarChart3 className="w-4 h-4 text-cyan-400" />
          <span>Gaussian Normal PDF</span>
        </div>
        <div className="flex items-center gap-1">
          <span className="text-[10px] text-slate-400">ZONE:</span>
          <span className="text-[10px] font-bold text-red-400 bg-red-950/40 px-1.5 py-0.5 rounded border border-red-500/30">
            |Z| &gt; {selectedSigma.toFixed(1)}σ
          </span>
        </div>
      </div>

      {/* Main Canvas */}
      <div className="relative flex-1 w-full my-2 min-h-[200px]">
        <canvas ref={canvasRef} className="w-full h-full block" />
      </div>

      {/* Interactive Sigma Threshold Buttons & Anomaly Rejection Zone Legend */}
      <div className="pt-2 border-t border-cyan-500/10 font-mono flex flex-col gap-2">
        <div className="flex items-center justify-between text-[11px]">
          <span className="text-slate-400 flex items-center gap-1">
            <Info className="w-3 h-3 text-cyan-400" />
            REJECTION THRESHOLD:
          </span>
          <div className="flex gap-1">
            {[2.0, 2.5, 3.0, 3.5].map((sigma) => (
              <button
                key={sigma}
                onClick={() => setSelectedSigma(sigma)}
                className={`px-1.5 py-0.5 rounded text-[10px] font-bold transition-all border ${
                  selectedSigma === sigma
                    ? 'bg-cyan-500 text-black border-cyan-400 shadow-neon-cyan'
                    : 'bg-obsidian-900 text-slate-400 border-slate-800 hover:text-slate-200'
                }`}
              >
                {sigma.toFixed(1)}σ
              </button>
            ))}
          </div>
        </div>

        {/* Statistical Explanation Card */}
        <div className="p-2 rounded bg-obsidian-900/60 border border-slate-800/80 text-[10px] text-slate-400 flex items-center justify-between">
          <div className="flex items-center gap-1.5">
            <AlertOctagon className="w-3.5 h-3.5 text-red-400 flex-shrink-0" />
            <span>P(|Z| &gt; 3.0σ) ≈ 0.27% (Autonomous Drop Isolation)</span>
          </div>
          <span className="text-slate-300 font-bold">
            μ={formatNumber(telemetry.mu, 1)}, σ={formatNumber(telemetry.sigma, 1)}
          </span>
        </div>
      </div>
    </div>
  );
}
