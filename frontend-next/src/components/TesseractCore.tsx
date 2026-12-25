'use client';

import React, { useRef, useMemo, useEffect, useState } from 'react';
import { Canvas, useFrame } from '@react-three/fiber';
import { EffectComposer, Bloom } from '@react-three/postprocessing';
import * as THREE from 'three';
import { TelemetryFrame } from '@/lib/types';
import { ShieldAlert, Compass, Sparkles } from 'lucide-react';

interface TesseractCoreProps {
  telemetry: TelemetryFrame;
}

// Color palettes based on Z-score
const COLOR_CYAN = new THREE.Color('#00f0ff');
const COLOR_AMBER = new THREE.Color('#f59e0b');
const COLOR_RED = new THREE.Color('#ef4444');

function getThreatColor(zScore: number): { hex: string; threeColor: THREE.Color; label: string } {
  const absZ = Math.abs(zScore || 0);
  if (absZ > 3.0) {
    return { hex: '#ef4444', threeColor: COLOR_RED, label: 'RED CRITICAL BLOOM (IPS ARMED)' };
  }
  if (absZ > 1.8) {
    return { hex: '#f59e0b', threeColor: COLOR_AMBER, label: 'AMBER WARNING BLOOM' };
  }
  return { hex: '#00f0ff', threeColor: COLOR_CYAN, label: 'CYAN NOMINAL BLOOM' };
}

// 1. Ambient Particle Dust Field
function ParticleDust({ count = 350, color }: { count?: number; color: THREE.Color }) {
  const pointsRef = useRef<THREE.Points>(null);

  const [positions] = useMemo(() => {
    const pos = new Float32Array(count * 3);
    for (let i = 0; i < count; i++) {
      const radius = 2.4 + Math.random() * 2.2;
      const theta = Math.random() * Math.PI * 2;
      const phi = Math.acos(Math.random() * 2 - 1);

      pos[i * 3] = radius * Math.sin(phi) * Math.cos(theta);
      pos[i * 3 + 1] = radius * Math.sin(phi) * Math.sin(theta);
      pos[i * 3 + 2] = radius * Math.cos(phi);
    }
    return [pos];
  }, [count]);

  useFrame((_, delta) => {
    if (pointsRef.current) {
      pointsRef.current.rotation.y += delta * 0.08;
      pointsRef.current.rotation.x += delta * 0.03;
    }
  });

  return (
    <points ref={pointsRef}>
      <bufferGeometry>
        <bufferAttribute
          attach="attributes-position"
          count={positions.length / 3}
          array={positions}
          itemSize={3}
        />
      </bufferGeometry>
      <pointsMaterial
        size={0.035}
        color={color}
        transparent
        opacity={0.65}
        blending={THREE.AdditiveBlending}
      />
    </points>
  );
}

// 2. Gyroscopic Gimbal Rings (3 nested Euler axes)
function GyroGimbalRings({
  color,
  speedMultiplier,
}: {
  color: THREE.Color;
  speedMultiplier: number;
}) {
  const ring1Ref = useRef<THREE.Mesh>(null);
  const ring2Ref = useRef<THREE.Mesh>(null);
  const ring3Ref = useRef<THREE.Mesh>(null);

  useFrame((_, delta) => {
    const dt = delta * speedMultiplier;
    if (ring1Ref.current) {
      ring1Ref.current.rotation.x += dt * 0.9;
      ring1Ref.current.rotation.y += dt * 0.4;
    }
    if (ring2Ref.current) {
      ring2Ref.current.rotation.y += dt * 1.1;
      ring2Ref.current.rotation.z += dt * 0.6;
    }
    if (ring3Ref.current) {
      ring3Ref.current.rotation.z += dt * 0.8;
      ring3Ref.current.rotation.x += dt * 0.7;
    }
  });

  return (
    <group>
      {/* Outer Roll Ring */}
      <mesh ref={ring3Ref}>
        <torusGeometry args={[2.5, 0.02, 16, 64]} />
        <meshStandardMaterial
          color={color}
          emissive={color}
          emissiveIntensity={0.8}
          roughness={0.2}
          wireframe
        />
      </mesh>

      {/* Middle Pitch Ring */}
      <mesh ref={ring2Ref}>
        <torusGeometry args={[2.1, 0.025, 16, 64]} />
        <meshStandardMaterial
          color={color}
          emissive={color}
          emissiveIntensity={1.0}
          roughness={0.15}
        />
      </mesh>

      {/* Inner Yaw Ring */}
      <mesh ref={ring1Ref}>
        <torusGeometry args={[1.7, 0.025, 16, 64]} />
        <meshStandardMaterial
          color={color}
          emissive={color}
          emissiveIntensity={1.2}
          roughness={0.1}
        />
      </mesh>
    </group>
  );
}

// 3. Inner Crystalline Icosahedron Core with pulse
function CrystallineCore({
  color,
  pps,
  zScore,
}: {
  color: THREE.Color;
  pps: number;
  zScore: number;
}) {
  const coreRef = useRef<THREE.Group>(null);
  const meshRef = useRef<THREE.Mesh>(null);
  const wireMeshRef = useRef<THREE.Mesh>(null);

  useFrame((state, delta) => {
    const t = state.clock.getElapsedTime();
    const speed = 0.8 + (pps / 120) + Math.abs(zScore) * 0.3;

    if (coreRef.current) {
      coreRef.current.rotation.x += delta * 0.5 * speed;
      coreRef.current.rotation.y += delta * 0.7 * speed;
      coreRef.current.rotation.z += delta * 0.3 * speed;

      // Breathing / pulse scale
      const pulse = 1.0 + Math.sin(t * (2.5 + Math.abs(zScore))) * 0.07 + Math.min(0.25, pps * 0.001);
      coreRef.current.scale.set(pulse, pulse, pulse);
    }
  });

  return (
    <group ref={coreRef}>
      {/* Faceted crystalline inner body */}
      <mesh ref={meshRef}>
        <icosahedronGeometry args={[0.9, 0]} />
        <meshStandardMaterial
          color={color}
          emissive={color}
          emissiveIntensity={0.6}
          roughness={0.1}
          metalness={0.9}
          transparent
          opacity={0.82}
        />
      </mesh>

      {/* Glowing outer wireframe lattice */}
      <mesh ref={wireMeshRef}>
        <icosahedronGeometry args={[0.98, 1]} />
        <meshStandardMaterial
          color={color}
          emissive={color}
          emissiveIntensity={1.8}
          wireframe
        />
      </mesh>
    </group>
  );
}

// 4. Outer Wireframe Bounding Containment Cage
function ContainmentCage({ color, speedMultiplier }: { color: THREE.Color; speedMultiplier: number }) {
  const cageRef = useRef<THREE.Group>(null);

  useFrame((_, delta) => {
    if (cageRef.current) {
      cageRef.current.rotation.x -= delta * 0.25 * speedMultiplier;
      cageRef.current.rotation.y -= delta * 0.35 * speedMultiplier;
    }
  });

  return (
    <group ref={cageRef}>
      {/* Primary Cubic Cage */}
      <mesh>
        <boxGeometry args={[3.2, 3.2, 3.2]} />
        <meshStandardMaterial
          color={color}
          emissive={color}
          emissiveIntensity={0.35}
          wireframe
          transparent
          opacity={0.35}
        />
      </mesh>

      {/* Secondary Inverted Cage for 4D Tesseract shadow effect */}
      <mesh rotation={[Math.PI / 4, Math.PI / 4, 0]}>
        <boxGeometry args={[2.7, 2.7, 2.7]} />
        <meshStandardMaterial
          color={color}
          emissive={color}
          emissiveIntensity={0.25}
          wireframe
          transparent
          opacity={0.25}
        />
      </mesh>
    </group>
  );
}

// Main 3D Scene Assembly
function Scene({ telemetry }: { telemetry: TelemetryFrame }) {
  const { pps, z_score } = telemetry;
  const threat = useMemo(() => getThreatColor(z_score), [z_score]);

  // Dynamic rotation multiplier based on PPS and |Z|
  const speedMultiplier = useMemo(() => {
    const base = 0.8;
    const ppsBoost = Math.min(2.5, (pps || 0) * 0.015);
    const zBoost = Math.min(3.0, Math.abs(z_score || 0) * 0.6);
    return base + ppsBoost + zBoost;
  }, [pps, z_score]);

  return (
    <>
      <ambientLight intensity={0.4} />
      <pointLight position={[5, 5, 5]} intensity={1.5} color={threat.hex} />
      <pointLight position={[-5, -5, -5]} intensity={0.8} color="#ffffff" />

      <ParticleDust color={threat.threeColor} />
      <ContainmentCage color={threat.threeColor} speedMultiplier={speedMultiplier} />
      <GyroGimbalRings color={threat.threeColor} speedMultiplier={speedMultiplier} />
      <CrystallineCore color={threat.threeColor} pps={pps} zScore={z_score} />

      <EffectComposer multisampling={4}>
        <Bloom
          luminanceThreshold={0.2}
          luminanceSmoothing={0.9}
          height={300}
          intensity={threat.threeColor === COLOR_RED ? 2.2 : (threat.threeColor === COLOR_AMBER ? 1.7 : 1.3)}
        />
      </EffectComposer>
    </>
  );
}

export function TesseractCore({ telemetry }: TesseractCoreProps) {
  const [mounted, setMounted] = useState(false);
  const threat = useMemo(() => getThreatColor(telemetry.z_score), [telemetry.z_score]);

  useEffect(() => {
    setMounted(true);
  }, []);

  const speedMultiplier = (
    0.8 +
    Math.min(2.5, (telemetry.pps || 0) * 0.015) +
    Math.min(3.0, Math.abs(telemetry.z_score || 0) * 0.6)
  ).toFixed(2);

  return (
    <div className="relative w-full h-full min-h-[380px] bg-obsidian-950/80 border border-cyan-500/20 rounded-md backdrop-blur-md overflow-hidden flex flex-col shadow-2xl group">
      {/* Corner HUD Ticks */}
      <div className="absolute top-0 left-0 w-3 h-3 border-t-2 border-l-2 border-cyan-400 z-10 pointer-events-none" />
      <div className="absolute top-0 right-0 w-3 h-3 border-t-2 border-r-2 border-cyan-400 z-10 pointer-events-none" />
      <div className="absolute bottom-0 left-0 w-3 h-3 border-b-2 border-l-2 border-cyan-400 z-10 pointer-events-none" />
      <div className="absolute bottom-0 right-0 w-3 h-3 border-b-2 border-r-2 border-cyan-400 z-10 pointer-events-none" />

      {/* Top Header HUD overlay */}
      <div className="relative z-10 flex items-center justify-between px-4 py-2.5 bg-obsidian-900/60 border-b border-cyan-500/20 font-mono text-xs">
        <div className="flex items-center gap-2">
          <Compass className="w-4 h-4 text-cyan-400 animate-spin" style={{ animationDuration: '8s' }} />
          <span className="font-bold tracking-wider text-slate-200 uppercase">
            3D Holographic Gyro Tesseract
          </span>
        </div>
        <div className="flex items-center gap-2">
          <span className="text-slate-400 text-[10px]">VELOCITY:</span>
          <span className="text-cyan-400 font-bold px-1.5 py-0.5 rounded bg-cyan-950/40 border border-cyan-500/30">
            {speedMultiplier}x Ω
          </span>
        </div>
      </div>

      {/* WebGL Canvas Container */}
      <div className="relative flex-1 w-full min-h-[300px]">
        {mounted ? (
          <Canvas
            camera={{ position: [0, 0, 5.5], fov: 48 }}
            gl={{ antialias: true, alpha: true, powerPreference: 'high-performance' }}
            className="w-full h-full cursor-grab active:cursor-grabbing"
          >
            <Scene telemetry={telemetry} />
          </Canvas>
        ) : (
          <div className="flex items-center justify-center w-full h-full text-xs text-slate-500 font-mono">
            INITIALIZING WEBGL SHADER PIPELINE...
          </div>
        )}

        {/* Tactical Sub-overlays */}
        <div className="absolute bottom-3 left-3 pointer-events-none z-10 font-mono flex flex-col gap-1">
          <div className="flex items-center gap-1.5 text-[10px]">
            <span className="w-2 h-2 rounded-full" style={{ backgroundColor: threat.hex }} />
            <span style={{ color: threat.hex }} className="font-bold tracking-wide uppercase">
              {threat.label}
            </span>
          </div>
          <div className="text-[9px] text-slate-400 tracking-wider">
            EULER GYROSCOPIC CONTAINMENT: <span className="text-slate-200">ACTIVE [3-AXIS]</span>
          </div>
        </div>

        <div className="absolute bottom-3 right-3 pointer-events-none z-10 font-mono text-right text-[10px]">
          <div className="text-slate-400">
            ANOMALY DRIFT: <span style={{ color: threat.hex }} className="font-bold">{telemetry.z_score >= 0 ? '+' : ''}{Number(telemetry.z_score || 0).toFixed(2)}σ</span>
          </div>
          <div className="text-slate-500 text-[9px]">R3F BLOOM BUFFER: 60 FPS</div>
        </div>
      </div>
    </div>
  );
}
