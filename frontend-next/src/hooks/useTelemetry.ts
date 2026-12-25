'use client';

import { useState, useEffect, useRef, useCallback } from 'react';
import { TelemetryFrame, ConnectionState, SecurityEvent } from '@/lib/types';
import { soundSynth } from '@/lib/sound';

const MAX_HISTORY_FRAMES = 150;
const MAX_EVENTS = 100;
const API_BASE = 'http://127.0.0.1:8000';

const INITIAL_TELEMETRY: TelemetryFrame = {
  timestamp: 0,
  pps: 0,
  mu: 0,
  sigma: 0,
  z_score: 0,
  is_anomaly: false,
  is_warmed_up: false,
  warm_up_progress: 0,
  delta_t_ms: 0,
  syn_ratio: 0,
  port_entropy: 0,
  posture_score: 100,
  status: 'nominal',
  mode: 'synthetic',
  total_packets: 0,
  total_dropped: 0,
  active_bans: [],
  recent_packets: [],
};

export function useTelemetry() {
  const [telemetry, setTelemetry] = useState<TelemetryFrame>(INITIAL_TELEMETRY);
  const [connectionState, setConnectionState] = useState<ConnectionState>('CONNECTING');
  const [isSimulating, setIsSimulating] = useState<string | null>(null);
  const [events, setEvents] = useState<SecurityEvent[]>([]);

  // High performance refs for zero-latency 60 FPS canvas components
  const ppsHistoryRef = useRef<number[]>([]);
  const latestTelemetryRef = useRef<TelemetryFrame>(INITIAL_TELEMETRY);
  const reconnectAttemptRef = useRef<number>(0);
  const wsRef = useRef<WebSocket | null>(null);
  const isMountedRef = useRef<boolean>(true);

  // Maintain rolling PPS history
  const [ppsHistory, setPpsHistory] = useState<number[]>([]);

  const connectWebSocket = useCallback(() => {
    if (!isMountedRef.current) return;

    if (wsRef.current) {
      wsRef.current.close();
      wsRef.current = null;
    }

    setConnectionState('CONNECTING');

    const wsUrl = typeof window !== 'undefined' && window.location.protocol === 'https:'
      ? `wss://${window.location.host}/ws/telemetry`
      : 'ws://127.0.0.1:8000/ws/telemetry';

    let socket: WebSocket;
    try {
      socket = new WebSocket(wsUrl);
      wsRef.current = socket;
    } catch {
      scheduleReconnect();
      return;
    }

    socket.onopen = () => {
      if (!isMountedRef.current) return;
      setConnectionState('LIVE STREAMING');
      reconnectAttemptRef.current = 0;
    };

    socket.onmessage = (event) => {
      if (!isMountedRef.current) return;
      try {
        const frame: TelemetryFrame = JSON.parse(event.data);
        latestTelemetryRef.current = frame;
        setTelemetry(frame);

        // Persisted security events pushed by the backend (same rows as /api/events)
        if (frame.new_events && frame.new_events.length > 0) {
          setEvents((prev) => {
            const seen = new Set(prev.map((e) => e.id));
            const fresh = frame.new_events!.filter((e) => !seen.has(e.id));
            return fresh.length ? [...fresh.reverse(), ...prev].slice(0, MAX_EVENTS) : prev;
          });
        }

        // Sound alert triggers on state transition or critical threat
        if (frame.status === 'critical') {
          soundSynth.playAlert('critical');
        } else if (frame.status === 'warning') {
          soundSynth.playAlert('warning');
        }

        // Push into rolling history
        ppsHistoryRef.current.push(frame.pps);
        if (ppsHistoryRef.current.length > MAX_HISTORY_FRAMES) {
          ppsHistoryRef.current.shift();
        }

        // Batch state update for charts
        setPpsHistory([...ppsHistoryRef.current]);
      } catch (err) {
        console.error('[Telemetry] Parse error:', err);
      }
    };

    socket.onclose = () => {
      if (!isMountedRef.current) return;
      setConnectionState('DISCONNECTED');
      scheduleReconnect();
    };

    socket.onerror = () => {
      if (!isMountedRef.current) return;
      setConnectionState('DISCONNECTED');
      socket.close();
    };
  }, []);

  const scheduleReconnect = useCallback(() => {
    if (!isMountedRef.current) return;
    reconnectAttemptRef.current += 1;
    // Exponential backoff: 500ms, 1s, 2s, max 5s
    const backoffMs = Math.min(5000, 500 * Math.pow(1.5, reconnectAttemptRef.current));
    setTimeout(() => {
      if (isMountedRef.current) {
        connectWebSocket();
      }
    }, backoffMs);
  }, [connectWebSocket]);

  useEffect(() => {
    isMountedRef.current = true;
    connectWebSocket();

    return () => {
      isMountedRef.current = false;
      if (wsRef.current) {
        wsRef.current.close();
        wsRef.current = null;
      }
    };
  }, [connectWebSocket]);

  // Load stored attack history once (survives page refresh and backend restarts)
  useEffect(() => {
    fetch(`${API_BASE}/api/events?limit=${MAX_EVENTS}`)
      .then((r) => r.json())
      .then((d) => {
        if (!isMountedRef.current || !d.events) return;
        setEvents((prev) => {
          const seen = new Set(prev.map((e: SecurityEvent) => e.id));
          return [...prev, ...d.events.filter((e: SecurityEvent) => !seen.has(e.id))]
            .sort((a, b) => b.id - a.id)
            .slice(0, MAX_EVENTS);
        });
      })
      .catch(() => undefined);
  }, []);

  // Real-firewall approval (only meaningful when APEX_REAL_FIREWALL=1)
  const confirmOsBlock = useCallback(async (token: string, confirmIp: string) => {
    soundSynth.playClick();
    try {
      const res = await fetch(`${API_BASE}/api/firewall/os/confirm`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ token, confirm_ip: confirmIp }),
      });
      return await res.json();
    } catch (e) {
      console.error('[API] OS confirm failed:', e);
    }
  }, []);

  const rejectOsBlock = useCallback(async (token: string) => {
    soundSynth.playClick();
    try {
      const res = await fetch(`${API_BASE}/api/firewall/os/reject`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ token }),
      });
      return await res.json();
    } catch (e) {
      console.error('[API] OS reject failed:', e);
    }
  }, []);

  // Simulation API Mutations
  const triggerBurst = useCallback(async (count = 150, ip = '203.0.113.50') => {
    setIsSimulating('burst');
    soundSynth.playInjection();
    try {
      const res = await fetch(`${API_BASE}/api/simulate/burst`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ count, ip }),
      });
      return await res.json();
    } catch (e) {
      console.error('[API] Failed to inject burst:', e);
    } finally {
      setIsSimulating(null);
    }
  }, []);

  const triggerSynFlood = useCallback(async (count = 180, ip = '198.51.100.42') => {
    setIsSimulating('syn_flood');
    soundSynth.playInjection();
    try {
      const res = await fetch(`${API_BASE}/api/simulate/syn_flood`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ count, ip }),
      });
      return await res.json();
    } catch (e) {
      console.error('[API] Failed to inject syn flood:', e);
    } finally {
      setIsSimulating(null);
    }
  }, []);

  const triggerPortScan = useCallback(async (count = 120, ip = '203.0.113.88') => {
    setIsSimulating('port_scan');
    soundSynth.playInjection();
    try {
      const res = await fetch(`${API_BASE}/api/simulate/port_scan`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ count, ip }),
      });
      return await res.json();
    } catch (e) {
      console.error('[API] Failed to inject port scan:', e);
    } finally {
      setIsSimulating(null);
    }
  }, []);

  const flushFirewall = useCallback(async () => {
    setIsSimulating('flush');
    soundSynth.playClick();
    try {
      const res = await fetch(`${API_BASE}/api/firewall/flush`, {
        method: 'POST',
      });
      return await res.json();
    } catch (e) {
      console.error('[API] Failed to flush firewall:', e);
    } finally {
      setIsSimulating(null);
    }
  }, []);

  const unbanIp = useCallback(async (ip: string) => {
    soundSynth.playClick();
    try {
      const res = await fetch(`${API_BASE}/api/firewall/unban`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ ip }),
      });
      return await res.json();
    } catch (e) {
      console.error('[API] Failed to unban IP:', e);
    }
  }, []);

  return {
    telemetry,
    connectionState,
    ppsHistory,
    ppsHistoryRef,
    latestTelemetryRef,
    isSimulating,
    triggerBurst,
    triggerSynFlood,
    triggerPortScan,
    flushFirewall,
    unbanIp,
    events,
    confirmOsBlock,
    rejectOsBlock,
  };
}
