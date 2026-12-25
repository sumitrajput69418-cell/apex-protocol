export type EngineStatus = 'nominal' | 'warning' | 'critical';
export type ConnectionState = 'CONNECTING' | 'LIVE STREAMING' | 'DISCONNECTED';

export interface PacketLog {
  timestamp: number;
  proto: string;
  src_ip: string;
  dst_ip: string;
  src_port?: number;
  dst_port?: number;
  flags?: string;
  size: number;
  action: 'ALLOWED' | 'DROPPED';
}

export interface ActiveBan {
  ip: string;
  reason: string;
  remaining_ttl: number;
  initial_ttl?: number;
  z_score?: number;
  pps?: number;
  os_status?: string;
  os_detail?: string;
}

export interface TelemetryFrame {
  timestamp: number;
  pps: number;
  mu: number;
  sigma: number;
  z_score: number;
  is_anomaly: boolean;
  is_warmed_up: boolean;
  warm_up_progress: number;
  delta_t_ms: number;
  syn_ratio: number;
  port_entropy: number;
  posture_score: number;
  status: EngineStatus;
  mode: string;
  total_packets: number;
  total_dropped: number;
  active_bans: ActiveBan[];
  recent_packets: PacketLog[];
  // v3: AI-assisted analysis, persisted events, firewall state
  threat?: ThreatAnalysis;
  ml?: MlStatus;
  new_events?: SecurityEvent[];
  latest_event?: SecurityEvent | null;
  events_total?: number;
  firewall?: { mode: 'off' | 'dry_run' | 'armed'; pending: PendingOsAction[] };
}

export interface ThreatAnalysis {
  risk_score: number;
  severity: EngineStatus;
  attack_type: string;
  attack_label: string;
  confidence: number;
  reason: string;
  recommended_action: 'MONITOR' | 'ALERT' | 'QUARANTINE' | 'ALERT_ONLY_WHITELISTED';
  source_ip: string | null;
  stat_score: number;
  ml_score: number;
  is_alert: boolean;
}

export interface MlStatus {
  available: boolean;
  trained: boolean;
  model: string;
  samples_collected: number;
  samples_required: number;
  training_progress: number;
  ml_score: number;
  is_anomaly: boolean;
}

export interface SecurityEvent {
  id: number;
  timestamp: number;
  iso_time: string;
  source_ip: string | null;
  attack_type: string;
  attack_label: string;
  risk_score: number;
  severity: EngineStatus;
  confidence: number;
  reason: string;
  recommended_action: string;
  action_taken: string;
  stat_score: number;
  ml_score: number;
  z_score: number;
  pps: number;
  traffic_mode: string;
}

export interface PendingOsAction {
  token: string;
  ip: string;
  command: string;
  expires_in: number;
  dry_run: boolean;
  reason: string;
}

export interface AttackSimulationParams {
  type: 'burst' | 'syn_flood' | 'port_scan';
  count?: number;
  ip?: string;
}
