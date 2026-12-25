"""
ApexRuntime: owns every component and implements one detection tick.

    features -> statistical engine ----\
                                         >-- threat fusion -> response -> database
    features -> ML engine (Isolation) --/                                    |
                                                                       WebSocket payload

`process_features()` is pure orchestration (no threads, no sleeping, no HTTP),
so the automated tests can drive thousands of ticks in milliseconds and the
FastAPI layer stays a thin wrapper.
"""

import logging
import os
import time
from typing import Any, Dict, List, Optional, Tuple

from engine.anomaly import StatisticalAnomalyEngine
from engine.database import EventDatabase
from engine.features import feature_vector
from engine.firewall import AutonomousFirewallSupervisor
from engine.ml import MLAnomalyEngine
from engine.sniffer import PacketIngestionEngine
from engine.threat import ThreatAnalysis, ThreatConfig, ThreatFusionEngine

logger = logging.getLogger("IPS.Runtime")

EVENT_COOLDOWN_SECONDS = 10.0       # same (source, attack) is stored at most once per window
SNAPSHOT_INTERVAL_SECONDS = 10.0


def _env_bool(name: str, default: bool = False) -> bool:
    return os.environ.get(name, str(int(default))).strip().lower() in ("1", "true", "yes", "on")


class ApexRuntime:
    def __init__(
        self,
        db_path: str = "data/apex.db",
        traffic_mode: str = "auto",
        real_firewall: bool = False,
        dry_run: bool = False,
        lab_networks: Optional[List[str]] = None,
        threat_config: Optional[ThreatConfig] = None,
        ml_min_samples: int = 300,
        warm_up_ticks: int = 50,
        clock=time.time,
        start_sniffer: bool = True,
    ):
        self.clock = clock
        self.start_time = clock()
        self.db = EventDatabase(db_path)
        self.firewall = AutonomousFirewallSupervisor(
            default_ttl=300,
            enable_system_rules=real_firewall,
            dry_run=dry_run,
            lab_networks=lab_networks,
            clock=clock,
            traffic_mode_getter=lambda: self.sniffer.active_mode,
            action_listener=self._log_firewall_action,
        )
        self.sniffer = PacketIngestionEngine(firewall=self.firewall, mode=traffic_mode)
        self.stat_engine = StatisticalAnomalyEngine(capacity=500, warm_up_ticks=warm_up_ticks, z_threshold=3.0)
        self.ml_engine = MLAnomalyEngine(min_train_samples=ml_min_samples)
        self.fusion = ThreatFusionEngine(threat_config or ThreatConfig())
        self._start_sniffer = start_sniffer

        for row in self.db.list_whitelist():        # restore user whitelist
            self.firewall.add_whitelist(row["entry"])

        self.latest_telemetry: Dict[str, Any] = {}
        self.latest_event: Optional[Dict[str, Any]] = None
        self.events_created = 0
        self.suppressed_duplicates = 0
        self._cooldown: Dict[Tuple[Optional[str], str], float] = {}
        self._last_snapshot = 0.0
        self._current_event_id: Optional[int] = None

    # --------------------------------------------------------------- factory
    @classmethod
    def from_env(cls) -> "ApexRuntime":
        cfg = ThreatConfig(
            alert_threshold=int(os.environ.get("APEX_ALERT_THRESHOLD", 40)),
            quarantine_threshold=int(os.environ.get("APEX_QUARANTINE_THRESHOLD", 70)),
        )
        labs = [x for x in os.environ.get("APEX_LAB_NETWORKS", "").split(",") if x.strip()]
        return cls(
            db_path=os.environ.get("APEX_DB_PATH", "data/apex.db"),
            traffic_mode=os.environ.get("APEX_TRAFFIC_MODE", "auto"),
            real_firewall=_env_bool("APEX_REAL_FIREWALL", False),
            dry_run=_env_bool("APEX_FIREWALL_DRY_RUN", False),
            lab_networks=labs,
            threat_config=cfg,
            ml_min_samples=int(os.environ.get("APEX_ML_MIN_SAMPLES", 300)),
        )

    # ------------------------------------------------------------- lifecycle
    def start(self) -> str:
        return self.sniffer.start() if self._start_sniffer else self.sniffer.active_mode

    def stop(self) -> None:
        self.sniffer.stop()
        self.firewall.shutdown()            # remove every OS rule we created
        self.db.close()

    # ----------------------------------------------------------------- audit
    def _log_firewall_action(self, **kw: Any) -> None:
        try:
            if kw.get("event_id") is None:
                kw["event_id"] = self._current_event_id
            self.db.add_firewall_action(**kw, ts=self.clock())
        except Exception as e:      # the audit trail must never crash the detector
            logger.error(f"could not write firewall audit row: {e}")

    # ------------------------------------------------------------------ tick
    def process_tick(self) -> Dict[str, Any]:
        """Live path: pull the last window from the sniffer and process it."""
        return self.process_features(self.sniffer.tick())

    def process_features(self, features: Dict[str, Any]) -> Dict[str, Any]:
        now = self.clock()
        pps = features["pps"]

        # 1. both detection engines look at the same window
        stat = self.stat_engine.push(pps)
        vec = feature_vector(features)
        ml = self.ml_engine.score(vec)

        # 2. fuse into one risk score + classification
        top = features.get("top_talker")
        analysis = self.fusion.analyze(features, stat, ml, is_whitelisted=bool(top and self.firewall.is_whitelisted(top)))

        # 3. only ever learn from windows that look harmless
        if analysis.risk_score <= self.fusion.cfg.trusted_risk:
            self.ml_engine.add_training_sample(vec)

        # 4. respond + store
        new_events: List[Dict[str, Any]] = []
        if analysis.is_alert:
            ev = self._handle_alert(analysis, features, now)
            if ev:
                new_events.append(ev)

        self.firewall.clean_expired()
        active_bans = self.firewall.get_active_bans()

        # 5. periodic history snapshot
        if now - self._last_snapshot >= SNAPSHOT_INTERVAL_SECONDS:
            self._last_snapshot = now
            self.db.add_snapshot(now, pps, stat["z_score"], features["syn_ratio"], features["port_entropy"],
                                 analysis.ml_score, analysis.risk_score)

        # 6. posture score = inverse of risk, minus a small penalty per active quarantine
        warmed = stat["is_warmed_up"]
        posture = 100 if not warmed else int(max(0, min(100, 100 - analysis.risk_score - min(20, len(active_bans) * 5))))
        status = analysis.severity if warmed or analysis.is_alert else "nominal"

        payload = {
            "timestamp": round(now, 3),
            "pps": pps,
            "mu": stat["mean"], "sigma": stat["std"], "z_score": stat["z_score"],
            "is_anomaly": stat["is_anomaly"], "is_warmed_up": warmed,
            "warm_up_progress": min(100, int(stat["count"] / self.stat_engine.warm_up_ticks * 100)),
            "delta_t_ms": features["delta_t_ms"], "syn_ratio": features["syn_ratio"], "port_entropy": features["port_entropy"],
            "posture_score": posture, "status": status,
            "mode": self.sniffer.active_mode,
            "total_packets": self.sniffer.total_packets_seen, "total_dropped": self.sniffer.total_dropped_seen,
            "active_bans": active_bans,
            "recent_packets": self.sniffer.get_recent_packets(limit=20),
            # --- new in v3 ---
            "threat": analysis.as_dict(),
            "ml": self.ml_engine.status(score=analysis.ml_score),
            "new_events": new_events,
            "latest_event": self.latest_event,
            "events_total": self.events_created,
            "firewall": {"mode": self.firewall.real_mode, "pending": self.firewall.get_pending_os_actions()},
        }
        self.latest_telemetry = payload
        return payload

    # -------------------------------------------------------------- response
    def _handle_alert(self, a: ThreatAnalysis, f: Dict[str, Any], now: float) -> Optional[Dict[str, Any]]:
        """Store/escalate one alert. Returns the stored event, or None if it is a duplicate."""
        src = a.source_ip
        # an already-quarantined source keeps generating packets; that is not a new incident
        if src and self.firewall.is_blocked(src):
            self.suppressed_duplicates += 1
            return None
        key = (src, a.attack_type)
        last = self._cooldown.get(key)
        if last is not None and now - last < EVENT_COOLDOWN_SECONDS:
            self.suppressed_duplicates += 1
            return None
        self._cooldown[key] = now
        if len(self._cooldown) > 500:       # bound memory
            self._cooldown = {k: t for k, t in self._cooldown.items() if now - t < EVENT_COOLDOWN_SECONDS}

        action_taken = {
            "QUARANTINE": "QUARANTINED",
            "ALERT_ONLY_WHITELISTED": "ALERT_ONLY_WHITELISTED",
            "ALERT": "ALERT",
        }.get(a.recommended_action, "ALERT")

        analysis = a.as_dict()
        # write the event first so firewall audit rows can reference its id
        event = self.db.add_event(analysis, action_taken, traffic_mode=self.sniffer.active_mode, ts=now)
        self._current_event_id = event["id"]
        try:
            if a.recommended_action == "QUARANTINE" and src:
                ok = self.firewall.block_ip(
                    src, reason=f"{a.attack_type} (risk {a.risk_score}, {a.confidence}% conf.)",
                    z_score=analysis["indicators"]["z_score"], pps=f["pps"], event_id=event["id"])
                if not ok:      # whitelist guard refused at the last moment
                    action_taken = "ALERT_ONLY_WHITELISTED"
                elif self.firewall.bans.get(src, {}).get("os_status") == "PENDING_APPROVAL":
                    action_taken = "QUARANTINED_OS_PENDING"
                if action_taken != event["action_taken"]:
                    self.db.update_event_action(event["id"], action_taken)
                    event = self.db.get_event(event["id"]) or event
        finally:
            self._current_event_id = None

        self.events_created += 1
        self.latest_event = event
        logger.warning(f"[EVENT #{event['id']}] {a.attack_label} from {src or 'n/a'} risk={a.risk_score} "
                       f"conf={a.confidence}% -> {action_taken}")
        return event

    # ------------------------------------------------------------ introspect
    def health(self) -> Dict[str, Any]:
        t = self.latest_telemetry
        return {
            "status": "healthy",
            "engine": "APEX Protocol IPS",
            "version": "3.0.0",
            "mode": self.sniffer.active_mode,
            "uptime_seconds": round(self.clock() - self.start_time, 1),
            "total_packets": self.sniffer.total_packets_seen,
            "total_dropped": self.sniffer.total_dropped_seen,
            "active_bans_count": len(self.firewall.bans),
            "posture_score": t.get("posture_score", 100),
            "posture_status": t.get("status", "nominal"),
            "events_total": self.events_created,
            "ml_trained": self.ml_engine.is_trained,
            "firewall_mode": self.firewall.real_mode,
            "database": self.db.path,
            "timestamp": self.clock(),
        }
