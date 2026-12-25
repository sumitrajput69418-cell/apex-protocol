"""
Threat fusion, risk scoring and classification.

Inputs  : feature dictionary (engine.features), statistical-engine result
          (engine.anomaly), ML-engine result (engine.ml).
Outputs : ThreatAnalysis - risk score 0-100, attack type, reason, confidence,
          recommended action.

Pipeline
--------
1. Statistical score S in [0,1]  = max of three rule-based sub-scores
        volume   : rolling Z-score of packets-per-second (0 below 3.5 sigma, 1 at 8 sigma)
        syn      : share of pure SYN packets sent by the top talker
        scan     : Shannon entropy of the ports the top talker is hitting
2. ML score M in [0,1]           = calibrated Isolation-Forest anomaly score
3. Fusion (probabilistic OR, so either engine can raise the alarm but
   agreement raises it further):
        risk = 100 * (1 - (1 - 0.85*S) * (1 - 0.65*M))
   ML alone can reach at most 65, i.e. an ML-only anomaly can raise an ALERT
   but never an automatic quarantine - that needs rule-based corroboration.
4. Classification by the decision tree documented in docs/ (see `classify`).
5. Response policy:
        risk <  alert_threshold            -> MONITOR (nothing stored)
        alert_threshold <= risk < quarantine_threshold -> ALERT
        risk >= quarantine_threshold and source attributable -> QUARANTINE
        source is whitelisted              -> ALERT_ONLY (never blocked)
"""

from dataclasses import dataclass, field, asdict
from typing import Any, Dict, List, Optional, Tuple


@dataclass
class ThreatConfig:
    alert_threshold: int = 40
    quarantine_threshold: int = 70
    # attribution: one source must clearly dominate the window
    min_talker_packets: int = 15
    min_talker_share: float = 0.5
    # classification thresholds (same values as the original rules)
    syn_ratio_threshold: float = 0.70
    syn_min_packets: int = 20
    scan_entropy_threshold: float = 3.5
    scan_min_ports: int = 15
    z_threshold: float = 3.0
    volumetric_min_pps: float = 50.0
    volume_z_floor: float = 3.5      # Z at which the volume sub-score starts rising
    volume_z_span: float = 4.5       # Z-range over which it rises from 0 to 1
    # fusion weights
    stat_weight: float = 0.85
    ml_weight: float = 0.65
    # a window counts as "normal baseline" for ML training below this risk
    trusted_risk: int = 25


ATTACK_LABELS = {
    "SYN_FLOOD": "TCP SYN Flood",
    "PORT_SCAN": "Port Scan (Reconnaissance)",
    "VOLUMETRIC_DOS": "Volumetric Traffic Flood (DoS)",
    "ANOMALOUS_BEHAVIOUR": "Anomalous Behaviour (ML-detected)",
    "NORMAL": "Normal Traffic",
}


def _clip(x: float) -> float:
    return max(0.0, min(1.0, x))


@dataclass
class ThreatAnalysis:
    risk_score: int
    severity: str                 # nominal | warning | critical
    attack_type: str
    attack_label: str
    confidence: int               # 0-100 %
    reason: str
    recommended_action: str       # MONITOR | ALERT | QUARANTINE | ALERT_ONLY_WHITELISTED
    source_ip: Optional[str]
    attributable: bool
    whitelisted: bool
    stat_score: float
    ml_score: float
    is_alert: bool
    indicators: Dict[str, Any] = field(default_factory=dict)

    def as_dict(self) -> Dict[str, Any]:
        return asdict(self)


class ThreatFusionEngine:
    def __init__(self, config: Optional[ThreatConfig] = None):
        self.cfg = config or ThreatConfig()

    # ------------------------------------------------------------ sub-scores
    def _subscores(self, f: Dict[str, Any], stat: Dict[str, Any]) -> Dict[str, float]:
        c = self.cfg
        z = stat["z_score"] if stat.get("is_warmed_up") else 0.0
        # Ramp starts at 3.5 sigma: on 100 min of normal simulated traffic the maximum Z was 3.39,
        # so ordinary jitter scores 0 while a real flood (Z > 8) scores 1.
        volume = _clip((z - c.volume_z_floor) / c.volume_z_span) if f["pps"] >= c.volumetric_min_pps else 0.0

        syn = 0.0
        if f["talker_packets"] >= c.syn_min_packets and f["talker_syn_ratio"] >= c.syn_ratio_threshold:
            syn = _clip((f["talker_syn_ratio"] - 0.5) / 0.4)

        scan = 0.0
        if (f["talker_packets"] >= c.scan_min_ports and f["talker_unique_ports"] >= c.scan_min_ports
                and f["talker_port_entropy"] >= c.scan_entropy_threshold):
            scan = _clip((f["talker_port_entropy"] - 2.5) / 2.5)

        return {"volume": volume, "syn": syn, "scan": scan}

    # -------------------------------------------------------- decision tree
    def classify(self, f: Dict[str, Any], stat: Dict[str, Any], ml_flag: bool) -> str:
        """
        Decision tree (also drawn in docs/diagrams/decision_tree.png).
        Port scan is tested BEFORE SYN flood because a scan is also made of SYN
        packets; the number of distinct ports is what tells them apart.
        """
        c = self.cfg
        if (f["talker_packets"] >= c.scan_min_ports and f["talker_unique_ports"] >= c.scan_min_ports
                and f["talker_port_entropy"] >= c.scan_entropy_threshold):
            return "PORT_SCAN"
        if f["talker_packets"] >= c.syn_min_packets and f["talker_syn_ratio"] >= c.syn_ratio_threshold:
            return "SYN_FLOOD"
        if (stat.get("is_warmed_up") and stat["z_score"] >= c.z_threshold and f["pps"] >= c.volumetric_min_pps):
            return "VOLUMETRIC_DOS"
        if ml_flag:
            return "ANOMALOUS_BEHAVIOUR"
        return "NORMAL"

    # ---------------------------------------------------------------- reason
    @staticmethod
    def _reason(attack: str, f: Dict[str, Any], stat: Dict[str, Any], ml: Dict[str, Any], src: Optional[str]) -> str:
        who = src or "multiple sources"
        extra = ""
        if ml.get("trained") and ml["ml_score"] > 0.0:
            extra = f" ML anomaly score {ml['ml_score']:.2f}."
        if attack == "SYN_FLOOD":
            return (f"{who} sent {f['talker_packets']} packets in a single ~200 ms capture window, "
                    f"{f['talker_syn_ratio'] * 100:.0f}% of them pure TCP SYN (normal is about 5%), aimed at "
                    f"{f['talker_unique_ports']} port(s). This pattern exhausts a server's half-open connection table.{extra}")
        if attack == "PORT_SCAN":
            return (f"{who} probed {f['talker_unique_ports']} different destination ports in one window "
                    f"(port entropy {f['talker_port_entropy']:.2f} bits; normal traffic stays below 2.5). "
                    f"Systematically walking through ports is reconnaissance for open services.{extra}")
        if attack == "VOLUMETRIC_DOS":
            return (f"Traffic rate jumped to {f['pps']:.0f} packets/s, {stat['z_score']:.1f} standard deviations above the rolling "
                    f"mean of {stat['mean']:.0f} pps (alert threshold {stat['threshold']:.1f}σ). "
                    f"Top source {who} accounts for {f['top_talker_share'] * 100:.0f}% of the packets.{extra}")
        if attack == "ANOMALOUS_BEHAVIOUR":
            return ("The traffic pattern differs from the learned baseline of this host (Isolation Forest) although no "
                    f"known attack signature matched.{extra} Review before taking action.")
        return "Traffic is consistent with the learned baseline."

    # --------------------------------------------------------------- analyze
    def analyze(
        self,
        features: Dict[str, Any],
        stat: Dict[str, Any],
        ml: Dict[str, Any],
        is_whitelisted: bool = False,
    ) -> ThreatAnalysis:
        c = self.cfg
        subs = self._subscores(features, stat)
        stat_score = max(subs.values())
        ml_score = float(ml.get("ml_score", 0.0)) if ml.get("trained") else 0.0
        ml_flag = bool(ml.get("is_anomaly"))

        risk = 100.0 * (1.0 - (1.0 - c.stat_weight * stat_score) * (1.0 - c.ml_weight * ml_score))
        risk_i = int(round(max(0.0, min(100.0, risk))))

        attack = self.classify(features, stat, ml_flag)
        if attack == "NORMAL" and risk_i >= c.alert_threshold:
            attack = "ANOMALOUS_BEHAVIOUR"        # never raise an alert without a name

        src = features.get("top_talker")
        attributable = bool(
            src and features["talker_packets"] >= c.min_talker_packets
            and features["top_talker_share"] >= c.min_talker_share
        )
        source_ip = src if attributable else None

        # confidence: strength of the evidence for the chosen class + agreement of the engines
        sig = {
            "SYN_FLOOD": subs["syn"], "PORT_SCAN": subs["scan"], "VOLUMETRIC_DOS": subs["volume"],
            "ANOMALOUS_BEHAVIOUR": ml_score, "NORMAL": 0.0,
        }[attack]
        stat_flag = stat_score >= 0.5
        agree = 1.0 if (stat_flag and ml_flag) else (0.5 if (stat_flag or ml_flag) else 0.0)
        engines_ready = (1.0 if stat.get("is_warmed_up") else 0.5) * 0.5 + (0.5 if ml.get("trained") else 0.0)
        confidence = int(round(100 * _clip(0.5 * sig + 0.3 * agree + 0.2 * engines_ready))) if attack != "NORMAL" else 0

        is_alert = risk_i >= c.alert_threshold and attack != "NORMAL"
        if risk_i >= c.quarantine_threshold:
            severity = "critical"
        elif risk_i >= c.alert_threshold:
            severity = "warning"
        else:
            severity = "nominal"

        # response policy
        if not is_alert:
            action = "MONITOR"
        elif attributable and is_whitelisted:
            action = "ALERT_ONLY_WHITELISTED"
        elif attributable and risk_i >= c.quarantine_threshold:
            action = "QUARANTINE"
        else:
            action = "ALERT"

        reason = self._reason(attack, features, stat, ml, source_ip)
        if is_alert and action == "ALERT_ONLY_WHITELISTED":
            reason += " Source is whitelisted, so it is reported but never blocked."
        elif is_alert and action == "ALERT" and attack != "ANOMALOUS_BEHAVIOUR":
            reason += (" No single source clearly dominates the traffic, so no host was quarantined."
                       if not attributable else " Risk is below the quarantine threshold, so this is an alert only.")

        return ThreatAnalysis(
            risk_score=risk_i,
            severity=severity,
            attack_type=attack,
            attack_label=ATTACK_LABELS[attack],
            confidence=confidence,
            reason=reason,
            recommended_action=action,
            source_ip=source_ip,
            attributable=attributable,
            whitelisted=bool(is_whitelisted and attributable),
            stat_score=round(stat_score, 3),
            ml_score=round(ml_score, 3),
            is_alert=is_alert,
            indicators={
                "z_score": stat.get("z_score", 0.0),
                "pps": features["pps"],
                "syn_ratio": features["talker_syn_ratio"] if features["talker_packets"] else features["syn_ratio"],
                "port_entropy": features["talker_port_entropy"],
                "unique_ports": features["talker_unique_ports"],
                "top_talker_share": features["top_talker_share"],
                "packet_count": features["packet_count"],
                "sub_scores": {k: round(v, 3) for k, v in subs.items()},
            },
        )
