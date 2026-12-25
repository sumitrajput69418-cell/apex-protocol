"""
Detection tests (TC01-TC17): normal traffic, SYN flood, port scan, burst,
whitelisting, ML engine, threat analysis output, decision-tree classification.
"""
import random

import pytest

from engine.anomaly import StatisticalAnomalyEngine
from engine.features import extract_features, feature_vector, is_pure_syn
from engine.ml import MLAnomalyEngine
from engine.threat import ThreatFusionEngine
from engine.traffic_sim import (NormalTrafficGenerator, burst_packets, port_scan_packets,
                                syn_flood_packets)
from tests.conftest import Harness

VALID_ACTIONS = {"MONITOR", "ALERT", "QUARANTINE", "ALERT_ONLY_WHITELISTED"}


# ----------------------------------------------------------- normal traffic
def test_TC01_normal_traffic_raises_no_alerts():
    """30 simulated minutes (9,000 ticks) of normal traffic must create 0 events and 0 quarantines."""
    h = Harness(seed=3)
    events, max_risk = h.run_normal(9000)
    assert events == []
    assert len(h.rt.firewall.bans) == 0
    assert max_risk < h.rt.fusion.cfg.alert_threshold
    assert h.rt.ml_engine.is_trained


@pytest.mark.parametrize("seed", [11, 12, 13])
def test_TC02_normal_traffic_other_random_seeds(seed):
    """Different random traffic (3 seeds x 10 simulated minutes) must also stay alert-free."""
    h = Harness(seed=seed)
    events, _ = h.run_normal(3000)
    assert events == [] and not h.rt.firewall.bans


# ------------------------------------------------------------- SYN flood
def test_TC03_syn_flood_detected_and_quarantined(trained):
    """A simulated SYN flood is classified SYN_FLOOD, scored >= 70, quarantined and stored in the database."""
    ip = "198.51.100.10"
    o = trained.tick(syn_flood_packets(trained.rng, trained.clock.t, 180, ip))
    t = o["threat"]
    assert t["attack_type"] == "SYN_FLOOD"
    assert t["risk_score"] >= 70 and t["recommended_action"] == "QUARANTINE"
    assert t["source_ip"] == ip
    assert trained.rt.firewall.is_blocked(ip)
    assert len(o["new_events"]) == 1
    stored = trained.rt.db.get_event(o["new_events"][0]["id"])
    assert stored["source_ip"] == ip and stored["action_taken"] == "QUARANTINED"


def test_TC04_syn_flood_detected_before_any_baseline_exists():
    """Rule-based detection must work from the very first tick (no warm-up, ML untrained)."""
    h = Harness(seed=5)
    o = h.tick(syn_flood_packets(h.rng, h.clock.t, 180, "198.51.100.11"))
    assert not h.rt.ml_engine.is_trained and not o["is_warmed_up"]
    assert o["threat"]["attack_type"] == "SYN_FLOOD"
    assert o["threat"]["is_alert"]


def test_TC05_small_syn_flood_still_alerts(trained):
    """A weaker 40-packet SYN flood must at least raise an alert."""
    o = trained.tick(syn_flood_packets(trained.rng, trained.clock.t, 40, "198.51.100.12"))
    assert o["threat"]["attack_type"] == "SYN_FLOOD" and o["threat"]["is_alert"]


# -------------------------------------------------------------- port scan
def test_TC06_port_scan_detected_as_port_scan_not_syn_flood(trained):
    """A port scan is made of SYN packets, but must be classified PORT_SCAN (regression for original misclassification)."""
    ip = "203.0.113.61"
    o = trained.tick(port_scan_packets(trained.rng, trained.clock.t, 120, ip))
    t = o["threat"]
    assert t["attack_type"] == "PORT_SCAN"
    assert t["risk_score"] >= 70 and trained.rt.firewall.is_blocked(ip)
    assert t["indicators"]["unique_ports"] >= 100


def test_TC07_slow_small_port_scan_raises_alert(trained):
    """A modest 25-port scan must be detected (alert level at least)."""
    o = trained.tick(port_scan_packets(trained.rng, trained.clock.t, 25, "203.0.113.62"))
    assert o["threat"]["attack_type"] == "PORT_SCAN" and o["threat"]["is_alert"]


# --------------------------------------------------------- volumetric burst
def test_TC08_volumetric_burst_detected_by_zscore(trained):
    """A 150-packet burst from one host: Z-score engine fires, classified VOLUMETRIC_DOS and quarantined."""
    ip = "203.0.113.63"
    o = trained.tick(burst_packets(trained.rng, trained.clock.t, 150, ip))
    assert o["threat"]["attack_type"] == "VOLUMETRIC_DOS"
    assert o["z_score"] > 3.5
    assert o["threat"]["recommended_action"] == "QUARANTINE" and trained.rt.firewall.is_blocked(ip)


# ------------------------------------------------------------- whitelisting
def test_TC09_whitelisted_private_host_alerts_but_is_never_blocked(trained):
    """An attack from a private/whitelisted address is reported (ALERT_ONLY_WHITELISTED) and NOT blocked."""
    ip = "192.168.1.77"
    o = trained.tick(syn_flood_packets(trained.rng, trained.clock.t, 180, ip))
    assert o["threat"]["recommended_action"] == "ALERT_ONLY_WHITELISTED"
    assert not trained.rt.firewall.is_blocked(ip)
    assert o["new_events"][0]["action_taken"] == "ALERT_ONLY_WHITELISTED"


def test_TC10_user_whitelist_entry_is_respected(trained):
    """A public IP added to the whitelist is never quarantined, even during a confirmed attack."""
    ip = "198.51.100.99"
    trained.rt.firewall.add_whitelist(ip)
    o = trained.tick(syn_flood_packets(trained.rng, trained.clock.t, 180, ip))
    assert o["threat"]["is_alert"] and not trained.rt.firewall.is_blocked(ip)
    assert o["new_events"][0]["action_taken"] == "ALERT_ONLY_WHITELISTED"


# ------------------------------------------------ sustained attack handling
def test_TC11_sustained_flood_creates_one_event_and_keeps_original_ttl():
    """10 consecutive attack ticks from the same host = 1 event, TTL is not reset by every tick."""
    h = Harness(seed=7)
    h.run_normal(100)
    ip, events = "198.51.100.13", []
    ttl_after_first = None
    for i in range(10):
        o = h.tick(syn_flood_packets(h.rng, h.clock.t, 180, ip))
        events += o["new_events"]
        if i == 0:
            ttl_after_first = h.rt.firewall.bans[ip]["expires_at"]
    assert len(events) == 1
    assert h.rt.firewall.bans[ip]["expires_at"] == ttl_after_first
    assert h.rt.suppressed_duplicates >= 9


# ------------------------------------------------------------------- ML
def test_TC12_isolation_forest_separates_attacks_from_normal():
    """Trained on normal windows only, the Isolation Forest scores SYN floods/scans >=0.5 and normal windows <0.5 (>= 99.5%)."""
    gen = NormalTrafficGenerator(seed=1)
    t = 1e6
    train = []
    for _ in range(400):
        train.append(feature_vector(extract_features(gen.window(t, 0.2), 0.2))); t += 0.2
    ml = MLAnomalyEngine(min_train_samples=300)
    for v in train:
        ml.add_training_sample(v)
    assert ml.is_trained

    gen2, normal_flags = NormalTrafficGenerator(seed=2), 0
    n = 600
    for _ in range(n):
        v = feature_vector(extract_features(gen2.window(t, 0.2), 0.2)); t += 0.2
        normal_flags += ml.score(v)["is_anomaly"]
    assert normal_flags / n <= 0.005

    rng = random.Random(4)
    for make in (lambda: syn_flood_packets(rng, t, 150, "198.51.100.5"), lambda: port_scan_packets(rng, t, 100, "203.0.113.5")):
        v = feature_vector(extract_features(gen2.window(t, 0.2) + make(), 0.2))
        assert ml.score(v)["ml_score"] >= 0.5


def test_TC13_system_works_while_ml_is_still_training():
    """Before the model exists ml_score is 0 and rule-based detection is unaffected."""
    ml = MLAnomalyEngine()
    assert not ml.is_trained
    r = ml.score([30, 30, 0.05, 1.2, 6, 5, 0.2, 700, 4])
    assert r["trained"] is False and r["ml_score"] == 0.0 and r["is_anomaly"] is False


def test_TC14_ml_never_learns_from_attack_windows(trained):
    """Windows scored as threats are excluded from ML training data (prevents model poisoning)."""
    before = len(trained.rt.ml_engine.samples)
    trained.tick(syn_flood_packets(trained.rng, trained.clock.t, 180, "198.51.100.14"))
    after_attack = len(trained.rt.ml_engine.samples)
    assert after_attack == min(before, trained.rt.ml_engine.max_train_samples)


# ----------------------------------------------------------- threat analysis
def test_TC15_threat_analysis_contains_all_required_fields(trained):
    """Risk score /100, attack type, reason, confidence and recommended action are always present and sane."""
    o = trained.tick(syn_flood_packets(trained.rng, trained.clock.t, 180, "198.51.100.15"))
    t = o["threat"]
    assert isinstance(t["risk_score"], int) and 0 <= t["risk_score"] <= 100
    assert 0 <= t["confidence"] <= 100
    assert t["attack_type"] and t["attack_label"]
    assert "198.51.100.15" in t["reason"] and "SYN" in t["reason"]
    assert t["recommended_action"] in VALID_ACTIONS
    assert o["ml"]["trained"] is True


def test_TC16_confidence_is_higher_when_both_engines_agree():
    """Same SYN flood: confidence with a trained ML engine must exceed confidence from rules alone."""
    untrained = Harness(seed=8)
    c_rules = untrained.tick(syn_flood_packets(untrained.rng, untrained.clock.t, 180, "198.51.100.16"))["threat"]["confidence"]
    full = Harness(seed=8)
    full.run_normal(900)
    c_both = full.tick(syn_flood_packets(full.rng, full.clock.t, 180, "198.51.100.16"))["threat"]["confidence"]
    assert c_both > c_rules


def test_TC17_ml_only_anomaly_cannot_trigger_quarantine():
    """Fusion cap: with no rule evidence, an ML score of 1.0 gives risk <= 65 -> alert only, never auto-block."""
    f = extract_features(NormalTrafficGenerator(seed=1).window(1e6, 0.2), 0.2)
    stat = {"z_score": 0.0, "is_warmed_up": True, "mean": 30, "threshold": 3.0}
    ml = {"trained": True, "ml_score": 1.0, "is_anomaly": True}
    a = ThreatFusionEngine().analyze(f, stat, ml)
    assert a.attack_type == "ANOMALOUS_BEHAVIOUR"
    assert a.risk_score <= 65 and a.recommended_action != "QUARANTINE"


# ------------------------------------------------------ decision tree (table)
@pytest.mark.parametrize("feat, z, expected", [
    ({"talker_packets": 120, "talker_unique_ports": 100, "talker_port_entropy": 6.5, "talker_syn_ratio": 1.0, "pps": 600}, 12, "PORT_SCAN"),
    ({"talker_packets": 180, "talker_unique_ports": 1, "talker_port_entropy": 0.0, "talker_syn_ratio": 1.0, "pps": 900}, 20, "SYN_FLOOD"),
    ({"talker_packets": 150, "talker_unique_ports": 1, "talker_port_entropy": 0.0, "talker_syn_ratio": 0.0, "pps": 750}, 20, "VOLUMETRIC_DOS"),
    ({"talker_packets": 3, "talker_unique_ports": 2, "talker_port_entropy": 1.0, "talker_syn_ratio": 0.05, "pps": 30}, 0.4, "NORMAL"),
    ({"talker_packets": 19, "talker_unique_ports": 1, "talker_port_entropy": 0.0, "talker_syn_ratio": 1.0, "pps": 95}, 2.0, "NORMAL"),
])
def test_TC18_decision_tree_classification(feat, z, expected):
    """Table-driven check of every branch of the classification decision tree."""
    stat = {"z_score": z, "is_warmed_up": True}
    assert ThreatFusionEngine().classify(feat, stat, ml_flag=False) == expected


# --------------------------------------------------------- statistics/features
def test_TC19_zscore_engine_warmup_spike_and_constant_input():
    """Z-score engine: no anomaly during warm-up, constant input never divides by zero, a spike exceeds 3 sigma."""
    e = StatisticalAnomalyEngine(warm_up_ticks=50)
    rng = random.Random(1)
    for i in range(49):
        assert e.push(25 + rng.uniform(-3, 3))["is_anomaly"] is False
    e.push(25)
    assert e.get_state()["is_warmed_up"]
    spike = e.push(400)
    assert spike["is_anomaly"] and spike["z_score"] > 3
    flat = StatisticalAnomalyEngine(warm_up_ticks=5)
    for _ in range(20):
        r = flat.push(10.0)
    assert r["z_score"] == 0.0 and r["is_anomaly"] is False


def test_TC20_feature_extraction_correctness():
    """SYN-ACK is not counted as a SYN; port entropy, top talker and SYN ratio are computed correctly."""
    assert is_pure_syn("S") and not is_pure_syn("SA") and not is_pure_syn("PA") and not is_pure_syn("")
    pk = []
    for i in range(10):
        pk.append({"timestamp": 1.0 + i * 0.01, "src_ip": "1.1.1.1", "dst_ip": "d", "proto": "TCP",
                   "dst_port": 80, "flags": "S" if i < 8 else "SA", "size": 100, "action": "ALLOWED"})
    pk.append({"timestamp": 1.2, "src_ip": "2.2.2.2", "dst_ip": "d", "proto": "UDP", "dst_port": 53, "flags": "", "size": 50, "action": "ALLOWED"})
    f = extract_features(pk, 0.2)
    assert f["packet_count"] == 11 and f["top_talker"] == "1.1.1.1"
    assert f["talker_syn_ratio"] == 0.8             # 8 pure SYN out of 10 (the 2 SYN-ACKs excluded)
    assert f["talker_unique_ports"] == 1 and f["talker_port_entropy"] == 0.0
    assert f["top_talker_share"] == round(10 / 11, 3)
    from scapy.all import TCP
    assert str(TCP(flags="SA").flags) == "SA"       # the flag string format the sniffer relies on
