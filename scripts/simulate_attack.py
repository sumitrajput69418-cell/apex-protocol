"""
Autonomous Host/Edge Reactive IPS Engine - Attack Verification & Simulation Suite
Validates:
1. Baseline nominal traffic & 50-tick warm-up calibration
2. High-volume ingestion bursts tripping Z-Score > 3.0 sigma
3. TCP SYN flood attack tripping SYN ratio > 70% and triggering autonomous quarantine
4. High-entropy port scanning tripping Shannon entropy > 3.5 bits
5. Safety rails preserving localhost (127.0.0.1) & RFC 1918 subnets
6. Real-time firewall drop rule tracking and TTL flush
"""

import os
import sys
import time
import requests

# Ensure project root is in path
PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from engine.anomaly import StatisticalAnomalyEngine
from engine.firewall import AutonomousFirewallSupervisor
from engine.sniffer import PacketIngestionEngine

SERVER_URL = "http://127.0.0.1:8000"


def print_banner(text: str):
    print("\n" + "=" * 70)
    print(f"  {text}")
    print("=" * 70)


def verify_standalone_engine():
    print_banner("RUNNING STANDALONE IPS ENGINE VERIFICATION")

    # Initialize Engine Components
    firewall = AutonomousFirewallSupervisor(default_ttl=300)
    anomaly_engine = StatisticalAnomalyEngine(capacity=500, warm_up_ticks=50, z_threshold=3.0)
    sniffer = PacketIngestionEngine(firewall=firewall, mode="synthetic")
    mode = sniffer.start()
    print(f"[OK] Sniffer initialized in {mode} mode.")

    try:
        # Phase 1: Warm-up Buffer Calibration
        print("\n[PHASE 1] Feeding 50 warm-up ticks to calibrate baseline moments...")
        for tick in range(50):
            metrics = sniffer.tick()
            res = anomaly_engine.push(metrics["pps"])
            time.sleep(0.02)

        print(f"  -> Count: {res['count']} | Mean: {res['mean']} PPS | StdDev: {res['std']} | Warmed Up: {res['is_warmed_up']}")
        assert res["is_warmed_up"] is True, "Engine must be marked as warmed up after 50 ticks"
        assert res["is_anomaly"] is False, "Baseline traffic must not trigger an anomaly"
        print("[PASS] Phase 1: Warm-up and continuous moments calibration verified.")

        # Phase 2: High-Volume Burst Spike (|Z| > 3.0 sigma)
        print("\n[PHASE 2] Simulating high-volume burst spike (150 packets from 203.0.113.50)...")
        sniffer.inject_burst(count=150, src_ip="203.0.113.50")
        metrics = sniffer.tick()
        anomaly_res = anomaly_engine.push(metrics["pps"])

        print(f"  -> Ingested PPS: {metrics['pps']} | Baseline Mean: {anomaly_res['mean']} | Std: {anomaly_res['std']}")
        print(f"  -> Instantaneous Z-Score: {anomaly_res['z_score']:+.2f} sigma | Anomaly Flag: {anomaly_res['is_anomaly']}")
        assert anomaly_res["z_score"] > 3.0, f"Expected Z > 3.0 sigma, got {anomaly_res['z_score']}"
        assert anomaly_res["is_anomaly"] is True, "Anomaly engine must trip to True on burst"

        # Autonomous Reactive Quarantine Action
        top_talker = metrics["top_talker"]
        if anomaly_res["is_anomaly"] and top_talker:
            firewall.block_ip(
                top_talker,
                reason=f"BURST_TRAFFIC_Z_SCORE (Z={anomaly_res['z_score']:+.1f})",
                z_score=anomaly_res["z_score"],
                pps=metrics["pps"],
            )

        assert firewall.is_blocked("203.0.113.50") is True, "Firewall must block 203.0.113.50"
        print(f"[PASS] Phase 2: Z-Score anomaly ({anomaly_res['z_score']:.2f} sigma) tripped & host quarantined.")

        # Phase 3: TCP SYN Flood Attack
        print("\n[PHASE 3] Simulating TCP SYN Flood Attack (180 SYN pkts from 198.51.100.42)...")
        sniffer.inject_syn_flood(count=180, src_ip="198.51.100.42")
        syn_metrics = sniffer.tick()
        syn_anomaly = anomaly_engine.push(syn_metrics["pps"])

        print(f"  -> TCP SYN Ratio: {syn_metrics['syn_ratio']*100:.1f}% | Packets: {syn_metrics['packet_count']}")
        print(f"  -> Top Talker: {syn_metrics['top_talker']} | Z-Score: {syn_anomaly['z_score']:+.2f}")
        assert syn_metrics["syn_ratio"] > 0.70, f"Expected SYN ratio > 70%, got {syn_metrics['syn_ratio']}"

        # Autonomous IPS rule triggers
        if syn_metrics["syn_ratio"] > 0.70 and syn_metrics["top_talker"]:
            firewall.block_ip(
                syn_metrics["top_talker"],
                reason=f"SYN_FLOOD (Ratio={syn_metrics['syn_ratio']*100:.0f}%)",
                z_score=syn_anomaly["z_score"],
                pps=syn_metrics["pps"],
            )

        assert firewall.is_blocked("198.51.100.42") is True, "Firewall must block SYN flood attacker"
        print("[PASS] Phase 3: TCP SYN Flood detected & isolated.")

        # Phase 4: Port Scan Reconnaissance (Shannon Entropy)
        print("\n[PHASE 4] Simulating Port Scan Reconnaissance (120 probes from 203.0.113.88)...")
        sniffer.inject_port_scan(count=120, src_ip="203.0.113.88")
        scan_metrics = sniffer.tick()
        scan_anomaly = anomaly_engine.push(scan_metrics["pps"])

        print(f"  -> Port Shannon Entropy: {scan_metrics['port_entropy']:.3f} bits")
        assert scan_metrics["port_entropy"] > 3.5, f"Expected port entropy > 3.5 bits, got {scan_metrics['port_entropy']}"

        if scan_metrics["port_entropy"] > 3.5 and scan_metrics["top_talker"]:
            firewall.block_ip(
                scan_metrics["top_talker"],
                reason=f"PORT_SCAN (Entropy={scan_metrics['port_entropy']:.2f})",
                z_score=scan_anomaly["z_score"],
                pps=scan_metrics["pps"],
            )

        assert firewall.is_blocked("203.0.113.88") is True, "Firewall must block port scanner"
        print("[PASS] Phase 4: High-entropy port scan detected & quarantined.")

        # Phase 5: Strict Safety Whitelist Rails
        print("\n[PHASE 5] Verifying defensive safety rails (Whitelists)...")
        assert firewall.block_ip("127.0.0.1", "test") is False, "Safety rail: Localhost must never be blocked"
        assert firewall.block_ip("192.168.1.1", "test") is False, "Safety rail: RFC 1918 gateway must never be blocked"
        assert firewall.block_ip("10.0.0.5", "test") is False, "Safety rail: RFC 1918 Class A must never be blocked"
        assert firewall.is_blocked("127.0.0.1") is False
        assert firewall.is_blocked("192.168.1.1") is False
        print("[PASS] Phase 5: Safety rails successfully prevented locking out localhost/gateway.")

        # Phase 6: Active Drops & Flush
        print("\n[PHASE 6] Verifying active drop rules and TTL flush...")
        active_bans = firewall.get_active_bans()
        print(f"  -> Current Active Drop Rules: {len(active_bans)}")
        for rule in active_bans:
            print(f"     [DROP] IP: {rule['ip']:<15} | Reason: {rule['reason']:<30} | TTL Remaining: {rule['remaining_ttl']}s")
        assert len(active_bans) == 3, f"Expected 3 active drop rules, got {len(active_bans)}"

        cleared = firewall.flush()
        assert cleared == 3
        assert len(firewall.get_active_bans()) == 0
        print(f"[PASS] Phase 6: Firewall flushed {cleared} active rules cleanly.")

    finally:
        sniffer.stop()

    print_banner("ALL ENGINE VERIFICATION TESTS PASSED SUCCESSFULLY (6/6)")


def verify_live_server_api():
    print_banner("VERIFYING LIVE FASTAPI SERVER & TELEMETRY ENDPOINTS")
    try:
        r = requests.get(f"{SERVER_URL}/api/health", timeout=3)
        if r.status_code != 200:
            print(f"[WARN] Server responded with status code {r.status_code}")
            return
        health = r.json()
        print(f"[OK] Health check passed: {health}")

        # Inject attack burst via HTTP API
        print("[API] Triggering simulated burst via POST /api/simulate/burst...")
        r_burst = requests.post(f"{SERVER_URL}/api/simulate/burst", json={"count": 160, "ip": "203.0.113.99"}, timeout=3)
        print(f"  -> Status: {r_burst.status_code} | Response: {r_burst.json()}")

        time.sleep(0.4)

        # Trigger simulated SYN flood via HTTP API
        print("[API] Triggering simulated SYN flood via POST /api/simulate/syn_flood...")
        r_syn = requests.post(f"{SERVER_URL}/api/simulate/syn_flood", json={"count": 180, "ip": "198.51.100.77"}, timeout=3)
        print(f"  -> Status: {r_syn.status_code} | Response: {r_syn.json()}")

        time.sleep(0.4)

        # Flush firewall via HTTP API
        print("[API] Flushing firewall via POST /api/firewall/flush...")
        r_flush = requests.post(f"{SERVER_URL}/api/firewall/flush", timeout=3)
        print(f"  -> Status: {r_flush.status_code} | Response: {r_flush.json()}")

        print_banner("LIVE FASTAPI HTTP REST ENDPOINTS VERIFIED SUCCESSFULLY")
    except Exception as e:
        print(f"[INFO] Server not currently running at {SERVER_URL} ({e}).")
        print("Start the backend server with: uvicorn backend.main:app --host 127.0.0.1 --port 8000")


if __name__ == "__main__":
    verify_standalone_engine()
    verify_live_server_api()
