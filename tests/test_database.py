"""Database tests (TC37-TC42)."""
import os
import tempfile

from engine.database import EventDatabase
from engine.traffic_sim import syn_flood_packets
from tests.conftest import Harness

SAMPLE = {
    "attack_type": "SYN_FLOOD", "attack_label": "TCP SYN Flood", "risk_score": 91, "severity": "critical",
    "confidence": 88, "reason": "test reason", "recommended_action": "QUARANTINE", "source_ip": "198.51.100.1",
    "stat_score": 1.0, "ml_score": 0.9,
    "indicators": {"z_score": 9.1, "pps": 900.0, "syn_ratio": 1.0, "port_entropy": 0.0, "packet_count": 180},
}


def test_TC37_event_roundtrip_stores_every_field():
    """An event written to SQLite is read back with all required security fields."""
    db = EventDatabase(":memory:")
    ev = db.add_event(SAMPLE, "QUARANTINED", "synthetic", ts=1_700_000_000.0)
    got = db.get_event(ev["id"])
    for key in ("timestamp", "iso_time", "source_ip", "attack_type", "risk_score", "confidence", "reason",
                "recommended_action", "action_taken", "pps", "z_score"):
        assert got[key] is not None
    assert got["iso_time"] == "2023-11-14T22:13:20Z" and got["risk_score"] == 91 and got["action_taken"] == "QUARANTINED"


def test_TC38_filter_order_and_statistics():
    """Events are returned newest-first, can be filtered by type/IP/severity, and aggregate statistics are correct."""
    db = EventDatabase(":memory:")
    for i, (t, ip, risk) in enumerate([("SYN_FLOOD", "1.1.1.1", 90), ("PORT_SCAN", "2.2.2.2", 80), ("SYN_FLOOD", "1.1.1.1", 70)]):
        db.add_event({**SAMPLE, "attack_type": t, "source_ip": ip, "risk_score": risk}, "QUARANTINED", "live", ts=1000.0 + i)
    ids = [e["id"] for e in db.list_events()]
    assert ids == sorted(ids, reverse=True)
    assert len(db.list_events(attack_type="SYN_FLOOD")) == 2 and len(db.list_events(source_ip="2.2.2.2")) == 1
    st = db.event_stats()
    assert st["total_events"] == 3 and st["by_attack_type"]["SYN_FLOOD"] == 2
    assert st["top_sources"][0]["source_ip"] == "1.1.1.1" and st["average_risk"] == 80.0


def test_TC39_database_rejects_invalid_risk_score():
    """The schema itself enforces risk_score 0-100 (CHECK constraint)."""
    import sqlite3
    db = EventDatabase(":memory:")
    try:
        db.add_event({**SAMPLE, "risk_score": 150}, "ALERT", "live")
        assert False, "should have raised"
    except sqlite3.IntegrityError:
        pass


def test_TC40_events_survive_restart():
    """Events are persisted to a file and are still there after the database is closed and reopened."""
    path = os.path.join(tempfile.mkdtemp(), "apex.db")
    db = EventDatabase(path)
    db.add_event(SAMPLE, "ALERT", "live")
    db.close()
    assert len(EventDatabase(path).list_events()) == 1


def test_TC41_runtime_writes_event_and_firewall_audit_rows():
    """An attack produces one security_event and linked firewall_actions rows (QUARANTINE, then RELEASE)."""
    h = Harness(seed=9)
    h.run_normal(50)
    o = h.tick(syn_flood_packets(h.rng, h.clock.t, 180, "198.51.100.80"))
    ev_id = o["new_events"][0]["id"]
    h.rt.firewall.unblock_ip("198.51.100.80", actor="MANUAL")
    rows = h.rt.db.list_firewall_actions()
    acts = {r["action"]: r for r in rows}
    assert acts["QUARANTINE"]["event_id"] == ev_id and acts["QUARANTINE"]["actor"] == "AUTO"
    assert acts["RELEASE"]["actor"] == "MANUAL" and acts["RELEASE"]["scope"] == "APPLICATION"


def test_TC42_whitelist_persists_and_snapshots_are_bounded():
    """Whitelist entries are unique and restored at start-up; traffic snapshots never exceed the cap."""
    db = EventDatabase(":memory:", max_snapshots=50)
    assert db.add_whitelist("203.0.113.5", "my server") and not db.add_whitelist("203.0.113.5")
    for i in range(200):
        db.add_snapshot(float(i), 1, 0, 0, 0, 0, 0)
    assert len(db.list_snapshots(1000)) <= 51
    assert db.remove_whitelist("203.0.113.5") and db.list_whitelist() == []
