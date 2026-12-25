"""API / dashboard tests (TC43-TC50). Starts the real FastAPI app (synthetic traffic, temp database)."""
import tempfile
import os

import pytest
from fastapi.testclient import TestClient


@pytest.fixture(scope="module")
def client():
    os.environ.update({"APEX_DB_PATH": os.path.join(tempfile.mkdtemp(), "t.db"),
                       "APEX_TRAFFIC_MODE": "synthetic", "APEX_REAL_FIREWALL": "0"})
    from backend.main import app
    with TestClient(app) as c:
        yield c


def _next_event_frame(ws, limit=60):
    for _ in range(limit):
        frame = ws.receive_json()
        if frame.get("new_events"):
            return frame
    raise AssertionError("no event arrived on the WebSocket")


def test_TC43_health_and_default_safe_configuration(client):
    """Health endpoint reports synthetic mode and real firewall OFF by default."""
    h = client.get("/api/health").json()
    assert h["status"] == "healthy" and h["mode"] == "synthetic" and h["firewall_mode"] == "off"
    fw = client.get("/api/firewall/status").json()
    assert fw["enabled"] is False and fw["confirmation_required"] is True


def test_TC44_dashboard_alert_matches_backend_event(client):
    """The event pushed over the WebSocket is identical to the row stored in the database and served by /api/events."""
    with client.websocket_connect("/ws/telemetry") as ws:
        r = client.post("/api/simulate/syn_flood", json={"ip": "198.51.100.201"})
        assert r.status_code == 200 and r.json()["simulated"] is True
        frame = _next_event_frame(ws)
    ws_event = frame["new_events"][0]
    api_event = client.get(f"/api/events/{ws_event['id']}").json()
    listed = [e for e in client.get("/api/events?limit=50").json()["events"] if e["id"] == ws_event["id"]]
    assert ws_event == api_event == listed[0]
    assert frame["threat"]["attack_type"] == api_event["attack_type"] == "SYN_FLOOD"
    assert frame["events_total"] >= 1
    assert any(b["ip"] == "198.51.100.201" for b in frame["active_bans"])


def test_TC45_port_scan_via_api_is_stored_with_full_analysis(client):
    """Port scan injected through the API appears in history with risk, confidence, reason, action."""
    with client.websocket_connect("/ws/telemetry") as ws:
        client.post("/api/simulate/port_scan", json={"ip": "203.0.113.202"})
        ev = _next_event_frame(ws)["new_events"][0]
    assert ev["attack_type"] == "PORT_SCAN" and 0 <= ev["risk_score"] <= 100 and ev["confidence"] > 0
    assert ev["reason"] and ev["recommended_action"] == "QUARANTINE" and ev["traffic_mode"] == "synthetic"
    stats = client.get("/api/events/stats").json()
    assert stats["by_attack_type"].get("PORT_SCAN", 0) >= 1


def test_TC46_whitelisted_ip_via_api_is_alerted_not_banned(client):
    """Attack from a private address: event is ALERT_ONLY_WHITELISTED and /api/firewall/ban refuses it."""
    with client.websocket_connect("/ws/telemetry") as ws:
        client.post("/api/simulate/syn_flood", json={"ip": "192.168.1.203"})
        ev = _next_event_frame(ws)["new_events"][0]
    assert ev["action_taken"] == "ALERT_ONLY_WHITELISTED"
    assert all(b["ip"] != "192.168.1.203" for b in client.get("/api/firewall/status").json()["active_bans"])
    assert client.post("/api/firewall/ban", json={"ip": "127.0.0.1"}).status_code == 400


def test_TC47_input_validation(client):
    """Invalid IPs and out-of-range counts are rejected with 422."""
    assert client.post("/api/simulate/burst", json={"ip": "not-an-ip"}).status_code == 422
    assert client.post("/api/simulate/burst", json={"count": 999999}).status_code == 422
    assert client.post("/api/firewall/ban", json={"ip": "300.1.1.1"}).status_code == 422
    assert client.post("/api/whitelist", json={"entry": "garbage"}).status_code == 422
    assert client.get("/api/events/99999999").status_code == 404


def test_TC48_whitelist_api_releases_host_and_filters_work(client):
    """Whitelisting a quarantined host releases it; event filters return only matching rows."""
    client.post("/api/firewall/ban", json={"ip": "198.51.100.210", "ttl": 60})
    assert client.post("/api/whitelist", json={"entry": "198.51.100.210", "note": "test"}).status_code == 200
    assert all(b["ip"] != "198.51.100.210" for b in client.get("/api/firewall/status").json()["active_bans"])
    assert client.post("/api/whitelist", json={"entry": "198.51.100.210"}).status_code == 409
    assert client.delete("/api/whitelist", params={"entry": "198.51.100.210"}).status_code == 200
    evs = client.get("/api/events", params={"attack_type": "PORT_SCAN"}).json()["events"]
    assert evs and all(e["attack_type"] == "PORT_SCAN" for e in evs)


def test_TC49_os_confirm_endpoint_refuses_without_pending_request(client):
    """With real firewall mode off there is nothing to confirm: endpoint returns 409/404, never executes anything."""
    r = client.post("/api/firewall/os/confirm", json={"token": "deadbeef", "confirm_ip": "8.8.8.8"})
    assert r.status_code == 409 and r.json()["detail"]["status"] == "NOT_FOUND"
    assert client.post("/api/firewall/os/reject", json={"token": "deadbeef"}).status_code == 404


def test_TC50_cors_only_allows_the_local_dashboard(client):
    """A foreign web page cannot call the API from a browser (protects the firewall-confirmation endpoint)."""
    ok = client.options("/api/health", headers={"Origin": "http://localhost:3000", "Access-Control-Request-Method": "GET"})
    bad = client.options("/api/health", headers={"Origin": "http://evil.example", "Access-Control-Request-Method": "GET"})
    assert ok.headers.get("access-control-allow-origin") == "http://localhost:3000"
    assert "access-control-allow-origin" not in bad.headers
