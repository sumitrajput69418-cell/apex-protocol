import asyncio
import ipaddress
import json
import logging
import os
import sys
import time
from contextlib import asynccontextmanager
from typing import Any, Dict, Optional, Set

# Ensure project root is in sys.path
PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from fastapi import FastAPI, HTTPException, Query, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from backend.runtime import ApexRuntime

logger = logging.getLogger("IPS.Backend")
logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(name)s: %(message)s")

runtime: Optional[ApexRuntime] = None          # created in lifespan so tests can configure it via env vars
active_connections: Set[WebSocket] = set()
telemetry_task: Optional[asyncio.Task] = None


def rt() -> ApexRuntime:
    if runtime is None:
        raise HTTPException(status_code=503, detail="engine is not running")
    return runtime


async def telemetry_broadcaster_loop() -> None:
    """5 Hz loop: one detection tick per 200 ms, result pushed to every dashboard."""
    logger.info("Starting 5 Hz telemetry loop...")
    while True:
        tick_start = time.time()
        try:
            payload = rt().process_tick()
            if active_connections:
                text = json.dumps(payload)
                dead = set()
                for conn in list(active_connections):
                    try:
                        await conn.send_text(text)
                    except Exception:
                        dead.add(conn)
                active_connections.difference_update(dead)
        except Exception as e:
            logger.error(f"Error in telemetry loop: {e}", exc_info=True)
        await asyncio.sleep(max(0.01, 0.20 - (time.time() - tick_start)))


@asynccontextmanager
async def lifespan(app: FastAPI):
    global runtime, telemetry_task
    runtime = ApexRuntime.from_env()
    mode = runtime.start()
    logger.info(f"Packet source: {mode} | firewall mode: {runtime.firewall.real_mode} | db: {runtime.db.path}")
    telemetry_task = asyncio.create_task(telemetry_broadcaster_loop())
    yield
    if telemetry_task:
        telemetry_task.cancel()
    runtime.stop()          # also removes any OS firewall rules this process created
    runtime = None
    logger.info("APEX Protocol shutdown complete.")


app = FastAPI(
    title="APEX Protocol - AI-assisted Intrusion Prevention",
    description="Statistical + Isolation-Forest detection, risk scoring, safe response, event database.",
    version="3.0.0",
    lifespan=lifespan,
)

# Restricted on purpose: the firewall-confirmation endpoints must not be callable from arbitrary web pages.
_origins = [o.strip() for o in os.environ.get(
    "APEX_CORS_ORIGINS", "http://localhost:3000,http://127.0.0.1:3000").split(",") if o.strip()]
app.add_middleware(CORSMiddleware, allow_origins=_origins, allow_credentials=True, allow_methods=["*"], allow_headers=["*"])


# ---------------------------------------------------------------- schemas
def _valid_ip(value: str) -> str:
    try:
        ipaddress.ip_address(value.strip())
    except ValueError:
        raise ValueError(f"'{value}' is not a valid IP address")
    return value.strip()


class BanRequest(BaseModel):
    ip: str
    reason: str = "MANUAL_BLOCK"
    ttl: Optional[int] = Field(300, ge=1, le=86400)


class SimulateRequest(BaseModel):
    count: Optional[int] = Field(None, ge=1, le=5000)    # None -> sensible default per attack type
    ip: Optional[str] = None


class OsConfirmRequest(BaseModel):
    token: str
    confirm_ip: str


class OsRejectRequest(BaseModel):
    token: str


class WhitelistRequest(BaseModel):
    entry: str
    note: str = ""


# ------------------------------------------------------------------ health
@app.get("/api/health")
def get_health():
    return rt().health()


# ------------------------------------------------------------------ events
@app.get("/api/events")
def list_events(
    limit: int = Query(50, ge=1, le=500), offset: int = Query(0, ge=0),
    attack_type: Optional[str] = None, severity: Optional[str] = None,
    source_ip: Optional[str] = None, since: Optional[float] = None,
):
    """Attack history stored in SQLite (newest first)."""
    events = rt().db.list_events(limit, offset, attack_type, severity, source_ip, since)
    return {"count": len(events), "events": events}


@app.get("/api/events/stats")
def event_stats():
    return rt().db.event_stats()


@app.get("/api/events/{event_id}")
def get_event(event_id: int):
    ev = rt().db.get_event(event_id)
    if not ev:
        raise HTTPException(status_code=404, detail="event not found")
    return ev


@app.get("/api/threat/current")
def current_threat():
    return rt().latest_telemetry.get("threat", {})


@app.get("/api/ml/status")
def ml_status():
    return rt().ml_engine.status()


@app.get("/api/snapshots")
def snapshots(limit: int = Query(300, ge=1, le=5000)):
    return {"snapshots": rt().db.list_snapshots(limit)}


# ---------------------------------------------------------------- firewall
@app.get("/api/firewall/status")
def firewall_status():
    fw = rt().firewall
    return {**fw.os_status(), "active_bans": fw.get_active_bans(), "pending": fw.get_pending_os_actions()}


@app.get("/api/firewall/actions")
def firewall_actions(limit: int = Query(100, ge=1, le=500), ip: Optional[str] = None):
    return {"actions": rt().db.list_firewall_actions(limit, ip)}


@app.post("/api/firewall/flush")
def flush_firewall():
    cleared = rt().firewall.flush()
    return {"status": "success", "message": f"Flushed {cleared} active firewall drop rules",
            "cleared_count": cleared, "timestamp": time.time()}


@app.post("/api/firewall/ban")
def ban_ip(req: BanRequest):
    try:
        ip = _valid_ip(req.ip)
    except ValueError as e:
        raise HTTPException(status_code=422, detail=str(e))
    r = rt()
    if not r.firewall.block_ip(ip, reason=req.reason, z_score=r.latest_telemetry.get("z_score", 0.0),
                               pps=r.latest_telemetry.get("pps", 0.0), ttl=req.ttl, actor="MANUAL"):
        raise HTTPException(status_code=400, detail=f"Cannot ban IP {ip}: host is whitelisted by safety rails.")
    return {"status": "banned", "ip": ip, "ttl": req.ttl}


@app.post("/api/firewall/unban")
def unban_ip(req: BanRequest):
    removed = rt().firewall.unblock_ip(req.ip, reason="MANUAL_API_RELEASE", actor="MANUAL")
    return {"status": "unbanned" if removed else "not_found", "ip": req.ip}


@app.post("/api/firewall/os/confirm")
def confirm_os_block(req: OsConfirmRequest):
    """Operator approval of a pending real-firewall rule. The IP must be typed again."""
    result = rt().firewall.confirm_os_block(req.token, req.confirm_ip)
    if not result["ok"]:
        raise HTTPException(status_code=409, detail=result)
    return result


@app.post("/api/firewall/os/reject")
def reject_os_block(req: OsRejectRequest):
    result = rt().firewall.reject_os_block(req.token)
    if not result["ok"]:
        raise HTTPException(status_code=404, detail=result)
    return result


# --------------------------------------------------------------- whitelist
@app.get("/api/whitelist")
def get_whitelist():
    r = rt()
    return {"builtin": r.firewall.list_builtin_whitelist(), "custom": r.db.list_whitelist()}


@app.post("/api/whitelist")
def add_whitelist(req: WhitelistRequest):
    entry = req.entry.strip()
    try:
        ipaddress.ip_network(entry, strict=False)
    except ValueError:
        raise HTTPException(status_code=422, detail=f"'{entry}' is not a valid IP address or CIDR network")
    r = rt()
    if not r.db.add_whitelist(entry, req.note):
        raise HTTPException(status_code=409, detail="entry already whitelisted")
    r.firewall.add_whitelist(entry)
    for ban in r.firewall.get_active_bans():       # a host that was just trusted must be released
        if r.firewall.is_whitelisted(ban["ip"]):
            r.firewall.unblock_ip(ban["ip"], reason="WHITELISTED", actor="MANUAL")
    return {"status": "added", "entry": entry}


@app.delete("/api/whitelist")
def remove_whitelist(entry: str):
    r = rt()
    if not r.db.remove_whitelist(entry):
        raise HTTPException(status_code=404, detail="entry not found (built-in entries cannot be removed)")
    r.firewall.remove_whitelist(entry)
    return {"status": "removed", "entry": entry}


# -------------------------------------------------------------- simulation
def _sim_ip(req: SimulateRequest, default: str) -> str:
    ip = req.ip or default
    try:
        return _valid_ip(ip)
    except ValueError as e:
        raise HTTPException(status_code=422, detail=str(e))


@app.post("/api/simulate/burst")
def simulate_burst(req: SimulateRequest):
    ip, n = _sim_ip(req, "203.0.113.50"), req.count or 150
    rt().sniffer.inject_burst(count=n, src_ip=ip)
    return {"status": "injected", "type": "traffic_burst", "count": n, "ip": ip, "simulated": True}


@app.post("/api/simulate/syn_flood")
def simulate_syn_flood(req: SimulateRequest):
    ip, n = _sim_ip(req, "198.51.100.42"), req.count or 180
    rt().sniffer.inject_syn_flood(count=n, src_ip=ip)
    return {"status": "injected", "type": "syn_flood", "count": n, "ip": ip, "simulated": True}


@app.post("/api/simulate/port_scan")
def simulate_port_scan(req: SimulateRequest):
    ip, n = _sim_ip(req, "203.0.113.88"), req.count or 120
    rt().sniffer.inject_port_scan(count=n, src_ip=ip)
    return {"status": "injected", "type": "port_scan", "count": n, "ip": ip, "simulated": True}


# --------------------------------------------------------------- websocket
@app.websocket("/ws/telemetry")
async def websocket_telemetry(websocket: WebSocket):
    """Streams the same payload the REST API is built from, 5 times per second."""
    await websocket.accept()
    active_connections.add(websocket)
    logger.info(f"WebSocket client connected. Total clients: {len(active_connections)}")
    if runtime and runtime.latest_telemetry:
        try:
            # snapshot only: events are delivered once, in the live frame that created them
            await websocket.send_text(json.dumps({**runtime.latest_telemetry, "new_events": []}))
        except Exception:
            pass
    try:
        while True:
            data = await websocket.receive_text()
            try:
                msg: Dict[str, Any] = json.loads(data)
                action = msg.get("action")
                r = rt()
                if action == "flush_firewall":
                    r.firewall.flush()
                elif action == "simulate_burst":
                    r.sniffer.inject_burst(count=int(msg.get("count", 150)))
                elif action == "simulate_syn_flood":
                    r.sniffer.inject_syn_flood(count=int(msg.get("count", 180)), src_ip=msg.get("ip", "198.51.100.42"))
                elif action == "simulate_port_scan":
                    r.sniffer.inject_port_scan(count=int(msg.get("count", 120)), src_ip=msg.get("ip", "203.0.113.88"))
            except Exception:
                pass
    except WebSocketDisconnect:
        pass
    except Exception as e:
        logger.debug(f"WebSocket disconnected: {e}")
    finally:
        active_connections.discard(websocket)
        logger.info(f"WebSocket client disconnected. Remaining: {len(active_connections)}")


# Mount legacy static dashboard from frontend/ (the Next.js dashboard is the primary UI)
FRONTEND_DIR = os.path.join(PROJECT_ROOT, "frontend")
if os.path.exists(FRONTEND_DIR):
    app.mount("/", StaticFiles(directory=FRONTEND_DIR, html=True), name="frontend")
