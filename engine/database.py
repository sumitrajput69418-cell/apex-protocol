"""
SQLite persistence for APEX Protocol.

Tables (see docs/diagrams/erd.png and docs/DATA_DICTIONARY.md)
    security_events   one row per alert / quarantine decision
    firewall_actions  audit trail of every block, release and OS-firewall step
    whitelist         hosts that must never be blocked (user-managed)
    traffic_snapshots sampled traffic metrics for historical charts

SQLite is used in WAL mode with one shared connection guarded by a lock, so the
sniffer thread, the asyncio loop and the REST handlers can all write safely.
"""

import datetime
import os
import sqlite3
import threading
from typing import Any, Dict, List, Optional

SCHEMA = """
CREATE TABLE IF NOT EXISTS security_events (
    id                 INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp          REAL    NOT NULL,
    iso_time           TEXT    NOT NULL,
    source_ip          TEXT,
    attack_type        TEXT    NOT NULL,
    attack_label       TEXT    NOT NULL,
    risk_score         INTEGER NOT NULL CHECK (risk_score BETWEEN 0 AND 100),
    severity           TEXT    NOT NULL,
    confidence         INTEGER NOT NULL CHECK (confidence BETWEEN 0 AND 100),
    reason             TEXT    NOT NULL,
    recommended_action TEXT    NOT NULL,
    action_taken       TEXT    NOT NULL,
    stat_score         REAL    NOT NULL DEFAULT 0,
    ml_score           REAL    NOT NULL DEFAULT 0,
    z_score            REAL    NOT NULL DEFAULT 0,
    pps                REAL    NOT NULL DEFAULT 0,
    syn_ratio          REAL    NOT NULL DEFAULT 0,
    port_entropy       REAL    NOT NULL DEFAULT 0,
    packet_count       INTEGER NOT NULL DEFAULT 0,
    traffic_mode       TEXT    NOT NULL DEFAULT 'synthetic'
);
CREATE INDEX IF NOT EXISTS idx_events_time ON security_events(timestamp);
CREATE INDEX IF NOT EXISTS idx_events_ip   ON security_events(source_ip);
CREATE INDEX IF NOT EXISTS idx_events_type ON security_events(attack_type);

CREATE TABLE IF NOT EXISTS firewall_actions (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id   INTEGER REFERENCES security_events(id) ON DELETE SET NULL,
    timestamp  REAL    NOT NULL,
    iso_time   TEXT    NOT NULL,
    ip         TEXT    NOT NULL,
    action     TEXT    NOT NULL,   -- QUARANTINE | RELEASE | OS_PENDING | OS_APPLIED | OS_REMOVED | OS_REJECTED | OS_FAILED | OS_REFUSED
    scope      TEXT    NOT NULL,   -- APPLICATION | OS_FIREWALL
    actor      TEXT    NOT NULL,   -- AUTO | MANUAL
    rule_id    TEXT,
    ttl        INTEGER,
    detail     TEXT
);
CREATE INDEX IF NOT EXISTS idx_actions_ip ON firewall_actions(ip);

CREATE TABLE IF NOT EXISTS whitelist (
    id       INTEGER PRIMARY KEY AUTOINCREMENT,
    entry    TEXT    NOT NULL UNIQUE,   -- single IP or CIDR network
    note     TEXT,
    added_at REAL    NOT NULL
);

CREATE TABLE IF NOT EXISTS traffic_snapshots (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp    REAL    NOT NULL,
    pps          REAL    NOT NULL,
    z_score      REAL    NOT NULL,
    syn_ratio    REAL    NOT NULL,
    port_entropy REAL    NOT NULL,
    ml_score     REAL    NOT NULL,
    risk_score   INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_snap_time ON traffic_snapshots(timestamp);
"""


def _iso(ts: float) -> str:
    return datetime.datetime.fromtimestamp(ts, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class EventDatabase:
    def __init__(self, path: str = "data/apex.db", max_snapshots: int = 20000):
        self.path = path
        self.max_snapshots = max_snapshots
        if path != ":memory:":
            os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA foreign_keys = ON")
        if path != ":memory:":
            self._conn.execute("PRAGMA journal_mode = WAL")
        self._conn.executescript(SCHEMA)
        self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    # ---------------------------------------------------------------- events
    def add_event(self, analysis: Dict[str, Any], action_taken: str, traffic_mode: str, ts: Optional[float] = None) -> Dict[str, Any]:
        """Insert one security event and return it exactly as the API/WebSocket will send it."""
        import time as _t
        ts = ts if ts is not None else _t.time()
        ind = analysis.get("indicators", {})
        with self._lock:
            cur = self._conn.execute(
                """INSERT INTO security_events
                   (timestamp, iso_time, source_ip, attack_type, attack_label, risk_score, severity, confidence,
                    reason, recommended_action, action_taken, stat_score, ml_score, z_score, pps, syn_ratio,
                    port_entropy, packet_count, traffic_mode)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (ts, _iso(ts), analysis.get("source_ip"), analysis["attack_type"], analysis["attack_label"],
                 int(analysis["risk_score"]), analysis["severity"], int(analysis["confidence"]), analysis["reason"],
                 analysis["recommended_action"], action_taken, analysis.get("stat_score", 0.0),
                 analysis.get("ml_score", 0.0), ind.get("z_score", 0.0), ind.get("pps", 0.0), ind.get("syn_ratio", 0.0),
                 ind.get("port_entropy", 0.0), int(ind.get("packet_count", 0)), traffic_mode),
            )
            self._conn.commit()
            return self.get_event(cur.lastrowid)  # type: ignore[return-value]

    def get_event(self, event_id: int) -> Optional[Dict[str, Any]]:
        with self._lock:
            row = self._conn.execute("SELECT * FROM security_events WHERE id = ?", (event_id,)).fetchone()
        return dict(row) if row else None

    def update_event_action(self, event_id: int, action_taken: str) -> None:
        with self._lock:
            self._conn.execute("UPDATE security_events SET action_taken = ? WHERE id = ?", (action_taken, event_id))
            self._conn.commit()

    def list_events(
        self, limit: int = 50, offset: int = 0, attack_type: Optional[str] = None,
        severity: Optional[str] = None, source_ip: Optional[str] = None, since: Optional[float] = None,
    ) -> List[Dict[str, Any]]:
        where, args = [], []
        if attack_type:
            where.append("attack_type = ?"); args.append(attack_type)
        if severity:
            where.append("severity = ?"); args.append(severity)
        if source_ip:
            where.append("source_ip = ?"); args.append(source_ip)
        if since is not None:
            where.append("timestamp >= ?"); args.append(since)
        sql = "SELECT * FROM security_events"
        if where:
            sql += " WHERE " + " AND ".join(where)
        sql += " ORDER BY id DESC LIMIT ? OFFSET ?"
        args += [max(1, min(limit, 500)), max(0, offset)]
        with self._lock:
            return [dict(r) for r in self._conn.execute(sql, args).fetchall()]

    def event_stats(self) -> Dict[str, Any]:
        with self._lock:
            c = self._conn
            total = c.execute("SELECT COUNT(*) FROM security_events").fetchone()[0]
            by_type = {r[0]: r[1] for r in c.execute("SELECT attack_type, COUNT(*) FROM security_events GROUP BY attack_type")}
            by_sev = {r[0]: r[1] for r in c.execute("SELECT severity, COUNT(*) FROM security_events GROUP BY severity")}
            top = [dict(r) for r in c.execute(
                "SELECT source_ip, COUNT(*) AS events, MAX(risk_score) AS max_risk FROM security_events "
                "WHERE source_ip IS NOT NULL GROUP BY source_ip ORDER BY events DESC LIMIT 5")]
            avg = c.execute("SELECT AVG(risk_score) FROM security_events").fetchone()[0]
            quarantined = c.execute("SELECT COUNT(*) FROM security_events WHERE action_taken LIKE 'QUARANTINED%'").fetchone()[0]
        return {
            "total_events": total, "by_attack_type": by_type, "by_severity": by_sev,
            "top_sources": top, "average_risk": round(avg, 1) if avg is not None else 0.0,
            "quarantined_events": quarantined,
        }

    # -------------------------------------------------------- firewall audit
    def add_firewall_action(self, ip: str, action: str, scope: str, actor: str, rule_id: Optional[str] = None,
                            ttl: Optional[int] = None, detail: Optional[str] = None,
                            event_id: Optional[int] = None, ts: Optional[float] = None) -> int:
        import time as _t
        ts = ts if ts is not None else _t.time()
        with self._lock:
            cur = self._conn.execute(
                "INSERT INTO firewall_actions (event_id, timestamp, iso_time, ip, action, scope, actor, rule_id, ttl, detail) "
                "VALUES (?,?,?,?,?,?,?,?,?,?)", (event_id, ts, _iso(ts), ip, action, scope, actor, rule_id, ttl, detail))
            self._conn.commit()
            return int(cur.lastrowid)

    def list_firewall_actions(self, limit: int = 100, ip: Optional[str] = None) -> List[Dict[str, Any]]:
        sql, args = "SELECT * FROM firewall_actions", []
        if ip:
            sql += " WHERE ip = ?"; args.append(ip)
        sql += " ORDER BY id DESC LIMIT ?"; args.append(max(1, min(limit, 500)))
        with self._lock:
            return [dict(r) for r in self._conn.execute(sql, args).fetchall()]

    # -------------------------------------------------------------- whitelist
    def add_whitelist(self, entry: str, note: str = "", ts: Optional[float] = None) -> bool:
        import time as _t
        try:
            with self._lock:
                self._conn.execute("INSERT INTO whitelist (entry, note, added_at) VALUES (?,?,?)",
                                   (entry, note, ts if ts is not None else _t.time()))
                self._conn.commit()
            return True
        except sqlite3.IntegrityError:
            return False

    def remove_whitelist(self, entry: str) -> bool:
        with self._lock:
            cur = self._conn.execute("DELETE FROM whitelist WHERE entry = ?", (entry,))
            self._conn.commit()
            return cur.rowcount > 0

    def list_whitelist(self) -> List[Dict[str, Any]]:
        with self._lock:
            return [dict(r) for r in self._conn.execute("SELECT * FROM whitelist ORDER BY id")]

    # ------------------------------------------------------ traffic snapshots
    def add_snapshot(self, ts: float, pps: float, z: float, syn: float, entropy: float, ml: float, risk: int) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT INTO traffic_snapshots (timestamp, pps, z_score, syn_ratio, port_entropy, ml_score, risk_score) "
                "VALUES (?,?,?,?,?,?,?)", (ts, pps, z, syn, entropy, ml, risk))
            # bounded storage: keep only the newest max_snapshots rows
            self._conn.execute(
                "DELETE FROM traffic_snapshots WHERE id <= (SELECT MAX(id) FROM traffic_snapshots) - ?", (self.max_snapshots,))
            self._conn.commit()

    def list_snapshots(self, limit: int = 300) -> List[Dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute("SELECT * FROM traffic_snapshots ORDER BY id DESC LIMIT ?",
                                      (max(1, min(limit, 5000)),)).fetchall()
        return [dict(r) for r in reversed(rows)]
