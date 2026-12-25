"""
Firewall supervisor: application-level quarantine + OPTIONAL real OS firewall.

Two layers
----------
1. APPLICATION QUARANTINE (always on). The IP is marked as blocked inside APEX
   for `ttl` seconds; its packets are labelled DROPPED. This can never lock
   anybody out of the machine.

2. REAL OS FIREWALL (OFF by default, opt-in, needs a human). When enabled
   (APEX_REAL_FIREWALL=1) a quarantine does NOT touch the operating system.
   Instead a PENDING request is created that contains the exact command that
   would run. Nothing happens until an operator confirms it by calling
   confirm_os_block(token, confirm_ip) with the IP typed again. Before the
   request is created, and again at confirmation time, these checks run:

     * target is a syntactically valid, non-whitelisted address
     * target is not loopback / private / link-local / multicast / reserved,
       unless it is inside an explicitly configured lab network
     * target is not this machine's own address or default gateway
     * not more than `max_os_rules` OS rules exist
     * process has administrator/root rights and iptables/netsh exists
     * traffic is LIVE (simulated traffic never touches the OS firewall)
     * every OS rule has a TTL, is tagged APEX-..., and is removed on expiry,
       on release, on flush and on shutdown.

   dry_run=True performs the whole flow but only reports the commands.
"""

import ipaddress
import logging
import os
import platform
import shutil
import socket
import subprocess
import threading
import time
import uuid
from typing import Any, Callable, Dict, List, Optional, Set, Tuple, Union

logger = logging.getLogger("IPS.Firewall")
logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(name)s: %(message)s")

IPNet = Union[ipaddress.IPv4Network, ipaddress.IPv6Network]

# Never blockable, no matter what (lab networks cannot override these).
ALWAYS_PROTECTED = [
    "127.0.0.0/8", "::1/128", "169.254.0.0/16", "fe80::/10",
    "0.0.0.0/32", "224.0.0.0/4", "ff00::/8", "255.255.255.255/32",
]
# Protected by default, but a lab network may explicitly opt a range out.
DEFAULT_PRIVATE = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"]

PENDING_TTL_SECONDS = 120


def _default_runner(cmd: List[str]) -> subprocess.CompletedProcess:
    # shell=False and an argument list: the IP can never be interpreted as shell syntax
    return subprocess.run(cmd, capture_output=True, text=True, timeout=10, shell=False)


def _is_privileged() -> bool:
    try:
        if os.name == "nt":
            import ctypes
            return bool(ctypes.windll.shell32.IsUserAnAdmin())  # type: ignore[attr-defined]
        return os.geteuid() == 0
    except Exception:
        return False


def detect_protected_hosts() -> Set[str]:
    """Best-effort: this machine's own addresses and its default gateway."""
    found: Set[str] = set()
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None):
            found.add(info[4][0])
    except Exception:
        pass
    try:   # UDP connect() sends nothing; it only asks the OS which source address it would use
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("192.0.2.1", 9))
            found.add(s.getsockname()[0])
    except Exception:
        pass
    try:   # Linux default gateway from the routing table
        with open("/proc/net/route") as fh:
            for line in list(fh)[1:]:
                parts = line.split()
                if len(parts) > 2 and parts[1] == "00000000":
                    found.add(socket.inet_ntoa(bytes.fromhex(parts[2])[::-1]))
    except Exception:
        pass
    return found


class AutonomousFirewallSupervisor:
    def __init__(
        self,
        default_ttl: int = 300,
        enable_system_rules: bool = False,
        custom_whitelist: Optional[List[str]] = None,
        *,
        dry_run: bool = False,
        lab_networks: Optional[List[str]] = None,
        max_os_rules: int = 20,
        protect_own_addresses: bool = True,
        clock: Callable[[], float] = time.time,
        command_runner: Optional[Callable[[List[str]], Any]] = None,
        privilege_check: Optional[Callable[[], bool]] = None,
        tool_finder: Optional[Callable[[str], Optional[str]]] = None,
        traffic_mode_getter: Optional[Callable[[], str]] = None,
        action_listener: Optional[Callable[..., None]] = None,
    ):
        self.default_ttl = default_ttl
        self.enable_system_rules = bool(enable_system_rules)
        self.dry_run = bool(dry_run)
        self.max_os_rules = max_os_rules
        self.os_type = platform.system().lower()
        self.clock = clock
        self.command_runner = command_runner or _default_runner
        self.privilege_check = privilege_check or _is_privileged
        self.tool_finder = tool_finder or shutil.which
        self.traffic_mode_getter = traffic_mode_getter or (lambda: "live")
        self.action_listener = action_listener
        self._lock = threading.RLock()

        self._always_nets: List[IPNet] = [ipaddress.ip_network(n) for n in ALWAYS_PROTECTED]
        self._private_nets: List[IPNet] = [ipaddress.ip_network(n) for n in DEFAULT_PRIVATE]
        self._lab_nets: List[IPNet] = []
        for n in lab_networks or []:
            try:
                self._lab_nets.append(ipaddress.ip_network(n.strip(), strict=False))
            except ValueError:
                logger.warning(f"Ignoring invalid lab network '{n}'")
        self._custom_nets: List[IPNet] = []
        self._custom_strings: Set[str] = {"localhost"}
        self.protected_hosts: Set[str] = detect_protected_hosts() if protect_own_addresses else set()
        for item in custom_whitelist or []:
            self.add_whitelist(item)

        self.bans: Dict[str, Dict[str, Any]] = {}
        self.os_rules: Dict[str, Dict[str, Any]] = {}
        self.pending: Dict[str, Dict[str, Any]] = {}
        self.total_dropped_packets = 0
        self.total_bans_issued = 0

        if self.enable_system_rules:
            logger.warning(
                "REAL FIREWALL MODE ENABLED (%s). OS rules are created only after manual confirmation.",
                "DRY-RUN: commands are reported, not executed" if self.dry_run else "ARMED",
            )

    # ------------------------------------------------------------------ audit
    def _emit(self, ip: str, action: str, scope: str, actor: str, rule_id: Optional[str] = None,
              ttl: Optional[int] = None, detail: str = "", event_id: Optional[int] = None) -> None:
        if self.action_listener:
            try:
                self.action_listener(ip=ip, action=action, scope=scope, actor=actor, rule_id=rule_id,
                                     ttl=ttl, detail=detail, event_id=event_id)
            except Exception as e:  # auditing must never break enforcement
                logger.debug(f"action listener failed: {e}")

    # -------------------------------------------------------------- whitelist
    def add_whitelist(self, entry: str) -> bool:
        entry = (entry or "").strip()
        try:
            self._custom_nets.append(ipaddress.ip_network(entry, strict=False))
            return True
        except ValueError:
            if entry:
                self._custom_strings.add(entry)
                return True
            return False

    def remove_whitelist(self, entry: str) -> bool:
        entry = (entry or "").strip()
        try:
            net = ipaddress.ip_network(entry, strict=False)
            if net in self._custom_nets:
                self._custom_nets = [n for n in self._custom_nets if n != net]
                return True
        except ValueError:
            if entry in self._custom_strings and entry != "localhost":
                self._custom_strings.discard(entry)
                return True
        return False

    def list_builtin_whitelist(self) -> List[str]:
        return ([str(n) for n in self._always_nets] + [str(n) for n in self._private_nets]
                + sorted(self.protected_hosts))

    def is_whitelisted(self, ip_str: str) -> bool:
        """True if the host must never be blocked."""
        if not ip_str or ip_str in self._custom_strings or ip_str in self.protected_hosts:
            return True
        try:
            ip = ipaddress.ip_address(ip_str)
        except ValueError:
            return True                         # not an address -> never act on it
        if any(ip in n for n in self._always_nets) or any(ip in n for n in self._custom_nets):
            return True
        if any(ip in n for n in self._lab_nets):   # explicit opt-in lab range
            return False
        return any(ip in n for n in self._private_nets)

    # ----------------------------------------------------- application layer
    def is_blocked(self, ip_str: str) -> bool:
        if not ip_str or ip_str not in self.bans:
            return False
        if self.clock() >= self.bans[ip_str]["expires_at"]:
            self.unblock_ip(ip_str, reason="TTL_EXPIRED")
            return False
        return True

    def block_ip(self, ip_str: str, reason: str, z_score: float = 0.0, pps: float = 0.0,
                 ttl: Optional[int] = None, actor: str = "AUTO", event_id: Optional[int] = None) -> bool:
        """
        Quarantine an IP at application level (and, if enabled, request an OS rule).
        Returns False if the host is whitelisted. Already-quarantined hosts keep their
        original TTL (an ongoing attack must not keep resetting the timer).
        """
        with self._lock:
            if self.is_whitelisted(ip_str):
                logger.warning(f"[SAFETY GUARD] Refusing to ban whitelisted host: {ip_str} (reason: {reason})")
                return False
            if self.is_blocked(ip_str):
                return True

            ban_ttl = int(ttl if ttl is not None else self.default_ttl)
            now = self.clock()
            safe = ip_str.replace(".", "_").replace(":", "_")
            rule_id = f"APEX-{int(now)}-{safe}"
            self.bans[ip_str] = {
                "ip": ip_str, "rule_id": rule_id, "reason": reason,
                "z_score": round(float(z_score), 2), "pps": round(float(pps), 2),
                "banned_at": now, "expires_at": now + ban_ttl, "ttl": ban_ttl,
                "active": True, "os_status": "NONE", "os_detail": "", "event_id": event_id,
            }
            self.total_bans_issued += 1
            logger.info(f"[FIREWALL ACTION] Quarantined {ip_str} | Rule: {rule_id} | TTL: {ban_ttl}s | Reason: {reason}")
            self._emit(ip_str, "QUARANTINE", "APPLICATION", actor, rule_id, ban_ttl, reason, event_id)

            if self.enable_system_rules:
                self._request_os_block(ip_str, actor, event_id)
            return True

    def unblock_ip(self, ip_str: str, reason: str = "MANUAL_OR_EXPIRED", actor: str = "AUTO") -> bool:
        with self._lock:
            info = self.bans.pop(ip_str, None)
            for tok in [t for t, p in self.pending.items() if p["ip"] == ip_str]:
                self.pending.pop(tok)
            if ip_str in self.os_rules:
                self._remove_os_rule(ip_str, actor)
            if info is None:
                return False
            logger.info(f"[FIREWALL UNBLOCK] Releasing {ip_str} ({reason}) | Rule: {info['rule_id']}")
            self._emit(ip_str, "RELEASE", "APPLICATION", actor, info["rule_id"], None, reason, info.get("event_id"))
            return True

    def clean_expired(self) -> List[str]:
        with self._lock:
            now = self.clock()
            expired = [ip for ip, d in self.bans.items() if now >= d["expires_at"]]
            for ip in expired:
                self.unblock_ip(ip, reason="TTL_EXPIRED")
            for tok in [t for t, p in self.pending.items() if now >= p["expires_at"]]:
                p = self.pending.pop(tok)
                if p["ip"] in self.bans:
                    self.bans[p["ip"]]["os_status"] = "REJECTED"
                    self.bans[p["ip"]]["os_detail"] = "confirmation timed out"
                self._emit(p["ip"], "OS_REJECTED", "OS_FIREWALL", "AUTO", p["rule_id"], None, "confirmation timed out")
            return expired

    def flush(self) -> int:
        with self._lock:
            ips = list(self.bans.keys())
            for ip in ips:
                self.unblock_ip(ip, reason="FLUSH_ALL", actor="MANUAL")
            for ip in list(self.os_rules.keys()):       # OS rules without a ban entry
                self._remove_os_rule(ip, "MANUAL")
            self.pending.clear()
            logger.info(f"[FIREWALL FLUSH] Cleared all {len(ips)} active drop rules.")
            return len(ips)

    def get_active_bans(self) -> List[Dict[str, Any]]:
        self.clean_expired()
        now = self.clock()
        out = []
        for ip, d in sorted(self.bans.items(), key=lambda kv: kv[1]["expires_at"]):
            out.append({
                "ip": ip, "rule_id": d["rule_id"], "reason": d["reason"], "z_score": d["z_score"], "pps": d["pps"],
                "remaining_ttl": max(0, int(d["expires_at"] - now)), "initial_ttl": d["ttl"], "banned_at": d["banned_at"],
                "os_status": d["os_status"], "os_detail": d["os_detail"],
            })
        return out

    def record_dropped_packet(self) -> None:
        self.total_dropped_packets += 1

    # ---------------------------------------------------------- OS firewall
    @property
    def real_mode(self) -> str:
        if not self.enable_system_rules:
            return "off"
        return "dry_run" if self.dry_run else "armed"

    def _tool(self) -> Optional[str]:
        if self.os_type == "linux":
            return "iptables"
        if self.os_type == "windows":
            return "netsh"
        return None

    def preflight_os_block(self, ip_str: str) -> List[str]:
        """Return a list of reasons why an OS block must NOT happen (empty list = safe)."""
        problems: List[str] = []
        if not self.enable_system_rules:
            return ["real firewall mode is disabled"]
        try:
            ip = ipaddress.ip_address(ip_str)
        except ValueError:
            return [f"'{ip_str}' is not a valid IP address"]
        if self.is_whitelisted(ip_str):
            problems.append("address is whitelisted / protected (own address, gateway, loopback, private range)")
        if len(self.os_rules) >= self.max_os_rules and ip_str not in self.os_rules:
            problems.append(f"maximum of {self.max_os_rules} OS rules reached")
        if not self.dry_run:
            if self._tool() is None:
                problems.append(f"operating system '{self.os_type}' is not supported for OS blocking")
            else:
                if not self.tool_finder(self._tool()):  # type: ignore[arg-type]
                    problems.append(f"'{self._tool()}' was not found")
                if not self.privilege_check():
                    problems.append("administrator / root privileges are required")
            if self.traffic_mode_getter() != "live":
                problems.append("traffic is simulated; the OS firewall is only used with live capture")
            in_lab = any(ip in n for n in self._lab_nets)
            if not ip.is_global and not in_lab:
                problems.append("address is not publicly routable and is not inside a configured lab network")
        return problems

    def _build_commands(self, ip_str: str, rule_id: str) -> Dict[str, List[str]]:
        if self.os_type == "windows":
            return {
                "add": ["netsh", "advfirewall", "firewall", "add", "rule", f"name={rule_id}", "dir=in",
                        "action=block", f"remoteip={ip_str}"],
                "remove": ["netsh", "advfirewall", "firewall", "delete", "rule", f"name={rule_id}"],
            }
        tool = "ip6tables" if ":" in ip_str else "iptables"
        spec = ["INPUT", "-s", ip_str, "-j", "DROP", "-m", "comment", "--comment", rule_id]
        # -D must repeat the exact rule specification (including the comment) used for -I
        return {"add": [tool, "-I", *spec], "remove": [tool, "-D", *spec]}

    def _request_os_block(self, ip_str: str, actor: str, event_id: Optional[int]) -> None:
        ban = self.bans[ip_str]
        problems = self.preflight_os_block(ip_str)
        if problems:
            ban["os_status"], ban["os_detail"] = "REFUSED", "; ".join(problems)
            logger.warning(f"[OS FIREWALL] Refused for {ip_str}: {ban['os_detail']}")
            self._emit(ip_str, "OS_REFUSED", "OS_FIREWALL", actor, ban["rule_id"], None, ban["os_detail"], event_id)
            return
        token = uuid.uuid4().hex[:10]
        cmds = self._build_commands(ip_str, ban["rule_id"])
        self.pending[token] = {
            "token": token, "ip": ip_str, "rule_id": ban["rule_id"], "command": " ".join(cmds["add"]),
            "created_at": self.clock(), "expires_at": self.clock() + PENDING_TTL_SECONDS,
            "ttl": ban["ttl"], "reason": ban["reason"], "dry_run": self.dry_run,
        }
        ban["os_status"], ban["os_detail"] = "PENDING_APPROVAL", "waiting for operator confirmation"
        logger.warning(f"[OS FIREWALL] Approval required for {ip_str}: {self.pending[token]['command']} (token {token})")
        self._emit(ip_str, "OS_PENDING", "OS_FIREWALL", actor, ban["rule_id"], ban["ttl"],
                   f"awaiting confirmation: {self.pending[token]['command']}", event_id)

    def get_pending_os_actions(self) -> List[Dict[str, Any]]:
        self.clean_expired()
        now = self.clock()
        return [{**p, "expires_in": max(0, int(p["expires_at"] - now))} for p in self.pending.values()]

    def confirm_os_block(self, token: str, confirm_ip: str) -> Dict[str, Any]:
        """Operator approval. `confirm_ip` must be typed again and match the pending request."""
        with self._lock:
            p = self.pending.get(token)
            if not p:
                return {"ok": False, "status": "NOT_FOUND", "detail": "no such pending request (expired or already handled)"}
            if (confirm_ip or "").strip() != p["ip"]:
                return {"ok": False, "status": "MISMATCH", "detail": "typed IP does not match the pending request"}
            if p["ip"] not in self.bans:
                self.pending.pop(token, None)
                return {"ok": False, "status": "NOT_QUARANTINED", "detail": "host is no longer quarantined"}
            problems = self.preflight_os_block(p["ip"])      # state may have changed since the request
            if problems:
                self.pending.pop(token, None)
                self.bans[p["ip"]]["os_status"] = "REFUSED"
                self.bans[p["ip"]]["os_detail"] = "; ".join(problems)
                self._emit(p["ip"], "OS_REFUSED", "OS_FIREWALL", "MANUAL", p["rule_id"], None, "; ".join(problems))
                return {"ok": False, "status": "REFUSED", "detail": "; ".join(problems)}

            cmds = self._build_commands(p["ip"], p["rule_id"])
            self.pending.pop(token, None)
            ban = self.bans[p["ip"]]
            if self.dry_run:
                ban["os_status"], ban["os_detail"] = "DRY_RUN", f"would run: {' '.join(cmds['add'])}"
                self._emit(p["ip"], "OS_APPLIED", "OS_FIREWALL", "MANUAL", p["rule_id"], p["ttl"], "DRY-RUN " + ban["os_detail"])
                return {"ok": True, "status": "DRY_RUN", "detail": ban["os_detail"], "command": " ".join(cmds["add"])}

            ok, detail = self._run(cmds["add"])
            if ok:
                self.os_rules[p["ip"]] = {"rule_id": p["rule_id"], "applied_at": self.clock(), "remove": cmds["remove"]}
                ban["os_status"], ban["os_detail"] = "APPLIED", "OS firewall rule active"
                self._emit(p["ip"], "OS_APPLIED", "OS_FIREWALL", "MANUAL", p["rule_id"], p["ttl"], " ".join(cmds["add"]))
                return {"ok": True, "status": "APPLIED", "detail": "OS firewall rule active", "command": " ".join(cmds["add"])}
            ban["os_status"], ban["os_detail"] = "FAILED", detail
            self._emit(p["ip"], "OS_FAILED", "OS_FIREWALL", "MANUAL", p["rule_id"], None, detail)
            return {"ok": False, "status": "FAILED", "detail": detail}

    def reject_os_block(self, token: str) -> Dict[str, Any]:
        with self._lock:
            p = self.pending.pop(token, None)
            if not p:
                return {"ok": False, "status": "NOT_FOUND", "detail": "no such pending request"}
            if p["ip"] in self.bans:
                self.bans[p["ip"]]["os_status"] = "REJECTED"
                self.bans[p["ip"]]["os_detail"] = "operator rejected the OS rule"
            self._emit(p["ip"], "OS_REJECTED", "OS_FIREWALL", "MANUAL", p["rule_id"], None, "operator rejected")
            return {"ok": True, "status": "REJECTED", "detail": "OS rule request rejected; application quarantine stays active"}

    def _run(self, cmd: List[str]) -> Tuple[bool, str]:
        """Run a command and REPORT failure (the original code discarded errors silently)."""
        try:
            res = self.command_runner(cmd)
            if res.returncode == 0:
                return True, "ok"
            return False, (getattr(res, "stderr", "") or getattr(res, "stdout", "") or f"exit code {res.returncode}").strip()
        except Exception as e:
            return False, f"{type(e).__name__}: {e}"

    def _remove_os_rule(self, ip_str: str, actor: str = "AUTO") -> None:
        info = self.os_rules.get(ip_str)
        if not info:
            return
        ok, detail = self._run(info["remove"])
        if ok:
            self.os_rules.pop(ip_str, None)
            self._emit(ip_str, "OS_REMOVED", "OS_FIREWALL", actor, info["rule_id"], None, "OS rule removed")
        else:
            # keep it in the registry so the operator can see and retry; never pretend it is gone
            logger.error(f"[OS FIREWALL] Could not remove rule for {ip_str}: {detail}")
            self._emit(ip_str, "OS_FAILED", "OS_FIREWALL", actor, info["rule_id"], None, f"remove failed: {detail}")

    def shutdown(self) -> None:
        """Remove every OS rule this process created (called on application exit)."""
        with self._lock:
            for ip in list(self.os_rules.keys()):
                self._remove_os_rule(ip, "AUTO")

    def os_status(self) -> Dict[str, Any]:
        blockers: List[str] = []
        if self.enable_system_rules and not self.dry_run:
            if self._tool() is None:
                blockers.append(f"operating system '{self.os_type}' unsupported")
            elif not self.tool_finder(self._tool()):  # type: ignore[arg-type]
                blockers.append(f"'{self._tool()}' not found")
            if not self.privilege_check():
                blockers.append("not running as administrator/root")
        return {
            "mode": self.real_mode,
            "enabled": self.enable_system_rules,
            "dry_run": self.dry_run,
            "platform": self.os_type,
            "tool": self._tool(),
            "ready": self.enable_system_rules and not blockers,
            "blockers": blockers,
            "max_os_rules": self.max_os_rules,
            "applied_rules": [{"ip": ip, **{k: v for k, v in r.items() if k != "remove"}} for ip, r in self.os_rules.items()],
            "pending_count": len(self.pending),
            "lab_networks": [str(n) for n in self._lab_nets],
            "protected_hosts": sorted(self.protected_hosts),
            "confirmation_required": True,
        }
