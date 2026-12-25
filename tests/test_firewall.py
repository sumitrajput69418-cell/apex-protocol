"""
Firewall tests (TC21-TC36): application quarantine, TTL, and the optional REAL OS-firewall mode.
No test here ever runs a real iptables/netsh command: the command runner is replaced by a recorder.
"""
import subprocess

import pytest

from engine.firewall import AutonomousFirewallSupervisor
from tests.conftest import SimClock


class Recorder:
    """Stands in for subprocess.run; remembers every command and can be told to fail."""
    def __init__(self, returncode=0, stderr=""):
        self.calls, self.returncode, self.stderr = [], returncode, stderr

    def __call__(self, cmd):
        self.calls.append(list(cmd))
        return subprocess.CompletedProcess(cmd, self.returncode, stdout="", stderr=self.stderr)


# Routable example addresses (the command runner is mocked, nothing is ever sent to them).
# 198.51.100.x / 203.0.113.x are documentation ranges and are correctly refused for OS rules.


def make_fw(real=False, dry_run=False, root=True, tool=True, mode="live", labs=None, runner=None, max_rules=20):
    clock, rec = SimClock(), runner or Recorder()
    audit = []
    fw = AutonomousFirewallSupervisor(
        enable_system_rules=real, dry_run=dry_run, lab_networks=labs, max_os_rules=max_rules,
        protect_own_addresses=False, clock=clock, command_runner=rec,
        privilege_check=lambda: root, tool_finder=lambda name: f"/usr/sbin/{name}" if tool else None,
        traffic_mode_getter=lambda: mode, action_listener=lambda **kw: audit.append(kw))
    fw.os_type = "linux"            # deterministic commands on any developer machine
    fw.clock_obj, fw.rec, fw.audit = clock, rec, audit
    return fw


# ------------------------------------------------------- application layer
def test_TC21_loopback_private_and_invalid_addresses_are_never_blocked():
    """Localhost, RFC1918, link-local, multicast and garbage input are all protected by the safety rails."""
    fw = make_fw()
    for ip in ["127.0.0.1", "::1", "10.1.2.3", "172.16.5.5", "192.168.1.1", "169.254.1.1", "224.0.0.1", "not-an-ip", ""]:
        assert fw.block_ip(ip, "test") is False, ip
        assert fw.is_blocked(ip) is False


def test_TC22_quarantine_expires_after_ttl():
    """A quarantine lasts exactly `ttl` seconds, then the host is released automatically."""
    fw = make_fw()
    assert fw.block_ip("198.51.100.1", "test", ttl=30)
    fw.clock_obj.advance(29)
    assert fw.is_blocked("198.51.100.1")
    fw.clock_obj.advance(2)
    assert not fw.is_blocked("198.51.100.1") and fw.get_active_bans() == []
    assert [a["action"] for a in fw.audit] == ["QUARANTINE", "RELEASE"]


def test_TC23_repeated_block_does_not_reset_ttl_or_double_count():
    """Blocking an already blocked host keeps the original expiry and counts only one ban."""
    fw = make_fw()
    fw.block_ip("198.51.100.2", "a", ttl=60)
    first = fw.bans["198.51.100.2"]["expires_at"]
    fw.clock_obj.advance(30)
    fw.block_ip("198.51.100.2", "b", ttl=60)
    assert fw.bans["198.51.100.2"]["expires_at"] == first and fw.total_bans_issued == 1


def test_TC24_flush_and_unblock_release_hosts():
    """Manual release and flush remove quarantines."""
    fw = make_fw()
    for i in range(3):
        fw.block_ip(f"198.51.100.{10 + i}", "t")
    assert fw.unblock_ip("198.51.100.10") and fw.flush() == 2 and not fw.bans


def test_TC25_lab_network_lifts_private_protection_only_where_configured():
    """A configured lab range can be blocked; other private ranges, loopback and custom whitelist stay protected."""
    fw = make_fw(labs=["192.168.56.0/24"])
    assert fw.block_ip("192.168.56.10", "t") is True
    assert fw.block_ip("192.168.1.10", "t") is False
    assert fw.block_ip("127.0.0.1", "t") is False
    fw.add_whitelist("192.168.56.20")
    assert fw.block_ip("192.168.56.20", "t") is False


# ---------------------------------------------------------- real OS mode: off
def test_TC26_real_mode_is_off_by_default_and_never_runs_commands():
    """Default constructor: quarantine works, mode is 'off', and no OS command is ever executed."""
    fw = AutonomousFirewallSupervisor(protect_own_addresses=False)
    assert fw.real_mode == "off" and fw.enable_system_rules is False
    rec = Recorder()
    fw2 = make_fw(real=False, runner=rec)
    fw2.block_ip("198.51.100.20", "t")
    assert rec.calls == [] and fw2.bans["198.51.100.20"]["os_status"] == "NONE"
    assert fw2.get_pending_os_actions() == []


# ------------------------------------------------- real OS mode: confirmation
def test_TC27_os_rule_needs_manual_confirmation_and_exact_ip():
    """Quarantine only creates a PENDING request; nothing runs until the operator confirms with the typed IP."""
    fw = make_fw(real=True)
    ip = "93.184.216.30"
    fw.block_ip(ip, "SYN_FLOOD")
    assert fw.rec.calls == []
    pend = fw.get_pending_os_actions()
    assert len(pend) == 1 and pend[0]["ip"] == ip and "iptables" in pend[0]["command"]
    assert fw.bans[ip]["os_status"] == "PENDING_APPROVAL"

    wrong = fw.confirm_os_block(pend[0]["token"], "93.184.216.31")
    assert wrong["ok"] is False and wrong["status"] == "MISMATCH" and fw.rec.calls == []

    done = fw.confirm_os_block(pend[0]["token"], ip)
    assert done["ok"] and done["status"] == "APPLIED"
    assert fw.rec.calls == [["iptables", "-I", "INPUT", "-s", ip, "-j", "DROP", "-m", "comment",
                             "--comment", fw.bans[ip]["rule_id"]]]
    assert fw.confirm_os_block(pend[0]["token"], ip)["status"] == "NOT_FOUND"      # token is single-use


def test_TC28_os_rule_removal_uses_identical_spec_with_comment():
    """Regression: iptables -D must repeat the comment match used by -I, otherwise the rule is never removed."""
    fw = make_fw(real=True)
    ip = "93.184.216.31"
    fw.block_ip(ip, "t")
    fw.confirm_os_block(fw.get_pending_os_actions()[0]["token"], ip)
    add, rid = fw.rec.calls[0], fw.bans[ip]["rule_id"]
    fw.unblock_ip(ip)
    remove = fw.rec.calls[1]
    assert remove[1] == "-D" and remove[2:] == add[2:] and rid in remove
    assert ip not in fw.os_rules and "OS_REMOVED" in [a["action"] for a in fw.audit]


def test_TC29_operator_can_reject_and_pending_requests_expire():
    """Rejecting keeps the app quarantine but never touches the OS; unanswered requests time out after 120 s."""
    fw = make_fw(real=True)
    fw.block_ip("93.184.216.32", "t")
    tok = fw.get_pending_os_actions()[0]["token"]
    assert fw.reject_os_block(tok)["status"] == "REJECTED"
    assert fw.is_blocked("93.184.216.32") and fw.rec.calls == []
    fw.block_ip("93.184.216.33", "t", ttl=900)
    fw.clock_obj.advance(121)
    assert fw.get_pending_os_actions() == [] and fw.bans["93.184.216.33"]["os_status"] == "REJECTED"
    assert fw.rec.calls == []


# ------------------------------------------------------ real OS mode: safety
@pytest.mark.parametrize("kwargs, ip, needle", [
    (dict(root=False), "93.184.216.40", "administrator"),
    (dict(tool=False), "93.184.216.41", "not found"),
    (dict(mode="synthetic"), "93.184.216.42", "simulated"),
    (dict(), "198.51.100.43", "not publicly routable"),          # TEST-NET is not a real routable address
])
def test_TC30_os_block_refused_when_a_safety_check_fails(kwargs, ip, needle):
    """Missing root, missing tool, simulated traffic or non-routable target -> refused, no command, app quarantine kept."""
    fw = make_fw(real=True, **kwargs)
    fw.block_ip(ip, "t")
    assert fw.is_blocked(ip)
    assert fw.bans[ip]["os_status"] == "REFUSED" and needle in fw.bans[ip]["os_detail"]
    assert fw.rec.calls == [] and fw.get_pending_os_actions() == []


def test_TC31_protected_hosts_gateway_and_own_address_never_get_os_rules():
    """Even with real mode armed, own address / gateway / private / loopback are refused at every layer."""
    fw = make_fw(real=True)
    fw.protected_hosts = {"203.0.113.200", "203.0.113.1"}        # pretend: this machine and its gateway
    for ip in ["203.0.113.200", "203.0.113.1", "10.0.0.5", "127.0.0.1"]:
        assert fw.block_ip(ip, "t") is False
    assert "whitelisted" in " ".join(fw.preflight_os_block("203.0.113.1"))
    assert fw.rec.calls == []


def test_TC32_lab_network_allows_os_block_of_private_target_after_confirmation():
    """Opt-in lab network: a private attacker VM can be OS-blocked, after confirmation, with the gateway still protected."""
    fw = make_fw(real=True, labs=["192.168.56.0/24"])
    fw.protected_hosts = {"192.168.56.1"}
    assert fw.block_ip("192.168.56.1", "t") is False
    assert fw.block_ip("192.168.56.101", "t") is True
    tok = fw.get_pending_os_actions()[0]["token"]
    assert fw.confirm_os_block(tok, "192.168.56.101")["status"] == "APPLIED"


def test_TC33_dry_run_reports_command_without_executing():
    """Dry-run: full flow incl. confirmation, but the command is only reported, never executed."""
    fw = make_fw(real=True, dry_run=True, root=False, tool=False, mode="synthetic")
    fw.block_ip("198.51.100.50", "t")
    tok = fw.get_pending_os_actions()[0]["token"]
    r = fw.confirm_os_block(tok, "198.51.100.50")
    assert r["status"] == "DRY_RUN" and "iptables" in r["command"]
    assert fw.rec.calls == [] and fw.os_rules == {}


def test_TC34_failed_os_command_is_reported_not_hidden():
    """If iptables fails, the status is FAILED with the error text (original code silently ignored failures)."""
    fw = make_fw(real=True, runner=Recorder(returncode=1, stderr="iptables: Permission denied"))
    ip = "93.184.216.51"
    fw.block_ip(ip, "t")
    r = fw.confirm_os_block(fw.get_pending_os_actions()[0]["token"], ip)
    assert r["ok"] is False and r["status"] == "FAILED" and "Permission denied" in r["detail"]
    assert fw.bans[ip]["os_status"] == "FAILED" and ip not in fw.os_rules


def test_TC35_shutdown_and_flush_remove_every_os_rule():
    """No OS rule may outlive the application: shutdown() and flush() delete everything they created."""
    fw = make_fw(real=True)
    for ip in ("93.184.216.60", "93.184.216.61"):
        fw.block_ip(ip, "t")
    for p in fw.get_pending_os_actions():
        fw.confirm_os_block(p["token"], p["ip"])
    assert len(fw.os_rules) == 2
    fw.shutdown()
    assert fw.os_rules == {} and sum(1 for c in fw.rec.calls if "-D" in c) == 2


def test_TC36_os_rule_cap_and_ipv6_command():
    """At most max_os_rules rules exist; IPv6 targets use ip6tables."""
    fw = make_fw(real=True, max_rules=1)
    fw.block_ip("93.184.216.70", "t")
    fw.confirm_os_block(fw.get_pending_os_actions()[0]["token"], "93.184.216.70")
    fw.block_ip("93.184.216.71", "t")
    assert fw.bans["93.184.216.71"]["os_status"] == "REFUSED" and "maximum" in fw.bans["93.184.216.71"]["os_detail"]
    assert fw._build_commands("2001:db8::1", "APEX-1")["add"][0] == "ip6tables"
    win = make_fw(real=True)
    win.os_type = "windows"
    assert win._build_commands("93.184.216.72", "APEX-2")["add"][:4] == ["netsh", "advfirewall", "firewall", "add"]
