"""
Clearly-labelled SIMULATED traffic generators.

Everything produced here is synthetic. It is used by:
  * the sniffer's synthetic mode (demo without root / Npcap),
  * the attack-injection buttons on the dashboard,
  * the automated tests and the ML evaluation script.

All functions take an `rng` (anything with the `random` module API) so tests can
pass `random.Random(seed)` and get fully repeatable traffic.
"""

import random
from typing import Any, Dict, List, Optional

TARGET_HOST = "192.168.1.100"

COMMON_DEST_PORTS = [443, 80, 53, 22, 8080, 8443]
PORT_WEIGHTS = [0.65, 0.15, 0.10, 0.05, 0.03, 0.02]

SIMULATED_SUBNETS = [
    "142.250.190.",   # Google
    "151.101.65.",    # Fastly CDN
    "104.21.32.",     # Cloudflare
    "192.168.1.",     # Local LAN
    "185.199.108.",   # GitHub
]

Packet = Dict[str, Any]


def normal_batch(rng: Any, now: float, n: Optional[int] = None) -> List[Packet]:
    """One batch of everyday traffic (browsing, API calls, DNS, SSH)."""
    n = n if n is not None else rng.randint(3, 7)
    out: List[Packet] = []
    for _ in range(n):
        src_ip = f"{rng.choice(SIMULATED_SUBNETS)}{rng.randint(2, 254)}"
        dst_port = rng.choices(COMMON_DEST_PORTS, weights=PORT_WEIGHTS)[0]
        if dst_port == 53:
            proto, flags, size = "UDP", "", rng.randint(64, 256)
        else:
            proto = "TCP"
            flags = "S" if rng.random() < 0.05 else "PA"   # ~5 % connection openings
            size = rng.randint(128, 1460)
        out.append({
            "timestamp": now + rng.uniform(0.001, 0.04),
            "src_ip": src_ip,
            "dst_ip": TARGET_HOST,
            "proto": proto,
            "src_port": rng.randint(49152, 65535),
            "dst_port": dst_port,
            "flags": flags,
            "size": size,
            "action": "ALLOWED",
        })
    return out


def syn_flood_packets(rng: Any, now: float, count: int = 180, src_ip: str = "198.51.100.42", dst_port: int = 80) -> List[Packet]:
    """Pure SYN packets from one source to one port."""
    return [{
        "timestamp": now + rng.uniform(0.0, 0.03),
        "src_ip": src_ip, "dst_ip": TARGET_HOST, "proto": "TCP",
        "src_port": rng.randint(1024, 65535), "dst_port": dst_port,
        "flags": "S", "size": 64, "action": "ALLOWED",
    } for _ in range(count)]


def port_scan_packets(rng: Any, now: float, count: int = 120, src_ip: str = "203.0.113.88") -> List[Packet]:
    """SYN probes walking across many different destination ports."""
    ports = list(range(1, 1024))
    rng.shuffle(ports)
    return [{
        "timestamp": now + rng.uniform(0.0, 0.05),
        "src_ip": src_ip, "dst_ip": TARGET_HOST, "proto": "TCP",
        "src_port": rng.randint(30000, 60000), "dst_port": ports[i % len(ports)],
        "flags": "S", "size": 60, "action": "ALLOWED",
    } for i in range(count)]


def burst_packets(rng: Any, now: float, count: int = 150, src_ip: str = "203.0.113.50") -> List[Packet]:
    """High-volume established-looking traffic from one source to one port."""
    return [{
        "timestamp": now + rng.uniform(0.0, 0.05),
        "src_ip": src_ip, "dst_ip": TARGET_HOST, "proto": "TCP",
        "src_port": rng.randint(1024, 65535), "dst_port": 443,
        "flags": "A", "size": rng.randint(500, 1500), "action": "ALLOWED",
    } for _ in range(count)]


class NormalTrafficGenerator:
    """
    Produces per-window packet lists for a stream of normal traffic without any
    threads or sleeping, so thousands of ticks can be simulated in milliseconds.
    Mirrors the timing of the live synthetic worker (a batch every 120-220 ms).
    """

    def __init__(self, seed: int = 1, start: float = 1_000_000.0):
        self.rng = random.Random(seed)
        self.next_batch = start

    def window(self, t0: float, length: float = 0.2) -> List[Packet]:
        pkts: List[Packet] = []
        while self.next_batch < t0 + length:
            pkts.extend(normal_batch(self.rng, self.next_batch))
            self.next_batch += self.rng.uniform(0.12, 0.22)
        return pkts
