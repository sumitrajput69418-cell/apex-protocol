"""
Feature extraction for one capture window (default 200 ms).

This is the single place where raw packets become numbers. The live sniffer,
the ML engine, the unit tests and the evaluation script all call
`extract_features`, so they can never disagree about how a feature is defined.
"""

import collections
import math
from typing import Any, Dict, List

# Order matters: this is the exact vector fed to the Isolation Forest.
ML_FEATURE_NAMES: List[str] = [
    "pps",
    "delta_t_ms",
    "syn_ratio",
    "port_entropy",
    "packet_count",
    "unique_sources",
    "top_talker_share",
    "avg_packet_size",
    "unique_dst_ports",
]


def is_pure_syn(flags: str) -> bool:
    """
    True for a connection-opening SYN (SYN set, ACK not set).

    A SYN-ACK (flags "SA") is a normal reply from a server and must NOT count
    towards the SYN-flood ratio, otherwise ordinary downloads look like attacks.
    """
    flags = flags or ""
    return "S" in flags and "A" not in flags


def shannon_entropy(counts: Dict[Any, int]) -> float:
    """H = -sum(p * log2(p)) over the given frequency table (bits)."""
    total = sum(counts.values())
    if total <= 1:
        return 0.0
    h = 0.0
    for c in counts.values():
        if c > 0:
            p = c / total
            h -= p * math.log2(p)
    return h


def extract_features(packets: List[Dict[str, Any]], window_s: float, mode: str = "synthetic") -> Dict[str, Any]:
    """Turn the packets seen in one window into the feature dictionary."""
    window_s = max(0.001, float(window_s))
    n = len(packets)
    pps = round(n / window_s, 2)

    # 1. Mean inter-arrival time (ms)
    if n >= 2:
        ts = sorted(p["timestamp"] for p in packets)
        deltas = [(ts[i] - ts[i - 1]) * 1000.0 for i in range(1, len(ts))]
        delta_t_ms = round(sum(deltas) / len(deltas), 2)
    else:
        delta_t_ms = round(window_s * 1000.0, 2)

    # 2. SYN ratio over all TCP packets in the window
    tcp = [p for p in packets if p.get("proto") == "TCP"]
    syn = [p for p in tcp if is_pure_syn(p.get("flags", ""))]
    syn_ratio = round(len(syn) / len(tcp), 4) if tcp else 0.0

    # 3. Destination-port entropy + source counts
    port_counts: Dict[int, int] = collections.defaultdict(int)
    src_counts: Dict[str, int] = collections.defaultdict(int)
    for p in packets:
        if p.get("dst_port") is not None:
            port_counts[p["dst_port"]] += 1
        if p.get("src_ip"):
            src_counts[p["src_ip"]] += 1
    port_entropy = round(shannon_entropy(port_counts), 3)

    # 4. Top talker and per-source behaviour (what makes the attack attributable)
    top_talker = None
    top_count = 0
    if src_counts:
        top_talker, top_count = max(src_counts.items(), key=lambda kv: kv[1])

    t_syn_ratio = 0.0
    t_ports: Dict[int, int] = collections.defaultdict(int)
    if top_talker:
        t_pkts = [p for p in packets if p.get("src_ip") == top_talker]
        t_tcp = [p for p in t_pkts if p.get("proto") == "TCP"]
        if t_tcp:
            t_syn_ratio = round(sum(1 for p in t_tcp if is_pure_syn(p.get("flags", ""))) / len(t_tcp), 4)
        for p in t_pkts:
            if p.get("dst_port") is not None:
                t_ports[p["dst_port"]] += 1

    return {
        "pps": pps,
        "delta_t_ms": delta_t_ms,
        "syn_ratio": syn_ratio,
        "port_entropy": port_entropy,
        "packet_count": n,
        "dropped_count": sum(1 for p in packets if p.get("action") == "DROPPED"),
        "unique_sources": len(src_counts),
        "unique_dst_ports": len(port_counts),
        "avg_packet_size": round(sum(p.get("size", 0) for p in packets) / n, 1) if n else 0.0,
        "top_talker": top_talker,
        "top_talker_count": top_count,
        "top_talker_share": round(top_count / n, 3) if n else 0.0,
        # Per-source view of the top talker
        "talker_packets": top_count,
        "talker_syn_ratio": t_syn_ratio,
        "talker_unique_ports": len(t_ports),
        "talker_port_entropy": round(shannon_entropy(t_ports), 3),
        "mode": mode,
    }


def feature_vector(features: Dict[str, Any]) -> List[float]:
    """Ordered numeric vector for the ML engine."""
    return [float(features.get(name, 0.0) or 0.0) for name in ML_FEATURE_NAMES]
