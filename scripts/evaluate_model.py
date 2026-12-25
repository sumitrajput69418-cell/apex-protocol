"""
Quantitative evaluation of the detection engines on labelled SIMULATED traffic.

Run:  python scripts/evaluate_model.py            (writes docs/evaluation_results.json + prints a table)

Each trial: learn a baseline from normal windows, then score a mixed stream of
normal windows (label 0) and attack windows (label 1) and compare three detectors on the
SAME windows:
    RULES  : statistical engine only (Z-score / SYN ratio / port entropy sub-scores >= 0.5)
    ML     : Isolation Forest only (calibrated score >= 0.5)
    FUSED  : the full pipeline (risk >= alert threshold) = what the system really uses
Attack families: SYN flood, port scan, volumetric burst (known to the rules) and
"low-rate exfiltration" (normal packet rate, huge packets to an unusual port - invisible to the rules).
"""
import json
import os
import random
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, ROOT)

from backend.runtime import ApexRuntime                     # noqa: E402
from engine.features import extract_features                # noqa: E402
from engine.traffic_sim import (NormalTrafficGenerator, TARGET_HOST, burst_packets,   # noqa: E402
                                port_scan_packets, syn_flood_packets)


def exfil_packets(rng, now, count, ip):
    """Low-rate data exfiltration: a few large packets from one host to an unusual port."""
    return [{"timestamp": now + rng.uniform(0, 0.05), "src_ip": ip, "dst_ip": TARGET_HOST, "proto": "TCP",
             "src_port": rng.randint(1024, 65535), "dst_port": 4444, "flags": "PA", "size": 1500, "action": "ALLOWED"}
            for _ in range(count)]


FAMILIES = {
    "SYN_FLOOD": lambda r, t, ip: syn_flood_packets(r, t, r.randint(30, 400), ip),
    "PORT_SCAN": lambda r, t, ip: port_scan_packets(r, t, r.randint(25, 300), ip),
    "VOLUMETRIC_DOS": lambda r, t, ip: burst_packets(r, t, r.randint(100, 500), ip),
    "LOW_RATE_EXFIL": lambda r, t, ip: exfil_packets(r, t, r.randint(14, 24), ip),
}


class Clk:
    t = 1_000_000.0
    def __call__(self): return self.t


def trial(seed, n_normal=1500, n_attack_per_family=40):
    clk = Clk()
    rt = ApexRuntime(db_path=":memory:", traffic_mode="synthetic", clock=clk, start_sniffer=False)
    gen, rng = NormalTrafficGenerator(seed=seed), random.Random(seed)
    for _ in range(900):                                   # baseline learning (3 min)
        rt.process_features(extract_features(gen.window(clk.t, 0.2), 0.2)); clk.t += 0.2
    schedule = [(None, "NORMAL")] * n_normal
    for fam in FAMILIES:
        schedule += [(fam, fam)] * n_attack_per_family
    rng.shuffle(schedule)
    rows = []
    for k, (fam, label) in enumerate(schedule):
        extra = FAMILIES[fam](rng, clk.t, f"45.{rng.randint(1, 250)}.{rng.randint(1, 250)}.{rng.randint(1, 250)}") if fam else []
        rt.firewall.flush()                                # isolate windows from each other
        rt._cooldown.clear()
        o = rt.process_features(extract_features(gen.window(clk.t, 0.2) + extra, 0.2)); clk.t += 0.2
        t = o["threat"]
        rows.append({"label": label, "rules": t["stat_score"] >= 0.5, "ml": t["ml_score"] >= 0.5,
                     "fused": t["is_alert"], "pred": t["attack_type"], "risk": t["risk_score"]})
    return rows


def metrics(rows, key):
    tp = sum(1 for r in rows if r["label"] != "NORMAL" and r[key]); fn = sum(1 for r in rows if r["label"] != "NORMAL" and not r[key])
    fp = sum(1 for r in rows if r["label"] == "NORMAL" and r[key]); tn = sum(1 for r in rows if r["label"] == "NORMAL" and not r[key])
    p = tp / (tp + fp) if tp + fp else 0.0; rc = tp / (tp + fn) if tp + fn else 0.0
    return {"TP": tp, "FP": fp, "TN": tn, "FN": fn, "precision": round(p, 4), "recall": round(rc, 4),
            "f1": round(2 * p * rc / (p + rc), 4) if p + rc else 0.0, "false_positive_rate": round(fp / (fp + tn), 5)}


def main():
    rows = []
    for seed in (1, 2, 3):
        rows += trial(seed)
    out = {"windows": len(rows), "detectors": {k: metrics(rows, k) for k in ("rules", "ml", "fused")}, "per_family_recall": {}, "classification_accuracy": {}}
    for fam in FAMILIES:
        sub = [r for r in rows if r["label"] == fam]
        out["per_family_recall"][fam] = {k: round(sum(r[k] for r in sub) / len(sub), 3) for k in ("rules", "ml", "fused")}
        want = "ANOMALOUS_BEHAVIOUR" if fam == "LOW_RATE_EXFIL" else fam    # ML can detect but not name a novel attack
        out["classification_accuracy"][fam] = round(sum(1 for r in sub if r["fused"] and r["pred"] == want) / len(sub), 3)
    print(f"\nEvaluated {len(rows)} labelled windows (3 independent trials)\n")
    print(f"{'detector':8} {'precision':>9} {'recall':>7} {'F1':>6} {'FPR':>8}  TP/FP/TN/FN")
    for k, m in out["detectors"].items():
        print(f"{k.upper():8} {m['precision']:9.3f} {m['recall']:7.3f} {m['f1']:6.3f} {m['false_positive_rate']:8.4f}  {m['TP']}/{m['FP']}/{m['TN']}/{m['FN']}")
    print("\nRecall per attack family (rules / ML / fused) and type-classification accuracy of fused system")
    for fam, r in out["per_family_recall"].items():
        print(f"  {fam:15} {r['rules']:.2f} / {r['ml']:.2f} / {r['fused']:.2f}    classified correctly: {out['classification_accuracy'][fam]:.2f}")
    os.makedirs(os.path.join(ROOT, "docs"), exist_ok=True)
    with open(os.path.join(ROOT, "docs", "evaluation_results.json"), "w") as fh:
        json.dump(out, fh, indent=2)


if __name__ == "__main__":
    main()
