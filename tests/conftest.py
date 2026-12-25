"""Shared fixtures. All detection tests use SIMULATED traffic and a simulated clock,
so they are deterministic and run in seconds instead of real minutes."""
import os
import random
import sys

import pytest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from backend.runtime import ApexRuntime                       # noqa: E402
from engine.features import extract_features                   # noqa: E402
from engine.traffic_sim import NormalTrafficGenerator          # noqa: E402


class SimClock:
    """Manually advanced clock: 1 tick = 0.2 s of 'network time'."""
    def __init__(self, start: float = 1_000_000.0):
        self.t = start

    def __call__(self) -> float:
        return self.t

    def advance(self, s: float) -> None:
        self.t += s


class Harness:
    """Drives an ApexRuntime tick by tick with generated packets."""
    def __init__(self, seed: int = 3, **runtime_kwargs):
        self.clock = SimClock()
        runtime_kwargs.setdefault("db_path", ":memory:")
        runtime_kwargs.setdefault("traffic_mode", "synthetic")
        self.rt = ApexRuntime(clock=self.clock, start_sniffer=False, **runtime_kwargs)
        self.gen = NormalTrafficGenerator(seed=seed)
        self.rng = random.Random(seed + 100)

    def tick(self, extra=None):
        pkts = self.gen.window(self.clock.t, 0.2) + (extra or [])
        out = self.rt.process_features(extract_features(pkts, 0.2, mode="synthetic"))
        self.clock.advance(0.2)
        return out

    def run_normal(self, ticks: int):
        events, max_risk = [], 0
        for _ in range(ticks):
            o = self.tick()
            events += o["new_events"]
            max_risk = max(max_risk, o["threat"]["risk_score"])
        return events, max_risk


@pytest.fixture(scope="module")
def trained():
    """A harness that has finished baseline learning (stat warm-up + ML training)."""
    h = Harness(seed=3)
    h.run_normal(1200)          # 4 simulated minutes
    assert h.rt.ml_engine.is_trained
    return h
