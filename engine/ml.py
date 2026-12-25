"""
Machine-learning anomaly engine (Isolation Forest).

How it works
------------
1. During start-up the engine only *observes*: every 200 ms window (with at
   least 3 packets) that the rest of the system considers harmless is stored as a 9-number feature vector
   (see engine.features.ML_FEATURE_NAMES).
2. After `min_train_samples` windows (default 300 = about 60 s of traffic) an
   Isolation Forest is fitted on that baseline. No labelled attack data is
   needed - this is *unsupervised* learning of "what is normal for this host".
3. Every later window is scored. Isolation Forest isolates points with random
   splits; unusual points are isolated in fewer splits and get a higher raw
   anomaly score s in (0, 1].
4. The raw score is calibrated against the training data:
       threshold = 99.5th percentile of the training scores
       ml_score  = clip((s - threshold) / span, 0, 1)
   so ml_score is 0 for anything that looks like the baseline and 1 for traffic
   that is clearly outside it.
5. The model is re-fitted every `retrain_every` trusted windows so it follows
   slow, legitimate changes in traffic. Windows that were flagged as threats are
   never added to the training set (prevents an attacker from "teaching" the
   model that the attack is normal).
"""

import collections
import logging
from typing import Any, Deque, Dict, List, Optional

import numpy as np

try:
    from sklearn.ensemble import IsolationForest
    SKLEARN_AVAILABLE = True
except Exception:  # pragma: no cover - exercised only when scikit-learn is missing
    SKLEARN_AVAILABLE = False

from engine.features import ML_FEATURE_NAMES

logger = logging.getLogger("IPS.ML")


class MLAnomalyEngine:
    def __init__(
        self,
        min_train_samples: int = 300,
        max_train_samples: int = 3000,
        retrain_every: int = 1500,
        n_estimators: int = 100,
        threshold_quantile: float = 0.995,
        span: float = 0.08,
        flag_score: float = 0.5,
        min_packets: int = 3,
        random_state: int = 42,
    ):
        self.min_train_samples = min_train_samples
        self.max_train_samples = max_train_samples
        self.retrain_every = retrain_every
        self.n_estimators = n_estimators
        self.threshold_quantile = threshold_quantile
        self.span = span
        self.flag_score = flag_score
        # Windows with fewer packets have no meaningful inter-arrival time. Measured
        # effect of ignoring them: false-positive rate on normal traffic fell from
        # 1.4 % to ~0.1 % (see docs/DEBUG_LOG.md, bug #3).
        self.min_packets = min_packets
        self._count_idx = ML_FEATURE_NAMES.index("packet_count")
        self.random_state = random_state

        self.samples: Deque[List[float]] = collections.deque(maxlen=max_train_samples)
        self.model: Optional["IsolationForest"] = None
        self.threshold: float = 0.5
        self.times_trained: int = 0
        self._since_train: int = 0
        self.last_raw: float = 0.0
        self.last_score: float = 0.0

    # ------------------------------------------------------------------ state
    @property
    def available(self) -> bool:
        return SKLEARN_AVAILABLE

    @property
    def is_trained(self) -> bool:
        return self.model is not None

    # --------------------------------------------------------------- training
    def add_training_sample(self, vector: List[float]) -> None:
        """Store one trusted (non-attack) window and train / re-train when due."""
        if not SKLEARN_AVAILABLE or vector[self._count_idx] < self.min_packets:
            return
        self.samples.append(list(vector))
        self._since_train += 1
        if not self.is_trained and len(self.samples) >= self.min_train_samples:
            self.fit()
        elif self.is_trained and self._since_train >= self.retrain_every:
            self.fit()

    def fit(self, X: Optional[np.ndarray] = None) -> None:
        """Fit the Isolation Forest on X (or on the stored baseline samples)."""
        if not SKLEARN_AVAILABLE:
            raise RuntimeError("scikit-learn is not installed (pip install scikit-learn)")
        data = np.asarray(X if X is not None else list(self.samples), dtype=np.float64)
        if data.ndim != 2 or data.shape[0] < 20 or data.shape[1] != len(ML_FEATURE_NAMES):
            raise ValueError(f"need at least 20 rows x {len(ML_FEATURE_NAMES)} features, got {data.shape}")
        model = IsolationForest(
            n_estimators=self.n_estimators,
            max_samples=min(256, data.shape[0]),
            contamination="auto",
            random_state=self.random_state,
        )
        model.fit(data)
        train_scores = -model.score_samples(data)
        self.threshold = float(np.quantile(train_scores, self.threshold_quantile))
        self.model = model
        self.times_trained += 1
        self._since_train = 0
        logger.info(
            f"[ML] Isolation Forest trained on {data.shape[0]} windows "
            f"(run #{self.times_trained}, threshold={self.threshold:.3f})"
        )

    # ---------------------------------------------------------------- scoring
    def score(self, vector: List[float]) -> Dict[str, Any]:
        """Score one window. Returns a dict that is always safe to serialise."""
        if not self.is_trained or vector[self._count_idx] < self.min_packets:
            self.last_raw, self.last_score = 0.0, 0.0
            return self.status(score=0.0, raw=0.0)
        raw = float(-self.model.score_samples(np.asarray([vector], dtype=np.float64))[0])
        score = float(min(1.0, max(0.0, (raw - self.threshold) / self.span)))
        self.last_raw, self.last_score = raw, score
        return self.status(score=score, raw=raw)

    def status(self, score: Optional[float] = None, raw: Optional[float] = None) -> Dict[str, Any]:
        score = self.last_score if score is None else score
        raw = self.last_raw if raw is None else raw
        return {
            "available": SKLEARN_AVAILABLE,
            "trained": self.is_trained,
            "model": "IsolationForest",
            "n_estimators": self.n_estimators,
            "samples_collected": len(self.samples),
            "samples_required": self.min_train_samples,
            "training_progress": min(100, int(100 * len(self.samples) / max(1, self.min_train_samples))),
            "times_trained": self.times_trained,
            "threshold": round(self.threshold, 4),
            "raw_score": round(raw, 4),
            "ml_score": round(score, 3),
            "is_anomaly": bool(self.is_trained and score >= self.flag_score),
            "features": ML_FEATURE_NAMES,
        }
