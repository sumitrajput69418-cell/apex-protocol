import math
from typing import Dict, Any, Tuple
import numpy as np


class StatisticalAnomalyEngine:
    """
    O(1) Rolling Z-Score Statistical Anomaly Engine.
    
    Maintains continuous rolling moments (sum and squared sum) over a fixed-capacity
    ring buffer (N=500) to compute instantaneous rolling mean (mu), standard
    deviation (sigma), and instantaneous Z-score in O(1) time complexity.
    """

    def __init__(self, capacity: int = 500, warm_up_ticks: int = 50, z_threshold: float = 3.0,
                 clip_sigma: float = 4.0):
        # clip_sigma: a sample is stored in the baseline at most this many sigma away from the
        # mean. Without it, a few attack windows inflate sigma and blind the detector to the
        # next attack ("baseline poisoning"; measured in scripts/evaluate_model.py).
        self.clip_sigma: float = clip_sigma
        self.capacity: int = capacity
        self.warm_up_ticks: int = warm_up_ticks
        self.z_threshold: float = z_threshold

        # Fixed capacity ring buffer using NumPy Float64
        self.buffer: np.ndarray = np.zeros(self.capacity, dtype=np.float64)
        self.head: int = 0
        self.count: int = 0

        # Continuous rolling moments for O(1) updates
        self.rolling_sum: float = 0.0
        self.rolling_sum_sq: float = 0.0

        # Last computed telemetry values
        self.last_value: float = 0.0
        self.last_mean: float = 0.0
        self.last_std: float = 0.0
        self.last_z: float = 0.0
        self.last_is_anomaly: bool = False

    def push(self, x: float) -> Dict[str, Any]:
        """
        Ingest a new metric sample x and update rolling moments in O(1) time.
        Returns the instantaneous evaluation result.
        """
        x_val = float(x)
        self.last_value = x_val

        # Statistics of the history BEFORE this sample: the sample is judged against what was
        # normal, not against a baseline it has already contaminated.
        n_prev = min(self.count, self.capacity)
        if n_prev >= 2:
            mu_prev = self.rolling_sum / n_prev
            var_prev = max(0.0, self.rolling_sum_sq / n_prev - mu_prev * mu_prev)
            sigma_prev = math.sqrt(var_prev)
        else:
            mu_prev, sigma_prev = x_val, 0.0

        # Winsorise what goes into the baseline (the z-score below still uses the raw value)
        raw_val = x_val
        if self.clip_sigma and n_prev >= self.warm_up_ticks and sigma_prev > 1e-6:
            x_val = min(max(x_val, mu_prev - self.clip_sigma * sigma_prev), mu_prev + self.clip_sigma * sigma_prev)

        if self.count < self.capacity:
            # Buffer filling phase
            self.buffer[self.head] = x_val
            self.rolling_sum += x_val
            self.rolling_sum_sq += x_val * x_val
            self.head = (self.head + 1) % self.capacity
            self.count += 1
            n = self.count
        else:
            # Ring buffer full: evict oldest element at self.head in O(1)
            old_val = float(self.buffer[self.head])
            self.rolling_sum += (x_val - old_val)
            self.rolling_sum_sq += (x_val * x_val - old_val * old_val)
            self.buffer[self.head] = x_val
            self.head = (self.head + 1) % self.capacity
            self.count += 1
            n = self.capacity

            # Periodic numerical stabilization to prevent floating-point drift
            if self.count % 500 == 0:
                self.rolling_sum = float(np.sum(self.buffer))
                self.rolling_sum_sq = float(np.sum(self.buffer ** 2))

        # Compute rolling mean (mu)
        mu = self.rolling_sum / n

        # Compute rolling variance & standard deviation (sigma)
        variance = (self.rolling_sum_sq / n) - (mu * mu)
        if variance < 0.0 or math.isnan(variance):
            # Guard against precision underflow
            variance = 0.0

        sigma = math.sqrt(variance)

        # Z-score of the raw sample against the pre-update history
        if sigma_prev < 1e-6:
            z_score = 0.0
        else:
            z_score = (raw_val - mu_prev) / sigma_prev

        # Warm-up protection guard: initial calibration ticks
        is_warmed_up = self.count >= self.warm_up_ticks
        is_anomaly = bool(abs(z_score) > self.z_threshold) if is_warmed_up else False

        self.last_mean = float(mu)
        self.last_std = float(sigma)
        self.last_z = float(z_score)
        self.last_is_anomaly = is_anomaly

        # Threat severity assessment
        if not is_warmed_up:
            posture = "calibrating"
        elif abs(z_score) > self.z_threshold:
            posture = "critical"
        elif abs(z_score) > 2.0:
            posture = "warning"
        else:
            posture = "nominal"

        self.last_value = raw_val
        return {
            "value": round(raw_val, 2),
            "mean": round(self.last_mean, 2),
            "std": round(self.last_std, 2),
            "z_score": round(self.last_z, 2),
            "is_anomaly": is_anomaly,
            "is_warmed_up": is_warmed_up,
            "posture": posture,
            "count": self.count,
            "threshold": self.z_threshold,
        }

    def get_state(self) -> Dict[str, Any]:
        """Return the latest anomaly engine metrics."""
        is_warmed_up = self.count >= self.warm_up_ticks
        if not is_warmed_up:
            posture = "calibrating"
        elif abs(self.last_z) > self.z_threshold:
            posture = "critical"
        elif abs(self.last_z) > 2.0:
            posture = "warning"
        else:
            posture = "nominal"

        return {
            "value": round(self.last_value, 2),
            "mean": round(self.last_mean, 2),
            "std": round(self.last_std, 2),
            "z_score": round(self.last_z, 2),
            "is_anomaly": self.last_is_anomaly,
            "is_warmed_up": is_warmed_up,
            "posture": posture,
            "count": self.count,
            "threshold": self.z_threshold,
        }

    def reset(self) -> None:
        """Reset internal buffers and rolling moments."""
        self.buffer.fill(0.0)
        self.head = 0
        self.count = 0
        self.rolling_sum = 0.0
        self.rolling_sum_sq = 0.0
        self.last_value = 0.0
        self.last_mean = 0.0
        self.last_std = 0.0
        self.last_z = 0.0
        self.last_is_anomaly = False
