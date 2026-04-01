from __future__ import annotations

import hashlib
import math
from dataclasses import dataclass


class CountMinSketch:
    def __init__(self, width: int, depth: int) -> None:
        self.width = width
        self.depth = depth
        self.table = [[0] * width for _ in range(depth)]
        self.total = 0

    def _hash(self, key: str, i: int) -> int:
        digest = hashlib.blake2b(f"{i}:{key}".encode("utf-8"), digest_size=8).digest()
        return int.from_bytes(digest, "little") % self.width

    def update(self, key: str, count: int = 1) -> None:
        for i in range(self.depth):
            self.table[i][self._hash(key, i)] += count
        self.total += count

    def estimate(self, key: str) -> int:
        return min(self.table[i][self._hash(key, i)] for i in range(self.depth))


@dataclass
class EWMAState:
    mean: float = 0.0
    var: float = 1.0


class PurePythonBurstDetector:
    def __init__(
        self,
        width: int = 2000,
        depth: int = 5,
        alpha: float = 0.2,
        threshold: float = 4.0,
        freeze_on_alert: bool = True,
    ) -> None:
        self.cms = CountMinSketch(width=width, depth=depth)
        self.alpha = alpha
        self.threshold = threshold
        self.freeze_on_alert = freeze_on_alert
        self.per_key_state: dict[str, EWMAState] = {}

    def observe(self, key: str, count: int = 1) -> tuple[bool, float, int]:
        self.cms.update(key, count)
        est = self.cms.estimate(key)

        is_alert, z = _score(
            self.per_key_state,
            key,
            float(count),
            self.alpha,
            self.threshold,
            self.freeze_on_alert,
        )
        return is_alert, z, est


class ExactBurstDetector:
    def __init__(
        self,
        alpha: float = 0.2,
        threshold: float = 4.0,
        freeze_on_alert: bool = True,
    ) -> None:
        self.alpha = alpha
        self.threshold = threshold
        self.freeze_on_alert = freeze_on_alert
        self.per_key_state: dict[str, EWMAState] = {}
        self.exact_counts: dict[str, int] = {}

    def observe(self, key: str, count: int = 1) -> tuple[bool, float, int]:
        self.exact_counts[key] = self.exact_counts.get(key, 0) + count
        est = self.exact_counts[key]

        is_alert, z = _score(
            self.per_key_state,
            key,
            float(count),
            self.alpha,
            self.threshold,
            self.freeze_on_alert,
        )
        return is_alert, z, est


def _score(
    per_key_state: dict[str, EWMAState],
    key: str,
    x_t: float,
    alpha: float,
    threshold: float,
    freeze_on_alert: bool,
) -> tuple[bool, float]:
    state = per_key_state.setdefault(key, EWMAState())

    prev_mean = state.mean
    prev_var = state.var
    std = math.sqrt(max(prev_var, 1e-9))
    z = (x_t - prev_mean) / std if std > 0 else 0.0

    is_alert = z >= threshold
    if not (freeze_on_alert and is_alert):
        state.mean = alpha * x_t + (1 - alpha) * state.mean
        diff = x_t - prev_mean
        state.var = alpha * (diff * diff) + (1 - alpha) * state.var

    return is_alert, z

try:
    from fast_detector import FastBurstDetector as BurstDetector
    print("[DAA Core] Loaded High-Performance Rust Extension")
except ImportError:
    import warnings
    warnings.warn("[DAA Core] Fast Rust extension 'fast_detector' not found. Using Pure Python Fallback.")
    BurstDetector = PurePythonBurstDetector
