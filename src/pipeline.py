from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .detector import BurstDetector, ExactBurstDetector
from .stream import StreamConfig, generate_stream_counts, is_attack_second


@dataclass
class Metrics:
    precision: float
    recall: float
    f1: float


@dataclass
class DetectorConfig:
    cms_width: int = 2000
    cms_depth: int = 5
    alpha: float = 0.2
    threshold: float = 3.0
    freeze_on_alert: bool = True


@dataclass
class DetailedMetrics:
    tp: int
    fp: int
    fn: int
    tn: int
    precision: float
    recall: float
    f1: float
    specificity: float
    accuracy: float
    false_positive_rate: float


def classification_metrics(y_true: list[int], y_pred: list[int]) -> Metrics:
    tp = sum(1 for t, p in zip(y_true, y_pred) if t == 1 and p == 1)
    fp = sum(1 for t, p in zip(y_true, y_pred) if t == 0 and p == 1)
    fn = sum(1 for t, p in zip(y_true, y_pred) if t == 1 and p == 0)

    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
    return Metrics(precision=precision, recall=recall, f1=f1)


def detailed_metrics(y_true: list[int], y_pred: list[int]) -> DetailedMetrics:
    tp = sum(1 for t, p in zip(y_true, y_pred) if t == 1 and p == 1)
    fp = sum(1 for t, p in zip(y_true, y_pred) if t == 0 and p == 1)
    fn = sum(1 for t, p in zip(y_true, y_pred) if t == 1 and p == 0)
    tn = sum(1 for t, p in zip(y_true, y_pred) if t == 0 and p == 0)

    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
    specificity = tn / (tn + fp) if (tn + fp) else 0.0
    accuracy = (tp + tn) / max(len(y_true), 1)
    false_positive_rate = fp / (fp + tn) if (fp + tn) else 0.0

    return DetailedMetrics(
        tp=tp,
        fp=fp,
        fn=fn,
        tn=tn,
        precision=precision,
        recall=recall,
        f1=f1,
        specificity=specificity,
        accuracy=accuracy,
        false_positive_rate=false_positive_rate,
    )


def _first_positive_index(values: list[int]) -> int | None:
    for idx, value in enumerate(values):
        if value == 1:
            return idx
    return None


def _target_scope_prefix(stream_cfg: StreamConfig) -> str:
    ip, _, _ = stream_cfg.target_key.partition(":")
    return f"{ip}:"


def _is_target_key(key: str, stream_cfg: StreamConfig) -> bool:
    if stream_cfg.attack_mode == "scan":
        return key.startswith(_target_scope_prefix(stream_cfg))
    return key == stream_cfg.target_key


def _risk_score(cms_detailed: DetailedMetrics, false_alerts_per_min: float, delay_sec: int | None) -> float:
    # Higher score means higher operational risk for the current detector setup.
    fn_penalty = (cms_detailed.fn / max(cms_detailed.tp + cms_detailed.fn, 1)) * 55.0
    fp_penalty = min(false_alerts_per_min, 20.0) * 1.5
    delay_penalty = min(float(delay_sec or 0), 30.0) * 1.0
    score = min(100.0, max(0.0, fn_penalty + fp_penalty + delay_penalty))
    return round(score, 2)


def _safe_target_estimate(detector: Any, target_key: str, fallback: int) -> int:
    """Return the target estimate across detector implementations.

    Pure Python detector exposes detector.cms.estimate(key), while optional
    accelerated implementations may not expose internal CMS objects.
    """
    cms_obj = getattr(detector, "cms", None)
    if cms_obj is not None and hasattr(cms_obj, "estimate"):
        return int(cms_obj.estimate(target_key))
    if hasattr(detector, "estimate"):
        return int(detector.estimate(target_key))
    return int(fallback)


def run_pipeline(
    stream_cfg: StreamConfig,
    detector_cfg: DetectorConfig,
    seed: int = 42,
    include_exact: bool = True,
) -> dict[str, Any]:
    stream = generate_stream_counts(stream_cfg, seed=seed)

    cms_detector = BurstDetector(
        width=detector_cfg.cms_width,
        depth=detector_cfg.cms_depth,
        alpha=detector_cfg.alpha,
        threshold=detector_cfg.threshold,
        freeze_on_alert=detector_cfg.freeze_on_alert,
    )

    exact_detector = None
    if include_exact:
        exact_detector = ExactBurstDetector(
            alpha=detector_cfg.alpha,
            threshold=detector_cfg.threshold,
            freeze_on_alert=detector_cfg.freeze_on_alert,
        )

    y_true: list[int] = []
    y_pred_cms: list[int] = []
    y_pred_exact: list[int] = []
    abs_error_target: list[int] = []

    event_rows: list[dict[str, Any]] = []
    second_rows: list[dict[str, Any]] = []
    last_target_cms_est = 0

    for sec, counts in enumerate(stream):
        cms_alert_target = 0
        exact_alert_target = 0
        sec_alert_count = 0
        target_observed = 0
        target_cms_est = 0
        target_exact_est = 0

        for key, count in counts.items():
            cms_alert, cms_z, cms_est = cms_detector.observe(key, count)

            exact_alert = False
            exact_z = 0.0
            exact_est = 0
            if exact_detector is not None:
                exact_alert, exact_z, exact_est = exact_detector.observe(key, count)

            if cms_alert:
                sec_alert_count += 1

            event_rows.append(
                {
                    "sec": sec,
                    "key": key,
                    "observed_count": count,
                    "cms_estimated_count": cms_est,
                    "cms_zscore": cms_z,
                    "cms_alert": int(cms_alert),
                    "exact_estimated_count": exact_est,
                    "exact_zscore": exact_z,
                    "exact_alert": int(exact_alert),
                }
            )

            if _is_target_key(key, stream_cfg):
                cms_alert_target = max(cms_alert_target, int(cms_alert))
                target_observed += int(count)
                target_cms_est += int(cms_est)
                if exact_detector is not None:
                    exact_alert_target = max(exact_alert_target, int(exact_alert))
                    target_exact_est += int(exact_est)

        if stream_cfg.attack_mode != "scan":
            target_observed = counts.get(stream_cfg.target_key, 0)
            if target_observed == 0:
                target_cms_est = _safe_target_estimate(cms_detector, stream_cfg.target_key, last_target_cms_est)
            if exact_detector is not None:
                target_exact_est = exact_detector.exact_counts.get(stream_cfg.target_key, 0)

        if exact_detector is not None:
            abs_error_target.append(abs(target_cms_est - target_exact_est))

        second_rows.append(
            {
                "sec": sec,
                "is_attack": int(is_attack_second(sec, stream_cfg)),
                "target_observed": target_observed,
                "target_cms_estimated": target_cms_est,
                "target_exact_estimated": target_exact_est,
                "target_cms_alert": cms_alert_target,
                "target_exact_alert": exact_alert_target,
                "sec_alert_count": sec_alert_count,
            }
        )

        y_true.append(int(is_attack_second(sec, stream_cfg)))
        y_pred_cms.append(cms_alert_target)
        if include_exact:
            y_pred_exact.append(exact_alert_target)
        last_target_cms_est = target_cms_est

    cms_metrics = classification_metrics(y_true, y_pred_cms)
    cms_detailed = detailed_metrics(y_true, y_pred_cms)
    exact_metrics = classification_metrics(y_true, y_pred_exact) if include_exact else None
    exact_detailed = detailed_metrics(y_true, y_pred_exact) if include_exact else None
    mae_target = (sum(abs_error_target) / len(abs_error_target)) if abs_error_target else None

    first_attack = _first_positive_index(y_true)
    first_cms_alert = _first_positive_index(y_pred_cms)
    first_exact_alert = _first_positive_index(y_pred_exact) if include_exact else None

    cms_delay = None
    if first_attack is not None and first_cms_alert is not None:
        cms_delay = first_cms_alert - first_attack

    exact_delay = None
    if include_exact and first_attack is not None and first_exact_alert is not None:
        exact_delay = first_exact_alert - first_attack

    total_events = sum(int(row["observed_count"]) for row in event_rows)
    unique_keys = len({str(row["key"]) for row in event_rows})
    non_attack_seconds = sum(1 for v in y_true if v == 0)
    false_alerts_per_min = 0.0
    if non_attack_seconds > 0:
        false_alerts_per_min = cms_detailed.fp / (non_attack_seconds / 60.0)

    risk_score = _risk_score(cms_detailed, false_alerts_per_min, cms_delay)

    return {
        "stream_cfg": stream_cfg,
        "detector_cfg": detector_cfg,
        "cms_metrics": cms_metrics,
        "cms_detailed": cms_detailed,
        "exact_metrics": exact_metrics,
        "exact_detailed": exact_detailed,
        "target_mae": mae_target,
        "cms_detection_delay_sec": cms_delay,
        "exact_detection_delay_sec": exact_delay,
        "total_events": total_events,
        "unique_keys": unique_keys,
        "false_alerts_per_min": false_alerts_per_min,
        "risk_score": risk_score,
        "event_rows": event_rows,
        "second_rows": second_rows,
    }
