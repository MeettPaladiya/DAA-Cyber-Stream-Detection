from __future__ import annotations

import argparse

from src.pipeline import DetectorConfig, run_pipeline
from src.stream import StreamConfig


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Evaluate CMS detector against exact baseline")
    parser.add_argument("--attack-mode", type=str, choices=["burst", "pulse", "scan"], default="burst")
    parser.add_argument("--seconds", type=int, default=120)
    parser.add_argument("--events-per-sec", type=int, default=500)
    parser.add_argument("--burst-start", type=int, default=50)
    parser.add_argument("--burst-duration", type=int, default=15)
    parser.add_argument("--burst-multiplier", type=int, default=8)
    parser.add_argument("--burst-key-probability", type=float, default=0.6)
    parser.add_argument("--pulse-period", type=int, default=10)
    parser.add_argument("--pulse-width", type=int, default=3)
    parser.add_argument("--scan-port-span", type=int, default=400)
    parser.add_argument("--target-key", type=str, default="10.0.0.1:443")
    parser.add_argument("--threshold", type=float, default=3.0)
    parser.add_argument("--cms-width", type=int, default=2000)
    parser.add_argument("--cms-depth", type=int, default=5)
    parser.add_argument("--alpha", type=float, default=0.2)
    parser.add_argument("--freeze-on-alert", action=argparse.BooleanOptionalAction, default=True)
    parser.add_argument("--seed", type=int, default=42)
    return parser.parse_args()


def main() -> None:
    args = parse_args()

    stream_cfg = StreamConfig(
        attack_mode=args.attack_mode,
        seconds=args.seconds,
        events_per_sec=args.events_per_sec,
        burst_start=args.burst_start,
        burst_duration=args.burst_duration,
        burst_multiplier=args.burst_multiplier,
        burst_key_probability=args.burst_key_probability,
        pulse_period=args.pulse_period,
        pulse_width=args.pulse_width,
        scan_port_span=args.scan_port_span,
        target_key=args.target_key,
    )
    detector_cfg = DetectorConfig(
        cms_width=args.cms_width,
        cms_depth=args.cms_depth,
        alpha=args.alpha,
        threshold=args.threshold,
        freeze_on_alert=args.freeze_on_alert,
    )

    result = run_pipeline(stream_cfg=stream_cfg, detector_cfg=detector_cfg, seed=args.seed, include_exact=True)
    cms_metrics = result["cms_metrics"]
    cms_detailed = result["cms_detailed"]
    exact_metrics = result["exact_metrics"]
    mae_target = result["target_mae"]

    print("=== Evaluation Summary ===")
    print(f"Seconds: {stream_cfg.seconds}")
    print(f"Target key: {stream_cfg.target_key}")
    print("\nCMS detector metrics:")
    print(f"Precision: {cms_metrics.precision:.3f}")
    print(f"Recall:    {cms_metrics.recall:.3f}")
    print(f"F1-score:  {cms_metrics.f1:.3f}")
    print(f"Accuracy:  {cms_detailed.accuracy:.3f}")
    print(f"Specificity: {cms_detailed.specificity:.3f}")
    print(f"Confusion: TP={cms_detailed.tp}, FP={cms_detailed.fp}, FN={cms_detailed.fn}, TN={cms_detailed.tn}")
    print(f"Detection delay (sec): {result['cms_detection_delay_sec']}")
    print(f"False alerts per minute: {result['false_alerts_per_min']:.3f}")

    print("\nExact detector metrics:")
    print(f"Precision: {exact_metrics.precision:.3f}")
    print(f"Recall:    {exact_metrics.recall:.3f}")
    print(f"F1-score:  {exact_metrics.f1:.3f}")

    print("\nApproximation quality:")
    print(f"MAE of CMS estimate for target key: {(mae_target or 0.0):.3f}")


if __name__ == "__main__":
    main()
