from __future__ import annotations

import argparse
import csv
from pathlib import Path

from src.pipeline import DetectorConfig, run_pipeline
from src.stream import StreamConfig


def replay_stream(
    cfg: StreamConfig,
    detector_cfg: DetectorConfig,
    seed: int,
    csv_out: str | None,
) -> None:
    print("sec,key,estimated_count,zscore,alert")
    rows: list[list[str]] = []
    result = run_pipeline(stream_cfg=cfg, detector_cfg=detector_cfg, seed=seed, include_exact=False)
    event_rows = result["event_rows"]

    for row in event_rows:
        sec = row["sec"]
        key = row["key"]
        est = row["cms_estimated_count"]
        z = row["cms_zscore"]
        alert = int(row["cms_alert"])

        if alert:
            print(f"{sec},{key},{est},{z:.2f},ALERT")
        rows.append([str(sec), key, str(est), f"{z:.4f}", str(alert)])

    if csv_out:
        out_path = Path(csv_out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        with out_path.open("w", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)
            writer.writerow(["sec", "key", "estimated_count", "zscore", "alert"])
            writer.writerows(rows)
        print(f"Saved trace CSV: {out_path}")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Safe synthetic burst simulator for DAA project")
    parser.add_argument("--attack-mode", type=str, choices=["burst", "pulse", "scan"], default="burst")
    parser.add_argument("--seconds", type=int, default=60)
    parser.add_argument("--events-per-sec", type=int, default=300)
    parser.add_argument("--burst-start", type=int, default=25)
    parser.add_argument("--burst-duration", type=int, default=8)
    parser.add_argument("--burst-multiplier", type=int, default=7)
    parser.add_argument("--burst-key-probability", type=float, default=0.6)
    parser.add_argument("--pulse-period", type=int, default=10)
    parser.add_argument("--pulse-width", type=int, default=3)
    parser.add_argument("--scan-port-span", type=int, default=400)
    parser.add_argument("--target-key", type=str, default="10.0.0.1:443")
    parser.add_argument("--threshold", type=float, default=4.0)
    parser.add_argument("--cms-width", type=int, default=2000)
    parser.add_argument("--cms-depth", type=int, default=5)
    parser.add_argument("--alpha", type=float, default=0.2)
    parser.add_argument("--freeze-on-alert", action=argparse.BooleanOptionalAction, default=True)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--csv-out", type=str, default=None)
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    detector_cfg = DetectorConfig(
        cms_width=args.cms_width,
        cms_depth=args.cms_depth,
        alpha=args.alpha,
        threshold=args.threshold,
        freeze_on_alert=args.freeze_on_alert,
    )

    cfg = StreamConfig(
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

    replay_stream(cfg=cfg, detector_cfg=detector_cfg, seed=args.seed, csv_out=args.csv_out)


if __name__ == "__main__":
    main()
