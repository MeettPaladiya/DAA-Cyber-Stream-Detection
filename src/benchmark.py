from __future__ import annotations

import argparse
import json
from pathlib import Path
import time

import pandas as pd
import plotly.express as px

from .pipeline import DetectorConfig, run_pipeline
from .stream import StreamConfig


def _parse_int_list(value: str) -> list[int]:
    items = [x.strip() for x in value.split(",") if x.strip()]
    if not items:
        raise argparse.ArgumentTypeError("Expected a comma-separated list of integers.")
    try:
        parsed = [int(x) for x in items]
    except ValueError as exc:
        raise argparse.ArgumentTypeError("All list values must be integers.") from exc
    return parsed


def _cms_memory_bytes(width: int, depth: int) -> int:
    # Python int overhead is large, but this gives a clear DAA-style lower-bound estimate.
    return width * depth * 8


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Run CMS width/depth benchmark sweep")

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
    parser.add_argument("--alpha", type=float, default=0.2)
    parser.add_argument("--freeze-on-alert", action=argparse.BooleanOptionalAction, default=True)

    parser.add_argument("--widths", type=_parse_int_list, default=[500, 1000, 2000, 4000])
    parser.add_argument("--depths", type=_parse_int_list, default=[3, 5, 7])
    parser.add_argument("--seed", type=int, default=42)

    parser.add_argument("--output-dir", type=str, default="outputs/benchmark")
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

    out_dir = Path(args.output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    rows: list[dict[str, float | int]] = []

    print("Running benchmark sweep...")
    for width in args.widths:
        for depth in args.depths:
            detector_cfg = DetectorConfig(
                cms_width=width,
                cms_depth=depth,
                alpha=args.alpha,
                threshold=args.threshold,
                freeze_on_alert=args.freeze_on_alert,
            )

            t0 = time.perf_counter()
            result = run_pipeline(
                stream_cfg=stream_cfg,
                detector_cfg=detector_cfg,
                seed=args.seed,
                include_exact=True,
            )
            elapsed = time.perf_counter() - t0

            cms_metrics = result["cms_metrics"]
            second_rows = result["second_rows"]
            event_rows = result["event_rows"]
            unique_keys = len({row["key"] for row in event_rows})
            total_events = sum(int(row["observed_count"]) for row in event_rows)
            sec_count = max(len(second_rows), 1)

            rows.append(
                {
                    "width": width,
                    "depth": depth,
                    "precision": cms_metrics.precision,
                    "recall": cms_metrics.recall,
                    "f1": cms_metrics.f1,
                    "target_mae": float(result["target_mae"] or 0.0),
                    "detection_delay_sec": -1 if result["cms_detection_delay_sec"] is None else int(result["cms_detection_delay_sec"]),
                    "false_alerts_per_min": float(result["false_alerts_per_min"]),
                    "runtime_sec": elapsed,
                    "events_per_sec_processed": total_events / elapsed if elapsed > 0 else 0.0,
                    "avg_alerted_keys_per_sec": sum(int(r["sec_alert_count"]) for r in second_rows) / sec_count,
                    "unique_keys": unique_keys,
                    "cms_memory_est_bytes": _cms_memory_bytes(width, depth),
                    "cms_memory_est_kb": _cms_memory_bytes(width, depth) / 1024.0,
                }
            )
            print(f"width={width:>5}, depth={depth:>2}, f1={cms_metrics.f1:.3f}, mae={float(result['target_mae'] or 0.0):.3f}, runtime={elapsed:.3f}s")

    df = pd.DataFrame(rows).sort_values(["f1", "target_mae", "runtime_sec"], ascending=[False, True, True])
    csv_path = out_dir / "benchmark_results.csv"
    df.to_csv(csv_path, index=False)

    best = df.iloc[0].to_dict()
    best_path = out_dir / "best_config.json"
    with best_path.open("w", encoding="utf-8") as f:
        json.dump(best, f, indent=2)

    fig_f1 = px.density_heatmap(
        df,
        x="width",
        y="depth",
        z="f1",
        text_auto=".3f",
        title="CMS F1 across Width/Depth",
    )
    fig_f1.write_html(str(out_dir / "f1_heatmap.html"), include_plotlyjs="cdn")

    fig_mae = px.density_heatmap(
        df,
        x="width",
        y="depth",
        z="target_mae",
        text_auto=".3f",
        title="CMS Target MAE across Width/Depth",
    )
    fig_mae.write_html(str(out_dir / "mae_heatmap.html"), include_plotlyjs="cdn")

    fig_rt = px.line(
        df.sort_values(["depth", "width"]),
        x="width",
        y="runtime_sec",
        color="depth",
        markers=True,
        title="Runtime vs Width grouped by Depth",
    )
    fig_rt.write_html(str(out_dir / "runtime_plot.html"), include_plotlyjs="cdn")

    print("\n=== Benchmark Complete ===")
    print(f"Results CSV: {csv_path}")
    print(f"Best config JSON: {best_path}")
    print(f"F1 heatmap: {out_dir / 'f1_heatmap.html'}")
    print(f"MAE heatmap: {out_dir / 'mae_heatmap.html'}")
    print(f"Runtime plot: {out_dir / 'runtime_plot.html'}")
    print("\nTop 5 configs:")
    print(df.head(5).to_string(index=False))


if __name__ == "__main__":
    main()
