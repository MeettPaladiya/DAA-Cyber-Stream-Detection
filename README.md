# Cyber Stream Detection and Real-Time Defense

End-to-end cyber defense project with two integrated tracks:

- Python simulation, benchmarking, and analytics for stream anomaly detection.
- Rust real-time scan/flood/DPI detection with optional active mitigation.

## Features

- Count-Min Sketch and exact-counter comparison pipeline.
- EWMA + Z-score based anomaly detection.
- Multi-mode synthetic attack simulation: burst, pulse, scan.
- Flask web UI with LAN-accessible URL and real-time process controls.
- Rust defender with:
	- Port scan detection (unique-port thresholding).
	- Traffic flood detection (PPS, SYN-PPS, BPS, adaptive score).
	- KMP payload signature matching (DPI).
	- Optional ipset/iptables mitigation and load distribution.

## Repository Layout

- `src/stream.py` - synthetic stream generation and attack overlays.
- `src/detector.py` - CMS and exact detectors.
- `src/pipeline.py` - shared evaluation pipeline.
- `src/simulator.py` - simulation runner.
- `src/evaluate.py` - CMS vs exact quality metrics.
- `src/benchmark.py` - width/depth sweep with output artifacts.
- `src/web_ui.py` - Flask dashboard and Rust operation controls.
- `templates/web_ui.html` - dashboard frontend template.
- `rust_rt_defense/src/bin/defender.rs` - real-time defensive monitor.
- `rust_rt_defense/src/bin/traffic_simulator.rs` - controlled lab traffic generator.
- `DOCUMENTATION.md` - full detailed documentation and viva preparation.

## Safety and Ethics

- Use only in owned or explicitly authorized environments.
- Keep traffic generation and scan/flood testing in a controlled lab.
- Do not run against public or third-party systems.

## Requirements

- Python 3.10+
- Rust (stable toolchain)
- Cargo
- Linux for full live-capture + iptables mitigation workflows

Windows note:
- Simulation/UI paths work on Windows.
- Live packet capture build may require Npcap SDK (`wpcap.lib`) when using `live-capture` feature.

## Setup

```powershell
python -m pip install -r requirements.txt
```

Build Rust binaries:

```powershell
cargo build --release --manifest-path rust_rt_defense/Cargo.toml
```

Optional Linux live-capture build:

```bash
cargo build --release --features live-capture --manifest-path rust_rt_defense/Cargo.toml
```

## Quick Start

Run simulation:

```powershell
python -m src.simulator --seconds 60 --events-per-sec 300 --burst-start 25 --burst-duration 8 --burst-multiplier 7 --target-key 10.0.0.1:443 --threshold 3.0 --seed 42 --csv-out outputs/trace.csv
```

Run evaluation:

```powershell
python -m src.evaluate --seconds 120 --events-per-sec 500 --burst-start 50 --burst-duration 15 --burst-multiplier 8 --target-key 10.0.0.1:443 --threshold 3.0 --cms-width 2000 --cms-depth 5 --seed 42
```

Launch Flask dashboard (LAN URL enabled):

```powershell
python src/web_ui.py --host 0.0.0.0 --port 8511
```

Run benchmark sweep:

```powershell
python -m src.benchmark --widths 500,1000,2000,4000 --depths 3,5,7 --seconds 120 --events-per-sec 500 --burst-start 50 --burst-duration 15 --burst-multiplier 8 --target-key 10.0.0.1:443 --threshold 3.0 --seed 42
```

## Real-Time Defender Usage (Linux)

Dry-run mode:

```bash
./rust_rt_defense/target/release/defender --iface eth0 --bpf tcp --window-sec 10 --scan-unique-ports-threshold 30 --flood-pps-threshold 120 --syn-pps-threshold 80 --bytes-per-sec-threshold 180000 --dpi-enabled true --signatures "Nmap Scripting Engine,User-Agent: LOIC,LOIC_TANGO_DOWN"
```

Apply temporary mitigation rules:

```bash
./rust_rt_defense/target/release/defender --iface eth0 --apply-mitigation true
```

Generate authorized demo traffic:

```bash
./rust_rt_defense/target/release/traffic_simulator --mode mixed --target-ip 127.0.0.1 --target-port 80 --scan-port-count 120 --flood-pps 300 --flood-seconds 10 --authorized-lab-only
```

## Outputs

Generated artifacts are written under `outputs/`, including:

- traces (`trace.csv`)
- benchmark summaries (`benchmark_results.csv`, `best_config.json`)
- HTML visualizations (`f1_heatmap.html`, `mae_heatmap.html`, `runtime_plot.html`)

## Detailed Docs

For architecture, operations, algorithms, mitigation internals, and faculty viva questions, see `DOCUMENTATION.md`.
