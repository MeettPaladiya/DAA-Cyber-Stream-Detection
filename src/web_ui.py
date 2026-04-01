from __future__ import annotations

import argparse
import json
import os
from collections import Counter, deque
from pathlib import Path
import socket
import subprocess
import sys
from typing import Any

from flask import Flask, jsonify, render_template, request


PROJECT_ROOT = Path(__file__).resolve().parents[1]
TEMPLATES_DIR = PROJECT_ROOT / "templates"

if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.pipeline import DetectorConfig, run_pipeline
from src.stream import StreamConfig

app = Flask(__name__, template_folder=str(TEMPLATES_DIR))


class RuntimeState:
    def __init__(self) -> None:
        self.defender_proc: subprocess.Popen[bytes] | None = None
        self.traffic_proc: subprocess.Popen[bytes] | None = None
        self.forensics_log = str(PROJECT_ROOT / "outputs" / "defense_forensics.jsonl")


STATE = RuntimeState()


def _binary_name(base: str) -> str:
    return f"{base}.exe" if os.name == "nt" else base


def _defender_binary_path() -> Path:
    return PROJECT_ROOT / "rust_rt_defense" / "target" / "release" / _binary_name("defender")


def _traffic_binary_path() -> Path:
    return PROJECT_ROOT / "rust_rt_defense" / "target" / "release" / _binary_name("traffic_simulator")


def _as_int(data: dict[str, Any], key: str, default: int) -> int:
    try:
        return int(data.get(key, default))
    except (TypeError, ValueError):
        return default


def _as_float(data: dict[str, Any], key: str, default: float) -> float:
    try:
        return float(data.get(key, default))
    except (TypeError, ValueError):
        return default


def _as_bool(data: dict[str, Any], key: str, default: bool) -> bool:
    raw = data.get(key, default)
    if isinstance(raw, bool):
        return raw
    if isinstance(raw, str):
        return raw.strip().lower() in {"1", "true", "yes", "on"}
    return bool(raw)


def _load_jsonl_tail(path: Path, max_lines: int = 1000) -> list[dict[str, Any]]:
    if not path.exists():
        return []

    tail: deque[str] = deque(maxlen=max_lines)
    with path.open("r", encoding="utf-8", errors="ignore") as fp:
        for line in fp:
            line = line.strip()
            if line:
                tail.append(line)

    rows: list[dict[str, Any]] = []
    for line in tail:
        try:
            rows.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return rows


def _process_info(proc: subprocess.Popen[bytes] | None) -> dict[str, Any]:
    if proc is None:
        return {"state": "stopped", "pid": None, "exit_code": None}
    code = proc.poll()
    if code is None:
        return {"state": "running", "pid": proc.pid, "exit_code": None}
    return {"state": "exited", "pid": proc.pid, "exit_code": code}


@app.get("/")
def index() -> str:
    return render_template(
        "web_ui.html",
        project_root=str(PROJECT_ROOT),
        defender_bin=str(_defender_binary_path()),
        traffic_bin=str(_traffic_binary_path()),
        default_forensics_log=STATE.forensics_log,
    )


@app.post("/api/simulate")
def api_simulate() -> tuple[Any, int]:
    payload = request.get_json(silent=True) or {}

    attack_mode = str(payload.get("attack_mode", "burst")).strip().lower()
    if attack_mode not in {"burst", "pulse", "scan"}:
        attack_mode = "burst"

    seconds = max(30, min(600, _as_int(payload, "seconds", 120)))
    events_per_sec = max(100, min(3000, _as_int(payload, "events_per_sec", 500)))
    burst_start = max(0, min(seconds - 1, _as_int(payload, "burst_start", 50)))
    burst_duration = max(1, min(seconds // 2, _as_int(payload, "burst_duration", 15)))

    stream_cfg = StreamConfig(
        seconds=seconds,
        events_per_sec=events_per_sec,
        burst_start=burst_start,
        burst_duration=burst_duration,
        burst_multiplier=max(2, _as_int(payload, "burst_multiplier", 8)),
        target_key=str(payload.get("target_key", "10.0.0.1:443")),
        burst_key_probability=max(0.05, min(1.0, _as_float(payload, "burst_key_probability", 0.6))),
        attack_mode=attack_mode,
        pulse_period=max(2, _as_int(payload, "pulse_period", 10)),
        pulse_width=max(1, _as_int(payload, "pulse_width", 3)),
        scan_port_span=max(50, _as_int(payload, "scan_port_span", 400)),
    )

    detector_cfg = DetectorConfig(
        cms_width=max(200, _as_int(payload, "cms_width", 2000)),
        cms_depth=max(2, _as_int(payload, "cms_depth", 5)),
        alpha=max(0.01, min(1.0, _as_float(payload, "alpha", 0.2))),
        threshold=max(1.0, _as_float(payload, "threshold", 3.0)),
        freeze_on_alert=_as_bool(payload, "freeze_on_alert", True),
    )

    result = run_pipeline(stream_cfg=stream_cfg, detector_cfg=detector_cfg, seed=_as_int(payload, "seed", 42), include_exact=True)

    second_rows = result["second_rows"]
    event_rows = result["event_rows"]

    cms_metrics = vars(result["cms_metrics"])
    cms_detailed = vars(result["cms_detailed"])

    alert_counts = Counter(row["key"] for row in event_rows if int(row["cms_alert"]) == 1)
    top_keys = [{"key": key, "alert_count": cnt} for key, cnt in alert_counts.most_common(20)]

    response = {
        "metrics": {
            "cms_precision": round(float(cms_metrics["precision"]), 3),
            "cms_recall": round(float(cms_metrics["recall"]), 3),
            "cms_f1": round(float(cms_metrics["f1"]), 3),
            "target_mae": round(float(result.get("target_mae") or 0.0), 3),
            "detection_delay_sec": result.get("cms_detection_delay_sec"),
            "false_alerts_per_min": round(float(result.get("false_alerts_per_min") or 0.0), 3),
            "total_events": int(result.get("total_events") or 0),
            "unique_keys": int(result.get("unique_keys") or 0),
            "tp": int(cms_detailed["tp"]),
            "fp": int(cms_detailed["fp"]),
            "fn": int(cms_detailed["fn"]),
            "tn": int(cms_detailed["tn"]),
        },
        "second_rows": second_rows,
        "top_alerted_keys": top_keys,
    }
    return jsonify(response), 200


@app.post("/api/rust/compile")
def api_rust_compile() -> tuple[Any, int]:
    cmd = [
        "cargo",
        "build",
        "--release",
        "--manifest-path",
        str(PROJECT_ROOT / "rust_rt_defense" / "Cargo.toml"),
    ]
    proc = subprocess.run(cmd, cwd=str(PROJECT_ROOT), capture_output=True, text=True)
    return (
        jsonify(
            {
                "ok": proc.returncode == 0,
                "exit_code": proc.returncode,
                "output": (proc.stdout + "\n" + proc.stderr)[-12000:],
            }
        ),
        200,
    )


@app.post("/api/rust/start")
def api_rust_start() -> tuple[Any, int]:
    data = request.get_json(silent=True) or {}

    current = STATE.defender_proc
    if current is not None and current.poll() is None:
        return (
            jsonify(
                {
                    "ok": True,
                    "already_running": True,
                    "message": "defender already running",
                    "pid": current.pid,
                }
            ),
            200,
        )

    defender_bin = _defender_binary_path()
    if not defender_bin.exists():
        return jsonify({"ok": False, "error": f"defender binary not found: {defender_bin}"}), 400

    forensics_log = str(data.get("forensics_log", STATE.forensics_log)).strip()
    if not forensics_log:
        forensics_log = STATE.forensics_log
    STATE.forensics_log = forensics_log

    log_path = Path(forensics_log)
    log_path.parent.mkdir(parents=True, exist_ok=True)

    cmd = [
        str(defender_bin),
        "--iface",
        str(data.get("iface", "eth0")),
        "--bpf",
        str(data.get("bpf", "tcp")),
        "--max-packets",
        str(_as_int(data, "max_packets", 0)),
        "--window-sec",
        str(_as_int(data, "window_sec", 10)),
        "--scan-unique-ports-threshold",
        str(_as_int(data, "scan_unique_ports_threshold", 30)),
        "--flood-pps-threshold",
        str(_as_float(data, "flood_pps_threshold", 120.0)),
        "--syn-pps-threshold",
        str(_as_float(data, "syn_pps_threshold", 80.0)),
        "--bytes-per-sec-threshold",
        str(_as_float(data, "bytes_per_sec_threshold", 180000.0)),
        "--mitigation-timeout-sec",
        str(_as_int(data, "mitigation_timeout_sec", 600)),
        "--service-port",
        str(_as_int(data, "service_port", 80)),
        "--backend-pool",
        str(data.get("backend_pool", "10.10.0.11,10.10.0.12,10.10.0.13")),
        "--stress-trigger-level",
        str(_as_int(data, "stress_trigger_level", 1)),
        "--allowlist",
        str(data.get("allowlist", "127.0.0.1")),
        "--dpi-enabled",
        "true" if _as_bool(data, "dpi_enabled", True) else "false",
        "--dpi-max-bytes",
        str(_as_int(data, "dpi_max_bytes", 1024)),
        "--signatures",
        str(data.get("signatures", "Nmap Scripting Engine,User-Agent: LOIC,LOIC_TANGO_DOWN")),
        "--forensics-log",
        str(log_path),
        "--json-logs",
    ]

    signatures_file = str(data.get("signatures_file", "")).strip()
    if signatures_file:
        cmd.extend(["--signatures-file", signatures_file])

    if _as_bool(data, "apply_mitigation", False):
        cmd.append("--apply-mitigation")
    if _as_bool(data, "use_sudo", True):
        cmd.append("--use-sudo")

    STATE.defender_proc = subprocess.Popen(
        cmd,
        cwd=str(PROJECT_ROOT),
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    return jsonify({"ok": True, "pid": STATE.defender_proc.pid}), 200


@app.post("/api/rust/stop")
def api_rust_stop() -> tuple[Any, int]:
    proc = STATE.defender_proc
    if proc is None or proc.poll() is not None:
        return jsonify({"ok": True, "message": "defender already stopped"}), 200

    proc.terminate()
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()
    return jsonify({"ok": True, "message": "defender stopped"}), 200


@app.post("/api/traffic/start")
def api_traffic_start() -> tuple[Any, int]:
    data = request.get_json(silent=True) or {}

    current = STATE.traffic_proc
    if current is not None and current.poll() is None:
        return (
            jsonify(
                {
                    "ok": True,
                    "already_running": True,
                    "message": "traffic simulator already running",
                    "pid": current.pid,
                }
            ),
            200,
        )

    traffic_bin = _traffic_binary_path()
    if not traffic_bin.exists():
        return jsonify({"ok": False, "error": f"traffic simulator binary not found: {traffic_bin}"}), 400

    cmd = [
        str(traffic_bin),
        "--mode",
        str(data.get("mode", "mixed")),
        "--target-ip",
        str(data.get("target_ip", "127.0.0.1")),
        "--target-port",
        str(_as_int(data, "target_port", 80)),
        "--scan-port-count",
        str(_as_int(data, "scan_port_count", 120)),
        "--flood-pps",
        str(_as_int(data, "flood_pps", 300)),
        "--flood-seconds",
        str(_as_int(data, "flood_seconds", 10)),
        "--authorized-lab-only",
    ]

    if _as_bool(data, "allow_public_target", False):
        cmd.append("--allow-public-target")

    STATE.traffic_proc = subprocess.Popen(
        cmd,
        cwd=str(PROJECT_ROOT),
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    return jsonify({"ok": True, "pid": STATE.traffic_proc.pid}), 200


@app.post("/api/traffic/stop")
def api_traffic_stop() -> tuple[Any, int]:
    proc = STATE.traffic_proc
    if proc is None or proc.poll() is not None:
        return jsonify({"ok": True, "message": "traffic simulator already stopped"}), 200

    proc.terminate()
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()
    return jsonify({"ok": True, "message": "traffic simulator stopped"}), 200


@app.get("/api/status")
def api_status() -> tuple[Any, int]:
    return (
        jsonify(
            {
                "defender": _process_info(STATE.defender_proc),
                "traffic": _process_info(STATE.traffic_proc),
                "forensics_log": STATE.forensics_log,
                "defender_binary_exists": _defender_binary_path().exists(),
                "traffic_binary_exists": _traffic_binary_path().exists(),
            }
        ),
        200,
    )


@app.get("/api/forensics")
def api_forensics() -> tuple[Any, int]:
    log_path = request.args.get("path", STATE.forensics_log)
    max_lines = max(100, min(5000, _as_int({"n": request.args.get("n", 1000)}, "n", 1000)))

    rows = _load_jsonl_tail(Path(log_path), max_lines=max_lines)
    level_counts = Counter(str(row.get("level", "unknown")) for row in rows)
    dpi_matches = sum(1 for row in rows if str(row.get("message", "")) == "DPI_SIGNATURE_MATCH")

    return (
        jsonify(
            {
                "rows": rows,
                "total_rows": len(rows),
                "level_counts": dict(level_counts),
                "dpi_matches": dpi_matches,
            }
        ),
        200,
    )


def _detect_network_ip() -> str:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.connect(("8.8.8.8", 80))
            return str(sock.getsockname()[0])
    except OSError:
        return "127.0.0.1"


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Flask UI for DAA Cyber Stream Detection")
    parser.add_argument("--host", type=str, default="0.0.0.0")
    parser.add_argument("--port", type=int, default=8510)
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    network_ip = _detect_network_ip()
    print(f"Web UI starting on http://localhost:{args.port}")
    print(f"Network URL: http://{network_ip}:{args.port}")
    app.run(host=args.host, port=args.port, debug=False, threaded=True)


if __name__ == "__main__":
    main()
