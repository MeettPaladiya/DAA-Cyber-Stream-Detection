# Real-Time Defense Setup (Linux)

## Permission and Safety Requirements

- Run packet sniffing and firewall manipulation only on systems and networks you own or are explicitly authorized to test.
- Live packet capture requires root privileges and `libpcap`.
- `ipset` and `iptables` changes require sudo/root.

## Install

```bash
sudo apt-get update
sudo apt-get install -y iptables ipset libpcap-dev build-essential
curl https://sh.rustup.rs -sSf | sh
source "$HOME/.cargo/env"
```

## Required Linux Tools

Build Rust binaries:

```bash
cargo build --release --manifest-path rust_rt_defense/Cargo.toml
```

Build with live packet capture enabled:

```bash
cargo build --release --features live-capture --manifest-path rust_rt_defense/Cargo.toml
```

## Run in Dry-Run Mode (safe default)

This mode detects and logs actions but does not modify kernel firewall rules.

```bash
./rust_rt_defense/target/release/defender \
  --iface eth0 \
  --bpf "tcp" \
  --window-sec 10 \
  --scan-unique-ports-threshold 30 \
  --flood-pps-threshold 120 \
  --syn-pps-threshold 80 \
  --bytes-per-sec-threshold 180000 \
  --service-port 80 \
  --backend-pool 10.10.0.11,10.10.0.12,10.10.0.13 \
  --allowlist 127.0.0.1,10.10.0.1 \
  --forensics-log /var/log/rust_rt_defense_forensics.jsonl
```

## Run with Active Mitigation

This mode writes ipset/iptables rules and blocks malicious sources for 600 seconds.

```bash
./rust_rt_defense/target/release/defender \
  --iface eth0 \
  --apply-mitigation true \
  --mitigation-timeout-sec 600 \
  --service-port 80 \
  --backend-pool 10.10.0.11,10.10.0.12,10.10.0.13 \
  --allowlist 127.0.0.1,10.10.0.1 \
  --forensics-log /var/log/rust_rt_defense_forensics.jsonl
```

## Generate Demo Traffic Locally

```bash
./rust_rt_defense/target/release/traffic_simulator \
  --mode mixed \
  --target-ip 127.0.0.1 \
  --target-port 80 \
  --scan-port-count 120 \
  --flood-pps 300 \
  --flood-seconds 10 \
  --authorized-lab-only
```

## Notes on DAA / Memory Bounds

- The detector uses fixed-size sliding windows in seconds.
- Per-source tracking is bounded by:
  - maximum number of tracked sources,
  - bounded per-second port set size,
  - fixed-duration rolling counters.
- This keeps memory usage bounded and stable under high-volume traffic.

## Advanced Hardening Controls

- `--allowlist`: Comma-separated IPv4 list that will never be blocked, even if alerts trigger.
- `--forensics-log`: Writes newline-delimited JSON (JSONL) records for alerts/actions and startup/errors.
- Duplicate block suppression: Recently blocked sources are cached in memory to avoid repeated ipset writes.
