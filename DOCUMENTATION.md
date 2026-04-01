# DAA Cyber Stream Detection

Complete Project Documentation and Viva Preparation Guide

## 1. Project Objective

This project builds a cyber-defense pipeline that combines algorithmic stream analytics and real-time mitigation:

1. Detect high-rate and low-rate attack behaviors in packet streams.
2. Detect malicious payload signatures using formal string matching (KMP).
3. Apply active mitigation (blocklists + load distribution) in near real time.
4. Keep memory bounded and throughput stable under attack pressure.

The system is designed as a defensive lab platform for authorized environments.

## 2. Problem Statement

Traditional exact counting structures can fail under extreme cardinality and traffic bursts due to memory pressure. Also, pure volumetric thresholds may miss stealthy or application-layer attacks.

This project solves both problems by combining:

1. Bounded-memory stream statistics (Count-Min Sketch style logic in simulation, fixed-window counters in Rust defender).
2. Adaptive anomaly scoring (EWMA + Z-score).
3. Payload Deep Packet Inspection using KMP for known signatures.
4. Automatic response using Linux firewall primitives.

## 3. High-Level Architecture

The repository has two coordinated tracks:

1. Algorithmic simulation and evaluation (Python).
2. Real-time defensive operations (Rust).

### 3.1 Simulation and Analytics Track (Python)

Core files:

1. `src/stream.py`
2. `src/detector.py`
3. `src/pipeline.py`
4. `src/simulator.py`
5. `src/evaluate.py`
6. `src/benchmark.py`

Purpose:

1. Generate synthetic traffic with attack overlays.
2. Compare approximate vs exact detection quality.
3. Export metrics for precision, recall, F1, MAE, delay, and false alerts.

### 3.2 Real-Time Defense Track (Rust)

Core files:

1. `rust_rt_defense/src/detector.rs`
2. `rust_rt_defense/src/kmp.rs`
3. `rust_rt_defense/src/mitigator.rs`
4. `rust_rt_defense/src/bin/defender.rs`
5. `rust_rt_defense/src/bin/traffic_simulator.rs`

Purpose:

1. Capture traffic (when live-capture feature is enabled).
2. Detect scan/flood anomalies and payload signatures.
3. Trigger active mitigation using ipset and iptables.
4. Scale load distribution under stress.

### 3.3 Web Dashboard (Flask)

UI files:

1. `src/web_ui.py`
2. `templates/web_ui.html`

Purpose:

1. Replace Streamlit with a network-accessible Flask UI.
2. Run simulation and visualize outputs.
3. Control Rust defender processes.
4. View forensic JSONL telemetry.

## 4. Algorithms and DAA Focus

## 4.1 Count-Min Sketch Concept

Used in simulation/evaluation path for approximate frequency counting:

1. Space complexity is bounded by sketch dimensions: $O(w \times d)$.
2. Update/query complexity is $O(d)$ per event.
3. Uses conservative minimum across hash rows to reduce overestimation noise.

## 4.2 Sliding Window + EWMA Z-Score

Rust detector uses bounded rolling counters and adaptive baseline:

1. Sliding windows keep only recent traffic bins.
2. EWMA updates mean and variance over time.
3. Z-score:

$$
Z = \frac{x - \mu}{\sigma}
$$

4. Freeze-on-alert avoids baseline drift during active attacks.

## 4.3 KMP Deep Packet Inspection

Implemented in `rust_rt_defense/src/kmp.rs`.

1. `compute_lps(pattern)` precomputes LPS in $O(M)$.
2. `kmp_search(text, pattern, lps)` scans payload in $O(N)$.
3. Per-signature matching is linear in scanned payload size.
4. Payload scan cap (`dpi_max_bytes`, default 1024) bounds runtime per packet.

Why it matters in viva:

1. Demonstrates non-naive string matching with predictable complexity.
2. Shows how payload DPI can be done with predictable complexity.

## 5. Detection Logic

## 5.1 Port Scan Detection

Condition:

1. Unique destination ports per source over 10-second window exceed threshold (default 30).

Finding:

1. `PORT_SCAN` with high severity.

## 5.2 Flood Detection

Conditions:

1. PPS exceeds configured threshold.
2. SYN-PPS exceeds configured threshold.
3. BPS exceeds configured threshold.
4. Or adaptive Z-score thresholds are crossed.

Finding:

1. `TRAFFIC_FLOOD` with critical severity.

## 5.3 DPI Signature Detection

Condition:

1. Payload contains configured signature using KMP.

Finding:

1. `DPI_SIGNATURE_MATCH` with critical severity.
2. This can trigger immediate mitigation.

## 6. Mitigation Strategy

Implemented in `rust_rt_defense/src/mitigator.rs`.

## 6.1 Blocking

1. Create or reuse ipset blocklist.
2. Ensure INPUT chain drops traffic from blocklist.
3. Add source IP with timeout (default 600s).
4. Respect allowlist and suppress duplicate block writes.

## 6.2 Load Distribution

1. Create dedicated NAT chain.
2. Attach PREROUTING jump for target service port.
3. Use iptables statistic nth mode for DNAT distribution.
4. Auto-scale backend count by stress level.

## 7. Forensic Telemetry

1. Defender can write JSONL events (`--forensics-log`).
2. Event classes include INFO, ALERT, ACTION, ERROR.
3. Flask UI tail-reads forensic log for live monitoring.

## 8. Current Features Checklist

Implemented:

1. Bounded-memory sliding counters.
2. EWMA Z-score anomaly logic.
3. Port-scan and flood behavior detection.
4. KMP DPI signature matching.
5. Allowlist-aware mitigation.
6. Duplicate block suppression cache.
7. Active ipset/iptables mitigation.
8. Stress-based DNAT load distribution.
9. Flask network UI with process controls.
10. Local traffic simulator for lab demonstrations.

## 9. Setup and Run

## 9.1 Python Environment

From workspace root (or by full path):

1. Activate venv:

```powershell
& "D:\Learning\research\obsidinas\My_Stuff\Startup_Ideas\CVIP\.venv\Scripts\Activate.ps1"
```

2. Install dependencies:

```powershell
python -m pip install -r requirements.txt
```

## 9.2 Build Rust Defender

```powershell
cargo build --release --manifest-path rust_rt_defense/Cargo.toml
```

Live packet capture build (Linux recommended):

```bash
cargo build --release --features live-capture --manifest-path rust_rt_defense/Cargo.toml
```

## 9.3 Run Flask UI (Network URL Enabled)

```powershell
python src/web_ui.py --host 0.0.0.0 --port 8511
```

This prints both localhost and LAN URL.

## 9.4 Run Rust Defender Directly

```bash
./rust_rt_defense/target/release/defender --iface eth0 --bpf tcp --dpi-enabled true --dpi-max-bytes 1024 --signatures "Nmap Scripting Engine,User-Agent: LOIC,LOIC_TANGO_DOWN"
```

## 9.5 Run Traffic Simulator

```bash
./rust_rt_defense/target/release/traffic_simulator --mode mixed --target-ip 127.0.0.1 --target-port 80 --scan-port-count 120 --flood-pps 300 --flood-seconds 10 --authorized-lab-only
```

## 10. Operational Guidance

## 10.1 Which IP to Scan (Authorized Lab Only)

1. If scanning from another machine in same LAN, target defender host LAN IP.
2. If local-only test, use loopback (127.0.0.1) for basic checks.
3. Ensure defender interface matches incoming traffic path.

Example Nmap (authorized testing only):

```bash
nmap -sS -p 1-1000 <defender_host_ip>
```

## 10.2 Why You Saw POST /api/traffic/start 409 Earlier

Cause:

1. Start button was clicked while simulator already running.

Current behavior:

1. Start endpoints are idempotent and return already-running message instead of hard conflict handling in UI.

## 11. Limitations

1. DPI signature matching is plaintext payload based.
2. TLS-encrypted content is not directly inspectable without termination/decryption architecture.
3. Without full TCP stream reassembly, split signatures across packets can be missed.
4. Live-capture feature behavior differs across OS and packet driver availability.

## 12. Suggested Future Upgrades

1. Aho-Corasick for many-signature DPI scale-out.
2. TCP stream reassembly for fragmented payload detection.
3. Policy engine with staged response (log, rate-limit, block, quarantine).
4. eBPF/XDP acceleration for higher packet rates.
5. Reputation + threat intelligence correlation.
6. Prometheus/Grafana metrics export.

## 13. Expanded Faculty Viva Questions (with Answer Direction)

### Q1. Why did you choose bounded-memory algorithms for this project?
Use-case has unbounded streams and high cardinality; bounded memory prevents failure under flood conditions.

### Q2. What is the core trade-off in Count-Min Sketch?
Small estimation error in exchange for fixed memory and fast updates.

### Q3. Why not just use a HashMap for exact counts?
Exact map can grow without bound with spoofed/high-cardinality traffic and degrade under pressure.

### Q4. Explain the meaning of EWMA alpha.
Alpha controls adaptation speed; high alpha reacts quickly, low alpha is smoother.

### Q5. Why use Z-score instead of static thresholds alone?
Z-score adapts to baseline changes and identifies relative anomalies.

### Q6. What is freeze-on-alert and why important?
Prevents attack traffic from poisoning baseline statistics during active incident windows.

### Q7. How do you detect port scan specifically?
By counting unique destination ports per source in a fixed sliding window.

### Q8. Why use a 10-second window for scan detection?
Balances responsiveness and stability; short enough for quick detection, long enough to avoid noise.

### Q9. What metrics define flood detection in your design?
PPS, SYN-PPS, BPS and adaptive z-score checks.

### Q10. What is KMP and where is it used here?
KMP is linear-time pattern matching used for payload signature detection in DPI path.

### Q11. Why KMP over naive matching in a real-time system?
Naive can degrade badly; KMP gives predictable linear scan behavior.

### Q12. What is the LPS array and how does it help?
LPS stores longest proper prefix/suffix info to skip redundant comparisons after mismatches.

### Q13. Complexity of KMP preprocessing and search?
Preprocessing $O(M)$ and search $O(N)$ for one pattern.

### Q14. Why cap DPI scan bytes per packet?
Bounds per-packet computation and keeps latency predictable under high throughput.

### Q15. How does mitigation happen in kernel space?
Source IPs are added to ipset; iptables drops packets before user-space processing path.

### Q16. Why use ipset with iptables instead of only iptables rules?
ipset scales better for large blocklists and keeps rule management efficient.

### Q17. How does load distribution work here?
iptables NAT PREROUTING sends traffic to a dedicated chain with statistic nth DNAT rules.

### Q18. How is stress level used operationally?
Higher stress increases backend pool participation and defensive intensity.

### Q19. How do you avoid repeatedly re-blocking same source?
In-memory block-until cache suppresses duplicate add operations during timeout window.

### Q20. Why add an allowlist?
To protect trusted infrastructure and avoid collateral mitigation.

### Q21. What logs do you keep for post-incident analysis?
JSONL forensic events with timestamp, level, message, and extra details.

### Q22. What can cause false positives in this system?
Bursty legitimate traffic, unusual load tests, or benign payloads matching weak signatures.

### Q23. How do you reduce false positives?
Tune thresholds, add cooldowns, use allowlists, and strengthen signatures.

### Q24. What happens with encrypted HTTPS payloads?
Signature DPI cannot inspect encrypted body without decryption architecture.

### Q25. How would you improve DPI for many signatures?
Switch to Aho-Corasick or multi-pattern automata for better aggregate throughput.

### Q26. How did you validate correctness of KMP?
Unit tests for LPS and positive/negative search cases in Rust test suite.

### Q27. What is your deployment recommendation?
Linux host with proper packet capture support and authorized network scope.

### Q28. Why include both simulation and real-time tracks?
Simulation provides measurable algorithmic benchmarking; real-time track validates operational defense.

### Q29. What core algorithms are used and why?
Count-Min style bounded counting, sliding windows with EWMA/Z-score, and KMP matching are used to keep detection fast, memory-bounded, and explainable.

### Q30. If faculty asks one-line summary, what is your pitch?
This project combines bounded-memory anomaly detection and linear-time payload matching to deliver practical, real-time, algorithm-driven cyber defense.

## 14. Ethics and Safety

1. Use only on owned or explicitly authorized systems.
2. Do not run scans or mitigation experiments on public or third-party networks.
3. Keep attack simulation in controlled lab environments.
