use clap::Parser;
use rust_rt_defense::detector::{DetectorConfig, RealTimeDetector};
use rust_rt_defense::mitigator::{LinuxMitigator, MitigatorConfig};
use serde::Serialize;
use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{BufWriter, Write};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[cfg(feature = "live-capture")]
use rust_rt_defense::detector::{DetectionFinding, PacketEvent};

#[derive(Parser, Debug)]
#[command(name = "defender", about = "Real-time scan/flood detector and mitigator in Rust")]
struct Args {
    #[arg(long, default_value = "eth0")]
    iface: String,
    #[arg(long, default_value = "tcp")]
    bpf: String,
    #[arg(long, default_value_t = 0)]
    max_packets: usize,

    #[arg(long, default_value_t = 10)]
    window_sec: usize,
    #[arg(long, default_value_t = 30)]
    scan_unique_ports_threshold: usize,
    #[arg(long, default_value_t = 120.0)]
    flood_pps_threshold: f64,
    #[arg(long, default_value_t = 80.0)]
    syn_pps_threshold: f64,
    #[arg(long, default_value_t = 180000.0)]
    bytes_per_sec_threshold: f64,
    #[arg(long, default_value_t = 0.2)]
    alpha: f64,
    #[arg(long, default_value_t = 3.0)]
    z_threshold: f64,
    #[arg(long, default_value_t = 12)]
    alert_cooldown_sec: i64,

    #[arg(long, default_value_t = false)]
    apply_mitigation: bool,
    #[arg(long, default_value_t = true)]
    use_sudo: bool,
    #[arg(long, default_value_t = 600)]
    mitigation_timeout_sec: u32,

    #[arg(long, default_value_t = 80)]
    service_port: u16,
    #[arg(long, default_value = "10.10.0.11,10.10.0.12,10.10.0.13")]
    backend_pool: String,
    #[arg(long, default_value_t = 1)]
    stress_trigger_level: i32,
    #[arg(long, default_value_t = 20)]
    stress_cooldown_sec: u64,

    #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
    dpi_enabled: bool,
    #[arg(long, default_value_t = 1024)]
    dpi_max_bytes: usize,
    #[arg(long, default_value = "Nmap Scripting Engine,User-Agent: LOIC,LOIC_TANGO_DOWN")]
    signatures: String,
    #[arg(long)]
    signatures_file: Option<String>,

    #[arg(long, default_value = "127.0.0.1")]
    allowlist: String,

    #[arg(long)]
    forensics_log: Option<String>,

    #[arg(long, default_value_t = false)]
    json_logs: bool,
}

#[derive(Serialize)]
struct LogPayload {
    level: String,
    message: String,
    ts: f64,
    #[serde(flatten)]
    extra: HashMap<String, String>,
}

fn now_unix_f64() -> f64 {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_else(|_| Duration::from_secs(0));
    now.as_secs() as f64 + (now.subsec_micros() as f64 / 1_000_000.0)
}

#[cfg(feature = "live-capture")]
fn now_unix_i64() -> i64 {
    now_unix_f64() as i64
}

fn log_line(json_logs: bool, level: &str, message: &str, extra: HashMap<String, String>) {
    if json_logs {
        let payload = LogPayload {
            level: level.to_string(),
            message: message.to_string(),
            ts: now_unix_f64(),
            extra,
        };
        if let Ok(line) = serde_json::to_string(&payload) {
            println!("{line}");
        }
    } else if extra.is_empty() {
        println!("[{level}] {message}");
    } else {
        println!("[{level}] {message} {:?}", extra);
    }
}

#[cfg(feature = "live-capture")]
fn finding_log(finding: &DetectionFinding) -> HashMap<String, String> {
    let mut data = HashMap::new();
    data.insert("src_ip".to_string(), finding.src_ip.clone());
    data.insert("dst_ip".to_string(), finding.dst_ip.clone());
    data.insert("severity".to_string(), finding.severity.clone());
    for (k, v) in &finding.details {
        data.insert(k.clone(), v.clone());
    }
    data
}

fn parse_backend_pool(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(|x| x.trim().to_string())
        .filter(|x| !x.is_empty())
        .collect()
}

fn parse_allowlist(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(|x| x.trim().to_string())
        .filter(|x| !x.is_empty())
        .collect()
}

fn load_signatures(csv: &str, signatures_file: &Option<String>) -> Result<Vec<String>, String> {
    let mut signatures = Vec::<String>::new();

    for part in csv.split(',') {
        let s = part.trim();
        if !s.is_empty() && !signatures.iter().any(|v| v == s) {
            signatures.push(s.to_string());
        }
    }

    if let Some(path) = signatures_file {
        let content = fs::read_to_string(path)
            .map_err(|e| format!("failed to read signatures file '{}': {e}", path))?;
        for line in content.lines() {
            let candidate = line.trim();
            if candidate.is_empty() || candidate.starts_with('#') {
                continue;
            }
            if !signatures.iter().any(|v| v == candidate) {
                signatures.push(candidate.to_string());
            }
        }
    }

    if signatures.is_empty() {
        return Err("no signatures provided; set --signatures or --signatures-file".to_string());
    }

    Ok(signatures)
}

fn open_forensics_writer(path: &Option<String>) -> Result<Option<BufWriter<File>>, String> {
    let Some(p) = path else {
        return Ok(None);
    };

    let file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(p)
        .map_err(|e| format!("failed to open forensics log '{}': {e}", p))?;
    Ok(Some(BufWriter::new(file)))
}

fn write_forensics(
    forensics: &mut Option<BufWriter<File>>,
    level: &str,
    message: &str,
    extra: &HashMap<String, String>,
) {
    if let Some(writer) = forensics.as_mut() {
        let payload = serde_json::json!({
            "ts": now_unix_f64(),
            "level": level,
            "message": message,
            "extra": extra,
        });
        let _ = writeln!(writer, "{}", payload);
        let _ = writer.flush();
    }
}

fn emit_log(
    json_logs: bool,
    forensics: &mut Option<BufWriter<File>>,
    level: &str,
    message: &str,
    extra: HashMap<String, String>,
) {
    log_line(json_logs, level, message, extra.clone());
    write_forensics(forensics, level, message, &extra);
}

#[cfg(feature = "live-capture")]
fn parse_ipv4_tcp_udp(pkt: &[u8], ts_sec: i64) -> Option<PacketEvent> {
    if pkt.len() < 14 {
        return None;
    }

    let ethertype = u16::from_be_bytes([pkt[12], pkt[13]]);
    if ethertype != 0x0800 {
        return None;
    }

    let ip_start = 14usize;
    if pkt.len() < ip_start + 20 {
        return None;
    }

    let ihl = ((pkt[ip_start] & 0x0F) as usize) * 4;
    if ihl < 20 || pkt.len() < ip_start + ihl {
        return None;
    }

    let protocol = pkt[ip_start + 9];
    let src_ip = format!(
        "{}.{}.{}.{}",
        pkt[ip_start + 12],
        pkt[ip_start + 13],
        pkt[ip_start + 14],
        pkt[ip_start + 15]
    );
    let dst_ip = format!(
        "{}.{}.{}.{}",
        pkt[ip_start + 16],
        pkt[ip_start + 17],
        pkt[ip_start + 18],
        pkt[ip_start + 19]
    );

    let l4_start = ip_start + ihl;
    if pkt.len() < l4_start + 4 {
        return None;
    }

    let dst_port = u16::from_be_bytes([pkt[l4_start + 2], pkt[l4_start + 3]]);
    let payload_start: usize;

    let mut is_syn = false;
    if protocol == 6 {
        if pkt.len() < l4_start + 20 {
            return None;
        }
        let data_offset = ((pkt[l4_start + 12] >> 4) as usize) * 4;
        if data_offset < 20 || pkt.len() < l4_start + data_offset {
            return None;
        }
        let flags = pkt[l4_start + 13];
        let syn = (flags & 0x02) != 0;
        let ack = (flags & 0x10) != 0;
        is_syn = syn && !ack;
        payload_start = l4_start + data_offset;
    } else if protocol == 17 {
        if pkt.len() < l4_start + 8 {
            return None;
        }
        payload_start = l4_start + 8;
    } else {
        return None;
    }

    let payload = if payload_start < pkt.len() {
        pkt[payload_start..].to_vec()
    } else {
        Vec::new()
    };

    Some(PacketEvent {
        ts_sec,
        src_ip,
        dst_ip,
        dst_port,
        length: pkt.len() as u32,
        is_syn,
        payload,
    })
}

#[cfg(feature = "live-capture")]
fn run_live(
    args: &Args,
    detector: &mut RealTimeDetector,
    mitigator: &mut LinuxMitigator,
    forensics: &mut Option<BufWriter<File>>,
) -> Result<(), String> {
    let mut cap = pcap::Capture::from_device(args.iface.as_str())
        .map_err(|e| format!("capture device error: {e}"))?
        .promisc(true)
        .immediate_mode(true)
        .open()
        .map_err(|e| format!("capture open error: {e}"))?;

    cap.filter(&args.bpf, true)
        .map_err(|e| format!("bpf filter error: {e}"))?;

    let mut processed: usize = 0;
    let mut last_stress_seen: i64 = 0;

    loop {
        match cap.next_packet() {
            Ok(packet) => {
                let ts_sec = packet.header.ts.tv_sec as i64;
                if let Some(event) = parse_ipv4_tcp_udp(packet.data, ts_sec) {
                    let (findings, stress_level) = detector.observe(event);

                    if stress_level >= args.stress_trigger_level {
                        let msg = mitigator.scale_load_distribution(stress_level);
                        let mut extra = HashMap::new();
                        extra.insert("stress_level".to_string(), stress_level.to_string());
                        emit_log(args.json_logs, forensics, "ACTION", &msg, extra);
                        last_stress_seen = now_unix_i64();
                    } else if (now_unix_i64() - last_stress_seen) > args.stress_cooldown_sec as i64 {
                        let msg = mitigator.disable_load_distribution();
                        if msg != "LOAD_DISTRIBUTION_ALREADY_OFF" {
                            emit_log(args.json_logs, forensics, "ACTION", &msg, HashMap::new());
                        }
                    }

                    for finding in findings {
                        emit_log(
                            args.json_logs,
                            forensics,
                            "ALERT",
                            &finding.finding_type,
                            finding_log(&finding),
                        );
                        let action = mitigator.block_ip_at(&finding.src_ip, &finding.finding_type, ts_sec);
                        emit_log(args.json_logs, forensics, "ACTION", &action, HashMap::new());
                    }

                    processed += 1;
                    if processed % 500 == 0 {
                        let mut extra = HashMap::new();
                        extra.insert("processed_packets".to_string(), processed.to_string());
                        emit_log(args.json_logs, forensics, "INFO", "Heartbeat", extra);
                    }

                    if args.max_packets > 0 && processed >= args.max_packets {
                        break;
                    }
                }
            }
            Err(_) => continue,
        }
    }

    Ok(())
}

#[cfg(not(feature = "live-capture"))]
fn run_live(
    _args: &Args,
    _detector: &mut RealTimeDetector,
    _mitigator: &mut LinuxMitigator,
    _forensics: &mut Option<BufWriter<File>>,
) -> Result<(), String> {
    Err("Binary built without live capture. Rebuild with: cargo build --release --features live-capture".to_string())
}

fn main() {
    let args = Args::parse();

    let signatures = match load_signatures(&args.signatures, &args.signatures_file) {
        Ok(s) => s,
        Err(err) => {
            eprintln!("{err}");
            std::process::exit(2);
        }
    };

    let mut forensics = match open_forensics_writer(&args.forensics_log) {
        Ok(writer) => writer,
        Err(err) => {
            eprintln!("{err}");
            std::process::exit(2);
        }
    };

    let cfg = DetectorConfig {
        window_sec: args.window_sec,
        alert_cooldown_sec: args.alert_cooldown_sec,
        scan_unique_ports_threshold: args.scan_unique_ports_threshold,
        flood_pps_threshold: args.flood_pps_threshold,
        syn_pps_threshold: args.syn_pps_threshold,
        bytes_per_sec_threshold: args.bytes_per_sec_threshold,
        alpha: args.alpha,
        z_threshold: args.z_threshold,
        freeze_on_alert: true,
        dpi_enabled: args.dpi_enabled,
        dpi_max_bytes: args.dpi_max_bytes,
        signatures: signatures.clone(),
        ..DetectorConfig::default()
    };

    let mut detector = RealTimeDetector::new(cfg);
    let mut mitigator = LinuxMitigator::new(MitigatorConfig {
        apply_changes: args.apply_mitigation,
        use_sudo: args.use_sudo,
        block_timeout_sec: args.mitigation_timeout_sec,
        service_port: args.service_port,
        backend_pool: parse_backend_pool(&args.backend_pool),
        allowlist: parse_allowlist(&args.allowlist),
        ..MitigatorConfig::default()
    });

    let mut extra = HashMap::new();
    extra.insert("iface".to_string(), args.iface.clone());
    extra.insert("bpf".to_string(), args.bpf.clone());
    extra.insert("apply_mitigation".to_string(), args.apply_mitigation.to_string());
    extra.insert("dpi_enabled".to_string(), args.dpi_enabled.to_string());
    extra.insert("dpi_max_bytes".to_string(), args.dpi_max_bytes.to_string());
    extra.insert("signature_count".to_string(), signatures.len().to_string());
    extra.insert("allowlist".to_string(), args.allowlist.clone());
    if let Some(path) = &args.forensics_log {
        extra.insert("forensics_log".to_string(), path.clone());
    }
    emit_log(args.json_logs, &mut forensics, "INFO", "Rust real-time defender started", extra);

    if let Err(err) = run_live(&args, &mut detector, &mut mitigator, &mut forensics) {
        emit_log(args.json_logs, &mut forensics, "ERROR", &err, HashMap::new());
        std::process::exit(1);
    }
}
