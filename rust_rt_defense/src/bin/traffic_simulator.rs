use clap::Parser;
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::str::FromStr;
use std::thread;
use std::time::{Duration, Instant};

#[derive(Parser, Debug)]
#[command(name = "traffic_simulator", about = "Authorized-lab scan/flood simulator in Rust")]
struct Args {
    #[arg(long, default_value = "mixed")]
    mode: String,
    #[arg(long, default_value = "127.0.0.1")]
    target_ip: String,
    #[arg(long, default_value_t = 80)]
    target_port: u16,

    #[arg(long, default_value_t = 1)]
    scan_start_port: u16,
    #[arg(long, default_value_t = 100)]
    scan_port_count: u16,
    #[arg(long, default_value_t = 8.0)]
    scan_delay_ms: f64,

    #[arg(long, default_value_t = 300)]
    flood_pps: u32,
    #[arg(long, default_value_t = 10)]
    flood_seconds: u64,

    #[arg(long, default_value_t = false)]
    allow_public_target: bool,
    #[arg(long, default_value_t = false)]
    authorized_lab_only: bool,
}

fn is_private_or_loopback(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_private() || v4.is_loopback(),
        IpAddr::V6(v6) => v6.is_loopback() || v6.is_unique_local(),
    }
}

fn scan(target_ip: IpAddr, start_port: u16, port_count: u16, delay_ms: f64) {
    let end_port = start_port.saturating_add(port_count);
    println!(
        "[SIM] scan start dst={} ports={}-{} delay_ms={}",
        target_ip,
        start_port,
        end_port.saturating_sub(1),
        delay_ms
    );

    let sleep_dur = if delay_ms > 0.0 {
        Duration::from_micros((delay_ms * 1000.0) as u64)
    } else {
        Duration::from_micros(0)
    };

    for port in start_port..end_port {
        let addr = SocketAddr::new(target_ip, port);
        let _ = TcpStream::connect_timeout(&addr, Duration::from_millis(40));
        if sleep_dur > Duration::from_micros(0) {
            thread::sleep(sleep_dur);
        }
    }

    println!("[SIM] scan complete");
}

fn flood(target_ip: IpAddr, target_port: u16, pps: u32, seconds: u64) {
    let pps = pps.max(1);
    let seconds = seconds.max(1);
    println!(
        "[SIM] flood start dst={}:{} pps={} duration={}s",
        target_ip, target_port, pps, seconds
    );

    let deadline = Instant::now() + Duration::from_secs(seconds);
    let mut sent_total: u64 = 0;

    while Instant::now() < deadline {
        let tick_start = Instant::now();
        for _ in 0..pps {
            let addr = SocketAddr::new(target_ip, target_port);
            let _ = TcpStream::connect_timeout(&addr, Duration::from_millis(20));
            sent_total += 1;
        }

        let elapsed = tick_start.elapsed();
        if elapsed < Duration::from_secs(1) {
            thread::sleep(Duration::from_secs(1) - elapsed);
        }
    }

    println!("[SIM] flood complete attempted_connections={sent_total}");
}

fn main() {
    let args = Args::parse();

    if !args.authorized_lab_only {
        eprintln!("Refusing to run without --authorized-lab-only safety acknowledgement");
        std::process::exit(2);
    }

    let target_ip = match IpAddr::from_str(&args.target_ip) {
        Ok(ip) => ip,
        Err(_) => {
            eprintln!("Invalid --target-ip value");
            std::process::exit(2);
        }
    };

    if !args.allow_public_target && !is_private_or_loopback(target_ip) {
        eprintln!(
            "Refusing to target non-private IP without --allow-public-target. Use only in authorized environments."
        );
        std::process::exit(2);
    }

    println!("[SIM] authorized lab mode enabled");

    match args.mode.as_str() {
        "scan" => scan(target_ip, args.scan_start_port, args.scan_port_count, args.scan_delay_ms),
        "flood" => flood(target_ip, args.target_port, args.flood_pps, args.flood_seconds),
        "mixed" => {
            scan(target_ip, args.scan_start_port, args.scan_port_count, args.scan_delay_ms);
            flood(target_ip, args.target_port, args.flood_pps, args.flood_seconds);
        }
        _ => {
            eprintln!("--mode must be one of: scan, flood, mixed");
            std::process::exit(2);
        }
    }
}
