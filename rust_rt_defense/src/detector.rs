use crate::kmp::KmpMatcher;
use serde::Serialize;
use std::collections::{HashMap, HashSet};

#[derive(Debug, Clone)]
pub struct PacketEvent {
    pub ts_sec: i64,
    pub src_ip: String,
    pub dst_ip: String,
    pub dst_port: u16,
    pub length: u32,
    pub is_syn: bool,
    pub payload: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct DetectorConfig {
    pub window_sec: usize,
    pub alert_cooldown_sec: i64,
    pub scan_unique_ports_threshold: usize,
    pub flood_pps_threshold: f64,
    pub syn_pps_threshold: f64,
    pub bytes_per_sec_threshold: f64,
    pub alpha: f64,
    pub z_threshold: f64,
    pub freeze_on_alert: bool,
    pub max_sources: usize,
    pub max_ports_per_second: usize,
    pub dpi_enabled: bool,
    pub dpi_max_bytes: usize,
    pub signatures: Vec<String>,
}

impl Default for DetectorConfig {
    fn default() -> Self {
        Self {
            window_sec: 10,
            alert_cooldown_sec: 12,
            scan_unique_ports_threshold: 30,
            flood_pps_threshold: 120.0,
            syn_pps_threshold: 80.0,
            bytes_per_sec_threshold: 180_000.0,
            alpha: 0.2,
            z_threshold: 3.0,
            freeze_on_alert: true,
            max_sources: 4096,
            max_ports_per_second: 128,
            dpi_enabled: true,
            dpi_max_bytes: 1024,
            signatures: vec![
                "Nmap Scripting Engine".to_string(),
                "User-Agent: LOIC".to_string(),
                "LOIC_TANGO_DOWN".to_string(),
            ],
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct EwmaState {
    mean: f64,
    var: f64,
}

impl Default for EwmaState {
    fn default() -> Self {
        Self { mean: 0.0, var: 1.0 }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct DetectionFinding {
    pub finding_type: String,
    pub src_ip: String,
    pub dst_ip: String,
    pub severity: String,
    pub details: HashMap<String, String>,
}

#[derive(Debug)]
struct RollingCounter {
    window_sec: usize,
    stamps: Vec<i64>,
    bins: Vec<u64>,
    sum: u64,
}

impl RollingCounter {
    fn new(window_sec: usize) -> Self {
        Self {
            window_sec,
            stamps: vec![i64::MIN; window_sec],
            bins: vec![0_u64; window_sec],
            sum: 0,
        }
    }

    fn expire_stale(&mut self, now_sec: i64) {
        for idx in 0..self.window_sec {
            if self.stamps[idx] != i64::MIN && now_sec - self.stamps[idx] >= self.window_sec as i64 {
                self.sum = self.sum.saturating_sub(self.bins[idx]);
                self.bins[idx] = 0;
                self.stamps[idx] = i64::MIN;
            }
        }
    }

    fn add(&mut self, now_sec: i64, value: u64) {
        self.expire_stale(now_sec);
        let idx = (now_sec.rem_euclid(self.window_sec as i64)) as usize;

        if self.stamps[idx] != now_sec {
            if self.stamps[idx] != i64::MIN {
                self.sum = self.sum.saturating_sub(self.bins[idx]);
            }
            self.stamps[idx] = now_sec;
            self.bins[idx] = 0;
        }

        self.bins[idx] = self.bins[idx].saturating_add(value);
        self.sum = self.sum.saturating_add(value);
    }

    fn rate(&mut self, now_sec: i64) -> f64 {
        self.expire_stale(now_sec);
        self.sum as f64 / self.window_sec.max(1) as f64
    }
}

#[derive(Debug)]
struct RollingPortCounter {
    window_sec: usize,
    max_ports_per_second: usize,
    stamps: Vec<i64>,
    bins: Vec<HashSet<u16>>,
}

impl RollingPortCounter {
    fn new(window_sec: usize, max_ports_per_second: usize) -> Self {
        Self {
            window_sec,
            max_ports_per_second,
            stamps: vec![i64::MIN; window_sec],
            bins: (0..window_sec).map(|_| HashSet::new()).collect(),
        }
    }

    fn expire_stale(&mut self, now_sec: i64) {
        for idx in 0..self.window_sec {
            if self.stamps[idx] != i64::MIN && now_sec - self.stamps[idx] >= self.window_sec as i64 {
                self.stamps[idx] = i64::MIN;
                self.bins[idx].clear();
            }
        }
    }

    fn add(&mut self, now_sec: i64, port: u16) {
        self.expire_stale(now_sec);
        let idx = (now_sec.rem_euclid(self.window_sec as i64)) as usize;

        if self.stamps[idx] != now_sec {
            self.stamps[idx] = now_sec;
            self.bins[idx].clear();
        }

        if self.bins[idx].len() < self.max_ports_per_second {
            self.bins[idx].insert(port);
        }
    }

    fn unique_count(&mut self, now_sec: i64, early_stop_at: usize) -> usize {
        self.expire_stale(now_sec);
        let mut unioned = HashSet::<u16>::new();
        for idx in 0..self.window_sec {
            if self.stamps[idx] != i64::MIN && now_sec - self.stamps[idx] < self.window_sec as i64 {
                unioned.extend(&self.bins[idx]);
                if unioned.len() >= early_stop_at {
                    return unioned.len();
                }
            }
        }
        unioned.len()
    }
}

#[derive(Debug)]
struct SourceState {
    packets: RollingCounter,
    syn_packets: RollingCounter,
    bytes_seen: RollingCounter,
    ports_seen: RollingPortCounter,
    ewma_pps: EwmaState,
    ewma_syn_pps: EwmaState,
    ewma_bps: EwmaState,
}

impl SourceState {
    fn new(cfg: &DetectorConfig) -> Self {
        Self {
            packets: RollingCounter::new(cfg.window_sec),
            syn_packets: RollingCounter::new(cfg.window_sec),
            bytes_seen: RollingCounter::new(cfg.window_sec),
            ports_seen: RollingPortCounter::new(cfg.window_sec, cfg.max_ports_per_second),
            ewma_pps: EwmaState::default(),
            ewma_syn_pps: EwmaState::default(),
            ewma_bps: EwmaState::default(),
        }
    }
}

pub struct RealTimeDetector {
    cfg: DetectorConfig,
    dpi_matcher: KmpMatcher,
    by_src: HashMap<String, SourceState>,
    last_seen: HashMap<String, i64>,
    last_alert: HashMap<(String, String), i64>,
    global_packets: RollingCounter,
    global_ewma_pps: EwmaState,
}

impl RealTimeDetector {
    pub fn new(cfg: DetectorConfig) -> Self {
        let dpi_matcher = KmpMatcher::new(&cfg.signatures);
        Self {
            global_packets: RollingCounter::new(cfg.window_sec),
            global_ewma_pps: EwmaState::default(),
            cfg,
            dpi_matcher,
            by_src: HashMap::new(),
            last_seen: HashMap::new(),
            last_alert: HashMap::new(),
        }
    }

    fn zscore(cfg: &DetectorConfig, stat: &mut EwmaState, x_t: f64, can_freeze: bool) -> f64 {
        let std = stat.var.max(1e-9).sqrt();
        let z = if std > 0.0 { (x_t - stat.mean) / std } else { 0.0 };

        let is_alert = z >= cfg.z_threshold;
        if !(cfg.freeze_on_alert && can_freeze && is_alert) {
            let prev_mean = stat.mean;
            stat.mean = cfg.alpha * x_t + (1.0 - cfg.alpha) * stat.mean;
            let diff = x_t - prev_mean;
            stat.var = cfg.alpha * (diff * diff) + (1.0 - cfg.alpha) * stat.var;
        }
        z
    }

    fn evict_if_needed(&mut self, now_sec: i64) {
        if self.by_src.len() < self.cfg.max_sources {
            return;
        }

        let stale_before = now_sec - (3 * self.cfg.window_sec as i64);
        let stale: Vec<String> = self
            .last_seen
            .iter()
            .filter_map(|(ip, seen)| if *seen < stale_before { Some(ip.clone()) } else { None })
            .collect();

        for ip in stale {
            self.by_src.remove(&ip);
            self.last_seen.remove(&ip);
        }

        if self.by_src.len() < self.cfg.max_sources {
            return;
        }

        let mut oldest: Vec<(String, i64)> = self.last_seen.iter().map(|(ip, seen)| (ip.clone(), *seen)).collect();
        oldest.sort_by_key(|(_, seen)| *seen);

        let overflow = self.by_src.len().saturating_sub(self.cfg.max_sources).saturating_add(1);
        for (ip, _) in oldest.into_iter().take(overflow) {
            self.by_src.remove(&ip);
            self.last_seen.remove(&ip);
        }
    }

    fn cooldown_ok(&mut self, src_ip: &str, finding_type: &str, now_sec: i64) -> bool {
        let key = (src_ip.to_string(), finding_type.to_string());
        let prev = self.last_alert.get(&key).copied().unwrap_or(0);
        if now_sec - prev >= self.cfg.alert_cooldown_sec {
            self.last_alert.insert(key, now_sec);
            return true;
        }
        false
    }

    fn global_stress_level(&mut self, now_sec: i64) -> i32 {
        let global_pps = self.global_packets.rate(now_sec);
        let global_z = Self::zscore(&self.cfg, &mut self.global_ewma_pps, global_pps, false);

        if global_pps >= (self.cfg.flood_pps_threshold * 2.0) || global_z >= (self.cfg.z_threshold + 2.0) {
            return 3;
        }
        if global_pps >= (self.cfg.flood_pps_threshold * 1.5) || global_z >= (self.cfg.z_threshold + 1.0) {
            return 2;
        }
        if global_pps >= (self.cfg.flood_pps_threshold * 1.2) || global_z >= self.cfg.z_threshold {
            return 1;
        }
        0
    }

    pub fn observe(&mut self, event: PacketEvent) -> (Vec<DetectionFinding>, i32) {
        self.evict_if_needed(event.ts_sec);

        if !self.by_src.contains_key(&event.src_ip) {
            self.by_src.insert(event.src_ip.clone(), SourceState::new(&self.cfg));
        }

        self.last_seen.insert(event.src_ip.clone(), event.ts_sec);

        self.global_packets.add(event.ts_sec, 1);

        if self.cfg.dpi_enabled && !event.payload.is_empty() {
            let scan_limit = event.payload.len().min(self.cfg.dpi_max_bytes);
            if let Some(signature) = self.dpi_matcher.find_match(&event.payload[..scan_limit]) {
                if self.cooldown_ok(&event.src_ip, "DPI_SIGNATURE_MATCH", event.ts_sec) {
                    let mut details = HashMap::new();
                    details.insert("signature".to_string(), signature);
                    details.insert("payload_len".to_string(), event.payload.len().to_string());
                    details.insert("scanned_bytes".to_string(), scan_limit.to_string());
                    details.insert("signature_count".to_string(), self.dpi_matcher.len().to_string());

                    let finding = DetectionFinding {
                        finding_type: "DPI_SIGNATURE_MATCH".to_string(),
                        src_ip: event.src_ip.clone(),
                        dst_ip: event.dst_ip.clone(),
                        severity: "critical".to_string(),
                        details,
                    };
                    return (vec![finding], self.global_stress_level(event.ts_sec));
                }
            }
        }

        let state = self.by_src.get_mut(&event.src_ip).expect("source state must exist");

        state.packets.add(event.ts_sec, 1);
        state.bytes_seen.add(event.ts_sec, event.length as u64);
        state.ports_seen.add(event.ts_sec, event.dst_port);
        if event.is_syn {
            state.syn_packets.add(event.ts_sec, 1);
        }

        let pps = state.packets.rate(event.ts_sec);
        let syn_pps = state.syn_packets.rate(event.ts_sec);
        let bps = state.bytes_seen.rate(event.ts_sec);
        let unique_ports = state.ports_seen.unique_count(event.ts_sec, self.cfg.scan_unique_ports_threshold + 1);

        let z_pps = Self::zscore(&self.cfg, &mut state.ewma_pps, pps, true);
        let z_syn = Self::zscore(&self.cfg, &mut state.ewma_syn_pps, syn_pps, true);
        let z_bps = Self::zscore(&self.cfg, &mut state.ewma_bps, bps, true);

        let mut findings = Vec::<DetectionFinding>::new();

        if unique_ports > self.cfg.scan_unique_ports_threshold && self.cooldown_ok(&event.src_ip, "PORT_SCAN", event.ts_sec) {
            let mut details = HashMap::new();
            details.insert("unique_ports_10s".to_string(), unique_ports.to_string());
            details.insert("threshold".to_string(), self.cfg.scan_unique_ports_threshold.to_string());

            findings.push(DetectionFinding {
                finding_type: "PORT_SCAN".to_string(),
                src_ip: event.src_ip.clone(),
                dst_ip: event.dst_ip.clone(),
                severity: "high".to_string(),
                details,
            });
        }

        let flood_threshold_hit = pps >= self.cfg.flood_pps_threshold
            || syn_pps >= self.cfg.syn_pps_threshold
            || bps >= self.cfg.bytes_per_sec_threshold;
        let flood_z_hit = z_pps >= self.cfg.z_threshold || z_syn >= self.cfg.z_threshold || z_bps >= self.cfg.z_threshold;

        if (flood_threshold_hit || flood_z_hit) && self.cooldown_ok(&event.src_ip, "TRAFFIC_FLOOD", event.ts_sec) {
            let mut details = HashMap::new();
            details.insert("pps".to_string(), format!("{pps:.2}"));
            details.insert("syn_pps".to_string(), format!("{syn_pps:.2}"));
            details.insert("bps".to_string(), format!("{}", bps as i64));
            details.insert("z_pps".to_string(), format!("{z_pps:.2}"));
            details.insert("z_syn".to_string(), format!("{z_syn:.2}"));
            details.insert("z_bps".to_string(), format!("{z_bps:.2}"));

            findings.push(DetectionFinding {
                finding_type: "TRAFFIC_FLOOD".to_string(),
                src_ip: event.src_ip,
                dst_ip: event.dst_ip,
                severity: "critical".to_string(),
                details,
            });
        }

        (findings, self.global_stress_level(event.ts_sec))
    }
}
