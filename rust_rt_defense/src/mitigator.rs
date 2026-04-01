use std::net::Ipv4Addr;
use std::process::Command;
use std::collections::HashMap;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone)]
pub struct MitigatorConfig {
    pub apply_changes: bool,
    pub use_sudo: bool,
    pub block_timeout_sec: u32,
    pub blocklist_name: String,
    pub enable_load_distribution: bool,
    pub lb_chain_name: String,
    pub service_port: u16,
    pub backend_pool: Vec<String>,
    pub allowlist: Vec<String>,
}

impl Default for MitigatorConfig {
    fn default() -> Self {
        Self {
            apply_changes: false,
            use_sudo: true,
            block_timeout_sec: 600,
            blocklist_name: "rt_blocklist".to_string(),
            enable_load_distribution: true,
            lb_chain_name: "RT_LOAD_BALANCER".to_string(),
            service_port: 80,
            backend_pool: Vec::new(),
            allowlist: Vec::new(),
        }
    }
}

pub struct LinuxMitigator {
    cfg: MitigatorConfig,
    bootstrapped_drop: bool,
    current_lb_backends: usize,
    blocked_until: HashMap<String, i64>,
}

impl LinuxMitigator {
    pub fn new(cfg: MitigatorConfig) -> Self {
        Self {
            cfg,
            bootstrapped_drop: false,
            current_lb_backends: 0,
            blocked_until: HashMap::new(),
        }
    }

    fn now_unix_i64() -> i64 {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_else(|_| Duration::from_secs(0));
        now.as_secs() as i64
    }

    fn with_sudo(&self, cmd: &[&str]) -> Vec<String> {
        let mut out = Vec::new();
        if self.cfg.use_sudo {
            out.push("sudo".to_string());
        }
        out.extend(cmd.iter().map(|x| x.to_string()));
        out
    }

    fn run(&self, cmd: &[&str]) -> i32 {
        let full = self.with_sudo(cmd);
        if !self.cfg.apply_changes {
            println!("DRY_RUN CMD: {}", full.join(" "));
            return 0;
        }

        let mut command = Command::new(&full[0]);
        command.args(&full[1..]);
        match command.output() {
            Ok(output) => output.status.code().unwrap_or(1),
            Err(_) => 1,
        }
    }

    fn is_valid_ipv4(value: &str) -> bool {
        value.parse::<Ipv4Addr>().is_ok()
    }

    fn is_allowlisted(&self, src_ip: &str) -> bool {
        self.cfg.allowlist.iter().any(|ip| ip == src_ip)
    }

    pub fn ensure_block_pipeline(&mut self) {
        if self.bootstrapped_drop {
            return;
        }

        self.run(&[
            "ipset",
            "create",
            &self.cfg.blocklist_name,
            "hash:ip",
            "timeout",
            &self.cfg.block_timeout_sec.to_string(),
            "-exist",
        ]);

        let check = self.run(&[
            "iptables",
            "-C",
            "INPUT",
            "-m",
            "set",
            "--match-set",
            &self.cfg.blocklist_name,
            "src",
            "-j",
            "DROP",
        ]);

        if check != 0 {
            self.run(&[
                "iptables",
                "-I",
                "INPUT",
                "-m",
                "set",
                "--match-set",
                &self.cfg.blocklist_name,
                "src",
                "-j",
                "DROP",
            ]);
        }

        self.bootstrapped_drop = true;
    }

    pub fn block_ip(&mut self, src_ip: &str, reason: &str) -> String {
        self.block_ip_at(src_ip, reason, Self::now_unix_i64())
    }

    pub fn block_ip_at(&mut self, src_ip: &str, reason: &str, now_sec: i64) -> String {
        if !Self::is_valid_ipv4(src_ip) {
            return format!("SKIP_INVALID_IP src={src_ip} reason={reason}");
        }

        if self.is_allowlisted(src_ip) {
            return format!("ALLOWLIST_SKIP src={src_ip} reason={reason}");
        }

        if let Some(until) = self.blocked_until.get(src_ip) {
            if now_sec < *until {
                let remaining = (*until - now_sec).max(0);
                return format!("ALREADY_BLOCKED src={src_ip} remaining={}s reason={reason}", remaining);
            }
        }

        self.ensure_block_pipeline();

        self.run(&[
            "ipset",
            "add",
            &self.cfg.blocklist_name,
            src_ip,
            "timeout",
            &self.cfg.block_timeout_sec.to_string(),
            "-exist",
        ]);

        self.blocked_until
            .insert(src_ip.to_string(), now_sec + self.cfg.block_timeout_sec as i64);

        format!(
            "BLOCKED src={src_ip} timeout={}s reason={reason}",
            self.cfg.block_timeout_sec
        )
    }

    fn ensure_lb_chain(&self) {
        self.run(&["iptables", "-t", "nat", "-N", &self.cfg.lb_chain_name]);

        let check = self.run(&[
            "iptables",
            "-t",
            "nat",
            "-C",
            "PREROUTING",
            "-p",
            "tcp",
            "--dport",
            &self.cfg.service_port.to_string(),
            "-j",
            &self.cfg.lb_chain_name,
        ]);

        if check != 0 {
            self.run(&[
                "iptables",
                "-t",
                "nat",
                "-A",
                "PREROUTING",
                "-p",
                "tcp",
                "--dport",
                &self.cfg.service_port.to_string(),
                "-j",
                &self.cfg.lb_chain_name,
            ]);
        }
    }

    fn backend_subset(&self, stress_level: i32) -> Vec<String> {
        if self.cfg.backend_pool.is_empty() || stress_level <= 0 {
            return Vec::new();
        }

        let count = match stress_level {
            1 => self.cfg.backend_pool.len().min(2),
            2 => self.cfg.backend_pool.len().min(3),
            _ => self.cfg.backend_pool.len(),
        };

        self.cfg.backend_pool[..count].to_vec()
    }

    pub fn scale_load_distribution(&mut self, stress_level: i32) -> String {
        if !self.cfg.enable_load_distribution {
            return "LOAD_DISTRIBUTION_DISABLED".to_string();
        }

        let backends: Vec<String> = self
            .backend_subset(stress_level)
            .into_iter()
            .filter(|ip| Self::is_valid_ipv4(ip))
            .collect();

        if backends.is_empty() {
            return "LOAD_DISTRIBUTION_SKIPPED no_valid_backends_or_low_stress".to_string();
        }

        if backends.len() == self.current_lb_backends {
            return format!("LOAD_DISTRIBUTION_STABLE backends={}", backends.len());
        }

        self.ensure_lb_chain();
        self.run(&["iptables", "-t", "nat", "-F", &self.cfg.lb_chain_name]);

        let n = backends.len();
        for (i, backend) in backends[..n - 1].iter().enumerate() {
            let every = n - i;
            self.run(&[
                "iptables",
                "-t",
                "nat",
                "-A",
                &self.cfg.lb_chain_name,
                "-p",
                "tcp",
                "-m",
                "statistic",
                "--mode",
                "nth",
                "--every",
                &every.to_string(),
                "--packet",
                "0",
                "-j",
                "DNAT",
                "--to-destination",
                &format!("{}:{}", backend, self.cfg.service_port),
            ]);
        }

        if let Some(last) = backends.last() {
            self.run(&[
                "iptables",
                "-t",
                "nat",
                "-A",
                &self.cfg.lb_chain_name,
                "-p",
                "tcp",
                "-j",
                "DNAT",
                "--to-destination",
                &format!("{}:{}", last, self.cfg.service_port),
            ]);
        }

        self.current_lb_backends = backends.len();
        format!(
            "LOAD_DISTRIBUTION_ENABLED stress={} backends={}",
            stress_level,
            backends.join(",")
        )
    }

    pub fn disable_load_distribution(&mut self) -> String {
        if self.current_lb_backends == 0 {
            return "LOAD_DISTRIBUTION_ALREADY_OFF".to_string();
        }

        self.run(&["iptables", "-t", "nat", "-F", &self.cfg.lb_chain_name]);
        self.current_lb_backends = 0;
        "LOAD_DISTRIBUTION_DISABLED".to_string()
    }
}
