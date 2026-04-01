from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
import random


@dataclass
class StreamConfig:
    seconds: int = 60
    events_per_sec: int = 300
    burst_start: int = 25
    burst_duration: int = 8
    burst_multiplier: int = 7
    target_key: str = "10.0.0.1:443"
    burst_key_probability: float = 0.6
    attack_mode: str = "burst"  # burst | pulse | scan
    pulse_period: int = 10
    pulse_width: int = 3
    scan_port_span: int = 400


def random_key(rng: random.Random) -> str:
    dst_ip = f"10.0.{rng.randint(0, 5)}.{rng.randint(1, 254)}"
    port = rng.choice([22, 53, 80, 443, 8080, 3306])
    return f"{dst_ip}:{port}"


def is_attack_second(sec: int, cfg: StreamConfig) -> bool:
    if cfg.attack_mode == "pulse":
        if sec < cfg.burst_start:
            return False
        end = cfg.burst_start + cfg.burst_duration
        if sec >= end:
            return False
        return ((sec - cfg.burst_start) % max(cfg.pulse_period, 1)) < max(cfg.pulse_width, 1)

    return cfg.burst_start <= sec < (cfg.burst_start + cfg.burst_duration)


def is_burst_second(sec: int, cfg: StreamConfig) -> bool:
    # Backward-compatible alias used by existing scripts.
    return is_attack_second(sec, cfg)


def _scan_key(cfg: StreamConfig, rng: random.Random) -> str:
    target_ip, _, target_port_raw = cfg.target_key.partition(":")
    base_port = int(target_port_raw) if target_port_raw.isdigit() else 443

    span = max(cfg.scan_port_span, 1)
    offset = rng.randint(-span // 2, span // 2)
    port = min(65535, max(1, base_port + offset))
    return f"{target_ip}:{port}"


def generate_second_counts(sec: int, cfg: StreamConfig, rng: random.Random) -> Counter[str]:
    attack_on = is_attack_second(sec, cfg)
    n_events = cfg.events_per_sec * (cfg.burst_multiplier if attack_on else 1)

    counter: Counter[str] = Counter()
    for _ in range(n_events):
        key = random_key(rng)
        if attack_on:
            if cfg.attack_mode == "scan":
                if rng.random() < cfg.burst_key_probability:
                    key = _scan_key(cfg, rng)
            elif rng.random() < cfg.burst_key_probability:
                key = cfg.target_key
        counter[key] += 1
    return counter


def generate_stream_counts(cfg: StreamConfig, seed: int = 42) -> list[Counter[str]]:
    rng = random.Random(seed)
    return [generate_second_counts(sec, cfg, rng) for sec in range(cfg.seconds)]
