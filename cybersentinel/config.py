"""Sozlamalar fayli (INI) va aniqlash chegaralari."""

import configparser
import ipaddress
import re
from dataclasses import dataclass, field
from pathlib import Path

CONFIG_PATH = Path("/etc/cybersentinel/cybersentinel.conf")

# Har bir chegara: (soni, soniya)
PROFILES = {
    "standard": {
        "port_scan": (15, 10),
        "stealth_scan": (3, 10),
        "syn_flood": (200, 5),
        "syn_flood_total": (3000, 5),
        "icmp_flood": (50, 5),
        "ssh_brute": (5, 60),
        "web_attack": (3, 60),
        "web_scan": (40, 30),
    },
    "lab": {
        "port_scan": (8, 10),
        "stealth_scan": (3, 10),
        "syn_flood": (60, 5),
        "syn_flood_total": (1000, 5),
        "icmp_flood": (4, 10),
        "ssh_brute": (3, 60),
        "web_attack": (2, 60),
        "web_scan": (15, 30),
    },
}

UNITS = {"s": 1, "m": 60, "h": 3600, "d": 86400}


class ConfigError(ValueError):
    pass


def parse_duration(text):
    """'90', '10m', '2h', '1d' ko'rinishidagi vaqtni soniyaga aylantiradi."""
    match = re.fullmatch(r"(\d{1,8})([smhd]?)", str(text).strip().lower())
    if not match:
        raise ConfigError(f"Vaqt noto'g'ri: {text!r} (masalan: 90, 10m, 2h, 1d)")
    seconds = int(match[1]) * UNITS[match[2] or "s"]
    if not 1 <= seconds <= 30 * 86400:
        raise ConfigError("Vaqt 1 soniyadan 30 kungacha bo'lishi kerak")
    return seconds


def parse_limit(text):
    """'15/10' -> 10 soniyada 15 ta."""
    match = re.fullmatch(r"(\d{1,6})\s*/\s*(\d{1,5})", str(text).strip())
    if not match or int(match[1]) < 2 or int(match[2]) < 1:
        raise ConfigError(f"Chegara noto'g'ri: {text!r} (masalan: 15/10, soni kamida 2)")
    return int(match[1]), int(match[2])


def parse_network(text):
    try:
        return ipaddress.ip_network(str(text).strip(), strict=False)
    except ValueError:
        raise ConfigError(f"IP yoki tarmoq noto'g'ri: {text!r}") from None


def split_list(text):
    return [item for item in re.split(r"[,\s]+", text.strip()) if item]


@dataclass
class Config:
    mode: str = "monitor"
    profile: str = "standard"
    interface: str = ""
    allowlist: list = field(default_factory=list)
    trap_ports: frozenset = frozenset()
    ban_seconds: int = 600
    ban_max: int = 86400
    limits: dict = field(default_factory=lambda: dict(PROFILES["standard"]))
    ssh_enabled: bool = True
    ssh_log: str = "auto"
    web_logs: list = field(default_factory=list)
    panel_enabled: bool = True
    panel_port: int = 8765
    telegram_token: str = ""
    telegram_chat: str = ""
    keep_days: int = 30


KNOWN = {
    "general": {"mode", "profile", "interface", "allowlist", "trap_ports", "keep_days"},
    "ban": {"duration", "max_duration"},
    "limits": set(PROFILES["standard"]),
    "ssh": {"enabled", "log"},
    "web": {"logs"},
    "panel": {"enabled", "port"},
    "telegram": {"token", "chat_id"},
}


def load(path=CONFIG_PATH):
    path = Path(path)
    parser = configparser.ConfigParser(interpolation=None, inline_comment_prefixes=("#",))
    if path.exists():
        try:
            parser.read_string(path.read_text(encoding="utf-8"), source=str(path))
        except (configparser.Error, UnicodeDecodeError) as exc:
            raise ConfigError(f"{path} o'qilmadi: {exc}") from None

    for section in parser.sections():
        if section not in KNOWN:
            raise ConfigError(f"Noma'lum bo'lim: [{section}]")
        extra = set(parser[section]) - KNOWN[section]
        if extra:
            raise ConfigError(f"[{section}] ichida noma'lum sozlama: {', '.join(sorted(extra))}")

    def get(section, key, default=""):
        return parser.get(section, key, fallback=default).strip()

    def flag(section, key):
        try:
            return parser.getboolean(section, key, fallback=True)
        except ValueError:
            raise ConfigError(f"[{section}] {key}: yes yoki no yozing") from None

    def number(section, key, default, low, high):
        raw = get(section, key, str(default))
        if not raw.isdigit() or not low <= int(raw) <= high:
            raise ConfigError(f"[{section}] {key}: {low} dan {high} gacha son yozing")
        return int(raw)

    cfg = Config()
    cfg.mode = get("general", "mode", "monitor").lower()
    if cfg.mode not in ("monitor", "protect"):
        raise ConfigError("mode: monitor yoki protect bo'lishi kerak")
    cfg.profile = get("general", "profile", "standard").lower()
    if cfg.profile not in PROFILES:
        raise ConfigError("profile: standard yoki lab bo'lishi kerak")
    cfg.interface = get("general", "interface")
    cfg.allowlist = [parse_network(item) for item in split_list(get("general", "allowlist"))]
    ports = split_list(get("general", "trap_ports"))
    if any(not p.isdigit() or not 1 <= int(p) <= 65535 for p in ports):
        raise ConfigError("trap_ports: 1-65535 oralig'idagi portlarni yozing")
    cfg.trap_ports = frozenset(map(int, ports))
    cfg.keep_days = number("general", "keep_days", 30, 1, 3650)
    cfg.ban_seconds = parse_duration(get("ban", "duration", "10m"))
    cfg.ban_max = max(cfg.ban_seconds, parse_duration(get("ban", "max_duration", "1d")))
    cfg.limits = dict(PROFILES[cfg.profile])
    if parser.has_section("limits"):
        for name, value in parser["limits"].items():
            cfg.limits[name] = parse_limit(value)
    cfg.ssh_enabled = flag("ssh", "enabled")
    cfg.ssh_log = get("ssh", "log", "auto") or "auto"
    cfg.web_logs = split_list(get("web", "logs"))
    cfg.panel_enabled = flag("panel", "enabled")
    cfg.panel_port = number("panel", "port", 8765, 1024, 65535)
    cfg.telegram_token = get("telegram", "token")
    cfg.telegram_chat = get("telegram", "chat_id")
    if bool(cfg.telegram_token) != bool(cfg.telegram_chat):
        raise ConfigError("[telegram] token va chat_id birga to'ldirilishi kerak")
    return cfg
