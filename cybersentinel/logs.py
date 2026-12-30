"""SSH va veb-server jurnallarini kuzatish."""

import os
import re
import subprocess
import threading
import time
from collections import OrderedDict
from pathlib import Path
from urllib.parse import unquote_plus

from .detect import Counter

SYSLOG_SSHD = re.compile(
    r"^(?:[A-Z][a-z]{2}\s+\d+\s[\d:]{8}|\d{4}-\d\d-\d\dT\S+)\s+\S+\s+sshd(?:-session)?\[\d+\]:\s(.*)$"
)
# Foydalanuvchi nomini hujumchi tanlaydi, shuning uchun IP doim satr oxiridan olinadi.
SSH_FAILED = re.compile(r"^Failed \S+ for (.*) from (\S+) port (\d+)(?: ssh2)?$")
SSH_CLOSED = re.compile(
    r"^(?:Connection (?:closed|reset) by|Disconnected from) (?:authenticating|invalid) user .* (\S+) port (\d+) \[preauth\]$"
)
SSH_ACCEPTED = re.compile(r"^Accepted \S+ for (\S+) from (\S+) port (\d+)")

ACCESS = re.compile(r'^(\S+) \S+ .*?\[[^\]]+\] "([^"]*)" (\d{3}) \S+(?: "[^"]*" "([^"]*)")?')
WEB_RULES = [
    ("SQL injection", re.compile(r"union(\s|/\*.*?\*/)+(all\s+)?select|'\s*(or|and)\s+['\d(]|sleep\s*\(\s*\d|benchmark\s*\(|information_schema|waitfor\s+delay|;\s*drop\s+table", re.I)),
    ("XSS", re.compile(r"<\s*script|javascript:|on(error|load|mouseover|focus)\s*=|<\s*(img|svg|iframe)[^>]*on\w+\s*=", re.I)),
    ("Path traversal", re.compile(r"(\.\.[/\\]){2,}|/etc/(passwd|shadow)|/proc/self/|boot\.ini|php://(filter|input)", re.I)),
    ("Buyruq kiritish", re.compile(r"[;|`&]\s*(cat|id|whoami|uname|wget|curl|nc|bash|sh|powershell)\b(?!=)|\$\((cat|id|whoami|uname|wget|curl)\b", re.I)),
    ("Log4Shell", re.compile(r"\$\{(jndi|lower|upper|env|::-)", re.I)),
    ("Maxfiy fayl", re.compile(r"/\.(git/(config|HEAD)|env|aws/credentials|ssh/|htpasswd)|/wp-config\.php\.|/id_rsa\b", re.I)),
]
SCANNERS = re.compile(r"sqlmap|nikto|nuclei|gobuster|dirbuster|feroxbuster|wpscan|masscan|zgrab|ffuf|wfuzz|acunetix", re.I)


def follow(path, stop, poll=0.5):
    """tail -F kabi: rotatsiya va qisqartirishni hisobga oladi, eski satrlarni o'qimaydi."""
    path = Path(path)
    handle, inode, rest = None, None, b""
    first = True
    try:
        while not stop.is_set():
            try:
                stat = path.stat()
            except OSError:
                first = False
                stop.wait(poll)
                continue
            if handle is None or stat.st_ino != inode or stat.st_size < handle.tell():
                if handle:
                    handle.close()
                handle, inode, rest = path.open("rb"), stat.st_ino, b""
                if first:
                    handle.seek(0, os.SEEK_END)
                first = False
            chunk = handle.read(1 << 20)
            if not chunk:
                stop.wait(poll)
                continue
            *lines, rest = (rest + chunk).split(b"\n")
            rest = rest[-65536:]
            for line in lines:
                yield line.decode("utf-8", "replace").rstrip("\r")
    finally:
        if handle:
            handle.close()


class SSHDetector:
    def __init__(self, limits, report):
        self.report = report
        self.recent = OrderedDict()
        self.set_limits(limits)

    def set_limits(self, limits):
        self.failures = Counter(*limits["ssh_brute"])
        self.history = Counter(max(3, limits["ssh_brute"][0]), 600)

    def forget(self, src):
        self.failures.forget(src)
        self.history.forget(src)

    def _fail(self, ip, now, detail):
        self.history.hit(ip, now)
        if self.failures.hit(ip, now):
            self.report("SSH_BRUTE", ip, 22, f"{self.failures.window} s ichida {self.failures.limit}+ xato, {detail}")

    def message(self, text, now):
        text = text.strip()
        if match := SSH_FAILED.match(text):
            user, ip, port = match.groups()
            self.recent[(ip, port)] = now
            while len(self.recent) > 5000:
                self.recent.popitem(last=False)
            user = user.removeprefix("invalid user ")
            self._fail(ip, now, "login: " + (user[:32] or "-"))
        elif match := SSH_CLOSED.match(text):
            # Parol xatosi allaqachon sanalgan ulanish ikkinchi marta sanalmaydi.
            if match.groups() not in self.recent:
                self._fail(match[1], now, "kalit yoki login rad etildi")
        elif match := SSH_ACCEPTED.match(text):
            user, ip, _ = match.groups()
            fails = self.history.count(ip, now)
            if fails >= 3:
                self.report("SSH_ACCESS", ip, 22, f"{fails}+ xatodan keyin '{user[:32]}' bilan kirildi")


class WebDetector:
    def __init__(self, limits, report):
        self.report = report
        self.set_limits(limits)

    def set_limits(self, limits):
        self.attacks = Counter(*limits["web_attack"])
        self.misses = Counter(*limits["web_scan"])

    def forget(self, src):
        self.attacks.forget(src)
        self.misses.forget(src)

    def line(self, text, now):
        match = ACCESS.match(text[:8192])
        if not match:
            return
        ip, request, status, agent = match.groups()
        target = request.split(" ")[1] if " " in request else request
        decoded = unquote_plus(unquote_plus(target))
        name = next((label for label, rule in WEB_RULES if rule.search(decoded)), None)
        if not name and agent and SCANNERS.search(agent):
            name = "Skaner dasturi"
        if name:
            detail = f"{name}: {target[:80]}"
            self.report("WEB_ATTACK" if self.attacks.hit(ip, now) else "WEB_PROBE", ip, None, detail)
        if status == "404" and self.misses.hit(ip, now):
            self.report("WEB_SCAN", ip, None, f"{self.misses.window} s ichida {self.misses.limit}+ topilmagan sahifa")


def ssh_source(setting):
    """('journal', None) yoki ('file', yo'l) yoki (None, None)."""
    if setting != "auto":
        return "file", setting
    if Path("/run/systemd/system").is_dir():
        return "journal", None
    for path in ("/var/log/auth.log", "/var/log/secure"):
        if Path(path).exists():
            return "file", path
    return None, None


def watch_ssh(setting, detector, stop):
    kind, path = ssh_source(setting)
    if kind == "file":
        for line in follow(path, stop):
            if match := SYSLOG_SSHD.match(line):
                detector.message(match[1], time.monotonic())
    elif kind == "journal":
        # _COMM maydonini tizimning o'zi yozadi, uni oddiy foydalanuvchi soxtalashtira olmaydi.
        command = ["journalctl", "-f", "-n", "0", "-o", "cat", "_COMM=sshd", "_COMM=sshd-session"]
        while not stop.is_set():
            with subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, errors="replace") as proc:
                stop_watch = _terminate_on(stop, proc)
                for line in proc.stdout:
                    detector.message(line, time.monotonic())
                proc.terminate()
            stop_watch.join(2)
            stop.wait(2)


def _terminate_on(stop, proc):
    def run():
        while proc.poll() is None:
            if stop.wait(0.5):
                proc.terminate()
                return

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    return thread


def watch_web(path, detector, stop):
    for line in follow(path, stop):
        detector.line(line, time.monotonic())
