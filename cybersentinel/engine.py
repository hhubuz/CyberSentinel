"""Dvigatel: sensorlarni ishga tushiradi, qaror qabul qiladi, bloklaydi."""

import ipaddress
import socket
import threading
import time
from collections import OrderedDict, deque
from pathlib import Path

from .detect import KINDS, Counter, PacketDetector
from .logs import SSHDetector, WebDetector, ssh_source, watch_ssh, watch_web
from .notify import Telegram
from .store import Store
from .system import Capture, Firewall, Network, ephemeral_start, traffic

COOLDOWN = 30
MAX_BANS = 5000


class Engine:
    def __init__(self, config, state_dir, firewall=None, net=None):
        self.config = config
        self.state_dir = Path(state_dir)
        self.state_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.store = Store(self.state_dir / "events.db")
        self.firewall = firewall or Firewall()
        self.net = net or Network()
        self.mode = config.mode
        self.lock = threading.RLock()
        self.stop_event = threading.Event()
        self.started = time.time()
        self.limits = dict(config.limits)
        self.packets = PacketDetector(self.limits, self.report, config.trap_ports, ephemeral_start())
        self.ssh = SSHDetector(self.limits, self.report)
        self.web = WebDetector(self.limits, self.report)
        self.telegram = Telegram(config.telegram_token, config.telegram_chat) if config.telegram_token else None
        self.capture = None
        self.sensors = {}
        self.errors = {}
        self.graph = deque(maxlen=120)
        self.recent = OrderedDict()
        self.flood = Counter(200, 10)
        self.suppressed = 0
        self.dropped = 0
        self.allow = []
        self.reload_allowlist()

    # ishga tushirish

    def start(self):
        self.refresh_network()
        self.firewall.start()
        for ban in self.store.bans():
            if self.is_allowed(ban["ip"]) or self.net.protected(ban["ip"]):
                self.store.drop_ban(ban["ip"])
            else:
                self.firewall.ban(ban["ip"], max(1, ban["until"] - time.time()))
        self.capture = Capture(self.config.interface, self.packets.ephemeral)
        self._thread("Paket sensori", self.capture.loop, self.stop_event, self)
        if self.config.ssh_enabled:
            kind, path = ssh_source(self.config.ssh_log)
            if kind:
                self._thread(f"SSH jurnali ({path or 'journald'})", watch_ssh, self.config.ssh_log, self.ssh, self.stop_event)
            else:
                self.sensors["SSH jurnali"] = "topilmadi"
        for path in self.config.web_logs:
            self._thread(f"Veb jurnal ({path})", watch_web, path, self.web, self.stop_event)
        if self.telegram:
            self.telegram.start(self.stop_event)
        self._thread("Kuzatuvchi", self._housekeeping)

    def _thread(self, name, target, *args):
        def runner():
            while not self.stop_event.is_set():
                self.sensors[name] = "ishlayapti"
                try:
                    target(*args)
                except Exception as exc:  # sensor yiqilsa, xato ko'rsatiladi va qayta ishga tushadi
                    if self.stop_event.is_set():
                        return
                    self.sensors[name] = f"xato: {exc}"
                    self.stop_event.wait(5)

        threading.Thread(target=runner, name=name, daemon=True).start()

    def stop(self):
        self.stop_event.set()
        time.sleep(0.6)
        if self.capture:
            self.capture.close()
        try:
            self.firewall.stop()
        finally:
            self.store.close()

    def refresh_network(self):
        self.net = Network.read(self.config.interface)

    def _housekeeping(self):
        last, tick = (time.monotonic(), traffic(self.config.interface)), 0
        while not self.stop_event.wait(1):
            now, values = time.monotonic(), traffic(self.config.interface)
            span = now - last[0]
            self.graph.append([round(max(0, new - old) * 8 / 1000 / span, 1) for new, old in zip(values, last[1])])
            last, tick = (now, values), tick + 1
            if tick % 5 == 0:
                self.dropped = self.firewall.dropped()
            if tick % 15 == 0:
                self.refresh_network()
            if tick % 3600 == 1:
                self.store.cleanup(self.config.keep_days)

    # ishonchli manzillar

    def reload_allowlist(self):
        self.allow = [*self.config.allowlist, *map(ipaddress.ip_network, self.store.allowed())]

    def is_allowed(self, ip):
        address = ipaddress.ip_address(ip)
        return any(address in net for net in self.allow if net.version == address.version)

    def allow_add(self, net):
        with self.lock:
            self.store.query("INSERT OR IGNORE INTO allowlist VALUES(?)", str(net))
            self.reload_allowlist()
            freed = [ban["ip"] for ban in self.store.bans() if self.is_allowed(ban["ip"])]
            for ip in freed:
                self.unblock(ip)
            return freed

    def allow_del(self, net):
        with self.lock:
            if net in self.config.allowlist:
                raise ValueError("Bu manzil sozlamalar faylida yozilgan, o'sha yerdan o'chiring")
            if str(net) not in self.store.allowed():
                raise ValueError(f"{net} ro'yxatda yo'q")
            self.store.query("DELETE FROM allowlist WHERE net=?", str(net))
            self.reload_allowlist()

    # hodisalar va bloklash

    def report(self, kind, src, port, detail):
        """Detektorlar shu funksiyani chaqiradi."""
        try:
            src = str(ipaddress.ip_address(src)) if src else None
        except ValueError:
            return
        now = time.monotonic()
        title, severity, blockable = KINDS[kind]
        with self.lock:
            key = (kind, src or port)
            if now - self.recent.get(key, -COOLDOWN) < COOLDOWN:
                return
            if self.flood.hit("all", now):
                self.suppressed += 1
                return
            self.recent[key] = now
            self.recent.move_to_end(key)
            while len(self.recent) > 20000:
                self.recent.popitem(last=False)
            if blockable and any(ban["ip"] == src for ban in self.store.bans()):
                return  # paketlari allaqachon to'xtatilyapti
            action = self._decide(kind, src, title, blockable)
            detail = "".join(c if c.isprintable() else "?" for c in detail)[:200]
            self.store.add_event(kind, severity, src, port, detail, action)
        if self.telegram and (severity != "o'rta" or action.startswith("bloklandi")):
            where = f"\nPort: {port}" if port else ""
            self.telegram.push(
                f"CyberSentinel: {title}\nQurilma: {socket.gethostname()}\nManba: {src or 'aniqlanmadi'}{where}\n{detail}\nHolat: {action}")

    def _decide(self, kind, src, title, blockable):
        if not src or not blockable:
            return "ogohlantirildi"
        if self.is_allowed(src):
            return "ishonchli manzil"
        if reason := self.net.protected(src):
            return f"bloklanmadi: {reason}"
        if self.mode != "protect":
            return "kuzatildi"
        try:
            seconds = self.block(src, reason=title)
            return f"bloklandi {human(seconds)}"
        except (RuntimeError, ValueError, OSError) as exc:
            self.errors["firewall"] = str(exc)
            return f"bloklash xatosi: {exc}"

    def block(self, ip, seconds=None, reason="Qo'lda bloklandi"):
        ip = str(ipaddress.ip_address(ip))
        with self.lock:
            if why := self.net.protected(ip):
                raise ValueError(f"{ip} bloklanmaydi: {why}")
            if self.is_allowed(ip):
                raise ValueError(f"{ip} ishonchli ro'yxatda. Avval: allow del {ip}")
            if len(self.store.bans()) >= MAX_BANS:
                raise ValueError("Bloklar soni chegaraga yetdi")
            if seconds is None:
                # Qayta hujum qilgan manba har safar ikki baravar uzoqroq bloklanadi.
                repeats = min(16, self.store.ban_count(ip, time.time() - 86400))
                seconds = min(self.config.ban_max, self.config.ban_seconds * 2**repeats)
            self.firewall.ban(ip, seconds)
            self.store.add_ban(ip, time.time() + seconds, reason)
            self.errors.pop("firewall", None)
            return seconds

    def unblock(self, ip):
        ip = str(ipaddress.ip_address(ip))
        with self.lock:
            if ip not in {ban["ip"] for ban in self.store.bans()}:
                raise ValueError(f"{ip} bloklanmagan")
            self.firewall.unban(ip)
            self.store.drop_ban(ip)
            for key in [k for k in self.recent if k[1] == ip]:
                del self.recent[key]
            for detector in (self.packets, self.ssh, self.web):
                detector.forget(ip)

    def set_mode(self, mode):
        with self.lock:
            self.mode = mode
            # Rejim almashganda davom etayotgan hujumga darhol javob beriladi.
            self.recent.clear()

    def set_limit(self, name, value):
        with self.lock:
            self.limits[name] = value
        for detector in (self.packets, self.ssh, self.web):
            detector.set_limits(self.limits)

    def snapshot(self, after=0):
        day = time.time() - 86400
        errors = list(self.errors.values()) + [f"{n}: {s}" for n, s in self.sensors.items() if s.startswith("xato")]
        if self.telegram and self.telegram.error:
            errors.append(self.telegram.error)
        return {
            "mode": self.mode,
            "profile": self.config.profile,
            "uptime": int(time.time() - self.started),
            "now": time.time(),
            "packets": self.capture.seen if self.capture else 0,
            "dropped": self.dropped,
            "suppressed": self.suppressed,
            "totals": self.store.totals(day),
            "bans": self.store.bans(),
            "sensors": dict(self.sensors),
            "errors": errors,
            "graph": list(self.graph),
            "events": self.store.events(limit=200, after=after),
        }


def human(seconds):
    """3700 -> '1 soat 1 daqiqa'."""
    seconds, parts = int(seconds), []
    for size, name in ((86400, "kun"), (3600, "soat"), (60, "daqiqa"), (1, "soniya")):
        if seconds >= size:
            parts.append(f"{seconds // size} {name}")
            seconds %= size
    return " ".join(parts[:2]) or "0 soniya"
