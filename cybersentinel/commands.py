"""Ichki konsol buyruqlari. Terminal ham, veb-panel ham shu yerdan foydalanadi.

Buyruqlar qat'iy ro'yxat bo'yicha ishlaydi, tizim shell'iga hech narsa uzatilmaydi.
"""

import ipaddress
import shlex
import time

from . import __version__
from .config import PROFILES, ConfigError, parse_duration, parse_limit, parse_network
from .detect import KINDS
from .engine import human

# (guruh, [(yozilishi, vazifasi, misol)])
GROUPS = [
    ("Kuzatish", [
        ("status", "umumiy holat, sensorlar va xatolar", "status"),
        ("events [soni] [IP|KOD]", "so'nggi hodisalar", "events 20 PORT_SCAN"),
        ("top", "so'nggi 24 soatdagi eng faol manbalar", "top"),
        ("info <IP>", "bitta manzil haqida to'liq ma'lumot", "info 203.0.113.7"),
        ("kinds", "hujum turlari va ularning kodlari", "kinds"),
        ("export [json|csv]", "hodisalarni faylga saqlash", "export csv"),
    ]),
    ("Bloklash", [
        ("blocked", "hozir bloklangan manzillar", "blocked"),
        ("block <IP> [vaqt]", "manzilni qo'lda bloklash (vaqt: 90, 10m, 2h, 1d)", "block 203.0.113.7 1h"),
        ("unblock <IP|all>", "bitta yoki hamma manzilni blokdan chiqarish", "unblock 203.0.113.7"),
        ("allow", "ishonchli manzillar ro'yxati", "allow"),
        ("allow add <IP|tarmoq>", "ishonchli ro'yxatga qo'shish, u hech qachon bloklanmaydi", "allow add 192.0.2.0/24"),
        ("allow del <IP|tarmoq>", "ishonchli ro'yxatdan o'chirish", "allow del 192.0.2.0/24"),
    ]),
    ("Sozlash", [
        ("mode", "hozirgi rejim", "mode"),
        ("mode protect", "hujumchini avtomatik bloklash", "mode protect"),
        ("mode monitor", "faqat kuzatish, bloklamaslik", "mode monitor"),
        ("limits", "aniqlash chegaralari", "limits"),
        ("limit <nomi> <soni/soniya>", "chegarani o'zgartirish", "limit port_scan 10/10"),
    ]),
    ("Boshqa", [
        ("version", "dastur versiyasi", "version"),
        ("help [buyruq]", "barcha buyruqlar yoki bittasi haqida", "help block"),
        ("clear", "ekranni tozalash", "clear"),
    ]),
    ("Faqat terminal konsolida", [
        ("watch", "hodisalarni jonli kuzatish, Ctrl+C to'xtatadi", "watch"),
        ("mask", "IP manzillarni yashirish yoki ko'rsatish (video uchun)", "mask"),
        ("exit", "konsoldan chiqish, himoya ishlashda davom etadi", "exit"),
    ]),
    ("Linux terminalidan", [
        ("sudo cybersentinel console", "terminal konsolini ochish (--mask: IP'lar yashirin)", ""),
        ("sudo cybersentinel panel", "veb-panel havolasini olish", ""),
        ("sudo cybersentinel exec <buyruq>", "konsolga kirmasdan bitta buyruq bajarish", ""),
        ("sudo cybersentinel check", "sozlamalar faylini tekshirish", ""),
        ("sudo cybersentinel run", "xizmatsiz, qo'lda ishga tushirish", ""),
        ("sudo systemctl start|stop|restart cybersentinel", "xizmatni boshqarish", ""),
        ("cybersentinel help", "shu ro'yxat", ""),
    ]),
]
NAMES = ["status", "events", "top", "info", "kinds", "export", "blocked", "block", "unblock", "allow", "mode", "limits", "limit", "version", "help"]
CLIENT_NAMES = ["watch", "mask", "clear", "exit"]


def usage(name):
    return [row for title, rows in GROUPS if title != "Linux terminalidan" for row in rows if row[0].split()[0] == name]


def help_text(name=None):
    if name:
        rows = usage(name.lower())
        if not rows:
            raise ValueError(f"Bunday buyruq yo'q: {name}. Hammasini ko'rish: help")
        return "\n\n".join(f"{form}\n  {text}\n  Misol: {example}" for form, text, example in rows)
    lines = [f"CyberSentinel {__version__}, Hackers Hub. Barcha buyruqlar:"]
    for title, rows in GROUPS:
        width = max(28, *(len(form) for form, _, _ in rows))
        lines += ["", title, *(f"  {form.ljust(width)}  {text}" for form, text, _ in rows)]
    lines += ["", "Batafsil: help <buyruq>, masalan: help block"]
    return "\n".join(lines)


def table(rows, header):
    rows = [[str(cell) for cell in row] for row in rows]
    widths = [max(len(row[i]) for row in [header, *rows]) for i in range(len(header))]
    lines = ["  ".join(cell.ljust(width) for cell, width in zip(row, widths)).rstrip() for row in [header, *rows]]
    lines.insert(1, "  ".join("-" * width for width in widths))
    return "\n".join(lines)


def clock(ts):
    return time.strftime("%d.%m %H:%M:%S", time.localtime(ts))


def event_rows(events):
    return [(clock(e["ts"]), KINDS[e["kind"]][0], e["src"] or "-", e["port"] or "-", e["action"], e["detail"]) for e in events]


EVENT_HEADER = ["Vaqt", "Hujum", "Manba", "Port", "Holat", "Izoh"]


class Commands:
    def __init__(self, engine):
        self.engine = engine

    def run(self, line):
        """(muvaffaqiyat, matn) qaytaradi."""
        try:
            words = shlex.split(line[:500])
        except ValueError:
            return False, "Qo'shtirnoq yopilmagan"
        if not words:
            return True, ""
        name, args = words[0].lower(), words[1:]
        if name in CLIENT_NAMES:
            return False, f"{name} faqat terminal konsolida ishlaydi: sudo cybersentinel console"
        if name not in NAMES:
            return False, f"Noma'lum buyruq: {name}. Ro'yxat uchun: help"
        try:
            return True, getattr(self, "do_" + name)(*args)
        except TypeError as exc:
            if "positional argument" not in str(exc):
                raise
            return False, "To'g'ri yozilishi: " + " yoki ".join(row[0] for row in usage(name))
        except (ConfigError, ValueError, RuntimeError, OSError) as exc:
            return False, str(exc)

    @staticmethod
    def _ip(text):
        try:
            return str(ipaddress.ip_address(text))
        except ValueError:
            raise ValueError(f"IP manzil noto'g'ri: {text}") from None

    def do_help(self, name=None):
        return help_text(name)

    def do_version(self):
        return f"CyberSentinel {__version__}, Hackers Hub"

    def do_status(self):
        engine, state = self.engine, self.engine.snapshot()
        mode = "protect (avtomatik bloklash yoniq)" if state["mode"] == "protect" else "monitor (faqat kuzatish)"
        lines = [
            f"Rejim             {mode}",
            f"Profil            {state['profile']}",
            f"Ish vaqti         {human(state['uptime'])}",
            f"Tekshirilgan      {state['packets']} paket",
            f"To'xtatilgan      {state['dropped']} paket",
            f"Hodisalar (24 s)  {sum(state['totals'].values())}",
            f"Bloklangan        {len(state['bans'])} manzil",
            f"Bizning manzil    {', '.join(sorted(ip for ip in engine.net.own if not engine_loopback(ip))) or '-'}",
            "",
            "Sensorlar",
            *(f"  {name}: {value}" for name, value in state["sensors"].items()),
        ]
        if state["errors"]:
            lines += ["", "Xatolar", *(f"  {error}" for error in state["errors"])]
        return "\n".join(lines)

    def do_events(self, *args):
        if len(args) > 2:
            raise ValueError("To'g'ri yozilishi: events [soni] [IP yoki KOD]")
        limit, src, kind = 20, None, None
        for arg in args:
            if arg.isdigit():
                limit = max(1, min(500, int(arg)))
            elif arg.upper() in KINDS:
                kind = arg.upper()
            else:
                src = self._ip(arg)
        rows = event_rows(reversed(self.engine.store.events(limit, src=src, kind=kind)))
        return table(rows, EVENT_HEADER) if rows else "Hodisa yo'q"

    def do_top(self):
        rows = [
            (src, count, clock(last), ", ".join(KINDS[k][0] for k in kinds.split(",")))
            for src, count, last, kinds in self.engine.store.top(time.time() - 86400)
        ]
        return table(rows, ["Manba", "Hodisa", "Oxirgisi", "Turlari"]) if rows else "So'nggi 24 soatda hodisa yo'q"

    def do_info(self, ip):
        ip = self._ip(ip)
        engine = self.engine
        ban = next((b for b in engine.store.bans() if b["ip"] == ip), None)
        address = ipaddress.ip_address(ip)
        lines = [
            f"Manzil     {ip} ({'ichki tarmoq' if address.is_private else 'tashqi'})",
            f"Holat      {'bloklangan, ' + human(ban['until'] - time.time()) + ' qoldi' if ban else 'bloklanmagan'}",
            f"Ishonchli  {'ha' if engine.is_allowed(ip) else 'yo' + chr(39) + 'q'}",
        ]
        if reason := engine.net.protected(ip):
            lines.append(f"Himoyalangan: {reason}")
        rows = event_rows(engine.store.events(15, src=ip))
        return "\n".join(lines) + "\n\n" + (table(rows, EVENT_HEADER) if rows else "Hodisa yo'q")

    def do_blocked(self):
        now = time.time()
        rows = [(b["ip"], human(b["until"] - now), clock(b["started"]), b["reason"]) for b in self.engine.store.bans()]
        return table(rows, ["Manzil", "Qoldi", "Boshlangan", "Sabab"]) if rows else "Bloklangan manzil yo'q"

    def do_block(self, ip, duration=None):
        ip = self._ip(ip)
        seconds = self.engine.block(ip, parse_duration(duration) if duration else None)
        return f"{ip} {human(seconds)}ga bloklandi"

    def do_unblock(self, ip):
        if ip.lower() == "all":
            bans = self.engine.store.bans()
            for ban in bans:
                self.engine.unblock(ban["ip"])
            return f"{len(bans)} ta manzil blokdan chiqarildi"
        self.engine.unblock(self._ip(ip))
        return f"{ip} blokdan chiqarildi"

    def do_allow(self, action=None, net=None):
        engine = self.engine
        if action is None:
            rows = [(n, "sozlamalar fayli" if n in engine.config.allowlist else "konsol") for n in engine.allow]
            return table(rows, ["Manzil", "Qayerda"]) if rows else "Ishonchli manzil yo'q"
        if action not in ("add", "del") or not net:
            raise ValueError("To'g'ri yozilishi: allow add <IP/tarmoq> yoki allow del <IP/tarmoq>")
        net = parse_network(net)
        if action == "del":
            engine.allow_del(net)
            return f"{net} ro'yxatdan o'chirildi"
        if net.prefixlen == 0:
            raise ValueError("Butun internetni ishonchli qilib bo'lmaydi")
        freed = engine.allow_add(net)
        return f"{net} ishonchli ro'yxatga qo'shildi" + (f", {len(freed)} ta blok olib tashlandi" if freed else "")

    def do_mode(self, mode=None):
        if mode is None:
            return f"Hozirgi rejim: {self.engine.mode}"
        if mode not in ("monitor", "protect"):
            raise ValueError("Rejim: monitor yoki protect")
        self.engine.set_mode(mode)
        text = "avtomatik bloklash yoqildi" if mode == "protect" else "faqat kuzatish, mavjud bloklar o'z vaqtida tugaydi"
        return f"{mode}: {text}. Doimiy qilish uchun sozlamalar faylida mode = {mode} deb yozing"

    def do_limits(self):
        rows = [(name, f"{count}/{window}", f"{window} soniyada {count} ta") for name, (count, window) in self.engine.limits.items()]
        return table(rows, ["Nomi", "Qiymati", "Ma'nosi"])

    def do_limit(self, name, value):
        if name not in PROFILES["standard"]:
            raise ValueError(f"Bunday chegara yo'q: {name}. Ro'yxat uchun: limits")
        self.engine.set_limit(name, parse_limit(value))
        return f"{name} = {value} (qayta ishga tushguncha)"

    def do_kinds(self):
        rows = [(code, title, level, "ha" if ban else "yo'q") for code, (title, level, ban) in KINDS.items()]
        return table(rows, ["Kod", "Nomi", "Daraja", "Avto-blok"])

    def do_export(self, kind="json"):
        if kind not in ("json", "csv"):
            raise ValueError("Format: json yoki csv")
        path, count = self.engine.store.export(self.engine.state_dir / "export", kind)
        return f"{count} ta hodisa saqlandi: {path}"


def engine_loopback(ip):
    return ipaddress.ip_address(ip).is_loopback
