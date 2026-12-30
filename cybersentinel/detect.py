"""Paketlarni tahlil qilish va hujum belgilarini topish."""

import socket
import struct
import threading
from collections import OrderedDict, deque

FIN, SYN, RST, PSH, ACK, URG = 0x01, 0x02, 0x04, 0x08, 0x10, 0x20

# kod: (nomi, daraja, avtomatik bloklash mumkinmi)
KINDS = {
    "PORT_SCAN": ("Port skanerlash", "yuqori", True),
    "STEALTH_SCAN": ("Yashirin skanerlash", "yuqori", True),
    "TRAP_PORT": ("Tuzoq portga urinish", "yuqori", True),
    "SYN_FLOOD": ("SYN flood", "kritik", True),
    "SYN_FLOOD_TOTAL": ("Tarqoq SYN flood", "kritik", False),
    "ICMP_FLOOD": ("Ping flood", "o'rta", True),
    "ARP_SPOOF": ("ARP spoofing", "kritik", False),
    "SSH_BRUTE": ("SSH parol terish", "yuqori", True),
    "SSH_ACCESS": ("Shubhali SSH kirish", "kritik", False),
    "WEB_PROBE": ("Shubhali veb-so'rov", "o'rta", False),
    "WEB_ATTACK": ("Veb-hujum", "yuqori", True),
    "WEB_SCAN": ("Veb-skanerlash", "o'rta", True),
}


class Counter:
    """Sirpanuvchi oynadagi hodisalar soni.

    distinct=True bo'lsa, takrorlanmagan qiymatlar (masalan, portlar) sanaladi.
    Soxta manzillar xotirani to'ldirmasligi uchun manbalar soni cheklangan.
    """

    def __init__(self, limit, window, distinct=False, max_keys=20000):
        self.limit, self.window, self.distinct = limit, window, distinct
        self.max_keys = max_keys
        self.keys = OrderedDict()

    def hit(self, key, now, value=None):
        """Chegaraga yetilgan bo'lsa True qaytaradi."""
        bucket = self.keys.get(key)
        if bucket is None:
            if len(self.keys) >= self.max_keys:
                self.keys.popitem(last=False)
            bucket = self.keys[key] = OrderedDict() if self.distinct else deque(maxlen=self.limit)
        else:
            self.keys.move_to_end(key)
        if not self.distinct:
            bucket.append(now)
            return len(bucket) >= self.limit and now - bucket[0] <= self.window
        bucket[value] = now
        bucket.move_to_end(value)
        while bucket and (now - next(iter(bucket.values())) > self.window or len(bucket) > 4 * self.limit):
            bucket.popitem(last=False)
        return len(bucket) >= self.limit

    def forget(self, src):
        for key in [k for k in self.keys if k == src or isinstance(k, tuple) and k[0] == src]:
            del self.keys[key]

    def count(self, key, now):
        bucket = self.keys.get(key)
        if not bucket:
            return 0
        times = bucket.values() if self.distinct else bucket
        return sum(now - t <= self.window for t in times)


def parse_ip(data):
    """IPv4/IPv6 paketdan (src, dst, protokol, port, bayroq yoki tur) ajratadi."""
    if len(data) < 20:
        return None
    version = data[0] >> 4
    if version == 4:
        offset = (data[0] & 0x0F) * 4
        if offset < 20 or struct.unpack_from("!H", data, 6)[0] & 0x1FFF:
            return None
        proto = data[9]
        src, dst = socket.inet_ntop(socket.AF_INET, data[12:16]), socket.inet_ntop(socket.AF_INET, data[16:20])
    elif version == 6 and len(data) >= 40:
        offset, proto = 40, data[6]
        src, dst = socket.inet_ntop(socket.AF_INET6, data[8:24]), socket.inet_ntop(socket.AF_INET6, data[24:40])
    else:
        return None
    body = data[offset:]
    if proto == socket.IPPROTO_TCP and len(body) >= 14:
        return src, dst, "tcp", struct.unpack_from("!H", body, 2)[0], body[13] & 0x3F
    if proto == socket.IPPROTO_UDP and len(body) >= 4:
        return src, dst, "udp", struct.unpack_from("!H", body, 2)[0], 0
    if proto in (socket.IPPROTO_ICMP, socket.IPPROTO_ICMPV6) and body:
        return src, dst, "icmp", 0, body[0]
    return None


def parse_arp(data):
    """ARP paketdan (yuboruvchi IP, yuboruvchi MAC) ajratadi."""
    if len(data) < 28 or data[:6] != b"\x00\x01\x08\x00\x06\x04":
        return None
    return socket.inet_ntoa(data[14:18]), ":".join(f"{b:02x}" for b in data[8:14])


class PacketDetector:
    """report(kod, manba, port, izoh) chaqiruvi orqali topilmalarni uzatadi."""

    def __init__(self, limits, report, trap_ports=(), ephemeral=32768):
        self.report = report
        self.trap_ports = trap_ports
        self.ephemeral = ephemeral
        self.gateways = {}
        self.lock = threading.Lock()
        self.set_limits(limits)

    def set_limits(self, limits):
        with self.lock:
            self.ports = Counter(*limits["port_scan"], distinct=True)
            self.stealth = Counter(*limits["stealth_scan"], distinct=True)
            self.syn = Counter(*limits["syn_flood"])
            self.syn_total = Counter(*limits["syn_flood_total"])
            self.icmp = Counter(*limits["icmp_flood"])

    def forget(self, src):
        with self.lock:
            for counter in (self.ports, self.stealth, self.syn, self.icmp):
                counter.forget(src)

    def packet(self, parsed, now):
        findings = []
        with self.lock:
            self._inspect(parsed, now, findings)
        for finding in findings:
            self.report(*finding)

    def _inspect(self, parsed, now, out):
        src, _, proto, port, flags = parsed
        if proto == "icmp":
            if flags in (8, 128) and self.icmp.hit(src, now):
                out.append(("ICMP_FLOOD", src, None, f"{self.icmp.window} s ichida {self.icmp.limit}+ ping"))
            return
        if proto == "udp":
            # Vaqtinchalik portlarga kelgan paketlar odatda oddiy javoblar (DNS, QUIC).
            if port < self.ephemeral and self.ports.hit(src, now, ("udp", port)):
                out.append(("PORT_SCAN", src, port, self._ports_text()))
            return
        if flags & (ACK | RST):
            return
        if not flags & SYN:
            if self.stealth.hit(src, now, port):
                name = {0: "NULL", FIN: "FIN", FIN | PSH | URG: "XMAS"}.get(flags, "g'ayrioddiy bayroq")
                out.append(("STEALTH_SCAN", src, port, f"{name} paketlari, {self.stealth.limit}+ port"))
            return
        if port in self.trap_ports:
            out.append(("TRAP_PORT", src, port, f"Yopiq tuzoq port {port}"))
        if self.ports.hit(src, now, ("tcp", port)):
            out.append(("PORT_SCAN", src, port, self._ports_text()))
        if self.syn.hit((src, port), now):
            out.append(("SYN_FLOOD", src, port, f"{self.syn.window} s ichida {self.syn.limit}+ SYN"))
        elif self.syn_total.hit(port, now):
            text = f"{self.syn_total.window} s ichida {self.syn_total.limit}+ SYN, manbalar ko'p"
            out.append(("SYN_FLOOD_TOTAL", None, port, text))

    def _ports_text(self):
        return f"{self.ports.window} s ichida {self.ports.limit}+ port"

    def arp(self, ip, mac, own_ips, own_macs, gateways):
        """Shlyuz yoki o'z manzilimiz uchun begona MAC paydo bo'lganini aniqlaydi."""
        if ip in own_ips:
            if mac not in own_macs:
                self.report("ARP_SPOOF", ip, None, f"Bizning IP manzilni {mac} o'ziniki deb e'lon qildi")
        elif ip in gateways:
            known = self.gateways.setdefault(ip, mac)
            if known != mac:
                self.report("ARP_SPOOF", ip, None, f"Shlyuz MAC manzili o'zgardi: {known} > {mac}")
