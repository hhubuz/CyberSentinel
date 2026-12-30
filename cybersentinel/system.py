"""Tarmoq ma'lumotlari, paket sensori va nftables."""

import array
import ipaddress
import json
import select
import socket
import struct
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path

from .detect import parse_arp, parse_ip

ETH_P_IP, ETH_P_ARP, ETH_P_IPV6 = 0x0800, 0x0806, 0x86DD
SO_ATTACH_FILTER = 26


def run(command, text=None):
    result = subprocess.run(command, input=text, text=True, capture_output=True, timeout=10)
    if result.returncode:
        raise RuntimeError((result.stderr.strip() or f"{command[0]} xatosi").splitlines()[0])
    return result.stdout


@dataclass
class Network:
    own: set = field(default_factory=set)
    macs: set = field(default_factory=set)
    gateways: set = field(default_factory=set)
    resolvers: set = field(default_factory=set)

    @classmethod
    def read(cls, interface=""):
        net = cls()
        for link in json.loads(run(["ip", "-j", "addr"]) or "[]"):
            if link.get("address"):
                net.macs.add(link["address"].lower())
            if interface and link.get("ifname") != interface:
                continue
            net.own.update(a["local"] for a in link.get("addr_info", []) if a.get("local"))
        for family in ("-4", "-6"):
            for route in json.loads(run(["ip", "-j", family, "route", "show", "default"]) or "[]"):
                hops = [route, *route.get("nexthops", [])]
                net.gateways.update(h["gateway"] for h in hops if h.get("gateway"))
        try:
            for line in Path("/etc/resolv.conf").read_text().splitlines():
                parts = line.split()
                if len(parts) > 1 and parts[0] == "nameserver":
                    net.resolvers.add(parts[1].split("%")[0])
        except OSError:
            pass
        return net

    def protected(self, ip):
        """Bloklash tarmoqni uzib qo'yadigan manzil bo'lsa sababini qaytaradi."""
        address = ipaddress.ip_address(ip)
        if address.is_loopback or address.is_multicast or address.is_unspecified or ip == "255.255.255.255":
            return "maxsus manzil"
        if ip in self.own:
            return "shu kompyuterning o'z manzili"
        if ip in self.gateways:
            return "tarmoq shlyuzi (router)"
        if ip in self.resolvers:
            return "DNS server"
        return None


def ephemeral_start():
    try:
        return int(Path("/proc/sys/net/ipv4/ip_local_port_range").read_text().split()[0])
    except (OSError, ValueError, IndexError):
        return 32768


def traffic(interface=""):
    """(qabul qilingan, yuborilgan) baytlar."""
    rx = tx = 0
    for line in Path("/proc/net/dev").read_text().splitlines()[2:]:
        name, _, values = line.partition(":")
        name, values = name.strip(), values.split()
        if name == interface or (not interface and name != "lo"):
            rx += int(values[0])
            tx += int(values[8])
    return rx, tx


def _program(version, ephemeral):
    """Yadro filtri: faqat ICMP, UDP so'rovlari va ACK bayrog'isiz TCP paketlari o'tadi."""
    ld_b, ld_h, ldx_len, ind_b, ind_h = 0x30, 0x28, 0xB1, 0x50, 0x48
    jeq, jge, jset, ret, ldx_imm = 0x15, 0x35, 0x45, 0x06, 0x01
    if version == 4:
        head = [(ld_b, 0, 0, 9), (jeq, 9, 0, 1), (ld_h, 0, 0, 6), (jset, 8, 0, 0x1FFF), (ldx_len, 0, 0, 0), (ld_b, 0, 0, 9)]
        icmp = 1
    else:
        head = [(ld_b, 0, 0, 6), (jeq, 6, 0, 58), (ldx_imm, 0, 0, 40)]
        icmp = 58
    tail = [
        (jeq, 0, 2, 17),
        (ind_h, 0, 0, 2),
        (jge, 3, 2, ephemeral),
        (jeq, 0, 2, 6),
        (ind_b, 0, 0, 13),
        (jset, 0, 1, 0x10),
        (ret, 0, 0, 0),
        (ret, 0, 0, 256),
    ]
    # O'tish manzillari dastur uzunligidan hisoblanadi.
    code = head + tail
    accept, reject = len(code) - 1, len(code) - 2
    fixed = []
    for index, (op, jt, jf, k) in enumerate(code):
        if op == jeq and k == icmp and index < len(head):
            jt, jf = accept - index - 1, 0
        elif op == jset and k == 0x1FFF:
            jt, jf = reject - index - 1, 0
        elif op == jge:
            jt, jf = reject - index - 1, accept - index - 1
        elif op == jeq and k == 6:
            jt, jf = 0, reject - index - 1
        elif op == jset and k == 0x10:
            jt, jf = reject - index - 1, accept - index - 1
        fixed.append(struct.pack("HBBI", op, jt, jf, k))
    return b"".join(fixed), len(fixed)


class Capture:
    """Xom soketlar orqali kiruvchi paketlarni o'qiydi. Tashqi kutubxona kerak emas."""

    def __init__(self, interface="", ephemeral=32768):
        self.sockets = {}
        self.seen = 0
        for proto in (ETH_P_IP, ETH_P_IPV6, ETH_P_ARP):
            # Bitta interfeys tanlanmagan bo'lsa, soket barcha interfeyslarni eshitadi.
            sock = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, 0 if interface else socket.htons(proto))
            if proto != ETH_P_ARP:
                code, count = _program(4 if proto == ETH_P_IP else 6, ephemeral)
                buffer = array.array("B", code)
                sock.setsockopt(socket.SOL_SOCKET, SO_ATTACH_FILTER, struct.pack("HL", count, buffer.buffer_info()[0]))
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 << 20)
            sock.setblocking(False)
            if interface:
                sock.bind((interface, proto))
            self.sockets[sock] = proto

    def loop(self, stop, engine):
        """O'z manzilimizga kelgan paketlarni detektorga uzatadi."""
        while not stop.is_set():
            ready, _, _ = select.select(list(self.sockets), [], [], 0.5)
            now = time.monotonic()
            for sock in ready:
                for _ in range(512):
                    try:
                        data = sock.recv(256)
                    except BlockingIOError:
                        break
                    self.seen += 1
                    if self.sockets[sock] == ETH_P_ARP:
                        if arp := parse_arp(data):
                            net = engine.net
                            engine.packets.arp(*arp, net.own, net.macs, net.gateways)
                    elif (parsed := parse_ip(data)) and parsed[1] in engine.net.own and parsed[0] not in engine.net.own:
                        engine.packets.packet(parsed, now)

    def close(self):
        for sock in self.sockets:
            sock.close()


class Firewall:
    """Alohida nftables jadvali. Mavjud firewall qoidalariga tegmaydi."""

    TABLE = "inet cybersentinel"

    def start(self):
        run(["nft", "-f", "-"], f"""
add table {self.TABLE}
delete table {self.TABLE}
table {self.TABLE} {{
  counter dropped {{ }}
  set ban4 {{ type ipv4_addr; flags timeout; }}
  set ban6 {{ type ipv6_addr; flags timeout; }}
  chain input {{
    type filter hook input priority -150; policy accept;
    ip saddr @ban4 counter name dropped drop
    ip6 saddr @ban6 counter name dropped drop
  }}
  chain forward {{
    type filter hook forward priority -150; policy accept;
    ip saddr @ban4 counter name dropped drop
    ip6 saddr @ban6 counter name dropped drop
  }}
}}
""")

    @staticmethod
    def _element(ip):
        address = ipaddress.ip_address(ip)
        return f"cybersentinel ban{address.version}", str(address)

    def ban(self, ip, seconds):
        where, ip = self._element(ip)
        # Avval qo'shib keyin o'chirish: element bor-yo'qligidan qat'i nazar vaqt yangilanadi.
        run(["nft", "-f", "-"], f"""
add element inet {where} {{ {ip} }}
delete element inet {where} {{ {ip} }}
add element inet {where} {{ {ip} timeout {int(seconds)}s }}
""")

    def unban(self, ip):
        where, ip = self._element(ip)
        run(["nft", "-f", "-"], f"add element inet {where} {{ {ip} }}\ndelete element inet {where} {{ {ip} }}\n")

    def dropped(self):
        data = json.loads(run(["nft", "-j", "list", "counter", *self.TABLE.split(), "dropped"]))
        return next((item["counter"]["packets"] for item in data["nftables"] if "counter" in item), 0)

    def stop(self):
        run(["nft", "-f", "-"], f"add table {self.TABLE}\ndelete table {self.TABLE}\n")
