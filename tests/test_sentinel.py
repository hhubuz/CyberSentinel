import ipaddress
import json
import socket
import struct
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest.mock import patch

from cybersentinel import config, logs, notify, system
from cybersentinel.commands import CLIENT_NAMES, GROUPS, NAMES, Commands
from cybersentinel.console import hide
from cybersentinel.detect import ACK, FIN, PSH, SYN, URG, parse_arp, parse_ip
from cybersentinel.engine import Engine, human
from cybersentinel.server import ControlServer, panel_server, panel_token, serve

BAD, OWN, GW = "203.0.113.7", "198.51.100.10", "198.51.100.1"


class FakeFirewall:
    def __init__(self):
        self.active = {}

    def ban(self, ip, seconds):
        self.active[ip] = seconds

    def unban(self, ip):
        self.active.pop(ip)

    def dropped(self):
        return 0


def ip4(proto, body, src=BAD, dst=OWN, fragment=0):
    head = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(body), 1, fragment, 64, proto, 0, socket.inet_aton(src), socket.inet_aton(dst))
    return head + body


def ip6(proto, body):
    addresses = socket.inet_pton(socket.AF_INET6, "2001:db8::7") + socket.inet_pton(socket.AF_INET6, "2001:db8::1")
    return struct.pack("!IHBB", 0x60000000, len(body), proto, 64) + addresses + body


def tcp(port, flags):
    return struct.pack("!HHIIBBHHH", 40000, port, 1, 0, 0x50, flags, 1024, 0, 0)


def udp(port):
    return struct.pack("!HHHH", 53, port, 8, 0)


class Base(unittest.TestCase):
    def make(self, mode="protect", **options):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        cfg = config.Config(mode=mode, **options)
        engine = Engine(cfg, Path(folder.name) / "state", FakeFirewall(), system.Network({OWN}, set(), {GW}, {"9.9.9.9"}))
        self.addCleanup(engine.store.close)
        return engine

    def kinds(self, engine):
        return [e["kind"] for e in reversed(engine.store.events(100))]


class PacketTests(Base):
    def scan(self, engine, count=20, flags=SYN, src=BAD, start=1.0):
        for port in range(1, count + 1):
            engine.packets.packet((src, OWN, "tcp", port, flags), start + port / 100)

    def test_parsing(self):
        self.assertEqual(parse_ip(ip4(6, tcp(22, SYN))), (BAD, OWN, "tcp", 22, SYN))
        self.assertEqual(parse_ip(ip6(17, udp(53))), ("2001:db8::7", "2001:db8::1", "udp", 53, 0))
        self.assertEqual(parse_ip(ip4(1, b"\x08\0\0\0"))[4], 8)
        for junk in (b"", b"\x45" * 10, b"\x4f" + b"\0" * 25, b"\xff" * 60, ip4(6, b"\0" * 5), ip4(6, tcp(22, SYN), fragment=5)):
            self.assertIsNone(parse_ip(junk))
        self.assertIsNone(parse_arp(b"\0" * 28))

    def test_kernel_filter(self):
        import array

        cases = [
            (4, ip4(6, tcp(22, SYN)), True), (4, ip4(6, tcp(22, ACK)), False), (4, ip4(6, tcp(22, SYN | ACK)), False),
            (4, ip4(6, tcp(22, 0)), True), (4, ip4(17, udp(161)), True), (4, ip4(17, udp(40000)), False),
            (4, ip4(1, b"\x08" + b"\0" * 7), True), (4, ip4(47, b"\0" * 20), False), (4, ip4(6, tcp(22, SYN), fragment=9), False),
            (6, ip6(6, tcp(22, SYN)), True), (6, ip6(6, tcp(22, ACK)), False), (6, ip6(17, udp(161)), True),
            (6, ip6(17, udp(40000)), False), (6, ip6(58, b"\x80" + b"\0" * 7), True), (6, ip6(0, b"\0" * 20), False),
        ]
        for version, packet, expected in cases:
            sender, receiver = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
            with sender, receiver:
                code, count = system._program(version, 32768)
                buffer = array.array("B", code)
                receiver.setsockopt(socket.SOL_SOCKET, system.SO_ATTACH_FILTER, struct.pack("HL", count, buffer.buffer_info()[0]))
                receiver.setblocking(False)
                try:
                    sender.send(packet)
                    got = bool(receiver.recv(512))
                except OSError:
                    got = False
                self.assertEqual(got, expected, (version, packet.hex()))

    def test_port_scan_blocks_once_and_escalates(self):
        engine = self.make()
        self.scan(engine)
        self.assertEqual(self.kinds(engine), ["PORT_SCAN"])
        self.assertEqual(engine.firewall.active, {BAD: 600})
        engine.unblock(BAD)
        self.scan(engine)
        self.assertEqual(engine.firewall.active, {BAD: 1200})

    def test_slow_or_normal_traffic_is_quiet(self):
        engine = self.make()
        for i in range(100):
            engine.packets.packet((BAD, OWN, "tcp", 443, SYN), i)
            engine.packets.packet((BAD, OWN, "udp", 40000 + i, 0), i / 100)
            engine.packets.packet((BAD, OWN, "tcp", i, SYN), i * 2)
        self.assertEqual(self.kinds(engine), [])

    def test_stealth_flood_and_trap(self):
        engine = self.make(trap_ports=frozenset({23}))
        self.scan(engine, 5, FIN | PSH | URG)
        for i in range(60):
            engine.packets.packet(("203.0.113.8", OWN, "icmp", 0, 8), i / 100)
        for i in range(250):
            engine.packets.packet(("203.0.113.9", OWN, "tcp", 80, SYN), i / 100)
        engine.packets.packet(("203.0.113.10", OWN, "tcp", 23, SYN), 1)
        self.assertEqual(self.kinds(engine), ["STEALTH_SCAN", "ICMP_FLOOD", "SYN_FLOOD", "TRAP_PORT"])
        self.assertEqual(len(engine.firewall.active), 4)

    def test_spoofed_flood_uses_bounded_memory(self):
        engine = self.make()
        for i in range(30000):
            engine.packets.packet((str(ipaddress.ip_address(0x0B000000 + i)), OWN, "tcp", 80, SYN), i / 10000)
        self.assertEqual(self.kinds(engine), ["SYN_FLOOD_TOTAL"])
        self.assertLessEqual(len(engine.packets.ports.keys), 20000)
        self.assertEqual(engine.firewall.active, {})

    def test_never_blocks_gateway_or_trusted(self):
        engine = self.make(allowlist=[config.parse_network("192.0.2.0/24")])
        for src in (GW, "9.9.9.9", "192.0.2.5"):
            self.scan(engine, src=src)
            with self.assertRaises(ValueError):
                engine.block(src)
        self.assertEqual(engine.firewall.active, {})
        self.assertEqual(len(self.kinds(engine)), 3)

    def test_monitor_mode_only_records(self):
        engine = self.make("monitor")
        self.scan(engine)
        self.assertEqual(self.kinds(engine), ["PORT_SCAN"])
        self.assertEqual(engine.firewall.active, {})

    def test_arp(self):
        engine = self.make()
        for mac in ("02:00:00:00:00:01", "02:00:00:00:00:01", "02:00:00:00:00:66"):
            engine.packets.arp(GW, mac, {OWN}, set(), {GW})
        engine.packets.arp(OWN, "02:00:00:00:00:66", {OWN}, {"02:00:00:00:00:10"}, {GW})
        self.assertEqual(self.kinds(engine), ["ARP_SPOOF", "ARP_SPOOF"])


class LogTests(Base):
    def test_ssh_brute_force(self):
        engine = self.make()
        for i in range(5):
            engine.ssh.message(f"Failed password for invalid user test from {BAD} port {4000 + i} ssh2", i)
        self.assertIn(BAD, engine.firewall.active)

    def test_ssh_username_cannot_forge_address(self):
        engine = self.make()
        for i in range(9):
            engine.ssh.message(f"Failed password for invalid user x from 192.0.2.1 port 22 ssh2 from {BAD} port {4000 + i} ssh2", i)
        self.assertEqual(list(engine.firewall.active), [BAD])

    def test_ssh_failure_and_close_count_once(self):
        engine = self.make()
        for i in range(4):
            engine.ssh.message(f"Failed password for root from {BAD} port {4000 + i} ssh2", i)
            engine.ssh.message(f"Connection closed by authenticating user root {BAD} port {4000 + i} [preauth]", i)
        self.assertEqual(self.kinds(engine), [])
        engine.ssh.message(f"Accepted password for root from {BAD} port 4100 ssh2", 5)
        self.assertEqual(self.kinds(engine), ["SSH_ACCESS"])

    def test_syslog_prefix_must_be_sshd(self):
        good = "Dec 30 10:00:00 host sshd[12]: Failed password for root from 203.0.113.7 port 1 ssh2"
        self.assertTrue(logs.SYSLOG_SSHD.match(good))
        self.assertTrue(logs.SYSLOG_SSHD.match("2026-12-30T10:00:00.123+05:00 host sshd-session[12]: x"))
        self.assertIsNone(logs.SYSLOG_SSHD.match("Dec 30 10:00:00 host app[1]: sshd[12]: Failed password"))

    def test_web(self):
        engine = self.make()
        line = '{} - - [30/Dec/2026:10:00:00 +0500] "GET {} HTTP/1.1" {} 10 "-" "Mozilla/5.0"'
        for path in ("/", "/search?q=select+a+union+card", "/union/select-courses", "/a?x=1;id=5", "/blog/onload-event"):
            engine.web.line(line.format(BAD, path, 200), 1)
        self.assertEqual(self.kinds(engine), [])
        attacks = ("/?id=1%27+OR+1=1", "/?q=%253Cscript%253E", "/..%2f..%2f..%2fetc/passwd")
        for path in attacks:
            engine.web.line(line.format(BAD, path, 200), 2)
        self.assertEqual(self.kinds(engine), ["WEB_PROBE", "WEB_ATTACK"])
        for i in range(45):
            engine.web.line(line.format("203.0.113.8", f"/p{i}", 404), 3)
        self.assertIn("203.0.113.8", engine.firewall.active)

    def test_follow_handles_rotation(self):
        with tempfile.TemporaryDirectory() as folder:
            path, stop, got = Path(folder) / "log", threading.Event(), []
            path.write_text("old\n")
            thread = threading.Thread(target=lambda: got.extend(logs.follow(path, stop, 0.02)))
            thread.start()
            time.sleep(0.1)
            with path.open("a") as out:
                out.write("one\ntw")
                out.flush()
                time.sleep(0.1)
                out.write("o\n")
            time.sleep(0.1)
            path.rename(Path(folder) / "log.1")
            path.write_text("three\n")
            time.sleep(0.15)
            stop.set()
            thread.join(2)
            self.assertEqual(got, ["one", "two", "three"])


class ConsoleTests(Base):
    def test_commands(self):
        engine = self.make()
        run = Commands(engine).run
        for line in ("help", "status", "events", "events 5 PORT_SCAN", "top", "blocked", "allow", "mode", "limits", "kinds", "version", f"info {BAD}"):
            self.assertTrue(run(line)[0], line)
        self.assertEqual(run(f"block {BAD} 1h"), (True, f"{BAD} 1 soatga bloklandi"))
        self.assertTrue(run("allow add 203.0.113.0/24")[0])
        self.assertEqual(engine.firewall.active, {})
        self.assertFalse(run(f"block {BAD}")[0])
        self.assertTrue(run("allow del 203.0.113.0/24")[0])
        for line in ("block", "block x", f"block {BAD} 0", f"block {GW}", "block ::1", "unblock 192.0.2.1", "allow add 0.0.0.0/0",
                     "limit port_scan 1/1", "limit nope 5/5", "mode off", "rm -rf /", "__init__", 'block "', "do_help", "events a b c"):
            self.assertFalse(run(line)[0], line)
        for kind in ("json", "csv"):
            self.assertTrue(run(f"export {kind}")[0])

    def test_help_is_complete(self):
        """Har bir buyruq help ro'yxatida va misollari ishlaydigan bo'lishi kerak."""
        run = Commands(self.make()).run
        text = run("help")[1]
        for name in [*NAMES, *CLIENT_NAMES]:
            self.assertIn(f"\n  {name}", text)
            self.assertTrue(run(f"help {name}")[0], name)
        implemented = {name[3:] for name in dir(Commands) if name.startswith("do_")}
        self.assertEqual(implemented, set(NAMES))
        for title, rows in GROUPS[:3]:
            for _, _, example in rows:
                self.assertTrue(run(example)[0], example)

    def test_masking(self):
        text = hide("30.12 10:20:30 203.0.113.7 02:00:00:00:00:66 2001:db8::7")
        self.assertEqual(text, "30.12 10:20:30 203.0.x.x 02:x:x 2001:x:x")

    def test_human(self):
        self.assertEqual([human(x) for x in (0, 59, 600, 3700, 90000)], ["0 soniya", "59 soniya", "10 daqiqa", "1 soat 1 daqiqa", "1 kun 1 soat"])

    def test_control_socket(self):
        engine = self.make()
        path = engine.state_dir / "c.sock"
        server = ControlServer(path, engine, Commands(engine))
        serve(server)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        with socket.socket(socket.AF_UNIX) as sock:
            sock.connect(str(path))
            stream = sock.makefile("rwb")
            for request, field in ((b'{"cmd":"version"}', "ok"), (b"[1]", "ok"), (b"junk", "ok"), (b'{"after":0}', "events")):
                stream.write(request + b"\n")
                stream.flush()
                self.assertIn(field, json.loads(stream.readline()))


class PanelTests(Base):
    def test_access(self):
        engine = self.make()
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
        token = panel_token(engine.state_dir)
        server = panel_server(port, engine, Commands(engine), token)
        serve(server)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

        def call(path, key=token, host=None, body=None):
            request = urllib.request.Request(f"http://127.0.0.1:{port}{path}", body, {"Authorization": f"Bearer {key}"})
            if host:
                request.add_header("Host", host)
            try:
                with opener.open(request, timeout=3) as response:
                    return response.status, response.read()
            except urllib.error.HTTPError as exc:
                exc.close()
                return exc.code, b""

        self.assertEqual(call("/")[0], 200)
        self.assertEqual(call("/api/state")[0], 200)
        self.assertEqual(call("/api/state", key="x")[0], 401)
        self.assertEqual(call("/api/command", key="", body=b'{"cmd":"status"}')[0], 401)
        self.assertEqual(call("/api/state", host="evil.example")[0], 403)
        self.assertEqual(call("/../config.py")[0], 404)
        self.assertEqual(call("/api/command", body=b"[]")[0], 400)
        self.assertTrue(json.loads(call("/api/command", body=b'{"cmd":"version"}')[1])["ok"])


class ConfigTests(unittest.TestCase):
    def read(self, text):
        with tempfile.NamedTemporaryFile("w", suffix=".conf") as file:
            file.write(text)
            file.flush()
            return config.load(file.name)

    def test_shipped_config(self):
        cfg = config.load(Path(__file__).parent.parent / "packaging" / "cybersentinel.conf")
        self.assertEqual((cfg.mode, cfg.profile, cfg.panel_port), ("monitor", "standard", 8765))

    def test_errors(self):
        for text in ("[general]\nmode=x", "[nope]\na=1", "[general]\nmodee=monitor", "[limits]\nport_scan=5", "[general]\ntrap_ports=99999",
                     "[panel]\nport=80", "[telegram]\ntoken=a", "[general]\nallowlist=abc", "[ban]\nduration=0", "broken"):
            with self.assertRaises(config.ConfigError, msg=text):
                self.read(text)

    def test_overrides(self):
        cfg = self.read("[general]\nprofile=lab\n[limits]\nport_scan = 9/9\n[ban]\nduration=1h")
        self.assertEqual((cfg.limits["port_scan"], cfg.limits["icmp_flood"], cfg.ban_seconds), ((9, 9), (4, 10), 3600))


class TelegramTests(unittest.TestCase):
    def test_error_hides_token(self):
        bot = notify.Telegram("SECRET", "1")
        with patch("urllib.request.urlopen", side_effect=urllib.error.URLError("https://api/botSECRET")):
            bot.send("x")
        self.assertTrue(bot.error)
        self.assertNotIn("SECRET", bot.error)


if __name__ == "__main__":
    unittest.main()
