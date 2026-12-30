"""Terminal konsoli."""

import json
import re
import shutil
import socket
import sys
import time

from . import __version__
from .commands import CLIENT_NAMES, NAMES, clock
from .detect import KINDS

BANNER = r"""
   ______      __              _____            __  _            __
  / ____/_  __/ /_  ___  _____/ ___/___  ____  / /_(_)___  ___  / /
 / /   / / / / __ \/ _ \/ ___/\__ \/ _ \/ __ \/ __/ / __ \/ _ \/ /
/ /___/ /_/ / /_/ /  __/ /   ___/ /  __/ / / / /_/ / / / /  __/ /
\____/\__, /_.___/\___/_/   /____/\___/_/ /_/\__/_/_/ /_/\___/_/
     /____/
"""
GOLD, GREEN, RED, DIM, BOLD, RESET = "\033[33m", "\033[32m", "\033[31m", "\033[2m", "\033[1m", "\033[0m"
IPV4 = re.compile(r"\b(\d{1,3})\.(\d{1,3})\.\d{1,3}\.\d{1,3}\b")
IPV6 = re.compile(r"\b[0-9a-fA-F]{1,4}(?::[0-9a-fA-F]{0,4}){2,7}(?![\w:])")

class ConsoleError(Exception):
    pass


def hide(text):
    """IP va MAC manzillarni yashiradi, soatlarga tegmaydi."""
    text = IPV4.sub(r"\1.\2.x.x", text)
    return IPV6.sub(lambda m: m[0] if re.fullmatch(r"\d\d:\d\d:\d\d", m[0]) else m[0].split(":")[0] + ":x:x", text)


class Client:
    def __init__(self, path):
        self.sock = socket.socket(socket.AF_UNIX)
        try:
            self.sock.connect(str(path))
        except PermissionError:
            raise ConsoleError("Ruxsat yo'q. sudo bilan ishga tushiring") from None
        except OSError:
            raise ConsoleError("CyberSentinel ishlamayapti. Ishga tushirish: sudo systemctl start cybersentinel") from None
        self.file = self.sock.makefile("rb")

    def ask(self, **request):
        try:
            self.sock.sendall(json.dumps(request).encode() + b"\n")
            line = self.file.readline()
        except OSError:
            line = b""
        if not line:
            raise ConsoleError("CyberSentinel bilan aloqa uzildi")
        return json.loads(line)


class Console:
    def __init__(self, client, mask=False):
        self.client, self.masked = client, mask
        self.color = sys.stdout.isatty()

    def paint(self, text, code):
        return f"{code}{text}{RESET}" if self.color else text

    def show(self, text, ok=True):
        if self.masked:
            text = hide(text)
        if not ok:
            text = self.paint(text, RED)
        elif self.color:
            text = re.sub(r"\bbloklandi\b", f"{RED}\\g<0>{RESET}", text)
            text = re.sub(r"\b(kuzatildi|ogohlantirildi)\b", f"{GOLD}\\g<0>{RESET}", text)
            text = re.sub(r"\bishlayapti\b", f"{GREEN}\\g<0>{RESET}", text)
        print(text)

    def banner(self):
        if shutil.get_terminal_size().columns >= 70:
            print(self.paint(BANNER.strip("\n"), GREEN))
        print(self.paint(f"HACKERS HUB  CyberSentinel {__version__}", GOLD + BOLD))
        print(self.paint("Sharing Skills. Building Security.  Buyruqlar: help", DIM), "\n")

    def watch(self):
        events = self.client.ask(after=0)["events"]
        last = events[0]["id"] if events else 0
        print("Hodisalar kutilmoqda, to'xtatish: Ctrl+C")
        try:
            while True:
                for event in reversed(self.client.ask(after=last)["events"]):
                    last = event["id"]
                    port = f":{event['port']}" if event["port"] else ""
                    title = KINDS[event["kind"]][0]
                    self.show(f"{clock(event['ts'])}  {title}  {event['src'] or '-'}{port}  {event['action']}  {event['detail']}")
                time.sleep(0.5)
        except KeyboardInterrupt:
            print()

    def execute(self, line):
        """False qaytarsa, konsol yopiladi."""
        name = line.strip().lower()
        if name in ("exit", "quit"):
            return False
        if name == "clear":
            print("\033[2J\033[H", end="")
        elif name == "mask":
            self.masked = not self.masked
            print("IP manzillar yashirildi" if self.masked else "IP manzillar ko'rsatiladi")
        elif name == "watch":
            self.watch()
        elif name:
            reply = self.client.ask(cmd=line)
            self.show(reply["text"], reply["ok"])
        return True

    def loop(self):
        try:
            import readline

            words = sorted([*NAMES, *CLIENT_NAMES])
            readline.set_completer(lambda text, i: ([w + " " for w in words if w.startswith(text)] + [None])[i])
            readline.parse_and_bind("tab: complete")
        except ImportError:
            pass
        self.banner()
        # \001 va \002 readline'ga rang kodlari joy egallamasligini bildiradi.
        prompt = f"\001{GOLD}\002sentinel\001{RESET}\002 > " if self.color else "sentinel > "
        while True:
            try:
                if not self.execute(input(prompt)):
                    return
            except KeyboardInterrupt:
                print()
            except EOFError:
                print()
                return
