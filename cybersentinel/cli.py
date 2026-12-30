"""Buyruq satri."""

import argparse
import os
import signal
import sys
import threading
from pathlib import Path

from . import __version__
from . import config as cfg
from .commands import Commands, help_text
from .console import Client, Console, ConsoleError
from .engine import Engine
from .server import ControlServer, panel_server, panel_token, serve

STATE_DIR = Path(os.environ.get("CYBERSENTINEL_STATE", "/var/lib/cybersentinel"))
SOCKET = Path(os.environ.get("CYBERSENTINEL_SOCKET", "/run/cybersentinel/control.sock"))


def run(args):
    config = cfg.load(args.config)
    if args.mode:
        config.mode = args.mode
    try:
        Client(SOCKET)
    except ConsoleError:
        pass
    else:
        raise ConsoleError("CyberSentinel allaqachon ishlayapti. Konsol: sudo cybersentinel console")
    stop = threading.Event()
    for name in (signal.SIGTERM, signal.SIGHUP):
        signal.signal(name, lambda *_: stop.set())
    engine = Engine(config, STATE_DIR)
    commands = Commands(engine)
    control = panel = None
    try:
        engine.start()
        control = ControlServer(SOCKET, engine, commands)
        serve(control)
        if config.panel_enabled:
            panel = panel_server(config.panel_port, engine, commands, panel_token(STATE_DIR))
            serve(panel)
        print(f"CyberSentinel {__version__} ishga tushdi, rejim: {engine.mode}", flush=True)
        if args.headless:
            stop.wait()
        else:
            print("Veb-panel havolasi: sudo cybersentinel panel")
            signal.signal(signal.SIGTERM, lambda *_: (_ for _ in ()).throw(EOFError()))
            Console(Client(SOCKET)).loop()
    except KeyboardInterrupt:
        pass
    finally:
        for server in (control, panel):
            if server:
                server.shutdown()
                server.server_close()
        SOCKET.unlink(missing_ok=True)
        engine.stop()
        print("CyberSentinel to'xtadi, bloklash o'chirildi", flush=True)


def panel(args):
    config = cfg.load(args.config)
    if not config.panel_enabled:
        raise ConsoleError("Panel sozlamalarda o'chirilgan")
    Client(SOCKET)
    print(f"http://127.0.0.1:{config.panel_port}/#{panel_token(STATE_DIR)}")
    print("Havoladagi kalitni hech kimga bermang.", file=sys.stderr)


def main(argv=None):
    parser = argparse.ArgumentParser(prog="cybersentinel", description="CyberSentinel: hujumlarni aniqlash va bloklash. Hackers Hub")
    parser.add_argument("--version", action="version", version=f"CyberSentinel {__version__}")
    parser.add_argument("--config", default=str(cfg.CONFIG_PATH), help="sozlamalar fayli")
    sub = parser.add_subparsers(dest="command")
    start = sub.add_parser("run", help="ishga tushirish va konsolni ochish")
    start.add_argument("--headless", action="store_true", help="konsolsiz, xizmat sifatida")
    start.add_argument("--mode", choices=("monitor", "protect"), help="rejim")
    shell = sub.add_parser("console", help="ishlab turgan himoyaga ulanish")
    shell.add_argument("--mask", action="store_true", help="IP manzillarni yashirish")
    one = sub.add_parser("exec", help="bitta konsol buyrug'ini bajarish")
    one.add_argument("line", nargs="+")
    sub.add_parser("panel", help="veb-panel havolasini ko'rsatish")
    sub.add_parser("check", help="sozlamalar faylini tekshirish")
    about = sub.add_parser("help", help="barcha buyruqlar va misollar")
    about.add_argument("name", nargs="?")
    args = parser.parse_args(argv)
    try:
        if args.command in (None, "help"):
            print(help_text(getattr(args, "name", None)))
            return 0
        if args.command == "check":
            config = cfg.load(args.config)
            print(f"Sozlamalar to'g'ri. Rejim: {config.mode}, profil: {config.profile}")
            return 0
        if not sys.platform.startswith("linux"):
            raise ConsoleError("CyberSentinel faqat Linux'da ishlaydi")
        if os.geteuid() != 0:
            raise ConsoleError(f"Root huquqi kerak: sudo cybersentinel {args.command}")
        if args.command == "run":
            run(args)
        elif args.command == "console":
            Console(Client(SOCKET), args.mask).loop()
        elif args.command == "panel":
            panel(args)
        else:
            reply = Client(SOCKET).ask(cmd=" ".join(args.line))
            print(reply["text"], file=sys.stdout if reply["ok"] else sys.stderr)
            return 0 if reply["ok"] else 1
    except (ConsoleError, cfg.ConfigError, RuntimeError, ValueError, OSError) as exc:
        print(f"Xato: {exc}", file=sys.stderr)
        return 1
    return 0
