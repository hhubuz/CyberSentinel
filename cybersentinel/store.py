"""Hodisalar, bloklar va ishonchli manzillar bazasi (SQLite)."""

import csv
import json
import os
import sqlite3
import threading
import time
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS events(
  id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL NOT NULL, kind TEXT NOT NULL, severity TEXT NOT NULL,
  src TEXT, port INTEGER, detail TEXT NOT NULL, action TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS events_ts ON events(ts);
CREATE INDEX IF NOT EXISTS events_src ON events(src);
CREATE TABLE IF NOT EXISTS bans(
  ip TEXT PRIMARY KEY, started REAL NOT NULL, until REAL NOT NULL, reason TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS ban_history(ip TEXT NOT NULL, ts REAL NOT NULL);
CREATE TABLE IF NOT EXISTS allowlist(net TEXT PRIMARY KEY);
"""
FIELDS = ("id", "ts", "kind", "severity", "src", "port", "detail", "action")


class Store:
    def __init__(self, path):
        self.lock = threading.RLock()
        self.db = sqlite3.connect(str(path), check_same_thread=False, isolation_level=None)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=NORMAL")
        self.db.executescript(SCHEMA)

    def query(self, sql, *args):
        with self.lock:
            return self.db.execute(sql, args).fetchall()

    def add_event(self, kind, severity, src, port, detail, action):
        with self.lock:
            cursor = self.db.execute(
                "INSERT INTO events(ts,kind,severity,src,port,detail,action) VALUES(?,?,?,?,?,?,?)",
                (time.time(), kind, severity, src, port, detail, action),
            )
            return cursor.lastrowid

    def events(self, limit=50, after=0, src=None, kind=None):
        sql, args = "SELECT * FROM events WHERE id>?", [after]
        if src:
            sql, args = sql + " AND src=?", [*args, src]
        if kind:
            sql, args = sql + " AND kind=?", [*args, kind]
        rows = self.query(sql + " ORDER BY id DESC LIMIT ?", *args, limit)
        return [dict(zip(FIELDS, row)) for row in rows]

    def totals(self, since):
        return dict(self.query("SELECT kind,COUNT(*) FROM events WHERE ts>? GROUP BY kind", since))

    def top(self, since, limit=10):
        return self.query(
            "SELECT src,COUNT(*),MAX(ts),GROUP_CONCAT(DISTINCT kind) FROM events "
            "WHERE ts>? AND src IS NOT NULL GROUP BY src ORDER BY 2 DESC,3 DESC LIMIT ?", since, limit)

    def add_ban(self, ip, until, reason):
        now = time.time()
        with self.lock:
            self.query("INSERT OR REPLACE INTO bans VALUES(?,?,?,?)", ip, now, until, reason)
            self.query("INSERT INTO ban_history VALUES(?,?)", ip, now)

    def drop_ban(self, ip):
        self.query("DELETE FROM bans WHERE ip=?", ip)

    def bans(self):
        rows = self.query("SELECT ip,started,until,reason FROM bans WHERE until>? ORDER BY started DESC", time.time())
        return [dict(zip(("ip", "started", "until", "reason"), row)) for row in rows]

    def ban_count(self, ip, since):
        return self.query("SELECT COUNT(*) FROM ban_history WHERE ip=? AND ts>?", ip, since)[0][0]

    def allowed(self):
        return [row[0] for row in self.query("SELECT net FROM allowlist ORDER BY net")]

    def cleanup(self, days):
        now = time.time()
        self.query("DELETE FROM events WHERE ts<?", now - days * 86400)
        self.query("DELETE FROM ban_history WHERE ts<?", now - 2 * 86400)
        self.query("DELETE FROM bans WHERE until<=?", now)

    def export(self, folder, kind):
        folder = Path(folder)
        folder.mkdir(mode=0o700, exist_ok=True)
        path = folder / time.strftime(f"events-%Y%m%d-%H%M%S.{kind}")
        rows = self.events(limit=1_000_000)
        with open(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w", encoding="utf-8", newline="") as out:
            if kind == "json":
                json.dump(rows, out, ensure_ascii=False, indent=1)
            else:
                writer = csv.DictWriter(out, FIELDS)
                writer.writeheader()
                for row in rows:
                    # Jadval dasturlari '=' bilan boshlangan katakni formula deb bajarmasligi uchun.
                    row["detail"] = "'" + row["detail"] if row["detail"][:1] in "=+-@" else row["detail"]
                    writer.writerow(row)
        return path, len(rows)

    def close(self):
        with self.lock:
            self.db.close()
