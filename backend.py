"""Unprivileged backend and shared traffic collector."""
import asyncio
from collections import deque
from contextlib import closing
import json
import sqlite3
import subprocess
import time
from pathlib import Path

DB = Path("/var/lib/mivpn/web/monitor.db")
ADMIN = "/usr/local/sbin/mivpn-admin"

def rpc(action, **kwargs):
    command = ["/usr/bin/sudo", "-n", ADMIN]
    p = subprocess.run(command, input=json.dumps(dict(action=action, **kwargs)),
                       capture_output=True, text=True, timeout=60)
    try:
        result = json.loads(p.stdout)
    except ValueError:
        raise RuntimeError("No se pudo consultar MiVPN; comprobar instalación y permisos")
    if not result.get("ok"):
        raise RuntimeError(result.get("error", "Operación fallida"))
    return result

def connect():
    db = sqlite3.connect(DB, timeout=5)
    db.execute("PRAGMA journal_mode=WAL")
    return db

def init():
    with closing(connect()) as db, db:
        db.executescript("""
        CREATE TABLE IF NOT EXISTS samples (
          bucket INTEGER, peer TEXT, rx INTEGER NOT NULL, tx INTEGER NOT NULL,
          PRIMARY KEY(bucket, peer));
        CREATE TABLE IF NOT EXISTS hourly (
          bucket INTEGER, peer TEXT, rx INTEGER NOT NULL, tx INTEGER NOT NULL,
          PRIMARY KEY(bucket, peer));
        CREATE TABLE IF NOT EXISTS events (
          timestamp INTEGER, action TEXT, peer TEXT, success INTEGER);
        """)

def event(action, peer, ok):
    with closing(connect()) as db, db:
        db.execute("INSERT INTO events VALUES(?,?,?,?)", (int(time.time()), action, peer, int(ok)))

def events():
    with closing(connect()) as db:
        return db.execute("SELECT * FROM events ORDER BY timestamp DESC LIMIT 100").fetchall()

def history(hours, peer=None):
    table, step = ("samples", 10) if hours <= 24 else ("hourly", 3600)
    cutoff = int(time.time() - hours * 3600) // step * step
    with closing(connect()) as db:
        return db.execute(
            "SELECT bucket,SUM(rx),SUM(tx) FROM " + table +
            " WHERE bucket>=? AND (? IS NULL OR peer=?) GROUP BY bucket ORDER BY bucket",
            (cutoff, peer, peer)).fetchall()

def totals():
    with closing(connect()) as db:
        return {k: (rx, tx) for k, rx, tx in db.execute("SELECT peer,SUM(rx),SUM(tx) FROM hourly GROUP BY peer")}

def delta(old, new):
    return new - old if new >= old else 0

class Monitor:
    def __init__(self):
        self.snapshot = {"up": False, "clients": [], "error": "Recogiendo datos"}
        self.previous = {}
        self.last = None
        self.series = deque(maxlen=150)
        self.rates = {}
        self.error = ""

    def ingest(self, snapshot, now, monotonic):
        if not snapshot.get("up"):
            self.previous = {}
            self.last = None
            self.rates = {}
            self.snapshot = snapshot
            return
        current = {r["key"]: (r["rx"], r["tx"]) for r in snapshot["clients"] if r["enabled"]}
        elapsed = monotonic - self.last if self.last is not None else 0
        increments = {k: tuple(delta(a,b) for a,b in zip(self.previous[k], v))
                      for k,v in current.items() if k in self.previous and elapsed > 0}
        with closing(connect()) as db, db:
            for table, step in (("samples", 10), ("hourly", 3600)):
                bucket = int(now) // step * step
                db.executemany("INSERT INTO " + table + " VALUES(?,?,?,?) "
                               "ON CONFLICT(bucket,peer) DO UPDATE SET rx=rx+excluded.rx,tx=tx+excluded.tx",
                               [(bucket,k,*v) for k,v in increments.items()])
            db.execute("DELETE FROM samples WHERE bucket<?", (int(now)-7*86400,))
        self.rates = {k: tuple(x*8/elapsed for x in v) for k,v in increments.items()}
        self.series.append((int(now), sum(v[0] for v in self.rates.values()), sum(v[1] for v in self.rates.values())))
        self.previous = current
        self.last = monotonic
        self.snapshot = snapshot

    async def loop(self):
        while True:
            try:
                snapshot = await asyncio.to_thread(rpc, "list")
                self.ingest(snapshot, time.time(), time.monotonic())
                self.error = ""
            except Exception:
                self.error = "Error de monitorización: datos no disponibles"
                self.snapshot = {"up": False, "clients": [], "error": self.error}
                self.previous = {}
                self.last = None
                self.rates = {}
            await asyncio.sleep(2)

monitor = Monitor()
