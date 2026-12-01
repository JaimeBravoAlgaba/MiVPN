"""Unprivileged backend and shared traffic collector."""
import asyncio
from collections import deque
from contextlib import closing
import json
import os
import hashlib
import ipaddress
import re
import sqlite3
import subprocess
import time
from pathlib import Path

DB = Path(os.environ.get("MIVPN_DB_PATH", "/var/lib/mivpn/web/monitor.db"))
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
        CREATE TABLE IF NOT EXISTS deployments (
          peer TEXT PRIMARY KEY, digest TEXT NOT NULL, host TEXT NOT NULL, timestamp INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS remote_hosts (
          peer TEXT PRIMARY KEY, host TEXT NOT NULL, user TEXT NOT NULL, port INTEGER NOT NULL,
          fingerprint TEXT NOT NULL);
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
        self.last_rx = {}
        self.last = None
        self.series = deque(maxlen=150)
        self.rates = {}
        self.error = ""

    def ingest(self, snapshot, now, monotonic):
        if not snapshot.get("up"):
            self.previous = {}
            self.last_rx = {}
            self.last = None
            self.rates = {}
            self.snapshot = snapshot
            return
        current = {r["key"]: (r["rx"], r["tx"]) for r in snapshot["clients"] if r["enabled"]}
        elapsed = monotonic - self.last if self.last is not None else 0
        increments = {k: tuple(delta(a,b) for a,b in zip(self.previous[k], v))
                      for k,v in current.items() if k in self.previous and elapsed > 0}
        # Use monotonic time and only positive RX deltas as new evidence.
        # An initial counter, a reset or outgoing traffic is not proof of life.
        self.last_rx = {k: t for k, t in self.last_rx.items()
                        if k in current and k in self.previous and current[k][0] >= self.previous[k][0]}
        for k, (rx, _) in increments.items():
            if rx > 0:
                self.last_rx[k] = monotonic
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

    def rx_age(self, key):
        value = self.last_rx.get(key)
        return None if value is None else max(0, time.monotonic() - value)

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
                self.last_rx = {}
                self.last = None
                self.rates = {}
            await asyncio.sleep(2)

monitor = Monitor()

PING_INTERVAL = 5
PING_TIMEOUT = 1
PING_FAILURES = 2
PING_TTL = 15

def probe_targets(snapshot):
    """Only probe enabled peers with one unique IPv4 host route in wg0's subnet."""
    if not snapshot.get("up") or snapshot.get("drift"):
        return {}
    try:
        interfaces = [ipaddress.ip_interface(x.strip()) for x in snapshot["address"].split(",")]
        networks = [i.network for i in interfaces if i.version == 4]
        own = {i.ip for i in interfaces}
    except (ValueError, KeyError, TypeError, AttributeError):
        return {}
    candidates = {}
    counts = {}
    for row in snapshot.get("clients", []):
        if not row.get("enabled"):
            continue
        try:
            routes = [ipaddress.ip_network(x.strip(), strict=True) for x in row["server_allowed"].split(",")]
            if len(routes) != 1 or routes[0].version != 4 or routes[0].prefixlen != 32:
                continue
            addr = routes[0].network_address
            if addr in own or not any(addr in n and addr not in (n.network_address,n.broadcast_address) for n in networks):
                continue
            if row.get("address") and ipaddress.IPv4Address(row["address"]) != addr:
                continue
            candidates[row["key"]] = str(addr)
            counts[str(addr)] = counts.get(str(addr), 0) + 1
        except (ValueError, KeyError, TypeError, AttributeError):
            continue
    return {k: a for k, a in candidates.items() if counts[a] == 1}

def ping_peer(address):
    # No shell, no elevation, and never leave wg0. Return None for local errors,
    # including missing ping or permissions; those are not peer failures.
    try:
        addr = str(ipaddress.IPv4Address(address))
        result = subprocess.run(
            ["/usr/bin/ping","-4","-n","-I","wg0","-c","1","-W",str(PING_TIMEOUT),addr],
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            timeout=PING_TIMEOUT+2, check=False)
        return {0: True, 1: False}.get(result.returncode)
    except (ValueError, OSError, subprocess.SubprocessError):
        return None

class Reachability:
    def __init__(self):
        self.records = {}

    def record(self, key, address, result, started, finished):
        old = self.records.get(key)
        if not old or old["address"] != address:
            old = dict(address=address, supported=False, failures=0, first_failure=None)
        if result is True:
            old.update(supported=True, failures=0, first_failure=None)
        elif result is False:
            if old["failures"] == 0:
                old["first_failure"] = started
            old["failures"] += 1
        else:
            old.update(failures=0, first_failure=None)
        old.update(result=result, finished=finished)
        self.records[key] = old

    def evidence(self, key, now=None):
        now = time.monotonic() if now is None else now
        row = self.records.get(key)
        if not row or now-row["finished"] > PING_TTL:
            return None, None
        if row["result"] is True:
            return "reachable", None
        if (row["result"] is False and row["supported"]
                and row["failures"] >= PING_FAILURES):
            return "unreachable", max(0, now-row["first_failure"])
        # Never penalize a device that has not demonstrated ICMP support.
        return None, None

    async def loop(self):
        sem = asyncio.Semaphore(8)
        async def check(key, address):
            async with sem:
                started = time.monotonic()
                result = await asyncio.to_thread(ping_peer, address)
                if probe_targets(monitor.snapshot).get(key) == address:
                    self.record(key, address, result, started, time.monotonic())
        while True:
            started = time.monotonic()
            targets = probe_targets(monitor.snapshot)
            for key, row in list(self.records.items()):
                if targets.get(key) != row["address"]:
                    self.records.pop(key, None)
            await asyncio.gather(*(check(k,a) for k,a in targets.items()))
            await asyncio.sleep(max(0.5,PING_INTERVAL-(time.monotonic()-started)))

reachability = Reachability()


def deployed():
    with closing(connect()) as db:
        return {key: (digest, host, ts) for key,digest,host,ts in
                db.execute("SELECT peer,digest,host,timestamp FROM deployments")}

def deploy(key, host, user, port=22):
    """Stage an exported profile on a prepared Linux target; do not activate."""
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]{0,252}", host or ""):
        raise RuntimeError("Host SSH no válido")
    if not re.fullmatch(r"[a-z_][a-z0-9_-]{0,31}", user or ""):
        raise RuntimeError("Usuario SSH no válido")
    if not 1 <= int(port) <= 65535:
        raise RuntimeError("Puerto SSH no válido")
    config = rpc("export",key=key)["config"]
    home = Path("/var/lib/mivpn/web/.ssh")
    try:
        p = subprocess.run(
            ["/usr/bin/ssh", "-F", "/dev/null", "-T",
             "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes",
             "-o", "StrictHostKeyChecking=yes",
             "-o", "GlobalKnownHostsFile=/dev/null",
             "-o", "UserKnownHostsFile="+str(home/"known_hosts"),
             "-o", "ConnectTimeout=8", "-o", "ClearAllForwardings=yes",
             "-o", "ForwardAgent=no", "-i", str(home/"id_ed25519"),
             "-p", str(port), "--", user+"@"+host,
             "sudo -n /usr/local/sbin/mivpn-client-stage"],
            input=config, text=True, capture_output=True, timeout=30)
    except (OSError,subprocess.TimeoutExpired):
        raise RuntimeError("No se pudo completar la conexión SSH")
    if p.returncode:
        raise RuntimeError("Despliegue rechazado: revisa la clave SSH, host conocido, helper y túnel remoto")
    digest=hashlib.sha256(config.encode()).hexdigest()
    with closing(connect()) as db,db:
        db.execute("INSERT INTO deployments VALUES(?,?,?,?) ON CONFLICT(peer) DO UPDATE SET "
                   "digest=excluded.digest,host=excluded.host,timestamp=excluded.timestamp",
                   (key,digest,host,int(time.time())))
