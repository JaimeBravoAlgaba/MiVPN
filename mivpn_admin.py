#!/usr/bin/python3 -I
"""Root-owned, fixed-interface administrative helper. JSON over stdin."""
import base64
import fcntl
import hashlib
import ipaddress as ip
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time
import uuid

WG = "/usr/bin/wg"
CONF = Path("/etc/wireguard/wg0.conf")
DATA = Path("/var/lib/mivpn/private")
REG = DATA / "clients.json"
IFACE = "wg0"

class Error(Exception):
    pass

def run(*args, stdin=None):
    p = subprocess.run(args, input=stdin, text=True, capture_output=True,
                       timeout=15, env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"})
    if p.returncode:
        raise Error("Falló " + Path(args[0]).name + " (código " + str(p.returncode) + ")")
    return p.stdout

def atomic(path, content):
    fd, name = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd, "w") as f:
            os.fchmod(f.fileno(), 0o600)
            f.write(content)
            f.flush()
            os.fsync(f.fileno())
        os.replace(name, path)
        d = os.open(path.parent, os.O_DIRECTORY)
        try:
            os.fsync(d)
        finally:
            os.close(d)
    finally:
        if os.path.exists(name):
            os.unlink(name)

def fields(block):
    result = {}
    for line in block.splitlines():
        line = line.split("#", 1)[0].strip()
        if "=" in line:
            k, v = map(str.strip, line.split("=", 1))
            result[k.lower()] = v
    return result

def sections(text):
    return re.split(r"(?m)(?=^\s*\[(?:Interface|Peer)\]\s*(?:#.*)?$)", text, flags=re.I)

def parse(text):
    peers = {}
    interface = {}
    for block in sections(text):
        header = block.lstrip().splitlines()
        if not header:
            continue
        if header[0].lower().startswith("[interface]"):
            interface = fields(block)
        elif header[0].lower().startswith("[peer]"):
            key = fields(block).get("publickey")
            if not key or key in peers:
                raise Error("Configuración con peer duplicado o sin clave")
            peers[key] = block
    return interface, peers

def replace_peer(text, key, block):
    found = False
    parts = []
    for part in sections(text):
        if part.lstrip().lower().startswith("[peer]") and fields(part).get("publickey") == key:
            found = True
            if block:
                parts.append(block.rstrip() + "\n\n")
        else:
            parts.append(part)
    if not found and block:
        parts.append("\n" + block.rstrip() + "\n")
    return "".join(parts)

def edit_field(block, name, value):
    pattern = r"(?mi)^[ \t]*" + re.escape(name) + r"[ \t]*=.*(?:\n|$)"
    block = re.sub(pattern, "", block)
    return block.rstrip() + ("\n" + name + " = " + str(value) if value is not None else "") + "\n"

def key_valid(key):
    try:
        return len(key) == 44 and len(base64.b64decode(key, validate=True)) == 32
    except Exception:
        return False

def networks(value):
    return [ip.ip_network(x.strip(), strict=True) for x in value.split(",") if x.strip()]

def normalized(peers):
    return {k: (frozenset(networks(fields(b).get("allowedips", ""))),
                fields(b).get("presharedkey", ""),
                int(fields(b).get("persistentkeepalive", "0").replace("off", "0")))
            for k, b in peers.items()}

def registry():
    return json.loads(REG.read_text()) if REG.exists() else {}

def save(reg):
    atomic(REG, json.dumps(reg, indent=2) + "\n")

def state():
    disk = CONF.read_text()
    iface, peers = parse(disk)
    live = run(WG, "showconf", IFACE)
    live_iface, live_peers = parse(live)
    drift = (normalized(peers) != normalized(live_peers)
             or iface.get("privatekey") != live_iface.get("privatekey")
             or ("listenport" in iface and iface["listenport"] != live_iface.get("listenport")))
    return disk, iface, peers, live, live_peers, drift

def backup(disk, reg):
    folder = DATA / "backups"
    folder.mkdir(mode=0o700, exist_ok=True)
    name = folder / (str(time.time_ns()) + ".json")
    atomic(name, json.dumps({"wg0.conf": disk, "registry": reg}))
    for p in sorted(folder.glob("*.json"))[:-30]:
        p.unlink()

def restore_live(live):
    fd, name = tempfile.mkstemp(dir=DATA)
    try:
        with os.fdopen(fd, "w") as f:
            f.write(live)
        run(WG, "syncconf", IFACE, name)
    finally:
        os.unlink(name)

def apply_peer(key, block):
    if not block:
        run(WG, "set", IFACE, "peer", key, "remove")
        return
    f = fields(block)
    if set(f) - {"publickey", "allowedips", "persistentkeepalive", "endpoint", "presharedkey"}:
        raise Error("Peer con parámetros no soportados")
    args = [WG, "set", IFACE, "peer", key, "allowed-ips", f.get("allowedips", ""),
            "persistent-keepalive", f.get("persistentkeepalive", "0")]
    if f.get("endpoint"):
        args += ["endpoint", f["endpoint"]]
    if f.get("presharedkey"):
        fd, name = tempfile.mkstemp(dir=DATA)
        try:
            with os.fdopen(fd, "w") as out:
                out.write(f["presharedkey"] + "\n")
            run(*args, "preshared-key", name)
        finally:
            os.unlink(name)
    else:
        run(*args)

def transaction(old, reg, newreg, key, block):
    disk, _, peers, live, _, drift = old
    if drift:
        raise Error("wg0.conf y WireGuard activo no coinciden. Revisar antes de modificar.")
    if CONF.read_text() != disk:
        raise Error("Configuración modificada externamente")
    backup(disk, reg)
    newdisk = replace_peer(disk, key, block)
    try:
        if (block or key in peers) and block != peers.get(key):
            apply_peer(key, block)
        if normalized(parse(newdisk)[1]) != normalized(parse(run(WG, "showconf", IFACE))[1]):
            raise Error("La verificación del cambio no coincide")
        if newdisk != disk:
            atomic(CONF, newdisk)
        save(newreg)
    except Exception:
        try:
            restore_live(live)
            atomic(CONF, disk)
            save(reg)
        except Exception:
            raise Error("Fallo de reversión. Revisar backups como root.")
        raise

def server_network(iface):
    for line in iface.get("address", "").split(","):
        a = ip.ip_interface(line.strip())
        if a.version == 4:
            return a
    raise Error("Se necesita una dirección IPv4 en wg0.conf")

def validate_endpoint(value):
    if not isinstance(value, str) or not re.fullmatch(r"(?:[A-Za-z0-9.-]+|\[[0-9A-Fa-f:]+\]):[0-9]{1,5}", value):
        raise Error("Endpoint inválido; usa host:puerto")
    if not 1 <= int(value.rsplit(":", 1)[1]) <= 65535:
        raise Error("Puerto inválido")
    return value

def clean_name(value):
    value = str(value).strip()
    if not value or len(value) > 80 or any(ord(c) < 32 for c in value):
        raise Error("Nombre inválido")
    return value

def options(req, iface, previous=None):
    old = previous or {}
    defaults = Path("/etc/mivpn/defaults.json")
    default_endpoint = json.loads(defaults.read_text()).get("endpoint", "") if defaults.exists() else ""
    endpoint = validate_endpoint(req.get("endpoint", old.get("endpoint", default_endpoint)))
    allowed = ", ".join(str(n) for n in networks(req.get("routes", old.get("routes", "0.0.0.0/0"))))
    if not allowed:
        raise Error("AllowedIPs del cliente vacío")
    dns = ", ".join(str(ip.ip_address(x.strip())) for x in req.get("dns", old.get("dns", "1.1.1.1")).split(",") if x.strip())
    keepalive = int(req.get("keepalive", old.get("keepalive", 25)))
    server_keepalive = int(req.get("server_keepalive", old.get("server_keepalive", 0)))
    mtu = int(req.get("mtu", old.get("mtu", 0)) or 0)
    if not (0 <= keepalive <= 65535 and 0 <= server_keepalive <= 65535 and (mtu == 0 or 576 <= mtu <= 9000)):
        raise Error("Keepalive o MTU fuera de rango")
    return dict(endpoint=endpoint, routes=allowed, dns=dns, keepalive=keepalive, mtu=mtu,
                server_keepalive=server_keepalive)

def address(req, iface, peers, reg, exclude=None):
    a = server_network(iface)
    used = []
    for key, block in peers.items():
        if key != exclude:
            used += networks(fields(block).get("allowedips", ""))
    for key, item in reg.items():
        if key != exclude and item.get("peer"):
            used += networks(fields(item["peer"]).get("allowedips", ""))
    def free(v):
        return v in a.network and v not in (a.ip, a.network.network_address, a.network.broadcast_address) and not any(v.version == n.version and v in n for n in used)
    value = req.get("address", "").strip()
    if value:
        v = ip.IPv4Address(value)
        if not free(v):
            raise Error("IP fuera de la red VPN o ya reservada")
        return v
    start = int(a.network.network_address)
    end = int(a.network.broadcast_address)
    for begin, stop in ((start + 11, min(end, start + 65536)), (start + 1, min(end, start + 11))):
        for i in range(begin, stop):
            v = ip.IPv4Address(i)
            if free(v):
                return v
    raise Error("No hay IP disponible en el rango de asignación automática")

def client_config(private, public, v, prefix, opts, psk=""):
    return ("[Interface]\nPrivateKey = " + private + "\nAddress = " + str(v) + "/" + str(prefix) + "\n"
            + ("DNS = " + opts["dns"] + "\n" if opts["dns"] else "")
            + ("MTU = " + str(opts["mtu"]) + "\n" if opts["mtu"] else "")
            + "\n[Peer]\nPublicKey = " + public + "\nEndpoint = " + opts["endpoint"]
            + "\nAllowedIPs = " + opts["routes"] + "\n"
            + ("PresharedKey = " + psk + "\n" if psk else "")
            + ("PersistentKeepalive = " + str(opts["keepalive"]) + "\n" if opts["keepalive"] else ""))

def inspect_client(text):
    ci, cp = parse(text)
    if len(cp) != 1:
        raise Error("Solo se soporta un peer por cliente")
    key, b = next(iter(cp.items()))
    f = fields(b)
    addr = ip.ip_interface(ci["address"])
    return ci, key, f, addr

def legacy_import(folder):
    reg = registry()
    _, _, peers, _, live_peers, _ = state()
    public = run(WG, "show", IFACE, "public-key").strip()
    n = 0
    for p in sorted(Path(folder).glob("client*/client*.conf")):
        if p.is_symlink() or p.parent.is_symlink() or not p.is_file():
            continue
        try:
            content = p.read_text()
            ci, server, f, addr = inspect_client(content)
            if server != public or addr.version != 4 or not key_valid(ci["privatekey"]):
                raise Error("Cliente de otro servidor o no soportado")
            key = run(WG, "pubkey", stdin=ci["privatekey"] + "\n").strip()
            if key in reg:
                continue
            block = peers.get(key) or live_peers.get(key)
            if not block:
                block = "[Peer]\nPublicKey = " + key + "\nAllowedIPs = " + str(addr.ip) + "/32\n"
                if f.get("presharedkey"):
                    block += "PresharedKey = " + f["presharedkey"] + "\n"
            reg[key] = dict(id=p.stem, name=p.stem, config=content, peer=block)
            n += 1
        except (Error, ValueError, KeyError, OSError):
            print("Omitido: " + p.name, file=sys.stderr)
    save(reg)
    return {"imported": n}

def stats():
    lines = run(WG, "show", IFACE, "dump").splitlines()
    result = {}
    for line in lines[1:]:
        k, _, endpoint, allowed, handshake, rx, tx, keepalive = line.split("\t")
        result[k] = dict(endpoint=endpoint, allowed=allowed, handshake=int(handshake), rx=int(rx), tx=int(tx))
    return result

def request(req):
    action = req.get("action")
    reg = registry()
    if action == "list":
        try:
            disk, iface, peers, _, live, drift = state()
            counters = stats()
        except Error:
            return dict(up=False, drift=True, clients=[], error="WireGuard no disponible")
        public = run(WG, "show", IFACE, "public-key").strip()
        rows = []
        for key in sorted(set(reg) | set(peers) | set(live)):
            item = reg.get(key, {})
            f = fields(peers.get(key, item.get("peer", "")))
            row = dict(key=key, id=item.get("id", key[:10]), name=item.get("name", key[:10]),
                       managed=key in reg, enabled=key in live, persisted=key in peers,
                       server_allowed=f.get("allowedips", ""), server_keepalive=int(f.get("persistentkeepalive", "0").replace("off", "0")),
                       rx=0, tx=0, handshake=0, endpoint="")
            row.update(counters.get(key, {}))
            if item.get("config"):
                row["config_hash"] = hashlib.sha256(item["config"].encode()).hexdigest()
                try:
                    ci, _, cf, addr = inspect_client(item["config"])
                    row.update(address=str(addr.ip), dns=ci.get("dns", ""), mtu=int(ci.get("mtu", "0")),
                               client_endpoint=cf.get("endpoint", ""), routes=cf.get("allowedips", ""),
                               keepalive=int(cf.get("persistentkeepalive", "0").replace("off", "0")))
                    row["editable"] = (set(ci) <= {"privatekey", "address", "dns", "mtu"}
                                       and set(cf) <= {"publickey", "endpoint", "allowedips", "persistentkeepalive", "presharedkey"}
                                       and networks(f.get("allowedips", "")) == [ip.ip_network(str(addr.ip) + "/32")])
                except (ValueError, KeyError, Error):
                    row["editable"] = False
            rows.append(row)
        return dict(up=True, drift=drift, clients=rows, public=public, address=iface.get("address"),
                    port=run(WG, "show", IFACE, "listen-port").strip(), saveconfig=iface.get("saveconfig", "false"))
    key = req.get("key")
    if action == "export":
        if key not in reg:
            raise Error("No hay configuración local")
        return {"config": reg[key]["config"], "id": reg[key]["id"]}
    if action not in {"create", "edit", "disable", "enable", "remove", "rename"}:
        raise Error("Operación desconocida")
    if action != "create" and key not in reg:
        raise Error("Cliente no gestionado")
    newreg = dict(reg)
    if action == "rename":
        newreg[key] = dict(reg[key], name=clean_name(req["name"]))
        save(newreg)
        return {}
    old = state()
    disk, iface, peers, _, live, drift = old
    if drift:
        raise Error("Diferencias entre configuración persistente y activa")
    if action == "create":
        v = address(req, iface, peers, reg)
        opts = options(req, iface)
        private = run(WG, "genkey").strip()
        key = run(WG, "pubkey", stdin=private + "\n").strip()
        public = run(WG, "show", IFACE, "public-key").strip()
        block = "[Peer]\nPublicKey = " + key + "\nAllowedIPs = " + str(v) + "/32\n"
        if opts["server_keepalive"]:
            block = edit_field(block, "PersistentKeepalive", opts["server_keepalive"])
        newreg[key] = dict(id="client-" + uuid.uuid4().hex[:12], name=clean_name(req["name"]),
                           config=client_config(private, public, v, server_network(iface).network.prefixlen, opts), peer=block)
    elif action == "edit":
        item = reg[key]
        ci, public, cf, addr = inspect_client(item["config"])
        block = peers.get(key, item["peer"])
        if (set(ci) - {"privatekey", "address", "dns", "mtu"} or
            set(cf) - {"publickey", "endpoint", "allowedips", "persistentkeepalive", "presharedkey"} or
            networks(fields(block).get("allowedips", "")) != [ip.ip_network(str(addr.ip) + "/32")]):
            raise Error("Configuración avanzada: edición automática no soportada")
        previous = dict(endpoint=cf.get("endpoint", ""), routes=cf.get("allowedips", ""), dns=ci.get("dns", ""),
                        keepalive=int(cf.get("persistentkeepalive", "0").replace("off", "0")), mtu=int(ci.get("mtu", "0")),
                        server_keepalive=int(fields(block).get("persistentkeepalive", "0").replace("off", "0")))
        opts = options(req, iface, previous)
        v = address(dict(address=req.get("address", str(addr.ip))), iface, peers, reg, key)
        block = edit_field(block, "AllowedIPs", str(v) + "/32")
        block = edit_field(block, "PersistentKeepalive", opts["server_keepalive"] or None)
        newreg[key] = dict(item, name=clean_name(req.get("name", item["name"])), peer=block,
                           config=client_config(ci["privatekey"], public, v, addr.network.prefixlen, opts, cf.get("presharedkey", "")))
        if key not in peers:
            block = None
    elif action == "disable":
        newreg[key] = dict(reg[key], peer=peers.get(key, reg[key]["peer"]))
        block = None
    elif action == "enable":
        block = reg[key]["peer"] if key not in peers else peers[key]
        ci, _, _, addr = inspect_client(reg[key]["config"])
        if networks(fields(block).get("allowedips", "")) != [ip.ip_network(str(addr.ip) + "/32")]:
            raise Error("Peer avanzado: habilitar manualmente")
        address(dict(address=str(addr.ip)), iface, peers, reg, key)
    else:
        newreg.pop(key)
        block = None
    transaction(old, reg, newreg, key, block)
    return {"key": key}

def main():
    os.umask(0o077)
    DATA.mkdir(mode=0o700, exist_ok=True)
    with (DATA / "lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if len(sys.argv) == 3 and sys.argv[1] == "--import":
            result = legacy_import(sys.argv[2])
        elif len(sys.argv) == 1:
            raw = sys.stdin.read(65537)
            if len(raw) > 65536:
                raise Error("Solicitud demasiado grande")
            result = request(json.loads(raw))
        else:
            raise Error("Argumentos no admitidos")
    print(json.dumps({"ok": True, **result}))

if __name__ == "__main__":
    try:
        main()
    except (Error, ValueError, KeyError, TypeError, OSError, subprocess.SubprocessError) as e:
        print(json.dumps({"ok": False, "error": str(e) if isinstance(e, Error) else "Parámetros inválidos o error del sistema"}))
        sys.exit(1)
