#!/usr/bin/python3 -I
"""Remote helper. Only accepts a restricted WireGuard client config on stdin."""
import base64
import fcntl
import json
import subprocess
import time
import ipaddress
import os
from pathlib import Path
import re
import sys
import tempfile

TARGET = Path("/etc/wireguard/mivpn.conf")

def key(s):
    if len(s)!=44 or len(base64.b64decode(s,validate=True))!=32:
        raise ValueError("invalid key")
    return s

def integer(s, low, high):
    if not re.fullmatch(r"[0-9]{1,5}",s):
        raise ValueError("invalid integer")
    v=int(s)
    if not low<=v<=high:
        raise ValueError("out of range")
    return str(v)

def canonical(raw):
    sections={}
    current=None
    permitted={"Interface":{"PrivateKey","Address","DNS","MTU"},
               "Peer":{"PublicKey","PresharedKey","Endpoint","AllowedIPs","PersistentKeepalive"}}
    for line in raw.splitlines():
        line=line.split("#",1)[0].strip()
        if not line:
            continue
        if line.startswith("["):
            current=line[1:-1]
            if line!="["+current+"]" or current not in permitted or current in sections:
                raise ValueError("invalid section")
            sections[current]={}
            continue
        name,value=map(str.strip,line.split("=",1))
        if current not in permitted or name not in permitted[current] or name in sections[current]:
            raise ValueError("invalid field")
        sections[current][name]=value
    i,p=sections["Interface"],sections["Peer"]
    i["PrivateKey"]=key(i["PrivateKey"])
    i["Address"]=str(ipaddress.IPv4Interface(i["Address"]))
    p["PublicKey"]=key(p["PublicKey"])
    if "PresharedKey" in p:
        p["PresharedKey"]=key(p["PresharedKey"])
    if "DNS" in i:
        i["DNS"]=", ".join(str(ipaddress.ip_address(x.strip())) for x in i["DNS"].split(","))
    if "MTU" in i:
        i["MTU"]=integer(i["MTU"],576,9000)
    if "PersistentKeepalive" in p:
        p["PersistentKeepalive"]=integer(p["PersistentKeepalive"],0,65535)
    endpoint=p["Endpoint"]
    if not re.fullmatch(r"(?:[A-Za-z0-9.-]+|\[[0-9A-Fa-f:]+\]):[0-9]{1,5}",endpoint):
        raise ValueError("invalid endpoint")
    integer(endpoint.rsplit(":",1)[1],1,65535)
    p["AllowedIPs"]=", ".join(str(ipaddress.ip_network(x.strip(),strict=True)) for x in p["AllowedIPs"].split(","))
    return "".join("["+name+"]\n"+"".join(k+" = "+v+"\n" for k,v in values.items())+"\n"
                   for name,values in (("Interface",i),("Peer",p)))

UNIT = "wg-quick@mivpn.service"
TIMER = "mivpn-activation-rollback.timer"
PENDING = Path("/run/mivpn-activation.json")

def run(*args, stdin=None, check=True, timeout=30):
    p = subprocess.run(args, input=stdin, text=True, capture_output=True, timeout=timeout)
    if check and p.returncode:
        raise ValueError("Falló " + args[0].rsplit("/",1)[-1])
    return p

def active():
    return Path("/sys/class/net/mivpn").exists()

def enabled():
    return run("/usr/bin/systemctl","is-enabled",UNIT,check=False).returncode == 0

def identity(config):
    for line in config.splitlines():
        if line.startswith("PrivateKey = "):
            return run("/usr/bin/wg","pubkey",stdin=line.split(" = ",1)[1]+"\n").stdout.strip()
    raise ValueError("Sin clave")

def stage(raw, expected=None):
    config=canonical(raw)
    if expected and identity(config)!=expected:
        raise ValueError("El perfil no corresponde al cliente")
    if not Path("/usr/bin/wg-quick").is_file() or not TARGET.parent.is_dir():
        raise ValueError("WireGuard no preparado")
    if TARGET.is_symlink():
        raise ValueError("Enlace simbólico rechazado")
    if TARGET.exists():
        previous=canonical(TARGET.read_text())
        if previous==config:
            return
        if active():
            raise ValueError("Detén el túnel antes de actualizar")
        if identity(previous)!=identity(config):
            raise ValueError("Existe un perfil de otro cliente; no se sobrescribe")
        write(TARGET.parent/"mivpn.conf.previous",TARGET.read_text())
    elif active():
        raise ValueError("Interfaz activa sin perfil")
    write(TARGET,config)

def require_identity(expected):
    if not expected or TARGET.is_symlink() or not TARGET.is_file() or identity(canonical(TARGET.read_text()))!=expected:
        raise ValueError("El dispositivo no contiene el perfil seleccionado")
    if active():
        actual=run("/usr/bin/wg","show","mivpn","public-key").stdout.strip()
        if actual!=expected:
            raise ValueError("El túnel activo pertenece a otro perfil")

def direct_route(manager):
    # Only permit management over a directly connected IPv4 LAN, never the VPN.
    address=ipaddress.IPv4Address(manager)
    if address.is_loopback or address.is_unspecified or address.is_multicast:
        raise ValueError("Dirección de administración no válida")
    route=json.loads(run("/usr/sbin/ip","-j","-4","route","get",str(address)).stdout)[0]
    if route.get("gateway") or route.get("dev") in (None,"lo","mivpn","wg0") or route.get("type")=="local":
        raise ValueError("La administración debe realizarse por una red local directa")

def vpn_route(manager):
    address=ipaddress.IPv4Address(manager)
    route=json.loads(run("/usr/sbin/ip","-j","-4","route","get",str(address)).stdout)[0]
    if route.get("dev")!="mivpn" or route.get("gateway") or route.get("type")=="local":
        raise ValueError("La administración debe llegar por el túnel MiVPN")
    if not active():
        raise ValueError("Túnel no activo")

def handshake():
    if not active():
        return 0
    data=run("/usr/bin/wg","show","mivpn","latest-handshakes").stdout.splitlines()
    return max((int(x.split()[1]) for x in data),default=0)

def status():
    return {"active":active(),"enabled":enabled(),"handshake":handshake()}

def control(req):
    action=req.get("action")
    expected=req.get("key")
    if action=="stage":
        stage(req["config"],expected)
        return status()
    require_identity(expected)
    if action=="status":
        return status()
    if action in ("stop_deferred","boot_vpn"):
        vpn_route(req["manager"])
    else:
        direct_route(req["manager"])
    if action=="stop_deferred":
        # A transient systemd timer survives the SSH connection being closed.
        run("/usr/bin/systemd-run","--unit=mivpn-remote-stop","--on-active=3s",
            "/usr/bin/systemctl","stop",UNIT)
        return dict(status(),pending=True)
    if action=="start":
        if active():
            raise ValueError("El túnel ya está activo")
        if run("/usr/bin/systemctl","is-active","--quiet",TIMER,check=False).returncode==0:
            raise ValueError("Hay otra activación pendiente")
        token=req["token"]
        if not re.fullmatch(r"[a-f0-9]{32}",token):
            raise ValueError("Token no válido")
        write(PENDING,json.dumps({"token":token,"key":expected,"since":int(time.time())}))
        run("/usr/bin/systemd-run","--unit=mivpn-activation-rollback","--on-active=90s",
            "/usr/bin/systemctl","stop",UNIT)
        run("/usr/bin/systemctl","start",UNIT,timeout=45)
        return status()
    if action=="confirm":
        pending=json.loads(PENDING.read_text())
        if pending["token"]!=req["token"] or pending["key"]!=expected:
            raise ValueError("Activación no reconocida")
        if not active() or handshake()<pending["since"]:
            raise ValueError("Todavía no hay handshake verificado")
        if run("/usr/bin/systemctl","is-active","--quiet",TIMER,check=False).returncode:
            raise ValueError("La ventana de confirmación ha terminado")
        run("/usr/bin/systemctl","stop",TIMER)
        PENDING.unlink(missing_ok=True)
        return status()
    if action=="stop":
        run("/usr/bin/systemctl","stop",UNIT)
        return status()
    if action in ("boot","boot_vpn"):
        if req.get("enabled") is True:
            if not active() or not handshake() or time.time()-handshake()>180:
                raise ValueError("Verifica el túnel antes de habilitar el arranque")
            if run("/usr/bin/systemctl","is-active","--quiet",TIMER,check=False).returncode==0:
                raise ValueError("Activación pendiente de confirmar")
            run("/usr/bin/systemctl","enable",UNIT)
        elif req.get("enabled") is False:
            run("/usr/bin/systemctl","disable",UNIT)
        else:
            raise ValueError("Estado de arranque inválido")
        return status()
    raise ValueError("Operación desconocida")

def main():
    if os.geteuid()!=0 or len(sys.argv)!=1:
        raise ValueError("requires root and no arguments")
    os.umask(0o077)
    raw=sys.stdin.read(131073)
    if len(raw)>131072:
        raise ValueError("too large")
    with open("/run/mivpn-client.lock","a") as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        if raw.lstrip().startswith("{"):
            print(json.dumps({"ok":True,**control(json.loads(raw))}))
        else:
            stage(raw)
            print("OK")

def write(path,content):
    fd,tmp=tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd,"w") as f:
            os.fchmod(f.fileno(),0o600)
            f.write(content)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp,path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)

if __name__=="__main__":
    try:
        main()
    except (ValueError,KeyError,OSError,TypeError,subprocess.SubprocessError) as e:
        print(json.dumps({"ok":False,"error":str(e) if isinstance(e,ValueError) else "Operación remota rechazada"}))
        sys.exit(1)
