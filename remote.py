"""SSH enrollment and control. Passwords are transient; host keys are pinned."""
import asyncio
import base64
from contextlib import closing, contextmanager
import hashlib
import ipaddress
import json
from pathlib import Path
import re
import secrets
import shlex
import socket
import threading
import time

import paramiko
import backend as b

HOME=Path("/var/lib/mivpn/web/.ssh")
IDENTITY=HOME/"id_mivpn_remote"
HELPER=Path(__file__).resolve().parent/"scripts/client-stage.py"
COMMAND="sudo -n /usr/local/sbin/mivpn-client-stage"
LOCK=threading.RLock()
KEY_LOCK=threading.Lock()
POLL_INTERVAL=5
STATUS_TTL=15
RX_TIMEOUT=60
STATUS_TIMEOUT=3

def validate(host,user,port):
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]{0,252}",host or ""):
        raise RuntimeError("Host SSH no válido")
    if not re.fullmatch(r"[a-z_][a-z0-9_-]{0,31}",user or ""):
        raise RuntimeError("Usuario SSH no válido")
    if not 1<=int(port)<=65535:
        raise RuntimeError("Puerto no válido")

def fingerprint(key):
    return "SHA256:"+base64.b64encode(hashlib.sha256(key.asbytes()).digest()).decode().rstrip("=")

def open_transport(host,port,timeout=8):
    sock=socket.create_connection((host,int(port)),timeout=timeout)
    t=paramiko.Transport(sock)
    try:
        # Match the usual ssh-keygen -lf ssh_host_ed25519_key.pub fingerprint.
        t.get_security_options().key_types=("ssh-ed25519",)
        t.banner_timeout=min(10,timeout)
        t.handshake_timeout=min(10,timeout)
        t.start_client(timeout=min(10,timeout))
        t.auth_timeout=min(12,timeout)
        return t,sock
    except Exception:
        t.close()
        sock.close()
        raise

def probe(host,user,port):
    validate(host,user,port)
    t,sock=open_transport(host,port)
    try:
        return fingerprint(t.get_remote_server_key())
    finally:
        t.close()
        sock.close()

def manager_key():
    with KEY_LOCK:
        HOME.mkdir(mode=0o700,parents=True,exist_ok=True)
        if not IDENTITY.exists():
            key=paramiko.RSAKey.generate(3072)
            key.write_private_key_file(str(IDENTITY))
            IDENTITY.chmod(0o600)
        return paramiko.RSAKey.from_private_key_file(str(IDENTITY))

@contextmanager
def session(host,user,port,pin,password=None,timeout=None):
    validate(host,user,port)
    t,sock=open_transport(host,port) if timeout is None else open_transport(host,port,timeout=timeout)
    try:
        if not secrets.compare_digest(fingerprint(t.get_remote_server_key()),pin or ""):
            raise RuntimeError("La huella del equipo no coincide. No se envían credenciales.")
        if password is None:
            t.auth_publickey(user,manager_key())
        else:
            t.auth_password(user,password,fallback=False)
        if not t.is_authenticated():
            raise RuntimeError("Autenticación SSH fallida")
        yield t,sock.getsockname()[0]
    finally:
        t.close()
        sock.close()

def execute(t,command,data="",timeout=40):
    ch=t.open_session(timeout=min(10,timeout))
    try:
        ch.settimeout(min(10,timeout))
        ch.exec_command(command)
        if data:
            ch.sendall(data.encode())
        ch.shutdown_write()
        end=time.monotonic()+timeout
        out=bytearray()
        while time.monotonic()<end:
            if ch.recv_ready():
                out.extend(ch.recv(8192))
                if len(out)>262144:
                    raise RuntimeError("Respuesta SSH demasiado grande")
            if ch.recv_stderr_ready():
                ch.recv_stderr(8192)  # never log remote output or credentials
            if ch.exit_status_ready() and not ch.recv_ready() and not ch.recv_stderr_ready():
                return ch.recv_exit_status(),out.decode(errors="replace")
            time.sleep(.05)
        raise RuntimeError("Tiempo de espera SSH agotado")
    finally:
        ch.close()

def verify_password(host,user,port,pin,password):
    with session(host,user,port,pin,password) as (t,_):
        code,_=execute(t,"true")
        if code:
            raise RuntimeError("No se pudo ejecutar una prueba SSH")
    return True

def enroll(host,user,port,pin,password,sudo_password=None):
    if not password or "\n" in password or "\r" in password:
        raise RuntimeError("Introduce una contraseña SSH válida")
    sudo_password=password if sudo_password is None or sudo_password=="" else sudo_password
    if "\n" in sudo_password or "\r" in sudo_password:
        raise RuntimeError("Contraseña sudo inválida")
    # Explicitly authorized one-time sudo bootstrap. Source code is not secret;
    # the sudo password is sent only over the verified SSH channel on stdin.
    payload=base64.b64encode(HELPER.read_bytes()).decode()
    program=(
        "import base64,os,subprocess,tempfile,pathlib\n"
        "os.umask(0o077)\n"
        "osinfo=pathlib.Path('/etc/os-release').read_text()\n"
        "if not any(x in osinfo.splitlines() for x in ('ID=ubuntu','ID=debian','ID=\"ubuntu\"','ID=\"debian\"')): raise SystemExit(2)\n"
        "subprocess.run(['/usr/bin/apt-get','update'],check=True)\n"
        "env=dict(os.environ,DEBIAN_FRONTEND='noninteractive')\n"
        "subprocess.run(['/usr/bin/apt-get','install','-y','wireguard','resolvconf','sudo'],check=True,env=env)\n"
        "subprocess.run(['/usr/bin/install','-d','-m','0700','/etc/wireguard'],check=True)\n"
        "def put(content,target,mode):\n"
        " fd,p=tempfile.mkstemp()\n"
        " try:\n"
        "  with os.fdopen(fd,'wb') as f: f.write(content)\n"
        "  if target.startswith('/etc/sudoers'): subprocess.run(['/usr/sbin/visudo','-cf',p],check=True)\n"
        "  subprocess.run(['/usr/bin/install','-o','root','-g','root','-m',mode,p,target],check=True)\n"
        " finally: os.unlink(p)\n"
        "put(base64.b64decode("+repr(payload)+"),'/usr/local/sbin/mivpn-client-stage','0755')\n"
        "put("+repr((user+' ALL=(root) NOPASSWD: /usr/local/sbin/mivpn-client-stage ""\n').encode())+",'/etc/sudoers.d/mivpn-client-stage','0440')\n"
    )
    command="sudo -S -p '' /usr/bin/python3 -I -c "+shlex.quote(program)
    key=manager_key()
    line='restrict,command="'+COMMAND+'" '+key.get_name()+" "+key.get_base64()+" MiVPN-managed"
    with session(host,user,port,pin,password) as (t,_):
        rc,_=execute(t,command,sudo_password+"\n",timeout=600)
        if rc:
            raise RuntimeError("Preparación fallida: comprueba sudo, Ubuntu/Debian y acceso a APT")
        # Runs as the authenticated user, never root. The key permits only the helper.
        cmd="umask 077; mkdir -p ~/.ssh && chmod 700 ~/.ssh && touch ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys && (grep -qxF -- "+shlex.quote(line)+" ~/.ssh/authorized_keys || printf '%s\\n' "+shlex.quote(line)+" >> ~/.ssh/authorized_keys)"
        rc,_=execute(t,cmd)
        if rc:
            raise RuntimeError("No se pudo autorizar la clave restringida")
    with session(host,user,port,pin):
        pass

def target(key):
    with closing(b.connect()) as db:
        row=db.execute("SELECT host,user,port,fingerprint FROM remote_hosts WHERE peer=?",(key,)).fetchone()
    return row

def call(host,user,port,pin,action,key,**kwargs):
    fast=STATUS_TIMEOUT if action=="status" else None
    with session(host,user,port,pin,timeout=fast) as (t,manager):
        rc,out=execute(t,COMMAND,json.dumps(dict(action=action,key=key,manager=manager,**kwargs)),timeout=fast or 55)
    try:
        result=json.loads(out)
    except ValueError:
        raise RuntimeError("El helper remoto no responde; comprueba la preparación")
    if rc or not result.get("ok"):
        raise RuntimeError(result.get("error","Operación rechazada por el cliente"))
    return result

def vpn_destination(key,dest):
    """Use only the registered peer's own IPv4 /32, never arbitrary routed LANs."""
    row=next((r for r in b.monitor.snapshot.get("clients",[]) if r["key"]==key),None)
    if not row or not row.get("enabled") or not row.get("managed"):
        return None
    try:
        addr=ipaddress.IPv4Address(row["address"])
        routes=[ipaddress.ip_network(x.strip(),strict=True) for x in row["server_allowed"].split(",")]
        if routes!=[ipaddress.IPv4Network(str(addr)+"/32")]:
            return None
        return (str(addr),*dest[1:])
    except (ValueError,KeyError,TypeError):
        return None

def status_routes(key,dest,prefer_vpn=True):
    vpn=vpn_destination(key,dest)
    routes=[("LAN",dest)]
    if vpn and vpn!=dest:
        routes.insert(0,("VPN",vpn)) if prefer_vpn else routes.append(("VPN",vpn))
    return routes

def reachable(key,dest,prefer_vpn=True):
    # Both addresses use the same enrolled host fingerprint and restricted key.
    # Only read-only status requests may be retried automatically.
    failures=[]
    for via,address in status_routes(key,dest,prefer_vpn):
        try:
            result=call(*address,"status",key)
            return address,dict(result,via=via,ssh_host=address[0])
        except Exception as exc:
            failures.append(via+": "+str(exc))
    raise RuntimeError("SSH no disponible ("+"; ".join(failures)+")")

def stage(key,host,user,port,pin):
    config=b.rpc("export",key=key)["config"]
    result=call(host,user,port,pin,"stage",key,config=config)
    digest=hashlib.sha256(config.encode()).hexdigest()
    with closing(b.connect()) as db,db:
        db.execute("INSERT INTO remote_hosts VALUES(?,?,?,?,?) ON CONFLICT(peer) DO UPDATE SET host=excluded.host,user=excluded.user,port=excluded.port,fingerprint=excluded.fingerprint",
                   (key,host,user,int(port),pin))
        db.execute("INSERT INTO deployments VALUES(?,?,?,?) ON CONFLICT(peer) DO UPDATE SET digest=excluded.digest,host=excluded.host,timestamp=excluded.timestamp",
                   (key,digest,host,int(time.time())))
    return result

def setup(key,host,user,port,pin,password="",sudo_password=""):
    with LOCK:
        if password:
            enroll(host,user,port,pin,password,sudo_password)
        return stage(key,host,user,port,pin)

def create_and_setup(profile,host,user,port,pin,password="",sudo_password="",activate=False,boot=False):
    with LOCK:
        if password:
            enroll(host,user,port,pin,password,sudo_password)
        else:
            with session(host,user,port,pin):
                pass
        key=b.rpc("create",**profile)["key"]
        try:
            result=stage(key,host,user,port,pin)
        except Exception:
            # Keep the new profile recoverable instead of silently creating another.
            return {"key":key,"warning":"Cliente creado en el servidor; despliegue no completado. Selecciónalo para reintentar SSH."}
        if activate:
            try:
                result=operate(key,"start")
                if boot:
                    result=operate(key,"boot",enabled=True)
            except Exception:
                return {"key":key,"warning":"Perfil instalado, pero no se confirmó la activación o el arranque. Consulta Diagnosticar; no repitas la creación."}
        return {"key":key,**result}

def operate(key,action,**kwargs):
    with LOCK:
        dest=target(key)
        if not dest:
            raise RuntimeError("Configura antes el acceso SSH de este cliente")
        if action=="update":
            return stage(key,*dest)
        if action=="status":
            return reachable(key,dest)[1]
        if action in ("stop","boot"):
            # Prefer the independent LAN for changes; VPN is a fallback.
            address,current=reachable(key,dest,prefer_vpn=False)
            via=current["via"]
            if action=="stop" and not current["active"]:
                return current
            if action=="stop" and via=="VPN":
                # Acknowledge the queued stop before cutting the transport.
                # Never report a stopped interface without a separate verification.
                result=call(*address,"stop_deferred",key)
                return dict(result,via=via,ssh_host=address[0])
            command="boot_vpn" if action=="boot" and via=="VPN" else action
            return dict(call(*address,command,key,**kwargs),via=via,ssh_host=address[0])
        if action!="start":
            raise RuntimeError("Operación desconocida")
        token=secrets.token_hex(16)
        # Activation and confirmation must use the original independent LAN path.
        current=reachable(key,dest)[1]
        if current["active"]:
            return current
        current=call(*dest,"status",key)
        if current["active"]:
            return dict(current,via="LAN",ssh_host=dest[0])
        # The device schedules a rollback before it changes routing. Confirm only
        # via a fresh SSH connection, after a new WireGuard handshake.
        try:
            call(*dest,"start",key,token=token)
        except Exception:
            pass  # a route change may drop the initial connection
        deadline=time.monotonic()+45
        while time.monotonic()<deadline:
            try:
                current=call(*dest,"status",key)
                if current["active"] and current["handshake"]:
                    return dict(call(*dest,"confirm",key,token=token),via="LAN",ssh_host=dest[0])
            except Exception:
                pass
            time.sleep(2)
        raise RuntimeError("Activación no confirmada. Si el túnel se inició, la reversión temporizada lo detendrá.")


# Shared status cache: no SSH polling per browser. Errors mean unknown, not stopped.
STATUS={}
BUSY=set()

def targets():
    with closing(b.connect()) as db:
        return {key:(host,user,port,pin) for key,host,user,port,pin in
                db.execute("SELECT peer,host,user,port,fingerprint FROM remote_hosts")}

def cached(key):
    item=STATUS.get(key)
    if not item or time.monotonic()-item[0]>STATUS_TTL:
        return None
    return item[1]

def remember(key, result):
    STATUS[key]=(time.monotonic(),None if result and result.get("pending") else result)

async def poll_status():
    sem=asyncio.Semaphore(4)
    async def check(key,dest):
        if key in BUSY:
            return
        async with sem:
            if key in BUSY:
                return
            started=time.monotonic()
            try:
                # Prefer VPN when there is fresh activity, LAN otherwise.
                row=next((r for r in b.monitor.snapshot.get("clients",[]) if r["key"]==key),{})
                age=b.monitor.rx_age(key)
                fresh=(age is not None and age<=RX_TIMEOUT) or bool(row.get("handshake") and 0<=time.time()-row["handshake"]<=RX_TIMEOUT)
                _,result=await asyncio.to_thread(reachable,key,dest,fresh)
            except Exception:
                result=None
            if key not in BUSY and STATUS.get(key,(0,None))[0]<=started:
                remember(key,result)
    while True:
        started=time.monotonic()
        try:
            current=targets()
            peers={r["key"] for r in b.monitor.snapshot.get("clients",[]) if r.get("managed")}
            for key in list(STATUS):
                if key not in current or key not in peers:
                    STATUS.pop(key,None)
            await asyncio.gather(*(check(key,dest) for key,dest in current.items() if key in peers))
        except Exception:
            pass
        await asyncio.sleep(max(0.5,POLL_INTERVAL-(time.monotonic()-started)))

def row_status(row, managed_remote, result, busy=False, now=None, rx_age=None, ping=None, failure_age=None):
    """Fresh authenticated inbound traffic is independent of SSH reachability."""
    now=time.time() if now is None else now
    recent_rx=rx_age is not None and 0<=rx_age<=RX_TIMEOUT
    # Fresh handshake is also proof of life, including after a monitor restart.
    handshake_age=now-row["handshake"] if row.get("handshake") else None
    recent_handshake=handshake_age is not None and 0<=handshake_age<=RX_TIMEOUT
    # After two missed probes from a known responder, old passive evidence
    # cannot keep the indicator green. New inbound traffic still overrides it.
    newer_traffic=(failure_age is not None and (
        (recent_rx and rx_age<failure_age) or
        (recent_handshake and handshake_age<failure_age)))
    if not row.get("enabled"):
        label,color="Deshabilitado","red-7"
    elif result is not None and not result["active"]:
        label,color="Desconectado","grey-6"
    elif ping=="unreachable" and not newer_traffic:
        label,color="Sin respuesta","amber-8"
    elif ping=="reachable" or recent_rx or recent_handshake:
        label,color="Conectado","green-7"
    elif result is not None and result["active"]:
        label,color="Sin respuesta","amber-8"
    elif managed_remote:
        label,color="No disponible","grey-6"
    elif row.get("handshake"):
        label,color="Sin respuesta","amber-8"
    else:
        label,color="Nunca conectado","grey-6"
    action=None
    if managed_remote and result is not None:
        if result["active"]:
            action="stop"
        elif row.get("enabled"):
            action="start"
    return {"state":label,"state_color":color,"action":action,"busy":busy}
