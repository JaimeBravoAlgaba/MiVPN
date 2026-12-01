#!/bin/bash
set -euo pipefail
umask 077
[[ $EUID -eq 0 ]] || { echo "Ejecuta sudo bash scripts/install.sh [--endpoint HOST:51820] [ruta-clientes]"; exit 1; }
ROOT="$(cd -- "$(dirname -- "$0")/.." && pwd)"
ENDPOINT=""
LEGACY=""
while [[ $# -gt 0 ]]; do
    case "$1" in
        --endpoint) [[ $# -ge 2 ]] || exit 1; ENDPOINT="$2"; shift 2 ;;
        --help) echo "Uso: sudo bash scripts/install.sh [--endpoint HOST:51820] [ruta-clientes]"; exit 0 ;;
        -*) echo "Opción desconocida: $1"; exit 1 ;;
        *) [[ -z "$LEGACY" ]] || exit 1; LEGACY="$1"; shift ;;
    esac
done
if [[ -n "$LEGACY" && ! -d "$LEGACY" ]]; then
    echo "No existe la carpeta de clientes indicada"; exit 1
fi
if ! systemctl is-active --quiet mivpn.service && [[ -n "$(ss -H -ltn 'sport = :8081')" ]]; then
    echo "El puerto TCP 8081 está ocupado. No se modifica la red."; exit 1
fi
apt-get update
apt-get install -y wireguard python3-venv sudo iptables iproute2 openssl iputils-ping

getent passwd mivpn >/dev/null || useradd --system --user-group --home-dir /var/lib/mivpn/web --shell /usr/sbin/nologin mivpn
install -d -m 0755 /opt/mivpn /var/lib/mivpn
install -d -m 0700 /var/lib/mivpn/private
install -d -o mivpn -g mivpn -m 0700 /var/lib/mivpn/web
install -d -o root -g mivpn -m 0750 /etc/mivpn
if [[ -n "$ENDPOINT" || ! -f /etc/mivpn/defaults.json ]]; then
    python3 "$ROOT/scripts/set_defaults.py" "$ENDPOINT"
fi
install -o root -g root -m 0755 "$ROOT/mivpn_admin.py" /usr/local/sbin/mivpn-admin
install -o root -g root -m 0644 "$ROOT/app.py" "$ROOT/backend.py" "$ROOT/remote.py" "$ROOT/web_access.py" /opt/mivpn/
install -d -m 0755 /opt/mivpn/scripts
install -o root -g root -m 0644 "$ROOT/scripts/client-stage.py" /opt/mivpn/scripts/
# Only application dependencies need to be readable by the service account.
# Keep the restrictive umask for passwords, keys and private data.
(
    umask 027
    python3 -m venv /opt/mivpn/venv
    /opt/mivpn/venv/bin/python -m pip install -r "$ROOT/requirements.txt"
)
# Also repair environments created by previous installer versions.
chgrp -R mivpn /opt/mivpn/venv
chmod -R g+rX,g-w,o-w /opt/mivpn/venv
sudo -u mivpn -- /opt/mivpn/venv/bin/python -c 'import nicegui, qrcode, paramiko; print("Entorno Python accesible para MiVPN.")'
if [[ ! -f /etc/mivpn/web.json ]]; then
    python3 -c 'import getpass,hashlib,json,secrets
p=getpass.getpass("Contraseña MiVPN (mínimo 12 caracteres): ")
if len(p)<12 or p!=getpass.getpass("Repite contraseña: "): raise SystemExit("Contraseña inválida")
salt=secrets.token_bytes(16)
print(json.dumps(dict(salt=salt.hex(),hash=hashlib.scrypt(p.encode(),salt=salt,n=16384,r=8,p=1).hex(),secret=secrets.token_hex(32))))' > /etc/mivpn/web.json.tmp
    install -o root -g mivpn -m 0640 /etc/mivpn/web.json.tmp /etc/mivpn/web.json
    rm -f /etc/mivpn/web.json.tmp
fi
printf '%s\n' 'mivpn ALL=(root) NOPASSWD: /usr/local/sbin/mivpn-admin ""' > /etc/mivpn/sudoers.tmp
chmod 0440 /etc/mivpn/sudoers.tmp
visudo -cf /etc/mivpn/sudoers.tmp
install -m 0440 /etc/mivpn/sudoers.tmp /etc/sudoers.d/mivpn
rm /etc/mivpn/sudoers.tmp
# Prepare WireGuard only after the web dependencies and password are ready.
bash "$ROOT/scripts/setup_wireguard.sh"
if [[ -n "$LEGACY" ]]; then
    /usr/local/sbin/mivpn-admin --import "$LEGACY"
fi
install -o root -g root -m 0755 "$ROOT/scripts/web-network.py" /usr/local/sbin/mivpn-web-network
install -m 0644 "$ROOT/scripts/mivpn.service" /etc/systemd/system/mivpn.service
systemctl daemon-reload
systemctl enable mivpn.service
systemctl restart mivpn.service
# Type=simple can report successful startup before Python has executed.
if ! python3 - <<'PY'
import time
import ssl
import urllib.request
for _ in range(30):
    try:
        context=ssl.create_default_context(cafile="/etc/mivpn/web.crt")
        with urllib.request.urlopen("https://127.0.0.1:8081/login", timeout=1, context=context) as response:
            if response.status == 200:
                break
    except OSError:
        pass
    time.sleep(1)
else:
    raise SystemExit("MiVPN no responde en el puerto 8081.")
PY
then
    journalctl -u mivpn.service -n 40 --no-pager
    exit 1
fi
echo "MiVPN instalado. Acceso HTTPS desde LAN y VPN:"
python3 -c 'import json,ipaddress; c=json.load(open("/etc/mivpn/web-access.json")); print(*(f"https://{ipaddress.ip_interface(c[k]).ip}:8081" for k in ("lan","vpn")),sep="\n")'
