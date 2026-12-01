#!/bin/bash
set -euo pipefail
umask 077
[[ $EUID -eq 0 ]] || { echo "Ejecuta sudo bash scripts/install.sh [ruta-clientes]"; exit 1; }
ROOT="$(cd -- "$(dirname -- "$0")/.." && pwd)"
command -v wg >/dev/null
test -f /etc/wireguard/wg0.conf
wg show wg0 >/dev/null
apt-get update
apt-get install -y python3-venv sudo
getent passwd mivpn >/dev/null || useradd --system --user-group --home-dir /var/lib/mivpn/web --shell /usr/sbin/nologin mivpn
install -d -m 0755 /opt/mivpn /var/lib/mivpn
install -d -m 0700 /var/lib/mivpn/private
install -d -o mivpn -g mivpn -m 0700 /var/lib/mivpn/web
install -d -o root -g mivpn -m 0750 /etc/mivpn
install -o root -g root -m 0755 "$ROOT/mivpn_admin.py" /usr/local/sbin/mivpn-admin
install -o root -g root -m 0644 "$ROOT/app.py" "$ROOT/backend.py" /opt/mivpn/
python3 -m venv /opt/mivpn/venv
/opt/mivpn/venv/bin/pip install -r "$ROOT/requirements.txt"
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
if [[ $# -gt 0 ]]; then
    /usr/local/sbin/mivpn-admin --import "$1"
fi
install -m 0644 "$ROOT/scripts/mivpn.service" /etc/systemd/system/mivpn.service
systemctl daemon-reload
systemctl enable mivpn.service
systemctl restart mivpn.service
echo "MiVPN instalado. Acceso mediante túnel SSH a 127.0.0.1:8080."
