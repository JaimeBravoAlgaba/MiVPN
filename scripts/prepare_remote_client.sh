#!/bin/bash
set -euo pipefail
umask 077
[[ $EUID -eq 0 && $# -eq 1 && $1 =~ ^[a-z_][a-z0-9_-]{0,31}$ ]] || { echo "Uso: sudo bash scripts/prepare_remote_client.sh USUARIO_SSH"; exit 1; }
id "$1" >/dev/null
ROOT="$(cd -- "$(dirname -- "$0")" && pwd)"
apt-get update
apt-get install -y wireguard resolvconf sudo
install -d -m 0700 /etc/wireguard
install -o root -g root -m 0755 "$ROOT/client-stage.py" /usr/local/sbin/mivpn-client-stage
tmp="$(mktemp)"
trap 'rm -f "$tmp"' EXIT
printf '%s ALL=(root) NOPASSWD: /usr/local/sbin/mivpn-client-stage ""\n' "$1" > "$tmp"
chmod 0440 "$tmp"
visudo -cf "$tmp"
install -o root -g root -m 0440 "$tmp" /etc/sudoers.d/mivpn-client-stage
echo "Cliente preparado; ningún túnel activado."
