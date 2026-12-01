#!/bin/bash
# Run on a trusted Linux client, with a MiVPN-generated configuration.
set -euo pipefail
umask 077
[[ $EUID -eq 0 && $# -ge 1 && $# -le 2 ]] || { echo "Uso: sudo bash install_client.sh client.conf [--enable]"; exit 1; }
[[ $# -eq 1 || $2 == --enable ]] || exit 1
[[ -f $1 ]] || exit 1
if grep -Eiq '^[[:space:]]*(PreUp|PostUp|PreDown|PostDown)[[:space:]]*=' "$1"; then
    echo "Configuración con comandos externos rechazada"; exit 1
fi
command -v wg-quick >/dev/null || { apt-get update; apt-get install -y wireguard resolvconf; }
if grep -Eiq '^[[:space:]]*DNS[[:space:]]*=' "$1" && ! command -v resolvconf >/dev/null; then
    apt-get install -y resolvconf
fi
install -d -m 0700 /etc/wireguard
target=/etc/wireguard/mivpn.conf
if [[ -e $target ]] && ! cmp -s "$1" "$target"; then
    echo "Existe otra configuración mivpn.conf; no se sobrescribe"; exit 1
fi
if [[ ! -e $target ]]; then install -m 0600 "$1" "$target"; fi
if [[ $# -eq 2 ]]; then
    systemctl enable --now wg-quick@mivpn
else
    echo "Configuración instalada sin activar. Desde una consola local:"
    echo "sudo systemctl start wg-quick@mivpn"
fi
