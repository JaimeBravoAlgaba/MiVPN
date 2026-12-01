#!/bin/bash
# Called by the installer. Preserve all existing configurations and keys.
set -euo pipefail
umask 077
[[ $EUID -eq 0 ]] || exit 1
ROOT="$(cd -- "$(dirname -- "$0")" && pwd)"
CONF=/etc/wireguard/wg0.conf
MANAGED=/etc/mivpn/network.env
install -d -m 0700 /etc/wireguard
if [[ ! -e "$CONF" ]]; then
    if ip link show dev wg0 >/dev/null 2>&1; then
        echo "wg0 existe sin configuración persistente; no se sobrescribe."
        exit 1
    fi
    # Reject overlapping LAN/container routes before reserving the VPN subnet.
    ip -j -4 route show table main | python3 -c '
import ipaddress,json,sys
vpn=ipaddress.ip_network("10.0.0.0/24")
for r in json.load(sys.stdin):
    dst=r.get("dst","default")
    if dst!="default" and ipaddress.ip_network(dst,strict=False).overlaps(vpn):
        sys.exit("La red 10.0.0.0/24 solapa una ruta existente: "+dst)
'
    UPLINK="$(ip -4 route show default | awk '{for(i=1;i<NF;i++) if($i=="dev"){print $(i+1);exit}}')"
    [[ "$UPLINK" =~ ^[a-zA-Z0-9_.-]{1,15}$ && "$UPLINK" != wg0 && "$UPLINK" != lo ]] || {
        echo "No se pudo identificar la interfaz física de salida"; exit 1;
    }
    # The environment is generated here, owned by root, and not editable by the web UI.
    printf 'UPLINK=%s\n' "$UPLINK" > "$MANAGED"
    chmod 0600 "$MANAGED"
    TMP="$(mktemp /etc/wireguard/.mivpn.XXXXXX)"
    trap 'rm -f "$TMP"' EXIT
    KEY="$(wg genkey)"
    printf '[Interface]\nAddress = 10.0.0.1/24\nListenPort = 51820\nPrivateKey = %s\n' "$KEY" > "$TMP"
    unset KEY
    chmod 0600 "$TMP"
    mv -T -- "$TMP" "$CONF"
    echo "Configuración nueva de WireGuard creada (sin clientes)."
else
    echo "Configuración WireGuard existente conservada."
fi
if [[ -f "$MANAGED" ]]; then
    # This marker is only generated for a fresh MiVPN-managed installation.
    install -o root -g root -m 0755 "$ROOT/network.sh" /usr/local/sbin/mivpn-network
    install -m 0644 "$ROOT/mivpn-network.service" /etc/systemd/system/mivpn-network.service
    install -d -m 0755 /etc/systemd/system/wg-quick@wg0.service.d
    install -m 0644 "$ROOT/network-dependency.conf" /etc/systemd/system/wg-quick@wg0.service.d/mivpn-network.conf
    systemctl daemon-reload
    # Recheck missing rules on upgrades without restarting the dependency or VPN.
    if systemctl is-active --quiet mivpn-network.service; then
        /usr/local/sbin/mivpn-network
        systemctl enable mivpn-network.service
    else
        systemctl enable --now mivpn-network.service
    fi
    if ip link show dev wg0 >/dev/null 2>&1; then
        systemctl is-active --quiet wg-quick@wg0.service || {
            echo "wg0 activo fuera de systemd; no se reinicia."; exit 1;
        }
        systemctl enable wg-quick@wg0.service
    else
        systemctl enable --now wg-quick@wg0.service
    fi
elif ! wg show wg0 >/dev/null 2>&1; then
    echo "wg0 existente está detenido; arráncalo manualmente y repite la instalación."
    exit 1
fi
wg show wg0 >/dev/null
