#!/bin/bash
# Additive and idempotent. No flushing, no policy changes, no iptables-save.
set -euo pipefail
[[ $EUID -eq 0 ]] || exit 1
source /etc/mivpn/network.env
[[ "$UPLINK" =~ ^[a-zA-Z0-9_.-]{1,15}$ && "$UPLINK" != wg0 && "$UPLINK" != lo ]] || exit 1
ip link show dev "$UPLINK" >/dev/null
SUBNET=10.0.0.0/24
PORT=51820
IPT=(iptables -w 5)
has() { "${IPT[@]}" -t "$1" -C "$2" "${@:3}" 2>/dev/null; }
add() { "${IPT[@]}" -t "$1" -I "$2" 1 "${@:3}"; }
# Keep preexisting forwarding configuration; persist only if not already enabled.
if [[ "$(sysctl -n net.ipv4.ip_forward)" != 1 ]]; then
    printf '%s\n' 'net.ipv4.ip_forward=1' > /etc/sysctl.d/99-mivpn-forward.conf
    sysctl -w net.ipv4.ip_forward=1
fi
if command -v ufw >/dev/null && LC_ALL=C ufw status | grep -q '^Status: active'; then
    # UFW maintains its own persistent rules. The old NUC rules are accepted as-is.
    if ! has filter ufw-user-input -p udp --dport "$PORT" -j ACCEPT; then
        ufw allow "$PORT/udp"
    fi
    if ! has filter ufw-user-forward -i wg0 -o "$UPLINK" -j ACCEPT &&
       ! has filter ufw-user-forward -i wg0 -o "$UPLINK" -s "$SUBNET" -j ACCEPT; then
        ufw route allow in on wg0 out on "$UPLINK" from "$SUBNET"
    fi
    # Return traffic is normally handled by UFW's established/related rule.
    # Do not open unsolicited inbound forwarding from the LAN.
else
    if ! has filter INPUT -p udp --dport "$PORT" -j ACCEPT; then
        add filter INPUT -p udp --dport "$PORT" -j ACCEPT
    fi
    if ! has filter FORWARD -i wg0 -j ACCEPT &&
       ! has filter FORWARD -i wg0 -o "$UPLINK" -j ACCEPT &&
       ! has filter FORWARD -i wg0 -o "$UPLINK" -s "$SUBNET" -j ACCEPT; then
        add filter FORWARD -i wg0 -o "$UPLINK" -s "$SUBNET" -j ACCEPT
    fi
    if ! has filter FORWARD -o wg0 -j ACCEPT &&
       ! has filter FORWARD -i "$UPLINK" -o wg0 -j ACCEPT &&
       ! has filter FORWARD -i "$UPLINK" -o wg0 -d "$SUBNET" -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT; then
        add filter FORWARD -i "$UPLINK" -o wg0 -d "$SUBNET" -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
    fi
fi
# Reuse the legacy generic masquerade or a subnet-specific equivalent.
if has nat POSTROUTING -o "$UPLINK" -j MASQUERADE ||
   has nat POSTROUTING -s "$SUBNET" -o "$UPLINK" -j MASQUERADE; then
    echo "NAT existente reutilizado."
else
    "${IPT[@]}" -t nat -A POSTROUTING -s "$SUBNET" -o "$UPLINK" -j MASQUERADE
fi
echo "Red MiVPN preparada: wg0 / $SUBNET -> $UPLINK, UDP $PORT."
