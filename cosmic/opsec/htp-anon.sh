#!/usr/bin/env bash
# Hack the Planet OS (htp-os) v0.0.1-alpha
# OpSec network control helper: nftables killswitch, WireGuard/Tor routing, MAC randomization.
# Defaults to --dry-run to prevent unintended host network changes.

set -euo pipefail

VERSION="0.0.1-alpha"
EXECUTE=false
ACTION="${1:-status}"
IFACE="${HTP_NET_IFACE:-wlan0}"

if [[ $# -gt 0 ]]; then
    shift
fi

while [[ $# -gt 0 ]]; do
    case "$1" in
        --execute)
            EXECUTE=true
            shift
            ;;
        --dry-run)
            EXECUTE=false
            shift
            ;;
        --iface)
            IFACE="${2:?missing interface after --iface}"
            shift 2
            ;;
        -h|--help)
            cat <<EOF
htp-anon.sh v${VERSION} — Hack the Planet OS OpSec Helper

Usage:
  htp-anon.sh <status|killswitch-on|killswitch-off|tor-route|mac-spoof> [--iface IFACE] [--dry-run|--execute]

Defaults to --dry-run. Pass --execute (as root) to apply live nftables/link changes.
EOF
            exit 0
            ;;
        *)
            echo "Unknown argument: $1" >&2
            exit 2
            ;;
    esac
done

run_cmd() {
    if [[ "${EXECUTE}" == "true" ]]; then
        echo "[EXEC] $*"
        "$@"
    else
        echo "[DRY-RUN] $*"
    fi
}

case "${ACTION}" in
    status)
        echo "htp-anon v${VERSION} (mode=$( [[ "${EXECUTE}" == "true" ]] && echo execute || echo dry-run ))"
        if command -v nft >/dev/null 2>&1; then
            echo "nftables: installed"
        else
            echo "nftables: not installed"
        fi
        if command -v wg >/dev/null 2>&1; then
            echo "wireguard: installed"
        else
            echo "wireguard: not installed"
        fi
        ;;
    killswitch-on)
        run_cmd sudo nft add table inet htp_killswitch
        run_cmd sudo nft "add chain inet htp_killswitch output { type filter hook output priority 0; policy drop; }"
        run_cmd sudo nft add rule inet htp_killswitch output oifname "lo" accept
        run_cmd sudo nft add rule inet htp_killswitch output oifname "wg*" accept
        run_cmd sudo nft add rule inet htp_killswitch output oifname "tun*" accept
        ;;
    killswitch-off)
        run_cmd sudo nft delete table inet htp_killswitch
        ;;
    tor-route)
        run_cmd sudo systemctl start tor
        run_cmd sudo nft add table inet htp_tor
        ;;
    mac-spoof)
        run_cmd sudo ip link set dev "${IFACE}" down
        run_cmd sudo macchanger -r "${IFACE}"
        run_cmd sudo ip link set dev "${IFACE}" up
        ;;
    *)
        echo "Unsupported action: ${ACTION}" >&2
        exit 2
        ;;
esac
