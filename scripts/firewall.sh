#!/bin/sh
# Restrict published proxy ports in Docker's DOCKER-USER chain to the
# admin-configured source CIDRs. Docker-published ports bypass UFW, so this
# rule is the actual host firewall for proxy ports.
#
# DOCKER-USER/FORWARD sees packets AFTER PREROUTING DNAT: --dport is the
# tunnel container port (8888), while the published host port is only visible
# as conntrack original destination port (--ctorigdstport). Matching both
# scopes the rule to our tunnel containers and leaves unrelated services
# (e.g. host port 11001 -> container port 1081) untouched.
#
# Usage: sudo ./scripts/firewall.sh apply <cidr> [<cidr> ...]
#        sudo ./scripts/firewall.sh clear
#        sudo ./scripts/firewall.sh show
set -eu

CHAIN="OVPN-PROXY"
PORT_MIN="${PORT_MIN:-38000}"
PORT_MAX="${PORT_MAX:-38099}"
PORTS="${PORT_MIN}:${PORT_MAX}"
TUNNEL_PORT="${TUNNEL_PORT:-8888}"

usage() {
  echo "usage: $0 apply <cidr>... | clear | show" >&2
  exit 2
}

require_chain() {
  iptables -w -N "$CHAIN" 2>/dev/null || true
}

match_tunnel() {
  echo "-p tcp --dport $TUNNEL_PORT -m conntrack --ctstate NEW --ctdir ORIGINAL --ctorigdstport $PORTS"
}

case "${1:-}" in
  apply)
    shift
    [ "$#" -ge 1 ] || usage
    for cidr in "$@"; do
      case "$cidr" in
        *[!0-9A-Fa-f:./]*) echo "invalid CIDR: $cidr" >&2; exit 2 ;;
      esac
    done
    require_chain
    iptables -w -F "$CHAIN"
    for cidr in "$@"; do
      # shellcheck disable=SC2086
      iptables -w -A "$CHAIN" $(match_tunnel) -s "$cidr" -j RETURN
    done
    # shellcheck disable=SC2086
    iptables -w -A "$CHAIN" $(match_tunnel) -j DROP
    if ! iptables -w -C DOCKER-USER -j "$CHAIN" 2>/dev/null; then
      iptables -w -I DOCKER-USER 1 -j "$CHAIN"
    fi
    echo "DOCKER-USER: published proxy ports ${PORTS}/tcp -> container port ${TUNNEL_PORT}/tcp allowed only from: $*"
    ;;
  clear)
    while iptables -w -C DOCKER-USER -j "$CHAIN" 2>/dev/null; do
      iptables -w -D DOCKER-USER -j "$CHAIN"
    done
    if iptables -w -L "$CHAIN" >/dev/null 2>&1; then
      iptables -w -F "$CHAIN"
      iptables -w -X "$CHAIN"
    fi
    echo "DOCKER-USER: $CHAIN rules removed"
    ;;
  show)
    iptables -w -S DOCKER-USER
    iptables -w -S "$CHAIN" 2>/dev/null || true
    ;;
  *)
    usage
    ;;
esac
