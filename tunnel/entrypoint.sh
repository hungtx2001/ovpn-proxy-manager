#!/bin/sh
# Tunnel container entrypoint: applies kill-switch, starts OpenVPN, and only
# starts the authenticated HTTP+SOCKS5 proxy once tun0 is up and attached.
set -eu

PROXY_PORT="${PROXY_PORT:-8888}"
PROXY_USER="${PROXY_USER:?PROXY_USER is required}"
PROXY_PASS="${PROXY_PASS:?PROXY_PASS is required}"
VPN_USER="${VPN_USER:-}"
VPN_PASS="${VPN_PASS:-}"
CONFIG_SRC="${VPN_CONFIG:-/etc/openvpn/profile.ovpn}"
RUN_DIR="/run/ovpn"

umask 077
mkdir -p "$RUN_DIR"

case "$PROXY_USER$PROXY_PASS" in
  *[!A-Za-z0-9_-]*) echo "invalid proxy credentials" >&2; exit 1 ;;
esac

cp "$CONFIG_SRC" "$RUN_DIR/client.ovpn"
chmod 600 "$RUN_DIR/client.ovpn"

if grep -qi '^[[:space:]]*auth-user-pass[[:space:]]*$' "$RUN_DIR/client.ovpn"; then
  if [ -z "$VPN_USER" ] || [ -z "$VPN_PASS" ]; then
    echo "profile uses auth-user-pass but VPN credentials were not provided" >&2
    exit 1
  fi
fi
if [ -n "$VPN_USER" ] || [ -n "$VPN_PASS" ]; then
  printf '%s\n%s\n' "$VPN_USER" "$VPN_PASS" > "$RUN_DIR/creds"
  chmod 600 "$RUN_DIR/creds"
  printf '\nauth-user-pass %s\n' "$RUN_DIR/creds" >> "$RUN_DIR/client.ovpn"
fi

# Resolve remote endpoints and bootstrap DNS before locking egress.
: > "$RUN_DIR/remote_ips"
: > "$RUN_DIR/dns_ips"
awk 'BEGIN{IGNORECASE=1} /^[[:space:]]*remote[[:space:]]/ {print $2}' \
  "$RUN_DIR/client.ovpn" | while IFS= read -r host; do
  [ -n "$host" ] || continue
  case "$host" in
    *:*|[0-9]*.[0-9]*.[0-9]*.[0-9]*)
      printf '%s\n' "$host" >> "$RUN_DIR/remote_ips"
      ;;
    *)
      getent ahosts "$host" 2>/dev/null | awk '{print $1}' >> "$RUN_DIR/remote_ips" || true
      ;;
  esac
done
if [ ! -s "$RUN_DIR/remote_ips" ]; then
  echo "could not resolve any remote endpoint from profile" >&2
  exit 1
fi
awk '$1 == "nameserver" {print $2}' /etc/resolv.conf 2>/dev/null \
  | awk '/^[0-9A-Fa-f:.]+$/ {print}' >> "$RUN_DIR/dns_ips" || true
sort -u -o "$RUN_DIR/remote_ips" "$RUN_DIR/remote_ips"
sort -u -o "$RUN_DIR/dns_ips" "$RUN_DIR/dns_ips"

/usr/local/bin/killswitch.sh "$PROXY_PORT" "$RUN_DIR/remote_ips" "$RUN_DIR/dns_ips"

cat > "$RUN_DIR/gost.yaml" <<EOF
services:
- name: proxy
  addr: ":${PROXY_PORT}"
  handler:
    type: auto
    auther: proxy-auth
  listener:
    type: tcp
authers:
- name: proxy-auth
  auths:
  - username: '${PROXY_USER}'
    password: '${PROXY_PASS}'
log:
  level: warn
EOF
chmod 600 "$RUN_DIR/gost.yaml"

openvpn --config "$RUN_DIR/client.ovpn" --cd "$RUN_DIR" \
  --script-security 1 --redirect-gateway def1 &
VPN_PID=$!

tun_up() {
  ip link show tun0 2>/dev/null | grep -q 'LOWER_UP'
}

while ! tun_up; do
  if ! kill -0 "$VPN_PID" 2>/dev/null; then
    set +e
    wait "$VPN_PID"
    status=$?
    set -e
    echo "openvpn exited before tunnel came up" >&2
    exit "$status"
  fi
  sleep 1
done

GOST_PID=""

cleanup() {
  if [ -n "$GOST_PID" ]; then
    kill "$GOST_PID" 2>/dev/null || true
  fi
  kill "$VPN_PID" 2>/dev/null || true
}
trap 'cleanup; exit 0' TERM INT
trap cleanup EXIT

start_gost() {
  gost -C "$RUN_DIR/gost.yaml" &
  GOST_PID=$!
}

stop_gost() {
  if [ -n "$GOST_PID" ]; then
    kill "$GOST_PID" 2>/dev/null || true
    wait "$GOST_PID" 2>/dev/null || true
    GOST_PID=""
  fi
}

while :; do
  if ! kill -0 "$VPN_PID" 2>/dev/null; then
    set +e
    wait "$VPN_PID"
    status=$?
    set -e
    stop_gost
    exit "$status"
  fi
  if tun_up; then
    if [ -z "$GOST_PID" ] || ! kill -0 "$GOST_PID" 2>/dev/null; then
      start_gost
    fi
  else
    # Tunnel dropped: do not leave a proxy listener running.
    stop_gost
  fi
  sleep 1
done
