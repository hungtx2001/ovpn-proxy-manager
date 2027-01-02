#!/bin/sh
# Per-container kill-switch: drop all egress except loopback, the VPN remote
# endpoint(s), bootstrap DNS, and the tunnel interface (tun+).
# Usage: killswitch.sh <proxy_port> <remote_ips_file> <dns_ips_file>
set -eu

PROXY_PORT="${1:?proxy port required}"
REMOTE_FILE="${2:?remote ip file required}"
DNS_FILE="${3:?dns ip file required}"

iptables -w -F INPUT
iptables -w -F OUTPUT
iptables -w -P INPUT DROP
iptables -w -P FORWARD DROP
iptables -w -P OUTPUT DROP

iptables -w -A INPUT -i lo -j ACCEPT
iptables -w -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
iptables -w -A INPUT -p tcp --dport "$PROXY_PORT" -m conntrack --ctstate NEW -j ACCEPT
iptables -w -A OUTPUT -o lo -j ACCEPT
iptables -w -A OUTPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT

while IFS= read -r ip; do
  [ -n "$ip" ] || continue
  case "$ip" in
    *:*) ;;
    *)
      iptables -w -A OUTPUT -d "$ip" -p udp --dport 53 -j ACCEPT
      iptables -w -A OUTPUT -d "$ip" -p tcp --dport 53 -j ACCEPT
      ;;
  esac
done < "$DNS_FILE"

while IFS= read -r ip; do
  [ -n "$ip" ] || continue
  case "$ip" in
    *:*) ;;
    *) iptables -w -A OUTPUT -d "$ip" -j ACCEPT ;;
  esac
done < "$REMOTE_FILE"

iptables -w -A OUTPUT -o tun+ -j ACCEPT

# Keep replies to proxy clients on the container's eth0 gateway even after
# OpenVPN installs 0.0.0.0/1 and 128.0.0.0/1 via tun0 (prevents asymmetric
# routing for LAN/public clients).
ETH0_GW="$(ip -4 route show default dev eth0 2>/dev/null | awk '{print $3; exit}')"
if [ -n "$ETH0_GW" ]; then
  ip -4 route replace default via "$ETH0_GW" dev eth0 table 100
  ip -4 rule del fwmark 0x100 table 100 2>/dev/null || true
  ip -4 rule add fwmark 0x100 table 100 priority 100
  iptables -w -t mangle -F OUTPUT
  iptables -w -t mangle -A OUTPUT -p tcp --sport "$PROXY_PORT" -j MARK --set-mark 0x100
fi

# IPv6 gets the same policy when the stack is present in this netns.
if [ -e /proc/net/if_inet6 ]; then
  ip6tables -w -F INPUT
  ip6tables -w -F OUTPUT
  ip6tables -w -P INPUT DROP
  ip6tables -w -P FORWARD DROP
  ip6tables -w -P OUTPUT DROP
  ip6tables -w -A INPUT -i lo -j ACCEPT
  ip6tables -w -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
  ip6tables -w -A INPUT -p tcp --dport "$PROXY_PORT" -m conntrack --ctstate NEW -j ACCEPT
  ip6tables -w -A OUTPUT -o lo -j ACCEPT
  ip6tables -w -A OUTPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
  while IFS= read -r ip; do
    [ -n "$ip" ] || continue
    case "$ip" in
      *:*)
        ip6tables -w -A OUTPUT -d "$ip" -p udp --dport 53 -j ACCEPT
        ip6tables -w -A OUTPUT -d "$ip" -p tcp --dport 53 -j ACCEPT
        ;;
    esac
  done < "$DNS_FILE"
  while IFS= read -r ip; do
    [ -n "$ip" ] || continue
    case "$ip" in
      *:*) ip6tables -w -A OUTPUT -d "$ip" -j ACCEPT ;;
    esac
  done < "$REMOTE_FILE"
  ip6tables -w -A OUTPUT -o tun+ -j ACCEPT
fi
