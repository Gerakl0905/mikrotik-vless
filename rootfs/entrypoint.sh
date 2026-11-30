#!/bin/sh
# mikrotik-vless entrypoint: tun (hev-socks5-tunnel) + policy routing + controller.
# Traffic that RouterOS routes to this container (veth, eth0) goes into tun0 -> socks 10800 -> Xray.
# The container's own traffic (Xray to nodes, lists, subscription) uses the normal default route.
set -u
# interface name inside RouterOS containers is the veth name (e.g. veth-mik), not eth0
detect_iface() { ip -o route show default 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}'; }
IFACE="${LAN_IFACE:-}"
for _ in $(seq 1 25); do [ -n "$IFACE" ] && break; IFACE=$(detect_iface); [ -n "$IFACE" ] || sleep 0.2; done
[ -n "$IFACE" ] || IFACE=$(ip -o link show | awk -F': ' '$2!="lo" && $2!~/^tun/ {sub(/@.*/,"",$2); print $2; exit}')
echo "lan interface: $IFACE, ip_forward=$(cat /proc/sys/net/ipv4/ip_forward 2>/dev/null)"
TABLE=100

mkdir -p /dev/net
[ -c /dev/net/tun ] || mknod /dev/net/tun c 10 200
for f in /proc/sys/net/ipv4/conf/*/rp_filter; do echo 0 > "$f" 2>/dev/null || true; done

# rule present? (don't delete+re-add: that leaves a window where transit traffic falls to "main")
has_rule() { ip $1 rule show pref $2 2>/dev/null | grep -q .; }

routes() {
  # tun0 may exist before it is up: retry instead of leaving the table closed for good
  n=0; until ip route replace default dev tun0 table "$TABLE" 2>/dev/null; do n=$((n+1)); [ $n -ge 25 ] && return 1; sleep 0.2; done
  # fail closed: if tun0 disappears (hev restart), transit traffic must not fall back to "main"
  ip route replace unreachable default metric 4000 table "$TABLE" 2>/dev/null
  # traffic addressed to the container itself (status page, REST replies) stays local;
  # RouterOS kernels put the "local" rule after ours, so add it explicitly first
  has_rule -4 99 || ip rule add pref 99 iif "$IFACE" lookup local
  has_rule -4 100 || ip rule add pref 100 iif "$IFACE" lookup "$TABLE"
  has_rule -4 101 || ip rule add pref 101 iif "$IFACE" unreachable
  # IPv6 (if the veth has a v6 address): same scheme
  if ip -6 addr show dev "$IFACE" scope global 2>/dev/null | grep -q inet6; then
    ip -6 route replace default dev tun0 table "$TABLE" 2>/dev/null
    ip -6 route replace unreachable default metric 4000 table "$TABLE" 2>/dev/null
    has_rule -6 99 || ip -6 rule add pref 99 iif "$IFACE" lookup local
    has_rule -6 100 || ip -6 rule add pref 100 iif "$IFACE" lookup "$TABLE"
    has_rule -6 101 || ip -6 rule add pref 101 iif "$IFACE" unreachable
    echo "ipv6 routing on"
  fi
}

# fail closed from the very first second: until tun0 exists, transit traffic from the router is unreachable
[ -n "$IFACE" ] || { echo "no interface found, exiting"; exit 1; }
closed() {
  ip route replace unreachable default metric 4000 table "$TABLE" 2>/dev/null
  has_rule -4 99 || ip rule add pref 99 iif "$IFACE" lookup local
  has_rule -4 100 || ip rule add pref 100 iif "$IFACE" lookup "$TABLE"
  has_rule -4 101 || ip rule add pref 101 iif "$IFACE" unreachable
  ip -6 route replace unreachable default metric 4000 table "$TABLE" 2>/dev/null
  has_rule -6 99 || ip -6 rule add pref 99 iif "$IFACE" lookup local 2>/dev/null
  has_rule -6 100 || ip -6 rule add pref 100 iif "$IFACE" lookup "$TABLE" 2>/dev/null
  has_rule -6 101 || ip -6 rule add pref 101 iif "$IFACE" unreachable 2>/dev/null
}
closed
# forwarding only now: until the rules above exist, transit traffic must not be routed via "main"
echo 1 > /proc/sys/net/ipv4/ip_forward 2>/dev/null || true
echo 1 > /proc/sys/net/ipv6/conf/all/forwarding 2>/dev/null || true

# keep hev-socks5-tunnel running; re-add routes every time tun0 is recreated
(
  while true; do
    hev-socks5-tunnel /etc/hev.yml &
    pid=$!
    for _ in $(seq 1 50); do ip link show tun0 >/dev/null 2>&1 && break; sleep 0.2; done
    routes && echo "tun0 up, routing $IFACE -> tun0"
    wait "$pid"
    echo "hev-socks5-tunnel exited ($?), restarting"
    sleep 2
  done
) &

exec /usr/local/bin/zrouter
