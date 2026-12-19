#!/usr/bin/env bash
# Add or remove the extra IP addresses the DHT test and demo need (one address per DHT node).
#
# Usage:
#   sudo scripts/test-ips.sh add    [interface]     add 192.0.2.11, .12, .13
#   sudo scripts/test-ips.sh remove [interface]     remove them again
#        scripts/test-ips.sh show   [interface]     list the interface's IPv4 addresses
#
# The interface defaults to the one carrying the default route. 192.0.2.0/24 is reserved for
# documentation and testing, so it does not clash with real networks. Override with IPS="a b c".
set -euo pipefail

action="${1:-show}"
iface="${2:-$(ip -4 route show default | awk '{print $5; exit}')}"
read -r -a ips <<< "${IPS:-192.0.2.11 192.0.2.12 192.0.2.13}"

[[ -n "$iface" ]] || { echo "no default interface found; pass one explicitly" >&2; exit 1; }

has_ip() { ip -4 addr show dev "$iface" | grep -q "inet $1/"; }

case "$action" in
    add)
        for ip in "${ips[@]}"; do
            if has_ip "$ip"; then
                echo "  $ip already on $iface"
            else
                ip addr add "$ip/24" dev "$iface"
                echo "  added $ip to $iface"
            fi
        done
        echo
        echo "Now run:  RAAZ_TEST_IPS=\"${ips[*]}\" ./build/raaz_tests --filter='torrent.*'"
        ;;
    remove)
        for ip in "${ips[@]}"; do
            if has_ip "$ip"; then
                ip addr del "$ip/24" dev "$iface"
                echo "  removed $ip from $iface"
            fi
        done
        ;;
    show)
        ip -4 addr show dev "$iface" | awk '/inet / {print "  " $2}'
        ;;
    *)
        echo "usage: $0 add|remove|show [interface]" >&2
        exit 1
        ;;
esac
