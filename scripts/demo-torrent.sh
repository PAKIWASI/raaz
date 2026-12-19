#!/usr/bin/env bash
# Phase 5 through the real daemon: three members that never open a TCP sync session (no --peer,
# no beacon). They find each other's state only through a BEP 44 head on a private DHT and
# download it as snapshot torrents.
#
# The DHT ignores loopback and is unreliable when nodes share an IP, so each member needs its
# own address. Add three with scripts/test-ips.sh first:
#
#   sudo scripts/test-ips.sh add
#   scripts/demo-torrent.sh                      # uses 192.0.2.11-13
#   IPS="10.0.0.5 10.0.0.6 10.0.0.7" scripts/demo-torrent.sh
# shellcheck source=scripts/lib.sh
source "$(dirname "$0")/lib.sh"

require_raaz
use_test_credentials
make_work_dir torrent

read -r IP1 IP2 IP3 <<< "${IPS:-192.0.2.11 192.0.2.12 192.0.2.13}"
for ip in "$IP1" "$IP2" "$IP3"; do
    ip -4 addr show | grep -q "inet $ip/" || die "$ip is not configured here. Run: sudo scripts/test-ips.sh add"
done

T1="$WORK_DIR/member-1"
T2="$WORK_DIR/member-2"
T3="$WORK_DIR/member-3"

step "Create the vault on member 1, join from members 2 and 3"
invite="$("$RAAZ" --dir "$T1" init | tail -1)"
"$RAAZ" --dir "$T2" join "$invite" >/dev/null
"$RAAZ" --dir "$T3" join "$invite" >/dev/null
"$RAAZ" --dir "$T1" add github alice pw1 >/dev/null

step "Start three daemons on a private 3-node DHT ($IP1, $IP2, $IP3)"
common=(--no-beacon --head-interval 5 --dht-local --metrics-addr 127.0.0.1)
start_daemon member-1 "$T1" --port 7601 --metrics-port 9601 --torrent-port 6901 --torrent-bind "$IP1" \
    --dht-bootstrap "$IP2:6902" --dht-bootstrap "$IP3:6903" "${common[@]}"
start_daemon member-2 "$T2" --port 7602 --metrics-port 9602 --torrent-port 6902 --torrent-bind "$IP2" \
    --dht-bootstrap "$IP1:6901" --dht-bootstrap "$IP3:6903" "${common[@]}"
start_daemon member-3 "$T3" --port 7603 --metrics-port 9603 --torrent-port 6903 --torrent-bind "$IP3" \
    --dht-bootstrap "$IP1:6901" --dht-bootstrap "$IP2:6902" "${common[@]}"

step "Member 1's entry reaches members 2 and 3 through the DHT head and a snapshot torrent"
expect_titles 90 "member 2" "$T2" github
expect_titles 90 "member 3" "$T3" github

step "Member 2 replaces 'github' with 'mail'; member 1 picks up the new head"
"$RAAZ" --dir "$T2" add mail bob mailpw >/dev/null
"$RAAZ" --dir "$T2" rm github >/dev/null
expect_titles 90 "member 1" "$T1" mail

step "Member 1's transport counters"
curl -s 127.0.0.1:9601/metrics | grep -E '^raaz_(snapshots|heads)' | sed 's/^/   /'

finish
