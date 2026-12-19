#!/usr/bin/env bash
# Phase 5 through the real daemon: three members that never open a TCP sync session (no --peer, no beacon).
# They find each other's state only through a BEP 44 head on a private DHT and snapshot torrents.
# Needs one IP per node, e.g.:  sudo ip addr add 192.0.2.11/24 dev eth0  (and .12, .13)
#   IPS="192.0.2.11 192.0.2.12 192.0.2.13" ./demo_torrent.sh
set -e
R=${R:-./build/raaz}; export RAAZ_FAST=1 RAAZ_PASSWORD=hunter2
read -r IP1 IP2 IP3 <<< "${IPS:-192.0.2.11 192.0.2.12 192.0.2.13}"
rm -rf /tmp/T1 /tmp/T2 /tmp/T3
INV=$($R --dir /tmp/T1 init | tail -1)
$R --dir /tmp/T2 join "$INV" >/dev/null; $R --dir /tmp/T3 join "$INV" >/dev/null
$R --dir /tmp/T1 add github alice pw1 >/dev/null
common="--no-beacon --head-interval 5 --dht-local --metrics-addr 127.0.0.1"
$R --dir /tmp/T1 daemon --port 7601 --metrics-port 9601 --torrent-port 6901 --torrent-bind $IP1 --dht-bootstrap $IP2:6902 --dht-bootstrap $IP3:6903 $common 2>/tmp/T1.log &
$R --dir /tmp/T2 daemon --port 7602 --metrics-port 9602 --torrent-port 6902 --torrent-bind $IP2 --dht-bootstrap $IP1:6901 --dht-bootstrap $IP3:6903 $common 2>/tmp/T2.log &
$R --dir /tmp/T3 daemon --port 7603 --metrics-port 9603 --torrent-port 6903 --torrent-bind $IP3 --dht-bootstrap $IP1:6901 --dht-bootstrap $IP2:6902 $common 2>/tmp/T3.log &
trap 'kill -INT $(jobs -p) 2>/dev/null' EXIT
for i in $(seq 1 30); do sleep 2; [[ $($R --dir /tmp/T3 list 2>/dev/null | wc -l) -ge 1 ]] && break; done
echo "T3 sees (via DHT + torrent):"; $R --dir /tmp/T3 list
$R --dir /tmp/T2 add mail bob mailpw >/dev/null; $R --dir /tmp/T2 rm github >/dev/null
for i in $(seq 1 30); do sleep 2; [[ "$($R --dir /tmp/T1 list 2>/dev/null)" == "mail  (bob)" ]] && break; done
echo "T1 sees (via DHT + torrent):"; $R --dir /tmp/T1 list
echo "T1 metrics:"; curl -s 127.0.0.1:9601/metrics | grep -E "^raaz_(snapshots|heads)"
