#!/usr/bin/env bash
# Simulates 3 laptops on one machine (3 data dirs, 3 ports). Fast Argon2 + env password for testing only.
set -e
R=${R:-./build/raaz}; export RAAZ_FAST=1 RAAZ_PASSWORD=hunter2
rm -rf /tmp/L1 /tmp/L2 /tmp/L3
INV=$($R --dir /tmp/L1 init | tail -1)
$R --dir /tmp/L2 join "$INV" >/dev/null; $R --dir /tmp/L3 join "$INV" >/dev/null
$R --dir /tmp/L1 add github alice pw1
$R --dir /tmp/L1 daemon --port 7001 --peer 127.0.0.1:7002 2>/tmp/L1.log &
$R --dir /tmp/L2 daemon --port 7002 --peer 127.0.0.1:7003 2>/tmp/L2.log &
$R --dir /tmp/L3 daemon --port 7003 --peer 127.0.0.1:7001 2>/tmp/L3.log &
trap 'kill -INT $(jobs -p) 2>/dev/null' EXIT
sleep 12; echo "L3 sees:"; $R --dir /tmp/L3 list
$R --dir /tmp/L2 add mail bob mailpw; $R --dir /tmp/L2 rm github
sleep 12; echo "L1 sees:"; $R --dir /tmp/L1 list
