#!/usr/bin/env bash
# Two members that never connect to each other, syncing only through a storage-only anchor.
# Fast Argon2 + env password for testing only.
set -e
R=${R:-./build/raaz}; export RAAZ_FAST=1 RAAZ_PASSWORD=hunter2
rm -rf /tmp/M1 /tmp/M2 /tmp/ANC
INV=$($R --dir /tmp/M1 init | tail -1)
$R --dir /tmp/M2 join "$INV" >/dev/null
SINV=$($R --dir /tmp/M1 storage-invite 2>/dev/null)
$R --dir /tmp/ANC anchor-init "$SINV"
$R --dir /tmp/ANC daemon --port 7400 --no-beacon 2>/tmp/ANC.log &
$R --dir /tmp/M1 daemon --port 7401 --no-beacon --interval 2 --peer 127.0.0.1:7400 2>/tmp/M1.log &
$R --dir /tmp/M2 daemon --port 7402 --no-beacon --interval 2 --peer 127.0.0.1:7400 2>/tmp/M2.log &
trap 'kill -INT $(jobs -p) 2>/dev/null' EXIT
$R --dir /tmp/M1 add github alice pw1 >/dev/null
sleep 6
echo "M2 sees (via anchor):"; $R --dir /tmp/M2 list
echo "anchor status:"; $R --dir /tmp/ANC status | grep -E "role|records"
echo "anchor trying to read:"; $R --dir /tmp/ANC list || true
$R --dir /tmp/M2 rm github >/dev/null; $R --dir /tmp/M2 add mail bob mailpw >/dev/null
sleep 6
echo "M1 sees (via anchor):"; $R --dir /tmp/M1 list
