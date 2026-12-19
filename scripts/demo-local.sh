#!/usr/bin/env bash
# Three laptops on one machine: three vault directories and three daemons that sync with each other
# over TCP. Shows that an entry added on one device reaches the others, and that a delete propagates.
#
# Usage: scripts/demo-local.sh
# shellcheck source=scripts/lib.sh
source "$(dirname "$0")/lib.sh"

require_raaz
use_test_credentials
make_work_dir local

A="$WORK_DIR/laptop-a"
B="$WORK_DIR/laptop-b"
C="$WORK_DIR/laptop-c"

step "Create a vault on laptop A and join it from B and C"
invite="$("$RAAZ" --dir "$A" init | tail -1)"
"$RAAZ" --dir "$B" join "$invite" >/dev/null
"$RAAZ" --dir "$C" join "$invite" >/dev/null
info "invite: ${invite:0:24}..."

step "Add an entry on A before any daemon runs"
"$RAAZ" --dir "$A" add github alice pw1 >/dev/null

step "Start the daemons in a ring: A -> B -> C -> A (plus LAN beacon discovery)"
start_daemon laptop-a "$A" --port 7001 --peer 127.0.0.1:7002
start_daemon laptop-b "$B" --port 7002 --peer 127.0.0.1:7003
start_daemon laptop-c "$C" --port 7003 --peer 127.0.0.1:7001

step "The entry reaches B and C"
expect_titles 20 "laptop B" "$B" github
expect_titles 20 "laptop C" "$C" github

step "On B: add 'mail' and delete 'github'"
"$RAAZ" --dir "$B" add mail bob mailpw >/dev/null
"$RAAZ" --dir "$B" rm github >/dev/null

step "Both changes reach A and C"
expect_titles 20 "laptop A" "$A" mail
expect_titles 20 "laptop C" "$C" mail

finish
