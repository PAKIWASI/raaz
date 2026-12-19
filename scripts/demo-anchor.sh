#!/usr/bin/env bash
# Two members that never connect to each other, syncing only through a storage-only anchor.
# Shows that the anchor relays changes in both directions, stores only ciphertext, and refuses to
# read entries.
#
# Usage: scripts/demo-anchor.sh
# shellcheck source=scripts/lib.sh
source "$(dirname "$0")/lib.sh"

require_raaz
use_test_credentials
make_work_dir anchor

M1="$WORK_DIR/member-1"
M2="$WORK_DIR/member-2"
ANCHOR="$WORK_DIR/anchor"

step "Create the vault on member 1, join from member 2"
invite="$("$RAAZ" --dir "$M1" init | tail -1)"
"$RAAZ" --dir "$M2" join "$invite" >/dev/null

step "Create an anchor from a storage invite (no password, cannot decrypt)"
storage_invite="$("$RAAZ" --dir "$M1" storage-invite 2>/dev/null)"
"$RAAZ" --dir "$ANCHOR" anchor-init "$storage_invite" >/dev/null
info "storage invite: ${storage_invite:0:24}..."

step "Start the anchor and both members; members know only the anchor (no beacon)"
start_daemon anchor   "$ANCHOR" --port 7400 --no-beacon
start_daemon member-1 "$M1"     --port 7401 --no-beacon --interval 2 --peer 127.0.0.1:7400
start_daemon member-2 "$M2"     --port 7402 --no-beacon --interval 2 --peer 127.0.0.1:7400

step "Member 1 adds an entry; it reaches member 2 through the anchor"
"$RAAZ" --dir "$M1" add github alice pw1 >/dev/null
expect_titles 20 "member 2" "$M2" github

step "The anchor holds the record but cannot read it"
records="$("$RAAZ" --dir "$ANCHOR" status | awk '/^records:/ {print $2}')"
if [[ "$records" == "1" ]]; then
    pass "anchor stores 1 record"
else
    fail "anchor should store 1 record, it has '$records'"
fi
if "$RAAZ" --dir "$ANCHOR" list >/dev/null 2>&1; then
    fail "anchor was able to list entries"
else
    pass "anchor refuses to list entries"
fi

step "Member 2 replaces 'github' with 'mail'; member 1 sees it through the anchor"
"$RAAZ" --dir "$M2" rm github >/dev/null
"$RAAZ" --dir "$M2" add mail bob mailpw >/dev/null
expect_titles 20 "member 1" "$M1" mail

finish
