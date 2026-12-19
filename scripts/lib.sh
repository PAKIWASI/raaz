#!/usr/bin/env bash
# Shared helpers for the scripts in this directory. Source it, do not run it:
#
#   source "$(dirname "$0")/lib.sh"
#
# Provides: logging (step, info, pass, fail, die), the raaz binary path ($RAAZ),
# daemon start/stop with automatic cleanup, waiting for a condition, and checks
# that compare `raaz list` output with what a demo expects.

set -euo pipefail

# ---------------------------------------------------------------------------
# Paths
# ---------------------------------------------------------------------------

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
RAAZ="${RAAZ:-$REPO_ROOT/build/raaz}"   # override with RAAZ=/path/to/raaz

# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------

if [[ -t 1 ]]; then
    BOLD=$'\e[1m'; GREEN=$'\e[32m'; RED=$'\e[31m'; DIM=$'\e[2m'; RESET=$'\e[0m'
else
    BOLD=""; GREEN=""; RED=""; DIM=""; RESET=""
fi

FAILURES=0

step() { printf '\n%s== %s%s\n' "$BOLD" "$*" "$RESET"; }
info() { printf '   %s%s%s\n' "$DIM" "$*" "$RESET"; }
pass() { printf '   %sPASS%s %s\n' "$GREEN" "$RESET" "$*"; }
fail() { printf '   %sFAIL%s %s\n' "$RED" "$RESET" "$*"; FAILURES=$((FAILURES + 1)); }
die()  { printf '%serror:%s %s\n' "$RED" "$RESET" "$*" >&2; exit 1; }

# Print a summary and exit non-zero if any check failed. Call at the end of every demo.
finish() {
    echo
    if (( FAILURES == 0 )); then
        printf '%s%sAll checks passed.%s\n' "$BOLD" "$GREEN" "$RESET"
    else
        printf '%s%s%d check(s) failed.%s Daemon logs are in %s\n' "$BOLD" "$RED" "$FAILURES" "$RESET" "$WORK_DIR"
        exit 1
    fi
}

# ---------------------------------------------------------------------------
# Setup
# ---------------------------------------------------------------------------

require_raaz() {
    [[ -x "$RAAZ" ]] || die "raaz binary not found at $RAAZ. Build first: cmake -S . -B build && cmake --build build"
}

# Demos use the cheap Argon2 preset and a fixed password so nothing prompts.
# Never set these outside tests: vaults made with RAAZ_FAST must always be opened with it.
use_test_credentials() {
    export RAAZ_FAST=1
    export RAAZ_PASSWORD="demo-password"
}

# A fresh scratch directory for this run, kept afterwards so the logs can be read.
make_work_dir() {
    WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/raaz-$1-XXXXXX")"
    info "working directory: $WORK_DIR"
}

# ---------------------------------------------------------------------------
# Daemons
# ---------------------------------------------------------------------------

DAEMON_PIDS=()

# start_daemon <name> <vault dir> [daemon options...]
# Runs `raaz daemon` in the background; its log goes to $WORK_DIR/<name>.log.
start_daemon() {
    local name="$1" dir="$2"; shift 2
    "$RAAZ" --dir "$dir" daemon "$@" 2>"$WORK_DIR/$name.log" &
    DAEMON_PIDS+=("$!")
    info "started $name (pid $!): raaz daemon $*"
}

stop_daemons() {
    (( ${#DAEMON_PIDS[@]} == 0 )) && return 0
    kill -INT "${DAEMON_PIDS[@]}" 2>/dev/null || true
    wait "${DAEMON_PIDS[@]}" 2>/dev/null || true
    DAEMON_PIDS=()
}
trap stop_daemons EXIT

# ---------------------------------------------------------------------------
# Waiting and checking
# ---------------------------------------------------------------------------

# wait_until <seconds> <command...>: retry the command every second until it succeeds.
wait_until() {
    local timeout="$1"; shift
    for (( t = 0; t < timeout; t++ )); do
        "$@" >/dev/null 2>&1 && return 0
        sleep 1
    done
    return 1
}

# The titles a vault can read, one per line, sorted.
titles() {
    "$RAAZ" --dir "$1" list 2>/dev/null | awk '{print $1}' | sort
}

# has_titles <vault dir> <title...>: true if the vault lists exactly these titles.
has_titles() {
    local dir="$1"; shift
    local expected actual
    expected="$(printf '%s\n' "$@" | sed '/^$/d' | sort)"
    actual="$(titles "$dir")"
    [[ "$actual" == "$expected" ]]
}

# expect_titles <seconds> <label> <vault dir> <title...>: wait for the vault to show exactly
# these titles, then report PASS or FAIL.
expect_titles() {
    local timeout="$1" label="$2" dir="$3"; shift 3
    if wait_until "$timeout" has_titles "$dir" "$@"; then
        pass "$label sees: ${*:-(nothing)}"
    else
        fail "$label should see: ${*:-(nothing)}; it sees: $(titles "$dir" | tr '\n' ' ')"
    fi
}
