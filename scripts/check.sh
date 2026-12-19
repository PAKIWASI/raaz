#!/usr/bin/env bash
# Everything a change should pass before it is committed, in order:
#   1. formatting        scripts/format.sh --check
#   2. Debug build       with -Werror, ASan and UBSan
#   3. unit tests        build/raaz_tests
#   4. clang-tidy        scripts/tidy.sh (skipped if run-clang-tidy-19 is not installed)
#   5. demos             demo-local and demo-anchor (demo-torrent too if RAAZ_TEST_IPS is set)
#
# Usage: scripts/check.sh
# shellcheck source=scripts/lib.sh
source "$(dirname "$0")/lib.sh"

cd "$REPO_ROOT" || exit 1

step "Formatting"
if scripts/format.sh --check >/dev/null 2>&1; then
    pass "all sources match .clang-format"
else
    fail "some files need formatting: run scripts/format.sh"
fi

step "Debug build (sanitizers, warnings as errors)"
cmake -S . -B build -DCMAKE_BUILD_TYPE=Debug -DRAAZ_WARNINGS_AS_ERRORS=ON >/dev/null
if cmake --build build -j >"${TMPDIR:-/tmp}/raaz-build.log" 2>&1; then
    pass "build"
else
    fail "build failed:"; tail -30 "${TMPDIR:-/tmp}/raaz-build.log"; exit 1
fi

step "Unit tests"
if build/raaz_tests >"${TMPDIR:-/tmp}/raaz-tests.log" 2>&1; then
    pass "$(grep -E '^\[  PASSED  \]' "${TMPDIR:-/tmp}/raaz-tests.log")"
else
    fail "unit tests:"; grep -E 'FAILED|error' "${TMPDIR:-/tmp}/raaz-tests.log" | head -20
fi

step "clang-tidy (checks from .clangd)"
if ! command -v "${RUN_TIDY:-run-clang-tidy-19}" >/dev/null; then
    echo "   skipped (run-clang-tidy-19 not installed)"
elif scripts/tidy.sh >"${TMPDIR:-/tmp}/raaz-tidy.log" 2>&1; then
    pass "no findings"
else
    fail "findings:"; tail -20 "${TMPDIR:-/tmp}/raaz-tidy.log"
fi

step "Demos"
for demo in demo-local demo-anchor; do
    if scripts/$demo.sh >"${TMPDIR:-/tmp}/raaz-$demo.log" 2>&1; then
        pass "$demo"
    else
        fail "$demo (see ${TMPDIR:-/tmp}/raaz-$demo.log)"
    fi
done
if [[ -n "${RAAZ_TEST_IPS:-}" ]]; then
    if IPS="$RAAZ_TEST_IPS" scripts/demo-torrent.sh >"${TMPDIR:-/tmp}/raaz-demo-torrent.log" 2>&1; then
        pass "demo-torrent"
    else
        fail "demo-torrent (see ${TMPDIR:-/tmp}/raaz-demo-torrent.log)"
    fi
else
    info "demo-torrent skipped (set RAAZ_TEST_IPS, see scripts/test-ips.sh)"
fi

WORK_DIR="${TMPDIR:-/tmp}"
finish
