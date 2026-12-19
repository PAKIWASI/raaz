#!/usr/bin/env bash
# Run clang-tidy with the same checks clangd uses from .clangd.
#
# Usage:
#   scripts/tidy.sh          report findings (exit 1 if any)
#   scripts/tidy.sh --fix    also apply the fixes clang-tidy can make itself
#
# Needs build/compile_commands.json (any cmake configure writes it).
# src/ gets the full set. test/ and bench/ also drop readability-magic-numbers,
# matching the PathMatch block at the end of .clangd.
set -euo pipefail

cd "$(dirname "$0")/.."
RUN_TIDY="${RUN_TIDY:-run-clang-tidy-19}"
TIDY="${CLANG_TIDY:-clang-tidy-19}"
APPLY="${CLANG_APPLY:-clang-apply-replacements-19}"

if [[ ! -f build/compile_commands.json ]]; then
    echo "no build/compile_commands.json: run cmake -S . -B build first" >&2
    exit 1
fi

checks="-*,bugprone-*,cert-*,clang-analyzer-*,cppcoreguidelines-*,modernize-*,performance-*,portability-*,readability-*"
checks+=",-readability-identifier-length,-readability-function-cognitive-complexity"
checks+=",-bugprone-easily-swappable-parameters"
checks+=",-cppcoreguidelines-avoid-magic-numbers,-cppcoreguidelines-pro-bounds-constant-array-index"
checks+=",-cppcoreguidelines-non-private-member-variables-in-classes,-cert-dcl03-c"

fix_args=()
if [[ "${1:-}" == "--fix" ]]; then
    fix_args=(-fix -clang-apply-replacements-binary "$APPLY")
fi

run() { # run <checks> <header filter> <file regex>
    "$RUN_TIDY" -p build -clang-tidy-binary "$TIDY" "${fix_args[@]}" -checks="$1" \
        -header-filter="$PWD/$2" -quiet "$3" 2>/dev/null | grep 'warning:' | sort -u || true
}

findings="$(run "$checks" 'src/.*' 'src/')"
findings+="$(run "$checks,-readability-magic-numbers" '(src|test|bench)/.*' 'test/|bench/')"

if [[ -n "$findings" ]]; then
    echo "$findings"
    echo "$(grep -c 'warning:' <<<"$findings") clang-tidy findings"
    exit 1
fi
echo "clang-tidy: no findings"
