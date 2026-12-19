#!/usr/bin/env bash
# Format every C++ source with the repository's .clang-format.
#
# Usage:
#   scripts/format.sh           rewrite files in place
#   scripts/format.sh --check   only report files that need formatting (exit 1 if any)
#
# Vendored headers in third_party/ are left untouched.
set -euo pipefail

cd "$(dirname "$0")/.."
CLANG_FORMAT="${CLANG_FORMAT:-clang-format}"
mapfile -t files < <(find src test bench -name '*.cpp' -o -name '*.hpp' | sort)

if [[ "${1:-}" == "--check" ]]; then
    "$CLANG_FORMAT" --dry-run --Werror "${files[@]}"
    echo "all ${#files[@]} files are formatted"
else
    "$CLANG_FORMAT" -i "${files[@]}"
    echo "formatted ${#files[@]} files"
fi
