#!/usr/bin/env bash
# Usage: remove-tenant.sh <name>
# Stops the tenant container and destroys its data (ciphertext + store key). Members keep their own copies.
set -euo pipefail
name=$1; dir="$(cd "$(dirname "$0")/.." && pwd)/tenants/$name"
docker rm -f "raaz-$name" 2>/dev/null || true
if [[ -d "$dir" ]]; then find "$dir" -type f -exec shred -u {} \; ; rmdir "$dir"; fi
echo "tenant $name removed"
