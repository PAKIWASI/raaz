#!/usr/bin/env bash
# Usage: add-tenant.sh <name> <index> <storage-invite-hex>
# Creates the tenant's storage DB and starts its container on ports 7000+index (sync) and 9000+index (metrics).
set -euo pipefail
name=$1; idx=$2; sinv=$3
dir="$(cd "$(dirname "$0")/.." && pwd)/tenants/$name"
[[ -e "$dir/vault.db" ]] && { echo "tenant $name already exists" >&2; exit 1; }
mkdir -p "$dir"; chown 10001 "$dir" 2>/dev/null || true
docker run --rm -v "$dir:/data" raaz:latest anchor-init "$sinv"
docker run -d --name "raaz-$name" --restart unless-stopped --memory 32m --cpus 0.25 --read-only \
  -v "$dir:/data" -p "$((7000 + idx)):7777" -p "127.0.0.1:$((9000 + idx)):9100" raaz:latest
echo "tenant $name: sync port $((7000 + idx)), metrics 127.0.0.1:$((9000 + idx))"
