#!/usr/bin/env bash
# Stop a tenant's container and destroy its data (ciphertext and the store key).
# The tenant's members keep their own full copies; nothing they need is lost.
#
# Usage: scripts/anchor/remove-tenant.sh <name>
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
TENANTS_DIR="${TENANTS_DIR:-$REPO_ROOT/deploy/tenants}"

(( $# == 1 )) || { sed -n '2,5p' "$0"; exit 1; }
name="$1"
data_dir="$TENANTS_DIR/$name"

echo "Stopping container raaz-$name"
docker rm -f "raaz-$name" >/dev/null 2>&1 || echo "  (no container)"

if [[ -d "$data_dir" ]]; then
    echo "Shredding $data_dir"
    find "$data_dir" -type f -exec shred -u {} \;
    rmdir "$data_dir"
fi
echo "Tenant $name removed."
