#!/usr/bin/env bash
# Create a tenant's anchor on this node and start its container.
#
# Usage: scripts/anchor/add-tenant.sh <name> <index> <storage-invite>
#   name     short tenant name, e.g. acme (container: raaz-acme)
#   index    1..99; the tenant gets sync port 7000+index and metrics port 9000+index (localhost only)
#   invite   the output of `raaz storage-invite` on one of the tenant's members
#
# Data lives in $TENANTS_DIR/<name> (default: deploy/tenants/<name>). Needs the raaz:latest image
# (docker build -t raaz:latest .).
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
TENANTS_DIR="${TENANTS_DIR:-$REPO_ROOT/deploy/tenants}"

if (( $# != 3 )); then
    sed -n '2,10p' "$0"; exit 1
fi
name="$1"; index="$2"; invite="$3"
data_dir="$TENANTS_DIR/$name"
sync_port=$((7000 + index))
metrics_port=$((9000 + index))

[[ "$name" =~ ^[a-z0-9-]+$ ]] || { echo "tenant name must be lowercase letters, digits and dashes" >&2; exit 1; }
(( index >= 1 && index <= 99 )) || { echo "index must be between 1 and 99" >&2; exit 1; }
[[ ! -e "$data_dir/vault.db" ]] || { echo "tenant $name already exists in $data_dir" >&2; exit 1; }

echo "Creating storage node for $name in $data_dir"
mkdir -p "$data_dir"
chown 10001 "$data_dir" 2>/dev/null || true          # the image runs as uid 10001
docker run --rm -v "$data_dir:/data" raaz:latest anchor-init "$invite"

echo "Starting container raaz-$name"
docker run -d --name "raaz-$name" --restart unless-stopped \
    --memory 32m --cpus 0.25 --read-only \
    -v "$data_dir:/data" \
    -p "$sync_port:7777" \
    -p "127.0.0.1:$metrics_port:9100" \
    raaz:latest >/dev/null

echo
echo "Tenant $name is up."
echo "  members add:  --peer <this-host>:$sync_port"
echo "  metrics:      curl -s 127.0.0.1:$metrics_port/metrics"
