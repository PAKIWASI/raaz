#!/usr/bin/env bash
# Move a tenant to this node. Anchor state is re-derivable: the new container starts empty and
# resyncs from the tenant's members within one sync interval. Afterwards, run remove-tenant.sh
# for the same tenant on the old node.
#
# Usage: scripts/anchor/move-tenant.sh <name> <index> <storage-invite>
exec "$(dirname "$0")/add-tenant.sh" "$@"
