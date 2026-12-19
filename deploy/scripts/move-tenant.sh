#!/usr/bin/env bash
# Usage: move-tenant.sh <name> <index> <storage-invite-hex>   (run on the NEW node, then remove-tenant.sh on the old one)
# Anchor state is re-derivable: the new container starts empty and resyncs from members within one interval.
exec "$(dirname "$0")/add-tenant.sh" "$@"
