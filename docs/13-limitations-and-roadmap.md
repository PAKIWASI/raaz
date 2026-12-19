# 13. Limitations and roadmap

## 13.1 Known limitations

| Limitation | Impact | Planned fix |
|---|---|---|
| Last-writer-wins | One of two concurrent edits to the same entry is lost | Per-field merge, or keep both versions and let the user choose |
| No per-device revocation | Everyone who ever had the password stays a member | Phase 6: epoch rotation |
| Tombstones never collected | Deleted entries keep a row forever | Phase 6: collect tombstones older than a horizon that every member has seen |
| No export or import | No migration path out | Phase 6 |
| No key destruction command | End of life is manual | Phase 6: `raaz destroy` |
| Full summaries when digests differ | 32 bytes per record per changed session | Merkle-tree summaries (O(log n) round trips) |
| All-to-all peer selection | O(n²) sessions per interval for large groups | Random-k selection per round |
| CI runners pull the whole vault | Heavier cold starts for big vaults | Selective fetch by id |
| No protocol version negotiation | All devices in a vault must run the same release | Version byte in HELLO with N/N-1 support |
| Password is the only secret | Leaked invite plus ciphertext allows offline guessing | Two-secret derivation (device-held secret key) |
| Keys in ordinary memory | Readable by root on the device | `sodium_malloc`, `sodium_mlock`, disable core dumps in the binary |
| IPv4-only listener and beacon | Peers can connect out over IPv6 (names resolving to AAAA), but the daemon listens on IPv4 only | Dual-stack listener |
| Shared head key | Observers can link a vault's DHT activity | Rotate the head key per epoch |

## 13.2 Phase 6: lifecycle

1. **`raaz export <file>` / `raaz import <file>`:** an encrypted, self-describing archive (the snapshot format plus the wrapped key and metadata) for moving or archiving a vault.
2. **Epoch rotation (`raaz rotate`):** generate a new vault key, re-seal every record under the new epoch (about 34 µs per record, so 1,000 records take about 34 ms), publish a new wrapped key for the remaining members, and stop accepting the old epoch after a grace period. Members need a small keyring (epoch → keys) during the transition. Removed devices never receive the new wrapped key.
3. **`raaz destroy`:** wipe the database, snapshots and keys on a device, and on anchors through `remove-tenant.sh`.
4. **Tombstone collection:** drop tombstones whose version is below the minimum version every known member has acknowledged.

## 13.3 Phase 7: evaluation

1. **Load test:** 20 to 50 member daemons in network namespaces (`ip netns`) pointing at one anchor. Measure sessions per second, CPU, memory and bytes. This checks the Assignment 2 capacity figures (35 tenants per 1 GiB node).
2. **Churn and availability:** n daemons, each stopped with probability 0.5 every 10 s for 10 minutes. Log how often an entry can be fetched, and compare with `1 − (1 − p)^n`.
3. **NAT matrix:** `ip netns` with nftables NAT rules to emulate full-cone, symmetric and CGNAT. Record which transport works in each case.
4. **Public DHT timing:** time from publish to merge across real networks, over a day.
5. Put raw numbers in the report appendix and update the Assignment 2 figures where they differ.
