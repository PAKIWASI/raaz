# 10. Testing

## 10.1 Build types

```bash
# Debug with sanitizers: use this for development and before every demo
cmake -S . -B build -DCMAKE_BUILD_TYPE=Debug -DCMAKE_CXX_FLAGS="-fsanitize=address,undefined"
cmake --build build -j

# Release: use this for measurements
cmake -S . -B rel -DCMAKE_BUILD_TYPE=Release && cmake --build rel -j
```

`tests/test_core.cpp` starts with `#undef NDEBUG`, so its asserts run in Release builds too. Without that, a Release `test_core` would pass while checking nothing. That happened once and was fixed.

## 10.2 Unit tests (`./build/test_core`)

| # | Test | Property |
|---|---|---|
| 1 | Seal/open round trip; two passwords of different length give equal ciphertext sizes | Correctness, length hiding |
| 2 | Wrong keys fail; flipped ciphertext byte fails; changed `lamport` fails | AEAD with associated data |
| 3 | Two conflicting records inserted in both orders into two stores give byte-identical winners | Convergence |
| 4 | A tombstone with a higher version beats the live record; a stale update is ignored | Deletes, merge rule |
| 5 | Two vaults sync over a `socketpair` in both directions | Protocol end to end |
| 6a | Joining with the wrong password fails at join time | Key wrapping |
| 6b | A node with the right tag but different keys fails the proof on both sides and receives nothing | Peer authentication |
| 7 | Reflection: the attacker gets the victim, as initiator, to MAC the victim's own responder nonce, then replays it | Transcript-bound proofs |
| 8 | A second session between synced vaults ends at DIGEST | Digest short-circuit |
| 9 | A record certified by another vault, or carrying the wrong epoch, is rejected | Certificates |
| 10 | The anchor stores records it cannot open, relays them to a fresh member, cannot author, rejects a store-key holder posing as a member, rejects uncertified records | Storage role |
| 11 | The digest cache notices a write made through another connection | Cache invalidation |

## 10.3 Demos

| Script | Expected output |
|---|---|
| `./demo_local.sh` | `L3 sees: github (alice)`, then `L1 sees: mail (bob)` (github deleted) |
| `./demo_anchor.sh` | `M2 sees (via anchor): github (alice)`; anchor `role: storage`, `records: 1`; anchor `list` refused; `M1 sees (via anchor): mail (bob)` |
| `IPS="a b c" ./demo_torrent.sh` | `T3 sees (via DHT + torrent): github (alice)`, then `T1 sees ...: mail (bob)`, and T1's metrics show published, ingested and seen heads |

Each script uses `RAAZ_FAST=1` (cheap Argon2) and `RAAZ_PASSWORD` (no prompt). **Never use either outside tests.**

`demo_torrent.sh` and `tor_test` need one IP address per node, because the DHT ignores loopback and nodes sharing one IP are unreliable (section 7.6 of [libtorrent](07-libtorrent.md)):

```bash
sudo ip addr add 192.0.2.11/24 dev eth0     # pick free addresses on your LAN and interface
sudo ip addr add 192.0.2.12/24 dev eth0
sudo ip addr add 192.0.2.13/24 dev eth0
./build/tor_test 192.0.2.11 192.0.2.12 192.0.2.13      # ends with: tor_test passed (about 20-30 s)
IPS="192.0.2.11 192.0.2.12 192.0.2.13" ./demo_torrent.sh
sudo ip addr del 192.0.2.11/24 dev eth0     # clean up afterwards (and .12, .13)
```

## 10.4 What was verified, and where

| Item | Verified in the build sandbox | Still to verify by you |
|---|---|---|
| Unit tests 1-11 (ASan + UBSan, and Release) | Yes | Run on your machine |
| `demo_local.sh`, `demo_anchor.sh` | Yes | Run on your machine |
| Metrics and `/healthz` | Yes (live `curl`) | |
| `tor_test` (private DHT, 3 IPs) | Yes, 3 of 3 runs | Run on your machine |
| `demo_torrent.sh` (daemons, private DHT) | Yes | Run on your machine |
| Public Mainline DHT across real networks | **No** (the sandbox has no internet DHT access) | Section 10.5 |
| Real laptops on Wi-Fi or a hotspot | No | Section 10.7 |
| Docker image build | **No** (Docker Hub was blocked) | Section 10.6 |
| Terraform and cloud-init | Syntax only | Section 10.6 |

## 10.5 Phase 5 on the public DHT (your test)

You need two machines on **different networks** (for example a laptop at home and a VPS, or two phones' hotspots), both with internet access, and the same vault.

```bash
# Machine A
raaz init                                         # note the invite
raaz add github alice 'S3cret!'
raaz daemon --no-beacon --torrent-port 6881 --head-interval 30 --verbose --metrics-port 9100

# Machine B
raaz join <invite>
raaz daemon --no-beacon --torrent-port 6881 --head-interval 30 --verbose --metrics-port 9100
```

No `--peer`, no `--dht-local`. What should happen, in log order:

1. `[torrent] port 6881, vault head key ...`: identical key prefix on both machines.
2. With `--verbose`, a DHT bootstrap message within about 30 s.
3. A: `published snapshot seq 1 infohash ...`, then `head put stored on N DHT nodes (seq 1)` with N > 0.
4. B, within one or two head intervals: `head seq 1 -> fetching <infohash>`, then `merged 1 new records from snap-1-....raaz`.
5. `raaz list` on B shows `github`.
6. Change something on B: A should merge it after the next interval (the head moves to a higher `seq`).
7. Restart A's daemon and change something on A: B should still see it. This checks that `seq` survives restarts.

If step 3 shows `stored on 0 DHT nodes`, the DHT has not bootstrapped yet: wait for the automatic retry. If step 4 never shows `fetching`, check that UDP 6881 is not blocked outbound. If `fetching` appears but no `merged`, the torrent cannot find a peer: open TCP and UDP 6881 inbound on at least one side (or enable UPnP on the router), because two peers that are both unreachable cannot transfer.

Check `curl -s 127.0.0.1:9100/metrics | grep raaz_` for `raaz_snapshots_published_total`, `raaz_heads_seen_total` and `raaz_snapshots_ingested_total`.

## 10.6 Phase 4 deployment (your test)

```bash
docker build -t raaz:latest .                     # runs test_core during the build
docker run --rm raaz:latest status                # "cannot unlock": expected with no vault
mkdir -p deploy/tenants && cd deploy
sudo ./scripts/add-tenant.sh acme 1 "$(raaz storage-invite 2>/dev/null)"
curl -s 127.0.0.1:9001/metrics | head; docker inspect --format '{{.State.Health.Status}}' raaz-acme
raaz daemon --peer 127.0.0.1:7001                 # a member syncing to the containerised anchor
sudo ./scripts/remove-tenant.sh acme

cd terraform && terraform init && terraform validate && terraform plan -var ...   # before any apply
```

## 10.7 The 3-laptop demo

Put three laptops on one phone hotspot (university Wi-Fi often isolates clients). Laptop A: `raaz init`, `raaz daemon`. Laptops B and C: `raaz join <invite>` with the same password, then `raaz daemon`. If multicast is blocked, use `--peer <A's IP>:7777`. Then:

1. Add an entry on A; it appears on B and C within one interval.
2. Stop B's daemon, add and remove entries on A, restart B: offline catch-up.
3. On C: `sqlite3 ~/.raaz/vault.db "select hex(id), lamport, length(wire) from records"`: ciphertext only, equal sizes.
4. `join` with a wrong password on a fourth machine fails immediately.
5. Optional: run an anchor on a VPS and show two laptops on different networks syncing through it.

## 10.8 Benchmarks

`bench/bench.cpp` builds only on request: `cmake --build rel --target bench && ./rel/bench` (use a Release build). The measurements in `README.md` and the Assignment 2 appendix came from it: sessions run through a byte-counting proxy over a `socketpair`, CPU from `getrusage`, so network latency is excluded. Re-run it after protocol changes and update the numbers.
