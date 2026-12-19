# Raaz

Peer-to-peer, end-to-end encrypted secret store (SE-315, Track A), in C++23 for Linux. Members hold the keys and full copies and sync directly. Anchors and volunteers are storage-only nodes: they store and serve ciphertext and cannot decrypt it. Across the internet, members also find each other's state through the BitTorrent DHT.

**Full documentation: [docs/](docs/README.md)**, from theory (cryptography, distributed systems, Kademlia) to implementation and operations.

## Build and test

```bash
sudo apt install build-essential cmake pkg-config libsodium-dev libsqlite3-dev libtorrent-rasterbar-dev
cmake -S . -B build -DCMAKE_BUILD_TYPE=Debug -DCMAKE_CXX_FLAGS="-fsanitize=address,undefined"
cmake --build build -j
./build/test_core        # 11 tests: "all core tests passed"
./demo_local.sh          # 3 members converge on one machine
./demo_anchor.sh         # 2 members sync only through a storage-only anchor
# Phase 5 needs one IP per node (the DHT ignores loopback), see docs/10-testing.md:
./build/tor_test 192.0.2.11 192.0.2.12 192.0.2.13
IPS="192.0.2.11 192.0.2.12 192.0.2.13" ./demo_torrent.sh
```

Needs GCC 13+ (`-std=c++23`), libsodium and SQLite 3. libtorrent-rasterbar 2.0 is optional; without it the binary builds without `--torrent-port`.

## Usage

```bash
raaz init                         # new vault; prints a member invite
raaz join <invite>                # new device; a wrong password fails here
raaz add github alice 'S3cret!'   # also: get <title>, list, rm <title>
raaz storage-invite               # capability for an anchor (cannot decrypt)
raaz --dir /srv/anc anchor-init <storage-invite>
raaz status
raaz daemon [--port N] [--peer host:port]... [--interval S] [--no-beacon]
            [--metrics-port N] [--metrics-addr IP]
            [--torrent-port N] [--torrent-bind IP] [--dht-bootstrap host:port]... [--head-interval S]
```

All options: [docs/12-cli-reference.md](docs/12-cli-reference.md). Deployment: [deploy/](deploy/) and [docs/08-anchor-operations.md](docs/08-anchor-operations.md).

## Phases

| Phase | Scope | Status |
|---|---|---|
| 0 | Tier 0 core: crypto, SQLite store, LWW merge, sync protocol, LAN beacon, CLI | Done |
| 1 | Summary digest: idle sessions end after 224 bytes | Done |
| 2 | Key hierarchy (random vault key wrapped by the password key), record v2 with epoch and device certificate, join-time password check | Done |
| 3 | Storage-only role for anchors and volunteers | Done |
| 4 | Anchor operations: `/metrics`, `/healthz`, Dockerfile, compose, systemd, cloud-init, Terraform, tenant scripts, alerts | Done (image build and Terraform not yet run) |
| 5 | Internet transport in the daemon: vault-derived BEP 44 head, snapshot torrents | Done (verified on a private DHT; public DHT test pending) |
| 6 | Lifecycle: export/import, epoch rotation, destroy, tombstone collection | Planned |
| 7 | Evaluation: netns load test, churn availability, NAT matrix | Planned |

## Measured (Release build, one Xeon vCPU)

| Measurement | Value |
|---|---|
| Record on the wire | 489 B |
| Seal / open one record | 33.8 µs / 80.6 µs |
| Idle sync session | 224 B payload, under 1 ms CPU for both ends at 1,000 secrets |
| Full sync, 1,000 secrets | 291 ms, 541 KB |
| Argon2id unlock | about 0.4 s, 256 MiB |
| Daemon memory | about 6 MB resident |

Re-run with `cmake --build rel --target bench && ./rel/bench`.

## Differences from the Assignment 2 report

- Device certificates travel inside each record (64 B), so storage nodes need no device list and every record is self-verifying. Records are 489 B instead of 421 B.
- Anchor replicas sync with each other through the same store-key sessions, so no extra protocol.
- The BEP 44 head key is derived from the vault key and shared by all members. Its sequence number is the sum of winning Lamport versions, so nothing extra is stored and it survives restarts.
