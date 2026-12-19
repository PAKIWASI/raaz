# Raaz

Peer-to-peer, end-to-end encrypted secret store (SE-315, Track A), in C++23 for Linux. Members hold the keys and full copies and sync directly. Anchors and volunteers are storage-only nodes: they store and serve ciphertext and cannot decrypt it. Across the internet, members also find each other's state through the BitTorrent DHT.

**Full documentation: [docs/](docs/README.md)**, from theory (cryptography, distributed systems, Kademlia) to implementation and operations.

## Build and test

```bash
sudo apt install build-essential cmake pkg-config libsodium-dev libsqlite3-dev libtorrent-rasterbar-dev libboost-dev
cmake -S . -B build                 # Debug with ASan + UBSan (default); clang++ if found, else g++
cmake --build build -j
./build/raaz_tests                  # 46 tests (utest.h), about 4 s
scripts/demo-local.sh               # 3 members converge on one machine
scripts/demo-anchor.sh              # 2 members sync only through a storage-only anchor
scripts/check.sh                    # formatting + -Werror build + tests + demos

# Phase 5 needs one IP per node (the DHT ignores loopback):
sudo scripts/test-ips.sh add
RAAZ_TEST_IPS="192.0.2.11 192.0.2.12 192.0.2.13" ./build/raaz_tests --filter='torrent.*'
scripts/demo-torrent.sh

# Benchmarks (ubench.h), Release build:
cmake -S . -B rel -DCMAKE_BUILD_TYPE=Release && cmake --build rel -j && ./rel/raaz_bench
```

Needs GCC 13+ or clang 19+ (for `std::expected`), libsodium and SQLite 3. libtorrent-rasterbar 2.0 is optional; without it the binary builds without `--torrent-port`. Build types: `Debug` (sanitizers), `DebugNoSan` (for gdb/lldb), `Release`. `-DRAAZ_WARNINGS_AS_ERRORS=ON` adds `-Werror`.

## Layout

```
src/          header-only implementation + main.cpp (CLI and daemon)
test/         utest.h suite, one file per topic
bench/        ubench.h benchmarks
scripts/      demos, checks, formatting, test IPs; scripts/anchor/ for tenant management
deploy/       Docker Compose, systemd, cloud-init, Terraform, Prometheus
docs/         theory to implementation
third_party/  utest.h, ubench.h (vendored, public domain)
```

Code style: `.clang-format` (run `scripts/format.sh`), editor diagnostics: `.clangd` with clang-tidy.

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

## Measured (Release, clang 19, one Xeon vCPU, from `./rel/raaz_bench`)

| Measurement | Value |
|---|---|
| Record on the wire | 489 B |
| Seal / open one record | 31.7 µs / 81.5 µs |
| Idle sync session, 1,000 secrets | 224 B (checked by a test), 143 µs |
| One changed entry, 1,000 secrets | 1.9 ms |
| Argon2id unlock | 380 ms, 256 MiB |
| Daemon memory | about 6 MB resident |

## Differences from the Assignment 2 report

- Device certificates travel inside each record (64 B), so storage nodes need no device list and every record is self-verifying. Records are 489 B instead of 421 B.
- Anchor replicas sync with each other through the same store-key sessions, so no extra protocol.
- The BEP 44 head key is derived from the vault key and shared by all members. Its sequence number is the sum of winning Lamport versions, so nothing extra is stored and it survives restarts.
