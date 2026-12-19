# Raaz documentation

Raaz is a peer-to-peer, end-to-end encrypted secret store written in C++23 for Linux. A team's devices (laptops, servers, CI runners) each keep a full encrypted copy of the vault and synchronise directly. Optional always-on **anchors** in the cloud store and forward the same ciphertext without being able to read it. Over the internet, devices also find the latest vault state through the BitTorrent DHT.

These documents go from theory to implementation. Each one stands alone, but they build on each other in this order:

| # | Document | What it covers |
|---|---|---|
| 1 | [Overview](01-overview.md) | The problem, the core idea, roles, tiers, how the pieces fit |
| 2 | [Cryptography](02-cryptography.md) | Theory (AEAD, KDFs, Argon2id, Ed25519, MACs) and Raaz's key hierarchy, records, certificates and proofs |
| 3 | [Distributed systems](03-distributed-systems.md) | Replication, anti-entropy, Lamport clocks, last-writer-wins, convergence, digests, availability math |
| 4 | [Sync protocol](04-sync-protocol.md) | Byte-level wire format, the six messages, roles, the state machine, failure handling |
| 5 | [Storage and records](05-storage-and-records.md) | SQLite schema, WAL, transactions, the digest cache, the record format |
| 6 | [Networking](06-networking.md) | TCP sessions, LAN multicast discovery, threads and locking, NAT theory |
| 7 | [libtorrent and the DHT](07-libtorrent.md) | BitTorrent, Kademlia, BEP 44, and exactly how Raaz uses libtorrent 2.0 |
| 8 | [Anchor operations](08-anchor-operations.md) | The storage role in production: Docker, metrics, scaling, runbook |
| 9 | [Code walkthrough](09-code-walkthrough.md) | Every source file and its key functions, in dependency order |
| 10 | [Testing](10-testing.md) | Unit tests, demos, benchmarks, and the Phase 5 real-network test plan |
| 11 | [Security analysis](11-security-analysis.md) | Threat model, what each party learns, attacks considered, known limits |
| 12 | [CLI reference](12-cli-reference.md) | Every command and option |
| 13 | [Limitations and roadmap](13-limitations-and-roadmap.md) | What is not done, and Phases 6 and 7 |
| 14 | [Web UI](14-web-ui.md) | Embedded localhost-only Web UI and JSON REST API: usage, API reference, security model |
| 15 | [Public DHT test](15-public-dht-test.md) | Step-by-step guide for two laptops testing Raaz over the internet / public Wi-Fi |
| | [Glossary](glossary.md) | Terms used throughout |

## Quick start

```bash
sudo apt install build-essential cmake pkg-config libsodium-dev libsqlite3-dev libtorrent-rasterbar-dev libboost-dev
# On Arch/Artix: libsodium sqlite libtorrent-rasterbar boost
cmake -S . -B build && cmake --build build -j   # pass -DRAAZ_TORRENT=OFF to skip libtorrent
./build/raaz_tests                 # 56 tests (utest.h)
scripts/demo-local.sh              # 3 members on one machine
scripts/demo-anchor.sh             # 2 members through a storage-only anchor
scripts/check.sh                   # format + -Werror build + tests + demos
```

## Status

Phases 0 to 5 are implemented and tested locally (see [Testing](10-testing.md) for exactly what was verified where). Phase 5 has been verified on a private DHT with one IP per node. It still needs a run on the public Mainline DHT across real networks.
