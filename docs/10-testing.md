# 10. Testing

## 10.1 Build types

CMake picks clang++ if it finds one and falls back to g++. Set `CXX=g++` (or `-DCMAKE_CXX_COMPILER=...`) to choose. Any compiler with `std::expected` works: GCC 13+ or clang 19+. CMake checks this up front and says so if the compiler is too old.

| Build type | Flags | Use it for |
|---|---|---|
| `Debug` (default) | `-g -O0`, AddressSanitizer + UBSan, abort on the first UB report | Development, tests, demo rehearsals |
| `DebugNoSan` | `-g -O0`, no sanitizers | Stepping through with gdb or lldb |
| `Release` | `-O3 -DNDEBUG` | Benchmarks, deployment |

```bash
cmake -S . -B build                                    # Debug
cmake -S . -B rel -DCMAKE_BUILD_TYPE=Release
cmake -S . -B build -DRAAZ_WARNINGS_AS_ERRORS=ON       # what scripts/check.sh uses
cmake --build build -j
```

Every target compiles with the strict warning set (`-Wconversion`, `-Wsign-conversion`, `-Wold-style-cast`, `-Wshadow` and more). The code builds warning-free with both clang 19 and GCC 13. `CMAKE_EXPORT_COMPILE_COMMANDS` writes `build/compile_commands.json`, which `.clangd` reads. `scripts/tidy.sh` runs the `.clangd` clang-tidy checks over `src/`, `test/` and `bench/` and reports zero findings; `scripts/tidy.sh --fix` applies the automatic fixes.

## 10.2 One command for everything

```bash
scripts/check.sh
```

It runs, in order: the formatting check, a Debug build with `-Werror`, the unit tests, `demo-local` and `demo-anchor`, plus `demo-torrent` when `RAAZ_TEST_IPS` is set. Each step prints PASS or FAIL, and the script exits non-zero if anything failed.

## 10.3 Unit tests (utest.h)

```bash
./build/raaz_tests                       # everything (about 4 s in Debug)
./build/raaz_tests --filter='sync.*'     # one group
./build/raaz_tests --list-tests          # all names
ctest --test-dir build                   # the same, through CTest
```

All tests are in `test/`, one file per topic, and build into one executable. Test names are sentences, so the output reads as a list of guarantees:

```
[ RUN      ] sync.a_session_between_synced_members_is_idle_and_costs_224_bytes
[       OK ] sync.a_session_between_synced_members_is_idle_and_costs_224_bytes (128542000ns)
```

| File | Group | What it covers |
|---|---|---|
| `test_crypto.cpp` | `crypto` | Argon2id determinism, distinct subkeys per purpose, identical subkeys across devices, secretbox round trip and failures |
| `test_record.cpp` | `record` | Seal/open, padding hides length, wrong keys, flipped ciphertext, changed version or tombstone flag, strict decoding, 489-byte wire size, uncertified devices, wrong epoch, the LWW total order |
| `test_store.cpp` | `store` | Merge independent of arrival order, tombstones, stale updates, digest equality, the digest cache seeing another connection's writes, `lamport_sum` monotonicity, metadata |
| `test_vault.cpp` | `vault` | Joining derives the same keys, wrong password at join and unlock, invite sizes, malformed invites, the Lamport clock, reading the role without a password |
| `test_sync.cpp` | `sync` | Two-way exchange, **idle session costs exactly 224 bytes**, delete propagation, concurrent edits converge, wrong keys fail the proof, the reflection attack, cross-vault sessions stop at HELLO |
| `test_storage_role.cpp` | `storage` | The anchor stores what it cannot read, relays to a member it never met, cannot write, rejects a store-key holder posing as a member, rejects uncertified records, replicates to a second anchor |
| `test_torrent.cpp` | `torrent` | Every member derives the same head key, storage nodes cannot use the transport, and (with `RAAZ_TEST_IPS`) three members syncing through a private DHT |
| `test_web.cpp` | `web` | JSON escaping/parsing and surrogate pairs, strict hex IDs, HTTP request framing and limits, `Host`/`Origin`/token/cookie/CSP checks, storage-node `403` gating, member CRUD lifecycle, invites, and a loopback socket round trip |

How the tests are built:

- **`test/helpers.hpp`** gives each test what it needs in one line: `TempDir` (a fresh `/tmp/raaz-test-XXXXXX`, deleted afterwards), `new_vault`, `join_vault`, `new_anchor`, `unrelated_keys`, `entry`, and `sync_pair(a, b)`, which runs one session over a socket pair through a relay thread that counts every byte.
- **No shared state.** Every test makes its own vaults in its own temporary directory, so tests can run in any order or alone.
- **No `UTEST_F` fixtures.** utest zero-fills fixture structs with `memset` after constructing them, which is undefined behaviour for C++ members such as `std::filesystem::path`. Tests use plain locals instead.
- **utest's `ASSERT_*` macros do not depend on `NDEBUG`**, so the tests check the same things in Release builds.

### The DHT test

`torrent.three_members_sync_through_a_private_dht` needs one IP address per node: the DHT ignores loopback, and nodes sharing one IP keep changing their node ids (section 7.6 of [libtorrent](07-libtorrent.md)). Without `RAAZ_TEST_IPS` it is reported as `SKIPPED`.

```bash
sudo scripts/test-ips.sh add          # adds 192.0.2.11-13 (a reserved test range) to the default interface
RAAZ_TEST_IPS="192.0.2.11 192.0.2.12 192.0.2.13" ./build/raaz_tests --filter='torrent.*'   # about 20 s
sudo scripts/test-ips.sh remove
```

## 10.4 Benchmarks (ubench.h)

```bash
cmake -S . -B rel -DCMAKE_BUILD_TYPE=Release && cmake --build rel -j
./rel/raaz_bench                                  # all (about 40 s)
./rel/raaz_bench --filter='sync.*'                # one group
./rel/raaz_bench --output=results.csv             # also write a CSV
```

| File | Group | Benchmarks |
|---|---|---|
| `bench_crypto.cpp` | `unlock`, `record`, `handshake` | Argon2id with the production and test presets; seal, open, anchor-side verify, encode+decode; proof MAC |
| `bench_store.cpp` | `store` | Insert one winning record (one transaction); cached digest; summaries + hash of 1,000 entries; read all 1,000 records |
| `bench_sync.cpp` | `sync` | Idle session, one changed entry, and member → anchor → member relay, all with real `run_session` calls over a socket pair |

ubench repeats each benchmark until its 95% confidence interval is within 2.5% and reports the mean. Operations under about 2 µs are timed 100 at a time (names ending in `_x100`), because a single run is too short to measure reliably on a shared machine. The `unlock.argon2id_production_preset` benchmark takes about 0.4 s per run, so filter it out while iterating on something else.

Results on one Xeon vCPU, clang 19, Release:

| Benchmark | Mean |
|---|---|
| `unlock.argon2id_production_preset` | 380 ms |
| `record.seal_one_entry` | 31.7 µs |
| `record.open_one_record` | 81.5 µs |
| `record.verify_one_record_as_anchor` | 77.6 µs |
| `store.insert_one_new_record` | 98.5 µs |
| `store.digest_when_cached_1000_entries_x100` | 107 µs (1.1 µs each) |
| `store.read_all_1000_records` | 132 µs |
| `sync.idle_session_1000_entries` | 143 µs |
| `sync.one_change_1000_entries` | 1.9 ms |
| `sync.member_to_anchor_to_member_one_change` | 1.3 ms |

Byte counts are tested, not benchmarked: `sync.a_session_between_synced_members_is_idle_and_costs_224_bytes` fails if the idle cost ever changes.

## 10.5 Demos (`scripts/`)

Each demo prints what it does step by step, checks the result, and ends with `All checks passed.` or a list of failures (exit code 1). Daemon logs stay in the working directory it prints at the start.

| Script | What it shows |
|---|---|
| `scripts/demo-local.sh` | Three member daemons on one machine in a ring. An entry reaches the others; a delete and a new entry from another device propagate. |
| `scripts/demo-anchor.sh` | Two members that know only the anchor sync through it. The anchor stores one record, refuses `list`, and relays changes both ways. |
| `scripts/demo-torrent.sh` | Three member daemons with no TCP peers and no beacon sync through a private DHT and snapshot torrents. Needs `sudo scripts/test-ips.sh add` first, or your own addresses in `IPS="a b c"`. |

All demos use `RAAZ_FAST=1` (cheap Argon2) and `RAAZ_PASSWORD` (no prompt) through `use_test_credentials` in `scripts/lib.sh`. **Never use either outside tests.**

Example output:

```
== The entry reaches B and C
   PASS laptop B sees: github
   PASS laptop C sees: github

== On B: add 'mail' and delete 'github'

== Both changes reach A and C
   PASS laptop A sees: mail
   PASS laptop C sees: mail

All checks passed.
```

## 10.6 What was verified, and where

| Item | Verified in the build sandbox | Still to verify by you |
|---|---|---|
| Unit tests (46), Debug with sanitizers and Release, clang 19 and GCC 13 with `-Werror` | Yes | Run on your machine |
| DHT test with three IPs | Yes | Run on your machine |
| `demo-local`, `demo-anchor`, `demo-torrent` | Yes (`demo-torrent` 3 of 3 runs) | Run on your machine |
| Metrics and `/healthz` | Yes (live `curl`) | |
| Public Mainline DHT across real networks | **No** (no internet DHT access in the sandbox) | Section 10.7 |
| Real laptops on Wi-Fi or a hotspot | No | Section 10.9 |
| Docker image build | **No** (Docker Hub was blocked); its build steps were run locally with GCC | Section 10.8 |
| Terraform and cloud-init | Syntax only | Section 10.8 |

## 10.7 Phase 5 on the public DHT (your test)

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

## 10.8 Phase 4 deployment (your test)

```bash
docker build -t raaz:latest .                     # builds with -Werror and runs raaz_tests inside
docker run --rm raaz:latest status                # "cannot unlock": expected, no vault yet
sudo scripts/anchor/add-tenant.sh acme 1 "$(raaz storage-invite 2>/dev/null)"
curl -s 127.0.0.1:9001/metrics | head
docker inspect --format '{{.State.Health.Status}}' raaz-acme
raaz daemon --peer 127.0.0.1:7001                 # a member syncing with the containerised anchor
sudo scripts/anchor/remove-tenant.sh acme

cd deploy/terraform && terraform init && terraform validate && terraform plan -var ...   # before any apply
```

## 10.9 The 3-laptop demo

Put three laptops on one phone hotspot (university Wi-Fi often isolates clients). Laptop A: `raaz init`, `raaz daemon`. Laptops B and C: `raaz join <invite>` with the same password, then `raaz daemon`. If multicast is blocked, use `--peer <A's IP>:7777`. Then:

1. Add an entry on A; it appears on B and C within one interval.
2. Stop B's daemon, add and remove entries on A, restart B: offline catch-up.
3. On C: `sqlite3 ~/.raaz/vault.db "select hex(id), lamport, length(wire) from records"`: ciphertext only, equal sizes.
4. `join` with a wrong password on a fourth machine fails immediately.
5. Optional: run an anchor on a VPS and show two laptops on different networks syncing through it.
