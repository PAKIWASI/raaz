# 9. Code walkthrough

The code is about 1,250 lines of header-only C++23 plus one `main.cpp`. Headers include each other in a strict chain, so reading them in this order means every name is defined before it is used:

```
common → wire → crypto → record → store → vault → sync → metrics → net → web_ui → web → tor → main
```

## 9.1 `src/common.hpp`: vocabulary

- `Bytes` (`std::vector<uint8_t>`) and `Arr<N>` (`std::array<uint8_t, N>`).
- `Err { BadPassword, Corrupt, BadSig, Io, Proto, NotFound }` and `Result<T> = std::expected<T, Err>`. Failures are values: functions return `std::unexpected(Err::...)` instead of throwing. Exceptions are kept for unrecoverable setup errors (Argon2 out of memory, a database that will not open).
- `hex()` / `unhex()` for invites and logs.

## 9.2 `src/wire.hpp`: serialization

`Writer` appends little-endian integers, raw bytes and length-prefixed blobs. `Reader` reads them back with bounds checks: on short input or an oversized length it sets `ok = false` and returns zeros. Every parser in the project is built from these two types, so there is exactly one place where untrusted bytes are read.

## 9.3 `src/crypto.hpp`: keys

- `derive_account(pw, salt, fast)`: Argon2id, then `wrap` and `local`.
- `member_keys(vault_key, epoch)`: `enc`, `auth`, `store`, the vault signing keypair and the BEP 44 seed.
- `VaultKeys::member` is `false` on storage nodes, whose `enc`, `auth`, `sign_sk` and `bep_seed` stay zero.
- `box_seal` / `box_open`: secretbox with the nonce prepended, for small local secrets.

## 9.4 `src/record.hpp`: the unit of replication

- `struct Record` and `newer()`: the total order used for last-writer-wins.
- `assoc()` (the AEAD associated data), `signed_bytes()`, `cert_msg()`, `make_cert()`.
- `encode()` / `decode()`: format v2, with strict decoding.
- `seal()`: entry → record (pad, certify, encrypt, sign).
- `verify_record()`: epoch, certificate, signature. Needs no decryption key.
- `open()`: `verify_record` then decrypt. Members only.
- `acceptable()`: picks `open` or `verify_record` by role. Every network input path goes through it.

## 9.5 `src/store.hpp`: SQLite

`class Store` wraps one connection:

- `set_meta` / `meta`: key-value metadata.
- `put_if_newer`: the merge, inside `BEGIN IMMEDIATE`.
- `summaries` (ordered by id), `digest` (cached, invalidated by local writes and by `PRAGMA data_version`), `lamport_sum`, `max_lamport`, `count`, `all`, `get`, `summary_of`.

## 9.6 `src/vault.hpp`: node identity

- `enum class Role { Member = 1, Storage = 2 }` and `struct Vault { Store st; Role role; VaultKeys keys; DeviceKey dev; salt; vault_id; tag(); }`.
- `create_vault(path, pw, invite*, fast)`: a new vault (random salt, id and vault key) or a join (unwraps the key from the invite; a wrong password returns `Err::BadPassword`).
- `create_storage(path, storage_invite)`: a storage node database.
- `unlock_vault`, `unlock_storage`, `peek_role` (reads the role without keys, so the CLI knows whether to ask for a password).
- `member_invite`, `storage_invite`, `new_id`, `put_entry` (stamps `max_lamport() + 1`; throws on storage nodes).

## 9.7 `src/sync.hpp`: the protocol

- `read_full` / `write_full` (both take a `std::span`) / `send_msg` / `recv_msg`: framing. `SocketPair` is an RAII `socketpair(2)` used by the tests and benches.
- `proof_mac(label, tag, role_init, role_resp, n_init, n_resp, key)`.
- `run_session(fd, vault, initiator, dbm)`: the whole exchange (see [Sync protocol](04-sync-protocol.md)). Two lambdas carry the design: `step` (turn-taking) and `db` (take the lock for exactly one store call).

## 9.8 `src/metrics.hpp`: observability

`struct Metrics` (atomic counters, `record(result)`), `render_metrics()`, `http_listen()`, `metrics_loop()`.

## 9.9 `src/net.hpp`: daemon plumbing

`Peers` (a thread-safe address map), `ProofLog` (logs each failing peer once), `tcp_listen`, `tcp_connect`, `beacon_loop`, `accept_loop`.

## 9.10 `src/web_ui.hpp` and `src/web.hpp`: localhost Web UI

- `src/web_ui.hpp`: `kIndexHtml` single-page app (vanilla HTML/CSS/JS, zero external dependencies, per-start CSP nonce).
- `src/web.hpp`: `json_quote`, `parse_json_object`, `parse_id_hex`, HTTP/1.1 parser/formatter, `Host`/`Origin`/token (`sodium_memcmp`) security checks, pure `handle_web_request()`, and `web_loop()` (bound strictly to `127.0.0.1`, closes `lfd` on exit).

## 9.11 `src/tor.hpp`: Phase 5 transport

- `TorrentOptions`: port, bind address, bootstrap list, `local_dht`, `verbose`.
- `TorrentSync`:
  - constructor: builds the session from `make_settings()`, derives the head keypair from `keys.bep_seed`, adds local DHT nodes if asked;
  - `publish_if_changed()`, `put_head()`, `fetch_head()`, `poll()`, `ingest()`, `prune_fetched()`, `should_put()`, `kick_local()`.
- `torrent_loop()`: the thread body.

## 9.12 `src/main.cpp`: CLI and daemon

1. `CommandLine` copies `argv` into strings once, then answers `positional()`, `option()`, `options()` (repeatable, such as `--peer`) and `flag()` (options without a value). Each command is its own `cmd_*` function; `run()` dispatches.
2. `init` / `join` / `anchor-init` create databases. Everything else first calls `unlock()`: storage nodes need no password; members are prompted (or read `RAAZ_PASSWORD`, tests only).
3. Storage nodes may only run `status` and `daemon`.
4. `daemon` starts the threads described in section 6.1 of [Networking](06-networking.md), then runs the outbound sync loop until SIGINT or SIGTERM.

The torrent transport is compiled in only when CMake finds libtorrent and `RAAZ_TORRENT` is on (the default). It defines `RAAZ_TORRENT=1` and links `PkgConfig::LIBTORRENT`.

## 9.13 Tests, benchmarks and scripts

| Path | What it holds |
|---|---|
| `test/` | utest.h suite: `main.cpp` (runner), `helpers.hpp` (`TempDir`, vault factories, `sync_pair` with byte counting), one `test_<topic>.cpp` per area. 56 tests. See [Testing](10-testing.md). |
| `bench/` | ubench.h benchmarks: `main.cpp`, `bench_helpers.hpp`, `bench_crypto.cpp`, `bench_store.cpp`, `bench_sync.cpp`. |
| `scripts/` | `lib.sh` (shared helpers), `demo-local.sh`, `demo-anchor.sh`, `demo-torrent.sh`, `test-ips.sh`, `format.sh`, `tidy.sh`, `check.sh`, and `anchor/` (add, move, remove tenant). |
| `third_party/` | utest.h and ubench.h, vendored unmodified (public domain). |

## 9.14 Build

`CMakeLists.txt` defines one interface target, `raaz_deps` (include path `src/`, libsodium, SQLite, threads, and libtorrent plus `RAAZ_TORRENT=1` when available), and three executables that link it: `raaz`, `raaz_tests` and `raaz_bench`. Third-party headers are added as `SYSTEM` includes so the strict warnings apply only to project code. Build types and options are in section 10.1 of [Testing](10-testing.md).

## 9.15 Conventions

- Formatting follows `.clang-format` (LLVM base, 4-space indent, 120 columns, function braces on their own line, aligned declarations). Run `scripts/format.sh`; `scripts/check.sh` fails on unformatted files.
- `.clangd` points clangd at `build/compile_commands.json` and enables clang-tidy checks in the editor. `scripts/tidy.sh` runs the same checks from the command line, and `scripts/check.sh` fails on any finding. `readability-magic-numbers` is off for `test/` and `bench/` only (a `PathMatch` block in `.clangd`), because literal values there are the test data.
- Code style that clang-tidy enforces: braces on every `if`/`for`/`while` body, trailing return types (`auto f() -> T`), one declaration per line, `[[nodiscard]]` on getters, no C arrays (`std::array`), no pointer arithmetic (`std::span` and `subspan`), no unchecked `optional`/`expected` access, and named constants for every size (`kKeyBytes`, `kNonceBytes`, and the `Key`/`Nonce`/`Id`/`Tag`/`DevId`/`NodeId` aliases in `common.hpp`).
- The five remaining `NOLINT` lines each carry their reason: three `reinterpret_cast`s (byte/char views and `sockaddr`), and the global `std::atomic<bool>` that the signal handler sets.
- The build is warning-free under `-Wconversion -Wsign-conversion -Wold-style-cast -Wshadow` and the rest of the set in `CMakeLists.txt`. Casts are explicit and named: `bytes_of`/`chars_of` for byte and text views, `as_sockaddr` for socket addresses, `wire_count` for u32 counts on the wire, `parse_port` for command-line ports.
- No em dashes, no exceptions for expected failures, no raw `new`.
- Every untrusted input goes through `Reader` and then `acceptable()`.
- The DB mutex is never held across network I/O or libtorrent calls that can block.
- Secrets that are only needed for a moment are wiped with `sodium_memzero`.
