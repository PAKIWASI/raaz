# 5. Storage and records

Implementation: `src/store.hpp` (SQLite), `src/record.hpp` (format), `src/wire.hpp` (serialization).

## 5.1 Why SQLite

One file per vault, transactional, crash-safe, no server, and fast enough that the store never limits sync. A vault of 1,000 secrets is a 480 KB file.

## 5.2 Schema

```sql
CREATE TABLE meta(k TEXT PRIMARY KEY, v BLOB);
CREATE TABLE records(id BLOB PRIMARY KEY, lamport INTEGER, dev BLOB, deleted INTEGER, wire BLOB);
```

- `meta` holds the node's identity and keys (see section 2.4 of [Cryptography](02-cryptography.md)).
- `records` holds exactly one row per entry id: the current **winner**. `lamport`, `dev` and `deleted` are copies of header fields, kept as columns so summaries and digests never decode records. `wire` is the full encoded record, exactly as it travels.

The database holds **only ciphertext** for entries. Opening `vault.db` with the `sqlite3` tool shows ids, version numbers and equal-sized blobs.

## 5.3 WAL mode and concurrency

`PRAGMA journal_mode=WAL` lets readers and one writer work at the same time. That matters because the CLI (`raaz add`) and the daemon open the same file from two processes. `sqlite3_busy_timeout(5000)` makes a blocked writer wait up to 5 s instead of failing immediately.

Inside the daemon, several threads share one `Store` (one SQLite connection): the accept loop, the outbound sync loop, the metrics server and the torrent thread. A `std::mutex` (`dbm`) guards every `Store` call. The rule that matters: **the mutex is held only around individual store calls, never while waiting on the network.** Holding it across I/O let two daemons syncing with each other stall until the socket timeout, a real bug fixed in Phase 0.

## 5.4 The merge: `put_if_newer`

This is the only way a record enters the database, whether it was written locally, received in a session or read from a snapshot:

```
BEGIN IMMEDIATE
  current = SELECT lamport, dev FROM records WHERE id = ?
  if no current, or newer(record, current):
      INSERT OR REPLACE INTO records ...
COMMIT
```

`BEGIN IMMEDIATE` takes the write lock before reading. Without it, the CLI and the daemon could both read the old version, and an older record could overwrite a newer one. If the lock cannot be obtained within the busy timeout, the function returns `false` and the record arrives again on the next sync. The function returns `true` only if it stored the record.

## 5.5 Summaries and the digest

- `summaries()` returns `(id, lamport, dev)` for every row, **ordered by id**. The order makes the digest deterministic.
- `digest()` is BLAKE2b over those triples. It is **cached**:
  - dropped after every successful local `put_if_newer`;
  - dropped whenever `PRAGMA data_version` changes. SQLite increments that value for a connection when *another* connection commits. This catches the CLI writing while the daemon runs (test 11).
- `lamport_sum()` is `SUM(lamport)`, the BEP 44 sequence number (section 3.7 of [Distributed systems](03-distributed-systems.md)).
- `max_lamport()` is the Lamport clock for the next local write.
- `count()` feeds the metrics.

With the cache, an idle sync session costs 0.58 ms of CPU for both ends together at 1,000 records.

## 5.6 Record format v2

```
offset  size  field
0       16    id          random, fixed for the life of the entry
16      8     lamport     u64 LE, version
24      1     deleted     0 or 1 (tombstone)
25      4     epoch       u32 LE, vault key epoch
29      32    author      device Ed25519 public key
61      64    cert        vault signature over "raaz-cert" ‖ author ‖ epoch
125     24    nonce       XChaCha20 nonce
149     4+n   ct          u32 LE length, then ciphertext (padded plaintext + 16-byte tag)
153+n   64    sig         device signature over id‖lamport‖deleted‖epoch ‖ nonce ‖ ct
```

A typical entry (a CI token with a URL) pads to 256 bytes of plaintext, giving 272 bytes of ciphertext and **489 bytes** on the wire. `decode()` is strict: every field must be present and the buffer must contain nothing after `sig`.

The plaintext inside the ciphertext is the entry: five length-prefixed strings (`title`, `user`, `pass`, `url`, `notes`), followed by ISO 7816-4 padding up to the next multiple of 256 bytes.

## 5.7 Serialization helpers (`src/wire.hpp`)

- `Writer`: appends `u8`, `u32`, `u64` (little-endian), raw bytes, and length-prefixed `blob`/`str`.
- `Reader`: the mirror image. Every read checks bounds. A short buffer or an oversized length sets `ok = false` and returns zeros. Callers check `ok` once after a group of reads. No exceptions, no over-reads.

## 5.8 Snapshot file format (Phase 5)

A snapshot is what a member seeds as a torrent:

```
count (u32 LE) ‖ count × [ len (u32 LE) ‖ encoded record ]
```

It is the whole `records` table: ciphertext only. A reader verifies and merges each record exactly as if it had arrived in a sync session (`TorrentSync::ingest`). A snapshot is limited to 2^20 records when read.

## 5.9 What is never stored

- No plaintext entry, anywhere, on any node.
- No password.
- No unwrapped vault key at rest. Members keep it wrapped; storage nodes never have it.
- Storage nodes store `store` and `sign_pk` in plaintext. That is their capability, and it cannot decrypt anything. Protect the anchor's data directory with file permissions (the Docker image runs as a non-root user; the systemd unit restricts paths).
