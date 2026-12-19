# 4. Sync protocol

Implementation: `run_session()` in `src/sync.hpp`. It runs over any connected, reliable byte stream (a TCP socket in the daemon, a `socketpair` in the tests).

## 4.1 Framing

Every message is:

```
type (1 byte) ‖ length (4 bytes, little-endian) ‖ body (length bytes)
```

| Type | Value | Body |
|---|---|---|
| `HELLO` | 1 | `tag(8) ‖ role(1) ‖ nonce(24)` = 33 bytes |
| `PROOF` | 2 | MAC, 32 bytes |
| `SUMMARY` | 3 | `count(u32) ‖ count × [ id(16) ‖ lamport(u64) ‖ dev(8) ]` |
| `WANT` | 4 | `count(u32) ‖ count × id(16)` |
| `RECORDS` | 5 | `count(u32) ‖ count × [ len(u32) ‖ encoded record ]` |
| `DIGEST` | 6 | BLAKE2b digest, 32 bytes |

`recv_msg` rejects a message of the wrong type and any body over 64 MiB. The `Reader` in `src/wire.hpp` bounds every length field (blobs over 16 MiB are rejected) and sets `ok = false` instead of reading past the end, so a malicious peer cannot cause an over-read or a huge allocation.

All integers are little-endian. `tag = BLAKE2b-64(vault_id)` identifies the vault without revealing its id.

## 4.2 Turn-taking

Both sides speak in each step. To make blocking sockets safe, the **initiator always sends first and the responder always receives first** (the `step` lambda):

```
initiator: send(X) then recv(X)
responder: recv(X) then send(X)
```

Neither side can end up blocked on `send` while the other is blocked on `send`, so there is no deadlock regardless of buffer sizes.

## 4.3 The session

```mermaid
sequenceDiagram
  participant I as Initiator
  participant R as Responder
  I->>R: HELLO tag, role_I, n_I
  R->>I: HELLO tag, role_R, n_R
  Note over I,R: check tag and role; pick key = auth or store
  I->>R: PROOF MAC(key, 'I', tag, roles, n_I, n_R)
  R->>I: PROOF MAC(key, 'R', tag, roles, n_I, n_R)
  Note over I,R: verify; mismatch = BadPassword
  I->>R: DIGEST d_I
  R->>I: DIGEST d_R
  Note over I,R: d_I == d_R: idle, stop (224 bytes total)
  I->>R: SUMMARY
  R->>I: SUMMARY
  I->>R: WANT ids I needs
  R->>I: WANT ids R needs
  I->>R: RECORDS R asked for
  R->>I: RECORDS I asked for
  Note over I,R: verify + decrypt each, then put_if_newer
```

Step by step:

1. **HELLO.** Each side sends the vault tag, its role (1 = member, 2 = storage) and a fresh random nonce. A different tag or an invalid role ends the session with `Err::Proto`.
2. **Key selection.** If both roles are member, the proof key is `auth`. If either side is storage, it is `store`. A member can derive both; a storage node has only `store`.
3. **PROOF.** Each side sends `MAC(key, label ‖ tag ‖ role_init ‖ role_resp ‖ n_init ‖ n_resp)` and checks the peer's MAC against the value it expects. A mismatch returns `Err::BadPassword`. Section 2.7 of [Cryptography](02-cryptography.md) explains each field.
4. **DIGEST.** Each side sends its cached state digest. Equal digests end the session with `SyncStats.idle = true`.
5. **SUMMARY.** Each side sends `(id, lamport, dev)` for all its records, sorted by id.
6. **WANT.** Each side computes the ids where the peer's version is newer by `newer()`, or which it lacks entirely, and sends that list.
7. **RECORDS.** Each side sends the encoded records the peer asked for.
8. **Merge.** For every received record: `decode` (strict: the whole buffer must parse exactly), then `acceptable()` (members verify and decrypt; storage nodes verify signature and certificate), then `put_if_newer` under the DB lock. Only records that pass every check are stored.

`SyncStats` reports `received`, `sent` and `idle`.

## 4.4 Who can talk to whom

| Initiator \ Responder | Member | Storage |
|---|---|---|
| **Member** | `auth` proof; records decrypted on receipt | `store` proof; the anchor verifies certificates, the member decrypts what it receives |
| **Storage** | `store` proof | `store` proof; both verify certificates (anchor replicas syncing with each other) |

A node that holds only `store` but claims to be a member gets a member-member session, needs `auth`, and fails. Test 10 checks this.

## 4.5 Errors and timeouts

| Result | Meaning | Daemon behaviour |
|---|---|---|
| `Err::Proto` | I/O error, timeout, wrong message type, malformed body, tag mismatch | Close and retry next interval |
| `Err::BadPassword` | Proof mismatch: same vault, different keys | Log once per peer (`ProofLog`), count in metrics, retry next interval |
| success, `idle` | Already in sync | Counted as `raaz_sessions_total{result="idle"}` |
| success | Records exchanged | Logged when `received > 0` |

Sockets have receive and send timeouts: 3 s for outbound connections, 5 s for inbound. A stalled peer costs at most a few seconds and never blocks other sessions, because the DB lock is held only around individual store calls and never across network I/O.

## 4.6 Cost

Measured on one Xeon vCPU (Release build), payload bytes, both directions:

| Session | Bytes | CPU, both ends |
|---|---|---|
| Idle, any vault size (HELLO + PROOF + DIGEST) | 224 | 0.58 ms at 1,000 records |
| One changed record, 1,000 records | about 65 KB (two summaries dominate) | 3.2 ms |
| Full sync of 1,000 records to an empty node | 541 KB | 153 ms (mostly the receiver decrypting and inserting) |

Records are 489 bytes each on the wire.

## 4.7 Why no transport encryption?

Every record is already encrypted end to end and signed, and the handshake authenticates both sides. TLS would add certificate management for little security gain. What remains visible to a network observer is metadata: record ids, versions, counts, sizes (rounded to 256 bytes) and timing. See [Security analysis](11-security-analysis.md). Adding a Noise-style encrypted channel keyed from the proof is a possible future step.

## 4.8 Version history

| Version | Change |
|---|---|
| v1 (Phase 0) | HELLO with tag and nonce; PROOF = MAC of the peer nonce (reflectable) |
| v1.1 | PROOF binds label, tag and both nonces |
| v2 (Phase 1) | DIGEST step added |
| v3 (Phases 2 and 3) | HELLO carries the role; PROOF binds both roles and uses `auth` or `store`; record format v2 |

Older peers fail at HELLO or PROOF against a v3 node. There is no version negotiation yet: all devices in a vault must run the same release.
