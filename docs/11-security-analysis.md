# 11. Security analysis

## 11.1 Assets

1. **Secret values** (passwords, tokens, keys) inside entries.
2. **Vault integrity:** nobody without the vault key can add, change, resurrect or delete entries.
3. **Availability** of the vault for members.
4. **Metadata:** who uses which vault, how many entries, when they change.

## 11.2 Parties and what each one learns

| Party | Holds | Learns | Can do |
|---|---|---|---|
| Member device | Password-derived keys, vault key, device key | Everything | Everything, including certify devices |
| Anchor or volunteer (storage role) | `store`, `sign_pk`, ciphertext | Record ids, versions, count, padded sizes, timing, member IPs | Store, serve, withhold, delay; impersonate a storage node to members |
| LAN observer | Packets | That someone runs Raaz (beacon), vault tag, everything a storage node learns about records in sessions it sees | Replay old messages (useless: fresh nonces) |
| Internet observer of the DHT (Phase 5) | Public DHT data | The vault's head key and target, snapshot infohashes, IPs that publish, look up or seed | Download snapshots (ciphertext) |
| Holder of a member invite | Salt, vault id, wrapped vault key | Nothing without the password | **Offline password guessing** against the wrapped key, at Argon2id cost |
| Holder of a storage invite | `store`, `sign_pk` | As a storage node | Act as a storage node: sync and store ciphertext |

## 11.3 Threats and how the design answers them

| Threat | Defence | Where |
|---|---|---|
| Read secrets from a stolen database | Entries encrypted with `enc`; the vault key is wrapped under a key derived with Argon2id (256 MiB, about 0.4 s per guess) | `crypto.hpp`, `vault.hpp` |
| Read secrets from an anchor | Anchors never receive `enc` or the vault key | `create_storage` |
| Modify or forge an entry in transit or at an anchor | AEAD with authenticated header; device signature; vault certificate. Members verify and decrypt every record before storing | `record.hpp`, `acceptable()` |
| Replay an old version as new | Version is in the AEAD associated data and the signature; the merge keeps only strictly newer records | `assoc()`, `put_if_newer` |
| Resurrect a deleted entry | `deleted` is authenticated; tombstones win by version | same |
| Inject records through a storage node | The storage acceptance rule needs a valid certificate from the vault signing key | `verify_record` |
| Join a sync without the password | Challenge-response proof with `auth` or `store` | `run_session` |
| Reflect or relay a proof | Proof binds label, tag, both roles and both nonces | `proof_mac`; test 7 |
| Storage node poses as a member | Member-member sessions need `auth`, which storage nodes never have; roles are inside the proof | test 10 |
| Malformed or huge messages | Bounded lengths (64 MiB message, 16 MiB blob), strict decoding, no over-reads | `wire.hpp`, `recv_msg`, `decode` |
| Timing side channel on MAC checks | `sodium_memcmp` | `run_session` |
| Lost updates under concurrency | Merge in a `BEGIN IMMEDIATE` transaction; never hold the DB lock across I/O | `store.hpp`, `sync.hpp` |
| Forged DHT head | BEP 44 items are signed with the vault-derived key; DHT nodes check signatures. Every record in a snapshot is still verified | `tor.hpp` |
| Malicious snapshot torrent | Piece hashes (BitTorrent) plus per-record verification; a snapshot is read with a record cap | `ingest()` |

## 11.4 What Raaz does not protect against

These are stated limits, not oversights:

1. **A compromised member device.** It has the vault key: it can read everything and write anything. This is inherent to end-to-end encryption.
2. **Weak passwords combined with a leaked invite or ciphertext.** Argon2id slows guessing; it does not make a weak password strong. The planned fix is the two-secret design (a device-held 128-bit secret key mixed into derivation).
3. **Per-device revocation.** Until epoch rotation (Phase 6), anyone who ever had the password stays a member. After rotation, a removed device keeps whatever it already decrypted. Revocation protects the future, not the past.
4. **Metadata.** Storage nodes and observers see ids, versions, counts, rounded sizes, timing and IP addresses. There is no transport encryption and no traffic padding. The DHT head links a vault's activity over time.
5. **Denial of service by storage nodes.** An anchor can refuse to serve. Members keep full copies; anchors are for convenience, never the only copy.
6. **Concurrent edits.** Last-writer-wins drops one of two simultaneous edits of the same entry.
7. **Global passive adversaries and traffic analysis.** Out of scope.
8. **Key material in memory.** Derived keys live in ordinary process memory while the daemon runs (no `mlock` yet). A root attacker on a member device can read them, which is covered by point 1 anyway.

## 11.5 Design decisions with security impact

- **Certificates inside each record** (64 bytes each) instead of a separate device list. Records are self-verifying; storage nodes need no extra state; a certificate cannot be stripped without the signature failing.
- **The vault signing key is held by every member.** Simple, and consistent with "every password holder is a member". An admin-only signing key would allow restricted members later.
- **No TLS.** Data is end-to-end encrypted and handshakes are mutually authenticated. TLS would add certificate management while protecting only metadata. A Noise-style channel keyed from the proof is a cleaner future option.
- **Storage invite in plaintext on the anchor.** The anchor must restart unattended. The invite cannot decrypt anything, and the deployment files restrict file access (non-root user, read-only root filesystem, systemd path protection).
- **Head key shared by all members.** It avoids a key-exchange step at the cost of linkability: everyone watching the DHT can tell that heads come from one vault.

## 11.6 Security tests

Most of `test/test_record.cpp`, `test/test_sync.cpp` and `test/test_storage_role.cpp` are security tests: tamper rejection, wrong keys, the reflection attack, certificate checks and the storage role. A suggested next step is fuzzing `decode()`, `recv_msg()` and `run_session()` with libFuzzer, since they parse all untrusted input.
