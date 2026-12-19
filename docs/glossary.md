# Glossary

| Term | Meaning |
|---|---|
| **AD (associated data)** | Data authenticated by AEAD but not encrypted. In Raaz: `id ‖ lamport ‖ deleted ‖ epoch`. |
| **AEAD** | Authenticated encryption with associated data. Raaz uses XChaCha20-Poly1305. |
| **Anchor** | An always-on storage node in the cloud, one container per tenant. |
| **Anti-entropy** | Periodic pairwise comparison and repair of replicas. The Raaz sync session. |
| **Argon2id** | Memory-hard password hashing function (RFC 9106). |
| **auth key** | MAC key for proofs between two members. |
| **BEP** | BitTorrent Enhancement Proposal. BEP 5 is the DHT, BEP 44 stores data in it. |
| **Bencoding** | BitTorrent's serialization format (integers, strings, lists, dictionaries). |
| **Certificate (cert)** | Vault signature over a device key and epoch. Proves the author is enrolled. |
| **Convergence** | All replicas end in the same state once writes stop. |
| **DHT** | Distributed hash table. The Mainline DHT is a global Kademlia network. |
| **Digest** | BLAKE2b over all `(id, lamport, dev)` triples. Equal digests mean nothing to sync. |
| **enc key** | Record encryption key. Members only. |
| **Epoch** | Generation number of the vault key. Increases on rotation (Phase 6). |
| **Head** | The vault's BEP 44 mutable item: points to the latest snapshot torrent. |
| **Infohash** | SHA-1 of a torrent's `info` dictionary. Identifies the snapshot. |
| **Initiator / responder** | The side that opened the TCP connection, and the side that accepted it. |
| **Lamport clock** | A counter giving a causal order: each write is numbered above everything its writer has seen. |
| **local key** | Protects secrets at rest on one device (device key, password check). |
| **LSD** | BitTorrent Local Service Discovery (BEP 14): finds swarm peers on the LAN. |
| **LWW** | Last writer wins: the higher `(lamport, device)` pair wins a conflict. |
| **Magnet link** | `magnet:?xt=urn:btih:<infohash>`: enough to download a torrent. |
| **Member** | A device that knows the vault key: can read and write. |
| **Member invite** | `salt ‖ vault_id ‖ epoch ‖ wrapped vault key`. Needs the password to be useful. |
| **Proof** | The challenge-response MAC that opens every sync session. |
| **Record** | One encrypted, signed, certified vault entry as it travels and rests (489 bytes typical). |
| **Snapshot** | A file with all of a member's records, seeded as a torrent (Phase 5). |
| **Storage invite** | `vault_id ‖ epoch ‖ store ‖ sign_pk`. The capability to act as a storage node. |
| **Storage node** | Anchor or volunteer: stores and serves ciphertext, cannot read or write entries. |
| **store key** | MAC key for any sync session that involves a storage node. |
| **Tag** | `BLAKE2b-64(vault_id)`: identifies a vault in HELLO and the beacon without revealing its id. |
| **Tenant** | One team's vault as hosted by an anchor operator. |
| **Tombstone** | A record with `deleted = 1` that wins like any write, so deletions propagate. |
| **Vault key** | Random 32-byte key per epoch from which `enc`, `auth`, `store` and the signing keys derive. |
| **wrap key** | Password-derived key that seals the vault key. |
