# 2. Cryptography

Raaz does not implement any cryptographic primitive. It uses libsodium for all of them. The engineering problem is using them correctly: right primitive, right key, right inputs bound together, and nothing reused across purposes. This document covers the theory first, then exactly how Raaz applies it.

## 2.1 Primitives, briefly

### Hash functions
A cryptographic hash maps any input to a fixed-size digest. It must be hard to find two inputs with the same digest (collision resistance) or an input for a given digest (preimage resistance). Raaz uses **BLAKE2b** (`crypto_generichash`) for the vault tag and the sync digest.

A plain hash is not a MAC. `H(key || message)` with SHA-2 is vulnerable to length extension, which is why keyed constructions exist.

### MACs (message authentication codes)
A MAC takes a secret key and a message and outputs a tag. Without the key you cannot produce a valid tag, and any change to the message invalidates it. Raaz uses `crypto_auth` (HMAC-SHA-512-256) for peer proofs. Tags are always compared with `sodium_memcmp`, which runs in constant time, so response timing does not leak how many bytes matched.

### Authenticated encryption with associated data (AEAD)
AEAD encrypts a message and authenticates it in one step, and can also authenticate extra data that stays in plaintext (the *associated data*, AD). Decryption fails if the key, nonce, ciphertext or AD differ in any bit. Raaz uses **XChaCha20-Poly1305** (`crypto_aead_xchacha20poly1305_ietf_*`):

- ChaCha20 stream cipher plus Poly1305 one-time authenticator (RFC 8439), extended to a **24-byte nonce**.
- A nonce must never repeat under one key. With 12-byte nonces, random nonces risk collisions after about 2^32 messages (birthday bound). With 24 bytes the risk is negligible, so Raaz safely uses a fresh random nonce for every record.

Small local secrets use `crypto_secretbox` (XSalsa20-Poly1305), libsodium's simple AEAD without associated data.

### Password hashing and key derivation
Passwords are low-entropy, so the function that turns them into keys must be **slow and memory-hard**. That way each guess costs an attacker real time and RAM. Raaz uses **Argon2id** (`crypto_pwhash`, RFC 9106):

| Preset | Ops limit | Memory | Used for |
|---|---|---|---|
| `MODERATE` | 3 | 256 MiB | Real vaults (about 0.4 s on one Xeon vCPU) |
| `INTERACTIVE` | 2 | 64 MiB | Tests only, when `RAAZ_FAST` is set |

A **salt** (16 random bytes per vault) makes the same password produce different keys in different vaults, which defeats precomputed tables.

Once there is one high-entropy master key, a **KDF** derives many independent subkeys from it. Raaz uses `crypto_kdf_derive_from_key` (BLAKE2b keyed with the master, a numeric subkey id and an 8-character context string). Knowing one subkey reveals nothing about the master or the other subkeys. This is *domain separation*.

### Signatures
**Ed25519** (`crypto_sign_*`, RFC 8032) produces 64-byte signatures with 32-byte public keys. Signing is deterministic, verification needs only the public key. Raaz uses it twice: each device signs its own records, and the vault signs device certificates.

### Padding
Encryption hides content, not length. A 4-character password and a 40-character one would produce different ciphertext sizes. Raaz pads every plaintext to a multiple of 256 bytes with `sodium_pad` (ISO/IEC 7816-4 padding), so typical entries all look the same size.

## 2.2 The key hierarchy

```
password + salt ──Argon2id──▶ account master
                                 ├─kdf(1,"raaz_wrp")─▶ wrap   unwraps the vault key
                                 └─kdf(2,"raaz_loc")─▶ local  protects secrets at rest on this device

vault key (32 random bytes, one per epoch, stored only wrapped)
   ├─kdf(1,"raaz_enc")─▶ enc    XChaCha20-Poly1305 key for records          (members)
   ├─kdf(2,"raaz_aut")─▶ auth   MAC key for member <-> member proofs         (members)
   ├─kdf(3,"raaz_sto")─▶ store  MAC key for any session with a storage node  (members + storage nodes)
   ├─kdf(4,"raaz_sgn")─▶ seed ─▶ Ed25519 vault signing keypair (sign_pk public, sign_sk members only)
   └─kdf(5,"raaz_bep")─▶ seed ─▶ libtorrent ed25519 keypair for the BEP 44 head  (members)
```

Implementation: `derive_account()` and `member_keys()` in `src/crypto.hpp`.

**Why a random vault key instead of deriving everything from the password?**

1. **Joining checks the password.** The invite carries the vault key wrapped under `wrap`. A wrong password cannot unwrap it, so `join` fails immediately instead of creating a vault that silently never syncs.
2. **Rotation without a new password.** Revoking a device means a new vault key (a new *epoch*) wrapped for the remaining members. The password does not change. (Rotation itself is Phase 6.)
3. **Room for a second secret.** A device-held secret key could later be mixed into the account master (the 1Password "two-secret" design) without changing anything below it.

**One key per purpose.** No key is used by two algorithms or for two jobs. `enc` only encrypts records, `local` only protects the device's own secrets, `auth` and `store` only appear inside proofs, and the signing seeds only produce signing keys.

## 2.3 Invites

| Invite | Layout | Secret? |
|---|---|---|
| **Member invite** (108 bytes, 216 hex) | `salt(16) ‖ vault_id(16) ‖ epoch(4) ‖ secretbox_wrap(vault key)(72)` | Not by itself: the vault key inside needs the password. But together with captured ciphertext it allows offline password guessing, so treat it as semi-private. |
| **Storage invite** (84 bytes, 168 hex) | `vault_id(16) ‖ epoch(4) ‖ store(32) ‖ sign_pk(32)` | **Yes, it is a capability.** Whoever holds it can act as a storage node for the vault. It still cannot decrypt anything or create entries. |

Code: `create_vault`, `create_storage`, `member_invite`, `storage_invite` in `src/vault.hpp`.

## 2.4 What is stored on a device

In the SQLite `meta` table:

| Key | Member | Storage node |
|---|---|---|
| `role` | 1 | 2 |
| `salt`, `vault_id`, `epoch` | yes | `vault_id`, `epoch` |
| `wrapped_vk` | vault key under `wrap` | no |
| `dev_pk`, `dev_sk` | device signing key; secret part under `local` | no |
| `check` | the constant `raaz-ok` under `local` (detects a wrong password at unlock) | no |
| `store`, `sign_pk` | no (derived at unlock) | yes, in plaintext: the node's capability |

`unlock_vault` runs Argon2id once, opens `check` to detect a wrong password, unwraps the vault key, derives all subkeys and decrypts the device key. Storage nodes have no password: `unlock_storage` just reads the stored capability, so an anchor restarts unattended.

## 2.5 Sealing a record

`seal()` in `src/record.hpp`:

1. Serialize the entry (five length-prefixed strings) and pad to a multiple of 256 bytes.
2. Fill the header: random 16-byte `id` (fixed for the life of the entry), `lamport` version, `deleted` flag, current `epoch`, and `author` = this device's public key.
3. `cert` = Ed25519 signature by the **vault signing key** over `"raaz-cert" ‖ author ‖ epoch`.
4. Random 24-byte nonce. Encrypt with XChaCha20-Poly1305 under `enc`, with **AD = `id ‖ lamport ‖ deleted ‖ epoch`**.
5. `sig` = Ed25519 signature by the **device key** over `AD ‖ nonce ‖ ciphertext`.

Why each binding matters:

- **AD** ties the ciphertext to its header. Without it, a peer could take an old ciphertext and attach a higher version number (replay), or flip `deleted` to resurrect an entry. With it, decryption fails.
- **`sig`** attributes the record to one device key.
- **`cert`** proves that device key was enrolled by someone holding the vault key. Without it, a storage node could not tell a real member's record from one made up by anyone with a fresh keypair.

## 2.6 Verifying a record

Two acceptance rules, chosen by role (`acceptable()` in `src/record.hpp`):

```
verify_record (storage nodes):
  epoch == current epoch
  Ed25519_verify(sign_pk, "raaz-cert" ‖ author ‖ epoch, cert)
  Ed25519_verify(author, AD ‖ nonce ‖ ct, sig)
  ciphertext at least one tag long

open (members): verify_record, then
  XChaCha20-Poly1305 decrypt with AD, then unpad, then parse
```

Members additionally decrypt, which proves the writer held `enc`. A storage node cannot decrypt, but the certificate gives it the same enrolment guarantee.

**What the certificate does and does not prove.** In Tier 0 every member holds the vault signing key, so any member can certify a new device. The certificate therefore proves "certified by a holder of the vault key", not "approved by an admin". That matches the threat model, where every password holder is a full member. Per-device revocation (Phase 6) works by rotating to a new epoch whose signing key the removed device never sees.

## 2.7 Peer proofs (challenge-response)

Every sync session starts with a mutual proof of key possession. Both sides send a fresh 24-byte nonce, then each sends:

```
MAC_key( label ‖ tag ‖ role_init ‖ role_resp ‖ n_init ‖ n_resp )
   label = 'I' from the initiator, 'R' from the responder
   key   = auth  if both sides are members
           store if either side claims the storage role
```

Every field defends against something specific:

| Field | Attack it stops |
|---|---|
| Fresh nonces | Replaying a proof recorded from an earlier session |
| `label` (I/R) | **Reflection**: getting a node to answer its own challenge and sending that answer back |
| Both nonces | **Oracle attacks**: using a node in one session to compute the MAC needed in another. The victim's own nonce is fresh in every session, so a MAC from elsewhere never fits. |
| Both roles | **Role confusion**: a store-key holder claiming to be a member. Member-member sessions need `auth`, which storage nodes never have. |
| `tag` | Cross-vault confusion |

The general rule: **authenticate the whole handshake, not one value from it.** The original design MACed only the peer's nonce, and the test `sync.a_reflected_proof_is_rejected` (`test/test_sync.cpp`) runs the reflection attack that design allowed and checks it now fails.

A successful proof gives mutual authentication and nothing more. There is no session key and no transport encryption. That is acceptable because every record is already end-to-end encrypted and signed. What a network observer can still see is in [Security analysis](11-security-analysis.md).

## 2.8 The BEP 44 head key

Phase 5 publishes a signed pointer in the public DHT. Its key is a libtorrent ed25519 keypair derived from `kdf(5,"raaz_bep")` of the vault key. All members derive the same keypair, so they publish and look up one head per vault without exchanging keys. Storage nodes do not have it. libtorrent uses its own ed25519 implementation and key format, so this key is separate from the libsodium keys. Details in [libtorrent](07-libtorrent.md).

## 2.9 Memory hygiene

Intermediate secrets (the Argon2 output, the unwrapped vault key, the signing seeds) are wiped with `sodium_memzero` after use. Derived keys stay in ordinary process memory while the daemon runs. Hardening with `sodium_malloc`/`sodium_mlock` and disabled core dumps is listed in the [roadmap](13-limitations-and-roadmap.md). The systemd unit already sets `LimitCORE=0`.

## 2.10 Further reading

- J.-P. Aumasson, *Serious Cryptography*, 2nd ed. (AEAD, KDFs, signatures)
- libsodium documentation: doc.libsodium.org
- RFC 8439 (ChaCha20-Poly1305), RFC 9106 (Argon2), RFC 8032 (Ed25519)
- G. Lowe, "An Attack on the Needham-Schroeder Public-Key Authentication Protocol" (1995): why handshakes must bind everything
- 1Password Security Design white paper (two-secret key derivation)
