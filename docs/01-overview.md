# 1. Overview

## 1.1 The problem

Cloud workloads need secrets: API tokens, database passwords, signing keys. The usual answer is a central service such as AWS Secrets Manager, Azure Key Vault or a self-hosted HashiCorp Vault cluster. That works, but it has costs that hurt small teams:

- **Price per secret.** Managed services charge per secret per month plus per API call.
- **One point of failure and trust.** If the service is down or compromised, every workload is affected.
- **Operational load.** Running Vault in high availability means several machines, unsealing, backups and upgrades.
- **Lock-in.** Each provider has its own API and access model.

Raaz asks a different question: the team already owns several machines that are often online. Can those machines hold the secrets themselves, encrypted, and keep each other up to date, with the cloud added only where it helps?

## 1.2 The core idea

**Trust mathematics, not servers.** Every byte that leaves a device is already encrypted, and the keys never leave the members' devices. Anyone who stores or relays data (another device, an anchor in the cloud, a stranger on the DHT) sees only ciphertext.

Removing the central server creates two problems, and most of the code solves one of them:

1. **Who holds the data?** Every member device holds a full copy. That is *replication*.
2. **Who decides the truth when copies disagree?** Nobody does. A deterministic merge rule (last writer wins, ordered by Lamport clocks) means every device reaches the same result, in any order. That is *convergence*.

A useful mental model: Dropbox-style sync where every device is the server, everything is encrypted before it moves, and conflicts are settled by a fixed rule instead of a "conflicted copy" file.

## 1.3 Roles

| Role | Holds | Can do | Typical machine |
|---|---|---|---|
| **Member** | The vault key (through the password), so all subkeys | Read, write, delete entries; sync with anyone; publish DHT heads | Laptop, server, CI runner |
| **Storage node** | Only the `store` key and the vault's public signing key | Store and serve ciphertext; check that records come from enrolled devices; sync with members and other storage nodes | Anchor container in the cloud; volunteer |

A storage node cannot decrypt, cannot create entries and cannot pretend to be a member. This is enforced cryptographically, not by configuration. See [Cryptography](02-cryptography.md) and [Sync protocol](04-sync-protocol.md).

## 1.4 Tiers

- **Tier 0: pure peer-to-peer.** Members only. Free. Members find each other by LAN multicast, explicit `--peer` addresses, or the BitTorrent DHT (Phase 5).
- **Tier 1: hybrid.** Tier 0 plus one or more anchors: always-on storage nodes in the cloud, one container per team. An anchor gives ephemeral CI runners a fast, stable bootstrap point, keeps a copy available while every laptop is asleep, and acts as a relay for members that cannot reach each other directly behind NAT.

## 1.5 How data moves

```mermaid
flowchart LR
  subgraph Team["Team (members hold keys)"]
    L[Laptop] <-- "TCP sync (LAN)" --> S[Server]
    CI[CI runner]
  end
  A[(Anchor\nstorage role)]
  D{{Mainline DHT}}
  T[[Snapshot torrent]]
  L <-- "TCP sync\n(store-key proof)" --> A
  S <-- "TCP sync" --> A
  CI -- "cold start" --> A
  S -- "BEP 44 head" --> D
  S -- "seed" --> T
  L -- "look up head" --> D
  L -- "download" --> T
```

There are two transports:

1. **Direct sync sessions over TCP** ([Sync protocol](04-sync-protocol.md)). Two nodes authenticate each other, compare a digest of their state, and exchange only the records the other is missing. This is used on LANs, to anchors, and to any `--peer` address.
2. **Snapshots over BitTorrent** ([libtorrent](07-libtorrent.md)). A member writes its whole vault (ciphertext) into a file, seeds it as a torrent, and publishes the torrent's infohash as a signed *head* in the DHT. Other members look up the head, download the snapshot and merge it. This works across the internet with no server and no known IP addresses.

Both transports deliver the same signed, encrypted records, and both end in the same merge function, `put_if_newer`. That is why they can be combined freely.

## 1.6 What a record is

One vault entry (title, username, password, URL, notes) becomes one **record**: the entry is padded and encrypted, the header (id, version, deleted flag, epoch) is authenticated, the author device signs everything, and a certificate from the vault proves the author is enrolled. A record is self-verifying: anyone with the vault's public signing key can check it, and only members can read it. See [Storage and records](05-storage-and-records.md).

## 1.7 Project history (phases)

| Phase | What it added |
|---|---|
| 0 | Tier 0 core: crypto, SQLite store, LWW merge, sync protocol, LAN beacon, CLI, snapshot torrents |
| 1 | Summary digest: idle sessions end after 224 bytes |
| 2 | Key hierarchy with a random vault key, record format v2 with epoch and certificate, join-time password check |
| 3 | Storage-only role for anchors and volunteers |
| 4 | Anchor operations: metrics, Dockerfile, Docker Compose |
| 5 | Internet transport inside the daemon: BEP 44 heads and snapshot torrents |
| 6, 7 | Planned: lifecycle (export, rotation, destroy) and evaluation. See [Roadmap](13-limitations-and-roadmap.md) |
