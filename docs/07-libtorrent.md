# 7. libtorrent and the DHT

Phase 5 lets members find and fetch each other's state across the internet with no server and no known addresses. It uses two BitTorrent building blocks through **libtorrent-rasterbar 2.0/2.1** (tested with 2.0.10 and 2.1): torrents to move snapshot files, and **BEP 44 mutable items** in the Mainline DHT to publish where the latest snapshot is.

Implementation: `src/tor.hpp` (`TorrentSync`, `torrent_loop`), wired into the daemon in `src/main.cpp`. Tests: `test/test_torrent.cpp`, `scripts/demo-torrent.sh`.

## 7.1 BitTorrent in five ideas

1. **Torrent metadata.** A file is split into fixed-size *pieces*. The metadata lists the file name, size, piece size and the SHA-1 hash of every piece. It is encoded with *bencoding* (integers, byte strings, lists, dictionaries).
2. **Infohash.** The SHA-1 of the bencoded `info` dictionary (BitTorrent v1). It identifies the content exactly: change one byte and the infohash changes. Raaz creates v1-only torrents (`create_torrent::v1_only`) so the infohash is a plain 20-byte value that fits a magnet link and a DHT item.
3. **Swarm.** Everyone with a torrent forms a swarm. Peers exchange pieces and verify each against its hash, so a malicious peer cannot inject bad data, only waste bandwidth.
4. **Magnet links (BEP 9).** `magnet:?xt=urn:btih:<infohash>` is enough to join a swarm: the client finds peers, downloads the metadata from them (the `ut_metadata` extension), checks it against the infohash, then downloads pieces.
5. **Finding peers.** Through trackers, the DHT (BEP 5), peer exchange, or Local Service Discovery on a LAN (BEP 14). Raaz uses the DHT and LSD. No trackers.

## 7.2 The Mainline DHT (Kademlia)

The Mainline DHT is a global Kademlia network of millions of BitTorrent clients (Maymounkov and Mazières, 2002; BEP 5):

- Every node has a 160-bit **node id**. Every key (infohash or item target) is a 160-bit value in the same space.
- **Distance is XOR.** A key is stored on the nodes whose ids are closest to it by XOR distance.
- Each node keeps a **routing table** of *k-buckets*: a few nodes at each distance range, so it knows many nearby nodes and a few far away.
- **Lookups are iterative**: ask the closest known nodes for nodes even closer, repeat. A lookup takes O(log n) steps.
- New nodes **bootstrap** from well-known routers (`router.bittorrent.com:6881` and others).
- **BEP 42** ties node ids to IP addresses, which makes it harder to place many fake nodes next to a target (Sybil and eclipse attacks). A node may change its id when it learns its external IP.

Normally the DHT maps an infohash to a list of peers (`get_peers` / `announce_peer`). libtorrent announces every torrent you add, so a magnet link alone is enough to find the seeders.

## 7.3 BEP 44: storing data in the DHT

BEP 44 extends the DHT to store small values (at most 1,000 bytes, bencoded):

- **Immutable items:** key = SHA-1 of the value. Not useful for a pointer that changes.
- **Mutable items:** signed by an ed25519 key. The DHT key (*target*) is `SHA-1(public_key ‖ salt)`. Each item carries:
  - `k`: the public key; `salt`: optional, at most 64 bytes, lets one key own many items;
  - `seq`: a sequence number. **Storing nodes reject a put whose `seq` is lower than the stored one**, and may also reject a different value at an equal `seq`;
  - `sig`: an ed25519 signature over `salt ‖ seq ‖ value`, so only the key holder can write;
  - optional `cas`: compare-and-swap on the expected current `seq`.
- Writing requires a **write token** obtained by a `get` to the same node first (this proves you control your IP address).
- Items are **not permanent**. Nodes drop them after some time (around two hours in common implementations), so the owner must re-put periodically.

## 7.4 Raaz's design on top

### The head
One mutable item per vault, the **head**:

| Field | Value |
|---|---|
| key | libtorrent ed25519 keypair from seed `kdf(5, "raaz_bep")` of the vault key |
| salt | `"raaz-head"` |
| value | bencoded dictionary `{ "v": 1, "ih": <20-byte infohash of the latest snapshot> }` |
| seq | `SUM(lamport)` over the publisher's winning records |

Why these choices:

- **Key derived from the vault key.** Every member derives the same keypair, so all members publish and look up one item with no key exchange and no device list. Storage nodes cannot publish (they never have the vault key).
- **`seq = SUM(lamport)`** only grows as state merges and is recomputed from the database, so it survives restarts with nothing extra stored. Section 3.7 of [Distributed systems](03-distributed-systems.md) proves it is monotone.
- **Tiny value.** About 40 bytes, far below the 1,000-byte limit. The secrets themselves never go into the DHT; they travel inside the snapshot torrent, encrypted.

### Publish
`TorrentSync::publish_if_changed()`:

1. Under the DB lock: read the digest and `seq`. If the digest equals the last published one, do nothing (or re-put the same head if it is 30 minutes old or the last put failed). If `seq` is not above the best head already seen, do nothing: someone has published an equal or newer state.
2. Write all records to `snaps/snap-<seq>-<device>.raaz` (format in section 5.8 of [Storage](05-storage-and-records.md)).
3. Build a v1 torrent: `list_files` + `create_torrent(files, 0, v1_only)` on libtorrent 2.1+ (or `add_files` + `create_torrent(fs, 0, v1_only)` on 2.0.x, guarded by `LIBTORRENT_VERSION_NUM >= 20100`), then `set_piece_hashes`, `generate`, `bencode`.
4. Add it with `torrent_flags::seed_mode` (the file was just written, so skip re-hashing) and remove our previous snapshot torrent (deleting its file).
5. `put_head(infohash, seq)`.

### Look up and merge
`TorrentSync::fetch_head()` calls `dht_get_item(pk, "raaz-head")`. When the answer arrives as a `dht_mutable_item_alert`, `poll()`:

1. Checks it is our key and salt and that the value is a dictionary with a 20-byte `ih`.
2. Tracks the best head seen (highest `seq`).
3. Skips our own infohash and ones already being fetched; otherwise adds `magnet:?xt=urn:btih:<ih>`.
4. On `torrent_finished_alert` for that torrent, `ingest()` reads the snapshot and, for every record, runs `decode` → `acceptable` (verify, then decrypt) outside the lock → `put_if_newer` under the lock.
5. Keeps seeding the newest downloaded snapshot (it helps other members) and removes older downloaded ones.

### The loop
`torrent_loop` (its own thread) calls `poll()` every 250 ms and, every `--head-interval` seconds (default 30, minimum 5), `fetch_head()` then `publish_if_changed()`.

## 7.5 libtorrent API notes (2.0.x)

These are the parts of the API Raaz depends on, with the pitfalls found while building it.

**Session and settings.**
```cpp
lt::settings_pack sp;
sp.set_str(lt::settings_pack::listen_interfaces, "0.0.0.0:6881,[::]:6881");
sp.set_bool(lt::settings_pack::enable_dht, true);
sp.set_bool(lt::settings_pack::enable_lsd, true);
sp.set_bool(lt::settings_pack::enable_upnp, true);
sp.set_bool(lt::settings_pack::enable_natpmp, true);
sp.set_str(lt::settings_pack::dht_bootstrap_nodes, "router.bittorrent.com:6881,dht.transmissionbt.com:6881");
sp.set_int(lt::settings_pack::alert_mask, lt::alert_category::status | lt::alert_category::dht | lt::alert_category::error);
lt::session ses(sp);
```
In 2.0 the DHT is configured through `settings_pack` (the old `dht_settings` struct is deprecated). `listen_interfaces` sets the TCP, uTP and DHT (UDP) ports together.

**Alerts.** libtorrent reports everything asynchronously as alerts. `ses.pop_alerts(&vec)` returns pointers that are **valid only until the next `pop_alerts` call**, so `poll()` handles each alert immediately and keeps no pointers. Use `lt::alert_cast<T>(a)` to test the type. Only categories in `alert_mask` are generated.

**Creating a torrent.**
```cpp
#if LIBTORRENT_VERSION_NUM >= 20100
auto               files = lt::list_files(path);
lt::create_torrent ct(std::move(files), 0, lt::create_torrent::v1_only);
#else
lt::file_storage fs; lt::add_files(fs, path);
lt::create_torrent ct(fs, 0, lt::create_torrent::v1_only);   // 0 = automatic piece size
#endif
lt::set_piece_hashes(ct, parent_dir, ec);                    // reads the file, hashes pieces
std::vector<char> buf; lt::bencode(std::back_inserter(buf), ct.generate());
auto ti = std::make_shared<lt::torrent_info>(buf.data(), int(buf.size()), ec);
```

**Adding a torrent.** `add_torrent_params p; p.ti = ti; p.save_path = dir; p.flags |= torrent_flags::seed_mode; ses.add_torrent(p);` For a download, `lt::parse_magnet_uri(uri, ec)` fills the params. `remove_torrent(h, session::delete_files)` also deletes the file.

**Mutable put.** The signature of `dht_put_item` for mutable items is:
```cpp
void dht_put_item(std::array<char,32> key,
                  std::function<void(entry& value, std::array<char,64>& sig, std::int64_t& seq, std::string const& salt)> cb,
                  std::string salt);
```
libtorrent first gets the current item from the DHT, then calls `cb` with the current value and `seq` so you can modify them, then stores what `cb` leaves. You must sign inside the callback:
```cpp
std::vector<char> buf; lt::bencode(std::back_inserter(buf), value);
auto s = lt::dht::sign_mutable_item(buf, salt, lt::dht::sequence_number(seq),
                                    lt::dht::public_key(pk.data()), lt::dht::secret_key(sk.data()));
sig = s.bytes;
```
**The callback runs on libtorrent's network thread.** Raaz captures copies of the keys, the infohash and `seq` and touches no `Store` inside it.

**Put result.** `dht_put_alert` reports `num_success`, the number of nodes that stored the item. Raaz marks a put with `num_success == 0` as failed and re-puts on the next cycle.

**Keys.** libtorrent's ed25519 (`lt::dht::ed25519_create_keypair(seed)`) has its own key format, separate from libsodium's. Raaz derives a separate 32-byte seed for it.

## 7.6 Running a private DHT for tests

`--dht-local` (and `TorrentOptions::local_dht`) lets several nodes form their own tiny DHT with no internet access. Three problems came up while building it, and the code handles each:

1. **Router nodes are never added to the routing table.** libtorrent treats `dht_bootstrap_nodes` entries as routers: it asks them for nodes but never stores them. In a 3-node network that leaves every routing table empty. In local mode Raaz instead adds peers with `ses.add_dht_node({ip, port})` (`kick_local()`), as ordinary nodes.
2. **Loopback is ignored.** The DHT does not accept nodes at `127.0.0.1`. Use a LAN address.
3. **One IP per node.** Several nodes on one IP keep changing their node ids (BEP 42) and leave stale routing entries, so puts time out and the test is flaky. Give each node its own address (`--torrent-bind`), which is also how the real DHT looks:
   ```bash
   sudo scripts/test-ips.sh add          # 192.0.2.11-13 on the default interface
   RAAZ_TEST_IPS="192.0.2.11 192.0.2.12 192.0.2.13" ./build/raaz_tests --filter='torrent.*'
   scripts/demo-torrent.sh
   ```

Local mode also disables `dht_restrict_routing_ips`, `dht_restrict_search_ips`, `dht_ignore_dark_internet` and `dht_prefer_verified_node_ids`, and re-adds the configured nodes before every lookup and put, because a node added before its peer was listening is otherwise never retried.

**Never use `--dht-local` on the public DHT.** On the public network the default settings (bootstrap routers, IP restrictions) are the right ones.

## 7.7 Privacy and security of this transport

- **What the DHT sees:** the head's public key and target, the snapshot infohash and the IPs of members that publish, look up or seed. All heads for one vault use one key, so an observer can link a vault's activity over time and see which IPs take part.
- **What a downloader gets:** a snapshot is ciphertext only. Anyone who learns the infohash can download it, but needs the vault key to read it. With the member invite (salt and wrapped key) it becomes material for offline password guessing, so Argon2id cost and a strong password matter.
- **Integrity:** only vault-key holders can sign a head. Every record inside a snapshot is still individually verified (certificate, signature, AEAD) before it is merged. A forged or corrupted snapshot can waste bandwidth but cannot inject data.
- **Availability:** a head points to a snapshot that someone must seed. The publisher seeds its latest snapshot while its daemon runs, and every member that downloaded it keeps seeding the newest one. If every member is offline, the head points to an unavailable swarm. That is the case anchors (TCP) cover.

## 7.8 Testing it on the public DHT

See section 10.7 of [Testing](10-testing.md) for the step-by-step plan: two machines on different networks, `--torrent-port`, `--verbose`, and what each log line means.

## 7.9 References

- BEP 3 (protocol), BEP 5 (DHT), BEP 9 (metadata/magnets), BEP 14 (LSD), BEP 42 (DHT security), BEP 44 (arbitrary data): bittorrent.org/beps
- libtorrent manual and reference: libtorrent.org, especially "DHT extensions" and `session_handle::dht_put_item`
- libtorrent source: `tools/dht_put.cpp` (mutable put and get from the command line)
- P. Maymounkov and D. Mazières, "Kademlia" (2002)
