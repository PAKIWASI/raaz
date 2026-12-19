# 6. Networking

Implementation: `src/net.hpp` (sockets, beacon, accept loop), `src/main.cpp` (daemon loop), `src/metrics.hpp` (HTTP), `src/tor.hpp` (BitTorrent, see [libtorrent](07-libtorrent.md)).

## 6.1 The daemon's threads

```
main thread       every --interval s: connect to each known peer, run_session as initiator
accept thread     accept inbound TCP, run_session as responder (one at a time)
beacon thread     multicast our presence every 3 s; add peers we hear   (unless --no-beacon)
metrics thread    answer GET /metrics and GET /healthz                   (with --metrics-port)
torrent thread    libtorrent alerts, snapshot publish, head lookup       (with --torrent-port)
```

All threads share one `Vault` and one `std::mutex dbm`. Sessions in different threads can run at the same time because the lock covers only database calls. `std::jthread` gives each thread a stop token, and a SIGINT or SIGTERM sets a flag that ends the main loop and joins everything cleanly.

## 6.2 TCP sessions

- `tcp_listen(port)` binds `0.0.0.0:port` with `SO_REUSEADDR`.
- `tcp_connect(host, port)` resolves `host` with `getaddrinfo` (IPv4, IPv6 or a DNS name) and tries each address in order, so a name with one A record per anchor replica falls back automatically. Each socket gets 3 s send and receive timeouts; on Linux the send timeout also bounds `connect()`.
- Inbound sockets get 5 s timeouts.
- Writes use `MSG_NOSIGNAL`, so a peer that disconnects mid-write produces an error, not a SIGPIPE that kills the daemon.

Each session is one short TCP connection: connect, run the protocol, close. Nothing is kept open between intervals.

## 6.3 Peer discovery

| Method | How | When to use |
|---|---|---|
| `--peer ip:port` (repeatable) | Static list | Anchors, servers with fixed addresses, networks that block multicast |
| LAN beacon | UDP multicast `RAAZ2 ‖ tag ‖ node_id ‖ port` (23 bytes) to `239.255.42.99:42999`, TTL 1, every 3 s | Laptops on the same Wi-Fi or hotspot |
| BEP 44 head (Phase 5) | DHT lookup of the vault head; no addresses at all | Members across the internet |
| libtorrent LSD | BitTorrent Local Service Discovery for snapshot swarms | Automatic with `--torrent-port` |

Details of the beacon:

- Only the 8-byte **tag** (a hash of the vault id) is broadcast. A LAN observer learns that someone runs Raaz, not which vault.
- The 8-byte random **node id** is generated at daemon start. A daemon ignores beacons carrying its own id. Filtering by source IP does not work, because a machine receives its own multicast from its LAN address, not `127.0.0.1`.
- `SO_REUSEPORT` lets several daemons on one machine share the beacon port (as in `scripts/demo-local.sh`).
- Anchors run with `--no-beacon`: multicast is pointless on a cloud VM.

Known peers are never forgotten during a run. A dead peer costs one failed `connect` per interval.

## 6.4 Choosing the interval

`--interval` (default 5 s) sets how often the main thread syncs with every peer. An idle session costs 224 bytes and well under a millisecond of CPU, so short intervals are cheap on a LAN. Anchors use 30 s (the Docker default). Convergence time is at most one interval per hop.

## 6.5 NAT and reachability (theory)

Most home and mobile devices sit behind **NAT**: many private addresses share one public address, and the router drops unsolicited inbound packets. What that means for Raaz:

| Situation | Direct TCP sync | What works |
|---|---|---|
| Same LAN | Yes | Beacon or `--peer` |
| One side has a public IP (an anchor) | Yes, outbound to it | Members connect out to the anchor; the anchor relays state between them |
| Both behind "full-cone" or port-preserving NAT | Not with plain TCP | For snapshot transfer: UPnP/NAT-PMP port mapping (enabled in Raaz's libtorrent settings). Whether libtorrent's hole punching (BEP 55) helps on your networks is part of the Phase 5 real-network test |
| Both behind symmetric NAT or CGNAT | No | Through an anchor, or through any third peer that both can reach |

NAT types are defined in RFC 4787. The classic reference on hole punching is Ford, Srisuresh and Kegel (2005). The practical consequence: **the anchor is the dependable path for members that cannot reach each other.** Members only ever connect outbound to it, which every NAT allows. Phase 5 adds a second path through the DHT and BitTorrent, where libtorrent handles port mapping (`enable_upnp`, `enable_natpmp`) and uses whichever peers it can reach.

## 6.6 Firewall ports

| Port | Protocol | Purpose | Expose publicly? |
|---|---|---|---|
| `--port` (default 7777) | TCP | Sync sessions | Anchors: yes. Members: LAN only |
| 42999 | UDP multicast | LAN beacon | LAN only |
| `--torrent-port` (6881 suggested) | TCP + UDP | BitTorrent peer wire, uTP and DHT | Yes, for the internet transport |
| `--metrics-port` | TCP | `/metrics`, `/healthz` | No. Binds 127.0.0.1 unless `--metrics-addr` says otherwise |

## 6.7 The metrics server

`metrics_loop` is a deliberately tiny blocking HTTP server: one connection at a time, 2 s timeout, request line only. `GET /metrics` returns Prometheus text format. `GET /healthz` returns 200 `ok`, or 503 when the node has peers but no successful session for `max(60, 6 × interval)` seconds. Section 8.5 of [Anchor operations](08-anchor-operations.md) lists every metric.
