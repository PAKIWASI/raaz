# 15. Testing over the internet (public DHT)

This guide walks two people with Linux laptops on different networks (for example, home Wi-Fi and public Wi-Fi) through testing Raaz's Phase 5 internet transport using the public Mainline DHT and snapshot torrents.

Related docs: [libtorrent and the DHT](07-libtorrent.md), [CLI reference](12-cli-reference.md), [Web UI](14-web-ui.md).

## 15.1 Prerequisites (both laptops)

Install dependencies and build **with** libtorrent enabled:

```bash
# Debian / Ubuntu
sudo apt install build-essential cmake pkg-config libsodium-dev libsqlite3-dev libtorrent-rasterbar-dev libboost-dev

# Arch / Artix
sudo pacman -S base-devel cmake pkgconf libsodium sqlite libtorrent-rasterbar boost

cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j
```

Confirm CMake printed:

```
-- Torrent transport: ON
```

If it says `OFF`, install `libtorrent-rasterbar` and Boost headers and reconfigure.

Use a separate test directory (`--dir /tmp/raaz-inet`) so you do not touch any existing `~/.raaz` vault.

## 15.2 Create and join the vault

**Person A (creates the vault):**

```bash
./build/raaz --dir /tmp/raaz-inet init
# choose a strong test password; prints a 216-hex-char member invite

./build/raaz --dir /tmp/raaz-inet add github alice 'test-pass-1' https://github.com
./build/raaz --dir /tmp/raaz-inet status
```

Send Person B the **member invite** and the **test password** over a private channel.

**Person B (joins the vault):**

```bash
./build/raaz --dir /tmp/raaz-inet join <INVITE_HEX>
# enter the exact same test password (a wrong password fails immediately)
```

## 15.3 Start both daemons on the public DHT

Run this on **both** laptops. Do **not** pass `--peer`, `--dht-local`, or `--dht-bootstrap`:

```bash
./build/raaz --dir /tmp/raaz-inet daemon \
  --no-beacon \
  --torrent-port 6881 \
  --head-interval 15 \
  --ui-port 8080 \
  --verbose
```

Each laptop prints a local UI URL:

```
[ui] http://127.0.0.1:8080/?token=<64-hex-chars>
```

Open it in that laptop's browser. Leave the terminal visible so you can watch the `--verbose` logs.

If a laptop has a local firewall (`ufw` / `firewalld`), allow port `6881` (TCP and UDP) for BitTorrent traffic. Do **not** open port `8080` (the Web UI is localhost-only).

## 15.4 What to watch in the logs

1. **DHT bootstrap:** wait 15 to 60 seconds for libtorrent to connect to public routers (`router.bittorrent.com:6881`, etc.).
2. **Person A publishes:**
   ```
   [torrent] published snapshot seq 1 infohash <40-hex-chars>
   [torrent] head put stored on N DHT nodes (seq 1)
   ```
   `N > 0` means the BEP 44 head reached the public DHT.
3. **Person B fetches and merges:**
   ```
   [torrent] head seq 1 -> fetching <40-hex-chars>
   [torrent] merged 1 new records from snap-1-<dev>.raaz
   ```
   Within a few seconds, the Web UI on Person B updates automatically and shows `github`.

## 15.5 Two-way sync check

1. **Person B** adds a new entry (`mail` / `bob` / `test-pass-2`) or edits/deletes `github` in the Web UI.
2. Wait 15 to 90 seconds for Person B to publish a higher `seq` head and Person A to fetch it.
3. Confirm both laptops match:
   ```bash
   ./build/raaz --dir /tmp/raaz-inet status
   ```
   `records`, `lamport`, and `digest` should be identical on both machines.

## 15.6 What to expect on public Wi-Fi

Public Wi-Fi networks (cafes, universities, hotels, mobile hotspots) are much harsher than a home LAN:

| Symptom | Likely cause |
|---|---|
| `head put stored on 0 DHT nodes` | Public Wi-Fi blocks outbound UDP or BitTorrent DHT ports |
| `head seq ... -> fetching ...` stays stuck | Symmetric NAT, CGNAT, or disabled UPnP/NAT-PMP stops peers from connecting directly to transfer the snapshot |
| Works on home Wi-Fi, fails on public Wi-Fi | Typical ISP/hotspot filtering; compare with a mobile hotspot or different network |
| `[sync] proof failed` | Only happens with direct `--peer` connections; check both laptops used the same vault password |

If you hit NAT/firewall blocking on public Wi-Fi, that is useful test data. Record it in the table below, then test one of the fallbacks.

## 15.7 Recording test results

Copy and fill in when reporting results:

| Field | Person A | Person B |
|---|---|---|
| Network type (home Wi-Fi / hotspot / public Wi-Fi) | | |
| Distro & libtorrent version | | |
| `head put stored on N DHT nodes` | | |
| Round 1 time (publish -> merge) | | |
| Round 2 time (reverse direction) | | |
| Final `digest` matches? (yes/no) | | |
| Notes / errors | | |

## 15.8 Fallbacks if public Wi-Fi blocks BitTorrent

1. **Cloud anchor (TCP `7001`, works behind any NAT):** run the anchor container (`Dockerfile` + `docker-compose.yml`) on a VPS with a public IP, initialize it with `raaz storage-invite`, and start both laptops with:
   ```bash
   ./build/raaz --dir /tmp/raaz-inet daemon --no-beacon --peer <VPS_IP>:7001 --ui-port 8080
   ```
2. **Mesh VPN (Tailscale / WireGuard):** install on both laptops and pass the other laptop's VPN IP:
   ```bash
   ./build/raaz --dir /tmp/raaz-inet daemon --no-beacon --port 7777 --peer <OTHER_VPN_IP>:7777 --ui-port 8080
   ```

## 15.9 Cleanup

When finished, stop both daemons (`Ctrl+C`) and remove the temporary test vaults:

```bash
rm -rf /tmp/raaz-inet
```
