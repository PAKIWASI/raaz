# 12. CLI reference

```
raaz [--dir D] <command> [arguments] [options]
```

`--dir D` selects the data directory (default `~/.raaz`). The database is `D/vault.db`. Phase 5 snapshots go to `D/snaps/`.

## 12.1 Member commands

| Command | Description |
|---|---|
| `init` | Create a vault. Prompts for a new password, prints the member invite (216 hex characters). |
| `join <invite>` | Join an existing vault from a new device. Prompts for the vault password. **A wrong password fails here**, and the half-created database is removed. |
| `add <title> <user> <pass> [url]` | Add an entry. |
| `get <title>` | Print the username, then the password, on two lines. Pipe to `wl-copy` or `xclip -selection clipboard`. |
| `list` | List titles and usernames (not deleted). |
| `rm <title>` | Delete (writes a tombstone). |
| `storage-invite` | Print the storage invite (168 hex characters) for an anchor or volunteer. It cannot decrypt, but whoever holds it can act as a storage node. |

## 12.2 Storage node commands

| Command | Description |
|---|---|
| `anchor-init <storage-invite>` | Create a storage node database. No password. |

A storage node accepts only `status` and `daemon`. Every other command is refused.

## 12.3 Commands for both roles

| Command | Description |
|---|---|
| `status` | Role, vault tag, epoch, record count, highest version, digest prefix. |
| `daemon [options]` | Run the sync daemon until SIGINT or SIGTERM. |

## 12.4 Daemon options

| Option | Default | Description |
|---|---|---|
| `--port N` | 7777 | TCP port for inbound sync sessions. |
| `--peer host:port` | none | A peer to sync with every interval. Repeatable. `host` is an IPv4 address or a DNS name (every resolved address is tried, IPv6 included). |
| `--interval S` | 5 | Seconds between outbound sync rounds. Anchors use 30. |
| `--no-beacon` | off | Disable LAN multicast discovery (use on servers and anchors). |
| `--metrics-port N` | off | Serve `GET /metrics` and `GET /healthz`. |
| `--metrics-addr IP` | 127.0.0.1 | Bind address for the metrics server. `0.0.0.0` inside containers. |
| `--ui-port N` | off | Serve the embedded localhost-only Web UI and JSON API on `127.0.0.1:N` (no bind-address override). Prints a one-time startup URL with a random session token. Members get full vault management; storage nodes get a read-only status dashboard. |
| `--torrent-port N` | off | Enable the Phase 5 transport (members only) on this TCP/UDP port. |
| `--torrent-bind IP` | all interfaces | Listen and outgoing interface for libtorrent. |
| `--dht-bootstrap host:port` | the public routers | Replace the DHT bootstrap list. Repeatable. With `--dht-local`, these become the private DHT's members. |
| `--head-interval S` | 30 (minimum 5) | Seconds between head lookups and snapshot publishing. |
| `--dht-local` | off | Private DHT for tests: lifts IP restrictions, adds bootstrap entries as ordinary nodes. **Never on the public DHT.** |
| `--verbose` | off | Log DHT bootstrap, put results and libtorrent errors. |

## 12.5 Environment variables (tests only)

| Variable | Effect |
|---|---|
| `RAAZ_PASSWORD` | Use this instead of prompting. |
| `RAAZ_FAST` | Use the cheap Argon2id preset (64 MiB). Vaults created this way must always be opened with it set. |

## 12.6 Exit codes and messages

Exit code 0 means success; 1 means any failure, with a message on stderr. Common messages:

| Message | Meaning |
|---|---|
| `cannot unlock (wrong password or no vault)` | Wrong password, or no `vault.db` in `--dir` |
| `wrong password for this invite` | `join` could not unwrap the vault key |
| `a vault already exists in this directory` | `init`, `join` or `anchor-init` on a used `--dir` |
| `this is a storage node: ...` | A member command on an anchor |
| `port busy` | Another daemon holds `--port` |
| `[sync] proof failed with <peer>: ...` | That peer has the same vault tag but different keys |

## 12.7 Examples

```bash
# Laptop on a LAN
raaz daemon

# Server that also uses the internet transport and an anchor
raaz daemon --no-beacon --peer 203.0.113.10:7001 --torrent-port 6881 --metrics-port 9100

# Anchor for one tenant
raaz --dir /var/lib/raaz/acme daemon --port 7001 --no-beacon --interval 30 --metrics-port 9001
```
