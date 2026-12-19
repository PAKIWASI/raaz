# 8. Anchor operations

An **anchor** is a storage-only Raaz node that runs all the time in the cloud. It gives a team a copy that is always online, a stable address for CI runners, and a relay for members that cannot reach each other. It holds ciphertext and the `store` capability, and nothing that can decrypt. Everything in `deploy/` exists to run anchors for many teams (*tenants*) cheaply.

## 8.1 Creating an anchor for a tenant

On any member of the team:
```bash
raaz storage-invite            # prints 168 hex characters; send it to the operator over a private channel
```
On the anchor node:
```bash
raaz --dir /var/lib/raaz/acme anchor-init <storage-invite>
raaz --dir /var/lib/raaz/acme daemon --port 7001 --no-beacon --interval 30 --metrics-port 9001
```
Members then add the anchor as a peer:
```bash
raaz daemon --peer anchor.example.net:7001
```

An anchor needs no password and restarts unattended. `raaz --dir ... status` works on it. `list`, `get`, `add` and `rm` refuse: "this is a storage node".

## 8.2 Deployment model

```
DigitalOcean region
 ├─ anchor node 1 (1 vCPU, 1 GiB, Docker)   tenant A, tenant B, ... up to about 35
 ├─ anchor node 2                            tenant A replica, tenant C, ...
 └─ ...                                      every tenant on two different nodes (N+1)
```

- **One container per tenant.** Isolation by container and by keys. Each container is the same static image with its own `/data` volume (one SQLite file).
- **Two replicas per tenant** on different nodes. Members list both as `--peer`. Replicas also sync with each other: two storage nodes use the same `store` proof and verify each other's records by certificate.
- **Memory decides density.** A daemon uses about 6 MB resident. With a 20 MB budget per container (runtime and SQLite cache included), about 35 tenants fit on a 1 GiB node after the OS and Docker.

## 8.3 Files in `deploy/`

| File | Purpose |
|---|---|
| `../Dockerfile` | Multi-stage build on Ubuntu 24.04: compiles with `-Werror`, runs `raaz_tests` during the build, ships only the binary, `libsodium23` and `libsqlite3-0`. Runs as user `raaz` (uid 10001) with `/data` as a volume. Default command: storage daemon on 7777, 30 s interval, metrics on 9100, Docker `HEALTHCHECK` on `/healthz`. The image does not include libtorrent: anchors do not use the torrent transport. |
| `docker-compose.yml` | Example with two tenants: 32 MB memory limit, a quarter of a CPU, read-only root filesystem, sync port published, metrics bound to localhost. |
| `../scripts/anchor/add-tenant.sh <name> <index> <invite>` | Runs `anchor-init` in a throwaway container, then starts `raaz-<name>` on ports `7000+index` and `127.0.0.1:9000+index`. |
| `../scripts/anchor/remove-tenant.sh <name>` | Stops the container and shreds the tenant's files. |
| `../scripts/anchor/move-tenant.sh` | Adds the tenant on a new node. Anchor state is re-derivable: the new container starts empty and resyncs from members within one interval. Then remove it from the old node. |
| `systemd/raaz-anchor@.service` | Bare-metal alternative: one unit instance per tenant, reading `/etc/raaz/<tenant>.env`. Hardened: `MemoryMax=32M`, `CPUQuota=25%`, `ProtectSystem=strict`, `NoNewPrivileges`, `LimitCORE=0`. |
| `cloud-init.yaml` | Node bootstrap: installs Docker and ufw, opens only SSH and the tenant port range, clones the repo and builds the image. |
| `terraform/` | DigitalOcean droplets (`s-1vcpu-1gb` by default), a firewall (SSH from admin CIDRs, 7001-7100 public), `user_data` from cloud-init. Refuses `node_count < 2`. |
| `prometheus.yml`, `alerts.yml` | Scrape config and alert rules: stale tenant, many failed proofs, node memory above 70%. |

## 8.4 Bringing up a fleet

```bash
cd deploy/terraform
terraform init
terraform apply -var do_token=$DO_TOKEN -var ssh_key_fingerprint=<fp> -var repo_url=https://github.com/<you>/raaz.git
# on each node, once cloud-init has finished:
sudo /opt/raaz/scripts/anchor/add-tenant.sh acme 1 <storage-invite>
```

## 8.5 Metrics

`GET /metrics` (Prometheus text):

| Metric | Type | Meaning |
|---|---|---|
| `raaz_info{role,tag,epoch}` | gauge | Identity labels; value 1 |
| `raaz_records` | gauge | Rows stored, tombstones included |
| `raaz_max_lamport` | gauge | Highest version stored |
| `raaz_peers` | gauge | Known peers |
| `raaz_sessions_total{result="ok"/"idle"/"proof_failed"/"protocol_error"}` | counter | Sync sessions by outcome |
| `raaz_records_received_total`, `raaz_records_sent_total` | counter | Records exchanged |
| `raaz_snapshots_published_total`, `raaz_snapshots_ingested_total`, `raaz_heads_seen_total` | counter | Phase 5 transport (members only) |
| `raaz_last_sync_success_timestamp_seconds` | gauge | Last successful session |
| `raaz_start_time_seconds` | gauge | Daemon start |

`GET /healthz` returns 200 `ok`, or 503 `stale: ...` when the node has peers but no successful session for `max(60, 6 × interval)` seconds (after an equal grace period from start).

What to watch:

- **Stale tenant:** no successful session for 10 minutes while peers exist. Either all members are offline (normal overnight for some teams) or the anchor is unreachable.
- **Proof failures:** a burst means a member with the wrong vault (re-joined with a different invite) or someone probing the port.
- **Node memory above 70%:** scale out.

## 8.6 Scaling policy

Taken from the Assignment 2 design:

- **Scale out** when node memory is above 70%, or CPU above 60% for 5 minutes, or projected egress above 80% of the transfer pool: add a node (Terraform `node_count + 1`), then move tenants to it.
- **Scale in** when fleet memory has been under 30% for 24 hours and there are more than two nodes: drain one node by recreating its tenants elsewhere, then destroy it.
- **Vertical:** a tenant above about 2,000 secrets or 50 members moves to a 2 GiB node.

Moving a tenant loses nothing, because the anchor is a cache of state the members hold. A full resync of 1,000 records takes about 0.3 s of local work.

## 8.7 Runbook

| Situation | Action |
|---|---|
| Container unhealthy | `docker logs raaz-<name>`; `curl 127.0.0.1:<metrics>/metrics`. Restarting is always safe. |
| Node lost | Re-add its tenants on the surviving node (`scripts/anchor/move-tenant.sh` with the saved storage invites), then provision a replacement. Members still hold full copies. |
| Tenant reports "not syncing" | Check `raaz_sessions_total{result="proof_failed"}`: the team may have re-created the vault, so the anchor's storage invite is from an old vault. Ask for a new storage invite. |
| Tenant leaves | `scripts/anchor/remove-tenant.sh <name>`: shreds ciphertext and the store key. |
| Upgrade | Build a new image, then replace containers one node at a time. All devices in a vault must run the same protocol version (see section 4.8 of [Sync protocol](04-sync-protocol.md)), so coordinate upgrades with tenants. |
| Suspected anchor compromise | The attacker gets ciphertext, metadata and the store key: they can impersonate a storage node, but cannot read or forge entries. Rebuild the node; the team should rotate to a new epoch once Phase 6 lands. |

## 8.8 What has and has not been tested

- Verified here: the storage role (`storage.*` tests and `scripts/demo-anchor.sh`), metrics and health (live `curl`), shell syntax of the scripts, `docker compose config` validation, YAML parsing.
- **Not yet run:** the Docker image build (Docker Hub was unreachable from the build sandbox), `terraform plan/apply`, and cloud-init on a real droplet. Section 10.8 of [Testing](10-testing.md) lists the commands.
