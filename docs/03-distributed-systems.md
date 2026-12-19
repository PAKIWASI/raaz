# 3. Distributed systems

Raaz is a small replicated database with no coordinator. This document explains the theory it relies on and how each idea appears in the code.

## 3.1 System model

- **Nodes:** members and storage nodes. Members write; storage nodes only store and forward.
- **Failures:** nodes crash, sleep (laptop lids) and come back (*crash-recovery*). Storage nodes and network peers may be malicious: they can drop, delay, replay or invent messages (*Byzantine* behaviour). Raaz does not try to make malicious nodes cooperate. It makes them unable to forge or alter data, and relies on honest nodes for availability.
- **Network:** messages can be lost or delayed without limit, and a node cannot tell a dead peer from a slow one. Timeouts are guesses. This is why every sync session has socket timeouts and why the daemon simply retries on the next interval.

## 3.2 Replication: full copies, no leader

Every member holds every record. There is no primary: any member can accept a write at any time, including while offline. This is **multi-leader (leaderless) replication** with **eventual consistency**: if writes stop, all nodes that can reach each other (directly or through others) end up with identical stores.

Why not a quorum system (R + W > N) or consensus (Raft, Paxos)? Both need a majority of nodes online to accept writes. A team's laptops are often all asleep. A password vault must accept a write on a plane and merge it later. Eventual consistency with a deterministic merge rule gives exactly that.

## 3.3 Versions: Lamport clocks

Wall clocks cannot order events across machines: clocks drift, and a laptop with the wrong time would win every conflict. Raaz uses a **Lamport clock** instead (Lamport, 1978):

- Each record carries a `lamport` number.
- When a member writes, it stamps the record with `max_lamport() + 1`, where `max_lamport()` is the highest version in its whole store (`put_entry` in `src/vault.hpp`).

Because a node's store includes everything it has received, a new write is always numbered above everything that node has seen. If B writes after receiving A's update, B's version is higher. The order is *causal*: it respects "happened after".

## 3.4 Conflict resolution: last writer wins

Two members can edit the same entry without seeing each other's change (concurrent writes). Raaz resolves this with **last-writer-wins (LWW)** over a strict total order:

```
newer(l1, d1, l2, d2) = (l1 != l2) ? l1 > l2 : d1 > d2      // d = first 8 bytes of the author key
```

Higher Lamport version wins; on a tie, the larger device id wins. Because this is a strict total order, the winner of any set of versions is the same no matter what order they arrive in. That property gives convergence. The test `store.merge_result_does_not_depend_on_arrival_order` inserts two conflicting records in both orders into two stores and checks the results are byte-identical.

**Deletes are tombstones.** Deleting an entry writes a new record with `deleted = 1` and a higher version. It wins like any other write, so a deletion propagates and cannot be undone by an old copy arriving later. Tombstones are never garbage-collected yet (see [Roadmap](13-limitations-and-roadmap.md)).

**The cost of LWW:** of two truly concurrent edits to the same entry, one is lost. For secrets, which are rarely edited at the same moment by two people, this is acceptable and is stated as a limitation. Per-field merge or keeping both versions are the known fixes (CRDT-style).

## 3.5 Anti-entropy

Replicas converge through **anti-entropy** (Demers et al., 1987): periodically, two nodes compare state and repair differences. Raaz's sync session (see [Sync protocol](04-sync-protocol.md)) is a push-pull anti-entropy exchange:

1. Compare a **digest** of both states. Equal means nothing to do: stop.
2. Otherwise exchange **summaries** (`id, lamport, dev` for every record).
3. Each side asks for the records where the other has something newer or missing.
4. Each side sends the requested records; the receiver verifies and merges.

Both directions are repaired in one session.

**Propagation is transitive.** A summary lists all records, whoever wrote them. If A can reach only B, and C can reach only B, B carries A's records to C. That is what makes an anchor work as a relay between members that never meet.

**Is this "gossip"?** In the sense that matters, yes. Gossip protocols spread state through repeated pairwise exchanges, and that is what anti-entropy is. Raaz uses *all-to-all* peer selection (every known peer every interval) because teams are small. At larger scale, the standard refinements are random-k peer selection per round and Merkle-tree summaries, so a session costs O(log n) instead of O(n).

## 3.6 The digest

A summary costs 32 bytes per record. For 1,000 records that is 32 KB each way, every interval, even when nothing changed. The digest short-circuits this:

```
digest = BLAKE2b( for each record ordered by id: id ‖ lamport ‖ dev )
```

Two stores with the same set of winning `(id, lamport, dev)` triples have the same digest. Because the merge rule is deterministic, equal triples mean equal winning records. An idle session therefore costs six small messages: 224 bytes of payload, measured. The digest is cached in the `Store` and invalidated on every local merge and whenever SQLite's `data_version` shows another connection committed (for example the CLI writing while the daemon runs). See [Storage](05-storage-and-records.md).

## 3.7 Monotone sequence numbers (Phase 5)

The DHT head needs a sequence number that only grows, because DHT nodes reject an update whose `seq` is not higher than what they store. Raaz uses:

```
seq = SUM(lamport) over all winning records
```

Why it is monotone: merging only ever (a) adds a record, which adds a positive version, or (b) replaces a record with a strictly newer one. A newer record has a higher Lamport version or the same version and a higher device id. In case (b) with an equal version, the sum stays the same. So `seq` never decreases, and it grows whenever a record is added or superseded by a higher version.

Two consequences:

- `seq` is a pure function of the stored state. It survives restarts with no counter to persist, and two members with the same state compute the same `seq`.
- Two members with different states and the same sum can exist briefly. Neither can overwrite the other's head at equal `seq`. But as soon as either merges the visible head, its sum becomes strictly larger (it now has a superset), and its next head wins. The code avoids pointless puts with `should_put()` in `src/tor.hpp`.

## 3.8 Availability arithmetic

If a record is stored on `n` independent nodes, each online with probability `p`, the chance at least one is online is:

```
P = 1 − (1 − p)^n
```

| p (uptime) | n = 2 | n = 3 | n = 5 | n = 8 |
|---|---|---|---|---|
| 0.5 (laptops) | 75% | 87.5% | 96.9% | 99.6% |
| 0.9 (always-on) | 99% | 99.9% | 99.999% | about 100% |

Two caveats matter more than the formula:

- **Correlation.** Laptops in one office sleep at the same time and share one ISP. Real availability is lower than the independent-failure formula.
- **Local-first softens it.** Every member keeps a full copy, so reading your own secrets never needs the network. Availability matters for new devices, CI runners and recovery after losing every device. That is exactly what anchors (`p ≈ 0.999`) are for.

## 3.9 Consistency guarantees in one place

| Property | Raaz |
|---|---|
| Write availability | Always (local write, merged later) |
| Read your own writes | Yes, on the same device |
| Convergence | Yes, for nodes connected directly or through others, once writes stop |
| Ordering | Causal per entry (Lamport); concurrent writes resolved by LWW |
| Linearizability | No |
| Lost updates | Possible for concurrent edits of the same entry (LWW) |

## 3.10 Further reading

- M. Kleppmann, *Designing Data-Intensive Applications*, chapters 5 (replication), 8 (faults) and 9 (consistency)
- L. Lamport, "Time, Clocks, and the Ordering of Events in a Distributed System" (1978)
- A. Demers et al., "Epidemic Algorithms for Replicated Database Maintenance" (1987)
- G. DeCandia et al., "Dynamo: Amazon's Highly Available Key-value Store" (2007)
- M. Kleppmann et al., "Local-first software" (2019)
