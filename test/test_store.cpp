// SQLite store: the merge rule, tombstones, the digest and its cache (src/store.hpp).
#include "helpers.hpp"
#include "utest.h"

using namespace raaz;
using namespace raaz::test;

UTEST(store, merge_result_does_not_depend_on_arrival_order)
{
    TempDir dir;
    Vault   alice = new_vault(dir.file("alice.db"));
    Vault   bob   = join_vault(alice, dir.file("bob.db"));

    // Alice and Bob edit the same entry concurrently: same id, same version.
    Id     id         = new_id();
    Record from_alice = seal(id, 5, false, entry("alice's edit"), alice.keys, alice.dev);
    Record from_bob   = seal(id, 5, false, entry("bob's edit"), bob.keys, bob.dev);

    Store first(dir.file("first.db"));
    first.put_if_newer(from_alice);
    first.put_if_newer(from_bob);

    Store second(dir.file("second.db"));
    second.put_if_newer(from_bob);
    second.put_if_newer(from_alice);

    // Both stores must keep the same winner, byte for byte.
    auto kept_by_first  = first.get(id);
    auto kept_by_second = second.get(id);
    ASSERT_TRUE(kept_by_first.has_value() && kept_by_second.has_value());
    ASSERT_TRUE(encode(*kept_by_first) == encode(*kept_by_second));
}

UTEST(store, a_tombstone_beats_the_older_live_record)
{
    TempDir dir;
    Vault   v  = new_vault(dir.file("v.db"));
    Id      id = new_id();

    v.st.put_if_newer(seal(id, 1, false, entry("github"), v.keys, v.dev));
    bool stored = v.st.put_if_newer(seal(id, 2, true, Entry{}, v.keys, v.dev));

    ASSERT_TRUE(stored);
    auto tombstone = v.st.get(id);
    ASSERT_TRUE(tombstone.has_value());
    ASSERT_TRUE(tombstone->deleted);
}

UTEST(store, an_older_version_never_overwrites_a_newer_one)
{
    TempDir dir;
    Vault   v     = new_vault(dir.file("v.db"));
    Id      id    = new_id();
    Record  older = seal(id, 1, false, entry("old"), v.keys, v.dev);
    Record  newer = seal(id, 2, false, entry("new"), v.keys, v.dev);

    v.st.put_if_newer(newer);
    bool stored = v.st.put_if_newer(older);

    ASSERT_FALSE(stored);
    auto record = v.st.get(id);
    ASSERT_TRUE(record.has_value());
    auto entry = open(*record, v.keys);
    ASSERT_TRUE(entry.has_value());
    ASSERT_STREQ("new", entry->title.c_str());
}

UTEST(store, equal_contents_give_equal_digests)
{
    TempDir dir;
    Vault   alice = new_vault(dir.file("alice.db"));
    Vault   bob   = join_vault(alice, dir.file("bob.db"));
    Record  r     = seal(new_id(), 1, false, entry("github"), alice.keys, alice.dev);

    ASSERT_TRUE(alice.st.digest() == bob.st.digest()); // both empty

    alice.st.put_if_newer(r);
    ASSERT_FALSE(alice.st.digest() == bob.st.digest());

    bob.st.put_if_newer(r);
    ASSERT_TRUE(alice.st.digest() == bob.st.digest());
}

UTEST(store, digest_cache_notices_writes_from_another_connection)
{
    TempDir     dir;
    std::string path   = dir.file("v.db");
    Vault       daemon = new_vault(path);
    Digest      before = daemon.st.digest(); // computed and cached

    {
        // The CLI opens the same file in another process (here: another connection) and adds an entry.
        Vault cli = unlock_vault(path, kPassword, /*fast=*/true).value();
        put_entry(cli, new_id(), entry("added by the cli"));
    }

    ASSERT_FALSE(daemon.st.digest() == before);
}

UTEST(store, lamport_sum_never_decreases_when_merging)
{
    TempDir dir;
    Vault   v  = new_vault(dir.file("v.db"));
    Id      id = new_id();

    v.st.put_if_newer(seal(id, 3, false, entry("a"), v.keys, v.dev));
    uint64_t after_first = v.st.lamport_sum();

    v.st.put_if_newer(seal(id, 2, false, entry("stale"), v.keys, v.dev)); // rejected
    ASSERT_EQ(after_first, v.st.lamport_sum());

    v.st.put_if_newer(seal(id, 5, false, entry("newer"), v.keys, v.dev)); // replaces
    v.st.put_if_newer(seal(new_id(), 1, false, entry("another"), v.keys, v.dev));
    ASSERT_EQ(6U, v.st.lamport_sum()); // 5 + 1
}

UTEST(store, meta_values_round_trip)
{
    TempDir     dir;
    Store       st(dir.file("v.db"));
    const Bytes value = {1, 2, 3, 4};

    st.set_meta("key", value);

    ASSERT_TRUE(st.meta("key") == value);
    ASSERT_FALSE(st.meta("missing").has_value());
}
