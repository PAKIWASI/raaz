// Storage-only nodes (anchors, volunteers): they store and relay ciphertext but cannot read or write entries.
#include "helpers.hpp"
#include "utest.h"

using namespace raaz;
using namespace raaz::test;

UTEST(storage, an_anchor_stores_records_it_cannot_read)
{
    TempDir dir;
    Vault   laptop = new_vault(dir.file("laptop.db"));
    Vault   anchor = new_anchor(laptop, dir.file("anchor.db"));
    put_entry(laptop, new_id(), entry("github"));
    put_entry(laptop, new_id(), entry("mail"));

    SessionOutcome s = sync_pair(laptop, anchor);

    ASSERT_TRUE(s.responder.has_value());
    ASSERT_EQ(uint64_t{2}, anchor.st.count());
    for (const Record& r : anchor.st.all()) {
        ASSERT_FALSE(open(r, anchor.keys).has_value());         // cannot decrypt
        ASSERT_TRUE(verify_record(r, anchor.keys).has_value()); // but can check who wrote it
    }
}

UTEST(storage, an_anchor_relays_to_a_member_it_has_never_met)
{
    TempDir dir;
    Vault   laptop = new_vault(dir.file("laptop.db"));
    Vault   anchor = new_anchor(laptop, dir.file("anchor.db"));
    put_entry(laptop, new_id(), entry("github"));
    sync_pair(laptop, anchor);

    // A CI runner joins later and only ever talks to the anchor.
    Vault ci_runner = join_vault(laptop, dir.file("ci.db"));
    sync_pair(ci_runner, anchor);

    ASSERT_EQ(size_t{1}, readable_entries(ci_runner));
    ASSERT_TRUE(ci_runner.st.digest() == laptop.st.digest());
}

UTEST(storage, an_anchor_cannot_write_entries)
{
    TempDir dir;
    Vault   laptop = new_vault(dir.file("laptop.db"));
    Vault   anchor = new_anchor(laptop, dir.file("anchor.db"));

    bool refused = false;
    try {
        put_entry(anchor, new_id(), entry("forged"));
    } catch (const std::exception&) {
        refused = true;
    }

    ASSERT_TRUE(refused);
    ASSERT_FALSE(anchor.keys.member);
}

UTEST(storage, a_store_key_holder_posing_as_a_member_fails_the_proof)
{
    TempDir dir;
    Vault   laptop = new_vault(dir.file("laptop.db"));
    Vault   liar   = new_anchor(laptop, dir.file("liar.db"));
    liar.role      = Role::Member; // claims member: the session then needs the auth key, which it lacks

    SessionOutcome s = sync_pair(liar, laptop);

    ASSERT_FALSE(s.responder.has_value());
    ASSERT_TRUE(s.responder.error() == Err::BadPassword);
}

UTEST(storage, an_anchor_rejects_records_from_uncertified_devices)
{
    TempDir   dir;
    Vault     laptop = new_vault(dir.file("laptop.db"));
    Vault     anchor = new_anchor(laptop, dir.file("anchor.db"));
    DeviceKey rogue  = new_device_key();

    Record forged = seal(new_id(), 999, false, entry("evil"), unrelated_keys(anchor.keys.epoch), rogue);

    ASSERT_FALSE(acceptable(forged, anchor.keys));
}

UTEST(storage, two_anchors_replicate_to_each_other)
{
    TempDir dir;
    Vault   laptop  = new_vault(dir.file("laptop.db"));
    Vault   primary = new_anchor(laptop, dir.file("primary.db"));
    Vault   replica = new_anchor(laptop, dir.file("replica.db"));
    put_entry(laptop, new_id(), entry("github"));
    sync_pair(laptop, primary);

    SessionOutcome s = sync_pair(primary, replica);

    ASSERT_TRUE(s.responder.has_value());
    ASSERT_EQ(uint64_t{1}, replica.st.count());
    ASSERT_TRUE(replica.st.digest() == laptop.st.digest());
}
