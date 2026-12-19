// Records: sealing, opening, the wire format, certificates (src/record.hpp).
#include "helpers.hpp"
#include "utest.h"

using namespace raaz;
using namespace raaz::test;

// Each test makes its own temporary vault. (utest zero-fills fixture structs with memset,
// which is not safe for C++ members, so the tests use plain locals instead of UTEST_F.)

UTEST(record, seal_then_open_returns_the_same_entry)
{
    TempDir dir;
    Vault   v      = new_vault(dir.file("vault.db"));
    Record  sealed = seal(new_id(), 1, false, entry("github", "S3cret!"), v.keys, v.dev);

    auto opened = open(sealed, v.keys);

    ASSERT_TRUE(opened.has_value());
    ASSERT_STREQ("github", opened->title.c_str());
    ASSERT_STREQ("S3cret!", opened->pass.c_str());
}

UTEST(record, padding_hides_the_password_length)
{
    TempDir dir;
    Vault   v          = new_vault(dir.file("vault.db"));
    Record  short_pass = seal(new_id(), 1, false, entry("a", "p"), v.keys, v.dev);
    Record  long_pass  = seal(new_id(), 1, false, entry("a", "a-much-longer-password-1234567890"), v.keys, v.dev);

    ASSERT_EQ(short_pass.ct.size(), long_pass.ct.size());
}

UTEST(record, keys_of_another_vault_cannot_open_it)
{
    TempDir dir;
    Vault   v      = new_vault(dir.file("vault.db"));
    Record  sealed = seal(new_id(), 1, false, entry("github"), v.keys, v.dev);

    ASSERT_FALSE(open(sealed, unrelated_keys()).has_value());
}

UTEST(record, a_flipped_ciphertext_bit_is_rejected)
{
    TempDir dir;
    Vault   v      = new_vault(dir.file("vault.db"));
    Record  sealed = seal(new_id(), 1, false, entry("github"), v.keys, v.dev);

    sealed.ct[0] ^= 1;

    ASSERT_FALSE(open(sealed, v.keys).has_value());
}

UTEST(record, a_changed_version_or_deleted_flag_is_rejected)
{
    TempDir dir;
    Vault   v      = new_vault(dir.file("vault.db"));
    Record  sealed = seal(new_id(), 1, false, entry("github"), v.keys, v.dev);

    Record replayed_as_newer  = sealed;
    replayed_as_newer.lamport = 99; // try to make an old record win
    ASSERT_FALSE(open(replayed_as_newer, v.keys).has_value());

    Record flipped_tombstone  = sealed;
    flipped_tombstone.deleted = true;
    ASSERT_FALSE(open(flipped_tombstone, v.keys).has_value());
}

UTEST(record, encode_then_decode_gives_back_the_same_record)
{
    TempDir dir;
    Vault   v      = new_vault(dir.file("vault.db"));
    Record  sealed = seal(new_id(), 7, false, entry("github"), v.keys, v.dev);

    auto decoded = decode(encode(sealed));

    ASSERT_TRUE(decoded.has_value());
    ASSERT_TRUE(encode(*decoded) == encode(sealed));
    ASSERT_EQ(489u, encode(sealed).size()); // typical entry: 256 B padded plaintext
}

UTEST(record, decode_rejects_truncated_or_padded_input)
{
    TempDir dir;
    Vault   v    = new_vault(dir.file("vault.db"));
    Bytes   wire = encode(seal(new_id(), 1, false, entry("github"), v.keys, v.dev));

    Bytes truncated(wire.begin(), wire.end() - 1);
    Bytes trailing_garbage = wire;
    trailing_garbage.push_back(0);

    ASSERT_FALSE(decode(truncated).has_value());
    ASSERT_FALSE(decode(trailing_garbage).has_value());
}

UTEST(record, a_device_the_vault_never_certified_is_rejected)
{
    TempDir   dir;
    Vault     v     = new_vault(dir.file("vault.db"));
    DeviceKey rogue = new_device_key();

    // Signed by a fresh key and certified by a different vault: well formed, but not ours.
    Record forged = seal(new_id(), 1, false, entry("evil"), v.keys, rogue);
    forged.cert   = make_cert(rogue.pk, unrelated_keys());

    ASSERT_FALSE(verify_record(forged, v.keys).has_value());
    ASSERT_FALSE(open(forged, v.keys).has_value());
}

UTEST(record, a_record_from_another_epoch_is_rejected)
{
    TempDir dir;
    Vault   v      = new_vault(dir.file("vault.db"));
    Record  sealed = seal(new_id(), 1, false, entry("github"), v.keys, v.dev);

    sealed.epoch = v.keys.epoch + 1;

    ASSERT_FALSE(verify_record(sealed, v.keys).has_value());
}

UTEST(record, newer_is_a_strict_total_order)
{
    Arr<8> low{};
    Arr<8> high{};
    high[0] = 1;

    ASSERT_TRUE(newer(2, low, 1, high)); // higher version wins
    ASSERT_TRUE(newer(1, high, 1, low)); // same version: higher device id wins
    ASSERT_FALSE(newer(1, low, 1, low)); // never newer than itself
}
