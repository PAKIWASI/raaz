// Creating, joining and unlocking vaults; invites; the Lamport clock (src/vault.hpp).
#include "helpers.hpp"
#include "utest.h"

using namespace raaz;
using namespace raaz::test;

UTEST(vault, a_joined_device_derives_the_same_vault_keys)
{
    TempDir dir;
    Vault   laptop = new_vault(dir.file("laptop.db"));
    Vault   server = join_vault(laptop, dir.file("server.db"));

    ASSERT_TRUE(laptop.keys.enc == server.keys.enc);
    ASSERT_TRUE(laptop.tag() == server.tag());
    ASSERT_FALSE(laptop.dev.pk == server.dev.pk); // but every device has its own signing key
}

UTEST(vault, joining_with_the_wrong_password_fails_immediately)
{
    TempDir dir;
    Vault   owner  = new_vault(dir.file("owner.db"));
    Bytes   invite = member_invite(owner);

    auto joined = create_vault(dir.file("intruder.db"), "not the password", &invite, true);

    ASSERT_FALSE(joined.has_value());
    ASSERT_TRUE(joined.error() == Err::BadPassword);
}

UTEST(vault, unlocking_with_the_wrong_password_fails)
{
    TempDir     dir;
    std::string path = dir.file("v.db");
    {
        Vault created = new_vault(path);
    }

    ASSERT_TRUE(unlock_vault(path, kPassword, true).has_value());
    auto wrong = unlock_vault(path, "wrong", true);
    ASSERT_FALSE(wrong.has_value());
    ASSERT_TRUE(wrong.error() == Err::BadPassword);
}

UTEST(vault, invites_have_the_documented_sizes)
{
    TempDir dir;
    Vault   v = new_vault(dir.file("v.db"));

    ASSERT_EQ(kInviteLen, member_invite(v).size());
    ASSERT_EQ(size_t{108}, kInviteLen);
    ASSERT_EQ(kStorageInviteLen, storage_invite(v).size());
    ASSERT_EQ(size_t{84}, kStorageInviteLen);
}

UTEST(vault, a_malformed_invite_is_rejected)
{
    TempDir dir;
    Bytes   too_short(20, 0);

    ASSERT_FALSE(create_vault(dir.file("a.db"), kPassword, &too_short, true).has_value());
    ASSERT_FALSE(create_storage(dir.file("b.db"), too_short).has_value());
}

UTEST(vault, every_local_write_gets_a_higher_version)
{
    TempDir dir;
    Vault   v = new_vault(dir.file("v.db"));

    put_entry(v, new_id(), entry("first"));
    uint64_t after_first = v.st.max_lamport();
    put_entry(v, new_id(), entry("second"));

    ASSERT_EQ(uint64_t{1}, after_first);
    ASSERT_EQ(uint64_t{2}, v.st.max_lamport());
}

UTEST(vault, the_role_can_be_read_without_a_password)
{
    TempDir dir;
    Vault   member = new_vault(dir.file("member.db"));
    Vault   anchor = new_anchor(member, dir.file("anchor.db"));

    ASSERT_TRUE(peek_role(dir.file("member.db")) == Role::Member);
    ASSERT_TRUE(peek_role(dir.file("anchor.db")) == Role::Storage);
}
