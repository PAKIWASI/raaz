// Key derivation and small-secret boxes (src/crypto.hpp).
#include "helpers.hpp"
#include "utest.h"

using namespace raaz;
using namespace raaz::test;

UTEST(crypto, same_password_and_salt_give_the_same_keys)
{
    Arr<16> salt{};
    randombytes_buf(salt.data(), salt.size());

    AccountKeys first  = derive_account("password", salt, /*fast=*/true);
    AccountKeys second = derive_account("password", salt, /*fast=*/true);

    ASSERT_TRUE(first.wrap == second.wrap);
    ASSERT_TRUE(first.local == second.local);
}

UTEST(crypto, a_different_password_or_salt_gives_different_keys)
{
    Arr<16> salt{};
    Arr<16> other_salt{};
    randombytes_buf(salt.data(), salt.size());
    randombytes_buf(other_salt.data(), other_salt.size());

    AccountKeys base           = derive_account("password", salt, true);
    AccountKeys other_password = derive_account("Password", salt, true);
    AccountKeys other_salted   = derive_account("password", other_salt, true);

    ASSERT_FALSE(base.wrap == other_password.wrap);
    ASSERT_FALSE(base.wrap == other_salted.wrap);
}

UTEST(crypto, every_vault_subkey_is_distinct)
{
    VaultKeys k = unrelated_keys();

    // One key per purpose: no two purposes may share key material.
    ASSERT_FALSE(k.enc == k.auth);
    ASSERT_FALSE(k.enc == k.store);
    ASSERT_FALSE(k.auth == k.store);
    ASSERT_FALSE(k.enc == k.bep_seed);
    ASSERT_TRUE(k.member);
}

UTEST(crypto, the_same_vault_key_gives_the_same_subkeys_on_every_device)
{
    Arr<32> vault_key{};
    randombytes_buf(vault_key.data(), vault_key.size());

    VaultKeys laptop = member_keys(vault_key, 1);
    VaultKeys server = member_keys(vault_key, 1);

    ASSERT_TRUE(laptop.enc == server.enc);
    ASSERT_TRUE(laptop.sign_pk == server.sign_pk);
    ASSERT_TRUE(laptop.bep_seed == server.bep_seed);
}

UTEST(crypto, box_round_trip_and_wrong_key_fails)
{
    Arr<32> key{};
    Arr<32> wrong_key{};
    randombytes_buf(key.data(), key.size());
    randombytes_buf(wrong_key.data(), wrong_key.size());
    const Bytes secret = {'s', 'e', 'c', 'r', 'e', 't'};

    Bytes sealed = box_seal(secret, key);

    auto opened = box_open(sealed, key);
    ASSERT_TRUE(opened.has_value());
    ASSERT_TRUE(*opened == secret);

    auto with_wrong_key = box_open(sealed, wrong_key);
    ASSERT_FALSE(with_wrong_key.has_value());
    ASSERT_TRUE(with_wrong_key.error() == Err::BadPassword);
}

UTEST(crypto, box_rejects_input_shorter_than_nonce_and_tag)
{
    Arr<32> key{};
    Bytes   too_short(10, 0);

    auto result = box_open(too_short, key);

    ASSERT_FALSE(result.has_value());
    ASSERT_TRUE(result.error() == Err::Corrupt);
}
