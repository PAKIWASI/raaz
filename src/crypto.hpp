#pragma once
#include "common.hpp"
#include <sodium.h>
#include <stdexcept>
namespace raaz {
// Key hierarchy
//   password + salt --Argon2id--> account master --kdf--> wrap  (unwraps the vault key)
//                                                   \--> local (secrets at rest on this device)
//   vault key (random, 32 B, one per epoch) --kdf--> enc   (record encryption, members only)
//                                              \--> auth  (member <-> member proofs)
//                                              \--> store (proofs involving a storage node; given to anchors)
//                                              \--> sign  (Ed25519 seed; signs device certificates)
//                                              \--> bep   (seed of the vault's BEP 44 key; members only)
// One key per purpose, so no key is ever used by two algorithms.
struct AccountKeys {
    Arr<32> wrap{}, local{};
};
struct VaultKeys {
    uint32_t epoch  = 0;
    bool     member = false; // false on storage nodes: enc/auth/sign_sk stay zero
    Arr<32>  enc{}, auth{}, store{}, sign_pk{}, bep_seed{};
    Arr<64>  sign_sk{};
};
struct DeviceKey {
    Arr<32> pk{};
    Arr<64> sk{};
};

inline AccountKeys derive_account(std::string_view pw, const Arr<16>& salt, bool fast = false)
{
    Arr<32> master{};
    if (crypto_pwhash(master.data(), 32, pw.data(), pw.size(), salt.data(),
                      fast ? crypto_pwhash_OPSLIMIT_INTERACTIVE : crypto_pwhash_OPSLIMIT_MODERATE,
                      fast ? crypto_pwhash_MEMLIMIT_INTERACTIVE : crypto_pwhash_MEMLIMIT_MODERATE,
                      crypto_pwhash_ALG_ARGON2ID13))
        throw std::runtime_error("argon2id failed (out of memory?)");
    AccountKeys a;
    crypto_kdf_derive_from_key(a.wrap.data(), 32, 1, "raaz_wrp", master.data());
    crypto_kdf_derive_from_key(a.local.data(), 32, 2, "raaz_loc", master.data());
    sodium_memzero(master.data(), 32);
    return a;
}
inline VaultKeys member_keys(const Arr<32>& vk, uint32_t epoch)
{
    VaultKeys k;
    k.epoch  = epoch;
    k.member = true;
    crypto_kdf_derive_from_key(k.enc.data(), 32, 1, "raaz_enc", vk.data());
    crypto_kdf_derive_from_key(k.auth.data(), 32, 2, "raaz_aut", vk.data());
    crypto_kdf_derive_from_key(k.store.data(), 32, 3, "raaz_sto", vk.data());
    Arr<32> seed{};
    crypto_kdf_derive_from_key(seed.data(), 32, 4, "raaz_sgn", vk.data());
    crypto_sign_seed_keypair(k.sign_pk.data(), k.sign_sk.data(), seed.data());
    crypto_kdf_derive_from_key(k.bep_seed.data(), 32, 5, "raaz_bep", vk.data());
    sodium_memzero(seed.data(), 32);
    return k;
}
inline DeviceKey new_device_key()
{
    DeviceKey d;
    crypto_sign_keypair(d.pk.data(), d.sk.data());
    return d;
}

// secretbox: nonce || ciphertext. Used for small blobs (vault key, device key, password check).
inline Bytes box_seal(std::span<const uint8_t> pt, const Arr<32>& key)
{
    Bytes out(crypto_secretbox_NONCEBYTES + pt.size() + crypto_secretbox_MACBYTES);
    randombytes_buf(out.data(), crypto_secretbox_NONCEBYTES);
    crypto_secretbox_easy(out.data() + crypto_secretbox_NONCEBYTES, pt.data(), pt.size(), out.data(), key.data());
    return out;
}
inline Result<Bytes> box_open(std::span<const uint8_t> ct, const Arr<32>& key)
{
    if (ct.size() < crypto_secretbox_NONCEBYTES + crypto_secretbox_MACBYTES)
        return std::unexpected(Err::Corrupt);
    Bytes pt(ct.size() - crypto_secretbox_NONCEBYTES - crypto_secretbox_MACBYTES);
    if (crypto_secretbox_open_easy(pt.data(), ct.data() + crypto_secretbox_NONCEBYTES,
                                   ct.size() - crypto_secretbox_NONCEBYTES, ct.data(), key.data()))
        return std::unexpected(Err::BadPassword);
    return pt;
}
} // namespace raaz
