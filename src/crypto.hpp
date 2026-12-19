#pragma once

#include "common.hpp"

#include <cstdint>
#include <expected>
#include <sodium.h>
#include <sodium/crypto_kdf.h>
#include <sodium/crypto_pwhash.h>
#include <sodium/crypto_secretbox.h>
#include <sodium/crypto_sign.h>
#include <sodium/randombytes.h>
#include <sodium/utils.h>
#include <span>
#include <stdexcept>
#include <string_view>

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

// crypto_kdf subkey ids. The 8-character context strings below keep each derivation separate.
enum class Subkey : uint8_t { Wrap = 1, Local = 2 };
enum class VaultSubkey : uint8_t { Enc = 1, Auth = 2, Store = 3, Sign = 4, Bep = 5 };

struct AccountKeys {
    Key wrap{};
    Key local{};
};
struct VaultKeys {
    uint32_t  epoch  = 0;
    bool      member = false; // false on storage nodes: enc/auth/sign_sk/bep_seed stay zero
    Key       enc{};
    Key       auth{};
    Key       store{};
    PublicKey sign_pk{};
    Key       bep_seed{};
    SecretKey sign_sk{};
};
struct DeviceKey {
    PublicKey pk{};
    SecretKey sk{};
};

// Fill `out` with the subkey `id` of `master` under an 8-character context.
inline void derive_subkey(Key& out, uint8_t id, const char* context, const Key& master)
{
    crypto_kdf_derive_from_key(out.data(), out.size(), id, context, master.data());
}

inline auto derive_account(std::string_view pw, const Salt& salt, bool fast = false) -> AccountKeys
{
    Key master{};
    if (crypto_pwhash(master.data(), master.size(), pw.data(), pw.size(), salt.data(),
                      fast ? crypto_pwhash_OPSLIMIT_INTERACTIVE : crypto_pwhash_OPSLIMIT_MODERATE,
                      fast ? crypto_pwhash_MEMLIMIT_INTERACTIVE : crypto_pwhash_MEMLIMIT_MODERATE,
                      crypto_pwhash_ALG_ARGON2ID13) != 0) {
        throw std::runtime_error("argon2id failed (out of memory?)");
    }
    AccountKeys a;
    derive_subkey(a.wrap, static_cast<uint8_t>(Subkey::Wrap), "raaz_wrp", master);
    derive_subkey(a.local, static_cast<uint8_t>(Subkey::Local), "raaz_loc", master);
    sodium_memzero(master.data(), master.size());
    return a;
}
inline auto member_keys(const Key& vk, uint32_t epoch) -> VaultKeys
{
    VaultKeys k;
    k.epoch  = epoch;
    k.member = true;
    derive_subkey(k.enc, static_cast<uint8_t>(VaultSubkey::Enc), "raaz_enc", vk);
    derive_subkey(k.auth, static_cast<uint8_t>(VaultSubkey::Auth), "raaz_aut", vk);
    derive_subkey(k.store, static_cast<uint8_t>(VaultSubkey::Store), "raaz_sto", vk);
    Key seed{};
    derive_subkey(seed, static_cast<uint8_t>(VaultSubkey::Sign), "raaz_sgn", vk);
    crypto_sign_seed_keypair(k.sign_pk.data(), k.sign_sk.data(), seed.data());
    derive_subkey(k.bep_seed, static_cast<uint8_t>(VaultSubkey::Bep), "raaz_bep", vk);
    sodium_memzero(seed.data(), seed.size());
    return k;
}
inline auto new_device_key() -> DeviceKey
{
    DeviceKey d;
    crypto_sign_keypair(d.pk.data(), d.sk.data());
    return d;
}

// secretbox: nonce || ciphertext. Used for small blobs (vault key, device key, password check).
inline auto box_seal(std::span<const uint8_t> pt, const Key& key) -> Bytes
{
    Bytes              out(crypto_secretbox_NONCEBYTES + pt.size() + crypto_secretbox_MACBYTES);
    std::span<uint8_t> all(out);
    std::span<uint8_t> nonce = all.first(crypto_secretbox_NONCEBYTES);
    std::span<uint8_t> body  = all.subspan(crypto_secretbox_NONCEBYTES);
    randombytes_buf(nonce.data(), nonce.size());
    crypto_secretbox_easy(body.data(), pt.data(), pt.size(), nonce.data(), key.data());
    return out;
}
inline auto box_open(std::span<const uint8_t> ct, const Key& key) -> Result<Bytes>
{
    if (ct.size() < crypto_secretbox_NONCEBYTES + crypto_secretbox_MACBYTES) {
        return std::unexpected(Err::Corrupt);
    }
    std::span<const uint8_t> nonce = ct.first(crypto_secretbox_NONCEBYTES);
    std::span<const uint8_t> body  = ct.subspan(crypto_secretbox_NONCEBYTES);
    Bytes                    pt(body.size() - crypto_secretbox_MACBYTES);
    if (crypto_secretbox_open_easy(pt.data(), body.data(), body.size(), nonce.data(), key.data()) != 0) {
        return std::unexpected(Err::BadPassword);
    }
    return pt;
}
} // namespace raaz
