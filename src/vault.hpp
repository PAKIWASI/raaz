#pragma once

#include "common.hpp"
#include "crypto.hpp"
#include "record.hpp"
#include "store.hpp"
#include "wire.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <optional>
#include <sodium/crypto_generichash.h>
#include <sodium/crypto_secretbox.h>
#include <sodium/randombytes.h>
#include <sodium/utils.h>
#include <stdexcept>
#include <string>
#include <string_view>

namespace raaz {
enum class Role : uint8_t { Member = 1, Storage = 2 };

struct Vault {
    Store     st;
    Role      role = Role::Member;
    VaultKeys keys;
    DeviceKey dev;
    Salt      salt{};
    Id        vault_id{};

    explicit Vault(const std::string& path) : st(path) {}

    // BLAKE2b-64 of the vault id: identifies the vault on the wire without revealing the id.
    [[nodiscard]] auto tag() const -> Tag
    {
        Tag t{};
        crypto_generichash(t.data(), t.size(), vault_id.data(), vault_id.size(), nullptr, 0);
        return t;
    }
};

// Sealed under the local key at creation; opening it on unlock detects a wrong password.
inline constexpr std::array<uint8_t, 7> kCheck = {'r', 'a', 'a', 'z', '-', 'o', 'k'};

// Size of the vault key once wrapped with secretbox: nonce || key || tag.
inline constexpr size_t kWrappedKeyLen = crypto_secretbox_NONCEBYTES + kKeyBytes + crypto_secretbox_MACBYTES;
// Member invite: salt || vault_id || epoch || wrapped vault key. Not secret by itself:
// the vault key inside is sealed under a key derived from the password.
inline constexpr size_t kInviteLen = kSaltBytes + kIdBytes + kU32Bytes + kWrappedKeyLen;
// Storage invite: vault_id || epoch || store key || vault signing pk. This IS a capability:
// whoever holds it can act as a storage node (store and serve ciphertext). It cannot decrypt anything.
inline constexpr size_t kStorageInviteLen = kIdBytes + kU32Bytes + kKeyBytes + kKeyBytes;

// A metadata value of exactly N bytes, or nothing if it is missing or the wrong size (corrupt).
template <size_t N> auto meta_arr(Store& st, const std::string& key) -> std::optional<Arr<N>>
{
    auto v = st.meta(key);
    if (!v || v->size() != N) {
        return std::nullopt;
    }
    return to_arr<N>(*v);
}

// Create a vault (first device) or join one with an invite. Joining checks the password immediately:
// a wrong password cannot unwrap the vault key.
inline auto create_vault(const std::string& path, std::string_view pw, const Bytes* invite, bool fast = false)
    -> Result<Vault>
{
    Key      vk{};
    uint32_t epoch = 1;
    Bytes    wrapped;
    Salt     salt{};
    Id       vid{};
    if (invite != nullptr) {
        if (invite->size() != kInviteLen) {
            return std::unexpected(Err::Corrupt);
        }
        Reader r{.s = *invite};
        salt    = r.arr<kSaltBytes>();
        vid     = r.arr<kIdBytes>();
        epoch   = r.u32();
        wrapped = r.rest();
    } else {
        randombytes_buf(salt.data(), salt.size());
        randombytes_buf(vid.data(), vid.size());
        randombytes_buf(vk.data(), vk.size());
    }
    auto acct = derive_account(pw, salt, fast);
    if (invite != nullptr) {
        auto unwrapped = box_open(wrapped, acct.wrap);
        if (!unwrapped || unwrapped->size() != kKeyBytes) {
            return std::unexpected(Err::BadPassword);
        }
        vk = to_arr<kKeyBytes>(*unwrapped);
    } else {
        wrapped = box_seal(vk, acct.wrap);
    }
    Vault v(path);
    v.role     = Role::Member;
    v.salt     = salt;
    v.vault_id = vid;
    v.keys     = member_keys(vk, epoch);
    v.dev      = new_device_key();
    sodium_memzero(vk.data(), vk.size());
    v.st.set_meta("role", Bytes{static_cast<uint8_t>(Role::Member)});
    v.st.set_meta("salt", v.salt);
    v.st.set_meta("vault_id", v.vault_id);
    v.st.set_meta("epoch", u32_bytes(epoch));
    v.st.set_meta("wrapped_vk", wrapped);
    v.st.set_meta("dev_pk", v.dev.pk);
    v.st.set_meta("dev_sk", box_seal(v.dev.sk, acct.local));
    v.st.set_meta("check", box_seal(kCheck, acct.local));
    return v;
}
// Turn a storage invite into a storage node database (an anchor or a volunteer).
inline auto create_storage(const std::string& path, const Bytes& sinv) -> Result<Vault>
{
    if (sinv.size() != kStorageInviteLen) {
        return std::unexpected(Err::Corrupt);
    }
    Reader r{.s = sinv};
    Vault  v(path);
    v.role         = Role::Storage;
    v.vault_id     = r.arr<kIdBytes>();
    v.keys.epoch   = r.u32();
    v.keys.store   = r.arr<kKeyBytes>();
    v.keys.sign_pk = r.arr<kKeyBytes>();
    v.keys.member  = false;
    v.st.set_meta("role", Bytes{static_cast<uint8_t>(Role::Storage)});
    v.st.set_meta("vault_id", v.vault_id);
    v.st.set_meta("epoch", u32_bytes(v.keys.epoch));
    v.st.set_meta("store", v.keys.store);
    v.st.set_meta("sign_pk", v.keys.sign_pk);
    return v;
}
inline auto peek_role(const std::string& path) -> std::optional<Role>
{
    Store s(path);
    auto  r = s.meta("role");
    if (!r || r->size() != 1) {
        return std::nullopt;
    }
    return static_cast<Role>(r->front());
}
inline auto unlock_storage(const std::string& path) -> Result<Vault>
{
    Vault v(path);
    v.role     = Role::Storage;
    auto id    = meta_arr<kIdBytes>(v.st, "vault_id");
    auto epoch = v.st.meta("epoch");
    auto store = meta_arr<kKeyBytes>(v.st, "store");
    auto pk    = meta_arr<kKeyBytes>(v.st, "sign_pk");
    if (!id || !epoch || !store || !pk) {
        return std::unexpected(Err::NotFound);
    }
    v.vault_id     = *id;
    v.keys.epoch   = u32_from(*epoch);
    v.keys.store   = *store;
    v.keys.sign_pk = *pk;
    return v;
}
inline auto unlock_vault(const std::string& path, std::string_view pw, bool fast = false) -> Result<Vault>
{
    Vault v(path);
    v.role       = Role::Member;
    auto salt    = meta_arr<kSaltBytes>(v.st, "salt");
    auto id      = meta_arr<kIdBytes>(v.st, "vault_id");
    auto dev_pk  = meta_arr<kKeyBytes>(v.st, "dev_pk");
    auto epoch   = v.st.meta("epoch");
    auto wrapped = v.st.meta("wrapped_vk");
    auto dev_sk  = v.st.meta("dev_sk");
    auto check   = v.st.meta("check");
    if (!salt || !id || !dev_pk || !epoch || !wrapped || !dev_sk || !check) {
        return std::unexpected(Err::NotFound);
    }
    v.salt     = *salt;
    v.vault_id = *id;

    auto acct    = derive_account(pw, v.salt, fast);
    auto checked = box_open(*check, acct.local);
    if (!checked || !std::ranges::equal(*checked, kCheck)) {
        return std::unexpected(Err::BadPassword);
    }
    auto vault_key  = box_open(*wrapped, acct.wrap);
    auto device_key = box_open(*dev_sk, acct.local);
    if (!vault_key || vault_key->size() != kKeyBytes || !device_key || device_key->size() != kSecretKeyBytes) {
        return std::unexpected(Err::BadPassword);
    }
    Key k  = to_arr<kKeyBytes>(*vault_key);
    v.keys = member_keys(k, u32_from(*epoch));
    sodium_memzero(k.data(), k.size());
    v.dev.pk = *dev_pk;
    v.dev.sk = to_arr<kSecretKeyBytes>(*device_key);
    return v;
}
inline auto member_invite(Vault& v) -> Bytes
{
    Writer w;
    w.raw(v.salt);
    w.raw(v.vault_id);
    w.u32(v.keys.epoch);
    w.raw(v.st.meta("wrapped_vk").value_or(Bytes{}));
    return w.b;
}
inline auto storage_invite(const Vault& v) -> Bytes
{
    Writer w;
    w.raw(v.vault_id);
    w.u32(v.keys.epoch);
    w.raw(v.keys.store);
    w.raw(v.keys.sign_pk);
    return w.b;
}
inline auto new_id() -> Id
{
    Id i{};
    randombytes_buf(i.data(), i.size());
    return i;
}
inline void put_entry(Vault& v, const Id& id, const Entry& e, bool deleted = false)
{
    if (v.role != Role::Member) {
        throw std::runtime_error("storage nodes cannot write entries");
    }
    v.st.put_if_newer(seal(id, v.st.max_lamport() + 1, deleted, e, v.keys, v.dev));
}
} // namespace raaz
