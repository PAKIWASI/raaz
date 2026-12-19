#pragma once
#include "store.hpp"
#include <stdexcept>
namespace raaz {
enum class Role : uint8_t { Member = 1, Storage = 2 };

struct Vault {
    Store     st;
    Role      role = Role::Member;
    VaultKeys keys;
    DeviceKey dev;
    Arr<16>   salt{}, vault_id{};
    Vault(const std::string& path) : st(path) {}
    Arr<8> tag() const
    {
        Arr<8> t;
        crypto_generichash(t.data(), 8, vault_id.data(), 16, nullptr, 0);
        return t;
    }
};
inline const Bytes kCheck = {'r', 'a', 'a', 'z', '-', 'o', 'k'};
inline Bytes       u32b(uint32_t v)
{
    Writer w;
    w.u32(v);
    return w.b;
}
inline uint32_t b32(const Bytes& b)
{
    Reader r{b};
    return r.u32();
}

// Member invite: salt(16) || vault_id(16) || epoch(4) || wrapped vault key (72). Not secret by itself:
// the vault key inside is sealed under a key derived from the password.
inline constexpr size_t kInviteLen = 16 + 16 + 4 + crypto_secretbox_NONCEBYTES + 32 + crypto_secretbox_MACBYTES;
// Storage invite: vault_id(16) || epoch(4) || store key(32) || vault signing pk(32). This IS a capability:
// whoever holds it can act as a storage node (store and serve ciphertext). It cannot decrypt anything.
inline constexpr size_t kStorageInviteLen = 16 + 4 + 32 + 32;

// Create a vault (first device) or join one with an invite. Joining checks the password immediately:
// a wrong password cannot unwrap the vault key.
inline Result<Vault> create_vault(const std::string& path, std::string_view pw, const Bytes* invite, bool fast = false)
{
    Arr<32>  vk{};
    uint32_t epoch = 1;
    Bytes    wrapped;
    Arr<16>  salt{}, vid{};
    if (invite) {
        if (invite->size() != kInviteLen)
            return std::unexpected(Err::Corrupt);
        Reader r{*invite};
        salt  = r.arr<16>();
        vid   = r.arr<16>();
        epoch = r.u32();
        wrapped.assign(invite->begin() + 36, invite->end());
    } else {
        randombytes_buf(salt.data(), 16);
        randombytes_buf(vid.data(), 16);
        randombytes_buf(vk.data(), 32);
    }
    auto acct = derive_account(pw, salt, fast);
    if (invite) {
        auto u = box_open(wrapped, acct.wrap);
        if (!u || u->size() != 32)
            return std::unexpected(Err::BadPassword);
        memcpy(vk.data(), u->data(), 32);
    } else
        wrapped = box_seal(vk, acct.wrap);
    Vault v(path);
    v.role     = Role::Member;
    v.salt     = salt;
    v.vault_id = vid;
    v.keys     = member_keys(vk, epoch);
    v.dev      = new_device_key();
    sodium_memzero(vk.data(), 32);
    v.st.set_meta("role", Bytes{uint8_t(Role::Member)});
    v.st.set_meta("salt", v.salt);
    v.st.set_meta("vault_id", v.vault_id);
    v.st.set_meta("epoch", u32b(epoch));
    v.st.set_meta("wrapped_vk", wrapped);
    v.st.set_meta("dev_pk", v.dev.pk);
    v.st.set_meta("dev_sk", box_seal(v.dev.sk, acct.local));
    v.st.set_meta("check", box_seal(kCheck, acct.local));
    return v;
}
// Turn a storage invite into a storage node database (an anchor or a volunteer).
inline Result<Vault> create_storage(const std::string& path, const Bytes& sinv)
{
    if (sinv.size() != kStorageInviteLen)
        return std::unexpected(Err::Corrupt);
    Reader r{sinv};
    Vault  v(path);
    v.role         = Role::Storage;
    v.vault_id     = r.arr<16>();
    v.keys.epoch   = r.u32();
    v.keys.store   = r.arr<32>();
    v.keys.sign_pk = r.arr<32>();
    v.keys.member  = false;
    v.st.set_meta("role", Bytes{uint8_t(Role::Storage)});
    v.st.set_meta("vault_id", v.vault_id);
    v.st.set_meta("epoch", u32b(v.keys.epoch));
    v.st.set_meta("store", v.keys.store);
    v.st.set_meta("sign_pk", v.keys.sign_pk);
    return v;
}
inline std::optional<Role> peek_role(const std::string& path)
{
    Store s(path);
    auto  r = s.meta("role");
    if (!r || r->size() != 1)
        return std::nullopt;
    return Role((*r)[0]);
}
inline Result<Vault> unlock_storage(const std::string& path)
{
    Vault v(path);
    v.role  = Role::Storage;
    auto id = v.st.meta("vault_id"), ep = v.st.meta("epoch"), sk = v.st.meta("store"), pk = v.st.meta("sign_pk");
    if (!id || !ep || !sk || !pk)
        return std::unexpected(Err::NotFound);
    memcpy(v.vault_id.data(), id->data(), 16);
    v.keys.epoch = b32(*ep);
    memcpy(v.keys.store.data(), sk->data(), 32);
    memcpy(v.keys.sign_pk.data(), pk->data(), 32);
    return v;
}
inline Result<Vault> unlock_vault(const std::string& path, std::string_view pw, bool fast = false)
{
    Vault v(path);
    v.role = Role::Member;
    auto s = v.st.meta("salt"), id = v.st.meta("vault_id"), ep = v.st.meta("epoch"), wk = v.st.meta("wrapped_vk"),
         pk = v.st.meta("dev_pk"), sk = v.st.meta("dev_sk"), ck = v.st.meta("check");
    if (!s || !id || !ep || !wk || !pk || !sk || !ck)
        return std::unexpected(Err::NotFound);
    memcpy(v.salt.data(), s->data(), 16);
    memcpy(v.vault_id.data(), id->data(), 16);
    auto acct = derive_account(pw, v.salt, fast);
    auto chk  = box_open(*ck, acct.local);
    if (!chk || *chk != kCheck)
        return std::unexpected(Err::BadPassword);
    auto vk  = box_open(*wk, acct.wrap);
    auto skp = box_open(*sk, acct.local);
    if (!vk || vk->size() != 32 || !skp)
        return std::unexpected(Err::BadPassword);
    Arr<32> k{};
    memcpy(k.data(), vk->data(), 32);
    v.keys = member_keys(k, b32(*ep));
    sodium_memzero(k.data(), 32);
    memcpy(v.dev.pk.data(), pk->data(), 32);
    memcpy(v.dev.sk.data(), skp->data(), 64);
    return v;
}
inline Bytes member_invite(Vault& v)
{
    Writer w;
    w.raw(v.salt);
    w.raw(v.vault_id);
    w.u32(v.keys.epoch);
    w.raw(*v.st.meta("wrapped_vk"));
    return w.b;
}
inline Bytes storage_invite(const Vault& v)
{
    Writer w;
    w.raw(v.vault_id);
    w.u32(v.keys.epoch);
    w.raw(v.keys.store);
    w.raw(v.keys.sign_pk);
    return w.b;
}
inline Arr<16> new_id()
{
    Arr<16> i;
    randombytes_buf(i.data(), 16);
    return i;
}
inline void put_entry(Vault& v, const Arr<16>& id, const Entry& e, bool deleted = false)
{
    if (v.role != Role::Member)
        throw std::runtime_error("storage nodes cannot write entries");
    v.st.put_if_newer(seal(id, v.st.max_lamport() + 1, deleted, e, v.keys, v.dev));
}
} // namespace raaz
