#pragma once
#include "vault.hpp"
#include <functional>
#include <map>
#include <mutex>
#include <sys/socket.h>
#include <unistd.h>
namespace raaz {
// POSIX socket calls take sockaddr*; this is the one place that cast happens.
template <class T> sockaddr* as_sockaddr(T* a)
{
    return reinterpret_cast<sockaddr*>(a);
}

enum Msg : uint8_t { HELLO = 1, PROOF, SUMMARY, WANT, RECORDS, DIGEST };

// Read or write exactly n bytes, looping over short transfers. False on error, timeout or EOF.
inline bool read_full(int fd, void* p, size_t n)
{
    auto* c = static_cast<uint8_t*>(p);
    while (n > 0) {
        ssize_t r = ::recv(fd, c, n, 0);
        if (r <= 0) {
            return false;
        }
        c += r;
        n -= static_cast<size_t>(r);
    }
    return true;
}
inline bool write_full(int fd, const void* p, size_t n)
{
    const auto* c = static_cast<const uint8_t*>(p);
    while (n > 0) {
        ssize_t r = ::send(fd, c, n, MSG_NOSIGNAL);
        if (r <= 0) {
            return false;
        }
        c += r;
        n -= static_cast<size_t>(r);
    }
    return true;
}
inline bool send_msg(int fd, Msg t, const Bytes& body)
{
    Writer w;
    w.u8(t);
    w.u32(wire_count(body.size()));
    w.raw(body);
    return write_full(fd, w.b.data(), w.b.size());
}
inline std::optional<Bytes> recv_msg(int fd, Msg expect)
{
    uint8_t h[5];
    if (!read_full(fd, h, 5) || h[0] != expect)
        return std::nullopt;
    Reader   len{std::span<const uint8_t>(h + 1, 4)};
    uint32_t n = len.u32();
    if (n > (64u << 20))
        return std::nullopt;
    Bytes b(n);
    if (n && !read_full(fd, b.data(), n))
        return std::nullopt;
    return b;
}

// Proof binds the whole handshake: role label + vault tag + both nonces in a fixed order.
// The role label stops reflection; both nonces stop replaying a MAC from another session.
// Both claimed roles are inside the MAC too, so a peer cannot change its role after the fact.
inline Arr<32> proof_mac(uint8_t label, const Arr<8>& tag, uint8_t role_init, uint8_t role_resp, const Arr<24>& n_init,
                         const Arr<24>& n_resp, const Arr<32>& key)
{
    Writer w;
    w.u8(label);
    w.raw(tag);
    w.u8(role_init);
    w.u8(role_resp);
    w.raw(n_init);
    w.raw(n_resp);
    Arr<32> m;
    crypto_auth(m.data(), w.b.data(), w.b.size(), key.data());
    return m;
}

struct SyncStats {
    size_t received = 0, sent = 0;
    bool   idle = false;
};

// One full anti-entropy exchange. Initiator speaks first in every phase, so two blocking
// sockets can never deadlock. `dbm` guards the Store and is held ONLY around DB calls,
// never across network I/O. Errors: Proto (I/O or malformed), BadPassword (proof failed).
inline Result<SyncStats> run_session(int fd, Vault& v, bool initiator, std::mutex& dbm)
{
    auto db = [&](auto f) {
        std::lock_guard l(dbm);
        return f();
    };
    auto step = [&](Msg t, const Bytes& out, Msg expect) -> std::optional<Bytes> {
        if (initiator) {
            if (!send_msg(fd, t, out))
                return std::nullopt;
            return recv_msg(fd, expect);
        }
        auto in = recv_msg(fd, expect);
        if (!in)
            return std::nullopt;
        if (!send_msg(fd, t, out))
            return std::nullopt;
        return in;
    };
    auto       fail = [](Err e) { return std::unexpected(e); };
    const auto tag  = v.tag();
    // 1. HELLO: tag (which vault) + claimed role + fresh nonce
    const uint8_t myrole = uint8_t(v.role);
    Arr<24>       mynonce;
    randombytes_buf(mynonce.data(), 24);
    Writer h;
    h.raw(tag);
    h.u8(myrole);
    h.raw(mynonce);
    auto ph = step(HELLO, h.b, HELLO);
    if (!ph)
        return fail(Err::Proto);
    Reader  hr{*ph};
    auto    ptag   = hr.arr<8>();
    uint8_t prole  = hr.u8();
    auto    pnonce = hr.arr<24>();
    if (!hr.ok || ptag != tag || (prole != uint8_t(Role::Member) && prole != uint8_t(Role::Storage)))
        return fail(Err::Proto);
    // Member <-> member sessions use the auth key. Any session with a storage node uses the store key,
    // which members can derive and storage nodes are given. A store-key holder claiming "member" fails here.
    const bool    storage_session = myrole == uint8_t(Role::Storage) || prole == uint8_t(Role::Storage);
    const auto&   pkey            = storage_session ? v.keys.store : v.keys.auth;
    const uint8_t role_init = initiator ? myrole : prole, role_resp = initiator ? prole : myrole;
    // 2. PROOF: transcript-bound MAC under auth (member-member) or store (any storage node involved)
    const auto& n_init   = initiator ? mynonce : pnonce;
    const auto& n_resp   = initiator ? pnonce : mynonce;
    auto        mine_mac = proof_mac(initiator ? 'I' : 'R', tag, role_init, role_resp, n_init, n_resp, pkey);
    auto        want_mac = proof_mac(initiator ? 'R' : 'I', tag, role_init, role_resp, n_init, n_resp, pkey);
    auto        pp       = step(PROOF, Bytes(mine_mac.begin(), mine_mac.end()), PROOF);
    if (!pp || pp->size() != 32)
        return fail(Err::Proto);
    if (sodium_memcmp(pp->data(), want_mac.data(), 32) != 0)
        return fail(Err::BadPassword);
    // 3. DIGEST: if both stores hold the same winners, stop here (idle session is ~1 KB on the wire)
    auto dg = db([&] { return v.st.digest(); });
    auto pd = step(DIGEST, Bytes(dg.begin(), dg.end()), DIGEST);
    if (!pd || pd->size() != 32)
        return fail(Err::Proto);
    if (!memcmp(pd->data(), dg.data(), 32)) {
        SyncStats st;
        st.idle = true;
        return st;
    }
    // 4. SUMMARY exchange (snapshot our summaries under one short lock)
    auto                       mine = db([&] { return v.st.summaries(); });
    std::map<Arr<16>, Summary> have;
    Writer                     sw;
    sw.u32(wire_count(mine.size()));
    for (auto& s : mine) {
        sw.raw(s.id);
        sw.u64(s.lamport);
        sw.raw(s.dev);
        have[s.id] = s;
    }
    auto ps = step(SUMMARY, sw.b, SUMMARY);
    if (!ps)
        return fail(Err::Proto);
    Reader               sr{*ps};
    uint32_t             n = sr.u32();
    std::vector<Arr<16>> wl;
    for (uint32_t i = 0; i < n && sr.ok; i++) {
        auto id  = sr.arr<16>();
        auto lam = sr.u64();
        auto dev = sr.arr<8>();
        auto it  = have.find(id);
        if (it == have.end() || newer(lam, dev, it->second.lamport, it->second.dev))
            wl.push_back(id);
    }
    if (!sr.ok)
        return fail(Err::Proto);
    Writer want;
    want.u32(wire_count(wl.size()));
    for (auto& id : wl)
        want.raw(id);
    // 5. WANT exchange: tell the peer which records we lack
    auto pw = step(WANT, want.b, WANT);
    if (!pw)
        return fail(Err::Proto);
    Reader             wr{*pw};
    uint32_t           wn = wr.u32();
    std::vector<Bytes> out;
    for (uint32_t i = 0; i < wn && wr.ok; i++) {
        auto id = wr.arr<16>();
        if (auto r = db([&] { return v.st.get(id); }))
            out.push_back(encode(*r));
    }
    Writer rec;
    rec.u32(wire_count(out.size()));
    for (auto& o : out)
        rec.blob(o);
    // 6. RECORDS exchange: verify signature + decrypt (outside the lock) before storing
    auto pr = step(RECORDS, rec.b, RECORDS);
    if (!pr)
        return fail(Err::Proto);
    Reader    rr{*pr};
    uint32_t  rn = rr.u32();
    SyncStats st;
    st.sent = out.size();
    for (uint32_t i = 0; i < rn && rr.ok; i++) {
        auto b = rr.blob();
        auto r = decode(b);
        if (r && acceptable(*r, v.keys) && db([&] { return v.st.put_if_newer(*r); }))
            st.received++;
    }
    return st;
}
} // namespace raaz
