#pragma once

#include "common.hpp"
#include "record.hpp"
#include "store.hpp"
#include "vault.hpp"
#include "wire.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <map>
#include <mutex>
#include <optional>
#include <sodium/crypto_auth.h>
#include <sodium/randombytes.h>
#include <sodium/utils.h>
#include <span>
#include <stdexcept>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>
#include <vector>

namespace raaz {
// POSIX socket calls take sockaddr*; this is the one place that cast happens.
template <class T> auto as_sockaddr(T* a) -> sockaddr*
{
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast): the sockets API is defined this way
    return reinterpret_cast<sockaddr*>(a);
}

// Two connected local stream sockets, closed on destruction. Used by tests and benchmarks.
class SocketPair {
    std::array<int, 2> fds_{-1, -1};

  public:
    SocketPair()
    {
        if (socketpair(AF_UNIX, SOCK_STREAM, 0, fds_.data()) != 0) {
            throw std::runtime_error("socketpair failed");
        }
    }
    ~SocketPair()
    {
        for (int fd : fds_) {
            if (fd >= 0) {
                close(fd);
            }
        }
    }
    SocketPair(const SocketPair&)                    = delete;
    auto operator=(const SocketPair&) -> SocketPair& = delete;
    SocketPair(SocketPair&&)                         = delete;
    auto operator=(SocketPair&&) -> SocketPair&      = delete;

    [[nodiscard]] auto first() const -> int { return fds_[0]; }
    [[nodiscard]] auto second() const -> int { return fds_[1]; }
};

enum Msg : uint8_t { HELLO = 1, PROOF, SUMMARY, WANT, RECORDS, DIGEST };

inline constexpr size_t   kFrameHeaderBytes = 1 + kU32Bytes; // type, then body length
inline constexpr uint32_t kMaxMessage       = 64U << 20U;    // 64 MiB

// Read or write the whole buffer, looping over short transfers. False on error, timeout or EOF.
inline auto read_full(int fd, std::span<uint8_t> buf) -> bool
{
    while (!buf.empty()) {
        ssize_t r = ::recv(fd, buf.data(), buf.size(), 0);
        if (r <= 0) {
            return false;
        }
        buf = buf.subspan(static_cast<size_t>(r));
    }
    return true;
}
inline auto write_full(int fd, std::span<const uint8_t> buf) -> bool
{
    while (!buf.empty()) {
        ssize_t r = ::send(fd, buf.data(), buf.size(), MSG_NOSIGNAL);
        if (r <= 0) {
            return false;
        }
        buf = buf.subspan(static_cast<size_t>(r));
    }
    return true;
}
inline auto send_msg(int fd, Msg t, const Bytes& body) -> bool
{
    Writer w;
    w.u8(t);
    w.u32(wire_count(body.size()));
    w.raw(body);
    return write_full(fd, w.b);
}
inline auto recv_msg(int fd, Msg expect) -> std::optional<Bytes>
{
    Arr<kFrameHeaderBytes> header{};
    if (!read_full(fd, header) || header[0] != expect) {
        return std::nullopt;
    }
    Reader   len{.s = std::span<const uint8_t>(header).subspan(1)};
    uint32_t n = len.u32();
    if (n > kMaxMessage) {
        return std::nullopt;
    }
    Bytes body(n);
    if (n != 0 && !read_full(fd, body)) {
        return std::nullopt;
    }
    return body;
}

// Proof binds the whole handshake: role label + vault tag + both nonces in a fixed order.
// The role label stops reflection; both nonces stop replaying a MAC from another session.
// Both claimed roles are inside the MAC too, so a peer cannot change its role after the fact.
inline auto proof_mac(uint8_t label, const Tag& tag, uint8_t role_init, uint8_t role_resp, const Nonce& n_init,
                      const Nonce& n_resp, const Key& key) -> Mac
{
    Writer w;
    w.u8(label);
    w.raw(tag);
    w.u8(role_init);
    w.u8(role_resp);
    w.raw(n_init);
    w.raw(n_resp);
    Mac m{};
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
inline auto run_session(int fd, Vault& v, bool initiator, std::mutex& dbm) -> Result<SyncStats>
{
    auto db = [&](auto f) {
        std::scoped_lock l(dbm);
        return f();
    };
    auto step = [&](Msg t, const Bytes& out, Msg expect) -> std::optional<Bytes> {
        if (initiator) {
            if (!send_msg(fd, t, out)) {
                return std::nullopt;
            }
            return recv_msg(fd, expect);
        }
        auto in = recv_msg(fd, expect);
        if (!in) {
            return std::nullopt;
        }
        if (!send_msg(fd, t, out)) {
            return std::nullopt;
        }
        return in;
    };
    auto       fail = [](Err e) -> std::unexpected<raaz::Err> { return std::unexpected(e); };
    const auto tag  = v.tag();
    // 1. HELLO: tag (which vault) + claimed role + fresh nonce
    const auto myrole = static_cast<uint8_t>(v.role);
    Nonce      mynonce{};
    randombytes_buf(mynonce.data(), mynonce.size());
    Writer h;
    h.raw(tag);
    h.u8(myrole);
    h.raw(mynonce);
    auto ph = step(HELLO, h.b, HELLO);
    if (!ph) {
        return fail(Err::Proto);
    }
    Reader  hr{.s = *ph};
    auto    ptag   = hr.arr<kTagBytes>();
    uint8_t prole  = hr.u8();
    auto    pnonce = hr.arr<kNonceBytes>();
    if (!hr.ok || ptag != tag ||
        (prole != static_cast<uint8_t>(Role::Member) && prole != static_cast<uint8_t>(Role::Storage))) {
        return fail(Err::Proto);
    }
    // Member <-> member sessions use the auth key. Any session with a storage node uses the store key,
    // which members can derive and storage nodes are given. A store-key holder claiming "member" fails here.
    const bool storage_session =
        myrole == static_cast<uint8_t>(Role::Storage) || prole == static_cast<uint8_t>(Role::Storage);
    const auto&   pkey      = storage_session ? v.keys.store : v.keys.auth;
    const uint8_t role_init = initiator ? myrole : prole;
    const uint8_t role_resp = initiator ? prole : myrole;
    // 2. PROOF: transcript-bound MAC under auth (member-member) or store (any storage node involved)
    const auto& n_init   = initiator ? mynonce : pnonce;
    const auto& n_resp   = initiator ? pnonce : mynonce;
    auto        mine_mac = proof_mac(initiator ? 'I' : 'R', tag, role_init, role_resp, n_init, n_resp, pkey);
    auto        want_mac = proof_mac(initiator ? 'R' : 'I', tag, role_init, role_resp, n_init, n_resp, pkey);
    auto        pp       = step(PROOF, Bytes(mine_mac.begin(), mine_mac.end()), PROOF);
    if (!pp || pp->size() != kMacBytes) {
        return fail(Err::Proto);
    }
    if (sodium_memcmp(pp->data(), want_mac.data(), kMacBytes) != 0) {
        return fail(Err::BadPassword);
    }
    // 3. DIGEST: if both stores hold the same winners, stop here (idle session is ~1 KB on the wire)
    auto dg = db([&] -> Digest { return v.st.digest(); });
    auto pd = step(DIGEST, Bytes(dg.begin(), dg.end()), DIGEST);
    if (!pd || pd->size() != kDigestBytes) {
        return fail(Err::Proto);
    }
    if (std::ranges::equal(*pd, dg)) {
        SyncStats st;
        st.idle = true;
        return st;
    }
    // 4. SUMMARY exchange (snapshot our summaries under one short lock)
    auto                  mine = db([&] -> std::vector<Summary> { return v.st.summaries(); });
    std::map<Id, Summary> have;
    Writer                sw;
    sw.u32(wire_count(mine.size()));
    for (auto& s : mine) {
        sw.raw(s.id);
        sw.u64(s.lamport);
        sw.raw(s.dev);
        have[s.id] = s;
    }
    auto ps = step(SUMMARY, sw.b, SUMMARY);
    if (!ps) {
        return fail(Err::Proto);
    }
    Reader          sr{.s = *ps};
    uint32_t        n = sr.u32();
    std::vector<Id> wl;
    for (uint32_t i = 0; i < n && sr.ok; i++) {
        auto id  = sr.arr<kIdBytes>();
        auto lam = sr.u64();
        auto dev = sr.arr<kDevIdBytes>();
        auto it  = have.find(id);
        if (it == have.end() || newer(lam, dev, it->second.lamport, it->second.dev)) {
            wl.push_back(id);
        }
    }
    if (!sr.ok) {
        return fail(Err::Proto);
    }
    Writer want;
    want.u32(wire_count(wl.size()));
    for (auto& id : wl) {
        want.raw(id);
    }
    // 5. WANT exchange: tell the peer which records we lack
    auto pw = step(WANT, want.b, WANT);
    if (!pw) {
        return fail(Err::Proto);
    }
    Reader             wr{.s = *pw};
    uint32_t           wn = wr.u32();
    std::vector<Bytes> out;
    for (uint32_t i = 0; i < wn && wr.ok; i++) {
        auto id = wr.arr<kIdBytes>();
        if (auto r = db([&] -> std::optional<Record> { return v.st.get(id); })) {
            out.push_back(encode(*r));
        }
    }
    Writer rec;
    rec.u32(wire_count(out.size()));
    for (auto& o : out) {
        rec.blob(o);
    }
    // 6. RECORDS exchange: verify signature + decrypt (outside the lock) before storing
    auto pr = step(RECORDS, rec.b, RECORDS);
    if (!pr) {
        return fail(Err::Proto);
    }
    Reader    rr{.s = *pr};
    uint32_t  rn = rr.u32();
    SyncStats st;
    st.sent = out.size();
    for (uint32_t i = 0; i < rn && rr.ok; i++) {
        auto b = rr.blob();
        auto r = decode(b);
        if (r && acceptable(*r, v.keys) && db([&] -> bool { return v.st.put_if_newer(*r); })) {
            st.received++;
        }
    }
    return st;
}
} // namespace raaz
