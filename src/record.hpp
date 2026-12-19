#pragma once
#include "crypto.hpp"
#include "wire.hpp"
namespace raaz {
struct Entry {
    std::string title, user, pass, url, notes;
};

// Wire format v2:
//   id(16) lamport(8) deleted(1) epoch(4) author(32) cert(64) nonce(24) ct(blob) sig(64)
// cert = Ed25519 signature by the vault signing key over ("raaz-cert" || author || epoch).
// It lets a storage node, which cannot decrypt, check that the author is enrolled in this vault epoch.
struct Record {
    Arr<16>  id{};
    uint64_t lamport = 0;
    bool     deleted = false;
    uint32_t epoch   = 0;
    Arr<32>  author{};
    Arr<64>  cert{};
    Arr<24>  nonce{};
    Bytes    ct;
    Arr<64>  sig{};
    Arr<8>   dev() const
    {
        Arr<8> d;
        memcpy(d.data(), author.data(), 8);
        return d;
    }
};
// Total order used for last-writer-wins: (lamport, dev). Higher wins.
inline bool newer(uint64_t l1, const Arr<8>& d1, uint64_t l2, const Arr<8>& d2)
{
    return l1 != l2 ? l1 > l2 : memcmp(d1.data(), d2.data(), 8) > 0;
}

inline Bytes assoc(const Record& r)
{
    Writer w;
    w.raw(r.id);
    w.u64(r.lamport);
    w.u8(r.deleted);
    w.u32(r.epoch);
    return w.b;
}
inline Bytes encode(const Record& r)
{
    Writer w;
    w.raw(r.id);
    w.u64(r.lamport);
    w.u8(r.deleted);
    w.u32(r.epoch);
    w.raw(r.author);
    w.raw(r.cert);
    w.raw(r.nonce);
    w.blob(r.ct);
    w.raw(r.sig);
    return w.b;
}
inline Result<Record> decode(std::span<const uint8_t> b)
{
    Reader rd{b};
    Record r;
    r.id      = rd.arr<16>();
    r.lamport = rd.u64();
    r.deleted = rd.u8();
    r.epoch   = rd.u32();
    r.author  = rd.arr<32>();
    r.cert    = rd.arr<64>();
    r.nonce   = rd.arr<24>();
    r.ct      = rd.blob();
    r.sig     = rd.arr<64>();
    if (!rd.ok || rd.p != b.size())
        return std::unexpected(Err::Corrupt);
    return r;
}
inline Bytes signed_bytes(const Record& r)
{
    Bytes m = assoc(r);
    m.insert(m.end(), r.nonce.begin(), r.nonce.end());
    m.insert(m.end(), r.ct.begin(), r.ct.end());
    return m;
}
inline Bytes cert_msg(const Arr<32>& author, uint32_t epoch)
{
    Writer w;
    w.raw(bytes_of("raaz-cert"));
    w.raw(author);
    w.u32(epoch);
    return w.b;
}
inline Arr<64> make_cert(const Arr<32>& author, const VaultKeys& k)
{
    Arr<64> c{};
    Bytes   m = cert_msg(author, k.epoch);
    crypto_sign_detached(c.data(), nullptr, m.data(), m.size(), k.sign_sk.data());
    return c;
}
inline Bytes pack(const Entry& e)
{
    Writer w;
    w.str(e.title);
    w.str(e.user);
    w.str(e.pass);
    w.str(e.url);
    w.str(e.notes);
    return w.b;
}
inline Result<Entry> unpack(std::span<const uint8_t> b)
{
    Reader rd{b};
    Entry  e{rd.str(), rd.str(), rd.str(), rd.str(), rd.str()};
    if (!rd.ok)
        return std::unexpected(Err::Corrupt);
    return e;
}

// Checks that need no decryption key: right epoch, author enrolled (cert), author signed it.
// This is the whole acceptance rule on a storage node.
inline Result<void> verify_record(const Record& r, const VaultKeys& k)
{
    if (r.epoch != k.epoch)
        return std::unexpected(Err::BadSig);
    Bytes cm = cert_msg(r.author, r.epoch);
    if (crypto_sign_verify_detached(r.cert.data(), cm.data(), cm.size(), k.sign_pk.data()))
        return std::unexpected(Err::BadSig);
    Bytes m = signed_bytes(r);
    if (crypto_sign_verify_detached(r.sig.data(), m.data(), m.size(), r.author.data()))
        return std::unexpected(Err::BadSig);
    if (r.ct.size() < crypto_aead_xchacha20poly1305_ietf_ABYTES)
        return std::unexpected(Err::Corrupt);
    return {};
}

inline Record seal(const Arr<16>& id, uint64_t lamport, bool deleted, const Entry& e, const VaultKeys& k,
                   const DeviceKey& dk)
{
    Record r;
    r.id          = id;
    r.lamport     = lamport;
    r.deleted     = deleted;
    r.epoch       = k.epoch;
    r.author      = dk.pk;
    r.cert        = make_cert(dk.pk, k);
    Bytes  pt     = pack(e);
    size_t padded = 0;
    pt.resize(pt.size() + 256);
    sodium_pad(&padded, pt.data(), pt.size() - 256, 256, pt.size());
    pt.resize(padded);
    randombytes_buf(r.nonce.data(), r.nonce.size());
    Bytes ad = assoc(r);
    r.ct.resize(pt.size() + crypto_aead_xchacha20poly1305_ietf_ABYTES);
    unsigned long long clen = 0;
    crypto_aead_xchacha20poly1305_ietf_encrypt(r.ct.data(), &clen, pt.data(), pt.size(), ad.data(), ad.size(), nullptr,
                                               r.nonce.data(), k.enc.data());
    r.ct.resize(clen);
    Bytes m = signed_bytes(r);
    crypto_sign_detached(r.sig.data(), nullptr, m.data(), m.size(), dk.sk.data());
    return r;
}
// Members: verify (enrolment + signature) and then decrypt.
inline Result<Entry> open(const Record& r, const VaultKeys& k)
{
    if (!k.member)
        return std::unexpected(Err::BadPassword);
    if (auto v = verify_record(r, k); !v)
        return std::unexpected(v.error());
    Bytes              ad   = assoc(r), pt(r.ct.size());
    unsigned long long plen = 0;
    if (crypto_aead_xchacha20poly1305_ietf_decrypt(pt.data(), &plen, nullptr, r.ct.data(), r.ct.size(), ad.data(),
                                                   ad.size(), r.nonce.data(), k.enc.data()))
        return std::unexpected(Err::Corrupt);
    size_t real = 0;
    if (sodium_unpad(&real, pt.data(), plen, 256))
        return std::unexpected(Err::Corrupt);
    return unpack({pt.data(), real});
}
// Acceptance rule for records arriving from the network, per role.
inline bool acceptable(const Record& r, const VaultKeys& k)
{
    return k.member ? open(r, k).has_value() : verify_record(r, k).has_value();
}
} // namespace raaz
