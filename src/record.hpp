#pragma once

#include "common.hpp"
#include "crypto.hpp"
#include "wire.hpp"

#include <cstddef>
#include <cstdint>
#include <expected>
#include <sodium/crypto_aead_xchacha20poly1305.h>
#include <sodium/crypto_sign.h>
#include <sodium/randombytes.h>
#include <sodium/utils.h>
#include <span>
#include <string>

namespace raaz {
struct Entry {
    std::string title;
    std::string user;
    std::string pass;
    std::string url;
    std::string notes;
};

// Wire format v2:
//   id(16) lamport(8) deleted(1) epoch(4) author(32) cert(64) nonce(24) ct(blob) sig(64)
// cert = Ed25519 signature by the vault signing key over ("raaz-cert" || author || epoch).
// It lets a storage node, which cannot decrypt, check that the author is enrolled in this vault epoch.
struct Record {
    Id        id{};
    uint64_t  lamport = 0;
    bool      deleted = false;
    uint32_t  epoch   = 0;
    PublicKey author{};
    Signature cert{};
    Nonce     nonce{};
    Bytes     ct;
    Signature sig{};

    // Device id: the first bytes of the author key. Breaks ties between equal versions.
    [[nodiscard]] auto dev() const -> DevId
    {
        return to_arr<kDevIdBytes>(std::span<const uint8_t>(author).first(kDevIdBytes));
    }
};

// Total order used for last-writer-wins: (lamport, dev). Higher wins.
inline auto newer(uint64_t l1, const DevId& d1, uint64_t l2, const DevId& d2) -> bool
{
    return l1 != l2 ? l1 > l2 : d1 > d2;
}

// Associated data: the header fields AEAD authenticates without encrypting.
inline auto assoc(const Record& r) -> Bytes
{
    Writer w;
    w.raw(r.id);
    w.u64(r.lamport);
    w.u8(static_cast<uint8_t>(r.deleted));
    w.u32(r.epoch);
    return w.b;
}
inline auto encode(const Record& r) -> Bytes
{
    Writer w;
    w.raw(r.id);
    w.u64(r.lamport);
    w.u8(static_cast<uint8_t>(r.deleted));
    w.u32(r.epoch);
    w.raw(r.author);
    w.raw(r.cert);
    w.raw(r.nonce);
    w.blob(r.ct);
    w.raw(r.sig);
    return w.b;
}
inline auto decode(std::span<const uint8_t> b) -> Result<Record>
{
    Reader rd{.s = b};
    Record r;
    r.id      = rd.arr<kIdBytes>();
    r.lamport = rd.u64();
    r.deleted = rd.u8() != 0;
    r.epoch   = rd.u32();
    r.author  = rd.arr<kKeyBytes>();
    r.cert    = rd.arr<kSignatureBytes>();
    r.nonce   = rd.arr<kNonceBytes>();
    r.ct      = rd.blob();
    r.sig     = rd.arr<kSignatureBytes>();
    if (!rd.ok || rd.p != b.size()) {
        return std::unexpected(Err::Corrupt);
    }
    return r;
}
// What the author signs: the associated data, then nonce and ciphertext.
inline auto signed_bytes(const Record& r) -> Bytes
{
    Bytes m = assoc(r);
    m.insert(m.end(), r.nonce.begin(), r.nonce.end());
    m.insert(m.end(), r.ct.begin(), r.ct.end());
    return m;
}
inline auto cert_msg(const PublicKey& author, uint32_t epoch) -> Bytes
{
    Writer w;
    w.raw(bytes_of("raaz-cert"));
    w.raw(author);
    w.u32(epoch);
    return w.b;
}
inline auto make_cert(const PublicKey& author, const VaultKeys& k) -> Signature
{
    Signature c{};
    Bytes     m = cert_msg(author, k.epoch);
    crypto_sign_detached(c.data(), nullptr, m.data(), m.size(), k.sign_sk.data());
    return c;
}
inline auto pack(const Entry& e) -> Bytes
{
    Writer w;
    w.str(e.title);
    w.str(e.user);
    w.str(e.pass);
    w.str(e.url);
    w.str(e.notes);
    return w.b;
}
inline auto unpack(std::span<const uint8_t> b) -> Result<Entry>
{
    Reader rd{.s = b};
    Entry  e{.title = rd.str(), .user = rd.str(), .pass = rd.str(), .url = rd.str(), .notes = rd.str()};
    if (!rd.ok) {
        return std::unexpected(Err::Corrupt);
    }
    return e;
}

// Checks that need no decryption key: right epoch, author enrolled (cert), author signed it.
// This is the whole acceptance rule on a storage node.
inline auto verify_record(const Record& r, const VaultKeys& k) -> Result<void>
{
    if (r.epoch != k.epoch) {
        return std::unexpected(Err::BadSig);
    }
    Bytes cm = cert_msg(r.author, r.epoch);
    if (crypto_sign_verify_detached(r.cert.data(), cm.data(), cm.size(), k.sign_pk.data()) != 0) {
        return std::unexpected(Err::BadSig);
    }
    Bytes m = signed_bytes(r);
    if (crypto_sign_verify_detached(r.sig.data(), m.data(), m.size(), r.author.data()) != 0) {
        return std::unexpected(Err::BadSig);
    }
    if (r.ct.size() < crypto_aead_xchacha20poly1305_ietf_ABYTES) {
        return std::unexpected(Err::Corrupt);
    }
    return {};
}

inline auto seal(const Id& id, uint64_t lamport, bool deleted, const Entry& e, const VaultKeys& k, const DeviceKey& dk)
    -> Record
{
    Record r;
    r.id      = id;
    r.lamport = lamport;
    r.deleted = deleted;
    r.epoch   = k.epoch;
    r.author  = dk.pk;
    r.cert    = make_cert(dk.pk, k);

    // Pad the plaintext to a multiple of kPadBlock so entries of different lengths look the same.
    Bytes  pt     = pack(e);
    size_t padded = 0;
    size_t used   = pt.size();
    pt.resize(used + kPadBlock);
    sodium_pad(&padded, pt.data(), used, kPadBlock, pt.size());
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
inline auto open(const Record& r, const VaultKeys& k) -> Result<Entry>
{
    if (!k.member) {
        return std::unexpected(Err::BadPassword);
    }
    if (auto v = verify_record(r, k); !v) {
        return std::unexpected(v.error());
    }
    Bytes              ad = assoc(r);
    Bytes              pt(r.ct.size());
    unsigned long long plen = 0;
    if (crypto_aead_xchacha20poly1305_ietf_decrypt(pt.data(), &plen, nullptr, r.ct.data(), r.ct.size(), ad.data(),
                                                   ad.size(), r.nonce.data(), k.enc.data()) != 0) {
        return std::unexpected(Err::Corrupt);
    }
    size_t real = 0;
    if (sodium_unpad(&real, pt.data(), plen, kPadBlock) != 0) {
        return std::unexpected(Err::Corrupt);
    }
    return unpack(std::span<const uint8_t>(pt).first(real));
}
// Acceptance rule for records arriving from the network, per role.
inline auto acceptable(const Record& r, const VaultKeys& k) -> bool
{
    return k.member ? open(r, k).has_value() : verify_record(r, k).has_value();
}
} // namespace raaz
