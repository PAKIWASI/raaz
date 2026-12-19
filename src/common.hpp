#pragma once
#include <array>
#include <cstdint>
#include <cstring>
#include <expected>
#include <iostream>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace raaz {

using Bytes                   = std::vector<uint8_t>;
template <size_t N> using Arr = std::array<uint8_t, N>;

// ---------------------------------------------------------------------------
// Sizes of everything with a fixed length, and names for the arrays that hold them
// ---------------------------------------------------------------------------

inline constexpr size_t kKeyBytes       = 32;  // symmetric keys, Ed25519 public keys, seeds
inline constexpr size_t kSecretKeyBytes = 64;  // Ed25519 secret keys (libsodium layout)
inline constexpr size_t kSignatureBytes = 64;  // Ed25519 signatures
inline constexpr size_t kMacBytes       = 32;  // crypto_auth (HMAC-SHA-512-256) tags
inline constexpr size_t kDigestBytes    = 32;  // BLAKE2b sync digest
inline constexpr size_t kNonceBytes     = 24;  // XChaCha20 nonces, handshake nonces
inline constexpr size_t kIdBytes        = 16;  // record ids and vault ids
inline constexpr size_t kSaltBytes      = 16;  // Argon2id salt
inline constexpr size_t kTagBytes       = 8;   // vault tag on the wire
inline constexpr size_t kDevIdBytes     = 8;   // device id: the first bytes of the device public key
inline constexpr size_t kNodeIdBytes    = 8;   // random per-daemon id in LAN beacons
inline constexpr size_t kInfohashBytes  = 20;  // BitTorrent v1 infohash (SHA-1)
inline constexpr size_t kPadBlock       = 256; // plaintexts are padded to a multiple of this

using Key       = Arr<kKeyBytes>;
using PublicKey = Arr<kKeyBytes>;
using SecretKey = Arr<kSecretKeyBytes>;
using Signature = Arr<kSignatureBytes>;
using Mac       = Arr<kMacBytes>;
using Digest    = Arr<kDigestBytes>;
using Nonce     = Arr<kNonceBytes>;
using Id        = Arr<kIdBytes>;
using Salt      = Arr<kSaltBytes>;
using Tag       = Arr<kTagBytes>;
using DevId     = Arr<kDevIdBytes>;
using NodeId    = Arr<kNodeIdBytes>;

enum class Err : uint8_t { BadPassword, Corrupt, BadSig, Io, Proto, NotFound };
template <class T> using Result = std::expected<T, Err>;

// ---------------------------------------------------------------------------
// Byte and text views. Reinterpreting char data as bytes (or back) happens only here.
// ---------------------------------------------------------------------------

// View text (or any char buffer) as bytes without copying.
inline auto bytes_of(std::string_view s) -> std::span<const uint8_t>
{
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast): char and uint8_t may alias by definition
    return {reinterpret_cast<const uint8_t*>(s.data()), s.size()};
}
inline auto chars_of(std::span<const uint8_t> b) -> std::string_view
{
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast): char and uint8_t may alias by definition
    return {reinterpret_cast<const char*>(b.data()), b.size()};
}
// Copy a byte view of exactly N bytes into an array (libtorrent keys and hashes are char arrays).
template <size_t N> auto to_arr(std::span<const uint8_t> b) -> Arr<N>
{
    Arr<N> a{};
    if (b.size() == N) {
        std::memcpy(a.data(), b.data(), N);
    }
    return a;
}

// Element counts on the wire are u32. Every container sent is bounded far below 2^32 by the
// protocol limits (64 MiB per message), so the narrowing is explicit and safe.
inline auto wire_count(size_t n) -> uint32_t
{
    return static_cast<uint32_t>(n);
}

// One diagnostic line on stderr.
inline void log_line(std::string_view line)
{
    std::cerr << line << '\n';
}

// ---------------------------------------------------------------------------
// Hex
// ---------------------------------------------------------------------------

inline auto hex(std::span<const uint8_t> b) -> std::string
{
    static constexpr std::string_view digits    = "0123456789abcdef";
    constexpr unsigned                nibble_lo = 0x0FU;
    constexpr unsigned                nibble_sh = 4U;
    std::string                       s;
    s.reserve(b.size() * 2);
    for (uint8_t c : b) {
        s += digits[c >> nibble_sh];
        s += digits[c & nibble_lo];
    }
    return s;
}

// Lenient by design: invites are length-checked by their callers after decoding.
inline auto unhex(std::string_view s) -> Bytes
{
    constexpr int      letter_base = 10;
    constexpr unsigned lower_case  = 0x20U;
    constexpr unsigned kNibbleMask = 0x0FU;
    constexpr unsigned nibble_sh   = 4U;
    auto               nibble      = [&](char c) -> uint8_t {
        auto u = static_cast<unsigned char>(c);
        int  v = c <= '9' ? c - '0' : static_cast<int>(u | lower_case) - 'a' + letter_base;
        return static_cast<uint8_t>(static_cast<unsigned>(v) & kNibbleMask);
    };
    Bytes b;
    b.reserve(s.size() / 2);
    for (size_t i = 0; i + 1 < s.size(); i += 2) {
        b.push_back(static_cast<uint8_t>(static_cast<unsigned>(nibble(s[i])) << nibble_sh | nibble(s[i + 1])));
    }
    return b;
}

} // namespace raaz
