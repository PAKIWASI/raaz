#pragma once
// Little-endian binary serialization. Reader never reads past the end of its input:
// on a short buffer or an oversized length it sets ok = false and returns zeros,
// so callers check ok once after a group of reads.
#include "common.hpp"

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <span>
#include <string>
#include <string_view>

namespace raaz {

inline constexpr uint32_t kMaxBlob     = 1U << 24U; // 16 MiB: the largest length-prefixed field we accept
inline constexpr size_t   kU32Bytes    = 4;
inline constexpr size_t   kU64Bytes    = 8;
inline constexpr unsigned kBitsPerByte = 8;
inline constexpr unsigned kLowByteMask = 0xFFU;

struct Writer {
    Bytes b;

    void u8(uint8_t v) { b.push_back(v); }
    void u32(uint32_t v)
    {
        for (size_t i = 0; i < kU32Bytes; i++) {
            b.push_back(static_cast<uint8_t>(v >> (kBitsPerByte * i)));
        }
    }
    void u64(uint64_t v)
    {
        for (size_t i = 0; i < kU64Bytes; i++) {
            b.push_back(static_cast<uint8_t>(v >> (kBitsPerByte * i)));
        }
    }
    void raw(std::span<const uint8_t> s) { b.insert(b.end(), s.begin(), s.end()); }
    void blob(std::span<const uint8_t> s)
    {
        u32(wire_count(s.size()));
        raw(s);
    }
    void str(std::string_view s) { blob(bytes_of(s)); }
};

struct Reader {
    std::span<const uint8_t> s;
    size_t                   p  = 0;
    bool                     ok = true;

    auto need(size_t n) -> bool
    {
        if (p + n > s.size()) {
            ok = false;
        }
        return ok;
    }
    auto u8() -> uint8_t { return need(1) ? s[p++] : 0; }
    auto u32() -> uint32_t
    {
        if (!need(kU32Bytes)) {
            return 0;
        }
        uint32_t v = 0;
        for (size_t i = 0; i < kU32Bytes; i++) {
            v |= uint32_t{s[p++]} << (kBitsPerByte * i);
        }
        return v;
    }
    auto u64() -> uint64_t
    {
        if (!need(kU64Bytes)) {
            return 0;
        }
        uint64_t v = 0;
        for (size_t i = 0; i < kU64Bytes; i++) {
            v |= uint64_t{s[p++]} << (kBitsPerByte * i);
        }
        return v;
    }
    template <size_t N> auto arr() -> Arr<N>
    {
        Arr<N> a{};
        if (need(N)) {
            std::memcpy(a.data(), s.subspan(p, N).data(), N);
            p += N;
        }
        return a;
    }
    // The rest of the input, consumed.
    auto rest() -> Bytes
    {
        auto  part = s.subspan(p);
        Bytes r(part.begin(), part.end());
        p = s.size();
        return r;
    }
    auto blob() -> Bytes
    {
        uint32_t n = u32();
        if (n > kMaxBlob || !need(n)) {
            ok = false;
            return {};
        }
        auto  part = s.subspan(p, n);
        Bytes r(part.begin(), part.end());
        p += n;
        return r;
    }
    auto str() -> std::string
    {
        Bytes b = blob();
        return std::string(chars_of(b));
    }
};

// Byte string of one u32, and back (used for small metadata values).
inline auto u32_bytes(uint32_t v) -> Bytes
{
    Writer w;
    w.u32(v);
    return w.b;
}
inline auto u32_from(std::span<const uint8_t> b) -> uint32_t
{
    Reader r{.s = b};
    return r.u32();
}

} // namespace raaz
