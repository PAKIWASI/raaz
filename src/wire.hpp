#pragma once
// Little-endian binary serialization. Reader never reads past the end of its input:
// on a short buffer or an oversized length it sets ok = false and returns zeros,
// so callers check ok once after a group of reads.
#include "common.hpp"

namespace raaz {

inline constexpr uint32_t kMaxBlob = 1u << 24; // 16 MiB: the largest length-prefixed field we accept

struct Writer {
    Bytes b;

    void u8(uint8_t v) { b.push_back(v); }
    void u32(uint32_t v)
    {
        for (int i = 0; i < 4; i++) {
            b.push_back(static_cast<uint8_t>(v >> (8 * i)));
        }
    }
    void u64(uint64_t v)
    {
        for (int i = 0; i < 8; i++) {
            b.push_back(static_cast<uint8_t>(v >> (8 * i)));
        }
    }
    void raw(std::span<const uint8_t> s) { b.insert(b.end(), s.begin(), s.end()); }
    void blob(std::span<const uint8_t> s)
    {
        u32(static_cast<uint32_t>(s.size()));
        raw(s);
    }
    void str(std::string_view s) { blob(bytes_of(s)); }
};

struct Reader {
    std::span<const uint8_t> s;
    size_t                   p  = 0;
    bool                     ok = true;

    bool need(size_t n)
    {
        if (p + n > s.size()) {
            ok = false;
        }
        return ok;
    }
    uint8_t  u8() { return need(1) ? s[p++] : 0; }
    uint32_t u32()
    {
        if (!need(4)) {
            return 0;
        }
        uint32_t v = 0;
        for (int i = 0; i < 4; i++) {
            v |= uint32_t{s[p++]} << (8 * i);
        }
        return v;
    }
    uint64_t u64()
    {
        if (!need(8)) {
            return 0;
        }
        uint64_t v = 0;
        for (int i = 0; i < 8; i++) {
            v |= uint64_t{s[p++]} << (8 * i);
        }
        return v;
    }
    template <size_t N> Arr<N> arr()
    {
        Arr<N> a{};
        if (need(N)) {
            memcpy(a.data(), &s[p], N);
            p += N;
        }
        return a;
    }
    Bytes blob()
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
    std::string str()
    {
        Bytes b = blob();
        return std::string(chars_of(b));
    }
};

} // namespace raaz
