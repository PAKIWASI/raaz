#pragma once
#include <array>
#include <cstdint>
#include <cstring>
#include <expected>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace raaz {

using Bytes                   = std::vector<uint8_t>;
template <size_t N> using Arr = std::array<uint8_t, N>;

enum class Err { BadPassword, Corrupt, BadSig, Io, Proto, NotFound };
template <class T> using Result = std::expected<T, Err>;

// Byte views of text, and text views of bytes. These are the only places the code
// reinterprets char data as uint8_t (or back), so every such cast is in one spot.
inline std::span<const uint8_t> bytes_of(std::string_view s)
{
    return {reinterpret_cast<const uint8_t*>(s.data()), s.size()};
}
inline std::string_view chars_of(std::span<const uint8_t> b)
{
    return {reinterpret_cast<const char*>(b.data()), b.size()};
}
// libtorrent stores keys and hashes as char arrays.
template <size_t N> std::span<const uint8_t, N> bytes_of(const std::array<char, N>& a)
{
    return std::span<const uint8_t, N>(reinterpret_cast<const uint8_t*>(a.data()), N);
}

// Element counts on the wire are u32. Every container sent is bounded far below 2^32 by the
// protocol limits (64 MiB per message), so the narrowing is explicit and safe.
inline uint32_t wire_count(size_t n)
{
    return static_cast<uint32_t>(n);
}

inline std::string hex(std::span<const uint8_t> b)
{
    static constexpr std::string_view digits = "0123456789abcdef";
    std::string                       s;
    s.reserve(b.size() * 2);
    for (uint8_t c : b) {
        s += digits[c >> 4];
        s += digits[c & 15];
    }
    return s;
}

// Lenient by design: invites are length-checked by their callers after decoding.
inline Bytes unhex(std::string_view s)
{
    auto nibble = [](char c) -> uint8_t {
        int v = c <= '9' ? c - '0' : (c | 32) - 'a' + 10;
        return static_cast<uint8_t>(v & 15);
    };
    Bytes b;
    b.reserve(s.size() / 2);
    for (size_t i = 0; i + 1 < s.size(); i += 2) {
        b.push_back(static_cast<uint8_t>(nibble(s[i]) << 4 | nibble(s[i + 1])));
    }
    return b;
}

} // namespace raaz
