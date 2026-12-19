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
using Bytes = std::vector<uint8_t>;
template <size_t N> using Arr = std::array<uint8_t, N>;
enum class Err { BadPassword, Corrupt, BadSig, Io, Proto, NotFound };
template <class T> using Result = std::expected<T, Err>;

inline std::string hex(std::span<const uint8_t> b) {
  static const char* d = "0123456789abcdef";
  std::string s;
  for (auto c : b) { s += d[c >> 4]; s += d[c & 15]; }
  return s;
}
inline Bytes unhex(std::string_view s) {
  auto v = [](char c) { return c <= '9' ? c - '0' : (c | 32) - 'a' + 10; };
  Bytes b;
  for (size_t i = 0; i + 1 < s.size(); i += 2) b.push_back(v(s[i]) << 4 | v(s[i + 1]));
  return b;
}
}  // namespace raaz
