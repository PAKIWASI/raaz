#pragma once
#include "common.hpp"
namespace raaz {
struct Writer {
  Bytes b;
  void u8(uint8_t v) { b.push_back(v); }
  void u32(uint32_t v) { for (int i = 0; i < 4; i++) b.push_back(v >> (8 * i)); }
  void u64(uint64_t v) { for (int i = 0; i < 8; i++) b.push_back(v >> (8 * i)); }
  void raw(std::span<const uint8_t> s) { b.insert(b.end(), s.begin(), s.end()); }
  void blob(std::span<const uint8_t> s) { u32(s.size()); raw(s); }
  void str(std::string_view s) { blob({(const uint8_t*)s.data(), s.size()}); }
};
struct Reader {
  std::span<const uint8_t> s; size_t p = 0; bool ok = true;
  bool need(size_t n) { if (p + n > s.size()) ok = false; return ok; }
  uint8_t u8() { return need(1) ? s[p++] : 0; }
  uint32_t u32() { uint32_t v = 0; if (!need(4)) return 0; for (int i = 0; i < 4; i++) v |= uint32_t(s[p++]) << (8 * i); return v; }
  uint64_t u64() { uint64_t v = 0; if (!need(8)) return 0; for (int i = 0; i < 8; i++) v |= uint64_t(s[p++]) << (8 * i); return v; }
  template <size_t N> Arr<N> arr() { Arr<N> a{}; if (need(N)) { memcpy(a.data(), &s[p], N); p += N; } return a; }
  Bytes blob() { uint32_t n = u32(); if (n > (1u << 24) || !need(n)) { ok = false; return {}; } Bytes r(s.begin() + p, s.begin() + p + n); p += n; return r; }
  std::string str() { auto b = blob(); return {b.begin(), b.end()}; }
};
}  // namespace raaz
