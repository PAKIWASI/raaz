#pragma once
#include <sqlite3.h>
#include <optional>
#include <stdexcept>
#include <utility>
#include "record.hpp"
namespace raaz {
struct Summary { Arr<16> id; uint64_t lamport; Arr<8> dev; };

// One Store = one SQLite connection. Not thread-safe by itself: the daemon guards it with a mutex.
class Store {
  sqlite3* db_ = nullptr;
  std::optional<Arr<32>> digest_;   // cached; dropped on our own writes and when another connection commits
  int64_t data_version_ = -1;
  int64_t data_version() {
    sqlite3_stmt* s; sqlite3_prepare_v2(db_, "PRAGMA data_version", -1, &s, nullptr);
    int64_t v = sqlite3_step(s) == SQLITE_ROW ? sqlite3_column_int64(s, 0) : -1; sqlite3_finalize(s); return v;
  }
  void exec(const char* sql) { char* e = nullptr; if (sqlite3_exec(db_, sql, nullptr, nullptr, &e)) { std::string m = e ? e : "sqlite"; sqlite3_free(e); throw std::runtime_error(m); } }
  bool try_exec(const char* sql) { return sqlite3_exec(db_, sql, nullptr, nullptr, nullptr) == SQLITE_OK; }
 public:
  explicit Store(const std::string& path) {
    if (sqlite3_open(path.c_str(), &db_)) throw std::runtime_error("open db");
    sqlite3_busy_timeout(db_, 5000);
    exec("PRAGMA journal_mode=WAL;"
         "CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v BLOB);"
         "CREATE TABLE IF NOT EXISTS records(id BLOB PRIMARY KEY, lamport INTEGER, dev BLOB, deleted INTEGER, wire BLOB);");
  }
  ~Store() { if (db_) sqlite3_close(db_); }
  Store(const Store&) = delete;
  Store(Store&& o) noexcept : db_(std::exchange(o.db_, nullptr)), digest_(o.digest_), data_version_(o.data_version_) {}

  void set_meta(const std::string& k, std::span<const uint8_t> v) {
    sqlite3_stmt* s; sqlite3_prepare_v2(db_, "INSERT OR REPLACE INTO meta VALUES(?,?)", -1, &s, nullptr);
    sqlite3_bind_text(s, 1, k.c_str(), -1, SQLITE_TRANSIENT); sqlite3_bind_blob(s, 2, v.data(), v.size(), SQLITE_TRANSIENT);
    sqlite3_step(s); sqlite3_finalize(s);
  }
  std::optional<Bytes> meta(const std::string& k) {
    sqlite3_stmt* s; sqlite3_prepare_v2(db_, "SELECT v FROM meta WHERE k=?", -1, &s, nullptr);
    sqlite3_bind_text(s, 1, k.c_str(), -1, SQLITE_TRANSIENT);
    std::optional<Bytes> r;
    if (sqlite3_step(s) == SQLITE_ROW) { auto p = (const uint8_t*)sqlite3_column_blob(s, 0); r = Bytes(p, p + sqlite3_column_bytes(s, 0)); }
    sqlite3_finalize(s); return r;
  }
  // Sum of winning Lamport versions. Merging only ever replaces a record with a higher version or adds one,
  // so this never decreases: it is the BEP 44 sequence number of the vault head (phase 5).
  uint64_t lamport_sum() {
    sqlite3_stmt* s; sqlite3_prepare_v2(db_, "SELECT COALESCE(SUM(lamport),0) FROM records", -1, &s, nullptr);
    sqlite3_step(s); uint64_t v = sqlite3_column_int64(s, 0); sqlite3_finalize(s); return v;
  }
  uint64_t count() {
    sqlite3_stmt* s; sqlite3_prepare_v2(db_, "SELECT COUNT(*) FROM records", -1, &s, nullptr);
    sqlite3_step(s); uint64_t v = sqlite3_column_int64(s, 0); sqlite3_finalize(s); return v;
  }
  uint64_t max_lamport() {
    sqlite3_stmt* s; sqlite3_prepare_v2(db_, "SELECT COALESCE(MAX(lamport),0) FROM records", -1, &s, nullptr);
    sqlite3_step(s); uint64_t v = sqlite3_column_int64(s, 0); sqlite3_finalize(s); return v;
  }
  std::optional<Summary> summary_of(const Arr<16>& id) {
    sqlite3_stmt* s; sqlite3_prepare_v2(db_, "SELECT lamport,dev FROM records WHERE id=?", -1, &s, nullptr);
    sqlite3_bind_blob(s, 1, id.data(), 16, SQLITE_TRANSIENT);
    std::optional<Summary> r;
    if (sqlite3_step(s) == SQLITE_ROW) { Summary x{id, (uint64_t)sqlite3_column_int64(s, 0), {}}; memcpy(x.dev.data(), sqlite3_column_blob(s, 1), 8); r = x; }
    sqlite3_finalize(s); return r;
  }
  // Merge rule: keep the record with the higher (lamport, dev). Returns true if stored.
  // BEGIN IMMEDIATE makes check-then-write atomic across processes (CLI and daemon share the file).
  bool put_if_newer(const Record& r) {
    if (!try_exec("BEGIN IMMEDIATE")) return false;  // busy past timeout: the next sync round retries
    bool stored = false;
    auto cur = summary_of(r.id);
    if (!cur || newer(r.lamport, r.dev(), cur->lamport, cur->dev)) {
      auto w = encode(r); auto d = r.dev();
      sqlite3_stmt* s; sqlite3_prepare_v2(db_, "INSERT OR REPLACE INTO records VALUES(?,?,?,?,?)", -1, &s, nullptr);
      sqlite3_bind_blob(s, 1, r.id.data(), 16, SQLITE_TRANSIENT); sqlite3_bind_int64(s, 2, r.lamport);
      sqlite3_bind_blob(s, 3, d.data(), 8, SQLITE_TRANSIENT); sqlite3_bind_int(s, 4, r.deleted);
      sqlite3_bind_blob(s, 5, w.data(), w.size(), SQLITE_TRANSIENT);
      stored = sqlite3_step(s) == SQLITE_DONE; sqlite3_finalize(s);
    }
    if (!try_exec("COMMIT")) { try_exec("ROLLBACK"); digest_.reset(); return false; }
    if (stored) digest_.reset();
    return stored;
  }
  std::vector<Summary> summaries() {
    sqlite3_stmt* s; sqlite3_prepare_v2(db_, "SELECT id,lamport,dev FROM records ORDER BY id", -1, &s, nullptr);
    std::vector<Summary> v;
    while (sqlite3_step(s) == SQLITE_ROW) { Summary x{}; memcpy(x.id.data(), sqlite3_column_blob(s, 0), 16); x.lamport = sqlite3_column_int64(s, 1); memcpy(x.dev.data(), sqlite3_column_blob(s, 2), 8); v.push_back(x); }
    sqlite3_finalize(s); return v;
  }
  // BLAKE2b over the sorted (id, lamport, dev) list. Equal digests mean equal winning records,
  // so two nodes with the same digest have nothing to exchange.
  Arr<32> digest() {
    if (auto dv = data_version(); dv != data_version_) { data_version_ = dv; digest_.reset(); }
    if (digest_) return *digest_;
    crypto_generichash_state h; crypto_generichash_init(&h, nullptr, 0, 32);
    for (auto& x : summaries()) {
      Writer w; w.raw(x.id); w.u64(x.lamport); w.raw(x.dev);
      crypto_generichash_update(&h, w.b.data(), w.b.size());
    }
    Arr<32> d; crypto_generichash_final(&h, d.data(), 32); digest_ = d; return d;
  }
  std::vector<Record> all() {
    sqlite3_stmt* s; sqlite3_prepare_v2(db_, "SELECT wire FROM records", -1, &s, nullptr);
    std::vector<Record> v;
    while (sqlite3_step(s) == SQLITE_ROW) { auto p = (const uint8_t*)sqlite3_column_blob(s, 0); if (auto r = decode({p, (size_t)sqlite3_column_bytes(s, 0)})) v.push_back(*r); }
    sqlite3_finalize(s); return v;
  }
  std::optional<Record> get(const Arr<16>& id) {
    sqlite3_stmt* s; sqlite3_prepare_v2(db_, "SELECT wire FROM records WHERE id=?", -1, &s, nullptr);
    sqlite3_bind_blob(s, 1, id.data(), 16, SQLITE_TRANSIENT);
    std::optional<Record> r;
    if (sqlite3_step(s) == SQLITE_ROW) { auto p = (const uint8_t*)sqlite3_column_blob(s, 0); if (auto d = decode({p, (size_t)sqlite3_column_bytes(s, 0)})) r = *d; }
    sqlite3_finalize(s); return r;
  }
};
}  // namespace raaz
