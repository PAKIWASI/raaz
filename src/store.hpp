#pragma once
// SQLite storage: one `meta` key/value table and one `records` table holding the winning record per entry id.
// One Store = one SQLite connection. Not thread-safe by itself: the daemon guards it with a mutex.
#include "common.hpp"
#include "record.hpp"
#include "wire.hpp"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <sodium/crypto_generichash.h>
#include <span>
#include <sqlite3.h>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace raaz {

struct Summary {
    Id       id;
    uint64_t lamport;
    DevId    dev;
};

// RAII prepared statement with typed bind/column helpers. Columns and parameters are 0-based here.
class Stmt {
    sqlite3_stmt* s_ = nullptr;

  public:
    Stmt(sqlite3* db, const char* sql)
    {
        if (sqlite3_prepare_v2(db, sql, -1, &s_, nullptr) != SQLITE_OK) {
            throw std::runtime_error(std::string("sqlite prepare: ") + sqlite3_errmsg(db));
        }
    }
    ~Stmt() { sqlite3_finalize(s_); }
    Stmt(const Stmt&)                    = delete;
    auto operator=(const Stmt&) -> Stmt& = delete;
    Stmt(Stmt&&)                         = delete;
    auto operator=(Stmt&&) -> Stmt&      = delete;

    auto bind(int i, std::span<const uint8_t> v) -> Stmt&
    {
        sqlite3_bind_blob(s_, i + 1, v.data(), static_cast<int>(v.size()), SQLITE_TRANSIENT);
        return *this;
    }
    auto bind(int i, const std::string& v) -> Stmt&
    {
        sqlite3_bind_text(s_, i + 1, v.c_str(), -1, SQLITE_TRANSIENT);
        return *this;
    }
    auto bind(int i, uint64_t v) -> Stmt&
    {
        sqlite3_bind_int64(s_, i + 1, static_cast<sqlite3_int64>(v));
        return *this;
    }
    auto row() -> bool { return sqlite3_step(s_) == SQLITE_ROW; }
    auto done() -> bool { return sqlite3_step(s_) == SQLITE_DONE; }

    auto blob(int i) -> std::span<const uint8_t>
    {
        const auto* p = static_cast<const uint8_t*>(sqlite3_column_blob(s_, i));
        return {p, static_cast<size_t>(sqlite3_column_bytes(s_, i))};
    }
    auto                     u64(int i) -> uint64_t { return static_cast<uint64_t>(sqlite3_column_int64(s_, i)); }
    template <size_t N> auto arr(int i) -> Arr<N> { return to_arr<N>(blob(i)); }
};

// How long a writer waits for another connection's write lock (CLI and daemon share the file).
inline constexpr int kBusyTimeoutMs = 5000;

class Store {
    sqlite3*              db_ = nullptr;
    std::optional<Digest> digest_;            // cached; dropped on our own writes and when another connection commits
    int64_t               data_version_ = -1; // PRAGMA data_version when digest_ was computed

    auto data_version() -> int64_t
    {
        Stmt s(db_, "PRAGMA data_version");
        return s.row() ? static_cast<int64_t>(s.u64(0)) : -1;
    }
    void exec(const char* sql)
    {
        char* err = nullptr;
        if (sqlite3_exec(db_, sql, nullptr, nullptr, &err) != SQLITE_OK) {
            std::string msg = (err != nullptr) ? err : "sqlite error";
            sqlite3_free(err);
            throw std::runtime_error(msg);
        }
    }
    auto try_exec(const char* sql) -> bool { return sqlite3_exec(db_, sql, nullptr, nullptr, nullptr) == SQLITE_OK; }
    auto scalar(const char* sql) -> uint64_t
    {
        Stmt s(db_, sql);
        return s.row() ? s.u64(0) : 0;
    }

  public:
    explicit Store(const std::string& path)
    {
        if (sqlite3_open(path.c_str(), &db_) != SQLITE_OK) {
            throw std::runtime_error("cannot open database " + path);
        }
        sqlite3_busy_timeout(db_, kBusyTimeoutMs);
        exec("PRAGMA journal_mode=WAL;"
             "CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v BLOB);"
             "CREATE TABLE IF NOT EXISTS records(id BLOB PRIMARY KEY, lamport INTEGER, dev BLOB, deleted INTEGER, "
             "wire BLOB);");
    }
    ~Store()
    {
        if (db_ != nullptr) {
            sqlite3_close(db_);
        }
    }
    Store(const Store&)                    = delete;
    auto operator=(const Store&) -> Store& = delete;
    auto operator=(Store&&) -> Store&      = delete;
    Store(Store&& o) noexcept : db_(std::exchange(o.db_, nullptr)), digest_(o.digest_), data_version_(o.data_version_)
    {
    }

    void set_meta(const std::string& k, std::span<const uint8_t> v)
    {
        Stmt s(db_, "INSERT OR REPLACE INTO meta VALUES(?,?)");
        s.bind(0, k).bind(1, v).done();
    }
    auto meta(const std::string& k) -> std::optional<Bytes>
    {
        Stmt s(db_, "SELECT v FROM meta WHERE k=?");
        s.bind(0, k);
        if (!s.row()) {
            return std::nullopt;
        }
        auto b = s.blob(0);
        return Bytes(b.begin(), b.end());
    }

    // Sum of winning Lamport versions. Merging only ever replaces a record with a higher version or adds one,
    // so this never decreases: it is the BEP 44 sequence number of the vault head (phase 5).
    auto lamport_sum() -> uint64_t { return scalar("SELECT COALESCE(SUM(lamport),0) FROM records"); }
    auto count() -> uint64_t { return scalar("SELECT COUNT(*) FROM records"); }
    auto max_lamport() -> uint64_t { return scalar("SELECT COALESCE(MAX(lamport),0) FROM records"); }

    auto summary_of(const Id& id) -> std::optional<Summary>
    {
        Stmt s(db_, "SELECT lamport,dev FROM records WHERE id=?");
        s.bind(0, id);
        if (!s.row()) {
            return std::nullopt;
        }
        return Summary{.id = id, .lamport = s.u64(0), .dev = s.arr<kDevIdBytes>(1)};
    }

    // Merge rule: keep the record with the higher (lamport, dev). Returns true if stored.
    // BEGIN IMMEDIATE makes check-then-write atomic across processes (CLI and daemon share the file).
    auto put_if_newer(const Record& r) -> bool
    {
        if (!try_exec("BEGIN IMMEDIATE")) {
            return false; // busy past the timeout: the next sync round retries
        }
        bool stored = false;
        auto cur    = summary_of(r.id);
        if (!cur || newer(r.lamport, r.dev(), cur->lamport, cur->dev)) {
            Stmt s(db_, "INSERT OR REPLACE INTO records VALUES(?,?,?,?,?)");
            s.bind(0, r.id).bind(1, r.lamport).bind(2, r.dev()).bind(3, uint64_t{r.deleted}).bind(4, encode(r));
            stored = s.done();
        }
        if (!try_exec("COMMIT")) {
            try_exec("ROLLBACK");
            digest_.reset();
            return false;
        }
        if (stored) {
            digest_.reset();
        }
        return stored;
    }

    auto summaries() -> std::vector<Summary>
    {
        Stmt                 s(db_, "SELECT id,lamport,dev FROM records ORDER BY id");
        std::vector<Summary> v;
        while (s.row()) {
            v.push_back(Summary{.id = s.arr<kIdBytes>(0), .lamport = s.u64(1), .dev = s.arr<kDevIdBytes>(2)});
        }
        return v;
    }

    // BLAKE2b over the sorted (id, lamport, dev) list. Equal digests mean equal winning records,
    // so two nodes with the same digest have nothing to exchange.
    auto digest() -> Digest
    {
        if (int64_t dv = data_version(); dv != data_version_) {
            data_version_ = dv;
            digest_.reset();
        }
        if (digest_) {
            return *digest_;
        }
        crypto_generichash_state h;
        crypto_generichash_init(&h, nullptr, 0, kDigestBytes);
        for (const Summary& x : summaries()) {
            Writer w;
            w.raw(x.id);
            w.u64(x.lamport);
            w.raw(x.dev);
            crypto_generichash_update(&h, w.b.data(), w.b.size());
        }
        Digest d{};
        crypto_generichash_final(&h, d.data(), d.size());
        digest_ = d;
        return d;
    }

    auto all() -> std::vector<Record>
    {
        Stmt                s(db_, "SELECT wire FROM records");
        std::vector<Record> v;
        while (s.row()) {
            if (auto r = decode(s.blob(0))) {
                v.push_back(*r);
            }
        }
        return v;
    }
    auto get(const Id& id) -> std::optional<Record>
    {
        Stmt s(db_, "SELECT wire FROM records WHERE id=?");
        s.bind(0, id);
        if (!s.row()) {
            return std::nullopt;
        }
        if (auto r = decode(s.blob(0))) {
            return *r;
        }
        return std::nullopt;
    }
};

} // namespace raaz
