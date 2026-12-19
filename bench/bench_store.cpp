// SQLite store costs with a 1,000-entry vault.
#include "bench_helpers.hpp"
#include "ubench.h"

using namespace raaz;
using namespace raaz::bench;

constexpr int kEntries = 1000;
constexpr int kBatch   = 100; // operations under ~2 us are timed 100 at a time

// The merge path for a record that wins: one BEGIN IMMEDIATE ... COMMIT transaction.
UBENCH_EX(store, insert_one_new_record)
{
    TempDir dir;
    Vault   v     = new_vault(dir.file("v.db"));
    Entry   token = ci_token("github");
    UBENCH_DO_BENCHMARK()
    {
        bool stored = v.st.put_if_newer(seal(new_id(), 1, false, token, v.keys, v.dev));
        UBENCH_DO_NOTHING(&stored);
    }
}

// The cheap answer to "are we in sync?": a cached digest plus one PRAGMA data_version check.
UBENCH_EX(store, digest_when_cached_1000_entries_x100)
{
    TempDir dir;
    Vault   v = new_vault(dir.file("v.db"));
    fill(v, kEntries);
    (void)v.st.digest(); // warm the cache
    UBENCH_DO_BENCHMARK()
    {
        for (int i = 0; i < kBatch; i++) {
            Arr<32> d = v.st.digest();
            UBENCH_DO_NOTHING(d.data());
        }
    }
}

// What happens after a change: read every (id, lamport, dev) and hash them.
UBENCH_EX(store, summaries_and_hash_1000_entries)
{
    TempDir dir;
    Vault   v = new_vault(dir.file("v.db"));
    fill(v, kEntries);
    UBENCH_DO_BENCHMARK()
    {
        Arr<32>                  d{};
        crypto_generichash_state h;
        crypto_generichash_init(&h, nullptr, 0, d.size());
        for (const Summary& s : v.st.summaries()) {
            crypto_generichash_update(&h, s.id.data(), s.id.size());
        }
        crypto_generichash_final(&h, d.data(), d.size());
        UBENCH_DO_NOTHING(d.data());
    }
}

// The sender's side of a full pull (a CI runner cold start): read and decode every record.
UBENCH_EX(store, read_all_1000_records)
{
    TempDir dir;
    Vault   v = new_vault(dir.file("v.db"));
    fill(v, kEntries);
    UBENCH_DO_BENCHMARK()
    {
        auto all = v.st.all();
        UBENCH_DO_NOTHING(all.data());
    }
}
