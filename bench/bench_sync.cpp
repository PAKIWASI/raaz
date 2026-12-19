// Whole sync sessions over a socket pair (no network latency), with a 1,000-entry vault.
#include "bench_helpers.hpp"
#include "ubench.h"

using namespace raaz;
using namespace raaz::bench;

constexpr int kEntries = 1000;

// The common case: two members already in sync. HELLO, PROOF, DIGEST, then stop.
UBENCH_EX(sync, idle_session_1000_entries)
{
    TempDir dir;
    Vault   laptop = new_vault(dir.file("laptop.db"));
    Vault   server = join_vault(laptop, dir.file("server.db"));
    fill(laptop, kEntries);
    sync_once(laptop, server);
    UBENCH_DO_BENCHMARK()
    {
        sync_once(laptop, server);
    }
}

// One entry changed: digests differ, so both sides exchange full summaries and one record.
UBENCH_EX(sync, one_change_1000_entries)
{
    TempDir dir;
    Vault   laptop = new_vault(dir.file("laptop.db"));
    Vault   server = join_vault(laptop, dir.file("server.db"));
    fill(laptop, kEntries);
    sync_once(laptop, server);
    Arr<16> id = new_id();
    int     n  = 0;
    UBENCH_DO_BENCHMARK()
    {
        put_entry(laptop, id, ci_token("edit-" + std::to_string(n++)));
        sync_once(laptop, server);
    }
}

// An anchor relaying one new record between two members.
UBENCH_EX(sync, member_to_anchor_to_member_one_change)
{
    TempDir dir;
    Vault   laptop = new_vault(dir.file("laptop.db"));
    Vault   server = join_vault(laptop, dir.file("server.db"));
    Vault   anchor = create_storage(dir.file("anchor.db"), storage_invite(laptop)).value();
    fill(laptop, 100);
    sync_once(laptop, anchor);
    sync_once(server, anchor);
    Arr<16> id = new_id();
    int     n  = 0;
    UBENCH_DO_BENCHMARK()
    {
        put_entry(laptop, id, ci_token("edit-" + std::to_string(n++)));
        sync_once(laptop, anchor);
        sync_once(server, anchor);
    }
}
