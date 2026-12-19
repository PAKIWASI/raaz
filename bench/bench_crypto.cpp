// Cryptographic costs per operation: unlocking a vault, sealing and opening records, proofs.
#include "bench_helpers.hpp"
#include "common.hpp"
#include "crypto.hpp"
#include "record.hpp"
#include "ubench.h"
#include "vault.hpp"

using namespace raaz;
using namespace raaz::bench;

// Operations under ~2 us are timed 100 at a time: a single run is too short to measure reliably.
constexpr int kBatch = 100;

// What every `raaz` command pays once: Argon2id with the production preset (256 MiB).
// Slow on purpose (about 0.4 s per run); filter it out with --filter=record.* etc. when iterating.
UBENCH_EX(unlock, argon2id_production_preset)
{
    Salt salt{};
    UBENCH_DO_BENCHMARK()
    {
        AccountKeys k = derive_account("correct horse battery staple", salt, /*fast=*/false);
        UBENCH_DO_NOTHING(k.wrap.data());
    }
}

UBENCH_EX(unlock, argon2id_test_preset)
{
    Salt salt{};
    UBENCH_DO_BENCHMARK()
    {
        AccountKeys k = derive_account("correct horse battery staple", salt, /*fast=*/true);
        UBENCH_DO_NOTHING(k.wrap.data());
    }
}

UBENCH_EX(record, seal_one_entry)
{
    TempDir dir;
    Vault   v     = new_vault(dir.file("v.db"));
    Entry   token = ci_token("github");
    UBENCH_DO_BENCHMARK()
    {
        Record r = seal(new_id(), 1, false, token, v.keys, v.dev);
        UBENCH_DO_NOTHING(r.ct.data());
    }
}

// What a member does with every record it receives: certificate, signature, decrypt.
UBENCH_EX(record, open_one_record)
{
    TempDir dir;
    Vault   v = new_vault(dir.file("v.db"));
    Record  r = seal(new_id(), 1, false, ci_token("github"), v.keys, v.dev);
    UBENCH_DO_BENCHMARK()
    {
        auto e = open(r, v.keys);
        UBENCH_DO_NOTHING(&e);
    }
}

// What an anchor does with every record it receives: certificate and signature, no decryption.
UBENCH_EX(record, verify_one_record_as_anchor)
{
    TempDir dir;
    Vault   v = new_vault(dir.file("v.db"));
    Record  r = seal(new_id(), 1, false, ci_token("github"), v.keys, v.dev);
    UBENCH_DO_BENCHMARK()
    {
        auto ok = verify_record(r, v.keys);
        UBENCH_DO_NOTHING(&ok);
    }
}

UBENCH_EX(record, encode_and_decode_x100)
{
    TempDir dir;
    Vault   v = new_vault(dir.file("v.db"));
    Record  r = seal(new_id(), 1, false, ci_token("github"), v.keys, v.dev);
    UBENCH_DO_BENCHMARK()
    {
        for (int i = 0; i < kBatch; i++) {
            auto back = decode(encode(r));
            UBENCH_DO_NOTHING(&back);
        }
    }
}

UBENCH_EX(handshake, proof_mac_x100)
{
    VaultKeys k = member_keys(Key{}, 1);
    Tag       tag{};
    Nonce     n_init{};
    Nonce     n_resp{};
    UBENCH_DO_BENCHMARK()
    {
        for (int i = 0; i < kBatch; i++) {
            Mac mac = proof_mac('I', tag, 1, 1, n_init, n_resp, k.auth);
            UBENCH_DO_NOTHING(mac.data());
        }
    }
}
