// The sync protocol between members (src/sync.hpp).
#include "common.hpp"
#include "helpers.hpp"
#include "record.hpp"
#include "sync.hpp"
#include "utest.h"
#include "vault.hpp"
#include "wire.hpp"
#include <cstddef>
#include <cstdint>
#include <expected>
#include <mutex>
#include <sodium/randombytes.h>
#include <sys/socket.h>
#include <thread>

using namespace raaz;
using namespace raaz::test;

UTEST(sync, two_members_exchange_what_each_is_missing)
{
    TempDir dir;
    Vault   laptop = new_vault(dir.file("laptop.db"));
    Vault   server = join_vault(laptop, dir.file("server.db"));
    put_entry(laptop, new_id(), entry("github"));
    put_entry(server, new_id(), entry("mail"));

    SessionOutcome s = sync_pair(laptop, server);

    ASSERT_TRUE(s.initiator.has_value());
    ASSERT_TRUE(s.responder.has_value());
    ASSERT_EQ(size_t{1}, s.initiator->received);
    ASSERT_EQ(size_t{1}, s.responder->received);
    ASSERT_EQ(size_t{2}, readable_entries(laptop));
    ASSERT_EQ(size_t{2}, readable_entries(server));
}

UTEST(sync, a_session_between_synced_members_is_idle_and_costs_224_bytes)
{
    TempDir dir;
    Vault   laptop = new_vault(dir.file("laptop.db"));
    Vault   server = join_vault(laptop, dir.file("server.db"));
    put_entry(laptop, new_id(), entry("github"));
    sync_pair(laptop, server); // now in sync

    SessionOutcome s = sync_pair(laptop, server);

    ASSERT_TRUE(s.initiator.has_value() && s.initiator->idle);
    ASSERT_TRUE(s.responder.has_value() && s.responder->idle);
    // HELLO (5+33) + PROOF (5+32) + DIGEST (5+32), each sent by both sides.
    ASSERT_EQ(size_t{224}, s.bytes);
}

UTEST(sync, a_delete_propagates)
{
    TempDir dir;
    Vault   laptop = new_vault(dir.file("laptop.db"));
    Vault   server = join_vault(laptop, dir.file("server.db"));
    Id      id     = new_id();
    put_entry(laptop, id, entry("github"));
    sync_pair(laptop, server);

    put_entry(laptop, id, Entry{}, /*deleted=*/true);
    sync_pair(laptop, server);

    auto tombstone = server.st.get(id);
    ASSERT_TRUE(tombstone.has_value());
    ASSERT_TRUE(tombstone->deleted);
    ASSERT_EQ(size_t{0}, readable_entries(server));
}

UTEST(sync, concurrent_edits_converge_to_one_winner)
{
    TempDir dir;
    Vault   laptop = new_vault(dir.file("laptop.db"));
    Vault   server = join_vault(laptop, dir.file("server.db"));
    Id      id     = new_id();
    put_entry(laptop, id, entry("original"));
    sync_pair(laptop, server);

    // Both edit the same entry while disconnected.
    put_entry(laptop, id, entry("laptop's edit"));
    put_entry(server, id, entry("server's edit"));
    sync_pair(laptop, server);

    ASSERT_TRUE(laptop.st.digest() == server.st.digest());
    auto on_laptop = laptop.st.get(id);
    auto on_server = server.st.get(id);
    ASSERT_TRUE(on_laptop.has_value() && on_server.has_value());
    auto laptop_sees = open(*on_laptop, laptop.keys);
    auto server_sees = open(*on_server, server.keys);
    ASSERT_TRUE(laptop_sees.has_value() && server_sees.has_value());
    ASSERT_STREQ(laptop_sees->title.c_str(), server_sees->title.c_str());
}

UTEST(sync, a_node_with_the_wrong_keys_fails_the_proof_and_receives_nothing)
{
    TempDir dir;
    Vault   laptop   = new_vault(dir.file("laptop.db"));
    Vault   impostor = join_vault(laptop, dir.file("impostor.db"));
    impostor.keys    = unrelated_keys(); // same vault tag, but not the vault's keys
    put_entry(laptop, new_id(), entry("github"));

    SessionOutcome s = sync_pair(laptop, impostor);

    ASSERT_FALSE(s.initiator.has_value());
    ASSERT_TRUE(s.initiator.error() == Err::BadPassword);
    ASSERT_FALSE(s.responder.has_value());
    ASSERT_EQ(uint64_t{0}, impostor.st.count());
}

// The attack the original protocol allowed: the attacker never knows the key, but gets the victim,
// acting as initiator in a second session, to compute the proof the victim expects in the first.
// The proof now binds the role label and both nonces, so the borrowed MAC does not fit.
UTEST(sync, a_reflected_proof_is_rejected)
{
    TempDir    dir;
    Vault      victim = new_vault(dir.file("victim.db"));
    Tag        tag    = victim.tag();
    std::mutex victim_lock;

    auto hello = [&](const Nonce& nonce) {
        Writer w;
        w.raw(tag);
        w.u8(static_cast<uint8_t>(Role::Member));
        w.raw(nonce);
        return w.b;
    };

    // Session 1: the attacker connects to the victim, who acts as responder.
    SocketPair        s1;
    Result<SyncStats> victim_as_responder = std::unexpected(Err::Proto);
    std::jthread      session1([&] { victim_as_responder = run_session(s1.second(), victim, false, victim_lock); });

    Nonce attacker_nonce{};
    randombytes_buf(attacker_nonce.data(), attacker_nonce.size());
    send_msg(s1.first(), Msg::HELLO, hello(attacker_nonce));
    auto victim_hello = recv_msg(s1.first(), Msg::HELLO);
    ASSERT_TRUE(victim_hello.has_value());
    Reader r{.s = *victim_hello};
    r.arr<kTagBytes>();                        // vault tag, unused here
    r.u8();                                    // role, unused here
    Nonce victim_nonce = r.arr<kNonceBytes>(); // the nonce the attacker must answer

    // Session 2: the victim connects to the attacker (as initiator). The attacker echoes the victim's
    // own nonce back, hoping the victim's proof here is the one needed in session 1.
    SocketPair        s2;
    Result<SyncStats> victim_as_initiator = std::unexpected(Err::Proto);
    std::jthread      session2([&] { victim_as_initiator = run_session(s2.first(), victim, true, victim_lock); });

    recv_msg(s2.second(), Msg::HELLO);
    send_msg(s2.second(), Msg::HELLO, hello(victim_nonce));
    auto borrowed_proof = recv_msg(s2.second(), Msg::PROOF);
    ASSERT_TRUE(borrowed_proof.has_value());

    // Replay it into session 1.
    send_msg(s1.first(), Msg::PROOF, *borrowed_proof);
    session1.join();

    ASSERT_FALSE(victim_as_responder.has_value());
    ASSERT_TRUE(victim_as_responder.error() == Err::BadPassword);

    shutdown(s2.second(), SHUT_RDWR);
    session2.join();
}

UTEST(sync, a_session_for_another_vault_stops_at_hello)
{
    TempDir dir;
    Vault   mine   = new_vault(dir.file("mine.db"));
    Vault   theirs = new_vault(dir.file("theirs.db"));

    SessionOutcome s = sync_pair(mine, theirs);

    ASSERT_FALSE(s.initiator.has_value());
    ASSERT_TRUE(s.initiator.error() == Err::Proto);
}
