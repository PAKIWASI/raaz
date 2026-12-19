// Phase 5 transport: BEP 44 heads in the DHT plus snapshot torrents (src/tor.hpp).
//
// The end-to-end test needs one IP address per node, because the DHT ignores loopback and nodes
// that share an IP keep changing their node ids. Without RAAZ_TEST_IPS it is skipped:
//
//   scripts/test-ips.sh add          # adds 192.0.2.11-13 to your default interface
//   RAAZ_TEST_IPS="192.0.2.11 192.0.2.12 192.0.2.13" ./build/raaz_tests --filter='torrent.*'
#include "helpers.hpp"
#include "tor.hpp"
#include "utest.h"
#include <cstdlib>
#include <sstream>

using namespace raaz;
using namespace raaz::test;

namespace {

// Three addresses from RAAZ_TEST_IPS, or nothing.
auto test_ips() -> std::optional<std::array<std::string, 3>>
{
    const char* env = std::getenv("RAAZ_TEST_IPS");
    if (env == nullptr) {
        return std::nullopt;
    }
    std::istringstream         in(env);
    std::array<std::string, 3> ips;
    for (std::string& ip : ips) {
        if (!(in >> ip)) {
            return std::nullopt;
        }
    }
    return ips;
}

// Options for a member of a 3-node private DHT: bind to its own IP, know the other two.
auto private_dht_member(const std::array<std::string, 3>& ips, int me, uint16_t base_port) -> TorrentOptions
{
    TorrentOptions o;
    o.port      = static_cast<uint16_t>(base_port + me);
    o.bind      = ips[static_cast<size_t>(me)];
    o.local_dht = true;
    for (int other = 0; other < 3; other++) {
        if (other != me) {
            o.bootstrap.push_back(ips[static_cast<size_t>(other)] + ":" + std::to_string(base_port + other));
        }
    }
    return o;
}

// Let libtorrent run for `ms` milliseconds while every node handles its alerts.
void pump(std::initializer_list<TorrentSync*> nodes, int ms)
{
    for (int elapsed = 0; elapsed < ms; elapsed += 100) {
        for (TorrentSync* n : nodes) {
            n->poll();
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }
}

} // namespace

UTEST(torrent, every_member_derives_the_same_head_key)
{
    TempDir    dir;
    Vault      laptop = new_vault(dir.file("laptop.db"));
    Vault      server = join_vault(laptop, dir.file("server.db"));
    std::mutex laptop_lock;
    std::mutex server_lock;

    TorrentOptions offline;
    offline.port      = 0; // any free port; this test never talks to the network
    offline.local_dht = true;
    offline.bootstrap = {};
    TorrentSync a(laptop, laptop_lock, nullptr, dir.file("laptop"), offline);
    TorrentSync b(server, server_lock, nullptr, dir.file("server"), offline);

    std::string laptop_key = a.head_key_hex();
    std::string server_key = b.head_key_hex();
    ASSERT_STREQ(laptop_key.c_str(), server_key.c_str());
}

UTEST(torrent, storage_nodes_cannot_use_the_torrent_transport)
{
    TempDir    dir;
    Vault      laptop = new_vault(dir.file("laptop.db"));
    Vault      anchor = new_anchor(laptop, dir.file("anchor.db"));
    std::mutex lock;

    bool refused = false;
    try {
        TorrentSync t(anchor, lock, nullptr, dir.file("anchor"), TorrentOptions{});
    } catch (const std::exception&) {
        refused = true;
    }

    ASSERT_TRUE(refused);
}

UTEST(torrent, three_members_sync_through_a_private_dht)
{
    auto ips = test_ips();
    if (!ips) {
        UTEST_SKIP("set RAAZ_TEST_IPS to three local addresses (see scripts/test-ips.sh)");
    }

    TempDir dir;
    Vault   a = new_vault(dir.file("a.db"));
    Vault   b = join_vault(a, dir.file("b.db"));
    Vault   c = join_vault(a, dir.file("c.db"));
    put_entry(a, new_id(), entry("github"));

    std::mutex  lock_a;
    std::mutex  lock_b;
    std::mutex  lock_c;
    Metrics     metrics_a;
    Metrics     metrics_b;
    Metrics     metrics_c;
    TorrentSync ta(a, lock_a, &metrics_a, dir.file("a"), private_dht_member(*ips, 0, 6891));
    TorrentSync tb(b, lock_b, &metrics_b, dir.file("b"), private_dht_member(*ips, 1, 6891));
    TorrentSync tc(c, lock_c, &metrics_c, dir.file("c"), private_dht_member(*ips, 2, 6891));

    // Form the DHT: each node keeps re-adding the other two until they answer.
    for (int i = 0; i < 8; i++) {
        ta.kick_local();
        tb.kick_local();
        tc.kick_local();
        pump({&ta, &tb, &tc}, 1000);
    }

    // Round 1: A publishes; B and C look up the head, download the snapshot and merge.
    ta.publish_if_changed();
    for (int i = 0; i < 60 && (b.st.count() < 1 || c.st.count() < 1); i++) {
        ta.publish_if_changed(); // re-puts the head if the last put reached no node
        tb.fetch_head();
        tc.fetch_head();
        pump({&ta, &tb, &tc}, 2000);
    }
    ASSERT_EQ(uint64_t{1}, b.st.count());
    ASSERT_EQ(uint64_t{1}, c.st.count());

    // Round 2: A changes state, so the head moves to a higher sequence number; C picks it up.
    put_entry(a, new_id(), entry("mail"));
    for (int i = 0; i < 60 && c.st.count() < 2; i++) {
        ta.publish_if_changed();
        tc.fetch_head();
        pump({&ta, &tb, &tc}, 2000);
    }
    ASSERT_EQ(uint64_t{2}, c.st.count());
    ASSERT_TRUE(c.st.digest() == a.st.digest());
    ASSERT_EQ(uint64_t{2}, metrics_a.snapshots_published.load());
}
