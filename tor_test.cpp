// Phase 5 end-to-end on one machine: three members on a private 3-node DHT (no internet).
// A publishes a snapshot + BEP 44 head; B and C know nothing but the vault, look up the head, download, merge.
// Then A changes state, publishes again (higher seq), and C picks up the change.
#include "src/tor.hpp"
#include <ifaddrs.h>
#include <thread>
using namespace raaz;
// The DHT ignores loopback nodes, so a private test DHT must use a real interface address.
static std::string lan_ip() {
  ifaddrs* ifs; getifaddrs(&ifs); std::string ip = "127.0.0.1";
  for (auto* i = ifs; i; i = i->ifa_next)
    if (i->ifa_addr && i->ifa_addr->sa_family == AF_INET && !(i->ifa_flags & IFF_LOOPBACK)) {
      char b[INET_ADDRSTRLEN]; inet_ntop(AF_INET, &((sockaddr_in*)i->ifa_addr)->sin_addr, b, sizeof b); ip = b; break;
    }
  freeifaddrs(ifs); return ip;
}
static void pump(std::vector<TorrentSync*> v, int ms) {
  for (int t = 0; t < ms / 100; t++) { for (auto* s : v) s->poll(); std::this_thread::sleep_for(std::chrono::milliseconds(100)); }
}
int main(int argc, char** argv) {
  if (sodium_init() < 0) return 1;
  for (auto d : {"/tmp/ta", "/tmp/tb", "/tmp/tc"}) { fs::remove_all(d); fs::create_directories(d); }
  auto a = create_vault("/tmp/ta/v.db", "pw", nullptr, true).value(); auto inv = member_invite(a);
  auto b = create_vault("/tmp/tb/v.db", "pw", &inv, true).value();
  auto c = create_vault("/tmp/tc/v.db", "pw", &inv, true).value();
  put_entry(a, new_id(), {"github", "alice", "pw1", "", ""});
  std::mutex ma, mb, mc; Metrics xa, xb, xc;
  // Best: one IP per node (as on the real DHT), e.g. ./tor_test 192.0.2.11 192.0.2.12 192.0.2.13
  // Fallback: all three on one LAN IP, which works but is flaky because nodes on one IP keep changing node IDs.
  std::string ip[3]; for (int i = 0; i < 3; i++) ip[i] = argc == 4 ? argv[i + 1] : lan_ip();
  bool distinct = argc == 4; std::printf("private DHT on %s, %s, %s\n", ip[0].c_str(), ip[1].c_str(), ip[2].c_str());
  auto opt = [&](int me, uint16_t port, int o1, uint16_t p1, int o2, uint16_t p2) { TorrentOptions o; o.port = port; o.local_dht = true;
    if (distinct) o.bind = ip[me];
    o.bootstrap = {ip[o1] + ":" + std::to_string(p1), ip[o2] + ":" + std::to_string(p2)}; return o; };
  TorrentSync ta(a, ma, &xa, "/tmp/ta", opt(0, 6891, 1, 6892, 2, 6893)), tb(b, mb, &xb, "/tmp/tb", opt(1, 6892, 0, 6891, 2, 6893)),
              tc(c, mc, &xc, "/tmp/tc", opt(2, 6893, 0, 6891, 1, 6892));
  std::printf("same head key on all members: %s\n", ta.head_key_hex() == tc.head_key_hex() ? "yes" : "NO");
  for (int i = 0; i < 8; i++) { ta.kick_local(); tb.kick_local(); tc.kick_local(); pump({&ta, &tb, &tc}, 1000); }  // form the DHT
  ta.publish_if_changed(); pump({&ta, &tb, &tc}, 2000);
  for (int i = 0; i < 60 && (c.st.count() < 1 || b.st.count() < 1); i++) { ta.publish_if_changed(); tb.fetch_head(); tc.fetch_head(); pump({&ta, &tb, &tc}, 2000); }
  std::printf("round 1: B has %llu, C has %llu records (want 1, 1); heads seen by C: %llu\n",
              (unsigned long long)b.st.count(), (unsigned long long)c.st.count(), (unsigned long long)xc.heads_seen.load());
  put_entry(a, new_id(), {"mail", "bob", "pw2", "", ""});
  ta.publish_if_changed(); pump({&ta, &tb, &tc}, 2000);
  for (int i = 0; i < 60 && c.st.count() < 2; i++) { ta.publish_if_changed(); tc.fetch_head(); pump({&ta, &tb, &tc}, 2000); }
  std::printf("round 2: C has %llu records (want 2); A published %llu snapshots, seq now %lld\n",
              (unsigned long long)c.st.count(), (unsigned long long)xa.snapshots_published.load(), (long long)ta.published_seq);
  bool ok = b.st.count() == 1 && c.st.count() == 2 && c.st.digest() == a.st.digest();
  std::puts(ok ? "tor_test passed" : "tor_test FAILED");
  return ok ? 0 : 1;
}
