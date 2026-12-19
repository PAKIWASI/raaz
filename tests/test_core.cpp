#undef NDEBUG  // tests must assert in every build type
#include <cassert>
#include <cstdio>
#include <thread>
#include "../src/sync.hpp"
using namespace raaz;

static Vault mk(const char* p, const Bytes* inv, const char* pw = "pw") { std::remove(p); return create_vault(p, pw, inv, true).value(); }
static Store fresh(const char* p) { std::remove(p); return Store(p); }
static Bytes invite(Vault& v) { return member_invite(v); }
static VaultKeys random_keys(uint32_t epoch) { Arr<32> k; randombytes_buf(k.data(), 32); return member_keys(k, epoch); }

int main() {
  if (sodium_init() < 0) return 1;
  auto a = mk("/tmp/ta.db", nullptr);
  auto inv = invite(a);
  auto b = mk("/tmp/tb.db", &inv);

  // 1. seal/open round trip, and padding hides length
  auto id = new_id(); auto r1 = seal(id, 1, false, {"t", "u", "p", "", ""}, a.keys, a.dev);
  auto r2 = seal(id, 1, false, {"t", "u", "longer-password-1234", "", ""}, a.keys, a.dev);
  assert(open(r1, a.keys)->pass == "p"); assert(r1.ct.size() == r2.ct.size());

  // 2. wrong key and tampering are rejected
  auto wrong = random_keys(1); assert(!open(r1, wrong));
  auto t = r1; t.ct[0] ^= 1; assert(!open(t, a.keys));
  auto t2 = r1; t2.lamport = 99; assert(!open(t2, a.keys));  // header is authenticated

  // 3. merge is order-independent (convergence)
  auto x = seal(id, 5, false, {"x", "", "", "", ""}, a.keys, a.dev), y = seal(id, 5, false, {"y", "", "", "", ""}, b.keys, b.dev);
  auto u = fresh("/tmp/u1.db"), w = fresh("/tmp/u2.db");
  u.put_if_newer(x); u.put_if_newer(y); w.put_if_newer(y); w.put_if_newer(x);
  assert(encode(*u.get(id)) == encode(*w.get(id)));

  // 4. tombstone with higher lamport beats the live record; stale update is ignored
  auto del = seal(id, 6, true, {}, a.keys, a.dev); u.put_if_newer(del); assert(u.get(id)->deleted);
  assert(!u.put_if_newer(x));

  // 5. two vaults converge over a socketpair (sync protocol, both directions)
  put_entry(a, new_id(), {"github", "alice", "pw1", "", ""});
  put_entry(b, new_id(), {"mail", "bob", "pw2", "", ""});
  {
    int fds[2]; socketpair(AF_UNIX, SOCK_STREAM, 0, fds);
    std::mutex ma, mb; Result<SyncStats> ra;
    std::jthread th([&] { ra = run_session(fds[0], a, true, ma); });
    auto rb = run_session(fds[1], b, false, mb);
    th.join(); close(fds[0]); close(fds[1]);
    assert(ra && rb && ra->received == 1 && rb->received == 1);
    auto sa = a.st.summaries(), sb = b.st.summaries();
    assert(sa.size() == 2 && sb.size() == 2);
  }

  // 6a. joining with the wrong password fails at join time
  { std::remove("/tmp/tw.db"); auto bad = create_vault("/tmp/tw.db", "not-the-password", &inv, true); assert(!bad && bad.error() == Err::BadPassword); }
  // 6b. a node with the right tag but different vault keys fails the proof and receives nothing
  {
    auto c = mk("/tmp/tc.db", &inv); c.keys = random_keys(1);
    int fds[2]; socketpair(AF_UNIX, SOCK_STREAM, 0, fds);
    std::mutex ma, mc; Result<SyncStats> ra;
    std::jthread th([&] { ra = run_session(fds[0], a, true, ma); });
    auto rc = run_session(fds[1], c, false, mc);
    shutdown(fds[1], SHUT_RDWR); th.join(); close(fds[0]); close(fds[1]);
    assert(!rc && rc.error() == Err::BadPassword);
    assert(!ra && ra.error() == Err::BadPassword);
    assert(c.st.summaries().empty());
  }

  // 7. reflection attack: attacker uses victim-as-initiator as a MAC oracle for victim-as-responder.
  //    With the old proof (MAC of the peer nonce only) this passed. It must fail now.
  {
    auto tag = b.tag(); std::mutex mb;
    int s1[2], s2[2]; socketpair(AF_UNIX, SOCK_STREAM, 0, s1); socketpair(AF_UNIX, SOCK_STREAM, 0, s2);
    Result<SyncStats> victim_resp, victim_init;
    std::jthread t1([&] { victim_resp = run_session(s1[1], b, false, mb); });
    Arr<24> nx; randombytes_buf(nx.data(), 24);
    Writer h1; h1.raw(tag); h1.u8(1); h1.raw(nx); send_msg(s1[0], HELLO, h1.b);
    auto bh = recv_msg(s1[0], HELLO); assert(bh);
    Reader br{*bh}; br.arr<8>(); br.u8(); auto nb = br.arr<24>();               // victim's responder nonce
    std::jthread t2([&] { victim_init = run_session(s2[0], b, true, mb); });
    auto ih = recv_msg(s2[1], HELLO); assert(ih);                        // victim as initiator
    Writer h2; h2.raw(tag); h2.u8(1); h2.raw(nb); send_msg(s2[1], HELLO, h2.b);    // echo nb as our nonce
    auto oracle = recv_msg(s2[1], PROOF); assert(oracle && oracle->size() == 32);
    send_msg(s1[0], PROOF, *oracle);                                     // replay into session 1
    t1.join();
    assert(!victim_resp && victim_resp.error() == Err::BadPassword);
    shutdown(s2[1], SHUT_RDWR); t2.join();
    for (int f : {s1[0], s1[1], s2[0], s2[1]}) close(f);
  }
  // 8. digest short-circuit: a and b are in sync after test 5, so the next session is idle
  {
    int fds[2]; socketpair(AF_UNIX, SOCK_STREAM, 0, fds);
    std::mutex ma, mb; Result<SyncStats> ra;
    std::jthread th([&] { ra = run_session(fds[0], a, true, ma); });
    auto rb = run_session(fds[1], b, false, mb);
    th.join(); close(fds[0]); close(fds[1]);
    assert(ra && rb && ra->idle && rb->idle && ra->received == 0);
    assert(a.st.digest() == b.st.digest());
  }
  // 9. certificates: a record signed by a key the vault never certified is rejected, even if well formed
  {
    auto rogue = new_device_key(); auto rec = seal(new_id(), 1, false, {"x", "", "", "", ""}, a.keys, rogue);
    assert(open(rec, a.keys));                       // properly certified by a member: fine
    rec.cert = make_cert(rogue.pk, random_keys(1));  // certified by some other vault
    assert(!open(rec, a.keys) && !verify_record(rec, a.keys));
    auto r2 = seal(new_id(), 1, false, {"x", "", "", "", ""}, a.keys, a.dev); r2.epoch = 2;
    assert(!verify_record(r2, a.keys));              // wrong epoch
  }
  // 10. storage role: anchor stores ciphertext it cannot read, relays it to a fresh member, rejects forgeries
  {
    auto sinv = storage_invite(a);
    std::remove("/tmp/tanchor.db"); auto anc = create_storage("/tmp/tanchor.db", sinv).value();
    auto sess = [](Vault& x, Vault& y) {
      int fds[2]; socketpair(AF_UNIX, SOCK_STREAM, 0, fds); std::mutex mx, my; Result<SyncStats> rx;
      std::jthread th([&] { rx = run_session(fds[0], x, true, mx); });
      auto ry = run_session(fds[1], y, false, my); shutdown(fds[1], SHUT_RDWR); th.join(); close(fds[0]); close(fds[1]);
      return std::pair{rx, ry};
    };
    auto [m1, a1] = sess(a, anc);                       // member -> anchor
    assert(m1 && a1 && a1->received == a.st.summaries().size());
    for (auto& r : anc.st.all()) assert(!open(r, anc.keys) && verify_record(r, anc.keys));   // stored, unreadable
    auto fresh = mk("/tmp/tfresh.db", &inv);            // new member that has only ever met the anchor
    auto [f1, a2] = sess(fresh, anc);
    assert(f1 && a2 && f1->received == a.st.summaries().size() && fresh.st.digest() == a.st.digest());
    // anchor cannot author: it holds no enc/sign key
    bool threw = false; try { put_entry(anc, new_id(), {"x", "", "", "", ""}); } catch (...) { threw = true; } assert(threw);
    // a store-key holder that claims the member role fails the proof against a member
    Vault liar = unlock_storage("/tmp/tanchor.db").value(); liar.role = Role::Member;
    auto [l1, mm] = sess(liar, a); assert(!l1 && !mm && mm.error() == Err::BadPassword);
    // an uncertified record pushed by a rogue storage peer is rejected by the anchor
    auto rogue = new_device_key(); auto bad = seal(new_id(), 999, false, {"evil", "", "", "", ""}, random_keys(1), rogue);
    bad.epoch = anc.keys.epoch; assert(!acceptable(bad, anc.keys));
  }
  // 11. digest cache sees writes made through another connection (the CLI writing while the daemon runs)
  {
    auto d0 = a.st.digest();
    { auto other = unlock_vault("/tmp/ta.db", "pw", true).value(); put_entry(other, new_id(), {"cli", "", "", "", ""}); }
    assert(a.st.digest() != d0);
  }
  std::puts("all core tests passed");
}
