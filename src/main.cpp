#include "net.hpp"
#include <csignal>
#include <filesystem>
#include <iostream>
#include <termios.h>
#ifdef RAAZ_TORRENT
#include "tor.hpp"
#endif
using namespace raaz;

static std::string read_password(const char* prompt)
{
    if (const char* e = getenv("RAAZ_PASSWORD"))
        return e; // for tests only
    std::cerr << prompt;
    termios o{}, n{};
    tcgetattr(0, &o);
    n = o;
    n.c_lflag &= ~static_cast<tcflag_t>(ECHO);
    tcsetattr(0, TCSANOW, &n);
    std::string s;
    std::getline(std::cin, s);
    tcsetattr(0, TCSANOW, &o);
    std::cerr << "\n";
    return s;
}
static bool fast()
{
    return getenv("RAAZ_FAST") != nullptr;
} // cheap Argon2 for tests
// Port numbers from the command line, checked to fit 1..65535.
static uint16_t parse_port(const std::string& s)
{
    int v = std::stoi(s);
    if (v < 1 || v > 65535)
        throw std::runtime_error("port out of range: " + s);
    return static_cast<uint16_t>(v);
}
static bool is_flag(const char* a)
{
    return !strcmp(a, "--no-beacon") || !strcmp(a, "--dht-local") || !strcmp(a, "--verbose");
} // options without a value
static std::string arg(int argc, char** argv, const char* k, std::string def = "")
{
    for (int i = 1; i + 1 < argc; i++)
        if (!strcmp(argv[i], k))
            return argv[i + 1];
    return def;
}
static std::vector<std::string> args(int argc, char** argv, const char* k)
{ // repeatable option
    std::vector<std::string> v;
    for (int i = 1; i + 1 < argc; i++)
        if (!strcmp(argv[i], k))
            v.push_back(argv[i + 1]);
    return v;
}
static bool flag(int argc, char** argv, const char* k)
{
    for (int i = 1; i < argc; i++)
        if (!strcmp(argv[i], k))
            return true;
    return false;
}
static std::string dbpath(int argc, char** argv)
{
    std::string d = arg(argc, argv, "--dir", std::string(getenv("HOME") ? getenv("HOME") : ".") + "/.raaz");
    std::filesystem::create_directories(d);
    return d + "/vault.db";
}
// Storage nodes have no password: their capability is the storage invite stored in their DB.
static Result<Vault> unlock(int argc, char** argv)
{
    auto path = dbpath(argc, argv);
    auto role = peek_role(path);
    if (!role)
        return std::unexpected(Err::NotFound);
    if (*role == Role::Storage)
        return unlock_storage(path);
    return unlock_vault(path, read_password("Password: "), fast());
}
static std::optional<Arr<16>> find_title(Vault& v, const std::string& title)
{
    for (auto& r : v.st.all())
        if (!r.deleted)
            if (auto e = open(r, v.keys); e && e->title == title)
                return r.id;
    return std::nullopt;
}

int main(int argc, char** argv)
{
    if (sodium_init() < 0)
        return 1;
    if (argc < 2) {
        std::cerr << "usage: raaz [--dir D] <command>\n"
                     "  member:  init | join <invite> | add <title> <user> <pass> [url] | get <title> | list | rm "
                     "<title> | storage-invite\n"
                     "  anchor:  anchor-init <storage-invite>\n"
                     "  both:    status | daemon [--port N] [--peer ip:port]... [--interval S] [--no-beacon]\n"
                     "           [--metrics-port N] [--metrics-addr IP]\n"
                     "           [--torrent-port N] [--torrent-bind IP] [--dht-bootstrap host:port]... "
                     "[--head-interval S] [--dht-local] [--verbose]\n";
        return 1;
    }
    // command = first non-option argument
    std::vector<std::string> pos;
    for (int i = 1; i < argc; i++) {
        if (!strncmp(argv[i], "--", 2)) {
            if (!is_flag(argv[i]))
                i++;
            continue;
        }
        pos.push_back(argv[i]);
    }
    if (pos.empty())
        return 1;
    const std::string& cmd = pos[0];
    try {
        if (cmd == "init" || cmd == "join") {
            Bytes inv;
            if (cmd == "join") {
                if (pos.size() < 2)
                    return 1;
                inv = unhex(pos[1]);
                if (inv.size() != kInviteLen) {
                    std::cerr << "bad invite\n";
                    return 1;
                }
            }
            auto path = dbpath(argc, argv);
            if (peek_role(path)) {
                std::cerr << "a vault already exists in this directory\n";
                return 1;
            }
            auto v = create_vault(path, read_password(cmd == "join" ? "Vault password: " : "New password: "),
                                  cmd == "join" ? &inv : nullptr, fast());
            if (!v) {
                std::filesystem::remove(path);
                std::cerr << (v.error() == Err::BadPassword ? "wrong password for this invite\n" : "bad invite\n");
                return 1;
            }
            std::cout << "vault ready. invite for other devices:\n" << hex(member_invite(*v)) << "\n";
            return 0;
        }
        if (cmd == "anchor-init") {
            if (pos.size() < 2)
                return 1;
            auto path = dbpath(argc, argv);
            if (peek_role(path)) {
                std::cerr << "a vault already exists in this directory\n";
                return 1;
            }
            auto v = create_storage(path, unhex(pos[1]));
            if (!v) {
                std::filesystem::remove(path);
                std::cerr << "bad storage invite\n";
                return 1;
            }
            std::cout << "storage node ready (holds ciphertext only). start it with: raaz daemon --no-beacon\n";
            return 0;
        }
        auto v = unlock(argc, argv);
        if (!v) {
            std::cerr << "cannot unlock (wrong password or no vault)\n";
            return 1;
        }
        bool member = v->role == Role::Member;
        if (!member && cmd != "daemon" && cmd != "status") {
            std::cerr << "this is a storage node: it holds ciphertext only and cannot read entries\n";
            return 1;
        }
        if (cmd == "status") {
            std::cout << "role:      " << (member ? "member" : "storage") << "\n"
                      << "vault tag: " << hex(v->tag()) << "\n"
                      << "epoch:     " << v->keys.epoch << "\n"
                      << "records:   " << v->st.summaries().size() << "\n"
                      << "lamport:   " << v->st.max_lamport() << "\n"
                      << "digest:    " << hex(v->st.digest()).substr(0, 16) << "\n";
        } else if (cmd == "storage-invite") {
            std::cerr << "This invite lets a machine store and serve this vault's ciphertext. It cannot decrypt.\n";
            std::cout << hex(storage_invite(*v)) << "\n";
        } else if (cmd == "add" && pos.size() >= 4) {
            put_entry(*v, new_id(), {pos[1], pos[2], pos[3], pos.size() > 4 ? pos[4] : "", ""});
            std::cout << "added\n";
        } else if (cmd == "get" && pos.size() >= 2) {
            auto id = find_title(*v, pos[1]);
            if (!id) {
                std::cerr << "not found\n";
                return 1;
            }
            auto e = open(*v->st.get(*id), v->keys);
            std::cout << e->user << "\n" << e->pass << "\n";
        } else if (cmd == "list") {
            for (auto& r : v->st.all())
                if (!r.deleted)
                    if (auto e = open(r, v->keys))
                        std::cout << e->title << "  (" << e->user << ")\n";
        } else if (cmd == "rm" && pos.size() >= 2) {
            auto id = find_title(*v, pos[1]);
            if (!id)
                return 1;
            put_entry(*v, *id, {}, true);
            std::cout << "removed\n";
        } else if (cmd == "daemon") {
            uint16_t   port = parse_port(arg(argc, argv, "--port", "7777"));
            Peers      peers;
            std::mutex dbm;
            ProofLog   plog;
            Metrics    met;
            int        lfd = tcp_listen(port);
            if (lfd < 0) {
                std::cerr << "port busy\n";
                return 1;
            }
            for (auto& p : args(argc, argv, "--peer")) {
                auto c = p.rfind(':');
                if (c == std::string::npos || c == 0) {
                    std::cerr << "--peer needs host:port\n";
                    return 1;
                }
                peers.add(p.substr(0, c), parse_port(p.substr(c + 1)));
            }
            int    interval = std::max(1, std::stoi(arg(argc, argv, "--interval", "5")));
            bool   beacon   = !flag(argc, argv, "--no-beacon");
            Arr<8> self;
            randombytes_buf(self.data(), 8); // node id for the beacon self-filter
            static std::atomic<bool> quit{false};
            signal(SIGINT, [](int) { quit = true; });
            signal(SIGTERM, [](int) { quit = true; });
            std::jthread b;
            if (beacon)
                b = std::jthread(beacon_loop, v->tag(), self, port, std::ref(peers));
            std::jthread a(accept_loop, lfd, std::ref(*v), std::ref(dbm), std::ref(plog), std::ref(met));
            std::jthread mt;
            if (auto mp = arg(argc, argv, "--metrics-port"); !mp.empty()) {
                int mfd = http_listen(arg(argc, argv, "--metrics-addr", "127.0.0.1"), parse_port(mp));
                if (mfd < 0) {
                    std::cerr << "metrics port busy or bad --metrics-addr\n";
                    return 1;
                }
                mt = std::jthread(
                    metrics_loop, mfd, std::ref(met), std::ref(*v), std::ref(dbm),
                    [&peers] { return peers.list().size(); }, std::max(60, interval * 6));
            }
#ifdef RAAZ_TORRENT
            std::unique_ptr<TorrentSync> ts;
            std::jthread                 tt;
            if (auto tp = arg(argc, argv, "--torrent-port"); !tp.empty()) {
                if (!member) {
                    std::cerr << "--torrent-port needs a member vault (storage nodes sync over TCP)\n";
                    return 1;
                }
                TorrentOptions o;
                o.port      = parse_port(tp);
                o.bind      = arg(argc, argv, "--torrent-bind");
                o.local_dht = flag(argc, argv, "--dht-local");
                o.verbose   = flag(argc, argv, "--verbose");
                if (auto bs = args(argc, argv, "--dht-bootstrap"); !bs.empty())
                    o.bootstrap = bs;
                auto snapdir = std::filesystem::path(dbpath(argc, argv)).parent_path();
                ts           = std::make_unique<TorrentSync>(*v, dbm, &met, snapdir, o);
                tt           = std::jthread(torrent_loop, std::ref(*ts),
                                            std::max(5, std::stoi(arg(argc, argv, "--head-interval", "30"))));
                std::cerr << "[torrent] port " << o.port << ", vault head key " << ts->head_key_hex().substr(0, 16)
                          << "...\n";
            }
#else
            if (!arg(argc, argv, "--torrent-port").empty()) {
                std::cerr << "built without libtorrent (RAAZ_TORRENT off)\n";
                return 1;
            }
#endif
            std::cerr << "[raaz] " << (member ? "member" : "storage") << " daemon on :" << port << ", sync every "
                      << interval << " s" << (beacon ? "" : ", no beacon") << "\n";
            while (!quit) {
                for (int t = 0; t < interval * 10 && !quit; t++)
                    std::this_thread::sleep_for(std::chrono::milliseconds(100));
                for (auto [ip, p] : peers.list()) {
                    int fd = tcp_connect(ip, p);
                    if (fd < 0)
                        continue;
                    auto r = run_session(fd, *v, true, dbm);
                    met.record(r); // locks internally, only around DB calls
                    if (r && r->received)
                        std::cerr << "[sync] +" << r->received << " records from " << ip << ":" << p << "\n";
                    if (!r && r.error() == Err::BadPassword)
                        plog.report(ip + ":" + std::to_string(p));
                    close(fd);
                }
            }

        } else {
            std::cerr << "unknown or incomplete command\n";
            return 1;
        }
    } catch (std::exception& e) {
        std::cerr << "error: " << e.what() << "\n";
        return 1;
    }
}
