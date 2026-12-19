//
// raaz: command-line interface and sync daemon.
//
#include "common.hpp"
#include "metrics.hpp"
#include "net.hpp"
#include "record.hpp"
#include "sync.hpp"
#include "vault.hpp"
#include "web.hpp"
#include <algorithm>
#include <atomic>
#include <chrono>
#include <csignal>
#include <cstdint>
#include <cstdlib>
#include <exception>
#include <expected>
#include <filesystem>
#include <functional>
#include <iostream>
#include <limits>
#include <memory>
#include <mutex>
#include <optional>
#include <sodium/core.h>
#include <sodium/randombytes.h>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <termios.h>
#include <thread>
#include <unistd.h>
#include <vector>

#ifdef RAAZ_TORRENT
#include "tor.hpp"
#endif

using namespace raaz;

namespace {

constexpr uint16_t    kDefaultPort            = 7777;
constexpr int         kDefaultIntervalSeconds = 5;
constexpr int         kDefaultHeadInterval    = 30;
constexpr int         kMinHeadInterval        = 5;
constexpr int         kMinStaleSeconds        = 60; // /healthz: never call a node stale sooner than this
constexpr int         kStaleIntervals         = 6;  // ... or than this many sync intervals
constexpr size_t      kShownDigestChars       = 16;
constexpr auto        kSleepSlice             = std::chrono::milliseconds(100);
constexpr int         kSlicesPerSecond        = 10;
constexpr const char* kUsage =
    "usage: raaz [--dir D] <command>\n"
    "  member:  init | join <invite> | add <title> <user> <pass> [url] | get <title> | list | rm <title>\n"
    "           | storage-invite\n"
    "  anchor:  anchor-init <storage-invite>\n"
    "  both:    status | daemon [--port N] [--peer host:port]... [--interval S] [--no-beacon]\n"
    "           [--metrics-port N] [--metrics-addr IP] [--ui-port N]\n"
    "           [--torrent-port N] [--torrent-bind IP] [--dht-bootstrap host:port]... [--head-interval S]\n"
    "           [--dht-local] [--verbose]\n";

// Command line: positional words, options with a value (--port 7777), and flags (--no-beacon)

class CommandLine {
    std::vector<std::string> words_;      // everything after argv[0]
    std::vector<std::string> positional_; // words that are not options or option values

    static auto is_flag(std::string_view w) -> bool
    {
        return w == "--no-beacon" || w == "--dht-local" || w == "--verbose";
    }

  public:
    CommandLine(int argc, char** argv)
    {
        std::span<char*> raw(argv, static_cast<size_t>(argc));
        for (const char* w : raw.subspan(1)) {
            words_.emplace_back(w);
        }
        for (size_t i = 0; i < words_.size(); i++) {
            if (words_[i].starts_with("--")) {
                if (!is_flag(words_[i])) {
                    i++; // skip the option's value
                }
                continue;
            }
            positional_.push_back(words_[i]);
        }
    }

    [[nodiscard]] auto positional() const -> const std::vector<std::string>& { return positional_; }

    // Value of the first `name value` pair, or `fallback`.
    [[nodiscard]] auto option(std::string_view name, std::string fallback = "") const -> std::string
    {
        for (size_t i = 0; i + 1 < words_.size(); i++) {
            if (words_[i] == name) {
                return words_[i + 1];
            }
        }
        return fallback;
    }
    // Values of every `name value` pair (repeatable options such as --peer).
    [[nodiscard]] auto options(std::string_view name) const -> std::vector<std::string>
    {
        std::vector<std::string> values;
        for (size_t i = 0; i + 1 < words_.size(); i++) {
            if (words_[i] == name) {
                values.push_back(words_[i + 1]);
            }
        }
        return values;
    }
    [[nodiscard]] auto flag(std::string_view name) const -> bool
    {
        return std::ranges::find(words_, name) != words_.end();
    }
};

// Helpers

auto env(const char* name) -> std::optional<std::string>
{
    const char* value = std::getenv(name); // read before any thread starts
    if (value == nullptr) {
        return std::nullopt;
    }
    return std::string(value);
}

auto read_password(const char* prompt) -> std::string
{
    if (auto test_password = env("RAAZ_PASSWORD")) {
        return *test_password; // tests only
    }
    std::cerr << prompt;
    termios saved{};
    tcgetattr(STDIN_FILENO, &saved);
    termios silent = saved;
    silent.c_lflag &= ~static_cast<tcflag_t>(ECHO);
    tcsetattr(STDIN_FILENO, TCSANOW, &silent);
    std::string s;
    std::getline(std::cin, s);
    tcsetattr(STDIN_FILENO, TCSANOW, &saved);
    std::cerr << "\n";
    return s;
}

// Cheap Argon2 for tests (RAAZ_FAST=1). Vaults created this way must always be opened with it.
auto fast() -> bool
{
    return env("RAAZ_FAST").has_value();
}

// Port numbers from the command line, checked to fit 1..65535.
auto parse_port(const std::string& s) -> uint16_t
{
    int v = std::stoi(s);
    if (v < 1 || v > std::numeric_limits<uint16_t>::max()) {
        throw std::runtime_error("port out of range: " + s);
    }
    return static_cast<uint16_t>(v);
}

auto db_path(const CommandLine& cl) -> std::string
{
    std::string dir = cl.option("--dir", env("HOME").value_or(".") + "/.raaz");
    std::filesystem::create_directories(dir);
    return dir + "/vault.db";
}

// Storage nodes have no password: their capability is the storage invite stored in their DB.
auto unlock(const CommandLine& cl) -> Result<Vault>
{
    auto path = db_path(cl);
    auto role = peek_role(path);
    if (!role) {
        return std::unexpected(Err::NotFound);
    }
    if (*role == Role::Storage) {
        return unlock_storage(path);
    }
    return unlock_vault(path, read_password("Password: "), fast());
}

auto find_title(Vault& v, const std::string& title) -> std::optional<Id>
{
    for (const Record& r : v.st.all()) {
        if (r.deleted) {
            continue;
        }
        if (auto e = open(r, v.keys); e && e->title == title) {
            return r.id;
        }
    }
    return std::nullopt;
}

// Commands that create a database

auto cmd_init_or_join(const CommandLine& cl) -> int
{
    const auto& pos     = cl.positional();
    bool        joining = pos[0] == "join";
    Bytes       invite;
    if (joining) {
        if (pos.size() < 2) {
            std::cerr << kUsage;
            return 1;
        }
        invite = unhex(pos[1]);
        if (invite.size() != kInviteLen) {
            std::cerr << "bad invite\n";
            return 1;
        }
    }
    auto path = db_path(cl);
    if (peek_role(path)) {
        std::cerr << "a vault already exists in this directory\n";
        return 1;
    }
    auto v = create_vault(path, read_password(joining ? "Vault password: " : "New password: "),
                          joining ? &invite : nullptr, fast());
    if (!v) {
        std::filesystem::remove(path);
        std::cerr << (v.error() == Err::BadPassword ? "wrong password for this invite\n" : "bad invite\n");
        return 1;
    }
    std::cout << "vault ready. invite for other devices:\n" << hex(member_invite(*v)) << "\n";
    return 0;
}

auto cmd_anchor_init(const CommandLine& cl) -> int
{
    const auto& pos = cl.positional();
    if (pos.size() < 2) {
        std::cerr << kUsage;
        return 1;
    }
    auto path = db_path(cl);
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

// Commands on an unlocked vault

auto cmd_status(Vault& v) -> int
{
    std::cout << "role:      " << (v.role == Role::Member ? "member" : "storage") << "\n"
              << "vault tag: " << hex(v.tag()) << "\n"
              << "epoch:     " << v.keys.epoch << "\n"
              << "records:   " << v.st.count() << "\n"
              << "lamport:   " << v.st.max_lamport() << "\n"
              << "digest:    " << hex(v.st.digest()).substr(0, kShownDigestChars) << "\n";
    return 0;
}

auto cmd_add(Vault& v, const std::vector<std::string>& pos) -> int
{
    constexpr size_t kUrlArg = 4;
    put_entry(v, new_id(),
              {.title = pos[1],
               .user  = pos[2],
               .pass  = pos[3],
               .url   = pos.size() > kUrlArg ? pos[kUrlArg] : "",
               .notes = ""});
    std::cout << "added\n";
    return 0;
}

auto cmd_get(Vault& v, const std::string& title) -> int
{
    auto id = find_title(v, title);
    if (!id) {
        std::cerr << "not found\n";
        return 1;
    }
    auto record = v.st.get(*id);
    if (!record) {
        std::cerr << "not found\n";
        return 1;
    }
    auto entry = open(*record, v.keys);
    if (!entry) {
        std::cerr << "cannot read entry\n";
        return 1;
    }
    std::cout << entry->user << "\n" << entry->pass << "\n";
    return 0;
}

auto cmd_list(Vault& v) -> int
{
    for (const Record& r : v.st.all()) {
        if (r.deleted) {
            continue;
        }
        if (auto e = open(r, v.keys)) {
            std::cout << e->title << "  (" << e->user << ")\n";
        }
    }
    return 0;
}

auto cmd_rm(Vault& v, const std::string& title) -> int
{
    auto id = find_title(v, title);
    if (!id) {
        std::cerr << "not found\n";
        return 1;
    }
    put_entry(v, *id, {}, /*deleted=*/true);
    std::cout << "removed\n";
    return 0;
}

// The daemon

// NOLINTNEXTLINE(cppcoreguidelines-avoid-non-const-global-variables): a signal handler can only reach globals
std::atomic<bool> g_quit{false}; // set by SIGINT/SIGTERM

auto install_signal_handlers() -> bool
{
    auto handler = [](int) { g_quit = true; };
    return std::signal(SIGINT, handler) != SIG_ERR && std::signal(SIGTERM, handler) != SIG_ERR;
}

auto cmd_daemon(const CommandLine& cl, Vault& v) -> int
{
    const bool member = v.role == Role::Member;
    uint16_t   port   = parse_port(cl.option("--port", std::to_string(kDefaultPort)));
    Peers      peers;
    std::mutex dbm;
    ProofLog   plog;
    Metrics    met;

    int lfd = tcp_listen(port);
    if (lfd < 0) {
        std::cerr << "port busy\n";
        return 1;
    }
    for (const auto& p : cl.options("--peer")) {
        auto colon = p.rfind(':');
        if (colon == std::string::npos || colon == 0) {
            std::cerr << "--peer needs host:port\n";
            return 1;
        }
        peers.add(p.substr(0, colon), parse_port(p.substr(colon + 1)));
    }
    int  interval = std::max(1, std::stoi(cl.option("--interval", std::to_string(kDefaultIntervalSeconds))));
    bool beacon   = !cl.flag("--no-beacon");
    if (!install_signal_handlers()) {
        std::cerr << "cannot install signal handlers\n";
        return 1;
    }

    NodeId self{};
    randombytes_buf(self.data(), self.size()); // lets the beacon ignore our own packets
    std::jthread beacon_thread;
    if (beacon) {
        beacon_thread = std::jthread(beacon_loop, v.tag(), self, port, std::ref(peers));
    }
    std::jthread accept_thread(accept_loop, lfd, std::ref(v), std::ref(dbm), std::ref(plog), std::ref(met));

    std::jthread metrics_thread;
    if (auto mp = cl.option("--metrics-port"); !mp.empty()) {
        int mfd = http_listen(cl.option("--metrics-addr", "127.0.0.1"), parse_port(mp));
        if (mfd < 0) {
            std::cerr << "metrics port busy or bad --metrics-addr\n";
            return 1;
        }
        metrics_thread = std::jthread(
            metrics_loop, mfd, std::ref(met), std::ref(v), std::ref(dbm), [&peers] { return peers.list().size(); },
            std::max(kMinStaleSeconds, interval * kStaleIntervals));
    }

    std::unique_ptr<WebContext> web_ctx;
    std::jthread                web_thread;
    if (auto up = cl.option("--ui-port"); !up.empty()) {
        uint16_t ui_port = parse_port(up);
        int      ufd     = http_listen("127.0.0.1", ui_port);
        if (ufd < 0) {
            std::cerr << "ui port busy\n";
            return 1;
        }
        web_ctx    = std::make_unique<WebContext>(WebContext{
               .vault     = &v,
               .dbm       = &dbm,
               .metrics   = &met,
               .peers     = &peers,
               .port      = ui_port,
               .token     = random_hex(kUiTokenBytes),
               .csp_nonce = random_hex(kCspNonceBytes),
        });
        web_thread = std::jthread(web_loop, ufd, std::ref(*web_ctx));
        std::cerr << "[ui] http://127.0.0.1:" << ui_port << "/?token=" << web_ctx->token << "\n";
    }

#ifdef RAAZ_TORRENT
    std::unique_ptr<TorrentSync> torrent;
    std::jthread                 torrent_thread;
    if (auto tp = cl.option("--torrent-port"); !tp.empty()) {
        if (!member) {
            std::cerr << "--torrent-port needs a member vault (storage nodes sync over TCP)\n";
            return 1;
        }
        TorrentOptions o;
        o.port      = parse_port(tp);
        o.bind      = cl.option("--torrent-bind");
        o.local_dht = cl.flag("--dht-local");
        o.verbose   = cl.flag("--verbose");
        if (auto bootstrap = cl.options("--dht-bootstrap"); !bootstrap.empty()) {
            o.bootstrap = bootstrap;
        }
        auto snap_dir = std::filesystem::path(db_path(cl)).parent_path();
        int  head_secs =
            std::max(kMinHeadInterval, std::stoi(cl.option("--head-interval", std::to_string(kDefaultHeadInterval))));
        torrent        = std::make_unique<TorrentSync>(v, dbm, &met, snap_dir, o);
        torrent_thread = std::jthread(torrent_loop, std::ref(*torrent), head_secs);
        std::cerr << "[torrent] port " << o.port << ", vault head key "
                  << torrent->head_key_hex().substr(0, kShownDigestChars) << "...\n";
    }
#else
    if (!cl.option("--torrent-port").empty()) {
        std::cerr << "built without libtorrent (RAAZ_TORRENT off)\n";
        return 1;
    }
#endif

    std::cerr << "[raaz] " << (member ? "member" : "storage") << " daemon on :" << port << ", sync every " << interval
              << " s" << (beacon ? "" : ", no beacon") << "\n";
    while (!g_quit) {
        for (int t = 0; t < interval * kSlicesPerSecond && !g_quit; t++) {
            std::this_thread::sleep_for(kSleepSlice);
        }
        for (const auto& [host, peer_port] : peers.list()) {
            int fd = tcp_connect(host, peer_port);
            if (fd < 0) {
                continue;
            }
            auto r = run_session(fd, v, true, dbm); // locks internally, only around DB calls
            met.record(r);
            if (r && r->received != 0) {
                std::cerr << "[sync] +" << r->received << " records from " << host << ":" << peer_port << "\n";
            }
            if (!r && r.error() == Err::BadPassword) {
                plog.report(host + ":" + std::to_string(peer_port));
            }
            close(fd);
        }
    }
    return 0;
}

auto run(const CommandLine& cl) -> int
{
    const auto& pos = cl.positional();
    if (pos.empty()) {
        std::cerr << kUsage;
        return 1;
    }
    const std::string& cmd = pos[0];
    if (cmd == "init" || cmd == "join") {
        return cmd_init_or_join(cl);
    }
    if (cmd == "anchor-init") {
        return cmd_anchor_init(cl);
    }

    auto v = unlock(cl);
    if (!v) {
        std::cerr << "cannot unlock (wrong password or no vault)\n";
        return 1;
    }
    if (v->role != Role::Member && cmd != "daemon" && cmd != "status") {
        std::cerr << "this is a storage node: it holds ciphertext only and cannot read entries\n";
        return 1;
    }
    constexpr size_t kAddArgs = 4; // add <title> <user> <pass>
    if (cmd == "status") {
        return cmd_status(*v);
    }
    if (cmd == "storage-invite") {
        std::cerr << "This invite lets a machine store and serve this vault's ciphertext. It cannot decrypt.\n";
        std::cout << hex(storage_invite(*v)) << "\n";
        return 0;
    }
    if (cmd == "add" && pos.size() >= kAddArgs) {
        return cmd_add(*v, pos);
    }
    if (cmd == "get" && pos.size() >= 2) {
        return cmd_get(*v, pos[1]);
    }
    if (cmd == "list") {
        return cmd_list(*v);
    }
    if (cmd == "rm" && pos.size() >= 2) {
        return cmd_rm(*v, pos[1]);
    }
    if (cmd == "daemon") {
        return cmd_daemon(cl, *v);
    }
    std::cerr << "unknown or incomplete command\n" << kUsage;
    return 1;
}

} // namespace

auto main(int argc, char** argv) -> int
{
    if (sodium_init() < 0) {
        std::cerr << "libsodium failed to initialise\n";
        return 1;
    }
    try {
        return run(CommandLine(argc, argv));
    } catch (const std::exception& e) {
        std::cerr << "error: " << e.what() << "\n";
        return 1;
    }
}
