#pragma once
// Shared helpers for the test suite: temporary directories, ready-made vaults, and a helper that runs a
// sync session between two vaults over a socket pair while counting the bytes on the wire.
#include "sync.hpp"
#include <atomic>
#include <filesystem>
#include <mutex>
#include <poll.h>
#include <sys/socket.h>
#include <thread>

namespace raaz::test {

namespace fs = std::filesystem;

// A fresh directory under /tmp, removed (with everything in it) when the object goes out of scope.
class TempDir {
    fs::path path_;

  public:
    TempDir()
    {
        std::string tmpl = (fs::temp_directory_path() / "raaz-test-XXXXXX").string();
        if (mkdtemp(tmpl.data()) == nullptr) {
            throw std::runtime_error("mkdtemp failed");
        }
        path_ = tmpl;
    }
    ~TempDir()
    {
        std::error_code ignored;
        fs::remove_all(path_, ignored);
    }
    TempDir(const TempDir&)                    = delete;
    auto operator=(const TempDir&) -> TempDir& = delete;
    TempDir(TempDir&&)                         = delete;
    auto operator=(TempDir&&) -> TempDir&      = delete;

    // Path of a file inside the directory, e.g. dir.file("alice.db").
    [[nodiscard]] auto file(const std::string& name) const -> std::string { return (path_ / name).string(); }
};

inline constexpr std::string_view kPassword = "correct horse battery staple";

// A brand-new vault (first device). Uses the fast Argon2 preset so tests run in milliseconds.
inline auto new_vault(const std::string& db_path) -> Vault
{
    return create_vault(db_path, kPassword, nullptr, /*fast=*/true).value();
}

// A second device joining `owner`'s vault with the right password.
inline auto join_vault(Vault& owner, const std::string& db_path) -> Vault
{
    Bytes invite = member_invite(owner);
    return create_vault(db_path, kPassword, &invite, /*fast=*/true).value();
}

// An anchor (storage node) for `owner`'s vault.
inline auto new_anchor(const Vault& owner, const std::string& db_path) -> Vault
{
    return create_storage(db_path, storage_invite(owner)).value();
}

// Keys for some other, unrelated vault: useful to show that the wrong keys are rejected.
inline auto unrelated_keys(uint32_t epoch = 1) -> VaultKeys
{
    Key vault_key{};
    randombytes_buf(vault_key.data(), vault_key.size());
    return member_keys(vault_key, epoch);
}

inline auto entry(const std::string& title, const std::string& password = "hunter2") -> Entry
{
    return Entry{.title = title, .user = "alice", .pass = password, .url = "", .notes = ""};
}

// Number of live (not deleted) entries a member can read.
inline auto readable_entries(Vault& v) -> size_t
{
    size_t n = 0;
    for (const Record& r : v.st.all()) {
        if (!r.deleted && open(r, v.keys)) {
            n++;
        }
    }
    return n;
}

struct SessionOutcome {
    Result<SyncStats> initiator = std::unexpected(Err::Proto);
    Result<SyncStats> responder = std::unexpected(Err::Proto);
    size_t            bytes     = 0; // payload bytes in both directions, framing included
};

// Run one sync session: `a` initiates, `b` responds. The two ends talk through a relay thread that
// counts every byte, so tests can check protocol cost exactly.
//
//   a <-> left[0]  left[1] <-relay-> right[1]  right[0] <-> b
inline auto sync_pair(Vault& a, Vault& b) -> SessionOutcome
{
    constexpr size_t kRelayBuffer = 1U << 16U;
    constexpr int    kPollMs      = 20;
    SocketPair       left;  // a <-> relay
    SocketPair       right; // relay <-> b

    std::atomic<size_t> bytes{0};
    std::jthread        relay([&](const std::stop_token& stop) {
        std::array<pollfd, 2> ends{{{.fd = left.second(), .events = POLLIN, .revents = 0},
                                    {.fd = right.second(), .events = POLLIN, .revents = 0}}};
        std::vector<uint8_t>  buf(kRelayBuffer);
        while (!stop.stop_requested()) {
            if (poll(ends.data(), ends.size(), kPollMs) <= 0) {
                continue;
            }
            for (size_t i = 0; i < ends.size(); i++) {
                pollfd& from = ends.at(i);
                pollfd& to   = ends.at(1 - i);
                if ((from.revents & (POLLIN | POLLHUP)) == 0) {
                    continue;
                }
                ssize_t n = read(from.fd, buf.data(), buf.size());
                if (n <= 0) {
                    shutdown(to.fd, SHUT_WR); // pass the end-of-stream on
                    from.fd = -1;             // poll ignores negative fds
                    continue;
                }
                bytes += static_cast<size_t>(n);
                write_full(to.fd, std::span<const uint8_t>(buf).first(static_cast<size_t>(n)));
            }
        }
    });

    SessionOutcome out;
    std::mutex     a_lock;
    std::mutex     b_lock;
    {
        std::jthread initiator([&] {
            out.initiator = run_session(left.first(), a, /*initiator=*/true, a_lock);
            shutdown(left.first(), SHUT_RDWR); // unblocks the responder if we stopped early
        });
        out.responder = run_session(right.first(), b, /*initiator=*/false, b_lock);
        shutdown(right.first(), SHUT_RDWR);
    }
    relay.request_stop();
    relay.join();
    out.bytes = bytes;
    return out;
}

} // namespace raaz::test
