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
    TempDir(const TempDir&)            = delete;
    TempDir& operator=(const TempDir&) = delete;

    // Path of a file inside the directory, e.g. dir.file("alice.db").
    std::string file(const std::string& name) const { return (path_ / name).string(); }
};

inline constexpr std::string_view kPassword = "correct horse battery staple";

// A brand-new vault (first device). Uses the fast Argon2 preset so tests run in milliseconds.
inline Vault new_vault(const std::string& db_path)
{
    return create_vault(db_path, kPassword, nullptr, /*fast=*/true).value();
}

// A second device joining `owner`'s vault with the right password.
inline Vault join_vault(Vault& owner, const std::string& db_path)
{
    Bytes invite = member_invite(owner);
    return create_vault(db_path, kPassword, &invite, /*fast=*/true).value();
}

// An anchor (storage node) for `owner`'s vault.
inline Vault new_anchor(const Vault& owner, const std::string& db_path)
{
    return create_storage(db_path, storage_invite(owner)).value();
}

// Keys for some other, unrelated vault: useful to show that the wrong keys are rejected.
inline VaultKeys unrelated_keys(uint32_t epoch = 1)
{
    Arr<32> vault_key{};
    randombytes_buf(vault_key.data(), vault_key.size());
    return member_keys(vault_key, epoch);
}

inline Entry entry(const std::string& title, const std::string& password = "hunter2")
{
    return Entry{.title = title, .user = "alice", .pass = password, .url = "", .notes = ""};
}

// Number of live (not deleted) entries a member can read.
inline size_t readable_entries(Vault& v)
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
inline SessionOutcome sync_pair(Vault& a, Vault& b)
{
    int left[2];
    int right[2];
    socketpair(AF_UNIX, SOCK_STREAM, 0, left);
    socketpair(AF_UNIX, SOCK_STREAM, 0, right);

    std::atomic<size_t> bytes{0};
    std::jthread        relay([&](const std::stop_token& stop) {
        pollfd ends[2] = {{left[1], POLLIN, 0}, {right[1], POLLIN, 0}};
        char   buf[65536];
        while (!stop.stop_requested()) {
            if (poll(ends, 2, 20) <= 0) {
                continue;
            }
            for (int i = 0; i < 2; i++) {
                if ((ends[i].revents & (POLLIN | POLLHUP)) == 0) {
                    continue;
                }
                ssize_t n = read(ends[i].fd, buf, sizeof buf);
                if (n <= 0) {
                    shutdown(ends[1 - i].fd, SHUT_WR); // pass the end-of-stream on
                    ends[i].fd = -1;                   // poll ignores negative fds
                    continue;
                }
                bytes += static_cast<size_t>(n);
                write_full(ends[1 - i].fd, buf, static_cast<size_t>(n));
            }
        }
    });

    SessionOutcome out;
    std::mutex     a_lock;
    std::mutex     b_lock;
    {
        std::jthread initiator([&] {
            out.initiator = run_session(left[0], a, /*initiator=*/true, a_lock);
            shutdown(left[0], SHUT_RDWR); // unblocks the responder if we stopped early
        });
        out.responder = run_session(right[0], b, /*initiator=*/false, b_lock);
        shutdown(right[0], SHUT_RDWR);
    }
    relay.request_stop();
    relay.join();
    for (int fd : {left[0], left[1], right[0], right[1]}) {
        close(fd);
    }
    out.bytes = bytes;
    return out;
}

} // namespace raaz::test
