#pragma once
// Small helpers shared by the benchmarks: a self-deleting temp directory and ready-made vaults.
#include "sync.hpp"
#include <filesystem>
#include <mutex>
#include <sys/socket.h>
#include <thread>

namespace raaz::bench {

namespace fs = std::filesystem;

class TempDir {
    fs::path path_;

  public:
    TempDir()
    {
        std::string tmpl = (fs::temp_directory_path() / "raaz-bench-XXXXXX").string();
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

    std::string file(const std::string& name) const { return (path_ / name).string(); }
};

inline Vault new_vault(const std::string& path)
{
    return create_vault(path, "benchmark password", nullptr, /*fast=*/true).value();
}
inline Vault join_vault(Vault& owner, const std::string& path)
{
    Bytes invite = member_invite(owner);
    return create_vault(path, "benchmark password", &invite, /*fast=*/true).value();
}

// A typical entry: a CI token with a URL (pads to 256 bytes, 489 bytes on the wire).
inline Entry ci_token(const std::string& title)
{
    return Entry{.title = title,
                 .user  = "ci-bot",
                 .pass  = "ghp_0123456789abcdefghijklmnopqrstuvwxyz",
                 .url   = "https://github.com",
                 .notes = ""};
}

inline void fill(Vault& v, int entries)
{
    for (int i = 0; i < entries; i++) {
        put_entry(v, new_id(), ci_token("secret-" + std::to_string(i)));
    }
}

// One sync session over a socket pair: `a` initiates, `b` responds.
inline void sync_once(Vault& a, Vault& b)
{
    int fds[2];
    socketpair(AF_UNIX, SOCK_STREAM, 0, fds);
    std::mutex a_lock;
    std::mutex b_lock;
    {
        std::jthread initiator([&] { (void)run_session(fds[0], a, true, a_lock); });
        (void)run_session(fds[1], b, false, b_lock);
    }
    close(fds[0]);
    close(fds[1]);
}

} // namespace raaz::bench
