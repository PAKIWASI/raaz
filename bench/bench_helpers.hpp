#pragma once
// Small helpers shared by the benchmarks: a self-deleting temp directory and ready-made vaults.
#include "common.hpp"
#include "record.hpp"
#include "sync.hpp"
#include "vault.hpp"
#include <expected>
#include <filesystem>
#include <mutex>
#include <stdexcept>
#include <string>
#include <sys/socket.h>
#include <system_error>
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
    TempDir(const TempDir&)                    = delete;
    auto operator=(const TempDir&) -> TempDir& = delete;
    TempDir(TempDir&&)                         = delete;
    auto operator=(TempDir&&) -> TempDir&      = delete;

    [[nodiscard]] auto file(const std::string& name) const -> std::string { return (path_ / name).string(); }
};

inline auto new_vault(const std::string& path) -> Vault
{
    return create_vault(path, "benchmark password", nullptr, /*fast=*/true).value();
}
inline auto join_vault(Vault& owner, const std::string& path) -> Vault
{
    Bytes invite = member_invite(owner);
    return create_vault(path, "benchmark password", &invite, /*fast=*/true).value();
}

// A typical entry: a CI token with a URL (pads to 256 bytes, 489 bytes on the wire).
inline auto ci_token(const std::string& title) -> Entry
{
    return Entry{.title = title,
                 .user  = "ci-bot",
                 .pass  = "ghp_0123456789abcdefghijklmnopqrstuvwxyz",
                 .url   = "https://github.com",
                 .notes = "",};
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
    SocketPair        fds;
    std::mutex        a_lock;
    std::mutex        b_lock;
    Result<SyncStats> initiated = std::unexpected(Err::Proto);
    Result<SyncStats> responded = std::unexpected(Err::Proto);
    {
        std::jthread initiator([&] -> void { initiated = run_session(fds.first(), a, true, a_lock); });
        responded = run_session(fds.second(), b, false, b_lock);
    }
    if (!initiated || !responded) {
        throw std::runtime_error("bench sync session failed");
    }
}

} // namespace raaz::bench
