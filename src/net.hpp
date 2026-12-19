#pragma once

#include "common.hpp"
#include "metrics.hpp"
#include "sync.hpp"
#include "vault.hpp"
#include "wire.hpp"

#include <algorithm>
#include <arpa/inet.h>
#include <array>
#include <asm-generic/socket.h>
#include <bits/types/struct_timeval.h>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <format>
#include <map>
#include <mutex>
#include <netdb.h>
#include <netinet/in.h>
#include <optional>
#include <set>
#include <span>
#include <stop_token>
#include <string>
#include <string_view>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>
#include <utility>
#include <vector>

namespace raaz {
inline constexpr const char* kGroup      = "239.255.42.99";
inline constexpr uint16_t    kBeaconPort = 42999;

inline constexpr int kListenBacklog         = 8;
inline constexpr int kConnectTimeoutSeconds = 3; // outbound sessions: connect, send, receive
inline constexpr int kInboundTimeoutSeconds = 5; // inbound sessions
inline constexpr int kBeaconPeriodSeconds   = 3;

struct Peers {
    std::mutex                                              m;
    std::map<std::string, std::pair<std::string, uint16_t>> map; // "ip:port" -> addr

    void add(const std::string& ip, uint16_t port)
    {
        std::scoped_lock l(m);
        map[ip + ":" + std::to_string(port)] = {ip, port};
    }
    auto list() -> std::vector<std::pair<std::string, uint16_t>>
    {
        std::scoped_lock                              l(m);
        std::vector<std::pair<std::string, uint16_t>> v;
        v.reserve(map.size());
        for (const auto& [key, addr] : map) {
            v.push_back(addr);
        }
        return v;
    }
};

// Logs a proof failure once per peer, so a wrong password is visible without spamming the log.
struct ProofLog {
    std::mutex            m;
    std::set<std::string> seen;

    void report(const std::string& who)
    {
        std::scoped_lock l(m);
        if (seen.insert(who).second) {
            log_line(std::format("[sync] proof failed with {}: same vault, different password on one side", who));
        }
    }
};

inline void set_timeouts(int fd, int seconds)
{
    timeval tv{.tv_sec = seconds, .tv_usec = 0};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
}

// Dotted-quad text of an IPv4 address.
inline auto ip_text(const in_addr& addr) -> std::string
{
    std::array<char, INET_ADDRSTRLEN> text{};
    inet_ntop(AF_INET, &addr, text.data(), text.size());
    return text.data();
}

inline auto tcp_listen(uint16_t port) -> int
{
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    int on = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof on);
    sockaddr_in a{};
    a.sin_family      = AF_INET;
    a.sin_addr.s_addr = INADDR_ANY;
    a.sin_port        = htons(port);
    if (bind(fd, as_sockaddr(&a), sizeof a) != 0 || listen(fd, kListenBacklog) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}
// host may be an IPv4/IPv6 literal or a DNS name; every resolved address is tried in order
// (so a name with two A records, one per anchor replica, falls back automatically).
inline auto tcp_connect(const std::string& host, uint16_t port) -> int
{
    addrinfo  hints{};
    addrinfo* res     = nullptr;
    hints.ai_family   = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host.c_str(), std::to_string(port).c_str(), &hints, &res) != 0 || res == nullptr) {
        return -1;
    }
    int fd = -1;
    for (const addrinfo* ai = res; ai != nullptr; ai = ai->ai_next) {
        fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (fd < 0) {
            continue;
        }
        set_timeouts(fd, kConnectTimeoutSeconds);
        if (connect(fd, ai->ai_addr, ai->ai_addrlen) == 0) {
            break;
        }
        close(fd);
        fd = -1;
    }
    freeaddrinfo(res);
    return fd;
}

// Beacon: "RAAZ2" + vault tag + random node id + tcp port (23 bytes), multicast every 3 s.
// The node id lets a daemon drop its own beacon; source IPs cannot do that reliably.
inline constexpr std::string_view kBeaconMagic = "RAAZ2";
inline constexpr size_t           kBeaconBytes = kBeaconMagic.size() + kTagBytes + kNodeIdBytes + sizeof(uint16_t);

inline auto encode_beacon(const Tag& tag, const NodeId& self, uint16_t port) -> Bytes
{
    Writer w;
    w.raw(bytes_of(kBeaconMagic));
    w.raw(tag);
    w.raw(self);
    w.u8(static_cast<uint8_t>(port & kLowByteMask));
    w.u8(static_cast<uint8_t>(port >> kBitsPerByte));
    return w.b;
}
// The sender's sync port if this is another node's beacon for our vault.
inline auto parse_beacon(std::span<const uint8_t> b, const Tag& tag, const NodeId& self) -> std::optional<uint16_t>
{
    if (b.size() != kBeaconBytes) {
        return std::nullopt;
    }
    Reader r{.s = b};
    auto   magic  = r.arr<kBeaconMagic.size()>();
    auto   btag   = r.arr<kTagBytes>();
    auto   sender = r.arr<kNodeIdBytes>();
    auto   lo     = r.u8();
    auto   hi     = r.u8();
    if (!std::ranges::equal(magic, bytes_of(kBeaconMagic)) || btag != tag || sender == self) {
        return std::nullopt;
    }
    return static_cast<uint16_t>(lo | static_cast<unsigned>(hi) << kBitsPerByte);
}

inline void beacon_loop(const std::stop_token& st, Tag tag, NodeId self, uint16_t port, Peers& peers)
{
    int           tx   = socket(AF_INET, SOCK_DGRAM, 0);
    unsigned char ttl  = 1;
    unsigned char loop = 1;
    setsockopt(tx, IPPROTO_IP, IP_MULTICAST_TTL, &ttl, 1);
    setsockopt(tx, IPPROTO_IP, IP_MULTICAST_LOOP, &loop, 1);
    int rx = socket(AF_INET, SOCK_DGRAM, 0);
    int on = 1;
    setsockopt(rx, SOL_SOCKET, SO_REUSEADDR, &on, sizeof on);
    setsockopt(rx, SOL_SOCKET, SO_REUSEPORT, &on, sizeof on);
    sockaddr_in a{};
    a.sin_family      = AF_INET;
    a.sin_addr.s_addr = INADDR_ANY;
    a.sin_port        = htons(kBeaconPort);
    if (bind(rx, as_sockaddr(&a), sizeof a) != 0) {
        log_line(std::format("[beacon] cannot bind UDP {}: LAN discovery off", kBeaconPort));
        close(tx);
        close(rx);
        return;
    }
    ip_mreq mr{};
    inet_pton(AF_INET, kGroup, &mr.imr_multiaddr);
    mr.imr_interface.s_addr = INADDR_ANY;
    setsockopt(rx, IPPROTO_IP, IP_ADD_MEMBERSHIP, &mr, sizeof mr);
    timeval tv{.tv_sec = 1, .tv_usec = 0};
    setsockopt(rx, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    sockaddr_in dst{};
    dst.sin_family = AF_INET;
    dst.sin_port   = htons(kBeaconPort);
    inet_pton(AF_INET, kGroup, &dst.sin_addr);

    const Bytes msg  = encode_beacon(tag, self, port);
    auto        last = std::chrono::steady_clock::time_point{};
    while (!st.stop_requested()) {
        if (std::chrono::steady_clock::now() - last > std::chrono::seconds(kBeaconPeriodSeconds)) {
            sendto(tx, msg.data(), msg.size(), 0, as_sockaddr(&dst), sizeof dst);
            last = std::chrono::steady_clock::now();
        }
        Arr<kBeaconBytes * 2> buf{}; // room for a larger packet, which parse_beacon then rejects
        sockaddr_in           from{};
        socklen_t             fl = sizeof from;
        ssize_t               n  = recvfrom(rx, buf.data(), buf.size(), 0, as_sockaddr(&from), &fl);
        if (n <= 0) {
            continue;
        }
        if (auto p = parse_beacon(std::span<const uint8_t>(buf).first(static_cast<size_t>(n)), tag, self)) {
            peers.add(ip_text(from.sin_addr), *p);
        }
    }
    close(tx);
    close(rx);
}

// Inbound sessions (responder role). No lock here: run_session locks only around DB calls,
// so an inbound and an outbound session can run at the same time without stalling each other.
inline void accept_loop(const std::stop_token& st, int lfd, Vault& v, std::mutex& dbm, ProofLog& plog, Metrics& met)
{
    timeval tv{.tv_sec = 1, .tv_usec = 0};
    setsockopt(lfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    while (!st.stop_requested()) {
        sockaddr_in from{};
        socklen_t   fl = sizeof from;
        int         fd = accept(lfd, as_sockaddr(&from), &fl);
        if (fd < 0) {
            continue;
        }
        set_timeouts(fd, kInboundTimeoutSeconds);
        std::string ip = ip_text(from.sin_addr);
        auto        r  = run_session(fd, v, false, dbm);
        met.record(r);
        if (r && r->received != 0) {
            log_line(std::format("[sync] +{} records (inbound from {})", r->received, ip));
        }
        if (!r && r.error() == Err::BadPassword) {
            plog.report(ip + " (inbound)");
        }
        close(fd);
    }
}
} // namespace raaz
