#pragma once
#include "metrics.hpp"
#include <arpa/inet.h>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <map>
#include <mutex>
#include <netdb.h>
#include <netinet/in.h>
#include <set>
#include <thread>
namespace raaz {
inline constexpr const char* kGroup      = "239.255.42.99";
inline constexpr uint16_t    kBeaconPort = 42999;

struct Peers {
    std::mutex                                              m;
    std::map<std::string, std::pair<std::string, uint16_t>> map; // "ip:port" -> addr
    void                                                    add(const std::string& ip, uint16_t port)
    {
        std::lock_guard l(m);
        map[ip + ":" + std::to_string(port)] = {ip, port};
    }
    std::vector<std::pair<std::string, uint16_t>> list()
    {
        std::lock_guard                               l(m);
        std::vector<std::pair<std::string, uint16_t>> v;
        for (auto& [k, a] : map)
            v.push_back(a);
        return v;
    }
};

// Logs a proof failure once per peer, so a wrong password is visible without spamming the log.
struct ProofLog {
    std::mutex            m;
    std::set<std::string> seen;
    void                  report(const std::string& who)
    {
        std::lock_guard l(m);
        if (seen.insert(who).second)
            fprintf(stderr, "[sync] proof failed with %s: same vault, different password on one side\n", who.c_str());
    }
};

inline int tcp_listen(uint16_t port)
{
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    int on = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof on);
    sockaddr_in a{};
    a.sin_family      = AF_INET;
    a.sin_addr.s_addr = INADDR_ANY;
    a.sin_port        = htons(port);
    if (bind(fd, as_sockaddr(&a), sizeof a) || listen(fd, 8)) {
        close(fd);
        return -1;
    }
    return fd;
}
// host may be an IPv4/IPv6 literal or a DNS name; every resolved address is tried in order
// (so a name with two A records, one per anchor replica, falls back automatically).
inline int tcp_connect(const std::string& host, uint16_t port)
{
    addrinfo hints{}, *res = nullptr;
    hints.ai_family   = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host.c_str(), std::to_string(port).c_str(), &hints, &res) || !res)
        return -1;
    int fd = -1;
    for (auto* ai = res; ai; ai = ai->ai_next) {
        fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (fd < 0)
            continue;
        timeval tv{3, 0};
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
        if (!connect(fd, ai->ai_addr, ai->ai_addrlen))
            break;
        close(fd);
        fd = -1;
    }
    freeaddrinfo(res);
    return fd;
}

// Beacon: "RAAZ2" + 8-byte vault tag + 8-byte random node id + 2-byte tcp port (23 bytes), every 3 s.
// The node id lets a daemon drop its own beacon; source IPs cannot do that reliably.
inline void beacon_loop(std::stop_token st, Arr<8> tag, Arr<8> self, uint16_t port, Peers& peers)
{
    int           tx  = socket(AF_INET, SOCK_DGRAM, 0);
    unsigned char ttl = 1, loop = 1;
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
    bind(rx, as_sockaddr(&a), sizeof a);
    ip_mreq mr{};
    inet_pton(AF_INET, kGroup, &mr.imr_multiaddr);
    mr.imr_interface.s_addr = INADDR_ANY;
    setsockopt(rx, IPPROTO_IP, IP_ADD_MEMBERSHIP, &mr, sizeof mr);
    timeval tv{1, 0};
    setsockopt(rx, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    sockaddr_in dst{};
    dst.sin_family = AF_INET;
    dst.sin_port   = htons(kBeaconPort);
    inet_pton(AF_INET, kGroup, &dst.sin_addr);
    Bytes msg = {'R', 'A', 'A', 'Z', '2'};
    msg.insert(msg.end(), tag.begin(), tag.end());
    msg.insert(msg.end(), self.begin(), self.end());
    msg.push_back(static_cast<uint8_t>(port & 255));
    msg.push_back(static_cast<uint8_t>(port >> 8));
    auto last = std::chrono::steady_clock::time_point{};
    while (!st.stop_requested()) {
        if (std::chrono::steady_clock::now() - last > std::chrono::seconds(3)) {
            sendto(tx, msg.data(), msg.size(), 0, as_sockaddr(&dst), sizeof dst);
            last = std::chrono::steady_clock::now();
        }
        uint8_t     buf[64];
        sockaddr_in from{};
        socklen_t   fl = sizeof from;
        ssize_t     n  = recvfrom(rx, buf, sizeof buf, 0, as_sockaddr(&from), &fl);
        if (n == 23 && !memcmp(buf, "RAAZ2", 5) && !memcmp(buf + 5, tag.data(), 8) &&
            memcmp(buf + 13, self.data(), 8)) {
            auto p = static_cast<uint16_t>(buf[21] | buf[22] << 8);
            char ip[INET_ADDRSTRLEN];
            inet_ntop(AF_INET, &from.sin_addr, ip, sizeof ip);
            peers.add(ip, p);
        }
    }
    close(tx);
    close(rx);
}

// Inbound sessions (responder role). No lock here: run_session locks only around DB calls,
// so an inbound and an outbound session can run at the same time without stalling each other.
inline void accept_loop(std::stop_token st, int lfd, Vault& v, std::mutex& dbm, ProofLog& plog, Metrics& met)
{
    timeval tv{1, 0};
    setsockopt(lfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    while (!st.stop_requested()) {
        sockaddr_in from{};
        socklen_t   fl = sizeof from;
        int         fd = accept(lfd, as_sockaddr(&from), &fl);
        if (fd < 0)
            continue;
        timeval t{5, 0};
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &t, sizeof t);
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &t, sizeof t);
        char ip[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, &from.sin_addr, ip, sizeof ip);
        auto r = run_session(fd, v, false, dbm);
        met.record(r);
        if (r && r->received)
            fprintf(stderr, "[sync] +%zu records (inbound from %s)\n", r->received, ip);
        if (!r && r.error() == Err::BadPassword)
            plog.report(std::string(ip) + " (inbound)");
        close(fd);
    }
}
} // namespace raaz
