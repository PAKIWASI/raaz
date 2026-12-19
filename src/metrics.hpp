#pragma once
// Prometheus text metrics + health check over a tiny blocking HTTP server (GET /metrics, GET /healthz).
#include "sync.hpp"
#include <arpa/inet.h>
#include <atomic>
#include <chrono>
#include <functional>
#include <mutex>
#include <netinet/in.h>
#include <stop_token>
#include <string>
#include <thread>
namespace raaz {
struct Metrics {
    std::atomic<uint64_t> sessions_ok{0}, sessions_idle{0}, proof_fail{0}, proto_err{0};
    std::atomic<uint64_t> records_in{0}, records_out{0}, snapshots_published{0}, snapshots_ingested{0}, heads_seen{0};
    std::atomic<int64_t>  last_ok_unix{0};
    const int64_t         started_unix = now();
    static int64_t        now()
    {
        return std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch())
            .count();
    }
    void record(const Result<SyncStats>& r)
    {
        if (!r) {
            (r.error() == Err::BadPassword ? proof_fail : proto_err)++;
            return;
        }
        (r->idle ? sessions_idle : sessions_ok)++;
        records_in += r->received;
        records_out += r->sent;
        last_ok_unix = now();
    }
};

inline std::string render_metrics(Metrics& m, Vault& v, std::mutex& dbm, size_t peers)
{
    uint64_t count, lam;
    {
        std::lock_guard l(dbm);
        count = v.st.count();
        lam   = v.st.max_lamport();
    }
    std::string s;
    auto g = [&](const char* name, const char* help, const char* type, auto val, const std::string& labels = "") {
        s += std::string("# HELP ") + name + " " + help + "\n# TYPE " + name + " " + type + "\n";
        s += std::string(name) + labels + " " + std::to_string(val) + "\n";
    };
    g("raaz_info", "Node identity", "gauge", 1,
      "{role=\"" + std::string(v.role == Role::Member ? "member" : "storage") + "\",tag=\"" + hex(v.tag()) +
          "\",epoch=\"" + std::to_string(v.keys.epoch) + "\"}");
    g("raaz_records", "Records stored (including tombstones)", "gauge", count);
    g("raaz_max_lamport", "Highest Lamport version stored", "gauge", lam);
    g("raaz_peers", "Known peers", "gauge", peers);
    s += "# HELP raaz_sessions_total Sync sessions by result\n# TYPE raaz_sessions_total counter\n";
    s += "raaz_sessions_total{result=\"ok\"} " + std::to_string(m.sessions_ok.load()) + "\n";
    s += "raaz_sessions_total{result=\"idle\"} " + std::to_string(m.sessions_idle.load()) + "\n";
    s += "raaz_sessions_total{result=\"proof_failed\"} " + std::to_string(m.proof_fail.load()) + "\n";
    s += "raaz_sessions_total{result=\"protocol_error\"} " + std::to_string(m.proto_err.load()) + "\n";
    g("raaz_records_received_total", "Records accepted from peers", "counter", m.records_in.load());
    g("raaz_records_sent_total", "Records sent to peers", "counter", m.records_out.load());
    g("raaz_snapshots_published_total", "Snapshot torrents published (phase 5)", "counter",
      m.snapshots_published.load());
    g("raaz_snapshots_ingested_total", "Snapshot torrents downloaded and merged (phase 5)", "counter",
      m.snapshots_ingested.load());
    g("raaz_heads_seen_total", "BEP 44 heads received (phase 5)", "counter", m.heads_seen.load());
    g("raaz_last_sync_success_timestamp_seconds", "Unix time of the last successful session", "gauge",
      m.last_ok_unix.load());
    g("raaz_start_time_seconds", "Unix time the daemon started", "gauge", m.started_unix);
    return s;
}

inline int http_listen(const std::string& addr, uint16_t port)
{
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    int on = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof on);
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_port   = htons(port);
    if (inet_pton(AF_INET, addr.c_str(), &a.sin_addr) != 1 || bind(fd, as_sockaddr(&a), sizeof a) || listen(fd, 8)) {
        close(fd);
        return -1;
    }
    return fd;
}

// Healthy = the store answers and, if peers are configured, a session succeeded in the last `stale_after` seconds.
inline void metrics_loop(std::stop_token st, int lfd, Metrics& m, Vault& v, std::mutex& dbm,
                         std::function<size_t()> peers, int stale_after)
{
    timeval tv{1, 0};
    setsockopt(lfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    while (!st.stop_requested()) {
        int fd = accept(lfd, nullptr, nullptr);
        if (fd < 0)
            continue;
        timeval t{2, 0};
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &t, sizeof t);
        char        buf[1024];
        ssize_t     n   = recv(fd, buf, sizeof buf - 1, 0);
        std::string req = n > 0 ? std::string(buf, static_cast<size_t>(n)) : "", body, status = "200 OK",
                    ctype = "text/plain; version=0.0.4";
        if (req.rfind("GET /metrics", 0) == 0)
            body = render_metrics(m, v, dbm, peers());
        else if (req.rfind("GET /healthz", 0) == 0) {
            size_t  np    = peers();
            int64_t age   = Metrics::now() - m.last_ok_unix.load();
            bool    stale = np > 0 && Metrics::now() - m.started_unix > stale_after && age > stale_after;
            if (stale) {
                status = "503 Service Unavailable";
                body   = "stale: no successful sync for " + std::to_string(age) + " s\n";
            } else
                body = "ok\n";
        } else {
            status = "404 Not Found";
            body   = "try /metrics or /healthz\n";
        }
        std::string resp = "HTTP/1.1 " + status + "\r\nContent-Type: " + ctype +
                           "\r\nContent-Length: " + std::to_string(body.size()) + "\r\nConnection: close\r\n\r\n" +
                           body;
        write_full(fd, resp.data(), resp.size());
        close(fd);
    }
}
} // namespace raaz
