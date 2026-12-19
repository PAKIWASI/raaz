#pragma once
// Phase 5 transport: vault snapshots as BitTorrent v1 torrents, located through one BEP 44 mutable item
// ("head") per vault in the Mainline DHT. Members only. Built against libtorrent 2.0.x.
//
//   publish: write all records (ciphertext) to snap-<seq>.raaz -> create torrent -> seed -> dht_put(head)
//   fetch:   dht_get(head) -> new infohash? -> add magnet -> download -> verify + merge every record
//
// The head key is derived from the vault key, so every member can publish and look up the same head without
// exchanging keys. seq = sum of winning Lamport versions: it only grows as state merges and survives restarts.
#include "common.hpp"
#include "metrics.hpp"
#include "record.hpp"
#include "vault.hpp"
#include "wire.hpp"
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <format>
#include <fstream>
#include <ios>
#include <iterator>
#include <libtorrent/add_torrent_params.hpp>
#include <libtorrent/alert.hpp>
#include <libtorrent/alert_types.hpp>
#include <libtorrent/bencode.hpp>
#include <libtorrent/create_torrent.hpp>
#include <libtorrent/entry.hpp>
#include <libtorrent/error_code.hpp>
#include <libtorrent/kademlia/ed25519.hpp>
#include <libtorrent/kademlia/item.hpp>
#include <libtorrent/kademlia/types.hpp>
#include <libtorrent/magnet_uri.hpp>
#include <libtorrent/session.hpp>
#include <libtorrent/settings_pack.hpp>
#include <libtorrent/torrent_flags.hpp>
#include <libtorrent/torrent_info.hpp>
#include <libtorrent/version.hpp>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <stop_token>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

namespace raaz {
namespace fs                                = std::filesystem;
inline constexpr std::string_view kHeadSalt = "raaz-head";

inline constexpr auto   kHeadRefresh     = std::chrono::minutes(30); // DHT nodes drop BEP 44 items after ~2 h
inline constexpr auto   kBootstrapDelay  = std::chrono::seconds(3);  // let the DHT settle before the first lookup
inline constexpr auto   kPollPeriod      = std::chrono::milliseconds(250);
inline constexpr size_t kMaxSnapshotRecs = 1U << 20U;
inline constexpr size_t kNameDevChars    = 8; // device prefix in snapshot file names

// One diagnostic line from the torrent transport.
inline void log_torrent(std::string_view s)
{
    log_line(std::format("[torrent] {}", s));
}

struct TorrentOptions {
    uint16_t                 port = 6881;
    std::string              bind; // listen/outgoing interface IP; empty = all interfaces
    std::vector<std::string> bootstrap = {"router.bittorrent.com:6881", "dht.transmissionbt.com:6881",
                                          "router.utorrent.com:6881"};
    bool local_dht = false; // allow a private DHT on one host/LAN (tests): lifts IP restrictions in the routing table
    bool verbose   = false;
};

struct TorrentSync {
    Vault*               vault_; // not owned; outlives this object
    std::mutex*          lock_;  // guards vault_->st
    Metrics*             met;
    fs::path             dir;
    TorrentOptions       opt;
    lt::session          ses;
    std::array<char, 32> pk{};
    std::array<char, 64> sk{};
    // state
    std::optional<Digest>                     published_digest; // digest of the last snapshot we published
    std::int64_t                              published_seq = -1;
    std::string                               published_ih;
    lt::torrent_handle                        own;
    std::map<std::string, lt::torrent_handle> fetched; // infohash hex -> handle
    std::int64_t                              best_seen_seq = -1;
    std::string                               best_seen_ih;
    std::chrono::steady_clock::time_point     last_put;
    bool                                      put_failed = false; // last head put reached no DHT node: retry next cycle

    static auto make_settings(const TorrentOptions& o) -> lt::settings_pack
    {
        lt::settings_pack sp;
        if (o.bind.empty()) {
            sp.set_str(lt::settings_pack::listen_interfaces,
                       "0.0.0.0:" + std::to_string(o.port) + ",[::]:" + std::to_string(o.port));
        } else {
            sp.set_str(lt::settings_pack::listen_interfaces, o.bind + ":" + std::to_string(o.port));
            sp.set_str(lt::settings_pack::outgoing_interfaces, o.bind);
        }
        sp.set_bool(lt::settings_pack::enable_dht, true);
        sp.set_bool(lt::settings_pack::enable_lsd, true);  // peers on the same LAN find each other without the DHT
        sp.set_bool(lt::settings_pack::enable_upnp, true); // ask home routers for a port mapping
        sp.set_bool(lt::settings_pack::enable_natpmp, true);
        // Public DHT: bootstrap through well-known routers. Router nodes are never put in the routing table,
        // so a private DHT (local_dht) instead adds its peers as ordinary nodes in the constructor.
        std::string bs;
        if (!o.local_dht) {
            for (const auto& b : o.bootstrap) {
                bs += (bs.empty() ? "" : ",") + b;
            }
        }
        sp.set_str(lt::settings_pack::dht_bootstrap_nodes, bs);
        if (o.local_dht) {
            sp.set_bool(lt::settings_pack::dht_restrict_routing_ips, false);
            sp.set_bool(lt::settings_pack::dht_restrict_search_ips, false);
            sp.set_bool(lt::settings_pack::dht_ignore_dark_internet, false);
            sp.set_bool(lt::settings_pack::dht_prefer_verified_node_ids, false);
            sp.set_bool(lt::settings_pack::allow_multiple_connections_per_ip, true);
        }
        sp.set_int(lt::settings_pack::alert_mask,
                   lt::alert_category::status | lt::alert_category::dht | lt::alert_category::error);
        return sp;
    }

    TorrentSync(Vault& vault, std::mutex& m, Metrics* metrics, fs::path d, TorrentOptions o)
        : vault_(&vault), lock_(&m), met(metrics), dir(std::move(d)), opt(std::move(o)), ses(make_settings(opt))
    {
        if (vault_->role != Role::Member) {
            throw std::runtime_error("the torrent transport is for members (storage nodes hold no head key)");
        }
        fs::create_directories(dir / "snaps");
        kick_local();
        std::array<char, kKeyBytes> seed{};
        std::memcpy(seed.data(), vault.keys.bep_seed.data(), seed.size());
        auto [p, s] = lt::dht::ed25519_create_keypair(seed);
        pk          = p.bytes;
        sk          = s.bytes;
    }
    // Private DHT only: (re)add configured peers as ordinary nodes. libtorrent pings them; a peer that was not
    // up yet gets another chance on the next cycle. Use LAN addresses: the DHT ignores loopback nodes.
    void kick_local()
    {
        if (!opt.local_dht) {
            return;
        }
        for (auto& b : opt.bootstrap) {
            if (auto c = b.rfind(':'); c != std::string::npos) {
                ses.add_dht_node({b.substr(0, c), std::stoi(b.substr(c + 1))});
            }
        }
    }
    [[nodiscard]] auto head_key_hex() const -> std::string
    {
        return hex(bytes_of(std::string_view(pk.data(), pk.size())));
    }

    // A head is worth putting only if it beats every head we have seen, or refreshes the one that is ours.
    // An equal seq with different content cannot persist: merging the visible head into our state raises our sum.
    [[nodiscard]] auto should_put(std::int64_t seq, const std::string& ih) const -> bool
    {
        return seq > best_seen_seq || (seq == best_seen_seq && ih == best_seen_ih);
    }
    // Publish a new snapshot only if our state changed since the last one. Re-put the head every 30 min anyway,
    // because DHT nodes drop BEP 44 items after about two hours.
    void publish_if_changed()
    {
        Digest       d{};
        std::int64_t seq = 0;
        Writer       w;
        std::string  name;
        {
            std::scoped_lock l(*lock_);
            d   = vault_->st.digest();
            seq = static_cast<std::int64_t>(vault_->st.lamport_sum());
            if (published_digest && *published_digest == d) {
                bool refresh = std::chrono::steady_clock::now() - last_put > kHeadRefresh;
                if ((put_failed || refresh) && !published_ih.empty() && should_put(published_seq, published_ih)) {
                    put_head(published_ih, published_seq);
                }
                return;
            }
            if (seq <= best_seen_seq) {
                published_digest = d;
                return;
            } // an equal or newer head is already out there
            auto recs = vault_->st.all();
            if (recs.empty()) {
                return;
            }
            w.u32(wire_count(recs.size()));
            for (auto& r : recs) {
                w.blob(encode(r));
            }
        }
        name      = "snap-" + std::to_string(seq) + "-" + hex(vault_->dev.pk).substr(0, kNameDevChars) + ".raaz";
        auto path = dir / "snaps" / name;
        {
            std::ofstream f(path, std::ios::binary);
            auto          text = chars_of(w.b);
            f.write(text.data(), static_cast<std::streamsize>(text.size()));
        }
#if LIBTORRENT_VERSION_NUM >= 20100
        auto               files = lt::list_files(path.string());
        lt::create_torrent ct(std::move(files), 0, lt::create_torrent::v1_only);
#else
        lt::file_storage fsr;
        lt::add_files(fsr, path.string());
        lt::create_torrent ct(fsr, 0, lt::create_torrent::v1_only);
#endif
        lt::error_code ec;
        lt::set_piece_hashes(ct, path.parent_path().string(), ec);
        if (ec) {
            log_torrent("hashing failed: " + ec.message());
            return;
        }
        std::vector<char> buf;
        lt::bencode(std::back_inserter(buf), ct.generate());
        lt::add_torrent_params p;
        p.ti = std::make_shared<lt::torrent_info>(buf.data(), static_cast<int>(buf.size()), ec);
        if (ec) {
            log_torrent("torrent info: " + ec.message());
            return;
        }
        p.save_path = path.parent_path().string();
        p.flags |= lt::torrent_flags::seed_mode; // we just wrote the file: skip re-checking it
        auto        h1 = p.ti->info_hashes().v1;
        std::string ih = hex(bytes_of(std::string_view(h1.data(), kInfohashBytes)));
        if (own.is_valid() && ih != published_ih) {
            ses.remove_torrent(own, lt::session::delete_files);
        }
        own              = ses.add_torrent(p);
        published_digest = d;
        published_seq    = seq;
        published_ih     = ih;
        if (seq > best_seen_seq) {
            best_seen_seq = seq;
            best_seen_ih  = ih;
        }
        put_head(ih, seq);
        if (met != nullptr) {
            met->snapshots_published++;
        }
        log_torrent("published snapshot seq " + std::to_string(seq) + " infohash " + ih);
    }

    void put_head(const std::string& ih_hex, std::int64_t seq)
    {
        kick_local();
        put_failed = false;
        auto ihb   = unhex(ih_hex);
        last_put   = std::chrono::steady_clock::now();
        auto pkc   = pk;
        auto skc   = sk; // the callback runs on libtorrent's thread: capture copies, touch no Store
        ses.dht_put_item(
            pk,
            [ihb, seq, pkc, skc](lt::entry& e, std::array<char, kSignatureBytes>& sig, std::int64_t& s,
                                 std::string const& salt) -> void {
                e       = lt::entry(lt::entry::dictionary_t);
                e["v"]  = 1;
                e["ih"] = std::string(ihb.begin(), ihb.end());
                s       = seq;
                std::vector<char> buf;
                lt::bencode(std::back_inserter(buf), e);
                auto sg = lt::dht::sign_mutable_item(buf, salt, lt::dht::sequence_number(s),
                                                     lt::dht::public_key(pkc.data()), lt::dht::secret_key(skc.data()));
                sig     = sg.bytes;
            },
            std::string(kHeadSalt));
    }

    void fetch_head()
    {
        kick_local();
        ses.dht_get_item(pk, std::string(kHeadSalt));
    }

    // Drive alerts. Returns records merged in this call.
    auto poll() -> size_t
    {
        size_t                  merged = 0;
        std::vector<lt::alert*> alerts;
        ses.pop_alerts(&alerts);
        for (auto* a : alerts) {
            if (auto* m = lt::alert_cast<lt::dht_mutable_item_alert>(a)) {
                if (m->key != pk || m->salt != kHeadSalt || m->item.type() != lt::entry::dictionary_t) {
                    continue;
                }
                auto* ih = m->item.find_key("ih");
                if ((ih == nullptr) || ih->type() != lt::entry::string_t || ih->string().size() != kInfohashBytes) {
                    continue;
                }
                std::string hexih = hex(bytes_of(ih->string()));
                if (met != nullptr) {
                    met->heads_seen++;
                }
                if (m->seq < best_seen_seq || m->seq < published_seq) {
                    continue;
                }
                if (m->seq == best_seen_seq && hexih == best_seen_ih) {
                    continue;
                }
                if (m->seq > best_seen_seq) {
                    best_seen_seq = m->seq;
                    best_seen_ih  = hexih;
                }
                if (hexih == published_ih || fetched.contains(hexih)) {
                    continue;
                }
                lt::error_code ec;
                auto           p = lt::parse_magnet_uri("magnet:?xt=urn:btih:" + hexih, ec);
                if (ec) {
                    continue;
                }
                p.save_path    = (dir / "snaps").string();
                fetched[hexih] = ses.add_torrent(p);
                log_torrent("head seq " + std::to_string(m->seq) + " -> fetching " + hexih);
            } else if (auto* f = lt::alert_cast<lt::torrent_finished_alert>(a)) {
                if (f->handle == own) {
                    continue;
                }
                auto st   = f->handle.status();
                auto path = dir / "snaps" / st.name;
                if (path.extension() != ".raaz") {
                    continue;
                }
                size_t n = ingest(path);
                merged += n;
                if (met != nullptr) {
                    met->snapshots_ingested++;
                }
                log_torrent("merged " + std::to_string(n) + " new records from " + st.name);
                prune_fetched(f->handle);
            } else if (auto* pa = lt::alert_cast<lt::dht_put_alert>(a)) {
                if (pa->public_key == pk && pa->seq == published_seq && pa->num_success == 0 &&
                    should_put(published_seq, published_ih)) {
                    put_failed = true;
                }
                if (opt.verbose) {
                    log_torrent("head put stored on " + std::to_string(pa->num_success) + " DHT nodes (seq " +
                                std::to_string(pa->seq) + ")");
                }
            } else if (opt.verbose && ((lt::alert_cast<lt::dht_bootstrap_alert>(a) != nullptr) ||
                                       a->category() & lt::alert_category::error)) {
                log_torrent(a->message());
            }
        }
        return merged;
    }

    // Keep seeding the snapshot we just merged (it helps other members); drop older downloaded ones.
    void prune_fetched(const lt::torrent_handle& keep)
    {
        for (auto it = fetched.begin(); it != fetched.end();) {
            if (it->second != keep && it->second.is_valid() && it->second.status().is_finished) {
                ses.remove_torrent(it->second, lt::session::delete_files);
                it = fetched.erase(it);
            } else {
                ++it;
            }
        }
    }

    [[nodiscard]] auto ingest(const fs::path& path) const -> size_t
    {
        std::ifstream f(path, std::ios::binary);
        Bytes         b((std::istreambuf_iterator<char>(f)), {});
        Reader        rd{.s = b};
        uint32_t      n = rd.u32();
        size_t        m = 0;
        if (n > kMaxSnapshotRecs) {
            return 0;
        }
        for (uint32_t i = 0; i < n && rd.ok; i++) {
            auto w = rd.blob();
            auto r = decode(w);
            if (!r || !acceptable(*r, vault_->keys)) {
                continue; // verify signature, certificate and decrypt outside the lock
            }
            std::scoped_lock l(*lock_);
            if (vault_->st.put_if_newer(*r)) {
                m++;
            }
        }
        if (met != nullptr) {
            met->records_in += m;
        }
        return m;
    }
};

// Daemon thread: poll alerts continuously; publish and look up the head every `interval` seconds.
inline void torrent_loop(const std::stop_token& st, TorrentSync& ts, int interval)
{
    auto next = std::chrono::steady_clock::now() + kBootstrapDelay;
    while (!st.stop_requested()) {
        ts.poll();
        if (std::chrono::steady_clock::now() >= next) {
            ts.fetch_head();
            ts.publish_if_changed();
            next = std::chrono::steady_clock::now() + std::chrono::seconds(interval);
        }
        std::this_thread::sleep_for(kPollPeriod);
    }
}
} // namespace raaz
