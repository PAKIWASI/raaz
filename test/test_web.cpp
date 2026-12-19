// Localhost Web UI and REST API (src/web.hpp).
#include "common.hpp"
#include "helpers.hpp"
#include "metrics.hpp"
#include "net.hpp"
#include "sync.hpp"
#include "utest.h"
#include "vault.hpp"
#include "web.hpp"
#include <array>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <mutex>
#include <netinet/in.h>
#include <optional>
#include <string>
#include <string_view>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>

using namespace raaz;
using namespace raaz::test;

namespace {

auto make_ctx(Vault& v, std::mutex& dbm, Metrics& met, Peers& peers, uint16_t port = 8080) -> WebContext
{
    return WebContext{
        .vault     = &v,
        .dbm       = &dbm,
        .metrics   = &met,
        .peers     = &peers,
        .port      = port,
        .token     = random_hex(kUiTokenBytes),
        .csp_nonce = random_hex(kCspNonceBytes),
    };
}

auto make_req(const std::string& method, const std::string& path, const std::string& token = "",
              const std::string& body = "", uint16_t port = 8080, const std::string& query = "") -> HttpRequest
{
    HttpRequest r;
    r.method          = method;
    r.path            = path;
    r.query           = query;
    r.headers["host"] = "127.0.0.1:" + std::to_string(port);
    if (!token.empty()) {
        r.headers["authorization"] = "Bearer " + token;
    }
    r.body = body;
    return r;
}

auto find_header(const HttpResponse& resp, std::string_view name) -> std::optional<std::string_view>
{
    for (const auto& [k, v] : resp.extra_headers) {
        if (k == name) {
            return v;
        }
    }
    return std::nullopt;
}

} // namespace

UTEST(web, json_quote_escapes_control_chars_and_preserves_utf8)
{
    std::string raw    = "a\"b\\c\nd\re\tf\x01"
                         "é";
    std::string quoted = json_quote(raw);
    ASSERT_STREQ(R"("a\"b\\c\nd\re\tf\u0001é")", quoted.c_str());
}

UTEST(web, json_parse_handles_escapes_and_surrogate_pairs)
{
    auto obj = parse_json_object(R"( { "title" : "a\"b\\c\n\/d", "emoji" : "\uD83D\uDD11", "ascii" : "\u0041" } )");
    ASSERT_TRUE(obj.has_value());
    if (!obj) {
        return;
    }
    ASSERT_EQ(size_t{3}, obj->size());
    ASSERT_STREQ("a\"b\\c\n/d", (*obj)["title"].c_str());
    ASSERT_STREQ("\xF0\x9F\x94\x91", (*obj)["emoji"].c_str()); // U+1F511 KEY
    ASSERT_STREQ("A", (*obj)["ascii"].c_str());
}

UTEST(web, json_parse_rejects_malformed_objects)
{
    ASSERT_FALSE(parse_json_object("").has_value());
    ASSERT_FALSE(parse_json_object("[]").has_value());
    ASSERT_FALSE(parse_json_object(R"({"a":1})").has_value());
    ASSERT_FALSE(parse_json_object(R"({"a":{"b":"c"}})").has_value());
    ASSERT_FALSE(parse_json_object(R"({"a":"1","a":"2"})").has_value());
    ASSERT_FALSE(parse_json_object(R"({"a":"1",})").has_value());
    ASSERT_FALSE(parse_json_object(R"({"a":"1"} trailing)").has_value());
    ASSERT_FALSE(parse_json_object("{\"a\":\"\x01\"}").has_value());
    ASSERT_FALSE(parse_json_object(R"({"a":"\uD83D"})").has_value());
    ASSERT_FALSE(parse_json_object(R"({"a":"\uDD11"})").has_value());
    ASSERT_FALSE(parse_json_object(R"({"a":"\q"})").has_value());
}

UTEST(web, parse_id_hex_is_strict)
{
    Id   id     = new_id();
    auto parsed = parse_id_hex(hex(id));
    ASSERT_TRUE(parsed.has_value());
    if (parsed) {
        ASSERT_TRUE(*parsed == id);
    }
    ASSERT_FALSE(parse_id_hex("").has_value());
    ASSERT_FALSE(parse_id_hex("abcd").has_value());
    std::string bad = hex(id);
    bad[0]          = 'g';
    ASSERT_FALSE(parse_id_hex(bad).has_value());
    ASSERT_FALSE(parse_id_hex(hex(id) + "00").has_value());
}

UTEST(web, http_parse_valid_and_invalid_requests)
{
    std::string raw = "POST /api/entries?x=1 HTTP/1.1\r\n"
                      "Host: 127.0.0.1:8080\r\n"
                      "Content-Length: 13\r\n"
                      "\r\n"
                      R"({"title":"a"})";
    auto        req = parse_http_request(raw);
    ASSERT_TRUE(req.has_value());
    if (!req) {
        return;
    }
    ASSERT_STREQ("POST", req->method.c_str());
    ASSERT_STREQ("/api/entries", req->path.c_str());
    ASSERT_STREQ("x=1", req->query.c_str());
    ASSERT_STREQ(R"({"title":"a"})", req->body.c_str());

    // Duplicate Host rejected
    auto dup_host = parse_http_request("GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n");
    ASSERT_FALSE(dup_host.has_value());
    ASSERT_EQ(kHttpBadRequest, dup_host.error());

    // Duplicate Content-Length rejected
    auto dup_cl = parse_http_request("POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 0\r\nContent-Length: 0\r\n\r\n");
    ASSERT_FALSE(dup_cl.has_value());
    ASSERT_EQ(kHttpBadRequest, dup_cl.error());

    // Transfer-Encoding rejected
    auto chunked = parse_http_request("POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n");
    ASSERT_FALSE(chunked.has_value());
    ASSERT_EQ(kHttpNotImplemented, chunked.error());

    // Oversized Content-Length rejected
    auto huge = parse_http_request("POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 999999\r\n\r\n");
    ASSERT_FALSE(huge.has_value());
    ASSERT_EQ(kHttpPayloadTooLarge, huge.error());

    // Negative / non-numeric Content-Length rejected
    auto neg = parse_http_request("POST / HTTP/1.1\r\nHost: a\r\nContent-Length: -1\r\n\r\n");
    ASSERT_FALSE(neg.has_value());
    ASSERT_EQ(kHttpBadRequest, neg.error());
}

UTEST(web, security_headers_host_origin_and_token_checks)
{
    TempDir    dir;
    Vault      v = new_vault(dir.file("v.db"));
    std::mutex dbm;
    Metrics    met;
    Peers      peers;
    WebContext ctx = make_ctx(v, dbm, met, peers);

    // Missing Host -> 403
    HttpRequest no_host;
    no_host.method = "GET";
    no_host.path   = "/api/status";
    ASSERT_EQ(kHttpForbidden, handle_web_request(no_host, ctx).status);

    // DNS rebinding Host -> 403
    HttpRequest bad_host     = make_req("GET", "/api/status", ctx.token);
    bad_host.headers["host"] = "evil.example:8080";
    ASSERT_EQ(kHttpForbidden, handle_web_request(bad_host, ctx).status);

    // Cross-origin POST -> 403
    HttpRequest bad_origin       = make_req("POST", "/api/entries", ctx.token, R"({"title":"x"})");
    bad_origin.headers["origin"] = "https://evil.example";
    ASSERT_EQ(kHttpForbidden, handle_web_request(bad_origin, ctx).status);

    // Missing or bad token -> 401
    ASSERT_EQ(kHttpUnauthorized, handle_web_request(make_req("GET", "/api/status"), ctx).status);
    ASSERT_EQ(kHttpUnauthorized, handle_web_request(make_req("GET", "/api/status", "wrong"), ctx).status);

    // ?token= is never accepted on /api/*
    ASSERT_EQ(kHttpUnauthorized,
              handle_web_request(make_req("GET", "/api/status", "", "", 8080, "token=" + ctx.token), ctx).status);

    // CSP nonce and no-store headers are present
    HttpResponse page = handle_web_request(make_req("GET", "/"), ctx);
    ASSERT_EQ(kHttpOk, page.status);
    ASSERT_TRUE(page.body.find(kCspPlaceholder) == std::string::npos);
    ASSERT_TRUE(page.body.find(ctx.csp_nonce) != std::string::npos);
    std::string wire = format_http_response(page, ctx.csp_nonce);
    ASSERT_TRUE(wire.find("Cache-Control: no-store\r\n") != std::string::npos);
    ASSERT_TRUE(wire.find("script-src 'nonce-" + ctx.csp_nonce + "'") != std::string::npos);
}

UTEST(web, cookie_exchange_and_logout)
{
    TempDir    dir;
    Vault      v = new_vault(dir.file("v.db"));
    std::mutex dbm;
    Metrics    met;
    Peers      peers;
    WebContext ctx = make_ctx(v, dbm, met, peers);

    // Bad query token -> 401
    ASSERT_EQ(kHttpUnauthorized, handle_web_request(make_req("GET", "/", "", "", 8080, "token=bad"), ctx).status);

    // Valid query token -> 303 redirect + HttpOnly SameSite=Strict cookie
    HttpResponse redir = handle_web_request(make_req("GET", "/", "", "", 8080, "token=" + ctx.token), ctx);
    ASSERT_EQ(kHttpSeeOther, redir.status);
    auto loc = find_header(redir, "Location");
    ASSERT_TRUE(loc.has_value());
    if (loc) {
        std::string loc_str(*loc);
        ASSERT_STREQ("/", loc_str.c_str());
    }
    auto set_cookie = find_header(redir, "Set-Cookie");
    ASSERT_TRUE(set_cookie.has_value());
    if (set_cookie) {
        ASSERT_TRUE(set_cookie->find("HttpOnly") != std::string_view::npos);
        ASSERT_TRUE(set_cookie->find("SameSite=Strict") != std::string_view::npos);
    }

    // Cookie authorizes /api/status
    HttpRequest with_cookie       = make_req("GET", "/api/status");
    with_cookie.headers["cookie"] = "other=1; raaz_session=" + ctx.token;
    ASSERT_EQ(kHttpOk, handle_web_request(with_cookie, ctx).status);

    // POST /api/auth sets cookie
    HttpResponse auth_ok =
        handle_web_request(make_req("POST", "/api/auth", "", R"({"token":)" + json_quote(ctx.token) + "}"), ctx);
    ASSERT_EQ(kHttpOk, auth_ok.status);
    ASSERT_TRUE(find_header(auth_ok, "Set-Cookie").has_value());

    // POST /api/logout clears cookie
    HttpResponse out = handle_web_request(make_req("POST", "/api/logout", ctx.token), ctx);
    ASSERT_EQ(kHttpOk, out.status);
    auto cleared = find_header(out, "Set-Cookie");
    ASSERT_TRUE(cleared.has_value());
    if (cleared) {
        ASSERT_TRUE(cleared->find("Max-Age=0") != std::string_view::npos);
    }
}

UTEST(web, storage_node_is_read_only)
{
    TempDir    dir;
    Vault      owner  = new_vault(dir.file("owner.db"));
    Vault      anchor = new_anchor(owner, dir.file("anchor.db"));
    std::mutex dbm;
    Metrics    met;
    Peers      peers;
    WebContext ctx = make_ctx(anchor, dbm, met, peers);

    HttpResponse st = handle_web_request(make_req("GET", "/api/status", ctx.token), ctx);
    ASSERT_EQ(kHttpOk, st.status);
    ASSERT_TRUE(st.body.find(R"("role":"storage")") != std::string::npos);

    ASSERT_EQ(kHttpForbidden, handle_web_request(make_req("GET", "/api/entries", ctx.token), ctx).status);
    ASSERT_EQ(kHttpForbidden,
              handle_web_request(make_req("POST", "/api/entries", ctx.token, R"({"title":"x"})"), ctx).status);
    ASSERT_EQ(kHttpForbidden,
              handle_web_request(make_req("GET", "/api/entries/" + hex(new_id()), ctx.token), ctx).status);
    ASSERT_EQ(kHttpForbidden, handle_web_request(make_req("POST", "/api/invites/member", ctx.token), ctx).status);
    ASSERT_EQ(kHttpForbidden, handle_web_request(make_req("POST", "/api/invites/storage", ctx.token), ctx).status);
}

UTEST(web, member_crud_lifecycle_and_invites)
{
    TempDir    dir;
    Vault      v = new_vault(dir.file("v.db"));
    std::mutex dbm;
    Metrics    met;
    Peers      peers;
    peers.add("127.0.0.1", 7001);
    WebContext ctx = make_ctx(v, dbm, met, peers);

    // Status includes peer
    HttpResponse st = handle_web_request(make_req("GET", "/api/status", ctx.token), ctx);
    ASSERT_EQ(kHttpOk, st.status);
    ASSERT_TRUE(st.body.find(R"("role":"member")") != std::string::npos);
    ASSERT_TRUE(st.body.find(R"("host":"127.0.0.1","port":7001)") != std::string::npos);

    // Create entry with url and notes
    std::string create_body =
        R"({"title":"github","user":"alice","pass":"s3cret!","url":"https://github.com","notes":"2fa backup"})";
    HttpResponse created = handle_web_request(make_req("POST", "/api/entries", ctx.token, create_body), ctx);
    ASSERT_EQ(kHttpCreated, created.status);
    auto id_pos = created.body.find(R"("id":")");
    ASSERT_TRUE(id_pos != std::string::npos);
    std::string id_hex = created.body.substr(id_pos + 6, kIdBytes * 2);
    ASSERT_TRUE(parse_id_hex(id_hex).has_value());

    // Bulk list omits pass and notes
    HttpResponse list = handle_web_request(make_req("GET", "/api/entries", ctx.token), ctx);
    ASSERT_EQ(kHttpOk, list.status);
    ASSERT_TRUE(list.body.find("github") != std::string::npos);
    ASSERT_TRUE(list.body.find("s3cret!") == std::string::npos);
    ASSERT_TRUE(list.body.find("2fa backup") == std::string::npos);

    // Single GET returns full entry including pass and notes
    HttpResponse full = handle_web_request(make_req("GET", "/api/entries/" + id_hex, ctx.token), ctx);
    ASSERT_EQ(kHttpOk, full.status);
    ASSERT_TRUE(full.body.find("s3cret!") != std::string::npos);
    ASSERT_TRUE(full.body.find("2fa backup") != std::string::npos);
    ASSERT_TRUE(full.body.find(R"("lamport":1)") != std::string::npos);

    // PUT updates in place (same id, bumped lamport)
    std::string  update_body = R"({"title":"github","user":"alice2","pass":"newpw","url":"","notes":"updated"})";
    HttpResponse updated = handle_web_request(make_req("PUT", "/api/entries/" + id_hex, ctx.token, update_body), ctx);
    ASSERT_EQ(kHttpOk, updated.status);
    ASSERT_TRUE(updated.body.find(id_hex) != std::string::npos);
    ASSERT_TRUE(updated.body.find(R"("lamport":2)") != std::string::npos);

    HttpResponse full2 = handle_web_request(make_req("GET", "/api/entries/" + id_hex, ctx.token), ctx);
    ASSERT_EQ(kHttpOk, full2.status);
    ASSERT_TRUE(full2.body.find("newpw") != std::string::npos);
    ASSERT_TRUE(full2.body.find("updated") != std::string::npos);

    // DELETE writes tombstone and subsequent GET/DELETE return 404
    ASSERT_EQ(kHttpOk, handle_web_request(make_req("DELETE", "/api/entries/" + id_hex, ctx.token), ctx).status);
    ASSERT_EQ(kHttpNotFound, handle_web_request(make_req("GET", "/api/entries/" + id_hex, ctx.token), ctx).status);
    ASSERT_EQ(kHttpNotFound, handle_web_request(make_req("DELETE", "/api/entries/" + id_hex, ctx.token), ctx).status);

    // Empty title rejected
    ASSERT_EQ(kHttpBadRequest,
              handle_web_request(make_req("POST", "/api/entries", ctx.token, R"({"title":""})"), ctx).status);

    // Invites return expected hex lengths
    HttpResponse minv = handle_web_request(make_req("POST", "/api/invites/member", ctx.token), ctx);
    ASSERT_EQ(kHttpOk, minv.status);
    auto minv_obj = parse_json_object(minv.body);
    ASSERT_TRUE(minv_obj.has_value());
    if (minv_obj) {
        ASSERT_EQ(kInviteLen * 2, (*minv_obj)["invite"].size());
    }
    HttpResponse sinv = handle_web_request(make_req("POST", "/api/invites/storage", ctx.token), ctx);
    ASSERT_EQ(kHttpOk, sinv.status);
    auto sinv_obj = parse_json_object(sinv.body);
    ASSERT_TRUE(sinv_obj.has_value());
    if (sinv_obj) {
        ASSERT_EQ(kStorageInviteLen * 2, (*sinv_obj)["invite"].size());
    }
}

UTEST(web, loopback_server_round_trip)
{
    TempDir    dir;
    Vault      v = new_vault(dir.file("v.db"));
    std::mutex dbm;
    Metrics    met;
    Peers      peers;

    int lfd = http_listen("127.0.0.1", 0);
    ASSERT_TRUE(lfd >= 0);
    sockaddr_in addr{};
    socklen_t   len = sizeof addr;
    ASSERT_EQ(0, getsockname(lfd, as_sockaddr(&addr), &len));
    uint16_t port = ntohs(addr.sin_port);

    WebContext   ctx = make_ctx(v, dbm, met, peers, port);
    std::jthread srv(web_loop, lfd, std::ref(ctx));

    int cfd = tcp_connect("127.0.0.1", port);
    ASSERT_TRUE(cfd >= 0);
    std::string req = "GET /api/status HTTP/1.1\r\n"
                      "Host: 127.0.0.1:" +
                      std::to_string(port) +
                      "\r\n"
                      "Authorization: Bearer " +
                      ctx.token + "\r\n\r\n";
    ASSERT_TRUE(write_full(cfd, bytes_of(req)));

    std::string            resp;
    std::array<char, 4096> buf{};
    ssize_t                n = 0;
    while ((n = recv(cfd, buf.data(), buf.size(), 0)) > 0) {
        resp.append(buf.data(), static_cast<size_t>(n));
    }
    close(cfd);

    srv.request_stop();
    srv.join();

    ASSERT_TRUE(resp.starts_with("HTTP/1.1 200 OK\r\n"));
    ASSERT_TRUE(resp.find(R"("role":"member")") != std::string::npos);
}
