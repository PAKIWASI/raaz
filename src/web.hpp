#pragma once
// Localhost-only Web UI and JSON REST API for the raaz daemon.
// Never bind this listener to a non-loopback address: raaz has no TLS.
#include "common.hpp"
#include "metrics.hpp"
#include "net.hpp"
#include "record.hpp"
#include "sync.hpp"
#include "vault.hpp"
#include "web_ui.hpp"
#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <format>
#include <map>
#include <mutex>
#include <optional>
#include <sodium/randombytes.h>
#include <sodium/utils.h>
#include <stop_token>
#include <string>
#include <string_view>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
#include <utility>
#include <vector>

namespace raaz {

inline constexpr size_t           kUiTokenBytes        = 32;
inline constexpr size_t           kCspNonceBytes       = 16;
inline constexpr int              kUiHttpTimeoutSecs   = 5;
inline constexpr size_t           kMaxHttpHeaderBytes  = 8192;
inline constexpr size_t           kMaxHttpBodyBytes    = 65536;
inline constexpr size_t           kMaxHttpHeaders      = 64;
inline constexpr size_t           kMaxJsonStringBytes  = 65536;
inline constexpr size_t           kRecvChunkBytes      = 4096;
inline constexpr size_t           kUnicodeEscapeDigits = 4;
inline constexpr size_t           kHeaderSepBytes      = 4;
inline constexpr unsigned         kAsciiCtrlEnd        = 0x20U;
inline constexpr unsigned         kAsciiDel            = 0x7FU;
inline constexpr unsigned         kAsciiLowerBit       = 0x20U;
inline constexpr unsigned         kNibbleMask          = 0x0FU;
inline constexpr unsigned         kNibbleShift         = 4U;
inline constexpr int              kHexBase             = 10;
inline constexpr unsigned         kHexRadix            = 16U;
inline constexpr unsigned         kUtf8Max1            = 0x7FU;
inline constexpr unsigned         kUtf8Max2            = 0x7FFU;
inline constexpr unsigned         kUtf8Max3            = 0xFFFFU;
inline constexpr unsigned         kUtf8Max4            = 0x10FFFFU;
inline constexpr unsigned         kUtf8Lead2           = 0xC0U;
inline constexpr unsigned         kUtf8Lead3           = 0xE0U;
inline constexpr unsigned         kUtf8Lead4           = 0xF0U;
inline constexpr unsigned         kUtf8Cont            = 0x80U;
inline constexpr unsigned         kUtf8ContMask        = 0x3FU;
inline constexpr unsigned         kUtf8Shift1          = 6U;
inline constexpr unsigned         kUtf8Shift2          = 12U;
inline constexpr unsigned         kUtf8Shift3          = 18U;
inline constexpr unsigned         kSurrogateHighStart  = 0xD800U;
inline constexpr unsigned         kSurrogateHighEnd    = 0xDBFFU;
inline constexpr unsigned         kSurrogateLowStart   = 0xDC00U;
inline constexpr unsigned         kSurrogateLowEnd     = 0xDFFFU;
inline constexpr unsigned         kSurrogateBase       = 0x10000U;
inline constexpr unsigned         kSurrogateShift      = 10U;
inline constexpr unsigned         kSurrogateMask       = 0x3FFU;
inline constexpr int              kHttpOk              = 200;
inline constexpr int              kHttpCreated         = 201;
inline constexpr int              kHttpSeeOther        = 303;
inline constexpr int              kHttpBadRequest      = 400;
inline constexpr int              kHttpUnauthorized    = 401;
inline constexpr int              kHttpForbidden       = 403;
inline constexpr int              kHttpNotFound        = 404;
inline constexpr int              kHttpMethodNotAllow  = 405;
inline constexpr int              kHttpPayloadTooLarge = 413;
inline constexpr int              kHttpHeadersTooLarge = 431;
inline constexpr int              kHttpNotImplemented  = 501;
inline constexpr int              kDecBase             = 10;
inline constexpr std::string_view kCookieName          = "raaz_session";
inline constexpr std::string_view kBearerPrefix        = "Bearer ";
inline constexpr std::string_view kCspPlaceholder      = "{{CSP_NONCE}}";
inline constexpr std::string_view kEntriesPrefix       = "/api/entries/";
inline constexpr std::string_view kTokenParam          = "token=";

inline constexpr std::string_view kJsonContentType = "application/json; charset=utf-8";
inline constexpr std::string_view kHtmlContentType = "text/html; charset=utf-8";

// Character helpers

[[nodiscard]] inline auto ascii_lower(char c) -> char
{
    if (c >= 'A' && c <= 'Z') {
        return static_cast<char>(static_cast<unsigned char>(c) | kAsciiLowerBit);
    }
    return c;
}

[[nodiscard]] inline auto ascii_lower_str(std::string_view s) -> std::string
{
    std::string out;
    out.reserve(s.size());
    for (char c : s) {
        out.push_back(ascii_lower(c));
    }
    return out;
}

[[nodiscard]] inline auto trim_ows(std::string_view s) -> std::string_view
{
    while (!s.empty() && (s.front() == ' ' || s.front() == '\t')) {
        s.remove_prefix(1);
    }
    while (!s.empty() && (s.back() == ' ' || s.back() == '\t')) {
        s.remove_suffix(1);
    }
    return s;
}

[[nodiscard]] inline auto hex_digit(char c) -> int
{
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    char lc = ascii_lower(c);
    if (lc >= 'a' && lc <= 'f') {
        return (lc - 'a') + kHexBase;
    }
    return -1;
}

// Strict hex decoder for 16-byte entry ids (common.hpp::unhex is intentionally lenient).
[[nodiscard]] inline auto parse_id_hex(std::string_view s) -> std::optional<Id>
{
    if (s.size() != kIdBytes * 2) {
        return std::nullopt;
    }
    Id id{};
    for (size_t i = 0; i < kIdBytes; i++) {
        int hi = hex_digit(s[i * 2]);
        int lo = hex_digit(s[i * 2 + 1]);
        if (hi < 0 || lo < 0) {
            return std::nullopt;
        }
        unsigned byte = (static_cast<unsigned>(hi) << kNibbleShift) | static_cast<unsigned>(lo);
        id[i]         = static_cast<uint8_t>(byte);
    }
    return id;
}

[[nodiscard]] inline auto random_hex(size_t n_bytes) -> std::string
{
    Bytes raw(n_bytes);
    randombytes_buf(raw.data(), raw.size());
    std::string out = hex(raw);
    sodium_memzero(raw.data(), raw.size());
    return out;
}

[[nodiscard]] inline auto ct_equal(std::string_view a, std::string_view b) -> bool
{
    if (a.size() != b.size()) {
        return false;
    }
    if (a.empty()) {
        return true;
    }
    return sodium_memcmp(a.data(), b.data(), a.size()) == 0;
}

// JSON serializer and flat string-object parser

[[nodiscard]] inline auto json_quote(std::string_view s) -> std::string
{
    static constexpr std::string_view kHex = "0123456789abcdef";
    std::string                       out;
    out.reserve(s.size() + 2);
    out.push_back('"');
    for (char ch : s) {
        auto u = static_cast<unsigned>(static_cast<unsigned char>(ch));
        switch (ch) {
        case '"':
            out += "\\\"";
            break;
        case '\\':
            out += "\\\\";
            break;
        case '\b':
            out += "\\b";
            break;
        case '\f':
            out += "\\f";
            break;
        case '\n':
            out += "\\n";
            break;
        case '\r':
            out += "\\r";
            break;
        case '\t':
            out += "\\t";
            break;
        default:
            if (u < kAsciiCtrlEnd) {
                out += "\\u00";
                out.push_back(kHex[static_cast<size_t>((u >> kNibbleShift) & kNibbleMask)]);
                out.push_back(kHex[static_cast<size_t>(u & kNibbleMask)]);
            } else {
                out.push_back(ch);
            }
            break;
        }
    }
    out.push_back('"');
    return out;
}

inline void append_utf8(std::string& out, unsigned cp)
{
    if (cp <= kUtf8Max1) {
        out.push_back(static_cast<char>(cp));
    } else if (cp <= kUtf8Max2) {
        out.push_back(static_cast<char>(kUtf8Lead2 | (cp >> kUtf8Shift1)));
        out.push_back(static_cast<char>(kUtf8Cont | (cp & kUtf8ContMask)));
    } else if (cp <= kUtf8Max3) {
        out.push_back(static_cast<char>(kUtf8Lead3 | (cp >> kUtf8Shift2)));
        out.push_back(static_cast<char>(kUtf8Cont | ((cp >> kUtf8Shift1) & kUtf8ContMask)));
        out.push_back(static_cast<char>(kUtf8Cont | (cp & kUtf8ContMask)));
    } else if (cp <= kUtf8Max4) {
        out.push_back(static_cast<char>(kUtf8Lead4 | (cp >> kUtf8Shift3)));
        out.push_back(static_cast<char>(kUtf8Cont | ((cp >> kUtf8Shift2) & kUtf8ContMask)));
        out.push_back(static_cast<char>(kUtf8Cont | ((cp >> kUtf8Shift1) & kUtf8ContMask)));
        out.push_back(static_cast<char>(kUtf8Cont | (cp & kUtf8ContMask)));
    }
}

class JsonCursor {
    std::string_view s_;
    size_t           p_ = 0;

  public:
    explicit JsonCursor(std::string_view s) : s_(s) {}

    void skip_ws()
    {
        while (p_ < s_.size() && (s_[p_] == ' ' || s_[p_] == '\t' || s_[p_] == '\r' || s_[p_] == '\n')) {
            p_++;
        }
    }

    [[nodiscard]] auto at_end() const -> bool { return p_ >= s_.size(); }

    [[nodiscard]] auto peek() const -> char { return p_ < s_.size() ? s_[p_] : '\0'; }

    auto consume(char expected) -> bool
    {
        if (p_ < s_.size() && s_[p_] == expected) {
            p_++;
            return true;
        }
        return false;
    }

    [[nodiscard]] auto parse_hex4() -> std::optional<unsigned>
    {
        if (s_.size() - p_ < kUnicodeEscapeDigits) {
            return std::nullopt;
        }
        unsigned val = 0;
        for (size_t i = 0; i < kUnicodeEscapeDigits; i++) {
            int d = hex_digit(s_[p_ + i]);
            if (d < 0) {
                return std::nullopt;
            }
            val = (val * kHexRadix) + static_cast<unsigned>(d);
        }
        p_ += kUnicodeEscapeDigits;
        return val;
    }

    [[nodiscard]] auto parse_string() -> Result<std::string>
    {
        if (!consume('"')) {
            return std::unexpected(Err::Corrupt);
        }
        std::string out;
        while (p_ < s_.size()) {
            char c = s_[p_++];
            if (c == '"') {
                return out;
            }
            if (static_cast<unsigned char>(c) < kAsciiCtrlEnd) {
                return std::unexpected(Err::Corrupt);
            }
            if (c != '\\') {
                if (out.size() >= kMaxJsonStringBytes) {
                    return std::unexpected(Err::Corrupt);
                }
                out.push_back(c);
                continue;
            }
            if (p_ >= s_.size()) {
                return std::unexpected(Err::Corrupt);
            }
            char esc = s_[p_++];
            switch (esc) {
            case '"':
                out.push_back('"');
                break;
            case '\\':
                out.push_back('\\');
                break;
            case '/':
                out.push_back('/');
                break;
            case 'b':
                out.push_back('\b');
                break;
            case 'f':
                out.push_back('\f');
                break;
            case 'n':
                out.push_back('\n');
                break;
            case 'r':
                out.push_back('\r');
                break;
            case 't':
                out.push_back('\t');
                break;
            case 'u': {
                auto first = parse_hex4();
                if (!first) {
                    return std::unexpected(Err::Corrupt);
                }
                unsigned cp = *first;
                if (cp >= kSurrogateLowStart && cp <= kSurrogateLowEnd) {
                    return std::unexpected(Err::Corrupt);
                }
                if (cp >= kSurrogateHighStart && cp <= kSurrogateHighEnd) {
                    if (!consume('\\') || !consume('u')) {
                        return std::unexpected(Err::Corrupt);
                    }
                    auto second = parse_hex4();
                    if (!second || *second < kSurrogateLowStart || *second > kSurrogateLowEnd) {
                        return std::unexpected(Err::Corrupt);
                    }
                    unsigned hi = (cp - kSurrogateHighStart) << kSurrogateShift;
                    unsigned lo = (*second - kSurrogateLowStart) & kSurrogateMask;
                    cp          = kSurrogateBase + hi + lo;
                }
                append_utf8(out, cp);
                break;
            }
            default:
                return std::unexpected(Err::Corrupt);
            }
            if (out.size() > kMaxJsonStringBytes) {
                return std::unexpected(Err::Corrupt);
            }
        }
        return std::unexpected(Err::Corrupt);
    }
};

// Parse a flat JSON object whose values are strings (rejects duplicates, non-strings, trailing garbage).
[[nodiscard]] inline auto parse_json_object(std::string_view input) -> Result<std::map<std::string, std::string>>
{
    std::map<std::string, std::string> out;
    JsonCursor                         c(input);
    c.skip_ws();
    if (!c.consume('{')) {
        return std::unexpected(Err::Corrupt);
    }
    c.skip_ws();
    if (c.consume('}')) {
        c.skip_ws();
        if (!c.at_end()) {
            return std::unexpected(Err::Corrupt);
        }
        return out;
    }
    while (true) {
        c.skip_ws();
        auto key = c.parse_string();
        if (!key) {
            return std::unexpected(Err::Corrupt);
        }
        c.skip_ws();
        if (!c.consume(':')) {
            return std::unexpected(Err::Corrupt);
        }
        c.skip_ws();
        auto val = c.parse_string();
        if (!val) {
            return std::unexpected(Err::Corrupt);
        }
        if (!out.emplace(std::move(*key), std::move(*val)).second) {
            return std::unexpected(Err::Corrupt);
        }
        c.skip_ws();
        if (c.consume('}')) {
            break;
        }
        if (!c.consume(',')) {
            return std::unexpected(Err::Corrupt);
        }
    }
    c.skip_ws();
    if (!c.at_end()) {
        return std::unexpected(Err::Corrupt);
    }
    return out;
}

// HTTP/1.1 types, parser, and formatter

struct HttpRequest {
    std::string                        method;
    std::string                        path;
    std::string                        query;
    std::map<std::string, std::string> headers; // lowercased header names
    std::string                        body;

    [[nodiscard]] auto header(std::string_view lower_name) const -> std::optional<std::string_view>
    {
        auto it = headers.find(std::string(lower_name));
        if (it == headers.end()) {
            return std::nullopt;
        }
        return it->second;
    }
};

struct HttpResponse {
    int                                              status       = kHttpOk;
    std::string_view                                 content_type = kJsonContentType;
    std::vector<std::pair<std::string, std::string>> extra_headers;
    std::string                                      body;
};

[[nodiscard]] inline auto http_reason(int status) -> std::string_view
{
    switch (status) {
    case kHttpOk:
        return "OK";
    case kHttpCreated:
        return "Created";
    case kHttpSeeOther:
        return "See Other";
    case kHttpBadRequest:
        return "Bad Request";
    case kHttpUnauthorized:
        return "Unauthorized";
    case kHttpForbidden:
        return "Forbidden";
    case kHttpNotFound:
        return "Not Found";
    case kHttpMethodNotAllow:
        return "Method Not Allowed";
    case kHttpPayloadTooLarge:
        return "Payload Too Large";
    case kHttpHeadersTooLarge:
        return "Request Header Fields Too Large";
    case kHttpNotImplemented:
        return "Not Implemented";
    default:
        return "Error";
    }
}

[[nodiscard]] inline auto json_error(int status, std::string_view code, std::string_view msg) -> HttpResponse
{
    return HttpResponse{
        .status        = status,
        .content_type  = kJsonContentType,
        .extra_headers = {},
        .body          = R"({"error":)" + json_quote(code) + R"(,"message":)" + json_quote(msg) + "}",
    };
}

[[nodiscard]] inline auto parse_content_length(std::string_view val, size_t max_bytes) -> std::expected<size_t, int>
{
    if (val.empty()) {
        return std::unexpected(kHttpBadRequest);
    }
    size_t n = 0;
    for (char c : val) {
        if (c < '0' || c > '9') {
            return std::unexpected(kHttpBadRequest);
        }
        auto digit = static_cast<size_t>(c - '0');
        if (n > (max_bytes - digit) / static_cast<size_t>(kDecBase)) {
            return std::unexpected(kHttpPayloadTooLarge);
        }
        n = (n * static_cast<size_t>(kDecBase)) + digit;
    }
    return n;
}

[[nodiscard]] inline auto is_header_name_char(char c) -> bool
{
    auto u = static_cast<unsigned char>(c);
    return u > kAsciiCtrlEnd && u < kAsciiDel && c != ':';
}

[[nodiscard]] inline auto parse_http_headers(std::string_view head) -> std::expected<HttpRequest, int>
{
    HttpRequest req;
    size_t      line_end = head.find("\r\n");
    if (line_end == std::string_view::npos) {
        line_end = head.size();
    }
    std::string_view req_line = head.substr(0, line_end);
    size_t           sp1      = req_line.find(' ');
    if (sp1 == std::string_view::npos || sp1 == 0) {
        return std::unexpected(kHttpBadRequest);
    }
    size_t sp2 = req_line.find(' ', sp1 + 1);
    if (sp2 == std::string_view::npos || sp2 == sp1 + 1) {
        return std::unexpected(kHttpBadRequest);
    }
    if (req_line.find(' ', sp2 + 1) != std::string_view::npos) {
        return std::unexpected(kHttpBadRequest);
    }
    std::string_view version = req_line.substr(sp2 + 1);
    if (version != "HTTP/1.1" && version != "HTTP/1.0") {
        return std::unexpected(kHttpBadRequest);
    }
    std::string_view target = req_line.substr(sp1 + 1, sp2 - sp1 - 1);
    if (target.empty() || target.front() != '/') {
        return std::unexpected(kHttpBadRequest);
    }
    for (char c : target) {
        if (static_cast<unsigned char>(c) <= kAsciiCtrlEnd) {
            return std::unexpected(kHttpBadRequest);
        }
    }
    req.method   = std::string(req_line.substr(0, sp1));
    size_t q_pos = target.find('?');
    if (q_pos == std::string_view::npos) {
        req.path = std::string(target);
    } else {
        req.path  = std::string(target.substr(0, q_pos));
        req.query = std::string(target.substr(q_pos + 1));
    }

    size_t pos   = line_end < head.size() ? line_end + 2 : head.size();
    size_t count = 0;
    while (pos < head.size()) {
        size_t next = head.find("\r\n", pos);
        if (next == std::string_view::npos) {
            next = head.size();
        }
        std::string_view line = head.substr(pos, next - pos);
        pos                   = next < head.size() ? next + 2 : head.size();
        count++;
        if (count > kMaxHttpHeaders) {
            return std::unexpected(kHttpHeadersTooLarge);
        }
        size_t colon = line.find(':');
        if (colon == std::string_view::npos || colon == 0) {
            return std::unexpected(kHttpBadRequest);
        }
        std::string_view raw_name = line.substr(0, colon);
        for (char c : raw_name) {
            if (!is_header_name_char(c)) {
                return std::unexpected(kHttpBadRequest);
            }
        }
        std::string      name  = ascii_lower_str(raw_name);
        std::string_view value = trim_ows(line.substr(colon + 1));
        if (name == "transfer-encoding") {
            return std::unexpected(kHttpNotImplemented);
        }
        if ((name == "host" || name == "content-length") && req.headers.contains(name)) {
            return std::unexpected(kHttpBadRequest);
        }
        if (auto it = req.headers.find(name); it != req.headers.end()) {
            it->second += "; ";
            it->second += value;
        } else {
            req.headers.emplace(std::move(name), std::string(value));
        }
    }
    return req;
}

[[nodiscard]] inline auto parse_http_request(std::string_view raw) -> std::expected<HttpRequest, int>
{
    size_t sep = raw.find("\r\n\r\n");
    if (sep == std::string_view::npos) {
        return std::unexpected(kHttpBadRequest);
    }
    if (sep > kMaxHttpHeaderBytes) {
        return std::unexpected(kHttpHeadersTooLarge);
    }
    auto req = parse_http_headers(raw.substr(0, sep));
    if (!req) {
        return std::unexpected(req.error());
    }
    size_t content_len = 0;
    if (auto cl = req->header("content-length")) {
        auto parsed = parse_content_length(*cl, kMaxHttpBodyBytes);
        if (!parsed) {
            return std::unexpected(parsed.error());
        }
        content_len = *parsed;
    }
    std::string_view body = raw.substr(sep + kHeaderSepBytes);
    if (body.size() > kMaxHttpBodyBytes) {
        return std::unexpected(kHttpPayloadTooLarge);
    }
    if (body.size() != content_len) {
        return std::unexpected(kHttpBadRequest);
    }
    req->body = std::string(body);
    return *req;
}

[[nodiscard]] inline auto format_http_response(const HttpResponse& resp, std::string_view csp_nonce) -> std::string
{
    std::string out =
        std::format("HTTP/1.1 {} {}\r\n"
                    "Content-Type: {}\r\n"
                    "Content-Length: {}\r\n"
                    "Connection: close\r\n"
                    "Cache-Control: no-store\r\n"
                    "X-Content-Type-Options: nosniff\r\n"
                    "X-Frame-Options: DENY\r\n"
                    "Referrer-Policy: no-referrer\r\n"
                    "Content-Security-Policy: default-src 'none'; script-src 'nonce-{}'; style-src 'nonce-{}'; "
                    "connect-src 'self'; img-src 'self' data:; form-action 'self'; frame-ancestors 'none'\r\n",
                    resp.status, http_reason(resp.status), resp.content_type, resp.body.size(), csp_nonce, csp_nonce);
    for (const auto& [name, val] : resp.extra_headers) {
        out += name;
        out += ": ";
        out += val;
        out += "\r\n";
    }
    out += "\r\n";
    out += resp.body;
    return out;
}

// Security helpers

[[nodiscard]] inline auto valid_loopback_host(std::string_view host, uint16_t port) -> bool
{
    std::string lc   = ascii_lower_str(host);
    std::string pstr = std::to_string(port);
    return lc == "127.0.0.1:" + pstr || lc == "localhost:" + pstr;
}

[[nodiscard]] inline auto valid_loopback_origin(std::string_view origin, uint16_t port) -> bool
{
    std::string lc   = ascii_lower_str(origin);
    std::string pstr = std::to_string(port);
    return lc == "http://127.0.0.1:" + pstr || lc == "http://localhost:" + pstr;
}

[[nodiscard]] inline auto is_mutating_method(std::string_view method) -> bool
{
    return method == "POST" || method == "PUT" || method == "DELETE";
}

[[nodiscard]] inline auto cookie_value(std::string_view cookie_hdr, std::string_view target_name)
    -> std::optional<std::string_view>
{
    size_t pos = 0;
    while (pos <= cookie_hdr.size()) {
        size_t           semi = cookie_hdr.find(';', pos);
        std::string_view part =
            semi == std::string_view::npos ? cookie_hdr.substr(pos) : cookie_hdr.substr(pos, semi - pos);
        part      = trim_ows(part);
        size_t eq = part.find('=');
        if (eq != std::string_view::npos && trim_ows(part.substr(0, eq)) == target_name) {
            return trim_ows(part.substr(eq + 1));
        }
        if (semi == std::string_view::npos) {
            break;
        }
        pos = semi + 1;
    }
    return std::nullopt;
}

[[nodiscard]] inline auto query_param(std::string_view query, std::string_view prefix)
    -> std::optional<std::string_view>
{
    size_t pos = 0;
    while (pos <= query.size()) {
        size_t           amp  = query.find('&', pos);
        std::string_view part = amp == std::string_view::npos ? query.substr(pos) : query.substr(pos, amp - pos);
        if (part.starts_with(prefix)) {
            return part.substr(prefix.size());
        }
        if (amp == std::string_view::npos) {
            break;
        }
        pos = amp + 1;
    }
    return std::nullopt;
}

[[nodiscard]] inline auto make_session_cookie(std::string_view token, bool clear) -> std::string
{
    if (clear) {
        return std::string(kCookieName) + "=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0";
    }
    return std::string(kCookieName) + "=" + std::string(token) + "; HttpOnly; SameSite=Strict; Path=/";
}

[[nodiscard]] inline auto render_index_html(std::string_view csp_nonce) -> std::string
{
    std::string html(kIndexHtml);
    size_t      pos = 0;
    while ((pos = html.find(kCspPlaceholder, pos)) != std::string::npos) {
        html.replace(pos, kCspPlaceholder.size(), csp_nonce);
        pos += csp_nonce.size();
    }
    return html;
}

// REST API router

struct WebContext {
    Vault*      vault   = nullptr;
    std::mutex* dbm     = nullptr;
    Metrics*    metrics = nullptr;
    Peers*      peers   = nullptr;
    uint16_t    port    = 0;
    std::string token;
    std::string csp_nonce;

    [[nodiscard]] auto authorized(const HttpRequest& req) const -> bool
    {
        if (auto auth = req.header("authorization")) {
            if (auth->starts_with(kBearerPrefix) && ct_equal(auth->substr(kBearerPrefix.size()), token)) {
                return true;
            }
        }
        if (auto cookie = req.header("cookie")) {
            if (auto val = cookie_value(*cookie, kCookieName); val && ct_equal(*val, token)) {
                return true;
            }
        }
        return false;
    }
};

[[nodiscard]] inline auto entry_summary_json(const Record& r, const Entry& e) -> std::string
{
    return std::format(R"({{"id":{},"title":{},"user":{},"url":{},"lamport":{},"dev":{}}})", json_quote(hex(r.id)),
                       json_quote(e.title), json_quote(e.user), json_quote(e.url), r.lamport, json_quote(hex(r.dev())));
}

[[nodiscard]] inline auto entry_full_json(const Record& r, const Entry& e) -> std::string
{
    return std::format(R"({{"id":{},"title":{},"user":{},"pass":{},"url":{},"notes":{},"lamport":{},"dev":{}}})",
                       json_quote(hex(r.id)), json_quote(e.title), json_quote(e.user), json_quote(e.pass),
                       json_quote(e.url), json_quote(e.notes), r.lamport, json_quote(hex(r.dev())));
}

[[nodiscard]] inline auto parse_entry_body(std::string_view body) -> Result<Entry>
{
    auto obj = parse_json_object(body);
    if (!obj) {
        return std::unexpected(Err::Corrupt);
    }
    auto get_field = [&](const std::string& key) -> std::string {
        auto it = obj->find(key);
        return it == obj->end() ? std::string{} : it->second;
    };
    Entry e{
        .title = get_field("title"),
        .user  = get_field("user"),
        .pass  = get_field("pass"),
        .url   = get_field("url"),
        .notes = get_field("notes"),
    };
    if (e.title.empty()) {
        return std::unexpected(Err::Corrupt);
    }
    return e;
}

[[nodiscard]] inline auto handle_status(WebContext& ctx) -> HttpResponse
{
    uint64_t    count   = 0;
    uint64_t    max_lam = 0;
    std::string digest_hex;
    {
        std::lock_guard l(*ctx.dbm);
        count      = ctx.vault->st.count();
        max_lam    = ctx.vault->st.max_lamport();
        digest_hex = hex(ctx.vault->st.digest());
    }
    auto        peer_list  = ctx.peers->list();
    std::string peers_json = "[";
    for (size_t i = 0; i < peer_list.size(); i++) {
        if (i > 0) {
            peers_json.push_back(',');
        }
        peers_json += std::format(R"({{"host":{},"port":{}}})", json_quote(peer_list[i].first), peer_list[i].second);
    }
    peers_json.push_back(']');
    std::string role = ctx.vault->role == Role::Member ? "member" : "storage";
    Metrics&    m    = *ctx.metrics;
    std::string body = std::format(
        R"({{"role":{},"vault_tag":{},"epoch":{},"records":{},"max_lamport":{},"digest":{},"peers":{},"metrics":{{)"
        R"("sessions_ok":{},"sessions_idle":{},"proof_failed":{},"protocol_error":{},)"
        R"("records_in":{},"records_out":{},"snapshots_published":{},"snapshots_ingested":{},)"
        R"("heads_seen":{},"last_sync_unix":{},"started_unix":{}}}}})",
        json_quote(role), json_quote(hex(ctx.vault->tag())), ctx.vault->keys.epoch, count, max_lam,
        json_quote(digest_hex), peers_json, m.sessions_ok.load(), m.sessions_idle.load(), m.proof_fail.load(),
        m.proto_err.load(), m.records_in.load(), m.records_out.load(), m.snapshots_published.load(),
        m.snapshots_ingested.load(), m.heads_seen.load(), m.last_ok_unix.load(), m.started_unix);
    return HttpResponse{.status = kHttpOk, .content_type = kJsonContentType, .extra_headers = {}, .body = body};
}

[[nodiscard]] inline auto handle_list_entries(WebContext& ctx) -> HttpResponse
{
    std::vector<Record> records;
    {
        std::lock_guard l(*ctx.dbm);
        records = ctx.vault->st.all();
    }
    std::string body  = "[";
    bool        first = true;
    for (const Record& r : records) {
        if (r.deleted) {
            continue;
        }
        auto e = open(r, ctx.vault->keys);
        if (!e) {
            continue;
        }
        if (!first) {
            body.push_back(',');
        }
        first = false;
        body += entry_summary_json(r, *e);
    }
    body.push_back(']');
    return HttpResponse{.status = kHttpOk, .content_type = kJsonContentType, .extra_headers = {}, .body = body};
}

[[nodiscard]] inline auto handle_get_entry(WebContext& ctx, std::string_view id_hex) -> HttpResponse
{
    auto id = parse_id_hex(id_hex);
    if (!id) {
        return json_error(kHttpBadRequest, "bad_id", "invalid entry id");
    }
    std::optional<Record> rec;
    {
        std::lock_guard l(*ctx.dbm);
        rec = ctx.vault->st.get(*id);
    }
    if (!rec || rec->deleted) {
        return json_error(kHttpNotFound, "not_found", "entry not found");
    }
    auto e = open(*rec, ctx.vault->keys);
    if (!e) {
        return json_error(kHttpBadRequest, "corrupt", "cannot decrypt entry");
    }
    return HttpResponse{
        .status        = kHttpOk,
        .content_type  = kJsonContentType,
        .extra_headers = {},
        .body          = entry_full_json(*rec, *e),
    };
}

[[nodiscard]] inline auto handle_create_entry(WebContext& ctx, std::string_view body) -> HttpResponse
{
    auto entry = parse_entry_body(body);
    if (!entry) {
        return json_error(kHttpBadRequest, "bad_json", "expected JSON object with non-empty title");
    }
    Id                    id = new_id();
    std::optional<Record> saved;
    {
        std::lock_guard l(*ctx.dbm);
        put_entry(*ctx.vault, id, *entry);
        saved = ctx.vault->st.get(id);
    }
    if (!saved) {
        return json_error(kHttpBadRequest, "store_error", "entry could not be stored");
    }
    return HttpResponse{
        .status        = kHttpCreated,
        .content_type  = kJsonContentType,
        .extra_headers = {},
        .body          = entry_summary_json(*saved, *entry),
    };
}

[[nodiscard]] inline auto handle_update_entry(WebContext& ctx, std::string_view id_hex, std::string_view body)
    -> HttpResponse
{
    auto id = parse_id_hex(id_hex);
    if (!id) {
        return json_error(kHttpBadRequest, "bad_id", "invalid entry id");
    }
    auto entry = parse_entry_body(body);
    if (!entry) {
        return json_error(kHttpBadRequest, "bad_json", "expected JSON object with non-empty title");
    }
    std::optional<Record> saved;
    {
        std::lock_guard l(*ctx.dbm);
        auto            existing = ctx.vault->st.get(*id);
        if (!existing || existing->deleted) {
            return json_error(kHttpNotFound, "not_found", "entry not found");
        }
        put_entry(*ctx.vault, *id, *entry);
        saved = ctx.vault->st.get(*id);
    }
    if (!saved) {
        return json_error(kHttpNotFound, "not_found", "entry not found");
    }
    return HttpResponse{
        .status        = kHttpOk,
        .content_type  = kJsonContentType,
        .extra_headers = {},
        .body          = entry_summary_json(*saved, *entry),
    };
}

[[nodiscard]] inline auto handle_delete_entry(WebContext& ctx, std::string_view id_hex) -> HttpResponse
{
    auto id = parse_id_hex(id_hex);
    if (!id) {
        return json_error(kHttpBadRequest, "bad_id", "invalid entry id");
    }
    {
        std::lock_guard l(*ctx.dbm);
        auto            existing = ctx.vault->st.get(*id);
        if (!existing || existing->deleted) {
            return json_error(kHttpNotFound, "not_found", "entry not found");
        }
        put_entry(*ctx.vault, *id, {}, /*deleted=*/true);
    }
    return HttpResponse{
        .status        = kHttpOk,
        .content_type  = kJsonContentType,
        .extra_headers = {},
        .body          = R"({"ok":true})",
    };
}

[[nodiscard]] inline auto handle_web_request(const HttpRequest& req, WebContext& ctx) -> HttpResponse
{
    auto host = req.header("host");
    if (!host || !valid_loopback_host(*host, ctx.port)) {
        return json_error(kHttpForbidden, "bad_host", "invalid Host header");
    }
    if (is_mutating_method(req.method)) {
        if (auto origin = req.header("origin"); origin && !valid_loopback_origin(*origin, ctx.port)) {
            return json_error(kHttpForbidden, "bad_origin", "cross-origin request blocked");
        }
    }

    if (req.path == "/") {
        if (req.method != "GET") {
            return json_error(kHttpMethodNotAllow, "method_not_allowed", "use GET");
        }
        if (auto tok = query_param(req.query, kTokenParam)) {
            if (!ct_equal(*tok, ctx.token)) {
                return json_error(kHttpUnauthorized, "unauthorized", "invalid session token");
            }
            return HttpResponse{
                .status        = kHttpSeeOther,
                .content_type  = kJsonContentType,
                .extra_headers = {{"Location", "/"}, {"Set-Cookie", make_session_cookie(ctx.token, false)}},
                .body          = "",
            };
        }
        return HttpResponse{
            .status        = kHttpOk,
            .content_type  = kHtmlContentType,
            .extra_headers = {},
            .body          = render_index_html(ctx.csp_nonce),
        };
    }

    if (req.path == "/api/auth") {
        if (req.method != "POST") {
            return json_error(kHttpMethodNotAllow, "method_not_allowed", "use POST");
        }
        auto obj = parse_json_object(req.body);
        if (!obj) {
            return json_error(kHttpBadRequest, "bad_json", "expected JSON object with token");
        }
        auto it = obj->find("token");
        if (it == obj->end() || !ct_equal(it->second, ctx.token)) {
            return json_error(kHttpUnauthorized, "unauthorized", "invalid session token");
        }
        return HttpResponse{
            .status        = kHttpOk,
            .content_type  = kJsonContentType,
            .extra_headers = {{"Set-Cookie", make_session_cookie(ctx.token, false)}},
            .body          = R"({"ok":true})",
        };
    }

    if (!ctx.authorized(req)) {
        return json_error(kHttpUnauthorized, "unauthorized", "missing or invalid session token");
    }

    if (req.path == "/api/logout") {
        if (req.method != "POST") {
            return json_error(kHttpMethodNotAllow, "method_not_allowed", "use POST");
        }
        return HttpResponse{
            .status        = kHttpOk,
            .content_type  = kJsonContentType,
            .extra_headers = {{"Set-Cookie", make_session_cookie("", true)}},
            .body          = R"({"ok":true})",
        };
    }

    if (req.path == "/api/status") {
        if (req.method != "GET") {
            return json_error(kHttpMethodNotAllow, "method_not_allowed", "use GET");
        }
        return handle_status(ctx);
    }

    bool member_route = req.path == "/api/entries" || req.path.starts_with(kEntriesPrefix) ||
                        req.path == "/api/invites/member" || req.path == "/api/invites/storage";
    if (!member_route) {
        return json_error(kHttpNotFound, "not_found", "unknown endpoint");
    }
    if (ctx.vault->role != Role::Member) {
        return json_error(kHttpForbidden, "storage_node", "storage nodes hold ciphertext only");
    }

    if (req.path == "/api/entries") {
        if (req.method == "GET") {
            return handle_list_entries(ctx);
        }
        if (req.method == "POST") {
            return handle_create_entry(ctx, req.body);
        }
        return json_error(kHttpMethodNotAllow, "method_not_allowed", "use GET or POST");
    }

    if (req.path.starts_with(kEntriesPrefix)) {
        std::string_view id_hex = std::string_view(req.path).substr(kEntriesPrefix.size());
        if (req.method == "GET") {
            return handle_get_entry(ctx, id_hex);
        }
        if (req.method == "PUT") {
            return handle_update_entry(ctx, id_hex, req.body);
        }
        if (req.method == "DELETE") {
            return handle_delete_entry(ctx, id_hex);
        }
        return json_error(kHttpMethodNotAllow, "method_not_allowed", "use GET, PUT, or DELETE");
    }

    if (req.path == "/api/invites/member") {
        if (req.method != "POST") {
            return json_error(kHttpMethodNotAllow, "method_not_allowed", "use POST");
        }
        Bytes inv;
        {
            std::lock_guard l(*ctx.dbm);
            inv = member_invite(*ctx.vault);
        }
        return HttpResponse{
            .status        = kHttpOk,
            .content_type  = kJsonContentType,
            .extra_headers = {},
            .body          = R"({"invite":)" + json_quote(hex(inv)) + "}",
        };
    }

    if (req.method != "POST") {
        return json_error(kHttpMethodNotAllow, "method_not_allowed", "use POST");
    }
    Bytes sinv = storage_invite(*ctx.vault);
    return HttpResponse{
        .status        = kHttpOk,
        .content_type  = kJsonContentType,
        .extra_headers = {},
        .body          = R"({"invite":)" + json_quote(hex(sinv)) + "}",
    };
}

// Socket loop

[[nodiscard]] inline auto read_http_request(int fd) -> std::expected<HttpRequest, int>
{
    std::string                       raw;
    std::array<char, kRecvChunkBytes> buf{};
    size_t                            sep         = std::string::npos;
    size_t                            content_len = 0;
    while (sep == std::string::npos) {
        ssize_t n = recv(fd, buf.data(), buf.size(), 0);
        if (n <= 0) {
            return std::unexpected(kHttpBadRequest);
        }
        raw.append(buf.data(), static_cast<size_t>(n));
        sep = raw.find("\r\n\r\n");
        if (sep == std::string::npos && raw.size() > kMaxHttpHeaderBytes) {
            return std::unexpected(kHttpHeadersTooLarge);
        }
    }
    if (sep > kMaxHttpHeaderBytes) {
        return std::unexpected(kHttpHeadersTooLarge);
    }
    auto req = parse_http_headers(std::string_view(raw).substr(0, sep));
    if (!req) {
        return std::unexpected(req.error());
    }
    if (auto cl = req->header("content-length")) {
        auto parsed = parse_content_length(*cl, kMaxHttpBodyBytes);
        if (!parsed) {
            return std::unexpected(parsed.error());
        }
        content_len = *parsed;
    }
    size_t body_start = sep + kHeaderSepBytes;
    if (raw.size() - body_start > content_len) {
        return std::unexpected(kHttpBadRequest);
    }
    while (raw.size() - body_start < content_len) {
        size_t  remaining = content_len - (raw.size() - body_start);
        size_t  want      = std::min(buf.size(), remaining);
        ssize_t n         = recv(fd, buf.data(), want, 0);
        if (n <= 0) {
            return std::unexpected(kHttpBadRequest);
        }
        raw.append(buf.data(), static_cast<size_t>(n));
    }
    req->body = raw.substr(body_start, content_len);
    return *req;
}

// Closes lfd on exit.
inline void web_loop(const std::stop_token& st, int lfd, WebContext& ctx)
{
    timeval tv{.tv_sec = 1, .tv_usec = 0};
    setsockopt(lfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    while (!st.stop_requested()) {
        int fd = accept(lfd, nullptr, nullptr);
        if (fd < 0) {
            continue;
        }
        timeval t{.tv_sec = kUiHttpTimeoutSecs, .tv_usec = 0};
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &t, sizeof t);
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &t, sizeof t);
        auto         req = read_http_request(fd);
        HttpResponse resp =
            req ? handle_web_request(*req, ctx) : json_error(req.error(), "bad_request", http_reason(req.error()));
        std::string wire = format_http_response(resp, ctx.csp_nonce);
        write_full(fd, bytes_of(wire));
        close(fd);
    }
    close(lfd);
}

} // namespace raaz
