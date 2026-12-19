# 14. Web UI

The daemon includes an optional, **localhost-only** Web UI and JSON REST API. It is compiled directly into the `raaz` binary with zero extra dependencies and no separate frontend build step.

Implementation: `src/web_ui.hpp` (embedded single-page app) and `src/web.hpp` (HTTP/1.1 parser, JSON helpers, security checks, router, and socket loop), wired into `src/main.cpp` under `--ui-port`. Tests: `test/test_web.cpp`.

## 14.1 Starting the UI

Pass `--ui-port N` when starting `raaz daemon`:

```bash
# Member daemon (full vault UI)
raaz daemon --port 7001 --ui-port 8080

# Storage node / anchor (read-only status dashboard)
raaz --dir /srv/anc daemon --port 7400 --no-beacon --ui-port 8081
```

On startup the daemon prints a one-time URL containing a random session token:

```
[ui] http://127.0.0.1:8080/?token=<64-hex-chars>
```

Open that URL in your browser. The server exchanges the query token for an `HttpOnly; SameSite=Strict` session cookie (`raaz_session`) and immediately redirects (`303 See Other`) to `/`, removing the token from the address bar.

You can also open `http://127.0.0.1:8080/` directly and paste the token into the sign-in form, or call the API from scripts using `Authorization: Bearer <token>`.

The listener always binds to `127.0.0.1`. There is no `--ui-addr` flag, because Raaz does not speak TLS and decrypted secrets must never leave the machine over plain HTTP. The metrics server (`--metrics-port` / `--metrics-addr`) stays separate so anchor containers can still bind metrics on `0.0.0.0` for Docker port-forwarding.

## 14.2 What each role sees

| Role | Tabs shown | Capabilities |
|---|---|---|
| **Member** | Vault, Status & Peers, Invites | List, search, view, copy, create, edit in place, and delete entries (including `url` and `notes`); generate passwords locally in the browser; inspect sync metrics and peers; generate member and storage invites |
| **Storage node** | Status & Peers | Read-only view of role, vault tag, epoch, record count, Lamport version, digest prefix, peers, and sync counters. All `/api/entries*` and `/api/invites*` requests return `403` |

## 14.3 Using the Vault tab (members)

- **List and search:** the sidebar filters entries client-side by title, username, or URL. Bulk listing intentionally omits `pass` and `notes` until you select an entry.
- **View and copy:** selecting an entry fetches it via `GET /api/entries/<id>`. Passwords stay masked until you click **Reveal**. Clickable links are rendered only for `http://` and `https://` URLs.
- **Create and edit:** **+ New** creates a record with a fresh random id; **Edit** reuses the existing id and bumps the Lamport version (`PUT /api/entries/<id>`), so edits propagate cleanly as in-place updates rather than duplicates.
- **Password generator:** inside the entry form, **Generate** produces a 24-character password using the browser's CSPRNG (`crypto.getRandomValues`) with rejection sampling to avoid modulo bias.
- **Delete:** clicking **Delete** arms the button; clicking **Confirm delete** writes a tombstone (`DELETE /api/entries/<id>`).
- **Status & Peers:** refreshes automatically every 3 seconds while the browser tab is visible, and reloads the **Vault** tab automatically whenever the vault digest changes (no manual refresh needed for synced adds, edits, or deletes).
- **Invites:** generates member or storage invites on demand, with a copy button and a reminder of what each invite grants.

## 14.4 How it works

```
Browser (127.0.0.1)
    │  HTTP/1.1 + Cookie or Authorization: Bearer
    ▼
web_loop()              accepts on 127.0.0.1:<ui-port>, 5 s timeout, closes lfd on exit
    │
    ▼
read_http_request()     bounded headers (8 KiB, 64 headers) and body (64 KiB)
    │
    ▼
handle_web_request()    pure router: Host/Origin/auth/role checks -> HttpResponse
    │
    ├─ dbm locked only around SQLite calls (all, get, count, max_lamport, digest, put_entry, member_invite)
    └─ open() / seal() and JSON/HTTP work run outside the lock
```

- **Embedded SPA (`src/web_ui.hpp`):** `kIndexHtml` is a raw string literal (`R"html(...)html"`) containing all HTML, CSS, and JavaScript. Avoiding `#embed` keeps builds working on GCC 13+ as well as Clang 19+. There are no external fonts, scripts, or CDNs.
- **JSON (`src/web.hpp`):** `json_quote()` escapes quotes, backslashes, and ASCII control characters while preserving valid UTF-8. `parse_json_object()` parses flat string-valued JSON objects (including `\uXXXX` and UTF-16 surrogate pairs) and rejects duplicate keys, non-string values, unescaped control bytes, lone surrogates, and trailing input.
- **Strict entry ids:** `parse_id_hex()` requires exactly 32 valid hex characters (`kIdBytes * 2`), unlike `common.hpp::unhex()`, which is intentionally lenient.
- **Locking:** follows the same rule as `sync.hpp` and `tor.hpp`. `dbm` is never held across socket I/O, JSON parsing, `open()`, or `seal()`. `member_invite()` locks `dbm` because it reads `wrapped_vk` from SQLite; `storage_invite()` reads only immutable fields.

## 14.5 REST API reference

All JSON responses use `Content-Type: application/json; charset=utf-8`. Errors return `{"error":"<code>","message":"<text>"}`.

| Method & Path | Auth | Role | Description |
|---|---|---|---|
| `GET /` | Optional | Both | Serves the SPA (no secrets). With a valid `?token=<hex>`, sets `raaz_session` and responds `303` to `/`. Invalid `?token=` returns `401`. |
| `POST /api/auth` | Token in body | Both | Expects `{"token":"<hex>"}`. Sets `raaz_session` and returns `200 {"ok":true}`. |
| `POST /api/logout` | Required | Both | Clears `raaz_session` (`Max-Age=0`) and returns `200 {"ok":true}`. |
| `GET /api/status` | Required | Both | Role, vault tag, epoch, record count, max Lamport, digest, peers list, and sync metrics. |
| `GET /api/entries` | Required | Member | Non-deleted entry summaries: `id`, `title`, `user`, `url`, `lamport`, `dev` (omits `pass` and `notes`). |
| `GET /api/entries/<id>` | Required | Member | Full entry including `pass` and `notes`. Returns `400` on invalid id, `404` if missing or deleted. |
| `POST /api/entries` | Required | Member | Body: `{"title":"...","user":"...","pass":"...","url":"...","notes":"..."}` (`title` required). Returns `201`. |
| `PUT /api/entries/<id>` | Required | Member | Replaces the entry in place, keeping `id` and incrementing Lamport. Returns `200` or `404`. |
| `DELETE /api/entries/<id>` | Required | Member | Writes a tombstone for the entry. Returns `200 {"ok":true}` or `404`. |
| `POST /api/invites/member` | Required | Member | Returns `{"invite":"<hex>"}` (member invite). |
| `POST /api/invites/storage` | Required | Member | Returns `{"invite":"<hex>"}` (storage invite). |

Status codes: `200`, `201`, `303`, `400` (bad HTTP, JSON, or id), `401` (missing or bad token), `403` (bad `Host`/`Origin`, or storage node on member routes), `404`, `405` (wrong method), `413` (body over 64 KiB), `431` (headers over 8 KiB), `501` (`Transfer-Encoding`).

## 14.6 Security model

Even on `127.0.0.1`, any website open in the user's browser can attempt requests against localhost. The Web UI enforces:

| Control | How it is enforced |
|---|---|
| **Loopback bind only** | Hardcoded `http_listen("127.0.0.1", ui_port)` with no `--ui-addr` override. |
| **Per-start session token** | 32 random bytes (`randombytes_buf`, 64 hex chars), compared in constant time with `sodium_memcmp`. Accepted via `HttpOnly; SameSite=Strict` cookie or `Authorization: Bearer`. Never accepted as `?token=` on `/api/*`. |
| **DNS rebinding protection** | `Host` header must match `127.0.0.1:<port>` or `localhost:<port>`; otherwise `403`. |
| **Cross-origin CSRF check** | Mutating requests (`POST`, `PUT`, `DELETE`) with an `Origin` header not matching `http://127.0.0.1:<port>` or `http://localhost:<port>` return `403`. |
| **Strict response headers** | `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, and a per-start CSP nonce (`script-src 'nonce-...'`, `style-src 'nonce-...'`, `default-src 'none'`). |
| **XSS protection** | Vault values are rendered via `textContent` and `.value` (never `innerHTML`). All CSS lives in classes inside the nonce-protected `<style>` tag; no inline `style=` attributes are used. |
| **Role enforcement** | Storage nodes always receive `403` on `/api/entries*` and `/api/invites*`. |
| **Request limits** | Max 8 KiB headers, 64 headers, 64 KiB body, strict `Content-Length`, no `Transfer-Encoding`, `Connection: close`, 5 s socket timeout. |

## 14.7 Known limits

- The daemon stays unlocked in memory until it exits; there is no in-UI vault lock or password re-unlock button yet.
- Requests are handled one at a time on a single blocking thread (with a 5 s timeout and `Connection: close`), which is plenty for one local browser.
- The `Dockerfile` default command does not pass `--ui-port`, so deployed anchor containers do not expose the Web UI.
