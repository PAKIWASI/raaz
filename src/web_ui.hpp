#pragma once
#include <string_view>

namespace raaz {

// Single-page local Web UI served by web_loop (127.0.0.1 only).
// {{CSP_NONCE}} is replaced with a per-start random hex nonce before sending.
inline constexpr std::string_view kIndexHtml = R"html(<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Raaz</title>
<style nonce="{{CSP_NONCE}}">
:root {
  --bg: #f6f7f9;
  --surface: #ffffff;
  --surface-2: #eef0f4;
  --border: #d7dce4;
  --text: #18202c;
  --muted: #5a6577;
  --accent: #2563eb;
  --accent-hover: #1d4ed8;
  --accent-soft: #e8efff;
  --danger: #dc2626;
  --danger-soft: #fee2e2;
  --ok: #15803d;
  --ok-soft: #dcfce7;
  --warn: #a16207;
  --warn-soft: #fef9c3;
  --radius: 10px;
  --mono: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  --sans: system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
}
@media (prefers-color-scheme: dark) {
  :root {
    --bg: #0f131a;
    --surface: #161b24;
    --surface-2: #1f2633;
    --border: #2c3545;
    --text: #e6ebf2;
    --muted: #93a0b4;
    --accent: #3b82f6;
    --accent-hover: #60a5fa;
    --accent-soft: #1a2c4d;
    --danger: #f87171;
    --danger-soft: #3a1a1d;
    --ok: #4ade80;
    --ok-soft: #143222;
    --warn: #facc15;
    --warn-soft: #332c14;
  }
}
* { box-sizing: border-box; }
html, body { height: 100%; margin: 0; background: var(--bg); color: var(--text); font: 14px/1.45 var(--sans); }
button, input, textarea { font: inherit; color: inherit; }
.hidden { display: none !important; }
.mono { font-family: var(--mono); }
.muted { color: var(--muted); }
.app { display: flex; flex-direction: column; height: 100%; }
.topbar {
  display: flex; align-items: center; gap: 12px; flex-wrap: wrap;
  padding: 10px 18px; background: var(--surface); border-bottom: 1px solid var(--border);
}
.brand { display: flex; align-items: center; gap: 8px; font-weight: 700; font-size: 16px; }
.badge {
  display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 12px; font-weight: 600;
  background: var(--accent-soft); color: var(--accent);
}
.badge.storage { background: var(--warn-soft); color: var(--warn); }
.meta-inline { font-size: 12px; color: var(--muted); display: flex; gap: 12px; flex-wrap: wrap; }
.tabs { display: flex; gap: 4px; margin-left: auto; }
.tab, .btn {
  border: 1px solid var(--border); background: var(--surface); color: var(--text);
  border-radius: 8px; padding: 6px 12px; cursor: pointer; font-weight: 500;
}
.tab:hover, .btn:hover { background: var(--surface-2); }
.tab.active { background: var(--accent-soft); color: var(--accent); border-color: var(--accent); }
.btn.primary { background: var(--accent); color: #fff; border-color: var(--accent); }
.btn.primary:hover { background: var(--accent-hover); }
.btn.danger { color: var(--danger); border-color: var(--danger); background: transparent; }
.btn.danger:hover, .btn.danger.armed { background: var(--danger); color: #fff; }
.btn.sm { padding: 4px 8px; font-size: 12px; }
main { flex: 1; min-height: 0; overflow: auto; }
.vault-layout { display: grid; grid-template-columns: 310px 1fr; height: 100%; min-height: 0; }
.sidebar {
  display: flex; flex-direction: column; border-right: 1px solid var(--border);
  background: var(--surface); min-height: 0;
}
.sidebar-head { padding: 12px; border-bottom: 1px solid var(--border); display: flex; gap: 8px; }
.input, textarea {
  width: 100%; padding: 8px 10px; border: 1px solid var(--border); border-radius: 8px;
  background: var(--bg); color: var(--text);
}
.input:focus, textarea:focus { outline: 2px solid var(--accent-soft); border-color: var(--accent); }
.entry-list { flex: 1; overflow-y: auto; padding: 6px; }
.entry-item {
  width: 100%; text-align: left; border: 1px solid transparent; background: transparent;
  padding: 9px 10px; border-radius: 8px; cursor: pointer; display: block; margin-bottom: 2px;
}
.entry-item:hover { background: var(--surface-2); }
.entry-item.active { background: var(--accent-soft); border-color: var(--accent); }
.entry-title { font-weight: 600; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.entry-sub { font-size: 12px; color: var(--muted); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.detail { padding: 24px; overflow-y: auto; max-width: 780px; }
.panel {
  max-width: 960px; margin: 24px auto; padding: 0 20px 32px;
}
.card {
  background: var(--surface); border: 1px solid var(--border); border-radius: var(--radius);
  padding: 18px; margin-bottom: 16px;
}
.field { margin-bottom: 14px; }
.field label { display: block; font-size: 12px; font-weight: 600; color: var(--muted); margin-bottom: 4px; }
.row { display: flex; gap: 8px; align-items: center; }
.row .grow { flex: 1; min-width: 0; }
.actions { display: flex; gap: 8px; flex-wrap: wrap; margin-top: 18px; }
.grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(170px, 1fr)); gap: 12px; }
.stat {
  background: var(--surface); border: 1px solid var(--border); border-radius: var(--radius); padding: 14px;
}
.stat-label { font-size: 12px; color: var(--muted); }
.stat-value { font-size: 20px; font-weight: 700; margin-top: 4px; word-break: break-all; }
.notice {
  padding: 10px 14px; border-radius: 8px; margin-bottom: 14px; font-size: 13px;
  background: var(--warn-soft); color: var(--warn); border: 1px solid var(--border);
}
.err-banner {
  padding: 10px 14px; border-radius: 8px; margin-bottom: 14px; font-size: 13px;
  background: var(--danger-soft); color: var(--danger); border: 1px solid var(--border);
}
.auth-wrap { display: flex; align-items: center; justify-content: center; min-height: 100%; padding: 20px; }
.auth-card { width: 100%; max-width: 440px; }
.invite-box {
  word-break: break-all; background: var(--bg); border: 1px solid var(--border);
  border-radius: 8px; padding: 10px; font-family: var(--mono); font-size: 12px; margin-top: 10px;
}
.toast {
  position: fixed; right: 18px; bottom: 18px; padding: 10px 14px; border-radius: 8px;
  background: var(--text); color: var(--surface); font-size: 13px; box-shadow: 0 6px 20px rgba(0,0,0,0.2);
}
.h1 { margin: 0 0 6px; font-size: 20px; }
.h2 { margin: 0; word-break: break-word; }
.h2-gap { margin: 0 0 16px; }
.h3 { margin: 0; }
.h3-gap { margin: 0 0 6px; }
.p-lead { margin: 0 0 16px; }
.p-sub { margin: 0 0 12px; }
.p-zero { margin: 0; }
.pad-12 { padding: 12px; }
.mt-16 { margin-top: 16px; }
.mb-8 { margin-bottom: 8px; }
.w-full { width: 100%; }
.row-between { justify-content: space-between; }
.row-top { justify-content: space-between; align-items: flex-start; gap: 12px; }
.meta-sm { font-size: 12px; white-space: nowrap; }
.val-box { min-height: 36px; word-break: break-all; }
.val-url { min-height: 36px; }
.notes-pre { margin: 0; white-space: pre-wrap; word-break: break-word; font-family: var(--sans); }
table { width: 100%; border-collapse: collapse; }
th, td { text-align: left; padding: 8px 10px; border-bottom: 1px solid var(--border); }
th { font-size: 12px; color: var(--muted); font-weight: 600; }
a { color: var(--accent); word-break: break-all; }
@media (max-width: 720px) {
  .vault-layout { grid-template-columns: 1fr; grid-template-rows: 240px 1fr; }
  .sidebar { border-right: 0; border-bottom: 1px solid var(--border); }
}
</style>
</head>
<body>
<div id="authView" class="auth-wrap hidden">
  <div class="card auth-card">
    <h1 class="h1">Raaz Local UI</h1>
    <p class="muted p-lead">Open the URL printed by <span class="mono">raaz daemon</span>, or paste the session token below.</p>
    <div id="authErr" class="err-banner hidden"></div>
    <form id="authForm">
      <div class="field">
        <label for="tokenInput">Session token</label>
        <input id="tokenInput" class="input mono" type="password" autocomplete="off" required placeholder="64 hex characters">
      </div>
      <button class="btn primary w-full" type="submit">Sign in</button>
    </form>
  </div>
</div>

<div id="appView" class="app hidden">
  <header class="topbar">
    <div class="brand">
      <span>Raaz</span>
      <span id="roleBadge" class="badge">member</span>
    </div>
    <div class="meta-inline mono">
      <span id="hdrTag"></span>
      <span id="hdrEpoch"></span>
      <span id="hdrRecords"></span>
    </div>
    <nav class="tabs">
      <button id="tabVault" class="tab active" type="button">Vault</button>
      <button id="tabStatus" class="tab" type="button">Status &amp; Peers</button>
      <button id="tabInvites" class="tab" type="button">Invites</button>
      <button id="btnLogout" class="btn" type="button">Sign out</button>
    </nav>
  </header>

  <main>
    <section id="viewVault" class="vault-layout hidden">
      <aside class="sidebar">
        <div class="sidebar-head">
          <input id="searchInput" class="input grow" type="search" placeholder="Search entries...">
          <button id="btnNew" class="btn primary" type="button">+ New</button>
        </div>
        <div id="entryList" class="entry-list"></div>
      </aside>
      <div class="detail">
        <div id="detailErr" class="err-banner hidden"></div>
        <div id="detailEmpty" class="muted">Select an entry or create a new one.</div>

        <div id="detailCard" class="card hidden">
          <div class="row row-top">
            <h2 id="dTitle" class="h2"></h2>
            <span id="dMeta" class="muted mono meta-sm"></span>
          </div>
          <div class="field mt-16">
            <label>Username</label>
            <div class="row">
              <div id="dUser" class="input mono grow val-box"></div>
              <button id="btnCopyUser" class="btn sm" type="button">Copy</button>
            </div>
          </div>
          <div class="field">
            <label>Password</label>
            <div class="row">
              <div id="dPass" class="input mono grow val-box"></div>
              <button id="btnTogglePass" class="btn sm" type="button">Reveal</button>
              <button id="btnCopyPass" class="btn sm" type="button">Copy</button>
            </div>
          </div>
          <div id="dUrlWrap" class="field hidden">
            <label>URL</label>
            <div id="dUrl" class="input val-url"></div>
          </div>
          <div id="dNotesWrap" class="field hidden">
            <label>Notes</label>
            <pre id="dNotes" class="input notes-pre"></pre>
          </div>
          <div class="actions">
            <button id="btnEdit" class="btn primary" type="button">Edit</button>
            <button id="btnDelete" class="btn danger" type="button">Delete</button>
          </div>
        </div>

        <form id="entryForm" class="card hidden">
          <h2 id="formHeading" class="h2-gap">New entry</h2>
          <div class="field">
            <label for="fTitle">Title</label>
            <input id="fTitle" class="input" required maxlength="256">
          </div>
          <div class="field">
            <label for="fUser">Username</label>
            <input id="fUser" class="input" autocomplete="off">
          </div>
          <div class="field">
            <label for="fPass">Password</label>
            <div class="row">
              <input id="fPass" class="input mono grow" type="password" autocomplete="new-password">
              <button id="btnFormReveal" class="btn sm" type="button">Show</button>
              <button id="btnGenPass" class="btn sm" type="button">Generate</button>
            </div>
          </div>
          <div class="field">
            <label for="fUrl">URL</label>
            <input id="fUrl" class="input" placeholder="https://example.com">
          </div>
          <div class="field">
            <label for="fNotes">Notes</label>
            <textarea id="fNotes" rows="4"></textarea>
          </div>
          <div class="actions">
            <button class="btn primary" type="submit">Save</button>
            <button id="btnCancelForm" class="btn" type="button">Cancel</button>
          </div>
        </form>
      </div>
    </section>

    <section id="viewStatus" class="panel hidden">
      <div id="storageNotice" class="notice hidden">
        This daemon is running in <strong>storage-only</strong> role. It stores and relays ciphertext and cannot decrypt or edit secrets.
      </div>
      <div id="statusErr" class="err-banner hidden"></div>
      <div id="statusGrid" class="grid"></div>
      <div class="card mt-16">
        <div class="row row-between mb-8">
          <h3 class="h3">Known peers</h3>
          <button id="btnRefreshStatus" class="btn sm" type="button">Refresh</button>
        </div>
        <div id="peersWrap"></div>
      </div>
    </section>

    <section id="viewInvites" class="panel hidden">
      <div id="inviteErr" class="err-banner hidden"></div>
      <div class="card">
        <h3 class="h3-gap">Member invite</h3>
        <p class="muted p-sub">Grants another device full access when paired with the vault password.</p>
        <button id="btnGenMemberInvite" class="btn primary" type="button">Generate member invite</button>
        <div id="memberInviteOut" class="hidden">
          <div id="memberInviteText" class="invite-box"></div>
          <div class="actions"><button id="btnCopyMemberInvite" class="btn sm" type="button">Copy invite</button></div>
        </div>
      </div>
      <div class="card">
        <h3 class="h3-gap">Storage invite</h3>
        <p class="muted p-sub">Grants an anchor or volunteer the ability to store and serve ciphertext. It cannot decrypt entries.</p>
        <button id="btnGenStorageInvite" class="btn" type="button">Generate storage invite</button>
        <div id="storageInviteOut" class="hidden">
          <div id="storageInviteText" class="invite-box"></div>
          <div class="actions"><button id="btnCopyStorageInvite" class="btn sm" type="button">Copy invite</button></div>
        </div>
      </div>
    </section>
  </main>
</div>

<div id="toast" class="toast hidden"></div>

<script nonce="{{CSP_NONCE}}">
(function () {
  "use strict";
  const state = {
    status: null,
    entries: [],
    selectedId: null,
    selectedEntry: null,
    revealPass: false,
    editingId: null,
    deleteArmed: false,
    tab: "vault",
    toastTimer: null,
  };

  const $ = (id) => document.getElementById(id);
  const show = (el, on) => el.classList.toggle("hidden", !on);

  function toast(msg) {
    const el = $("toast");
    el.textContent = msg;
    show(el, true);
    clearTimeout(state.toastTimer);
    state.toastTimer = setTimeout(() => show(el, false), 2200);
  }

  function showErr(id, msg) {
    const el = $(id);
    el.textContent = msg || "";
    show(el, Boolean(msg));
  }

  async function api(path, opts) {
    const init = Object.assign({ credentials: "same-origin", headers: {} }, opts || {});
    if (init.body && !init.headers["Content-Type"]) {
      init.headers["Content-Type"] = "application/json";
    }
    const res = await fetch(path, init);
    let data = null;
    try { data = await res.json(); } catch (_) { data = null; }
    if (res.status === 401 && path !== "/api/auth") {
      showAuth("Session expired or invalid token.");
      throw new Error("unauthorized");
    }
    if (!res.ok) {
      throw new Error((data && data.message) || ("Request failed (" + res.status + ")"));
    }
    return data;
  }

  function showAuth(msg) {
    show($("appView"), false);
    show($("authView"), true);
    showErr("authErr", msg || "");
    $("tokenInput").focus();
  }

  function setTab(tab) {
    const isMember = state.status && state.status.role === "member";
    if (!isMember && tab !== "status") {
      tab = "status";
    }
    state.tab = tab;
    $("tabVault").classList.toggle("active", tab === "vault");
    $("tabStatus").classList.toggle("active", tab === "status");
    $("tabInvites").classList.toggle("active", tab === "invites");
    show($("viewVault"), tab === "vault");
    show($("viewStatus"), tab === "status");
    show($("viewInvites"), tab === "invites");
    if (tab === "status") {
      loadStatus();
    }
  }

  function fmtAge(unixSec) {
    if (!unixSec) { return "never"; }
    const s = Math.max(0, Math.floor(Date.now() / 1000) - unixSec);
    if (s < 60) { return s + "s ago"; }
    if (s < 3600) { return Math.floor(s / 60) + "m ago"; }
    return Math.floor(s / 3600) + "h ago";
  }

  function renderStatus(s) {
    state.status = s;
    const isMember = s.role === "member";
    const badge = $("roleBadge");
    badge.textContent = s.role;
    badge.classList.toggle("storage", !isMember);
    $("hdrTag").textContent = "tag:" + s.vault_tag.slice(0, 8);
    $("hdrEpoch").textContent = "epoch:" + s.epoch;
    $("hdrRecords").textContent = "records:" + s.records;
    show($("tabVault"), isMember);
    show($("tabInvites"), isMember);
    show($("storageNotice"), !isMember);

    const grid = $("statusGrid");
    grid.replaceChildren();
    const m = s.metrics;
    const items = [
      ["Records (incl. tombstones)", s.records],
      ["Max Lamport", s.max_lamport],
      ["Known peers", s.peers.length],
      ["Digest", s.digest.slice(0, 16)],
      ["Sessions OK", m.sessions_ok],
      ["Sessions idle", m.sessions_idle],
      ["Proof failures", m.proof_failed],
      ["Protocol errors", m.protocol_error],
      ["Records received", m.records_in],
      ["Records sent", m.records_out],
      ["Snapshots published", m.snapshots_published],
      ["Snapshots ingested", m.snapshots_ingested],
      ["DHT heads seen", m.heads_seen],
      ["Last sync", fmtAge(m.last_sync_unix)],
      ["Started", fmtAge(m.started_unix)],
    ];
    for (const [label, val] of items) {
      const card = document.createElement("div");
      card.className = "stat";
      const l = document.createElement("div");
      l.className = "stat-label";
      l.textContent = label;
      const v = document.createElement("div");
      v.className = "stat-value mono";
      v.textContent = String(val);
      card.append(l, v);
      grid.append(card);
    }

    const wrap = $("peersWrap");
    wrap.replaceChildren();
    if (!s.peers.length) {
      const p = document.createElement("p");
      p.className = "muted p-zero";
      p.textContent = "No known peers yet.";
      wrap.append(p);
      return;
    }
    const table = document.createElement("table");
    const thead = document.createElement("thead");
    const hr = document.createElement("tr");
    for (const h of ["Host", "Port"]) {
      const th = document.createElement("th");
      th.textContent = h;
      hr.append(th);
    }
    thead.append(hr);
    const tbody = document.createElement("tbody");
    for (const peer of s.peers) {
      const tr = document.createElement("tr");
      const tdH = document.createElement("td");
      tdH.className = "mono";
      tdH.textContent = peer.host;
      const tdP = document.createElement("td");
      tdP.className = "mono";
      tdP.textContent = String(peer.port);
      tr.append(tdH, tdP);
      tbody.append(tr);
    }
    table.append(thead, tbody);
    wrap.append(table);
  }

  function renderEntryList() {
    const list = $("entryList");
    list.replaceChildren();
    const q = $("searchInput").value.trim().toLowerCase();
    const filtered = state.entries.filter((e) => {
      if (!q) { return true; }
      return e.title.toLowerCase().includes(q) || e.user.toLowerCase().includes(q) || e.url.toLowerCase().includes(q);
    });
    if (!filtered.length) {
      const empty = document.createElement("div");
      empty.className = "muted pad-12";
      empty.textContent = state.entries.length ? "No matching entries." : "Vault is empty.";
      list.append(empty);
      return;
    }
    for (const e of filtered) {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "entry-item" + (e.id === state.selectedId ? " active" : "");
      const t = document.createElement("div");
      t.className = "entry-title";
      t.textContent = e.title;
      const sub = document.createElement("div");
      sub.className = "entry-sub";
      sub.textContent = e.user || "(no username)";
      btn.append(t, sub);
      btn.addEventListener("click", () => selectEntry(e.id));
      list.append(btn);
    }
  }

  function safeHttpUrl(raw) {
    try {
      const u = new URL(raw);
      return (u.protocol === "https:" || u.protocol === "http:") ? u.href : null;
    } catch (_) {
      return null;
    }
  }

  function renderDetail() {
    show($("entryForm"), false);
    const e = state.selectedEntry;
    show($("detailEmpty"), !e);
    show($("detailCard"), Boolean(e));
    if (!e) { return; }
    $("dTitle").textContent = e.title;
    $("dMeta").textContent = "v" + e.lamport + " · " + e.dev.slice(0, 8);
    $("dUser").textContent = e.user;
    $("dPass").textContent = state.revealPass ? e.pass : (e.pass ? "••••••••••••" : "");
    $("btnTogglePass").textContent = state.revealPass ? "Hide" : "Reveal";

    const urlBox = $("dUrl");
    urlBox.replaceChildren();
    if (e.url) {
      const href = safeHttpUrl(e.url);
      if (href) {
        const a = document.createElement("a");
        a.href = href;
        a.target = "_blank";
        a.rel = "noopener noreferrer";
        a.textContent = e.url;
        urlBox.append(a);
      } else {
        urlBox.textContent = e.url;
      }
      show($("dUrlWrap"), true);
    } else {
      show($("dUrlWrap"), false);
    }
    if (e.notes) {
      $("dNotes").textContent = e.notes;
      show($("dNotesWrap"), true);
    } else {
      show($("dNotesWrap"), false);
    }
    const del = $("btnDelete");
    del.classList.toggle("armed", state.deleteArmed);
    del.textContent = state.deleteArmed ? "Confirm delete" : "Delete";
  }

  function openForm(entry) {
    showErr("detailErr", "");
    state.editingId = entry ? entry.id : null;
    $("formHeading").textContent = entry ? "Edit entry" : "New entry";
    $("fTitle").value = entry ? entry.title : "";
    $("fUser").value = entry ? entry.user : "";
    $("fPass").value = entry ? entry.pass : "";
    $("fPass").type = "password";
    $("btnFormReveal").textContent = "Show";
    $("fUrl").value = entry ? entry.url : "";
    $("fNotes").value = entry ? entry.notes : "";
    show($("detailEmpty"), false);
    show($("detailCard"), false);
    show($("entryForm"), true);
    $("fTitle").focus();
  }

  async function loadStatus() {
    try {
      showErr("statusErr", "");
      renderStatus(await api("/api/status"));
    } catch (err) {
      if (err.message !== "unauthorized") { showErr("statusErr", err.message); }
    }
  }

  async function loadEntries() {
    try {
      showErr("detailErr", "");
      const data = await api("/api/entries");
      data.sort((a, b) => a.title.localeCompare(b.title));
      state.entries = data;
      renderEntryList();
    } catch (err) {
      if (err.message !== "unauthorized") { showErr("detailErr", err.message); }
    }
  }

  async function selectEntry(id) {
    try {
      showErr("detailErr", "");
      state.selectedId = id;
      state.revealPass = false;
      state.deleteArmed = false;
      renderEntryList();
      state.selectedEntry = await api("/api/entries/" + encodeURIComponent(id));
      renderDetail();
    } catch (err) {
      if (err.message !== "unauthorized") { showErr("detailErr", err.message); }
    }
  }

  async function copyText(text, label) {
    try {
      await navigator.clipboard.writeText(text);
      toast(label + " copied");
    } catch (_) {
      toast("Clipboard unavailable");
    }
  }

  function genPassword(len) {
    const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%^&*_-+=";
    const out = [];
    const limit = 256 - (256 % alphabet.length);
    const buf = new Uint8Array(len * 2);
    while (out.length < len) {
      crypto.getRandomValues(buf);
      for (const b of buf) {
        if (b < limit && out.length < len) {
          out.push(alphabet[b % alphabet.length]);
        }
      }
    }
    return out.join("");
  }

  async function boot() {
    try {
      const s = await api("/api/status");
      show($("authView"), false);
      show($("appView"), true);
      renderStatus(s);
      if (s.role === "member") {
        setTab("vault");
        await loadEntries();
      } else {
        setTab("status");
      }
    } catch (_) {
      // auth view already shown on 401
    }
  }

  $("authForm").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    showErr("authErr", "");
    try {
      await api("/api/auth", {
        method: "POST",
        body: JSON.stringify({ token: $("tokenInput").value.trim() }),
      });
      $("tokenInput").value = "";
      await boot();
    } catch (err) {
      showErr("authErr", err.message);
    }
  });

  $("tabVault").addEventListener("click", () => setTab("vault"));
  $("tabStatus").addEventListener("click", () => setTab("status"));
  $("tabInvites").addEventListener("click", () => setTab("invites"));
  $("btnLogout").addEventListener("click", async () => {
    try { await api("/api/logout", { method: "POST" }); } catch (_) {}
    state.entries = [];
    state.selectedId = null;
    state.selectedEntry = null;
    showAuth("");
  });
  $("searchInput").addEventListener("input", renderEntryList);
  $("btnNew").addEventListener("click", () => openForm(null));
  $("btnEdit").addEventListener("click", () => { if (state.selectedEntry) { openForm(state.selectedEntry); } });
  $("btnCancelForm").addEventListener("click", renderDetail);
  $("btnTogglePass").addEventListener("click", () => { state.revealPass = !state.revealPass; renderDetail(); });
  $("btnCopyUser").addEventListener("click", () => { if (state.selectedEntry) { copyText(state.selectedEntry.user, "Username"); } });
  $("btnCopyPass").addEventListener("click", () => { if (state.selectedEntry) { copyText(state.selectedEntry.pass, "Password"); } });
  $("btnFormReveal").addEventListener("click", () => {
    const inp = $("fPass");
    const showTxt = inp.type === "password";
    inp.type = showTxt ? "text" : "password";
    $("btnFormReveal").textContent = showTxt ? "Hide" : "Show";
  });
  $("btnGenPass").addEventListener("click", () => {
    $("fPass").value = genPassword(24);
    $("fPass").type = "text";
    $("btnFormReveal").textContent = "Hide";
  });
  $("btnDelete").addEventListener("click", async () => {
    if (!state.selectedEntry) { return; }
    if (!state.deleteArmed) {
      state.deleteArmed = true;
      renderDetail();
      return;
    }
    try {
      await api("/api/entries/" + encodeURIComponent(state.selectedEntry.id), { method: "DELETE" });
      state.selectedId = null;
      state.selectedEntry = null;
      state.deleteArmed = false;
      renderDetail();
      await loadEntries();
      await loadStatus();
      toast("Entry deleted");
    } catch (err) {
      if (err.message !== "unauthorized") { showErr("detailErr", err.message); }
    }
  });
  $("entryForm").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    showErr("detailErr", "");
    const payload = {
      title: $("fTitle").value,
      user: $("fUser").value,
      pass: $("fPass").value,
      url: $("fUrl").value,
      notes: $("fNotes").value,
    };
    try {
      let saved;
      if (state.editingId) {
        saved = await api("/api/entries/" + encodeURIComponent(state.editingId), {
          method: "PUT",
          body: JSON.stringify(payload),
        });
        toast("Entry updated");
      } else {
        saved = await api("/api/entries", { method: "POST", body: JSON.stringify(payload) });
        toast("Entry added");
      }
      await loadEntries();
      await loadStatus();
      await selectEntry(saved.id);
    } catch (err) {
      if (err.message !== "unauthorized") { showErr("detailErr", err.message); }
    }
  });
  $("btnRefreshStatus").addEventListener("click", loadStatus);
  $("btnGenMemberInvite").addEventListener("click", async () => {
    try {
      showErr("inviteErr", "");
      const res = await api("/api/invites/member", { method: "POST" });
      $("memberInviteText").textContent = res.invite;
      show($("memberInviteOut"), true);
    } catch (err) {
      if (err.message !== "unauthorized") { showErr("inviteErr", err.message); }
    }
  });
  $("btnCopyMemberInvite").addEventListener("click", () => copyText($("memberInviteText").textContent, "Member invite"));
  $("btnGenStorageInvite").addEventListener("click", async () => {
    try {
      showErr("inviteErr", "");
      const res = await api("/api/invites/storage", { method: "POST" });
      $("storageInviteText").textContent = res.invite;
      show($("storageInviteOut"), true);
    } catch (err) {
      if (err.message !== "unauthorized") { showErr("inviteErr", err.message); }
    }
  });
  $("btnCopyStorageInvite").addEventListener("click", () => copyText($("storageInviteText").textContent, "Storage invite"));

  let polling = false;
  async function syncPoll() {
    if (polling || document.visibilityState !== "visible" || $("appView").classList.contains("hidden")) {
      return;
    }
    polling = true;
    try {
      const prevDigest = state.status ? state.status.digest : null;
      const s = await api("/api/status");
      renderStatus(s);
      if (s.role === "member" && prevDigest !== null && s.digest !== prevDigest) {
        await loadEntries();
        const editing = !$("entryForm").classList.contains("hidden");
        if (!editing && state.selectedId) {
          const match = state.entries.find((e) => e.id === state.selectedId);
          if (!match) {
            state.selectedId = null;
            state.selectedEntry = null;
            state.deleteArmed = false;
            renderEntryList();
            renderDetail();
          } else if (!state.selectedEntry || match.lamport !== state.selectedEntry.lamport) {
            state.selectedEntry = await api("/api/entries/" + encodeURIComponent(state.selectedId));
            renderDetail();
          }
        }
      }
    } catch (_) {
      // transient poll error or auth redirect handled by api()
    } finally {
      polling = false;
    }
  }

  setInterval(syncPoll, 3000);

  boot();
})();
</script>
</body>
</html>
)html";

} // namespace raaz
