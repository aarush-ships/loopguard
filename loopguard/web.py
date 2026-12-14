from __future__ import annotations

import json
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import unquote, urlparse

from .store import LoopStore
from .supervisor import ProcessSupervisor

_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
_MAX_POST_BODY = 64 * 1024

_DASHBOARD_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>LoopGuard — Circuit Breaker</title>
  <style>
    :root {
      --bg: #faf9f6;
      --surface: #ffffff;
      --ink: #18181b;
      --muted: #71717a;
      --border: #e4e4e7;
      --border-strong: #d4d4d8;
      --danger: #b91c1c;
      --danger-bg: #fef2f2;
      --ok: #15803d;
      --ok-bg: #f0fdf4;
      --warn: #a16207;
      --warn-bg: #fefce8;
    }
    * { box-sizing: border-box; }
    html, body {
      margin: 0;
      padding: 0;
      background: var(--bg);
      color: var(--ink);
      font-family: ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
      font-size: 14px;
      line-height: 1.5;
      -webkit-font-smoothing: antialiased;
    }
    .wrap { max-width: 1120px; margin: 0 auto; padding: 32px 24px 64px; }
    header {
      display: flex; justify-content: space-between; align-items: baseline;
      padding-bottom: 20px; border-bottom: 1px solid var(--border); margin-bottom: 28px;
      gap: 16px; flex-wrap: wrap;
    }
    .brand { display: flex; align-items: baseline; gap: 12px; }
    h1 { margin: 0; font-size: 20px; font-weight: 600; letter-spacing: -0.02em; }
    .tag {
      font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
      font-size: 11px; color: var(--muted); border: 1px solid var(--border);
      padding: 2px 7px; border-radius: 4px; background: var(--surface);
    }
    .meta {
      display: flex; align-items: center; gap: 12px; color: var(--muted);
      font-size: 12px; font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    }
    .kpis { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 14px; margin-bottom: 32px; }
    @media (max-width: 780px) { .kpis { grid-template-columns: repeat(2, minmax(0, 1fr)); } }
    .card { background: var(--surface); border: 1px solid var(--border); border-radius: 6px; padding: 16px 18px; }
    .kpi-label { font-size: 11px; text-transform: uppercase; letter-spacing: 0.06em; color: var(--muted); margin-bottom: 6px; }
    .kpi-value { font-size: 26px; font-weight: 600; letter-spacing: -0.02em; font-variant-numeric: tabular-nums; }
    .grid { display: grid; grid-template-columns: 1.55fr 1fr; gap: 20px; align-items: start; }
    @media (max-width: 960px) { .grid { grid-template-columns: 1fr; } }
    .panel { background: var(--surface); border: 1px solid var(--border); border-radius: 6px; overflow: hidden; }
    .panel-head { display: flex; justify-content: space-between; align-items: center; padding: 14px 18px; border-bottom: 1px solid var(--border); }
    .panel-title { font-size: 13px; font-weight: 600; letter-spacing: -0.01em; }
    .panel-sub { font-size: 12px; color: var(--muted); font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace; }
    table { width: 100%; border-collapse: collapse; }
    th, td { text-align: left; padding: 11px 16px; border-bottom: 1px solid var(--border); vertical-align: middle; }
    th { font-size: 11px; font-weight: 500; text-transform: uppercase; letter-spacing: 0.05em; color: var(--muted); background: #fcfcfb; }
    tr:last-child td { border-bottom: none; }
    .mono { font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace; font-size: 12px; }
    .badge {
      display: inline-block; font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
      font-size: 11px; padding: 2px 7px; border-radius: 4px; border: 1px solid var(--border);
      color: var(--ink); background: var(--bg);
    }
    .badge-active { color: var(--ok); background: var(--ok-bg); border-color: #bbf7d0; }
    .badge-tripped, .badge-aborted, .badge-termination_failed { color: var(--danger); background: var(--danger-bg); border-color: #fecaca; }
    .badge-warn, .badge-abort_requested, .badge-terminating { color: var(--warn); background: var(--warn-bg); border-color: #fef08a; }
    button {
      font-family: inherit; font-size: 12px; font-weight: 500; padding: 5px 10px;
      border-radius: 4px; border: 1px solid var(--border-strong); background: var(--surface);
      color: var(--ink); cursor: pointer;
    }
    button:hover:not(:disabled) { border-color: var(--ink); background: var(--bg); }
    button.abort { color: var(--danger); border-color: #fecaca; }
    button.abort:hover:not(:disabled) { background: var(--danger-bg); border-color: var(--danger); }
    button:disabled { opacity: 0.45; cursor: default; }
    .feed { list-style: none; margin: 0; padding: 0; }
    .feed-item { padding: 13px 18px; border-bottom: 1px solid var(--border); }
    .feed-item:last-child { border-bottom: none; }
    .feed-top { display: flex; justify-content: space-between; align-items: center; gap: 8px; margin-bottom: 4px; }
    .feed-msg { font-size: 13px; color: var(--ink); word-break: break-word; }
    .feed-meta { margin-top: 4px; font-size: 11px; color: var(--muted); font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace; }
    .empty { padding: 28px 18px; text-align: center; color: var(--muted); font-size: 13px; }
  </style>
</head>
<body>
  <div class="wrap">
    <header>
      <div class="brand">
        <h1>LoopGuard</h1>
        <span class="tag">127.0.0.1 loopback</span>
      </div>
      <div class="meta">
        <span id="sync-status">Syncing...</span>
        <button type="button" id="refresh-btn">Refresh</button>
      </div>
    </header>

    <section class="kpis" aria-label="Overview">
      <div class="card"><div class="kpi-label">Sessions</div><div class="kpi-value" id="kpi-sessions">0</div></div>
      <div class="card"><div class="kpi-label">Trips Prevented</div><div class="kpi-value" id="kpi-trips">0</div></div>
      <div class="card"><div class="kpi-label">Tokens Tracked</div><div class="kpi-value" id="kpi-tokens">0</div></div>
      <div class="card"><div class="kpi-label">Est. Saved USD</div><div class="kpi-value" id="kpi-saved">$0.00</div></div>
    </section>

    <div class="grid">
      <section class="panel" aria-label="Sessions">
        <div class="panel-head">
          <span class="panel-title">Active &amp; Recent Sessions</span>
          <span class="panel-sub" id="sessions-count">0 total</span>
        </div>
        <div id="sessions-body"><div class="empty">No sessions recorded.</div></div>
      </section>

      <section class="panel" aria-label="Circuit-Breaker Trips">
        <div class="panel-head">
          <span class="panel-title">Circuit-Breaker Trips</span>
          <span class="panel-sub" id="trips-count">0 total</span>
        </div>
        <div id="trips-body"><div class="empty">No circuit-breaker trips.</div></div>
      </section>
    </div>
  </div>

  <script>
    (function () {
      function num(v, fallback) { return typeof v === "number" && !Number.isNaN(v) ? v : fallback; }
      function formatInt(v) { return num(Number(v), 0).toLocaleString(); }
      function formatUsd(v) { return "$" + num(Number(v), 0).toFixed(2); }
      function statusBadgeClass(status) {
        var s = String(status || "").toLowerCase();
        if (s === "active") return "badge badge-active";
        if (s === "tripped" || s === "aborted" || s === "failed" || s === "termination_failed") return "badge badge-tripped";
        if (s === "abort_requested" || s === "terminating" || s === "warn") return "badge badge-warn";
        return "badge";
      }
      function el(tag, className, text) {
        var node = document.createElement(tag);
        if (className) node.className = className;
        if (text !== undefined && text !== null) node.textContent = String(text);
        return node;
      }
      function renderOverview(data) {
        var o = data || {};
        document.getElementById("kpi-sessions").textContent = formatInt(o.total_sessions || 0);
        document.getElementById("kpi-trips").textContent = formatInt(o.total_trips || 0);
        document.getElementById("kpi-tokens").textContent = formatInt(o.total_tokens || 0);
        document.getElementById("kpi-saved").textContent = formatUsd(o.total_saved_est_usd || 0);
      }
      function renderSessions(data) {
        var list = Array.isArray(data) ? data : [];
        var container = document.getElementById("sessions-body");
        document.getElementById("sessions-count").textContent = list.length + " total";
        container.textContent = "";
        if (!list.length) { container.appendChild(el("div", "empty", "No sessions recorded.")); return; }
        var table = el("table");
        var thead = el("thead");
        var headRow = el("tr");
        ["Session", "Target", "Status", "Reqs / Lines", "Action"].forEach(function (h) {
          headRow.appendChild(el("th", "", h));
        });
        thead.appendChild(headRow);
        table.appendChild(thead);
        var tbody = el("tbody");
        list.forEach(function (s) {
          var tr = el("tr");
          var sid = s.id || "";
          var target = s.target || s.name || s.mode || "session";
          var status = s.status || "unknown";
          var countLabel = (s.model_requests || 0) + " req / " + (s.output_events || 0) + " lines";
          tr.appendChild(el("td", "mono", sid.slice(0, 12) || "-"));
          tr.appendChild(el("td", "", String(target)));
          var statusTd = el("td");
          statusTd.appendChild(el("span", statusBadgeClass(status), status));
          tr.appendChild(statusTd);
          tr.appendChild(el("td", "mono", countLabel));
          var actTd = el("td");
          var isActive = String(status).toLowerCase() === "active";
          var btn = el("button", "abort", isActive ? "Abort" : status);
          btn.type = "button";
          btn.disabled = !isActive || !sid;
          if (isActive && sid) {
            btn.addEventListener("click", function () {
              btn.disabled = true;
              fetch("/api/sessions/" + encodeURIComponent(sid) + "/abort", {
                method: "POST",
                headers: { "X-LoopGuard-Action": "abort" }
              }).then(function () { refresh(); }).catch(function () { btn.disabled = false; });
            });
          }
          actTd.appendChild(btn);
          tr.appendChild(actTd);
          tbody.appendChild(tr);
        });
        table.appendChild(tbody);
        container.appendChild(table);
      }
      function renderTrips(data) {
        var list = Array.isArray(data) ? data : [];
        var container = document.getElementById("trips-body");
        document.getElementById("trips-count").textContent = list.length + " total";
        container.textContent = "";
        if (!list.length) { container.appendChild(el("div", "empty", "No circuit-breaker trips.")); return; }
        var ul = el("ul", "feed");
        list.forEach(function (t) {
          var li = el("li", "feed-item");
          var top = el("div", "feed-top");
          top.appendChild(el("span", "badge badge-tripped", t.reason || "TRIP"));
          top.appendChild(el("span", "mono", (t.session_id || "").slice(0, 10)));
          li.appendChild(top);
          li.appendChild(el("div", "feed-msg", t.detail || "Circuit breaker tripped."));
          if (t.created_at) li.appendChild(el("div", "feed-meta", t.created_at));
          ul.appendChild(li);
        });
        container.appendChild(ul);
      }
      function refresh() {
        Promise.all([
          fetch("/api/overview").then(function (r) { return r.json(); }),
          fetch("/api/sessions").then(function (r) { return r.json(); }),
          fetch("/api/trips").then(function (r) { return r.json(); })
        ]).then(function (results) {
          renderOverview(results[0]);
          renderSessions(results[1]);
          renderTrips(results[2]);
          document.getElementById("sync-status").textContent = "Updated " + new Date().toLocaleTimeString();
        }).catch(function () {
          document.getElementById("sync-status").textContent = "Disconnected";
        });
      }
      document.getElementById("refresh-btn").addEventListener("click", refresh);
      refresh();
      setInterval(refresh, 3000);
    })();
  </script>
</body>
</html>
"""


def _extract_host_only(raw_host: str | None) -> str:
    if not raw_host:
        return ""
    value = raw_host.strip().lower()
    if value.startswith("["):
        end = value.find("]")
        if end != -1:
            return value[1:end]
    return value.split(":", 1)[0]


def _is_loopback_request(headers: Any, require_csrf: bool = False) -> bool:
    host = _extract_host_only(headers.get("Host"))
    if host not in _LOOPBACK_HOSTS:
        return False

    sec_fetch_site = (headers.get("Sec-Fetch-Site") or "").strip().lower()
    if sec_fetch_site == "cross-site":
        return False
    if require_csrf and sec_fetch_site and sec_fetch_site not in ("same-origin", "none"):
        return False

    origin = headers.get("Origin")
    if origin:
        origin_host = (urlparse(origin).hostname or "").lower()
        if origin_host not in _LOOPBACK_HOSTS:
            return False

    referer = headers.get("Referer")
    if referer:
        ref_host = (urlparse(referer).hostname or "").lower()
        if ref_host not in _LOOPBACK_HOSTS:
            return False

    if require_csrf and (headers.get("X-LoopGuard-Action") or "").lower() != "abort":
        return False

    return True


class _LoopGuardHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(
        self,
        server_address: tuple[str, int],
        RequestHandlerClass: type[BaseHTTPRequestHandler],
        store: LoopStore,
        supervisor: ProcessSupervisor | None = None,
    ) -> None:
        self.store = store
        self.supervisor = supervisor
        super().__init__(server_address, RequestHandlerClass)


class _LoopGuardHandler(BaseHTTPRequestHandler):
    server: _LoopGuardHTTPServer

    def log_message(self, format: str, *args: Any) -> None:
        return

    def _send_security_headers(self) -> None:
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; img-src 'self' data:;",
        )

    def _send_json(self, status: int, payload: Any) -> None:
        body = json.dumps(payload, default=str).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self._send_security_headers()
        self.end_headers()
        self.wfile.write(body)

    def _send_html(self, status: int, html_text: str) -> None:
        body = html_text.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self._send_security_headers()
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        if not _is_loopback_request(self.headers, require_csrf=False):
            self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error": "Forbidden host or cross-site request"})
            return

        path = urlparse(self.path).path
        store = self.server.store

        if path == "/":
            self._send_html(HTTPStatus.OK, _DASHBOARD_HTML)
            return
        if path == "/api/overview":
            self._send_json(HTTPStatus.OK, store.get_overview())
            return
        if path == "/api/sessions":
            self._send_json(HTTPStatus.OK, store.list_sessions())
            return
        if path == "/api/trips":
            self._send_json(HTTPStatus.OK, store.list_trips())
            return

        self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "Not found"})

    def _drain_request_body(self) -> bool:
        """Consume the request body before replying.

        Closing a socket that still holds unread request bytes makes the kernel
        send a TCP RST, which can reach the client before the response and
        surface as ``ConnectionResetError``. Returns False when the body is
        malformed or too large; the connection is then closed after replying.
        """
        raw_length = self.headers.get("Content-Length")
        if raw_length is None:
            return True
        try:
            length = int(raw_length)
        except ValueError:
            self.close_connection = True
            return False
        if length < 0 or length > _MAX_POST_BODY:
            self.close_connection = True
            return False
        remaining = length
        while remaining > 0:
            chunk = self.rfile.read(min(remaining, 8192))
            if not chunk:
                break
            remaining -= len(chunk)
        return True

    def do_POST(self) -> None:
        if not self._drain_request_body():
            self._send_json(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, {"ok": False, "error": "Invalid or oversized request body"})
            return

        path = urlparse(self.path).path
        parts = [p for p in path.split("/") if p]
        if len(parts) == 4 and parts[0] == "api" and parts[1] == "sessions" and parts[3] == "abort":
            if not _is_loopback_request(self.headers, require_csrf=True):
                self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error": "Forbidden origin, host, or missing CSRF header"})
                return

            session_id = unquote(parts[2]).strip()
            if not session_id:
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "Missing session id"})
                return

            store = self.server.store
            sup = self.server.supervisor
            if sup is not None:
                res = sup.request_abort(session_id)
                if res.get("found"):
                    final_state = str(res["state"])
                    store.end_session(session_id, status=final_state, summary=f"Supervisor: {final_state}")
                    self._send_json(HTTPStatus.OK, {"ok": True, "status": final_state, "terminated": res["terminated"]})
                    return

            next_status = store.request_abort(session_id)
            if next_status == "not_found":
                self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "Session not found"})
                return

            self._send_json(HTTPStatus.OK, {"ok": True, "status": next_status})
            return

        self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "Not found"})


def start_ui_server(
    port: int = 4041,
    store: LoopStore | None = None,
    host: str = "127.0.0.1",
    supervisor: ProcessSupervisor | None = None,
) -> ThreadingHTTPServer:
    if host not in _LOOPBACK_HOSTS:
        raise ValueError(f"LoopGuard UI must bind strictly to loopback, got {host!r}")
    active_store = store if store is not None else LoopStore()
    return _LoopGuardHTTPServer((host, port), _LoopGuardHandler, active_store, supervisor=supervisor)
