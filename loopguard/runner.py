from __future__ import annotations

import ipaddress
import socket
import json
import os
import queue
import re
import stat
import subprocess
import sys
import threading
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import asdict
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from .adapters import ParsedUsage, get_adapter
from .detector import BudgetLedger, CircuitBreaker, GuardConfig, estimate_cost_usd
from .store import LoopStore
from .supervisor import ProcessSupervisor, terminate_process_tree

TRIP_EXIT_CODE = 42
MAX_PROXY_BODY_BYTES = 16 * 1024 * 1024
MAX_AUDIT_BYTES = 512 * 1024 * 1024
MAX_AUDIT_LINE_BYTES = 1024 * 1024
STREAM_CHUNK_BYTES = 4096

_HOP_BY_HOP_HEADERS = frozenset(
    {
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailers",
        "transfer-encoding",
        "upgrade",
        "host",
        "content-length",
    }
)
_STRIPPED_REQ_HEADERS = _HOP_BY_HOP_HEADERS | {"x-loopguard-trip", "accept-encoding"}
_STRIPPED_RESP_HEADERS = _HOP_BY_HOP_HEADERS | {"x-loopguard-trip"}

_RE_TOKENS_IN = re.compile(r"(?:prompt_tokens|input_tokens|tokens_in)\s*[:=]\s*(\d+)", re.IGNORECASE)
_RE_TOKENS_OUT = re.compile(r"(?:completion_tokens|output_tokens|tokens_out)\s*[:=]\s*(\d+)", re.IGNORECASE)
_RE_TOKENS_GENERIC = re.compile(r"(?:tokens\s*[:=]\s*(\d+)|\b(\d+)\s+tokens\b)", re.IGNORECASE)
_RE_COST_USD = re.compile(r"(?:cost(?:_usd)?|usd)\s*[:=]\s*\$?([0-9]+(?:\.[0-9]+)?)", re.IGNORECASE)
_RE_TOOL = re.compile(r"^\s*(?:Tool:|Calling tool\b|ToolCall\b)", re.IGNORECASE)
_RE_ERROR = re.compile(r"(?:\bTraceback\b|\bError:|\bException:)", re.IGNORECASE)


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> None:
        return None


_PROXY_OPENER = urllib.request.build_opener(_NoRedirectHandler())


# Addresses that are never acceptable upstreams, even with --allow-private-upstream:
# cloud instance-metadata endpoints (IPv4 link-local IMDS and AWS's IPv6 IMDS).
_ALWAYS_BLOCKED_UPSTREAM_IPS = frozenset(
    {
        ipaddress.ip_address("169.254.169.254"),
        ipaddress.ip_address("fd00:ec2::254"),
    }
)


def _parse_ip_literal(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """Parse dotted, IPv6, and legacy numeric IPv4 forms (``2852039166``, ``0x7f000001``)."""
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        pass
    try:
        packed = socket.inet_aton(host)  # accepts decimal/hex/octal/short IPv4 forms
    except (OSError, ValueError):
        return None
    return ipaddress.IPv4Address(packed)


def _check_upstream_ip(
    ip: ipaddress.IPv4Address | ipaddress.IPv6Address, host: str, allow_private: bool
) -> None:
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    if ip in _ALWAYS_BLOCKED_UPSTREAM_IPS or ip.is_link_local:
        raise ValueError(f"Blocked link-local/metadata upstream host: {host} ({ip})")
    if ip.is_unspecified or ip.is_multicast or ip.is_reserved:
        raise ValueError(f"Blocked unspecified/multicast/reserved upstream host: {host} ({ip})")
    if not allow_private and (ip.is_loopback or ip.is_private or not ip.is_global):
        raise ValueError(
            f"Blocked loopback/private upstream host: {host} ({ip}). "
            "Pass --allow-private-upstream to proxy to a local or LAN model server."
        )


def _validate_upstream_url(upstream_url: str, allow_private: bool = False) -> str:
    parsed = urllib.parse.urlsplit(upstream_url.strip())
    if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc or not parsed.hostname:
        raise ValueError("upstream_url must use http:// or https:// with a valid host")
    host = parsed.hostname
    literal = _parse_ip_literal(host)
    if literal is not None:
        candidates = [literal]
    else:
        try:
            infos = socket.getaddrinfo(host, parsed.port or (443 if parsed.scheme.lower() == "https" else 80), proto=socket.IPPROTO_TCP)
        except (socket.gaierror, UnicodeError, OSError) as exc:
            raise ValueError(f"Could not resolve upstream host {host!r}: {exc}") from exc
        candidates = []
        for info in infos:
            addr = str(info[4][0]).split("%", 1)[0]
            try:
                candidates.append(ipaddress.ip_address(addr))
            except ValueError:
                continue
        if not candidates:
            raise ValueError(f"Upstream host {host!r} did not resolve to an IP address")
    for ip in candidates:
        _check_upstream_ip(ip, host, allow_private)
    return upstream_url.strip().rstrip("/")


def _normalize_proxy_path(raw_path: str) -> str:
    parsed = urllib.parse.urlsplit(raw_path)
    if parsed.scheme or parsed.netloc or not raw_path.startswith("/") or raw_path.startswith("//"):
        raise ValueError("Invalid proxy request path: origin-form path required")
    first_seg = raw_path.split("?", 1)[0]
    if "@" in first_seg:
        raise ValueError("Invalid authority delimiter in path")
    segments: list[str] = []
    for seg in parsed.path.split("/"):
        if seg in ("", "."):
            continue
        if seg == "..":
            if not segments:
                raise ValueError("Path traversal above root")
            segments.pop()
        else:
            segments.append(seg)
    norm_path = "/" + "/".join(segments)
    return f"{norm_path}?{parsed.query}" if parsed.query else norm_path


def _parse_line_telemetry(line: str) -> tuple[str, int, int, float]:
    stripped = line.strip()
    if _RE_ERROR.search(stripped):
        kind = "error"
    elif _RE_TOOL.search(stripped):
        kind = "tool"
    elif stripped.startswith("$ "):
        kind = "command"
    else:
        kind = "output"

    tokens_in = 0
    tokens_out = 0

    m_in = _RE_TOKENS_IN.search(stripped)
    if m_in:
        tokens_in = int(m_in.group(1))

    m_out = _RE_TOKENS_OUT.search(stripped)
    if m_out:
        tokens_out = int(m_out.group(1))

    if tokens_in == 0 and tokens_out == 0:
        m_gen = _RE_TOKENS_GENERIC.search(stripped)
        if m_gen:
            val = m_gen.group(1) or m_gen.group(2)
            if val is not None:
                tokens_out = int(val)

    cost_usd = 0.0
    m_cost = _RE_COST_USD.search(stripped)
    if m_cost:
        cost_usd = float(m_cost.group(1))

    return kind, tokens_in, tokens_out, cost_usd


def run_guarded_command(
    cmd: list[str],
    config: GuardConfig,
    store: LoopStore,
    name: str = "",
    supervisor: ProcessSupervisor | None = None,
) -> int:
    if not cmd:
        raise ValueError("Command list must not be empty")

    cmd_str = " ".join(cmd)
    session_name = name or cmd_str
    session_id = store.create_session(
        name=session_name,
        mode="run",
        command_or_target=cmd_str,
        config_dict=asdict(config),
    )

    popen_kwargs: dict[str, Any] = {
        "stdout": subprocess.PIPE,
        "stderr": subprocess.STDOUT,
        "text": True,
        "encoding": "utf-8",
        "errors": "replace",
        "bufsize": 1,
    }
    if os.name == "nt":
        popen_kwargs["creationflags"] = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
    else:
        popen_kwargs["start_new_session"] = True

    try:
        proc = subprocess.Popen(cmd, **popen_kwargs)
    except OSError as exc:
        store.end_session(session_id, status="error", summary=str(exc))
        sys.stderr.write(f"[LOOPGUARD ERROR] Failed to start command: {exc}\n")
        sys.stderr.flush()
        return 127

    active_supervisor = supervisor or ProcessSupervisor()
    active_supervisor.register(session_id, proc)

    line_queue: queue.Queue[str | None] = queue.Queue()

    def _reader() -> None:
        try:
            if proc.stdout is not None:
                for raw_line in proc.stdout:
                    line_queue.put(raw_line)
        except OSError:
            pass
        finally:
            line_queue.put(None)

    reader_thread = threading.Thread(target=_reader, daemon=True)
    reader_thread.start()

    breaker = CircuitBreaker(config)
    total_cost_usd = 0.0
    total_tokens = 0
    output_lines = 0

    try:
        while True:
            sess = store.get_session(session_id)
            if sess is not None and sess.get("status") in ("abort_requested", "aborted"):
                store.set_session_status(session_id, "terminating", "Terminating child process")
                res = active_supervisor.request_abort(session_id)
                if res.get("terminated"):
                    store.end_session(session_id, status="aborted", summary=f"Aborted (exit={res.get('exit_code')})")
                else:
                    store.end_session(session_id, status="termination_failed", summary="Failed to confirm termination")
                sys.stderr.write("\n[LOOPGUARD ABORTED] Process terminated.\n")
                sys.stderr.flush()
                return TRIP_EXIT_CODE

            try:
                line = line_queue.get(timeout=0.05)
            except queue.Empty:
                if proc.poll() is not None and not reader_thread.is_alive():
                    break
                continue

            if line is None:
                break

            sys.stdout.write(line)
            sys.stdout.flush()

            clean_line = line.rstrip("\r\n")
            if not clean_line:
                continue

            output_lines += 1
            kind, tokens_in, tokens_out, cost_usd = _parse_line_telemetry(clean_line)
            if cost_usd == 0.0 and (tokens_in > 0 or tokens_out > 0):
                cost_usd = estimate_cost_usd(tokens_in, tokens_out)

            total_tokens += tokens_in + tokens_out
            total_cost_usd += cost_usd

            decision = breaker.inspect_event(
                kind=kind,
                text=clean_line,
                tokens_in=tokens_in,
                tokens_out=tokens_out,
                cost_usd=cost_usd,
            )

            store.record_event(
                session_id,
                kind=kind,
                fingerprint=decision.fingerprint,
                tokens_in=tokens_in,
                tokens_out=tokens_out,
                cost_usd=cost_usd,
                detail=clean_line[:500],
            )

            if decision.action == "warn":
                sys.stderr.write(f"\n[LOOPGUARD WARN] {decision.reason}: {decision.message}\n")
                sys.stderr.flush()
            elif decision.action == "trip":
                store.set_session_status(session_id, "terminating", decision.message)
                terminated, _ = terminate_process_tree(proc)
                saved_usd = round(max(0.0, config.max_cost_usd - total_cost_usd), 4)
                store.record_trip(
                    session_id,
                    reason=str(decision.reason or "TRIP"),
                    detail=decision.message,
                    saved_est_usd=saved_usd,
                )
                final_status = "tripped" if terminated else "termination_failed"
                store.end_session(session_id, status=final_status, summary=decision.message)
                sys.stderr.write(
                    f"\n[LOOPGUARD TRIPPED] reason={decision.reason} output_events={output_lines} "
                    f"tokens={total_tokens} est_saved_usd=${saved_usd:.4f}\n"
                    f"Detail: {decision.message}\n"
                )
                sys.stderr.flush()
                return TRIP_EXIT_CODE

        rc = proc.wait()
        sess = store.get_session(session_id)
        if sess is not None and sess.get("status") == "abort_requested":
            store.end_session(session_id, status="completed", summary=f"Completed naturally (exit={rc}) during abort")
        else:
            status = "completed" if rc == 0 else "failed"
            store.end_session(session_id, status=status, summary=f"exit={rc}")
        return rc
    except KeyboardInterrupt:
        terminate_process_tree(proc)
        store.end_session(session_id, status="interrupted", summary="KeyboardInterrupt")
        return 130
    finally:
        active_supervisor.unregister(session_id)
        if proc.stdout is not None:
            try:
                proc.stdout.close()
            except OSError:
                pass


def audit_log_file(path: Path, config: GuardConfig) -> dict[str, Any]:
    log_path = Path(path)
    lst = log_path.lstat()
    if stat.S_ISLNK(lst.st_mode):
        raise ValueError(f"Refusing to audit symlink: {log_path}")
    if not stat.S_ISREG(lst.st_mode):
        raise ValueError(f"Not a regular file: {log_path}")
    if lst.st_size > MAX_AUDIT_BYTES:
        raise ValueError(f"Log file exceeds max size ({MAX_AUDIT_BYTES} bytes): {log_path}")

    breaker = CircuitBreaker(config)
    lines_scanned = 0
    events_recorded = 0
    warnings: list[dict[str, Any]] = []
    first_trip: dict[str, Any] | None = None

    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(log_path, flags)
    with os.fdopen(fd, "rb") as fh:
        fst = os.fstat(fh.fileno())
        if not stat.S_ISREG(fst.st_mode):
            raise ValueError(f"Not a regular file: {log_path}")
        for line_no, raw_bytes in enumerate(iter(lambda: fh.readline(MAX_AUDIT_LINE_BYTES), b""), start=1):
            if b"\x00" in raw_bytes:
                raise ValueError(f"Refusing to audit binary file: {log_path}")
            raw_line = raw_bytes.decode("utf-8", errors="replace")
            lines_scanned += 1
            clean_line = raw_line.rstrip("\r\n")
            if not clean_line.strip():
                continue

            kind, tokens_in, tokens_out, cost_usd = _parse_line_telemetry(clean_line)
            if cost_usd == 0.0 and (tokens_in > 0 or tokens_out > 0):
                cost_usd = estimate_cost_usd(tokens_in, tokens_out)

            decision = breaker.inspect_event(
                kind=kind,
                text=clean_line,
                tokens_in=tokens_in,
                tokens_out=tokens_out,
                cost_usd=cost_usd,
            )
            events_recorded += 1

            if decision.action == "warn":
                warnings.append(
                    {"line": line_no, "reason": decision.reason, "message": decision.message}
                )
            elif decision.action == "trip" and first_trip is None:
                first_trip = {
                    "line": line_no,
                    "reason": decision.reason,
                    "message": decision.message,
                    "fingerprint": decision.fingerprint,
                }

    estimated_waste_pct = 0.0
    if first_trip is not None and lines_scanned > 0:
        wasted_lines = max(0, lines_scanned - first_trip["line"])
        estimated_waste_pct = round((wasted_lines / lines_scanned) * 100.0, 2)

    return {
        "lines_scanned": lines_scanned,
        "first_trip": first_trip,
        "warnings": warnings,
        "events_recorded": events_recorded,
        "estimated_waste_pct": estimated_waste_pct,
    }


def start_proxy_server(
    port: int,
    upstream_url: str,
    config: GuardConfig,
    store: LoopStore,
    host: str = "127.0.0.1",
    allow_private_upstream: bool = False,
) -> ThreadingHTTPServer:
    if host not in ("127.0.0.1", "localhost", "::1"):
        raise ValueError("Proxy host must be a loopback address (127.0.0.1)")

    upstream_base = _validate_upstream_url(upstream_url, allow_private=allow_private_upstream)
    breaker = CircuitBreaker(config)
    ledger = BudgetLedger(max_tokens=config.max_tokens, max_cost_usd=config.max_cost_usd)
    lock = threading.Lock()
    session_id = store.create_session(
        name=f"proxy:{host}:{port}",
        mode="proxy",
        command_or_target=upstream_base,
        config_dict=asdict(config),
    )
    state: dict[str, Any] = {
        "total_cost_usd": 0.0,
        "tripped": False,
        "trip_reason": None,
        "trip_message": "",
    }

    class _ProxyHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:
            return

        def _send_json(
            self,
            status: int,
            payload: dict[str, Any],
            extra_headers: dict[str, str] | None = None,
            close_conn: bool = False,
        ) -> None:
            body = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            if close_conn:
                self.send_header("Connection", "close")
                self.close_connection = True
            if extra_headers:
                for k, v in extra_headers.items():
                    self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def _latch_trip(self, reason: str, message: str) -> None:
            saved_usd = round(max(0.0, config.max_cost_usd - state["total_cost_usd"]), 4)
            state["tripped"] = True
            state["trip_reason"] = reason
            state["trip_message"] = message
            store.record_trip(session_id, reason=reason, detail=message, saved_est_usd=saved_usd)

        def _handle_proxy(self) -> None:
            if self.headers.get("Transfer-Encoding"):
                self._send_json(
                    501,
                    {"error": {"type": "not_implemented", "message": "Chunked Transfer-Encoding is not supported"}},
                    close_conn=True,
                )
                return

            cl_values = self.headers.get_all("Content-Length") or []
            if len(cl_values) > 1:
                self._send_json(
                    400,
                    {"error": {"type": "invalid_request", "message": "Duplicate Content-Length headers"}},
                    close_conn=True,
                )
                return

            content_len = 0
            if len(cl_values) == 1:
                try:
                    content_len = int(cl_values[0])
                except ValueError:
                    self._send_json(
                        400,
                        {"error": {"type": "invalid_request", "message": "Invalid Content-Length"}},
                        close_conn=True,
                    )
                    return
                if content_len < 0:
                    self._send_json(
                        400,
                        {"error": {"type": "invalid_request", "message": "Negative Content-Length"}},
                        close_conn=True,
                    )
                    return
                if content_len > MAX_PROXY_BODY_BYTES:
                    self._send_json(
                        413,
                        {"error": {"type": "payload_too_large", "message": "Request body exceeds 16 MiB limit"}},
                        close_conn=True,
                    )
                    return

            raw_body = self.rfile.read(content_len) if content_len > 0 else b""

            # Validated after the body is consumed: replying with unread request bytes
            # can make the kernel reset the connection before the client reads the reply.
            try:
                safe_path = _normalize_proxy_path(self.path)
            except ValueError as exc:
                self._send_json(400, {"error": {"type": "invalid_request", "message": str(exc)}})
                return

            if self.command == "DELETE":
                self._send_json(
                    405,
                    {"error": {"type": "method_not_allowed", "message": "DELETE is blocked by LoopGuard proxy"}},
                )
                return

            sess = store.get_session(session_id)
            if sess is not None and sess.get("status") in ("abort_requested", "aborted"):
                store.end_session(session_id, status="aborted", summary="Aborted")
                self._send_json(
                    429,
                    {"error": {"type": "loopguard_aborted", "reason": "ABORTED", "message": "Session aborted."}},
                    extra_headers={"X-LoopGuard-Trip": "ABORTED"},
                )
                return

            with lock:
                if state["tripped"]:
                    self._send_json(
                        429,
                        {
                            "error": {
                                "type": "loopguard_trip",
                                "reason": state["trip_reason"],
                                "message": state["trip_message"],
                            }
                        },
                        extra_headers={"X-LoopGuard-Trip": str(state["trip_reason"])},
                    )
                    return

            adapter = get_adapter(safe_path)
            is_llm_endpoint = adapter.name != "generic"
            reservation = None
            model = ""

            if is_llm_endpoint and raw_body:
                parsed_req = adapter.parse_request(safe_path, raw_body)
                model = parsed_req.model
                signal_text = parsed_req.signal_text
                if len(raw_body) > config.max_context_chars and len(signal_text) <= config.max_context_chars:
                    signal_text = raw_body.decode("utf-8", errors="replace")

                est_cost = estimate_cost_usd(parsed_req.estimated_input_tokens, 0, model=model)
                reservation = ledger.reserve(parsed_req.estimated_input_tokens, est_cost)
                if reservation is None:
                    deny_reason = (
                        "COST_BUDGET"
                        if (config.max_cost_usd > 0 and (ledger.spent_cost_usd + est_cost) > config.max_cost_usd)
                        else "TOKEN_BUDGET"
                    )
                    with lock:
                        self._latch_trip(
                            deny_reason,
                            f"Pre-request budget reservation denied (est_tokens={parsed_req.estimated_input_tokens}, est_cost=${est_cost:.4f}).",
                        )
                    self._send_json(
                        429,
                        {
                            "error": {
                                "type": "loopguard_trip",
                                "reason": deny_reason,
                                "message": state["trip_message"],
                            }
                        },
                        extra_headers={"X-LoopGuard-Trip": deny_reason},
                    )
                    return

                with lock:
                    decision = breaker.inspect_event(
                        kind=parsed_req.kind,
                        text=signal_text,
                        tokens_in=0,
                        tokens_out=0,
                        cost_usd=0.0,
                    )
                    store.record_event(
                        session_id,
                        kind=parsed_req.kind,
                        fingerprint=decision.fingerprint,
                        detail=signal_text[:500],
                    )
                    if decision.action == "trip":
                        self._latch_trip(str(decision.reason or "TRIP"), decision.message)
                if decision.action == "trip":
                    ledger.reconcile(reservation.reservation_id, 0, 0.0)
                    self._send_json(
                        429,
                        {
                            "error": {
                                "type": "loopguard_trip",
                                "reason": decision.reason,
                                "message": decision.message,
                            }
                        },
                        extra_headers={"X-LoopGuard-Trip": str(decision.reason)},
                    )
                    return
            else:
                with lock:
                    decision = breaker.inspect_event(
                        kind="http_request",
                        text=f"{self.command}:{safe_path}",
                    )
                    if decision.action == "trip":
                        self._latch_trip(str(decision.reason or "TRIP"), decision.message)
                if decision.action == "trip":
                    self._send_json(
                        429,
                        {
                            "error": {
                                "type": "loopguard_trip",
                                "reason": decision.reason,
                                "message": decision.message,
                            }
                        },
                        extra_headers={"X-LoopGuard-Trip": str(decision.reason)},
                    )
                    return

            target_url = f"{upstream_base}{safe_path}"
            forward_headers = {
                k: v
                for k, v in self.headers.items()
                if k.lower() not in _STRIPPED_REQ_HEADERS
            }
            forward_headers["Accept-Encoding"] = "identity"
            req = urllib.request.Request(
                target_url,
                data=raw_body if self.command in ("POST", "PUT", "PATCH") else None,
                headers=forward_headers,
                method=self.command,
            )

            resp = None
            try:
                resp = _PROXY_OPENER.open(req, timeout=120)
            except urllib.error.HTTPError as err:
                resp = err
            except urllib.error.URLError as exc:
                if reservation is not None:
                    ledger.reconcile(reservation.reservation_id, 0, 0.0)
                self._send_json(
                    502,
                    {"error": {"type": "upstream_error", "message": str(exc.reason)}},
                )
                return

            try:
                resp_status = resp.status if hasattr(resp, "status") else resp.code
                resp_headers = list(resp.headers.items()) if resp.headers else []
                resp_hdr_map = {k.lower(): v for k, v in resp_headers}
                resp_ct = resp_hdr_map.get("content-type", "")
                is_sse = "text/event-stream" in resp_ct.lower()
                resp_cl = resp_hdr_map.get("content-length")

                # Data path: forward headers immediately before reading full body
                self.send_response(resp_status)
                for k, v in resp_headers:
                    if k.lower() not in _STRIPPED_RESP_HEADERS:
                        self.send_header(k, v)

                if is_sse or resp_cl is None:
                    self.send_header("Connection", "close")
                    self.close_connection = True
                else:
                    self.send_header("Content-Length", resp_cl)
                self.end_headers()
                self.wfile.flush()

                # Stream body incrementally while observing bounded copy
                total_read = 0
                obs_chunks: list[bytes] = []
                sse_line_buf = ""
                parsed_usage = ParsedUsage(0, 0, False)

                while True:
                    chunk = resp.read1(STREAM_CHUNK_BYTES) if hasattr(resp, "read1") else resp.read(STREAM_CHUNK_BYTES)
                    if not chunk:
                        break
                    total_read += len(chunk)
                    if total_read > MAX_PROXY_BODY_BYTES:
                        break

                    try:
                        self.wfile.write(chunk)
                        self.wfile.flush()
                    except (BrokenPipeError, ConnectionResetError, OSError):
                        break

                    if is_sse:
                        sse_line_buf += chunk.decode("utf-8", errors="replace")
                        while "\n" in sse_line_buf:
                            line, sse_line_buf = sse_line_buf.split("\n", 1)
                            parsed_usage = adapter.parse_usage_sse_line(line.rstrip("\r"), parsed_usage)
                    elif is_llm_endpoint and len(obs_chunks) * STREAM_CHUNK_BYTES < MAX_PROXY_BODY_BYTES:
                        obs_chunks.append(chunk)

                if is_sse and sse_line_buf.strip():
                    parsed_usage = adapter.parse_usage_sse_line(sse_line_buf.strip(), parsed_usage)
                elif not is_sse and is_llm_endpoint and obs_chunks:
                    parsed_usage = adapter.parse_usage_json(b"".join(obs_chunks))

                if is_llm_endpoint and 200 <= resp_status < 300:
                    t_in = parsed_usage.tokens_in
                    t_out = parsed_usage.tokens_out
                    cost = estimate_cost_usd(t_in, t_out, model=model) if parsed_usage.usage_known else 0.0
                    if reservation is not None:
                        ledger.reconcile(reservation.reservation_id, t_in + t_out, cost)
                    if parsed_usage.usage_known and (t_in > 0 or t_out > 0):
                        with lock:
                            state["total_cost_usd"] += cost
                            # The request already counted as this call's step; the
                            # response only adds usage, so it must not count again.
                            usage_decision = breaker.inspect_event(
                                kind="llm_response",
                                count_step=False,
                                text=f"usage:{model}:{t_in}:{t_out}",
                                tokens_in=t_in,
                                tokens_out=t_out,
                                cost_usd=cost,
                            )
                            store.record_event(
                                session_id,
                                kind="llm_response",
                                fingerprint=usage_decision.fingerprint,
                                tokens_in=t_in,
                                tokens_out=t_out,
                                cost_usd=cost,
                                detail=f"model={model} in={t_in} out={t_out}",
                                is_actual_cost=False,
                            )
                            if usage_decision.action == "trip":
                                self._latch_trip(str(usage_decision.reason or "TRIP"), usage_decision.message)
                elif reservation is not None:
                    ledger.reconcile(reservation.reservation_id, 0, 0.0)
            finally:
                if resp is not None:
                    try:
                        resp.close()
                    except OSError:
                        pass

        def do_GET(self) -> None:
            self._handle_proxy()

        def do_POST(self) -> None:
            self._handle_proxy()

        def do_PUT(self) -> None:
            self._handle_proxy()

        def do_PATCH(self) -> None:
            self._handle_proxy()

        def do_DELETE(self) -> None:
            self._handle_proxy()

    return ThreadingHTTPServer((host, port), _ProxyHandler)
