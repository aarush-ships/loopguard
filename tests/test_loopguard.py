from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from loopguard.adapters import AnthropicAdapter, OpenAIAdapter, ParsedUsage, get_adapter
from loopguard.detector import BudgetLedger, CircuitBreaker, GuardConfig, estimate_cost_usd
from loopguard.runner import audit_log_file, run_guarded_command, start_proxy_server
from loopguard.store import LoopStore
from loopguard.supervisor import ProcessSupervisor, close_process_pipes
from loopguard.web import start_ui_server


class TestCircuitBreaker(unittest.TestCase):
    def test_retry_loop_normalizes_volatile_ids(self) -> None:
        cb = CircuitBreaker(GuardConfig(repeat_threshold=3, window_steps=10))
        d1 = cb.inspect_event("tool", "Tool: read_file(id=call_abc12345, uuid=550e8400-e29b-41d4-a716-446655440000)")
        d2 = cb.inspect_event("tool", "Tool: read_file(id=call_xyz98765, uuid=11111111-2222-3333-4444-555555555555)")
        d3 = cb.inspect_event("tool", "Tool: read_file(id=call_qrs55555, uuid=aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee)")
        self.assertEqual(d1.action, "allow")
        self.assertEqual(d2.action, "allow")
        self.assertEqual(d3.action, "trip")
        self.assertEqual(d3.reason, "RETRY_LOOP")

    def test_thrash_loop(self) -> None:
        cb = CircuitBreaker(GuardConfig(repeat_threshold=5, window_steps=10))
        d1 = cb.inspect_event("tool", "edit file_a.py")
        d2 = cb.inspect_event("tool", "edit file_b.py")
        d3 = cb.inspect_event("tool", "edit file_a.py")
        d4 = cb.inspect_event("tool", "edit file_b.py")
        self.assertEqual(d1.action, "allow")
        self.assertEqual(d2.action, "allow")
        self.assertEqual(d3.action, "allow")
        self.assertEqual(d4.action, "trip")
        self.assertEqual(d4.reason, "THRASH_LOOP")

    def test_sequence_loop_three_step(self) -> None:
        cb = CircuitBreaker(GuardConfig(repeat_threshold=5, window_steps=12))
        events = [
            "read config.py",
            "run pytest",
            "edit config.py",
            "read config.py",
            "run pytest",
            "edit config.py",
        ]
        decisions = [cb.inspect_event("tool", ev) for ev in events]
        self.assertTrue(all(d.action == "allow" for d in decisions[:-1]))
        self.assertEqual(decisions[-1].action, "trip")
        self.assertEqual(decisions[-1].reason, "SEQUENCE_LOOP")

    def test_error_loop_normalizes_timestamps_and_lines(self) -> None:
        cb = CircuitBreaker(GuardConfig(repeat_threshold=3))
        d1 = cb.inspect_event("error", "2026-12-14T10:00:01Z Error: failed at line 12 0x1a2b")
        d2 = cb.inspect_event("error", "2026-12-14T10:00:02Z Error: failed at line 45 0x9f00")
        d3 = cb.inspect_event("error", "2026-12-14T10:00:03Z Error: failed at line 99 0xbeef")
        self.assertEqual(d1.action, "allow")
        self.assertEqual(d2.action, "allow")
        self.assertEqual(d3.action, "trip")
        self.assertEqual(d3.reason, "ERROR_LOOP")

    def test_step_budget_and_warn(self) -> None:
        cb = CircuitBreaker(GuardConfig(max_steps=5, warn_ratio=0.8))
        actions = [cb.inspect_event("output", f"unique action {chr(65 + i)}").action for i in range(5)]
        self.assertIn("warn", actions)
        self.assertEqual(actions[-1], "trip")

    def test_token_budget(self) -> None:
        cb = CircuitBreaker(GuardConfig(max_tokens=1000))
        d1 = cb.inspect_event("output", "turn 1", tokens_in=300, tokens_out=300)
        d2 = cb.inspect_event("output", "turn 2", tokens_in=300, tokens_out=200)
        self.assertEqual(d1.action, "allow")
        self.assertEqual(d2.action, "trip")
        self.assertEqual(d2.reason, "TOKEN_BUDGET")

    def test_cost_budget(self) -> None:
        cb = CircuitBreaker(GuardConfig(max_cost_usd=1.0))
        d1 = cb.inspect_event("output", "turn 1", cost_usd=0.6)
        d2 = cb.inspect_event("output", "turn 2", cost_usd=0.5)
        self.assertEqual(d1.action, "allow")
        self.assertEqual(d2.action, "trip")
        self.assertEqual(d2.reason, "COST_BUDGET")

    def test_context_bloat(self) -> None:
        cb = CircuitBreaker(GuardConfig(max_context_chars=100))
        d = cb.inspect_event("output", "x" * 120)
        self.assertEqual(d.action, "trip")
        self.assertEqual(d.reason, "CONTEXT_BLOAT")

    def test_estimate_cost(self) -> None:
        self.assertGreater(estimate_cost_usd(1000, 500, "claude-sonnet-4"), 0.0)


class TestBudgetLedgerAndAdapters(unittest.TestCase):
    def test_concurrent_budget_reservations(self) -> None:
        ledger = BudgetLedger(max_tokens=1000, max_cost_usd=1.0)
        results: list[object] = []
        lock = threading.Lock()
        barrier = threading.Barrier(2)

        def worker() -> None:
            barrier.wait()
            res = ledger.reserve(est_tokens=600, est_cost_usd=0.6)
            with lock:
                results.append(res)

        t1 = threading.Thread(target=worker)
        t2 = threading.Thread(target=worker)
        t1.start()
        t2.start()
        t1.join()
        t2.join()

        successes = [r for r in results if r is not None]
        failures = [r for r in results if r is None]
        self.assertEqual(len(successes), 1)
        self.assertEqual(len(failures), 1)

        res = successes[0]
        ledger.reconcile(res.reservation_id, actual_tokens=400, actual_cost_usd=0.4)
        self.assertEqual(ledger.spent_tokens, 400)
        self.assertAlmostEqual(ledger.spent_cost_usd, 0.4)
        self.assertIsNotNone(ledger.reserve(est_tokens=600, est_cost_usd=0.6))

    def test_openai_and_anthropic_adapters(self) -> None:
        self.assertIsInstance(get_adapter("/v1/messages"), AnthropicAdapter)
        self.assertIsInstance(get_adapter("/v1/chat/completions"), OpenAIAdapter)

        oa = OpenAIAdapter()
        raw_req = json.dumps(
            {
                "model": "gpt-4o-mini",
                "messages": [{"role": "user", "content": "hi"}],
                "stream": True,
            }
        ).encode("utf-8")
        req = oa.parse_request("/v1/chat/completions", raw_req)
        self.assertEqual(req.model, "gpt-4o-mini")
        self.assertTrue(req.stream)
        self.assertGreater(req.estimated_input_tokens, 0)

        usage_json = oa.parse_usage_json(
            json.dumps({"usage": {"prompt_tokens": 50, "completion_tokens": 25}}).encode("utf-8")
        )
        self.assertEqual((usage_json.tokens_in, usage_json.tokens_out, usage_json.usage_known), (50, 25, True))

        ant = AnthropicAdapter()
        u0 = ParsedUsage(0, 0, False)
        u1 = ant.parse_usage_sse_line('data: {"type":"message_start","message":{"usage":{"input_tokens":100}}}', u0)
        u2 = ant.parse_usage_sse_line('data: {"type":"message_delta","usage":{"output_tokens":45}}', u1)
        self.assertEqual((u2.tokens_in, u2.tokens_out, u2.usage_known), (100, 45, True))


class TestLoopStore(unittest.TestCase):
    def test_crud_and_persistence(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "loopguard.db"
            with LoopStore(db_path=db_path) as store:
                sid = store.create_session("test", "run", "python agent.py", {"max_steps": 10})
                store.record_event(sid, "tool", "abc123", tokens_in=100, tokens_out=50, cost_usd=0.01)
                store.record_trip(sid, "RETRY_LOOP", "Repeated 3 times", saved_est_usd=0.5)
                store.end_session(sid, status="tripped", summary="Tripped")

                sess = store.get_session(sid)
                self.assertIsNotNone(sess)
                assert sess is not None
                self.assertEqual(sess["status"], "tripped")
                self.assertEqual(len(store.list_sessions()), 1)
                self.assertEqual(len(store.list_trips(session_id=sid)), 1)
                overview = store.get_overview()
                self.assertEqual(overview["total_trips"], 1)
                self.assertEqual(overview["total_tokens"], 150)

            with LoopStore(db_path=db_path) as reopened:
                self.assertIsNotNone(reopened.get_session(sid))


class TestProcessSupervisor(unittest.TestCase):
    def test_abort_live_process_and_idempotent_repeat(self) -> None:
        sup = ProcessSupervisor()
        proc = subprocess.Popen(
            [sys.executable, "-c", "import time; time.sleep(30)"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=(os.name != "nt"),
        )
        self.addCleanup(close_process_pipes, proc)
        sup.register("sess_live", proc)
        res1 = sup.request_abort("sess_live")
        self.assertTrue(res1["found"])
        self.assertTrue(res1["terminated"])
        self.assertEqual(res1["state"], "aborted")
        self.assertIsNotNone(proc.poll())

        res2 = sup.request_abort("sess_live")
        self.assertEqual(res2["state"], "aborted")

    def test_abort_race_with_natural_completion(self) -> None:
        sup = ProcessSupervisor()
        proc = subprocess.Popen(
            [sys.executable, "-c", "print('done')"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=(os.name != "nt"),
        )
        self.addCleanup(close_process_pipes, proc)
        proc.wait(timeout=5)
        sup.register("sess_done", proc)
        res = sup.request_abort("sess_done")
        self.assertTrue(res["found"])
        self.assertEqual(res["state"], "completed")

    @unittest.skipIf(os.name == "nt", "SIGTERM trap test is POSIX-specific")
    def test_escalation_on_sigterm_ignoring_process(self) -> None:
        sup = ProcessSupervisor()
        script = (
            "import signal, time\n"
            "signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
            "print('ready', flush=True)\n"
            "time.sleep(30)\n"
        )
        proc = subprocess.Popen(
            [sys.executable, "-c", script],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            start_new_session=True,
        )
        self.addCleanup(close_process_pipes, proc)
        assert proc.stdout is not None
        _ = proc.stdout.readline()
        sup.register("sess_stubborn", proc)
        res = sup.request_abort("sess_stubborn", grace_sec=0.3)
        self.assertTrue(res["terminated"])
        self.assertEqual(res["state"], "aborted")
        self.assertIsNotNone(proc.poll())


class TestRunnerProxyAndUI(unittest.TestCase):
    def test_run_guarded_command_trips_looping_script(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            with LoopStore(db_path=Path(tmpdir) / "guard.db") as store:
                cfg = GuardConfig(repeat_threshold=3, max_steps=20)
                script = (
                    "import time\n"
                    "for i in range(20):\n"
                    "    print('Tool: search(query=same)', flush=True)\n"
                    "    time.sleep(0.02)\n"
                )
                rc = run_guarded_command([sys.executable, "-c", script], config=cfg, store=store)
                self.assertEqual(rc, 42)
                self.assertGreaterEqual(len(store.list_trips()), 1)

    def test_audit_log_file_and_reject_symlink_binary(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            log_path = Path(tmpdir) / "agent.log"
            log_path.write_text("Tool: read_file(a.py)\n" * 6, encoding="utf-8")
            report = audit_log_file(log_path, GuardConfig(repeat_threshold=3))
            self.assertIsNotNone(report["first_trip"])
            self.assertEqual(report["first_trip"]["reason"], "RETRY_LOOP")

            bin_path = Path(tmpdir) / "binary.log"
            bin_path.write_bytes(b"\x00\x01\x02\x03")
            with self.assertRaises(ValueError):
                audit_log_file(bin_path, GuardConfig())

    def test_proxy_incremental_streaming_and_trip_latch(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            with LoopStore(db_path=Path(tmpdir) / "bad.db") as store:
                with self.assertRaises(ValueError):
                    start_proxy_server(0, "file:///etc/passwd", GuardConfig(), store)
                with self.assertRaises(ValueError):
                    start_proxy_server(0, "http://169.254.169.254/latest", GuardConfig(), store)

        upstream_calls = {"count": 0, "accept_encoding": ""}
        release_second_chunk = threading.Event()

        class _UpstreamHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: object) -> None:
                return

            def do_POST(self) -> None:
                upstream_calls["count"] += 1
                upstream_calls["accept_encoding"] = self.headers.get("Accept-Encoding", "")
                length = int(self.headers.get("Content-Length") or 0)
                _ = self.rfile.read(length)
                chunk1 = b'data: {"id":"1","choices":[{"delta":{"content":"hello"}}]}\n\n'
                chunk2 = (
                    b'data: {"id":"1","usage":{"prompt_tokens":120,"completion_tokens":80}}\n\n'
                    b'data: [DONE]\n\n'
                )
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(chunk1)
                self.wfile.flush()
                released = release_second_chunk.wait(timeout=5.0)
                upstream_calls["timed_out"] = not released
                self.wfile.write(chunk2)
                self.wfile.flush()
                self.close_connection = True

        upstream = HTTPServer(("127.0.0.1", 0), _UpstreamHandler)
        u_port = upstream.server_address[1]
        u_thread = threading.Thread(target=upstream.serve_forever, daemon=True)
        u_thread.start()

        with tempfile.TemporaryDirectory() as tmpdir:
            with LoopStore(db_path=Path(tmpdir) / "proxy.db") as store:
                proxy = start_proxy_server(
                    port=0,
                    upstream_url=f"http://127.0.0.1:{u_port}",
                    allow_private_upstream=True,
                    config=GuardConfig(repeat_threshold=5, max_tokens=200),
                    store=store,
                )
                p_port = proxy.server_address[1]
                p_thread = threading.Thread(target=proxy.serve_forever, daemon=True)
                p_thread.start()
                try:
                    payload = json.dumps(
                        {
                            "model": "gpt-4o-mini",
                            "stream": True,
                            "messages": [{"role": "user", "content": "hello"}],
                        }
                    ).encode("utf-8")
                    url = f"http://127.0.0.1:{p_port}/v1/chat/completions"

                    # Request 1: verify chunk1 arrives BEFORE release_second_chunk is set!
                    req1 = Request(
                        url,
                        data=payload,
                        headers={"Content-Type": "application/json", "Accept-Encoding": "gzip"},
                        method="POST",
                    )
                    with urlopen(req1, timeout=5) as resp:
                        self.assertEqual(resp.status, 200)
                        first_line = resp.readline()
                        self.assertIn(b'"hello"', first_line)
                        # Now unblock upstream's final usage chunk
                        release_second_chunk.set()
                        rest = resp.read()
                        self.assertIn(b"[DONE]", rest)

                    self.assertFalse(upstream_calls.get("timed_out", False))
                    self.assertEqual(upstream_calls["accept_encoding"], "identity")
                    # Wait briefly for proxy post-stream accounting to commit
                    time.sleep(0.05)
                    self.assertGreaterEqual(len(store.list_trips()), 1)

                    # Request 2 is blocked by latched trip before reaching upstream
                    req2 = Request(url, data=payload, headers={"Content-Type": "application/json"}, method="POST")
                    with self.assertRaises(HTTPError) as ctx:
                        urlopen(req2)
                    self.assertEqual(ctx.exception.code, 429)
                    self.assertEqual(upstream_calls["count"], 1)

                    # Authority confusion / @evil.com must be rejected with 400
                    bad_req = Request(
                        f"http://127.0.0.1:{p_port}/@evil.com/steal",
                        data=payload,
                        headers={"Content-Type": "application/json"},
                        method="POST",
                    )
                    with self.assertRaises(HTTPError) as bad_ctx:
                        urlopen(bad_req)
                    self.assertEqual(bad_ctx.exception.code, 400)
                finally:
                    release_second_chunk.set()
                    proxy.shutdown()
                    proxy.server_close()
                    upstream.shutdown()
                    upstream.server_close()

    def test_ui_server_endpoints_and_csrf_dns_rebinding_checks(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            with LoopStore(db_path=Path(tmpdir) / "ui.db") as store:
                sid = store.create_session("demo", "run", "python loop.py", {})
                server = start_ui_server(port=0, store=store)
                port = server.server_address[1]
                thread = threading.Thread(target=server.serve_forever, daemon=True)
                thread.start()
                try:
                    base = f"http://127.0.0.1:{port}"
                    with urlopen(f"{base}/") as resp:
                        self.assertEqual(resp.status, 200)
                        self.assertIn("LoopGuard", resp.read().decode("utf-8"))

                    # Cross-site GET blocked
                    cross_get = Request(f"{base}/api/overview", headers={"Sec-Fetch-Site": "cross-site"})
                    with self.assertRaises(HTTPError) as gctx:
                        urlopen(cross_get)
                    self.assertEqual(gctx.exception.code, 403)

                    # Missing CSRF header on POST blocked even with loopback Origin
                    no_csrf = Request(
                        f"{base}/api/sessions/{sid}/abort",
                        data=b"{}",
                        headers={"Origin": f"http://127.0.0.1:{port}"},
                        method="POST",
                    )
                    with self.assertRaises(HTTPError) as nctx:
                        urlopen(no_csrf)
                    self.assertEqual(nctx.exception.code, 403)

                    # Without an attached live ProcessSupervisor, abort records 'abort_requested'
                    good_req = Request(
                        f"{base}/api/sessions/{sid}/abort",
                        data=b"{}",
                        headers={
                            "Origin": f"http://127.0.0.1:{port}",
                            "X-LoopGuard-Action": "abort",
                        },
                        method="POST",
                    )
                    with urlopen(good_req) as resp:
                        body = json.loads(resp.read().decode("utf-8"))
                        self.assertTrue(body["ok"])
                        self.assertEqual(body["status"], "abort_requested")

                    sess = store.get_session(sid)
                    assert sess is not None
                    self.assertEqual(sess["status"], "abort_requested")
                finally:
                    server.shutdown()
                    server.server_close()

    def test_ui_server_rejected_posts_never_reset_connection(self) -> None:
        # Regression: replying without consuming the request body caused
        # intermittent ConnectionResetError on the client side.
        with tempfile.TemporaryDirectory() as tmpdir:
            with LoopStore(db_path=Path(tmpdir) / "ui_rst.db") as store:
                sid = store.create_session("demo", "run", "python loop.py", {})
                server = start_ui_server(port=0, store=store)
                port = server.server_address[1]
                thread = threading.Thread(target=server.serve_forever, daemon=True)
                thread.start()
                try:
                    payload = b"x" * 32768
                    for _ in range(40):
                        req = Request(
                            f"http://127.0.0.1:{port}/api/sessions/{sid}/abort",
                            data=payload,
                            headers={"Origin": f"http://127.0.0.1:{port}"},
                            method="POST",
                        )
                        with self.assertRaises(HTTPError) as ctx:
                            urlopen(req)
                        self.assertEqual(ctx.exception.code, 403)
                        self.assertFalse(json.loads(ctx.exception.read().decode("utf-8"))["ok"])
                        ctx.exception.close()
                finally:
                    server.shutdown()
                    server.server_close()

    def test_ui_server_with_supervisor_terminates_live_session(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            with LoopStore(db_path=Path(tmpdir) / "ui_sup.db") as store:
                sup = ProcessSupervisor()
                sid = store.create_session("live", "run", "python sleep.py", {})
                proc = subprocess.Popen(
                    [sys.executable, "-c", "import time; time.sleep(30)"],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    start_new_session=(os.name != "nt"),
                )
                self.addCleanup(close_process_pipes, proc)
                sup.register(sid, proc)
                server = start_ui_server(port=0, store=store, supervisor=sup)
                port = server.server_address[1]
                thread = threading.Thread(target=server.serve_forever, daemon=True)
                thread.start()
                try:
                    req = Request(
                        f"http://127.0.0.1:{port}/api/sessions/{sid}/abort",
                        data=b"{}",
                        headers={
                            "Origin": f"http://127.0.0.1:{port}",
                            "X-LoopGuard-Action": "abort",
                        },
                        method="POST",
                    )
                    with urlopen(req) as resp:
                        body = json.loads(resp.read().decode("utf-8"))
                        self.assertTrue(body["ok"])
                        self.assertEqual(body["status"], "aborted")
                        self.assertTrue(body["terminated"])
                    self.assertIsNotNone(proc.poll())
                finally:
                    server.shutdown()
                    server.server_close()


if __name__ == "__main__":
    unittest.main()
