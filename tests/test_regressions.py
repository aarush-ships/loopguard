from __future__ import annotations

import json
import socket
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest import mock
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from loopguard import cli
from loopguard.detector import GuardConfig
from loopguard.runner import _validate_upstream_url, start_proxy_server
from loopguard.store import LoopStore
from loopguard.supervisor import ProcessSupervisor


def _fake_getaddrinfo(ip: str):
    family = socket.AF_INET6 if ":" in ip else socket.AF_INET

    def _impl(host, port, *args, **kwargs):
        sockaddr = (ip, port or 0, 0, 0) if family == socket.AF_INET6 else (ip, port or 0)
        return [(family, socket.SOCK_STREAM, 6, "", sockaddr)]

    return _impl


class TestUpstreamSsrfValidation(unittest.TestCase):
    BLOCKED_LITERALS = [
        "http://169.254.169.254/latest/meta-data",
        "http://[::ffff:169.254.169.254]/latest/meta-data",
        "http://[fd00:ec2::254]/latest/meta-data",
        "http://2852039166/latest/meta-data",
        "http://0x7f000001/",
        "http://0.0.0.0/",
        "http://[::]/",
        "http://127.0.0.1:11434",
        "http://[::1]/",
        "http://224.0.0.1/",
        "http://240.0.0.1/",
        "http://10.0.0.5/",
        "http://192.168.1.1/",
    ]

    def test_blocks_dangerous_literal_hosts(self) -> None:
        for url in self.BLOCKED_LITERALS:
            with self.subTest(url=url):
                with self.assertRaises(ValueError):
                    _validate_upstream_url(url)

    def test_blocks_hostname_resolving_to_metadata_ip(self) -> None:
        with mock.patch("loopguard.runner.socket.getaddrinfo", _fake_getaddrinfo("169.254.169.254")):
            with self.assertRaises(ValueError):
                _validate_upstream_url("https://metadata.evil.example")

    def test_blocks_hostname_resolving_to_ipv4_mapped_metadata(self) -> None:
        with mock.patch("loopguard.runner.socket.getaddrinfo", _fake_getaddrinfo("::ffff:169.254.169.254")):
            with self.assertRaises(ValueError):
                _validate_upstream_url("https://mapped.evil.example")

    def test_unresolvable_host_is_rejected(self) -> None:
        def _fail(*a, **k):
            raise socket.gaierror("no such host")

        with mock.patch("loopguard.runner.socket.getaddrinfo", _fail):
            with self.assertRaises(ValueError):
                _validate_upstream_url("https://does-not-exist.invalid")

    def test_allows_public_host(self) -> None:
        with mock.patch("loopguard.runner.socket.getaddrinfo", _fake_getaddrinfo("104.18.6.192")):
            self.assertEqual(_validate_upstream_url("https://api.openai.com/"), "https://api.openai.com")

    def test_private_allowed_only_with_explicit_opt_in_but_never_metadata(self) -> None:
        self.assertEqual(
            _validate_upstream_url("http://127.0.0.1:11434", allow_private=True),
            "http://127.0.0.1:11434",
        )
        with self.assertRaises(ValueError):
            _validate_upstream_url("http://169.254.169.254", allow_private=True)
        with self.assertRaises(ValueError):
            _validate_upstream_url("http://[::ffff:169.254.169.254]", allow_private=True)


class TestProxyStepCounting(unittest.TestCase):
    def test_one_request_with_usage_counts_one_step(self) -> None:
        class _Upstream(BaseHTTPRequestHandler):
            def log_message(self, *a):
                return

            def do_POST(self):
                self.rfile.read(int(self.headers.get("Content-Length", "0")))
                body = json.dumps({"usage": {"prompt_tokens": 5, "completion_tokens": 5}}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        upstream = HTTPServer(("127.0.0.1", 0), _Upstream)
        threading.Thread(target=upstream.serve_forever, daemon=True).start()
        try:
            with tempfile.TemporaryDirectory() as tmpdir, LoopStore(db_path=Path(tmpdir) / "p.db") as store:
                cfg = GuardConfig(max_steps=4, repeat_threshold=50, max_tokens=10_000_000, max_cost_usd=1000.0)
                proxy = start_proxy_server(
                    port=0,
                    upstream_url=f"http://127.0.0.1:{upstream.server_address[1]}",
                    config=cfg,
                    store=store,
                    allow_private_upstream=True,
                )
                threading.Thread(target=proxy.serve_forever, daemon=True).start()
                try:
                    url = f"http://127.0.0.1:{proxy.server_address[1]}/v1/chat/completions"
                    statuses = []
                    for i in range(3):
                        payload = json.dumps(
                            {"model": "gpt-4o-mini", "messages": [{"role": "user", "content": f"distinct prompt {i}"}]}
                        ).encode()
                        req = Request(url, data=payload, headers={"Content-Type": "application/json"}, method="POST")
                        try:
                            with urlopen(req) as resp:
                                resp.read()
                                statuses.append(resp.status)
                        except HTTPError as err:
                            err.read()
                            err.close()
                            statuses.append(err.code)
                    # 3 LLM calls are 3 steps; with max_steps=4 none should trip.
                    self.assertEqual(statuses, [200, 200, 200])
                finally:
                    proxy.shutdown()
                    proxy.server_close()
        finally:
            upstream.shutdown()
            upstream.server_close()


class TestCliAndEntrypoint(unittest.TestCase):
    def test_proxy_accepts_max_steps_and_passes_it(self) -> None:
        args = cli._build_parser().parse_args(["proxy", "--max-steps", "7", "--db", ":memory:"])
        self.assertEqual(args.max_steps, 7)
        captured = {}

        def _fake_start(**kwargs):
            captured.update(kwargs)
            raise ValueError("stop here")

        with mock.patch("loopguard.cli.start_proxy_server", side_effect=lambda **kw: _fake_start(**kw)):
            with mock.patch("loopguard.cli.LoopStore") as store_cls:
                store_cls.return_value.__enter__.return_value = object()
                with mock.patch("sys.stderr"):
                    rc = cli._cmd_proxy(args)
        self.assertEqual(rc, 2)
        self.assertEqual(captured["config"].max_steps, 7)

    def test_python_dash_m_help(self) -> None:
        res = subprocess.run(
            [sys.executable, "-m", "loopguard", "--help"],
            capture_output=True,
            text=True,
            timeout=30,
            cwd=str(Path(__file__).resolve().parents[1]),
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("loopguard", res.stdout)


class TestSupervisorClosesPipes(unittest.TestCase):
    def test_request_abort_closes_child_pipes(self) -> None:
        sup = ProcessSupervisor()
        proc = subprocess.Popen(
            [sys.executable, "-c", "import time; time.sleep(30)"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
        )
        sup.register("s", proc)
        sup.request_abort("s")
        self.assertTrue(proc.stdout.closed)
        self.assertTrue(proc.stderr.closed)


if __name__ == "__main__":
    unittest.main()
