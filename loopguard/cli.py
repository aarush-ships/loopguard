from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .detector import GuardConfig
from .runner import audit_log_file, run_guarded_command, start_proxy_server
from .store import LoopStore
from .web import start_ui_server


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="loopguard",
        description="Active AI agent loop and quota circuit breaker.",
    )
    sub = parser.add_subparsers(dest="subcommand", required=True)

    p_run = sub.add_parser("run", help="Run a command under LoopGuard supervision")
    p_run.add_argument("--max-steps", type=int, default=60)
    p_run.add_argument("--max-tokens", type=int, default=250000)
    p_run.add_argument("--max-cost", type=float, default=2.0)
    p_run.add_argument("--repeat", type=int, default=3)
    p_run.add_argument("--db", type=str, default=None)
    p_run.add_argument("--name", type=str, default="")
    p_run.add_argument("cmd", nargs=argparse.REMAINDER)

    p_proxy = sub.add_parser("proxy", help="Start local 127.0.0.1 LLM circuit-breaker proxy")
    p_proxy.add_argument("--port", type=int, default=4040)
    p_proxy.add_argument("--upstream", type=str, default="https://api.openai.com")
    p_proxy.add_argument("--max-steps", type=int, default=60)
    p_proxy.add_argument(
        "--allow-private-upstream",
        action="store_true",
        help="Allow loopback/LAN upstreams (e.g. a local model server). Metadata IPs stay blocked.",
    )
    p_proxy.add_argument("--max-tokens", type=int, default=250000)
    p_proxy.add_argument("--max-cost", type=float, default=2.0)
    p_proxy.add_argument("--repeat", type=int, default=3)
    p_proxy.add_argument("--db", type=str, default=None)

    p_ui = sub.add_parser("ui", help="Start LoopGuard local web dashboard")
    p_ui.add_argument("--port", type=int, default=4041)
    p_ui.add_argument("--db", type=str, default=None)

    p_status = sub.add_parser("status", help="Show LoopGuard overview and recent trips")
    p_status.add_argument("--db", type=str, default=None)
    p_status.add_argument("--json", action="store_true")

    p_audit = sub.add_parser("audit", help="Audit an existing agent log file for loops")
    p_audit.add_argument("logfile", type=str)
    p_audit.add_argument("--repeat", type=int, default=3)
    p_audit.add_argument("--max-tokens", type=int, default=250000)
    p_audit.add_argument("--json", action="store_true")

    return parser


def _cmd_run(args: argparse.Namespace) -> int:
    cmd = list(args.cmd)
    if cmd and cmd[0] == "--":
        cmd = cmd[1:]
    if not cmd:
        sys.stderr.write("Error: missing command after '--'\n")
        return 2

    config = GuardConfig(
        max_steps=args.max_steps,
        max_tokens=args.max_tokens,
        max_cost_usd=args.max_cost,
        repeat_threshold=args.repeat,
    )
    with LoopStore(db_path=args.db) as store:
        return run_guarded_command(cmd=cmd, config=config, store=store, name=args.name)


def _cmd_proxy(args: argparse.Namespace) -> int:
    config = GuardConfig(
        max_steps=args.max_steps,
        max_tokens=args.max_tokens,
        max_cost_usd=args.max_cost,
        repeat_threshold=args.repeat,
    )
    with LoopStore(db_path=args.db) as store:
        try:
            server = start_proxy_server(
                port=args.port,
                upstream_url=args.upstream,
                config=config,
                store=store,
                allow_private_upstream=args.allow_private_upstream,
            )
        except ValueError as exc:
            sys.stderr.write(f"Error: {exc}\n")
            return 2
        sys.stdout.write(f"LoopGuard proxy listening on http://127.0.0.1:{args.port} -> {args.upstream}\n")
        sys.stdout.flush()
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            server.server_close()
    return 0


def _cmd_ui(args: argparse.Namespace) -> int:
    with LoopStore(db_path=args.db) as store:
        server = start_ui_server(port=args.port, store=store)
        sys.stdout.write(f"LoopGuard UI listening on http://127.0.0.1:{args.port}\n")
        sys.stdout.flush()
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            server.server_close()
    return 0


def _cmd_status(args: argparse.Namespace) -> int:
    with LoopStore(db_path=args.db) as store:
        overview = store.get_overview()
        trips = store.list_trips(limit=10)

    if args.json:
        sys.stdout.write(json.dumps({"overview": overview, "trips": trips}, indent=2, default=str) + "\n")
        return 0

    sys.stdout.write("LoopGuard Status\n")
    for k, v in overview.items():
        sys.stdout.write(f"  {k}: {v}\n")

    sys.stdout.write(f"\nRecent Trips ({len(trips)}):\n")
    for trip in trips:
        sys.stdout.write(
            f"  [{trip.get('reason')}] session={trip.get('session_id')} "
            f"saved=${trip.get('saved_est_usd', 0.0):.4f} — {trip.get('detail')}\n"
        )
    return 0


def _cmd_audit(args: argparse.Namespace) -> int:
    log_path = Path(args.logfile)
    config = GuardConfig(
        repeat_threshold=args.repeat,
        max_tokens=args.max_tokens,
    )
    try:
        report = audit_log_file(log_path, config=config)
    except (OSError, ValueError) as exc:
        sys.stderr.write(f"Error: {exc}\n")
        return 2

    if args.json:
        sys.stdout.write(json.dumps(report, indent=2, default=str) + "\n")
        return 0

    sys.stdout.write(
        f"Audit: {report['lines_scanned']} lines, {report['events_recorded']} events, "
        f"est_waste={report['estimated_waste_pct']}%\n"
    )
    if report["first_trip"]:
        t = report["first_trip"]
        sys.stdout.write(
            f"  First trip at line {t['line']} [{t['reason']}]: {t['message']}\n"
        )
    else:
        sys.stdout.write("  No circuit-breaker trips detected.\n")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    dispatch = {
        "run": _cmd_run,
        "proxy": _cmd_proxy,
        "ui": _cmd_ui,
        "status": _cmd_status,
        "audit": _cmd_audit,
    }
    return dispatch[args.subcommand](args)


if __name__ == "__main__":
    raise SystemExit(main())
