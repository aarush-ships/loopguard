# LoopGuard v0.2.0

Stop AI coding agents from burning your quota on silent retry loops, thrashing edits, and runaway context bloat—in real time, before the tokens are spent.

## What Is Implemented Today

- **Process Supervision (`loopguard run`):** Spawns the target command in its own process group/session, monitors stdout/stderr line-by-line, and terminates the process tree (`SIGTERM` -> bounded grace -> `SIGKILL` / `taskkill /F /T`) with deterministic exit code `42` on trip or abort.
- **Incremental Streaming HTTP Proxy (`loopguard proxy`):** Loopback `127.0.0.1` proxy for OpenAI- and Anthropic-compatible APIs. Streams SSE and chunked responses incrementally without buffering the full body in memory, enforces pre-request atomic budget reservations (`BudgetLedger`) and post-response reconciliation, and latches trips with HTTP `429`.
- **Layered Loop & Budget Detection:** Detects `RETRY_LOOP`, `THRASH_LOOP` (`A -> B -> A -> B`), `SEQUENCE_LOOP` (`A -> B -> C -> A -> B -> C`), `ERROR_LOOP`, `CONTEXT_BLOAT`, `STEP_BUDGET`, `TOKEN_BUDGET`, and `COST_BUDGET`.
- **Separate Accounting:** Tracks `output_events`, `model_requests`, `tool_calls`, `estimated_cost_usd`, and `actual_cost_usd` in SQLite WAL (`~/.loopguard/loopguard.db` by default).
- **Hardened Loopback UI (`loopguard ui`):** `127.0.0.1`-only dashboard with Host, Origin, `Sec-Fetch-Site`, and `X-LoopGuard-Action` CSRF checks.

## 30-Second Quickstart

```bash
pip install -e .
```

Wrap any agent or script:
```bash
loopguard run --max-steps 40 --max-cost 1.50 --repeat 3 -- python my_agent.py
```

Run the local `127.0.0.1` HTTP circuit-breaker proxy:
```bash
loopguard proxy --port 4040 --upstream https://api.openai.com --max-cost 2.00 --max-steps 60
```

Launch the local dashboard, audit a log file, or check status:
```bash
loopguard ui --port 4041
loopguard audit agent.log --repeat 3
loopguard status
```

## Known Limitations & Non-Guarantees

- **Separate UI Process Abort:** If `loopguard ui` runs in a separate process from `loopguard run` without a shared `ProcessSupervisor`, clicking Abort records `abort_requested` in SQLite rather than sending OS signals across process boundaries; `loopguard run` polls and honors `abort_requested` on its next check.
- **Pricing Table:** Model pricing (`PRICING_VERSION = 2026-12-14`) is an estimate and may differ from your provider's negotiated or updated billing rates.
- **Local model servers:** loopback and LAN upstreams are blocked by default. Add `--allow-private-upstream` to proxy to one, for example `loopguard proxy --upstream http://127.0.0.1:11434 --allow-private-upstream`. Cloud metadata addresses stay blocked. `python -m loopguard` works the same as the `loopguard` command.
- **HTTPS Upstream Only / No Local TLS:** The local proxy speaks plain HTTP on `127.0.0.1` and forwards to your configured `--upstream` URL (HTTPS recommended for remote APIs).

## Uninstall / Data Cleanup

```bash
pip uninstall loopguard
rm -rf ~/.loopguard   # deletes local SQLite session and trip history
```

See [THREAT_MODEL.md](THREAT_MODEL.md) for trust boundaries and security assumptions.

## License

MIT — Aarush Gupta / AGX Studios
