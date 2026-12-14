# LoopGuard Threat Model (v0.2.0)

## 1. Trust Boundaries

1. **Loopback Control Plane (`127.0.0.1`):**
   - Both `loopguard ui` and `loopguard proxy` refuse non-loopback bind hosts (`127.0.0.1`, `localhost`, `::1`).
   - Web UI endpoints validate `Host`, `Origin`, `Referer`, and `Sec-Fetch-Site` to mitigate DNS rebinding and cross-site request forgery. State-changing `POST /api/sessions/<id>/abort` requests additionally require `X-LoopGuard-Action: abort`.
2. **Upstream Proxy Target (`--upstream`):**
   - Only `http://` and `https://` schemes are permitted.
   - Link-local metadata IPs (`169.254.169.254`, `169.254.0.0/16`) are blocked.
   - Requests containing authority-confusion paths (e.g. `/@evil.com/...` or scheme-relative `//...`) are rejected with HTTP `400`.
3. **Child Process Execution (`loopguard run`):**
   - Runs with the invoking user's OS privileges; LoopGuard is a resource/loop circuit breaker, **not** an OS sandbox.
   - Uses `subprocess.Popen` without `shell=True` and terminates the full process group/tree on trip or abort.
4. **Local Persistence (`~/.loopguard/loopguard.db`):**
   - SQLite WAL database stores session metadata, normalized event hashes/previews, token/cost totals, and trip reasons.
   - Raw API keys (`Authorization`, `x-api-key`) are forwarded to `--upstream` in memory and are never persisted to SQLite.

## 2. Out of Scope

- **Malicious Local Users:** Any process running as the same OS user can access `127.0.0.1` ports or read `~/.loopguard/loopguard.db`.
- **Untrusted Agent Code:** `loopguard run` does not sandbox filesystem or network access of the wrapped agent.
- **Remote Multi-Tenant Hosting:** LoopGuard is designed strictly for single-user local execution.
