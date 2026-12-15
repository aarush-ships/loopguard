# LoopGuard Threat Model (v0.2.0)

## 1. Trust Boundaries

1. **Loopback Control Plane (`127.0.0.1`):**
   - Both `loopguard ui` and `loopguard proxy` refuse non-loopback bind hosts (`127.0.0.1`, `localhost`, `::1`).
   - Web UI endpoints validate `Host`, `Origin`, `Referer`, and `Sec-Fetch-Site` to mitigate DNS rebinding and cross-site request forgery. State-changing `POST /api/sessions/<id>/abort` requests additionally require `X-LoopGuard-Action: abort`.
2. **Upstream Proxy Target (`--upstream`):**
   - Only `http://` and `https://` schemes are permitted.
   - The upstream host is resolved with `socket.getaddrinfo()` at startup and **every** returned address is checked, so a public-looking hostname that resolves to an internal IP is rejected.
   - IP literals are normalized before checking, including legacy numeric IPv4 forms (`2852039166`, `0xa9fea9fe`) and IPv4-mapped IPv6 (`::ffff:169.254.169.254`, checked as the embedded IPv4 address).
   - Always blocked: link-local (`169.254.0.0/16`, `fe80::/10`), cloud metadata endpoints (`169.254.169.254`, AWS IPv6 IMDS `fd00:ec2::254`), unspecified (`0.0.0.0`, `::`), multicast and reserved ranges.
   - Blocked by default: loopback (`127.0.0.0/8`, `::1`), private/ULA ranges (`10/8`, `172.16/12`, `192.168/16`, `fc00::/7`) and other non-global addresses. `--allow-private-upstream` opts in for local or LAN model servers (for example Ollama on `127.0.0.1:11434`); metadata and link-local addresses stay blocked even then.
   - Residual risk: validation happens once at startup, so DNS that changes after startup (rebinding) is not re-checked per request. Point `--upstream` at hosts you control or trust.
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
