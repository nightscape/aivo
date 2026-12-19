# Design: Remote Control with any inference key (`aivo claude` forward proxy)

Status: accepted; D1–D4 decided 2026-12-18 (all as recommended). Evidence: `experiment/STEPS.md` (all checks run 2026-12-18).

## 1. First principles

Goals, in priority order:

1. **First-party features under `aivo claude` with any key.** Remote Control, artifact publishing
   and the claude.ai session work while inference goes to a non-Anthropic key (AKI, DeepSeek, …).
2. **Fail closed.** Inference never reaches Anthropic by accident. A broken route is an error, never
   a silent fallback to subscription quota.
3. **One engine.** Inference goes through the routers aivo already starts for Claude. No second
   translation path (anti-goal "one agent engine").
4. **Per-launch scope.** Nothing outside the launched child changes: no system trust store, no
   launchd job, no edit of the agent's config files (anti-goal).

Constraints: 10 MiB musl size gate (`.github/workflows/size-check.yml`); cross-platform; CC's
gate disables Remote Control when `ANTHROPIC_BASE_URL` is not Anthropic or `ANTHROPIC_AUTH_TOKEN`
is set (CC ≥ 2.1.196).

## 2. What the experiment proved

`experiment/run.sh` (mitmproxy → `aivo serve`, CC 2.1.352, Max login, AKI
`deepseek-v4.1-flash-1214-tl5`):

| Works | Does not work |
|---|---|
| Session start, tool use, subagents, `/compact` | Web search: `web_search_20250305` is an Anthropic server tool |
| Remote Control: register, heartbeat, events; phone → terminal and web → terminal, each echoed in the other UI | `/model` picker lists only Anthropic names; injecting into bootstrap had no visible effect |
| CC's first-party request fields and ~18 betas pass `aivo serve` → AKI with 200 | |

Also learned: one startup request uses a hard-coded `claude-haiku-4-5-20251001`, outside the
model-slot env vars. 0 of ~60 inference requests reached Anthropic.

## 3. Target architecture

```
aivo claude --model AKI::deepseek-… --proxy
  │
  ├─ injector + prepare_runtime_env: unchanged. They start the Claude router for the key
  │    and produce ANTHROPIC_BASE_URL (router loopback, or the native upstream in Direct mode)
  │    + ANTHROPIC_AUTH_TOKEN (loopback token, or the real key in Direct mode).
  ├─ NEW: rc step (only with --proxy)
  │    1. take ANTHROPIC_BASE_URL + ANTHROPIC_AUTH_TOKEN out of the child env → inference target
  │    2. start ForwardProxy(inference target, per-launch CA) on 127.0.0.1:<ephemeral>
  │    3. child env: HTTPS_PROXY, NO_PROXY=localhost,127.0.0.1,::1, NODE_EXTRA_CA_CERTS=<ca file>;
  │       unset ANTHROPIC_BASE_URL / ANTHROPIC_AUTH_TOKEN / ANTHROPIC_API_KEY (AIVO_INTERNAL_ENV_UNSET)
  │    4. CLAUDE_ENV_FILE=<restore script> so Bash-tool commands get the user's values back (§3.5)
  │    5. self-check: `claude auth status --json` with that env → authMethod "claude.ai", else error
  └─ spawn claude, wait; ForwardProxy lives and dies with the aivo process
```

The rc step consumes the injector's output. It does not know router kinds. Every connection mode
(Direct, Routed, Copilot, OpenRouter, Ollama, tier routing) therefore gets Remote Control with one
code path, and the router selection logic stays the single source of truth.

### 3.1 ForwardProxy (`src/services/forward_proxy.rs`)

| Incoming | Action |
|---|---|
| `CONNECT api.anthropic.com:443` | TLS-terminate with a leaf cert from the per-launch CA; serve HTTP/1.1 (ALPN `http/1.1` only) |
| ↳ `/v1/messages*` | forward to the inference target (`Authorization: Bearer <target token>`, strip `x-api-key`); map model ids (§3.3); stream the response |
| ↳ any other path | forward to `https://api.anthropic.com` unchanged; stream both bodies; no write timeout (RC long polls) |
| `CONNECT` any other host | blind TCP tunnel, never decrypted |
| plain-HTTP proxy request | `405`. aivo sets only `HTTPS_PROXY`, so only a misconfigured client gets here. (rc-proxy sends these to Anthropic — a bug we do not copy.) |

The routing decision is a pure function `route(method, host, path) -> Route`; it is the unit under
property tests. A `/v1/messages*` request has no path to Anthropic in the type: `Route::Inference`
carries only the inference target.

Building blocks: `hyper` server + `http1` features (today only `client`), `tokio-rustls` server side
(already compiled), `rcgen` for certificates on `ring` (already compiled), `reqwest` streaming for
both upstreams. aivo's hand-rolled router server is not reused: it reads one whole request as a
`String` per connection, which does not fit keep-alive, long polls and binary bodies.

### 3.2 Per-launch CA

aivo generates a new CA key pair in memory at each launch. Only the certificate is written, to a
0600 temp file that is removed after the child exits. The key never touches disk. A user
`NODE_EXTRA_CA_CERTS` is concatenated into the same file, so a corporate CA keeps working. Only the
child process trusts the CA, and only through that env var.

### 3.3 Model ids

The model-slot env vars still pick the model (as today). The ForwardProxy maps a `claude-*` model it
does not route — today the hard-coded startup haiku id — to the haiku slot value. Exact rule is a
stage-1 detail; it must never pass a `claude-*` id to a non-Anthropic upstream.

### 3.4 Control-plane identity

Remote Control needs a full claude.ai login (scope `user:sessions:claude_code`). Two sources:

- the user's own CC login (CC's store, untouched) — zero setup, used in the experiment;
- a Claude-login key from Stage A of `proposals/claude-account-pools/` via its credential slot
  (`CLAUDE_SECURESTORAGE_CONFIG_DIR`) — lets the control-plane account differ per launch.

See D2.

### 3.5 Child processes

CC has no proxy or CA setting outside environment variables; a `settings.json` `env` block (also a
temporary one via `--settings`) is copied into CC's own environment, so its children inherit it the
same way. What CC does offer per child kind:

| Child | Mechanism | Covers |
|---|---|---|
| Bash (and PowerShell) tool commands | `CLAUDE_ENV_FILE`: CC sources the file in the command's shell before each command | **Verified 2026-12-18**: with a file that restores the user's `HTTPS_PROXY`/`https_proxy`/`NO_PROXY`/`no_proxy`/`NODE_EXTRA_CA_CERTS`, the Bash command saw the user's values while CC's inference still went through the proxy (`experiment/run.sh`, `RCX_RESTORE_CHILD_ENV=1`) |
| hooks, status line, stdio MCP servers | only `CLAUDE_CODE_SHELL_PREFIX` (a wrapper around every spawned shell command) | not used: it rewrites how every command starts and collides with a user's own prefix |

So aivo writes a restore script (an `export` of the user's value, or `unset`, per variable) and
points `CLAUDE_ENV_FILE` at it. Hooks, the status line and MCP servers keep the proxy env. For
them the proxy is a blind tunnel to every host except `api.anthropic.com`, and they end with the
session, so the effect is one loopback hop.

E4 (passed 2026-12-18): hooks do not write to aivo's file. CC gives each hook its own file
(`session-env/<session>/sessionstart-hook-N.sh`) and Bash commands get both: a SessionStart hook's
export arrived, and the proxy variables were unset. If the user already sets `CLAUDE_ENV_FILE`,
aivo's script sources it first, then restores the proxy variables.

## 4. Decisions (made 2026-12-18)

**D1 — Activation.** (a) opt-in flag `--proxy` per launch; (b) a saved default
in config; (c) automatic whenever a claude.ai login exists. **Decided: (a), (b) later.**
The proxy puts CC's network traffic, and its hooks' and MCP servers', behind aivo (§3.5); that must
be a visible choice, not a side effect.

**D2 — Control-plane identity.** (a) the user's own CC login only; (b) a Stage A login key only;
(c) (a) by default, `--proxy=<login key>` for (b). **Decided: (c); ship (a)
first.** (a) needs no Stage A code; (b) reuses Stage A's slot unchanged when it lands.

**D3 — Web search.** (a) known limit, documented; (b) forward requests that carry server tools to
Anthropic; (c) aivo executes web search itself. **Decided: (a).** (b) breaks goal 2 (it spends
subscription quota without the user choosing it); (c) is a separate feature.

**D4 — User already behind an HTTPS proxy.** (a) error at launch; (b) chain every upstream connect
through it. **Decided: (a) in v1.** Chaining is real work and untested here; an explicit
error is easy to find. Upgrade when a user needs it.

## 5. Rejected alternatives

| Alternative | Why rejected |
|---|---|
| External rc-proxy (launchd, machine-wide) | One process for all sessions is a shared failure domain (its H2/handshake-storm code exists only for that); needs a gateway on :8317 and CC launched without aivo. |
| Reuse `~/.mitmproxy` CA | CA private key on disk; dependency on mitmproxy. |
| Bootstrap model injection | No visible effect in the experiment; model choice already works through the slot env vars. Extra coupling to an undocumented response. |
| `ANTHROPIC_BASE_URL` + loopback router (today) | Turns Remote Control off — the problem this solves. |

## 6. Dependencies on undocumented CC behavior

| Dependency | Detection |
|---|---|
| RC gate keys off `ANTHROPIC_BASE_URL` / `ANTHROPIC_AUTH_TOKEN` only, not on proxy use | Self-check after launch is not possible; the experiment re-run per CC minor version (`experiment/run.sh -p` is scriptable). |
| Inference uses `/v1/messages*` on `api.anthropic.com` | ForwardProxy counts requests per route; a session with 0 inference requests and a CC answer means a new path → warn. |
| CC (Bun) honours `NODE_EXTRA_CA_CERTS`; no certificate pinning | A TLS handshake failure on the intercepted host is logged with the CC version. Pinning ends the approach. |
| First-party request fields are tolerated by aivo's routers | Covered by the experiment for the Routed path; Direct-mode upstreams need their own check (E2). |

## 7. Stages and experiments

Experiments before stage 1, each cheap:

- **E1 Size.** Passed: +130 KiB on the host release binary (new crates only rcgen, pem, yasna,
  httpdate; no aws-lc-rs, no duplicate hyper/rustls). Predicts ~8.3 MiB musl against the 10 MiB gate.
- **E2 Direct mode.** Re-run `experiment/run.sh` against a native-Anthropic upstream (e.g. DeepSeek's
  `/anthropic` endpoint) to confirm first-party fields pass there too.
- **E3 Haiku id.** Confirm what the startup `claude-haiku-*` request does under `aivo claude`'s
  router (the experiment used `aivo serve`) — decides how much of §3.3 is needed.
- **E4 `CLAUDE_ENV_FILE` and hooks.** Passed (§3.5).

Stages (each shippable alone):

1. **ForwardProxy service** with `route()` property tests, CA, tunnel, streaming; integration test
   against a fake upstream on both legs.
   Done 2026-12-18 (jj rev ssooqpqv, verified): routes on the normalised path, so the classified
   path is the path on the wire; non-origin-form targets → 400.
2. **Launch integration**: rc step, `--proxy` flag (hand-rolled help), self-check, D2 (a).
   Open points from stage 1:
   - Proxy auth: any local process can CONNECT and spend the inference token. Test whether CC
     sends `Proxy-Authorization` for `HTTPS_PROXY=http://user:pass@…`; if yes, require it.
   - CA NameConstraints (permitted: api.anthropic.com) and a short validity; test against CC's TLS.
   - Inference leg forwards all non-credential client headers (session ids) to the third party;
     decide on an allowlist.
   - Blind tunnels connect directly and ignore a user's upstream proxy (consistent with D4).
   - WebSocket: not needed today. Remote Control in the experiment used only HTTP on
     api.anthropic.com (event POSTs, heartbeats, an SSE GET `…/worker/events/stream`).
3. **D2 (c)**: `--proxy=<login key>`. The login key's slot supplies the control-plane identity;
   `-k` (or the active key) supplies inference.
   - Pre-test 2026-12-19, passed: `CLAUDE_SECURESTORAGE_CONFIG_DIR` set by hand to a Stage A slot,
     then `aivo claude --proxy -k <AKI key>`. `claude auth status` reports `claude.ai` with the
     slot and "not logged in" with an empty dir in its place. A phone message came back;
     7 `/v1/messages` went to the inference key, Remote Control endpoints to Anthropic.
   - `--proxy=<key>` with a key that is not a Claude login key: error.
   - A Claude login key as the inference key under `--proxy`: error (its token cannot be served).
   - The slot is finalized after exit (refreshed token saved), as for a plain login-key launch.
