# Design: Claude subscription pools with live account switching

Status: D1–D3 decided, E1–E4 passed (2026-09-27); next: stage (a). Issue: https://github.com/yuanchuan/aivo/issues/48 — the
maintainer agreed ("Would love to see this improvement landed").

## 1. First principles

Goals, in priority order:

1. **Use the combined quota of N Claude subscriptions** from `aivo claude`, without restarting running
   Claude Code (CC) sessions.
2. **Few switches.** A switch costs one rebuild of the session's conversation cache (§1.1). So
   switches need a threshold and hysteresis, and must happen *before* a 429 (no retry path).
3. **Keep the direct connection to Anthropic.** No `ANTHROPIC_BASE_URL` override (CC ≥ 2.1.196 turns
   off Remote Control for non-Anthropic hosts).
4. **Full-login credentials**, so Remote Control and MCP-connector scopes work under aivo (today's
   `setup-token` tokens lack `user:sessions:claude_code`).

Constraints (aivo `CLAUDE.md` anti-goals): never modify a launched agent's own config files — inject
env vars and override dirs; no hardcoded provider/model data.

Risk to minimize: dependence on undocumented CC behavior. Every such dependence below is listed in
§7 with the check that detects breakage.

### 1.1 What a switch costs in cache

- Anthropic docs: "Caches are isolated between organizations" (on the Claude API also per workspace).
  Each personal Pro/Max subscription is its own organization.
- CC sends its static system prompt with a **global** cache scope (beta `prompt-caching-scope-2026-01-05`,
  `cache_control: {scope: …}`, option `skipGlobalCacheForSystemPrompt` in the 2.1.283 binary). That part
  survives a switch.
- Measured 2026-09-27 (`claude -p`, same prompt, order A, A, B, B): every call, including the first on
  B, read ~11.8k tokens from cache and wrote ~22–24k. So the first request on a new account still hits
  the global system-prompt cache.
- Consequence: a switch costs one cache write of the session's **conversation** (1.25×/2× input price
  instead of 0.1× for a read), once per session that is active on the switched account. A session that
  was idle longer than the cache TTL (1 h on a subscription) has a cold cache anyway and pays nothing.

## 2. The key finding that changes the architecture

The handoff planned a **shadow `CLAUDE_CONFIG_DIR`** (like `codex_home_shadow.rs`: own dir, symlink
the user's state into it). CC has a narrower knob:

```js
// CC 2.1.283, minified
function Bw(){ let n=process.env.CLAUDE_SECURESTORAGE_CONFIG_DIR;
  if(n!==void 0) return (n||join(homedir(),".claude")).normalize("NFC"); return be(); }
function JL(n=""){ let e=process.env.CLAUDE_SECURESTORAGE_CONFIG_DIR,
  t = e!==void 0 ? !e : !process.env.CLAUDE_CONFIG_DIR,
  r = e!==void 0 ? e.normalize("NFC") : be(),
  o = t ? "" : `-${sha256(r).hex.substring(0,8)}`;
  return `Claude Code${OAUTH_FILE_SUFFIX}${n}${o}`; }        // n = "-credentials"
```

`CLAUDE_SECURESTORAGE_CONFIG_DIR` moves **only the credential store**. The file path derives from
`Bw()`; the keychain service derives from `JL()`, which hashes the **raw env value** NFC-normalized,
not `Bw()`'s return — so the string aivo exports must be hashed exactly as exported, never
canonicalized first. An env value of `""` is the one divergence: `Bw()` gives `~/.claude` while the
service gets **no** hash suffix at all (the global entry). Everything credential-scoped:

| Item | Location | Evidence |
|---|---|---|
| macOS keychain service | `Claude Code-credentials-<sha256(NFC(raw env value))[:8]>` | binary (`JL()`); hash matches live entries `3c85e2cb`, `10703dea` |
| Linux/Windows credential file | `<dir>/.credentials.json` (CC checks its mtime) | binary (`ke()`, `eE()`) |
| Refresh lock | `<dir>/.oauth_refresh.lock` (proper-lockfile: mkdir, stale 60 s, touch 5 s) + legacy `<dir>.lock` | binary (`INr`, `zun`) |

**Verified 2026-09-26** (`claude -p`, real `~/.claude` as config, `CLAUDE_CONFIG_DIR` unset):
empty slot → `Not logged in · Please run /login` (no fallback to the global login); slot holding
account A → answers normally.

Consequence: aivo does not shadow `~/.claude` at all. No symlink list, no divergence of
`settings.json` (whose `env` block overrides aivo's injected vars, `launch_args.rs:569`), sessions /
history / plugins / projects stay where the user has them. aivo owns one **credential slot** dir and
sets one env var — exactly the "override dir" pattern the anti-goals allow.

Remaining display artefact: `/status` Email/Org come from `~/.claude.json` `oauthAccount` (the user's
global login). Display only (verified in the handoff experiment); we accept it.

## 3. Target architecture

```
aivo claude --model max::opus
  │
  ├─ resolve "max" → pool (or a single login key = pool of one)
  ├─ slot dir  <aivo-config>/claude-slots/<pool>/        (persistent, aivo-owned)
  ├─ env: CLAUDE_SECURESTORAGE_CONFIG_DIR=<slot>, unset CLAUDE_CODE_OAUTH_TOKEN / ANTHROPIC_*
  ├─ spawn claude, wait (ai_launcher.rs:1318, tokio::select!)
  └─ concurrently: PoolController task (only in the leader aivo process of this pool)
        poll usage ─► decide (policy) ─► swap slot contents ─► log reason
```

### 3.1 One slot per pool, not per session

All aivo sessions that launch with pool `max` share the slot `claude-slots/max`. The slot holds
exactly one member: the pool's **active member**. A swap switches every session of that pool at once.

Why per pool:

- **Refresh-token rotation.** A refresh may rotate the refresh token (claude-swap treats
  `invalid_grant` as "dead lineage"). If two slots held copies of the same account, the first refresh
  would kill the other copy. With one slot per pool, and each login key in at most one pool, every
  account's live token lives in exactly one place: the slot (active) or aivo's encrypted store
  (inactive).
- **CC already coordinates many sessions on one store** (that is what the global store is). Several
  CC processes on one slot use CC's own lock and re-read logic unchanged.
- **Persistent slot keeps non-account secrets.** The CC keychain blob also holds `mcpOAuth`,
  `pluginSecrets`, `trustedDeviceToken`. A per-session temp slot would lose MCP OAuth logins on every
  launch; a per-pool slot keeps them. On swap, aivo replaces only `claudeAiOauth` (and
  `trustedDeviceToken`, which is account-scoped per claude-swap `credentials.py:191-267`).

Cost: two sessions of the same pool cannot run on different accounts at the same time. Cache impact
(§1.1): every session active on the outgoing account pays one conversation-cache write per switch. A
per-session design pays the same when the account runs out, because each of those sessions must move
anyway. It saves cache writes only when (1) moving *some* sessions relieves the account until its window
resets, or (2) new sessions start on the account with most headroom (sticky assignment, like
underclass), so fewer switches are needed at all. The price is multi-slot token authority: aivo must
refresh every member before CC does and copy rotated tokens into every slot that holds the member.
v1 is per pool; a later `sticky` strategy can add per-session slots without changing the key kind or the
store writer.

### 3.2 Token authority

| Member state | Authority for its tokens | Who refreshes |
|---|---|---|
| active | the slot | CC (as usual); aivo only reads |
| inactive | aivo's encrypted `config.json` | aivo, via `POST https://platform.claude.com/v1/oauth/token` (CC's own client id, as CC and claude-swap do) when `expiresAt` is near |

Swap = under CC's refresh lock in the slot: read slot → write its `claudeAiOauth` back to the outgoing
member → write incoming member's `claudeAiOauth` → update pool state (`active`, `since`). The slot is
therefore the only copy of the active member's live token; aivo never refreshes an active member.

### 3.3 Leader election

Every aivo process of pool P try-locks `<slot>.aivo-leader` (the `flock` guard at
`session_store.rs:1446`, in a non-blocking variant). The holder runs the PoolController; the others
retry every few minutes and take over when the leader exits. Only the leader polls and swaps, so the
per-account usage budget (~28–30 req/rolling hour, claude-swap `poll_policy.py`) is not multiplied by
the number of sessions.

### 3.4 Usage polling and policy

- `GET https://api.anthropic.com/api/oauth/usage`, `Authorization: Bearer`, `anthropic-beta:
  oauth-2025-04-20` → `five_hour`/`seven_day` `{utilization, resets_at}` (+ per-model `limits[]`).
- Cadence (from claude-swap's empirical numbers): active member every 180–300 s, candidates 300–600 s,
  jitter 10 %, honor `Retry-After`, back off ×1.5 after a 429 up to 30 min. Poll results are cached in
  pool state so `aivo keys` / `aivo pool status` can show them without extra requests.
- Policy v1 (declarative, no scripting): `strategy` ∈ {`consume-first`, `best`, `ordered`},
  `switch_when` thresholds on `five_hour` / `seven_day`, `min_dwell`. Every switch writes one log line
  with its reason (`switched A→B: five_hour=0.82 ≥ 0.80`).

### 3.5 Credentials: a new key kind "Claude login"

Today `ClaudeOAuthCredential { token, created_at }` (`claude_oauth.rs:24`) — `setup-token`, no refresh
token. New kind (sentinel `base_url`, like the other OAuth kinds, `session_store.rs:262-299`) stores
the `claudeAiOauth` object (`accessToken`, `refreshToken`, `expiresAt`, `scopes`) plus the profile
(email/org, for display and to reject a duplicate account).

Acquisition: `aivo keys add claude --login` runs `claude auth login --claudeai` with
`CLAUDE_SECURESTORAGE_CONFIG_DIR=<temp slot>`, reads the slot, stores the credential, deletes the temp
keychain entry / file. CC does the OAuth flow; aivo implements no PKCE flow and no browser handling.

A login key used directly (`aivo claude --model SubA::opus`) is a pool of one: same slot mechanism,
no controller. This already gives Remote Control under aivo (stage a).

### 3.6 Writing the store

- **macOS:** exactly like CC: `security -i`, stdin `add-generic-password -U -a "<account>" -s <service>
  -X <hex of the JSON>`. Same writer binary as CC → same item ACL → no keychain prompts for either side
  (E1). The **account** is not plain `$USER`: CC's `wk()` takes `process.env.USER ||
  os.userInfo().username` and falls back to the literal `claude-code-user` when that value does not
  match `/^[a-zA-Z0-9._-]+$/`. aivo replicates it, filter and fallback included — otherwise it writes
  an item CC will not find.
  `security -i` has a line-length limit: a longer line is split, and the tail is executed and
  echoed as an "unknown command" (seen in E1's first run, which printed the tail of an `mcpOAuth`
  payload). CC's cut-over is `Bi = 4032` characters of the **whole** command line; above it CC passes
  the payload in argv. Since the payload is hex (2 chars per JSON byte), any slot holding `mcpOAuth`
  takes the argv path, so that is the normal case, not the exception. aivo matches CC.
  **Known risk, shared with CC:** argv exposes the hex payload to same-user `ps`. Accepted for now
  because CC has the identical exposure; the later fix is Security.framework with `/usr/bin/security`
  in the item's trusted-application list. aivo never forwards `security` output to the terminal.
- **Linux/Windows:** `<slot>/.credentials.json`, write temp + rename, mode 0600.
- **Lock:** hold `<slot>/.oauth_refresh.lock` with CC's protocol (mkdir; refresh mtime every ≤5 s;
  treat older than 60 s as stale) for read-back + write. Then CC cannot refresh in the middle of a swap.
  The legacy `<slot>.lock` sibling needs no handling: CC's `UOo()` takes `.oauth_refresh.lock` first and
  aborts when it is ELOCKED, so holding that one alone excludes CC.
- CC's in-process credential cache is 30 s (`A5n=30000`), so a swap is effective within ~30 s.

## 4. Configuration

`config.json` is JSON (no TOML). New top-level field:

```json
"claude_pools": {
  "max": {
    "members": ["SubscriptionA", "SubscriptionB"],
    "strategy": "consume-first",
    "switch_when": { "five_hour": 0.80 },
    "min_dwell_secs": 900
  }
}
```

Invariants (checked on load, error if violated): members are Claude-login keys; a key is in at most
one pool; pool names do not collide with key names (`--model max::opus` resolves through the existing
`key::model` split, `cli_args.rs:233`).

Runtime state (active member, since, last usage per member, backoff) lives separately in
`<aivo-config>/claude-slots/<pool>.state.json`, written under the leader lock — config stays
user-intent only.

CLI surface (proposal): `aivo keys add claude --login`, `aivo pool add|rm|list|status|switch <pool>
[member]`. Help text hand-rolled, as all aivo help.

## 5. Rejected alternatives

| Alternative | Why rejected |
|---|---|
| Shadow `CLAUDE_CONFIG_DIR` (handoff plan) | Works, but must symlink/copy user state, `settings.json` env overrides diverge, `.claude.json` moves into the shadow. `CLAUDE_SECURESTORAGE_CONFIG_DIR` gives the same control with none of that. |
| Loopback router with per-request token | Disables Remote Control (CC ≥ 2.1.196). |
| Swap in the global store (claude-swap) | Modifies the agent's own store — anti-goal. |
| Slot per session | Refresh-token copies in several slots race on rotation; MCP OAuth lost per launch. |
| Own OAuth PKCE flow in aivo | More code, impersonates CC's client for the authorize step; `claude auth login` already does it. |
| Scripting (Rhai) for rules | ~4 numbers per account; built-in strategies explain every switch. Escape hatch if ever needed: `exec` strategy (JSON stdin → member name). |

## 6. Stages

Each stage is shippable alone.

- **(a) Claude-login key + slot.** New key kind, `keys add claude --login`, launch via slot, store
  writer (macOS keychain + file), lock. Value alone: Remote Control and full scopes under aivo.
- **(b) Usage.** Usage client + refresh of inactive login keys; `aivo keys` shows 5h/7d utilization
  for login keys.
- **(c) Pools.** Config, leader election, controller, policy, swap, `aivo pool …`.

De-risk experiments before (a), each cheap:

- **E1** PASSED 2026-09-27: an item written with `security -i` (account `$USER`, hex payload, only
  `claudeAiOauth`) into a new slot's service is read by `claude -p` with no prompt; CC did not rewrite
  it; the source entry did not change.
- **E2** PASSED 2026-09-27: interactive `claude` with the E3 slot; `/remote-control` works and the
  session is usable from the Claude app/web.
- **E3** PASSED 2026-09-27: `claude auth login --claudeai` with `CLAUDE_SECURESTORAGE_CONFIG_DIR=<new
  slot>` creates only that slot's entry (scopes include `user:sessions:claude_code`, refresh token
  present, `subscriptionType: max`); the global entry hash did not change. `claude auth status --json`
  gives a reliable `loggedIn`, but its `email`/`orgId` may come from the global `~/.claude.json`, so aivo
  takes the identity from `GET /api/oauth/profile` instead.
- **E4** PASSED 2026-09-27 (Linux container, CC 2.1.283, one `claude -p --input-format stream-json`
  process): valid file → answer; invalid tokens written to `<slot>/.credentials.json` (temp + rename)
  → next request fails "OAuth session expired and could not be refreshed"; valid file restored → the
  same process answers again. CC did not rewrite the file.

## 7. Dependencies on undocumented CC behavior

| Dependency | Detection |
|---|---|
| `CLAUDE_SECURESTORAGE_CONFIG_DIR` semantics and the hash formula | Launch self-check: after writing the slot, `claude auth status --json` with the slot env must report logged in; else error with the CC version. |
| Running CC re-reads the store (30 s cache) | Controller verifies after a swap that usage of the new member rises / logs a warning if the old one keeps rising. |
| Lock protocol (`.oauth_refresh.lock`, proper-lockfile) | Unit tests pin our side; the CC binary strings can be checked per CC version in CI-less manual release checks. |
| Usage endpoint + beta header | Non-200 → controller stops switching and logs; the session continues on the active member. |
| A user `~/.claude/settings.json` `env` block setting `ANTHROPIC_API_KEY` / `ANTHROPIC_BASE_URL` / `ANTHROPIC_AUTH_TOKEN` shadows the slot credential — that block outranks the process environment, and aivo can pin the values it sets but not an *absence*. | At launch, aivo reads `~/.claude/settings.json` (read-only, never modified — anti-goal) and prints a one-line warning naming the file and the vars. |

## 8. Decisions and open questions

Decided with the user (2026-09-27):

- **D1** Mechanism: credential slot via `CLAUDE_SECURESTORAGE_CONFIG_DIR`; `~/.claude` is not shadowed.
- **D2** Slot per pool in v1; per-session slots only later, as a `sticky` strategy (§3.1).
- **D3** No copy of `mcpOAuth`/`pluginSecrets` from the global store in v1; MCP servers
  re-authenticate once per pool.

Open:

- **Q3** CLI shape: `aivo pool …` as a new subcommand vs under `aivo keys pool …`. Maintainer's call;
  recommendation: `aivo pool`.
- **Q4** Keep `setup-token` Claude keys as they are (yes — they are the simple path and still work for
  users who need no Remote Control or pools).
