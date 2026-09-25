# Feature request: Claude subscription pools with live account switching

Hi @yuanchuan,

I am not sure if this fits the scope you have in mind for aivo, but I would like to propose it, and I have
already checked that it can work.

## Problem

I have two Claude Max 5x subscriptions. My 5h window often runs out. Today I must quit
`aivo claude --model SubscriptionA::…` and restart with `SubscriptionB::…`. This stops all running
agents and processes, and it costs extra tokens to rebuild the context.

## Proposal

A **pool** of Claude subscription keys that aivo can use like one key, for example
`aivo claude --model max::opus`. While the session runs, aivo switches to another account in the pool,
and the running Claude Code process does not need a restart.

A minimal first version:

```toml
[pools.max]
members     = ["SubscriptionA", "SubscriptionB"]
strategy    = "consume-first"      # or "best" (most headroom) / "ordered"
switch_when = { five_hour = 0.80 } # utilization threshold, 5h or 7d
min_dwell   = "15m"                # hysteresis: each switch costs one prompt-cache rebuild
```

Later versions could add: a weekly reserve (a member is not eligible above X% of 7d), model-aware rules
(separate Opus limits), a fallback to an API key when all members are used up, and notifications.
I suggest a small declarative vocabulary. A scripting language such as Rhai would be too much: the
inputs are about four numbers per account, and built-in strategies can handle hysteresis and explain each
switch ("switched A→B: five_hour=0.82 ≥ 0.80").

## How it could work, and why it fits the anti-goals

aivo already has the pattern for this: the **Codex shadow home** (`src/services/codex_home_shadow.rs`).
aivo writes its own `auth.json` into a directory that aivo owns, symlinks the user's real state, sets
`CODEX_HOME`, and reads rotated tokens back when Codex exits. The same approach for Claude:

1. **Store full-login credentials** (access token, refresh token, scopes, `oauthAccount`) for each pool
   member, instead of a `claude setup-token` token.
2. **Launch with a shadow `CLAUDE_CONFIG_DIR`** that aivo owns. Write the active member's credentials into
   that directory's store. Symlink the user's real `~/.claude` state. Do **not** set
   `CLAUDE_CODE_OAUTH_TOKEN` and do **not** set `ANTHROPIC_BASE_URL`.
3. **Poll quota** for each member: `GET https://api.anthropic.com/api/oauth/usage`
   (`Authorization: Bearer …`, `anthropic-beta: oauth-2025-04-20`). The response gives `five_hour` and
   `seven_day` with `utilization` and `resets_at`.
4. **Swap** when a rule fires: read the current credentials back from the store (Claude Code may have
   refreshed them), save them to the member, then write the next member's credentials (and
   `oauthAccount`) into the store.
5. **Refresh inactive members** so their tokens do not expire.

This does not modify Claude Code's own config: aivo writes only into a directory and a store entry that
aivo created, the same as with the Codex shadow.

### Why not the loopback router (per-tier path)?

The router could swap the token for each request and even retry a failed request. But since Claude Code
v2.1.196, **Remote Control is disabled when `ANTHROPIC_BASE_URL` points at a non-Anthropic host**
(release notes). The shadow-store approach keeps the direct connection. With full-login credentials, it
also makes Remote Control possible under aivo; the current `setup-token` tokens lack the
`user:sessions:claude_code` scope (anthropics/claude-code#33105).

## Evidence (Claude Code 2.1.282, macOS)

I tested this with a script that is equivalent to steps 2–4:

| Test | Result |
|---|---|
| Each `CLAUDE_CONFIG_DIR` gets its own keychain entry (`Claude Code-credentials-<hash>`) | Yes. The global login is not touched. |
| Full `/login` tokens have `user:sessions:claude_code` | Yes |
| Running session picks up credentials written into its store | Yes, within 60 s (keychain cache). Claude Code reads the store again **before** requests, not only after a 401. |
| After a swap to account B, the running session answers normally | Yes. `/status` → Usage shows B's quota. Email/Org still show `oauthAccount` from `.claude.json` (display only). |
| Invalid credentials, then restore | "Login expired", then the **same session** works again after the restore. |
| Claude Code refreshes an expired token | Yes, and it writes the new token back to the store. So aivo must read back before each swap. |
| Prompt cache after a swap | One cache miss (cache is per account). Expected. |

On Linux and Windows the store is `.credentials.json` in the config dir, which should be simpler. I did
not test those platforms.

## Risks

- **Undocumented behavior:** the swap relies on Claude Code reading its store again when it changes. An
  update can break it. A version check or a self-test at launch would help.
- **Refresh-token race:** if aivo and Claude Code refresh the same token at the same time, one side gets
  `invalid_grant`. claude-swap solves this by holding Claude Code's own lock files during a swap.
- **No retry after a 429:** unlike a router, the swap must happen *before* the quota runs out; hence the
  threshold rule.
- **Terms of service:** some can read rotating subscriptions as circumventing usage limits. Framed as
  failover between one's own accounts, it is the same as what users already do by hand.

## Prior art

- [realiti4/claude-swap](https://github.com/realiti4/claude-swap): Claude Code multi-account manager
  (Python, ~2.8k stars). It swaps credentials in the **global** store, with lock-file cooperation,
  usage-endpoint polling, a threshold, hysteresis, and `best`/`consume-first` strategies. It is Claude
  Code only, and it writes into Claude Code's own store, which aivo's anti-goals exclude. The shadow dir
  avoids that.
- [ghuntley/underclass](https://github.com/ghuntley/underclass): an OpenAI-compatible pooling proxy for
  Codex/Copilot subscriptions (no Claude). Useful ideas: sticky session→account binding for cache
  warmth, and a clean error taxonomy (quota exhausted / auth failed / transient).

Would you be open to this? I am happy to help with an implementation.
