# Handoff: Claude subscription pools with live account switching

Status (2026-09-26): the maintainer agreed on #48. `DESIGN.md` is the current design; it replaces the
shadow-`CLAUDE_CONFIG_DIR` plan below with a `CLAUDE_SECURESTORAGE_CONFIG_DIR` credential slot per pool.
Where this file and `DESIGN.md` disagree, `DESIGN.md` wins. No aivo code has been changed.

## Files here

- `ISSUE.md`: the GitHub issue text for yuanchuan/aivo. Post it as it is, or edit it first.
- `experiment/exp.sh`, `experiment/STEPS.md`: the feasibility experiment. The script never prints tokens,
  only an 8-hex hash of each token.

## Goal (first principles)

- Use the combined quota of N Claude subscriptions. Do not restart running Claude Code sessions.
- A switch is expensive: the prompt cache is per account, so each switch rebuilds the cache. So we need
  hysteresis and few switches.
- Constraints from aivo's `CLAUDE.md` anti-goals: never modify a launched agent's own config files (aivo
  injects env vars and **override dirs**); no hardcoded provider/model data.

## Decisions so far (with the user)

1. Rule encoding: a small declarative pool config (members, strategy, threshold, min_dwell, later
   reserve/fallback). **No Rhai.** An escape hatch, if ever needed: an `exec` strategy (JSON on stdin →
   member name on stdout).
2. Mechanism: an **aivo-owned shadow `CLAUDE_CONFIG_DIR`** with a credential swap, modeled on
   `src/services/codex_home_shadow.rs`. We rejected the loopback router, because it disables Remote
   Control (CC ≥ 2.1.196). We rejected writes to the global store (claude-swap's method), because they
   break the anti-goal.
3. Keep aivo; do not switch to claude-swap or underclass. underclass has no Claude support. claude-swap
   is a valid stopgap for plain `claude`, but it has no effect under `aivo claude`, because
   `CLAUDE_CODE_OAUTH_TOKEN` overrides the store.

## Relevant aivo code today

- `src/services/claude_oauth.rs`: `aivo keys add claude` runs `claude setup-token`. The token has
  inference scope only, with no `user:sessions:claude_code`, so Remote Control does not work.
- `src/services/environment_injector.rs` (`if key.is_claude_oauth()` block, ~l.436-483): sets
  `CLAUDE_CODE_OAUTH_TOKEN`. It unsets `ANTHROPIC_BASE_URL`, or with tiers points it at the loopback
  router.
- `src/services/router_selection.rs`: the `Direct` vs `Routed` decision for API keys.
- `src/commands/run.rs` `resolve_claude_overrides`: per-tier `Key::model` routing (`TierUpstream`).
- `src/services/codex_home_shadow.rs`: the pattern to copy (shadow dir, symlinked user state,
  `read_back` of rotated tokens, `tokens_changed`).

## Verified facts (Claude Code 2.1.282, macOS; see memory `claude-credential-hot-swap-findings`)

- `CLAUDE_CONFIG_DIR=X` → keychain entry `Claude Code-credentials-<8 hex>` (derived from X). The global
  entry `Claude Code-credentials` is not touched.
- The keychain secret is JSON: `{"claudeAiOauth":{"accessToken","refreshToken","expiresAt"(ms),"scopes":[…]}}`.
- A full `/login` gives the scopes `user:file_upload,user:inference,user:mcp_servers,user:plugins,user:profile,user:sessions:claude_code`.
- A running session reads the store again before requests. A swap takes effect within 60 s.
- After a swap, `/status` Usage shows the new account's quota. Email/Org come from `.claude.json`
  `oauthAccount` and are stale. One prompt-cache miss.
- With invalid credentials: retries, then "Login expired". Restoring valid credentials recovers the
  **same** session.
- With `expiresAt=0`, Claude Code refreshes and writes the new token back to the store.
- Usage endpoint: `GET https://api.anthropic.com/api/oauth/usage`, headers `Authorization: Bearer <access>`
  and `anthropic-beta: oauth-2025-04-20`. It returns `five_hour`/`seven_day` → `utilization` (percent),
  `resets_at`.
- External facts, checked against the sources: CC v2.1.196 release notes ("Remote Control is now disabled
  when `ANTHROPIC_BASE_URL` points at a non-Anthropic host"); anthropics/claude-code#33105 (setup-token
  lacks `user:sessions:claude_code`).

## Not yet verified / open questions

- Remote Control itself under a shadow `CLAUDE_CONFIG_DIR` with full-login credentials. We expect it to
  work, but did not test it.
- Linux/Windows (`.credentials.json` in the config dir). claude-swap says the file is read again on change.
- The keychain hash derivation (probably a hash of the config dir path). We need it if aivo must find the
  entry without a login diff.
- The lock protocol (`.oauth_refresh.lock`, `~/.claude.json.lock`; see claude-swap
  `src/claude_swap/claude_locks.py`) for safe swaps during a refresh.
- How aivo obtains full-login credentials: drive `claude /login` in the shadow dir and then read the
  entry (like the experiment), or implement the OAuth PKCE flow itself (claude-swap refreshes via
  `POST https://platform.claude.com/v1/oauth/token`).
- Which `~/.claude` state to symlink into the shadow (settings, projects, plugins, history, `.claude.json`
  minus `oauthAccount`?).
- Should `oauthAccount` in the shadow `.claude.json` be swapped too? It affects the display only, as far
  as we saw.

## Next steps

1. Posted as #48. The GitHub version is authoritative; `ISSUE.md` is the original draft. Watch for the
   author's reply.
2. Optional: test Remote Control in `cfg-A` (steps: `experiment/STEPS.md`, then
   `/remote-control`).
3. If the author agrees: write a design doc (shadow dir contents, pool config schema, poll loop, lock
   protocol), then implement in stages: (a) full-login key type + shadow dir, (b) usage polling +
   `aivo keys` display, (c) pool + switch rules.

## Experiment state on the user's machine

The keychain entries `Claude Code-credentials-3c85e2cb` (cfg-A, account A) and `…-10703dea` (cfg-B,
account B), plus the backups `aivo-exp-backup-A` and `aivo-exp-backup-global`, still exist. The
original working dir was `/private/tmp/claude-501/…/scratchpad/swap-exp/` (temporary). Run `./exp.sh
cleanup` from there to remove them; if that dir is gone, delete these four entries with
`security delete-generic-password -s <name>`.
