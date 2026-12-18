# Experiment: Remote Control with inference on a non-Anthropic key

Question: when Claude Code talks to `api.anthropic.com` through a forward proxy that sends only
`/v1/messages*` to `aivo serve`, do Remote Control, model selection, tools and web search still work?
The answer decides whether an aivo-native forward proxy is worth building.

Set-up (`run.sh`): `aivo serve --key $RCX_KEY` on 127.0.0.1:24861, `mitmdump` on 127.0.0.1:39811 with
`route.py`, decrypting only `api.anthropic.com`. Claude runs with `ANTHROPIC_BASE_URL`/`AUTH_TOKEN`/
`API_KEY`/`CLAUDE_CODE_OAUTH_TOKEN` unset, `HTTPS_PROXY`, `NODE_EXTRA_CA_CERTS` = mitmproxy cert, and
all model slots = `$RCX_MODEL`. Routing fails closed: if `aivo serve` is down, inference errors out and
never falls back to the subscription.

Prerequisite: a claude.ai login (`claude auth status --json` → `authMethod: "claude.ai"`). `run.sh`
checks this and the active `settings.json` env block before it starts.

## Smoke test, 2026-12-18 (done)

`RCX_MODEL=deepseek-v4.1-flash-1214-tl5 ./run.sh -p "Reply with exactly the word: pong"` → `pong`.

- 1 request routed to `aivo serve` (200), 15 control-plane requests to Anthropic, 0 errors.
- Claude Code sent first-party-only fields, and `aivo serve` + AKI accepted them: body keys
  `context_management, data_flow, diagnostics, output_config, safeguards, thinking, thread` and 18
  betas (`oauth-2025-04-20`, `context-management-…`, `advisor-tool-…`, `message-threads-…`, …).
- No server tools in that request (13 client tools).
- Bootstrap had an empty `additional_model_options`; the unknown model id gave only a warning
  ("assumes a context window of 1m tokens") in `-p` mode.

## Interactive checks (to do)

Run each variant from this directory, then do every check in it:

```sh
RCX_MODEL=deepseek-v4.1-flash-1214-tl5 RCX_INJECT_MODELS=0 ./run.sh   # A: no bootstrap injection
RCX_MODEL=deepseek-v4.1-flash-1214-tl5 RCX_INJECT_MODELS=1 ./run.sh   # B: model injected into bootstrap
```

| # | Check | How | A | B |
|---|---|---|---|---|
| 1 | Session starts with the model | footer / `/status` shows the model, no error | pass (warning: unrecognized model, 1M context assumed) | pass |
| 2 | `/model` picker | is the model listed / selectable? | Anthropic names only; "Fable ✔" maps to the model via the env slot | same: injection ran, picker ignores `additional_model_options` |
| 3 | Tool use | "list the files here and read README.md" | pass | – |
| 4 | Web search | "search the web for today's weather in Berlin" | fail: `web_search_20250305` server tool sent to the upstream, "Did no searches" | – |
| 5 | Subagent | "use a subagent to count the .rs files in src" | pass | – |
| 6 | Remote Control | `/remote-control`, then send a message from the Claude app or web | pass: session URL shown; register, events, presence, heartbeat ~20 s all 200 | – |
| 7 | RC inbound | reply from the phone reaches the terminal session | pass: a message from the phone and one from claude.ai ("Reply exactly with the word web" → `web`) reached the terminal; all routed, all 200. Each message also appeared in the other remote UI (phone ↔ web). Desktop app not tested (other account). | – |
| 8 | Compaction | `/compact` | pass, and a turn after it | – |

Run 2026-12-18 by Claude through a headless PTY, AKI key, `deepseek-v4.1-flash-1214-tl5`. Variant A:
23 routed requests, all 200; 0 inference requests to Anthropic. Two Anthropic 409s on
`worker/events` came after `/archive` at `/exit` (late writes to a closed session). One startup
request uses a hard-coded `claude-haiku-4-5-20251001` (no tools, small `max_tokens`); it was routed
and got 200, so an aivo router must map unknown `claude-*` ids to the slot model.

When claude exits, `run.sh` prints a summary of `runs/<ts>/route.jsonl`. Note for each run:
routed errors (`ROUTE-RESP` ≥ 400 and their `error_body`), any `server_tools` that appear (check 4),
and any `DIRECT-ERR`.

Optional third variant: `RCX_DISABLE_BETAS=1` (sets `CLAUDE_CODE_DISABLE_EXPERIMENTAL_BETAS=1`) if
A or B fails on a beta-specific field.

## Decision rule

- Checks 1, 3, 6, 7 pass → the aivo-native forward proxy is viable; next is the design (two keys per
  launch: Claude login for the control plane, any key for inference).
- Check 6 or 7 fails → stop; the proxy cannot keep Remote Control.
- Only 2, 4, 5 or 8 fail → list them as known limits or router work.

## E4: hook exports with aivo's `CLAUDE_ENV_FILE`

```sh
RCX_MODEL=<model> ./run.sh -p --settings e4-settings.json --allowedTools Bash -- '<prompt>'
```

`e4-settings.json` has one SessionStart hook: `echo 'export RCX_E4=hook-ok' >> "$CLAUDE_ENV_FILE"`.
The prompt runs `echo "E4=${RCX_E4:-missing} PROXY=${HTTPS_PROXY:-unset} CA=${NODE_EXTRA_CA_CERTS:-unset}"`.

Result (2026-12-18): `E4=hook-ok PROXY=unset CA=unset`. The hook got its own
`session-env/<session>/sessionstart-hook-N.sh`; aivo's file was not changed. 3 ROUTE, all 200.
