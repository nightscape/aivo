#!/usr/bin/env bash
# Start `aivo serve` + mitmdump, then claude through them. Extra args go to claude.
# Usage: RCX_MODEL=<model id> [RCX_KEY=AKI] [RCX_INJECT_MODELS=1] [RCX_DISABLE_BETAS=0] ./run.sh [claude args]
set -euo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
MODEL=${RCX_MODEL:?set RCX_MODEL to a model id the key serves, e.g. deepseek-v4.1-flash-1214-tl5}
KEY=${RCX_KEY:-AKI}
SERVE_PORT=${RCX_SERVE_PORT:-24861}
PROXY_PORT=${RCX_PROXY_PORT:-39811}
INJECT=${RCX_INJECT_MODELS:-1}
OUT=${RCX_OUT:-$HERE/runs/$(date +%Y%m%d-%H%M%S)-inject$INJECT-betas${RCX_DISABLE_BETAS:-0}}
CA=$HOME/.mitmproxy/mitmproxy-ca-cert.pem
mkdir -p "$OUT"

no_proxy_env=(-u HTTPS_PROXY -u https_proxy -u HTTP_PROXY -u http_proxy -u ALL_PROXY -u all_proxy)

wait_port() {
  for _ in $(seq 50); do
    (exec 3<>"/dev/tcp/127.0.0.1/$1") 2>/dev/null && return 0
    sleep 0.2
  done
  echo "port $1 did not open; see $OUT" >&2
  exit 1
}

summary() {
  local log=$OUT/route.jsonl
  [ -s "$log" ] || { echo "no traffic logged"; return; }
  echo "== $OUT"
  jq -r '.kind' "$log" | sort | uniq -c
  echo "-- routed models / server tools / betas:"
  jq -r 'select(.kind=="ROUTE") | "\(.model)  server_tools=\(.server_tools)  betas=\(.betas)"' "$log" | sort | uniq -c
  echo "-- routed errors:"
  jq -r 'select(.kind=="ROUTE-RESP" and .status>=400) | "\(.status) \(.error_body[0:300])"' "$log" | sort | uniq -c
  echo "-- Anthropic errors:"
  jq -r 'select(.kind=="DIRECT-ERR") | "\(.status) \(.path)"' "$log" | sort | uniq -c
}

env "${no_proxy_env[@]}" aivo serve --key "$KEY" --port "$SERVE_PORT" >"$OUT/serve.log" 2>&1 &
SERVE_PID=$!
env "${no_proxy_env[@]}" RCX_SERVE_PORT="$SERVE_PORT" RCX_LOG="$OUT/route.jsonl" \
  RCX_INJECT_MODELS="$INJECT" RCX_MODELS="$MODEL" \
  mitmdump --listen-host 127.0.0.1 --listen-port "$PROXY_PORT" \
  --allow-hosts '^api\.anthropic\.com(:443)?$' -s "$HERE/route.py" >"$OUT/mitm.log" 2>&1 &
MITM_PID=$!
trap 'kill $SERVE_PID $MITM_PID 2>/dev/null || true; summary' EXIT
wait_port "$SERVE_PORT"
wait_port "$PROXY_PORT"

claude_env=(
  env -u ANTHROPIC_BASE_URL -u ANTHROPIC_AUTH_TOKEN -u ANTHROPIC_API_KEY -u CLAUDE_CODE_OAUTH_TOKEN
  "${no_proxy_env[@]}"
  HTTPS_PROXY="http://127.0.0.1:$PROXY_PORT"
  NO_PROXY=localhost,127.0.0.1,::1
  NODE_EXTRA_CA_CERTS="$CA"
  ANTHROPIC_MODEL="$MODEL" ANTHROPIC_DEFAULT_HAIKU_MODEL="$MODEL" ANTHROPIC_DEFAULT_SONNET_MODEL="$MODEL"
  ANTHROPIC_DEFAULT_OPUS_MODEL="$MODEL" ANTHROPIC_DEFAULT_FABLE_MODEL="$MODEL" CLAUDE_CODE_SUBAGENT_MODEL="$MODEL"
)
[ "${RCX_DISABLE_BETAS:-0}" = 1 ] && claude_env+=(CLAUDE_CODE_DISABLE_EXPERIMENTAL_BETAS=1)

# Claude Code sources CLAUDE_ENV_FILE before each Bash-tool command: give those commands the
# user's original values back, so only Claude Code itself talks through the proxy.
if [ "${RCX_RESTORE_CHILD_ENV:-1}" = 1 ]; then
  child_env=$OUT/child-env.sh
  : >"$child_env"
  for v in HTTPS_PROXY https_proxy NO_PROXY no_proxy NODE_EXTRA_CA_CERTS; do
    if [ -n "${!v+x}" ]; then printf 'export %s=%q\n' "$v" "${!v}"; else printf 'unset %s\n' "$v"; fi >>"$child_env"
  done
  claude_env+=(CLAUDE_ENV_FILE="$child_env")
fi

# A base URL or token in a settings.json env block outranks the process env and would void the test.
settings=${CLAUDE_CONFIG_DIR:-$HOME/.claude}/settings.json
if [ -f "$settings" ] && jq -e '.env // {} | keys | map(select(test("^ANTHROPIC_(BASE_URL|AUTH_TOKEN|API_KEY)$"))) | length > 0' "$settings" >/dev/null; then
  echo "abort: $settings sets ANTHROPIC_BASE_URL/AUTH_TOKEN/API_KEY in env" >&2
  exit 1
fi

auth=$("${claude_env[@]}" claude auth status --json)
echo "auth: $(jq -c '{loggedIn, authMethod, subscriptionType}' <<<"$auth")"
if [ "$(jq -r .authMethod <<<"$auth")" != "claude.ai" ]; then
  echo "abort: needs a claude.ai subscription login (run: claude auth login --claudeai)" >&2
  exit 1
fi

echo "logs: $OUT"
"${claude_env[@]}" claude "$@"
