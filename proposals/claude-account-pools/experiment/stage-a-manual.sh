#!/usr/bin/env bash
# Stage (a) manual check for the macOS keychain backend of the Claude credential
# slot. Run by hand, never in CI: it writes to the real login keychain and drives
# a real browser login, neither of which a test may touch.
#
#   ./stage-a-manual.sh            # steps 1-2 (login + keychain placement)
#   ./stage-a-manual.sh verify     # steps 4-6, after you have used `aivo claude`
#
# It works in a throwaway AIVO_CONFIG_DIR, so your real aivo keys are untouched.
set -euo pipefail

AIVO=${AIVO:-aivo}
STATE=${STATE:-/tmp/aivo-stage-a-manual}
CFG_FILE="$STATE/config-dir"

service_for() { printf %s "$1" | shasum -a 256 | cut -c1-8; }

global_hash() {
  # The user's own login entry, for the "we did not touch it" check. Unset
  # CLAUDE_SECURESTORAGE_CONFIG_DIR means the unsuffixed service name.
  security find-generic-password -s "Claude Code-credentials" -a "$USER" -w >/dev/null 2>&1 \
    && shasum -a 256 <<<"present" | cut -c1-8 || echo absent
}

step_login() {
  mkdir -p "$STATE"
  CFG=$(mktemp -d "$STATE/cfg.XXXXXX")
  echo "$CFG" > "$CFG_FILE"
  echo "== config dir: $CFG"

  before=$(global_hash)
  echo "== global login entry before: $before"

  echo "== 1. aivo keys add claude --login  (complete the browser login)"
  AIVO_CONFIG_DIR="$CFG" "$AIVO" keys add claude --login

  KEY_ID=$(AIVO_CONFIG_DIR="$CFG" "$AIVO" keys --json | python3 -c \
    'import json,sys; print(next(k["id"] for k in json.load(sys.stdin) if k["baseUrl"]=="claude-login"))')
  echo "$KEY_ID" > "$STATE/key-id"
  SLOT="$CFG/claude-slots/key-$KEY_ID"
  SVC="Claude Code-credentials-$(service_for "$SLOT")"
  echo "== 2. slot $SLOT"
  echo "==    service $SVC"

  if security find-generic-password -s "$SVC" -a "$USER" -w >/dev/null; then
    echo "   OK  the slot's keychain item exists and is readable without a prompt"
  else
    echo "   FAIL no keychain item for the slot"; exit 1
  fi
  [ "$(global_hash)" = "$before" ] \
    && echo "   OK  the global login entry is unchanged" \
    || { echo "   FAIL the global login entry changed"; exit 1; }

  cat <<EOF

== 3. Now, by hand:
     AIVO_CONFIG_DIR=$CFG $AIVO claude --model $KEY_ID::opus
   Check inside Claude Code:
     - /status shows the account (Email/Org may show your global login: known,
       display-only, DESIGN.md section 2)
     - /remote-control connects and the session is reachable from the Claude app
   Then exit Claude Code and run:  $0 verify
EOF
}

step_verify() {
  CFG=$(cat "$CFG_FILE"); KEY_ID=$(cat "$STATE/key-id")
  SLOT="$CFG/claude-slots/key-$KEY_ID"
  SVC="Claude Code-credentials-$(service_for "$SLOT")"

  echo "== 4. force the argv branch (payload over the 4032-char 'security -i' cut-over)"
  # A >2 KB mcpOAuth blob makes the hex command line exceed the limit, so the
  # write must take the argv path — and print nothing from `security`.
  python3 - "$SLOT" <<'PY'
import json, subprocess, sys, os
slot = sys.argv[1]
svc = "Claude Code-credentials-" + subprocess.run(
    ["shasum", "-a", "256"], input=slot.encode(), capture_output=True).stdout.decode()[:8]
cur = subprocess.run(["security", "find-generic-password", "-s", svc, "-a", os.environ["USER"], "-w"],
                     capture_output=True)
blob = json.loads(bytes.fromhex(cur.stdout.decode().strip()))
blob["mcpOAuth"] = {"padding": "x" * 2500}
payload = json.dumps(blob).encode().hex()
line = f'add-generic-password -U -a "{os.environ["USER"]}" -s "{svc}" -X "{payload}"'
print(f"   command line is {len(line)} chars (cut-over is 4032)")
subprocess.run(["security", "-i"], input=line.encode(), capture_output=True) if len(line) <= 4032 \
    else subprocess.run(["security", "add-generic-password", "-U", "-a", os.environ["USER"],
                         "-s", svc, "-X", payload], capture_output=True)
PY
  echo "   Re-run \`$AIVO claude --model $KEY_ID::opus\` and confirm:"
  echo "     - no \`security\` output appears in the terminal"
  echo "     - Claude Code still authenticates"
  echo "     - the mcpOAuth padding survives (aivo replaces only claudeAiOauth):"
  echo "       security find-generic-password -s '$SVC' -a \"\$USER\" -w | xxd -r -p | python3 -m json.tool | head"

  echo "== 5. the store shows the login kind, and a refresh reached it"
  AIVO_CONFIG_DIR="$CFG" "$AIVO" keys cat "$KEY_ID" | grep -q '<Claude login>' \
    && echo "   OK  listed as <Claude login>" \
    || echo "   FAIL expected <Claude login> in \`aivo keys cat\`"

  echo "== 6. removal takes the slot with it"
  AIVO_CONFIG_DIR="$CFG" "$AIVO" keys rm "$KEY_ID" -y
  security find-generic-password -s "$SVC" -a "$USER" -w >/dev/null 2>&1 \
    && { echo "   FAIL keychain item survived \`keys rm\`"; exit 1; } \
    || echo "   OK  keychain item gone"
  [ -d "$SLOT" ] && { echo "   FAIL slot dir survived"; exit 1; } || echo "   OK  slot dir gone"
}

case "${1:-login}" in
  login) step_login ;;
  verify) step_verify ;;
  *) echo "usage: $0 [login|verify]"; exit 2 ;;
esac
