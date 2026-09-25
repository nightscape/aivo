#!/usr/bin/env bash
# Experiments: (1) where Claude Code stores credentials under CLAUDE_CONFIG_DIR,
# (2) whether a running session picks up swapped credentials.
# Never prints tokens. Secrets move only between keychain entries / 0600 files.
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
STATE="$HERE/state"
DIR_A="$HERE/cfg-A"
DIR_B="$HERE/cfg-B"
BACKUP_SVC="aivo-exp-backup-A"
GLOBAL_SVC="Claude Code-credentials"
GLOBAL_BACKUP_SVC="aivo-exp-backup-global"
mkdir -p "$STATE"

die() { echo "error: $*" >&2; exit 1; }

list_services() {
  security dump-keychain 2>/dev/null \
    | grep -E '"svce"<blob>="Claude Code' \
    | sed -E 's/.*"svce"<blob>="([^"]*)".*/\1/' | sort -u || true
}

dir_of() { case "$1" in A) echo "$DIR_A" ;; B) echo "$DIR_B" ;; *) die "slot must be A or B" ;; esac; }

# Backend per slot: "keychain:<service>" or "file:<path>".
backend_of() {
  local f="$STATE/backend-$1"
  [[ -f "$f" ]] || die "slot $1 not bound yet; run: $0 bind $1"
  cat "$f"
}

kc_account() {
  security find-generic-password -s "$1" 2>/dev/null \
    | sed -nE 's/.*"acct"<blob>="([^"]*)".*/\1/p' | head -1
}

read_secret() {
  local b; b="$(backend_of "$1")"
  case "$b" in
    keychain:*) security find-generic-password -s "${b#keychain:}" -w ;;
    file:*) cat "${b#file:}" ;;
  esac
}

write_secret() {  # slot, secret on stdin
  local b secret; b="$(backend_of "$1")"; secret="$(cat)"
  case "$b" in
    keychain:*)
      local svc="${b#keychain:}"
      security add-generic-password -U -s "$svc" -a "$(kc_account "$svc")" -w "$secret" ;;
    file:*)
      (umask 077; printf '%s' "$secret" > "${b#file:}") ;;
  esac
}

cmd_init() {
  mkdir -p "$DIR_A" "$DIR_B"
  if security find-generic-password -s "$GLOBAL_SVC" >/dev/null 2>&1; then
    local g; g="$(security find-generic-password -s "$GLOBAL_SVC" -w)"
    security add-generic-password -U -s "$GLOBAL_BACKUP_SVC" -a "$USER" -w "$g"
    echo "Backed up your normal login ('$GLOBAL_SVC') to '$GLOBAL_BACKUP_SVC'."
  fi
  list_services > "$STATE/snapshot"
  echo "Config dirs:"
  echo "  A: $DIR_A"
  echo "  B: $DIR_B"
  echo "Snapshot of existing 'Claude Code*' keychain entries saved ($(wc -l < "$STATE/snapshot" | tr -d ' ') entries)."
}

cmd_entries() {
  echo "Keychain entries named 'Claude Code*':"
  list_services | sed 's/^/  /'
  for s in A B; do
    local d; d="$(dir_of $s)"
    if [[ -f "$d/.credentials.json" ]]; then echo "cfg-$s/.credentials.json: EXISTS"; else echo "cfg-$s/.credentials.json: absent"; fi
  done
}

cmd_bind() {
  local slot="$1" d; d="$(dir_of "$slot")"
  local new; new="$(comm -13 "$STATE/snapshot" <(list_services))"
  local n; n="$(printf '%s' "$new" | grep -c . || true)"
  if [[ "$n" == 1 ]]; then
    echo "keychain:$new" > "$STATE/backend-$slot"
    echo "slot $slot -> NEW keychain entry: '$new'"
    [[ "$new" == "Claude Code-credentials" ]] && echo "  NOTE: this is the GLOBAL entry name. CLAUDE_CONFIG_DIR did NOT isolate the store."
  elif [[ "$n" == 0 && -f "$d/.credentials.json" ]]; then
    echo "file:$d/.credentials.json" > "$STATE/backend-$slot"
    echo "slot $slot -> file backend: $d/.credentials.json"
  elif [[ "$n" == 0 ]]; then
    echo "No new keychain entry and no credentials file for slot $slot."
    echo "Likely cause: Claude Code wrote into the existing GLOBAL entry (store not isolated),"
    echo "or the login did not finish. Result for experiment 1: FAIL / inconclusive."
    exit 1
  else
    die "more than one new entry appeared: $new"
  fi
  list_services > "$STATE/snapshot"
}

usage_of() {
  local slot="$1" secret token scopes code body
  secret="$(read_secret "$slot")"
  token="$(jq -r '.claudeAiOauth.accessToken' <<<"$secret")"
  scopes="$(jq -r '.claudeAiOauth.scopes // [] | join(",")' <<<"$secret")"
  body="$(curl -sS -w '\n%{http_code}' https://api.anthropic.com/api/oauth/usage \
    -H "Authorization: Bearer $token" -H "anthropic-beta: oauth-2025-04-20")"
  code="${body##*$'\n'}"; body="${body%$'\n'*}"
  printf 'slot %s  token#%s  scopes=%s\n' "$slot" "$(printf '%s' "$token" | shasum -a 256 | cut -c1-8)" "$scopes"
  if [[ "$code" != 200 ]]; then echo "  HTTP $code: $body"; return; fi
  jq -r '"  5h: \(.five_hour.utilization)%  resets \(.five_hour.resets_at)\n  7d: \(.seven_day.utilization)%  resets \(.seven_day.resets_at)"' <<<"$body"
}

cmd_usage() { for s in A B; do usage_of "$s"; done; }

cmd_backup() {
  local secret; secret="$(read_secret A)"
  security add-generic-password -U -s "$BACKUP_SVC" -a "$USER" -w "$secret"
  echo "Saved slot A credentials to keychain entry '$BACKUP_SVC'."
}

cmd_swap() {
  security find-generic-password -s "$BACKUP_SVC" >/dev/null 2>&1 || die "run '$0 backup' first"
  read_secret B | write_secret A
  echo "Slot A store now holds account B's credentials. Wait 60 s (macOS keychain cache), then send a message."
}

cmd_poison() {
  security find-generic-password -s "$BACKUP_SVC" >/dev/null 2>&1 || die "run '$0 backup' first"
  read_secret A | jq -c '.claudeAiOauth.accessToken="sk-ant-oat01-INVALID" | .claudeAiOauth.refreshToken="sk-ant-ort01-INVALID" | .claudeAiOauth.expiresAt=4102444800000' | write_secret A
  echo "Slot A store now holds INVALID tokens. Wait 60 s, then send a message. Expect an auth error if the session re-reads the store."
}

cmd_expire() {
  read_secret A | jq -c '.claudeAiOauth.expiresAt=0' | write_secret A
  echo "Slot A access token now marked expired (tokens unchanged). Next request should trigger a refresh."
}

cmd_restore() {
  security find-generic-password -s "$BACKUP_SVC" -w | write_secret A
  echo "Restored slot A from '$BACKUP_SVC'."
}

cmd_restore_global() {
  local g; g="$(security find-generic-password -s "$GLOBAL_BACKUP_SVC" -w)"
  security add-generic-password -U -s "$GLOBAL_SVC" -a "$(kc_account "$GLOBAL_SVC")" -w "$g"
  echo "Restored your normal login into '$GLOBAL_SVC'."
}

cmd_cleanup() {
  for s in A B; do
    local b; b="$(cat "$STATE/backend-$s" 2>/dev/null || true)"
    if [[ "$b" == keychain:* && "${b#keychain:}" != "Claude Code-credentials" ]]; then
      security delete-generic-password -s "${b#keychain:}" >/dev/null && echo "deleted keychain entry '${b#keychain:}'"
    fi
  done
  for svc in "$BACKUP_SVC" "$GLOBAL_BACKUP_SVC"; do
    security delete-generic-password -s "$svc" >/dev/null 2>&1 && echo "deleted '$svc'" || true
  done
  rm -rf "$DIR_A" "$DIR_B" "$STATE"
  echo "removed config dirs and state"
}

case "${1:-}" in
  init) cmd_init ;;
  entries) cmd_entries ;;
  bind) cmd_bind "${2:?slot A or B}" ;;
  usage) cmd_usage ;;
  backup) cmd_backup ;;
  swap) cmd_swap ;;
  poison) cmd_poison ;;
  restore) cmd_restore ;;
  expire) cmd_expire ;;
  restore-global) cmd_restore_global ;;
  cleanup) cmd_cleanup ;;
  *) echo "usage: $0 init|entries|bind A|bind B|usage|backup|swap|poison|restore|restore-global|cleanup  (see STEPS.md)"; exit 1 ;;
esac
