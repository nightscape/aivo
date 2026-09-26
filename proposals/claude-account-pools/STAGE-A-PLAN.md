# Stage (a) implementation plan: Claude-login key + credential slot

Scope per DESIGN.md §6 (a). No pools, no usage polling. Verified against the CC 2.1.283 binary
(`strings` of `~/.local/share/claude/versions/2.1.283`); the decompiled snippets below are the
authority for every derived value.

## 0. Ground truth extracted from CC 2.1.283

```js
function JL(n=""){ let e=env.CLAUDE_SECURESTORAGE_CONFIG_DIR,
  t = e!==void 0 ? !e : !env.CLAUDE_CONFIG_DIR,
  r = e!==void 0 ? e.normalize("NFC") : be(),
  o = t ? "" : `-${sha256(r).hex.substring(0,8)}`;
  return `Claude Code${ln().OAUTH_FILE_SUFFIX}${n}${o}`; }   // n = "-credentials"
function wk(){ let n; try{ n=env.USER||userInfo().username }catch{ n="claude-code-user" }
  return /^[a-zA-Z0-9._-]+$/.test(n) ? n : "claude-code-user"; }
var et=2000, Bi=4032, Ls=44, Fs=36, A5n=30000;  // security timeout; max cmdline for `security -i`;
                                                // exit 44 not-found; 36 locked; 30 s read cache
// write: cmdline.length <= 4032 ? `security -i` on stdin : `security add-generic-password …` argv
function zun(dir){ return { lockfilePath: join(dir,".oauth_refresh.lock"),
  realpath:false, stale:60000, update:5000, … }; }
// UOo(dir): locks .oauth_refresh.lock FIRST, then the legacy `${realpath(dir)}.lock`;
// ELOCKED on the legacy one releases the first and throws.
```

Consequences that correct or sharpen the design:

- **Service name** = `Claude Code-credentials-<hash8>`, hash over the **raw exported env value**
  NFC-normalized — not over a canonicalized path. Verified vector: the §2 path → `3c85e2cb`.
- **Account** is not simply `$USER`: replicate `wk()` including the charset filter and the
  `claude-code-user` fallback, or aivo writes an item CC will not read.
- **Stage (a) needs only `.oauth_refresh.lock`.** CC takes it before the legacy `<dir>.lock` and
  aborts if it is ELOCKED, so holding the new lock alone excludes CC. aivo never takes the legacy
  lock (and must therefore never leave `<dir>.lock` behind).
- `Bi = 4032` is the **whole command line**, and the payload is hex (2 bytes per JSON byte). A blob
  with `mcpOAuth` exceeds it, so the argv branch is the common case, not the exception.
- `claudeAiOauth` fields CC itself writes: `accessToken`, `refreshToken`, `expiresAt`,
  `refreshTokenExpiresAt`, `scopes`, `subscriptionType`, `rateLimitTier`, `clientId`. Store the
  object verbatim (`serde_json::Value`) so unknown/added fields survive.

## 1. New module `src/services/claude_login.rs`

```rust
pub const CLAUDE_LOGIN_SENTINEL: &str = "claude-login";

/// The `claudeAiOauth` object verbatim plus aivo-side identity. No `Debug` derive —
/// the manual impl prints only email/org.
#[derive(Serialize, Deserialize, Clone)]
pub struct ClaudeLoginCredential {
    pub oauth: serde_json::Map<String, Value>,   // verbatim claudeAiOauth
    pub account_uuid: String,
    pub email: Option<String>,
    pub organization_uuid: Option<String>,
    pub added_at: DateTime<Utc>,
}
// to_json -> Zeroizing<String>, from_json, access_token() -> Result<Zeroizing<String>>
// (errors when absent — never Option), identity() -> (&account_uuid, Option<&org_uuid>),
// expires_at() -> Option<i64> (epoch ms, as CC writes it).

pub struct Profile { account_uuid: String, email: Option<String>, organization_uuid: Option<String> }
pub async fn fetch_profile(access_token: &str) -> Result<Profile>;
pub async fn spawn_interactive_login(slot: &Path) -> Result<(), LoginError>;
pub async fn verify_slot_logged_in(slot: &Path) -> Result<bool>;   // claude auth status --json
```

- `fetch_profile`: `GET {upstream_base_url()}/api/oauth/profile`, `Authorization: Bearer …`,
  `anthropic-beta: oauth-2025-04-20`. Response shape `{account:{uuid,email}, organization:{uuid}}`.
  `account.uuid` is **required** — a response without a non-empty one is `LoginError::Profile`, the
  boundary claude-swap's `oauth.py:309-324` draws. `email` and `organization.uuid` are genuinely
  optional there, so they stay `Option` (R3).
  Non-2xx → `LoginError::Profile{status}`.
- `spawn_interactive_login`: `claude auth login --claudeai`, all three std fds inherited (TTY),
  `CLAUDE_SECURESTORAGE_CONFIG_DIR=<slot>`, `env_remove` of `CLAUDE_CODE_OAUTH_TOKEN`,
  `ANTHROPIC_API_KEY`, `ANTHROPIC_AUTH_TOKEN`, `ANTHROPIC_BASE_URL`, `CLAUDE_CONFIG_DIR`. Binary
  resolution reuses `claude_oauth::resolve_program` (made `pub(crate)`).
- `LoginError { ClaudeNotFound, NonZeroExit{status}, SlotEmpty, Profile{status}, SelfCheck }` — same
  shape and Display style as `SetupTokenError`; exit codes in §6.

## 2. New module `src/services/claude_slot.rs` — the slot store

```rust
pub struct Slot { dir: PathBuf }
impl Slot {
    pub fn for_key(config_dir: &Path, key_id: &str) -> Slot;  // <cfg>/claude-slots/key-<safe(key_id)>
    pub fn temp(config_dir: &Path) -> Result<TempSlot>;       // <cfg>/claude-slots/tmp-<rand>, RAII
    pub fn dir(&self) -> &Path;
    pub fn env_value(&self) -> Result<String>;                // exact exported string; ASCII-asserted
    pub async fn read(&self) -> Result<Option<Map<String,Value>>>;   // the whole blob
    /// Under the CC lock: read, hand the blob to `f`, write back when `f` returns true.
    pub async fn modify<F>(&self, f: F) -> Result<()>;
    pub async fn delete(&self) -> Result<()>;                 // backend entry + dir, idempotent
}
pub fn service_name_for(env_value: &str) -> String;   // "Claude Code-credentials-" + sha256 hex[..8]
pub fn keychain_account() -> String;                  // wk() replica

trait SlotBackend { read -> Option<Vec<u8>>; write(&[u8]); delete(); }
struct KeychainBackend { service, account }   // #[cfg(target_os = "macos")]
struct FileBackend { path }                   // everything else
```

- `KeychainBackend::write`: build `add-generic-password -U -a "<acct>" -s "<svc>" -X "<hex>"`;
  `len <= 4032` → that line on `security -i`'s stdin, else the argv form. 2 s timeout, `stdout`/
  `stderr` **piped and dropped** — never inherited, because an over-long `-i` line gets split and
  `security` echoes the tail, which is secret material. One comment, two reasons: 4032 is CC's own
  cut-over, and argv exposes the hex to same-user `ps` — accepted because CC does the same.
  Read `find-generic-password -s <svc> -a <acct> -w` and delete `delete-generic-password`, both
  mapping exit 44 to "absent". On any other non-zero exit the error names the exit code and a fixed
  message only — `security`'s own stdout/stderr is never echoed or embedded, on any path (R5).
- `FileBackend`: `<slot>/.credentials.json` via `atomic_write::atomic_write_secure` (already 0600).
  Used on Linux **and Windows** (CC uses CredMan only under `CLAUDE_CODE_FORCE_WINDOWS_CREDMAN`), so
  this module carries no `#[cfg(windows)]` code at all.
- **NFC:** no normalization crate is in the tree, and the size gate argues against adding one
  (`idna_adapter` is pinned specifically to drop the ICU tables). `env_value()` therefore asserts the
  slot path is ASCII — NFC is the identity on ASCII — and otherwise errors, naming `AIVO_CONFIG_DIR`
  as the fix. See Q1.

### 2.1 Lock (`claude_slot::lock`)

`RefreshLock::acquire(slot_dir)`, CC's proper-lockfile protocol on `<slot>/.oauth_refresh.lock`:
`mkdir` = acquire; on `EEXIST`, if its mtime is older than 60 s `rmdir` and retry, else sleep
250 ms and retry up to 8 s total, then `Err` ("another Claude Code process is refreshing this
account's token; retry in a moment"). While held, a tokio task touches the mtime every 3 s (< the
5 s CC expects). `Drop`/`release` = `rmdir`. Never touches `<slot>.lock`.

## 3. Marker and slot layout

```
<aivo-config>/claude-slots/key-<key_id>/
    .aivo-slot.json          {"schema":1,"keyId":"<id>","writtenAt":"<rfc3339>"}
    .oauth_refresh.lock/     (transient)
    .credentials.json        (non-macOS)
```

`paths.rs` gains `claude_slots_dir(base)` and `claude_slot_dir(base, key_id)` (dir created 0700 via
the existing `ensure_private_dir`). The marker is written inside `modify`, in the same critical
section as the credential write.

## 4. Key kind plumbing

- `session_store.rs`: `is_claude_login()`; `is_claude_subscription()` = `is_claude_oauth() ||
  is_claude_login()`; add to `is_any_oauth`; `oauth_tool_hint`/`oauth_run_requirement`/
  `oauth_kind_label` ("Claude login") / `credential_label` (`<Claude login>`) extended.
- Call sites switched from `is_claude_oauth()` to `is_claude_subscription()`: `models.rs:73`,
  `run.rs:154`, `environment_injector.rs:164`, `model_catalog.rs:815`, `serve_router.rs:117`,
  `ai_launcher.rs:156`. Left as `is_claude_oauth()`: `launch_runtime.rs:1386` and
  `serve_router.rs:1733` (both the per-tier router path, which §6 rejects for login keys).
- **Bearer staleness (R1).** Those call sites need a live token, and for a login key the authority is
  the slot (DESIGN §3.2) — the stored copy can be stale. `claude_login::bearer_for_key(config_dir,
  key) -> Result<Zeroizing<String>>` reads the slot when its marker holds this key and falls back to
  the stored credential otherwise, then **errors when `expiresAt` is in the past**: *"Claude login
  key '<name>' has an expired access token — run `aivo claude` with it once to refresh."* Stage (b)
  adds aivo-side refresh. A known-expired token is never sent. Setup-token keys keep returning
  `creds.token` (no expiry to check).
- `oauth_relogin.rs`: a login key re-logins through §1's flow into its **persistent** slot.
- `cli.rs` `KeysArgs`: `/// Use a full Claude login (`keys add claude`)` `#[arg(long)] pub login: bool`.
- `keys.rs`: `add_key` routes `claude` + `--login` to `add_claude_login_interactive`; `--login` with
  any other provider → user error. `ProviderChoice::ClaudeLogin` added to the interactive picker
  ("Claude Code login — subscription, Remote Control") so the bare picker reaches it too.
  `print_help_add` gains one `keys_help_row("--login", "Claude: full subscription login (Remote
  Control, pools)")` and one example line, matching the existing two-column format.

## 5. `aivo keys add claude --login`

1. `TempSlot` under `claude-slots/tmp-<rand>` (RAII: backend entry + dir deleted on drop).
2. `spawn_interactive_login(temp.dir())`, then `temp.read()` → `claudeAiOauth` or `SlotEmpty`.
3. `fetch_profile(access_token)`.
4. Reject a stored login key with the same `(account_uuid, organization_uuid)` — exactly CC's own
   identity comparison `wy()`: *"Account <email> is already stored as key '<name>'."* → `UserError`.
5. `add_key_with_protocol(name, CLAUDE_LOGIN_SENTINEL, None, &creds_json)`; default name = the email
   local part (or `claude` when the profile carried none), uniquified via `unique_key_name`.
6. Write the credential into `Slot::for_key(config_dir, &key_id)`.
7. Self-check `verify_slot_logged_in`; `loggedIn != true` → delete key + slot, error naming the CC
   version (DESIGN §7).
8. `finalize_add(…, "Signed in to Claude Code (subscription)", Some(("aivo claude", "…")))`; the temp
   slot is dropped and deleted.

## 6. Launch

**Injector** (`for_claude_with_overrides`), new branch before the `is_claude_oauth()` one. It opens
with `assert!(overrides.tier_upstreams.is_empty(), "…rejected in run.rs::resolve_claude_slots…")` so
the branch can never silently drop tiers (Q7), then inserts
`AIVO_CLAUDE_LOGIN_CREDS` (the credential JSON) and `AIVO_CLAUDE_LOGIN_KEY_ID`, sets
`AIVO_INTERNAL_ENV_UNSET` to `CLAUDE_CODE_OAUTH_TOKEN,ANTHROPIC_API_KEY,ANTHROPIC_AUTH_TOKEN,`
`ANTHROPIC_BASE_URL,CLAUDE_CONFIG_DIR`, and handle the model slots exactly as the oauth branch does
(native Anthropic, `anthropic_native_model_name`). No `ANTHROPIC_BASE_URL` is ever set.

**Tier rejection.** `for_claude_with_overrides` is infallible today, so rather than making it
fallible (~10 call sites) the check goes into `run.rs::resolve_claude_slots`, beside the existing
tier bails at `run.rs:174-183`: *"per-tier model routing isn't supported with a Claude login key —
the local router replaces ANTHROPIC_BASE_URL, which turns off Remote Control. Use a setup-token
Claude key (`aivo keys add claude`) for tier routing."* → `UserError`. See Q7.

**`launch_runtime::prepare_runtime_env`**, mirroring `prepare_codex_oauth_shadow`:

```rust
pub(crate) struct ClaudeLoginSync { key_id: String, slot: Slot, original: Map<String,Value> }
async fn prepare_claude_login_slot(env, session_store) -> Result<ClaudeLoginSync>
```

It **removes** both `AIVO_CLAUDE_LOGIN_*` vars from the env map (`env.remove`, exactly as
`prepare_codex_oauth_shadow` does with `AIVO_CODEX_OAUTH_CREDS`, so the secret never reaches the
child — asserted by a test, R4), parses the credential, then
`slot.modify(|blob| if marker.key_id == this key && blob has claudeAiOauth { false } else {
blob["claudeAiOauth"] = cred.oauth; write marker; true })` — every other top-level field
(`mcpOAuth`, `pluginSecrets`, `trustedDeviceToken`, …) survives because `modify` edits the blob in
place — and finally sets `CLAUDE_SECURESTORAGE_CONFIG_DIR` to `slot.env_value()?`. The sync lands in
`LaunchRuntimeState::claude_login_sync`.

**After exit**, in `ai_launcher.rs` next to `finalize_codex_oauth`: `finalize_claude_login` reads the
slot and, when `claudeAiOauth` differs from `original`, persists the merged credential (identity
fields kept) through the same `persist` path `oauth_relogin` uses. Failures do not change the child's
exit code, but they are **visible** (R2): one `aivo:`-prefixed stderr line naming the key and saying
the refreshed token was not saved, never any token material. A slot that is missing or unreadable
after a session that used it is such a failure too — warn, do not pass over it silently.

**`keys rm`**: resolve `Slot::for_key` before deletion, `slot.delete()` once `delete_key` succeeds —
the cursor-shadow precedent at `keys.rs:3656-3670`.

### Exit codes

| Case | Code |
|---|---|
| success | 0 |
| `claude` not on PATH; `--login` on a non-claude provider; duplicate account; tier routing with a login key; non-ASCII config dir; lock contention | 1 |
| profile fetch transport failure | 2 |
| `claude auth login` non-zero / empty slot; profile 401/403; self-check `loggedIn:false` | 3 |

## 7. Tests

Unit (in-module, all through `FileBackend` — no test ever touches the keychain or real `claude`):

1. `service_name_for("/tmp/aivo-test/claude-slots/key-abc123") == "Claude Code-credentials-54daf387"`
   (computed with `printf %s … | shasum -a 256`; a neutral path, so `tests/contracts.rs` stays green).
2. `service_name_for` differs for the same path with a trailing slash — the property that makes
   "hash the exported string, not a canonicalized path" load-bearing.
3. `keychain_account()`: valid `$USER` passes through; `$USER` with a space or `/` →
   `claude-code-user`. 4. `env_value()` errors on a non-ASCII slot path.
5. Credential JSON round-trip preserves an unknown field. 6. `Debug` of the credential contains
   neither token. 7. `modify` preserves `mcpOAuth`/`pluginSecrets` while replacing `claudeAiOauth`.
8. `modify` writes the marker, and a second `modify` for the same key id leaves a CC-refreshed
   `claudeAiOauth` untouched. 9. `FileBackend` write is atomic + 0600 (unix).
10. Lock: a second acquire fails inside the bounded wait; release then re-acquires.
11. Lock: mtime 90 s old is stolen, 10 s old is not. 12. `Slot::delete` is idempotent.
13. Sentinel stability (`claude-login`), mirroring `sentinel_value_is_stable`.
14. `is_claude_subscription` / `credential_label` / `oauth_kind_label` for a login key.
15. Injector: login key emits `AIVO_CLAUDE_LOGIN_*` (not `CLAUDE_SECURESTORAGE_CONFIG_DIR`, which
    `prepare_runtime_env` adds) and an unset list with all five names.
16. `run.rs`: tier + login key → error mentioning Remote Control.
17. `bearer_for_key` prefers the slot over the store when the marker matches, falls back when it does
    not, and errors on a past `expiresAt` (R1).
18. After `prepare_claude_login_slot`, neither `AIVO_CLAUDE_LOGIN_CREDS` nor
    `AIVO_CLAUDE_LOGIN_KEY_ID` remains in the env map handed to the child (R4).
19. `fetch_profile` rejects a response whose `account.uuid` is absent or blank, and accepts one with
    no `email`/`organization`.

Integration (`tests/`): `keys add claude --login` against a **stub `claude`** on PATH (the
`write_executable_stub` pattern) that writes a fixture blob into
`$CLAUDE_SECURESTORAGE_CONFIG_DIR/.credentials.json` and answers `auth status --json` with
`{"loggedIn":true}`, plus a stub profile endpoint via `AIVO_CLAUDE_OAUTH_UPSTREAM`. Asserts: key
stored, persistent slot holds the blob, temp slot gone, second add of the same account rejected. A
second test launches a stub that rewrites `claudeAiOauth` and asserts the rotation reaches the store.

## 8. Manual test script (macOS keychain path only)

`proposals/claude-account-pools/experiment/stage-a-manual.sh`, run by hand, never in CI:

1. `AIVO_CONFIG_DIR=$(mktemp -d) aivo keys add claude --login`, complete the browser login.
2. The slot's `Claude Code-credentials-<hash>` entry exists (`security find-generic-password -s … -a
   "$USER"`); the **global** entry's hash is unchanged.
3. `aivo claude --model <key>::opus` → `/status` works, `/remote-control` connects, the session is
   reachable from the Claude app (DESIGN E2).
4. Force the argv branch: pre-seed the slot with a > 2 KB `mcpOAuth` blob, relaunch; no `security`
   output reaches the terminal and CC still authenticates.
5. Exit CC: `aivo keys cat <key>` shows `<Claude login>`; if CC refreshed, the stored `expiresAt`
   advanced. Then `aivo keys rm <key>` → keychain entry gone, slot dir gone.

## Questions for the orchestrator

All answered 2026-09-27; kept as the record of why each choice stands.

- **Q1 (NFC).** No normalization crate is in `Cargo.lock`, and `idna_adapter` is pinned specifically
  to keep the ICU tables out of the musl size gate. Plan: assert ASCII (NFC is the identity there)
  and error otherwise, which blocks only a non-ASCII `$HOME`/`AIVO_CONFIG_DIR`. Alternative:
  `unicode-normalization`, ~100 KB of tables. Recommend the assert.
- **Q2 (design wrong).** DESIGN §2 says the service derives from `Bw()`. It derives from the **raw env
  value** (`JL`, §0): with the var set to `""`, `Bw()` gives `~/.claude` but the service gets **no**
  hash suffix. Harmless for aivo; §2 should be corrected so nobody canonicalizes before hashing.
- **Q3 (design underspecified).** The keychain account is `wk()`, not `$USER`: a `$USER` outside
  `[A-Za-z0-9._-]` becomes `claude-code-user`. §3.6 should say so.
- **Q4 (design underspecified).** `Bi=4032` bounds the whole command line and the payload is hex, so
  **argv** is the normal path for any slot holding `mcpOAuth`, exposing the hex to same-user `ps`. CC
  has the identical exposure, so I match it. Confirm, or ask for Security.framework now.
- **Q5 (legacy lock).** Only `<slot>/.oauth_refresh.lock`: CC takes it before
  `<realpath(slot)>.lock` and aborts on contention, so the new lock alone excludes CC. Confirm.
- **Q6 (scope).** CC's `.oauth_refresh.lock.owner` record (pid, pid namespace, lock birthtime) lets
  it tell a dead holder from a live one. aivo holds the lock for milliseconds, far inside the 60 s
  stale window, so I skip the record; a CC that meets aivo's lock just logs `no_owner_record`. OK?
- **Q7 (tier rejection site).** The injector is infallible, so the check sits in
  `run.rs::resolve_claude_slots` beside the existing tier bails. Making the injector fallible would
  be the single airtight gate but touches ~10 call sites. Say if you want that instead.

## Review fixes (verifier + security review, 2026-09-27)

Changes to the plan above, all implemented and tested.

- **Export policy (H1).** `provider_profile::is_oauth_or_copilot_base` gained the login sentinel, so
  a login key never exports and never imports — it is the most sensitive of the login kinds, since it
  carries a refresh token.
- **`--login` scope (D1).** The hardcoded provider list is gone. `login_flag_provider_conflict`
  refuses any name that `sign_in_selector` claims or that `known_providers::find_by_name_substring`
  matches, so `keys add openrouter --login` can no longer sign in to Claude and store the key as
  "openrouter".
- **Picker default (D3).** `keys add claude` still preselects the setup-token flow; the subscription
  login is the entry below it and `--login`. One `sign_in_selector` table feeds both, so the picker and
  `--login` cannot disagree.
- **Keychain account (D2).** `account_from(user_env, os_name)` is the pure replica of CC's `wk()`,
  including the fall-through to `getpwuid(geteuid())` when `$USER` is unset, and is tested directly.
- **Temp-slot lifetime (M2).** `spawn_interactive_login` selects on SIGINT/SIGTERM/SIGHUP so
  `TempSlot::drop` runs, and `sweep_stale_temp_slots` clears `tmp-*` slots older than 10 min (store
  entry included) before each add.
- **Lock (M3, D5).** The keepalive sets the lock **directory's** mtime via `futimens` and creates
  nothing inside it (CC keeps its owner record there); a stale lock is stolen with `remove_dir_all`;
  the deadline is checked and the poll slept on every iteration; `release` clears a flag, joins the
  keepalive and then removes the lock, so a touch in flight can never hit the next holder's lock.
- **Upstream seam (M4).** `AIVO_CLAUDE_OAUTH_UPSTREAM` now accepts only https, or http on loopback —
  it carries full-scope bearers. Anything else is a hard error naming the var.
- **Identity binding (M5).** `finalize_claude_login` re-fetches the profile with the rotated token and
  persists only when the account (and org, when both sides carry one) still matches the key; a
  mismatch or a failed fetch warns and does not persist, leaving the slot authoritative. Re-login
  compares the same way and, on mismatch, restores the slot's previous credential (or deletes it) so
  no foreign account sits under this key's marker.
- **Fail before minting (M6).** The ASCII check runs in `Slot::new`, so a non-ASCII config dir is
  refused before `claude auth login` creates a credential.
- **One cleanup path (D6, L9).** Everything after `add_key_with_protocol` lives in
  `install_claude_login_slot`; its single error arm deletes the key and the slot.
- **Router (D4, L7).** `serve_router` is back on `is_claude_oauth()`, and `ServeRouterConfig::from_key`
  is fallible and bails for a login key, so no future caller can wire its stored copy in as a bearer.
- **Zeroize (L8).** The slot blob, the hex payload, the `security -i` command line, `security`'s stdout
  and the access-token copies in `oauth_relogin`/`keys` are all `Zeroizing`.
- **Remediation (L10).** A failed slot delete on `keys rm` prints
  `Slot::manual_delete_hint()` — the exact `security delete-generic-password` call, or the file path.
- **D7.** The tier rejection moved ahead of the interactive tier pickers, so a refused launch never
  prompts first; `existing_login_key_for` returns an error instead of skipping an undecryptable key.
  `model_catalog` keeps `paths::config_dir()`: that function has no store handle, and it is the same
  value the store derives (`with_path` appears only in tests).
- **Settings shadowing (doc + warning).** DESIGN §7 has the row; at launch aivo reads
  `~/.claude/settings.json` read-only and warns when its `env` block sets one of the three
  `ANTHROPIC_*` vars. The file is never modified.

## Re-verification fixes (2026-09-27, second pass)

- **Mismatched account now leaves the slot clean.** Refusing to persist was not
  enough: the slot is the authority for whatever it holds, so a discarded foreign
  credential left there was still what the next launch and every bearer read
  used. `finalize_claude_login` now writes the key's own `claudeAiOauth` back
  under the slot lock (other blob fields preserved) and says so. A *failed*
  profile fetch is treated as "unconfirmed", not "foreign": the rotation stays,
  because a network blip must not discard a token Claude Code just refreshed.
- **Signals span the whole add flow.** Registering a tokio signal stream replaces
  the default disposition process-wide, so the old per-spawn guard left
  SIGINT/TERM/HUP ignored for everything after `claude auth login` — profile
  fetch, prompts — and a SIGKILL then leaked the throwaway slot.
  `with_interrupt_guard` now wraps the whole sequence, in `keys add --login` and
  in re-login, where an interrupt also reaches the slot-restore path.
- **No panic for a user-set var.** `AIVO_CLAUDE_OAUTH_UPSTREAM` is validated once
  in `run.rs`, before anything spawns `claude` or builds a request, and a bad
  value is a plain user error (exit 1). `upstream_base_url` only debug-asserts
  the invariant.
- **`RefreshLock::release`** consumes through `ManuallyDrop`, so `Drop` cannot
  remove the lock dir a second time — by then it can belong to the next holder.
- **`claude_slot_dir` asserts** the id is `[A-Za-z0-9_-]+` instead of mapping
  stray characters to `_`, which could have let two ids share one slot.
- Also: the preselection test asserts the resolved picker entry (a vacuous
  selector-tag assertion passed under the `ClaudeOAuth`→`ClaudeLogin` mutation);
  the duplicated doc comment in `keys.rs` is fixed; the `raw` carrier in
  `take_claude_login_carriers` is `Zeroizing`.
