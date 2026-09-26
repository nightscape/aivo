//! Claude-login keys: a full Claude Code subscription login owned by aivo.
//!
//! Unlike the `setup-token` kind in `claude_oauth`, this credential is the
//! `claudeAiOauth` object Claude Code itself writes — access token, refresh
//! token, expiry, scopes — so it carries `user:sessions:claude_code` and Remote
//! Control works. aivo never runs the OAuth flow itself: `claude auth login`
//! does it into a throwaway credential slot, and aivo reads the result out.

use anyhow::{Context, Result, bail};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::path::Path;
use std::process::Stdio;
use zeroize::Zeroizing;

use crate::services::claude_slot::Slot;

/// Sentinel stored in `ApiKey.base_url` for Claude-login entries.
pub const CLAUDE_LOGIN_SENTINEL: &str = "claude-login";

/// The key Claude Code stores its subscription credential under.
pub const OAUTH_FIELD: &str = "claudeAiOauth";

/// Env vars that would shadow or misroute the slot credential. Claude Code's
/// auth resolver prefers each of these over the credential store, and a
/// set-but-empty value still counts as present — they must be removed, not
/// blanked.
pub const SHADOWING_ENV_VARS: &[&str] = &[
    "CLAUDE_CODE_OAUTH_TOKEN",
    "ANTHROPIC_API_KEY",
    "ANTHROPIC_AUTH_TOKEN",
    "ANTHROPIC_BASE_URL",
    "CLAUDE_CONFIG_DIR",
];

/// The `claudeAiOauth` object verbatim plus the identity aivo needs for display
/// and duplicate rejection. Unknown fields survive a round-trip because `oauth`
/// is kept as a raw JSON object.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ClaudeLoginCredential {
    pub oauth: Map<String, Value>,
    #[serde(rename = "accountUuid")]
    pub account_uuid: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    #[serde(
        rename = "organizationUuid",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub organization_uuid: Option<String>,
    #[serde(rename = "addedAt")]
    pub added_at: DateTime<Utc>,
}

// Hand-written so a credential can never print token material, however it is
// logged or wrapped in an error.
impl std::fmt::Debug for ClaudeLoginCredential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClaudeLoginCredential")
            .field("account_uuid", &self.account_uuid)
            .field("email", &self.email)
            .field("organization_uuid", &self.organization_uuid)
            .finish_non_exhaustive()
    }
}

impl ClaudeLoginCredential {
    pub fn new(oauth: Map<String, Value>, profile: Profile) -> Self {
        Self {
            oauth,
            account_uuid: profile.account_uuid,
            email: profile.email,
            organization_uuid: profile.organization_uuid,
            added_at: Utc::now(),
        }
    }

    pub fn to_json(&self) -> Result<Zeroizing<String>> {
        Ok(Zeroizing::new(
            serde_json::to_string(self).context("serialize ClaudeLoginCredential")?,
        ))
    }

    pub fn from_json(json: &str) -> Result<Self> {
        serde_json::from_str(json).context("parse ClaudeLoginCredential JSON")
    }

    pub fn access_token(&self) -> Result<Zeroizing<String>> {
        match self.oauth.get("accessToken").and_then(Value::as_str) {
            Some(token) if !token.is_empty() => Ok(Zeroizing::new(token.to_string())),
            _ => bail!("Claude login credential has no access token"),
        }
    }

    /// Epoch milliseconds, the unit Claude Code writes.
    pub fn expires_at(&self) -> Option<i64> {
        self.oauth.get("expiresAt").and_then(Value::as_i64)
    }

    /// Claude Code's own account comparison (`wy()`): account uuid plus
    /// organization uuid.
    pub fn same_account_as(&self, other: &Self) -> bool {
        self.account_uuid == other.account_uuid && self.organization_uuid == other.organization_uuid
    }

    /// Whether `profile` describes the account this credential is bound to.
    /// The organization uuid is only compared when both sides carry one, since
    /// the endpoint may omit it.
    pub fn matches_profile(&self, profile: &Profile) -> bool {
        if self.account_uuid != profile.account_uuid {
            return false;
        }
        match (
            self.organization_uuid.as_deref(),
            profile.organization_uuid.as_deref(),
        ) {
            (Some(mine), Some(theirs)) => mine == theirs,
            _ => true,
        }
    }

    pub fn display_account(&self) -> &str {
        self.email.as_deref().unwrap_or(&self.account_uuid)
    }

    /// Default key name: the email local part, else a stable stem.
    pub fn suggested_key_name(&self) -> String {
        match self.email.as_deref().and_then(|e| e.split('@').next()) {
            Some(local) if !local.is_empty() => local.to_string(),
            _ => "claude".to_string(),
        }
    }
}

/// Identity from `GET /api/oauth/profile`. `claude auth status` is not usable
/// here: its email can come from the user's global `~/.claude.json`.
pub struct Profile {
    pub account_uuid: String,
    pub email: Option<String>,
    pub organization_uuid: Option<String>,
}

#[derive(Debug)]
pub enum LoginError {
    ClaudeNotFound,
    // stderr was inherited during the spawn, so the user has already seen it.
    NonZeroExit { status: String },
    SlotEmpty,
    Interrupted,
    Profile { status: u16 },
    ProfileShape,
    Network(anyhow::Error),
    SelfCheck { version: String },
    Other(anyhow::Error),
}

impl LoginError {
    pub fn exit_code(&self) -> crate::errors::ExitCode {
        use crate::errors::ExitCode;
        match self {
            LoginError::ClaudeNotFound | LoginError::Interrupted => ExitCode::UserError,
            LoginError::Network(_) => ExitCode::NetworkError,
            LoginError::NonZeroExit { .. }
            | LoginError::SlotEmpty
            | LoginError::Profile { .. }
            | LoginError::ProfileShape
            | LoginError::SelfCheck { .. } => ExitCode::AuthError,
            LoginError::Other(_) => ExitCode::UserError,
        }
    }
}

impl std::fmt::Display for LoginError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LoginError::ClaudeNotFound => write!(
                f,
                "`claude` CLI not found on PATH — install Claude Code first (npm i -g @anthropic-ai/claude-code)"
            ),
            LoginError::NonZeroExit { status } => {
                write!(f, "`claude auth login --claudeai` exited with {status}")
            }
            LoginError::SlotEmpty => write!(
                f,
                "`claude auth login` finished but left no credential in aivo's slot — the login was probably cancelled"
            ),
            LoginError::Interrupted => {
                write!(f, "the Claude sign-in was interrupted; nothing was stored")
            }
            LoginError::Profile { status } => write!(
                f,
                "Anthropic rejected the new token when reading the account profile (HTTP {status})"
            ),
            LoginError::ProfileShape => write!(
                f,
                "the account profile response carried no account uuid — Anthropic may have changed the endpoint"
            ),
            LoginError::Network(e) => write!(
                f,
                "could not reach Anthropic to read the account profile: {e}"
            ),
            LoginError::SelfCheck { version } => write!(
                f,
                "Claude Code {version} does not see the credential aivo wrote — its credential-slot behaviour may have changed (CLAUDE_SECURESTORAGE_CONFIG_DIR)"
            ),
            LoginError::Other(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for LoginError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            LoginError::Other(e) | LoginError::Network(e) => Some(e.as_ref()),
            _ => None,
        }
    }
}

impl From<anyhow::Error> for LoginError {
    fn from(e: anyhow::Error) -> Self {
        LoginError::Other(e)
    }
}

/// Parses `GET /api/oauth/profile`. `account.uuid` is required — a response
/// without one means the endpoint changed, and a login key with no identity
/// could not be deduplicated or named.
pub fn parse_profile(body: &str) -> Result<Profile, LoginError> {
    let value: Value = serde_json::from_str(body).map_err(|_| LoginError::ProfileShape)?;
    let account_uuid = value
        .get("account")
        .and_then(|a| a.get("uuid"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|u| !u.is_empty())
        .ok_or(LoginError::ProfileShape)?
        .to_string();
    Ok(Profile {
        account_uuid,
        email: value
            .get("account")
            .and_then(|a| a.get("email"))
            .and_then(Value::as_str)
            .map(str::to_string),
        organization_uuid: value
            .get("organization")
            .and_then(|o| o.get("uuid"))
            .and_then(Value::as_str)
            .map(str::to_string),
    })
}

/// `upstream` is passed in rather than read from the process environment: the
/// tests point it at a stub, and a global they had to mutate raced every other
/// test in the binary.
pub async fn fetch_profile(upstream: &str, access_token: &str) -> Result<Profile, LoginError> {
    let url = format!("{}/api/oauth/profile", upstream.trim_end_matches('/'));
    let response = crate::services::http_utils::router_http_client_with_timeout(30)
        .get(&url)
        .header("Authorization", format!("Bearer {access_token}"))
        .header(
            "anthropic-beta",
            crate::services::claude_oauth::ANTHROPIC_OAUTH_BETA,
        )
        .send()
        .await
        .map_err(|e| LoginError::Network(e.into()))?;
    let status = response.status();
    if !status.is_success() {
        return Err(LoginError::Profile {
            status: status.as_u16(),
        });
    }
    let body = response
        .text()
        .await
        .map_err(|e| LoginError::Network(e.into()))?;
    parse_profile(&body)
}

/// Env for every `claude` invocation that must use `slot` and nothing else.
fn slot_command(binary: &str, slot: &Path) -> Result<tokio::process::Command, LoginError> {
    let program = crate::services::claude_oauth::resolve_program(
        binary,
        &crate::services::path_search::collect_path_dirs(),
    );
    let mut cmd = tokio::process::Command::new(program);
    let slot_value = slot
        .to_str()
        .ok_or_else(|| LoginError::Other(anyhow::anyhow!("slot path is not UTF-8")))?;
    cmd.env("CLAUDE_SECURESTORAGE_CONFIG_DIR", slot_value);
    for name in SHADOWING_ENV_VARS {
        cmd.env_remove(name);
    }
    cmd.kill_on_drop(true);
    Ok(cmd)
}

/// Runs `claude auth login --claudeai` against `slot`, with the terminal
/// inherited so the user can complete the browser flow.
pub async fn spawn_interactive_login(slot: &Path) -> Result<(), LoginError> {
    spawn_interactive_login_with_binary("claude", slot).await
}

async fn spawn_interactive_login_with_binary(binary: &str, slot: &Path) -> Result<(), LoginError> {
    let mut cmd = slot_command(binary, slot)?;
    cmd.args(["auth", "login", "--claudeai"])
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());

    // `kill_on_drop`: when `with_interrupt_guard` cancels this future, the child
    // goes with it.
    let mut child = match cmd.spawn() {
        Ok(child) => child,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(LoginError::ClaudeNotFound);
        }
        Err(e) => {
            return Err(LoginError::Other(
                anyhow::Error::new(e).context(format!("spawn `{binary} auth login --claudeai`")),
            ));
        }
    };
    let status = child.wait().await.map_err(|e| {
        LoginError::Other(anyhow::Error::new(e).context("wait on `claude auth login`"))
    })?;
    if !status.success() {
        return Err(LoginError::NonZeroExit {
            status: format!("{status}"),
        });
    }
    Ok(())
}

/// Runs `flow` with SIGINT/SIGTERM/SIGHUP (Ctrl-C on Windows) turned into
/// `LoginError::Interrupted`.
///
/// It must wrap the **whole** sign-in — spawn, slot read, profile fetch, store
/// write — not just the child: registering a tokio signal stream replaces the
/// default disposition process-wide, so a guard that ends early leaves the rest
/// of the flow unable to be interrupted at all, and a live credential in the
/// throwaway slot if the user then resorts to SIGKILL. Returning an error
/// instead of exiting is what lets every `Drop` on the way out run.
pub async fn with_interrupt_guard<F, T>(flow: F) -> Result<T, LoginError>
where
    F: std::future::Future<Output = Result<T, LoginError>>,
{
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigint =
            signal(SignalKind::interrupt()).map_err(|e| LoginError::Other(e.into()))?;
        let mut sigterm =
            signal(SignalKind::terminate()).map_err(|e| LoginError::Other(e.into()))?;
        let mut sighup = signal(SignalKind::hangup()).map_err(|e| LoginError::Other(e.into()))?;
        tokio::select! {
            outcome = flow => outcome,
            _ = sigint.recv() => Err(LoginError::Interrupted),
            _ = sigterm.recv() => Err(LoginError::Interrupted),
            _ = sighup.recv() => Err(LoginError::Interrupted),
        }
    }
    #[cfg(not(unix))]
    {
        tokio::select! {
            outcome = flow => outcome,
            _ = tokio::signal::ctrl_c() => Err(LoginError::Interrupted),
        }
    }
}

/// Confirms Claude Code itself can read what aivo wrote. This is the detection
/// for the whole credential-slot dependency: if `CLAUDE_SECURESTORAGE_CONFIG_DIR`
/// semantics or the service-name hash ever change, this is what fails.
pub async fn verify_slot_logged_in(slot: &Path) -> Result<bool, LoginError> {
    verify_slot_logged_in_with_binary("claude", slot).await
}

async fn verify_slot_logged_in_with_binary(binary: &str, slot: &Path) -> Result<bool, LoginError> {
    let mut cmd = slot_command(binary, slot)?;
    let output = cmd
        .args(["auth", "status", "--json"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .await
        .map_err(|e| match e.kind() {
            std::io::ErrorKind::NotFound => LoginError::ClaudeNotFound,
            _ => {
                LoginError::Other(anyhow::Error::new(e).context("run `claude auth status --json`"))
            }
        })?;
    let text = String::from_utf8_lossy(&output.stdout);
    Ok(parse_logged_in(&text))
}

fn parse_logged_in(stdout: &str) -> bool {
    let cleaned = crate::services::ansi::strip_ansi(stdout);
    // `claude auth status --json` can print a banner before the JSON, so scan
    // for the first line that parses as an object carrying `loggedIn`.
    for line in cleaned.lines() {
        if let Ok(Value::Object(map)) = serde_json::from_str::<Value>(line.trim())
            && let Some(Value::Bool(logged_in)) = map.get("loggedIn")
        {
            return *logged_in;
        }
    }
    if let Ok(Value::Object(map)) = serde_json::from_str::<Value>(cleaned.trim())
        && let Some(Value::Bool(logged_in)) = map.get("loggedIn")
    {
        return *logged_in;
    }
    false
}

/// Auth vars a user's own `~/.claude/settings.json` `env` block sets.
///
/// That block takes precedence over the process environment, and aivo cannot
/// pin an *absence* the way it pins the values it sets — so a stale
/// `ANTHROPIC_API_KEY` there silently wins over the slot credential and the
/// session runs on the wrong auth. aivo never edits the file (anti-goal), so the
/// only honest response is to name it.
pub fn settings_shadowing_vars(settings_json: &str) -> Vec<String> {
    let Ok(Value::Object(root)) = serde_json::from_str::<Value>(settings_json) else {
        return Vec::new();
    };
    let Some(Value::Object(block)) = root.get("env") else {
        return Vec::new();
    };
    SHADOWING_ENV_VARS
        .iter()
        .filter(|name| {
            // CLAUDE_CONFIG_DIR does not shadow the credential store, only the
            // rest of the config; the three ANTHROPIC_* vars do.
            **name != "CLAUDE_CONFIG_DIR"
                && **name != "CLAUDE_CODE_OAUTH_TOKEN"
                && block.contains_key(**name)
        })
        .map(|name| (*name).to_string())
        .collect()
}

/// Reads the user's `~/.claude/settings.json` and warns about any auth var its
/// `env` block sets. Read-only: the file is never modified.
pub async fn warn_if_settings_shadow_the_slot() {
    let Some(home) = crate::services::system_env::home_dir() else {
        return;
    };
    let path = home.join(".claude").join("settings.json");
    let Ok(text) = tokio::fs::read_to_string(&path).await else {
        return;
    };
    let shadowing = settings_shadowing_vars(&text);
    if shadowing.is_empty() {
        return;
    }
    eprintln!(
        "{} {} sets {} in its `env` block, which overrides the Claude login credential aivo \
         injects. Remove {} there if this session authenticates as the wrong account.",
        crate::style::yellow("aivo:"),
        path.display(),
        shadowing.join(", "),
        if shadowing.len() == 1 { "it" } else { "them" },
    );
}

/// Reads a slot's `claudeAiOauth` object.
pub async fn read_slot_oauth(slot: &Slot) -> Result<Option<Map<String, Value>>> {
    let Some(blob) = slot.read().await? else {
        return Ok(None);
    };
    match blob.get(OAUTH_FIELD) {
        Some(Value::Object(oauth)) if !oauth.is_empty() => Ok(Some(oauth.clone())),
        _ => Ok(None),
    }
}

/// The bearer to send for `key`, which for a login key lives in the slot while
/// the slot holds it — Claude Code refreshes there and aivo's stored copy goes
/// stale. A token that is already expired is an error, never a request: stage
/// (b) adds aivo-side refresh for inactive accounts.
pub async fn bearer_for_key(
    config_dir: &Path,
    key: &crate::services::session_store::ApiKey,
) -> Result<Zeroizing<String>> {
    if key.is_claude_oauth() {
        return Ok(Zeroizing::new(
            crate::services::claude_oauth::ClaudeOAuthCredential::from_json(key.key.as_str())?
                .token,
        ));
    }
    bearer_from_slot(&Slot::for_key(config_dir, &key.id)?, key).await
}

async fn bearer_from_slot(
    slot: &Slot,
    key: &crate::services::session_store::ApiKey,
) -> Result<Zeroizing<String>> {
    let mut cred = ClaudeLoginCredential::from_json(key.key.as_str())?;
    if slot
        .read_marker()
        .await
        .is_some_and(|marker| marker.key_id == key.id)
        && let Some(oauth) = read_slot_oauth(slot).await?
    {
        cred.oauth = oauth;
    }
    if let Some(expires_at) = cred.expires_at()
        && expires_at <= Utc::now().timestamp_millis()
    {
        bail!(
            "Claude login key '{}' has an expired access token — run `aivo claude` with it once to refresh",
            key.display_name()
        );
    }
    cred.access_token()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn oauth(token: &str) -> Map<String, Value> {
        let mut map = Map::new();
        map.insert("accessToken".into(), Value::String(token.into()));
        map.insert("refreshToken".into(), Value::String("refresh".into()));
        map.insert(
            "expiresAt".into(),
            Value::from(Utc::now().timestamp_millis() + 3_600_000),
        );
        map
    }

    fn credential() -> ClaudeLoginCredential {
        ClaudeLoginCredential::new(
            oauth("access"),
            Profile {
                account_uuid: "acct-1".into(),
                email: Some("dev@example.com".into()),
                organization_uuid: Some("org-1".into()),
            },
        )
    }

    #[test]
    fn sentinel_value_is_stable() {
        assert_eq!(CLAUDE_LOGIN_SENTINEL, "claude-login");
    }

    #[test]
    fn json_roundtrip_preserves_unknown_oauth_fields() {
        let mut cred = credential();
        cred.oauth.insert("futureField".into(), Value::from(1));
        cred.oauth.insert(
            "scopes".into(),
            Value::from(vec!["user:inference", "user:sessions:claude_code"]),
        );
        let back = ClaudeLoginCredential::from_json(&cred.to_json().unwrap()).unwrap();
        assert_eq!(back, cred);
        assert_eq!(back.oauth["futureField"], 1);
    }

    #[test]
    fn debug_never_prints_tokens() {
        let rendered = format!("{:?}", credential());
        assert!(!rendered.contains("access"), "{rendered}");
        assert!(!rendered.contains("refresh"), "{rendered}");
        assert!(rendered.contains("dev@example.com"), "{rendered}");
    }

    #[test]
    fn same_account_compares_account_and_org() {
        let a = credential();
        let mut b = credential();
        assert!(a.same_account_as(&b));
        b.organization_uuid = Some("org-2".into());
        assert!(!a.same_account_as(&b));
        b.organization_uuid = a.organization_uuid.clone();
        b.account_uuid = "acct-2".into();
        assert!(!a.same_account_as(&b));
    }

    #[test]
    fn matches_profile_binds_the_credential_to_one_account() {
        let cred = credential();
        assert!(cred.matches_profile(&Profile {
            account_uuid: "acct-1".into(),
            email: Some("dev@example.com".into()),
            organization_uuid: Some("org-1".into()),
        }));
        // A different account is never this key's, however the org compares.
        assert!(!cred.matches_profile(&Profile {
            account_uuid: "acct-2".into(),
            email: None,
            organization_uuid: Some("org-1".into()),
        }));
        // Same person, different organization: a different subscription.
        assert!(!cred.matches_profile(&Profile {
            account_uuid: "acct-1".into(),
            email: None,
            organization_uuid: Some("org-2".into()),
        }));
        // The endpoint may omit the org; that alone is not a mismatch.
        assert!(cred.matches_profile(&Profile {
            account_uuid: "acct-1".into(),
            email: None,
            organization_uuid: None,
        }));
    }

    #[test]
    fn suggested_key_name_uses_the_email_local_part() {
        assert_eq!(credential().suggested_key_name(), "dev");
        let mut no_email = credential();
        no_email.email = None;
        assert_eq!(no_email.suggested_key_name(), "claude");
    }

    #[test]
    fn access_token_errors_when_absent() {
        let mut cred = credential();
        cred.oauth.remove("accessToken");
        assert!(cred.access_token().is_err());
    }

    #[test]
    fn profile_requires_a_non_empty_account_uuid() {
        let ok = parse_profile(r#"{"account":{"uuid":"acct-1"}}"#).unwrap();
        assert_eq!(ok.account_uuid, "acct-1");
        assert!(ok.email.is_none());
        assert!(ok.organization_uuid.is_none());

        for bad in [
            r#"{"account":{}}"#,
            r#"{"account":{"uuid":"  "}}"#,
            r#"{"organization":{"uuid":"org-1"}}"#,
            "not json",
        ] {
            assert!(
                matches!(parse_profile(bad), Err(LoginError::ProfileShape)),
                "accepted {bad}"
            );
        }
    }

    #[test]
    fn profile_takes_email_and_org_when_present() {
        let p = parse_profile(
            r#"{"account":{"uuid":"acct-1","email":"dev@example.com"},"organization":{"uuid":"org-1"}}"#,
        )
        .unwrap();
        assert_eq!(p.email.as_deref(), Some("dev@example.com"));
        assert_eq!(p.organization_uuid.as_deref(), Some("org-1"));
    }

    #[test]
    fn logged_in_is_read_from_json_with_or_without_a_banner() {
        assert!(parse_logged_in(r#"{"loggedIn":true}"#));
        assert!(parse_logged_in(
            "Checking…\n\x1b[32m{\"loggedIn\": true, \"email\": \"x@example.com\"}\x1b[0m\n"
        ));
        assert!(!parse_logged_in(r#"{"loggedIn":false}"#));
        assert!(!parse_logged_in(""));
        assert!(!parse_logged_in("Not logged in"));
    }

    #[test]
    fn settings_env_block_shadowing_is_reported() {
        let shadowed = settings_shadowing_vars(
            r#"{"env":{"ANTHROPIC_API_KEY":"sk-old","BASH_DEFAULT_TIMEOUT_MS":"1"}}"#,
        );
        assert_eq!(shadowed, vec!["ANTHROPIC_API_KEY".to_string()]);

        let both = settings_shadowing_vars(
            r#"{"env":{"ANTHROPIC_BASE_URL":"http://x","ANTHROPIC_AUTH_TOKEN":"t"}}"#,
        );
        assert_eq!(both.len(), 2, "{both:?}");

        // CLAUDE_CONFIG_DIR moves the rest of the config, not the credential
        // store, so it is not a shadow of the slot.
        assert!(settings_shadowing_vars(r#"{"env":{"CLAUDE_CONFIG_DIR":"/tmp/x"}}"#).is_empty());
        // Nothing to report for an absent block, an empty one, or junk.
        assert!(settings_shadowing_vars("{}").is_empty());
        assert!(settings_shadowing_vars(r#"{"env":{}}"#).is_empty());
        assert!(settings_shadowing_vars("not json").is_empty());
    }

    #[test]
    fn shadowing_env_vars_cover_every_auth_override() {
        for name in [
            "CLAUDE_CODE_OAUTH_TOKEN",
            "ANTHROPIC_API_KEY",
            "ANTHROPIC_AUTH_TOKEN",
            "ANTHROPIC_BASE_URL",
            "CLAUDE_CONFIG_DIR",
        ] {
            assert!(SHADOWING_ENV_VARS.contains(&name), "{name} missing");
        }
    }

    fn login_key(cred: &ClaudeLoginCredential) -> crate::services::session_store::ApiKey {
        crate::services::session_store::ApiKey::new_with_protocol(
            "key-1".to_string(),
            "sub-a".to_string(),
            CLAUDE_LOGIN_SENTINEL.to_string(),
            None,
            cred.to_json().unwrap().to_string(),
        )
    }

    async fn seed_slot(slot: &Slot, key_id: &str, oauth: Map<String, Value>) {
        slot.modify(key_id, |blob, _| {
            blob.insert(OAUTH_FIELD.into(), Value::Object(oauth));
            true
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn bearer_prefers_the_slot_when_its_marker_holds_this_key() {
        let tmp = tempfile::tempdir().unwrap();
        let slot = Slot::file_backed(&tmp.path().join("slot"));
        let cred = credential();
        seed_slot(&slot, "key-1", oauth("refreshed-by-cc")).await;
        let token = bearer_from_slot(&slot, &login_key(&cred)).await.unwrap();
        assert_eq!(*token, "refreshed-by-cc");
    }

    #[tokio::test]
    async fn bearer_falls_back_to_the_store_when_the_slot_holds_another_key() {
        let tmp = tempfile::tempdir().unwrap();
        let slot = Slot::file_backed(&tmp.path().join("slot"));
        let cred = credential();
        seed_slot(&slot, "other-key", oauth("someone-elses")).await;
        let token = bearer_from_slot(&slot, &login_key(&cred)).await.unwrap();
        assert_eq!(*token, "access");
    }

    #[tokio::test]
    async fn bearer_refuses_an_expired_token() {
        let tmp = tempfile::tempdir().unwrap();
        let slot = Slot::file_backed(&tmp.path().join("slot"));
        let mut expired = oauth("stale");
        expired.insert(
            "expiresAt".into(),
            Value::from(Utc::now().timestamp_millis() - 1_000),
        );
        seed_slot(&slot, "key-1", expired).await;
        let err = bearer_from_slot(&slot, &login_key(&credential()))
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("expired"), "{err}");
    }

    /// Accepts connections and never answers, so a request hangs until cancelled.
    #[cfg(all(unix, not(target_os = "macos")))]
    fn spawn_silent_endpoint() -> (
        u16,
        std::sync::Arc<std::sync::Mutex<Vec<std::net::TcpStream>>>,
    ) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        // Held open, or dropping them would close the connection and unblock.
        let held = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let keep = held.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                keep.lock().unwrap().push(stream);
            }
        });
        (port, held)
    }

    // The regression: the guard used to cover only the child process, so after
    // `claude auth login` returned, SIGINT was already ignored process-wide and
    // an interrupt during the profile fetch could not unwind — leaving the
    // throwaway slot, with a live credential in it, on disk.
    // Not on macOS: TempSlot uses the real login keychain there, which no $HOME
    // sandbox can isolate.
    #[cfg(all(unix, not(target_os = "macos")))]
    #[tokio::test]
    async fn interrupt_during_the_profile_fetch_still_removes_the_temp_slot() {
        use crate::services::claude_slot::Slot;

        let cfg = tempfile::tempdir().unwrap();
        let temp = Slot::temp(cfg.path()).unwrap();
        let slot_dir = temp.slot().dir().to_path_buf();
        // Stand in for what `claude auth login` leaves behind.
        temp.slot()
            .modify("temp", |blob, _| {
                blob.insert(
                    OAUTH_FIELD.to_string(),
                    serde_json::json!({"accessToken": "live-token"}),
                );
                true
            })
            .await
            .unwrap();
        assert!(slot_dir.join(".credentials.json").exists());

        let (port, _held) = spawn_silent_endpoint();
        let upstream = format!("http://127.0.0.1:{port}");

        let flow = with_interrupt_guard(async {
            // Hangs: the stub accepts and never answers.
            fetch_profile(&upstream, "at").await.map(|_| ())
        });

        // Raise SIGINT once the fetch is in flight. Registering the stream
        // replaces the default disposition, so this cannot kill the test process.
        let raiser = tokio::spawn(async {
            tokio::time::sleep(std::time::Duration::from_millis(250)).await;
            // SAFETY: raise takes a plain signal number.
            unsafe { libc::raise(libc::SIGINT) };
        });

        let outcome = flow.await;
        let _ = raiser.await;

        assert!(
            matches!(outcome, Err(LoginError::Interrupted)),
            "expected Interrupted, got {outcome:?}"
        );
        // The error returned, so Drop runs and the credential goes with it.
        drop(temp);
        assert!(
            !slot_dir.exists(),
            "the throwaway slot survived an interrupt: {}",
            slot_dir.display()
        );
    }

    #[test]
    fn login_errors_map_to_the_documented_exit_codes() {
        use crate::errors::ExitCode;
        assert_eq!(LoginError::ClaudeNotFound.exit_code(), ExitCode::UserError);
        assert_eq!(LoginError::SlotEmpty.exit_code(), ExitCode::AuthError);
        assert_eq!(
            LoginError::Profile { status: 401 }.exit_code(),
            ExitCode::AuthError
        );
        assert_eq!(
            LoginError::Network(anyhow::anyhow!("dns")).exit_code(),
            ExitCode::NetworkError
        );
    }
}
