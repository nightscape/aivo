//! `aivo claude --proxy`: Claude Code keeps `api.anthropic.com` as its API host (so Remote
//! Control stays enabled) and reaches it through the in-process `ForwardProxy`, which answers
//! `/v1/messages*` from the inference target the injector produced.
//!
//! `plan_child_env` is the pure core: which child variables change, and the script that gives
//! Bash-tool commands the user's original proxy variables back.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result};
use tokio::process::Command;
use url::Url;
use zeroize::Zeroizing;

use crate::errors::{CLIError, ErrorCategory};
use crate::services::forward_proxy::{ANTHROPIC_ORIGIN, ForwardProxy, ForwardProxyConfig};
use crate::services::session_store::ApiKey;

/// Variables the proxy setup replaces; Bash-tool commands get the user's values back.
pub(crate) const RESTORED_VARS: [&str; 5] = [
    "HTTPS_PROXY",
    "https_proxy",
    "NO_PROXY",
    "no_proxy",
    "NODE_EXTRA_CA_CERTS",
];
const REFUSED_PROXY_VARS: [&str; 4] = ["HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"];
/// The inference endpoint and credentials, plus the switch that turns Remote Control off.
const REMOVED_VARS: [&str; 5] = [
    "ANTHROPIC_BASE_URL",
    "ANTHROPIC_AUTH_TOKEN",
    "ANTHROPIC_API_KEY",
    "CLAUDE_CODE_OAUTH_TOKEN",
    "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC",
];
const USER_ENV_FILE_VAR: &str = "CLAUDE_ENV_FILE";
const CONFIG_DIR_VAR: &str = "CLAUDE_CONFIG_DIR";
const PROXY_PLACEHOLDER_URL: &str = "http://aivo:<redacted>@127.0.0.1:<port>";
const SELF_CHECK_TIMEOUT: Duration = Duration::from_secs(30);
const NOT_CLAUDE_AI: &str =
    "--proxy needs a claude.ai subscription login (Remote Control requires one).";
const LOGIN_HINT: &str = "Run `claude auth login --claudeai`, then retry.";

/// Whose claude.ai login Remote Control runs on; inference always comes from the launch key.
#[derive(Debug, Clone)]
pub enum ControlPlane {
    /// Claude Code's own login (`--proxy`).
    OwnLogin,
    /// A Claude login key's credential slot (`--proxy=<key>`).
    LoginKey(Box<ApiKey>),
}

impl ControlPlane {
    pub(crate) fn login_key(key: ApiKey) -> Result<Self> {
        if !key.is_claude_login() {
            return Err(user_error(
                format!(
                    "--proxy=<key> needs a Claude login key, and '{}' is not one.",
                    key.display_name()
                ),
                "Add one with `aivo keys add <name> --login`, then pass its name to --proxy=.",
            ));
        }
        Ok(Self::LoginKey(Box::new(key)))
    }

    /// How to fix a failed self-check: the login lives in a different store per variant.
    pub(crate) fn login_hint(&self) -> String {
        match self {
            Self::OwnLogin => LOGIN_HINT.to_owned(),
            Self::LoginKey(key) => format!(
                "Log the Claude login key in again with `aivo keys reauth {}`, then retry.",
                key.display_name()
            ),
        }
    }
}

/// The inference target the proxy serves; `resolve_launch_context` runs it on the injector's
/// output plus `--env`, before the launch writes anything.
pub(crate) fn inference_endpoint(launch_env: &HashMap<String, String>) -> Result<(String, String)> {
    let get = |var: &str| {
        launch_env.get(var).cloned().ok_or_else(|| {
            user_error(
                format!("--proxy needs an inference key with an API endpoint, but the launch key sets no {var}."),
                "Pass an inference key with -k <key>. Claude OAuth and Claude login keys talk to Anthropic directly; a login key goes in --proxy=<key>.",
            )
        })
    };
    Ok((get("ANTHROPIC_BASE_URL")?, get("ANTHROPIC_AUTH_TOKEN")?))
}

/// Variable changes for the Claude child. Everything in `set` is also pinned through `--settings`,
/// which outranks the user's settings.json `env`.
/// Names in `unset` never match a name in `set`, even
/// ignoring ASCII case: Windows variable names are case-insensitive, and removing after setting
/// would delete the value just set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ChildEnvPlan {
    pub(crate) set: Vec<(&'static str, String)>,
    pub(crate) unset: Vec<&'static str>,
    pub(crate) restore_script: String,
}

impl ChildEnvPlan {
    /// Leaves no inference endpoint or credential in the child's launch variables.
    /// `aivo_env` is the set of variables aivo owns (the `--settings` pin's key set).
    pub(crate) fn apply(
        &self,
        child_env: &mut HashMap<String, String>,
        child_unset: &mut Vec<String>,
        aivo_env: &mut HashMap<String, String>,
    ) {
        for var in REMOVED_VARS {
            child_env.remove(var);
        }
        for (var, value) in &self.set {
            child_env.insert((*var).to_owned(), value.clone());
            aivo_env.insert((*var).to_owned(), value.clone());
        }
        child_unset.extend(self.unset.iter().map(|v| (*v).to_owned()));
    }
}

fn user_error(message: impl Into<String>, hint: impl Into<String>) -> anyhow::Error {
    CLIError::new(
        message,
        ErrorCategory::User,
        None::<String>,
        Some(hint.into()),
    )
    .into()
}

/// POSIX single-quoting: safe for any value, including quotes and newlines.
fn sh_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', r"'\''"))
}

/// `user` holds the values the child would have seen without the proxy.
pub(crate) fn plan_child_env(
    user: &HashMap<String, String>,
    proxy_url: &str,
    ca_bundle_file: &str,
    restore_file: &str,
) -> ChildEnvPlan {
    let mut script = String::new();
    if let Some(user_file) = user.get(USER_ENV_FILE_VAR) {
        script.push_str(&format!(". {}\n", sh_quote(user_file)));
    }
    for var in RESTORED_VARS {
        match user.get(var) {
            Some(value) => script.push_str(&format!("export {var}={}\n", sh_quote(value))),
            None => script.push_str(&format!("unset {var}\n")),
        }
    }
    let no_proxy = "localhost,127.0.0.1,::1".to_owned();
    let set = vec![
        ("HTTPS_PROXY", proxy_url.to_owned()),
        ("https_proxy", proxy_url.to_owned()),
        ("NO_PROXY", no_proxy.clone()),
        ("no_proxy", no_proxy),
        ("NODE_EXTRA_CA_CERTS", ca_bundle_file.to_owned()),
        (USER_ENV_FILE_VAR, restore_file.to_owned()),
    ];
    let unset = REMOVED_VARS.to_vec();
    ChildEnvPlan {
        set,
        unset,
        restore_script: script,
    }
}

/// An upstream proxy would need chaining, which is not supported.
pub(crate) fn refuse_existing_proxy(user: &HashMap<String, String>) -> Result<()> {
    for var in REFUSED_PROXY_VARS {
        if user.get(var).is_some_and(|v| !v.is_empty()) {
            return Err(user_error(
                format!(
                    "--proxy cannot be combined with {var}: aivo does not chain upstream proxies."
                ),
                format!("Unset {var} for this launch."),
            ));
        }
    }
    Ok(())
}

pub(crate) fn ca_bundle(ca_pem: &str, user_bundle: Option<&str>) -> Result<String> {
    let mut bundle = ca_pem.to_owned();
    if let Some(path) = user_bundle {
        let user_pems = std::fs::read_to_string(path)
            .with_context(|| format!("read NODE_EXTRA_CA_CERTS file {path}"))?;
        bundle.push('\n');
        bundle.push_str(&user_pems);
    }
    Ok(bundle)
}

/// The parts of the host `--proxy` reads; injected so tests need no real process environment.
pub(crate) struct Host {
    vars: HashMap<String, String>,
    home: Option<PathBuf>,
    cwd: PathBuf,
}

const USER_VARS: [&str; 9] = [
    "HTTPS_PROXY",
    "https_proxy",
    "NO_PROXY",
    "no_proxy",
    "NODE_EXTRA_CA_CERTS",
    "ALL_PROXY",
    "all_proxy",
    USER_ENV_FILE_VAR,
    CONFIG_DIR_VAR,
];

impl Host {
    pub(crate) fn current() -> Result<Self> {
        let vars = USER_VARS
            .iter()
            .filter_map(|&var| {
                std::env::var_os(var).map(|v| {
                    v.into_string()
                        .map(|v| (var.to_owned(), v))
                        .map_err(|v| anyhow::anyhow!("{var} is not valid UTF-8: {v:?}"))
                })
            })
            .collect::<Result<_>>()?;
        Ok(Self {
            vars,
            home: crate::services::system_env::home_dir(),
            cwd: std::env::current_dir().context("current directory")?,
        })
    }
}

/// What `--proxy` takes from the launch: the child's pre-proxy variables and the inference target.
struct Preflight {
    user: HashMap<String, String>,
    base_url: String,
    token: String,
}

/// Every refusal, shared by the launch and `--dry-run`. The launch variables win over the host's.
/// `child_unset` names variables the child will not inherit, so they count as absent.
fn preflight(
    child_env: &HashMap<String, String>,
    child_unset: &[String],
    args: &[String],
    host: &Host,
) -> Result<Preflight> {
    if crate::services::launch_args::user_passed_settings(args) {
        return Err(user_error(
            "--proxy cannot be combined with --settings: aivo pins the proxy variables through its own --settings file, and a user file would replace it.",
            "Launch without --settings, or without --proxy.",
        ));
    }
    let mut user = host.vars.clone();
    user.extend(
        child_env
            .iter()
            .filter(|(k, _)| USER_VARS.contains(&k.as_str()))
            .map(|(k, v)| (k.clone(), v.clone())),
    );
    user.retain(|k, _| !child_unset.contains(k));
    refuse_existing_proxy(&user)?;
    let config_dir = match user.get(CONFIG_DIR_VAR) {
        Some(dir) => Some(PathBuf::from(dir)),
        None => host.home.as_ref().map(|h| h.join(".claude")),
    };
    refuse_settings_env(config_dir.as_deref(), &host.cwd)?;

    let (base_url, token) = inference_endpoint(child_env)?;
    Ok(Preflight {
        user,
        base_url,
        token,
    })
}

/// Claude Code applies a settings `env` block over the process environment, and a block cannot
/// unset a variable, so these keys would defeat the proxy. Managed settings are not read.
fn refuse_settings_env(config_dir: Option<&Path>, cwd: &Path) -> Result<()> {
    let files = config_dir
        .map(|d| d.join("settings.json"))
        .into_iter()
        .chain([
            cwd.join(".claude").join("settings.json"),
            cwd.join(".claude").join("settings.local.json"),
        ]);
    for file in files {
        let text = match std::fs::read_to_string(&file) {
            Ok(text) => text,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e).with_context(|| format!("read {}", file.display())),
        };
        let settings: serde_json::Value =
            serde_json::from_str(&text).with_context(|| format!("parse {}", file.display()))?;
        let Some(vars) = settings.get("env").and_then(|e| e.as_object()) else {
            continue;
        };
        if let Some(key) = vars.keys().find(|k| {
            REMOVED_VARS
                .iter()
                .chain(&REFUSED_PROXY_VARS)
                .any(|f| f.eq_ignore_ascii_case(k))
        }) {
            return Err(user_error(
                format!(
                    "--proxy cannot run: {} sets {key} in its env block, which Claude Code applies over aivo's environment.",
                    file.display()
                ),
                format!("Remove {key} from that file, or launch without --proxy."),
            ));
        }
    }
    Ok(())
}

/// The running proxy plus the temp files the child reads; dropping removes them.
pub(crate) struct RcSession {
    _proxy: ForwardProxy,
    _dir: tempfile::TempDir,
}

impl RcSession {
    /// Takes the injector's inference endpoint out of `child_env` and points the child at the proxy.
    pub(crate) async fn start(
        child_env: &mut HashMap<String, String>,
        child_unset: &mut Vec<String>,
        aivo_env: &mut HashMap<String, String>,
        args: &[String],
        host: &Host,
    ) -> Result<Self> {
        let Preflight {
            user,
            base_url,
            token,
        } = preflight(child_env, child_unset, args, host)?;

        let proxy = ForwardProxy::start(ForwardProxyConfig {
            inference_base_url: Url::parse(&base_url)
                .with_context(|| format!("inference base URL {base_url:?}"))?,
            inference_token: Zeroizing::new(token),
            anthropic_origin: Url::parse(ANTHROPIC_ORIGIN).expect("constant URL"),
        })
        .await?;

        let dir = tempfile::Builder::new()
            .prefix("aivo-rc-")
            .tempdir()
            .context("create rc temp dir")?;
        let ca_file = dir.path().join("ca.pem");
        let restore_file = dir.path().join("restore-env.sh");
        let plan = plan_child_env(
            &user,
            &proxy.proxy_url(),
            path_str(&ca_file),
            path_str(&restore_file),
        );
        write_private(
            &ca_file,
            ca_bundle(
                proxy.ca_cert_pem(),
                user.get("NODE_EXTRA_CA_CERTS").map(String::as_str),
            )?,
        )
        .await?;
        write_private(&restore_file, plan.restore_script.clone()).await?;

        plan.apply(child_env, child_unset, aivo_env);
        Ok(Self {
            _proxy: proxy,
            _dir: dir,
        })
    }
}

fn path_str(path: &Path) -> &str {
    path.to_str().expect("temp path is UTF-8")
}

async fn write_private(path: &Path, content: String) -> Result<()> {
    crate::services::atomic_write::atomic_write_secure(path, content.into_bytes())
        .await
        .with_context(|| format!("write {}", path.display()))
}

/// `--dry-run` twin of `RcSession::start`: same refusals, no side effects, secrets redacted.
pub(crate) fn preview(
    child_env: &mut HashMap<String, String>,
    child_unset: &mut Vec<String>,
    args: &[String],
    host: &Host,
) -> Result<()> {
    let Preflight { user, .. } = preflight(child_env, child_unset, args, host)?;
    let plan = plan_child_env(
        &user,
        PROXY_PLACEHOLDER_URL,
        "<temp:aivo-rc-ca.pem>",
        "<temp:aivo-rc-restore-env.sh>",
    );
    plan.apply(child_env, child_unset, &mut HashMap::new());
    Ok(())
}

/// `claude auth status --json` must report the claude.ai login.
pub(crate) fn check_auth_status(stdout: &str, hint: &str) -> Result<()> {
    let status: serde_json::Value = serde_json::from_str(stdout).map_err(|e| {
        user_error(
            format!("{NOT_CLAUDE_AI} Could not read `claude auth status --json`: {e}."),
            hint,
        )
    })?;
    match status.get("authMethod").and_then(|m| m.as_str()) {
        Some("claude.ai") => Ok(()),
        other => Err(user_error(
            format!(
                "{NOT_CLAUDE_AI} Current auth method: {}.",
                other.unwrap_or("none")
            ),
            hint,
        )),
    }
}

/// Runs the prepared `claude auth status --json`; the command carries the child's variables.
pub(crate) async fn self_check(mut command: Command, hint: &str) -> Result<()> {
    command
        .stdin(std::process::Stdio::null())
        .kill_on_drop(true);
    let output = tokio::time::timeout(SELF_CHECK_TIMEOUT, command.output())
        .await
        .map_err(|_| {
            user_error(
                "`claude auth status --json` timed out.",
                "Run `claude auth status` to see what blocks it.",
            )
        })?
        .context("run claude auth status")?;
    check_auth_status(&String::from_utf8_lossy(&output.stdout), hint)
}

#[cfg(test)]
mod tests;
