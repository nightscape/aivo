//! Properties of the child-variable plan (run through a real `sh`), the launch refusals, the
//! claude.ai self-check, and the session's files. Hosts are injected; no test reads the real environment.

use std::collections::HashMap;

use proptest::prelude::*;

use super::*;
use crate::errors::exit_code_for_error;
use crate::services::forward_proxy::tests::run;

const PINNED_VARS: [&str; 6] = [
    "HTTPS_PROXY",
    "https_proxy",
    "NO_PROXY",
    "no_proxy",
    "NODE_EXTRA_CA_CERTS",
    "CLAUDE_ENV_FILE",
];
const SLOT_VAR: &str = "CLAUDE_SECURESTORAGE_CONFIG_DIR";
const PROXY_URL: &str = "http://aivo:pw@127.0.0.1:9";
const USER_FILE_BODY: &str = "export HTTPS_PROXY=from-user-file\nexport AIVO_MARK=first\n";

fn value() -> impl Strategy<Value = String> {
    "[ -~\n]{0,24}"
}

fn optional_vars(names: &'static [&'static str]) -> impl Strategy<Value = HashMap<String, String>> {
    prop::collection::vec(prop::option::of(value()), names.len()).prop_map(move |vals| {
        names
            .iter()
            .zip(vals)
            .filter_map(|(k, v)| v.map(|v| ((*k).to_owned(), v)))
            .collect()
    })
}

fn user_vars() -> impl Strategy<Value = HashMap<String, String>> {
    optional_vars(&RESTORED_VARS)
}

fn inference_vars() -> impl Strategy<Value = HashMap<String, String>> {
    optional_vars(&REMOVED_VARS)
}

/// Runs the restore script the way Claude Code does (sourcing `CLAUDE_ENV_FILE`) in a clean `sh`
/// and reports each variable as `Some(value)` or `None`.
#[cfg(unix)]
fn sourced_values(
    child: &HashMap<String, String>,
    names: &[&str],
) -> HashMap<String, Option<String>> {
    let mut probe = String::from(". \"$CLAUDE_ENV_FILE\"\n");
    for name in names {
        probe.push_str(&format!(
            "printf '{name}\\037%s\\037%s\\036' \"${{{name}+set}}\" \"${{{name}}}\"\n"
        ));
    }
    let out = std::process::Command::new("/bin/sh")
        .arg("-c")
        .arg(probe)
        .env_clear()
        .envs(child)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout)
        .unwrap()
        .split('\u{1e}')
        .filter(|r| !r.is_empty())
        .map(|record| {
            let mut f = record.split('\u{1f}');
            let (name, set, v) = (f.next().unwrap(), f.next().unwrap(), f.next().unwrap());
            ((name).to_owned(), (set == "set").then(|| v.to_owned()))
        })
        .collect()
}

#[cfg(unix)]
#[test]
fn child_sees_the_proxy_and_bash_commands_get_the_users_values_back() {
    let dir = tempfile::tempdir().unwrap();
    let user_file = dir.path().join("user-env.sh");
    std::fs::write(&user_file, USER_FILE_BODY).unwrap();
    let restore = dir.path().join("restore.sh");
    let (user_file, restore) = (
        path_str(&user_file).to_owned(),
        path_str(&restore).to_owned(),
    );

    let fixed = vec![
        (HashMap::new(), false, HashMap::new(), false),
        (
            RESTORED_VARS
                .iter()
                .map(|v| ((*v).to_owned(), "a'b \"c\" $(x) `y` \\ \n z".to_owned()))
                .collect(),
            true,
            REMOVED_VARS
                .iter()
                .map(|v| ((*v).to_owned(), "leak".to_owned()))
                .collect(),
            true,
        ),
    ];
    run(
        (user_vars(), any::<bool>(), inference_vars(), any::<bool>()),
        fixed,
        |(mut shell, with_user_file, inherited_inference, with_login_slot)| {
            if with_user_file {
                shell.insert(USER_ENV_FILE_VAR.to_owned(), user_file.clone());
            }
            let plan = plan_child_env(&shell, PROXY_URL, "/ca.pem", &restore);
            std::fs::write(&restore, &plan.restore_script).unwrap();

            let mut launch: HashMap<String, String> = [
                ("ANTHROPIC_BASE_URL", "http://127.0.0.1:1"),
                ("ANTHROPIC_AUTH_TOKEN", "tok"),
                ("ANTHROPIC_API_KEY", ""),
                ("ANTHROPIC_MODEL", "m"),
            ]
            .map(|(k, v)| (k.to_owned(), v.to_owned()))
            .into();
            let mut unset = Vec::new();
            // What `prepare_claude_login_slot` leaves for `--proxy=<login key>`.
            if with_login_slot {
                launch.insert(SLOT_VAR.to_owned(), "/slot".to_owned());
                unset.extend(
                    crate::services::claude_login::SHADOWING_ENV_VARS
                        .iter()
                        .map(|v| (*v).to_owned()),
                );
            }
            plan.apply(&mut launch, &mut unset, &mut HashMap::new());

            let mut child: HashMap<String, String> = shell
                .clone()
                .into_iter()
                .chain(inherited_inference)
                .chain([(CONFIG_DIR_VAR.to_owned(), "/user-claude".to_owned())])
                .collect();
            child.extend(launch);
            for name in &unset {
                child.remove(name);
            }

            for var in REMOVED_VARS {
                prop_assert!(!child.contains_key(var), "{var} reaches the child");
            }
            prop_assert_eq!(child.get("ANTHROPIC_MODEL").map(String::as_str), Some("m"));
            prop_assert_eq!(
                child.get(SLOT_VAR).map(String::as_str),
                with_login_slot.then_some("/slot")
            );
            prop_assert_eq!(child.contains_key(CONFIG_DIR_VAR), !with_login_slot);
            prop_assert_eq!(
                child.get("HTTPS_PROXY").map(String::as_str),
                Some(PROXY_URL)
            );
            prop_assert_eq!(child.get(USER_ENV_FILE_VAR), Some(&restore));
            prop_assert_eq!(
                child.get("https_proxy").map(String::as_str),
                Some(PROXY_URL)
            );
            prop_assert_eq!(child.get("no_proxy"), child.get("NO_PROXY"));

            let mut names: Vec<&str> = RESTORED_VARS.to_vec();
            names.push("AIVO_MARK");
            let seen = sourced_values(&child, &names);
            for var in RESTORED_VARS {
                prop_assert_eq!(&seen[var], &shell.get(var).cloned(), "{}", var);
            }
            let marker = with_user_file.then(|| "first".to_owned());
            prop_assert_eq!(&seen["AIVO_MARK"], &marker);
            Ok(())
        },
    );
}

#[test]
fn plan_never_unsets_a_name_it_sets_and_unsets_every_inference_variable() {
    run(
        (user_vars(), "[ -~]{0,16}"),
        vec![
            (HashMap::new(), String::new()),
            (
                RESTORED_VARS
                    .iter()
                    .map(|v| ((*v).to_owned(), "x".to_owned()))
                    .collect(),
                "p".to_owned(),
            ),
        ],
        |(user, ca)| {
            let plan = plan_child_env(&user, PROXY_URL, &ca, "/restore.sh");
            for (set, _) in &plan.set {
                prop_assert!(
                    !plan.unset.iter().any(|u| u.eq_ignore_ascii_case(set)),
                    "{set} is set and unset (Windows names are case-insensitive)"
                );
            }
            // Literal on purpose: with it set, Claude Code turns Remote Control off.
            for var in REMOVED_VARS
                .iter()
                .chain(&["CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC"])
            {
                prop_assert!(plan.unset.contains(var), "{var} not unset");
            }
            for var in PINNED_VARS {
                prop_assert!(
                    plan.set.iter().any(|(set, _)| *set == var),
                    "{var} is pinned but not set"
                );
            }
            let (mut env, mut unset, mut aivo_env) = (HashMap::new(), Vec::new(), HashMap::new());
            plan.apply(&mut env, &mut unset, &mut aivo_env);
            prop_assert!(REMOVED_VARS.iter().all(|v| !env.contains_key(*v)));
            for var in PINNED_VARS {
                prop_assert_eq!(
                    aivo_env.get(var),
                    env.get(var),
                    "{} reaches the pin keys",
                    var
                );
            }
            Ok(())
        },
    );
}

#[test]
fn existing_proxy_variables_are_refused_and_nothing_else_is() {
    let names: &'static [&'static str] = &[
        "HTTPS_PROXY",
        "https_proxy",
        "ALL_PROXY",
        "all_proxy",
        "HTTP_PROXY",
        "NO_PROXY",
    ];
    run(
        optional_vars(names),
        vec![
            HashMap::new(),
            HashMap::from([("HTTPS_PROXY".to_owned(), "http://p:1".to_owned())]),
            HashMap::from([("ALL_PROXY".to_owned(), "socks5://p:1".to_owned())]),
            HashMap::from([("HTTPS_PROXY".to_owned(), String::new())]),
        ],
        |vars| {
            let refused = REFUSED_PROXY_VARS
                .iter()
                .any(|v| vars.get(*v).is_some_and(|x| !x.is_empty()));
            match refuse_existing_proxy(&vars) {
                Ok(()) => prop_assert!(!refused),
                Err(e) => {
                    prop_assert!(refused);
                    prop_assert_eq!(exit_code_for_error(&e), crate::errors::ExitCode::UserError);
                }
            }
            Ok(())
        },
    );
}

#[test]
fn only_a_claude_ai_login_passes_the_self_check() {
    let method = prop_oneof![
        Just("claude.ai".to_owned()),
        Just("oauth_token".to_owned()),
        Just("api_key".to_owned()),
        Just("none".to_owned()),
        "[a-zA-Z._-]{0,12}",
    ];
    let status = prop_oneof![
        method.prop_map(|m| format!(
            r#"{{"loggedIn":true,"authMethod":{}}}"#,
            serde_json::json!(m)
        )),
        Just(r#"{"loggedIn":false}"#.to_owned()),
        Just(r#"{"authMethod":null}"#.to_owned()),
        Just(String::new()),
        "[ -~]{0,30}",
    ];
    run(
        status,
        vec![
            r#"{"loggedIn":true,"authMethod":"claude.ai","subscriptionType":"max"}"#.to_owned(),
            r#"{"authMethod":"claude.ai "}"#.to_owned(),
        ],
        |stdout| {
            let passes = serde_json::from_str::<serde_json::Value>(&stdout)
                .is_ok_and(|v| v["authMethod"] == "claude.ai");
            match check_auth_status(&stdout, LOGIN_HINT) {
                Ok(()) => prop_assert!(passes),
                Err(e) => {
                    prop_assert!(!passes);
                    prop_assert_eq!(exit_code_for_error(&e), crate::errors::ExitCode::UserError);
                    prop_assert!(
                        e.to_string().contains("claude auth login --claudeai"),
                        "{e}"
                    );
                }
            }
            Ok(())
        },
    );
}

#[test]
fn ca_bundle_appends_the_users_bundle_and_fails_on_an_unreadable_one() {
    let dir = tempfile::tempdir().unwrap();
    let user_file = dir.path().join("corp.pem");
    run(
        (value(), prop::option::of(value())),
        vec![
            ("CA".to_owned(), None),
            ("CA".to_owned(), Some("CORP\n".to_owned())),
        ],
        |(ca, user)| {
            if let Some(user) = &user {
                std::fs::write(&user_file, user).unwrap();
            }
            let bundle = ca_bundle(&ca, user.as_ref().map(|_| path_str(&user_file))).unwrap();
            prop_assert!(bundle.starts_with(&ca));
            if let Some(user) = &user {
                prop_assert!(bundle.ends_with(user.as_str()));
            } else {
                prop_assert_eq!(&bundle, &ca);
            }
            Ok(())
        },
    );
    assert!(ca_bundle("CA", Some(path_str(&dir.path().join("missing.pem")))).is_err());
}

#[cfg(unix)]
fn fake_claude(dir: &Path) -> String {
    use std::os::unix::fs::PermissionsExt;
    let script = dir.join("claude");
    std::fs::write(
        &script,
        "#!/bin/sh\n\
         [ \"$1 $2 $3\" = 'auth status --json' ] || exit 9\n\
         [ -z \"${ANTHROPIC_API_KEY+x}\" ] || exit 8\n\
         printf '{\"authMethod\":\"%s\"}' \"$FAKE_METHOD\"\n",
    )
    .unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    path_str(&script).to_owned()
}

#[cfg(unix)]
#[tokio::test]
async fn self_check_runs_claude_with_the_child_variables() {
    let dir = tempfile::tempdir().unwrap();
    let claude = fake_claude(dir.path());
    // The launch env sets ANTHROPIC_API_KEY; the unset list must still remove it (the fake exits 8 otherwise).
    let check = |method: &str| {
        crate::services::ai_launcher::tool_command(
            &claude,
            &["auth".to_owned(), "status".to_owned(), "--json".to_owned()],
            &HashMap::from([
                ("FAKE_METHOD".to_owned(), method.to_owned()),
                ("ANTHROPIC_API_KEY".to_owned(), String::new()),
            ]),
            &["ANTHROPIC_API_KEY".to_owned()],
        )
    };
    self_check(check("claude.ai"), LOGIN_HINT).await.unwrap();
    let err = self_check(check("api_key"), LOGIN_HINT).await.unwrap_err();
    assert!(err.to_string().contains("api_key"), "{err}");
}

const FORBIDDEN_SETTINGS_KEYS: [&str; 8] = [
    "ANTHROPIC_BASE_URL",
    "ANTHROPIC_AUTH_TOKEN",
    "ANTHROPIC_API_KEY",
    "CLAUDE_CODE_OAUTH_TOKEN",
    "HTTPS_PROXY",
    "https_proxy",
    "ALL_PROXY",
    "all_proxy",
];
const ALLOWED_SETTINGS_KEYS: [&str; 5] = [
    "ANTHROPIC_MODEL",
    "HTTP_PROXY",
    "NO_PROXY",
    "NODE_EXTRA_CA_CERTS",
    "FOO",
];

#[derive(Clone, Debug)]
enum SettingsFile {
    Missing,
    NoEnvBlock,
    Env(Vec<String>),
}

fn settings_file() -> impl Strategy<Value = SettingsFile> {
    let key = prop_oneof![
        (
            prop::sample::select(FORBIDDEN_SETTINGS_KEYS.to_vec()),
            any::<bool>()
        )
            .prop_map(|(k, lower)| if lower {
                k.to_ascii_lowercase()
            } else {
                k.to_owned()
            }),
        prop::sample::select(ALLOWED_SETTINGS_KEYS.to_vec()).prop_map(str::to_owned),
    ];
    prop_oneof![
        Just(SettingsFile::Missing),
        Just(SettingsFile::NoEnvBlock),
        prop::collection::vec(key, 0..4).prop_map(SettingsFile::Env),
    ]
}

fn forbidden_keys(keys: &[String]) -> Vec<&String> {
    keys.iter()
        .filter(|k| {
            FORBIDDEN_SETTINGS_KEYS
                .iter()
                .any(|f| f.eq_ignore_ascii_case(k))
        })
        .collect()
}

fn write_settings(path: &Path, file: &SettingsFile) {
    let body = match file {
        SettingsFile::Missing => return,
        SettingsFile::NoEnvBlock => serde_json::json!({ "model": "m" }),
        SettingsFile::Env(keys) => serde_json::json!({
            "env": keys.iter().map(|k| (k.clone(), "v")).collect::<HashMap<_, _>>()
        }),
    };
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, body.to_string()).unwrap();
}

fn host_in(dir: &Path, vars: &[(&str, &str)]) -> Host {
    Host {
        vars: vars
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect(),
        home: Some(dir.join("home")),
        cwd: dir.join("cwd"),
    }
}

fn endpoint_env() -> HashMap<String, String> {
    [
        ("ANTHROPIC_BASE_URL", "http://127.0.0.1:1"),
        ("ANTHROPIC_AUTH_TOKEN", "secret-token"),
        ("ANTHROPIC_API_KEY", ""),
        ("ANTHROPIC_DEFAULT_HAIKU_MODEL", "slot-model"),
    ]
    .map(|(k, v)| (k.to_owned(), v.to_owned()))
    .into()
}

#[test]
fn settings_env_blocks_with_inference_or_proxy_keys_refuse_the_launch() {
    run(
        (settings_file(), settings_file(), settings_file()),
        vec![
            (
                SettingsFile::Missing,
                SettingsFile::Missing,
                SettingsFile::Missing,
            ),
            (
                SettingsFile::Missing,
                SettingsFile::Env(vec!["HTTPS_PROXY".to_owned()]),
                SettingsFile::Missing,
            ),
            (
                SettingsFile::NoEnvBlock,
                SettingsFile::Env(vec!["FOO".to_owned()]),
                SettingsFile::Env(vec!["anthropic_base_url".to_owned()]),
            ),
        ],
        |(user, project, local)| {
            let dir = tempfile::tempdir().unwrap();
            let host = host_in(dir.path(), &[]);
            let files = [
                (
                    host.home.as_ref().unwrap().join(".claude/settings.json"),
                    user,
                ),
                (host.cwd.join(".claude/settings.json"), project),
                (host.cwd.join(".claude/settings.local.json"), local),
            ];
            for (path, file) in &files {
                write_settings(path, file);
            }
            let first_offender = files.iter().find_map(|(path, file)| match file {
                SettingsFile::Env(keys) if !forbidden_keys(keys).is_empty() => {
                    Some((path, forbidden_keys(keys)))
                }
                _ => None,
            });
            let result = preview(&mut endpoint_env(), &mut Vec::new(), &[], &host);
            match (result, first_offender) {
                (Ok(()), None) => {}
                (Err(e), Some((path, keys))) => {
                    prop_assert_eq!(exit_code_for_error(&e), crate::errors::ExitCode::UserError);
                    let message = format!("{e:#}");
                    prop_assert!(message.contains(&path.display().to_string()), "{message}");
                    prop_assert!(
                        keys.iter().any(|k| message.contains(k.as_str())),
                        "{message}"
                    );
                }
                (result, offender) => {
                    prop_assert!(false, "result {result:?} vs offender {offender:?}")
                }
            }
            Ok(())
        },
    );
}

#[test]
fn the_launch_config_dir_decides_which_user_settings_are_scanned() {
    // (forbidden key lives in the custom dir, how CLAUDE_CONFIG_DIR is supplied,
    // the launch unsets it for the child as a login-key launch does)
    run(
        (any::<bool>(), 0..4u8, any::<bool>()),
        (0..16u8)
            .map(|i| (i % 2 == 0, (i / 2) % 4, i >= 8))
            .collect::<Vec<_>>(),
        |(key_in_custom, source, unset_for_child)| {
            let dir = tempfile::tempdir().unwrap();
            let custom = dir.path().join("custom");
            let decoy = dir.path().join("decoy");
            let forbidden = SettingsFile::Env(vec!["ANTHROPIC_BASE_URL".to_owned()]);
            let home_settings = dir.path().join("home/.claude/settings.json");
            let target = if key_in_custom {
                custom.join("settings.json")
            } else {
                home_settings
            };
            write_settings(&target, &forbidden);
            let (custom, decoy) = (path_str(&custom), path_str(&decoy));
            let host_vars: Vec<(&str, &str)> = match source {
                1 => vec![(CONFIG_DIR_VAR, custom)],
                3 => vec![(CONFIG_DIR_VAR, decoy)],
                _ => vec![],
            };
            let mut launch = endpoint_env();
            if source >= 2 {
                launch.insert(CONFIG_DIR_VAR.to_owned(), custom.to_owned());
            }
            let custom_is_scanned = source >= 1 && !unset_for_child;
            let mut unset = Vec::new();
            if unset_for_child {
                unset.push(CONFIG_DIR_VAR.to_owned());
            }
            let result = preview(
                &mut launch,
                &mut unset,
                &[],
                &host_in(dir.path(), &host_vars),
            );
            prop_assert_eq!(result.is_err(), key_in_custom == custom_is_scanned);
            Ok(())
        },
    );
}

#[test]
fn unreadable_settings_json_is_an_error_not_a_pass() {
    let dir = tempfile::tempdir().unwrap();
    let host = host_in(dir.path(), &[]);
    let path = host.cwd.join(".claude/settings.json");
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(&path, "{not json").unwrap();
    let err = preview(&mut endpoint_env(), &mut Vec::new(), &[], &host).unwrap_err();
    assert!(format!("{err:#}").contains("parse"), "{err:#}");
}

#[test]
fn preview_shows_the_child_variables_as_the_launch_will_have_them() {
    let dir = tempfile::tempdir().unwrap();
    let mut env = endpoint_env();
    preview(&mut env, &mut Vec::new(), &[], &host_in(dir.path(), &[])).unwrap();

    for var in ["ANTHROPIC_BASE_URL", "ANTHROPIC_AUTH_TOKEN"] {
        assert!(!env.contains_key(var), "{var}");
    }
    assert_eq!(env["ANTHROPIC_DEFAULT_HAIKU_MODEL"], "slot-model");
    assert_eq!(env["HTTPS_PROXY"], PROXY_PLACEHOLDER_URL);
    for var in PINNED_VARS {
        assert!(env.contains_key(var), "{var}");
    }
    assert!(env.values().all(|v| !v.contains("secret-token")));
}

#[tokio::test]
async fn session_rewires_the_child_and_removes_its_files_on_drop() {
    let dir = tempfile::tempdir().unwrap();
    let mut env = endpoint_env();
    let mut unset = Vec::new();
    let session = RcSession::start(
        &mut env,
        &mut unset,
        &mut HashMap::new(),
        &[],
        &host_in(dir.path(), &[]),
    )
    .await
    .unwrap();

    for var in REMOVED_VARS {
        assert!(!env.contains_key(var), "{var}");
        assert!(unset.iter().any(|u| u == var), "{var}");
    }
    assert_eq!(env["ANTHROPIC_DEFAULT_HAIKU_MODEL"], "slot-model");
    assert!(env["HTTPS_PROXY"].starts_with("http://aivo:"));
    assert_eq!(env["https_proxy"], env["HTTPS_PROXY"]);
    let ca = std::fs::read_to_string(&env["NODE_EXTRA_CA_CERTS"]).unwrap();
    assert!(ca.contains("BEGIN CERTIFICATE"));
    let restore = &env[USER_ENV_FILE_VAR];
    assert!(Path::new(restore).exists());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for file in [&env["NODE_EXTRA_CA_CERTS"], restore] {
            let mode = std::fs::metadata(file).unwrap().permissions().mode();
            assert_eq!(mode & 0o077, 0, "{file} is group/world accessible");
        }
    }

    let files = [env["NODE_EXTRA_CA_CERTS"].clone(), restore.clone()];
    drop(session);
    assert!(files.iter().all(|f| !Path::new(f).exists()));
}

#[tokio::test]
async fn start_and_preview_refuse_the_same_launches_and_leave_the_env_untouched() {
    let dir = tempfile::tempdir().unwrap();
    let forbidden = dir.path().join("cwd/.claude/settings.local.json");
    write_settings(
        &forbidden,
        &SettingsFile::Env(vec!["HTTPS_PROXY".to_owned()]),
    );
    let clean = tempfile::tempdir().unwrap();

    let no_endpoint = HashMap::from([("CLAUDE_CODE_OAUTH_TOKEN".to_owned(), "t".to_owned())]);
    let mut behind_launch_proxy = endpoint_env();
    behind_launch_proxy.insert("HTTPS_PROXY".to_owned(), "http://corp:3128".to_owned());
    let none: Vec<String> = vec![];
    let cases = [
        (
            no_endpoint,
            clean.path(),
            vec![],
            none.clone(),
            "ANTHROPIC_BASE_URL",
        ),
        (
            behind_launch_proxy,
            clean.path(),
            vec![],
            none.clone(),
            "HTTPS_PROXY",
        ),
        (
            endpoint_env(),
            clean.path(),
            vec![("ALL_PROXY", "socks5://p:1")],
            none.clone(),
            "ALL_PROXY",
        ),
        (
            endpoint_env(),
            dir.path(),
            vec![],
            none,
            "settings.local.json",
        ),
        (
            endpoint_env(),
            clean.path(),
            vec![],
            vec!["--settings=/u.json".to_owned()],
            "--settings",
        ),
    ];
    for (launch, root, host_vars, args, expected) in cases {
        let host = host_in(root, &host_vars);
        let (mut started, mut unset, mut aivo_env) = (launch.clone(), Vec::new(), HashMap::new());
        let start_err = RcSession::start(&mut started, &mut unset, &mut aivo_env, &args, &host)
            .await
            .err()
            .unwrap();
        let mut previewed = launch.clone();
        let preview_err = preview(&mut previewed, &mut Vec::new(), &args, &host).unwrap_err();

        assert_eq!(
            exit_code_for_error(&start_err),
            crate::errors::ExitCode::UserError
        );
        assert!(start_err.to_string().contains(expected), "{start_err}");
        assert_eq!(start_err.to_string(), preview_err.to_string());
        assert_eq!((&started, &previewed), (&launch, &launch));
        assert!(unset.is_empty() && aivo_env.is_empty());
    }
}

#[test]
fn a_user_settings_flag_refuses_the_launch_in_either_form() {
    let token = prop_oneof![
        Just("--settings"),
        Just("--settings=/u.json"),
        Just("--setting"),
        Just("--settingsx"),
        Just("-p"),
        Just("/u.json"),
        Just("--model"),
    ]
    .prop_map(String::from);
    let fixed = vec![
        vec![],
        vec!["--settings".to_owned(), "/u.json".to_owned()],
        vec!["-p".to_owned(), "--settings=/u.json".to_owned()],
        vec!["--settingsx".to_owned()],
    ];
    run(prop::collection::vec(token, 0..6), fixed, |args| {
        let dir = tempfile::tempdir().unwrap();
        let passes_settings = args
            .iter()
            .any(|a| a == "--settings" || a.starts_with("--settings="));
        let result = preview(
            &mut endpoint_env(),
            &mut Vec::new(),
            &args,
            &host_in(dir.path(), &[]),
        );
        match result {
            Ok(()) => prop_assert!(!passes_settings),
            Err(e) => {
                prop_assert!(passes_settings, "{e:#}");
                prop_assert_eq!(exit_code_for_error(&e), crate::errors::ExitCode::UserError);
                prop_assert!(e.to_string().contains("--settings"), "{e}");
            }
        }
        Ok(())
    });
}

#[tokio::test]
async fn the_settings_pin_carries_the_final_proxy_variables_and_no_inference_variable() {
    use crate::services::ai_launcher::AIToolType;
    use crate::services::launch_args::{CodexSlotModels, build_runtime_args};

    let dir = tempfile::tempdir().unwrap();
    let cache = crate::services::ModelsCache::with_path(dir.path().join("models-cache.json"));
    let mut env = endpoint_env();
    let mut aivo_env = endpoint_env();
    let session = RcSession::start(
        &mut env,
        &mut Vec::new(),
        &mut aivo_env,
        &[],
        &host_in(dir.path(), &[]),
    )
    .await
    .unwrap();

    let runtime = build_runtime_args(
        AIToolType::Claude,
        &[],
        None,
        None,
        &env,
        &aivo_env,
        &cache,
        None,
        None,
        &CodexSlotModels::default(),
    )
    .await
    .unwrap();
    let pin_path = runtime.claude_settings_pin_path.expect("pin written");
    let pinned: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&pin_path).unwrap()).unwrap();
    let _ = std::fs::remove_file(&pin_path);
    drop(session);

    for var in PINNED_VARS {
        assert_eq!(pinned["env"][var], env[var].as_str(), "{var}");
    }
    for var in REMOVED_VARS {
        assert!(pinned["env"].get(var).is_none(), "{var} is pinned");
    }
    assert_eq!(pinned["env"]["ANTHROPIC_DEFAULT_HAIKU_MODEL"], "slot-model");
}
