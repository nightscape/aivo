//! End-to-end `aivo keys add claude --login`, driven with a stub `claude` and a
//! stub profile endpoint.
//!
//! macOS is excluded on purpose: there the persistent slot lives in the login
//! keychain, which no `$HOME` sandbox can isolate, so a test must never write it.
//! The keychain backend is exercised by
//! `proposals/claude-account-pools/experiment/stage-a-manual.sh`.
#![cfg(not(target_os = "macos"))]

mod support;

use aivo::cli::KeysArgs;
use aivo::commands::keys::KeysCommand;
use aivo::errors::ExitCode;
use aivo::services::claude_login::{CLAUDE_LOGIN_SENTINEL, ClaudeLoginCredential, OAUTH_FIELD};
use aivo::services::claude_slot::Slot;
use aivo::services::session_store::SessionStore;
use std::io::Write;
use std::path::Path;

const ACCESS_TOKEN: &str = "sk-ant-oat-stub-access";

fn read_request_head(stream: &mut std::net::TcpStream) {
    use std::io::Read;
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while stream.read(&mut byte).map(|n| n == 1).unwrap_or(false) {
        head.push(byte[0]);
        if head.ends_with(b"\r\n\r\n") {
            break;
        }
    }
}

/// Serves the one endpoint the add flow calls. `Connection: close` per request
/// keeps the handler a plain accept loop.
fn spawn_profile_endpoint() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            // Drain the request head first: replying to an unread socket and
            // closing it resets the client's connection.
            read_request_head(&mut stream);
            let body = r#"{"account":{"uuid":"acct-stub","email":"dev@example.com"},"organization":{"uuid":"org-stub"}}"#;
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(head.as_bytes());
            let _ = stream.write_all(body.as_bytes());
            let _ = stream.flush();
        }
    });
    port
}

/// A `claude` that behaves like the real one for the two subcommands the add
/// flow uses: `auth login` writes a credential into the slot it was pointed at,
/// `auth status --json` reports whether one is there.
fn write_stub_claude(dir: &Path) {
    let script = format!(
        r#"#!/usr/bin/env sh
slot="$CLAUDE_SECURESTORAGE_CONFIG_DIR"
case "$2" in
  login)
    mkdir -p "$slot"
    printf '%s' '{{"{field}":{{"accessToken":"{token}","refreshToken":"rt-stub","expiresAt":4102444800000,"scopes":["user:inference","user:sessions:claude_code"],"subscriptionType":"max"}}}}' > "$slot/.credentials.json"
    ;;
  status)
    if [ -s "$slot/.credentials.json" ]; then printf '{{"loggedIn":true}}\n'; else printf '{{"loggedIn":false}}\n'; fi
    ;;
  *) printf '2.1.283 (Claude Code)\n' ;;
esac
"#,
        field = OAUTH_FIELD,
        token = ACCESS_TOKEN,
    );
    let path = dir.join("claude");
    std::fs::write(&path, script).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
}

fn login_args() -> KeysArgs {
    KeysArgs {
        action: Some("add".to_string()),
        args: vec!["claude".to_string()],
        name: None,
        base_url: None,
        key: None,
        login: true,
        all: false,
        ping: false,
        json: false,
        ids: Vec::new(),
        password_stdin: false,
        overwrite: false,
        rename: false,
        include_oauth: false,
        yes: true,
    }
}

// One test, because it mutates PATH and AIVO_CLAUDE_OAUTH_UPSTREAM, which are
// process-global. Each integration-test file is its own process, so a single
// test here races nothing.
#[tokio::test]
async fn add_login_stores_the_key_writes_the_slot_and_refuses_a_duplicate() {
    let tmp = tempfile::tempdir().unwrap();
    let bin = tmp.path().join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    write_stub_claude(&bin);

    let port = spawn_profile_endpoint();
    // SAFETY: single-threaded test, and this file's only test.
    unsafe {
        std::env::set_var(
            "AIVO_CLAUDE_OAUTH_UPSTREAM",
            format!("http://127.0.0.1:{port}"),
        );
        let path = std::env::var("PATH").unwrap_or_default();
        std::env::set_var("PATH", format!("{}:{path}", bin.display()));
    }

    let store = SessionStore::with_path(tmp.path().join("config.json"));
    let command = KeysCommand::new(store.clone());

    assert_eq!(command.execute(login_args()).await, ExitCode::Success);

    // The key is stored under the login sentinel, with the identity the profile
    // endpoint reported and the name derived from its email.
    let keys = store.get_keys().await.unwrap();
    assert_eq!(keys.len(), 1);
    let mut key = keys[0].clone();
    assert_eq!(key.base_url, CLAUDE_LOGIN_SENTINEL);
    assert_eq!(key.name, "dev");
    assert!(key.is_claude_login());
    SessionStore::decrypt_key_secret(&mut key).unwrap();
    let cred = ClaudeLoginCredential::from_json(key.key.as_str()).unwrap();
    assert_eq!(cred.account_uuid, "acct-stub");
    assert_eq!(cred.email.as_deref(), Some("dev@example.com"));
    assert_eq!(cred.organization_uuid.as_deref(), Some("org-stub"));
    // Unknown-to-aivo fields Claude Code wrote survive the round-trip.
    assert_eq!(cred.oauth["subscriptionType"], "max");
    assert_eq!(*cred.access_token().unwrap(), ACCESS_TOKEN);

    // The persistent slot holds the credential and is marked for this key.
    let slot = Slot::for_key(store.config_dir(), &key.id).unwrap();
    let blob = slot.read().await.unwrap().unwrap();
    assert_eq!(blob[OAUTH_FIELD]["accessToken"], ACCESS_TOKEN);
    assert_eq!(slot.read_marker().await.unwrap().key_id, key.id);

    // No throwaway slot survived the flow.
    let leftovers: Vec<String> = std::fs::read_dir(tmp.path().join("claude-slots"))
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().to_string())
        .filter(|n| n.starts_with("tmp-"))
        .collect();
    assert!(
        leftovers.is_empty(),
        "temp slots left behind: {leftovers:?}"
    );

    // The same account a second time is refused, and adds no key.
    assert_eq!(command.execute(login_args()).await, ExitCode::UserError);
    assert_eq!(store.get_keys().await.unwrap().len(), 1);
}
