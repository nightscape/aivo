//! Force-relogin helpers for the OAuth-backed key types
//! (codex / claude). Drives the same browser flow that
//! `aivo keys add` uses, persists the new credential into aivo's
//! store, and returns the refreshed `ApiKey` so the caller can hand
//! it straight to the launch path.
//!
//! Used by `aivo run <tool> --relogin` to recover from server-side
//! token revocation, single-use refresh-token races, or any other
//! state that leaves the stored credential dead.

use anyhow::{Result, anyhow};

use crate::services::session_store::{ApiKey, SessionStore};
use zeroize::Zeroizing;

/// Runs the OAuth re-login flow for `key`, persists the rotated
/// credential, and returns the updated `ApiKey`. Returns an error if
/// `key` isn't an OAuth-backed entry — REST API keys have nothing to
/// re-login.
pub async fn relogin_key(session_store: &SessionStore, key: &ApiKey) -> Result<ApiKey> {
    if key.is_codex_oauth() {
        let creds = crate::services::codex_oauth::interactive_login()
            .await
            .map_err(|e| e.context("codex re-login"))?;
        let json = creds.to_json()?;
        persist(session_store, key, &json).await
    } else if key.is_claude_login() {
        relogin_claude_login(session_store, key).await
    } else if key.is_claude_oauth() {
        let creds = crate::services::claude_oauth::spawn_setup_token_and_capture()
            .await
            .map_err(|e| anyhow!("claude re-login: {e}"))?;
        let json = creds.to_json()?;
        persist(session_store, key, &json).await
    } else if key.is_grok_oauth() {
        let creds = crate::services::grok_oauth::interactive_login()
            .await
            .map_err(|e| e.context("grok re-login"))?;
        let json = creds.to_json()?;
        persist(session_store, key, &json).await
    } else if key.is_kimi_oauth() {
        let creds = crate::services::kimi_oauth::interactive_login()
            .await
            .map_err(|e| e.context("kimi re-login"))?;
        let json = creds.to_json()?;
        persist(session_store, key, &json).await
    } else {
        Err(anyhow!(
            "--relogin only applies to OAuth keys (codex / claude / grok / kimi); '{}' is a plain API key",
            key.display_name()
        ))
    }
}

/// Re-login for a Claude-login key, straight into the key's own slot so the next
/// launch already finds the new credential.
///
/// The key identifies one Anthropic account, and pools and usage accounting are
/// built on that. A sign-in as someone else is therefore a failure, not a
/// silent repoint — and the foreign credential must not stay in the slot under
/// this key's marker, where a launch would adopt it.
async fn relogin_claude_login(session_store: &SessionStore, key: &ApiKey) -> Result<ApiKey> {
    use crate::services::claude_login as login;

    let stored = login::ClaudeLoginCredential::from_json(key.key.as_str())?;
    let slot = crate::services::claude_slot::Slot::for_key(session_store.config_dir(), &key.id)?;
    let before = login::read_slot_oauth(&slot).await?;

    let restore = |reason: anyhow::Error| async {
        // Put back what the slot held (or empty it), so no launch runs on an
        // account this key does not name.
        let outcome = match before.clone() {
            Some(previous) => {
                slot.modify(&key.id, |blob, _| {
                    blob.insert(
                        login::OAUTH_FIELD.to_string(),
                        serde_json::Value::Object(previous),
                    );
                    true
                })
                .await
            }
            None => slot.delete().await,
        };
        match outcome {
            Ok(()) => Err(reason),
            Err(e) => Err(reason.context(format!(
                "and the slot could not be restored ({e}); remove it with: {}",
                slot.manual_delete_hint()
            ))),
        }
    };

    // Guarded like `keys add --login`: an interrupt anywhere in the sequence
    // must reach the restore path below rather than kill aivo with a foreign
    // credential sitting in this key's slot.
    if let Err(e) = login::with_interrupt_guard(login::spawn_interactive_login(slot.dir())).await {
        return restore(anyhow!("claude re-login: {e}")).await;
    }

    let oauth = match login::read_slot_oauth(&slot).await? {
        Some(oauth) => oauth,
        None => {
            return restore(anyhow!("claude re-login left no credential in the slot")).await;
        }
    };
    let access = match oauth.get("accessToken").and_then(serde_json::Value::as_str) {
        Some(access) if !access.is_empty() => Zeroizing::new(access.to_string()),
        _ => return restore(anyhow!("claude re-login produced no access token")).await,
    };
    let profile = match login::with_interrupt_guard(async {
        login::fetch_profile(
            &crate::services::claude_oauth::upstream_base_url(),
            access.as_str(),
        )
        .await
    })
    .await
    {
        Ok(profile) => profile,
        Err(e) => return restore(anyhow!("claude re-login: {e}")).await,
    };
    if !stored.matches_profile(&profile) {
        return restore(anyhow!(
            "the sign-in was for a different Anthropic account than key '{}' — re-run it and sign in as {}, or add the other account with `aivo keys add claude --login`",
            key.display_name(),
            stored.display_account()
        ))
        .await;
    }

    let creds = login::ClaudeLoginCredential::new(oauth, profile);
    let json = creds.to_json()?;
    persist(session_store, key, json.as_str()).await
}

async fn persist(session_store: &SessionStore, key: &ApiKey, new_key_json: &str) -> Result<ApiKey> {
    let updated = session_store
        .update_key(
            &key.id,
            &key.name,
            &key.base_url,
            key.claude_protocol,
            new_key_json,
        )
        .await?;
    if !updated {
        return Err(anyhow!("key '{}' disappeared during re-login", key.id));
    }
    session_store
        .get_key_by_id(&key.id)
        .await?
        .ok_or_else(|| anyhow!("key '{}' disappeared after re-login persist", key.id))
}
