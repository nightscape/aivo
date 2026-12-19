//! The aivo-owned Claude Code credential slot.
//!
//! Claude Code reads its OAuth credentials from the store named by
//! `CLAUDE_SECURESTORAGE_CONFIG_DIR`: a macOS keychain item whose service name
//! is derived from that env value, or `<dir>/.credentials.json` elsewhere.
//! aivo owns one such dir per Claude-login key, writes the key's
//! `claudeAiOauth` into it before launch, and reads back whatever Claude Code
//! refreshed. `~/.claude` is never touched.
//!
//! Every derived value below (service name, keychain account, the `security -i`
//! cut-over, the lock protocol) replicates Claude Code 2.1.283. Divergence
//! means Claude Code silently fails to find the credential, so the unit tests
//! pin each one.

use anyhow::{Context, Result, bail};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
#[cfg(not(unix))]
use std::os::windows::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use zeroize::Zeroizing;

/// Records which key's credential the slot currently holds, so a launch can
/// tell "my own token, possibly refreshed by Claude Code" from "another
/// account's token, replace it".
pub const MARKER_FILE: &str = ".aivo-slot.json";

const LOCK_DIR: &str = ".oauth_refresh.lock";
const CREDENTIALS_FILE: &str = ".credentials.json";

/// Claude Code's fallback keychain account when the user name is unusable.
const ACCOUNT_FALLBACK: &str = "claude-code-user";

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct SlotMarker {
    pub schema: u32,
    #[serde(rename = "keyId")]
    pub key_id: String,
    #[serde(rename = "writtenAt")]
    pub written_at: chrono::DateTime<chrono::Utc>,
}

/// The macOS keychain service name Claude Code derives for a slot: the raw env
/// value as exported (NFC), hashed — never a canonicalized path.
pub fn service_name_for(env_value: &str) -> String {
    let digest = Sha256::digest(env_value.as_bytes());
    let mut hex = String::with_capacity(8);
    for byte in &digest[..4] {
        hex.push_str(&format!("{byte:02x}"));
    }
    format!("Claude Code-credentials-{hex}")
}

/// The keychain account Claude Code writes its credential under (`wk()`).
pub fn keychain_account() -> String {
    let user = std::env::var("USER").ok();
    account_from(user.as_deref(), os_user_name().as_deref())
}

/// Claude Code's `wk()`: the first non-empty of `$USER` and the OS user name,
/// then `[A-Za-z0-9._-]+` or the fixed fallback. Both halves matter — a name
/// aivo derives differently is a keychain item Claude Code will not find.
fn account_from(user_env: Option<&str>, os_name: Option<&str>) -> String {
    let name = user_env
        .filter(|n| !n.is_empty())
        .or(os_name.filter(|n| !n.is_empty()));
    match name {
        Some(n)
            if n.chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-')) =>
        {
            n.to_string()
        }
        _ => ACCOUNT_FALLBACK.to_string(),
    }
}

/// `os.userInfo().username`: the passwd entry for the effective uid.
#[cfg(unix)]
fn os_user_name() -> Option<String> {
    // SAFETY: getpwuid returns a pointer into a static buffer; we copy the name
    // out before any other libc call can overwrite it, and never free it.
    unsafe {
        let pw = libc::getpwuid(libc::geteuid());
        if pw.is_null() {
            return None;
        }
        let name = (*pw).pw_name;
        if name.is_null() {
            return None;
        }
        std::ffi::CStr::from_ptr(name)
            .to_str()
            .ok()
            .map(str::to_string)
    }
}

#[cfg(not(unix))]
fn os_user_name() -> Option<String> {
    std::env::var("USERNAME").ok()
}

/// A throwaway slot older than this was left by an interrupted `keys add`.
/// Long enough that a browser login in progress is never swept.
const TEMP_SLOT_STALE: std::time::Duration = std::time::Duration::from_secs(600);

/// Deletes abandoned `claude-slots/tmp-*` slots — credential store included.
///
/// A signal during `claude auth login` can kill aivo before `TempSlot::drop`
/// runs, leaving a live credential on the machine. Best-effort: a slot that
/// cannot be removed is skipped, since the caller is about to create its own.
pub async fn sweep_stale_temp_slots(config_dir: &Path) {
    let root = crate::services::paths::claude_slots_dir(config_dir);
    let Ok(mut entries) = tokio::fs::read_dir(&root).await else {
        return;
    };
    while let Ok(Some(entry)) = entries.next_entry().await {
        let path = entry.path();
        let is_temp = path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.starts_with("tmp-"));
        if !is_temp {
            continue;
        }
        let stale = match entry.metadata().await.and_then(|m| m.modified()) {
            Ok(modified) => modified
                .elapsed()
                .map(|age| age > TEMP_SLOT_STALE)
                .unwrap_or(false),
            Err(_) => false,
        };
        if !stale || !path.is_dir() {
            continue;
        }
        // The service name is derived from the path, so a slot dir is enough to
        // find and remove its keychain item.
        if let Ok(slot) = Slot::new(path, Storage::Platform) {
            let _ = slot.delete().await;
        }
    }
}

/// Which store holds the credential. `Platform` is what Claude Code itself uses
/// on this OS; `File` forces `<slot>/.credentials.json`, which is how tests
/// exercise the slot without touching the real keychain (`$HOME` sandboxing does
/// not cover it).
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Storage {
    Platform,
    File,
}

/// Integration tests drive the real binary, whose key slots would otherwise land in the
/// real macOS keychain. Only test builds read the override.
fn key_slot_storage() -> Storage {
    #[cfg(feature = "__internal_test_fast_crypto")]
    if std::env::var_os("AIVO_TEST_CLAUDE_SLOT_FILE").is_some() {
        return Storage::File;
    }
    Storage::Platform
}

pub struct Slot {
    dir: PathBuf,
    storage: Storage,
}

/// A slot that deletes itself — backend entry included — when dropped. Used for
/// the throwaway slot `keys add claude --login` logs into.
pub struct TempSlot {
    slot: Slot,
}

impl Slot {
    /// Fails when the path cannot name a credential store (see
    /// [`Self::env_value`]). Checked at construction so `keys add --login`
    /// refuses before `claude auth login` mints a credential aivo could not keep.
    pub fn for_key(config_dir: &Path, key_id: &str) -> Result<Self> {
        Self::new(
            crate::services::paths::claude_slot_dir(config_dir, key_id),
            key_slot_storage(),
        )
    }

    pub fn temp(config_dir: &Path) -> Result<TempSlot> {
        let suffix = crate::services::rng::string_from(b"abcdefghijklmnopqrstuvwxyz0123456789", 12);
        Ok(TempSlot {
            slot: Self::new(
                crate::services::paths::claude_slots_dir(config_dir).join(format!("tmp-{suffix}")),
                Storage::Platform,
            )?,
        })
    }

    /// A slot backed by `<dir>/.credentials.json` on every OS. Tests use it so
    /// they never reach the macOS keychain, which no `$HOME` sandbox can isolate.
    pub fn file_backed(dir: &Path) -> Self {
        Self {
            dir: dir.to_path_buf(),
            storage: Storage::File,
        }
    }

    fn new(dir: PathBuf, storage: Storage) -> Result<Self> {
        let slot = Self { dir, storage };
        slot.env_value()?;
        Ok(slot)
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// The exact string exported as `CLAUDE_SECURESTORAGE_CONFIG_DIR`, and thus
    /// the exact string hashed into the keychain service name.
    ///
    /// ASCII-only: Claude Code NFC-normalizes the value before hashing, NFC is
    /// the identity on ASCII, and no normalization crate is in the tree.
    pub fn env_value(&self) -> Result<String> {
        let value = self
            .dir
            .to_str()
            .with_context(|| format!("slot path is not UTF-8: {}", self.dir.display()))?;
        if !value.is_ascii() {
            bail!(
                "Claude login keys need an ASCII config path, but aivo's config dir is \
                 '{value}'. Set AIVO_CONFIG_DIR to an ASCII path."
            );
        }
        Ok(value.to_string())
    }

    fn backend(&self) -> Result<Backend> {
        Backend::new(self)
    }

    pub async fn read(&self) -> Result<Option<Map<String, Value>>> {
        match self.backend()?.read().await? {
            Some(bytes) => Ok(Some(parse_blob(&bytes)?)),
            None => Ok(None),
        }
    }

    pub async fn read_marker(&self) -> Option<SlotMarker> {
        let bytes = tokio::fs::read(self.dir.join(MARKER_FILE)).await.ok()?;
        serde_json::from_slice(&bytes).ok()
    }

    /// Read-modify-write under Claude Code's refresh lock. `edit` sees the
    /// current blob (empty when the slot is fresh) and returns whether it
    /// changed anything; only then is the blob written back. Editing in place
    /// is what preserves `mcpOAuth`, `pluginSecrets` and everything else
    /// Claude Code keeps in the same store.
    pub async fn modify<F>(&self, key_id: &str, edit: F) -> Result<()>
    where
        F: FnOnce(&mut Map<String, Value>, Option<&SlotMarker>) -> bool,
    {
        crate::services::atomic_write::ensure_private_dir(&self.dir).await?;
        let lock = RefreshLock::acquire(&self.dir).await?;
        let result = self.modify_locked(key_id, edit).await;
        lock.release().await;
        result
    }

    async fn modify_locked<F>(&self, key_id: &str, edit: F) -> Result<()>
    where
        F: FnOnce(&mut Map<String, Value>, Option<&SlotMarker>) -> bool,
    {
        let backend = self.backend()?;
        let mut blob = match backend.read().await? {
            Some(bytes) => parse_blob(&bytes)?,
            None => Map::new(),
        };
        let marker = self.read_marker().await;
        if !edit(&mut blob, marker.as_ref()) {
            return Ok(());
        }
        let serialized = Zeroizing::new(
            serde_json::to_vec(&Value::Object(blob)).context("serialize slot blob")?,
        );
        backend.write(&serialized).await?;
        self.write_marker(key_id).await
    }

    async fn write_marker(&self, key_id: &str) -> Result<()> {
        let marker = SlotMarker {
            schema: 1,
            key_id: key_id.to_string(),
            written_at: chrono::Utc::now(),
        };
        let bytes = serde_json::to_vec(&marker).context("serialize slot marker")?;
        crate::services::atomic_write::atomic_write_secure(&self.dir.join(MARKER_FILE), bytes).await
    }

    /// What to run by hand when [`Self::delete`] fails and the slot still holds
    /// a live token. Names the keychain item or the file, never a secret.
    pub fn manual_delete_hint(&self) -> String {
        match self.backend() {
            #[cfg(target_os = "macos")]
            Ok(Backend::Keychain { service, account }) => {
                format!("security delete-generic-password -s \"{service}\" -a \"{account}\"")
            }
            Ok(Backend::File { path }) => format!("rm -rf {}", path.display()),
            Err(_) => format!("rm -rf {}", self.dir.display()),
        }
    }

    /// Removes the credential from the backend and the slot dir itself.
    /// Idempotent: a slot that was never written deletes cleanly.
    pub async fn delete(&self) -> Result<()> {
        self.backend()?.delete().await?;
        let _ = tokio::fs::remove_dir_all(&self.dir).await;
        Ok(())
    }
}

impl TempSlot {
    pub fn slot(&self) -> &Slot {
        &self.slot
    }
}

impl Drop for TempSlot {
    fn drop(&mut self) {
        // Blocking deletes in Drop: the slot holds live credential material, so
        // it must not survive a cancelled `keys add`, and Drop cannot await.
        if let Ok(backend) = self.slot.backend() {
            backend.delete_blocking();
        }
        let _ = std::fs::remove_dir_all(&self.slot.dir);
    }
}

fn parse_blob(bytes: &[u8]) -> Result<Map<String, Value>> {
    let value: Value =
        serde_json::from_slice(bytes).context("parse Claude credential store JSON")?;
    match value {
        Value::Object(map) => Ok(map),
        _ => bail!("Claude credential store is not a JSON object"),
    }
}

// ── backends ──────────────────────────────────────────────────────────────

enum Backend {
    #[cfg(target_os = "macos")]
    Keychain {
        service: String,
        account: String,
    },
    File {
        path: PathBuf,
    },
}

impl Backend {
    // Windows takes the file backend too: Claude Code only uses the Credential
    // Manager under CLAUDE_CODE_FORCE_WINDOWS_CREDMAN, which aivo never sets.
    fn new(slot: &Slot) -> Result<Self> {
        let file = || Backend::File {
            path: slot.dir.join(CREDENTIALS_FILE),
        };
        match slot.storage {
            Storage::File => Ok(file()),
            #[cfg(target_os = "macos")]
            Storage::Platform => Ok(Backend::Keychain {
                service: service_name_for(&slot.env_value()?),
                account: keychain_account(),
            }),
            #[cfg(not(target_os = "macos"))]
            Storage::Platform => Ok(file()),
        }
    }

    async fn read(&self) -> Result<Option<Zeroizing<Vec<u8>>>> {
        match self {
            #[cfg(target_os = "macos")]
            Backend::Keychain { service, account } => keychain::read(service, account).await,
            Backend::File { path } => match tokio::fs::read(path).await {
                Ok(bytes) if bytes.is_empty() => Ok(None),
                Ok(bytes) => Ok(Some(Zeroizing::new(bytes))),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
                Err(e) => Err(anyhow::Error::new(e)
                    .context(format!("read Claude credentials {}", path.display()))),
            },
        }
    }

    async fn write(&self, data: &[u8]) -> Result<()> {
        match self {
            #[cfg(target_os = "macos")]
            Backend::Keychain { service, account } => keychain::write(service, account, data).await,
            Backend::File { path } => {
                crate::services::atomic_write::atomic_write_secure(path, data.to_vec()).await
            }
        }
    }

    async fn delete(&self) -> Result<()> {
        match self {
            #[cfg(target_os = "macos")]
            Backend::Keychain { service, account } => keychain::delete(service, account).await,
            Backend::File { path } => match tokio::fs::remove_file(path).await {
                Ok(()) => Ok(()),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(e) => Err(anyhow::Error::new(e)
                    .context(format!("delete Claude credentials {}", path.display()))),
            },
        }
    }

    fn delete_blocking(&self) {
        match self {
            #[cfg(target_os = "macos")]
            Backend::Keychain { service, account } => keychain::delete_blocking(service, account),
            Backend::File { path } => {
                let _ = std::fs::remove_file(path);
            }
        }
    }
}

#[cfg(target_os = "macos")]
mod keychain {
    use anyhow::{Result, bail};
    use std::process::Stdio;
    use zeroize::Zeroizing;

    const SECURITY: &str = "/usr/bin/security";
    const TIMEOUT: std::time::Duration = std::time::Duration::from_secs(2);
    /// Claude Code's own cut-over: a longer line makes `security -i` split the
    /// command and echo the tail, which for a credential payload is secret
    /// material. Above it Claude Code passes the payload in argv, so aivo does
    /// too — that exposes the hex to same-user `ps`, an exposure Claude Code
    /// already has.
    const MAX_STDIN_COMMAND_LEN: usize = 4032;
    /// `security`'s "item could not be found".
    const EXIT_NOT_FOUND: i32 = 44;

    fn hex(data: &[u8]) -> Zeroizing<String> {
        let mut out = Zeroizing::new(String::with_capacity(data.len() * 2));
        for byte in data {
            out.push_str(&format!("{byte:02x}"));
        }
        out
    }

    /// Runs `security` with both output streams captured. The caller may look at
    /// the exit code and at stdout it asked for, but nothing from `security`
    /// ever reaches the terminal or an error message: an over-long `-i` line is
    /// echoed back verbatim, tail included.
    async fn run(
        args: &[&str],
        stdin_line: Option<&str>,
    ) -> Result<(Option<i32>, Zeroizing<Vec<u8>>)> {
        let mut cmd = tokio::process::Command::new(SECURITY);
        cmd.args(args)
            .stdin(if stdin_line.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true);
        let mut child = cmd.spawn()?;
        if let Some(line) = stdin_line {
            use tokio::io::AsyncWriteExt;
            let mut stdin = child.stdin.take().expect("stdin piped");
            stdin.write_all(line.as_bytes()).await?;
            stdin.write_all(b"\n").await?;
            stdin.shutdown().await?;
        }
        let output = match tokio::time::timeout(TIMEOUT, child.wait_with_output()).await {
            Ok(result) => result?,
            Err(_) => bail!("`security` did not finish within {TIMEOUT:?}"),
        };
        // stdout can hold the credential (`-w` prints it), so it is zeroized
        // like every other plaintext copy.
        Ok((output.status.code(), Zeroizing::new(output.stdout)))
    }

    pub(super) async fn read(service: &str, account: &str) -> Result<Option<Zeroizing<Vec<u8>>>> {
        let (code, stdout) = run(
            &["find-generic-password", "-s", service, "-a", account, "-w"],
            None,
        )
        .await?;
        match code {
            Some(0) => {}
            Some(EXIT_NOT_FOUND) => return Ok(None),
            other => bail!("`security find-generic-password` failed with exit {other:?}"),
        }
        let text = Zeroizing::new(String::from_utf8_lossy(&stdout).trim().to_string());
        if text.is_empty() {
            return Ok(None);
        }
        // Claude Code stores the payload hex-encoded, which `security -w` prints
        // back as hex; a plain-JSON item (hand-written, or an older CC) is read
        // as-is.
        match decode_hex(&text) {
            Some(bytes) => Ok(Some(bytes)),
            None => Ok(Some(Zeroizing::new(text.as_bytes().to_vec()))),
        }
    }

    fn decode_hex(text: &str) -> Option<Zeroizing<Vec<u8>>> {
        if !text.len().is_multiple_of(2) || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).ok())
            .collect::<Option<Vec<u8>>>()
            .map(Zeroizing::new)
    }

    pub(super) async fn write(service: &str, account: &str, data: &[u8]) -> Result<()> {
        let payload = hex(data);
        let line = Zeroizing::new(format!(
            "add-generic-password -U -a \"{account}\" -s \"{service}\" -X \"{}\"",
            payload.as_str()
        ));
        let (code, _) = if line.len() <= MAX_STDIN_COMMAND_LEN {
            run(&["-i"], Some(&line)).await?
        } else {
            run(
                &[
                    "add-generic-password",
                    "-U",
                    "-a",
                    account,
                    "-s",
                    service,
                    "-X",
                    payload.as_str(),
                ],
                None,
            )
            .await?
        };
        match code {
            Some(0) => Ok(()),
            other => bail!(
                "could not write the Claude credential to the macOS keychain \
                 (`security` exit {other:?}). Unlock the login keychain and retry."
            ),
        }
    }

    pub(super) async fn delete(service: &str, account: &str) -> Result<()> {
        let (code, _) = run(
            &["delete-generic-password", "-s", service, "-a", account],
            None,
        )
        .await?;
        match code {
            Some(0) | Some(EXIT_NOT_FOUND) => Ok(()),
            other => bail!("`security delete-generic-password` failed with exit {other:?}"),
        }
    }

    pub(super) fn delete_blocking(service: &str, account: &str) {
        let _ = std::process::Command::new(SECURITY)
            .args(["delete-generic-password", "-s", service, "-a", account])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

// ── lock ──────────────────────────────────────────────────────────────────

/// Claude Code's refresh lock, proper-lockfile protocol: the lock is a
/// directory, `mkdir` acquires it, its mtime is refreshed while held, and a
/// lock whose mtime is older than `STALE` may be stolen.
pub struct RefreshLock {
    path: PathBuf,
    /// Cleared when the guard stops holding the lock; the keepalive task stops
    /// as soon as it sees this, so it can never touch a later holder's lock.
    live: Arc<AtomicBool>,
    keepalive: Option<tokio::task::JoinHandle<()>>,
}

const LOCK_STALE: std::time::Duration = std::time::Duration::from_secs(60);
/// Claude Code expects the holder to touch the lock every 5 s; stay inside that.
const LOCK_TOUCH: std::time::Duration = std::time::Duration::from_secs(3);
const LOCK_POLL: std::time::Duration = std::time::Duration::from_millis(250);
const LOCK_WAIT_MAX: std::time::Duration = std::time::Duration::from_secs(8);

impl RefreshLock {
    pub async fn acquire(slot_dir: &Path) -> Result<Self> {
        let path = slot_dir.join(LOCK_DIR);
        let deadline = std::time::Instant::now() + LOCK_WAIT_MAX;
        loop {
            match tokio::fs::create_dir(&path).await {
                Ok(()) => break,
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    // A lock older than the stale window is abandoned. Claude
                    // Code may have left an owner record inside it, so take the
                    // whole directory.
                    if lock_is_stale(&path).await {
                        let _ = tokio::fs::remove_dir_all(&path).await;
                    }
                    // Checked and slept on every iteration, stale or not: a lock
                    // whose removal keeps failing must end in an error, not a
                    // spin.
                    if std::time::Instant::now() >= deadline {
                        bail!(
                            "another Claude Code process is refreshing this account's token \
                             (lock {}); retry in a moment",
                            path.display()
                        );
                    }
                    tokio::time::sleep(LOCK_POLL).await;
                }
                Err(e) => {
                    return Err(anyhow::Error::new(e)
                        .context(format!("acquire Claude refresh lock {}", path.display())));
                }
            }
        }
        let live = Arc::new(AtomicBool::new(true));
        let touch_path = path.clone();
        let touch_live = live.clone();
        let keepalive = tokio::spawn(async move {
            while touch_live.load(Ordering::SeqCst) {
                tokio::time::sleep(LOCK_TOUCH).await;
                if !touch_live.load(Ordering::SeqCst) || touch_mtime(&touch_path).is_err() {
                    return;
                }
            }
        });
        Ok(Self {
            path,
            live,
            keepalive: Some(keepalive),
        })
    }

    /// Stops the keepalive and waits for it to observe that, so no touch is in
    /// flight when the lock goes; `Drop` then removes the directory.
    ///
    /// Removal lives in `Drop` alone — one site, reached exactly once however
    /// the guard ends (release, early return, panic, cancelled future). A
    /// second removal site could delete a directory the next holder created,
    /// and an `await` between taking the path and removing it could leak the
    /// lock if the future were cancelled there.
    pub async fn release(mut self) {
        self.stop_keepalive().await;
    }

    async fn stop_keepalive(&mut self) {
        self.live.store(false, Ordering::SeqCst);
        if let Some(handle) = self.keepalive.take() {
            handle.abort();
            let _ = handle.await;
        }
    }
}

impl Drop for RefreshLock {
    fn drop(&mut self) {
        self.live.store(false, Ordering::SeqCst);
        if let Some(handle) = self.keepalive.take() {
            handle.abort();
        }
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

async fn lock_is_stale(path: &Path) -> bool {
    let Ok(meta) = tokio::fs::metadata(path).await else {
        // Vanished between create and stat: treat as stale so the caller retries.
        return true;
    };
    let Ok(modified) = meta.modified() else {
        return false;
    };
    modified
        .elapsed()
        .map(|age| age > LOCK_STALE)
        .unwrap_or(false)
}

/// Sets the lock directory's own mtime, the timestamp proper-lockfile's
/// staleness check reads. Nothing is ever created inside the lock dir: Claude
/// Code keeps its owner record there and reads the directory back.
fn touch_mtime(path: &Path) -> std::io::Result<()> {
    let now = std::time::SystemTime::now();
    #[cfg(unix)]
    {
        // A directory cannot be opened for writing, but futimens only needs a
        // readable descriptor.
        let dir = std::fs::File::open(path)?;
        dir.set_times(std::fs::FileTimes::new().set_modified(now))
    }
    #[cfg(not(unix))]
    {
        let dir = std::fs::OpenOptions::new()
            .read(true)
            .attributes(0x0200_0000) // FILE_FLAG_BACKUP_SEMANTICS: open a directory
            .open(path)?;
        dir.set_times(std::fs::FileTimes::new().set_modified(now))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn slot_in(dir: &Path) -> Slot {
        Slot::file_backed(dir)
    }

    // The vector Claude Code must agree with: the env value hashed as exported.
    #[test]
    fn service_name_matches_claude_code_vector() {
        assert_eq!(
            service_name_for("/tmp/aivo-test/claude-slots/key-abc123"),
            "Claude Code-credentials-54daf387"
        );
    }

    #[test]
    fn service_name_is_sensitive_to_the_exact_string() {
        assert_ne!(
            service_name_for("/tmp/aivo-test/claude-slots/key-abc123"),
            service_name_for("/tmp/aivo-test/claude-slots/key-abc123/")
        );
    }

    #[test]
    fn account_replicates_claude_codes_wk() {
        // $USER wins when it is usable.
        assert_eq!(account_from(Some("alice"), Some("other")), "alice");
        assert_eq!(account_from(Some("build.user_1-x"), None), "build.user_1-x");
        // Unset or empty $USER falls through to the OS user name.
        assert_eq!(account_from(None, Some("alice")), "alice");
        assert_eq!(account_from(Some(""), Some("alice")), "alice");
        // A name outside [A-Za-z0-9._-] takes the fixed fallback, and so does
        // having no name at all. Claude Code does not fall through to the OS
        // name when $USER is set but unusable.
        assert_eq!(
            account_from(Some("has space"), Some("alice")),
            ACCOUNT_FALLBACK
        );
        assert_eq!(account_from(Some("has/slash"), None), ACCOUNT_FALLBACK);
        assert_eq!(account_from(Some("ünicode"), None), ACCOUNT_FALLBACK);
        assert_eq!(account_from(None, None), ACCOUNT_FALLBACK);
        assert_eq!(account_from(Some(""), Some("")), ACCOUNT_FALLBACK);
    }

    #[test]
    fn os_user_name_is_readable_on_this_host() {
        // The fall-through half of `wk()` must actually work, or an unset $USER
        // would silently write the item under "claude-code-user".
        let name = os_user_name();
        assert!(name.is_some_and(|n| !n.is_empty()), "no OS user name");
    }

    #[test]
    fn env_value_rejects_non_ascii_paths() {
        let slot = slot_in(Path::new("/tmp/aivo-tëst/claude-slots/key-1"));
        let err = slot.env_value().unwrap_err().to_string();
        assert!(err.contains("AIVO_CONFIG_DIR"), "{err}");
    }

    #[tokio::test]
    async fn modify_preserves_other_top_level_fields() {
        let tmp = tempfile::tempdir().unwrap();
        let slot = slot_in(&tmp.path().join("slot"));
        slot.modify("key-1", |blob, _| {
            blob.insert("mcpOAuth".into(), serde_json::json!({"server": "token"}));
            blob.insert(
                "claudeAiOauth".into(),
                serde_json::json!({"accessToken": "a"}),
            );
            true
        })
        .await
        .unwrap();

        slot.modify("key-2", |blob, _| {
            blob.insert(
                "claudeAiOauth".into(),
                serde_json::json!({"accessToken": "b"}),
            );
            true
        })
        .await
        .unwrap();

        let blob = slot.read().await.unwrap().unwrap();
        assert_eq!(blob["mcpOAuth"]["server"], "token");
        assert_eq!(blob["claudeAiOauth"]["accessToken"], "b");
    }

    #[tokio::test]
    async fn modify_writes_the_marker_and_can_decline_to_write() {
        let tmp = tempfile::tempdir().unwrap();
        let slot = slot_in(&tmp.path().join("slot"));
        slot.modify("key-1", |blob, marker| {
            assert!(marker.is_none());
            blob.insert(
                "claudeAiOauth".into(),
                serde_json::json!({"accessToken": "a"}),
            );
            true
        })
        .await
        .unwrap();
        assert_eq!(slot.read_marker().await.unwrap().key_id, "key-1");

        // Claude Code refreshed the token; a second launch of the same key must
        // leave it alone.
        slot.modify("key-1", |blob, _| {
            blob.insert(
                "claudeAiOauth".into(),
                serde_json::json!({"accessToken": "refreshed"}),
            );
            true
        })
        .await
        .unwrap();
        slot.modify("key-1", |_, marker| {
            assert_eq!(marker.unwrap().key_id, "key-1");
            false
        })
        .await
        .unwrap();
        let blob = slot.read().await.unwrap().unwrap();
        assert_eq!(blob["claudeAiOauth"]["accessToken"], "refreshed");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn file_backend_writes_private_mode() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let slot = slot_in(&tmp.path().join("slot"));
        slot.modify("key-1", |blob, _| {
            blob.insert(
                "claudeAiOauth".into(),
                serde_json::json!({"accessToken": "a"}),
            );
            true
        })
        .await
        .unwrap();
        let mode = std::fs::metadata(slot.dir().join(CREDENTIALS_FILE))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    #[tokio::test]
    async fn read_returns_none_for_a_fresh_slot() {
        let tmp = tempfile::tempdir().unwrap();
        let slot = slot_in(&tmp.path().join("slot"));
        assert!(slot.read().await.unwrap().is_none());
    }

    // A signal during `claude auth login` can kill aivo before TempSlot::drop
    // runs, leaving a live credential behind.
    #[tokio::test]
    async fn sweep_removes_only_stale_temp_slots() {
        let cfg = tempfile::tempdir().unwrap();
        let slots = crate::services::paths::claude_slots_dir(cfg.path());
        let stale = slots.join("tmp-abandoned");
        let fresh = slots.join("tmp-inflight");
        let key = slots.join("key-abc");
        for dir in [&stale, &fresh, &key] {
            std::fs::create_dir_all(dir).unwrap();
            std::fs::write(dir.join(CREDENTIALS_FILE), b"{}").unwrap();
        }
        let long_ago = std::time::SystemTime::now() - std::time::Duration::from_secs(3600);
        std::fs::File::open(&stale)
            .unwrap()
            .set_times(std::fs::FileTimes::new().set_modified(long_ago))
            .unwrap();

        sweep_stale_temp_slots(cfg.path()).await;

        assert!(!stale.exists(), "an abandoned temp slot must be removed");
        assert!(fresh.exists(), "a login in progress must be left alone");
        assert!(key.exists(), "a real key's slot is not a temp slot");
    }

    #[tokio::test]
    async fn delete_is_idempotent() {
        let tmp = tempfile::tempdir().unwrap();
        let slot = slot_in(&tmp.path().join("slot"));
        slot.modify("key-1", |blob, _| {
            blob.insert(
                "claudeAiOauth".into(),
                serde_json::json!({"accessToken": "a"}),
            );
            true
        })
        .await
        .unwrap();
        slot.delete().await.unwrap();
        assert!(!slot.dir().exists());
        slot.delete().await.unwrap();
    }

    // Contention must end in an error inside the bounded wait, not spin.
    #[tokio::test]
    async fn lock_contention_fails_within_the_deadline_then_releases() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        let first = RefreshLock::acquire(dir).await.unwrap();

        let started = std::time::Instant::now();
        let err = match RefreshLock::acquire(dir).await {
            Err(e) => e.to_string(),
            Ok(_) => panic!("a second holder must not acquire the lock"),
        };
        let waited = started.elapsed();
        assert!(err.contains("refreshing this account's token"), "{err}");
        assert!(waited >= LOCK_WAIT_MAX, "gave up too early: {waited:?}");
        assert!(
            waited < LOCK_WAIT_MAX * 3,
            "waited past the deadline: {waited:?}"
        );

        first.release().await;
        let second = RefreshLock::acquire(dir).await.unwrap();
        second.release().await;
    }

    // The guard owns the lock until exactly one of `release` and `Drop` takes
    // it. Dropping without releasing is the panic / early-return path, and it
    // must still free the lock for the next holder.
    #[tokio::test]
    async fn drop_without_release_frees_the_lock() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        let path = dir.join(LOCK_DIR);

        let held = RefreshLock::acquire(dir).await.unwrap();
        assert!(path.exists());
        drop(held);
        assert!(!path.exists(), "Drop must remove the lock it still owns");

        // And the lock is genuinely re-acquirable, not just gone from disk.
        let next = RefreshLock::acquire(dir).await.unwrap();
        assert!(path.exists());
        next.release().await;
        assert!(!path.exists(), "release must remove the lock it owns");
    }

    // Claude Code leaves an owner record inside the lock dir, so a stale lock
    // cannot be reclaimed with rmdir.
    #[tokio::test]
    async fn stale_lock_is_stolen_even_when_it_holds_an_owner_record() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join(LOCK_DIR);
        std::fs::create_dir(&path).unwrap();
        std::fs::write(path.join(".oauth_refresh.lock.owner"), br#"{"pid":1}"#).unwrap();
        assert!(!lock_is_stale(&path).await);

        set_mtime(
            &path,
            std::time::SystemTime::now() - std::time::Duration::from_secs(90),
        );
        assert!(lock_is_stale(&path).await);

        let stolen = RefreshLock::acquire(tmp.path()).await.unwrap();
        assert!(path.exists(), "the stealer must hold the lock");
        assert!(
            !path.join(".oauth_refresh.lock.owner").exists(),
            "the stale owner record must be gone"
        );
        stolen.release().await;
        assert!(!path.exists(), "release must remove the lock");
    }

    // The keepalive must move the lock dir's own mtime, which is what Claude
    // Code's staleness check reads — and must not create files inside it.
    #[tokio::test]
    async fn touch_moves_the_lock_dirs_mtime_without_adding_entries() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join(LOCK_DIR);
        std::fs::create_dir(&path).unwrap();
        set_mtime(
            &path,
            std::time::SystemTime::now() - std::time::Duration::from_secs(90),
        );
        assert!(lock_is_stale(&path).await);

        touch_mtime(&path).unwrap();
        assert!(!lock_is_stale(&path).await, "touch did not move the mtime");
        assert_eq!(
            std::fs::read_dir(&path).unwrap().count(),
            0,
            "touch must not create entries inside the lock dir"
        );
    }

    fn set_mtime(path: &Path, when: std::time::SystemTime) {
        let file = std::fs::File::open(path).unwrap();
        file.set_times(std::fs::FileTimes::new().set_modified(when))
            .unwrap();
    }
}
