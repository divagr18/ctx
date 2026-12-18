//! Centralized vault path discovery, platform key protection, and safe legacy migration
//! (`INSTALL_AND_UX_IMPLEMENTATION_PLAN` Phase 1.2, 1.3, 1.4).
//!
//! Every executable (`ctx`, `ctx-mcp`, `ctx-native-host`, `ctx-daemon`) uses this module so
//! path selection, keyring access, folder-share location, and fail-closed noninteractive
//! protection remain identical across working directories and hosts.

#[cfg(not(windows))]
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use ctx_protocol::error::{ErrorCode, ProtocolError};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[cfg(windows)]
use crate::crypto::DpapiKeyProtector;
use crate::crypto::{KeyProtector, PassphraseKeyProtector};
use crate::vault::{VaultConfig, VaultStore};

/// Historical shared fallback passphrase used ONLY to unlock and migrate pre-I0 non-Windows vaults.
/// Never used to initialize a new vault.
const LEGACY_SHARED_FALLBACK_PASSPHRASE: &str = "local-default-vault-key";

/// Options controlling how a client resolves its vault directory and key protector.
#[derive(Debug, Clone, Default)]
pub struct VaultAccessOptions {
    /// Explicit `--vault` CLI override.
    pub explicit_vault_dir: Option<PathBuf>,
    /// Explicit passphrase override (e.g. `--passphrase` or `CTX_VAULT_PASSPHRASE`).
    pub explicit_passphrase: Option<String>,
    /// Whether interactive hidden passphrase entry is permitted if no OS keyring exists.
    pub allow_interactive_prompt: bool,
}

/// Summary of the selected key provider (strictly secret-free; safe for diagnostics).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KeyProviderInfo {
    pub kind: String,
    pub source: String,
    pub available: bool,
    pub detail: String,
}

/// Durable platform per-user data directory (`ctx` root).
///
/// Resolution order:
/// - Windows: `%LOCALAPPDATA%\ctx`
/// - macOS: `~/Library/Application Support/ctx`
/// - Linux/Unix: `$XDG_DATA_HOME/ctx` or `~/.local/share/ctx`
pub fn platform_data_dir() -> Result<PathBuf, ProtocolError> {
    #[cfg(windows)]
    {
        if let Some(local) = std::env::var_os("LOCALAPPDATA").filter(|v| !v.is_empty()) {
            return Ok(PathBuf::from(local).join("ctx"));
        }
        if let Some(profile) = std::env::var_os("USERPROFILE").filter(|v| !v.is_empty()) {
            return Ok(PathBuf::from(profile)
                .join("AppData")
                .join("Local")
                .join("ctx"));
        }
        Err(ProtocolError::new(
            ErrorCode::StorageUnavailable,
            "cannot determine Windows local data directory: set LOCALAPPDATA or CTX_VAULT_DIR",
        ))
    }

    #[cfg(target_os = "macos")]
    {
        if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
            return Ok(PathBuf::from(home)
                .join("Library")
                .join("Application Support")
                .join("ctx"));
        }
        Err(ProtocolError::new(
            ErrorCode::StorageUnavailable,
            "cannot determine macOS Application Support directory: set HOME or CTX_VAULT_DIR",
        ))
    }

    #[cfg(all(not(windows), not(target_os = "macos")))]
    {
        if let Some(xdg) = std::env::var_os("XDG_DATA_HOME").filter(|v| !v.is_empty()) {
            return Ok(PathBuf::from(xdg).join("ctx"));
        }
        if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
            return Ok(PathBuf::from(home).join(".local").join("share").join("ctx"));
        }
        Err(ProtocolError::new(
            ErrorCode::StorageUnavailable,
            "cannot determine Linux data directory: set XDG_DATA_HOME, HOME, or CTX_VAULT_DIR",
        ))
    }
}

/// Resolves the canonical vault directory for all clients:
/// 1. Explicit `--vault` argument
/// 2. `CTX_VAULT_DIR` environment variable
/// 3. Durable platform per-user data location (`<platform_data_dir>/vault`)
pub fn resolve_vault_dir(explicit: Option<&Path>) -> Result<PathBuf, ProtocolError> {
    if let Some(dir) = explicit {
        if !dir.as_os_str().is_empty() {
            return Ok(dir.to_path_buf());
        }
    }
    if let Some(env_dir) = std::env::var_os("CTX_VAULT_DIR").filter(|v| !v.is_empty()) {
        return Ok(PathBuf::from(env_dir));
    }
    Ok(platform_data_dir()?.join("vault"))
}

/// Resolves the consistent default trusted-folder share directory across all executables.
pub fn resolve_default_share_dir(vault_dir: &Path) -> PathBuf {
    vault_dir
        .parent()
        .map_or_else(|| vault_dir.join("shares"), |p| p.join("shares"))
}

/// Checks whether a vault database already exists at `vault_dir`.
pub fn vault_exists(vault_dir: &Path) -> bool {
    vault_dir.join("vault.sqlite").is_file() || vault_dir.join("vault.db").is_file()
}

/// Computes a stable, non-secret service account identifier for a vault directory
/// (used to scope OS keyring entries per vault without storing path secrets).
pub fn vault_keyring_account(vault_dir: &Path) -> String {
    let canonical = fs::canonicalize(vault_dir).unwrap_or_else(|_| vault_dir.to_path_buf());
    let mut hasher = Sha256::new();
    hasher.update(b"ctx:vault-account:v1:");
    hasher.update(canonical.to_string_lossy().as_bytes());
    let digest = hasher.finalize();
    format!("vault-{}", hex::encode(&digest[..12]))
}

/// Generates a fresh 256-bit hex secret suitable for per-vault OS keyring storage.
fn generate_random_secret_hex() -> String {
    let mut raw = [0u8; 32];
    rand::rng().fill_bytes(&mut raw);
    hex::encode(raw)
}

/// Reads an optional passphrase from `CTX_VAULT_PASSPHRASE_FILE` or `CTX_VAULT_KEY_CMD`.
fn read_external_secret_source() -> Result<Option<(String, &'static str)>, ProtocolError> {
    if let Some(file_path) = std::env::var_os("CTX_VAULT_PASSPHRASE_FILE").filter(|v| !v.is_empty())
    {
        let raw = fs::read_to_string(&file_path).map_err(|e| {
            ProtocolError::new(
                ErrorCode::StorageUnavailable,
                format!(
                    "failed reading CTX_VAULT_PASSPHRASE_FILE '{}': {e}",
                    PathBuf::from(&file_path).display()
                ),
            )
        })?;
        let trimmed = raw.trim().to_string();
        if trimmed.is_empty() {
            return Err(ProtocolError::new(
                ErrorCode::Unauthorized,
                "CTX_VAULT_PASSPHRASE_FILE is empty; provide a non-empty passphrase or unset the variable",
            ));
        }
        return Ok(Some((trimmed, "CTX_VAULT_PASSPHRASE_FILE")));
    }

    if let Ok(cmd_line) = std::env::var("CTX_VAULT_KEY_CMD") {
        let trimmed_cmd = cmd_line.trim();
        if !trimmed_cmd.is_empty() {
            let output = if cfg!(windows) {
                Command::new("cmd").args(["/C", trimmed_cmd]).output()
            } else {
                Command::new("/bin/sh").args(["-c", trimmed_cmd]).output()
            }
            .map_err(|e| {
                ProtocolError::new(
                    ErrorCode::StorageUnavailable,
                    format!("failed running CTX_VAULT_KEY_CMD: {e}"),
                )
            })?;
            if !output.status.success() {
                return Err(ProtocolError::new(
                    ErrorCode::Unauthorized,
                    format!(
                        "CTX_VAULT_KEY_CMD exited with status {}",
                        output.status.code().unwrap_or(-1)
                    ),
                ));
            }
            let secret = String::from_utf8_lossy(&output.stdout).trim().to_string();
            if secret.is_empty() {
                return Err(ProtocolError::new(
                    ErrorCode::Unauthorized,
                    "CTX_VAULT_KEY_CMD produced empty output",
                ));
            }
            return Ok(Some((secret, "CTX_VAULT_KEY_CMD")));
        }
    }

    Ok(None)
}

/// Builds a passphrase protector honoring `CTX_TEST_FAST_KDF=1` for test suites.
pub fn passphrase_protector(passphrase: &str) -> Box<dyn KeyProtector> {
    if std::env::var("CTX_TEST_FAST_KDF").as_deref() == Ok("1") {
        Box::new(PassphraseKeyProtector::for_testing(passphrase))
    } else {
        Box::new(PassphraseKeyProtector::new(passphrase))
    }
}

/// macOS Keychain-backed protector storing a per-vault random 256-bit wrapping secret
/// via `/usr/bin/security`.
#[cfg(target_os = "macos")]
struct MacOsKeychainProtector {
    account: String,
    inner: PassphraseKeyProtector,
}

#[cfg(target_os = "macos")]
impl fmt::Debug for MacOsKeychainProtector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MacOsKeychainProtector")
            .field("account", &self.account)
            .finish()
    }
}

#[cfg(target_os = "macos")]
impl MacOsKeychainProtector {
    const SERVICE: &'static str = "com.divagr18.ctx.vault";

    fn open_or_init(vault_dir: &Path, existing_vault: bool) -> Result<Self, ProtocolError> {
        let account = vault_keyring_account(vault_dir);
        let lookup = Command::new("/usr/bin/security")
            .args([
                "find-generic-password",
                "-s",
                Self::SERVICE,
                "-a",
                &account,
                "-w",
            ])
            .output()
            .map_err(|e| {
                ProtocolError::new(
                    ErrorCode::StorageUnavailable,
                    format!("macOS Keychain unavailable (/usr/bin/security): {e}"),
                )
            })?;
        if lookup.status.success() {
            let secret = String::from_utf8_lossy(&lookup.stdout).trim().to_string();
            if !secret.is_empty() {
                return Ok(Self {
                    account,
                    inner: PassphraseKeyProtector::new(secret),
                });
            }
        }
        if existing_vault {
            return Err(ProtocolError::new(
                ErrorCode::Unauthorized,
                "existing vault found, but its macOS Keychain key is missing or locked. Unlock Keychain or set CTX_VAULT_PASSPHRASE / CTX_VAULT_PASSPHRASE_FILE (ctx will not silently overwrite your vault)",
            ));
        }
        let secret = generate_random_secret_hex();
        let store = Command::new("/usr/bin/security")
            .args([
                "add-generic-password",
                "-U",
                "-s",
                Self::SERVICE,
                "-a",
                &account,
                "-w",
                &secret,
            ])
            .output()
            .map_err(|e| {
                ProtocolError::new(
                    ErrorCode::StorageUnavailable,
                    format!("failed storing vault key in macOS Keychain: {e}"),
                )
            })?;
        if !store.status.success() {
            return Err(ProtocolError::new(
                ErrorCode::StorageUnavailable,
                "macOS Keychain denied storing a new vault key; unlock Keychain or provide CTX_VAULT_PASSPHRASE_FILE",
            ));
        }
        Ok(Self {
            account,
            inner: PassphraseKeyProtector::new(secret),
        })
    }
}

#[cfg(target_os = "macos")]
impl KeyProtector for MacOsKeychainProtector {
    fn kind(&self) -> &'static str {
        "macos-keychain-v1"
    }
    fn wrap(&self, plaintext: &[u8]) -> Result<Vec<u8>, ProtocolError> {
        self.inner.wrap(plaintext)
    }
    fn unwrap(&self, ciphertext: &[u8]) -> Result<Vec<u8>, ProtocolError> {
        self.inner.unwrap(ciphertext)
    }
}

/// Linux Secret Service (`secret-tool`) protector storing a per-vault random 256-bit secret.
#[cfg(all(not(windows), not(target_os = "macos")))]
struct LinuxSecretServiceProtector {
    account: String,
    inner: PassphraseKeyProtector,
}

#[cfg(all(not(windows), not(target_os = "macos")))]
impl fmt::Debug for LinuxSecretServiceProtector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LinuxSecretServiceProtector")
            .field("account", &self.account)
            .finish()
    }
}

#[cfg(all(not(windows), not(target_os = "macos")))]
impl LinuxSecretServiceProtector {
    fn is_available() -> bool {
        Command::new("secret-tool")
            .arg("--version")
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
    }

    fn open_or_init(vault_dir: &Path, existing_vault: bool) -> Result<Self, ProtocolError> {
        use std::io::Write;
        use std::process::Stdio;

        let account = vault_keyring_account(vault_dir);
        let lookup = Command::new("secret-tool")
            .args(["lookup", "service", "ctx-vault", "account", &account])
            .output()
            .map_err(|e| {
                ProtocolError::new(
                    ErrorCode::StorageUnavailable,
                    format!("Linux secret-tool unavailable: {e}"),
                )
            })?;
        if lookup.status.success() {
            let secret = String::from_utf8_lossy(&lookup.stdout).trim().to_string();
            if !secret.is_empty() {
                return Ok(Self {
                    account,
                    inner: PassphraseKeyProtector::new(secret),
                });
            }
        }
        if existing_vault {
            return Err(ProtocolError::new(
                ErrorCode::Unauthorized,
                "existing vault found, but its Linux secret-service entry is missing or locked. Unlock your keyring, pass CTX_VAULT_PASSPHRASE_FILE, or run `ctx migrate-vault` if migrating from a legacy vault",
            ));
        }

        let secret = generate_random_secret_hex();
        let mut child = Command::new("secret-tool")
            .args([
                "store",
                "--label=ctx local vault key",
                "service",
                "ctx-vault",
                "account",
                &account,
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| {
                ProtocolError::new(
                    ErrorCode::StorageUnavailable,
                    format!("failed launching secret-tool: {e}"),
                )
            })?;
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(secret.as_bytes());
        }
        let status = child.wait().map_err(|e| {
            ProtocolError::new(
                ErrorCode::StorageUnavailable,
                format!("secret-tool store failed: {e}"),
            )
        })?;
        if !status.success() {
            return Err(ProtocolError::new(
                ErrorCode::StorageUnavailable,
                "Linux Secret Service is unavailable or locked (no D-Bus keyring). Set CTX_VAULT_PASSPHRASE_FILE or CTX_VAULT_KEY_CMD, or install and unlock gnome-keyring / kwallet.",
            ));
        }
        Ok(Self {
            account,
            inner: PassphraseKeyProtector::new(secret),
        })
    }
}

#[cfg(all(not(windows), not(target_os = "macos")))]
impl KeyProtector for LinuxSecretServiceProtector {
    fn kind(&self) -> &'static str {
        "linux-secret-service-v1"
    }
    fn wrap(&self, plaintext: &[u8]) -> Result<Vec<u8>, ProtocolError> {
        self.inner.wrap(plaintext)
    }
    fn unwrap(&self, ciphertext: &[u8]) -> Result<Vec<u8>, ProtocolError> {
        self.inner.unwrap(ciphertext)
    }
}

/// Inspects key-provider readiness WITHOUT creating a vault or prompting (safe for `ctx doctor`).
pub fn probe_key_provider(explicit_passphrase: Option<&str>) -> KeyProviderInfo {
    if explicit_passphrase.is_some_and(|p| !p.is_empty()) {
        return KeyProviderInfo {
            kind: "argon2id-aes256gcm-v1".to_string(),
            source: "explicit passphrase".to_string(),
            available: true,
            detail: "Passphrase supplied via flag or CTX_VAULT_PASSPHRASE".to_string(),
        };
    }
    if std::env::var_os("CTX_VAULT_PASSPHRASE_FILE").is_some_and(|v| !v.is_empty()) {
        let p = std::env::var_os("CTX_VAULT_PASSPHRASE_FILE").unwrap_or_default();
        let exists = Path::new(&p).is_file();
        return KeyProviderInfo {
            kind: "argon2id-aes256gcm-v1".to_string(),
            source: "CTX_VAULT_PASSPHRASE_FILE".to_string(),
            available: exists,
            detail: if exists {
                "Configured passphrase file is readable".to_string()
            } else {
                "CTX_VAULT_PASSPHRASE_FILE points to a missing file".to_string()
            },
        };
    }
    if std::env::var("CTX_VAULT_KEY_CMD").is_ok_and(|v| !v.trim().is_empty()) {
        return KeyProviderInfo {
            kind: "argon2id-aes256gcm-v1".to_string(),
            source: "CTX_VAULT_KEY_CMD".to_string(),
            available: true,
            detail: "External secret-provider command configured".to_string(),
        };
    }

    #[cfg(windows)]
    {
        KeyProviderInfo {
            kind: "windows-dpapi-v1".to_string(),
            source: "Windows DPAPI".to_string(),
            available: true,
            detail: "Per-user Windows DPAPI key protection active".to_string(),
        }
    }

    #[cfg(target_os = "macos")]
    {
        let avail = Path::new("/usr/bin/security").is_file();
        KeyProviderInfo {
            kind: "macos-keychain-v1".to_string(),
            source: "macOS Keychain".to_string(),
            available: avail,
            detail: if avail {
                "macOS Keychain (/usr/bin/security) available for per-vault random keys".to_string()
            } else {
                "macOS Keychain CLI unavailable; set CTX_VAULT_PASSPHRASE_FILE or CTX_VAULT_KEY_CMD"
                    .to_string()
            },
        }
    }

    #[cfg(all(not(windows), not(target_os = "macos")))]
    {
        let avail = LinuxSecretServiceProtector::is_available();
        KeyProviderInfo {
            kind: "linux-secret-service-v1".to_string(),
            source: "Linux Secret Service (secret-tool)".to_string(),
            available: avail,
            detail: if avail {
                "secret-tool detected for per-vault keyring storage".to_string()
            } else {
                "No OS keyring detected (secret-tool missing). Install libsecret-tools or configure CTX_VAULT_PASSPHRASE_FILE / CTX_VAULT_KEY_CMD".to_string()
            },
        }
    }
}

/// Resolves the appropriate [`KeyProtector`] for `vault_dir`, failing closed if no secure
/// protector is available (never falls back to a hardcoded shared passphrase).
pub fn resolve_key_protector(
    vault_dir: &Path,
    options: &VaultAccessOptions,
) -> Result<Box<dyn KeyProtector>, ProtocolError> {
    if let Some(p) = options.explicit_passphrase.as_deref() {
        if !p.is_empty() {
            return Ok(passphrase_protector(p));
        }
    }
    if let Ok(env_p) = std::env::var("CTX_VAULT_PASSPHRASE") {
        if !env_p.is_empty() {
            return Ok(passphrase_protector(&env_p));
        }
    }
    if let Some((secret, _source)) = read_external_secret_source()? {
        return Ok(passphrase_protector(&secret));
    }

    #[cfg(windows)]
    {
        let _ = vault_dir;
        Ok(Box::new(DpapiKeyProtector))
    }

    #[cfg(target_os = "macos")]
    {
        let existing = vault_exists(vault_dir);
        Ok(Box::new(MacOsKeychainProtector::open_or_init(
            vault_dir, existing,
        )?))
    }

    #[cfg(all(not(windows), not(target_os = "macos")))]
    {
        let existing = vault_exists(vault_dir);
        if LinuxSecretServiceProtector::is_available() {
            if let Ok(prot) = LinuxSecretServiceProtector::open_or_init(vault_dir, existing) {
                return Ok(Box::new(prot));
            }
        }
        Err(ProtocolError::new(
            ErrorCode::Unauthorized,
            if existing {
                "cannot unlock vault without a keyring or passphrase. Set CTX_VAULT_PASSPHRASE_FILE, CTX_VAULT_KEY_CMD, or CTX_VAULT_PASSPHRASE, or unlock your OS secret service (never silently creates a new vault)"
            } else {
                "no OS keyring (secret-tool) is available to protect a new vault. Install libsecret-tools with an unlocked keyring, or set CTX_VAULT_PASSPHRASE_FILE / CTX_VAULT_KEY_CMD / CTX_VAULT_PASSPHRASE"
            },
        ))
    }
}

/// Opens the local vault using centralized discovery and key protection.
pub fn open_default_vault(
    options: &VaultAccessOptions,
) -> Result<(PathBuf, VaultStore), ProtocolError> {
    let vault_dir = resolve_vault_dir(options.explicit_vault_dir.as_deref())?;
    let protector = resolve_key_protector(&vault_dir, options)?;
    let store = VaultStore::open(&vault_dir, protector.as_ref(), VaultConfig::default())?;
    Ok((vault_dir, store))
}

/// Description of a detected legacy working-directory vault (`./.ctx-vault/ctx/vault`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LegacyVaultDetection {
    pub legacy_path: PathBuf,
    pub target_path: PathBuf,
    pub target_already_exists: bool,
    pub file_count: usize,
    pub total_bytes: u64,
}

/// Result of a verified atomic legacy vault migration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LegacyMigrationOutcome {
    pub migrated_from: PathBuf,
    pub migrated_to: PathBuf,
    pub recovery_backup_path: PathBuf,
    pub legacy_archive_path: PathBuf,
    pub verified_capsules: usize,
    pub verified_objects: usize,
    pub warning: String,
}

/// Detects a legacy working-directory vault (`./.ctx-vault/ctx/vault`) without scanning `$HOME`.
pub fn detect_legacy_cwd_vault(
    cwd: &Path,
    target_vault_dir: &Path,
) -> Result<Option<LegacyVaultDetection>, ProtocolError> {
    let legacy = cwd.join(".ctx-vault").join("ctx").join("vault");
    if !vault_exists(&legacy) {
        return Ok(None);
    }
    let canon_legacy = fs::canonicalize(&legacy).unwrap_or_else(|_| legacy.clone());
    let canon_target =
        fs::canonicalize(target_vault_dir).unwrap_or_else(|_| target_vault_dir.to_path_buf());
    if canon_legacy == canon_target {
        return Ok(None);
    }
    let (file_count, total_bytes) = dir_stats(&legacy);
    Ok(Some(LegacyVaultDetection {
        legacy_path: legacy,
        target_path: target_vault_dir.to_path_buf(),
        target_already_exists: vault_exists(target_vault_dir),
        file_count,
        total_bytes,
    }))
}

fn dir_stats(dir: &Path) -> (usize, u64) {
    let mut count = 0usize;
    let mut bytes = 0u64;
    let Ok(entries) = fs::read_dir(dir) else {
        return (0, 0);
    };
    for entry in entries.flatten() {
        let p = entry.path();
        if let Ok(md) = fs::symlink_metadata(&p) {
            if md.is_file() {
                count += 1;
                bytes = bytes.saturating_add(md.len());
            } else if md.is_dir() {
                let (c, b) = dir_stats(&p);
                count += c;
                bytes = bytes.saturating_add(b);
            }
        }
    }
    (count, bytes)
}

/// Safely migrates a legacy vault into `target_vault_dir` under `new_protector`:
/// 1. Refuses to silently merge if `target_vault_dir` already contains a vault.
/// 2. Opens the legacy vault (using `legacy_passphrase` or the retired shared fallback).
/// 3. Exports an encrypted verified recovery backup, restores into a staging copy under
///    `new_protector` (rotating the master key and re-encrypting envelopes), validates all
///    payload hashes via `check_health`, and atomically activates `target_vault_dir`.
/// 4. Archives the legacy path without deleting user data and warns that old backups remain sensitive.
pub fn migrate_legacy_vault(
    legacy_vault_dir: &Path,
    target_vault_dir: &Path,
    legacy_passphrase: Option<&str>,
    new_protector: &dyn KeyProtector,
) -> Result<LegacyMigrationOutcome, ProtocolError> {
    if !vault_exists(legacy_vault_dir) {
        return Err(ProtocolError::new(
            ErrorCode::NotFound,
            format!(
                "no legacy vault database found at '{}'",
                legacy_vault_dir.display()
            ),
        ));
    }
    if vault_exists(target_vault_dir) {
        return Err(ProtocolError::new(
            ErrorCode::RevisionConflict,
            format!(
                "destination vault '{}' already exists; ctx refuses to silently merge two vaults. Export one with `ctx export` or choose a separate --vault path",
                target_vault_dir.display()
            ),
        ));
    }

    let legacy_pass = legacy_passphrase.unwrap_or(LEGACY_SHARED_FALLBACK_PASSPHRASE);
    let legacy_prot = passphrase_protector(legacy_pass);
    let legacy_store = VaultStore::open(
        legacy_vault_dir,
        legacy_prot.as_ref(),
        VaultConfig::default(),
    )?;
    let pre_health = legacy_store.verify_vault()?;
    if !pre_health.damaged_objects.is_empty() || !pre_health.damaged_revisions.is_empty() {
        return Err(ProtocolError::new(
            ErrorCode::IntegrityMismatch,
            format!(
                "legacy vault failed integrity check before migration (damaged objects: {}, damaged revisions: {})",
                pre_health.damaged_objects.len(),
                pre_health.damaged_revisions.len()
            ),
        ));
    }

    let parent = target_vault_dir.parent().ok_or_else(|| {
        ProtocolError::new(
            ErrorCode::InvalidRequest,
            "destination vault path has no parent directory",
        )
    })?;
    fs::create_dir_all(parent).map_err(|e| {
        ProtocolError::new(
            ErrorCode::StorageUnavailable,
            format!("create destination parent: {e}"),
        )
    })?;

    let nonce = generate_random_secret_hex();
    let short_id = &nonce[..12];
    let staging_dir = parent.join(format!(".vault-migrate-staging-{short_id}"));
    let backup_path = parent.join(format!("legacy-migration-backup-{short_id}.ctxbackup"));
    let transfer_pass = generate_random_secret_hex();
    let fast_kdf = std::env::var("CTX_TEST_FAST_KDF").as_deref() == Ok("1");

    legacy_store.create_encrypted_backup(&backup_path, &transfer_pass, fast_kdf)?;
    drop(legacy_store);

    // Restore onto staging copy under the new platform protector (rotates master key + verifies hashes).
    let restored = VaultStore::restore_encrypted_backup(
        &backup_path,
        &staging_dir,
        &transfer_pass,
        new_protector,
        VaultConfig::default(),
        fast_kdf,
    )?;
    let post_health = restored.verify_vault()?;
    if !post_health.damaged_objects.is_empty() || !post_health.damaged_revisions.is_empty() {
        let _ = fs::remove_dir_all(&staging_dir);
        return Err(ProtocolError::new(
            ErrorCode::IntegrityMismatch,
            format!(
                "migrated staging copy failed verification (damaged objects: {}, damaged revisions: {})",
                post_health.damaged_objects.len(),
                post_health.damaged_revisions.len()
            ),
        ));
    }
    let verified_capsules = post_health.capsules_checked;
    let verified_objects = post_health.objects_checked;
    drop(restored);

    // Atomic activation into target_vault_dir.
    if target_vault_dir.exists() {
        let _ = fs::remove_dir_all(target_vault_dir);
    }
    fs::rename(&staging_dir, target_vault_dir).map_err(|e| {
        ProtocolError::new(
            ErrorCode::StorageUnavailable,
            format!(
                "atomic vault activation failed (staging preserved at '{}'): {e}",
                staging_dir.display()
            ),
        )
    })?;

    // Preserve legacy vault at a clearly labeled archived sibling path so rollback stays possible.
    let legacy_archive_path = legacy_vault_dir.with_file_name(format!("vault.migrated-{short_id}"));
    let _ = fs::rename(legacy_vault_dir, &legacy_archive_path);

    // Remove the transient ephemeral-key backup file now that the original legacy archive is preserved
    // and the new vault is verified & active; if user wants a user-passphrase backup, `ctx backup` creates one.
    let _ = fs::remove_file(&backup_path);

    Ok(LegacyMigrationOutcome {
        migrated_from: legacy_vault_dir.to_path_buf(),
        migrated_to: target_vault_dir.to_path_buf(),
        recovery_backup_path: legacy_archive_path.clone(),
        legacy_archive_path,
        verified_capsules,
        verified_objects,
        warning: "Your previous legacy vault folder was preserved as an archive for recovery; it may still be encrypted with the old shared fallback key and should be securely deleted once you verify your contexts.".to_string(),
    })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use crate::crypto::PassphraseKeyProtector;
    use crate::vault::RetentionClass;
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine;
    use ctx_protocol::manifest::{CaptureKind, Node, OriginRecord, PayloadDescriptor};
    use tempfile::TempDir;

    #[test]
    fn resolve_vault_dir_honors_explicit_then_env_then_platform() {
        let explicit = Path::new("/tmp/custom-explicit-vault");
        let resolved = resolve_vault_dir(Some(explicit)).expect("resolve explicit");
        assert_eq!(resolved, explicit);

        let platform = resolve_vault_dir(None).expect("resolve platform/env");
        assert!(!platform.as_os_str().is_empty());
    }

    #[test]
    fn legacy_vault_migration_verifies_rotates_and_refuses_silent_merge() {
        let tmp = TempDir::new().expect("tmp");
        let legacy_dir = tmp
            .path()
            .join("work")
            .join(".ctx-vault")
            .join("ctx")
            .join("vault");
        let target_dir = tmp.path().join("durable").join("vault");

        let legacy_prot = PassphraseKeyProtector::for_testing(LEGACY_SHARED_FALLBACK_PASSPHRASE);
        let store = VaultStore::open(&legacy_dir, &legacy_prot, VaultConfig::default())
            .expect("open legacy");
        let node = Node {
            id: "n1".into(),
            media_type: "text/plain".into(),
            payload: PayloadDescriptor::Inline {
                base64: STANDARD.encode(b"preserved across migration"),
            },
            origin: OriginRecord {
                actor: "local:test".into(),
                observed_at: "2026-12-18T00:00:00Z".into(),
                authenticated: Some(true),
                capture_kind: Some(CaptureKind::Verbatim),
                imported_from: None,
                extra: BTreeMap::new(),
            },
            schema_uri: None,
            extensions: None,
            extra: BTreeMap::new(),
        };
        let cap = store
            .create_capsule(
                "local:test",
                None,
                "local",
                None,
                vec![node],
                vec![],
                RetentionClass::from_db("standard"),
            )
            .expect("create");
        drop(store);

        let detected = detect_legacy_cwd_vault(&tmp.path().join("work"), &target_dir)
            .expect("detect")
            .expect("should detect legacy cwd vault");
        assert!(!detected.target_already_exists);
        assert!(detected.file_count >= 1);

        let new_prot = PassphraseKeyProtector::for_testing("brand-new-strong-key-2026");
        std::env::set_var("CTX_TEST_FAST_KDF", "1");
        let outcome = migrate_legacy_vault(
            &legacy_dir,
            &target_dir,
            Some(LEGACY_SHARED_FALLBACK_PASSPHRASE),
            &new_prot,
        )
        .expect("migrate");
        assert_eq!(outcome.verified_capsules, 1);
        assert!(outcome.legacy_archive_path.exists());

        // Old shared fallback key must NOT unlock the newly migrated vault!
        assert!(VaultStore::open(&target_dir, &legacy_prot, VaultConfig::default()).is_err());

        // New key unlocks and preserves exact capsule data.
        let migrated = VaultStore::open(&target_dir, &new_prot, VaultConfig::default())
            .expect("open migrated with new key");
        let list = migrated.list_capsules(false).expect("list");
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].id, cap.id);
        drop(migrated);

        // Attempting to migrate again into an existing target must fail closed (never merge silently).
        let second_legacy = tmp.path().join("second-legacy");
        let s2 = VaultStore::open(&second_legacy, &legacy_prot, VaultConfig::default())
            .expect("open second");
        drop(s2);
        let merge_err = migrate_legacy_vault(
            &second_legacy,
            &target_dir,
            Some(LEGACY_SHARED_FALLBACK_PASSPHRASE),
            &new_prot,
        )
        .expect_err("must refuse silent merge");
        assert_eq!(merge_err.code, ErrorCode::RevisionConflict);
    }
}
