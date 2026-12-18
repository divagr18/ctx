#![forbid(unsafe_code)]

//! Installation diagnostics (`ctx doctor`), safe repair (`--fix`), redacted support reports
//! (`--report`), and channel-aware update guidance (`ctx update`) (Phases 5.3 & 7).
//!
//! Guarantees:
//! - Read-only by default: NEVER creates a vault directory or `SQLite` file.
//! - Offline by default: NEVER opens network sockets unless `--online` is explicitly requested.
//! - Redacted support reports strip usernames, home paths, URLs with tokens, and secrets.
//! - `--fix` restricts repairs to owned metadata only (never rotates keys, resets vaults,
//!   alters security policy, or deletes unknown/Cargo binaries).

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use ctx_protocol::error::{ErrorCode, ProtocolError};
use ctx_store::vault_access::{
    detect_legacy_cwd_vault, platform_data_dir, probe_key_provider, resolve_vault_dir, vault_exists,
};
use ctx_transfer::config::{DefaultShareMode, ShareConfig};
use ctx_transfer::transport::check_endpoint_connectivity;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::preview::detect_clipboard_provider;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckStatus {
    Healthy,
    Optional,
    Degraded,
    Blocking,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DoctorCheck {
    pub id: String,
    pub status: CheckStatus,
    pub summary: String,
    pub detail: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_action: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InstallManifestInfo {
    pub channel: String,
    pub version: Option<String>,
    pub install_root: Option<PathBuf>,
    pub bin_dir: Option<PathBuf>,
    pub manifest_path: Option<PathBuf>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DoctorReport {
    pub version: String,
    pub os: String,
    pub arch: String,
    pub current_exe: String,
    pub channel: String,
    pub overall_status: CheckStatus,
    pub has_blocking: bool,
    pub checks: Vec<DoctorCheck>,
}

/// Discovers install metadata (`install-manifest.json`) and detects package channel.
pub fn detect_install_info() -> InstallManifestInfo {
    if let Ok(ch) = std::env::var("CTX_INSTALL_CHANNEL") {
        if !ch.trim().is_empty() {
            return InstallManifestInfo {
                channel: ch.trim().to_string(),
                version: Some(env!("CARGO_PKG_VERSION").to_string()),
                install_root: None,
                bin_dir: std::env::current_exe()
                    .ok()
                    .and_then(|p| p.parent().map(Path::to_path_buf)),
                manifest_path: None,
            };
        }
    }

    let current_exe = std::env::current_exe().ok();
    let mut candidates = Vec::new();
    if let Some(exe) = &current_exe {
        if let Some(bin_dir) = exe.parent() {
            candidates.push(bin_dir.join("install-manifest.json"));
            if let Some(root) = bin_dir.parent() {
                candidates.push(root.join("install-manifest.json"));
            }
        }
    }
    if let Ok(data_dir) = platform_data_dir() {
        candidates.push(data_dir.join("install-manifest.json"));
        candidates.push(data_dir.join("install").join("install-manifest.json"));
    }
    #[cfg(windows)]
    if let Some(local) = std::env::var_os("LOCALAPPDATA") {
        candidates.push(
            PathBuf::from(local)
                .join("Programs")
                .join("ctx")
                .join("install-manifest.json"),
        );
    }

    for path in candidates {
        if let Ok(raw) = fs::read_to_string(&path) {
            if let Ok(val) = serde_json::from_str::<Value>(&raw) {
                let channel = val
                    .get("channel")
                    .and_then(Value::as_str)
                    .unwrap_or("direct")
                    .to_string();
                let version = val
                    .get("version")
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned);
                let install_root = val
                    .get("installRoot")
                    .and_then(Value::as_str)
                    .map(PathBuf::from);
                let bin_dir = val.get("binDir").and_then(Value::as_str).map(PathBuf::from);
                return InstallManifestInfo {
                    channel,
                    version,
                    install_root,
                    bin_dir,
                    manifest_path: Some(path),
                };
            }
        }
    }

    // Heuristic channel detection from executable path when no manifest exists.
    let exe_str = current_exe
        .as_ref()
        .map(|p| p.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    let channel = if exe_str.contains("homebrew") || exe_str.contains("/cellar/") {
        "homebrew"
    } else if exe_str.contains("winget") {
        "winget"
    } else if exe_str.contains("node_modules") {
        "npm"
    } else if exe_str.contains(".cargo") {
        "cargo"
    } else {
        "direct"
    };

    InstallManifestInfo {
        channel: channel.to_string(),
        version: Some(env!("CARGO_PKG_VERSION").to_string()),
        install_root: current_exe
            .as_ref()
            .and_then(|p| p.parent().and_then(Path::parent).map(Path::to_path_buf)),
        bin_dir: current_exe
            .as_ref()
            .and_then(|p| p.parent().map(Path::to_path_buf)),
        manifest_path: None,
    }
}

/// Finds all `ctx` executables currently visible on `PATH`.
pub fn find_path_winners() -> Vec<PathBuf> {
    let output = if cfg!(windows) {
        Command::new("where.exe").arg("ctx").output()
    } else {
        Command::new("which").args(["-a", "ctx"]).output()
    };
    let Ok(out) = output else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    let mut found = Vec::new();
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let trimmed = line.trim();
        if !trimmed.is_empty() {
            let p = PathBuf::from(trimmed);
            if p.is_file() && !found.contains(&p) {
                found.push(p);
            }
        }
    }
    found
}

/// Resolves a bundled helper binary (`ctx-mcp`, `ctx-native-host`, `ctx-daemon`, `ctx-share-server`)
/// adjacent to the running `ctx` executable or on `PATH`.
pub fn find_helper_binary(base_name: &str) -> Option<PathBuf> {
    let exe_name = if cfg!(windows) {
        format!("{base_name}.exe")
    } else {
        base_name.to_string()
    };
    if let Ok(cur) = std::env::current_exe() {
        if let Some(dir) = cur.parent() {
            let sibling = dir.join(&exe_name);
            if sibling.is_file() {
                return Some(sibling);
            }
        }
    }
    let info = detect_install_info();
    if let Some(bin_dir) = info.bin_dir {
        let candidate = bin_dir.join(&exe_name);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    let which_out = if cfg!(windows) {
        Command::new("where.exe").arg(&exe_name).output()
    } else {
        Command::new("which").arg(&exe_name).output()
    };
    if let Ok(out) = which_out {
        if out.status.success() {
            if let Some(first) = String::from_utf8_lossy(&out.stdout).lines().next() {
                let p = PathBuf::from(first.trim());
                if p.is_file() {
                    return Some(p);
                }
            }
        }
    }
    None
}

/// Executes all local (and optional `--online`) diagnostics without mutating vaults or config.
pub fn run_doctor_checks(
    explicit_vault: Option<&Path>,
    explicit_passphrase: Option<&str>,
    online: bool,
) -> DoctorReport {
    let version = env!("CARGO_PKG_VERSION").to_string();
    let current_exe =
        std::env::current_exe().map_or_else(|_| "unknown".to_string(), |p| p.display().to_string());
    let install = detect_install_info();
    let mut checks = Vec::new();

    // 1. PATH winner and duplicate installation check.
    let winners = find_path_winners();
    let cur_canon = std::env::current_exe()
        .ok()
        .and_then(|p| fs::canonicalize(p).ok());
    if winners.is_empty() {
        checks.push(DoctorCheck {
            id: "path_resolution".into(),
            status: CheckStatus::Degraded,
            summary: "ctx is not on PATH in this shell".into(),
            detail: format!("Running directly from {current_exe}"),
            next_action: Some(
                "Add the ctx bin directory to PATH or open a fresh shell after installation."
                    .into(),
            ),
        });
    } else {
        let first_canon = fs::canonicalize(&winners[0]).unwrap_or_else(|_| winners[0].clone());
        let matches_current = cur_canon.as_ref().is_none_or(|c| c == &first_canon);
        if !matches_current {
            checks.push(DoctorCheck {
                id: "path_resolution".into(),
                status: CheckStatus::Blocking,
                summary: "Another ctx executable wins PATH ahead of this binary".into(),
                detail: format!(
                    "PATH winner: {} | Current binary: {}",
                    winners[0].display(),
                    current_exe
                ),
                next_action: Some(
                    "Remove the stale copy or place your preferred ctx bin directory earlier on PATH."
                        .into(),
                ),
            });
        } else if winners.len() > 1 {
            let list = winners
                .iter()
                .map(|p| p.display().to_string())
                .collect::<Vec<_>>()
                .join(", ");
            checks.push(DoctorCheck {
                id: "path_resolution".into(),
                status: CheckStatus::Degraded,
                summary: format!("{} ctx executables found on PATH", winners.len()),
                detail: format!("Winner: {} | All: {list}", winners[0].display()),
                next_action: Some(
                    "Uninstall older copies so upgrades always affect the PATH winner.".into(),
                ),
            });
        } else {
            checks.push(DoctorCheck {
                id: "path_resolution".into(),
                status: CheckStatus::Healthy,
                summary: format!(
                    "PATH resolves cleanly to {} (channel: {})",
                    winners[0].display(),
                    install.channel
                ),
                detail: format!(
                    "ctx v{version} ({}/{})",
                    std::env::consts::OS,
                    std::env::consts::ARCH
                ),
                next_action: None,
            });
        }
    }

    // 2. Vault path discovery (strictly read-only: NEVER creates a vault!).
    let vault_res = resolve_vault_dir(explicit_vault);
    let vault_dir_opt = vault_res.as_ref().ok().cloned();
    match &vault_res {
        Ok(dir) => {
            if vault_exists(dir) {
                checks.push(DoctorCheck {
                    id: "vault_location".into(),
                    status: CheckStatus::Healthy,
                    summary: "Encrypted vault found".into(),
                    detail: format!("Path: {}", dir.display()),
                    next_action: None,
                });
            } else {
                checks.push(DoctorCheck {
                    id: "vault_location".into(),
                    status: CheckStatus::Healthy,
                    summary: "Vault not yet initialized (created automatically on first capture or receive)".into(),
                    detail: format!("Planned durable path: {}", dir.display()),
                    next_action: Some("Run `ctx \"hello\"` or `ctx receive <code>` to initialize.".into()),
                });
            }

            if let Ok(cwd) = std::env::current_dir() {
                if let Ok(Some(legacy)) = detect_legacy_cwd_vault(&cwd, dir) {
                    checks.push(DoctorCheck {
                        id: "legacy_vault".into(),
                        status: CheckStatus::Degraded,
                        summary: "Legacy working-directory vault detected".into(),
                        detail: format!(
                            "Found legacy vault at {} ({} files)",
                            legacy.legacy_path.display(),
                            legacy.file_count
                        ),
                        next_action: Some(
                            "Run `ctx migrate-vault` to preview safe migration into your durable per-user vault."
                                .into(),
                        ),
                    });
                }
            }
        }
        Err(e) => {
            checks.push(DoctorCheck {
                id: "vault_location".into(),
                status: CheckStatus::Blocking,
                summary: "Cannot determine durable vault directory".into(),
                detail: e.message.clone(),
                next_action: Some("Set CTX_VAULT_DIR to a writable per-user directory.".into()),
            });
        }
    }

    // 3. Key provider readiness.
    let key_info = probe_key_provider(explicit_passphrase);
    checks.push(DoctorCheck {
        id: "key_provider".into(),
        status: if key_info.available {
            CheckStatus::Healthy
        } else {
            CheckStatus::Blocking
        },
        summary: format!("{} ({})", key_info.source, key_info.kind),
        detail: key_info.detail,
        next_action: if key_info.available {
            None
        } else {
            Some(
                "Unlock your OS keyring or set CTX_VAULT_PASSPHRASE_FILE / CTX_VAULT_KEY_CMD."
                    .into(),
            )
        },
    });

    // 4. Clipboard provider availability.
    let clip = detect_clipboard_provider();
    checks.push(DoctorCheck {
        id: "clipboard".into(),
        status: if clip.available {
            CheckStatus::Healthy
        } else {
            CheckStatus::Degraded
        },
        summary: if clip.available {
            format!("Clipboard ready ({}, {})", clip.provider, clip.environment)
        } else {
            format!("Clipboard unavailable ({})", clip.environment)
        },
        detail: if clip.supports_images {
            "Supports UTF-8 text and image capture".into()
        } else {
            "Supports UTF-8 text only".into()
        },
        next_action: clip.remediation,
    });

    // 5. Bundled helper binaries (optional for core local CLI use).
    let mcp = find_helper_binary("ctx-mcp");
    let native_host = find_helper_binary("ctx-native-host");
    let daemon = find_helper_binary("ctx-daemon");
    let found_helpers: Vec<String> = [
        mcp.as_ref().map(|p| format!("ctx-mcp={}", p.display())),
        native_host
            .as_ref()
            .map(|p| format!("ctx-native-host={}", p.display())),
        daemon
            .as_ref()
            .map(|p| format!("ctx-daemon={}", p.display())),
    ]
    .into_iter()
    .flatten()
    .collect();
    checks.push(DoctorCheck {
        id: "helpers".into(),
        status: if mcp.is_some() {
            CheckStatus::Healthy
        } else {
            CheckStatus::Optional
        },
        summary: format!("{} helper binary(ies) discovered", found_helpers.len()),
        detail: if found_helpers.is_empty() {
            "No optional helpers adjacent to ctx (core CLI works standalone)".into()
        } else {
            found_helpers.join(" | ")
        },
        next_action: if mcp.is_none() {
            Some(
                "Reinstall a full ctx archive to enable `ctx connect` for MCP/browser hosts."
                    .into(),
            )
        } else {
            None
        },
    });

    // 6. Sharing configuration (strictly offline unless --online is passed).
    if let Some(vdir) = &vault_dir_opt {
        match ShareConfig::load(vdir) {
            Ok(cfg) => {
                let mode_str = match cfg.default_mode {
                    DefaultShareMode::Folder => "folder (offline)",
                    DefaultShareMode::Internet => "internet",
                };
                if cfg.internet_disabled_by_policy {
                    checks.push(DoctorCheck {
                        id: "sharing".into(),
                        status: CheckStatus::Optional,
                        summary: "Internet sharing disabled by local/managed policy".into(),
                        detail: "Local folder shares and .ctxpack export remain available.".into(),
                        next_action: None,
                    });
                } else if let Some(url) = &cfg.rendezvous_url {
                    if online {
                        let probe = tokio::runtime::Builder::new_current_thread()
                            .enable_all()
                            .build()
                            .map_err(|e| {
                                ProtocolError::new(ErrorCode::InternalError, format!("rt: {e}"))
                            })
                            .and_then(|rt| {
                                rt.block_on(check_endpoint_connectivity(
                                    url,
                                    Duration::from_secs(6),
                                ))
                            });
                        match probe {
                            Ok(ms) => checks.push(DoctorCheck {
                                id: "sharing".into(),
                                status: CheckStatus::Healthy,
                                summary: format!("Relay reachable ({ms} ms, mode: {mode_str})"),
                                detail: format!("Endpoint: {url} (relay_only={})", cfg.relay_only),
                                next_action: None,
                            }),
                            Err(e) => checks.push(DoctorCheck {
                                id: "sharing".into(),
                                status: CheckStatus::Degraded,
                                summary: format!("Configured relay unreachable ({url})"),
                                detail: e.message,
                                next_action: Some(
                                    "Check network connectivity, or use `ctx share --folder` / `ctx export` offline."
                                        .into(),
                                ),
                            }),
                        }
                    } else {
                        checks.push(DoctorCheck {
                            id: "sharing".into(),
                            status: CheckStatus::Healthy,
                            summary: format!("Sharing configured (mode: {mode_str})"),
                            detail: format!(
                                "Relay: {url} (not probed offline; pass --online to test)"
                            ),
                            next_action: None,
                        });
                    }
                } else {
                    checks.push(DoctorCheck {
                        id: "sharing".into(),
                        status: CheckStatus::Optional,
                        summary: "Offline-only mode (no online share relay configured)".into(),
                        detail: "Local capture, recall, copy, folder share, and .ctxpack export work with zero network access.".into(),
                        next_action: Some(
                            "Optional: run `ctx config use-public-relay` or `ctx config set rendezvous-url wss://<host>` for internet sharing."
                                .into(),
                        ),
                    });
                }
            }
            Err(e) => {
                checks.push(DoctorCheck {
                    id: "sharing".into(),
                    status: CheckStatus::Degraded,
                    summary: "share-config.json could not be parsed".into(),
                    detail: e.message,
                    next_action: Some(
                        "Inspect or repair share-config.json in your vault directory.".into(),
                    ),
                });
            }
        }
    }

    let has_blocking = checks.iter().any(|c| c.status == CheckStatus::Blocking);
    let has_degraded = checks.iter().any(|c| c.status == CheckStatus::Degraded);
    let overall_status = if has_blocking {
        CheckStatus::Blocking
    } else if has_degraded {
        CheckStatus::Degraded
    } else {
        CheckStatus::Healthy
    };

    DoctorReport {
        version,
        os: std::env::consts::OS.to_string(),
        arch: std::env::consts::ARCH.to_string(),
        current_exe,
        channel: install.channel,
        overall_status,
        has_blocking,
        checks,
    }
}

/// Safe repair action candidate for `ctx doctor --fix`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SafeRepairAction {
    pub id: String,
    pub description: String,
    pub target_path: PathBuf,
}

/// Identifies strictly safe, owned metadata repairs (never touches keys, vaults, security policy,
/// or unknown/Cargo binaries).
pub fn plan_safe_repairs() -> Vec<SafeRepairAction> {
    let mut actions = Vec::new();
    let info = detect_install_info();
    if info.manifest_path.is_none() {
        if let Some(root) = &info.install_root {
            if root.exists()
                && !root
                    .to_string_lossy()
                    .to_ascii_lowercase()
                    .contains(".cargo")
            {
                actions.push(SafeRepairAction {
                    id: "write_install_manifest".into(),
                    description: "Create missing owned install-manifest.json metadata".into(),
                    target_path: root.join("install-manifest.json"),
                });
            }
        }
    }
    actions
}

/// Applies safe metadata repairs after confirmation, creating timestamped backups first.
pub fn apply_safe_repairs(actions: &[SafeRepairAction]) -> Result<Vec<String>, ProtocolError> {
    let mut applied = Vec::new();
    let info = detect_install_info();
    let exe = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("ctx"));
    for act in actions {
        if act.id == "write_install_manifest" {
            if act.target_path.exists() {
                let backup = act.target_path.with_extension("json.ctx-backup");
                let _ = fs::copy(&act.target_path, &backup);
            }
            let body = json!({
                "schemaVersion": 1,
                "channel": info.channel,
                "version": env!("CARGO_PKG_VERSION"),
                "installRoot": info.install_root,
                "binDir": exe.parent(),
                "entryPoint": exe,
                "repairedBy": "ctx doctor --fix"
            });
            fs::write(
                &act.target_path,
                serde_json::to_string_pretty(&body).unwrap_or_default(),
            )
            .map_err(|e| {
                ProtocolError::new(
                    ErrorCode::StorageUnavailable,
                    format!("write {}: {e}", act.target_path.display()),
                )
            })?;
            applied.push(format!("Wrote {}", act.target_path.display()));
        }
    }
    Ok(applied)
}

/// Scrubs usernames, home directories, URLs with tokens/fragments, and secrets from a doctor
/// report so it is safe to share in issue trackers (Phase 7.3).
pub fn redact_support_report(report: &DoctorReport) -> String {
    let mut raw = serde_json::to_string_pretty(report).unwrap_or_default();

    // Redact home / user profile paths and usernames.
    for var in [
        "USERPROFILE",
        "HOME",
        "LOCALAPPDATA",
        "APPDATA",
        "USERNAME",
        "USER",
    ] {
        if let Ok(val) = std::env::var(var) {
            let trimmed = val.trim();
            if trimmed.len() >= 3 {
                let placeholder = match var {
                    "USERPROFILE" | "HOME" => "<HOME>",
                    "LOCALAPPDATA" => "<LOCALAPPDATA>",
                    "APPDATA" => "<APPDATA>",
                    _ => "<USER>",
                };
                raw = raw.replace(trimmed, placeholder);
                // Also handle JSON-escaped backslashes on Windows.
                let escaped = trimmed.replace('\\', "\\\\");
                raw = raw.replace(&escaped, placeholder);
            }
        }
    }

    // Never include any environment passphrase value even if it appeared in a path or diagnostic.
    for secret_var in ["CTX_VAULT_PASSPHRASE", "CTX_VAULT_KEY_CMD"] {
        if let Ok(val) = std::env::var(secret_var) {
            if !val.trim().is_empty() {
                raw = raw.replace(val.trim(), "[REDACTED_SECRET]");
            }
        }
    }

    // Strip URL query strings and fragments (`?token=...` / `#k=...`).
    let mut cleaned = String::with_capacity(raw.len());
    for line in raw.lines() {
        if line.contains("http://")
            || line.contains("https://")
            || line.contains("wss://")
            || line.contains("ctxlink://")
        {
            let scrubbed = line
                .split_whitespace()
                .map(|tok| {
                    if tok.contains("://") {
                        let base = tok.split(['?', '#']).next().unwrap_or(tok);
                        if base.len() < tok.len() {
                            format!("{base}<REDACTED_PARAMS>\"")
                        } else {
                            tok.to_string()
                        }
                    } else {
                        tok.to_string()
                    }
                })
                .collect::<Vec<_>>()
                .join(" ");
            cleaned.push_str(&scrubbed);
        } else {
            cleaned.push_str(line);
        }
        cleaned.push('\n');
    }
    cleaned
}

/// Channel-aware update guidance (`ctx update`) (Phase 5.3).
/// Never overwrites manager-owned files (`npm`, `homebrew`, `winget`, `cargo`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateGuidance {
    pub current_version: String,
    pub channel: String,
    pub manager_owned: bool,
    pub command: String,
    pub note: String,
}

pub fn build_update_guidance(manifest_url: Option<&str>) -> UpdateGuidance {
    let info = detect_install_info();
    let current_version = env!("CARGO_PKG_VERSION").to_string();
    match info.channel.as_str() {
        "npm" => UpdateGuidance {
            current_version,
            channel: "npm".into(),
            manager_owned: true,
            command: "npm install -g @divagr18/ctx@latest".into(),
            note: "This installation is managed by npm; ctx will not overwrite manager-owned files directly.".into(),
        },
        "homebrew" => UpdateGuidance {
            current_version,
            channel: "homebrew".into(),
            manager_owned: true,
            command: "brew upgrade divagr18/tap/ctx".into(),
            note: "This installation is managed by Homebrew; use brew to upgrade cleanly.".into(),
        },
        "winget" => UpdateGuidance {
            current_version,
            channel: "winget".into(),
            manager_owned: true,
            command: "winget upgrade --id divagr18.ctx".into(),
            note: "This installation is managed by WinGet; use winget to upgrade cleanly.".into(),
        },
        "cargo" | "source" => UpdateGuidance {
            current_version,
            channel: info.channel,
            manager_owned: true,
            command: if cfg!(windows) {
                "git pull && cargo build --workspace --release --locked && .\\packaging\\install-windows.ps1".into()
            } else {
                "git pull && cargo install --path crates/cli --locked".into()
            },
            note: "This installation was built from source or Cargo; rebuild from your checkout or switch to a release channel.".into(),
        },
        _ => {
            let cmd = if cfg!(windows) {
                if let Some(url) = manifest_url {
                    format!("& .\\packaging\\install.ps1 -ManifestUrl \"{url}\"")
                } else {
                    "irm https://raw.githubusercontent.com/divagr18/ctx/main/packaging/install.ps1 | iex".into()
                }
            } else if let Some(url) = manifest_url {
                format!("sh packaging/install.sh --manifest-url \"{url}\"")
            } else {
                "curl -fsSL https://raw.githubusercontent.com/divagr18/ctx/main/packaging/install.sh | sh".into()
            };
            UpdateGuidance {
                current_version,
                channel: info.channel,
                manager_owned: false,
                command: cmd,
                note: "Direct release installations upgrade side-by-side and verify SHA-256 checksums before activation, preserving your vault.".into(),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn doctor_read_never_creates_vault_and_redacts_secrets_from_report() {
        let tmp = TempDir::new().expect("tmp");
        let missing_vault = tmp.path().join("uninitialized-vault");
        let canary = "super-secret-doctor-canary-4410";
        std::env::set_var("CTX_VAULT_PASSPHRASE", canary);

        let report = run_doctor_checks(Some(&missing_vault), Some(canary), false);
        assert!(
            !missing_vault.exists(),
            "ctx doctor must never create a vault directory on diagnostic read"
        );
        let redacted = redact_support_report(&report);
        assert!(!redacted.contains(canary));
    }
}
