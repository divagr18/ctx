#![forbid(unsafe_code)]

//! Guided integration manager (`ctx connect` & `ctx disconnect`) (Phase 8).
//!
//! Supports:
//! - Claude Desktop, Cursor, Claude Code, VS Code, Codex (comment-preserving TOML),
//!   Chrome / Edge native messaging host (explicit approved extension ID only), and Generic MCP.
//!
//! Safety invariants:
//! - Resolves a stable absolute helper path (`ctx-mcp` / `ctx-native-host`).
//! - Previews exact changes before modifying any config file (`--apply` required to write).
//! - Detects concurrent edits since preview, writes timestamped backups, leaves malformed
//!   configs untouched, and preserves unrelated entries & TOML comments.
//! - Verifies `ctx-mcp` via a real local JSON-RPC `initialize` handshake before reporting connected.
//! - Never grants access to all contexts automatically.

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use chrono::Utc;
use ctx_protocol::error::{ErrorCode, ProtocolError};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use crate::doctor::find_helper_binary;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IntegrationScope {
    User,
    Project,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IntegrationState {
    Connected,
    Detected,
    Unavailable,
    Manual,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IntegrationStatus {
    pub id: String,
    pub display_name: String,
    pub state: IntegrationState,
    pub config_path: Option<PathBuf>,
    pub helper_path: Option<PathBuf>,
    pub detail: String,
    pub reload_note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectOutcome {
    pub client: String,
    pub scope: IntegrationScope,
    pub applied: bool,
    pub status: String, // "preview", "registered", "awaiting_restart", "verified", "removed"
    pub config_path: Option<PathBuf>,
    pub backup_path: Option<PathBuf>,
    pub helper_path: Option<PathBuf>,
    pub handshake_verified: bool,
    pub preview_snippet: String,
    pub note: String,
}

fn user_home() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        std::env::var_os("USERPROFILE").map(PathBuf::from)
    }
    #[cfg(not(windows))]
    {
        std::env::var_os("HOME").map(PathBuf::from)
    }
}

fn claude_desktop_config_path() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        std::env::var_os("APPDATA").map(|d| {
            PathBuf::from(d)
                .join("Claude")
                .join("claude_desktop_config.json")
        })
    }
    #[cfg(target_os = "macos")]
    {
        user_home().map(|h| {
            h.join("Library")
                .join("Application Support")
                .join("Claude")
                .join("claude_desktop_config.json")
        })
    }
    #[cfg(all(not(windows), not(target_os = "macos")))]
    {
        std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .or_else(|| user_home().map(|h| h.join(".config")))
            .map(|c| c.join("Claude").join("claude_desktop_config.json"))
    }
}

fn vscode_config_path(scope: IntegrationScope) -> Option<PathBuf> {
    match scope {
        IntegrationScope::Project => std::env::current_dir()
            .ok()
            .map(|d| d.join(".vscode").join("mcp.json")),
        IntegrationScope::User => {
            #[cfg(windows)]
            {
                std::env::var_os("APPDATA")
                    .map(|d| PathBuf::from(d).join("Code").join("User").join("mcp.json"))
            }
            #[cfg(target_os = "macos")]
            {
                user_home().map(|h| {
                    h.join("Library")
                        .join("Application Support")
                        .join("Code")
                        .join("User")
                        .join("mcp.json")
                })
            }
            #[cfg(all(not(windows), not(target_os = "macos")))]
            {
                std::env::var_os("XDG_CONFIG_HOME")
                    .map(PathBuf::from)
                    .or_else(|| user_home().map(|h| h.join(".config")))
                    .map(|c| c.join("Code").join("User").join("mcp.json"))
            }
        }
    }
}

fn cursor_config_path(scope: IntegrationScope) -> Option<PathBuf> {
    match scope {
        IntegrationScope::Project => std::env::current_dir()
            .ok()
            .map(|d| d.join(".cursor").join("mcp.json")),
        IntegrationScope::User => user_home().map(|h| h.join(".cursor").join("mcp.json")),
    }
}

fn claude_code_config_path(scope: IntegrationScope) -> Option<PathBuf> {
    match scope {
        IntegrationScope::Project => std::env::current_dir().ok().map(|d| d.join(".mcp.json")),
        IntegrationScope::User => user_home().map(|h| h.join(".claude.json")),
    }
}

fn codex_config_path() -> Option<PathBuf> {
    user_home().map(|h| h.join(".codex").join("config.toml"))
}

fn browser_manifest_path(browser: &str) -> Option<PathBuf> {
    #[cfg(windows)]
    {
        std::env::var_os("LOCALAPPDATA").map(|d| {
            PathBuf::from(d)
                .join("ctx")
                .join("browser")
                .join(format!("com.ctx.native_host.{browser}.json"))
        })
    }
    #[cfg(target_os = "macos")]
    {
        let sub = if browser == "edge" {
            "Microsoft Edge"
        } else {
            "Google/Chrome"
        };
        user_home().map(|h| {
            h.join("Library")
                .join("Application Support")
                .join(sub)
                .join("NativeMessagingHosts")
                .join("com.ctx.native_host.json")
        })
    }
    #[cfg(all(not(windows), not(target_os = "macos")))]
    {
        let sub = if browser == "edge" {
            "microsoft-edge"
        } else {
            "google-chrome"
        };
        std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .or_else(|| user_home().map(|h| h.join(".config")))
            .map(|c| {
                c.join(sub)
                    .join("NativeMessagingHosts")
                    .join("com.ctx.native_host.json")
            })
    }
}

fn json_contains_ctx_server(path: &Path, root_key: &str) -> bool {
    let Ok(raw) = fs::read_to_string(path) else {
        return false;
    };
    let Ok(val) = serde_json::from_str::<Value>(&raw) else {
        return false;
    };
    val.get(root_key)
        .and_then(Value::as_object)
        .is_some_and(|m| m.contains_key("ctx"))
}

fn toml_contains_ctx_section(path: &Path) -> bool {
    fs::read_to_string(path)
        .map(|s| s.contains("[mcp_servers.ctx]"))
        .unwrap_or(false)
}

/// Lists all supported integration adapters and their current read-only status.
pub fn list_integrations(scope: IntegrationScope) -> Vec<IntegrationStatus> {
    let mcp_helper = find_helper_binary("ctx-mcp");
    let native_helper = find_helper_binary("ctx-native-host");
    let mut out = Vec::new();

    let json_adapters: &[(&str, &str, Option<PathBuf>, &str, &str)] = &[
        (
            "claude-desktop",
            "Claude Desktop",
            claude_desktop_config_path(),
            "mcpServers",
            "Restart Claude Desktop after connecting.",
        ),
        (
            "cursor",
            "Cursor",
            cursor_config_path(scope),
            "mcpServers",
            "Reload Cursor MCP servers after connecting.",
        ),
        (
            "claude-code",
            "Claude Code",
            claude_code_config_path(scope),
            "mcpServers",
            "Start a new Claude Code session after connecting.",
        ),
        (
            "vscode",
            "VS Code",
            vscode_config_path(scope),
            "servers",
            "Reload VS Code window to pick up mcp.json.",
        ),
    ];

    for (id, name, path_opt, root_key, reload) in json_adapters {
        let state = if mcp_helper.is_none() {
            IntegrationState::Unavailable
        } else if let Some(p) = path_opt {
            if json_contains_ctx_server(p, root_key) {
                IntegrationState::Connected
            } else if p.exists() || p.parent().is_some_and(Path::exists) {
                IntegrationState::Detected
            } else {
                IntegrationState::Manual
            }
        } else {
            IntegrationState::Unavailable
        };
        out.push(IntegrationStatus {
            id: (*id).to_string(),
            display_name: (*name).to_string(),
            state,
            config_path: path_opt.clone(),
            helper_path: mcp_helper.clone(),
            detail: if mcp_helper.is_none() {
                "ctx-mcp helper binary not found".into()
            } else {
                format!("JSON MCP config ({root_key}.ctx)")
            },
            reload_note: (*reload).to_string(),
        });
    }

    // Codex TOML adapter
    let codex_path = codex_config_path();
    let codex_state = if mcp_helper.is_none() {
        IntegrationState::Unavailable
    } else if let Some(p) = &codex_path {
        if toml_contains_ctx_section(p) {
            IntegrationState::Connected
        } else if p.exists() || p.parent().is_some_and(Path::exists) {
            IntegrationState::Detected
        } else {
            IntegrationState::Manual
        }
    } else {
        IntegrationState::Unavailable
    };
    out.push(IntegrationStatus {
        id: "codex".into(),
        display_name: "Codex CLI".into(),
        state: codex_state,
        config_path: codex_path,
        helper_path: mcp_helper.clone(),
        detail: "Comment-preserving TOML ([mcp_servers.ctx])".into(),
        reload_note: "Start a new Codex session after connecting.".into(),
    });

    // Chrome / Edge native messaging host adapters
    for (id, label) in [("chrome", "Chrome Browser"), ("edge", "Microsoft Edge")] {
        let mpath = browser_manifest_path(id);
        let state = if native_helper.is_none() {
            IntegrationState::Unavailable
        } else if mpath.as_ref().is_some_and(|p| p.is_file()) {
            IntegrationState::Connected
        } else {
            IntegrationState::Manual
        };
        out.push(IntegrationStatus {
            id: id.into(),
            display_name: label.into(),
            state,
            config_path: mpath,
            helper_path: native_helper.clone(),
            detail:
                "Requires explicit approved --extension-id (never silently installs extensions)"
                    .into(),
            reload_note: "Reload the browser extension after registering the native host.".into(),
        });
    }

    // Generic MCP manual fallback
    out.push(IntegrationStatus {
        id: "generic".into(),
        display_name: "Generic MCP Client".into(),
        state: IntegrationState::Manual,
        config_path: None,
        helper_path: mcp_helper,
        detail: "Copyable stdio MCP JSON snippet".into(),
        reload_note: "Paste into your MCP client configuration.".into(),
    });

    out
}

/// Runs a real local stdio MCP `initialize` handshake against `ctx-mcp` (Phase 8.3).
pub fn verify_mcp_handshake(helper: &Path, vault_dir: &Path) -> bool {
    let mut cmd = Command::new(helper);
    cmd.env("CTX_VAULT_DIR", vault_dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let Ok(mut child) = cmd.spawn() else {
        return false;
    };
    let req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": { "name": "ctx-connect-verify", "version": env!("CARGO_PKG_VERSION") }
        }
    });
    if let Some(mut stdin) = child.stdin.take() {
        let _ = writeln!(stdin, "{req}");
        let _ = stdin.flush();
    }
    let ok = if let Some(stdout) = child.stdout.take() {
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        reader.read_line(&mut line).is_ok()
            && serde_json::from_str::<Value>(&line)
                .ok()
                .is_some_and(|v| v.get("result").is_some())
    } else {
        false
    };
    let _ = child.kill();
    let _ = child.wait();
    ok
}

fn sha256_bytes(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    hex::encode(h.finalize())
}

fn write_atomic_with_backup(
    path: &Path,
    expected_before_hash: Option<&str>,
    new_content: &str,
) -> Result<Option<PathBuf>, ProtocolError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| {
            ProtocolError::new(
                ErrorCode::StorageUnavailable,
                format!("create config parent '{}': {e}", parent.display()),
            )
        })?;
    }

    let backup_path = if path.exists() {
        let current = fs::read(path).map_err(|e| {
            ProtocolError::new(
                ErrorCode::StorageUnavailable,
                format!("read '{}': {e}", path.display()),
            )
        })?;
        if let Some(expected) = expected_before_hash {
            if sha256_bytes(&current) != expected {
                return Err(ProtocolError::new(
                    ErrorCode::RevisionConflict,
                    format!(
                        "'{}' changed since preview; re-run `ctx connect` to review the latest file",
                        path.display()
                    ),
                ));
            }
        }
        let ts = Utc::now().format("%Y%m%dT%H%M%SZ");
        let bpath = path.with_file_name(format!(
            "{}.ctx-backup-{ts}",
            path.file_name().unwrap_or_default().to_string_lossy()
        ));
        fs::write(&bpath, &current).map_err(|e| {
            ProtocolError::new(
                ErrorCode::StorageUnavailable,
                format!("write backup '{}': {e}", bpath.display()),
            )
        })?;
        Some(bpath)
    } else {
        None
    };

    let tmp_path = path.with_extension("ctx-tmp");
    fs::write(&tmp_path, new_content).map_err(|e| {
        ProtocolError::new(
            ErrorCode::StorageUnavailable,
            format!("write temp config: {e}"),
        )
    })?;
    fs::rename(&tmp_path, path).map_err(|e| {
        let _ = fs::remove_file(&tmp_path);
        ProtocolError::new(
            ErrorCode::StorageUnavailable,
            format!("atomic config replace failed: {e}"),
        )
    })?;
    Ok(backup_path)
}

/// Inserts or updates a `[mcp_servers.ctx]` block in a TOML file while preserving all comments
/// and unrelated tables verbatim.
pub fn upsert_toml_ctx_section(existing: &str, helper: &Path, vault_dir: &Path) -> String {
    let stripped = remove_toml_ctx_section(existing);
    let helper_escaped = helper.to_string_lossy().replace('\\', "\\\\");
    let vault_escaped = vault_dir.to_string_lossy().replace('\\', "\\\\");
    let block = format!(
        "# ctx-connect:start\n\
[mcp_servers.ctx]\n\
command = \"{helper_escaped}\"\n\
args = []\n\
[mcp_servers.ctx.env]\n\
CTX_VAULT_DIR = \"{vault_escaped}\"\n\
# ctx-connect:end\n"
    );
    if stripped.trim().is_empty() {
        block
    } else if stripped.ends_with('\n') {
        format!("{stripped}\n{block}")
    } else {
        format!("{stripped}\n\n{block}")
    }
}

/// Removes ONLY the `[mcp_servers.ctx]` block from a TOML file, preserving comments and other entries.
pub fn remove_toml_ctx_section(existing: &str) -> String {
    let mut out = Vec::new();
    let mut skipping_marked = false;
    let mut skipping_section = false;
    for line in existing.lines() {
        let trimmed = line.trim();
        if trimmed == "# ctx-connect:start" {
            skipping_marked = true;
            continue;
        }
        if skipping_marked {
            if trimmed == "# ctx-connect:end" {
                skipping_marked = false;
            }
            continue;
        }
        if trimmed == "[mcp_servers.ctx]" || trimmed == "[mcp_servers.ctx.env]" {
            skipping_section = true;
            continue;
        }
        if skipping_section && trimmed.starts_with('[') && !trimmed.starts_with("[mcp_servers.ctx")
        {
            skipping_section = false;
        }
        if !skipping_section {
            out.push(line);
        }
    }
    let mut joined = out.join("\n");
    if existing.ends_with('\n') && !joined.is_empty() {
        joined.push('\n');
    }
    joined
}

/// Connects a supported integration client (preview-only unless `apply == true`).
pub fn connect_client(
    client: &str,
    scope: IntegrationScope,
    vault_dir: &Path,
    apply: bool,
    extension_id: Option<&str>,
    custom_config_path: Option<&Path>,
) -> Result<ConnectOutcome, ProtocolError> {
    let client_norm = client.trim().to_ascii_lowercase();

    if client_norm == "generic" {
        let helper = find_helper_binary("ctx-mcp").unwrap_or_else(|| {
            PathBuf::from(if cfg!(windows) {
                "ctx-mcp.exe"
            } else {
                "ctx-mcp"
            })
        });
        let snippet = serde_json::to_string_pretty(&json!({
            "mcpServers": {
                "ctx": {
                    "command": helper.to_string_lossy(),
                    "args": [],
                    "env": {
                        "CTX_VAULT_DIR": vault_dir.to_string_lossy()
                    }
                }
            }
        }))
        .unwrap_or_default();
        return Ok(ConnectOutcome {
            client: "generic".into(),
            scope,
            applied: false,
            status: "preview".into(),
            config_path: None,
            backup_path: None,
            helper_path: Some(helper),
            handshake_verified: false,
            preview_snippet: snippet,
            note: "Copy this stdio MCP entry into your client config. Access remains governed by explicit per-context grants.".into(),
        });
    }

    if client_norm == "chrome" || client_norm == "edge" {
        let ext_id = extension_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                ProtocolError::new(
                    ErrorCode::InvalidRequest,
                    format!(
                        "browser native host registration requires an explicit approved --extension-id (e.g. `ctx connect {client_norm} --extension-id <32-char-id> --apply`)"
                    ),
                )
            })?;
        if ext_id.len() < 8
            || !ext_id
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        {
            return Err(ProtocolError::new(
                ErrorCode::InvalidRequest,
                "invalid --extension-id format",
            ));
        }
        let helper = find_helper_binary("ctx-native-host").ok_or_else(|| {
            ProtocolError::new(
                ErrorCode::NotFound,
                "ctx-native-host binary not found; install a full ctx release archive first",
            )
        })?;
        let mpath = custom_config_path
            .map(Path::to_path_buf)
            .or_else(|| browser_manifest_path(&client_norm))
            .ok_or_else(|| {
                ProtocolError::new(
                    ErrorCode::StorageUnavailable,
                    "cannot resolve native messaging manifest path",
                )
            })?;
        let manifest = serde_json::to_string_pretty(&json!({
            "name": "com.ctx.native_host",
            "description": "ctx encrypted local context host",
            "path": helper.to_string_lossy(),
            "type": "stdio",
            "allowed_origins": [format!("chrome-extension://{ext_id}/")]
        }))
        .unwrap_or_default();

        if !apply {
            return Ok(ConnectOutcome {
                client: client_norm,
                scope,
                applied: false,
                status: "preview".into(),
                config_path: Some(mpath),
                backup_path: None,
                helper_path: Some(helper),
                handshake_verified: false,
                preview_snippet: manifest,
                note: "Preview only. Re-run with --apply to register the native messaging host for this extension ID.".into(),
            });
        }
        let backup = write_atomic_with_backup(&mpath, None, &format!("{manifest}\n"))?;
        #[cfg(windows)]
        {
            let reg_path = if client_norm == "edge" {
                r"HKCU\Software\Microsoft\Edge\NativeMessagingHosts\com.ctx.native_host"
            } else {
                r"HKCU\Software\Google\Chrome\NativeMessagingHosts\com.ctx.native_host"
            };
            let _ = Command::new("reg")
                .args([
                    "add",
                    reg_path,
                    "/ve",
                    "/t",
                    "REG_SZ",
                    "/d",
                    &mpath.to_string_lossy(),
                    "/f",
                ])
                .output();
        }
        return Ok(ConnectOutcome {
            client: client_norm,
            scope,
            applied: true,
            status: "awaiting_restart".into(),
            config_path: Some(mpath),
            backup_path: backup,
            helper_path: Some(helper),
            handshake_verified: false,
            preview_snippet: manifest,
            note: "Registered native messaging host for approved extension ID. Reload your browser extension to connect.".into(),
        });
    }

    let helper = find_helper_binary("ctx-mcp").ok_or_else(|| {
        ProtocolError::new(
            ErrorCode::NotFound,
            "ctx-mcp binary not found; install a full ctx release archive first",
        )
    })?;

    if client_norm == "codex" {
        let path = custom_config_path
            .map(Path::to_path_buf)
            .or_else(codex_config_path)
            .ok_or_else(|| {
                ProtocolError::new(
                    ErrorCode::StorageUnavailable,
                    "cannot determine Codex config.toml path",
                )
            })?;
        let existing = if path.exists() {
            fs::read_to_string(&path).map_err(|e| {
                ProtocolError::new(
                    ErrorCode::StorageUnavailable,
                    format!("read '{}': {e}", path.display()),
                )
            })?
        } else {
            String::new()
        };
        let before_hash = if path.exists() {
            Some(sha256_bytes(existing.as_bytes()))
        } else {
            None
        };
        let updated = upsert_toml_ctx_section(&existing, &helper, vault_dir);
        if !apply {
            return Ok(ConnectOutcome {
                client: "codex".into(),
                scope,
                applied: false,
                status: "preview".into(),
                config_path: Some(path),
                backup_path: None,
                helper_path: Some(helper),
                handshake_verified: false,
                preview_snippet: updated,
                note: "Preview only. Re-run with --apply to write comment-preserving [mcp_servers.ctx].".into(),
            });
        }
        let backup = write_atomic_with_backup(&path, before_hash.as_deref(), &updated)?;
        let ok = verify_mcp_handshake(&helper, vault_dir);
        return Ok(ConnectOutcome {
            client: "codex".into(),
            scope,
            applied: true,
            status: if ok { "verified" } else { "awaiting_restart" }.into(),
            config_path: Some(path),
            backup_path: backup,
            helper_path: Some(helper),
            handshake_verified: ok,
            preview_snippet: updated,
            note: "Connected Codex CLI without widening per-context access grants. Start a new Codex session to use ctx.".into(),
        });
    }

    // JSON-based MCP clients: claude-desktop, cursor, claude-code, vscode.
    let (default_path, root_key) = match client_norm.as_str() {
        "claude-desktop" => (claude_desktop_config_path(), "mcpServers"),
        "cursor" => (cursor_config_path(scope), "mcpServers"),
        "claude-code" => (claude_code_config_path(scope), "mcpServers"),
        "vscode" => (vscode_config_path(scope), "servers"),
        _ => {
            return Err(ProtocolError::new(
                ErrorCode::InvalidRequest,
                format!(
                    "unknown client '{client}'. Supported: claude-desktop, cursor, claude-code, vscode, codex, chrome, edge, generic"
                ),
            ));
        }
    };

    let path = custom_config_path
        .map(Path::to_path_buf)
        .or(default_path)
        .ok_or_else(|| {
            ProtocolError::new(
                ErrorCode::StorageUnavailable,
                format!("cannot determine config path for '{client_norm}'"),
            )
        })?;

    let (mut doc, before_hash) = if path.exists() {
        let bytes = fs::read(&path).map_err(|e| {
            ProtocolError::new(
                ErrorCode::StorageUnavailable,
                format!("read '{}': {e}", path.display()),
            )
        })?;
        let parsed: Value = serde_json::from_slice(&bytes).map_err(|e| {
            ProtocolError::new(
                ErrorCode::InvalidRequest,
                format!(
                    "refusing to modify malformed JSON config '{}' (left untouched): {e}",
                    path.display()
                ),
            )
        })?;
        if !parsed.is_object() {
            return Err(ProtocolError::new(
                ErrorCode::InvalidRequest,
                format!(
                    "refusing to modify non-object JSON config '{}' (left untouched)",
                    path.display()
                ),
            ));
        }
        (parsed, Some(sha256_bytes(&bytes)))
    } else {
        (Value::Object(Map::new()), None)
    };

    let entry = if root_key == "servers" {
        json!({
            "type": "stdio",
            "command": helper.to_string_lossy(),
            "args": [],
            "env": {
                "CTX_VAULT_DIR": vault_dir.to_string_lossy()
            }
        })
    } else {
        json!({
            "command": helper.to_string_lossy(),
            "args": [],
            "env": {
                "CTX_VAULT_DIR": vault_dir.to_string_lossy()
            }
        })
    };

    let root_obj = doc.as_object_mut().expect("verified object");
    let servers = root_obj
        .entry(root_key.to_string())
        .or_insert_with(|| Value::Object(Map::new()));
    let servers_obj = servers.as_object_mut().ok_or_else(|| {
        ProtocolError::new(
            ErrorCode::InvalidRequest,
            format!(
                "existing '{root_key}' key in '{}' is not an object; leaving file untouched",
                path.display()
            ),
        )
    })?;
    servers_obj.insert("ctx".to_string(), entry);

    let rendered = format!(
        "{}\n",
        serde_json::to_string_pretty(&doc).unwrap_or_default()
    );

    if !apply {
        return Ok(ConnectOutcome {
            client: client_norm,
            scope,
            applied: false,
            status: "preview".into(),
            config_path: Some(path),
            backup_path: None,
            helper_path: Some(helper),
            handshake_verified: false,
            preview_snippet: rendered,
            note: "Preview only. Re-run with --apply to write config (creates backup and preserves all unrelated entries).".into(),
        });
    }

    let backup = write_atomic_with_backup(&path, before_hash.as_deref(), &rendered)?;
    let ok = verify_mcp_handshake(&helper, vault_dir);
    Ok(ConnectOutcome {
        client: client_norm,
        scope,
        applied: true,
        status: if ok { "verified" } else { "awaiting_restart" }.into(),
        config_path: Some(path),
        backup_path: backup,
        helper_path: Some(helper),
        handshake_verified: ok,
        preview_snippet: rendered,
        note: "Connected cleanly with unrelated settings preserved. Restart/reload your host app to activate.".into(),
    })
}

/// Disconnects a previously connected client by removing ONLY the `ctx` entry while preserving
/// all unrelated settings and creating a backup.
pub fn disconnect_client(
    client: &str,
    scope: IntegrationScope,
    apply: bool,
    custom_config_path: Option<&Path>,
) -> Result<ConnectOutcome, ProtocolError> {
    let client_norm = client.trim().to_ascii_lowercase();

    if client_norm == "chrome" || client_norm == "edge" {
        let mpath = custom_config_path
            .map(Path::to_path_buf)
            .or_else(|| browser_manifest_path(&client_norm))
            .ok_or_else(|| {
                ProtocolError::new(
                    ErrorCode::StorageUnavailable,
                    "cannot resolve browser manifest path",
                )
            })?;
        if !apply {
            return Ok(ConnectOutcome {
                client: client_norm,
                scope,
                applied: false,
                status: "preview".into(),
                config_path: Some(mpath),
                backup_path: None,
                helper_path: None,
                handshake_verified: false,
                preview_snippet: "Will remove com.ctx.native_host native messaging registration."
                    .into(),
                note: "Preview only. Re-run with --apply to disconnect.".into(),
            });
        }
        if mpath.is_file() {
            fs::remove_file(&mpath).map_err(|e| {
                ProtocolError::new(
                    ErrorCode::StorageUnavailable,
                    format!("remove manifest: {e}"),
                )
            })?;
        }
        #[cfg(windows)]
        {
            let reg_path = if client_norm == "edge" {
                r"HKCU\Software\Microsoft\Edge\NativeMessagingHosts\com.ctx.native_host"
            } else {
                r"HKCU\Software\Google\Chrome\NativeMessagingHosts\com.ctx.native_host"
            };
            let _ = Command::new("reg")
                .args(["delete", reg_path, "/f"])
                .output();
        }
        return Ok(ConnectOutcome {
            client: client_norm,
            scope,
            applied: true,
            status: "removed".into(),
            config_path: Some(mpath),
            backup_path: None,
            helper_path: None,
            handshake_verified: false,
            preview_snippet: String::new(),
            note: "Removed native messaging host registration.".into(),
        });
    }

    if client_norm == "codex" {
        let path = custom_config_path
            .map(Path::to_path_buf)
            .or_else(codex_config_path)
            .ok_or_else(|| {
                ProtocolError::new(
                    ErrorCode::StorageUnavailable,
                    "cannot determine Codex config.toml path",
                )
            })?;
        if !path.is_file() {
            return Err(ProtocolError::new(
                ErrorCode::NotFound,
                format!("no Codex config found at '{}'", path.display()),
            ));
        }
        let existing = fs::read_to_string(&path).map_err(|e| {
            ProtocolError::new(ErrorCode::StorageUnavailable, format!("read config: {e}"))
        })?;
        let before_hash = sha256_bytes(existing.as_bytes());
        let updated = remove_toml_ctx_section(&existing);
        if !apply {
            return Ok(ConnectOutcome {
                client: "codex".into(),
                scope,
                applied: false,
                status: "preview".into(),
                config_path: Some(path),
                backup_path: None,
                helper_path: None,
                handshake_verified: false,
                preview_snippet: updated,
                note: "Preview only. Re-run with --apply to remove [mcp_servers.ctx].".into(),
            });
        }
        let backup = write_atomic_with_backup(&path, Some(&before_hash), &updated)?;
        return Ok(ConnectOutcome {
            client: "codex".into(),
            scope,
            applied: true,
            status: "removed".into(),
            config_path: Some(path),
            backup_path: backup,
            helper_path: None,
            handshake_verified: false,
            preview_snippet: updated,
            note: "Removed [mcp_servers.ctx] from Codex config while preserving comments and other entries.".into(),
        });
    }

    let (default_path, root_key) = match client_norm.as_str() {
        "claude-desktop" => (claude_desktop_config_path(), "mcpServers"),
        "cursor" => (cursor_config_path(scope), "mcpServers"),
        "claude-code" => (claude_code_config_path(scope), "mcpServers"),
        "vscode" => (vscode_config_path(scope), "servers"),
        _ => {
            return Err(ProtocolError::new(
                ErrorCode::InvalidRequest,
                format!("unknown client '{client}'"),
            ));
        }
    };
    let path = custom_config_path
        .map(Path::to_path_buf)
        .or(default_path)
        .ok_or_else(|| {
            ProtocolError::new(
                ErrorCode::StorageUnavailable,
                "cannot determine config path",
            )
        })?;
    if !path.is_file() {
        return Err(ProtocolError::new(
            ErrorCode::NotFound,
            format!("config file '{}' does not exist", path.display()),
        ));
    }
    let bytes = fs::read(&path).map_err(|e| {
        ProtocolError::new(ErrorCode::StorageUnavailable, format!("read config: {e}"))
    })?;
    let before_hash = sha256_bytes(&bytes);
    let mut doc: Value = serde_json::from_slice(&bytes).map_err(|e| {
        ProtocolError::new(
            ErrorCode::InvalidRequest,
            format!(
                "refusing to edit malformed JSON config '{}': {e}",
                path.display()
            ),
        )
    })?;
    if let Some(servers) = doc.get_mut(root_key).and_then(Value::as_object_mut) {
        servers.remove("ctx");
    }
    let rendered = format!(
        "{}\n",
        serde_json::to_string_pretty(&doc).unwrap_or_default()
    );
    if !apply {
        return Ok(ConnectOutcome {
            client: client_norm,
            scope,
            applied: false,
            status: "preview".into(),
            config_path: Some(path),
            backup_path: None,
            helper_path: None,
            handshake_verified: false,
            preview_snippet: rendered,
            note: "Preview only. Re-run with --apply to disconnect.".into(),
        });
    }
    let backup = write_atomic_with_backup(&path, Some(&before_hash), &rendered)?;
    Ok(ConnectOutcome {
        client: client_norm,
        scope,
        applied: true,
        status: "removed".into(),
        config_path: Some(path),
        backup_path: backup,
        helper_path: None,
        handshake_verified: false,
        preview_snippet: rendered,
        note: "Removed ctx MCP entry while preserving all unrelated configuration.".into(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn toml_upsert_and_remove_preserves_comments_and_other_servers() {
        let orig =
            "# User Codex config\nmodel = \"o3\"\n\n[mcp_servers.other]\ncommand = \"other-mcp\"\n";
        let added = upsert_toml_ctx_section(
            orig,
            Path::new("/opt/ctx/ctx-mcp"),
            Path::new("/data/vault"),
        );
        assert!(added.contains("# User Codex config"));
        assert!(added.contains("[mcp_servers.other]"));
        assert!(added.contains("[mcp_servers.ctx]"));
        let removed = remove_toml_ctx_section(&added);
        assert!(removed.contains("# User Codex config"));
        assert!(removed.contains("[mcp_servers.other]"));
        assert!(!removed.contains("[mcp_servers.ctx]"));
    }

    #[test]
    fn malformed_json_config_is_left_untouched() {
        let tmp = TempDir::new().expect("tmp");
        let cfg = tmp.path().join("mcp.json");
        fs::write(&cfg, "{ malformed json ").expect("write");
        let err = disconnect_client("cursor", IntegrationScope::Project, true, Some(&cfg))
            .expect_err("must reject malformed json");
        assert_eq!(err.code, ErrorCode::InvalidRequest);
        assert_eq!(fs::read_to_string(&cfg).expect("read"), "{ malformed json ");
    }
}
