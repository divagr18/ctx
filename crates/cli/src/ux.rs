use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use chrono::{DateTime, Utc};
use ctx_policy::{DisclosurePolicy, EffectiveAccess, Operation, RevisionScope};
use ctx_projection::redaction::RedactionConfig;
use ctx_projection::renderer::{project_capsule, ProjectionRequest, RenderFormat};
use ctx_protocol::error::{ErrorCode, ProtocolError};
use ctx_protocol::manifest::{
    CaptureKind, ExternalRef, Manifest, Node, OriginRecord, PayloadDescriptor,
};
use ctx_store::vault::{CapsuleSummary, VaultStore};
use serde::{Deserialize, Serialize};

const IGNORED_DIRS: &[&str] = &[
    ".git",
    "target",
    "node_modules",
    ".venv",
    "venv",
    "__pycache__",
    "dist",
    "build",
    ".next",
    ".cache",
    ".idea",
    ".vscode",
];

const FILE_LIKE_EXTENSIONS: &[&str] = &[
    "pdf",
    "png",
    "jpg",
    "jpeg",
    "gif",
    "webp",
    "svg",
    "ico",
    "log",
    "txt",
    "md",
    "markdown",
    "json",
    "yaml",
    "yml",
    "toml",
    "csv",
    "tsv",
    "xml",
    "html",
    "htm",
    "zip",
    "tar",
    "gz",
    "7z",
    "bin",
    "dat",
    "patch",
    "diff",
    "rs",
    "ts",
    "tsx",
    "js",
    "jsx",
    "mjs",
    "cjs",
    "py",
    "go",
    "c",
    "h",
    "cpp",
    "hpp",
    "java",
    "cs",
    "sh",
    "ps1",
    "bat",
    "sql",
    "env",
    "ctxpack",
    "ctxbackup",
    "doc",
    "docx",
    "xlsx",
    "pptx",
    "mp3",
    "mp4",
    "wav",
];

const MAX_DIR_FILES: usize = 100;
const MAX_DIR_TOTAL_BYTES: u64 = 32 * 1024 * 1024;

/// Predictable classification for smart positional arguments (Section 9 resolution rules).
#[derive(Debug, Clone)]
pub enum SmartArg {
    File(PathBuf),
    Dir(PathBuf),
    ExistingContext {
        capsule_id: String,
        revision_id: String,
    },
    Url(String),
    Text(String),
}

/// Persisted active-context map scoped by project root / working directory.
#[derive(Debug, Default, Serialize, Deserialize)]
struct ActiveContextMap {
    scopes: BTreeMap<String, String>,
}

/// Computes the project root (nearest ancestor containing `.git`, `Cargo.toml`, `package.json`,
/// `pyproject.toml`, or `go.mod`) or falls back to the current working directory.
pub fn current_scope_key() -> String {
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let canonical = fs::canonicalize(&cwd).unwrap_or(cwd);
    let mut cursor = canonical.as_path();
    loop {
        let is_project_root = cursor.join(".git").exists()
            || cursor.join("Cargo.toml").exists()
            || cursor.join("package.json").exists()
            || cursor.join("pyproject.toml").exists()
            || cursor.join("go.mod").exists();
        if is_project_root {
            return cursor.to_string_lossy().into_owned();
        }
        let Some(parent) = cursor.parent() else {
            break;
        };
        cursor = parent;
    }
    canonical.to_string_lossy().into_owned()
}

fn active_map_path(vault_dir: &Path) -> PathBuf {
    vault_dir.join("active-contexts.json")
}

fn load_active_map(vault_dir: &Path) -> ActiveContextMap {
    let path = active_map_path(vault_dir);
    fs::read_to_string(path)
        .ok()
        .and_then(|raw| serde_json::from_str(&raw).ok())
        .unwrap_or_default()
}

fn save_active_map(vault_dir: &Path, map: &ActiveContextMap) -> Result<(), ProtocolError> {
    let path = active_map_path(vault_dir);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| {
            ProtocolError::new(ErrorCode::StorageUnavailable, format!("active dir: {e}"))
        })?;
    }
    let json = serde_json::to_string_pretty(map)
        .map_err(|e| ProtocolError::new(ErrorCode::InternalError, format!("encode active: {e}")))?;
    fs::write(path, json).map_err(|e| {
        ProtocolError::new(ErrorCode::StorageUnavailable, format!("write active: {e}"))
    })
}

pub fn set_active_context(vault_dir: &Path, capsule_id: &str) -> Result<(), ProtocolError> {
    let mut map = load_active_map(vault_dir);
    let scope = current_scope_key();
    map.scopes.insert(scope, capsule_id.to_string());
    save_active_map(vault_dir, &map)
}

pub fn get_active_context(vault_dir: &Path, store: &VaultStore) -> Option<String> {
    let map = load_active_map(vault_dir);
    let scope = current_scope_key();
    let id = map.scopes.get(&scope)?;
    if store.capsule_exists(id).unwrap_or(false) {
        Some(id.clone())
    } else {
        None
    }
}

pub fn clear_active_if_matches(vault_dir: &Path, capsule_id: &str) {
    let mut map = load_active_map(vault_dir);
    let before = map.scopes.len();
    map.scopes.retain(|_, v| v != capsule_id);
    if map.scopes.len() != before {
        let _ = save_active_map(vault_dir, &map);
    }
}

/// Checks whether a string looks like a 3-word capsule alias (`word.word.word`).
pub fn looks_like_three_word_alias(s: &str) -> bool {
    let trimmed = s.trim();
    if trimmed.contains(char::is_whitespace) {
        return false;
    }
    let parts: Vec<&str> = trimmed.split('.').collect();
    if parts.len() != 3 {
        return false;
    }
    parts.iter().all(|p| {
        !p.is_empty()
            && p.len() <= 32
            && p.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    })
}

/// Checks whether a non-existent string looks like a filesystem path or filename.
pub fn looks_like_missing_file_path(s: &str) -> bool {
    let trimmed = s.trim();
    if trimmed.is_empty() || trimmed.contains(char::is_whitespace) {
        return false;
    }
    if trimmed.starts_with("./")
        || trimmed.starts_with(".\\")
        || trimmed.starts_with("../")
        || trimmed.starts_with("..\\")
        || trimmed.starts_with('/')
        || trimmed.contains('\\')
        || (trimmed.len() >= 3 && trimmed.as_bytes()[1] == b':')
    {
        return true;
    }
    if trimmed.contains('/') && !trimmed.contains("://") {
        return true;
    }
    if let Some(ext) = Path::new(trimmed).extension().and_then(|e| e.to_str()) {
        let lower = ext.to_ascii_lowercase();
        if FILE_LIKE_EXTENSIONS.contains(&lower.as_str()) {
            return true;
        }
    }
    false
}

/// Predictably resolves a single positional argument according to the 5-step rules:
/// 1. Explicit commands/flags (handled by clap before this runs)
/// 2. Existing filesystem paths (file or directory)
/// 3. Valid registered context aliases / `ctx://` URIs / UUIDs (only when `allow_recall` is true)
/// 4. URLs (`http://` / `https://`)
/// 5. Literal text (refusing ambiguous unresolved 3-word aliases or missing file-like paths!)
pub fn classify_smart_arg(
    store: &VaultStore,
    raw: &str,
    allow_recall: bool,
) -> Result<SmartArg, ProtocolError> {
    let trimmed = raw.trim();
    let path = Path::new(trimmed);

    // Rule 2: Existing filesystem path.
    if path.exists() {
        if path.is_dir() {
            return Ok(SmartArg::Dir(path.to_path_buf()));
        }
        return Ok(SmartArg::File(path.to_path_buf()));
    }

    // Rule 3: Valid registered context alias / ctx:// URI / UUID.
    if allow_recall {
        let is_ctx_uri = trimmed
            .get(..6)
            .is_some_and(|p| p.eq_ignore_ascii_case("ctx://"))
            || trimmed.starts_with("CTX[");
        if is_ctx_uri {
            let resolved = store.resolve_uri(trimmed)?;
            if resolved.node_id.is_some() {
                return Err(ProtocolError::new(
                    ErrorCode::InvalidRequest,
                    "quick view requires a whole context, not a node URI",
                ));
            }
            return Ok(SmartArg::ExistingContext {
                capsule_id: resolved.capsule_id,
                revision_id: resolved.revision_id,
            });
        }
        if store.capsule_exists(trimmed).unwrap_or(false) {
            let summary = store.get_capsule_summary(trimmed)?;
            return Ok(SmartArg::ExistingContext {
                capsule_id: summary.id,
                revision_id: summary.head_revision,
            });
        }
        if looks_like_three_word_alias(trimmed) {
            if let Ok(resolved) = store.resolve_uri(&format!("ctx://{trimmed}")) {
                return Ok(SmartArg::ExistingContext {
                    capsule_id: resolved.capsule_id,
                    revision_id: resolved.revision_id,
                });
            }
            return Err(ProtocolError::new(
                ErrorCode::NotFound,
                format!(
                    "no context named '{trimmed}' found. Use `ctx text \"{trimmed}\"` to save it as literal text, or `ctx find` to search"
                ),
            ));
        }
    }

    // Rule 4: URL.
    if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        return Ok(SmartArg::Url(trimmed.to_string()));
    }

    // Ambiguity guard: missing file-like path must suggest `ctx text` instead of silently saving filename.
    if looks_like_missing_file_path(trimmed) {
        return Err(ProtocolError::new(
            ErrorCode::NotFound,
            format!(
                "file '{trimmed}' not found. Check the path, or use `ctx text \"{trimmed}\"` to save it as literal text"
            ),
        ));
    }

    // Rule 5: Literal text.
    Ok(SmartArg::Text(raw.to_string()))
}

/// Sanitizes an arbitrary filename or path into a valid RFC-CTX-001 safe node ID.
pub fn safe_node_id_from_label(label: &str, used: &mut BTreeSet<String>) -> String {
    let mut base: String = label
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '-'
            }
        })
        .collect();
    while base.starts_with('.') || base.starts_with('-') {
        base.remove(0);
    }
    if base.is_empty() {
        base = "item".to_string();
    }
    if base.len() > 96 {
        base.truncate(96);
    }
    if used.insert(base.clone()) {
        return base;
    }
    let mut idx = 2usize;
    loop {
        let candidate = format!("{base}-{idx}");
        if used.insert(candidate.clone()) {
            return candidate;
        }
        idx += 1;
    }
}

pub fn make_text_node(id: String, text: &str, media_type: &str) -> Node {
    Node {
        id,
        media_type: media_type.to_string(),
        payload: PayloadDescriptor::Inline {
            base64: STANDARD.encode(text.as_bytes()),
        },
        origin: OriginRecord {
            actor: "local:cli".to_string(),
            observed_at: Utc::now().to_rfc3339(),
            authenticated: Some(true),
            capture_kind: Some(CaptureKind::Verbatim),
            imported_from: None,
            extra: BTreeMap::new(),
        },
        schema_uri: None,
        extensions: None,
        extra: BTreeMap::new(),
    }
}

pub fn make_bytes_node(id: String, bytes: &[u8], media_type: String) -> Node {
    Node {
        id,
        media_type,
        payload: PayloadDescriptor::Inline {
            base64: STANDARD.encode(bytes),
        },
        origin: OriginRecord {
            actor: "local:cli".to_string(),
            observed_at: Utc::now().to_rfc3339(),
            authenticated: Some(true),
            capture_kind: Some(CaptureKind::Verbatim),
            imported_from: None,
            extra: BTreeMap::new(),
        },
        schema_uri: None,
        extensions: None,
        extra: BTreeMap::new(),
    }
}

pub fn make_url_node(id: String, raw_url: &str) -> Node {
    let scrubbed = ctx_projection::redaction::sanitize_url(raw_url);
    Node {
        id,
        media_type: "text/uri-list".to_string(),
        payload: PayloadDescriptor::External {
            external_ref: ExternalRef {
                uri: scrubbed,
                resolved: false,
                media_type: None,
                digest: None,
                size: None,
                extra: BTreeMap::new(),
            },
        },
        origin: OriginRecord {
            actor: "local:cli".to_string(),
            observed_at: Utc::now().to_rfc3339(),
            authenticated: Some(true),
            capture_kind: Some(CaptureKind::Verbatim),
            imported_from: None,
            extra: BTreeMap::new(),
        },
        schema_uri: None,
        extensions: None,
        extra: BTreeMap::new(),
    }
}

/// Summary of files collected from a directory capture (`ctx .` or `ctx <dir>`).
#[derive(Debug)]
pub struct DirCaptureResult {
    pub nodes: Vec<Node>,
    pub total_bytes: u64,
    pub skipped_count: usize,
}

/// Walks a directory with sensible exclusions (`.git`, `target`, `node_modules`, etc.) and size bounds.
pub fn collect_directory_nodes(
    root: &Path,
    used_ids: &mut BTreeSet<String>,
    detect_mt: fn(Option<&Path>) -> String,
) -> Result<DirCaptureResult, ProtocolError> {
    let mut nodes = Vec::new();
    let mut total_bytes = 0u64;
    let mut skipped_count = 0usize;
    let mut stack = vec![root.to_path_buf()];

    while let Some(dir) = stack.pop() {
        let Ok(rd) = fs::read_dir(&dir) else {
            skipped_count += 1;
            continue;
        };
        let mut entries: Vec<PathBuf> = rd.filter_map(Result::ok).map(|e| e.path()).collect();
        entries.sort();

        for path in entries {
            let fname = path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or_default();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                skipped_count += 1;
                continue;
            };
            if meta.file_type().is_symlink() {
                skipped_count += 1;
                continue;
            }
            // Do not walk outside the selected tree via symlinks or Windows junctions.
            #[cfg(windows)]
            {
                use std::os::windows::fs::MetadataExt;
                if meta.file_attributes() & 0x400 != 0 {
                    skipped_count += 1;
                    continue;
                }
            }
            if meta.is_dir() {
                if IGNORED_DIRS.contains(&fname)
                    || fname.starts_with('.')
                    || fname == ".ctx-vault"
                    || path.join("vault.sqlite").is_file()
                    || path.join("vault.db").is_file()
                {
                    skipped_count += 1;
                    continue;
                }
                stack.push(path);
                continue;
            }
            if fname.starts_with('.')
                || fname == "vault.sqlite"
                || fname == "vault.db"
                || fname == "share-config.json"
                || fname == "active-contexts.json"
                || fname == "install-manifest.json"
                || fname.ends_with(".ctxpack")
                || fname.ends_with(".ctxbackup")
                || fname.ends_with(".sqlite")
                || fname.ends_with(".sqlite-wal")
                || fname.ends_with(".sqlite-shm")
            {
                skipped_count += 1;
                continue;
            }
            if !meta.is_file() || fname.ends_with(".ctxshare") {
                skipped_count += 1;
                continue;
            }
            let fsize = meta.len();
            if nodes.len() >= MAX_DIR_FILES
                || total_bytes.saturating_add(fsize) > MAX_DIR_TOTAL_BYTES
            {
                skipped_count += 1;
                continue;
            }
            let Ok(bytes) = fs::read(&path) else {
                skipped_count += 1;
                continue;
            };
            let rel = path.strip_prefix(root).unwrap_or(&path);
            let label = rel.to_string_lossy().replace(['\\', '/'], "_");
            let nid = safe_node_id_from_label(&label, used_ids);
            let mt = detect_mt(Some(&path));
            total_bytes = total_bytes.saturating_add(bytes.len() as u64);
            nodes.push(make_bytes_node(nid, &bytes, mt));
        }
    }

    if nodes.is_empty() {
        return Err(ProtocolError::new(
            ErrorCode::InvalidRequest,
            format!(
                "no captureable files found in '{}' (excluded .git, target, node_modules, hidden files)",
                root.display()
            ),
        ));
    }

    Ok(DirCaptureResult {
        nodes,
        total_bytes,
        skipped_count,
    })
}

/// Formats a human-readable relative age (`just now`, `2m ago`, `1h ago`, `3d ago`).
pub fn format_relative_time(rfc3339: &str) -> String {
    let Ok(dt) = DateTime::parse_from_rfc3339(rfc3339) else {
        return String::new();
    };
    let secs = (Utc::now() - dt.with_timezone(&Utc)).num_seconds().max(0);
    if secs < 60 {
        "just now".to_string()
    } else if secs < 3600 {
        format!("{}m ago", secs / 60)
    } else if secs < 86400 {
        format!("{}h ago", secs / 3600)
    } else {
        format!("{}d ago", secs / 86400)
    }
}

/// Formats a concise human-readable byte size (`420 B`, `14 KB`, `1.2 MB`).
#[allow(clippy::cast_precision_loss)]
pub fn format_bytes(bytes: u64) -> String {
    if bytes < 1024 {
        format!("{bytes} B")
    } else if bytes < 1024 * 1024 {
        format!("{} KB", bytes / 1024)
    } else {
        format!("{:.1} MB", bytes as f64 / (1024.0 * 1024.0))
    }
}

/// Extracts a clean one-line title/snippet for picker lists and quick recall headers.
pub fn capsule_title_snippet(store: &VaultStore, manifest: &Manifest) -> String {
    for node in &manifest.nodes {
        if node.media_type.starts_with("text/")
            && !matches!(node.payload, PayloadDescriptor::External { .. })
        {
            if let Ok(bytes) = store.read_payload(&manifest.id, &manifest.revision, &node.id) {
                let text = String::from_utf8_lossy(&bytes);
                if let Some(first_line) = text.lines().find(|l| !l.trim().is_empty()) {
                    let clean: String = first_line
                        .trim()
                        .chars()
                        .filter(|c| !c.is_control())
                        .take(44)
                        .collect();
                    if !clean.is_empty() {
                        return clean;
                    }
                }
            }
        }
    }
    manifest
        .nodes
        .first()
        .map_or_else(|| "Untitled".to_string(), |n| n.id.clone())
}

/// Renders the clean, scannable recall view (`ctx cedar.glass.orbit`).
pub fn render_quick_view(
    store: &VaultStore,
    summary: &CapsuleSummary,
    manifest: &Manifest,
) -> String {
    let mut out = String::new();
    let label = summary.alias.as_deref().unwrap_or(&summary.id);
    let age = format_relative_time(&summary.last_user_activity_at);

    let _ = writeln!(out);
    let _ = writeln!(out, "  {label:<40}{age}");
    let _ = writeln!(out);

    let mut total_bytes = 0u64;
    for node in &manifest.nodes {
        match &node.payload {
            PayloadDescriptor::External { external_ref } => {
                let _ = writeln!(out, "  [link]  {}", external_ref.uri);
            }
            PayloadDescriptor::Inline { .. } | PayloadDescriptor::ObjectRef { .. } => {
                let bytes = store
                    .read_payload(&manifest.id, &manifest.revision, &node.id)
                    .unwrap_or_default();
                let sz = bytes.len() as u64;
                total_bytes = total_bytes.saturating_add(sz);
                let is_note = node.id == "note"
                    || node.id.starts_with("note-")
                    || node.id == "stdin"
                    || node.id.starts_with("stdin-")
                    || node.id.starts_with("n-");
                if node.media_type.starts_with("image/") {
                    let dim = crate::preview::inspect_image_header(&bytes)
                        .map(|m| format!(" ({} {}x{})", m.format, m.width, m.height))
                        .unwrap_or_default();
                    let _ = writeln!(out, "  [img]   {:<34}{}{dim}", node.id, format_bytes(sz));
                } else if is_note && node.media_type.starts_with("text/") {
                    let text =
                        crate::preview::sanitize_terminal_text(&String::from_utf8_lossy(&bytes));
                    let first = text
                        .lines()
                        .find(|l| !l.trim().is_empty())
                        .unwrap_or("")
                        .trim();
                    let snippet: String = first.chars().take(60).collect();
                    let _ = writeln!(out, "  [note]  {snippet}");
                } else if !node.media_type.starts_with("text/")
                    && node.media_type != "application/json"
                {
                    let summary_preview =
                        crate::preview::render_node_preview(&bytes, &node.media_type, 1);
                    let _ = writeln!(
                        out,
                        "  [file]  {:<34}{}  ({summary_preview})",
                        node.id,
                        format_bytes(sz)
                    );
                } else {
                    let _ = writeln!(out, "  [file]  {:<34}{}", node.id, format_bytes(sz));
                }
            }
        }
    }

    let count = manifest.nodes.len();
    let noun = if count == 1 { "item" } else { "items" };
    let _ = writeln!(out);
    let _ = writeln!(out, "  {count} {noun} · {}", format_bytes(total_bytes));
    let _ = writeln!(out);
    out
}

/// Renders privacy-filtered (or `--raw`) Markdown content ready to paste anywhere (`ctx copy`).
pub fn render_copy_content(
    store: &VaultStore,
    capsule_id: &str,
    revision_id: &str,
    raw: bool,
) -> Result<(String, usize), ProtocolError> {
    let access = EffectiveAccess {
        capsule_id: capsule_id.to_string(),
        allowed_operations: BTreeSet::from([Operation::Inspect, Operation::ReadPayload]),
        visible_nodes: None,
        hidden_nodes: BTreeSet::new(),
        revision_scope: RevisionScope::PinnedRevision {
            revision_id: revision_id.to_string(),
        },
        disclosure: DisclosurePolicy {
            allow_external_export: true,
            require_masking: !raw,
            denied_media_types: BTreeSet::new(),
            max_payload_bytes: None,
        },
    };
    let redaction = RedactionConfig {
        redact_secrets: !raw,
        redact_paths: !raw,
        redact_pii: false,
        strip_sensitive_url_params: !raw,
    };
    let res = project_capsule(
        store,
        &ProjectionRequest {
            capsule_id: capsule_id.to_string(),
            revision_id: revision_id.to_string(),
            format: RenderFormat::Markdown,
            lens: None,
            token_budget: None,
            byte_budget: None,
            mandatory_node_ids: BTreeSet::new(),
            range: None,
            redaction,
            isolate_external_data: false,
            destination: Some("clipboard:local".to_string()),
            create_reversible_map: false,
            policy_version: "cli-copy-v1".to_string(),
        },
        &access,
        None,
    )?;
    let text = res.output.output_text.unwrap_or_default();
    let redactions = res.output.redactions.len();
    Ok((text, redactions))
}

/// Writes UTF-8 text to the OS clipboard (or `CTX_CLIPBOARD_FILE` in automated tests).
pub fn write_to_clipboard(text: &str) -> Result<(), ProtocolError> {
    if let Ok(path) = std::env::var("CTX_CLIPBOARD_FILE") {
        if !path.is_empty() {
            fs::write(&path, text).map_err(|e| {
                ProtocolError::new(
                    ErrorCode::StorageUnavailable,
                    format!("write clipboard file: {e}"),
                )
            })?;
            return Ok(());
        }
    }

    #[cfg(windows)]
    {
        let mut child = Command::new("powershell")
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "[Console]::InputEncoding = [System.Text.Encoding]::UTF8; Set-Clipboard -Value ([Console]::In.ReadToEnd())",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| {
                ProtocolError::new(ErrorCode::StorageUnavailable, format!("clipboard spawn: {e}"))
            })?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(text.as_bytes()).map_err(|e| {
                ProtocolError::new(
                    ErrorCode::StorageUnavailable,
                    format!("clipboard write: {e}"),
                )
            })?;
        }
        let status = child.wait().map_err(|e| {
            ProtocolError::new(
                ErrorCode::StorageUnavailable,
                format!("clipboard wait: {e}"),
            )
        })?;
        if !status.success() {
            return Err(ProtocolError::new(
                ErrorCode::StorageUnavailable,
                "failed writing to Windows clipboard",
            ));
        }
        Ok(())
    }

    #[cfg(not(windows))]
    {
        let candidates: &[(&str, &[&str])] = &[
            ("pbcopy", &[]),
            ("wl-copy", &[]),
            ("xclip", &["-selection", "clipboard"]),
            ("xsel", &["--clipboard", "--input"]),
        ];
        for (bin, args) in candidates {
            if let Ok(mut child) = Command::new(bin)
                .args(*args)
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
            {
                if let Some(mut stdin) = child.stdin.take() {
                    let _ = stdin.write_all(text.as_bytes());
                }
                if child.wait().is_ok_and(|s| s.success()) {
                    return Ok(());
                }
            }
        }
        Err(ProtocolError::new(
            ErrorCode::StorageUnavailable,
            "no system clipboard utility found (install wl-copy, xclip, or xsel)",
        ))
    }
}
