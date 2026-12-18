#![forbid(unsafe_code)]

//! Virtual folder projection, constrained write reconciliation, filename sanitization,
//! and explicit desktop capture policy (RFC-CTX-001 Phase 10).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use chrono::Utc;
use ctx_policy::EffectiveAccess;
use ctx_protocol::error::{ErrorCode, ProtocolError};
use ctx_protocol::manifest::{Manifest, Node, OriginRecord, PayloadDescriptor};
use ctx_protocol::operations::CommitOperation;
use ctx_store::vault::{ReadActivity, VaultStore};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

const WINDOWS_RESERVED_NAMES: &[&str] = &[
    "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
    "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];

/// Sanitizes an arbitrary node or capsule label into a safe cross-platform filename
/// (handling Windows reserved names, illegal characters, max length, and case-insensitive collisions).
pub fn sanitize_filename(raw: &str, used_lowercase: &mut BTreeSet<String>) -> String {
    let mut cleaned: String = raw
        .chars()
        .map(|c| {
            if c.is_control() || matches!(c, '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*') {
                '_'
            } else {
                c
            }
        })
        .collect();

    cleaned = cleaned.trim().trim_end_matches('.').to_string();
    if cleaned.is_empty() || cleaned == "." || cleaned == ".." {
        cleaned = "item".to_string();
    }

    // Prefix Windows reserved device names (e.g., CON, NUL, COM1.txt, "CON .txt").
    let stem = cleaned
        .split('.')
        .next()
        .unwrap_or("")
        .trim_end()
        .to_ascii_uppercase();
    if WINDOWS_RESERVED_NAMES.contains(&stem.as_str()) {
        cleaned = format!("_{cleaned}");
    }

    if cleaned.len() > 96 {
        let mut end = 96;
        while !cleaned.is_char_boundary(end) {
            end -= 1;
        }
        cleaned.truncate(end);
        cleaned = cleaned.trim().trim_end_matches('.').to_string();
        if cleaned.is_empty() || cleaned == "." || cleaned == ".." {
            cleaned = "item".to_string();
        }
        let trunc_stem = cleaned
            .split('.')
            .next()
            .unwrap_or("")
            .trim_end()
            .to_ascii_uppercase();
        if WINDOWS_RESERVED_NAMES.contains(&trunc_stem.as_str()) {
            cleaned = format!("_{cleaned}");
        }
    }

    let mut candidate = cleaned.clone();
    let mut suffix = 2usize;
    while !used_lowercase.insert(candidate.to_ascii_lowercase()) {
        candidate = format!("{cleaned}_{suffix}");
        suffix += 1;
    }
    candidate
}

/// Stable placeholder metadata for Cloud Files / File Provider sync engines.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PlaceholderEntry {
    pub placeholder_id: String,
    pub capsule_id: String,
    pub pinned_revision: String,
    pub relative_path: PathBuf,
}

/// Materializes a read-only revision-pinned virtual folder for authorized non-restricted capsules.
/// Restricted capsules (`require_masking == true`) are excluded by default so OS thumbnails,
/// Spotlight/Search indexing, and OS backups cannot retain restricted plaintext (Phase 10.1).
pub fn materialize_readonly_projection(
    store: &VaultStore,
    capsule_id: &str,
    access: &EffectiveAccess,
    mount_root: &Path,
) -> Result<Vec<PlaceholderEntry>, ProtocolError> {
    if access.capsule_id != capsule_id {
        return Err(ProtocolError::new(
            ErrorCode::Forbidden,
            "effective access capsule_id does not match target capsule",
        ));
    }
    if !access
        .allowed_operations
        .contains(&ctx_policy::Operation::ReadPayload)
    {
        return Err(ProtocolError::new(
            ErrorCode::Forbidden,
            "virtual folder projection requires ReadPayload permission",
        ));
    }
    if access.disclosure.require_masking {
        return Err(ProtocolError::new(
            ErrorCode::PolicyBlocked,
            "restricted capsules are excluded from virtual folder projection by default",
        ));
    }

    let summary = store.get_capsule_summary(capsule_id)?;
    let authorized_rev = access.authorize_revision(None, &summary.head_revision)?;
    let raw_manifest =
        store.inspect_capsule(capsule_id, Some(&authorized_rev), ReadActivity::Background)?;
    let visible = access.filter_manifest(&raw_manifest);

    let mut used_dirs = BTreeSet::new();
    let folder_name = sanitize_filename(
        summary.alias.as_deref().unwrap_or(&summary.id),
        &mut used_dirs,
    );
    let cap_dir = mount_root.join(&folder_name);
    fs::create_dir_all(&cap_dir).map_err(|e| {
        ProtocolError::new(
            ErrorCode::StorageUnavailable,
            format!("failed creating virtual folder: {e}"),
        )
    })?;

    let mut entries = Vec::new();
    let mut used_files = BTreeSet::new();
    used_files.insert("manifest.json".to_string());
    used_files.insert("capsule.md".to_string());

    // Write manifest.json
    let manifest_rel = PathBuf::from(&folder_name).join("manifest.json");
    fs::write(mount_root.join(&manifest_rel), visible.to_json_string()?).map_err(|e| {
        ProtocolError::new(
            ErrorCode::StorageUnavailable,
            format!("write manifest: {e}"),
        )
    })?;
    entries.push(PlaceholderEntry {
        placeholder_id: format!("ph:{}:manifest", summary.id),
        capsule_id: summary.id.clone(),
        pinned_revision: visible.revision.clone(),
        relative_path: manifest_rel,
    });

    // Write reversible editable Markdown representation with stable node ID markers & base revision.
    let md_text = render_reversible_markdown(store, &visible)?;
    let md_rel = PathBuf::from(&folder_name).join("capsule.md");
    fs::write(mount_root.join(&md_rel), md_text).map_err(|e| {
        ProtocolError::new(
            ErrorCode::StorageUnavailable,
            format!("write markdown: {e}"),
        )
    })?;
    entries.push(PlaceholderEntry {
        placeholder_id: format!("ph:{}:markdown", summary.id),
        capsule_id: summary.id.clone(),
        pinned_revision: visible.revision.clone(),
        relative_path: md_rel,
    });

    // Materialize individually approved objects pinned to this revision.
    for node in &visible.nodes {
        if matches!(node.payload, PayloadDescriptor::External { .. }) {
            continue;
        }
        let bytes = store.read_payload(&visible.id, &visible.revision, &node.id)?;
        if let Some(max_b) = access.disclosure.max_payload_bytes {
            if bytes.len() as u64 > max_b {
                continue;
            }
        }
        let fname = sanitize_filename(&node.id, &mut used_files);
        let rel = PathBuf::from(&folder_name).join(&fname);
        fs::write(mount_root.join(&rel), bytes).map_err(|e| {
            ProtocolError::new(ErrorCode::StorageUnavailable, format!("write object: {e}"))
        })?;
        entries.push(PlaceholderEntry {
            placeholder_id: format!("ph:{}:node:{}", summary.id, node.id),
            capsule_id: summary.id.clone(),
            pinned_revision: visible.revision.clone(),
            relative_path: rel,
        });
    }

    Ok(entries)
}

/// Renders the reversible editable Markdown subset carrying `baseRevision` and stable node markers.
pub fn render_reversible_markdown(
    store: &VaultStore,
    manifest: &Manifest,
) -> Result<String, ProtocolError> {
    let mut out = format!("<!-- ctx:baseRevision={} -->\n", manifest.revision);
    for node in &manifest.nodes {
        if !node.media_type.starts_with("text/")
            || matches!(node.payload, PayloadDescriptor::External { .. })
        {
            continue;
        }
        let bytes = store.read_payload(&manifest.id, &manifest.revision, &node.id)?;
        let text = String::from_utf8_lossy(&bytes);
        let _ = write!(
            out,
            "\n<!-- ctx:node id={} mediaType={} -->\n{text}\n<!-- /ctx:node -->\n",
            node.id, node.media_type
        );
    }
    Ok(out)
}

/// Result of reconciling an edited Markdown file saved in a virtual folder (Phase 10.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MarkdownSaveOutcome {
    Committed {
        new_revision: String,
        updated_nodes: usize,
    },
    ConflictDraftCreated {
        draft_path: PathBuf,
        reason: String,
    },
}

/// Reconciles an edited `capsule.md` back into `store`.
/// - Preserves all unknown/binary nodes.
/// - NEVER infers deletion from an omitted section!
/// - Creates a recoverable conflict draft if `baseRevision` is stale or markers are malformed.
pub fn reconcile_editable_markdown_save(
    store: &VaultStore,
    capsule_id: &str,
    edited_markdown: &str,
    conflict_dir: &Path,
) -> Result<MarkdownSaveOutcome, ProtocolError> {
    let normalized_md = edited_markdown
        .strip_prefix('\u{FEFF}')
        .unwrap_or(edited_markdown);
    let Some(base_rev) = extract_base_revision(normalized_md) else {
        return create_conflict_draft(
            conflict_dir,
            capsule_id,
            edited_markdown,
            "missing ctx:baseRevision header",
        );
    };

    let parsed_sections = parse_markdown_node_sections(normalized_md);
    if parsed_sections.is_empty() {
        return create_conflict_draft(
            conflict_dir,
            capsule_id,
            edited_markdown,
            "no valid ctx:node sections found (deletions are never inferred from omission)",
        );
    }

    let summary = store.get_capsule_summary(capsule_id)?;
    if summary.head_revision != base_rev {
        return create_conflict_draft(
            conflict_dir,
            capsule_id,
            edited_markdown,
            "stale baseRevision; head advanced concurrently",
        );
    }

    let current = store.inspect_capsule(capsule_id, Some(&base_rev), ReadActivity::Background)?;
    let mut ops = Vec::new();
    for (node_id, new_body) in &parsed_sections {
        if let Some(existing) = current.nodes.iter().find(|n| &n.id == node_id) {
            let mut updated = existing.clone();
            updated.payload = PayloadDescriptor::Inline {
                base64: STANDARD.encode(new_body.as_bytes()),
            };
            updated.origin.observed_at = Utc::now().to_rfc3339();
            ops.push(CommitOperation::UpsertNode { node: updated });
        }
    }

    if ops.is_empty() {
        return create_conflict_draft(
            conflict_dir,
            capsule_id,
            edited_markdown,
            "no existing capsule nodes matched ctx:node sections",
        );
    }

    let updated_count = ops.len();
    let committed = match store.commit_revision(
        "local:vfs",
        capsule_id,
        &base_rev,
        &format!("vfs-md-{}", Uuid::now_v7().simple()),
        &ops,
    ) {
        Ok(m) => m,
        Err(e) if e.code == ErrorCode::RevisionConflict => {
            return create_conflict_draft(
                conflict_dir,
                capsule_id,
                edited_markdown,
                "stale baseRevision; head advanced concurrently",
            );
        }
        Err(e) => return Err(e),
    };

    Ok(MarkdownSaveOutcome::Committed {
        new_revision: committed.revision,
        updated_nodes: updated_count,
    })
}

/// Checks whether a filename is an editor temporary/swap file that must be ignored during save staging.
pub fn is_editor_temp_file(filename: &str) -> bool {
    let ext_is_temp = Path::new(filename)
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| {
            e.eq_ignore_ascii_case("tmp")
                || e.eq_ignore_ascii_case("swp")
                || e.eq_ignore_ascii_case("part")
        });
    ext_is_temp || filename.starts_with("~$") || filename.starts_with(".#")
}

/// Commits an incoming attachment dropped into a virtual folder (ignoring temp files).
pub fn commit_incoming_attachment(
    store: &VaultStore,
    capsule_id: &str,
    file_path: &Path,
) -> Result<Option<String>, ProtocolError> {
    let fname = file_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or_default();
    if is_editor_temp_file(fname) {
        return Ok(None);
    }

    let bytes = fs::read(file_path).map_err(|e| {
        ProtocolError::new(
            ErrorCode::NotFound,
            format!("failed reading incoming file: {e}"),
        )
    })?;
    let summary = store.get_capsule_summary(capsule_id)?;
    let node_id = format!("attach-{}", Uuid::now_v7().simple());
    let node = Node {
        id: node_id.clone(),
        media_type: "application/octet-stream".to_string(),
        payload: PayloadDescriptor::Inline {
            base64: STANDARD.encode(&bytes),
        },
        origin: OriginRecord {
            actor: "local:vfs-drop".to_string(),
            observed_at: Utc::now().to_rfc3339(),
            authenticated: Some(true),
            capture_kind: None,
            imported_from: None,
            extra: BTreeMap::new(),
        },
        schema_uri: None,
        extensions: None,
        extra: BTreeMap::new(),
    };
    let committed = store.commit_revision(
        "local:vfs",
        capsule_id,
        &summary.head_revision,
        &format!("vfs-attach-{}", Uuid::now_v7().simple()),
        &[CommitOperation::UpsertNode { node }],
    )?;
    Ok(Some(committed.revision))
}

/// Surface sensitivity metadata for explicit UI Automation / Accessibility capture (Phase 10.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SurfaceSensitivity {
    NormalTextSelection,
    PasswordOrCredentialSurface,
    PrivateBrowsingWindow,
    Unknown,
}

/// Evaluates whether explicit user-triggered desktop selection capture is permitted.
/// Fails CLOSED whenever sensitivity is `Unknown` or sensitive, and requires explicit user trigger.
pub fn authorize_desktop_capture(
    explicit_user_trigger: bool,
    selection_only: bool,
    sensitivity: SurfaceSensitivity,
) -> Result<(), ProtocolError> {
    if !explicit_user_trigger {
        return Err(ProtocolError::new(
            ErrorCode::PolicyBlocked,
            "continuous background polling is forbidden; explicit user trigger required",
        ));
    }
    if !selection_only {
        return Err(ProtocolError::new(
            ErrorCode::PolicyBlocked,
            "desktop capture is restricted to selected text by default",
        ));
    }
    match sensitivity {
        SurfaceSensitivity::NormalTextSelection => Ok(()),
        SurfaceSensitivity::PasswordOrCredentialSurface
        | SurfaceSensitivity::PrivateBrowsingWindow
        | SurfaceSensitivity::Unknown => Err(ProtocolError::new(
            ErrorCode::PolicyBlocked,
            "capture failed closed on sensitive or indeterminable desktop surface",
        )),
    }
}

fn extract_base_revision(md: &str) -> Option<String> {
    let first = md.lines().next()?.trim();
    first
        .strip_prefix("<!-- ctx:baseRevision=")?
        .strip_suffix(" -->")
        .map(ToString::to_string)
}

fn parse_markdown_node_sections(md: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut rest = md;
    while let Some(start_idx) = rest.find("<!-- ctx:node id=") {
        let after_start = &rest[start_idx + "<!-- ctx:node id=".len()..];
        let Some(header_end) = after_start.find(" -->") else {
            break;
        };
        let header = &after_start[..header_end];
        let node_id = header.split_whitespace().next().unwrap_or("").to_string();
        let body_start = &after_start[header_end + " -->".len()..];
        let Some(end_idx) = body_start.find("<!-- /ctx:node -->") else {
            break;
        };
        let raw_body = &body_start[..end_idx];
        let trimmed_start = raw_body
            .strip_prefix("\r\n")
            .or_else(|| raw_body.strip_prefix('\n'))
            .unwrap_or(raw_body);
        let body = trimmed_start
            .strip_suffix("\r\n")
            .or_else(|| trimmed_start.strip_suffix('\n'))
            .unwrap_or(trimmed_start)
            .to_string();
        if !node_id.is_empty() {
            out.push((node_id, body));
        }
        rest = &body_start[end_idx + "<!-- /ctx:node -->".len()..];
    }
    out
}

fn create_conflict_draft(
    conflict_dir: &Path,
    capsule_id: &str,
    content: &str,
    reason: &str,
) -> Result<MarkdownSaveOutcome, ProtocolError> {
    fs::create_dir_all(conflict_dir).map_err(|e| {
        ProtocolError::new(ErrorCode::StorageUnavailable, format!("conflict dir: {e}"))
    })?;
    let draft_path = conflict_dir.join(format!(
        "conflict-{}-{}.md",
        capsule_id,
        Uuid::now_v7().simple()
    ));
    fs::write(&draft_path, content).map_err(|e| {
        ProtocolError::new(ErrorCode::StorageUnavailable, format!("write draft: {e}"))
    })?;
    Ok(MarkdownSaveOutcome::ConflictDraftCreated {
        draft_path,
        reason: reason.to_string(),
    })
}
