//! Portable `.ctxpack` bundle export, strict staged verification, and import
//! (RFC-CTX-001 Phase 4.2).
//!
//! Portable bundles contain only `manifest.json` and `objects/<objectId>` entries—never
//! grants, session tokens, encryption keys, active subscriptions, or local OS paths.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs::File;
use std::io::{Read, Write};
use std::path::Path;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use ctx_protocol::error::{ErrorCode, ProtocolError};
use ctx_protocol::manifest::{Manifest, PayloadDescriptor};
use ctx_protocol::operations::{validate_bundle_entry_path, CommitOperation};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipArchive, ZipWriter};

use crate::vault::{CapsuleSummary, ReadActivity, VaultStore};

/// Maximum archive entries allowed in a single `.ctxpack`.
pub const MAX_BUNDLE_ENTRIES: usize = 10_000;

/// Maximum uncompressed size of a single archive entry (64 MiB).
pub const MAX_BUNDLE_ENTRY_BYTES: u64 = 64 * 1024 * 1024;

/// Maximum total uncompressed size across an entire `.ctxpack` (128 MiB).
pub const MAX_BUNDLE_TOTAL_BYTES: u64 = 128 * 1024 * 1024;

/// Maximum compression expansion ratio for entries > 64 KiB (anti-zip-bomb guard).
pub const MAX_EXPANSION_RATIO: u64 = 100;

/// Default maximum packed byte size for live internet snapshot sharing (16 MiB).
pub const DEFAULT_SHARE_MAX_PACKED_BYTES: u64 = 16 * 1024 * 1024;

/// Options controlling scoped shareable `.ctxpack` snapshot export (Phase 2).
#[derive(Debug, Clone)]
pub struct ScopedExportOptions {
    pub revision: Option<String>,
    pub exclude_nodes: BTreeSet<String>,
    pub strip_unreviewed_extensions: bool,
    pub max_packed_bytes: u64,
}

impl Default for ScopedExportOptions {
    fn default() -> Self {
        Self {
            revision: None,
            exclude_nodes: BTreeSet::new(),
            strip_unreviewed_extensions: true,
            max_packed_bytes: DEFAULT_SHARE_MAX_PACKED_BYTES,
        }
    }
}

/// Summary returned after freezing, scrubbing, staging, and verifying a shareable snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScopedExportReport {
    pub capsule_id: String,
    pub revision_id: String,
    pub graph_identity: String,
    pub bundle_sha256: String,
    pub packed_bytes: u64,
    pub node_count: usize,
    pub edge_count: usize,
    pub bundled_objects: usize,
    pub excluded_nodes: usize,
    pub stripped_extensions: usize,
    pub external_ref_count: usize,
}

/// Options controlling `.ctxpack` export.
#[derive(Debug, Clone, Default)]
pub struct ExportOptions {
    pub revision: Option<String>,
    pub exclude_nodes: BTreeSet<String>,
}

/// Summary returned after exporting a `.ctxpack`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExportReport {
    pub capsule_id: String,
    pub revision_id: String,
    pub graph_identity: String,
    pub node_count: usize,
    pub edge_count: usize,
    pub bundled_objects: usize,
}

/// Verified in-memory staged representation of a `.ctxpack` archive.
#[derive(Debug, Clone)]
pub struct VerifiedBundle {
    pub manifest: Manifest,
    pub objects: BTreeMap<String, Vec<u8>>,
    pub graph_identity: String,
}

/// Public verification summary returned by `ctx verify`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BundleVerificationReport {
    pub valid: bool,
    pub version: String,
    pub capsule_id: String,
    pub revision_id: String,
    pub graph_identity: String,
    pub node_count: usize,
    pub edge_count: usize,
    pub object_count: usize,
    pub total_payload_bytes: u64,
}

/// Explicit import semantics distinguishing copy/fork, restore, and merge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ImportMode {
    /// Create a brand-new capsule ID and revision ID from the bundle (`--as-copy`).
    Fork,
    /// Restore original capsule ID and revision ID; fails if capsule ID already exists (`--restore`).
    Restore,
    /// Commit bundle nodes and edges as a new revision onto an existing target capsule (`--merge`).
    Merge { target_capsule_id: String },
}

/// Summary returned after importing a `.ctxpack`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportReport {
    pub mode: String,
    pub source_capsule_id: String,
    pub capsule: CapsuleSummary,
    pub imported_nodes: usize,
    pub imported_edges: usize,
}

/// Exports a capsule revision (optionally excluding withheld nodes) to a portable `.ctxpack` ZIP.
pub fn export_ctxpack(
    store: &VaultStore,
    capsule_id: &str,
    dest_path: impl AsRef<Path>,
    options: &ExportOptions,
) -> Result<ExportReport, ProtocolError> {
    let mut manifest =
        store.inspect_capsule(capsule_id, options.revision.as_deref(), ReadActivity::User)?;

    // If nodes are excluded (scoped snapshot), strip them, dangling edges, tombstones, and parent history.
    if !options.exclude_nodes.is_empty() {
        manifest
            .nodes
            .retain(|n| !options.exclude_nodes.contains(&n.id));
        let kept: HashSet<&str> = manifest.nodes.iter().map(|n| n.id.as_str()).collect();
        manifest
            .edges
            .retain(|e| kept.contains(e.source.as_str()) && kept.contains(e.target.as_str()));
        manifest.parents.clear();
        if let Some(tombstones) = &mut manifest.tombstones {
            tombstones.retain(|t| !options.exclude_nodes.contains(&t.id));
            if tombstones.is_empty() {
                manifest.tombstones = None;
            }
        }
        if let Some(derived) = &mut manifest.derived_representations {
            derived.retain(|d| {
                kept.contains(d.output_node_id.as_str())
                    && !d
                        .input_node_ids
                        .iter()
                        .any(|inp| options.exclude_nodes.contains(inp))
            });
            if derived.is_empty() {
                manifest.derived_representations = None;
            }
        }
    }

    // Collect and verify every referenced ObjectRef payload from the vault.
    let mut bundled_objects: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    for node in &manifest.nodes {
        if let PayloadDescriptor::ObjectRef {
            object_id,
            digest,
            size,
        } = &node.payload
        {
            if bundled_objects.contains_key(object_id) {
                continue;
            }
            let bytes = store.read_payload(capsule_id, &manifest.revision, &node.id)?;
            let actual_digest = format!("sha256:{}", hex::encode(Sha256::digest(&bytes)));
            if bytes.len() as u64 != *size || actual_digest != *digest {
                return Err(ProtocolError::new(
                    ErrorCode::IntegrityMismatch,
                    format!("object '{object_id}' failed integrity check during export"),
                ));
            }
            bundled_objects.insert(object_id.clone(), bytes);
        }
    }

    manifest.validate()?;
    let graph_identity = manifest.graph_identity()?;
    let manifest_json = manifest.to_json_string()?;

    let file = File::create(dest_path.as_ref()).map_err(|e| {
        ProtocolError::new(
            ErrorCode::StorageUnavailable,
            format!("failed creating bundle file: {e}"),
        )
    })?;
    let mut zip = ZipWriter::new(file);
    let zip_opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);

    zip.start_file("manifest.json", zip_opts).map_err(zip_err)?;
    zip.write_all(manifest_json.as_bytes()).map_err(|e| {
        ProtocolError::new(ErrorCode::StorageUnavailable, format!("zip write: {e}"))
    })?;

    for (obj_id, bytes) in &bundled_objects {
        let entry_name = format!("objects/{obj_id}");
        validate_bundle_entry_path(&entry_name)?;
        zip.start_file(&entry_name, zip_opts).map_err(zip_err)?;
        zip.write_all(bytes).map_err(|e| {
            ProtocolError::new(ErrorCode::StorageUnavailable, format!("zip write: {e}"))
        })?;
    }

    let finished = zip.finish().map_err(zip_err)?;
    finished.sync_all().map_err(|e| {
        ProtocolError::new(ErrorCode::StorageUnavailable, format!("bundle fsync: {e}"))
    })?;

    Ok(ExportReport {
        capsule_id: manifest.id,
        revision_id: manifest.revision,
        graph_identity,
        node_count: manifest.nodes.len(),
        edge_count: manifest.edges.len(),
        bundled_objects: bundled_objects.len(),
    })
}

/// Strictly validates a `.ctxpack` archive in staging memory before any vault write.
///
/// Rejects duplicate entries, path traversal, symlinks, zip bombs / excessive expansion,
/// missing or unreferenced objects, invalid manifests, and digest/length mismatches.
pub fn verify_ctxpack(bundle_path: impl AsRef<Path>) -> Result<VerifiedBundle, ProtocolError> {
    let file = File::open(bundle_path.as_ref()).map_err(|e| {
        ProtocolError::new(
            ErrorCode::NotFound,
            format!("failed opening bundle file: {e}"),
        )
    })?;
    let archive_file_size = file
        .metadata()
        .map_err(|e| ProtocolError::new(ErrorCode::BundleInvalid, format!("stat bundle: {e}")))?
        .len();
    let mut archive = ZipArchive::new(file).map_err(|e| {
        ProtocolError::new(
            ErrorCode::BundleInvalid,
            format!("invalid ZIP archive: {e}"),
        )
    })?;

    if archive.len() > MAX_BUNDLE_ENTRIES {
        return Err(ProtocolError::new(
            ErrorCode::LimitExceeded,
            "bundle exceeds maximum allowed entry count",
        ));
    }

    let mut seen_names = HashSet::with_capacity(archive.len());
    let mut total_uncompressed: u64 = 0;
    let mut manifest_raw: Option<String> = None;
    let mut objects: BTreeMap<String, Vec<u8>> = BTreeMap::new();

    for idx in 0..archive.len() {
        let entry = archive.by_index(idx).map_err(|e| {
            ProtocolError::new(ErrorCode::BundleInvalid, format!("corrupt zip entry: {e}"))
        })?;

        // Check raw name before any normalization.
        let name = entry.name().to_string();
        if !seen_names.insert(name.clone()) {
            return Err(ProtocolError::new(
                ErrorCode::BundleInvalid,
                format!("duplicate archive entry '{name}'"),
            ));
        }

        // Reject Unix symlinks explicitly.
        if entry
            .unix_mode()
            .is_some_and(|mode| (mode & 0o170_000) == 0o120_000)
        {
            return Err(ProtocolError::new(
                ErrorCode::BundleInvalid,
                format!("symlink archive entry '{name}' is forbidden"),
            ));
        }

        validate_bundle_entry_path(&name)?;

        let compressed_size = entry.compressed_size();
        let declared_size = entry.size();
        if declared_size > MAX_BUNDLE_ENTRY_BYTES {
            return Err(ProtocolError::new(
                ErrorCode::LimitExceeded,
                format!("bundle entry '{name}' exceeds maximum entry size"),
            ));
        }

        // Bounded read guarding against lying ZIP headers and cumulative zip bombs.
        let remaining_total = MAX_BUNDLE_TOTAL_BYTES.saturating_sub(total_uncompressed);
        let read_cap = remaining_total.min(MAX_BUNDLE_ENTRY_BYTES);
        let mut buf = Vec::new();
        let mut limited = entry.take(read_cap + 1);
        limited.read_to_end(&mut buf).map_err(|e| {
            ProtocolError::new(
                ErrorCode::BundleInvalid,
                format!("failed reading bundle entry '{name}': {e}"),
            )
        })?;
        let actual_len = buf.len() as u64;
        if actual_len > read_cap {
            return Err(ProtocolError::new(
                ErrorCode::LimitExceeded,
                format!("bundle entry '{name}' exceeded hard decompression cap"),
            ));
        }

        // Anti-zip-bomb expansion ratio checks (reject lying compressed_size == 0 too).
        if actual_len > 0 && compressed_size == 0 {
            return Err(ProtocolError::new(
                ErrorCode::BundleInvalid,
                format!("bundle entry '{name}' declared compressed_size=0 for non-empty payload"),
            ));
        }
        if actual_len > 65_536
            && compressed_size > 0
            && (actual_len / compressed_size) > MAX_EXPANSION_RATIO
        {
            return Err(ProtocolError::new(
                ErrorCode::BundleInvalid,
                format!("bundle entry '{name}' exceeds maximum safe expansion ratio"),
            ));
        }

        total_uncompressed = total_uncompressed.saturating_add(actual_len);
        if total_uncompressed > MAX_BUNDLE_TOTAL_BYTES {
            return Err(ProtocolError::new(
                ErrorCode::LimitExceeded,
                "bundle exceeds maximum total uncompressed byte limit",
            ));
        }
        if total_uncompressed > 65_536
            && archive_file_size > 0
            && (total_uncompressed / archive_file_size) > MAX_EXPANSION_RATIO
        {
            return Err(ProtocolError::new(
                ErrorCode::BundleInvalid,
                "bundle total expansion ratio exceeds anti-zip-bomb limit",
            ));
        }

        if name == "manifest.json" {
            let text = String::from_utf8(buf).map_err(|_| {
                ProtocolError::new(ErrorCode::BundleInvalid, "manifest.json is not valid UTF-8")
            })?;
            manifest_raw = Some(text);
        } else if let Some(obj_id) = name.strip_prefix("objects/") {
            objects.insert(obj_id.to_string(), buf);
        }
    }

    let raw_manifest = manifest_raw.ok_or_else(|| {
        ProtocolError::new(
            ErrorCode::BundleInvalid,
            "bundle is missing root manifest.json",
        )
    })?;
    let manifest = Manifest::from_json_str(&raw_manifest)?;

    // Verify all referenced objects exist and match declared size + SHA-256 digest.
    let mut referenced_ids = HashSet::new();
    for node in &manifest.nodes {
        if let PayloadDescriptor::ObjectRef {
            object_id,
            digest,
            size,
        } = &node.payload
        {
            referenced_ids.insert(object_id.as_str());
            let bytes = objects.get(object_id).ok_or_else(|| {
                ProtocolError::new(
                    ErrorCode::BundleInvalid,
                    format!("manifest references missing bundled object '{object_id}'"),
                )
            })?;
            let actual_digest = format!("sha256:{}", hex::encode(Sha256::digest(bytes)));
            if bytes.len() as u64 != *size || actual_digest != *digest {
                return Err(ProtocolError::new(
                    ErrorCode::IntegrityMismatch,
                    format!("bundled object '{object_id}' failed size/SHA-256 verification"),
                ));
            }
        }
    }

    // Reject unreferenced extra objects (prevents smuggling hidden payloads inside bundles).
    for present_id in objects.keys() {
        if !referenced_ids.contains(present_id.as_str()) {
            return Err(ProtocolError::new(
                ErrorCode::BundleInvalid,
                format!("bundle contains unreferenced object 'objects/{present_id}'"),
            ));
        }
    }

    let graph_identity = manifest.graph_identity()?;
    Ok(VerifiedBundle {
        manifest,
        objects,
        graph_identity,
    })
}

/// Summarizes a verified `.ctxpack` for CLI inspection / JSON reporting.
pub fn summarize_verified_bundle(verified: &VerifiedBundle) -> BundleVerificationReport {
    let mut total_payload_bytes: u64 = 0;
    for node in &verified.manifest.nodes {
        match &node.payload {
            PayloadDescriptor::Inline { base64 } => {
                if let Ok(b) = STANDARD.decode(base64) {
                    total_payload_bytes = total_payload_bytes.saturating_add(b.len() as u64);
                }
            }
            PayloadDescriptor::ObjectRef { size, .. } => {
                total_payload_bytes = total_payload_bytes.saturating_add(*size);
            }
            PayloadDescriptor::External { .. } => {}
        }
    }

    BundleVerificationReport {
        valid: true,
        version: verified.manifest.version.clone(),
        capsule_id: verified.manifest.id.clone(),
        revision_id: verified.manifest.revision.clone(),
        graph_identity: verified.graph_identity.clone(),
        node_count: verified.manifest.nodes.len(),
        edge_count: verified.manifest.edges.len(),
        object_count: verified.objects.len(),
        total_payload_bytes,
    }
}

/// Verifies a `.ctxpack` in staging memory and imports it according to `mode`.
///
/// Marks imported origins as non-locally-authenticated (`authenticated: false`, `importedFrom`)
/// so imported provenance remains distinguishable from local commits (ADR-004).
pub fn import_ctxpack(
    store: &VaultStore,
    bundle_path: impl AsRef<Path>,
    mode: ImportMode,
    namespace: &str,
    requested_alias: Option<&str>,
) -> Result<ImportReport, ProtocolError> {
    let mut verified = verify_ctxpack(bundle_path)?;
    let source_capsule_id = verified.manifest.id.clone();
    let imported_tag = format!("ctxpack:{source_capsule_id}");

    // Unconditionally mark imported provenance on all nodes and edges (never trust spoofed importedFrom).
    for node in &mut verified.manifest.nodes {
        node.origin.authenticated = Some(false);
        node.origin.imported_from = Some(imported_tag.clone());
    }
    for edge in &mut verified.manifest.edges {
        if let Some(orig) = &mut edge.origin {
            orig.authenticated = Some(false);
            orig.imported_from = Some(imported_tag.clone());
        }
    }

    let imported_nodes = verified.manifest.nodes.len();
    let imported_edges = verified.manifest.edges.len();

    match mode {
        ImportMode::Fork => {
            let summary = store.import_verified_manifest(
                verified.manifest,
                &verified.objects,
                namespace,
                requested_alias,
                false,
            )?;
            Ok(ImportReport {
                mode: "fork".to_string(),
                source_capsule_id,
                capsule: summary,
                imported_nodes,
                imported_edges,
            })
        }
        ImportMode::Restore => {
            let summary = store.import_verified_manifest(
                verified.manifest,
                &verified.objects,
                namespace,
                requested_alias,
                true,
            )?;
            Ok(ImportReport {
                mode: "restore".to_string(),
                source_capsule_id,
                capsule: summary,
                imported_nodes,
                imported_edges,
            })
        }
        ImportMode::Merge { target_capsule_id } => {
            let target_summary = store.get_capsule_summary(&target_capsule_id)?;
            let mut ops = Vec::with_capacity(imported_nodes + imported_edges);

            for mut node in verified.manifest.nodes {
                // Convert ObjectRef payloads to inline base64 temporarily so commit_revision
                // re-stages and deduplicates them cleanly inside the target capsule's vault scope.
                if let PayloadDescriptor::ObjectRef { object_id, .. } = &node.payload {
                    if let Some(raw) = verified.objects.get(object_id) {
                        node.payload = PayloadDescriptor::Inline {
                            base64: STANDARD.encode(raw),
                        };
                    }
                }
                ops.push(CommitOperation::UpsertNode { node });
            }
            for edge in verified.manifest.edges {
                ops.push(CommitOperation::UpsertEdge { edge });
            }

            let idem = format!("merge-{}", Uuid::now_v7().simple());
            let _ = store.commit_revision(
                "local:cli-import",
                &target_capsule_id,
                &target_summary.head_revision,
                &idem,
                &ops,
            )?;
            let updated = store.get_capsule_summary(&target_capsule_id)?;
            Ok(ImportReport {
                mode: "merge".to_string(),
                source_capsule_id,
                capsule: updated,
                imported_nodes,
                imported_edges,
            })
        }
    }
}

/// Freezes a single revision into a clean, scrubbed, verified `.ctxpack` ready for sharing.
///
/// Strips private history (`parents`), tombstones, detached sources, local actor names, and
/// (by default) unreviewed extension fields. Preserves selected opaque payloads byte-for-byte
/// and verifies the written archive before returning.
pub fn export_scoped_ctxpack(
    store: &VaultStore,
    capsule_id: &str,
    dest_path: impl AsRef<Path>,
    options: &ScopedExportOptions,
) -> Result<ScopedExportReport, ProtocolError> {
    let dest = dest_path.as_ref();
    let mut manifest =
        store.inspect_capsule(capsule_id, options.revision.as_deref(), ReadActivity::User)?;
    let source_revision = manifest.revision.clone();

    let before_count = manifest.nodes.len();
    if !options.exclude_nodes.is_empty() {
        manifest
            .nodes
            .retain(|n| !options.exclude_nodes.contains(&n.id));
    }
    let excluded_nodes = before_count.saturating_sub(manifest.nodes.len());

    let kept: HashSet<String> = manifest.nodes.iter().map(|n| n.id.clone()).collect();
    manifest
        .edges
        .retain(|e| kept.contains(e.source.as_str()) && kept.contains(e.target.as_str()));

    let mut stripped_extensions = 0usize;
    let mut external_ref_count = 0usize;

    // Collect authorized object payloads BEFORE scrubbing/replacing manifest IDs.
    let mut bundled_objects: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    for node in &mut manifest.nodes {
        if let PayloadDescriptor::ObjectRef {
            object_id,
            digest,
            size,
        } = &node.payload
        {
            if !bundled_objects.contains_key(object_id) {
                let bytes = store.read_payload(capsule_id, &source_revision, &node.id)?;
                let actual_digest = format!("sha256:{}", hex::encode(Sha256::digest(&bytes)));
                if bytes.len() as u64 != *size || actual_digest != *digest {
                    return Err(ProtocolError::new(
                        ErrorCode::IntegrityMismatch,
                        format!(
                            "object '{object_id}' failed integrity check during snapshot export"
                        ),
                    ));
                }
                bundled_objects.insert(object_id.clone(), bytes);
            }
        } else if matches!(node.payload, PayloadDescriptor::External { .. }) {
            external_ref_count += 1;
        }

        // Scrub local provenance and unreviewed metadata.
        node.origin.authenticated = Some(false);
        node.origin.imported_from = None;
        node.origin.actor = "shared:snapshot".to_string();
        node.origin.extra.clear();
        node.extra.clear();
        if options.strip_unreviewed_extensions {
            if let Some(exts) = node.extensions.take() {
                stripped_extensions = stripped_extensions.saturating_add(exts.len());
            }
        }
    }

    for edge in &mut manifest.edges {
        edge.origin = None;
        edge.extra.clear();
        if options.strip_unreviewed_extensions {
            if let Some(exts) = edge.extensions.take() {
                stripped_extensions = stripped_extensions.saturating_add(exts.len());
            }
        }
    }

    // Fresh snapshot IDs; strip history, tombstones, detached sources, and private extensions.
    manifest.id = Uuid::now_v7().hyphenated().to_string();
    manifest.revision = Uuid::now_v7().hyphenated().to_string();
    manifest.parents.clear();
    manifest.tombstones = None;
    manifest.detached_sources = None;
    manifest.derived_representations = None;
    manifest.extra.clear();
    if options.strip_unreviewed_extensions {
        if let Some(exts) = manifest.extensions.take() {
            stripped_extensions = stripped_extensions.saturating_add(exts.len());
        }
    }

    manifest.validate()?;
    let graph_identity = manifest.graph_identity()?;
    let manifest_json = manifest.to_json_string()?;

    {
        let file = File::create(dest).map_err(|e| {
            ProtocolError::new(
                ErrorCode::StorageUnavailable,
                format!("failed creating scoped bundle file: {e}"),
            )
        })?;
        let mut zip = ZipWriter::new(file);
        let zip_opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);

        zip.start_file("manifest.json", zip_opts).map_err(zip_err)?;
        zip.write_all(manifest_json.as_bytes()).map_err(|e| {
            ProtocolError::new(ErrorCode::StorageUnavailable, format!("zip write: {e}"))
        })?;

        for (obj_id, bytes) in &bundled_objects {
            let entry_name = format!("objects/{obj_id}");
            validate_bundle_entry_path(&entry_name)?;
            zip.start_file(entry_name, zip_opts).map_err(zip_err)?;
            zip.write_all(bytes).map_err(|e| {
                ProtocolError::new(ErrorCode::StorageUnavailable, format!("zip write: {e}"))
            })?;
        }
        zip.finish().map_err(zip_err)?;
    }

    // Enforce packed byte limit and compute exact bundle digest before publishing.
    let meta = std::fs::metadata(dest).map_err(|e| {
        ProtocolError::new(
            ErrorCode::StorageUnavailable,
            format!("stat scoped bundle: {e}"),
        )
    })?;
    let packed_bytes = meta.len();
    if packed_bytes > options.max_packed_bytes {
        let _ = std::fs::remove_file(dest);
        return Err(ProtocolError::new(
            ErrorCode::LimitExceeded,
            format!(
                "snapshot size ({packed_bytes} bytes) exceeds maximum allowed share size ({} bytes)",
                options.max_packed_bytes
            ),
        ));
    }

    let mut hasher = Sha256::new();
    let mut reader = File::open(dest).map_err(|e| {
        ProtocolError::new(
            ErrorCode::StorageUnavailable,
            format!("read scoped bundle: {e}"),
        )
    })?;
    let mut chunk = [0u8; 16 * 1024];
    loop {
        let n = reader.read(&mut chunk).map_err(|e| {
            ProtocolError::new(
                ErrorCode::StorageUnavailable,
                format!("hash scoped bundle: {e}"),
            )
        })?;
        if n == 0 {
            break;
        }
        hasher.update(&chunk[..n]);
    }
    let bundle_sha256 = format!("sha256:{}", hex::encode(hasher.finalize()));

    // Self-verify the staged archive before returning so broken bundles are never offered.
    let _ = verify_ctxpack(dest)?;

    Ok(ScopedExportReport {
        capsule_id: capsule_id.to_string(),
        revision_id: source_revision,
        graph_identity,
        bundle_sha256,
        packed_bytes,
        node_count: manifest.nodes.len(),
        edge_count: manifest.edges.len(),
        bundled_objects: bundled_objects.len(),
        excluded_nodes,
        stripped_extensions,
        external_ref_count,
    })
}

/// Verifies a staged `.ctxpack` against `expected_bundle_sha256` and imports it as a fresh local
/// fork atomically together with a durable transfer receipt (`transfer_id`).
///
/// Returns `(ImportReport, already_imported)`.
pub fn import_ctxpack_with_receipt(
    store: &VaultStore,
    bundle_path: impl AsRef<Path>,
    namespace: &str,
    requested_alias: Option<&str>,
    transfer_id: &str,
    expected_bundle_sha256: &str,
) -> Result<(ImportReport, bool), ProtocolError> {
    let path = bundle_path.as_ref();
    let mut hasher = Sha256::new();
    let mut reader = File::open(path).map_err(|e| {
        ProtocolError::new(
            ErrorCode::NotFound,
            format!("cannot open staged bundle: {e}"),
        )
    })?;
    let mut buf = [0u8; 16 * 1024];
    loop {
        let n = reader.read(&mut buf).map_err(|e| {
            ProtocolError::new(
                ErrorCode::StorageUnavailable,
                format!("read staged bundle: {e}"),
            )
        })?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let actual_sha256 = format!("sha256:{}", hex::encode(hasher.finalize()));
    if actual_sha256 != expected_bundle_sha256 {
        return Err(ProtocolError::new(
            ErrorCode::IntegrityMismatch,
            "staged bundle digest does not match authenticated offer digest",
        ));
    }

    let mut verified = verify_ctxpack(path)?;
    let source_capsule_id = verified.manifest.id.clone();
    let imported_tag = format!("ctxshare:{transfer_id}");

    for node in &mut verified.manifest.nodes {
        node.origin.authenticated = Some(false);
        node.origin.imported_from = Some(imported_tag.clone());
    }
    for edge in &mut verified.manifest.edges {
        if let Some(orig) = &mut edge.origin {
            orig.authenticated = Some(false);
            orig.imported_from = Some(imported_tag.clone());
        }
    }

    let imported_nodes = verified.manifest.nodes.len();
    let imported_edges = verified.manifest.edges.len();
    let (summary, already_imported) = store.import_verified_manifest_with_receipt(
        verified.manifest,
        &verified.objects,
        namespace,
        requested_alias,
        transfer_id,
        expected_bundle_sha256,
    )?;

    Ok((
        ImportReport {
            mode: "fork".to_string(),
            source_capsule_id,
            capsule: summary,
            imported_nodes,
            imported_edges,
        },
        already_imported,
    ))
}

#[allow(clippy::needless_pass_by_value)]
fn zip_err(e: zip::result::ZipError) -> ProtocolError {
    ProtocolError::new(ErrorCode::BundleInvalid, format!("ZIP error: {e}"))
}
