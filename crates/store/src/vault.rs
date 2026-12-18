use std::collections::{BTreeMap, HashSet};
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, RwLock};
use std::time::Duration;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use ctx_protocol::alias::generate_alias;
use ctx_protocol::error::{ErrorCode, ProtocolError};
use ctx_protocol::manifest::{Edge, Manifest, Node, PayloadDescriptor};
use ctx_protocol::operations::CommitOperation;
use ctx_protocol::uri::{CtxUri, UriTarget};
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::blob_vault::{validate_object_id, BlobVault};
use crate::crypto::{
    length_prefixed_aad, KeyDomain, KeyProtector, PassphraseKeyProtector, VaultKeyring,
    VaultMasterKey,
};
use crate::schema::{configure_connection, migrate, CURRENT_SCHEMA_VERSION};

/// Default inline payload threshold (4 KiB per RFC draft).
pub const DEFAULT_INLINE_THRESHOLD_BYTES: usize = 4096;

/// Retention classification for a capsule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RetentionClass {
    Ephemeral,
    Active,
}

impl RetentionClass {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ephemeral => "ephemeral",
            Self::Active => "active",
        }
    }

    pub fn from_db(s: &str) -> Self {
        match s {
            "ephemeral" => Self::Ephemeral,
            _ => Self::Active,
        }
    }
}

/// Distinguishes user activity from background reads for retention tracking.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadActivity {
    User,
    Background,
}

/// Configurable vault storage policy.
#[derive(Debug, Clone)]
pub struct VaultConfig {
    pub inline_threshold_bytes: usize,
    pub ephemeral_ttl_hours: i64,
    pub active_ttl_days: i64,
    pub registered_namespaces: Vec<String>,
    pub orphan_grace_period: Duration,
}

impl Default for VaultConfig {
    fn default() -> Self {
        Self {
            inline_threshold_bytes: DEFAULT_INLINE_THRESHOLD_BYTES,
            ephemeral_ttl_hours: 24,
            active_ttl_days: 30,
            registered_namespaces: vec!["local".to_string()],
            orphan_grace_period: Duration::from_secs(300),
        }
    }
}

/// Durable record proving an internet transfer completed and committed locally.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TransferReceipt {
    pub transfer_id: String,
    pub bundle_digest: String,
    pub capsule_id: String,
    pub created_at: String,
}

/// Summary metadata for a stored capsule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CapsuleSummary {
    pub id: String,
    pub alias: Option<String>,
    pub head_revision: String,
    pub local_seq: i64,
    pub pinned: bool,
    pub archived: bool,
    pub retention_class: RetentionClass,
    pub created_at: String,
    pub last_user_activity_at: String,
    pub last_background_read_at: Option<String>,
}

/// Result of resolving a `ctx://` URI against the local vault.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResolvedTarget {
    pub capsule_id: String,
    pub revision_id: String,
    pub node_id: Option<String>,
    pub uri: CtxUri,
}

/// Event row persisted in `event_outbox`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OutboxEvent {
    pub cursor_seq: i64,
    pub capsule_id: String,
    pub revision_id: String,
    pub event_kind: String,
    pub created_at: String,
}

/// Result of polling `event_outbox` from an opaque cursor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OutboxPollResult {
    pub events: Vec<OutboxEvent>,
    pub latest_cursor: i64,
    pub resync_required: bool,
}

/// Revision history header entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RevisionSummary {
    pub revision_id: String,
    pub local_seq: i64,
    pub parents: Vec<String>,
    pub created_at: String,
}

/// Stored enrolled client record (authentication token is stored hashed; browser origin bound at enrollment).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StoredClient {
    pub client_id: String,
    pub principal_kind: String,
    pub display_name: String,
    pub token_hash: String,
    #[serde(default)]
    pub origin_binding: Option<String>,
    pub revoked: bool,
    pub created_at: String,
}

/// Stored encrypted grant record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StoredGrantRow {
    pub grant_id: String,
    pub client_id: String,
    pub capsule_id: String,
    pub grant_json: String,
    pub revoked: bool,
    pub expires_at: Option<String>,
    pub created_at: String,
}

/// Health & integrity verification report produced by `verify_vault()`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VaultHealthReport {
    pub schema_version: u32,
    pub active_key_version: u32,
    pub capsules_checked: usize,
    pub revisions_checked: usize,
    pub objects_checked: usize,
    pub damaged_objects: Vec<String>,
    pub damaged_revisions: Vec<String>,
}

#[derive(Debug, Serialize, Deserialize)]
struct BackupArchiveV1 {
    format_version: String,
    created_at: String,
    capsules: Vec<BackupCapsuleRecord>,
    aliases: Vec<BackupAliasRecord>,
    revisions: Vec<BackupRevisionRecord>,
    objects: Vec<BackupObjectRecord>,
}

#[derive(Debug, Serialize, Deserialize)]
struct BackupCapsuleRecord {
    id: String,
    head_revision: String,
    local_seq: i64,
    pinned: bool,
    archived: bool,
    retention_class: String,
    created_at: String,
    last_user_activity_at: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct BackupAliasRecord {
    namespace: String,
    alias: String,
    capsule_id: String,
    retired: bool,
    created_at: String,
    retired_at: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
struct BackupRevisionRecord {
    revision_id: String,
    capsule_id: String,
    local_seq: i64,
    manifest_json: String,
    created_at: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct BackupObjectRecord {
    object_id: String,
    capsule_id: String,
    digest: String,
    size: u64,
    bytes_base64: String,
}

/// Durable local storage engine combining a single-writer `SQLite` WAL store,
/// AEAD column encryption, versioned key envelopes, an encrypted payload blob vault,
/// and a strictly in-memory search index (zero plaintext written to unencrypted `SQLite`).
#[derive(Debug)]
pub struct VaultStore {
    root: PathBuf,
    db_path: PathBuf,
    blobs: BlobVault,
    writer: Mutex<Connection>,
    keyring: RwLock<Option<VaultKeyring>>,
    /// Strictly in-memory text search index (`capsule_id -> (node_id -> lowercase_text)`),
    /// rebuilt on unlock and cleared immediately on lock/delete so zero plaintext sits on disk.
    search_index: RwLock<BTreeMap<String, BTreeMap<String, String>>>,
    config: VaultConfig,
}

impl VaultStore {
    /// Opens or initializes a vault at `root`, unwrapping or creating the master key envelope.
    pub fn open(
        root: impl AsRef<Path>,
        protector: &dyn KeyProtector,
        config: VaultConfig,
    ) -> Result<Self, ProtocolError> {
        let root = root.as_ref().to_path_buf();
        fs::create_dir_all(&root).map_err(|e| {
            ProtocolError::new(
                ErrorCode::StorageUnavailable,
                format!("failed creating vault root: {e}"),
            )
        })?;
        let blobs = BlobVault::open(&root)?;
        let db_path = root.join("vault.sqlite");

        let mut conn = Connection::open(&db_path).map_err(|e| {
            ProtocolError::new(
                ErrorCode::StorageUnavailable,
                format!("failed opening SQLite vault: {e}"),
            )
        })?;
        configure_connection(&conn)?;
        migrate(&mut conn)?;

        let keyring = load_or_init_keyring(&conn, protector)?;

        let store = Self {
            root,
            db_path,
            blobs,
            writer: Mutex::new(conn),
            keyring: RwLock::new(Some(keyring)),
            search_index: RwLock::new(BTreeMap::new()),
            config,
        };
        let _ = store.rebuild_fts_index();
        Ok(store)
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn blob_vault(&self) -> &BlobVault {
        &self.blobs
    }

    pub fn config(&self) -> &VaultConfig {
        &self.config
    }

    /// Locks the vault in memory, zeroizing active keys and clearing the in-memory search index.
    pub fn lock(&self) -> Result<(), ProtocolError> {
        let mut guard = self
            .keyring
            .write()
            .map_err(|_| ProtocolError::new(ErrorCode::InternalError, "keyring lock poisoned"))?;
        *guard = None;
        if let Ok(mut idx) = self.search_index.write() {
            idx.clear();
        }
        Ok(())
    }

    pub fn is_locked(&self) -> bool {
        self.keyring.read().map(|g| g.is_none()).unwrap_or(true)
    }

    /// Unlocks a locked vault by unwrapping persisted key envelopes with `protector`.
    pub fn unlock(&self, protector: &dyn KeyProtector) -> Result<(), ProtocolError> {
        let conn = self.open_read_conn()?;
        let kr = load_or_init_keyring(&conn, protector)?;
        {
            let mut guard = self.keyring.write().map_err(|_| {
                ProtocolError::new(ErrorCode::InternalError, "keyring lock poisoned")
            })?;
            *guard = Some(kr);
        }
        let _ = self.rebuild_fts_index();
        Ok(())
    }

    fn current_keyring(&self) -> Result<VaultKeyring, ProtocolError> {
        let guard = self
            .keyring
            .read()
            .map_err(|_| ProtocolError::new(ErrorCode::InternalError, "keyring lock poisoned"))?;
        guard
            .clone()
            .ok_or_else(|| ProtocolError::new(ErrorCode::StorageUnavailable, "vault is locked"))
    }

    fn open_read_conn(&self) -> Result<Connection, ProtocolError> {
        let conn = Connection::open(&self.db_path).map_err(|e| {
            ProtocolError::new(
                ErrorCode::StorageUnavailable,
                format!("failed opening read snapshot connection: {e}"),
            )
        })?;
        configure_connection(&conn)?;
        Ok(conn)
    }

    /// Creates a new capsule with initial nodes/edges in a single durable transaction.
    #[allow(clippy::too_many_arguments)]
    pub fn create_capsule(
        &self,
        client_id: &str,
        idempotency_key: Option<&str>,
        namespace: &str,
        requested_alias: Option<&str>,
        mut initial_nodes: Vec<Node>,
        initial_edges: Vec<Edge>,
        retention_class: RetentionClass,
    ) -> Result<CapsuleSummary, ProtocolError> {
        let kr = self.current_keyring()?;
        if !self
            .config
            .registered_namespaces
            .iter()
            .any(|ns| ns == namespace)
        {
            return Err(ProtocolError::new(
                ErrorCode::NamespaceUnknown,
                format!("namespace '{namespace}' is not registered locally"),
            ));
        }

        // Reject caller-supplied ObjectRefs on create (new capsule has no prior objects!).
        for node in &initial_nodes {
            if matches!(node.payload, PayloadDescriptor::ObjectRef { .. }) {
                return Err(ProtocolError::new(
                    ErrorCode::InvalidRequest,
                    "caller-supplied ObjectRef is forbidden on capsule creation",
                ));
            }
        }

        let input_hash = hash_create_input(
            namespace,
            requested_alias,
            &initial_nodes,
            &initial_edges,
            retention_class,
        )?;

        let mut conn = self
            .writer
            .lock()
            .map_err(|_| ProtocolError::new(ErrorCode::InternalError, "writer lock poisoned"))?;

        if let Some(idem) = idempotency_key {
            if let Some(replayed) = check_idempotency::<CapsuleSummary>(
                &conn,
                client_id,
                idem,
                "capsule.create",
                &input_hash,
                &kr,
            )? {
                return Ok(replayed);
            }
        }

        let capsule_id = Uuid::now_v7().hyphenated().to_string();
        let revision_id = Uuid::now_v7().hyphenated().to_string();
        let now = Utc::now().to_rfc3339();

        // Capture searchable text before offloading >4 KiB payloads to ObjectRef!
        let searchable_texts = extract_searchable_texts(&initial_nodes);

        // Stage blobs INSIDE self.writer lock so gc_orphans can never race with unpublished blobs.
        let mut staged_objs = Vec::new();
        let mut per_capsule_dedup: BTreeMap<String, (String, u64, u32)> = BTreeMap::new();
        for node in &mut initial_nodes {
            offload_large_inline_payload(
                &self.blobs,
                &capsule_id,
                node,
                self.config.inline_threshold_bytes,
                &kr,
                &mut per_capsule_dedup,
                &mut staged_objs,
            )?;
        }

        let manifest = Manifest {
            version: ctx_protocol::PROTOCOL_VERSION.to_string(),
            id: capsule_id.clone(),
            revision: revision_id.clone(),
            parents: Vec::new(),
            required_features: None,
            nodes: initial_nodes,
            edges: initial_edges,
            tombstones: None,
            detached_sources: None,
            derived_representations: None,
            extensions: None,
            extra: BTreeMap::new(),
        };
        manifest.validate()?;
        let manifest_json = manifest.to_json_string()?;
        let manifest_enc = kr.encrypt(
            KeyDomain::Database,
            &revision_aad(&capsule_id, &revision_id),
            manifest_json.as_bytes(),
        )?;

        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(db_err)?;

        let assigned_alias =
            allocate_alias_in_tx(&tx, namespace, requested_alias, &capsule_id, &now)?;

        tx.execute(
            "INSERT INTO capsules (id, head_revision, local_seq, pinned, archived, retention_class, created_at, last_user_activity_at)
             VALUES (?1, ?2, 1, 0, 0, ?3, ?4, ?4)",
            params![capsule_id, revision_id, retention_class.as_str(), now],
        )
        .map_err(db_err)?;

        tx.execute(
            "INSERT INTO revisions (revision_id, capsule_id, local_seq, manifest_enc, created_at)
             VALUES (?1, ?2, 1, ?3, ?4)",
            params![revision_id, capsule_id, manifest_enc, now],
        )
        .map_err(db_err)?;

        for (obj_id, digest, size, key_ver) in &staged_objs {
            let digest_enc = kr.encrypt(
                KeyDomain::Database,
                &object_digest_aad(&capsule_id, obj_id),
                digest.as_bytes(),
            )?;
            tx.execute(
                "INSERT INTO object_references (object_id, capsule_id, digest_enc, size, key_version, damaged, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, 0, ?6)",
                params![obj_id, capsule_id, digest_enc, *size as i64, *key_ver, now],
            )
            .map_err(db_err)?;
        }

        index_manifest_metadata_in_tx(&tx, &manifest)?;

        tx.execute(
            "INSERT INTO event_outbox (capsule_id, revision_id, event_kind, created_at)
             VALUES (?1, ?2, 'capsule.created', ?3)",
            params![capsule_id, revision_id, now],
        )
        .map_err(db_err)?;

        let summary = CapsuleSummary {
            id: capsule_id.clone(),
            alias: Some(assigned_alias),
            head_revision: revision_id,
            local_seq: 1,
            pinned: false,
            archived: false,
            retention_class,
            created_at: now.clone(),
            last_user_activity_at: now.clone(),
            last_background_read_at: None,
        };

        if let Some(idem) = idempotency_key {
            save_idempotency(
                &tx,
                client_id,
                idem,
                Some(&capsule_id),
                "capsule.create",
                &input_hash,
                &summary,
                &kr,
                &now,
            )?;
        }

        tx.commit().map_err(db_err)?;
        self.update_search_index_for_capsule(&capsule_id, searchable_texts);
        Ok(summary)
    }

    /// Commits a list of operations atomically against `base_revision` with optimistic concurrency
    /// and idempotency guarantees.
    pub fn commit_revision(
        &self,
        client_id: &str,
        capsule_id: &str,
        base_revision: &str,
        idempotency_key: &str,
        operations: &[CommitOperation],
    ) -> Result<Manifest, ProtocolError> {
        let kr = self.current_keyring()?;
        let input_hash = hash_commit_input(capsule_id, base_revision, operations)?;

        let mut conn = self
            .writer
            .lock()
            .map_err(|_| ProtocolError::new(ErrorCode::InternalError, "writer lock poisoned"))?;

        if let Some(replayed) = check_idempotency::<Manifest>(
            &conn,
            client_id,
            idempotency_key,
            "capsule.commit",
            &input_hash,
            &kr,
        )? {
            return Ok(replayed);
        }

        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(db_err)?;

        let row: Option<(String, i64, i64)> = tx
            .query_row(
                "SELECT head_revision, local_seq, archived FROM capsules WHERE id = ?1",
                [capsule_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
            .map_err(db_err)?;

        let Some((current_head, current_seq, archived)) = row else {
            return Err(ProtocolError::new(ErrorCode::NotFound, "capsule not found"));
        };
        if archived != 0 {
            return Err(ProtocolError::new(
                ErrorCode::Forbidden,
                "capsule is archived (read-only)",
            ));
        }
        if current_head != base_revision {
            return Err(ProtocolError::new(
                ErrorCode::RevisionConflict,
                format!(
                    "base_revision '{base_revision}' does not match current head '{current_head}'"
                ),
            ));
        }

        let mut manifest = load_manifest_in_conn(&tx, capsule_id, &current_head, &kr)?;

        // Collect existing ObjectRef (object_id, digest, size) triples in current manifest
        // to prevent cross-capsule injection or digest/size spoofing DoS.
        let allowed_existing_objs: HashSet<(String, String, u64)> = manifest
            .nodes
            .iter()
            .filter_map(|n| match &n.payload {
                PayloadDescriptor::ObjectRef {
                    object_id,
                    digest,
                    size,
                } => Some((object_id.clone(), digest.clone(), *size)),
                _ => None,
            })
            .collect();

        let mut per_capsule_dedup = load_capsule_dedup_map(&tx, capsule_id, &kr)?;
        let mut newly_staged = Vec::new();
        let mut stored_ops = Vec::with_capacity(operations.len());

        for op in operations {
            match op {
                CommitOperation::UpsertNode { node } => {
                    if let PayloadDescriptor::ObjectRef {
                        object_id,
                        digest,
                        size,
                    } = &node.payload
                    {
                        if !allowed_existing_objs.contains(&(
                            object_id.clone(),
                            digest.clone(),
                            *size,
                        )) {
                            return Err(ProtocolError::new(
                                ErrorCode::Forbidden,
                                format!("unverified ObjectRef '{object_id}' rejected in commit"),
                            ));
                        }
                    }
                    let mut n = node.clone();
                    offload_large_inline_payload(
                        &self.blobs,
                        capsule_id,
                        &mut n,
                        self.config.inline_threshold_bytes,
                        &kr,
                        &mut per_capsule_dedup,
                        &mut newly_staged,
                    )?;
                    stored_ops.push(CommitOperation::UpsertNode { node: n.clone() });
                    if let Some(pos) = manifest.nodes.iter().position(|e| e.id == n.id) {
                        manifest.nodes[pos] = n;
                    } else {
                        manifest.nodes.push(n);
                    }
                }
                CommitOperation::RemoveNode { node_id } => {
                    manifest.nodes.retain(|n| n.id != *node_id);
                    manifest
                        .edges
                        .retain(|e| e.source != *node_id && e.target != *node_id);
                    if let Some(derived) = &mut manifest.derived_representations {
                        derived.retain(|d| d.output_node_id != *node_id);
                        if derived.is_empty() {
                            manifest.derived_representations = None;
                        }
                    }
                    stored_ops.push(op.clone());
                }
                CommitOperation::UpsertEdge { edge } => {
                    if let Some(pos) = manifest.edges.iter().position(|e| e.id == edge.id) {
                        manifest.edges[pos] = edge.clone();
                    } else {
                        manifest.edges.push(edge.clone());
                    }
                    stored_ops.push(op.clone());
                }
                CommitOperation::RemoveEdge { edge_id } => {
                    manifest.edges.retain(|e| e.id != *edge_id);
                    stored_ops.push(op.clone());
                }
                CommitOperation::SetExtension { namespace, value } => {
                    let exts = manifest.extensions.get_or_insert_with(BTreeMap::new);
                    exts.insert(namespace.clone(), value.clone());
                    stored_ops.push(op.clone());
                }
            }
        }

        let new_rev = Uuid::now_v7().hyphenated().to_string();
        let next_seq = current_seq + 1;
        let now = Utc::now().to_rfc3339();

        manifest.parents = vec![current_head.clone()];
        manifest.revision.clone_from(&new_rev);
        manifest.validate()?;

        let manifest_json = manifest.to_json_string()?;
        let manifest_enc = kr.encrypt(
            KeyDomain::Database,
            &revision_aad(capsule_id, &new_rev),
            manifest_json.as_bytes(),
        )?;

        // Persist offloaded `stored_ops` (never bloating SQLite with 85 MiB base64!).
        let ops_json = serde_json::to_vec(&stored_ops).map_err(|e| {
            ProtocolError::new(ErrorCode::InternalError, format!("ops encode: {e}"))
        })?;
        let ops_enc = kr.encrypt(
            KeyDomain::Database,
            &ops_aad(capsule_id, &new_rev),
            &ops_json,
        )?;

        tx.execute(
            "INSERT INTO revisions (revision_id, capsule_id, local_seq, manifest_enc, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![new_rev, capsule_id, next_seq, manifest_enc, now],
        )
        .map_err(db_err)?;

        tx.execute(
            "INSERT INTO parent_links (revision_id, parent_revision_id) VALUES (?1, ?2)",
            params![new_rev, current_head],
        )
        .map_err(db_err)?;

        tx.execute(
            "INSERT INTO operations (capsule_id, revision_id, operations_enc, created_at)
             VALUES (?1, ?2, ?3, ?4)",
            params![capsule_id, new_rev, ops_enc, now],
        )
        .map_err(db_err)?;

        for (obj_id, digest, size, key_ver) in &newly_staged {
            let digest_enc = kr.encrypt(
                KeyDomain::Database,
                &object_digest_aad(capsule_id, obj_id),
                digest.as_bytes(),
            )?;
            tx.execute(
                "INSERT INTO object_references (object_id, capsule_id, digest_enc, size, key_version, damaged, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, 0, ?6)",
                params![obj_id, capsule_id, digest_enc, *size as i64, *key_ver, now],
            )
            .map_err(db_err)?;
        }

        tx.execute(
            "UPDATE capsules SET head_revision = ?1, local_seq = ?2, last_user_activity_at = ?3 WHERE id = ?4",
            params![new_rev, next_seq, now, capsule_id],
        )
        .map_err(db_err)?;

        index_manifest_metadata_in_tx(&tx, &manifest)?;

        tx.execute(
            "INSERT INTO event_outbox (capsule_id, revision_id, event_kind, created_at)
             VALUES (?1, ?2, 'capsule.revised', ?3)",
            params![capsule_id, new_rev, now],
        )
        .map_err(db_err)?;

        save_idempotency(
            &tx,
            client_id,
            idempotency_key,
            Some(capsule_id),
            "capsule.commit",
            &input_hash,
            &manifest,
            &kr,
            &now,
        )?;

        tx.commit().map_err(db_err)?;

        let searchable = extract_searchable_texts_with_blobs(&manifest, &self.blobs, &kr);
        self.update_search_index_for_capsule(capsule_id, searchable);
        Ok(manifest)
    }

    /// Lists all capsules via a snapshot read.
    pub fn list_capsules(
        &self,
        include_archived: bool,
    ) -> Result<Vec<CapsuleSummary>, ProtocolError> {
        let _kr = self.current_keyring()?;
        let conn = self.open_read_conn()?;

        let sql = if include_archived {
            "SELECT c.id,
                    (SELECT a.alias FROM aliases a WHERE a.capsule_id = c.id AND a.retired = 0 LIMIT 1),
                    c.head_revision, c.local_seq, c.pinned, c.archived, c.retention_class,
                    c.created_at, c.last_user_activity_at, c.last_background_read_at
             FROM capsules c
             ORDER BY c.created_at DESC"
        } else {
            "SELECT c.id,
                    (SELECT a.alias FROM aliases a WHERE a.capsule_id = c.id AND a.retired = 0 LIMIT 1),
                    c.head_revision, c.local_seq, c.pinned, c.archived, c.retention_class,
                    c.created_at, c.last_user_activity_at, c.last_background_read_at
             FROM capsules c
             WHERE c.archived = 0
             ORDER BY c.created_at DESC"
        };

        let mut stmt = conn.prepare(sql).map_err(db_err)?;
        let rows = stmt
            .query_map([], |r| {
                Ok(CapsuleSummary {
                    id: r.get(0)?,
                    alias: r.get(1)?,
                    head_revision: r.get(2)?,
                    local_seq: r.get(3)?,
                    pinned: r.get::<_, i64>(4)? != 0,
                    archived: r.get::<_, i64>(5)? != 0,
                    retention_class: RetentionClass::from_db(&r.get::<_, String>(6)?),
                    created_at: r.get(7)?,
                    last_user_activity_at: r.get(8)?,
                    last_background_read_at: r.get(9)?,
                })
            })
            .map_err(db_err)?;

        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(db_err)?);
        }
        Ok(out)
    }

    /// Resolves ONLY the durable capsule ID for a `ctx://` URI without checking `?rev=`
    /// (allowing authorization before revision inspection so no existence oracle exists).
    pub fn resolve_capsule_id_only(
        &self,
        raw_uri: &str,
    ) -> Result<(String, CtxUri), ProtocolError> {
        let _kr = self.current_keyring()?;
        let uri = CtxUri::parse_with_fallback(raw_uri)?;

        if !self
            .config
            .registered_namespaces
            .iter()
            .any(|ns| ns == &uri.namespace)
        {
            return Err(ProtocolError::new(
                ErrorCode::NamespaceUnknown,
                format!("namespace '{}' is not registered locally", uri.namespace),
            ));
        }

        let conn = self.open_read_conn()?;
        let capsule_id = match &uri.target {
            UriTarget::Alias { alias } => conn
                .query_row(
                    "SELECT capsule_id FROM aliases WHERE namespace = ?1 AND alias = ?2 AND retired = 0",
                    params![uri.namespace, alias],
                    |r| r.get::<_, String>(0),
                )
                .optional()
                .map_err(db_err)?
                .ok_or_else(|| ProtocolError::new(ErrorCode::NotFound, "capsule not found"))?,
            UriTarget::CapsuleId { capsule_id } => {
                let exists: Option<String> = conn
                    .query_row("SELECT id FROM capsules WHERE id = ?1", [capsule_id], |r| r.get(0))
                    .optional()
                    .map_err(db_err)?;
                exists.ok_or_else(|| ProtocolError::new(ErrorCode::NotFound, "capsule not found"))?
            }
        };
        Ok((capsule_id, uri))
    }

    /// Resolves a `ctx://` URI locally inside a single consistent read transaction.
    pub fn resolve_uri(&self, raw_uri: &str) -> Result<ResolvedTarget, ProtocolError> {
        let _kr = self.current_keyring()?;
        let uri = CtxUri::parse_with_fallback(raw_uri)?;

        if !self
            .config
            .registered_namespaces
            .iter()
            .any(|ns| ns == &uri.namespace)
        {
            return Err(ProtocolError::new(
                ErrorCode::NamespaceUnknown,
                format!("namespace '{}' is not registered locally", uri.namespace),
            ));
        }

        let mut conn = self.open_read_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Deferred)
            .map_err(db_err)?;

        let capsule_id = match &uri.target {
            UriTarget::Alias { alias } => tx
                .query_row(
                    "SELECT capsule_id FROM aliases WHERE namespace = ?1 AND alias = ?2 AND retired = 0",
                    params![uri.namespace, alias],
                    |r| r.get::<_, String>(0),
                )
                .optional()
                .map_err(db_err)?
                .ok_or_else(|| ProtocolError::new(ErrorCode::NotFound, "alias not found"))?,
            UriTarget::CapsuleId { capsule_id } => {
                let exists: Option<String> = tx
                    .query_row("SELECT id FROM capsules WHERE id = ?1", [capsule_id], |r| r.get(0))
                    .optional()
                    .map_err(db_err)?;
                exists.ok_or_else(|| ProtocolError::new(ErrorCode::NotFound, "capsule not found"))?
            }
        };

        let revision_id = if let Some(rev) = &uri.rev {
            let exists: Option<String> = tx
                .query_row(
                    "SELECT revision_id FROM revisions WHERE capsule_id = ?1 AND revision_id = ?2",
                    params![capsule_id, rev],
                    |r| r.get(0),
                )
                .optional()
                .map_err(db_err)?;
            exists.ok_or_else(|| ProtocolError::new(ErrorCode::NotFound, "revision not found"))?
        } else {
            tx.query_row(
                "SELECT head_revision FROM capsules WHERE id = ?1",
                [&capsule_id],
                |r| r.get::<_, String>(0),
            )
            .optional()
            .map_err(db_err)?
            .ok_or_else(|| ProtocolError::new(ErrorCode::NotFound, "capsule not found"))?
        };

        Ok(ResolvedTarget {
            capsule_id,
            revision_id,
            node_id: uri.node_id.clone(),
            uri,
        })
    }

    /// Inspects a capsule at a specific revision (or head), tracking user vs background activity.
    pub fn inspect_capsule(
        &self,
        capsule_id: &str,
        revision_opt: Option<&str>,
        activity: ReadActivity,
    ) -> Result<Manifest, ProtocolError> {
        let kr = self.current_keyring()?;
        let conn = self.open_read_conn()?;

        let rev_id = match revision_opt {
            Some(r) => r.to_string(),
            None => conn
                .query_row(
                    "SELECT head_revision FROM capsules WHERE id = ?1",
                    [capsule_id],
                    |r| r.get::<_, String>(0),
                )
                .optional()
                .map_err(db_err)?
                .ok_or_else(|| ProtocolError::new(ErrorCode::NotFound, "capsule not found"))?,
        };

        let manifest = load_manifest_in_conn(&conn, capsule_id, &rev_id, &kr)?;

        let now = Utc::now().to_rfc3339();
        if let Ok(writer) = self.writer.lock() {
            match activity {
                ReadActivity::User => {
                    let _ = writer.execute(
                        "UPDATE capsules SET last_user_activity_at = ?1 WHERE id = ?2",
                        params![now, capsule_id],
                    );
                }
                ReadActivity::Background => {
                    let _ = writer.execute(
                        "UPDATE capsules SET last_background_read_at = ?1 WHERE id = ?2",
                        params![now, capsule_id],
                    );
                }
            }
        }

        Ok(manifest)
    }

    /// Returns the local sequence number for a specific immutable revision.
    pub fn revision_local_seq(
        &self,
        capsule_id: &str,
        revision_id: &str,
    ) -> Result<Option<i64>, ProtocolError> {
        let _kr = self.current_keyring()?;
        let conn = self.open_read_conn()?;
        conn.query_row(
            "SELECT local_seq FROM revisions WHERE capsule_id = ?1 AND revision_id = ?2",
            params![capsule_id, revision_id],
            |r| r.get(0),
        )
        .optional()
        .map_err(db_err)
    }

    /// Lists immutable revisions for a capsule ordered by local sequence.
    pub fn list_revisions(&self, capsule_id: &str) -> Result<Vec<RevisionSummary>, ProtocolError> {
        let _kr = self.current_keyring()?;
        let conn = self.open_read_conn()?;

        let mut stmt = conn
            .prepare(
                "SELECT revision_id, local_seq, created_at FROM revisions WHERE capsule_id = ?1 ORDER BY local_seq ASC",
            )
            .map_err(db_err)?;
        let rows = stmt
            .query_map([capsule_id], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, String>(2)?,
                ))
            })
            .map_err(db_err)?;

        let mut out = Vec::new();
        for row in rows {
            let (revision_id, local_seq, created_at) = row.map_err(db_err)?;
            let mut p_stmt = conn
                .prepare("SELECT parent_revision_id FROM parent_links WHERE revision_id = ?1")
                .map_err(db_err)?;
            let parents: Vec<String> = p_stmt
                .query_map([&revision_id], |r| r.get(0))
                .map_err(db_err)?
                .collect::<Result<Vec<_>, _>>()
                .map_err(db_err)?;
            out.push(RevisionSummary {
                revision_id,
                local_seq,
                parents,
                created_at,
            });
        }
        Ok(out)
    }

    /// Reads and verifies raw payload bytes for a node at a given revision.
    /// Marks corrupted external objects as `damaged = 1` if verification fails.
    pub fn read_payload(
        &self,
        capsule_id: &str,
        revision_id: &str,
        node_id: &str,
    ) -> Result<Vec<u8>, ProtocolError> {
        let kr = self.current_keyring()?;
        let conn = self.open_read_conn()?;
        let manifest = load_manifest_in_conn(&conn, capsule_id, revision_id, &kr)?;

        let node = manifest
            .nodes
            .iter()
            .find(|n| n.id == node_id)
            .ok_or_else(|| ProtocolError::new(ErrorCode::NotFound, "node not found"))?;

        match &node.payload {
            PayloadDescriptor::Inline { base64 } => STANDARD.decode(base64).map_err(|_| {
                ProtocolError::new(
                    ErrorCode::IntegrityMismatch,
                    "corrupt inline base64 payload",
                )
            }),
            PayloadDescriptor::ObjectRef {
                object_id,
                digest,
                size,
            } => match self
                .blobs
                .read_and_verify(capsule_id, object_id, digest, *size, &kr)
            {
                Ok(bytes) => Ok(bytes),
                Err(e) => {
                    if e.code == ErrorCode::IntegrityMismatch {
                        if let Ok(writer) = self.writer.lock() {
                            let _ = writer.execute(
                                "UPDATE object_references SET damaged = 1 WHERE object_id = ?1",
                                [object_id],
                            );
                        }
                    }
                    Err(e)
                }
            },
            PayloadDescriptor::External { .. } => Err(ProtocolError::new(
                ErrorCode::InvalidRequest,
                "externalRef payloads are inert and cannot be read directly",
            )),
        }
    }

    /// Queries the strictly in-memory search index safely (handles hyphens, quotes, UUIDs, and >4 KiB text).
    /// Zero plaintext is stored in `SQLite` on disk; returns `StorageUnavailable` when locked.
    pub fn search_fts(&self, query: &str) -> Result<Vec<(String, String)>, ProtocolError> {
        let _kr = self.current_keyring()?;
        let terms: Vec<String> = query
            .split_whitespace()
            .map(|t| {
                t.trim_matches(|c: char| c == '"' || c == '\'')
                    .to_ascii_lowercase()
            })
            .filter(|t| !t.is_empty())
            .collect();
        if terms.is_empty() {
            return Ok(Vec::new());
        }

        let guard = self
            .search_index
            .read()
            .map_err(|_| ProtocolError::new(ErrorCode::InternalError, "search lock poisoned"))?;

        let mut hits = Vec::new();
        for (cap_id, nodes) in guard.iter() {
            for (node_id, lower_text) in nodes {
                if terms.iter().all(|term| lower_text.contains(term.as_str())) {
                    hits.push((cap_id.clone(), node_id.clone()));
                    if hits.len() >= 100 {
                        return Ok(hits);
                    }
                }
            }
        }
        Ok(hits)
    }

    /// Rebuilds the in-memory search index from current encrypted capsule head manifests & blobs.
    pub fn rebuild_fts_index(&self) -> Result<usize, ProtocolError> {
        let kr = self.current_keyring()?;
        let conn = self.open_read_conn()?;

        let heads: Vec<(String, String)> = {
            let mut stmt = conn
                .prepare("SELECT id, head_revision FROM capsules")
                .map_err(db_err)?;
            let mapped = stmt
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
                .map_err(db_err)?;
            mapped.collect::<Result<Vec<_>, _>>().map_err(db_err)?
        };

        let mut new_index = BTreeMap::new();
        let mut count = 0usize;
        for (cap_id, rev_id) in heads {
            if let Ok(manifest) = load_manifest_in_conn(&conn, &cap_id, &rev_id, &kr) {
                let texts = extract_searchable_texts_with_blobs(&manifest, &self.blobs, &kr);
                count += texts.len();
                if !texts.is_empty() {
                    new_index.insert(cap_id, texts);
                }
            }
        }

        if let Ok(mut guard) = self.search_index.write() {
            *guard = new_index;
        }
        Ok(count)
    }

    fn update_search_index_for_capsule(&self, capsule_id: &str, texts: BTreeMap<String, String>) {
        if let Ok(mut guard) = self.search_index.write() {
            if texts.is_empty() {
                guard.remove(capsule_id);
            } else {
                guard.insert(capsule_id.to_string(), texts);
            }
        }
    }

    /// Pins or unpins a capsule against automatic retention expiry.
    pub fn set_pinned(&self, capsule_id: &str, pinned: bool) -> Result<(), ProtocolError> {
        let _kr = self.current_keyring()?;
        let conn = self
            .writer
            .lock()
            .map_err(|_| ProtocolError::new(ErrorCode::InternalError, "writer lock poisoned"))?;
        let changed = conn
            .execute(
                "UPDATE capsules SET pinned = ?1 WHERE id = ?2",
                params![i64::from(pinned), capsule_id],
            )
            .map_err(db_err)?;
        if changed == 0 {
            return Err(ProtocolError::new(ErrorCode::NotFound, "capsule not found"));
        }
        Ok(())
    }

    /// Archives or unarchives a capsule (archived capsules reject mutations).
    pub fn set_archived(&self, capsule_id: &str, archived: bool) -> Result<(), ProtocolError> {
        let _kr = self.current_keyring()?;
        let conn = self
            .writer
            .lock()
            .map_err(|_| ProtocolError::new(ErrorCode::InternalError, "writer lock poisoned"))?;
        let changed = conn
            .execute(
                "UPDATE capsules SET archived = ?1 WHERE id = ?2",
                params![i64::from(archived), capsule_id],
            )
            .map_err(db_err)?;
        if changed == 0 {
            return Err(ProtocolError::new(ErrorCode::NotFound, "capsule not found"));
        }
        Ok(())
    }

    /// Deletes a capsule completely: history, indexes, search entries, derived caches, grants,
    /// idempotency replay rows, and blobs. Retires aliases against silent reuse (ADR-001).
    pub fn delete_capsule(&self, capsule_id: &str) -> Result<(), ProtocolError> {
        let _kr = self.current_keyring()?;
        let mut conn = self
            .writer
            .lock()
            .map_err(|_| ProtocolError::new(ErrorCode::InternalError, "writer lock poisoned"))?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(db_err)?;

        let obj_ids = delete_capsule_in_tx(&tx, capsule_id)?;
        tx.commit().map_err(db_err)?;

        if let Ok(mut guard) = self.search_index.write() {
            guard.remove(capsule_id);
        }
        for obj_id in obj_ids {
            let _ = self.blobs.remove_object(&obj_id);
        }
        Ok(())
    }

    /// Sweeps expired unpinned, unarchived capsules based solely on `last_user_activity_at`,
    /// re-checking pin/archive/activity inside the delete transaction to eliminate TOCTOU races.
    pub fn sweep_expired(&self, now: DateTime<Utc>) -> Result<Vec<String>, ProtocolError> {
        let _kr = self.current_keyring()?;
        let mut conn = self
            .writer
            .lock()
            .map_err(|_| ProtocolError::new(ErrorCode::InternalError, "writer lock poisoned"))?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(db_err)?;

        let candidates: Vec<(String, String, String)> = {
            let mut stmt = tx
                .prepare(
                    "SELECT id, retention_class, last_user_activity_at
                     FROM capsules WHERE pinned = 0 AND archived = 0",
                )
                .map_err(db_err)?;
            let mapped = stmt
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
                .map_err(db_err)?;
            mapped.collect::<Result<Vec<_>, _>>().map_err(db_err)?
        };

        let mut deleted_caps = Vec::new();
        let mut blobs_to_remove = Vec::new();

        for (id, class_str, last_user_ts) in candidates {
            let Ok(parsed) = DateTime::parse_from_rfc3339(&last_user_ts) else {
                continue;
            };
            let last_utc = parsed.with_timezone(&Utc);
            let ttl = match RetentionClass::from_db(&class_str) {
                RetentionClass::Ephemeral => ChronoDuration::hours(self.config.ephemeral_ttl_hours),
                RetentionClass::Active => ChronoDuration::days(self.config.active_ttl_days),
            };
            if now - last_utc >= ttl {
                match delete_capsule_in_tx(&tx, &id) {
                    Ok(objs) => {
                        deleted_caps.push(id);
                        blobs_to_remove.extend(objs);
                    }
                    Err(e) if e.code == ErrorCode::NotFound => {}
                    Err(e) => return Err(e),
                }
            }
        }

        tx.commit().map_err(db_err)?;

        if let Ok(mut guard) = self.search_index.write() {
            for cid in &deleted_caps {
                guard.remove(cid);
            }
        }
        for obj_id in blobs_to_remove {
            let _ = self.blobs.remove_object(&obj_id);
        }
        Ok(deleted_caps)
    }

    /// Writes a derived cache entry associated with a capsule (purged on delete).
    pub fn put_derived_cache(
        &self,
        cache_key: &str,
        capsule_id: &str,
        revision_id: &str,
        payload: &[u8],
    ) -> Result<(), ProtocolError> {
        let kr = self.current_keyring()?;
        let enc = kr.encrypt(
            KeyDomain::Database,
            &derived_cache_aad(capsule_id, revision_id, cache_key),
            payload,
        )?;
        let conn = self
            .writer
            .lock()
            .map_err(|_| ProtocolError::new(ErrorCode::InternalError, "writer lock poisoned"))?;
        conn.execute(
            "INSERT OR REPLACE INTO derived_caches (cache_key, capsule_id, revision_id, payload_enc, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![cache_key, capsule_id, revision_id, enc, Utc::now().to_rfc3339()],
        )
        .map_err(db_err)?;
        Ok(())
    }

    /// Reclaims abandoned staging files and unreferenced object blobs older than `grace_period`,
    /// serialized under `self.writer` so concurrent commits/imports can never lose in-flight blobs.
    pub fn gc_orphans(&self, grace_period: Duration) -> Result<usize, ProtocolError> {
        let _kr = self.current_keyring()?;
        let conn = self
            .writer
            .lock()
            .map_err(|_| ProtocolError::new(ErrorCode::InternalError, "writer lock poisoned"))?;
        let mut stmt = conn
            .prepare("SELECT object_id FROM object_references")
            .map_err(db_err)?;
        let referenced: HashSet<String> = stmt
            .query_map([], |r| r.get(0))
            .map_err(db_err)?
            .collect::<Result<HashSet<_>, _>>()
            .map_err(db_err)?;
        self.blobs.reclaim_orphans(&referenced, grace_period)
    }

    /// Polls outbox events after `after_cursor` inside a single consistent read transaction.
    pub fn poll_outbox_since(
        &self,
        after_cursor: i64,
        limit: usize,
    ) -> Result<OutboxPollResult, ProtocolError> {
        self.poll_outbox_filtered(after_cursor, limit, None)
    }

    /// Polls outbox events with optional SQL-level `capsule_id` filter.
    pub fn poll_outbox_filtered(
        &self,
        after_cursor: i64,
        limit: usize,
        capsule_id: Option<&str>,
    ) -> Result<OutboxPollResult, ProtocolError> {
        let _kr = self.current_keyring()?;
        let mut conn = self.open_read_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Deferred)
            .map_err(db_err)?;

        let bounds: (Option<i64>, Option<i64>) = tx
            .query_row(
                "SELECT MIN(cursor_seq), MAX(cursor_seq) FROM event_outbox",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .map_err(db_err)?;

        let min_cursor = bounds.0.unwrap_or(0);
        let latest_cursor = bounds.1.unwrap_or(0);

        if after_cursor > 0 && min_cursor > 0 && after_cursor < min_cursor - 1 {
            return Ok(OutboxPollResult {
                events: Vec::new(),
                latest_cursor,
                resync_required: true,
            });
        }

        let events = if let Some(cid) = capsule_id {
            let mut stmt = tx
                .prepare(
                    "SELECT cursor_seq, capsule_id, revision_id, event_kind, created_at
                     FROM event_outbox
                     WHERE cursor_seq > ?1 AND capsule_id = ?2
                     ORDER BY cursor_seq ASC
                     LIMIT ?3",
                )
                .map_err(db_err)?;
            let mapped = stmt
                .query_map(params![after_cursor, cid, limit as i64], |r| {
                    Ok(OutboxEvent {
                        cursor_seq: r.get(0)?,
                        capsule_id: r.get(1)?,
                        revision_id: r.get(2)?,
                        event_kind: r.get(3)?,
                        created_at: r.get(4)?,
                    })
                })
                .map_err(db_err)?;
            mapped.collect::<Result<Vec<_>, _>>().map_err(db_err)?
        } else {
            let mut stmt = tx
                .prepare(
                    "SELECT cursor_seq, capsule_id, revision_id, event_kind, created_at
                     FROM event_outbox
                     WHERE cursor_seq > ?1
                     ORDER BY cursor_seq ASC
                     LIMIT ?2",
                )
                .map_err(db_err)?;
            let mapped = stmt
                .query_map(params![after_cursor, limit as i64], |r| {
                    Ok(OutboxEvent {
                        cursor_seq: r.get(0)?,
                        capsule_id: r.get(1)?,
                        revision_id: r.get(2)?,
                        event_kind: r.get(3)?,
                        created_at: r.get(4)?,
                    })
                })
                .map_err(db_err)?;
            mapped.collect::<Result<Vec<_>, _>>().map_err(db_err)?
        };

        Ok(OutboxPollResult {
            events,
            latest_cursor,
            resync_required: false,
        })
    }

    /// Fetches the most recent outbox event matching `(capsule_id, revision_id)` in O(log n)
    /// via `ORDER BY cursor_seq DESC LIMIT 1` (never scanning oldest rows!).
    pub fn latest_outbox_for_revision(
        &self,
        capsule_id: &str,
        revision_id: &str,
    ) -> Result<Option<OutboxEvent>, ProtocolError> {
        let _kr = self.current_keyring()?;
        let conn = self.open_read_conn()?;
        conn.query_row(
            "SELECT cursor_seq, capsule_id, revision_id, event_kind, created_at
             FROM event_outbox
             WHERE capsule_id = ?1 AND revision_id = ?2
             ORDER BY cursor_seq DESC
             LIMIT 1",
            params![capsule_id, revision_id],
            |r| {
                Ok(OutboxEvent {
                    cursor_seq: r.get(0)?,
                    capsule_id: r.get(1)?,
                    revision_id: r.get(2)?,
                    event_kind: r.get(3)?,
                    created_at: r.get(4)?,
                })
            },
        )
        .optional()
        .map_err(db_err)
    }

    /// Prunes older outbox entries keeping the most recent `keep_last` records.
    pub fn prune_outbox(&self, keep_last: usize) -> Result<usize, ProtocolError> {
        let _kr = self.current_keyring()?;
        let conn = self
            .writer
            .lock()
            .map_err(|_| ProtocolError::new(ErrorCode::InternalError, "writer lock poisoned"))?;
        let deleted = conn
            .execute(
                "DELETE FROM event_outbox
                 WHERE cursor_seq NOT IN (
                     SELECT cursor_seq FROM event_outbox ORDER BY cursor_seq DESC LIMIT ?1
                 )",
                [keep_last as i64],
            )
            .map_err(db_err)?;
        Ok(deleted)
    }

    /// Crash-safe key rotation:
    /// 1. Commits new key envelope (`active = 0`) to `key_envelopes` FIRST so the new key is durable.
    /// 2. Publishes new key version into in-memory keyring (aborting cleanly if vault was locked).
    /// 3. Re-encrypts all blobs AND all encrypted `SQLite` tables under `new_version`.
    /// 4. Marks `new_version` as `active = 1` atomically on completion.
    pub fn rotate_master_key(&self, protector: &dyn KeyProtector) -> Result<u32, ProtocolError> {
        let mut conn = self
            .writer
            .lock()
            .map_err(|_| ProtocolError::new(ErrorCode::InternalError, "writer lock poisoned"))?;

        let mut kr = self.current_keyring()?;
        let new_master = VaultMasterKey::generate();
        let wrapped = protector.wrap(new_master.as_bytes())?;
        let now = Utc::now().to_rfc3339();

        // Step 1: Allocate next monotonic version from SQLite (never colliding with prior aborted rotations)
        // and durably persist new key envelope (`active = 0`) BEFORE re-encrypting any blob on disk!
        let new_version: u32 = {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(db_err)?;
            let next_ver: u32 = tx
                .query_row(
                    "SELECT COALESCE(MAX(version), 0) + 1 FROM key_envelopes",
                    [],
                    |r| r.get(0),
                )
                .map_err(db_err)?;
            tx.execute(
                "INSERT INTO key_envelopes (version, protector_kind, wrapped_master_key, created_at, active)
                 VALUES (?1, ?2, ?3, ?4, 0)",
                params![next_ver, protector.kind(), wrapped, now],
            )
            .map_err(db_err)?;
            tx.commit().map_err(db_err)?;
            next_ver
        };

        // Step 2: Register `new_version` in live keyring as INACTIVE (`make_active = false`) so
        // concurrent readers can decrypt rotated blobs while live writers stay on the committed active key
        // until Step 4 commits. Local `kr` uses `new_version` as active for re-encryption.
        kr.insert_version(new_version, &new_master, true);
        {
            let mut guard = self.keyring.write().map_err(|_| {
                ProtocolError::new(ErrorCode::InternalError, "keyring lock poisoned")
            })?;
            let Some(live_kr) = guard.as_mut() else {
                return Err(ProtocolError::new(
                    ErrorCode::StorageUnavailable,
                    "vault was locked during key rotation",
                ));
            };
            live_kr.insert_version(new_version, &new_master, false);
        }

        // Step 3: Re-encrypt blobs and all encrypted SQLite rows atomically under `new_version`.
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(db_err)?;

        let objects: Vec<(String, String, Vec<u8>, i64)> = {
            let mut stmt = tx
                .prepare("SELECT object_id, capsule_id, digest_enc, size FROM object_references WHERE damaged = 0")
                .map_err(db_err)?;
            let mapped = stmt
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
                .map_err(db_err)?;
            mapped.collect::<Result<Vec<_>, _>>().map_err(db_err)?
        };

        for (obj_id, cap_id, digest_enc, size) in objects {
            let digest_bytes = kr.decrypt(
                KeyDomain::Database,
                &object_digest_aad(&cap_id, &obj_id),
                &digest_enc,
            )?;
            let digest = String::from_utf8(digest_bytes).map_err(|_| {
                ProtocolError::new(ErrorCode::IntegrityMismatch, "corrupt digest utf8")
            })?;
            let rotated_ver =
                self.blobs
                    .reencrypt_object(&cap_id, &obj_id, &digest, size as u64, &kr)?;
            let new_digest_enc = kr.encrypt(
                KeyDomain::Database,
                &object_digest_aad(&cap_id, &obj_id),
                digest.as_bytes(),
            )?;
            tx.execute(
                "UPDATE object_references SET key_version = ?1, digest_enc = ?2 WHERE object_id = ?3",
                params![rotated_ver, new_digest_enc, obj_id],
            )
            .map_err(db_err)?;
        }

        // Re-encrypt revisions.manifest_enc under new_version.
        let revisions: Vec<(String, String, Vec<u8>)> = {
            let mut stmt = tx
                .prepare("SELECT capsule_id, revision_id, manifest_enc FROM revisions")
                .map_err(db_err)?;
            let mapped = stmt
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
                .map_err(db_err)?;
            mapped.collect::<Result<Vec<_>, _>>().map_err(db_err)?
        };
        for (cap_id, rev_id, enc) in revisions {
            let aad = revision_aad(&cap_id, &rev_id);
            let plain = kr.decrypt(KeyDomain::Database, &aad, &enc)?;
            let reenc = kr.encrypt(KeyDomain::Database, &aad, &plain)?;
            tx.execute(
                "UPDATE revisions SET manifest_enc = ?1 WHERE revision_id = ?2",
                params![reenc, rev_id],
            )
            .map_err(db_err)?;
        }

        // Re-encrypt grants.grant_enc under new_version.
        let grants = {
            let mut stmt = tx
                .prepare(
                    "SELECT grant_id, client_id, capsule_id, expires_at, grant_enc FROM grants",
                )
                .map_err(db_err)?;
            let mapped = stmt
                .query_map([], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, Option<String>>(3)?,
                        r.get::<_, Vec<u8>>(4)?,
                    ))
                })
                .map_err(db_err)?;
            mapped.collect::<Result<Vec<_>, _>>().map_err(db_err)?
        };
        for (gid, cid, cap_id, exp, enc) in grants {
            let aad = grant_aad(&cid, &gid, &cap_id, exp.as_deref().unwrap_or(""));
            let plain = kr.decrypt(KeyDomain::Database, &aad, &enc)?;
            let reenc = kr.encrypt(KeyDomain::Database, &aad, &plain)?;
            tx.execute(
                "UPDATE grants SET grant_enc = ?1 WHERE grant_id = ?2",
                params![reenc, gid],
            )
            .map_err(db_err)?;
        }

        // Re-encrypt operations.operations_enc under new_version.
        let operations_rows: Vec<(i64, String, String, Vec<u8>)> = {
            let mut stmt = tx
                .prepare("SELECT op_seq, capsule_id, revision_id, operations_enc FROM operations")
                .map_err(db_err)?;
            let mapped = stmt
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
                .map_err(db_err)?;
            mapped.collect::<Result<Vec<_>, _>>().map_err(db_err)?
        };
        for (op_seq, cap_id, rev_id, enc) in operations_rows {
            let aad = ops_aad(&cap_id, &rev_id);
            let plain = kr.decrypt(KeyDomain::Database, &aad, &enc)?;
            let reenc = kr.encrypt(KeyDomain::Database, &aad, &plain)?;
            tx.execute(
                "UPDATE operations SET operations_enc = ?1 WHERE op_seq = ?2",
                params![reenc, op_seq],
            )
            .map_err(db_err)?;
        }

        // Re-encrypt derived_caches.payload_enc under new_version.
        let cache_rows: Vec<(String, String, String, Vec<u8>)> = {
            let mut stmt = tx
                .prepare(
                    "SELECT cache_key, capsule_id, revision_id, payload_enc FROM derived_caches",
                )
                .map_err(db_err)?;
            let mapped = stmt
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
                .map_err(db_err)?;
            mapped.collect::<Result<Vec<_>, _>>().map_err(db_err)?
        };
        for (cache_key, cap_id, rev_id, enc) in cache_rows {
            let aad = derived_cache_aad(&cap_id, &rev_id, &cache_key);
            let plain = kr.decrypt(KeyDomain::Database, &aad, &enc)?;
            let reenc = kr.encrypt(KeyDomain::Database, &aad, &plain)?;
            tx.execute(
                "UPDATE derived_caches SET payload_enc = ?1 WHERE cache_key = ?2",
                params![reenc, cache_key],
            )
            .map_err(db_err)?;
        }

        // Re-encrypt idempotency_keys.response_enc under new_version.
        let idem_rows = {
            let mut stmt = tx
                .prepare("SELECT client_id, idempotency_key, operation, input_hash, response_enc FROM idempotency_keys")
                .map_err(db_err)?;
            let mapped = stmt
                .query_map([], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, Vec<u8>>(4)?,
                    ))
                })
                .map_err(db_err)?;
            mapped.collect::<Result<Vec<_>, _>>().map_err(db_err)?
        };
        for (cid, key, op_name, input_hash, enc) in idem_rows {
            let aad = idem_aad(&cid, &key, &op_name, &input_hash);
            let plain = kr.decrypt(KeyDomain::Database, &aad, &enc)?;
            let reenc = kr.encrypt(KeyDomain::Database, &aad, &plain)?;
            tx.execute(
                "UPDATE idempotency_keys SET response_enc = ?1 WHERE client_id = ?2 AND idempotency_key = ?3",
                params![reenc, cid, key],
            )
            .map_err(db_err)?;
        }

        // Step 4: Mark `new_version` active atomically, then flip in-memory active version!
        tx.execute("UPDATE key_envelopes SET active = 0", [])
            .map_err(db_err)?;
        tx.execute(
            "UPDATE key_envelopes SET active = 1 WHERE version = ?1",
            [new_version],
        )
        .map_err(db_err)?;

        tx.commit().map_err(db_err)?;

        if let Ok(mut guard) = self.keyring.write() {
            if let Some(live_kr) = guard.as_mut() {
                live_kr.insert_version(new_version, &new_master, true);
            }
        }
        Ok(new_version)
    }

    /// Verifies every committed revision and payload blob digest, marking damaged objects explicitly.
    pub fn verify_vault(&self) -> Result<VaultHealthReport, ProtocolError> {
        let kr = self.current_keyring()?;
        let conn = self.open_read_conn()?;

        let capsules_checked: usize = conn
            .query_row("SELECT COUNT(*) FROM capsules", [], |r| r.get::<_, i64>(0))
            .map_err(db_err)? as usize;

        let mut rev_stmt = conn
            .prepare("SELECT capsule_id, revision_id, manifest_enc FROM revisions")
            .map_err(db_err)?;
        let rev_rows = rev_stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, Vec<u8>>(2)?,
                ))
            })
            .map_err(db_err)?;

        let mut revisions_checked = 0usize;
        let mut damaged_revisions = Vec::new();
        for row in rev_rows {
            let (cap_id, rev_id, enc) = row.map_err(db_err)?;
            revisions_checked += 1;
            let ok = kr
                .decrypt(KeyDomain::Database, &revision_aad(&cap_id, &rev_id), &enc)
                .ok()
                .and_then(|b| String::from_utf8(b).ok())
                .and_then(|s| Manifest::from_json_str(&s).ok())
                .is_some();
            if !ok {
                damaged_revisions.push(rev_id);
            }
        }

        let mut obj_stmt = conn
            .prepare("SELECT object_id, capsule_id, digest_enc, size FROM object_references")
            .map_err(db_err)?;
        let obj_rows = obj_stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, Vec<u8>>(2)?,
                    r.get::<_, i64>(3)?,
                ))
            })
            .map_err(db_err)?;

        let mut objects_checked = 0usize;
        let mut damaged_objects = Vec::new();
        for row in obj_rows {
            let (obj_id, cap_id, digest_enc, size) = row.map_err(db_err)?;
            objects_checked += 1;
            let ok = kr
                .decrypt(
                    KeyDomain::Database,
                    &object_digest_aad(&cap_id, &obj_id),
                    &digest_enc,
                )
                .ok()
                .and_then(|b| String::from_utf8(b).ok())
                .is_some_and(|digest| {
                    self.blobs
                        .read_and_verify(&cap_id, &obj_id, &digest, size as u64, &kr)
                        .is_ok()
                });
            if !ok {
                damaged_objects.push(obj_id);
            }
        }
        drop(rev_stmt);
        drop(obj_stmt);
        drop(conn);

        if !damaged_objects.is_empty() {
            if let Ok(writer) = self.writer.lock() {
                for obj_id in &damaged_objects {
                    let _ = writer.execute(
                        "UPDATE object_references SET damaged = 1 WHERE object_id = ?1",
                        [obj_id],
                    );
                }
            }
        }

        Ok(VaultHealthReport {
            schema_version: CURRENT_SCHEMA_VERSION,
            active_key_version: kr.active_version(),
            capsules_checked,
            revisions_checked,
            objects_checked,
            damaged_objects,
            damaged_revisions,
        })
    }

    /// Creates a consistent, non-torn, device-independent encrypted `.ctxbackup`.
    pub fn create_encrypted_backup(
        &self,
        dest_path: impl AsRef<Path>,
        recovery_passphrase: &str,
        fast_kdf_for_test: bool,
    ) -> Result<(), ProtocolError> {
        let kr = self.current_keyring()?;
        // Hold writer lock across snapshot read + blob reads so backup is strictly consistent (no torn state).
        let mut conn = self
            .writer
            .lock()
            .map_err(|_| ProtocolError::new(ErrorCode::InternalError, "writer lock poisoned"))?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Deferred)
            .map_err(db_err)?;

        let mut capsules = Vec::new();
        {
            let mut stmt = tx
                .prepare(
                    "SELECT id, head_revision, local_seq, pinned, archived, retention_class, created_at, last_user_activity_at FROM capsules ORDER BY id ASC",
                )
                .map_err(db_err)?;
            for row in stmt
                .query_map([], |r| {
                    Ok(BackupCapsuleRecord {
                        id: r.get(0)?,
                        head_revision: r.get(1)?,
                        local_seq: r.get(2)?,
                        pinned: r.get::<_, i64>(3)? != 0,
                        archived: r.get::<_, i64>(4)? != 0,
                        retention_class: r.get(5)?,
                        created_at: r.get(6)?,
                        last_user_activity_at: r.get(7)?,
                    })
                })
                .map_err(db_err)?
            {
                capsules.push(row.map_err(db_err)?);
            }
        }

        let mut aliases = Vec::new();
        {
            let mut stmt = tx
                .prepare(
                    "SELECT namespace, alias, capsule_id, retired, created_at, retired_at FROM aliases",
                )
                .map_err(db_err)?;
            for row in stmt
                .query_map([], |r| {
                    Ok(BackupAliasRecord {
                        namespace: r.get(0)?,
                        alias: r.get(1)?,
                        capsule_id: r.get(2)?,
                        retired: r.get::<_, i64>(3)? != 0,
                        created_at: r.get(4)?,
                        retired_at: r.get(5)?,
                    })
                })
                .map_err(db_err)?
            {
                aliases.push(row.map_err(db_err)?);
            }
        }

        let mut revisions = Vec::new();
        {
            let mut stmt = tx
                .prepare(
                    "SELECT revision_id, capsule_id, local_seq, manifest_enc, created_at
                     FROM revisions ORDER BY capsule_id ASC, local_seq ASC",
                )
                .map_err(db_err)?;
            for row in stmt
                .query_map([], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, i64>(2)?,
                        r.get::<_, Vec<u8>>(3)?,
                        r.get::<_, String>(4)?,
                    ))
                })
                .map_err(db_err)?
            {
                let (revision_id, capsule_id, local_seq, enc, created_at) = row.map_err(db_err)?;
                let plain = kr.decrypt(
                    KeyDomain::Database,
                    &revision_aad(&capsule_id, &revision_id),
                    &enc,
                )?;
                let manifest_json = String::from_utf8(plain).map_err(|_| {
                    ProtocolError::new(ErrorCode::IntegrityMismatch, "corrupt manifest utf8")
                })?;
                revisions.push(BackupRevisionRecord {
                    revision_id,
                    capsule_id,
                    local_seq,
                    manifest_json,
                    created_at,
                });
            }
        }

        let mut objects = Vec::new();
        {
            let mut stmt = tx
                .prepare("SELECT object_id, capsule_id, digest_enc, size FROM object_references")
                .map_err(db_err)?;
            for row in stmt
                .query_map([], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, Vec<u8>>(2)?,
                        r.get::<_, i64>(3)?,
                    ))
                })
                .map_err(db_err)?
            {
                let (object_id, capsule_id, digest_enc, size) = row.map_err(db_err)?;
                let digest_bytes = kr.decrypt(
                    KeyDomain::Database,
                    &object_digest_aad(&capsule_id, &object_id),
                    &digest_enc,
                )?;
                let digest = String::from_utf8(digest_bytes).map_err(|_| {
                    ProtocolError::new(ErrorCode::IntegrityMismatch, "corrupt digest utf8")
                })?;
                let raw = self.blobs.read_and_verify(
                    &capsule_id,
                    &object_id,
                    &digest,
                    size as u64,
                    &kr,
                )?;
                objects.push(BackupObjectRecord {
                    object_id,
                    capsule_id,
                    digest,
                    size: size as u64,
                    bytes_base64: STANDARD.encode(&raw),
                });
            }
        }

        drop(tx);
        drop(conn);

        let archive = BackupArchiveV1 {
            format_version: "ctxbackup-1.0".to_string(),
            created_at: Utc::now().to_rfc3339(),
            capsules,
            aliases,
            revisions,
            objects,
        };
        let plain_bytes = Zeroizing::new(serde_json::to_vec(&archive).map_err(|e| {
            ProtocolError::new(ErrorCode::InternalError, format!("backup encode: {e}"))
        })?);

        let protector = if fast_kdf_for_test {
            PassphraseKeyProtector::for_testing(recovery_passphrase)
        } else {
            PassphraseKeyProtector::new(recovery_passphrase)
        };
        let encrypted = protector.wrap(&plain_bytes)?;

        let mut file = File::create(dest_path.as_ref()).map_err(|e| {
            ProtocolError::new(
                ErrorCode::StorageUnavailable,
                format!("failed creating backup file: {e}"),
            )
        })?;
        file.write_all(b"CTXBK1").map_err(|e| {
            ProtocolError::new(ErrorCode::StorageUnavailable, format!("backup write: {e}"))
        })?;
        file.write_all(&encrypted).map_err(|e| {
            ProtocolError::new(ErrorCode::StorageUnavailable, format!("backup write: {e}"))
        })?;
        file.sync_all().map_err(|e| {
            ProtocolError::new(ErrorCode::StorageUnavailable, format!("backup fsync: {e}"))
        })?;
        Ok(())
    }

    /// Restores an encrypted `.ctxbackup` into a clean target vault directory protected by `dest_protector`.
    /// Validates every `object_id`, digest, and size BEFORE writing any file to disk!
    pub fn restore_encrypted_backup(
        backup_path: impl AsRef<Path>,
        dest_vault_root: impl AsRef<Path>,
        recovery_passphrase: &str,
        dest_protector: &dyn KeyProtector,
        config: VaultConfig,
        fast_kdf_for_test: bool,
    ) -> Result<Self, ProtocolError> {
        let raw = fs::read(backup_path.as_ref()).map_err(|e| {
            ProtocolError::new(ErrorCode::StorageUnavailable, format!("read backup: {e}"))
        })?;
        let Some(ciphertext) = raw.strip_prefix(b"CTXBK1") else {
            return Err(ProtocolError::new(
                ErrorCode::BundleInvalid,
                "invalid .ctxbackup magic header",
            ));
        };

        let protector = if fast_kdf_for_test {
            PassphraseKeyProtector::for_testing(recovery_passphrase)
        } else {
            PassphraseKeyProtector::new(recovery_passphrase)
        };
        let plain_bytes = Zeroizing::new(protector.unwrap(ciphertext)?);
        let archive: BackupArchiveV1 = serde_json::from_slice(&plain_bytes).map_err(|e| {
            ProtocolError::new(
                ErrorCode::BundleInvalid,
                format!("corrupt backup payload: {e}"),
            )
        })?;
        if archive.format_version != "ctxbackup-1.0" {
            return Err(ProtocolError::new(
                ErrorCode::UnsupportedVersion,
                "unsupported backup format version",
            ));
        }

        // Pre-validate every object_id, base64 payload, byte length, and SHA-256 digest BEFORE touching disk!
        let mut decoded_objects = Vec::with_capacity(archive.objects.len());
        for obj in &archive.objects {
            validate_object_id(&obj.object_id)?;
            let bytes = STANDARD.decode(&obj.bytes_base64).map_err(|_| {
                ProtocolError::new(ErrorCode::IntegrityMismatch, "corrupt backup object base64")
            })?;
            let actual_digest = format!("sha256:{}", hex::encode(Sha256::digest(&bytes)));
            if bytes.len() as u64 != obj.size || actual_digest != obj.digest {
                return Err(ProtocolError::new(
                    ErrorCode::IntegrityMismatch,
                    format!(
                        "backup object '{}' failed pre-restore digest/size check",
                        obj.object_id
                    ),
                ));
            }
            decoded_objects.push((obj, bytes));
        }

        let store = Self::open(dest_vault_root, dest_protector, config)?;
        if !store.list_capsules(true)?.is_empty() {
            return Err(ProtocolError::new(
                ErrorCode::RevisionConflict,
                "refusing to restore backup into a non-empty vault",
            ));
        }
        let kr = store.current_keyring()?;

        // Pre-validate every revision manifest & cross-check IDs BEFORE publishing any blobs to disk.
        let mut parsed_revisions = Vec::with_capacity(archive.revisions.len());
        for r in &archive.revisions {
            let manifest = Manifest::from_json_str(&r.manifest_json)?;
            if manifest.id != r.capsule_id || manifest.revision != r.revision_id {
                return Err(ProtocolError::new(
                    ErrorCode::IntegrityMismatch,
                    format!(
                        "backup revision manifest identity mismatch ({}/{} vs {}/{})",
                        manifest.id, manifest.revision, r.capsule_id, r.revision_id
                    ),
                ));
            }
            parsed_revisions.push((r, manifest));
        }

        for (obj, bytes) in &decoded_objects {
            store.blobs.stage_verify_publish_with_id(
                &obj.capsule_id,
                &obj.object_id,
                bytes,
                &kr,
            )?;
        }

        {
            let mut conn = store.writer.lock().map_err(|_| {
                ProtocolError::new(ErrorCode::InternalError, "writer lock poisoned")
            })?;
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(db_err)?;

            for c in &archive.capsules {
                tx.execute(
                    "INSERT INTO capsules (id, head_revision, local_seq, pinned, archived, retention_class, created_at, last_user_activity_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                    params![
                        c.id,
                        c.head_revision,
                        c.local_seq,
                        i64::from(c.pinned),
                        i64::from(c.archived),
                        c.retention_class,
                        c.created_at,
                        c.last_user_activity_at
                    ],
                )
                .map_err(db_err)?;
            }

            for a in &archive.aliases {
                tx.execute(
                    "INSERT INTO aliases (namespace, alias, capsule_id, retired, created_at, retired_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                    params![
                        a.namespace,
                        a.alias,
                        a.capsule_id,
                        i64::from(a.retired),
                        a.created_at,
                        a.retired_at
                    ],
                )
                .map_err(db_err)?;
            }

            for (obj, _) in &decoded_objects {
                let digest_enc = kr.encrypt(
                    KeyDomain::Database,
                    &object_digest_aad(&obj.capsule_id, &obj.object_id),
                    obj.digest.as_bytes(),
                )?;
                tx.execute(
                    "INSERT INTO object_references (object_id, capsule_id, digest_enc, size, key_version, damaged, created_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, 0, ?6)",
                    params![
                        obj.object_id,
                        obj.capsule_id,
                        digest_enc,
                        obj.size as i64,
                        kr.active_version(),
                        archive.created_at
                    ],
                )
                .map_err(db_err)?;
            }

            for (r, manifest) in &parsed_revisions {
                let enc = kr.encrypt(
                    KeyDomain::Database,
                    &revision_aad(&r.capsule_id, &r.revision_id),
                    r.manifest_json.as_bytes(),
                )?;
                tx.execute(
                    "INSERT INTO revisions (revision_id, capsule_id, local_seq, manifest_enc, created_at)
                     VALUES (?1, ?2, ?3, ?4, ?5)",
                    params![r.revision_id, r.capsule_id, r.local_seq, enc, r.created_at],
                )
                .map_err(db_err)?;
                for parent in &manifest.parents {
                    tx.execute(
                        "INSERT OR IGNORE INTO parent_links (revision_id, parent_revision_id) VALUES (?1, ?2)",
                        params![r.revision_id, parent],
                    )
                    .map_err(db_err)?;
                }
                index_manifest_metadata_in_tx(&tx, manifest)?;
            }

            tx.commit().map_err(db_err)?;
        }

        let _ = store.rebuild_fts_index();
        Ok(store)
    }

    // --- Enrolled client & grant persistence helpers ---

    pub fn save_client(&self, client: &StoredClient) -> Result<(), ProtocolError> {
        let _kr = self.current_keyring()?;
        let conn = self
            .writer
            .lock()
            .map_err(|_| ProtocolError::new(ErrorCode::InternalError, "writer lock poisoned"))?;
        conn.execute(
            "INSERT INTO clients (client_id, principal_kind, display_name, token_hash, origin_binding, revoked, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                client.client_id,
                client.principal_kind,
                client.display_name,
                client.token_hash,
                client.origin_binding,
                i64::from(client.revoked),
                client.created_at
            ],
        )
        .map_err(db_err)?;
        Ok(())
    }

    pub fn find_client_by_token_hash(
        &self,
        token_hash: &str,
    ) -> Result<Option<StoredClient>, ProtocolError> {
        let _kr = self.current_keyring()?;
        let conn = self.open_read_conn()?;
        conn.query_row(
            "SELECT client_id, principal_kind, display_name, token_hash, origin_binding, revoked, created_at
             FROM clients WHERE token_hash = ?1",
            [token_hash],
            |r| {
                Ok(StoredClient {
                    client_id: r.get(0)?,
                    principal_kind: r.get(1)?,
                    display_name: r.get(2)?,
                    token_hash: r.get(3)?,
                    origin_binding: r.get(4)?,
                    revoked: r.get::<_, i64>(5)? != 0,
                    created_at: r.get(6)?,
                })
            },
        )
        .optional()
        .map_err(db_err)
    }

    pub fn is_client_active(&self, client_id: &str) -> Result<bool, ProtocolError> {
        let _kr = self.current_keyring()?;
        let conn = self.open_read_conn()?;
        let revoked: Option<i64> = conn
            .query_row(
                "SELECT revoked FROM clients WHERE client_id = ?1",
                [client_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(db_err)?;
        Ok(revoked == Some(0))
    }

    pub fn revoke_client(&self, client_id: &str) -> Result<(), ProtocolError> {
        let _kr = self.current_keyring()?;
        let mut conn = self
            .writer
            .lock()
            .map_err(|_| ProtocolError::new(ErrorCode::InternalError, "writer lock poisoned"))?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(db_err)?;
        tx.execute(
            "UPDATE clients SET revoked = 1 WHERE client_id = ?1",
            [client_id],
        )
        .map_err(db_err)?;
        tx.execute(
            "UPDATE grants SET revoked = 1 WHERE client_id = ?1",
            [client_id],
        )
        .map_err(db_err)?;
        tx.commit().map_err(db_err)?;
        Ok(())
    }

    /// Persists a new grant (`INSERT` only — never silently resurrects a revoked `grant_id`).
    pub fn save_grant(&self, row: &StoredGrantRow) -> Result<(), ProtocolError> {
        let kr = self.current_keyring()?;
        let aad = grant_aad(
            &row.client_id,
            &row.grant_id,
            &row.capsule_id,
            row.expires_at.as_deref().unwrap_or(""),
        );
        let enc = kr.encrypt(KeyDomain::Database, &aad, row.grant_json.as_bytes())?;
        let conn = self
            .writer
            .lock()
            .map_err(|_| ProtocolError::new(ErrorCode::InternalError, "writer lock poisoned"))?;
        conn.execute(
            "INSERT INTO grants (grant_id, client_id, capsule_id, grant_enc, revoked, expires_at, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                row.grant_id,
                row.client_id,
                row.capsule_id,
                enc,
                i64::from(row.revoked),
                row.expires_at,
                row.created_at
            ],
        )
        .map_err(|e| {
            if matches!(e, rusqlite::Error::SqliteFailure(_, _)) {
                ProtocolError::new(
                    ErrorCode::RevisionConflict,
                    format!("grant '{}' already exists or cannot be overwritten: {e}", row.grant_id),
                )
            } else {
                db_err(e)
            }
        })?;
        Ok(())
    }

    pub fn list_active_grants_for_client(
        &self,
        client_id: &str,
    ) -> Result<Vec<StoredGrantRow>, ProtocolError> {
        let kr = self.current_keyring()?;
        let conn = self.open_read_conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT grant_id, client_id, capsule_id, grant_enc, revoked, expires_at, created_at
                 FROM grants WHERE client_id = ?1 AND revoked = 0
                 ORDER BY created_at ASC",
            )
            .map_err(db_err)?;
        let rows = stmt
            .query_map([client_id], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, Vec<u8>>(3)?,
                    r.get::<_, i64>(4)? != 0,
                    r.get::<_, Option<String>>(5)?,
                    r.get::<_, String>(6)?,
                ))
            })
            .map_err(db_err)?;

        let mut out = Vec::new();
        for row in rows {
            let (grant_id, cid, capsule_id, enc, revoked, expires_at, created_at) =
                row.map_err(db_err)?;
            let aad = grant_aad(
                &cid,
                &grant_id,
                &capsule_id,
                expires_at.as_deref().unwrap_or(""),
            );
            let plain = kr.decrypt(KeyDomain::Database, &aad, &enc)?;
            let grant_json = String::from_utf8(plain).map_err(|_| {
                ProtocolError::new(ErrorCode::IntegrityMismatch, "corrupt grant utf8")
            })?;
            out.push(StoredGrantRow {
                grant_id,
                client_id: cid,
                capsule_id,
                grant_json,
                revoked,
                expires_at,
                created_at,
            });
        }
        Ok(out)
    }

    pub fn revoke_grant(&self, grant_id: &str) -> Result<bool, ProtocolError> {
        let _kr = self.current_keyring()?;
        let conn = self
            .writer
            .lock()
            .map_err(|_| ProtocolError::new(ErrorCode::InternalError, "writer lock poisoned"))?;
        let changed = conn
            .execute(
                "UPDATE grants SET revoked = 1 WHERE grant_id = ?1",
                [grant_id],
            )
            .map_err(db_err)?;
        Ok(changed > 0)
    }

    pub fn capsule_exists(&self, capsule_id: &str) -> Result<bool, ProtocolError> {
        let _kr = self.current_keyring()?;
        let conn = self.open_read_conn()?;
        let exists: Option<i64> = conn
            .query_row("SELECT 1 FROM capsules WHERE id = ?1", [capsule_id], |r| {
                r.get(0)
            })
            .optional()
            .map_err(db_err)?;
        Ok(exists.is_some())
    }

    pub fn get_capsule_summary(&self, capsule_id: &str) -> Result<CapsuleSummary, ProtocolError> {
        let _kr = self.current_keyring()?;
        let conn = self.open_read_conn()?;
        conn.query_row(
            "SELECT c.id,
                    (SELECT a.alias FROM aliases a WHERE a.capsule_id = c.id AND a.retired = 0 LIMIT 1),
                    c.head_revision, c.local_seq, c.pinned, c.archived, c.retention_class,
                    c.created_at, c.last_user_activity_at, c.last_background_read_at
             FROM capsules c
             WHERE c.id = ?1",
            [capsule_id],
            |r| {
                Ok(CapsuleSummary {
                    id: r.get(0)?,
                    alias: r.get(1)?,
                    head_revision: r.get(2)?,
                    local_seq: r.get(3)?,
                    pinned: r.get::<_, i64>(4)? != 0,
                    archived: r.get::<_, i64>(5)? != 0,
                    retention_class: RetentionClass::from_db(&r.get::<_, String>(6)?),
                    created_at: r.get(7)?,
                    last_user_activity_at: r.get(8)?,
                    last_background_read_at: r.get(9)?,
                })
            },
        )
        .optional()
        .map_err(db_err)?
        .ok_or_else(|| ProtocolError::new(ErrorCode::NotFound, "capsule not found"))
    }

    /// Commits a pre-verified manifest + external object bytes into the vault atomically
    /// under `self.writer` (eliminating existence-check and GC races).
    pub fn import_verified_manifest(
        &self,
        manifest: Manifest,
        objects: &BTreeMap<String, Vec<u8>>,
        namespace: &str,
        requested_alias: Option<&str>,
        preserve_exact_ids: bool,
    ) -> Result<CapsuleSummary, ProtocolError> {
        let (summary, _) = self.import_verified_manifest_inner(
            manifest,
            objects,
            namespace,
            requested_alias,
            preserve_exact_ids,
            None,
        )?;
        Ok(summary)
    }

    /// Commits a pre-verified fork import together with a durable transfer receipt in one atomic
    /// `SQLite` transaction. Returns `(summary, already_imported)`.
    ///
    /// If `transfer_id` was already committed with the exact same `bundle_digest`, returns the
    /// existing `CapsuleSummary` without creating a duplicate capsule. If `transfer_id` was
    /// committed with a different `bundle_digest`, fails closed with `IntegrityMismatch`.
    pub fn import_verified_manifest_with_receipt(
        &self,
        manifest: Manifest,
        objects: &BTreeMap<String, Vec<u8>>,
        namespace: &str,
        requested_alias: Option<&str>,
        transfer_id: &str,
        bundle_digest: &str,
    ) -> Result<(CapsuleSummary, bool), ProtocolError> {
        if transfer_id.trim().is_empty() || bundle_digest.trim().is_empty() {
            return Err(ProtocolError::new(
                ErrorCode::InvalidRequest,
                "transfer_id and bundle_digest must be non-empty",
            ));
        }
        self.import_verified_manifest_inner(
            manifest,
            objects,
            namespace,
            requested_alias,
            false,
            Some((transfer_id, bundle_digest)),
        )
    }

    /// Looks up a previously committed transfer receipt by `transfer_id`.
    pub fn get_transfer_receipt(
        &self,
        transfer_id: &str,
    ) -> Result<Option<TransferReceipt>, ProtocolError> {
        let _kr = self.current_keyring()?;
        let conn = self.open_read_conn()?;
        conn.query_row(
            "SELECT transfer_id, bundle_digest, capsule_id, created_at
             FROM transfer_receipts WHERE transfer_id = ?1",
            [transfer_id],
            |r| {
                Ok(TransferReceipt {
                    transfer_id: r.get(0)?,
                    bundle_digest: r.get(1)?,
                    capsule_id: r.get(2)?,
                    created_at: r.get(3)?,
                })
            },
        )
        .optional()
        .map_err(db_err)
    }

    /// Prunes local transfer receipts older than `older_than_rfc3339`.
    pub fn prune_transfer_receipts(
        &self,
        older_than_rfc3339: &str,
    ) -> Result<usize, ProtocolError> {
        let _kr = self.current_keyring()?;
        let conn = self
            .writer
            .lock()
            .map_err(|_| ProtocolError::new(ErrorCode::InternalError, "writer lock poisoned"))?;
        conn.execute(
            "DELETE FROM transfer_receipts WHERE created_at < ?1",
            [older_than_rfc3339],
        )
        .map_err(db_err)
    }

    fn import_verified_manifest_inner(
        &self,
        mut manifest: Manifest,
        objects: &BTreeMap<String, Vec<u8>>,
        namespace: &str,
        requested_alias: Option<&str>,
        preserve_exact_ids: bool,
        receipt: Option<(&str, &str)>,
    ) -> Result<(CapsuleSummary, bool), ProtocolError> {
        let kr = self.current_keyring()?;
        if !self
            .config
            .registered_namespaces
            .iter()
            .any(|ns| ns == namespace)
        {
            return Err(ProtocolError::new(
                ErrorCode::NamespaceUnknown,
                format!("namespace '{namespace}' is not registered locally"),
            ));
        }

        let mut conn = self
            .writer
            .lock()
            .map_err(|_| ProtocolError::new(ErrorCode::InternalError, "writer lock poisoned"))?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(db_err)?;

        if let Some((transfer_id, bundle_digest)) = receipt {
            let existing: Option<(String, String)> = tx
                .query_row(
                    "SELECT bundle_digest, capsule_id FROM transfer_receipts WHERE transfer_id = ?1",
                    [transfer_id],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()
                .map_err(db_err)?;
            if let Some((saved_digest, saved_capsule_id)) = existing {
                if saved_digest != bundle_digest {
                    return Err(ProtocolError::new(
                        ErrorCode::IntegrityMismatch,
                        format!(
                            "transfer '{transfer_id}' was already recorded with a different digest"
                        ),
                    ));
                }
                drop(tx);
                drop(conn);
                let summary = self.get_capsule_summary(&saved_capsule_id)?;
                return Ok((summary, true));
            }
        }

        if preserve_exact_ids {
            let exists: Option<i64> = tx
                .query_row(
                    "SELECT 1 FROM capsules WHERE id = ?1",
                    [&manifest.id],
                    |r| r.get(0),
                )
                .optional()
                .map_err(db_err)?;
            if exists.is_some() {
                return Err(ProtocolError::new(
                    ErrorCode::RevisionConflict,
                    format!(
                        "capsule '{}' already exists; use --as-copy (fork) or --merge instead of overwriting",
                        manifest.id
                    ),
                ));
            }
        }

        let target_capsule_id = if preserve_exact_ids {
            manifest.id.clone()
        } else {
            let new_id = Uuid::now_v7().hyphenated().to_string();
            manifest.id.clone_from(&new_id);
            manifest.revision = Uuid::now_v7().hyphenated().to_string();
            manifest.parents.clear();
            new_id
        };

        let mut per_capsule_dedup: BTreeMap<String, (String, u64, u32)> = BTreeMap::new();
        let mut newly_staged: Vec<(String, String, u64, u32)> = Vec::new();

        for node in &mut manifest.nodes {
            match &node.payload {
                PayloadDescriptor::ObjectRef {
                    object_id,
                    digest,
                    size,
                } => {
                    let bytes = objects.get(object_id).ok_or_else(|| {
                        ProtocolError::new(
                            ErrorCode::BundleInvalid,
                            format!("missing staged object '{object_id}'"),
                        )
                    })?;
                    let actual_digest = format!("sha256:{}", hex::encode(Sha256::digest(bytes)));
                    if bytes.len() as u64 != *size || actual_digest != *digest {
                        return Err(ProtocolError::new(
                            ErrorCode::IntegrityMismatch,
                            format!("object '{object_id}' digest/length mismatch during import"),
                        ));
                    }

                    if let Some((existing_id, existing_sz, _)) =
                        per_capsule_dedup.get(&actual_digest)
                    {
                        node.payload = PayloadDescriptor::ObjectRef {
                            object_id: existing_id.clone(),
                            digest: actual_digest,
                            size: *existing_sz,
                        };
                    } else {
                        let published =
                            self.blobs
                                .stage_verify_publish(&target_capsule_id, bytes, &kr)?;
                        per_capsule_dedup.insert(
                            published.digest.clone(),
                            (
                                published.object_id.clone(),
                                published.size,
                                published.key_version,
                            ),
                        );
                        newly_staged.push((
                            published.object_id.clone(),
                            published.digest.clone(),
                            published.size,
                            published.key_version,
                        ));
                        node.payload = PayloadDescriptor::ObjectRef {
                            object_id: published.object_id,
                            digest: published.digest,
                            size: published.size,
                        };
                    }
                }
                PayloadDescriptor::Inline { .. } => {
                    offload_large_inline_payload(
                        &self.blobs,
                        &target_capsule_id,
                        node,
                        self.config.inline_threshold_bytes,
                        &kr,
                        &mut per_capsule_dedup,
                        &mut newly_staged,
                    )?;
                }
                PayloadDescriptor::External { .. } => {}
            }
        }

        manifest.validate()?;
        let manifest_json = manifest.to_json_string()?;
        let manifest_enc = kr.encrypt(
            KeyDomain::Database,
            &revision_aad(&manifest.id, &manifest.revision),
            manifest_json.as_bytes(),
        )?;
        let now = Utc::now().to_rfc3339();

        let assigned_alias =
            allocate_alias_in_tx(&tx, namespace, requested_alias, &manifest.id, &now)?;

        tx.execute(
            "INSERT INTO capsules (id, head_revision, local_seq, pinned, archived, retention_class, created_at, last_user_activity_at)
             VALUES (?1, ?2, 1, 0, 0, 'active', ?3, ?3)",
            params![manifest.id, manifest.revision, now],
        )
        .map_err(db_err)?;

        tx.execute(
            "INSERT INTO revisions (revision_id, capsule_id, local_seq, manifest_enc, created_at)
             VALUES (?1, ?2, 1, ?3, ?4)",
            params![manifest.revision, manifest.id, manifest_enc, now],
        )
        .map_err(db_err)?;

        for parent in &manifest.parents {
            tx.execute(
                "INSERT OR IGNORE INTO parent_links (revision_id, parent_revision_id) VALUES (?1, ?2)",
                params![manifest.revision, parent],
            )
            .map_err(db_err)?;
        }

        for (obj_id, digest, size, key_ver) in &newly_staged {
            let digest_enc = kr.encrypt(
                KeyDomain::Database,
                &object_digest_aad(&manifest.id, obj_id),
                digest.as_bytes(),
            )?;
            tx.execute(
                "INSERT INTO object_references (object_id, capsule_id, digest_enc, size, key_version, damaged, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, 0, ?6)",
                params![obj_id, manifest.id, digest_enc, *size as i64, *key_ver, now],
            )
            .map_err(db_err)?;
        }

        index_manifest_metadata_in_tx(&tx, &manifest)?;

        if let Some((transfer_id, bundle_digest)) = receipt {
            tx.execute(
                "INSERT INTO transfer_receipts (transfer_id, bundle_digest, capsule_id, created_at)
                 VALUES (?1, ?2, ?3, ?4)",
                params![transfer_id, bundle_digest, manifest.id, now],
            )
            .map_err(db_err)?;
        }

        tx.execute(
            "INSERT INTO event_outbox (capsule_id, revision_id, event_kind, created_at)
             VALUES (?1, ?2, 'capsule.imported', ?3)",
            params![manifest.id, manifest.revision, now],
        )
        .map_err(db_err)?;

        tx.commit().map_err(db_err)?;

        let searchable = extract_searchable_texts_with_blobs(&manifest, &self.blobs, &kr);
        self.update_search_index_for_capsule(&manifest.id, searchable);

        Ok((
            CapsuleSummary {
                id: manifest.id,
                alias: Some(assigned_alias),
                head_revision: manifest.revision,
                local_seq: 1,
                pinned: false,
                archived: false,
                retention_class: RetentionClass::Active,
                created_at: now.clone(),
                last_user_activity_at: now,
                last_background_read_at: None,
            },
            false,
        ))
    }
}

fn delete_capsule_in_tx(tx: &Connection, capsule_id: &str) -> Result<Vec<String>, ProtocolError> {
    let exists: Option<String> = tx
        .query_row("SELECT id FROM capsules WHERE id = ?1", [capsule_id], |r| {
            r.get(0)
        })
        .optional()
        .map_err(db_err)?;
    if exists.is_none() {
        return Err(ProtocolError::new(ErrorCode::NotFound, "capsule not found"));
    }

    let obj_ids: Vec<String> = {
        let mut stmt = tx
            .prepare("SELECT object_id FROM object_references WHERE capsule_id = ?1")
            .map_err(db_err)?;
        let mapped = stmt.query_map([capsule_id], |r| r.get(0)).map_err(db_err)?;
        mapped.collect::<Result<Vec<_>, _>>().map_err(db_err)?
    };

    let now = Utc::now().to_rfc3339();
    tx.execute(
        "UPDATE aliases SET retired = 1, retired_at = ?1 WHERE capsule_id = ?2 AND retired = 0",
        params![now, capsule_id],
    )
    .map_err(db_err)?;

    tx.execute(
        "DELETE FROM parent_links WHERE revision_id IN (SELECT revision_id FROM revisions WHERE capsule_id = ?1)",
        [capsule_id],
    )
    .map_err(db_err)?;
    tx.execute("DELETE FROM operations WHERE capsule_id = ?1", [capsule_id])
        .map_err(db_err)?;
    tx.execute(
        "DELETE FROM node_indexes WHERE capsule_id = ?1",
        [capsule_id],
    )
    .map_err(db_err)?;
    tx.execute(
        "DELETE FROM edge_indexes WHERE capsule_id = ?1",
        [capsule_id],
    )
    .map_err(db_err)?;
    tx.execute("DELETE FROM tombstones WHERE capsule_id = ?1", [capsule_id])
        .map_err(db_err)?;
    tx.execute(
        "DELETE FROM derived_caches WHERE capsule_id = ?1",
        [capsule_id],
    )
    .map_err(db_err)?;
    tx.execute("DELETE FROM grants WHERE capsule_id = ?1", [capsule_id])
        .map_err(db_err)?;
    tx.execute(
        "DELETE FROM idempotency_keys WHERE capsule_id = ?1",
        [capsule_id],
    )
    .map_err(db_err)?;
    tx.execute(
        "DELETE FROM object_references WHERE capsule_id = ?1",
        [capsule_id],
    )
    .map_err(db_err)?;
    tx.execute("DELETE FROM revisions WHERE capsule_id = ?1", [capsule_id])
        .map_err(db_err)?;
    tx.execute("DELETE FROM capsules WHERE id = ?1", [capsule_id])
        .map_err(db_err)?;
    tx.execute(
        "INSERT INTO event_outbox (capsule_id, revision_id, event_kind, created_at)
         VALUES (?1, '', 'capsule.deleted', ?2)",
        params![capsule_id, now],
    )
    .map_err(db_err)?;

    Ok(obj_ids)
}

#[allow(clippy::needless_pass_by_value)]
fn db_err(e: rusqlite::Error) -> ProtocolError {
    ProtocolError::new(ErrorCode::StorageUnavailable, format!("SQLite error: {e}"))
}

fn revision_aad(capsule_id: &str, revision_id: &str) -> Vec<u8> {
    length_prefixed_aad(&["ctx:revision:v1", capsule_id, revision_id])
}

fn ops_aad(capsule_id: &str, revision_id: &str) -> Vec<u8> {
    length_prefixed_aad(&["ctx:ops:v1", capsule_id, revision_id])
}

fn object_digest_aad(capsule_id: &str, object_id: &str) -> Vec<u8> {
    length_prefixed_aad(&["ctx:obj-digest:v1", capsule_id, object_id])
}

fn grant_aad(client_id: &str, grant_id: &str, capsule_id: &str, expires_at: &str) -> Vec<u8> {
    length_prefixed_aad(&["ctx:grant:v2", client_id, grant_id, capsule_id, expires_at])
}

fn derived_cache_aad(capsule_id: &str, revision_id: &str, cache_key: &str) -> Vec<u8> {
    length_prefixed_aad(&["ctx:cache:v2", capsule_id, revision_id, cache_key])
}

fn idem_aad(client_id: &str, key: &str, operation: &str, input_hash: &str) -> Vec<u8> {
    length_prefixed_aad(&["ctx:idem:v2", client_id, key, operation, input_hash])
}

fn load_or_init_keyring(
    conn: &Connection,
    protector: &dyn KeyProtector,
) -> Result<VaultKeyring, ProtocolError> {
    let mut stmt = conn
        .prepare(
            "SELECT version, wrapped_master_key, active FROM key_envelopes ORDER BY version ASC",
        )
        .map_err(db_err)?;
    let rows: Vec<(u32, Vec<u8>, bool)> = stmt
        .query_map([], |r| {
            Ok((
                r.get::<_, u32>(0)?,
                r.get::<_, Vec<u8>>(1)?,
                r.get::<_, i64>(2)? != 0,
            ))
        })
        .map_err(db_err)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(db_err)?;

    if rows.is_empty() {
        let master = VaultMasterKey::generate();
        let wrapped = protector.wrap(master.as_bytes())?;
        let now = Utc::now().to_rfc3339();
        conn.execute(
            "INSERT INTO key_envelopes (version, protector_kind, wrapped_master_key, created_at, active)
             VALUES (1, ?1, ?2, ?3, 1)",
            params![protector.kind(), wrapped, now],
        )
        .map_err(db_err)?;
        return Ok(VaultKeyring::new(1, &master));
    }

    let mut keyring: Option<VaultKeyring> = None;
    for (version, wrapped, active) in rows {
        let plain = Zeroizing::new(protector.unwrap(&wrapped)?);
        let bytes: [u8; 32] = plain.as_slice().try_into().map_err(|_| {
            ProtocolError::new(
                ErrorCode::IntegrityMismatch,
                "unwrapped master key wrong length",
            )
        })?;
        let master = VaultMasterKey::from_bytes(bytes);
        match &mut keyring {
            None => keyring = Some(VaultKeyring::new(version, &master)),
            Some(kr) => kr.insert_version(version, &master, active),
        }
    }

    keyring.ok_or_else(|| {
        ProtocolError::new(
            ErrorCode::StorageUnavailable,
            "failed to load vault keyring",
        )
    })
}

fn load_manifest_in_conn(
    conn: &Connection,
    capsule_id: &str,
    revision_id: &str,
    kr: &VaultKeyring,
) -> Result<Manifest, ProtocolError> {
    let enc: Vec<u8> = conn
        .query_row(
            "SELECT manifest_enc FROM revisions WHERE capsule_id = ?1 AND revision_id = ?2",
            params![capsule_id, revision_id],
            |r| r.get(0),
        )
        .optional()
        .map_err(db_err)?
        .ok_or_else(|| ProtocolError::new(ErrorCode::NotFound, "revision not found"))?;

    let plain = kr.decrypt(
        KeyDomain::Database,
        &revision_aad(capsule_id, revision_id),
        &enc,
    )?;
    let s = String::from_utf8(plain)
        .map_err(|_| ProtocolError::new(ErrorCode::IntegrityMismatch, "corrupt manifest utf8"))?;
    Manifest::from_json_str(&s)
}

fn allocate_alias_in_tx(
    tx: &Connection,
    namespace: &str,
    requested_alias: Option<&str>,
    capsule_id: &str,
    now: &str,
) -> Result<String, ProtocolError> {
    if let Some(req) = requested_alias {
        let normalized = req.to_ascii_lowercase();
        let _ = CtxUri::parse(&format!("ctx://{namespace}/{normalized}"))?;
        let existing: Option<(String, i64)> = tx
            .query_row(
                "SELECT capsule_id, retired FROM aliases WHERE namespace = ?1 AND alias = ?2",
                params![namespace, normalized],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(db_err)?;
        if existing.is_some() {
            return Err(ProtocolError::new(
                ErrorCode::AliasCollision,
                format!("alias '{normalized}' is already assigned or retired"),
            ));
        }
        tx.execute(
            "INSERT INTO aliases (namespace, alias, capsule_id, retired, created_at)
             VALUES (?1, ?2, ?3, 0, ?4)",
            params![namespace, normalized, capsule_id, now],
        )
        .map_err(db_err)?;
        return Ok(normalized);
    }

    for _ in 0..32 {
        let candidate = generate_alias();
        let exists: Option<i64> = tx
            .query_row(
                "SELECT 1 FROM aliases WHERE namespace = ?1 AND alias = ?2",
                params![namespace, candidate],
                |r| r.get(0),
            )
            .optional()
            .map_err(db_err)?;
        if exists.is_none() {
            tx.execute(
                "INSERT INTO aliases (namespace, alias, capsule_id, retired, created_at)
                 VALUES (?1, ?2, ?3, 0, ?4)",
                params![namespace, candidate, capsule_id, now],
            )
            .map_err(db_err)?;
            return Ok(candidate);
        }
    }

    Err(ProtocolError::new(
        ErrorCode::AliasCollision,
        "failed to allocate unique alias within retry budget",
    ))
}

fn load_capsule_dedup_map(
    conn: &Connection,
    capsule_id: &str,
    kr: &VaultKeyring,
) -> Result<BTreeMap<String, (String, u64, u32)>, ProtocolError> {
    let mut map = BTreeMap::new();
    let mut stmt = conn
        .prepare("SELECT object_id, digest_enc, size, key_version FROM object_references WHERE capsule_id = ?1 AND damaged = 0")
        .map_err(db_err)?;
    let rows = stmt
        .query_map([capsule_id], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, Vec<u8>>(1)?,
                r.get::<_, i64>(2)?,
                r.get::<_, u32>(3)?,
            ))
        })
        .map_err(db_err)?;
    for row in rows {
        let (obj_id, digest_enc, size, key_ver) = row.map_err(db_err)?;
        if let Ok(plain) = kr.decrypt(
            KeyDomain::Database,
            &object_digest_aad(capsule_id, &obj_id),
            &digest_enc,
        ) {
            if let Ok(digest) = String::from_utf8(plain) {
                map.insert(digest, (obj_id, size as u64, key_ver));
            }
        }
    }
    Ok(map)
}

fn offload_large_inline_payload(
    blobs: &BlobVault,
    capsule_id: &str,
    node: &mut Node,
    threshold_bytes: usize,
    kr: &VaultKeyring,
    dedup_map: &mut BTreeMap<String, (String, u64, u32)>,
    newly_staged: &mut Vec<(String, String, u64, u32)>,
) -> Result<(), ProtocolError> {
    let PayloadDescriptor::Inline { base64 } = &node.payload else {
        return Ok(());
    };
    let bytes = STANDARD.decode(base64).map_err(|_| {
        ProtocolError::new(
            ErrorCode::InvalidManifest,
            "invalid standard base64 payload",
        )
    })?;
    if bytes.len() <= threshold_bytes {
        return Ok(());
    }

    let digest = format!("sha256:{}", hex::encode(Sha256::digest(&bytes)));
    if let Some((existing_id, existing_size, _)) = dedup_map.get(&digest) {
        node.payload = PayloadDescriptor::ObjectRef {
            object_id: existing_id.clone(),
            digest,
            size: *existing_size,
        };
        return Ok(());
    }

    let published = blobs.stage_verify_publish(capsule_id, &bytes, kr)?;
    dedup_map.insert(
        published.digest.clone(),
        (
            published.object_id.clone(),
            published.size,
            published.key_version,
        ),
    );
    newly_staged.push((
        published.object_id.clone(),
        published.digest.clone(),
        published.size,
        published.key_version,
    ));
    node.payload = PayloadDescriptor::ObjectRef {
        object_id: published.object_id,
        digest: published.digest,
        size: published.size,
    };
    Ok(())
}

fn index_manifest_metadata_in_tx(
    tx: &Connection,
    manifest: &Manifest,
) -> Result<(), ProtocolError> {
    for node in &manifest.nodes {
        let (kind, obj_id, size) = match &node.payload {
            PayloadDescriptor::Inline { base64 } => {
                let sz = STANDARD.decode(base64).map(|b| b.len() as i64).unwrap_or(0);
                ("inline", None, Some(sz))
            }
            PayloadDescriptor::ObjectRef {
                object_id, size, ..
            } => ("objectRef", Some(object_id.as_str()), Some(*size as i64)),
            PayloadDescriptor::External { external_ref } => {
                ("externalRef", None, external_ref.size.map(|s| s as i64))
            }
        };
        tx.execute(
            "INSERT OR REPLACE INTO node_indexes
             (capsule_id, revision_id, node_id, media_type, schema_uri, payload_kind, object_id, size)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                manifest.id,
                manifest.revision,
                node.id,
                node.media_type,
                node.schema_uri,
                kind,
                obj_id,
                size
            ],
        )
        .map_err(db_err)?;
    }

    for edge in &manifest.edges {
        tx.execute(
            "INSERT OR REPLACE INTO edge_indexes
             (capsule_id, revision_id, edge_id, source_id, relation, target_id)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                manifest.id,
                manifest.revision,
                edge.id,
                edge.source,
                edge.relation,
                edge.target
            ],
        )
        .map_err(db_err)?;
    }

    if let Some(tombstones) = &manifest.tombstones {
        for t in tombstones {
            let kind = match t.kind {
                ctx_protocol::manifest::TombstoneKind::Node => "node",
                ctx_protocol::manifest::TombstoneKind::Edge => "edge",
            };
            tx.execute(
                "INSERT OR REPLACE INTO tombstones (capsule_id, revision_id, entity_id, kind, deleted_at, actor)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![manifest.id, manifest.revision, t.id, kind, t.deleted_at, t.actor],
            )
            .map_err(db_err)?;
        }
    }
    Ok(())
}

fn is_searchable_text(media_type: &str) -> bool {
    let base = media_type
        .split(';')
        .next()
        .unwrap_or(media_type)
        .trim()
        .to_ascii_lowercase();
    base.starts_with("text/") || base == "application/json" || base.ends_with("+json")
}

fn extract_searchable_texts(nodes: &[Node]) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for node in nodes {
        if !is_searchable_text(&node.media_type) {
            continue;
        }
        if let PayloadDescriptor::Inline { base64 } = &node.payload {
            if let Ok(bytes) = STANDARD.decode(base64) {
                if let Ok(text) = String::from_utf8(bytes) {
                    out.insert(node.id.clone(), text.to_ascii_lowercase());
                }
            }
        }
    }
    out
}

fn extract_searchable_texts_with_blobs(
    manifest: &Manifest,
    blobs: &BlobVault,
    kr: &VaultKeyring,
) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for node in &manifest.nodes {
        if !is_searchable_text(&node.media_type) {
            continue;
        }
        match &node.payload {
            PayloadDescriptor::Inline { base64 } => {
                if let Ok(bytes) = STANDARD.decode(base64) {
                    if let Ok(text) = String::from_utf8(bytes) {
                        out.insert(node.id.clone(), text.to_ascii_lowercase());
                    }
                }
            }
            PayloadDescriptor::ObjectRef {
                object_id,
                digest,
                size,
            } => {
                if let Ok(bytes) = blobs.read_and_verify(&manifest.id, object_id, digest, *size, kr)
                {
                    if let Ok(text) = String::from_utf8(bytes) {
                        out.insert(node.id.clone(), text.to_ascii_lowercase());
                    }
                }
            }
            PayloadDescriptor::External { .. } => {}
        }
    }
    out
}

fn hash_create_input(
    namespace: &str,
    requested_alias: Option<&str>,
    nodes: &[Node],
    edges: &[Edge],
    retention: RetentionClass,
) -> Result<String, ProtocolError> {
    let payload = serde_json::json!({
        "namespace": namespace,
        "alias": requested_alias,
        "nodes": nodes,
        "edges": edges,
        "retention": retention,
    });
    let bytes = serde_json::to_vec(&payload)
        .map_err(|e| ProtocolError::new(ErrorCode::InternalError, format!("hash encode: {e}")))?;
    Ok(hex::encode(Sha256::digest(&bytes)))
}

fn hash_commit_input(
    capsule_id: &str,
    base_revision: &str,
    operations: &[CommitOperation],
) -> Result<String, ProtocolError> {
    // Normalize out server-generated `observed_at` timestamps so retries with identical client
    // intent produce matching idempotency hashes.
    let normalized_ops: Vec<CommitOperation> = operations
        .iter()
        .map(|op| match op {
            CommitOperation::UpsertNode { node } => {
                let mut n = node.clone();
                n.origin.observed_at.clear();
                CommitOperation::UpsertNode { node: n }
            }
            other => other.clone(),
        })
        .collect();
    let payload = serde_json::json!({
        "capsuleId": capsule_id,
        "baseRevision": base_revision,
        "operations": normalized_ops,
    });
    let bytes = serde_json::to_vec(&payload)
        .map_err(|e| ProtocolError::new(ErrorCode::InternalError, format!("hash encode: {e}")))?;
    Ok(hex::encode(Sha256::digest(&bytes)))
}

fn check_idempotency<T: for<'de> Deserialize<'de>>(
    conn: &Connection,
    client_id: &str,
    key: &str,
    operation: &str,
    input_hash: &str,
    kr: &VaultKeyring,
) -> Result<Option<T>, ProtocolError> {
    let row: Option<(String, String, Vec<u8>)> = conn
        .query_row(
            "SELECT operation, input_hash, response_enc FROM idempotency_keys WHERE client_id = ?1 AND idempotency_key = ?2",
            params![client_id, key],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()
        .map_err(db_err)?;

    let Some((saved_op, saved_hash, resp_enc)) = row else {
        return Ok(None);
    };
    if saved_op != operation || saved_hash != input_hash {
        return Err(ProtocolError::new(
            ErrorCode::IdempotencyConflict,
            "idempotency key reused with different operation or input payload",
        ));
    }

    let plain = kr.decrypt(
        KeyDomain::Database,
        &idem_aad(client_id, key, operation, input_hash),
        &resp_enc,
    )?;
    let parsed = serde_json::from_slice(&plain).map_err(|_| {
        ProtocolError::new(
            ErrorCode::IntegrityMismatch,
            "corrupt idempotency replay payload",
        )
    })?;
    Ok(Some(parsed))
}

#[allow(clippy::too_many_arguments)]
fn save_idempotency<T: Serialize>(
    tx: &Connection,
    client_id: &str,
    key: &str,
    capsule_id: Option<&str>,
    operation: &str,
    input_hash: &str,
    response: &T,
    kr: &VaultKeyring,
    now: &str,
) -> Result<(), ProtocolError> {
    let plain = serde_json::to_vec(response)
        .map_err(|e| ProtocolError::new(ErrorCode::InternalError, format!("idem encode: {e}")))?;
    let enc = kr.encrypt(
        KeyDomain::Database,
        &idem_aad(client_id, key, operation, input_hash),
        &plain,
    )?;
    tx.execute(
        "INSERT INTO idempotency_keys (client_id, idempotency_key, capsule_id, operation, input_hash, response_enc, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![client_id, key, capsule_id, operation, input_hash, enc, now],
    )
    .map_err(db_err)?;
    Ok(())
}
