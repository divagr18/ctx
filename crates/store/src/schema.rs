use ctx_protocol::error::{ErrorCode, ProtocolError};
use rusqlite::Connection;

/// Current `SQLite` vault schema version.
pub const CURRENT_SCHEMA_VERSION: u32 = 1;

const SCHEMA_V1_SQL: &str = r"
CREATE TABLE IF NOT EXISTS schema_meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS key_envelopes (
    version INTEGER PRIMARY KEY,
    protector_kind TEXT NOT NULL,
    wrapped_master_key BLOB NOT NULL,
    created_at TEXT NOT NULL,
    active INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS capsules (
    id TEXT PRIMARY KEY,
    head_revision TEXT NOT NULL,
    local_seq INTEGER NOT NULL,
    pinned INTEGER NOT NULL DEFAULT 0,
    archived INTEGER NOT NULL DEFAULT 0,
    retention_class TEXT NOT NULL DEFAULT 'active',
    created_at TEXT NOT NULL,
    last_user_activity_at TEXT NOT NULL,
    last_background_read_at TEXT
);

CREATE TABLE IF NOT EXISTS aliases (
    namespace TEXT NOT NULL,
    alias TEXT NOT NULL,
    capsule_id TEXT NOT NULL,
    retired INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    retired_at TEXT,
    PRIMARY KEY (namespace, alias)
);
CREATE INDEX IF NOT EXISTS idx_aliases_capsule ON aliases(capsule_id);

CREATE TABLE IF NOT EXISTS revisions (
    revision_id TEXT PRIMARY KEY,
    capsule_id TEXT NOT NULL,
    local_seq INTEGER NOT NULL,
    manifest_enc BLOB NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (capsule_id) REFERENCES capsules(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_revisions_capsule_seq ON revisions(capsule_id, local_seq);

CREATE TABLE IF NOT EXISTS parent_links (
    revision_id TEXT NOT NULL,
    parent_revision_id TEXT NOT NULL,
    PRIMARY KEY (revision_id, parent_revision_id)
);

CREATE TABLE IF NOT EXISTS operations (
    op_seq INTEGER PRIMARY KEY AUTOINCREMENT,
    capsule_id TEXT NOT NULL,
    revision_id TEXT NOT NULL,
    operations_enc BLOB NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_operations_capsule ON operations(capsule_id);

CREATE TABLE IF NOT EXISTS node_indexes (
    capsule_id TEXT NOT NULL,
    revision_id TEXT NOT NULL,
    node_id TEXT NOT NULL,
    media_type TEXT NOT NULL,
    schema_uri TEXT,
    payload_kind TEXT NOT NULL,
    object_id TEXT,
    size INTEGER,
    PRIMARY KEY (capsule_id, revision_id, node_id)
);

CREATE TABLE IF NOT EXISTS edge_indexes (
    capsule_id TEXT NOT NULL,
    revision_id TEXT NOT NULL,
    edge_id TEXT NOT NULL,
    source_id TEXT NOT NULL,
    relation TEXT NOT NULL,
    target_id TEXT NOT NULL,
    PRIMARY KEY (capsule_id, revision_id, edge_id)
);

CREATE TABLE IF NOT EXISTS object_references (
    object_id TEXT PRIMARY KEY,
    capsule_id TEXT NOT NULL,
    digest_enc BLOB NOT NULL,
    size INTEGER NOT NULL,
    key_version INTEGER NOT NULL,
    damaged INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_object_refs_capsule ON object_references(capsule_id);

CREATE TABLE IF NOT EXISTS clients (
    client_id TEXT PRIMARY KEY,
    principal_kind TEXT NOT NULL,
    display_name TEXT NOT NULL,
    token_hash TEXT NOT NULL UNIQUE,
    origin_binding TEXT,
    revoked INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS grants (
    grant_id TEXT PRIMARY KEY,
    client_id TEXT NOT NULL,
    capsule_id TEXT NOT NULL,
    grant_enc BLOB NOT NULL,
    revoked INTEGER NOT NULL DEFAULT 0,
    expires_at TEXT,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_grants_client ON grants(client_id, revoked);
CREATE INDEX IF NOT EXISTS idx_grants_capsule ON grants(capsule_id);

CREATE TABLE IF NOT EXISTS tombstones (
    capsule_id TEXT NOT NULL,
    revision_id TEXT NOT NULL,
    entity_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    deleted_at TEXT NOT NULL,
    actor TEXT NOT NULL,
    PRIMARY KEY (capsule_id, revision_id, entity_id)
);

CREATE TABLE IF NOT EXISTS idempotency_keys (
    client_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    capsule_id TEXT,
    operation TEXT NOT NULL,
    input_hash TEXT NOT NULL,
    response_enc BLOB NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (client_id, idempotency_key)
);
CREATE INDEX IF NOT EXISTS idx_idempotency_capsule ON idempotency_keys(capsule_id);

CREATE TABLE IF NOT EXISTS event_outbox (
    cursor_seq INTEGER PRIMARY KEY AUTOINCREMENT,
    capsule_id TEXT NOT NULL,
    revision_id TEXT NOT NULL,
    event_kind TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS derived_caches (
    cache_key TEXT PRIMARY KEY,
    capsule_id TEXT NOT NULL,
    revision_id TEXT NOT NULL,
    payload_enc BLOB NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_derived_caches_capsule ON derived_caches(capsule_id);

CREATE TABLE IF NOT EXISTS transfer_receipts (
    transfer_id TEXT PRIMARY KEY,
    bundle_digest TEXT NOT NULL,
    capsule_id TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_transfer_receipts_created ON transfer_receipts(created_at);

DROP TABLE IF EXISTS fts_nodes;
";

/// Configures WAL durability pragmas on an opened `SQLite` connection.
pub fn configure_connection(conn: &Connection) -> Result<(), ProtocolError> {
    conn.execute_batch(
        "PRAGMA journal_mode = WAL;
         PRAGMA synchronous = FULL;
         PRAGMA foreign_keys = ON;
         PRAGMA busy_timeout = 5000;",
    )
    .map_err(|e| {
        ProtocolError::new(
            ErrorCode::StorageUnavailable,
            format!("failed to configure SQLite pragmas: {e}"),
        )
    })
}

/// Initializes or migrates the vault database atomically.
pub fn migrate(conn: &mut Connection) -> Result<u32, ProtocolError> {
    migrate_with_hook(conn, |_| Ok(()))
}

/// Runs migrations inside an atomic transaction with a test hook for injecting migration faults.
pub fn migrate_with_hook<F>(conn: &mut Connection, post_hook: F) -> Result<u32, ProtocolError>
where
    F: FnOnce(&Connection) -> Result<(), ProtocolError>,
{
    let tx = conn.transaction().map_err(|e| {
        ProtocolError::new(
            ErrorCode::StorageUnavailable,
            format!("failed to begin migration tx: {e}"),
        )
    })?;

    tx.execute_batch(SCHEMA_V1_SQL).map_err(|e| {
        ProtocolError::new(
            ErrorCode::StorageUnavailable,
            format!("schema v1 creation failed: {e}"),
        )
    })?;

    let current_ver: u32 = match tx.query_row(
        "SELECT value FROM schema_meta WHERE key = 'schema_version'",
        [],
        |r| r.get::<_, String>(0),
    ) {
        Ok(s) => s.parse::<u32>().map_err(|_| {
            ProtocolError::new(ErrorCode::IntegrityMismatch, "corrupt schema_version value")
        })?,
        Err(rusqlite::Error::QueryReturnedNoRows) => 0,
        Err(e) => {
            return Err(ProtocolError::new(
                ErrorCode::StorageUnavailable,
                format!("failed reading schema_version: {e}"),
            ));
        }
    };

    if current_ver > CURRENT_SCHEMA_VERSION {
        return Err(ProtocolError::new(
            ErrorCode::UnsupportedVersion,
            format!(
                "vault schema version {current_ver} is newer than supported version {CURRENT_SCHEMA_VERSION}"
            ),
        ));
    }

    if current_ver < CURRENT_SCHEMA_VERSION {
        tx.execute(
            "INSERT OR REPLACE INTO schema_meta (key, value) VALUES ('schema_version', ?1)",
            [CURRENT_SCHEMA_VERSION.to_string()],
        )
        .map_err(|e| {
            ProtocolError::new(
                ErrorCode::StorageUnavailable,
                format!("failed updating schema_version: {e}"),
            )
        })?;
    }

    post_hook(&tx)?;

    tx.commit().map_err(|e| {
        ProtocolError::new(
            ErrorCode::StorageUnavailable,
            format!("failed committing schema migration: {e}"),
        )
    })?;

    Ok(CURRENT_SCHEMA_VERSION)
}
