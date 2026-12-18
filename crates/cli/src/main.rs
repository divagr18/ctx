#![forbid(unsafe_code)]

mod inspector;

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use chrono::Utc;
use clap::{Parser, Subcommand};
use ctx_protocol::error::{ErrorCode, ProtocolError};
use ctx_protocol::manifest::{Edge, Node, OriginRecord, PayloadDescriptor};
use ctx_protocol::operations::CommitOperation;
use ctx_store::bundle::{
    export_ctxpack, import_ctxpack, summarize_verified_bundle, verify_ctxpack, ExportOptions,
    ImportMode,
};
use ctx_store::crypto::{KeyProtector, PassphraseKeyProtector};
use ctx_store::vault::{CapsuleSummary, ReadActivity, RetentionClass, VaultConfig, VaultStore};
use serde_json::{json, Value};
use uuid::Uuid;

#[cfg(windows)]
use ctx_store::crypto::DpapiKeyProtector;

#[derive(Debug, Parser)]
#[command(
    name = "ctx",
    version,
    about = "Universal Context Bus offline CLI (RFC-CTX-001)"
)]
struct Cli {
    /// Vault directory path (defaults to %LOCALAPPDATA%\\ctx\\vault).
    #[arg(long, env = "CTX_VAULT_DIR", global = true)]
    vault: Option<PathBuf>,

    /// Optional passphrase protector (defaults to Windows DPAPI when omitted).
    #[arg(long, env = "CTX_VAULT_PASSPHRASE", global = true)]
    passphrase: Option<String>,

    /// Emit machine-readable JSON output.
    #[arg(long, global = true)]
    json: bool,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Create a new empty capsule.
    Create {
        /// Optional explicit three-word alias (e.g. cedar.glass.orbit).
        #[arg(long)]
        alias: Option<String>,

        /// Retention class: active (default, 30d) or ephemeral (24h).
        #[arg(long, default_value = "active")]
        retention: String,
    },

    /// List capsules in the local vault.
    List {
        /// Include archived capsules.
        #[arg(long)]
        archived: bool,
    },

    /// Add a node from stdin or a local file to a capsule.
    Add {
        /// Target capsule URI (ctx://...) or durable capsule UUID.
        target: String,

        /// Read payload bytes from standard input.
        #[arg(long, conflicts_with = "file")]
        stdin: bool,

        /// Read payload bytes from a local file.
        #[arg(long, conflicts_with = "stdin")]
        file: Option<PathBuf>,

        /// Explicit MIME media type (auto-detected from filename if omitted).
        #[arg(long = "type")]
        media_type: Option<String>,

        /// Explicit node ID (generated if omitted).
        #[arg(long)]
        node_id: Option<String>,

        /// Optional inert schema URI stored on the node.
        #[arg(long)]
        schema_uri: Option<String>,

        /// Optional custom edge relation connecting this node to --target-node.
        #[arg(long)]
        relation: Option<String>,

        /// Target node ID for --relation.
        #[arg(long)]
        target_node: Option<String>,

        /// Optional namespaced extension as `namespace=jsonValue` (repeatable).
        #[arg(long = "ext")]
        extensions: Vec<String>,
    },

    /// Inspect a capsule's nodes, edges, provenance, and safe previews.
    Inspect {
        /// Capsule URI or durable UUID.
        target: String,

        /// Specific immutable revision UUID to inspect.
        #[arg(long)]
        rev: Option<String>,

        /// Include revision parent history.
        #[arg(long)]
        history: bool,
    },

    /// Stream raw node payload bytes to stdout.
    Read {
        /// Capsule URI or durable UUID.
        target: String,

        /// Node ID to read.
        node_id: String,

        /// Specific immutable revision UUID.
        #[arg(long)]
        rev: Option<String>,
    },

    /// Follow committed outbox events from a cursor.
    Follow {
        /// Optional capsule URI or UUID filter.
        target: Option<String>,

        /// Starting cursor sequence (0 for beginning).
        #[arg(long, default_value_t = 0)]
        cursor: i64,

        /// Maximum events to return.
        #[arg(long, default_value_t = 100)]
        limit: usize,
    },

    /// Pin or unpin a capsule against automatic retention expiry.
    Pin {
        /// Capsule URI or UUID.
        target: String,

        /// Unpin instead of pinning.
        #[arg(long)]
        unpin: bool,
    },

    /// Archive (mark read-only) or unarchive a capsule.
    Archive {
        /// Capsule URI or UUID.
        target: String,

        /// Unarchive instead of archiving.
        #[arg(long)]
        unarchive: bool,
    },

    /// Export a capsule revision to a portable .ctxpack bundle.
    Export {
        /// Capsule URI or UUID.
        target: String,

        /// Output .ctxpack path.
        #[arg(long)]
        out: PathBuf,

        /// Specific immutable revision UUID.
        #[arg(long)]
        rev: Option<String>,

        /// Exclude node IDs from exported snapshot (repeatable).
        #[arg(long = "exclude-node")]
        exclude_nodes: Vec<String>,
    },

    /// Verify integrity and safety of a .ctxpack bundle without importing it.
    Verify {
        /// Path to .ctxpack bundle.
        bundle: PathBuf,
    },

    /// Import a verified .ctxpack bundle (fork, restore, or merge).
    Import {
        /// Path to .ctxpack bundle.
        bundle: PathBuf,

        /// Import as a fresh copy with new capsule and revision IDs.
        #[arg(long, conflicts_with_all = ["restore", "merge"])]
        as_copy: bool,

        /// Restore with original capsule ID (fails if capsule ID already exists).
        #[arg(long, conflicts_with_all = ["as_copy", "merge"])]
        restore: bool,

        /// Merge imported nodes/edges into an existing target capsule URI or UUID.
        #[arg(long, conflicts_with_all = ["as_copy", "restore"])]
        merge: Option<String>,

        /// Optional explicit alias to assign on fork/restore.
        #[arg(long)]
        alias: Option<String>,
    },

    /// Permanently delete a capsule, its history, indexes, and blobs.
    Delete {
        /// Capsule URI or UUID.
        target: String,
    },

    /// Create a device-independent encrypted .ctxbackup of the entire vault.
    Backup {
        /// Output .ctxbackup path.
        #[arg(long)]
        out: PathBuf,

        /// User-controlled recovery passphrase.
        #[arg(long)]
        recovery_passphrase: String,
    },

    /// Restore an encrypted .ctxbackup into the target --vault directory.
    Restore {
        /// Path to .ctxbackup file.
        backup: PathBuf,

        /// User-controlled recovery passphrase.
        #[arg(long)]
        recovery_passphrase: String,
    },

    /// Run full vault cryptographic and structural integrity verification.
    Health,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let json_mode = cli.json;

    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            if json_mode {
                let env = err.clone().into_envelope(None);
                if let Ok(s) = serde_json::to_string_pretty(&env) {
                    eprintln!("{s}");
                }
            } else {
                eprintln!("error [{}]: {}", err.code.as_str(), err.message);
            }
            exit_code_for(err.code)
        }
    }
}

fn exit_code_for(code: ErrorCode) -> ExitCode {
    match code {
        ErrorCode::InvalidRequest
        | ErrorCode::UriInvalidSyntax
        | ErrorCode::UriInvalidAuthority
        | ErrorCode::UriForbiddenComponent
        | ErrorCode::UriPathTraversal
        | ErrorCode::UriAmbiguousEncoding
        | ErrorCode::UriDuplicateParam
        | ErrorCode::UriForbiddenSecurityParam
        | ErrorCode::UriUnknownParam
        | ErrorCode::UriInvalidPath
        | ErrorCode::NamespaceUnknown
        | ErrorCode::UnsupportedVersion
        | ErrorCode::UnsupportedRequiredFeature
        | ErrorCode::InvalidManifest
        | ErrorCode::NumericOutOfRange
        | ErrorCode::LimitExceeded
        | ErrorCode::BudgetImpossible => ExitCode::from(2),

        ErrorCode::NotFound
        | ErrorCode::Unauthorized
        | ErrorCode::Forbidden
        | ErrorCode::PolicyBlocked => ExitCode::from(3),

        ErrorCode::RevisionConflict
        | ErrorCode::IdempotencyConflict
        | ErrorCode::AliasCollision => ExitCode::from(4),

        ErrorCode::IntegrityMismatch | ErrorCode::BundleInvalid => ExitCode::from(5),

        ErrorCode::StorageUnavailable
        | ErrorCode::ResyncRequired
        | ErrorCode::Cancelled
        | ErrorCode::Timeout
        | ErrorCode::InternalError => ExitCode::from(6),
    }
}

fn default_vault_dir() -> PathBuf {
    std::env::var_os("LOCALAPPDATA")
        .map_or_else(|| PathBuf::from(".ctx-vault"), PathBuf::from)
        .join("ctx")
        .join("vault")
}

fn make_protector(passphrase: Option<&str>) -> Box<dyn KeyProtector> {
    if let Some(p) = passphrase {
        let fast = std::env::var("CTX_TEST_FAST_KDF").as_deref() == Ok("1");
        if fast {
            Box::new(PassphraseKeyProtector::for_testing(p))
        } else {
            Box::new(PassphraseKeyProtector::new(p))
        }
    } else {
        #[cfg(windows)]
        {
            Box::new(DpapiKeyProtector)
        }
        #[cfg(not(windows))]
        {
            Box::new(PassphraseKeyProtector::new("local-default-vault-key"))
        }
    }
}

fn open_vault(cli: &Cli) -> Result<VaultStore, ProtocolError> {
    let dir = cli.vault.clone().unwrap_or_else(default_vault_dir);
    let protector = make_protector(cli.passphrase.as_deref());
    VaultStore::open(dir, protector.as_ref(), VaultConfig::default())
}

fn resolve_target(
    store: &VaultStore,
    target: &str,
    explicit_rev: Option<&str>,
) -> Result<(String, String), ProtocolError> {
    let trimmed = target.trim();
    let is_uri_scheme = trimmed
        .get(..6)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("ctx://"));
    if is_uri_scheme || trimmed.starts_with("CTX[") {
        let resolved = store.resolve_uri(trimmed)?;
        let rev = explicit_rev
            .map(ToString::to_string)
            .unwrap_or(resolved.revision_id);
        return Ok((resolved.capsule_id, rev));
    }

    // Try direct capsule UUID, then shorthand alias in local namespace.
    if store.capsule_exists(trimmed)? {
        let summary = store.get_capsule_summary(trimmed)?;
        let rev = explicit_rev
            .map(ToString::to_string)
            .unwrap_or(summary.head_revision);
        return Ok((summary.id, rev));
    }

    let resolved = store.resolve_uri(&format!("ctx://{trimmed}"))?;
    let rev = explicit_rev
        .map(ToString::to_string)
        .unwrap_or(resolved.revision_id);
    Ok((resolved.capsule_id, rev))
}

fn canonical_uri_for(summary: &CapsuleSummary) -> String {
    match &summary.alias {
        Some(a) => format!("ctx://{a}"),
        None => format!("ctx://local/id/{}", summary.id),
    }
}

fn detect_media_type(path: Option<&Path>) -> String {
    let Some(ext) = path.and_then(|p| p.extension()).and_then(|s| s.to_str()) else {
        return "application/octet-stream".to_string();
    };
    match ext.to_ascii_lowercase().as_str() {
        "txt" => "text/plain",
        "md" | "markdown" => "text/markdown",
        "json" => "application/json",
        "html" | "htm" => "text/html",
        "xml" => "application/xml",
        "csv" => "text/csv",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "webp" => "image/webp",
        "gif" => "image/gif",
        "pdf" => "application/pdf",
        _ => "application/octet-stream",
    }
    .to_string()
}

fn parse_extensions(raw_exts: &[String]) -> Result<Option<BTreeMap<String, Value>>, ProtocolError> {
    if raw_exts.is_empty() {
        return Ok(None);
    }
    let mut map = BTreeMap::new();
    for item in raw_exts {
        let Some((ns, json_str)) = item.split_once('=') else {
            return Err(ProtocolError::new(
                ErrorCode::InvalidRequest,
                format!("--ext must be formatted as namespace=jsonValue, got '{item}'"),
            ));
        };
        let val: Value = serde_json::from_str(json_str).map_err(|e| {
            ProtocolError::new(
                ErrorCode::InvalidRequest,
                format!("invalid JSON in --ext '{ns}': {e}"),
            )
        })?;
        map.insert(ns.to_string(), val);
    }
    Ok(Some(map))
}

fn run(cli: Cli) -> Result<(), ProtocolError> {
    let json_mode = cli.json;

    // Commands that do not require opening an existing vault first.
    match &cli.command {
        Commands::Verify { bundle } => {
            let verified = verify_ctxpack(bundle)?;
            let report = summarize_verified_bundle(&verified);
            if json_mode {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report).unwrap_or_default()
                );
            } else {
                println!(
                    "VALID .ctxpack: capsule={} revision={} nodes={} edges={} objects={} graphId=sha256:{}",
                    report.capsule_id,
                    report.revision_id,
                    report.node_count,
                    report.edge_count,
                    report.object_count,
                    report.graph_identity
                );
            }
            return Ok(());
        }
        Commands::Restore {
            backup,
            recovery_passphrase,
        } => {
            let dir = cli.vault.clone().unwrap_or_else(default_vault_dir);
            let protector = make_protector(cli.passphrase.as_deref());
            let fast = std::env::var("CTX_TEST_FAST_KDF").as_deref() == Ok("1");
            let restored = VaultStore::restore_encrypted_backup(
                backup,
                &dir,
                recovery_passphrase,
                protector.as_ref(),
                VaultConfig::default(),
                fast,
            )?;
            let health = restored.verify_vault()?;
            if json_mode {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "restored": true,
                        "vaultDir": dir,
                        "health": health,
                    }))
                    .unwrap_or_default()
                );
            } else {
                println!(
                    "Restored backup into {} (capsules={}, revisions={}, objects={})",
                    dir.display(),
                    health.capsules_checked,
                    health.revisions_checked,
                    health.objects_checked
                );
            }
            return Ok(());
        }
        _ => {}
    }

    let store = open_vault(&cli)?;

    match cli.command {
        Commands::Create { alias, retention } => {
            let ret_class = match retention.as_str() {
                "ephemeral" => RetentionClass::Ephemeral,
                "active" => RetentionClass::Active,
                other => {
                    return Err(ProtocolError::new(
                        ErrorCode::InvalidRequest,
                        format!("unknown retention class '{other}'; expected active or ephemeral"),
                    ));
                }
            };
            let summary = store.create_capsule(
                "local:cli",
                None,
                "local",
                alias.as_deref(),
                Vec::new(),
                Vec::new(),
                ret_class,
            )?;
            let uri = canonical_uri_for(&summary);
            if json_mode {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "id": summary.id,
                        "alias": summary.alias,
                        "uri": uri,
                        "fallback": format!("CTX[{uri}]"),
                        "headRevision": summary.head_revision,
                        "localSeq": summary.local_seq,
                        "retentionClass": summary.retention_class,
                    }))
                    .unwrap_or_default()
                );
            } else {
                println!("Created {uri} (id={})", summary.id);
            }
        }
        Commands::List { archived } => {
            let caps = store.list_capsules(archived)?;
            if json_mode {
                let enriched: Vec<Value> = caps
                    .iter()
                    .map(|c| {
                        let uri = canonical_uri_for(c);
                        json!({
                            "id": c.id,
                            "alias": c.alias,
                            "uri": uri,
                            "headRevision": c.head_revision,
                            "localSeq": c.local_seq,
                            "pinned": c.pinned,
                            "archived": c.archived,
                            "retentionClass": c.retention_class,
                        })
                    })
                    .collect();
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({ "capsules": enriched }))
                        .unwrap_or_default()
                );
            } else if caps.is_empty() {
                println!("(no capsules)");
            } else {
                for c in caps {
                    let uri = canonical_uri_for(&c);
                    println!(
                        "{uri:<34}  rev=#{}  pinned={}  archived={}  id={}",
                        c.local_seq, c.pinned, c.archived, c.id
                    );
                }
            }
        }
        Commands::Add {
            target,
            stdin,
            file,
            media_type,
            node_id,
            schema_uri,
            relation,
            target_node,
            extensions,
        } => {
            let (capsule_id, _rev) = resolve_target(&store, &target, None)?;
            let summary = store.get_capsule_summary(&capsule_id)?;

            let (bytes, detected_mt) = if stdin {
                let mut buf = Vec::new();
                io::stdin().read_to_end(&mut buf).map_err(|e| {
                    ProtocolError::new(ErrorCode::InvalidRequest, format!("read stdin: {e}"))
                })?;
                (buf, "text/plain".to_string())
            } else if let Some(path) = file {
                let buf = fs::read(&path).map_err(|e| {
                    ProtocolError::new(
                        ErrorCode::NotFound,
                        format!("failed reading file '{}': {e}", path.display()),
                    )
                })?;
                let mt = detect_media_type(Some(&path));
                (buf, mt)
            } else {
                return Err(ProtocolError::new(
                    ErrorCode::InvalidRequest,
                    "specify either --stdin or --file <path>",
                ));
            };

            let final_mt = media_type.unwrap_or(detected_mt);
            let nid = node_id.unwrap_or_else(|| format!("n-{}", Uuid::now_v7().simple()));
            let ext_map = parse_extensions(&extensions)?;

            let node = Node {
                id: nid.clone(),
                media_type: final_mt.clone(),
                payload: PayloadDescriptor::Inline {
                    base64: STANDARD.encode(&bytes),
                },
                origin: OriginRecord {
                    actor: "local:cli".to_string(),
                    observed_at: Utc::now().to_rfc3339(),
                    authenticated: Some(true),
                    capture_kind: Some(ctx_protocol::manifest::CaptureKind::Verbatim),
                    imported_from: None,
                    extra: BTreeMap::new(),
                },
                schema_uri,
                extensions: ext_map,
                extra: BTreeMap::new(),
            };

            let mut ops = vec![CommitOperation::UpsertNode { node }];
            if let Some(rel) = relation {
                let target_nid = target_node.ok_or_else(|| {
                    ProtocolError::new(
                        ErrorCode::InvalidRequest,
                        "--relation requires --target-node <node-id>",
                    )
                })?;
                ops.push(CommitOperation::UpsertEdge {
                    edge: Edge {
                        id: format!("e-{}", Uuid::now_v7().simple()),
                        source: nid.clone(),
                        relation: rel,
                        target: target_nid,
                        origin: None,
                        extensions: None,
                        extra: BTreeMap::new(),
                    },
                });
            } else if target_node.is_some() {
                return Err(ProtocolError::new(
                    ErrorCode::InvalidRequest,
                    "--target-node requires --relation <relation>",
                ));
            }

            let idem = format!("cli-add-{}", Uuid::now_v7().simple());
            let committed = store.commit_revision(
                "local:cli",
                &capsule_id,
                &summary.head_revision,
                &idem,
                &ops,
            )?;

            if json_mode {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "capsuleId": capsule_id,
                        "revision": committed.revision,
                        "nodeId": nid,
                        "mediaType": final_mt,
                        "bytes": bytes.len(),
                    }))
                    .unwrap_or_default()
                );
            } else {
                println!(
                    "Added node {nid} ({final_mt}, {} bytes) -> revision {}",
                    bytes.len(),
                    committed.revision
                );
            }
        }
        Commands::Inspect {
            target,
            rev,
            history,
        } => {
            let (capsule_id, rev_id) = resolve_target(&store, &target, rev.as_deref())?;
            let summary = store.get_capsule_summary(&capsule_id)?;
            let manifest = store.inspect_capsule(&capsule_id, Some(&rev_id), ReadActivity::User)?;
            let revs = if history {
                Some(store.list_revisions(&capsule_id)?)
            } else {
                None
            };

            if json_mode {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "summary": summary,
                        "uri": canonical_uri_for(&summary),
                        "manifest": manifest,
                        "history": revs,
                    }))
                    .unwrap_or_default()
                );
            } else {
                print!(
                    "{}",
                    inspector::render_inspector(&store, &summary, &manifest, revs.as_deref())
                );
            }
        }
        Commands::Read {
            target,
            node_id,
            rev,
        } => {
            let (capsule_id, rev_id) = resolve_target(&store, &target, rev.as_deref())?;
            let bytes = store.read_payload(&capsule_id, &rev_id, &node_id)?;
            if json_mode {
                let digest = format!(
                    "sha256:{}",
                    hex::encode(<sha2::Sha256 as sha2::Digest>::digest(&bytes))
                );
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "capsuleId": capsule_id,
                        "revision": rev_id,
                        "nodeId": node_id,
                        "size": bytes.len(),
                        "digest": digest,
                        "base64": STANDARD.encode(&bytes),
                    }))
                    .unwrap_or_default()
                );
            } else {
                let mut stdout = io::stdout().lock();
                stdout.write_all(&bytes).map_err(|e| {
                    ProtocolError::new(ErrorCode::InternalError, format!("write stdout: {e}"))
                })?;
                stdout.flush().map_err(|e| {
                    ProtocolError::new(ErrorCode::InternalError, format!("flush stdout: {e}"))
                })?;
            }
        }
        Commands::Follow {
            target,
            cursor,
            limit,
        } => {
            let filter_id = match target {
                Some(t) => Some(resolve_target(&store, &t, None)?.0),
                None => None,
            };
            let poll = store.poll_outbox_filtered(cursor, limit, filter_id.as_deref())?;
            let events = poll.events;

            if json_mode {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "events": events,
                        "latestCursor": poll.latest_cursor,
                        "resyncRequired": poll.resync_required,
                    }))
                    .unwrap_or_default()
                );
            } else if poll.resync_required {
                println!(
                    "RESYNC REQUIRED (cursor {cursor} older than retained window; latest={})",
                    poll.latest_cursor
                );
            } else {
                for ev in events {
                    println!(
                        "[cursor={}] {} capsule={} rev={} at={}",
                        ev.cursor_seq, ev.event_kind, ev.capsule_id, ev.revision_id, ev.created_at
                    );
                }
            }
        }
        Commands::Pin { target, unpin } => {
            let (capsule_id, _) = resolve_target(&store, &target, None)?;
            store.set_pinned(&capsule_id, !unpin)?;
            if json_mode {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "capsuleId": capsule_id,
                        "pinned": !unpin,
                    }))
                    .unwrap_or_default()
                );
            } else {
                println!(
                    "{} capsule {capsule_id}",
                    if unpin { "Unpinned" } else { "Pinned" }
                );
            }
        }
        Commands::Archive { target, unarchive } => {
            let (capsule_id, _) = resolve_target(&store, &target, None)?;
            store.set_archived(&capsule_id, !unarchive)?;
            if json_mode {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "capsuleId": capsule_id,
                        "archived": !unarchive,
                    }))
                    .unwrap_or_default()
                );
            } else {
                println!(
                    "{} capsule {capsule_id}",
                    if unarchive { "Unarchived" } else { "Archived" }
                );
            }
        }
        Commands::Export {
            target,
            out,
            rev,
            exclude_nodes,
        } => {
            let (capsule_id, rev_id) = resolve_target(&store, &target, rev.as_deref())?;
            let opts = ExportOptions {
                revision: Some(rev_id),
                exclude_nodes: exclude_nodes.into_iter().collect::<BTreeSet<_>>(),
            };
            let report = export_ctxpack(&store, &capsule_id, &out, &opts)?;
            if json_mode {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report).unwrap_or_default()
                );
            } else {
                println!(
                    "Exported {} ({} nodes, {} edges, {} bundled objects, graphId=sha256:{})",
                    out.display(),
                    report.node_count,
                    report.edge_count,
                    report.bundled_objects,
                    report.graph_identity
                );
            }
        }
        Commands::Import {
            bundle,
            as_copy,
            restore,
            merge,
            alias,
        } => {
            let mode = if restore {
                ImportMode::Restore
            } else if let Some(merge_target) = merge {
                let (target_capsule_id, _) = resolve_target(&store, &merge_target, None)?;
                ImportMode::Merge { target_capsule_id }
            } else if as_copy {
                ImportMode::Fork
            } else {
                return Err(ProtocolError::new(
                    ErrorCode::InvalidRequest,
                    "specify import mode explicitly: --as-copy, --restore, or --merge <target>",
                ));
            };

            let report = import_ctxpack(&store, &bundle, mode, "local", alias.as_deref())?;
            let uri = canonical_uri_for(&report.capsule);
            if json_mode {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "mode": report.mode,
                        "sourceCapsuleId": report.source_capsule_id,
                        "uri": uri,
                        "capsule": report.capsule,
                        "importedNodes": report.imported_nodes,
                        "importedEdges": report.imported_edges,
                    }))
                    .unwrap_or_default()
                );
            } else {
                println!(
                    "Imported ({}) -> {uri} (id={}, {} nodes, {} edges)",
                    report.mode, report.capsule.id, report.imported_nodes, report.imported_edges
                );
            }
        }
        Commands::Delete { target } => {
            let (capsule_id, _) = resolve_target(&store, &target, None)?;
            store.delete_capsule(&capsule_id)?;
            if json_mode {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "capsuleId": capsule_id,
                        "deleted": true,
                    }))
                    .unwrap_or_default()
                );
            } else {
                println!("Deleted capsule {capsule_id}");
            }
        }
        Commands::Backup {
            out,
            recovery_passphrase,
        } => {
            let fast = std::env::var("CTX_TEST_FAST_KDF").as_deref() == Ok("1");
            store.create_encrypted_backup(&out, &recovery_passphrase, fast)?;
            if json_mode {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "backupPath": out,
                        "created": true,
                    }))
                    .unwrap_or_default()
                );
            } else {
                println!("Created encrypted backup at {}", out.display());
            }
        }
        Commands::Health => {
            let report = store.verify_vault()?;
            let ok = report.damaged_objects.is_empty() && report.damaged_revisions.is_empty();
            if json_mode {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report).unwrap_or_default()
                );
            } else {
                println!(
                    "Vault health: {} (schema v{}, key v{}, capsules={}, revisions={}, objects={}, damaged_objects={}, damaged_revisions={})",
                    if ok { "OK" } else { "DAMAGED" },
                    report.schema_version,
                    report.active_key_version,
                    report.capsules_checked,
                    report.revisions_checked,
                    report.objects_checked,
                    report.damaged_objects.len(),
                    report.damaged_revisions.len()
                );
            }
            if !ok {
                return Err(ProtocolError::new(
                    ErrorCode::IntegrityMismatch,
                    "vault integrity check detected damaged objects or revisions",
                ));
            }
        }
        Commands::Verify { .. } | Commands::Restore { .. } => unreachable!(),
    }

    Ok(())
}
