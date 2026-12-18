#![forbid(unsafe_code)]

mod completions;
mod connect;
mod doctor;
mod inspector;
mod preview;
mod qr_render;
mod share_cmd;
mod tui;
mod ux;

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{self, IsTerminal, Read, Write};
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
use ctx_store::vault::{CapsuleSummary, ReadActivity, RetentionClass, VaultConfig, VaultStore};
use ctx_store::vault_access::{
    detect_legacy_cwd_vault, migrate_legacy_vault, resolve_key_protector, resolve_vault_dir,
    VaultAccessOptions,
};
use serde_json::{json, Value};
use uuid::Uuid;

use crate::completions::{generate_completion_script, CompletionShell};
use crate::connect::{connect_client, disconnect_client, list_integrations, IntegrationScope};
use crate::doctor::{
    apply_safe_repairs, build_update_guidance, plan_safe_repairs, redact_support_report,
    run_doctor_checks, CheckStatus,
};
use crate::preview::{diff_revisions, read_clipboard_capture, ClipboardCapture};

use crate::share_cmd::{run_config, run_receive, run_share, ConfigCommand, ReceiveArgs, ShareArgs};
use crate::ux::{
    capsule_title_snippet, classify_smart_arg, clear_active_if_matches, collect_directory_nodes,
    format_bytes, format_relative_time, get_active_context, make_bytes_node, make_text_node,
    make_url_node, render_copy_content, render_quick_view, safe_node_id_from_label,
    set_active_context, write_to_clipboard, SmartArg,
};

#[derive(Debug, Parser)]
#[command(
    name = "ctx",
    version,
    about = "Three words to carry your context anywhere",
    long_about = "Capture text, files, directories, URLs, or piped output under a three-word address.\n\nEveryday actions:\n  ctx                              Open the interactive composer\n  ctx \"note\" file.log              Capture anything into a new context\n  ctx .                            Capture the current directory\n  git diff | ctx                   Capture piped output\n  ctx cedar.glass.orbit            Recall a context locally\n  ctx add \"note\" / file.patch      Append to the active context\n  ctx use cedar.glass.orbit        Switch active context for this project\n  ctx copy [alias]                 Copy privacy-filtered Markdown\n  ctx link [alias]                 Copy local ctx:// reference URI\n  ctx paste                        Capture clipboard text or screenshot\n  ctx find \"query\"                 Search across contexts\n  ctx diff [alias]                 Compare revisions without mutating head\n  ctx undo [alias]                 Undo the last change\n  ctx rm <alias>                   Move a context to trash\n\nSharing:\n  ctx share [alias]                Share a snapshot (4 words online, 3 in a folder)\n  ctx receive [code]               Receive a shared context\n  ctx config show                  Inspect or update sharing settings\n\nMaintenance & integrations:\n  ctx doctor                       Check installation, PATH, keyring, and helpers\n  ctx health                       Verify encrypted vault integrity\n  ctx connect [client]             Connect Claude, Cursor, VS Code, Codex, or Chrome\n  ctx disconnect <client>          Remove a client integration cleanly\n  ctx update                       Check install channel and upgrade instructions\n  ctx completions <shell>          Generate static shell completions\n  ctx migrate-vault                Safely migrate a legacy working-directory vault"
)]
struct Cli {
    /// Vault directory path (defaults to platform per-user data directory).
    #[arg(long, env = "CTX_VAULT_DIR", global = true)]
    vault: Option<PathBuf>,

    /// Optional passphrase protector (defaults to OS keyring / Windows DPAPI).
    #[arg(
        long,
        env = "CTX_VAULT_PASSPHRASE",
        hide_env_values = true,
        global = true
    )]
    passphrase: Option<String>,

    /// Emit machine-readable JSON output.
    #[arg(long, global = true)]
    json: bool,

    /// Plain ASCII output without Unicode glyphs or terminal graphics (also honors `NO_COLOR=1`).
    #[arg(long, global = true)]
    plain: bool,

    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Append items or piped input to the active context (or an explicit target).
    Add {
        /// Items to add (text, files, dirs, URLs) or an explicit target when using flags.
        args: Vec<String>,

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

    /// Switch the active context for the current project or directory.
    Use {
        /// Context alias (e.g. cedar.glass.orbit), ctx:// URI, or UUID.
        target: String,
    },

    /// Copy the active (or specified) context as privacy-filtered Markdown.
    Copy {
        /// Optional context alias, ctx:// URI, or UUID (defaults to active context).
        target: Option<String>,

        /// Copy raw content without redacting secrets or local paths.
        #[arg(long)]
        raw: bool,
    },

    /// Copy only the ctx:// reference link for the active (or specified) context.
    Link {
        /// Optional context alias, ctx:// URI, or UUID (defaults to active context).
        target: Option<String>,
    },

    /// Share a frozen snapshot via live 4-word transfer, offline pickup link, live room, or trusted folder.
    Share {
        /// Optional context alias, ctx:// URI, or UUID (defaults to active context).
        target: Option<String>,

        /// Expiry time in minutes (default: 10 for live/folder, 24h for --link).
        #[arg(long, default_value_t = 10)]
        ttl: i64,

        /// Use live internet transfer with a temporary 4-word pairing code.
        #[arg(long)]
        internet: bool,

        /// Upload an encrypted asynchronous offline pickup link (`ctxlink://v1/...#k=...&t=...`).
        #[arg(long)]
        link: bool,

        /// Open an isolated ongoing live collaboration room (default peer access: read-only).
        #[arg(long)]
        live: bool,

        /// Maximum download count for `--link` (default: 1).
        #[arg(long, default_value_t = 1)]
        max_downloads: u32,

        /// Revoke an active offline pickup link by its `pickup_id`.
        #[arg(long)]
        revoke_link: Option<String>,

        /// Separate owner revocation token paired with `--revoke-link`.
        #[arg(long)]
        revoke_token: Option<String>,

        /// Also print a versioned `ctx-qr:v1` handoff payload for desktop/mobile QR pairing.
        #[arg(long)]
        qr: bool,

        /// Explicit trusted-folder transfer directory (legacy `--relay-dir` alias supported).
        #[arg(long, alias = "relay-dir")]
        folder: Option<PathBuf>,

        /// Override internet rendezvous relay endpoint (`wss://...` or `ws://...`).
        #[arg(long)]
        relay: Option<String>,

        /// Route all internet transfer traffic strictly through the relay without direct peer hints.
        #[arg(long)]
        relay_only: bool,

        /// Freeze and verify the snapshot locally and print its summary without publishing a code.
        #[arg(long)]
        preview: bool,
    },

    /// Receive a shared snapshot using a 4-word internet code, 3-word folder code, or hidden prompt.
    Receive {
        /// Share code (omit for hidden interactive entry, or pass `--code-stdin`).
        code: Option<String>,

        /// Read the share code from stdin (keeps code out of shell history and process arguments).
        #[arg(long, conflicts_with = "code")]
        code_stdin: bool,

        /// Force internet transfer mode.
        #[arg(long)]
        internet: bool,

        /// Explicit trusted-folder transfer directory (legacy `--relay-dir` alias supported).
        #[arg(long, alias = "relay-dir")]
        folder: Option<PathBuf>,

        /// Override internet rendezvous relay endpoint (`wss://...` or `ws://...`).
        #[arg(long)]
        relay: Option<String>,

        /// Route all internet transfer traffic strictly through the relay without direct peer hints.
        #[arg(long)]
        relay_only: bool,

        /// Accept the offered internet snapshot without an interactive confirmation prompt.
        #[arg(long)]
        accept: bool,

        /// Save the received context without switching the active context in this directory.
        #[arg(long)]
        no_activate: bool,
    },

    /// Configure local sharing mode, self-hosted relay profile, and connectivity diagnostics.
    Config {
        #[command(subcommand)]
        action: ConfigCommand,
    },

    /// Search across contexts by content, filename, or alias.
    Find {
        /// Search query words.
        #[arg(required = true)]
        query: Vec<String>,
    },

    /// Undo the last change on the active (or specified) context.
    Undo {
        /// Optional context alias, ctx:// URI, or UUID (defaults to active context).
        target: Option<String>,
    },

    /// Move a context to trash (archive), or delete permanently with --permanent.
    Rm {
        /// Context alias, ctx:// URI, or UUID.
        target: String,

        /// Permanently delete instead of moving to trash.
        #[arg(long)]
        permanent: bool,
    },

    /// Explicitly capture literal text (overrides file/alias detection).
    Text {
        /// Literal text to capture.
        #[arg(required = true)]
        content: Vec<String>,

        /// Optional explicit three-word alias.
        #[arg(short = 'a', long)]
        alias: Option<String>,
    },

    /// Explicitly capture one or more files or directories.
    File {
        /// File or directory paths to capture.
        #[arg(required = true)]
        paths: Vec<PathBuf>,

        /// Optional explicit three-word alias.
        #[arg(short = 'a', long)]
        alias: Option<String>,
    },

    /// Create a new empty capsule (deterministic scripting command).
    Create {
        /// Optional explicit three-word alias (e.g. cedar.glass.orbit).
        #[arg(long)]
        alias: Option<String>,

        /// Retention class: active (default, 30d) or ephemeral (24h).
        #[arg(long, default_value = "active")]
        retention: String,
    },

    /// List capsules in the local vault.
    #[command(alias = "ls")]
    List {
        /// Include archived capsules.
        #[arg(long)]
        archived: bool,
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

        /// Output .ctxpack path (defaults to <alias>.ctxpack).
        #[arg(long)]
        out: Option<PathBuf>,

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

    /// Run local installation diagnostics, safe repairs, or a redacted support report.
    Doctor {
        /// Explicitly probe configured online share relay connectivity.
        #[arg(long)]
        online: bool,

        /// Preview or apply safe owned metadata repairs (never touches keys or vaults).
        #[arg(long)]
        fix: bool,

        /// Confirm safe repairs non-interactively with --fix.
        #[arg(long)]
        yes: bool,

        /// Emit a redacted support report safe to share (strips usernames, paths, and tokens).
        #[arg(long)]
        report: bool,
    },

    /// Detect, preview, and connect supported AI clients or browser native hosts.
    Connect {
        /// Optional client name (claude-desktop, cursor, claude-code, vscode, codex, chrome, edge, generic).
        client: Option<String>,

        /// Configuration scope (`user` or `project`).
        #[arg(long, default_value = "user")]
        scope: String,

        /// Write the previewed configuration change (creates a backup first).
        #[arg(long)]
        apply: bool,

        /// Approved browser extension ID (required for chrome or edge native host registration).
        #[arg(long)]
        extension_id: Option<String>,

        /// Optional explicit config file path override (for custom layouts or tests).
        #[arg(long)]
        config_path: Option<PathBuf>,
    },

    /// Remove a previously connected client integration while preserving unrelated settings.
    Disconnect {
        /// Client name (claude-desktop, cursor, claude-code, vscode, codex, chrome, edge).
        client: String,

        /// Configuration scope (`user` or `project`).
        #[arg(long, default_value = "user")]
        scope: String,

        /// Apply the removal (preview-only without --apply).
        #[arg(long)]
        apply: bool,

        /// Optional explicit config file path override.
        #[arg(long)]
        config_path: Option<PathBuf>,
    },

    /// Inspect installation channel and show the exact safe upgrade command.
    Update {
        /// Optional explicit release-manifest.json URL.
        #[arg(long)]
        manifest_url: Option<String>,
    },

    /// Generate static shell completions (never unlocks the vault or accesses the network).
    Completions {
        /// Target shell (powershell, bash, zsh, fish).
        #[arg(value_enum)]
        shell: CompletionShell,
    },

    /// Detect and safely migrate a legacy working-directory vault to the durable per-user path.
    MigrateVault {
        /// Optional explicit legacy vault directory (defaults to ./.ctx-vault/ctx/vault).
        #[arg(long)]
        from: Option<PathBuf>,

        /// Optional legacy passphrase (defaults to the retired pre-I0 shared fallback only for migration).
        #[arg(long)]
        legacy_passphrase: Option<String>,

        /// Execute the verified atomic migration (preview-only without --apply).
        #[arg(long)]
        apply: bool,
    },

    /// Explicitly capture clipboard text or a clipboard image (PNG) into a new context.
    Paste {
        /// Optional custom alias.
        #[arg(long)]
        alias: Option<String>,
    },

    /// Compare two revisions of a context without mutating the active head.
    Diff {
        /// Context alias, ctx:// URI, or UUID (defaults to active context).
        target: Option<String>,

        /// Starting revision ID (defaults to previous revision).
        #[arg(long)]
        from: Option<String>,

        /// Ending revision ID (defaults to head revision).
        #[arg(long)]
        to: Option<String>,
    },

    /// Smart positional arguments: capture text/files/dirs/URLs or recall an existing context.
    #[command(external_subcommand)]
    Smart(Vec<String>),
}

fn main() -> ExitCode {
    // Windows defaults the primary thread to a 1 MiB stack, which can overflow in unoptimized
    // debug builds during clap subcommand construction. Use an 8 MiB stack consistently everywhere.
    match std::thread::Builder::new()
        .name("ctx-main".to_string())
        .stack_size(8 * 1024 * 1024)
        .spawn(real_main)
    {
        Ok(handle) => handle.join().unwrap_or(ExitCode::FAILURE),
        Err(_) => real_main(),
    }
}

fn real_main() -> ExitCode {
    let mut cli = Cli::parse();
    // clap treats arguments following an external subcommand as opaque.
    if let Some(Commands::Smart(args)) = &mut cli.command {
        if args.last().is_some_and(|arg| arg == "--json") {
            args.pop();
            cli.json = true;
        }
    }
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

fn vault_options(vault: Option<PathBuf>, passphrase: Option<&str>) -> VaultAccessOptions {
    VaultAccessOptions {
        explicit_vault_dir: vault,
        explicit_passphrase: passphrase.map(ToOwned::to_owned),
        allow_interactive_prompt: io::stdin().is_terminal(),
    }
}

fn open_vault(vault_dir: &Path, passphrase: Option<&str>) -> Result<VaultStore, ProtocolError> {
    let opts = vault_options(Some(vault_dir.to_path_buf()), passphrase);
    let protector = resolve_key_protector(vault_dir, &opts)?;
    VaultStore::open(vault_dir, protector.as_ref(), VaultConfig::default())
}

fn resolve_live_target(
    store: &VaultStore,
    target: &str,
) -> Result<(String, String), ProtocolError> {
    if target.contains('?') {
        return Err(ProtocolError::new(ErrorCode::InvalidRequest,
            "use a live context alias for this operation, without revision or projection parameters"));
    }
    resolve_target(store, target, None)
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
        if resolved.node_id.is_some() {
            return Err(ProtocolError::new(
                ErrorCode::InvalidRequest,
                "this command requires a whole context, not a node URI",
            ));
        }
        let rev = explicit_rev
            .map(ToString::to_string)
            .unwrap_or(resolved.revision_id);
        return Ok((resolved.capsule_id, rev));
    }

    if store.capsule_exists(trimmed)? {
        let summary = store.get_capsule_summary(trimmed)?;
        let rev = explicit_rev
            .map(ToString::to_string)
            .unwrap_or(summary.head_revision);
        return Ok((summary.id, rev));
    }

    let resolved = store.resolve_uri(&format!("ctx://{trimmed}"))?;
    if resolved.node_id.is_some() {
        return Err(ProtocolError::new(
            ErrorCode::InvalidRequest,
            "expected a context alias, not a node path",
        ));
    }
    let rev = explicit_rev
        .map(ToString::to_string)
        .unwrap_or(resolved.revision_id);
    Ok((resolved.capsule_id, rev))
}

fn resolve_target_or_active(
    vault_dir: &Path,
    store: &VaultStore,
    target: Option<&str>,
) -> Result<(String, String), ProtocolError> {
    if let Some(t) = target {
        return resolve_target(store, t, None);
    }
    let active_id = get_active_context(vault_dir, store).ok_or_else(|| {
        ProtocolError::new(
            ErrorCode::NotFound,
            "no active context for this directory. Run `ctx \"your note\"` to create one, or `ctx use <alias>` to select one",
        )
    })?;
    let summary = store.get_capsule_summary(&active_id)?;
    Ok((summary.id, summary.head_revision))
}

fn is_context_reference(raw: &str) -> bool {
    let t = raw.trim();
    !Path::new(t).exists()
        && (ux::looks_like_three_word_alias(t)
            || t.get(..6).is_some_and(|s| s.eq_ignore_ascii_case("ctx://"))
            || t.starts_with("CTX[")
            || Uuid::parse_str(t).is_ok())
}

fn canonical_uri_for(summary: &CapsuleSummary) -> String {
    match &summary.alias {
        Some(a) => format!("ctx://{a}"),
        None => format!("ctx://local/id/{}", summary.id),
    }
}

fn display_alias(summary: &CapsuleSummary) -> &str {
    summary.alias.as_deref().unwrap_or(&summary.id)
}

fn detect_media_type(path: Option<&Path>) -> String {
    let Some(ext) = path.and_then(|p| p.extension()).and_then(|s| s.to_str()) else {
        return "application/octet-stream".to_string();
    };
    match ext.to_ascii_lowercase().as_str() {
        "txt" | "log" | "patch" | "diff" | "rs" | "ts" | "tsx" | "js" | "jsx" | "mjs" | "cjs"
        | "py" | "go" | "c" | "h" | "cpp" | "hpp" | "java" | "cs" | "sh" | "ps1" | "bat"
        | "sql" | "yaml" | "yml" | "toml" | "ini" | "cfg" | "env" => "text/plain",
        "md" | "markdown" => "text/markdown",
        "json" => "application/json",
        "html" | "htm" => "text/html",
        "xml" => "application/xml",
        "csv" => "text/csv",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "webp" => "image/webp",
        "gif" => "image/gif",
        "svg" => "image/svg+xml",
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

fn read_piped_stdin() -> Result<Option<Vec<u8>>, ProtocolError> {
    if io::stdin().is_terminal() {
        return Ok(None);
    }
    let mut buf = Vec::new();
    io::stdin()
        .read_to_end(&mut buf)
        .map_err(|e| ProtocolError::new(ErrorCode::InvalidRequest, format!("read stdin: {e}")))?;
    if buf.is_empty() {
        Ok(None)
    } else {
        Ok(Some(buf))
    }
}

fn build_nodes_from_smart_args(
    store: &VaultStore,
    raw_args: &[String],
    used_ids: &mut BTreeSet<String>,
    dir_notes: &mut Vec<String>,
) -> Result<Vec<Node>, ProtocolError> {
    let mut nodes = Vec::new();
    for raw in raw_args {
        if raw.starts_with('-') && !Path::new(raw).exists() {
            return Err(ProtocolError::new(
                ErrorCode::InvalidRequest,
                format!("unknown option '{raw}'. Run `ctx --help` for usage, or `ctx text -- \"{raw}\"` to save literal text"),
            ));
        }
        match classify_smart_arg(store, raw, false)? {
            SmartArg::File(path) => {
                let bytes = fs::read(&path).map_err(|e| {
                    ProtocolError::new(
                        ErrorCode::NotFound,
                        format!("failed reading file '{}': {e}", path.display()),
                    )
                })?;
                let label = path.file_name().and_then(|s| s.to_str()).unwrap_or("file");
                let nid = safe_node_id_from_label(label, used_ids);
                let mt = detect_media_type(Some(&path));
                nodes.push(make_bytes_node(nid, &bytes, mt));
            }
            SmartArg::Dir(path) => {
                let res = collect_directory_nodes(&path, used_ids, detect_media_type)?;
                let count = res.nodes.len();
                let noun = if count == 1 { "file" } else { "files" };
                let skipped = if res.skipped_count > 0 {
                    format!(" ({} skipped)", res.skipped_count)
                } else {
                    String::new()
                };
                dir_notes.push(format!(
                    "Captured {count} {noun} ({}) from {}{skipped}",
                    format_bytes(res.total_bytes),
                    path.display()
                ));
                nodes.extend(res.nodes);
            }
            SmartArg::Url(url) => {
                let nid = safe_node_id_from_label("link", used_ids);
                nodes.push(make_url_node(nid, &url));
            }
            SmartArg::Text(text) => {
                let nid = safe_node_id_from_label("note", used_ids);
                nodes.push(make_text_node(nid, &text, "text/plain"));
            }
            SmartArg::ExistingContext { .. } => unreachable!(),
        }
    }
    Ok(nodes)
}

fn create_and_print_capture(
    vault_dir: &Path,
    store: &VaultStore,
    alias: Option<&str>,
    nodes: Vec<Node>,
    dir_notes: &[String],
    json_mode: bool,
) -> Result<(), ProtocolError> {
    let item_count = nodes.len();
    let summary = store.create_capsule(
        "local:cli",
        None,
        "local",
        alias,
        nodes,
        Vec::new(),
        RetentionClass::Active,
    )?;
    set_active_context(vault_dir, &summary.id)?;
    let uri = canonical_uri_for(&summary);
    let label = display_alias(&summary);

    if json_mode {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "id": summary.id,
                "alias": summary.alias,
                "uri": uri,
                "headRevision": summary.head_revision,
                "itemCount": item_count,
                "active": true,
            }))
            .unwrap_or_default()
        );
    } else {
        for note in dir_notes {
            println!("{note}");
        }
        println!("✓ {label}");
    }
    Ok(())
}

fn handle_no_args(
    vault_dir: &Path,
    store: &VaultStore,
    json_mode: bool,
    plain: bool,
) -> Result<(), ProtocolError> {
    if let Some(stdin_bytes) = read_piped_stdin()? {
        let mut used = BTreeSet::new();
        let nid = safe_node_id_from_label("stdin", &mut used);
        let mt = if std::str::from_utf8(&stdin_bytes).is_ok() {
            "text/plain".to_string()
        } else {
            "application/octet-stream".to_string()
        };
        let node = make_bytes_node(nid, &stdin_bytes, mt);
        return create_and_print_capture(vault_dir, store, None, vec![node], &[], json_mode);
    }

    if !json_mode && !plain && io::stdin().is_terminal() && io::stdout().is_terminal() {
        return tui::run(vault_dir, store);
    }

    let caps = store.list_capsules(false)?;
    let active_id = get_active_context(vault_dir, store);
    if json_mode {
        let items: Vec<Value> = caps
            .iter()
            .map(|c| {
                json!({
                    "id": c.id,
                    "alias": c.alias,
                    "uri": canonical_uri_for(c),
                    "active": active_id.as_deref() == Some(c.id.as_str()),
                })
            })
            .collect();
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({ "contexts": items })).unwrap_or_default()
        );
    } else if caps.is_empty() {
        println!("No contexts yet. Run `ctx \"your note\"` or `ctx file.log` to save one.");
    } else {
        for c in caps {
            let mark = if active_id.as_deref() == Some(c.id.as_str()) {
                if plain {
                    "*"
                } else {
                    "●"
                }
            } else {
                " "
            };
            let title = store
                .inspect_capsule(&c.id, None, ReadActivity::Background)
                .map_or_else(
                    |_| "Untitled".to_string(),
                    |m| capsule_title_snippet(store, &m),
                );
            let age = format_relative_time(&c.last_user_activity_at);
            println!("{mark} {:<24} {:<30} {age}", display_alias(&c), title);
        }
    }
    Ok(())
}

fn handle_smart_args(
    vault_dir: &Path,
    store: &VaultStore,
    args: &[String],
    json_mode: bool,
) -> Result<(), ProtocolError> {
    if args.is_empty() {
        return handle_no_args(vault_dir, store, json_mode, false);
    }
    if args[0].starts_with('-') && !Path::new(&args[0]).exists() {
        return Err(ProtocolError::new(
            ErrorCode::InvalidRequest,
            format!(
                "unknown option '{}'. Run `ctx --help` for usage, or `ctx text -- \"{}\"` to save literal text",
                args[0], args[0]
            ),
        ));
    }

    // Single positional arg: check Recall (Rule 3) before Capture.
    if args.len() == 1 {
        match classify_smart_arg(store, &args[0], true)? {
            SmartArg::ExistingContext {
                capsule_id,
                revision_id,
            } => {
                let summary = store.get_capsule_summary(&capsule_id)?;
                let manifest =
                    store.inspect_capsule(&capsule_id, Some(&revision_id), ReadActivity::User)?;
                if json_mode {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "summary": summary,
                            "uri": canonical_uri_for(&summary),
                            "manifest": manifest,
                        }))
                        .unwrap_or_default()
                    );
                } else {
                    print!("{}", render_quick_view(store, &summary, &manifest));
                }
                return Ok(());
            }
            SmartArg::File(_) | SmartArg::Dir(_) | SmartArg::Url(_) | SmartArg::Text(_) => {}
        }
    }

    let mut used = BTreeSet::new();
    let mut dir_notes = Vec::new();
    let nodes = build_nodes_from_smart_args(store, args, &mut used, &mut dir_notes)?;

    create_and_print_capture(vault_dir, store, None, nodes, &dir_notes, json_mode)
}

#[allow(clippy::too_many_arguments)]
fn handle_add(
    vault_dir: &Path,
    store: &VaultStore,
    args: &[String],
    stdin: bool,
    file: Option<PathBuf>,
    media_type: Option<String>,
    node_id: Option<String>,
    schema_uri: Option<String>,
    relation: Option<String>,
    target_node: Option<String>,
    extensions: &[String],
    json_mode: bool,
) -> Result<(), ProtocolError> {
    let explicit_flag_mode = stdin
        || file.is_some()
        || media_type.is_some()
        || node_id.is_some()
        || schema_uri.is_some()
        || relation.is_some()
        || target_node.is_some()
        || !extensions.is_empty();

    if explicit_flag_mode {
        if args.len() > 1 {
            return Err(ProtocolError::new(
                ErrorCode::InvalidRequest,
                "extra items with --file or --stdin would be ignored. Use positional items instead",
            ));
        }
        let (capsule_id, _) = if let Some(first) = args.first() {
            resolve_live_target(store, first)?
        } else {
            resolve_target_or_active(vault_dir, store, None)?
        };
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
        let ext_map = parse_extensions(extensions)?;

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
        return Ok(());
    }

    // Resolve an explicit destination before falling back to project state.
    let piped = read_piped_stdin()?;
    let (capsule_id, item_args): (String, &[String]) = match args.split_first() {
        Some((first, rest)) if is_context_reference(first) => {
            (resolve_live_target(store, first)?.0, rest)
        }
        _ => (resolve_target_or_active(vault_dir, store, None)?.0, args),
    };

    let summary = store.get_capsule_summary(&capsule_id)?;
    let existing = store.inspect_capsule(&capsule_id, None, ReadActivity::Background)?;
    let mut used: BTreeSet<String> = existing.nodes.into_iter().map(|n| n.id).collect();
    let mut dir_notes = Vec::new();
    let mut nodes = build_nodes_from_smart_args(store, item_args, &mut used, &mut dir_notes)?;

    if let Some(stdin_bytes) = piped {
        let nid = safe_node_id_from_label("stdin", &mut used);
        let mt = if std::str::from_utf8(&stdin_bytes).is_ok() {
            "text/plain".to_string()
        } else {
            "application/octet-stream".to_string()
        };
        nodes.push(make_bytes_node(nid, &stdin_bytes, mt));
    }

    if nodes.is_empty() {
        return Err(ProtocolError::new(
            ErrorCode::InvalidRequest,
            "nothing to add. Pass text, a file path, or pipe stdin into `ctx add`",
        ));
    }

    let added_ids: Vec<String> = nodes.iter().map(|n| n.id.clone()).collect();
    let ops: Vec<CommitOperation> = nodes
        .into_iter()
        .map(|node| CommitOperation::UpsertNode { node })
        .collect();
    let idem = format!("cli-add-{}", Uuid::now_v7().simple());
    let committed = store.commit_revision(
        "local:cli",
        &capsule_id,
        &summary.head_revision,
        &idem,
        &ops,
    )?;

    let label = display_alias(&summary);
    if json_mode {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "capsuleId": capsule_id,
                "alias": summary.alias,
                "revision": committed.revision,
                "addedNodes": added_ids,
            }))
            .unwrap_or_default()
        );
    } else {
        for note in dir_notes {
            println!("{note}");
        }
        let n = added_ids.len();
        let noun = if n == 1 { "item" } else { "items" };
        println!("✓ Added {n} {noun} to {label}");
    }
    Ok(())
}

fn handle_undo(
    vault_dir: &Path,
    store: &VaultStore,
    target: Option<&str>,
    json_mode: bool,
) -> Result<(), ProtocolError> {
    let (capsule_id, head_rev) = match target {
        Some(t) => resolve_live_target(store, t)?,
        None => resolve_target_or_active(vault_dir, store, None)?,
    };
    let summary = store.get_capsule_summary(&capsule_id)?;
    let (parent_rev, committed) = undo_revision(store, &capsule_id, &head_rev)?;
    let label = display_alias(&summary);

    if json_mode {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "capsuleId": capsule_id,
                "alias": summary.alias,
                "revertedFrom": head_rev,
                "restoredFrom": parent_rev,
                "revision": committed.revision,
            }))
            .unwrap_or_default()
        );
    } else {
        println!("✓ Undid last change on {label}");
    }
    Ok(())
}

fn undo_revision(
    store: &VaultStore,
    capsule_id: &str,
    head_rev: &str,
) -> Result<(String, ctx_protocol::manifest::Manifest), ProtocolError> {
    let current = store.inspect_capsule(capsule_id, Some(head_rev), ReadActivity::User)?;
    let parent_rev = current.parents.first().ok_or_else(|| {
        ProtocolError::new(
            ErrorCode::InvalidRequest,
            format!("nothing to undo on '{capsule_id}'"),
        )
    })?;
    let parent = store.inspect_capsule(capsule_id, Some(parent_rev), ReadActivity::User)?;

    let parent_node_ids: BTreeSet<&str> = parent.nodes.iter().map(|n| n.id.as_str()).collect();
    let current_objs: BTreeSet<(&str, &str, u64)> = current
        .nodes
        .iter()
        .filter_map(|n| match &n.payload {
            PayloadDescriptor::ObjectRef {
                object_id,
                digest,
                size,
            } => Some((object_id.as_str(), digest.as_str(), *size)),
            _ => None,
        })
        .collect();

    let mut ops = Vec::new();
    for edge in &current.edges {
        ops.push(CommitOperation::RemoveEdge {
            edge_id: edge.id.clone(),
        });
    }
    for node in &current.nodes {
        if !parent_node_ids.contains(node.id.as_str()) {
            ops.push(CommitOperation::RemoveNode {
                node_id: node.id.clone(),
            });
        }
    }
    for pnode in &parent.nodes {
        let mut restored = pnode.clone();
        if let PayloadDescriptor::ObjectRef {
            object_id,
            digest,
            size,
        } = &pnode.payload
        {
            if !current_objs.contains(&(object_id.as_str(), digest.as_str(), *size)) {
                let bytes = store.read_payload(capsule_id, parent_rev, &pnode.id)?;
                restored.payload = PayloadDescriptor::Inline {
                    base64: STANDARD.encode(&bytes),
                };
            }
        }
        ops.push(CommitOperation::UpsertNode { node: restored });
    }
    for pedge in &parent.edges {
        ops.push(CommitOperation::UpsertEdge {
            edge: pedge.clone(),
        });
    }

    let idem = format!("cli-undo-{}", Uuid::now_v7().simple());
    let committed = store.commit_revision("local:cli", capsule_id, head_rev, &idem, &ops)?;
    Ok((parent_rev.clone(), committed))
}

fn handle_find(
    store: &VaultStore,
    query_words: &[String],
    json_mode: bool,
) -> Result<(), ProtocolError> {
    let query = query_words.join(" ");
    let q_lower = query.to_ascii_lowercase();

    let mut matched_ids = BTreeSet::new();
    for (cap_id, _) in store.search_fts(&query)? {
        matched_ids.insert(cap_id);
    }

    let all_caps = store.list_capsules(false)?;
    let mut results = Vec::new();
    for cap in all_caps {
        let alias_hit = cap
            .alias
            .as_deref()
            .is_some_and(|a| a.to_ascii_lowercase().contains(&q_lower));
        let mut node_hit = false;
        let snippet = match store.inspect_capsule(&cap.id, None, ReadActivity::Background) {
            Ok(m) => {
                node_hit = m
                    .nodes
                    .iter()
                    .any(|n| n.id.to_ascii_lowercase().contains(&q_lower));
                capsule_title_snippet(store, &m)
            }
            Err(_) => "Untitled".to_string(),
        };
        if matched_ids.contains(&cap.id) || alias_hit || node_hit {
            results.push((cap, snippet));
        }
    }

    if json_mode {
        let items: Vec<Value> = results
            .iter()
            .map(|(c, snippet)| {
                json!({
                    "id": c.id,
                    "alias": c.alias,
                    "uri": canonical_uri_for(c),
                    "snippet": snippet,
                    "lastActivity": c.last_user_activity_at,
                })
            })
            .collect();
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({ "query": query, "results": items }))
                .unwrap_or_default()
        );
    } else if results.is_empty() {
        println!("No contexts matched '{query}'.");
    } else {
        for (c, snippet) in results {
            let age = format_relative_time(&c.last_user_activity_at);
            println!("  {:<24} {:<34} {age}", display_alias(&c), snippet);
        }
    }
    Ok(())
}

fn parse_scope(raw: &str) -> Result<IntegrationScope, ProtocolError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "user" => Ok(IntegrationScope::User),
        "project" => Ok(IntegrationScope::Project),
        other => Err(ProtocolError::new(
            ErrorCode::InvalidRequest,
            format!("invalid scope '{other}'; expected 'user' or 'project'"),
        )),
    }
}

fn run(cli: Cli) -> Result<(), ProtocolError> {
    let json_mode = cli.json;
    let plain_mode = cli.plain
        || std::env::var("NO_COLOR").is_ok_and(|v| !v.is_empty())
        || std::env::var("CLICOLOR").as_deref() == Ok("0")
        || !io::stdout().is_terminal();

    // Commands that NEVER unlock or initialize a vault.
    match &cli.command {
        Some(Commands::Completions { shell }) => {
            print!("{}", generate_completion_script(*shell));
            return Ok(());
        }
        Some(Commands::Update { manifest_url }) => {
            let guide = build_update_guidance(manifest_url.as_deref());
            if json_mode {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&guide).unwrap_or_default()
                );
            } else {
                println!(
                    "ctx v{} (channel: {})",
                    guide.current_version, guide.channel
                );
                println!("{}", guide.note);
                println!("\nUpgrade command:\n  {}", guide.command);
            }
            return Ok(());
        }
        Some(Commands::Doctor {
            online,
            fix,
            yes,
            report,
        }) => {
            let diag = run_doctor_checks(cli.vault.as_deref(), cli.passphrase.as_deref(), *online);
            if *report {
                print!("{}", redact_support_report(&diag));
                return Ok(());
            }
            if *fix {
                let planned = plan_safe_repairs();
                if planned.is_empty() {
                    if json_mode {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&json!({
                                "repairsNeeded": 0,
                                "applied": [],
                            }))
                            .unwrap_or_default()
                        );
                    } else {
                        println!("No safe metadata repairs needed.");
                    }
                    return Ok(());
                }
                if !*yes {
                    if json_mode {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&json!({
                                "preview": true,
                                "planned": planned,
                            }))
                            .unwrap_or_default()
                        );
                    } else {
                        println!(
                            "Planned safe metadata repairs (re-run with --fix --yes to apply):"
                        );
                        for act in &planned {
                            println!("  - {} ({})", act.description, act.target_path.display());
                        }
                    }
                    return Ok(());
                }
                let applied = apply_safe_repairs(&planned)?;
                if json_mode {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "applied": applied,
                        }))
                        .unwrap_or_default()
                    );
                } else {
                    for line in applied {
                        println!("{} {line}", if plain_mode { "[ok]" } else { "✓" });
                    }
                }
                return Ok(());
            }
            if json_mode {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&diag).unwrap_or_default()
                );
            } else {
                println!(
                    "ctx doctor  v{} ({}/{}, channel: {})",
                    diag.version, diag.os, diag.arch, diag.channel
                );
                for c in &diag.checks {
                    let badge = match (c.status, plain_mode) {
                        (CheckStatus::Healthy, true) => "[ok]  ",
                        (CheckStatus::Healthy, false) => "✓     ",
                        (CheckStatus::Optional, _) => "[opt] ",
                        (CheckStatus::Degraded, _) => "[warn]",
                        (CheckStatus::Blocking, _) => "[FAIL]",
                    };
                    println!("  {badge} {}: {}", c.id, c.summary);
                    if !c.detail.is_empty() {
                        println!("          {}", c.detail);
                    }
                    if let Some(next) = &c.next_action {
                        println!("          -> {next}");
                    }
                }
            }
            if diag.has_blocking {
                return Err(ProtocolError::new(
                    ErrorCode::StorageUnavailable,
                    "blocking installation issues detected (see `ctx doctor` output above)",
                ));
            }
            return Ok(());
        }
        _ => {}
    }

    let vault_dir = resolve_vault_dir(cli.vault.as_deref())?;

    // Commands that use vault_dir path without opening/initializing the SQLite vault.
    match cli.command {
        Some(Commands::Config { action }) => {
            return run_config(&vault_dir, action, json_mode);
        }
        Some(Commands::Connect {
            client,
            scope,
            apply,
            extension_id,
            config_path,
        }) => {
            let parsed_scope = parse_scope(&scope)?;
            if let Some(name) = client {
                let out = connect_client(
                    &name,
                    parsed_scope,
                    &vault_dir,
                    apply,
                    extension_id.as_deref(),
                    config_path.as_deref(),
                )?;
                if json_mode {
                    println!("{}", serde_json::to_string_pretty(&out).unwrap_or_default());
                } else {
                    println!("Client: {} (status: {})", out.client, out.status);
                    if let Some(p) = &out.config_path {
                        println!("Config: {}", p.display());
                    }
                    if let Some(b) = &out.backup_path {
                        println!("Backup: {}", b.display());
                    }
                    if !out.preview_snippet.is_empty() && !out.applied {
                        println!("\nPreview:\n{}", out.preview_snippet);
                    }
                    println!("{}", out.note);
                }
            } else {
                let items = list_integrations(parsed_scope);
                if json_mode {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&items).unwrap_or_default()
                    );
                } else {
                    println!("Available integrations (run `ctx connect <client>` to preview, `--apply` to write):");
                    for item in &items {
                        println!(
                            "  {:<15} {:<12} {}",
                            item.id,
                            format!("{:?}", item.state).to_lowercase(),
                            item.detail
                        );
                    }
                }
            }
            return Ok(());
        }
        Some(Commands::Disconnect {
            client,
            scope,
            apply,
            config_path,
        }) => {
            let parsed_scope = parse_scope(&scope)?;
            let out = disconnect_client(&client, parsed_scope, apply, config_path.as_deref())?;
            if json_mode {
                println!("{}", serde_json::to_string_pretty(&out).unwrap_or_default());
            } else {
                println!("Client: {} (status: {})", out.client, out.status);
                if let Some(b) = &out.backup_path {
                    println!("Backup: {}", b.display());
                }
                println!("{}", out.note);
            }
            return Ok(());
        }
        Some(Commands::MigrateVault {
            from,
            legacy_passphrase,
            apply,
        }) => {
            let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
            let legacy_path =
                from.unwrap_or_else(|| cwd.join(".ctx-vault").join("ctx").join("vault"));
            if !apply {
                let detected = detect_legacy_cwd_vault(&cwd, &vault_dir)?;
                if json_mode {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "preview": true,
                            "legacyPath": legacy_path,
                            "targetPath": vault_dir,
                            "detectedInCwd": detected,
                        }))
                        .unwrap_or_default()
                    );
                } else if let Some(d) = detected {
                    println!("Legacy vault detected:");
                    println!(
                        "  From:   {} ({} files, {} bytes)",
                        d.legacy_path.display(),
                        d.file_count,
                        d.total_bytes
                    );
                    println!("  To:     {}", d.target_path.display());
                    if d.target_already_exists {
                        println!("  Status: Destination already exists (ctx will NOT silently merge two vaults).");
                    } else {
                        println!("  Action: Re-run `ctx migrate-vault --apply` to verify, rotate keys, and migrate atomically.");
                    }
                } else {
                    println!(
                        "No legacy working-directory vault found at '{}'.",
                        legacy_path.display()
                    );
                }
                return Ok(());
            }
            let opts = vault_options(Some(vault_dir.clone()), cli.passphrase.as_deref());
            let new_prot = resolve_key_protector(&vault_dir, &opts)?;
            let outcome = migrate_legacy_vault(
                &legacy_path,
                &vault_dir,
                legacy_passphrase.as_deref(),
                new_prot.as_ref(),
            )?;
            if json_mode {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&outcome).unwrap_or_default()
                );
            } else {
                println!(
                    "✓ Migrated {} capsule(s) and {} object(s)",
                    outcome.verified_capsules, outcome.verified_objects
                );
                println!("  New vault:      {}", outcome.migrated_to.display());
                println!(
                    "  Legacy archive: {}",
                    outcome.legacy_archive_path.display()
                );
                println!("  Warning: {}", outcome.warning);
            }
            return Ok(());
        }
        Some(Commands::Verify { ref bundle }) => {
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
        Some(Commands::Restore {
            ref backup,
            ref recovery_passphrase,
        }) => {
            let opts = vault_options(Some(vault_dir.clone()), cli.passphrase.as_deref());
            let protector = resolve_key_protector(&vault_dir, &opts)?;
            let fast = std::env::var("CTX_TEST_FAST_KDF").as_deref() == Ok("1");
            let restored = VaultStore::restore_encrypted_backup(
                backup,
                &vault_dir,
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
                        "vaultDir": vault_dir,
                        "health": health,
                    }))
                    .unwrap_or_default()
                );
            } else {
                println!(
                    "Restored backup into {} (capsules={}, revisions={}, objects={})",
                    vault_dir.display(),
                    health.capsules_checked,
                    health.revisions_checked,
                    health.objects_checked
                );
            }
            return Ok(());
        }
        _ => {}
    }

    let store = open_vault(&vault_dir, cli.passphrase.as_deref())?;

    let Some(command) = cli.command else {
        return handle_no_args(&vault_dir, &store, json_mode, cli.plain);
    };

    match command {
        Commands::Smart(args) => handle_smart_args(&vault_dir, &store, &args, json_mode)?,

        Commands::Add {
            args,
            stdin,
            file,
            media_type,
            node_id,
            schema_uri,
            relation,
            target_node,
            extensions,
        } => handle_add(
            &vault_dir,
            &store,
            &args,
            stdin,
            file,
            media_type,
            node_id,
            schema_uri,
            relation,
            target_node,
            &extensions,
            json_mode,
        )?,

        Commands::Use { target } => {
            let (capsule_id, _) = resolve_live_target(&store, &target)?;
            let summary = store.get_capsule_summary(&capsule_id)?;
            set_active_context(&vault_dir, &capsule_id)?;
            let label = display_alias(&summary);
            if json_mode {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "capsuleId": capsule_id,
                        "alias": summary.alias,
                        "uri": canonical_uri_for(&summary),
                        "active": true,
                    }))
                    .unwrap_or_default()
                );
            } else {
                println!("✓ Active context: {label}");
            }
        }

        Commands::Copy { target, raw } => {
            let (capsule_id, rev_id) =
                resolve_target_or_active(&vault_dir, &store, target.as_deref())?;
            let summary = store.get_capsule_summary(&capsule_id)?;
            let (text, redactions) = render_copy_content(&store, &capsule_id, &rev_id, raw)?;
            write_to_clipboard(&text)?;
            let label = display_alias(&summary);
            if json_mode {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "capsuleId": capsule_id,
                        "alias": summary.alias,
                        "copied": true,
                        "bytes": text.len(),
                        "redactions": redactions,
                        "raw": raw,
                    }))
                    .unwrap_or_default()
                );
            } else if redactions > 0 {
                let noun = if redactions == 1 { "secret" } else { "secrets" };
                println!("✓ Copied {label} ({redactions} {noun} redacted)");
            } else if raw {
                println!("✓ Copied {label} (raw)");
            } else {
                println!("✓ Copied {label}");
            }
        }

        Commands::Link { target } => {
            let (capsule_id, _) = resolve_target_or_active(&vault_dir, &store, target.as_deref())?;
            let summary = store.get_capsule_summary(&capsule_id)?;
            let uri = match target
                .as_deref()
                .and_then(|t| ctx_protocol::uri::CtxUri::parse_with_fallback(t.trim()).ok())
            {
                Some(parsed) => parsed.to_canonical_string(),
                None => canonical_uri_for(&summary),
            };
            write_to_clipboard(&uri)?;
            if json_mode {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "capsuleId": capsule_id,
                        "uri": uri,
                        "copied": true,
                    }))
                    .unwrap_or_default()
                );
            } else {
                println!("✓ Copied {uri}");
            }
        }

        Commands::Share {
            target,
            ttl,
            internet,
            link,
            live,
            max_downloads,
            revoke_link,
            revoke_token,
            qr,
            folder,
            relay,
            relay_only,
            preview,
        } => {
            let (capsule_id, revision, display) = if revoke_link.is_some() {
                (String::new(), String::new(), String::new())
            } else {
                let (cid, rev) = resolve_target_or_active(&vault_dir, &store, target.as_deref())?;
                let summary = store.get_capsule_summary(&cid)?;
                let disp = display_alias(&summary).to_string();
                (cid, rev, disp)
            };
            run_share(
                &vault_dir,
                &store,
                &ShareArgs {
                    target,
                    capsule_id,
                    revision,
                    display_alias: display,
                    ttl,
                    internet,
                    link,
                    live,
                    max_downloads,
                    revoke_link,
                    revoke_token,
                    qr,
                    folder,
                    relay,
                    relay_only,
                    preview,
                    json_mode,
                    plain: plain_mode,
                },
            )?;
        }

        Commands::Receive {
            code,
            code_stdin,
            internet,
            folder,
            relay,
            relay_only,
            accept,
            no_activate,
        } => {
            run_receive(
                &vault_dir,
                &store,
                &ReceiveArgs {
                    code,
                    code_stdin,
                    internet,
                    folder,
                    relay,
                    relay_only,
                    accept,
                    no_activate,
                    json_mode,
                },
            )?;
        }

        Commands::Find { query } => handle_find(&store, &query, json_mode)?,

        Commands::Undo { target } => {
            handle_undo(&vault_dir, &store, target.as_deref(), json_mode)?;
        }

        Commands::Rm { target, permanent } => {
            let (capsule_id, _) = resolve_live_target(&store, &target)?;
            let summary = store.get_capsule_summary(&capsule_id)?;
            let label = display_alias(&summary).to_string();
            if permanent {
                store.delete_capsule(&capsule_id)?;
                clear_active_if_matches(&vault_dir, &capsule_id);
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
                    println!("✓ Permanently deleted {label}");
                }
            } else {
                store.set_archived(&capsule_id, true)?;
                clear_active_if_matches(&vault_dir, &capsule_id);
                if json_mode {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "capsuleId": capsule_id,
                            "trashed": true,
                        }))
                        .unwrap_or_default()
                    );
                } else {
                    println!(
                        "✓ Moved {label} to trash (restore with `ctx archive --unarchive {label}`)"
                    );
                }
            }
        }

        Commands::Text { content, alias } => {
            let text = content.join(" ");
            let mut used = BTreeSet::new();
            let nid = safe_node_id_from_label("note", &mut used);
            let node = make_text_node(nid, &text, "text/plain");
            create_and_print_capture(
                &vault_dir,
                &store,
                alias.as_deref(),
                vec![node],
                &[],
                json_mode,
            )?;
        }

        Commands::File { paths, alias } => {
            let mut used = BTreeSet::new();
            let mut dir_notes = Vec::new();
            let mut nodes = Vec::new();
            for path in paths {
                if !path.exists() {
                    return Err(ProtocolError::new(
                        ErrorCode::NotFound,
                        format!("file '{}' not found", path.display()),
                    ));
                }
                if path.is_dir() {
                    let res = collect_directory_nodes(&path, &mut used, detect_media_type)?;
                    let count = res.nodes.len();
                    let noun = if count == 1 { "file" } else { "files" };
                    dir_notes.push(format!(
                        "Captured {count} {noun} ({}) from {}",
                        format_bytes(res.total_bytes),
                        path.display()
                    ));
                    nodes.extend(res.nodes);
                } else {
                    let bytes = fs::read(&path).map_err(|e| {
                        ProtocolError::new(
                            ErrorCode::NotFound,
                            format!("failed reading file '{}': {e}", path.display()),
                        )
                    })?;
                    let label = path.file_name().and_then(|s| s.to_str()).unwrap_or("file");
                    let nid = safe_node_id_from_label(label, &mut used);
                    let mt = detect_media_type(Some(&path));
                    nodes.push(make_bytes_node(nid, &bytes, mt));
                }
            }
            create_and_print_capture(
                &vault_dir,
                &store,
                alias.as_deref(),
                nodes,
                &dir_notes,
                json_mode,
            )?;
        }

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
            let _ = set_active_context(&vault_dir, &summary.id);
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
            let (capsule_id, _) = resolve_live_target(&store, &target)?;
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
            let (capsule_id, _) = resolve_live_target(&store, &target)?;
            store.set_archived(&capsule_id, !unarchive)?;
            if !unarchive {
                clear_active_if_matches(&vault_dir, &capsule_id);
            }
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
            let summary = store.get_capsule_summary(&capsule_id)?;
            let out_path = out
                .unwrap_or_else(|| PathBuf::from(format!("{}.ctxpack", display_alias(&summary))));
            let opts = ExportOptions {
                revision: Some(rev_id),
                exclude_nodes: exclude_nodes.into_iter().collect::<BTreeSet<_>>(),
            };
            let report = export_ctxpack(&store, &capsule_id, &out_path, &opts)?;
            if json_mode {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report).unwrap_or_default()
                );
            } else {
                println!(
                    "Exported {} ({} nodes, {} edges, {} bundled objects, graphId=sha256:{})",
                    out_path.display(),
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
                let (target_capsule_id, _) = resolve_live_target(&store, &merge_target)?;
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
            let _ = set_active_context(&vault_dir, &report.capsule.id);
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
            let (capsule_id, _) = resolve_live_target(&store, &target)?;
            store.delete_capsule(&capsule_id)?;
            clear_active_if_matches(&vault_dir, &capsule_id);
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

        Commands::Paste { alias } => {
            let mut used = BTreeSet::new();
            let node = match read_clipboard_capture()? {
                ClipboardCapture::Text(text) => {
                    let nid = safe_node_id_from_label("clipboard", &mut used);
                    make_text_node(nid, &text, "text/plain")
                }
                ClipboardCapture::ImagePng(png_bytes) => {
                    let nid = safe_node_id_from_label("clipboard.png", &mut used);
                    make_bytes_node(nid, &png_bytes, "image/png".to_string())
                }
            };
            create_and_print_capture(
                &vault_dir,
                &store,
                alias.as_deref(),
                vec![node],
                &[],
                json_mode,
            )?;
        }

        Commands::Diff { target, from, to } => {
            let (capsule_id, head_rev) =
                resolve_target_or_active(&vault_dir, &store, target.as_deref())?;
            let to_rev = to.unwrap_or(head_rev);
            let to_manifest =
                store.inspect_capsule(&capsule_id, Some(&to_rev), ReadActivity::User)?;
            let from_rev = if let Some(f) = from {
                f
            } else {
                to_manifest.parents.first().cloned().ok_or_else(|| {
                    ProtocolError::new(
                        ErrorCode::NotFound,
                        "context has only one revision; nothing earlier to diff against",
                    )
                })?
            };
            let from_manifest =
                store.inspect_capsule(&capsule_id, Some(&from_rev), ReadActivity::User)?;
            let report = diff_revisions(&store, &capsule_id, &from_manifest, &to_manifest);
            if json_mode {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report).unwrap_or_default()
                );
            } else {
                println!(
                    "Diff {} ({} -> {})",
                    report.capsule_id, report.from_revision, report.to_revision
                );
                for n in &report.added_nodes {
                    println!("  + {n}");
                }
                for n in &report.modified_nodes {
                    println!("  ~ {n}");
                }
                for n in &report.removed_nodes {
                    println!("  - {n}");
                }
                println!("  ({} unchanged)", report.unchanged_nodes);
            }
        }

        Commands::Config { .. }
        | Commands::Doctor { .. }
        | Commands::Connect { .. }
        | Commands::Disconnect { .. }
        | Commands::Update { .. }
        | Commands::Completions { .. }
        | Commands::MigrateVault { .. }
        | Commands::Verify { .. }
        | Commands::Restore { .. } => {
            unreachable!()
        }
    }

    Ok(())
}
