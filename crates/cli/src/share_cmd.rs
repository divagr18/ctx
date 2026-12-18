//! CLI routing, hidden code prompt, NDJSON streaming, progress rendering, and config commands
//! for `ctx share`, `ctx receive`, and `ctx config` (Phases 5 & 6.5).

use std::io::{self, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use clap::Subcommand;
use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use crossterm::terminal::{disable_raw_mode, enable_raw_mode};
use ctx_protocol::error::{ErrorCode, ProtocolError};
use ctx_store::vault::VaultStore;
use ctx_transfer::async_pickup::{
    download_pickup_link, revoke_pickup_link, upload_pickup_link, PickupCapability,
    PickupUploadOptions,
};
use ctx_transfer::codes::{count_dot_words, ShareCode};
use ctx_transfer::config::{
    validate_relay_url, DefaultShareMode, ShareConfig, PUBLIC_DEFAULT_RELAY_URL,
};
use ctx_transfer::folder::{create_folder_share, default_folder_share_dir, receive_folder_share};
use ctx_transfer::handoff::{QrInvitation, QrMode};
use ctx_transfer::live_collab::{LiveCollabOwner, PeerDeviceIdentity};
use ctx_transfer::session::{
    freeze_and_stage_snapshot, receive_snapshot, send_snapshot, ReceiveOptions, ReceiveOutcome,
    SendOptions, SendOutcome, SessionFaults, TransferEvent,
};
use ctx_transfer::transport::check_endpoint_connectivity;
use serde_json::json;
use tokio::sync::watch;

use crate::ux::{format_bytes, get_active_context, set_active_context};

/// Subcommands under `ctx config`.
#[derive(Debug, Subcommand)]
pub enum ConfigCommand {
    /// Display current local sharing configuration.
    Show,
    /// Set a sharing configuration option (`default-mode`, `rendezvous-url`, `relay-only`, `max-bundle-mb`, `disable-internet`).
    Set {
        /// Configuration key.
        key: String,
        /// Configuration value (`none` clears `rendezvous-url`).
        value: String,
    },
    /// Verify connectivity to the configured internet share relay without sending any capsule.
    Check {
        /// Optional explicit relay URL override (`ws://...` or `wss://...`).
        #[arg(long)]
        relay: Option<String>,
    },
    /// Opt in to the hosted public share relay (<wss://share.divagr.com>) for internet sharing.
    UsePublicRelay {
        /// Keep default `ctx share` offline (folder mode) instead of switching default-mode to internet.
        #[arg(long)]
        keep_folder_default: bool,
    },
}

/// Parameters for `ctx share`.
#[derive(Debug)]
#[allow(clippy::struct_excessive_bools)]
pub struct ShareArgs {
    pub target: Option<String>,
    pub capsule_id: String,
    pub revision: String,
    pub display_alias: String,
    pub ttl: i64,
    pub internet: bool,
    pub link: bool,
    pub live: bool,
    pub max_downloads: u32,
    pub revoke_link: Option<String>,
    pub revoke_token: Option<String>,
    pub qr: bool,
    pub folder: Option<PathBuf>,
    pub relay: Option<String>,
    pub relay_only: bool,
    pub preview: bool,
    pub json_mode: bool,
    pub plain: bool,
}

/// Parameters for `ctx receive`.
#[derive(Debug)]
#[allow(clippy::struct_excessive_bools)]
pub struct ReceiveArgs {
    pub code: Option<String>,
    pub code_stdin: bool,
    pub internet: bool,
    pub folder: Option<PathBuf>,
    pub relay: Option<String>,
    pub relay_only: bool,
    pub accept: bool,
    pub no_activate: bool,
    pub json_mode: bool,
}

fn validate_share_target_syntax(target: Option<&str>) -> Result<(), ProtocolError> {
    if target.is_some_and(|t| {
        t.contains('#')
            || t.split_once('?')
                .is_some_and(|(_, q)| !q.starts_with("rev=") || q.contains('&'))
    }) {
        return Err(ProtocolError::new(
            ErrorCode::InvalidRequest,
            "share sends a full snapshot. Use an alias or a revision without filters",
        ));
    }
    Ok(())
}

/// Handles `ctx share` across preview, trusted-folder, and live internet modes.
pub fn run_share(
    vault_dir: &Path,
    store: &VaultStore,
    args: &ShareArgs,
) -> Result<(), ProtocolError> {
    validate_share_target_syntax(args.target.as_deref())?;

    // Reject conflicting explicit transport flags locally before any I/O.
    if args.folder.is_some()
        && (args.internet || args.link || args.live || args.relay.is_some() || args.relay_only)
    {
        return Err(ProtocolError::new(
            ErrorCode::InvalidRequest,
            "cannot combine --folder/--relay-dir with --internet, --link, --live, --relay, or --relay-only",
        ));
    }
    if u8::from(args.link) + u8::from(args.live) + u8::from(args.internet) > 1 {
        return Err(ProtocolError::new(
            ErrorCode::InvalidRequest,
            "choose one share mode: --internet (live 4-word), --link (offline pickup), or --live (collaboration room)",
        ));
    }

    let cfg = ShareConfig::load(vault_dir)?;

    // Explicit pickup link revocation (`ctx share --revoke-link <id> --revoke-token <tok>`).
    if let Some(pickup_id) = &args.revoke_link {
        let token = args.revoke_token.as_deref().ok_or_else(|| {
            ProtocolError::new(
                ErrorCode::InvalidRequest,
                "--revoke-link requires --revoke-token <token>",
            )
        })?;
        let rendezvous_url = cfg.resolve_self_hosted_url(args.relay.as_deref())?;
        let rt = build_runtime()?;
        rt.block_on(revoke_pickup_link(&rendezvous_url, pickup_id, token))?;
        if args.json_mode {
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "revoked": true,
                    "pickupId": pickup_id,
                }))
                .unwrap_or_default()
            );
        } else {
            println!("✓ Revoked pickup link {pickup_id}");
        }
        return Ok(());
    }

    // Phase 10: Asynchronous offline encrypted pickup link (`ctx share --link`).
    if args.link {
        let rendezvous_url = cfg.resolve_self_hosted_url(args.relay.as_deref())?;
        let ttl_secs = if args.ttl == 10 {
            24 * 60 * 60
        } else {
            u64::try_from(args.ttl.clamp(1, 7 * 24 * 60) * 60).unwrap_or(24 * 60 * 60)
        };
        let rt = build_runtime()?;
        let created = rt.block_on(upload_pickup_link(
            store,
            &args.capsule_id,
            &args.revision,
            PickupUploadOptions {
                rendezvous_url: rendezvous_url.clone(),
                ttl_secs,
                max_downloads: args.max_downloads.max(1),
                max_bundle_bytes: cfg.max_bundle_bytes,
                staging_root: None,
            },
        ))?;
        let qr_str = if args.qr {
            let cap = PickupCapability::parse(&created.link_uri)?;
            Some(QrInvitation::for_link("default", &rendezvous_url, &cap)?.encode())
        } else {
            None
        };
        if args.json_mode {
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "mode": "link",
                    "pickupId": created.pickup_id,
                    "linkUri": created.link_uri,
                    "revokeToken": created.revoke_token,
                    "expiresInSecs": created.expires_in_secs,
                    "maxDownloads": created.max_downloads,
                    "packedBytes": created.packed_bytes,
                    "itemCount": created.item_count,
                    "bundleSha256": created.bundle_sha256,
                    "qrPayload": qr_str,
                }))
                .unwrap_or_default()
            );
        } else {
            let noun = if created.item_count == 1 {
                "item"
            } else {
                "items"
            };
            println!("Offline pickup link ready for {}", args.display_alias);
            println!(
                "{} {noun} · {} · original content (key stays in link fragment)",
                created.item_count,
                format_bytes(created.packed_bytes)
            );
            println!("Link    {}", created.link_uri);
            if let Some(q) = &qr_str {
                println!("QR      {q}");
                let cols = crossterm::terminal::size().map_or(80, |(c, _)| c as usize);
                match crate::qr_render::render_terminal_qr(q, cols, args.plain) {
                    Ok(art) => print!("\n{art}"),
                    Err(msg) => eprintln!("QR notice: {msg}"),
                }
            }
            println!(
                "Revoke  ctx share --revoke-link {} --revoke-token {}",
                created.pickup_id, created.revoke_token
            );
            println!(
                "Limits  {} download(s) · expires in {}m",
                created.max_downloads,
                created.expires_in_secs.div_ceil(60)
            );
        }
        return Ok(());
    }

    // Phase 12: Ongoing isolated live collaboration room (`ctx share --live`).
    if args.live {
        let rendezvous_url = cfg.resolve_self_hosted_url(args.relay.as_deref())?;
        let manifest = store.inspect_capsule(
            &args.capsule_id,
            Some(&args.revision),
            ctx_store::vault::ReadActivity::User,
        )?;
        let node_ids = manifest.nodes.iter().map(|n| n.id.clone()).collect();
        let owner_dev = PeerDeviceIdentity::generate("local-owner");
        let rt = build_runtime()?;
        let room = rt.block_on(LiveCollabOwner::create_from_vault(
            store,
            &args.capsule_id,
            &node_ids,
            owner_dev,
            &rendezvous_url,
        ))?;
        if args.json_mode {
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "mode": "live",
                    "roomId": room.room_id,
                    "epoch": room.epoch,
                    "sharedNodes": room.space.shared_manifest.nodes.len(),
                    "defaultPeerAccess": "read_only",
                }))
                .unwrap_or_default()
            );
        } else {
            println!("Live collaboration workspace opened (isolated from private history)");
            println!("Room    {}", room.room_id);
            println!("Epoch   {} · default access: read-only", room.epoch);
        }
        return Ok(());
    }

    // Local preview: freeze & verify snapshot without opening sockets or writing folder files.
    if args.preview {
        let (_staging, _path, report) = freeze_and_stage_snapshot(
            store,
            &args.capsule_id,
            &args.revision,
            cfg.max_bundle_bytes,
            None,
        )?;
        if args.json_mode {
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "preview": true,
                    "capsuleId": report.capsule_id,
                    "revisionId": report.revision_id,
                    "alias": args.display_alias,
                    "itemCount": report.node_count,
                    "edgeCount": report.edge_count,
                    "objectCount": report.bundled_objects,
                    "packedBytes": report.packed_bytes,
                    "bundleSha256": report.bundle_sha256,
                    "strippedExtensions": report.stripped_extensions,
                    "externalRefCount": report.external_ref_count,
                    "originalContent": true,
                }))
                .unwrap_or_default()
            );
        } else {
            let noun = if report.node_count == 1 {
                "item"
            } else {
                "items"
            };
            println!("Preview {}", args.display_alias);
            println!(
                "{} {noun} · {} · original content (may contain secrets)",
                report.node_count,
                format_bytes(report.packed_bytes)
            );
            println!("Revision  {}", report.revision_id);
            println!("Digest    {}", report.bundle_sha256);
            if report.stripped_extensions > 0 {
                println!(
                    "Excluded  {} unreviewed extension field(s)",
                    report.stripped_extensions
                );
            }
            if report.external_ref_count > 0 {
                println!(
                    "Links     {} external reference(s) sent as URL references",
                    report.external_ref_count
                );
            }
        }
        return Ok(());
    }

    let env_share_dir_set = std::env::var("CTX_SHARE_DIR")
        .ok()
        .is_some_and(|v| !v.trim().is_empty());

    let use_internet = if args.internet || args.relay.is_some() || args.relay_only {
        true
    } else if args.folder.is_some() || env_share_dir_set {
        false
    } else {
        cfg.default_mode == DefaultShareMode::Internet
    };

    if !use_internet {
        let share_dir = args.folder.clone().unwrap_or_else(default_folder_share_dir);
        let created = create_folder_share(
            store,
            &args.capsule_id,
            &args.revision,
            &share_dir,
            args.ttl,
        )?;
        if args.json_mode {
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "capsuleId": args.capsule_id,
                    "shareCode": created.share_code,
                    "expiresInMinutes": created.expires_in_minutes,
                    "itemCount": created.item_count,
                    "envelopePath": created.envelope_path,
                }))
                .unwrap_or_default()
            );
        } else {
            println!("\n  Ready to share\n");
            println!("  {}\n", created.share_code);
            println!("  Receive with: ctx receive {}", created.share_code);
            println!("  Expires in {} minutes", created.expires_in_minutes);
            println!(
                "  Both clients need the same trusted folder: {}\n",
                share_dir.display()
            );
        }
        return Ok(());
    }

    // Live internet transfer mode.
    if !(1..=30).contains(&args.ttl) {
        return Err(ProtocolError::new(
            ErrorCode::InvalidRequest,
            "internet share TTL must be between 1 and 30 minutes",
        ));
    }
    let rendezvous_url = cfg.resolve_rendezvous_url(args.relay.as_deref())?;
    let relay_only = cfg.effective_relay_only(args.relay_only);
    let want_qr = args.qr;
    let qr_endpoint = rendezvous_url.clone();

    let rt = build_runtime()?;
    let outcome = rt.block_on(async {
        let (cancel_tx, cancel_rx) = watch::channel(false);
        tokio::spawn(async move {
            if tokio::signal::ctrl_c().await.is_ok() {
                let _ = cancel_tx.send(true);
            }
        });

        let alias_ref = args.display_alias.as_str();
        let json_mode = args.json_mode;
        let plain_mode = args.plain;
        let mut printed_sending = false;

        send_snapshot(
            store,
            &args.capsule_id,
            &args.revision,
            SendOptions {
                rendezvous_url,
                ttl_secs: u64::try_from(args.ttl * 60).unwrap_or(600),
                relay_only,
                max_bundle_bytes: cfg.max_bundle_bytes,
                staging_root: None,
                faults: SessionFaults::default(),
            },
            cancel_rx,
            |ev| {
                if json_mode {
                    emit_ndjson(&ev);
                    return;
                }
                match ev {
                    TransferEvent::Packaged {
                        item_count,
                        packed_bytes,
                        ..
                    } => {
                        let noun = if item_count == 1 { "item" } else { "items" };
                        eprintln!("Sharing {alias_ref}");
                        eprintln!(
                            "{item_count} {noun} · {} · original content (may contain secrets)",
                            format_bytes(packed_bytes)
                        );
                    }
                    TransferEvent::CodeReady {
                        code,
                        expires_in_secs,
                    } => {
                        let mins = expires_in_secs.div_ceil(60);
                        println!("Code   {code}");
                        if want_qr {
                            if let Ok(parsed) = ShareCode::parse(&code) {
                                if let Ok(qr) =
                                    QrInvitation::for_live("default", &qr_endpoint, &parsed)
                                {
                                    let encoded = qr.encode();
                                    println!("QR     {encoded}");
                                    let cols =
                                        crossterm::terminal::size().map_or(80, |(c, _)| c as usize);
                                    match crate::qr_render::render_terminal_qr(
                                        &encoded, cols, plain_mode,
                                    ) {
                                        Ok(art) => print!("\n{art}"),
                                        Err(msg) => eprintln!("QR notice: {msg}"),
                                    }
                                }
                            }
                        }
                        let _ = io::stdout().flush();
                        eprintln!("Waiting up to {mins}m · Ctrl+C cancels");
                    }
                    TransferEvent::Pairing => {
                        eprintln!("Pairing...");
                    }
                    TransferEvent::Progress { .. } => {
                        if !printed_sending {
                            eprintln!("Sending...");
                            printed_sending = true;
                        }
                    }
                    TransferEvent::WaitingForReceipt => {
                        eprintln!("Waiting for save confirmation...");
                    }
                    TransferEvent::Delivered { .. } => {
                        println!("✓ Saved by recipient");
                    }
                    TransferEvent::UncertainDelivery { reason, .. } => {
                        eprintln!("! {reason}");
                    }
                    TransferEvent::Cancelled { reason } => {
                        eprintln!("Cancelled ({reason}).");
                    }
                    TransferEvent::Paired { .. }
                    | TransferEvent::OfferReceived { .. }
                    | TransferEvent::Saved { .. } => {}
                }
            },
        )
        .await
    })?;

    match outcome {
        SendOutcome::Delivered { .. } => Ok(()),
        SendOutcome::Declined { .. } => {
            if !args.json_mode {
                eprintln!("Declined by recipient. Nothing transferred.");
            }
            Err(ProtocolError::new(
                ErrorCode::Cancelled,
                "recipient declined the offered snapshot",
            ))
        }
        SendOutcome::Cancelled => Err(ProtocolError::new(
            ErrorCode::Cancelled,
            "share cancelled by sender",
        )),
        SendOutcome::UncertainDelivery { reason, .. } => {
            Err(ProtocolError::new(ErrorCode::Timeout, reason))
        }
    }
}

/// Handles `ctx receive` across trusted-folder (3-word) and live internet (4-word) modes.
pub fn run_receive(
    vault_dir: &Path,
    store: &VaultStore,
    args: &ReceiveArgs,
) -> Result<(), ProtocolError> {
    if args.folder.is_some() && (args.internet || args.relay.is_some() || args.relay_only) {
        return Err(ProtocolError::new(
            ErrorCode::InvalidRequest,
            "cannot combine --folder/--relay-dir with --internet, --relay, or --relay-only",
        ));
    }

    let raw_input = if let Some(c) = &args.code {
        c.clone()
    } else if args.code_stdin {
        read_code_from_stdin()?
    } else if io::stdin().is_terminal() {
        prompt_hidden_code()?
    } else {
        return Err(ProtocolError::new(
            ErrorCode::InvalidRequest,
            "pass a share code or link, use --code-stdin, or run interactively to enter it privately",
        ));
    };

    // Unwrap versioned QR payload (`ctx-qr:v1|...`) with trusted endpoint enforcement.
    let (raw_code, qr_relay_override) = if raw_input.trim().starts_with("ctx-qr:v1|") {
        let parsed_qr = QrInvitation::parse(&raw_input)?;
        let cfg = ShareConfig::load(vault_dir)?;
        let trusted = cfg.rendezvous_url.as_deref() == Some(parsed_qr.endpoint.as_str())
            || args.relay.as_deref() == Some(parsed_qr.endpoint.as_str());
        if !trusted && !args.accept {
            return Err(ProtocolError::new(
                ErrorCode::PolicyBlocked,
                format!(
                    "QR code points to unfamiliar endpoint '{}'; re-run with --accept to confirm",
                    parsed_qr.endpoint
                ),
            ));
        }
        let inv = parsed_qr.expose_invitation().to_string();
        let ep = match parsed_qr.mode {
            QrMode::Live | QrMode::Link => Some(parsed_qr.endpoint),
        };
        (inv, ep)
    } else {
        (raw_input, None)
    };

    let effective_relay = args.relay.as_deref().or(qr_relay_override.as_deref());

    // Phase 10: Asynchronous offline pickup link (`ctxlink://v1/...#k=...&t=...`).
    if PickupCapability::is_pickup_link(&raw_code) {
        if args.folder.is_some() {
            return Err(ProtocolError::new(
                ErrorCode::InvalidRequest,
                "cannot combine a ctxlink:// pickup URL with --folder",
            ));
        }
        let cap = PickupCapability::parse(&raw_code)?;
        let cfg = ShareConfig::load(vault_dir)?;
        let rendezvous_url = cfg.resolve_self_hosted_url(effective_relay)?;
        let initial_active = get_active_context(vault_dir, store);
        let accept_flag = args.accept;
        let json_mode = args.json_mode;

        let rt = build_runtime()?;
        let downloaded = rt.block_on(download_pickup_link(
            store,
            &rendezvous_url,
            &cap,
            cfg.max_bundle_bytes,
            |preview| {
                if accept_flag {
                    return Ok(true);
                }
                if !io::stdin().is_terminal() || json_mode {
                    return Err(ProtocolError::new(
                        ErrorCode::InvalidRequest,
                        "pass --accept to confirm pickup download in non-interactive mode",
                    ));
                }
                let noun = if preview.header.item_count == 1 {
                    "item"
                } else {
                    "items"
                };
                eprintln!(
                    "{} {noun} · {} ({} download(s) remaining)",
                    preview.header.item_count,
                    format_bytes(preview.header.packed_bytes),
                    preview.remaining_downloads
                );
                eprint!("Download and save as a new context? [Y/n] ");
                let _ = io::stderr().flush();
                let mut answer = String::new();
                io::stdin().read_line(&mut answer).map_err(|e| {
                    ProtocolError::new(ErrorCode::InvalidRequest, format!("read consent: {e}"))
                })?;
                let t = answer.trim().to_ascii_lowercase();
                Ok(t.is_empty() || t == "y" || t == "yes")
            },
        ))?;

        let Some(done) = downloaded else {
            if !args.json_mode {
                eprintln!("Cancelled.");
            }
            return Err(ProtocolError::new(
                ErrorCode::Cancelled,
                "pickup download declined by recipient",
            ));
        };

        let label = done.capsule.alias.as_deref().unwrap_or(&done.capsule.id);
        let mut activated = false;
        if !args.no_activate
            && get_active_context(vault_dir, store) == initial_active
            && set_active_context(vault_dir, &done.capsule.id).is_ok()
        {
            activated = true;
        }
        if args.json_mode {
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "mode": "link",
                    "pickupId": done.pickup_id,
                    "transferId": done.transfer_id,
                    "capsuleId": done.capsule.id,
                    "alias": done.capsule.alias,
                    "itemCount": done.item_count,
                    "alreadyImported": done.already_imported,
                    "remainingDownloads": done.remaining_downloads,
                    "active": activated,
                }))
                .unwrap_or_default()
            );
        } else {
            println!("✓ Saved as {label}");
            if activated {
                println!("✓ Active in this project");
            }
        }
        return Ok(());
    }

    let dot_words = count_dot_words(&raw_code);
    let env_share_dir_set = std::env::var("CTX_SHARE_DIR")
        .ok()
        .is_some_and(|v| !v.trim().is_empty());

    // Strict routing without silent fallback between folder and network modes.
    let use_folder = if args.folder.is_some() {
        true
    } else if args.internet || args.relay.is_some() || args.relay_only {
        false
    } else if dot_words == 3 {
        true
    } else if dot_words == 4 {
        false
    } else {
        env_share_dir_set
    };

    if use_folder {
        if dot_words == 4 {
            return Err(ProtocolError::new(
                ErrorCode::InvalidRequest,
                "four-word codes are internet invitations and cannot be read from --folder",
            ));
        }
        let share_dir = args.folder.clone().unwrap_or_else(default_folder_share_dir);
        let recv = receive_folder_share(store, &raw_code, &share_dir)?;
        if !args.no_activate {
            let _ = set_active_context(vault_dir, &recv.capsule.id);
        }
        let label = recv.capsule.alias.as_deref().unwrap_or(&recv.capsule.id);
        let uri = match &recv.capsule.alias {
            Some(a) => format!("ctx://{a}"),
            None => format!("ctx://local/id/{}", recv.capsule.id),
        };
        if args.json_mode {
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "senderHost": recv.sender_host,
                    "itemCount": recv.item_count,
                    "capsuleId": recv.capsule.id,
                    "alias": recv.capsule.alias,
                    "uri": uri,
                }))
                .unwrap_or_default()
            );
        } else {
            let noun = if recv.item_count == 1 {
                "item"
            } else {
                "items"
            };
            println!(
                "\n  Receiving {} {noun} from {}\n",
                recv.item_count, recv.sender_host
            );
            println!("  ✓ Context saved as {label}\n");
        }
        return Ok(());
    }

    // Live internet receive mode (requires exact 4-word code).
    if dot_words == 3 {
        return Err(ProtocolError::new(
            ErrorCode::InvalidRequest,
            "three-word codes are local folder shares; remove --internet or use --folder <path>",
        ));
    }
    let parsed_code = ShareCode::parse(&raw_code)?;
    let cfg = ShareConfig::load(vault_dir)?;
    let rendezvous_url = cfg.resolve_rendezvous_url(effective_relay)?;
    let relay_only = cfg.effective_relay_only(args.relay_only);

    let initial_active = get_active_context(vault_dir, store);
    let rt = build_runtime()?;
    let outcome = rt.block_on(async {
        let (cancel_tx, cancel_rx) = watch::channel(false);
        tokio::spawn(async move {
            if tokio::signal::ctrl_c().await.is_ok() {
                let _ = cancel_tx.send(true);
            }
        });

        let accept_flag = args.accept;
        let json_mode = args.json_mode;
        let mut printed_receiving = false;

        receive_snapshot(
            store,
            &parsed_code,
            ReceiveOptions {
                rendezvous_url,
                relay_only,
                max_bundle_bytes: cfg.max_bundle_bytes,
                staging_root: None,
                faults: SessionFaults::default(),
            },
            cancel_rx,
            |offer| {
                if accept_flag {
                    return Ok(true);
                }
                if !io::stdin().is_terminal() || json_mode {
                    return Err(ProtocolError::new(
                        ErrorCode::InvalidRequest,
                        "pass --accept to confirm incoming transfer in non-interactive mode",
                    ));
                }
                let noun = if offer.item_count == 1 {
                    "item"
                } else {
                    "items"
                };
                eprintln!(
                    "{} {noun} · {}",
                    offer.item_count,
                    format_bytes(offer.packed_bytes)
                );
                eprint!("Save as a new context? [Y/n] ");
                let _ = io::stderr().flush();
                let mut answer = String::new();
                io::stdin().read_line(&mut answer).map_err(|e| {
                    ProtocolError::new(ErrorCode::InvalidRequest, format!("read consent: {e}"))
                })?;
                let trimmed = answer.trim().to_ascii_lowercase();
                Ok(trimmed.is_empty() || trimmed == "y" || trimmed == "yes")
            },
            |ev| {
                if json_mode {
                    emit_ndjson(&ev);
                    return;
                }
                match ev {
                    TransferEvent::Pairing => eprintln!("Pairing..."),
                    TransferEvent::Progress { .. } => {
                        if !printed_receiving {
                            eprintln!("Receiving...");
                            printed_receiving = true;
                        }
                    }
                    TransferEvent::Cancelled { reason } => eprintln!("Cancelled ({reason})."),
                    TransferEvent::Packaged { .. }
                    | TransferEvent::CodeReady { .. }
                    | TransferEvent::Paired { .. }
                    | TransferEvent::OfferReceived { .. }
                    | TransferEvent::WaitingForReceipt
                    | TransferEvent::Delivered { .. }
                    | TransferEvent::UncertainDelivery { .. }
                    | TransferEvent::Saved { .. } => {}
                }
            },
        )
        .await
    })?;

    match outcome {
        ReceiveOutcome::Saved {
            capsule,
            receipt_sent,
            ..
        } => {
            let label = capsule.alias.as_deref().unwrap_or(&capsule.id);
            let mut activated = false;
            if !args.no_activate
                && get_active_context(vault_dir, store) == initial_active
                && set_active_context(vault_dir, &capsule.id).is_ok()
            {
                activated = true;
            }
            if !args.json_mode {
                println!("✓ Saved as {label}");
                if activated {
                    println!("✓ Active in this project");
                } else if !args.no_activate {
                    eprintln!("Active context unchanged; switch with `ctx use {label}`");
                }
                if !receipt_sent {
                    eprintln!("Saved locally, but confirmation could not be sent to sender.");
                }
            }
            Ok(())
        }
        ReceiveOutcome::Declined => {
            if !args.json_mode {
                eprintln!("Cancelled.");
            }
            Err(ProtocolError::new(
                ErrorCode::Cancelled,
                "transfer declined by recipient",
            ))
        }
        ReceiveOutcome::Cancelled => Err(ProtocolError::new(
            ErrorCode::Cancelled,
            "transfer cancelled; incomplete transfer discarded",
        )),
    }
}

/// Handles `ctx config show / set / check`.
pub fn run_config(
    vault_dir: &Path,
    cmd: ConfigCommand,
    json_mode: bool,
) -> Result<(), ProtocolError> {
    match cmd {
        ConfigCommand::Show => {
            let cfg = ShareConfig::load(vault_dir)?;
            if json_mode {
                println!("{}", serde_json::to_string_pretty(&cfg).unwrap_or_default());
            } else {
                println!("default-mode      {:?}", cfg.default_mode);
                println!(
                    "rendezvous-url    {}",
                    cfg.rendezvous_url.as_deref().unwrap_or("(not set)")
                );
                println!("relay-only        {}", cfg.relay_only);
                println!("max-bundle-bytes  {}", cfg.max_bundle_bytes);
                println!("disable-internet  {}", cfg.internet_disabled_by_policy);
            }
            Ok(())
        }
        ConfigCommand::Set { key, value } => {
            let mut cfg = ShareConfig::load(vault_dir)?;
            match key.as_str() {
                "default-mode" => match value.as_str() {
                    "folder" => cfg.default_mode = DefaultShareMode::Folder,
                    "internet" => cfg.default_mode = DefaultShareMode::Internet,
                    other => {
                        return Err(ProtocolError::new(
                            ErrorCode::InvalidRequest,
                            format!("invalid default-mode '{other}'; expected folder or internet"),
                        ));
                    }
                },
                "rendezvous-url" => {
                    if value.eq_ignore_ascii_case("none") || value.trim().is_empty() {
                        cfg.rendezvous_url = None;
                    } else {
                        validate_relay_url(&value)?;
                        cfg.rendezvous_url = Some(value.trim().to_string());
                    }
                }
                "relay-only" => {
                    cfg.relay_only = parse_bool(&value)?;
                }
                "disable-internet" => {
                    cfg.internet_disabled_by_policy = parse_bool(&value)?;
                }
                "max-bundle-mb" => {
                    let mb: u64 = value.parse().map_err(|_| {
                        ProtocolError::new(
                            ErrorCode::InvalidRequest,
                            "max-bundle-mb must be an integer between 1 and 64",
                        )
                    })?;
                    if !(1..=64).contains(&mb) {
                        return Err(ProtocolError::new(
                            ErrorCode::InvalidRequest,
                            "max-bundle-mb must be between 1 and 64",
                        ));
                    }
                    cfg.max_bundle_bytes = mb * 1024 * 1024;
                }
                other => {
                    return Err(ProtocolError::new(
                        ErrorCode::InvalidRequest,
                        format!(
                            "unknown config key '{other}'; expected default-mode, rendezvous-url, relay-only, max-bundle-mb, or disable-internet"
                        ),
                    ));
                }
            }
            cfg.save(vault_dir)?;
            if json_mode {
                println!("{}", serde_json::to_string_pretty(&cfg).unwrap_or_default());
            } else {
                println!("✓ Updated {key}");
            }
            Ok(())
        }
        ConfigCommand::Check { relay } => {
            let cfg = ShareConfig::load(vault_dir)?;
            let url = cfg.resolve_rendezvous_url(relay.as_deref())?;
            let rt = build_runtime()?;
            let rtt_ms = rt.block_on(check_endpoint_connectivity(&url, Duration::from_secs(10)))?;
            if json_mode {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "reachable": true,
                        "rendezvousUrl": url,
                        "latencyMs": rtt_ms,
                    }))
                    .unwrap_or_default()
                );
            } else {
                println!("✓ Reachable: {url} ({rtt_ms} ms)");
            }
            Ok(())
        }
        ConfigCommand::UsePublicRelay {
            keep_folder_default,
        } => {
            let mut cfg = ShareConfig::load(vault_dir)?;
            if cfg.internet_disabled_by_policy
                || std::env::var("CTX_DISABLE_INTERNET_SHARE").as_deref() == Ok("1")
            {
                return Err(ProtocolError::new(
                    ErrorCode::PolicyBlocked,
                    "internet sharing is disabled by local or managed policy",
                ));
            }
            cfg.rendezvous_url = Some(PUBLIC_DEFAULT_RELAY_URL.to_string());
            if !keep_folder_default {
                cfg.default_mode = DefaultShareMode::Internet;
            }
            cfg.save(vault_dir)?;
            if json_mode {
                println!("{}", serde_json::to_string_pretty(&cfg).unwrap_or_default());
            } else {
                println!("✓ Enabled public relay for four-word transfers only: {PUBLIC_DEFAULT_RELAY_URL}");
                if !keep_folder_default {
                    println!("  default-mode set to internet (use `ctx share --folder` anytime for offline sharing)");
                }
                println!("  Verify connectivity anytime with `ctx config check`.");
            }
            Ok(())
        }
    }
}

fn parse_bool(raw: &str) -> Result<bool, ProtocolError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" | "on" => Ok(true),
        "false" | "0" | "no" | "off" => Ok(false),
        other => Err(ProtocolError::new(
            ErrorCode::InvalidRequest,
            format!("invalid boolean '{other}'; expected true or false"),
        )),
    }
}

fn build_runtime() -> Result<tokio::runtime::Runtime, ProtocolError> {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(2)
        .build()
        .map_err(|e| ProtocolError::new(ErrorCode::InternalError, format!("async runtime: {e}")))
}

fn emit_ndjson(ev: &TransferEvent) {
    if let Ok(line) = serde_json::to_string(ev) {
        println!("{line}");
        let _ = io::stdout().flush();
    }
}

fn read_code_from_stdin() -> Result<String, ProtocolError> {
    let mut raw = String::new();
    io::stdin().read_to_string(&mut raw).map_err(|e| {
        ProtocolError::new(ErrorCode::InvalidRequest, format!("read code stdin: {e}"))
    })?;
    let trimmed = raw.lines().next().unwrap_or("").trim().to_string();
    if trimmed.is_empty() {
        return Err(ProtocolError::new(
            ErrorCode::InvalidRequest,
            "no share code provided on stdin",
        ));
    }
    Ok(trimmed)
}

fn prompt_hidden_code() -> Result<String, ProtocolError> {
    eprint!("Enter share code (hidden): ");
    let _ = io::stderr().flush();
    enable_raw_mode().map_err(|e| {
        ProtocolError::new(ErrorCode::InternalError, format!("enable raw mode: {e}"))
    })?;
    let mut buf = String::new();
    let res = loop {
        match event::read() {
            Ok(Event::Key(KeyEvent {
                code,
                modifiers,
                kind: KeyEventKind::Press,
                ..
            })) => match code {
                KeyCode::Enter => break Ok(buf),
                KeyCode::Esc => {
                    break Err(ProtocolError::new(ErrorCode::Cancelled, "cancelled"));
                }
                KeyCode::Char('c') if modifiers.contains(KeyModifiers::CONTROL) => {
                    break Err(ProtocolError::new(ErrorCode::Cancelled, "cancelled"));
                }
                KeyCode::Backspace => {
                    buf.pop();
                }
                KeyCode::Char(c) => buf.push(c),
                _ => {}
            },
            Ok(_) => {}
            Err(e) => {
                break Err(ProtocolError::new(
                    ErrorCode::InvalidRequest,
                    format!("read key: {e}"),
                ));
            }
        }
    };
    let _ = disable_raw_mode();
    eprintln!();
    res
}
