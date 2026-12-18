use std::collections::BTreeMap;

use ctx_protocol::manifest::{Node, OriginRecord, PayloadDescriptor};
use ctx_store::crypto::PassphraseKeyProtector;
use ctx_store::vault::{RetentionClass, VaultConfig, VaultStore};
use ctx_windows_tray::{ClipboardAction, MemoryClipboard, TrayController};
use tempfile::tempdir;

#[test]
fn tray_deep_link_masked_clipboard_and_ephemeral_clear_guard() {
    let dir = tempdir().expect("tempdir");
    let prot = PassphraseKeyProtector::for_testing("tray-pass");
    let store = VaultStore::open(dir.path(), &prot, VaultConfig::default()).expect("open");
    let clip = MemoryClipboard::default();
    let tray = TrayController::new(&store, &clip);

    let cap = store
        .create_capsule(
            "owner",
            None,
            "local",
            Some("cedar.glass.orbit"),
            vec![Node {
                id: "n1".to_string(),
                media_type: "text/plain".to_string(),
                payload: PayloadDescriptor::Inline {
                    base64: "SGVsbG8gd2l0aCBBT0tBIEFLSUExMjM0NTY3ODkwQUJDREVGIQ==".to_string(),
                },
                origin: OriginRecord {
                    actor: "local:owner".to_string(),
                    observed_at: "2026-12-17T10:00:00Z".to_string(),
                    authenticated: Some(true),
                    capture_kind: None,
                    imported_from: None,
                    extra: BTreeMap::new(),
                },
                schema_uri: None,
                extensions: None,
                extra: BTreeMap::new(),
            }],
            vec![],
            RetentionClass::Active,
        )
        .expect("create");

    // 1. Inspect-only deep link resolves locally without disclosure or side effects.
    let action = tray
        .handle_deep_link("ctx://cedar.glass.orbit")
        .expect("deep link");
    assert_eq!(action.capsule_id, cap.id);

    // 2. Copy masked strips AWS secret, produces sanitized HTML & credential-free pointer.
    let snap = tray
        .copy_to_clipboard(&cap.id, ClipboardAction::CopyMasked, true)
        .expect("copy masked");
    assert!(!snap.plain_text.contains("AKIA1234567890ABCDEF"));
    assert!(snap
        .private_pointer
        .starts_with("CTX[ctx://local/cedar.glass.orbit?rev="));
    assert!(snap.exclude_from_history);

    // 3. Clearing ephemeral copy clears when unchanged.
    assert!(tray.clear_ephemeral_if_unchanged().expect("clear"));
    assert!(clip.current().is_none());

    // 4. If user copied something else meanwhile, clear_ephemeral_if_unchanged preserves user's clipboard!
    let _ = tray
        .copy_to_clipboard(&cap.id, ClipboardAction::CopyReference, true)
        .expect("copy ref");
    clip.simulate_external_copy("User's newer clipboard text");
    assert!(!tray.clear_ephemeral_if_unchanged().expect("no clear"));
    assert_eq!(
        clip.current().unwrap().plain_text,
        "User's newer clipboard text"
    );
}

#[test]
fn tray_phase11_share_card_qr_validation_history_exclusion_and_secret_free_notifications() {
    use ctx_transfer::codes::{PublicSlot, ShareCode};
    use ctx_transfer::handoff::{QrScanOutcome, TrustedServiceProfile};
    use ctx_transfer::session::TransferEvent;

    let dir = tempdir().expect("tempdir");
    let prot = PassphraseKeyProtector::for_testing("tray-pass-11");
    let store = VaultStore::open(dir.path(), &prot, VaultConfig::default()).expect("open");
    let clip = MemoryClipboard::default();
    let tray = TrayController::new(&store, &clip);

    let cap = store
        .create_capsule(
            "owner",
            None,
            "local",
            Some("amber.brook.cedar"),
            vec![Node {
                id: "note-1".to_string(),
                media_type: "text/plain".to_string(),
                payload: PayloadDescriptor::Inline {
                    base64: "SGVsbG8gdHJheQ==".to_string(),
                },
                origin: OriginRecord {
                    actor: "local:owner".to_string(),
                    observed_at: "2026-12-18T10:00:00Z".to_string(),
                    authenticated: Some(true),
                    capture_kind: None,
                    imported_from: None,
                    extra: BTreeMap::new(),
                },
                schema_uri: None,
                extensions: None,
                extra: BTreeMap::new(),
            }],
            vec![],
            RetentionClass::Active,
        )
        .expect("create");

    let code = ShareCode::generate_for_slot(PublicSlot::from_u16(7).unwrap());
    let card = tray
        .prepare_live_share_card(
            &cap.id,
            "home-relay",
            "wss://share.home.example",
            &code,
            600,
        )
        .expect("share card");
    assert_eq!(card.item_count, 1);
    assert!(card.original_content_warning);
    assert!(card.exclude_from_clipboard_history);
    assert_eq!(
        card.manual_fallback_code.as_deref(),
        Some(code.expose_display().as_str())
    );

    let copied = tray.copy_share_code_safely(&code).expect("copy code");
    assert!(copied.exclude_from_history);
    assert!(tray.clear_ephemeral_if_unchanged().expect("clear code"));

    let trusted = vec![TrustedServiceProfile {
        service_id: "home-relay".to_string(),
        endpoint: "wss://share.home.example".to_string(),
    }];
    assert!(matches!(
        tray.evaluate_qr_invitation(&card.qr_payload, &trusted)
            .unwrap(),
        QrScanOutcome::TrustedReady { .. }
    ));
    assert!(matches!(
        tray.evaluate_qr_invitation(&card.qr_payload, &[]).unwrap(),
        QrScanOutcome::RequiresEndpointConfirmation { .. }
    ));

    let notif = tray.safe_transfer_notification(&TransferEvent::CodeReady {
        code: code.expose_display(),
        expires_in_secs: 600,
    });
    assert!(!notif.body.contains(&code.expose_display()));
}
