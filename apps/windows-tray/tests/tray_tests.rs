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
