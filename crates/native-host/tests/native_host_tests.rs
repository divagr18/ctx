use std::io::Cursor;

use ctx_native_host::{
    generate_host_manifest, handle_browser_message, read_native_message, write_native_message,
};
use ctx_store::crypto::PassphraseKeyProtector;
use ctx_store::vault::{ReadActivity, VaultConfig, VaultStore};
use serde_json::json;
use tempfile::tempdir;

#[test]
fn native_framing_incognito_exclusion_url_scrubbing_and_masked_preview() {
    let dir = tempdir().expect("tempdir");
    let prot = PassphraseKeyProtector::for_testing("nh-pass");
    let store = VaultStore::open(dir.path(), &prot, VaultConfig::default()).expect("open");

    // 1. Verify Chrome 4-byte LE framing round-trip.
    let mut wire = Vec::new();
    let msg = json!({ "action": "ping" });
    write_native_message(&mut wire, &msg).expect("write");
    let decoded = read_native_message(&mut Cursor::new(&wire))
        .expect("read")
        .expect("some");
    assert_eq!(decoded, msg);

    // 2. Host manifest requires pinned extension IDs.
    assert!(generate_host_manifest("C:\\ctx\\ctx-native-host.exe", &[]).is_err());
    let manifest = generate_host_manifest(
        "C:\\ctx\\ctx-native-host.exe",
        &["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string()],
    )
    .expect("manifest");
    assert_eq!(
        manifest["allowed_origins"][0],
        "chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/"
    );

    // 3. Reject capture without explicit user gesture.
    let no_gesture = handle_browser_message(
        &store,
        &json!({ "action": "capture_tabs", "userGesture": false, "tabs": [] }),
    );
    assert_eq!(no_gesture["ok"], false);
    assert_eq!(no_gesture["error"]["code"], "POLICY_BLOCKED");

    // 4. Multi-tab capture skips incognito tab, strips sensitive query params, marks excerpt.
    let capture = handle_browser_message(
        &store,
        &json!({
            "action": "capture_tabs",
            "userGesture": true,
            "tabs": [
                {
                    "tabId": 1,
                    "frameId": 0,
                    "origin": "https://docs.example.test",
                    "url": "https://docs.example.test/spec?token=secret123&view=1",
                    "title": "Spec",
                    "text": "Selected text with AKIA1234567890ABCDEF",
                    "isIncognito": false,
                    "isExcerpt": true
                },
                {
                    "tabId": 2,
                    "frameId": 0,
                    "origin": "https://bank.example.test",
                    "url": "https://bank.example.test/private",
                    "title": "Private",
                    "text": "Private banking info",
                    "isIncognito": true,
                    "isExcerpt": true
                }
            ]
        }),
    );
    assert_eq!(capture["ok"], true, "capture failed: {capture}");
    assert_eq!(
        capture["result"]["skippedTabs"].as_array().unwrap().len(),
        1
    );
    let uri = capture["result"]["uri"].as_str().unwrap();
    let cap_id = capture["result"]["capsuleId"].as_str().unwrap();

    // Verify stored URL stripped token=secret123 and private tab was NOT stored.
    let m = store
        .inspect_capsule(cap_id, None, ReadActivity::Background)
        .expect("inspect");
    assert_eq!(m.nodes.len(), 1);
    let stored_url = m.nodes[0].extensions.as_ref().unwrap()["ctx.capture.web.v1"]["url"]
        .as_str()
        .unwrap();
    assert!(!stored_url.contains("secret123"));
    assert!(stored_url.contains("REDACTED_PARAM"));

    // 5. Insertion preview masks secrets and sets autosubmit=false.
    let prev = handle_browser_message(
        &store,
        &json!({
            "action": "preview_insert",
            "userGesture": true,
            "uri": uri,
            "origin": "https://editor.example.test"
        }),
    );
    assert_eq!(prev["ok"], true);
    assert_eq!(prev["result"]["autosubmit"], false);
    let preview_text = prev["result"]["text"].as_str().unwrap();
    assert!(!preview_text.contains("AKIA1234567890ABCDEF"));
}
