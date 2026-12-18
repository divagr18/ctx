use std::collections::{BTreeMap, BTreeSet};
use std::fs;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use ctx_policy::{DisclosurePolicy, EffectiveAccess, Operation, RevisionScope};
use ctx_protocol::error::ErrorCode;
use ctx_protocol::manifest::{Node, OriginRecord, PayloadDescriptor};
use ctx_store::crypto::PassphraseKeyProtector;
use ctx_store::vault::{ReadActivity, RetentionClass, VaultConfig, VaultStore};
use ctx_vfs::{
    authorize_desktop_capture, commit_incoming_attachment, materialize_readonly_projection,
    reconcile_editable_markdown_save, sanitize_filename, MarkdownSaveOutcome, SurfaceSensitivity,
};
use tempfile::tempdir;

fn make_node(id: &str, media_type: &str, bytes: &[u8]) -> Node {
    Node {
        id: id.to_string(),
        media_type: media_type.to_string(),
        payload: PayloadDescriptor::Inline {
            base64: STANDARD.encode(bytes),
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
    }
}

#[test]
fn vfs_sanitization_restricted_exclusion_reversible_md_conflict_and_capture_guard() {
    // 1. Filename sanitization handles Windows reserved names & case collisions.
    let mut used = BTreeSet::new();
    assert_eq!(sanitize_filename("CON", &mut used), "_CON");
    assert_eq!(sanitize_filename("con", &mut used), "_con_2");
    assert_eq!(
        sanitize_filename("a/b:c*d?.txt.", &mut used),
        "a_b_c_d_.txt"
    );

    // 2. Virtual folder excludes restricted capsules by default.
    let dir = tempdir().expect("tempdir");
    let prot = PassphraseKeyProtector::for_testing("vfs-pass");
    let store =
        VaultStore::open(dir.path().join("vault"), &prot, VaultConfig::default()).expect("open");
    let cap = store
        .create_capsule(
            "owner",
            None,
            "local",
            Some("cedar.glass.orbit"),
            vec![
                make_node("note-1", "text/plain", b"Original text 1"),
                make_node("note-2", "text/plain", b"Original text 2"),
                make_node("opaque-1", "application/octet-stream", &[1, 2, 3, 4]),
            ],
            vec![],
            RetentionClass::Active,
        )
        .expect("create");

    let restricted = EffectiveAccess {
        capsule_id: cap.id.clone(),
        allowed_operations: BTreeSet::from([Operation::Inspect, Operation::ReadPayload]),
        visible_nodes: None,
        hidden_nodes: BTreeSet::new(),
        revision_scope: RevisionScope::LiveHeadOnly,
        disclosure: DisclosurePolicy {
            allow_external_export: true,
            require_masking: true,
            denied_media_types: BTreeSet::new(),
            max_payload_bytes: None,
        },
    };
    let mount = dir.path().join("mount");
    let err = materialize_readonly_projection(&store, &cap.id, &restricted, &mount)
        .expect_err("restricted capsule excluded by default");
    assert_eq!(err.code, ErrorCode::PolicyBlocked);

    // 3. Unrestricted projection materializes manifest, markdown, and objects.
    let unrestricted = EffectiveAccess {
        disclosure: DisclosurePolicy::default(),
        ..restricted
    };
    let entries = materialize_readonly_projection(&store, &cap.id, &unrestricted, &mount)
        .expect("materialize");
    assert_eq!(entries.len(), 5);

    // 4. Editing capsule.md omitting note-2 updates note-1 and NEVER deletes note-2 or opaque-1!
    let edited_md = format!(
        "<!-- ctx:baseRevision={} -->\n\n<!-- ctx:node id=note-1 mediaType=text/plain -->\nUpdated text 1\n<!-- /ctx:node -->\n",
        cap.head_revision
    );
    let conflict_dir = dir.path().join("conflicts");
    let save = reconcile_editable_markdown_save(&store, &cap.id, &edited_md, &conflict_dir)
        .expect("reconcile save");
    assert!(matches!(
        save,
        MarkdownSaveOutcome::Committed {
            updated_nodes: 1,
            ..
        }
    ));

    let after = store
        .inspect_capsule(&cap.id, None, ReadActivity::Background)
        .expect("inspect");
    assert_eq!(
        after.nodes.len(),
        3,
        "omitted note-2 and opaque-1 must remain intact"
    );
    assert_eq!(
        store
            .read_payload(&cap.id, &after.revision, "note-1")
            .unwrap(),
        b"Updated text 1"
    );

    // 5. Saving again with stale baseRevision creates a recoverable conflict draft!
    let stale_save = reconcile_editable_markdown_save(&store, &cap.id, &edited_md, &conflict_dir)
        .expect("stale save");
    match stale_save {
        MarkdownSaveOutcome::ConflictDraftCreated { draft_path, .. } => {
            assert!(draft_path.exists());
        }
        other @ MarkdownSaveOutcome::Committed { .. } => {
            panic!("expected ConflictDraftCreated, got {other:?}")
        }
    }

    // 6. Editor temp files ignored; real attachments committed.
    let tmp_file = dir.path().join("~$word.tmp");
    fs::write(&tmp_file, b"temp").unwrap();
    assert!(commit_incoming_attachment(&store, &cap.id, &tmp_file)
        .unwrap()
        .is_none());

    let real_file = dir.path().join("sketch.bin");
    fs::write(&real_file, b"binary-sketch").unwrap();
    assert!(commit_incoming_attachment(&store, &cap.id, &real_file)
        .unwrap()
        .is_some());

    // 7. Explicit desktop capture fails closed on unknown/password/private surfaces and background polling.
    assert!(authorize_desktop_capture(true, true, SurfaceSensitivity::NormalTextSelection).is_ok());
    assert!(
        authorize_desktop_capture(false, true, SurfaceSensitivity::NormalTextSelection).is_err()
    );
    assert!(
        authorize_desktop_capture(true, false, SurfaceSensitivity::NormalTextSelection).is_err()
    );
    assert!(
        authorize_desktop_capture(true, true, SurfaceSensitivity::PasswordOrCredentialSurface)
            .is_err()
    );
    assert!(authorize_desktop_capture(true, true, SurfaceSensitivity::Unknown).is_err());

    // 8. UTF-8 multi-byte >96 byte filenames & "CON .txt" reserved stem never panic or bypass Windows rules.
    let mut used2 = BTreeSet::new();
    let long_utf8 = "日本語のドキュメント名前テスト".repeat(10);
    let truncated = sanitize_filename(&long_utf8, &mut used2);
    assert!(truncated.len() <= 96);
    assert_eq!(sanitize_filename("CON .txt", &mut used2), "_CON .txt");

    // 9. UTF-8 BOM + CRLF editable Markdown round-trip & unknown-only node creates conflict draft.
    let head_now = store.get_capsule_summary(&cap.id).unwrap().head_revision;
    let bom_crlf = format!(
        "\u{FEFF}<!-- ctx:baseRevision={head_now} -->\r\n\r\n<!-- ctx:node id=note-1 mediaType=text/plain -->\r\nLine1\r\nLine2\r\n<!-- /ctx:node -->\r\n"
    );
    let save2 = reconcile_editable_markdown_save(&store, &cap.id, &bom_crlf, &conflict_dir)
        .expect("bom crlf save");
    assert!(matches!(
        save2,
        MarkdownSaveOutcome::Committed {
            updated_nodes: 1,
            ..
        }
    ));
    let head2 = store.get_capsule_summary(&cap.id).unwrap().head_revision;
    assert_eq!(
        store.read_payload(&cap.id, &head2, "note-1").unwrap(),
        b"Line1\r\nLine2"
    );

    let unknown_only = format!(
        "<!-- ctx:baseRevision={head2} -->\n\n<!-- ctx:node id=nonexistent mediaType=text/plain -->\nhi\n<!-- /ctx:node -->\n"
    );
    let unknown_outcome =
        reconcile_editable_markdown_save(&store, &cap.id, &unknown_only, &conflict_dir)
            .expect("unknown node conflict draft");
    assert!(matches!(
        unknown_outcome,
        MarkdownSaveOutcome::ConflictDraftCreated { .. }
    ));
}
