use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::PathBuf;

use ctx_protocol::alias::{generate_alias, AliasRegistry, CORE_WORDS};
use ctx_protocol::error::ErrorCode;
use ctx_protocol::manifest::Manifest;
use ctx_protocol::operations::validate_bundle_entry_path;
use ctx_protocol::uri::CtxUri;
use serde_json::Value;

fn fixtures_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("fixtures")
}

#[test]
fn uri_corpus_valid_and_invalid() {
    let raw = fs::read_to_string(fixtures_dir().join("uris").join("corpus.json"))
        .expect("read URI corpus");
    let corpus: Value = serde_json::from_str(&raw).expect("parse URI corpus JSON");

    let valid = corpus["valid"].as_array().expect("valid array");
    for case in valid {
        let name = case["name"].as_str().unwrap();
        let input = case["input"].as_str().unwrap();
        let expected_canonical = case["canonical"].as_str().unwrap();

        let parsed = CtxUri::parse(input)
            .unwrap_or_else(|e| panic!("valid URI case '{name}' failed: {e:?}"));
        assert_eq!(
            parsed.to_canonical_string(),
            expected_canonical,
            "canonical mismatch for '{name}'"
        );

        // Canonical output must round-trip identically.
        let reparsed = CtxUri::parse(&parsed.to_canonical_string())
            .unwrap_or_else(|e| panic!("canonical reparse failed for '{name}': {e:?}"));
        assert_eq!(parsed, reparsed, "round-trip mismatch for '{name}'");

        // Copyable fallback must round-trip identically.
        let fallback = parsed.to_copyable_fallback();
        let from_fallback = CtxUri::parse_with_fallback(&fallback)
            .unwrap_or_else(|e| panic!("fallback parse failed for '{name}': {e:?}"));
        assert_eq!(parsed, from_fallback, "fallback mismatch for '{name}'");
    }

    let invalid = corpus["invalid"].as_array().expect("invalid array");
    for case in invalid {
        let name = case["name"].as_str().unwrap();
        let input = case["input"].as_str().unwrap();
        let expected_err = case["expectedError"].as_str().unwrap();

        let err = CtxUri::parse(input)
            .expect_err(&format!("invalid URI case '{name}' unexpectedly succeeded"));
        assert_eq!(
            err.code.as_str(),
            expected_err,
            "error code mismatch for invalid URI case '{name}' (got {err:?})"
        );
    }
}

#[test]
fn valid_and_adversarial_manifests_round_trip() {
    for sub in ["valid", "adversarial"] {
        let dir = fixtures_dir().join(sub);
        let mut count = 0;
        for entry in fs::read_dir(&dir).expect("read fixture dir") {
            let path = entry.expect("dir entry").path();
            if path.extension().and_then(|s| s.to_str()) != Some("json") {
                continue;
            }
            count += 1;
            let raw = fs::read_to_string(&path).expect("read manifest fixture");
            let parsed = Manifest::from_json_str(&raw)
                .unwrap_or_else(|e| panic!("valid fixture {path:?} failed: {e:?}"));
            let id1 = parsed.graph_identity().expect("graph identity 1");
            let hashes1 = parsed.payload_hashes().expect("payload hashes 1");

            let serialized = parsed.to_json_string().expect("serialize manifest");
            let reparsed = Manifest::from_json_str(&serialized)
                .unwrap_or_else(|e| panic!("round-trip fixture {path:?} failed: {e:?}"));
            let id2 = reparsed.graph_identity().expect("graph identity 2");
            let hashes2 = reparsed.payload_hashes().expect("payload hashes 2");

            assert_eq!(
                id1, id2,
                "graph identity changed on round-trip for {path:?}"
            );
            assert_eq!(hashes1, hashes2, "payload hashes changed for {path:?}");
            assert_eq!(parsed, reparsed, "struct equality failed for {path:?}");
        }
        assert!(count > 0, "expected fixtures in {sub}");
    }
}

#[test]
fn unknown_fields_survive_edit_and_roundtrip() {
    let raw = fs::read_to_string(fixtures_dir().join("valid").join("opaque-binary.json"))
        .expect("read opaque-binary");
    let manifest = Manifest::from_json_str(&raw).expect("parse opaque-binary");
    assert!(manifest.extra.contains_key("futureTopLevelHint"));
    assert!(manifest.nodes[0].extra.contains_key("unknownNodeField"));
    assert!(manifest.nodes[0]
        .origin
        .extra
        .contains_key("vendorOriginTag"));
    assert!(manifest.edges[0].extra.contains_key("unknownEdgeFlag"));

    let out = manifest.to_json_string().expect("serialize");
    let v: Value = serde_json::from_str(&out).expect("parse serialized json");
    assert_eq!(v["futureTopLevelHint"]["count"], 42);
    assert_eq!(v["nodes"][0]["unknownNodeField"][2], 123);
    assert_eq!(v["nodes"][0]["origin"]["vendorOriginTag"], "build-991");
    assert_eq!(v["edges"][0]["unknownEdgeFlag"], "preserve");
}

#[test]
fn invalid_manifests_fail_with_expected_error_codes() {
    let exp_raw = fs::read_to_string(fixtures_dir().join("invalid").join("expectations.json"))
        .expect("read invalid expectations");
    let expectations: BTreeMap<String, String> =
        serde_json::from_str(&exp_raw).expect("parse expectations");

    for (file, expected_code) in expectations {
        let raw = fs::read_to_string(fixtures_dir().join("invalid").join(&file))
            .unwrap_or_else(|e| panic!("missing invalid fixture {file}: {e}"));
        let err = Manifest::from_json_str(&raw)
            .expect_err(&format!("invalid fixture {file} unexpectedly parsed"));
        assert_eq!(
            err.code.as_str(),
            expected_code,
            "error code mismatch for {file}: got {err:?}"
        );
    }
}

#[test]
fn rejects_excessive_json_nesting_and_oversized_inline_payload() {
    // 70 levels of nested object inside extensions (> 64 limit)
    let mut nested = String::from(
        r#"{"version":"1.0","id":"01958d27-59d0-7000-8000-000000000991","revision":"01958d27-59d0-7000-8000-000000000992","parents":[],"nodes":[],"edges":[],"extensions":{"org.test.deep":"#,
    );
    for _ in 0..70 {
        nested.push_str(r#"{"a":"#);
    }
    nested.push('1');
    for _ in 0..70 {
        nested.push('}');
    }
    nested.push_str("}}");
    let err = Manifest::from_json_str(&nested).expect_err("deep nesting should fail");
    assert_eq!(err.code, ErrorCode::LimitExceeded);

    // Oversized inline base64 payload (> 16 MiB decoded)
    let oversized_bytes = vec![0x41u8; (16 * 1024 * 1024) + 3];
    let b64 = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &oversized_bytes);
    let oversized_json = format!(
        r#"{{"version":"1.0","id":"01958d27-59d0-7000-8000-000000000993","revision":"01958d27-59d0-7000-8000-000000000994","parents":[],"nodes":[{{"id":"big","mediaType":"application/octet-stream","payload":{{"base64":"{b64}"}},"origin":{{"actor":"local:test","observedAt":"2026-12-17T10:00:00Z"}}}}],"edges":[]}}"#
    );
    let err2 = Manifest::from_json_str(&oversized_json).expect_err("oversized payload should fail");
    assert_eq!(err2.code, ErrorCode::LimitExceeded);
}

#[test]
fn alias_wordlist_and_retired_reservations() {
    let mut unique = HashSet::new();
    for w in CORE_WORDS {
        assert!(
            w.len() >= 3 && w.len() <= 10,
            "word length out of bounds: {w}"
        );
        assert!(
            w.bytes().all(|b| b.is_ascii_lowercase()),
            "non-lowercase word: {w}"
        );
        assert!(unique.insert(*w), "duplicate word in wordlist: {w}");
    }

    let generated = generate_alias();
    let parsed =
        CtxUri::parse(&format!("ctx://{generated}")).expect("generated alias must be valid URI");
    assert_eq!(parsed.namespace, "local");

    let mut reg = AliasRegistry::new();
    let cap1 = "01958d27-59d0-7000-8000-000000000011";
    let cap2 = "01958d27-59d0-7000-8000-000000000022";

    reg.register("cedar.glass.orbit", cap1)
        .expect("register alias");
    assert_eq!(reg.resolve("cedar.glass.orbit"), Some(cap1));

    // Collision with different capsule requires explicit remapping.
    let col = reg
        .register("cedar.glass.orbit", cap2)
        .expect_err("collision expected");
    assert_eq!(col.code, ErrorCode::AliasCollision);

    // Retiring leaves reservation non-resolving and forbids silent reuse.
    reg.retire("cedar.glass.orbit").expect("retire alias");
    assert_eq!(reg.resolve("cedar.glass.orbit"), None);
    let reuse = reg
        .register("cedar.glass.orbit", cap2)
        .expect_err("retired reuse must fail");
    assert_eq!(reuse.code, ErrorCode::AliasCollision);

    // Unique allocator succeeds.
    let alloc = reg
        .allocate_unique(cap2, 16)
        .expect("allocate unique alias");
    assert_eq!(reg.resolve(&alloc), Some(cap2));
}

#[test]
fn portable_bundle_entry_paths_enforced() {
    assert!(validate_bundle_entry_path("manifest.json").is_ok());
    assert!(validate_bundle_entry_path("objects/obj-png-001").is_ok());

    for bad in [
        "",
        "/manifest.json",
        "../manifest.json",
        "objects/../secret",
        "objects/nested/file",
        "objects/..",
        "C:\\Windows\\win.ini",
        "grants.json",
        "secrets/key.bin",
    ] {
        let err = validate_bundle_entry_path(bad)
            .expect_err(&format!("unsafe bundle path '{bad}' should be rejected"));
        assert_eq!(err.code, ErrorCode::BundleInvalid);
    }
}
