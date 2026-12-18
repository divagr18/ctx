use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde_json::Value;
use sha2::{Digest, Sha256};
use tempfile::tempdir;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

fn ctx_bin() -> &'static str {
    env!("CARGO_BIN_EXE_ctx")
}

fn run_ctx(vault: &Path, args: &[&str], stdin_bytes: Option<&[u8]>) -> std::process::Output {
    let mut cmd = Command::new(ctx_bin());
    cmd.env("CTX_VAULT_DIR", vault)
        .env("CTX_VAULT_PASSPHRASE", "g1-test-vault-pass")
        .env("CTX_TEST_FAST_KDF", "1")
        .args(args);

    if stdin_bytes.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());

    let mut child = cmd.spawn().expect("spawn ctx");
    if let Some(input) = stdin_bytes {
        child
            .stdin
            .as_mut()
            .expect("stdin")
            .write_all(input)
            .expect("write stdin");
    }
    child.wait_with_output().expect("wait ctx")
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

#[test]
fn g1_vertical_slice_inspector_lifecycle_and_smoke_flow() {
    let tmp = tempdir().expect("tempdir");
    let vault = tmp.path().join("vault");
    let unknown_bin = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("fixtures")
        .join("unknown.bin");
    let expected_bin = fs::read(&unknown_bin).expect("read fixtures/unknown.bin");

    // 1. ctx create --json
    let out = run_ctx(&vault, &["create", "--json"], None);
    assert!(
        out.status.success(),
        "create failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let created: Value = serde_json::from_slice(&out.stdout).expect("parse create json");
    let uri = created["uri"].as_str().expect("uri").to_string();
    assert!(uri.starts_with("ctx://"));

    // 2. stdin text add
    let out = run_ctx(
        &vault,
        &[
            "add",
            &uri,
            "--stdin",
            "--type",
            "text/plain",
            "--node-id",
            "obs-1",
        ],
        Some(b"First observation"),
    );
    assert!(
        out.status.success(),
        "add stdin failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // 3. unknown binary file add
    let out = run_ctx(
        &vault,
        &[
            "add",
            &uri,
            "--file",
            unknown_bin.to_str().unwrap(),
            "--node-id",
            "bin-1",
        ],
        None,
    );
    assert!(
        out.status.success(),
        "add file failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // 4. inspect --history (human mode verifies safe text preview + hex dump + history)
    let out = run_ctx(&vault, &["inspect", &uri, "--history"], None);
    assert!(out.status.success());
    let inspect_text = String::from_utf8(out.stdout).expect("utf8");
    assert!(inspect_text.contains("First observation"));
    assert!(inspect_text.contains("89 43 54 58")); // hex preview of unknown.bin
    assert!(inspect_text.contains("Revision History (3):"));

    // 5. read raw binary back and verify bit-for-bit match
    let out = run_ctx(&vault, &["read", &uri, "bin-1"], None);
    assert!(out.status.success());
    assert_eq!(out.stdout, expected_bin);

    // 6. export, verify, import --as-copy
    let pack_path = tmp.path().join("roundtrip.ctxpack");
    let out = run_ctx(
        &vault,
        &[
            "export",
            &uri,
            "--out",
            pack_path.to_str().unwrap(),
            "--json",
        ],
        None,
    );
    assert!(
        out.status.success(),
        "export failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let out = run_ctx(
        &vault,
        &["verify", pack_path.to_str().unwrap(), "--json"],
        None,
    );
    assert!(out.status.success());
    let verified: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(verified["valid"], true);
    assert_eq!(verified["nodeCount"], 2);

    let out = run_ctx(
        &vault,
        &["import", pack_path.to_str().unwrap(), "--as-copy", "--json"],
        None,
    );
    assert!(
        out.status.success(),
        "import failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let imported: Value = serde_json::from_slice(&out.stdout).unwrap();
    let copy_uri = imported["uri"].as_str().unwrap().to_string();
    assert_ne!(copy_uri, uri);

    // Verify copied binary matches bit-for-bit AND imported provenance is authenticated=false
    let out = run_ctx(&vault, &["read", &copy_uri, "bin-1"], None);
    assert!(out.status.success());
    assert_eq!(out.stdout, expected_bin);

    let out = run_ctx(&vault, &["inspect", &copy_uri, "--json"], None);
    let copy_insp: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(
        copy_insp["manifest"]["nodes"][0]["origin"]["authenticated"],
        false
    );
    assert!(copy_insp["manifest"]["nodes"][0]["origin"]["importedFrom"]
        .as_str()
        .unwrap()
        .starts_with("ctxpack:"));

    // 7. pin, archive (blocks writes), follow, health, delete
    assert!(run_ctx(&vault, &["pin", &uri], None).status.success());
    assert!(run_ctx(&vault, &["archive", &uri], None).status.success());
    let blocked_add = run_ctx(&vault, &["add", &uri, "--stdin"], Some(b"blocked"));
    assert_eq!(blocked_add.status.code(), Some(3)); // Forbidden

    let follow = run_ctx(&vault, &["follow", "--json"], None);
    assert!(follow.status.success());
    let follow_json: Value = serde_json::from_slice(&follow.stdout).unwrap();
    assert!(follow_json["events"].as_array().unwrap().len() >= 4);

    assert!(run_ctx(&vault, &["health", "--json"], None)
        .status
        .success());
    assert!(run_ctx(&vault, &["delete", &copy_uri], None)
        .status
        .success());
}

#[test]
fn g1_journeys_1_2_3_and_backup_restore_hash_parity() {
    let tmp = tempdir().expect("tempdir");
    let vault_a = tmp.path().join("vault-a");
    let vault_b = tmp.path().join("vault-b");
    let vault_c = tmp.path().join("vault-c");

    // Verify ctx-cli has zero compile-time or runtime dependency on optional profile packages.
    let cli_cargo =
        fs::read_to_string(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml"))
            .expect("read cli Cargo.toml");
    assert!(
        !cli_cargo.contains("profiles"),
        "ctx-cli must not require profile packages"
    );

    // --- Journey 1: text excerpt + large synthetic image (>4 KiB blob vault) ---
    let png_bytes = vec![0x89u8; 9_000];
    let png_path = tmp.path().join("photo.png");
    fs::write(&png_path, &png_bytes).unwrap();

    let j1_cap: Value = serde_json::from_slice(
        &run_ctx(
            &vault_a,
            &["create", "--alias", "amber.brook.cedar", "--json"],
            None,
        )
        .stdout,
    )
    .unwrap();
    let j1_uri = j1_cap["uri"].as_str().unwrap();
    assert!(run_ctx(
        &vault_a,
        &[
            "add",
            j1_uri,
            "--stdin",
            "--type",
            "text/plain",
            "--node-id",
            "clip"
        ],
        Some(b"Selected browser text excerpt")
    )
    .status
    .success());
    assert!(run_ctx(
        &vault_a,
        &[
            "add",
            j1_uri,
            "--file",
            png_path.to_str().unwrap(),
            "--node-id",
            "img"
        ],
        None
    )
    .status
    .success());

    // --- Journey 2: specialist opaque binary + custom schemaUri/ext + unrelated note + custom edge -> export -> restore on machine B ---
    let cad_bytes = [0xCAu8, 0xFE, 0xBA, 0xBE, 0x00, 0xFF].repeat(1_200); // 7.2 KiB -> stored as ObjectRef
    let cad_path = tmp.path().join("part.acmecad");
    fs::write(&cad_path, &cad_bytes).unwrap();

    let j2_cap: Value = serde_json::from_slice(
        &run_ctx(
            &vault_a,
            &["create", "--alias", "coral.delta.ember", "--json"],
            None,
        )
        .stdout,
    )
    .unwrap();
    let j2_uri = j2_cap["uri"].as_str().unwrap();
    assert!(run_ctx(
        &vault_a,
        &[
            "add",
            j2_uri,
            "--file",
            cad_path.to_str().unwrap(),
            "--type",
            "application/x-acme-cad+bin",
            "--node-id",
            "cad-1",
            "--schema-uri",
            "https://schemas.acme.invalid/cad/v2",
            "--ext",
            "com.acme.cad.v2={\"layer\":7}",
        ],
        None
    )
    .status
    .success());
    assert!(run_ctx(
        &vault_a,
        &[
            "add",
            j2_uri,
            "--stdin",
            "--type",
            "text/plain",
            "--node-id",
            "note-1",
            "--relation",
            "com.acme.cad:annotates-layer",
            "--target-node",
            "cad-1",
        ],
        Some(b"Unrelated client note")
    )
    .status
    .success());

    let j2_pack = tmp.path().join("journey2.ctxpack");
    assert!(run_ctx(
        &vault_a,
        &["export", j2_uri, "--out", j2_pack.to_str().unwrap()],
        None
    )
    .status
    .success());

    // Restore onto clean vault B preserving original IDs
    let restore_b = run_ctx(
        &vault_b,
        &["import", j2_pack.to_str().unwrap(), "--restore", "--json"],
        None,
    );
    assert!(
        restore_b.status.success(),
        "restore to vault B failed: {}",
        String::from_utf8_lossy(&restore_b.stderr)
    );
    let b_json: Value = serde_json::from_slice(&restore_b.stdout).unwrap();
    assert_eq!(b_json["capsule"]["id"], j2_cap["id"]);

    // Second --restore of the same ID into vault B MUST fail (never silently overwrite!)
    let dup_restore = run_ctx(
        &vault_b,
        &["import", j2_pack.to_str().unwrap(), "--restore"],
        None,
    );
    assert_eq!(dup_restore.status.code(), Some(4)); // RevisionConflict

    // Verify original CAD bytes, schemaUri, extension, and custom edge survived untouched!
    let b_uri = b_json["uri"].as_str().unwrap();
    let b_cad = run_ctx(&vault_b, &["read", b_uri, "cad-1"], None);
    assert_eq!(sha256_hex(&b_cad.stdout), sha256_hex(&cad_bytes));
    let b_insp: Value =
        serde_json::from_slice(&run_ctx(&vault_b, &["inspect", b_uri, "--json"], None).stdout)
            .unwrap();
    assert_eq!(
        b_insp["manifest"]["nodes"][0]["schemaUri"],
        "https://schemas.acme.invalid/cad/v2"
    );
    assert_eq!(
        b_insp["manifest"]["nodes"][0]["extensions"]["com.acme.cad.v2"]["layer"],
        7
    );
    assert_eq!(
        b_insp["manifest"]["edges"][0]["relation"],
        "com.acme.cad:annotates-layer"
    );

    // --- Journey 3: contradictory research sources + separate coding checkpoint (zero domain schemas) ---
    let res_cap: Value =
        serde_json::from_slice(&run_ctx(&vault_a, &["create", "--json"], None).stdout).unwrap();
    let res_uri = res_cap["uri"].as_str().unwrap();
    assert!(run_ctx(
        &vault_a,
        &["add", res_uri, "--stdin", "--node-id", "src-a"],
        Some(b"Source A: latency is 12ms")
    )
    .status
    .success());
    assert!(run_ctx(
        &vault_a,
        &[
            "add",
            res_uri,
            "--stdin",
            "--node-id",
            "src-b",
            "--relation",
            "contradicts",
            "--target-node",
            "src-a"
        ],
        Some(b"Source B: latency is 45ms")
    )
    .status
    .success());

    let dbg_cap: Value =
        serde_json::from_slice(&run_ctx(&vault_a, &["create", "--json"], None).stdout).unwrap();
    let dbg_uri = dbg_cap["uri"].as_str().unwrap();
    assert!(run_ctx(
        &vault_a,
        &["add", dbg_uri, "--stdin", "--node-id", "checkpoint-1"],
        Some(b"Debugging checkpoint: pipe ACL verified")
    )
    .status
    .success());

    // --- Encrypted vault backup -> restore into clean vault C -> verify every payload SHA-256 ---
    let backup_path = tmp.path().join("vault-a.ctxbackup");
    assert!(run_ctx(
        &vault_a,
        &[
            "backup",
            "--out",
            backup_path.to_str().unwrap(),
            "--recovery-passphrase",
            "offline-recovery-2026"
        ],
        None
    )
    .status
    .success());

    let rest_c = run_ctx(
        &vault_c,
        &[
            "restore",
            backup_path.to_str().unwrap(),
            "--recovery-passphrase",
            "offline-recovery-2026",
            "--json",
        ],
        None,
    );
    assert!(
        rest_c.status.success(),
        "backup restore failed: {}",
        String::from_utf8_lossy(&rest_c.stderr)
    );

    let c_png = run_ctx(&vault_c, &["read", "ctx://amber.brook.cedar", "img"], None);
    assert_eq!(sha256_hex(&c_png.stdout), sha256_hex(&png_bytes));
    let c_cad = run_ctx(
        &vault_c,
        &["read", "ctx://coral.delta.ember", "cad-1"],
        None,
    );
    assert_eq!(sha256_hex(&c_cad.stdout), sha256_hex(&cad_bytes));
    assert!(run_ctx(&vault_c, &["health"], None).status.success());
}

#[test]
fn rejects_malformed_and_adversarial_ctxpack_bundles() {
    let tmp = tempdir().expect("tempdir");
    let vault = tmp.path().join("vault");
    let valid_manifest = r#"{
      "version": "1.0",
      "id": "01958d27-59d0-7000-8000-000000000777",
      "revision": "01958d27-59d0-7000-8000-000000000778",
      "parents": [],
      "nodes": [{
        "id": "n1",
        "mediaType": "application/octet-stream",
        "payload": {
          "objectId": "obj-1",
          "digest": "sha256:2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824",
          "size": 5
        },
        "origin": { "actor": "local:test", "observedAt": "2026-12-17T10:00:00Z" }
      }],
      "edges": []
    }"#;

    // 1. Path traversal entry
    let p_trav = tmp.path().join("traversal.ctxpack");
    {
        let mut z = ZipWriter::new(File::create(&p_trav).unwrap());
        let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
        z.start_file("manifest.json", opts).unwrap();
        z.write_all(valid_manifest.as_bytes()).unwrap();
        z.start_file("../escape.txt", opts).unwrap();
        z.write_all(b"boom").unwrap();
        z.finish().unwrap();
    }
    assert_eq!(
        run_ctx(&vault, &["verify", p_trav.to_str().unwrap()], None)
            .status
            .code(),
        Some(5)
    );

    // 2. Symlink entry
    let p_sym = tmp.path().join("symlink.ctxpack");
    {
        let mut z = ZipWriter::new(File::create(&p_sym).unwrap());
        let opts = SimpleFileOptions::default().unix_permissions(0o120_777);
        z.start_file("objects/obj-1", opts).unwrap();
        z.write_all(b"/etc/passwd").unwrap();
        z.start_file("manifest.json", SimpleFileOptions::default())
            .unwrap();
        z.write_all(valid_manifest.as_bytes()).unwrap();
        z.finish().unwrap();
    }
    assert_eq!(
        run_ctx(&vault, &["verify", p_sym.to_str().unwrap()], None)
            .status
            .code(),
        Some(5)
    );

    // 3. Missing referenced object
    let p_miss = tmp.path().join("missing-obj.ctxpack");
    {
        let mut z = ZipWriter::new(File::create(&p_miss).unwrap());
        z.start_file("manifest.json", SimpleFileOptions::default())
            .unwrap();
        z.write_all(valid_manifest.as_bytes()).unwrap();
        z.finish().unwrap();
    }
    assert_eq!(
        run_ctx(&vault, &["verify", p_miss.to_str().unwrap()], None)
            .status
            .code(),
        Some(5)
    );

    // 4. Corrupted object hash
    let p_badhash = tmp.path().join("bad-hash.ctxpack");
    {
        let mut z = ZipWriter::new(File::create(&p_badhash).unwrap());
        z.start_file("manifest.json", SimpleFileOptions::default())
            .unwrap();
        z.write_all(valid_manifest.as_bytes()).unwrap();
        z.start_file("objects/obj-1", SimpleFileOptions::default())
            .unwrap();
        z.write_all(b"world").unwrap(); // sha256 != "hello"
        z.finish().unwrap();
    }
    assert_eq!(
        run_ctx(&vault, &["verify", p_badhash.to_str().unwrap()], None)
            .status
            .code(),
        Some(5)
    );

    // 5. Unreferenced smuggled object
    let p_extra = tmp.path().join("extra-obj.ctxpack");
    {
        let mut z = ZipWriter::new(File::create(&p_extra).unwrap());
        z.start_file("manifest.json", SimpleFileOptions::default())
            .unwrap();
        z.write_all(valid_manifest.as_bytes()).unwrap();
        z.start_file("objects/obj-1", SimpleFileOptions::default())
            .unwrap();
        z.write_all(b"hello").unwrap();
        z.start_file("objects/smuggled", SimpleFileOptions::default())
            .unwrap();
        z.write_all(b"hidden").unwrap();
        z.finish().unwrap();
    }
    assert_eq!(
        run_ctx(&vault, &["verify", p_extra.to_str().unwrap()], None)
            .status
            .code(),
        Some(5)
    );

    // 6. Zip bomb (highly compressible zeroes exceeding 100x expansion ratio)
    let p_bomb = tmp.path().join("bomb.ctxpack");
    {
        let mut z = ZipWriter::new(File::create(&p_bomb).unwrap());
        let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
        z.start_file("manifest.json", opts).unwrap();
        z.write_all(valid_manifest.as_bytes()).unwrap();
        z.start_file("objects/obj-1", opts).unwrap();
        z.write_all(&vec![0u8; 2 * 1024 * 1024]).unwrap();
        z.finish().unwrap();
    }
    assert_eq!(
        run_ctx(&vault, &["verify", p_bomb.to_str().unwrap()], None)
            .status
            .code(),
        Some(5)
    );
}

fn run_ctx_env(
    vault: &Path,
    work_dir: &Path,
    extra_env: &[(&str, &str)],
    args: &[&str],
    stdin_bytes: Option<&[u8]>,
) -> std::process::Output {
    let mut cmd = Command::new(ctx_bin());
    cmd.current_dir(work_dir)
        .env("CTX_VAULT_DIR", vault)
        .env("CTX_VAULT_PASSPHRASE", "ux-test-pass")
        .env("CTX_TEST_FAST_KDF", "1")
        .args(args);
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    if stdin_bytes.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = cmd.spawn().expect("spawn ctx");
    if let Some(input) = stdin_bytes {
        child
            .stdin
            .as_mut()
            .expect("stdin")
            .write_all(input)
            .expect("write stdin");
    }
    child.wait_with_output().expect("wait ctx")
}

#[test]
fn everyday_capture_recall_continue_copy_link_find_undo_rm_and_cwd_scoping() {
    let tmp = tempdir().expect("tempdir");
    let vault = tmp.path().join("vault");
    let proj_a = tmp.path().join("proj-a");
    let proj_b = tmp.path().join("proj-b");
    let clip_file = tmp.path().join("clipboard.txt");
    fs::create_dir_all(&proj_a).unwrap();
    fs::create_dir_all(&proj_b).unwrap();
    // Mark proj_a and proj_b as distinct project roots.
    fs::write(proj_a.join("Cargo.toml"), "[package]\nname = \"a\"\n").unwrap();
    fs::write(proj_b.join("package.json"), "{}\n").unwrap();

    let trace_path = proj_a.join("trace.log");
    fs::write(&trace_path, "ERROR timeout on /checkout\n").unwrap();
    let img_path = proj_a.join("screenshot.png");
    fs::write(&img_path, vec![0x89u8; 256]).unwrap();

    // 1. Multi-item capture with no subcommand: text + file + image
    let out = run_ctx_env(
        &vault,
        &proj_a,
        &[],
        &[
            "Investigating checkout latency",
            trace_path.to_str().unwrap(),
            img_path.to_str().unwrap(),
        ],
        None,
    );
    assert!(
        out.status.success(),
        "smart capture failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let alias_a = stdout
        .trim()
        .strip_prefix("✓ ")
        .expect("should print ✓ <alias>")
        .to_string();
    assert_eq!(alias_a.split('.').count(), 3);

    // 2. Recall by typing just the three words
    let recall = run_ctx_env(&vault, &proj_a, &[], &[&alias_a], None);
    assert!(recall.status.success());
    let recall_text = String::from_utf8_lossy(&recall.stdout);
    assert!(recall_text.contains(&alias_a));
    assert!(recall_text.contains("Investigating checkout latency"));
    assert!(recall_text.contains("trace.log"));
    assert!(recall_text.contains("screenshot.png"));
    assert!(recall_text.contains("3 items"));

    // 3. Continue on active context without repeating alias (text + piped stdin + secret)
    let add_note = run_ctx_env(
        &vault,
        &proj_a,
        &[],
        &["add", "Found root cause with key AKIAIOSFODNN7EXAMPLE"],
        None,
    );
    assert!(
        add_note.status.success(),
        "ctx add failed: {}",
        String::from_utf8_lossy(&add_note.stderr)
    );
    let add_pipe = run_ctx_env(
        &vault,
        &proj_a,
        &[],
        &["add"],
        Some(b"diff --git a/checkout.rs b/checkout.rs\n+retry()\n"),
    );
    assert!(add_pipe.status.success());

    // 4. Separate project directory must NOT share proj_a's active context
    let isolated_add = run_ctx_env(&vault, &proj_b, &[], &["add", "unrelated"], None);
    assert_eq!(isolated_add.status.code(), Some(3)); // NotFound: no active context in proj_b

    // Capture in proj_b via piped stdin (`anything | ctx`)
    let pipe_cap = run_ctx_env(
        &vault,
        &proj_b,
        &[],
        &[],
        Some(b"Landing page hero copy draft"),
    );
    assert!(pipe_cap.status.success());
    let alias_b = String::from_utf8_lossy(&pipe_cap.stdout)
        .trim()
        .strip_prefix("✓ ")
        .expect("piped alias")
        .to_string();
    assert_ne!(alias_a, alias_b);

    // Switch proj_b to alias_a via `ctx use`
    let use_cmd = run_ctx_env(&vault, &proj_b, &[], &["use", &alias_a], None);
    assert!(use_cmd.status.success());

    // 5. `ctx copy` redacts secrets by default; `--raw` preserves them; `ctx link` copies URI only
    let clip_env = [("CTX_CLIPBOARD_FILE", clip_file.to_str().unwrap())];
    let copy_redacted = run_ctx_env(&vault, &proj_a, &clip_env, &["copy"], None);
    assert!(
        copy_redacted.status.success(),
        "copy failed: {}",
        String::from_utf8_lossy(&copy_redacted.stderr)
    );
    let copied = fs::read_to_string(&clip_file).unwrap();
    assert!(copied.contains("Investigating checkout latency"));
    assert!(
        !copied.contains("AKIAIOSFODNN7EXAMPLE"),
        "secret must be redacted in default ctx copy"
    );

    let copy_raw = run_ctx_env(&vault, &proj_a, &clip_env, &["copy", "--raw"], None);
    assert!(copy_raw.status.success());
    let copied_raw = fs::read_to_string(&clip_file).unwrap();
    assert!(copied_raw.contains("AKIAIOSFODNN7EXAMPLE"));

    let link_cmd = run_ctx_env(&vault, &proj_a, &clip_env, &["link"], None);
    assert!(link_cmd.status.success());
    assert_eq!(
        fs::read_to_string(&clip_file).unwrap(),
        format!("ctx://{alias_a}")
    );

    // 6. `ctx find` locates context by text content
    let found = run_ctx_env(&vault, &proj_a, &[], &["find", "checkout", "latency"], None);
    assert!(found.status.success());
    assert!(String::from_utf8_lossy(&found.stdout).contains(&alias_a));

    // 7. `ctx undo` reverts the piped diff addition (5 items -> 4 items)
    let before_undo = run_ctx_env(&vault, &proj_a, &[], &[&alias_a], None);
    assert!(String::from_utf8_lossy(&before_undo.stdout).contains("5 items"));

    let undo = run_ctx_env(&vault, &proj_a, &[], &["undo"], None);
    assert!(
        undo.status.success(),
        "undo failed: {}",
        String::from_utf8_lossy(&undo.stderr)
    );
    let after_undo = run_ctx_env(&vault, &proj_a, &[], &[&alias_a], None);
    assert!(String::from_utf8_lossy(&after_undo.stdout).contains("4 items"));

    // 8. `ctx rm` moves to trash (archives) and clears active
    let rm = run_ctx_env(&vault, &proj_b, &[], &["rm", &alias_b], None);
    assert!(rm.status.success());
    let listed = run_ctx_env(&vault, &proj_b, &[], &["list"], None);
    assert!(!String::from_utf8_lossy(&listed.stdout).contains(&alias_b));
}

#[test]
fn everyday_share_receive_directory_capture_and_ambiguity_guards() {
    let tmp = tempdir().expect("tempdir");
    let vault_sender = tmp.path().join("vault-sender");
    let vault_receiver = tmp.path().join("vault-receiver");
    let share_dir = tmp.path().join("shares");
    let work_dir = tmp.path().join("sample-dir");
    fs::create_dir_all(work_dir.join(".git")).unwrap();
    fs::create_dir_all(work_dir.join("node_modules")).unwrap();
    fs::write(work_dir.join(".git").join("HEAD"), "ref: refs/heads/main\n").unwrap();
    fs::write(work_dir.join("node_modules").join("skip.js"), "ignored").unwrap();
    fs::write(work_dir.join("README.md"), "# Sample\n").unwrap();
    fs::write(work_dir.join("app.rs"), "fn main() {}\n").unwrap();

    // 1. Directory capture (`ctx .`) excludes .git and node_modules
    let dir_cap = run_ctx_env(&vault_sender, &work_dir, &[], &["."], None);
    assert!(
        dir_cap.status.success(),
        "dir capture failed: {}",
        String::from_utf8_lossy(&dir_cap.stderr)
    );
    let dir_out = String::from_utf8_lossy(&dir_cap.stdout);
    assert!(dir_out.contains("Captured 2 files"));
    let sender_alias = dir_out
        .lines()
        .last()
        .unwrap()
        .strip_prefix("✓ ")
        .unwrap()
        .to_string();

    // 2. Ephemeral 3-word share -> receive in completely separate vault -> one-time burn
    let share_env = [("CTX_SHARE_DIR", share_dir.to_str().unwrap())];
    let shared = run_ctx_env(
        &vault_sender,
        &work_dir,
        &share_env,
        &["share", "--json"],
        None,
    );
    assert!(
        shared.status.success(),
        "share failed: {}",
        String::from_utf8_lossy(&shared.stderr)
    );
    let share_json: Value = serde_json::from_slice(&shared.stdout).unwrap();
    let share_code = share_json["shareCode"].as_str().unwrap().to_string();
    assert_eq!(share_code.split('.').count(), 3);
    assert_ne!(share_code, sender_alias);

    let recv = run_ctx_env(
        &vault_receiver,
        &work_dir,
        &share_env,
        &["receive", &share_code],
        None,
    );
    assert!(
        recv.status.success(),
        "receive failed: {}",
        String::from_utf8_lossy(&recv.stderr)
    );
    let recv_out = String::from_utf8_lossy(&recv.stdout);
    assert!(recv_out.contains("Receiving 2 items"));
    assert!(recv_out.contains("Context saved as"));

    // Second receive with same one-time share code MUST fail (burned!)
    let replay = run_ctx_env(
        &vault_receiver,
        &work_dir,
        &share_env,
        &["receive", &share_code],
        None,
    );
    assert_eq!(replay.status.code(), Some(3)); // NotFound

    // 3. Ambiguity guards (Section 9): unresolved 3-word alias and missing file path must NOT silently create contexts
    let bad_alias = run_ctx_env(&vault_sender, &work_dir, &[], &["red.blue.green"], None);
    assert_eq!(bad_alias.status.code(), Some(3));
    assert!(String::from_utf8_lossy(&bad_alias.stderr).contains("ctx text"));

    let missing_file = run_ctx_env(&vault_sender, &work_dir, &[], &["report.pdf"], None);
    assert_eq!(missing_file.status.code(), Some(3));
    assert!(String::from_utf8_lossy(&missing_file.stderr).contains("ctx text"));

    // Explicit `ctx text` override succeeds for file-like literal text!
    let forced_text = run_ctx_env(&vault_sender, &work_dir, &[], &["text", "report.pdf"], None);
    assert!(forced_text.status.success());

    // URL capture saves as link
    let url_cap = run_ctx_env(
        &vault_sender,
        &work_dir,
        &[],
        &["https://github.com/divagr18/ctx/issues/42?token=secret123"],
        None,
    );
    assert!(url_cap.status.success());
    let url_alias = String::from_utf8_lossy(&url_cap.stdout)
        .trim()
        .strip_prefix("✓ ")
        .unwrap()
        .to_string();
    let url_view = run_ctx_env(&vault_sender, &work_dir, &[], &[&url_alias], None);
    let url_text = String::from_utf8_lossy(&url_view.stdout);
    assert!(url_text.contains("[link]"));
    assert!(url_text.contains("github.com/divagr18/ctx/issues/42"));
    assert!(!url_text.contains("secret123"));
}
