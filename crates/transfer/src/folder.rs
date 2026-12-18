//! Isolated legacy v2 trusted-folder share adapter (Phase 5.1).
//!
//! Preserves exact v2 filenames (Argon2id-derived locator), AEAD encryption with bound metadata
//! AAD, private staging, TTL verification, and atomic rename claim semantics. Never performs any
//! network I/O and never silently falls back to internet transfer.

use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use chrono::{DateTime, Duration, Utc};
use ctx_protocol::alias::generate_alias;
use ctx_protocol::error::{ErrorCode, ProtocolError};
use ctx_store::bundle::{export_ctxpack, import_ctxpack, ExportOptions, ImportMode};
use ctx_store::crypto::length_prefixed_aad;
use ctx_store::vault::{CapsuleSummary, VaultStore};
use hkdf::Hkdf;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use uuid::Uuid;

/// Sealed one-time share envelope stored in a trusted folder (v2 format).
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ShareEnvelopeFile {
    version: u32,
    sender_host: String,
    item_count: usize,
    expires_at: DateTime<Utc>,
    salt_hex: String,
    nonce_hex: String,
    ciphertext_b64: String,
}

/// Summary returned when a trusted-folder share is created.
#[derive(Debug)]
pub struct FolderShareCreated {
    pub share_code: String,
    pub expires_in_minutes: i64,
    pub item_count: usize,
    pub envelope_path: PathBuf,
}

/// Summary returned when a trusted-folder share is received and imported.
#[derive(Debug)]
pub struct FolderShareReceived {
    pub sender_host: String,
    pub item_count: usize,
    pub capsule: CapsuleSummary,
}

/// Returns the default local trusted-folder share directory (`CTX_SHARE_DIR` or `%LOCALAPPDATA%\ctx\shares`).
pub fn default_folder_share_dir() -> PathBuf {
    if let Ok(custom) = std::env::var("CTX_SHARE_DIR") {
        if !custom.is_empty() {
            return PathBuf::from(custom);
        }
    }
    std::env::var_os("LOCALAPPDATA")
        .map_or_else(|| PathBuf::from(".ctx-vault"), PathBuf::from)
        .join("ctx")
        .join("shares")
}

/// Checks whether a string looks like a legacy 3-word folder share code (`word.word.word`).
pub fn looks_like_three_word_code(s: &str) -> bool {
    let trimmed = s.trim();
    if trimmed.contains(char::is_whitespace) {
        return false;
    }
    let parts: Vec<&str> = trimmed.split('.').collect();
    if parts.len() != 3 {
        return false;
    }
    parts.iter().all(|p| {
        !p.is_empty()
            && p.len() <= 24
            && p.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    })
}

fn share_locator(dir: &Path, code: &str) -> Result<(PathBuf, [u8; 32]), ProtocolError> {
    let mut secret = [0; 32];
    argon2::Argon2::default()
        .hash_password_into(code.as_bytes(), b"ctx:folder-share:v2", &mut secret)
        .map_err(|_| ProtocolError::new(ErrorCode::InternalError, "share derivation failed"))?;
    let locator = hex::encode(derive_share_key(&secret, b"ctx:locator:v2"));
    Ok((dir.join(format!("{locator}.ctxshare")), secret))
}

fn share_aad(env: &ShareEnvelopeFile) -> Vec<u8> {
    length_prefixed_aad(&[
        "ctx:share:v2",
        &env.sender_host,
        &env.item_count.to_string(),
        &env.expires_at.to_rfc3339(),
    ])
}

fn private_staging() -> Result<tempfile::TempDir, ProtocolError> {
    tempfile::tempdir().map_err(|e| {
        ProtocolError::new(ErrorCode::StorageUnavailable, format!("local staging: {e}"))
    })
}

fn derive_share_key(secret: &[u8], salt: &[u8]) -> [u8; 32] {
    let hk = Hkdf::<Sha256>::new(Some(salt), secret);
    let mut key = [0u8; 32];
    hk.expand(b"ctx:share-envelope:v2", &mut key)
        .expect("32-byte HKDF");
    key
}

/// Creates a v2 trusted-folder share envelope with a 3-word code and atomic no-clobber publish.
pub fn create_folder_share(
    store: &VaultStore,
    capsule_id: &str,
    revision: &str,
    share_dir: &Path,
    ttl_minutes: i64,
) -> Result<FolderShareCreated, ProtocolError> {
    if !(1..=1440).contains(&ttl_minutes) {
        return Err(ProtocolError::new(
            ErrorCode::InvalidRequest,
            "share TTL must be between 1 and 1440 minutes",
        ));
    }
    fs::create_dir_all(share_dir).map_err(|e| {
        ProtocolError::new(ErrorCode::StorageUnavailable, format!("share dir: {e}"))
    })?;

    let staging = private_staging()?;
    let tmp_pack = staging.path().join("export.ctxpack");
    let report = export_ctxpack(
        store,
        capsule_id,
        &tmp_pack,
        &ExportOptions {
            revision: Some(revision.to_owned()),
            ..ExportOptions::default()
        },
    )?;
    let pack_bytes = fs::read(&tmp_pack).map_err(|e| {
        ProtocolError::new(ErrorCode::StorageUnavailable, format!("read pack: {e}"))
    })?;
    let _ = fs::remove_file(&tmp_pack);

    let (share_code, envelope_path, secret) = loop {
        let code = generate_alias();
        let (path, secret) = share_locator(share_dir, &code)?;
        if !path.exists() {
            break (code, path, secret);
        }
    };

    let mut salt = [0u8; 16];
    let mut nonce = [0u8; 12];
    rand::rng().fill_bytes(&mut salt);
    rand::rng().fill_bytes(&mut nonce);

    let sender_host = std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_else(|_| "local device".to_string());

    let mut env = ShareEnvelopeFile {
        version: 2,
        sender_host,
        item_count: report.node_count,
        expires_at: Utc::now() + Duration::minutes(ttl_minutes),
        salt_hex: hex::encode(salt),
        nonce_hex: hex::encode(nonce),
        ciphertext_b64: String::new(),
    };
    let key = derive_share_key(&secret, &salt);
    let aad = share_aad(&env);
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&key));
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: &pack_bytes,
                aad: &aad,
            },
        )
        .map_err(|_| ProtocolError::new(ErrorCode::InternalError, "share encrypt failed"))?;

    env.ciphertext_b64 = STANDARD.encode(ciphertext);
    let body = serde_json::to_string_pretty(&env)
        .map_err(|e| ProtocolError::new(ErrorCode::InternalError, format!("share encode: {e}")))?;
    let mut staged = tempfile::NamedTempFile::new_in(share_dir).map_err(|e| {
        ProtocolError::new(ErrorCode::StorageUnavailable, format!("stage share: {e}"))
    })?;
    staged.write_all(body.as_bytes()).map_err(|e| {
        ProtocolError::new(ErrorCode::StorageUnavailable, format!("write share: {e}"))
    })?;

    staged.persist_noclobber(&envelope_path).map_err(|e| {
        ProtocolError::new(ErrorCode::StorageUnavailable, format!("publish share: {e}"))
    })?;
    Ok(FolderShareCreated {
        share_code,
        expires_in_minutes: ttl_minutes,
        item_count: report.node_count,
        envelope_path,
    })
}

/// Claims, decrypts, verifies, and atomically consumes a v2 trusted-folder share envelope.
pub fn receive_folder_share(
    store: &VaultStore,
    share_code: &str,
    share_dir: &Path,
) -> Result<FolderShareReceived, ProtocolError> {
    let code = share_code.trim().to_ascii_lowercase();
    if !looks_like_three_word_code(&code) {
        return Err(ProtocolError::new(
            ErrorCode::InvalidRequest,
            "folder share code must be three words (e.g. amber.velvet.north)",
        ));
    }
    let (envelope_path, secret) = share_locator(share_dir, &code)?;
    let raw = fs::read_to_string(&envelope_path).map_err(|_| {
        ProtocolError::new(
            ErrorCode::NotFound,
            format!("share '{code}' not found or already claimed"),
        )
    })?;
    let env: ShareEnvelopeFile = serde_json::from_str(&raw)
        .map_err(|_| ProtocolError::new(ErrorCode::IntegrityMismatch, "corrupt share envelope"))?;

    if env.version != 2 {
        return Err(ProtocolError::new(
            ErrorCode::IntegrityMismatch,
            "unsupported share version",
        ));
    }

    let salt_vec = hex::decode(&env.salt_hex)
        .map_err(|_| ProtocolError::new(ErrorCode::IntegrityMismatch, "invalid share salt"))?;
    let nonce_vec = hex::decode(&env.nonce_hex)
        .map_err(|_| ProtocolError::new(ErrorCode::IntegrityMismatch, "invalid share nonce"))?;
    let salt: [u8; 16] = salt_vec.try_into().map_err(|_| {
        ProtocolError::new(ErrorCode::IntegrityMismatch, "invalid share salt length")
    })?;
    let nonce: [u8; 12] = nonce_vec.try_into().map_err(|_| {
        ProtocolError::new(ErrorCode::IntegrityMismatch, "invalid share nonce length")
    })?;
    let ct = STANDARD.decode(&env.ciphertext_b64).map_err(|_| {
        ProtocolError::new(ErrorCode::IntegrityMismatch, "invalid share ciphertext")
    })?;

    let key = derive_share_key(&secret, &salt);
    let aad = share_aad(&env);
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&key));
    let pack_bytes = cipher
        .decrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: &ct,
                aad: &aad,
            },
        )
        .map_err(|_| {
            ProtocolError::new(ErrorCode::IntegrityMismatch, "share authentication failed")
        })?;

    if Utc::now() >= env.expires_at {
        let _ = fs::remove_file(&envelope_path);
        return Err(ProtocolError::new(ErrorCode::Unauthorized, "share expired"));
    }

    let staging = private_staging()?;
    let tmp_pack = staging.path().join("import.ctxpack");
    fs::write(&tmp_pack, &pack_bytes).map_err(|e| {
        ProtocolError::new(ErrorCode::StorageUnavailable, format!("stage recv: {e}"))
    })?;

    let claim = share_dir.join(format!(".{}.ctxshare", Uuid::now_v7().simple()));
    fs::rename(&envelope_path, &claim).map_err(|e| {
        ProtocolError::new(
            ErrorCode::StorageUnavailable,
            format!("share already claimed or unavailable: {e}"),
        )
    })?;
    let report = match import_ctxpack(store, &tmp_pack, ImportMode::Fork, "local", None) {
        Ok(report) => report,
        Err(err) => {
            if !envelope_path.exists() {
                let _ = fs::rename(&claim, &envelope_path);
            }
            return Err(err);
        }
    };
    let _ = fs::remove_file(&claim);

    Ok(FolderShareReceived {
        sender_host: env.sender_host,
        item_count: env.item_count,
        capsule: report.capsule,
    })
}
