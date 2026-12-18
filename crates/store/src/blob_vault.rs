use std::collections::HashSet;
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use ctx_protocol::error::{ErrorCode, ProtocolError};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::crypto::{length_prefixed_aad, KeyDomain, VaultKeyring};

const WINDOWS_RESERVED_STEMS: &[&str] = &[
    "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
    "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];

/// Strictly validates a blob `object_id` against path traversal, separators, and Windows device names.
pub fn validate_object_id(object_id: &str) -> Result<(), ProtocolError> {
    if object_id.is_empty()
        || object_id.len() > 128
        || object_id == "."
        || object_id == ".."
        || !object_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(ProtocolError::new(
            ErrorCode::InvalidRequest,
            format!("unsafe or invalid object_id '{object_id}'"),
        ));
    }
    let stem = object_id
        .split('.')
        .next()
        .unwrap_or("")
        .trim_end()
        .to_ascii_uppercase();
    if WINDOWS_RESERVED_STEMS.contains(&stem.as_str()) {
        return Err(ProtocolError::new(
            ErrorCode::InvalidRequest,
            format!("object_id '{object_id}' uses a Windows reserved device name"),
        ));
    }
    Ok(())
}

/// Result of staging, verifying, and durably publishing an encrypted payload object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublishedBlob {
    pub object_id: String,
    pub digest: String,
    pub size: u64,
    pub key_version: u32,
}

/// Encrypted on-disk payload blob store with atomic staging and orphan reclamation.
///
/// On-disk filenames are opaque UUIDs (`objects/<object_id>.enc`), never plaintext digests,
/// ensuring plaintext hashes remain exclusively inside the encrypted vault database.
#[derive(Debug, Clone)]
pub struct BlobVault {
    staging_dir: PathBuf,
    objects_dir: PathBuf,
}

impl BlobVault {
    pub fn open(vault_root: &Path) -> Result<Self, ProtocolError> {
        let staging_dir = vault_root.join("staging");
        let objects_dir = vault_root.join("objects");
        fs::create_dir_all(&staging_dir).map_err(|e| {
            ProtocolError::new(
                ErrorCode::StorageUnavailable,
                format!("failed to create staging dir: {e}"),
            )
        })?;
        fs::create_dir_all(&objects_dir).map_err(|e| {
            ProtocolError::new(
                ErrorCode::StorageUnavailable,
                format!("failed to create objects dir: {e}"),
            )
        })?;
        Ok(Self {
            staging_dir,
            objects_dir,
        })
    }

    pub fn staging_dir(&self) -> &Path {
        &self.staging_dir
    }

    pub fn objects_dir(&self) -> &Path {
        &self.objects_dir
    }

    pub fn object_path(&self, object_id: &str) -> PathBuf {
        self.objects_dir.join(format!("{object_id}.enc"))
    }

    fn checked_object_path(&self, object_id: &str) -> Result<PathBuf, ProtocolError> {
        validate_object_id(object_id)?;
        Ok(self.objects_dir.join(format!("{object_id}.enc")))
    }

    fn blob_aad(capsule_id: &str, object_id: &str) -> Vec<u8> {
        length_prefixed_aad(&["ctx:blob:v1", capsule_id, object_id])
    }

    /// Encrypts `bytes` into `staging/`, fsyncs, verifies length & SHA-256 by reading back,
    /// then atomically publishes into `objects/`.
    pub fn stage_verify_publish(
        &self,
        capsule_id: &str,
        bytes: &[u8],
        keyring: &VaultKeyring,
    ) -> Result<PublishedBlob, ProtocolError> {
        let object_id = format!("obj-{}", Uuid::now_v7().simple());
        self.stage_verify_publish_with_id(capsule_id, &object_id, bytes, keyring)
    }

    /// Same as [`stage_verify_publish`] with a caller-provided safe object ID (used during restore).
    pub fn stage_verify_publish_with_id(
        &self,
        capsule_id: &str,
        object_id: &str,
        bytes: &[u8],
        keyring: &VaultKeyring,
    ) -> Result<PublishedBlob, ProtocolError> {
        validate_object_id(object_id)?;
        let expected_digest = format!("sha256:{}", hex::encode(Sha256::digest(bytes)));
        let expected_size = bytes.len() as u64;
        let aad = Self::blob_aad(capsule_id, object_id);
        let encrypted = keyring.encrypt(KeyDomain::Object, &aad, bytes)?;
        let key_version = keyring.active_version();

        let staged_path = self.staging_dir.join(format!("{object_id}.tmp"));
        {
            let mut file = File::create(&staged_path).map_err(|e| {
                ProtocolError::new(
                    ErrorCode::StorageUnavailable,
                    format!("failed to create staging blob: {e}"),
                )
            })?;
            file.write_all(&encrypted).map_err(|e| {
                let _ = fs::remove_file(&staged_path);
                ProtocolError::new(
                    ErrorCode::StorageUnavailable,
                    format!("failed to write staging blob: {e}"),
                )
            })?;
            file.sync_all().map_err(|e| {
                let _ = fs::remove_file(&staged_path);
                ProtocolError::new(
                    ErrorCode::StorageUnavailable,
                    format!("failed to fsync staging blob: {e}"),
                )
            })?;
        }

        // Verify staged ciphertext decrypts and matches digest + length before publishing.
        let staged_raw = fs::read(&staged_path).map_err(|e| {
            let _ = fs::remove_file(&staged_path);
            ProtocolError::new(
                ErrorCode::StorageUnavailable,
                format!("failed to read back staged blob: {e}"),
            )
        })?;
        let decrypted = keyring
            .decrypt(KeyDomain::Object, &aad, &staged_raw)
            .inspect_err(|_| {
                let _ = fs::remove_file(&staged_path);
            })?;
        let verified_digest = format!("sha256:{}", hex::encode(Sha256::digest(&decrypted)));
        if decrypted.len() as u64 != expected_size || verified_digest != expected_digest {
            let _ = fs::remove_file(&staged_path);
            return Err(ProtocolError::new(
                ErrorCode::IntegrityMismatch,
                "staged blob failed post-write digest/size verification",
            ));
        }

        let final_path = self.object_path(object_id);
        fs::rename(&staged_path, &final_path).map_err(|e| {
            let _ = fs::remove_file(&staged_path);
            ProtocolError::new(
                ErrorCode::StorageUnavailable,
                format!("failed to publish staged blob: {e}"),
            )
        })?;

        Ok(PublishedBlob {
            object_id: object_id.to_string(),
            digest: expected_digest,
            size: expected_size,
            key_version,
        })
    }

    /// Reads, decrypts, and verifies an object's length and SHA-256 digest.
    pub fn read_and_verify(
        &self,
        capsule_id: &str,
        object_id: &str,
        expected_digest: &str,
        expected_size: u64,
        keyring: &VaultKeyring,
    ) -> Result<Vec<u8>, ProtocolError> {
        let path = self.checked_object_path(object_id)?;
        let raw = fs::read(&path).map_err(|_| {
            ProtocolError::new(
                ErrorCode::IntegrityMismatch,
                format!("missing payload object '{object_id}'"),
            )
        })?;

        let aad = Self::blob_aad(capsule_id, object_id);
        let plaintext = keyring.decrypt(KeyDomain::Object, &aad, &raw)?;
        let actual_digest = format!("sha256:{}", hex::encode(Sha256::digest(&plaintext)));
        if plaintext.len() as u64 != expected_size || actual_digest != expected_digest {
            return Err(ProtocolError::new(
                ErrorCode::IntegrityMismatch,
                format!("payload object '{object_id}' digest/length mismatch"),
            ));
        }
        Ok(plaintext)
    }

    /// Re-encrypts an existing object under the active key version during key rotation.
    pub fn reencrypt_object(
        &self,
        capsule_id: &str,
        object_id: &str,
        expected_digest: &str,
        expected_size: u64,
        keyring: &VaultKeyring,
    ) -> Result<u32, ProtocolError> {
        validate_object_id(object_id)?;
        let plaintext = self.read_and_verify(
            capsule_id,
            object_id,
            expected_digest,
            expected_size,
            keyring,
        )?;
        let aad = Self::blob_aad(capsule_id, object_id);
        let encrypted = keyring.encrypt(KeyDomain::Object, &aad, &plaintext)?;
        let staged = self.staging_dir.join(format!("{object_id}.rotate.tmp"));
        {
            let mut file = File::create(&staged).map_err(|e| {
                ProtocolError::new(
                    ErrorCode::StorageUnavailable,
                    format!("failed to stage rotated blob: {e}"),
                )
            })?;
            file.write_all(&encrypted).map_err(|e| {
                let _ = fs::remove_file(&staged);
                ProtocolError::new(
                    ErrorCode::StorageUnavailable,
                    format!("failed to write rotated blob: {e}"),
                )
            })?;
            file.sync_all().map_err(|e| {
                let _ = fs::remove_file(&staged);
                ProtocolError::new(
                    ErrorCode::StorageUnavailable,
                    format!("failed to fsync rotated blob: {e}"),
                )
            })?;
        }
        let final_path = self.object_path(object_id);
        // On Windows, rename does not always overwrite an existing file cleanly via std::fs::rename
        // across all filesystems; remove after durable staging and rename immediately.
        let backup_old = self.staging_dir.join(format!("{object_id}.old.bak"));
        if final_path.exists() {
            let _ = fs::remove_file(&backup_old);
            fs::rename(&final_path, &backup_old).map_err(|e| {
                let _ = fs::remove_file(&staged);
                ProtocolError::new(
                    ErrorCode::StorageUnavailable,
                    format!("failed to swap rotated blob: {e}"),
                )
            })?;
        }
        if let Err(e) = fs::rename(&staged, &final_path) {
            let _ = fs::rename(&backup_old, &final_path);
            let _ = fs::remove_file(&staged);
            return Err(ProtocolError::new(
                ErrorCode::StorageUnavailable,
                format!("failed to commit rotated blob: {e}"),
            ));
        }
        let _ = fs::remove_file(&backup_old);
        Ok(keyring.active_version())
    }

    /// Removes a single object file if present.
    pub fn remove_object(&self, object_id: &str) -> Result<(), ProtocolError> {
        let path = self.checked_object_path(object_id)?;
        if path.exists() {
            fs::remove_file(&path).map_err(|e| {
                ProtocolError::new(
                    ErrorCode::StorageUnavailable,
                    format!("failed to remove blob '{object_id}': {e}"),
                )
            })?;
        }
        Ok(())
    }

    /// Reclaims abandoned staging files and unreferenced object blobs older than `grace_period`.
    pub fn reclaim_orphans(
        &self,
        referenced_object_ids: &HashSet<String>,
        grace_period: Duration,
    ) -> Result<usize, ProtocolError> {
        let now = SystemTime::now();
        let mut removed = 0usize;

        for dir in [&self.staging_dir, &self.objects_dir] {
            let entries = fs::read_dir(dir).map_err(|e| {
                ProtocolError::new(
                    ErrorCode::StorageUnavailable,
                    format!("failed to scan dir for GC: {e}"),
                )
            })?;
            for entry in entries {
                let entry = entry.map_err(|e| {
                    ProtocolError::new(
                        ErrorCode::StorageUnavailable,
                        format!("failed to inspect dir entry: {e}"),
                    )
                })?;
                let path = entry.path();
                if !path.is_file() {
                    continue;
                }

                let is_staging = dir == &self.staging_dir;
                let is_orphan = if is_staging {
                    true
                } else {
                    let stem = path
                        .file_stem()
                        .and_then(|s| s.to_str())
                        .unwrap_or_default();
                    !referenced_object_ids.contains(stem)
                };

                if !is_orphan {
                    continue;
                }

                let age_ok = if grace_period.is_zero() {
                    true
                } else if let Ok(meta) = entry.metadata() {
                    meta.modified()
                        .ok()
                        .and_then(|m| now.duration_since(m).ok())
                        .is_some_and(|age| age >= grace_period)
                } else {
                    false
                };

                if age_ok && fs::remove_file(&path).is_ok() {
                    removed += 1;
                }
            }
        }

        Ok(removed)
    }
}
