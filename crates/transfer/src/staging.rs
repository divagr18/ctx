//! Private per-session staging directories, bounded streaming writes, and symlink-safe cleanup
//! (Phase 2.3 & 4.3).

use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use ctx_protocol::error::{ErrorCode, ProtocolError};
use sha2::{Digest, Sha256};
use uuid::Uuid;

const STAGING_PREFIX: &str = "ctx-transfer-stage-";

/// RAII private staging directory with restrictive permissions and automatic cleanup on drop.
#[derive(Debug)]
pub struct PrivateStagingDir {
    path: PathBuf,
}

impl PrivateStagingDir {
    /// Creates a brand-new per-session staging directory outside synchronized/shared locations.
    pub fn create(base_parent: Option<&Path>) -> Result<Self, ProtocolError> {
        let root = base_parent.map_or_else(default_staging_root, Path::to_path_buf);
        fs::create_dir_all(&root).map_err(|e| {
            ProtocolError::new(
                ErrorCode::StorageUnavailable,
                format!("create staging root: {e}"),
            )
        })?;
        let dir = root.join(format!("{STAGING_PREFIX}{}", Uuid::now_v7().simple()));
        fs::create_dir(&dir).map_err(|e| {
            ProtocolError::new(
                ErrorCode::StorageUnavailable,
                format!("create staging session dir: {e}"),
            )
        })?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
        }

        Ok(Self { path: dir })
    }

    /// Returns the path of this private staging directory.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Returns a generated bundle path inside this staging directory.
    pub fn bundle_path(&self, filename: &str) -> PathBuf {
        self.path.join(filename)
    }
}

impl Drop for PrivateStagingDir {
    fn drop(&mut self) {
        let _ = remove_dir_no_symlink_follow(&self.path);
    }
}

/// Default local, non-synchronized staging root directory.
pub fn default_staging_root() -> PathBuf {
    std::env::temp_dir().join("ctx-transfer-staging")
}

/// Cleans up abandoned staging directories older than `max_age` without ever following symlinks.
pub fn sweep_abandoned_staging(base_parent: Option<&Path>, max_age: Duration) -> usize {
    let root = base_parent.map_or_else(default_staging_root, Path::to_path_buf);
    let Ok(entries) = fs::read_dir(&root) else {
        return 0;
    };
    let now = SystemTime::now();
    let mut removed = 0usize;
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if !name.starts_with(STAGING_PREFIX) {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_dir() {
            continue;
        }
        let stale = meta
            .modified()
            .ok()
            .and_then(|m| now.duration_since(m).ok())
            .is_some_and(|age| age >= max_age);
        if stale && remove_dir_no_symlink_follow(&path).is_ok() {
            removed += 1;
        }
    }
    removed
}

fn remove_dir_no_symlink_follow(dir: &Path) -> std::io::Result<()> {
    let meta = match fs::symlink_metadata(dir) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    if meta.file_type().is_symlink() {
        return Ok(());
    }
    if meta.is_dir() {
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let path = entry.path();
            let emeta = fs::symlink_metadata(&path)?;
            if emeta.file_type().is_symlink() {
                fs::remove_file(&path)?;
            } else if emeta.is_dir() {
                remove_dir_no_symlink_follow(&path)?;
            } else {
                fs::remove_file(&path)?;
            }
        }
        fs::remove_dir(dir)?;
    }
    Ok(())
}

/// Bounded streaming writer for incoming encrypted `.ctxpack` chunks.
///
/// Never allocates buffers from peer-declared sizes; rejects excess bytes immediately and computes
/// an incremental SHA-256 digest while writing to disk.
#[derive(Debug)]
pub struct BoundedBundleWriter {
    file: File,
    path: PathBuf,
    declared_bytes: u64,
    max_allowed_bytes: u64,
    written_bytes: u64,
    hasher: Sha256,
}

impl BoundedBundleWriter {
    /// Opens a staged bundle file for bounded streaming writes.
    pub fn create(
        path: PathBuf,
        declared_bytes: u64,
        max_allowed_bytes: u64,
    ) -> Result<Self, ProtocolError> {
        if declared_bytes == 0 || declared_bytes > max_allowed_bytes {
            return Err(ProtocolError::new(
                ErrorCode::LimitExceeded,
                format!(
                    "offered transfer size ({declared_bytes} bytes) is outside allowed limit (1..={max_allowed_bytes} bytes)"
                ),
            ));
        }
        let file = File::create(&path).map_err(|e| {
            ProtocolError::new(
                ErrorCode::StorageUnavailable,
                format!("create staged bundle file: {e}"),
            )
        })?;
        Ok(Self {
            file,
            path,
            declared_bytes,
            max_allowed_bytes,
            written_bytes: 0,
            hasher: Sha256::new(),
        })
    }

    /// Appends one chunk, failing closed if written bytes exceed either declared or hard limit.
    pub fn write_chunk(&mut self, bytes: &[u8]) -> Result<u64, ProtocolError> {
        let next = self.written_bytes.saturating_add(bytes.len() as u64);
        if next > self.declared_bytes || next > self.max_allowed_bytes {
            return Err(ProtocolError::new(
                ErrorCode::LimitExceeded,
                "peer sent more bytes than declared in offer",
            ));
        }
        self.file.write_all(bytes).map_err(|e| {
            ProtocolError::new(
                ErrorCode::StorageUnavailable,
                format!("write staged chunk: {e}"),
            )
        })?;
        self.hasher.update(bytes);
        self.written_bytes = next;
        Ok(self.written_bytes)
    }

    /// Flushes and syncs the staged file, verifying exact byte count and SHA-256 digest.
    pub fn finish(
        mut self,
        expected_sha256: &str,
    ) -> Result<(PathBuf, u64, String), ProtocolError> {
        if self.written_bytes != self.declared_bytes {
            return Err(ProtocolError::new(
                ErrorCode::IntegrityMismatch,
                format!(
                    "truncated transfer: received {} of {} bytes",
                    self.written_bytes, self.declared_bytes
                ),
            ));
        }
        self.file.flush().map_err(|e| {
            ProtocolError::new(
                ErrorCode::StorageUnavailable,
                format!("flush staged bundle: {e}"),
            )
        })?;
        self.file.sync_all().map_err(|e| {
            ProtocolError::new(
                ErrorCode::StorageUnavailable,
                format!("sync staged bundle: {e}"),
            )
        })?;
        let actual_digest = format!("sha256:{}", hex::encode(self.hasher.finalize()));
        if actual_digest != expected_sha256 {
            return Err(ProtocolError::new(
                ErrorCode::IntegrityMismatch,
                "received bundle digest does not match authenticated offer",
            ));
        }
        Ok((self.path, self.written_bytes, actual_digest))
    }
}
