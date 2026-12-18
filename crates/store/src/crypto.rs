use std::collections::HashMap;
use std::fmt;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use argon2::Argon2;
use ctx_protocol::error::{ErrorCode, ProtocolError};
use hkdf::Hkdf;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Builds a collision-free, length-prefixed Associated Authenticated Data (AAD) buffer.
pub fn length_prefixed_aad(parts: &[&str]) -> Vec<u8> {
    let total: usize = parts.iter().map(|p| 4 + p.len()).sum();
    let mut out = Vec::with_capacity(total);
    for p in parts {
        out.extend_from_slice(&(p.len() as u32).to_be_bytes());
        out.extend_from_slice(p.as_bytes());
    }
    out
}

/// 256-bit vault master key zeroized on drop.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct VaultMasterKey([u8; 32]);

impl fmt::Debug for VaultMasterKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("VaultMasterKey([REDACTED])")
    }
}

impl VaultMasterKey {
    pub fn generate() -> Self {
        let mut bytes = [0u8; 32];
        rand::rng().fill_bytes(&mut bytes);
        Self(bytes)
    }

    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Derives separate database and object encryption subkeys using HKDF-SHA256.
    pub fn derive_subkeys(&self, key_version: u32) -> VaultSubkeys {
        let salt = format!("ctx-vault-hkdf-v{key_version}");
        let hk = Hkdf::<Sha256>::new(Some(salt.as_bytes()), &self.0);

        let mut db_key = [0u8; 32];
        let mut object_key = [0u8; 32];
        hk.expand(b"ctx:sqlite-db-key:v1", &mut db_key)
            .expect("32-byte HKDF expand cannot fail");
        hk.expand(b"ctx:blob-object-key:v1", &mut object_key)
            .expect("32-byte HKDF expand cannot fail");

        VaultSubkeys {
            version: key_version,
            db_key,
            object_key,
        }
    }
}

/// Separate database and payload object keys for a single key version.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct VaultSubkeys {
    pub version: u32,
    db_key: [u8; 32],
    object_key: [u8; 32],
}

impl fmt::Debug for VaultSubkeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultSubkeys")
            .field("version", &self.version)
            .field("db_key", &"[REDACTED]")
            .field("object_key", &"[REDACTED]")
            .finish()
    }
}

/// Which derived key domain to use for an AEAD operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyDomain {
    Database,
    Object,
}

/// Versioned key envelope persisted in `SQLite` (`key_envelopes` table).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KeyEnvelopeRecord {
    pub version: u32,
    pub protector_kind: String,
    pub wrapped_master_key: Vec<u8>,
    pub created_at: String,
    pub active: bool,
}

/// Multi-version in-memory keyring supporting transparent key rotation.
#[derive(Clone)]
pub struct VaultKeyring {
    active_version: u32,
    versions: HashMap<u32, VaultSubkeys>,
}

impl fmt::Debug for VaultKeyring {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultKeyring")
            .field("active_version", &self.active_version)
            .field("version_count", &self.versions.len())
            .finish()
    }
}

impl VaultKeyring {
    pub fn new(initial_version: u32, master: &VaultMasterKey) -> Self {
        let mut versions = HashMap::new();
        versions.insert(initial_version, master.derive_subkeys(initial_version));
        Self {
            active_version: initial_version,
            versions,
        }
    }

    pub fn insert_version(&mut self, version: u32, master: &VaultMasterKey, make_active: bool) {
        self.versions
            .insert(version, master.derive_subkeys(version));
        if make_active {
            self.active_version = version;
        }
    }

    pub fn active_version(&self) -> u32 {
        self.active_version
    }

    pub fn key_for(&self, version: u32, domain: KeyDomain) -> Result<&[u8; 32], ProtocolError> {
        let sub = self.versions.get(&version).ok_or_else(|| {
            ProtocolError::new(
                ErrorCode::StorageUnavailable,
                format!("missing vault key version {version}"),
            )
        })?;
        Ok(match domain {
            KeyDomain::Database => &sub.db_key,
            KeyDomain::Object => &sub.object_key,
        })
    }

    /// Encrypts plaintext under the active key version for `domain`, binding `aad`.
    /// Wire layout: `[version: u32 BE][nonce: 12 bytes][ciphertext + 16-byte GCM tag]`.
    pub fn encrypt(
        &self,
        domain: KeyDomain,
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, ProtocolError> {
        let ver = self.active_version;
        let key_bytes = self.key_for(ver, domain)?;
        let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(key_bytes));

        let mut nonce_bytes = [0u8; 12];
        rand::rng().fill_bytes(&mut nonce_bytes);
        let nonce = Nonce::from_slice(&nonce_bytes);

        let ct = cipher
            .encrypt(
                nonce,
                Payload {
                    msg: plaintext,
                    aad,
                },
            )
            .map_err(|_| ProtocolError::new(ErrorCode::InternalError, "AEAD encryption failed"))?;

        let mut out = Vec::with_capacity(4 + 12 + ct.len());
        out.extend_from_slice(&ver.to_be_bytes());
        out.extend_from_slice(&nonce_bytes);
        out.extend_from_slice(&ct);
        Ok(out)
    }

    /// Decrypts a versioned AEAD envelope, validating key version, tag, and AAD.
    pub fn decrypt(
        &self,
        domain: KeyDomain,
        aad: &[u8],
        envelope: &[u8],
    ) -> Result<Vec<u8>, ProtocolError> {
        if envelope.len() < 4 + 12 + 16 {
            return Err(ProtocolError::new(
                ErrorCode::IntegrityMismatch,
                "truncated AEAD ciphertext envelope",
            ));
        }
        let ver = u32::from_be_bytes([envelope[0], envelope[1], envelope[2], envelope[3]]);
        let nonce = Nonce::from_slice(&envelope[4..16]);
        let ct = &envelope[16..];

        let key_bytes = self.key_for(ver, domain)?;
        let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(key_bytes));
        cipher
            .decrypt(nonce, Payload { msg: ct, aad })
            .map_err(|_| {
                ProtocolError::new(
                    ErrorCode::IntegrityMismatch,
                    "AEAD authentication tag or AAD verification failed",
                )
            })
    }

    /// Reads the key version header from an AEAD envelope without decrypting.
    pub fn envelope_version(envelope: &[u8]) -> Result<u32, ProtocolError> {
        if envelope.len() < 4 {
            return Err(ProtocolError::new(
                ErrorCode::IntegrityMismatch,
                "truncated AEAD envelope header",
            ));
        }
        Ok(u32::from_be_bytes([
            envelope[0],
            envelope[1],
            envelope[2],
            envelope[3],
        ]))
    }
}

/// Abstraction over platform keystore (Windows DPAPI) or recovery passphrase protection.
pub trait KeyProtector: Send + Sync + fmt::Debug {
    fn kind(&self) -> &'static str;
    fn wrap(&self, plaintext: &[u8]) -> Result<Vec<u8>, ProtocolError>;
    fn unwrap(&self, ciphertext: &[u8]) -> Result<Vec<u8>, ProtocolError>;
}

/// Passphrase-derived Argon2id + AES-256-GCM protector for device-independent encrypted backups
/// and portable vaults.
#[derive(Clone)]
pub struct PassphraseKeyProtector {
    passphrase: Zeroizing<String>,
    /// Optional reduced-cost mode for automated tests only.
    fast_kdf: bool,
}

impl fmt::Debug for PassphraseKeyProtector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PassphraseKeyProtector")
            .field("passphrase", &"[REDACTED]")
            .field("fast_kdf", &self.fast_kdf)
            .finish()
    }
}

impl PassphraseKeyProtector {
    pub fn new(passphrase: impl Into<String>) -> Self {
        Self {
            passphrase: Zeroizing::new(passphrase.into()),
            fast_kdf: false,
        }
    }

    /// Creates a fast-KDF protector intended strictly for unit/integration tests.
    pub fn for_testing(passphrase: impl Into<String>) -> Self {
        Self {
            passphrase: Zeroizing::new(passphrase.into()),
            fast_kdf: true,
        }
    }

    fn derive_wrapping_key(&self, salt: &[u8; 16]) -> Result<[u8; 32], ProtocolError> {
        let mut out = [0u8; 32];
        let argon2 = if self.fast_kdf {
            let params = argon2::Params::new(1024, 1, 1, Some(32)).map_err(|_| {
                ProtocolError::new(ErrorCode::InternalError, "invalid Argon2 test params")
            })?;
            Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params)
        } else {
            // OWASP-aligned interactive recovery parameters (64 MiB, 3 iterations, 1 lane).
            let params = argon2::Params::new(65_536, 3, 1, Some(32)).map_err(|_| {
                ProtocolError::new(ErrorCode::InternalError, "invalid Argon2 params")
            })?;
            Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params)
        };
        argon2
            .hash_password_into(self.passphrase.as_bytes(), salt, &mut out)
            .map_err(|_| {
                ProtocolError::new(ErrorCode::InternalError, "Argon2 derivation failed")
            })?;
        Ok(out)
    }
}

impl KeyProtector for PassphraseKeyProtector {
    fn kind(&self) -> &'static str {
        "argon2id-aes256gcm-v1"
    }

    fn wrap(&self, plaintext: &[u8]) -> Result<Vec<u8>, ProtocolError> {
        let mut salt = [0u8; 16];
        let mut nonce_bytes = [0u8; 12];
        rand::rng().fill_bytes(&mut salt);
        rand::rng().fill_bytes(&mut nonce_bytes);

        let mut kek = self.derive_wrapping_key(&salt)?;
        let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&kek));
        kek.zeroize();

        let ct = cipher
            .encrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: plaintext,
                    aad: b"ctx:key-wrap:argon2id-v1",
                },
            )
            .map_err(|_| ProtocolError::new(ErrorCode::InternalError, "key wrap failed"))?;

        let mut out = Vec::with_capacity(16 + 12 + ct.len());
        out.extend_from_slice(&salt);
        out.extend_from_slice(&nonce_bytes);
        out.extend_from_slice(&ct);
        Ok(out)
    }

    fn unwrap(&self, ciphertext: &[u8]) -> Result<Vec<u8>, ProtocolError> {
        if ciphertext.len() < 16 + 12 + 16 {
            return Err(ProtocolError::new(
                ErrorCode::Unauthorized,
                "invalid wrapped key payload",
            ));
        }
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&ciphertext[0..16]);
        let nonce = Nonce::from_slice(&ciphertext[16..28]);
        let ct = &ciphertext[28..];

        let mut kek = self.derive_wrapping_key(&salt)?;
        let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&kek));
        kek.zeroize();

        cipher
            .decrypt(
                nonce,
                Payload {
                    msg: ct,
                    aad: b"ctx:key-wrap:argon2id-v1",
                },
            )
            .map_err(|_| {
                ProtocolError::new(
                    ErrorCode::Unauthorized,
                    "failed to unwrap key (wrong passphrase or damaged envelope)",
                )
            })
    }
}

/// Windows DPAPI (`CryptProtectData` / `CryptUnprotectData`) user-scoped key protector.
#[cfg(windows)]
#[derive(Debug, Default, Clone)]
pub struct DpapiKeyProtector;

#[cfg(windows)]
impl DpapiKeyProtector {
    const ENTROPY: &'static [u8] = b"ctx-vault-dpapi-entropy-v1";
}

#[cfg(windows)]
#[allow(unsafe_code)]
impl KeyProtector for DpapiKeyProtector {
    fn kind(&self) -> &'static str {
        "windows-dpapi-v1"
    }

    fn wrap(&self, plaintext: &[u8]) -> Result<Vec<u8>, ProtocolError> {
        use std::ptr;
        use windows_sys::Win32::Foundation::LocalFree;
        use windows_sys::Win32::Security::Cryptography::{
            CryptProtectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
        };

        let in_blob = CRYPT_INTEGER_BLOB {
            cbData: u32::try_from(plaintext.len()).map_err(|_| {
                ProtocolError::new(ErrorCode::LimitExceeded, "key plaintext too large")
            })?,
            pbData: plaintext.as_ptr().cast_mut(),
        };
        let mut entropy_buf = Self::ENTROPY.to_vec();
        let entropy_blob = CRYPT_INTEGER_BLOB {
            cbData: u32::try_from(entropy_buf.len()).unwrap_or(0),
            pbData: entropy_buf.as_mut_ptr(),
        };
        let mut out_blob = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: ptr::null_mut(),
        };

        // SAFETY: All pointers reference valid buffers for the duration of the FFI call.
        let ok = unsafe {
            CryptProtectData(
                &raw const in_blob,
                ptr::null(),
                &raw const entropy_blob,
                ptr::null_mut(),
                ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &raw mut out_blob,
            )
        };
        if ok == 0 || out_blob.pbData.is_null() {
            return Err(ProtocolError::new(
                ErrorCode::StorageUnavailable,
                "Windows DPAPI CryptProtectData failed",
            ));
        }

        // SAFETY: out_blob.pbData was allocated by DPAPI with out_blob.cbData bytes.
        let result = unsafe {
            std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize).to_vec()
        };
        // SAFETY: DPAPI output buffers must be freed with LocalFree.
        unsafe {
            LocalFree(out_blob.pbData.cast());
        }
        Ok(result)
    }

    fn unwrap(&self, ciphertext: &[u8]) -> Result<Vec<u8>, ProtocolError> {
        use std::ptr;
        use windows_sys::Win32::Foundation::LocalFree;
        use windows_sys::Win32::Security::Cryptography::{
            CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
        };

        let in_blob = CRYPT_INTEGER_BLOB {
            cbData: u32::try_from(ciphertext.len()).map_err(|_| {
                ProtocolError::new(ErrorCode::LimitExceeded, "wrapped key too large")
            })?,
            pbData: ciphertext.as_ptr().cast_mut(),
        };
        let mut entropy_buf = Self::ENTROPY.to_vec();
        let entropy_blob = CRYPT_INTEGER_BLOB {
            cbData: u32::try_from(entropy_buf.len()).unwrap_or(0),
            pbData: entropy_buf.as_mut_ptr(),
        };
        let mut out_blob = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: ptr::null_mut(),
        };

        // SAFETY: All pointers reference valid buffers for the duration of the FFI call.
        let ok = unsafe {
            CryptUnprotectData(
                &raw const in_blob,
                ptr::null_mut(),
                &raw const entropy_blob,
                ptr::null_mut(),
                ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &raw mut out_blob,
            )
        };
        if ok == 0 || out_blob.pbData.is_null() {
            return Err(ProtocolError::new(
                ErrorCode::Unauthorized,
                "Windows DPAPI CryptUnprotectData failed",
            ));
        }

        // SAFETY: out_blob.pbData was allocated by DPAPI with out_blob.cbData bytes.
        let result = unsafe {
            std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize).to_vec()
        };
        // SAFETY: Zeroize and free DPAPI output buffer.
        unsafe {
            ptr::write_bytes(out_blob.pbData, 0, out_blob.cbData as usize);
            LocalFree(out_blob.pbData.cast());
        }
        Ok(result)
    }
}
