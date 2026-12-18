//! SPAKE2 password-authenticated key exchange, mutual key confirmation, and per-frame AEAD.
//!
//! Security properties:
//! - Uses `spake2::Spake2::<Ed25519Group>` with explicit sender/receiver identities (`start_a`/`start_b`).
//! - Derives four independent HKDF-SHA256 subkeys (sender->receiver AEAD, receiver->sender AEAD,
//!   sender confirm MAC, receiver confirm MAC) bound to the full SPAKE2 transcript and app ID.
//! - Mandatory mutual key confirmation rejects any wrong code in a single attempt before any
//!   application offer or payload is ever sent.
//! - Per-frame AES-256-GCM uses monotonic 64-bit sequence numbers in both nonce and AAD, preventing
//!   replay, reordering, reflection, and truncation.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use ctx_protocol::error::{ErrorCode, ProtocolError};
use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use spake2::{Ed25519Group, Identity, Password, Spake2};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::codes::ShareCode;
use crate::wire::SHARE_APP_ID;

const SENDER_IDENTITY: &[u8] = b"ctx-share-sender-v1";
const RECEIVER_IDENTITY: &[u8] = b"ctx-share-receiver-v1";

/// Role in the SPAKE2 handshake.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerRole {
    Sender,
    Receiver,
}

/// In-progress SPAKE2 state held during the single online pairing exchange.
pub struct PakeHandshake {
    role: PeerRole,
    state: Spake2<Ed25519Group>,
    outbound_msg: Vec<u8>,
}

impl std::fmt::Debug for PakeHandshake {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PakeHandshake")
            .field("role", &self.role)
            .finish_non_exhaustive()
    }
}

/// Derived session keys and mutual confirmation tags produced by a completed SPAKE2 exchange.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct DerivedSessionKeys {
    send_key: [u8; 32],
    recv_key: [u8; 32],
    local_confirm: [u8; 32],
    expected_peer_confirm: [u8; 32],
    direct_token: [u8; 16],
}

impl std::fmt::Debug for DerivedSessionKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DerivedSessionKeys([REDACTED])")
    }
}

impl PakeHandshake {
    /// Starts a SPAKE2 handshake for `role` using the canonical password encoding of `code`.
    pub fn start(role: PeerRole, code: &ShareCode) -> Self {
        let mut pw_bytes = code.canonical_pake_password();
        let password = Password::new(&pw_bytes);
        let id_a = Identity::new(SENDER_IDENTITY);
        let id_b = Identity::new(RECEIVER_IDENTITY);
        let (state, outbound_msg) = match role {
            PeerRole::Sender => Spake2::<Ed25519Group>::start_a(&password, &id_a, &id_b),
            PeerRole::Receiver => Spake2::<Ed25519Group>::start_b(&password, &id_a, &id_b),
        };
        pw_bytes.zeroize();
        Self {
            role,
            state,
            outbound_msg,
        }
    }

    /// Returns the opaque SPAKE2 message bytes to transmit to the peer.
    pub fn outbound_message(&self) -> &[u8] {
        &self.outbound_msg
    }

    /// Completes the SPAKE2 exchange with the peer's public message and derives directional keys
    /// and mutual key-confirmation tags bound to the transcript.
    pub fn finish(self, peer_msg: &[u8]) -> Result<DerivedSessionKeys, ProtocolError> {
        let mut shared = self.state.finish(peer_msg).map_err(|_| {
            ProtocolError::new(
                ErrorCode::Unauthorized,
                "pairing handshake failed; ask for a fresh code",
            )
        })?;

        let mut transcript_hasher = Sha256::new();
        transcript_hasher.update(SHARE_APP_ID.as_bytes());
        match self.role {
            PeerRole::Sender => {
                transcript_hasher.update((self.outbound_msg.len() as u32).to_be_bytes());
                transcript_hasher.update(&self.outbound_msg);
                transcript_hasher.update((peer_msg.len() as u32).to_be_bytes());
                transcript_hasher.update(peer_msg);
            }
            PeerRole::Receiver => {
                transcript_hasher.update((peer_msg.len() as u32).to_be_bytes());
                transcript_hasher.update(peer_msg);
                transcript_hasher.update((self.outbound_msg.len() as u32).to_be_bytes());
                transcript_hasher.update(&self.outbound_msg);
            }
        }
        let transcript_salt: [u8; 32] = transcript_hasher.finalize().into();

        let hk = Hkdf::<Sha256>::new(Some(&transcript_salt), &shared);
        shared.zeroize();

        let mut s2r = [0u8; 32];
        let mut r2s = [0u8; 32];
        let mut confirm_sender = [0u8; 32];
        let mut confirm_receiver = [0u8; 32];
        let mut direct_token = [0u8; 16];

        hk.expand(b"ctx:share:key:s2r:v1", &mut s2r)
            .expect("hkdf s2r");
        hk.expand(b"ctx:share:key:r2s:v1", &mut r2s)
            .expect("hkdf r2s");
        hk.expand(b"ctx:share:confirm:sender:v1", &mut confirm_sender)
            .expect("hkdf confirm_sender");
        hk.expand(b"ctx:share:confirm:receiver:v1", &mut confirm_receiver)
            .expect("hkdf confirm_receiver");
        hk.expand(b"ctx:share:direct-token:v1", &mut direct_token)
            .expect("hkdf direct_token");

        let (send_key, recv_key, local_confirm, expected_peer_confirm) = match self.role {
            PeerRole::Sender => (s2r, r2s, confirm_sender, confirm_receiver),
            PeerRole::Receiver => (r2s, s2r, confirm_receiver, confirm_sender),
        };

        Ok(DerivedSessionKeys {
            send_key,
            recv_key,
            local_confirm,
            expected_peer_confirm,
            direct_token,
        })
    }
}

impl DerivedSessionKeys {
    /// Returns this endpoint's 32-byte key-confirmation tag to send to the peer.
    pub const fn local_confirm_tag(&self) -> &[u8; 32] {
        &self.local_confirm
    }

    /// Returns the hex-encoded channel-binding token for optional direct TCP rendezvous.
    pub fn direct_token_hex(&self) -> String {
        hex::encode(self.direct_token)
    }

    /// Verifies the peer's 32-byte confirmation tag in constant time and upgrades to AEAD state.
    pub fn verify_peer_and_upgrade(
        &self,
        peer_tag: &[u8],
        role: PeerRole,
    ) -> Result<AeadCipherState, ProtocolError> {
        if peer_tag.len() != 32 || !constant_time_eq(peer_tag, &self.expected_peer_confirm) {
            return Err(ProtocolError::new(
                ErrorCode::Unauthorized,
                "pairing failed: code mismatch. Create a new code to try again",
            ));
        }
        Ok(AeadCipherState {
            role,
            send_key: self.send_key,
            recv_key: self.recv_key,
            send_seq: 0,
            recv_seq: 0,
        })
    }
}

/// Stateful per-direction AES-256-GCM frame cipher with monotonic sequence numbers.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct AeadCipherState {
    #[zeroize(skip)]
    role: PeerRole,
    send_key: [u8; 32],
    recv_key: [u8; 32],
    send_seq: u64,
    recv_seq: u64,
}

impl std::fmt::Debug for AeadCipherState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AeadCipherState")
            .field("role", &self.role)
            .field("send_seq", &self.send_seq)
            .field("recv_seq", &self.recv_seq)
            .finish_non_exhaustive()
    }
}

impl AeadCipherState {
    /// Encrypts one plaintext frame using the next monotonic outbound sequence number.
    pub fn seal(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, ProtocolError> {
        let seq = self.send_seq;
        self.send_seq = self.send_seq.checked_add(1).ok_or_else(|| {
            ProtocolError::new(
                ErrorCode::LimitExceeded,
                "session sequence counter overflow",
            )
        })?;
        let dir_tag = match self.role {
            PeerRole::Sender => *b"s2r",
            PeerRole::Receiver => *b"r2s",
        };
        let nonce = seq_nonce(dir_tag, seq);
        let aad = seq_aad(dir_tag, seq);
        let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&self.send_key));
        cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: plaintext,
                    aad: &aad,
                },
            )
            .map_err(|_| ProtocolError::new(ErrorCode::InternalError, "frame encryption failed"))
    }

    /// Decrypts and authenticates one incoming frame using the next expected inbound sequence number.
    pub fn open(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>, ProtocolError> {
        let seq = self.recv_seq;
        self.recv_seq = self.recv_seq.checked_add(1).ok_or_else(|| {
            ProtocolError::new(
                ErrorCode::LimitExceeded,
                "session sequence counter overflow",
            )
        })?;
        let dir_tag = match self.role {
            PeerRole::Sender => *b"r2s",
            PeerRole::Receiver => *b"s2r",
        };
        let nonce = seq_nonce(dir_tag, seq);
        let aad = seq_aad(dir_tag, seq);
        let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&self.recv_key));
        cipher
            .decrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: ciphertext,
                    aad: &aad,
                },
            )
            .map_err(|_| {
                ProtocolError::new(
                    ErrorCode::IntegrityMismatch,
                    "encrypted transfer frame failed authentication",
                )
            })
    }
}

fn seq_nonce(dir_tag: [u8; 3], seq: u64) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[0] = b'c';
    nonce[1..4].copy_from_slice(&dir_tag);
    nonce[4..12].copy_from_slice(&seq.to_be_bytes());
    nonce
}

fn seq_aad(dir_tag: [u8; 3], seq: u64) -> [u8; 19] {
    let mut aad = [0u8; 19];
    aad[0..8].copy_from_slice(b"ctx:frm:");
    aad[8..11].copy_from_slice(&dir_tag);
    aad[11..19].copy_from_slice(&seq.to_be_bytes());
    aad
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}
