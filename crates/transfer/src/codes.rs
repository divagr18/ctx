//! Distinct four-word internet sharing invitation types (`PublicSlot`, `ShareSecret`, `ShareCode`).
//!
//! Security properties (Phase 1):
//! - Public slot is strictly bounded to `1..=4096` (maps bijectively to wordlist index `0..4095`).
//!   It NEVER wraps modulo 4096.
//! - Secret holds 3 independently and uniformly sampled wordlist indices (36 secret bits = `4096^3`),
//!   zeroized on drop and redacted in `Debug` output.
//! - `ShareCode` is strictly distinct from local 3-word capsule aliases and `ctx://` URIs.

use std::fmt;

use ctx_protocol::error::{ErrorCode, ProtocolError};
use rand::Rng;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::wordlist::{index_of, word_at, WORDLIST_COUNT, WORDLIST_VERSION};

/// Minimum valid 1-based public rendezvous slot.
pub const MIN_PUBLIC_SLOT: u16 = 1;

/// Maximum valid 1-based public rendezvous slot (`4096`).
pub const MAX_PUBLIC_SLOT: u16 = 4096;

/// Bounded 1-based public rendezvous slot (`1..=4096`) rendered as word 1 of a 4-word invitation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PublicSlot(u16);

impl PublicSlot {
    /// Validates and constructs a bounded `1..=4096` public slot. Never wraps.
    pub fn from_u16(slot: u16) -> Result<Self, ProtocolError> {
        if !(MIN_PUBLIC_SLOT..=MAX_PUBLIC_SLOT).contains(&slot) {
            return Err(ProtocolError::new(
                ErrorCode::InvalidRequest,
                format!("public slot {slot} is out of representable range {MIN_PUBLIC_SLOT}..={MAX_PUBLIC_SLOT}"),
            ));
        }
        Ok(Self(slot))
    }

    /// Parses word 1 of a four-word invitation into a bounded `1..=4096` public slot.
    pub fn from_word(word: &str) -> Result<Self, ProtocolError> {
        let idx = index_of(word).ok_or_else(|| {
            ProtocolError::new(
                ErrorCode::InvalidRequest,
                format!("unknown public slot word '{word}'"),
            )
        })?;
        Self::from_u16(idx + 1)
    }

    /// Returns the 1-based numeric slot (`1..=4096`).
    pub const fn as_u16(self) -> u16 {
        self.0
    }

    /// Returns the 0-based wordlist index (`0..4095`).
    pub const fn wordlist_index(self) -> u16 {
        self.0 - 1
    }

    /// Renders this public slot as its canonical lowercase word.
    pub fn as_word(self) -> &'static str {
        word_at(self.wordlist_index()).expect("bounded public slot is always in wordlist")
    }
}

/// Three independently drawn secret wordlist indices (`36` bits of entropy).
///
/// Always redacted in `Debug` output and zeroized on drop so secret words never leak into logs.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct ShareSecret([u16; 3]);

impl ShareSecret {
    /// Generates three independent, uniformly distributed secret indices using a CSPRNG.
    /// Repeated words are valid and intentional (independent draws with replacement).
    pub fn generate() -> Self {
        let mut rng = rand::rng();
        let bound = u16::try_from(WORDLIST_COUNT).expect("4096 fits u16");
        Self([
            rng.random_range(0..bound),
            rng.random_range(0..bound),
            rng.random_range(0..bound),
        ])
    }

    /// Constructs a `ShareSecret` from validated `0..4096` indices (for deterministic test vectors).
    pub fn from_indices(indices: [u16; 3]) -> Result<Self, ProtocolError> {
        let bound = u16::try_from(WORDLIST_COUNT).expect("4096 fits u16");
        for idx in indices {
            if idx >= bound {
                return Err(ProtocolError::new(
                    ErrorCode::InvalidRequest,
                    format!("secret wordlist index {idx} out of range 0..{bound}"),
                ));
            }
        }
        Ok(Self(indices))
    }

    /// Returns the 0-based wordlist indices.
    pub const fn indices(&self) -> [u16; 3] {
        self.0
    }

    /// Returns the three secret words.
    pub fn words(&self) -> [&'static str; 3] {
        [
            word_at(self.0[0]).expect("valid index 0"),
            word_at(self.0[1]).expect("valid index 1"),
            word_at(self.0[2]).expect("valid index 2"),
        ]
    }

    /// Returns the canonical PAKE password bytes bound to wordlist version and public slot.
    ///
    /// Never used to derive a public locator, URL, filename, or offline verifier.
    pub fn canonical_pake_password(&self, slot: PublicSlot) -> Vec<u8> {
        let [w2, w3, w4] = self.words();
        format!("{WORDLIST_VERSION}:{}:{w2}.{w3}.{w4}", slot.as_u16()).into_bytes()
    }
}

impl fmt::Debug for ShareSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ShareSecret([REDACTED])")
    }
}

/// Complete temporary four-word internet sharing invitation (`slot.w2.w3.w4`).
///
/// Redacts the secret words in `Debug` output; call [`ShareCode::expose_display`] only when
/// explicitly presenting the invitation to the local user.
#[derive(Clone, PartialEq, Eq)]
pub struct ShareCode {
    slot: PublicSlot,
    secret: ShareSecret,
}

impl ShareCode {
    /// Creates a new `ShareCode` from an allocated `PublicSlot` and fresh `ShareSecret`.
    pub const fn new(slot: PublicSlot, secret: ShareSecret) -> Self {
        Self { slot, secret }
    }

    /// Allocates fresh random secret words for an existing `PublicSlot`.
    pub fn generate_for_slot(slot: PublicSlot) -> Self {
        Self {
            slot,
            secret: ShareSecret::generate(),
        }
    }

    /// Parses and validates a four-word invitation strictly according to Phase 1.2:
    /// - Normalizes outer ASCII whitespace and ASCII case.
    /// - Requires strictly 4 dot-separated known ASCII lowercase words.
    /// - Rejects hidden/control/non-ASCII characters, extra separators, and 3-word aliases.
    /// - Never auto-corrects or probes variants online.
    pub fn parse(raw: &str) -> Result<Self, ProtocolError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(ProtocolError::new(
                ErrorCode::InvalidRequest,
                "share code cannot be empty; expected four words like amber.velvet.north.river",
            ));
        }
        if !trimmed.is_ascii()
            || trimmed
                .bytes()
                .any(|b| !(b.is_ascii_alphabetic() || b == b'.'))
        {
            return Err(ProtocolError::new(
                ErrorCode::InvalidRequest,
                "share code must contain only ASCII letters and dots (e.g. amber.velvet.north.river)",
            ));
        }

        let normalized = trimmed.to_ascii_lowercase();
        let parts: Vec<&str> = normalized.split('.').collect();
        if parts.len() != 4 || parts.iter().any(|p| p.is_empty()) {
            return Err(ProtocolError::new(
                ErrorCode::InvalidRequest,
                "internet share code must have exactly four dot-separated words (e.g. amber.velvet.north.river)",
            ));
        }

        let slot = PublicSlot::from_word(parts[0])?;
        let mut indices = [0u16; 3];
        for (i, word) in parts[1..].iter().enumerate() {
            indices[i] = index_of(word).ok_or_else(|| {
                ProtocolError::new(
                    ErrorCode::InvalidRequest,
                    format!(
                        "word '{word}' is not in the sharing vocabulary; check the spelling and try again"
                    ),
                )
            })?;
        }
        let secret = ShareSecret::from_indices(indices)?;
        Ok(Self { slot, secret })
    }

    /// Returns the public rendezvous slot (`1..=4096`).
    pub const fn slot(&self) -> PublicSlot {
        self.slot
    }

    /// Returns the secret component.
    pub const fn secret(&self) -> &ShareSecret {
        &self.secret
    }

    /// Formats the full four-word invitation for user display (`word1.word2.word3.word4`).
    pub fn expose_display(&self) -> String {
        let [w2, w3, w4] = self.secret.words();
        format!("{}.{w2}.{w3}.{w4}", self.slot.as_word())
    }

    /// Returns canonical PAKE password bytes bound to slot and wordlist version.
    pub fn canonical_pake_password(&self) -> Vec<u8> {
        self.secret.canonical_pake_password(self.slot)
    }
}

impl fmt::Debug for ShareCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ShareCode")
            .field("slot", &self.slot.as_u16())
            .field("secret", &"[REDACTED]")
            .finish()
    }
}

/// Checks whether a string looks syntactically like a 4-word internet share code (`a.b.c.d`)
/// versus a legacy 3-word folder code (`a.b.c`).
pub fn count_dot_words(raw: &str) -> usize {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains(char::is_whitespace) {
        return 0;
    }
    let parts: Vec<&str> = trimmed.split('.').collect();
    if parts
        .iter()
        .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_alphabetic() || b == b'-'))
    {
        parts.len()
    } else {
        0
    }
}
