//! Frozen 4,096-word ASCII vocabulary for temporary four-word sharing codes (`ctx-share-v1-4096`).

use std::sync::OnceLock;

use sha2::{Digest, Sha256};

/// Protocol v1 frozen sharing wordlist version identifier.
pub const WORDLIST_VERSION: &str = "ctx-share-v1-4096";

/// Exact word count (`2^12` entries: 12 bits per word, 36 secret bits across 3 secret words).
pub const WORDLIST_COUNT: usize = 4096;

/// Frozen SHA-256 digest of `wordlist_v1.txt` (LF line endings).
pub const WORDLIST_SHA256: &str =
    "sha256:288d50ecf462fe05fdf66f1b8a2eee598b79da6685099740e3787752aa0ffc5e";

const RAW_WORDLIST: &str = include_str!("wordlist_v1.txt");

static WORDS: OnceLock<Vec<&'static str>> = OnceLock::new();

/// Returns the frozen, sorted slice of exactly 4,096 lowercase ASCII sharing words.
pub fn all_words() -> &'static [&'static str] {
    WORDS.get_or_init(|| {
        let list: Vec<&'static str> = RAW_WORDLIST
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .collect();
        debug_assert_eq!(list.len(), WORDLIST_COUNT);
        list
    })
}

/// Returns the word at `index` (`0..4096`), or `None` if out of bounds.
pub fn word_at(index: u16) -> Option<&'static str> {
    all_words().get(usize::from(index)).copied()
}

/// Looks up a normalized lowercase ASCII word using binary search, returning its index in `0..4096`.
pub fn index_of(word: &str) -> Option<u16> {
    all_words()
        .binary_search(&word)
        .ok()
        .and_then(|idx| u16::try_from(idx).ok())
}

/// Computes the canonical LF-normalized SHA-256 digest of the embedded wordlist.
pub fn compute_wordlist_digest() -> String {
    let mut hasher = Sha256::new();
    for w in all_words() {
        hasher.update(w.as_bytes());
        hasher.update(b"\n");
    }
    format!("sha256:{}", hex::encode(hasher.finalize()))
}
