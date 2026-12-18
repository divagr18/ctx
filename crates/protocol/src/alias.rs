use std::collections::HashMap;

use rand::Rng;

use crate::error::{ErrorCode, ProtocolError};
use crate::uri::validate_alias;

/// Version identifier of the built-in reference wordlist.
pub const WORDLIST_VERSION: &str = "ctx-wordlist-v1-core";

/// Reference core words (curated lowercase, unambiguous pronunciation/spelling).
/// Full desktop reference clients expand this to a 4,096-word versioned list.
pub const CORE_WORDS: &[&str] = &[
    "acorn", "amber", "anchor", "anise", "anvil", "apricot", "arbor", "aspen", "atlas", "badge",
    "basalt", "basin", "beacon", "birch", "bison", "bloom", "boulder", "bramble", "breeze",
    "bridge", "bronze", "brook", "cairn", "canyon", "cedar", "chalk", "cider", "cinder", "citron",
    "clover", "cobalt", "comet", "compass", "copper", "coral", "crane", "creek", "crest",
    "cypress", "delta", "drift", "dune", "echo", "elder", "elm", "ember", "falcon", "fennel",
    "fern", "fjord", "flint", "flora", "forest", "forge", "fossil", "frost", "garnet", "geyser",
    "glacier", "glass", "glint", "granite", "grove", "harbor", "hazel", "hearth", "heather",
    "heron", "hollow", "horizon", "indigo", "iris", "iron", "island", "ivory", "jasper", "juniper",
    "kelp", "kestrel", "kiln", "lagoon", "lantern", "larch", "laurel", "ledger", "lichen",
    "linden", "lotus", "maple", "marble", "marsh", "meadow", "mesa", "mica", "mill", "mint",
    "mist", "mortar", "moss", "nectar", "nettle", "nimbus", "nutmeg", "oak", "oasis", "ochre",
    "olive", "onyx", "opal", "orbit", "orchard", "osprey", "otter", "pebble", "pelican", "pepper",
    "petrel", "pewter", "pine", "plover", "poplar", "prism", "quartz", "quill", "quince", "raven",
    "reed", "reef", "ridge", "river", "robin", "rowan", "saffron", "sage", "sandal", "sequoia",
    "shale", "shell", "sierra", "silver", "slate", "sorrel", "sparrow", "spruce", "starling",
    "stone", "summit", "swift", "sycamore", "tamarind", "thistle", "timber", "topaz", "trillium",
    "tundra", "umber", "valley", "velvet", "verbena", "walnut", "willow", "wren", "yarrow",
    "zenith",
];

/// Generates a random three-word alias using a CSPRNG.
pub fn generate_alias() -> String {
    let mut rng = rand::rng();
    let len = CORE_WORDS.len();
    let w1 = CORE_WORDS[rng.random_range(0..len)];
    let w2 = CORE_WORDS[rng.random_range(0..len)];
    let w3 = CORE_WORDS[rng.random_range(0..len)];
    format!("{w1}.{w2}.{w3}")
}

/// Status of an alias in a namespace registry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AliasEntry {
    Active { capsule_id: String },
    Retired { previous_capsule_id: String },
}

/// In-memory reference alias registry demonstrating ADR-001 invariants:
/// - Unique allocation with retry
/// - Retired aliases stay non-resolving reservations (never silently redirected)
/// - Imported alias collisions require explicit remapping
#[derive(Debug, Default, Clone)]
pub struct AliasRegistry {
    entries: HashMap<String, AliasEntry>,
}

impl AliasRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a specific alias for a capsule, rejecting active or retired collisions.
    pub fn register(&mut self, alias: &str, capsule_id: &str) -> Result<(), ProtocolError> {
        let normalized = alias.to_ascii_lowercase();
        validate_alias(&normalized)?;

        if let Some(existing) = self.entries.get(&normalized) {
            return match existing {
                AliasEntry::Active { capsule_id: owner } if owner == capsule_id => Ok(()),
                AliasEntry::Active { .. } => Err(ProtocolError::new(
                    ErrorCode::AliasCollision,
                    format!(
                        "alias '{normalized}' is already assigned; explicit remapping required"
                    ),
                )),
                AliasEntry::Retired { .. } => Err(ProtocolError::new(
                    ErrorCode::AliasCollision,
                    format!("alias '{normalized}' is retired and reserved against silent reuse"),
                )),
            };
        }

        self.entries.insert(
            normalized,
            AliasEntry::Active {
                capsule_id: capsule_id.to_string(),
            },
        );
        Ok(())
    }

    /// Generates and registers a fresh unique alias with bounded retries.
    pub fn allocate_unique(
        &mut self,
        capsule_id: &str,
        max_attempts: usize,
    ) -> Result<String, ProtocolError> {
        for _ in 0..max_attempts.max(1) {
            let candidate = generate_alias();
            if self.register(&candidate, capsule_id).is_ok() {
                return Ok(candidate);
            }
        }
        Err(ProtocolError::new(
            ErrorCode::AliasCollision,
            "failed to allocate unique alias within retry budget",
        ))
    }

    /// Retires an active alias so it stops resolving and cannot be silently reassigned.
    pub fn retire(&mut self, alias: &str) -> Result<(), ProtocolError> {
        let normalized = alias.to_ascii_lowercase();
        match self.entries.get(&normalized) {
            Some(AliasEntry::Active { capsule_id }) => {
                let prev = capsule_id.clone();
                self.entries.insert(
                    normalized,
                    AliasEntry::Retired {
                        previous_capsule_id: prev,
                    },
                );
                Ok(())
            }
            Some(AliasEntry::Retired { .. }) => Ok(()),
            None => Err(ProtocolError::new(
                ErrorCode::NotFound,
                "alias does not exist",
            )),
        }
    }

    /// Resolves an active alias to its durable capsule ID. Retired aliases return `None`.
    pub fn resolve(&self, alias: &str) -> Option<&str> {
        let normalized = alias.to_ascii_lowercase();
        match self.entries.get(&normalized) {
            Some(AliasEntry::Active { capsule_id }) => Some(capsule_id.as_str()),
            _ => None,
        }
    }
}
