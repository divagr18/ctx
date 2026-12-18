use std::collections::BTreeMap;
use std::sync::OnceLock;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use chrono::{DateTime, Duration, Utc};
use ctx_protocol::error::{ErrorCode, ProtocolError};
use rand::RngCore;
use regex::Regex;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Classification of redacted sensitive material.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingKind {
    Secret,
    LocalPath,
    SensitiveUrlParam,
    Email,
    Phone,
    PaymentCard,
    GovernmentId,
}

/// Non-sensitive summary of a redaction event (never contains the raw secret value).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RedactionEvent {
    pub placeholder: String,
    pub kind: FindingKind,
    pub field: String,
}

/// Configuration for disclosure redaction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[allow(clippy::struct_excessive_bools)]
pub struct RedactionConfig {
    pub redact_secrets: bool,
    pub redact_paths: bool,
    pub redact_pii: bool,
    pub strip_sensitive_url_params: bool,
}

impl Default for RedactionConfig {
    fn default() -> Self {
        Self {
            redact_secrets: true,
            redact_paths: true,
            redact_pii: false,
            strip_sensitive_url_params: true,
        }
    }
}

/// Result of redacting logical text before any range slicing.
#[derive(Debug, Clone)]
pub struct RedactionOutcome {
    pub text: String,
    pub events: Vec<RedactionEvent>,
    /// Placeholder -> original secret value (kept strictly local for optional encrypted reversible map).
    pub(crate) raw_mappings: BTreeMap<String, String>,
}

struct Patterns {
    pem: Regex,
    aws: Regex,
    github: Regex,
    openai_stripe: Regex,
    slack: Regex,
    google_api: Regex,
    bearer: Regex,
    kv_secret: Regex,
    win_path: Regex,
    unc_path: Regex,
    unix_path: Regex,
    url_sensitive: Regex,
    url_userinfo: Regex,
    email: Regex,
    ssn: Regex,
    phone: Regex,
    card: Regex,
}

fn patterns() -> &'static Patterns {
    static PATS: OnceLock<Patterns> = OnceLock::new();
    PATS.get_or_init(|| Patterns {
        pem: Regex::new(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----").expect("pem regex"),
        aws: Regex::new(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b").expect("aws regex"),
        github: Regex::new(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,255}\b|\bgithub_pat_[A-Za-z0-9_]{20,255}\b").expect("gh regex"),
        openai_stripe: Regex::new(r"\b(?:sk|rk)_(?:live|test|proj)_[A-Za-z0-9_-]{16,}\b|\bsk-[A-Za-z0-9_-]{20,}\b").expect("sk regex"),
        slack: Regex::new(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b").expect("slack regex"),
        google_api: Regex::new(r"\bAIza[0-9A-Za-z_-]{35}\b").expect("google regex"),
        bearer: Regex::new(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{16,}\b").expect("bearer regex"),
        // Matches unquoted, single-quoted, double-quoted, and JSON `"key": "value"` secrets!
        kv_secret: Regex::new(r#"(?i)(?:["']?\b(?:api[_-]?key|secret|password|passwd|access[_-]?token|auth[_-]?token|refresh[_-]?token|id[_-]?token|token|client[_-]?secret)\b["']?)\s*[:=]\s*["']?([^\s,;'"}\]]{6,})["']?"#).expect("kv regex"),
        // Case-insensitive Windows paths (single backslash, JSON-escaped double backslash, or forward slash).
        win_path: Regex::new(r"(?i)[A-Za-z]:(?:\\{1,2}|/)(?:Users|Documents and Settings|ProgramData|Windows)(?:\\{1,2}|/)[^\s\x22'<>|]+").expect("win path regex"),
        unc_path: Regex::new(r"\\\\[A-Za-z0-9._-]+\\[A-Za-z0-9$._-]+(?:\\[^\s\x22'<>|]+)*").expect("unc regex"),
        unix_path: Regex::new(r"(?:/Users/|/home/|/root/)[^\s\x22'<>|]+").expect("unix path regex"),
        // Strips sensitive query AND fragment parameters (?token=..., &key=..., #access_token=...).
        url_sensitive: Regex::new(r"(?i)([?&#](?:token|key|api_key|apikey|secret|sig|signature|auth|password|session|access_token|id_token)=)([^&#\s]+)").expect("url regex"),
        // Strips Basic Auth credentials from URLs (https://user:pass@host).
        url_userinfo: Regex::new(r"(?i)(https?://)([^/\s@:]+:[^/\s@]+)@").expect("url userinfo regex"),
        email: Regex::new(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b").expect("email regex"),
        ssn: Regex::new(r"\b\d{3}-\d{2}-\d{4}\b").expect("ssn regex"),
        phone: Regex::new(r"(?:\+\d{1,3}[\s.-]?)?(?:\(\d{2,4}\)[\s.-]?|\d{2,4}[\s.-])\d{3,4}[\s.-]\d{4}\b").expect("phone regex"),
        card: Regex::new(r"\b(?:\d[ -]*?){13,19}\b").expect("card regex"),
    })
}

fn luhn_valid(digits: &str) -> bool {
    let nums: Vec<u32> = digits.chars().filter_map(|c| c.to_digit(10)).collect();
    if nums.len() < 13 || nums.len() > 19 {
        return false;
    }
    let mut sum = 0u32;
    for (idx, &d) in nums.iter().rev().enumerate() {
        let v = if idx % 2 == 1 {
            let doubled = d * 2;
            if doubled > 9 {
                doubled - 9
            } else {
                doubled
            }
        } else {
            d
        };
        sum += v;
    }
    sum % 10 == 0
}

#[allow(clippy::too_many_arguments)]
fn replace_all_with_placeholder(
    text: &str,
    re: &Regex,
    kind: FindingKind,
    label: &str,
    field: &str,
    counter: &mut usize,
    events: &mut Vec<RedactionEvent>,
    mappings: &mut BTreeMap<String, String>,
    predicate: impl Fn(&str) -> bool,
) -> String {
    let mut out = String::with_capacity(text.len());
    let mut last = 0usize;
    for m in re.find_iter(text) {
        let matched = m.as_str();
        if matched.starts_with("[REDACTED:") || !predicate(matched) {
            continue;
        }
        out.push_str(&text[last..m.start()]);
        *counter += 1;
        let placeholder = format!("[REDACTED:{label}_{counter}]");
        mappings.insert(placeholder.clone(), matched.to_string());
        events.push(RedactionEvent {
            placeholder: placeholder.clone(),
            kind,
            field: field.to_string(),
        });
        out.push_str(&placeholder);
        last = m.end();
    }
    out.push_str(&text[last..]);
    out
}

/// Strips sensitive query/fragment parameters and Basic Auth credentials from a URL string.
pub fn sanitize_url(url: &str) -> String {
    let pats = patterns();
    let step1 = pats
        .url_userinfo
        .replace_all(url, "${1}[REDACTED_USERINFO]@");
    pats.url_sensitive
        .replace_all(&step1, "${1}[REDACTED_PARAM]")
        .into_owned()
}

/// Applies configured redaction with an explicit monotonic counter so multi-node projections
/// never experience placeholder collisions.
pub fn redact_text_with_counter(
    input: &str,
    field: &str,
    config: &RedactionConfig,
    counter: &mut usize,
) -> RedactionOutcome {
    let pats = patterns();
    let mut text = input.to_string();
    let mut events = Vec::new();
    let mut mappings = BTreeMap::new();

    if config.strip_sensitive_url_params {
        // Strip Basic Auth userinfo first.
        let mut out_u = String::with_capacity(text.len());
        let mut last_u = 0usize;
        for cap in pats.url_userinfo.captures_iter(&text) {
            let full = cap.get(0).unwrap();
            let scheme = cap.get(1).unwrap();
            let creds = cap.get(2).unwrap();
            if creds.as_str().starts_with("[REDACTED:") {
                continue;
            }
            out_u.push_str(&text[last_u..scheme.end()]);
            *counter += 1;
            let placeholder = format!("[REDACTED:URLCRED_{counter}]");
            mappings.insert(placeholder.clone(), creds.as_str().to_string());
            events.push(RedactionEvent {
                placeholder: placeholder.clone(),
                kind: FindingKind::Secret,
                field: field.to_string(),
            });
            out_u.push_str(&placeholder);
            out_u.push('@');
            last_u = full.end();
        }
        out_u.push_str(&text[last_u..]);
        text = out_u;

        // Strip query AND fragment secret params.
        let mut out = String::with_capacity(text.len());
        let mut last = 0usize;
        for cap in pats.url_sensitive.captures_iter(&text) {
            let full = cap.get(0).unwrap();
            let prefix = cap.get(1).unwrap();
            let secret_val = cap.get(2).unwrap();
            if secret_val.as_str().starts_with("[REDACTED:") {
                continue;
            }
            out.push_str(&text[last..prefix.end()]);
            *counter += 1;
            let placeholder = format!("[REDACTED:URLPARAM_{counter}]");
            mappings.insert(placeholder.clone(), secret_val.as_str().to_string());
            events.push(RedactionEvent {
                placeholder: placeholder.clone(),
                kind: FindingKind::SensitiveUrlParam,
                field: field.to_string(),
            });
            out.push_str(&placeholder);
            last = full.end();
        }
        out.push_str(&text[last..]);
        text = out;
    }

    if config.redact_secrets {
        for (re, label) in [
            (&pats.pem, "PEM_KEY"),
            (&pats.aws, "AWS_KEY"),
            (&pats.github, "GH_TOKEN"),
            (&pats.openai_stripe, "API_KEY"),
            (&pats.slack, "SLACK_TOKEN"),
            (&pats.google_api, "GOOGLE_KEY"),
            (&pats.bearer, "BEARER"),
        ] {
            text = replace_all_with_placeholder(
                &text,
                re,
                FindingKind::Secret,
                label,
                field,
                counter,
                &mut events,
                &mut mappings,
                |_| true,
            );
        }

        // Key-value secrets (quoted or unquoted, including JSON `"password": "secret"`).
        let mut out = String::with_capacity(text.len());
        let mut last = 0usize;
        for cap in pats.kv_secret.captures_iter(&text) {
            let val = cap.get(1).unwrap();
            if val.as_str().starts_with("[REDACTED:") || mappings.contains_key(val.as_str()) {
                continue;
            }
            out.push_str(&text[last..val.start()]);
            *counter += 1;
            let placeholder = format!("[REDACTED:SECRET_{counter}]");
            mappings.insert(placeholder.clone(), val.as_str().to_string());
            events.push(RedactionEvent {
                placeholder: placeholder.clone(),
                kind: FindingKind::Secret,
                field: field.to_string(),
            });
            out.push_str(&placeholder);
            last = val.end();
        }
        out.push_str(&text[last..]);
        text = out;
    }

    if config.redact_paths {
        for re in [&pats.win_path, &pats.unc_path, &pats.unix_path] {
            text = replace_all_with_placeholder(
                &text,
                re,
                FindingKind::LocalPath,
                "PATH",
                field,
                counter,
                &mut events,
                &mut mappings,
                |_| true,
            );
        }
    }

    if config.redact_pii {
        text = replace_all_with_placeholder(
            &text,
            &pats.email,
            FindingKind::Email,
            "EMAIL",
            field,
            counter,
            &mut events,
            &mut mappings,
            |_| true,
        );
        text = replace_all_with_placeholder(
            &text,
            &pats.ssn,
            FindingKind::GovernmentId,
            "GOV_ID",
            field,
            counter,
            &mut events,
            &mut mappings,
            |_| true,
        );
        text = replace_all_with_placeholder(
            &text,
            &pats.card,
            FindingKind::PaymentCard,
            "CARD",
            field,
            counter,
            &mut events,
            &mut mappings,
            luhn_valid,
        );
        text = replace_all_with_placeholder(
            &text,
            &pats.phone,
            FindingKind::Phone,
            "PHONE",
            field,
            counter,
            &mut events,
            &mut mappings,
            |m| !m.starts_with("[REDACTED:"),
        );
    }

    RedactionOutcome {
        text,
        events,
        raw_mappings: mappings,
    }
}

/// Applies configured secret, local path, URL param, and optional PII redaction across full logical text.
pub fn redact_text(input: &str, field: &str, config: &RedactionConfig) -> RedactionOutcome {
    let mut counter = 0usize;
    redact_text_with_counter(input, field, config, &mut counter)
}

/// Encrypted, export-scoped, short-lived reversible redaction map (Phase 5.2).
///
/// Stored strictly locally, encrypted under an ephemeral AEAD key, bound to one
/// approved destination and expiry timestamp. Reinserts ONLY into the explicitly
/// approved destination.
#[derive(Zeroize, ZeroizeOnDrop)]
struct EphemeralMapKey([u8; 32]);

impl std::fmt::Debug for EphemeralMapKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("EphemeralMapKey([REDACTED])")
    }
}

#[derive(Debug)]
pub struct ReversibleRedactionMap {
    export_id: String,
    approved_destination: String,
    expires_at: DateTime<Utc>,
    nonce: [u8; 12],
    ciphertext: Vec<u8>,
    #[allow(dead_code)]
    key_bytes: EphemeralMapKey,
}

impl ReversibleRedactionMap {
    /// Creates an encrypted local reversible mapping scoped to `export_id` and `approved_destination`.
    pub fn seal(
        export_id: impl Into<String>,
        approved_destination: impl Into<String>,
        ttl: Duration,
        mappings: &BTreeMap<String, String>,
    ) -> Result<Self, ProtocolError> {
        let export_id = export_id.into();
        let approved_destination = approved_destination.into();
        let mut key_raw = [0u8; 32];
        let mut nonce = [0u8; 12];
        rand::rng().fill_bytes(&mut key_raw);
        rand::rng().fill_bytes(&mut nonce);

        let plain = Zeroizing::new(serde_json::to_vec(mappings).map_err(|e| {
            ProtocolError::new(ErrorCode::InternalError, format!("map encode: {e}"))
        })?);
        let aad = ctx_store::crypto::length_prefixed_aad(&[
            "ctx:redact-map:v2",
            &export_id,
            &approved_destination,
        ]);
        let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&key_raw));
        let ciphertext = cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: &plain,
                    aad: &aad,
                },
            )
            .map_err(|_| ProtocolError::new(ErrorCode::InternalError, "map encrypt failed"))?;

        let key_bytes = EphemeralMapKey(key_raw);
        key_raw.zeroize();

        Ok(Self {
            export_id,
            approved_destination,
            expires_at: Utc::now() + ttl,
            nonce,
            ciphertext,
            key_bytes,
        })
    }

    pub fn export_id(&self) -> &str {
        &self.export_id
    }

    /// Reinserts original values into `text` ONLY if `destination` matches the explicitly approved
    /// destination and the map has not expired.
    pub fn reinsert_for_destination(
        &self,
        destination: &str,
        text: &str,
        now: DateTime<Utc>,
    ) -> Result<String, ProtocolError> {
        if now >= self.expires_at {
            return Err(ProtocolError::new(
                ErrorCode::PolicyBlocked,
                "reversible redaction mapping has expired",
            ));
        }
        if destination != self.approved_destination {
            return Err(ProtocolError::new(
                ErrorCode::PolicyBlocked,
                "reinsertion denied: destination does not match explicitly approved destination",
            ));
        }

        let aad = ctx_store::crypto::length_prefixed_aad(&[
            "ctx:redact-map:v2",
            &self.export_id,
            destination,
        ]);
        let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&self.key_bytes.0));
        let plain = Zeroizing::new(
            cipher
                .decrypt(
                    Nonce::from_slice(&self.nonce),
                    Payload {
                        msg: &self.ciphertext,
                        aad: &aad,
                    },
                )
                .map_err(|_| {
                    ProtocolError::new(
                        ErrorCode::IntegrityMismatch,
                        "failed decrypting reversible redaction map",
                    )
                })?,
        );
        let mappings: BTreeMap<String, String> = serde_json::from_slice(&plain).map_err(|_| {
            ProtocolError::new(ErrorCode::IntegrityMismatch, "corrupt redaction map JSON")
        })?;

        // Single-pass non-cascading replacement (prevents substituted secrets from triggering another placeholder).
        let mut restored = String::with_capacity(text.len());
        let mut pos = 0usize;
        while pos < text.len() {
            let slice = &text[pos..];
            if slice.starts_with("[REDACTED:") {
                if let Some(end_rel) = slice.find(']') {
                    let token = &slice[..=end_rel];
                    if let Some(original) = mappings.get(token) {
                        restored.push_str(original);
                        pos += end_rel + 1;
                        continue;
                    }
                }
            }
            let ch = slice.chars().next().unwrap();
            restored.push(ch);
            pos += ch.len_utf8();
        }
        Ok(restored)
    }
}
