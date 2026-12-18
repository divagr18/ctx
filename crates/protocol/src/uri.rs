use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::{ErrorCode, ProtocolError};
use crate::MAX_URI_LEN;

const FORBIDDEN_SECURITY_PARAMS: &[&str] = &[
    "grant", "token", "auth", "policy", "mask", "unmask", "scope", "key", "secret", "role",
    "admin", "allow",
];

const MAX_TOKEN_BUDGET: u64 = 10_000_000;
const MAX_BYTE_BUDGET: u64 = 104_857_600;

/// Target addressed by a `ctx://` URI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "targetKind", rename_all = "camelCase")]
pub enum UriTarget {
    Alias {
        alias: String,
    },
    CapsuleId {
        #[serde(rename = "capsuleId")]
        capsule_id: String,
    },
}

/// Parsed and validated `ctx://` URI conforming to `spec/URI.md`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CtxUri {
    pub namespace: String,
    #[serde(flatten)]
    pub target: UriTarget,
    pub node_id: Option<String>,
    pub rev: Option<String>,
    pub lens: Option<String>,
    pub budget: Option<u64>,
    pub byte_budget: Option<u64>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extra_hints: BTreeMap<String, String>,
    pub fragment: Option<String>,
}

impl CtxUri {
    /// Parses and validates a `ctx://` URI string.
    pub fn parse(raw: &str) -> Result<Self, ProtocolError> {
        if raw.len() > MAX_URI_LEN {
            return Err(ProtocolError::new(
                ErrorCode::LimitExceeded,
                "URI exceeds maximum length of 2048 bytes",
            ));
        }

        if raw.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return Err(ProtocolError::new(
                ErrorCode::UriInvalidPath,
                "URI contains ASCII control characters",
            ));
        }

        validate_percent_encoding(raw)?;

        let Some(scheme_end) = raw.find("://") else {
            return Err(ProtocolError::new(
                ErrorCode::UriInvalidSyntax,
                "URI must start with ctx://",
            ));
        };

        let scheme = &raw[..scheme_end];
        if !scheme.eq_ignore_ascii_case("ctx") {
            return Err(ProtocolError::new(
                ErrorCode::UriInvalidSyntax,
                format!("unsupported URI scheme '{scheme}'; expected 'ctx'"),
            ));
        }

        let remainder = &raw[scheme_end + 3..];
        let (before_frag, fragment) = match remainder.split_once('#') {
            Some((left, frag)) => {
                validate_fragment(frag)?;
                (left, Some(frag.to_string()))
            }
            None => (remainder, None),
        };

        let (before_query, query_opt) = match before_frag.split_once('?') {
            Some((left, q)) => (left, Some(q)),
            None => (before_frag, None),
        };

        if before_query.contains('\\') {
            return Err(ProtocolError::new(
                ErrorCode::UriInvalidPath,
                "backslashes are forbidden in ctx URIs",
            ));
        }

        let (authority_raw, path_raw) = match before_query.find('/') {
            Some(idx) => (&before_query[..idx], &before_query[idx..]),
            None => (before_query, ""),
        };

        if authority_raw.is_empty() {
            return Err(ProtocolError::new(
                ErrorCode::UriInvalidAuthority,
                "URI authority must not be empty",
            ));
        }

        if authority_raw.contains('@') {
            return Err(ProtocolError::new(
                ErrorCode::UriForbiddenComponent,
                "userinfo or '@rev' authority syntax is forbidden; use ?rev=<uuid>",
            ));
        }

        if authority_raw.contains(':') {
            return Err(ProtocolError::new(
                ErrorCode::UriForbiddenComponent,
                "ports and colons are forbidden in ctx URI authorities",
            ));
        }

        let (namespace, target, node_id) = parse_authority_and_path(authority_raw, path_raw)?;
        let parsed_query = parse_query_params(query_opt)?;

        Ok(Self {
            namespace,
            target,
            node_id,
            rev: parsed_query.rev,
            lens: parsed_query.lens,
            budget: parsed_query.budget,
            byte_budget: parsed_query.byte_budget,
            extra_hints: parsed_query.extra_hints,
            fragment,
        })
    }

    /// Serializes this URI in canonical form (`spec/URI.md` section 3).
    pub fn to_canonical_string(&self) -> String {
        let mut out = String::from("ctx://");
        match &self.target {
            UriTarget::Alias { alias } => {
                if self.namespace == "local" && self.rev.is_none() && self.node_id.is_none() {
                    out.push_str(alias);
                } else {
                    out.push_str(&self.namespace);
                    out.push('/');
                    out.push_str(alias);
                    if let Some(nid) = &self.node_id {
                        out.push_str("/nodes/");
                        out.push_str(nid);
                    }
                }
            }
            UriTarget::CapsuleId { capsule_id } => {
                out.push_str(&self.namespace);
                out.push_str("/id/");
                out.push_str(capsule_id);
                if let Some(nid) = &self.node_id {
                    out.push_str("/nodes/");
                    out.push_str(nid);
                }
            }
        }

        let mut params: BTreeMap<&str, String> = BTreeMap::new();
        if let Some(b) = self.budget {
            params.insert("budget", b.to_string());
        }
        if let Some(bb) = self.byte_budget {
            params.insert("byte_budget", bb.to_string());
        }
        if let Some(l) = &self.lens {
            params.insert("lens", l.clone());
        }
        if let Some(r) = &self.rev {
            params.insert("rev", r.clone());
        }
        for (k, v) in &self.extra_hints {
            params.insert(k.as_str(), v.clone());
        }

        if !params.is_empty() {
            out.push('?');
            for (idx, (k, v)) in params.into_iter().enumerate() {
                if idx > 0 {
                    out.push('&');
                }
                out.push_str(k);
                out.push('=');
                out.push_str(&v);
            }
        }

        if let Some(frag) = &self.fragment {
            out.push('#');
            out.push_str(frag);
        }

        out
    }

    /// Returns the resolution identity string (fragment and non-identity presentation hints stripped).
    pub fn resolution_identity(&self) -> String {
        let mut copy = self.clone();
        copy.lens = None;
        copy.budget = None;
        copy.byte_budget = None;
        copy.extra_hints.clear();
        copy.fragment = None;
        copy.to_canonical_string()
    }

    /// Formats a plain-text copyable fallback for applications that strip custom URI schemes.
    pub fn to_copyable_fallback(&self) -> String {
        format!("CTX[{}]", self.to_canonical_string())
    }

    /// Parses either a raw `ctx://` URI or a `CTX[ctx://...]` copyable fallback token.
    pub fn parse_with_fallback(input: &str) -> Result<Self, ProtocolError> {
        let trimmed = input.trim();
        if let Some(inner) = trimmed
            .strip_prefix("CTX[")
            .and_then(|s| s.strip_suffix(']'))
        {
            Self::parse(inner)
        } else {
            Self::parse(trimmed)
        }
    }
}

impl fmt::Display for CtxUri {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_canonical_string())
    }
}

fn validate_percent_encoding(raw: &str) -> Result<(), ProtocolError> {
    let bytes = raw.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(ProtocolError::new(
                    ErrorCode::UriAmbiguousEncoding,
                    "truncated percent-encoding sequence",
                ));
            }
            let h1 = from_hex(bytes[i + 1]);
            let h2 = from_hex(bytes[i + 2]);
            let (Some(hi), Some(lo)) = (h1, h2) else {
                return Err(ProtocolError::new(
                    ErrorCode::UriAmbiguousEncoding,
                    "invalid hex digits in percent-encoding",
                ));
            };
            let decoded = (hi << 4) | lo;
            // Reject encoded slash, backslash, NUL, dot, or any RFC 3986 unreserved char.
            if matches!(decoded, b'/' | b'\\' | 0x00 | b'.') || is_rfc3986_unreserved(decoded) {
                return Err(ProtocolError::new(
                    ErrorCode::UriAmbiguousEncoding,
                    format!("ambiguous or forbidden percent-encoding '%{decoded:02X}'"),
                ));
            }
            i += 3;
        } else {
            i += 1;
        }
    }
    Ok(())
}

fn from_hex(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn is_rfc3986_unreserved(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~')
}

fn parse_path_segments(path: &str) -> Result<Vec<&str>, ProtocolError> {
    if path.is_empty() {
        return Ok(Vec::new());
    }
    if path == "/" {
        return Err(ProtocolError::new(
            ErrorCode::UriInvalidPath,
            "trailing slash without resource segment",
        ));
    }
    if !path.starts_with('/') {
        return Err(ProtocolError::new(
            ErrorCode::UriInvalidPath,
            "path must start with '/'",
        ));
    }
    if path.ends_with('/') {
        return Err(ProtocolError::new(
            ErrorCode::UriInvalidPath,
            "trailing slash is forbidden in ctx URIs",
        ));
    }
    let mut segments = Vec::new();
    for seg in path[1..].split('/') {
        if seg.is_empty() {
            return Err(ProtocolError::new(
                ErrorCode::UriInvalidPath,
                "empty path segment '//' is forbidden",
            ));
        }
        if seg == "." || seg == ".." {
            return Err(ProtocolError::new(
                ErrorCode::UriPathTraversal,
                "dot-segment path traversal is forbidden",
            ));
        }
        segments.push(seg);
    }
    Ok(segments)
}

pub(crate) fn validate_namespace(ns: &str) -> Result<(), ProtocolError> {
    let bytes = ns.as_bytes();
    if bytes.is_empty() || bytes.len() > 63 {
        return Err(ProtocolError::new(
            ErrorCode::UriInvalidAuthority,
            "namespace must be 1..=63 chars",
        ));
    }
    if !bytes[0].is_ascii_lowercase() || bytes[bytes.len() - 1] == b'-' {
        return Err(ProtocolError::new(
            ErrorCode::UriInvalidAuthority,
            "namespace must start with lowercase letter and not end with '-'",
        ));
    }
    if ns.contains("--")
        || !bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
    {
        return Err(ProtocolError::new(
            ErrorCode::UriInvalidAuthority,
            "namespace contains invalid characters",
        ));
    }
    Ok(())
}

pub(crate) fn validate_alias(alias: &str) -> Result<(), ProtocolError> {
    let parts: Vec<&str> = alias.split('.').collect();
    if parts.len() != 3 {
        return Err(ProtocolError::new(
            ErrorCode::UriInvalidAuthority,
            "alias must consist of exactly three dot-separated labels",
        ));
    }
    for part in parts {
        let bytes = part.as_bytes();
        if bytes.len() < 2 || bytes.len() > 32 {
            return Err(ProtocolError::new(
                ErrorCode::UriInvalidAuthority,
                "each alias label must be 2..=32 chars",
            ));
        }
        if !bytes[0].is_ascii_lowercase()
            || !bytes
                .iter()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        {
            return Err(ProtocolError::new(
                ErrorCode::UriInvalidAuthority,
                "alias labels must start with a lowercase letter and be ASCII alphanumeric",
            ));
        }
    }
    Ok(())
}

pub(crate) fn validate_safe_id(id: &str, err_code: ErrorCode) -> Result<(), ProtocolError> {
    if id.is_empty() || id.len() > 128 || id == "." || id == ".." {
        return Err(ProtocolError::new(
            err_code,
            format!("invalid identifier '{id}'"),
        ));
    }
    if !id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(ProtocolError::new(
            err_code,
            format!("identifier '{id}' contains disallowed characters"),
        ));
    }
    Ok(())
}

pub(crate) fn parse_canonical_uuid(s: &str, err_code: ErrorCode) -> Result<String, ProtocolError> {
    if s.len() != 36 {
        return Err(ProtocolError::new(
            err_code,
            format!("UUID '{s}' must be 36-character hyphenated format"),
        ));
    }
    let parsed = Uuid::parse_str(s)
        .map_err(|_| ProtocolError::new(err_code, format!("invalid UUID '{s}'")))?;
    Ok(parsed.hyphenated().to_string())
}

fn validate_lens(lens: &str) -> Result<(), ProtocolError> {
    let bytes = lens.as_bytes();
    if bytes.is_empty() || bytes.len() > 64 || !bytes[0].is_ascii_lowercase() {
        return Err(ProtocolError::new(
            ErrorCode::UriInvalidSyntax,
            "invalid lens identifier",
        ));
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(ProtocolError::new(
            ErrorCode::UriInvalidSyntax,
            "lens contains invalid characters",
        ));
    }
    Ok(())
}

fn parse_positive_u64(raw: &str, max: u64, name: &str) -> Result<u64, ProtocolError> {
    if !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ProtocolError::new(
            ErrorCode::UriInvalidSyntax,
            format!("{name} must be a positive base-10 integer"),
        ));
    }
    let n: u64 = raw.parse().map_err(|_| {
        ProtocolError::new(
            ErrorCode::UriInvalidSyntax,
            format!("{name} integer overflow"),
        )
    })?;
    if n == 0 || n > max {
        return Err(ProtocolError::new(
            ErrorCode::UriInvalidSyntax,
            format!("{name} must be in 1..={max}"),
        ));
    }
    Ok(n)
}

fn validate_extension_param_key(key: &str) -> Result<(), ProtocolError> {
    let bytes = key.as_bytes();
    if bytes.len() < 3 || bytes.len() > 32 {
        return Err(ProtocolError::new(
            ErrorCode::UriInvalidSyntax,
            "x_ query parameter key length out of bounds",
        ));
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-'))
    {
        return Err(ProtocolError::new(
            ErrorCode::UriInvalidSyntax,
            "x_ query parameter key contains invalid characters",
        ));
    }
    Ok(())
}

fn validate_extension_param_val(val: &str) -> Result<(), ProtocolError> {
    if val.len() > 256 {
        return Err(ProtocolError::new(
            ErrorCode::LimitExceeded,
            "query parameter value exceeds 256 bytes",
        ));
    }
    if !val
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~' | b':' | b'%'))
    {
        return Err(ProtocolError::new(
            ErrorCode::UriInvalidSyntax,
            "query parameter value contains invalid characters",
        ));
    }
    Ok(())
}

fn validate_fragment(frag: &str) -> Result<(), ProtocolError> {
    if frag.len() > 256 {
        return Err(ProtocolError::new(
            ErrorCode::LimitExceeded,
            "fragment exceeds 256 bytes",
        ));
    }
    if !frag.bytes().all(|b| {
        b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'-' | b'.'
                    | b'_'
                    | b'~'
                    | b':'
                    | b'@'
                    | b'!'
                    | b'$'
                    | b'&'
                    | b'='
                    | b','
                    | b'/'
                    | b'?'
                    | b'%'
            )
    }) {
        return Err(ProtocolError::new(
            ErrorCode::UriInvalidSyntax,
            "fragment contains invalid characters",
        ));
    }
    Ok(())
}

#[derive(Default)]
struct ParsedQuery {
    rev: Option<String>,
    lens: Option<String>,
    budget: Option<u64>,
    byte_budget: Option<u64>,
    extra_hints: BTreeMap<String, String>,
}

fn parse_authority_and_path(
    authority_raw: &str,
    path_raw: &str,
) -> Result<(String, UriTarget, Option<String>), ProtocolError> {
    let authority = authority_raw.to_ascii_lowercase();
    let authority_labels: Vec<&str> = authority.split('.').collect();
    let segments = parse_path_segments(path_raw)?;

    match authority_labels.len() {
        3 => {
            validate_alias(&authority)?;
            let node_id = match segments.as_slice() {
                [] => None,
                ["nodes", nid] => {
                    validate_safe_id(nid, ErrorCode::UriInvalidPath)?;
                    Some((*nid).to_string())
                }
                _ => {
                    return Err(ProtocolError::new(
                        ErrorCode::UriInvalidPath,
                        "three-label alias authority only allows empty path or /nodes/<node-id>",
                    ));
                }
            };
            Ok((
                "local".to_string(),
                UriTarget::Alias { alias: authority },
                node_id,
            ))
        }
        1 => {
            validate_namespace(&authority)?;
            match segments.as_slice() {
                ["id", uuid_str] => {
                    let canonical_uuid = parse_canonical_uuid(uuid_str, ErrorCode::UriInvalidPath)?;
                    Ok((
                        authority,
                        UriTarget::CapsuleId {
                            capsule_id: canonical_uuid,
                        },
                        None,
                    ))
                }
                ["id", uuid_str, "nodes", nid] => {
                    let canonical_uuid = parse_canonical_uuid(uuid_str, ErrorCode::UriInvalidPath)?;
                    validate_safe_id(nid, ErrorCode::UriInvalidPath)?;
                    Ok((
                        authority,
                        UriTarget::CapsuleId {
                            capsule_id: canonical_uuid,
                        },
                        Some((*nid).to_string()),
                    ))
                }
                [alias_raw] => {
                    let alias = alias_raw.to_ascii_lowercase();
                    validate_alias(&alias)?;
                    Ok((authority, UriTarget::Alias { alias }, None))
                }
                [alias_raw, "nodes", nid] => {
                    let alias = alias_raw.to_ascii_lowercase();
                    validate_alias(&alias)?;
                    validate_safe_id(nid, ErrorCode::UriInvalidPath)?;
                    Ok((
                        authority,
                        UriTarget::Alias { alias },
                        Some((*nid).to_string()),
                    ))
                }
                _ => Err(ProtocolError::new(
                    ErrorCode::UriInvalidPath,
                    "namespace URI requires /<alias>[/nodes/<id>] or /id/<uuid>[/nodes/<id>]",
                )),
            }
        }
        _ => Err(ProtocolError::new(
            ErrorCode::UriInvalidAuthority,
            "authority must be a single-label namespace or three-label alias",
        )),
    }
}

fn parse_query_params(query_opt: Option<&str>) -> Result<ParsedQuery, ProtocolError> {
    let mut out = ParsedQuery::default();
    let Some(query) = query_opt else {
        return Ok(out);
    };
    if query.is_empty() {
        return Err(ProtocolError::new(
            ErrorCode::UriInvalidSyntax,
            "empty query string '?' is not allowed",
        ));
    }

    let mut seen_keys = std::collections::BTreeSet::new();
    for pair in query.split('&') {
        if pair.is_empty() {
            return Err(ProtocolError::new(
                ErrorCode::UriInvalidSyntax,
                "empty query parameter segment",
            ));
        }
        let Some((key_raw, val_raw)) = pair.split_once('=') else {
            return Err(ProtocolError::new(
                ErrorCode::UriInvalidSyntax,
                "query parameter must be key=value",
            ));
        };
        if key_raw.is_empty() || val_raw.is_empty() {
            return Err(ProtocolError::new(
                ErrorCode::UriInvalidSyntax,
                "query parameter key and value must be non-empty",
            ));
        }
        let key = key_raw.to_ascii_lowercase();
        if !seen_keys.insert(key.clone()) {
            return Err(ProtocolError::new(
                ErrorCode::UriDuplicateParam,
                format!("duplicate query parameter '{key}'"),
            ));
        }

        if key.starts_with("sec_")
            || key.starts_with("req_")
            || FORBIDDEN_SECURITY_PARAMS.contains(&key.as_str())
        {
            return Err(ProtocolError::new(
                ErrorCode::UriForbiddenSecurityParam,
                format!("security-critical query parameter '{key}' is forbidden"),
            ));
        }

        match key.as_str() {
            "rev" => {
                out.rev = Some(parse_canonical_uuid(val_raw, ErrorCode::UriInvalidSyntax)?);
            }
            "lens" => {
                validate_lens(val_raw)?;
                out.lens = Some(val_raw.to_string());
            }
            "budget" => {
                out.budget = Some(parse_positive_u64(val_raw, MAX_TOKEN_BUDGET, "budget")?);
            }
            "byte_budget" => {
                out.byte_budget =
                    Some(parse_positive_u64(val_raw, MAX_BYTE_BUDGET, "byte_budget")?);
            }
            other if other.starts_with("x_") => {
                validate_extension_param_key(other)?;
                validate_extension_param_val(val_raw)?;
                out.extra_hints
                    .insert(other.to_string(), val_raw.to_string());
            }
            other => {
                return Err(ProtocolError::new(
                    ErrorCode::UriUnknownParam,
                    format!("unknown query parameter '{other}'"),
                ));
            }
        }
    }
    Ok(out)
}
