use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;

/// Machine-readable protocol error codes matching `spec/OPERATIONS.md`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ErrorCode {
    InvalidRequest,
    UriInvalidSyntax,
    UriInvalidAuthority,
    UriForbiddenComponent,
    UriPathTraversal,
    UriAmbiguousEncoding,
    UriDuplicateParam,
    UriForbiddenSecurityParam,
    UriUnknownParam,
    UriInvalidPath,
    NamespaceUnknown,
    UnsupportedVersion,
    UnsupportedRequiredFeature,
    InvalidManifest,
    NumericOutOfRange,
    LimitExceeded,
    NotFound,
    Unauthorized,
    Forbidden,
    RevisionConflict,
    IdempotencyConflict,
    AliasCollision,
    IntegrityMismatch,
    BundleInvalid,
    BudgetImpossible,
    PolicyBlocked,
    ResyncRequired,
    Cancelled,
    Timeout,
    StorageUnavailable,
    InternalError,
}

impl ErrorCode {
    /// Returns the canonical `SCREAMING_SNAKE_CASE` wire code.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::InvalidRequest => "INVALID_REQUEST",
            Self::UriInvalidSyntax => "URI_INVALID_SYNTAX",
            Self::UriInvalidAuthority => "URI_INVALID_AUTHORITY",
            Self::UriForbiddenComponent => "URI_FORBIDDEN_COMPONENT",
            Self::UriPathTraversal => "URI_PATH_TRAVERSAL",
            Self::UriAmbiguousEncoding => "URI_AMBIGUOUS_ENCODING",
            Self::UriDuplicateParam => "URI_DUPLICATE_PARAM",
            Self::UriForbiddenSecurityParam => "URI_FORBIDDEN_SECURITY_PARAM",
            Self::UriUnknownParam => "URI_UNKNOWN_PARAM",
            Self::UriInvalidPath => "URI_INVALID_PATH",
            Self::NamespaceUnknown => "NAMESPACE_UNKNOWN",
            Self::UnsupportedVersion => "UNSUPPORTED_VERSION",
            Self::UnsupportedRequiredFeature => "UNSUPPORTED_REQUIRED_FEATURE",
            Self::InvalidManifest => "INVALID_MANIFEST",
            Self::NumericOutOfRange => "NUMERIC_OUT_OF_RANGE",
            Self::LimitExceeded => "LIMIT_EXCEEDED",
            Self::NotFound => "NOT_FOUND",
            Self::Unauthorized => "UNAUTHORIZED",
            Self::Forbidden => "FORBIDDEN",
            Self::RevisionConflict => "REVISION_CONFLICT",
            Self::IdempotencyConflict => "IDEMPOTENCY_CONFLICT",
            Self::AliasCollision => "ALIAS_COLLISION",
            Self::IntegrityMismatch => "INTEGRITY_MISMATCH",
            Self::BundleInvalid => "BUNDLE_INVALID",
            Self::BudgetImpossible => "BUDGET_IMPOSSIBLE",
            Self::PolicyBlocked => "POLICY_BLOCKED",
            Self::ResyncRequired => "RESYNC_REQUIRED",
            Self::Cancelled => "CANCELLED",
            Self::Timeout => "TIMEOUT",
            Self::StorageUnavailable => "STORAGE_UNAVAILABLE",
            Self::InternalError => "INTERNAL_ERROR",
        }
    }

    /// Indicates whether callers may safely retry this error class.
    pub fn is_retryable(self) -> bool {
        matches!(
            self,
            Self::RevisionConflict
                | Self::AliasCollision
                | Self::ResyncRequired
                | Self::Cancelled
                | Self::Timeout
                | Self::StorageUnavailable
                | Self::InternalError
        )
    }
}

/// Structured wire error envelope.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ErrorEnvelope {
    pub code: ErrorCode,
    pub message: String,
    pub retryable: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub details: Option<Value>,
}

/// Core protocol error carrying a stable machine-readable code.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("{code:?}: {message}")]
pub struct ProtocolError {
    pub code: ErrorCode,
    pub message: String,
}

impl ProtocolError {
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    pub fn into_envelope(self, request_id: Option<String>) -> ErrorEnvelope {
        ErrorEnvelope {
            code: self.code,
            message: self.message,
            retryable: self.code.is_retryable(),
            request_id,
            details: None,
        }
    }
}
