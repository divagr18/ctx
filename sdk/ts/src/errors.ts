export type ErrorCode =
  | "INVALID_REQUEST"
  | "URI_INVALID_SYNTAX"
  | "URI_INVALID_AUTHORITY"
  | "URI_FORBIDDEN_COMPONENT"
  | "URI_PATH_TRAVERSAL"
  | "URI_AMBIGUOUS_ENCODING"
  | "URI_DUPLICATE_PARAM"
  | "URI_FORBIDDEN_SECURITY_PARAM"
  | "URI_UNKNOWN_PARAM"
  | "URI_INVALID_PATH"
  | "NAMESPACE_UNKNOWN"
  | "UNSUPPORTED_VERSION"
  | "UNSUPPORTED_REQUIRED_FEATURE"
  | "INVALID_MANIFEST"
  | "NUMERIC_OUT_OF_RANGE"
  | "LIMIT_EXCEEDED"
  | "NOT_FOUND"
  | "UNAUTHORIZED"
  | "FORBIDDEN"
  | "REVISION_CONFLICT"
  | "IDEMPOTENCY_CONFLICT"
  | "ALIAS_COLLISION"
  | "INTEGRITY_MISMATCH"
  | "BUNDLE_INVALID"
  | "BUDGET_IMPOSSIBLE"
  | "POLICY_BLOCKED"
  | "RESYNC_REQUIRED"
  | "CANCELLED"
  | "TIMEOUT"
  | "STORAGE_UNAVAILABLE"
  | "INTERNAL_ERROR";

const RETRYABLE_CODES = new Set<ErrorCode>([
  "REVISION_CONFLICT",
  "ALIAS_COLLISION",
  "RESYNC_REQUIRED",
  "CANCELLED",
  "TIMEOUT",
  "STORAGE_UNAVAILABLE",
  "INTERNAL_ERROR",
]);

export class ProtocolError extends Error {
  readonly code: ErrorCode;
  readonly retryable: boolean;

  constructor(code: ErrorCode, message: string) {
    super(`${code}: ${message}`);
    this.name = "ProtocolError";
    this.code = code;
    this.retryable = RETRYABLE_CODES.has(code);
  }
}
