# CTX Operations, Errors & Portable Bundle Specification (v1.0)

**Status:** Normative (G0 Draft) · **RFC:** RFC-CTX-001

## 1. Core Operations

| Operation | Inputs | Required Behavior |
|---|---|---|
| `capsule.create` | `alias?`, `namespace?`, `initialNodes?`, `initialEdges?`, `idempotencyKey` | Creates durable UUIDv7 `id`, initial `revision`, optional generated alias, returns visible summary. |
| `capsule.list` | `namespace?`, `cursor?`, `limit?`, `includeArchived?` | Returns only capsules visible to caller's grant, paginated with opaque cursor and stable revision heads. |
| `capsule.resolve` | `uri` | Validates URI without network lookup; checks authorization; returns durable `id`, resolved `revision`, optional `nodeId`, and effective view options. Returns `NOT_FOUND` for unauthorized capsules. |
| `capsule.inspect` | `capsuleId`, `revision?`, `includeHistory?`, `mask?` | Returns visible manifest/summary pinned to a stable `revision`. Never widens caller's grant. |
| `capsule.commit` | `capsuleId`, `baseRevision`, `operations[]`, `idempotencyKey` | Atomic optimistic-concurrency commit. Verifies grant before replaying prior idempotent results. Rejects reused `idempotencyKey` with different payload (`IDEMPOTENCY_CONFLICT`). Returns `REVISION_CONFLICT` if head moved. |
| `payload.read` | `capsuleId`, `revision`, `nodeId`, `range?` | Authorizes object, enforces streaming limits, verifies length & SHA-256 integrity. Under mandatory masking, filters full logical content before serving ranges. |
| `payload.attach` / `payload.detach` | `capsuleId`, `baseRevision`, `stream/handle`, `mediaType`, `idempotencyKey` | Streams into staging with size limits, computes digest, rejects arbitrary OS paths (must use approved handles/streams), commits atomically. |
| `events.subscribe` / `events.resume` | `cursor?`, `capsuleIds?` | Streams committed outbox notifications with opaque cursors and explicit `resyncRequired: true` signal on gaps. Immediately terminates/filters on grant revocation. |
| `capsule.project` | `capsuleId`, `revision?`, `lens?`, `budget?`, `byteBudget?`, `format` | Pins revision, selects authorized nodes, applies required filters/redaction, renders safely, binds output to `(revision, policyVersion)`. |
| `bundle.export` / `bundle.import` | `capsuleId`, `revision?`, `scope?` / `bundleStream`, `mode` (`restore|fork|merge`) | Validates all entries before commit. Distinguishes restore, fork, merge. Never silently overwrites an existing capsule ID. |
| `grant.issue` / `grant.revoke` | `principal`, `capsuleId`, `scope`, `operations`, `expiresAt`, `disclosurePolicy` | Requires administrative/owner rights. Records minimal audit event (no content/tokens/paths). |
| `capsule.archive` / `capsule.delete` | `capsuleId`, `hardDelete?` | Requires owner rights. Archive marks read-only; delete includes history, derived caches, search indexes, and staging. |

## 2. Wire Envelope, Limits & Negotiation

- **Protocol negotiation:** Every client handshake sends `protocolVersion: "1.0"` and supported feature list; daemon replies with negotiated version or `UNSUPPORTED_VERSION`.
- **Request metadata:** Every request carries a `requestId` (UUID) and optional `timeoutMs` / cancellation token.
- **Pagination:** Default page size `50`, max `500`, opaque string `nextCursor`.
- **Size limits (defaults):**
  - Max single JSON control message: `4 MiB`
  - Max inline base64 payload in manifest: `16 MiB`
  - Max nodes per manifest: `100,000`
  - Max edges per manifest: `250,000`
  - Max URI length: `2,048` bytes
  - Max JSON nesting depth: `64`

## 3. Machine-Readable Error Catalog

All errors serialize as:

```json
{
  "code": "REVISION_CONFLICT",
  "message": "Base revision does not match current head",
  "retryable": true,
  "requestId": "01958d27-59d0-7000-8000-000000000099",
  "details": {}
}
```

| Error Code | Retryable | Semantics |
|---|---|---|
| `INVALID_REQUEST` | No | Malformed JSON, missing required field, invalid schema. |
| `URI_INVALID_SYNTAX` | No | Fails RFC 3986 or `ctx://` scheme parsing. |
| `URI_INVALID_AUTHORITY` | No | Authority is neither valid single-label namespace nor three-label alias. |
| `URI_FORBIDDEN_COMPONENT` | No | Contains credentials (`@`) or port (`:port`). |
| `URI_PATH_TRAVERSAL` | No | Contains `.` or `..` path traversal segments. |
| `URI_AMBIGUOUS_ENCODING` | No | Contains `%2f`, `%5c`, `%00`, `%2e`, invalid `%`, or over-encoded unreserved chars. |
| `URI_DUPLICATE_PARAM` | No | Duplicate query parameter key. |
| `URI_FORBIDDEN_SECURITY_PARAM` | No | Contains forbidden/security-critical query parameter (`sec_*`, `req_*`, `grant`, `token`, etc.). |
| `URI_UNKNOWN_PARAM` | No | Unrecognized unprefixed query parameter. |
| `URI_INVALID_PATH` | No | Unsupported path shape, backslash, control char, or bad ID format. |
| `NAMESPACE_UNKNOWN` | No | Namespace is not registered locally (no network lookup performed). |
| `UNSUPPORTED_VERSION` | No | Unsupported protocol or manifest version. |
| `UNSUPPORTED_REQUIRED_FEATURE` | No | Manifest demands a feature in `requiredFeatures` unsupported by this implementation. |
| `INVALID_MANIFEST` | No | Manifest fails structural, UUID, timestamp, edge reference, or base64 checks. |
| `NUMERIC_OUT_OF_RANGE` | No | JSON number is non-finite or exceeds IEEE 754 safe integer range. |
| `LIMIT_EXCEEDED` | No | Payload, message, node count, URI length, or nesting depth exceeds limit. |
| `NOT_FOUND` | No | Resource does not exist **or** caller lacks authorization to observe its existence. |
| `UNAUTHORIZED` | No | Missing, invalid, or expired client session authentication. |
| `FORBIDDEN` | No | Authenticated caller is explicitly denied a write/admin action on a visible resource. |
| `REVISION_CONFLICT` | Yes | Optimistic concurrency failure (`baseRevision` != current head). |
| `IDEMPOTENCY_CONFLICT` | No | Same `idempotencyKey` reused with a different request payload. |
| `ALIAS_COLLISION` | Yes | Alias already exists or is a retired reservation; caller must remap or retry. |
| `INTEGRITY_MISMATCH` | No | Payload byte length or SHA-256 digest mismatch. |
| `BUNDLE_INVALID` | No | `.ctxpack` fails zip/tar safety, traversal, symlink, duplicate entry, or missing object checks. |
| `BUDGET_IMPOSSIBLE` | No | Requested token/byte budget cannot fit mandatory sections. |
| `POLICY_BLOCKED` | No | Disclosure or operation blocked by managed or owner policy. |
| `RESYNC_REQUIRED` | Yes | Subscription cursor expired or gap detected; caller must re-inspect state. |
| `CANCELLED` | Yes | Caller cancelled the request. |
| `TIMEOUT` | Yes | Operation exceeded deadline. |
| `STORAGE_UNAVAILABLE` | Yes | Vault locked, busy, or disk space exhausted. |
| `INTERNAL_ERROR` | Yes | Unexpected internal failure (never leaks content or stack secrets). |

## 4. Portable Bundle Contract (`.ctxpack`)

A `.ctxpack` archive is a ZIP (STORE/DEFLATE) containing:
- `manifest.json` at archive root (valid `1.0` exchange manifest).
- `objects/<objectId>` entries for every `objectRef` payload referenced in `manifest.json`.
- **Forbidden in default portable bundles:** grants, session tokens, encryption keys, active subscriptions, redaction reverse-maps, local OS file paths, unreferenced objects, symlinks, absolute paths, `..` traversal, duplicate archive entry names, or decompression ratios exceeding anti-bomb bounds.
- Private encrypted backups use a distinct format (`.ctxbackup`) encrypted under a user-controlled recovery key.
