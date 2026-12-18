# CTX Exchange Manifest & Envelope Specification (v1.0)

**Status:** Normative (G0 Draft) · **RFC:** RFC-CTX-001

## 1. Overview

The CTX Exchange Manifest is a JSON UTF-8 document describing a single immutable revision of a capsule graph. It is completely independent of OS, database engine, CRDT library, AI model, or domain profile.

## 2. Top-Level Fields

| Field | Type | Required | Description |
|---|---|---|---|
| `version` | string (`"1.0"`) | Yes | Protocol manifest version. Major mismatch MUST be rejected (`UNSUPPORTED_VERSION`). |
| `id` | UUID string | Yes | Durable capsule ID (lowercase canonical UUID, UUIDv7 recommended). |
| `revision` | UUID string | Yes | Immutable revision ID (lowercase canonical UUID, UUIDv7 recommended). |
| `parents` | `UUID[]` | Yes | Zero or more parent revision IDs (no duplicates, must not contain `revision`). |
| `nodes` | `Node[]` | Yes | List of nodes in this revision (unique `id` per node). |
| `edges` | `Edge[]` | Yes | Directed relationships between nodes (unique `id` per edge; `source` and `target` must reference nodes present in `nodes` unless explicitly marked detached/external in `detachedSources` or `tombstones`). |
| `requiredFeatures` | `string[]` | No | Feature URIs/tokens required to safely interpret/write this manifest. Implementations MUST reject any manifest containing an unsupported token with `UNSUPPORTED_REQUIRED_FEATURE` before writing. |
| `tombstones` | `Tombstone[]` | No | Deletion markers (`id`, `kind`: `"node"|"edge"`, `deletedAt`, `actor`, optional `reason`). |
| `detachedSources` | `DetachedSource[]` | No | References to detached/unbundled source origins (`id`, `uri`, `mediaType`, `digest`, `size`, `capturedAt`, `resolved: false`). Always inert. |
| `derivedRepresentations` | `DerivedRepresentation[]` | No | Metadata about derived outputs (`id`, `sourceRevision`, `inputNodeIds`, `transform`, `transformVersion`, `outputNodeId`, `stale`). |
| `extensions` | `Record<string, JsonValue>` | No | Namespaced extension map (keys like `org.example.profile`). |
| *(unknown fields)* | `JsonValue` | No | Unknown optional fields at top-level, node, edge, or origin MUST survive parse -> edit -> serialize round-trips. |

## 3. Node Structure

| Field | Type | Required | Description |
|---|---|---|---|
| `id` | string | Yes | Stable node ID (`^[A-Za-z0-9._-]{1,128}$`, not `.` or `..`). |
| `mediaType` | string | Yes | Valid RFC 2045/6838 MIME type (`type/subtype`, optional parameters). |
| `payload` | `PayloadDescriptor` | Yes | Exactly one of `inline`, `objectRef`, or `externalRef`. |
| `origin` | `OriginRecord` | Yes | Provenance assertion (`actor`, `observedAt`, optional `authenticated`, `captureKind`, `importedFrom`). |
| `schemaUri` | string | No | Optional inert schema identifier URI. Implementations MUST NEVER fetch or execute `schemaUri`. |
| `extensions` | `Record<string, JsonValue>` | No | Namespaced optional extension values. |

### 3.1 Payload Descriptors

1. **Inline bytes:** `{ "base64": "<standard RFC 4648 base64>" }`
   - Strict base64 decoding (valid alphabet, canonical padding, no extraneous garbage).
   - Maximum inline decoded byte limit for protocol conformance: `16 MiB` (configurable lower threshold, e.g., 4 KiB, for local vault staging).
2. **Bundled object reference:** `{ "objectId": "<safe-id>", "digest": "sha256:<64-hex>", "size": <non-negative safe int> }`
   - `objectId` must match `^[A-Za-z0-9._-]{1,128}$` and must not be `.` or `..`.
   - `digest` must be lowercase `sha256:<64 hex chars>`.
   - `size` must be an integer `0 <= size <= 2^53 - 1`.
3. **Inert external reference:** `{ "externalRef": { "uri": "<uri>", "resolved": false, "mediaType"?: "<mime>", "digest"?: "sha256:...", "size"?: <int> } }`
   - External references MUST remain inert (`resolved: false` on exchange) and MUST NEVER be auto-fetched on parse, inspect, or import.

## 4. Origin & Provenance Rules

- `origin.actor`: non-empty string identifying issuer (e.g., `local:cli`, `local:importer`, `browser:chromium-native-host`, `peer:<device-id>`).
- `origin.observedAt`: strict RFC 3339 UTC/offset timestamp.
- `origin.authenticated` (optional boolean, default `false` on import): distinguishes daemon-authenticated local events from client-claimed or imported provenance. On `.ctxpack` import, importers MUST NOT mark imported origins as locally authenticated; instead record `importedFrom` or retain `authenticated: false`.
- `origin.captureKind` (optional enum: `"verbatim" | "excerpt" | "derived"`): distinguishes lossless full capture from web excerpts or generated derivatives.

## 5. Edge Structure

| Field | Type | Required | Description |
|---|---|---|---|
| `id` | string | Yes | Stable edge ID (`^[A-Za-z0-9._-]{1,128}$`, not `.` or `..`). |
| `source` | string | Yes | Node ID of source node (must exist in `nodes`). |
| `relation` | string | Yes | Non-empty relation string (1..=256 chars, e.g. `annotates`, `contradicts`, `com.acme.cad:references-layer`). Cycles and self-loops are valid! |
| `target` | string | Yes | Node ID of target node (must exist in `nodes`). |
| `origin` | `OriginRecord` | No | Optional edge provenance. |
| `extensions` | `Record<string, JsonValue>` | No | Namespaced optional extension values. |

## 6. Numeric Limits & Round-Trip Semantics

1. **JSON numbers in extensions and unknown fields:**
   - Must be finite (no `NaN`, `Infinity`, `-Infinity`).
   - Integers MUST fall within IEEE 754 safe integer range `[-(2^53 - 1), 2^53 - 1]` (`-9007199254740991` to `9007199254740991`) so Rust and TypeScript/JavaScript preserve exact numeric identity without precision loss. Values outside safe integer range (unless explicitly represented as decimal strings) MUST be rejected with `NUMERIC_OUT_OF_RANGE`.
2. **Opaque payload preservation:** Inline base64 bytes and referenced object bytes MUST round-trip bit-for-bit (identical SHA-256).
3. **Unknown optional fields:** Preserved semantically across Rust <-> TypeScript <-> Rust round-trips.
4. **Canonical Graph Identity Digest:**
   - For interoperability verification, canonical graph identity is computed as SHA-256 over a canonical JSON serialization (UTF-8, object keys sorted recursively by UTF-16/Unicode code-point lexicographical order, no insignificant whitespace, nodes sorted by `id`, edges sorted by `id`, parents sorted lexicographically, inline base64 normalized to decoded SHA-256 + byte length).
   - Both Rust and TypeScript implementations MUST compute the identical 64-character hex `graphIdentity` digest for any valid manifest!
