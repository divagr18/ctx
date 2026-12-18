# CTX URI Addressing & Resolution Specification (v1.0)

**Status:** Normative (G0 Draft) · **RFC:** RFC-CTX-001

## 1. Candidate Forms

| Form | Example | Semantics |
|---|---|---|
| Local alias (live head) | `ctx://cedar.glass.orbit` | Resolves alias `cedar.glass.orbit` in default `local` namespace at current head. |
| Scoped alias + exact revision | `ctx://local/cedar.glass.orbit?rev=01958d27-59d0-7000-8000-000000000002` | Exact immutable revision in named registry. |
| Stable node reference | `ctx://local/id/01958d27-59d0-7000-8000-000000000001/nodes/n1` | Durable capsule UUID + stable node ID (optional `?rev=<uuid>`). |
| Namespaced alias + presentation preferences | `ctx://team-eng/cedar.glass.orbit?lens=compact&budget=800` | Registered namespace with non-authoritative presentation hints. |

## 2. Grammar & Structural Rules

1. **Scheme:** Must be `ctx` (case-insensitive on parse; canonicalized to lowercase `ctx`).
2. **Authority (RFC 3986 compliant):**
   - **Credentials forbidden:** Any `userinfo@` component (including `@` in authority) MUST be rejected with `URI_FORBIDDEN_COMPONENT`. Revision selection uses `?rev=<uuid>`, never `@rev`.
   - **Ports forbidden:** Any `:port` component MUST be rejected with `URI_FORBIDDEN_COMPONENT`.
   - **Single-label authority (`<namespace>`):** Reserved for known/registered namespaces (e.g., `local`, `team-eng`). Pattern: `^[a-z][a-z0-9-]{0,62}$` (no leading/trailing hyphen, no consecutive `--`, lowercase canonical).
   - **Three-label authority (`<w1>.<w2>.<w3>`):** Reserved for local human aliases (shorthand for namespace `local`). Each label MUST match `^[a-z][a-z0-9]{1,31}$`. Path MUST be empty or `/` (or `/nodes/<node-id>` when addressing a node via local alias).
   - Any other label count in authority (e.g., 2 labels `a.b`, 4 labels `a.b.c.d`, empty authority, IP literal) MUST be rejected with `URI_INVALID_AUTHORITY`.
3. **Path:**
   - When authority is a **three-label alias**: path may be empty (capsule head) or `/nodes/<node-id>`.
   - When authority is a **single-label namespace**: path MUST be one of:
     - `/<alias>` (three-label alias)
     - `/<alias>/nodes/<node-id>`
     - `/id/<capsule-uuid>`
     - `/id/<capsule-uuid>/nodes/<node-id>`
   - **Path safety:**
     - Reject any `.` or `..` segments (`URI_PATH_TRAVERSAL`).
     - Reject backslashes (`\`), NUL bytes, control characters, empty double-slashes (`//`), or trailing slash after a resource segment (`URI_INVALID_PATH`).
     - Reject ambiguous percent-encoding: any `%2f`, `%2F`, `%5c`, `%5C`, `%00`, `%2e`, `%2E`, non-hex `%`, or unnecessary percent-encoding of unreserved characters (`URI_AMBIGUOUS_ENCODING`).
   - `<node-id>`: `^[A-Za-z0-9._-]{1,128}$`, must not be `.` or `..`.
   - `<capsule-uuid>`: canonical lowercase RFC 4122/9562 UUID (36 chars `8-4-4-4-12`).
4. **Query Parameters:**
   - **Duplicate keys forbidden:** Any repeated parameter name MUST be rejected with `URI_DUPLICATE_PARAM`.
   - **Allowed standard parameters:**
     - `rev`: immutable revision UUID (`8-4-4-4-12` lowercase hex).
     - `lens`: optional presentation hint (`^[a-z][a-z0-9._-]{0,63}$`).
     - `budget`: optional positive integer token budget (`1..=10_000_000`).
     - `byte_budget`: optional positive integer byte budget (`1..=104_857_600`).
   - **Security-critical options (fail-closed):**
     - Any parameter starting with `sec_` or `req_`, OR any parameter attempting to encode access/trust overrides (`grant`, `token`, `auth`, `policy`, `mask`, `unmask`, `scope`, `key`, `secret`, `role`, `admin`, `allow`), MUST be rejected with `URI_FORBIDDEN_SECURITY_PARAM`.
   - **Unknown non-security query parameters:**
     - Must match `^[a-z][a-z0-9_-]{0,31}$` and are rejected unless prefixed with `x_` (opaque UI hint). Unknown unprefixed parameters are rejected with `URI_UNKNOWN_PARAM`.
5. **Fragment (`#...`):**
   - Treated strictly as a local UI hint (e.g., `#line=42`).
   - Excluded from canonical resolution identity.
   - Must contain only valid RFC 3986 fragment characters without control characters or `%00`.

## 3. Canonical Serialization

To compute canonical URI text:
1. Lowercase scheme (`ctx://`).
2. Lowercase authority and UUIDs.
3. For a three-label alias in namespace `local` with no `rev`? Wait: preserve explicit namespace form when namespace is non-`local`, or serialize local alias shorthand `ctx://<alias>` when namespace is `local` and no `rev` or node path requires namespace?
   - **Rule:**
     - `Target::Alias { namespace: "local", alias, node_id: None }` with no `rev` -> `ctx://<alias>` (and with `?lens=...` / `?budget=...` if present).
     - `Target::Alias { namespace, alias, node_id }` when `namespace != "local"` OR `rev.is_some()` OR `node_id.is_some()` -> `ctx://<namespace>/<alias>[/nodes/<node_id>]`.
     - `Target::CapsuleId { namespace, capsule_id, node_id }` -> `ctx://<namespace>/id/<capsule_id>[/nodes/<node_id>]`.
   - Note: `ctx://local/cedar.glass.orbit` parses to the exact same `Target::Alias { namespace: "local", alias: "cedar.glass.orbit", node_id: None }` and canonicalizes to `ctx://cedar.glass.orbit` when no `rev` is present, and `ctx://local/cedar.glass.orbit?rev=<uuid>` when `rev` is present—matching all four examples in RFC-CTX-001 Section 1.1!
4. Sort query parameters in deterministic lexicographical order by key (`budget`, `byte_budget`, `lens`, `rev`, then sorted `x_*`).
5. Preserve fragment if present (or omit when comparing resolution identity).

## 4. Resolution Invariants & Copyable Fallback

- **No implicit network lookup:** An unknown namespace (e.g., `ctx://unknown-org/a.b.c`) MUST fail locally with `NAMESPACE_UNKNOWN` and MUST NEVER trigger DNS, mDNS, or HTTP requests.
- **Copyable fallback:** For applications that strip custom URI schemes, clients provide a plain-text fallback token `CTX[ctx://...]` or `ctx:local/id/<uuid>` that resolves through explicit paste/lookup in the CLI or tray app.

## 5. Alias Generation Contract (Reference Client)

- Three words joined by `.` drawn uniformly via CSPRNG from a versioned wordlist (e.g., `ctx-wordlist-v1`, 4,096 words in reference client).
- Every word is lowercase ASCII `[a-z]{3,10}`, distinct in spelling and pronunciation (no homophones/ambiguous spellings).
- Registration uses a transactional unique constraint with retry on collision.
- Retired aliases remain reserved (non-resolving) and are never silently reassigned to a different capsule ID.
- Imported alias collisions require explicit user/caller remapping.
