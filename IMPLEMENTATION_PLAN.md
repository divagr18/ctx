# Universal Context Bus implementation plan

**RFC-CTX-001 · Proposed implementation sequence · 17 December 2026**

Build a local service that lets a person capture something once, name it, and use it in another application without losing the original. A capsule containing a single opaque binary object is as valid as one containing a collaborative research graph. A fresh installation must work offline with zero schema packs, model weights, accounts, or network services.

This plan covers the protocol, reference implementation, first useful release, desktop and browser integrations, collaboration, mobile clients, enterprise controls, and ongoing maintenance. It proposes changes to the draft where the original requirements conflict. Record each accepted change in an architecture decision record before freezing the affected interface.

## 1. Delivery map

| Gate | Phases | What someone can actually do | Evidence required |
|---|---|---|---|
| G0 · Contract | 0–1 | Exchange fixtures between independent implementations | Cross-language round trip and threat model |
| G1 · Local alpha | 2–4 | Capture, revise, inspect, export and restore a capsule offline | Crash recovery, permissions and round-trip tests |
| G2 · Developer preview | 5–7 | Move content between Windows, Chromium, a CLI, an MCP client and a plain editor | Recorded workflows on a clean PC |
| G3 · Desktop beta | 8–10 | Use optional profiles, both desktop platforms, browser adapters and virtual folders | Compatibility matrix, migration and privacy tests |
| G4 · Collaboration beta | 11–13 | Branch, reconcile, pair devices and share a scoped snapshot or live view | Partition tests and independent security review |
| G5 · Full release | 14–16 | Use companion apps, administer managed devices and upgrade safely | Release evidence, restore drill and support runbooks |
| Maintenance | 17 | Keep data readable across versions and recover from faults | Recurring compatibility and recovery reports |

**Proposed staffing assumption.** Start with Windows 11 and Chrome or Edge. Assign one owner each to core/storage, client integrations, and platform/release engineering. Share testing across all three and schedule an independent security reviewer for sharing. With fewer people, serialize the parallel tracks. A useful local product can ship at G2 without waiting for G3–G5.

**Planning ranges, not commitments.** For that team, reserve 2–3 weeks for G0, another 4–7 for G1 and 4–7 for G2. Re-estimate after real installer and browser tests. Budget additional work in parallel tracks of roughly 8–14 weeks for desktop expansion, 12–20 for collaboration and 10–18 for mobile, governance and hardening. These tracks compete for people. Do not add their estimates as if all staffing were independent. External review, signing and store approval have separate lead times.

**Critical path.** Contract → durable store → authenticated service → safe projection → client adapters → field validation. Start replication experiments after the storage contract, native platform experiments after the service contract, and mobile UI work after snapshot export. Live WAN sharing depends on tested authorization and replication. Enterprise policy enforcement begins in phase 3 even though management tooling arrives later.

## 2. Architecture and scope boundaries

| Layer | Owns | Must remain independent of |
|---|---|---|
| Protocol | Identifiers, revisions, bytes, references, relationships, provenance, change events and error semantics | OS, Rust, database, model, domain vocabulary |
| Local authority | Identity, grants, policy decisions, key management, lifecycle and audit | Browser claims about identity or trust |
| Persistence | Immutable payloads, revision graph, indexes, backups and optional replicas | UI state and lens preferences |
| Representations | Explicit transforms, budgets, redaction, previews and fallback rendering | Mutation of original source bytes |
| Adapters | CLI, clipboard, native shells, browser, MCP, file providers and mobile | Direct database access |
| Optional packages | Domain schemas, extraction, ranking, templates and model integrations | Permission to redefine core validity |

### Decisions to make explicit in the RFC

- Use a durable capsule ID plus a human alias scoped to a registry. Never use a slug as proof of access. Never silently redirect an old alias to a different capsule.
- Use immutable revisions with explicit parents from day one. Keep a local sequence for display. Replicas must refer to stable revision IDs, since two devices can both produce a local revision 12.
- Keep capture lossless for the bytes the user chooses to retain. A distilled web excerpt is a derivative of selected content. Label it accurately when the full source was never captured.
- Treat provenance as an assertion with an issuer. The daemon records authenticated origin separately from descriptions supplied by a client. Confidence, verification, intent and failed attempts belong to optional schemas.
- Use a single local writer initially. Add replicated editing behind the same protocol after the merge rules are testable. Keep the wire format independent of Automerge.
- Make all external disclosure explicit by default. Encryption protects stored content and transit. A destination receiving readable text can retain it. An E2EE relay promise applies only to the relay.
- Keep masks separate from grants. A request can reduce access. Removing a filter cannot expand the caller's underlying grant.
- Treat the draft latency, RAM and redaction numbers as benchmark targets. Never skip a required filter to meet a latency target.

### Proposed workspace layout

```text
D:\ctx\
  spec/                 normative protocol, schemas, changelog and decisions
  fixtures/             valid, invalid, adversarial and migration examples
  crates/
    protocol/           URI grammar, wire types, validation and codecs
    store/              transactions, payload vault, migrations and recovery
    policy/             grants, disclosure rules and audit events
    projection/         representation selection, budgets and redaction
    daemon/             local service, IPC, subscriptions and lifecycle
    cli/                ctx command
    mcp/                stdio adapter and optional loopback transport
    native-host/        browser native messaging bridge
    replication/        history exchange, reconciliation and device sync
  sdk/                  TypeScript and Rust client libraries
  apps/                 Windows, macOS, browser, iOS and Android clients
  profiles/             optional schemas, transforms and example lenses
  relay/                separately deployed rendezvous service
  tests/                conformance, integration, fault injection and benchmarks
  packaging/            installers, manifests, signing and upgrade scripts
  docs/                 guides, release evidence and operating procedures
```

## 3. Phase-by-phase execution

### Phase 0 — Validate the boundaries and de-risk integrations

**Owner** Product and core leads · **Depends on** the draft only

#### 0.1 Define four acceptance journeys

1. A user copies selected browser text, adds a local image and pastes a readable snapshot into an ordinary editor.
2. A specialist app writes proprietary bytes with a custom relationship. An unrelated client adds a note, exports everything and restores it on another machine. The specialist app can reopen its original bytes.
3. A researcher adds contradictory sources. A coding assistant adds a debugging checkpoint to a separate capsule. Neither workflow introduces mandatory domain fields.
4. A user shares one selected revision while withholding an attachment, its filename and all earlier revisions. The receiver cannot discover the withheld data through any interface.

#### 0.2 Prototype the risky platform assumptions

- Spike Windows named pipes, per-user startup, delayed clipboard rendering, clipboard history and process exit during paste. Record which client identity signals are actually available.
- Spike Chromium selection capture, native host installation and explicit insertion into a textarea, a rich editor and an unsupported page. Test offline, service worker restart and missing host.
- Confirm a standard URI parser round-trips the proposed forms. Test opening links from a text editor, browser and shell. Establish a copyable fallback for apps that strip custom schemes.
- Prototype an encrypted database with large attachments and a power-loss harness. Measure cold start, peak memory and backup time on a modest PC.

#### 0.3 Establish engineering controls

Create the repository, pin toolchains and lockfiles, configure formatting, lint, unit tests, Windows CI and dependency review. Define supported OS builds and browsers as a tested matrix. Create a data-flow diagram and list trust boundaries for IPC, web pages, clipboard, exports, logs, replicas and backups. Keep fixtures synthetic.

**Exit** Publish spike results, decisions, baseline measurements and a prioritized risk list. Every unproven integration has a usable fallback.

### Phase 1 — Specify the smallest interoperable protocol

**Owner** Protocol lead · **Depends on** 0.1 and URI experiments

#### 1.1 Specify addressing and resolution

Adopt the following candidate forms. Write a parser, canonical serializer and negative test corpus before registering the scheme.

| Example | Meaning |
|---|---|
| `ctx://cedar.glass.orbit` | Local alias, live head |
| `ctx://local/cedar.glass.orbit?rev=<id>` | Exact immutable revision in a registry |
| `ctx://local/id/<uuid>/nodes/<node-id>` | Stable node reference |
| `ctx://team-eng/cedar.glass.orbit?lens=compact&budget=800` | Registered namespace with presentation preferences |

Reserve single-label authorities for known namespaces and three-label authorities for aliases. Reject credentials, ports, ambiguous escaping, traversal, duplicate parameters and unknown security-critical options. Never turn an unknown namespace into a network lookup. Move revision selection out of the draft's authority suffix because [URI authority syntax](https://datatracker.ietf.org/doc/html/rfc3986#section-3.2) gives the at-sign a separate meaning. Treat fragments only as local UI hints. Encode enforceable restrictions in stored grants.

Generate aliases with a secure random source and a transactional unique constraint with retry. Version the wordlist, test pronunciation and spelling, and retain retired mappings as non-resolving reservations. Test imported alias collisions and require explicit remapping. Keep the 4,096-word list a reference-client choice.

#### 1.2 Freeze the envelope and extension rules

Define an exchange manifest with a version, capsule ID, revision ID, parents, node list, edge list and optional namespaced extensions. Each node has a stable ID, media type, payload descriptor, origin record and optional schema URI. Each edge has an ID, source, relation and target. Represent immutable inline bytes as base64 or reference a bundled object by digest and size. Keep external references inert until explicitly resolved. Specify identity and timestamps for changes, deletion markers, detached sources and derived representations.

```json
{
  "version": "1.0",
  "id": "01958d27-59d0-7000-8000-000000000001",
  "revision": "01958d27-59d0-7000-8000-000000000002",
  "parents": [],
  "nodes": [{
    "id": "n1",
    "mediaType": "application/octet-stream",
    "payload": { "base64": "AAEC/w==" },
    "origin": { "actor": "local:importer", "observedAt": "2026-12-17T10:00:00Z" },
    "extensions": { "org.example.palette": { "index": 3 } }
  }],
  "edges": []
}
```

Unknown optional fields survive edits and exports. Preserve opaque payload bytes exactly. Preserve JSON extension values semantically and define numeric limits. Reject unsupported required features before writing. Never fetch a schema or execute code merely because its URI appears in a capsule. Specify how imported provenance stays distinguishable from locally authenticated events.

#### 1.3 Define operations and errors

| Operation | Required behavior |
|---|---|
| Create, list, resolve, inspect | Return only visible records and a stable revision for each read |
| Commit | Accept base revision, operation list and idempotency key. Apply atomically or return a conflict |
| Read payload, attach, detach | Stream with limits, validate length and integrity, authorize each object |
| Subscribe, resume | Send revision notifications with opaque cursors and an explicit resync signal on gaps |
| Project, export, import | Bind outputs to a revision and policy decision. Validate before committing imports |
| Grant, revoke, archive, delete | Require administrative rights and record minimal audit events |

Specify machine-readable error codes, retryability, request IDs, pagination, cancellation, size limits and version negotiation. Hide the existence of private objects from unauthorized callers. Define a portable bundle as a manifest plus referenced objects, with no secrets, grants, active subscriptions or device paths by default.

#### 1.4 Prove interoperability

Implement a Rust codec and an independent TypeScript fixture reader/writer. Test empty, cyclic, mixed-media, multilingual, unknown-schema, malformed and oversized graphs. Compare payload hashes and graph identity after Rust → TypeScript → Rust. Test one reader from the previous supported minor version once available.

**Exit · G0** Two implementations pass identical vectors with all profile packages removed. Publish the draft contract, security assumptions and conformance command.

### Phase 2 — Durable local storage

**Owner** Core/storage · **Depends on** phase 1

#### 2.1 Define transactions and indexes

Use encrypted SQLite, one writer queue and snapshot reads. Create tables for capsules, aliases, revisions, parent links, operations, node and edge indexes, object references, grants, tombstones, idempotency keys and an event outbox. Keep full-text indexes rebuildable. In one transaction, check expected head, persist changes, advance head and queue notification. Reject a reused idempotency key with different input. Check permissions before replaying prior results.

#### 2.2 Protect payloads and recovery keys

Protect vault keys through the platform key store. Use reviewed authenticated encryption libraries, versioned key envelopes and separate database and object keys. Start with per-capsule deduplication, keeping plaintext digests inside the vault. Benchmark the draft's 4 KB inline threshold. Stream larger objects into encrypted staging, verify length and digest, durably publish, then commit the reference. Reclaim abandoned objects after a grace period. Test interruption at each boundary.

#### 2.3 Implement retention and backups

Make the draft's 24-hour ephemeral and 30-day active periods configurable. Separate user activity from background reads. Pin explicitly and archive as read-only. Include history, derived caches, search and staging in deletion tests. Document what survives in backups and remote copies. Create encrypted backups with a user-controlled recovery method independent of one device. Test key rotation, locked vaults and restore to a clean profile.

**Exit** Simulate process death, disk full, damaged objects and failed migrations. Verify all committed revisions against payload digests and mark any damaged objects explicitly.

### Phase 3 — Local daemon and permissions

**Owner** Core and platform · **Depends on** phases 1–2

#### 3.1 Implement per-user IPC

Run one Rust service per signed-in user. Support a restricted Windows named pipe and later a protected Unix socket. Version message framing, enforce limits, implement timeouts, cancellation, health checks and reconnection. Keep network listeners off.

#### 3.2 Authorize every operation

Register clients through trusted UI. Bind grants to an authenticated client session, capsule, visible objects, operations, revision scope, expiry and disclosure policy. A same-user pipe alone cannot identify an application. Validate platform identity where available and use user-mediated sessions for sensitive reads. Document residual risks from a compromised account.

| Principal | Default | Explicit grant |
|---|---|---|
| Owner UI | Manage unlocked vault | Confirm sensitive exports and enrollment |
| MCP host | No capsules | Selected reads and separately approved writes |
| Browser page | None | Origin-bound, short-lived output |
| Renderer | Supplied input only | No ambient file or network access |
| Peer | None | Frozen export or dedicated live view |

Intersect managed policy, owner policy, grant and request restrictions. Check listing, previews, history, subscriptions, ranges, caches and derived outputs. Revoke streams when rights change. Bind attachments to user-approved file handles and reject arbitrary path requests.

#### 3.3 Publish changes

Deliver committed outbox events with cursor replay, backpressure and gap detection. Keep presence transient. Record request IDs, operation classes, timings and outcomes without content, tokens, paths or URLs.

**Exit** Test two clients with different scopes, removed filters, concurrent revocation, stale sessions, missed events and daemon restart. No interface may widen access.

### Phase 4 — Offline CLI and portable bundles

**Owner** Client and core · **Depends on** phase 3

#### 4.1 Deliver the first vertical slice

Implement create, add, inspect, follow, pin, archive, export, verify, import, delete and vault health commands. Support stdin, human and JSON output, binary streaming and stable exit codes. Run the proposed smoke test in a temporary vault.

```powershell
$cap = ctx create --json | ConvertFrom-Json
'First observation' | ctx add $cap.uri --stdin --type text/plain
ctx add $cap.uri --file .\fixtures\unknown.bin
ctx inspect $cap.uri --history
ctx export $cap.uri --out .\roundtrip.ctxpack
ctx verify .\roundtrip.ctxpack
ctx import .\roundtrip.ctxpack --as-copy
```

#### 4.2 Validate exchange

Package a root manifest and object entries named by validated IDs. Reject duplicate entries, traversal, symlinks, excessive expansion, missing objects and invalid hashes. Stage imports separately. Distinguish restore, fork and merge. Never silently overwrite an existing ID. Separate shareable bundles from private encrypted backups.

#### 4.3 Expose an inspector

Show graph relationships, revisions, media types, provenance, byte sizes and safe previews. Use hex for unknown data. Never execute embedded code or follow external references automatically.

**Exit · G1** Complete the first three journeys via CLI and files on an offline machine. Restore a backup, compare each payload hash and repeat with no profiles installed.

### Phase 5 — Representations and privacy

**Owner** Core and client · **Depends on** phases 3–4

#### 5.1 Select and render

Pin a revision, select authorized nodes, apply required filters, render safely, check final output and enforce limits. Offer original bytes when allowed, a manifest, plain text, Markdown and sanitized HTML. Unknown formats get a safe descriptor. Count omissions only among visible objects. Record tokenizer name and version. Offer a separate byte budget. Reject impossible budgets when mandatory material cannot fit. Cache by revision, renderer version, options, access scope and policy version.

#### 5.2 Control disclosure

Implement secret scanning, path removal and optional PII detection with a labeled multilingual corpus. Inspect metadata, URLs, rendered text and excerpts. Omit or block unsupported binary formats under mandatory masking. Filter full logical content before serving ranges. Preview the destination, exact output, omissions and residual risks. Keep reversible mappings local, encrypted, scoped per export and short-lived. Reinsert only into an explicitly approved destination.

#### 5.3 Isolate external data

Label quoted material with its origin. Prevent imported content from granting rights, approving tool calls or modifying policies. Test adversarial documents using [OWASP guidance](https://cheatsheetseries.owasp.org/cheatsheets/LLM_Prompt_Injection_Prevention_Cheat_Sheet.html).

**Exit** Compare golden outputs. Exercise secrets split across chunks, filenames, denied formats, output overflow and cross-client cache reuse. Publish measured false positives and misses.

### Phase 6 — Windows shell and Chromium bridge

**Owner** Platform and client · **Depends on** phase 5

#### 6.1 Implement the tray app

Build quick search, create, append, inspect, preview, copy, export, pin and revoke. Add a keyboard-accessible drop target and configurable shortcut. Register an inspect-only deep link handler. Opening a URI must never automatically connect to a peer, run commands or disclose private content.

#### 6.2 Implement clipboard output

Offer Copy reference, Copy text, Copy masked and Export bundle. Render text, sanitized HTML and a credential-free private pointer from one approved revision. Start with eager output. Test delayed rendering against clipboard managers, remote desktop, history, lock and application shutdown. Foreground detection may suggest a format. It must never authorize disclosure. Clear ephemeral output only if the clipboard still contains that copy.

#### 6.3 Capture from the browser

Use explicit selection, page excerpt and selected-tab actions. Request narrow permissions on demand. Install a host pinned to expected extension IDs using [Chromium native messaging](https://developer.chrome.com/docs/extensions/develop/concepts/native-messaging). Bind actions to tab, frame, origin and user gesture. Revalidate after navigation. Preview each tab, strip sensitive query strings, exclude private windows and distinguish excerpts from complete sources. Report skipped tabs. Add user-started diagnostics separately, excluding headers, cookies and request bodies.

#### 6.4 Insert into supported editors

Show an extension-controlled preview when the user invokes insertion. Preserve selection and undo. Never autosubmit. Test plain fields, rich editors, navigation and unsupported pages. Offer copy or file export if insertion fails. Keep automatic insertion off by default.

**Exit** A clean Windows install captures two tabs and an image, pastes to a plain editor and inserts into a supported web editor. Repeat with missing host, focus changes, denied origin, offline mode and revoked access.

### Phase 7 — Agent adapters and developer preview

**Owner** Integrations · **Depends on** phases 3–5, parallel with 6

#### 7.1 Implement MCP

Start with stdio. Map create, resolve, inspect, append, link, history, payload read and projection to authorized service operations. Expose stable resource URIs. Follow negotiated [MCP resource notifications](https://modelcontextprotocol.io/specification/2025-11-25/server/resources) and rereads. Offer incremental changes through a separate cursor operation. Provide polling for hosts without subscriptions.

Add optional loopback HTTP after testing origin and host validation, per-client sessions, port discovery, rotation and restart. Keep it disabled by default. Validate registry discovery on supported builds and maintain manual setup.

#### 7.2 Release SDKs and examples

Generate Rust and TypeScript request types. Provide reconnect, streaming, cancellation and safe retry helpers. Ship an opaque-data client and a separate checkpoint example. Record tested versions and supported capabilities for two MCP hosts.

#### 7.3 Run field trials

Compare manual handoff with capsule handoff using permitted tasks from developers and at least one non-developer group. Measure time to resume, missing details, corrections, repeated work and accidental disclosure. Gather consented timings without collecting content.

**Exit · G2** Demonstrate browser → capsule → agent → editor and specialist app → capsule → specialist app. Verify a read-only agent cannot mutate. Publish installer, checksums, known limitations and rollback instructions.

### Phase 8 — Optional profiles, lenses and derived state

**Owner** SDK and application leads · **Depends on** G1 and phase 5

#### 8.1 Define a profile package

Declare a namespace, version, compatible protocol range, optional validation schemas, accepted inputs, outputs, display templates and fixtures. Begin with declarative transforms. Block arbitrary executable extensions until sandboxing, resource limits and permission review exist. Require user installation. Removing a package must leave its data intact.

#### 8.2 Ship three contrasting examples

- Debugging profile with objectives, decisions, attempts, unresolved questions and optional next action. Map domain-specific MCP tools to these records only when enabled.
- Research profile with sources, quotations, contradictory evidence and citations.
- Creative profile with images, palette references, sequence and opaque project files. Require no text fields.

Provide compact, general, coding, research and executive renderers as replaceable packages. Each declares priorities, mandatory sections and overflow behavior. Test two profiles on one graph.

#### 8.3 Add optional extraction

Create derived nodes linked to source revision, input IDs, transform version and model settings. Mark stale results when sources change. Let users review, reject, regenerate or annotate outputs. Record human endorsement separately. Begin with deterministic extraction. Offer local model adapters with explicit resource limits and no automatic cloud fallback.

**Exit** Disable every profile and model. Open, revise, export and restore all three example capsules. Reinstall profiles and verify that original relationships and unknown fields survived.

### Phase 9 — macOS and additional browsers

**Owner** Platform · **Depends on** phase 6 contracts

#### 9.1 Port the desktop experience

Deliver a signed SwiftUI menu bar shell, LaunchAgent, Keychain integration, Unix socket transport, pasteboard output, drag and drop, Share Extension and registered URI handler. Validate Apple Silicon and Intel on supported builds. Offer keyboard navigation and a standard window independent of display shape.

#### 9.2 Extend browser coverage

Share TypeScript capture logic. Separate manifest, messaging and permission adapters for Firefox and Safari. Test Chrome, Edge, other claimed Chromium variants, Firefox and Safari separately. Include install, update, uninstall, permission loss, multiple profiles and private browsing. Publish support by feature and version.

#### 9.3 Add explicit web integration

Expose an opt-in bridge only after origin verification and native consent. Scope grants to one origin, capsule, operation set and expiry. Revoke on navigation or user request. Reject unexpected frames and stale callbacks. Treat WebMCP as an optional negotiated adapter. Keep manual copy available everywhere.

**Exit** Run the same capture, inspect, revoke and restore suite on both desktops. Record degraded behavior per browser instead of assuming parity.

### Phase 10 — Virtual folders, discovery and explicit desktop capture

**Owner** Native clients · **Depends on** phases 5, 6 and 9 per platform

#### 10.1 Start with a read-only projection

Implement Windows [Cloud Files](https://learn.microsoft.com/en-us/windows/win32/cfapi/build-a-cloud-file-sync-engine) and macOS [File Provider](https://developer.apple.com/documentation/fileprovider) behind feature switches. Map capsule IDs to stable placeholder IDs and sanitize filenames for case collisions, reserved names and length. Expose a manifest, a readable representation and individually approved objects. Pin each open stream to a revision. Handle cancellation, offline reads, out-of-space and cache eviction.

Document that hydrated files, thumbnails, indexing and OS backups can retain readable content. Exclude restricted capsules by default. Provide explicit export if the native provider is unavailable. Evaluate FSKit only if real application tests identify an unresolved compatibility gap.

#### 10.2 Add constrained writes

Support incoming attachments first. Stage, hash, validate and commit one logical operation per completed save. Handle temporary-file rename patterns and avoid feedback loops. For editable Markdown, define a reversible subset with base revision and stable IDs. Preserve unknown nodes. On stale or ambiguous edits, create a recoverable draft and show a comparison. Never infer deletion from an omitted section.

#### 10.3 Add search and capture adapters

Implement Quick Look, Spotlight, Shortcuts, Windows share targets and Explorer commands with policy-filtered metadata. Add explicit Accessibility and UI Automation capture. Restrict to selected text by default, apply exclusions for sensitive surfaces, fail closed when sensitivity cannot be determined and preview before committing. Never poll continuously.

**Exit · G3** Pass read, edit, rename, simultaneous save, daemon crash, locked vault and uninstall tests. Inspect caches and indexes for restricted fixture data. Publish feature permissions and cleanup guidance.

### Phase 11 — Branches, merge and replica compatibility

**Owner** Core/replication · **Depends on** G1. Prototype alongside desktop work.

#### 11.1 Branch locally

Implement branch, compare, merge and abandon operations against immutable parents. Reuse unchanged payloads. Present differences by object, relation, origin and revision. Require an explicit merge target. Keep branch labels local unless intentionally shared.

#### 11.2 Specify conflict behavior

| Concurrent changes | Default behavior |
|---|---|
| Independent additions | Preserve both |
| Competing opaque bytes or titles | Preserve alternatives and request selection |
| Delete versus update | Keep deletion visible and retain recoverable conflicting work under policy |
| Concurrent editable text | Merge only for a declared compatible datatype |
| Contradictory claims | Preserve both with provenance and allow profile-specific review |
| Permission changes | Authority-controlled decisions outside ordinary content merge |

Prototype Automerge against the existing operation log. Compare storage growth, replay, compaction, cross-language tooling and [conflict behavior](https://automerge.org/docs/reference/documents/conflicts/). Adopt it only where beneficial. Preserve external revision IDs and export compatibility. If migrating, build a shadow copy and compare outputs before switching.

#### 11.3 Test convergence and pruning

Simulate multiple writers, reordered and duplicate changes, offline edits, malformed operations and incompatible profiles. Validate operations against authenticated author rights. Compact after safe replica acknowledgement or require stale replicas to rebootstrap. Retain deletion evidence long enough to prevent resurrection. Never rely on wall clock alone for authority.

**Exit** All replicas receiving the same accepted operations converge to equivalent visible graphs and conflict sets. Restore before and after compaction and compare retained revisions.

### Phase 12 — Paired-device synchronization

**Owner** Replication and security · **Depends on** phase 11

#### 12.1 Enroll and revoke devices

Create device identities through platform key stores. Pair by user-verified QR or short authentication comparison over a reviewed secure channel. Display device identity, trust scope and selected capsules. Implement device inventory, key rotation, loss recovery and revocation. Keep discovery optional and local-only by default.

#### 12.2 Synchronize on LAN

Use authenticated encrypted connections, optional mDNS discovery, version negotiation and exchange of authorized heads. Request missing operations and encrypted objects incrementally. Bound queues, validate integrity, resume interrupted transfers and defer large objects on constrained connections. Show pending objects separately from fully available content.

#### 12.3 Handle offline lifecycle

Design retention and deletion acknowledgments per device. A retired device must re-enroll before submitting stale history. Test concurrent deletion and edits, long partitions, pair cancellation and device loss. Explain that revocation prevents future access and cannot erase existing copies on an unreachable device.

**Exit** Two laptops pair without internet, diverge, reconnect, converge and restore. A revoked peer fails to receive subsequent changes.

### Phase 13 — Cross-account handoff and live collaboration

**Owner** Security and replication · **Depends on** phases 5, 11–12

#### 13.1 Ship scoped snapshots first

Construct a new self-contained export from explicitly allowed nodes and relationships. Rewrite or drop dangling references, source paths, private IDs and denied metadata. Exclude history, redaction mappings, internal keys and hidden object digests. Inspect the serialized bundle itself before encryption. Compare its contents with the preview.

#### 13.2 Design and independently review rendezvous

Use a random public mailbox identifier independent of the authentication secret. Prefer a high-entropy invitation delivered through a trusted channel or QR code. Keep memorable aliases local. If manual low-entropy pairing is required, select a reviewed implementation and validate the complete protocol against [RFC 9382](https://www.rfc-editor.org/rfc/rfc9382.html) where applicable. Never publish a deterministic verifier derived from the short code.

Specify endpoint confirmation, expiry, one-time use, replay handling and bounded attempt counters. Document which transient state the relay retains for rate limiting and what traffic metadata remains observable. Provide a self-hosted option. Require external review before public availability.

#### 13.3 Add live sharing as a separate feature

Create a dedicated shared graph containing only publishable state. Never send a private replica log with a visual filter. Validate incoming writes against peer grants. Preview promotions back into the private graph. On policy change, stop existing streams, re-evaluate membership and rotate future access where necessary.

**Exit · G4** Inspect receiver storage and relay observations using synthetic restricted data. Exercise expired invitations, replay, wrong peer, revocation mid-transfer, reconnect and relay outage. Resolve material review findings before enabling WAN sharing.

### Phase 14 — iOS and Android companion apps

**Owner** Mobile · **Depends on** G1 for local import, phase 12 for sync, phase 13 for remote sharing

#### 14.1 Build a small shared client surface

Expose stable Rust bindings or a versioned SDK for bundle validation, preview, key access and sync. Keep private storage in the app sandbox. Implement biometric unlock where available, lock-screen privacy and explicit local deletion. Ship view, search, share sheet import, annotation and copy before live editing.

#### 14.2 Add device continuity

Pair through the desktop flow. Display last successful revision, pending uploads and offline availability. Queue durable captures when background execution is suspended. Resume idempotently on foreground. Let users exclude large objects on metered networks. Add optional voice capture with recording indicators, transcript review and explicit retention choices.

**Exit** Phone captures offline, reconnects to desktop and receives an edited snapshot. Test interrupted uploads, denied microphone access, locked phone, low storage, lost device and revoked pairing on both platforms.

### Phase 15 — Enterprise controls and deployment

**Owner** Platform/security · **Depends on** phase 3 policy engine, final verification after 13–14

#### 15.1 Define managed configuration

Version policy schemas for relay mode, approved destinations, mandatory masks, capture exclusions, permitted extensions, retention, audit and device enrollment. Deploy through macOS managed configuration and Windows policy tooling. Show effective settings and reasons in the UI. Reject invalid updates, retain last valid policy and deny restricted actions when required policy cannot be established.

#### 15.2 Test enforcement and operations

Apply identical policies to CLI, MCP, web, clipboard, files, mobile and sync. Test mixed managed/unmanaged sharing and policy changes during long operations. Emit minimal structured audit records with configurable retention. Document offline audit buffering, administrator access and metadata sensitivity. Provide self-hosted relay deployment, monitoring, upgrades and incident response instructions.

**Exit** Demonstrate a managed fleet where public relay access is disabled and unauthorized destinations are blocked at each controlled interface. Explicitly document limits once plaintext reaches an external application.

### Phase 16 — Hardening, migration and general availability

**Owner** Release lead with all component owners · **Depends on** relevant feature gates

#### 16.1 Build release candidates

Pin dependencies, generate a software bill of materials, verify licenses and provenance, sign packages and update metadata, notarize where applicable and publish checksums. Test first install, repair, downgrade compatibility, upgrade from each supported schema and uninstall with data preservation. Separate optional data removal behind clear confirmation.

#### 16.2 Practice recovery

Back up before incompatible migrations. Verify the backup, run migration on a copy, validate graph and payload integrity, then switch atomically. Preserve the prior vault until verification. If new writes occurred, export them before rollback or apply a forward repair. Never point an older executable at an incompatible store. Rehearse interrupted updates, revoked signing keys and a broken extension release.

#### 16.3 Stage rollout

Release internally, then to invited users, then a small public cohort before general availability. Hold expansion on data corruption, unauthorized disclosure, irrecoverable migration, signature failures or repeatable startup crashes. Disable only affected optional integrations where safe. Preserve offline reads and export. Publish the client compatibility table, migration notes, privacy boundaries and incident contact.

**Exit · G5** Every advertised feature has a passing matrix entry, an owner and a recovery path. No known unresolved data-loss or unauthorized-access defect. Complete an independent security review, accessibility pass and clean-machine restore drill. Defer unready optional features explicitly.

### Phase 17 — Maintenance and protocol evolution

**Owner** Maintainers · **Starts at** first public preview

#### 17.1 Keep implementations interoperable

Publish schemas, reference fixtures, conformance tooling and a compatibility policy. Require proposals for breaking changes to include migration, downgrade behavior and a working second implementation. Reserve core vocabulary sparingly. Maintain a namespaced profile catalog with clear ownership and no automatic installation.

#### 17.2 Run recurring checks

Run core and migration tests per change, randomized recovery and replica tests nightly, browser compatibility tests on supported releases, restore drills quarterly and security reviews after trust-boundary changes. Triage issues by disclosure risk, durability, interoperability and usability. Retain reproducible fixtures for every fixed corruption or compatibility bug.

**Ongoing evidence** Publish compatibility reports, benchmark trends, privacy limitations, advisories and deprecation notices. Keep a standalone export reader available for users leaving the ecosystem.

## 4. Verification and performance plan

### Required suites

| Suite | Representative fixtures | Release blocker |
|---|---|---|
| Universal exchange | Empty graph, mixed media, opaque binary, unknown fields, cycles, two profiles | Lost bytes, extensions, identity or relationships |
| Authorization | Two clients, hidden attachment, stale grant, restricted history | Leak through content, metadata, cache or event |
| Durability | Forced exits, partial object writes, low disk, migration rollback | Acknowledged change lost or unrecoverable vault |
| Projection | Unicode, hostile markup, long mandatory sections, split secrets | Policy bypass or silent removal of required content |
| Platform | Clean install, focus changes, absent host, offline device, denied permission | Unsafe fallback or missing recovery path |
| Replication | Divergence, stale device, duplicate delivery, compaction | Divergent accepted state or deleted data reappears |
| Usability | Keyboard only, screen reader, scaled display, long names, multilingual data | Core task inaccessible or unclear disclosure |

### Benchmark protocol

Use a documented low-end machine and a representative development machine. Record CPU, RAM, OS, browser, build, storage, dataset, sample count and warm-up. Separate cold and warm runs. Measure end-to-end latency and component timings independently. Report p50, p95, p99, peak memory, failure rate and output quality. Use synthetic sets with 1, 100 and 10,000 nodes, a 50,000-token text corpus and a large streamed attachment. Include the cost of required security checks.

| Draft target | Measurement boundary | First gate |
|---|---|---|
| Mint under 80 ms p95 | Measure clipboard and three loaded tabs separately through durable commit | G2 |
| Clipboard under 15 ms p95 | Registration only, report actual paste separately | G2 |
| Lens under 45 ms p95 | 2,000-token output including required redaction, cold model reported separately | G2 |
| Local path under 100 ms p95 | Direct end-to-end run from local input to usable output | G2 |
| Idle below 35 MB | Combined shell and daemon after fixed idle period, report resident model separately | G2 |
| Virtual read under 30 ms p95 | Open through complete small prompt read, cached and uncached | G3 |
| LAN under 40 ms p95 | Commit to visible remote 10 KB update on declared Wi-Fi setup | G4 |
| WAN under 150 ms | Report by network latency and region, include slow samples | G4 |

Establish baselines before making guarantees. If a target is missed, record the bottleneck and decision to optimize, narrow the supported workload or revise the published target. Never treat a successful microbenchmark as an end-to-end result.

## 5. First ten working days

| Day | Core and storage | Platform and clients | Deliverable |
|---|---|---|---|
| 1 | Draft invariants and threat boundaries | Write four journey scripts | Agreed acceptance tests |
| 2 | Define IDs, URI and revision rules | Test Windows URI opening and clipboard | URI decision record |
| 3 | Write manifest schema and fixtures | Build independent TypeScript reader | Shared corpus |
| 4 | Rust codec and validation | Native messaging installation spike | First round trip |
| 5 | Model authorization and operation errors | Exercise unsupported editors and plain paste | Fallback matrix |
| 6 | Prototype encrypted SQLite transaction | Pipe identity and reconnect spike | Storage and IPC evidence |
| 7 | Stage and verify large objects | CLI create, add and inspect prototype | Local vertical slice |
| 8 | Inject failures and validate recovery | Test malformed bundles and unknown types | Reproducible failures |
| 9 | Benchmark and revise contracts | Run mixed-media and non-AI journeys | Baseline report |
| 10 | Review open decisions and backlog | Demo without profiles or network | G0 review and updated estimates |

The first demo succeeds when a user can store text and an unfamiliar binary format, edit the capsule in a second client, and recover both through a third reader without a model or schema package. Treat that demonstration as a permanent regression test.

