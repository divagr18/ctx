# Acceptance Journeys (Phase 0.1)

**Document ID:** CTX-ACC-001 · **Status:** Accepted for G0–G2 · **Date:** 2026-12-17

These four journeys define end-to-end correctness across the Universal Context Bus. All fixtures used to automate them must be synthetic.

## Journey 1 — Browser Selection + Local Image to Plain Editor

**Scenario:** A user copies selected browser text, adds a local image, and pastes a readable snapshot into an ordinary text editor (e.g., Notepad).

1. User triggers explicit selection capture in Chromium on a test page (no background scraping).
2. Capture creates a capsule (or appends a node) with `text/plain` (and/or `text/html`) payload, recording an authenticated origin (`browser:chromium-native-host`) plus unauthenticated page metadata (`sourceUrl` stripped of sensitive query params, marked as excerpt when full source is not captured).
3. User attaches a local PNG (`image/png`) via user-approved file handle or CLI `--file`.
4. User copies a readable snapshot (or invokes projection with plain-text lens).
5. **Assertions:**
   - The original selected bytes and PNG bytes remain bit-for-bit intact in the capsule store (`sha256` matches original).
   - The pasted snapshot into Notepad contains the readable text and a safe descriptor for the image (media type, byte size, digest/reference) without leaking raw local filesystem paths unless explicitly permitted.
   - Works completely offline with zero profile packs or model weights installed.

## Journey 2 — Opaque Specialist Binary Round-Trip Across Unrelated Client

**Scenario:** A specialist app writes proprietary bytes with a custom relationship. An unrelated client adds a note, exports everything, and restores it on another machine. The specialist app can reopen its original bytes.

1. Specialist client creates a capsule containing a node with `mediaType: "application/x-acme-cad+bin"`, opaque binary payload bytes, an unknown `schemaUri`, custom `extensions` (`com.acme.cad.v2`), and a custom edge relation (`com.acme.cad:references-layer`).
2. An unrelated generic client (knowing nothing about `com.acme.cad`) opens the capsule, adds a `text/plain` note node and an edge `annotates`, and commits revision 2 with `parents: [rev1]`.
3. Generic client exports the capsule to a portable bundle (`.ctxpack`) and transfers it to a clean machine / empty vault.
4. Clean machine verifies and imports the bundle.
5. **Assertions:**
   - Specialist binary payload SHA-256 digest and exact byte length are unchanged.
   - Custom `schemaUri`, unknown optional fields, `extensions` JSON values, and custom edge relation survive untouched.
   - Neither client attempted to fetch `schemaUri` or execute embedded code.
   - Provenance distinguishes the original local commit vs. imported origin.

## Journey 3 — Schema-Free Pluralism (Research + Coding Checkpoint)

**Scenario:** A researcher adds contradictory sources to one capsule. A coding assistant adds a debugging checkpoint to a separate capsule. Neither workflow introduces mandatory domain fields into the core protocol.

1. Researcher creates Capsule A with two source excerpt nodes and edges expressing contradiction (`contradicts` or custom relation), plus arbitrary optional metadata.
2. Coding assistant creates Capsule B with an objective note, command log excerpt, and a small binary trace, using optional namespaced extensions.
3. **Assertions:**
   - Both capsules validate against the exact same core `1.0` manifest schema with zero installed profile packages.
   - Neither capsule requires domain fields (such as `confidence`, `verified`, `intent`, `failedAttempts`, or `nextAction`) to be valid, stored, inspected, or exported.
   - Contradictory claims coexist without forced overwrite or silent deduplication.

## Journey 4 — Scoped Revision Sharing With Zero Withheld Data Leakage

**Scenario:** A user shares one selected revision while withholding an attachment, its filename, and all earlier revisions. The receiver cannot discover the withheld data through any interface.

1. User creates Capsule C:
   - Revision 1 contains a sensitive draft note and a restricted attachment (`secret-salary-table.pdf`).
   - Revision 2 edits the note to a shareable version and keeps the restricted attachment hidden/withheld under a scoped grant or snapshot export.
2. User exports a scoped snapshot (or grants a restricted client access) for Revision 2 excluding the attachment and earlier history.
3. **Assertions:**
   - Receiver's serialized bundle, manifest, object list, previews, search results, error messages, and omission counts contain zero occurrence of:
     - The attachment's bytes or plaintext digest
     - The attachment's filename (`secret-salary-table.pdf`)
     - Any Revision 1 content or revision ID (in snapshot mode)
   - Requesting the withheld node ID or Revision 1 returns an indistinguishable `NOT_FOUND` (no existence oracle).
   - Removing a client-side request filter cannot widen access beyond the underlying grant.
