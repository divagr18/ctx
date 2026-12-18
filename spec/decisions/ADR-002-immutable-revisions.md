# ADR-002: Immutable Revisions With Explicit Parent Graphs

- **Status:** Accepted
- **Date:** 2026-12-17
- **Context:** Sequential integer revision numbers (e.g., rev 12) are easy to read locally, but two offline devices will independently produce conflicting local revision 12s.
- **Decision:**
  1. Every committed revision has a globally unique immutable `revision` ID (UUIDv7) and an explicit `parents` list of zero or more parent revision IDs (forming a DAG from day one).
  2. A monotonically increasing local sequence number may be displayed by UIs for human convenience, but all protocol operations, URIs (`?rev=<id>`), manifests, and replicas must reference immutable revision IDs.
  3. Edits are optimistic-concurrency commits specifying expected base revision(s) plus an idempotency key.
- **Consequences:** Local branching, export provenance, and Phase 11–12 multi-device replication work cleanly without a breaking protocol rewrite.
