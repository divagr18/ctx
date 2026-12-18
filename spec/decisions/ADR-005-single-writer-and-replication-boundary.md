# ADR-005: Single Local Writer First, Replication-Neutral Wire Format

- **Status:** Accepted
- **Date:** 2026-12-17
- **Context:** Introducing CRDT replication complexity on day one delays local durability and couples the exchange format to a specific CRDT implementation (e.g., Automerge).
- **Decision:**
  1. Phases 2–10 use a single local writer queue over encrypted SQLite with snapshot reads and immutable revision parents.
  2. Multi-device replication and CRDT merge semantics (Phase 11+) sit behind the same protocol revision/operation model once merge and conflict rules are independently testable.
  3. The wire format and `.ctxpack` exchange manifest remain strictly independent of Automerge or any specific storage/CRDT engine.
- **Consequences:** Fast, reliable local alpha (G1) with clean upgradeability to peer sync (G4).
