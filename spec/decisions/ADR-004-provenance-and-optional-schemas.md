# ADR-004: Authenticated Origin vs. Client-Supplied Provenance

- **Status:** Accepted
- **Date:** 2026-12-17
- **Context:** Clients (such as browser extensions or MCP hosts) can supply helpful descriptive metadata, while the daemon itself knows the authenticated IPC session or import event. Domain concepts like confidence, verification, intent, and failed attempts vary across workflows.
- **Decision:**
  1. Treat provenance as an assertion with an explicit issuer (`origin.actor` and `origin.observedAt`).
  2. The daemon records locally authenticated origin (`authenticated: true`, local actor identity) separately from unverified descriptions supplied by a client or imported from an external `.ctxpack` bundle (`authenticated: false`, `importedFrom`).
  3. Domain-specific fields (`confidence`, `verified`, `intent`, `failedAttempts`, `nextAction`) are excluded from the core required schema and live in optional namespaced `extensions` / profile packages.
- **Consequences:** Core protocol stays domain-agnostic and tamper-evident against forged provenance claims.
