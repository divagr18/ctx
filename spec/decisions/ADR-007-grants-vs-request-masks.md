# ADR-007: Separation of Grants and Request Masks

- **Status:** Accepted
- **Date:** 2026-12-17
- **Context:** Callers often pass presentation or scope filters (e.g., `?lens=compact&budget=800` or node filters) in requests or URIs. Confusing request filters with authorization grants leads to privilege escalation if a caller omits a parameter.
- **Decision:**
  1. Enforceable access restrictions live exclusively in server-stored grants (bound to client session, capsule, visible objects, operations, revision scope, expiry, and disclosure policy).
  2. Request parameters and URI options may only **narrow** what is returned (acting as masks/projections).
  3. Removing or altering a request mask or URI query parameter can never expand access beyond the intersection of managed policy, owner policy, and client grant.
- **Consequences:** Tampering with URIs or request filters can never bypass authorization.
