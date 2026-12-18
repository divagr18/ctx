# ADR-006: Explicit External Disclosure and E2EE Boundaries

- **Status:** Accepted
- **Date:** 2026-12-17
- **Context:** Encryption at rest and in transit protects storage and relays, but cannot prevent a destination app (e.g., an editor or web LLM) from retaining plaintext once pasted or sent.
- **Decision:**
  1. All external disclosure (clipboard copy, web insertion, MCP read, bundle export, peer share) requires explicit user intent or an explicit scoped grant.
  2. UI previews must show destination, exact rendered output, omissions, and residual risk before external release of sensitive material.
  3. Documentation and UI copy must state plainly that E2EE relay promises apply only to the relay and transit—never to a recipient that receives readable text.
- **Consequences:** Honest security model with zero misleading privacy claims.
