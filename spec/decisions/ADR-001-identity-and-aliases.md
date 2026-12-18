# ADR-001: Durable Capsule IDs and Scoped Human Aliases

- **Status:** Accepted
- **Date:** 2026-12-17
- **Context:** Human-memorable aliases (e.g., `cedar.glass.orbit`) are convenient for UX and typing, but slugs can collide across imports/devices and must never be confused with security capabilities or permanent object identity.
- **Decision:**
  1. Every capsule has a durable, globally unique UUIDv7 `id` that never changes across renames, exports, or device sync.
  2. Human aliases are three-label names (`word.word.word`) scoped to a registry namespace (default `local`) and generated from a CSPRNG against a versioned wordlist with a transactional unique constraint and retry.
  3. An alias is **never** proof of authorization or a bearer capability. Access control always binds to the durable capsule ID and an authenticated client grant.
  4. Retired aliases are retained as non-resolving reservations and are **never** silently redirected to a different capsule.
  5. Imported alias collisions require explicit remapping rather than silent overwrite.
  6. Revision selection moves out of URI authority (`@rev`) into query parameter `?rev=<id>` to remain strictly RFC 3986 compliant.
- **Consequences:** URI grammar stays RFC 3986 compatible; aliases stay safe against confusion and hijack attacks.
