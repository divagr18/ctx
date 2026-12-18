# Security policy

ctx manages encrypted local context vaults, default-deny client grants, secret redaction, and
portable `.ctxpack` bundles, so a bug can leak private payloads, bypass scope boundaries, or
accept hostile archives. Reports of that kind are especially welcome.

## Reporting a vulnerability

Please do not open a public issue for a security problem.

Report it privately through GitHub: open the repository's **Security** tab and choose
**Report a vulnerability** (<https://github.com/divagr18/ctx/security/advisories/new>).

Include what you can: the ctx version (`ctx --version`), the OS, the command or RPC/MCP flow you
ran, and a minimal synthetic capsule, `.ctxpack`, or script that reproduces the issue.

We aim to acknowledge reports within a few days and to agree on a disclosure date with you once a
fix is ready. We credit reporters in the advisory unless you ask us not to.

## Supported versions

ctx is pre-1.0. Security fixes go into the latest release only.

## Scope

In scope: anything that stores plaintext payload data on disk in `vault.sqlite`, allows an
ungranted or revoked client to read/mutate capsules or infer their existence (existence oracle),
bypasses `require_masking` / `denied_media_types` / `RevisionScope` / browser origin binding,
allows XSS or prompt-injection escape in sanitized projections, allows path traversal or zip-bomb
exhaustion in `.ctxpack` / `.ctxbackup` import or the standalone reader, or leaks withheld nodes
in scoped snapshots. See [docs/security.md](docs/security.md) and
[spec/THREAT_MODEL.md](spec/THREAT_MODEL.md) for the full threat model and checklist.

Out of scope: physical or OS-level compromise of the same local user account while the vault is
unlocked, or explicitly disabled redaction flags chosen by the owner.
