# ctx share — Internet transfer implementation plan

**18 December 2026 · Proposed engineering plan · Companion to [IMPLEMENTATION_PLAN.md](IMPLEMENTATION_PLAN.md), phases 12–14**

## 1. Product contract

Keep three words for the context you own. Use four fresh words for a temporary invitation. Someone on another network can receive one immutable snapshot using a terminal, without an account, a common drive, a VPN, or manual networking configuration. Both people keep ctx running until the recipient saves the snapshot.

**First release target** One sender, one receiver, one revision, one connection attempt. Ship the complete live handoff before adding stored links or ongoing collaboration. The reference CLI is the first client. The transfer layer knows nothing about coding, research, conversational memory or AI.

### What users see

Illustrative transcript. The production word list and service endpoints are still to be provisioned.

```text
Sender                                        Receiver
$ ctx share
Sharing cedar.glass.orbit
4 items · 2.4 MB · original content
Code   amber.velvet.north.river
Waiting up to 10m · Ctrl+C cancels

                                              $ ctx receive amber.velvet.north.river
                                              4 items · 2.4 MB
                                              Save as a new context? [Y/n]
Sending…                                      Receiving…
Waiting for save confirmation…                ✓ Saved as quiet.river.stone
✓ Saved by recipient                          ✓ Active in this project
```

The sender can also run `ctx share cedar.glass.orbit`. The receiver can run `ctx receive` with no arguments and enter the code at a hidden prompt to keep it out of shell history. A code grants access to the offered snapshot. It does not establish anyone's real-world identity. The receiver's local alias is independent of both the sender's alias and the code.

| Input | Routing and behavior |
|---|---|
| `ctx cedar.glass.orbit` | Local recall only. Never contact a relay. |
| `ctx share` | Use the active context and freeze its current head once. Show a content summary before publishing a code. |
| `ctx share "ctx://local/cedar.glass.orbit?rev=<uuid>"` | Use exactly the specified revision. Reject unsupported selectors or masks. |
| `ctx receive amber.velvet.north.river` | Accept an internet invitation. Ask before importing. Never overwrite a local context. |
| `ctx receive` | Hidden interactive code entry. Offer the same flow to the desktop client later. |
| `ctx share --folder <path>` | Explicit trusted-folder mode with the existing three-word file format. |
| `ctx receive <three-word-code> --folder <path>` | Read a legacy folder envelope. Never query the network with it. |
| `ctx export` / `ctx import` | Existing portable archive path for disconnected machines. |
| `ctx share --link` | Later release for asynchronous pickup. Use a high-entropy invitation. |
| `ctx share --live` | Later release for ongoing collaboration with explicit permissions. |

**Non-negotiable behavior**

- No network traffic from local commands, shell completion, startup, failed selection or disabled sharing. No silent fallback between network and folder modes.
- No server account or login in the public happy path. A hosted rendezvous and transit service must actually exist before that path can ship.
- No permanent alias, title, filename, invitation secret, encryption key or payload in service logs. Document observable IP addresses, connection times, public slot, byte counts and any direct peer address disclosure.
- Sharing original content can send secrets inside payloads. Show that fact before publishing. Honor local policy, block prohibited exports and provide a local preview. Never imply that clipboard masking applies to original attachments.
- Success means the receiver committed the import. If the confirmation is lost, tell the sender that delivery is uncertain. An expired invitation cannot recall an already saved copy.

## 2. Starting point and architecture

### Repository assessment

| Existing code | What to reuse | Work remaining |
|---|---|---|
| [CLI routing](crates/cli/src/main.rs) | Alias and revision selection, error handling, JSON output | Separate network, folder and compatibility routing. Introduce cancellable progress. |
| [Folder transfer](crates/cli/src/ux.rs) | Existing v2 trusted-folder compatibility | Extract it unchanged first. Never reuse its code-derived file locator or encryption format for internet pairing. |
| [Bundle implementation](crates/store/src/bundle.rs) | Export, verify, import as a fork | Add an explicit scoped packaging API, bounded reads, stable staging and durable import receipts. |
| [Snapshot builder](crates/replication/src/sharing.rs) | Node selection, edge pruning and provenance cleanup | It returns a manifest and clears extensions. Define a preservation policy and include exactly the authorized objects. |
| [Protocol aliases](crates/protocol/src/alias.rs) | Existing durable three-word aliases | Supply a separate, frozen sharing vocabulary. Never change old alias semantics to fit the transfer protocol. |
| [Relay library](relay/src/lib.rs) | Existing mailbox tests and quota concepts | An in-process mailbox map is insufficient for network service. Keep it separate from live pairing. |
| [CLI tests](crates/cli/tests/cli_g1_tests.rs) | Isolated vaults, pinned revisions, folder replay and tamper tests | Add independent processes, actual sockets, isolated networks and fault injection. |

### Proposed component boundaries

```text
CLI / future desktop and mobile clients
    │
    ├── local selection → permission check → frozen .ctxpack
    │
    └── ctx-transfer
          ├── session state, expiry, progress, cancellation, receipts
          ├── folder adapter (legacy)
          └── Wormhole adapter (candidate)
                ├── rendezvous over WSS → public slot and PAKE messages
                └── encrypted transit → direct when allowed, relay otherwise
                                                │
                         receiver staging → verify → import → receipt
```

Add a workspace crate at `crates/transfer/` with modules for codes, sessions, wire messages, transport, staged bundles and receipts. Keep the Rust CLI thin. Place deployable service configuration in `deploy/sharing/`, fixtures in `fixtures/sharing/`, black-box tests in `tests/sharing/` and operating procedures in `docs/sharing/`. Keep network dependencies out of the base protocol crate. Use one asynchronous runtime at the client boundary. Call blocking vault work through a bounded worker pool and hold no database transaction while waiting for a peer.

### Four words and the security boundary

| Word | Example | Role |
|---|---|---|
| 1 | amber | Public slot assigned by the rendezvous service and rendered as a word |
| 2–4 | velvet.north.river | Independently and uniformly generated secret words known to the endpoints |

The proposed vocabulary has 4,096 entries. Three independent secret draws with replacement give **36 secret bits**. The public routing word adds zero secret bits. A three-word format with one public and two secret words would give 24 bits. The fourth word increases the possible secret combinations by 4,096. These are design calculations, not a claim about the current repository dictionary.

The intended use is a short-lived online pairing attempt with a password-authenticated key exchange (PAKE). Do not derive a public locator, deterministic verifier, downloadable archive key or public checksum from the three secret words. A short code is unsuitable for a stored link. A relay may be malicious. Each endpoint must enforce the single-attempt rule itself.

**Capacity constraint** One public word encodes at most 4,096 simultaneous public slots per independently addressable namespace. Treat that as an upper bound. Verify the server's actual allocation and release rules. Use one globally coordinated slot pool for the initial public service. Never truncate or take a numeric slot modulo the word count. When full, return a retryable capacity error. Scale later using an explicitly reviewed routing format or separate configured services. Adding servers behind a load balancer alone does not enlarge the code space.

### Technical references and decisions

- Evaluate the [Rust Magic Wormhole client](https://docs.rs/magic-wormhole/latest/magic_wormhole/) and its [transfer API](https://docs.rs/magic-wormhole/latest/magic_wormhole/transfer/). Use its established handshake and encrypted transport where the spike passes.
- The [Code API](https://docs.rs/magic-wormhole/latest/magic_wormhole/struct.Code.html) separates a numeric nameplate from a password. The [mailbox API](https://docs.rs/magic-wormhole/latest/magic_wormhole/struct.MailboxConnection.html) supports supplying a password. Validate the entire word-to-slot mapping against real service behavior.
- Review the [Wormhole transport overview](https://magic-wormhole.readthedocs.io/en/latest/welcome.html) and [client protocol](https://magic-wormhole.readthedocs.io/en/latest/client-protocol.html) before choosing a receipt channel, timeouts and cancellation behavior. Pin tested versions in the lockfile and deployment manifests.
- Require a security review of the integration, particularly attempt limits, identity claims, direct IP exposure, staging and metadata. Do not implement a new handshake to preserve cosmetic syntax.

## 3. Release map and staffing

| Gate | Phases | Deliverable | Evidence |
|---|---|---|---|
| S0 · Feasibility | 0–1 | Four words connect two stock-protocol clients through controlled infrastructure | Real handshake, wrong-code and capacity results |
| S1 · Private alpha | 2–5 | Two processes move a verified snapshot with the proposed commands | Independent vaults, direct and forced-relay tests |
| S2 · Internet beta | 6–8 | Hosted service, self-hosting and cross-network handoff | Clean machines, threat review and operating drills |
| S3 · Default release | 9 | Existing users migrate without unexpected disclosure | Canary evidence, rollback trial and updated guides |
| S4 · Optional extensions | 10–12 | Offline pickup, desktop/mobile and collaboration | Separate approval and test gates for each feature |
| Operations | 13 | Reliable service and client compatibility | Recurring restore, abuse and version checks |

**Planning assumption** Two engineers, one focused on Rust clients and one on service deployment and reliability, with independent review before public launch. Allow 1–2 weeks for S0, another 3–5 for S1, another 2–4 for S2 and 1–2 for S3. This gives a provisional 7–13 weeks through default release. Re-estimate after the two-process prototype. Deployment approvals, review availability and any incompatible upstream dependency may extend the schedule. Optional releases are outside this estimate.

**Critical path** Validate pairing and slot allocation → freeze code and wire contracts → connect two clients → verify a durable import → prove cross-network fallback → enable the hosted default. Snapshot work and service provisioning can proceed in parallel after S0. Start service work on isolated development infrastructure. No production hostname or provider is assumed.


## 4. Implementation phases

### Phase 0 — Prove the transport before committing the CLI

**Owner** Client and infrastructure · **Depends on** the existing workspace

#### 0.1 Record a baseline

Run workspace tests, strict Clippy and formatting. Record the current folder commands, environment precedence, JSON fields, exit codes, TTL behavior, pinned revision handling, import activation and replay tests. Export synthetic capsules containing text, URLs, unknown binary data, duplicate filenames, a large object and private metadata. Confirm that existing exports restore cleanly.

#### 0.2 Run a disposable integration spike

- Compile a minimal Rust client on Windows, macOS and Linux. Check the workspace's declared Rust 1.87 baseline separately from stable. Record feature flags, crypto dependencies, license, binary growth and supported TLS roots.
- Run a compatible rendezvous server and transit server under local control. Connect two isolated processes with a dedicated ctx application ID. Send one small test file across actual sockets with no shared storage.
- Exercise a chosen password and the service-assigned numeric slot. Test leading zeroes, slot reuse, maximum allocation, invalid slot and capacity exhaustion. Confirm a receiver cannot implicitly create and wait on a nonexistent invitation indefinitely.
- Prove that an authenticated application receipt can travel after the bytes arrive. If the high-level file helper closes too soon, evaluate the library's lower-level encrypted transit API. Never equate a file transport ACK with a saved context.

#### 0.3 Decide the integration boundary

Write an architecture decision record comparing the candidate library and server versions against cancellation, forced relay, address privacy, native packaging, transfer limits and receipt support. If the server cannot constrain numeric allocation, implement a compatible bounded allocator on the service or defer four-word release until a tested mapping exists. Keep a numeric development-only fixture for debugging.

**Exit** Commit a reproducible two-process demonstration, dependency inventory, issue list and go/no-go decision. No changes to default user commands yet.

### Phase 1 — Specify and implement temporary invitations

**Owner** Protocol/client · **Depends on** 0.2

#### 1.1 Create a dedicated code type and dictionary

Create `ShareCode`, `PublicSlot` and a secret type with redacted debug output. Treat an internet invitation as distinct from a local alias or URI. Generate a licensed, curated list of exactly 4,096 unique ASCII words. Test duplicate spelling, confusable pronunciation, offensive terms, keyboard mistakes and readability over the phone. Publish the license, word order, digest and test vectors. Freeze interpretation for protocol v1. Never silently reorder a shipped vocabulary.

#### 1.2 Define reversible encoding

1. The sender generates the three secret indices independently with a cryptographically secure uniform sampler. Repeated words are valid.
2. Supply their canonical password encoding to the selected library. Use the service-assigned public slot. For a verified one-based allocator, map 1–4096 to indices 0–4095.
3. Display the public word followed by the three secret words separated by dots. Reconstruct identical library components at the receiver. Keep the library's own PAKE inputs and transcript handling intact.
4. Normalize outer whitespace and ASCII case. Accept exactly four known words. Reject hidden characters, extra separators and mixed alphabets. Never auto-correct a secret or retry variants online.
5. Keep the vocabulary and service configuration in sync across versions. A future incompatible word list needs an explicit version discriminator or a coordinated migration design.

#### 1.3 Close the invitation lifecycle

Use a ten-minute waiting deadline by default, enforced by the sender and the service. Use monotonic timers locally. Define separate handshake, inactivity and absolute transfer deadlines. A successful pairing retires the invitation even while bytes are flowing. A failed authenticated handshake, unexpected extra peer, rejection or cancellation closes the session. A fresh attempt requires new words. Malformed local input should fail before connection.

#### 1.4 Verify resistance to mistakes

Exhaustively round-trip every slot and each word in every secret position using fixed test vectors. Test wrong password, missing sender, stale slot reused by another sender, disconnected peer and simultaneous claimants. Inspect instrumented service messages and logs for secret words. Keep adversarial tests isolated to test infrastructure.

**Exit · S0** Two separately launched clients pair from four words alone. The network sees only the public route and protocol traffic. One failed handshake cannot be retried against the same sender session. Unrepresentable slots fail explicitly.

### Phase 2 — Package exactly the snapshot the sender intended

**Owner** Core/storage · **Depends on** 0.1. Can run alongside phase 1.

#### 2.1 Resolve and freeze once

Resolve the active scope or explicit target under the local user's rights. Capture the exact revision and protect its referenced objects for the transfer lifetime. Reject unknown aliases, invalid revisions, node-specific references and unsupported projection parameters. Never silently expand the selection. Confirm that edits after code creation cannot change the bytes sent.

#### 2.2 Define the shareable representation

- Reuse the bundle verifier and import format. Extend the snapshot builder to return a packaged manifest plus an authorized object mapping. Make fresh IDs and local provenance treatment explicit.
- Exclude private history, deleted nodes, credentials, grant state, redaction vaults, hidden relationships and local-only metadata. Review filenames, node IDs, schema URIs, URLs, original actor fields and external references for sensitive data.
- Preserve selected opaque payloads byte-for-byte. Classify unknown extension fields as unreviewed. Show exclusions before sending and block when dropping a required field would corrupt the representation. Never execute schemas or fetch external content.
- A URL reference travels as a reference unless explicitly materialized. A local path must never trigger a remote file read. Distinguish a referenced file from included bytes in previews.
- Make only original snapshot sharing part of the first release. A future sanitized projection must be labeled as a derivative. If required policy cannot be applied, decline the transfer.

#### 2.3 Stage and validate

Use a private per-session directory with restrictive permissions, generated filenames, bounded writes and cleanup guards. Keep plaintext staging outside shared or synchronized locations. Prefer streaming where compatible with the existing store. Check disk availability, compressed bytes, uncompressed size, expansion ratio, object count and path lengths. Align limits across sender, receiver and service. Start beta at a proposed 16 MiB packed limit or the lower existing safe limit. Record measurements before raising it.

Verify the staged bundle before displaying an invitation. Compute its exact byte length and digest. Send the digest only inside the encrypted session. Recheck authorization before offering the snapshot and cancel on revocation. Require no long-lived vault write lock.

**Exit** A fixture with a public revision followed by a private update produces a bundle containing only the public revision. Inspect actual archive entries, manifest and bytes. Verify unknown binary round trips, dangling links, policy denial, disk exhaustion and cleanup after interruption.

### Phase 3 — Build the sender and receiver state machines

**Owner** Transfer client · **Depends on** S0 and phase 2 interface

#### 3.1 Define a versioned application protocol

Use a dedicated application identifier for ctx snapshot transfer. Negotiate compatible versions before offering content. Apply strict maximum frame sizes. Keep these logical messages inside the authenticated channel. Reuse upstream equivalents where possible.

| Message | Contents | Receiver action |
|---|---|---|
| Capabilities | Protocol version, supported bundle versions and limits | Agree on compatible bounds or close |
| Offer | Random transfer ID, revision-scoped bundle digest, bytes and item count | Validate against policy and available space. Ask for consent. |
| Accept or decline | Transfer ID and outcome | Begin encrypted transfer only after acceptance |
| Data | Ordered bounded stream of bundle bytes | Write to private staging while counting and hashing |
| Finish | Expected transfer ID and final length | Verify the complete staged bundle |
| Saved | Transfer ID and matching digest | Record sender success only after durable receiver commit |
| Cancel or error | Stable reason code and retry classification | Stop, clean up and present a local explanation |

Do not send the receiver's new local alias, paths or vault IDs back to the sender. Never present a self-declared device label as a verified identity. If sensitive sharing requires sender confirmation, use a separately reviewed verification step supported by the underlying protocol.

#### 3.2 Implement sender transitions

```text
resolve → freeze → package → allocate → display code → authenticate
        → offer → accepted → stream → await saved receipt → delivered
```

Keep the code off screen once paired. On Ctrl+C, stop pending work, release the slot, attempt best-effort cancellation and delete staging. If cancellation occurs after transfer may have completed, explain that the recipient might already have saved a copy.

#### 3.3 Implement receiver transitions

```text
parse → connect → authenticate → validate offer → accept
      → stage → verify → import as fork → record receipt → acknowledge
```

Never allocate large buffers from peer-declared sizes. Check both declared and actual byte counts. Fail closed on truncation, excess data, digest mismatch, unsupported required features or malformed archive. Use local trusted labels for errors. Escape remote text before terminal rendering.

#### 3.4 Handle transport selection

Start with forced encrypted transit through the controlled relay. Then enable direct transfers when privacy policy allows address discovery. Set a bounded direct-connect timeout and fall back within the authenticated session. Provide a relay-only setting that suppresses direct address hints. Verify this with network traces. If the library cannot provide that guarantee, do not advertise the setting until addressed.

**Exit** Both endpoints reach a single terminal outcome for every tested transition. Terminating either process at each stage leaves no partial visible import. An unavailable relay produces a clear failure without a folder write.

### Phase 4 — Durable receipt and recovery semantics

**Owner** Core and transfer client · **Depends on** phases 2–3

#### 4.1 Make imports transactional

Verify the immutable staged input and import it as a fresh local fork. Mark provenance as imported. Do not reuse the sender's grants, trust assertions or active context settings. Record a random transfer ID, verified digest and resulting local capsule ID atomically with the successful import. If the existing import path cannot do this, extend the store transaction before claiming duplicate protection.

#### 4.2 Separate save, activation and confirmation

Acknowledge only after the commit succeeds. Activate in the originating project if the user accepted that behavior and the active context has not changed while waiting. If activation alone fails, report where the context was saved and offer `ctx use`. Do not re-import to repair activation. If the sender disconnects after commit, the receiver keeps the saved context.

#### 4.3 Bound retries and cleanup

Recognize duplicate completion messages for the same authenticated transfer ID and digest. Reject mismatches. Record minimal local receipts for a documented retention period. A manually initiated new share is a new operation. Do not promise globally exactly-once delivery. On restart, clean only verified, abandoned transfer staging directories. Never follow links during cleanup.

| Failure | Sender sees | Receiver sees |
|---|---|---|
| Bad pairing or third participant | Pairing failed. Create a new code. | Pairing failed. Ask for fresh words. |
| Receiver declines | Declined. Nothing transferred. | Cancelled. |
| Interrupted before import | Transfer interrupted. | Incomplete transfer discarded. |
| Receiver runs out of space | Recipient could not save. | Local storage error with remediation. |
| Commit completes but receipt is lost | Delivery unconfirmed. Check with recipient before resending. | Saved locally. Confirmation could not be sent. |
| Activation fails after save | Saved by recipient. | Saved under new alias. Active context unchanged. |

**Exit** Force process death on both sides of the commit boundary. Verify no partial capsule, no success before commit, no duplicate import on repeated completion and no loss of a successfully saved context.


### Phase 5 — Put the transfer behind everyday commands

**Owner** CLI and UX · **Depends on** phases 3–4

#### 5.1 Extract legacy behavior first

Move folder-specific functions from `ux.rs` into an isolated adapter. Preserve v2 filenames, envelope authentication, TTL and replay handling. Retain `--relay-dir` as a deprecated alias for `--folder`. Guarantee that an existing explicitly configured folder never causes an unintended network transfer.

#### 5.2 Define routing and upgrade rules

| Situation | During preview | After network GA |
|---|---|---|
| New install, plain `ctx share` | Existing folder behavior with preview instructions | Internet transfer when allowed |
| Existing install using implicit local folder | Old behavior | Show a one-time local choice before any network activity. Retain folder behavior for unattended legacy invocations. |
| Explicit folder flag or existing `CTX_SHARE_DIR` | Folder only | Folder only until explicitly changed |
| Explicit `--internet` | Opt into preview endpoint | Request configured internet endpoint |
| Conflicting explicit modes | Local error | Local error |
| Four-word receive with folder-only policy | Explain policy locally | Explain policy locally |
| Three-word receive | Local legacy folder lookup | Local legacy folder lookup with migration hint |

Persist the selected default locally and document how to change it. Resolve conflicting environment and CLI settings with explicit errors if the destination could be ambiguous. Managed policy always wins. Reject folder-only TTL options in network mode unless the service has negotiated them.

#### 5.3 Ship readable progress and safe automation

- Display the selected alias, revision, item count, size, original-content warning and waiting deadline. Add `--preview` for local inspection without allocating a session. Show pairing, progress, verification and save status.
- Keep the common path short. On the receiver, Enter accepts the offered import. Require explicit `--accept` in unattended mode. Support `--no-activate` and a hidden prompt or dedicated stdin option for codes.
- Preserve the legacy folder JSON contract. Define internet `--json` as a documented stream of newline-delimited events so callers can read the code before completion. Flush every event. Include the secret only in the invitation event, never diagnostics. Keep progress on stderr in human mode and remove ANSI sequences when redirected.
- Define stable outcomes for invalid code, policy denial, incompatible version, capacity, timeout, failed pairing, rejection, verification failure, save failure, cancellation and uncertain delivery. Map to existing error and exit-code conventions where possible.
- Preserve the sender's active context. Avoid capturing transfer codes in command histories, filenames, crash reports or telemetry. Warn that entering a code directly as a shell argument can expose it through history or process listings.

#### 5.4 Demonstrate the two-terminal workflow

Run the preview with a test relay, two separate home directories, separate vault keys and no mapped drives. Capture on A, use `ctx share --internet`, receive on B, inspect the new context and read its opaque payload. Change A during the wait and confirm B receives the captured revision. Repeat with denied direct connections.

**Exit · S1** Both transfer paths work from a clean checkout. Legacy tests remain green. The happy path needs no user-supplied host, path or credentials once the preview endpoint is configured in the build.

### Phase 6 — Deploy rendezvous and transit infrastructure

**Owner** Infrastructure · **Depends on** S0. Build in parallel with phases 2–5.

#### 6.1 Provision separate environments

Create local, staging and production configurations. Run pinned upstream-compatible rendezvous and transit services with separate resource limits. Provide a reproducible Compose deployment, service health probes, TLS configuration, secret rotation guide and rollback procedure. Use a controlled domain with verified ownership before embedding any default endpoint. Keep development certificates out of production.

#### 6.2 Implement the public route pool

Enforce compatible numeric slot bounds and exclusive allocation per application namespace. Reject capacity exhaustion before publishing a code. Expire abandoned allocations independently of clients. Verify when upstream releases a nameplate and how stale invites behave. Never migrate active authenticated streams between replicas without protocol support. Start in one region. Scaling rendezvous requires shared allocation and correct routing of both sides of each session.

#### 6.3 Configure transit and network compatibility

Terminate secure WebSocket connections for rendezvous. Confirm the actual transport required by the chosen transit implementation. Provision a compatible TCP listener or pass-through service, with a separate hostname or listener where needed. Never assume an HTTP-only reverse proxy supports the transit protocol. Test IPv4, IPv6 where available, carrier NAT, VPNs and networks blocking non-HTTP traffic. Publish unsupported network cases precisely.

#### 6.4 Bound abuse and cost

Set per-source and global limits on allocation, open sockets, handshake time, bandwidth, session lifetime and bytes. Consider shared office NATs. Keep unhealthy allocations from consuming the entire namespace. Apply limits without inspecting capsule content. Alert on slot exhaustion, open file descriptors, memory pressure, traffic spikes, high fallback rates and certificate expiry. Provide a service-side stop switch for new sessions and a client-side managed disable option.

Estimate monthly relay egress as completed transfers × average transferred bytes × relay fraction, plus partial transfers, retries and protocol overhead. Track inbound and outbound traffic separately for provider billing. Example workload of 10,000 transfers at 5 MiB with 40% relayed yields about 19.5 GiB of payload egress before overhead. Measure the actual relay fraction in beta.

#### 6.5 Deliver self-hosting

Provide `ctx config set` support for an operator-managed service profile containing both rendezvous and transit endpoints, trust settings, protocol version and permitted direct mode. Both peers must use the same profile. Keep this routing information out of the four words. Never fail over to the public service when a private server fails. Include a connectivity diagnostic that checks explicit endpoints without sending a real capsule.

**Exit** A second operator starts a clean deployment from the guide, completes a forced-relay transfer, drains connections for upgrade, restores the previous service build and confirms expired sessions are unusable.

### Phase 7 — Security, privacy and reliability review

**Owner** Security reviewer with client and service leads · **Depends on** S1 and staging infrastructure

#### 7.1 Document trust and exposure

Map the sender, receiver, code delivery channel, shell history, local staging, service operator, activity logs and network peers. Document what each can observe. A person who obtains a valid code can attempt to receive it. Encourage private delivery. For stronger identity assurance, evaluate the library's verification interface and an authenticated independent comparison channel. Keep a malicious relay's ability to disrupt service explicit.

#### 7.2 Validate the actual deployment

Use synthetic canaries for payloads, filenames, titles, local paths and the secret portion of invitations. Inspect staging proxy logs, service logs, error trackers, crash artifacts, metrics labels and packet captures. Check that no secret is embedded in URLs, public slots or tracing fields. Verify the relay cannot read application messages. Test forced relay without exchanging direct IP hints. Record remaining metadata and retention periods in the privacy guide.

#### 7.3 Run failure and compatibility tests

Exercise malformed offers, excessive lengths, duplicate frames, tampered bundles, unsupported schemas, slow streams, idle expiry, expired codes, stale slot reuse, simultaneous receivers, service restarts, lost confirmation, receiver denial and full disk. Test bounded resource usage during many idle sessions. Check certificates, self-hosted endpoint isolation and fail-closed policy. Use owned test infrastructure only.

#### 7.4 Obtain independent review

Review dependency versions and advisories, PAKE usage, endpoint attempt limits, word-list generation, session binding, log redaction, imported provenance, object authorization and cleanup. Track each issue with owner, severity, fix and regression test. Block public access on unresolved critical or high-impact confidentiality, authentication or data-loss issues. Record the report scope and limitations.

**Exit** Written review disposition, tested mitigations, updated threat model and a repeatable privacy inspection procedure.

### Phase 8 — Cross-network beta and product validation

**Owner** QA and release · **Depends on** phase 7 disposition

#### 8.1 Build the compatibility matrix

Test Windows 11 ↔ macOS, Windows ↔ Linux and macOS ↔ Linux in both directions, plus two Windows machines. Use compatible vault protectors on each OS. Test two home networks, home broadband to cellular hotspot, same LAN, VPN, blocked direct connection, relay-only profile, IPv6 where available and no internet. Record actual path for each run. A localhost test cannot certify WAN support.

#### 8.2 Validate user experience

Give participants one instruction to send a context to a second person. Observe whether they confuse the three-word local address with the temporary code, whether they can dictate the four words, understand original-content sharing and recognize an unconfirmed save. Measure time spent correcting codes separately from transfer performance. Test screen readers, copied codes, small terminals and non-interactive scripts.

#### 8.3 Set provisional beta targets

| Measure | Proposed target | Method |
|---|---|---|
| First correct code entry | At least 95% | At least 40 independent handoffs, including spoken and typed codes |
| Pairing delay | p95 below 5 seconds | From valid entry to authenticated offer on healthy supported networks |
| Normal transfer completion | At least 99% | At least 200 scripted supported-network runs. Report all exclusions and transport paths. |
| Forced relay | Every required OS pair passes | Confirm direct sockets are blocked during the test |
| Data integrity | Every successful receipt matches the sent bundle | Compare digest and authorized payload set |
| Release safety | Zero false success, unauthorized scope expansion or secret log findings | Fault suite and privacy review |
| Idle cleanup | Every expired slot eventually released | Bound by configured timeout plus documented sweep interval |

Measure cold start, CPU, memory, staging disk use, queue pressure and throughput across empty contexts, tiny notes, mixed graphs, many small objects and maximum-size bundles. Report sample counts, failures and p50/p95 separately for direct and relayed paths. Do not advertise these targets as results.

**Exit · S2** Demonstrate an actual WAN handoff between independent machines with no shared filesystem or account. Attach a sanitized transcript, version matrix, integrity result, staging deployment instructions and current limitations.


### Phase 9 — Roll out the network default

**Owner** Release and documentation · **Depends on** S2

#### 9.1 Prepare client and service releases

Deploy compatible endpoints before distributing clients. Pin dependencies, regenerate the software bill of materials, sign releases, publish checksums and verify installers on clean machines. Include the four-word dictionary in offline installation packages. Verify upgrades preserve vault data, local aliases and unexpired legacy folder shares.

#### 9.2 Migrate documentation and users

Update `README.md`, `docs/guide.md`, CLI help, examples, terminal screenshots, shell completions, release notes and the service privacy guide. Distinguish a three-word context, a four-word online invitation and a legacy folder code. Explain both peers must stay online. Add troubleshooting for wrong profile, wrong words, sender gone, firewall blocks, unsupported versions and uncertain receipt.

#### 9.3 Stage release and rollback

Enable internal builds, invite-only beta and new installs before offering migration to existing users. Watch service health and opt-in client reports separately. Pause new invitations on suspected disclosure, integrity mismatch, false delivery confirmations, repeated failed imports or widespread endpoint failures. Drain existing connections where safe. Roll back the service and feature flag independently. Preserve offline create, recall, folder mode and explicit export. A rollback must never upload data elsewhere or silently change transfer mode.

**Exit · S3** A clean install can run the exact two-command flow from section 1 on supported networks. Upgraded offline installations remain local until deliberately migrated. An operator has rehearsed a service outage and rollback.

### Phase 10 — Optional asynchronous pickup

**Owner** Client, storage and security · **Depends on** S3 and separate storage/privacy approval

#### 10.1 Establish a different invitation model

Add `ctx share --link` for recipients who may be offline. Generate a high-entropy client-side capability with a reviewed encryption design. Separate server-side lookup and download authorization from the content decryption key. Never use the four spoken words as a key for a stored ciphertext. Document link forwarding, history, preview bots and revocation limits.

#### 10.2 Store and expire ciphertext

Encrypt locally, upload authenticated ciphertext in bounded chunks and verify upload completion. Keep keys out of service logs and storage. Add download limits, expiration, revocation, deletion verification, cost caps and orphan cleanup. Specify retention in caches, replicas and backups. Avoid consuming an invitation on link preview.

#### 10.3 Receive through CLI, then browser

Start with CLI-to-CLI pickup after the sender exits. Add a browser receiver only after reviewing code delivery, origin isolation, dependency integrity, fragment handling, active content and local save behavior. A compromised web client could access its own decryption material. Document that trust boundary.

**Exit** A recipient recovers the intended bundle after the sender goes offline. Expired, revoked, truncated and unauthorized downloads fail. A service-side storage inspection finds only expected ciphertext and minimal metadata.

### Phase 11 — Desktop, QR and mobile handoff

**Owner** Native clients · **Depends on** S3. Independent of asynchronous pickup.

#### 11.1 Reuse the session engine

Expose cancellable bindings and typed progress events. Add Share, Receive, Copy code and Cancel to desktop clients. Display the expiry clock and content scope. Keep secrets out of OS notifications, clipboard history where supported and activity logs. Provide manual four-word fallback for every QR path.

#### 11.2 Define QR and mobile behavior

Encode a versioned invitation with explicit mode and service identity. Resolve only trusted service profiles and require confirmation for unfamiliar endpoints. Scanning must never start an import automatically. Handle application suspension, camera denial, locked devices and metered networks. Never auto-switch a suspended live share into cloud storage.

**Exit** Demonstrate desktop-to-phone and phone-to-desktop transfers using the same protocol and payload fixtures. Background interruption yields a clear outcome and no incomplete context.

### Phase 12 — Optional ongoing collaboration

**Owner** Replication and authorization · **Depends on** S3 plus tested replica conflict and permission rules from the main plan

#### 12.1 Separate a shared workspace from private history

Create a scoped graph from an approved snapshot. Exclude private revision logs, non-visible objects, grants and device state. Add read-only access first. Require separate enrollment and explicit ongoing permissions. Never turn a completed snapshot invitation into continuing access.

#### 12.2 Add authorized contributions

Implement peer grants, append permissions, change validation, conflict review, private promotion, participant removal and future-access revocation. Use durable device identities for reconnects. A temporary code only bootstraps enrollment. Test multiple writers, disconnections, revoked peers returning and masked objects in derived state.

**Exit** Two peers reconcile authorized changes while private history remains inaccessible. A revoked peer cannot receive subsequent updates. Exported copies remain outside revocation control.

### Phase 13 — Service operations and long-term maintenance

**Owner** Maintainers and infrastructure · **Starts at** first hosted beta

#### 13.1 Maintain the compatibility contract

Keep versioned vectors for slots, words, session messages, bundles and receipts. Test current and previous supported clients against staged server upgrades. Schedule dependency checks, dictionary integrity checks, OS packaging tests and license reviews. Announce incompatible changes before removing old clients.

#### 13.2 Maintain runbooks

| Event | Immediate response | Recovery evidence |
|---|---|---|
| Rendezvous unavailable | Disable new allocations and retain local operations | Fresh pairing from two networks |
| Transit outage | Report degraded service. Respect relay-only policies. | Forced-relay handoff succeeds |
| Capacity exhausted | Bound queues, expire abandoned slots and apply allocation limits | No duplicate slot assignment under load |
| Suspected disclosure | Stop affected paths, restrict diagnostics, investigate and notify through the incident process | Independent clearance and regression coverage |
| Service upgrade failure | Drain sessions and restore last compatible deployment | Old and current clients complete imports |
| Secret leaked through logs | Halt affected collection, contain exposure and invalidate relevant active sessions | Canary audit passes across every log sink |

Review capacity and costs weekly during beta. Exercise outage and version rollback quarterly. Monitor synthetic end-to-end transfers with non-sensitive fixtures. Distinguish service uptime from successful imports. Collect no capsule contents to operate the service.

## 5. Implementation backlog for the first ten working days

| Day | Client and protocol | Infrastructure and verification | Daily evidence |
|---|---|---|---|
| 1 | Record CLI baseline, vault effects and import semantics | Inventory existing relay code, endpoints and CI | Reproducible baseline and threat diagram |
| 2 | Compile minimal Rust client and inspect feature flags | Launch isolated rendezvous and transit services | Pinned dependency candidates and local service health |
| 3 | Exchange a synthetic file between independent processes | Block direct traffic and repeat | Direct and relay transcripts |
| 4 | Exercise chosen password, assigned slot and cancellation | Measure slot range, reuse and expiry | Feasibility decision on four-word representation |
| 5 | Prove authenticated save receipt after import | Drop the final receipt and terminate either peer | Documented delivery states and review checkpoint |
| 6 | Implement distinct code types and vocabulary fixtures | Test wrong words, stale invitations and competing receivers | Code vectors and attempt-limit tests |
| 7 | Freeze a revision and stage a small bundle | Inspect private-node and historical revision fixtures | Authorized payload report |
| 8 | Implement session event interface and test adapters | Add separate-process test harness with isolated vaults | Replayable local integration run |
| 9 | Wire preview CLI behind explicit opt-in | Exercise JSON output, cancellation, staging cleanup and folder compatibility | Two-terminal preview transcript |
| 10 | Review API, resource limits and implementation risks | Review deployment costs and security findings | S0 decision and updated S1 backlog |

These are intended engineering checkpoints. If the transport spike fails, resolve that dependency before promoting the preview. Parallel work on snapshots and legacy-folder tests can continue.

## 6. Release verification checklist

Run the existing workspace checks from the repository root. Add the proposed transfer crate checks only after registering the crate and creating its tests.

```powershell
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
# Once crates/transfer is registered
cargo test --locked -p ctx-transfer
```

Keep ordinary CI hermetic. Use local test servers with isolated storage and ephemeral ports. Run the separate cross-network suite only against approved staging endpoints. Capture sanitized evidence under the release record.

- [ ] Three-word aliases remain valid and local. Four-word invitations never become durable context names.
- [ ] A fresh sender and receiver use only the two everyday commands on independent networks.
- [ ] The four words decode identically across supported clients and the public slot never wraps.
- [ ] The code expires, rejects another participant and cannot be used to reconnect after completion.
- [ ] The exact selected revision survives concurrent local edits and opaque bytes round-trip.
- [ ] Confidential material excluded by policy is absent from every serialized object and metadata field.
- [ ] The receiver can decline before payload transfer. Cancellation at every state leaves a consistent vault.
- [ ] The sender reports success only for a matching durable receipt. A lost receipt produces uncertainty.
- [ ] Direct and relayed paths both pass. Private-service and relay-only policies cannot silently downgrade.
- [ ] No code, payload or title appears in operational logs. Remaining metadata exposure is documented.
- [ ] Existing folder users can upgrade and roll back without triggering unexpected network disclosure.
- [ ] Production endpoints, self-hosting instructions, independent review, cost limits and outage procedures are ready.

**Definition of done for the first release** A Windows sender shares a capsule with a macOS recipient on another network. The recipient types four words, accepts, and opens a new local context containing the approved revision. The sender sees confirmation only after the save. Repeat with direct connectivity blocked. Neither person configures a server, shares a directory or creates an account.

