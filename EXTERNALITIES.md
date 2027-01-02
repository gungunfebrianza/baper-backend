# Engineering Externalities and Reconciliation Registry

> This document records findings and supports decisions. It does not authorize deletion, refactoring or any other change. A removal candidate is not permission to delete.

Related documents: [ARCHITECTURE.md](ARCHITECTURE.md), [FEATURES.md](FEATURES.md)

## Executive summary

> **Phase 1 update, 2027-01-02.** EXT-001, EXT-002 and EXT-003 are fixed in the code; EXT-004 is mostly fixed and stays OPEN. The baseline commit still contains all four, and so does any server not yet updated. Descriptions and evidence below record the baseline; each finding ends with a **Remediation** entry.

The server is coherent and its existing checks pass, but this investigation reproduced eight defects that those checks do not detect. Four need attention first:

1. [EXT-001](#ext-001): any authenticated user can stop the whole server with a crafted text diff.
2. [EXT-002](#ext-002): a token limited to one folder can read a folder whose name differs only in letter case.
3. [EXT-003](#ext-003): chunks of committed files permanently use the pending-upload limit, and uploads eventually stop.
4. [EXT-004](#ext-004): a passkey survives a password reset, and other sessions survive a password change.

The registry holds 44 findings. Little code is dead. Most liabilities come from rules implemented in several places ([EXT-013](#ext-013), [EXT-014](#ext-014)), from features the deployment templates do not expose ([EXT-016](#ext-016)), and from tests too broad to locate faults ([EXT-024](#ext-024)).

| Priority | Findings |
| --- | --- |
| P0 | 1 |
| P1 | 3 |
| P2 | 17 |
| P3 | 16 |
| P4 | 7 |

| Confidence | Findings |
| --- | --- |
| HIGH | 34 |
| MEDIUM | 8 |
| LOW | 2 |

## Document control

| Item | Value |
| --- | --- |
| Investigation date | 2027-01-02 |
| Baseline commit | `7052d55a99e2ebee03bf82373907bd64281e4703` (branch `main`, clean working tree) |
| Scope | Both Rust crates, migrations, tests, deployment files, workflows, documentation and Git history |
| Exclusions | Client applications, production hosts, binary image assets |
| Known limitations | Production systems, client applications, GitHub workflow runs and real S3, mail or browser integrations were not accessed. Reproductions used a debug build on Windows. No load, size or cost was measured |

**Working definition.** In this repository, engineering externalities are additional maintenance costs, operational risks, resource consumption, integration gaps and unintended consequences created by implementation decisions.

### Evidence classes

| Class | Meaning in these documents |
| --- | --- |
| VERIFIED | Confirmed by running code or by a mechanical check during this investigation |
| OBSERVED | Read directly in the source, configuration or documentation |
| INFERRED | Concluded from observations, not confirmed directly |
| SUSPECTED | Plausible, needs a test |
| UNKNOWN | Cannot be established from the available evidence |
| CONTRADICTED | Two sources disagree |

### Dispositions and lifecycle

- Dispositions: RETAIN, DOCUMENT, INVESTIGATE, MEASURE, COMPLETE INTEGRATION, CONSOLIDATE, REFACTOR, ISOLATE, DEPRECATE, REMOVE CANDIDATE, MONITOR.
- Lifecycle: OPEN, INVESTIGATING, ACCEPTED, DEFERRED, REMEDIATED, VERIFIED CLOSED, REJECTED, SUPERSEDED. Findings here start as OPEN or INVESTIGATING.
- Priorities: P0 critical, P1 high, P2 medium, P3 low, P4 observation. Priority is not permission to change code.
- Effort and impact are qualitative. No hours, savings or performance gains are claimed.

## Classification taxonomy

Each finding has one primary category. Related categories are visible through the cross-references.

| No. | Category | Count | Findings |
| --- | --- | --- | --- |
| 1 | Dead Code Candidates | 2 | [EXT-017](#ext-017), [EXT-018](#ext-018) |
| 2 | Orphaned Functionality | 1 | [EXT-016](#ext-016) |
| 3 | Scattered Functionality | 2 | [EXT-013](#ext-013), [EXT-014](#ext-014) |
| 4 | Redundancy | 2 | [EXT-020](#ext-020), [EXT-021](#ext-021) |
| 5 | Architectural Drift | 9 | [EXT-002](#ext-002), [EXT-003](#ext-003), [EXT-005](#ext-005), [EXT-006](#ext-006), [EXT-007](#ext-007), [EXT-008](#ext-008), [EXT-028](#ext-028), [EXT-042](#ext-042), [EXT-043](#ext-043) |
| 6 | Experimental Residue | 2 | [EXT-019](#ext-019), [EXT-035](#ext-035) |
| 7 | Dependency Waste | 2 | [EXT-022](#ext-022), [EXT-023](#ext-023) |
| 8 | Verification Debt | 2 | [EXT-024](#ext-024), [EXT-025](#ext-025) |
| 9 | Documentation Debt | 1 | [EXT-027](#ext-027) |
| 10 | Resource Waste | 2 | [EXT-031](#ext-031), [EXT-032](#ext-032) |
| 11 | Operational and Maintenance Liabilities | 17 | [EXT-001](#ext-001), [EXT-004](#ext-004), [EXT-010](#ext-010), [EXT-011](#ext-011), [EXT-012](#ext-012), [EXT-015](#ext-015), [EXT-029](#ext-029), [EXT-030](#ext-030), [EXT-033](#ext-033), [EXT-034](#ext-034), [EXT-036](#ext-036), [EXT-037](#ext-037), [EXT-038](#ext-038), [EXT-039](#ext-039), [EXT-040](#ext-040), [EXT-041](#ext-041), [EXT-044](#ext-044) |
| 12 | Stranded Engineering Investment | 2 | [EXT-009](#ext-009), [EXT-026](#ext-026) |

## Dead code investigation protocol

Before a symbol was listed as a candidate, these consumers were checked: source and test references, command handlers, schedulers, feature flags and `cfg` branches, serialization types, migrations, scripts and workflows. The workspace has no build scripts, plugin loading or runtime reflection. Public items of `baper-sync-proto` may have consumers outside this repository.

| Classification | Findings |
| --- | --- |
| Confirmed unreachable within inspected scope | [EXT-017](#ext-017) |
| Likely unused | None |
| Conditionally used | [EXT-018](#ext-018), test-only wrappers; `concat_stream` in `routes/chunked.rs`, used when virtual composition is off |
| Externally consumed (not confirmed) | [EXT-026](#ext-026) |
| Intentionally dormant | [EXT-021](#ext-021), rollback tools; inline blobs (`BAPER_INLINE_BLOB_MAX_BYTES`) |
| Unknown | None recorded |

To establish that a removal is safe: confirm the consumers listed above, confirm external users with the maintainer, check rollback compatibility, remove one item per change, and run all tests. Migration files are permanent history and must not be removed because the application no longer refers to them.

## Prioritization overview

Findings are ordered by ID, not by rank. Severity, confidence, exposure and the other factors are assessed separately.

| ID | Finding | Priority | Severity | Confidence | Effort | Reversibility | Expected benefit | Disposition | Status |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| [EXT-001](#ext-001) | Server-side diff can abort the whole process | P0 | Critical | HIGH | Small | High | High | REFACTOR | REMEDIATED |
| [EXT-002](#ext-002) | Path-restricted access tokens match folder names case-insensitively | P1 | High | HIGH | Small | High | High | REFACTOR | REMEDIATED |
| [EXT-003](#ext-003) | Chunks of committed files consume the pending-upload quota permanently | P1 | High | HIGH | Small to medium | High | High | REFACTOR | REMEDIATED |
| [EXT-004](#ext-004) | Credential lifecycle is incomplete after password changes and resets | P1 | High | HIGH | Medium | Medium | High | REFACTOR | OPEN |
| [EXT-005](#ext-005) | Vault state hash is wrong after upgrading an older database | P2 | Medium | HIGH | Small | High | Medium | REFACTOR | REMEDIATED |
| [EXT-006](#ext-006) | A share link limited to one view cannot be downloaded | P2 | Medium | HIGH | Small | High | Medium | REFACTOR | REMEDIATED |
| [EXT-007](#ext-007) | Admin API cannot clear a user quota | P2 | Low | HIGH | Small | High | Low | REFACTOR | REMEDIATED |
| [EXT-008](#ext-008) | Point-in-time rewind leaves later files in place | P2 | Medium | HIGH | Medium | High | Medium | INVESTIGATE | OPEN |
| [EXT-009](#ext-009) | S3 cold tier replicates but never frees local space | P2 | Medium | HIGH | Large | High | Medium | COMPLETE INTEGRATION | OPEN |
| [EXT-010](#ext-010) | S3 deletions can be lost or race with re-uploads | P3 | Medium | MEDIUM | Medium | Medium | Low | INVESTIGATE | INVESTIGATING |
| [EXT-011](#ext-011) | Scheduled GC and backup restart their timer at every boot | P2 | Medium | HIGH | Small | High | Medium | REFACTOR | REMEDIATED |
| [EXT-012](#ext-012) | Offsite backup is not automatic and its failures are not alerted by the server | P2 | High | MEDIUM | Medium | High | High | COMPLETE INTEGRATION | OPEN |
| [EXT-013](#ext-013) | File-change transaction logic is duplicated across five writers | P2 | Medium | HIGH | Large | Medium | High | CONSOLIDATE | OPEN |
| [EXT-014](#ext-014) | Path-prefix matching has four implementations | P2 | Medium | HIGH | Medium | High | Medium | CONSOLIDATE | OPEN |
| [EXT-015](#ext-015) | Environment configuration is incomplete and fails silently | P2 | Medium | HIGH | Small to medium | High | Medium | REFACTOR | REMEDIATED |
| [EXT-016](#ext-016) | Shipped compose files do not pass many supported settings | P2 | Medium | HIGH | Small | High | High | COMPLETE INTEGRATION | REMEDIATED |
| [EXT-017](#ext-017) | Unreferenced helper functions in the server crate | P4 | Low | HIGH | Small | High | Low | REMOVE CANDIDATE | OPEN |
| [EXT-018](#ext-018) | Production wrappers used only by tests | P4 | Low | HIGH | Small | High | Low | RETAIN | OPEN |
| [EXT-019](#ext-019) | Legacy handoff table is still written on every update | P3 | Low | HIGH | Small | Medium | Low | DEPRECATE | OPEN |
| [EXT-020](#ext-020) | Small utilities are implemented more than once | P3 | Low | HIGH | Small to medium | High | Medium | CONSOLIDATE | OPEN |
| [EXT-021](#ext-021) | Overlapping blob format conversion commands | P4 | Low | MEDIUM | None | High | Low | RETAIN | OPEN |
| [EXT-022](#ext-022) | External programs are required at run time | P3 | Medium | HIGH | Medium | Medium | Medium | INVESTIGATE | OPEN |
| [EXT-023](#ext-023) | `tower` is a normal dependency but only tests use it | P4 | Low | HIGH | Small | High | Low | REFACTOR | OPEN |
| [EXT-024](#ext-024) | Feature coverage is concentrated in very large tests | P2 | Medium | HIGH | Medium | High | High | REFACTOR | REMEDIATED |
| [EXT-025](#ext-025) | Operational scripts and external integrations have no behavioural tests | P2 | Medium | HIGH | Medium | High | High | COMPLETE INTEGRATION | OPEN |
| [EXT-026](#ext-026) | Client-side modules have no consumer in this repository | P3 | Low | HIGH | Small | Medium | Medium | RETAIN | OPEN |
| [EXT-027](#ext-027) | Operational documentation contradicts the code | P3 | Medium | HIGH | Small | High | Medium | DOCUMENT | OPEN |
| [EXT-028](#ext-028) | Advertised feature flags ignore configuration | P3 | Low | HIGH | Small | High | Medium | REFACTOR | OPEN |
| [EXT-029](#ext-029) | Readiness does not test that blob storage is writable | P2 | Medium | HIGH | Small | High | Medium | REFACTOR | REMEDIATED |
| [EXT-030](#ext-030) | Maintenance lock gives up after thirty seconds | P2 | Medium | HIGH | Small | High | Medium | INVESTIGATE | INVESTIGATING |
| [EXT-031](#ext-031) | Some reads load whole tables and some hold the writer | P3 | Medium | MEDIUM | Medium | Medium | Medium | MEASURE | OPEN |
| [EXT-032](#ext-032) | Login guard rewrites its tables periodically | P4 | Low | MEDIUM | Small | High | Low | MEASURE | OPEN |
| [EXT-033](#ext-033) | Design assumes one process and loses queued outbound work | P3 | Medium | HIGH | Small to document; large to change | Medium | Medium | DOCUMENT | OPEN |
| [EXT-034](#ext-034) | Responses reveal whether an account exists | P2 | Medium | MEDIUM | Small | High | Medium | REFACTOR | OPEN |
| [EXT-035](#ext-035) | Development markers and a merged branch remain | P4 | Low | HIGH | Small | High | Low | REMOVE CANDIDATE | OPEN |
| [EXT-036](#ext-036) | Repository templates contain operator-specific values | P3 | Low | HIGH | Small | High | Medium | ISOLATE | OPEN |
| [EXT-037](#ext-037) | Batch restore hides internal errors | P3 | Medium | HIGH | Small | High | Medium | REFACTOR | REMEDIATED |
| [EXT-038](#ext-038) | Hand-written archive encoder | P4 | Low | HIGH | Medium | Medium | Low | RETAIN | OPEN |
| [EXT-039](#ext-039) | A poisoned database lock needs a manual restart | P3 | High | MEDIUM | Small | High | Medium | INVESTIGATE | OPEN |
| [EXT-040](#ext-040) | Backup copy trusts file size and may stop on a dead recipe | P3 | Medium | LOW | Medium | High | Medium | INVESTIGATE | INVESTIGATING |
| [EXT-041](#ext-041) | Secrets can be stored or passed in the clear | P2 | Medium | HIGH | Small | Medium | Medium | REFACTOR | OPEN |
| [EXT-042](#ext-042) | Structured merge is order-dependent for equal timestamps | P3 | Low | MEDIUM | Small | High | Low | INVESTIGATE | INVESTIGATING |
| [EXT-043](#ext-043) | Eleven core modules form one dependency cycle | P3 | Low | HIGH | Large | Medium | Medium | REFACTOR | OPEN |
| [EXT-044](#ext-044) | Acknowledged commits may be lost in a power failure | P3 | Medium | LOW | Small | High | Medium | INVESTIGATE | INVESTIGATING |

## Externality registry

### EXT-001

**Server-side diff can abort the whole process**

| Field | Value |
| --- | --- |
| Category | 11. Operational and Maintenance Liabilities |
| Priority and status | P0, REMEDIATED |
| Evidence class and confidence | VERIFIED, HIGH |
| Severity | Critical |
| Exposure | Any account or viewer-role token on a non-E2EE vault holding two suitable revisions |
| Frequency | On demand, repeatable |
| Nature | Genuine waste (the allocation serves no purpose above the guard) |
| Subsystems | [SYS-008](ARCHITECTURE.md#sys-008) |
| Features | [FEAT-032](FEATURES.md#feat-032) |
| Disposition | REFACTOR |
| Effort and reversibility | Small; High |

- **Description:** `compute_unified_diff` allocates `(m + 1) * (n + 1)` table cells before it checks the `m * n <= 4_000_000` guard. Revisions are limited to 1 MiB each, not by line count, so two newline-heavy revisions request a table of several terabytes. A failed allocation aborts the process; the panic catcher cannot intercept it.
- **Paths and symbols:** `crates/baper-server/src/routes/history.rs`: `compute_unified_diff`, `diff_revisions`
- **Evidence:** Reproduced in a scratch clone: two 1 MiB revisions of 1,048,576 lines, then `GET /v1/vaults/{id}/diff`, ended with `memory allocation of 4398050705408 bytes failed` and process exit.
- **Counterevidence:** Reproduced on Windows with the debug test binary only. On Linux the outcome depends on overcommit settings; smaller tables may be reserved lazily and survive. Every compose file sets `restart: unless-stopped`, so the process returns, but each request can stop it again.
- **Current contribution:** The diff itself is useful. The oversized table is never read, because the code falls back to a whole-file replacement above the guard.
- **Maintenance burden:** Low.
- **Operational consequences:** All users lose service and in-flight requests; WebSocket clients reconnect; webhook deliveries in progress are lost.
- **Potential resource waste:** Up to 4 bytes per line pair of address space, unused.
- **Risk of leaving unchanged:** Repeatable denial of service by any authenticated user.
- **Risk of modification:** Low: move the guard above the allocation.
- **Risk of removal:** Removing the endpoint would drop an advertised feature (`server_diff`).
- **Required verification:** Regression test with two newline-only revisions near 1 MiB; confirm the fallback output and that the process survives on Linux.
- **Remediation (2027-01-02):** `compute_unified_diff` applies the size guard before allocating. Test `diff_of_newline_heavy_files_falls_back_instead_of_aborting` aborted the process before the change and passes after it. Remaining: run it on Linux.

### EXT-002

**Path-restricted access tokens match folder names case-insensitively**

| Field | Value |
| --- | --- |
| Category | 5. Architectural Drift |
| Priority and status | P1, REMEDIATED |
| Evidence class and confidence | VERIFIED, HIGH |
| Severity | High |
| Exposure | Vaults that hold folders differing only in letter case and have issued a path-scoped token |
| Frequency | Conditional |
| Nature | Accidental complexity |
| Subsystems | [SYS-003](ARCHITECTURE.md#sys-003), [SYS-006](ARCHITECTURE.md#sys-006), [SYS-007](ARCHITECTURE.md#sys-007), [SYS-008](ARCHITECTURE.md#sys-008) |
| Features | [FEAT-011](FEATURES.md#feat-011), [FEAT-014](FEATURES.md#feat-014), [FEAT-016](FEATURES.md#feat-016), [FEAT-022](FEATURES.md#feat-022), [FEAT-023](FEATURES.md#feat-023), [FEAT-029](FEATURES.md#feat-029), [FEAT-041](FEATURES.md#feat-041) |
| Disposition | REFACTOR |
| Effort and reversibility | Small; High |

- **Description:** `sql_prefix_bounds` builds a SQLite `LIKE` filter, which ignores ASCII case, while `path_matches_prefix` is case-sensitive. Case-collision checks compare complete paths only, so `Notes/a.md` and `notes/secret.md` can coexist. A token limited to `Notes` can then read `notes/...`.
- **Paths and symbols:** `crates/baper-server/src/auth.rs`: `sql_prefix_bounds`, `path_matches_prefix`; `crates/baper-server/src/routes/blobs.rs`: `blob_in_prefix`; also `crates/baper-server/src/routes/sync.rs`, `crates/baper-server/src/routes/changes.rs`, `crates/baper-server/src/routes/history.rs`, `crates/baper-server/src/routes/members.rs`
- **Evidence:** Reproduced: a viewer token scoped to `Notes` listed `notes/secret.md` through manifest, changes, history and activity, and downloaded its content. The trash listing, which filters in Rust, did not leak.
- **Counterevidence:** Needs two folders whose names differ only in case, which clients on Windows or macOS would rarely create. Access never leaves the token's own vault. Existing tests cover sibling prefixes, not case variants.
- **Current contribution:** Token scoping itself works for ordinary folder names.
- **Maintenance burden:** Two definitions of the same policy must be kept equal.
- **Operational consequences:** Confidential folders may be exposed to an integration that was meant to be restricted.
- **Potential resource waste:** None identified.
- **Risk of leaving unchanged:** A documented isolation boundary stays unreliable.
- **Risk of modification:** Low to medium: six query sites share the helper; check index use afterwards.
- **Risk of removal:** Not applicable.
- **Required verification:** Matrix test over every scoped endpoint with case-variant folders.
- **Remediation (2027-01-02):** `sql_prefix_bounds` now feeds a case-sensitive `substr` comparison at every scoped query. Test `path_scoped_token_does_not_see_case_variant_folder` covers manifest, changes, history, activity and blob download; it failed before. `LIKE` with `ESCAPE` on these columns could not use the path index either, so no index use is expected to be lost; not measured. The optional client `prefix` filter still uses `LIKE` in some queries, but it only narrows results and is not an access boundary. Remaining: batch, chunk and trash endpoints are not in the test.

### EXT-003

**Chunks of committed files consume the pending-upload quota permanently**

| Field | Value |
| --- | --- |
| Category | 5. Architectural Drift |
| Priority and status | P1, REMEDIATED |
| Evidence class and confidence | VERIFIED, HIGH |
| Severity | High |
| Exposure | Every vault that uses chunked uploads with the default limit |
| Frequency | Continuous, cumulative |
| Nature | Accidental complexity |
| Subsystems | [SYS-006](ARCHITECTURE.md#sys-006), [SYS-007](ARCHITECTURE.md#sys-007), [SYS-013](ARCHITECTURE.md#sys-013) |
| Features | [FEAT-025](FEATURES.md#feat-025), [FEAT-022](FEATURES.md#feat-022), [FEAT-024](FEATURES.md#feat-024), [FEAT-028](FEATURES.md#feat-028) |
| Disposition | REFACTOR |
| Effort and reversibility | Small to medium; High |

- **Description:** Committing a composed file marks only the composed hash as `committed = 1`. Its chunks stay `committed = 0`, and `check_pending_upload_quota` counts them as pending. Garbage collection keeps them because the recipe is live, so the count never falls. Once a vault holds 512 MiB (default) of chunks from live files, every further upload fails with `507 quota_exceeded`.
- **Paths and symbols:** `crates/baper-server/src/routes/blobs.rs`: `check_pending_upload_quota`; `crates/baper-server/src/routes/sync.rs`: `apply_ops`; `crates/baper-server/src/routes/usage.rs`: `get_usage`; `crates/baper-server/src/routes/chunked.rs`: `compose_blob`; table `vault_blobs`
- **Evidence:** Reproduced with a 64-byte limit: compose two 24-byte chunks, commit, then upload 24 bytes: `507`, `used_bytes: 48`. Ageing all rows and running GC did not change the result. Same with `virtual_compose` on and off.
- **Counterevidence:** `BAPER_MAX_PENDING_BLOB_BYTES=0` disables the limit. Clients that upload whole files are unaffected. Whether the desktop client uses chunked uploads in practice is UNKNOWN.
- **Current contribution:** The quota stops abandoned uploads from filling the disk.
- **Maintenance burden:** The README statement that chunks do not count is true for the vault quota but not for this one.
- **Operational consequences:** Sync stops for the vault; the message names pending uploads, which misleads diagnosis.
- **Potential resource waste:** None beyond the blocked capacity.
- **Risk of leaving unchanged:** Chunk-heavy vaults eventually become unable to upload.
- **Risk of modification:** Medium: marking chunks on commit must respect chunks shared between files and GC.
- **Risk of removal:** Dropping the limit restores the original disk-filling risk.
- **Required verification:** Regression test: compose, commit, upload beyond the limit; repeat after deleting the file and running GC.
- **Remediation (2027-01-02):** The quota and the usage page share `uncommitted_blob_bytes`, which leaves out chunks of a committed composed blob. No migration or backfill is needed, and older images are unaffected. Test `chunks_of_committed_files_leave_the_pending_quota` runs with `virtual_compose` on and off and failed before. Chunks that are only composed, not committed, still count. Remaining: repeat after deleting the file and running GC; query cost with many chunks is not measured.

### EXT-004

**Credential lifecycle is incomplete after password changes and resets**

| Field | Value |
| --- | --- |
| Category | 11. Operational and Maintenance Liabilities |
| Priority and status | P1, OPEN |
| Evidence class and confidence | VERIFIED, HIGH |
| Severity | High |
| Exposure | All accounts; most serious after an account compromise |
| Frequency | On each password change or reset |
| Nature | Accidental complexity |
| Subsystems | [SYS-003](ARCHITECTURE.md#sys-003) |
| Features | [FEAT-005](FEATURES.md#feat-005), [FEAT-006](FEATURES.md#feat-006), [FEAT-008](FEATURES.md#feat-008), [FEAT-009](FEATURES.md#feat-009), [FEAT-011](FEATURES.md#feat-011), [FEAT-034](FEATURES.md#feat-034), [FEAT-048](FEATURES.md#feat-048) |
| Disposition | REFACTOR |
| Effort and reversibility | Medium; Medium |

- **Description:** Changing a password over HTTP or with `user passwd` updates the hash only; other devices, tokens and pairings stay valid. A password reset revokes devices, tokens and pairings but leaves passkeys. Passkeys can be added without re-entering a password or second factor, sign in without TOTP, and neither their registration nor token creation is recorded as a security event. Share links survive a reset.
- **Paths and symbols:** `crates/baper-server/src/security.rs`: `revoke_all_user_credentials`, `confirm_reset_sync`; `crates/baper-server/src/routes/auth.rs`: `change_password`; `crates/baper-server/src/routes/webauthn.rs`: `register_start`, `register_finish`, `login_finish`; `crates/baper-server/src/routes/tokens.rs`: `create_token`; `crates/baper-server/src/main.rs`: `user passwd`
- **Evidence:** Reproduced: a second device still received `200` after a password change; after a reset, two devices were revoked and one passkey remained. Missing events and re-authentication: OBSERVED by reading.
- **Counterevidence:** Commit `d3ca193` shows reset revocation was deliberately extended to tokens and pairings. Keeping other sessions on a voluntary change can be a product choice, but none is documented. Passkeys can be listed and deleted by the user.
- **Current contribution:** Sessions stay convenient across password changes.
- **Maintenance burden:** Each new credential type must be added to the revocation list by hand; passkeys were missed.
- **Operational consequences:** A hijacker with brief access can keep a passkey through recovery, and no event reveals it.
- **Potential resource waste:** None identified.
- **Risk of leaving unchanged:** Account recovery does not reliably evict an attacker.
- **Risk of modification:** Medium: signing out devices changes user-visible behaviour and needs a product decision.
- **Risk of removal:** Not applicable.
- **Required verification:** Table-driven test listing every credential type and its expected state after change, reset and suspend.
- **Remediation (2027-01-02):** Mostly fixed. By product decision, a password change now signs out every other device, closes its sockets, and drops pending pairings, unused reset tokens and pending passkey registrations; API tokens and passkeys stay. A password reset and `user passwd` revoke all sessions, API tokens and share links and delete passkeys. Starting a passkey registration requires the current password. Adding or removing a passkey and creating an API token are recorded as security events. Five tests in `crates/baper-server/tests/integration/regressions.rs` failed before and pass now. Still open: passkey sign-in skips TOTP, and adding a passkey does not ask for it. Clients must send `current_password` to `register/start`, an incompatible change. After a CLI change, a running server closes the sockets at its next periodic session check.

### EXT-005

**Vault state hash is wrong after upgrading an older database**

| Field | Value |
| --- | --- |
| Category | 5. Architectural Drift |
| Priority and status | P2, REMEDIATED |
| Evidence class and confidence | VERIFIED, HIGH |
| Severity | Medium |
| Exposure | Vaults created before migration 010 that already hold files |
| Frequency | Once per upgrade, until GC repairs it |
| Nature | Accidental complexity |
| Subsystems | [SYS-005](ARCHITECTURE.md#sys-005), [SYS-007](ARCHITECTURE.md#sys-007), [SYS-013](ARCHITECTURE.md#sys-013) |
| Features | [FEAT-020](FEATURES.md#feat-020), [FEAT-014](FEATURES.md#feat-014) |
| Disposition | REFACTOR |
| Effort and reversibility | Small; High |

- **Description:** Migration 010 adds `vaults.state_hash` with an empty default and nothing computes it at startup. The first later commit folds its change into an empty root, so the published hash does not describe the vault until GC recomputes it.
- **Paths and symbols:** `crates/baper-server/migrations/010_nextgen_platform.sql`; `crates/baper-server/src/state.rs`: `AppState::open`; `crates/baper-server/src/state_hash.rs`: `recompute_vault_state_hash`; `crates/baper-server/src/gc.rs`
- **Evidence:** Reproduced: resetting the column to the migration default and reopening left it empty; after the next commit it was non-empty and wrong; after `run_gc` it was correct.
- **Counterevidence:** GC repairs it, and the upgrade test in `nextgen_platform.rs` passes because its vault holds no files. New vaults are unaffected.
- **Current contribution:** The hash lets clients detect divergence cheaply.
- **Maintenance burden:** Low.
- **Operational consequences:** A client that trusts the value may start needless full comparisons. Scheduled GC first runs after a full interval of uptime (see EXT-011).
- **Potential resource waste:** Possible redundant manifest downloads; not measured.
- **Risk of leaving unchanged:** False divergence signals after upgrades.
- **Risk of modification:** Low: recompute at startup when the value is empty.
- **Risk of removal:** Not applicable.
- **Required verification:** Upgrade test with files present, asserting stored equals recomputed before and after a commit.
- **Remediation (2027-01-02):** `backfill_missing_state_hashes` computes empty hashes when the store opens. Test `state_hash_is_rebuilt_on_first_start_after_upgrade` checks the value before and after a commit. A wrong hash already stored by an earlier version is still repaired by GC only.

### EXT-006

**A share link limited to one view cannot be downloaded**

| Field | Value |
| --- | --- |
| Category | 5. Architectural Drift |
| Priority and status | P2, REMEDIATED |
| Evidence class and confidence | VERIFIED, HIGH |
| Severity | Medium |
| Exposure | Shares created with `max_views` |
| Frequency | Every limited share on its last view |
| Nature | Accidental complexity |
| Subsystems | [SYS-011](ARCHITECTURE.md#sys-011) |
| Features | [FEAT-034](FEATURES.md#feat-034) |
| Disposition | REFACTOR |
| Effort and reversibility | Small; High |

- **Description:** Listing a share increments `view_count`; the blob download then applies the same `view_count >= max_views` check. With `max_views = 1` the recipient sees the file name but the download returns `404`. Direct blob downloads do not consume a view, so a recipient who knows the hash is not limited either.
- **Paths and symbols:** `crates/baper-server/src/routes/shares.rs`: `load_and_verify_share`, `get_public_share`, `download_shared_blob`
- **Evidence:** Reproduced: `max_views=1` gave listing `200`, download `404 share link view limit reached`; `max_views=2` gave `200` and `200`.
- **Counterevidence:** The existing test asserts only that a second listing is refused, so the download case was not considered there.
- **Current contribution:** View limits are a privacy control.
- **Maintenance burden:** Low.
- **Operational consequences:** Recipients see a broken link; senders raise the limit and weaken the control.
- **Potential resource waste:** None identified.
- **Risk of leaving unchanged:** The smallest and most natural limit is unusable.
- **Risk of modification:** Low to medium: needs a definition of what a view is.
- **Risk of removal:** Dropping `max_views` would break the request contract.
- **Required verification:** Test listing plus download for limits 1 and 2, and after expiry.
- **Remediation (2027-01-02):** Opening the listing counts as a view; downloading what it listed does not. Expiry and revocation still end downloads. Test `limited_share_allows_downloading_what_its_last_view_listed` covers limits 1 and 2 and expiry. A recipient who kept a hash can download that content again until the link expires or is revoked.

### EXT-007

**Admin API cannot clear a user quota**

| Field | Value |
| --- | --- |
| Category | 5. Architectural Drift |
| Priority and status | P2, REMEDIATED |
| Evidence class and confidence | VERIFIED, HIGH |
| Severity | Low |
| Exposure | Operators using the admin API |
| Frequency | Occasional |
| Nature | Accidental complexity |
| Subsystems | [SYS-015](ARCHITECTURE.md#sys-015) |
| Features | [FEAT-047](FEATURES.md#feat-047), [FEAT-028](FEATURES.md#feat-028) |
| Disposition | REFACTOR |
| Effort and reversibility | Small; High |

- **Description:** `AdminUpdateUserRequest.quota_bytes` is an `Option<Option<i64>>` with the default deserializer. JSON `null` becomes the outer `None`, meaning unchanged, although the field comment says it clears the quota.
- **Paths and symbols:** `crates/baper-server/src/routes/admin.rs`: `AdminUpdateUserRequest`, `admin_update_user`
- **Evidence:** Reproduced: after setting 1000, sending `null` returned `204` and the stored quota stayed 1000.
- **Counterevidence:** The CLI `user quota` command is an alternative path.
- **Current contribution:** Setting a quota works.
- **Maintenance burden:** Low.
- **Operational consequences:** A success response for a request that did nothing.
- **Potential resource waste:** None.
- **Risk of leaving unchanged:** Silent operator error.
- **Risk of modification:** Low.
- **Risk of removal:** Not applicable.
- **Required verification:** Test set, clear and omit.
- **Remediation (2027-01-02):** JSON `null` now clears the quota and an absent field keeps it. Test `admin_can_set_keep_and_clear_a_user_quota`.

### EXT-008

**Point-in-time rewind leaves later files in place**

| Field | Value |
| --- | --- |
| Category | 5. Architectural Drift |
| Priority and status | P2, OPEN |
| Evidence class and confidence | VERIFIED, HIGH |
| Severity | Medium |
| Exposure | Users restoring a vault or folder to an earlier time |
| Frequency | On each rewind |
| Nature | Unknown value |
| Subsystems | [SYS-008](ARCHITECTURE.md#sys-008) |
| Features | [FEAT-030](FEATURES.md#feat-030) |
| Disposition | INVESTIGATE |
| Effort and reversibility | Medium; High |

- **Description:** `batch_restore` with `at` restores files that existed at that time but does not delete files created later. The request type and the engineering blog call this a rewind. Any error while resolving an item, including a database error, is also reported as skipped.
- **Paths and symbols:** `crates/baper-server/src/routes/history.rs`: `batch_restore`; `crates/baper-sync-proto/src/lib.rs`: `BatchRestoreRequest`; `docs/blog/2026-12-26-1818-blog-cas-storage-zero-knowledge-e2ee-and-conflict-free-merging.md`
- **Evidence:** Reproduced: a file created after `at` stayed live and the response did not mention it.
- **Counterevidence:** Not deleting newer work is the safer default. The intended semantics are not specified outside the word rewind.
- **Current contribution:** Restoring older content works and is tested.
- **Maintenance burden:** Low.
- **Operational consequences:** After a mass mistake (for example unwanted generated files) the vault is not in its earlier state.
- **Potential resource waste:** None.
- **Risk of leaving unchanged:** Users may believe the vault matches the chosen time.
- **Risk of modification:** Medium: deleting files needs an explicit opt-in and dry-run output.
- **Risk of removal:** Not applicable.
- **Required verification:** Product decision first; then a test comparing the result with the manifest at the same time.

### EXT-009

**S3 cold tier replicates but never frees local space**

| Field | Value |
| --- | --- |
| Category | 12. Stranded Engineering Investment |
| Priority and status | P2, OPEN |
| Evidence class and confidence | OBSERVED, HIGH |
| Severity | Medium |
| Exposure | Deployments that configure S3; none known |
| Frequency | Continuous when enabled |
| Nature | Recoverable engineering investment |
| Subsystems | [SYS-012](ARCHITECTURE.md#sys-012), [SYS-006](ARCHITECTURE.md#sys-006), [SYS-013](ARCHITECTURE.md#sys-013) |
| Features | [FEAT-027](FEATURES.md#feat-027) |
| Disposition | COMPLETE INTEGRATION |
| Effort and reversibility | Large; High |

- **Description:** Blobs above the threshold are copied to S3 and `s3_synced` is set, but no code evicts local files or writes `storage = 's3'`. Hydration, presigned redirects and the `s3_only_blobs` report exist for a state that the application never creates. Existing blobs are not back-filled, and replication is tried twice and then dropped.
- **Paths and symbols:** `crates/baper-server/src/s3.rs`; `crates/baper-server/src/routes/blobs.rs`: `maybe_replicate_to_s3`; `crates/baper-server/src/blobs.rs`: `resolve_blob_for_read`; `crates/baper-server/src/ops.rs`: `materialize_virtual_blobs`; `deploy/vps-nginx.compose.yml`
- **Evidence:** Repository search: no writer of `storage = 's3'` and no eviction path. The compose templates do not pass the `BAPER_S3_*` variables (EXT-016). Unit and integration tests cover signing and redirects, not a real bucket.
- **Counterevidence:** A second copy has some durability value, and hydration helps if a local file is lost. The README calls it optional replication; the blog presents it as a cost-saving tier.
- **Current contribution:** Opportunistic off-host copy and presigned downloads.
- **Maintenance burden:** One module, schema columns and branches in every read path.
- **Operational consequences:** Operators may expect disk savings that do not occur, or treat the copy as a backup although it is incomplete.
- **Potential resource waste:** Extra remote storage and transfer without local savings when enabled; not measured.
- **Risk of leaving unchanged:** A half-finished path keeps adding branches.
- **Risk of modification:** High: eviction can lose data if the remote copy is not verified first.
- **Risk of removal:** Medium: any deployment with `s3_synced` rows relying on hydration would lose it.
- **Required verification:** Decide between replica and tier; then test against an S3-compatible server with failure injection.

### EXT-010

**S3 deletions can be lost or race with re-uploads**

| Field | Value |
| --- | --- |
| Category | 11. Operational and Maintenance Liabilities |
| Priority and status | P3, INVESTIGATING |
| Evidence class and confidence | SUSPECTED, MEDIUM |
| Severity | Medium |
| Exposure | Deployments that configure S3 |
| Frequency | Each GC that removes synced blobs |
| Nature | Unknown value |
| Subsystems | [SYS-012](ARCHITECTURE.md#sys-012), [SYS-013](ARCHITECTURE.md#sys-013) |
| Features | [FEAT-027](FEATURES.md#feat-027), [FEAT-049](FEATURES.md#feat-049) |
| Disposition | INVESTIGATE |
| Effort and reversibility | Medium; Medium |

- **Description:** GC removes database rows and then spawns S3 deletions. Failures are only logged, no record remains to retry them, and the CLI process can exit before they finish. A blob uploaded again in the meantime could lose its remote copy.
- **Paths and symbols:** `crates/baper-server/src/gc.rs`: `run_gc_with_s3`; `crates/baper-server/src/s3.rs`: `delete_object`
- **Evidence:** Control flow read; not executed against object storage.
- **Counterevidence:** Local files remain authoritative, so a lost remote object does not lose data today. That changes if EXT-009 adds eviction.
- **Current contribution:** Keeps the remote copy roughly in step.
- **Maintenance burden:** Low.
- **Operational consequences:** Orphaned remote objects.
- **Potential resource waste:** Possible growth of remote storage; not measured.
- **Risk of leaving unchanged:** Low while S3 is only a replica.
- **Risk of modification:** Medium.
- **Risk of removal:** Not applicable.
- **Required verification:** Fault-injection test with a local S3-compatible server.

### EXT-011

**Scheduled GC and backup restart their timer at every boot**

| Field | Value |
| --- | --- |
| Category | 11. Operational and Maintenance Liabilities |
| Priority and status | P2, REMEDIATED |
| Evidence class and confidence | OBSERVED, HIGH |
| Severity | Medium |
| Exposure | Servers restarted more often than the interval |
| Frequency | Each restart |
| Nature | Accidental complexity |
| Subsystems | [SYS-001](ARCHITECTURE.md#sys-001), [SYS-013](ARCHITECTURE.md#sys-013), [SYS-014](ARCHITECTURE.md#sys-014) |
| Features | [FEAT-049](FEATURES.md#feat-049), [FEAT-051](FEATURES.md#feat-051) |
| Disposition | REFACTOR |
| Effort and reversibility | Small; High |

- **Description:** The scheduler skips the first tick and keeps no persisted last-run time. A server that restarts at least once per interval never runs automatic GC or backup.
- **Paths and symbols:** `crates/baper-server/src/main.rs`: `serve` schedulers
- **Evidence:** Read in code: intervals created at startup, first tick consumed, no stored timestamp.
- **Counterevidence:** `deploy/deploy.sh` takes its own backup before each swap. The `BaperBackupStale` alert needs a previous success in the same process, so it would not fire after a restart. `deploy/monitor.sh` checks the age of backup files when installed.
- **Current contribution:** Skipping the first tick avoids load at boot.
- **Maintenance burden:** Low.
- **Operational consequences:** Backups can be absent without an application alert.
- **Potential resource waste:** Unpruned data if GC never runs.
- **Risk of leaving unchanged:** Recovery points may silently not exist.
- **Risk of modification:** Low: derive the next run from the newest backup or a stored time.
- **Risk of removal:** Not applicable.
- **Required verification:** Test with a short interval and repeated restarts.
- **Remediation (2027-01-02):** `maintenance_interval` derives the first run from the newest backup file and from `<data_dir>/.last-gc`, written after each successful scheduled GC. A job that is due runs 60 seconds after the start. Tests `daily_job_runs_although_the_server_restarts_every_ten_hours` and `restarts_do_not_postpone_maintenance`. A GC started by CLI or admin API does not reset the timer. A failing job is tried again at each start, otherwise once per interval. Consequence: a server without any backup now makes one a minute after its first start. The `BaperBackupStale` alert still needs a success in the same process.

### EXT-012

**Offsite backup is not automatic and its failures are not alerted by the server**

| Field | Value |
| --- | --- |
| Category | 11. Operational and Maintenance Liabilities |
| Priority and status | P2, OPEN |
| Evidence class and confidence | OBSERVED, MEDIUM |
| Severity | High |
| Exposure | Any single-host deployment |
| Frequency | Until configured |
| Nature | Recoverable engineering investment |
| Subsystems | [SYS-014](ARCHITECTURE.md#sys-014), [SYS-017](ARCHITECTURE.md#sys-017) |
| Features | [FEAT-051](FEATURES.md#feat-051), [FEAT-060](FEATURES.md#feat-060) |
| Disposition | COMPLETE INTEGRATION |
| Effort and reversibility | Medium; High |

- **Description:** By default backups are written below the data directory on the same host. An offsite script and a post-backup hook exist but must be configured by hand. A failing hook is logged as an error without calling the alert webhook. Each operator has to set this up; `docs/blog/` has a guide for Google Drive with rclone encryption.
- **Paths and symbols:** `deploy/offsite-backup.sh`, `deploy/RUNBOOK.md`; `crates/baper-server/src/main.rs` (scheduled hook); `crates/baper-server/src/ops.rs`: `run_backup_hook`, `alert_if_configured`
- **Evidence:** Hook error branch read: log only. Runbook text read.
- **Counterevidence:** The present state of production is UNKNOWN; the runbook may be out of date. The CLI `backup --hook` path does return a distinct exit code.
- **Current contribution:** Local backups protect against mistakes and corruption.
- **Maintenance burden:** Manual operational knowledge.
- **Operational consequences:** Loss of the disk could lose both data and backups.
- **Potential resource waste:** None.
- **Risk of leaving unchanged:** Single point of total data loss.
- **Risk of modification:** Low.
- **Risk of removal:** Not applicable.
- **Required verification:** Operator confirms the live configuration; run a restore drill from the offsite copy.

### EXT-013

**File-change transaction logic is duplicated across five writers**

| Field | Value |
| --- | --- |
| Category | 3. Scattered Functionality |
| Priority and status | P2, OPEN |
| Evidence class and confidence | OBSERVED, HIGH |
| Severity | Medium |
| Exposure | Every future change to commit semantics |
| Frequency | Each protocol change |
| Nature | Accidental complexity |
| Subsystems | [SYS-007](ARCHITECTURE.md#sys-007), [SYS-008](ARCHITECTURE.md#sys-008), [SYS-011](ARCHITECTURE.md#sys-011), [SYS-013](ARCHITECTURE.md#sys-013) |
| Features | [FEAT-017](FEATURES.md#feat-017), [FEAT-029](FEATURES.md#feat-029), [FEAT-030](FEATURES.md#feat-030), [FEAT-033](FEATURES.md#feat-033), [FEAT-056](FEATURES.md#feat-056) |
| Disposition | CONSOLIDATE |
| Effort and reversibility | Large; Medium |

- **Description:** Writing `files`, `changes`, `revisions`, `latest_seq`, the state hash, quota checks and `committed` flags is repeated in normal commits, single restore, batch restore, inbox capture and excluded-path purge. The commit preflight restates the same rules for reads.
- **Paths and symbols:** `crates/baper-server/src/routes/sync.rs`: `apply_ops`, `preflight_ops_readonly`; `crates/baper-server/src/routes/history.rs`: `restore_revision`, `batch_restore`; `crates/baper-server/src/routes/tokens.rs`: `capture_inbox`; `crates/baper-server/src/ops.rs`: `purge_excluded`
- **Evidence:** Side-by-side reading. EXT-003 is one consequence: the flag update exists in several places and is incomplete in each.
- **Counterevidence:** Each path has real differences (revision checks, append behaviour, authorization). Database triggers already centralise live counters. All paths currently pass their tests.
- **Current contribution:** All five operations are needed.
- **Maintenance burden:** An invariant change must be made five or six times.
- **Operational consequences:** Divergent behaviour between restore and commit.
- **Potential resource waste:** None measured.
- **Risk of leaving unchanged:** Defects of the EXT-003 kind recur.
- **Risk of modification:** High: this is the most sensitive transaction in the system; add characterisation tests first.
- **Risk of removal:** Not applicable.
- **Required verification:** Shared invariant test run against every writer before and after.

### EXT-014

**Path-prefix matching has four implementations**

| Field | Value |
| --- | --- |
| Category | 3. Scattered Functionality |
| Priority and status | P2, OPEN |
| Evidence class and confidence | VERIFIED, HIGH |
| Severity | Medium |
| Exposure | Tokens, shares, webhooks, manifests and exports |
| Frequency | Continuous |
| Nature | Unnecessary redundancy |
| Subsystems | [SYS-003](ARCHITECTURE.md#sys-003), [SYS-007](ARCHITECTURE.md#sys-007), [SYS-011](ARCHITECTURE.md#sys-011) |
| Features | [FEAT-011](FEATURES.md#feat-011), [FEAT-014](FEATURES.md#feat-014), [FEAT-034](FEATURES.md#feat-034), [FEAT-035](FEATURES.md#feat-035), [FEAT-036](FEATURES.md#feat-036) |
| Disposition | CONSOLIDATE |
| Effort and reversibility | Medium; High |

- **Description:** Prefix rules exist as a Rust boundary-safe check, a SQL `LIKE` pattern, plain `starts_with`, and a share-specific check that is also repeated inline. Results differ: a webhook or export prefix `notes` also matches `notes2/...`; token prefixes are not passed through path normalization.
- **Paths and symbols:** `crates/baper-server/src/auth.rs`: `path_matches_prefix`, `sql_prefix_bounds`; `crates/baper-server/src/webhooks.rs`: `dispatch_vault_webhooks`; `crates/baper-server/src/routes/export.rs`: `export_vault`; `crates/baper-server/src/routes/sync.rs`: `get_manifest`; `crates/baper-server/src/routes/shares.rs`: `path_matches_share`, `get_public_share`
- **Evidence:** Repository search for prefix checks; the case difference is reproduced in EXT-002. The other differences were read, not executed.
- **Counterevidence:** A raw prefix may be intended for the client-supplied `prefix` query parameter.
- **Current contribution:** Each caller needs prefix filtering.
- **Maintenance burden:** Every new endpoint must choose a variant.
- **Operational consequences:** Filters behave differently between features.
- **Potential resource waste:** None measured.
- **Risk of leaving unchanged:** Further isolation defects.
- **Risk of modification:** Medium: webhook and export behaviour would change for some users.
- **Risk of removal:** Not applicable.
- **Required verification:** One shared case table executed against every caller.

### EXT-015

**Environment configuration is incomplete and fails silently**

| Field | Value |
| --- | --- |
| Category | 11. Operational and Maintenance Liabilities |
| Priority and status | P2, REMEDIATED |
| Evidence class and confidence | OBSERVED, HIGH |
| Severity | Medium |
| Exposure | Operators configuring by environment |
| Frequency | At each deployment |
| Nature | Accidental complexity |
| Subsystems | [SYS-004](ARCHITECTURE.md#sys-004) |
| Features | [FEAT-058](FEATURES.md#feat-058), [FEAT-028](FEATURES.md#feat-028), [FEAT-002](FEATURES.md#feat-002) |
| Disposition | REFACTOR |
| Effort and reversibility | Small to medium; High |

- **Description:** The README says environment variables override every TOML setting. There is no variable for login-guard thresholds, request rate limits, zstd level, token lifetimes, reader connections or the default vault quota. Invalid numbers are ignored without a warning. Eight variables that do exist are missing from the README table, including trusted proxies and the pending-upload limit.
- **Paths and symbols:** `crates/baper-server/src/config.rs`: `ServerConfig::load`; `README.md`; `config.example.toml`
- **Evidence:** Parsed: 52 configuration fields, 39 `BAPER_*` names read by `config.rs`. `auto_backup_hours` is 0 in code and 24 in the example file.
- **Counterevidence:** All settings are reachable through the TOML file.
- **Current contribution:** Container deployments depend on environment settings.
- **Maintenance burden:** Settings are added in three places by hand.
- **Operational consequences:** A typing error leaves the default active with no trace.
- **Potential resource waste:** None.
- **Risk of leaving unchanged:** Misconfiguration is found only in incidents.
- **Risk of modification:** Low; failing on invalid values may stop servers that start today.
- **Risk of removal:** Not applicable.
- **Required verification:** Test that every field has an override or a documented exception; test invalid values.
- **Remediation (2027-01-02):** Every field now has the variable `BAPER_<FIELD>`, generated from one list in `config.rs` that does not compile when a field is missing. An unreadable value stops every command with exit code 2 and names the variable, not the value. Blank keeps the default, except for the five comma-separated lists. Tests `invalid_environment_values_stop_startup_and_name_every_variable`, `environment_overrides_every_kind_of_setting` and `every_setting_is_in_the_readme_and_the_example_file`. Incompatible for a server whose environment holds an invalid value: it started with the default before and refuses to start now. Misspelled variable names are still ignored.

### EXT-016

**Shipped compose files do not pass many supported settings**

| Field | Value |
| --- | --- |
| Category | 2. Orphaned Functionality |
| Priority and status | P2, REMEDIATED |
| Evidence class and confidence | VERIFIED, HIGH |
| Severity | Medium |
| Exposure | Operators using the shipped templates |
| Frequency | At each deployment |
| Nature | Recoverable engineering investment |
| Subsystems | [SYS-017](ARCHITECTURE.md#sys-017), [SYS-004](ARCHITECTURE.md#sys-004) |
| Features | [FEAT-009](FEATURES.md#feat-009), [FEAT-027](FEATURES.md#feat-027), [FEAT-047](FEATURES.md#feat-047), [FEAT-054](FEATURES.md#feat-054), [FEAT-057](FEATURES.md#feat-057), [FEAT-059](FEATURES.md#feat-059) |
| Disposition | COMPLETE INTEGRATION |
| Effort and reversibility | Small; High |

- **Description:** Compose passes only listed variables. The Caddy template omits 24 supported settings, including the secret key, relying-party ID, alert webhook and admin token; the nginx template omits 18, including all S3 settings and trusted proxies. Values placed in `.env` are then ignored. CI validates two of the three compose files.
- **Paths and symbols:** `deploy/docker-compose.yml`, `deploy/vps-nginx.compose.yml`, `deploy/staging.compose.yml`, `deploy/README.md`, `.github/workflows/ci.yml`
- **Evidence:** Computed by comparing `config.rs` names with compose keys. `deploy/README.md` documents `BAPER_ALERT_WEBHOOK` and `BAPER_BACKUP_BLOBS`, which the Caddy template does not pass.
- **Counterevidence:** Operators can edit the file or mount a TOML configuration. Omissions may keep the template short on purpose.
- **Current contribution:** Templates give a working minimal server.
- **Maintenance burden:** Templates drift from the configuration.
- **Operational consequences:** Without a secret key, TOTP and webhook secrets are stored in plain text; without a relying-party ID, passkeys work only for `localhost`.
- **Potential resource waste:** Implemented features unreachable from the default deployment.
- **Risk of leaving unchanged:** Features look enabled but are not.
- **Risk of modification:** Low.
- **Risk of removal:** Not applicable.
- **Required verification:** CI check comparing both lists; compose validation for all three files.
- **Remediation (2027-01-02):** The three templates pass their whole env file to the container with `env_file`, so a new setting needs no template edit. Literal copies of defaults were removed or made overridable. Fixed on purpose: bind address, data and backup folders. Test `compose_templates_pass_every_setting`; CI validates all three files and checks that a value in the env file arrives. Needs Docker Compose 2.24. Both CI steps passed. Remaining: the live production compose file is unchanged.

### EXT-017

**Unreferenced helper functions in the server crate**

| Field | Value |
| --- | --- |
| Category | 1. Dead Code Candidates |
| Priority and status | P4, OPEN |
| Evidence class and confidence | OBSERVED, HIGH |
| Severity | Low |
| Exposure | Maintainers |
| Frequency | None at run time |
| Nature | Genuine waste |
| Subsystems | [SYS-003](ARCHITECTURE.md#sys-003), [SYS-006](ARCHITECTURE.md#sys-006), [SYS-007](ARCHITECTURE.md#sys-007), [SYS-018](ARCHITECTURE.md#sys-018) |
| Features | [FEAT-054](FEATURES.md#feat-054), [FEAT-058](FEATURES.md#feat-058) |
| Disposition | REMOVE CANDIDATE |
| Effort and reversibility | Small; High |

- **Description:** Classification: confirmed unreachable within this repository. No caller exists for `save_vault_state_hash`, `encrypt_secret_at_rest`, `decrypt_secret_at_rest`, `client_ip_from`, `ScopedAuth::require_vault_access`, `idempotency::save`, or `_assert_async_read`. `SecretKeyRing::from_single_key` is called only by the two unused secret helpers.
- **Paths and symbols:** `crates/baper-server/src/state_hash.rs`, `crates/baper-server/src/security.rs`, `crates/baper-server/src/rate_limit.rs`, `crates/baper-server/src/auth.rs`, `crates/baper-server/src/idempotency.rs`, `crates/baper-server/src/blobs.rs`
- **Evidence:** Whole-repository symbol search over source and tests with comments removed. The workspace has no plugin loading, reflection or build scripts that could call them.
- **Counterevidence:** They are `pub` items of a library crate, so another crate could use them; no such crate is known. `require_vault_access` is named in documentation comments as an option for handlers.
- **Current contribution:** None observed.
- **Maintenance burden:** Small reading cost; unused security helpers invite wrong use.
- **Operational consequences:** None.
- **Potential resource waste:** Negligible.
- **Risk of leaving unchanged:** Minor confusion.
- **Risk of modification:** Low.
- **Risk of removal:** Low: the compiler reports any remaining use inside the workspace.
- **Required verification:** Confirm with the maintainer that `baper-server` is not used as a library; remove one at a time with full tests.

### EXT-018

**Production wrappers used only by tests**

| Field | Value |
| --- | --- |
| Category | 1. Dead Code Candidates |
| Priority and status | P4, OPEN |
| Evidence class and confidence | OBSERVED, HIGH |
| Severity | Low |
| Exposure | Maintainers |
| Frequency | None at run time |
| Nature | Essential complexity |
| Subsystems | [SYS-013](ARCHITECTURE.md#sys-013), [SYS-014](ARCHITECTURE.md#sys-014), [SYS-018](ARCHITECTURE.md#sys-018) |
| Features | [FEAT-049](FEATURES.md#feat-049), [FEAT-051](FEATURES.md#feat-051), [FEAT-058](FEATURES.md#feat-058) |
| Disposition | RETAIN |
| Effort and reversibility | Small; High |

- **Description:** Classification: conditionally used. `gc::run_gc`, `gc::run_backup`, `RateLimiter::allow`, `WsHub::tracked_users` and `AppError::too_many_requests` are called only by tests.
- **Paths and symbols:** `crates/baper-server/src/gc.rs`, `crates/baper-server/src/rate_limit.rs`, `crates/baper-server/src/ws_hub.rs`, `crates/baper-server/src/error.rs`
- **Evidence:** Symbol search.
- **Counterevidence:** `run_gc` keeps many tests short and is useful as an entry point without S3.
- **Current contribution:** Test convenience.
- **Maintenance burden:** Very small.
- **Operational consequences:** None.
- **Potential resource waste:** Negligible.
- **Risk of leaving unchanged:** None.
- **Risk of modification:** Low.
- **Risk of removal:** Tests must be changed.
- **Required verification:** None required unless removal is chosen.

### EXT-019

**Legacy handoff table is still written on every update**

| Field | Value |
| --- | --- |
| Category | 6. Experimental Residue |
| Priority and status | P3, OPEN |
| Evidence class and confidence | OBSERVED, HIGH |
| Severity | Low |
| Exposure | Users of reading handoff |
| Frequency | Each handoff update |
| Nature | Historical compatibility requirement |
| Subsystems | [SYS-009](ARCHITECTURE.md#sys-009) |
| Features | [FEAT-038](FEATURES.md#feat-038) |
| Disposition | DEPRECATE |
| Effort and reversibility | Small; Medium |

- **Description:** `put_handoff` writes both `handoff_devices` and the older `handoff_state`. The older table is read only when no device row exists.
- **Paths and symbols:** `crates/baper-server/src/routes/handoff.rs`: `put_handoff`, `get_handoff`; table `handoff_state`
- **Evidence:** Code read.
- **Counterevidence:** Dual writing lets an older binary read current state after a rollback, which the deployment process supports.
- **Current contribution:** Rollback compatibility.
- **Maintenance burden:** Two sources for one fact.
- **Operational consequences:** None observed.
- **Potential resource waste:** One extra row write per update.
- **Risk of leaving unchanged:** Low.
- **Risk of modification:** Low.
- **Risk of removal:** Medium: breaks rollback to versions before migration 010 and hides rows never migrated.
- **Required verification:** Define the oldest supported rollback version first.

### EXT-020

**Small utilities are implemented more than once**

| Field | Value |
| --- | --- |
| Category | 4. Redundancy |
| Priority and status | P3, OPEN |
| Evidence class and confidence | OBSERVED, HIGH |
| Severity | Low |
| Exposure | Maintainers |
| Frequency | Each related change |
| Nature | Unnecessary redundancy |
| Subsystems | [SYS-003](ARCHITECTURE.md#sys-003), [SYS-008](ARCHITECTURE.md#sys-008), [SYS-009](ARCHITECTURE.md#sys-009), [SYS-010](ARCHITECTURE.md#sys-010), [SYS-011](ARCHITECTURE.md#sys-011), [SYS-015](ARCHITECTURE.md#sys-015), [SYS-016](ARCHITECTURE.md#sys-016) |
| Features | [FEAT-003](FEATURES.md#feat-003), [FEAT-004](FEATURES.md#feat-004), [FEAT-007](FEATURES.md#feat-007), [FEAT-012](FEATURES.md#feat-012), [FEAT-032](FEATURES.md#feat-032), [FEAT-034](FEATURES.md#feat-034), [FEAT-044](FEATURES.md#feat-044), [FEAT-047](FEATURES.md#feat-047), [FEAT-057](FEATURES.md#feat-057) |
| Disposition | CONSOLIDATE |
| Effort and reversibility | Small to medium; High |

- **Description:** Repeated code: three constant-time comparisons; the longest-common-subsequence table in the server diff and in the shared merge module; range and ETag responses for private and shared downloads; device sync-state updates in HTTP and WebSocket handlers; vault row mapping inside `vaults.rs`.
- **Paths and symbols:** `crates/baper-server/src/routes/admin.rs`, `crates/baper-server/src/metrics.rs`, `crates/baper-server/src/totp.rs`: `ct_eq`; `crates/baper-server/src/routes/history.rs`: `compute_unified_diff`; `crates/baper-sync-proto/src/merge.rs`: `lcs_anchors`; `crates/baper-server/src/routes/shares.rs`, `crates/baper-server/src/routes/blobs.rs`, `crates/baper-server/src/routes/auth.rs`, `crates/baper-server/src/routes/ws.rs`, `crates/baper-server/src/routes/vaults.rs`
- **Evidence:** Code read. The merge version checks its size guard before allocating; the diff copy does not, which is EXT-001.
- **Counterevidence:** Some duplication is a few lines and avoids cross-module coupling.
- **Current contribution:** Each copy is used.
- **Maintenance burden:** Fixes reach only one copy.
- **Operational consequences:** EXT-001 shows a practical consequence.
- **Potential resource waste:** None measured.
- **Risk of leaving unchanged:** Copies continue to diverge.
- **Risk of modification:** Low.
- **Risk of removal:** Not applicable.
- **Required verification:** Existing tests plus the EXT-001 regression test.

### EXT-021

**Overlapping blob format conversion commands**

| Field | Value |
| --- | --- |
| Category | 4. Redundancy |
| Priority and status | P4, OPEN |
| Evidence class and confidence | OBSERVED, MEDIUM |
| Severity | Low |
| Exposure | Operators planning a rollback |
| Frequency | Rare |
| Nature | Historical compatibility requirement |
| Subsystems | [SYS-013](ARCHITECTURE.md#sys-013), [SYS-006](ARCHITECTURE.md#sys-006) |
| Features | [FEAT-055](FEATURES.md#feat-055) |
| Disposition | RETAIN |
| Effort and reversibility | None; High |

- **Description:** `blobs downgrade-raw` and `blobs materialize-virtual` both rewrite stored files into the plain zstd format, for different source formats and target versions.
- **Paths and symbols:** `crates/baper-server/src/ops.rs`: `downgrade_raw_blobs`, `materialize_virtual_blobs`; `deploy/rollback.sh`
- **Evidence:** Code and rollback script read; both commands have passing integration tests.
- **Counterevidence:** They serve different rollback boundaries and `rollback.sh` refers to them.
- **Current contribution:** Recovery tooling.
- **Maintenance burden:** Two code paths.
- **Operational consequences:** None.
- **Potential resource waste:** None.
- **Risk of leaving unchanged:** Low.
- **Risk of modification:** Low.
- **Risk of removal:** High: would remove the documented rollback route.
- **Required verification:** Reconsider only with a minimum supported rollback version.

### EXT-022

**External programs are required at run time**

| Field | Value |
| --- | --- |
| Category | 7. Dependency Waste |
| Priority and status | P3, OPEN |
| Evidence class and confidence | OBSERVED, HIGH |
| Severity | Medium |
| Exposure | Webhooks, alerts, S3, mail and backup hooks |
| Frequency | Each outbound call |
| Nature | Accidental complexity |
| Subsystems | [SYS-011](ARCHITECTURE.md#sys-011), [SYS-012](ARCHITECTURE.md#sys-012), [SYS-013](ARCHITECTURE.md#sys-013), [SYS-017](ARCHITECTURE.md#sys-017) |
| Features | [FEAT-027](FEATURES.md#feat-027), [FEAT-035](FEATURES.md#feat-035), [FEAT-051](FEATURES.md#feat-051), [FEAT-006](FEATURES.md#feat-006) |
| Disposition | INVESTIGATE |
| Effort and reversibility | Medium; Medium |

- **Description:** Outbound HTTP is performed by starting `curl`; mail and backup hooks use `/bin/sh`. User-supplied webhook URLs are passed on the command line, where local users can see them, and curl URL globbing is not disabled, so a path such as `[1-1000]` might multiply requests (SUSPECTED, not executed).
- **Paths and symbols:** `crates/baper-server/src/webhooks.rs`: `deliver_once`; `crates/baper-server/src/s3.rs`; `crates/baper-server/src/ops.rs`: `send_alert`, `run_backup_hook`; `crates/baper-server/src/security.rs`: `send_mail`; `deploy/Dockerfile`
- **Evidence:** Five production `Command::new` sites that start `curl` or `/bin/sh`, plus Windows variants. The runtime image installs `curl`.
- **Counterevidence:** Avoids an HTTP client and its TLS dependencies. Arguments are not passed through a shell, redirects are disabled and the resolved address is pinned.
- **Current contribution:** Works with few crate dependencies.
- **Maintenance burden:** Behaviour depends on the installed curl version.
- **Operational consequences:** Non-container installations can lack curl.
- **Potential resource waste:** One process per delivery; not measured.
- **Risk of leaving unchanged:** Possible request amplification.
- **Risk of modification:** Low for adding `--globoff`; medium for replacing curl.
- **Risk of removal:** Not applicable.
- **Required verification:** Test a globbed webhook path against a local listener; decide on a native client separately.

### EXT-023

**`tower` is a normal dependency but only tests use it**

| Field | Value |
| --- | --- |
| Category | 7. Dependency Waste |
| Priority and status | P4, OPEN |
| Evidence class and confidence | VERIFIED, HIGH |
| Severity | Low |
| Exposure | Maintainers |
| Frequency | None at run time |
| Nature | Genuine waste |
| Subsystems | [SYS-002](ARCHITECTURE.md#sys-002) |
| Features | [FEAT-062](FEATURES.md#feat-062) |
| Disposition | REFACTOR |
| Effort and reversibility | Small; High |

- **Description:** Every direct use of the `tower` crate in `baper-server` is `tower::ServiceExt` inside test modules or the integration tests.
- **Paths and symbols:** `crates/baper-server/Cargo.toml`, `Cargo.toml`
- **Evidence:** All five source matches are inside test modules; the integration tests account for the rest.
- **Counterevidence:** `axum` and `tower-http` depend on `tower` anyway, so the binary does not become smaller.
- **Current contribution:** Tests need it.
- **Maintenance burden:** Negligible.
- **Operational consequences:** None.
- **Potential resource waste:** None measurable.
- **Risk of leaving unchanged:** None.
- **Risk of modification:** Low: move to `[dev-dependencies]`.
- **Risk of removal:** Breaks tests if removed completely.
- **Required verification:** Build the release binary and run all tests.

### EXT-024

**Feature coverage is concentrated in very large tests**

| Field | Value |
| --- | --- |
| Category | 8. Verification Debt |
| Priority and status | P2, REMEDIATED |
| Evidence class and confidence | VERIFIED, HIGH |
| Severity | Medium |
| Exposure | Maintainers of platform features |
| Frequency | Each failure |
| Nature | Accidental complexity |
| Subsystems | [SYS-003](ARCHITECTURE.md#sys-003), [SYS-006](ARCHITECTURE.md#sys-006), [SYS-008](ARCHITECTURE.md#sys-008), [SYS-011](ARCHITECTURE.md#sys-011), [SYS-015](ARCHITECTURE.md#sys-015) |
| Features | [FEAT-009](FEATURES.md#feat-009), [FEAT-010](FEATURES.md#feat-010), [FEAT-011](FEATURES.md#feat-011), [FEAT-018](FEATURES.md#feat-018), [FEAT-023](FEATURES.md#feat-023), [FEAT-027](FEATURES.md#feat-027), [FEAT-030](FEATURES.md#feat-030), [FEAT-031](FEATURES.md#feat-031), [FEAT-032](FEATURES.md#feat-032), [FEAT-033](FEATURES.md#feat-033), [FEAT-034](FEATURES.md#feat-034), [FEAT-035](FEATURES.md#feat-035), [FEAT-036](FEATURES.md#feat-036), [FEAT-038](FEATURES.md#feat-038), [FEAT-040](FEATURES.md#feat-040), [FEAT-041](FEATURES.md#feat-041), [FEAT-047](FEATURES.md#feat-047) |
| Disposition | REFACTOR |
| Effort and reversibility | Medium; High |

- **Description:** `nextgen_platform.rs` has 2,620 lines and ten tests that cover most platform features in long sequences. The first failed assertion hides everything after it, and the test name does not identify the feature.
- **Paths and symbols:** `crates/baper-server/tests/integration/nextgen_platform.rs`
- **Evidence:** Counted from the file. Six defects reproduced in this audit (EXT-001, 002, 003, 006, 007, 008) are in areas these suites touch and were not detected.
- **Counterevidence:** The tests exercise the real router and database, and all pass. Scenario tests do find interaction errors.
- **Current contribution:** Main protection for about seventeen features.
- **Maintenance burden:** Slow diagnosis; difficult to extend.
- **Operational consequences:** Defects ship with a green pipeline.
- **Potential resource waste:** Repeated debugging effort; not measured.
- **Risk of leaving unchanged:** Coverage appears stronger than it is.
- **Risk of modification:** Low: test code only.
- **Risk of removal:** High: would remove the only coverage.
- **Required verification:** Split by feature and confirm that the assertion count does not fall.
- **Remediation (2027-01-02):** The ten scenarios in `nextgen_platform.rs` are now 60 tests named after behaviours, with shared setup functions. Every original line was kept; assertions rose from 321 to 329. The compression test passed silently when nothing was compressed and now requires it. One scenario (rename, history, activity, trash, usage and handoff) and the passkey test remain long because their steps build on each other. That every API feature has a test named after it was not checked.

### EXT-025

**Operational scripts and external integrations have no behavioural tests**

| Field | Value |
| --- | --- |
| Category | 8. Verification Debt |
| Priority and status | P2, OPEN |
| Evidence class and confidence | OBSERVED, HIGH |
| Severity | Medium |
| Exposure | Operators |
| Frequency | Each deployment or incident |
| Nature | Accidental complexity |
| Subsystems | [SYS-017](ARCHITECTURE.md#sys-017), [SYS-012](ARCHITECTURE.md#sys-012), [SYS-011](ARCHITECTURE.md#sys-011) |
| Features | [FEAT-059](FEATURES.md#feat-059), [FEAT-060](FEATURES.md#feat-060), [FEAT-061](FEATURES.md#feat-061), [FEAT-027](FEATURES.md#feat-027), [FEAT-035](FEATURES.md#feat-035), [FEAT-009](FEATURES.md#feat-009) |
| Disposition | COMPLETE INTEGRATION |
| Effort and reversibility | Medium; High |

- **Description:** CI lints the shell scripts and smoke-tests the image, but does not execute deployment rollback, offsite copy, monitoring or SSH hardening. S3, webhook delivery and passkeys are tested without a real bucket, receiver or browser. Mail and backup hooks have Unix-specific branches.
- **Paths and symbols:** `deploy/deploy.sh`, `deploy/rollback.sh`, `deploy/offsite-backup.sh`, `deploy/monitor.sh`, `deploy/harden-ssh.sh`, `.github/workflows/ci.yml`
- **Evidence:** Workflow and scripts read. This audit ran tests on Windows, so Unix-only branches were not exercised here.
- **Counterevidence:** CI runs on Linux and includes backup and restore-drill commands in its container smoke test. Commit messages report fixes found on a live host.
- **Current contribution:** Scripts carry the recovery procedure.
- **Maintenance burden:** Errors are found during use.
- **Operational consequences:** A rollback may fail when it is needed.
- **Potential resource waste:** None.
- **Risk of leaving unchanged:** Recovery confidence rests on manual experience.
- **Risk of modification:** Low.
- **Risk of removal:** Not applicable.
- **Required verification:** Container-based test of deploy and failed-health rollback; local S3-compatible server; virtual authenticator.
- **Remediation (2027-01-02):** Partly done. `deploy/tests/deploy_test.sh` runs `deploy.sh` and `rollback.sh` against stubbed `docker` and `curl`: success, failed health check with automatic rollback, failed backup, failed pull, dry run and manual rollback. CI runs it. Still without behavioural tests: offsite copy, monitoring, SSH hardening, real S3, a webhook receiver and a browser authenticator.

### EXT-026

**Client-side modules have no consumer in this repository**

| Field | Value |
| --- | --- |
| Category | 12. Stranded Engineering Investment |
| Priority and status | P3, OPEN |
| Evidence class and confidence | OBSERVED, HIGH |
| Severity | Low |
| Exposure | Client applications outside the repository |
| Frequency | UNKNOWN |
| Nature | Unknown value |
| Subsystems | [SYS-016](ARCHITECTURE.md#sys-016) |
| Features | [FEAT-043](FEATURES.md#feat-043), [FEAT-044](FEATURES.md#feat-044), [FEAT-045](FEATURES.md#feat-045), [FEAT-046](FEATURES.md#feat-046) |
| Disposition | RETAIN |
| Effort and reversibility | Small; Medium |

- **Description:** Classification: externally consumed, not confirmed. Encryption, three-way merge, retry policy and `.baperignore` rules are used in this repository only by tests. `encrypt_path_v2`, `VaultKey::generate_random` and recovery-key import have no use outside their module's tests.
- **Paths and symbols:** `crates/baper-sync-proto/src/e2ee.rs`, `crates/baper-sync-proto/src/merge.rs`, `crates/baper-sync-proto/src/retry.rs`, `crates/baper-sync-proto/src/rules.rs`
- **Evidence:** Symbol search. The server uses only `apply_json_patch`, `is_always_excluded`, `SyncRulesDocument`, path, DTO and state-hash code.
- **Counterevidence:** The blog describes the crate as shared with the desktop and mobile clients, whose source was not available.
- **Current contribution:** Likely central to the client product.
- **Maintenance burden:** Breaking changes cannot be detected here.
- **Operational consequences:** A protocol change may break clients unnoticed.
- **Potential resource waste:** None established.
- **Risk of leaving unchanged:** Low.
- **Risk of modification:** High without client tests.
- **Risk of removal:** High: could make encrypted vaults unreadable.
- **Required verification:** Inspect the client repository and its pinned revision of the crate.

### EXT-027

**Operational documentation contradicts the code**

| Field | Value |
| --- | --- |
| Category | 9. Documentation Debt |
| Priority and status | P3, OPEN |
| Evidence class and confidence | CONTRADICTED, HIGH |
| Severity | Medium |
| Exposure | Operators and contributors |
| Frequency | During incidents |
| Nature | Genuine waste |
| Subsystems | [SYS-017](ARCHITECTURE.md#sys-017), [SYS-018](ARCHITECTURE.md#sys-018), [SYS-014](ARCHITECTURE.md#sys-014) |
| Features | [FEAT-051](FEATURES.md#feat-051), [FEAT-057](FEATURES.md#feat-057), [FEAT-058](FEATURES.md#feat-058), [FEAT-059](FEATURES.md#feat-059) |
| Disposition | DOCUMENT |
| Effort and reversibility | Small; High |

- **Description:** Examples: the runbook says `baper_backup_last_status` becomes 2 on failure, but code and alert rules use 0 and 1; it describes a different step order and `/healthz` where `deploy.sh` uses `/readyz`; runbook and `rollback.sh` say migrations only add tables and indexes, although several add columns and triggers; the README says the first `X-Forwarded-For` entry is used, while the code takes the rightmost untrusted hop from trusted peers.
- **Paths and symbols:** `deploy/RUNBOOK.md`, `deploy/rollback.sh`, `README.md`; `crates/baper-server/src/metrics.rs`: `record_backup_result`; `crates/baper-server/src/rate_limit.rs`: `client_ip_from_trusted`; `deploy/alerts.yml`
- **Evidence:** Text compared with code, alert rules and migration files.
- **Counterevidence:** The migration changes are additive, so the compatibility conclusion may still hold. The recommended proxy settings are safe under both readings of the forwarded header.
- **Current contribution:** The runbook is otherwise detailed and useful.
- **Maintenance burden:** Readers must check statements against code.
- **Operational consequences:** Wrong diagnosis during an incident.
- **Potential resource waste:** None measured.
- **Risk of leaving unchanged:** Trust in the documents declines.
- **Risk of modification:** Low.
- **Risk of removal:** Not applicable.
- **Required verification:** Review each corrected statement against a named symbol or script.

### EXT-028

**Advertised feature flags ignore configuration**

| Field | Value |
| --- | --- |
| Category | 5. Architectural Drift |
| Priority and status | P3, OPEN |
| Evidence class and confidence | OBSERVED, HIGH |
| Severity | Low |
| Exposure | Clients that adapt to server features |
| Frequency | Each connection |
| Nature | Accidental complexity |
| Subsystems | [SYS-002](ARCHITECTURE.md#sys-002), [SYS-016](ARCHITECTURE.md#sys-016) |
| Features | [FEAT-001](FEATURES.md#feat-001), [FEAT-009](FEATURES.md#feat-009), [FEAT-025](FEATURES.md#feat-025), [FEAT-047](FEATURES.md#feat-047) |
| Disposition | REFACTOR |
| Effort and reversibility | Small; High |

- **Description:** `/healthz` always lists `admin_api`, `passkeys` and `virtual_compose`, even when no admin token exists, the relying-party ID is still `localhost`, or virtual composition is off. Only `password_reset_email` is conditional.
- **Paths and symbols:** `crates/baper-server/src/lib.rs`: `server_features`; `crates/baper-sync-proto/src/lib.rs`: `SERVER_FEATURES`
- **Evidence:** Code read.
- **Counterevidence:** The list may be meant as protocol support, not as enabled capability; the function comment calls it static.
- **Current contribution:** Lets clients detect protocol support.
- **Maintenance burden:** Low.
- **Operational consequences:** Clients can offer actions that fail.
- **Potential resource waste:** None.
- **Risk of leaving unchanged:** Low.
- **Risk of modification:** Medium: clients may depend on the present list.
- **Risk of removal:** Not applicable.
- **Required verification:** Agree on the meaning with client maintainers.

### EXT-029

**Readiness does not test that blob storage is writable**

| Field | Value |
| --- | --- |
| Category | 11. Operational and Maintenance Liabilities |
| Priority and status | P2, REMEDIATED |
| Evidence class and confidence | OBSERVED, HIGH |
| Severity | Medium |
| Exposure | Health checks, deployment and monitoring |
| Frequency | Continuous |
| Nature | Accidental complexity |
| Subsystems | [SYS-006](ARCHITECTURE.md#sys-006), [SYS-002](ARCHITECTURE.md#sys-002), [SYS-013](ARCHITECTURE.md#sys-013) |
| Features | [FEAT-001](FEATURES.md#feat-001), [FEAT-053](FEATURES.md#feat-053), [FEAT-059](FEATURES.md#feat-059) |
| Disposition | REFACTOR |
| Effort and reversibility | Small; High |

- **Description:** `BlobStore::is_writable` checks only that two directories exist. A full or read-only volume is reported as healthy by `/healthz`, `/readyz` and `doctor`.
- **Paths and symbols:** `crates/baper-server/src/blobs.rs`: `BlobStore::is_writable`; `crates/baper-server/src/lib.rs`: `build_health`
- **Evidence:** Function body read.
- **Counterevidence:** A check that writes on every probe has a cost. `monitor.sh` checks disk usage when installed.
- **Current contribution:** Detects a missing mount.
- **Maintenance burden:** Low.
- **Operational consequences:** A deployment can pass its health gate and then fail all uploads.
- **Potential resource waste:** None.
- **Risk of leaving unchanged:** Late detection.
- **Risk of modification:** Low: rate-limited test write or free-space check.
- **Risk of removal:** Not applicable.
- **Required verification:** Test with a read-only directory on Linux.
- **Remediation (2027-01-02):** `BlobStore::is_writable` writes and removes a 4 KiB file, and reuses the result for 15 seconds. Tests `readiness_fails_when_blob_storage_cannot_be_written` and, on Unix, `read_only_blob_folder_is_not_writable`. Consequence: with a full disk `/readyz` returns 503, although reads still work, and a deployment is rolled back. The Unix test passed in CI on Linux. Remaining: a volume with less than an upload's size but more than 4 KiB free still passes.

### EXT-030

**Maintenance lock gives up after thirty seconds**

| Field | Value |
| --- | --- |
| Category | 11. Operational and Maintenance Liabilities |
| Priority and status | P2, INVESTIGATING |
| Evidence class and confidence | OBSERVED, HIGH |
| Severity | Medium |
| Exposure | Servers where the CLI runs backup or GC beside the service |
| Frequency | When operations overlap |
| Nature | Accidental complexity |
| Subsystems | [SYS-014](ARCHITECTURE.md#sys-014), [SYS-013](ARCHITECTURE.md#sys-013) |
| Features | [FEAT-049](FEATURES.md#feat-049), [FEAT-051](FEATURES.md#feat-051) |
| Disposition | INVESTIGATE |
| Effort and reversibility | Small; High |

- **Description:** `maintenance_lock_dir` is meant to keep GC and backup apart across processes. After 30 seconds of waiting it logs a warning and continues without the lock. A lock older than six hours is treated as stale; the stored process ID is not used.
- **Paths and symbols:** `crates/baper-server/src/backup.rs`: `maintenance_lock_dir`, `MaintenanceGuard`
- **Evidence:** Function body read; no overlapping run was executed.
- **Counterevidence:** GC rechecks references under the writer lock and uses a grace period, which may make overlap harmless. Backup retention also has a 24-hour grace period.
- **Current contribution:** Prevents most overlap.
- **Maintenance burden:** Low.
- **Operational consequences:** A backup longer than 30 seconds can overlap GC and might miss a blob deleted during the copy.
- **Potential resource waste:** None.
- **Risk of leaving unchanged:** Rare incomplete backup.
- **Risk of modification:** Low: fail or keep waiting for CLI use.
- **Risk of removal:** Would increase overlap.
- **Required verification:** Concurrency test with a slowed backup, followed by a restore drill.

### EXT-031

**Some reads load whole tables and some hold the writer**

| Field | Value |
| --- | --- |
| Category | 10. Resource Waste |
| Priority and status | P3, OPEN |
| Evidence class and confidence | INFERRED, MEDIUM |
| Severity | Medium |
| Exposure | Large vaults |
| Frequency | Depends on use |
| Nature | Accidental complexity |
| Subsystems | [SYS-005](ARCHITECTURE.md#sys-005), [SYS-007](ARCHITECTURE.md#sys-007), [SYS-008](ARCHITECTURE.md#sys-008), [SYS-011](ARCHITECTURE.md#sys-011), [SYS-013](ARCHITECTURE.md#sys-013) |
| Features | [FEAT-014](FEATURES.md#feat-014), [FEAT-015](FEATURES.md#feat-015), [FEAT-031](FEATURES.md#feat-031), [FEAT-034](FEATURES.md#feat-034), [FEAT-049](FEATURES.md#feat-049) |
| Disposition | MEASURE |
| Effort and reversibility | Medium; Medium |

- **Description:** `manifest_at`, trash and public share listings load all candidate rows and filter in Rust. Public share listing runs on the single writer connection, so anonymous requests compete with commits. GC recomputes the state hash of every vault while holding the writer.
- **Paths and symbols:** `crates/baper-server/src/routes/sync.rs`: `manifest_at`; `crates/baper-server/src/routes/history.rs`: `list_trash`; `crates/baper-server/src/routes/shares.rs`: `get_public_share`; `crates/baper-server/src/gc.rs`: `run_gc_with_s3`
- **Evidence:** Code read. No load or size measurement was made.
- **Counterevidence:** Vaults of personal notes may be small enough. Request timeouts, rate limits and concurrency limits bound the effect.
- **Current contribution:** Simple, correct code.
- **Maintenance burden:** Low.
- **Operational consequences:** Possible latency spikes.
- **Potential resource waste:** Not measured.
- **Risk of leaving unchanged:** Unknown at scale.
- **Risk of modification:** Medium.
- **Risk of removal:** Not applicable.
- **Required verification:** Benchmark with 1,000, 10,000 and 100,000 files and watch `baper_db_writer_wait_seconds`.

### EXT-032

**Login guard rewrites its tables periodically**

| Field | Value |
| --- | --- |
| Category | 10. Resource Waste |
| Priority and status | P4, OPEN |
| Evidence class and confidence | OBSERVED, MEDIUM |
| Severity | Low |
| Exposure | All servers |
| Frequency | About every two minutes |
| Nature | Unknown value |
| Subsystems | [SYS-018](ARCHITECTURE.md#sys-018), [SYS-001](ARCHITECTURE.md#sys-001) |
| Features | [FEAT-058](FEATURES.md#feat-058) |
| Disposition | MEASURE |
| Effort and reversibility | Small; High |

- **Description:** Persisting lockout state deletes and reinserts all rows through the writer connection on a timer.
- **Paths and symbols:** `crates/baper-server/src/rate_limit.rs`: `LoginGuard::persist_to_db`; `crates/baper-server/src/main.rs`
- **Evidence:** Code read.
- **Counterevidence:** The tables are normally tiny, and persistence makes lockouts survive restarts.
- **Current contribution:** Lockouts survive restarts.
- **Maintenance burden:** Low.
- **Operational consequences:** None observed.
- **Potential resource waste:** Small periodic write; not measured.
- **Risk of leaving unchanged:** Low.
- **Risk of modification:** Low.
- **Risk of removal:** Would lose lockouts at restart.
- **Required verification:** Measure rows and writer wait on a real server before changing anything.

### EXT-033

**Design assumes one process and loses queued outbound work**

| Field | Value |
| --- | --- |
| Category | 11. Operational and Maintenance Liabilities |
| Priority and status | P3, OPEN |
| Evidence class and confidence | OBSERVED, HIGH |
| Severity | Medium |
| Exposure | Any attempt to run two instances; webhook users |
| Frequency | Each restart |
| Nature | Essential complexity |
| Subsystems | [SYS-005](ARCHITECTURE.md#sys-005), [SYS-010](ARCHITECTURE.md#sys-010), [SYS-011](ARCHITECTURE.md#sys-011), [SYS-018](ARCHITECTURE.md#sys-018) |
| Features | [FEAT-035](FEATURES.md#feat-035), [FEAT-037](FEATURES.md#feat-037), [FEAT-058](FEATURES.md#feat-058) |
| Disposition | DOCUMENT |
| Effort and reversibility | Small to document; large to change; Medium |

- **Description:** Push notifications, rate limits, login guard and the writer lock live in one process. A second instance on the same data would miss notifications and split limits. Vault webhooks are retried in memory only, so a restart or a receiver outage longer than a few seconds loses events.
- **Paths and symbols:** `crates/baper-server/src/ws_hub.rs`, `crates/baper-server/src/rate_limit.rs`, `crates/baper-server/src/db.rs`, `crates/baper-server/src/webhooks.rs`
- **Evidence:** Code read.
- **Counterevidence:** A single binary is the stated product design. Clients can always catch up through the change feed.
- **Current contribution:** Keeps operation simple.
- **Maintenance burden:** Low.
- **Operational consequences:** No high availability; brief outage at each deployment.
- **Potential resource waste:** None.
- **Risk of leaving unchanged:** Acceptable if stated clearly.
- **Risk of modification:** High.
- **Risk of removal:** Not applicable.
- **Required verification:** Record the decision; state at-most-once delivery in the webhook documentation.

### EXT-034

**Responses reveal whether an account exists**

| Field | Value |
| --- | --- |
| Category | 11. Operational and Maintenance Liabilities |
| Priority and status | P2, OPEN |
| Evidence class and confidence | OBSERVED, MEDIUM |
| Severity | Medium |
| Exposure | Internet-facing servers |
| Frequency | On demand |
| Nature | Accidental complexity |
| Subsystems | [SYS-003](ARCHITECTURE.md#sys-003) |
| Features | [FEAT-002](FEATURES.md#feat-002), [FEAT-009](FEATURES.md#feat-009) |
| Disposition | REFACTOR |
| Effort and reversibility | Small; High |

- **Description:** Login skips the password hash for unknown emails, which creates a timing difference, and reports a suspended account before checking the password. Passkey login start returns credential IDs for real accounts. Password-reset requests, by contrast, are designed not to reveal this.
- **Paths and symbols:** `crates/baper-server/src/routes/auth.rs`: `login`; `crates/baper-server/src/routes/webauthn.rs`: `login_start`; `crates/baper-server/src/routes/account.rs`: `password_reset_request`
- **Evidence:** Code read; timing was not measured.
- **Counterevidence:** Rate limits and lockouts slow enumeration, and registration is by invitation only.
- **Current contribution:** Clearer messages for suspended users.
- **Maintenance burden:** Low.
- **Operational consequences:** Helps targeted attacks.
- **Potential resource waste:** None.
- **Risk of leaving unchanged:** Low to medium.
- **Risk of modification:** Low: dummy hash, uniform responses.
- **Risk of removal:** Not applicable.
- **Required verification:** Timing comparison and response-equality tests.
- **Remediation (2027-01-02):** Partly done. Login spends a password hash on unknown emails and reports a suspension only after the correct password. Test `failed_login_does_not_reveal_account_state` compares responses and timing. Still open: passkey login start returns credential IDs only for accounts that have passkeys. Hiding that means returning invented IDs, which may affect clients that treat an empty list specially.

### EXT-035

**Development markers and a merged branch remain**

| Field | Value |
| --- | --- |
| Category | 6. Experimental Residue |
| Priority and status | P4, OPEN |
| Evidence class and confidence | OBSERVED, HIGH |
| Severity | Low |
| Exposure | Maintainers |
| Frequency | None |
| Nature | Genuine waste |
| Subsystems | [SYS-004](ARCHITECTURE.md#sys-004), [SYS-017](ARCHITECTURE.md#sys-017) |
| Features | [FEAT-062](FEATURES.md#feat-062) |
| Disposition | REMOVE CANDIDATE |
| Effort and reversibility | Small; High |

- **Description:** `config.rs` contains `(n2-sec)` work-package markers, and the local branch `feat/error-management` is fully merged into `main`.
- **Paths and symbols:** `crates/baper-server/src/config.rs`
- **Evidence:** Search and branch comparison.
- **Counterevidence:** Neither affects behaviour; the branch name is historical evidence, and the merge commit keeps the history.
- **Current contribution:** None.
- **Maintenance burden:** Negligible.
- **Operational consequences:** None.
- **Potential resource waste:** None.
- **Risk of leaving unchanged:** None.
- **Risk of modification:** None.
- **Risk of removal:** Low.
- **Required verification:** Confirm with the maintainer before deleting the branch.

### EXT-036

**Repository templates contain operator-specific values**

| Field | Value |
| --- | --- |
| Category | 11. Operational and Maintenance Liabilities |
| Priority and status | P3, OPEN |
| Evidence class and confidence | OBSERVED, HIGH |
| Severity | Low |
| Exposure | Other operators; the owner's privacy |
| Frequency | Each reuse |
| Nature | Accidental complexity |
| Subsystems | [SYS-017](ARCHITECTURE.md#sys-017) |
| Features | [FEAT-059](FEATURES.md#feat-059), [FEAT-060](FEATURES.md#feat-060) |
| Disposition | ISOLATE |
| Effort and reversibility | Small; High |

- **Description:** The production compose file fixes a public host name, a mail relay and another stack's network, and a blog article names the live server. A new operator must find and replace these values. The actual names are intentionally not repeated here.
- **Paths and symbols:** `deploy/vps-nginx.compose.yml`, `docs/blog/2026-12-26-1819-blog-realtime-websockets-security-and-running-on-a-512mb-vps.md`
- **Evidence:** Files read. No credential was found in them.
- **Counterevidence:** The file states that it mirrors a live host, which keeps it accurate for its owner.
- **Current contribution:** Exact record of one deployment.
- **Maintenance burden:** Manual editing.
- **Operational consequences:** Links the code base to a live target.
- **Potential resource waste:** None.
- **Risk of leaving unchanged:** Low.
- **Risk of modification:** Low: move values into the untracked environment file.
- **Risk of removal:** Not applicable.
- **Required verification:** Render the compose file with an example environment.
- **Remediation (2027-01-02):** The production template takes its host name, mail settings and mail network from the untracked environment file; the blog and its pictures use an example address. Remaining: Git history still holds the old names, and the live production compose file is unchanged.

### EXT-037

**Batch restore hides internal errors**

| Field | Value |
| --- | --- |
| Category | 11. Operational and Maintenance Liabilities |
| Priority and status | P3, REMEDIATED |
| Evidence class and confidence | OBSERVED, HIGH |
| Severity | Medium |
| Exposure | Users of batch restore |
| Frequency | On failure only |
| Nature | Accidental complexity |
| Subsystems | [SYS-008](ARCHITECTURE.md#sys-008), [SYS-009](ARCHITECTURE.md#sys-009) |
| Features | [FEAT-030](FEATURES.md#feat-030), [FEAT-013](FEATURES.md#feat-013) |
| Disposition | REFACTOR |
| Effort and reversibility | Small; High |

- **Description:** Every failure while resolving an item becomes an entry in `skipped`, including database errors, and the request still succeeds. Separately, `remove_member` reports errors with the context text of `update_member`.
- **Paths and symbols:** `crates/baper-server/src/routes/history.rs`: `batch_restore`; `crates/baper-server/src/routes/members.rs`: `remove_member`
- **Evidence:** Code read.
- **Counterevidence:** The skipped list does tell the caller which paths were not restored.
- **Current contribution:** A missing revision does not stop the whole restore.
- **Maintenance burden:** Low.
- **Operational consequences:** A partial restore can look intended; misleading log text.
- **Potential resource waste:** None.
- **Risk of leaving unchanged:** Harder diagnosis.
- **Risk of modification:** Low.
- **Risk of removal:** Not applicable.
- **Required verification:** Test that an internal error fails the request and a missing revision does not.
- **Remediation (2027-01-02):** Batch restore skips items only for client errors, such as a missing revision; internal errors fail the whole request and nothing is restored. Test `batch_restore_skips_missing_revisions_but_fails_on_internal_errors`. The `remove_member` error context is corrected.

### EXT-038

**Hand-written archive encoder**

| Field | Value |
| --- | --- |
| Category | 11. Operational and Maintenance Liabilities |
| Priority and status | P4, OPEN |
| Evidence class and confidence | OBSERVED, HIGH |
| Severity | Low |
| Exposure | Maintainers |
| Frequency | Rare |
| Nature | Essential complexity |
| Subsystems | [SYS-011](ARCHITECTURE.md#sys-011) |
| Features | [FEAT-036](FEATURES.md#feat-036) |
| Disposition | RETAIN |
| Effort and reversibility | Medium; Medium |

- **Description:** ZIP, ZIP64, tar and PAX output and a bitwise CRC-32 are implemented locally. One missing blob aborts the export.
- **Paths and symbols:** `crates/baper-server/src/routes/export.rs`
- **Evidence:** Code read; integration tests cover both formats.
- **Counterevidence:** Streaming with constant memory is not offered by every library, and failing is safer than an incomplete archive.
- **Current contribution:** Portable exports.
- **Maintenance burden:** Format knowledge stays in-house.
- **Operational consequences:** CRC speed might limit large exports; not measured.
- **Potential resource waste:** Not measured.
- **Risk of leaving unchanged:** Low.
- **Risk of modification:** Medium.
- **Risk of removal:** High: removes data portability.
- **Required verification:** Open archives over 4 GiB with independent tools; profile the CRC.

### EXT-039

**A poisoned database lock needs a manual restart**

| Field | Value |
| --- | --- |
| Category | 11. Operational and Maintenance Liabilities |
| Priority and status | P3, OPEN |
| Evidence class and confidence | VERIFIED, MEDIUM |
| Severity | High |
| Exposure | All users after a panic inside a transaction |
| Frequency | Rare |
| Nature | Accidental complexity |
| Subsystems | [SYS-005](ARCHITECTURE.md#sys-005), [SYS-017](ARCHITECTURE.md#sys-017) |
| Features | [FEAT-001](FEATURES.md#feat-001), [FEAT-059](FEATURES.md#feat-059) |
| Disposition | INVESTIGATE |
| Effort and reversibility | Small; High |

- **Description:** A panic while holding the writer leaves the mutex poisoned. Writes then fail until restart. `/readyz` reports it, but Docker's restart policy does not act on an unhealthy container.
- **Paths and symbols:** `crates/baper-server/src/db.rs`: `Db::is_poisoned`; `deploy/alerts.yml`; `deploy/vps-nginx.compose.yml`
- **Evidence:** The test `poisoned_db_lock_marks_healthz_degraded_and_readyz_503` passed in this audit. Restart behaviour: read in the compose file.
- **Counterevidence:** Refusing writes after an unknown failure is safe. An alert rule exists, and the monitoring script checks readiness when installed.
- **Current contribution:** Protects integrity.
- **Maintenance burden:** Low.
- **Operational consequences:** Service stays down for writes until someone reacts.
- **Potential resource waste:** None.
- **Risk of leaving unchanged:** Longer outage.
- **Risk of modification:** Low: exit the process so that the restart policy applies.
- **Risk of removal:** Not applicable.
- **Required verification:** Test that a poisoned writer leads to a clean exit and restart.

### EXT-040

**Backup copy trusts file size and may stop on a dead recipe**

| Field | Value |
| --- | --- |
| Category | 11. Operational and Maintenance Liabilities |
| Priority and status | P3, INVESTIGATING |
| Evidence class and confidence | SUSPECTED, LOW |
| Severity | Medium |
| Exposure | Scheduled backups |
| Frequency | Rare |
| Nature | Unknown value |
| Subsystems | [SYS-014](ARCHITECTURE.md#sys-014), [SYS-006](ARCHITECTURE.md#sys-006) |
| Features | [FEAT-051](FEATURES.md#feat-051), [FEAT-052](FEATURES.md#feat-052) |
| Disposition | INVESTIGATE |
| Effort and reversibility | Medium; High |

- **Description:** Incremental copying skips a blob whose size matches the existing backup file without comparing content. A recipe that is no longer live but refers to a missing chunk might make every backup fail.
- **Paths and symbols:** `crates/baper-server/src/backup.rs`: `run_backup`, `restore_drill`
- **Evidence:** Code read; neither case was executed.
- **Counterevidence:** The weekly restore drill verifies hashes when installed. GC removes dead recipes.
- **Current contribution:** Fast incremental backups.
- **Maintenance burden:** Low.
- **Operational consequences:** A damaged copy is found only by the drill.
- **Potential resource waste:** None.
- **Risk of leaving unchanged:** Low if drills run.
- **Risk of modification:** Low.
- **Risk of removal:** Not applicable.
- **Required verification:** Corrupt a backup file without changing its size and run backup, then the drill; test a dead recipe with a missing chunk.

### EXT-041

**Secrets can be stored or passed in the clear**

| Field | Value |
| --- | --- |
| Category | 11. Operational and Maintenance Liabilities |
| Priority and status | P2, OPEN |
| Evidence class and confidence | OBSERVED, HIGH |
| Severity | Medium |
| Exposure | Servers without a secret key; administrators using the CLI |
| Frequency | Each such operation |
| Nature | Accidental complexity |
| Subsystems | [SYS-003](ARCHITECTURE.md#sys-003), [SYS-001](ARCHITECTURE.md#sys-001) |
| Features | [FEAT-007](FEATURES.md#feat-007), [FEAT-035](FEATURES.md#feat-035), [FEAT-048](FEATURES.md#feat-048), [FEAT-054](FEATURES.md#feat-054) |
| Disposition | REFACTOR |
| Effort and reversibility | Small; Medium |

- **Description:** Without `BAPER_SECRET_KEY`, TOTP and webhook secrets are stored unencrypted. CLI user commands accept `--password` as an argument, visible in the process list and shell history.
- **Paths and symbols:** `crates/baper-server/src/security.rs`: `SecretKeyRing::encrypt`; `crates/baper-server/src/main.rs`
- **Evidence:** Code read. The Caddy template does not pass the key (EXT-016).
- **Counterevidence:** The README documents the key, and `rekey-secrets` encrypts existing values later.
- **Current contribution:** Zero-configuration start.
- **Maintenance burden:** Low.
- **Operational consequences:** A copied database or backup exposes second factors.
- **Potential resource waste:** None.
- **Risk of leaving unchanged:** Weaker protection of backups.
- **Risk of modification:** Low: warn at startup, read passwords from standard input.
- **Risk of removal:** Not applicable.
- **Required verification:** Test the startup warning; rekey drill on a copy.
- **Remediation (2027-01-02):** Startup warns when no secret key is set. `user add` and `user passwd` read the password from standard input when `--password` is absent; the option stays for compatibility. Tests `startup_warns_when_secrets_are_stored_unencrypted` and `cli_reads_passwords_from_stdin`. Still open: secrets are stored unencrypted without a key (warning only), typed input is visible on a terminal, and no rekey drill was run on a copy of production.

### EXT-042

**Structured merge is order-dependent for equal timestamps**

| Field | Value |
| --- | --- |
| Category | 5. Architectural Drift |
| Priority and status | P3, INVESTIGATING |
| Evidence class and confidence | INFERRED, MEDIUM |
| Severity | Low |
| Exposure | Two clients merging the same conflict independently |
| Frequency | Rare |
| Nature | Unknown value |
| Subsystems | [SYS-016](ARCHITECTURE.md#sys-016) |
| Features | [FEAT-044](FEATURES.md#feat-044) |
| Disposition | INVESTIGATE |
| Effort and reversibility | Small; High |

- **Description:** When two live versions have the same timestamp, `pick_lww` selects the second argument. Two devices that merge with swapped local and remote sides can therefore choose different values.
- **Paths and symbols:** `crates/baper-sync-proto/src/merge.rs`: `pick_lww`, `merge_bookmarks`
- **Evidence:** Derived from the code; not executed.
- **Counterevidence:** Commits are serialised by the server, so one device's merge becomes the next base. Equal timestamps with different content should be rare, and deletions win ties.
- **Current contribution:** Simple last-writer-wins rule.
- **Maintenance burden:** Low.
- **Operational consequences:** Possible repeated conflict.
- **Potential resource waste:** None.
- **Risk of leaving unchanged:** Low.
- **Risk of modification:** Medium: clients must adopt it together.
- **Risk of removal:** Not applicable.
- **Required verification:** Property test that merging is commutative.

### EXT-043

**Eleven core modules form one dependency cycle**

| Field | Value |
| --- | --- |
| Category | 5. Architectural Drift |
| Priority and status | P3, OPEN |
| Evidence class and confidence | VERIFIED, HIGH |
| Severity | Low |
| Exposure | Maintainers |
| Frequency | Each structural change |
| Nature | Accidental complexity |
| Subsystems | [SYS-002](ARCHITECTURE.md#sys-002), [SYS-003](ARCHITECTURE.md#sys-003), [SYS-004](ARCHITECTURE.md#sys-004), [SYS-005](ARCHITECTURE.md#sys-005), [SYS-006](ARCHITECTURE.md#sys-006), [SYS-012](ARCHITECTURE.md#sys-012), [SYS-013](ARCHITECTURE.md#sys-013), [SYS-014](ARCHITECTURE.md#sys-014), [SYS-015](ARCHITECTURE.md#sys-015), [SYS-018](ARCHITECTURE.md#sys-018) |
| Features | [FEAT-063](FEATURES.md#feat-063) |
| Disposition | REFACTOR |
| Effort and reversibility | Large; Medium |

- **Description:** `auth`, `blobs`, `db`, `error`, `http_errors`, `metrics`, `rate_limit`, `s3`, `scrub`, `security` and `state` depend on one another in a cycle; `backup` and `ops` form a second one. `gc` imports a constant from a route module, and several routes import domain helpers from other routes.
- **Paths and symbols:** `crates/baper-server/src/error.rs`, `crates/baper-server/src/metrics.rs`, `crates/baper-server/src/state.rs`, `crates/baper-server/src/gc.rs`; `crates/baper-server/src/routes/sync.rs`, `crates/baper-server/src/routes/blobs.rs`
- **Evidence:** Computed from `crate::` references with test modules removed.
- **Counterevidence:** Rust allows cycles inside a crate, and global counters in `metrics` explain part of it. There is no run-time effect.
- **Current contribution:** Direct calls keep the code short.
- **Maintenance burden:** Modules cannot be extracted or tested alone; domain rules live in HTTP handlers.
- **Operational consequences:** None.
- **Potential resource waste:** None measured.
- **Risk of leaving unchanged:** Coupling grows.
- **Risk of modification:** Medium: broad mechanical changes.
- **Risk of removal:** Not applicable.
- **Required verification:** Repeat the dependency computation after each step.

### EXT-044

**Acknowledged commits may be lost in a power failure**

| Field | Value |
| --- | --- |
| Category | 11. Operational and Maintenance Liabilities |
| Priority and status | P3, INVESTIGATING |
| Evidence class and confidence | INFERRED, LOW |
| Severity | Medium |
| Exposure | Hosts that lose power or crash at operating-system level |
| Frequency | Rare |
| Nature | Unknown value |
| Subsystems | [SYS-005](ARCHITECTURE.md#sys-005), [SYS-007](ARCHITECTURE.md#sys-007) |
| Features | [FEAT-017](FEATURES.md#feat-017), [FEAT-016](FEATURES.md#feat-016) |
| Disposition | INVESTIGATE |
| Effort and reversibility | Small; High |

- **Description:** The database uses WAL with `synchronous = NORMAL`. SQLite documents that this keeps the database consistent but can drop the latest transactions after power loss. A client could then hold a sequence number higher than the server's.
- **Paths and symbols:** `crates/baper-server/src/db.rs`: `Db::open_with_readers`
- **Evidence:** The pragma was read. No power-loss test was performed, and the client response to a lower sequence number is UNKNOWN.
- **Counterevidence:** A process crash alone does not lose commits. Blob files are flushed before they are published, and clients keep local copies.
- **Current contribution:** Faster commits on small disks.
- **Maintenance burden:** Low.
- **Operational consequences:** A short window of lost metadata after power failure.
- **Potential resource waste:** None.
- **Risk of leaving unchanged:** Rare divergence.
- **Risk of modification:** Low: `FULL` adds disk flushes per commit.
- **Risk of removal:** Not applicable.
- **Required verification:** Measure commit latency with `FULL`; define and test behaviour when the server sequence goes backwards.

## Value engineering analysis

The defects EXT-001 to EXT-007 need no value debate: the function is wanted and its behaviour is wrong. The questions matter more for the findings below.

### Questions 1 to 5

| Finding | 1. Function | 2. Who benefits | 3. If removed | 4. If unchanged | 5. Future cost |
| --- | --- | --- | --- | --- | --- |
| [EXT-008](#ext-008) Rewind | Return content to an earlier time | Users after a mistake | Only single restores remain | Result may be mistaken for an exact rewind | Support questions |
| [EXT-009](#ext-009) S3 tier | Second copy of large blobs | No confirmed user | Local storage is unaffected | Branches remain without savings | Every read path must consider it |
| [EXT-013](#ext-013) Commit writers | Five different user operations | All users | Not an option | Rules keep drifting apart | Five edits per invariant |
| [EXT-016](#ext-016) Templates | Quick deployment | New operators | Operators write their own | Implemented features stay unreachable | Repeated drift |
| [EXT-019](#ext-019) Legacy handoff table | Rollback to older binaries | Operators rolling back | Older binaries show stale handoff | One extra write | Two sources for one fact |
| [EXT-024](#ext-024) Large tests | Regression protection | Maintainers | Most platform coverage is lost | Faults stay hard to locate | Rises with each feature |
| [EXT-026](#ext-026) Client modules | Encryption and merging for clients | Probably client users | Clients could fail to build or to read data | No cost beyond coordination | Compatibility care |

### Questions 6 to 10

| Finding | 6. Already provided elsewhere | 7. Simpler way | 8. Would integration recover value | 9. Evidence needed | 10. Reversibility | Judgement |
| --- | --- | --- | --- | --- | --- | --- |
| [EXT-008](#ext-008) | No | Return a list of later files | Yes, completes the promise | Intended semantics | High | Unknown value until decided |
| [EXT-009](#ext-009) | Offsite backup gives a more complete copy | Keep only the backup copy | Only if local disk is a real constraint | Disk growth and a user who needs it | Medium; eviction is hard to undo | Recoverable investment, not justified by past effort |
| [EXT-013](#ext-013) | Partly, in `apply_ops` | One shared write function | Not applicable | Tests that describe current behaviour | Medium | Accidental complexity |
| [EXT-016](#ext-016) | No | Generate or check the variable list | Yes, low cost | Operator review | High | Recoverable investment |
| [EXT-019](#ext-019) | Yes, `handoff_devices` | Stop writing after a cut-off version | No | Oldest supported rollback version | Medium | Compatibility requirement with an end date |
| [EXT-024](#ext-024) | No | One test per feature | Not applicable | None | High | Essential tests, accidental structure |
| [EXT-026](#ext-026) | No | Not assessed | Not applicable | Client source | Low once data depends on it | Unknown value; retain |

## Reconciliation roadmap

These phases are recommendations. Phase 1 was authorized and implemented on 2027-01-02; Phase 2 was implemented on the same day, with parts of EXT-025 and EXT-034 open. From Phase 3, EXT-011, EXT-015, EXT-016, EXT-029 and EXT-041 were worked on the same day; EXT-041 is partly open. The rest has not been started.

### Phase 1: critical integrity corrections

- **Objective:** remove the crash, the token isolation gap, the upload blockage and the recovery gap.
- **Findings:** [EXT-001](#ext-001), [EXT-002](#ext-002), [EXT-003](#ext-003), [EXT-004](#ext-004).
- **Dependencies:** a product decision for EXT-004 on signing out other sessions. Decided: sign out all other devices.
- **Status:** tests were added first and failed, then passed; formatter, linter and all 183 tests pass on Windows. The Linux run is outstanding, and EXT-004 has open parts.
- **Expected value:** closes the only P0 and all P1 findings with localized changes.
- **Risks:** the change to committed flags touches the main transaction.
- **Acceptance criteria:** each recipe below becomes a test that fails before the change and passes after it.
- **Verification:** full test suite, linter, and a Linux run of the diff test.
- **Rollback:** use separate commits. No schema or data change was needed.

### Phase 2: verification and smaller correctness defects

- **Objective:** make tests locate faults and correct the remaining reproduced defects.
- **Findings:** [EXT-005](#ext-005), [EXT-006](#ext-006), [EXT-007](#ext-007), [EXT-024](#ext-024), [EXT-025](#ext-025), [EXT-034](#ext-034), [EXT-037](#ext-037).
- **Dependencies:** Phase 1 tests as a pattern.
- **Expected value:** safer changes in later phases.
- **Risks:** splitting tests can lose assertions.
- **Acceptance criteria:** every feature in [FEATURES.md](FEATURES.md) with an API has a test named after it.
- **Verification:** compare assertion counts before and after.
- **Rollback:** test-only changes can be reverted freely.

### Phase 3: operational safety and documentation

- **Objective:** make the deployed configuration match what is implemented and documented.
- **Findings:** [EXT-011](#ext-011), [EXT-012](#ext-012), [EXT-015](#ext-015), [EXT-016](#ext-016), [EXT-027](#ext-027), [EXT-028](#ext-028), [EXT-029](#ext-029), [EXT-030](#ext-030), [EXT-033](#ext-033), [EXT-036](#ext-036), [EXT-039](#ext-039), [EXT-041](#ext-041).
- **Dependencies:** the operator confirms the live configuration.
- **Expected value:** dependable recovery points and fewer surprises.
- **Risks:** stricter configuration checks can stop a server that starts today.
- **Acceptance criteria:** an automated check compares settings, templates and the README; an offsite restore drill succeeds.
- **Verification:** staging deployment with a forced health failure.
- **Rollback:** keep the previous environment and compose files.

### Phase 4: decide on unfinished capabilities

- **Objective:** complete or narrow features whose promise exceeds their behaviour.
- **Findings:** [EXT-008](#ext-008), [EXT-009](#ext-009), [EXT-010](#ext-010), [EXT-026](#ext-026), [EXT-042](#ext-042), [EXT-044](#ext-044).
- **Dependencies:** client source and product decisions.
- **Expected value:** clear scope; possible recovery of the S3 work.
- **Risks:** local eviction can lose data.
- **Acceptance criteria:** a written decision for each finding.
- **Verification:** failure-injection tests before any eviction is enabled.
- **Rollback:** keep local copies until remote copies are verified.

### Phase 5: consolidation and boundaries

- **Objective:** give each rule one implementation.
- **Findings:** [EXT-013](#ext-013), [EXT-014](#ext-014), [EXT-020](#ext-020), [EXT-022](#ext-022), [EXT-043](#ext-043).
- **Dependencies:** Phase 2 tests.
- **Expected value:** prevents defects like EXT-002 and EXT-003.
- **Risks:** highest regression risk in the plan.
- **Acceptance criteria:** one writer function for file changes and one prefix function, with no behaviour change except those recorded.
- **Verification:** the same invariant tests run against every writer.
- **Rollback:** small steps, each releasable.

### Phase 6: measurement and low-risk cleanup

- **Objective:** measure before optimizing; remove confirmed residue.
- **Findings:** [EXT-017](#ext-017), [EXT-018](#ext-018), [EXT-019](#ext-019), [EXT-021](#ext-021), [EXT-023](#ext-023), [EXT-031](#ext-031), [EXT-032](#ext-032), [EXT-035](#ext-035), [EXT-038](#ext-038), [EXT-040](#ext-040).
- **Dependencies:** maintainer confirmation for removals.
- **Expected value:** modest; mainly clarity.
- **Risks:** low, except for rollback compatibility in EXT-019 and EXT-021.
- **Acceptance criteria:** measurements are recorded before any performance change.
- **Verification:** full test suite and a repeatable benchmark.
- **Rollback:** revert the individual commits.

## Reproduction recipes

The reproductions ran as temporary tests in a clone of the baseline outside the repository. They were not added to the project. Each can be rebuilt with the helpers in `crates/baper-server/tests/integration/nextgen_platform.rs`.

| Finding | Steps | Observed result |
| --- | --- | --- |
| [EXT-001](#ext-001) | Commit two revisions of one file, each 1,048,576 bytes: one all newlines, one ending in `x` and a newline. Request `/diff` between them. Use a disposable process. | Process aborts with an allocation failure |
| [EXT-002](#ext-002) | Commit `Notes/a.md` and `notes/secret.md`. Create a viewer token with `path_prefix: "Notes"`. Read manifest, changes, history, activity and the second blob. | The second file is listed and downloaded |
| [EXT-003](#ext-003) | Set `max_pending_blob_bytes = 64`. Upload two 24-byte chunks, compose, commit, upload 24 more bytes. Set row ages back, run GC and repeat. | 507 before and after GC |
| [EXT-004](#ext-004) | Issue two devices, change the password from one, call `/v1/auth/me` from the other. Insert a passkey row and confirm a reset. | Second device gets 200; the passkey row remains |
| [EXT-005](#ext-005) | Commit a file, set `state_hash = ''`, reopen, commit again, compare with `recompute_vault_state_hash`. | Mismatch until GC runs |
| [EXT-006](#ext-006) | Create a share with `max_views: 1`, list it, then download the blob. | 200, then 404 |
| [EXT-007](#ext-007) | Set a user quota through the admin API, then send `{"quota_bytes": null}`. | 204, quota unchanged |
| [EXT-008](#ext-008) | Commit a file, note the time, commit another file, call `/restore-batch` with that time. | The later file stays live |

## Maintenance instructions

- Use the next free `EXT` number. Never reuse or renumber an ID.
- Keep closed findings and add the commit and test that resolved them.
- A finding becomes VERIFIED CLOSED only after its required verification has been performed and recorded.
- When new evidence contradicts a finding, set REJECTED or SUPERSEDED and explain why.
- Update the links in [FEATURES.md](FEATURES.md) and [ARCHITECTURE.md](ARCHITECTURE.md) in the same change.
