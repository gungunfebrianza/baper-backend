# Feature Registry

Related documents: [ARCHITECTURE.md](ARCHITECTURE.md), [EXTERNALITIES.md](EXTERNALITIES.md)

## Executive summary

This registry lists 63 capabilities found in the source at the baseline commit. It describes what the code supports, not what is used in production.

- **Implementation:** 59 implemented and 4 partial. A partial feature works but does not fully meet its described behaviour.
- **Integration:** 54 connected, 3 partially connected, 2 controlled by configuration, 4 unknown because their consumers are outside this repository.
- **Verification:** 58 have integration tests and 1 has unit tests, all of which ran in this investigation. 4 were only read. None was tested live.
- **Usage:** not established for any feature.

Passing tests do not mean that a feature is free of defects. Several integration-tested features have reproduced faults: [FEAT-011](#feat-011), [FEAT-025](#feat-025), [FEAT-030](#feat-030), [FEAT-032](#feat-032), [FEAT-034](#feat-034) and [FEAT-047](#feat-047).

## Document control

| Item | Value |
| --- | --- |
| Investigation date | 2027-01-02 |
| Baseline commit | `7052d55a99e2ebee03bf82373907bd64281e4703` (branch `main`, clean working tree) |
| Scope | User, client, administrator, command-line, background and infrastructure capabilities in this repository |
| Exclusions | User interfaces and client applications, whose source is elsewhere |
| Known limitations | Production systems, client applications, GitHub workflow runs and real S3, mail or browser integrations were not accessed |

Each entry was last verified at commit `7052d55`.

### Evidence classes

| Class | Meaning in these documents |
| --- | --- |
| VERIFIED | Confirmed by running code or by a mechanical check during this investigation |
| OBSERVED | Read directly in the source, configuration or documentation |
| INFERRED | Concluded from observations, not confirmed directly |
| SUSPECTED | Plausible, needs a test |
| UNKNOWN | Cannot be established from the available evidence |
| CONTRADICTED | Two sources disagree |

### Status dimensions

| Dimension | Values |
| --- | --- |
| Decision | PROPOSED, APPROVED, REJECTED, UNKNOWN |
| Implementation | PLANNED, STUB, PARTIAL, IMPLEMENTED, DEPRECATED, REMOVED, UNKNOWN |
| Integration | CONNECTED, PARTIALLY CONNECTED, DISCONNECTED, FEATURE FLAGGED, UNKNOWN |
| Verification | UNVERIFIED, STATICALLY INSPECTED, UNIT TESTED, INTEGRATION TESTED, END-TO-END TESTED, LIVE TESTED |
| Operational | UNRELEASED, RELEASED, ACTIVE, RETIRED, UNKNOWN |
| Usage | CONFIRMED USAGE, CONFIRMED NO USAGE WITHIN OBSERVATION SCOPE, UNKNOWN |

Three dimensions have the same value for every feature:

- **Decision: UNKNOWN.** Commits and the README show that features were built and described, but no approval record was found.
- **Operational: UNKNOWN.** The release workflow publishes an image for each push to `main`, and the runbook and blog describe a live server. Neither proves which version is running.
- **Usage: UNKNOWN**, except for [FEAT-043](#feat-043) to [FEAT-046](#feat-046). For those, no non-test caller exists in this repository. The scope of that statement is this repository only.

Integration tests here use the real router, a temporary SQLite database and real files. They are not called end-to-end because no client application takes part. On 2027-01-02, all 174 existing tests passed on Windows (97 unit, 77 integration), 183 after Phase 1, and 238 after Phase 2, mostly from splitting long tests; Unix-only branches did not run.

## Status matrix

| ID | Feature | Group | Subsystem | Implementation | Integration | Verification | Externalities |
| --- | --- | --- | --- | --- | --- | --- | --- |
| [FEAT-001](#feat-001) | Health and capability discovery | Accounts and access | [SYS-002](ARCHITECTURE.md#sys-002) | IMPLEMENTED | CONNECTED | INTEGRATION TESTED | [EXT-028](EXTERNALITIES.md#ext-028), [EXT-029](EXTERNALITIES.md#ext-029), [EXT-039](EXTERNALITIES.md#ext-039) |
| [FEAT-002](#feat-002) | Password login and device sessions | Accounts and access | [SYS-003](ARCHITECTURE.md#sys-003) | IMPLEMENTED | CONNECTED | INTEGRATION TESTED | [EXT-015](EXTERNALITIES.md#ext-015), [EXT-034](EXTERNALITIES.md#ext-034) |
| [FEAT-003](#feat-003) | Registration by invitation | Accounts and access | [SYS-003](ARCHITECTURE.md#sys-003) | IMPLEMENTED | CONNECTED | INTEGRATION TESTED | [EXT-020](EXTERNALITIES.md#ext-020) |
| [FEAT-004](#feat-004) | Device management | Accounts and access | [SYS-003](ARCHITECTURE.md#sys-003) | IMPLEMENTED | CONNECTED | INTEGRATION TESTED | [EXT-020](EXTERNALITIES.md#ext-020) |
| [FEAT-005](#feat-005) | Password change | Accounts and access | [SYS-003](ARCHITECTURE.md#sys-003) | IMPLEMENTED | CONNECTED | INTEGRATION TESTED | [EXT-004](EXTERNALITIES.md#ext-004) |
| [FEAT-006](#feat-006) | Password reset | Accounts and access | [SYS-003](ARCHITECTURE.md#sys-003) | IMPLEMENTED | CONNECTED | INTEGRATION TESTED | [EXT-004](EXTERNALITIES.md#ext-004), [EXT-022](EXTERNALITIES.md#ext-022) |
| [FEAT-007](#feat-007) | TOTP two-factor authentication | Accounts and access | [SYS-003](ARCHITECTURE.md#sys-003) | IMPLEMENTED | CONNECTED | INTEGRATION TESTED | [EXT-020](EXTERNALITIES.md#ext-020), [EXT-041](EXTERNALITIES.md#ext-041) |
| [FEAT-008](#feat-008) | Security events and new-device notice | Accounts and access | [SYS-003](ARCHITECTURE.md#sys-003) | IMPLEMENTED | CONNECTED | INTEGRATION TESTED | [EXT-004](EXTERNALITIES.md#ext-004) |
| [FEAT-009](#feat-009) | Passkeys | Accounts and access | [SYS-003](ARCHITECTURE.md#sys-003) | IMPLEMENTED | PARTIALLY CONNECTED | INTEGRATION TESTED | [EXT-004](EXTERNALITIES.md#ext-004), [EXT-016](EXTERNALITIES.md#ext-016), [EXT-024](EXTERNALITIES.md#ext-024), [EXT-025](EXTERNALITIES.md#ext-025), [EXT-028](EXTERNALITIES.md#ext-028), [EXT-034](EXTERNALITIES.md#ext-034) |
| [FEAT-010](#feat-010) | QR device pairing | Accounts and access | [SYS-003](ARCHITECTURE.md#sys-003) | IMPLEMENTED | CONNECTED | INTEGRATION TESTED | [EXT-024](EXTERNALITIES.md#ext-024) |
| [FEAT-011](#feat-011) | Scoped API tokens | Accounts and access | [SYS-003](ARCHITECTURE.md#sys-003) | IMPLEMENTED | CONNECTED | INTEGRATION TESTED | [EXT-002](EXTERNALITIES.md#ext-002), [EXT-004](EXTERNALITIES.md#ext-004), [EXT-014](EXTERNALITIES.md#ext-014), [EXT-024](EXTERNALITIES.md#ext-024) |
| [FEAT-012](#feat-012) | Vault management | Vaults and synchronization | [SYS-009](ARCHITECTURE.md#sys-009) | IMPLEMENTED | CONNECTED | INTEGRATION TESTED | [EXT-020](EXTERNALITIES.md#ext-020) |
| [FEAT-013](#feat-013) | Shared vault membership | Vaults and synchronization | [SYS-009](ARCHITECTURE.md#sys-009) | IMPLEMENTED | CONNECTED | INTEGRATION TESTED | [EXT-037](EXTERNALITIES.md#ext-037) |
| [FEAT-014](#feat-014) | Vault manifest | Vaults and synchronization | [SYS-007](ARCHITECTURE.md#sys-007) | IMPLEMENTED | CONNECTED | INTEGRATION TESTED | [EXT-002](EXTERNALITIES.md#ext-002), [EXT-005](EXTERNALITIES.md#ext-005), [EXT-014](EXTERNALITIES.md#ext-014), [EXT-031](EXTERNALITIES.md#ext-031) |
| [FEAT-015](#feat-015) | Point-in-time manifest | Vaults and synchronization | [SYS-007](ARCHITECTURE.md#sys-007) | IMPLEMENTED | CONNECTED | INTEGRATION TESTED | [EXT-031](EXTERNALITIES.md#ext-031) |
| [FEAT-016](#feat-016) | Change feed and sequence check | Vaults and synchronization | [SYS-007](ARCHITECTURE.md#sys-007) | IMPLEMENTED | CONNECTED | INTEGRATION TESTED | [EXT-002](EXTERNALITIES.md#ext-002), [EXT-044](EXTERNALITIES.md#ext-044) |
| [FEAT-017](#feat-017) | Atomic commit with conflict detection | Vaults and synchronization | [SYS-007](ARCHITECTURE.md#sys-007) | IMPLEMENTED | CONNECTED | INTEGRATION TESTED | [EXT-013](EXTERNALITIES.md#ext-013), [EXT-044](EXTERNALITIES.md#ext-044) |
| [FEAT-018](#feat-018) | Delta patch commits | Vaults and synchronization | [SYS-007](ARCHITECTURE.md#sys-007) | IMPLEMENTED | CONNECTED | INTEGRATION TESTED | [EXT-024](EXTERNALITIES.md#ext-024) |
| [FEAT-019](#feat-019) | Idempotent mutations | Vaults and synchronization | [SYS-007](ARCHITECTURE.md#sys-007) | IMPLEMENTED | CONNECTED | INTEGRATION TESTED | None |
| [FEAT-020](#feat-020) | Vault state hash | Vaults and synchronization | [SYS-007](ARCHITECTURE.md#sys-007) | IMPLEMENTED | CONNECTED | INTEGRATION TESTED | [EXT-005](EXTERNALITIES.md#ext-005) |
| [FEAT-021](#feat-021) | Server sync rules | Vaults and synchronization | [SYS-007](ARCHITECTURE.md#sys-007) | IMPLEMENTED | CONNECTED | INTEGRATION TESTED | None |
| [FEAT-022](#feat-022) | Blob upload and download | Content storage | [SYS-006](ARCHITECTURE.md#sys-006) | IMPLEMENTED | CONNECTED | INTEGRATION TESTED | [EXT-002](EXTERNALITIES.md#ext-002), [EXT-003](EXTERNALITIES.md#ext-003) |
| [FEAT-023](#feat-023) | Batch blob transfer | Content storage | [SYS-006](ARCHITECTURE.md#sys-006) | IMPLEMENTED | CONNECTED | INTEGRATION TESTED | [EXT-002](EXTERNALITIES.md#ext-002), [EXT-024](EXTERNALITIES.md#ext-024) |
| [FEAT-024](#feat-024) | Resumable uploads | Content storage | [SYS-006](ARCHITECTURE.md#sys-006) | IMPLEMENTED | CONNECTED | INTEGRATION TESTED | [EXT-003](EXTERNALITIES.md#ext-003) |
| [FEAT-025](#feat-025) | Chunked and virtual composition | Content storage | [SYS-006](ARCHITECTURE.md#sys-006) | IMPLEMENTED | CONNECTED | INTEGRATION TESTED | [EXT-003](EXTERNALITIES.md#ext-003), [EXT-028](EXTERNALITIES.md#ext-028) |
| [FEAT-026](#feat-026) | Inline small blobs | Content storage | [SYS-006](ARCHITECTURE.md#sys-006) | IMPLEMENTED | FEATURE FLAGGED | INTEGRATION TESTED | None |
| [FEAT-027](#feat-027) | S3 replication and presigned downloads | Content storage | [SYS-012](ARCHITECTURE.md#sys-012) | PARTIAL | PARTIALLY CONNECTED | INTEGRATION TESTED | [EXT-009](EXTERNALITIES.md#ext-009), [EXT-010](EXTERNALITIES.md#ext-010), [EXT-016](EXTERNALITIES.md#ext-016), [EXT-022](EXTERNALITIES.md#ext-022), [EXT-024](EXTERNALITIES.md#ext-024), [EXT-025](EXTERNALITIES.md#ext-025) |
| [FEAT-028](#feat-028) | Quotas and usage | Content storage | [SYS-009](ARCHITECTURE.md#sys-009) | IMPLEMENTED | CONNECTED | INTEGRATION TESTED | [EXT-003](EXTERNALITIES.md#ext-003), [EXT-007](EXTERNALITIES.md#ext-007), [EXT-015](EXTERNALITIES.md#ext-015) |
| [FEAT-029](#feat-029) | File history and single restore | History and recovery | [SYS-008](ARCHITECTURE.md#sys-008) | IMPLEMENTED | CONNECTED | INTEGRATION TESTED | [EXT-002](EXTERNALITIES.md#ext-002), [EXT-013](EXTERNALITIES.md#ext-013) |
| [FEAT-030](#feat-030) | Batch restore and rewind | History and recovery | [SYS-008](ARCHITECTURE.md#sys-008) | PARTIAL | CONNECTED | INTEGRATION TESTED | [EXT-008](EXTERNALITIES.md#ext-008), [EXT-013](EXTERNALITIES.md#ext-013), [EXT-024](EXTERNALITIES.md#ext-024), [EXT-037](EXTERNALITIES.md#ext-037) |
| [FEAT-031](#feat-031) | Trash | History and recovery | [SYS-008](ARCHITECTURE.md#sys-008) | IMPLEMENTED | CONNECTED | INTEGRATION TESTED | [EXT-024](EXTERNALITIES.md#ext-024), [EXT-031](EXTERNALITIES.md#ext-031) |
| [FEAT-032](#feat-032) | Server-side text diff | History and recovery | [SYS-008](ARCHITECTURE.md#sys-008) | IMPLEMENTED | CONNECTED | INTEGRATION TESTED | [EXT-001](EXTERNALITIES.md#ext-001), [EXT-020](EXTERNALITIES.md#ext-020), [EXT-024](EXTERNALITIES.md#ext-024) |
| [FEAT-033](#feat-033) | Inbox capture | Collaboration and integrations | [SYS-011](ARCHITECTURE.md#sys-011) | IMPLEMENTED | CONNECTED | INTEGRATION TESTED | [EXT-013](EXTERNALITIES.md#ext-013), [EXT-024](EXTERNALITIES.md#ext-024) |
| [FEAT-034](#feat-034) | Public share links | Collaboration and integrations | [SYS-011](ARCHITECTURE.md#sys-011) | PARTIAL | CONNECTED | INTEGRATION TESTED | [EXT-004](EXTERNALITIES.md#ext-004), [EXT-006](EXTERNALITIES.md#ext-006), [EXT-014](EXTERNALITIES.md#ext-014), [EXT-020](EXTERNALITIES.md#ext-020), [EXT-024](EXTERNALITIES.md#ext-024), [EXT-031](EXTERNALITIES.md#ext-031) |
| [FEAT-035](#feat-035) | Vault webhooks | Collaboration and integrations | [SYS-011](ARCHITECTURE.md#sys-011) | IMPLEMENTED | CONNECTED | INTEGRATION TESTED | [EXT-014](EXTERNALITIES.md#ext-014), [EXT-022](EXTERNALITIES.md#ext-022), [EXT-024](EXTERNALITIES.md#ext-024), [EXT-025](EXTERNALITIES.md#ext-025), [EXT-033](EXTERNALITIES.md#ext-033), [EXT-041](EXTERNALITIES.md#ext-041) |
| [FEAT-036](#feat-036) | Vault export | Collaboration and integrations | [SYS-011](ARCHITECTURE.md#sys-011) | IMPLEMENTED | CONNECTED | INTEGRATION TESTED | [EXT-014](EXTERNALITIES.md#ext-014), [EXT-024](EXTERNALITIES.md#ext-024), [EXT-038](EXTERNALITIES.md#ext-038) |
| [FEAT-037](#feat-037) | Realtime notifications | Collaboration and integrations | [SYS-010](ARCHITECTURE.md#sys-010) | IMPLEMENTED | CONNECTED | INTEGRATION TESTED | [EXT-033](EXTERNALITIES.md#ext-033) |
| [FEAT-038](#feat-038) | Reading handoff | Collaboration and integrations | [SYS-009](ARCHITECTURE.md#sys-009) | IMPLEMENTED | CONNECTED | INTEGRATION TESTED | [EXT-019](EXTERNALITIES.md#ext-019), [EXT-024](EXTERNALITIES.md#ext-024) |
| [FEAT-039](#feat-039) | Profile settings sync | Collaboration and integrations | [SYS-009](ARCHITECTURE.md#sys-009) | IMPLEMENTED | CONNECTED | INTEGRATION TESTED | None |
| [FEAT-040](#feat-040) | Shared index snapshots | Collaboration and integrations | [SYS-009](ARCHITECTURE.md#sys-009) | IMPLEMENTED | CONNECTED | INTEGRATION TESTED | [EXT-024](EXTERNALITIES.md#ext-024) |
| [FEAT-041](#feat-041) | Vault activity feed | Collaboration and integrations | [SYS-009](ARCHITECTURE.md#sys-009) | IMPLEMENTED | CONNECTED | INTEGRATION TESTED | [EXT-002](EXTERNALITIES.md#ext-002), [EXT-024](EXTERNALITIES.md#ext-024) |
| [FEAT-042](#feat-042) | Encrypted vault support | Vaults and synchronization | [SYS-009](ARCHITECTURE.md#sys-009) | IMPLEMENTED | CONNECTED | INTEGRATION TESTED | None |
| [FEAT-043](#feat-043) | Client encryption toolkit | Client library | [SYS-016](ARCHITECTURE.md#sys-016) | IMPLEMENTED | UNKNOWN | INTEGRATION TESTED | [EXT-026](EXTERNALITIES.md#ext-026) |
| [FEAT-044](#feat-044) | Merge toolkit | Client library | [SYS-016](ARCHITECTURE.md#sys-016) | IMPLEMENTED | UNKNOWN | INTEGRATION TESTED | [EXT-020](EXTERNALITIES.md#ext-020), [EXT-026](EXTERNALITIES.md#ext-026), [EXT-042](EXTERNALITIES.md#ext-042) |
| [FEAT-045](#feat-045) | Retry policy toolkit | Client library | [SYS-016](ARCHITECTURE.md#sys-016) | IMPLEMENTED | UNKNOWN | INTEGRATION TESTED | [EXT-026](EXTERNALITIES.md#ext-026) |
| [FEAT-046](#feat-046) | Client sync filter | Client library | [SYS-016](ARCHITECTURE.md#sys-016) | IMPLEMENTED | UNKNOWN | UNIT TESTED | [EXT-026](EXTERNALITIES.md#ext-026) |
| [FEAT-047](#feat-047) | Administration API | Administration and operations | [SYS-015](ARCHITECTURE.md#sys-015) | PARTIAL | FEATURE FLAGGED | INTEGRATION TESTED | [EXT-007](EXTERNALITIES.md#ext-007), [EXT-016](EXTERNALITIES.md#ext-016), [EXT-020](EXTERNALITIES.md#ext-020), [EXT-024](EXTERNALITIES.md#ext-024), [EXT-028](EXTERNALITIES.md#ext-028) |
| [FEAT-048](#feat-048) | User administration CLI | Administration and operations | [SYS-001](ARCHITECTURE.md#sys-001) | IMPLEMENTED | CONNECTED | INTEGRATION TESTED | [EXT-004](EXTERNALITIES.md#ext-004), [EXT-041](EXTERNALITIES.md#ext-041) |
| [FEAT-049](#feat-049) | Garbage collection | Administration and operations | [SYS-013](ARCHITECTURE.md#sys-013) | IMPLEMENTED | CONNECTED | INTEGRATION TESTED | [EXT-010](EXTERNALITIES.md#ext-010), [EXT-011](EXTERNALITIES.md#ext-011), [EXT-018](EXTERNALITIES.md#ext-018), [EXT-030](EXTERNALITIES.md#ext-030), [EXT-031](EXTERNALITIES.md#ext-031) |
| [FEAT-050](#feat-050) | Blob scrubbing | Administration and operations | [SYS-013](ARCHITECTURE.md#sys-013) | IMPLEMENTED | CONNECTED | INTEGRATION TESTED | None |
| [FEAT-051](#feat-051) | Online backup | Administration and operations | [SYS-014](ARCHITECTURE.md#sys-014) | IMPLEMENTED | CONNECTED | INTEGRATION TESTED | [EXT-011](EXTERNALITIES.md#ext-011), [EXT-012](EXTERNALITIES.md#ext-012), [EXT-018](EXTERNALITIES.md#ext-018), [EXT-022](EXTERNALITIES.md#ext-022), [EXT-027](EXTERNALITIES.md#ext-027), [EXT-030](EXTERNALITIES.md#ext-030), [EXT-040](EXTERNALITIES.md#ext-040) |
| [FEAT-052](#feat-052) | Restore drill | Administration and operations | [SYS-014](ARCHITECTURE.md#sys-014) | IMPLEMENTED | CONNECTED | INTEGRATION TESTED | [EXT-040](EXTERNALITIES.md#ext-040) |
| [FEAT-053](#feat-053) | Diagnostics | Administration and operations | [SYS-013](ARCHITECTURE.md#sys-013) | IMPLEMENTED | CONNECTED | INTEGRATION TESTED | [EXT-029](EXTERNALITIES.md#ext-029) |
| [FEAT-054](#feat-054) | Secret key rotation | Administration and operations | [SYS-003](ARCHITECTURE.md#sys-003) | IMPLEMENTED | CONNECTED | INTEGRATION TESTED | [EXT-016](EXTERNALITIES.md#ext-016), [EXT-017](EXTERNALITIES.md#ext-017), [EXT-041](EXTERNALITIES.md#ext-041) |
| [FEAT-055](#feat-055) | Blob format conversion | Administration and operations | [SYS-013](ARCHITECTURE.md#sys-013) | IMPLEMENTED | CONNECTED | INTEGRATION TESTED | [EXT-021](EXTERNALITIES.md#ext-021) |
| [FEAT-056](#feat-056) | Excluded-path purge | Administration and operations | [SYS-013](ARCHITECTURE.md#sys-013) | IMPLEMENTED | CONNECTED | INTEGRATION TESTED | [EXT-013](EXTERNALITIES.md#ext-013) |
| [FEAT-057](#feat-057) | Metrics and alert rules | Administration and operations | [SYS-015](ARCHITECTURE.md#sys-015) | IMPLEMENTED | CONNECTED | INTEGRATION TESTED | [EXT-016](EXTERNALITIES.md#ext-016), [EXT-020](EXTERNALITIES.md#ext-020), [EXT-027](EXTERNALITIES.md#ext-027) |
| [FEAT-058](#feat-058) | Abuse protection | Administration and operations | [SYS-018](ARCHITECTURE.md#sys-018) | IMPLEMENTED | CONNECTED | INTEGRATION TESTED | [EXT-015](EXTERNALITIES.md#ext-015), [EXT-017](EXTERNALITIES.md#ext-017), [EXT-018](EXTERNALITIES.md#ext-018), [EXT-027](EXTERNALITIES.md#ext-027), [EXT-032](EXTERNALITIES.md#ext-032), [EXT-033](EXTERNALITIES.md#ext-033) |
| [FEAT-059](#feat-059) | Deployment and rollback | Administration and operations | [SYS-017](ARCHITECTURE.md#sys-017) | IMPLEMENTED | CONNECTED | STATICALLY INSPECTED | [EXT-016](EXTERNALITIES.md#ext-016), [EXT-025](EXTERNALITIES.md#ext-025), [EXT-027](EXTERNALITIES.md#ext-027), [EXT-029](EXTERNALITIES.md#ext-029), [EXT-036](EXTERNALITIES.md#ext-036), [EXT-039](EXTERNALITIES.md#ext-039) |
| [FEAT-060](#feat-060) | Host monitoring and offsite copy | Administration and operations | [SYS-017](ARCHITECTURE.md#sys-017) | IMPLEMENTED | PARTIALLY CONNECTED | STATICALLY INSPECTED | [EXT-012](EXTERNALITIES.md#ext-012), [EXT-025](EXTERNALITIES.md#ext-025), [EXT-036](EXTERNALITIES.md#ext-036) |
| [FEAT-061](#feat-061) | SSH hardening helper | Administration and operations | [SYS-017](ARCHITECTURE.md#sys-017) | IMPLEMENTED | CONNECTED | STATICALLY INSPECTED | [EXT-025](EXTERNALITIES.md#ext-025) |
| [FEAT-062](#feat-062) | Continuous integration and image release | Administration and operations | [SYS-017](ARCHITECTURE.md#sys-017) | IMPLEMENTED | CONNECTED | STATICALLY INSPECTED | [EXT-023](EXTERNALITIES.md#ext-023), [EXT-035](EXTERNALITIES.md#ext-035) |
| [FEAT-063](#feat-063) | Structured errors and request IDs | Administration and operations | [SYS-002](ARCHITECTURE.md#sys-002) | IMPLEMENTED | CONNECTED | INTEGRATION TESTED | [EXT-043](EXTERNALITIES.md#ext-043) |

## Feature details

Each table follows the trace from entry point through implementation, subsystem and data to tests. Test names refer to modules in `crates/baper-server/tests/integration/` unless marked as unit tests or fixtures. All listed tests ran in this investigation.

### Accounts and access

#### FEAT-001

**Health and capability discovery.** Report status, protocol version and feature flags.

| Field | Value |
| --- | --- |
| Consumer | Clients, load balancers |
| Entry point | `GET /healthz`, `GET /readyz` |
| Implementation | `crates/baper-server/src/lib.rs`: `build_health`, `server_features` |
| Owning subsystem | [SYS-002](ARCHITECTURE.md#sys-002) |
| Depends on | [SYS-005](ARCHITECTURE.md#sys-005), [SYS-006](ARCHITECTURE.md#sys-006) |
| Data | None |
| Configuration | None |
| Tests | error_management, wire_fixtures |
| Known limitations | Storage check does not test writing |
| Externalities | [EXT-028](EXTERNALITIES.md#ext-028), [EXT-029](EXTERNALITIES.md#ext-029), [EXT-039](EXTERNALITIES.md#ext-039) |
| Evidence | VERIFIED by tests and OBSERVED in code |

#### FEAT-002

**Password login and device sessions.** Sign in and refresh per-device tokens, with refresh-theft detection.

| Field | Value |
| --- | --- |
| Consumer | Users |
| Entry point | `POST /v1/auth/login`, `/refresh`, `/logout` |
| Implementation | `crates/baper-server/src/routes/auth.rs`: `login`, `refresh`, `logout`; `crates/baper-server/src/auth.rs` |
| Owning subsystem | [SYS-003](ARCHITECTURE.md#sys-003) |
| Depends on | [SYS-005](ARCHITECTURE.md#sys-005), [SYS-018](ARCHITECTURE.md#sys-018) |
| Data | `users`, `devices` |
| Configuration | Token lifetimes (TOML only) |
| Tests | security, nextgen_platform |
| Known limitations | Passkey sign-in start reveals accounts that have passkeys |
| Externalities | [EXT-015](EXTERNALITIES.md#ext-015), [EXT-034](EXTERNALITIES.md#ext-034) |
| Evidence | VERIFIED by tests and OBSERVED in code |

#### FEAT-003

**Registration by invitation.** Create an account from an invite code.

| Field | Value |
| --- | --- |
| Consumer | New users, operators |
| Entry point | `POST /v1/auth/register`; CLI `invite create`; admin API |
| Implementation | `crates/baper-server/src/routes/auth.rs`: `register_invite`; `crates/baper-server/src/auth.rs`: `create_invite_sync` |
| Owning subsystem | [SYS-003](ARCHITECTURE.md#sys-003) |
| Depends on | [SYS-005](ARCHITECTURE.md#sys-005) |
| Data | `invites`, `users` |
| Configuration | None |
| Tests | e2e_convergence |
| Known limitations | No open sign-up |
| Externalities | [EXT-020](EXTERNALITIES.md#ext-020) |
| Evidence | VERIFIED by tests and OBSERVED in code |

#### FEAT-004

**Device management.** List, rename and revoke devices; report sync progress.

| Field | Value |
| --- | --- |
| Consumer | Users |
| Entry point | `/v1/auth/devices*` |
| Implementation | `crates/baper-server/src/routes/auth.rs`: `list_devices`, `rename_device`, `revoke_device`, `report_sync_state` |
| Owning subsystem | [SYS-003](ARCHITECTURE.md#sys-003) |
| Depends on | [SYS-010](ARCHITECTURE.md#sys-010) |
| Data | `devices` |
| Configuration | None |
| Tests | security, nextgen_platform, hardening |
| Known limitations | None recorded |
| Externalities | [EXT-020](EXTERNALITIES.md#ext-020) |
| Evidence | VERIFIED by tests and OBSERVED in code |

#### FEAT-005

**Password change.** Replace the password after verifying the current one.

| Field | Value |
| --- | --- |
| Consumer | Users |
| Entry point | `POST /v1/auth/password` |
| Implementation | `crates/baper-server/src/routes/auth.rs`: `change_password` |
| Owning subsystem | [SYS-003](ARCHITECTURE.md#sys-003) |
| Depends on | [SYS-018](ARCHITECTURE.md#sys-018) |
| Data | `users` |
| Configuration | None |
| Tests | security, e2e_convergence, regressions |
| Known limitations | API tokens, passkeys and share links stay valid |
| Externalities | [EXT-004](EXTERNALITIES.md#ext-004) |
| Evidence | VERIFIED by tests and OBSERVED in code |

#### FEAT-006

**Password reset.** Single-use reset token by mail or CLI.

| Field | Value |
| --- | --- |
| Consumer | Users, operators |
| Entry point | `POST /v1/auth/password-reset/*`; CLI `user reset-password` |
| Implementation | `crates/baper-server/src/routes/account.rs`; `crates/baper-server/src/security.rs`: `confirm_reset_sync` |
| Owning subsystem | [SYS-003](ARCHITECTURE.md#sys-003) |
| Depends on | Mail command |
| Data | `password_resets` |
| Configuration | `BAPER_MAIL_COMMAND`, `BAPER_MAIL_FROM` |
| Tests | security |
| Known limitations | Mail needs an external command |
| Externalities | [EXT-004](EXTERNALITIES.md#ext-004), [EXT-022](EXTERNALITIES.md#ext-022) |
| Evidence | VERIFIED by tests and OBSERVED in code |

#### FEAT-007

**TOTP two-factor authentication.** Second factor with recovery codes.

| Field | Value |
| --- | --- |
| Consumer | Users |
| Entry point | `/v1/auth/2fa/*`; CLI `user disable2fa` |
| Implementation | `crates/baper-server/src/routes/account.rs`; `crates/baper-server/src/totp.rs`; `crates/baper-server/src/security.rs`: `verify_second_factor` |
| Owning subsystem | [SYS-003](ARCHITECTURE.md#sys-003) |
| Depends on | [SYS-005](ARCHITECTURE.md#sys-005) |
| Data | `users`, `totp_recovery_codes` |
| Configuration | `BAPER_SECRET_KEY` |
| Tests | security, totp unit tests |
| Known limitations | Secrets unencrypted without a key |
| Externalities | [EXT-020](EXTERNALITIES.md#ext-020), [EXT-041](EXTERNALITIES.md#ext-041) |
| Evidence | VERIFIED by tests and OBSERVED in code |

#### FEAT-008

**Security events and new-device notice.** Record account events and notify.

| Field | Value |
| --- | --- |
| Consumer | Users |
| Entry point | `GET /v1/auth/security-events`; WebSocket; mail |
| Implementation | `crates/baper-server/src/security.rs`: `insert_event_sync`, `spawn_mail`; `crates/baper-server/src/routes/account.rs`: `security_events` |
| Owning subsystem | [SYS-003](ARCHITECTURE.md#sys-003) |
| Depends on | [SYS-010](ARCHITECTURE.md#sys-010) |
| Data | `security_events` (500 per user) |
| Configuration | Mail command (optional) |
| Tests | security |
| Known limitations | No event when an API token is revoked |
| Externalities | [EXT-004](EXTERNALITIES.md#ext-004) |
| Evidence | VERIFIED by tests and OBSERVED in code |

#### FEAT-009

**Passkeys.** Passwordless WebAuthn sign-in.

| Field | Value |
| --- | --- |
| Consumer | Users |
| Entry point | `/v1/auth/passkeys*` |
| Implementation | `crates/baper-server/src/routes/webauthn.rs` |
| Owning subsystem | [SYS-003](ARCHITECTURE.md#sys-003) |
| Depends on | [SYS-018](ARCHITECTURE.md#sys-018) |
| Data | `webauthn_credentials`, `webauthn_challenges` |
| Configuration | `BAPER_RP_ID` |
| Tests | nextgen_platform (simulated authenticator) |
| Known limitations | Default relying party is `localhost`; no browser test |
| Externalities | [EXT-004](EXTERNALITIES.md#ext-004), [EXT-016](EXTERNALITIES.md#ext-016), [EXT-024](EXTERNALITIES.md#ext-024), [EXT-025](EXTERNALITIES.md#ext-025), [EXT-028](EXTERNALITIES.md#ext-028), [EXT-034](EXTERNALITIES.md#ext-034) |
| Evidence | VERIFIED by tests and OBSERVED in code |

#### FEAT-010

**QR device pairing.** Approve a new device from a signed-in one.

| Field | Value |
| --- | --- |
| Consumer | Users |
| Entry point | `/v1/auth/pair/*` |
| Implementation | `crates/baper-server/src/routes/pairing.rs` |
| Owning subsystem | [SYS-003](ARCHITECTURE.md#sys-003) |
| Depends on | [SYS-018](ARCHITECTURE.md#sys-018) |
| Data | `device_pairings` |
| Configuration | None |
| Tests | nextgen_platform |
| Known limitations | Ten-minute lifetime, at most 1,000 active |
| Externalities | [EXT-024](EXTERNALITIES.md#ext-024) |
| Evidence | VERIFIED by tests and OBSERVED in code |

#### FEAT-011

**Scoped API tokens.** Personal tokens limited by vault, role and path.

| Field | Value |
| --- | --- |
| Consumer | Integrations |
| Entry point | `/v1/auth/tokens*` |
| Implementation | `crates/baper-server/src/routes/tokens.rs`: `create_token`; `crates/baper-server/src/auth.rs`: `ScopedAuth`, `TokenScope` |
| Owning subsystem | [SYS-003](ARCHITECTURE.md#sys-003) |
| Depends on | [SYS-005](ARCHITECTURE.md#sys-005) |
| Data | `api_tokens` |
| Configuration | None |
| Tests | nextgen_platform |
| Known limitations | Batch, chunk and trash endpoints lack a letter-case test |
| Externalities | [EXT-002](EXTERNALITIES.md#ext-002), [EXT-004](EXTERNALITIES.md#ext-004), [EXT-014](EXTERNALITIES.md#ext-014), [EXT-024](EXTERNALITIES.md#ext-024) |
| Evidence | VERIFIED by tests and OBSERVED in code |

### Vaults and synchronization

#### FEAT-012

**Vault management.** Create, list, update and delete vaults.

| Field | Value |
| --- | --- |
| Consumer | Users |
| Entry point | `/v1/vaults`, `/v1/vaults/{id}` |
| Implementation | `crates/baper-server/src/routes/vaults.rs` |
| Owning subsystem | [SYS-009](ARCHITECTURE.md#sys-009) |
| Depends on | [SYS-005](ARCHITECTURE.md#sys-005) |
| Data | `vaults` |
| Configuration | `default_vault_quota_bytes` (TOML) |
| Tests | e2e_convergence, nextgen_platform |
| Known limitations | None recorded |
| Externalities | [EXT-020](EXTERNALITIES.md#ext-020) |
| Evidence | VERIFIED by tests and OBSERVED in code |

#### FEAT-013

**Shared vault membership.** Owner, editor and viewer roles.

| Field | Value |
| --- | --- |
| Consumer | Vault owners |
| Entry point | `/v1/vaults/{id}/members*` |
| Implementation | `crates/baper-server/src/routes/members.rs`; `crates/baper-server/src/auth.rs`: `verify_vault_role` |
| Owning subsystem | [SYS-009](ARCHITECTURE.md#sys-009) |
| Depends on | [SYS-003](ARCHITECTURE.md#sys-003) |
| Data | `vault_members` |
| Configuration | None |
| Tests | e2e_convergence, nextgen_platform |
| Known limitations | Misleading log context when removing a member |
| Externalities | [EXT-037](EXTERNALITIES.md#ext-037) |
| Evidence | VERIFIED by tests and OBSERVED in code |

#### FEAT-014

**Vault manifest.** List current files with ETag and pagination.

| Field | Value |
| --- | --- |
| Consumer | Clients |
| Entry point | `GET /v1/vaults/{id}/manifest` |
| Implementation | `crates/baper-server/src/routes/sync.rs`: `get_manifest` |
| Owning subsystem | [SYS-007](ARCHITECTURE.md#sys-007) |
| Depends on | [SYS-005](ARCHITECTURE.md#sys-005) |
| Data | `files` |
| Configuration | None |
| Tests | error_management, nextgen_platform |
| Known limitations | Encodes the whole list when not paginated |
| Externalities | [EXT-002](EXTERNALITIES.md#ext-002), [EXT-005](EXTERNALITIES.md#ext-005), [EXT-014](EXTERNALITIES.md#ext-014), [EXT-031](EXTERNALITIES.md#ext-031) |
| Evidence | VERIFIED by tests and OBSERVED in code |

#### FEAT-015

**Point-in-time manifest.** Reconstruct the file list at a past time.

| Field | Value |
| --- | --- |
| Consumer | Clients |
| Entry point | `GET /v1/vaults/{id}/manifest?at=` |
| Implementation | `crates/baper-server/src/routes/sync.rs`: `manifest_at` |
| Owning subsystem | [SYS-007](ARCHITECTURE.md#sys-007) |
| Depends on | [SYS-013](ARCHITECTURE.md#sys-013) retention |
| Data | `revisions` |
| Configuration | `BAPER_RETENTION_DAYS` |
| Tests | hardening |
| Known limitations | Limited by retention; loads all candidate rows |
| Externalities | [EXT-031](EXTERNALITIES.md#ext-031) |
| Evidence | VERIFIED by tests and OBSERVED in code |

#### FEAT-016

**Change feed and sequence check.** Incremental changes and a cheap head request.

| Field | Value |
| --- | --- |
| Consumer | Clients |
| Entry point | `GET /changes`, `HEAD /seq` |
| Implementation | `crates/baper-server/src/routes/changes.rs`: `list_changes`, `head_seq` |
| Owning subsystem | [SYS-007](ARCHITECTURE.md#sys-007) |
| Depends on | [SYS-005](ARCHITECTURE.md#sys-005) |
| Data | `changes`, `vaults.latest_seq` |
| Configuration | None |
| Tests | e2e_convergence, nextgen_platform |
| Known limitations | Compacted after retention |
| Externalities | [EXT-002](EXTERNALITIES.md#ext-002), [EXT-044](EXTERNALITIES.md#ext-044) |
| Evidence | VERIFIED by tests and OBSERVED in code |

#### FEAT-017

**Atomic commit with conflict detection.** Apply file operations if base revisions match.

| Field | Value |
| --- | --- |
| Consumer | Clients |
| Entry point | `POST /v1/vaults/{id}/commit` (also `dry_run`) |
| Implementation | `crates/baper-server/src/routes/sync.rs`: `commit_changes`, `apply_ops`, `preflight_ops_readonly` |
| Owning subsystem | [SYS-007](ARCHITECTURE.md#sys-007) |
| Depends on | [SYS-006](ARCHITECTURE.md#sys-006), [SYS-010](ARCHITECTURE.md#sys-010), [SYS-011](ARCHITECTURE.md#sys-011) |
| Data | `files`, `changes`, `revisions`, `vaults` |
| Configuration | Quotas |
| Tests | protocol2, hardening, e2e_convergence, nextgen_platform |
| Known limitations | Rules duplicated in other writers |
| Externalities | [EXT-013](EXTERNALITIES.md#ext-013), [EXT-044](EXTERNALITIES.md#ext-044) |
| Evidence | VERIFIED by tests and OBSERVED in code |

#### FEAT-018

**Delta patch commits.** Send a JSON Patch or dictionary-compressed delta.

| Field | Value |
| --- | --- |
| Consumer | Clients |
| Entry point | `patch` operation in a commit |
| Implementation | `crates/baper-server/src/routes/sync.rs`; `crates/baper-sync-proto/src/merge.rs`: `apply_json_patch` |
| Owning subsystem | [SYS-007](ARCHITECTURE.md#sys-007) |
| Depends on | [SYS-016](ARCHITECTURE.md#sys-016), [SYS-006](ARCHITECTURE.md#sys-006) |
| Data | As commit |
| Configuration | None |
| Tests | nextgen_platform |
| Known limitations | Refused on end-to-end encrypted vaults |
| Externalities | [EXT-024](EXTERNALITIES.md#ext-024) |
| Evidence | VERIFIED by tests and OBSERVED in code |

#### FEAT-019

**Idempotent mutations.** Safe retries through `Idempotency-Key`.

| Field | Value |
| --- | --- |
| Consumer | Clients |
| Entry point | Header on commit and upload creation |
| Implementation | `crates/baper-server/src/idempotency.rs`: `prepare`, `lookup_in_tx`, `save_in_tx` |
| Owning subsystem | [SYS-007](ARCHITECTURE.md#sys-007) |
| Depends on | [SYS-005](ARCHITECTURE.md#sys-005) |
| Data | `idempotency_keys` |
| Configuration | None |
| Tests | error_management, resilience_e2e |
| Known limitations | Only on selected endpoints |
| Externalities | None |
| Evidence | VERIFIED by tests and OBSERVED in code |

#### FEAT-020

**Vault state hash.** Detect divergence with a rolling hash.

| Field | Value |
| --- | --- |
| Consumer | Clients |
| Entry point | Manifest, commit and change responses |
| Implementation | `crates/baper-server/src/state_hash.rs` in both crates |
| Owning subsystem | [SYS-007](ARCHITECTURE.md#sys-007) |
| Depends on | [SYS-013](ARCHITECTURE.md#sys-013) repair |
| Data | `vaults.state_hash` |
| Configuration | None |
| Tests | nextgen_platform, state_hash unit test |
| Known limitations | A wrong stored value is repaired by GC only |
| Externalities | [EXT-005](EXTERNALITIES.md#ext-005) |
| Evidence | VERIFIED by tests and OBSERVED in code |

#### FEAT-021

**Server sync rules.** Publish and enforce paths that never sync.

| Field | Value |
| --- | --- |
| Consumer | Clients |
| Entry point | `GET /v1/sync-rules`; commit validation |
| Implementation | `crates/baper-server/src/routes/sync_rules.rs`; `crates/baper-sync-proto/src/rules.rs`: `SyncRulesDocument`, `is_always_excluded` |
| Owning subsystem | [SYS-007](ARCHITECTURE.md#sys-007) |
| Depends on | [SYS-016](ARCHITECTURE.md#sys-016) |
| Data | None |
| Configuration | None |
| Tests | protocol2, sync_rules_fixture |
| Known limitations | Not enforced on encrypted vaults, whose paths are opaque |
| Externalities | None |
| Evidence | VERIFIED by tests and OBSERVED in code |

#### FEAT-042

**Encrypted vault support.** Store only ciphertext; rotate wrapped keys.

| Field | Value |
| --- | --- |
| Consumer | Users |
| Entry point | Vault create and update fields |
| Implementation | `crates/baper-server/src/routes/vaults.rs`: `update_vault`; `crates/baper-server/src/routes/sync.rs`: `vault_is_e2ee` |
| Owning subsystem | [SYS-009](ARCHITECTURE.md#sys-009) |
| Depends on | [FEAT-043](#feat-043) on the client |
| Data | `vaults`, `vault_members` key columns |
| Configuration | None |
| Tests | nextgen_platform, e2e_convergence, chunked_blobs |
| Known limitations | Diff, patch and path rules unavailable by design |
| Externalities | None |
| Evidence | VERIFIED by tests and OBSERVED in code |

### Content storage

#### FEAT-022

**Blob upload and download.** Content-addressed transfer with ranges and zstd pass-through.

| Field | Value |
| --- | --- |
| Consumer | Clients |
| Entry point | `PUT`/`GET /v1/vaults/{id}/blobs/{hash}`; `POST /blobs/missing` |
| Implementation | `crates/baper-server/src/routes/blobs.rs`; `crates/baper-server/src/blobs.rs`: `BlobStore` |
| Owning subsystem | [SYS-006](ARCHITECTURE.md#sys-006) |
| Depends on | [SYS-005](ARCHITECTURE.md#sys-005), [SYS-012](ARCHITECTURE.md#sys-012) |
| Data | Blob files, `blobs`, `vault_blobs` |
| Configuration | `BAPER_MAX_BLOB_BYTES`, `BAPER_MAX_PENDING_BLOB_BYTES` |
| Tests | protocol2, hardening, nextgen_platform |
| Known limitations | Uncommitted uploads are limited per vault |
| Externalities | [EXT-002](EXTERNALITIES.md#ext-002), [EXT-003](EXTERNALITIES.md#ext-003) |
| Evidence | VERIFIED by tests and OBSERVED in code |

#### FEAT-023

**Batch blob transfer.** Many small blobs in one request.

| Field | Value |
| --- | --- |
| Consumer | Clients |
| Entry point | `POST /blobs/batch-put`, `/blobs/batch-get` |
| Implementation | `crates/baper-server/src/routes/blobs.rs`: `batch_upload_blobs`, `batch_download_blobs` |
| Owning subsystem | [SYS-006](ARCHITECTURE.md#sys-006) |
| Depends on | As blobs |
| Data | As blobs |
| Configuration | JSON body limit 4 MiB |
| Tests | nextgen_platform |
| Known limitations | None recorded |
| Externalities | [EXT-002](EXTERNALITIES.md#ext-002), [EXT-024](EXTERNALITIES.md#ext-024) |
| Evidence | VERIFIED by tests and OBSERVED in code |

#### FEAT-024

**Resumable uploads.** Continue an interrupted upload by offset.

| Field | Value |
| --- | --- |
| Consumer | Clients |
| Entry point | `/v1/vaults/{id}/uploads*` |
| Implementation | `crates/baper-server/src/routes/uploads.rs` |
| Owning subsystem | [SYS-006](ARCHITECTURE.md#sys-006) |
| Depends on | [SYS-005](ARCHITECTURE.md#sys-005) |
| Data | `uploads`, partial files |
| Configuration | `BAPER_MAX_PENDING_BLOB_BYTES` |
| Tests | protocol2, error_management |
| Known limitations | 16 MiB per patch, 16 active uploads per user |
| Externalities | [EXT-003](EXTERNALITIES.md#ext-003) |
| Evidence | VERIFIED by tests and OBSERVED in code |

#### FEAT-025

**Chunked and virtual composition.** Assemble a file from chunks without a second copy.

| Field | Value |
| --- | --- |
| Consumer | Clients |
| Entry point | `POST /blobs/compose`, `GET /blobs/{hash}/chunks` |
| Implementation | `crates/baper-server/src/routes/chunked.rs`; `crates/baper-server/src/blobs.rs`: `put_virtual`, `resolve_blob_for_read` |
| Owning subsystem | [SYS-006](ARCHITECTURE.md#sys-006) |
| Depends on | [SYS-013](ARCHITECTURE.md#sys-013) |
| Data | `blob_chunks`, `virtual_blob_chunks` |
| Configuration | `BAPER_VIRTUAL_COMPOSE` |
| Tests | chunked_blobs, nextgen_platform |
| Known limitations | Quota query cost with many chunks is not measured |
| Externalities | [EXT-003](EXTERNALITIES.md#ext-003), [EXT-028](EXTERNALITIES.md#ext-028) |
| Evidence | VERIFIED by tests and OBSERVED in code |

#### FEAT-026

**Inline small blobs.** Store tiny content inside SQLite.

| Field | Value |
| --- | --- |
| Consumer | Operators |
| Entry point | Internal storage choice |
| Implementation | `crates/baper-server/src/routes/blobs.rs`: `record_inline_blob` |
| Owning subsystem | [SYS-006](ARCHITECTURE.md#sys-006) |
| Depends on | [SYS-005](ARCHITECTURE.md#sys-005) |
| Data | `blob_inline` |
| Configuration | `BAPER_INLINE_BLOB_MAX_BYTES` (off by default) |
| Tests | nextgen_platform |
| Known limitations | Off by default |
| Externalities | None |
| Evidence | VERIFIED by tests and OBSERVED in code |

#### FEAT-027

**S3 replication and presigned downloads.** Copy larger blobs to object storage.

| Field | Value |
| --- | --- |
| Consumer | Operators |
| Entry point | Background after upload; `redirect=presigned` |
| Implementation | `crates/baper-server/src/s3.rs`; `crates/baper-server/src/routes/blobs.rs`: `maybe_replicate_to_s3` |
| Owning subsystem | [SYS-012](ARCHITECTURE.md#sys-012) |
| Depends on | External bucket, `curl` |
| Data | `blobs.s3_synced` |
| Configuration | `BAPER_S3_*` |
| Tests | nextgen_platform, s3 unit test; no real bucket |
| Known limitations | No eviction or back-fill; absent from compose templates |
| Externalities | [EXT-009](EXTERNALITIES.md#ext-009), [EXT-010](EXTERNALITIES.md#ext-010), [EXT-016](EXTERNALITIES.md#ext-016), [EXT-022](EXTERNALITIES.md#ext-022), [EXT-024](EXTERNALITIES.md#ext-024), [EXT-025](EXTERNALITIES.md#ext-025) |
| Evidence | VERIFIED by tests and OBSERVED in code |

#### FEAT-028

**Quotas and usage.** Limit and report storage.

| Field | Value |
| --- | --- |
| Consumer | Users, operators |
| Entry point | `GET /v1/usage`, `/usage/breakdown`; CLI `user quota`; admin API |
| Implementation | `crates/baper-server/src/routes/usage.rs`; `crates/baper-server/src/routes/sync.rs` |
| Owning subsystem | [SYS-009](ARCHITECTURE.md#sys-009) |
| Depends on | [SYS-005](ARCHITECTURE.md#sys-005) triggers |
| Data | `vaults.live_bytes`, quota columns |
| Configuration | `default_vault_quota_bytes` (TOML) |
| Tests | hardening, error_management, nextgen_platform |
| Known limitations | Pending figure excludes chunks of committed files |
| Externalities | [EXT-003](EXTERNALITIES.md#ext-003), [EXT-007](EXTERNALITIES.md#ext-007), [EXT-015](EXTERNALITIES.md#ext-015) |
| Evidence | VERIFIED by tests and OBSERVED in code |

### History and recovery

#### FEAT-029

**File history and single restore.** Browse revisions, follow renames, restore one.

| Field | Value |
| --- | --- |
| Consumer | Users |
| Entry point | `GET /history`, `POST /restore` |
| Implementation | `crates/baper-server/src/routes/history.rs`: `list_history`, `restore_revision` |
| Owning subsystem | [SYS-008](ARCHITECTURE.md#sys-008) |
| Depends on | [SYS-006](ARCHITECTURE.md#sys-006), [SYS-007](ARCHITECTURE.md#sys-007) |
| Data | `revisions` |
| Configuration | `BAPER_RETENTION_DAYS` |
| Tests | protocol2, nextgen_platform |
| Known limitations | Limited by retention |
| Externalities | [EXT-002](EXTERNALITIES.md#ext-002), [EXT-013](EXTERNALITIES.md#ext-013) |
| Evidence | VERIFIED by tests and OBSERVED in code |

#### FEAT-030

**Batch restore and rewind.** Restore many files, or a vault to a time.

| Field | Value |
| --- | --- |
| Consumer | Users |
| Entry point | `POST /restore-batch` |
| Implementation | `crates/baper-server/src/routes/history.rs`: `batch_restore` |
| Owning subsystem | [SYS-008](ARCHITECTURE.md#sys-008) |
| Depends on | [FEAT-015](#feat-015) |
| Data | `revisions` |
| Configuration | Retention |
| Tests | nextgen_platform |
| Known limitations | Files created later are kept |
| Externalities | [EXT-008](EXTERNALITIES.md#ext-008), [EXT-013](EXTERNALITIES.md#ext-013), [EXT-024](EXTERNALITIES.md#ext-024), [EXT-037](EXTERNALITIES.md#ext-037) |
| Evidence | VERIFIED by tests and OBSERVED in code |

#### FEAT-031

**Trash.** List and permanently purge deleted files.

| Field | Value |
| --- | --- |
| Consumer | Users |
| Entry point | `GET`/`DELETE /trash` |
| Implementation | `crates/baper-server/src/routes/history.rs`: `list_trash`, `purge_trash` |
| Owning subsystem | [SYS-008](ARCHITECTURE.md#sys-008) |
| Depends on | [SYS-013](ARCHITECTURE.md#sys-013) |
| Data | `files` tombstones |
| Configuration | Retention |
| Tests | nextgen_platform |
| Known limitations | Loads all tombstones |
| Externalities | [EXT-024](EXTERNALITIES.md#ext-024), [EXT-031](EXTERNALITIES.md#ext-031) |
| Evidence | VERIFIED by tests and OBSERVED in code |

#### FEAT-032

**Server-side text diff.** Unified diff between two revisions.

| Field | Value |
| --- | --- |
| Consumer | Users |
| Entry point | `GET /v1/vaults/{id}/diff` |
| Implementation | `crates/baper-server/src/routes/history.rs`: `diff_revisions`, `compute_unified_diff` |
| Owning subsystem | [SYS-008](ARCHITECTURE.md#sys-008) |
| Depends on | [SYS-006](ARCHITECTURE.md#sys-006) |
| Data | `revisions` |
| Configuration | None |
| Tests | nextgen_platform |
| Known limitations | 1 MiB per file; very large diffs become a whole-file replacement |
| Externalities | [EXT-001](EXTERNALITIES.md#ext-001), [EXT-020](EXTERNALITIES.md#ext-020), [EXT-024](EXTERNALITIES.md#ext-024) |
| Evidence | VERIFIED by tests and OBSERVED in code |

### Collaboration and integrations

#### FEAT-033

**Inbox capture.** Create or append a note by API.

| Field | Value |
| --- | --- |
| Consumer | Integrations |
| Entry point | `POST /v1/vaults/{id}/inbox` |
| Implementation | `crates/baper-server/src/routes/tokens.rs`: `capture_inbox` |
| Owning subsystem | [SYS-011](ARCHITECTURE.md#sys-011) |
| Depends on | [FEAT-011](#feat-011), [SYS-007](ARCHITECTURE.md#sys-007) |
| Data | As commit |
| Configuration | None |
| Tests | nextgen_platform |
| Known limitations | Own copy of the commit logic |
| Externalities | [EXT-013](EXTERNALITIES.md#ext-013), [EXT-024](EXTERNALITIES.md#ext-024) |
| Evidence | VERIFIED by tests and OBSERVED in code |

#### FEAT-034

**Public share links.** Share a file or folder with password, expiry and view limit.

| Field | Value |
| --- | --- |
| Consumer | Users, anonymous recipients |
| Entry point | `/v1/vaults/{id}/shares*`, `/v1/shares/{token}*` |
| Implementation | `crates/baper-server/src/routes/shares.rs` |
| Owning subsystem | [SYS-011](ARCHITECTURE.md#sys-011) |
| Depends on | [SYS-006](ARCHITECTURE.md#sys-006), [SYS-018](ARCHITECTURE.md#sys-018) |
| Data | `vault_shares` |
| Configuration | None |
| Tests | nextgen_platform |
| Known limitations | A view limit counts listings, not downloads |
| Externalities | [EXT-004](EXTERNALITIES.md#ext-004), [EXT-006](EXTERNALITIES.md#ext-006), [EXT-014](EXTERNALITIES.md#ext-014), [EXT-020](EXTERNALITIES.md#ext-020), [EXT-024](EXTERNALITIES.md#ext-024), [EXT-031](EXTERNALITIES.md#ext-031) |
| Evidence | VERIFIED by tests and OBSERVED in code |

#### FEAT-035

**Vault webhooks.** Signed notification of changes.

| Field | Value |
| --- | --- |
| Consumer | Integrations |
| Entry point | `/v1/vaults/{id}/webhooks*` |
| Implementation | `crates/baper-server/src/routes/webhooks.rs`; `crates/baper-server/src/webhooks.rs`: `dispatch_vault_webhooks` |
| Owning subsystem | [SYS-011](ARCHITECTURE.md#sys-011) |
| Depends on | `curl`, DNS |
| Data | `vault_webhooks` |
| Configuration | `BAPER_SECRET_KEY` |
| Tests | nextgen_platform, SSRF unit tests |
| Known limitations | Lost after two retries or a restart |
| Externalities | [EXT-014](EXTERNALITIES.md#ext-014), [EXT-022](EXTERNALITIES.md#ext-022), [EXT-024](EXTERNALITIES.md#ext-024), [EXT-025](EXTERNALITIES.md#ext-025), [EXT-033](EXTERNALITIES.md#ext-033), [EXT-041](EXTERNALITIES.md#ext-041) |
| Evidence | VERIFIED by tests and OBSERVED in code |

#### FEAT-036

**Vault export.** Stream a ZIP or tar.zst archive.

| Field | Value |
| --- | --- |
| Consumer | Users |
| Entry point | `GET /v1/vaults/{id}/export` |
| Implementation | `crates/baper-server/src/routes/export.rs` |
| Owning subsystem | [SYS-011](ARCHITECTURE.md#sys-011) |
| Depends on | [SYS-006](ARCHITECTURE.md#sys-006) |
| Data | None |
| Configuration | None |
| Tests | nextgen_platform |
| Known limitations | One missing blob aborts the archive |
| Externalities | [EXT-014](EXTERNALITIES.md#ext-014), [EXT-024](EXTERNALITIES.md#ext-024), [EXT-038](EXTERNALITIES.md#ext-038) |
| Evidence | VERIFIED by tests and OBSERVED in code |

#### FEAT-037

**Realtime notifications.** Push changes, presence and repair requests.

| Field | Value |
| --- | --- |
| Consumer | Clients |
| Entry point | `GET /v1/ws` |
| Implementation | `crates/baper-server/src/routes/ws.rs`; `crates/baper-server/src/ws_hub.rs`: `WsHub` |
| Owning subsystem | [SYS-010](ARCHITECTURE.md#sys-010) |
| Depends on | [SYS-003](ARCHITECTURE.md#sys-003) |
| Data | None (in memory) |
| Configuration | `BAPER_MAX_WS_*` |
| Tests | hardening, resilience_e2e, error_management |
| Known limitations | One process only; no integration test for presence |
| Externalities | [EXT-033](EXTERNALITIES.md#ext-033) |
| Evidence | VERIFIED by tests and OBSERVED in code |

#### FEAT-038

**Reading handoff.** Continue on another device.

| Field | Value |
| --- | --- |
| Consumer | Users |
| Entry point | `/v1/vaults/{id}/handoff*` |
| Implementation | `crates/baper-server/src/routes/handoff.rs` |
| Owning subsystem | [SYS-009](ARCHITECTURE.md#sys-009) |
| Depends on | [SYS-005](ARCHITECTURE.md#sys-005) |
| Data | `handoff_devices`, `handoff_state` |
| Configuration | None |
| Tests | e2e_convergence, nextgen_platform |
| Known limitations | 64 KiB payload; legacy table still written |
| Externalities | [EXT-019](EXTERNALITIES.md#ext-019), [EXT-024](EXTERNALITIES.md#ext-024) |
| Evidence | VERIFIED by tests and OBSERVED in code |

#### FEAT-039

**Profile settings sync.** Synchronize user settings with conflict check.

| Field | Value |
| --- | --- |
| Consumer | Clients |
| Entry point | `GET`/`PUT /v1/profile/settings` |
| Implementation | `crates/baper-server/src/routes/profile.rs` |
| Owning subsystem | [SYS-009](ARCHITECTURE.md#sys-009) |
| Depends on | [SYS-005](ARCHITECTURE.md#sys-005) |
| Data | `profile_settings` |
| Configuration | None |
| Tests | unit test in lib.rs, nextgen_platform (token refusal) |
| Known limitations | 512 KiB |
| Externalities | None |
| Evidence | VERIFIED by tests and OBSERVED in code |

#### FEAT-040

**Shared index snapshots.** Share derived data such as search indexes.

| Field | Value |
| --- | --- |
| Consumer | Clients |
| Entry point | `/v1/vaults/{id}/snapshots/{kind}` |
| Implementation | `crates/baper-server/src/routes/snapshots.rs` |
| Owning subsystem | [SYS-009](ARCHITECTURE.md#sys-009) |
| Depends on | [SYS-006](ARCHITECTURE.md#sys-006) |
| Data | `vault_snapshots` |
| Configuration | None |
| Tests | e2e_convergence, nextgen_platform |
| Known limitations | None recorded |
| Externalities | [EXT-024](EXTERNALITIES.md#ext-024) |
| Evidence | VERIFIED by tests and OBSERVED in code |

#### FEAT-041

**Vault activity feed.** Show who changed what.

| Field | Value |
| --- | --- |
| Consumer | Vault members |
| Entry point | `GET /v1/vaults/{id}/activity` |
| Implementation | `crates/baper-server/src/routes/members.rs`: `vault_activity` |
| Owning subsystem | [SYS-009](ARCHITECTURE.md#sys-009) |
| Depends on | [SYS-007](ARCHITECTURE.md#sys-007) |
| Data | `changes`, `devices` |
| Configuration | None |
| Tests | nextgen_platform |
| Known limitations | Follows change compaction |
| Externalities | [EXT-002](EXTERNALITIES.md#ext-002), [EXT-024](EXTERNALITIES.md#ext-024) |
| Evidence | VERIFIED by tests and OBSERVED in code |

### Client library

#### FEAT-043

**Client encryption toolkit.** Key derivation, file, stream and path encryption.

| Field | Value |
| --- | --- |
| Consumer | Client applications |
| Entry point | Rust API `VaultKey` |
| Implementation | `crates/baper-sync-proto/src/e2ee.rs` |
| Owning subsystem | [SYS-016](ARCHITECTURE.md#sys-016) |
| Depends on | None |
| Data | None |
| Configuration | None |
| Tests | e2ee unit tests, e2e_convergence |
| Known limitations | Consumer not in this repository |
| Externalities | [EXT-026](EXTERNALITIES.md#ext-026) |
| Evidence | VERIFIED by tests and OBSERVED in code |

#### FEAT-044

**Merge toolkit.** Merge known JSON state files and text.

| Field | Value |
| --- | --- |
| Consumer | Client applications |
| Entry point | Rust API `merge_baper_state_json`, `merge_text_three_way` |
| Implementation | `crates/baper-sync-proto/src/merge.rs` |
| Owning subsystem | [SYS-016](ARCHITECTURE.md#sys-016) |
| Depends on | None |
| Data | None |
| Configuration | None |
| Tests | merge unit tests, e2e_convergence (JSON only) |
| Known limitations | Order-dependent for equal timestamps |
| Externalities | [EXT-020](EXTERNALITIES.md#ext-020), [EXT-026](EXTERNALITIES.md#ext-026), [EXT-042](EXTERNALITIES.md#ext-042) |
| Evidence | VERIFIED by tests and OBSERVED in code |

#### FEAT-045

**Retry policy toolkit.** Shared backoff and reconnect rules.

| Field | Value |
| --- | --- |
| Consumer | Client applications |
| Entry point | Rust API `RetryPolicy`, `ws_reconnect_delay` |
| Implementation | `crates/baper-sync-proto/src/retry.rs` |
| Owning subsystem | [SYS-016](ARCHITECTURE.md#sys-016) |
| Depends on | None |
| Data | None |
| Configuration | None |
| Tests | retry unit tests, resilience_e2e |
| Known limitations | Consumer not in this repository |
| Externalities | [EXT-026](EXTERNALITIES.md#ext-026) |
| Evidence | VERIFIED by tests and OBSERVED in code |

#### FEAT-046

**Client sync filter.** `.baperignore` and optional AI folder rules.

| Field | Value |
| --- | --- |
| Consumer | Client applications |
| Entry point | Rust API `SyncRules` |
| Implementation | `crates/baper-sync-proto/src/rules.rs`: `SyncRules` |
| Owning subsystem | [SYS-016](ARCHITECTURE.md#sys-016) |
| Depends on | None |
| Data | None |
| Configuration | None |
| Tests | rules unit tests, sync_rules_fixture |
| Known limitations | Consumer not in this repository |
| Externalities | [EXT-026](EXTERNALITIES.md#ext-026) |
| Evidence | VERIFIED by tests and OBSERVED in code |

### Administration and operations

#### FEAT-047

**Administration API.** Manage users, quotas, invites and maintenance.

| Field | Value |
| --- | --- |
| Consumer | Operators |
| Entry point | `/v1/admin/*` |
| Implementation | `crates/baper-server/src/routes/admin.rs`: `AdminAuth` |
| Owning subsystem | [SYS-015](ARCHITECTURE.md#sys-015) |
| Depends on | [SYS-013](ARCHITECTURE.md#sys-013), [SYS-003](ARCHITECTURE.md#sys-003) |
| Data | `admin_audit_log` |
| Configuration | `BAPER_ADMIN_TOKEN`, `BAPER_ADMIN_ALLOW` |
| Tests | nextgen_platform |
| Known limitations | GC and scrub endpoints have no direct test |
| Externalities | [EXT-007](EXTERNALITIES.md#ext-007), [EXT-016](EXTERNALITIES.md#ext-016), [EXT-020](EXTERNALITIES.md#ext-020), [EXT-024](EXTERNALITIES.md#ext-024), [EXT-028](EXTERNALITIES.md#ext-028) |
| Evidence | VERIFIED by tests and OBSERVED in code |

#### FEAT-048

**User administration CLI.** Create, suspend, delete and repair accounts.

| Field | Value |
| --- | --- |
| Consumer | Operators |
| Entry point | `baper-backend user ...` |
| Implementation | `crates/baper-server/src/main.rs`; `crates/baper-server/src/ops.rs`: `delete_user` |
| Owning subsystem | [SYS-001](ARCHITECTURE.md#sys-001) |
| Depends on | [SYS-003](ARCHITECTURE.md#sys-003) |
| Data | `users` and related |
| Configuration | Data directory access |
| Tests | error_management (partly), ops unit tests |
| Known limitations | CLI changes close open sockets at the next periodic session check; password on command line |
| Externalities | [EXT-004](EXTERNALITIES.md#ext-004), [EXT-041](EXTERNALITIES.md#ext-041) |
| Evidence | VERIFIED by tests and OBSERVED in code |

#### FEAT-049

**Garbage collection.** Remove expired history and unreferenced blobs.

| Field | Value |
| --- | --- |
| Consumer | Operators |
| Entry point | Scheduler, CLI `gc`, admin API |
| Implementation | `crates/baper-server/src/gc.rs`: `run_gc_with_s3` |
| Owning subsystem | [SYS-013](ARCHITECTURE.md#sys-013) |
| Depends on | [SYS-005](ARCHITECTURE.md#sys-005), [SYS-006](ARCHITECTURE.md#sys-006), [SYS-012](ARCHITECTURE.md#sys-012) |
| Data | Most tables |
| Configuration | `BAPER_AUTO_GC_HOURS`, `BAPER_RETENTION_DAYS` |
| Tests | hardening, chunked_blobs, protocol2 |
| Known limitations | Timer restarts at boot |
| Externalities | [EXT-010](EXTERNALITIES.md#ext-010), [EXT-011](EXTERNALITIES.md#ext-011), [EXT-018](EXTERNALITIES.md#ext-018), [EXT-030](EXTERNALITIES.md#ext-030), [EXT-031](EXTERNALITIES.md#ext-031) |
| Evidence | VERIFIED by tests and OBSERVED in code |

#### FEAT-050

**Blob scrubbing.** Detect and quarantine damaged blobs.

| Field | Value |
| --- | --- |
| Consumer | Operators |
| Entry point | Scheduler, CLI `blobs scrub`, admin API |
| Implementation | `crates/baper-server/src/scrub.rs`: `scrub_batch` |
| Owning subsystem | [SYS-013](ARCHITECTURE.md#sys-013) |
| Depends on | [SYS-010](ARCHITECTURE.md#sys-010), alerts |
| Data | Blob files, `.quarantine/` |
| Configuration | `BAPER_SCRUB_BLOBS_PER_HOUR` |
| Tests | nextgen_platform, scrub unit test |
| Known limitations | Repair depends on a client re-uploading |
| Externalities | None |
| Evidence | VERIFIED by tests and OBSERVED in code |

#### FEAT-051

**Online backup.** Database and incremental blob backup with retention and hook.

| Field | Value |
| --- | --- |
| Consumer | Operators |
| Entry point | Scheduler, CLI `backup` |
| Implementation | `crates/baper-server/src/backup.rs`: `run_backup`; `crates/baper-server/src/ops.rs`: `run_backup_hook` |
| Owning subsystem | [SYS-014](ARCHITECTURE.md#sys-014) |
| Depends on | [SYS-005](ARCHITECTURE.md#sys-005), [SYS-006](ARCHITECTURE.md#sys-006) |
| Data | Backup directory |
| Configuration | `BAPER_AUTO_BACKUP_HOURS` (0 in code), `BAPER_BACKUP_*` |
| Tests | backup_restore, nextgen_platform, unit tests |
| Known limitations | Same host by default; hook failure not alerted |
| Externalities | [EXT-011](EXTERNALITIES.md#ext-011), [EXT-012](EXTERNALITIES.md#ext-012), [EXT-018](EXTERNALITIES.md#ext-018), [EXT-022](EXTERNALITIES.md#ext-022), [EXT-027](EXTERNALITIES.md#ext-027), [EXT-030](EXTERNALITIES.md#ext-030), [EXT-040](EXTERNALITIES.md#ext-040) |
| Evidence | VERIFIED by tests and OBSERVED in code |

#### FEAT-052

**Restore drill.** Prove that a backup restores.

| Field | Value |
| --- | --- |
| Consumer | Operators |
| Entry point | CLI `restore-drill`; `deploy/restore-drill.sh` |
| Implementation | `crates/baper-server/src/backup.rs`: `restore_drill` |
| Owning subsystem | [SYS-014](ARCHITECTURE.md#sys-014) |
| Depends on | [SYS-005](ARCHITECTURE.md#sys-005), [SYS-006](ARCHITECTURE.md#sys-006) |
| Data | Scratch directory |
| Configuration | Backup directory |
| Tests | backup_restore, unit tests |
| Known limitations | Script not executed here |
| Externalities | [EXT-040](EXTERNALITIES.md#ext-040) |
| Evidence | VERIFIED by tests and OBSERVED in code |

#### FEAT-053

**Diagnostics.** Check integrity and summarise status.

| Field | Value |
| --- | --- |
| Consumer | Operators |
| Entry point | CLI `doctor`, `status`; admin API |
| Implementation | `crates/baper-server/src/ops.rs`: `run_doctor`, `run_status` |
| Owning subsystem | [SYS-013](ARCHITECTURE.md#sys-013) |
| Depends on | [SYS-005](ARCHITECTURE.md#sys-005), [SYS-006](ARCHITECTURE.md#sys-006) |
| Data | Opening applies migrations |
| Configuration | None |
| Tests | nextgen_platform, ops unit tests |
| Known limitations | Write check is shallow |
| Externalities | [EXT-029](EXTERNALITIES.md#ext-029) |
| Evidence | VERIFIED by tests and OBSERVED in code |

#### FEAT-054

**Secret key rotation.** Re-encrypt stored secrets.

| Field | Value |
| --- | --- |
| Consumer | Operators |
| Entry point | CLI `rekey-secrets` |
| Implementation | `crates/baper-server/src/security.rs`: `rekey_secrets_at_rest` |
| Owning subsystem | [SYS-003](ARCHITECTURE.md#sys-003) |
| Depends on | [SYS-005](ARCHITECTURE.md#sys-005) |
| Data | `users`, `vault_webhooks` |
| Configuration | `BAPER_SECRET_KEY`, `BAPER_PREVIOUS_SECRET_KEYS` |
| Tests | nextgen_platform, security unit tests |
| Known limitations | Caddy template does not pass the key |
| Externalities | [EXT-016](EXTERNALITIES.md#ext-016), [EXT-017](EXTERNALITIES.md#ext-017), [EXT-041](EXTERNALITIES.md#ext-041) |
| Evidence | VERIFIED by tests and OBSERVED in code |

#### FEAT-055

**Blob format conversion.** Prepare data for older binaries.

| Field | Value |
| --- | --- |
| Consumer | Operators |
| Entry point | CLI `blobs downgrade-raw`, `blobs materialize-virtual` |
| Implementation | `crates/baper-server/src/ops.rs`: `downgrade_raw_blobs`, `materialize_virtual_blobs` |
| Owning subsystem | [SYS-013](ARCHITECTURE.md#sys-013) |
| Depends on | [SYS-006](ARCHITECTURE.md#sys-006) |
| Data | Blob files |
| Configuration | None |
| Tests | backup_restore, nextgen_platform |
| Known limitations | Rollback tool only |
| Externalities | [EXT-021](EXTERNALITIES.md#ext-021) |
| Evidence | VERIFIED by tests and OBSERVED in code |

#### FEAT-056

**Excluded-path purge.** Remove files that should never have synced.

| Field | Value |
| --- | --- |
| Consumer | Operators |
| Entry point | CLI `purge-excluded` |
| Implementation | `crates/baper-server/src/ops.rs`: `purge_excluded` |
| Owning subsystem | [SYS-013](ARCHITECTURE.md#sys-013) |
| Depends on | [SYS-016](ARCHITECTURE.md#sys-016) |
| Data | `files`, `changes`, `revisions` |
| Configuration | None |
| Tests | backup_restore |
| Known limitations | Skips encrypted vaults |
| Externalities | [EXT-013](EXTERNALITIES.md#ext-013) |
| Evidence | VERIFIED by tests and OBSERVED in code |

#### FEAT-057

**Metrics and alert rules.** Prometheus metrics and sample alerts.

| Field | Value |
| --- | --- |
| Consumer | Operators |
| Entry point | `GET /metrics`; `deploy/alerts.yml` |
| Implementation | `crates/baper-server/src/metrics.rs`: `Metrics` |
| Owning subsystem | [SYS-015](ARCHITECTURE.md#sys-015) |
| Depends on | External Prometheus |
| Data | None (in memory) |
| Configuration | `BAPER_METRICS_TOKEN`, `BAPER_METRICS_ALLOW` |
| Tests | security, error_management, unit tests |
| Known limitations | CLI runs are not visible; Prometheus is not included |
| Externalities | [EXT-016](EXTERNALITIES.md#ext-016), [EXT-020](EXTERNALITIES.md#ext-020), [EXT-027](EXTERNALITIES.md#ext-027) |
| Evidence | VERIFIED by tests and OBSERVED in code |

#### FEAT-058

**Abuse protection.** Rate, login, concurrency and time limits.

| Field | Value |
| --- | --- |
| Consumer | All callers |
| Entry point | Middleware |
| Implementation | `crates/baper-server/src/rate_limit.rs`: `RateLimiter`, `LoginGuard`; `crates/baper-server/src/http_errors.rs` |
| Owning subsystem | [SYS-018](ARCHITECTURE.md#sys-018) |
| Depends on | [SYS-005](ARCHITECTURE.md#sys-005) |
| Data | `login_guard_state`, `login_trusted_pairs` |
| Configuration | TOML thresholds, `BAPER_TRUSTED_PROXIES` |
| Tests | security, error_management, unit tests |
| Known limitations | Process-local; several thresholds only in TOML |
| Externalities | [EXT-015](EXTERNALITIES.md#ext-015), [EXT-017](EXTERNALITIES.md#ext-017), [EXT-018](EXTERNALITIES.md#ext-018), [EXT-027](EXTERNALITIES.md#ext-027), [EXT-032](EXTERNALITIES.md#ext-032), [EXT-033](EXTERNALITIES.md#ext-033) |
| Evidence | VERIFIED by tests and OBSERVED in code |

#### FEAT-059

**Deployment and rollback.** Replace the container with health check and rollback.

| Field | Value |
| --- | --- |
| Consumer | Operators |
| Entry point | `deploy/deploy.sh`, `deploy/rollback.sh`, compose files, systemd unit |
| Implementation | `deploy/` |
| Owning subsystem | [SYS-017](ARCHITECTURE.md#sys-017) |
| Depends on | Docker, registry |
| Data | Backups, image tags |
| Configuration | Environment file |
| Tests | `deploy/tests/deploy_test.sh` |
| Known limitations | Tested with stubbed Docker only |
| Externalities | [EXT-016](EXTERNALITIES.md#ext-016), [EXT-025](EXTERNALITIES.md#ext-025), [EXT-027](EXTERNALITIES.md#ext-027), [EXT-029](EXTERNALITIES.md#ext-029), [EXT-036](EXTERNALITIES.md#ext-036), [EXT-039](EXTERNALITIES.md#ext-039) |
| Evidence | OBSERVED in files |

#### FEAT-060

**Host monitoring and offsite copy.** Check service, disk, certificate and backup age; copy offsite.

| Field | Value |
| --- | --- |
| Consumer | Operators |
| Entry point | `deploy/monitor.sh`, `deploy/offsite-backup.sh` |
| Implementation | `deploy/` |
| Owning subsystem | [SYS-017](ARCHITECTURE.md#sys-017) |
| Depends on | cron, rclone or restic |
| Data | Offsite target |
| Configuration | Environment file |
| Tests | None |
| Known limitations | Needs manual scheduling |
| Externalities | [EXT-012](EXTERNALITIES.md#ext-012), [EXT-025](EXTERNALITIES.md#ext-025), [EXT-036](EXTERNALITIES.md#ext-036) |
| Evidence | OBSERVED in files |

#### FEAT-061

**SSH hardening helper.** Audit or apply host SSH settings.

| Field | Value |
| --- | --- |
| Consumer | Operators |
| Entry point | `deploy/harden-ssh.sh` |
| Implementation | `deploy/harden-ssh.sh` |
| Owning subsystem | [SYS-017](ARCHITECTURE.md#sys-017) |
| Depends on | Debian or Ubuntu |
| Data | Host files |
| Configuration | Flags |
| Tests | None |
| Known limitations | Audit by default; never executed here |
| Externalities | [EXT-025](EXTERNALITIES.md#ext-025) |
| Evidence | OBSERVED in files |

#### FEAT-062

**Continuous integration and image release.** Verify and publish container images.

| Field | Value |
| --- | --- |
| Consumer | Developers |
| Entry point | `.github/workflows/ci.yml`, `.github/workflows/release.yml` |
| Implementation | `.github/workflows/` |
| Owning subsystem | [SYS-017](ARCHITECTURE.md#sys-017) |
| Depends on | GitHub Actions, GHCR |
| Data | Registry |
| Configuration | Repository token |
| Tests | Formatter, linter and tests repeated locally; workflow not run |
| Known limitations | Image build, audit and shell checks not repeated |
| Externalities | [EXT-023](EXTERNALITIES.md#ext-023), [EXT-035](EXTERNALITIES.md#ext-035) |
| Evidence | OBSERVED in files |

#### FEAT-063

**Structured errors and request IDs.** Stable error codes and correlated logs.

| Field | Value |
| --- | --- |
| Consumer | Clients, operators |
| Entry point | All responses |
| Implementation | `crates/baper-server/src/error.rs`: `AppError`; `crates/baper-server/src/request_id.rs`; `crates/baper-server/src/http_errors.rs` |
| Owning subsystem | [SYS-002](ARCHITECTURE.md#sys-002) |
| Depends on | [SYS-016](ARCHITECTURE.md#sys-016) `ErrorCode` |
| Data | None |
| Configuration | `BAPER_LOG_JSON` |
| Tests | error_management, wire_fixtures, unit tests |
| Known limitations | None recorded |
| Externalities | [EXT-043](EXTERNALITIES.md#ext-043) |
| Evidence | VERIFIED by tests and OBSERVED in code |

## Traceability gaps

The detail tables above trace each feature. These links are missing:

| Missing link | Features |
| --- | --- |
| Consumer not identifiable in this repository | All client-facing features; most clearly [FEAT-043](#feat-043) to [FEAT-046](#feat-046) |
| No behavioural test | [FEAT-059](#feat-059), [FEAT-060](#feat-060), [FEAT-061](#feat-061) |
| No test with the real external system | [FEAT-009](#feat-009) browser, [FEAT-027](#feat-027) bucket, [FEAT-006](#feat-006) mail relay, [FEAT-035](#feat-035) public receiver |
| No decision record | All features |

## Feature gaps

| Gap | Result | Reference |
| --- | --- | --- |
| Implemented without an entry point | None among features; unused helper functions only | [EXT-017](EXTERNALITIES.md#ext-017) |
| Interface elements without behaviour | Not applicable: this repository has no user interface | None |
| Backend functionality without an identifiable consumer | Client usage of every API is UNKNOWN; client toolkit has no caller here | [EXT-026](EXTERNALITIES.md#ext-026) |
| Missing persistence | Webhook delivery queue, S3 retry queue, scheduler times | [EXT-033](EXTERNALITIES.md#ext-033), [EXT-010](EXTERNALITIES.md#ext-010), [EXT-011](EXTERNALITIES.md#ext-011) |
| Incomplete authorization | Path-restricted tokens; credential revocation | [EXT-002](EXTERNALITIES.md#ext-002), [EXT-004](EXTERNALITIES.md#ext-004) |
| Without meaningful tests | Deployment scripts; WebSocket presence; admin GC and scrub endpoints | [EXT-025](EXTERNALITIES.md#ext-025) |
| Documented but not fully present | S3 as a space-saving tier; exact rewind; an environment override for every setting | [EXT-009](EXTERNALITIES.md#ext-009), [EXT-008](EXTERNALITIES.md#ext-008), [EXT-015](EXTERNALITIES.md#ext-015) |
| Present but missing from the README settings table | Eight environment variables | [EXT-015](EXTERNALITIES.md#ext-015) |
| Available only in demonstration environments | None found | None |
| Dependent on infrastructure not provided | S3 bucket, mail relay, Prometheus, offsite target | [EXT-009](EXTERNALITIES.md#ext-009), [EXT-012](EXTERNALITIES.md#ext-012), [EXT-016](EXTERNALITIES.md#ext-016) |

## Critical user journeys

Journeys are reconstructed from the API and tests. Steps inside client applications are not visible here.

### Sign in and first synchronization

- **Start:** an account exists, created by invitation or the command line.
- **Capabilities:** [FEAT-001](#feat-001), [FEAT-002](#feat-002), [FEAT-012](#feat-012), [FEAT-014](#feat-014), [FEAT-022](#feat-022).
- **Expected outcome:** the device holds a token and every current file.
- **Observed implementation:** capability check, login, vault list, manifest, then blob downloads by hash.
- **Failure conditions:** lockout after repeated failures; second factor required; missing blob returns 404.
- **Verification:** integration tests passed.
- **Uncertainty:** actual client behaviour.

### Edit and synchronize between devices

- **Start:** two devices share a vault.
- **Capabilities:** [FEAT-016](#feat-016), [FEAT-017](#feat-017), [FEAT-019](#feat-019), [FEAT-022](#feat-022), [FEAT-037](#feat-037), [FEAT-044](#feat-044).
- **Expected outcome:** both devices converge without silent loss.
- **Observed implementation:** upload missing blobs, commit with base revisions, notify other devices, fetch changes. A conflict returns 409 and the client merges.
- **Failure conditions:** quota exceeded, conflict, busy database. Chunked uploads no longer block the vault ([EXT-003](EXTERNALITIES.md#ext-003), fixed).
- **Verification:** `two_devices_converge_with_rename_json_merge_and_head_seq` and the `resilience_e2e` tests passed.
- **Uncertainty:** whether clients use chunked uploads and handle every error.

### Recover from a mistake

- **Start:** a file or folder was changed or deleted within the retention period.
- **Capabilities:** [FEAT-015](#feat-015), [FEAT-029](#feat-029), [FEAT-030](#feat-030), [FEAT-031](#feat-031), [FEAT-032](#feat-032).
- **Expected outcome:** earlier content becomes current again.
- **Observed implementation:** restoring creates a new revision, so history is kept. Rewind does not remove later files ([EXT-008](EXTERNALITIES.md#ext-008)).
- **Failure conditions:** retention expired; the diff endpoint could stop the server before [EXT-001](EXTERNALITIES.md#ext-001) was fixed.
- **Verification:** integration tests passed; both defects were reproduced separately.
- **Uncertainty:** the intended meaning of rewind.

### Recover a compromised or forgotten account

- **Start:** the user cannot sign in or suspects misuse.
- **Capabilities:** [FEAT-004](#feat-004), [FEAT-005](#feat-005), [FEAT-006](#feat-006), [FEAT-008](#feat-008), [FEAT-009](#feat-009).
- **Expected outcome:** the user regains control and others lose access.
- **Observed implementation:** a reset revokes devices, tokens, pairings, passkeys and share links ([EXT-004](EXTERNALITIES.md#ext-004)).
- **Failure conditions:** no mail command configured, in which case an operator must issue the token.
- **Verification:** tests cover reset and revocation, including passkeys.
- **Uncertainty:** whether passkeys are used.

### Share with someone who has no account

- **Start:** the vault holds a file to share.
- **Capabilities:** [FEAT-034](#feat-034).
- **Expected outcome:** the recipient opens the file within the limits that were set.
- **Observed implementation:** password, expiry, view limit, listing and download work ([EXT-006](EXTERNALITIES.md#ext-006), fixed).
- **Failure conditions:** wrong password, expired, revoked or used-up link.
- **Verification:** integration tests passed; the limit defect was reproduced.
- **Uncertainty:** how clients present encrypted shares.

### Operate, back up and upgrade the server

- **Start:** one host runs the container.
- **Capabilities:** [FEAT-051](#feat-051), [FEAT-052](#feat-052), [FEAT-053](#feat-053), [FEAT-057](#feat-057), [FEAT-059](#feat-059), [FEAT-060](#feat-060).
- **Expected outcome:** a new version runs, or the previous one returns, and a usable backup exists.
- **Observed implementation:** `deploy.sh` pulls an image, tags the old one, makes a backup, replaces the container, checks readiness and rolls back on failure.
- **Failure conditions:** a full disk may not be noticed by readiness ([EXT-029](EXTERNALITIES.md#ext-029)); backups may stay on the same host ([EXT-012](EXTERNALITIES.md#ext-012)).
- **Verification:** backup and drill commands passed in tests; scripts were only read.
- **Uncertainty:** the state of the live server.

## Maintenance contract

1. Add a feature with the next free `FEAT` number. Never reuse the number of a removed feature; set its implementation status to REMOVED and keep the entry.
2. Update the entry in the same change that alters behaviour, entry points, storage, configuration or tests.
3. Judge each status dimension separately. Raise verification only for tests that were actually run, and record the commit.
4. Set APPROVED, ACTIVE or CONFIRMED USAGE only with a link to evidence.
5. Every feature names exactly one owning subsystem that exists in [ARCHITECTURE.md](ARCHITECTURE.md).
6. When a limitation costs time or creates risk, record it in [EXTERNALITIES.md](EXTERNALITIES.md) and link it here.
7. Check that new or removed protocol flags match `SERVER_FEATURES`.
