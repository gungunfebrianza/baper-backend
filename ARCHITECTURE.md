# Architecture

Related documents: [FEATURES.md](FEATURES.md), [EXTERNALITIES.md](EXTERNALITIES.md)

## Executive summary

**Purpose.** `baper-backend` is a self-hosted synchronization server for Baper, a local-first notes and document application. It stores vault contents, orders changes, detects conflicts, notifies devices, keeps history and makes backups. Vaults may be end-to-end encrypted, in which case the server holds only ciphertext.

**Users.** Baper client applications acting for people, integrations using tokens, recipients of share links, and the operator of the server.

**Style.** A modular monolith: one Rust process, one SQLite database, one content-addressed file store. A second crate holds the protocol shared with clients.

**Maturity.** Feature-rich and well tested for its age, but young: the history covers 2026-12-12 to 2026-12-26, the version is 0.1.0 and no release tag exists. Passing checks did not prevent the defects in [EXTERNALITIES.md](EXTERNALITIES.md).

**Main characteristics**

- Commits are atomic and use optimistic revision checks.
- File contents are written before the metadata that refers to them.
- SQLite is the source of truth; push messages are only hints.
- All coordination happens inside one process, so only one instance may run.

**Significant uncertainties.** The behaviour of client applications, the configuration and version of any live server, real usage, and performance with large vaults are UNKNOWN.

## Document control

| Item | Value |
| --- | --- |
| Investigation date | 2027-01-02 |
| Baseline commit | `7052d55a99e2ebee03bf82373907bd64281e4703` (branch `main`, clean working tree) |
| Scope | Server crate, protocol crate, migrations, tests, deployment files, workflows, documentation and Git history |
| Exclusions | Client applications, production hosts, binary image assets |
| Known limitations | Production systems, client applications, GitHub workflow runs and real S3, mail or browser integrations were not accessed |

### Evidence classes

| Class | Meaning in these documents |
| --- | --- |
| VERIFIED | Confirmed by running code or by a mechanical check during this investigation |
| OBSERVED | Read directly in the source, configuration or documentation |
| INFERRED | Concluded from observations, not confirmed directly |
| SUSPECTED | Plausible, needs a test |
| UNKNOWN | Cannot be established from the available evidence |
| CONTRADICTED | Two sources disagree |

### How to read this document

| View | Where |
| --- | --- |
| Current architecture | All sections, unless marked otherwise |
| Intended architecture | [Intended architecture](#intended-architecture), from the README, runbook and blog |
| Inferred architecture | Statements marked INFERRED |
| Recommended architecture | [Recommended architecture](#recommended-architecture) only |

### Checks performed

| Check | Result |
| --- | --- |
| `cargo fmt --all -- --check` | Passed |
| `cargo clippy --workspace --all-targets --locked --offline -- -D warnings` | Passed |
| `cargo test --workspace --locked --offline` | 174 passed, 0 failed at the baseline; 183 passed after Phase 1, 238 after Phase 2, 248 after the Phase 3 items |
| Temporary probes for suspected defects | Eight defects reproduced; see the [recipes](EXTERNALITIES.md#reproduction-recipes) |
| `cargo audit`, `shellcheck`, container build, compose validation | Not run: tools not installed |

All commands ran on Windows in a clone outside the repository. Both crates, all migrations, scripts and workflows were examined. Long test bodies, wire type definitions and the blog were read selectively; images were not examined.

## System context

| Actor or system | Relation | Trust |
| --- | --- | --- |
| Client application | HTTPS and WebSocket with device tokens | Authenticated, input untrusted |
| Integration | Scoped token, inbox, webhooks | Limited by vault, role and path |
| Share recipient | Public link, optional password | Anonymous |
| Operator | CLI, admin API, scripts | Full access to host and data |
| Reverse proxy (nginx or Caddy) | TLS and client address | Trusted by address range |
| S3-compatible storage | Optional replica | Trusted with stored blobs |
| Mail command, alert receiver, webhook receivers | Outbound only | Untrusted responses |
| GitHub Actions and GHCR | Build and image supply | Trusted supply chain |

```mermaid
flowchart LR
    client[Client applications] -->|HTTPS, WebSocket| proxy[Reverse proxy]
    integration[Integrations] -->|Scoped tokens| proxy
    guest[Share recipients] -->|Public links| proxy
    proxy --> server[baper-backend]
    operator[Operator] -->|CLI, scripts| server
    server --> data[(SQLite and blob files)]
    server -.->|optional| s3[S3-compatible storage]
    server -.->|optional| mail[Mail command]
    server -.->|optional| hooks[Webhook and alert receivers]
    prometheus[Prometheus, not included] -.->|scrape| server
```

**System boundary.** This repository contains the server, the shared protocol crate and deployment tools. Client applications are outside.

**Trust boundaries.** They lie at the proxy, at the authentication extractors, at the vault role check, and at outbound requests, where webhook targets in private networks are refused.

**Data ownership.** A vault belongs to one user; members receive roles. Blob files are stored once for the whole server, and `vault_blobs` records which vault may see each one. In encrypted vaults only clients hold the keys.

## Technology stack

Versions are the resolved versions in `Cargo.lock`. Constraints are in `Cargo.toml`.

| Technology | Version | Purpose | Evidence | Criticality | Known limitations |
| --- | --- | --- | --- | --- | --- |
| Rust | Edition 2021 | Language | `Cargo.toml` | Essential | Checked locally with 1.100.1 |
| tokio | 1.54.1 | Async runtime | `Cargo.lock` | Essential | Blocking work uses a bounded pool |
| axum | 0.8.9 | HTTP and WebSocket | `Cargo.lock` | Essential | None recorded |
| tower-http | 0.6.11 | CORS, tracing, limits, panic handling | `Cargo.lock` | High | None recorded |
| tower | 0.5.3 | Test helper only | `Cargo.lock` | Low | [EXT-023](EXTERNALITIES.md#ext-023) |
| rusqlite, bundled SQLite | 0.41.1 | Database | `Cargo.lock` | Essential | One writer; [EXT-044](EXTERNALITIES.md#ext-044) |
| zstd | 0.13.6 | Blob and response compression | `Cargo.lock` | Essential | None recorded |
| sha2 | 0.10.9 | Content addresses and token hashes | `Cargo.lock` | Essential | None recorded |
| argon2 | 0.5.3 | Password hashing and key derivation | `Cargo.lock` | Essential | Concurrency is capped |
| chacha20poly1305 | 0.10.1 | Encryption of secrets and client data | `Cargo.lock` | Essential | Stored secrets are encrypted only with a configured key |
| p256, ed25519-dalek | 0.13.2, 2.2.0 | Passkey signatures | `Cargo.lock` | Medium | None recorded |
| hmac, sha1 | 0.12.1, 0.10.7 | TOTP, webhook and S3 signatures | `Cargo.lock` | Medium | SHA-1 is required by common TOTP applications |
| clap | 4.6.10 | Command line | `Cargo.lock` | High | None recorded |
| toml | 0.8.23 | Configuration file | `Cargo.lock` | High | None recorded |
| serde, serde_json | 1.0.230, 1.0.157 | Wire formats | `Cargo.lock` | Essential | None recorded |
| tracing | 0.1.44 | Logs | `Cargo.lock` | High | None recorded |
| mimalloc | 0.1.52 | Memory allocator, optional feature | `Cargo.lock` | Low | Benefit claimed in comments, not measured here |
| `curl`, `/bin/sh` | From the host or image | Outbound HTTP, hooks, mail | `deploy/Dockerfile` | Medium | [EXT-022](EXTERNALITIES.md#ext-022) |
| Docker, Compose | Not pinned | Deployment | `deploy/` | High | Linux amd64 image only |

Two known advisories are ignored with a written justification in `.cargo/audit.toml`.

## Repository structure

| Path | Why it exists and what it owns | Used by | Depends on | Cohesion |
| --- | --- | --- | --- | --- |
| `crates/baper-sync-proto/` | Rules and types that server and clients must share | Server; external clients | No workspace crate | Good; contains both wire types and client tools |
| `crates/baper-server/src/` | Domain services: storage, security, maintenance | Routes, CLI | Protocol crate | Mixed; core modules form a cycle ([EXT-043](EXTERNALITIES.md#ext-043)) |
| `crates/baper-server/src/routes/` | HTTP handlers and much domain logic | `build_router` | Domain modules, other routes | Mixed; transactions live in handlers ([EXT-013](EXTERNALITIES.md#ext-013)) |
| `crates/baper-server/migrations/` | Ordered schema history | `db.rs` | SQLite | Good |
| `crates/baper-server/tests/integration/` | Tests against the real router | CI | Server crate | Uneven ([EXT-024](EXTERNALITIES.md#ext-024)) |
| `deploy/` | Image, compose files, proxy examples, host scripts, runbook | Operators, CI | Docker, host tools | Good; has operator-specific values ([EXT-036](EXTERNALITIES.md#ext-036)) |
| `.github/workflows/` | Verification and image release | GitHub | `deploy/Dockerfile` | Good |
| `docs/blog/` | Public explanation of the design | Readers | None | Good; not a specification |

The server crate has 21,157 source lines. `blobs.rs`, `routes/sync.rs`, `main.rs`, `ops.rs` and `lib.rs` each exceed 1,000 lines, including inline tests.

## Subsystem registry

Source paths without a directory are in `crates/baper-server/src/`. Each feature has exactly one owning subsystem.

| ID | Subsystem | Features | Findings |
| --- | --- | --- | --- |
| [SYS-001](#sys-001) | Process and command line | 1 | 3 |
| [SYS-002](#sys-002) | HTTP surface and errors | 2 | 4 |
| [SYS-003](#sys-003) | Identity and access | 11 | 9 |
| [SYS-004](#sys-004) | Configuration and shared state | 0 | 4 |
| [SYS-005](#sys-005) | Database | 0 | 6 |
| [SYS-006](#sys-006) | Blob storage and transfer | 5 | 9 |
| [SYS-007](#sys-007) | Synchronization engine | 8 | 8 |
| [SYS-008](#sys-008) | History and restore | 4 | 8 |
| [SYS-009](#sys-009) | Vaults and per-user data | 8 | 3 |
| [SYS-010](#sys-010) | Realtime hub | 1 | 2 |
| [SYS-011](#sys-011) | Sharing and integrations | 4 | 10 |
| [SYS-012](#sys-012) | Object storage replica | 1 | 5 |
| [SYS-013](#sys-013) | Maintenance | 5 | 13 |
| [SYS-014](#sys-014) | Backup and restore drill | 2 | 7 |
| [SYS-015](#sys-015) | Metrics and administration API | 2 | 4 |
| [SYS-016](#sys-016) | Shared protocol library | 4 | 4 |
| [SYS-017](#sys-017) | Delivery and host operations | 4 | 8 |
| [SYS-018](#sys-018) | Abuse protection | 1 | 6 |

### SYS-001

**Process and command line.** Start the server, schedulers and shutdown; run operator commands.

| Field | Value |
| --- | --- |
| Paths | `crates/baper-server/src/main.rs` |
| Entry points | `baper-backend` (`serve` by default) |
| Public interfaces | CLI subcommands, exit codes 0 to 4 |
| Dependencies | [SYS-002](#sys-002), [SYS-004](#sys-004), [SYS-013](#sys-013), [SYS-014](#sys-014), [SYS-003](#sys-003) |
| Consumers | Operators, containers |
| State and persistence | None; owns schedule timers in memory |
| Failure behaviour | Errors map to exit codes; shutdown drains for up to 15 s |
| Recovery | Restart |
| Features | [FEAT-048](FEATURES.md#feat-048) |
| Externalities | [EXT-011](EXTERNALITIES.md#ext-011), [EXT-032](EXTERNALITIES.md#ext-032), [EXT-041](EXTERNALITIES.md#ext-041) |
| Evidence and confidence | OBSERVED in code, HIGH |

### SYS-002

**HTTP surface and errors.** Routes, middleware order, error format, health.

| Field | Value |
| --- | --- |
| Paths | `lib.rs`, `http_errors.rs`, `request_id.rs`, `error.rs` |
| Entry points | `build_router` |
| Public interfaces | HTTP JSON and binary API |
| Dependencies | All route modules |
| Consumers | Clients, probes |
| State and persistence | None |
| Failure behaviour | Panics become JSON 500; overload 503; timeout on JSON routes |
| Recovery | Client retry |
| Features | [FEAT-001](FEATURES.md#feat-001), [FEAT-063](FEATURES.md#feat-063) |
| Externalities | [EXT-023](EXTERNALITIES.md#ext-023), [EXT-028](EXTERNALITIES.md#ext-028), [EXT-029](EXTERNALITIES.md#ext-029), [EXT-043](EXTERNALITIES.md#ext-043) |
| Evidence and confidence | OBSERVED in code, HIGH |

### SYS-003

**Identity and access.** Accounts, sessions, factors, tokens, roles, security events, stored-secret encryption.

| Field | Value |
| --- | --- |
| Paths | `auth.rs`, `security.rs`, `totp.rs`, `routes/auth.rs`, `routes/account.rs`, `routes/webauthn.rs`, `routes/pairing.rs`, `routes/tokens.rs` |
| Entry points | Extractors `AuthContext`, `ScopedAuth`; `/v1/auth/*` |
| Public interfaces | Extractors, `verify_vault_role`, `check_scope` |
| Dependencies | [SYS-005](#sys-005), [SYS-018](#sys-018), [SYS-010](#sys-010) |
| Consumers | Every authenticated route |
| State and persistence | `users`, `devices`, `api_tokens`, `webauthn_*`, `device_pairings`, `password_resets`, `totp_recovery_codes`, `security_events`, `invites` |
| Failure behaviour | Rejects by default; tokens are refused unless a handler opts in |
| Recovery | Password reset, CLI repair, key rotation |
| Features | [FEAT-002](FEATURES.md#feat-002), [FEAT-003](FEATURES.md#feat-003), [FEAT-004](FEATURES.md#feat-004), [FEAT-005](FEATURES.md#feat-005), [FEAT-006](FEATURES.md#feat-006), [FEAT-007](FEATURES.md#feat-007), [FEAT-008](FEATURES.md#feat-008), [FEAT-009](FEATURES.md#feat-009), [FEAT-010](FEATURES.md#feat-010), [FEAT-011](FEATURES.md#feat-011), [FEAT-054](FEATURES.md#feat-054) |
| Externalities | [EXT-002](EXTERNALITIES.md#ext-002), [EXT-004](EXTERNALITIES.md#ext-004), [EXT-014](EXTERNALITIES.md#ext-014), [EXT-017](EXTERNALITIES.md#ext-017), [EXT-020](EXTERNALITIES.md#ext-020), [EXT-024](EXTERNALITIES.md#ext-024), [EXT-034](EXTERNALITIES.md#ext-034), [EXT-041](EXTERNALITIES.md#ext-041), [EXT-043](EXTERNALITIES.md#ext-043) |
| Evidence and confidence | OBSERVED in code, HIGH |

### SYS-004

**Configuration and shared state.** Load settings; build `AppState`.

| Field | Value |
| --- | --- |
| Paths | `config.rs`, `state.rs`, `config.example.toml` |
| Entry points | `ServerConfig::load`, `AppState::open` |
| Public interfaces | `ServerConfig`, `AppState` |
| Dependencies | [SYS-005](#sys-005), [SYS-006](#sys-006), [SYS-012](#sys-012) |
| Consumers | All server modules |
| State and persistence | Settings (immutable after start) |
| Failure behaviour | Missing file stops start; invalid numbers are ignored |
| Recovery | Correct and restart |
| Features | None; supports all features |
| Externalities | [EXT-015](EXTERNALITIES.md#ext-015), [EXT-016](EXTERNALITIES.md#ext-016), [EXT-035](EXTERNALITIES.md#ext-035), [EXT-043](EXTERNALITIES.md#ext-043) |
| Evidence and confidence | OBSERVED in code, HIGH |

### SYS-005

**Database.** One writer, several readers, migrations, online copy.

| Field | Value |
| --- | --- |
| Paths | `db.rs`, `crates/baper-server/migrations/` |
| Entry points | `Db::open` |
| Public interfaces | `run`, `run_read`, `with_conn`, `with_read_conn`, `backup_to` |
| Dependencies | SQLite |
| Consumers | All stateful subsystems |
| State and persistence | Database file and schema |
| Failure behaviour | Busy becomes 503; poisoned lock blocks writes |
| Recovery | Restart; restore backup |
| Features | None; supports all features |
| Externalities | [EXT-005](EXTERNALITIES.md#ext-005), [EXT-031](EXTERNALITIES.md#ext-031), [EXT-033](EXTERNALITIES.md#ext-033), [EXT-039](EXTERNALITIES.md#ext-039), [EXT-043](EXTERNALITIES.md#ext-043), [EXT-044](EXTERNALITIES.md#ext-044) |
| Evidence and confidence | OBSERVED in code, HIGH |

### SYS-006

**Blob storage and transfer.** Content-addressed files, upload paths, composition, reads.

| Field | Value |
| --- | --- |
| Paths | `blobs.rs`, `routes/blobs.rs`, `routes/uploads.rs`, `routes/chunked.rs` |
| Entry points | Blob and upload routes |
| Public interfaces | `BlobStore`, `record_blob`, `resolve_blob_for_read` |
| Dependencies | [SYS-005](#sys-005), [SYS-012](#sys-012) |
| Consumers | [SYS-007](#sys-007), [SYS-008](#sys-008), [SYS-011](#sys-011), [SYS-013](#sys-013), [SYS-014](#sys-014) |
| State and persistence | Blob files; `blobs`, `vault_blobs`, `uploads`, `blob_chunks`, `virtual_blob_chunks`, `blob_inline` |
| Failure behaviour | Hash mismatch rejected; temporary files removed |
| Recovery | Re-upload, scrub, backup |
| Features | [FEAT-022](FEATURES.md#feat-022), [FEAT-023](FEATURES.md#feat-023), [FEAT-024](FEATURES.md#feat-024), [FEAT-025](FEATURES.md#feat-025), [FEAT-026](FEATURES.md#feat-026) |
| Externalities | [EXT-002](EXTERNALITIES.md#ext-002), [EXT-003](EXTERNALITIES.md#ext-003), [EXT-009](EXTERNALITIES.md#ext-009), [EXT-017](EXTERNALITIES.md#ext-017), [EXT-021](EXTERNALITIES.md#ext-021), [EXT-024](EXTERNALITIES.md#ext-024), [EXT-029](EXTERNALITIES.md#ext-029), [EXT-040](EXTERNALITIES.md#ext-040), [EXT-043](EXTERNALITIES.md#ext-043) |
| Evidence and confidence | OBSERVED in code, HIGH |

### SYS-007

**Synchronization engine.** Commits, manifest, change feed, idempotency, state hash, path rules.

| Field | Value |
| --- | --- |
| Paths | `routes/sync.rs`, `routes/changes.rs`, `routes/coded.rs`, `routes/sync_rules.rs`, `idempotency.rs`, `state_hash.rs` |
| Entry points | `/commit`, `/manifest`, `/changes`, `/seq` |
| Public interfaces | `apply_ops`, `normalize_path_for`, `check_case_collision` |
| Dependencies | [SYS-003](#sys-003), [SYS-005](#sys-005), [SYS-006](#sys-006), [SYS-010](#sys-010), [SYS-011](#sys-011), [SYS-016](#sys-016) |
| Consumers | Clients; [SYS-008](#sys-008) and [SYS-011](#sys-011) reuse helpers |
| State and persistence | `files`, `changes`, `revisions`, sequence and hash columns of `vaults`, `idempotency_keys` |
| Failure behaviour | Whole commit rolls back; conflicts return 409 |
| Recovery | Client merge and retry; GC repairs the hash |
| Features | [FEAT-014](FEATURES.md#feat-014), [FEAT-015](FEATURES.md#feat-015), [FEAT-016](FEATURES.md#feat-016), [FEAT-017](FEATURES.md#feat-017), [FEAT-018](FEATURES.md#feat-018), [FEAT-019](FEATURES.md#feat-019), [FEAT-020](FEATURES.md#feat-020), [FEAT-021](FEATURES.md#feat-021) |
| Externalities | [EXT-002](EXTERNALITIES.md#ext-002), [EXT-003](EXTERNALITIES.md#ext-003), [EXT-005](EXTERNALITIES.md#ext-005), [EXT-013](EXTERNALITIES.md#ext-013), [EXT-014](EXTERNALITIES.md#ext-014), [EXT-017](EXTERNALITIES.md#ext-017), [EXT-031](EXTERNALITIES.md#ext-031), [EXT-044](EXTERNALITIES.md#ext-044) |
| Evidence and confidence | OBSERVED in code, HIGH |

### SYS-008

**History and restore.** Revisions, trash, restore, diff.

| Field | Value |
| --- | --- |
| Paths | `routes/history.rs` |
| Entry points | `/history`, `/trash`, `/restore`, `/restore-batch`, `/diff` |
| Public interfaces | HTTP only |
| Dependencies | [SYS-003](#sys-003), [SYS-005](#sys-005), [SYS-006](#sys-006), [SYS-007](#sys-007) |
| Consumers | Clients |
| State and persistence | Writes the same tables as SYS-007 |
| Failure behaviour | Partial results in batch restore; diff can abort the process |
| Recovery | Restart; retry |
| Features | [FEAT-029](FEATURES.md#feat-029), [FEAT-030](FEATURES.md#feat-030), [FEAT-031](FEATURES.md#feat-031), [FEAT-032](FEATURES.md#feat-032) |
| Externalities | [EXT-001](EXTERNALITIES.md#ext-001), [EXT-002](EXTERNALITIES.md#ext-002), [EXT-008](EXTERNALITIES.md#ext-008), [EXT-013](EXTERNALITIES.md#ext-013), [EXT-020](EXTERNALITIES.md#ext-020), [EXT-024](EXTERNALITIES.md#ext-024), [EXT-031](EXTERNALITIES.md#ext-031), [EXT-037](EXTERNALITIES.md#ext-037) |
| Evidence and confidence | OBSERVED in code, HIGH |

### SYS-009

**Vaults and per-user data.** Vaults, members, usage, handoff, settings, snapshots.

| Field | Value |
| --- | --- |
| Paths | `routes/vaults.rs`, `routes/members.rs`, `routes/usage.rs`, `routes/handoff.rs`, `routes/profile.rs`, `routes/snapshots.rs` |
| Entry points | `/v1/vaults*`, `/v1/profile/settings`, `/v1/usage` |
| Public interfaces | HTTP only |
| Dependencies | [SYS-003](#sys-003), [SYS-005](#sys-005), [SYS-006](#sys-006) |
| Consumers | Clients |
| State and persistence | `vaults` (descriptive columns), `vault_members`, `handoff_*`, `profile_settings`, `vault_snapshots` |
| Failure behaviour | Transaction rollback |
| Recovery | Client retry |
| Features | [FEAT-012](FEATURES.md#feat-012), [FEAT-013](FEATURES.md#feat-013), [FEAT-028](FEATURES.md#feat-028), [FEAT-038](FEATURES.md#feat-038), [FEAT-039](FEATURES.md#feat-039), [FEAT-040](FEATURES.md#feat-040), [FEAT-041](FEATURES.md#feat-041), [FEAT-042](FEATURES.md#feat-042) |
| Externalities | [EXT-019](EXTERNALITIES.md#ext-019), [EXT-020](EXTERNALITIES.md#ext-020), [EXT-037](EXTERNALITIES.md#ext-037) |
| Evidence and confidence | OBSERVED in code, HIGH |

### SYS-010

**Realtime hub.** Push events to connected devices.

| Field | Value |
| --- | --- |
| Paths | `ws_hub.rs`, `routes/ws.rs` |
| Entry points | `GET /v1/ws` |
| Public interfaces | `WsHub::publish`, `disconnect_user`, `disconnect_device` |
| Dependencies | [SYS-003](#sys-003), [SYS-005](#sys-005) |
| Consumers | [SYS-003](#sys-003), [SYS-007](#sys-007), [SYS-008](#sys-008), [SYS-011](#sys-011), [SYS-013](#sys-013) |
| State and persistence | Subscriptions in memory |
| Failure behaviour | Slow clients get `resync`; caps limit connections |
| Recovery | Reconnect and read the change feed |
| Features | [FEAT-037](FEATURES.md#feat-037) |
| Externalities | [EXT-020](EXTERNALITIES.md#ext-020), [EXT-033](EXTERNALITIES.md#ext-033) |
| Evidence and confidence | OBSERVED in code, HIGH |

### SYS-011

**Sharing and integrations.** Share links, inbox, webhooks, export.

| Field | Value |
| --- | --- |
| Paths | `routes/shares.rs`, `routes/webhooks.rs`, `routes/export.rs`, `routes/tokens.rs` (`capture_inbox`), `webhooks.rs` |
| Entry points | `/shares`, `/webhooks`, `/export`, `/inbox` |
| Public interfaces | `dispatch_vault_webhooks` |
| Dependencies | [SYS-003](#sys-003), [SYS-005](#sys-005), [SYS-006](#sys-006), [SYS-007](#sys-007) |
| Consumers | Recipients, integrations |
| State and persistence | `vault_shares`, `vault_webhooks` |
| Failure behaviour | Webhook retried twice, then logged; export stops on a missing blob |
| Recovery | Receivers read the change feed |
| Features | [FEAT-033](FEATURES.md#feat-033), [FEAT-034](FEATURES.md#feat-034), [FEAT-035](FEATURES.md#feat-035), [FEAT-036](FEATURES.md#feat-036) |
| Externalities | [EXT-006](EXTERNALITIES.md#ext-006), [EXT-013](EXTERNALITIES.md#ext-013), [EXT-014](EXTERNALITIES.md#ext-014), [EXT-020](EXTERNALITIES.md#ext-020), [EXT-022](EXTERNALITIES.md#ext-022), [EXT-024](EXTERNALITIES.md#ext-024), [EXT-025](EXTERNALITIES.md#ext-025), [EXT-031](EXTERNALITIES.md#ext-031), [EXT-033](EXTERNALITIES.md#ext-033), [EXT-038](EXTERNALITIES.md#ext-038) |
| Evidence and confidence | OBSERVED in code, HIGH |

### SYS-012

**Object storage replica.** Copy, presign, hydrate and delete S3 objects.

| Field | Value |
| --- | --- |
| Paths | `s3.rs` |
| Entry points | Called after upload, on read and by GC |
| Public interfaces | `S3Config` |
| Dependencies | `curl`, S3-compatible service |
| Consumers | [SYS-006](#sys-006), [SYS-011](#sys-011), [SYS-013](#sys-013) |
| State and persistence | Remote objects; flag `blobs.s3_synced` |
| Failure behaviour | Logged only |
| Recovery | None automatic |
| Features | [FEAT-027](FEATURES.md#feat-027) |
| Externalities | [EXT-009](EXTERNALITIES.md#ext-009), [EXT-010](EXTERNALITIES.md#ext-010), [EXT-022](EXTERNALITIES.md#ext-022), [EXT-025](EXTERNALITIES.md#ext-025), [EXT-043](EXTERNALITIES.md#ext-043) |
| Evidence and confidence | OBSERVED in code, MEDIUM |

### SYS-013

**Maintenance.** GC, scrub, diagnostics, conversion, purge, alerts.

| Field | Value |
| --- | --- |
| Paths | `gc.rs`, `scrub.rs`, `ops.rs` |
| Entry points | Schedulers, CLI, admin API |
| Public interfaces | `run_gc_with_s3`, `scrub_batch`, `run_doctor` |
| Dependencies | [SYS-005](#sys-005), [SYS-006](#sys-006), [SYS-012](#sys-012), [SYS-014](#sys-014) |
| Consumers | [SYS-001](#sys-001), [SYS-015](#sys-015) |
| State and persistence | Deletes from most tables; quarantine folder |
| Failure behaviour | Batches; failures counted in metrics |
| Recovery | Next run |
| Features | [FEAT-049](FEATURES.md#feat-049), [FEAT-050](FEATURES.md#feat-050), [FEAT-053](FEATURES.md#feat-053), [FEAT-055](FEATURES.md#feat-055), [FEAT-056](FEATURES.md#feat-056) |
| Externalities | [EXT-003](EXTERNALITIES.md#ext-003), [EXT-005](EXTERNALITIES.md#ext-005), [EXT-009](EXTERNALITIES.md#ext-009), [EXT-010](EXTERNALITIES.md#ext-010), [EXT-011](EXTERNALITIES.md#ext-011), [EXT-013](EXTERNALITIES.md#ext-013), [EXT-018](EXTERNALITIES.md#ext-018), [EXT-021](EXTERNALITIES.md#ext-021), [EXT-022](EXTERNALITIES.md#ext-022), [EXT-029](EXTERNALITIES.md#ext-029), [EXT-030](EXTERNALITIES.md#ext-030), [EXT-031](EXTERNALITIES.md#ext-031), [EXT-043](EXTERNALITIES.md#ext-043) |
| Evidence and confidence | OBSERVED in code, HIGH |

### SYS-014

**Backup and restore drill.** Create and verify recovery copies.

| Field | Value |
| --- | --- |
| Paths | `backup.rs` |
| Entry points | Scheduler, CLI |
| Public interfaces | `run_backup`, `restore_drill` |
| Dependencies | [SYS-005](#sys-005), [SYS-006](#sys-006), [SYS-013](#sys-013) |
| Consumers | [SYS-001](#sys-001), [SYS-017](#sys-017) |
| State and persistence | Backup folder, `.maintenance.lock` |
| Failure behaviour | Partial files are not published; alert webhook on failure |
| Recovery | Next run; drill |
| Features | [FEAT-051](FEATURES.md#feat-051), [FEAT-052](FEATURES.md#feat-052) |
| Externalities | [EXT-011](EXTERNALITIES.md#ext-011), [EXT-012](EXTERNALITIES.md#ext-012), [EXT-018](EXTERNALITIES.md#ext-018), [EXT-027](EXTERNALITIES.md#ext-027), [EXT-030](EXTERNALITIES.md#ext-030), [EXT-040](EXTERNALITIES.md#ext-040), [EXT-043](EXTERNALITIES.md#ext-043) |
| Evidence and confidence | OBSERVED in code, HIGH |

### SYS-015

**Metrics and administration API.** Prometheus output and remote administration.

| Field | Value |
| --- | --- |
| Paths | `metrics.rs`, `routes/admin.rs` |
| Entry points | `/metrics`, `/v1/admin/*` |
| Public interfaces | `Metrics`, `AdminAuth` |
| Dependencies | [SYS-003](#sys-003), [SYS-013](#sys-013) |
| Consumers | Operators, monitoring |
| State and persistence | Counters in memory; `admin_audit_log` |
| Failure behaviour | 404 without an admin token |
| Recovery | Counters restart at zero |
| Features | [FEAT-047](FEATURES.md#feat-047), [FEAT-057](FEATURES.md#feat-057) |
| Externalities | [EXT-007](EXTERNALITIES.md#ext-007), [EXT-020](EXTERNALITIES.md#ext-020), [EXT-024](EXTERNALITIES.md#ext-024), [EXT-043](EXTERNALITIES.md#ext-043) |
| Evidence and confidence | OBSERVED in code, HIGH |

### SYS-016

**Shared protocol library.** Wire types, paths, rules, state hash, and client tools.

| Field | Value |
| --- | --- |
| Paths | `crates/baper-sync-proto/src/` |
| Entry points | Rust API |
| Public interfaces | `SERVER_FEATURES`, DTOs, `ErrorCode`, `VaultKey`, `RetryPolicy` |
| Dependencies | None in the workspace |
| Consumers | Server; clients outside the repository |
| State and persistence | None |
| Failure behaviour | Typed errors |
| Recovery | Not applicable |
| Features | [FEAT-043](FEATURES.md#feat-043), [FEAT-044](FEATURES.md#feat-044), [FEAT-045](FEATURES.md#feat-045), [FEAT-046](FEATURES.md#feat-046) |
| Externalities | [EXT-020](EXTERNALITIES.md#ext-020), [EXT-026](EXTERNALITIES.md#ext-026), [EXT-028](EXTERNALITIES.md#ext-028), [EXT-042](EXTERNALITIES.md#ext-042) |
| Evidence and confidence | OBSERVED in code, MEDIUM |

### SYS-017

**Delivery and host operations.** Image build, CI, deployment, monitoring, hardening.

| Field | Value |
| --- | --- |
| Paths | `deploy/`, `.github/workflows/` |
| Entry points | Scripts, workflows |
| Public interfaces | Script flags, environment file |
| Dependencies | Docker, GHCR, nginx or Caddy, cron |
| Consumers | Operators |
| State and persistence | Image tags, environment file, cron entries |
| Failure behaviour | Deployment rolls back if the health check fails |
| Recovery | `deploy/rollback.sh` |
| Features | [FEAT-059](FEATURES.md#feat-059), [FEAT-060](FEATURES.md#feat-060), [FEAT-061](FEATURES.md#feat-061), [FEAT-062](FEATURES.md#feat-062) |
| Externalities | [EXT-012](EXTERNALITIES.md#ext-012), [EXT-016](EXTERNALITIES.md#ext-016), [EXT-022](EXTERNALITIES.md#ext-022), [EXT-025](EXTERNALITIES.md#ext-025), [EXT-027](EXTERNALITIES.md#ext-027), [EXT-035](EXTERNALITIES.md#ext-035), [EXT-036](EXTERNALITIES.md#ext-036), [EXT-039](EXTERNALITIES.md#ext-039) |
| Evidence and confidence | OBSERVED in code, MEDIUM |

### SYS-018

**Abuse protection.** Request rate, login lockout, client address.

| Field | Value |
| --- | --- |
| Paths | `rate_limit.rs` |
| Entry points | Middleware, login and reset handlers |
| Public interfaces | `RateLimiter`, `LoginGuard`, `ClientIp` |
| Dependencies | [SYS-004](#sys-004), [SYS-005](#sys-005) |
| Consumers | [SYS-002](#sys-002), [SYS-003](#sys-003), [SYS-011](#sys-011) |
| State and persistence | Counters in memory; `login_guard_state`, `login_trusted_pairs` |
| Failure behaviour | 429 with `Retry-After` |
| Recovery | Persisted about every 2 minutes |
| Features | [FEAT-058](FEATURES.md#feat-058) |
| Externalities | [EXT-017](EXTERNALITIES.md#ext-017), [EXT-018](EXTERNALITIES.md#ext-018), [EXT-027](EXTERNALITIES.md#ext-027), [EXT-032](EXTERNALITIES.md#ext-032), [EXT-033](EXTERNALITIES.md#ext-033), [EXT-043](EXTERNALITIES.md#ext-043) |
| Evidence and confidence | OBSERVED in code, HIGH |

## Architecture diagrams

### Components

```mermaid
flowchart TB
    cli[SYS-001 Process and CLI] --> http[SYS-002 HTTP surface]
    http --> limits[SYS-018 Abuse protection]
    http --> identity[SYS-003 Identity]
    http --> sync[SYS-007 Sync engine]
    http --> history[SYS-008 History]
    http --> vaults[SYS-009 Vaults]
    http --> sharing[SYS-011 Integrations]
    http --> blobs[SYS-006 Blob storage]
    http --> admin[SYS-015 Metrics and admin]
    http --> hub[SYS-010 Realtime hub]
    history --> sync
    sharing --> sync
    sync --> blobs
    sync --> hub
    sync --> db[(SYS-005 Database)]
    identity --> db
    vaults --> db
    blobs --> db
    blobs -.-> s3[SYS-012 S3 replica]
    cli --> maint[SYS-013 Maintenance]
    cli --> backup[SYS-014 Backup]
    admin --> maint
    maint --> db
    maint --> blobs
    backup --> db
    backup --> blobs
```

[SYS-004](#sys-004) supplies configuration to all of these. [SYS-016](#sys-016) supplies shared types.

### Runtime

```mermaid
flowchart LR
    subgraph process[One server process]
        async[Async request tasks]
        pool[Blocking pool, 16 threads by default]
        writer[One writer connection]
        readers[Reader connections, 4 by default]
        hub[In-memory event hub]
        timers[Schedulers]
    end
    async --> pool
    pool --> writer
    pool --> readers
    async --> hub
    timers --> pool
    pool --> files[(Blob files)]
    writer --> sqlite[(SQLite WAL)]
    readers --> sqlite
```

### Data flow of a change

```mermaid
sequenceDiagram
    participant A as Device A
    participant S as Server
    participant D as SQLite and blobs
    participant B as Device B
    A->>S: Which blobs are missing?
    S-->>A: Hash list
    A->>S: Upload blobs
    S->>D: Verify hash, write file, record blob
    A->>S: Commit with base revisions
    S->>D: One transaction for all operations
    S-->>A: New sequence and revisions
    S-)B: vault_changed
    B->>S: Changes since last sequence
    B->>S: Download blobs
```

### Dependency direction

```mermaid
flowchart TD
    main[main.rs] --> lib[lib.rs router]
    lib --> routes[routes]
    routes --> core[Core cycle: auth, blobs, db, error, metrics, security, state and others]
    routes --> domain[idempotency, state_hash, webhooks]
    maint[gc, ops, backup] --> core
    main --> maint
    maint -->|inverted: upload constant| routes
    core --> proto[baper-sync-proto]
    routes --> proto
    domain --> core
```

### Persistence

```mermaid
erDiagram
    users ||--o{ devices : has
    users ||--o{ api_tokens : issues
    users ||--o{ webauthn_credentials : registers
    users ||--o{ vaults : owns
    vaults ||--o{ vault_members : grants
    vaults ||--o{ files : contains
    vaults ||--o{ revisions : records
    vaults ||--o{ changes : logs
    vaults ||--o{ vault_blobs : sees
    blobs ||--o{ vault_blobs : visible_as
    blobs ||--o| blob_inline : may_store
    vaults ||--o{ vault_shares : publishes
    vaults ||--o{ vault_webhooks : notifies
```

The diagram shows logical relations between the main tables. Not every line is a declared foreign key.

### Deployment

```mermaid
flowchart LR
    push[Push to main] --> ci[CI checks] --> image[GHCR image]
    image --> deploy[deploy.sh on host]
    subgraph host[One host]
        nginx[nginx or Caddy] --> container[Server container]
        container --> volume[(Data volume)]
        container --> backups[(Backup folder)]
        deploy --> container
        cron[cron: monitor, drill] -.-> container
    end
    backups -.->|optional, manual setup| offsite[(Offsite storage)]
```

### External integrations

```mermaid
flowchart LR
    server[Server] -->|curl, signed, two retries| receivers[Vault webhook receivers]
    server -->|curl| alerts[Alert receiver]
    server -->|curl, SigV4| bucket[S3-compatible bucket]
    server -->|shell command| mailer[Mail program]
    server -->|shell command| hook[Backup hook]
```

## Critical execution flows

Source paths below are relative to `crates/baper-server/src/`.

### Commit a change

1. The client sends `POST /v1/vaults/{id}/commit`, optionally with an `Idempotency-Key`.
2. Middleware applies CORS, request ID, tracing, metrics, error formatting, panic handling, concurrency and rate limits (`lib.rs`: `build_router`).
3. `ScopedAuth` authenticates. `check_scope` checks the token's vault, role and path; `verify_vault_role` checks membership (`auth.rs`).
4. `commit_changes` in `routes/sync.rs` returns a stored response for a repeated key, validates paths and prepares patches.
5. An immediate transaction runs `apply_ops`: revision check, case collision, blob presence and true size, quota, then `files`, `changes`, `revisions`, sequence and state hash. The idempotent response is saved in the same transaction.
6. After the commit, `WsHub::publish` informs devices and `dispatch_vault_webhooks` starts background delivery.

*Failure:* any error rolls back the entire commit. A conflict returns 409 with the current state. *Recovery:* the client merges and retries. A lost notification is harmless because the change feed is complete within retention.

### Upload content

1. `check_missing_blobs` tells the client which hashes this vault lacks. It does not reveal blobs of other vaults.
2. Small files use `upload_blob`, large ones `create_upload`, `patch_upload` and `complete_upload`, and chunked ones `compose_blob`.
3. `BlobStore` streams to a temporary file, checks the hash, flushes it, renames it and flushes the directory (`blobs.rs`).
4. `record_blob` checks under the writer lock that the file exists, then records it as uncommitted.
5. If configured, `maybe_replicate_to_s3` copies it in the background.

*Failure:* a wrong hash is rejected; a broken upload resumes at its offset; abandoned data is collected. Chunks leave the pending limit when the composed file is committed ([EXT-003](EXTERNALITIES.md#ext-003), fixed).

### Sign in

1. `login` in `routes/auth.rs` checks `LoginGuard` for the address and email.
2. The password is verified with Argon2 on a limited pool; `verify_second_factor` checks TOTP or a recovery code.
3. `issue_device_sync` stores hashed access and refresh tokens. A security event is recorded, and a new device triggers a notice.
4. `refresh` rotates both tokens. Reuse of an old refresh token after a 30-second grace period revokes the device.

*Recovery:* password reset by mail or CLI. *Known defects:* [EXT-004](EXTERNALITIES.md#ext-004), [EXT-034](EXTERNALITIES.md#ext-034).

### Read a file

1. `download_blob` in `routes/blobs.rs` authorizes the request and checks `vault_blobs`.
2. `resolve_blob_for_read` in `blobs.rs` selects inline data, a local file, a virtual recipe or S3 hydration.
3. The response streams plain or zstd data and supports ranges and ETags.

*Recovery:* a corrupt file found by `scrub_batch` is quarantined, reported as missing and requested again from clients.

### Collect garbage

1. `run_gc_with_s3` in `gc.rs` takes the maintenance lock.
2. It removes expired revisions, tombstones, changes and visibility rows, then repairs counters.
3. Unreferenced blobs older than the grace period are deleted in batches while the writer is held, which prevents a race with commits.
4. It prunes expired helper rows and recomputes state hashes.

### Back up and restore

1. `run_backup` in `backup.rs` copies the database online, checks its integrity, copies new blobs and publishes files by renaming.
2. Old backups are pruned; an optional hook copies them elsewhere.
3. `restore_drill` opens a backup in a scratch folder, runs migrations, and checks integrity, foreign keys and blob hashes.

*Limits:* [EXT-011](EXTERNALITIES.md#ext-011), [EXT-012](EXTERNALITIES.md#ext-012), [EXT-030](EXTERNALITIES.md#ext-030).

## Data and state

### State ownership

| State | Source of truth | Derived or duplicate copies | Owner |
| --- | --- | --- | --- |
| Current files | `files` | Newest row in `revisions`, `changes`, state hash, live counters | [SYS-007](#sys-007) |
| History | `revisions` | None | [SYS-007](#sys-007), also written by [SYS-008](#sys-008) |
| Vault order | `vaults.latest_seq` | Client positions | [SYS-007](#sys-007) |
| Blob contents | Blob file or `blob_inline` | S3 copy, backup copy | [SYS-006](#sys-006) |
| Blob visibility | `vault_blobs` | None | [SYS-006](#sys-006) |
| Chunk recipes | `virtual_blob_chunks` and recipe file | `blob_chunks` per vault | [SYS-006](#sys-006) |
| Sessions | `devices` | Open WebSocket connections | [SYS-003](#sys-003) |
| Lockouts | Memory | `login_guard_state`, saved periodically | [SYS-018](#sys-018) |
| Reading handoff | `handoff_devices` | `handoff_state` (legacy) | [SYS-009](#sys-009) |
| Metrics | Memory | None | [SYS-015](#sys-015) |

**Duplicated or contradictory ownership.** Five writers change file state ([EXT-013](EXTERNALITIES.md#ext-013)). The `committed` flag is not set for chunks, so quota queries derive their state from the recipe ([EXT-003](EXTERNALITIES.md#ext-003)). The stored state hash repeats information held in `files` ([EXT-005](EXTERNALITIES.md#ext-005), fixed). Handoff is written twice ([EXT-019](EXTERNALITIES.md#ext-019)).

### State transitions

```mermaid
stateDiagram-v2
    [*] --> Uploaded: blob stored, uncommitted
    Uploaded --> Live: commit refers to it
    Uploaded --> Collected: never committed, grace period over
    Live --> Historic: replaced or deleted
    Historic --> Live: restore
    Historic --> Collected: retention over
    Collected --> [*]
```

### Transactions, consistency and caching

- Writes pass through one connection. Commits use immediate transactions, so they are serialized for the whole server.
- Readers see a consistent WAL snapshot and may be slightly behind a running write.
- Files and database are not atomic together. The order (file first, then row; on deletion, under the writer lock) means that a crash leaves extra files rather than missing ones. OBSERVED.
- HTTP caching uses ETags for blobs and manifests. There is no separate application cache for domain data.
- Devices synchronize through `latest_seq` and the change feed. After compaction, a client must read the full manifest.

### Migrations and lifecycle

- Eleven numbered SQL files are embedded in the binary and applied at start, each in a transaction with its record in `schema_migrations`. There are no down migrations.
- Opening the database with `doctor` or `status` also applies pending migrations.
- All examined migrations are additive, but they add columns and triggers as well as tables ([EXT-027](EXTERNALITIES.md#ext-027)).
- Default retention is 30 days for history and deleted files. Incomplete uploads are collected after 24 hours without activity.

## Invariants

| No. | Invariant | Kind | Enforcement and evidence |
| --- | --- | --- | --- |
| 1 | Stored content matches its SHA-256 name | Documented, enforced, tested | `BlobStore::put_stream`, `scrub_batch`; upload tests |
| 2 | A live file refers to an available blob | Enforced, tested | `apply_ops`, `record_blob`, GC rules; `gc_in_another_process_never_strands_a_committed_blob` |
| 3 | A commit is all or nothing | Documented, enforced | Immediate transaction in `commit_changes` |
| 4 | A write succeeds only against the expected revision | Documented, enforced, tested | `apply_ops`; convergence tests |
| 5 | Sequence numbers increase within a vault | Enforced; durability after power loss not assured | `apply_ops`; [EXT-044](EXTERNALITIES.md#ext-044) |
| 6 | A repeated idempotency key has one effect | Documented, enforced, tested | `save_in_tx`; `concurrent_idempotency_requests_are_atomic` |
| 7 | No two live files differ only in letter case | Enforced for whole paths, not for folders | `check_case_collision`; [EXT-002](EXTERNALITIES.md#ext-002) |
| 8 | One vault cannot learn of another vault's blobs | Documented, enforced, tested | `vault_blobs`; `b1_blobs_are_vault_scoped_and_gc_keeps_referenced_storage` |
| 9 | Handlers reject API tokens unless they opt in | Documented, enforced | `AuthContext` and `ScopedAuth` |
| 10 | A path-scoped token sees only its path | Documented, enforced, tested | `sql_prefix_bounds`; `path_scoped_token_does_not_see_case_variant_folder`; [EXT-002](EXTERNALITIES.md#ext-002) |
| 11 | Live counters equal the sum of live files | Enforced by triggers, tested | `live_byte_counters_follow_every_write_and_gc_repairs_drift` |
| 12 | The state hash equals the hash of live files | Enforced on commit and rebuilt when empty at startup, tested | [EXT-005](EXTERNALITIES.md#ext-005) |
| 13 | The server never stores plaintext of encrypted vaults | Documented, partly enforceable | Server refuses patch and diff; it cannot prove that a client encrypted its data |
| 14 | A published backup is complete | Inferred | Partial files are renamed last; [EXT-030](EXTERNALITIES.md#ext-030), [EXT-040](EXTERNALITIES.md#ext-040) |
| 15 | A password reset ends all access by others | Enforced for sessions, tokens, passkeys and share links; tested | [EXT-004](EXTERNALITIES.md#ext-004) |
| 16 | Request input cannot stop the process | Desired; the known case is fixed | [EXT-001](EXTERNALITIES.md#ext-001) |
| 17 | Only one server process uses a data directory | Desired, not enforced | CLI access is expected; a second server is not prevented. OBSERVED |

## Resource and failure analysis

### Measured

Only these facts come from execution: all tests passed; the diff request tried to allocate 4,398,050,705,408 bytes and ended the process. No throughput, latency, memory or disk measurement was made.

### Documented but not confirmed

The blog reports about 14 MB of memory in normal operation under a 512 MB limit. This figure was not reproduced.

### Inferred from code

| Resource | Main consumers | Limits in place | Remaining risk |
| --- | --- | --- | --- |
| CPU | Argon2, zstd, SHA-256, diff, export checksum | Blocking pool, Argon2 limit, diff cell limit | Large exports |
| Memory | Full-list queries, JSON bodies, diff | 4 MiB JSON bodies, 1 MiB diff files | [EXT-001](EXTERNALITIES.md#ext-001), [EXT-031](EXTERNALITIES.md#ext-031) |
| Storage | Blobs, history, same-host backups | Quotas, retention, GC | Scheduled GC survives restarts ([EXT-011](EXTERNALITIES.md#ext-011)) |
| Network | Blob transfer, webhooks, S3 | Rate and concurrency limits | Outbound calls depend on `curl` |
| Concurrency | One writer connection | WAL readers, short transactions | Long GC or listings delay commits |

### Failure domains

| Failure | Effect | Detection | Recovery |
| --- | --- | --- | --- |
| Process abort | Full outage until restart | Container restart, monitor script | Automatic restart policy |
| Poisoned writer | Writes fail | `/readyz`, metric, alert rule | Manual restart ([EXT-039](EXTERNALITIES.md#ext-039)) |
| Disk full or read-only | Writes fail | Readiness test write; monitor script ([EXT-029](EXTERNALITIES.md#ext-029)) | Free space |
| Damaged blob | One file unreadable | Scrubber | Client upload or backup |
| Disk lost | Data lost, including local backups | Outage | Offsite copy, if configured ([EXT-012](EXTERNALITIES.md#ext-012)) |
| Webhook receiver down | Events lost after two retries | Log | Change feed |
| S3 unavailable | No new replicas | Log | None automatic |

**Single points of failure:** the host, its disk, the single process and the writer connection. This is a deliberate trade for simple self-hosting, not an accident.

## Architectural drift

Details are in [EXTERNALITIES.md](EXTERNALITIES.md).

| Type | Finding |
| --- | --- |
| Boundary violations, logic in HTTP handlers | [EXT-013](EXTERNALITIES.md#ext-013), [EXT-043](EXTERNALITIES.md#ext-043) |
| Circular dependencies | [EXT-043](EXTERNALITIES.md#ext-043) |
| Divergent implementations | [EXT-002](EXTERNALITIES.md#ext-002), [EXT-014](EXTERNALITIES.md#ext-014), [EXT-020](EXTERNALITIES.md#ext-020) |
| Multiple sources of truth | [EXT-003](EXTERNALITIES.md#ext-003), [EXT-005](EXTERNALITIES.md#ext-005), [EXT-019](EXTERNALITIES.md#ext-019) |
| Inconsistent error handling | [EXT-037](EXTERNALITIES.md#ext-037) |
| Documentation drift | [EXT-015](EXTERNALITIES.md#ext-015), [EXT-027](EXTERNALITIES.md#ext-027), [EXT-028](EXTERNALITIES.md#ext-028) |
| Unfinished architecture | [EXT-009](EXTERNALITIES.md#ext-009) |
| Coupling to one operator | [EXT-036](EXTERNALITIES.md#ext-036) |

## Intended architecture

No architecture decision records exist. The README, runbook and blog describe these intentions:

| Stated intention | Current state |
| --- | --- |
| One self-contained binary | Achieved, except that outbound calls need `curl` and a shell |
| Shared protocol crate for server and clients | Present here; client use not verifiable |
| Five storage representations, including an S3 cold tier | Four are functional; S3 is a replica, not a tier |
| Zero-knowledge encrypted vaults | Server side is consistent with this; client side not verifiable |
| Exact rewind of a vault or folder | Later files remain |
| Self-verifying deployment and backups | Commands tested; scripts only read |

## Recommended architecture

These are proposals, not descriptions of existing code. The [roadmap](EXTERNALITIES.md#reconciliation-roadmap) gives the order.

- Keep the single-process, SQLite-based design and record that decision.
- Move file-state changes into one domain module used by commit, restore, inbox and purge.
- Use one path-scope module for Rust checks and SQL filters.
- Treat credential revocation as one policy that covers every credential type.
- Decide whether S3 is a replica or a tier, and name it accordingly.
- Let handlers depend on domain modules, and never the reverse.

## Maintenance contract

Update this document in the same change when you:

- add, remove or split a subsystem, or move a responsibility;
- add a table, migration, storage format or second writer of existing state;
- change transaction order, locking, authentication, authorization or the middleware order;
- add an external system, scheduler or deployment step;
- confirm or disprove a statement marked INFERRED, SUSPECTED or UNKNOWN.

### Checklist for coding agents

1. Read the subsystem entry and its linked findings before editing.
2. Compare the baseline commit with the current one; treat older statements as unconfirmed.
3. For a change to file state, check every writer listed in [EXT-013](EXTERNALITIES.md#ext-013).
4. For a path filter, use the same case and boundary rules in Rust and SQL.
5. For a new credential type, extend revocation, events and tests.
6. For a new setting, update `config.rs`, `config.example.toml`, the README and every compose file.
7. Never edit or delete an applied migration; add a new one.
8. Run formatter, linter and all tests, and state what was not run.
9. Update [FEATURES.md](FEATURES.md) and [EXTERNALITIES.md](EXTERNALITIES.md). Never reuse an ID.
10. Keep recommendations out of sections that describe current behaviour.
