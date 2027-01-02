# Realtime WebSockets, Defense-in-Depth Security, and Running `baper-backend` in 14 MB RAM on a 512 MB VPS

*Published: 2026-12-26 · Engineering Deep Dive (Part 3 of 3) · By the Baper Team*

![baper-backend Production VPS Terminal: 7-Second GHCR Deploy, Doctor, Monitor & Restore Drill](./assets/baper-vps-terminal-ops.png)

> **Series Navigation**
> - **Part 1:** [Architecture, the `baper-sync-proto` contract, Baper Layout v2, and the end-to-end sync handshake](./2026-12-26-1817-blog-how-baper-and-baper-backend-work-under-the-hood.md)
> - **Part 2:** [5-Tier CAS Storage (`BZST`/`BRAW`/`BVIR`/Inline/S3), Zero-Knowledge E2EE, and Conflict-Free Merging](./2026-12-26-1818-blog-cas-storage-zero-knowledge-e2ee-and-conflict-free-merging.md)
> - **Part 3 (You are here):** Realtime WebSockets, Defense-in-Depth Security, and Running on a 512 MB VPS

> **Checked against the desktop app on 2027-01-02.** The server offers more than the app uses. This article now says so wherever the two differ; earlier versions described some server features as if the app already used them.

---

## Turning Sync Into an Instant, Worry-Free Experience

A sync engine that works only on a 60-second polling timer feels sluggish. You highlight a paragraph on your desktop, grab your laptop to walk to a meeting, and wait awkwardly for it to show up. Worse, a sync server that leaks memory, ignores brute-force attacks, or breaks during a deploy turns a self-hosted joy into a weekend maintenance chore.

In this final part of our engineering series, we cover the three layers that make Baper + `baper-backend` feel **instant, trustworthy, and boringly reliable** on a small Linux VPS:

1. **The Realtime Layer (`/v1/ws`):** Instant sync triggers, security notices, cross-device handoff, webhooks, and clear reconnect rules.
2. **Defense-in-Depth Security:** Compile-time Axum auth boundaries, Passkeys & TOTP, versioned at-rest secret encryption (`enc2:<kid>`) with zero-downtime key rotation, SSRF-pinned webhooks, and persistent multi-layer brute-force lockouts.
3. **Production Engineering on a 512 MB VPS:** SQLite WAL concurrency, `mimalloc` memory control (~14 MB RSS in production!), read-only hardened containers, 7-second zero-compilation GHCR deploys, and automated monitoring + restore drills.

---

## Part A: The Realtime WebSocket Architecture (`/v1/ws` & `WsHub`)

Every signed-in Baper client maintains one lightweight authenticated WebSocket connection to `GET /v1/ws` (capped cleanly via `BAPER_MAX_WS_PER_USER = 32` and `BAPER_MAX_WS_TOTAL = 2048` so a runaway client can never exhaust file descriptors).

Instead of pushing full file payloads over WebSockets (which bloats memory and complicates retries), **`/v1/ws` acts as an ultra-low-latency control and signaling plane**:

| Event Type | Direction | Purpose |
|---|---|---|
| `hello` | Server → Client | Sent immediately on connect with `[{"vault_id", "seq"}, ...]` and `server_time` so a client knows at once if it missed anything. The desktop app does not read this message; it runs a catch-up sync after every connect instead. |
| `vault_changed` | Server → Client | Broadcast to all vault members after every atomic commit/restore/inbox write (`vault_id`, `seq`, `origin_device_id`). The originating device ignores its own echo; the other devices start a sync. |
| `presence` | Client ↔ Server | Lightweight ephemeral presence (`ws_presence`): which device or member is editing which note, with zero SQLite writes. The desktop app does not send or show it yet. |
| `security_event` | Server → Client | Real-time push for new device sign-ins, password changes, 2FA toggles, or token revocations. |
| `repair_blob` | Server → Client | Triggered by the background blob scrubber (`ws_repair`) when a corrupt or missing blob is quarantined; a client with a healthy copy can upload it again. The desktop app does not respond to it yet. |
| `resync` | Server → Client | Sent if a slow client's bounded broadcast channel lags and drops frames, telling the client to catch up with `GET /changes`. The desktop app does not act on it; its regular sync, every five minutes while connected, catches up. |

### Deterministic Heartbeats & Close Codes

Half-open TCP sockets are the #1 silent killer of desktop WebSocket clients (especially when laptops sleep or switch Wi-Fi networks). `baper-backend` enforces strict liveness and sends **machine-readable close codes** defined in `baper-sync-proto`. The desktop app does not read the codes. It reconnects after any close, and learns from the server's answer whether to refresh its token or sign out. The result is the same:

```mermaid
stateDiagram-v2
    [*] --> Connecting: Connect WSS /v1/ws (Bearer bpa_...)
    Connecting --> Connected: 101 Switching Protocols
    Connected --> Synced: Catch-up sync after connecting
    Synced --> Synced: Server Ping (every 30s) <-> Pong (< 75s)
    Synced --> PullDelta: Recv vault_changed (origin != self)
    PullDelta --> Synced: GET /changes + blobs applied

    Synced --> BackoffReconnect: Close 1001 Going Away (server deploy drain)\nor network drop / 75s timeout
    Synced --> BackoffReconnect: Close 4001 Revoked or 4002 Token Expired
    Connecting --> RefreshAndReconnect: 401 Unauthorized
    RefreshAndReconnect --> SignOut: Refresh refused\n(remote revoke / password reset / suspend)

    BackoffReconnect --> Connecting: Jittered backoff (1 s, up to 60 s)
    RefreshAndReconnect --> Connecting: POST /v1/auth/refresh -> new bpa_...
    SignOut --> [*]: Clear local tokens & notify user
```

Notice how clean a production deployment feels to users:
1. When the container receives `SIGTERM`, `main.rs` immediately flips `shutting_down = true` (so `/readyz` returns `503` to load balancers) and calls `ws.disconnect_all(1001, "server_restarting")`.
2. Every connected desktop app sees the connection close, waits a short random time (so that they do not all return at once), reconnects to the new container, and runs a catch-up sync.
3. Conversely, if you click **Revoke Device** on your lost laptop from Baper Settings (or reset your password), `baper-backend` immediately fires `4001 Session Revoked` to that device's open sockets, cutting it off in real time instead of waiting for token expiry.

### Ecosystem Connectors Built on the Same Backbone
Beyond desktop-to-desktop sync, `baper-backend` provides four collaboration and automation features. The desktop app uses handoff; share links, access tokens, and webhooks are available through the API:
- **Multi-Device Reading/Editing Handoff (`GET/PUT /v1/vaults/{id}/handoff`, `GET /handoff/devices`):** Track your exact active document, cursor line, and scroll position per device so you can pick up reading a paper on your laptop right where your desktop left off.
- **Public Read-Only Shares (`POST /v1/vaults/{id}/shares`, `GET /v1/shares/{token}`):** Publish a single note or folder via an unguessable share token with optional expiry and optional Argon2-protected password (`X-Share-Password`), plus scoped blob streaming (`/v1/shares/{token}/blobs/{hash}`).
- **Scoped Personal Access Tokens (`bpt_...`):** Issue fine-grained API tokens locked to a single `vault_id`, a `role` (`viewer`, `editor`, or `inbox`), a `path_prefix` (e.g. `inbox`), and an expiration date—ideal for mobile quick-capture shortcuts, CI docs publishing, or automated research pipelines.
- **SSRF-Hardened HMAC-SHA256 Webhooks (`POST /v1/vaults/{id}/webhooks`):** Subscribe external services to `commit` or `restore` events (optionally filtered by `path_prefix`), signed with `X-Baper-Signature-256: sha256=<hmac>`. Before every delivery, `baper-backend` resolves DNS, blocks every RFC 1918 / loopback / CGNAT / link-local / `169.254.169.254` metadata / IPv6 ULA address, disables HTTP redirects (`--max-redirs 0`), and **pins the verified IP via `curl --resolve`** to defeat DNS rebinding attacks!

---

## Part B: Defense-in-Depth Security Architecture

When you host your own personal knowledge base on the public internet, security cannot be an afterthought bolted on at the end. Here is the exact request pipeline and multi-layer security architecture every request passes through in `baper-backend`:

```mermaid
flowchart LR
    REQ["Incoming HTTP/WS\nvia Host nginx TLS"] --> CORS["CORS Layer\n(Empty by default;\nexplicit origins only)"]
    CORS --> RID["X-Request-Id\nCorrelation Span\n(route, user_id, device_id)"]
    RID --> MET["Prometheus Metrics\n& Structured JSON Trace"]
    MET --> ERR["JSON Error Normalizer\n& Panic Catch Layer\n(Zero stack leaks)"]
    ERR --> CONC["Concurrency Shedding\nmax_concurrent_requests=256\n(503 Retry-After)"]
    CONC --> RL["Trusted-Proxy\nToken-Bucket Rate Limiter\n(Blocks XFF Spoofing)"]
    RL --> ZSTD["zstd Wire Compression\n& 4 MiB JSON Limit\n& 30s Timeout"]
    ZSTD --> EXT{"Compile-Time\nAxum Extractor"}
    EXT -->|"AuthContext"| FULL["Full Device Session ONLY\nRejects PATs & Suspended Users"]
    EXT -->|"ScopedAuth"| PAT["Device OR Scoped PAT\nrequire_vault_access()\n(vault + role + prefix + RBAC)"]
    EXT -->|"AdminAuth"| ADM["Admin API (/v1/admin/*)\nCIDR Allowlist + Per-IP Lockout\nConstant-Time Token + Audit Log"]
```

### 1. Compile-Time Authorization Boundaries (Eliminating Forgotten Checks)
Early audits taught us an important Rust lesson: **opt-in security checks inside route handlers eventually get forgotten when a new route is added.**

We fixed this at the type system level using Axum `FromRequestParts` extractors:
- **`AuthContext`** (the default extractor for account, profile, 2FA, device, pairing, passkey, vault-admin, and WebSocket routes) **automatically rejects scoped PATs (`bpt_...`) and suspended users** before the handler body even runs.
- **`ScopedAuth`** explicitly opts a vault-data route into accepting PATs, and pairs with `auth.require_vault_access(conn, vault_id, role, path)` to enforce PAT scope (`vault_id`, `role`, `path_prefix`) **and** database `vault_members` RBAC in a single call.
- **`AdminAuth`** guards every `/v1/admin/*` route—returning `404` when `BAPER_ADMIN_TOKEN` is unset, enforcing `BAPER_ADMIN_ALLOW` CIDR allowlists, applying per-IP brute-force lockout, verifying tokens in constant time (`ct_eq`), and recording every mutation in `admin_audit_log`.

### 2. Centralized Transactional Credential Revocation
Another hard-won lesson: revoking a user's access touches *four* tables—not just `devices`. Today, a single transactional helper `security::revoke_all_user_credentials(tx, user_id, now)` atomically invalidates:
1. All active `devices` (`revoked_at = now`)
2. All active `api_tokens` (`revoked_at = now`)
3. All in-flight `device_pairings` (`DELETE`)
4. All unused `password_resets` (`DELETE`)

Password reset, admin account suspension, CLI `user suspend`, CLI `user revoke`, and `user delete` all call this one function—making it impossible for a suspended account's old PAT or pending QR pairing to resurrect later.

### 3. Versioned At-Rest Secret Encryption (`enc2:<kid>`) & Zero-Downtime Rotation
Sensitive server-held secrets—specifically user TOTP seeds (`users.totp_secret`, `totp_pending_secret`) and vault webhook signing secrets (`vault_webhooks.secret`)—are envelope-encrypted at rest when `BAPER_SECRET_KEY` is configured:

```text
enc2:<8-hex-kid>:<base64(24-byte-XNonce || XChaCha20-Poly1305(plaintext, AAD="baper-secret-v2:<kid>"))>
```

Why include the deterministic 8-hex key ID (`kid = SHA-256("baper-secret-kid-v1:" || key)[..4]`)?
Because **rotating keys without downtime becomes a 3-step command**:
1. Add the new key as `BAPER_SECRET_KEY` and move the old key to `BAPER_PREVIOUS_SECRET_KEYS` in `/opt/baper/.env` (`chmod 600`), then reload the container. Live logins and webhook dispatches transparently decrypt old rows by `kid` while encrypting all new writes under the new `kid`.
2. Run `baper-backend rekey-secrets --dry-run` followed by `baper-backend rekey-secrets` (atomic `BEGIN IMMEDIATE` transaction, idempotent, prints zero secret bytes).
3. Remove `BAPER_PREVIOUS_SECRET_KEYS` and reload.

### 4. Multi-Layer Persistent Brute-Force Protection (`LoginGuard`)
Naive per-IP rate limiting fails against distributed credential stuffing; naive per-email lockouts let an attacker DoS a legitimate user out of their own account. `LoginGuard` (`crates/baper-server/src/rate_limit.rs`) solves both:
- **Per `(email, IP)`:** 5 failures in 15 min locks that pair (5 min, doubling up to 1 h).
- **Per `IP`:** 20 failures across any emails locks password spraying from that IP.
- **Global per `email`:** 50 failures across all IPs locks the account globally **except for `(email, IP)` pairs that previously signed in successfully**—so a distributed botnet cannot lock you out from your own home/office IP!
- **Persisted to SQLite (`login_guard_state` & `login_trusted_pairs`):** Lockouts survive container restarts and deploys instead of resetting on reboot.
- **Argon2 Concurrency Cap (`max_argon2_concurrent = 4`):** Prevents a simultaneous flood of bad passwords from consuming all Tokio blocking threads or spiking RAM past the 512 MB container limit.

---

## Part C: Running in ~14 MB RAM on a 512 MB VPS

One of our proudest engineering outcomes is how little hardware `baper-backend` needs. Our live production server shares a modest VPS with other stacks inside a **strict `512m` Docker memory cap**, yet typically uses **~14 MB of RAM (`2.8%` of limit)**!

Here are the four engineering choices that made that possible:

### 1. SQLite WAL Concurrency Pool + Automatic WAL Truncation
SQLite in WAL mode (`journal_mode = WAL`, `synchronous = NORMAL`, `foreign_keys = ON`, `mmap_size = 64 MiB`) is astonishingly fast—*if* you don't serialize reads behind writes.

`Db` (`crates/baper-server/src/db.rs`) opens **1 dedicated writer connection** and a **rotating pool of `N` read-only WAL connections** (`query_only = ON`). When a read query arrives, `with_read_conn` uses `try_lock()` starting at an atomic round-robin index so a slow manifest scan never blocks fast auth checks or `/healthz` probes—and online SQLite backups (`backup_to`) use a dedicated read-only snapshot connection so commits keep flowing during backups!

To keep disk usage tight on a small VPS, scheduled auto-GC, auto-backup, and CLI `gc` automatically call `Db::checkpoint_truncate()` (`PRAGMA wal_checkpoint(TRUNCATE)`), shrinking the `-wal` file cleanly back to `0` bytes.

### 2. Why `mimalloc` Saved ~280 MB of RSS
Under Linux glibc `malloc`, multi-threaded Rust servers handling large streaming blob uploads retain per-thread memory arenas long after uploads finish—we observed container RSS plateauing around ~300 MB under glibc.

Enabling **`mimalloc`** as `#[global_allocator]` (`#[cfg(feature = "mimalloc")]`) returns freed pages promptly to the OS, dropping idle and steady-state RSS to **~14 MB** while improving allocation latency.

### 3. Hardened Read-Only Container Footprint
Our production Compose spec (`deploy/vps-nginx.compose.yml`) runs `baper-backend` as an unprivileged user (`uid 999`) with defense-in-depth container restrictions:
- `read_only: true` (root filesystem is immutable!)
- `tmpfs: /tmp:size=64m`
- `cap_drop: [ALL]` + `security_opt: [no-new-privileges:true]`
- `mem_limit: 512m` + `pids_limit: 256`
- Bound strictly to `127.0.0.1:4100:8787` behind host nginx TLS termination

### 4. Zero-VPS-Compilation 7-Second GHCR Pipeline + Self-Verifying Ops
Building Rust on a production VPS burns CPU, risks OOMing neighboring services, and fills disk with gigabytes of Cargo build cache. Instead, our entire release & operations pipeline looks like this:

```mermaid
flowchart LR
    DEV["git push origin main"] --> CI["GitHub Actions (Cloud ubuntu-24.04)\n1. cargo fmt --check & clippy -D warnings\n2. cargo test --workspace --locked\n3. cargo audit (blocking CVE gate)\n4. shellcheck & compose config\n5. Cached Dockerfile + Smoke Test"]
    CI -->|"All 5 Green"| GHCR["Push Immutable Image\nghcr.io/.../baper-backend:sha-<commit>\n(Bundles /usr/local/share/baper/deploy)"]
    GHCR --> VPS["VPS: deploy.sh --image ... --sync-scripts\n1. docker pull (~4s)\n2. Tag rollback-<stamp>\n3. Online DB + Blob Backup (integrity_check)\n4. Container Swap (--no-build)\n5. Wait for /readyz ok (~2s)\n6. Sync deploy scripts & prune old :sha-*"]
    VPS -->|"Unhealthy?"| RB["Automatic Rollback\nto rollback-<stamp>"]
    VPS -->|"Healthy!"| OPS["Automated VPS Cron\n• monitor.sh (every 10m): /readyz, /metrics,\n  TLS cert days, disk %, RAM %, backup age\n• restore-drill.sh (weekly): full DB + SHA-256\n  verification of every backed-up blob\n• Log cap (weekly): last 2000 lines"]
```

Every single piece of that pipeline is tested against real failure modes:
- **Zero-downtime deploy with automatic rollback:** `deploy/deploy.sh` pulls *first* (zero side effects on typo/auth failure), takes an integrity-checked online DB + incremental blob backup, swaps the container, checks `/readyz`, syncs updated ops scripts (`--sync-scripts`), and prunes old `:rollback-*` and `:sha-*` images so disk stays flat over hundreds of releases.
- **Rollback format compatibility:** If you ever need to roll back across major versions, `baper-backend blobs materialize-virtual --apply` rewrites `BVIR` virtual recipes and `blob_inline` rows into plain zstd files on disk, and `baper-backend blobs downgrade-raw --apply` rewrites `BRAW` blobs for pre-protocol-2 binaries—and `rollback.sh` checks automatically before switching images.
- **Continuous backup verification:** A backup you've never restored is only a rumor. Every Sunday at 05:15, `deploy/restore-drill.sh` boots an isolated `--network none` container, restores the newest backup into a scratch directory, runs all migrations, checks `PRAGMA integrity_check` and `PRAGMA foreign_key_check`, and decompresses **every single referenced blob** to verify its SHA-256 digest!

---

## Wrapping Up: Why We Share All of This Openly

Building a local-first application like Baper alongside its own purpose-built sync server (`baper-backend`) taught us that **sync is not a thin CRUD wrapper around object storage**. Reliable, respectful personal-knowledge sync is the intersection of cross-OS filesystem hygiene, deterministic conflict resolution, careful cryptography, boring ACID transactions, and disciplined operational tooling.

Whether you are running Baper across your own MacBook and Linux desktop on a $5 VPS, hacking on an automated `/inbox` workflow with a scoped PAT, or reading our source code to borrow patterns for your own local-first app—we hope this 3-part tour gave you a clear map of how every gear turns under the hood.

Happy syncing!

*— The Baper Team*
