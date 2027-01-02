# Inside Baper & `baper-backend`: How We Built a Local-First Knowledge App and Its Single-Binary Rust Sync Engine

*Published: 2026-12-26 · Engineering Deep Dive (Part 1 of 3) · By the Baper Team*

![Baper and baper-backend Local-First Sync Architecture](./assets/baper-architecture-hero.png)

> **Series Navigation**
> - **Part 1 (You are here):** Architecture, the `baper-sync-proto` contract, Baper Layout v2, and the end-to-end sync handshake
> - **Part 2:** [5-Tier CAS Storage (`BZST`/`BRAW`/`BVIR`/Inline/S3), Zero-Knowledge E2EE, and Conflict-Free Merging](./2026-12-26-1818-blog-cas-storage-zero-knowledge-e2ee-and-conflict-free-merging.md)
> - **Part 3:** [Realtime WebSockets, Defense-in-Depth Security, and Running on a 512 MB VPS](./2026-12-26-1819-blog-realtime-websockets-security-and-running-on-a-512mb-vps.md)

> **Checked against the desktop app on 2027-01-02.** The server offers more than the app uses. This article now says so wherever the two differ; earlier versions described some server features as if the app already used them.

---

## Why We Built Both Sides of the Wire

When we started building **Baper**, we made one non-negotiable architectural promise to our users: **your workspace lives on your disk, as plain files you own, and works at full speed with the Wi-Fi switched off.**

A Baper workspace is not trapped inside a proprietary cloud database. It is an ordinary directory on macOS, Windows, or Linux containing your Markdown notes, PDFs, images, templates, and structured `.baper/state/` JSON metadata (PDF highlights, bookmarks, spaced-repetition flashcards, and learning progress). You can `grep` it, open it in Neovim or VS Code, back it up with `rsync`, or drop it into Git.

That local-first promise feels wonderful on a single laptop—until you open Baper on your second machine.

Early on, we tested every off-the-shelf file sync tool the community usually reaches for (Dropbox, iCloud Drive, OneDrive, Syncthing). Every single one broke down in subtle, infuriating ways when syncing a live knowledge workspace:

1. **Silent JSON state corruption:** Highlight a PDF on your MacBook and bookmark a page on your Windows desktop while offline. Generic file sync sees two different versions of `.baper/state/pdf-highlights.json` and either silently clobbers one or spawns a `pdf-highlights (Conflicted Copy).json` that the app never reads.
2. **Cross-OS Unicode & case-sensitivity landmines:** macOS APFS/HFS+ happily stores filenames in Unicode NFD (`Cafe\u{0301}.md`), while Linux and Windows use NFC (`Café.md`). Meanwhile, Linux treats `Notes/A.md` and `notes/a.md` as distinct files, whereas macOS and Windows collide them into one. Generic sync tools regularly duplicate files or stall on Windows reserved names (`CON`, `AUX`, `NUL`, trailing dots/spaces).
3. **No awareness of `.baper/` internals:** A generic file sync daemon happily uploads 500 MB of `.baper/cache/` search indexes, `.git/` objects, `node_modules/`, and half-written `.tmp` editor swap files—burning bandwidth and breaking atomic writes.
4. **No true Zero-Knowledge End-to-End Encryption (E2EE):** If you want a cloud server to never read your research notes *or even your filenames*, the encryption boundary has to live inside the app before bytes ever leave the device.
5. **No cheap server-side time machine or instant cross-device handoff:** Users want to jump from a PDF page on their desktop straight to the exact line on their laptop, rewind a whole folder to Tuesday at 14:00 after an accidental bulk edit, or capture a quick note from a mobile shortcut into `inbox/` using a tightly scoped API token.

So we built **`baper-backend`**: a single-binary Rust sync server (Axum + Tokio + SQLite WAL + Content-Addressed Storage) designed to run comfortably inside a **512 MB Linux VPS**, speaking a purpose-built protocol designed together with the Baper app.

![Baper Desktop Application with Live Cloud Sync Inspector](./assets/baper-desktop-sync-ui.png)
*Architectural UI mockup illustrating Baper's 3-pane Layout v2 workspace, synced PDF highlight callout, and live Cloud Sync Inspector. It is not a screenshot: the app does not use the `Idempotency-Key`, compressed JSON answers, or tombstone merging shown here yet.*

In this first deep dive, we want to open the hood and walk you—as engineers talking to the community—through **how the Baper client application and `baper-backend` actually talk to each other, why they are connected the way they are, and what happens to every byte from the moment you hit `Cmd+S` until it lands on your other machine.**

---

## The Glue Between Both Apps: One Protocol Contract (`baper-sync-proto`)

> **Corrected 2027-01-02.** An earlier version of this section said that the app and the server compile the same crate. The desktop app has its own compatible implementation.

Most client-server systems drift apart over time. The backend team implements path validation in Go or Python; the frontend team re-implements a "mostly equivalent" version in TypeScript; six months later a subtle edge case in Unicode normalization or retry headers causes an infinite sync loop.

We reduce that risk by writing the protocol down as one Rust crate: **`crates/baper-sync-proto`**.

**`baper-backend`** compiles against this crate. The **Baper desktop app**, also written in Rust, has its own implementation of the parts it needs. Its tests use a copy of the server's sync-rule cases and sample messages shaped like the crate's types. Having two implementations means that they can still drift apart, so a protocol change has to be made and tested on both sides.

The crate covers:

| Module | What It Defines |
|---|---|
| `baper_sync_proto` root | Every HTTP/WS request & response DTO, `SYNC_PROTOCOL_VERSION = 2`, 49 `SERVER_FEATURES` flags, `sha256_hex`, `is_valid_sha256`, `ErrorCode` enum, and header constants (`x-request-id`, `idempotency-key`, `idempotency-replayed`). |
| `paths` | Cross-OS canonicalization (`normalize_vault_path` / `normalize_e2ee_vault_path`): backslash→slash conversion, **Unicode NFD → NFC normalization**, traversal rejection (`..`, `.`, leading/trailing `/`), Windows reserved device names (`con`, `prn`, `aux`, `nul`, `com1`–`com9`, `lpt1`–`lpt9`), and E2EE encrypted-path length limits (`4096` bytes vs `1024` bytes plaintext). |
| `rules` | **Baper Layout v2** sync rules (`SyncRules`, `is_always_excluded`, `.baperignore` parser with gitignore negation semantics) and `SyncRulesDocument` served live at `GET /v1/sync-rules`. |
| `merge` | Conflict-free LWW-Element-Set JSON state mergers with tombstone dominance (`pdf-highlights.json`, `bookmarks.json`, `flashcards.json`, `memory.json`, `learn.json`), 3-way Markdown line merge, and RFC 6902 JSON Patch application. |
| `e2ee` | Client-side Zero-Knowledge cryptography: Argon2id (`64 MiB`, 3 passes, 1 lane), XChaCha20-Poly1305 streaming `BPRE2EE2` chunks, and path encryption. It also has `BPRWRAP1` key wrapping, which the desktop app does not use yet. |
| `retry` | Deterministic backoff + jitter (`RetryPolicy`), `Retry-After` parsing, permanent vs retryable `ErrorCode` classification, and WebSocket reconnect policy (`1001` vs `4001` vs `4002`). |
| `state_hash` | Order-independent 256-bit rolling XOR vault state commitment (`file_digest`, `apply_transition`, `encode_root`, `decode_root`) so that silent drift can be detected in O(1). |

Because both apps follow the same contract, **a client from an older release can still safely talk to a newer server** (and vice versa): `ErrorCode` is marked `#[non_exhaustive]` with `#[serde(other)] Unknown`, and new server capabilities are explicitly negotiated via `GET /healthz`.

---

## High-Level System Architecture

At a 10,000-foot view, the two systems form a **local-first hub-and-spoke topology** where every Baper client maintains a complete local copy of the workspace on disk and uses `baper-backend` as the authoritative linearizable commit log, deduplicated blob store, and real-time event router:

```mermaid
flowchart LR
    subgraph Clients["Baper Applications (macOS / Windows / Linux)"]
        direction TB
        C1["Baper Desktop #1\nLocal Vault + .baper/\nWatcher + Local Sync State\nBaper sync engine"]
        C2["Baper Desktop #2\nLocal Vault + .baper/\nWatcher + Local Sync State\nBaper sync engine"]
        C3["Quick Capture / Script\nScoped PAT (bpt_...)\nPOST /inbox"]
    end

    subgraph Edge["TLS Reverse Proxy (Host nginx / Caddy)"]
        PX["HTTPS + WSS Termination\nX-Forwarded-For Injection\nProxy Buffering Off on /blobs & /ws"]
    end

    subgraph Server["baper-backend (Single Rust Binary · 512 MB VPS)"]
        direction TB
        MW["Middleware Stack\nCORS -> RequestId -> Trace -> Metrics\nJSON Errors -> Panic Catch -> Concurrency Cap\nTrusted-Proxy Rate Limiter -> zstd Wire"]
        HTTP["Axum REST API (/v1/*)\nAuth / Vaults / Sync / Blobs\nHistory / Shares / Export / Admin"]
        WS["WsHub (/v1/ws)\nhello · vault_changed · presence\nsecurity_event · ws_repair · resync"]
        SQLITE[("SQLite WAL\n1 Writer + N Readers\nVaults · Files · Changes\nRevisions · Devices · PATs")]
        CAS[("CAS Blob Store\nBZST · BRAW · BVIR\nSQLite blob_inline\n.uploads/ · .quarantine/")]
        BG["Background Tasks\nAuto-GC + WAL Truncate\nOnline Backup + Scrubber\nBatched last_seen_at Flush"]
    end

    S3[("Optional S3 / R2 / B2\nCold Tier + Presigned URLs")]

    C1 <-->|"HTTPS (JSON + Streaming Blobs)\nWSS /v1/ws"| PX
    C2 <-->|"HTTPS + WSS /v1/ws"| PX
    C3 -->|"HTTPS POST /v1/vaults/{id}/inbox"| PX
    PX <--> MW
    MW --> HTTP
    MW --> WS
    HTTP --> SQLITE
    HTTP --> CAS
    WS <--> HTTP
    BG --> SQLITE
    BG --> CAS
    CAS <-->|"Cold Hydration & Replication"| S3
```

Notice what **does not** happen:
- Baper **never** blocks typing, searching, or PDF reading on the network. All UI operations read and write your local filesystem first.
- The server **never** needs to mount your filesystem or speak proprietary RPCs; everything travels over standard HTTPS + WebSocket, which survives corporate firewalls, VPNs, and reverse proxies effortlessly.
- Because `baper-backend` exposes a **linear monotonic sequence counter (`seq`) per vault** inside SQLite transactions, clients never have to guess clock skew between laptops. A MacBook whose system clock is 3 minutes fast cannot silently overwrite a Linux workstation's edit.

---

## Understanding Baper Layout v2: What Syncs and What Stays Local

A critical piece of *why* Baper and `baper-backend` are tightly co-designed is **Baper Layout v2**. A real knowledge workspace mixes precious user-authored content with disposable machine-local artifacts.

Inside a Baper project folder on disk, files fall into three tiers enforced by `baper_sync_proto::rules::SyncRules`:

1. **Always Synced (Core Workspace & Portable State)**
   - User notes (`*.md`), PDFs, images, attachments, folders
   - `.baper/state/*` (`pdf-highlights.json`, `bookmarks.json`, `flashcards.json`, `memory.json`, `learn.json`)
   - `.baper/templates/` and `.baper/packs/`
2. **Opt-In Sync (`SyncRules::include_ai`)**
   - `.baper/ai/`, `.baper/chats`, `.baper/prompts.jsonl`, `.baper/landings.jsonl`, `.baper/ai-templates.json` — off by default because AI chat logs can grow quickly, toggleable per project in Baper settings.
   - Plus user-defined `.baperignore` rules using familiar `.gitignore` semantics (including `!negation` and anchored `/patterns`).
3. **Hard-Excluded Everywhere (`is_always_excluded`) — Enforced on BOTH Client AND Server**
   - VCS & build directories: `.git/`, `.svn/`, `.hg/`, `node_modules/`, `target/`
   - OS junk files (case-insensitive): `.DS_Store`, `Thumbs.db`, `desktop.ini`
   - Atomic-write temp files: `.tmp*`, `.baper-rename-*`
   - Machine-local Baper internals: `.baper/cache/`, `.baper/legacy-*`, or a bare `.baper` file

Why enforce hard exclusions on the **server** too? Because if an older client or third-party script ever tries to commit `.git/HEAD` or `.baper/cache/index.db` into a non-E2EE vault, `baper-backend` rejects it immediately with `400 {"code": "path_excluded", "path": "..."}` rather than polluting every other device's vault. A client can also query `GET /v1/sync-rules` to compare its filter with the server's `SyncRulesDocument`. The desktop app does not do this at run time; its tests use a copy of the server's rule cases instead.

---

## How Both Systems Connect: From "Sign In" to First Sync

When a user opens **Baper → Settings → Cloud Sync**, types `https://sync.example.com`, and clicks **Sign In**, here is the exact wire dance that establishes the link between the app and `baper-backend`:

### Step 1: Capability Discovery (`GET /healthz`)

Before sending credentials or assuming protocol features, Baper calls `GET /healthz` (unauthenticated, always returns HTTP `200` with `"status": "ok" | "degraded"`):

```json
{
  "status": "ok",
  "version": "0.1.0",
  "db_ok": true,
  "blobs_ok": true,
  "protocol": 2,
  "max_blob_bytes": 104857600,
  "features": [
    "resumable_uploads", "vault_scoped_blobs", "raw_blobs",
    "blob_ranges", "commit_preflight", "chunked_blobs",
    "idempotency_keys", "manifest_etag", "manifest_pagination",
    "virtual_compose", "zstd_wire", "blob_batch", "vault_state_hash",
    "ws_hello", "ws_resync", "ws_heartbeat", "ws_repair", "ws_presence",
    "delta_patch", "e2ee_key_wrap", "passkeys", "device_pairing", ...
  ]
}
```

Why is this feature-flag list so important? Because **we ship desktop updates and server updates independently**. A client can inspect `features` and adapt. The desktop app does this for some of them:
- If `chunked_blobs` is advertised, Baper cuts files of 4 MB and more into content-defined chunks and uploads only the chunks the vault lacks. Encrypted vaults do this only when **Send large files in pieces** is on.
- If `client_meta` is advertised, Baper attaches a keyed fingerprint to revisions in encrypted vaults, so other devices can skip needless downloads.
- `zstd_wire` (compressed JSON answers) and `blob_batch` (many small blobs in one request) are available to other clients; the desktop app does not use them yet.
- If `password_reset_email` is present, Baper shows *"Email me a reset code"* in the login dialog; if absent (the server cannot send email), the server's administrator creates a reset code instead.

### Step 2: Authentication & Device Registration

The server supports **four** ways to sign in. The desktop app uses the first two; passkeys and pairing are ready on the server but not in the app yet:
1. **Email + Password (+ optional TOTP / Recovery Code):** `POST /v1/auth/login` (Argon2id verification, bounded by a dedicated `argon2_sem` concurrency semaphore so a login burst can never starve SQLite).
2. **One-Time Invite Registration:** `POST /v1/auth/register` with an invite token generated by CLI (`baper-backend invite create`) or Admin API (`POST /v1/admin/invites`).
3. **Passkeys (WebAuthn ES256 / EdDSA):** `POST /v1/auth/passkeys/login/start` → `finish`.
4. **QR / Short-Code Device Pairing:** A new device calls `POST /v1/auth/pair/start`, displays a short code/QR, an already-signed-in device approves it via `POST /v1/auth/pair/approve` (optionally attaching an E2EE-encrypted vault key bundle!), and the new device polls `GET /v1/auth/pair/{id}?code=...` to receive fresh session tokens—no typing long passphrases on a new machine!

Every successful sign-in creates a row in the `devices` table and issues:
- A short-lived **Access Token** (`bpa_<64 hex>`, default 7 days), stored in SQLite only as its SHA-256 hash.
- A long-lived **Refresh Token** (`bpr_<64 hex>`, default 90 days) with **rotation + reuse theft detection** (`POST /v1/auth/refresh`): rotating a refresh token keeps the old hash valid for only a 30-second network-retry grace window; replaying an older refresh token outside that window immediately revokes the entire device session and records a `token_theft_suspected` security event!

### Step 3: Linking a Local Folder to a Cloud Vault

Once signed in, Baper lists vaults (`GET /v1/vaults`) or creates a new one (`POST /v1/vaults`, either standard or `e2ee: true` with a salt and a key check token).

Baper stores the binding in a local file, `sync.json` in the project's cache folder (account details are kept separately):
- The linked vault and the project's sync settings
- `last_seq`: the highest vault sequence number this device has fully applied locally
- A local per-file sync index mapping every normalized relative `path` → `(rev, hash, size, mtime_ms)` representing the **base state** at the last clean sync.

That local base state is what makes 3-way merging, offline edits, rename detection, and conflict-free convergence possible.

---

## Inside the Sync Engine: The 4-Phase Interaction Loop

Now let's trace what happens during an actual sync cycle between a Baper client and `baper-backend`. Every sync cycle—whether triggered by a local file save, a WebSocket `vault_changed` push, a wake-from-sleep event, or a manual click on **Sync Now**—follows the exact same deterministic 4-phase loop:

```mermaid
sequenceDiagram
    autonumber
    participant FS as Local Filesystem
    participant App as Baper Client (Sync Engine)
    participant API as baper-backend (HTTP /v1)
    participant WS as baper-backend (WS /v1/ws)
    participant DB as SQLite WAL + CAS Blobs

    Note over App,WS: Persistent WebSocket subscribed to user's vaults
    FS->>App: User edits notes/architecture.md (local save)
    App->>App: Normalize path (NFC), check SyncRules & .baperignore
    App->>App: Compute SHA-256 (or encrypt with E2EE VaultKey first)

    rect rgb(30, 41, 59)
    Note over App,DB: Phase 1 — Pull Remote Changes First
    App->>API: HEAD /v1/vaults/{id}/seq
    API-->>App: 204 X-Vault-Seq: 418, X-Vault-State-Hash: 9f4a...
    alt local last_seq < 418
        App->>API: GET /v1/vaults/{id}/changes?since=415
        API->>DB: Read changes > 415 from WAL reader pool
        API-->>App: 200 { changes: [...], latest_seq: 418, state_hash: "9f4a..." }
        App->>API: GET /v1/vaults/{id}/blobs/{hash}
        API-->>App: Blob bytes (encrypted in an E2EE vault)
        App->>FS: Atomic write (or 3-way Markdown / JSON state merge if locally dirty)
    end
    end

    rect rgb(23, 37, 84)
    Note over App,DB: Phase 2 — Content-Addressed Deduplication Check
    App->>API: POST /v1/vaults/{id}/blobs/missing { hashes: [h_new] }
    API->>DB: Check vault_blobs visibility for vault_id
    API-->>App: 200 { missing: [h_new] } (or [] if already present!)
    end

    rect rgb(20, 45, 45)
    Note over App,DB: Phase 3 — Upload Missing Blobs (Adaptive Transport)
    alt Normal file
        App->>API: PUT /v1/vaults/{id}/blobs/{h_new}
    else Large file (> threshold)
        App->>API: Resumable /uploads OR Chunked /blobs/compose (BVIR)
    end
    API->>DB: Verify SHA-256, fsync CAS file, mark vault_blobs visible
    API-->>App: 200 { hash, raw_size, stored_size, deduplicated }
    end

    rect rgb(49, 28, 66)
    Note over App,DB: Phase 4 — Atomic Optimistic-Concurrency Commit
    App->>API: POST /v1/vaults/{id}/commit<br/>{ ops: [{ op: "put", path: "notes/architecture.md", base_rev: 12, hash: h_new, size, mtime_ms }] }
    API->>DB: BEGIN IMMEDIATE -> verify base_rev, authoritative size, quota -> bump seq=419 -> update rolling XOR state_hash -> COMMIT
    API-->>App: 200 { latest_seq: 419, state_hash: "c21e...", committed: [{ path, rev: 13, seq: 419 }] }
    API->>WS: Broadcast VaultChanged { vault_id, seq: 419, origin_device_id }
    WS-->>App: (Ignored by origin device, other devices start a sync)
    end
```

Let's examine **why** every single detail in those 4 phases exists:

### 1. Why `HEAD /v1/vaults/{id}/seq` Comes First (Ultra-Cheap Heartbeat)
When a laptop wakes from sleep or polls after a brief offline drop, it doesn't need to download a full manifest. A `HEAD /v1/vaults/{id}/seq` request returns zero body bytes and two headers:
- `X-Vault-Seq: 418`
- `X-Vault-State-Hash: 9f4a...`

If the sequence number matches the last one the client has seen, nothing new is waiting on the server, and a sync with no local changes ends there. The desktop app uses only the sequence number today. A client could also compare the state hash, as described below.

### 2. Why Blobs Are Always Uploaded *Before* Committing Metadata
In `baper-backend`, **metadata commits never carry file bytes** (except tiny RFC 6902 JSON patches and `/inbox` quick captures). Instead:
1. Client checks `POST /v1/vaults/{id}/blobs/missing` with many SHA-256 hashes at once (the app sends up to 4,000).
2. Only hashes not yet visible to that vault are uploaded.
3. Because blobs are **content-addressed by SHA-256**:
   - **In a standard vault, renaming or moving a 50 MB PDF uploads 0 bytes.** (In an encrypted vault the contents are tied to the path, so the file is encrypted and uploaded again.) The `rename` op in `POST /commit` simply atomically tombstones `old_path` and creates `new_path` pointing at the existing `hash` (while recording `renamed_from` lineage so history follows the file across renames!).
   - **Duplicating a template or reverting a file uploads 0 bytes** in a standard vault, as long as the server still has that content.
   - **Interrupted uploads never corrupt the vault.** Until `POST /commit` succeeds, uncommitted blobs sit invisible to other devices and are bounded by `max_pending_blob_bytes` (512 MiB default) and swept by GC if abandoned.

### 3. Why `POST /commit` Uses Optimistic Concurrency (`base_rev`) + `Idempotency-Key`
Every op in a commit batch (`put`, `delete`, `rename`, or `patch`) declares the `base_rev` the client thinks the server currently has for that path (`0` for a brand-new file).

Inside a single SQLite `BEGIN IMMEDIATE` transaction, `baper-backend`:
1. Verifies every op's path (canonicalization, hard-excluded rules, case-insensitive collision check against all live files in the vault!).
2. Verifies every op's `base_rev` matches the current DB revision. If **even one** op has a stale `base_rev`, the **entire transaction rolls back** and returns `409 Conflict` with exact `ConflictDetail` structs (current `server_rev`, `server_hash`, `server_deleted`, `server_mtime_ms`) so the client knows *precisely* what changed remotely.
3. Verifies the **authoritative stored blob size** from the `blobs` table matches the client's declared `size` (preventing quota spoofing!).
4. Checks both per-vault and per-account storage quotas (`507 quota_exceeded` with exact `QuotaInfo` numbers if exceeded).
5. Atomically updates `files`, appends to `changes` and `revisions`, updates `vaults.latest_seq`, `live_files`, `live_bytes`, and the rolling XOR `state_hash`, and stores the serialized response in `idempotency_keys` (so if the Wi-Fi drops right as the `200 OK` response is in flight, the client's retry with the same `Idempotency-Key` receives an exact replay with `Idempotency-Replayed: true` instead of a false `409 Conflict`!). The desktop app does not send this key yet. It sends a commit again after a dropped connection or a `429`, `502`, `503`, or `504`, but not after a `500`, because that commit may already have been applied. Without the key, a repeat of a commit that did succeed is checked against `base_rev` like any other commit.

Want to check before uploading gigabytes? Calling `POST /v1/vaults/{id}/commit?dry_run=true` runs that exact same validation inside a transaction and rolls it back, returning a `CommitPreflightResponse` listing any conflicts, missing blobs, or quota shortfalls before a single byte of blob upload starts! The desktop app does not use it; its link preview compares the folder with the vault itself.

---

## Detecting Silent Drift with Rolling XOR `vault_state_hash`

> **Corrected 2027-01-02.** An earlier version of this section said that the desktop app compares this hash and repairs differences by itself. The server provides the hash, but the desktop app does not use it yet.

One of our favorite engineering details in `baper-backend` is **`vault_state_hash`** (defined in `crates/baper-sync-proto/src/state_hash.rs` and persisted by `crates/baper-server/src/state_hash.rs`).

In distributed sync systems, the scariest bug is **silent drift**: a client thinks it is at `seq = 418`, the server is at `seq = 418`, yet due to an interrupted write, disk error, or client bug 3 weeks ago, one file on disk has the wrong revision or went missing.

Traditional sync engines only discover silent drift by periodically downloading the entire vault manifest (thousands of rows) and diffing it. Instead, we gave every vault a **256-bit order-independent rolling XOR state hash**:

```text
For every live (non-deleted) file entry (path, rev, hash):
    leaf = SHA-256("baper-state-v1:" || path || "\0" || rev.to_le_bytes() || "\0" || hash)

vault_state_hash = XOR of all live leaf digests in the vault
```

Because XOR is **commutative, associative, and its own inverse (`A ^ A = 0`)**:
- Updating a single file in a 100,000-file vault updates `vault_state_hash` in **O(1)** time:
  `new_root = old_root ^ old_leaf ^ new_leaf`
- Deleting a file is O(1): `new_root = old_root ^ old_leaf`
- Adding a file is O(1): `new_root = old_root ^ new_leaf`
- Every `HEAD /seq`, `GET /manifest`, `GET /changes`, and `POST /commit` returns `state_hash`.

A client that keeps the same digest for its own copy can compare it with `X-Vault-State-Hash`. If the sequence numbers match but the hashes do not, something has drifted, and the client can fetch the full manifest (`GET /manifest`) to find out what. **The desktop app does not do this yet.** The diagram shows a sync cycle for a client that does:

```mermaid
stateDiagram-v2
    [*] --> Idle
    Idle --> CheckingHead: Timer / File Change / WS VaultChanged
    CheckingHead --> Idle: seq matches AND state_hash matches
    CheckingHead --> FullManifestReconcile: seq matches BUT state_hash DIFFERS (drift!)
    CheckingHead --> PullingChanges: local_seq < server_seq
    PullingChanges --> DownloadingBlobs: Remote changes received
    DownloadingBlobs --> MergingLocal: Blobs verified (SHA-256)
    MergingLocal --> CheckingMissing: Local dirty ops queued?
    CheckingMissing --> UploadingBlobs: Missing hashes > 0
    CheckingMissing --> Committing: All hashes already deduplicated
    UploadingBlobs --> Committing: Blobs stored & verified
    Committing --> Idle: 200 OK (seq & state_hash updated)
    Committing --> PullingChanges: 409 Conflict (rebase & merge)
    Committing --> Retrying: 429 / 503 / 504 (RetryPolicy + Idempotency-Key)
    Retrying --> Committing: Backoff elapsed
    FullManifestReconcile --> Idle: Self-healed & state_hash verified
```

---

## Sparse Sync, Quick Capture, and Beyond Desktop

Because the sync protocol separates **metadata** (`manifest` / `changes`), **blobs** (`CAS`), and **auth scopes** (`bpa_` vs `bpt_`), the server API can serve more than full-vault desktop mirrors. Scripts and other clients can use sparse sync and the inbox today; the desktop app itself syncs whole vaults:

- **Sparse Sync (`?prefix=notes/work/`):** A client can pass `?prefix=...` to `GET /manifest`, `GET /changes`, `GET /export`, and `POST /restore-batch` to sync only a specific subfolder of a huge multi-gigabyte vault.
- **Quick-Capture Inbox (`POST /v1/vaults/{id}/inbox`):** An iOS Shortcut, Raycast extension, or CLI script holding an `inbox`-scoped Personal Access Token (`bpt_...`) restricted to `path_prefix: "inbox"` can send plain UTF-8 Markdown straight to `POST /inbox` (with optional `append: true` + `expected_rev` CAS!). The server hashes, stores (even disklessly in `blob_inline` for tiny notes!), commits, updates `state_hash`, fires webhooks, and pushes a WebSocket event so the note pops up inside Baper on your desktop in milliseconds.
- **Multi-User Shared Vaults:** Vaults have a `vault_members` RBAC table (`owner`, `editor`, `viewer`), so teams or study groups can share a single vault with real-time WebSocket updates and activity feeds (`GET /activity`). The server can also store a wrapped E2EE key per member, although the desktop app does not use this yet.

---

## Coming Up in Part 2

In Part 1, we walked through how Baper and `baper-backend` connect, negotiate features, follow the `baper-sync-proto` contract, and stay converged via `seq` and `base_rev`, and how the server's rolling XOR `state_hash` can reveal drift.

In **[Part 2: Under the Hood of Baper Sync — 5-Tier CAS Storage, Zero-Knowledge E2EE, and Conflict-Free Merging](./2026-12-26-1818-blog-cas-storage-zero-knowledge-e2ee-and-conflict-free-merging.md)**, we go even deeper into the storage and cryptography engine:
- How our **5-tier blob engine** (`BZST`, `BRAW`, `BVIR` virtual chunk recipes with `O(log K)` range seeks, SQLite `blob_inline`, and S3 cold tier) works under the hood
- How **Zero-Knowledge E2EE** (`BPRE2EE2` streaming AEAD) keeps file contents and names from the server, and what the server can still see
- How **JSON state merging** and **3-way Markdown merging** avoid most conflict copies.
