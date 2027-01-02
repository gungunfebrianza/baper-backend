# Under the Hood of Baper Sync: 5-Tier CAS Storage (`BZST`/`BRAW`/`BVIR`), Zero-Knowledge E2EE, and Conflict-Free Merging

*Published: 2026-12-26 · Engineering Deep Dive (Part 2 of 3) · By the Baper Team*

![5-Tier CAS Storage, Zero-Knowledge E2EE, and Conflict-Free Merging](./assets/baper-cas-e2ee-merge.png)
*The merging column shows the rules in the protocol crate. The desktop app has its own merge, described below, which does not use tombstones.*

> **Series Navigation**
> - **Part 1:** [Architecture, the `baper-sync-proto` contract, Baper Layout v2, and the end-to-end sync handshake](./2026-12-26-1817-blog-how-baper-and-baper-backend-work-under-the-hood.md)
> - **Part 2 (You are here):** 5-Tier CAS Storage (`BZST`/`BRAW`/`BVIR`/Inline/S3), Zero-Knowledge E2EE, and Conflict-Free Merging
> - **Part 3:** [Realtime WebSockets, Defense-in-Depth Security, and Running on a 512 MB VPS](./2026-12-26-1819-blog-realtime-websockets-security-and-running-on-a-512mb-vps.md)

> **Checked against the desktop app on 2027-01-02.** The server offers more than the app uses. This article now says so wherever the two differ; earlier versions described some server features as if the app already used them.

---

## Why Storage, Cryptography, and Merging Are One Problem

In Part 1, we traced how a Baper client talks to `baper-backend` through `GET /healthz`, `HEAD /seq`, `GET /changes`, `POST /blobs/missing`, and atomic `POST /commit`.

Now let's go beneath the HTTP layer and look at the three hardest engineering challenges of a local-first knowledge sync platform:

1. **Storage efficiency & integrity:** A real research vault holds 10,000 tiny 2 KB Markdown notes *and* 80 MB annotated PDFs *and* encrypted ciphertext blobs (which do not compress at all). How do you store all of them on a small VPS without wasting CPU, doubling disk space on chunked uploads, leaking cross-tenant data, or risking silent bit rot?
2. **True Zero-Knowledge E2EE:** How do you encrypt file contents *and* filenames on the client so the VPS never sees plaintext, stream 100 MB encrypted files in O(1) RAM, and be clear about what the server can still see?
3. **Conflict-free convergence:** When two offline laptops edit `.baper/state/pdf-highlights.json` or the same Markdown note, how do both devices converge cleanly without losing annotations or resurrecting deleted items as zombies?

Here is exactly how we engineered all three inside `baper-server` and `baper-sync-proto`.

---

## Part A: The 5-Tier Content-Addressed Blob Engine (`BlobStore`)

Every file revision in `baper-backend` is addressed by the lowercase 64-hex SHA-256 digest of its stored payload (`<data_dir>/blobs/<hash[0..2]>/<hash>.zst`).

Early versions of `baper-backend` simply zstd-compressed every incoming blob and wrote it to disk. In production, we quickly discovered that **one blob format does not fit all workloads**:
- Compressing PDFs, PNGs, JPEGs, and XChaCha20-Poly1305 E2EE ciphertext burns CPU on a 1 vCPU VPS and actually makes the file *larger*—and breaks instant `Seek()` on HTTP `Range` downloads.
- Composing a 60 MB PDF from 4 MB chunks into a second 60 MB concatenated file **doubles disk usage** (60 MB of chunks + 60 MB concatenated file = 120 MB).
- Storing 50,000 tiny 400-byte Markdown notes as individual ext4 files wastes inodes and directory entries.
- Storing gigabytes of cold media attachments purely on expensive VPS NVMe disk drives up hosting costs.

So we evolved `BlobStore` (`crates/baper-server/src/blobs.rs`) into a **5-representation unified storage engine**, all hidden behind a single `resolve_blob_for_read` abstraction and transparent to clients:

```mermaid
flowchart TD
    IN["Incoming Blob / Chunks / Inbox Note"] --> Q1{"Tiny blob <= BAPER_INLINE_BLOB_MAX_BYTES?"}
    Q1 -->|"Yes (e.g. <= 4 KiB)"| INLINE["Tier 1: SQLite blob_inline\nZero filesystem inodes\nSingle-transaction commit"]
    Q1 -->|"No"| Q2{"Composed from chunks\n(POST /blobs/compose)\n& BAPER_VIRTUAL_COMPOSE=true?"}
    Q2 -->|"Yes"| BVIR["Tier 2: BVIR Virtual Recipe\nMagic 'BVIR' + JSON Vec<ChunkRef>\n0x duplication · O(log K) Range seeks"]
    Q2 -->|"No (direct upload / resumable)"| SAMPLE["Adaptive 64 KiB Probe\nCompress first 64 KiB with zstd"]
    SAMPLE --> Q3{"compressed_len <= 97% of raw?"}
    Q3 -->|"Yes (Markdown, JSON, logs)"| BZST["Tier 3: BZST Standard zstd\nMagic 28 B5 2F FD\n3x–6x smaller on disk"]
    Q3 -->|"No (PDF, PNG, E2EE ciphertext)"| BRAW["Tier 4: BRAW Raw Passthrough\nMagic 'BRAW' + raw bytes\n0% CPU waste · O(1) Seek Range"]
    BZST --> S3Q{"S3 configured &\nsize >= s3_cold_threshold?"}
    BRAW --> S3Q
    S3Q -->|"Yes (async replication)"| S3["Tier 5: S3 / R2 / B2 Cold Tier\nSigV4 Presigned URLs\nOn-demand hydration (incl. BVIR chunks)"]
    S3Q -->|"No"| LOCAL["Hot Local CAS Disk\n<blobs>/<aa>/<hash>.zst"]
```

Let's unpack the mechanics of each tier:

### 1. Adaptive `BZST` vs `BRAW` Streaming Uploads (`Sink`)
When a client streams `PUT /v1/vaults/{id}/blobs/{hash}` (or completes a resumable upload), `BlobStore` never buffers the full file in RAM. Instead, its `Sink` buffers **only the first 64 KiB (`SAMPLE_BYTES`)**, runs a single zstd probe, and makes a streaming decision:
- If `compressed_len <= 0.97 * probe.len()` (`RAW_RATIO = 0.97`): streams the rest of the upload through a streaming `zstd::stream::write::Encoder` into `.tmp/<uuid>` (`BZST`).
- Otherwise (already compressed PDF/image or random-looking E2EE ciphertext): writes the 4-byte magic `b"BRAW"` followed by raw bytes directly into a `BufWriter` (`BRAW`).

Even better: if the client already sent `Content-Encoding: zstd` on upload (with `zstd_wire`), `baper-backend` decompresses in a bounded streaming pipe while verifying SHA-256—**never expanding a 100 MB payload into RAM** (defeating zip-bomb OOM attacks!).

And before any blob file is renamed into `<root>/<aa>/<hash>.zst`:
1. The SHA-256 hash computed over the plaintext bytes is verified against `{hash}` (`400 Bad Request` on mismatch).
2. `file.sync_all()` flushes the data blocks to disk, `std::fs::rename(&tmp, &target)` atomically swaps it into place, and `sync_dir(parent)` fsyncs the shard directory. With SQLite at `synchronous = NORMAL`, this guarantees a power cut can **never** leave a committed `files` row pointing at a zero-byte or missing blob!
3. An RAII `TempFileGuard` wraps every `.tmp/` path—if the client disconnects mid-upload or hits a timeout, dropping the async future deletes the temp file immediately.

### 2. Virtual Composed Blobs (`BVIR`) with `O(log K)` Range Seeks
When you change a small part of a 40 MB file, Baper doesn't have to re-upload 40 MB. Using `chunked_blobs`, the client splits the file into chunks (the server accepts up to 4,096 chunks of at most 8 MiB each), uploads only the chunks the vault lacks via `PUT /blobs/{chunk_hash}`, and calls:

```http
POST /v1/vaults/{id}/blobs/compose
Content-Type: application/json

{
  "hash": "<sha256-of-whole-40mb-pdf>",
  "size": 41943040,
  "chunks": [
    { "hash": "<chunk-0-sha256>", "size": 4194304 },
    { "hash": "<chunk-1-sha256>", "size": 4194304 },
    ...
  ]
}
```

With `BAPER_VIRTUAL_COMPOSE=true` (on by default), `baper-backend` streams the chunks in order strictly to verify that their sizes sum to `size` and their concatenated SHA-256 equals `hash`—and then instead of writing a duplicate 40 MB file on disk, it writes a **~900-byte `BVIR` recipe file**:

```text
[4 bytes: "BVIR"][JSON: [{"hash":"...","size":4194304}, ...]]
```

And records the chunk edges in `virtual_blob_chunks` so GC and `status` know those constituent chunks are pinned by any live vault referencing the composed blob!

When a client requests `GET /v1/vaults/{id}/blobs/{hash}` with `Range: bytes=25000000-25065535`, `VirtualReader::open_at` runs a **binary search (`O(log K)`)** over the cumulative chunk offsets, opens *only* chunk #5 at its exact intra-chunk offset, and streams the exact 64 KiB slice immediately!

### 3. Vault-Scoped Visibility (`vault_blobs`) — Preventing Cross-Tenant Existence Oracles
Global CAS deduplication is awesome for disk space, but naive global deduplication has a famous security flaw: if Alice uploads a confidential PDF with hash `H`, and Bob sends `POST /blobs/missing { hashes: [H] }` and gets back `missing: []`, Bob just proved that *someone on the server owns that exact confidential document*!

We close that oracle cleanly with the **`vault_blobs(vault_id, hash, created_at)`** table:
- `POST /blobs/missing` and `GET /blobs/{hash}` ONLY answer "exists" if `(vault_id, hash)` is present in `vault_blobs`!
- If Bob uploads `H` himself via `PUT /blobs/{H}`, the server hashes his upload stream to **prove possession** (`Sink::Discard`), verifies the digest matches `H`, stores zero duplicate bytes on disk, and only then grants `(bob_vault_id, H)` visibility in `vault_blobs`!

### 4. Background Scrubber and Repair Requests (`ws_repair`)
Bit rot happens. Every 5 minutes, `baper-backend` runs a rotating slice of the blob store through `scrub::scrub_batch` (`BAPER_SCRUB_BLOBS_PER_HOUR = 360`), decompressing each blob and verifying both its SHA-256 digest and recorded `raw_size`.

If a blob fails verification:
1. It is atomically moved out of the live store into `<blobs>/.quarantine/<hash>.<timestamp>.zst`.
2. An alert webhook (`blob_corrupt`) fires to the operator.
3. **`broadcast_repair_requests`** pushes a **`WsEvent::RepairBlob { vault_id, hash }`** over WebSocket to every connected Baper client that belongs to a vault referencing that hash! A client that understands this message can upload its healthy copy again. **The desktop app does not do this yet**, so for now the operator restores a damaged blob from a backup.

---

## Core SQLite Schema: How Metadata & Blobs Fit Together

Everything about vault state, history, permissions, quotas, and credentials lives in a single ACID SQLite WAL database (`baper.db`, 11 versioned migrations `001_initial` through `011_hardening_fixes`):

```mermaid
erDiagram
    users ||--o{ devices : "has sessions"
    users ||--o{ api_tokens : "issues PATs"
    users ||--o{ webauthn_credentials : "registers passkeys"
    users ||--o{ vault_members : "belongs to"
    vaults ||--o{ vault_members : "grants RBAC + wrapped E2EE key"
    vaults ||--o{ files : "current live/tombstone state"
    vaults ||--o{ changes : "monotonic seq log"
    vaults ||--o{ revisions : "30-day time machine"
    vaults ||--o{ vault_blobs : "tenant visibility"
    vaults ||--o{ vault_webhooks : "HMAC event hooks"
    vaults ||--o{ vault_shares : "public share links"
    blobs ||--o{ vault_blobs : "deduplicated CAS"
    blobs ||--o| blob_inline : "optional SQLite micro-blob"
    blobs ||--o{ virtual_blob_chunks : "BVIR chunk edges"

    vaults {
        TEXT id PK
        TEXT user_id FK
        INTEGER e2ee
        TEXT e2ee_salt
        TEXT e2ee_wrapped_key
        INTEGER latest_seq
        TEXT state_hash
        INTEGER live_files
        INTEGER live_bytes
    }

    files {
        TEXT vault_id PK
        TEXT path PK
        INTEGER rev
        TEXT hash
        INTEGER size
        INTEGER deleted
        TEXT renamed_from
    }

    blobs {
        TEXT hash PK
        INTEGER raw_size
        INTEGER stored_size
        INTEGER compressed
        TEXT storage
        INTEGER s3_synced
    }
```

---

## Part B: Zero-Knowledge End-to-End Encryption

> **Corrected 2027-01-02.** An earlier version of this section described separate content, path, and check keys, per-segment path encryption, and instant passphrase changes. The desktop app does not work that way. For a full walkthrough, see [How Baper Vaults and Encryption Work](./2027-01-02-1113-blog-how-baper-vaults-and-encryption-work-from-client-to-backend.md).

When a user creates a Baper vault with **end-to-end encryption**, our security goal is strict: **even if an attacker gets root access to the VPS, dumps `baper.db`, and copies the entire `/blobs` directory, they cannot read your notes or filenames without your passphrase or Recovery Key.** They can still try to guess a weak passphrase, so choose a strong one.

The desktop app and `crates/baper-sync-proto/src/e2ee.rs` implement the same base format:

```mermaid
flowchart LR
    PASS["User passphrase<br/>+ 16-byte vault salt"] -->|"Argon2id<br/>64 MiB, 3 passes, 1 lane"| KEY["Vault key<br/>32 bytes, never sent to the server"]
    KEY -->|"64 KiB chunks<br/>XChaCha20-Poly1305"| EBLOB["BPRE2EE2 blob"]
    KEY -->|"Whole path, deterministic<br/>XChaCha20-Poly1305"| EPATH["Encrypted path<br/>e2ee/xx/..."]
    KEY -->|"Encrypts a fixed text"| CHECK["Key check token<br/>(verifies the passphrase on unlock)"]
```

- **One vault key:** in the base format, the key derived from the passphrase directly encrypts contents, paths, and the check token. The associated data differs for each use, so a value made for one purpose is not accepted for another.
- **Whole-path encryption:** the path is encrypted as a single value, which hides folder structure. The same path always gives the same result, so that all devices agree on where a file lives.
- **Recovery Key:** `BAPER-RECOVERY-1-...` contains the vault key itself. Anyone who has it can decrypt the vault's contents.

### Key Wrapping (`BPRWRAP1`): Available in the Protocol, Not Yet in the App
The protocol library can also encrypt a random vault key under a key made from the passphrase, and the server can store that wrapped key for a vault or for each member. This design would allow a passphrase change, or a separate passphrase per member, without uploading files again.

**The desktop app does not use it yet.** Today it cannot change the passphrase of an existing vault, and members of an encrypted vault share its passphrase or Recovery Key.

### Streaming AEAD (`BPRE2EE2`)
Plain XChaCha20-Poly1305 requires authenticating the whole buffer before releasing plaintext, which would spike RAM on a 100 MB PDF. The `BPRE2EE2` envelope encrypts in **64 KiB chunks** and binds each chunk's index and final-chunk flag into the associated data, so an attacker cannot reorder, truncate, or drop chunks. Memory use stays small whatever the file size.

### What the Server Sees vs. Doesn't See
- **Server sees:** the vault's name, sequence numbers, encrypted paths (up to `E2EE_MAX_PATH_BYTES = 4096`), ciphertext sizes and SHA-256 hashes, modification times, and which member and device made each change.
- **Server does not see:** filenames, folder names, file contents, the passphrase, or the vault key. Because paths are ciphertext, the server-side `purge-excluded` command skips E2EE vaults; clients apply the sync rules before encrypting.

---

## Part C: Conflict-Free Merging & Server-Side Time Machine

What happens when two offline laptops *both* edit the same file and Device B gets `409 Conflict` from `POST /v1/vaults/{id}/commit`?

Baper pulls the remote revision and merges it with your local version **on your device**. The `baper_sync_proto::merge` module contains one version of these rules; the desktop app has its own, which works like this:

```mermaid
flowchart TD
    CONF["Path P changed here<br/>and on another device"] --> T{"What kind of file is P?"}
    T -->|"Known .baper state file<br/>(highlights, bookmarks, flashcards...)"| JSON["Merge item by item<br/>the newer item wins"]
    JSON --> CLEAN["Write the merged file<br/>and commit it"]
    T -->|"Note (.md, .txt, up to 2 MB)"| MD["3-way merge against<br/>the last synced version"]
    MD --> MDQ{"Did everything merge?"}
    MDQ -->|"Yes"| CLEAN
    MDQ -->|"No, the same lines changed"| COPY["Keep both: cloud lines in the note,<br/>your full text in a conflict copy,<br/>with a review bar in the app"]
    T -->|"Anything else (PDF, PNG...)"| BIN["Keep the cloud version in place<br/>and save yours as a conflict copy"]
```

Nothing you wrote is discarded: when Baper cannot merge, your whole version is saved next to the note as `name (conflict from <computer> <date>).md`. It never writes `<<<<<<<` markers into your notes.

### Deletions in `.baper/state/*`
Imagine 200 PDF highlights in `.baper/state/pdf-highlights.json`. You delete highlight `#42` on one laptop while another, offline, adds highlight `#201`. A merge that simply combines both lists sees `#42` on one side and brings it back.

The protocol crate solves this with **tombstones**: a deleted item stays in the file marked `deleted: true` with a `deletedAt` time. The highest timestamp wins, and on an exact tie the deletion wins.

**The desktop app solves it another way, without tombstones.** It compares both sides of a state file with the version they last synced, just as it does for notes: `pdf-highlights.json` and `bookmarks.json` since version 0.12.1, and `flashcards.json`, `memory.json`, `learn.json` and `reminders.json` since 0.12.2. An item that was in that version and is missing on one side was deleted there, so it stays deleted. If one device changed an item while the other deleted it, the changed item is kept.

Three limits remain:
- **Every device needs 0.12.2 or newer.** An older version can still bring a deleted item back, or write over newer review progress.
- **The last synced version must be available.** The app keeps a copy on each device and otherwise asks the vault's history. If neither has it, a deleted item can come back.
- **The state file must be 2 MB or smaller.** A larger one is not compared with the last synced version, so an item deleted there can come back.

### Server-Side Delta Patching (`CommitOp::Patch`), Time Machine & Portable Exports
The server API offers four more capabilities on top of the revision log and blob store. The desktop app uses file history, rename detection, and restoring from the cloud trash. Patch commits, server-side diff, point-in-time restore, and exports are available through the API only. Patches and diffs need a vault without E2EE:
1. **RFC 6902 JSON Patch Commits (`CommitOp::Patch`):** Instead of re-uploading a 2 MB JSON state file after changing one field, clients can send a 150-byte `json_patch` op inside `POST /commit`! The server loads `base_hash`, applies the RFC 6902 patch, verifies the resulting SHA-256 matches `hash` and `size`, stores the resulting blob, and commits atomically (and `?dry_run=true` validates without writing any stray blob to disk!).
2. **Server-Side Diff & Time Machine (`GET /diff`, `GET /manifest?at=<ms>`, `POST /restore-batch`):** Clients can ask the server for a line diff between any two revisions of a Markdown note, browse the exact vault snapshot at any Unix millisecond within `retention_days`, or atomically rewind an entire folder (`prefix`) back to a point in time with `dry_run: true` preview!
3. **Rename Lineage (`renamed_from`):** When you rename `drafts/idea.md` → `published/post.md`, `GET /history?path=published/post.md` follows the `renamed_from` chain back through earlier revisions automatically.
4. **True O(1)-RAM Portable Exports (`GET /v1/vaults/{id}/export?format=zip|tar.zst`):** Through the API, a user can export an entire vault (or a point-in-time snapshot `?at=<ms>` or subfolder `?prefix=...`) as a standard **ZIP64** archive (streaming Data Descriptors `flag 0x0808` + incremental CRC-32) or **POSIX ustar + PAX `.tar.zst`** stream—using constant memory even for multi-gigabyte vaults, hydrating cold S3 blobs and `BVIR` chunks on the fly, and failing fast if a blob is missing rather than silently producing a truncated archive!

---

## Coming Up in Part 3

We've covered the sync protocol (Part 1) and the storage, E2EE, and merge engines (Part 2).

In **[Part 3: Realtime WebSockets, Defense-in-Depth Security, and Running `baper-backend` in 14 MB RAM on a 512 MB VPS](./2026-12-26-1819-blog-realtime-websockets-security-and-running-on-a-512mb-vps.md)**, we'll share how the realtime WebSocket layer, Passkeys/TOTP/PATs, versioned at-rest secret encryption (`enc2:<kid>`), `mimalloc`, and our 7-second GHCR deployment & monitoring pipeline run in production.
