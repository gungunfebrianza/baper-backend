# Baper Engineering Blog

Deep-dive technical articles written by the Baper developers explaining how the **Baper desktop app** and **`baper-backend`** work together under the hood—from the `baper-sync-proto` protocol contract and 5-tier CAS storage to zero-knowledge E2EE, conflict-free merging, realtime WebSockets, and running in ~14 MB RAM on a 512 MB Linux VPS.

## Articles

1. **[Inside Baper & `baper-backend`: How We Built a Local-First Knowledge App and Its Single-Binary Rust Sync Engine](./2026-12-26-1817-blog-how-baper-and-baper-backend-work-under-the-hood.md)** *(2026-12-26)*
   - Why local-first workspaces break generic file sync, how `baper-sync-proto` defines the protocol for both apps, Baper Layout v2 rules, capability negotiation via `/healthz`, the 4-phase sync loop, optimistic concurrency, and the rolling XOR `vault_state_hash` for detecting drift.

2. **[Under the Hood of Baper Sync: 5-Tier CAS Storage (`BZST`/`BRAW`/`BVIR`), Zero-Knowledge E2EE, and Conflict-Free Merging](./2026-12-26-1818-blog-cas-storage-zero-knowledge-e2ee-and-conflict-free-merging.md)** *(2026-12-26)*
   - Adaptive `BZST` vs `BRAW` streaming, `BVIR` virtual chunk recipes with `O(log K)` range seeks, SQLite `blob_inline`, S3 cold tiering, vault-scoped deduplication, Argon2id + XChaCha20-Poly1305 encryption (`BPRE2EE2`), JSON state merging, 3-way Markdown merge with conflict copies, and streaming ZIP64/PAX exports.

3. **[Realtime WebSockets, Defense-in-Depth Security, and Running `baper-backend` in 14 MB RAM on a 512 MB VPS](./2026-12-26-1819-blog-realtime-websockets-security-and-running-on-a-512mb-vps.md)** *(2026-12-26)*
   - `/v1/ws` signaling (`hello`, `vault_changed`, `presence`, `repair_blob`, `1001`/`4001`/`4002`), compile-time Axum auth extractors (`AuthContext`, `ScopedAuth`, `AdminAuth`), centralized credential revocation, `enc2:<kid>` secret key rotation, SQLite WAL pool + `mimalloc`, and 7-second zero-compilation GHCR deploys with `monitor.sh` & `restore-drill.sh`.

4. **[How Baper Vaults and Encryption Work, from Your Computer to the Backend](./2027-01-02-1113-blog-how-baper-vaults-and-encryption-work-from-client-to-backend.md)** *(2027-01-02)*
   - What a vault holds, standard vs. E2EE vaults, where the vault key and Recovery Key come from, how contents and file names are encrypted before upload, exactly what the server can still see, current limits, and how to move to an E2EE vault.

5. **[How `baper-backend` Backups Work: rclone, Encryption, and Google Drive](./2027-01-02-1200-blog-backup-and-restore-with-rclone-encryption-and-google-drive.md)** *(2027-01-02)*
   - What a backup contains and what it leaves out, how rclone encrypts it before Google Drive receives it, how to set it up, verify it, and restore from it, which secrets you must keep, and the limits.

## Visual Assets

- [Baper + `baper-backend` Architecture Hero](./assets/baper-architecture-hero.png)
- [Baper Desktop App Mockup with Cloud Sync Inspector](./assets/baper-desktop-sync-ui.png)
- [5-Tier CAS Storage, Zero-Knowledge E2EE & Conflict-Free Merging (protocol and server features)](./assets/baper-cas-e2ee-merge.png)
- [Production VPS Terminal: GHCR Deploy, `doctor`, `monitor.sh` & `restore-drill.sh`](./assets/baper-vps-terminal-ops.png)
