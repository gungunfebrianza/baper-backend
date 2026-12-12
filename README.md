# Baper Backend — Self-Hosted Cloud Sync for Baper

A fast, single-binary Rust sync server designed to run on a small Linux VPS so Baper on **macOS, Windows, and Linux** stays synchronized automatically while remaining 100% local-first.

## Highlights
- **Single binary**: Axum + Tokio HTTP/WebSocket API + SQLite (WAL mode) + zstd Content-Addressed Storage (CAS).
- **Cursor-based delta sync**: Devices fetch only changes since their last `seq` (`GET /v1/vaults/{id}/changes?since=N`).
- **Deduplicated streaming blobs**: SHA-256 verification, immutable ETags, and zero re-uploads on renames/moves.
- **Optimistic concurrency**: Atomic batch commits check `base_rev` and return `409 Conflict` instead of silently overwriting.
- **Real-time WebSocket push (`/v1/ws`)**: Instant sync across your Mac, PC, and Linux machines.
- **Baper Layout v2 aware**: Syncs notes, assets, PDFs, `.baper/state/*`, `.baper/templates/`, `.baper/packs/`, opt-in `.baper/ai/`, and excludes `.baper/cache/`, `.git/`, and build directories.
- **Optional Zero-Knowledge E2EE**: Client-side Argon2id + XChaCha20-Poly1305 encryption of filenames and file contents.
- **Server-side revision history & 30-day trash**: Restore deleted or overwritten files from any machine.

---

## Quick Start (Docker Compose + Auto-HTTPS on a VPS)

1. Point a domain (e.g., `sync.yourdomain.com`) to your VPS IP.
2. Edit `deploy/Caddyfile` with your domain name.
3. Start the stack:
   ```bash
   cd deploy
   docker compose up -d --build
   ```
4. Create your first user via CLI:
   ```bash
   docker compose exec baper-backend baper-backend user add you@example.com --password "a-strong-passphrase"
   ```
5. In **Baper** (macOS, Windows, or Linux), open **Settings → Cloud Sync**, enter `https://sync.yourdomain.com`, sign in, and link your project folder to a cloud vault.

---

## Bare-Metal Linux VPS (`systemd`)

```bash
cargo build --release --bin baper-backend
sudo install -m 755 target/release/baper-backend /usr/local/bin/baper-backend
sudo useradd --system --create-home --home-dir /var/lib/baper-backend --shell /usr/sbin/nologin baper
sudo mkdir -p /etc/baper-backend
sudo cp config.example.toml /etc/baper-backend/config.toml
sudo cp deploy/baper-backend.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now baper-backend
```

## Admin CLI Commands

```bash
# Users & devices
baper-backend --config /etc/baper-backend/config.toml user add you@example.com --password "secretpass"
baper-backend --config /etc/baper-backend/config.toml user passwd you@example.com --password "newpass"
baper-backend --config /etc/baper-backend/config.toml user revoke you@example.com
baper-backend --config /etc/baper-backend/config.toml user list

# Maintenance (safe to run via cron while server is live)
baper-backend --config /etc/baper-backend/config.toml gc --dry-run
baper-backend --config /etc/baper-backend/config.toml gc
baper-backend --config /etc/baper-backend/config.toml backup --out /var/backups/baper
```
