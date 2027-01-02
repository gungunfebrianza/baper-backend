# How `baper-backend` Backups Work: rclone, Encryption, and Google Drive

*Published: 2027-01-02 · Backup, offsite copies, and restore · By the Baper Team*

> **Related articles:** [How vaults and encryption work](./2027-01-02-1113-blog-how-baper-vaults-and-encryption-work-from-client-to-backend.md) · [Part 3: Running on a 512 MB VPS](./2026-12-26-1819-blog-realtime-websockets-security-and-running-on-a-512mb-vps.md)
>
> **For operators:** the [runbook](../../deploy/RUNBOOK.md) is the reference for the commands in this article.

---

## The Short Version

`baper-backend` keeps your synced notes on one server. If that server's disk dies, a backup on the same disk dies with it. So we make two copies:

1. **A local backup.** The server copies its database and all stored file contents into a folder on the same machine. This protects against mistakes and corruption.
2. **An offsite copy.** A script on the host uses [rclone](https://rclone.org) to encrypt that folder and upload it to Google Drive. This protects against losing the machine.

Google receives only encrypted files with encrypted names. The keys come from two passwords that **you** keep. If you lose them, nobody can read the offsite copy, including you.

```mermaid
flowchart LR
    APP["Baper on your computers"] -->|"sync"| SRV["baper-backend<br/>live database + file contents"]
    SRV -->|"1. scheduled backup"| LOCAL["Backup folder<br/>/opt/baper/backups<br/>(same machine)"]
    LOCAL -->|"2. offsite-backup.sh"| CRYPT["rclone crypt<br/>encrypts names and contents"]
    CRYPT -->|"HTTPS"| DRIVE["Google Drive<br/>encrypted files only"]
    DRIVE -.->|"3. rclone decrypts on download"| RESTORE["Restore folder"]
    LOCAL -.-> RESTORE
    RESTORE -.->|"checked, then swapped in"| SRV
```

One thing to be clear about: **sync is not a backup.** If you delete a note on one computer, sync deletes it on the others. The server's history and trash help with that, and backups cover the cases where the server itself is the problem.

---

## What Is Backed Up

Every backup has three parts:

```text
/opt/baper/backups/
├── baper-<stamp>.db          the whole server database
├── manifest-<stamp>.json     list of stored contents + result of the integrity check
└── blobs/<aa>/<hash>.zst     file contents, shared by all backups
```

| Part | What is inside |
|---|---|
| **Database** | Accounts and password hashes, devices, vaults and members, file names and paths, versions and history, synced app settings, security events, share links, access token hashes, passkeys, webhooks. Very small files are stored directly in the database. |
| **Blobs** | The contents of your files: notes, PDFs, images, and the older versions that history still keeps. Identical content is stored once. |
| **Manifest** | The list of blobs that belong to this backup. |

### The scope: from your folder to Google Drive

A file reaches Google Drive only if it passes each step:

| Step | What gets through | What stays behind |
|---|---|---|
| **Your computer to the server** | Files in a project that is linked to a vault, including Baper's own project state such as highlights and flashcards | Projects that are not linked; `.git`, `.svn`, `.hg`, `node_modules`, `target`; system files such as `.DS_Store`; temporary files; `.baper/cache`; anything in `.baperignore`; files above the server's size limit (100 MB by default); AI chats, unless you turn them on |
| **Server to the local backup** | The database and every stored blob | See the next table |
| **Local backup to Google Drive** | Databases, manifests, and blobs | Unfinished `.partial` files, and copies that failed the integrity check |

A backup can only contain what was already synced. An edit that is still waiting on an offline laptop is not in it.

### What is *not* in the backup

These are on the server but outside the backup. Keep your own copy of what you need:

| Not backed up | How to get it back |
|---|---|
| **`BAPER_SECRET_KEY` and the rest of `.env`** | Keep the key in a password manager; rewrite the other settings |
| **rclone's configuration and the two encryption passwords** | Keep the passwords in a password manager |
| Settings for monitoring and the offsite script, cron entries | Set up again from the runbook |
| Compose file, scripts, server image | From the repository and the container registry |
| Web server configuration and TLS certificates | Set up again; certificates can be reissued |
| Logs and unfinished uploads | Not needed; the app uploads again |

---

## Step 1: The Local Backup

Set `BAPER_AUTO_BACKUP_HOURS` (our compose template uses 24) and the server backs itself up while it runs:

```mermaid
flowchart TD
    A["Copy the live database<br/>with SQLite's online backup"] --> B{"Integrity check"}
    B -->|"failed"| X["Keep as .db.corrupt<br/>log an error and alert"]
    B -->|"ok"| C["Copy only the blobs<br/>that are not in the folder yet"]
    C --> D{"Is every blob the<br/>database needs there?"}
    D -->|"no"| Y["Stop: an incomplete backup<br/>is never published"]
    D -->|"yes"| E["Give the database its final name<br/>and write the manifest"]
    E --> F["Delete old backups beyond<br/>BAPER_BACKUP_KEEP (7 by default)"]
```

Three choices matter here:

- **The server does not stop.** SQLite's online backup gives a consistent copy while people keep syncing.
- **Later backups are small.** A blob is named after the SHA-256 hash of its content, so it never needs copying twice. Each new backup adds one database copy plus that day's new blobs.
- **Cleanup waits.** Garbage collection and backups never overlap, so cleanup cannot remove a blob that a backup is about to copy.

You can also run one by hand:

```bash
cd /opt/baper
docker compose exec baper-backend baper-backend backup --out /backups --keep 7
```

---

## Step 2: How rclone Encrypts the Copy

rclone calls each storage location a **remote**. We use two, one on top of the other:

| Remote | Type | Job |
|---|---|---|
| `offsite` | `drive` | Signs in to Google and moves files |
| `offsite-crypt` | `crypt` | Encrypts before handing files to `offsite`, and decrypts on the way back |

The script only talks to `offsite-crypt`. Encryption happens on your server, before anything is sent.

```mermaid
flowchart TD
    P["Password"] --> K["scrypt<br/>(slow on purpose)"]
    S["Second password (salt)"] --> K
    K --> CK["Content key<br/>256 bits"]
    K --> NK["Name key<br/>256 bits + 128-bit tweak"]
    CK --> C["Contents: XSalsa20-Poly1305<br/>in 64 KiB blocks"]
    NK --> N["Names: AES-256 in EME mode"]
    C --> G["Google Drive"]
    N --> G
```

**Keys.** rclone feeds both passwords into scrypt (N=16384, r=8, p=1). scrypt is slow on purpose, which makes guessing expensive. The second password acts as the salt. If you leave it empty, rclone uses a built-in value that is the same for everyone, so set your own.

**Contents.** Each encrypted file begins with the 8-byte marker `RCLONE\0\0` and a random 24-byte nonce. The data follows in blocks of 64 KiB, each with a 16-byte Poly1305 tag. The tag makes changes visible: if a block was damaged or altered, decryption fails instead of returning wrong data.

**Names.** File and folder names are encrypted with AES-256 in EME mode. The same name always gives the same encrypted name, which is how rclone finds a file again without keeping a list.

### What Google can and cannot see

| Google can see | Google cannot see |
|---|---|
| That you use rclone with your own Google app | File names and folder names |
| How many files there are, and how folders nest | File contents |
| File sizes, almost exactly | Your passwords or keys |
| Modification times and when uploads happen | Which vault or person a file belongs to |

### Two layers of encryption, two different jobs

A vault can also use Baper's own end-to-end encryption (E2EE). The layers protect against different people:

| | Standard vault | E2EE vault |
|---|---|---|
| On the server and in the local backup | Readable by whoever controls the server | File contents and paths are encrypted |
| On Google Drive | Encrypted by rclone | Encrypted twice |
| To read a restored copy you need | The two rclone passwords | The two rclone passwords **and** the vault's passphrase or Recovery Key |

Account data, such as email addresses, is readable in the database for both kinds. That is why we encrypt the offsite copy even if every vault uses E2EE.

---

## Step 3: How Google Drive Fits In

rclone signs in to Google with OAuth. You approve access once in a browser, and Google gives rclone a **refresh token** it can use from then on. Your Google password never reaches the server.

We ask for one permission, **`drive.file`**. With it, rclone can only see and change files that it created. The rest of your Drive is invisible to it. Two consequences are worth knowing:

- Access belongs to the **client ID** that created the files, not to your Google account. If you later set up rclone with a different client ID, it will not find the old backup, although you can still see the files in the Drive website. Keep the same Google Cloud project.
- A file you upload by hand through the website is not visible to rclone.

---

## Setting It Up

You need a server running `baper-backend` with scheduled backups, a Google account, and about half an hour.

**1. Create your own Google client.** rclone ships with a shared client ID, but it is being retired, so make your own:

1. In the [Google Cloud console](https://console.cloud.google.com), create a project and enable the **Google Drive API**.
2. Fill in the consent screen. Google asks for an app name, a support email, a home page, and a privacy policy page.
3. Create an **OAuth client ID** of type **Desktop app**.
4. **Publish** the app. While its status is "Testing", Google ends each sign-in after seven days and your backups stop.

Google may show an "unverified app" warning when you sign in. That is expected for an app you made for yourself. Check that the name is yours before you continue.

**2. Install rclone on the host.** Run it as the same user that will own the cron job, because rclone keeps its settings in that user's home folder.

```bash
sudo apt-get install -y rclone
rclone config
```

Create the first remote: name `offsite`, type `drive`, your client ID and secret, scope **`drive.file`**.

A server has no browser, so open a tunnel from your own computer before you answer the sign-in question, and then open the link rclone prints:

```bash
ssh -L 53682:127.0.0.1:53682 you@your-server
```

If this says "address already in use", something already uses that port, often an earlier tunnel or an rclone sign-in that is still running. Close it and try again.

**3. Add encryption.** Run `rclone config` again. Name `offsite-crypt`, type `crypt`, remote `offsite:baper-backups`, encrypt file names **standard**, encrypt directory names **true**. Let rclone generate both passwords.

> **Save both passwords in a password manager now, before the first upload.** rclone shows them once. In its own configuration file they are only obscured, not encrypted, so treat that file as a secret too.

**4. Tell the script where to upload.**

```bash
cat > /opt/baper/offsite.env <<'EOF'
BAPER_OFFSITE_TOOL=rclone
BAPER_OFFSITE_TARGET=offsite-crypt:
BAPER_BACKUP_DIR=/opt/baper/backups
BAPER_OFFSITE_KEEP_DAYS=30
BAPER_ALERT_WEBHOOK=https://hooks.example.com/...
EOF
chmod 600 /opt/baper/offsite.env
```

**5. Run it once by hand, then schedule it.**

```bash
/opt/baper/src/deploy/offsite-backup.sh --env-file /opt/baper/offsite.env
```

```text
# crontab -e; choose a time after the daily backup
30 4 * * * /opt/baper/src/deploy/offsite-backup.sh --env-file /opt/baper/offsite.env >>/var/log/baper-offsite.log 2>&1
```

The script uploads **blobs first, databases second**. If the upload stops halfway, Drive never holds a database that points to contents that are not there yet. `--dry-run` shows what would happen, but before the very first upload it ends with an error because the remote folder does not exist yet.

### How long copies are kept

| Where | Databases | File contents |
|---|---|---|
| Local backup folder | Newest 7 by default (`BAPER_BACKUP_KEEP`) | As long as a kept backup needs them |
| Google Drive | 30 days by default (`BAPER_OFFSITE_KEEP_DAYS`) | **Never deleted by the script** |

The last cell has two effects. The Drive folder only grows, so watch your quota. And the contents of a note you deleted stay there, encrypted, until you remove them yourself. By default rclone moves the databases it deletes to Drive's trash.

---

## Checking That It Works

A backup you have never restored is a guess. There are three levels of checking.

**Is it there?**

```bash
rclone lsf offsite-crypt:db
```

The names must be readable (`baper-<stamp>.db`). On the Drive website the same files must have unreadable names.

**Is it identical?** `cryptcheck` compares your local files with the encrypted copy without downloading it:

```bash
rclone cryptcheck /opt/baper/backups/blobs offsite-crypt:blobs --one-way
```

**Does it restore?** The restore drill is the real test. It restores the newest backup into a scratch folder, opens it the way the server does, checks the database, and confirms that every file the database refers to is present and matches its SHA-256. It does not touch the live server.

```bash
/opt/baper/src/deploy/restore-drill.sh
```

Every few months, run the drill on the copy from Drive. That also proves that your sign-in and passwords work:

```bash
mkdir -p /var/tmp/from-drive
rclone copy offsite-crypt:db /var/tmp/from-drive
rclone copy offsite-crypt:blobs /var/tmp/from-drive/blobs
/opt/baper/src/deploy/restore-drill.sh --from /var/tmp/from-drive
```

Delete `/var/tmp/from-drive` afterwards, because the files in it are decrypted.

The drill uses the rclone configuration on the server, so it does not prove that the passwords in your password manager are right. Check those separately, for example by setting up the two remotes on another computer with the saved values and listing `offsite-crypt:db`.

---

## Restoring

First choose the smallest restore that solves the problem:

| What happened | What to do |
|---|---|
| You deleted or overwrote one note | Use file history or the cloud trash in Baper. No backup needed. |
| The database is damaged, the disk is fine | Restore from the local backup (from step 2 below) |
| The server or its disk is gone | Restore from Google Drive (all steps) |

> **Warning:** a real restore replaces the server's data. Everything synced after the backup was made is gone from the server. Computers that already have those changes keep their files.

**Step 1. Only if the server is gone: prepare a new one.** Set up the server with the runbook and put your saved `BAPER_SECRET_KEY` in `.env`. Install rclone, and create both remotes again with the **same Google client ID** and the **same two passwords**. Then download the backup:

```bash
mkdir -p /opt/baper/backups
rclone copy offsite-crypt:db /opt/baper/backups
rclone copy offsite-crypt:blobs /opt/baper/backups/blobs
```

rclone decrypts while it downloads, so this folder now looks like a normal local backup.

**Step 2. Stop the server and restore into a new folder.** The command checks every file on the way and stops if something is wrong. Run these commands as root:

```bash
cd /opt/baper
docker compose stop baper-backend
mkdir -p /var/tmp/restore && chown 999 /var/tmp/restore
docker run --rm --user 999 -v /opt/baper/backups:/b:ro -v /var/tmp/restore:/r \
  "$(sed -n 's/^BAPER_IMAGE=//p' .env)" \
  restore-drill --from /b --verify-blobs --into /r/data
```

Continue only if it reports no problems.

**Step 3. Swap the restored data in.** The old data is moved aside, not deleted:

```bash
docker run --rm -v baper_baper_data:/v -v /var/tmp/restore/data:/new alpine \
  sh -c 'mkdir -p /v/.before-restore && mv /v/baper.db* /v/blobs /v/.before-restore/ 2>/dev/null; cp -a /new/. /v/ && chown -R 999:999 /v'
docker compose up -d baper-backend
```

**Step 4. Check from a computer.** Open Baper, look at the sync status and a few notes you know. Keep `/var/tmp/restore` and `.before-restore` until you are sure, then delete both.

---

## The Secrets You Must Keep

Store these somewhere that is **not** the server:

| Secret | If you lose it |
|---|---|
| **Both rclone passwords** | The copy on Google Drive can never be read again. There is no reset. |
| **`BAPER_SECRET_KEY`** | Your files still restore. Two-factor sign-in and webhook secrets in the database cannot be decrypted, so those must be set up again. |
| **E2EE vault passphrase or Recovery Key** | The files of that vault cannot be read from any backup |
| Access to the Google account and its Cloud project | You cannot download the offsite copy |

You cannot change the rclone passwords for files that are already uploaded. To change them, create a new `crypt` remote with a new folder and upload everything again.

---

## When Something Stops Working

| What you see | Likely cause | What to do |
|---|---|---|
| `invalid_grant` or a token error | The sign-in ended: access was revoked, it was unused for six months, or the app is still in "Testing" | `rclone config reconnect offsite:` |
| rclone finds nothing, but the Drive website shows files | A different client ID is in use | Put the original client ID back |
| Names are unreadable in `rclone lsf` | You are listing `offsite:` instead of `offsite-crypt:` | Use `offsite-crypt:` |
| `offsite-crypt:` shows errors or no files | A wrong password | Enter both saved passwords again |
| An upload fails because Drive is full | Old contents are never deleted | Free or buy space, or start a new folder |

If `BAPER_ALERT_WEBHOOK` is set, the offsite script sends a message when an upload fails. It cannot warn you if cron never starts it, so look at the log now and then.

---

## Limits We Want You to Know

- **You can lose recent changes.** With one backup and one upload per day, the copy on Drive can be a day old or more. Your computers usually still have the newest files.
- **Someone who takes over the server can reach the offsite copy.** The server holds the Google sign-in and the rclone passwords, so an intruder could read or delete those files. Drive's trash helps only for a while. If this matters to you, keep a third copy that the server cannot reach.
- **The offsite copy depends on one Google account.** Losing the account means losing that copy.
- **The local backup is not encrypted.** It has the same protection as the server itself.

---

## Summary

- The server makes a checked backup of its database and file contents. Later backups copy only what is new.
- rclone encrypts names and contents on the server, and Google Drive stores files it cannot read.
- Two rclone passwords and `BAPER_SECRET_KEY` belong in a password manager, not only on the server.
- The restore drill shows whether the backup can be restored. Run it regularly, and sometimes on the copy from Drive.

### Sources

- [rclone: crypt](https://rclone.org/crypt/), [rclone: Google Drive](https://rclone.org/drive/), [rclone: cryptcheck](https://rclone.org/commands/rclone_cryptcheck/)
- [Google: OAuth 2.0 and refresh token expiration](https://developers.google.com/identity/protocols/oauth2)
- This repository: [`offsite-backup.sh`](../../deploy/offsite-backup.sh), [`restore-drill.sh`](../../deploy/restore-drill.sh), [`backup.rs`](../../crates/baper-server/src/backup.rs)
