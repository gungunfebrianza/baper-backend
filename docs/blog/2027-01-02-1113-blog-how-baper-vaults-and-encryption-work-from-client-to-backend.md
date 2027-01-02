# How Baper Vaults and Encryption Work, from Your Computer to the Backend

*Published: 2027-01-02 · Vaults and Encryption Explained · By the Baper Team*

> **Related articles**
> - [Inside Baper & `baper-backend`](./2026-12-26-1817-blog-how-baper-and-baper-backend-work-under-the-hood.md): the sync protocol
> - [CAS storage, E2EE, and conflict-free merging](./2026-12-26-1818-blog-cas-storage-zero-knowledge-e2ee-and-conflict-free-merging.md): how the server stores files
> - [Realtime WebSockets and defense-in-depth security](./2026-12-26-1819-blog-realtime-websockets-security-and-running-on-a-512mb-vps.md): how the server protects accounts

---

You may have seen this message in Baper:

> "Your vault does not use end-to-end encryption (E2EE)"

It does not mean your notes are public, or that they travel over the internet unprotected. It means **the server is technically able to read them**. In an end-to-end encrypted vault, it is not.

This article explains what a vault is, what happens to a note between your computer and the backend, and which data is hidden from the server in each kind of vault. It describes what the desktop app and the server do today, including the limits.

## The Short Version

| Question | Standard vault | E2EE vault |
|---|---|---|
| Is the connection encrypted? | Yes, with HTTPS | Yes, with HTTPS |
| Does the server require sign-in and vault membership? | Yes | Yes |
| Can the server operator read your notes? | **Yes** | **No** |
| Can the server operator read file and folder names? | **Yes** | **No** |
| Can someone who steals the server's disk or a plain backup read your notes? | **Yes** | **No**, unless they guess your passphrase |
| Can your files be recovered if you forget the passphrase? | There is no passphrase | **Only with the Recovery Key** |

HTTPS is required for servers on the internet. The app accepts plain `http://` only for your own computer and for private network addresses, unless a developer override is set.

---

## What Is a Vault?

A vault is the server's copy of one project folder. Your computer keeps the real folder and you can work offline; the vault lets your other devices catch up.

On the server, a vault is made of:

- **Files:** for each one, a path, size, modification time, revision number, and content hash.
- **Blobs:** the file contents. Each blob is named after the SHA-256 hash of its bytes, so the server can check that what it received is what you sent.
- **History:** older revisions and deleted files, kept for 30 days by default. The server operator can change this.
- **Members:** who may open the vault, and whether each is an owner, editor, or viewer.
- **Settings:** the vault's name, storage quota, and whether it uses E2EE.

A vault becomes standard or E2EE **when it is created**. There is no switch to convert it later.

### What is never uploaded

Some files stay on your computer in both kinds of vault: Git data (`.git`), `node_modules`, Baper's caches, temporary files, anything matched by `.baperignore` or your excluded folders, and files over the size limit. AI chats and skills are uploaded only if you turn on **Include AI chats and skills**.

---

## The Journey of a Note

```mermaid
flowchart TB
    NOTE["Note on your computer"] --> RULES["Sync rules remove excluded files"]
    RULES --> Q{"Is the vault E2EE?"}
    Q -->|"No"| PLAIN["Readable content and path"]
    Q -->|"Yes"| ENC["Encrypt content and path<br/>with the vault key, on this computer"]
    PLAIN --> TLS["HTTPS"]
    ENC --> TLS
    TLS --> AUTH["Server checks sign-in, membership, and role"]
    AUTH --> HASH["Server checks the SHA-256 of the received bytes"]
    HASH --> STORE["Blob storage and database"]
```

### In a standard vault

1. The app finds changed files and hashes them.
2. It asks the server which contents are missing and uploads only those.
3. The server checks the hash, stores the blob (compressed when that helps), and records the new revision.
4. Your other devices are told that something changed, and download it.

HTTPS protects the trip. Once the data arrives, the application does not encrypt note contents on disk. This is what makes some server features possible, such as server-side diffs, the capture inbox, and patch uploads.

### In an E2EE vault

The steps are the same, with one important addition: **encryption happens before anything leaves your computer.** The server hashes, stores, and sends back bytes it cannot read. When another device downloads them, decryption happens there.

Merging also happens on your devices. If a note changed in two places, the app decrypts both versions locally, merges them, and uploads the encrypted result.

---

## Where the Key Comes From

```mermaid
flowchart LR
    PASS["Your passphrase"] --> ARGON["Argon2id<br/>64 MiB, 3 passes"]
    SALT["Random 16-byte salt<br/>stored on the server"] --> ARGON
    ARGON --> KEY["Vault key, 32 bytes<br/>never sent to the server"]
    REC["Recovery Key"] -->|"contains the same key"| KEY
    KEY --> CONTENT["Encrypts contents"]
    KEY --> PATHS["Encrypts paths"]
    KEY --> CHECK["Makes the check token<br/>stored on the server"]
```

**The passphrase becomes a key.** Argon2id turns it into a 32-byte vault key. It is deliberately slow and uses a lot of memory, which makes guessing passphrases expensive. The salt is random and not secret; it ensures that two vaults with the same passphrase get different keys.

**The server gets a check token, not the key.** When you create the vault, the app encrypts a fixed, known text with the vault key and stores the result on the server. A new device that decrypts it correctly knows the passphrase is right.

**Your device remembers the passphrase.** The app keeps it in the operating system's credential store so that sync can run without asking each time. Derived keys are held in memory. **Remove Encryption Keys from This Device** in Settings deletes them from that device.

**The Recovery Key is the vault key.** It starts with `BAPER-RECOVERY-1-`, followed by the key itself in text form. Anyone who has it can decrypt the vault contents they can obtain, without your passphrase. Treat it like the passphrase: keep it in a password manager or somewhere safe offline.

> **If you lose both the passphrase and the Recovery Key, and no device still has the key, nobody can decrypt the vault.** That includes us and whoever runs your server.

### Your account password is separate

Your account password proves who you are to the server. Your vault passphrase unlocks your data on your own device. The password is sent to the server over HTTPS when you sign in, and the server stores only an Argon2 hash of it. The passphrase is never sent. Resetting the account password does not recover an encrypted vault, so please do not use the same value for both.

---

## How File Contents Are Encrypted

Contents are encrypted with **XChaCha20-Poly1305**. It does two jobs: it hides the data, and it detects changes. If even one bit is altered, decryption fails instead of returning a damaged note.

The standard format, `BPRE2EE2`, looks like this:

```text
"BPRE2EE2" | random nonce (24 bytes) | chunk size (4 bytes) | chunks...
each chunk = length (4 bytes) | ciphertext | authentication tag (16 bytes)
```

- **Files are encrypted in 64 KiB chunks**, so a large file does not need to fit in memory.
- **Every upload uses a new random nonce.** Encrypting the same note twice gives different bytes.
- **Each chunk is tied to its position and to whether it is the last one.** Removing, reordering, or cutting off chunks makes decryption fail.
- **Contents are tied to their encrypted path.** The server cannot silently swap the contents of two differently named files.

Two newer formats cover special cases:

| Format | When it is used | What changes |
|---|---|---|
| `BPRE2EE3` | **Compress files before encrypting them** is on | Text is compressed first, because encrypted bytes cannot be compressed afterwards |
| `BPRE2EE4` | **Send large files in pieces** is on (off by default) | Files of 4 MB and more are cut into separately encrypted pieces, so a small edit does not upload the whole file again |

The second option has a privacy cost. Identical pieces produce identical encrypted bytes, so the server can tell that two pieces are equal, though not what they contain.

## How File Names Are Encrypted

File names can reveal as much as contents, so the whole path is encrypted as one value. A path such as `clients/acme/contract.md` becomes something like:

```text
e2ee/Qx/Qx7c...long random-looking text...
```

The server cannot see the file name, the folder names, the extension, or which files share a folder.

Path encryption is **deterministic**: within a vault, the same path always gives the same encrypted path. It has to be, because all your devices must agree on where a file lives. The server can therefore see that one particular file changes often, without knowing which file it is. The length of the encrypted path also reveals the approximate length of the original.

## Avoiding Unnecessary Downloads

Because every upload looks different, a device cannot compare server hashes to find out whether it already has a file. When the server supports it, the app attaches a small fingerprint to each revision: an HMAC of the content's hash, made with a key derived from the vault key. Your devices can check it. The server cannot use it to test whether you store a known file, but it can see when two revisions have the same fingerprint, and so the same content.

---

## What the Server Can See

E2EE hides what you wrote. It does not hide that you are using a vault.

| Data | Standard vault | E2EE vault |
|---|---|---|
| Note, PDF, and image contents | Readable | **Encrypted** |
| File and folder names | Readable | **Encrypted** |
| Search and semantic index snapshots, if uploaded | Readable | **Not uploaded by the app**; the server refuses unencrypted ones |
| Handoff ("continue on another device"): document paths | Readable | **Encrypted** |
| Handoff: line and scroll position | Readable | Readable |
| **Vault name** | Readable | **Readable** |
| Number of files and their approximate sizes | Visible | Visible |
| Modification times, revisions, deletions | Visible | Visible |
| Which member and device made a change | Visible | Visible |
| Salt and key check token | Not used | Stored; neither is the key |

**Give an E2EE vault a neutral name.** "Work" says much less than "Acme merger".

### Account data, outside any vault

These belong to your account, so vault encryption does not cover them:

| Data | How the server keeps it |
|---|---|
| Email address | Readable |
| Account password | Argon2 hash |
| Session tokens, API tokens, and invites | SHA-256 hashes of random tokens |
| Two-factor secret | Encrypted with a server key, when the operator has set `BAPER_SECRET_KEY` |
| Two-factor recovery codes | Hashes |
| Device names, platforms, and last activity | Readable |
| Security events, with IP address and browser or app identifier | Readable |
| Synced app preferences | Readable |

`BAPER_SECRET_KEY` protects server-side secrets such as two-factor secrets. It does not encrypt your notes, and it is unrelated to your vault key.

---

## Protection Both Kinds of Vault Share

E2EE is one layer. These apply to every vault:

- **Encrypted transport** through HTTPS.
- **Membership checks:** the server checks your membership and role before giving access to a vault's data.
- **Revocable devices:** you can sign out a lost device from another one.
- **Two-factor authentication**, when the server offers it.
- **Integrity checks:** contents must match their SHA-256 hash.
- **History and trash**, to undo mistakes within the retention period.

## What E2EE Does Not Protect Against

- **A compromised device.** Your project folder is made of ordinary, readable files. Malware or a person with access to your unlocked computer can read them. Use full-disk encryption and a screen lock.
- **A weak passphrase.** Someone who copies the server's data can try guesses offline. Argon2id slows this down but cannot rescue `password123`. Eight characters is the minimum the app accepts, not a recommendation; use several unrelated words.
- **Metadata analysis.** Sizes, times, and activity patterns remain visible.
- **Data loss.** A malicious server could delete or withhold files, or present an older encrypted version of a file. It cannot forge new contents. Keep your own backups.
- **People you already trusted.** Members of an E2EE vault need its passphrase or Recovery Key. Removing a member stops their server access but does not make them forget the key or erase files they downloaded.

### Current limits

- **The app cannot change an existing vault's passphrase.** The Settings option to re-enter a passphrase only corrects the one stored on your device. The server and the shared protocol library have building blocks for wrapped keys, which would allow a change without uploading everything again, but the desktop app does not use them yet. If a passphrase or Recovery Key leaks, create a new vault.
- **Some server features are unavailable** in E2EE vaults because they need readable text: server-side diffs, patch uploads, and the capture inbox.

---

## Which One Should You Choose?

**Choose E2EE** if your notes are private or confidential, if someone else runs the server, or if the server is rented. You accept responsibility for the passphrase and Recovery Key.

**A standard vault can be reasonable** if you run and trust the server, or you need its text-based features, and you accept that anyone with full access to the server can read the contents.

### Moving from a standard vault to an E2EE vault

1. Make a separate backup of your project folder.
2. Sync every device, and check that there are no unresolved conflicts.
3. In **Settings → Cloud Sync**, unlink the project, then link it again and choose a **new** vault with end-to-end encryption.
4. Choose a strong passphrase and save the Recovery Key somewhere safe.
5. Wait for the first sync to finish. Connect a second device with the passphrase and open a few notes there.
6. Only when everything opens correctly, delete the old vault.

Step 6 matters. **The old vault stays readable on the server until you delete it**, and server backups made before then may hold readable copies for longer. Encrypting a new vault does not encrypt the past.

---

## Summary

- **HTTPS** protects your data on its way to the server.
- **Access control** decides which accounts may use a vault.
- **E2EE** keeps the server itself from reading the contents and names of your files.

A standard vault has the first two. An E2EE vault has all three, in exchange for one responsibility: you are the only one who holds the key.
