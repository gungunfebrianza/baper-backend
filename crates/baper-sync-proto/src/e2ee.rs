//! Zero-knowledge End-to-End Encryption (E2EE) helpers for cloud vaults.
//!
//! Uses Argon2id (64 MiB, 3 passes, 1 lane) + XChaCha20-Poly1305 + HKDF-SHA256
//! domain-separated subkeys, matching Baper's encrypted-note cryptography so the VPS
//! only stores opaque ciphertext and never sees note contents or filenames.
//!
//! Supports:
//! - Legacy `BPRE2EE1` and chunked streaming `BPRE2EE2` envelopes
//! - True `Read`/`Write` streaming AEAD (`encrypt_stream` / `decrypt_stream`)
//! - KEK/DEK key wrapping (`BPRWRAP1`) for O(1) passphrase rotation & shared E2EE vaults

use argon2::{Algorithm, Argon2, Params, Version};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hmac::{Hmac, Mac};
use rand::RngCore;
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use thiserror::Error;
use zeroize::Zeroizing;

type HmacSha256 = Hmac<Sha256>;

const BLOB_MAGIC_V1: &[u8; 8] = b"BPRE2EE1";
const BLOB_MAGIC_V2: &[u8; 8] = b"BPRE2EE2";
const WRAP_MAGIC_V1: &[u8; 8] = b"BPRWRAP1";
const CHUNK_SIZE: usize = 64 * 1024;
const RECOVERY_PREFIX: &str = "BAPER-RECOVERY-1-";
const CHECK_PLAINTEXT: &[u8] = b"baper-vault-key-check-v1";
const NONCE_LEN: usize = 24;
const SALT_LEN: usize = 16;

#[derive(Debug, Error)]
pub enum E2eeError {
    #[error("invalid passphrase or corrupted ciphertext")]
    AuthFailed,
    #[error("invalid salt or key derivation parameter: {0}")]
    InvalidParam(String),
    #[error("invalid E2EE blob or path envelope")]
    InvalidEnvelope,
    #[error("I/O error during streaming crypto: {0}")]
    Io(#[from] std::io::Error),
}

/// RFC 5869 HKDF-SHA256 Extract + Expand to 32 bytes for cryptographic domain separation.
pub fn hkdf_sha256_32(ikm: &[u8], salt: &[u8], info: &[u8]) -> Zeroizing<[u8; 32]> {
    let actual_salt = if salt.is_empty() { &[0u8; 32][..] } else { salt };
    let mut extract = <HmacSha256 as Mac>::new_from_slice(actual_salt).expect("HMAC accepts any key size");
    extract.update(ikm);
    let mut prk = Zeroizing::new([0u8; 32]);
    prk.copy_from_slice(&extract.finalize().into_bytes());

    let mut expand = <HmacSha256 as Mac>::new_from_slice(prk.as_ref()).expect("HMAC accepts any key size");
    expand.update(info);
    expand.update(&[1u8]);
    let okm = expand.finalize().into_bytes();
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&okm[..32]);
    out
}

/// 32-byte vault master key (or KEK) derived from the user's passphrase or randomly generated;
/// zeroized on drop.
pub struct VaultKey {
    key: Zeroizing<[u8; 32]>,
}

impl std::fmt::Debug for VaultKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VaultKey").finish_non_exhaustive()
    }
}

impl VaultKey {
    /// Generate a fresh random 32-byte Vault Master Key (DEK) for KEK/DEK key wrapping.
    pub fn generate_random() -> Self {
        let mut raw = Zeroizing::new([0u8; 32]);
        rand::rngs::OsRng.fill_bytes(raw.as_mut());
        Self { key: raw }
    }

    /// Generate a fresh random 16-byte base64 salt for a new E2EE vault.
    pub fn generate_salt_b64() -> String {
        let mut salt = [0u8; SALT_LEN];
        rand::rngs::OsRng.fill_bytes(&mut salt);
        STANDARD.encode(salt)
    }

    /// Derive a 32-byte key from `passphrase` and base64-encoded `salt_b64` using Argon2id.
    pub fn derive(passphrase: &str, salt_b64: &str) -> Result<Self, E2eeError> {
        Self::derive_with_params(passphrase, salt_b64, 64 * 1024, 3, 1)
    }

    /// Derive with explicit Argon2id parameters (tests can use faster memory cost).
    pub fn derive_with_params(passphrase: &str, salt_b64: &str, m_kib: u32, t: u32, p: u32) -> Result<Self, E2eeError> {
        let salt = STANDARD.decode(salt_b64.trim()).map_err(|e| E2eeError::InvalidParam(e.to_string()))?;
        if salt.len() < 8 {
            return Err(E2eeError::InvalidParam("salt too short".into()));
        }
        let params = Params::new(m_kib, t, p, Some(32)).map_err(|e| E2eeError::InvalidParam(e.to_string()))?;
        let mut key = Zeroizing::new([0u8; 32]);
        Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
            .hash_password_into(passphrase.as_bytes(), &salt, key.as_mut())
            .map_err(|e| E2eeError::InvalidParam(e.to_string()))?;
        Ok(Self { key })
    }

    /// Derive a domain-separated 32-byte subkey using HKDF-SHA256 (`info` identifies purpose).
    pub fn derive_subkey(&self, info: &[u8]) -> Zeroizing<[u8; 32]> {
        hkdf_sha256_32(self.key.as_ref(), b"baper-hkdf-v2", info)
    }

    /// Wrap this Vault Master Key (DEK) using `kek` (e.g. a passphrase-derived key or
    /// collaborator key) so passphrases can be rotated and vaults shared in O(1) without
    /// re-encrypting blobs. Returns a base64 `BPRWRAP1` envelope.
    pub fn wrap_with_kek(&self, kek: &VaultKey, aad: &[u8]) -> Result<String, E2eeError> {
        let wrap_key = kek.derive_subkey(b"baper-key-wrap-v1");
        let cipher = XChaCha20Poly1305::new(wrap_key.as_ref().into());
        let mut nonce = [0u8; NONCE_LEN];
        rand::rngs::OsRng.fill_bytes(&mut nonce);
        let ct = cipher
            .encrypt(XNonce::from_slice(&nonce), Payload { msg: self.key.as_ref(), aad })
            .map_err(|_| E2eeError::AuthFailed)?;
        let mut out = Vec::with_capacity(WRAP_MAGIC_V1.len() + NONCE_LEN + ct.len());
        out.extend_from_slice(WRAP_MAGIC_V1);
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ct);
        Ok(STANDARD.encode(out))
    }

    /// Unwrap a `BPRWRAP1` base64 envelope using `kek`.
    pub fn unwrap_with_kek(wrapped_b64: &str, kek: &VaultKey, aad: &[u8]) -> Result<Self, E2eeError> {
        let raw = STANDARD.decode(wrapped_b64.trim()).map_err(|_| E2eeError::InvalidEnvelope)?;
        if raw.len() < WRAP_MAGIC_V1.len() + NONCE_LEN + 32 + 16 || &raw[..8] != WRAP_MAGIC_V1 {
            return Err(E2eeError::InvalidEnvelope);
        }
        let wrap_key = kek.derive_subkey(b"baper-key-wrap-v1");
        let cipher = XChaCha20Poly1305::new(wrap_key.as_ref().into());
        let pt = cipher
            .decrypt(XNonce::from_slice(&raw[8..8 + NONCE_LEN]), Payload { msg: &raw[8 + NONCE_LEN..], aad })
            .map_err(|_| E2eeError::AuthFailed)?;
        if pt.len() != 32 {
            return Err(E2eeError::InvalidEnvelope);
        }
        let mut key = Zeroizing::new([0u8; 32]);
        key.copy_from_slice(&pt);
        Ok(Self { key })
    }

    /// Create an encrypted verification token stored on the server (`vault.e2ee_check`)
    /// so new devices immediately detect a wrong passphrase before downloading files.
    pub fn make_check_token(&self) -> Result<String, E2eeError> {
        let ct = self.encrypt_blob(CHECK_PLAINTEXT, b"vault-check")?;
        Ok(STANDARD.encode(ct))
    }

    /// Verify that this key matches the vault's stored `e2ee_check` token.
    pub fn verify_check_token(&self, token_b64: &str) -> Result<(), E2eeError> {
        let raw = STANDARD.decode(token_b64.trim()).map_err(|_| E2eeError::InvalidEnvelope)?;
        let pt = self.decrypt_blob(&raw, b"vault-check")?;
        if pt == CHECK_PLAINTEXT {
            Ok(())
        } else {
            Err(E2eeError::AuthFailed)
        }
    }

    /// Export an offline recovery key (`BAPER-RECOVERY-1-...`) so a user can recover
    /// an E2EE vault even if they forget their passphrase.
    pub fn export_recovery_key(&self) -> String {
        format!("{RECOVERY_PREFIX}{}", URL_SAFE_NO_PAD.encode(self.key.as_ref()))
    }

    /// Import a previously exported `BAPER-RECOVERY-1-...` recovery key.
    pub fn from_recovery_key(encoded: &str) -> Result<Self, E2eeError> {
        let body = encoded.trim().strip_prefix(RECOVERY_PREFIX).ok_or(E2eeError::InvalidEnvelope)?;
        let raw = URL_SAFE_NO_PAD.decode(body).map_err(|_| E2eeError::InvalidEnvelope)?;
        if raw.len() != 32 {
            return Err(E2eeError::InvalidEnvelope);
        }
        let mut key = Zeroizing::new([0u8; 32]);
        key.copy_from_slice(&raw);
        Ok(Self { key })
    }

    /// Stream-encrypt plaintext from `reader` into `writer` in 64 KiB `BPRE2EE2` chunks
    /// using O(1) memory (never buffers the full file in RAM). Returns total bytes written.
    pub fn encrypt_stream<R: Read, W: Write>(
        &self,
        mut reader: R,
        mut writer: W,
        aad: &[u8],
    ) -> Result<u64, E2eeError> {
        let cipher = XChaCha20Poly1305::new(self.key.as_ref().into());
        let mut base_nonce = [0u8; NONCE_LEN];
        rand::rngs::OsRng.fill_bytes(&mut base_nonce);

        writer.write_all(BLOB_MAGIC_V2)?;
        writer.write_all(&base_nonce)?;
        writer.write_all(&(CHUNK_SIZE as u32).to_le_bytes())?;
        let mut written = (BLOB_MAGIC_V2.len() + NONCE_LEN + 4) as u64;

        let mut buf = vec![0u8; CHUNK_SIZE];
        let mut next_buf = vec![0u8; CHUNK_SIZE];
        let mut cur_len = read_full(&mut reader, &mut buf)?;

        if cur_len == 0 {
            let chunk_nonce = derive_chunk_nonce(&base_nonce, 0);
            let chunk_aad = build_chunk_aad(aad, 0, true);
            let ct = cipher
                .encrypt(XNonce::from_slice(&chunk_nonce), Payload { msg: &[], aad: &chunk_aad })
                .map_err(|_| E2eeError::AuthFailed)?;
            writer.write_all(&(ct.len() as u32).to_le_bytes())?;
            writer.write_all(&ct)?;
            return Ok(written + 4 + ct.len() as u64);
        }

        let mut idx: u64 = 0;
        loop {
            let next_len = read_full(&mut reader, &mut next_buf)?;
            let is_final = next_len == 0;
            let chunk_nonce = derive_chunk_nonce(&base_nonce, idx);
            let chunk_aad = build_chunk_aad(aad, idx, is_final);
            let ct = cipher
                .encrypt(XNonce::from_slice(&chunk_nonce), Payload { msg: &buf[..cur_len], aad: &chunk_aad })
                .map_err(|_| E2eeError::AuthFailed)?;
            writer.write_all(&(ct.len() as u32).to_le_bytes())?;
            writer.write_all(&ct)?;
            written += 4 + ct.len() as u64;
            if is_final {
                break;
            }
            std::mem::swap(&mut buf, &mut next_buf);
            cur_len = next_len;
            idx += 1;
        }
        Ok(written)
    }

    /// Stream-decrypt a `BPRE2EE2` (or `BPRE2EE1`) envelope from `reader` into `writer`
    /// in O(1) memory per chunk. Returns total plaintext bytes written.
    pub fn decrypt_stream<R: Read, W: Write>(
        &self,
        mut reader: R,
        mut writer: W,
        aad: &[u8],
    ) -> Result<u64, E2eeError> {
        let mut magic = [0u8; 8];
        if read_full(&mut reader, &mut magic)? < 8 {
            return Err(E2eeError::InvalidEnvelope);
        }
        if &magic == BLOB_MAGIC_V1 {
            let mut rest = Vec::new();
            rest.extend_from_slice(&magic);
            reader.read_to_end(&mut rest)?;
            let pt = self.decrypt_blob(&rest, aad)?;
            writer.write_all(&pt)?;
            return Ok(pt.len() as u64);
        }
        if &magic != BLOB_MAGIC_V2 {
            return Err(E2eeError::InvalidEnvelope);
        }
        let mut header = [0u8; NONCE_LEN + 4];
        if read_full(&mut reader, &mut header)? < header.len() {
            return Err(E2eeError::InvalidEnvelope);
        }
        let mut base_nonce = [0u8; NONCE_LEN];
        base_nonce.copy_from_slice(&header[..NONCE_LEN]);
        let chunk_sz = u32::from_le_bytes(header[NONCE_LEN..].try_into().unwrap()) as usize;
        let max_ct_len = chunk_sz.saturating_add(16).min(16 * 1024 * 1024);

        let cipher = XChaCha20Poly1305::new(self.key.as_ref().into());
        let mut idx: u64 = 0;
        let mut total = 0u64;

        let mut len_buf = [0u8; 4];
        let mut next_len_buf = [0u8; 4];
        let first_n = read_full(&mut reader, &mut len_buf)?;
        if first_n != 4 {
            return Err(E2eeError::InvalidEnvelope);
        }

        loop {
            let ct_len = u32::from_le_bytes(len_buf) as usize;
            if ct_len < 16 || ct_len > max_ct_len {
                return Err(E2eeError::InvalidEnvelope);
            }
            let mut ct = vec![0u8; ct_len];
            if read_full(&mut reader, &mut ct)? != ct_len {
                return Err(E2eeError::InvalidEnvelope);
            }
            let peek_n = read_full(&mut reader, &mut next_len_buf)?;
            let is_final = match peek_n {
                0 => true,
                4 => false,
                _ => return Err(E2eeError::InvalidEnvelope),
            };
            let chunk_nonce = derive_chunk_nonce(&base_nonce, idx);
            let chunk_aad = build_chunk_aad(aad, idx, is_final);
            let pt = cipher
                .decrypt(XNonce::from_slice(&chunk_nonce), Payload { msg: &ct, aad: &chunk_aad })
                .map_err(|_| E2eeError::AuthFailed)?;
            writer.write_all(&pt)?;
            total += pt.len() as u64;
            if is_final {
                break;
            }
            len_buf = next_len_buf;
            idx += 1;
        }
        Ok(total)
    }

    /// Encrypt raw file bytes in 64 KiB AEAD chunks (`BPRE2EE2` format) so large
    /// PDFs stream cleanly without duplicating huge plaintext/ciphertext buffers.
    pub fn encrypt_blob(&self, plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>, E2eeError> {
        let chunk_count = plaintext.len().div_ceil(CHUNK_SIZE).max(1);
        let mut out =
            Vec::with_capacity(BLOB_MAGIC_V2.len() + NONCE_LEN + 4 + plaintext.len() + chunk_count * (4 + 16));
        self.encrypt_stream(plaintext, &mut out, aad)?;
        Ok(out)
    }

    /// Decrypt either a `BPRE2EE2` chunked envelope or legacy `BPRE2EE1` single-shot envelope.
    pub fn decrypt_blob(&self, envelope: &[u8], aad: &[u8]) -> Result<Vec<u8>, E2eeError> {
        if envelope.len() < 8 {
            return Err(E2eeError::InvalidEnvelope);
        }
        if &envelope[..8] == BLOB_MAGIC_V1 {
            if envelope.len() < 8 + NONCE_LEN + 16 {
                return Err(E2eeError::InvalidEnvelope);
            }
            let cipher = XChaCha20Poly1305::new(self.key.as_ref().into());
            return cipher
                .decrypt(
                    XNonce::from_slice(&envelope[8..8 + NONCE_LEN]),
                    Payload { msg: &envelope[8 + NONCE_LEN..], aad },
                )
                .map_err(|_| E2eeError::AuthFailed);
        }
        let mut out = Vec::with_capacity(envelope.len());
        self.decrypt_stream(envelope, &mut out, aad)?;
        Ok(out)
    }

    /// Deterministically encrypt a normalized relative vault path (`notes/foo.md` -> `e2ee/<prefix>/<base64url>`).
    /// Deterministic SIV-style nonce derivation keeps path identity stable for server CAS & conflict checks
    /// without revealing directory structure or filenames to the VPS.
    pub fn encrypt_path(&self, rel_path: &str) -> Result<String, E2eeError> {
        let nonce = self.derive_path_nonce(rel_path);
        let cipher = XChaCha20Poly1305::new(self.key.as_ref().into());
        let ct = cipher
            .encrypt(XNonce::from_slice(&nonce), Payload { msg: rel_path.as_bytes(), aad: b"baper-path-v1" })
            .map_err(|_| E2eeError::AuthFailed)?;
        let mut raw = Vec::with_capacity(NONCE_LEN + ct.len());
        raw.extend_from_slice(&nonce);
        raw.extend_from_slice(&ct);
        let encoded = URL_SAFE_NO_PAD.encode(raw);
        let prefix = &encoded[..2.min(encoded.len())];
        Ok(format!("e2ee/{prefix}/{encoded}"))
    }

    /// Domain-separated v2 path encryption using HKDF-SHA256 subkeys for path key + HMAC-SIV nonce.
    /// Produces `e2ee2/<prefix>/<base64url>` (readable by `decrypt_path`).
    pub fn encrypt_path_v2(&self, rel_path: &str) -> Result<String, E2eeError> {
        let path_key = self.derive_subkey(b"baper-path-enc-v2");
        let nonce_key = self.derive_subkey(b"baper-path-nonce-v2");
        let mut mac = <HmacSha256 as Mac>::new_from_slice(nonce_key.as_ref()).expect("HMAC accepts 32-byte key");
        mac.update(rel_path.as_bytes());
        let digest = mac.finalize().into_bytes();
        let mut nonce = [0u8; NONCE_LEN];
        nonce.copy_from_slice(&digest[..NONCE_LEN]);

        let cipher = XChaCha20Poly1305::new(path_key.as_ref().into());
        let ct = cipher
            .encrypt(XNonce::from_slice(&nonce), Payload { msg: rel_path.as_bytes(), aad: b"baper-path-v2" })
            .map_err(|_| E2eeError::AuthFailed)?;
        let mut raw = Vec::with_capacity(NONCE_LEN + ct.len());
        raw.extend_from_slice(&nonce);
        raw.extend_from_slice(&ct);
        let encoded = URL_SAFE_NO_PAD.encode(raw);
        let prefix = &encoded[..2.min(encoded.len())];
        Ok(format!("e2ee2/{prefix}/{encoded}"))
    }

    /// Decrypt a server E2EE path (`e2ee/...` or domain-separated `e2ee2/...`) back to its normalized relative path.
    pub fn decrypt_path(&self, cipher_path: &str) -> Result<String, E2eeError> {
        if let Some(rest) = cipher_path.strip_prefix("e2ee2/") {
            let encoded = rest.split_once('/').map(|(_, tail)| tail).ok_or(E2eeError::InvalidEnvelope)?;
            let raw = URL_SAFE_NO_PAD.decode(encoded).map_err(|_| E2eeError::InvalidEnvelope)?;
            if raw.len() < NONCE_LEN + 16 {
                return Err(E2eeError::InvalidEnvelope);
            }
            let path_key = self.derive_subkey(b"baper-path-enc-v2");
            let cipher = XChaCha20Poly1305::new(path_key.as_ref().into());
            let pt = cipher
                .decrypt(
                    XNonce::from_slice(&raw[..NONCE_LEN]),
                    Payload { msg: &raw[NONCE_LEN..], aad: b"baper-path-v2" },
                )
                .map_err(|_| E2eeError::AuthFailed)?;
            return String::from_utf8(pt).map_err(|_| E2eeError::InvalidEnvelope);
        }
        let encoded = cipher_path
            .strip_prefix("e2ee/")
            .and_then(|rest| rest.split_once('/').map(|(_, tail)| tail))
            .ok_or(E2eeError::InvalidEnvelope)?;
        let raw = URL_SAFE_NO_PAD.decode(encoded).map_err(|_| E2eeError::InvalidEnvelope)?;
        if raw.len() < NONCE_LEN + 16 {
            return Err(E2eeError::InvalidEnvelope);
        }
        let cipher = XChaCha20Poly1305::new(self.key.as_ref().into());
        let pt = cipher
            .decrypt(XNonce::from_slice(&raw[..NONCE_LEN]), Payload { msg: &raw[NONCE_LEN..], aad: b"baper-path-v1" })
            .map_err(|_| E2eeError::AuthFailed)?;
        String::from_utf8(pt).map_err(|_| E2eeError::InvalidEnvelope)
    }

    fn derive_path_nonce(&self, rel_path: &str) -> [u8; NONCE_LEN] {
        let mut h = Sha256::new();
        h.update(b"baper-path-nonce-v1:");
        h.update(self.key.as_ref());
        h.update(b":");
        h.update(rel_path.as_bytes());
        let digest = h.finalize();
        let mut nonce = [0u8; NONCE_LEN];
        nonce.copy_from_slice(&digest[..NONCE_LEN]);
        nonce
    }
}

fn read_full<R: Read>(r: &mut R, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut n = 0;
    while n < buf.len() {
        match r.read(&mut buf[n..]) {
            Ok(0) => break,
            Ok(k) => n += k,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(n)
}

fn derive_chunk_nonce(base: &[u8; NONCE_LEN], index: u64) -> [u8; NONCE_LEN] {
    let mut out = *base;
    let ctr = index.to_le_bytes();
    for i in 0..8 {
        out[NONCE_LEN - 8 + i] ^= ctr[i];
    }
    out
}

fn build_chunk_aad(aad: &[u8], index: u64, is_final: bool) -> Vec<u8> {
    let mut v = Vec::with_capacity(aad.len() + 9);
    v.extend_from_slice(aad);
    v.extend_from_slice(&index.to_le_bytes());
    v.push(u8::from(is_final));
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrips_chunked_large_blob_and_recovery_key() {
        let salt = VaultKey::generate_salt_b64();
        let key = VaultKey::derive_with_params("my secret vault passphrase", &salt, 1024, 1, 1).unwrap();
        let rec = key.export_recovery_key();
        let recovered = VaultKey::from_recovery_key(&rec).unwrap();

        let big = vec![0x5Au8; 150_000]; // spans 3 chunks
        let ct = key.encrypt_blob(&big, b"big.pdf").unwrap();
        assert_eq!(&ct[..8], BLOB_MAGIC_V2);
        assert_eq!(recovered.decrypt_blob(&ct, b"big.pdf").unwrap(), big);
        assert!(recovered.decrypt_blob(&ct, b"tampered").is_err());

        // True streaming round-trip matches byte-for-byte (including empty and exact chunk boundaries).
        for size in [0usize, 1, CHUNK_SIZE, CHUNK_SIZE + 1, CHUNK_SIZE * 2 + 13] {
            let data: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
            let mut enc = Vec::new();
            key.encrypt_stream(&data[..], &mut enc, b"stream").unwrap();
            let mut dec = Vec::new();
            key.decrypt_stream(&enc[..], &mut dec, b"stream").unwrap();
            assert_eq!(dec, data, "streaming roundtrip failed for size {size}");
        }
    }

    #[test]
    fn kek_dek_wrapping_and_v2_domain_separated_paths() {
        let vmk = VaultKey::generate_random();
        let kek1 = VaultKey::derive_with_params("old passphrase", &VaultKey::generate_salt_b64(), 1024, 1, 1).unwrap();
        let kek2 = VaultKey::derive_with_params("new passphrase", &VaultKey::generate_salt_b64(), 1024, 1, 1).unwrap();

        let wrapped1 = vmk.wrap_with_kek(&kek1, b"vault-1").unwrap();
        let unwrapped = VaultKey::unwrap_with_kek(&wrapped1, &kek1, b"vault-1").unwrap();
        assert!(VaultKey::unwrap_with_kek(&wrapped1, &kek2, b"vault-1").is_err());
        assert!(VaultKey::unwrap_with_kek(&wrapped1, &kek1, b"vault-2").is_err());

        // Rotate passphrase in O(1) without touching encrypted blobs.
        let blob_ct = vmk.encrypt_blob(b"important research", b"doc.md").unwrap();
        let wrapped2 = unwrapped.wrap_with_kek(&kek2, b"vault-1").unwrap();
        let rotated = VaultKey::unwrap_with_kek(&wrapped2, &kek2, b"vault-1").unwrap();
        assert_eq!(rotated.decrypt_blob(&blob_ct, b"doc.md").unwrap(), b"important research");

        // Domain-separated v2 path encryption round-trips cleanly.
        let p2 = vmk.encrypt_path_v2("papers/2026/quantum.pdf").unwrap();
        assert!(p2.starts_with("e2ee2/"));
        assert_eq!(vmk.encrypt_path_v2("papers/2026/quantum.pdf").unwrap(), p2);
        assert_eq!(vmk.decrypt_path(&p2).unwrap(), "papers/2026/quantum.pdf");
    }

    #[test]
    fn roundtrips_blobs_paths_and_check_token() {
        let salt = VaultKey::generate_salt_b64();
        let key = VaultKey::derive_with_params("my secret vault passphrase", &salt, 1024, 1, 1).unwrap();
        let wrong = VaultKey::derive_with_params("wrong passphrase", &salt, 1024, 1, 1).unwrap();

        let check = key.make_check_token().unwrap();
        assert!(key.verify_check_token(&check).is_ok());
        assert!(wrong.verify_check_token(&check).is_err());

        let c1 = key.encrypt_blob(b"# Secret Note", b"v1").unwrap();
        let c2 = key.encrypt_blob(b"# Secret Note", b"v1").unwrap();
        assert_ne!(c1, c2);
        assert_eq!(key.decrypt_blob(&c1, b"v1").unwrap(), b"# Secret Note");
        assert!(key.decrypt_blob(&c1, b"wrong-aad").is_err());
        assert!(wrong.decrypt_blob(&c1, b"v1").is_err());

        let p1 = key.encrypt_path("journal/2026-12-12.md").unwrap();
        let p2 = key.encrypt_path("journal/2026-12-12.md").unwrap();
        assert_eq!(p1, p2);
        assert!(!p1.contains("journal"));
        assert!(crate::paths::normalize_vault_path(&p1).is_ok());
        assert_eq!(key.decrypt_path(&p1).unwrap(), "journal/2026-12-12.md");
        assert!(wrong.decrypt_path(&p1).is_err());
    }
}
