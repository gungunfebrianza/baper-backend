//! Zero-knowledge End-to-End Encryption (E2EE) helpers for cloud vaults.
//!
//! Uses Argon2id (64 MiB, 3 passes, 1 lane) + XChaCha20-Poly1305, matching
//! Baper's encrypted-note cryptography so the VPS only stores opaque ciphertext
//! and never sees note contents or filenames.

use argon2::{Algorithm, Argon2, Params, Version};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use rand::RngCore;
use sha2::{Digest, Sha256};
use thiserror::Error;
use zeroize::Zeroizing;

const BLOB_MAGIC_V1: &[u8; 8] = b"BPRE2EE1";
const BLOB_MAGIC_V2: &[u8; 8] = b"BPRE2EE2";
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
}

/// 32-byte vault master key derived from the user's passphrase; zeroized on drop.
pub struct VaultKey {
    key: Zeroizing<[u8; 32]>,
}

impl std::fmt::Debug for VaultKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VaultKey").finish_non_exhaustive()
    }
}

impl VaultKey {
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

    /// Encrypt raw file bytes in 64 KiB AEAD chunks (`BPRE2EE2` format) so large
    /// PDFs stream cleanly without duplicating huge plaintext/ciphertext buffers.
    pub fn encrypt_blob(&self, plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>, E2eeError> {
        let cipher = XChaCha20Poly1305::new(self.key.as_ref().into());
        let mut base_nonce = [0u8; NONCE_LEN];
        rand::rngs::OsRng.fill_bytes(&mut base_nonce);

        let chunk_count = plaintext.len().div_ceil(CHUNK_SIZE).max(1);
        let mut out =
            Vec::with_capacity(BLOB_MAGIC_V2.len() + NONCE_LEN + 4 + plaintext.len() + chunk_count * (4 + 16));
        out.extend_from_slice(BLOB_MAGIC_V2);
        out.extend_from_slice(&base_nonce);
        out.extend_from_slice(&(CHUNK_SIZE as u32).to_le_bytes());

        let mut idx: u64 = 0;
        if plaintext.is_empty() {
            let chunk_nonce = derive_chunk_nonce(&base_nonce, 0);
            let chunk_aad = build_chunk_aad(aad, 0, true);
            let ct = cipher
                .encrypt(XNonce::from_slice(&chunk_nonce), Payload { msg: &[], aad: &chunk_aad })
                .map_err(|_| E2eeError::AuthFailed)?;
            out.extend_from_slice(&(ct.len() as u32).to_le_bytes());
            out.extend_from_slice(&ct);
        } else {
            let total_chunks = plaintext.len().div_ceil(CHUNK_SIZE);
            for chunk in plaintext.chunks(CHUNK_SIZE) {
                let is_final = (idx as usize) + 1 == total_chunks;
                let chunk_nonce = derive_chunk_nonce(&base_nonce, idx);
                let chunk_aad = build_chunk_aad(aad, idx, is_final);
                let ct = cipher
                    .encrypt(XNonce::from_slice(&chunk_nonce), Payload { msg: chunk, aad: &chunk_aad })
                    .map_err(|_| E2eeError::AuthFailed)?;
                out.extend_from_slice(&(ct.len() as u32).to_le_bytes());
                out.extend_from_slice(&ct);
                idx += 1;
            }
        }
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
        if &envelope[..8] != BLOB_MAGIC_V2 || envelope.len() < 8 + NONCE_LEN + 4 {
            return Err(E2eeError::InvalidEnvelope);
        }
        let mut base_nonce = [0u8; NONCE_LEN];
        base_nonce.copy_from_slice(&envelope[8..8 + NONCE_LEN]);
        let mut pos = 8 + NONCE_LEN + 4;
        let cipher = XChaCha20Poly1305::new(self.key.as_ref().into());
        let mut out = Vec::new();
        let mut idx: u64 = 0;

        while pos < envelope.len() {
            if pos + 4 > envelope.len() {
                return Err(E2eeError::InvalidEnvelope);
            }
            let len = u32::from_le_bytes(envelope[pos..pos + 4].try_into().unwrap()) as usize;
            pos += 4;
            if pos + len > envelope.len() || len < 16 {
                return Err(E2eeError::InvalidEnvelope);
            }
            let is_final = pos + len == envelope.len();
            let chunk_nonce = derive_chunk_nonce(&base_nonce, idx);
            let chunk_aad = build_chunk_aad(aad, idx, is_final);
            let pt = cipher
                .decrypt(XNonce::from_slice(&chunk_nonce), Payload { msg: &envelope[pos..pos + len], aad: &chunk_aad })
                .map_err(|_| E2eeError::AuthFailed)?;
            out.extend_from_slice(&pt);
            pos += len;
            idx += 1;
        }
        if idx == 0 {
            return Err(E2eeError::InvalidEnvelope);
        }
        Ok(out)
    }

    /// Deterministically encrypt a normalized relative vault path (`notes/foo.md` -> `e2ee/<base64url>`).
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

    /// Decrypt a server E2EE path (`e2ee/<prefix>/<base64url>`) back to its normalized relative path.
    pub fn decrypt_path(&self, cipher_path: &str) -> Result<String, E2eeError> {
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
    }

    #[test]
    fn roundtrips_blobs_paths_and_check_token() {
        let salt = VaultKey::generate_salt_b64();
        let key = VaultKey::derive_with_params("my secret vault passphrase", &salt, 1024, 1, 1).unwrap();
        let wrong = VaultKey::derive_with_params("wrong passphrase", &salt, 1024, 1, 1).unwrap();

        // Check token validates passphrase
        let check = key.make_check_token().unwrap();
        assert!(key.verify_check_token(&check).is_ok());
        assert!(wrong.verify_check_token(&check).is_err());

        // Blob encryption uses random nonces and authenticates AAD
        let c1 = key.encrypt_blob(b"# Secret Note", b"v1").unwrap();
        let c2 = key.encrypt_blob(b"# Secret Note", b"v1").unwrap();
        assert_ne!(c1, c2);
        assert_eq!(key.decrypt_blob(&c1, b"v1").unwrap(), b"# Secret Note");
        assert!(key.decrypt_blob(&c1, b"wrong-aad").is_err());
        assert!(wrong.decrypt_blob(&c1, b"v1").is_err());

        // Path encryption is deterministic and hides plaintext path
        let p1 = key.encrypt_path("journal/2026-12-12.md").unwrap();
        let p2 = key.encrypt_path("journal/2026-12-12.md").unwrap();
        assert_eq!(p1, p2);
        assert!(!p1.contains("journal"));
        assert!(crate::paths::normalize_vault_path(&p1).is_ok());
        assert_eq!(key.decrypt_path(&p1).unwrap(), "journal/2026-12-12.md");
        assert!(wrong.decrypt_path(&p1).is_err());
    }
}
