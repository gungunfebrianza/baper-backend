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

const BLOB_MAGIC: &[u8; 8] = b"BPRE2EE1";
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

    /// Encrypt raw file bytes with a fresh random 24-byte nonce and optional AAD.
    /// Format: `BPRE2EE1` (8 bytes) || nonce (24 bytes) || XChaCha20-Poly1305 ciphertext + 16-byte tag.
    pub fn encrypt_blob(&self, plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>, E2eeError> {
        let cipher = XChaCha20Poly1305::new(self.key.as_ref().into());
        let mut nonce_bytes = [0u8; NONCE_LEN];
        rand::rngs::OsRng.fill_bytes(&mut nonce_bytes);
        let ct = cipher
            .encrypt(XNonce::from_slice(&nonce_bytes), Payload { msg: plaintext, aad })
            .map_err(|_| E2eeError::AuthFailed)?;

        let mut out = Vec::with_capacity(BLOB_MAGIC.len() + NONCE_LEN + ct.len());
        out.extend_from_slice(BLOB_MAGIC);
        out.extend_from_slice(&nonce_bytes);
        out.extend_from_slice(&ct);
        Ok(out)
    }

    /// Decrypt an `encrypt_blob` envelope, verifying magic header and Poly1305 tag.
    pub fn decrypt_blob(&self, envelope: &[u8], aad: &[u8]) -> Result<Vec<u8>, E2eeError> {
        if envelope.len() < BLOB_MAGIC.len() + NONCE_LEN + 16 || &envelope[..BLOB_MAGIC.len()] != BLOB_MAGIC {
            return Err(E2eeError::InvalidEnvelope);
        }
        let nonce_start = BLOB_MAGIC.len();
        let ct_start = nonce_start + NONCE_LEN;
        let cipher = XChaCha20Poly1305::new(self.key.as_ref().into());
        cipher
            .decrypt(XNonce::from_slice(&envelope[nonce_start..ct_start]), Payload { msg: &envelope[ct_start..], aad })
            .map_err(|_| E2eeError::AuthFailed)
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

#[cfg(test)]
mod tests {
    use super::*;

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
