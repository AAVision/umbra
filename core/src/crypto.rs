//! Symmetric confidentiality layer.
//!
//! Primitives, all chosen to be strong, standard, and quantum-resistant:
//! - **XChaCha20-Poly1305** (256-bit key, 24-byte random nonce) for AEAD.
//!   Quantum affects symmetric ciphers only via Grover's quadratic speedup,
//!   so a 256-bit key retains ~128-bit security — out of reach for any machine.
//! - **Argon2id** for passphrase -> key derivation, with hardened parameters so
//!   brute force (even with a square-root quantum speedup) stays infeasible.
//!
//! None of these algorithms originate from Israeli designers:
//! ChaCha20/Poly1305 (Bernstein, US), Argon2 (Luxembourg).

use anyhow::{anyhow, Result};
use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::{
    aead::{Aead, KeyInit},
    XChaCha20Poly1305, XNonce,
};
use rand::RngCore;
use zeroize::Zeroize;

pub const KEY_LEN: usize = 32;
const NONCE_LEN: usize = 24;
pub const SALT_LEN: usize = 16;

// Hardened Argon2id parameters: 256 MiB memory, 4 passes, 1 lane.
const ARGON_MEM_KIB: u32 = 256 * 1024;
const ARGON_PASSES: u32 = 4;
const ARGON_LANES: u32 = 1;

/// A 32-byte symmetric key that zeroes itself on drop.
#[derive(Clone)]
pub struct Key(pub [u8; KEY_LEN]);

impl Drop for Key {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl Key {
    pub fn random() -> Self {
        let mut k = [0u8; KEY_LEN];
        rand::thread_rng().fill_bytes(&mut k);
        Key(k)
    }
}

pub fn random_salt() -> [u8; SALT_LEN] {
    let mut s = [0u8; SALT_LEN];
    rand::thread_rng().fill_bytes(&mut s);
    s
}

/// Derive a key from a passphrase + salt using hardened Argon2id.
pub fn derive_key(passphrase: &[u8], salt: &[u8]) -> Result<Key> {
    let params = Params::new(ARGON_MEM_KIB, ARGON_PASSES, ARGON_LANES, Some(KEY_LEN))
        .map_err(|e| anyhow!("argon2 params: {e}"))?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = [0u8; KEY_LEN];
    argon
        .hash_password_into(passphrase, salt, &mut key)
        .map_err(|e| anyhow!("key derivation failed: {e}"))?;
    Ok(Key(key))
}

/// Encrypt `plaintext`, returning `nonce || ciphertext`.
pub fn encrypt(key: &Key, plaintext: &[u8]) -> Result<Vec<u8>> {
    let cipher = XChaCha20Poly1305::new((&key.0).into());
    let mut nonce_bytes = [0u8; NONCE_LEN];
    rand::thread_rng().fill_bytes(&mut nonce_bytes);
    let nonce = XNonce::from_slice(&nonce_bytes);
    let ct = cipher
        .encrypt(nonce, plaintext)
        .map_err(|e| anyhow!("encrypt failed: {e}"))?;
    let mut out = Vec::with_capacity(NONCE_LEN + ct.len());
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Decrypt a `nonce || ciphertext` blob produced by [`encrypt`].
pub fn decrypt(key: &Key, blob: &[u8]) -> Result<Vec<u8>> {
    if blob.len() < NONCE_LEN {
        return Err(anyhow!("ciphertext too short"));
    }
    let (nonce_bytes, ct) = blob.split_at(NONCE_LEN);
    let cipher = XChaCha20Poly1305::new((&key.0).into());
    cipher
        .decrypt(XNonce::from_slice(nonce_bytes), ct)
        .map_err(|e| anyhow!("decrypt failed (wrong key or corrupted data): {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encrypt_decrypt_roundtrip() {
        let key = Key::random();
        let msg = b"the quiet part, out loud";
        let blob = encrypt(&key, msg).unwrap();
        assert_ne!(&blob[NONCE_LEN..], &msg[..]);
        assert_eq!(decrypt(&key, &blob).unwrap(), msg);
    }

    #[test]
    fn wrong_key_fails() {
        let blob = encrypt(&Key::random(), b"secret").unwrap();
        assert!(decrypt(&Key::random(), &blob).is_err());
    }

    #[test]
    fn passphrase_kdf_is_deterministic() {
        let salt = random_salt();
        let a = derive_key(b"correct horse", &salt).unwrap();
        let b = derive_key(b"correct horse", &salt).unwrap();
        assert_eq!(a.0, b.0);
        let c = derive_key(b"wrong horse", &salt).unwrap();
        assert_ne!(a.0, c.0);
    }
}
