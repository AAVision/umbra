//! Encrypted key vault — stores the 3 holder keypairs (and their passphrases)
//! in a single file, encrypted under one master passphrase.
//!
//! Convenience vs. the 3-holder model: putting all three keys in one vault means
//! recovery security collapses to the **master passphrase + the Umbra ID** rather
//! than three independent parties. That is the intended trade for a solo workflow.
//!
//! File format: `MAGIC(9) || salt(16) || XChaCha20-Poly1305( JSON(Vault) )`, where
//! the key is `Argon2id(master, salt)`.

use crate::crypto::{self, SALT_LEN};
use crate::holder;
use anyhow::{anyhow, Result};
use data_encoding::BASE32_NOPAD;
use rand::RngCore;
use serde::{Deserialize, Serialize};

const MAGIC: &[u8; 9] = b"UMBRAVLT1";

#[derive(Serialize, Deserialize, Clone)]
pub struct VaultHolder {
    pub name: String,
    pub public: Vec<u8>,
    pub secret: Vec<u8>,
    pub passphrase: String,
}

#[derive(Serialize, Deserialize, Clone, Default)]
pub struct Vault {
    pub holders: Vec<VaultHolder>,
}

/// A fresh, high-entropy passphrase for a generated holder (base32, 144 bits).
pub fn random_passphrase() -> String {
    let mut b = [0u8; 18];
    rand::thread_rng().fill_bytes(&mut b);
    BASE32_NOPAD.encode(&b)
}

impl Vault {
    /// Generate `n` holders from scratch: each gets a fresh ML-KEM keypair and a
    /// random passphrase. Keys never exist as loose files — they live only in the
    /// vault (protected by the master passphrase at seal time).
    pub fn generate(n: usize) -> Vault {
        let mut v = Vault::default();
        for i in 0..n {
            let kp = holder::generate_keypair();
            v.holders.push(VaultHolder {
                name: format!("holder{}", i + 1),
                public: kp.public,
                secret: kp.secret,
                passphrase: random_passphrase(),
            });
        }
        v
    }

    /// Encrypt the vault under `master`, returning the file bytes.
    pub fn seal(&self, master: &[u8]) -> Result<Vec<u8>> {
        let salt = crypto::random_salt();
        let key = crypto::derive_key(master, &salt)?;
        let ct = crypto::encrypt(&key, &serde_json::to_vec(self)?)?;
        let mut out = Vec::with_capacity(MAGIC.len() + SALT_LEN + ct.len());
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&salt);
        out.extend_from_slice(&ct);
        Ok(out)
    }

    /// Decrypt a vault produced by [`seal`] with the master passphrase.
    pub fn open(bytes: &[u8], master: &[u8]) -> Result<Vault> {
        if bytes.len() < MAGIC.len() + SALT_LEN || &bytes[..MAGIC.len()] != MAGIC {
            return Err(anyhow!("not an umbra vault file"));
        }
        let salt = &bytes[MAGIC.len()..MAGIC.len() + SALT_LEN];
        let key = crypto::derive_key(master, salt)?;
        let pt = crypto::decrypt(&key, &bytes[MAGIC.len() + SALT_LEN..])
            .map_err(|_| anyhow!("wrong master passphrase or corrupt vault"))?;
        serde_json::from_slice(&pt).map_err(|e| anyhow!("vault parse: {e}"))
    }

    pub fn save_file(&self, path: &std::path::Path, master: &[u8]) -> Result<()> {
        std::fs::write(path, self.seal(master)?).map_err(|e| anyhow!("write vault: {e}"))
    }

    pub fn load_file(path: &std::path::Path, master: &[u8]) -> Result<Vault> {
        let bytes = std::fs::read(path).map_err(|e| anyhow!("read vault: {e}"))?;
        Vault::open(&bytes, master)
    }

    pub fn names(&self) -> Vec<String> {
        self.holders.iter().map(|h| h.name.clone()).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Vault {
        Vault {
            holders: vec![
                VaultHolder { name: "holder1".into(), public: vec![1, 2, 3], secret: vec![4, 5, 6], passphrase: "a".into() },
                VaultHolder { name: "holder2".into(), public: vec![7, 8], secret: vec![9, 10], passphrase: "b".into() },
                VaultHolder { name: "holder3".into(), public: vec![11], secret: vec![12], passphrase: "c".into() },
            ],
        }
    }

    #[test]
    fn seal_open_roundtrip() {
        let v = sample();
        let bytes = v.seal(b"master-pass").unwrap();
        let back = Vault::open(&bytes, b"master-pass").unwrap();
        assert_eq!(back.holders.len(), 3);
        assert_eq!(back.holders[0].public, vec![1, 2, 3]);
        assert_eq!(back.holders[2].passphrase, "c");
    }

    #[test]
    fn wrong_master_fails() {
        let bytes = sample().seal(b"right").unwrap();
        assert!(Vault::open(&bytes, b"wrong").is_err());
    }

    #[test]
    fn not_a_vault_fails() {
        assert!(Vault::open(b"garbage bytes here that are long enough............", b"x").is_err());
    }

    #[test]
    fn on_disk_is_encrypted() {
        let bytes = sample().seal(b"m").unwrap();
        // passphrases/keys must not appear in cleartext
        assert!(!bytes.windows(7).any(|w| w == b"holder1"));
    }
}
