//! Per-holder key layer — the "3 separate holders" model.
//!
//! Each holder owns an **ML-KEM-1024 (Kyber)** keypair: a post-quantum,
//! NIST-standardized (FIPS 203) public-key scheme of non-Israeli origin. A
//! holder's share is sealed to their *public* key and additionally bound to a
//! *passphrase*, so opening it requires BOTH the holder's secret key and their
//! passphrase (hybrid security).
//!
//! The symmetric key that actually encrypts a share is derived as
//! `SHA-256("umbra-holder-v1" || kyber_shared_secret || argon2id(passphrase))`,
//! so breaking it means breaking Kyber *and* the passphrase KDF.

use crate::crypto::{self, Key, SALT_LEN};
use anyhow::{anyhow, Result};
use ml_kem::array::Array;
use ml_kem::kem::{Decapsulate, Encapsulate};
use ml_kem::{EncodedSizeUser, KemCore, MlKem1024};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

type Ek = <MlKem1024 as KemCore>::EncapsulationKey;
type Dk = <MlKem1024 as KemCore>::DecapsulationKey;

/// A holder's keypair. `public` is shareable; `secret` must stay private.
pub struct HolderKeypair {
    pub public: Vec<u8>,
    pub secret: Vec<u8>,
}

/// Generate a fresh ML-KEM-1024 keypair for a holder.
pub fn generate_keypair() -> HolderKeypair {
    let mut rng = rand::thread_rng();
    let (dk, ek) = MlKem1024::generate(&mut rng);
    HolderKeypair {
        public: ek.as_bytes().to_vec(),
        secret: dk.as_bytes().to_vec(),
    }
}

/// A share sealed for exactly one holder.
#[derive(Serialize, Deserialize, Clone)]
pub struct SealedBundle {
    /// Kyber KEM ciphertext (encapsulated secret for this holder).
    pub kem_ct: Vec<u8>,
    /// Argon2id salt for the passphrase half of the key.
    pub salt: [u8; SALT_LEN],
    /// AEAD-encrypted share.
    pub ciphertext: Vec<u8>,
}

fn combine_secret(kyber_ss: &[u8], pass_key: &Key) -> Key {
    let mut h = Sha256::new();
    h.update(b"umbra-holder-v1");
    h.update(kyber_ss);
    h.update(pass_key.0);
    let digest = h.finalize();
    let mut k = [0u8; 32];
    k.copy_from_slice(&digest);
    Key(k)
}

/// Seal `share` to a holder's `public_key`, additionally bound to `passphrase`.
pub fn seal(public_key: &[u8], passphrase: &[u8], share: &[u8]) -> Result<SealedBundle> {
    let ek = Ek::from_bytes(
        &Array::try_from(public_key).map_err(|_| anyhow!("bad holder public key length"))?,
    );
    let mut rng = rand::thread_rng();
    let (ct, ss) = ek
        .encapsulate(&mut rng)
        .map_err(|_| anyhow!("kyber encapsulation failed"))?;
    let salt = crypto::random_salt();
    let pass_key = crypto::derive_key(passphrase, &salt)?;
    let sym = combine_secret(&ss.to_vec(), &pass_key);
    let ciphertext = crypto::encrypt(&sym, share)?;
    Ok(SealedBundle {
        kem_ct: ct.to_vec(),
        salt,
        ciphertext,
    })
}

/// Open a sealed bundle with the holder's `secret_key` + `passphrase`.
pub fn open(secret_key: &[u8], passphrase: &[u8], sealed: &SealedBundle) -> Result<Vec<u8>> {
    let dk = Dk::from_bytes(
        &Array::try_from(secret_key).map_err(|_| anyhow!("bad holder secret key length"))?,
    );
    let ct =
        Array::try_from(&sealed.kem_ct[..]).map_err(|_| anyhow!("bad kyber ciphertext length"))?;
    let ss = dk
        .decapsulate(&ct)
        .map_err(|_| anyhow!("kyber decapsulation failed"))?;
    let pass_key = crypto::derive_key(passphrase, &sealed.salt)?;
    let sym = combine_secret(&ss.to_vec(), &pass_key);
    crypto::decrypt(&sym, &sealed.ciphertext)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seal_open_roundtrip() {
        let kp = generate_keypair();
        let share = b"one XOR share of the master key";
        let sealed = seal(&kp.public, b"holder-1 passphrase", share).unwrap();
        let opened = open(&kp.secret, b"holder-1 passphrase", &sealed).unwrap();
        assert_eq!(opened, share);
    }

    #[test]
    fn wrong_passphrase_fails_even_with_right_key() {
        let kp = generate_keypair();
        let sealed = seal(&kp.public, b"right", b"share").unwrap();
        assert!(open(&kp.secret, b"wrong", &sealed).is_err());
    }

    #[test]
    fn wrong_key_fails_even_with_right_passphrase() {
        let kp = generate_keypair();
        let other = generate_keypair();
        let sealed = seal(&kp.public, b"pass", b"share").unwrap();
        assert!(open(&other.secret, b"pass", &sealed).is_err());
    }
}
