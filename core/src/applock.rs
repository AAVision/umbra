//! Hardened app-lock: key derivation and sealing for the desktop app's lock
//! screen and its encrypted Umbra-ID history.
//!
//! The app password is already run through Argon2id (256 MiB × 4). On top of
//! that, this module stacks a long, domain-separated SHA-256 stretch and an
//! optional per-device **pepper** so that:
//!
//! 1. A captured history file is far more expensive to attack offline than a
//!    single Argon2id evaluation — every guess pays the full stretch cost.
//! 2. When a pepper is supplied (held in the OS keychain, released only after a
//!    successful biometric / Touch ID check), the file is **bound to the
//!    device**: the password alone, without the keychain pepper, cannot derive
//!    the key at all.
//!
//! The stretch is pure computation (no new dependencies, no device state), so it
//! is always on and never risks locking you out. The pepper is opt-in and the
//! file records whether it was used.

use anyhow::{anyhow, Result};
use sha2::{Digest, Sha256};

use crate::crypto::{self, Key, KEY_LEN, SALT_LEN};

/// Magic prefix for the v2 (hardened) sealed format.
pub const MAGIC: &[u8; 10] = b"UMBRAHIST2";
/// Extra SHA-256 stretch rounds layered on top of Argon2id. Each attacker guess
/// must pay all of these in addition to the (already heavy) Argon2id cost.
pub const STRETCH_ROUNDS: u32 = 250_000;
/// Domain-separation label, versioned so the scheme can evolve.
const DOMAIN: &[u8] = b"umbra-applock-v2";

const FLAG_PEPPERED: u8 = 0b0000_0001;

/// Derive the app-lock key: Argon2id, then a long SHA-256 stretch that mixes in
/// the salt and (optionally) a per-device pepper.
pub fn derive_app_key(password: &[u8], salt: &[u8], pepper: &[u8]) -> Result<Key> {
    // Layer 1 — memory-hard Argon2id (reuses the project's hardened params).
    let k0 = crypto::derive_key(password, salt)?;

    // Layer 2 — long, domain-separated, pepper-bound SHA-256 stretch.
    let mut h = Sha256::new();
    h.update(DOMAIN);
    h.update(k0.0);
    h.update(pepper);
    h.update(salt);
    let mut cur = h.finalize_reset();
    for i in 0..STRETCH_ROUNDS {
        h.update(DOMAIN);
        h.update(cur);
        h.update(pepper);
        h.update(i.to_le_bytes());
        cur = h.finalize_reset();
    }

    let mut out = [0u8; KEY_LEN];
    out.copy_from_slice(&cur);
    Ok(Key(out))
}

/// Seal `plaintext` under the app password. Pass `Some(pepper)` to additionally
/// bind the blob to this device; `None` (or an empty pepper) seals without it.
pub fn seal(password: &str, pepper: Option<&[u8]>, plaintext: &[u8]) -> Result<Vec<u8>> {
    let peppered = matches!(pepper, Some(p) if !p.is_empty());
    let pep: &[u8] = if peppered { pepper.unwrap() } else { &[] };

    let salt = crypto::random_salt();
    let key = derive_app_key(password.as_bytes(), &salt, pep)?;
    let ct = crypto::encrypt(&key, plaintext)?;

    let mut out = Vec::with_capacity(MAGIC.len() + 1 + SALT_LEN + ct.len());
    out.extend_from_slice(MAGIC);
    out.push(if peppered { FLAG_PEPPERED } else { 0 });
    out.extend_from_slice(&salt);
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Open a blob produced by [`seal`]. If the blob was peppered, `pepper` must be
/// supplied or this fails with a clear device-binding error.
pub fn open(password: &str, pepper: Option<&[u8]>, blob: &[u8]) -> Result<Vec<u8>> {
    let m = MAGIC.len();
    if blob.len() < m + 1 + SALT_LEN || &blob[..m] != MAGIC {
        return Err(anyhow!("app-lock store is not valid or is from an older version"));
    }
    let flags = blob[m];
    let salt = &blob[m + 1..m + 1 + SALT_LEN];
    let ct = &blob[m + 1 + SALT_LEN..];

    let pep: &[u8] = if flags & FLAG_PEPPERED != 0 {
        match pepper {
            Some(p) if !p.is_empty() => p,
            _ => {
                return Err(anyhow!(
                    "this lock is bound to this device's secure keychain, which is unavailable"
                ))
            }
        }
    } else {
        &[]
    };

    let key = derive_app_key(password.as_bytes(), salt, pep)?;
    crypto::decrypt(&key, ct).map_err(|_| anyhow!("wrong password"))
}

/// True if a sealed blob was bound to a device pepper.
pub fn is_peppered(blob: &[u8]) -> bool {
    let m = MAGIC.len();
    blob.len() > m && &blob[..m] == MAGIC && blob[m] & FLAG_PEPPERED != 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_no_pepper() {
        let blob = seal("open-sesame", None, b"[\"UMB1-AAAA\"]").unwrap();
        assert!(!is_peppered(&blob));
        assert_eq!(open("open-sesame", None, &blob).unwrap(), b"[\"UMB1-AAAA\"]");
    }

    #[test]
    fn wrong_password_fails() {
        let blob = seal("open-sesame", None, b"secret").unwrap();
        assert!(open("not-it", None, &blob).is_err());
    }

    #[test]
    fn roundtrip_with_pepper() {
        let pepper = [0x5au8; 32];
        let blob = seal("pw", Some(&pepper), b"bound").unwrap();
        assert!(is_peppered(&blob));
        assert_eq!(open("pw", Some(&pepper), &blob).unwrap(), b"bound");
    }

    #[test]
    fn peppered_blob_needs_the_pepper() {
        let pepper = [0x5au8; 32];
        let blob = seal("pw", Some(&pepper), b"bound").unwrap();
        // right password, missing pepper -> clear failure
        assert!(open("pw", None, &blob).is_err());
        // right password, wrong pepper -> failure
        assert!(open("pw", Some(&[0u8; 32]), &blob).is_err());
    }

    #[test]
    fn derive_is_deterministic_and_salt_sensitive() {
        let s1 = crypto::random_salt();
        let a = derive_app_key(b"pw", &s1, &[]).unwrap();
        let b = derive_app_key(b"pw", &s1, &[]).unwrap();
        assert_eq!(a.0, b.0);
        let s2 = crypto::random_salt();
        let c = derive_app_key(b"pw", &s2, &[]).unwrap();
        assert_ne!(a.0, c.0);
    }
}
