//! The Umbra ID — the required 4th-factor secret.
//!
//! It is a pure random 256-bit secret with a version byte and a checksum,
//! rendered as a Crockford base32 token (e.g. `UMB1-8ZQF-...`). It deliberately
//! **encodes no location, path, or any metadata about where chunks are stored** —
//! so the token itself leaks nothing about the hiding place. Its only jobs:
//!
//! 1. contribute key material to the real encryption key (so the 3 holders alone
//!    cannot decrypt without it), and
//! 2. (from the next point) derive the opaque lookup handle + key used to find
//!    the carriers, so that even the on-disk index reveals nothing without it.

use anyhow::{anyhow, Result};
use data_encoding::BASE32_NOPAD;
use rand::RngCore;
use sha2::{Digest, Sha256};

const VERSION: u8 = 1;
const SECRET_LEN: usize = 32;
const CHECK_LEN: usize = 4;

#[derive(Clone)]
pub struct UmbraId {
    pub version: u8,
    pub secret: [u8; SECRET_LEN],
}

impl UmbraId {
    /// Generate a fresh random ID.
    pub fn generate() -> Self {
        let mut secret = [0u8; SECRET_LEN];
        rand::thread_rng().fill_bytes(&mut secret);
        UmbraId {
            version: VERSION,
            secret,
        }
    }

    /// Raw key material this ID contributes to the encryption key.
    pub fn key_material(&self) -> &[u8] {
        &self.secret
    }

    /// Derive a labelled 32-byte subkey from the ID secret (used for the opaque
    /// lookup handle and registry key in the next point).
    pub fn derive(&self, label: &[u8]) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(b"umbra-id-derive-v1");
        h.update(label);
        h.update(self.secret);
        let d = h.finalize();
        let mut out = [0u8; 32];
        out.copy_from_slice(&d);
        out
    }

    /// Render as a grouped base32 token: `UMB1-XXXX-XXXX-...`.
    pub fn to_token(&self) -> String {
        let mut raw = Vec::with_capacity(1 + SECRET_LEN + CHECK_LEN);
        raw.push(self.version);
        raw.extend_from_slice(&self.secret);
        raw.extend_from_slice(&checksum(&raw));
        let b32 = BASE32_NOPAD.encode(&raw);
        let grouped = b32
            .as_bytes()
            .chunks(4)
            .map(|c| std::str::from_utf8(c).unwrap())
            .collect::<Vec<_>>()
            .join("-");
        format!("UMB{VERSION}-{grouped}")
    }

    /// Parse a token produced by [`to_token`], verifying the checksum.
    pub fn parse(token: &str) -> Result<Self> {
        let body = token
            .strip_prefix(&format!("UMB{VERSION}-"))
            .ok_or_else(|| anyhow!("not an umbra id token"))?;
        let b32: String = body.chars().filter(|c| *c != '-').collect();
        let raw = BASE32_NOPAD
            .decode(b32.as_bytes())
            .map_err(|e| anyhow!("bad id encoding: {e}"))?;
        if raw.len() != 1 + SECRET_LEN + CHECK_LEN {
            return Err(anyhow!("id wrong length"));
        }
        let (payload, check) = raw.split_at(1 + SECRET_LEN);
        if checksum(payload) != check {
            return Err(anyhow!("id checksum mismatch (mistyped?)"));
        }
        let mut secret = [0u8; SECRET_LEN];
        secret.copy_from_slice(&payload[1..]);
        Ok(UmbraId {
            version: payload[0],
            secret,
        })
    }
}

fn checksum(data: &[u8]) -> Vec<u8> {
    let mut h = Sha256::new();
    h.update(b"umbra-id-checksum-v1");
    h.update(data);
    h.finalize()[..CHECK_LEN].to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_roundtrip() {
        let id = UmbraId::generate();
        let tok = id.to_token();
        assert!(tok.starts_with("UMB1-"));
        let back = UmbraId::parse(&tok).unwrap();
        assert_eq!(back.secret, id.secret);
    }

    #[test]
    fn checksum_catches_typo() {
        let id = UmbraId::generate();
        let mut tok = id.to_token().into_bytes();
        // flip a character in the body
        let last = tok.len() - 1;
        tok[last] = if tok[last] == b'A' { b'B' } else { b'A' };
        let tok = String::from_utf8(tok).unwrap();
        assert!(UmbraId::parse(&tok).is_err());
    }

    #[test]
    fn distinct_ids_differ() {
        assert_ne!(UmbraId::generate().secret, UmbraId::generate().secret);
    }
}
