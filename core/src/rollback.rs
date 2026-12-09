//! The "don't break anything" core.
//!
//! `embed_verified` is the only sanctioned way to produce a stego object. It
//! returns the stego bytes **only if**:
//!   1. the payload fits the carrier's capacity,
//!   2. the hidden data round-trips exactly (`extract(embed(x)) == x`), and
//!   3. the stego object passes the carrier's own validity check
//!      (text still renders identically, file still decodes, repo still builds...).
//!
//! If any check fails, it returns an error and produces nothing — the caller
//! keeps the original cover untouched. For on-disk carriers this pairs with an
//! atomic temp-write + rename at the call site, so a host file is never left in
//! a half-written or corrupted state (added with the filesystem carrier).

use crate::method::StegMethod;
use anyhow::{anyhow, Result};

pub fn embed_verified(method: &dyn StegMethod, cover: &[u8], data: &[u8]) -> Result<Vec<u8>> {
    let cap = method.capacity(cover);
    if data.len() > cap {
        return Err(anyhow!(
            "payload ({} bytes) exceeds {} carrier capacity ({} bytes)",
            data.len(),
            method.id(),
            cap
        ));
    }

    let stego = method.embed(cover, data)?;

    let recovered = method.extract(&stego)?;
    if recovered != data {
        return Err(anyhow!(
            "verify failed for {}: round-trip mismatch — refusing to write",
            method.id()
        ));
    }

    method
        .validate(&stego)
        .map_err(|e| anyhow!("validity check failed for {}: {e} — refusing to write", method.id()))?;

    Ok(stego)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A trivial carrier used only to exercise the verify-or-rollback logic:
    /// it appends `data` after a `0x00` sentinel.
    struct AppendCarrier;
    impl StegMethod for AppendCarrier {
        fn id(&self) -> &'static str {
            "test-append"
        }
        fn embed(&self, cover: &[u8], data: &[u8]) -> Result<Vec<u8>> {
            let mut out = cover.to_vec();
            out.push(0x00);
            out.extend_from_slice(data);
            Ok(out)
        }
        fn extract(&self, stego: &[u8]) -> Result<Vec<u8>> {
            let pos = stego
                .iter()
                .rposition(|&b| b == 0x00)
                .ok_or_else(|| anyhow!("no sentinel"))?;
            Ok(stego[pos + 1..].to_vec())
        }
        fn capacity(&self, _cover: &[u8]) -> usize {
            1024
        }
    }

    /// A carrier whose extract is deliberately broken, to prove rollback triggers.
    struct BrokenCarrier;
    impl StegMethod for BrokenCarrier {
        fn id(&self) -> &'static str {
            "test-broken"
        }
        fn embed(&self, cover: &[u8], _data: &[u8]) -> Result<Vec<u8>> {
            Ok(cover.to_vec())
        }
        fn extract(&self, _stego: &[u8]) -> Result<Vec<u8>> {
            Ok(vec![0xFF]) // never matches the input
        }
        fn capacity(&self, _cover: &[u8]) -> usize {
            1024
        }
    }

    #[test]
    fn verified_embed_succeeds_on_good_carrier() {
        let out = embed_verified(&AppendCarrier, b"cover text", b"secret").unwrap();
        assert_eq!(AppendCarrier.extract(&out).unwrap(), b"secret");
    }

    #[test]
    fn rollback_triggers_on_bad_roundtrip() {
        let err = embed_verified(&BrokenCarrier, b"cover", b"secret").unwrap_err();
        assert!(err.to_string().contains("round-trip mismatch"));
    }

    #[test]
    fn rejects_oversized_payload() {
        let big = vec![0u8; 2048];
        assert!(embed_verified(&AppendCarrier, b"cover", &big).is_err());
    }
}
