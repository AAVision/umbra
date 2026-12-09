//! XOR additive secret sharing (n-of-n).
//!
//! Splits a secret into `n` shares such that **all** `n` are required to
//! reconstruct it, and any `n-1` reveal *zero* information. This is
//! information-theoretically secure — unbreakable by any amount of computation,
//! classical or quantum — because a missing share means the secret's bits
//! literally are not present in what an attacker holds.
//!
//! (This replaces Shamir's scheme, whose threshold-below-n capability we don't
//! need for the 3-of-3 "all holders required" model. A non-Shamir threshold
//! scheme — e.g. Blakley — can be added later if k-of-N with k<n is ever wanted.)

use anyhow::{anyhow, Result};
use rand::RngCore;

/// Split `secret` into `n` XOR shares (n >= 2). All shares are needed to recover.
pub fn split(secret: &[u8], n: usize) -> Result<Vec<Vec<u8>>> {
    if n < 2 {
        return Err(anyhow!("need at least 2 shares"));
    }
    let len = secret.len();
    let mut shares: Vec<Vec<u8>> = Vec::with_capacity(n);

    // First n-1 shares are uniformly random.
    let mut rng = rand::thread_rng();
    for _ in 0..(n - 1) {
        let mut s = vec![0u8; len];
        rng.fill_bytes(&mut s);
        shares.push(s);
    }

    // Final share = secret XOR (all random shares), making the XOR of all shares
    // equal to the secret.
    let mut last = secret.to_vec();
    for s in &shares {
        for (b, r) in last.iter_mut().zip(s.iter()) {
            *b ^= r;
        }
    }
    shares.push(last);
    Ok(shares)
}

/// Reconstruct the secret by XOR-ing all shares. All shares must be present and
/// of equal length.
pub fn combine(shares: &[Vec<u8>]) -> Result<Vec<u8>> {
    let first = shares.first().ok_or_else(|| anyhow!("no shares"))?;
    let len = first.len();
    if shares.iter().any(|s| s.len() != len) {
        return Err(anyhow!("shares differ in length (missing or corrupted share?)"));
    }
    let mut out = vec![0u8; len];
    for s in shares {
        for (o, b) in out.iter_mut().zip(s.iter()) {
            *o ^= b;
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_combine_roundtrip() {
        let secret = b"a 32-byte master key would go here!!";
        let shares = split(secret, 3).unwrap();
        assert_eq!(shares.len(), 3);
        assert_eq!(combine(&shares).unwrap(), secret);
    }

    #[test]
    fn any_missing_share_reveals_nothing() {
        let secret = vec![0xABu8; 32];
        let shares = split(&secret, 3).unwrap();
        // Combining only 2 of 3 must NOT yield the secret.
        let partial = combine(&shares[..2].to_vec()).unwrap();
        assert_ne!(partial, secret);
    }

    #[test]
    fn order_independent() {
        let secret = b"order should not matter";
        let mut shares = split(secret, 3).unwrap();
        shares.reverse();
        assert_eq!(combine(&shares).unwrap(), secret);
    }
}
