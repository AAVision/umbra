//! Forward error correction (Reed-Solomon erasure coding) for scattered carriers.
//!
//! When a payload is scattered across many files, losing even one file used to
//! mean the whole payload was unrecoverable (all-or-nothing). This module splits
//! the data into `k` data shards + `m` parity shards (all equal length); **any
//! `k` of the `k + m` shards reconstruct the original.** So up to `m` scattered
//! files can be deleted, truncated, or re-saved and the data still comes back.
//!
//! Each scattered file stores exactly one shard, tagged with its index and the
//! `(k, m, total_len)` scheme, so any surviving `k` files are self-describing.

use anyhow::{anyhow, Result};
use reed_solomon_erasure::galois_8::ReedSolomon;

/// Max total shards for GF(2^8) Reed-Solomon.
pub const MAX_SHARDS: usize = 256;

/// Pick `(k, m)` for `total_len` bytes given the per-shard capacity, the number of
/// available file slots, and a target parity `ratio` (e.g. 0.30 for ~30%).
pub fn params(total_len: usize, shard_cap: usize, slots: usize, ratio: f64) -> Result<(usize, usize)> {
    let cap = shard_cap.max(1);
    let k = total_len.div_ceil(cap).max(1);
    let m = ((k as f64 * ratio).round() as usize).max(1);
    let n = k + m;
    if n > slots {
        return Err(anyhow!(
            "not enough files for redundancy: {} bytes with ~{:.0}% parity needs {} files, but only {} are usable. Add more files, or hide inside one host with the File option.",
            total_len, ratio * 100.0, n, slots
        ));
    }
    if n > MAX_SHARDS {
        return Err(anyhow!(
            "payload too large for redundant scatter (would need {} shards, max {})",
            n, MAX_SHARDS
        ));
    }
    Ok((k, m))
}

/// Encode `data` into `k + m` equal-length shards (first `k` are data, rest parity).
pub fn encode(data: &[u8], k: usize, m: usize) -> Result<Vec<Vec<u8>>> {
    if k == 0 || m == 0 {
        return Err(anyhow!("fec: k and m must be >= 1"));
    }
    if k + m > MAX_SHARDS {
        return Err(anyhow!("fec: too many shards ({})", k + m));
    }
    let shard_size = data.len().div_ceil(k).max(1);
    let mut shards: Vec<Vec<u8>> = Vec::with_capacity(k + m);
    for i in 0..k {
        let start = i * shard_size;
        let end = (start + shard_size).min(data.len());
        let mut s = vec![0u8; shard_size];
        if start < data.len() {
            s[..end - start].copy_from_slice(&data[start..end]);
        }
        shards.push(s);
    }
    for _ in 0..m {
        shards.push(vec![0u8; shard_size]);
    }
    let r = ReedSolomon::new(k, m).map_err(|e| anyhow!("fec init: {e}"))?;
    r.encode(&mut shards).map_err(|e| anyhow!("fec encode: {e}"))?;
    Ok(shards)
}

/// Reconstruct the original data from surviving shards. `present` must have one
/// slot per shard index (`Some` if that shard survived, `None` if lost). Succeeds
/// as long as at least `k` shards are present.
pub fn decode(
    mut present: Vec<Option<Vec<u8>>>,
    k: usize,
    m: usize,
    total_len: usize,
) -> Result<Vec<u8>> {
    if present.len() != k + m {
        return Err(anyhow!("fec: expected {} shard slots, got {}", k + m, present.len()));
    }
    let have = present.iter().filter(|s| s.is_some()).count();
    if have < k {
        return Err(anyhow!(
            "cannot recover: only {} of the {} shards needed survived (lost too many files)",
            have, k
        ));
    }
    let r = ReedSolomon::new(k, m).map_err(|e| anyhow!("fec init: {e}"))?;
    r.reconstruct(&mut present).map_err(|e| anyhow!("fec reconstruct: {e}"))?;
    let mut out = Vec::with_capacity(total_len);
    for shard in present.into_iter().take(k) {
        out.extend_from_slice(&shard.ok_or_else(|| anyhow!("fec: data shard missing after reconstruct"))?);
    }
    out.truncate(total_len);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn params_picks_sane_values() {
        // 10 shards of data, 30% parity -> 3 parity, 13 total.
        let (k, m) = params(10 * 100, 100, 20, 0.30).unwrap();
        assert_eq!(k, 10);
        assert_eq!(m, 3);
    }

    #[test]
    fn errors_when_too_few_files() {
        assert!(params(10 * 100, 100, 11, 0.30).is_err()); // needs 13, have 11
    }

    #[test]
    fn roundtrip_with_no_loss() {
        let data: Vec<u8> = (0..5000).map(|i| (i % 251) as u8).collect();
        let (k, m) = (5, 2);
        let shards = encode(&data, k, m).unwrap();
        assert_eq!(shards.len(), k + m);
        let present: Vec<Option<Vec<u8>>> = shards.into_iter().map(Some).collect();
        assert_eq!(decode(present, k, m, data.len()).unwrap(), data);
    }

    #[test]
    fn recovers_after_losing_up_to_m_shards() {
        let data: Vec<u8> = (0..9999).map(|i| (i * 7 % 256) as u8).collect();
        let (k, m) = (6, 3);
        let shards = encode(&data, k, m).unwrap();
        // Drop m shards (indices 0, 4, 8) — e.g. three deleted files.
        let mut present: Vec<Option<Vec<u8>>> = shards.into_iter().map(Some).collect();
        present[0] = None;
        present[4] = None;
        present[8] = None;
        assert_eq!(decode(present, k, m, data.len()).unwrap(), data);
    }

    #[test]
    fn fails_when_more_than_m_lost() {
        let data = vec![1u8; 4000];
        let (k, m) = (4, 2);
        let shards = encode(&data, k, m).unwrap();
        let mut present: Vec<Option<Vec<u8>>> = shards.into_iter().map(Some).collect();
        // lose m+1 = 3 shards -> unrecoverable
        present[0] = None;
        present[1] = None;
        present[2] = None;
        assert!(decode(present, k, m, data.len()).is_err());
    }
}
