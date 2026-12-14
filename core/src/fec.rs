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

/// Max total shards supported by the backend.
pub const MAX_SHARDS: usize = 32_768;
/// Shards must be a multiple of this many bytes (reed-solomon-simd requirement).
const ALIGN: usize = 64;

fn round_up(n: usize, to: usize) -> usize {
    n.div_ceil(to) * to
}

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
/// Every shard is the same length (a multiple of 64 bytes).
pub fn encode(data: &[u8], k: usize, m: usize) -> Result<Vec<Vec<u8>>> {
    if k == 0 || m == 0 {
        return Err(anyhow!("fec: k and m must be >= 1"));
    }
    if k + m > MAX_SHARDS {
        return Err(anyhow!("fec: too many shards ({})", k + m));
    }
    let shard_size = round_up(data.len().div_ceil(k).max(1), ALIGN);

    // Build the k data (original) shards, zero-padded to equal length.
    let mut originals: Vec<Vec<u8>> = Vec::with_capacity(k);
    for i in 0..k {
        let start = i * shard_size;
        let end = (start + shard_size).min(data.len());
        let mut s = vec![0u8; shard_size];
        if start < data.len() {
            s[..end - start].copy_from_slice(&data[start..end]);
        }
        originals.push(s);
    }

    let recovery = reed_solomon_simd::encode(k, m, &originals)
        .map_err(|e| anyhow!("fec encode: {e}"))?;

    let mut shards = originals;
    shards.extend(recovery);
    Ok(shards)
}

/// Reconstruct the original data from surviving shards. `present` must have one
/// slot per shard index (`Some` if that shard survived, `None` if lost). Succeeds
/// as long as at least `k` shards are present.
pub fn decode(
    present: Vec<Option<Vec<u8>>>,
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

    // Split surviving shards into originals (index < k) and recovery (index >= k).
    let orig_present: Vec<(usize, &Vec<u8>)> = present[..k]
        .iter()
        .enumerate()
        .filter_map(|(i, s)| s.as_ref().map(|v| (i, v)))
        .collect();
    let rec_present: Vec<(usize, &Vec<u8>)> = present[k..]
        .iter()
        .enumerate()
        .filter_map(|(i, s)| s.as_ref().map(|v| (i, v)))
        .collect();

    // If every original shard survived, no decoding is needed.
    let restored = if orig_present.len() == k {
        std::collections::BTreeMap::new()
    } else {
        reed_solomon_simd::decode(k, m, orig_present.iter().copied(), rec_present.iter().copied())
            .map_err(|e| anyhow!("fec reconstruct: {e}"))?
    };

    let mut out = Vec::with_capacity(total_len);
    for i in 0..k {
        match &present[i] {
            Some(v) => out.extend_from_slice(v),
            None => out.extend_from_slice(
                restored.get(&i).ok_or_else(|| anyhow!("fec: data shard {i} missing after reconstruct"))?,
            ),
        }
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
