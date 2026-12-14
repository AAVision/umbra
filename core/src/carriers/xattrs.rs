//! Extended-attribute carrier (filesystem metadata steganography).
//!
//! Hides data in **custom extended attributes** attached to files. Extended
//! attributes are key/value metadata stored alongside a file but outside its
//! contents — invisible in Finder / normal file views, and the file's bytes are
//! never touched. The payload is chunked across the files in the folder, one
//! attribute per file.
//!
//! Availability is OS-dependent (`platform::supports_xattr`): native on macOS
//! (APFS/HFS+) and Linux (`user.*` namespace on supporting filesystems). Not
//! available on filesystems that lack xattr support.
//!
//! ⚠️ **Semi-fragile.** Extended attributes survive local copies on the same
//! filesystem but are commonly **stripped by email, most zip tools, and
//! uploads**. Use `eof-append` when the data must travel with the file.
//!
//! Safety: `embed` snapshots each touched file's existing attribute first,
//! writes, verifies the round-trip, and on any failure restores every file's
//! original attribute (or removes one it added) — never a partial write.

use crate::fec;
use crate::method::{FsCarrier, ShardHealth};
use crate::platform::{self, Os};
use anyhow::{anyhow, Result};
use std::path::PathBuf;

const HDR: usize = 8; // v1: index(u32) + total(u32)
const MAGIC_V2: &[u8; 4] = b"URS2"; // v2: Reed-Solomon shard
const V2_HDR: usize = 4 + 2 + 2 + 2 + 8; // magic + k + m + idx + total_len
/// Target parity: survive losing ~30% of the scattered files.
const PARITY_RATIO: f64 = 0.30;

// Thin wrappers over the `xattr` crate so this file compiles on every platform.
// On non-Unix targets (Windows) the crate isn't available and these are no-ops;
// the carrier is also gated at runtime by `platform::supports_xattr()`.
#[cfg(unix)]
fn xa_get(p: &std::path::Path, name: &str) -> Option<Vec<u8>> {
    xattr::get(p, name).ok().flatten()
}
#[cfg(unix)]
fn xa_set(p: &std::path::Path, name: &str, value: &[u8]) -> std::io::Result<()> {
    xattr::set(p, name, value)
}
#[cfg(unix)]
fn xa_remove(p: &std::path::Path, name: &str) -> std::io::Result<()> {
    xattr::remove(p, name)
}

#[cfg(not(unix))]
fn xa_get(_p: &std::path::Path, _name: &str) -> Option<Vec<u8>> {
    None
}
#[cfg(not(unix))]
fn xa_set(_p: &std::path::Path, _name: &str, _value: &[u8]) -> std::io::Result<()> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "extended attributes are not supported on this OS",
    ))
}
#[cfg(not(unix))]
fn xa_remove(_p: &std::path::Path, _name: &str) -> std::io::Result<()> {
    Ok(())
}

/// Payload bytes stored per file (one attribute each), chosen per-OS:
/// ext4 packs an inode's whole xattr set into one ~4 KB block, so Linux stays
/// small; macOS/APFS allows much larger attributes, so we use a bigger chunk
/// there (far fewer files needed for large payloads). Extraction reads whatever
/// size each attribute holds, so this is backward-compatible.
fn chunk_size() -> usize {
    match platform::current() {
        Os::MacOs => 16 * 1024,
        _ => 2048,
    }
}

fn attr_name() -> &'static str {
    // Linux requires the `user.` namespace for unprivileged attributes; macOS
    // and others accept a plain name.
    match platform::current() {
        Os::Linux => "user.umbra",
        _ => "umbra",
    }
}

pub struct XattrCarrier;

impl XattrCarrier {
    pub fn new() -> Self {
        XattrCarrier
    }

    fn sorted(files: &[PathBuf]) -> Vec<PathBuf> {
        let mut v = files.to_vec();
        v.sort();
        v
    }
}

impl Default for XattrCarrier {
    fn default() -> Self {
        Self::new()
    }
}

impl FsCarrier for XattrCarrier {
    fn id(&self) -> &'static str {
        "fs-xattr"
    }

    fn capacity(&self, files: &[PathBuf]) -> usize {
        // Reserve ~PARITY_RATIO of the files for parity shards.
        let data_files = (files.len() as f64 / (1.0 + PARITY_RATIO)).floor() as usize;
        data_files * chunk_size()
    }

    fn embed(&self, files: &[PathBuf], data: &[u8]) -> Result<Vec<PathBuf>> {
        if !platform::supports_xattr() {
            return Err(anyhow!("extended attributes are not supported on this OS"));
        }
        let files = Self::sorted(files);
        let name = attr_name();

        // Reed-Solomon shards, one per file: any k of the k+m files reconstruct.
        let (k, m) = fec::params(data.len(), chunk_size(), files.len(), PARITY_RATIO)?;
        let shards = fec::encode(data, k, m)?;
        let n = shards.len(); // k + m

        let restore = |originals: &[(PathBuf, Option<Vec<u8>>)]| {
            for (f, orig) in originals {
                match orig {
                    Some(v) => { let _ = xa_set(f, name, v); }
                    None => { let _ = xa_remove(f, name); }
                }
            }
        };

        // Walk files in order, writing one shard each; skip any file we can't
        // write an attribute to (permission denied, protected, read-only, ...).
        let mut originals: Vec<(PathBuf, Option<Vec<u8>>)> = Vec::new();
        let mut used: Vec<PathBuf> = Vec::new();
        for f in &files {
            let idx = used.len();
            if idx >= n {
                break;
            }
            // v2 attribute value: MAGIC | k(2) | m(2) | idx(2) | total_len(8) | shard
            let mut value = Vec::with_capacity(V2_HDR + shards[idx].len());
            value.extend_from_slice(MAGIC_V2);
            value.extend_from_slice(&(k as u16).to_be_bytes());
            value.extend_from_slice(&(m as u16).to_be_bytes());
            value.extend_from_slice(&(idx as u16).to_be_bytes());
            value.extend_from_slice(&(data.len() as u64).to_be_bytes());
            value.extend_from_slice(&shards[idx]);
            let orig = xa_get(f, name);
            match xa_set(f, name, &value) {
                Ok(()) => {
                    originals.push((f.clone(), orig));
                    used.push(f.clone());
                }
                Err(_) => continue, // unwritable file — skip it
            }
        }

        if used.len() < n {
            restore(&originals);
            return Err(anyhow!(
                "not enough writable files in the folder: hiding {} bytes with ~{:.0}% redundancy needs {} files, but only {} accept data (others are read-only or protected). Pick a folder with more files, or use the File option to hide inside one PDF/PNG/ZIP.",
                data.len(), PARITY_RATIO * 100.0, n, used.len()
            ));
        }

        match self.extract(&used) {
            Ok(rec) if rec == data => Ok(used),
            _ => {
                restore(&originals);
                Err(anyhow!("xattr carrier verify failed — restored"))
            }
        }
    }

    fn extract(&self, files: &[PathBuf]) -> Result<Vec<u8>> {
        let files = Self::sorted(files);
        let name = attr_name();

        let mut k = 0usize;
        let mut m = 0usize;
        let mut total_len = 0usize;
        let mut shards: std::collections::BTreeMap<usize, Vec<u8>> = Default::default();
        let mut saw_v2 = false;

        for f in &files {
            let Some(value) = xa_get(f, name) else {
                continue; // deleted / stripped attribute — exactly what FEC covers
            };
            if value.len() >= V2_HDR && &value[..4] == MAGIC_V2 {
                let kk = u16::from_be_bytes([value[4], value[5]]) as usize;
                let mm = u16::from_be_bytes([value[6], value[7]]) as usize;
                let idx = u16::from_be_bytes([value[8], value[9]]) as usize;
                let tl = u64::from_be_bytes(value[10..18].try_into().unwrap()) as usize;
                if kk == 0 || mm == 0 || idx >= kk + mm {
                    continue;
                }
                saw_v2 = true;
                k = kk;
                m = mm;
                total_len = tl;
                shards.entry(idx).or_insert_with(|| value[V2_HDR..].to_vec());
            }
        }

        if saw_v2 {
            let mut present: Vec<Option<Vec<u8>>> = vec![None; k + m];
            for (idx, s) in shards {
                if idx < present.len() {
                    present[idx] = Some(s);
                }
            }
            return fec::decode(present, k, m, total_len);
        }

        self.extract_v1(&files, name)
    }

    fn shard_health(&self, files: &[PathBuf]) -> Option<ShardHealth> {
        let name = attr_name();
        let mut k = 0usize;
        let mut m = 0usize;
        let mut present = 0usize;
        for f in Self::sorted(files) {
            let Some(value) = xa_get(&f, name) else { continue };
            if value.len() >= V2_HDR && &value[..4] == MAGIC_V2 {
                let kk = u16::from_be_bytes([value[4], value[5]]) as usize;
                let mm = u16::from_be_bytes([value[6], value[7]]) as usize;
                let idx = u16::from_be_bytes([value[8], value[9]]) as usize;
                if kk == 0 || mm == 0 || idx >= kk + mm {
                    continue;
                }
                k = kk;
                m = mm;
                present += 1;
            }
        }
        if k == 0 {
            return None;
        }
        Some(ShardHealth { present, needed: k, total: k + m })
    }
}

impl XattrCarrier {
    /// Legacy reader: v1 stored `index(4) + total(4) + piece` and required all.
    fn extract_v1(&self, files: &[PathBuf], name: &str) -> Result<Vec<u8>> {
        let mut total: Option<usize> = None;
        let mut pieces: std::collections::BTreeMap<usize, Vec<u8>> = Default::default();

        for f in files {
            let Some(value) = xa_get(f, name) else { continue };
            if value.len() < HDR {
                continue;
            }
            let index = u32::from_be_bytes([value[0], value[1], value[2], value[3]]) as usize;
            let tot = u32::from_be_bytes([value[4], value[5], value[6], value[7]]) as usize;
            total.get_or_insert(tot);
            pieces.insert(index, value[HDR..].to_vec());
            if pieces.len() == tot {
                break;
            }
        }

        let total = total.ok_or_else(|| anyhow!("no umbra xattr found on these files"))?;
        if pieces.len() != total {
            return Err(anyhow!("incomplete payload: found {} of {} chunks", pieces.len(), total));
        }
        let mut out = Vec::new();
        for i in 0..total {
            out.extend_from_slice(pieces.get(&i).ok_or_else(|| anyhow!("missing chunk {i}"))?);
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::io::Write;

    struct TempDir {
        path: PathBuf,
    }
    impl TempDir {
        fn new() -> Self {
            let mut p = std::env::temp_dir();
            p.push(format!(
                "umbra_xa_{}_{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            fs::create_dir_all(&p).unwrap();
            TempDir { path: p }
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    fn make_files(dir: &TempDir, n: usize) -> Vec<PathBuf> {
        (0..n)
            .map(|i| {
                let p = dir.path.join(format!("f_{i:03}.dat"));
                let mut fh = fs::File::create(&p).unwrap();
                writeln!(fh, "file {i} contents").unwrap();
                p
            })
            .collect()
    }

    #[test]
    fn roundtrip_without_touching_contents() {
        if !platform::supports_xattr() {
            return;
        }
        let dir = TempDir::new();
        let files = make_files(&dir, 8);
        let before: Vec<Vec<u8>> = files.iter().map(|f| fs::read(f).unwrap()).collect();

        let carrier = XattrCarrier::new();
        let secret = b"hidden in extended attributes";
        carrier.embed(&files, secret).unwrap();

        let after: Vec<Vec<u8>> = files.iter().map(|f| fs::read(f).unwrap()).collect();
        assert_eq!(before, after); // file contents untouched
        assert_eq!(carrier.extract(&files).unwrap(), secret);
    }

    #[test]
    fn multi_chunk_roundtrip() {
        if !platform::supports_xattr() {
            return;
        }
        let dir = TempDir::new();
        let files = make_files(&dir, 12); // enough for data + parity shards
        let carrier = XattrCarrier::new();
        let secret: Vec<u8> = (0..10_000).map(|i| (i % 251) as u8).collect();
        carrier.embed(&files, &secret).unwrap();
        assert_eq!(carrier.extract(&files).unwrap(), secret);
    }

    #[test]
    fn recovers_after_a_file_is_deleted() {
        if !platform::supports_xattr() {
            return;
        }
        let dir = TempDir::new();
        let files = make_files(&dir, 12);
        let carrier = XattrCarrier::new();
        let secret: Vec<u8> = (0..9_000).map(|i| (i % 251) as u8).collect();
        let used = carrier.embed(&files, &secret).unwrap();
        assert!(used.len() >= 2);
        // Delete one scattered file — FEC should still reconstruct from survivors.
        std::fs::remove_file(&used[0]).unwrap();
        let survivors: Vec<PathBuf> = used.iter().skip(1).cloned().collect();
        assert_eq!(carrier.extract(&survivors).unwrap(), secret);
    }

    #[test]
    fn capacity_error_restores_attrs() {
        if !platform::supports_xattr() {
            return;
        }
        let dir = TempDir::new();
        let files = make_files(&dir, 1); // capacity = 4096
        let carrier = XattrCarrier::new();
        let big = vec![7u8; 5000];
        assert!(carrier.embed(&files, &big).is_err());
        // no attr left behind
        assert!(xa_get(&files[0], attr_name()).is_none());
    }

    #[test]
    fn plain_files_have_no_payload() {
        if !platform::supports_xattr() {
            return;
        }
        let dir = TempDir::new();
        let files = make_files(&dir, 3);
        assert!(XattrCarrier::new().extract(&files).is_err());
    }
}
