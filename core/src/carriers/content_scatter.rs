//! Content-scatter carrier (filesystem, content-based).
//!
//! Splits the payload into chunks and **appends one chunk into the content** of
//! several files in the folder — only **image** formats whose decoder locates the
//! image's end from the *front* and ignores any trailing bytes (PNG, JPEG, GIF,
//! BMP, WebP). Because we only append (the original bytes stay an untouched
//! prefix) and these decoders stop at the image's own internal end marker, the
//! files **always still open correctly** — nothing is broken.
//!
//! PDF and ZIP are deliberately excluded: their readers scan from the END of the
//! file (for `startxref` / the end-of-central-directory record), so trailing bytes
//! can break them. Hide inside a PDF/ZIP with the dedicated File-option carriers,
//! which modify them correctly instead of blindly appending.
//!
//! The data lives in the files' own bytes, so unlike the xattr carrier it has
//! large capacity and **survives copying and emailing** those files.
//!
//! Files that aren't an appendable type, or that can't be written, are skipped;
//! the carrier reports exactly which files it used. On any failure every touched
//! file is truncated back to its original length (verify-or-rollback).
//!
//! Per-file trailer (read from the end): `chunk || chunk_len(u32) || index(u32)
//! || total(u32) || MARKER(8)`.

use crate::fec;
use crate::method::{FsCarrier, ShardHealth};
use anyhow::{anyhow, Result};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

const MARKER: &[u8; 8] = b"UMBRASC1"; // v1: plain sequential chunks (read-only, legacy)
const MARKER_V2: &[u8; 8] = b"UMBRASC2"; // v2: Reed-Solomon shard per file (redundant)
const META: usize = 4 + 4 + 4 + 8; // v1: chunk_len + index + total + marker
const META_V2: usize = 4 + 2 + 2 + 2 + 8 + 8; // shard_len + k + m + idx + total_len + marker
const CHUNK: usize = 256 * 1024;
/// Target parity: survive losing ~30% of the scattered files.
const PARITY_RATIO: f64 = 0.30;

/// Only image formats whose decoder anchors the end from the front and ignores
/// trailing bytes — so appending can never corrupt them. (PDF/ZIP are read from
/// the end, so they are intentionally NOT here.)
fn appendable(path: &Path) -> bool {
    let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("").to_lowercase();
    matches!(ext.as_str(), "png" | "jpg" | "jpeg" | "gif" | "bmp" | "webp")
}

fn write_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let tmp = path.with_extension("umbra-sc-tmp");
    fs::write(&tmp, bytes)?;
    fs::rename(&tmp, path)
}

pub struct ContentScatterCarrier;
impl ContentScatterCarrier {
    pub fn new() -> Self { ContentScatterCarrier }
}
impl Default for ContentScatterCarrier {
    fn default() -> Self { Self::new() }
}

impl FsCarrier for ContentScatterCarrier {
    fn id(&self) -> &'static str {
        "content-scatter"
    }

    fn capacity(&self, files: &[PathBuf]) -> usize {
        // Reserve ~PARITY_RATIO of the files for parity shards.
        let n = files.iter().filter(|p| appendable(p)).count();
        let data_files = (n as f64 / (1.0 + PARITY_RATIO)).floor() as usize;
        data_files * CHUNK
    }

    fn embed(&self, files: &[PathBuf], data: &[u8]) -> Result<Vec<PathBuf>> {
        let mut cands: Vec<PathBuf> = files.iter().filter(|p| appendable(p)).cloned().collect();
        cands.sort();

        // Reed-Solomon: k data + m parity shards, one shard per file. Any k of the
        // k+m files reconstruct the payload, so up to m files can be lost.
        let (k, m) = fec::params(data.len(), CHUNK, cands.len(), PARITY_RATIO)?;
        let shards = fec::encode(data, k, m)?;
        let n = shards.len(); // == k + m
        let shard_len = shards.first().map(|s| s.len()).unwrap_or(0) as u32;

        let restore = |orig: &[(PathBuf, u64)]| {
            for (f, len) in orig {
                if let Ok(file) = fs::OpenOptions::new().write(true).open(f) {
                    let _ = file.set_len(*len);
                }
            }
        };

        let mut originals: Vec<(PathBuf, u64)> = Vec::new();
        let mut used: Vec<PathBuf> = Vec::new();
        for f in &cands {
            let idx = used.len();
            if idx >= n {
                break;
            }
            let orig = match fs::read(f) {
                Ok(b) => b,
                Err(_) => continue,
            };
            let orig_len = orig.len() as u64;
            let mut out = orig;
            out.extend_from_slice(&shards[idx]);
            out.extend_from_slice(&shard_len.to_be_bytes());
            out.extend_from_slice(&(k as u16).to_be_bytes());
            out.extend_from_slice(&(m as u16).to_be_bytes());
            out.extend_from_slice(&(idx as u16).to_be_bytes());
            out.extend_from_slice(&(data.len() as u64).to_be_bytes());
            out.extend_from_slice(MARKER_V2);
            match write_atomic(f, &out) {
                Ok(()) => {
                    originals.push((f.clone(), orig_len));
                    used.push(f.clone());
                }
                Err(_) => continue, // unwritable — skip
            }
        }

        if used.len() < n {
            restore(&originals);
            return Err(anyhow!(
                "not enough usable image files in the folder: hiding {} bytes with ~{:.0}% redundancy needs {} images (PNG/JPEG/GIF/BMP/WebP), but only {} are usable. Add more images, or use the File option to hide inside one PDF/PNG/ZIP.",
                data.len(), PARITY_RATIO * 100.0, n, used.len()
            ));
        }

        match self.extract(&used) {
            Ok(r) if r == data => Ok(used),
            _ => {
                restore(&originals);
                Err(anyhow!("content-scatter verify failed — restored"))
            }
        }
    }

    fn extract(&self, files: &[PathBuf]) -> Result<Vec<u8>> {
        // v2 (Reed-Solomon) shards — survive missing files.
        let mut k = 0usize;
        let mut m = 0usize;
        let mut total_len = 0usize;
        let mut shards: BTreeMap<usize, Vec<u8>> = BTreeMap::new();
        let mut saw_v2 = false;

        for f in files {
            let b = match fs::read(f) {
                Ok(b) => b,
                Err(_) => continue, // deleted / unreadable — that's exactly what FEC covers
            };
            let end = b.len();
            if end < META_V2 || &b[end - 8..] != MARKER_V2 {
                continue;
            }
            let tl = u64::from_be_bytes(b[end - 16..end - 8].try_into().unwrap()) as usize;
            let idx = u16::from_be_bytes([b[end - 18], b[end - 17]]) as usize;
            let mm = u16::from_be_bytes([b[end - 20], b[end - 19]]) as usize;
            let kk = u16::from_be_bytes([b[end - 22], b[end - 21]]) as usize;
            let slen = u32::from_be_bytes([b[end - 26], b[end - 25], b[end - 24], b[end - 23]]) as usize;
            let shard_end = end - META_V2;
            let shard_start = match shard_end.checked_sub(slen) {
                Some(s) => s,
                None => continue,
            };
            if kk == 0 || mm == 0 || idx >= kk + mm {
                continue;
            }
            saw_v2 = true;
            k = kk;
            m = mm;
            total_len = tl;
            shards.entry(idx).or_insert_with(|| b[shard_start..shard_end].to_vec());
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

        // Fall back to the legacy v1 format (plain sequential chunks, all required).
        self.extract_v1(files)
    }

    fn shard_health(&self, files: &[PathBuf]) -> Option<ShardHealth> {
        let mut k = 0usize;
        let mut m = 0usize;
        let mut present = 0usize;
        for f in files {
            let Ok(b) = fs::read(f) else { continue };
            let end = b.len();
            if end < META_V2 || &b[end - 8..] != MARKER_V2 {
                continue;
            }
            let idx = u16::from_be_bytes([b[end - 18], b[end - 17]]) as usize;
            let mm = u16::from_be_bytes([b[end - 20], b[end - 19]]) as usize;
            let kk = u16::from_be_bytes([b[end - 22], b[end - 21]]) as usize;
            if kk == 0 || mm == 0 || idx >= kk + mm {
                continue;
            }
            k = kk;
            m = mm;
            present += 1;
        }
        if k == 0 {
            return None; // not a v2 (redundant) payload
        }
        Some(ShardHealth { present, needed: k, total: k + m })
    }
}

impl ContentScatterCarrier {
    /// Legacy reader: v1 stored plain sequential chunks and required every one.
    fn extract_v1(&self, files: &[PathBuf]) -> Result<Vec<u8>> {
        let mut total: Option<usize> = None;
        let mut pieces: BTreeMap<usize, Vec<u8>> = BTreeMap::new();

        for f in files {
            let b = match fs::read(f) {
                Ok(b) => b,
                Err(_) => continue,
            };
            let end = b.len();
            if end < META || &b[end - 8..] != MARKER {
                continue;
            }
            let tot = u32::from_be_bytes([b[end - 12], b[end - 11], b[end - 10], b[end - 9]]) as usize;
            let idx = u32::from_be_bytes([b[end - 16], b[end - 15], b[end - 14], b[end - 13]]) as usize;
            let clen = u32::from_be_bytes([b[end - 20], b[end - 19], b[end - 18], b[end - 17]]) as usize;
            let chunk_end = end - 20;
            let chunk_start = match chunk_end.checked_sub(clen) {
                Some(s) => s,
                None => continue,
            };
            total.get_or_insert(tot);
            pieces.insert(idx, b[chunk_start..chunk_end].to_vec());
            if pieces.len() == tot {
                break;
            }
        }

        let total = total.ok_or_else(|| anyhow!("no content-scatter payload found on these files"))?;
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
    use std::io::Write;

    struct TempDir { path: PathBuf }
    impl TempDir {
        fn new() -> Self {
            let mut p = std::env::temp_dir();
            p.push(format!("umbra_sc_{}_{}", std::process::id(),
                std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
            fs::create_dir_all(&p).unwrap();
            TempDir { path: p }
        }
    }
    impl Drop for TempDir { fn drop(&mut self) { let _ = fs::remove_dir_all(&self.path); } }

    fn make_pngs(dir: &TempDir, n: usize) -> Vec<PathBuf> {
        (0..n).map(|i| {
            let p = dir.path.join(format!("img_{i}.png"));
            let mut f = fs::File::create(&p).unwrap();
            // a plausible "image" body (content not validated by this carrier)
            f.write_all(format!("PNG fake image body {i} ................").as_bytes()).unwrap();
            p
        }).collect()
    }

    #[test]
    fn roundtrip_across_files_keeps_prefix() {
        let dir = TempDir::new();
        let files = make_pngs(&dir, 6);
        let before: Vec<Vec<u8>> = files.iter().map(|f| fs::read(f).unwrap()).collect();
        let carrier = ContentScatterCarrier::new();
        let secret: Vec<u8> = (0..600_000).map(|i| (i % 251) as u8).collect(); // > CHUNK -> several files
        let used = carrier.embed(&files, &secret).unwrap();
        assert!(used.len() >= 3);
        assert_eq!(carrier.extract(&used).unwrap(), secret);
        // each used file still begins with its original bytes (still opens)
        for (f, orig) in files.iter().zip(&before) {
            let now = fs::read(f).unwrap();
            assert_eq!(&now[..orig.len()], &orig[..]);
        }
    }

    #[test]
    fn skips_non_appendable_files() {
        let dir = TempDir::new();
        // two appendable (FEC needs >= 2) + one not
        let png1 = dir.path.join("a.png");
        fs::write(&png1, b"\x89PNG body ...............................").unwrap();
        let png2 = dir.path.join("b.png");
        fs::write(&png2, b"\x89PNG second body .......................").unwrap();
        let txt = dir.path.join("c.txt");
        fs::write(&txt, b"a plain text file").unwrap();
        let files = vec![png1.clone(), png2.clone(), txt.clone()];
        let used = ContentScatterCarrier::new().embed(&files, b"small secret").unwrap();
        assert!(used.iter().all(|p| p.extension().unwrap() == "png")); // only pngs
        assert_eq!(fs::read(&txt).unwrap(), b"a plain text file"); // txt untouched
    }

    #[test]
    fn not_enough_files_errors_and_restores() {
        let dir = TempDir::new();
        let files = make_pngs(&dir, 1); // 1 file can't carry data + parity
        let before = fs::read(&files[0]).unwrap();
        assert!(ContentScatterCarrier::new().embed(&files, b"needs redundancy").is_err());
        assert_eq!(fs::read(&files[0]).unwrap(), before); // untouched
    }

    #[test]
    fn recovers_after_a_file_is_deleted() {
        let dir = TempDir::new();
        let files = make_pngs(&dir, 8);
        let carrier = ContentScatterCarrier::new();
        let secret: Vec<u8> = (0..500_000).map(|i| (i % 251) as u8).collect();
        let used = carrier.embed(&files, &secret).unwrap();
        assert!(used.len() >= 2);
        // Simulate the user deleting one of the scattered files.
        fs::remove_file(&used[0]).unwrap();
        // The payload still comes back from the survivors.
        assert_eq!(carrier.extract(&used).unwrap(), secret);
    }
}
