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

use crate::method::FsCarrier;
use crate::platform::{self, Os};
use anyhow::{anyhow, Result};
use std::path::PathBuf;

/// Payload bytes stored per file (one attribute each). Kept at 2048 so the
/// attribute value stays within the tightest common limit (ext4 packs an inode's
/// whole xattr set into one ~4 KB block); macOS APFS allows far more.
const CHUNK: usize = 2048;
const HDR: usize = 8; // index(u32) + total(u32)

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
        files.len() * CHUNK
    }

    fn embed(&self, files: &[PathBuf], data: &[u8]) -> Result<()> {
        if !platform::supports_xattr() {
            return Err(anyhow!("extended attributes are not supported on this OS"));
        }
        let files = Self::sorted(files);
        let name = attr_name();

        // Split into chunks; empty payload still produces one (empty) chunk so
        // extraction can distinguish "length 0" from "nothing hidden".
        let pieces: Vec<&[u8]> = if data.is_empty() {
            vec![&data[0..0]]
        } else {
            data.chunks(CHUNK).collect()
        };
        let total = pieces.len();
        if total > files.len() {
            return Err(anyhow!(
                "xattr carrier: need {} files for {} bytes, only {} available",
                total,
                data.len(),
                files.len()
            ));
        }

        // Snapshot originals (Some(value) if the attr already existed, else None).
        let mut originals: Vec<(PathBuf, Option<Vec<u8>>)> = Vec::with_capacity(total);
        for f in files.iter().take(total) {
            let existing = xattr::get(f, name).ok().flatten();
            originals.push((f.clone(), existing));
        }

        let restore = |originals: &[(PathBuf, Option<Vec<u8>>)]| {
            for (f, orig) in originals {
                match orig {
                    Some(v) => {
                        let _ = xattr::set(f, name, v);
                    }
                    None => {
                        let _ = xattr::remove(f, name);
                    }
                }
            }
        };

        for (i, (f, _)) in originals.iter().enumerate() {
            let mut value = Vec::with_capacity(HDR + pieces[i].len());
            value.extend_from_slice(&(i as u32).to_be_bytes());
            value.extend_from_slice(&(total as u32).to_be_bytes());
            value.extend_from_slice(pieces[i]);
            if let Err(e) = xattr::set(f, name, &value) {
                restore(&originals);
                return Err(anyhow!("set xattr on {}: {e}", f.display()));
            }
        }

        match self.extract(&files) {
            Ok(rec) if rec == data => Ok(()),
            Ok(_) => {
                restore(&originals);
                Err(anyhow!("xattr carrier verify failed: round-trip mismatch — restored"))
            }
            Err(e) => {
                restore(&originals);
                Err(anyhow!("xattr carrier verify failed: {e} — restored"))
            }
        }
    }

    fn extract(&self, files: &[PathBuf]) -> Result<Vec<u8>> {
        let files = Self::sorted(files);
        let name = attr_name();

        let mut total: Option<usize> = None;
        let mut pieces: std::collections::BTreeMap<usize, Vec<u8>> = Default::default();

        for f in &files {
            let Some(value) = xattr::get(f, name).ok().flatten() else {
                continue;
            };
            if value.len() < HDR {
                return Err(anyhow!("corrupt umbra xattr on {}", f.display()));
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
            return Err(anyhow!(
                "incomplete payload: found {} of {} chunks",
                pieces.len(),
                total
            ));
        }
        let mut out = Vec::new();
        for i in 0..total {
            let piece = pieces
                .get(&i)
                .ok_or_else(|| anyhow!("missing chunk {i}"))?;
            out.extend_from_slice(piece);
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
        let files = make_files(&dir, 6);
        let carrier = XattrCarrier::new();
        let secret: Vec<u8> = (0..10_000).map(|i| (i % 251) as u8).collect(); // > CHUNK => many files
        carrier.embed(&files, &secret).unwrap();
        assert_eq!(carrier.extract(&files).unwrap(), secret);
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
        assert!(xattr::get(&files[0], attr_name()).unwrap().is_none());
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
