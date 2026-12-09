//! Nanosecond-timestamp carrier (filesystem metadata steganography).
//!
//! Hides data in the **sub-second (nanosecond) portion** of files' modification
//! times. It never reads or writes file *contents* — only metadata — and it
//! **preserves the whole-second timestamp**, so the "Modified" date shown by
//! Finder / `ls` / Explorer is unchanged; only the invisible nanosecond fraction
//! carries bits.
//!
//! ⚠️ **Fragile / local-only.** Copying a file, editing it, or any tool that
//! re-timestamps it wipes the hidden bits. Some backup/sync tools may notice the
//! mtime change and re-sync. Use the `eof-append` carrier when durability matters.
//!
//! Safety: `embed` snapshots every file's original mtime first, writes, then
//! re-reads and verifies the payload round-trips. On any mismatch or error it
//! restores all original mtimes before returning an error — never a partial write.

use crate::method::FsCarrier;
use anyhow::{anyhow, Result};
use filetime::{set_file_mtime, FileTime};
use std::fs;
use std::path::PathBuf;

/// Bits encoded per file. 20 bits => nanos < 1_048_576 (~1 ms): safely below any
/// human-visible granularity, within nanosecond-capable filesystems (APFS, ext4,
/// NTFS). Max supported is 24 to keep a wide margin under 1e9 ns.
const DEFAULT_BITS: u32 = 20;

pub struct TimestampCarrier {
    bits_per_file: u32,
}

impl Default for TimestampCarrier {
    fn default() -> Self {
        Self { bits_per_file: DEFAULT_BITS }
    }
}

impl TimestampCarrier {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn with_bits(bits: u32) -> Result<Self> {
        if !(1..=24).contains(&bits) {
            return Err(anyhow!("bits_per_file must be in 1..=24"));
        }
        Ok(Self { bits_per_file: bits })
    }

    fn sorted(files: &[PathBuf]) -> Vec<PathBuf> {
        let mut v = files.to_vec();
        v.sort();
        v
    }
}

fn bytes_to_bits(data: &[u8]) -> Vec<bool> {
    let len = data.len() as u32;
    let mut bits = Vec::with_capacity(32 + data.len() * 8);
    for i in (0..32).rev() {
        bits.push((len >> i) & 1 == 1);
    }
    for &b in data {
        for i in (0..8).rev() {
            bits.push((b >> i) & 1 == 1);
        }
    }
    bits
}

impl FsCarrier for TimestampCarrier {
    fn id(&self) -> &'static str {
        "fs-timestamps"
    }

    fn capacity(&self, files: &[PathBuf]) -> usize {
        let total_bits = files.len() as u64 * self.bits_per_file as u64;
        let payload_bits = total_bits.saturating_sub(32);
        (payload_bits / 8) as usize
    }

    fn embed(&self, files: &[PathBuf], data: &[u8]) -> Result<()> {
        let files = Self::sorted(files);
        let bits = bytes_to_bits(data);
        let need_files = bits.len().div_ceil(self.bits_per_file as usize);
        if need_files > files.len() {
            return Err(anyhow!(
                "timestamp carrier: need {} files for {} bytes, only {} available",
                need_files,
                data.len(),
                files.len()
            ));
        }

        // Snapshot originals for the files we will touch (for restore-on-failure).
        let mut originals: Vec<(PathBuf, FileTime)> = Vec::with_capacity(need_files);
        for f in files.iter().take(need_files) {
            let meta = fs::metadata(f).map_err(|e| anyhow!("stat {}: {e}", f.display()))?;
            originals.push((f.clone(), FileTime::from_last_modification_time(&meta)));
        }

        let restore = |originals: &[(PathBuf, FileTime)]| {
            for (f, ft) in originals {
                let _ = set_file_mtime(f, *ft);
            }
        };

        // Write bits into the nanosecond field, preserving whole seconds.
        for (i, (f, orig)) in originals.iter().enumerate() {
            let start = i * self.bits_per_file as usize;
            let mut value: u32 = 0;
            for j in 0..self.bits_per_file as usize {
                let bit = bits.get(start + j).copied().unwrap_or(false);
                value = (value << 1) | bit as u32;
            }
            let secs = orig.unix_seconds();
            if let Err(e) = set_file_mtime(f, FileTime::from_unix_time(secs, value)) {
                restore(&originals);
                return Err(anyhow!("set mtime {}: {e}", f.display()));
            }
        }

        // Verify round-trip; restore everything on any mismatch.
        match self.extract(&files) {
            Ok(recovered) if recovered == data => Ok(()),
            Ok(_) => {
                restore(&originals);
                Err(anyhow!("timestamp carrier verify failed: round-trip mismatch — restored"))
            }
            Err(e) => {
                restore(&originals);
                Err(anyhow!("timestamp carrier verify failed: {e} — restored"))
            }
        }
    }

    fn extract(&self, files: &[PathBuf]) -> Result<Vec<u8>> {
        let files = Self::sorted(files);
        let mask: u32 = if self.bits_per_file == 32 {
            u32::MAX
        } else {
            (1u32 << self.bits_per_file) - 1
        };

        let mut bits: Vec<bool> = Vec::new();
        let mut total_needed: Option<usize> = None;

        for f in &files {
            let meta = fs::metadata(f).map_err(|e| anyhow!("stat {}: {e}", f.display()))?;
            let nanos = FileTime::from_last_modification_time(&meta).nanoseconds() & mask;
            for j in (0..self.bits_per_file).rev() {
                bits.push((nanos >> j) & 1 == 1);
            }
            if total_needed.is_none() && bits.len() >= 32 {
                let mut len: u32 = 0;
                for &b in &bits[..32] {
                    len = (len << 1) | b as u32;
                }
                total_needed = Some(32 + len as usize * 8);
            }
            if let Some(t) = total_needed {
                if bits.len() >= t {
                    break;
                }
            }
        }

        let total = total_needed.ok_or_else(|| anyhow!("not enough files to read length header"))?;
        if bits.len() < total {
            return Err(anyhow!("not enough files to recover full payload"));
        }
        let mut out = Vec::with_capacity((total - 32) / 8);
        for chunk in bits[32..total].chunks(8) {
            let mut byte = 0u8;
            for &bit in chunk {
                byte = (byte << 1) | bit as u8;
            }
            out.push(byte);
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn make_files(n: usize) -> (tempdirlike::TempDir, Vec<PathBuf>) {
        let dir = tempdirlike::TempDir::new();
        let mut files = Vec::new();
        for i in 0..n {
            let p = dir.path.join(format!("file_{i:03}.dat"));
            let mut fh = fs::File::create(&p).unwrap();
            // give each file distinct contents we can checksum later
            writeln!(fh, "contents of file {i}").unwrap();
            files.push(p);
        }
        (dir, files)
    }

    fn contents(files: &[PathBuf]) -> Vec<Vec<u8>> {
        files.iter().map(|f| fs::read(f).unwrap()).collect()
    }
    fn seconds(files: &[PathBuf]) -> Vec<i64> {
        files
            .iter()
            .map(|f| {
                FileTime::from_last_modification_time(&fs::metadata(f).unwrap()).unix_seconds()
            })
            .collect()
    }

    #[test]
    fn roundtrip_without_touching_contents_or_seconds() {
        let carrier = TimestampCarrier::new();
        let (_d, files) = make_files(64);
        let before_contents = contents(&files);
        let before_secs = seconds(&files);

        let secret = b"hidden in the nanoseconds";
        carrier.embed(&files, secret).unwrap();

        // contents untouched, whole-seconds untouched (invisible change)
        assert_eq!(contents(&files), before_contents);
        assert_eq!(seconds(&files), before_secs);
        // payload recovered
        assert_eq!(carrier.extract(&files).unwrap(), secret);
    }

    #[test]
    fn capacity_error_leaves_files_untouched() {
        let carrier = TimestampCarrier::new();
        let (_d, files) = make_files(4); // 4*20 = 80 bits => ~6 bytes payload max
        let before = seconds(&files);
        let big = vec![0xAAu8; 1000];
        assert!(carrier.embed(&files, &big).is_err());
        assert_eq!(seconds(&files), before); // nothing changed
    }

    #[test]
    fn capacity_math() {
        let carrier = TimestampCarrier::new();
        let (_d, files) = make_files(100);
        // 100*20 = 2000 bits; minus 32 header = 1968 bits = 246 bytes
        assert_eq!(carrier.capacity(&files), 246);
    }

    /// Minimal self-contained temp directory helper (avoids an extra dependency).
    mod tempdirlike {
        use std::fs;
        use std::path::PathBuf;
        pub struct TempDir {
            pub path: PathBuf,
        }
        impl TempDir {
            pub fn new() -> Self {
                let mut p = std::env::temp_dir();
                let uniq = format!(
                    "umbra_ts_{}_{}",
                    std::process::id(),
                    std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap()
                        .as_nanos()
                );
                p.push(uniq);
                fs::create_dir_all(&p).unwrap();
                TempDir { path: p }
            }
        }
        impl Drop for TempDir {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.path);
            }
        }
    }
}
