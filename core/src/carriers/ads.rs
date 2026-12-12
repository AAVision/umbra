//! NTFS Alternate Data Streams carrier (Windows-only).
//!
//! On NTFS, a file can carry extra named data streams (`file.txt:streamname`)
//! that hold arbitrary bytes, are invisible in Explorer, and don't change the
//! file's main contents or size as normally shown. umbra stores the payload in a
//! `:umbra` stream on the first file in the folder.
//!
//! OS-gated: only functional on Windows/NTFS (`platform::current() == Windows`).
//! On other systems both operations return an error rather than touching files.
//! Durability: survives local NTFS copies/moves; stripped by email, most zips,
//! and any copy to a non-NTFS filesystem.

use crate::method::FsCarrier;
use crate::platform::{self, Os};
use anyhow::{anyhow, Result};
use std::path::PathBuf;

const STREAM: &str = ":umbra";

pub struct AdsCarrier;

impl AdsCarrier {
    pub fn new() -> Self {
        AdsCarrier
    }
    fn stream_path(host: &std::path::Path) -> String {
        format!("{}{}", host.display(), STREAM)
    }
}
impl Default for AdsCarrier {
    fn default() -> Self {
        Self::new()
    }
}

impl FsCarrier for AdsCarrier {
    fn id(&self) -> &'static str {
        "ntfs-ads"
    }

    fn capacity(&self, files: &[PathBuf]) -> usize {
        if platform::current() == Os::Windows && !files.is_empty() {
            64 * 1024 * 1024
        } else {
            0
        }
    }

    fn embed(&self, files: &[PathBuf], data: &[u8]) -> Result<Vec<PathBuf>> {
        if platform::current() != Os::Windows {
            return Err(anyhow!("NTFS alternate data streams are only available on Windows"));
        }
        let host = files.first().ok_or_else(|| anyhow!("need at least one file"))?;
        let stream = Self::stream_path(host);
        let old = std::fs::read(&stream).ok(); // existing stream, for restore
        std::fs::write(&stream, data).map_err(|e| anyhow!("write ADS: {e}"))?;

        match std::fs::read(&stream) {
            Ok(r) if r == data => Ok(vec![host.clone()]),
            other => {
                // restore
                match old {
                    Some(v) => {
                        let _ = std::fs::write(&stream, v);
                    }
                    None => {
                        let _ = std::fs::remove_file(&stream);
                    }
                }
                Err(anyhow!("ADS verify failed ({:?}) — restored", other.map(|v| v.len())))
            }
        }
    }

    fn extract(&self, files: &[PathBuf]) -> Result<Vec<u8>> {
        if platform::current() != Os::Windows {
            return Err(anyhow!("NTFS alternate data streams are only available on Windows"));
        }
        let host = files.first().ok_or_else(|| anyhow!("need at least one file"))?;
        std::fs::read(Self::stream_path(host)).map_err(|e| anyhow!("read ADS: {e}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gated_off_non_windows() {
        // On the CI/dev platform (non-Windows) the carrier must refuse rather than
        // create a bogus `file:umbra` file.
        if platform::current() != Os::Windows {
            let files = vec![PathBuf::from("/tmp/whatever.dat")];
            assert!(AdsCarrier.embed(&files, b"x").is_err());
            assert!(AdsCarrier.extract(&files).is_err());
            assert_eq!(AdsCarrier.capacity(&files), 0);
        }
    }
}
