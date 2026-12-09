//! ZIP archive-comment carrier (robust, cross-platform).
//!
//! Stores the payload in the ZIP **end-of-central-directory (EOCD) comment**
//! field — an official, optional part of every ZIP that archivers ignore and
//! preserve. The archive still lists and extracts all its entries unchanged; the
//! hidden data rides in the comment. Durable: survives copying/emailing the file.
//!
//! EOCD record: `PK\x05\x06`, 16 bytes of counts/offsets, a 2-byte comment length
//! (LE), then the comment. Capacity is the comment field's limit: 65535 bytes.

use crate::method::StegMethod;
use anyhow::{anyhow, Result};

const EOCD_SIG: [u8; 4] = [0x50, 0x4b, 0x05, 0x06];
const EOCD_MIN: usize = 22;
const MAX_COMMENT: usize = 65535;

fn find_eocd(z: &[u8]) -> Option<usize> {
    if z.len() < EOCD_MIN {
        return None;
    }
    let scan_start = z.len().saturating_sub(MAX_COMMENT + EOCD_MIN);
    for i in (scan_start..=z.len() - EOCD_MIN).rev() {
        if z[i..i + 4] == EOCD_SIG {
            return Some(i);
        }
    }
    None
}

pub struct ZipCarrier;

impl StegMethod for ZipCarrier {
    fn id(&self) -> &'static str {
        "zip-comment"
    }

    fn embed(&self, cover: &[u8], data: &[u8]) -> Result<Vec<u8>> {
        if data.len() > MAX_COMMENT {
            return Err(anyhow!("payload {} exceeds ZIP comment limit {}", data.len(), MAX_COMMENT));
        }
        let eocd = find_eocd(cover).ok_or_else(|| anyhow!("not a ZIP (no EOCD record found)"))?;
        // Keep everything up to and including the CD offset (eocd+20), then write a
        // fresh comment-length + comment. The EOCD is the last structure, so the
        // old comment (if any) and nothing else follow it.
        let mut out = Vec::with_capacity(eocd + 22 + data.len());
        out.extend_from_slice(&cover[..eocd + 20]);
        out.extend_from_slice(&(data.len() as u16).to_le_bytes());
        out.extend_from_slice(data);
        Ok(out)
    }

    fn extract(&self, stego: &[u8]) -> Result<Vec<u8>> {
        let eocd = find_eocd(stego).ok_or_else(|| anyhow!("not a ZIP (no EOCD record found)"))?;
        let clen_at = eocd + 20;
        let clen = u16::from_le_bytes([stego[clen_at], stego[clen_at + 1]]) as usize;
        if clen == 0 {
            return Err(anyhow!("ZIP has no comment payload"));
        }
        let start = clen_at + 2;
        let end = start
            .checked_add(clen)
            .filter(|&e| e <= stego.len())
            .ok_or_else(|| anyhow!("comment length exceeds file"))?;
        Ok(stego[start..end].to_vec())
    }

    fn capacity(&self, _cover: &[u8]) -> usize {
        MAX_COMMENT
    }

    fn validate(&self, stego: &[u8]) -> Result<()> {
        // EOCD still present and our comment round-trips.
        self.extract(stego).map(|_| ())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A valid empty ZIP is just an EOCD record with zero entries and no comment.
    fn empty_zip() -> Vec<u8> {
        let mut z = Vec::new();
        z.extend_from_slice(&EOCD_SIG);
        z.extend_from_slice(&[0u8; 16]); // disks, entry counts, CD size, CD offset
        z.extend_from_slice(&0u16.to_le_bytes()); // comment length 0
        z
    }

    #[test]
    fn roundtrip() {
        let z = empty_zip();
        let secret = b"hidden in the zip comment";
        let stego = ZipCarrier.embed(&z, secret).unwrap();
        assert!(stego.starts_with(&z[..20])); // EOCD core preserved
        assert_eq!(ZipCarrier.extract(&stego).unwrap(), secret);
    }

    #[test]
    fn overwrites_existing_comment() {
        let mut z = empty_zip();
        // give it an existing comment "old"
        let n = z.len() - 2;
        z[n] = 3;
        z.extend_from_slice(b"old");
        let stego = ZipCarrier.embed(&z, b"new secret").unwrap();
        assert_eq!(ZipCarrier.extract(&stego).unwrap(), b"new secret");
    }

    #[test]
    fn too_large_rejected() {
        let big = vec![0u8; 70_000];
        assert!(ZipCarrier.embed(&empty_zip(), &big).is_err());
    }

    #[test]
    fn non_zip_rejected() {
        assert!(ZipCarrier.extract(b"not a zip file at all").is_err());
    }
}
