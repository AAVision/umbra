//! PNG ancillary-chunk carrier (robust, cross-platform).
//!
//! Inserts a private, ancillary, safe-to-copy PNG chunk (`umBr`) just before the
//! trailing `IEND` chunk. PNG decoders ignore chunks they don't recognize, so the
//! image renders **byte-for-byte identically** — nothing in the visible image is
//! touched (this is *not* LSB steganography). Because the payload lives inside the
//! PNG's own chunk stream, it is one of the most **durable** carriers: it survives
//! copying and emailing the file, and even many edits (the `safe-to-copy` bit asks
//! editors to preserve it).
//!
//! Chunk layout (PNG spec): `[len u32 BE][type 4][data len][crc32 of type+data]`.
//! The `umBr` type bits mark it ancillary (u), private (m), reserved-ok (B),
//! safe-to-copy (r).

use crate::method::StegMethod;
use anyhow::{anyhow, Result};

const SIG: &[u8; 8] = b"\x89PNG\r\n\x1a\n";
const CTYPE: &[u8; 4] = b"umBr";

fn crc32(type_and_data: &[u8]) -> u32 {
    let mut h = crc32fast::Hasher::new();
    h.update(type_and_data);
    h.finalize()
}

/// Walk chunks, returning the byte offset of the IEND chunk's length field, and
/// the data of any existing `umBr` chunk.
fn walk(png: &[u8]) -> Result<(usize, Option<Vec<u8>>)> {
    if !png.starts_with(SIG) {
        return Err(anyhow!("not a PNG (bad signature)"));
    }
    let mut i = 8;
    let mut found: Option<Vec<u8>> = None;
    while i + 8 <= png.len() {
        let len = u32::from_be_bytes([png[i], png[i + 1], png[i + 2], png[i + 3]]) as usize;
        let ctype = &png[i + 4..i + 8];
        let data_start = i + 8;
        let data_end = data_start
            .checked_add(len)
            .filter(|&e| e + 4 <= png.len())
            .ok_or_else(|| anyhow!("corrupt PNG chunk length"))?;
        if ctype == CTYPE && found.is_none() {
            found = Some(png[data_start..data_end].to_vec());
        }
        if ctype == b"IEND" {
            return Ok((i, found));
        }
        i = data_end + 4; // skip crc
    }
    Err(anyhow!("PNG has no IEND chunk"))
}

pub struct PngCarrier;

impl StegMethod for PngCarrier {
    fn id(&self) -> &'static str {
        "png-chunk"
    }

    fn embed(&self, cover: &[u8], data: &[u8]) -> Result<Vec<u8>> {
        let (iend_at, _) = walk(cover)?;
        let mut chunk = Vec::with_capacity(12 + data.len());
        chunk.extend_from_slice(&(data.len() as u32).to_be_bytes());
        chunk.extend_from_slice(CTYPE);
        chunk.extend_from_slice(data);
        let mut crc_input = Vec::with_capacity(4 + data.len());
        crc_input.extend_from_slice(CTYPE);
        crc_input.extend_from_slice(data);
        chunk.extend_from_slice(&crc32(&crc_input).to_be_bytes());

        let mut out = Vec::with_capacity(cover.len() + chunk.len());
        out.extend_from_slice(&cover[..iend_at]);
        out.extend_from_slice(&chunk);
        out.extend_from_slice(&cover[iend_at..]);
        Ok(out)
    }

    fn extract(&self, stego: &[u8]) -> Result<Vec<u8>> {
        match walk(stego)? {
            (_, Some(data)) => Ok(data),
            (_, None) => Err(anyhow!("no umBr chunk found in PNG")),
        }
    }

    fn capacity(&self, _cover: &[u8]) -> usize {
        // PNG chunk length is a u32; keep a sane cap.
        64 * 1024 * 1024
    }

    fn validate(&self, stego: &[u8]) -> Result<()> {
        // Still a well-formed PNG with a reachable IEND, and our chunk round-trips.
        walk(stego).map(|_| ())?;
        self.extract(stego).map(|_| ())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Minimal valid PNG: signature + IHDR (1x1) + IDAT + IEND, with correct CRCs.
    fn tiny_png() -> Vec<u8> {
        fn chunk(ty: &[u8; 4], data: &[u8]) -> Vec<u8> {
            let mut c = Vec::new();
            c.extend_from_slice(&(data.len() as u32).to_be_bytes());
            c.extend_from_slice(ty);
            c.extend_from_slice(data);
            let mut ci = Vec::new();
            ci.extend_from_slice(ty);
            ci.extend_from_slice(data);
            c.extend_from_slice(&crc32(&ci).to_be_bytes());
            c
        }
        let mut p = Vec::new();
        p.extend_from_slice(SIG);
        // IHDR: width=1 height=1 bitdepth=8 colortype=2 ...
        p.extend_from_slice(&chunk(b"IHDR", &[0, 0, 0, 1, 0, 0, 0, 1, 8, 2, 0, 0, 0]));
        p.extend_from_slice(&chunk(b"IDAT", &[0x78, 0x9c, 0x63, 0x00, 0x00, 0x00, 0x02, 0x00, 0x01]));
        p.extend_from_slice(&chunk(b"IEND", &[]));
        p
    }

    #[test]
    fn roundtrip_keeps_png_valid() {
        let carrier = PngCarrier;
        let png = tiny_png();
        let secret = b"hidden in an ancillary chunk";
        let stego = carrier.embed(&png, secret).unwrap();

        // Still starts with the PNG signature and ends with a proper IEND.
        assert!(stego.starts_with(SIG));
        assert!(stego.ends_with(&png[png.len() - 12..])); // IEND chunk preserved at end
        assert_eq!(carrier.extract(&stego).unwrap(), secret);
        assert!(carrier.validate(&stego).is_ok());
    }

    #[test]
    fn original_visible_chunks_unchanged() {
        let png = tiny_png();
        let stego = PngCarrier.embed(&png, b"x").unwrap();
        // IHDR/IDAT bytes (everything before IEND in the original) are a prefix.
        let iend_at = png.windows(4).position(|w| w == b"IEND").unwrap() - 4;
        assert_eq!(&stego[..iend_at], &png[..iend_at]);
    }

    #[test]
    fn non_png_rejected() {
        assert!(PngCarrier.embed(b"not a png", b"x").is_err());
    }

    #[test]
    fn plain_png_has_no_payload() {
        assert!(PngCarrier.extract(&tiny_png()).is_err());
    }

    #[test]
    fn binary_payload_roundtrips() {
        let payload: Vec<u8> = (0..1000).map(|i| (i % 256) as u8).collect();
        let stego = PngCarrier.embed(&tiny_png(), &payload).unwrap();
        assert_eq!(PngCarrier.extract(&stego).unwrap(), payload);
    }
}
