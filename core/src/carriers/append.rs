//! EOF / slack-append carrier.
//!
//! Appends the hidden payload **after the valid end** of a host file's bytes.
//! Formats like PNG, JPEG, PDF, and ZIP stop parsing at their logical end, so
//! trailing bytes are ignored — the file still opens and renders exactly as
//! before, yet carries the payload. This is the most *robust* carrier: because
//! the data lives in the file's own bytes, it survives copying and emailing the
//! file (unlike timestamps or xattrs, which get stripped).
//!
//! Trailer layout, read from the very end so it's independent of payload content:
//! ```text
//! [ original file bytes ][ payload ][ payload_len : u64 BE ][ MAGIC : 6 bytes ]
//! ```

use crate::method::StegMethod;
use anyhow::{anyhow, Result};

const MAGIC: &[u8; 6] = b"UMBRA\x1a";
const LEN_BYTES: usize = 8;
const TRAILER: usize = LEN_BYTES + 6; // len + magic

pub struct AppendCarrier;

impl StegMethod for AppendCarrier {
    fn id(&self) -> &'static str {
        "eof-append"
    }

    fn embed(&self, cover: &[u8], data: &[u8]) -> Result<Vec<u8>> {
        let mut out = Vec::with_capacity(cover.len() + data.len() + TRAILER);
        out.extend_from_slice(cover);
        out.extend_from_slice(data);
        out.extend_from_slice(&(data.len() as u64).to_be_bytes());
        out.extend_from_slice(MAGIC);
        Ok(out)
    }

    fn extract(&self, stego: &[u8]) -> Result<Vec<u8>> {
        if stego.len() < TRAILER {
            return Err(anyhow!("no umbra trailer present"));
        }
        let end = stego.len();
        if &stego[end - 6..] != MAGIC {
            return Err(anyhow!("no umbra trailer (magic not found at end)"));
        }
        let len_pos = end - 6 - LEN_BYTES;
        let mut len_buf = [0u8; LEN_BYTES];
        len_buf.copy_from_slice(&stego[len_pos..len_pos + LEN_BYTES]);
        let len = u64::from_be_bytes(len_buf) as usize;

        let data_end = len_pos;
        let data_start = data_end
            .checked_sub(len)
            .ok_or_else(|| anyhow!("declared payload length exceeds file size"))?;
        Ok(stego[data_start..data_end].to_vec())
    }

    fn capacity(&self, _cover: &[u8]) -> usize {
        256 * 1024 * 1024
    }

    fn validate(&self, stego: &[u8]) -> Result<()> {
        // The original bytes are preserved by construction (we only append).
        // Confirm the trailer is well-formed and points inside the file.
        self.extract(stego).map(|_| ())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_preserves_original_prefix() {
        let carrier = AppendCarrier;
        // Pretend this is a valid file (e.g. a PNG) ending in its own EOF marker.
        let cover = b"\x89PNG\r\n\x1a\n....image data....IEND\xaeB`\x82";
        let secret = b"hidden after the end of the image";
        let stego = carrier.embed(cover, secret).unwrap();

        // Original bytes are an untouched prefix (file still opens).
        assert_eq!(&stego[..cover.len()], cover);
        assert_eq!(carrier.extract(&stego).unwrap(), secret);
    }

    #[test]
    fn payload_containing_magic_still_roundtrips() {
        let carrier = AppendCarrier;
        // Worst case: the payload itself contains the MAGIC and plausible lengths.
        let secret = b"UMBRA\x1a\x00\x00\x00\x00\x00\x00\x00\x05UMBRA\x1a";
        let stego = carrier.embed(b"cover", secret).unwrap();
        assert_eq!(carrier.extract(&stego).unwrap(), &secret[..]);
    }

    #[test]
    fn empty_payload_roundtrips() {
        let carrier = AppendCarrier;
        let stego = carrier.embed(b"cover", b"").unwrap();
        assert_eq!(carrier.extract(&stego).unwrap(), b"");
    }

    #[test]
    fn plain_file_has_no_payload() {
        let carrier = AppendCarrier;
        assert!(carrier.extract(b"just a normal file with no trailer").is_err());
    }
}
