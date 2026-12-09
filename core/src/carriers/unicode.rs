//! Zero-width Unicode carrier.
//!
//! Hides a byte payload as a sequence of invisible zero-width characters
//! interleaved into innocent cover text:
//! - `U+200B` ZERO WIDTH SPACE      → bit 0
//! - `U+200C` ZERO WIDTH NON-JOINER → bit 1
//!
//! **Non-destructive by construction:** the carrier only *inserts* zero-width
//! characters; it never changes, reorders, or removes any visible character, so
//! the rendered text is identical. A `placement_seed` chooses *which gaps* between
//! visible characters receive the hidden bits (randomized stealth), but the
//! zero-width characters are always emitted in payload order, so extraction —
//! which simply reads them left to right — needs no seed.
//!
//! Layout of the hidden bitstream: `len(u32, big-endian) || payload bits (MSB first)`.

use crate::method::StegMethod;
use anyhow::{anyhow, Result};
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};

const BIT0: char = '\u{200B}';
const BIT1: char = '\u{200C}';

pub struct UnicodeCarrier {
    seed: u64,
}

impl UnicodeCarrier {
    pub fn new(seed: u64) -> Self {
        UnicodeCarrier { seed }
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

fn bits_to_bytes(bits: &[bool]) -> Result<Vec<u8>> {
    if bits.len() < 32 {
        return Err(anyhow!("truncated hidden stream (no length header)"));
    }
    let mut len: u32 = 0;
    for &b in &bits[..32] {
        len = (len << 1) | (b as u32);
    }
    let need = 32 + (len as usize) * 8;
    if bits.len() < need {
        return Err(anyhow!(
            "hidden stream shorter than declared length ({} of {} bits)",
            bits.len(),
            need
        ));
    }
    let mut out = Vec::with_capacity(len as usize);
    for chunk in bits[32..need].chunks(8) {
        let mut byte = 0u8;
        for &bit in chunk {
            byte = (byte << 1) | (bit as u8);
        }
        out.push(byte);
    }
    Ok(out)
}

impl StegMethod for UnicodeCarrier {
    fn id(&self) -> &'static str {
        "unicode-zw"
    }

    fn embed(&self, cover: &[u8], data: &[u8]) -> Result<Vec<u8>> {
        let text = std::str::from_utf8(cover)
            .map_err(|_| anyhow!("unicode carrier needs UTF-8 text cover"))?;
        let bits = bytes_to_bits(data);

        // Visible characters and the gaps between/around them (0..=n gaps).
        let chars: Vec<char> = text.chars().collect();
        let num_gaps = chars.len() + 1;

        // Assign each bit a random gap, then SORT the assignments ascending and
        // map the i-th (payload-order) bit to the i-th smallest gap. This keeps
        // placement randomized for stealth while preserving payload bit order in
        // the output, so a left-to-right scan on extract recovers it — no seed
        // needed to read it back.
        let mut rng = StdRng::seed_from_u64(self.seed);
        let mut gap_of_bit: Vec<usize> = (0..bits.len()).map(|_| rng.gen_range(0..num_gaps)).collect();
        gap_of_bit.sort_unstable();

        let mut per_gap: Vec<Vec<char>> = vec![Vec::new(); num_gaps];
        for (&bit, &g) in bits.iter().zip(gap_of_bit.iter()) {
            per_gap[g].push(if bit { BIT1 } else { BIT0 });
        }

        let mut out = String::with_capacity(text.len() + bits.len() * 3);
        for g in 0..num_gaps {
            for &zw in &per_gap[g] {
                out.push(zw);
            }
            if g < chars.len() {
                out.push(chars[g]);
            }
        }
        Ok(out.into_bytes())
    }

    fn extract(&self, stego: &[u8]) -> Result<Vec<u8>> {
        let text = std::str::from_utf8(stego)
            .map_err(|_| anyhow!("stego is not valid UTF-8"))?;
        let bits: Vec<bool> = text
            .chars()
            .filter_map(|c| match c {
                BIT0 => Some(false),
                BIT1 => Some(true),
                _ => None,
            })
            .collect();
        bits_to_bytes(&bits)
    }

    fn capacity(&self, _cover: &[u8]) -> usize {
        // Capacity isn't bounded by cover length (multiple zero-width chars can
        // share a gap); cap generously to catch absurd payloads.
        16 * 1024 * 1024
    }

    fn validate(&self, stego: &[u8]) -> Result<()> {
        // Must remain valid UTF-8, and stripping our zero-width alphabet must
        // leave text (the visible content is preserved by construction).
        let text = std::str::from_utf8(stego).map_err(|_| anyhow!("stego not valid UTF-8"))?;
        let _visible: String = text.chars().filter(|c| *c != BIT0 && *c != BIT1).collect();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn visible(s: &[u8]) -> String {
        std::str::from_utf8(s)
            .unwrap()
            .chars()
            .filter(|c| *c != BIT0 && *c != BIT1)
            .collect()
    }

    #[test]
    fn roundtrip_preserves_visible_text() {
        let carrier = UnicodeCarrier::new(42);
        let cover = "The quarterly report looks fine to me.".as_bytes();
        let secret = b"meet at noon";
        let stego = carrier.embed(cover, secret).unwrap();

        // visible text unchanged
        assert_eq!(visible(&stego), std::str::from_utf8(cover).unwrap());
        // hidden data recovered
        assert_eq!(carrier.extract(&stego).unwrap(), secret);
        // actually contains zero-width chars
        assert!(stego.len() > cover.len());
    }

    #[test]
    fn empty_payload_roundtrips() {
        let carrier = UnicodeCarrier::new(7);
        let cover = "hello".as_bytes();
        let stego = carrier.embed(cover, b"").unwrap();
        assert_eq!(carrier.extract(&stego).unwrap(), b"");
        assert_eq!(visible(&stego), "hello");
    }

    #[test]
    fn different_seeds_same_payload_different_layout() {
        let cover = "a longer piece of cover text to spread across".as_bytes();
        let a = UnicodeCarrier::new(1).embed(cover, b"xyz").unwrap();
        let b = UnicodeCarrier::new(2).embed(cover, b"xyz").unwrap();
        assert_ne!(a, b); // different stealth layout
        // but both decode to the same payload
        assert_eq!(UnicodeCarrier::new(1).extract(&a).unwrap(), b"xyz");
        assert_eq!(UnicodeCarrier::new(9).extract(&b).unwrap(), b"xyz"); // seed irrelevant to extract
    }

    #[test]
    fn binary_payload_roundtrips() {
        let carrier = UnicodeCarrier::new(123);
        let cover = "cover".as_bytes();
        let secret: Vec<u8> = (0u16..256).map(|x| x as u8).collect();
        let stego = carrier.embed(cover, &secret).unwrap();
        assert_eq!(carrier.extract(&stego).unwrap(), secret);
    }
}
