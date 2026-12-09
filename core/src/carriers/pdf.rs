//! PDF incremental-update carrier.
//!
//! Appends a syntactically valid **incremental update** to a PDF: a new stream
//! object carrying the payload, followed by a fresh cross-reference section and
//! trailer whose `/Prev` chains back to the document's previous xref. Because an
//! incremental update only *adds* bytes after the existing `%%EOF`, the original
//! document is preserved verbatim as a prefix and still renders identically; the
//! hidden data lives inside the PDF's own object structure.
//!
//! The new object is tagged with a `%UMBRA1` marker comment and an exact
//! `/Length`, so extraction recovers the payload by length (robust even if the
//! encrypted payload happens to contain PDF keywords like `endstream`).
//!
//! Durability: survives copying/emailing the PDF. It is lost if the PDF is
//! re-saved by an editor that rewrites/linearizes the file (flattening updates).

use crate::method::StegMethod;
use anyhow::{anyhow, Result};

const MARKER: &[u8] = b"%UMBRA1\n";

pub struct PdfCarrier;

impl PdfCarrier {
    pub fn new() -> Self {
        PdfCarrier
    }
}
impl Default for PdfCarrier {
    fn default() -> Self {
        Self::new()
    }
}

fn find_sub(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}
fn rfind_sub(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).rposition(|w| w == needle)
}
fn skip_ws(b: &[u8], mut i: usize) -> usize {
    while i < b.len() && (b[i] == b' ' || b[i] == b'\r' || b[i] == b'\n' || b[i] == b'\t') {
        i += 1;
    }
    i
}
fn read_uint(b: &[u8], mut i: usize) -> Option<(u64, usize)> {
    let start = i;
    let mut v: u64 = 0;
    while i < b.len() && b[i].is_ascii_digit() {
        v = v * 10 + (b[i] - b'0') as u64;
        i += 1;
    }
    if i == start {
        None
    } else {
        Some((v, i))
    }
}

/// Previous `startxref` byte offset (for `/Prev`).
fn prev_startxref(b: &[u8]) -> Option<u64> {
    let p = rfind_sub(b, b"startxref")?;
    let i = skip_ws(b, p + b"startxref".len());
    read_uint(b, i).map(|(v, _)| v)
}
/// Trailer `/Size` (number of objects) -> next free object number.
fn trailer_size(b: &[u8]) -> Option<u64> {
    let p = rfind_sub(b, b"/Size")?;
    let i = skip_ws(b, p + b"/Size".len());
    read_uint(b, i).map(|(v, _)| v)
}
/// Trailer `/Root` reference, rendered as e.g. "1 0 R".
fn root_ref(b: &[u8]) -> Option<String> {
    let p = find_sub(b, b"/Root")?;
    let i = skip_ws(b, p + b"/Root".len());
    let (obj, i) = read_uint(b, i)?;
    let i = skip_ws(b, i);
    let (gen, i) = read_uint(b, i)?;
    let i = skip_ws(b, i);
    if b.get(i) == Some(&b'R') {
        Some(format!("{obj} {gen} R"))
    } else {
        None
    }
}

impl StegMethod for PdfCarrier {
    fn id(&self) -> &'static str {
        "pdf-incremental"
    }

    fn embed(&self, cover: &[u8], data: &[u8]) -> Result<Vec<u8>> {
        if find_sub(cover, b"%PDF-").is_none() {
            return Err(anyhow!("cover does not look like a PDF (no %PDF- header)"));
        }
        let objnum = trailer_size(cover).unwrap_or(1).max(1);
        let size_new = objnum + 1;
        let prev = prev_startxref(cover);
        let root = root_ref(cover);

        let mut out = cover.to_vec();
        if !out.ends_with(b"\n") {
            out.push(b'\n');
        }

        // New object carrying the payload.
        out.extend_from_slice(MARKER);
        let obj_offset = out.len();
        out.extend_from_slice(format!("{objnum} 0 obj\n<< /Length {} /Umbra 1 >>\nstream\n", data.len()).as_bytes());
        out.extend_from_slice(data);
        out.extend_from_slice(b"\nendstream\nendobj\n");

        // Fresh xref section for the single new object.
        let xref_offset = out.len();
        out.extend_from_slice(format!("xref\n{objnum} 1\n").as_bytes());
        out.extend_from_slice(format!("{obj_offset:010} {:05} n \n", 0).as_bytes());

        // Trailer chaining to the previous xref.
        let mut trailer = String::from("trailer\n<< ");
        trailer.push_str(&format!("/Size {size_new} "));
        if let Some(r) = root {
            trailer.push_str(&format!("/Root {r} "));
        }
        if let Some(p) = prev {
            trailer.push_str(&format!("/Prev {p} "));
        }
        trailer.push_str(">>\n");
        out.extend_from_slice(trailer.as_bytes());
        out.extend_from_slice(format!("startxref\n{xref_offset}\n%%EOF\n").as_bytes());
        Ok(out)
    }

    fn extract(&self, stego: &[u8]) -> Result<Vec<u8>> {
        let m = rfind_sub(stego, MARKER).ok_or_else(|| anyhow!("no umbra PDF object found"))?;
        let region = &stego[m..];
        // /Length within our object dict
        let lp = find_sub(region, b"/Length ").ok_or_else(|| anyhow!("umbra object missing /Length"))?;
        let (len, _) = read_uint(region, lp + b"/Length ".len())
            .ok_or_else(|| anyhow!("bad /Length"))?;
        // payload begins right after "stream\n"
        let sp = find_sub(region, b"stream\n").ok_or_else(|| anyhow!("umbra object missing stream"))?;
        let start = m + sp + b"stream\n".len();
        let end = start
            .checked_add(len as usize)
            .filter(|&e| e <= stego.len())
            .ok_or_else(|| anyhow!("declared /Length exceeds file"))?;
        Ok(stego[start..end].to_vec())
    }

    fn capacity(&self, _cover: &[u8]) -> usize {
        256 * 1024 * 1024
    }

    fn validate(&self, stego: &[u8]) -> Result<()> {
        // Original is preserved as a prefix by construction; confirm the update
        // is well-formed and the payload round-trips.
        if !stego.ends_with(b"%%EOF\n") {
            return Err(anyhow!("appended update not terminated by %%EOF"));
        }
        if rfind_sub(stego, b"startxref").is_none() {
            return Err(anyhow!("appended update missing startxref"));
        }
        self.extract(stego).map(|_| ())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // A minimal but token-complete PDF (the xref offsets need not be byte-exact
    // for our carrier, which only reads /Size, /Root, and the last startxref).
    const SAMPLE: &[u8] = b"%PDF-1.4\n\
1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n\
2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n\
3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>\nendobj\n\
xref\n0 4\n0000000000 65535 f \n0000000009 00000 n \n0000000058 00000 n \n0000000115 00000 n \n\
trailer\n<< /Size 4 /Root 1 0 R >>\nstartxref\n190\n%%EOF\n";

    #[test]
    fn roundtrip_keeps_original_as_prefix() {
        let carrier = PdfCarrier;
        let secret = b"the hidden message inside the PDF";
        let stego = carrier.embed(SAMPLE, secret).unwrap();

        // Original PDF preserved verbatim at the front (still opens).
        assert_eq!(&stego[..SAMPLE.len()], SAMPLE);
        // Valid-looking incremental update.
        assert!(stego.ends_with(b"%%EOF\n"));
        assert!(carrier.validate(&stego).is_ok());
        // Payload recovered.
        assert_eq!(carrier.extract(&stego).unwrap(), secret);
    }

    #[test]
    fn next_object_number_and_prev_are_derived() {
        let stego = PdfCarrier.embed(SAMPLE, b"x").unwrap();
        let s = String::from_utf8_lossy(&stego);
        assert!(s.contains("4 0 obj")); // /Size was 4 -> next free object is 4
        assert!(s.contains("/Size 5"));
        assert!(s.contains("/Root 1 0 R")); // carried from original
        assert!(s.contains("/Prev 190")); // previous startxref
    }

    #[test]
    fn payload_with_pdf_keywords_roundtrips() {
        let carrier = PdfCarrier;
        // Payload deliberately contains 'endstream' and 'startxref'.
        let secret = b"endstream endobj startxref %%EOF \x00\x01\x02 endstream";
        let stego = carrier.embed(SAMPLE, secret).unwrap();
        assert_eq!(carrier.extract(&stego).unwrap(), &secret[..]);
    }

    #[test]
    fn non_pdf_cover_is_rejected() {
        assert!(PdfCarrier.embed(b"not a pdf", b"x").is_err());
    }

    #[test]
    fn plain_pdf_has_no_payload() {
        assert!(PdfCarrier.extract(SAMPLE).is_err());
    }
}
