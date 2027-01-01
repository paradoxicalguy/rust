//! Independent zstd frames let diagnostics load just the requested file.
use std::borrow::Cow;

use crate::SourceFile;

// rustc holds normalized text but src_hash covers the original bytes.
// Reverse BOM and CRLF normalization without touching the filesystem.
fn original<'a>(file: &SourceFile, text: &'a str) -> Cow<'a, [u8]> {
    let src = text.as_bytes();
    if file.normalized_pos.is_empty() {
        return Cow::Borrowed(src);
    }
    let mut raw = Vec::with_capacity(file.unnormalized_source_len as usize);
    let mut start = 0;
    for delta in &file.normalized_pos {
        let pos = delta.pos.0 as usize;
        if pos == 0 {
            assert_eq!(delta.diff, 3);
            raw.extend_from_slice(&[0xef, 0xbb, 0xbf]);
        } else {
            assert_eq!(src[pos - 1], b'\n');
            raw.extend_from_slice(&src[start..pos - 1]);
            raw.extend_from_slice(b"\r\n");
            start = pos;
        }
    }
    raw.extend_from_slice(&src[start..]);
    assert_eq!(raw.len(), file.unnormalized_source_len as usize);
    Cow::Owned(raw)
}

pub fn compress(file: &SourceFile, text: &str) -> Vec<u8> {
    zstd::bulk::compress(&original(file, text), 3).expect("failed to compress source file")
}

pub(crate) fn inflate(frame: &[u8], expected: usize) -> Option<String> {
    let raw = zstd::bulk::decompress(frame, expected).ok()?;
    if raw.len() != expected {
        return None;
    }
    String::from_utf8(raw).ok()
}
