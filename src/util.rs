use crate::error::{Error, Result};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use subtle::ConstantTimeEq;

pub fn random_bytes(n: usize) -> Vec<u8> {
    let mut out = vec![0u8; n];
    getrandom::fill(&mut out).expect("OS randomness unavailable");
    out
}

pub fn random_array<const N: usize>() -> [u8; N] {
    let mut out = [0u8; N];
    getrandom::fill(&mut out).expect("OS randomness unavailable");
    out
}

pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && bool::from(a.ct_eq(b))
}

pub fn b64_encode(bytes: &[u8]) -> String {
    STANDARD.encode(bytes)
}

pub fn b64_decode(s: &str) -> Result<Vec<u8>> {
    STANDARD
        .decode(s)
        .map_err(|_| Error::Format("invalid base64".into()))
}

pub fn b64url_encode(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

pub fn b64url_decode(s: &str) -> Result<Vec<u8>> {
    URL_SAFE_NO_PAD
        .decode(s.trim_end_matches('='))
        .map_err(|_| Error::Format("invalid base64url".into()))
}

pub fn zlib_deflate(data: &[u8], level: u32) -> Vec<u8> {
    use std::io::Write;
    let mut enc = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::new(level));
    enc.write_all(data).expect("in-memory write");
    enc.finish().expect("in-memory finish")
}

/// Inflates `data`, refusing to produce more than `max_out` bytes (decompression
/// runs before authentication, so the bound is a hard requirement — SPEC.md §5/§6).
/// The zlib stream must span exactly `data`: bytes after its end are rejected
/// (JSON container and per-entry payloads).
pub fn zlib_inflate(data: &[u8], max_out: u64) -> Result<Vec<u8>> {
    let (out, consumed) = zlib_inflate_prefix(data, max_out)?;
    if consumed != data.len() as u64 {
        return Err(Error::AuthenticationFailed);
    }
    Ok(out)
}

/// Like `zlib_inflate` but tolerates bytes after the stream end and reports how
/// many input bytes the stream spanned — the binary container keeps its index
/// tail there.
pub fn zlib_inflate_prefix(data: &[u8], max_out: u64) -> Result<(Vec<u8>, u64)> {
    use std::io::Read;
    let mut dec = flate2::read::ZlibDecoder::new(data).take(max_out + 1);
    let mut out = Vec::new();
    dec.read_to_end(&mut out)
        .map_err(|_| Error::AuthenticationFailed)?;
    if out.len() as u64 > max_out {
        return Err(Error::AuthenticationFailed);
    }
    Ok((out, dec.into_inner().total_in()))
}

/// Byte slice from a JSON number array or a base64 string (both shapes are
/// legal on read; writers emit base64 for entry bytes and number arrays for
/// metadata — matching the TypeScript implementation).
pub fn json_bytes(v: &serde_json::Value) -> Result<Vec<u8>> {
    match v {
        serde_json::Value::String(s) => b64_decode(s),
        serde_json::Value::Array(a) => a
            .iter()
            .map(|x| {
                x.as_u64()
                    .filter(|n| *n <= 255)
                    .map(|n| n as u8)
                    .ok_or_else(|| Error::Format("byte array element out of range".into()))
            })
            .collect(),
        _ => Err(Error::Format("expected bytes".into())),
    }
}

pub fn json_byte_array(bytes: &[u8]) -> serde_json::Value {
    serde_json::Value::Array(bytes.iter().map(|b| serde_json::Value::from(*b)).collect())
}
