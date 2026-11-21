//! The write-ahead log record format of the TypeScript library's `internal/spd-wal.ts`, so a log one
//! side appended replays on the other:
//!
//! ```text
//! "SPDW" ‖ version 1, then per record:
//! u8 nameLen ‖ name ‖ u8 typeLen ‖ type ‖ u16le hashLen ‖ hash ‖ u24le nonceLen ‖ nonce ‖ u64le dataLen ‖ data
//! ```
//!
//! Records hold already-encrypted entries; the log itself has no MAC, so names are checked like any
//! other untrusted name before use.

use crate::spd::{Entry, assert_safe_name};

pub const MAGIC: &[u8; 4] = b"SPDW";
pub const VERSION: u8 = 1;

/// The five bytes an empty log starts with.
pub fn header() -> [u8; 5] {
    [MAGIC[0], MAGIC[1], MAGIC[2], MAGIC[3], VERSION]
}

pub fn encode_record(e: &Entry) -> Vec<u8> {
    let (name, ty, hash) = (e.name.as_bytes(), e.data_type.as_bytes(), e.hash.as_bytes());
    let mut out = Vec::with_capacity(16 + name.len() + ty.len() + hash.len() + 24 + e.data.len());
    out.push(name.len() as u8);
    out.extend_from_slice(name);
    out.push(ty.len() as u8);
    out.extend_from_slice(ty);
    out.extend_from_slice(&(hash.len() as u16).to_le_bytes());
    out.extend_from_slice(hash);
    out.extend_from_slice(&(e.nonce.len() as u32).to_le_bytes()[..3]);
    out.extend_from_slice(&e.nonce);
    out.extend_from_slice(&(e.data.len() as u64).to_le_bytes());
    out.extend_from_slice(&e.data);
    out
}

struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(n).filter(|&e| e <= self.buf.len())?;
        let s = &self.buf[self.pos..end];
        self.pos = end;
        Some(s)
    }
    fn len(&mut self, width: usize) -> Option<usize> {
        let mut b = [0u8; 8];
        b[..width].copy_from_slice(self.take(width)?);
        usize::try_from(u64::from_le_bytes(b)).ok()
    }
    fn text(&mut self, width: usize) -> Option<String> {
        let n = self.len(width)?;
        String::from_utf8(self.take(n)?.to_vec()).ok()
    }
}

fn record(r: &mut Reader) -> Option<Entry> {
    // The log has no MAC: a name that would not pass as an entry name stops replay.
    let name = r.text(1)?;
    assert_safe_name(&name).ok()?;
    let data_type = r.text(1)?;
    let hash = r.text(2)?;
    let nonce_len = r.len(3)?;
    let nonce: [u8; 24] = r.take(nonce_len)?.try_into().ok()?;
    let data_len = r.len(8)?;
    let data = r.take(data_len)?.to_vec();
    Some(Entry {
        name,
        nonce,
        data,
        hash,
        data_type,
    })
}

/// Replays every complete record into `entries` (a later record for a name replaces the entry) and
/// returns how many. A crash can leave the last record torn, which is what a log is for, so the first
/// incomplete or malformed record ends replay and keeps what came before it.
pub fn replay(buf: &[u8], entries: &mut Vec<Entry>) -> usize {
    if buf.len() < 5 || &buf[..4] != MAGIC {
        return 0;
    }
    let mut r = Reader { buf, pos: 5 };
    let mut count = 0;
    while r.pos < buf.len() {
        let Some(e) = record(&mut r) else { break };
        match entries.iter_mut().find(|x| x.name == e.name) {
            Some(slot) => *slot = e,
            None => entries.push(e),
        }
        count += 1;
    }
    count
}
