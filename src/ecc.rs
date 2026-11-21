//! Bit-rot resilience: a `<file>.ecc` sidecar of Reed-Solomon parity over the file's raw, already
//! encrypted bytes, as the TypeScript library's `internal/spd-ecc.ts` writes it, so a sidecar
//! either side wrote repairs on the other. Parity never touches plaintext and the `.spd` file itself
//! is unchanged (its offset index keeps working); the sidecar holds no secrets.
//!
//! Sidecar: `"SPDE"`, version 1, then the signed body — block size (u32 LE), data shards (u8), parity
//! shards (u8), original file size (u64 LE), a random 32-byte integrity key, and per block its length
//! (u32 LE), the SHA3-256 of each data shard, then each parity shard's SHA3-256 and bytes — and last an
//! HMAC-SHA3-256 of the signed body under that key. The key sits in the sidecar, so the HMAC catches
//! corruption, not forgery: [`repair_bit_rot`] only replaces a file whose repaired bytes pass the file's
//! own authentication.

use crate::Spd;
use crate::error::{Error, Result};
use crate::kdf::Secret;
use crate::reed_solomon;
use crate::util::{ct_eq, random_bytes};
use hmac::{KeyInit, Mac, SimpleHmac};
use sha3::{Digest, Sha3_256};
use std::path::{Path, PathBuf};

const MAGIC: &[u8; 4] = b"SPDE";
const VERSION: u8 = 1;
const HEADER: usize = 4 + 1 + 4 + 1 + 1 + 8 + 32;

/// Block size and shard counts. The defaults (64 KiB, 16 data + 4 parity) recover up to 4 rotten
/// shards of 4 KiB in any block.
#[derive(Clone, Copy, Debug)]
pub struct EccOptions {
    pub block_size: usize,
    pub data_shards: usize,
    pub parity_shards: usize,
}

impl Default for EccOptions {
    fn default() -> Self {
        EccOptions {
            block_size: 64 * 1024,
            data_shards: 16,
            parity_shards: 4,
        }
    }
}

#[derive(Debug, PartialEq)]
pub struct VerifyResult {
    pub ok: bool,
    /// The file is not the size the sidecar was built for: replaced, not rotted, so not repairable.
    pub size_mismatch: bool,
    pub corrupted_blocks: Vec<usize>,
    /// Corrupted blocks with more rotten data shards than there are parity shards.
    pub unrecoverable_blocks: Vec<usize>,
}

#[derive(Debug)]
pub struct RepairResult {
    /// Some block was repaired and none was beyond repair.
    pub repaired: bool,
    pub blocks_checked: usize,
    pub blocks_corrupted: usize,
    pub blocks_repaired: usize,
    pub unrecoverable_blocks: Vec<usize>,
    /// The whole file with its corrupted blocks rebuilt; None when any block was beyond repair.
    pub repaired_bytes: Option<Vec<u8>>,
}

fn sha3(data: &[u8]) -> [u8; 32] {
    Sha3_256::digest(data).into()
}

fn hmac(key: &[u8], body: &[u8]) -> [u8; 32] {
    let mut m = <SimpleHmac<Sha3_256> as KeyInit>::new_from_slice(key).expect("any key length");
    m.update(body);
    m.finalize().into_bytes().into()
}

/// `block` cut into `n` zero-padded shards of ceil(len / n) bytes (1 for an empty block).
fn split(block: &[u8], n: usize) -> (Vec<Vec<u8>>, usize) {
    let len = block.len().div_ceil(n).max(1);
    let shards = (0..n)
        .map(|i| {
            let mut s = vec![0u8; len];
            let (start, end) = ((i * len).min(block.len()), ((i + 1) * len).min(block.len()));
            s[..end - start].copy_from_slice(&block[start..end]);
            s
        })
        .collect();
    (shards, len)
}

/// The parity sidecar for `file`.
pub fn build_sidecar(file: &[u8], o: EccOptions) -> Result<Vec<u8>> {
    if o.data_shards < 1 || o.parity_shards < 1 || o.data_shards + o.parity_shards > 255 {
        return Err(Error::InvalidParam(
            "spd-ecc: data and parity shards must both be >= 1, at most 255 in all".into(),
        ));
    }
    if o.block_size < o.data_shards || o.block_size > u32::MAX as usize {
        return Err(Error::InvalidParam(
            "spd-ecc: blockSize must be >= dataShards and fit in 32 bits".into(),
        ));
    }
    let blocks = file.len().div_ceil(o.block_size).max(1);
    let mut body = Vec::new();
    body.extend_from_slice(&(o.block_size as u32).to_le_bytes());
    body.push(o.data_shards as u8);
    body.push(o.parity_shards as u8);
    body.extend_from_slice(&(file.len() as u64).to_le_bytes());
    let key = random_bytes(32);
    body.extend_from_slice(&key);
    for b in 0..blocks {
        let block =
            &file[(b * o.block_size).min(file.len())..((b + 1) * o.block_size).min(file.len())];
        let (shards, _) = split(block, o.data_shards);
        let parity = reed_solomon::encode(&shards, o.parity_shards)?;
        body.extend_from_slice(&(block.len() as u32).to_le_bytes());
        for s in &shards {
            body.extend_from_slice(&sha3(s));
        }
        for p in &parity {
            body.extend_from_slice(&sha3(p));
            body.extend_from_slice(p);
        }
    }
    let mac = hmac(&key, &body);
    let mut out = Vec::with_capacity(5 + body.len() + 32);
    out.extend_from_slice(MAGIC);
    out.push(VERSION);
    out.extend_from_slice(&body);
    out.extend_from_slice(&mac);
    Ok(out)
}

struct Block<'a> {
    len: usize,
    data_sums: Vec<&'a [u8]>,
    parity_sums: Vec<&'a [u8]>,
    parity: Vec<&'a [u8]>,
}

struct Parsed<'a> {
    block_size: usize,
    data_shards: usize,
    parity_shards: usize,
    file_size: u64,
    blocks: Vec<Block<'a>>,
}

fn bad(m: &str) -> Error {
    Error::Format(format!("spd-ecc: {m}"))
}

fn parse(sc: &[u8]) -> Result<Parsed<'_>> {
    if sc.len() < HEADER + 32 {
        return Err(bad("parity file is too short / corrupt"));
    }
    if &sc[..4] != MAGIC {
        return Err(bad("not a valid .ecc parity file (bad magic)"));
    }
    if sc[4] != VERSION {
        return Err(bad(&format!("unsupported parity file version {}", sc[4])));
    }
    let block_size = u32::from_le_bytes(sc[5..9].try_into().unwrap()) as usize;
    let (data_shards, parity_shards) = (sc[9] as usize, sc[10] as usize);
    let file_size = u64::from_le_bytes(sc[11..19].try_into().unwrap());
    let key = &sc[19..51];
    // TypeScript keeps sizes below 2^53 (Number.isSafeInteger).
    if block_size == 0 || data_shards == 0 || parity_shards == 0 || file_size > (1u64 << 53) - 1 {
        return Err(bad("parity file header is invalid"));
    }
    let mac_at = sc.len() - 32;
    if !ct_eq(&hmac(key, &sc[5..mac_at]), &sc[mac_at..]) {
        return Err(bad(
            "parity file integrity check failed — .ecc sidecar itself is corrupted",
        ));
    }
    let count = (file_size.div_ceil(block_size as u64)).max(1);
    let mut at = HEADER;
    let mut take = |n: usize| -> Result<&[u8]> {
        if at + n > mac_at {
            return Err(bad("parity file is truncated"));
        }
        at += n;
        Ok(&sc[at - n..at])
    };
    let mut blocks = Vec::new();
    for _ in 0..count {
        let len = u32::from_le_bytes(take(4)?.try_into().unwrap()) as usize;
        if len > block_size {
            return Err(bad("parity block record is invalid"));
        }
        let shard_len = len.max(1).div_ceil(data_shards);
        let data_sums = (0..data_shards)
            .map(|_| take(32))
            .collect::<Result<Vec<_>>>()?;
        let (mut parity_sums, mut parity) = (Vec::new(), Vec::new());
        for _ in 0..parity_shards {
            parity_sums.push(take(32)?);
            parity.push(take(shard_len)?);
        }
        blocks.push(Block {
            len,
            data_sums,
            parity_sums,
            parity,
        });
    }
    Ok(Parsed {
        block_size,
        data_shards,
        parity_shards,
        file_size,
        blocks,
    })
}

fn block_of<'a>(file: &'a [u8], p: &Parsed, b: usize) -> &'a [u8] {
    let start = (b * p.block_size).min(file.len());
    &file[start..(start + p.blocks[b].len).min(file.len())]
}

/// Checks `file` against `sidecar` without changing anything.
pub fn verify(file: &[u8], sidecar: &[u8]) -> Result<VerifyResult> {
    let p = parse(sidecar)?;
    if file.len() as u64 != p.file_size {
        return Ok(VerifyResult {
            ok: false,
            size_mismatch: true,
            corrupted_blocks: vec![],
            unrecoverable_blocks: vec![],
        });
    }
    let (mut corrupted, mut unrecoverable) = (Vec::new(), Vec::new());
    for b in 0..p.blocks.len() {
        let (shards, _) = split(block_of(file, &p, b), p.data_shards);
        let bad = shards
            .iter()
            .zip(&p.blocks[b].data_sums)
            .filter(|(s, sum)| !ct_eq(&sha3(s), sum))
            .count();
        if bad > 0 {
            corrupted.push(b);
            if bad > p.parity_shards {
                unrecoverable.push(b);
            }
        }
    }
    Ok(VerifyResult {
        ok: corrupted.is_empty(),
        size_mismatch: false,
        corrupted_blocks: corrupted,
        unrecoverable_blocks: unrecoverable,
    })
}

/// Rebuilds the corrupted blocks of `file` from `sidecar`, copying everything else through. A rebuilt
/// block is kept only when it reproduces every data shard checksum.
pub fn repair(file: &[u8], sidecar: &[u8]) -> Result<RepairResult> {
    let p = parse(sidecar)?;
    if file.len() as u64 != p.file_size {
        return Err(Error::InvalidParam(format!(
            "spd-ecc: file size ({}) does not match the size the parity file was built for ({}) — the file was likely replaced, not just bit-rotted. Cannot repair.",
            file.len(),
            p.file_size
        )));
    }
    let mut out = file.to_vec();
    let (mut corrupted, mut repaired, mut unrecoverable) = (0, 0, Vec::new());
    for (b, rec) in p.blocks.iter().enumerate() {
        let (shards, _) = split(block_of(file, &p, b), p.data_shards);
        let bad: Vec<usize> = (0..p.data_shards)
            .filter(|&i| !ct_eq(&sha3(&shards[i]), rec.data_sums[i]))
            .collect();
        if bad.is_empty() {
            continue;
        }
        corrupted += 1;
        // A rotten parity shard is just left out, as long as enough others survive.
        let mut idx = Vec::new();
        let mut surv: Vec<&[u8]> = Vec::new();
        for (i, s) in shards.iter().enumerate().filter(|(i, _)| !bad.contains(i)) {
            idx.push(i);
            surv.push(s);
        }
        for i in (0..p.parity_shards).filter(|&i| ct_eq(&sha3(rec.parity[i]), rec.parity_sums[i])) {
            idx.push(p.data_shards + i);
            surv.push(rec.parity[i]);
        }
        if idx.len() < p.data_shards {
            unrecoverable.push(b);
            continue;
        }
        let rebuilt: Vec<u8> =
            reed_solomon::reconstruct(p.data_shards, p.parity_shards, &idx, &surv)?.concat();
        let rebuilt = &rebuilt[..rec.len];
        let (check, _) = split(rebuilt, p.data_shards);
        if check
            .iter()
            .zip(&rec.data_sums)
            .any(|(s, sum)| !ct_eq(&sha3(s), sum))
        {
            unrecoverable.push(b);
            continue;
        }
        let start = b * p.block_size;
        out[start..start + rec.len].copy_from_slice(rebuilt);
        repaired += 1;
    }
    let whole = unrecoverable.is_empty();
    Ok(RepairResult {
        repaired: repaired > 0 && whole,
        blocks_checked: p.blocks.len(),
        blocks_corrupted: corrupted,
        blocks_repaired: repaired,
        unrecoverable_blocks: unrecoverable,
        repaired_bytes: whole.then_some(out),
    })
}

fn ecc_path(path: &Path) -> PathBuf {
    let mut s = path.as_os_str().to_owned();
    s.push(".ecc");
    PathBuf::from(s)
}

fn sibling(path: &Path, suffix: &str) -> PathBuf {
    let mut s = path.as_os_str().to_owned();
    s.push(suffix);
    PathBuf::from(s)
}

fn write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write;
    #[cfg(unix)]
    use std::os::unix::fs::OpenOptionsExt;
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create(true).truncate(true);
    #[cfg(unix)]
    o.mode(0o600);
    let mut f = o.open(path)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    Ok(())
}

/// Writes `<path>.ecc` for the file at `path` (TS `SPD.writeParityFile`). Needs no secret.
pub fn write_parity_file(path: impl AsRef<Path>, o: EccOptions) -> Result<()> {
    let path = path.as_ref();
    let sidecar = build_sidecar(&std::fs::read(path)?, o)?;
    let tmp = sibling(path, ".ecc.tmp");
    write_private(&tmp, &sidecar)?;
    std::fs::rename(&tmp, ecc_path(path))?;
    Ok(())
}

/// What [`repair_bit_rot`] did.
#[derive(Debug)]
pub struct BitRotRepair {
    pub result: RepairResult,
    /// Where the repaired file went: `path` itself when it authenticated with the given secret,
    /// `<path>.repaired` when no secret was given. None when nothing was repaired.
    pub repaired_path: Option<PathBuf>,
    /// The repaired bytes passed the file's own authentication.
    pub verified: bool,
}

/// Checks `path` against `<path>.ecc` and repairs rotten blocks (TS `SPD.repairBitRot`). The sidecar
/// is integrity-checked but not authenticated, so a forged one could "repair" the file into other
/// bytes: the original is replaced only when the repaired file opens with `secret`; without one the
/// repair is written beside it as `<path>.repaired`.
pub fn repair_bit_rot(path: impl AsRef<Path>, secret: Option<Secret>) -> Result<BitRotRepair> {
    let path = path.as_ref();
    // Held while the file is read and replaced, so a save in another process cannot land in between.
    let _lock = crate::lock::acquire(path, crate::lock::DEFAULT_TIMEOUT)?;
    let ecc = ecc_path(path);
    if !ecc.exists() {
        return Err(Error::InvalidParam(format!(
            "repairBitRot: no parity sidecar found at {} — call write_parity_file() first.",
            ecc.display()
        )));
    }
    let (file, sidecar) = (std::fs::read(path)?, std::fs::read(&ecc)?);
    let check = verify(&file, &sidecar)?;
    if check.size_mismatch {
        return Err(Error::InvalidParam(format!(
            "repairBitRot: {} size no longer matches its .ecc sidecar — the file was replaced, not just bit-rotted. Cannot repair.",
            path.display()
        )));
    }
    let nothing = |blocks_checked| RepairResult {
        repaired: false,
        blocks_checked,
        blocks_corrupted: 0,
        blocks_repaired: 0,
        unrecoverable_blocks: vec![],
        repaired_bytes: None,
    };
    if check.ok {
        return Ok(BitRotRepair {
            result: nothing(0),
            repaired_path: None,
            verified: false,
        });
    }
    let mut result = repair(&file, &sidecar)?;
    let (mut repaired_path, mut verified) = (None, false);
    if let (true, Some(bytes)) = (result.repaired, result.repaired_bytes.take()) {
        let tmp = sibling(
            path,
            &format!(
                ".repair-{}-{}.tmp",
                std::process::id(),
                hex::encode(random_bytes(6))
            ),
        );
        write_private(&tmp, &bytes)?;
        match secret {
            Some(s) => {
                if Spd::from_bytes(&bytes, s, None).is_err() {
                    let _ = std::fs::remove_file(&tmp);
                    return Err(Error::AuthenticationFailed);
                }
                std::fs::rename(&tmp, path)?;
                repaired_path = Some(path.to_path_buf());
                verified = true;
            }
            None => {
                let to = sibling(path, ".repaired");
                std::fs::rename(&tmp, &to)?;
                repaired_path = Some(to);
            }
        }
        result.repaired_bytes = Some(bytes);
    }
    Ok(BitRotRepair {
        result,
        repaired_path,
        verified,
    })
}

/// [`Spd::load_file`], after a repair pass when `<path>.ecc` exists (TS `loadFromFile(..., { autoRepair })`).
/// A failed repair is ignored; the load then reports the real problem.
pub fn load_file_auto_repair(
    path: impl AsRef<Path>,
    secret: Secret,
    verify_key: Option<&[u8]>,
) -> Result<Spd> {
    let path = path.as_ref();
    if ecc_path(path).exists() {
        let _ = repair_bit_rot(path, Some(secret));
    }
    Spd::load_file(path, secret, verify_key)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn data(n: usize) -> Vec<u8> {
        (0..n).map(|i| (i * 131 % 251) as u8).collect()
    }

    #[test]
    fn intact_file_verifies_and_needs_no_repair() {
        for n in [0, 1, 15, 16, 4096, 65536, 65537, 200_000] {
            let f = data(n);
            let sc = build_sidecar(&f, EccOptions::default()).unwrap();
            let v = verify(&f, &sc).unwrap();
            assert!(v.ok && !v.size_mismatch, "n={n}");
            let r = repair(&f, &sc).unwrap();
            assert_eq!((r.repaired, r.blocks_corrupted), (false, 0));
            assert_eq!(r.repaired_bytes.as_deref(), Some(&f[..]));
        }
    }

    #[test]
    fn repairs_up_to_the_parity_budget_per_block_and_not_beyond() {
        let f = data(200_000);
        let sc = build_sidecar(&f, EccOptions::default()).unwrap();
        // 4 whole shards (4 KiB each) rotten in block 0, one byte in block 2: repairable.
        let mut bad = f.clone();
        for s in [0, 3, 7, 15] {
            for x in &mut bad[s * 4096..s * 4096 + 4096] {
                *x ^= 0xa5;
            }
        }
        bad[2 * 65536 + 10] ^= 1;
        let v = verify(&bad, &sc).unwrap();
        assert_eq!(
            (v.corrupted_blocks, v.unrecoverable_blocks),
            (vec![0, 2], vec![])
        );
        let r = repair(&bad, &sc).unwrap();
        assert!(r.repaired);
        assert_eq!((r.blocks_corrupted, r.blocks_repaired), (2, 2));
        assert_eq!(r.repaired_bytes.unwrap(), f);
        // A fifth rotten shard in block 0 is past the budget.
        bad[4 * 4096] ^= 1;
        let r = repair(&bad, &sc).unwrap();
        assert!(!r.repaired && r.repaired_bytes.is_none());
        assert_eq!(r.unrecoverable_blocks, vec![0]);
    }

    #[test]
    fn rejects_a_corrupted_sidecar_and_a_replaced_file() {
        let f = data(1000);
        let mut sc = build_sidecar(&f, EccOptions::default()).unwrap();
        assert!(verify(&data(999), &sc).unwrap().size_mismatch);
        assert!(repair(&data(999), &sc).is_err());
        let last = sc.len() - 40;
        sc[last] ^= 1;
        assert!(matches!(verify(&f, &sc), Err(Error::Format(m)) if m.contains("integrity")));
    }
}
