//! Key schedule (SPEC.md §1–§3): Argon2id, optional scrypt chain, HKDF-Expand
//! over HMAC-SHA3-512, salt wrapping, per-entry and name keys, derived tokens.

use crate::aead;
use crate::error::{Error, Result};
use crate::util::random_array;
use hmac::{KeyInit, Mac, SimpleHmac};
use sha3::{Digest, Sha3_256, Sha3_512};
use zeroize::Zeroizing;

pub const ARGON2_MEMORY_STANDARD: u32 = 131_072;
pub const ARGON2_TIME_STANDARD: u32 = 6;
pub const ARGON2_MEMORY_HIGH: u32 = 524_288;
pub const ARGON2_TIME_HIGH: u32 = 8;
pub const ARGON2_MEMORY_PARANOID: u32 = 2_097_152;
pub const ARGON2_TIME_PARANOID: u32 = 16;
pub const ARGON2_HASH_LEN: usize = 96;
pub const ARGON2_HASH_LEN_V26: usize = 64;
pub const ARGON2_SALT_LEN: usize = 32;
pub const AEAD_KEY_LEN: usize = 32;
pub const HMAC_KEY_LEN: usize = 64;
pub const HMAC_KEY_LEN_V26: usize = 32;
pub const SCRYPT_N_DEFAULT: u64 = 1_048_576;
pub const SCRYPT_R_DEFAULT: u32 = 8;
pub const SCRYPT_P_DEFAULT: u32 = 4;
pub const MASTER_SECRET_LEN: usize = 96;

const ARGON2_MEMORY_MAX_KIB: u32 = ARGON2_MEMORY_PARANOID * 4;
const ARGON2_TIME_MAX: u32 = ARGON2_TIME_PARANOID * 4;
const ARGON2_PARALLELISM_MAX: u32 = 16;
const SCRYPT_N_MAX: u64 = SCRYPT_N_DEFAULT * 8;
const SCRYPT_R_MAX: u32 = 32;
const SCRYPT_P_MAX: u32 = 16;

/// What unlocks a file: a human passphrase (Argon2id) or a 96-byte random
/// master secret (keyless mode, HKDF only — SPEC.md §2).
#[derive(Clone, Copy)]
pub enum Secret<'a> {
    Passphrase(&'a str),
    Master(&'a [u8]),
}

impl Secret<'_> {
    fn check(&self) -> Result<()> {
        match self {
            Secret::Passphrase("") => Err(Error::AuthenticationFailed),
            Secret::Master(m) if m.len() != MASTER_SECRET_LEN => Err(Error::InvalidParam(format!(
                "master secret must be {MASTER_SECRET_LEN} bytes"
            ))),
            _ => Ok(()),
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct KdfParams {
    pub memory: u32,
    pub time: u32,
    pub parallelism: u32,
    pub hash_len: usize,
    pub kdf_chain: bool,
    pub scrypt_n: u64,
    pub scrypt_r: u32,
    pub scrypt_p: u32,
}

pub fn validate_argon2(memory: u32, time: u32, parallelism: u32) -> Result<()> {
    let bad = |n: &str| Error::InvalidParam(format!("{n} out-of-range"));
    if memory == 0 || memory > ARGON2_MEMORY_MAX_KIB {
        return Err(bad("argon2Memory"));
    }
    if time == 0 || time > ARGON2_TIME_MAX {
        return Err(bad("argon2Time"));
    }
    if parallelism == 0 || parallelism > ARGON2_PARALLELISM_MAX {
        return Err(bad("argon2Parallelism"));
    }
    Ok(())
}

pub fn validate_scrypt(n: u64, r: u32, p: u32) -> Result<()> {
    let bad = |x: &str| Error::InvalidParam(format!("{x} out-of-range"));
    if !(2..=SCRYPT_N_MAX).contains(&n) || !n.is_power_of_two() {
        return Err(bad("scryptN"));
    }
    if r == 0 || r > SCRYPT_R_MAX {
        return Err(bad("scryptR"));
    }
    if p == 0 || p > SCRYPT_P_MAX {
        return Err(bad("scryptP"));
    }
    Ok(())
}

pub fn hmac_sha3_512(key: &[u8], parts: &[&[u8]]) -> [u8; 64] {
    let mut m = <SimpleHmac<Sha3_512> as KeyInit>::new_from_slice(key)
        .expect("HMAC accepts any key length");
    for p in parts {
        m.update(p);
    }
    m.finalize().into_bytes().into()
}

pub fn hmac_sha3_256(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut m = <SimpleHmac<Sha3_256> as KeyInit>::new_from_slice(key)
        .expect("HMAC accepts any key length");
    for p in parts {
        m.update(p);
    }
    m.finalize().into_bytes().into()
}

/// RFC 5869 §2.3 Expand with HMAC-SHA3-512 (Extract is skipped: inputs are uniform).
pub fn hkdf_expand(prk: &[u8], info: &[u8], len: usize) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::with_capacity(len + 64));
    let mut prev: Vec<u8> = Vec::new();
    let mut ctr = 1u8;
    while out.len() < len {
        let block = hmac_sha3_512(prk, &[&prev, info, &[ctr]]);
        out.extend_from_slice(&block);
        prev = block.to_vec();
        ctr = ctr.wrapping_add(1);
    }
    out.truncate(len);
    out
}

/// Argon2id (or keyless HKDF) master of `hash_len` bytes.
pub fn derive_pbk(
    secret: Secret,
    salt: &[u8],
    memory: u32,
    time: u32,
    hash_len: usize,
    parallelism: u32,
) -> Result<Zeroizing<Vec<u8>>> {
    secret.check()?;
    if salt.len() < 16 {
        return Err(Error::InvalidParam("salt must be at least 16 bytes".into()));
    }
    match secret {
        Secret::Master(master) => {
            let info = format!("spd-keyless-pbk-v1:{}", hex::encode(salt));
            Ok(hkdf_expand(master, info.as_bytes(), hash_len))
        }
        Secret::Passphrase(pass) => {
            validate_argon2(memory, time, parallelism)?;
            let params = argon2::Params::new(memory, time, parallelism, Some(hash_len))
                .map_err(|e| Error::InvalidParam(format!("argon2: {e}")))?;
            let a =
                argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);
            let mut out = Zeroizing::new(vec![0u8; hash_len]);
            // Pepper and keyfile, when this process set them (key_material.rs); keyless skips them.
            let input = crate::key_material::mix_passcode(pass, salt);
            a.hash_password_into(&input, salt, &mut out)
                .map_err(|e| Error::InvalidParam(format!("argon2: {e}")))?;
            Ok(out)
        }
    }
}

/// `(aeadKey, macKey)`, both zeroed on drop.
pub type FileKeys = (Zeroizing<Vec<u8>>, Zeroizing<Vec<u8>>);

/// `(aeadKey, macKey)` for a file (SPEC.md §2).
pub fn derive_keys(
    secret: Secret,
    salt: &[u8],
    p: &KdfParams,
    mac_key_len: usize,
) -> Result<FileKeys> {
    let mut master = derive_pbk(secret, salt, p.memory, p.time, p.hash_len, p.parallelism)?;
    if p.kdf_chain {
        validate_scrypt(p.scrypt_n, p.scrypt_r, p.scrypt_p)?;
        let log_n = p.scrypt_n.trailing_zeros() as u8;
        let params = scrypt::Params::new(log_n, p.scrypt_r, p.scrypt_p)
            .map_err(|e| Error::InvalidParam(format!("scrypt: {e}")))?;
        let mut chain_salt = salt.to_vec();
        chain_salt.extend_from_slice(b"spd-kdf-chain-v1");
        let mut out = Zeroizing::new(vec![0u8; p.hash_len]);
        scrypt::scrypt(&master, &chain_salt, &params, &mut out)
            .map_err(|e| Error::InvalidParam(format!("scrypt: {e}")))?;
        master = out;
    }
    let aead_key = hkdf_expand(&master, b"spd-aead-key-v1", AEAD_KEY_LEN);
    let mac_key = hkdf_expand(&master, b"spd-mac-key-v1", mac_key_len);
    // Machine binding, when on, for every kind of file (key_material.rs).
    Ok((
        crate::key_material::bind(aead_key),
        crate::key_material::bind(mac_key),
    ))
}

pub struct WrappedSalt {
    pub encrypted_salt: Vec<u8>,
    pub salt_nonce: [u8; 24],
    pub wrap_salt: [u8; ARGON2_SALT_LEN],
}

/// Wraps the file salt under a separate Argon2id derivation (SPEC.md §3).
pub fn encrypt_salt(
    salt: &[u8],
    secret: Secret,
    memory: u32,
    time: u32,
    parallelism: u32,
) -> Result<WrappedSalt> {
    let wrap_salt = random_array::<ARGON2_SALT_LEN>();
    let pbk = derive_pbk(
        secret,
        &wrap_salt,
        memory,
        time,
        ARGON2_HASH_LEN,
        parallelism,
    )?;
    let salt_nonce = random_array::<24>();
    let encrypted_salt = aead::plain_encrypt(&pbk[..AEAD_KEY_LEN], &salt_nonce, salt, &[]);
    Ok(WrappedSalt {
        encrypted_salt,
        salt_nonce,
        wrap_salt,
    })
}

pub fn decrypt_salt(
    encrypted_salt: &[u8],
    salt_nonce: &[u8],
    wrap_salt: &[u8],
    secret: Secret,
    memory: u32,
    time: u32,
    parallelism: u32,
) -> Result<Zeroizing<Vec<u8>>> {
    let nonce: &[u8; 24] = salt_nonce
        .try_into()
        .map_err(|_| Error::AuthenticationFailed)?;
    let pbk = derive_pbk(
        secret,
        wrap_salt,
        memory,
        time,
        ARGON2_HASH_LEN,
        parallelism,
    )?;
    let salt = aead::plain_decrypt(&pbk[..AEAD_KEY_LEN], nonce, encrypted_salt, &[])?;
    Ok(Zeroizing::new(salt))
}

/// `HMAC(HMAC(key=name, msg=aeadKey), "spd-entry-v27" ‖ 0x01)[0..32]`.
pub fn derive_entry_key(aead_key: &[u8], name: &str) -> Zeroizing<[u8; 32]> {
    let prk = hmac_sha3_512(name.as_bytes(), &[aead_key]);
    let okm = hmac_sha3_512(&prk, &[b"spd-entry-v27", &[0x01]]);
    Zeroizing::new(okm[..32].try_into().unwrap())
}

/// `HMAC(HMAC(key=aeadKey, msg="spd-name-key-v1"), "expand" ‖ 0x01)[0..32]`.
pub fn derive_name_key(aead_key: &[u8]) -> Zeroizing<[u8; 32]> {
    let prk = hmac_sha3_512(aead_key, &[b"spd-name-key-v1"]);
    let okm = hmac_sha3_512(&prk, &[b"expand", &[0x01]]);
    Zeroizing::new(okm[..32].try_into().unwrap())
}

pub fn key_commitment(aead_key: &[u8]) -> String {
    hex::encode(hmac_sha3_256(aead_key, &[b"spd-key-commit-v1"]))
}

pub fn counter_hmac(mac_key: &[u8], counter: u64) -> String {
    hex::encode(hmac_sha3_256(
        mac_key,
        &[b"counter-v1", &counter.to_be_bytes()],
    ))
}

/// SHA3-256 Merkle root over hex leaf strings; odd node duplicated; empty → SHA3-256("").
pub fn merkle_root(leaves: &[String]) -> String {
    if leaves.is_empty() {
        return hex::encode(Sha3_256::digest(b""));
    }
    let mut level: Vec<String> = leaves.to_vec();
    while level.len() > 1 {
        level = level
            .chunks(2)
            .map(|pair| {
                let right = pair.get(1).unwrap_or(&pair[0]);
                hex::encode(Sha3_256::digest(format!("{}{}", pair[0], right).as_bytes()))
            })
            .collect();
    }
    level.remove(0)
}

/// `HMAC-SHA3-512(macKey, data ‖ contentType)`.
pub fn compute_mac(data: &[u8], mac_key: &[u8], content_type: &str) -> [u8; 64] {
    hmac_sha3_512(mac_key, &[data, content_type.as_bytes()])
}

pub const INDEX_TAG_BYTES: usize = 16;

/// Keyed 16-byte name tag for the binary index tail (SPEC.md §5).
pub fn index_name_tag(mac_key: &[u8], name: &str) -> [u8; INDEX_TAG_BYTES] {
    let h = hmac_sha3_256(&mac_key[..32], &[b"spd-index-name-v2", name.as_bytes()]);
    h[..INDEX_TAG_BYTES].try_into().unwrap()
}
