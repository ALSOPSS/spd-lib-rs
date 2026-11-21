//! The `Spd` container: entries, key material and the two on-disk formats
//! (SPEC.md §4–§7). Files written here open in the TypeScript `spd-lib`
//! package and vice versa.

use crate::aead;
use crate::error::{Error, Result};
use crate::kdf::{self, KdfParams, Secret};
use crate::lock;
use crate::signature;
use crate::util::{
    b64_decode, b64_encode, ct_eq, json_byte_array, json_bytes, random_array, random_bytes,
    zlib_deflate, zlib_inflate, zlib_inflate_prefix,
};
use crate::value::{self, Value};
use serde_json::{Map, Value as Json, json};
use sha2::{Sha256, Sha512};
use sha3::{Digest, Sha3_256, Sha3_512};
use unicode_normalization::UnicodeNormalization;
use zeroize::Zeroizing;

pub const SPD_VERSION: u64 = 29;
const SPD_VERSION_MIN: u64 = 26;
const COMPRESS_PAD_BLOCK: usize = 256;
const MAX_NAME_BYTES: usize = 255;
const DECOY_VALUE_MARKER: &str = "\u{0}spd-decoy\u{0}";
const SPDY_MAGIC: &[u8; 4] = b"SPDy";
/// Cap on inflating untrusted containers before authentication (1 GiB, like the TS default).
pub const MAX_INFLATE_BYTES: u64 = 1 << 30;

/// Argon2id cost profile for new files. `High` is the default.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyProfile {
    Standard,
    High,
    Paranoid,
}

impl KeyProfile {
    fn params(self) -> (u32, u32) {
        match self {
            KeyProfile::Standard => (kdf::ARGON2_MEMORY_STANDARD, kdf::ARGON2_TIME_STANDARD),
            KeyProfile::High => (kdf::ARGON2_MEMORY_HIGH, kdf::ARGON2_TIME_HIGH),
            KeyProfile::Paranoid => (kdf::ARGON2_MEMORY_PARANOID, kdf::ARGON2_TIME_PARANOID),
        }
    }
    fn name(self) -> &'static str {
        match self {
            KeyProfile::Standard => "standard",
            KeyProfile::High => "high",
            KeyProfile::Paranoid => "paranoid",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HashAlgorithm {
    Sha3_512,
    Sha3_256,
    Sha256,
    Sha512,
}

impl HashAlgorithm {
    fn parse(s: &str) -> Result<Self> {
        Ok(match s {
            "sha3-512" => Self::Sha3_512,
            "sha3-256" => Self::Sha3_256,
            "sha256" => Self::Sha256,
            "sha512" => Self::Sha512,
            other => return Err(Error::Format(format!("unsupported hashAlgorithm {other}"))),
        })
    }
    fn name(self) -> &'static str {
        match self {
            Self::Sha3_512 => "sha3-512",
            Self::Sha3_256 => "sha3-256",
            Self::Sha256 => "sha256",
            Self::Sha512 => "sha512",
        }
    }
    fn hex(self, data: &[u8]) -> String {
        match self {
            Self::Sha3_512 => hex::encode(Sha3_512::digest(data)),
            Self::Sha3_256 => hex::encode(Sha3_256::digest(data)),
            Self::Sha256 => hex::encode(Sha256::digest(data)),
            Self::Sha512 => hex::encode(Sha512::digest(data)),
        }
    }
}

/// One encrypted entry exactly as stored.
#[derive(Clone, Debug)]
pub struct Entry {
    pub name: String,
    pub nonce: [u8; 24],
    pub data: Vec<u8>,
    pub hash: String,
    pub data_type: String,
}

struct Keys {
    aead: Zeroizing<Vec<u8>>,
    mac: Zeroizing<Vec<u8>>,
    salt: Zeroizing<Vec<u8>>,
}

/// Parameters a reader needs from a file's metadata before it can unlock it.
struct FileMeta {
    version: u64,
    hash: HashAlgorithm,
    kdf: KdfParams,
    mac_key_len: usize,
    wrap: (u32, u32, u32),
    encrypted_salt: Vec<u8>,
    salt_nonce: Vec<u8>,
    wrap_salt: Vec<u8>,
    write_counter: u64,
    key_commitment: Option<String>,
    counter_hmac: Option<String>,
    file_signature: Option<Vec<u8>>,
    keyless: bool,
}

fn meta_u64(m: &Map<String, Json>, k: &str) -> Result<Option<u64>> {
    match m.get(k) {
        None | Some(Json::Null) => Ok(None),
        Some(v) => v
            .as_u64()
            .map(Some)
            .ok_or_else(|| Error::Format(format!("{k} must be a non-negative integer"))),
    }
}

fn meta_u32(m: &Map<String, Json>, k: &str, default: u32) -> Result<u32> {
    Ok(match meta_u64(m, k)? {
        Some(v) => {
            u32::try_from(v).map_err(|_| Error::InvalidParam(format!("{k} out-of-range")))?
        }
        None => default,
    })
}

fn meta_bytes(m: &Map<String, Json>, k: &str) -> Result<Vec<u8>> {
    json_bytes(
        m.get(k)
            .ok_or_else(|| Error::Format(format!("missing {k}")))?,
    )
}

fn parse_meta(m: &Map<String, Json>) -> Result<FileMeta> {
    let version = meta_u64(m, "version")?.ok_or_else(|| Error::Format("missing version".into()))?;
    if !(SPD_VERSION_MIN..=SPD_VERSION).contains(&version) {
        return Err(Error::UnsupportedVersion(version));
    }
    let (hash_len, mac_key_len) = if version >= 27 {
        (kdf::ARGON2_HASH_LEN, kdf::HMAC_KEY_LEN)
    } else {
        (kdf::ARGON2_HASH_LEN_V26, kdf::HMAC_KEY_LEN_V26)
    };
    let hash = HashAlgorithm::parse(
        m.get("hashAlgorithm")
            .and_then(Json::as_str)
            .unwrap_or("sha3-512"),
    )?;
    let kdf_chain = m.get("kdfChain").and_then(Json::as_bool).unwrap_or(false);
    let kdf = KdfParams {
        memory: meta_u32(m, "argon2Memory", kdf::ARGON2_MEMORY_HIGH)?,
        time: meta_u32(m, "argon2Time", kdf::ARGON2_TIME_HIGH)?,
        parallelism: meta_u32(m, "argon2Parallelism", 1)?,
        hash_len,
        kdf_chain,
        scrypt_n: meta_u64(m, "scryptN")?.unwrap_or(kdf::SCRYPT_N_DEFAULT),
        scrypt_r: meta_u32(m, "scryptR", kdf::SCRYPT_R_DEFAULT)?,
        scrypt_p: meta_u32(m, "scryptP", kdf::SCRYPT_P_DEFAULT)?,
    };
    let wrap = (
        meta_u32(m, "wrapArgon2Memory", kdf::ARGON2_MEMORY_STANDARD)?,
        meta_u32(m, "wrapArgon2Time", kdf::ARGON2_TIME_STANDARD)?,
        meta_u32(m, "wrapArgon2Parallelism", 1)?,
    );
    // Validate everything file-supplied BEFORE any derivation (SPEC.md §3).
    kdf::validate_argon2(wrap.0, wrap.1, wrap.2)?;
    kdf::validate_argon2(kdf.memory, kdf.time, kdf.parallelism)?;
    if kdf_chain {
        kdf::validate_scrypt(kdf.scrypt_n, kdf.scrypt_r, kdf.scrypt_p)?;
    }
    Ok(FileMeta {
        version,
        hash,
        kdf,
        mac_key_len,
        wrap,
        encrypted_salt: meta_bytes(m, "encryptedSalt")?,
        salt_nonce: meta_bytes(m, "saltNonce")?,
        wrap_salt: meta_bytes(m, "wrapSalt")?,
        write_counter: meta_u64(m, "writeCounter")?.unwrap_or(0),
        key_commitment: m
            .get("keyCommitment")
            .and_then(Json::as_str)
            .map(str::to_owned),
        counter_hmac: m
            .get("counterHMAC")
            .and_then(Json::as_str)
            .map(str::to_owned),
        file_signature: match m.get("fileSignature") {
            Some(v) => Some(json_bytes(v)?),
            None => None,
        },
        keyless: m
            .get("keylessMode")
            .and_then(Json::as_bool)
            .unwrap_or(false),
    })
}

/// Unlocks a file's keys from its metadata and checks the derived tokens.
fn unlock(fm: &FileMeta, secret: Secret) -> Result<Keys> {
    let salt = kdf::decrypt_salt(
        &fm.encrypted_salt,
        &fm.salt_nonce,
        &fm.wrap_salt,
        secret,
        fm.wrap.0,
        fm.wrap.1,
        fm.wrap.2,
    )?;
    let (aead_key, mac_key) = kdf::derive_keys(secret, &salt, &fm.kdf, fm.mac_key_len)?;
    Ok(Keys {
        aead: aead_key,
        mac: mac_key,
        salt,
    })
}

fn check_tokens(fm: &FileMeta, keys: &Keys) -> Result<()> {
    if let Some(c) = &fm.key_commitment
        && !ct_eq(
            &hex::decode(c).map_err(|_| Error::AuthenticationFailed)?,
            &hex::decode(kdf::key_commitment(&keys.aead)).unwrap(),
        )
    {
        return Err(Error::AuthenticationFailed);
    }
    if let Some(c) = &fm.counter_hmac
        && !ct_eq(
            &hex::decode(c).map_err(|_| Error::AuthenticationFailed)?,
            &hex::decode(kdf::counter_hmac(&keys.mac, fm.write_counter)).unwrap(),
        )
    {
        return Err(Error::AuthenticationFailed);
    }
    Ok(())
}

/// Verifies `meta.fileSignature` against the MAC computed with the field absent.
fn check_signature(
    fm: &FileMeta,
    verify_key: Option<&[u8]>,
    mac_without_sig: impl FnOnce() -> [u8; 64],
) -> Result<()> {
    match (verify_key, &fm.file_signature) {
        (None, _) => Ok(()),
        (Some(_), None) => Err(Error::AuthenticationFailed),
        (Some(vk), Some(sig)) => {
            if signature::verify_file_mac(sig, &mac_without_sig(), vk) {
                Ok(())
            } else {
                Err(Error::AuthenticationFailed)
            }
        }
    }
}

/// Plaintext length prefix + random padding to a 256-byte multiple (SPEC.md §4).
fn pad(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() + 4 + COMPRESS_PAD_BLOCK);
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out.extend_from_slice(data);
    let rem = out.len() % COMPRESS_PAD_BLOCK;
    if rem != 0 {
        out.extend_from_slice(&random_bytes(COMPRESS_PAD_BLOCK - rem));
    }
    out
}

fn unpad(data: &[u8]) -> Result<&[u8]> {
    if data.len() < 4 {
        return Err(Error::AuthenticationFailed);
    }
    let len = u32::from_le_bytes(data[..4].try_into().unwrap()) as usize;
    data.get(4..4 + len).ok_or(Error::AuthenticationFailed)
}

/// Sanitizes an entry name the way the TypeScript library does: NFKC, trim,
/// lowercase, then every UTF-16 code unit outside `[a-z0-9_-]` becomes `_`.
pub fn sanitize_name(name: &str) -> Result<String> {
    let normalized: String = name.nfkc().collect::<String>().trim().to_lowercase();
    let mut out = String::with_capacity(normalized.len());
    for c in normalized.chars() {
        if c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-' {
            out.push(c);
        } else {
            out.push('_');
            if c.len_utf16() == 2 {
                out.push('_');
            }
        }
    }
    if out.is_empty() {
        return Err(Error::InvalidParam("entry name must not be empty".into()));
    }
    if out.len() > MAX_NAME_BYTES {
        return Err(Error::InvalidParam(format!(
            "Entry name too long after sanitization: {} bytes (max {MAX_NAME_BYTES}).",
            out.len()
        )));
    }
    Ok(out)
}

pub(crate) fn assert_safe_name(name: &str) -> Result<&str> {
    let ok = !name.is_empty()
        && name.len() <= MAX_NAME_BYTES
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-');
    if ok {
        Ok(name)
    } else {
        Err(Error::AuthenticationFailed)
    }
}

fn encrypt_name(name: &str, name_key: &[u8]) -> Vec<u8> {
    let nonce = random_array::<24>();
    let mut out = nonce.to_vec();
    out.extend_from_slice(&aead::cmt4_encrypt(name_key, &nonce, name.as_bytes(), &[]));
    out
}

fn decrypt_name(enc: &[u8], name_key: &[u8]) -> Result<String> {
    if enc.len() <= 24 {
        return Err(Error::AuthenticationFailed);
    }
    let nonce: [u8; 24] = enc[..24].try_into().unwrap();
    let pt = aead::cmt4_decrypt(name_key, &nonce, &enc[24..], &[])?;
    let s = String::from_utf8(pt).map_err(|_| Error::AuthenticationFailed)?;
    assert_safe_name(&s)?;
    Ok(s)
}

/// An SPD container.
pub struct Spd {
    entries: Vec<Entry>,
    keys: Option<Keys>,
    master: Option<Zeroizing<Vec<u8>>>,
    profile: KeyProfile,
    argon2_memory: u32,
    argon2_time: u32,
    argon2_parallelism: u32,
    kdf_chain: Option<bool>,
    scrypt: (u64, u32, u32),
    wrap: (u32, u32, u32),
    hash: HashAlgorithm,
    write_counter: u64,
    file_version: u64,
    compression_level: u32,
    wal: Option<std::path::PathBuf>,
}

impl std::fmt::Debug for Spd {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Spd")
            .field("entries", &self.entries.len())
            .field("keyless", &self.master.is_some())
            .field("profile", &self.profile)
            .field("version", &self.file_version)
            .finish_non_exhaustive()
    }
}

impl Default for Spd {
    fn default() -> Self {
        Self::new()
    }
}

impl Spd {
    /// Empty container with the `High` profile (Argon2id 512 MiB / 8 passes).
    pub fn new() -> Self {
        Self::with_profile(KeyProfile::High)
    }

    pub fn with_profile(profile: KeyProfile) -> Self {
        let (m, t) = profile.params();
        Spd {
            entries: Vec::new(),
            keys: None,
            master: None,
            profile,
            argon2_memory: m,
            argon2_time: t,
            argon2_parallelism: 4,
            kdf_chain: None,
            scrypt: (
                kdf::SCRYPT_N_DEFAULT,
                kdf::SCRYPT_R_DEFAULT,
                kdf::SCRYPT_P_DEFAULT,
            ),
            wrap: (kdf::ARGON2_MEMORY_STANDARD, kdf::ARGON2_TIME_STANDARD, 1),
            hash: HashAlgorithm::Sha3_512,
            write_counter: 0,
            file_version: SPD_VERSION,
            compression_level: 6,
            wal: None,
        }
    }

    pub fn set_key_profile(&mut self, profile: KeyProfile) {
        self.profile = profile;
        (self.argon2_memory, self.argon2_time) = profile.params();
    }

    /// Argon2id lanes for the main key (default 4).
    pub fn set_argon2_parallelism(&mut self, lanes: u32) -> Result<()> {
        kdf::validate_argon2(self.argon2_memory, self.argon2_time, lanes)?;
        self.argon2_parallelism = lanes;
        Ok(())
    }

    /// Argon2id parameters for the salt-wrap derivation (default 128 MiB / 6 / 1 lane).
    pub fn set_wrap_key_params(&mut self, memory: u32, time: u32, parallelism: u32) -> Result<()> {
        kdf::validate_argon2(memory, time, parallelism)?;
        self.wrap = (memory, time, parallelism);
        Ok(())
    }

    /// Chain scrypt after Argon2id (on by default only for `Paranoid`).
    pub fn enable_kdf_chain(&mut self, n: u64, r: u32, p: u32) -> Result<()> {
        kdf::validate_scrypt(n, r, p)?;
        self.kdf_chain = Some(true);
        self.scrypt = (n, r, p);
        Ok(())
    }

    pub fn disable_kdf_chain(&mut self) {
        self.kdf_chain = Some(false);
    }

    pub fn set_hash(&mut self, hash: HashAlgorithm) {
        self.hash = hash;
    }

    /// zlib level 1–9 (default 6).
    pub fn set_compression_level(&mut self, level: u32) {
        self.compression_level = level.clamp(1, 9);
    }

    pub fn write_counter(&self) -> u64 {
        self.write_counter
    }
    pub fn is_keyless(&self) -> bool {
        self.master.is_some()
    }
    pub fn entry_names(&self) -> impl Iterator<Item = &str> {
        self.entries.iter().map(|e| e.name.as_str())
    }
    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }

    fn kdf_params(&self) -> KdfParams {
        KdfParams {
            memory: self.argon2_memory,
            time: self.argon2_time,
            parallelism: self.argon2_parallelism,
            hash_len: kdf::ARGON2_HASH_LEN,
            kdf_chain: self
                .kdf_chain
                .unwrap_or(self.profile == KeyProfile::Paranoid),
            scrypt_n: self.scrypt.0,
            scrypt_r: self.scrypt.1,
            scrypt_p: self.scrypt.2,
        }
    }

    fn install_keys(&mut self, secret: Secret) -> Result<()> {
        let salt = Zeroizing::new(random_bytes(kdf::ARGON2_SALT_LEN));
        let (aead_key, mac_key) =
            kdf::derive_keys(secret, &salt, &self.kdf_params(), kdf::HMAC_KEY_LEN)?;
        self.keys = Some(Keys {
            aead: aead_key,
            mac: mac_key,
            salt,
        });
        Ok(())
    }

    /// Derives fresh keys from a passphrase (Argon2id). Call before `add`. Refuses a weak passphrase
    /// (see [`crate::passphrase::check_passphrase_strength`]), as TypeScript's `setPassKey` does.
    pub fn set_passkey(&mut self, passcode: &str) -> Result<()> {
        crate::passphrase::check_passphrase_strength(passcode)?;
        self.master = None;
        self.install_keys(Secret::Passphrase(passcode))
    }

    /// Keyless mode: a 96-byte random master secret replaces Argon2id. The
    /// secret is kept so `save_*`/`to_*` accept `Secret::Passphrase("")`.
    pub fn set_random_key(&mut self, master: &[u8]) -> Result<()> {
        Secret::Master(master).check_public()?;
        self.install_keys(Secret::Master(master))?;
        self.master = Some(Zeroizing::new(master.to_vec()));
        Ok(())
    }

    pub fn generate_random_key() -> Zeroizing<Vec<u8>> {
        Zeroizing::new(random_bytes(kdf::MASTER_SECRET_LEN))
    }

    /// Keyless mode from a 96-byte keyfile, which is then the whole credential (TS `setKeyfileOnly`).
    /// Not the 64-byte keyfile of [`crate::key_material::load_keyfile`], which supplements a passphrase.
    pub fn set_keyfile_only(&mut self, path: impl AsRef<std::path::Path>) -> Result<()> {
        let path = path.as_ref();
        let bytes = Zeroizing::new(std::fs::read(path)?);
        if bytes.len() != kdf::MASTER_SECRET_LEN {
            return Err(Error::InvalidParam(format!(
                "setKeyfileOnly: keyfile at {} must be exactly {} bytes (got {}); make one with generate_keyfile_only()",
                path.display(),
                kdf::MASTER_SECRET_LEN,
                bytes.len()
            )));
        }
        self.set_random_key(&bytes)
    }

    /// Writes a fresh 96-byte master secret for [`Spd::set_keyfile_only`], readable only by its owner
    /// (TS `generateKeyfileOnly`).
    pub fn generate_keyfile_only(path: impl AsRef<std::path::Path>) -> Result<()> {
        use std::io::Write;
        let key = Self::generate_random_key();
        let mut o = std::fs::OpenOptions::new();
        o.write(true).create(true).truncate(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
        o.open(path)?.write_all(&key)?;
        Ok(())
    }

    fn keys(&self) -> Result<&Keys> {
        self.keys.as_ref().ok_or_else(|| {
            Error::InvalidParam("no key set: call set_passkey() or set_random_key() first".into())
        })
    }

    /// Resolves the caller's secret: keyless containers may pass an empty passphrase.
    fn effective_secret<'a>(&'a self, secret: Secret<'a>) -> Secret<'a> {
        match (&self.master, secret) {
            (Some(m), Secret::Passphrase("")) => Secret::Master(m),
            _ => secret,
        }
    }

    /// Encrypts and stores a value; returns the sanitized name. Replaces an
    /// existing entry with the same sanitized name.
    pub fn add(&mut self, name: &str, value: &Value) -> Result<String> {
        let sanitized = sanitize_name(name)?;
        let (serialized, data_type) = value::serialize(value)?;
        let entry = self.encrypt_entry(&sanitized, &serialized, data_type)?;
        if let Some(wal) = &self.wal {
            append_durably(wal, &crate::wal::encode_record(&entry))?;
        }
        match self.entries.iter_mut().find(|e| e.name == sanitized) {
            Some(slot) => *slot = entry,
            None => self.entries.push(entry),
        }
        Ok(sanitized)
    }

    // ── Write-ahead log ──────────────────────────────────────────────────────

    /// From now on every [`add`](Self::add) is also appended to the log at `path` (created if missing)
    /// and synced before `add` returns (TS `enableWal`), so an entry survives a crash before the next
    /// save. Recover with [`replay_wal`](Self::replay_wal); fold in and clear with
    /// [`flush_delta`](Self::flush_delta). TypeScript's background auto-compaction is not offered.
    pub fn enable_wal(&mut self, path: impl AsRef<std::path::Path>) -> Result<()> {
        let path = path.as_ref();
        if !path.exists() {
            write_atomic(path, &crate::wal::header())?;
        }
        self.wal = Some(path.to_path_buf());
        Ok(())
    }

    /// Stops logging; the log file is left as it is.
    pub fn disable_wal(&mut self) {
        self.wal = None;
    }

    /// Replays a log's complete records into this container (TS `SPD.replayWal`); returns how many.
    /// A record replaces an entry of the same name. A torn last record is skipped.
    pub fn replay_wal(&mut self, path: impl AsRef<std::path::Path>) -> Result<usize> {
        match std::fs::read(path) {
            Ok(buf) => Ok(crate::wal::replay(&buf, &mut self.entries)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(0),
            Err(e) => Err(e.into()),
        }
    }

    /// Replays the enabled log, saves to `path`, and only then empties the log (TS `flushDelta`).
    pub fn flush_delta(
        &mut self,
        path: impl AsRef<std::path::Path>,
        secret: Secret,
        signing_key: Option<&[u8]>,
        binary: bool,
    ) -> Result<()> {
        if let Some(wal) = self.wal.clone() {
            self.replay_wal(&wal)?;
        }
        if binary {
            self.save_binary(&path, secret, signing_key)?;
        } else {
            self.save_json(&path, secret, signing_key)?;
        }
        if let Some(wal) = &self.wal {
            write_atomic(wal, &crate::wal::header())?;
        }
        Ok(())
    }

    fn encrypt_entry(&self, name: &str, serialized: &str, data_type: String) -> Result<Entry> {
        let keys = self.keys()?;
        let entry_key = kdf::derive_entry_key(&keys.aead, name);
        let compressed = zlib_deflate(&pad(serialized.as_bytes()), self.compression_level);
        let nonce = random_array::<24>();
        let data = aead::cmt4_encrypt(&*entry_key, &nonce, &compressed, name.as_bytes());
        let hash = self.hash.hex(&data);
        Ok(Entry {
            name: name.to_owned(),
            nonce,
            data,
            hash,
            data_type,
        })
    }

    /// Decrypted serialized text of one entry (None for a decoy).
    fn decrypt_entry(&self, e: &Entry) -> Result<Option<String>> {
        let keys = self.keys()?;
        if self.hash.hex(&e.data) != e.hash {
            return Err(Error::AuthenticationFailed);
        }
        let v = self.file_version;
        let aad: &[u8] = if v >= 27 { e.name.as_bytes() } else { &[] };
        let compressed = if v >= 27 {
            let k = kdf::derive_entry_key(&keys.aead, &e.name);
            if v >= 29 {
                aead::cmt4_decrypt(&*k, &e.nonce, &e.data, aad)?
            } else {
                aead::plain_decrypt(&*k, &e.nonce, &e.data, aad)?
            }
        } else {
            aead::plain_decrypt(&keys.aead, &e.nonce, &e.data, aad)?
        };
        let padded = zlib_inflate(&compressed, MAX_INFLATE_BYTES)?;
        let text = std::str::from_utf8(unpad(&padded)?).map_err(|_| Error::AuthenticationFailed)?;
        if e.data_type == "string" && text.starts_with(DECOY_VALUE_MARKER) {
            return Ok(None);
        }
        Ok(Some(text.to_owned()))
    }

    /// One entry's value, or `Ok(None)` if absent (or a decoy).
    pub fn get(&self, name: &str) -> Result<Option<Value>> {
        let sanitized = sanitize_name(name)?;
        let Some(e) = self.entries.iter().find(|e| e.name == sanitized) else {
            return Ok(None);
        };
        match self.decrypt_entry(e)? {
            Some(text) => Ok(Some(value::deserialize(&text, &e.data_type)?)),
            None => Ok(None),
        }
    }

    /// Every entry decrypted, in storage order, decoys skipped.
    pub fn extract(&self) -> Result<Vec<(String, Value)>> {
        let mut out = Vec::with_capacity(self.entries.len());
        for e in &self.entries {
            if let Some(text) = self.decrypt_entry(e)? {
                out.push((e.name.clone(), value::deserialize(&text, &e.data_type)?));
            }
        }
        Ok(out)
    }

    pub fn remove(&mut self, name: &str) -> Result<bool> {
        let sanitized = sanitize_name(name)?;
        let before = self.entries.len();
        self.entries.retain(|e| e.name != sanitized);
        Ok(self.entries.len() != before)
    }

    /// Adds a decoy: a normal-looking `string` record that readers skip.
    pub fn add_decoy(&mut self, name: &str, filler: &str) -> Result<String> {
        let sanitized = sanitize_name(name)?;
        let entry = self.encrypt_entry(
            &sanitized,
            &format!("{DECOY_VALUE_MARKER}{filler}"),
            "string".into(),
        )?;
        self.entries.retain(|e| e.name != sanitized);
        self.entries.push(entry);
        Ok(sanitized)
    }

    /// Metadata common to both formats, in the TypeScript writer's key order.
    fn build_meta(
        &self,
        keys: &Keys,
        secret: Secret,
        entry_count: Option<usize>,
    ) -> Result<Map<String, Json>> {
        let wrapped = kdf::encrypt_salt(&keys.salt, secret, self.wrap.0, self.wrap.1, self.wrap.2)?;
        let leaves: Vec<String> = self
            .entries
            .iter()
            .map(|e| hex::encode(Sha3_256::digest(&e.data)))
            .collect();
        let mut m = Map::new();
        m.insert(
            "encryptedSalt".into(),
            json_byte_array(&wrapped.encrypted_salt),
        );
        m.insert("saltNonce".into(), json_byte_array(&wrapped.salt_nonce));
        m.insert("wrapSalt".into(), json_byte_array(&wrapped.wrap_salt));
        m.insert("version".into(), json!(SPD_VERSION));
        if let Some(n) = entry_count {
            m.insert("entryCount".into(), json!(n));
        }
        m.insert("writeCounter".into(), json!(self.write_counter));
        m.insert("hashAlgorithm".into(), json!(self.hash.name()));
        m.insert("argon2Memory".into(), json!(self.argon2_memory));
        m.insert("argon2Time".into(), json!(self.argon2_time));
        m.insert("argon2HashLen".into(), json!(kdf::ARGON2_HASH_LEN));
        m.insert("hashKeyLen".into(), json!(kdf::HMAC_KEY_LEN));
        m.insert("argon2Parallelism".into(), json!(self.argon2_parallelism));
        m.insert("keyProfile".into(), json!(self.profile.name()));
        m.insert(
            "keyCommitment".into(),
            json!(kdf::key_commitment(&keys.aead)),
        );
        m.insert("merkleRoot".into(), json!(kdf::merkle_root(&leaves)));
        m.insert(
            "counterHMAC".into(),
            json!(kdf::counter_hmac(&keys.mac, self.write_counter)),
        );
        let p = self.kdf_params();
        if p.kdf_chain {
            m.insert("kdfChain".into(), json!(true));
            m.insert("scryptN".into(), json!(p.scrypt_n));
            m.insert("scryptR".into(), json!(p.scrypt_r));
            m.insert("scryptP".into(), json!(p.scrypt_p));
        }
        if self.wrap.0 != kdf::ARGON2_MEMORY_STANDARD {
            m.insert("wrapArgon2Memory".into(), json!(self.wrap.0));
        }
        if self.wrap.1 != kdf::ARGON2_TIME_STANDARD {
            m.insert("wrapArgon2Time".into(), json!(self.wrap.1));
        }
        if self.wrap.2 != 1 {
            m.insert("wrapArgon2Parallelism".into(), json!(self.wrap.2));
        }
        if self.master.is_some() {
            m.insert("keylessMode".into(), json!(true));
        }
        Ok(m)
    }

    // ── JSON container (SPEC.md §6) ──────────────────────────────────────────

    /// `zlib(JSON{payload, mac})` — the `saveToFile` format. `signing_key`
    /// adds an ML-DSA-65 or composite `fileSignature`.
    pub fn to_json_bytes(&mut self, secret: Secret, signing_key: Option<&[u8]>) -> Result<Vec<u8>> {
        self.keys()?;
        self.write_counter += 1;
        let secret = self.effective_secret(secret);
        let keys = self.keys()?;
        let mut payload = self.build_meta(keys, secret, None)?;
        let data: Vec<Json> = self.entries.iter().map(|e| json!({
            "dataName": e.name, "nonce": b64_encode(&e.nonce), "data": b64_encode(&e.data), "hash": e.hash, "dataType": e.data_type,
        })).collect();
        // `data` leads in the TypeScript writer; shift it to the front to match byte-for-byte.
        let mut ordered = Map::new();
        ordered.insert("data".into(), Json::Array(data));
        ordered.extend(std::mem::take(&mut payload));
        let mut payload = ordered;
        let mut bytes = serde_json::to_vec(&payload).unwrap();
        let mut mac = kdf::compute_mac(&bytes, &keys.mac, "application/json");
        if let Some(sk) = signing_key {
            payload.insert(
                "fileSignature".into(),
                json_byte_array(&signature::sign_file_mac(&mac, sk)?),
            );
            bytes = serde_json::to_vec(&payload).unwrap();
            mac = kdf::compute_mac(&bytes, &keys.mac, "application/json");
        }
        let wrapped = json!({ "payload": b64_encode(&bytes), "mac": json_byte_array(&mac) });
        Ok(zlib_deflate(
            &serde_json::to_vec(&wrapped).unwrap(),
            self.compression_level,
        ))
    }

    /// Base64 of `to_json_bytes` — the `saveData()` string format.
    pub fn to_json_string(&mut self, secret: Secret, signing_key: Option<&[u8]>) -> Result<String> {
        Ok(b64_encode(&self.to_json_bytes(secret, signing_key)?))
    }

    pub fn from_json_bytes(
        compressed: &[u8],
        secret: Secret,
        verify_key: Option<&[u8]>,
    ) -> Result<Spd> {
        let outer: Json = serde_json::from_slice(&zlib_inflate(compressed, MAX_INFLATE_BYTES)?)
            .map_err(|_| Error::Format("outer JSON".into()))?;
        let payload_bytes = json_bytes(
            outer
                .get("payload")
                .ok_or_else(|| Error::Format("missing payload".into()))?,
        )?;
        let mac = json_bytes(
            outer
                .get("mac")
                .ok_or_else(|| Error::Format("missing mac".into()))?,
        )?;
        let payload: Map<String, Json> = serde_json::from_slice(&payload_bytes)
            .map_err(|_| Error::Format("payload JSON".into()))?;
        let fm = parse_meta(&payload)?;
        let secret = Self::secret_for(&fm, secret)?;
        let keys = unlock(&fm, secret)?;
        if !ct_eq(
            &mac,
            &kdf::compute_mac(&payload_bytes, &keys.mac, "application/json"),
        ) {
            return Err(Error::AuthenticationFailed);
        }
        check_signature(&fm, verify_key, || {
            let mut no_sig = payload.clone();
            no_sig.remove("fileSignature");
            kdf::compute_mac(
                &serde_json::to_vec(&no_sig).unwrap(),
                &keys.mac,
                "application/json",
            )
        })?;
        check_tokens(&fm, &keys)?;
        let mut entries = Vec::new();
        for item in payload
            .get("data")
            .and_then(Json::as_array)
            .ok_or_else(|| Error::Format("missing data".into()))?
        {
            let get = |k: &str| {
                item.get(k)
                    .ok_or_else(|| Error::Format(format!("entry missing {k}")))
            };
            let nonce: [u8; 24] = json_bytes(get("nonce")?)?
                .try_into()
                .map_err(|_| Error::AuthenticationFailed)?;
            entries.push(Entry {
                name: assert_safe_name(
                    get("dataName")?
                        .as_str()
                        .ok_or_else(|| Error::Format("dataName".into()))?,
                )?
                .to_owned(),
                nonce,
                data: json_bytes(get("data")?)?,
                hash: get("hash")?
                    .as_str()
                    .ok_or_else(|| Error::Format("hash".into()))?
                    .to_owned(),
                data_type: get("dataType")?
                    .as_str()
                    .ok_or_else(|| Error::Format("dataType".into()))?
                    .to_owned(),
            });
        }
        Ok(Self::assemble(fm, keys, secret, entries))
    }

    pub fn from_json_string(
        encoded: &str,
        secret: Secret,
        verify_key: Option<&[u8]>,
    ) -> Result<Spd> {
        Self::from_json_bytes(&b64_decode(encoded.trim())?, secret, verify_key)
    }

    fn secret_for<'a>(fm: &FileMeta, secret: Secret<'a>) -> Result<Secret<'a>> {
        match secret {
            Secret::Passphrase(_) if fm.keyless => Err(Error::AuthenticationFailed),
            s => Ok(s),
        }
    }

    fn assemble(fm: FileMeta, keys: Keys, secret: Secret, entries: Vec<Entry>) -> Spd {
        let mut spd = Spd::new();
        spd.hash = fm.hash;
        spd.file_version = fm.version;
        spd.argon2_memory = fm.kdf.memory;
        spd.argon2_time = fm.kdf.time;
        spd.argon2_parallelism = fm.kdf.parallelism;
        spd.kdf_chain = Some(fm.kdf.kdf_chain);
        spd.scrypt = (fm.kdf.scrypt_n, fm.kdf.scrypt_r, fm.kdf.scrypt_p);
        spd.wrap = fm.wrap;
        spd.write_counter = fm.write_counter;
        spd.profile = match (fm.kdf.memory, fm.kdf.time) {
            (kdf::ARGON2_MEMORY_STANDARD, kdf::ARGON2_TIME_STANDARD) => KeyProfile::Standard,
            (kdf::ARGON2_MEMORY_PARANOID, kdf::ARGON2_TIME_PARANOID) => KeyProfile::Paranoid,
            _ => KeyProfile::High,
        };
        if let Secret::Master(m) = secret {
            spd.master = Some(Zeroizing::new(m.to_vec()));
        }
        spd.keys = Some(keys);
        spd.entries = entries;
        spd
    }

    // ── Binary container (SPEC.md §5) ────────────────────────────────────────

    fn binary_plaintext(meta: &Map<String, Json>, records: &[u8]) -> Vec<u8> {
        let meta_bytes = serde_json::to_vec(meta).unwrap();
        let mut out = Vec::with_capacity(4 + meta_bytes.len() + records.len());
        out.extend_from_slice(&(meta_bytes.len() as u32).to_le_bytes());
        out.extend_from_slice(&meta_bytes);
        out.extend_from_slice(records);
        out
    }

    /// `header(72) ‖ zlib(plaintext) ‖ index tail` — the `saveToFileStreaming` format.
    pub fn to_binary_bytes(
        &mut self,
        secret: Secret,
        signing_key: Option<&[u8]>,
    ) -> Result<Vec<u8>> {
        self.keys()?;
        self.write_counter += 1;
        let secret = self.effective_secret(secret);
        let keys = self.keys()?;
        let mut meta = self.build_meta(keys, secret, Some(self.entries.len()))?;
        let name_key = kdf::derive_name_key(&keys.aead);
        let mut records = Vec::new();
        let mut offsets: Vec<(String, usize)> = Vec::with_capacity(self.entries.len());
        for e in &self.entries {
            offsets.push((e.name.clone(), records.len()));
            let enc_name = encrypt_name(&e.name, &*name_key);
            records.extend_from_slice(&(enc_name.len() as u16).to_le_bytes());
            records.extend_from_slice(&enc_name);
            records.push(e.data_type.len() as u8);
            records.extend_from_slice(e.data_type.as_bytes());
            records.extend_from_slice(&(e.hash.len() as u16).to_le_bytes());
            records.extend_from_slice(e.hash.as_bytes());
            records.extend_from_slice(&(e.nonce.len() as u32).to_le_bytes()[..3]);
            records.extend_from_slice(&e.nonce);
            records.extend_from_slice(&(e.data.len() as u64).to_le_bytes());
            records.extend_from_slice(&e.data);
        }
        let mut plaintext = Self::binary_plaintext(&meta, &records);
        let mut mac = kdf::compute_mac(&plaintext, &keys.mac, "application/spd-binary");
        if let Some(sk) = signing_key {
            meta.insert(
                "fileSignature".into(),
                json_byte_array(&signature::sign_file_mac(&mac, sk)?),
            );
            plaintext = Self::binary_plaintext(&meta, &records);
            mac = kdf::compute_mac(&plaintext, &keys.mac, "application/spd-binary");
        }
        let meta_len = 4 + serde_json::to_vec(&meta).unwrap().len();
        let compressed = zlib_deflate(&plaintext, self.compression_level);
        let mut out = Vec::with_capacity(72 + compressed.len());
        out.extend_from_slice(&(plaintext.len() as u64).to_le_bytes());
        out.extend_from_slice(&mac);
        out.extend_from_slice(&compressed);
        // Index tail v2: HMAC ‖ (tag16 ‖ offset8)* ‖ indexStart ‖ "SPDy".
        let mut body = Vec::with_capacity(offsets.len() * 24);
        for (name, off) in &offsets {
            body.extend_from_slice(&kdf::index_name_tag(&keys.mac, name));
            body.extend_from_slice(&((meta_len + off) as u64).to_le_bytes());
        }
        let index_start = out.len() as u64;
        out.extend_from_slice(&kdf::hmac_sha3_256(&keys.mac[..32], &[&body]));
        out.extend_from_slice(&body);
        out.extend_from_slice(&index_start.to_le_bytes());
        out.extend_from_slice(SPDY_MAGIC);
        Ok(out)
    }

    pub fn from_binary_bytes(
        file: &[u8],
        secret: Secret,
        verify_key: Option<&[u8]>,
    ) -> Result<Spd> {
        if file.len() < 72 {
            return Err(Error::Format("file too short".into()));
        }
        let expected_len = u64::from_le_bytes(file[..8].try_into().unwrap());
        let file_mac = &file[8..72];
        if expected_len > MAX_INFLATE_BYTES {
            return Err(Error::AuthenticationFailed);
        }
        // Any index tail after the zlib stream is ignored by the decoder (it stops at the stream end).
        let (plaintext, _) = zlib_inflate_prefix(&file[72..], expected_len)?;
        if plaintext.len() as u64 != expected_len {
            return Err(Error::AuthenticationFailed);
        }
        if plaintext.len() < 4 {
            return Err(Error::Format("truncated".into()));
        }
        let meta_len = u32::from_le_bytes(plaintext[..4].try_into().unwrap()) as usize;
        let meta_bytes = plaintext
            .get(4..4 + meta_len)
            .ok_or_else(|| Error::Format("truncated meta".into()))?;
        let meta: Map<String, Json> =
            serde_json::from_slice(meta_bytes).map_err(|_| Error::Format("meta JSON".into()))?;
        let fm = parse_meta(&meta)?;
        let secret = Self::secret_for(&fm, secret)?;
        let keys = unlock(&fm, secret)?;
        if !ct_eq(
            file_mac,
            &kdf::compute_mac(&plaintext, &keys.mac, "application/spd-binary"),
        ) {
            return Err(Error::AuthenticationFailed);
        }
        let records = &plaintext[4 + meta_len..];
        check_signature(&fm, verify_key, || {
            let mut no_sig = meta.clone();
            no_sig.remove("fileSignature");
            kdf::compute_mac(
                &Self::binary_plaintext(&no_sig, records),
                &keys.mac,
                "application/spd-binary",
            )
        })?;
        check_tokens(&fm, &keys)?;
        let entries = Self::parse_records(records, fm.version, &keys)?;
        Ok(Self::assemble(fm, keys, secret, entries))
    }

    fn parse_records(buf: &[u8], version: u64, keys: &Keys) -> Result<Vec<Entry>> {
        let name_key = kdf::derive_name_key(&keys.aead);
        let mut entries = Vec::new();
        let mut pos = 0usize;
        let take = |pos: &mut usize, n: usize| -> Result<&[u8]> {
            let s = buf.get(*pos..*pos + n).ok_or(Error::AuthenticationFailed)?;
            *pos += n;
            Ok(s)
        };
        while pos < buf.len() {
            let name = if version >= 29 {
                let n = u16::from_le_bytes(take(&mut pos, 2)?.try_into().unwrap()) as usize;
                decrypt_name(take(&mut pos, n)?, &*name_key)?
            } else {
                let n = take(&mut pos, 1)?[0] as usize;
                assert_safe_name(
                    std::str::from_utf8(take(&mut pos, n)?)
                        .map_err(|_| Error::AuthenticationFailed)?,
                )?
                .to_owned()
            };
            let n = take(&mut pos, 1)?[0] as usize;
            let data_type = String::from_utf8(take(&mut pos, n)?.to_vec())
                .map_err(|_| Error::AuthenticationFailed)?;
            let n = u16::from_le_bytes(take(&mut pos, 2)?.try_into().unwrap()) as usize;
            let hash = String::from_utf8(take(&mut pos, n)?.to_vec())
                .map_err(|_| Error::AuthenticationFailed)?;
            let nl = take(&mut pos, 3)?;
            let n = nl[0] as usize | (nl[1] as usize) << 8 | (nl[2] as usize) << 16;
            let nonce: [u8; 24] = take(&mut pos, n)?
                .try_into()
                .map_err(|_| Error::AuthenticationFailed)?;
            let n = u64::from_le_bytes(take(&mut pos, 8)?.try_into().unwrap());
            let n = usize::try_from(n).map_err(|_| Error::AuthenticationFailed)?;
            let data = take(&mut pos, n)?.to_vec();
            entries.push(Entry {
                name,
                nonce,
                data,
                hash,
                data_type,
            });
        }
        Ok(entries)
    }

    // ── Files ────────────────────────────────────────────────────────────────

    pub fn save_json(
        &mut self,
        path: impl AsRef<std::path::Path>,
        secret: Secret,
        signing_key: Option<&[u8]>,
    ) -> Result<()> {
        let path = path.as_ref();
        let _lock = lock::acquire(path, lock::DEFAULT_TIMEOUT)?;
        let bytes = self.to_json_bytes(secret, signing_key)?;
        write_atomic(path, &bytes)?;
        lock::write_seq_counter(path, self.write_counter)
    }

    pub fn load_json(
        path: impl AsRef<std::path::Path>,
        secret: Secret,
        verify_key: Option<&[u8]>,
    ) -> Result<Spd> {
        let path = path.as_ref();
        let spd = Self::from_json_bytes(&std::fs::read(path)?, secret, verify_key)?;
        lock::check_rollback(path, spd.write_counter)?;
        Ok(spd)
    }

    pub fn save_binary(
        &mut self,
        path: impl AsRef<std::path::Path>,
        secret: Secret,
        signing_key: Option<&[u8]>,
    ) -> Result<()> {
        let path = path.as_ref();
        let _lock = lock::acquire(path, lock::DEFAULT_TIMEOUT)?;
        let bytes = self.to_binary_bytes(secret, signing_key)?;
        write_atomic(path, &bytes)?;
        lock::write_seq_counter(path, self.write_counter)
    }

    pub fn load_binary(
        path: impl AsRef<std::path::Path>,
        secret: Secret,
        verify_key: Option<&[u8]>,
    ) -> Result<Spd> {
        let path = path.as_ref();
        let spd = Self::from_binary_bytes(&std::fs::read(path)?, secret, verify_key)?;
        lock::check_rollback(path, spd.write_counter)?;
        Ok(spd)
    }

    /// Opens either format from bytes by sniffing the first bytes (zlib header vs. binary length
    /// prefix). No rollback check: that needs the file's path.
    pub fn from_bytes(bytes: &[u8], secret: Secret, verify_key: Option<&[u8]>) -> Result<Spd> {
        if is_zlib_header(bytes) {
            Self::from_json_bytes(bytes, secret, verify_key)
        } else {
            Self::from_binary_bytes(bytes, secret, verify_key)
        }
    }

    /// Opens either format. Every `load_*` refuses a file whose write counter is below the last one
    /// seen at that path ([`Error::Rollback`]), and otherwise records it in `<path>.seq`; every
    /// `save_*` holds `<path>.lock` while it writes. Both as in TypeScript, same files.
    pub fn load_file(
        path: impl AsRef<std::path::Path>,
        secret: Secret,
        verify_key: Option<&[u8]>,
    ) -> Result<Spd> {
        let path = path.as_ref();
        let spd = Self::from_bytes(&std::fs::read(path)?, secret, verify_key)?;
        lock::check_rollback(path, spd.write_counter)?;
        Ok(spd)
    }

    /// Zeroes key material and drops all entries.
    pub fn destroy(&mut self) {
        self.keys = None;
        self.master = None;
        self.entries.clear();
    }
}

/// Unauthenticated metadata of a container (what `spd inspect` shows). Read
/// before any key derivation, so treat it as a hint, not a fact.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileInfo {
    pub format: &'static str,
    pub version: u64,
    pub entry_count: usize,
    pub hash_algorithm: String,
    pub argon2_memory: u32,
    pub argon2_time: u32,
    pub argon2_parallelism: u32,
    pub kdf_chain: bool,
    pub keyless: bool,
    pub signed: bool,
    pub write_counter: u64,
    pub has_index_tail: bool,
}

fn info_from_meta(
    format: &'static str,
    m: &Map<String, Json>,
    entry_count: usize,
    has_index_tail: bool,
) -> Result<FileInfo> {
    let fm = parse_meta(m)?;
    Ok(FileInfo {
        format,
        version: fm.version,
        entry_count,
        hash_algorithm: fm.hash.name().to_owned(),
        argon2_memory: fm.kdf.memory,
        argon2_time: fm.kdf.time,
        argon2_parallelism: fm.kdf.parallelism,
        kdf_chain: fm.kdf.kdf_chain,
        keyless: fm.keyless,
        signed: fm.file_signature.is_some(),
        write_counter: fm.write_counter,
        has_index_tail,
    })
}

impl Spd {
    /// Describes a container without unlocking it (either format).
    pub fn inspect_bytes(file: &[u8]) -> Result<FileInfo> {
        if is_zlib_header(file) {
            let outer: Json = serde_json::from_slice(&zlib_inflate(file, MAX_INFLATE_BYTES)?)
                .map_err(|_| Error::Format("outer JSON".into()))?;
            let payload_bytes = json_bytes(
                outer
                    .get("payload")
                    .ok_or_else(|| Error::Format("missing payload".into()))?,
            )?;
            let payload: Map<String, Json> = serde_json::from_slice(&payload_bytes)
                .map_err(|_| Error::Format("payload JSON".into()))?;
            let n = payload
                .get("data")
                .and_then(Json::as_array)
                .map_or(0, Vec::len);
            return info_from_meta("json", &payload, n, false);
        }
        if file.len() < 72 {
            return Err(Error::Format("file too short".into()));
        }
        let expected_len = u64::from_le_bytes(file[..8].try_into().unwrap());
        if expected_len > MAX_INFLATE_BYTES {
            return Err(Error::AuthenticationFailed);
        }
        let (plaintext, _) = zlib_inflate_prefix(&file[72..], expected_len)?;
        if plaintext.len() < 4 {
            return Err(Error::Format("truncated".into()));
        }
        let meta_len = u32::from_le_bytes(plaintext[..4].try_into().unwrap()) as usize;
        let meta_bytes = plaintext
            .get(4..4 + meta_len)
            .ok_or_else(|| Error::Format("truncated meta".into()))?;
        let meta: Map<String, Json> =
            serde_json::from_slice(meta_bytes).map_err(|_| Error::Format("meta JSON".into()))?;
        let n = meta.get("entryCount").and_then(Json::as_u64).unwrap_or(0) as usize;
        let has_tail = file.len() >= 4 && &file[file.len() - 4..] == SPDY_MAGIC;
        info_from_meta("binary", &meta, n, has_tail)
    }

    pub fn inspect_file(path: impl AsRef<std::path::Path>) -> Result<FileInfo> {
        Self::inspect_bytes(&std::fs::read(path)?)
    }
}

fn is_zlib_header(b: &[u8]) -> bool {
    b.len() >= 2 && b[0] & 0x0f == 8 && ((b[0] as u16) << 8 | b[1] as u16).is_multiple_of(31)
}

fn append_durably(path: &std::path::Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write;
    let mut f = std::fs::OpenOptions::new().append(true).open(path)?;
    f.write_all(bytes)?;
    f.sync_data()?;
    Ok(())
}

fn write_atomic(path: &std::path::Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write;
    let tmp = path.with_extension(format!(
        "{}.tmp",
        path.extension().and_then(|e| e.to_str()).unwrap_or("spd")
    ));
    {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, path)?;
    Ok(())
}

impl Secret<'_> {
    pub(crate) fn check_public(&self) -> Result<()> {
        match self {
            Secret::Master(m) if m.len() != kdf::MASTER_SECRET_LEN => Err(Error::InvalidParam(
                format!("master secret must be {} bytes", kdf::MASTER_SECRET_LEN),
            )),
            _ => Ok(()),
        }
    }
}
