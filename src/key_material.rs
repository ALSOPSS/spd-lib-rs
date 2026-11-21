//! Process-wide secret inputs to passphrase key derivation, as the TypeScript library's
//! `internal/spd-key-material.ts` (`SPD.setPepper`, `loadKeyfile`, `enableMachineBinding`), so a file
//! written with them on one side opens on the other (SPEC.md §2):
//!
//! ```text
//! peppered = pepper ‖ UTF-8(passcode)
//! input    = keyfile ? hex(HMAC-SHA3-512(keyfile, salt ‖ peppered)) : peppered     → Argon2id
//! machine binding: aeadKey, macKey = HMAC-SHA3-512(machineSecret, key)[..len]
//! ```
//!
//! The pepper and keyfile strengthen a human passphrase, so keyless files (a random master secret) skip
//! them; machine binding applies to every file. All three are settings of the whole process, held
//! here behind a lock, exactly as in TypeScript: both the side that saves and the side that loads
//! must set the same ones.

use crate::error::{Error, Result};
use crate::util::random_bytes;
use hmac::{KeyInit, Mac, SimpleHmac};
use sha3::{Digest, Sha3_512};
use std::path::Path;
use std::sync::RwLock;
use zeroize::Zeroizing;

struct State {
    pepper: Option<Zeroizing<Vec<u8>>>,
    keyfile: Option<Zeroizing<Vec<u8>>>,
    machine_binding: bool,
}

static STATE: RwLock<State> = RwLock::new(State {
    pepper: None,
    keyfile: None,
    machine_binding: false,
});

fn read() -> std::sync::RwLockReadGuard<'static, State> {
    STATE.read().unwrap_or_else(|e| e.into_inner())
}

fn write() -> std::sync::RwLockWriteGuard<'static, State> {
    STATE.write().unwrap_or_else(|e| e.into_inner())
}

/// Mixed into every passphrase derivation (TS `SPD.setPepper`); never stored in a file. Empty clears
/// it. A pepper must be at least 16 bytes and not one byte value repeated.
pub fn set_pepper(pepper: &[u8]) -> Result<()> {
    if !pepper.is_empty() {
        if pepper.len() < 16 {
            return Err(Error::InvalidParam(format!(
                "setPepper: pepper must be at least 16 bytes (got {}). Pass an empty pepper to clear it.",
                pepper.len()
            )));
        }
        if pepper.iter().all(|&b| b == pepper[0]) {
            return Err(Error::InvalidParam(
                "setPepper: pepper cannot be a single byte value repeated throughout (e.g. all-zero)".into(),
            ));
        }
    }
    write().pepper = (!pepper.is_empty()).then(|| Zeroizing::new(pepper.to_vec()));
    Ok(())
}

#[cfg(unix)]
pub(crate) fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)?;
    f.write_all(bytes)
}

#[cfg(not(unix))]
pub(crate) fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    std::fs::write(path, bytes)
}

/// Writes a 64-byte random keyfile, readable only by its owner (TS `SPD.generateKeyfile`). Keep it
/// apart from the files it protects: without it, a stolen file cannot even be guessed at.
pub fn generate_keyfile(path: impl AsRef<Path>) -> Result<()> {
    let bytes = Zeroizing::new(random_bytes(64));
    write_private(path.as_ref(), &bytes)?;
    Ok(())
}

/// Loads a keyfile of at least 32 bytes (TS `SPD.loadKeyfile`); returns its length.
pub fn load_keyfile(path: impl AsRef<Path>) -> Result<usize> {
    let bytes = Zeroizing::new(std::fs::read(path)?);
    if bytes.len() < 32 {
        return Err(Error::InvalidParam(
            "Keyfile is too short — must be at least 32 bytes.".into(),
        ));
    }
    let n = bytes.len();
    write().keyfile = Some(bytes);
    Ok(n)
}

pub fn unload_keyfile() {
    write().keyfile = None;
}

pub fn has_keyfile() -> bool {
    read().keyfile.is_some()
}

/// Binds every file's keys to this machine (TS `SPD.enableMachineBinding`): such a file opens only
/// where the same machine secret is found.
pub fn enable_machine_binding() {
    write().machine_binding = true;
}

pub fn disable_machine_binding() {
    write().machine_binding = false;
}

pub fn is_machine_binding_enabled() -> bool {
    read().machine_binding
}

#[cfg(unix)]
fn hostname() -> Option<String> {
    let mut buf = [0u8; 256];
    // SAFETY: gethostname writes at most buf.len() bytes into buf.
    if unsafe { libc::gethostname(buf.as_mut_ptr().cast(), buf.len()) } != 0 {
        return None;
    }
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    Some(String::from_utf8_lossy(&buf[..end]).into_owned())
}

#[cfg(not(unix))]
fn hostname() -> Option<String> {
    std::env::var("COMPUTERNAME").ok()
}

/// The machine secret: SHA3-512 over `/etc/machine-id`, the hostname and `~/.spd-machine-id` (created
/// once if missing), each that could be read, joined by `|`, first 32 bytes. The same inputs as
/// TypeScript, so a machine-bound file opens with either library on the same machine and account.
pub fn machine_secret() -> Zeroizing<Vec<u8>> {
    let mut sources: Vec<String> = Vec::new();
    if let Ok(id) = std::fs::read_to_string("/etc/machine-id") {
        sources.push(id.trim().to_string());
    }
    if let Some(h) = hostname() {
        sources.push(h);
    }
    let home = std::env::home_dir().unwrap_or_default();
    let side = home.join(".spd-machine-id");
    match std::fs::read_to_string(&side) {
        Ok(id) => sources.push(id.trim().to_string()),
        Err(_) => {
            let id = hex::encode(random_bytes(32));
            // tmp then rename: a torn write would make a new id on every start, and every
            // machine-bound file unreadable.
            let tmp = home.join(".spd-machine-id.tmp");
            if write_private(&tmp, id.as_bytes()).is_ok() {
                let _ = std::fs::rename(&tmp, &side);
            }
            sources.push(id);
        }
    }
    let digest = Sha3_512::digest(sources.join("|").as_bytes());
    Zeroizing::new(digest[..32].to_vec())
}

/// The bytes Argon2id gets for `passcode` and `salt`: pepper and keyfile mixed in when set.
pub(crate) fn mix_passcode(passcode: &str, salt: &[u8]) -> Zeroizing<Vec<u8>> {
    let s = read();
    let mut peppered = Zeroizing::new(s.pepper.as_deref().map(|p| p.to_vec()).unwrap_or_default());
    peppered.extend_from_slice(passcode.as_bytes());
    match &s.keyfile {
        None => peppered,
        Some(k) => {
            let mut m =
                <SimpleHmac<Sha3_512> as KeyInit>::new_from_slice(k).expect("any key length");
            m.update(salt);
            m.update(&peppered);
            Zeroizing::new(hex::encode(m.finalize().into_bytes()).into_bytes())
        }
    }
}

/// `key` bound to this machine when machine binding is on, else unchanged.
pub(crate) fn bind(key: Zeroizing<Vec<u8>>) -> Zeroizing<Vec<u8>> {
    if !is_machine_binding_enabled() {
        return key;
    }
    let secret = machine_secret();
    let mut m = <SimpleHmac<Sha3_512> as KeyInit>::new_from_slice(&secret).expect("any key length");
    m.update(&key);
    Zeroizing::new(m.finalize().into_bytes()[..key.len()].to_vec())
}

/// Serialises tests that change this process-wide state.
#[cfg(test)]
pub(crate) static TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refuses_weak_peppers_and_clears_with_empty() {
        let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        assert!(set_pepper(b"short").is_err());
        assert!(set_pepper(&[0u8; 32]).is_err());
        set_pepper(b"a-proper-pepper-0123456789").unwrap();
        assert_eq!(
            &*mix_passcode("pw", &[1; 32]),
            b"a-proper-pepper-0123456789pw"
        );
        set_pepper(b"").unwrap();
        assert_eq!(&*mix_passcode("pw", &[1; 32]), b"pw");
    }

    #[test]
    fn a_keyfile_turns_the_passcode_into_a_per_salt_hmac() {
        let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let p = std::env::temp_dir().join(format!("spd-keyfile-{}", std::process::id()));
        generate_keyfile(&p).unwrap();
        assert_eq!(load_keyfile(&p).unwrap(), 64);
        let a = mix_passcode("pw", &[1; 32]);
        let b = mix_passcode("pw", &[2; 32]);
        assert_eq!(a.len(), 128);
        assert!(a.iter().all(u8::is_ascii_hexdigit));
        assert_ne!(*a, *b);
        unload_keyfile();
        assert_eq!(&*mix_passcode("pw", &[1; 32]), b"pw");
        std::fs::write(&p, [7u8; 31]).unwrap();
        assert!(load_keyfile(&p).is_err());
        let _ = std::fs::remove_file(&p);
    }
}
