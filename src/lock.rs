//! Advisory file locks (`<file>.lock`) and rollback protection (`<file>.seq`), as the TypeScript
//! library's `internal/spd-lock.ts`, with the same files and contents, so a Rust and a TypeScript
//! process writing one file exclude each other, and either side notices an older copy swapped in.
//!
//! The lock is `{"pid":…,"ts":…,"nonce":"…"}`, made by exclusive create. It is stale when its owner is
//! dead, it is 30 s old, or its contents are not such a token. Breaking a stale lock goes through a
//! second exclusive file (`<file>.lock.break`), so two processes never both break one lock and
//! delete each other's fresh one.

use crate::error::{Error, Result};
use crate::util::random_bytes;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const STALE_MS: f64 = 30_000.0;
const BREAK_STALE: Duration = Duration::from_secs(10);
const POLL: Duration = Duration::from_millis(50);
/// How long [`Spd`](crate::Spd) saves and repairs wait for a lock, as in TypeScript.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(5);

fn now_ms() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0.0, |d| d.as_millis() as f64)
}

fn side(path: &Path, suffix: &str) -> PathBuf {
    let mut s = path.as_os_str().to_owned();
    s.push(suffix);
    PathBuf::from(s)
}

/// `kill(pid, 0)`: EPERM means a live process of another user, which is alive, not dead.
#[cfg(unix)]
fn process_alive(pid: f64) -> bool {
    let Ok(pid) = i32::try_from(pid as i64) else {
        return false;
    };
    // SAFETY: signal 0 only checks that the process exists.
    let alive = unsafe { libc::kill(pid, 0) } == 0;
    alive || std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
}

#[cfg(not(unix))]
fn process_alive(_pid: f64) -> bool {
    true
}

fn is_stale(raw: &str) -> bool {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(raw) else {
        return true;
    };
    let (Some(pid), Some(ts)) = (
        v.get("pid").and_then(serde_json::Value::as_f64),
        v.get("ts").and_then(serde_json::Value::as_f64),
    ) else {
        return true;
    };
    // pid 0 or below would signal our own process group; a future time would never age out.
    if pid.fract() != 0.0 || pid <= 1.0 || ts > now_ms() + 1000.0 {
        return true;
    }
    !process_alive(pid) || now_ms() - ts >= STALE_MS
}

fn create_new(path: &Path, contents: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)?.write_all(contents)
}

fn break_stale(lock: &Path) {
    let brk = side(lock, ".break");
    if let Ok(age) = std::fs::metadata(&brk)
        .and_then(|m| m.modified())
        .map(|t| t.elapsed().unwrap_or_default())
        && age > BREAK_STALE
    {
        let _ = std::fs::remove_file(&brk);
    }
    if create_new(&brk, std::process::id().to_string().as_bytes()).is_err() {
        return; // another breaker is at work
    }
    // Re-judged under the mutex: the lock may have been replaced since it was read.
    if let Ok(raw) = std::fs::read_to_string(lock)
        && is_stale(&raw)
    {
        let _ = std::fs::remove_file(lock);
    }
    let _ = std::fs::remove_file(&brk);
}

/// A held lock; dropping it releases the lock, only if the lock file still holds this token (a lock
/// broken as stale and taken by another process is not deleted by its slow first holder).
#[derive(Debug)]
pub struct FileLock {
    lock: PathBuf,
    token: String,
}

impl Drop for FileLock {
    fn drop(&mut self) {
        if std::fs::read_to_string(&self.lock).is_ok_and(|raw| raw == self.token) {
            let _ = std::fs::remove_file(&self.lock);
        }
    }
}

/// Takes the lock on `path` (TS `SPD.acquireLock`), polling every 50 ms and breaking stale locks;
/// [`Error::Locked`] after `timeout`.
pub fn acquire(path: &Path, timeout: Duration) -> Result<FileLock> {
    let lock = side(path, ".lock");
    let deadline = std::time::Instant::now() + timeout;
    loop {
        let token = format!(
            r#"{{"pid":{},"ts":{},"nonce":"{}"}}"#,
            std::process::id(),
            now_ms(),
            hex::encode(random_bytes(8))
        );
        match create_new(&lock, token.as_bytes()) {
            Ok(()) => return Ok(FileLock { lock, token }),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e.into()),
        }
        let Ok(raw) = std::fs::read_to_string(&lock) else {
            continue; // gone between the create and the read
        };
        if is_stale(&raw) {
            break_stale(&lock);
        }
        if std::time::Instant::now() >= deadline {
            return Err(Error::Locked(format!(
                "SPD file \"{}\" is locked. Timed out after {} ms.",
                path.display(),
                timeout.as_millis()
            )));
        }
        std::thread::sleep(POLL);
    }
}

/// The last write counter seen for `path`, or -1 before the first (read as JavaScript's `parseInt`).
pub fn read_seq_counter(path: &Path) -> i128 {
    let Ok(raw) = std::fs::read_to_string(side(path, ".seq")) else {
        return -1;
    };
    let s = raw.trim();
    let (neg, rest) = match s.as_bytes().first() {
        Some(b'-') => (true, &s[1..]),
        Some(b'+') => (false, &s[1..]),
        _ => (false, s),
    };
    let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
    match digits.parse::<i128>() {
        Ok(n) if neg => -n,
        Ok(n) => n,
        Err(_) => -1,
    }
}

/// Records `counter` in `<path>.seq` (tmp, then rename).
pub fn write_seq_counter(path: &Path, counter: u64) -> Result<()> {
    let seq = side(path, ".seq");
    let tmp = side(&seq, ".tmp");
    let _ = std::fs::remove_file(&tmp);
    create_new(&tmp, counter.to_string().as_bytes())?;
    std::fs::rename(&tmp, &seq)?;
    Ok(())
}

/// [`Error::Rollback`] when `counter` is below the last one seen for `path`; otherwise records it.
/// Call only after the file has authenticated, or a forged file could raise the record and lock the
/// genuine one out.
pub fn check_rollback(path: &Path, counter: u64) -> Result<()> {
    let last = read_seq_counter(path);
    if i128::from(counter) < last {
        return Err(Error::Rollback(format!(
            "Rollback detected for \"{}\": file counter {counter} < last seen {last}.",
            path.display()
        )));
    }
    if i128::from(counter) != last {
        write_seq_counter(path, counter)?;
    }
    Ok(())
}
