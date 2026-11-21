use std::fmt;

/// Every failure a caller can see. Integrity failures of any kind surface as
/// `AuthenticationFailed` (SPEC.md: wrong key and tampered data are not
/// distinguished).
#[derive(Debug)]
pub enum Error {
    AuthenticationFailed,
    Format(String),
    UnsupportedVersion(u64),
    InvalidParam(String),
    NotFound(String),
    /// Another process holds the file's lock (TS `ESPD_LOCKED`).
    Locked(String),
    /// The file is older than one already seen at that path (TS `ESPD_ROLLBACK`).
    Rollback(String),
    /// A handshake or transport session refused a message (bad hello, failed signature, replay, …).
    Protocol(String),
    Io(std::io::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::AuthenticationFailed => f.write_str("Authentication failed."),
            Error::Format(m) => write!(f, "malformed SPD data: {m}"),
            Error::UnsupportedVersion(v) => write!(f, "Unsupported SPD version: {v}"),
            Error::InvalidParam(m) => write!(f, "invalid parameter: {m}"),
            Error::NotFound(n) => write!(f, "Entry not found: \"{n}\""),
            Error::Locked(m) | Error::Rollback(m) | Error::Protocol(m) => f.write_str(m),
            Error::Io(e) => write!(f, "I/O error: {e}"),
        }
    }
}

impl std::error::Error for Error {}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Error::Io(e)
    }
}

pub type Result<T> = std::result::Result<T, Error>;
