//! # spd-lib
//!
//! Rust implementation of **SPD (Secure Packaged Data)**, wire-compatible
//! with the `spd-lib` npm package: Argon2id → HKDF-SHA3-512 key schedule,
//! XChaCha20-Poly1305 with CMT-4 key commitment per entry, HMAC-SHA3-512 file
//! authentication, encrypted entry names, MLKEM768-X25519 recipient
//! envelopes, ML-DSA-65 (optionally ‖ Ed25519) file signatures and Shamir
//! secret sharing. The normative format lives in `SPEC.md` of the TypeScript
//! repository; the golden fixtures under `tests/fixtures/v29` were written by
//! that implementation and must keep opening here.
//!
//! ```no_run
//! use spd_lib::{Spd, Secret, Value};
//! let mut spd = Spd::new();
//! spd.set_passkey("acid bank gulf fern drop chef echo")?;
//! spd.add("greeting", &Value::from("hello"))?;
//! spd.save_binary("data.spd", Secret::Passphrase("acid bank gulf fern drop chef echo"), None)?;
//! let back = Spd::load_file("data.spd", Secret::Passphrase("acid bank gulf fern drop chef echo"), None)?;
//! assert_eq!(back.get("greeting")?, Some(Value::from("hello")));
//! # Ok::<(), spd_lib::Error>(())
//! ```
//!
//! Not implemented (yet): the WAL, advisory locks and the `.seq` sidecar,
//! SPDTransport/SPDHandshake. Pepper, keyfile and machine binding are in [`key_material`]. The `.ecc`
//! parity sidecar is in [`ecc`].

pub mod aead;
pub mod ecc;
mod error;
pub mod handshake;
pub mod kdf;
pub mod key_material;
pub mod lock;
pub mod passphrase;
mod pq;
pub mod recipient;
mod reed_solomon;
pub mod shamir;
pub mod signature;
mod spd;
pub mod transport;
mod util;
pub mod value;
mod wal;

pub use error::{Error, Result};
pub use kdf::Secret;
pub use passphrase::{check_passphrase_strength, generate_passphrase};
pub use spd::{
    Entry, HashAlgorithm, KeyProfile, MAX_INFLATE_BYTES, SPD_VERSION, Spd, sanitize_name,
};
pub use value::Value;
