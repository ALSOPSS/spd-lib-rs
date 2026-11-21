//! XChaCha20-Poly1305 with the CMT-4 commitment prefix (SPEC.md §1, §4).

use crate::error::{Error, Result};
use crate::util::ct_eq;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use sha3::{Digest, Sha3_256};

pub const CMT_BYTES: usize = 32;
pub const NONCE_BYTES: usize = 24;
pub const TAG_BYTES: usize = 16;

fn cipher(key: &[u8]) -> XChaCha20Poly1305 {
    XChaCha20Poly1305::new_from_slice(key).expect("32-byte key")
}

/// Plain AEAD, no commitment (salt wrapping, entry names).
pub fn plain_encrypt(
    key: &[u8],
    nonce: &[u8; NONCE_BYTES],
    plaintext: &[u8],
    aad: &[u8],
) -> Vec<u8> {
    cipher(key)
        .encrypt(
            &XNonce::from(*nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .expect("in-memory encrypt")
}

pub fn plain_decrypt(
    key: &[u8],
    nonce: &[u8; NONCE_BYTES],
    ciphertext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>> {
    cipher(key)
        .decrypt(
            &XNonce::from(*nonce),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| Error::AuthenticationFailed)
}

/// `SHA3-256(key ‖ nonce) ‖ XChaCha20-Poly1305(key, nonce, plaintext, aad)`.
pub fn cmt4_encrypt(
    key: &[u8],
    nonce: &[u8; NONCE_BYTES],
    plaintext: &[u8],
    aad: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(CMT_BYTES + plaintext.len() + TAG_BYTES);
    out.extend_from_slice(
        &Sha3_256::new()
            .chain_update(key)
            .chain_update(nonce)
            .finalize(),
    );
    out.extend_from_slice(&plain_encrypt(key, nonce, plaintext, aad));
    out
}

pub fn cmt4_decrypt(
    key: &[u8],
    nonce: &[u8; NONCE_BYTES],
    data: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>> {
    if data.len() < CMT_BYTES {
        return Err(Error::AuthenticationFailed);
    }
    let expected = Sha3_256::new()
        .chain_update(key)
        .chain_update(nonce)
        .finalize();
    if !ct_eq(&data[..CMT_BYTES], &expected) {
        return Err(Error::AuthenticationFailed);
    }
    plain_decrypt(key, nonce, &data[CMT_BYTES..], aad)
}
