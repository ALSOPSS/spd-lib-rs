//! The ephemeral key agreement both [`crate::handshake`] and [`crate::transport`] use: X25519 (low-order
//! results refused, as noble-curves refuses them) and ML-KEM-768 in FIPS 203 encodings.

use crate::error::{Error, Result};
use crate::util::random_array;
use ml_kem::kem::{Decapsulate, KeyExport};
use ml_kem::{Ciphertext, DecapsulationKey768, EncapsulationKey768, Key, MlKem768};
use zeroize::Zeroizing;

pub const X25519_BYTES: usize = 32;
pub const KEM_PUB_BYTES: usize = 1184;
pub const KEM_CT_BYTES: usize = 1088;

pub struct X25519Pair {
    pub secret: Zeroizing<[u8; 32]>,
    pub public: [u8; 32],
}

pub fn x25519_pair() -> X25519Pair {
    let secret = Zeroizing::new(random_array::<32>());
    let public = x25519_public(&secret);
    X25519Pair { secret, public }
}

pub fn x25519_public(secret: &[u8; 32]) -> [u8; 32] {
    let s = x25519_dalek::StaticSecret::from(*secret);
    *x25519_dalek::PublicKey::from(&s).as_bytes()
}

/// X25519(secret, public); refuses an all-zero (low-order) result.
pub fn x25519(secret: &[u8; 32], public: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    let public: [u8; 32] = public
        .try_into()
        .map_err(|_| Error::Protocol("X25519 public key must be 32 bytes".into()))?;
    let s = x25519_dalek::StaticSecret::from(*secret);
    let shared = s.diffie_hellman(&x25519_dalek::PublicKey::from(public));
    if !shared.was_contributory() {
        return Err(Error::Protocol(
            "X25519 DH produced low-order output — possible attack".into(),
        ));
    }
    Ok(Zeroizing::new(*shared.as_bytes()))
}

pub fn kem_pair() -> (DecapsulationKey768, Vec<u8>) {
    let dk = DecapsulationKey768::from_seed(random_array::<64>().into());
    let ek = dk.encapsulation_key().to_bytes().to_vec();
    (dk, ek)
}

/// Encapsulates to an ML-KEM-768 public key: (ciphertext, shared secret).
pub fn kem_encapsulate(public: &[u8]) -> Result<(Vec<u8>, Zeroizing<[u8; 32]>)> {
    let key = Key::<EncapsulationKey768>::try_from(public)
        .map_err(|_| Error::Protocol("ML-KEM-768 public key must be 1184 bytes".into()))?;
    let ek = EncapsulationKey768::new(&key)
        .map_err(|_| Error::Protocol("invalid ML-KEM-768 public key".into()))?;
    let m = Zeroizing::new(random_array::<32>());
    let (ct, ss) = ek.encapsulate_deterministic(&(*m).into());
    Ok((ct.to_vec(), Zeroizing::new(ss.into())))
}

pub fn kem_decapsulate(dk: &DecapsulationKey768, ct: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    let ct = Ciphertext::<MlKem768>::try_from(ct)
        .map_err(|_| Error::Protocol("ML-KEM-768 ciphertext must be 1088 bytes".into()))?;
    Ok(Zeroizing::new(dk.decapsulate(&ct).into()))
}
