//! Public-key recipients (SPEC.md §9): a 96-byte master secret sealed to one or
//! more MLKEM768-X25519 (X-Wing) public keys in an `SPDR` envelope.

use crate::aead;
use crate::error::{Error, Result};
use crate::kdf::{MASTER_SECRET_LEN, hmac_sha3_512};
use crate::util::{b64url_decode, b64url_encode, ct_eq, random_array};
use x_wing::{Decapsulate, DecapsulationKey, Decapsulator, EncapsulationKey, KeyExport};
use zeroize::Zeroizing;

const MAGIC: &[u8; 4] = b"SPDR";
const VERSION: u8 = 0x01;
const KEM_MLKEM768_X25519: u8 = 0x01;
const HEADER_BYTES: usize = 7;
pub const PUBLIC_KEY_BYTES: usize = x_wing::ENCAPSULATION_KEY_SIZE; // 1216
pub const SECRET_KEY_BYTES: usize = x_wing::DECAPSULATION_KEY_SIZE; // 32
const CT_BYTES: usize = x_wing::CIPHERTEXT_SIZE; // 1120
const BODY_BYTES: usize = aead::CMT_BYTES + MASTER_SECRET_LEN + aead::TAG_BYTES;
pub const STANZA_BYTES: usize = CT_BYTES + BODY_BYTES;
const WRAP_SALT: &[u8] = b"spd-recipient-v1/mlkem768x25519";
const PK_PREFIX: &str = "spdpq1.";

pub struct Identity {
    pub public_key: Vec<u8>,
    pub secret_key: Zeroizing<[u8; SECRET_KEY_BYTES]>,
}

pub struct EnvelopeInfo {
    pub version: u8,
    pub kem: &'static str,
    pub recipient_count: u8,
}

fn wrap_key(shared_secret: &[u8], kem_ct: &[u8], recipient_pk: &[u8]) -> Zeroizing<[u8; 32]> {
    let prk = hmac_sha3_512(WRAP_SALT, &[shared_secret]);
    let okm = hmac_sha3_512(&prk, &[kem_ct, recipient_pk, &[0x01]]);
    Zeroizing::new(okm[..32].try_into().unwrap())
}

fn header(count: u8) -> [u8; HEADER_BYTES] {
    [
        MAGIC[0],
        MAGIC[1],
        MAGIC[2],
        MAGIC[3],
        VERSION,
        KEM_MLKEM768_X25519,
        count,
    ]
}

fn secret_from(sk: &[u8]) -> Result<DecapsulationKey> {
    let arr: [u8; SECRET_KEY_BYTES] = sk.try_into().map_err(|_| {
        Error::InvalidParam(format!(
            "SPDRecipient: secret key must be {SECRET_KEY_BYTES} bytes"
        ))
    })?;
    Ok(DecapsulationKey::from(arr))
}

fn public_from(pk: &[u8]) -> Result<EncapsulationKey> {
    EncapsulationKey::try_from(pk).map_err(|_| {
        Error::InvalidParam(format!(
            "SPDRecipient: public key must be a {PUBLIC_KEY_BYTES}-byte MLKEM768-X25519 public key"
        ))
    })
}

pub fn generate_identity() -> Identity {
    let seed = random_array::<SECRET_KEY_BYTES>();
    let public_key = DecapsulationKey::from(seed)
        .encapsulation_key()
        .to_bytes()
        .to_vec();
    Identity {
        public_key,
        secret_key: Zeroizing::new(seed),
    }
}

pub fn public_key_from_secret(secret_key: &[u8]) -> Result<Vec<u8>> {
    Ok(secret_from(secret_key)?
        .encapsulation_key()
        .to_bytes()
        .to_vec())
}

/// Seals `master_secret` to every recipient.
pub fn seal(master_secret: &[u8], recipients: &[&[u8]]) -> Result<Vec<u8>> {
    if master_secret.len() != MASTER_SECRET_LEN {
        return Err(Error::InvalidParam(format!(
            "SPDRecipient: masterSecret must be {MASTER_SECRET_LEN} bytes"
        )));
    }
    if recipients.is_empty() || recipients.len() > 255 {
        return Err(Error::InvalidParam(
            "SPDRecipient: need 1–255 recipients".into(),
        ));
    }
    let hdr = header(recipients.len() as u8);
    let nonce = [0u8; aead::NONCE_BYTES];
    let mut out = Vec::with_capacity(HEADER_BYTES + STANZA_BYTES * recipients.len());
    out.extend_from_slice(&hdr);
    for pk in recipients {
        let ek = public_from(pk)?;
        let randomness = random_array::<{ x_wing::ENCAPSULATION_RANDOMNESS_SIZE }>();
        let (ct, ss) = ek.encapsulate_deterministic(&randomness.into());
        let key = wrap_key(&ss, &ct, pk);
        out.extend_from_slice(&ct);
        out.extend_from_slice(&aead::cmt4_encrypt(&*key, &nonce, master_secret, &hdr));
    }
    Ok(out)
}

/// Fresh master secret plus its envelope.
pub fn new_sealed_key(recipients: &[&[u8]]) -> Result<(Zeroizing<Vec<u8>>, Vec<u8>)> {
    let master = Zeroizing::new(crate::util::random_bytes(MASTER_SECRET_LEN));
    let env = seal(&master, recipients)?;
    Ok((master, env))
}

pub fn inspect(envelope: &[u8]) -> Result<EnvelopeInfo> {
    if envelope.len() < HEADER_BYTES || !ct_eq(&envelope[..4], MAGIC) {
        return Err(Error::Format(
            "SPDRecipient: not an SPD recipient envelope".into(),
        ));
    }
    let (version, kem_id, count) = (envelope[4], envelope[5], envelope[6]);
    if version != VERSION {
        return Err(Error::Format(format!(
            "SPDRecipient: unsupported envelope version {version}"
        )));
    }
    if kem_id != KEM_MLKEM768_X25519 {
        return Err(Error::Format(format!(
            "SPDRecipient: unsupported KEM id {kem_id}"
        )));
    }
    if count < 1 || envelope.len() != HEADER_BYTES + STANZA_BYTES * count as usize {
        return Err(Error::Format(
            "SPDRecipient: envelope length does not match its recipient count".into(),
        ));
    }
    Ok(EnvelopeInfo {
        version,
        kem: "MLKEM768-X25519",
        recipient_count: count,
    })
}

/// Opens an envelope; one uniform error when no stanza opens.
pub fn open(envelope: &[u8], secret_key: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let dk = secret_from(secret_key)?;
    let info = inspect(envelope)?;
    let hdr = &envelope[..HEADER_BYTES];
    let pk = dk.encapsulation_key().to_bytes();
    let nonce = [0u8; aead::NONCE_BYTES];
    for i in 0..info.recipient_count as usize {
        let start = HEADER_BYTES + i * STANZA_BYTES;
        let ct = &envelope[start..start + CT_BYTES];
        let body = &envelope[start + CT_BYTES..start + STANZA_BYTES];
        let Ok(ct_arr) = x_wing::Ciphertext::try_from(ct) else {
            continue;
        };
        let ss = dk.decapsulate(&ct_arr);
        let key = wrap_key(&ss, ct, &pk);
        if let Ok(master) = aead::cmt4_decrypt(&*key, &nonce, body, hdr) {
            return Ok(Zeroizing::new(master));
        }
    }
    Err(Error::AuthenticationFailed)
}

pub fn encode_public_key(public_key: &[u8]) -> Result<String> {
    public_from(public_key)?;
    Ok(format!("{PK_PREFIX}{}", b64url_encode(public_key)))
}

pub fn decode_public_key(encoded: &str) -> Result<Vec<u8>> {
    let body = encoded
        .trim()
        .strip_prefix(PK_PREFIX)
        .ok_or_else(|| Error::Format("SPDRecipient: public key must start with spdpq1.".into()))?;
    let pk = b64url_decode(body)?;
    public_from(&pk)?;
    Ok(pk)
}
