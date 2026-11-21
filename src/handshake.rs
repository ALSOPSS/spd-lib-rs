//! Hybrid post-quantum key agreement for two peers, as the TypeScript library's `SPDHandshake`, so a
//! Rust peer and a TypeScript peer agree on the same session key:
//!
//! ```text
//! initiator hello: X25519 pub, ML-KEM-768 public key, 32-byte nonce        (base64url JSON fields)
//! responder hello: X25519 pub, ML-KEM-768 ciphertext, 32-byte nonce [, ML-DSA-65 signature]
//! transcript = SHA3-512("spd-hs-transcript-v2" ‖ nonceI ‖ nonceR ‖ x25519I ‖ x25519R ‖ kemPubI ‖ kemCt)
//! PRK        = HMAC-SHA3-512(transcript, x25519_ss ‖ mlkem_ss)
//! sessionKey = HMAC-SHA3-512(PRK, "spd-hs-session-v2" ‖ 0x01)[..32]   (hex: a passphrase for set_passkey)
//! commitment = base64url(SHA3-256(sessionKey ‖ transcript))
//! ```
//!
//! Without [`AuthOptions`] the exchange is unauthenticated: matching commitments catch mistakes, not
//! a man in the middle. With them, each side signs the transcript with an ML-DSA-65 identity
//! (contexts `spd-hs-responder-v2` / `spd-hs-initiator-v2`) and checks the peer's pinned key.

use crate::error::{Error, Result};
use crate::pq;
use crate::signature::{
    ML_DSA65_PUBLIC_KEY_BYTES, ML_DSA65_SECRET_KEY_BYTES, ml_import, ml_sign, ml_verify,
};
use crate::util::{b64url_decode, b64url_encode, random_array};
use hmac::{KeyInit, Mac, SimpleHmac};
use serde_json::{Map, Value as Json};
use sha3::{Digest, Sha3_256, Sha3_512};
use zeroize::Zeroizing;

const NONCE_BYTES: usize = 32;
const INFO_SESSION: &[u8] = b"spd-hs-session-v2";
const LABEL_TRANSCRIPT: &[u8] = b"spd-hs-transcript-v2";
const CTX_RESPONDER: &[u8] = b"spd-hs-responder-v2";
const CTX_INITIATOR: &[u8] = b"spd-hs-initiator-v2";

fn fail(msg: impl std::fmt::Display) -> Error {
    Error::Protocol(format!("SPDHandshake: {msg}"))
}

/// One side's handshake message. Its JSON form ([`to_json`](Self::to_json)) is what TypeScript sends.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hello {
    /// base64url X25519 ephemeral public key (32 bytes).
    pub hybrid_classical_pub: String,
    /// base64url ML-KEM-768 public key (initiator, 1184 bytes) or ciphertext (responder, 1088 bytes).
    pub hybrid_quantum_data: String,
    /// base64url 32-byte nonce.
    pub nonce: String,
    /// Responder only, when it has an identity: base64url ML-DSA-65 signature over the transcript.
    pub signature: Option<String>,
}

impl Hello {
    pub fn to_json(&self) -> String {
        let mut m = Map::new();
        m.insert(
            "hybridClassicalPub".into(),
            self.hybrid_classical_pub.clone().into(),
        );
        m.insert(
            "hybridQuantumData".into(),
            self.hybrid_quantum_data.clone().into(),
        );
        m.insert("nonce".into(), self.nonce.clone().into());
        if let Some(s) = &self.signature {
            m.insert("signature".into(), s.clone().into());
        }
        Json::Object(m).to_string()
    }

    pub fn from_json(text: &str) -> Result<Hello> {
        let v: Json = serde_json::from_str(text).map_err(|_| fail("hello is not JSON"))?;
        let field = |k: &str| -> Result<String> {
            v.get(k)
                .and_then(Json::as_str)
                .map(str::to_owned)
                .ok_or_else(|| fail(format!("hello.{k} must be a string")))
        };
        Ok(Hello {
            hybrid_classical_pub: field("hybridClassicalPub")?,
            hybrid_quantum_data: field("hybridQuantumData")?,
            nonce: field("nonce")?,
            signature: match v.get("signature") {
                None | Some(Json::Null) => None,
                Some(s) => Some(
                    s.as_str()
                        .ok_or_else(|| fail("hello.signature must be a string"))?
                        .to_owned(),
                ),
            },
        })
    }
}

/// A long-term ML-DSA-65 identity (TS `SPDHandshake.generateIdentity`): give `public_key` to peers out
/// of band, keep `secret_key` (the 4032-byte expanded form TypeScript uses).
pub struct Identity {
    pub public_key: Vec<u8>,
    pub secret_key: Zeroizing<Vec<u8>>,
}

pub fn generate_identity() -> Identity {
    let kp = crate::signature::generate_signing_key_pair(false);
    Identity {
        public_key: kp.public_key,
        secret_key: Zeroizing::new(kp.private_key),
    }
}

/// Optional authentication: `identity` signs our side of the transcript; `peer_public_key` pins the
/// peer, who must then sign.
#[derive(Clone, Copy, Default)]
pub struct AuthOptions<'a> {
    pub identity: Option<&'a [u8]>,
    pub peer_public_key: Option<&'a [u8]>,
}

impl AuthOptions<'_> {
    fn check(&self) -> Result<()> {
        if self
            .identity
            .is_some_and(|k| k.len() != ML_DSA65_SECRET_KEY_BYTES)
        {
            return Err(fail(format!(
                "identity must be a {ML_DSA65_SECRET_KEY_BYTES}-byte ML-DSA-65 secret key"
            )));
        }
        if self
            .peer_public_key
            .is_some_and(|k| k.len() != ML_DSA65_PUBLIC_KEY_BYTES)
        {
            return Err(fail(format!(
                "peerPublicKey must be a {ML_DSA65_PUBLIC_KEY_BYTES}-byte ML-DSA-65 public key"
            )));
        }
        Ok(())
    }
}

/// The agreed key.
pub struct HandshakeResult {
    raw: Zeroizing<[u8; 32]>,
    /// 64 hex characters: pass to [`crate::Spd::set_passkey`] (with a light profile; it is 256 random bits).
    pub session_key: Zeroizing<String>,
    /// base64url SHA3-256(sessionKey ‖ transcript). Compare with the peer's before using the key.
    pub commitment: String,
    /// Initiator only, when it has an identity: send this to the responder with the commitment.
    pub signature: Option<String>,
}

impl HandshakeResult {
    pub fn raw_key(&self) -> &[u8; 32] {
        &self.raw
    }
}

/// The transcript hash, in role order (TS `__testing__.transcript`).
pub fn transcript(
    init_nonce: &[u8],
    resp_nonce: &[u8],
    init_x25519: &[u8],
    resp_x25519: &[u8],
    init_kem_pub: &[u8],
    kem_ct: &[u8],
) -> [u8; 64] {
    let mut h = Sha3_512::new();
    for part in [
        LABEL_TRANSCRIPT,
        init_nonce,
        resp_nonce,
        init_x25519,
        resp_x25519,
        init_kem_pub,
        kem_ct,
    ] {
        h.update(part);
    }
    h.finalize().into()
}

fn hmac512(key: &[u8], parts: &[&[u8]]) -> Zeroizing<Vec<u8>> {
    let mut m = <SimpleHmac<Sha3_512> as KeyInit>::new_from_slice(key).expect("any key length");
    for p in parts {
        m.update(p);
    }
    Zeroizing::new(m.finalize().into_bytes().to_vec())
}

/// Session key from both shared secrets, salted with the transcript (TS `__testing__.deriveSessionKey`).
pub fn derive_session_key(x25519_ss: &[u8], kem_ss: &[u8], transcript: &[u8]) -> HandshakeResult {
    let prk = hmac512(transcript, &[x25519_ss, kem_ss]);
    let okm = hmac512(&prk, &[INFO_SESSION, &[1]]);
    let mut raw = Zeroizing::new([0u8; 32]);
    raw.copy_from_slice(&okm[..32]);
    let commitment = b64url_encode(
        &Sha3_256::new_with_prefix(*raw)
            .chain_update(transcript)
            .finalize(),
    );
    HandshakeResult {
        session_key: Zeroizing::new(hex::encode(*raw)),
        raw,
        commitment,
        signature: None,
    }
}

fn decode(field: &str, what: &str, len: usize) -> Result<Vec<u8>> {
    let b = b64url_decode(field).map_err(|_| fail(format!("{what} is not base64url")))?;
    if b.len() != len {
        return Err(fail(format!("{what} must be {len} bytes")));
    }
    Ok(b)
}

fn verify_sig(
    sig: Option<&str>,
    transcript: &[u8],
    pk: &[u8],
    ctx: &[u8],
    who: &str,
) -> Result<()> {
    let sig = sig.ok_or_else(|| {
        fail(format!(
            "{who} signature required (peer key is pinned) but missing"
        ))
    })?;
    let ok = b64url_decode(sig).is_ok_and(|s| ml_verify(&s, transcript, ctx, pk));
    if !ok {
        return Err(fail(format!(
            "{who} signature verification failed — possible man-in-the-middle"
        )));
    }
    Ok(())
}

fn sign(identity: &[u8], transcript: &[u8], ctx: &[u8]) -> Result<String> {
    Ok(b64url_encode(&ml_sign(
        &ml_import(identity)?,
        transcript,
        ctx,
    )))
}

fn peer_x25519(field: &str, who: &str) -> Result<Vec<u8>> {
    let pk = decode(
        field,
        &format!("{who} hybridClassicalPub"),
        pq::X25519_BYTES,
    )?;
    if pk.iter().all(|&b| b == 0) {
        return Err(fail("low-order X25519 public key rejected"));
    }
    Ok(pk)
}

/// The initiator's side (TS `SPDHandshake.createInitiator`): send [`hello`](Self::hello), then
/// [`finalize`](Self::finalize) with the responder's.
pub struct Initiator {
    hello: Hello,
    x25519: pq::X25519Pair,
    kem: ml_kem::DecapsulationKey768,
    kem_pub: Vec<u8>,
    nonce: [u8; NONCE_BYTES],
    identity: Option<Zeroizing<Vec<u8>>>,
    peer: Option<Vec<u8>>,
}

impl Initiator {
    pub fn new(auth: AuthOptions) -> Result<Initiator> {
        auth.check()?;
        let x25519 = pq::x25519_pair();
        let (kem, kem_pub) = pq::kem_pair();
        let nonce = random_array::<NONCE_BYTES>();
        Ok(Initiator {
            hello: Hello {
                hybrid_classical_pub: b64url_encode(&x25519.public),
                hybrid_quantum_data: b64url_encode(&kem_pub),
                nonce: b64url_encode(&nonce),
                signature: None,
            },
            x25519,
            kem,
            kem_pub,
            nonce,
            identity: auth.identity.map(|k| Zeroizing::new(k.to_vec())),
            peer: auth.peer_public_key.map(<[u8]>::to_vec),
        })
    }

    pub fn hello(&self) -> &Hello {
        &self.hello
    }

    /// Completes the exchange with the responder's hello. One use per instance.
    pub fn finalize(self, responder: &Hello) -> Result<HandshakeResult> {
        let their_x = peer_x25519(&responder.hybrid_classical_pub, "responder")?;
        let kem_ct = decode(
            &responder.hybrid_quantum_data,
            "responder hybridQuantumData (KEM ciphertext)",
            pq::KEM_CT_BYTES,
        )?;
        let their_nonce = decode(&responder.nonce, "responder nonce", NONCE_BYTES)?;
        let x_ss = pq::x25519(&self.x25519.secret, &their_x)?;
        let kem_ss = pq::kem_decapsulate(&self.kem, &kem_ct)?;
        let t = transcript(
            &self.nonce,
            &their_nonce,
            &self.x25519.public,
            &their_x,
            &self.kem_pub,
            &kem_ct,
        );
        let mut result = derive_session_key(&*x_ss, &*kem_ss, &t);
        if let Some(pk) = &self.peer {
            verify_sig(
                responder.signature.as_deref(),
                &t,
                pk,
                CTX_RESPONDER,
                "responder",
            )?;
        }
        if let Some(id) = &self.identity {
            result.signature = Some(sign(id, &t, CTX_INITIATOR)?);
        }
        Ok(result)
    }
}

/// The responder's side (TS `SPDHandshake.createResponder`): its key is ready once it is made; send
/// [`hello`](Self::hello), and if the initiator is pinned, [`verify_initiator`](Self::verify_initiator)
/// before [`into_result`](Self::into_result).
pub struct Responder {
    hello: Hello,
    result: HandshakeResult,
    transcript: [u8; 64],
    initiator_key: Option<Vec<u8>>,
}

impl Responder {
    pub fn new(initiator: &Hello, auth: AuthOptions) -> Result<Responder> {
        auth.check()?;
        let their_x = peer_x25519(&initiator.hybrid_classical_pub, "initiator")?;
        let kem_pub = decode(
            &initiator.hybrid_quantum_data,
            "initiator hybridQuantumData (KEM public key)",
            pq::KEM_PUB_BYTES,
        )?;
        let their_nonce = decode(&initiator.nonce, "initiator nonce", NONCE_BYTES)?;
        let mine = pq::x25519_pair();
        let nonce = random_array::<NONCE_BYTES>();
        let x_ss = pq::x25519(&mine.secret, &their_x)?;
        let (kem_ct, kem_ss) = pq::kem_encapsulate(&kem_pub)?;
        let t = transcript(
            &their_nonce,
            &nonce,
            &their_x,
            &mine.public,
            &kem_pub,
            &kem_ct,
        );
        let result = derive_session_key(&*x_ss, &*kem_ss, &t);
        let signature = auth
            .identity
            .map(|id| sign(id, &t, CTX_RESPONDER))
            .transpose()?;
        Ok(Responder {
            hello: Hello {
                hybrid_classical_pub: b64url_encode(&mine.public),
                hybrid_quantum_data: b64url_encode(&kem_ct),
                nonce: b64url_encode(&nonce),
                signature,
            },
            result,
            transcript: t,
            initiator_key: auth.peer_public_key.map(<[u8]>::to_vec),
        })
    }

    pub fn hello(&self) -> &Hello {
        &self.hello
    }

    /// Checks the initiator's [`HandshakeResult::signature`] against its pinned key.
    pub fn verify_initiator(&mut self, signature: &str) -> Result<()> {
        let pk = self
            .initiator_key
            .as_ref()
            .ok_or_else(|| fail("verifyInitiator: no initiator public key was pinned"))?;
        verify_sig(
            Some(signature),
            &self.transcript,
            pk,
            CTX_INITIATOR,
            "initiator",
        )?;
        self.initiator_key = None;
        Ok(())
    }

    /// The agreed key; refused while a pinned initiator has not been verified.
    pub fn into_result(self) -> Result<HandshakeResult> {
        if self.initiator_key.is_some() {
            return Err(fail(
                "initiator not yet authenticated — call verifyInitiator() first",
            ));
        }
        Ok(self.result)
    }
}
