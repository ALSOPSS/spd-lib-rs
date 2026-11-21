//! A client↔server secure channel, as the TypeScript library's `SPDTransport`, byte for byte, so either
//! end can be Rust or TypeScript:
//!
//! ```text
//! ClientHello V1 (65 B):   0x01 ‖ ecdhPub(32) ‖ salt(32)
//! ClientHello V2 (1249 B): 0x02 ‖ ecdhPub(32) ‖ salt(32) ‖ kemPub(1184)
//! ServerHello V2 (4430 B): 0x02 ‖ kemCt(1088) ‖ ML-DSA-65 sig(3309, zeros when unsigned) ‖ keyCommit(32)
//! ECDH: libsodium crypto_kx (X25519, BLAKE2b-512(q ‖ clientPk ‖ serverPk)) with the server's static key
//! IKM  = c2sShare ‖ s2cShare [‖ kemSS]; with a PSK: IKM ⊕ HMAC-SHA3-512(psk, "spd-transport-v2-psk" ‖ IKM)
//! PRK  = HMAC-SHA3-512(salt, IKM ‖ "spd-transport-v1-hkdf-info")
//! c2s, s2c, psk-export = HMAC-SHA3-512(PRK, label ‖ 0x01)[..32]
//! keyCommit = HMAC-SHA3-256(c2s ‖ s2c, "spd-transport-key-commit-v1")
//! signed (V2) = SHA3-512("spd-transport-v2-transcript-sig-v2" ‖ ClientHello ‖ kemCt ‖ serverStaticPub ‖ keyCommit)
//! frame = 0x01 ‖ counter(u64 BE) ‖ XChaCha20-Poly1305(key, nonce = counter BE ‖ 0¹⁶, msg)
//! ```
//!
//! Each direction has its own key and counter; received counters pass a 1024-frame sliding replay
//! window, committed only after the frame authenticates. With padding, `msg` = u16 BE length ‖
//! plaintext, zero-padded to a multiple of 64.
//!
//! TypeScript's process-wide `setStrictMode` / `setRequireV2` are per-call options here
//! ([`ClientOptions::strict`], [`ServerOptions`]). A PSK must be exactly 32 bytes.

use crate::error::{Error, Result};
use crate::kdf::Secret;
use crate::pq;
use crate::signature::{
    ML_DSA65_SECRET_KEY_BYTES, ML_DSA65_SIGNATURE_BYTES, ml_import, ml_sign, ml_verify,
};
use crate::util::{b64url_encode, ct_eq, random_array};
use crate::{Spd, aead};
use blake2::{Blake2b512, Digest};
use hmac::{KeyInit, Mac, SimpleHmac};
use sha3::{Sha3_256, Sha3_512};
use std::io::{Read, Write};
use std::path::Path;
use zeroize::{Zeroize, Zeroizing};

const VERSION_V1: u8 = 1;
const VERSION_V2: u8 = 2;
const LABEL_C2S: &[u8] = b"spd-transport-v1-client-to-server";
const LABEL_S2C: &[u8] = b"spd-transport-v1-server-to-client";
const LABEL_KDF: &[u8] = b"spd-transport-v1-hkdf-info";
const LABEL_PSK: &[u8] = b"spd-transport-v2-psk";
const LABEL_KEY_COMMIT: &[u8] = b"spd-transport-key-commit-v1";
const LABEL_SIG_V2: &[u8] = b"spd-transport-v2-transcript-sig-v2";
const TAG_BYTES: usize = 16;
const KEY_COMMIT_BYTES: usize = 32;
const REPLAY_WINDOW: u64 = 1024;
const PAD_BLOCK: usize = 64;

pub const CLIENT_HELLO_V1_BYTES: usize = 1 + 32 + 32;
pub const CLIENT_HELLO_V2_BYTES: usize = 1 + 32 + 32 + pq::KEM_PUB_BYTES;
pub const SERVER_HELLO_V2_BYTES: usize =
    1 + pq::KEM_CT_BYTES + ML_DSA65_SIGNATURE_BYTES + KEY_COMMIT_BYTES;

fn fail(msg: impl std::fmt::Display) -> Error {
    Error::Protocol(format!("SPDTransport: {msg}"))
}

// ── Key derivation ──────────────────────────────────────────────────────────

fn hmac512(key: &[u8], parts: &[&[u8]]) -> Zeroizing<Vec<u8>> {
    let mut m = <SimpleHmac<Sha3_512> as KeyInit>::new_from_slice(key).expect("any key length");
    for p in parts {
        m.update(p);
    }
    Zeroizing::new(m.finalize().into_bytes().to_vec())
}

/// crypto_kx: (c2s share, s2c share), i.e. the client's tx and rx.
fn kx(
    my_secret: &[u8; 32],
    their_public: &[u8],
    client_pk: &[u8],
    server_pk: &[u8],
) -> Result<Zeroizing<[u8; 64]>> {
    let q = pq::x25519(my_secret, their_public)?;
    let mut keys = Blake2b512::new()
        .chain_update(*q)
        .chain_update(client_pk)
        .chain_update(server_pk)
        .finalize();
    // keys[0..32] = client rx = s2c; keys[32..64] = client tx = c2s.
    let mut out = Zeroizing::new([0u8; 64]);
    out[..32].copy_from_slice(&keys[32..]);
    out[32..].copy_from_slice(&keys[..32]);
    keys.as_mut_slice().zeroize();
    Ok(out)
}

fn mix_psk(ikm: &[u8], psk: &[u8]) -> Zeroizing<Vec<u8>> {
    let mixed = hmac512(psk, &[LABEL_PSK, ikm]);
    Zeroizing::new(
        ikm.iter()
            .enumerate()
            .map(|(i, b)| b ^ mixed[i % mixed.len()])
            .collect(),
    )
}

struct Keys {
    c2s: Zeroizing<[u8; 32]>,
    s2c: Zeroizing<[u8; 32]>,
    psk: Zeroizing<[u8; 32]>,
}

fn derive_keys(ikm: &[u8], salt: &[u8], psk: Option<&[u8]>) -> Keys {
    let ikm = match psk {
        Some(p) => mix_psk(ikm, p),
        None => Zeroizing::new(ikm.to_vec()),
    };
    let prk = hmac512(salt, &[&ikm, LABEL_KDF]);
    let take = |label: &[u8]| {
        let mut k = Zeroizing::new([0u8; 32]);
        k.copy_from_slice(&hmac512(&prk, &[label, &[1]])[..32]);
        k
    };
    Keys {
        c2s: take(LABEL_C2S),
        s2c: take(LABEL_S2C),
        psk: take(LABEL_PSK),
    }
}

fn key_commitment(k: &Keys) -> [u8; 32] {
    let mut m =
        <SimpleHmac<Sha3_256> as KeyInit>::new_from_slice(&[&k.c2s[..], &k.s2c[..]].concat())
            .expect("any key length");
    m.update(LABEL_KEY_COMMIT);
    m.finalize().into_bytes().into()
}

fn signed_transcript(
    client_hello: &[u8],
    kem_ct: &[u8],
    server_pub: &[u8],
    commit: &[u8],
) -> [u8; 64] {
    Sha3_512::new()
        .chain_update(LABEL_SIG_V2)
        .chain_update(client_hello)
        .chain_update(kem_ct)
        .chain_update(server_pub)
        .chain_update(commit)
        .finalize()
        .into()
}

// ── Session ─────────────────────────────────────────────────────────────────

/// An established session: [`encrypt`](Self::encrypt) frames for the peer, [`decrypt`](Self::decrypt)
/// the peer's. Keys are zeroed on drop.
pub struct Session {
    send_key: Zeroizing<[u8; 32]>,
    recv_key: Zeroizing<[u8; 32]>,
    psk_export: Zeroizing<[u8; 32]>,
    send_counter: u64,
    high_water: Option<u64>,
    window: [u64; (REPLAY_WINDOW / 64) as usize],
    padding: bool,
}

fn nonce(counter: u64) -> [u8; 24] {
    let mut n = [0u8; 24];
    n[..8].copy_from_slice(&counter.to_be_bytes());
    n
}

/// `w << n` over a 1024-bit little-endian word array (bit i = counter `high_water - i`).
fn shift_window(w: &mut [u64; 16], n: u64) {
    let (words, bits) = ((n / 64) as usize, (n % 64) as u32);
    for i in (0..16usize).rev() {
        let lo = i.checked_sub(words).map_or(0, |j| w[j]);
        let below = i.checked_sub(words + 1).map_or(0, |j| w[j]);
        w[i] = if bits == 0 {
            lo
        } else {
            lo << bits | below >> (64 - bits)
        };
    }
}

impl Session {
    fn new(keys: Keys, is_client: bool, padding: bool) -> Session {
        let (send_key, recv_key) = if is_client {
            (keys.c2s, keys.s2c)
        } else {
            (keys.s2c, keys.c2s)
        };
        Session {
            send_key,
            recv_key,
            psk_export: keys.psk,
            send_counter: 0,
            high_water: None,
            window: [0; 16],
            padding,
        }
    }

    pub fn encrypt(&mut self, plaintext: &[u8]) -> Result<Vec<u8>> {
        if self.send_counter == u64::MAX {
            return Err(fail("nonce counter exhausted — re-key required"));
        }
        let counter = self.send_counter;
        let msg: Zeroizing<Vec<u8>> = if self.padding {
            if plaintext.len() > 0xfffd {
                return Err(fail("plaintext too large for padded frame"));
            }
            let mut m = Zeroizing::new((plaintext.len() as u16).to_be_bytes().to_vec());
            m.extend_from_slice(plaintext);
            let rem = m.len() % PAD_BLOCK;
            if rem != 0 {
                let n = m.len() + PAD_BLOCK - rem;
                m.resize(n, 0);
            }
            m
        } else {
            Zeroizing::new(plaintext.to_vec())
        };
        self.send_counter += 1;
        let mut frame = vec![VERSION_V1];
        frame.extend_from_slice(&counter.to_be_bytes());
        frame.extend_from_slice(&aead::plain_encrypt(
            &*self.send_key,
            &nonce(counter),
            &msg,
            &[],
        ));
        Ok(frame)
    }

    pub fn decrypt(&mut self, frame: &[u8]) -> Result<Vec<u8>> {
        if frame.len() < 1 + 8 + TAG_BYTES {
            return Err(fail("frame too short"));
        }
        if frame[0] != VERSION_V1 {
            return Err(fail(format!("unsupported frame version {}", frame[0])));
        }
        let counter = u64::from_be_bytes(frame[1..9].try_into().expect("8 bytes"));
        // Work out the window update, but commit it only once the frame authenticates: a forged frame
        // must not mark a counter seen and get the genuine one refused later.
        let mut window = self.window;
        match self.high_water {
            Some(hw) if counter <= hw => {
                let age = hw - counter;
                if age >= REPLAY_WINDOW {
                    return Err(fail(format!(
                        "replay detected — counter {counter} outside window"
                    )));
                }
                let (word, bit) = ((age / 64) as usize, age % 64);
                if window[word] >> bit & 1 == 1 {
                    return Err(fail(format!(
                        "replay detected — counter {counter} already seen"
                    )));
                }
                window[word] |= 1 << bit;
            }
            hw => {
                // TypeScript starts its high-water mark at -1, so the first advance is counter + 1.
                let advance = hw.map_or(u128::from(counter) + 1, |h| u128::from(counter - h));
                if advance >= u128::from(REPLAY_WINDOW) {
                    window = [0; 16];
                } else {
                    shift_window(&mut window, advance as u64);
                }
                window[0] |= 1;
            }
        }
        let plain = Zeroizing::new(
            aead::plain_decrypt(&*self.recv_key, &nonce(counter), &frame[9..], &[]).map_err(
                |_| fail("authentication failed — possible tampering or wrong session key"),
            )?,
        );
        self.window = window;
        self.high_water = Some(self.high_water.map_or(counter, |h| h.max(counter)));
        if self.padding {
            if plain.len() < 2 {
                return Err(fail("padded frame too short"));
            }
            let len = u16::from_be_bytes([plain[0], plain[1]]) as usize;
            if len + 2 > plain.len() {
                return Err(fail("invalid padding length"));
            }
            return Ok(plain[2..2 + len].to_vec());
        }
        Ok(plain.to_vec())
    }

    /// Encrypts `spd` as one frame (its JSON-format bytes, as TS `wrapSPD` sends them).
    pub fn wrap_spd(&mut self, spd: &mut Spd, secret: Secret) -> Result<Vec<u8>> {
        let bytes = Zeroizing::new(spd.to_json_bytes(secret, None)?);
        self.encrypt(&bytes)
    }

    /// Opens a frame made by [`wrap_spd`](Self::wrap_spd) (or TS `wrapSPD`).
    pub fn unwrap_spd(&mut self, frame: &[u8], secret: Secret) -> Result<Spd> {
        Spd::from_json_bytes(&self.decrypt(frame)?, secret, None)
    }

    /// 32 bytes to pass as the PSK of a later connection.
    pub fn export_psk(&self) -> Zeroizing<[u8; 32]> {
        self.psk_export.clone()
    }

    pub fn send_counter_remaining(&self) -> u64 {
        u64::MAX - self.send_counter
    }

    /// True once at most `fraction` (0, 1] of the send counter's range is left; time to re-key.
    pub fn is_near_exhaustion(&self, fraction: f64) -> Result<bool> {
        if !(fraction > 0.0 && fraction <= 1.0) {
            return Err(fail("thresholdFraction must be in (0, 1]"));
        }
        let numer = (fraction * 1_000_000.0).round() as u128;
        let threshold = u128::from(u64::MAX) * numer / 1_000_000;
        Ok(u128::from(self.send_counter_remaining()) <= threshold)
    }
}

// ── Identities ──────────────────────────────────────────────────────────────

/// A server's long-term keys: X25519 (`public_key` goes to clients) and optionally an ML-DSA-65 pair
/// that signs every ServerHello (clients pin `signing_pub_key`).
pub struct ServerIdentity {
    pub public_key: [u8; 32],
    pub private_key: Zeroizing<[u8; 32]>,
    pub signing_priv_key: Option<Zeroizing<Vec<u8>>>,
    pub signing_pub_key: Option<Vec<u8>>,
}

impl ServerIdentity {
    pub fn generate() -> ServerIdentity {
        let kp = pq::x25519_pair();
        ServerIdentity {
            public_key: kp.public,
            private_key: kp.secret,
            signing_priv_key: None,
            signing_pub_key: None,
        }
    }

    /// Adds a fresh ML-DSA-65 signing pair (TS `generateCertKeyPair`).
    pub fn with_signing_key(mut self) -> ServerIdentity {
        let kp = crate::signature::generate_signing_key_pair(false);
        self.signing_priv_key = Some(Zeroizing::new(kp.private_key));
        self.signing_pub_key = Some(kp.public_key);
        self
    }

    /// `<base>.pub`, `<base>.key` (0600), and when present `<base>.cert`, `<base>.csig` (0600): raw bytes,
    /// the files TS `saveServerIdentity` writes.
    pub fn save(&self, base: impl AsRef<Path>) -> Result<()> {
        let base = base.as_ref();
        let at = |ext: &str| {
            let mut s = base.as_os_str().to_owned();
            s.push(ext);
            std::path::PathBuf::from(s)
        };
        std::fs::write(at(".pub"), self.public_key)?;
        crate::key_material::write_private(&at(".key"), &*self.private_key)?;
        if let Some(k) = &self.signing_pub_key {
            std::fs::write(at(".cert"), k)?;
        }
        if let Some(k) = &self.signing_priv_key {
            crate::key_material::write_private(&at(".csig"), k)?;
        }
        Ok(())
    }

    pub fn load(base: impl AsRef<Path>) -> Result<ServerIdentity> {
        let base = base.as_ref();
        let at = |ext: &str| {
            let mut s = base.as_os_str().to_owned();
            s.push(ext);
            std::path::PathBuf::from(s)
        };
        let key32 = |v: Vec<u8>, what: &str| -> Result<[u8; 32]> {
            v.try_into()
                .map_err(|_| fail(format!("{what} must be 32 bytes")))
        };
        let public_key = key32(std::fs::read(at(".pub"))?, "server public key")?;
        let private_key = Zeroizing::new(key32(std::fs::read(at(".key"))?, "server private key")?);
        let signing_priv_key = std::fs::read(at(".csig")).ok().map(Zeroizing::new);
        if signing_priv_key
            .as_ref()
            .is_some_and(|k| k.len() != ML_DSA65_SECRET_KEY_BYTES)
        {
            return Err(fail("signing key must be an ML-DSA-65 secret key"));
        }
        Ok(ServerIdentity {
            public_key,
            private_key,
            signing_priv_key,
            signing_pub_key: std::fs::read(at(".cert")).ok(),
        })
    }
}

// ── Client ──────────────────────────────────────────────────────────────────

/// Client settings (TS `SPDClientConnectOptions`).
#[derive(Clone, Default)]
pub struct ClientOptions {
    /// Force the classical-only V1 handshake (servers refuse it by default).
    pub v1: bool,
    /// The server's ML-DSA-65 public key; the ServerHello must then be signed by it.
    pub pinned_signing_key: Option<Vec<u8>>,
    /// Mixed into the key derivation; must match the server's.
    pub psk: Option<Vec<u8>>,
    /// Pad frames to multiples of 64 bytes; must match the server's.
    pub padding: bool,
    /// Refuse to start without `pinned_signing_key`, or over V1 (TS `setStrictMode`, default off): an
    /// unpinned client cannot tell a signed ServerHello from an unsigned one, so the session would rest
    /// on the server's classical X25519 key alone.
    pub strict: bool,
}

/// What [`client_connect`] returns: a V1 session is ready at once; V2 waits for the ServerHello.
pub enum ClientHandshake {
    Ready(Session),
    Pending(PendingClient),
}

pub struct PendingClient {
    kem: ml_kem::DecapsulationKey768,
    shares: Zeroizing<[u8; 64]>,
    salt: [u8; 32],
    client_hello: Vec<u8>,
    server_pub: Vec<u8>,
    opts: ClientOptions,
}

impl ClientHandshake {
    /// Finishes with the server's reply (TS `processServerHello`). V1 has no reply: pass `None`.
    pub fn finish(self, server_hello: Option<&[u8]>) -> Result<Session> {
        match (self, server_hello) {
            (ClientHandshake::Ready(s), None) => Ok(s),
            (ClientHandshake::Ready(_), Some(_)) => Err(fail(
                "processServerHello() called on a V1 session — V1 has no ServerHello step",
            )),
            (ClientHandshake::Pending(_), None) => {
                Err(fail("must call processServerHello before using session"))
            }
            (ClientHandshake::Pending(p), Some(h)) => p.process(h),
        }
    }
}

impl PendingClient {
    fn process(self, hello: &[u8]) -> Result<Session> {
        if hello.len() != SERVER_HELLO_V2_BYTES {
            return Err(fail(format!(
                "invalid ServerHello length {} (expected {SERVER_HELLO_V2_BYTES})",
                hello.len()
            )));
        }
        if hello[0] != VERSION_V2 {
            return Err(fail(format!(
                "unsupported ServerHello version {}",
                hello[0]
            )));
        }
        let kem_ct = &hello[1..1 + pq::KEM_CT_BYTES];
        let sig = &hello[1 + pq::KEM_CT_BYTES..1 + pq::KEM_CT_BYTES + ML_DSA65_SIGNATURE_BYTES];
        let commit = &hello[SERVER_HELLO_V2_BYTES - KEY_COMMIT_BYTES..];
        if let Some(pk) = &self.opts.pinned_signing_key {
            let t = signed_transcript(&self.client_hello, kem_ct, &self.server_pub, commit);
            if !ml_verify(sig, &t, &[], pk) {
                return Err(fail(
                    "ML-DSA-65 certificate verification failed — possible MitM",
                ));
            }
        }
        let kem_ss = pq::kem_decapsulate(&self.kem, kem_ct)?;
        let ikm = Zeroizing::new([&self.shares[..], &kem_ss[..]].concat());
        let keys = derive_keys(&ikm, &self.salt, self.opts.psk.as_deref());
        if !ct_eq(&key_commitment(&keys), commit) {
            return Err(fail(
                "key commitment mismatch — possible MitM or derivation error",
            ));
        }
        Ok(Session::new(keys, true, self.opts.padding))
    }
}

/// Starts a session to the server with X25519 public key `server_pub` (TS `clientConnect`): send the
/// returned ClientHello, then [`ClientHandshake::finish`] with the reply.
pub fn client_connect(
    server_pub: &[u8],
    opts: &ClientOptions,
) -> Result<(ClientHandshake, Vec<u8>)> {
    check_psk(opts.psk.as_deref())?;
    if opts.strict && (opts.v1 || opts.pinned_signing_key.is_none()) {
        return Err(fail(
            "strict mode requires the client to pin the server signing key (ML-DSA-65) and use V2",
        ));
    }
    let eph = pq::x25519_pair();
    let salt = random_array::<32>();
    let shares = kx(&eph.secret, server_pub, &eph.public, server_pub)?;
    if opts.v1 {
        let keys = derive_keys(&*shares, &salt, opts.psk.as_deref());
        let hello = [&[VERSION_V1][..], &eph.public, &salt].concat();
        // TS V1 sessions never pad.
        return Ok((
            ClientHandshake::Ready(Session::new(keys, true, false)),
            hello,
        ));
    }
    let (kem, kem_pub) = pq::kem_pair();
    let client_hello = [&[VERSION_V2][..], &eph.public, &salt, &kem_pub].concat();
    Ok((
        ClientHandshake::Pending(PendingClient {
            kem,
            shares,
            salt,
            client_hello: client_hello.clone(),
            server_pub: server_pub.to_vec(),
            opts: opts.clone(),
        }),
        client_hello,
    ))
}

/// A PSK, when given, must be exactly 32 bytes (what [`Session::export_psk`] returns).
fn check_psk(psk: Option<&[u8]>) -> Result<()> {
    match psk {
        Some(p) if p.len() != 32 => Err(fail(format!(
            "PSK must be exactly 32 bytes (got {})",
            p.len()
        ))),
        _ => Ok(()),
    }
}

// ── Server ──────────────────────────────────────────────────────────────────

/// Server settings. The defaults match TypeScript's: V1 refused, unsigned ServerHellos allowed.
#[derive(Clone)]
pub struct ServerOptions {
    pub psk: Option<Vec<u8>>,
    pub padding: bool,
    /// Refuse classical-only V1 clients (TS `setRequireV2`, default on).
    pub require_v2: bool,
    /// Refuse to serve without an ML-DSA-65 signing key (TS `setStrictMode`, default off).
    pub strict: bool,
}

impl Default for ServerOptions {
    fn default() -> Self {
        ServerOptions {
            psk: None,
            padding: false,
            require_v2: true,
            strict: false,
        }
    }
}

/// Answers a ClientHello (TS `serverAccept`): the session, and for V2 the ServerHello to send back.
pub fn server_accept(
    identity: &ServerIdentity,
    client_hello: &[u8],
    opts: &ServerOptions,
) -> Result<(Session, Option<Vec<u8>>)> {
    let Some(&version) = client_hello.first() else {
        return Err(fail("empty ClientHello"));
    };
    let psk = opts.psk.as_deref();
    check_psk(psk)?;
    match (version, client_hello.len()) {
        (VERSION_V1, CLIENT_HELLO_V1_BYTES) => {
            if opts.require_v2 {
                return Err(fail(
                    "V1 (classical-only) ClientHello rejected — every session must use the V2 hybrid (ML-KEM-768) handshake.",
                ));
            }
            let (eph, salt) = (&client_hello[1..33], &client_hello[33..65]);
            let shares = kx(&identity.private_key, eph, eph, &identity.public_key)?;
            Ok((
                Session::new(derive_keys(&*shares, salt, psk), false, false),
                None,
            ))
        }
        (VERSION_V2, CLIENT_HELLO_V2_BYTES) => {
            let (eph, salt, kem_pub) = (
                &client_hello[1..33],
                &client_hello[33..65],
                &client_hello[65..],
            );
            let shares = kx(&identity.private_key, eph, eph, &identity.public_key)?;
            let (kem_ct, kem_ss) = pq::kem_encapsulate(kem_pub)?;
            let ikm = Zeroizing::new([&shares[..], &kem_ss[..]].concat());
            let keys = derive_keys(&ikm, salt, psk);
            if opts.strict && identity.signing_priv_key.is_none() {
                return Err(fail("strict mode requires server signing key (ML-DSA-65)"));
            }
            let commit = key_commitment(&keys);
            let sig = match &identity.signing_priv_key {
                Some(sk) => {
                    let t = signed_transcript(client_hello, &kem_ct, &identity.public_key, &commit);
                    ml_sign(&ml_import(sk)?, &t, &[])
                }
                None => vec![0u8; ML_DSA65_SIGNATURE_BYTES],
            };
            let hello = [&[VERSION_V2][..], &kem_ct, &sig, &commit].concat();
            Ok((Session::new(keys, false, opts.padding), Some(hello)))
        }
        (v, n) => Err(fail(format!(
            "unrecognized ClientHello (version={v}, length={n})"
        ))),
    }
}

/// True when `hello` has a ClientHello's length and version byte (TS `validateClientHello`).
pub fn validate_client_hello(hello: &[u8]) -> bool {
    matches!(
        (hello.len(), hello.first()),
        (CLIENT_HELLO_V1_BYTES, Some(&VERSION_V1)) | (CLIENT_HELLO_V2_BYTES, Some(&VERSION_V2))
    )
}

/// 32 random bytes, base64url (TS `generateSessionToken`).
pub fn generate_session_token() -> String {
    b64url_encode(&random_array::<32>())
}

// ── Driving a handshake over a channel ──────────────────────────────────────

/// Moves whole messages to and from the peer (TS `SPDTransportIo`). Deadlines belong to the channel
/// (e.g. `TcpStream::set_read_timeout`).
pub trait TransportIo {
    fn send(&mut self, bytes: &[u8]) -> Result<()>;
    fn receive(&mut self) -> Result<Vec<u8>>;
}

/// [`TransportIo`] over any byte stream, each message prefixed by its u32 BE length. This framing is
/// this crate's, not TypeScript's (whose `SPDTransportIo` leaves framing to the caller); a TS peer
/// on a raw stream must use the same prefix.
pub struct StreamIo<S> {
    pub stream: S,
    pub max_message: usize,
}

impl<S> StreamIo<S> {
    /// Messages up to 16 MiB.
    pub fn new(stream: S) -> Self {
        StreamIo {
            stream,
            max_message: 16 << 20,
        }
    }
}

impl<S: Read + Write> TransportIo for StreamIo<S> {
    fn send(&mut self, bytes: &[u8]) -> Result<()> {
        let len = u32::try_from(bytes.len()).map_err(|_| fail("message too large"))?;
        self.stream.write_all(&len.to_be_bytes())?;
        self.stream.write_all(bytes)?;
        self.stream.flush()?;
        Ok(())
    }

    fn receive(&mut self) -> Result<Vec<u8>> {
        let mut len = [0u8; 4];
        self.stream.read_exact(&mut len)?;
        let len = u32::from_be_bytes(len) as usize;
        if len > self.max_message {
            return Err(fail(format!("message of {len} bytes exceeds the limit")));
        }
        let mut buf = vec![0u8; len];
        self.stream.read_exact(&mut buf)?;
        Ok(buf)
    }
}

/// Runs the client side over `io` (TS `connect`).
pub fn connect(
    server_pub: &[u8],
    io: &mut impl TransportIo,
    opts: &ClientOptions,
) -> Result<Session> {
    let (hs, hello) = client_connect(server_pub, opts)?;
    io.send(&hello)?;
    match hs {
        ClientHandshake::Ready(s) => Ok(s),
        pending => pending.finish(Some(&io.receive()?)),
    }
}

/// Runs the server side over `io` (TS `accept`).
pub fn accept(
    identity: &ServerIdentity,
    io: &mut impl TransportIo,
    opts: &ServerOptions,
) -> Result<Session> {
    let hello = io.receive()?;
    let (session, reply) = server_accept(identity, &hello, opts)?;
    if let Some(r) = reply {
        io.send(&r)?;
    }
    Ok(session)
}
