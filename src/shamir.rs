//! Shamir secret sharing over GF(2^8) (SPEC.md §10): v2 shares with a set id
//! and secret-shared integrity tag; legacy v1 shares (`x ‖ f(x)…`) combine only.

use crate::error::{Error, Result};
use crate::util::{b64url_decode, b64url_encode, ct_eq, random_bytes};
use sha3::{Digest, Sha3_256};

const V2_MARKER: u8 = 0x00;
const V2_VERSION: u8 = 0x02;
const SET_ID_BYTES: usize = 16;
const TAG_BYTES: usize = 32;
const V2_HEADER: usize = 4 + SET_ID_BYTES;
const TAG_LABEL: &[u8] = b"spd-shamir-v2";

/// Branch-free multiply in GF(2^8) with polynomial 0x11b.
pub fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0u8;
    for _ in 0..8 {
        p ^= a & 0u8.wrapping_sub(b & 1);
        let carry = 0u8.wrapping_sub(a >> 7);
        a = (a << 1) ^ (carry & 0x1b);
        b >>= 1;
    }
    p
}

pub fn gf_inv(a: u8) -> u8 {
    // a^254 by square-and-multiply; gf_inv(0) is 0 (never used: x != 0 is enforced).
    let mut result = 1u8;
    let mut base = a;
    let mut e = 254u32;
    while e > 0 {
        if e & 1 == 1 {
            result = gf_mul(result, base);
        }
        base = gf_mul(base, base);
        e >>= 1;
    }
    result
}

fn eval(coeffs: &[u8], x: u8) -> u8 {
    coeffs.iter().rev().fold(0u8, |acc, &c| gf_mul(acc, x) ^ c)
}

fn interpolate_at_zero(points: &[(u8, u8)]) -> u8 {
    let mut secret = 0u8;
    for (i, &(xi, yi)) in points.iter().enumerate() {
        let (mut num, mut den) = (1u8, 1u8);
        for (j, &(xj, _)) in points.iter().enumerate() {
            if i == j {
                continue;
            }
            num = gf_mul(num, xj);
            den = gf_mul(den, xi ^ xj);
        }
        secret ^= gf_mul(yi, gf_mul(num, gf_inv(den)));
    }
    secret
}

fn integrity_tag(set_id: &[u8], k: u8, secret: &[u8]) -> [u8; 32] {
    Sha3_256::new()
        .chain_update(TAG_LABEL)
        .chain_update(set_id)
        .chain_update([k])
        .chain_update(secret)
        .finalize()
        .into()
}

fn check_xs(xs: &[u8]) -> Result<()> {
    let mut seen = [false; 256];
    for &x in xs {
        if x == 0 {
            return Err(Error::InvalidParam(
                "SPDShamir: x-coordinate 0 is reserved for the secret".into(),
            ));
        }
        if seen[x as usize] {
            return Err(Error::InvalidParam(
                "SPDShamir: duplicate x-coordinates in shares".into(),
            ));
        }
        seen[x as usize] = true;
    }
    Ok(())
}

fn recover(xs: &[u8], shares: &[&[u8]], offset: usize, len: usize) -> Vec<u8> {
    (0..len)
        .map(|b| {
            interpolate_at_zero(
                &xs.iter()
                    .zip(shares)
                    .map(|(&x, s)| (x, s[offset + b]))
                    .collect::<Vec<_>>(),
            )
        })
        .collect()
}

/// Splits `secret` into `n` v2 shares, any `k` of which reconstruct it.
pub fn split(secret: &[u8], n: u8, k: u8) -> Result<Vec<Vec<u8>>> {
    if n < 2 {
        return Err(Error::InvalidParam("SPDShamir: n must be 2–255".into()));
    }
    if k < 2 || k > n {
        return Err(Error::InvalidParam("SPDShamir: k must be 2–n".into()));
    }
    if secret.is_empty() {
        return Err(Error::InvalidParam(
            "SPDShamir: secret must not be empty".into(),
        ));
    }
    let set_id = random_bytes(SET_ID_BYTES);
    let mut payload = secret.to_vec();
    payload.extend_from_slice(&integrity_tag(&set_id, k, secret));

    let mut shares: Vec<Vec<u8>> = (1..=n)
        .map(|x| {
            let mut s = Vec::with_capacity(V2_HEADER + payload.len());
            s.extend_from_slice(&[V2_MARKER, V2_VERSION, k, x]);
            s.extend_from_slice(&set_id);
            s
        })
        .collect();
    for &byte in &payload {
        let mut coeffs = random_bytes(k as usize);
        coeffs[0] = byte;
        for (i, share) in shares.iter_mut().enumerate() {
            share.push(eval(&coeffs, (i + 1) as u8));
        }
    }
    Ok(shares)
}

/// Reconstructs the secret from v2 (or legacy v1) shares.
pub fn combine(shares: &[Vec<u8>]) -> Result<Vec<u8>> {
    if shares.len() < 2 {
        return Err(Error::InvalidParam(
            "SPDShamir: need at least 2 shares to combine".into(),
        ));
    }
    let first = &shares[0];
    let refs: Vec<&[u8]> = shares.iter().map(|s| s.as_slice()).collect();
    if first.first() == Some(&V2_MARKER) {
        if first.len() < V2_HEADER + TAG_BYTES + 1 {
            return Err(Error::Format("SPDShamir: share too short".into()));
        }
        if first[1] != V2_VERSION {
            return Err(Error::Format(format!(
                "SPDShamir: unsupported share version {}",
                first[1]
            )));
        }
        let k = first[2];
        let set_id = &first[4..V2_HEADER];
        for s in shares {
            if s.len() != first.len() || s[0] != V2_MARKER || s[1] != V2_VERSION {
                return Err(Error::Format(
                    "SPDShamir: all shares must have the same length and format".into(),
                ));
            }
            if s[2] != k || !ct_eq(&s[4..V2_HEADER], set_id) {
                return Err(Error::Format(
                    "SPDShamir: shares come from different split() calls".into(),
                ));
            }
        }
        let xs: Vec<u8> = shares.iter().map(|s| s[3]).collect();
        check_xs(&xs)?;
        if shares.len() < k as usize {
            return Err(Error::InvalidParam(format!(
                "SPDShamir: need at least {k} shares to combine (got {})",
                shares.len()
            )));
        }
        let payload_len = first.len() - V2_HEADER;
        let payload = recover(
            &xs[..k as usize],
            &refs[..k as usize],
            V2_HEADER,
            payload_len,
        );
        let (secret, tag) = payload.split_at(payload_len - TAG_BYTES);
        if !ct_eq(tag, &integrity_tag(set_id, k, secret)) {
            return Err(Error::AuthenticationFailed);
        }
        return Ok(secret.to_vec());
    }
    let len = first
        .len()
        .checked_sub(1)
        .filter(|l| *l > 0)
        .ok_or_else(|| Error::Format("SPDShamir: shares must have length > 1".into()))?;
    if shares.iter().any(|s| s.len() != first.len()) {
        return Err(Error::Format(
            "SPDShamir: all shares must have the same length".into(),
        ));
    }
    let xs: Vec<u8> = shares.iter().map(|s| s[0]).collect();
    check_xs(&xs)?;
    Ok(recover(&xs, &refs, 1, len))
}

pub fn encode_share(share: &[u8]) -> String {
    b64url_encode(share)
}
pub fn decode_share(encoded: &str) -> Result<Vec<u8>> {
    b64url_decode(encoded)
}
