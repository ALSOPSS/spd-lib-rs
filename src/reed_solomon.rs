//! Systematic Reed-Solomon erasure coding over GF(256), as the TypeScript library's
//! `internal/reed-solomon.ts`: primitive polynomial 0x11D, generator 2, and Cauchy parity rows
//! (`1 / (x_i ^ y_j)` with x_i = k + i, y_j = j), so every square submatrix of `[I | C]` is invertible
//! and any k of the k + m shards rebuild the data. The same rows as TypeScript, so a parity file
//! either side wrote repairs on the other.

use crate::error::{Error, Result};

struct Tables {
    exp: [u8; 512],
    log: [u8; 256],
}

const fn tables() -> Tables {
    let mut exp = [0u8; 512];
    let mut log = [0u8; 256];
    let mut x: u16 = 1;
    let mut i = 0;
    while i < 255 {
        exp[i] = x as u8;
        log[x as usize] = i as u8;
        x <<= 1;
        if x & 0x100 != 0 {
            x ^= 0x11d;
        }
        i += 1;
    }
    while i < 512 {
        exp[i] = exp[i - 255];
        i += 1;
    }
    Tables { exp, log }
}

static GF: Tables = tables();

fn mul(a: u8, b: u8) -> u8 {
    if a == 0 || b == 0 {
        return 0;
    }
    GF.exp[GF.log[a as usize] as usize + GF.log[b as usize] as usize]
}

fn div(a: u8, b: u8) -> u8 {
    debug_assert!(b != 0, "division by zero in GF(256)");
    if a == 0 {
        return 0;
    }
    GF.exp[(GF.log[a as usize] as usize + 255 - GF.log[b as usize] as usize) % 255]
}

fn encode_matrix(k: usize, m: usize) -> Vec<Vec<u8>> {
    (0..m)
        .map(|i| (0..k).map(|j| div(1, (k + i) as u8 ^ j as u8)).collect())
        .collect()
}

fn check_counts(k: usize, m: usize) -> Result<()> {
    if k == 0 || m == 0 || k + m > 255 {
        return Err(Error::InvalidParam(
            "Reed-Solomon: need 1..=254 data and parity shards, at most 255 in all".into(),
        ));
    }
    Ok(())
}

/// `m` parity shards for `data` (equal-length shards).
pub fn encode(data: &[Vec<u8>], m: usize) -> Result<Vec<Vec<u8>>> {
    let k = data.len();
    check_counts(k, m)?;
    let len = data[0].len();
    if data.iter().any(|d| d.len() != len) {
        return Err(Error::InvalidParam(
            "Reed-Solomon: all data shards must be the same length".into(),
        ));
    }
    let matrix = encode_matrix(k, m);
    Ok(matrix
        .iter()
        .map(|row| {
            (0..len)
                .map(|b| {
                    row.iter()
                        .zip(data)
                        .fold(0u8, |acc, (&c, d)| acc ^ mul(c, d[b]))
                })
                .collect()
        })
        .collect())
}

/// The `k` data shards rebuilt from surviving shards, each named by its index in `[data.., parity..]`.
/// The first `k` survivors are used.
pub fn reconstruct(
    k: usize,
    m: usize,
    indices: &[usize],
    shards: &[&[u8]],
) -> Result<Vec<Vec<u8>>> {
    check_counts(k, m)?;
    if indices.len() != shards.len() || indices.len() < k || indices.iter().any(|&i| i >= k + m) {
        return Err(Error::InvalidParam(format!(
            "Reed-Solomon: unrecoverable — only {} of {k} required shards survived",
            indices.len()
        )));
    }
    let len = shards[0].len();
    if shards.iter().any(|s| s.len() != len) {
        return Err(Error::InvalidParam(
            "Reed-Solomon: all surviving shards must be the same length".into(),
        ));
    }
    let parity = encode_matrix(k, m);
    let row_of = |idx: usize| -> Vec<u8> {
        if idx < k {
            let mut r = vec![0u8; k];
            r[idx] = 1;
            r
        } else {
            parity[idx - k].clone()
        }
    };
    let sub: Vec<Vec<u8>> = indices[..k].iter().map(|&i| row_of(i)).collect();
    let inv = invert(sub)?;
    let used = &shards[..k];
    Ok(inv
        .iter()
        .map(|row| {
            (0..len)
                .map(|b| {
                    row.iter()
                        .zip(used)
                        .fold(0u8, |acc, (&c, s)| acc ^ mul(c, s[b]))
                })
                .collect()
        })
        .collect())
}

/// Gauss-Jordan inversion over GF(256).
fn invert(m: Vec<Vec<u8>>) -> Result<Vec<Vec<u8>>> {
    let n = m.len();
    let mut aug: Vec<Vec<u8>> = m
        .into_iter()
        .enumerate()
        .map(|(i, mut row)| {
            row.extend((0..n).map(|j| u8::from(i == j)));
            row
        })
        .collect();
    for col in 0..n {
        let pivot = (col..n).find(|&r| aug[r][col] != 0).ok_or_else(|| {
            Error::InvalidParam(
                "Reed-Solomon: singular matrix — shard combination cannot reconstruct".into(),
            )
        })?;
        aug.swap(col, pivot);
        let inv = div(1, aug[col][col]);
        for x in aug[col].iter_mut() {
            *x = mul(*x, inv);
        }
        let pivot_row = aug[col].clone();
        for (r, row) in aug.iter_mut().enumerate() {
            let f = row[col];
            if r == col || f == 0 {
                continue;
            }
            for (x, &p) in row.iter_mut().zip(&pivot_row) {
                *x ^= mul(f, p);
            }
        }
    }
    Ok(aug.into_iter().map(|row| row[n..].to_vec()).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn subsets(n: usize, k: usize) -> Vec<Vec<usize>> {
        (0u32..1 << n)
            .filter(|m| m.count_ones() as usize == k)
            .map(|m| (0..n).filter(|i| m >> i & 1 == 1).collect())
            .collect()
    }

    #[test]
    fn field_tables_are_a_field() {
        for a in 1..=255u8 {
            assert_eq!(mul(a, div(1, a)), 1);
        }
        assert_eq!(mul(2, 0x80), 0x1d); // x^8 reduces by 0x11D
    }

    // The combination that broke a plain Vandermonde matrix (one data shard + all parity, k=4, m=3),
    // and every other one, for small codes.
    #[test]
    fn any_k_of_k_plus_m_shards_rebuild_the_data() {
        for (k, m) in [(1, 1), (4, 3), (5, 2), (6, 4)] {
            let data: Vec<Vec<u8>> = (0..k)
                .map(|i| (0..7).map(|b| (i * 31 + b * 7 + 3) as u8).collect())
                .collect();
            let parity = encode(&data, m).unwrap();
            let all: Vec<&[u8]> = data
                .iter()
                .chain(parity.iter())
                .map(Vec::as_slice)
                .collect();
            for keep in subsets(k + m, k) {
                let shards: Vec<&[u8]> = keep.iter().map(|&i| all[i]).collect();
                assert_eq!(
                    reconstruct(k, m, &keep, &shards).unwrap(),
                    data,
                    "k={k} m={m} keep={keep:?}"
                );
            }
        }
    }

    #[test]
    fn refuses_too_few_survivors() {
        let data = vec![vec![1u8; 4]; 3];
        let parity = encode(&data, 2).unwrap();
        assert!(reconstruct(3, 2, &[0, 3], &[&data[0], &parity[0]]).is_err());
    }
}
