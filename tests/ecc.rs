//! The `.ecc` sidecar on real SPD files: a rotten file is repaired in place only when the repair opens
//! with the passphrase, written beside it without one, and never replaced by a forged sidecar.

use spd_lib::ecc::{self, EccOptions};
use spd_lib::{KeyProfile, Secret, Spd, Value};
use std::path::PathBuf;

const PASS: &str = "ecc-test-passphrase-Tr0ub4dor&3";

fn tmp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("spd-ecc-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d.join("data.spd")
}

fn write(path: &PathBuf, text: &str) -> Vec<u8> {
    let mut s = Spd::with_profile(KeyProfile::Standard);
    s.set_passkey(PASS).unwrap();
    s.add("text", &Value::from(text)).unwrap();
    // Incompressible, so the file is ~20 KB of several blocks.
    let mut x: u32 = 0x9e37_79b9;
    let blob: Vec<u8> = (0..20_000)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            x as u8
        })
        .collect();
    s.add("blob", &Value::Bytes(blob)).unwrap();
    s.save_binary(path, Secret::Passphrase(PASS), None).unwrap();
    std::fs::read(path).unwrap()
}

fn rot(path: &PathBuf) {
    let mut b = std::fs::read(path).unwrap();
    for i in [40, 600, 5000] {
        b[i] ^= 0x77;
    }
    std::fs::write(path, b).unwrap();
}

fn opts() -> EccOptions {
    EccOptions {
        block_size: 4096,
        ..Default::default()
    }
}

#[test]
fn repairs_in_place_when_the_repair_opens_with_the_passphrase() {
    let p = tmp("inplace");
    let orig = write(&p, "keep me");
    ecc::write_parity_file(&p, opts()).unwrap();
    rot(&p);
    assert!(Spd::load_file(&p, Secret::Passphrase(PASS), None).is_err());
    let r = ecc::repair_bit_rot(&p, Some(Secret::Passphrase(PASS))).unwrap();
    assert!(r.result.repaired && r.verified);
    assert_eq!(r.repaired_path.as_ref(), Some(&p));
    assert_eq!(std::fs::read(&p).unwrap(), orig);
    // Intact now: nothing more to do.
    assert!(
        !ecc::repair_bit_rot(&p, Some(Secret::Passphrase(PASS)))
            .unwrap()
            .result
            .repaired
    );
}

#[test]
fn without_a_passphrase_the_repair_goes_beside_the_original() {
    let p = tmp("beside");
    let orig = write(&p, "keep me");
    ecc::write_parity_file(&p, opts()).unwrap();
    rot(&p);
    let rotten = std::fs::read(&p).unwrap();
    let r = ecc::repair_bit_rot(&p, None).unwrap();
    assert!(r.result.repaired && !r.verified);
    let beside = PathBuf::from(format!("{}.repaired", p.display()));
    assert_eq!(r.repaired_path.as_ref(), Some(&beside));
    assert_eq!(std::fs::read(&beside).unwrap(), orig);
    assert_eq!(
        std::fs::read(&p).unwrap(),
        rotten,
        "the original is untouched"
    );
}

#[test]
fn a_forged_sidecar_cannot_rewrite_the_file() {
    // A sidecar built for different bytes of the same size: its own HMAC is fine (the key is inside it),
    // and it "repairs" the file into those bytes, which do not open with the passphrase.
    let p = tmp("forged");
    let orig = write(&p, "the real one");
    let mut other = orig.clone();
    // Within the parity budget (3 of 16 shards of a 4 KiB block), so the "repair" goes ahead.
    for x in &mut other[300..900] {
        *x ^= 0xff;
    }
    std::fs::write(
        format!("{}.ecc", p.display()),
        ecc::build_sidecar(&other, opts()).unwrap(),
    )
    .unwrap();
    assert!(ecc::repair_bit_rot(&p, Some(Secret::Passphrase(PASS))).is_err());
    assert_eq!(std::fs::read(&p).unwrap(), orig);
    assert!(Spd::load_file(&p, Secret::Passphrase(PASS), None).is_ok());
}

#[test]
fn loading_with_auto_repair_opens_a_rotten_file() {
    let p = tmp("auto");
    write(&p, "auto repaired");
    ecc::write_parity_file(&p, opts()).unwrap();
    rot(&p);
    let s = ecc::load_file_auto_repair(&p, Secret::Passphrase(PASS), None).unwrap();
    assert_eq!(s.get("text").unwrap(), Some(Value::from("auto repaired")));
}
