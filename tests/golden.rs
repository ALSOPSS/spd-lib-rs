//! Files written by the TypeScript implementation (test/fixtures/v29 there)
//! must open here with identical contents. If one of these fails, the two
//! implementations have diverged on the wire format.

use spd_lib::{Secret, Spd, Value, recipient, shamir, signature};
use std::path::PathBuf;

const PASS: &str = "golden-fixture-passphrase-Tr0ub4dor&3";

/// A fresh copy in a temp dir: loading records a `.seq` beside the file, which must not land in the
/// source tree.
fn fixture(name: &str) -> PathBuf {
    let src = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/v29")
        .join(name);
    let dir = std::env::temp_dir().join(format!("spd-golden-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let to = dir.join(format!("{n}-{name}"));
    std::fs::copy(src, &to).unwrap();
    to
}

fn master() -> Vec<u8> {
    vec![0xf0; 96]
}
fn recipient_seed() -> Vec<u8> {
    hex::decode("00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff").unwrap()
}

fn expect_payload(spd: &Spd) {
    assert_eq!(
        spd.get("greeting").unwrap(),
        Some(Value::from("hello from the v29 golden fixture"))
    );
    assert_eq!(spd.get("n").unwrap(), Some(Value::Num(42.0)));
    assert_eq!(
        spd.get("when").unwrap(),
        Some(Value::Date("2026-10-24T00:00:00.000Z".into()))
    );
    assert_eq!(
        spd.get("bytes").unwrap(),
        Some(Value::Bytes(vec![1, 2, 3, 250]))
    );
    assert_eq!(
        spd.get("nested").unwrap(),
        Some(Value::Json(
            serde_json::json!({ "a": [1, "two", null], "b": true })
        ))
    );
    assert_eq!(spd.extract().unwrap().len(), 5);
}

#[test]
fn passphrase_json_and_binary_files() {
    let j = Spd::load_json(
        fixture("passphrase-json.spd"),
        Secret::Passphrase(PASS),
        None,
    )
    .unwrap();
    expect_payload(&j);
    let b = Spd::load_binary(
        fixture("passphrase-binary.spd"),
        Secret::Passphrase(PASS),
        None,
    )
    .unwrap();
    expect_payload(&b);
    let sniffed = Spd::load_file(
        fixture("passphrase-binary.spd"),
        Secret::Passphrase(PASS),
        None,
    )
    .unwrap();
    expect_payload(&sniffed);
}

#[test]
fn wrong_passphrase_is_a_uniform_authentication_failure() {
    let err = Spd::load_json(
        fixture("passphrase-json.spd"),
        Secret::Passphrase("not the passphrase, definitely"),
        None,
    )
    .unwrap_err();
    assert_eq!(err.to_string(), "Authentication failed.");
}

#[test]
fn composite_signed_file_verifies_with_committed_key_and_rejects_another() {
    let pk = hex::decode(
        std::fs::read_to_string(fixture("composite-signed.pub.hex"))
            .unwrap()
            .trim(),
    )
    .unwrap();
    let s = Spd::load_json(
        fixture("composite-signed.spd"),
        Secret::Passphrase(PASS),
        Some(&pk),
    )
    .unwrap();
    expect_payload(&s);
    let other = signature::generate_signing_key_pair(true);
    let err = Spd::load_json(
        fixture("composite-signed.spd"),
        Secret::Passphrase(PASS),
        Some(&other.public_key),
    )
    .unwrap_err();
    assert_eq!(err.to_string(), "Authentication failed.");
    // Unsigned file + verify key demanded → failure too.
    let err = Spd::load_json(
        fixture("passphrase-json.spd"),
        Secret::Passphrase(PASS),
        Some(&pk),
    )
    .unwrap_err();
    assert_eq!(err.to_string(), "Authentication failed.");
}

#[test]
fn keyless_file_opens_via_envelope_master_secret_and_save_data_string() {
    let envelope = std::fs::read(fixture("keyless-json.spd.spdr")).unwrap();
    let info = recipient::inspect(&envelope).unwrap();
    assert_eq!(info.recipient_count, 1);
    let opened = recipient::open(&envelope, &recipient_seed()).unwrap();
    assert_eq!(&opened[..], &master()[..]);
    assert_eq!(
        recipient::public_key_from_secret(&recipient_seed())
            .unwrap()
            .len(),
        recipient::PUBLIC_KEY_BYTES
    );

    let via_master =
        Spd::load_json(fixture("keyless-json.spd"), Secret::Master(&master()), None).unwrap();
    expect_payload(&via_master);
    assert!(via_master.is_keyless());
    let via_string = Spd::from_json_string(
        &std::fs::read_to_string(fixture("keyless.saveData.txt")).unwrap(),
        Secret::Master(&master()),
        None,
    )
    .unwrap();
    expect_payload(&via_string);
    // A passphrase can never open a keyless file.
    assert!(Spd::load_json(fixture("keyless-json.spd"), Secret::Passphrase(PASS), None).is_err());
}

#[test]
fn shamir_v2_shares_reconstruct_the_master_secret() {
    let encoded: Vec<String> =
        serde_json::from_str(&std::fs::read_to_string(fixture("shamir-5of3.json")).unwrap())
            .unwrap();
    let shares: Vec<Vec<u8>> = encoded
        .iter()
        .map(|s| shamir::decode_share(s).unwrap())
        .collect();
    assert_eq!(
        shamir::combine(&[shares[4].clone(), shares[1].clone(), shares[2].clone()]).unwrap(),
        master()
    );
    assert!(shamir::combine(&[shares[0].clone(), shares[1].clone()]).is_err());
}
