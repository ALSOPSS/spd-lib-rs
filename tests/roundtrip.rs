use spd_lib::{HashAlgorithm, KeyProfile, Secret, Spd, Value, recipient, shamir, signature};

const PASS: &str = "round-trip passphrase with plenty of entropy 7391";

fn filled() -> Spd {
    let mut spd = Spd::with_profile(KeyProfile::Standard);
    spd.set_wrap_key_params(8192, 1, 1).unwrap(); // keep tests fast; wrap params are stored in the file
    spd.set_passkey(PASS).unwrap();
    spd.add("Greeting", &Value::from("hello")).unwrap();
    spd.add("n", &Value::from(42i64)).unwrap();
    spd.add("pi", &Value::from(3.5f64)).unwrap();
    spd.add("flag", &Value::from(true)).unwrap();
    spd.add("nothing", &Value::Null).unwrap();
    spd.add("bytes", &Value::Bytes(vec![0, 1, 2, 255])).unwrap();
    spd.add(
        "obj",
        &Value::Json(serde_json::json!({"a": [1, 2], "b": "c"})),
    )
    .unwrap();
    spd.add("arr", &Value::Json(serde_json::json!([1, "x", null])))
        .unwrap();
    spd.add("when", &Value::Date("2026-10-26T12:00:00.000Z".into()))
        .unwrap();
    spd
}

fn check(spd: &Spd) {
    let all = spd.extract().unwrap();
    assert_eq!(all.len(), 9);
    assert_eq!(spd.get("greeting").unwrap(), Some(Value::from("hello")));
    assert_eq!(spd.get("n").unwrap(), Some(Value::Num(42.0)));
    assert_eq!(spd.get("pi").unwrap(), Some(Value::Num(3.5)));
    assert_eq!(spd.get("flag").unwrap(), Some(Value::Bool(true)));
    assert_eq!(spd.get("nothing").unwrap(), Some(Value::Null));
    assert_eq!(
        spd.get("bytes").unwrap(),
        Some(Value::Bytes(vec![0, 1, 2, 255]))
    );
    assert_eq!(
        spd.get("obj").unwrap(),
        Some(Value::Json(serde_json::json!({"a": [1, 2], "b": "c"})))
    );
    assert_eq!(
        spd.get("arr").unwrap(),
        Some(Value::Json(serde_json::json!([1, "x", null])))
    );
    assert_eq!(
        spd.get("when").unwrap(),
        Some(Value::Date("2026-10-26T12:00:00.000Z".into()))
    );
    assert_eq!(spd.get("missing").unwrap(), None);
}

#[test]
fn json_round_trip_plain_and_signed() {
    let mut spd = filled();
    let bytes = spd.to_json_bytes(Secret::Passphrase(PASS), None).unwrap();
    check(&Spd::from_json_bytes(&bytes, Secret::Passphrase(PASS), None).unwrap());
    assert_eq!(
        Spd::from_json_bytes(&bytes, Secret::Passphrase("wrong wrong wrong wrong"), None)
            .unwrap_err()
            .to_string(),
        "Authentication failed."
    );

    // The JSON container ends exactly at the zlib stream end; appended bytes are rejected.
    let mut with_tail = bytes.clone();
    with_tail.extend_from_slice(b"trailing junk");
    assert!(Spd::from_json_bytes(&with_tail, Secret::Passphrase(PASS), None).is_err());
    assert!(Spd::inspect_bytes(&with_tail).is_err());

    for composite in [false, true] {
        let kp = signature::generate_signing_key_pair(composite);
        let signed = spd
            .to_json_bytes(Secret::Passphrase(PASS), Some(&kp.private_key))
            .unwrap();
        check(
            &Spd::from_json_bytes(&signed, Secret::Passphrase(PASS), Some(&kp.public_key)).unwrap(),
        );
        check(&Spd::from_json_bytes(&signed, Secret::Passphrase(PASS), None).unwrap());
        let other = signature::generate_signing_key_pair(composite);
        assert!(
            Spd::from_json_bytes(&signed, Secret::Passphrase(PASS), Some(&other.public_key))
                .is_err()
        );
    }
}

#[test]
fn binary_round_trip_plain_and_signed() {
    let mut spd = Spd::with_profile(KeyProfile::Standard);
    spd.set_hash(HashAlgorithm::Sha256); // per-entry hash algorithm must be chosen before entries are added
    spd.set_wrap_key_params(8192, 1, 1).unwrap();
    spd.set_passkey(PASS).unwrap();
    for (name, value) in filled().extract().unwrap() {
        spd.add(&name, &value).unwrap();
    }
    let bytes = spd.to_binary_bytes(Secret::Passphrase(PASS), None).unwrap();
    assert_eq!(&bytes[bytes.len() - 4..], b"SPDy");
    check(&Spd::from_binary_bytes(&bytes, Secret::Passphrase(PASS), None).unwrap());
    let kp = signature::generate_signing_key_pair(true);
    let signed = spd
        .to_binary_bytes(Secret::Passphrase(PASS), Some(&kp.private_key))
        .unwrap();
    check(
        &Spd::from_binary_bytes(&signed, Secret::Passphrase(PASS), Some(&kp.public_key)).unwrap(),
    );
    assert!(
        Spd::from_binary_bytes(
            &signed,
            Secret::Passphrase(PASS),
            Some(&signature::generate_signing_key_pair(true).public_key)
        )
        .is_err()
    );
}

#[test]
fn tampering_anywhere_is_rejected() {
    let mut spd = filled();
    let bytes = spd.to_binary_bytes(Secret::Passphrase(PASS), None).unwrap();
    let tail_start =
        u64::from_le_bytes(bytes[bytes.len() - 12..bytes.len() - 4].try_into().unwrap()) as usize;
    for i in [8usize, 40, 72, 100, tail_start / 2, tail_start - 5] {
        let mut t = bytes.clone();
        t[i] ^= 0x01;
        assert!(
            Spd::from_binary_bytes(&t, Secret::Passphrase(PASS), None).is_err(),
            "byte {i} flip accepted"
        );
    }
    // The index tail is an unauthenticated lookup aid: readers ignore it, so corrupting it must not break reads.
    let mut t = bytes.clone();
    t[tail_start + 40] ^= 0x01;
    check(&Spd::from_binary_bytes(&t, Secret::Passphrase(PASS), None).unwrap());
}

#[test]
fn keyless_mode_and_recipients() {
    let master = Spd::generate_random_key();
    let mut spd = Spd::new();
    spd.set_random_key(&master).unwrap();
    spd.add("k", &Value::from("v")).unwrap();
    let s = spd.to_json_string(Secret::Passphrase(""), None).unwrap();
    let back = Spd::from_json_string(&s, Secret::Master(&master), None).unwrap();
    assert_eq!(back.get("k").unwrap(), Some(Value::from("v")));
    assert!(
        Spd::from_json_string(
            &s,
            Secret::Passphrase("a passphrase does not open keyless"),
            None
        )
        .is_err()
    );

    let a = recipient::generate_identity();
    let b = recipient::generate_identity();
    let env = recipient::seal(&master, &[&a.public_key, &b.public_key]).unwrap();
    assert_eq!(recipient::inspect(&env).unwrap().recipient_count, 2);
    assert_eq!(
        &recipient::open(&env, &*b.secret_key).unwrap()[..],
        &master[..]
    );
    assert_eq!(
        &recipient::open(&env, &*a.secret_key).unwrap()[..],
        &master[..]
    );
    assert!(recipient::open(&env, &*recipient::generate_identity().secret_key).is_err());
    let enc = recipient::encode_public_key(&a.public_key).unwrap();
    assert!(enc.starts_with("spdpq1."));
    assert_eq!(recipient::decode_public_key(&enc).unwrap(), a.public_key);
}

#[test]
fn shamir_split_combine() {
    let secret = Spd::generate_random_key();
    let shares = shamir::split(&secret, 5, 3).unwrap();
    assert_eq!(
        shamir::combine(&[shares[0].clone(), shares[3].clone(), shares[4].clone()]).unwrap(),
        secret.to_vec()
    );
    assert!(shamir::combine(&[shares[0].clone(), shares[1].clone()]).is_err());
    let mut forged = shares[1].clone();
    *forged.last_mut().unwrap() ^= 1;
    assert!(shamir::combine(&[shares[0].clone(), forged, shares[2].clone()]).is_err());
    let s = shamir::encode_share(&shares[0]);
    assert_eq!(shamir::decode_share(&s).unwrap(), shares[0]);
}

#[test]
fn decoys_are_skipped_and_names_are_sanitized() {
    let mut spd = filled();
    spd.add_decoy("Fake Secret!", "looks real").unwrap();
    assert_eq!(spd.get("fake_secret_").unwrap(), None);
    assert_eq!(spd.extract().unwrap().len(), 9);
    assert_eq!(
        spd_lib::sanitize_name("  Hello World/É ").unwrap(),
        "hello_world__"
    );
    assert!(spd_lib::sanitize_name("   ").is_err());
}

#[test]
fn files_on_disk() {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("data.spd");
    let mut spd = filled();
    spd.save_binary(&p, Secret::Passphrase(PASS), None).unwrap();
    check(&Spd::load_file(&p, Secret::Passphrase(PASS), None).unwrap());
    spd.save_json(&p, Secret::Passphrase(PASS), None).unwrap();
    check(&Spd::load_file(&p, Secret::Passphrase(PASS), None).unwrap());
    assert_eq!(spd.write_counter(), 2);
}
