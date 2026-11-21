//! Writes a set of files for the TypeScript implementation to open:
//! `cargo run --release --example write_fixtures -- <dir>`
use spd_lib::{KeyProfile, Secret, Spd, Value, recipient, shamir, signature};

fn main() {
    let dir = std::path::PathBuf::from(std::env::args().nth(1).expect("output dir"));
    std::fs::create_dir_all(&dir).unwrap();
    let pass = "rust-fixture-passphrase-Tr0ub4dor&3";
    let fill = |spd: &mut Spd| {
        spd.add("greeting", &Value::from("hello from rust"))
            .unwrap();
        spd.add("n", &Value::from(42i64)).unwrap();
        spd.add("when", &Value::Date("2026-10-26T00:00:00.000Z".into()))
            .unwrap();
        spd.add("bytes", &Value::Bytes(vec![1, 2, 3, 250])).unwrap();
        spd.add(
            "nested",
            &Value::Json(serde_json::json!({"a": [1, "two", null], "b": true})),
        )
        .unwrap();
    };
    let mut p1 = Spd::with_profile(KeyProfile::Standard);
    p1.set_passkey(pass).unwrap();
    fill(&mut p1);
    p1.save_json(dir.join("rust-json.spd"), Secret::Passphrase(pass), None)
        .unwrap();
    p1.save_binary(dir.join("rust-binary.spd"), Secret::Passphrase(pass), None)
        .unwrap();

    // A parity sidecar this crate wrote, and a copy of the file with rotten bytes it must let TS repair:
    // three whole 4 KiB shards in block 0 (within the 4-shard budget).
    let ecc = dir.join("rust-ecc.spd");
    std::fs::copy(dir.join("rust-binary.spd"), &ecc).unwrap();
    spd_lib::ecc::write_parity_file(
        &ecc,
        spd_lib::ecc::EccOptions {
            block_size: 4096,
            ..Default::default()
        },
    )
    .unwrap();
    let mut rotten = std::fs::read(&ecc).unwrap();
    for i in [10usize, 300, 700] {
        if i < rotten.len() {
            rotten[i] ^= 0x5a;
        }
    }
    std::fs::write(dir.join("rust-ecc-rotten.spd"), &rotten).unwrap();
    std::fs::copy(
        dir.join("rust-ecc.spd.ecc"),
        dir.join("rust-ecc-rotten.spd.ecc"),
    )
    .unwrap();

    // A write-ahead log with an entry the saved file lacks, and an older copy put back over a newer
    // save (its .seq says 2), for TypeScript to replay and to refuse.
    let mut pw = Spd::with_profile(KeyProfile::Standard);
    pw.set_passkey(pass).unwrap();
    fill(&mut pw);
    pw.save_binary(dir.join("rust-wal.spd"), Secret::Passphrase(pass), None)
        .unwrap();
    pw.enable_wal(dir.join("rust-wal.spd.wal")).unwrap();
    pw.add("walled", &Value::from("from the rust wal")).unwrap();
    pw.save_json(dir.join("rust-seq.spd"), Secret::Passphrase(pass), None)
        .unwrap();
    let old = std::fs::read(dir.join("rust-seq.spd")).unwrap();
    pw.save_json(dir.join("rust-seq.spd"), Secret::Passphrase(pass), None)
        .unwrap();
    std::fs::write(dir.join("rust-seq.spd"), old).unwrap();

    // The strength verdict for every line of the shared corpus, for TypeScript to compare with its own.
    let corpus = include_str!("../scripts/strength-corpus.txt");
    let verdicts: Vec<&str> = corpus
        .lines()
        .map(|l| {
            if spd_lib::check_passphrase_strength(l).is_ok() {
                "1"
            } else {
                "0"
            }
        })
        .collect();
    std::fs::write(dir.join("rust-strength.txt"), verdicts.join("\n")).unwrap();

    // A passphrase this crate generated, which the TypeScript library must accept as one it would make.
    let generated = spd_lib::generate_passphrase(spd_lib::passphrase::DEFAULT_WORDS).unwrap();
    std::fs::write(dir.join("rust-generated-passphrase.txt"), &generated).unwrap();
    let mut pg = Spd::with_profile(KeyProfile::Standard);
    pg.set_passkey(&generated).unwrap();
    fill(&mut pg);
    pg.save_json(
        dir.join("rust-generated.spd"),
        Secret::Passphrase(&generated),
        None,
    )
    .unwrap();

    let kp = signature::generate_signing_key_pair(true);
    let mut p2 = Spd::with_profile(KeyProfile::Standard);
    p2.set_passkey(pass).unwrap();
    fill(&mut p2);
    p2.save_json(
        dir.join("rust-signed.spd"),
        Secret::Passphrase(pass),
        Some(&kp.private_key),
    )
    .unwrap();
    p2.save_binary(
        dir.join("rust-signed-binary.spd"),
        Secret::Passphrase(pass),
        Some(&kp.private_key),
    )
    .unwrap();
    std::fs::write(dir.join("rust-signed.pub.hex"), hex::encode(&kp.public_key)).unwrap();

    let seed =
        hex::decode("00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff").unwrap();
    let pk = recipient::public_key_from_secret(&seed).unwrap();
    let master = vec![0xf0u8; 96];
    let mut p3 = Spd::new();
    p3.set_random_key(&master).unwrap();
    fill(&mut p3);
    p3.save_json(dir.join("rust-keyless.spd"), Secret::Passphrase(""), None)
        .unwrap();
    std::fs::write(
        dir.join("rust-keyless.spd.spdr"),
        recipient::seal(&master, &[&pk]).unwrap(),
    )
    .unwrap();
    std::fs::write(
        dir.join("rust-keyless.saveData.txt"),
        p3.to_json_string(Secret::Passphrase(""), None).unwrap(),
    )
    .unwrap();

    let shares = shamir::split(&master, 5, 3).unwrap();
    std::fs::write(
        dir.join("rust-shamir.json"),
        serde_json::to_string(
            &shares
                .iter()
                .map(|s| shamir::encode_share(s))
                .collect::<Vec<_>>(),
        )
        .unwrap(),
    )
    .unwrap();
    println!("wrote fixtures to {}", dir.display());

    // Key material (pepper, keyfile, machine binding): process-wide, so each is set, used and cleared.
    use spd_lib::key_material as km;
    let pepper = spd_lib::Spd::generate_random_key()[..32].to_vec();
    std::fs::write(dir.join("pepper.bin"), &pepper).unwrap();
    km::generate_keyfile(dir.join("keyfile.bin")).unwrap();
    let save = |name: &str| {
        let mut s = Spd::with_profile(KeyProfile::Standard);
        s.set_passkey(pass).unwrap();
        fill(&mut s);
        s.save_json(dir.join(name), Secret::Passphrase(pass), None)
            .unwrap();
    };
    km::set_pepper(&pepper).unwrap();
    save("rust-pepper.spd");
    km::load_keyfile(dir.join("keyfile.bin")).unwrap();
    save("rust-pepper-keyfile.spd");
    km::set_pepper(b"").unwrap();
    save("rust-keyfile.spd");
    km::unload_keyfile();
    km::enable_machine_binding();
    save("rust-machine.spd");
    km::disable_machine_binding();
    // A keyless file whose whole credential is a 96-byte keyfile.
    Spd::generate_keyfile_only(dir.join("master.key")).unwrap();
    let mut ko = Spd::new();
    ko.set_keyfile_only(dir.join("master.key")).unwrap();
    fill(&mut ko);
    ko.save_json(
        dir.join("rust-keyfile-only.spd"),
        Secret::Passphrase(""),
        None,
    )
    .unwrap();
}
