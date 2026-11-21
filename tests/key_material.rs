//! Pepper, keyfile and machine binding through real files: each file opens with the setting it was
//! written under and not without it. One test, because the settings belong to the whole process.

use spd_lib::key_material as km;
use spd_lib::{KeyProfile, Secret, Spd, Value};

const PASS: &str = "key-material-passphrase-Tr0ub4dor&3";

#[test]
fn files_open_only_with_the_key_material_they_were_written_with() {
    let dir = std::env::temp_dir().join(format!("spd-km-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let save = |name: &str| {
        let mut s = Spd::with_profile(KeyProfile::Standard);
        s.set_passkey(PASS).unwrap();
        s.add("v", &Value::from(name)).unwrap();
        s.save_json(dir.join(name), Secret::Passphrase(PASS), None)
            .unwrap();
    };
    let opens = |name: &str| Spd::load_file(dir.join(name), Secret::Passphrase(PASS), None).is_ok();

    km::set_pepper(b"a-pepper-of-sixteen+-bytes").unwrap();
    save("pepper");
    km::set_pepper(b"").unwrap();
    assert!(!opens("pepper"));
    km::set_pepper(b"another-pepper-sixteen-bytes").unwrap();
    assert!(!opens("pepper"), "a different pepper");
    km::set_pepper(b"a-pepper-of-sixteen+-bytes").unwrap();
    assert!(opens("pepper"));
    km::set_pepper(b"").unwrap();

    km::generate_keyfile(dir.join("k1")).unwrap();
    km::generate_keyfile(dir.join("k2")).unwrap();
    km::load_keyfile(dir.join("k1")).unwrap();
    save("keyfile");
    km::unload_keyfile();
    assert!(!opens("keyfile"));
    km::load_keyfile(dir.join("k2")).unwrap();
    assert!(!opens("keyfile"), "another keyfile");
    km::load_keyfile(dir.join("k1")).unwrap();
    assert!(opens("keyfile"));
    km::unload_keyfile();

    km::enable_machine_binding();
    save("bound");
    km::disable_machine_binding();
    assert!(!opens("bound"));
    km::enable_machine_binding();
    assert!(opens("bound"));
    km::disable_machine_binding();

    Spd::generate_keyfile_only(dir.join("master.key")).unwrap();
    assert_eq!(std::fs::read(dir.join("master.key")).unwrap().len(), 96);
    let mut ko = Spd::new();
    ko.set_keyfile_only(dir.join("master.key")).unwrap();
    ko.add("v", &Value::from("keyless")).unwrap();
    ko.save_json(dir.join("keyless"), Secret::Passphrase(""), None)
        .unwrap();
    let master = std::fs::read(dir.join("master.key")).unwrap();
    let back = Spd::load_file(dir.join("keyless"), Secret::Master(&master), None).unwrap();
    assert_eq!(back.get("v").unwrap(), Some(Value::from("keyless")));
    assert!(
        Spd::new().set_keyfile_only(dir.join("k1")).is_err(),
        "a 64-byte passphrase keyfile is not a master key"
    );

    let _ = std::fs::remove_dir_all(&dir);
}
