//! File locks, rollback protection and the write-ahead log on real files.

use spd_lib::{Error, KeyProfile, Secret, Spd, Value, lock};
use std::path::PathBuf;
use std::time::Duration;

const PASS: &str = "lock-wal-passphrase-Tr0ub4dor&3";

fn tmp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("spd-lw-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d.join("data.spd")
}

fn spd() -> Spd {
    let mut s = Spd::with_profile(KeyProfile::Standard);
    s.set_passkey(PASS).unwrap();
    s
}

fn side(p: &std::path::Path, suffix: &str) -> PathBuf {
    PathBuf::from(format!("{}{suffix}", p.display()))
}

fn dead_pid() -> u32 {
    let mut c = std::process::Command::new("true").spawn().unwrap();
    let pid = c.id();
    c.wait().unwrap();
    pid
}

#[test]
fn a_live_lock_blocks_and_a_dead_one_is_broken() {
    let p = tmp("lock");
    let token = |pid: u32| format!(r#"{{"pid":{pid},"ts":{},"nonce":"00"}}"#, now_ms());
    // Held by a live process (this one, as another holder would be).
    std::fs::write(side(&p, ".lock"), token(std::process::id())).unwrap();
    assert!(matches!(
        lock::acquire(&p, Duration::from_millis(200)),
        Err(Error::Locked(_))
    ));
    // Its holder died: broken, and the save goes ahead.
    std::fs::write(side(&p, ".lock"), token(dead_pid())).unwrap();
    let mut s = spd();
    s.add("v", &Value::from("x")).unwrap();
    s.save_binary(&p, Secret::Passphrase(PASS), None).unwrap();
    assert!(!side(&p, ".lock").exists(), "released after the save");
    // Garbage in the lock file is stale too.
    std::fs::write(side(&p, ".lock"), "not a token").unwrap();
    drop(lock::acquire(&p, Duration::from_millis(200)).unwrap());
}

#[test]
fn a_lock_taken_over_by_another_process_is_not_released_by_the_first() {
    let p = tmp("token");
    let held = lock::acquire(&p, Duration::from_millis(200)).unwrap();
    std::fs::write(side(&p, ".lock"), "someone else's").unwrap();
    drop(held);
    assert_eq!(
        std::fs::read_to_string(side(&p, ".lock")).unwrap(),
        "someone else's"
    );
}

#[test]
fn an_older_copy_put_back_is_refused_and_a_forgery_cannot_raise_the_record() {
    let p = tmp("rollback");
    let mut s = spd();
    s.add("v", &Value::from("one")).unwrap();
    s.save_json(&p, Secret::Passphrase(PASS), None).unwrap();
    let old = std::fs::read(&p).unwrap();
    s.add("v", &Value::from("two")).unwrap();
    s.save_json(&p, Secret::Passphrase(PASS), None).unwrap();
    assert_eq!(std::fs::read_to_string(side(&p, ".seq")).unwrap(), "2");
    let new = std::fs::read(&p).unwrap();

    std::fs::write(&p, &old).unwrap();
    assert!(matches!(
        Spd::load_file(&p, Secret::Passphrase(PASS), None),
        Err(Error::Rollback(_))
    ));
    // A file that does not authenticate leaves the record alone.
    assert!(Spd::load_file(&p, Secret::Passphrase("wrong-passphrase-Tr0ub4dor&3"), None).is_err());
    assert_eq!(std::fs::read_to_string(side(&p, ".seq")).unwrap(), "2");
    std::fs::write(&p, &new).unwrap();
    let back = Spd::load_file(&p, Secret::Passphrase(PASS), None).unwrap();
    assert_eq!(back.get("v").unwrap(), Some(Value::from("two")));
}

#[test]
fn logged_entries_survive_a_crash_and_a_torn_tail_keeps_what_came_before() {
    let p = tmp("wal");
    let wal = side(&p, ".wal");
    let mut s = spd();
    s.add("base", &Value::from("saved")).unwrap();
    s.save_binary(&p, Secret::Passphrase(PASS), None).unwrap();
    s.enable_wal(&wal).unwrap();
    s.add("a", &Value::from("logged a")).unwrap();
    s.add("b", &Value::from("logged b")).unwrap();
    drop(s); // a crash before the next save

    let mut back = Spd::load_file(&p, Secret::Passphrase(PASS), None).unwrap();
    assert_eq!(back.replay_wal(&wal).unwrap(), 2);
    assert_eq!(back.get("a").unwrap(), Some(Value::from("logged a")));
    assert_eq!(back.get("b").unwrap(), Some(Value::from("logged b")));

    let full = std::fs::read(&wal).unwrap();
    std::fs::write(&wal, &full[..full.len() - 5]).unwrap();
    let mut torn = Spd::load_file(&p, Secret::Passphrase(PASS), None).unwrap();
    assert_eq!(torn.replay_wal(&wal).unwrap(), 1);
    assert_eq!(torn.get("a").unwrap(), Some(Value::from("logged a")));
    assert_eq!(torn.get("b").unwrap(), None);

    // flush_delta folds the log into the file, then empties it.
    std::fs::write(&wal, &full).unwrap();
    back.enable_wal(&wal).unwrap();
    back.flush_delta(&p, Secret::Passphrase(PASS), None, true)
        .unwrap();
    assert_eq!(std::fs::read(&wal).unwrap(), b"SPDW\x01");
    let flushed = Spd::load_file(&p, Secret::Passphrase(PASS), None).unwrap();
    assert_eq!(flushed.get("b").unwrap(), Some(Value::from("logged b")));
}

fn now_ms() -> u128 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis()
}
