//! `spd` — command-line front end for the spd-lib crate.
//!
//! Passphrases come from `SPD_PASSCODE`, `--passcode-file <path>`, or an
//! interactive no-echo prompt. Keys and secrets on the command line are hex.

use spd_lib::{Error, KeyProfile, Secret, Spd, Value, recipient, shamir, signature};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::exit;
use zeroize::Zeroizing;

const USAGE: &str = "\
spd — Secure Packaged Data (Rust)

  spd inspect <file>
  spd encrypt <out.spd> [--binary] [--profile standard|high|paranoid] [--sign <sk.hex>]
              [--keyless [--to <spdpq1.…>]... ] (--str name=value | --file name=path | --json name=json)...
  spd decrypt <file> [--verify <pk.hex>] [--master <hex96>] [--envelope <file.spdr> --identity <hex32>]
              [--out-dir <dir>] [--name <entry>] [--wal <log>]   # --wal: replay a write-ahead log first
  spd keygen [--composite]                 # file-signing key pair (hex)
  spd ecc write <file> [--block-size N --data-shards N --parity-shards N]   # <file>.ecc parity sidecar
  spd ecc verify <file>                    # check <file> against <file>.ecc
  spd ecc repair <file> [--unverified]     # rebuild rotten blocks; replaces <file> only if it opens with the
                                           #   passphrase, else (--unverified) writes <file>.repaired
  spd passphrase [--words N]               # a generated passphrase (9 words, at least 7), as the TS library makes
  spd recipient keygen                     # X-Wing identity: secret seed (hex) + public key (spdpq1.…)
  spd recipient seal <master.hex> <spdpq1.…>...   # → envelope bytes on stdout
  spd recipient open <file.spdr> <identity.hex>   # → master secret hex
  spd shamir split <hex> <n> <k> | spd shamir combine <share>...

Passphrase: SPD_PASSCODE env, --passcode-file <path>, or prompt. --master makes a keyless file.
Key material (as the TS library's setPepper / loadKeyfile / enableMachineBinding), for encrypt and decrypt:
  --pepper-file <path>   --keyfile <path> (64-byte, supplements the passphrase)   --machine-bound
Exit codes: 0 ok, 1 authentication/format failure, 2 usage.";

fn die(msg: impl std::fmt::Display, code: i32) -> ! {
    eprintln!("spd: {msg}");
    exit(code);
}

struct Args {
    positional: Vec<String>,
    flags: HashMap<String, Vec<String>>,
}

fn parse_args(raw: &[String]) -> Args {
    let mut a = Args {
        positional: Vec::new(),
        flags: HashMap::new(),
    };
    let mut i = 0;
    while i < raw.len() {
        let s = &raw[i];
        if let Some(name) = s.strip_prefix("--") {
            let takes_value = !matches!(
                name,
                "binary" | "composite" | "keyless" | "help" | "unverified" | "machine-bound"
            );
            let v = if takes_value {
                i += 1;
                raw.get(i)
                    .cloned()
                    .unwrap_or_else(|| die(format!("--{name} needs a value"), 2))
            } else {
                String::new()
            };
            a.flags.entry(name.to_owned()).or_default().push(v);
        } else {
            a.positional.push(s.clone());
        }
        i += 1;
    }
    a
}

impl Args {
    fn flag(&self, name: &str) -> Option<&str> {
        self.flags
            .get(name)
            .and_then(|v| v.last())
            .map(String::as_str)
    }
    fn has(&self, name: &str) -> bool {
        self.flags.contains_key(name)
    }
    fn all(&self, name: &str) -> &[String] {
        self.flags.get(name).map(Vec::as_slice).unwrap_or(&[])
    }
}

fn hex_arg(s: &str, what: &str) -> Vec<u8> {
    hex::decode(s.trim()).unwrap_or_else(|_| die(format!("{what}: expected hex"), 2))
}

fn read_hex_file_or_literal(s: &str, what: &str) -> Vec<u8> {
    let text = if Path::new(s).is_file() {
        std::fs::read_to_string(s).unwrap_or_else(|e| die(e, 1))
    } else {
        s.to_owned()
    };
    hex_arg(&text, what)
}

/// Passphrase from the environment, a file, or a no-echo prompt; zeroed on drop.
fn passcode(a: &Args, confirm: bool) -> Zeroizing<String> {
    if let Ok(p) = std::env::var("SPD_PASSCODE") {
        return Zeroizing::new(p);
    }
    if let Some(f) = a.flag("passcode-file") {
        let raw = Zeroizing::new(std::fs::read_to_string(f).unwrap_or_else(|e| die(e, 1)));
        return Zeroizing::new(raw.trim_end_matches(['\r', '\n']).to_owned());
    }
    let p =
        Zeroizing::new(rpassword::prompt_password("Passphrase: ").unwrap_or_else(|e| die(e, 2)));
    if confirm {
        let again =
            Zeroizing::new(rpassword::prompt_password("Confirm: ").unwrap_or_else(|e| die(e, 2)));
        if *again != *p {
            die("passphrases do not match", 2);
        }
    }
    p
}

fn report<T>(e: Error) -> T {
    let code = match e {
        Error::InvalidParam(_) => 2,
        _ => 1,
    };
    die(e, code)
}

fn value_to_json(v: &Value) -> serde_json::Value {
    match v {
        Value::Null => serde_json::Value::Null,
        Value::Str(s) => serde_json::Value::from(s.as_str()),
        Value::Num(n) if n.fract() == 0.0 && n.abs() < 9.0e15 => serde_json::Value::from(*n as i64),
        Value::Num(n) => serde_json::Value::from(*n),
        Value::Bool(b) => serde_json::Value::from(*b),
        Value::Json(j) => j.clone(),
        Value::Bytes(b) => serde_json::json!({ "type": "Uint8Array", "hex": hex::encode(b) }),
        Value::Date(d) => serde_json::json!({ "type": "Date", "iso": d }),
        Value::Other { data_type, raw } => serde_json::json!({ "type": data_type, "raw": raw }),
    }
}

fn cmd_inspect(a: &Args) {
    let file = a.positional.get(1).unwrap_or_else(|| die(USAGE, 2));
    let info = Spd::inspect_file(file).unwrap_or_else(report);
    println!("format:          {}", info.format);
    println!("version:         {}", info.version);
    println!("entries:         {}", info.entry_count);
    println!("hash:            {}", info.hash_algorithm);
    println!(
        "argon2id:        {} KiB, {} passes, {} lane(s){}",
        info.argon2_memory,
        info.argon2_time,
        info.argon2_parallelism,
        if info.kdf_chain {
            " + scrypt chain"
        } else {
            ""
        }
    );
    println!("keyless:         {}", info.keyless);
    println!("signed:          {}", info.signed);
    println!("write counter:   {}", info.write_counter);
    if info.format == "binary" {
        println!("index tail:      {}", info.has_index_tail);
    }
}

fn split_kv(s: &str) -> (&str, &str) {
    s.split_once('=')
        .unwrap_or_else(|| die(format!("expected name=value, got {s}"), 2))
}

fn cmd_encrypt(a: &Args) {
    let out = a.positional.get(1).unwrap_or_else(|| die(USAGE, 2));
    let profile = match a.flag("profile").unwrap_or("high") {
        "standard" => KeyProfile::Standard,
        "high" => KeyProfile::High,
        "paranoid" => KeyProfile::Paranoid,
        other => die(format!("unknown profile {other}"), 2),
    };
    let mut spd = Spd::with_profile(profile);
    let keyless = a.has("keyless") || a.has("master");
    let master: Option<Zeroizing<Vec<u8>>> = keyless.then(|| {
        Zeroizing::new(match a.flag("master") {
            Some(h) => read_hex_file_or_literal(h, "--master"),
            None => Spd::generate_random_key().to_vec(),
        })
    });
    let pass: Zeroizing<String>;
    let secret = match &master {
        Some(m) => {
            spd.set_random_key(m).unwrap_or_else(report);
            Secret::Passphrase("")
        }
        None => {
            pass = passcode(a, true);
            spd.set_passkey(&pass).unwrap_or_else(report);
            Secret::Passphrase(&pass)
        }
    };
    for kv in a.all("str") {
        let (k, v) = split_kv(kv);
        spd.add(k, &Value::from(v)).unwrap_or_else(report);
    }
    for kv in a.all("json") {
        let (k, v) = split_kv(kv);
        let j: serde_json::Value =
            serde_json::from_str(v).unwrap_or_else(|e| die(format!("--json {k}: {e}"), 2));
        let val = match j {
            serde_json::Value::Null => Value::Null,
            serde_json::Value::Bool(b) => Value::Bool(b),
            serde_json::Value::Number(n) => Value::Num(n.as_f64().unwrap_or(f64::NAN)),
            serde_json::Value::String(s) => Value::Str(s),
            other => Value::Json(other),
        };
        spd.add(k, &val).unwrap_or_else(report);
    }
    for kv in a.all("file") {
        let (k, path) = split_kv(kv);
        spd.add(
            k,
            &Value::Bytes(std::fs::read(path).unwrap_or_else(|e| die(format!("{path}: {e}"), 1))),
        )
        .unwrap_or_else(report);
    }
    if spd.entry_names().next().is_none() {
        die("nothing to encrypt: add --str/--json/--file entries", 2);
    }
    let sk = a
        .flag("sign")
        .map(|s| read_hex_file_or_literal(s, "--sign"));
    if a.has("binary") {
        spd.save_binary(out, secret, sk.as_deref())
    } else {
        spd.save_json(out, secret, sk.as_deref())
    }
    .unwrap_or_else(report);
    eprintln!("wrote {out} ({} entries)", spd.entry_names().count());
    if let Some(m) = &master {
        let recipients: Vec<Vec<u8>> = a
            .all("to")
            .iter()
            .map(|s| recipient::decode_public_key(s).unwrap_or_else(report))
            .collect();
        if recipients.is_empty() {
            // Nobody to seal to: the caller must keep the master secret.
            if a.flag("master").is_none() {
                println!("{}", hex::encode(m));
            }
        } else {
            let refs: Vec<&[u8]> = recipients.iter().map(Vec::as_slice).collect();
            let env_path = format!("{out}.spdr");
            std::fs::write(&env_path, recipient::seal(m, &refs).unwrap_or_else(report))
                .unwrap_or_else(|e| die(e, 1));
            eprintln!("wrote {env_path} ({} recipient(s))", refs.len());
        }
    }
}

fn cmd_decrypt(a: &Args) {
    let file = a.positional.get(1).unwrap_or_else(|| die(USAGE, 2));
    let vk = a
        .flag("verify")
        .map(|s| read_hex_file_or_literal(s, "--verify"));
    let master: Option<Zeroizing<Vec<u8>>> = if let Some(h) = a.flag("master") {
        Some(Zeroizing::new(read_hex_file_or_literal(h, "--master")))
    } else if let (Some(env), Some(id)) = (a.flag("envelope"), a.flag("identity")) {
        let env_bytes = std::fs::read(env).unwrap_or_else(|e| die(e, 1));
        let identity = Zeroizing::new(read_hex_file_or_literal(id, "--identity"));
        Some(recipient::open(&env_bytes, &identity).unwrap_or_else(report))
    } else {
        None
    };
    let pass;
    let secret = match &master {
        Some(m) => Secret::Master(m),
        None => {
            pass = passcode(a, false);
            Secret::Passphrase(&pass)
        }
    };
    let mut spd = Spd::load_file(file, secret, vk.as_deref()).unwrap_or_else(report);
    if let Some(wal) = a.flag("wal") {
        spd.replay_wal(wal).unwrap_or_else(report);
    }
    let entries = match a.flag("name") {
        Some(n) => vec![(
            n.to_owned(),
            spd.get(n)
                .unwrap_or_else(report)
                .unwrap_or_else(|| die(format!("Entry not found: \"{n}\""), 1)),
        )],
        None => spd.extract().unwrap_or_else(report),
    };
    match a.flag("out-dir") {
        Some(dir) => {
            let dir = PathBuf::from(dir);
            std::fs::create_dir_all(&dir).unwrap_or_else(|e| die(e, 1));
            for (name, v) in &entries {
                let (ext, bytes) = match v {
                    Value::Bytes(b) => ("bin", b.clone()),
                    Value::Str(s) => ("txt", s.clone().into_bytes()),
                    other => (
                        "json",
                        serde_json::to_vec_pretty(&value_to_json(other)).unwrap(),
                    ),
                };
                std::fs::write(dir.join(format!("{name}.{ext}")), bytes)
                    .unwrap_or_else(|e| die(e, 1));
            }
            eprintln!(
                "wrote {} entr{} to {}",
                entries.len(),
                if entries.len() == 1 { "y" } else { "ies" },
                dir.display()
            );
        }
        None => {
            let obj: serde_json::Map<String, serde_json::Value> = entries
                .iter()
                .map(|(k, v)| (k.clone(), value_to_json(v)))
                .collect();
            println!("{}", serde_json::to_string_pretty(&obj).unwrap());
        }
    }
}

fn cmd_ecc(a: &Args) {
    use spd_lib::ecc;
    let file = a.positional.get(2).unwrap_or_else(|| die(USAGE, 2));
    let num = |name: &str, d: usize| {
        a.flag(name).map_or(d, |v| {
            v.parse()
                .unwrap_or_else(|_| die(format!("--{name} needs a number"), 2))
        })
    };
    match a.positional.get(1).map(String::as_str) {
        Some("write") => {
            let d = ecc::EccOptions::default();
            let o = ecc::EccOptions {
                block_size: num("block-size", d.block_size),
                data_shards: num("data-shards", d.data_shards),
                parity_shards: num("parity-shards", d.parity_shards),
            };
            ecc::write_parity_file(file, o).unwrap_or_else(report);
            println!("wrote {file}.ecc");
        }
        Some("verify") => {
            let f = std::fs::read(file).unwrap_or_else(|e| die(e, 1));
            let sc = std::fs::read(format!("{file}.ecc")).unwrap_or_else(|e| die(e, 1));
            let v = ecc::verify(&f, &sc).unwrap_or_else(report);
            println!(
                "ok: {}  size mismatch: {}  corrupted blocks: {:?}  unrecoverable: {:?}",
                v.ok, v.size_mismatch, v.corrupted_blocks, v.unrecoverable_blocks
            );
            exit(if v.ok { 0 } else { 1 });
        }
        Some("repair") => {
            let pass;
            let secret = if a.has("unverified") {
                None
            } else {
                pass = passcode(a, false);
                Some(Secret::Passphrase(&pass))
            };
            let r = ecc::repair_bit_rot(file, secret).unwrap_or_else(report);
            println!(
                "corrupted blocks: {}  repaired: {}  unrecoverable: {:?}  verified: {}  written to: {}",
                r.result.blocks_corrupted,
                r.result.blocks_repaired,
                r.result.unrecoverable_blocks,
                r.verified,
                r.repaired_path
                    .as_ref()
                    .map_or("-".into(), |p| p.display().to_string())
            );
            exit(if r.result.unrecoverable_blocks.is_empty() {
                0
            } else {
                1
            });
        }
        _ => die(USAGE, 2),
    }
}

fn cmd_passphrase(a: &Args) {
    let words = match a.flag("words") {
        None => spd_lib::passphrase::DEFAULT_WORDS,
        Some(w) => w
            .parse()
            .unwrap_or_else(|_| die("--words needs a number", 2)),
    };
    println!(
        "{}",
        spd_lib::generate_passphrase(words).unwrap_or_else(report)
    );
}

fn cmd_keygen(a: &Args) {
    let kp = signature::generate_signing_key_pair(a.has("composite"));
    println!("secret: {}", hex::encode(&kp.private_key));
    println!("public: {}", hex::encode(&kp.public_key));
}

fn cmd_recipient(a: &Args) {
    match a.positional.get(1).map(String::as_str) {
        Some("keygen") => {
            let id = recipient::generate_identity();
            println!("identity (secret): {}", hex::encode(*id.secret_key));
            println!(
                "public key:        {}",
                recipient::encode_public_key(&id.public_key).unwrap()
            );
        }
        Some("seal") => {
            let master = read_hex_file_or_literal(
                a.positional.get(2).unwrap_or_else(|| die(USAGE, 2)),
                "master",
            );
            let pks: Vec<Vec<u8>> = a.positional[3..]
                .iter()
                .map(|s| recipient::decode_public_key(s).unwrap_or_else(report))
                .collect();
            let refs: Vec<&[u8]> = pks.iter().map(Vec::as_slice).collect();
            let env = recipient::seal(&master, &refs).unwrap_or_else(report);
            use std::io::Write;
            std::io::stdout()
                .write_all(&env)
                .unwrap_or_else(|e| die(e, 1));
        }
        Some("open") => {
            let env = std::fs::read(a.positional.get(2).unwrap_or_else(|| die(USAGE, 2)))
                .unwrap_or_else(|e| die(e, 1));
            let id = read_hex_file_or_literal(
                a.positional.get(3).unwrap_or_else(|| die(USAGE, 2)),
                "identity",
            );
            println!(
                "{}",
                hex::encode(&*recipient::open(&env, &id).unwrap_or_else(report))
            );
        }
        _ => die(USAGE, 2),
    }
}

fn cmd_shamir(a: &Args) {
    match a.positional.get(1).map(String::as_str) {
        Some("split") => {
            let secret = read_hex_file_or_literal(
                a.positional.get(2).unwrap_or_else(|| die(USAGE, 2)),
                "secret",
            );
            let n: u8 = a
                .positional
                .get(3)
                .and_then(|s| s.parse().ok())
                .unwrap_or_else(|| die("n must be 2–255", 2));
            let k: u8 = a
                .positional
                .get(4)
                .and_then(|s| s.parse().ok())
                .unwrap_or_else(|| die("k must be 2–n", 2));
            for s in shamir::split(&secret, n, k).unwrap_or_else(report) {
                println!("{}", shamir::encode_share(&s));
            }
        }
        Some("combine") => {
            let shares: Vec<Vec<u8>> = a.positional[2..]
                .iter()
                .map(|s| shamir::decode_share(s).unwrap_or_else(report))
                .collect();
            println!(
                "{}",
                hex::encode(shamir::combine(&shares).unwrap_or_else(report))
            );
        }
        _ => die(USAGE, 2),
    }
}

fn main() {
    let raw: Vec<String> = std::env::args().skip(1).collect();
    let a = parse_args(&raw);
    if a.has("help") || a.positional.is_empty() {
        println!("{USAGE}");
        exit(if a.positional.is_empty() && !a.has("help") {
            2
        } else {
            0
        });
    }
    if let Some(f) = a.flag("pepper-file") {
        let p = Zeroizing::new(std::fs::read(f).unwrap_or_else(|e| die(e, 1)));
        spd_lib::key_material::set_pepper(&p).unwrap_or_else(report);
    }
    if let Some(f) = a.flag("keyfile") {
        spd_lib::key_material::load_keyfile(f).unwrap_or_else(report);
    }
    if a.has("machine-bound") {
        spd_lib::key_material::enable_machine_binding();
    }
    match a.positional[0].as_str() {
        "inspect" => cmd_inspect(&a),
        "encrypt" => cmd_encrypt(&a),
        "decrypt" => cmd_decrypt(&a),
        "keygen" => cmd_keygen(&a),
        "passphrase" => cmd_passphrase(&a),
        "ecc" => cmd_ecc(&a),
        "recipient" => cmd_recipient(&a),
        "shamir" => cmd_shamir(&a),
        _ => die(USAGE, 2),
    }
}
