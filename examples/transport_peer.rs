//! One side of a handshake or transport session over stdin/stdout (u32 BE length-prefixed messages),
//! for scripts/cross-check.mts to run against the TypeScript library:
//!
//! ```text
//! transport_peer server <identity-base>          accept; answer "rust got: <msg>"; open a wrapped SPD
//! transport_peer client <server.pub> [<cert>]    connect; send "hello from rust"; expect "ts got: …"
//! transport_peer server-identity <base>          write a signing server identity
//! transport_peer hs-responder|hs-initiator <my-secret-key> <peer-public-key>
//! transport_peer vectors                         transcript/session key for fixed inputs, as JSON
//! ```
//! Env: PSK_HEX, PADDING=1, V1=1 (client: use V1; server: allow it), SPD_PASSCODE (wrapped SPD).
use spd_lib::handshake::{self, AuthOptions, Hello, Initiator, Responder};
use spd_lib::transport::{
    self, ClientOptions, ServerIdentity, ServerOptions, StreamIo, TransportIo,
};
use spd_lib::{Secret, Value};

fn io() -> StreamIo<impl std::io::Read + std::io::Write> {
    struct Stdio;
    impl std::io::Read for Stdio {
        fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
            std::io::stdin().read(b)
        }
    }
    impl std::io::Write for Stdio {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            std::io::stdout().write(b)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            std::io::stdout().flush()
        }
    }
    StreamIo::new(Stdio)
}

fn psk() -> Option<Vec<u8>> {
    std::env::var("PSK_HEX")
        .ok()
        .map(|h| hex::decode(h).expect("PSK_HEX"))
}

fn flag(name: &str) -> bool {
    std::env::var(name).is_ok_and(|v| v == "1")
}

fn read(path: &str) -> Vec<u8> {
    std::fs::read(path).unwrap_or_else(|e| panic!("{path}: {e}"))
}

fn main() -> spd_lib::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut io = io();
    match args[0].as_str() {
        "server-identity" => ServerIdentity::generate()
            .with_signing_key()
            .save(&args[1])?,
        "server" => {
            let id = ServerIdentity::load(&args[1])?;
            let opts = ServerOptions {
                psk: psk(),
                padding: flag("PADDING"),
                require_v2: !flag("V1"),
                strict: !flag("V1"),
            };
            let mut s = transport::accept(&id, &mut io, &opts)?;
            let m = s.decrypt(&io.receive()?)?;
            io.send(&s.encrypt(&[b"rust got: ", &m[..]].concat())?)?;
            let pass = std::env::var("SPD_PASSCODE").expect("SPD_PASSCODE");
            let spd = s.unwrap_spd(&io.receive()?, Secret::Passphrase(&pass))?;
            let Some(Value::Str(g)) = spd.get("greeting")? else {
                panic!("no greeting")
            };
            io.send(&s.encrypt(g.as_bytes())?)?;
        }
        "client" => {
            let opts = ClientOptions {
                v1: flag("V1"),
                pinned_signing_key: args.get(2).map(|p| read(p)),
                psk: psk(),
                padding: flag("PADDING"),
                ..Default::default()
            };
            let mut s = transport::connect(&read(&args[1]), &mut io, &opts)?;
            io.send(&s.encrypt(b"hello from rust")?)?;
            let r = s.decrypt(&io.receive()?)?;
            if r != b"ts got: hello from rust" {
                eprintln!("unexpected reply {:?}", String::from_utf8_lossy(&r));
                std::process::exit(1);
            }
        }
        role @ ("hs-responder" | "hs-initiator") => {
            let (sk, pk) = (read(&args[1]), read(&args[2]));
            let auth = AuthOptions {
                identity: Some(&sk),
                peer_public_key: Some(&pk),
            };
            let text = |b: Vec<u8>| String::from_utf8(b).expect("utf-8");
            let theirs: serde_json::Value;
            let mine = if role == "hs-responder" {
                let hello = Hello::from_json(&text(io.receive()?))?;
                let mut r = Responder::new(&hello, auth)?;
                io.send(r.hello().to_json().as_bytes())?;
                theirs = serde_json::from_slice(&io.receive()?).expect("json");
                let Some(sig) = theirs["signature"].as_str() else {
                    eprintln!("no initiator signature");
                    std::process::exit(1);
                };
                r.verify_initiator(sig)?;
                let c = r.into_result()?.commitment;
                io.send(c.as_bytes())?;
                c
            } else {
                let i = Initiator::new(auth)?;
                io.send(i.hello().to_json().as_bytes())?;
                let hello = Hello::from_json(&text(io.receive()?))?;
                let res = i.finalize(&hello)?;
                let msg =
                    serde_json::json!({"commitment": res.commitment, "signature": res.signature});
                io.send(msg.to_string().as_bytes())?;
                theirs = serde_json::json!({"commitment": text(io.receive()?)});
                res.commitment
            };
            if theirs["commitment"].as_str() != Some(mine.as_str()) {
                eprintln!("commitments differ");
                std::process::exit(1);
            }
        }
        "vectors" => {
            let t = handshake::transcript(
                &[1; 32], &[2; 32], &[3; 32], &[4; 32], &[5; 1184], &[6; 1088],
            );
            let r = handshake::derive_session_key(&[7; 32], &[8; 32], &t);
            println!(
                "{}",
                serde_json::json!({"transcript": hex::encode(t), "sessionKey": *r.session_key, "commitment": r.commitment})
            );
        }
        other => panic!("unknown role {other}"),
    }
    Ok(())
}
