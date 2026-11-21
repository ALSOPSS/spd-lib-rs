//! The transport between two Rust peers: V2 with and without signing, PSK, padding, the replay window,
//! tampering, and the server's policy switches.

use spd_lib::transport::{
    self, ClientHandshake, ClientOptions, ServerIdentity, ServerOptions, Session, StreamIo,
};
use spd_lib::{KeyProfile, Secret, Spd, Value};

fn pair(
    id: &ServerIdentity,
    c: &ClientOptions,
    s: &ServerOptions,
) -> spd_lib::Result<(Session, Session)> {
    let (hs, hello) = transport::client_connect(&id.public_key, c)?;
    let (server, reply) = transport::server_accept(id, &hello, s)?;
    Ok((hs.finish(reply.as_deref())?, server))
}

#[test]
fn v2_sessions_carry_messages_both_ways() {
    let id = ServerIdentity::generate().with_signing_key();
    let c = ClientOptions {
        pinned_signing_key: id.signing_pub_key.clone(),
        ..Default::default()
    };
    let (mut client, mut server) = pair(&id, &c, &ServerOptions::default()).unwrap();
    let f = client.encrypt(b"ping").unwrap();
    assert_eq!(server.decrypt(&f).unwrap(), b"ping");
    let g = server.encrypt(b"pong").unwrap();
    assert_eq!(client.decrypt(&g).unwrap(), b"pong");
    assert_eq!(*client.export_psk(), *server.export_psk());
    assert_eq!(f.len(), 1 + 8 + 4 + 16);
}

#[test]
fn a_pinned_key_refuses_an_unsigned_or_other_server() {
    let id = ServerIdentity::generate();
    let other = ServerIdentity::generate().with_signing_key();
    let c = ClientOptions {
        pinned_signing_key: other.signing_pub_key.clone(),
        ..Default::default()
    };
    assert!(
        pair(&id, &c, &ServerOptions::default()).is_err(),
        "unsigned"
    );
    let signed_wrong = ServerIdentity::generate().with_signing_key();
    assert!(
        pair(&signed_wrong, &c, &ServerOptions::default()).is_err(),
        "signed by another key"
    );
    // Talking to a server whose static key is not the one the client used: the commitment differs.
    let (hs, hello) = transport::client_connect(&id.public_key, &ClientOptions::default()).unwrap();
    let (_, reply) = transport::server_accept(&other, &hello, &ServerOptions::default()).unwrap();
    assert!(hs.finish(reply.as_deref()).is_err());
}

#[test]
fn psk_and_padding_must_match() {
    let id = ServerIdentity::generate();
    let c = ClientOptions {
        psk: Some(vec![9; 32]),
        padding: true,
        ..Default::default()
    };
    let s = ServerOptions {
        psk: Some(vec![9; 32]),
        padding: true,
        ..Default::default()
    };
    let (mut client, mut server) = pair(&id, &c, &s).unwrap();
    let f = client.encrypt(b"short").unwrap();
    assert_eq!(f.len(), 1 + 8 + 64 + 16, "padded to one block");
    assert_eq!(server.decrypt(&f).unwrap(), b"short");
    let wrong = ServerOptions {
        psk: Some(vec![8; 32]),
        ..Default::default()
    };
    assert!(
        pair(&id, &c, &wrong).is_err(),
        "PSK mismatch shows in the key commitment"
    );
}

#[test]
fn replays_and_tampering_are_refused_and_do_not_poison_the_window() {
    let id = ServerIdentity::generate();
    let (mut client, mut server) =
        pair(&id, &ClientOptions::default(), &ServerOptions::default()).unwrap();
    let frames: Vec<Vec<u8>> = (0..5).map(|i| client.encrypt(&[i]).unwrap()).collect();
    // Out of order is fine within the window; a repeat is not.
    assert_eq!(server.decrypt(&frames[2]).unwrap(), [2]);
    assert_eq!(server.decrypt(&frames[0]).unwrap(), [0]);
    assert!(server.decrypt(&frames[2]).is_err());
    // A forged frame at counter 1 fails and leaves counter 1 open for the real one.
    let mut forged = frames[1].clone();
    *forged.last_mut().unwrap() ^= 1;
    assert!(server.decrypt(&forged).is_err());
    assert_eq!(server.decrypt(&frames[1]).unwrap(), [1]);
    // Far ahead, then something older than the window.
    for _ in 0..2000 {
        client.encrypt(b"").unwrap();
    }
    let ahead = client.encrypt(b"late").unwrap();
    assert_eq!(server.decrypt(&ahead).unwrap(), b"late");
    assert!(server.decrypt(&frames[3]).is_err(), "outside the window");
    assert!(server.decrypt(&[1, 0, 0]).is_err());
}

#[test]
fn server_policy_v1_and_strict() {
    let id = ServerIdentity::generate();
    let v1 = ClientOptions {
        v1: true,
        ..Default::default()
    };
    assert!(
        pair(&id, &v1, &ServerOptions::default()).is_err(),
        "V1 refused by default"
    );
    let allow = ServerOptions {
        require_v2: false,
        ..Default::default()
    };
    let (mut c, mut s) = pair(&id, &v1, &allow).unwrap();
    assert_eq!(
        s.decrypt(&c.encrypt(b"legacy").unwrap()).unwrap(),
        b"legacy"
    );
    let strict = ServerOptions {
        strict: true,
        ..Default::default()
    };
    assert!(pair(&id, &ClientOptions::default(), &strict).is_err());
    assert!(matches!(
        transport::client_connect(&id.public_key, &ClientOptions::default())
            .unwrap()
            .0,
        ClientHandshake::Pending(_)
    ));
    assert!(transport::validate_client_hello(
        &transport::client_connect(&id.public_key, &v1).unwrap().1
    ));
    assert!(!transport::validate_client_hello(&[2, 0, 0]));
}

#[test]
fn identities_round_trip_through_files_and_spd_files_travel_as_frames() {
    let dir = std::env::temp_dir().join(format!("spd-transport-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let id = ServerIdentity::generate().with_signing_key();
    id.save(dir.join("server")).unwrap();
    let back = ServerIdentity::load(dir.join("server")).unwrap();
    assert_eq!(back.public_key, id.public_key);
    assert_eq!(back.signing_pub_key, id.signing_pub_key);

    let c = ClientOptions {
        pinned_signing_key: back.signing_pub_key.clone(),
        ..Default::default()
    };
    let (mut client, mut server) = pair(&back, &c, &ServerOptions::default()).unwrap();
    let pass = "transport-wrap-passphrase-Tr0ub4dor&3";
    let mut spd = Spd::with_profile(KeyProfile::Standard);
    spd.set_passkey(pass).unwrap();
    spd.add("k", &Value::from("over the wire")).unwrap();
    let frame = client.wrap_spd(&mut spd, Secret::Passphrase(pass)).unwrap();
    let got = server.unwrap_spd(&frame, Secret::Passphrase(pass)).unwrap();
    assert_eq!(got.get("k").unwrap(), Some(Value::from("over the wire")));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn connect_and_accept_over_a_socket() {
    let id = ServerIdentity::generate().with_signing_key();
    let pinned = id.signing_pub_key.clone();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server_pub = id.public_key;
    let t = std::thread::spawn(move || {
        let (sock, _) = listener.accept().unwrap();
        let mut io = StreamIo::new(sock);
        let mut s = transport::accept(&id, &mut io, &ServerOptions::default()).unwrap();
        let m = s
            .decrypt(&transport::TransportIo::receive(&mut io).unwrap())
            .unwrap();
        let reply = s.encrypt(&[b"got ", &m[..]].concat()).unwrap();
        transport::TransportIo::send(&mut io, &reply).unwrap();
    });
    let mut io = StreamIo::new(std::net::TcpStream::connect(addr).unwrap());
    let c = ClientOptions {
        pinned_signing_key: pinned,
        ..Default::default()
    };
    let mut s = transport::connect(&server_pub, &mut io, &c).unwrap();
    let f = s.encrypt(b"hi").unwrap();
    transport::TransportIo::send(&mut io, &f).unwrap();
    let r = s
        .decrypt(&transport::TransportIo::receive(&mut io).unwrap())
        .unwrap();
    assert_eq!(r, b"got hi");
    t.join().unwrap();
}

#[test]
fn a_psk_must_be_exactly_32_bytes() {
    let id = ServerIdentity::generate();
    for n in [0usize, 16, 33] {
        let c = ClientOptions {
            psk: Some(vec![1; n]),
            ..Default::default()
        };
        assert!(
            transport::client_connect(&id.public_key, &c).is_err(),
            "client, {n} bytes"
        );
        let (_, hello) =
            transport::client_connect(&id.public_key, &ClientOptions::default()).unwrap();
        let s = ServerOptions {
            psk: Some(vec![1; n]),
            ..Default::default()
        };
        assert!(
            transport::server_accept(&id, &hello, &s).is_err(),
            "server, {n} bytes"
        );
    }
}

#[test]
fn a_strict_client_must_pin_and_use_v2() {
    let id = ServerIdentity::generate().with_signing_key();
    let strict = |pinned: bool, v1: bool| ClientOptions {
        pinned_signing_key: pinned.then(|| id.signing_pub_key.clone()).flatten(),
        v1,
        strict: true,
        ..Default::default()
    };
    assert!(transport::client_connect(&id.public_key, &strict(false, false)).is_err());
    assert!(transport::client_connect(&id.public_key, &strict(true, true)).is_err());
    let (mut client, mut server) =
        pair(&id, &strict(true, false), &ServerOptions::default()).unwrap();
    assert_eq!(
        server.decrypt(&client.encrypt(b"ok").unwrap()).unwrap(),
        b"ok"
    );
}
