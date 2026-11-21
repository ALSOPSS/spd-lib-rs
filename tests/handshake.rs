//! The hybrid handshake between two Rust peers: matching keys, authentication when keys are pinned,
//! and refusal of tampered or wrongly signed hellos.

use spd_lib::handshake::{self, AuthOptions, Hello, Initiator, Responder};

fn run(i_auth: AuthOptions, r_auth: AuthOptions) -> spd_lib::Result<(String, String)> {
    let init = Initiator::new(i_auth)?;
    let wire = Hello::from_json(&init.hello().to_json())?;
    let mut resp = Responder::new(&wire, r_auth)?;
    let back = Hello::from_json(&resp.hello().to_json())?;
    let i = init.finalize(&back)?;
    if let Some(sig) = &i.signature
        && r_auth.peer_public_key.is_some()
    {
        resp.verify_initiator(sig)?;
    }
    let r = resp.into_result()?;
    assert_eq!(i.commitment, r.commitment);
    assert_eq!(*i.session_key, *r.session_key);
    Ok((i.session_key.to_string(), i.commitment))
}

#[test]
fn both_sides_agree_and_each_session_is_new() {
    let (k1, c1) = run(AuthOptions::default(), AuthOptions::default()).unwrap();
    let (k2, _) = run(AuthOptions::default(), AuthOptions::default()).unwrap();
    assert_eq!(k1.len(), 64);
    assert_ne!(k1, k2);
    assert!(!c1.is_empty());
}

#[test]
fn pinned_identities_authenticate_and_wrong_ones_are_refused() {
    let alice = handshake::generate_identity();
    let bob = handshake::generate_identity();
    let mallory = handshake::generate_identity();
    let a = AuthOptions {
        identity: Some(&alice.secret_key),
        peer_public_key: Some(&bob.public_key),
    };
    let b = AuthOptions {
        identity: Some(&bob.secret_key),
        peer_public_key: Some(&alice.public_key),
    };
    run(a, b).unwrap();

    // The responder signs with a key the initiator did not pin.
    let m = AuthOptions {
        identity: Some(&mallory.secret_key),
        peer_public_key: Some(&alice.public_key),
    };
    assert!(run(a, m).is_err());
    // The initiator pinned a key, and the responder did not sign at all.
    assert!(run(a, AuthOptions::default()).is_err());
    // A pinned initiator must be verified before the responder's key is released.
    let init = Initiator::new(AuthOptions::default()).unwrap();
    let resp = Responder::new(init.hello(), b).unwrap();
    assert!(resp.into_result().is_err());
}

#[test]
fn a_tampered_hello_gives_a_different_key_or_is_refused() {
    let init = Initiator::new(AuthOptions::default()).unwrap();
    let resp = Responder::new(init.hello(), AuthOptions::default()).unwrap();
    let mut forged = resp.hello().clone();
    // Another nonce: both derive, but the transcripts (and so the keys) differ.
    forged.nonce = spd_lib::handshake::Hello::from_json(
        &Initiator::new(AuthOptions::default())
            .unwrap()
            .hello()
            .to_json(),
    )
    .unwrap()
    .nonce;
    let i = init.finalize(&forged).unwrap();
    assert_ne!(i.commitment, resp.into_result().unwrap().commitment);

    let init = Initiator::new(AuthOptions::default()).unwrap();
    let mut bad = init.hello().clone();
    bad.hybrid_classical_pub = "A".repeat(43); // 32 zero bytes: low order
    assert!(Responder::new(&bad, AuthOptions::default()).is_err());
    let mut short = init.hello().clone();
    short.hybrid_quantum_data.truncate(100);
    assert!(Responder::new(&short, AuthOptions::default()).is_err());
}

#[test]
fn transcript_and_key_derivation_are_fixed_functions() {
    let t = handshake::transcript(
        &[1; 32], &[2; 32], &[3; 32], &[4; 32], &[5; 1184], &[6; 1088],
    );
    let a = handshake::derive_session_key(&[7; 32], &[8; 32], &t);
    let b = handshake::derive_session_key(&[7; 32], &[8; 32], &t);
    assert_eq!(*a.session_key, *b.session_key);
    let t2 = handshake::transcript(
        &[1; 32], &[2; 32], &[3; 32], &[4; 32], &[5; 1184], &[9; 1088],
    );
    assert_ne!(
        *handshake::derive_session_key(&[7; 32], &[8; 32], &t2).session_key,
        *a.session_key
    );
}
