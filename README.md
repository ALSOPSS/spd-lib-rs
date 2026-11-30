# spd-lib (Rust)

Rust implementation of **SPD (Secure Packaged Data)** — the post-quantum-hardened
encrypted data format of the [`spd-lib`](https://www.npmjs.com/package/spd-lib)
npm package. Files, envelopes, signatures and shares are wire-compatible in both
directions: the golden fixtures under `tests/fixtures/v29` were written by the
TypeScript library, and `examples/write_fixtures.rs` produces files that it opens.

```sh
cargo add spd-lib
```

[crates.io](https://crates.io/crates/spd-lib) · [API docs on docs.rs](https://docs.rs/spd-lib) · [alsopss.com/products#spd-lib](https://alsopss.com/products#spd-lib)

```rust
use spd_lib::{Spd, Secret, Value};

let pass = "correct horse battery staple xkcd";
let mut spd = Spd::new();                       // Argon2id 512 MiB / 8 passes ('high')
spd.set_passkey(pass)?;
spd.add("greeting", &Value::from("hello"))?;
spd.add("config", &Value::Json(serde_json::json!({ "retries": 3 })))?;
spd.save_binary("data.spd", Secret::Passphrase(pass), None)?;

let back = Spd::load_file("data.spd", Secret::Passphrase(pass), None)?;
assert_eq!(back.get("greeting")?, Some(Value::from("hello")));
```

## What is implemented

| Area | Status |
|---|---|
| Key schedule: Argon2id (RFC 9106) → optional scrypt chain → HKDF-Expand/HMAC-SHA3-512 | ✅ byte-identical to TS |
| Salt wrapping with separate Argon2id derivation; parameter validation before any derivation | ✅ |
| Entries: 256-byte random padding, zlib, per-entry HKDF key, XChaCha20-Poly1305 with CMT-4 commitment, SHA3-512 hash | ✅ |
| JSON container (`saveToFile`/`saveData`) and binary container (`saveToFileStreaming`) incl. encrypted names and `SPDy` index tail | ✅ read + write v29, read v26–v28 |
| Keyless mode (96-byte master secret, HKDF only) | ✅ |
| Recipients: MLKEM768-X25519 (X-Wing) `SPDR` envelopes, `spdpq1.` public keys | ✅ |
| File signatures: ML-DSA-65 and composite ML-DSA-65 ‖ Ed25519 (noble-compatible key bytes) | ✅ |
| Shamir secret sharing v2 (set id + integrity tag), legacy v1 combine | ✅ |
| Decoy entries | ✅ |
| Pepper / keyfile / machine binding, WAL, locks, `.seq`/`.ecc` sidecars, SPDTransport/SPDHandshake | ❌ not yet |

Everything that reads untrusted input is bounded (1 GiB inflate cap, declared
plaintext length enforced) and every integrity failure surfaces as the single
`Error::AuthenticationFailed` ("Authentication failed."), as the spec requires.

## Command line

`cargo install --path .` (or `cargo install spd-lib` once published) gives an `spd` binary:

```
spd inspect data.spd                                   # metadata without unlocking
spd encrypt data.spd --binary --str greeting=hi --file report=report.pdf --json cfg='{"x":1}'
spd decrypt data.spd --name greeting                   # or --out-dir ./out for every entry
spd keygen --composite                                 # ML-DSA-65 + Ed25519 signing key pair (hex)
spd encrypt signed.spd --sign <sk.hex> --str a=b ; spd decrypt signed.spd --verify <pk.hex>
spd recipient keygen                                   # X-Wing identity (hex seed) + spdpq1.… public key
spd encrypt shared.spd --keyless --to spdpq1.… --str k=v   # writes shared.spd + shared.spd.spdr
spd decrypt shared.spd --envelope shared.spd.spdr --identity <hex32>
spd shamir split <hex> 5 3 ; spd shamir combine <share> <share> <share>
```

The passphrase comes from `SPD_PASSCODE`, `--passcode-file`, or a no-echo prompt. Exit codes: 0 ok, 1 authentication/format failure, 2 usage.

## Dependencies

RustCrypto only: `argon2`, `scrypt`, `sha3`, `sha2`, `hmac`, `chacha20poly1305`,
`ml-dsa`, `x-wing` (ML-KEM-768 + `x25519-dalek`), `ed25519-dalek`, plus `flate2`
(pure-Rust zlib), `serde_json`, `base64`, `hex`, `zeroize`, `subtle`,
`unicode-normalization`, `getrandom`; the CLI adds `rpassword`. No C code. `ml-dsa` and `x-wing` are
pre-1.0 crates; their wire formats are standardised (FIPS 204, draft X-Wing) and
pinned by the golden fixtures.

## Testing

```
cargo test --release          # golden fixtures + round trips
./scripts/cross-check.sh      # Rust writes, TypeScript reads (sibling checkout or npm spd-lib)
cargo audit                   # RustSec advisories (also in CI)
```

CI runs fmt, clippy (`-D warnings`), tests, rustdoc, `cargo audit`, a `cargo publish --dry-run`, and the
npm cross-check.

The TypeScript repository's `SPEC.md` is the normative format description.

## Security notes

No external audit yet. Passphrases are `&str` and cannot be zeroed; derived
keys and master secrets are `Zeroizing`. The in-memory `Spd` keeps the AEAD and
MAC keys until `destroy()` or drop.
