#!/usr/bin/env bash
# Writes fixtures with the Rust crate and opens every one with the TypeScript
# library. Uses the sibling checkout (../spd_lib_ts) when present — that is the
# full check (envelopes, composite signatures, SPDy index tail). Without it,
# falls back to the published npm package: plain passphrase files on any 2.x,
# the full set once spd-lib >= 2.1.0 is installed.
set -euo pipefail
here=$(cd "$(dirname "$0")/.." && pwd)
out=$(mktemp -d)
cargo run --release --quiet --example write_fixtures -- "$out"
ts="${SPD_TS_REPO:-$here/../spd_lib_ts}"
if [ -f "$ts/src/index.ts" ]; then
  echo "cross-check: using TypeScript sources at $ts"
  spd="$here/target/release/spd"; cargo build --release --quiet --bin spd --example transport_peer
  (cd "$ts" && SPD_BIN="$spd" SPD_PEER="$here/target/release/examples/transport_peer" npx tsx "$here/scripts/cross-check.mts" "$out" full)
  # A TS-written .ecc sidecar repairs the file TS rotted, through the Rust CLI.
  if "$spd" ecc verify "$out/ts-ecc.spd" >/dev/null; then echo "FAIL rotten TS file verified clean"; exit 1; fi
  SPD_PASSCODE='rust-fixture-passphrase-Tr0ub4dor&3' "$spd" ecc repair "$out/ts-ecc.spd" | grep -q 'verified: true' \
    && cmp -s "$out/ts-ecc.spd" "$out/ts-ecc.orig" \
    && SPD_PASSCODE='rust-fixture-passphrase-Tr0ub4dor&3' "$spd" decrypt "$out/ts-ecc.spd" | grep -q 'hello from ts' \
    && echo "OK   TS .ecc sidecar repairs a rotten file in Rust" || { echo "FAIL TS .ecc sidecar repair in Rust"; exit 1; }
  # TS-written files with pepper / keyfile / machine binding open in Rust with the same setting only.
  opens() { local f=$1; shift; SPD_PASSCODE='rust-fixture-passphrase-Tr0ub4dor&3' "$spd" decrypt "$out/$f" "$@" 2>/dev/null | grep -q 'hello from ts'; }
  for c in "ts-pepper.spd --pepper-file $out/pepper.bin" "ts-pepper-keyfile.spd --pepper-file $out/pepper.bin --keyfile $out/keyfile.bin" \
           "ts-keyfile.spd --keyfile $out/keyfile.bin" "ts-machine.spd --machine-bound"; do
    set -- $c; f=$1; shift
    if opens "$f" "$@" && ! opens "$f"; then echo "OK   $f opens in Rust with its key material, not without"; else echo "FAIL $f in Rust"; exit 1; fi
  done
  # A TS write-ahead log replays in Rust; an older TS copy is refused by the TS .seq sidecar.
  SPD_PASSCODE='rust-fixture-passphrase-Tr0ub4dor&3' "$spd" decrypt "$out/ts-wal.spd" --wal "$out/ts-wal.spd.wal" | grep -q 'from the ts wal' \
    && echo "OK   TS write-ahead log replays in Rust" || { echo "FAIL TS write-ahead log in Rust"; exit 1; }
  refusal=$(SPD_PASSCODE='rust-fixture-passphrase-Tr0ub4dor&3' "$spd" decrypt "$out/ts-seq.spd" 2>&1 || true)
  grep -q 'Rollback detected' <<<"$refusal" \
    && echo "OK   older copy refused in Rust by the TS .seq sidecar" || { echo "FAIL TS .seq sidecar in Rust"; exit 1; }
else
  echo "cross-check: no sibling checkout, using npm spd-lib (passphrase files only)"
  tmp=$(mktemp -d); (cd "$tmp" && npm init -y >/dev/null && npm i --silent spd-lib tsx >/dev/null && \
    SPD_LIB_IMPORT=spd-lib npx tsx "$here/scripts/cross-check.mts" "$out" auto)
fi
