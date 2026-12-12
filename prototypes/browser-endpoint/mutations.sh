#!/bin/sh
# PROTOTYPE for #553. Breaks one defence at a time in a scratch copy. Each run must fail the named check.
set -eu
cd "$(dirname "$0")"
keep=$(mktemp -d); cp src/main.rs page/endpoint.js "$keep"
restore() { cp "$keep/main.rs" src/main.rs; cp "$keep/endpoint.js" page/endpoint.js; }
trap 'restore; CARGO_TARGET_DIR="$PWD/target" cargo build --locked -q' EXIT
try() {
  cmp -s "$keep/main.rs" src/main.rs && { echo "$1: mutation did not apply"; exit 1; }
  CARGO_TARGET_DIR="$PWD/target" cargo build --locked -q 2>/dev/null
  echo "$1: $(node run.mjs 2>&1 | grep -m1 -E 'PASS|AssertionError')"
  restore
}
sed -i '' 's/verify(&relay.spki, &message, &signature)$/verify(\&relay.spki, \&message, \&signature) || true/' src/main.rs
try 'admit every proof'
sed -i '' 's/&session_exporter(&conn, b"rw553")?,/\&[0; 32],/' src/main.rs
sed -i '' 's/const exporter = await this.wt.exportKeyingMaterial.*/const exporter = new Uint8Array(32)/' page/endpoint.js
try 'proof not bound to the session exporter'
sed -i '' 's/    let Some(mut control) = control.filter/    let _early = session.open_bi().await?.0.write_all(b"x").await;\
    let Some(mut control) = control.filter/' src/main.rs
try 'Relay opens a stream before the decision'
