#!/bin/bash
# Copyright 2026 Open Rattle contributors
# SPDX-License-Identifier: Apache-2.0
#
# hello.sh: builds and runs hello world with the `rattle` and `cargo-rattle`
# on PATH, as someone who has just run install.sh would (#1371). Two ways:
# `cargo-rattle new hello && cargo-rattle run`, and `rattle build` by hand with
# the package's std/. Works in a new folder outside any checkout, and fails
# unless each program prints what it should.
set -euo pipefail

rattle=$(command -v rattle) || { echo "hello.sh: rattle is not on PATH" >&2; exit 1; }
command -v cargo-rattle > /dev/null || { echo "hello.sh: cargo-rattle is not on PATH" >&2; exit 1; }
# install.sh links rattle into the bin folder; std/ is beside the file it links to.
std=$(cd "$(dirname "$(readlink -f "$rattle")")" && pwd)/std
[ -f "$std/std.rti" ] || { echo "hello.sh: no std/ beside $rattle" >&2; exit 1; }

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"

expect() {  # EXPECTED COMMAND...: runs it and compares what it prints
  local expected=$1 got
  shift
  got=$("$@")
  printf '%s\n' "$got"
  if [ "$got" != "$expected" ]; then
    echo "hello.sh: $* printed the above, not: $expected" >&2
    exit 1
  fi
}

echo "== cargo-rattle new hello, then build and run it"
cargo-rattle new hello
(cd hello && cargo-rattle build)
(cd hello && expect "Hello, Rattle! Twice 21 is 42." ./target/debug/hello)

echo "== rattle build, by hand"
mkdir by-hand
cat > by-hand/main.rt <<'EOF'
#![dialect(Rust)]

fn main() {
    println!("Hello, world!");
}
EOF
crates=(core os access heap global alloc std)
interfaces=()
for crate in "${crates[@]}"; do interfaces+=("$crate=$std/$crate.rti"); done
rattle build --unproved --crate-name hello --output by-hand/hello \
  --library-crates "$(IFS=,; echo "${crates[*]}")" "${interfaces[@]}" hello=by-hand/main.rt,core,std
expect "Hello, world!" ./by-hand/hello
echo "hello.sh: both programs built and ran"
