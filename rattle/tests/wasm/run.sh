#!/bin/bash
# Copyright 2026 Open Rattle contributors
# SPDX-License-Identifier: Apache-2.0

# run.sh COMPILER OUT: builds this crate as a WebAssembly module and as a native program, and has check.mjs compare
# them. It needs Node.js, and Cargo for antt, but no Bazel. COMPILER has to be of exactly these sources, since the
# program that writes the module reads its files. Exits 1 if a check fails.
set -euo pipefail

compiler=$(realpath "$1")
mkdir -p "$2"
out=$(realpath "$2")
cd "$(dirname "$0")/../.."
source bootstrap/steps.sh

exports=()
for it in count run stops read copy; do exports+=("$it=wasm_cases::$it"); done
writer=compiler/backend/wasm/dev:wasm_dev
writes=$out/writer native=$out/native
mkdir -p "$writes" "$native"

echo "The sources that are generated"
[ -x build/cargo/release/antt ] ||
  build_antt --config profile.release.lto=false --config profile.release.codegen-units=16
generate_sources

echo "The program that writes modules"
compile "$compiler" "$writes" "$writer"
link "$compiler" "$writes" wasm_dev

echo "The crate and the library"
compile "$compiler" "$native" library/std
compile "$compiler" "$native" library/std bodies
interfaces=() bodies=()
for crate in $(crates library/std); do
  file=$native/$(name "$crate")
  interfaces+=(--interface "$file.interface" --codegen-interface "$file.codegen-interface")
  bodies+=("$file.bodies")
done
own=(--edition wasm_cases/2024 --lossy-casts wasm_cases "${interfaces[@]}" tests/wasm/src/main.rs)
step "$compiler" "$native" tests/wasm:wasm_cases object --baseline "${own[@]}"
step "$compiler" "$native" tests/wasm:wasm_cases bodies "${own[@]}"
link "$compiler" "$native" wasm_cases
"$native/wasm_cases" > "$out/expected.txt"

echo "The module"
"$writes/wasm_dev" "$out/wasm_cases.wasm" wasm_cases::every "${exports[@]}" \
  -- "${bodies[@]}" "$native/wasm_cases.bodies"

# A wrong module may run forever.
timeout 300 node tests/wasm/check.mjs "$out/wasm_cases.wasm" "$out/expected.txt"
