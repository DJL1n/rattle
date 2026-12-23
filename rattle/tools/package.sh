#!/bin/bash
# Copyright 2026 Open Rattle contributors
# SPDX-License-Identifier: Apache-2.0

# package.sh COMPILER FOLDER: puts a compiler and the standard library, built by it, into FOLDER.
#
# FOLDER gets rattle and std/, which is what `cargo rattle --compiler`, $RATTLE_COMPILER and stack/rattle.sh
# take. bootstrap.sh leaves only the compiler. It needs no Bazel, and takes one step at a time. Nothing is proved.
set -euo pipefail

# bash 3.2, which macOS has, does not know the tables in steps.sh, and ends with status 0 all the same.
[ "${BASH_VERSINFO[0]}" -ge 4 ] || { echo "error: package.sh needs bash 4 or newer" >&2; exit 2; }
[ $# = 2 ] || { echo "usage: package.sh COMPILER FOLDER" >&2; exit 2; }
[ -f "$1" ] && [ -x "$1" ] || { echo "error: $1 is not a program" >&2; exit 2; }
[ ! -e "$2" ] || { echo "error: $2 exists already" >&2; exit 2; }
compiler=$(realpath "$1")
mkdir -p "$2"
folder=$(cd "$2" && pwd)
cd "$(dirname "$0")/.."
source bootstrap/steps.sh

std=$folder/std
mkdir "$std"

# run STEP CRATE ARGUMENT..
run() {
  "$compiler" "$1" --library-crates core,os,access,heap,global,alloc,std --crate-name "$2" "${@:3}"
}

exports=()
for crate in $(crates library/std); do
  own=$std/$(name "$crate") source=$PWD/$(root "$crate") options=()
  for dependency in $(dependencies "$crate"); do
    dependency=$std/$(name "$dependency")
    options+=(--interface "$dependency.rti" --codegen-interface "$dependency.rtc")
  done
  echo "  $(name "$crate")"
  run interface "$(name "$crate")" --output "$own.rti" --codegen-output "$own.rtc" "${options[@]}" "$source"
  run bodies "$(name "$crate")" --output "$own.rtb" --export-output "$own.rtg" "${options[@]}" "$source"
  run object "$(name "$crate")" --output "$own.rts" "$own.rtb" "${exports[@]}"
  exports+=("$own.rtg")
done

# The compiler comes last, so a folder that has it is whole.
install -m 755 "$compiler" "$folder/rattle"
