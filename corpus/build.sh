#!/usr/bin/env bash
# builds the benign corpus (x86 PE) into corpus/build, and 64-bit twins into corpus/build64. deterministic: no timestamp, no debug paths.
set -euo pipefail
cd "$(dirname "$0")"
FLAGS="-O1 -fno-asynchronous-unwind-tables -Wall -Wextra -Wl,--no-insert-timestamp -Wl,--build-id=none -Wl,--strip-debug -ffile-prefix-map=$PWD=."
make_all() {   # <compiler prefix> <out dir> [extra flags]
  local cc=$1-gcc out=$2; shift 2; mkdir -p "$out"
  for n in hello compute files tls; do $cc $FLAGS "$@" -o "$out/$n.exe" "src/$n.c"; done
  ${cc%-gcc}-windres src/res.rc -O coff -o "$out/res.o"; $cc $FLAGS "$@" -o "$out/res.exe" src/res.c "$out/res.o"; rm "$out/res.o"
  $cc $FLAGS "$@" -mwindows -o "$out/gui.exe" src/gui.c
}
make_all i686-w64-mingw32 build
# live variant: same programs plus hold.h, in build-hold/. The scanner needs the process alive after main returns.
make_all i686-w64-mingw32 build-hold -include src/hold.h
# 64-bit twins, only for testing oepdump64. Skipped when that compiler is missing.
if command -v x86_64-w64-mingw32-gcc >/dev/null; then make_all x86_64-w64-mingw32 build64; fi
