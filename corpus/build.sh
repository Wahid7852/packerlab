#!/usr/bin/env bash
# builds the benign corpus (x86 PE) into corpus/build. deterministic: no timestamp, no debug paths.
set -euo pipefail
cd "$(dirname "$0")"
CC=i686-w64-mingw32-gcc; RC=i686-w64-mingw32-windres
OUT=build; mkdir -p "$OUT"
FLAGS="-O1 -fno-asynchronous-unwind-tables -Wall -Wextra -Wl,--no-insert-timestamp -Wl,--build-id=none -Wl,--strip-debug -ffile-prefix-map=$PWD=."
for n in hello compute files tls; do $CC $FLAGS -o "$OUT/$n.exe" "src/$n.c"; done
$RC src/res.rc -O coff -o "$OUT/res.o"; $CC $FLAGS -o "$OUT/res.exe" src/res.c "$OUT/res.o"; rm "$OUT/res.o"
$CC $FLAGS -mwindows -o "$OUT/gui.exe" src/gui.c

# live variant: same programs plus hold.h, in build-hold/. The scanner needs the process alive after main returns.
OUT=build-hold; mkdir -p "$OUT"; FLAGS="$FLAGS -include src/hold.h"
for n in hello compute files tls; do $CC $FLAGS -o "$OUT/$n.exe" "src/$n.c"; done
$RC src/res.rc -O coff -o "$OUT/res.o"; $CC $FLAGS -o "$OUT/res.exe" src/res.c "$OUT/res.o"; rm "$OUT/res.o"
$CC $FLAGS -mwindows -o "$OUT/gui.exe" src/gui.c
