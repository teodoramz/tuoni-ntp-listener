#!/bin/bash
set -e
cd "$(dirname "$0")"

CC=i686-w64-mingw32-gcc
OUT=ntp_beacon_win_x86.dll

$CC -std=c11 -Os -D_WIN32_WINNT=0x0601 -DWIN32_LEAN_AND_MEAN \
    -Wall -Wno-unused-function -Wno-unknown-pragmas \
    -shared -o "$OUT" \
    src/ntp_x86_dll.c exports.def \
    -lws2_32 -lbcrypt -luser32 \
    -static-libgcc \
    -Wl,-s,--enable-stdcall-fixup

i686-w64-mingw32-strip "$OUT"

SIZE=$(stat -c%s "$OUT")
echo "Built $OUT ($SIZE bytes)"
