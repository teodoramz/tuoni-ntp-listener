#!/bin/bash
set -e
cd "$(dirname "$0")"

CC=x86_64-w64-mingw32-gcc
OBJCOPY=x86_64-w64-mingw32-objcopy
OUT=ntp_shellcode_x64.bin

$CC -std=c11 -D_WIN64 -Os \
    -fno-stack-protector -fno-ident -fno-asynchronous-unwind-tables \
    -ffunction-sections -fdata-sections -fno-builtin -ffreestanding \
    -Wall -Wno-unused-function \
    -Iinclude \
    -c src/ntp_unity.c -o ntp_unity.o

$CC -nostdlib -nostartfiles \
    -Wl,--gc-sections \
    -Wl,-e,shellcode_entry \
    -Wl,--no-seh \
    -Wl,-s \
    -Wl,--section-alignment,16 \
    -Wl,--file-alignment,16 \
    -Wl,--disable-auto-import \
    -Wl,--disable-runtime-pseudo-reloc \
    ntp_unity.o -o ntp_shellcode.exe

$OBJCOPY --remove-section=.idata --remove-section=.reloc -O binary \
    ntp_shellcode.exe "$OUT"

SIZE=$(stat -c%s "$OUT")
echo "Built $OUT ($SIZE bytes)"

rm -f ntp_unity.o ntp_shellcode.exe
