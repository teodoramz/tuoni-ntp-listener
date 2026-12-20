#!/bin/bash
set -e
cd "$(dirname "$0")"

CC=i686-w64-mingw32-gcc
OBJCOPY=i686-w64-mingw32-objcopy
OUT=ntp_shellcode_x86.bin

$CC -std=c11 -Os \
    -fno-stack-protector -fno-ident -fno-asynchronous-unwind-tables \
    -ffunction-sections -fdata-sections -fno-builtin -ffreestanding \
    -Wall -Wno-unused-function \
    -Iinclude \
    -c src/ntp_unity.c -o ntp_unity_x86.o

# x86 needs a linker script to merge all sections into .text
# so absolute address relocations resolve correctly in flat binary
cat > x86_merge.ld << 'LDEOF'
ENTRY(_shellcode_entry)
SECTIONS {
    . = 0x0;
    .text : {
        *(.text$A*)
        *(.text*)
        *(.rdata*)
        *(.data*)
        *(.bss*)
    }
    /DISCARD/ : {
        *(.idata*)
        *(.reloc*)
        *(.edata*)
        *(.rsrc*)
        *(.pdata*)
        *(.xdata*)
        *(.debug*)
        *(.drectve*)
    }
}
LDEOF

$CC -nostdlib -nostartfiles \
    -Wl,-T,x86_merge.ld \
    -Wl,-s \
    -Wl,--enable-stdcall-fixup \
    ntp_unity_x86.o -o ntp_shellcode_x86.exe

$OBJCOPY -O binary ntp_shellcode_x86.exe "$OUT"

SIZE=$(stat -c%s "$OUT")
echo "Built $OUT ($SIZE bytes)"

rm -f ntp_unity_x86.o ntp_shellcode_x86.exe x86_merge.ld
