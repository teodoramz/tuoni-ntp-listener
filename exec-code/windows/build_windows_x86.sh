#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"

compiler="${CXX_X86:-i686-w64-mingw32-g++}"
if command -v "${compiler}-posix" &>/dev/null; then
    compiler="${compiler}-posix"
fi

flags=(-std=c++11 -Os -D_WIN32_WINNT=0x0601 -DWIN32_LEAN_AND_MEAN -DNOMINMAX)

mkdir -p obj_x86

"$compiler" "${flags[@]}" -c common/TLV.cpp -o obj_x86/TLV.o
"$compiler" "${flags[@]}" -c common/CommunicationNamedPipes.cpp -o obj_x86/CommunicationNamedPipes.o
"$compiler" "${flags[@]}" -c common/Conversions.cpp -o obj_x86/Conversions.o

"$compiler" "${flags[@]}" -shared \
    -static -static-libgcc -static-libstdc++ -Wl,--exclude-all-symbols \
    src/Main.cpp obj_x86/TLV.o obj_x86/CommunicationNamedPipes.o obj_x86/Conversions.o \
    exports.def \
    -o ntp_beacon_win_x86.dll -lws2_32

echo "Built: ntp_beacon_win_x86.dll"
ls -la ntp_beacon_win_x86.dll
