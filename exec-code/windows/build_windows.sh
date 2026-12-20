#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"

compiler="${CXX_X64:-x86_64-w64-mingw32-g++}"
# Try -posix variant if available
if command -v "${compiler}-posix" &>/dev/null; then
    compiler="${compiler}-posix"
fi

flags=(-std=c++11 -Os -D_WIN32_WINNT=0x0601 -DWIN32_LEAN_AND_MEAN -DNOMINMAX)

mkdir -p obj

# Compile utilities
"$compiler" "${flags[@]}" -c common/TLV.cpp -o obj/TLV.o
"$compiler" "${flags[@]}" -c common/CommunicationNamedPipes.cpp -o obj/CommunicationNamedPipes.o
"$compiler" "${flags[@]}" -c common/Conversions.cpp -o obj/Conversions.o

# Build DLL
"$compiler" "${flags[@]}" -shared \
    -static -static-libgcc -static-libstdc++ -Wl,--exclude-all-symbols \
    src/Main.cpp obj/TLV.o obj/CommunicationNamedPipes.o obj/Conversions.o \
    exports.def \
    -o ntp_beacon_win_x64.dll -lws2_32

echo "Built: ntp_beacon_win_x64.dll"
ls -la ntp_beacon_win_x64.dll
