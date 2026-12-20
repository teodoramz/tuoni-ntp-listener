#!/bin/bash
set -e
cd "$(dirname "$0")"

g++ -std=c++11 -fPIC -shared -Os -pthread \
    -o ntp_beacon_linux_x64.so \
    src/Main.cpp \
    src/crypto.cpp \
    common/TLV.cpp \
    common/CommunicationNamedPipes.cpp

echo "Built: ntp_beacon_linux_x64.so"
ls -la ntp_beacon_linux_x64.so
