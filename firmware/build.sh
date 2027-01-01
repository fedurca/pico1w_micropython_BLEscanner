#!/bin/sh
# Build MicroPython 1.29.0 for the Pico W with BLE pairing. The result is firmware/wukong-pairing.uf2.
# It needs cmake, ninja, picotool and arm-none-eabi-gcc in PATH.
set -e
here=$(cd "$(dirname "$0")" && pwd)
work="$here/../.tools/fw"
src="$work/micropython-1.29.0"
mkdir -p "$work"
if [ ! -f "$src/ports/rp2/CMakeLists.txt" ]; then
    curl -fL -o "$work/mp.tar.xz" https://github.com/micropython/micropython/releases/download/v1.29.0/micropython-1.29.0.tar.xz
    tar xf "$work/mp.tar.xz" -C "$work"
    rm "$work/mp.tar.xz"
fi
grep -q SECRET_TYPE_PEER_IRK "$src/extmod/btstack/modbluetooth_btstack.c" || patch -d "$src" -p1 < "$here/pairing.patch"
make -C "$src/mpy-cross"
cmake -S "$src/ports/rp2" -B "$work/build" -G Ninja -DPICO_BUILD_DOCS=0 -DMICROPY_BOARD=RPI_PICO_W
MICROPY_GIT_TAG=v1.29.0-pairing MICROPY_GIT_HASH=wukong ninja -C "$work/build"
cp "$work/build/firmware.uf2" "$here/wukong-pairing.uf2"
