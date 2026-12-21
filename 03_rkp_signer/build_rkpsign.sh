#!/usr/bin/env bash
set -euo pipefail

export PREFIX="${PREFIX:-$HOME/usr}"
export TMPDIR="$PREFIX/tmp"
export PATH="$PREFIX/bin:$HOME/runtime/bin:$HOME/.local/bin:$PATH"
mkdir -p "$TMPDIR"

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BUILD="$DIR/build"
mkdir -p "$BUILD"

echo "[1/3] Compiling vtee_rkpsign (libc + libdl only)..."
aarch64-linux-android-clang -O2 -march=armv8-a -Wall -Wextra -Werror \
  "$DIR/vtee_rkpsign.c" -ldl -o "$BUILD/vtee_rkpsign"

echo "[2/3] Compiling kmcli (libc + libdl only)..."
aarch64-linux-android-clang -O2 -march=armv8-a -Wall -Wextra -Werror \
  "$DIR/kmcli.c" -ldl -o "$BUILD/kmcli"

echo "[3/3] Running offline selftest..."
"$BUILD/vtee_rkpsign" --selftest
ls -lh "$BUILD/vtee_rkpsign" "$BUILD/kmcli"
