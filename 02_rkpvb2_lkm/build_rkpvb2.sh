#!/usr/bin/env bash
set -euo pipefail

export PREFIX="${PREFIX:-$HOME/usr}"
export TMPDIR="$PREFIX/tmp"
export PATH="$PREFIX/bin:$HOME/runtime/bin:$HOME/.local/bin:$PATH"
mkdir -p "$TMPDIR"

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BUILD="$DIR/build"
mkdir -p "$BUILD"

# Ensure rkpvb2_der.h is reachable from sibling 01_el2_vtee/
INC_EL2="$DIR/../01_el2_vtee"

echo "[1/4] Compiling rkpvb2.ko (bare-metal ARM64 + kCFI)..."
clang -target aarch64-linux-gnu -O2 -Wall -Wextra -Werror \
  -ffreestanding -fno-builtin -fno-stack-protector \
  -mgeneral-regs-only -mcmodel=small -fno-PIC -fno-PIE \
  -mbranch-protection=pac-ret -ffixed-x18 -fsanitize=kcfi \
  -funwind-tables -fasynchronous-unwind-tables \
  -I"$DIR" -I"$INC_EL2" \
  -c "$DIR/rkpvb2.c" -o "$BUILD/rkpvb2.o"

ld.lld -r -T "$DIR/module.lds" "$BUILD/rkpvb2.o" -o "$BUILD/rkpvb2.ko"
KO="$BUILD/rkpvb2.ko"

echo "[2/4] Verifying ZERO FP/NEON, ZERO x18, and 20 kCFI hashes..."
FP=$(llvm-objdump -d "$KO" | awk '/^[[:space:]]+[0-9a-f]+:/ { $1=""; $2=""; print }' | grep -E '\b(fmov|fadd|fsub|fmul|ld1|st1|dup|movi|eor\.|and\.|v[0-9]+\.|q[0-9]+|d[0-9]+|s[0-9]+)\b' || true)
[ -z "$FP" ] && echo "  OK: ZERO_FP_NEON" || { echo "FAIL FP: $FP"; exit 1; }

X18=$(llvm-objdump -d "$KO" | awk '/^[[:space:]]+[0-9a-f]+:/ { $1=""; $2=""; print }' | grep -E '\b[xw]18\b' || true)
[ -z "$X18" ] && echo "  OK: ZERO_X18" || { echo "FAIL X18: $X18"; exit 1; }

python3 - "$KO" <<'PY'
import subprocess, struct, sys
ko = sys.argv[1]
secs = {}
for l in subprocess.check_output(['llvm-readelf', '-SW', ko], text=True).splitlines():
    p = l.split()
    if len(p) >= 7 and p[0].startswith('[') and p[0].endswith(']') and p[0][1:-1].isdigit():
        secs[int(p[0][1:-1])] = (p[1], int(p[4], 16))
    elif len(p) >= 8 and p[0] == '[' and p[1].endswith(']') and p[1][:-1].isdigit():
        secs[int(p[1][:-1])] = (p[2], int(p[5], 16))
buf = open(ko, 'rb').read()
want = {
    'init_module': 0x36b1c5a6, 'cleanup_module': 0xa540670c,
    'kp_commit_creds': 0xa6be5dd9, 'kp_wake_new': 0xa6be5dd9, 'kp_binder_tx': 0xa6be5dd9,
    'bp_d2i_handler': 0xc73e8ed6, 'bp_ecdsa_handler': 0xc73e8ed6,
    'arm_tw': 0xadbc9538,
    'uids_set': 0x63fa7f9c, 'uids_get': 0xc64c3dfc,
    'win_ms_set': 0x63fa7f9c, 'win_ms_get': 0xc64c3dfc,
    'sig_hex_set': 0x63fa7f9c, 'sig_hex_get': 0xc64c3dfc,
    'sb_sig_hex_set': 0x63fa7f9c, 'sb_sig_hex_get': 0xc64c3dfc,
    'sb_rot_hex_set': 0x63fa7f9c, 'sb_rot_hex_get': 0xc64c3dfc,
    'win_arm_fn': 0xb86001b6, 'win_disarm_fn': 0xb86001b6,
}
found = 0
for l in subprocess.check_output(['llvm-readelf', '-sW', ko], text=True).splitlines():
    p = l.split()
    if len(p) >= 8 and p[7] in want and p[6].isdigit():
        sname, soff = secs[int(p[6])]
        val = int(p[1], 16)
        h = struct.unpack_from('<I', buf, soff + val - 4)[0]
        assert h == want[p[7]], f"{p[7]} mismatch: got 0x{h:08x}, want 0x{want[p[7]]:08x}"
        found += 1
assert found == len(want), f"found {found}/{len(want)}"
print(f"  OK: ALL {found} kCFI HASHES VERIFIED BIT-FOR-BIT")
PY

echo "[3/4] Compiling rkpvb_sym..."
clang -O2 -march=armv8-a -Wall -Wextra -Werror "$DIR/rkpvb_sym.c" -o "$BUILD/rkpvb_sym"

echo "[4/4] Compiling lkmloader..."
clang -O2 -march=armv8-a -Wall -Wextra -Werror "$DIR/lkmloader.c" -o "$BUILD/lkmloader"

ls -lh "$BUILD/rkpvb2.ko" "$BUILD/rkpvb_sym" "$BUILD/lkmloader"
