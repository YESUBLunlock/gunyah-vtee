#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUT="$ROOT/out_module"

echo "=== [Stage 1/4] Building EL2 Gunyah vTEE + HAL Shim + vtee_initrd.cpio ==="
bash "$ROOT/01_el2_vtee/build.sh"
clang -O2 -march=armv8-a -Wall -Wextra \
  "$ROOT/01_el2_vtee/vtee_kbinfo.c" -ldl -o "$ROOT/01_el2_vtee/build/vtee_kbinfo"

echo "=== [Stage 2/4] Building rkpvb2.ko + rkpvb_sym + lkmloader ==="
bash "$ROOT/02_rkpvb2_lkm/build_rkpvb2.sh"

echo "=== [Stage 3/4] Building vtee_rkpsign + kmcli ==="
bash "$ROOT/03_rkp_signer/build_rkpsign.sh"

echo "=== [Stage 4/4] Building React 19 + Tailwind v4 WebUI ==="
(cd "$ROOT/04_webui_src" && npm install --no-audit --no-fund && npm run build)

echo "=== Staging deployable KernelSU module in $OUT ==="
rm -rf "$OUT"
mkdir -p "$OUT/bin" "$OUT/lib64" "$OUT/vendor/lib64" "$OUT/rkpvb2" "$OUT/webroot"

cp "$ROOT/05_ksu_module/"*.sh "$ROOT/05_ksu_module/module.prop" "$ROOT/05_ksu_module/sepolicy.rule" "$OUT/" 2>/dev/null || true
cp "$ROOT/01_el2_vtee/build/vtee_initrd.cpio" \
   "$ROOT/01_el2_vtee/build/vtee_client" \
   "$ROOT/01_el2_vtee/build/vtee_provision" \
   "$ROOT/01_el2_vtee/build/vtee_kbinfo" \
   "$ROOT/01_el2_vtee/build/strongbox-nxp.patched" \
   "$ROOT/03_rkp_signer/build/vtee_rkpsign" \
   "$ROOT/03_rkp_signer/build/kmcli" \
   "$ROOT/03_rkp_signer/vtee_ctl.sh" \
   "$ROOT/03_rkp_signer/vtee_autorenew_daemon.sh" \
   "$OUT/bin/"
cp "$ROOT/01_el2_vtee/module/lib64/libcrypto.so.3" "$OUT/lib64/" 2>/dev/null || true
cp "$ROOT/01_el2_vtee/build/libvtee_hal_shim.so" \
   "$ROOT/01_el2_vtee/build/android.hardware.security.keymint-V3-ndk.so" \
   "$ROOT/01_el2_vtee/build/android.hardware.security.rkp-V3-ndk.so" \
   "$ROOT/01_el2_vtee/build/vendor.qti.hardware.soter-V1-ndk.so" \
   "$OUT/vendor/lib64/"
cp "$ROOT/02_rkpvb2_lkm/build/rkpvb2.ko" \
   "$ROOT/02_rkpvb2_lkm/build/rkpvb_sym" \
   "$ROOT/02_rkpvb2_lkm/build/lkmloader" \
   "$ROOT/02_rkpvb2_lkm/load.sh" \
   "$ROOT/02_rkpvb2_lkm/unload.sh" \
   "$ROOT/02_rkpvb2_lkm/helper.sh" \
   "$OUT/rkpvb2/"
cp -rf "$ROOT/04_webui_src/dist/"* "$OUT/webroot/"

echo "DONE! Staged complete module in: $OUT"
