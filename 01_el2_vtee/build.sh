#!/usr/bin/env bash
set -euo pipefail

export PREFIX="${PREFIX:-$HOME/usr}"
export TMPDIR="$PREFIX/tmp"
export PATH="$PREFIX/bin:$HOME/runtime/bin:$HOME/.local/bin:$PATH"
mkdir -p "$TMPDIR"

PROJ_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BUILD_DIR="$PROJ_DIR/build"
ROOTFS_DIR="$BUILD_DIR/rootfs"

mkdir -p "$BUILD_DIR"
rm -rf "$ROOTFS_DIR"
mkdir -p "$ROOTFS_DIR/system/bin" "$ROOTFS_DIR/system/lib64" "$ROOTFS_DIR/dev" "$ROOTFS_DIR/proc" "$ROOTFS_DIR/sys" "$ROOTFS_DIR/tmp"

echo "[1/8] Compiling vtee_guest (EL2 VM /init)..."
clang -O2 -march=armv8-a -Wall -Wextra \
  -I"$PREFIX/include" -L"$PREFIX/lib" \
  -Wl,-rpath,/system/lib64 \
  "$PROJ_DIR/vtee_guest.c" -lcrypto \
  -o "$BUILD_DIR/vtee_guest"

echo "[2/8] Compiling vtee_client (host verifier)..."
clang -O2 -march=armv8-a -Wall -Wextra \
  -I"$PREFIX/include" -L"$PREFIX/lib" \
  -Wl,-rpath,'$ORIGIN/../lib64' -Wl,-rpath,"$PREFIX/lib" \
  "$PROJ_DIR/vtee_client.c" -lcrypto \
  -o "$BUILD_DIR/vtee_client"

echo "[3/8] Compiling vtee_provision (self-contained keybox/RoT provisioner)..."
clang -O2 -march=armv8-a -Wall -Wextra \
  -I"$PREFIX/include" -L"$PREFIX/lib" \
  -Wl,-rpath,'$ORIGIN/../lib64' -Wl,-rpath,"$PREFIX/lib" \
  "$PROJ_DIR/vtee_provision.c" -lcrypto \
  -o "$BUILD_DIR/vtee_provision"

echo "[4/8] Compiling test_real_hw_attest (live QTEE + StrongBox + Gunyah proof)..."
clang -O2 -march=armv8-a -Wall -Wextra \
  -I"$PREFIX/include" -L"$PREFIX/lib" \
  -Wl,-rpath,"$PREFIX/lib" \
  "$PROJ_DIR/test_real_hw_attest.c" -lcrypto -ldl \
  -o "$BUILD_DIR/test_real_hw_attest"

echo "[5/8] Compiling test_shim_dlopen (linker64 DT_NEEDED check)..."
clang -O2 -march=armv8-a -Wall -Wextra \
  -I"$PREFIX/include" \
  "$PROJ_DIR/test_shim_dlopen.c" -ldl \
  -o "$BUILD_DIR/test_shim_dlopen"

echo "[6/8] Compiling libvtee_hal_shim.so (zero-libcrypto KeyMint HAL interposer)..."
clang --target=aarch64-linux-android34 -shared -fPIC -O2 -march=armv8-a -mbranch-protection=standard -Wall -Wextra \
  -I"$PREFIX/include" \
  -Wl,-soname,libvtee_hal_shim.so \
  "$PROJ_DIR/libvtee_hal_shim.c" \
  /system/lib64/libbinder_ndk.so /system/lib64/liblog.so \
  -o "$BUILD_DIR/libvtee_hal_shim.so"

echo "[7/8] Patching KeyMint, RKP V3, & SOTER V1 NDK shims (DT_NEEDED + symbol redirect)..."
if [ ! -f "$BUILD_DIR/orig_keymint_v3_ndk.so" ]; then
  rish -c 'cat /vendor/lib64/android.hardware.security.keymint-V3-ndk.so' > "$BUILD_DIR/orig_keymint_v3_ndk.so"
fi
if [ ! -f "$BUILD_DIR/orig_rkp_v3_ndk.so" ]; then
  rish -c 'cat /vendor/lib64/android.hardware.security.rkp-V3-ndk.so' > "$BUILD_DIR/orig_rkp_v3_ndk.so"
fi
if [ ! -f "$BUILD_DIR/orig_soter_v1_ndk.so" ]; then
  rish -c 'cat /vendor/lib64/vendor.qti.hardware.soter-V1-ndk.so' > "$BUILD_DIR/orig_soter_v1_ndk.so"
fi
if [ ! -f "$BUILD_DIR/orig_strongbox_bin" ]; then
  rish -c 'cat /odm/bin/hw/android.hardware.security.keymint-service.strongbox-nxp' > "$BUILD_DIR/orig_strongbox_bin"
fi
python3 "$PROJ_DIR/patch_keymint_ndk.py" \
  "$BUILD_DIR/orig_keymint_v3_ndk.so" \
  "$BUILD_DIR/android.hardware.security.keymint-V3-ndk.so"
python3 "$PROJ_DIR/patch_keymint_ndk.py" \
  "$BUILD_DIR/orig_rkp_v3_ndk.so" \
  "$BUILD_DIR/android.hardware.security.rkp-V3-ndk.so"
python3 "$PROJ_DIR/patch_keymint_ndk.py" \
  "$BUILD_DIR/orig_soter_v1_ndk.so" \
  "$BUILD_DIR/vendor.qti.hardware.soter-V1-ndk.so"
python3 "$PROJ_DIR/patch_keymint_ndk.py" \
  "$BUILD_DIR/orig_strongbox_bin" \
  "$BUILD_DIR/strongbox-nxp.patched" \
  AServiceManager_addService VTEE_SrvMgr_addService____

echo "=== DT_NEEDED of libvtee_hal_shim.so ==="
readelf -d "$BUILD_DIR/libvtee_hal_shim.so" | grep -E "NEEDED|SONAME"
echo "=== DT_NEEDED of patched android.hardware.security.keymint-V3-ndk.so ==="
readelf -d "$BUILD_DIR/android.hardware.security.keymint-V3-ndk.so" | grep -E "NEEDED|SONAME|STRSZ"
echo "=== DT_NEEDED of patched android.hardware.security.rkp-V3-ndk.so ==="
readelf -d "$BUILD_DIR/android.hardware.security.rkp-V3-ndk.so" | grep -E "NEEDED|SONAME|STRSZ"
echo "=== DT_NEEDED of patched vendor.qti.hardware.soter-V1-ndk.so ==="
readelf -d "$BUILD_DIR/vendor.qti.hardware.soter-V1-ndk.so" | grep -E "NEEDED|SONAME|STRSZ"

echo "[8/8] Staging initramfs and packing newc cpio..."
cp "$BUILD_DIR/vtee_guest" "$ROOTFS_DIR/init"
chmod 0755 "$ROOTFS_DIR/init"

cp /apex/com.android.runtime/bin/linker64 "$ROOTFS_DIR/system/bin/linker64"
chmod 0755 "$ROOTFS_DIR/system/bin/linker64"

cp /apex/com.android.runtime/lib64/bionic/libc.so "$ROOTFS_DIR/system/lib64/libc.so"
cp /apex/com.android.runtime/lib64/bionic/libdl.so "$ROOTFS_DIR/system/lib64/libdl.so"
cp /apex/com.android.runtime/lib64/bionic/libm.so "$ROOTFS_DIR/system/lib64/libm.so"
cp "$PREFIX/lib/libcrypto.so.3" "$ROOTFS_DIR/system/lib64/libcrypto.so.3"
chmod 0644 "$ROOTFS_DIR/system/lib64/"*

(cd "$ROOTFS_DIR" && find . | /system/bin/cpio -o -H newc) > "$BUILD_DIR/vtee_initrd.cpio" 2>/dev/null

MOD_DIR="$PROJ_DIR/module"
mkdir -p "$MOD_DIR/vendor/lib64" "$MOD_DIR/lib64" "$MOD_DIR/bin"
cp "$BUILD_DIR/android.hardware.security.keymint-V3-ndk.so" "$MOD_DIR/vendor/lib64/android.hardware.security.keymint-V3-ndk.so"
cp "$BUILD_DIR/android.hardware.security.rkp-V3-ndk.so" "$MOD_DIR/vendor/lib64/android.hardware.security.rkp-V3-ndk.so"
cp "$BUILD_DIR/vendor.qti.hardware.soter-V1-ndk.so" "$MOD_DIR/vendor/lib64/vendor.qti.hardware.soter-V1-ndk.so"
cp "$BUILD_DIR/libvtee_hal_shim.so" "$MOD_DIR/vendor/lib64/libvtee_hal_shim.so"
cp "$PREFIX/lib/libcrypto.so.3" "$MOD_DIR/lib64/libcrypto.so.3"
cp "$BUILD_DIR/vtee_client" "$MOD_DIR/bin/vtee_client"
cp "$BUILD_DIR/vtee_provision" "$MOD_DIR/bin/vtee_provision"
cp "$BUILD_DIR/vtee_initrd.cpio" "$MOD_DIR/bin/vtee_initrd.cpio"
cp "$BUILD_DIR/strongbox-nxp.patched" "$MOD_DIR/bin/strongbox-nxp.patched"
chmod 0644 "$MOD_DIR/vendor/lib64/"*.so "$MOD_DIR/lib64/"*.so* "$MOD_DIR/bin/vtee_initrd.cpio"
chmod 0755 "$MOD_DIR/bin/vtee_client" "$MOD_DIR/bin/vtee_provision" "$MOD_DIR/bin/strongbox-nxp.patched" \
  "$MOD_DIR/post-fs-data.sh" "$MOD_DIR/post-mount.sh" "$MOD_DIR/service.sh" "$MOD_DIR/uninstall.sh" \
  "$PROJ_DIR/vtee_ctl.sh"

ls -lh "$BUILD_DIR/vtee_guest" "$BUILD_DIR/vtee_client" "$BUILD_DIR/vtee_provision" \
  "$BUILD_DIR/test_real_hw_attest" "$BUILD_DIR/test_shim_dlopen" \
  "$BUILD_DIR/libvtee_hal_shim.so" "$BUILD_DIR/android.hardware.security.keymint-V3-ndk.so" \
  "$BUILD_DIR/android.hardware.security.rkp-V3-ndk.so" "$BUILD_DIR/vendor.qti.hardware.soter-V1-ndk.so" \
  "$BUILD_DIR/vtee_initrd.cpio"
