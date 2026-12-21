#!/system/bin/sh
MODDIR="${0%/*}"

chmod 0755 "$MODDIR/bin" "$MODDIR/lib64" "$MODDIR/vendor" "$MODDIR/vendor/lib64" 2>/dev/null || true
chmod 0755 "$MODDIR/bin/vtee_client" "$MODDIR/bin/vtee_provision" 2>/dev/null || true
chmod 0644 "$MODDIR/bin/vtee_initrd.cpio" "$MODDIR/lib64/"*.so* 2>/dev/null || true
chmod 0644 "$MODDIR/vendor/lib64/android.hardware.security.keymint-V3-ndk.so" \
           "$MODDIR/vendor/lib64/android.hardware.security.rkp-V3-ndk.so" \
           "$MODDIR/vendor/lib64/vendor.qti.hardware.soter-V1-ndk.so" \
           "$MODDIR/vendor/lib64/libvtee_hal_shim.so" 2>/dev/null || true

if command -v chcon >/dev/null 2>&1; then
    chcon u:object_r:vendor_file:s0 \
        "$MODDIR/vendor/lib64/android.hardware.security.keymint-V3-ndk.so" \
        "$MODDIR/vendor/lib64/android.hardware.security.rkp-V3-ndk.so" \
        "$MODDIR/vendor/lib64/vendor.qti.hardware.soter-V1-ndk.so" \
        "$MODDIR/vendor/lib64/libvtee_hal_shim.so" 2>/dev/null || true
fi

SB_XML="$MODDIR/odm/etc/permissions/android.hardware.hardware_keystore.jc-strongbox-keymint3.nxp.xml"
if [ -f "$SB_XML" ]; then
    chmod 0644 "$SB_XML" 2>/dev/null || true
    if command -v chcon >/dev/null 2>&1; then
        chcon u:object_r:vendor_configs_file:s0 "$SB_XML" 2>/dev/null || true
    fi
fi

SB_VINTF="$MODDIR/odm/etc/vintf/manifest/android.hardware.security.keymint3-service.strongbox.nxp.xml"
if [ -f "$SB_VINTF" ]; then
    chmod 0644 "$SB_VINTF" 2>/dev/null || true
    if command -v chcon >/dev/null 2>&1; then
        chcon u:object_r:vendor_configs_file:s0 "$SB_VINTF" 2>/dev/null || true
    fi
fi

SB_BIN="$MODDIR/odm/bin/hw/android.hardware.security.keymint-service.strongbox-nxp"
if [ -f "$SB_BIN" ]; then
    chown 0:2000 "$SB_BIN" 2>/dev/null || true
    chmod 0755 "$SB_BIN" 2>/dev/null || true
    if command -v chcon >/dev/null 2>&1; then
        chcon u:object_r:vendor_hal_keymint_strongbox_exec:s0 "$SB_BIN" 2>/dev/null || true
    fi
fi
exit 0
