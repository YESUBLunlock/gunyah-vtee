#!/system/bin/sh
MODDIR="${0%/*}"
STATE_DIR="/data/adb/gunyah_vtee"
BOOTLOG="$STATE_DIR/boot.log"

mkdir -p "$STATE_DIR"
chmod 0700 "$STATE_DIR"

log_msg() {
    printf '%s [gunyah_vtee:post-mount] %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$*" >> "$BOOTLOG"
}

[ -r /vendor/lib64/libvtee_hal_shim.so ] || exit 0

_need_km=0
for _bin in android.hardware.security.keymint-service-qti android.hardware.security.keymint-service.strongbox-nxp; do
    _p=$(pidof "$_bin" 2>/dev/null || true)
    if [ -z "$_p" ] || ! grep -q 'libvtee_hal_shim.so' "/proc/$_p/maps" 2>/dev/null; then
        _need_km=1
        break
    fi
done

if [ "$_need_km" -eq 1 ]; then
    log_msg "pre-zygote HAL handoff: restarting KeyMint HALs and keystore2"
    stop vendor.keymint-qti 2>/dev/null || true
    stop vendor.keymint-strongbox 2>/dev/null || true
    start vendor.keymint-qti 2>/dev/null || true
    start vendor.keymint-strongbox 2>/dev/null || true
    sleep 0.5
    stop keystore2 2>/dev/null || true
    start keystore2 2>/dev/null || true
    sleep 0.5
    for _bin in android.hardware.security.keymint-service-qti android.hardware.security.keymint-service.strongbox-nxp; do
        _p=$(pidof "$_bin" 2>/dev/null || true)
        _c=0
        [ -n "$_p" ] && _c=$(grep -c 'libvtee_hal_shim.so' "/proc/$_p/maps" 2>/dev/null || true)
        log_msg "pre-zygote $_bin pid=${_p:-none} shim_maps=${_c:-0}"
    done
    log_msg "pre-zygote keystore2=$(pidof keystore2 2>/dev/null || echo none)"
fi

_sp=$(pidof vendor.qti.hardware.soter-service 2>/dev/null || true)
if [ -n "$_sp" ] && ! grep -q 'libvtee_hal_shim.so' "/proc/$_sp/maps" 2>/dev/null; then
    log_msg "pre-zygote restarting unshimmed vendor.soter pid=$_sp"
    stop vendor.soter 2>/dev/null || true
    start vendor.soter 2>/dev/null || true
fi

exit 0
