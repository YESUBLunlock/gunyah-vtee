#!/system/bin/sh
MODDIR="${0%/*}"
STATE_DIR="/data/adb/gunyah_vtee"
BOOTLOG="$STATE_DIR/boot.log"
TS_DIR="/data/adb/tricky_store"
CID=10
PORT=5000

mkdir -p "$STATE_DIR"
chmod 0700 "$STATE_DIR"

log_msg() {
    printf '%s [gunyah_vtee] %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$*" >> "$BOOTLOG"
}

(
    exec </dev/null >>"$BOOTLOG" 2>&1
    chmod 0755 "$MODDIR/bin/vtee_client" "$MODDIR/bin/vtee_provision" 2>/dev/null || true

    # Wait briefly for /dev/gunyah and /dev/vhost-vsock
    _i=0
    while [ "$_i" -lt 30 ]; do
        [ -e /dev/gunyah ] && [ -e /dev/vhost-vsock ] && break
        sleep 0.5
        _i=$((_i + 1))
    done

    if ! "$MODDIR/bin/vtee_client" ping "$CID" "$PORT" >/dev/null 2>&1; then
        ulimit -l unlimited 2>/dev/null || true
        rm -f "$STATE_DIR/vm.log"
        /apex/com.android.virt/bin/crosvm --log-level warn run \
            --hypervisor gunyah \
            --protected-vm-without-firmware \
            --disable-sandbox \
            --mem 128 \
            --cpus 1 \
            --vsock "cid=$CID,device=/dev/vhost-vsock" \
            --serial type=stdout,hardware=serial,earlycon=true,stdin=false \
            --serial type=stdout,hardware=virtio-console,console=true,stdin=false \
            -p 'console=hvc0 earlycon panic=-1' \
            -i "$MODDIR/bin/vtee_initrd.cpio" \
            /apex/com.android.virt/etc/fs/microdroid_kernel </dev/null >"$STATE_DIR/vm.log" 2>&1 &
        _cpid=$!
        echo "$_cpid" > "$STATE_DIR/vm.pid"
        log_msg "launched crosvm pid=$_cpid"
    else
        log_msg "vTEE VM already answering ping"
    fi

    _ready=0
    _j=0
    while [ "$_j" -lt 100 ]; do
        if "$MODDIR/bin/vtee_client" ping "$CID" "$PORT" >/dev/null 2>&1; then
            _ready=1
            break
        fi
        sleep 0.1
        _j=$((_j + 1))
    done

    if [ "$_ready" -ne 1 ]; then
        log_msg "ERROR: vTEE VM did not answer AF_VSOCK ping"
        exit 1
    fi

    _rel=$(getprop ro.build.version.release 2>/dev/null)
    _maj=${_rel%%.*}
    case "$_maj" in
        ''|*[!0-9]*) _osver=160000 ;;
        *) _osver=$((_maj * 10000)) ;;
    esac

    set -- --os-version "$_osver" --cid "$CID" --port "$PORT"
    [ -s "$TS_DIR/keybox.xml" ] && set -- "$@" --keybox "$TS_DIR/keybox.xml"
    if [ ! -f "$STATE_DIR/hide_strongbox" ] && [ ! -f "$STATE_DIR/sb_passthrough" ]; then
        if [ -s "$TS_DIR/strongbox_keybox.xml" ]; then
            set -- "$@" --strongbox-keybox "$TS_DIR/strongbox_keybox.xml"
        elif [ -s "$STATE_DIR/strongbox_keybox.xml" ]; then
            set -- "$@" --strongbox-keybox "$STATE_DIR/strongbox_keybox.xml"
        fi
    fi
    [ -s "$STATE_DIR/allowlist.txt" ] && set -- "$@" --allowlist "$STATE_DIR/allowlist.txt"
    [ -s "$TS_DIR/boot_key.bin" ] && set -- "$@" --boot-key "$TS_DIR/boot_key.bin"
    if [ -s "$TS_DIR/boot_hash.bin" ]; then
        set -- "$@" --boot-hash "$TS_DIR/boot_hash.bin"
    else
        _vb=$(getprop ro.boot.vbmeta.digest 2>/dev/null)
        [ -n "$_vb" ] && set -- "$@" --boot-hash-hex "$_vb"
    fi
    [ -s "$TS_DIR/security_patch.txt" ] && set -- "$@" --patch "$TS_DIR/security_patch.txt"
    [ -f "$STATE_DIR/strongbox_subca" ] && set -- "$@" --strongbox-subca
    [ -f "$STATE_DIR/rkp_passthrough" ] && set -- "$@" --rkp-passthrough
    [ -f "$STATE_DIR/hide_strongbox" ] && set -- "$@" --hide-strongbox
    if [ -f "$STATE_DIR/sb_passthrough" ] && [ ! -f "$STATE_DIR/hide_strongbox" ]; then
        set -- "$@" --sb-passthrough
    fi

    "$MODDIR/bin/vtee_provision" "$@"
    "$MODDIR/bin/vtee_client" ping "$CID" "$PORT"

    _NM_BIN="/data/adb/modules/meta-nomount/bin/arm64-v8a/nm"
    _SB_VINTF_PATH="/odm/etc/vintf/manifest/android.hardware.security.keymint3-service.strongbox.nxp.xml"
    if [ -f "$STATE_DIR/hide_strongbox" ]; then
        [ -x "$_NM_BIN" ] && "$_NM_BIN" rule del "$_SB_VINTF_PATH" 2>/dev/null || true
        if [ -x /data/adb/ksu/bin/ksu_susfs ]; then
            /data/adb/ksu/bin/ksu_susfs add_sus_path "$_SB_VINTF_PATH" 2>/dev/null || true
            /data/adb/ksu/bin/ksu_susfs add_sus_path_loop "$_SB_VINTF_PATH" 2>/dev/null && \
                log_msg "applied ksu_susfs add_sus_path(_loop) for StrongBox VINTF manifest" || \
                log_msg "WARN: ksu_susfs add_sus_path_loop failed for StrongBox VINTF manifest"
        fi
    fi

    if [ "${VTEE_NO_HAL_RESTART:-0}" != "1" ]; then
        _bc=0
        _w=0
        while [ "$_w" -lt 90 ]; do
            if [ "$(getprop sys.boot_completed 2>/dev/null)" = "1" ]; then
                _bc=1
                break
            fi
            sleep 1
            _w=$((_w + 1))
        done

        if [ "$_bc" -eq 1 ] && [ -r /vendor/lib64/libvtee_hal_shim.so ] && \
           "$MODDIR/bin/vtee_client" ping "$CID" "$PORT" >/dev/null 2>&1; then
            _restarted_km=0
            for _svc in vendor.keymint-qti vendor.keymint-strongbox; do
                if [ "$_svc" = "vendor.keymint-qti" ]; then
                    _bin="android.hardware.security.keymint-service-qti"
                else
                    _bin="android.hardware.security.keymint-service.strongbox-nxp"
                fi
                _p=$(pidof "$_bin" 2>/dev/null || true)
                if [ -z "$_p" ] || ! grep -q 'libvtee_hal_shim.so' "/proc/$_p/maps" 2>/dev/null; then
                    log_msg "fallback HAL handoff: restarting $_svc (pid=${_p:-none})"
                    stop "$_svc" 2>/dev/null || true
                    start "$_svc" 2>/dev/null || true
                    _restarted_km=1
                fi
            done
            if [ "$_restarted_km" -eq 1 ]; then
                log_msg "fallback HAL handoff: restarting keystore2 because KeyMint HAL was restarted"
                sleep 1
                stop keystore2 2>/dev/null || true
                start keystore2 2>/dev/null || true
                sleep 1
            else
                log_msg "KeyMint HALs already shimmed pre-zygote; keeping keystore2 intact"
            fi

            _sp=$(pidof vendor.qti.hardware.soter-service 2>/dev/null || true)
            if [ -n "$_sp" ] && ! grep -q 'libvtee_hal_shim.so' "/proc/$_sp/maps" 2>/dev/null; then
                log_msg "fallback handoff: restarting unshimmed vendor.soter (pid=$_sp)"
                stop vendor.soter 2>/dev/null || true
                start vendor.soter 2>/dev/null || true
                sleep 0.5
            fi

            for _bin in android.hardware.security.keymint-service-qti android.hardware.security.keymint-service.strongbox-nxp vendor.qti.hardware.soter-service; do
                _p=$(pidof "$_bin" 2>/dev/null || true)
                _c=0
                [ -n "$_p" ] && _c=$(grep -c 'libvtee_hal_shim.so' "/proc/$_p/maps" 2>/dev/null || true)
                log_msg "boot-state $_bin pid=${_p:-none} shim_maps=${_c:-0}"
            done
            log_msg "boot-state keystore2=$(pidof keystore2 2>/dev/null || echo none)"
        else
            log_msg "skip HAL restart: boot_completed=$_bc shim_readable=$([ -r /vendor/lib64/libvtee_hal_shim.so ] && echo 1 || echo 0)"
        fi
    fi
) &

exit 0
