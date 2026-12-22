#!/system/bin/sh
MODDIR="${0%/*}"
STATE_DIR="/data/adb/gunyah_vtee"

if [ -r "$STATE_DIR/rkpvb2_helper.pid" ]; then
    _hpid=$(cat "$STATE_DIR/rkpvb2_helper.pid" 2>/dev/null)
    if [ -n "$_hpid" ] && [ -r "/proc/$_hpid/cmdline" ] && \
       tr '\0' ' ' < "/proc/$_hpid/cmdline" 2>/dev/null | grep -q "rkpvb2/helper.sh"; then
        kill "$_hpid" 2>/dev/null || true
    fi
fi

if grep -q "^rkpvb2 " /proc/modules 2>/dev/null; then
    rmmod rkpvb2 >/dev/null 2>&1 || true
fi

if [ -x "$MODDIR/bin/vtee_client" ]; then
    "$MODDIR/bin/vtee_client" shutdown 10 5000 >/dev/null 2>&1 || true
fi

if [ -f "$STATE_DIR/vm.pid" ]; then
    _pid=$(cat "$STATE_DIR/vm.pid" 2>/dev/null)
    if [ -n "$_pid" ] && kill -0 "$_pid" 2>/dev/null; then
        kill "$_pid" 2>/dev/null || true
        sleep 0.2
        kill -9 "$_pid" 2>/dev/null || true
    fi
fi

rm -rf "$STATE_DIR"
exit 0
