#!/system/bin/sh
export PATH="/data/adb/ksu/bin:/data/adb/magisk:/data/adb/ap/bin:/system/bin:/vendor/bin:$PATH"

RDIR=$(cd "$(dirname "$0")" && pwd)
MOD=$(dirname "$RDIR")
MOD_NAME=$(basename "$MOD")
STATE="/data/adb/$MOD_NAME"
LOG="$STATE/rkpvb2_boot.log"
RES="$STATE/rkpvb2_last_result"
APPS_FILE="$STATE/rkpvb2_apps"
PROV="$MOD/bin/vtee_provision"
PROV_SOCK=""
[ "$MOD_NAME" = "vtee_host" ] && PROV_SOCK="--sock km_ipc_svc"

mkdir -p "$STATE"
MODE="${1:-manual}"
log() { printf "[%s] %s\n" "$(date +%H:%M:%S)" "$*" >> "$LOG"; }

if ! grep -q "^rkpvb2 " /proc/modules 2>/dev/null && [ ! -d /sys/module/rkpvb2 ]; then
  [ -x "$PROV" ] && "$PROV" $PROV_SOCK --only-clear-patchlist >>"$LOG" 2>&1 || true
  echo "unloaded" > "$RES"
  log "unload($MODE): already unloaded"
  echo "ALREADY_UNLOADED"
  exit 0
fi

SEC=$(awk '/^Seccomp:/{print $2}' /proc/self/status 2>/dev/null)
log "unload mode=$MODE uid=$(id -u) seccomp=${SEC:-?}"
if [ "$SEC" != "0" ] && [ -n "$SEC" ]; then
  log "ERR: seccomp=$SEC blocks delete_module; use boot helper or adb"
  echo "需要重启一次以启用后台加载助手，或用 adb root 执行"
  exit 2
fi

if [ -x "$PROV" ]; then
  "$PROV" $PROV_SOCK --only-clear-patchlist >>"$LOG" 2>&1 || log "WARN: clear-patchlist failed before rmmod"
fi

rmmod rkpvb2 >>"$LOG" 2>&1
RC=$?

if ! grep -q "^rkpvb2 " /proc/modules 2>/dev/null && [ ! -d /sys/module/rkpvb2 ]; then
  echo "unloaded" > "$RES"
  log "UNLOADED_OK"
  echo "UNLOADED_OK"
  exit 0
fi

if [ -x "$PROV" ] && [ -s "$APPS_FILE" ]; then
  "$PROV" $PROV_SOCK --only-patchlist "$APPS_FILE" >>"$LOG" 2>&1 || true
fi
echo "unload-failed" > "$RES"
log "ERR: rmmod rkpvb2 failed rc=$RC"
echo "ERROR: rmmod rkpvb2 failed (rc=$RC)"
exit 1
