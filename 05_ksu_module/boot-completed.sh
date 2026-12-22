#!/system/bin/sh
MOD="${0%/*}"
STATE="/data/adb/gunyah_vtee"

if [ -x "$MOD/rkpvb2/helper.sh" ]; then
  "$MOD/rkpvb2/helper.sh" >/dev/null 2>&1 </dev/null &
fi

if [ -f "$STATE/rkpvb2_autoload" ] && [ -x "$MOD/rkpvb2/load.sh" ]; then
  (
    sleep 12
    "$MOD/rkpvb2/load.sh" boot
  ) >/dev/null 2>&1 </dev/null &
fi

if [ -r "$STATE/auto_renew.conf" ] && grep -q '^enabled=1$' "$STATE/auto_renew.conf" 2>/dev/null; then
  "$MOD/bin/vtee_autorenew_daemon.sh" boot >/dev/null 2>&1 </dev/null &
fi

exit 0
