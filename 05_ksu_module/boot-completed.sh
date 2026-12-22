#!/system/bin/sh
MOD="${0%/*}"
STATE="/data/adb/gunyah_vtee"
TS="/data/adb/tricky_store"

if [ -x "$MOD/rkpvb2/helper.sh" ]; then
  "$MOD/rkpvb2/helper.sh" >/dev/null 2>&1 </dev/null &
fi

if [ -f "$STATE/rkpvb2_autoload" ] && [ -x "$MOD/rkpvb2/load.sh" ]; then
  (
    sleep 12
    "$MOD/rkpvb2/load.sh" boot
  ) >/dev/null 2>&1 </dev/null &
fi

_run_ar=0
if [ -r "$STATE/auto_renew.conf" ] && grep -q '^enabled=1$' "$STATE/auto_renew.conf" 2>/dev/null; then
  _run_ar=1
fi
if [ -s "$TS/strongbox_keybox.xml" ] || [ -s "$STATE/strongbox_keybox.xml" ]; then
  if ! grep -q '^sb_guard=0$' "$STATE/auto_renew.conf" 2>/dev/null; then
    _run_ar=1
  fi
fi
if [ "$_run_ar" = "1" ]; then
  "$MOD/bin/vtee_autorenew_daemon.sh" boot >/dev/null 2>&1 </dev/null &
fi

exit 0
