#!/data/adb/ksu/bin/busybox sh
export PATH="/system/bin:/vendor/bin:/data/adb/ksu/bin:$PATH"

MOD="/data/adb/modules/gunyah_vtee"
STATE="/data/adb/gunyah_vtee"
TS="/data/adb/tricky_store"
CONF="$STATE/auto_renew.conf"
PIDFILE="$STATE/auto_renew.pid"
CTL="$MOD/bin/vtee_ctl.sh"

mkdir -p "$STATE"

# Single-instance guard (verify cmdline to prevent post-reboot PID reuse false positives)
if [ -r "$PIDFILE" ]; then
  read -r _old < "$PIDFILE" 2>/dev/null || _old=""
  if [ -n "$_old" ] && [ "$_old" != "$$" ] && [ -r "/proc/$_old/cmdline" ] && \
     tr '\0' ' ' < "/proc/$_old/cmdline" 2>/dev/null | grep -q "vtee_autorenew_daemon"; then
    exit 0
  fi
fi
printf '%s\n' "$$" > "$PIDFILE"
chmod 0600 "$PIDFILE"

trap 'rm -f "$PIDFILE"; exit 0' INT TERM

if [ "$1" = "boot" ]; then
  _w=0
  while [ "$_w" -lt 90 ]; do
    [ "$(getprop sys.boot_completed 2>/dev/null)" = "1" ] && break
    sleep 2
    _w=$((_w + 1))
  done
  sleep 45
fi

while true; do
  _en=0
  _sb=1
  if [ -r "$CONF" ]; then
    while IFS='=' read -r _k _v; do
      [ "$_k" = "enabled" ] && [ "$_v" = "1" ] && _en=1
      [ "$_k" = "sb_guard" ] && [ "$_v" = "0" ] && _sb=0
    done < "$CONF"
  fi
  _has_sb=0
  if [ -s "$TS/strongbox_keybox.xml" ] || [ -s "$STATE/strongbox_keybox.xml" ]; then
    _has_sb=1
  fi
  if [ "$_en" != "1" ] && { [ "$_sb" != "1" ] || [ "$_has_sb" != "1" ]; }; then
    break
  fi

  "$CTL" auto-renew-check auto >/dev/null 2>&1 || true
  sleep 21600
done

rm -f "$PIDFILE"
exit 0
