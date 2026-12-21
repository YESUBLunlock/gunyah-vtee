#!/data/adb/ksu/bin/busybox sh
export PATH="/system/bin:/vendor/bin:/data/adb/ksu/bin:$PATH"

MOD="/data/adb/modules/gunyah_vtee"
STATE="/data/adb/gunyah_vtee"
CONF="$STATE/auto_renew.conf"
PIDFILE="$STATE/auto_renew.pid"
CTL="$MOD/bin/vtee_ctl.sh"

mkdir -p "$STATE"

# Single-instance guard
if [ -r "$PIDFILE" ]; then
  read -r _old < "$PIDFILE" 2>/dev/null || _old=""
  if [ -n "$_old" ] && [ "$_old" != "$$" ] && kill -0 "$_old" 2>/dev/null; then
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
  if [ -r "$CONF" ]; then
    while IFS='=' read -r _k _v; do
      [ "$_k" = "enabled" ] && [ "$_v" = "1" ] && _en=1
    done < "$CONF"
  fi
  [ "$_en" = "1" ] || break

  "$CTL" auto-renew-check auto >/dev/null 2>&1 || true
  sleep 21600
done

rm -f "$PIDFILE"
exit 0
