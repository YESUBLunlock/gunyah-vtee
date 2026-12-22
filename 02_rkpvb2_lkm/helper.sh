#!/system/bin/sh
export PATH="/data/adb/ksu/bin:/data/adb/magisk:/data/adb/ap/bin:/system/bin:/vendor/bin:$PATH"

RDIR=$(cd "$(dirname "$0")" && pwd)
MOD=$(dirname "$RDIR")
MOD_NAME=$(basename "$MOD")
STATE="/data/adb/$MOD_NAME"
IPC="$STATE/lkm_ipc"
REQ="$IPC/req.fifo"
PIDFILE="$STATE/rkpvb2_helper.pid"

SEC=$(awk '/^Seccomp:/{print $2}' /proc/self/status 2>/dev/null)
if [ "$SEC" != "0" ] && [ -n "$SEC" ]; then
  exit 2
fi

mkdir -p "$STATE" "$IPC"
chmod 0700 "$STATE" "$IPC"

if [ -r "$PIDFILE" ]; then
  read -r _old < "$PIDFILE" 2>/dev/null || _old=""
  if [ -n "$_old" ] && [ "$_old" != "$$" ] && [ -r "/proc/$_old/cmdline" ] && \
     tr '\0' ' ' < "/proc/$_old/cmdline" 2>/dev/null | grep -q "rkpvb2/helper.sh"; then
    exit 0
  fi
fi

rm -f "$IPC"/out.* "$IPC"/rc.* "$REQ"
mkfifo "$REQ" || exit 1
chmod 0600 "$REQ"
printf '%s\n' "$$" > "$PIDFILE"
chmod 0600 "$PIDFILE"

trap 'rm -f "$PIDFILE" "$REQ"; exit 0' INT TERM

exec 3<>"$REQ"
while IFS='|' read -r _id _cmd <&3; do
  case "$_id" in ""|*[!A-Za-z0-9_.-]*) continue ;; esac
  _out="$IPC/out.$_id"
  _rcf="$IPC/rc.$_id"
  case "$_cmd" in
    load)
      if [ -x "$RDIR/load.sh" ]; then
        "$RDIR/load.sh" manual >"$_out.tmp" 2>&1
        _rc=$?
      else
        echo "ERROR: $RDIR/load.sh missing" >"$_out.tmp"
        _rc=1
      fi
      ;;
    unload)
      if [ -x "$RDIR/unload.sh" ]; then
        "$RDIR/unload.sh" manual >"$_out.tmp" 2>&1
        _rc=$?
      else
        echo "ERROR: $RDIR/unload.sh missing" >"$_out.tmp"
        _rc=1
      fi
      ;;
    *)
      echo "ERROR: unknown helper cmd: $_cmd" >"$_out.tmp"
      _rc=1
      ;;
  esac
  printf '%s\n' "$_rc" > "$_rcf.tmp"
  mv -f "$_out.tmp" "$_out"
  mv -f "$_rcf.tmp" "$_rcf"
done

rm -f "$PIDFILE" "$REQ"
exit 0
