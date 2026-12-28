#!/data/adb/ksu/bin/busybox sh
export PATH="/system/bin:/vendor/bin:/data/adb/ksu/bin:$PATH"

MOD="/data/adb/modules/gunyah_vtee"
STATE="/data/adb/gunyah_vtee"
TS="/data/adb/tricky_store"
CONF="$STATE/auto_renew.conf"
AR_STATE="$STATE/auto_renew.state"
NEXTFILE="$STATE/auto_renew.next"
PIDFILE="$STATE/auto_renew.pid"
CTL="$MOD/bin/vtee_ctl.sh"
KBINFO="$MOD/bin/vtee_kbinfo"
REGULAR_INTERVAL=3600
SB_LEAD_SEC=7200
COOLDOWN_SEC=43200
OFFLINE_RETRY_SEC=300
SLEEP_STEP_MAX=60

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

_WAKE=0
_SPID=""
trap 'rm -f "$PIDFILE" "$NEXTFILE"; [ -n "$_SPID" ] && kill "$_SPID" 2>/dev/null || true; exit 0' INT TERM
trap '_WAKE=1; [ -n "$_SPID" ] && kill "$_SPID" 2>/dev/null || true' USR1

asn_to_epoch() {
  awk -v s="$1" 'BEGIN {
    if (length(s) >= 14 && substr(s,1,2) == "20") {
      y = substr(s,1,4)+0; mo = substr(s,5,2)+0; d = substr(s,7,2)+0;
      h = substr(s,9,2)+0; mi = substr(s,11,2)+0; sc = substr(s,13,2)+0;
    } else if (length(s) >= 12) {
      y = 2000 + substr(s,1,2)+0; mo = substr(s,3,2)+0; d = substr(s,5,2)+0;
      h = substr(s,7,2)+0; mi = substr(s,9,2)+0; sc = substr(s,11,2)+0;
    } else {
      print 0; exit;
    }
    if (mo <= 2) { y -= 1; mo += 12; }
    era = int(y / 400);
    yoe = y - era * 400;
    doy = int((153 * (mo - 3) + 2) / 5) + d - 1;
    doe = yoe * 365 + int(yoe / 4) - int(yoe / 100) + doy;
    days = era * 146097 + doe - 719468;
    printf "%.0f\n", days * 86400 + h * 3600 + mi * 60 + sc;
  }'
}

calc_next_due() {
  _c_en="$1"
  _c_days="$2"
  _c_sb="$3"
  _now=$(date +%s)
  _due=$((_now + REGULAR_INTERVAL))

  # Read last renewal state to avoid tight loops on cooldown / offline
  _last_res=""
  _last_att=0
  if [ -r "$AR_STATE" ]; then
    while IFS='=' read -r _sk _sv; do
      case "$_sk" in
        last_result) _last_res="$_sv" ;;
        last_attempt) _last_att="${_sv:-0}" ;;
      esac
    done < "$AR_STATE"
  fi
  case "$_last_att" in ''|*[!0-9]*) _last_att=0 ;; esac

  # 1. Align to StrongBox guard deadline (not_after - 2h)
  if [ "$_c_sb" = "1" ] && [ ! -f "$STATE/sb_passthrough" ]; then
    _sbf=""
    if [ -s "$TS/strongbox_keybox.xml" ]; then
      _sbf="$TS/strongbox_keybox.xml"
    elif [ -s "$STATE/strongbox_keybox.xml" ]; then
      _sbf="$STATE/strongbox_keybox.xml"
    fi
    if [ -n "$_sbf" ]; then
      _sbj=$("$KBINFO" "$_sbf" 2>/dev/null || true)
      _sbna=$(printf '%s' "$_sbj" | sed -n 's/.*"not_after":"\([^"]*\)".*/\1/p')
      _sbexp=$(asn_to_epoch "$_sbna")
      if [ "${_sbexp:-0}" -gt 0 ]; then
        _sbdue=$((_sbexp - SB_LEAD_SEC))
        [ "$_sbdue" -le "$_now" ] && _sbdue=$((_now + 30))
        [ "$_sbdue" -lt "$_due" ] && _due="$_sbdue"
      fi
    fi
  fi

  # 2. Align to TEE RKP auto-renew threshold (not_after - days*86400)
  if [ "$_c_en" = "1" ] && [ -s "$TS/keybox.xml" ]; then
    _tj=$("$KBINFO" "$TS/keybox.xml" 2>/dev/null || true)
    case "$_tj" in
      *'"ok":true'*'"rkp":true'*|*'"rkp":true'*'"ok":true'*)
        _tna=$(printf '%s' "$_tj" | sed -n 's/.*"not_after":"\([^"]*\)".*/\1/p')
        _texp=$(asn_to_epoch "$_tna")
        if [ "${_texp:-0}" -gt 0 ]; then
          _tdue=$((_texp - _c_days * 86400))
          if [ "$_tdue" -le "$_now" ]; then
            if [ "$_last_res" = "offline" ]; then
              _tdue=$((_now + OFFLINE_RETRY_SEC))
            elif [ "$_last_att" -gt 0 ] && [ $((_now - _last_att)) -lt "$COOLDOWN_SEC" ]; then
              _tdue=$((_last_att + COOLDOWN_SEC))
            else
              _tdue=$((_now + 30))
            fi
          fi
          [ "$_tdue" -lt "$_due" ] && _due="$_tdue"
        fi
        ;;
    esac
  fi

  [ "$_due" -lt $((_now + 30)) ] && _due=$((_now + 30))
  printf '%s\n' "$_due"
}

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
  _WAKE=0
  _en=0
  _days=2
  _sb=1
  if [ -r "$CONF" ]; then
    while IFS='=' read -r _k _v; do
      case "$_k" in
        enabled) [ "$_v" = "1" ] && _en=1 ;;
        days) case "$_v" in ''|*[!0-9]*) ;; *) _days="$_v" ;; esac ;;
        sb_guard) [ "$_v" = "0" ] && _sb=0 ;;
      esac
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

  _due=$(calc_next_due "$_en" "$_days" "$_sb")
  printf '%s\n' "$_due" > "$NEXTFILE"
  chmod 0600 "$NEXTFILE"

  # Wall-clock stepped sleep: immune to Android suspend CLOCK_MONOTONIC freeze and supports USR1 immediate wakeup
  while [ "$_WAKE" = "0" ]; do
    _now=$(date +%s)
    _rem=$((_due - _now))
    [ "$_rem" -le 0 ] && break
    _step="$_rem"
    [ "$_step" -gt "$SLEEP_STEP_MAX" ] && _step="$SLEEP_STEP_MAX"
    sleep "$_step" &
    _SPID=$!
    wait "$_SPID" 2>/dev/null || true
    _SPID=""
  done
done

rm -f "$PIDFILE" "$NEXTFILE"
exit 0
