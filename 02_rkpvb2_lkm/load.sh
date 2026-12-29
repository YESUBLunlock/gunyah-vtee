#!/data/adb/ksu/bin/busybox sh
export PATH="/system/bin:/vendor/bin:/data/adb/ksu/bin:$PATH"
MOD="/data/adb/modules/gunyah_vtee"
RDIR="$MOD/rkpvb2"
STATE="/data/adb/gunyah_vtee"
TS="/data/adb/tricky_store"
LOG="$STATE/rkpvb2_boot.log"
GUARD="$STATE/rkpvb2_guard"
RES="$STATE/rkpvb2_last_result"
AUTO="$STATE/rkpvb2_autoload"
APPS_FILE="$STATE/rkpvb2_apps"

MODE="${1:-manual}"
log() { printf "[%s] %s\n" "$(date +%H:%M:%S)" "$*" >> "$LOG"; }

if [ "$MODE" = "boot" ]; then
  [ -f "$AUTO" ] || exit 0
  if [ -f "$GUARD" ]; then
    rm -f "$AUTO" "$GUARD"
    echo "bootloop-guarded" > "$RES"
    log "GUARD TRIPPED: disabled rkpvb2_autoload to prevent bootloop"
    exit 1
  fi
fi

: > "$LOG"
SEC=$(awk '/^Seccomp:/{print $2}' /proc/self/status 2>/dev/null)
log "mode=$MODE uid=$(id -u) seccomp=${SEC:-?}"
if [ "$SEC" != "0" ] && [ -n "$SEC" ]; then
  echo "seccomp-blocked" > "$RES"
  log "ERR: seccomp=$SEC blocks init_module; use boot autoload or adb"
  exit 2
fi

ZPID=""
_i=0
while [ $_i -lt 30 ]; do
  ZPID=$(pidof zygote64 2>/dev/null | awk '{print $1}')
  [ -n "$ZPID" ] && break
  sleep 2
  _i=$((_i + 1))
done
[ -n "$ZPID" ] || { echo "no-zygote" > "$RES"; log "ERR: no zygote64"; exit 1; }

SYM_OUT=$("$RDIR/rkpvb_sym" "$ZPID" 2>>"$LOG")
if [ $? -ne 0 ] || [ -z "$SYM_OUT" ]; then
  echo "apex-resolve-failed" > "$RES"
  log "ERR: rkpvb_sym failed for zygote64=$ZPID"
  exit 1
fi

BP_D2I=$(printf '%s\n' "$SYM_OUT" | awk -F= '$1=="BP_D2I"{print $2}')
OFF_D2I=$(printf '%s\n' "$SYM_OUT" | awk -F= '$1=="OFF_D2I"{print $2}')
BP_ECDSA=$(printf '%s\n' "$SYM_OUT" | awk -F= '$1=="BP_ECDSA"{print $2}')
OFF_ECDSA=$(printf '%s\n' "$SYM_OUT" | awk -F= '$1=="OFF_ECDSA"{print $2}')
if [ -z "$BP_ECDSA" ]; then
  echo "apex-resolve-failed" > "$RES"
  log "ERR: empty BP_ECDSA"
  exit 1
fi

SB_HW_MODE=0
USE_BP_D2I=0
SB_ROT_HEX=""
SB_BOOT_PL=0
if [ -f "$STATE/sb_passthrough" ] && [ ! -f "$STATE/hide_strongbox" ] && [ -n "$BP_D2I" ]; then
  SB_HW_MODE=1
  USE_BP_D2I="$BP_D2I"
  _vbk=""
  _vbh=""
  [ -s "$TS/boot_key.bin" ] && _vbk=$(od -An -tx1 -v "$TS/boot_key.bin" 2>/dev/null | tr -dc '0-9a-fA-F')
  if [ -s "$TS/boot_hash.bin" ]; then
    _vbh=$(od -An -tx1 -v "$TS/boot_hash.bin" 2>/dev/null | tr -dc '0-9a-fA-F')
  else
    _vbh=$(getprop ro.boot.vbmeta.digest 2>/dev/null | tr -dc '0-9a-fA-F')
  fi
  if [ "${#_vbk}" -eq 64 ] && [ "${#_vbh}" -eq 64 ]; then
    SB_ROT_HEX="${_vbk}${_vbh}"
  fi
  if [ -r "$TS/security_patch.txt" ]; then
    _sp=$(awk -F= '/^(all|boot)=/{gsub(/[^0-9]/,"",$2); if(length($2)==8){print $2; exit}}' "$TS/security_patch.txt" 2>/dev/null)
    [ -n "$_sp" ] && SB_BOOT_PL="$_sp"
  fi
fi

SIG_HEX=""
SB_SIG_HEX=""
if [ -x "$MOD/bin/vtee_provision" ]; then
  if [ -s "$TS/keybox.xml" ]; then
    SIG_HEX=$("$MOD/bin/vtee_provision" --print-rkp-sig "$TS/keybox.xml" 2>>"$LOG" | tr -dc '0-9a-fA-F,')
  fi
  if [ ! -f "$STATE/hide_strongbox" ]; then
    _sb_src=""
    if [ "$SB_HW_MODE" -eq 1 ]; then
      [ -s "$STATE/sb_hw_chain.pem" ] && _sb_src="$STATE/sb_hw_chain.pem"
    elif [ -s "$TS/strongbox_keybox.xml" ]; then
      _sb_src="$TS/strongbox_keybox.xml"
    elif [ -s "$STATE/strongbox_keybox.xml" ]; then
      _sb_src="$STATE/strongbox_keybox.xml"
    fi
    if [ -n "$_sb_src" ]; then
      SB_SIG_HEX=$("$MOD/bin/vtee_provision" --print-rkp-sig "$_sb_src" 2>>"$LOG" | tr -dc '0-9a-fA-F,')
    fi
  fi
fi

UIDS=""
if [ -r "$APPS_FILE" ] && [ -r /data/system/packages.list ]; then
  while read -r pkg _; do
    case "$pkg" in ""|\#*) continue ;; esac
    u=$(awk -v p="$pkg" '$1==p {print $2; exit}' /data/system/packages.list)
    [ -n "$u" ] && UIDS="${UIDS:+$UIDS,}$u"
  done < "$APPS_FILE"
fi

WIN_MS=2000
if [ -r "$STATE/rkpvb2_window_ms" ]; then
  _w=$(tr -dc '0-9' < "$STATE/rkpvb2_window_ms")
  [ -n "$_w" ] && WIN_MS="$_w"
fi
log "zygote64=$ZPID mode=$([ "$SB_HW_MODE" -eq 1 ] && echo 2slot-sbhw || echo 1slot-el2) bp_d2i=$USE_BP_D2I bp_ecdsa=$BP_ECDSA sig_hex_len=${#SIG_HEX} sb_sig_hex_len=${#SB_SIG_HEX} sb_rot_len=${#SB_ROT_HEX} sb_pl=$SB_BOOT_PL window_ms=$WIN_MS uids=$UIDS"

if [ "$MODE" = "boot" ]; then
  touch "$GUARD"
  sync
fi

if grep -q "^rkpvb2 " /proc/modules 2>/dev/null; then
  rmmod rkpvb2 2>>"$LOG" || true
fi

"$RDIR/lkmloader" "$RDIR/rkpvb2.ko" bp_d2i="$USE_BP_D2I" bp_ecdsa="$BP_ECDSA" sig_hex="$SIG_HEX" sb_sig_hex="$SB_SIG_HEX" sb_rot_hex="$SB_ROT_HEX" sb_boot_pl="$SB_BOOT_PL" uids="$UIDS" window_ms="$WIN_MS" grace_ms=0 debug=0 >>"$LOG" 2>&1
RC=$?
log "lkmloader_rc=$RC"

if grep -q "^rkpvb2 " /proc/modules 2>/dev/null; then
  # Sync EL2 gunyah_vtee RKP patchlist only AFTER rkpvb2 v3 is loaded
  _v=0
  while [ $_v -lt 40 ]; do
    if "$MOD/bin/vtee_client" ping 10 5000 2>/dev/null | grep -q "config_ready=1"; then
      break
    fi
    sleep 0.25
    _v=$((_v + 1))
  done
  if [ "$SB_HW_MODE" -eq 0 ] && [ -s "$APPS_FILE" ]; then
    "$MOD/bin/vtee_provision" --only-patchlist "$APPS_FILE" >>"$LOG" 2>&1 || log "WARN: failed to set EL2 patchlist"
  else
    "$MOD/bin/vtee_provision" --only-clear-patchlist >>"$LOG" 2>&1 || true
  fi

  echo "loaded" > "$RES"
  log "LOADED_OK"
  if [ "$MODE" = "boot" ]; then
    sleep 15
    rm -f "$GUARD"
    sync
  fi
  exit 0
else
  "$MOD/bin/vtee_provision" --only-clear-patchlist >/dev/null 2>&1 || true
  echo "load-failed" > "$RES"
  rm -f "$GUARD"
  log "NOT_LOADED"
  exit 1
fi
