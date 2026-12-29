#!/data/adb/ksu/bin/busybox sh
export PATH="/system/bin:/vendor/bin:/data/adb/ksu/bin:$PATH"

MOD="/data/adb/modules/gunyah_vtee"
STATE="/data/adb/gunyah_vtee"
TS="/data/adb/tricky_store"
CLIENT="$MOD/bin/vtee_client"
PROV="$MOD/bin/vtee_provision"
KBINFO="$MOD/bin/vtee_kbinfo"
RKPSIGN="$MOD/bin/vtee_rkpsign"
AR_CONF="$STATE/auto_renew.conf"
AR_STATE="$STATE/auto_renew.state"
AR_LOG="$STATE/auto_renew.log"
AR_PID="$STATE/auto_renew.pid"
AR_DAEMON="$MOD/bin/vtee_autorenew_daemon.sh"
AR_COOLDOWN=43200
CID=10
PORT=5000

mkdir -p "$STATE"
chmod 0700 "$STATE"

jstr() {
  case "$1" in
    *[\"\\]*|*"$(printf '\n')"*|*"$(printf '\r')"*|*"$(printf '\t')"*)
      printf '%s' "$1" | awk 'BEGIN{ORS=""} { gsub(/\\/,"\\\\"); gsub(/"/,"\\\""); gsub(/\r/,""); gsub(/\t/,"\\t"); if(NR>1) printf "\\n"; printf "%s",$0 }' ;;
    *) printf '%s' "$1" ;;
  esac
}

ar_log() {
  printf '%s %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$*" >> "$AR_LOG"
  if [ -f "$AR_LOG" ]; then
    _lc=$(wc -l < "$AR_LOG" 2>/dev/null || echo 0)
    if [ "${_lc:-0}" -gt 80 ]; then
      tail -n 60 "$AR_LOG" > "$AR_LOG.tmp" && mv -f "$AR_LOG.tmp" "$AR_LOG"
    fi
  fi
  chmod 0600 "$AR_LOG" 2>/dev/null || true
}

ar_read_conf() {
  AR_ENABLED=0
  AR_DAYS=2
  AR_SB_GUARD=1
  if [ -r "$AR_CONF" ]; then
    while IFS='=' read -r _k _v; do
      case "$_k" in
        enabled) [ "$_v" = "1" ] && AR_ENABLED=1 || AR_ENABLED=0 ;;
        sb_guard) [ "$_v" = "0" ] && AR_SB_GUARD=0 || AR_SB_GUARD=1 ;;
        days)
          case "$_v" in
            ''|*[!0-9]*) ;;
            *) [ "$_v" -ge 1 ] && [ "$_v" -le 7 ] && AR_DAYS="$_v" ;;
          esac ;;
      esac
    done < "$AR_CONF"
  fi
}

ar_read_state() {
  AR_LAST_CHECK=0
  AR_LAST_ATTEMPT=0
  AR_LAST_OK=0
  AR_LAST_RES=""
  AR_LAST_MSG=""
  SB_LAST_CHECK=0
  SB_LAST_RES=""
  SB_LAST_MSG=""
  if [ -r "$AR_STATE" ]; then
    while IFS='=' read -r _k _v; do
      case "$_k" in
        last_check)     AR_LAST_CHECK="${_v:-0}" ;;
        last_attempt)   AR_LAST_ATTEMPT="${_v:-0}" ;;
        last_ok)        AR_LAST_OK="${_v:-0}" ;;
        last_result)    AR_LAST_RES="$_v" ;;
        last_msg)       AR_LAST_MSG="$_v" ;;
        sb_last_check)  SB_LAST_CHECK="${_v:-0}" ;;
        sb_last_result) SB_LAST_RES="$_v" ;;
        sb_last_msg)    SB_LAST_MSG="$_v" ;;
      esac
    done < "$AR_STATE"
  fi
}

ar_write_state() {
  printf 'last_check=%s\nlast_attempt=%s\nlast_ok=%s\nlast_result=%s\nlast_msg=%s\nsb_last_check=%s\nsb_last_result=%s\nsb_last_msg=%s\n' \
    "${AR_LAST_CHECK:-0}" "${AR_LAST_ATTEMPT:-0}" "${AR_LAST_OK:-0}" \
    "${AR_LAST_RES:-}" "${AR_LAST_MSG:-}" \
    "${SB_LAST_CHECK:-0}" "${SB_LAST_RES:-}" "${SB_LAST_MSG:-}" > "$AR_STATE.tmp"
  mv -f "$AR_STATE.tmp" "$AR_STATE"
  chmod 0600 "$AR_STATE" 2>/dev/null || true
}

ar_daemon_alive() {
  [ -r "$AR_PID" ] || return 1
  read -r _dp < "$AR_PID" 2>/dev/null || return 1
  [ -n "$_dp" ] && [ -r "/proc/$_dp/cmdline" ] || return 1
  tr '\0' ' ' < "/proc/$_dp/cmdline" 2>/dev/null | grep -q "vtee_autorenew_daemon"
}

asn_to_epoch() {
  # Convert ASN.1 UTCTime (YYMMDDHHMMSSZ) or GeneralizedTime (YYYYMMDDHHMMSSZ) to UTC epoch seconds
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

rkpvb2_is_1slot() {
  grep -q "^rkpvb2 " /proc/modules 2>/dev/null || return 1
  [ -e /sys/module/rkpvb2/parameters/sig_hex ] || return 1
  [ "$(cat /sys/module/rkpvb2/parameters/bp_d2i 2>/dev/null)" = "0" ]
}

sync_rkpvb2_sig() {
  _sh=""
  _sbsh=""
  _sbrot=""
  _sbpl=0
  if [ -s "$TS/keybox.xml" ]; then
    _sh=$("$PROV" --print-rkp-sig "$TS/keybox.xml" 2>/dev/null | tr -dc '0-9a-fA-F,' || true)
  fi
  if [ ! -f "$STATE/hide_strongbox" ]; then
    if [ -f "$STATE/sb_passthrough" ]; then
      [ -s "$STATE/sb_hw_chain.pem" ] && _sbsh=$("$PROV" --print-rkp-sig "$STATE/sb_hw_chain.pem" 2>/dev/null | tr -dc '0-9a-fA-F,' || true)
      _vbk=""
      _vbh=""
      [ -s "$TS/boot_key.bin" ] && _vbk=$(od -An -tx1 -v "$TS/boot_key.bin" 2>/dev/null | tr -dc '0-9a-fA-F')
      if [ -s "$TS/boot_hash.bin" ]; then
        _vbh=$(od -An -tx1 -v "$TS/boot_hash.bin" 2>/dev/null | tr -dc '0-9a-fA-F')
      else
        _vbh=$(getprop ro.boot.vbmeta.digest 2>/dev/null | tr -dc '0-9a-fA-F')
      fi
      [ "${#_vbk}" -eq 64 ] && [ "${#_vbh}" -eq 64 ] && _sbrot="${_vbk}${_vbh}"
      if [ -r "$TS/security_patch.txt" ]; then
        _sp=$(awk -F= '/^(all|boot)=/{gsub(/[^0-9]/,"",$2); if(length($2)==8){print $2; exit}}' "$TS/security_patch.txt" 2>/dev/null)
        [ -n "$_sp" ] && _sbpl="$_sp"
      fi
    else
      _sb_src=""
      if [ -s "$TS/strongbox_keybox.xml" ]; then
        _sb_src="$TS/strongbox_keybox.xml"
      elif [ -s "$STATE/strongbox_keybox.xml" ]; then
        _sb_src="$STATE/strongbox_keybox.xml"
      fi
      if [ -n "$_sb_src" ]; then
        _sbsh=$("$PROV" --print-rkp-sig "$_sb_src" 2>/dev/null | tr -dc '0-9a-fA-F,' || true)
      fi
    fi
  fi
  if [ -w /sys/module/rkpvb2/parameters/sb_rot_hex ]; then
    printf '%s\n' "$_sbrot" > /sys/module/rkpvb2/parameters/sb_rot_hex 2>/dev/null || true
  fi
  if [ -w /sys/module/rkpvb2/parameters/sb_boot_pl ]; then
    printf '%s\n' "$_sbpl" > /sys/module/rkpvb2/parameters/sb_boot_pl 2>/dev/null || true
  fi
  if [ -w /sys/module/rkpvb2/parameters/sb_sig_hex ]; then
    [ -w /sys/module/rkpvb2/parameters/sig_hex ] && printf '%s\n' "$_sh" > /sys/module/rkpvb2/parameters/sig_hex 2>/dev/null || true
    printf '%s\n' "$_sbsh" > /sys/module/rkpvb2/parameters/sb_sig_hex 2>/dev/null || true
  elif [ -w /sys/module/rkpvb2/parameters/sig_hex ]; then
    _comb="$_sh"
    if [ -n "$_sbsh" ]; then
      _comb="${_comb:+$_comb,}$_sbsh"
    fi
    printf '%s\n' "$_comb" > /sys/module/rkpvb2/parameters/sig_hex 2>/dev/null || true
  fi
}

do_reprovision() {
  _rel=$(getprop ro.build.version.release 2>/dev/null)
  _maj=${_rel%%.*}
  case "$_maj" in ""|*[!0-9]*) _osver=160000 ;; *) _osver=$((_maj * 10000)) ;; esac

  set -- --os-version "$_osver" --cid "$CID" --port "$PORT"
  [ -s "$TS/keybox.xml" ] && set -- "$@" --keybox "$TS/keybox.xml"
  if [ ! -f "$STATE/hide_strongbox" ] && [ ! -f "$STATE/sb_passthrough" ]; then
    if [ -s "$TS/strongbox_keybox.xml" ]; then
      set -- "$@" --strongbox-keybox "$TS/strongbox_keybox.xml"
    elif [ -s "$STATE/strongbox_keybox.xml" ]; then
      set -- "$@" --strongbox-keybox "$STATE/strongbox_keybox.xml"
    fi
  fi
  [ -s "$STATE/allowlist.txt" ] && set -- "$@" --allowlist "$STATE/allowlist.txt"
  if rkpvb2_is_1slot && [ -s "$STATE/rkpvb2_apps" ]; then
    set -- "$@" --rkp-patchlist "$STATE/rkpvb2_apps"
  else
    set -- "$@" --clear-patchlist
  fi
  [ -s "$TS/boot_key.bin" ] && set -- "$@" --boot-key "$TS/boot_key.bin"
  if [ -s "$TS/boot_hash.bin" ]; then
    set -- "$@" --boot-hash "$TS/boot_hash.bin"
  else
    _vb=$(getprop ro.boot.vbmeta.digest 2>/dev/null)
    [ -n "$_vb" ] && set -- "$@" --boot-hash-hex "$_vb"
  fi
  [ -s "$TS/security_patch.txt" ] && set -- "$@" --patch "$TS/security_patch.txt"
  [ -f "$STATE/strongbox_subca" ] && set -- "$@" --strongbox-subca
  [ -f "$STATE/rkp_passthrough" ] && set -- "$@" --rkp-passthrough
  [ -f "$STATE/hide_strongbox" ] && set -- "$@" --hide-strongbox
  if [ -f "$STATE/sb_passthrough" ] && [ ! -f "$STATE/hide_strongbox" ]; then
    set -- "$@" --sb-passthrough
  fi
  "$PROV" "$@"
  sync_rkpvb2_sig
}

kv_from() {
  case " $1 " in
    *" $2="*) _kv="${1#*"$2="}"; printf '%s' "${_kv%% *}" ;;
  esac
}

cmd_status() {
  _ping=$("$CLIENT" ping "$CID" "$PORT" 2>&1 || true)
  _vm_ok="false"
  case "$_ping" in "PING OK:"*) _vm_ok="true" ;; esac
  _rtt=$(kv_from "$_ping" rtt)
  _ecca=$(kv_from "$_ping" ec_ca)
  _eccerts=$(kv_from "$_ping" ec_certs)
  _sbecca=$(kv_from "$_ping" sb_ec_ca)
  _sbeccerts=$(kv_from "$_ping" sb_ec_certs)
  _al=$(kv_from "$_ping" allowlist)
  _pl=$(kv_from "$_ping" patchlist)
  _rkppatch=$(kv_from "$_ping" rkp_patch)
  _patch=$(kv_from "$_ping" patch)
  _rkpp=$(kv_from "$_ping" rkp_pass)
  _hidesb=$(kv_from "$_ping" hide_sb)
  _sc=$(kv_from "$_ping" sign_count)

  _vpid=""
  [ -r "$STATE/vm.pid" ] && read -r _vpid < "$STATE/vm.pid" 2>/dev/null || true
  _rss=0
  if [ -n "$_vpid" ] && [ -r "/proc/$_vpid/status" ]; then
    while read -r _k _v _; do
      if [ "$_k" = "VmRSS:" ]; then _rss="$_v"; break; fi
    done < "/proc/$_vpid/status"
  fi

  _kb='{"ok":false}'
  [ -s "$TS/keybox.xml" ] && _kb=$("$KBINFO" "$TS/keybox.xml" 2>/dev/null || echo '{"ok":false}')
  _sb_kb='{"ok":false}'
  if [ -s "$TS/strongbox_keybox.xml" ]; then
    _sb_kb=$("$KBINFO" "$TS/strongbox_keybox.xml" 2>/dev/null || echo '{"ok":false}')
  elif [ -s "$STATE/strongbox_keybox.xml" ]; then
    _sb_kb=$("$KBINFO" "$STATE/strongbox_keybox.xml" 2>/dev/null || echo '{"ok":false}')
  fi
  _sb_hw='{"ok":false}'
  [ -s "$STATE/sb_hw_chain.pem" ] && _sb_hw=$("$KBINFO" "$STATE/sb_hw_chain.pem" 2>/dev/null || echo '{"ok":false}')

  _r2_loaded="false"
  _r2_d2i=0; _r2_sbleaf=0; _r2_ecdsa=0; _r2_sbecdsa=0; _r2_dbg=0; _r2_uids=""
  _r2_win=2000; _r2_grace=0; _r2_armed=0; _r2_warms=0; _r2_wdis=0
  _r2_slots=0; _r2_sigbytes=0; _r2_sbsigbytes=0
  if [ -r "$STATE/rkpvb2_window_ms" ]; then
    read -r _wtmp < "$STATE/rkpvb2_window_ms" 2>/dev/null || true
    case "$_wtmp" in ''|*[!0-9]*) ;; *) _r2_win="$_wtmp" ;; esac
  fi
  if [ -d /sys/module/rkpvb2/parameters ]; then
    _r2_loaded="true"
    _p="/sys/module/rkpvb2/parameters"
    read -r _r2_d2i < "$_p/d2i_patched" 2>/dev/null || _r2_d2i=0
    read -r _r2_sbleaf < "$_p/sb_leaf_patched" 2>/dev/null || _r2_sbleaf=0
    read -r _r2_ecdsa < "$_p/ecdsa_ok" 2>/dev/null || _r2_ecdsa=0
    read -r _r2_sbecdsa < "$_p/sb_ecdsa_ok" 2>/dev/null || _r2_sbecdsa=0
    read -r _r2_dbg < "$_p/debug" 2>/dev/null || _r2_dbg=0
    read -r _r2_uids < "$_p/uids" 2>/dev/null || _r2_uids=""
    read -r _r2_win < "$_p/window_ms" 2>/dev/null || true
    read -r _r2_grace < "$_p/grace_ms" 2>/dev/null || _r2_grace=0
    read -r _r2_armed < "$_p/armed_now" 2>/dev/null || _r2_armed=0
    read -r _r2_warms < "$_p/win_arms" 2>/dev/null || _r2_warms=0
    read -r _r2_wdis < "$_p/win_disarms" 2>/dev/null || _r2_wdis=0
    read -r _r2_bpd2i < "$_p/bp_d2i" 2>/dev/null || _r2_bpd2i=0
    [ "$_r2_bpd2i" = "0" ] && _r2_slots=1 || _r2_slots=2
    if [ -r "$_p/sig_hex" ]; then
      read -r _r2_sh < "$_p/sig_hex" 2>/dev/null || _r2_sh=""
      _r2_sh_c=$(printf '%s' "$_r2_sh" | tr -dc '0-9a-fA-F')
      _r2_sigbytes=$((${#_r2_sh_c} / 2))
    fi
    if [ -r "$_p/sb_sig_hex" ]; then
      read -r _r2_sbsh < "$_p/sb_sig_hex" 2>/dev/null || _r2_sbsh=""
      _r2_sbsh_c=$(printf '%s' "$_r2_sbsh" | tr -dc '0-9a-fA-F')
      _r2_sbsigbytes=$((${#_r2_sbsh_c} / 2))
    fi
  fi
  _r2_auto="false"; [ -f "$STATE/rkpvb2_autoload" ] && _r2_auto="true"
  _r2_avail="false"; [ -f "$MOD/rkpvb2/rkpvb2.ko" ] && [ -x "$MOD/rkpvb2/load.sh" ] && _r2_avail="true"
  _r2_helper="false"; rkpvb2_helper_alive && _r2_helper="true"
  _r2_res=""; [ -r "$STATE/rkpvb2_last_result" ] && read -r _r2_res < "$STATE/rkpvb2_last_result" 2>/dev/null || true
  _tainted=0; [ -r /proc/sys/kernel/tainted ] && read -r _tainted < /proc/sys/kernel/tainted 2>/dev/null || true

  _sp_line=""
  if [ -r "$TS/security_patch.txt" ]; then
    while read -r _l; do
      case "$_l" in all=*) _sp_line="${_l#all=}"; break ;; esac
    done < "$TS/security_patch.txt"
  fi
  _rkpp_raw="${_rkpp:-0}"
  case "$_rkpp_raw" in ''|*[!0-9]*) _rkpp_raw=0 ;; esac
  _rkp_bit=$(( _rkpp_raw & 1 ))
  _sb_bit=$(( (_rkpp_raw >> 1) & 1 ))
  _f_rkpp="false"; [ -f "$STATE/rkp_passthrough" ] && _f_rkpp="true"
  _f_sbpass="false"; [ -f "$STATE/sb_passthrough" ] && _f_sbpass="true"
  _f_hsb="false"; [ -f "$STATE/hide_strongbox" ] && _f_hsb="true"
  _today=$(date +%Y-%m-%d)
  _fp=$(getprop ro.build.fingerprint 2>/dev/null)

  ar_read_conf
  ar_read_state
  _ar_en="false"; [ "$AR_ENABLED" = "1" ] && _ar_en="true"
  _sb_gd="true"; [ "$AR_SB_GUARD" = "0" ] && _sb_gd="false"
  _ar_alive="false"; ar_daemon_alive && _ar_alive="true"

  printf '{"today":"%s","fingerprint":"%s","vm":{"ok":%s,"rtt":"%s","ec_ca":%s,"ec_certs":%s,"sb_ec_ca":%s,"sb_ec_certs":%s,"allowlist":%s,"patchlist":%s,"rkp_patch":%s,"patch":"%s","rkp_pass":%s,"sb_pass":%s,"hide_sb":%s,"sign_count":%s,"rss_kb":%s},"keybox":%s,"sb_keybox":%s,"sb_hw_chain":%s,"rkpvb2":{"loaded":%s,"available":%s,"helper":%s,"slots":%s,"sig_bytes":%s,"sb_sig_bytes":%s,"d2i_patched":%s,"sb_leaf_patched":%s,"ecdsa_ok":%s,"sb_ecdsa_ok":%s,"debug":%s,"uids":"%s","window_ms":%s,"grace_ms":%s,"armed_now":%s,"win_arms":%s,"win_disarms":%s,"autoload":%s,"last_result":"%s","tainted":%s},"flags":{"rkp_passthrough":%s,"sb_passthrough":%s,"hide_strongbox":%s,"security_patch":"%s"},"auto_renew":{"enabled":%s,"days":%s,"daemon":%s,"last_check":%s,"last_ok":%s,"last_result":"%s","last_msg":"%s","sb_guard":%s,"sb_last_check":%s,"sb_last_result":"%s","sb_last_msg":"%s"}}\n' \
    "$_today" "$(jstr "$_fp")" \
    "$_vm_ok" "$_rtt" "${_ecca:-0}" "${_eccerts:-0}" "${_sbecca:-0}" "${_sbeccerts:-0}" "${_al:-0}" "${_pl:-0}" "${_rkppatch:-0}" "$_patch" "$_rkp_bit" "$_sb_bit" "${_hidesb:-0}" "${_sc:-0}" "${_rss:-0}" \
    "$_kb" "$_sb_kb" "$_sb_hw" \
    "$_r2_loaded" "$_r2_avail" "$_r2_helper" "${_r2_slots:-0}" "${_r2_sigbytes:-0}" "${_r2_sbsigbytes:-0}" "${_r2_d2i:-0}" "${_r2_sbleaf:-0}" "${_r2_ecdsa:-0}" "${_r2_sbecdsa:-0}" "${_r2_dbg:-0}" "$_r2_uids" "${_r2_win:-2000}" "${_r2_grace:-0}" "${_r2_armed:-0}" "${_r2_warms:-0}" "${_r2_wdis:-0}" "$_r2_auto" "$(jstr "$_r2_res")" "${_tainted:-0}" \
    "$_f_rkpp" "$_f_sbpass" "$_f_hsb" "$_sp_line" \
    "$_ar_en" "${AR_DAYS:-2}" "$_ar_alive" "${AR_LAST_CHECK:-0}" "${AR_LAST_OK:-0}" "$(jstr "$AR_LAST_RES")" "$(jstr "$AR_LAST_MSG")" \
    "$_sb_gd" "${SB_LAST_CHECK:-0}" "$(jstr "$SB_LAST_RES")" "$(jstr "$SB_LAST_MSG")"
}

cmd_set_rkp_pass() {
  if [ "$1" = "1" ]; then
    touch "$STATE/rkp_passthrough"
  else
    rm -f "$STATE/rkp_passthrough"
  fi
  do_reprovision
}

cmd_set_sb_pass() {
  if [ "$1" = "1" ]; then
    [ -f "$STATE/hide_strongbox" ] && sync_hide_sb_files 0
    touch "$STATE/sb_passthrough"
    ar_log "CONFIG sb_passthrough=1 (real StrongBox hardware passthrough)"
  else
    rm -f "$STATE/sb_passthrough"
    ar_log "CONFIG sb_passthrough=0 (restored vTEE StrongBox)"
  fi
  do_reprovision
  if grep -q "^rkpvb2 " /proc/modules 2>/dev/null; then
    _want_2slot=0
    [ -f "$STATE/sb_passthrough" ] && [ ! -f "$STATE/hide_strongbox" ] && _want_2slot=1
    _cur_d2i=$(cat /sys/module/rkpvb2/parameters/bp_d2i 2>/dev/null || echo 0)
    if { [ "$_want_2slot" -eq 1 ] && [ "$_cur_d2i" = "0" ]; } || { [ "$_want_2slot" -eq 0 ] && [ "$_cur_d2i" != "0" ]; }; then
      rkpvb2_dispatch load >/dev/null 2>&1 || true
    fi
  fi
}

sync_hide_sb_files() {
  _hide="$1"
  if [ "$_hide" = "1" ]; then
    touch "$STATE/hide_strongbox"
    # 1. PackageManager: strip strongbox_keystore feature from /odm or /vendor permissions XML
    for _pf in /odm/etc/permissions/*.xml /vendor/etc/permissions/*.xml; do
      [ -r "$_pf" ] || continue
      grep -q 'android.hardware.strongbox_keystore' "$_pf" 2>/dev/null || continue
      _bn="${_pf##*/}"
      case "$_pf" in
        /odm/*) _dst_dir="$MOD/odm/etc/permissions" ;;
        *)
          if [ -d "$MOD/vendor" ]; then _dst_dir="$MOD/vendor/etc/permissions"
          else _dst_dir="$MOD/system/vendor/etc/permissions"; fi ;;
      esac
      mkdir -p "$_dst_dir"
      grep -v 'android.hardware.strongbox_keystore' "$_pf" > "$_dst_dir/$_bn"
      chmod 0644 "$_dst_dir/$_bn" 2>/dev/null || true
      command -v chcon >/dev/null 2>&1 && chcon u:object_r:vendor_configs_file:s0 "$_dst_dir/$_bn" 2>/dev/null || true
    done
    # 2. VINTF: blank StrongBox-only KeyMint manifest (leave default & sharedsecret intact)
    for _vf in /odm/etc/vintf/manifest/*.xml /vendor/etc/vintf/manifest/*.xml; do
      [ -r "$_vf" ] || continue
      grep -q 'keymint' "$_vf" 2>/dev/null || continue
      grep -qi 'strongbox' "$_vf" 2>/dev/null || continue
      grep -qE 'IKeyMintDevice/default|<instance>default</instance>' "$_vf" 2>/dev/null && continue
      _bn="${_vf##*/}"
      case "$_vf" in
        /odm/*) _dst_dir="$MOD/odm/etc/vintf/manifest" ;;
        *)
          if [ -d "$MOD/vendor" ]; then _dst_dir="$MOD/vendor/etc/vintf/manifest"
          else _dst_dir="$MOD/system/vendor/etc/vintf/manifest"; fi ;;
      esac
      mkdir -p "$_dst_dir"
      printf '<?xml version="1.0" encoding="utf-8"?>\n<manifest version="1.0" type="device">\n</manifest>\n' > "$_dst_dir/$_bn"
      chmod 0644 "$_dst_dir/$_bn" 2>/dev/null || true
      command -v chcon >/dev/null 2>&1 && chcon u:object_r:vendor_configs_file:s0 "$_dst_dir/$_bn" 2>/dev/null || true
    done
    # 3. ServiceManager: stage addService-suppressing StrongBox HAL binary when available
    if [ -f "$MOD/bin/strongbox-nxp.patched" ] && [ -f /odm/bin/hw/android.hardware.security.keymint-service.strongbox-nxp ]; then
      mkdir -p "$MOD/odm/bin/hw"
      cp -f "$MOD/bin/strongbox-nxp.patched" "$MOD/odm/bin/hw/android.hardware.security.keymint-service.strongbox-nxp"
      chown 0:2000 "$MOD/odm/bin/hw/android.hardware.security.keymint-service.strongbox-nxp" 2>/dev/null || true
      chmod 0755 "$MOD/odm/bin/hw/android.hardware.security.keymint-service.strongbox-nxp" 2>/dev/null || true
      command -v chcon >/dev/null 2>&1 && chcon u:object_r:vendor_hal_keymint_strongbox_exec:s0 "$MOD/odm/bin/hw/android.hardware.security.keymint-service.strongbox-nxp" 2>/dev/null || true
    fi
  else
    rm -f "$STATE/hide_strongbox"
    rm -rf "$MOD/odm/etc/permissions" "$MOD/odm/etc/vintf" "$MOD/odm/bin" \
           "$MOD/vendor/etc/permissions" "$MOD/vendor/etc/vintf" \
           "$MOD/system/vendor/etc/permissions" "$MOD/system/vendor/etc/vintf" 2>/dev/null || true
    rmdir "$MOD/odm/etc" "$MOD/odm" "$MOD/vendor/etc" "$MOD/system/vendor/etc" 2>/dev/null || true
  fi
}

cmd_set_hide_sb() {
  if [ "$1" = "1" ]; then
    rm -f "$STATE/sb_passthrough"
    sync_hide_sb_files 1
  else
    sync_hide_sb_files 0
  fi
  do_reprovision
}

cmd_rkp_sign() {
  _use_google="${1:-0}"
  _ep="https://remoteprovisioning.grapheneos.org"
  [ "$_use_google" = "1" ] && _ep="https://remoteprovisioning.googleapis.com"
  [ -x "$RKPSIGN" ] || { echo "ERROR: vtee_rkpsign missing"; return 1; }

  _tmp="$STATE/.keybox.new.xml"
  rm -f "$_tmp"
  if ! "$RKPSIGN" --out "$_tmp" --endpoint "$_ep" 2>&1; then
    rm -f "$_tmp"
    ar_log "ERROR sign failed (endpoint=$_ep)"
    return 1
  fi

  _meta=$("$KBINFO" "$_tmp" 2>/dev/null || true)
  case "$_meta" in
    *'"ok":true'*) ;;
    *)
      echo "ERROR: generated keybox failed validation: $_meta"
      rm -f "$_tmp"
      ar_log "ERROR validation failed"
      return 1 ;;
  esac

  if [ -f "$TS/keybox.xml" ]; then
    _bak="$TS/keybox.xml.bak.$(date +%Y%m%d-%H%M%S)"
    cp -f "$TS/keybox.xml" "$_bak"
    chmod 0600 "$_bak"
    echo "Backup: $_bak"
  fi
  mv -f "$_tmp" "$TS/keybox.xml"
  chmod 0600 "$TS/keybox.xml"
  echo "Installed: $TS/keybox.xml"
  echo "Meta: $_meta"
  do_reprovision
  _ser=$(printf '%s' "$_meta" | sed -n 's/.*"serial":"\([^"]*\)".*/\1/p')
  _exp=$(printf '%s' "$_meta" | sed -n 's/.*"not_after":"\([^"]*\)".*/\1/p')
  ar_log "OK signed serial=${_ser:-?} exp=${_exp:-?}"
  return 0
}

cmd_sb_rkp_certify() {
  if [ -f "$STATE/hide_strongbox" ]; then
    echo "ERR: 当前已开启「隐藏 StrongBox」，请先关闭并重启后再试"
    return 1
  fi

  _rp_list=$(cmd remote_provisioning list </dev/null 2>&1 || true)
  if ! printf '%s\n' "$_rp_list" | grep -qi 'strongbox'; then
    echo "ERR: 系统未检测到 StrongBox RKP 服务 (${_rp_list:-empty})"
    return 1
  fi

  _had_rkpp=0
  [ -f "$STATE/rkp_passthrough" ] && _had_rkpp=1
  _sb_cert_restore() {
    if [ "$_had_rkpp" -eq 0 ] && [ -f "$STATE/rkp_passthrough" ]; then
      rm -f "$STATE/rkp_passthrough"
      do_reprovision >/dev/null 2>&1 || true
    fi
  }
  trap '_sb_cert_restore' EXIT INT TERM

  if [ "$_had_rkpp" -eq 0 ]; then
    touch "$STATE/rkp_passthrough"
    if ! do_reprovision >/dev/null 2>&1; then
      _sb_cert_restore
      trap - EXIT INT TERM
      echo "ERR: 临时开启 RKP 硬件通道失败"
      return 1
    fi
  fi

  _pem_tmp="$STATE/.sb_hw_chain.tmp"
  rm -f "$_pem_tmp"
  _raw_txt=$(cmd remote_provisioning certify strongbox </dev/null 2>&1)
  _crc=$?
  _sb_cert_restore
  trap - EXIT INT TERM

  if [ "$_crc" -ne 0 ] || ! printf '%s\n' "$_raw_txt" | grep -q 'BEGIN CERTIFICATE'; then
    _err_snip=$(printf '%s\n' "$_raw_txt" | head -n 8)
    rm -f "$_pem_tmp"
    ar_log "ERROR sb_rkp_certify failed rc=$_crc"
    echo "ERR: 本机硬件 StrongBox 签发失败 (rc=$_crc)"
    [ -n "$_err_snip" ] && printf '%s\n' "$_err_snip"
    return 1
  fi

  printf '%s\n' "$_raw_txt" | awk '{gsub(/\r/,"")} /-----BEGIN CERTIFICATE-----/{p=1} p{print} /-----END CERTIFICATE-----/{p=0}' > "$_pem_tmp"

  _meta=$("$KBINFO" "$_pem_tmp" 2>/dev/null || echo '{"ok":false}')
  case "$_meta" in
    *'"ok":true'*) ;;
    *)
      rm -f "$_pem_tmp"
      ar_log "ERROR sb_rkp_certify validation failed"
      echo "ERR: 证书链校验失败: $_meta"
      return 1 ;;
  esac

  mv -f "$_pem_tmp" "$STATE/sb_hw_chain.pem"
  chmod 0600 "$STATE/sb_hw_chain.pem"
  _exp_path="/storage/emulated/0/Download/vtee_strongbox_hw_chain.pem"
  _exported=0
  if [ -d /storage/emulated/0/Download ]; then
    if cp -f "$STATE/sb_hw_chain.pem" "$_exp_path" 2>/dev/null; then
      chmod 0644 "$_exp_path" 2>/dev/null || true
      _exported=1
    fi
  fi
  _ser=$(printf '%s' "$_meta" | sed -n 's/.*"serial":"\([^"]*\)".*/\1/p')
  _exp=$(printf '%s' "$_meta" | sed -n 's/.*"not_after":"\([^"]*\)".*/\1/p')
  _mfr=$(printf '%s' "$_meta" | sed -n 's/.*"mfr":"\([^"]*\)".*/\1/p')
  _vb=$(printf '%s' "$_meta" | sed -n 's/.*"vb_state":"\([^"]*\)".*/\1/p')
  ar_log "OK sb_rkp_certify mfr=${_mfr:-?} vb=${_vb:-?} serial=${_ser:-?} exp=${_exp:-?}"
  echo "OK: 本机硬件 StrongBox RKP 证书链签发成功"
  echo "Saved: $STATE/sb_hw_chain.pem"
  [ "$_exported" -eq 1 ] && echo "Exported: $_exp_path"
  echo "Warn: 私钥锁在 StrongBox 安全芯片内无法导出为 keybox.xml；如需启用真硬件直通请谨慎（解锁态 orange 可能导致 Play Integrity 掉 STRONG）"
  echo "Meta: $_meta"
  return 0
}

ar_stop_daemon() {
  if ar_daemon_alive; then
    read -r _p < "$AR_PID" 2>/dev/null || _p=""
    [ -n "$_p" ] && kill "$_p" 2>/dev/null || true
  fi
  rm -f "$AR_PID"
}

ar_start_daemon() {
  ar_daemon_alive && return 0
  rm -f "$AR_PID"
  [ -x "$AR_DAEMON" ] && "$AR_DAEMON" live </dev/null >/dev/null 2>&1 &
}

ar_wake_daemon() {
  if ar_daemon_alive; then
    read -r _p < "$AR_PID" 2>/dev/null || _p=""
    [ -n "$_p" ] && kill -USR1 "$_p" 2>/dev/null || true
    return 0
  fi
  return 1
}

ar_sync_daemon() {
  ar_read_conf
  _has_sb=0
  if [ -s "$TS/strongbox_keybox.xml" ] || [ -s "$STATE/strongbox_keybox.xml" ]; then
    _has_sb=1
  fi
  if [ "$AR_ENABLED" = "1" ] || { [ "$AR_SB_GUARD" = "1" ] && [ "$_has_sb" = "1" ]; }; then
    if ! ar_wake_daemon; then
      ar_start_daemon
    fi
  else
    ar_stop_daemon
  fi
}

cmd_set_auto_renew() {
  ar_read_conf
  _en="${1:-$AR_ENABLED}"
  _days="${2:-$AR_DAYS}"
  [ "$_en" = "1" ] && _en=1 || _en=0
  case "$_days" in
    ''|*[!0-9]*) _days="$AR_DAYS" ;;
    *)
      [ "$_days" -lt 1 ] && _days=1
      [ "$_days" -gt 7 ] && _days=7 ;;
  esac
  printf 'enabled=%s\ndays=%s\nsb_guard=%s\n' "$_en" "$_days" "${AR_SB_GUARD:-1}" > "$AR_CONF"
  chmod 0600 "$AR_CONF"
  ar_sync_daemon
  ar_log "CONFIG enabled=$_en days=$_days sb_guard=${AR_SB_GUARD:-1}"
  echo "AUTO_RENEW enabled=$_en days=$_days sb_guard=${AR_SB_GUARD:-1}"
}

cmd_set_sb_guard() {
  ar_read_conf
  _sg=1
  [ "$1" = "0" ] && _sg=0
  printf 'enabled=%s\ndays=%s\nsb_guard=%s\n' "${AR_ENABLED:-0}" "${AR_DAYS:-2}" "$_sg" > "$AR_CONF"
  chmod 0600 "$AR_CONF"
  ar_sync_daemon
  ar_log "CONFIG sb_guard=$_sg"
  echo "SB_GUARD sb_guard=$_sg"
}

cmd_sb_health_check() {
  _mode="${1:-auto}"
  ar_read_conf
  ar_read_state
  if [ "$_mode" = "auto" ] && [ "$AR_SB_GUARD" != "1" ]; then
    echo "SKIP: sb_guard disabled"
    return 0
  fi

  _sb_lock="$STATE/.sb_check.lock"
  if ! mkdir "$_sb_lock" 2>/dev/null; then
    _lm=$(stat -c %Y "$_sb_lock" 2>/dev/null || echo 0)
    _ln=$(date +%s)
    if [ "$((_ln - _lm))" -gt 120 ]; then
      rmdir "$_sb_lock" 2>/dev/null || true
      mkdir "$_sb_lock" 2>/dev/null || { echo "SKIP: sb_check already running"; return 0; }
    else
      echo "SKIP: sb_check already running"
      return 0
    fi
  fi

  _now=$(date +%s)
  SB_LAST_CHECK="$_now"

  if [ -f "$STATE/sb_passthrough" ]; then
    SB_LAST_RES="passthrough"
    SB_LAST_MSG="已开启 StrongBox 真硬件直通，跳过自动降级"
    ar_write_state
    echo "SB_PASSTHROUGH: $SB_LAST_MSG"
    rmdir "$_sb_lock" 2>/dev/null || true
    return 0
  fi

  _sb_file=""
  if [ -s "$TS/strongbox_keybox.xml" ]; then
    _sb_file="$TS/strongbox_keybox.xml"
  elif [ -s "$STATE/strongbox_keybox.xml" ]; then
    _sb_file="$STATE/strongbox_keybox.xml"
  fi

  if [ -z "$_sb_file" ]; then
    if [ -f "$STATE/hide_strongbox" ]; then
      SB_LAST_RES="hidden"
      SB_LAST_MSG="已隐藏 StrongBox（纯 TEE 模式）"
    else
      SB_LAST_RES="none"
      SB_LAST_MSG="未配置 StrongBox 凭据"
    fi
    ar_write_state
    echo "SB_NONE: $SB_LAST_MSG"
    rmdir "$_sb_lock" 2>/dev/null || true
    return 0
  fi

  _sbi=$("$KBINFO" "$_sb_file" 2>/dev/null || echo '{"ok":false}')
  _ser=$(printf '%s' "$_sbi" | sed -n 's/.*"serial":"\([^"]*\)".*/\1/p')
  _na=$(printf '%s' "$_sbi" | sed -n 's/.*"not_after":"\([^"]*\)".*/\1/p')
  _lvl=$(printf '%s' "$_sbi" | sed -n 's/.*"level":"\([^"]*\)".*/\1/p')
  _mfr=$(printf '%s' "$_sbi" | sed -n 's/.*"mfr":"\([^"]*\)".*/\1/p')
  _exp_ep=$(asn_to_epoch "$_na")

  _dead=0
  _reason=""
  case "$_sbi" in
    *'"ok":true'*) ;;
    *) _dead=1; _reason="凭据损坏" ;;
  esac
  if [ "$_dead" -eq 0 ] && [ "$_lvl" = "TEE" ]; then
    _dead=1; _reason="级别为 O=TEE（不匹配 StrongBox）"
  fi
  if [ "$_dead" -eq 0 ]; then
    if [ "${_exp_ep:-0}" -le 0 ]; then
      _dead=1; _reason="无法解析到期时间"
    elif [ "$_exp_ep" -le $((_now + 7200)) ]; then
      _dead=1; _reason="已到期"
    fi
  fi

  _crl_tmp="$STATE/.crl_sb_guard.json"
  _crl_ok=0
  rm -f "$_crl_tmp"
  if /system/bin/curl -fsSL --max-time 15 "https://android.googleapis.com/attestation/status" -o "$_crl_tmp" 2>/dev/null && [ -s "$_crl_tmp" ]; then
    _crl_ok=1
    if [ "$_dead" -eq 0 ] && [ -n "$_ser" ] && grep -qi "\"$_ser\"" "$_crl_tmp" 2>/dev/null; then
      _dead=1
      _reason="已被 Google CRL 吊销"
      touch "$STATE/sb_dead_serials"
      grep -qix "$_ser" "$STATE/sb_dead_serials" 2>/dev/null || printf '%s\n' "$_ser" >> "$STATE/sb_dead_serials"
    fi
  fi

  if [ "$_dead" -eq 0 ]; then
    rm -f "$_crl_tmp"
    _rem_d=$(( (_exp_ep - _now + 86399) / 86400 ))
    if [ "$_crl_ok" -eq 1 ]; then
      SB_LAST_RES="ok"
      SB_LAST_MSG="正常 · 未吊销（${_mfr:-StrongBox}，剩 ${_rem_d} 天）"
    else
      SB_LAST_RES="valid_offline"
      SB_LAST_MSG="未到期 · 离线未查 CRL（${_mfr:-StrongBox}，剩 ${_rem_d} 天）"
    fi
    ar_write_state
    echo "SB_OK: $SB_LAST_MSG"
    rmdir "$_sb_lock" 2>/dev/null || true
    return 0
  fi

  # Active StrongBox keybox is dead -> scan backup StrongBox candidates for failover
  _best_f=""
  _best_exp=0
  _best_ser=""
  _best_mfr=""
  for _cf in \
    "$TS"/strongbox_keybox.xml.bak.* \
    /storage/emulated/0/Download/*Strongbox*.xml \
    /storage/emulated/0/Download/*strongbox*.xml \
    /storage/emulated/0/Download/Turrit/*.xml; do
    [ -f "$_cf" ] || continue
    case "$_cf" in *.dead.*|*.expired.*) continue ;; esac
    _cj=$("$KBINFO" "$_cf" 2>/dev/null || true)
    case "$_cj" in *'"ok":true'*) ;; *) continue ;; esac
    _clvl=$(printf '%s' "$_cj" | sed -n 's/.*"level":"\([^"]*\)".*/\1/p')
    [ "$_clvl" = "StrongBox" ] || continue
    _cser=$(printf '%s' "$_cj" | sed -n 's/.*"serial":"\([^"]*\)".*/\1/p')
    [ -n "$_cser" ] && [ "$_cser" != "$_ser" ] || continue
    if [ -r "$STATE/sb_dead_serials" ] && grep -qix "$_cser" "$STATE/sb_dead_serials" 2>/dev/null; then
      continue
    fi
    _cna=$(printf '%s' "$_cj" | sed -n 's/.*"not_after":"\([^"]*\)".*/\1/p')
    _cexp=$(asn_to_epoch "$_cna")
    [ "${_cexp:-0}" -gt $((_now + 7200)) ] || continue
    if [ "$_crl_ok" -eq 1 ] && grep -qi "\"$_cser\"" "$_crl_tmp" 2>/dev/null; then
      touch "$STATE/sb_dead_serials"
      grep -qix "$_cser" "$STATE/sb_dead_serials" 2>/dev/null || printf '%s\n' "$_cser" >> "$STATE/sb_dead_serials"
      continue
    fi
    if [ "$_cexp" -gt "$_best_exp" ]; then
      _best_exp="$_cexp"
      _best_f="$_cf"
      _best_ser="$_cser"
      _best_mfr=$(printf '%s' "$_cj" | sed -n 's/.*"mfr":"\([^"]*\)".*/\1/p')
    fi
  done
  rm -f "$_crl_tmp"

  if [ -n "$_best_f" ]; then
    if [ -f "$TS/strongbox_keybox.xml" ]; then
      _dbak="$TS/strongbox_keybox.xml.bak.dead.$(date +%Y%m%d-%H%M%S)"
      cp -f "$TS/strongbox_keybox.xml" "$_dbak" && chmod 0600 "$_dbak"
    fi
    cp -f "$_best_f" "$TS/strongbox_keybox.xml"
    chmod 0600 "$TS/strongbox_keybox.xml"
    rm -f "$STATE/strongbox_keybox.xml"
    sync_hide_sb_files 0
    do_reprovision >/dev/null 2>&1 || true
    _bd=$(( (_best_exp - _now + 86399) / 86400 ))
    SB_LAST_RES="failover"
    SB_LAST_MSG="原凭据${_reason}，已自动切换至 ${_best_mfr:-备用}（剩 ${_bd} 天）"
    ar_write_state
    ar_log "SB_FAILOVER reason=$_reason old=${_ser:-?} -> new=$_best_ser (${_best_mfr:-?})"
    echo "SB_FAILOVER: $SB_LAST_MSG"
    rmdir "$_sb_lock" 2>/dev/null || true
    return 0
  fi

  # No surviving StrongBox candidate -> clear StrongBox slot & enable 4-way clean hide fallback
  if [ -f "$TS/strongbox_keybox.xml" ]; then
    _ebak="$TS/strongbox_keybox.xml.bak.expired.$(date +%Y%m%d-%H%M%S)"
    cp -f "$TS/strongbox_keybox.xml" "$_ebak" && chmod 0600 "$_ebak"
    rm -f "$TS/strongbox_keybox.xml"
  fi
  rm -f "$STATE/strongbox_keybox.xml"
  sync_hide_sb_files 1
  do_reprovision >/dev/null 2>&1 || true
  SB_LAST_RES="fallback_tee"
  SB_LAST_MSG="凭据${_reason}且无可用备份，已自动清空并启用隐藏回落纯 TEE（重启后四项完全隐藏）"
  ar_write_state
  ar_log "SB_FALLBACK_TEE reason=$_reason old=${_ser:-?} -> cleared & enabled 4-way hide_strongbox"
  ar_sync_daemon
  echo "SB_FALLBACK_TEE: $SB_LAST_MSG"
  rmdir "$_sb_lock" 2>/dev/null || true
  return 0
}

cmd_auto_renew_check() {
  _mode="${1:-auto}"
  ar_read_conf

  # Always run StrongBox health / CRL / failover / fallback guard first when enabled or manual
  if [ "$_mode" != "auto" ] || [ "$AR_SB_GUARD" = "1" ]; then
    cmd_sb_health_check "$_mode" >/dev/null 2>&1 || true
  fi

  ar_read_state
  _now=$(date +%s)
  AR_LAST_CHECK="$_now"

  if [ "$_mode" = "auto" ] && [ "$AR_ENABLED" != "1" ]; then
    echo "SKIP: auto_renew disabled"
    return 0
  fi

  _kb=$("$KBINFO" "$TS/keybox.xml" 2>/dev/null || echo '{"ok":false}')
  case "$_kb" in
    *'"ok":true'*) ;;
    *)
      AR_LAST_RES="error"
      AR_LAST_MSG="当前凭据无效"
      ar_write_state
      ar_log "SKIP invalid active keybox"
      echo "SKIP: invalid keybox"
      return 1 ;;
  esac

  case "$_kb" in
    *'"rkp":true'*) ;;
    *)
      AR_LAST_RES="skip_factory"
      AR_LAST_MSG="当前为出厂凭据，已跳过"
      ar_write_state
      echo "SKIP: factory keybox"
      return 0 ;;
  esac

  _na=$(printf '%s' "$_kb" | sed -n 's/.*"not_after":"\([^"]*\)".*/\1/p')
  _exp_ep=$(asn_to_epoch "$_na")
  if [ "${_exp_ep:-0}" -le 0 ]; then
    AR_LAST_RES="error"
    AR_LAST_MSG="无法解析到期时间"
    ar_write_state
    return 1
  fi

  _rem_sec=$((_exp_ep - _now))
  _rem_days=$(( (_rem_sec + 86399) / 86400 ))
  _thresh_sec=$((AR_DAYS * 86400))

  if [ "$_rem_sec" -gt "$_thresh_sec" ]; then
    AR_LAST_RES="skip_valid"
    AR_LAST_MSG="剩余 ${_rem_days} 天，未达阈值"
    ar_write_state
    echo "OK: remaining=${_rem_days}d > threshold=${AR_DAYS}d (no action)"
    return 0
  fi

  # Cooldown guard (12h minimum between renewal attempts to protect UDS quota)
  _since=$((_now - AR_LAST_ATTEMPT))
  if [ "$AR_LAST_ATTEMPT" -gt 0 ] && [ "$_since" -lt "$AR_COOLDOWN" ]; then
    _wait_h=$(( (AR_COOLDOWN - _since + 3599) / 3600 ))
    AR_LAST_RES="skip_cooldown"
    AR_LAST_MSG="冷却中（约 ${_wait_h} 小时后再试）"
    ar_write_state
    echo "SKIP: cooldown (${_wait_h}h left)"
    return 0
  fi

  # Network route check (do not consume cooldown when offline)
  if ! ip route get 1.1.1.1 >/dev/null 2>&1 && ! ip -6 route get 2606:4700:4700::1111 >/dev/null 2>&1; then
    AR_LAST_RES="offline"
    AR_LAST_MSG="无网络连接，等待下次检查"
    ar_write_state
    ar_log "SKIP offline (remaining=${_rem_days}d)"
    echo "SKIP: offline"
    return 0
  fi

  # Exclusive lock
  if ! mkdir "$STATE/.auto_renew.lock" 2>/dev/null; then
    echo "SKIP: already running"
    return 0
  fi

  AR_LAST_ATTEMPT="$_now"
  AR_LAST_RES="running"
  AR_LAST_MSG="正在签发…"
  ar_write_state
  ar_log "START auto renew (remaining=${_rem_days}d <= ${AR_DAYS}d)"

  _sig_out=$(cmd_rkp_sign 0 2>&1)
  _sig_rc=$?
  if [ "$_sig_rc" -eq 0 ]; then
    AR_LAST_OK="$(date +%s)"
    AR_LAST_RES="ok"
    AR_LAST_MSG="已自动签发并热更新"
    ar_write_state
    rmdir "$STATE/.auto_renew.lock" 2>/dev/null || true
    echo "RENEWED_OK"
    return 0
  else
    _err_tail=$(printf '%s\n' "$_sig_out" | tail -n 2 | tr '\n' ' ')
    ar_log "FAIL detail: $_err_tail"
    AR_LAST_RES="error"
    AR_LAST_MSG="签发失败，12 小时后重试"
    ar_write_state
    rmdir "$STATE/.auto_renew.lock" 2>/dev/null || true
    echo "RENEW_FAILED: $_err_tail"
    return 1
  fi
}

cmd_auto_renew_log() {
  cat "$AR_LOG" 2>/dev/null || echo "暂无记录"
}

cmd_crl_check() {
  _target="$TS/keybox.xml"
  if [ "$1" = "strongbox" ]; then
    if [ -s "$TS/strongbox_keybox.xml" ]; then
      _target="$TS/strongbox_keybox.xml"
    elif [ -s "$STATE/strongbox_keybox.xml" ]; then
      _target="$STATE/strongbox_keybox.xml"
    else
      echo '{"ok":false,"error":"no strongbox keybox"}'
      return 1
    fi
  fi
  _info=$("$KBINFO" "$_target" 2>/dev/null)
  _serial=$(printf '%s' "$_info" | sed -n 's/.*"serial":"\([^"]*\)".*/\1/p')
  [ -n "$_serial" ] || { echo '{"ok":false,"error":"no serial"}'; return 1; }
  _tmp="$STATE/.crl_tmp.json"
  if ! /system/bin/curl -fsSL --max-time 12 "https://android.googleapis.com/attestation/status" -o "$_tmp" 2>/dev/null; then
    rm -f "$_tmp"
    echo '{"ok":false,"error":"network error"}'
    return 1
  fi
  _hit=$(grep -i "\"$_serial\"" "$_tmp" | head -n 1 || true)
  rm -f "$_tmp"
  if [ -n "$_hit" ]; then
    printf '{"ok":true,"serial":"%s","revoked":true,"detail":"%s"}\n' "$_serial" "$(jstr "$_hit")"
  else
    printf '{"ok":true,"serial":"%s","revoked":false}\n' "$_serial"
  fi
}

cmd_list_keyboxes() {
  printf '['
  _first=1
  for _f in \
    "$TS/keybox.xml" \
    "$TS/strongbox_keybox.xml" \
    "$TS"/keybox.xml.bak.* \
    "$TS"/strongbox_keybox.xml.bak.* \
    /storage/emulated/0/Download/*keybox*.xml \
    /storage/emulated/0/Download/*Keybox*.xml \
    /storage/emulated/0/Download/*Strongbox*.xml \
    /storage/emulated/0/Download/*strongbox*.xml \
    /storage/emulated/0/Download/Turrit/*.xml \
    "/storage/emulated/0/Android/data/org.telegram.group/files/Telegram/Telegram Files/"*.xml; do
    [ -f "$_f" ] || continue
    _j=$("$KBINFO" "$_f" 2>/dev/null || true)
    case "$_j" in *'"ok":true'*) ;; *) continue ;; esac
    [ "$_first" = "0" ] && printf ','
    _first=0
    _act="false"
    _sb_act="false"
    [ "$_f" = "$TS/keybox.xml" ] && _act="true"
    [ "$_f" = "$TS/strongbox_keybox.xml" ] && _sb_act="true"
    _bn="${_f##*/}"
    printf '{"path":"%s","name":"%s","active":%s,"sb_active":%s,"info":%s}' \
      "$(jstr "$_f")" "$(jstr "$_bn")" "$_act" "$_sb_act" "$_j"
  done
  printf ']\n'
}

cmd_use_keybox() {
  _src="$1"
  [ -f "$_src" ] || { echo "ERR: file not found: $_src"; return 1; }
  _j=$("$KBINFO" "$_src" 2>/dev/null || true)
  printf '%s' "$_j" | grep -q '"ok":true' || { echo "ERR: invalid keybox xml"; return 1; }
  _lvl=$(printf '%s' "$_j" | sed -n 's/.*"level":"\([^"]*\)".*/\1/p')
  if [ "$_lvl" = "StrongBox" ]; then
    echo "ERR: 该凭据为 StrongBox 级别 (O=StrongBox)，请使用「设为 SB」"
    return 1
  fi
  if [ -f "$TS/keybox.xml" ] && [ "$_src" != "$TS/keybox.xml" ]; then
    _bak="$TS/keybox.xml.bak.$(date +%Y%m%d-%H%M%S)"
    cp -f "$TS/keybox.xml" "$_bak"
    chmod 0600 "$_bak"
    echo "Backed up to $_bak"
  fi
  if [ "$_src" != "$TS/keybox.xml" ]; then
    cp -f "$_src" "$TS/keybox.xml"
    chmod 0600 "$TS/keybox.xml"
  fi
  do_reprovision
  ar_sync_daemon
}

cmd_use_sb_keybox() {
  _src="$1"
  [ -f "$_src" ] || { echo "ERR: file not found: $_src"; return 1; }
  _j=$("$KBINFO" "$_src" 2>/dev/null || true)
  printf '%s' "$_j" | grep -q '"ok":true' || { echo "ERR: invalid keybox xml"; return 1; }
  _lvl=$(printf '%s' "$_j" | sed -n 's/.*"level":"\([^"]*\)".*/\1/p')
  if [ "$_lvl" = "TEE" ]; then
    echo "ERR: 该凭据为 TEE 级别 (O=TEE)，不能用于 StrongBox 槽位"
    return 1
  fi
  if [ -f "$TS/strongbox_keybox.xml" ] && [ "$_src" != "$TS/strongbox_keybox.xml" ]; then
    _bak="$TS/strongbox_keybox.xml.bak.$(date +%Y%m%d-%H%M%S)"
    cp -f "$TS/strongbox_keybox.xml" "$_bak"
    chmod 0600 "$_bak"
    echo "Backed up to $_bak"
  fi
  if [ "$_src" != "$TS/strongbox_keybox.xml" ]; then
    cp -f "$_src" "$TS/strongbox_keybox.xml"
    chmod 0600 "$TS/strongbox_keybox.xml"
  fi
  [ -f "$STATE/hide_strongbox" ] && sync_hide_sb_files 0
  rm -f "$STATE/sb_passthrough"
  do_reprovision
  ar_sync_daemon
}

cmd_clear_sb_keybox() {
  if [ -f "$TS/strongbox_keybox.xml" ]; then
    _bak="$TS/strongbox_keybox.xml.bak.$(date +%Y%m%d-%H%M%S)"
    cp -f "$TS/strongbox_keybox.xml" "$_bak"
    chmod 0600 "$_bak"
    rm -f "$TS/strongbox_keybox.xml"
    echo "Backed up and cleared $TS/strongbox_keybox.xml"
  fi
  rm -f "$STATE/strongbox_keybox.xml"
  do_reprovision
  ar_sync_daemon
}

cmd_set_patch() {
  _d="$1"
  case "$_d" in
    [0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]) ;;
    *) echo "ERR: format must be YYYY-MM-DD"; return 1 ;;
  esac
  _cur_sys=$(getprop ro.build.version.security_patch 2>/dev/null)
  _d_num=$(printf '%s' "$_d" | tr -d '-')
  _c_num=$(printf '%s' "$_cur_sys" | tr -d '-')
  if [ -n "$_c_num" ] && [ "$_d_num" -lt "$_c_num" ]; then
    echo "ERR: refused downgrade ($_d < $_cur_sys) to protect Android FBE/Keystore2 unlock"
    return 1
  fi
  if [ -f "$TS/security_patch.txt" ]; then
    cp -f "$TS/security_patch.txt" "$TS/security_patch.txt.bak.$(date +%Y%m%d-%H%M%S)"
  fi
  printf '# Updated by gunyah_vtee WebUI\nall=%s\n' "$_d" > "$TS/security_patch.txt"
  chmod 0644 "$TS/security_patch.txt"
  do_reprovision
}

cmd_list_apps() {
  _al_uids=""
  if [ -s "$STATE/allowlist.txt" ]; then
    while read -r _tok _; do
      case "$_tok" in ""|\#*) continue ;; esac
      _al_uids="${_al_uids} ${_tok}"
    done < "$STATE/allowlist.txt"
  fi

  _r2_pkgs=""
  if [ -r "$STATE/rkpvb2_apps" ]; then
    while read -r _p _; do
      case "$_p" in ""|\#*) continue ;; esac
      _r2_pkgs="${_r2_pkgs} ${_p}"
    done < "$STATE/rkpvb2_apps"
  fi

  pm list packages -3 2>/dev/null | awk -v al_str="$_al_uids" -v r2_str="$_r2_pkgs" '
    BEGIN {
      na = split(al_str, a, " "); for (i = 1; i <= na; i++) if (a[i] != "") al[a[i]] = 1;
      nr = split(r2_str, r, " "); for (i = 1; i <= nr; i++) if (r[i] != "") r2[r[i]] = 1;
      want["com.google.android.gms"] = 1;
      want["com.android.vending"] = 1;
      n = 0;
    }
    FNR == NR {
      sub(/^package:/, ""); gsub(/\r/, "");
      if ($0 != "") want[$0] = 1;
      next;
    }
    {
      pkg = $1;
      if (!(pkg in want) || (pkg in seen)) next;
      seen[pkg] = 1;
      uid = $2 % 100000;
      w = "";
      if (pkg == "com.zhenxi.hunter") w = "hw_bp_crash";
      else if (pkg ~ /(game|mihoyo|HoYoverse|tencent\.tmgp|tencent\.ig|netease\.g|riotgames|pubg|kurogame|hypergryph)/) w = "game";
      printf "%s{\"pkg\":\"%s\",\"uid\":%d,\"in_allowlist\":%s,\"in_rkpvb2\":%s,\"warn\":\"%s\"}", \
        (n++ ? "," : "["), pkg, uid, (uid in al ? "true" : "false"), (pkg in r2 ? "true" : "false"), w;
    }
    END { print (n ? "]" : "[]"); }
  ' - /data/system/packages.list
}

cmd_set_allowlist() {
  _arg="$1"
  if [ -f "$STATE/allowlist.txt" ]; then
    cp -f "$STATE/allowlist.txt" "$STATE/allowlist.txt.bak"
  fi
  if [ -z "$_arg" ] || [ "$_arg" = "ALL" ]; then
    rm -f "$STATE/allowlist.txt"
    echo "Allowlist cleared (all apps routed via EL2 vTEE)"
  else
    : > "$STATE/allowlist.txt"
    _oldifs="$IFS"; IFS=","
    for _pkg in $_arg; do
      [ -n "$_pkg" ] || continue
      _uid=$(awk -v p="$_pkg" '$1==p {print $2; exit}' /data/system/packages.list 2>/dev/null)
      [ -n "$_uid" ] && printf '%d # %s\n' $((_uid % 100000)) "$_pkg" >> "$STATE/allowlist.txt"
    done
    IFS="$_oldifs"
    chmod 0600 "$STATE/allowlist.txt"
    echo "Allowlist saved ($(wc -l < "$STATE/allowlist.txt") apps; all others exempted to real QTEE)"
  fi
  do_reprovision
}

cmd_rkpvb2_set_apps() {
  _arg="$1"
  if [ -f "$STATE/rkpvb2_apps" ]; then
    cp -f "$STATE/rkpvb2_apps" "$STATE/rkpvb2_apps.bak"
  fi
  : > "$STATE/rkpvb2_apps"
  _uids=""
  _oldifs="$IFS"; IFS=","
  for _pkg in $_arg; do
    [ -n "$_pkg" ] || continue
    printf '%s\n' "$_pkg" >> "$STATE/rkpvb2_apps"
    _u=$(awk -v p="$_pkg" '$1==p {print $2; exit}' /data/system/packages.list 2>/dev/null)
    [ -n "$_u" ] && _uids="${_uids:+$_uids,}$_u"
  done
  IFS="$_oldifs"
  chmod 0600 "$STATE/rkpvb2_apps"
  if rkpvb2_is_1slot; then
    if [ -s "$STATE/rkpvb2_apps" ]; then
      "$PROV" --only-patchlist "$STATE/rkpvb2_apps" >/dev/null 2>&1 || true
    else
      "$PROV" --only-clear-patchlist >/dev/null 2>&1 || true
    fi
  fi
  if [ -w /sys/module/rkpvb2/parameters/uids ]; then
    printf '%s\n' "$_uids" > /sys/module/rkpvb2/parameters/uids
    echo "LIVE_UPDATED uids=$_uids"
  else
    echo "SAVED_FOR_BOOT uids=$_uids (rkpvb2 not currently loaded)"
  fi
}

cmd_rkpvb2_set_debug() {
  _v="${1:-0}"
  if [ -w /sys/module/rkpvb2/parameters/debug ]; then
    printf '%s\n' "$_v" > /sys/module/rkpvb2/parameters/debug
    echo "debug=$_v"
  else
    echo "rkpvb2 not loaded"
    return 1
  fi
}

cmd_rkpvb2_set_window() {
  _v=$(printf '%s' "${1:-2000}" | tr -dc '0-9')
  [ -n "$_v" ] || _v=2000
  [ "$_v" -gt 60000 ] && _v=60000
  printf '%s\n' "$_v" > "$STATE/rkpvb2_window_ms"
  chmod 0644 "$STATE/rkpvb2_window_ms"
  if [ -w /sys/module/rkpvb2/parameters/window_ms ]; then
    printf '%s\n' "$_v" > /sys/module/rkpvb2/parameters/window_ms
    echo "LIVE_UPDATED window_ms=$_v"
  else
    echo "SAVED_FOR_BOOT window_ms=$_v"
  fi
}

cmd_rkpvb2_set_autoload() {
  if [ "$1" = "1" ]; then
    rm -f "$STATE/rkpvb2_guard"
    touch "$STATE/rkpvb2_autoload"
    echo "autoload=1"
  else
    rm -f "$STATE/rkpvb2_autoload" "$STATE/rkpvb2_guard"
    echo "autoload=0"
  fi
}

rkpvb2_helper_alive() {
  [ -r "$STATE/rkpvb2_helper.pid" ] || return 1
  [ -p "$STATE/lkm_ipc/req.fifo" ] || return 1
  read -r _hp < "$STATE/rkpvb2_helper.pid" 2>/dev/null || return 1
  [ -n "$_hp" ] && [ -r "/proc/$_hp/cmdline" ] || return 1
  grep -qa "rkpvb2/helper.sh" "/proc/$_hp/cmdline" 2>/dev/null || return 1
  _hs=$(awk '/^Seccomp:/{print $2}' "/proc/$_hp/status" 2>/dev/null)
  [ "$_hs" = "0" ] || return 1
  return 0
}

rkpvb2_dispatch() {
  _op="$1"
  _script="$MOD/rkpvb2/${_op}.sh"
  _sec=$(awk '/^Seccomp:/{print $2}' /proc/self/status 2>/dev/null)

  if [ "$_op" = "unload" ] && [ ! -x "$_script" ]; then
    if ! grep -q "^rkpvb2 " /proc/modules 2>/dev/null && [ ! -d /sys/module/rkpvb2 ]; then
      [ -x "$PROV" ] && "$PROV" --only-clear-patchlist >/dev/null 2>&1 || true
      echo "ALREADY_UNLOADED"
      return 0
    fi
    if [ -z "$_sec" ] || [ "$_sec" = "0" ]; then
      [ -x "$PROV" ] && "$PROV" --only-clear-patchlist >/dev/null 2>&1 || true
      rmmod rkpvb2 2>&1
      _rc=$?
      if ! grep -q "^rkpvb2 " /proc/modules 2>/dev/null && [ ! -d /sys/module/rkpvb2 ]; then
        echo "unloaded" > "$STATE/rkpvb2_last_result"
        echo "UNLOADED_OK"
        return 0
      fi
      echo "ERROR: rmmod rkpvb2 failed (rc=$_rc)"
      return 1
    fi
    echo "需要重启一次以启用后台加载助手，或用 adb root 执行"
    return 2
  fi

  [ -x "$_script" ] || { echo "ERROR: rkpvb2 (${_op}.sh) 未安装"; return 1; }

  _out=""
  _rc=1
  if [ -z "$_sec" ] || [ "$_sec" = "0" ]; then
    _out=$("$_script" manual 2>&1)
    _rc=$?
  elif rkpvb2_helper_alive; then
    _ipc="$STATE/lkm_ipc"
    _id="r$$_$(date +%s)"
    rm -f "$_ipc/out.$_id" "$_ipc/rc.$_id"
    printf '%s|%s\n' "$_id" "$_op" > "$_ipc/req.fifo"
    _t=0
    while [ $_t -lt 150 ]; do
      if [ -f "$_ipc/rc.$_id" ]; then
        read -r _rc < "$_ipc/rc.$_id" 2>/dev/null || _rc=1
        [ -r "$_ipc/out.$_id" ] && _out=$(cat "$_ipc/out.$_id")
        rm -f "$_ipc/out.$_id" "$_ipc/rc.$_id"
        break
      fi
      sleep 0.1
      _t=$((_t + 1))
    done
    if [ $_t -ge 150 ]; then
      rm -f "$_ipc/out.$_id" "$_ipc/rc.$_id"
      echo "ERROR: 后台加载助手响应超时"
      return 1
    fi
  else
    echo "需要重启一次以启用后台加载助手，或用 adb root 执行"
    return 2
  fi

  if [ -n "$_out" ]; then
    printf '%s\n' "$_out"
  elif [ "$_rc" -eq 0 ]; then
    [ "$_op" = "load" ] && echo "LOADED_OK" || echo "UNLOADED_OK"
  else
    _err=$(grep -E "ERR:" "$STATE/rkpvb2_boot.log" 2>/dev/null | tail -n 1)
    if [ -n "$_err" ]; then
      printf '%s\n' "$_err"
    else
      _lr=$(cat "$STATE/rkpvb2_last_result" 2>/dev/null || true)
      echo "ERROR: ${_op} failed (${_lr:-rc=$_rc})"
    fi
  fi
  return "$_rc"
}

cmd_rkpvb2_log() {
  cat "$STATE/rkpvb2_boot.log" 2>/dev/null || echo "(empty)"
}

case "$1" in
  status)               cmd_status ;;
  reprovision)          do_reprovision ;;
  set-rkp-pass)         cmd_set_rkp_pass "$2" ;;
  set-sb-pass)          cmd_set_sb_pass "$2" ;;
  set-hide-sb)          cmd_set_hide_sb "$2" ;;
  rkp-sign)             cmd_rkp_sign 0 ;;
  rkp-renew)            cmd_rkp_sign 1 ;;
  sb-rkp-certify)       cmd_sb_rkp_certify ;;
  set-auto-renew)       cmd_set_auto_renew "$2" "$3" ;;
  set-sb-guard)         cmd_set_sb_guard "$2" ;;
  sb-health-check)      cmd_sb_health_check "${2:-manual}" ;;
  auto-renew-check)     cmd_auto_renew_check "${2:-auto}" ;;
  auto-renew-log)       cmd_auto_renew_log ;;
  crl-check)            cmd_crl_check "$2" ;;
  list-keyboxes)        cmd_list_keyboxes ;;
  use-keybox)           cmd_use_keybox "$2" ;;
  use-sb-keybox)        cmd_use_sb_keybox "$2" ;;
  clear-sb-keybox)      cmd_clear_sb_keybox ;;
  set-patch)            cmd_set_patch "$2" ;;
  list-apps)            cmd_list_apps ;;
  set-allowlist)        cmd_set_allowlist "$2" ;;
  rkpvb2-set-apps)      cmd_rkpvb2_set_apps "$2" ;;
  rkpvb2-set-debug)     cmd_rkpvb2_set_debug "$2" ;;
  rkpvb2-set-window)    cmd_rkpvb2_set_window "$2" ;;
  rkpvb2-set-autoload)  cmd_rkpvb2_set_autoload "$2" ;;
  rkpvb2-load)          rkpvb2_dispatch load ;;
  rkpvb2-unload)        rkpvb2_dispatch unload ;;
  rkpvb2-log)           cmd_rkpvb2_log ;;
  *)
    echo "Usage: vtee_ctl.sh {status|reprovision|set-rkp-pass|set-sb-pass|set-hide-sb|rkp-sign|rkp-renew|sb-rkp-certify|set-auto-renew|set-sb-guard|sb-health-check|auto-renew-check|auto-renew-log|crl-check|list-keyboxes|use-keybox|use-sb-keybox|clear-sb-keybox|set-patch|list-apps|set-allowlist|rkpvb2-set-apps|rkpvb2-set-debug|rkpvb2-set-window|rkpvb2-set-autoload|rkpvb2-load|rkpvb2-unload|rkpvb2-log}"
    exit 1 ;;
esac
