#!/usr/bin/env bash
set -euo pipefail

export PREFIX="${PREFIX:-$HOME/usr}"
export TMPDIR="$PREFIX/tmp"
export PATH="$PREFIX/bin:$HOME/runtime/bin:$HOME/.local/bin:$PATH"
mkdir -p "$TMPDIR"

PROJ_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BUILD_DIR="$PROJ_DIR/build"
VM_LOG="$TMPDIR/vtee_vm.log"
CID=10
PORT=5000

if [ ! -f "$BUILD_DIR/vtee_initrd.cpio" ] || [ ! -x "$BUILD_DIR/vtee_client" ]; then
  bash "$PROJ_DIR/build.sh"
fi

rm -f "$VM_LOG"
VM_RUNNER_PID=""

cleanup() {
  local rc=$?
  if [ -n "$VM_RUNNER_PID" ] && kill -0 "$VM_RUNNER_PID" 2>/dev/null; then
    local cpid
    cpid=$(sed -n 's/^CROSVM_PID=//p' "$VM_LOG" 2>/dev/null | head -n 1 || true)
    if [ -n "$cpid" ]; then
      rish -c "kill $cpid 2>/dev/null || true" >/dev/null 2>&1 || true
    fi
    wait "$VM_RUNNER_PID" 2>/dev/null || true
  fi
  exit "$rc"
}
trap cleanup EXIT INT TERM

echo "=== [1] Booting Gunyah EL2 Protected VM (cid=$CID) & running AF_VSOCK checks ==="
rish -c "
  set -e
  ulimit -l unlimited 2>/dev/null || true
  VM_OUT=/data/local/tmp/vtee_vm_\$\$.log
  rm -f \"\$VM_OUT\"
  /apex/com.android.virt/bin/crosvm --log-level warn run \
    --hypervisor gunyah \
    --protected-vm-without-firmware \
    --disable-sandbox \
    --mem 128 \
    --cpus 1 \
    --vsock cid=$CID,device=/dev/vhost-vsock \
    --serial type=stdout,hardware=serial,earlycon=true,stdin=false \
    --serial type=stdout,hardware=virtio-console,console=true,stdin=false \
    -p 'console=hvc0 earlycon panic=-1' \
    -i '$BUILD_DIR/vtee_initrd.cpio' \
    /apex/com.android.virt/etc/fs/microdroid_kernel </dev/null >\"\$VM_OUT\" 2>&1 &
  CPID=\$!

  cleanup_vm() {
    if kill -0 \"\$CPID\" 2>/dev/null; then
      kill \"\$CPID\" 2>/dev/null || true
      sleep 0.2
      kill -9 \"\$CPID\" 2>/dev/null || true
    fi
    rm -f \"\$VM_OUT\"
  }
  trap cleanup_vm EXIT INT TERM

  READY=0
  for _ in \$(seq 1 80); do
    if grep -q '\[vTEE-VM\] READY' \"\$VM_OUT\" 2>/dev/null; then
      READY=1
      break
    fi
    if ! kill -0 \"\$CPID\" 2>/dev/null; then
      break
    fi
    sleep 0.1
  done

  echo '--- VM boot log ---'
  grep -E 'Booting Linux|Linux version|restricted_dma|Freeing initrd|vTEE-VM' \"\$VM_OUT\" 2>/dev/null || true

  if [ \"\$READY\" -ne 1 ]; then
    echo 'ERROR: Gunyah vTEE VM did not reach READY state. Full log:'
    cat \"\$VM_OUT\" 2>/dev/null || true
    exit 1
  fi

  echo ''
  echo '=== [2] Running AF_VSOCK client checks ==='
  export LD_LIBRARY_PATH='$PREFIX/lib'
  '$BUILD_DIR/vtee_client' ping $CID $PORT
  '$BUILD_DIR/vtee_client' attest tee $CID $PORT
  '$BUILD_DIR/vtee_client' attest strongbox $CID $PORT
  '$BUILD_DIR/vtee_client' ping $CID $PORT
  '$BUILD_DIR/vtee_client' shutdown $CID $PORT

  for _ in \$(seq 1 30); do
    if ! kill -0 \"\$CPID\" 2>/dev/null; then
      break
    fi
    sleep 0.1
  done

  echo ''
  echo '--- VM shutdown log ---'
  grep '\[vTEE-VM\]' \"\$VM_OUT\" 2>/dev/null || true
  rm -f \"\$VM_OUT\"
" </dev/null

echo ""
echo "=== [3] Post-shutdown hygiene check ==="
rish -c '
  echo "crosvm_pids=$(pidof crosvm || echo none)"
  echo "keystore2=$(pidof keystore2) TEESimulator=$(pidof TEESimulator)"
'
