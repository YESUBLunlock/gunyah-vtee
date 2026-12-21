#!/usr/bin/env bash
set -euo pipefail

export PREFIX="${PREFIX:-$HOME/usr}"
export TMPDIR="$PREFIX/tmp"
export PATH="$PREFIX/bin:$HOME/runtime/bin:$HOME/.local/bin:$PATH"
mkdir -p "$TMPDIR"

PROJ_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BUILD_DIR="$PROJ_DIR/build"
CID=10
PORT=5000

if [ ! -f "$BUILD_DIR/vtee_initrd.cpio" ] || [ ! -x "$BUILD_DIR/vtee_provision" ] || [ ! -x "$BUILD_DIR/test_real_hw_attest" ]; then
  bash "$PROJ_DIR/build.sh"
fi

echo "=== [1] Booting Gunyah EL2 Protected VM + provisioning real keybox/RoT + running Dual-Silicon HW proof ==="
rish -c "
  set -e
  ulimit -l unlimited 2>/dev/null || true
  VM_OUT=/data/local/tmp/vtee_stage2a2_\$\$.log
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

  if [ \"\$READY\" -ne 1 ]; then
    echo 'ERROR: Gunyah vTEE VM did not reach READY state:'
    cat \"\$VM_OUT\" 2>/dev/null || true
    exit 1
  fi

  export LD_LIBRARY_PATH='$PREFIX/lib'
  '$BUILD_DIR/vtee_provision' \
    --keybox /data/adb/tricky_store/keybox.xml \
    --boot-key /data/adb/tricky_store/boot_key.bin \
    --boot-hash /data/adb/tricky_store/boot_hash.bin \
    --patch /data/adb/tricky_store/security_patch.txt \
    --os-version 160000 \
    --cid $CID --port $PORT

  '$BUILD_DIR/vtee_client' ping $CID $PORT

  set +e
  '$BUILD_DIR/test_real_hw_attest' \
    --boot-key /data/adb/tricky_store/boot_key.bin \
    --boot-hash /data/adb/tricky_store/boot_hash.bin \
    --os-version 160000 \
    --os-patch 202611 \
    --vendor-patch 20261101 \
    --boot-patch 20261101 \
    $CID $PORT
  HW_RC=\$?
  set -e

  '$BUILD_DIR/vtee_client' shutdown $CID $PORT
  for _ in \$(seq 1 30); do
    if ! kill -0 \"\$CPID\" 2>/dev/null; then
      break
    fi
    sleep 0.1
  done
  echo '=== Guest console tail ==='
  cat \"\$VM_OUT\" | grep -E '^\[vTEE-VM\]' || true
  rm -f \"\$VM_OUT\"
  exit \$HW_RC
" </dev/null

echo ""
echo "=== [2] Post-test hygiene check ==="
rish -c '
  echo "crosvm_pids=$(pidof crosvm || echo none)"
  echo "keystore2=$(pidof keystore2) TEESimulator=$(pidof TEESimulator)"
  ls -la /data/local/tmp/vtee_* 2>/dev/null || echo "tmp_clean=yes"
'
