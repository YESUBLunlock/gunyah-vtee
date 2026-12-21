# gunyah-vtee (EL2 Protected VM Edition)

**English** | [简体中文](README_ZH.md) | [Русский](README_RU.md)

> **Disclaimer**
> This project is provided **as-is**, with **no guarantee** that it will work properly on your device, kernel, or ROM. Compatibility strongly depends on SoC hypervisor support (Gunyah / KVM), AVF availability, Android KeyMint HAL version, vendor ELF layout, and kernel ABI. Complete source code is provided so you can inspect, modify, and rebuild every component for your own device.

---

## 1. Overview

`gunyah-vtee` runs a Virtual TEE attestation signer inside a hardware-isolated **Gunyah EL2 Protected VM** (`crosvm` + `microdroid_kernel` + minimal Bionic initramfs), communicating with the Android Vendor KeyMint / RKP / Soter HAL over `AF_VSOCK`.

Key design properties:
- **Hardware EL2 isolation**: Attestation CA private keys live strictly inside the protected VM guest memory, unreachable from normal Android userspace or host `/proc`.
- **Zero `ptrace`, zero Zygisk, zero `keystore2` injection**: Interception happens inside the Vendor KeyMint / StrongBox / Soter HAL process via static ELF `DT_NEEDED` injection and dynamic symbol redirection (`AIBinder_Class_define` -> `VTEE_Binder_Cls_defin`).
- **Real hardware key generation**: Non-attestation key generation and cryptographic operations continue to execute on real hardware silicon (QTEE / StrongBox); only attestation leaf certificate signing and optional VTAK/Soter paths are delegated to the EL2 VM.
- **Standalone RKP self-signer & auto-renewal (Qualcomm QTEE)**: Includes a zero-dependency C tool (`vtee_rkpsign` + `kmcli`) to mint RKP `keybox.xml` via QTEE command `0x3122` with a guarded periodic renewal daemon.
- **KernelSU Manager WebUI**: React 19 + TypeScript + Tailwind CSS v4 control panel for status, keybox switching, patch-date management, per-app allowlist, RKP renewal, and optional `rkpvb2` controls.

---

## 2. Architecture

```text
App / Framework
   │  Binder IPC
   ▼
keystore2 (untouched, uninjected)
   │  AIDL IKeyMintDevice / IRemotelyProvisionedComponent
   ▼
Vendor HAL Process (keymint-service-qti / strongbox / soter)
   ├─ Patched *-V3-ndk.so (DT_NEEDED: libvtee_hal_shim.so)
   ├─ libvtee_hal_shim.so (zero libcrypto; links libbinder_ndk + liblog only)
   │     ├─ Strips attestation challenge -> real HW generates keypair + SPKI
   │     └─ Sends SPKI + KeyParameters over AF_VSOCK (CID=10, port=5000)
   ▼
/dev/vhost-vsock ──► Gunyah EL2 Protected VM (crosvm + microdroid_kernel)
                        └─ /init = vtee_guest (OpenSSL 3)
                             ├─ Signs X.509 Key Attestation leaf (OID 1.3.6.1.4.1.11129.2.1.17)
                             ├─ Builds RootOfTrust (verifiedBootKey, deviceLocked=TRUE, VERIFIED)
                             ├─ Optional StrongBox SubCA & VTAK sealing
                             ├─ Optional per-app allowlist & RKP cert[1] patchlist
                             └─ Returns signed certificate chain to HAL shim
```

---

## 3. Hardware & Software Prerequisites

| Component | Requirement | Notes |
| :--- | :--- | :--- |
| Architecture | `arm64-v8a` (`aarch64`) | ARMv8-A+ |
| Android Version | Android 14 – 16 | Requires AVF (`com.android.virt` APEX) |
| Hypervisor | `/dev/gunyah` + `/dev/vhost-vsock` | Default target is Qualcomm SM8650 / SM8750; Pixel/MediaTek require changing `crosvm` to `--hypervisor kvm` (untested) |
| AVF Artifacts | `/apex/com.android.virt/bin/crosvm` & `microdroid_kernel` | Must not be stripped or blocked by OEM bootloader |
| Root Manager | KernelSU / KernelSU Next | Required for vendor file mounting, SELinux patching, and VM launch |
| QTEE Self-Signer | `/vendor/lib64/libkeymasterdeviceutils.so` | Qualcomm only; other SoCs use imported `keybox.xml` |
| `rkpvb2.ko` (optional) | Kernel BTF (`/sys/kernel/btf/vmlinux`) + LKM load permission | Strictly bound to kernel struct offsets and kCFI hashes; optional |

> If your device lacks AVF / Gunyah / KVM, use the companion Host-OS edition (`vtee-host`) instead.

---

## 4. Repository Layout

```text
.
├── 01_el2_vtee/
│   ├── vtee_guest.c            # EL2 VM /init server (X.509/DER attestation, VTAK, Soter, allowlist)
│   ├── vtee_proto.h            # Packed binary RPC protocol v8 (opcodes & structs)
│   ├── libvtee_hal_shim.c      # Zero-libcrypto Vendor HAL Binder interposer
│   ├── km_parcel.h             # AIDL IKeyMintDevice parcel parser/rewriter & X.509 SPKI extractor
│   ├── rkpvb2_der.h            # In-place DER/CBOR RKP cert[1] vb_state patcher
│   ├── vtee_client.c           # AF_VSOCK verifier & controller (ping / attest / shutdown)
│   ├── vtee_provision.c        # Config, keybox.xml, RoT, allowlist & patchlist provisioner
│   ├── vtee_kbinfo.c           # Keybox & RKP CBOR metadata inspector (JSON output)
│   ├── patch_keymint_ndk.py    # ELF64 DT_NEEDED + symbol redirect patcher
│   ├── test_shim_dlopen.c      # Bionic linker64 verification helper
│   └── build.sh                # Compiles binaries, patches vendor libs, packs vtee_initrd.cpio
├── 02_rkpvb2_lkm/
│   ├── rkpvb2.c                # Optional out-of-tree LKM (1-slot / 2-slot HWBP RKP cert[1] verifier helper)
│   ├── rkpvb_sym.c             # Symbol/address helper
│   ├── lkmloader.c             # finit_module / init_module loader
│   ├── build_rkpvb2.sh         # Builds .ko with ZERO_FP_NEON, ZERO_X18, and kCFI verification
│   └── load.sh                 # Safe loader with boot guard
├── 03_rkp_signer/
│   ├── vtee_rkpsign.c          # Standalone RKP keybox.xml signer (libc + libdl only)
│   ├── kmcli.c                 # Qualcomm QTEE KeymasterUtils::send_cmd(0x3122) CLI
│   ├── vtee_ctl.sh             # Unified JSON status & management backend for WebUI/CLI
│   ├── vtee_autorenew_daemon.sh# Periodic RKP expiry watcher (6h check, 12h cooldown)
│   └── build_rkpsign.sh
├── 04_webui_src/               # React 19 + TypeScript + Tailwind CSS v4 + Vite 6 WebUI source
├── 05_ksu_module/              # KernelSU module scripts, sepolicy.rule, and prebuilt webroot/
├── build_all.sh                # Full build orchestrator
└── BUILD_FROM_SCRATCH.md       # Low-level step-by-step build notes
```

---

## 5. Building from Scratch

### Prerequisites (on-device ARM64 Linux/Termux or cross-compile host)
- `clang`, `ld.lld`, `aarch64-linux-android-clang`, `python3`, `cpio`
- OpenSSL 3 headers & `libcrypto.so.3` (depending only on `libc.so` + `libdl.so`)
- `nodejs` + `npm` (only if rebuilding `04_webui_src/`)

### Build Steps
```bash
# 1. Build EL2 guest, host tools, HAL shim, initrd, and RKP signer
bash build_all.sh

# 2. (Optional) Rebuild WebUI
cd 04_webui_src && npm ci && npm run build
```

> Reference baseline in `01_el2_vtee/build.sh` pulls stock vendor libraries from `/vendor/lib64/` (KeyMint V3, RKP V3, Soter V1) and `/odm/bin/hw/` (NXP StrongBox) on a Qualcomm SM8750 Android 16 device. Adjust target paths if your device uses different HAL versions or StrongBox vendors.

---

## 6. Runtime Configuration & CLI

Module files live under `/data/adb/modules/gunyah_vtee/`, persistent runtime state under `/data/adb/gunyah_vtee/`, and credentials under `/data/adb/tricky_store/`:
- `/data/adb/tricky_store/keybox.xml` — TEE ECDSA/RSA keybox
- `/data/adb/tricky_store/strongbox_keybox.xml` — optional dedicated StrongBox keybox
- `/data/adb/tricky_store/boot_key.bin` — 32-byte verifiedBootKey (binary or 64-char hex)
- `/data/adb/tricky_store/boot_hash.bin` — 32-byte verifiedBootHash (falls back to `ro.boot.vbmeta.digest`)
- `/data/adb/tricky_store/security_patch.txt` — patch levels (`all=YYYY-MM-DD`, or `system=`/`vendor=`/`boot=`)

Common control commands:
```bash
CTL=/data/adb/modules/gunyah_vtee/bin/vtee_ctl.sh

$CTL status                        # Full JSON status (VM RTT, keybox metadata, flags, auto-renew)
$CTL reprovision                   # Hot-reload config & keybox into running EL2 VM
$CTL set-allowlist pkg1,pkg2       # Route only listed packages via EL2 VM (ALL = all apps)
$CTL set-hide-sb 1                 # Hide StrongBox (returns HARDWARE_TYPE_UNAVAILABLE)
$CTL set-rkp-pass 0                # Block/allow RKP getHardwareInfo passthrough
$CTL rkp-sign                      # Mint fresh RKP keybox.xml via QTEE (GrapheneOS proxy)
$CTL set-auto-renew 1 2            # Enable auto-renew when <= 2 days remain
```

---

## 7. Porting to Another Device

1. **Hypervisor check**: Verify `/apex/com.android.virt/bin/crosvm`, `/apex/com.android.virt/etc/fs/microdroid_kernel`, `/dev/vhost-vsock`, and `/dev/gunyah` (or `/dev/kvm`).
2. **HAL libraries & service names**: Inspect `ps -AZ` and `/proc/<hal_pid>/maps` on the target device to identify the exact `keymint-V*-ndk.so` / `rkp-V*-ndk.so` files, SELinux domains (`sepolicy.rule`), and `init.svc.*` names (`post-mount.sh`, `service.sh`).
3. **Optional `rkpvb2.ko`**: Never load a `.ko` built for another kernel. Extract exact `struct task_struct` / `binder_transaction` / `cred` offsets from the target device's `/sys/kernel/btf/vmlinux`, verify all 16 kCFI type hashes against kernel symbols, and recompile with `build_rkpvb2.sh`. Skip `rkpvb2` completely if you do not need local RKP `cert[1]` patching.

---

## 8. Troubleshooting

- **Check logs**:
  - Boot & provisioning log: `/data/adb/gunyah_vtee/boot.log`
  - EL2 VM serial output: `/data/adb/gunyah_vtee/vm.log`
  - HAL interposer logcat: `logcat -d -s vtee_hal_shim`
- **Verify shim loaded in HALs**:
  ```bash
  grep libvtee_hal_shim /proc/$(pidof android.hardware.security.keymint-service-qti)/maps
  ```
- **Verify EL2 VM responsiveness**:
  ```bash
  /data/adb/modules/gunyah_vtee/bin/vtee_client ping 10 5000
  ```
- **Clean recovery**: Disable/remove `/data/adb/modules/gunyah_vtee` in KernelSU Manager and reboot; stock `/vendor` libraries are never modified on disk.
