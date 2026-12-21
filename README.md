# gunyah-vtee (EL2 VM Edition)

**English** | [简体中文](README_ZH.md) | [Русский](README_RU.md)

> [!IMPORTANT]
> **Not guaranteed to work out of the box on your device or ROM. Full source code is provided so you can modify and rebuild it yourself.**
> (Depends on AVF, Gunyah/KVM, KeyMint HAL version, vendor ELF layout, and kernel ABI.)

---

## 1. What This Is

`gunyah-vtee` moves a KeyMint attestation certificate signer (`vtee_guest`, using OpenSSL 3) into a Gunyah EL2 VM (`crosvm` + `microdroid_kernel` + minimal initramfs) and talks to it from the vendor KeyMint / RKP / Soter HAL over `AF_VSOCK`.

What it actually does:
- Keeps the signer process and CA key inside the EL2 VM instead of running as a normal Android process.
- Hooks inside the vendor HAL process by adding `libvtee_hal_shim.so` to `DT_NEEDED` and redirecting `AIBinder_Class_define` -> `VTEE_Binder_Cls_defin` (no `ptrace`, no Zygisk, no `keystore2` injection).
- Passes normal key operations through to the stock HAL; when `generateKey` includes an attestation challenge, it strips the challenge so the stock HAL creates the keypair, then extracts the SPKI and asks `vtee_guest` to sign the attestation leaf cert and return the chain.
- Includes `vtee_rkpsign` + `kmcli` for Qualcomm QTEE RKP `keybox.xml` minting (via QTEE command `0x3122`) and a simple periodic auto-renew script.
- Includes a KernelSU Manager WebUI (`04_webui_src/`).

---

## 2. Data Flow

```text
App / Framework
   │  Binder
   ▼
keystore2 (unmodified)
   │  AIDL IKeyMintDevice / IRemotelyProvisionedComponent
   ▼
Vendor HAL (keymint-service-qti / strongbox / soter)
   ├─ Patched *-V3-ndk.so (DT_NEEDED: libvtee_hal_shim.so)
   ├─ libvtee_hal_shim.so (links libbinder_ndk + liblog only)
   │     ├─ Strips attestation challenge -> stock HAL generates keypair + SPKI
   │     └─ Sends SPKI + KeyParameters via AF_VSOCK (CID=10, port=5000)
   ▼
/dev/vhost-vsock ──► Gunyah VM (crosvm + microdroid_kernel)
                        └─ /init = vtee_guest (OpenSSL 3)
                             ├─ Signs X.509 attestation leaf (OID 1.3.6.1.4.1.11129.2.1.17)
                             ├─ Sets RootOfTrust (verifiedBootKey, deviceLocked=TRUE, VERIFIED)
                             ├─ Optional StrongBox SubCA, VTAK, Soter, allowlist, RKP patchlist
                             └─ Returns cert chain to HAL shim
```

---

## 3. Requirements

| Item | Requirement | Notes |
| :--- | :--- | :--- |
| Arch | `arm64-v8a` (`aarch64`) | ARMv8-A+ |
| Android | Android 14 – 16 | Needs AVF (`com.android.virt` APEX) |
| Hypervisor | `/dev/gunyah` + `/dev/vhost-vsock` | Built and tested on Qualcomm SM8750; non-Qualcomm needs `--hypervisor kvm` (untested) |
| AVF files | `/apex/com.android.virt/bin/crosvm` & `microdroid_kernel` | Must exist and be usable on the ROM |
| Root | KernelSU / KernelSU Next | Needed for mounting vendor libs, SELinux rules, and starting `crosvm` |
| QTEE RKP signer | `/vendor/lib64/libkeymasterdeviceutils.so` | Qualcomm only; otherwise put your own `keybox.xml` in `/data/adb/tricky_store/` |
| `rkpvb2.ko` (optional) | `/sys/kernel/btf/vmlinux` + LKM loading | Tied to exact kernel struct offsets and kCFI hashes; skip if not needed |

> If your phone does not have AVF / Gunyah / KVM, check out the Host-OS version (`vtee-host`).

---

## 4. Layout

```text
.
├── 01_el2_vtee/
│   ├── vtee_guest.c            # VM /init signer (X.509/DER attestation, VTAK, Soter, allowlist)
│   ├── vtee_proto.h            # Binary RPC protocol v8
│   ├── libvtee_hal_shim.c      # Vendor HAL Binder shim
│   ├── km_parcel.h             # AIDL IKeyMintDevice parcel parser/rewriter & SPKI extractor
│   ├── rkpvb2_der.h            # In-place DER/CBOR patcher for RKP cert[1]
│   ├── vtee_client.c           # AF_VSOCK test/control client (ping / attest / shutdown)
│   ├── vtee_provision.c        # Sends config, keybox.xml, RoT, allowlist & patchlist
│   ├── vtee_kbinfo.c           # Prints keybox & RKP metadata as JSON
│   ├── patch_keymint_ndk.py    # ELF64 patcher (DT_NEEDED + symbol rename)
│   ├── test_shim_dlopen.c      # linker64 dlopen test helper
│   └── build.sh                # Compiles binaries, patches vendor libs, packs vtee_initrd.cpio
├── 02_rkpvb2_lkm/              # Optional kernel-specific LKM for RKP cert[1]
├── 03_rkp_signer/              # Qualcomm RKP signer (vtee_rkpsign, kmcli), vtee_ctl.sh, auto-renew
├── 04_webui_src/               # React + TypeScript + Tailwind WebUI source
├── 05_ksu_module/              # KSU module scripts, sepolicy.rule, prebuilt webroot/
├── build_all.sh                # Build script
└── BUILD_FROM_SCRATCH.md       # Step-by-step build notes
```

---

## 5. Build

Needs `clang`, `ld.lld`, `aarch64-linux-android-clang`, `python3`, `cpio`, OpenSSL 3 (`libcrypto.so.3`), and optionally `node`/`npm` for the WebUI.

```bash
bash build_all.sh

# Optional: rebuild WebUI
cd 04_webui_src && npm ci && npm run build
```

`01_el2_vtee/build.sh` reads stock KeyMint V3, RKP V3, Soter V1 from `/vendor/lib64/` and NXP StrongBox from `/odm/bin/hw/` (matching an SM8750 Android 16 ROM). Edit those paths if your device differs.

---

## 6. Config & CLI

Module dir: `/data/adb/modules/gunyah_vtee/`  
State dir: `/data/adb/gunyah_vtee/`  
Credentials read from `/data/adb/tricky_store/`:
- `keybox.xml` (and optional `strongbox_keybox.xml`)
- `boot_key.bin` / `boot_hash.bin` (falls back to `ro.boot.vbmeta.digest`)
- `security_patch.txt` (e.g. `all=2026-11-01`, or `system=`/`vendor=`/`boot=`)

```bash
CTL=/data/adb/modules/gunyah_vtee/bin/vtee_ctl.sh

$CTL status                        # JSON status
$CTL reprovision                   # Reload config & keybox into running VM
$CTL set-allowlist pkg1,pkg2       # Limit to specific packages (ALL = all apps)
$CTL set-hide-sb 1                 # Hide StrongBox
$CTL set-rkp-pass 0                # Block/allow RKP getHardwareInfo
$CTL rkp-sign                      # Mint RKP keybox.xml via QTEE
$CTL set-auto-renew 1 2            # Auto-renew when <= 2 days left
```

---

## 7. Porting Notes & Troubleshooting

- **Adapting to another phone**: Check `ps -AZ` and `/proc/<hal_pid>/maps` for your actual `keymint-V*-ndk.so` / `rkp-V*-ndk.so`, SELinux domain names (`sepolicy.rule`), and `init.svc.*` names (`post-mount.sh`, `service.sh`). Do **not** load `rkpvb2.ko` built for another kernel; either re-extract offsets/kCFI hashes from your `/sys/kernel/btf/vmlinux` or skip `rkpvb2` altogether.
- **Logs**: `/data/adb/gunyah_vtee/boot.log`, `/data/adb/gunyah_vtee/vm.log`, `logcat -d -s vtee_hal_shim`.
- **Health check**: `/data/adb/modules/gunyah_vtee/bin/vtee_client ping 10 5000`.
- **Recovery**: Disable or remove the module in KernelSU Manager and reboot. Stock `/vendor` files are not modified on disk.

---

## License

Licensed under the [Mozilla Public License 2.0 (MPL-2.0)](LICENSE) (see [NOTICE](NOTICE)) — modifications to existing files must be shared under MPL-2.0 when distributed, with the source repository link retained; newly added separate files are not affected. Optional kernel module sources under `02_rkpvb2_lkm/` are GPL.

## Contact

- Email: [quadada819919@gmail.com](mailto:quadada819919@gmail.com)
