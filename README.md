# gunyah-vtee (EL2 Protected VM Edition)

Hardware-isolated Virtual TEE running inside a Gunyah EL2 Protected VM (`crosvm` + `microdroid_kernel` + `AF_VSOCK`) paired with a zero-`ptrace` Vendor KeyMint / RKP / Soter NDK ELF shim.

## Architecture

- `01_el2_vtee/`: EL2 guest `/init` (`vtee_guest.c`), binary RPC protocol (`vtee_proto.h`), `AF_VSOCK` client & provisioner, zero-`libcrypto` HAL interposer (`libvtee_hal_shim.c`), AIDL KeyMint parcel codec (`km_parcel.h`), ELF patcher (`patch_keymint_ndk.py`).
- `02_rkpvb2_lkm/`: Optional kernel module (`rkpvb2.c`) for RKP `cert[1]` verified-boot metadata patching (requires per-kernel BTF offsets & kCFI hashes).
- `03_rkp_signer/`: Standalone Qualcomm QTEE RKP `keybox.xml` signer (`vtee_rkpsign.c`, `kmcli.c`) + control CLI (`vtee_ctl.sh`) + periodic auto-renewal daemon.
- `04_webui_src/`: React 19 + TypeScript + Tailwind CSS v4 WebUI for KernelSU Manager.
- `05_ksu_module/`: KernelSU module scripts, SELinux policy rules, and prebuilt `webroot/`.

## Requirements

- ARM64 Android 14–16 device with AVF (`/apex/com.android.virt/bin/crosvm`, `microdroid_kernel`), `/dev/vhost-vsock`, and `/dev/gunyah` (or KVM with adapted `crosvm` flags).
- KernelSU / root environment.

See [BUILD_FROM_SCRATCH.md](BUILD_FROM_SCRATCH.md) for full build and deployment instructions.

## Notice / 说明 / Предупреждение

**English:** This project and any prebuilt release modules are provided as-is with no guarantee that they will work properly on your device or ROM. Device compatibility varies across SoCs, kernels, vendor HAL implementations, and Android versions. Full source code is provided so you can inspect, adapt, and rebuild it yourself.

**中文：** 本项目及预编译发行版模块按原样提供，不保证能在你的设备或系统上正常使用（不同芯片、内核、厂商 HAL 及 Android 版本存在差异）。完整源码已全部提供，可按自身机型自行修改与编译。

**Русский:** Данный проект и любые предварительно собранные релизные модули предоставляются «как есть» без каких-либо гарантий корректной работы на вашем устройстве или прошивке. Совместимость зависит от SoC, ядра, реализации vendor HAL и версии Android. Полный исходный код предоставлен — вы можете самостоятельно внести изменения и пересобрать модуль под своё устройство.

