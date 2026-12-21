# gunyah-vtee（EL2 受保护虚拟机版）

[English](README.md) | **简体中文** | [Русский](README_RU.md)

> **免责声明**
> 本项目按原样提供，**不保证**能在你的设备、内核或系统上正常使用。运行高度依赖设备的 Hypervisor（Gunyah / KVM）、AVF 组件、Android KeyMint HAL 版本、厂商 ELF 结构以及内核 ABI。完整源码已全部开源提供，请根据目标机型自行修改与编译。

---

## 1. 项目简介

`gunyah-vtee` 将虚拟 TEE 证明签名服务运行在硬件隔离的 **Gunyah EL2 Protected VM**（`crosvm` + `microdroid_kernel` + 极简 Bionic initramfs）中，Android Vendor KeyMint / RKP / Soter HAL 进程通过 `AF_VSOCK` 与其通信。

核心特性：
- **EL2 硬件级内存隔离**：证明 CA 私钥仅存在于 EL2 虚拟机内存中，普通应用与 Host `/proc` 均无法直接读取。
- **零 `ptrace`、零 Zygisk、零 `keystore2` 注入**：通过对厂商 KeyMint / RKP / Soter NDK 动态库进行静态 ELF `DT_NEEDED` 注入与符号重定向（`AIBinder_Class_define` -> `VTEE_Binder_Cls_defin`），直接在 HAL 进程内拦截。
- **真硬件密钥生成**：普通密钥生成和加解密仍由真实硬件（QTEE / StrongBox）执行；仅在带 Attestation Challenge 时剥离挑战由硬件生成真密钥对，再将 SPKI 与参数发往 EL2 VM 签发叶证书与完整链。
- **高通 QTEE RKP 独立自签与自动续签**：内置纯 C 零外部依赖工具 `vtee_rkpsign` + `kmcli`（调用 QTEE `0x3122`），附带 6 小时巡检 / 12 小时冷却保护的后台续签守护脚本。
- **KernelSU WebUI**：内置 React 19 + TypeScript + Tailwind CSS v4 控制面板，支持运行状态监控、Keybox 切换、补丁日期设置、应用白名单、RKP 签发/续签及可选 `rkpvb2` 控制。

---

## 2. 架构流程

```text
应用 / 系统框架
   │  Binder IPC
   ▼
keystore2（保持原样，不注入）
   │  AIDL IKeyMintDevice / IRemotelyProvisionedComponent
   ▼
Vendor HAL 进程（keymint-service-qti / strongbox / soter）
   ├─ 已修补的 *-V3-ndk.so（DT_NEEDED: libvtee_hal_shim.so）
   ├─ libvtee_hal_shim.so（零 libcrypto，仅依赖 libbinder_ndk + liblog）
   │     ├─ 剥离 attestation challenge -> 真实硬件生成密钥对并提取 SPKI
   │     └─ 通过 AF_VSOCK（CID=10, port=5000）发送 SPKI 与 KeyParameters
   ▼
/dev/vhost-vsock ──► Gunyah EL2 Protected VM（crosvm + microdroid_kernel）
                        └─ /init = vtee_guest（OpenSSL 3）
                             ├─ 签发 X.509 Key Attestation 叶证书（OID 1.3.6.1.4.1.11129.2.1.17）
                             ├─ 写入 RootOfTrust（verifiedBootKey, deviceLocked=TRUE, VERIFIED）
                             ├─ 支持 StrongBox SubCA 与 VTAK 密封
                             ├─ 支持按包名白名单与 RKP cert[1] 补丁名单
                             └─ 返回签名证书链给 HAL Shim
```

---

## 3. 硬件与系统前提

| 项目 | 要求 | 说明 |
| :--- | :--- | :--- |
| CPU 架构 | `arm64-v8a`（`aarch64`） | ARMv8-A 及以上 |
| 系统版本 | Android 14 – 16 | 需要完整 AVF（`com.android.virt` APEX） |
| Hypervisor | `/dev/gunyah` + `/dev/vhost-vsock` | 默认面向高通 SM8650 / SM8750；Pixel/天玑需改 `--hypervisor kvm`（未验证） |
| AVF 组件 | `/apex/com.android.virt/bin/crosvm` 与 `microdroid_kernel` | 不能被厂商 Bootloader/内核阉割 |
| Root 框架 | KernelSU / KernelSU Next | 用于挂载修补后的 `/vendor` 库、注入 SELinux 规则和启动 VM |
| QTEE 自签 | `/vendor/lib64/libkeymasterdeviceutils.so` | 仅高通可用；非高通可手动导入外部 `keybox.xml` |
| `rkpvb2.ko`（可选） | `/sys/kernel/btf/vmlinux` + 内核允许加载模块 | 强绑定内核结构体偏移与 kCFI 哈希，不装不影响 EL2 签名 |

> 如果目标手机没有 AVF / Gunyah / KVM，请改用通用 Host-OS 版本（`vtee-host`）。

---

## 4. 目录结构

```text
.
├── 01_el2_vtee/
│   ├── vtee_guest.c            # EL2 VM /init 服务端（X.509/DER 签发、VTAK、Soter、白名单）
│   ├── vtee_proto.h            # 二进制 RPC 协议 v8 定义
│   ├── libvtee_hal_shim.c      # 零 libcrypto 的 Vendor HAL Binder 拦截库
│   ├── km_parcel.h             # AIDL IKeyMintDevice Parcel 编解码与 X.509 SPKI 提取
│   ├── rkpvb2_der.h            # RKP cert[1] DER/CBOR 原地修补工具头文件
│   ├── vtee_client.c           # AF_VSOCK 探测与测试客户端（ping / attest / shutdown）
│   ├── vtee_provision.c        # 配置、keybox.xml、RoT、白名单/补丁名单下发工具
│   ├── vtee_kbinfo.c           # Keybox 与 RKP CBOR 元数据解析器（JSON 输出）
│   ├── patch_keymint_ndk.py    # ELF64 DT_NEEDED 与符号重定向补丁脚本
│   ├── test_shim_dlopen.c      # Bionic linker64 加载验证工具
│   └── build.sh                # 编译二进制、修补厂商库、打包 vtee_initrd.cpio
├── 02_rkpvb2_lkm/
│   ├── rkpvb2.c                # 可选内核模块（单/双硬件断点 RKP cert[1] 校验辅助）
│   ├── rkpvb_sym.c             # 内核符号解析辅助
│   ├── lkmloader.c             # finit_module / init_module 加载器
│   ├── build_rkpvb2.sh         # 编译并检查 ZERO_FP_NEON / ZERO_X18 / kCFI 哈希
│   └── load.sh                 # 带开机保护标记的安全加载脚本
├── 03_rkp_signer/
│   ├── vtee_rkpsign.c          # 独立 RKP keybox.xml 签发器（仅依赖 libc + libdl）
│   ├── kmcli.c                 # 高通 QTEE KeymasterUtils::send_cmd(0x3122) 封装
│   ├── vtee_ctl.sh             # WebUI/CLI 统一控制脚本
│   ├── vtee_autorenew_daemon.sh# 后台定期检查与自动续签守护脚本（6h 巡检 / 12h 冷却）
│   └── build_rkpsign.sh
├── 04_webui_src/               # React 19 + TypeScript + Tailwind CSS v4 + Vite 6 前端源码
├── 05_ksu_module/              # KernelSU 模块脚本、sepolicy.rule 与预编译 webroot/
├── build_all.sh                # 一键构建脚本
└── BUILD_FROM_SCRATCH.md       # 底层逐项编译参考文档
```

---

## 5. 从零编译

### 编译环境要求
- `clang`、`ld.lld`、`aarch64-linux-android-clang`、`python3`、`cpio`
- OpenSSL 3 头文件及仅依赖 `libc.so` + `libdl.so` 的 `libcrypto.so.3`
- `nodejs` + `npm`（仅重编前端 `04_webui_src/` 时需要）

### 构建命令
```bash
# 1. 编译 EL2 服务端、宿主工具、HAL Shim、initrd 与 RKP 自签工具
bash build_all.sh

# 2. （可选）重编 WebUI 前端
cd 04_webui_src && npm ci && npm run build
```

> `01_el2_vtee/build.sh` 默认参考高通 SM8750 Android 16 路径提取 `/vendor/lib64/` 下的 KeyMint V3、RKP V3、Soter V1 及 `/odm/bin/hw/` 下的 NXP StrongBox。如目标机型版本不同，请修改对应路径与服务名。

---

## 6. 运行配置与常用命令

模块路径位于 `/data/adb/modules/gunyah_vtee/`，状态目录位于 `/data/adb/gunyah_vtee/`，凭据与配置读取自 `/data/adb/tricky_store/`：
- `/data/adb/tricky_store/keybox.xml`：TEE ECDSA/RSA 凭据文件
- `/data/adb/tricky_store/strongbox_keybox.xml`：可选独立 StrongBox 凭据
- `/data/adb/tricky_store/boot_key.bin`：32 字节 `verifiedBootKey`（二进制或 64 位十六进制）
- `/data/adb/tricky_store/boot_hash.bin`：32 字节 `verifiedBootHash`（缺失时回退读取 `ro.boot.vbmeta.digest`）
- `/data/adb/tricky_store/security_patch.txt`：安全补丁日期（如 `all=2026-11-01` 或分别指定 `system`/`vendor`/`boot`）

常用命令：
```bash
CTL=/data/adb/modules/gunyah_vtee/bin/vtee_ctl.sh

$CTL status                        # 输出完整 JSON 状态（VM 延迟、凭据信息、开关、自动续签）
$CTL reprovision                   # 热重载配置与 keybox 到运行中的 EL2 VM
$CTL set-allowlist pkg1,pkg2       # 仅对指定包名走 EL2 签发（ALL 表示全局生效）
$CTL set-hide-sb 1                 # 隐藏 StrongBox（返回 HARDWARE_TYPE_UNAVAILABLE）
$CTL set-rkp-pass 0                # 拦截或放行 RKP getHardwareInfo
$CTL rkp-sign                      # 调用高通 QTEE 签发新 RKP keybox.xml（默认 GrapheneOS 代理）
$CTL set-auto-renew 1 2            # 开启自动续签（剩余 <= 2 天时触发）
```

---

## 7. 移植到其他机型注意事项

1. **检查 Hypervisor 与 AVF**：确认 `/apex/com.android.virt/bin/crosvm`、`microdroid_kernel`、`/dev/vhost-vsock` 以及 `/dev/gunyah`（或 `/dev/kvm`）存在且可用。
2. **适配 HAL 库与服务名**：通过 `ps -AZ` 和 `/proc/<hal_pid>/maps` 查看目标机实际加载的 `keymint-V*-ndk.so` / `rkp-V*-ndk.so`、SELinux 域（更新 `sepolicy.rule`）和 `init.svc.*` 服务名（更新 `post-mount.sh` 与 `service.sh`）。
3. **可选 `rkpvb2.ko`**：切勿将其他内核编译的 `.ko` 直接加载到新内核。必须从目标机 `/sys/kernel/btf/vmlinux` 重新提取结构体偏移并核对 16 个 kCFI 哈希后重编；若不需要过本地检测器的 RKP `orange` 项，可直接跳过此模块。

---

## 8. 排错与恢复

- **查看日志**：
  - 启动与配置日志：`/data/adb/gunyah_vtee/boot.log`
  - EL2 VM 串口日志：`/data/adb/gunyah_vtee/vm.log`
  - HAL 拦截日志：`logcat -d -s vtee_hal_shim`
- **确认 Shim 已注入 HAL**：
  ```bash
  grep libvtee_hal_shim /proc/$(pidof android.hardware.security.keymint-service-qti)/maps
  ```
- **确认 EL2 VM 连通**：
  ```bash
  /data/adb/modules/gunyah_vtee/bin/vtee_client ping 10 5000
  ```
- **安全回退**：系统分区原厂库未被修改，在 KernelSU 停用或删除模块后重启即可完全恢复原状。
