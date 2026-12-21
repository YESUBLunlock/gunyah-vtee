# gunyah-vtee（EL2 虚拟机版）

[English](README.md) | **简体中文** | [Русский](README_RU.md)

> [!IMPORTANT]
> **不保证能在你的机型或系统上正常使用，但完整源码已全部提供，可以自己修改并重新编译。**
> （受 AVF、Gunyah/KVM、KeyMint HAL 版本、厂商库 ELF 布局和内核 ABI 影响。）

---

## 1. 这是什么

`gunyah-vtee` 把用于签发 KeyMint Attestation 证书的 `vtee_guest`（基于 OpenSSL 3）放进 Gunyah EL2 虚拟机（`crosvm` + `microdroid_kernel` + 极简 initramfs）里跑，厂商 KeyMint / RKP / Soter HAL 进程通过 `AF_VSOCK` 跟它通信。

实际做的事：
- 签名进程和 CA 私钥运行在 EL2 虚拟机里，和普通 Android 用户态进程隔开。
- 拦截放在厂商 HAL 进程里做：给目标 `*-ndk.so` 的 `DT_NEEDED` 加上 `libvtee_hal_shim.so`，并把 `AIBinder_Class_define` 改指向 `VTEE_Binder_Cls_defin`（不用 `ptrace`，不用 Zygisk，不改 `keystore2`）。
- 普通密钥操作直接走原厂 HAL；只在 `generateKey` 带 attestation challenge 时，先去掉 challenge 让原厂 HAL 生成密钥对，提取 SPKI 后交给 `vtee_guest` 签叶证书并拼回证书链。
- 附带高通 QTEE RKP `keybox.xml` 自签工具（`vtee_rkpsign` + `kmcli`，调用 QTEE `0x3122`）和定时续签脚本。
- 附带 KernelSU Manager 用的 WebUI（`04_webui_src/`）。

---

## 2. 调用流程

```text
应用 / 框架
   │  Binder
   ▼
keystore2（不改动）
   │  AIDL IKeyMintDevice / IRemotelyProvisionedComponent
   ▼
厂商 HAL 进程（keymint-service-qti / strongbox / soter）
   ├─ 改过的 *-V3-ndk.so（DT_NEEDED: libvtee_hal_shim.so）
   ├─ libvtee_hal_shim.so（只链接 libbinder_ndk + liblog）
   │     ├─ 剥掉 attestation challenge -> 原厂 HAL 生成密钥对并取 SPKI
   │     └─ 通过 AF_VSOCK（CID=10, port=5000）把 SPKI 和参数发给虚拟机
   ▼
/dev/vhost-vsock ──► Gunyah 虚拟机（crosvm + microdroid_kernel）
                        └─ /init = vtee_guest（OpenSSL 3）
                             ├─ 签发 X.509 Attestation 叶证书（OID 1.3.6.1.4.1.11129.2.1.17）
                             ├─ 写入 RootOfTrust（verifiedBootKey, deviceLocked=TRUE, VERIFIED）
                             ├─ 可选 StrongBox SubCA、VTAK、Soter、白名单、RKP cert[1] 补丁名单
                             └─ 把证书链返回给 HAL shim
```

---

## 3. 运行前提

| 项目 | 要求 | 备注 |
| :--- | :--- | :--- |
| 架构 | `arm64-v8a`（`aarch64`） | ARMv8-A 及以上 |
| 系统 | Android 14 – 16 | 需要系统带 AVF（`com.android.virt` APEX） |
| 虚拟化接口 | `/dev/gunyah` + `/dev/vhost-vsock` | 基于高通 SM8750 测试；非高通需要改 `--hypervisor kvm`（未测） |
| AVF 文件 | `/apex/com.android.virt/bin/crosvm` 和 `microdroid_kernel` | 不能被 ROM 精简或禁掉 |
| Root | KernelSU / KernelSU Next | 挂载 `/vendor` 文件、补 SELinux 规则和启动 `crosvm` 用 |
| QTEE 自签 | `/vendor/lib64/libkeymasterdeviceutils.so` | 仅高通可用；其他平台直接放现成 `keybox.xml` 到 `/data/adb/tricky_store/` |
| `rkpvb2.ko`（可选） | `/sys/kernel/btf/vmlinux` + 允许加载模块 | 绑定内核结构体偏移和 kCFI 哈希，不需要可直接跳过 |

> 如果手机没有 AVF / Gunyah / KVM，直接用 Host-OS 版（`vtee-host`）就行。

---

## 4. 目录结构

```text
.
├── 01_el2_vtee/
│   ├── vtee_guest.c            # 虚拟机 /init 签名服务（X.509/DER、VTAK、Soter、白名单）
│   ├── vtee_proto.h            # 二进制 RPC 协议 v8
│   ├── libvtee_hal_shim.c      # 厂商 HAL Binder 拦截库
│   ├── km_parcel.h             # AIDL IKeyMintDevice Parcel 解析/重写与 SPKI 提取
│   ├── rkpvb2_der.h            # RKP cert[1] DER/CBOR 原地修补
│   ├── vtee_client.c           # AF_VSOCK 测试与控制客户端（ping / attest / shutdown）
│   ├── vtee_provision.c        # 下发配置、keybox.xml、RoT、白名单与补丁名单
│   ├── vtee_kbinfo.c           # 解析 keybox 与 RKP 元数据（JSON）
│   ├── patch_keymint_ndk.py    # ELF64 补丁脚本（DT_NEEDED + 符号改名）
│   ├── test_shim_dlopen.c      # linker64 dlopen 测试工具
│   └── build.sh                # 编译、打补丁、打包 vtee_initrd.cpio
├── 02_rkpvb2_lkm/              # 可选内核模块源码（按内核适配）
├── 03_rkp_signer/              # 高通 RKP 自签（vtee_rkpsign、kmcli）、vtee_ctl.sh、自动续签脚本
├── 04_webui_src/               # React + TypeScript + Tailwind WebUI 源码
├── 05_ksu_module/              # KSU 模块脚本、sepolicy.rule 与编译好的 webroot/
├── build_all.sh                # 构建脚本
└── BUILD_FROM_SCRATCH.md       # 逐项编译记录
```

---

## 5. 编译

需要 `clang`、`ld.lld`、`aarch64-linux-android-clang`、`python3`、`cpio`、OpenSSL 3（`libcrypto.so.3`）；如果改前端还需要 `node`/`npm`。

```bash
bash build_all.sh

# 可选：重编 WebUI
cd 04_webui_src && npm ci && npm run build
```

`01_el2_vtee/build.sh` 默认按高通 SM8750 Android 16 的路径从 `/vendor/lib64/` 取 KeyMint V3、RKP V3、Soter V1，从 `/odm/bin/hw/` 取 NXP StrongBox；换其他机型需要改里面的路径。

---

## 6. 配置与命令

模块目录：`/data/adb/modules/gunyah_vtee/`  
状态目录：`/data/adb/gunyah_vtee/`  
凭据目录：`/data/adb/tricky_store/`（读取 `keybox.xml`、可选 `strongbox_keybox.xml`、`boot_key.bin`、`boot_hash.bin`、`security_patch.txt`）

```bash
CTL=/data/adb/modules/gunyah_vtee/bin/vtee_ctl.sh

$CTL status                        # 查看状态 JSON
$CTL reprovision                   # 热重载配置和 keybox 到虚拟机
$CTL set-allowlist pkg1,pkg2       # 仅对指定包名生效（ALL 表示全部）
$CTL set-hide-sb 1                 # 隐藏 StrongBox
$CTL set-rkp-pass 0                # 拦截/放行 RKP getHardwareInfo
$CTL rkp-sign                      # 调高通 QTEE 自签 RKP keybox.xml
$CTL set-auto-renew 1 2            # 剩余 <= 2 天自动续签
```

---

## 7. 换机适配与排错

- **换机型**：先用 `ps -AZ` 和 `/proc/<hal_pid>/maps` 看目标机实际加载的 `keymint-V*-ndk.so` / `rkp-V*-ndk.so`、SELinux 域（改 `sepolicy.rule`）和 `init.svc.*` 服务名（改 `post-mount.sh` / `service.sh`）。不要直接加载别的内核编出来的 `rkpvb2.ko`，要么按目标机 `/sys/kernel/btf/vmlinux` 重算偏移和 kCFI 哈希重编，要么直接不装。
- **日志**：`/data/adb/gunyah_vtee/boot.log`、`/data/adb/gunyah_vtee/vm.log`、`logcat -d -s vtee_hal_shim`。
- **连通测试**：`/data/adb/modules/gunyah_vtee/bin/vtee_client ping 10 5000`。
- **回退**：系统分区原厂库没被直接改写，在 KernelSU 停用或卸载模块后重启就能恢复。

---

## 开源协议

本项目采用 [Mozilla Public License 2.0 (MPL-2.0)](LICENSE)（详见 [NOTICE](NOTICE)），允许二改与分发：对原有文件的修改在分发时需按 MPL-2.0 公开并保留源仓库出处链接，独立新增文件不受传染。`02_rkpvb2_lkm/` 下的可选内核模块源码遵循 GPL。

## 联系方式

- 邮箱：[quadada819919@gmail.com](mailto:quadada819919@gmail.com)
