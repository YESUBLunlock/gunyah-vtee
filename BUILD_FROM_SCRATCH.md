# gunyah_vtee 从零到运行完整原理与构建指南

本文档完整说明 `gunyah_vtee` 整条技术链是如何从 Android 原厂环境一步步构建出来的，覆盖 **EL2 Gunyah 受保护虚拟机（pVM）**、**KeyMint/RKP/Soter HAL 无感劫持**、**`rkpvb2.ko` 1-Slot 内核模块**、**独立 RKP 签发与自动续签**、**React WebUI** 以及 **属性/SUSFS 对齐**。

---

## 一、整条架构如何工作（全链路数据流）

```text
App / 检测器 / Play Integrity (GMS)
  │  Android Keystore API (generateKey / attestKey / sign)
  ▼
keystore2 (系统守护进程，全程不修改、不注入、不重启)
  │  Binder IPC -> android.hardware.security.keymint.IKeyMintDevice/default
  ▼
android.hardware.security.keymint-service-qti (原厂 Vendor HAL)
  ├─ [静态 ELF 修补] patch_keymint_ndk.py 修改原厂 *-V3-ndk.so：
  │     1. 在 .dynstr / LOAD[1] 末尾空隙追加 "libvtee_hal_shim.so\0"
  │     2. 重定位 .dynamic 至 LOAD[3] RELRO 空隙，在头部插入 DT_NEEDED(libvtee_hal_shim.so)
  │     3. 将 AIBinder_Class_define 符号改名为 VTEE_Binder_Cls_defin (versym=VER_NDX_GLOBAL)
  ▼
libvtee_hal_shim.so (零 libcrypto 依赖，仅连 libbinder_ndk + liblog)
  ├─ 拦截 HAL 注册的 AIBinder_Class onTransact 回调
  ├─ 根据 allowlist / rkp_passthrough 策略决定：
  │     • 豁免/透传请求 -> 直接转发给原厂 QTEE onTransact
  │     • 接管请求       -> 通过 AF_VSOCK (CID=10, PORT=5000) 发送给 EL2 虚拟机
  ▼
┌───────────────────────────────────────────────────────────────────────────┐
│ Gunyah EL2 Protected VM (pVM) — 硬件 Hypervisor 内存隔离                  │
│  • 宿主机进程：/apex/com.android.virt/bin/crosvm                          │
│      --hypervisor gunyah --protected-vm-without-firmware                  │
│      --mem 128 --cpus 1 --vsock cid=10,device=/dev/vhost-vsock            │
│  • 客户机内核：Android AVF 原生 /apex/com.android.virt/etc/fs/microdroid_kernel │
│  • 客户机镜像：极简 6 文件 vtee_initrd.cpio                                │
│      ./init (= vtee_guest) + linker64 + libc/libdl/libm + libcrypto.so.3  │
│  • 核心职责 (vtee_guest.c)：                                              │
│      1. 在 EL2 内存保存 keybox.xml 私钥、证书链、Root of Trust、补丁日期   │
│      2. 生成/签发符合 KeyMint v3 规范的 X.509 Attestation 叶子证书与链     │
│      3. 针对 patchlist 中的检测器包名，按需将 cert[1] CBOR OID .30 中的    │
│         vb_state "orange" 改写为 "green" (rkpvb2_der.h)                   │
└───────────────────────────────────────────────────────────────────────────┘
  │
  ▼ (仅当目标进程在 rkpvb2 名单内且校验被改写的 cert[1] 签名时)
rkpvb2.ko (ARM64 裸机编译 LKM，仅占 1 个硬件执行断点槽位)
  ├─ 监听 Binder 事务：检测到名单 UID 与 keystore2 交互后，开启 2 秒按需时间窗
  ├─ 仅在时间窗内对目标进程的 libcrypto.so!ECDSA_verify 武装 1 个 HW_BREAKPOINT_X
  ├─ 断点命中时比对 ECDSA 签名 DER 字节与预下发的 sig_hex（来自 keybox cert[1]）
  ├─ 精确匹配则将返回值置 1（放行）并跳过函数；其余所有签名校验原样执行
  └─ 2 秒后自动卸载硬件断点，日常运行 armed_now=0（零常驻断点、零侧信道开销）

独立后台链：RKP 自动续签
  vtee_autorenew_daemon.sh (每 6h 检查) -> vtee_ctl.sh auto-renew-check
  -> (剩余天数 <= 阈值 且 超过 12h 冷却 且 已联网 且 为 RKP 凭据)
  -> vtee_rkpsign (系统 libcrypto.so 生成 P-256 -> fetchEekChain -> kmcli 0x3122 QTEE 签 CSR -> signCertificates)
  -> 校验公钥匹配 -> 备份旧 keybox.xml -> 原子替换 -> vtee_provision 热重载 EL2 VM + 同步 rkpvb2 sig_hex
```

---

## 二、虚拟机的由来（为什么不需要编译内核）

很多人以为 EL2 虚拟机要自己编一整套 Linux 内核和 BusyBox 镜像，实际上本方案直接复用了 Android 15/16 AVF（Android Virtualization Framework）自带组件：

1. **Hypervisor 与 VMM**：高通 SM8750 硬件内置 Gunyah EL2 Hypervisor，Android `/apex/com.android.virt/bin/crosvm` 原生支持 `--hypervisor gunyah --protected-vm-without-firmware`。
2. **Guest 内核**：直接使用系统自带 `/apex/com.android.virt/etc/fs/microdroid_kernel`（已原生编译 `vsock`、`virtio-console`、`gunyah` 驱动）。
3. **Guest Initramfs（`vtee_initrd.cpio`）**：由 `01_el2_vtee/build.sh` 第 95–108 行现打而成，仅包含 **6 个文件**：
   - `./init`：编译后的 `vtee_guest`（PID 1，挂载 `/dev`/`/proc`/`/sys` 后直接监听 `AF_VSOCK` `VMADDR_CID_ANY:5000`）
   - `./system/bin/linker64`：取自 `/apex/com.android.runtime/bin/linker64`
   - `./system/lib64/libc.so`、`libdl.so`、`libm.so`：取自 `/apex/com.android.runtime/lib64/bionic/`
   - `./system/lib64/libcrypto.so.3`：取自 OpenSSL 3 库
4. **启动方式**：见 `05_ksu_module/service.sh`，开机后由 `crosvm` 拉起 128MB 单核 pVM，等待 `vtee_client ping 10 5000` 通后，调用 `vtee_provision` 通过 VSOCK 将 `keybox.xml`、`boot_key.bin`、`boot_hash.bin`、`security_patch.txt`、`allowlist.txt` 注入 EL2 内存。

---

## 三、从零完整编译步骤（需 ARM64 Android + clang / lld / python3 / nodejs）

### 环境准备
```bash
export PREFIX="${PREFIX:-$HOME/usr}"
export TMPDIR="$PREFIX/tmp"
export PATH="$PREFIX/bin:$HOME/runtime/bin:$HOME/.local/bin:$PATH"
# 需要：clang、ld.lld、llvm-objdump、llvm-readelf、python3、nodejs、openssl3 (libcrypto.so.3 + headers)
```

### Step 1：编译 EL2 虚拟机、HAL Shim 与 Initrd (`01_el2_vtee/`)
```bash
cd 01_el2_vtee
bash build.sh
# 额外编译凭据解析器 vtee_kbinfo
clang -O2 -march=armv8-a -Wall -Wextra vtee_kbinfo.c -ldl -o build/vtee_kbinfo
```
产出：
- `build/vtee_guest` -> 打包进 `build/vtee_initrd.cpio`（`./init`）
- `build/vtee_client`、`build/vtee_provision`、`build/vtee_kbinfo`
- `build/libvtee_hal_shim.so`
- `build/android.hardware.security.keymint-V3-ndk.so`（已注入 `DT_NEEDED` + 符号改名）
- `build/android.hardware.security.rkp-V3-ndk.so`
- `build/vendor.qti.hardware.soter-V1-ndk.so`
- `build/strongbox-nxp.patched`（将 `AServiceManager_addService` 重定向至 `VTEE_SrvMgr_addService____`）

### Step 2：编译 `rkpvb2.ko` 内核模块与辅助工具 (`02_rkpvb2_lkm/`)
> **注意**：`rkpvb2.c` 顶部的 `OFF_TASK_*` / `OFF_BTX_*` 结构体偏移与 16 个 kCFI Hash 是针对 `6.6.89-android15-8-o-4k` 的 `/sys/kernel/btf/vmlinux` 提取的；若移植到其他内核版本，需从目标机 `/sys/kernel/btf/vmlinux` 重新核对结构体偏移与 kCFI Hash。

```bash
cd 02_rkpvb2_lkm
bash build_rkpvb2.sh
```
脚本会自动完成：
1. 以裸机内核模块参数编译 `rkpvb2.c`（`-ffreestanding -mgeneral-regs-only -ffixed-x18 -mbranch-protection=pac-ret -fsanitize=kcfi`）并用 `ld.lld -r -T module.lds` 链接为 `rkpvb2.ko`
2. 自动反汇编验证 **ZERO FP/NEON 指令** 与 **ZERO `x18` 寄存器使用**
3. 自动逐字节核验 **16 个回调函数的 kCFI Hash**
4. 编译 `rkpvb_sym`（动态解析 `zygote64` 内存中 `libcrypto.so!ECDSA_verify` 地址）与 `lkmloader`（自动匹配 `vermagic` 并调用 `init_module`）

### Step 3：编译独立 RKP 签发器 (`03_rkp_signer/`)
```bash
cd 03_rkp_signer
bash build_rkpsign.sh
```
产出：
- `build/vtee_rkpsign`（仅连 `libc.so` + `libdl.so`，编译后自动跑 `--selftest` 离线校验 P-256 密钥对、CBOR、DER、XML 与 Base64url）
- `build/kmcli`（封装 `/vendor/lib64/libkeymasterdeviceutils.so` `KeymasterUtils::send_cmd`）

### Step 4：编译 React 19 + Tailwind v4 WebUI (`04_webui_src/`)
```bash
cd 04_webui_src
npm install
npm run build
# 产出在 dist/（index.html + assets/*.js + assets/*.css + assets/*.woff2）
```

### Step 5：组装完整 KernelSU 模块 (`05_ksu_module/`)
将上述编译产物复制到模块目录：
```text
/data/adb/modules/gunyah_vtee/
├── module.prop, post-fs-data.sh, post-mount.sh, service.sh, boot-completed.sh, sepolicy.rule, uninstall.sh
├── bin/
│   ├── vtee_initrd.cpio, vtee_client, vtee_provision, vtee_kbinfo
│   ├── vtee_rkpsign, kmcli, strongbox-nxp.patched
│   ├── vtee_ctl.sh, vtee_autorenew_daemon.sh
├── lib64/
│   └── libcrypto.so.3
├── vendor/lib64/
│   ├── libvtee_hal_shim.so
│   ├── android.hardware.security.keymint-V3-ndk.so
│   ├── android.hardware.security.rkp-V3-ndk.so
│   └── vendor.qti.hardware.soter-V1-ndk.so
├── rkpvb2/
│   ├── rkpvb2.ko, rkpvb_sym, lkmloader, load.sh
└── webroot/
    └── (04_webui_src/dist/*)
```

### Step 6：放置运行期配置与配套脚本 (`06_companion_boot_scripts/`)
- 将 `/data/adb/tricky_store/keybox.xml`（或用 `vtee_ctl.sh rkp-sign` 现场签发）与 `/data/adb/tricky_store/security_patch.txt` 就位。
- 按需部署 `06_companion_boot_scripts/` 中的 `50_attest_model.sh`、`55_security_patch.sh`、`56_build_date_align.sh` 至 `/data/adb/post-fs-data.d/`，以及 `susfs4ksu` 脚本对齐 `uname -v` 与敏感路径隐藏。
- 重启后验证：
  ```bash
  /data/adb/modules/gunyah_vtee/bin/vtee_client ping 10 5000
  /data/adb/modules/gunyah_vtee/bin/vtee_ctl.sh status
  ```

---

## 四、一键全量编译脚本

根目录提供 `build_all.sh`，可按顺序一键执行 Step 1–4 并把全部编译产物汇总到 `./out_module/` 以便核对或打包。
