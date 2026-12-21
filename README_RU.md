# gunyah-vtee (версия в ВМ EL2)

[English](README.md) | [简体中文](README_ZH.md) | **Русский**

> [!IMPORTANT]
> **Нет гарантии, что это заработает на вашем устройстве или прошивке, но весь исходный код предоставлен — вы можете сами его изменить и пересобрать.**
> (Зависит от наличия AVF, Gunyah/KVM, версии KeyMint HAL, структуры vendor ELF и ABI ядра.)

---

## 1. Что это

`gunyah-vtee` запускает службу подписи сертификатов аттестации KeyMint (`vtee_guest` на OpenSSL 3) внутри виртуальной машины Gunyah EL2 (`crosvm` + `microdroid_kernel` + минимальный initramfs) и связывает её с vendor-процессами KeyMint / RKP / Soter HAL через `AF_VSOCK`.

Что делает:
- Держит процесс подписи и приватный ключ CA внутри ВМ EL2, отдельно от обычных процессов Android.
- Перехватывает вызовы внутри самого процесса vendor HAL: добавляет `libvtee_hal_shim.so` в `DT_NEEDED` нужной `*-ndk.so` и перенаправляет `AIBinder_Class_define` -> `VTEE_Binder_Cls_defin` (без `ptrace`, без Zygisk, без правки `keystore2`).
- Обычные операции с ключами пропускает в штатный HAL; при наличии attestation challenge в `generateKey` убирает challenge, даёт штатному HAL создать пару ключей, извлекает SPKI и запрашивает подпись листового сертификата и цепочки у `vtee_guest`.
- Включает `vtee_rkpsign` + `kmcli` для выпуска RKP `keybox.xml` через Qualcomm QTEE (`0x3122`) и фоновый скрипт автопродления.
- Включает WebUI для KernelSU Manager (`04_webui_src/`).

---

## 2. Схема работы

```text
Приложение / Framework
   │  Binder
   ▼
keystore2 (без изменений)
   │  AIDL IKeyMintDevice / IRemotelyProvisionedComponent
   ▼
Vendor HAL (keymint-service-qti / strongbox / soter)
   ├─ Пропатченная *-V3-ndk.so (DT_NEEDED: libvtee_hal_shim.so)
   ├─ libvtee_hal_shim.so (только libbinder_ndk + liblog)
   │     ├─ Убирает challenge -> штатный HAL создаёт ключи и SPKI
   │     └─ Отправляет SPKI и KeyParameters через AF_VSOCK (CID=10, port=5000)
   ▼
/dev/vhost-vsock ──► Gunyah ВМ (crosvm + microdroid_kernel)
                        └─ /init = vtee_guest (OpenSSL 3)
                             ├─ Подписывает лист X.509 (OID 1.3.6.1.4.1.11129.2.1.17)
                             ├─ Записывает RootOfTrust (verifiedBootKey, deviceLocked=TRUE, VERIFIED)
                             ├─ Опционально StrongBox SubCA, VTAK, Soter, allowlist, RKP patchlist
                             └─ Возвращает цепочку сертификатов обратно в HAL shim
```

---

## 3. Требования

| Параметр | Требование | Примечание |
| :--- | :--- | :--- |
| Архитектура | `arm64-v8a` (`aarch64`) | ARMv8-A+ |
| Android | Android 14 – 16 | Нужен AVF (`com.android.virt` APEX) |
| Гипервизор | `/dev/gunyah` + `/dev/vhost-vsock` | Проверено на Qualcomm SM8750; на других SoC нужен `--hypervisor kvm` (не проверено) |
| Файлы AVF | `/apex/com.android.virt/bin/crosvm` и `microdroid_kernel` | Должны присутствовать и запускаться в прошивке |
| Root | KernelSU / KernelSU Next | Для монтирования `/vendor`, SELinux-правил и запуска `crosvm` |
| Выпуск RKP QTEE | `/vendor/lib64/libkeymasterdeviceutils.so` | Только Qualcomm; иначе используйте внешний `keybox.xml` в `/data/adb/tricky_store/` |
| `rkpvb2.ko` (опц.) | `/sys/kernel/btf/vmlinux` + загрузка LKM | Привязан к смещениям структур и хешам kCFI ядра; можно не использовать |

> Если на устройстве нет AVF / Gunyah / KVM, используйте Host-OS версию (`vtee-host`).

---

## 4. Структура

```text
.
├── 01_el2_vtee/
│   ├── vtee_guest.c            # Сервер /init в ВМ (X.509/DER, VTAK, Soter, allowlist)
│   ├── vtee_proto.h            # Бинарный протокол RPC v8
│   ├── libvtee_hal_shim.c      # Перехватчик Binder для vendor HAL
│   ├── km_parcel.h             # Разбор/перезапись AIDL IKeyMintDevice и извлечение SPKI
│   ├── rkpvb2_der.h            # Патч DER/CBOR для RKP cert[1]
│   ├── vtee_client.c           # Клиент AF_VSOCK (ping / attest / shutdown)
│   ├── vtee_provision.c        # Отправка конфига, keybox.xml, RoT и списков
│   ├── vtee_kbinfo.c           # Вывод метаданных keybox и RKP в JSON
│   ├── patch_keymint_ndk.py    # ELF64-патчер (DT_NEEDED + переименование символа)
│   ├── test_shim_dlopen.c      # Проверка загрузки через linker64
│   └── build.sh                # Сборка, патч библиотек, упаковка vtee_initrd.cpio
├── 02_rkpvb2_lkm/              # Опциональный LKM-модуль под конкретное ядро
├── 03_rkp_signer/              # Выпуск RKP для Qualcomm (vtee_rkpsign, kmcli), vtee_ctl.sh, автопродление
├── 04_webui_src/               # Исходники WebUI (React + TypeScript + Tailwind)
├── 05_ksu_module/              # Скрипты KSU-модуля, sepolicy.rule, собранный webroot/
├── build_all.sh                # Скрипт сборки
└── BUILD_FROM_SCRATCH.md       # Пошаговые заметки по сборке
```

---

## 5. Сборка

Нужны `clang`, `ld.lld`, `aarch64-linux-android-clang`, `python3`, `cpio`, OpenSSL 3 (`libcrypto.so.3`) и при необходимости `node`/`npm` для WebUI.

```bash
bash build_all.sh

# Опционально: пересобрать WebUI
cd 04_webui_src && npm ci && npm run build
```

В `01_el2_vtee/build.sh` по умолчанию прописаны пути от SM8750 Android 16 (`/vendor/lib64/` для KeyMint V3 / RKP V3 / Soter V1 и `/odm/bin/hw/` для NXP StrongBox). Для другого устройства скорректируйте их.

---

## 6. Настройка и CLI

Каталог модуля: `/data/adb/modules/gunyah_vtee/`  
Состояние: `/data/adb/gunyah_vtee/`  
Файлы ключей и патчей берутся из `/data/adb/tricky_store/` (`keybox.xml`, опционально `strongbox_keybox.xml`, `boot_key.bin`, `boot_hash.bin`, `security_patch.txt`).

```bash
CTL=/data/adb/modules/gunyah_vtee/bin/vtee_ctl.sh

$CTL status                        # Статус в JSON
$CTL reprovision                   # Перезагрузить конфиг и keybox в ВМ
$CTL set-allowlist pkg1,pkg2       # Включить только для выбранных пакетов (ALL = все)
$CTL set-hide-sb 1                 # Скрыть StrongBox
$CTL set-rkp-pass 0                # Блокировать/пропускать RKP getHardwareInfo
$CTL rkp-sign                      # Выпустить RKP keybox.xml через QTEE
$CTL set-auto-renew 1 2            # Автопродление за <= 2 дня до истечения
```

---

## 7. Портирование и диагностика

- **Другое устройство**: через `ps -AZ` и `/proc/<hal_pid>/maps` посмотрите ваши `keymint-V*-ndk.so` / `rkp-V*-ndk.so`, домены SELinux (`sepolicy.rule`) и имена `init.svc.*` (`post-mount.sh`, `service.sh`). Не загружайте чужой `rkpvb2.ko` — либо пересоберите под свой `/sys/kernel/btf/vmlinux`, либо вообще не используйте его.
- **Логи**: `/data/adb/gunyah_vtee/boot.log`, `/data/adb/gunyah_vtee/vm.log`, `logcat -d -s vtee_hal_shim`.
- **Проверка**: `/data/adb/modules/gunyah_vtee/bin/vtee_client ping 10 5000`.
- **Откат**: отключите или удалите модуль в KernelSU Manager и перезагрузитесь; оригиналы в `/vendor` на диске не изменяются.

---

## Лицензия

Проект распространяется под лицензией [Mozilla Public License 2.0 (MPL-2.0)](LICENSE) (см. [NOTICE](NOTICE)) — при распространении правки в исходных файлах должны публиковаться под MPL-2.0 с сохранением ссылки на исходный репозиторий (новые отдельные файлы не затрагиваются). Опциональный модуль ядра в `02_rkpvb2_lkm/` — GPL.

## Контакты

- Email: [quadada819919@gmail.com](mailto:quadada819919@gmail.com)
