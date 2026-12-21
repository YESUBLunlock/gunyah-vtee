# gunyah-vtee (версия на базе защищённой ВМ EL2)

[English](README.md) | [简体中文](README_ZH.md) | **Русский**

> **Предупреждение**
> Данный проект предоставляется **«как есть»**, без каких-либо гарантий корректной работы на вашем устройстве, ядре или прошивке. Совместимость сильно зависит от поддержки гипервизора SoC (Gunyah / KVM), наличия AVF, версии Android KeyMint HAL, структуры vendor-библиотек ELF и ABI ядра. Полный исходный код предоставлен — вы можете изучить, изменить и пересобрать любой компонент под своё устройство.

---

## 1. Обзор

`gunyah-vtee` запускает службу подписи сертификатов аттестации Virtual TEE внутри аппаратно изолированной **защищённой виртуальной машины Gunyah EL2** (`crosvm` + `microdroid_kernel` + минимальный Bionic initramfs), взаимодействуя с Vendor KeyMint / RKP / Soter HAL через `AF_VSOCK`.

Ключевые особенности:
- **Аппаратная изоляция EL2**: приватные ключи CA аттестации хранятся исключительно в изолированной памяти гостевой ВМ EL2 и недоступны из обычного пространства пользователя Android и `/proc` хоста.
- **Без `ptrace`, без Zygisk, без инъекции в `keystore2`**: перехват выполняется внутри процессов Vendor KeyMint / StrongBox / Soter HAL посредством статической инъекции `DT_NEEDED` в ELF и перенаправления символа (`AIBinder_Class_define` -> `VTEE_Binder_Cls_defin`).
- **Реальная аппаратная генерация ключей**: обычные ключи и криптооперации продолжают выполняться в реальном аппаратном TEE (QTEE / StrongBox); в EL2 ВМ делегируется только подпись листового сертификата аттестации и опциональные операции VTAK / Soter.
- **Автономный выпуск и автопродление RKP (Qualcomm QTEE)**: включает независимые C-утилиты (`vtee_rkpsign` + `kmcli`) для выпуска RKP `keybox.xml` через команду QTEE `0x3122` и фоновый демон продления с защитой квоты UDS.
- **WebUI для KernelSU Manager**: интерфейс на React 19 + TypeScript + Tailwind CSS v4 для просмотра состояния, смены keybox, настройки дат патчей, списка приложений, продления RKP и управления опциональным `rkpvb2`.

---

## 2. Архитектура

```text
Приложение / Android Framework
   │  Binder IPC
   ▼
keystore2 (не модифицируется и не инъектируется)
   │  AIDL IKeyMintDevice / IRemotelyProvisionedComponent
   ▼
Процесс Vendor HAL (keymint-service-qti / strongbox / soter)
   ├─ Пропатченная *-V3-ndk.so (DT_NEEDED: libvtee_hal_shim.so)
   ├─ libvtee_hal_shim.so (без libcrypto; только libbinder_ndk + liblog)
   │     ├─ Удаляет challenge -> реальный TEE генерирует пару ключей и SPKI
   │     └─ Передаёт SPKI и KeyParameters через AF_VSOCK (CID=10, port=5000)
   ▼
/dev/vhost-vsock ──► Gunyah EL2 Protected VM (crosvm + microdroid_kernel)
                        └─ /init = vtee_guest (OpenSSL 3)
                             ├─ Подписывает лист X.509 Key Attestation (OID 1.3.6.1.4.1.11129.2.1.17)
                             ├─ Формирует RootOfTrust (verifiedBootKey, deviceLocked=TRUE, VERIFIED)
                             ├─ Опциональный StrongBox SubCA и запечатывание VTAK
                             ├─ Опциональный белый список приложений и patchlist для RKP cert[1]
                             └─ Возвращает цепочку сертификатов обратно в HAL shim
```

---

## 3. Аппаратные и системные требования

| Компонент | Требование | Примечание |
| :--- | :--- | :--- |
| Архитектура | `arm64-v8a` (`aarch64`) | ARMv8-A и выше |
| Версия Android | Android 14 – 16 | Требуется AVF (`com.android.virt` APEX) |
| Гипервизор | `/dev/gunyah` + `/dev/vhost-vsock` | По умолчанию Qualcomm SM8650 / SM8750; для Pixel/MediaTek нужен `--hypervisor kvm` (не проверено) |
| Компоненты AVF | `/apex/com.android.virt/bin/crosvm` и `microdroid_kernel` | Не должны быть отключены загрузчиком/OEM |
| Root-менеджер | KernelSU / KernelSU Next | Для монтирования `/vendor`, SELinux-правил и запуска ВМ |
| Выпуск RKP QTEE | `/vendor/lib64/libkeymasterdeviceutils.so` | Только Qualcomm; на других SoC используется внешний `keybox.xml` |
| `rkpvb2.ko` (опц.) | `/sys/kernel/btf/vmlinux` + загрузка LKM | Жёстко привязан к смещениям структур и kCFI-хешам ядра; необязателен |

> Если на вашем устройстве нет AVF / Gunyah / KVM, используйте универсальную Host-OS версию (`vtee-host`).

---

## 4. Структура репозитория

```text
.
├── 01_el2_vtee/
│   ├── vtee_guest.c            # Сервер /init внутри EL2 ВМ (X.509/DER, VTAK, Soter, allowlist)
│   ├── vtee_proto.h            # Бинарный протокол RPC v8
│   ├── libvtee_hal_shim.c      # Перехватчик Binder для Vendor HAL без libcrypto
│   ├── km_parcel.h             # Парсер/перезапись AIDL IKeyMintDevice и извлечение SPKI
│   ├── rkpvb2_der.h            # Патчер DER/CBOR для RKP cert[1]
│   ├── vtee_client.c           # Клиент AF_VSOCK (ping / attest / shutdown)
│   ├── vtee_provision.c        # Передача конфигурации, keybox.xml, RoT и списков
│   ├── vtee_kbinfo.c           # Инспектор метаданных keybox и RKP CBOR (JSON)
│   ├── patch_keymint_ndk.py    # ELF64-патчер DT_NEEDED и редиректа символов
│   ├── test_shim_dlopen.c      # Проверка загрузки через Bionic linker64
│   └── build.sh                # Сборка бинарников, патч библиотек и упаковка vtee_initrd.cpio
├── 02_rkpvb2_lkm/
│   ├── rkpvb2.c                # Опциональный LKM-модуль ядра для RKP cert[1]
│   ├── rkpvb_sym.c             # Помощник разрешения символов ядра
│   ├── lkmloader.c             # Загрузчик finit_module / init_module
│   ├── build_rkpvb2.sh         # Сборка .ko с проверками ZERO_FP_NEON / ZERO_X18 / kCFI
│   └── load.sh                 # Безопасный скрипт загрузки с защитой от bootloop
├── 03_rkp_signer/
│   ├── vtee_rkpsign.c          # Автономный выпуск RKP keybox.xml (только libc + libdl)
│   ├── kmcli.c                 # Клиент Qualcomm QTEE KeymasterUtils::send_cmd(0x3122)
│   ├── vtee_ctl.sh             # Бэкенд управления и JSON-статуса для WebUI/CLI
│   ├── vtee_autorenew_daemon.sh# Демон проверки срока RKP (проверка раз в 6ч, пауза 12ч)
│   └── build_rkpsign.sh
├── 04_webui_src/               # Исходники WebUI (React 19 + TypeScript + Tailwind CSS v4 + Vite 6)
├── 05_ksu_module/              # Скрипты модуля KernelSU, sepolicy.rule и собранный webroot/
├── build_all.sh                # Общий скрипт сборки
└── BUILD_FROM_SCRATCH.md       # Пошаговое техническое описание сборки
```

---

## 5. Сборка из исходников

### Требования к окружению сборки
- `clang`, `ld.lld`, `aarch64-linux-android-clang`, `python3`, `cpio`
- Заголовки OpenSSL 3 и `libcrypto.so.3` (зависимости только `libc.so` и `libdl.so`)
- `nodejs` + `npm` (только при пересборке `04_webui_src/`)

### Команды сборки
```bash
# 1. Сборка гостевой ВМ, утилит, HAL shim, initrd и утилит RKP
bash build_all.sh

# 2. (Опционально) Пересборка WebUI
cd 04_webui_src && npm ci && npm run build
```

> Скрипт `01_el2_vtee/build.sh` по умолчанию настроен на библиотеки `/vendor/lib64/` (KeyMint V3, RKP V3, Soter V1) и `/odm/bin/hw/` (NXP StrongBox) устройства Qualcomm SM8750 с Android 16. Для других устройств скорректируйте пути и имена сервисов.

---

## 6. Конфигурация и команды CLI

Модуль устанавливается в `/data/adb/modules/gunyah_vtee/`, состояние хранится в `/data/adb/gunyah_vtee/`, файлы ключей и патчей читаются из `/data/adb/tricky_store/`:
- `/data/adb/tricky_store/keybox.xml` — основной keybox (ECDSA/RSA)
- `/data/adb/tricky_store/strongbox_keybox.xml` — опциональный отдельный keybox для StrongBox
- `/data/adb/tricky_store/boot_key.bin` — 32-байтный `verifiedBootKey` (бинарный или 64 hex-символа)
- `/data/adb/tricky_store/boot_hash.bin` — 32-байтный `verifiedBootHash` (при отсутствии берётся `ro.boot.vbmeta.digest`)
- `/data/adb/tricky_store/security_patch.txt` — даты патчей безопасности (`all=YYYY-MM-DD`, либо отдельно `system`/`vendor`/`boot`)

Основные команды:
```bash
CTL=/data/adb/modules/gunyah_vtee/bin/vtee_ctl.sh

$CTL status                        # Полный JSON-статус (RTT ВМ, keybox, флаги, автопродление)
$CTL reprovision                   # Перезагрузить конфигурацию и keybox в работающую EL2 ВМ
$CTL set-allowlist pkg1,pkg2       # Маршрутизировать только указанные пакеты (ALL = все приложения)
$CTL set-hide-sb 1                 # Скрыть StrongBox (возврат HARDWARE_TYPE_UNAVAILABLE)
$CTL set-rkp-pass 0                # Блокировка / пропуск RKP getHardwareInfo
$CTL rkp-sign                      # Выпустить новый RKP keybox.xml через QTEE
$CTL set-auto-renew 1 2            # Включить автопродление за <= 2 дня до истечения
```

---

## 7. Портирование на другое устройство

1. **Проверка гипервизора и AVF**: убедитесь в наличии `/apex/com.android.virt/bin/crosvm`, `microdroid_kernel`, `/dev/vhost-vsock` и `/dev/gunyah` (или `/dev/kvm`).
2. **Адаптация HAL и сервисов**: проверьте `ps -AZ` и `/proc/<hal_pid>/maps` на целевом устройстве, чтобы определить точные имена `keymint-V*-ndk.so` / `rkp-V*-ndk.so`, домены SELinux (`sepolicy.rule`) и имена `init.svc.*` (`post-mount.sh`, `service.sh`).
3. **Опциональный `rkpvb2.ko`**: никогда не загружайте `.ko`, собранный для другого ядра. Извлеките смещения структур из `/sys/kernel/btf/vmlinux` целевого ядра, сверьте все 16 хешей kCFI и пересоберите через `build_rkpvb2.sh`. Если локальный патч `cert[1]` не требуется, просто не используйте `rkpvb2`.

---

## 8. Диагностика и восстановление

- **Логи**:
  - Лог загрузки и настройки: `/data/adb/gunyah_vtee/boot.log`
  - Вывод консоли EL2 ВМ: `/data/adb/gunyah_vtee/vm.log`
  - Лог перехватчика HAL: `logcat -d -s vtee_hal_shim`
- **Проверка загрузки shim в HAL**:
  ```bash
  grep libvtee_hal_shim /proc/$(pidof android.hardware.security.keymint-service-qti)/maps
  ```
- **Проверка отклика EL2 ВМ**:
  ```bash
  /data/adb/modules/gunyah_vtee/bin/vtee_client ping 10 5000
  ```
- **Откат**: системные файлы в `/vendor` на диске не изменяются; отключите или удалите модуль в KernelSU Manager и перезагрузите устройство.
