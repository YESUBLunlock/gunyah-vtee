#ifndef KM_PARCEL_H
#define KM_PARCEL_H

#include <android/binder_ibinder.h>
#include <android/binder_parcel.h>
#include <android/binder_status.h>
#include <dlfcn.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define KM_IKEYMINT_DESC "android.hardware.security.keymint.IKeyMintDevice"
#define KM_IOP_DESC "android.hardware.security.keymint.IKeyMintOperation"

/* IKeyMintDevice transaction codes (FIRST_CALL_TRANSACTION = 1) */
#define KM_TXN_GET_HARDWARE_INFO 1u
#define KM_TXN_ADD_RNG_ENTROPY 2u
#define KM_TXN_GENERATE_KEY 3u
#define KM_TXN_IMPORT_KEY 4u
#define KM_TXN_IMPORT_WRAPPED_KEY 5u
#define KM_TXN_UPGRADE_KEY 6u
#define KM_TXN_DELETE_KEY 7u
#define KM_TXN_BEGIN 10u
#define KM_TXN_GET_KEY_CHARACTERISTICS 14u

/* IKeyMintOperation transaction codes */
#define KM_OP_TXN_FINISH 3u
#define KM_OP_TXN_ABORT 4u

/* KeyMint Tag types & tags */
#define KM_TAG_PURPOSE 0x20000001u
#define KM_TAG_ALGORITHM 0x10000002u
#define KM_TAG_KEY_SIZE 0x30000003u
#define KM_TAG_BLOCK_MODE 0x20000004u
#define KM_TAG_DIGEST 0x20000005u
#define KM_TAG_PADDING 0x20000006u
#define KM_TAG_EC_CURVE 0x1000000Au
#define KM_TAG_RSA_PUBLIC_EXPONENT 0x500000C8u
#define KM_TAG_RSA_OAEP_MGF_DIGEST 0x200000CBu
#define KM_TAG_ACTIVE_DATETIME 0x60000190u
#define KM_TAG_ORIGINATION_EXPIRE_DATETIME 0x60000191u
#define KM_TAG_USAGE_EXPIRE_DATETIME 0x60000192u
#define KM_TAG_USAGE_COUNT_LIMIT 0x30000195u
#define KM_TAG_NO_AUTH_REQUIRED 0x700001F7u
#define KM_TAG_USER_AUTH_TYPE 0x100001F8u
#define KM_TAG_AUTH_TIMEOUT 0x300001F9u
#define KM_TAG_ALLOW_WHILE_ON_BODY 0x700001FAu
#define KM_TAG_TRUSTED_USER_PRESENCE_REQUIRED 0x700001FBu
#define KM_TAG_TRUSTED_CONFIRMATION_REQUIRED 0x700001FCu
#define KM_TAG_UNLOCKED_DEVICE_REQUIRED 0x700001FDu
#define KM_TAG_CREATION_DATETIME 0x600002BDu
#define KM_TAG_OS_VERSION 0x300002C1u
#define KM_TAG_OS_PATCHLEVEL 0x300002C2u
#define KM_TAG_ATTESTATION_CHALLENGE 0x900002C4u
#define KM_TAG_ATTESTATION_APPLICATION_ID 0x900002C5u
#define KM_TAG_ATTESTATION_ID_BRAND 0x900002C6u
#define KM_TAG_ATTESTATION_ID_DEVICE 0x900002C7u
#define KM_TAG_ATTESTATION_ID_PRODUCT 0x900002C8u
#define KM_TAG_ATTESTATION_ID_SERIAL 0x900002C9u
#define KM_TAG_ATTESTATION_ID_IMEI 0x900002CAu
#define KM_TAG_ATTESTATION_ID_MEID 0x900002CBu
#define KM_TAG_ATTESTATION_ID_MANUFACTURER 0x900002CCu
#define KM_TAG_ATTESTATION_ID_MODEL 0x900002CDu
#define KM_TAG_VENDOR_PATCHLEVEL 0x300002CEu
#define KM_TAG_BOOT_PATCHLEVEL 0x300002CFu
#define KM_TAG_DEVICE_UNIQUE_ATTESTATION 0x700002D0u
#define KM_TAG_ATTESTATION_ID_SECOND_IMEI 0x900002D3u
#define KM_TAG_CERTIFICATE_SERIAL 0x800003EEu
#define KM_TAG_CERTIFICATE_SUBJECT 0x900003EFu
#define KM_TAG_CERTIFICATE_NOT_BEFORE 0x600003F0u
#define KM_TAG_CERTIFICATE_NOT_AFTER 0x600003F1u

/* KeyParameterValue union discriminants */
#define KM_VAL_ALGORITHM 1
#define KM_VAL_BLOCK_MODE 2
#define KM_VAL_PADDING 3
#define KM_VAL_DIGEST 4
#define KM_VAL_EC_CURVE 5
#define KM_VAL_ORIGIN 6
#define KM_VAL_PURPOSE 7
#define KM_VAL_AUTH_TYPE 8
#define KM_VAL_SEC_LEVEL 9
#define KM_VAL_BOOL 10
#define KM_VAL_INT 11
#define KM_VAL_LONG 12
#define KM_VAL_DATETIME 13
#define KM_VAL_BLOB 14

/* KeyMint enums */
#define KM_ALG_RSA 1
#define KM_ALG_EC 3
#define KM_PURPOSE_ENCRYPT 0
#define KM_PURPOSE_DECRYPT 1
#define KM_PURPOSE_SIGN 2
#define KM_PURPOSE_VERIFY 3
#define KM_PURPOSE_WRAP_KEY 5
#define KM_PURPOSE_AGREE_KEY 6
#define KM_PURPOSE_ATTEST_KEY 7
#define KM_DIGEST_NONE 0
#define KM_DIGEST_SHA_2_256 4
#define KM_EC_CURVE_P_256 1

typedef struct {
    void *lib;
    AIBinder *(*AServiceManager_checkService)(const char *instance);
    AIBinder_Class *(*AIBinder_Class_define)(const char *, AIBinder_Class_onCreate,
                                             AIBinder_Class_onDestroy, AIBinder_Class_onTransact);
    bool (*AIBinder_associateClass)(AIBinder *binder, const AIBinder_Class *clazz);
    binder_status_t (*AIBinder_prepareTransaction)(AIBinder *binder, AParcel **in);
    binder_status_t (*AIBinder_transact)(AIBinder *binder, transaction_code_t code,
                                         AParcel **in, AParcel **out, binder_flags_t flags);
    void (*AIBinder_decStrong)(AIBinder *binder);
    AParcel *(*AParcel_create)(void);
    void (*AParcel_delete)(AParcel *parcel);
    int32_t (*AParcel_getDataPosition)(const AParcel *parcel);
    binder_status_t (*AParcel_setDataPosition)(const AParcel *parcel, int32_t pos);
    int32_t (*AParcel_getDataSize)(const AParcel *parcel);
    binder_status_t (*AParcel_appendFrom)(const AParcel *from, AParcel *to, int32_t start, int32_t size);
    binder_status_t (*AParcel_readInt32)(const AParcel *parcel, int32_t *value);
    binder_status_t (*AParcel_writeInt32)(AParcel *parcel, int32_t value);
    binder_status_t (*AParcel_readUint32)(const AParcel *parcel, uint32_t *value);
    binder_status_t (*AParcel_writeUint32)(AParcel *parcel, uint32_t value);
    binder_status_t (*AParcel_readInt64)(const AParcel *parcel, int64_t *value);
    binder_status_t (*AParcel_writeInt64)(AParcel *parcel, int64_t value);
    binder_status_t (*AParcel_readBool)(const AParcel *parcel, bool *value);
    binder_status_t (*AParcel_writeBool)(AParcel *parcel, bool value);
    binder_status_t (*AParcel_readByteArray)(const AParcel *parcel, void *arrayData, AParcel_byteArrayAllocator allocator);
    binder_status_t (*AParcel_writeByteArray)(AParcel *parcel, const int8_t *arrayData, int32_t length);
    binder_status_t (*AParcel_readString)(const AParcel *parcel, void *stringData, AParcel_stringAllocator allocator);
    binder_status_t (*AParcel_writeString)(AParcel *parcel, const char *string, int32_t length);
    binder_status_t (*AParcel_readStrongBinder)(const AParcel *parcel, AIBinder **binder);
    binder_status_t (*AParcel_writeStrongBinder)(AParcel *parcel, AIBinder *binder);
    binder_status_t (*AParcel_readStatusHeader)(const AParcel *parcel, AStatus **status);
    binder_status_t (*AParcel_writeStatusHeader)(AParcel *parcel, const AStatus *status);
    AStatus *(*AStatus_newOk)(void);
    void (*AStatus_delete)(AStatus *status);
    bool (*AStatus_isOk)(const AStatus *status);
    binder_exception_t (*AStatus_getExceptionCode)(const AStatus *status);
    int32_t (*AStatus_getServiceSpecificError)(const AStatus *status);
    binder_status_t (*AStatus_getStatus)(const AStatus *status);
    const char *(*AStatus_getMessage)(const AStatus *status);
} km_ndk_t;

static inline int km_ndk_load(km_ndk_t *n) {
    memset(n, 0, sizeof(*n));
    const char *candidates[] = {
        "/system/lib64/libbinder_ndk.so",
        "libbinder_ndk.so"
    };
    for (size_t i = 0; i < 2; i++) {
        void *h = dlopen(candidates[i], RTLD_NOW | RTLD_NOLOAD);
        if (!h) h = dlopen(candidates[i], RTLD_NOW);
        if (h && dlsym(h, "AServiceManager_checkService") && dlsym(h, "AIBinder_Class_define")) {
            n->lib = h;
            break;
        }
    }
    if (!n->lib) {
        fprintf(stderr, "km_ndk_load failed to open real libbinder_ndk.so: %s\n", dlerror());
        return -1;
    }

#define KM_SYM(fn) do { \
    n->fn = dlsym(n->lib, #fn); \
    if (!n->fn) { fprintf(stderr, "km_ndk_load missing %s\n", #fn); return -1; } \
} while (0)

    KM_SYM(AServiceManager_checkService);
    KM_SYM(AIBinder_Class_define);
    KM_SYM(AIBinder_associateClass);
    KM_SYM(AIBinder_prepareTransaction);
    KM_SYM(AIBinder_transact);
    KM_SYM(AIBinder_decStrong);
    KM_SYM(AParcel_create);
    KM_SYM(AParcel_delete);
    KM_SYM(AParcel_getDataPosition);
    KM_SYM(AParcel_setDataPosition);
    KM_SYM(AParcel_getDataSize);
    KM_SYM(AParcel_appendFrom);
    KM_SYM(AParcel_readInt32);
    KM_SYM(AParcel_writeInt32);
    KM_SYM(AParcel_readUint32);
    KM_SYM(AParcel_writeUint32);
    KM_SYM(AParcel_readInt64);
    KM_SYM(AParcel_writeInt64);
    KM_SYM(AParcel_readBool);
    KM_SYM(AParcel_writeBool);
    KM_SYM(AParcel_readByteArray);
    KM_SYM(AParcel_writeByteArray);
    KM_SYM(AParcel_readString);
    KM_SYM(AParcel_writeString);
    KM_SYM(AParcel_readStrongBinder);
    KM_SYM(AParcel_writeStrongBinder);
    KM_SYM(AParcel_readStatusHeader);
    KM_SYM(AParcel_writeStatusHeader);
    KM_SYM(AStatus_newOk);
    KM_SYM(AStatus_delete);
    KM_SYM(AStatus_isOk);
    KM_SYM(AStatus_getExceptionCode);
    KM_SYM(AStatus_getServiceSpecificError);
    KM_SYM(AStatus_getStatus);
    KM_SYM(AStatus_getMessage);
#undef KM_SYM
    return 0;
}

typedef struct {
    uint8_t *data;
    int32_t len;
} km_bytes_t;

static inline bool km_byte_alloc(void *arrayData, int32_t length, int8_t **outBuffer) {
    km_bytes_t *b = (km_bytes_t *)arrayData;
    free(b->data);
    b->data = NULL;
    b->len = length;
    if (length <= 0) {
        *outBuffer = NULL;
        return true;
    }
    b->data = (uint8_t *)malloc((size_t)length);
    if (!b->data) return false;
    *outBuffer = (int8_t *)b->data;
    return true;
}

static inline bool km_str_alloc(void *stringData, int32_t length, char **buffer) {
    km_bytes_t *b = (km_bytes_t *)stringData;
    free(b->data);
    b->data = NULL;
    b->len = length;
    if (length <= 0) {
        *buffer = NULL;
        return true;
    }
    b->data = (uint8_t *)malloc((size_t)length);
    if (!b->data) return false;
    *buffer = (char *)b->data;
    return true;
}

static inline void km_bytes_free(km_bytes_t *b) {
    free(b->data);
    b->data = NULL;
    b->len = 0;
}

static inline binder_status_t km_parcel_begin(const km_ndk_t *n, AParcel *p, int32_t *size_pos) {
    binder_status_t st = n->AParcel_writeInt32(p, 1); /* nonNull */
    if (st != STATUS_OK) return st;
    *size_pos = n->AParcel_getDataPosition(p);
    return n->AParcel_writeInt32(p, 0);
}

static inline binder_status_t km_parcel_end(const km_ndk_t *n, AParcel *p, int32_t size_pos) {
    int32_t end_pos = n->AParcel_getDataPosition(p);
    binder_status_t st = n->AParcel_setDataPosition(p, size_pos);
    if (st != STATUS_OK) return st;
    st = n->AParcel_writeInt32(p, end_pos - size_pos);
    if (st != STATUS_OK) return st;
    return n->AParcel_setDataPosition(p, end_pos);
}

static inline binder_status_t km_write_param_i32(const km_ndk_t *n, AParcel *p, uint32_t tag, int32_t union_tag, int32_t val) {
    int32_t sp = 0;
    binder_status_t st = km_parcel_begin(n, p, &sp);
    if (st != STATUS_OK) return st;
    if ((st = n->AParcel_writeInt32(p, (int32_t)tag)) != STATUS_OK) return st;
    if ((st = n->AParcel_writeInt32(p, 1)) != STATUS_OK) return st; /* nonNull KeyParameterValue */
    if ((st = n->AParcel_writeInt32(p, union_tag)) != STATUS_OK) return st;
    if ((st = n->AParcel_writeInt32(p, val)) != STATUS_OK) return st;
    return km_parcel_end(n, p, sp);
}

static inline binder_status_t km_write_param_i64(const km_ndk_t *n, AParcel *p, uint32_t tag, int32_t union_tag, int64_t val) {
    int32_t sp = 0;
    binder_status_t st = km_parcel_begin(n, p, &sp);
    if (st != STATUS_OK) return st;
    if ((st = n->AParcel_writeInt32(p, (int32_t)tag)) != STATUS_OK) return st;
    if ((st = n->AParcel_writeInt32(p, 1)) != STATUS_OK) return st; /* nonNull KeyParameterValue */
    if ((st = n->AParcel_writeInt32(p, union_tag)) != STATUS_OK) return st;
    if ((st = n->AParcel_writeInt64(p, val)) != STATUS_OK) return st;
    return km_parcel_end(n, p, sp);
}

static inline binder_status_t km_write_param_bool(const km_ndk_t *n, AParcel *p, uint32_t tag, bool val) {
    int32_t sp = 0;
    binder_status_t st = km_parcel_begin(n, p, &sp);
    if (st != STATUS_OK) return st;
    if ((st = n->AParcel_writeInt32(p, (int32_t)tag)) != STATUS_OK) return st;
    if ((st = n->AParcel_writeInt32(p, 1)) != STATUS_OK) return st; /* nonNull KeyParameterValue */
    if ((st = n->AParcel_writeInt32(p, KM_VAL_BOOL)) != STATUS_OK) return st;
    if ((st = n->AParcel_writeBool(p, val)) != STATUS_OK) return st;
    return km_parcel_end(n, p, sp);
}

static inline binder_status_t km_write_param_bytes(const km_ndk_t *n, AParcel *p, uint32_t tag, const uint8_t *data, int32_t len) {
    int32_t sp = 0;
    binder_status_t st = km_parcel_begin(n, p, &sp);
    if (st != STATUS_OK) return st;
    if ((st = n->AParcel_writeInt32(p, (int32_t)tag)) != STATUS_OK) return st;
    if ((st = n->AParcel_writeInt32(p, 1)) != STATUS_OK) return st; /* nonNull KeyParameterValue */
    if ((st = n->AParcel_writeInt32(p, KM_VAL_BLOB)) != STATUS_OK) return st;
    if ((st = n->AParcel_writeByteArray(p, (const int8_t *)data, len)) != STATUS_OK) return st;
    return km_parcel_end(n, p, sp);
}

static inline bool km_is_attestation_tag(uint32_t tag) {
    switch (tag) {
    case KM_TAG_ATTESTATION_CHALLENGE:
    case KM_TAG_ATTESTATION_APPLICATION_ID:
    case KM_TAG_ATTESTATION_ID_BRAND:
    case KM_TAG_ATTESTATION_ID_DEVICE:
    case KM_TAG_ATTESTATION_ID_PRODUCT:
    case KM_TAG_ATTESTATION_ID_SERIAL:
    case KM_TAG_ATTESTATION_ID_IMEI:
    case KM_TAG_ATTESTATION_ID_MEID:
    case KM_TAG_ATTESTATION_ID_MANUFACTURER:
    case KM_TAG_ATTESTATION_ID_MODEL:
    case KM_TAG_ATTESTATION_ID_SECOND_IMEI:
    case KM_TAG_DEVICE_UNIQUE_ATTESTATION:
        return true;
    default:
        return false;
    }
}

typedef struct {
    int has_challenge;
    int has_attest_key;
    uint32_t algorithm;
    uint32_t key_size;
    uint32_t ec_curve;
    uint32_t purpose_mask;
    uint32_t block_mode_mask;
    uint32_t digest_mask;
    uint32_t padding_mask;
    uint32_t mgf_digest_mask;
    uint64_t rsa_public_exponent;
    uint32_t no_auth_required;
    uint32_t has_active_datetime;
    int64_t active_datetime_ms;
    uint32_t has_orig_expire_datetime;
    int64_t orig_expire_datetime_ms;
    uint32_t has_usage_expire_datetime;
    int64_t usage_expire_datetime_ms;
    uint32_t has_usage_count_limit;
    uint32_t usage_count_limit;
    uint32_t has_user_auth_type;
    uint32_t user_auth_type;
    uint32_t has_auth_timeout;
    uint32_t auth_timeout;
    uint32_t allow_while_on_body;
    uint32_t trusted_user_presence_req;
    uint32_t trusted_confirmation_req;
    uint32_t unlocked_device_req;
    uint32_t has_creation_datetime;
    int64_t creation_datetime_ms;
    uint32_t has_not_before;
    int64_t not_before_ms;
    uint32_t has_not_after;
    int64_t not_after_ms;
    uint32_t serial_len;
    uint8_t serial_bytes[32];
    uint32_t subject_len;
    uint8_t subject_der[512];
    uint32_t challenge_len;
    uint8_t challenge[128];
    uint32_t app_id_len;
    uint8_t app_id[2048];
    uint32_t id_brand_len;
    uint8_t id_brand[64];
    uint32_t id_device_len;
    uint8_t id_device[64];
    uint32_t id_product_len;
    uint8_t id_product[64];
    uint32_t id_serial_len;
    uint8_t id_serial[64];
    uint32_t id_imei_len;
    uint8_t id_imei[64];
    uint32_t id_meid_len;
    uint8_t id_meid[64];
    uint32_t id_manufacturer_len;
    uint8_t id_manufacturer[64];
    uint32_t id_model_len;
    uint8_t id_model[64];
    uint32_t id_second_imei_len;
    uint8_t id_second_imei[64];
    uint32_t attest_key_blob_len;
    uint8_t attest_key_blob[2048];
    uint32_t attest_issuer_len;
    uint8_t attest_issuer_der[512];
} km_gen_params_info_t;

static inline int km_read_blob_field(
    const km_ndk_t *n,
    const AParcel *in,
    uint32_t *len_out,
    uint8_t *buf_out,
    size_t buf_cap
) {
    km_bytes_t b = {0};
    if (n->AParcel_readByteArray(in, &b, km_byte_alloc) != STATUS_OK) return -1;
    if (b.len > 0 && (size_t)b.len <= buf_cap) {
        *len_out = (uint32_t)b.len;
        memcpy(buf_out, b.data, (size_t)b.len);
    }
    km_bytes_free(&b);
    return 0;
}

static inline int km_parse_and_strip_generate_key(
    const km_ndk_t *n,
    const AParcel *in,
    km_gen_params_info_t *info,
    AParcel *stripped_out
) {
    memset(info, 0, sizeof(*info));
    int32_t in_count = 0;
    if (n->AParcel_readInt32(in, &in_count) != STATUS_OK || in_count < 0 || in_count > 256) {
        return -1;
    }

    int32_t out_count_pos = 0;
    int32_t kept_count = 0;
    if (stripped_out) {
        out_count_pos = n->AParcel_getDataPosition(stripped_out);
        if (n->AParcel_writeInt32(stripped_out, 0) != STATUS_OK) return -1;
    }

    for (int32_t i = 0; i < in_count; i++) {
        int32_t elem_start = n->AParcel_getDataPosition(in);
        int32_t non_null = 0, psize = 0;
        if (n->AParcel_readInt32(in, &non_null) != STATUS_OK || non_null != 1) return -1;
        int32_t size_pos = n->AParcel_getDataPosition(in);
        if (n->AParcel_readInt32(in, &psize) != STATUS_OK || psize < 4) return -1;
        int32_t elem_end = size_pos + psize;

        uint32_t tag = 0;
        int32_t val_nn = 0;
        int32_t utag = 0;
        if (n->AParcel_readUint32(in, &tag) != STATUS_OK ||
            n->AParcel_readInt32(in, &val_nn) != STATUS_OK ||
            (val_nn != 0 && n->AParcel_readInt32(in, &utag) != STATUS_OK)) {
            return -1;
        }
        if (val_nn != 0) {
            if (tag == KM_TAG_ATTESTATION_CHALLENGE && utag == KM_VAL_BLOB) {
                km_bytes_t cb = {0};
                if (n->AParcel_readByteArray(in, &cb, km_byte_alloc) != STATUS_OK) return -1;
                if (cb.len > 0 && cb.len <= (int32_t)sizeof(info->challenge)) {
                    info->has_challenge = 1;
                    info->challenge_len = (uint32_t)cb.len;
                    memcpy(info->challenge, cb.data, (size_t)cb.len);
                }
                km_bytes_free(&cb);
            } else if (tag == KM_TAG_ATTESTATION_APPLICATION_ID && utag == KM_VAL_BLOB) {
                km_bytes_t ab = {0};
                if (n->AParcel_readByteArray(in, &ab, km_byte_alloc) != STATUS_OK) return -1;
                if (ab.len > 0 && ab.len <= (int32_t)sizeof(info->app_id)) {
                    info->app_id_len = (uint32_t)ab.len;
                    memcpy(info->app_id, ab.data, (size_t)ab.len);
                }
                km_bytes_free(&ab);
            } else if (tag == KM_TAG_CERTIFICATE_SERIAL && utag == KM_VAL_BLOB) {
                km_bytes_t sb = {0};
                if (n->AParcel_readByteArray(in, &sb, km_byte_alloc) != STATUS_OK) return -1;
                if (sb.len > 0 && sb.len <= (int32_t)sizeof(info->serial_bytes)) {
                    info->serial_len = (uint32_t)sb.len;
                    memcpy(info->serial_bytes, sb.data, (size_t)sb.len);
                }
                km_bytes_free(&sb);
            } else if (tag == KM_TAG_CERTIFICATE_SUBJECT && utag == KM_VAL_BLOB) {
                if (km_read_blob_field(n, in, &info->subject_len, info->subject_der, sizeof(info->subject_der)) != 0) return -1;
            } else if (tag == KM_TAG_ATTESTATION_ID_BRAND && utag == KM_VAL_BLOB) {
                if (km_read_blob_field(n, in, &info->id_brand_len, info->id_brand, sizeof(info->id_brand)) != 0) return -1;
            } else if (tag == KM_TAG_ATTESTATION_ID_DEVICE && utag == KM_VAL_BLOB) {
                if (km_read_blob_field(n, in, &info->id_device_len, info->id_device, sizeof(info->id_device)) != 0) return -1;
            } else if (tag == KM_TAG_ATTESTATION_ID_PRODUCT && utag == KM_VAL_BLOB) {
                if (km_read_blob_field(n, in, &info->id_product_len, info->id_product, sizeof(info->id_product)) != 0) return -1;
            } else if (tag == KM_TAG_ATTESTATION_ID_SERIAL && utag == KM_VAL_BLOB) {
                if (km_read_blob_field(n, in, &info->id_serial_len, info->id_serial, sizeof(info->id_serial)) != 0) return -1;
            } else if (tag == KM_TAG_ATTESTATION_ID_IMEI && utag == KM_VAL_BLOB) {
                if (km_read_blob_field(n, in, &info->id_imei_len, info->id_imei, sizeof(info->id_imei)) != 0) return -1;
            } else if (tag == KM_TAG_ATTESTATION_ID_MEID && utag == KM_VAL_BLOB) {
                if (km_read_blob_field(n, in, &info->id_meid_len, info->id_meid, sizeof(info->id_meid)) != 0) return -1;
            } else if (tag == KM_TAG_ATTESTATION_ID_MANUFACTURER && utag == KM_VAL_BLOB) {
                if (km_read_blob_field(n, in, &info->id_manufacturer_len, info->id_manufacturer, sizeof(info->id_manufacturer)) != 0) return -1;
            } else if (tag == KM_TAG_ATTESTATION_ID_MODEL && utag == KM_VAL_BLOB) {
                if (km_read_blob_field(n, in, &info->id_model_len, info->id_model, sizeof(info->id_model)) != 0) return -1;
            } else if (tag == KM_TAG_ATTESTATION_ID_SECOND_IMEI && utag == KM_VAL_BLOB) {
                if (km_read_blob_field(n, in, &info->id_second_imei_len, info->id_second_imei, sizeof(info->id_second_imei)) != 0) return -1;
            } else if (tag == KM_TAG_ALGORITHM && utag == KM_VAL_ALGORITHM) {
                int32_t v = 0;
                if (n->AParcel_readInt32(in, &v) == STATUS_OK) info->algorithm = (uint32_t)v;
            } else if (tag == KM_TAG_KEY_SIZE && utag == KM_VAL_INT) {
                int32_t v = 0;
                if (n->AParcel_readInt32(in, &v) == STATUS_OK) info->key_size = (uint32_t)v;
            } else if (tag == KM_TAG_EC_CURVE && utag == KM_VAL_EC_CURVE) {
                int32_t v = 0;
                if (n->AParcel_readInt32(in, &v) == STATUS_OK) info->ec_curve = (uint32_t)v;
            } else if (tag == KM_TAG_PURPOSE && utag == KM_VAL_PURPOSE) {
                int32_t v = 0;
                if (n->AParcel_readInt32(in, &v) == STATUS_OK && v >= 0 && v < 32) {
                    info->purpose_mask |= (1u << (uint32_t)v);
                }
            } else if (tag == KM_TAG_BLOCK_MODE && utag == KM_VAL_BLOCK_MODE) {
                int32_t v = 0;
                if (n->AParcel_readInt32(in, &v) == STATUS_OK && v >= 0 && v < 32) {
                    info->block_mode_mask |= (1u << (uint32_t)v);
                }
            } else if (tag == KM_TAG_DIGEST && utag == KM_VAL_DIGEST) {
                int32_t v = 0;
                if (n->AParcel_readInt32(in, &v) == STATUS_OK && v >= 0 && v < 32) {
                    info->digest_mask |= (1u << (uint32_t)v);
                }
            } else if (tag == KM_TAG_PADDING && utag == KM_VAL_PADDING) {
                int32_t v = 0;
                if (n->AParcel_readInt32(in, &v) == STATUS_OK && v >= 0 && v < 32) {
                    info->padding_mask |= (1u << (uint32_t)v);
                }
            } else if (tag == KM_TAG_RSA_PUBLIC_EXPONENT && utag == KM_VAL_LONG) {
                int64_t v = 0;
                if (n->AParcel_readInt64(in, &v) == STATUS_OK && v > 0) {
                    info->rsa_public_exponent = (uint64_t)v;
                }
            } else if (tag == KM_TAG_RSA_OAEP_MGF_DIGEST && utag == KM_VAL_DIGEST) {
                int32_t v = 0;
                if (n->AParcel_readInt32(in, &v) == STATUS_OK && v >= 0 && v < 32) {
                    info->mgf_digest_mask |= (1u << (uint32_t)v);
                }
            } else if (tag == KM_TAG_ACTIVE_DATETIME && utag == KM_VAL_DATETIME) {
                int64_t v = 0;
                if (n->AParcel_readInt64(in, &v) == STATUS_OK) {
                    info->has_active_datetime = 1u;
                    info->active_datetime_ms = v;
                }
            } else if (tag == KM_TAG_ORIGINATION_EXPIRE_DATETIME && utag == KM_VAL_DATETIME) {
                int64_t v = 0;
                if (n->AParcel_readInt64(in, &v) == STATUS_OK) {
                    info->has_orig_expire_datetime = 1u;
                    info->orig_expire_datetime_ms = v;
                }
            } else if (tag == KM_TAG_USAGE_EXPIRE_DATETIME && utag == KM_VAL_DATETIME) {
                int64_t v = 0;
                if (n->AParcel_readInt64(in, &v) == STATUS_OK) {
                    info->has_usage_expire_datetime = 1u;
                    info->usage_expire_datetime_ms = v;
                }
            } else if (tag == KM_TAG_USAGE_COUNT_LIMIT && utag == KM_VAL_INT) {
                int32_t v = 0;
                if (n->AParcel_readInt32(in, &v) == STATUS_OK && v > 0) {
                    info->has_usage_count_limit = 1u;
                    info->usage_count_limit = (uint32_t)v;
                }
            } else if (tag == KM_TAG_NO_AUTH_REQUIRED && utag == KM_VAL_BOOL) {
                bool b = false;
                if (n->AParcel_readBool(in, &b) == STATUS_OK && b) {
                    info->no_auth_required = 1u;
                }
            } else if (tag == KM_TAG_USER_AUTH_TYPE && utag == KM_VAL_AUTH_TYPE) {
                int32_t v = 0;
                if (n->AParcel_readInt32(in, &v) == STATUS_OK) {
                    info->has_user_auth_type = 1u;
                    info->user_auth_type = (uint32_t)v;
                }
            } else if (tag == KM_TAG_AUTH_TIMEOUT && utag == KM_VAL_INT) {
                int32_t v = 0;
                if (n->AParcel_readInt32(in, &v) == STATUS_OK && v >= 0) {
                    info->has_auth_timeout = 1u;
                    info->auth_timeout = (uint32_t)v;
                }
            } else if (tag == KM_TAG_ALLOW_WHILE_ON_BODY && utag == KM_VAL_BOOL) {
                bool b = false;
                if (n->AParcel_readBool(in, &b) == STATUS_OK && b) {
                    info->allow_while_on_body = 1u;
                }
            } else if (tag == KM_TAG_TRUSTED_USER_PRESENCE_REQUIRED && utag == KM_VAL_BOOL) {
                bool b = false;
                if (n->AParcel_readBool(in, &b) == STATUS_OK && b) {
                    info->trusted_user_presence_req = 1u;
                }
            } else if (tag == KM_TAG_TRUSTED_CONFIRMATION_REQUIRED && utag == KM_VAL_BOOL) {
                bool b = false;
                if (n->AParcel_readBool(in, &b) == STATUS_OK && b) {
                    info->trusted_confirmation_req = 1u;
                }
            } else if (tag == KM_TAG_UNLOCKED_DEVICE_REQUIRED && utag == KM_VAL_BOOL) {
                bool b = false;
                if (n->AParcel_readBool(in, &b) == STATUS_OK && b) {
                    info->unlocked_device_req = 1u;
                }
            } else if (tag == KM_TAG_CREATION_DATETIME && utag == KM_VAL_DATETIME) {
                int64_t v = 0;
                if (n->AParcel_readInt64(in, &v) == STATUS_OK) {
                    info->has_creation_datetime = 1u;
                    info->creation_datetime_ms = v;
                }
            } else if (tag == KM_TAG_CERTIFICATE_NOT_BEFORE && utag == KM_VAL_DATETIME) {
                int64_t v = 0;
                if (n->AParcel_readInt64(in, &v) == STATUS_OK) {
                    info->has_not_before = 1u;
                    info->not_before_ms = v;
                }
            } else if (tag == KM_TAG_CERTIFICATE_NOT_AFTER && utag == KM_VAL_DATETIME) {
                int64_t v = 0;
                if (n->AParcel_readInt64(in, &v) == STATUS_OK) {
                    info->has_not_after = 1u;
                    info->not_after_ms = v;
                }
            }
        } /* end if (val_nn != 0) */

        if (n->AParcel_setDataPosition(in, elem_end) != STATUS_OK) return -1;

        if (stripped_out && !km_is_attestation_tag(tag)) {
            if (n->AParcel_appendFrom(in, stripped_out, elem_start, elem_end - elem_start) != STATUS_OK) {
                return -1;
            }
            kept_count++;
        }
    }

    int32_t attest_key_nn = 0;
    if (n->AParcel_readInt32(in, &attest_key_nn) == STATUS_OK && attest_key_nn != 0) {
        info->has_attest_key = 1;
        int32_t ak_start = n->AParcel_getDataPosition(in);
        int32_t ak_size = 0;
        if (n->AParcel_readInt32(in, &ak_size) != STATUS_OK || ak_size < 4 || ak_start > 0x7fffffff - ak_size) {
            return -1;
        }
        int32_t ak_end = ak_start + ak_size;
        if (n->AParcel_getDataPosition(in) < ak_end) {
            if (km_read_blob_field(n, in, &info->attest_key_blob_len,
                                   info->attest_key_blob, sizeof(info->attest_key_blob)) != 0) {
                return -1;
            }
        }
        if (n->AParcel_getDataPosition(in) < ak_end) {
            int32_t ak_pcount = 0;
            if (n->AParcel_readInt32(in, &ak_pcount) != STATUS_OK || ak_pcount < -1 || ak_pcount > 256) {
                return -1;
            }
            for (int32_t i = 0; i < ak_pcount; i++) {
                int32_t enn = 0, esz = 0;
                if (n->AParcel_readInt32(in, &enn) != STATUS_OK) return -1;
                if (enn != 0) {
                    int32_t esp = n->AParcel_getDataPosition(in);
                    if (n->AParcel_readInt32(in, &esz) != STATUS_OK || esz < 4 || esp > 0x7fffffff - esz) {
                        return -1;
                    }
                    if (n->AParcel_setDataPosition(in, esp + esz) != STATUS_OK) return -1;
                }
            }
        }
        if (n->AParcel_getDataPosition(in) < ak_end) {
            if (km_read_blob_field(n, in, &info->attest_issuer_len,
                                   info->attest_issuer_der, sizeof(info->attest_issuer_der)) != 0) {
                return -1;
            }
        }
        if (n->AParcel_setDataPosition(in, ak_end) != STATUS_OK) return -1;
    }

    if (stripped_out) {
        int32_t cur = n->AParcel_getDataPosition(stripped_out);
        if (n->AParcel_setDataPosition(stripped_out, out_count_pos) != STATUS_OK) return -1;
        if (n->AParcel_writeInt32(stripped_out, kept_count) != STATUS_OK) return -1;
        if (n->AParcel_setDataPosition(stripped_out, cur) != STATUS_OK) return -1;
        /* @nullable AttestationKey attestationKey = null */
        if (n->AParcel_writeInt32(stripped_out, 0) != STATUS_OK) return -1;
    }
    return 0;
}

/* Pure-C bounds-checked DER X.509 SPKI extractor (zero OpenSSL dependency) */
static inline int km_der_read_tlv(
    const uint8_t *buf,
    size_t len,
    size_t *off,
    uint8_t *tag_out,
    const uint8_t **tlv_start_out,
    size_t *tlv_total_out,
    const uint8_t **val_out,
    size_t *val_len_out
) {
    size_t pos = *off;
    if (pos + 2 > len) return -1;
    uint8_t tag = buf[pos];
    if ((tag & 0x1Fu) == 0x1Fu) return -1; /* high-tag form not expected here */
    uint8_t l0 = buf[pos + 1];
    if (l0 == 0x80u) return -1; /* indefinite length forbidden in DER */

    size_t hdr_len = 2;
    size_t vlen = 0;
    if (l0 < 0x80u) {
        vlen = l0;
    } else {
        size_t nbytes = (size_t)(l0 & 0x7Fu);
        if (nbytes == 0 || nbytes > 4 || pos + 2 + nbytes > len) return -1;
        for (size_t i = 0; i < nbytes; i++) {
            vlen = (vlen << 8) | buf[pos + 2 + i];
        }
        hdr_len = 2 + nbytes;
    }

    if (pos + hdr_len > len || vlen > len - (pos + hdr_len)) return -1;

    if (tag_out) *tag_out = tag;
    if (tlv_start_out) *tlv_start_out = buf + pos;
    if (tlv_total_out) *tlv_total_out = hdr_len + vlen;
    if (val_out) *val_out = buf + pos + hdr_len;
    if (val_len_out) *val_len_out = vlen;
    *off = pos + hdr_len + vlen;
    return 0;
}

static inline int km_extract_spki_from_x509(
    const uint8_t *der,
    size_t der_len,
    uint8_t *spki_out,
    size_t spki_cap,
    uint32_t *spki_len_out
) {
    if (!der || !spki_out || !spki_len_out) return -1;

    size_t top_off = 0;
    uint8_t cert_tag = 0;
    const uint8_t *cert_val = NULL;
    size_t cert_len = 0;
    if (km_der_read_tlv(der, der_len, &top_off, &cert_tag, NULL, NULL, &cert_val, &cert_len) != 0 ||
        cert_tag != 0x30u) {
        return -1;
    }

    size_t cert_off = 0;
    uint8_t tbs_tag = 0;
    const uint8_t *tbs_val = NULL;
    size_t tbs_len = 0;
    if (km_der_read_tlv(cert_val, cert_len, &cert_off, &tbs_tag, NULL, NULL, &tbs_val, &tbs_len) != 0 ||
        tbs_tag != 0x30u) {
        return -1;
    }

    size_t tbs_off = 0;
    uint8_t tag = 0;
    const uint8_t *tlv_ptr = NULL;
    size_t tlv_len = 0;

    if (km_der_read_tlv(tbs_val, tbs_len, &tbs_off, &tag, &tlv_ptr, &tlv_len, NULL, NULL) != 0) return -1;
    if (tag == 0xA0u) { /* optional [0] EXPLICIT version */
        if (km_der_read_tlv(tbs_val, tbs_len, &tbs_off, &tag, &tlv_ptr, &tlv_len, NULL, NULL) != 0) return -1;
    }
    if (tag != 0x02u) return -1; /* serialNumber */

    /* signature (0x30), issuer (0x30), validity (0x30), subject (0x30), subjectPublicKeyInfo (0x30) */
    for (int step = 0; step < 5; step++) {
        if (km_der_read_tlv(tbs_val, tbs_len, &tbs_off, &tag, &tlv_ptr, &tlv_len, NULL, NULL) != 0 ||
            tag != 0x30u) {
            return -1;
        }
    }

    if (tlv_len == 0 || tlv_len > spki_cap) return -1;
    memcpy(spki_out, tlv_ptr, tlv_len);
    *spki_len_out = (uint32_t)tlv_len;
    return 0;
}

typedef struct {
    km_bytes_t key_blob;
    int32_t kc_start;
    int32_t kc_size;
    km_bytes_t leaf_cert;
    km_bytes_t extra_certs[15];
    int32_t extra_cert_count;
    int32_t cert_count;
} km_creation_parsed_t;

static inline void km_creation_parsed_free(km_creation_parsed_t *r) {
    km_bytes_free(&r->key_blob);
    km_bytes_free(&r->leaf_cert);
    for (int32_t i = 0; i < r->extra_cert_count && i < 15; i++) {
        km_bytes_free(&r->extra_certs[i]);
    }
    memset(r, 0, sizeof(*r));
}

static inline int km_parse_creation_result(
    const km_ndk_t *n,
    const AParcel *p,
    km_creation_parsed_t *out,
    int32_t *out_service_err
) {
    memset(out, 0, sizeof(*out));
    if (out_service_err) *out_service_err = 0;

    AStatus *st = NULL;
    if (n->AParcel_readStatusHeader(p, &st) != STATUS_OK || !st) return -1;
    if (!n->AStatus_isOk(st)) {
        if (out_service_err) {
            binder_exception_t ex = n->AStatus_getExceptionCode(st);
            *out_service_err = (ex == EX_SERVICE_SPECIFIC)
                ? n->AStatus_getServiceSpecificError(st)
                : (int32_t)ex;
        }
        n->AStatus_delete(st);
        return 1; /* HAL returned service error */
    }
    n->AStatus_delete(st);

    int32_t non_null = 0, total_size = 0;
    if (n->AParcel_readInt32(p, &non_null) != STATUS_OK || non_null != 1) return -1;
    int32_t size_pos = n->AParcel_getDataPosition(p);
    if (n->AParcel_readInt32(p, &total_size) != STATUS_OK || total_size < 4) return -1;
    (void)size_pos;

    if (n->AParcel_readByteArray(p, &out->key_blob, km_byte_alloc) != STATUS_OK) {
        km_creation_parsed_free(out);
        return -1;
    }

    /* Record raw KeyCharacteristics[] slice verbatim */
    out->kc_start = n->AParcel_getDataPosition(p);
    int32_t kc_count = 0;
    if (n->AParcel_readInt32(p, &kc_count) != STATUS_OK || kc_count < 0 || kc_count > 64) {
        km_creation_parsed_free(out);
        return -1;
    }
    for (int32_t i = 0; i < kc_count; i++) {
        int32_t enn = 0, esz = 0;
        if (n->AParcel_readInt32(p, &enn) != STATUS_OK) {
            km_creation_parsed_free(out);
            return -1;
        }
        if (enn != 0) {
            int32_t esp = n->AParcel_getDataPosition(p);
            if (n->AParcel_readInt32(p, &esz) != STATUS_OK || esz < 4) {
                km_creation_parsed_free(out);
                return -1;
            }
            if (n->AParcel_setDataPosition(p, esp + esz) != STATUS_OK) {
                km_creation_parsed_free(out);
                return -1;
            }
        }
    }
    out->kc_size = n->AParcel_getDataPosition(p) - out->kc_start;

    int32_t cert_count = 0;
    if (n->AParcel_readInt32(p, &cert_count) != STATUS_OK || cert_count < 0 || cert_count > 32) {
        km_creation_parsed_free(out);
        return -1;
    }
    out->cert_count = cert_count;
    out->extra_cert_count = 0;
    for (int32_t i = 0; i < cert_count && i < 16; i++) {
        int32_t cnn = 0;
        int32_t csz = 0;
        km_bytes_t *dst = (i == 0) ? &out->leaf_cert : &out->extra_certs[i - 1];
        if (n->AParcel_readInt32(p, &cnn) != STATUS_OK || cnn != 1) {
            km_creation_parsed_free(out);
            return -1;
        }
        int32_t cpos = n->AParcel_getDataPosition(p);
        if (n->AParcel_readInt32(p, &csz) != STATUS_OK || csz < 4 ||
            n->AParcel_readByteArray(p, dst, km_byte_alloc) != STATUS_OK ||
            n->AParcel_setDataPosition(p, cpos + csz) != STATUS_OK) {
            km_creation_parsed_free(out);
            return -1;
        }
        if (i > 0) out->extra_cert_count = i;
    }
    return 0;
}

static inline int km_write_creation_result_full(
    const km_ndk_t *n,
    const AParcel *hw_out,
    const km_creation_parsed_t *parsed,
    const uint8_t *override_key_blob,
    uint32_t override_key_blob_len,
    const uint8_t *const *certs,
    const uint32_t *cert_lens,
    uint32_t cert_count,
    AParcel *final_out
) {
    AStatus *ok = n->AStatus_newOk();
    if (!ok) return -1;
    binder_status_t st = n->AParcel_writeStatusHeader(final_out, ok);
    n->AStatus_delete(ok);
    if (st != STATUS_OK) return -1;

    int32_t res_sp = 0;
    if (km_parcel_begin(n, final_out, &res_sp) != STATUS_OK) return -1;
    const uint8_t *kb_data = (override_key_blob && override_key_blob_len > 0)
        ? override_key_blob
        : parsed->key_blob.data;
    int32_t kb_len = (override_key_blob && override_key_blob_len > 0)
        ? (int32_t)override_key_blob_len
        : parsed->key_blob.len;
    if (n->AParcel_writeByteArray(final_out, (const int8_t *)kb_data, kb_len) != STATUS_OK) {
        return -1;
    }
    if (n->AParcel_appendFrom(hw_out, final_out, parsed->kc_start, parsed->kc_size) != STATUS_OK) {
        return -1;
    }
    if (n->AParcel_writeInt32(final_out, (int32_t)cert_count) != STATUS_OK) return -1;
    for (uint32_t i = 0; i < cert_count; i++) {
        int32_t csp = 0;
        if (km_parcel_begin(n, final_out, &csp) != STATUS_OK) return -1;
        if (n->AParcel_writeByteArray(final_out, (const int8_t *)certs[i], (int32_t)cert_lens[i]) != STATUS_OK) {
            return -1;
        }
        if (km_parcel_end(n, final_out, csp) != STATUS_OK) return -1;
    }
    return km_parcel_end(n, final_out, res_sp) == STATUS_OK ? 0 : -1;
}

static inline int km_write_creation_result_with_chain(
    const km_ndk_t *n,
    const AParcel *hw_out,
    const km_creation_parsed_t *parsed,
    const uint8_t *const *certs,
    const uint32_t *cert_lens,
    uint32_t cert_count,
    AParcel *final_out
) {
    return km_write_creation_result_full(n, hw_out, parsed, NULL, 0, certs, cert_lens, cert_count, final_out);
}

typedef struct {
    uint32_t os_version;
    uint32_t os_patchlevel;
    uint32_t vendor_patchlevel;
    uint32_t boot_patchlevel;
} km_patch_levels_t;

/* In-place patch of OS/patchlevel UINT tags inside KeyCharacteristics[] of a
 * KeyCreationResult (is_creation_result=1) or getKeyCharacteristics reply (0).
 * Leaves error parcels and parcel size completely unchanged. Returns count of
 * patched fields (>= 0), or -1 on malformed parcel (position still restored). */
static inline int km_patch_parcel_kc_inplace(
    const km_ndk_t *n,
    AParcel *p,
    int is_creation_result,
    const km_patch_levels_t *pl
) {
    if (!n || !p || !pl) return 0;
    if (!pl->os_version && !pl->os_patchlevel &&
        !pl->vendor_patchlevel && !pl->boot_patchlevel) {
        return 0;
    }

    int32_t orig_pos = n->AParcel_getDataPosition(p);
    int32_t orig_sz = n->AParcel_getDataSize(p);
    if (orig_sz < 4) return 0;

    int rc = 0;
    if (n->AParcel_setDataPosition(p, 0) != STATUS_OK) {
        return -1;
    }

    AStatus *st = NULL;
    if (n->AParcel_readStatusHeader(p, &st) != STATUS_OK || !st) {
        if (st) n->AStatus_delete(st);
        n->AParcel_setDataPosition(p, orig_pos);
        return -1;
    }
    bool is_ok = n->AStatus_isOk(st);
    n->AStatus_delete(st);
    if (!is_ok) {
        n->AParcel_setDataPosition(p, orig_pos);
        return 0;
    }

    if (is_creation_result) {
        int32_t non_null = 0, total_size = 0;
        if (n->AParcel_readInt32(p, &non_null) != STATUS_OK || non_null != 1) {
            rc = -1;
            goto restore;
        }
        int32_t tpos = n->AParcel_getDataPosition(p);
        if (n->AParcel_readInt32(p, &total_size) != STATUS_OK ||
            total_size < 4 || tpos > orig_sz - total_size) {
            rc = -1;
            goto restore;
        }
        km_bytes_t kb = {0};
        if (n->AParcel_readByteArray(p, &kb, km_byte_alloc) != STATUS_OK) {
            km_bytes_free(&kb);
            rc = -1;
            goto restore;
        }
        km_bytes_free(&kb);
    }

    int32_t kc_count = 0;
    if (n->AParcel_readInt32(p, &kc_count) != STATUS_OK || kc_count < 0 || kc_count > 64) {
        rc = -1;
        goto restore;
    }

    int patched = 0;
    for (int32_t i = 0; i < kc_count; i++) {
        int32_t enn = 0, esz = 0;
        if (n->AParcel_readInt32(p, &enn) != STATUS_OK) {
            rc = -1;
            goto restore;
        }
        if (enn == 0) continue;
        int32_t esp = n->AParcel_getDataPosition(p);
        if (n->AParcel_readInt32(p, &esz) != STATUS_OK ||
            esz < 4 || esp > orig_sz - esz) {
            rc = -1;
            goto restore;
        }
        int32_t kc_end = esp + esz;

        int32_t sec_level = -1;
        int32_t auth_count = 0;
        if (n->AParcel_readInt32(p, &sec_level) == STATUS_OK &&
            n->AParcel_readInt32(p, &auth_count) == STATUS_OK &&
            (sec_level == 1 || sec_level == 2) &&
            auth_count > 0 && auth_count <= 256) {
            for (int32_t j = 0; j < auth_count; j++) {
                int32_t knn = 0, ksz = 0;
                if (n->AParcel_readInt32(p, &knn) != STATUS_OK) break;
                if (knn == 0) continue;
                int32_t ksp = n->AParcel_getDataPosition(p);
                if (n->AParcel_readInt32(p, &ksz) != STATUS_OK ||
                    ksz < 4 || ksp > kc_end - ksz) {
                    break;
                }
                int32_t kp_end = ksp + ksz;
                uint32_t tag = 0;
                int32_t vnn = 0, utag = 0;
                if (n->AParcel_readUint32(p, &tag) == STATUS_OK &&
                    n->AParcel_readInt32(p, &vnn) == STATUS_OK &&
                    vnn != 0 &&
                    n->AParcel_readInt32(p, &utag) == STATUS_OK &&
                    utag == KM_VAL_INT) {
                    uint32_t target = 0;
                    if (tag == KM_TAG_BOOT_PATCHLEVEL) {
                        target = pl->boot_patchlevel;
                    } else if (tag == KM_TAG_VENDOR_PATCHLEVEL) {
                        target = pl->vendor_patchlevel;
                    } else if (tag == KM_TAG_OS_PATCHLEVEL) {
                        target = pl->os_patchlevel;
                    } else if (tag == KM_TAG_OS_VERSION) {
                        target = pl->os_version;
                    }
                    if (target != 0) {
                        int32_t vpos = n->AParcel_getDataPosition(p);
                        int32_t cur_val = 0;
                        if (vpos <= kp_end - 4 &&
                            n->AParcel_readInt32(p, &cur_val) == STATUS_OK &&
                            (uint32_t)cur_val != target) {
                            if (n->AParcel_setDataPosition(p, vpos) == STATUS_OK &&
                                n->AParcel_writeInt32(p, (int32_t)target) == STATUS_OK) {
                                patched++;
                            }
                        }
                    }
                }
                if (n->AParcel_setDataPosition(p, kp_end) != STATUS_OK) break;
            }
        }
        if (n->AParcel_setDataPosition(p, kc_end) != STATUS_OK) {
            rc = -1;
            goto restore;
        }
    }
    rc = patched;

restore:
    n->AParcel_setDataPosition(p, orig_pos);
    return rc;
}

#endif
