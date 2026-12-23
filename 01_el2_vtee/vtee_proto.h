#ifndef VTEE_PROTO_H
#define VTEE_PROTO_H

#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/socket.h>
#include <unistd.h>

#define VTEE_MAGIC 0x56544545u /* "VTEE" */
#define VTEE_PROTO_VER 8u
#define VTEE_DEFAULT_CID 10u
#define VTEE_DEFAULT_PORT 5000u

#define VTEE_OP_PING 1u
#define VTEE_OP_PROVISION_CA 2u
#define VTEE_OP_ATTEST_CERT 3u
#define VTEE_OP_SHUTDOWN 4u
#define VTEE_OP_SET_CONFIG 5u
#define VTEE_OP_GEN_ATTEST_KEY 6u
#define VTEE_OP_SOTER 7u
#define VTEE_OP_PROVISION_SB_CA 8u
#define VTEE_OP_CLEAR_SB_CA 9u
#define VTEE_OP_SET_ALLOWLIST 10u
#define VTEE_OP_PING_V2 11u
#define VTEE_OP_CHECK_APP 12u
#define VTEE_OP_SET_PATCHLIST 13u

/* Sub-commands matching vendor.qti.hardware.soter.ISoter transaction codes 1..14 */
#define VTEE_SOTER_EXPORT_ASK 1u
#define VTEE_SOTER_EXPORT_ATTK 2u
#define VTEE_SOTER_EXPORT_AUTH 3u
#define VTEE_SOTER_FINISH_SIGN 4u
#define VTEE_SOTER_GEN_ASK 5u
#define VTEE_SOTER_GEN_ATTK 6u
#define VTEE_SOTER_GEN_AUTH 7u
#define VTEE_SOTER_GET_DEVICE_ID 8u
#define VTEE_SOTER_HAS_ASK 9u
#define VTEE_SOTER_HAS_AUTH 10u
#define VTEE_SOTER_INIT_SIGN 11u
#define VTEE_SOTER_REMOVE_ALL_UID 12u
#define VTEE_SOTER_REMOVE_AUTH 13u
#define VTEE_SOTER_VERIFY_ATTK 14u

#define VTEE_SOTER_MAX_ALIAS 128u
#define VTEE_SOTER_MAX_CHALLENGE 1024u
#define VTEE_SOTER_MAX_DATA 2048u

#define VTEE_STATUS_OK 0u
#define VTEE_STATUS_ERR 1u
#define VTEE_STATUS_PASSTHROUGH 2u

#define VTEE_SEC_SOFTWARE 0u
#define VTEE_SEC_TEE 1u
#define VTEE_SEC_STRONGBOX 2u

/* Bitmask flags carried in vtee_config_req_t.rkp_passthrough (ABI-compatible) */
#define VTEE_RKP_FLAG_PASSTHROUGH    (1u << 0)
#define VTEE_RKP_FLAG_SB_PASSTHROUGH (1u << 1)

#define VTEE_ALG_RSA 1u
#define VTEE_ALG_EC 3u

#define VTEE_MAX_CHALLENGE 128u
#define VTEE_MAX_APP_ID 2048u
#define VTEE_MAX_CERT_SUBJECT 512u
#define VTEE_MAX_CERT_SERIAL 32u
#define VTEE_MAX_SPKI 1024u
#define VTEE_MAX_ATT_ID 64u
#define VTEE_MAX_VTAK_BLOB 2048u
#define VTEE_VTAK_HDR_LEN 36u
#define VTEE_MAX_CA_CHAIN 8u
#define VTEE_MAX_ALLOWLIST 128u
#define VTEE_MAX_ALLOWLIST_PKG 128u
#define VTEE_MAX_ALLOWLIST_PAYLOAD 16384u
#define VTEE_MAX_RESP_PAYLOAD (128u * 1024u)

typedef struct __attribute__((packed)) {
    uint32_t magic;
    uint16_t version;
    uint16_t op;
    uint32_t status;
    uint32_t payload_len;
} vtee_hdr_t;

typedef struct __attribute__((packed)) {
    uint32_t algorithm; /* VTEE_ALG_EC or VTEE_ALG_RSA */
    uint32_t key_pem_len;
    uint32_t cert_count;
    uint32_t chain_der_total_len;
    /* Followed by key_pem_len bytes, then cert_count * ([uint32_t len][len bytes]) */
} vtee_provision_hdr_t;

typedef struct __attribute__((packed)) {
    uint32_t os_version;
    uint32_t os_patchlevel;
    uint32_t vendor_patchlevel;
    uint32_t boot_patchlevel;
    uint8_t boot_key[32];
    uint8_t boot_hash[32];
    int64_t host_time_sec;
    uint32_t strongbox_subca;
    uint32_t rkp_passthrough;
    uint32_t hide_strongbox;
} vtee_config_req_t;

typedef struct __attribute__((packed)) {
    uint32_t security_level;
    uint32_t algorithm;
    uint32_t key_size;
    uint32_t ec_curve;
    uint32_t purpose_mask;
    uint32_t block_mode_mask;
    uint32_t digest_mask;
    uint32_t padding_mask;
    uint64_t rsa_public_exponent;
    uint32_t no_auth_required;
    uint32_t has_creation_datetime;
    int64_t creation_datetime_ms;
    uint32_t has_not_before;
    int64_t not_before_ms;
    uint32_t has_not_after;
    int64_t not_after_ms;
    uint32_t serial_len;
    uint8_t serial_bytes[VTEE_MAX_CERT_SERIAL];
    uint32_t subject_len;
    uint8_t subject_der[VTEE_MAX_CERT_SUBJECT];
    uint32_t challenge_len;
    uint8_t challenge[VTEE_MAX_CHALLENGE];
    uint32_t app_id_len;
    uint8_t app_id[VTEE_MAX_APP_ID];
    uint32_t spki_len; /* 0 = guest generates ephemeral P-256 key; >0 = real HW SubjectPublicKeyInfo DER */
    uint8_t spki_der[VTEE_MAX_SPKI];
    uint32_t id_brand_len;
    uint8_t id_brand[VTEE_MAX_ATT_ID];
    uint32_t id_device_len;
    uint8_t id_device[VTEE_MAX_ATT_ID];
    uint32_t id_product_len;
    uint8_t id_product[VTEE_MAX_ATT_ID];
    uint32_t id_serial_len;
    uint8_t id_serial[VTEE_MAX_ATT_ID];
    uint32_t id_imei_len;
    uint8_t id_imei[VTEE_MAX_ATT_ID];
    uint32_t id_meid_len;
    uint8_t id_meid[VTEE_MAX_ATT_ID];
    uint32_t id_manufacturer_len;
    uint8_t id_manufacturer[VTEE_MAX_ATT_ID];
    uint32_t id_model_len;
    uint8_t id_model[VTEE_MAX_ATT_ID];
    uint32_t id_second_imei_len;
    uint8_t id_second_imei[VTEE_MAX_ATT_ID];
    uint32_t vtak_blob_len;
    uint8_t vtak_blob[VTEE_MAX_VTAK_BLOB];
    uint32_t issuer_subject_len;
    uint8_t issuer_subject_der[VTEE_MAX_CERT_SUBJECT];
    uint32_t mgf_digest_mask;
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
} vtee_attest_req_t;

typedef struct __attribute__((packed)) {
    uint32_t sign_us;
    uint32_t cert_count;
    /* Followed by cert_count * ([uint32_t der_len][der_bytes]), index 0 = leaf */
} vtee_attest_resp_hdr_t;

typedef struct __attribute__((packed)) {
    uint32_t sign_us;
    uint32_t vtak_blob_len;
    uint32_t cert_count;
    /* Followed by vtak_blob_len bytes, then cert_count * ([uint32_t der_len][der_bytes]) */
} vtee_gen_vtak_resp_hdr_t;

typedef struct __attribute__((packed)) {
    uint32_t pid;
    uint32_t ec_ca_ready;
    uint32_t ec_chain_count;
    uint32_t rsa_ca_ready;
    uint32_t rsa_chain_count;
    uint32_t config_ready;
    uint32_t os_version;
    uint32_t os_patchlevel;
    uint32_t vendor_patchlevel;
    uint32_t boot_patchlevel;
    uint64_t sign_count;
    uint32_t strongbox_subca;
    uint32_t rkp_passthrough;
    char uname_release[64];
} vtee_ping_resp_t;

typedef struct __attribute__((packed)) {
    vtee_ping_resp_t base;
    uint32_t sb_ec_ca_ready;
    uint32_t sb_ec_chain_count;
    uint32_t sb_rsa_ca_ready;
    uint32_t sb_rsa_chain_count;
    uint32_t allowlist_count;
    uint32_t hide_strongbox;
    uint32_t patchlist_count;
    uint32_t rkp_patch_ready;
} vtee_ping_v2_resp_t;

typedef struct __attribute__((packed)) {
    uint32_t allow;           /* 1 = intercept via vTEE-VM, 0 = passthrough to real silicon */
    uint32_t rkp_passthrough; /* current cfg.rkp_passthrough */
    uint32_t hide_strongbox;  /* current cfg.hide_strongbox */
} vtee_check_app_resp_t;

typedef struct __attribute__((packed)) {
    uint32_t cmd;
    int32_t uid;
    int64_t session;
    uint32_t alias_len;
    uint32_t challenge_len;
    uint8_t copy_num;
    uint8_t pad[3];
    uint8_t alias[VTEE_SOTER_MAX_ALIAS];
    uint8_t challenge[VTEE_SOTER_MAX_CHALLENGE];
} vtee_soter_req_t;

typedef struct __attribute__((packed)) {
    int32_t soter_err;
    int32_t pad;
    int64_t session;
    uint32_t data_len;
    /* Followed by data_len bytes (<= VTEE_SOTER_MAX_DATA) */
} vtee_soter_resp_hdr_t;

static inline int vtee_read_exact(int fd, void *buf, size_t len) {
    uint8_t *p = (uint8_t *)buf;
    size_t off = 0;
    while (off < len) {
        ssize_t n = read(fd, p + off, len - off);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (n == 0) return -1;
        off += (size_t)n;
    }
    return 0;
}

static inline int vtee_write_exact(int fd, const void *buf, size_t len) {
    const uint8_t *p = (const uint8_t *)buf;
    size_t off = 0;
    while (off < len) {
        ssize_t n = send(fd, p + off, len - off, MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (n == 0) return -1;
        off += (size_t)n;
    }
    return 0;
}

#endif
