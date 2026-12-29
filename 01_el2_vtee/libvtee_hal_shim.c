#define _GNU_SOURCE
#include "km_parcel.h"
#include "vtee_proto.h"

#include <android/log.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/vm_sockets.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define KM_IRPC_DESC "android.hardware.security.keymint.IRemotelyProvisionedComponent"
#define KM_IRPC_TXN_GET_HARDWARE_INFO 1u

#define SOTER_ISOTER_DESC "vendor.qti.hardware.soter.ISoter"

static km_ndk_t g_ndk;
static int g_ndk_ready = 0;
static AIBinder_Class_onTransact g_orig_km_on_transact = NULL;
static AIBinder_Class_onTransact g_orig_rkp_on_transact = NULL;
static AIBinder_Class_onTransact g_orig_soter_on_transact = NULL;
static uint32_t g_sec_level = VTEE_SEC_TEE;
static int g_is_keymint_proc = 0;
static int g_is_soter_proc = 0;
static pthread_once_t g_init_once = PTHREAD_ONCE_INIT;

static pthread_mutex_t g_patch_mu = PTHREAD_MUTEX_INITIALIZER;
static km_patch_levels_t g_cached_pl = {0};
static int g_cached_sb_pass = 0;
static int g_cached_pl_valid = 0;
static int64_t g_cached_pl_ms = 0;

static int64_t monotonic_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return (int64_t)ts.tv_sec * 1000LL + (int64_t)(ts.tv_nsec / 1000000L);
}

__attribute__((format(printf, 2, 3)))
static void shim_log(int prio, const char *fmt, ...) {
    char msg[384];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(msg, sizeof(msg), fmt, ap);
    va_end(ap);
    __android_log_print(prio, "vtee_hal_shim", "%s", msg);
}

static void detect_process_role(void) {
    int fd = open("/proc/self/cmdline", O_RDONLY | O_CLOEXEC);
    if (fd >= 0) {
        char cmd[512];
        ssize_t n = read(fd, cmd, sizeof(cmd) - 1);
        close(fd);
        if (n > 0) {
            cmd[n] = '\0';
            if (strstr(cmd, "keymint") != NULL) {
                g_is_keymint_proc = 1;
            }
            if (strstr(cmd, "strongbox") != NULL) {
                g_sec_level = VTEE_SEC_STRONGBOX;
            }
            if (strstr(cmd, "soter-service") != NULL) {
                g_is_soter_proc = 1;
            }
        }
    }

    const char *sl = getenv("VTEE_SECURITY_LEVEL");
    if (sl) {
        if (strcmp(sl, "strongbox") == 0) {
            g_sec_level = VTEE_SEC_STRONGBOX;
        } else if (strcmp(sl, "tee") == 0) {
            g_sec_level = VTEE_SEC_TEE;
        }
    }
}

static void vtee_shim_init(void) {
    memset(&g_ndk, 0, sizeof(g_ndk));
    g_ndk.AIBinder_Class_define = AIBinder_Class_define;
    g_ndk.AIBinder_associateClass = AIBinder_associateClass;
    g_ndk.AIBinder_prepareTransaction = AIBinder_prepareTransaction;
    g_ndk.AIBinder_transact = AIBinder_transact;
    g_ndk.AIBinder_decStrong = AIBinder_decStrong;
    g_ndk.AParcel_create = AParcel_create;
    g_ndk.AParcel_delete = AParcel_delete;
    g_ndk.AParcel_getDataPosition = AParcel_getDataPosition;
    g_ndk.AParcel_setDataPosition = AParcel_setDataPosition;
    g_ndk.AParcel_getDataSize = AParcel_getDataSize;
    g_ndk.AParcel_appendFrom = AParcel_appendFrom;
    g_ndk.AParcel_readInt32 = AParcel_readInt32;
    g_ndk.AParcel_writeInt32 = AParcel_writeInt32;
    g_ndk.AParcel_readUint32 = AParcel_readUint32;
    g_ndk.AParcel_writeUint32 = AParcel_writeUint32;
    g_ndk.AParcel_readInt64 = AParcel_readInt64;
    g_ndk.AParcel_writeInt64 = AParcel_writeInt64;
    g_ndk.AParcel_readBool = AParcel_readBool;
    g_ndk.AParcel_writeBool = AParcel_writeBool;
    g_ndk.AParcel_readByteArray = AParcel_readByteArray;
    g_ndk.AParcel_writeByteArray = AParcel_writeByteArray;
    g_ndk.AParcel_readString = AParcel_readString;
    g_ndk.AParcel_writeString = AParcel_writeString;
    g_ndk.AParcel_readStrongBinder = AParcel_readStrongBinder;
    g_ndk.AParcel_writeStrongBinder = AParcel_writeStrongBinder;
    g_ndk.AParcel_readStatusHeader = AParcel_readStatusHeader;
    g_ndk.AParcel_writeStatusHeader = AParcel_writeStatusHeader;
    g_ndk.AStatus_newOk = AStatus_newOk;
    g_ndk.AStatus_delete = AStatus_delete;
    g_ndk.AStatus_isOk = AStatus_isOk;
    g_ndk.AStatus_getExceptionCode = AStatus_getExceptionCode;
    g_ndk.AStatus_getServiceSpecificError = AStatus_getServiceSpecificError;
    g_ndk.AStatus_getStatus = AStatus_getStatus;
    g_ndk.AStatus_getMessage = AStatus_getMessage;
    g_ndk_ready = 1;

    detect_process_role();
    shim_log(ANDROID_LOG_INFO, "init ndk_ready=%d sec_level=%u is_km=%d is_soter=%d pid=%d",
             g_ndk_ready, g_sec_level, g_is_keymint_proc, g_is_soter_proc, (int)getpid());
}

static uint32_t copy_att_id(uint8_t *dst, uint32_t src_len, const uint8_t *src) {
    if (src_len > 0 && src_len <= VTEE_MAX_ATT_ID) {
        memcpy(dst, src, src_len);
        return src_len;
    }
    return 0;
}

static void ensure_init(void) {
    pthread_once(&g_init_once, vtee_shim_init);
}

__attribute__((constructor)) static void vtee_shim_ctor(void) {
    ensure_init();
}

static int is_vtak_blob(const uint8_t *b, uint32_t len) {
    return (b != NULL && len > VTEE_VTAK_HDR_LEN && len <= VTEE_MAX_VTAK_BLOB &&
            memcmp(b, "VTAK", 4) == 0 && b[4] == 1u);
}

static void populate_attest_req(
    vtee_attest_req_t *req,
    const km_gen_params_info_t *info,
    const uint8_t *spki_der,
    uint32_t spki_len
) {
    memset(req, 0, sizeof(*req));
    req->security_level = g_sec_level;
    req->algorithm = info->algorithm ? info->algorithm : VTEE_ALG_EC;
    req->key_size = info->key_size ? info->key_size : (req->algorithm == VTEE_ALG_RSA ? 2048u : 256u);
    req->ec_curve = info->ec_curve ? info->ec_curve : KM_EC_CURVE_P_256;
    req->purpose_mask = info->purpose_mask;
    req->block_mode_mask = info->block_mode_mask;
    req->digest_mask = info->digest_mask;
    req->padding_mask = info->padding_mask;
    req->mgf_digest_mask = info->mgf_digest_mask;
    req->rsa_public_exponent = info->rsa_public_exponent;
    req->no_auth_required = info->no_auth_required;
    req->has_active_datetime = info->has_active_datetime;
    req->active_datetime_ms = info->active_datetime_ms;
    req->has_orig_expire_datetime = info->has_orig_expire_datetime;
    req->orig_expire_datetime_ms = info->orig_expire_datetime_ms;
    req->has_usage_expire_datetime = info->has_usage_expire_datetime;
    req->usage_expire_datetime_ms = info->usage_expire_datetime_ms;
    req->has_usage_count_limit = info->has_usage_count_limit;
    req->usage_count_limit = info->usage_count_limit;
    req->has_user_auth_type = info->has_user_auth_type;
    req->user_auth_type = info->user_auth_type;
    req->has_auth_timeout = info->has_auth_timeout;
    req->auth_timeout = info->auth_timeout;
    req->allow_while_on_body = info->allow_while_on_body;
    req->trusted_user_presence_req = info->trusted_user_presence_req;
    req->trusted_confirmation_req = info->trusted_confirmation_req;
    req->unlocked_device_req = info->unlocked_device_req;
    req->has_creation_datetime = info->has_creation_datetime;
    req->creation_datetime_ms = info->creation_datetime_ms;
    req->has_not_before = info->has_not_before;
    req->not_before_ms = info->not_before_ms;
    req->has_not_after = info->has_not_after;
    req->not_after_ms = info->not_after_ms;
    if (info->serial_len > 0 && info->serial_len <= VTEE_MAX_CERT_SERIAL) {
        req->serial_len = info->serial_len;
        memcpy(req->serial_bytes, info->serial_bytes, info->serial_len);
    }
    if (info->subject_len > 0 && info->subject_len <= VTEE_MAX_CERT_SUBJECT) {
        req->subject_len = info->subject_len;
        memcpy(req->subject_der, info->subject_der, info->subject_len);
    }
    if (info->challenge_len > 0 && info->challenge_len <= VTEE_MAX_CHALLENGE) {
        req->challenge_len = info->challenge_len;
        memcpy(req->challenge, info->challenge, info->challenge_len);
    }
    if (info->app_id_len > 0 && info->app_id_len <= VTEE_MAX_APP_ID) {
        req->app_id_len = info->app_id_len;
        memcpy(req->app_id, info->app_id, info->app_id_len);
    }
    req->id_brand_len = copy_att_id(req->id_brand, info->id_brand_len, info->id_brand);
    req->id_device_len = copy_att_id(req->id_device, info->id_device_len, info->id_device);
    req->id_product_len = copy_att_id(req->id_product, info->id_product_len, info->id_product);
    req->id_serial_len = copy_att_id(req->id_serial, info->id_serial_len, info->id_serial);
    req->id_imei_len = copy_att_id(req->id_imei, info->id_imei_len, info->id_imei);
    req->id_meid_len = copy_att_id(req->id_meid, info->id_meid_len, info->id_meid);
    req->id_manufacturer_len = copy_att_id(req->id_manufacturer, info->id_manufacturer_len, info->id_manufacturer);
    req->id_model_len = copy_att_id(req->id_model, info->id_model_len, info->id_model);
    req->id_second_imei_len = copy_att_id(req->id_second_imei, info->id_second_imei_len, info->id_second_imei);
    if (spki_der && spki_len > 0 && spki_len <= VTEE_MAX_SPKI) {
        req->spki_len = spki_len;
        memcpy(req->spki_der, spki_der, spki_len);
    }
    if (info->has_attest_key && is_vtak_blob(info->attest_key_blob, info->attest_key_blob_len)) {
        req->vtak_blob_len = info->attest_key_blob_len;
        memcpy(req->vtak_blob, info->attest_key_blob, info->attest_key_blob_len);
        if (info->attest_issuer_len > 0 && info->attest_issuer_len <= VTEE_MAX_CERT_SUBJECT) {
            req->issuer_subject_len = info->attest_issuer_len;
            memcpy(req->issuer_subject_der, info->attest_issuer_der, info->attest_issuer_len);
        }
    }
}

static int vsock_vtee_call_raw(
    uint16_t op,
    const void *req_buf,
    uint32_t req_len,
    size_t min_resp_len,
    uint8_t **resp_buf_out,
    uint32_t *resp_len_out
) {
    int fd = socket(AF_VSOCK, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        shim_log(ANDROID_LOG_WARN, "vsock socket failed errno=%d", errno);
        return -1;
    }

    struct timeval tv = { .tv_sec = 2, .tv_usec = 0 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    struct sockaddr_vm addr;
    memset(&addr, 0, sizeof(addr));
    addr.svm_family = AF_VSOCK;
    addr.svm_cid = VTEE_DEFAULT_CID;
    addr.svm_port = VTEE_DEFAULT_PORT;
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        shim_log(ANDROID_LOG_WARN, "vsock connect failed errno=%d", errno);
        close(fd);
        return -1;
    }

    vtee_hdr_t hdr = {VTEE_MAGIC, VTEE_PROTO_VER, op, 0, req_len};
    if (vtee_write_exact(fd, &hdr, sizeof(hdr)) != 0 ||
        (req_len > 0 && vtee_write_exact(fd, req_buf, req_len) != 0)) {
        shim_log(ANDROID_LOG_WARN, "vsock write failed errno=%d", errno);
        close(fd);
        return -1;
    }

    vtee_hdr_t rh = {0};
    if (vtee_read_exact(fd, &rh, sizeof(rh)) != 0 ||
        rh.magic != VTEE_MAGIC ||
        rh.version != VTEE_PROTO_VER ||
        rh.status != VTEE_STATUS_OK ||
        rh.payload_len < min_resp_len ||
        rh.payload_len > VTEE_MAX_RESP_PAYLOAD) {
        shim_log(ANDROID_LOG_WARN, "vsock read_hdr failed op=%u errno=%d magic=0x%x ver=%u st=%u len=%u",
                 op, errno, rh.magic, rh.version, rh.status, rh.payload_len);
        close(fd);
        return -1;
    }

    uint8_t *buf = (uint8_t *)malloc(rh.payload_len);
    if (!buf || vtee_read_exact(fd, buf, rh.payload_len) != 0) {
        shim_log(ANDROID_LOG_WARN, "vsock read_body failed errno=%d len=%u", errno, rh.payload_len);
        free(buf);
        close(fd);
        return -1;
    }
    close(fd);

    *resp_buf_out = buf;
    *resp_len_out = rh.payload_len;
    return 0;
}

static int vsock_vtee_call(
    uint16_t op,
    const vtee_attest_req_t *req,
    size_t min_resp_len,
    uint8_t **resp_buf_out,
    uint32_t *resp_len_out
) {
    return vsock_vtee_call_raw(op, req, (uint32_t)sizeof(*req),
                               min_resp_len, resp_buf_out, resp_len_out);
}

static int vtee_get_cached_patch_levels(km_patch_levels_t *out, int *sb_pass_out) {
    int64_t now = monotonic_ms();
    pthread_mutex_lock(&g_patch_mu);
    if (g_cached_pl_valid && (now - g_cached_pl_ms) < 5000LL) {
        *out = g_cached_pl;
        if (sb_pass_out) *sb_pass_out = g_cached_sb_pass;
        pthread_mutex_unlock(&g_patch_mu);
        return 1;
    }
    if (!g_cached_pl_valid && g_cached_pl_ms != 0 && (now - g_cached_pl_ms) < 1000LL) {
        pthread_mutex_unlock(&g_patch_mu);
        return 0;
    }
    pthread_mutex_unlock(&g_patch_mu);

    uint8_t *vresp = NULL;
    uint32_t vresp_len = 0;
    if (vsock_vtee_call_raw(VTEE_OP_PING, NULL, 0, sizeof(vtee_ping_resp_t),
                            &vresp, &vresp_len) == 0 &&
        vresp_len >= sizeof(vtee_ping_resp_t)) {
        vtee_ping_resp_t pr;
        memcpy(&pr, vresp, sizeof(pr));
        free(vresp);
        if (pr.config_ready != 0) {
            km_patch_levels_t pl = {
                .os_version = pr.os_version,
                .os_patchlevel = pr.os_patchlevel,
                .vendor_patchlevel = pr.vendor_patchlevel,
                .boot_patchlevel = pr.boot_patchlevel
            };
            int sb_p = ((pr.rkp_passthrough & VTEE_RKP_FLAG_SB_PASSTHROUGH) != 0);
            pthread_mutex_lock(&g_patch_mu);
            g_cached_pl = pl;
            g_cached_sb_pass = sb_p;
            g_cached_pl_valid = 1;
            g_cached_pl_ms = now;
            pthread_mutex_unlock(&g_patch_mu);
            *out = pl;
            if (sb_pass_out) *sb_pass_out = sb_p;
            return 1;
        }
    } else {
        free(vresp);
    }

    pthread_mutex_lock(&g_patch_mu);
    g_cached_pl_ms = now;
    if (g_cached_pl_valid) {
        *out = g_cached_pl;
        if (sb_pass_out) *sb_pass_out = g_cached_sb_pass;
        pthread_mutex_unlock(&g_patch_mu);
        return 1;
    }
    pthread_mutex_unlock(&g_patch_mu);
    return 0;
}

static void vtee_patch_kc_response(AParcel *out, int is_creation_result) {
    if (!g_ndk_ready || !out) return;
    km_patch_levels_t pl;
    int sb_pass = 0;
    if (!vtee_get_cached_patch_levels(&pl, &sb_pass)) return;
    if (g_sec_level == VTEE_SEC_STRONGBOX && sb_pass) return;
    km_patch_parcel_kc_inplace(&g_ndk, out, is_creation_result, &pl);
}

static int parse_cert_array(
    const uint8_t *cur,
    uint32_t rem,
    const uint8_t **certs,
    uint32_t *cert_lens,
    uint32_t cert_count
) {
    for (uint32_t i = 0; i < cert_count; i++) {
        if (rem < 4) return -1;
        memcpy(&cert_lens[i], cur, 4);
        cur += 4;
        rem -= 4;
        if (cert_lens[i] == 0 || cert_lens[i] > rem) return -1;
        certs[i] = cur;
        cur += cert_lens[i];
        rem -= cert_lens[i];
    }
    return 0;
}

static void delete_hw_key_quiet(AIBinder *binder, const km_bytes_t *kb) {
    if (!binder || !kb || !kb->data || kb->len <= 0) return;
    AParcel *din = g_ndk.AParcel_create();
    AParcel *dout = g_ndk.AParcel_create();
    if (din && dout &&
        g_ndk.AParcel_writeByteArray(din, (const int8_t *)kb->data, kb->len) == STATUS_OK) {
        g_ndk.AParcel_setDataPosition(din, 0);
        g_orig_km_on_transact(binder, KM_TXN_DELETE_KEY, din, dout);
    }
    if (din) g_ndk.AParcel_delete(din);
    if (dout) g_ndk.AParcel_delete(dout);
}

static binder_status_t write_ok_status(AParcel *out) {
    AStatus *ok = g_ndk.AStatus_newOk();
    if (!ok) return STATUS_NO_MEMORY;
    binder_status_t st = g_ndk.AParcel_writeStatusHeader(out, ok);
    g_ndk.AStatus_delete(ok);
    return st;
}

static int try_handle_vtak_blob_op(
    transaction_code_t code,
    const AParcel *in,
    AParcel *out,
    binder_status_t *rc_out
) {
    int32_t in_pos = g_ndk.AParcel_getDataPosition(in);
    km_bytes_t kb = {0};
    if (g_ndk.AParcel_readByteArray(in, &kb, km_byte_alloc) != STATUS_OK ||
        !is_vtak_blob(kb.data, (uint32_t)kb.len)) {
        km_bytes_free(&kb);
        g_ndk.AParcel_setDataPosition(in, in_pos);
        return 0;
    }

    binder_status_t st = write_ok_status(out);
    if (st == STATUS_OK && code == KM_TXN_UPGRADE_KEY) {
        st = g_ndk.AParcel_writeByteArray(out, (const int8_t *)kb.data, kb.len);
    }
    shim_log(st == STATUS_OK ? ANDROID_LOG_INFO : ANDROID_LOG_WARN,
             "%s VTAK (sec=%u len=%d st=%d)",
             code == KM_TXN_UPGRADE_KEY ? "upgradeKey" : "deleteKey",
             g_sec_level, kb.len, (int)st);
    km_bytes_free(&kb);
    *rc_out = st;
    return 1;
}

static binder_status_t handle_gen_vtak(
    AIBinder *binder,
    transaction_code_t code,
    const AParcel *in,
    AParcel *out,
    int32_t in_pos,
    AParcel *stripped_in,
    const km_gen_params_info_t *info
) {
    AParcel *hw_out = g_ndk.AParcel_create();
    if (!hw_out) {
        g_ndk.AParcel_delete(stripped_in);
        g_ndk.AParcel_setDataPosition(in, in_pos);
        return g_orig_km_on_transact(binder, code, in, out);
    }

    g_ndk.AParcel_setDataPosition(stripped_in, 0);
    binder_status_t bst = g_orig_km_on_transact(binder, code, stripped_in, hw_out);
    g_ndk.AParcel_delete(stripped_in);
    if (bst != STATUS_OK) {
        shim_log(ANDROID_LOG_WARN, "gen_vtak stripped hw bst=%d", bst);
        g_ndk.AParcel_delete(hw_out);
        g_ndk.AParcel_setDataPosition(in, in_pos);
        return g_orig_km_on_transact(binder, code, in, out);
    }

    g_ndk.AParcel_setDataPosition(hw_out, 0);
    km_creation_parsed_t parsed = {0};
    int32_t hw_err = 0;
    int crc = km_parse_creation_result(&g_ndk, hw_out, &parsed, &hw_err);
    if (crc != 0 || parsed.key_blob.len <= 0) {
        shim_log(ANDROID_LOG_WARN, "gen_vtak hw parse_rc=%d hw_err=%d", crc, hw_err);
        km_creation_parsed_free(&parsed);
        g_ndk.AParcel_delete(hw_out);
        g_ndk.AParcel_setDataPosition(in, in_pos);
        return g_orig_km_on_transact(binder, code, in, out);
    }

    delete_hw_key_quiet(binder, &parsed.key_blob);

    vtee_attest_req_t req;
    populate_attest_req(&req, info, NULL, 0);
    uint8_t *vresp = NULL;
    uint32_t vresp_len = 0;
    if (vsock_vtee_call(VTEE_OP_GEN_ATTEST_KEY, &req, sizeof(vtee_gen_vtak_resp_hdr_t),
                        &vresp, &vresp_len) != 0) {
        free(vresp);
        km_creation_parsed_free(&parsed);
        g_ndk.AParcel_delete(hw_out);
        g_ndk.AParcel_setDataPosition(in, in_pos);
        return g_orig_km_on_transact(binder, code, in, out);
    }

    vtee_gen_vtak_resp_hdr_t gh;
    memcpy(&gh, vresp, sizeof(gh));
    const uint8_t *certs[16];
    uint32_t cert_lens[16];
    const uint8_t *vtak_blob = vresp + sizeof(gh);
    uint32_t rem = vresp_len - (uint32_t)sizeof(gh);
    int ok = (gh.vtak_blob_len > VTEE_VTAK_HDR_LEN && gh.vtak_blob_len <= VTEE_MAX_VTAK_BLOB &&
              gh.vtak_blob_len <= rem && gh.cert_count >= 1 && gh.cert_count <= 16 &&
              parse_cert_array(vtak_blob + gh.vtak_blob_len, rem - gh.vtak_blob_len,
                               certs, cert_lens, gh.cert_count) == 0);

    int wrc = ok
        ? km_write_creation_result_full(&g_ndk, hw_out, &parsed, vtak_blob, gh.vtak_blob_len,
                                        certs, cert_lens, gh.cert_count, out)
        : -1;
    shim_log(wrc == 0 ? ANDROID_LOG_INFO : ANDROID_LOG_WARN,
             "gen_vtak sec=%u blob=%u certs=%u sign_us=%u wrc=%d",
             g_sec_level, gh.vtak_blob_len, gh.cert_count, gh.sign_us, wrc);

    free(vresp);
    km_creation_parsed_free(&parsed);
    g_ndk.AParcel_delete(hw_out);
    if (wrc != 0) {
        g_ndk.AParcel_setDataPosition(in, in_pos);
        return g_orig_km_on_transact(binder, code, in, out);
    }
    vtee_patch_kc_response(out, 1);
    return STATUS_OK;
}

static int vtee_check_app_policy(
    const uint8_t *app_id,
    uint32_t app_id_len,
    int *allow_out,
    int *rkp_pass_out,
    int *hide_sb_out,
    int *sb_pass_out
) {
    *allow_out = 1;
    *rkp_pass_out = 0;
    if (hide_sb_out) *hide_sb_out = 0;
    if (sb_pass_out) *sb_pass_out = 0;
    uint8_t *vresp = NULL;
    uint32_t vresp_len = 0;
    if (vsock_vtee_call_raw(VTEE_OP_CHECK_APP, app_id, app_id_len,
                            sizeof(vtee_check_app_resp_t), &vresp, &vresp_len) != 0) {
        free(vresp);
        return -1;
    }
    if (vresp_len >= sizeof(vtee_check_app_resp_t)) {
        vtee_check_app_resp_t cr;
        memcpy(&cr, vresp, sizeof(cr));
        *allow_out = (cr.allow != 0);
        *rkp_pass_out = ((cr.rkp_passthrough & VTEE_RKP_FLAG_PASSTHROUGH) != 0);
        if (hide_sb_out) *hide_sb_out = (cr.hide_strongbox != 0);
        if (sb_pass_out) *sb_pass_out = ((cr.rkp_passthrough & VTEE_RKP_FLAG_SB_PASSTHROUGH) != 0);
    }
    free(vresp);
    return 0;
}

static binder_status_t vtee_km_onTransact(
    AIBinder *binder,
    transaction_code_t code,
    const AParcel *in,
    AParcel *out
) {
    if (!g_orig_km_on_transact) return STATUS_INVALID_OPERATION;
    if (g_ndk_ready && (code == KM_TXN_DELETE_KEY || code == KM_TXN_UPGRADE_KEY)) {
        binder_status_t brc = STATUS_OK;
        if (try_handle_vtak_blob_op(code, in, out, &brc)) return brc;
    }
    if (g_ndk_ready && g_sec_level == VTEE_SEC_STRONGBOX &&
        (code == KM_TXN_GENERATE_KEY || code == KM_TXN_IMPORT_KEY || code == KM_TXN_IMPORT_WRAPPED_KEY)) {
        int dummy_allow = 1, dummy_rkp = 0, hide_sb = 0, sb_pass = 0;
        vtee_check_app_policy(NULL, 0, &dummy_allow, &dummy_rkp, &hide_sb, &sb_pass);
        if (hide_sb != 0 && out != NULL) {
            AStatus *st = AStatus_fromServiceSpecificError(-68); /* HARDWARE_TYPE_UNAVAILABLE */
            binder_status_t rc = g_ndk.AParcel_writeStatusHeader(out, st);
            AStatus_delete(st);
            shim_log(ANDROID_LOG_INFO, "strongbox hidden -> HARDWARE_TYPE_UNAVAILABLE (-68) code=%u rc=%d",
                     code, (int)rc);
            return rc;
        }
        if (sb_pass != 0) {
            shim_log(ANDROID_LOG_INFO, "strongbox hw passthrough -> real chip code=%u", code);
            binder_status_t bst = g_orig_km_on_transact(binder, code, in, out);
            if (bst == STATUS_OK && out != NULL) {
                vtee_patch_kc_response(out, 1);
            }
            return bst;
        }
    }
    if (g_ndk_ready && (code == KM_TXN_IMPORT_KEY ||
                        code == KM_TXN_IMPORT_WRAPPED_KEY ||
                        code == KM_TXN_GET_KEY_CHARACTERISTICS)) {
        binder_status_t bst = g_orig_km_on_transact(binder, code, in, out);
        if (bst == STATUS_OK && out != NULL) {
            vtee_patch_kc_response(out, code != KM_TXN_GET_KEY_CHARACTERISTICS);
        }
        return bst;
    }
    if (!g_ndk_ready || code != KM_TXN_GENERATE_KEY) {
        return g_orig_km_on_transact(binder, code, in, out);
    }

    int32_t in_pos = g_ndk.AParcel_getDataPosition(in);
    AParcel *stripped_in = g_ndk.AParcel_create();
    km_gen_params_info_t info;
    int prc = stripped_in ? km_parse_and_strip_generate_key(&g_ndk, in, &info, stripped_in) : -2;
    int want_vtak_gen = (prc == 0 && !info.has_attest_key &&
                         (info.purpose_mask & (1u << KM_PURPOSE_ATTEST_KEY)) != 0);
    int want_vtak_child = (prc == 0 && info.has_challenge && info.has_attest_key &&
                           is_vtak_blob(info.attest_key_blob, info.attest_key_blob_len));
    int has_non_vtak_ak = (prc == 0 && info.has_attest_key &&
                           !is_vtak_blob(info.attest_key_blob, info.attest_key_blob_len));
    int app_allowed = 1;
    int rkp_pass = 0;
    if (prc == 0 && info.has_challenge && !want_vtak_child) {
        vtee_check_app_policy(info.app_id, info.app_id_len, &app_allowed, &rkp_pass, NULL, NULL);
        if (!app_allowed) {
            shim_log(ANDROID_LOG_INFO, "genkey passthrough (not allowlisted, sec=%u app_id=%u)",
                     g_sec_level, info.app_id_len);
            if (stripped_in) g_ndk.AParcel_delete(stripped_in);
            g_ndk.AParcel_setDataPosition(in, in_pos);
            return g_orig_km_on_transact(binder, code, in, out);
        }
    }
    int want_factory = (prc == 0 && info.has_challenge && !want_vtak_gen &&
                        (!info.has_attest_key || (has_non_vtak_ak && rkp_pass)));
    if (!want_vtak_gen && !want_vtak_child && !want_factory) {
        if (prc != 0) {
            shim_log(ANDROID_LOG_WARN, "genkey parse_rc=%d in_pos=%d", prc, in_pos);
        }
        if (stripped_in) g_ndk.AParcel_delete(stripped_in);
        g_ndk.AParcel_setDataPosition(in, in_pos);
        binder_status_t bst = g_orig_km_on_transact(binder, code, in, out);
        if (bst == STATUS_OK && out != NULL) {
            vtee_patch_kc_response(out, 1);
        }
        return bst;
    }

    if (want_vtak_gen) {
        return handle_gen_vtak(binder, code, in, out, in_pos, stripped_in, &info);
    }

    AParcel *hw_out = g_ndk.AParcel_create();
    if (!hw_out) {
        shim_log(ANDROID_LOG_WARN, "genkey hw_out alloc failed");
        g_ndk.AParcel_delete(stripped_in);
        g_ndk.AParcel_setDataPosition(in, in_pos);
        return g_orig_km_on_transact(binder, code, in, out);
    }

    g_ndk.AParcel_setDataPosition(stripped_in, 0);
    binder_status_t bst = g_orig_km_on_transact(binder, code, stripped_in, hw_out);
    g_ndk.AParcel_delete(stripped_in);
    if (bst != STATUS_OK) {
        shim_log(ANDROID_LOG_WARN, "stripped orig failed bst=%d", bst);
        g_ndk.AParcel_delete(hw_out);
        g_ndk.AParcel_setDataPosition(in, in_pos);
        return g_orig_km_on_transact(binder, code, in, out);
    }

    g_ndk.AParcel_setDataPosition(hw_out, 0);
    km_creation_parsed_t parsed = {0};
    int32_t hw_err = 0;
    int crc = km_parse_creation_result(&g_ndk, hw_out, &parsed, &hw_err);
    if (crc != 0 || parsed.leaf_cert.len <= 0) {
        shim_log(ANDROID_LOG_WARN, "stripped hw parse_rc=%d hw_err=%d leaf_len=%d",
                 crc, hw_err, parsed.leaf_cert.len);
        km_creation_parsed_free(&parsed);
        g_ndk.AParcel_delete(hw_out);
        g_ndk.AParcel_setDataPosition(in, in_pos);
        return g_orig_km_on_transact(binder, code, in, out);
    }

    uint8_t spki_buf[VTEE_MAX_SPKI];
    uint32_t spki_len = 0;
    uint8_t *vresp = NULL;
    uint32_t vresp_len = 0;
    int spki_rc = km_extract_spki_from_x509(parsed.leaf_cert.data, (size_t)parsed.leaf_cert.len,
                                            spki_buf, sizeof(spki_buf), &spki_len);
    int vsock_rc = -1;
    if (spki_rc == 0) {
        vtee_attest_req_t req;
        populate_attest_req(&req, &info, spki_buf, spki_len);
        vsock_rc = vsock_vtee_call(VTEE_OP_ATTEST_CERT, &req, sizeof(vtee_attest_resp_hdr_t),
                                   &vresp, &vresp_len);
    }
    if (spki_rc != 0 || vsock_rc != 0) {
        shim_log(ANDROID_LOG_WARN, "attest spki_rc=%d spki_len=%u vsock_rc=%d",
                 spki_rc, spki_len, vsock_rc);
        free(vresp);
        km_creation_parsed_free(&parsed);
        g_ndk.AParcel_delete(hw_out);
        g_ndk.AParcel_setDataPosition(in, in_pos);
        return g_orig_km_on_transact(binder, code, in, out);
    }

    vtee_attest_resp_hdr_t ah;
    memcpy(&ah, vresp, sizeof(ah));
    const uint8_t *certs[16];
    uint32_t cert_lens[16];
    int parse_ok = (ah.cert_count >= 1 && ah.cert_count <= 16 &&
                    parse_cert_array(vresp + sizeof(ah), vresp_len - (uint32_t)sizeof(ah),
                                     certs, cert_lens, ah.cert_count) == 0);

    int wrc = parse_ok
        ? km_write_creation_result_with_chain(&g_ndk, hw_out, &parsed, certs, cert_lens, ah.cert_count, out)
        : -1;
    shim_log(wrc == 0 ? ANDROID_LOG_INFO : ANDROID_LOG_WARN,
             "%s sec=%u spki=%u certs=%u sign_us=%u wrc=%d",
             want_vtak_child ? "attest_vtak" : "attest",
             g_sec_level, spki_len, ah.cert_count, ah.sign_us, wrc);

    free(vresp);
    km_creation_parsed_free(&parsed);
    g_ndk.AParcel_delete(hw_out);
    if (wrc != 0) {
        g_ndk.AParcel_setDataPosition(in, in_pos);
        return g_orig_km_on_transact(binder, code, in, out);
    }
    vtee_patch_kc_response(out, 1);
    return STATUS_OK;
}

static int vtee_is_rkp_passthrough(void) {
    int dummy_allow = 1, rkp_pass = 0, hide_sb = 0, sb_pass = 0;
    if (vtee_check_app_policy(NULL, 0, &dummy_allow, &rkp_pass, &hide_sb, &sb_pass) != 0) {
        return 0;
    }
    if (rkp_pass) return 1;
    if (g_sec_level == VTEE_SEC_STRONGBOX && sb_pass && !hide_sb) return 1;
    return 0;
}

static binder_status_t vtee_rkp_onTransact(
    AIBinder *binder,
    transaction_code_t code,
    const AParcel *in,
    AParcel *out
) {
    if (g_is_keymint_proc && code == KM_IRPC_TXN_GET_HARDWARE_INFO && out != NULL) {
        if (vtee_is_rkp_passthrough()) {
            shim_log(ANDROID_LOG_INFO, "rkp getHardwareInfo -> PASSTHROUGH (sec=%u)", g_sec_level);
            return g_orig_rkp_on_transact(binder, code, in, out);
        }
        AStatus *st = AStatus_fromExceptionCode(EX_ILLEGAL_ARGUMENT);
        binder_status_t rc = AParcel_writeStatusHeader(out, st);
        AStatus_delete(st);
        shim_log(ANDROID_LOG_INFO, "rkp getHardwareInfo -> ILLEGAL_ARG (sec=%u rc=%d)",
                 g_sec_level, (int)rc);
        return rc;
    }
    return g_orig_rkp_on_transact(binder, code, in, out);
}

static int soter_read_parcel_str(
    const AParcel *in,
    uint8_t *dst,
    size_t dst_cap,
    uint32_t *len_out
) {
    km_bytes_t s = {0};
    if (AParcel_readString(in, &s, km_str_alloc) != STATUS_OK) {
        km_bytes_free(&s);
        return -1;
    }
    size_t slen = (s.len > 0 && s.data) ? strlen((const char *)s.data) : 0;
    if (slen > dst_cap) slen = dst_cap;
    if (slen > 0) memcpy(dst, s.data, slen);
    *len_out = (uint32_t)slen;
    km_bytes_free(&s);
    return 0;
}

static binder_status_t soter_write_buffer_return(
    AParcel *out,
    const uint8_t *data,
    uint32_t len,
    int32_t soter_err
) {
    binder_status_t st = AParcel_writeInt32(out, 1);
    if (st != STATUS_OK) return st;
    int32_t size_pos = AParcel_getDataPosition(out);
    if ((st = AParcel_writeInt32(out, 0)) != STATUS_OK) return st;

    if (soter_err == 0 && data && len > 0) {
        if ((st = AParcel_writeByteArray(out, (const int8_t *)data, (int32_t)len)) != STATUS_OK) return st;
        if ((st = AParcel_writeInt32(out, (int32_t)len)) != STATUS_OK) return st;
    } else {
        if ((st = AParcel_writeByteArray(out, NULL, -1)) != STATUS_OK) return st;
        if ((st = AParcel_writeInt32(out, 0)) != STATUS_OK) return st;
    }

    int32_t end_pos = AParcel_getDataPosition(out);
    if ((st = AParcel_setDataPosition(out, size_pos)) != STATUS_OK) return st;
    if ((st = AParcel_writeInt32(out, end_pos - size_pos)) != STATUS_OK) return st;
    return AParcel_setDataPosition(out, end_pos);
}

static binder_status_t vtee_soter_onTransact(
    AIBinder *binder,
    transaction_code_t code,
    const AParcel *in,
    AParcel *out
) {
    if (!g_orig_soter_on_transact) return STATUS_INVALID_OPERATION;
    if (!g_ndk_ready || code < VTEE_SOTER_EXPORT_ASK || code > VTEE_SOTER_VERIFY_ATTK) {
        return g_orig_soter_on_transact(binder, code, in, out);
    }

    int32_t in_pos = AParcel_getDataPosition(in);
    vtee_soter_req_t *req = (vtee_soter_req_t *)calloc(1, sizeof(*req));
    if (!req) {
        AParcel_setDataPosition(in, in_pos);
        return g_orig_soter_on_transact(binder, code, in, out);
    }
    req->cmd = code;

    int parse_err = 0;
    int32_t uid_val = 0;
    int64_t sess_val = 0;
    uint32_t alen = 0;
    uint32_t clen = 0;
    switch (code) {
    case VTEE_SOTER_EXPORT_ASK:
    case VTEE_SOTER_GEN_ASK:
    case VTEE_SOTER_HAS_ASK:
    case VTEE_SOTER_REMOVE_ALL_UID:
        if (AParcel_readInt32(in, &uid_val) != STATUS_OK) parse_err = -1;
        req->uid = uid_val;
        break;
    case VTEE_SOTER_EXPORT_ATTK:
    case VTEE_SOTER_GET_DEVICE_ID:
    case VTEE_SOTER_VERIFY_ATTK:
        break;
    case VTEE_SOTER_EXPORT_AUTH:
    case VTEE_SOTER_GEN_AUTH:
    case VTEE_SOTER_HAS_AUTH:
    case VTEE_SOTER_REMOVE_AUTH:
        if (AParcel_readInt32(in, &uid_val) != STATUS_OK ||
            soter_read_parcel_str(in, req->alias, sizeof(req->alias), &alen) != 0) {
            parse_err = -1;
        }
        req->uid = uid_val;
        req->alias_len = alen;
        break;
    case VTEE_SOTER_FINISH_SIGN:
        if (AParcel_readInt64(in, &sess_val) != STATUS_OK) parse_err = -1;
        req->session = sess_val;
        break;
    case VTEE_SOTER_GEN_ATTK: {
        int8_t cn = 0;
        if (AParcel_readByte(in, &cn) != STATUS_OK) parse_err = -1;
        req->copy_num = (uint8_t)cn;
        break;
    }
    case VTEE_SOTER_INIT_SIGN:
        if (AParcel_readInt32(in, &uid_val) != STATUS_OK ||
            soter_read_parcel_str(in, req->alias, sizeof(req->alias), &alen) != 0 ||
            soter_read_parcel_str(in, req->challenge, sizeof(req->challenge), &clen) != 0) {
            parse_err = -1;
        }
        req->uid = uid_val;
        req->alias_len = alen;
        req->challenge_len = clen;
        break;
    default:
        parse_err = -1;
        break;
    }

    if (parse_err != 0) {
        shim_log(ANDROID_LOG_WARN, "soter parse_err code=%u", code);
        free(req);
        AParcel_setDataPosition(in, in_pos);
        return g_orig_soter_on_transact(binder, code, in, out);
    }

    uint8_t *vresp = NULL;
    uint32_t vresp_len = 0;
    if (vsock_vtee_call_raw(VTEE_OP_SOTER, req, (uint32_t)sizeof(*req),
                            sizeof(vtee_soter_resp_hdr_t), &vresp, &vresp_len) != 0) {
        free(req);
        free(vresp);
        AParcel_setDataPosition(in, in_pos);
        return g_orig_soter_on_transact(binder, code, in, out);
    }
    free(req);

    vtee_soter_resp_hdr_t rh;
    memcpy(&rh, vresp, sizeof(rh));
    if (rh.data_len > vresp_len - (uint32_t)sizeof(rh)) {
        free(vresp);
        AParcel_setDataPosition(in, in_pos);
        return g_orig_soter_on_transact(binder, code, in, out);
    }
    const uint8_t *payload = vresp + sizeof(rh);

    binder_status_t st = write_ok_status(out);
    if (st == STATUS_OK) {
        if (code == VTEE_SOTER_INIT_SIGN) {
            if ((st = AParcel_writeInt32(out, 1)) == STATUS_OK) {
                int32_t sp = AParcel_getDataPosition(out);
                if ((st = AParcel_writeInt32(out, 0)) == STATUS_OK &&
                    (st = AParcel_writeInt32(out, rh.soter_err)) == STATUS_OK &&
                    (st = AParcel_writeInt64(out, rh.session)) == STATUS_OK) {
                    int32_t ep = AParcel_getDataPosition(out);
                    if ((st = AParcel_setDataPosition(out, sp)) == STATUS_OK &&
                        (st = AParcel_writeInt32(out, ep - sp)) == STATUS_OK) {
                        st = AParcel_setDataPosition(out, ep);
                    }
                }
            }
        } else {
            st = AParcel_writeInt32(out, rh.soter_err);
            if (st == STATUS_OK &&
                (code == VTEE_SOTER_EXPORT_ASK ||
                 code == VTEE_SOTER_EXPORT_ATTK ||
                 code == VTEE_SOTER_EXPORT_AUTH ||
                 code == VTEE_SOTER_FINISH_SIGN ||
                 code == VTEE_SOTER_GET_DEVICE_ID)) {
                st = soter_write_buffer_return(out, payload, rh.data_len, rh.soter_err);
            }
        }
    }

    shim_log(st == STATUS_OK ? ANDROID_LOG_INFO : ANDROID_LOG_WARN,
             "soter cmd=%u err=%d data=%u sess=0x%llx st=%d",
             code, rh.soter_err, rh.data_len, (unsigned long long)rh.session, (int)st);
    free(vresp);
    return st;
}

__attribute__((visibility("default"))) AIBinder_Class *VTEE_Binder_Cls_defin(
    const char *interfaceDescriptor,
    AIBinder_Class_onCreate onCreate,
    AIBinder_Class_onDestroy onDestroy,
    AIBinder_Class_onTransact onTransact
) {
    ensure_init();
    int hooked_km = (interfaceDescriptor && strcmp(interfaceDescriptor, KM_IKEYMINT_DESC) == 0 && onTransact != NULL);
    int hooked_rkp = (g_is_keymint_proc && interfaceDescriptor &&
                      strcmp(interfaceDescriptor, KM_IRPC_DESC) == 0 && onTransact != NULL);
    int hooked_soter = (g_is_soter_proc && interfaceDescriptor &&
                        strcmp(interfaceDescriptor, SOTER_ISOTER_DESC) == 0 && onTransact != NULL);
    shim_log(ANDROID_LOG_INFO, "define_class desc=%s hooked_km=%d hooked_rkp=%d hooked_soter=%d",
             interfaceDescriptor ? interfaceDescriptor : "(null)", hooked_km, hooked_rkp, hooked_soter);

    if (hooked_km) {
        g_orig_km_on_transact = onTransact;
        return AIBinder_Class_define(interfaceDescriptor, onCreate, onDestroy, vtee_km_onTransact);
    }
    if (hooked_rkp) {
        g_orig_rkp_on_transact = onTransact;
        return AIBinder_Class_define(interfaceDescriptor, onCreate, onDestroy, vtee_rkp_onTransact);
    }
    if (hooked_soter) {
        g_orig_soter_on_transact = onTransact;
        return AIBinder_Class_define(interfaceDescriptor, onCreate, onDestroy, vtee_soter_onTransact);
    }
    return AIBinder_Class_define(interfaceDescriptor, onCreate, onDestroy, onTransact);
}

extern binder_status_t AServiceManager_addService(AIBinder *binder, const char *instance);

static int is_strongbox_hidden_by_config(void) {
    int fd = open("/odm/etc/permissions/android.hardware.hardware_keystore.jc-strongbox-keymint3.nxp.xml",
                  O_RDONLY | O_CLOEXEC);
    if (fd < 0) return 0;
    char buf[2048];
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0) return 0;
    buf[n] = '\0';
    return (strstr(buf, "android.hardware.strongbox_keystore") == NULL) ? 1 : 0;
}

__attribute__((visibility("default"))) binder_status_t VTEE_SrvMgr_addService____(
    AIBinder *binder,
    const char *instance
) {
    ensure_init();
    if (instance != NULL &&
        (strcmp(instance, "android.hardware.security.keymint.IKeyMintDevice/strongbox") == 0 ||
         strcmp(instance, "android.hardware.security.keymint.IRemotelyProvisionedComponent/strongbox") == 0) &&
        is_strongbox_hidden_by_config()) {
        shim_log(ANDROID_LOG_INFO, "hide_strongbox: suppressing AServiceManager_addService(%s)", instance);
        return STATUS_OK;
    }
    return AServiceManager_addService(binder, instance);
}
