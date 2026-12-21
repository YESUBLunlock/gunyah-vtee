#include "km_parcel.h"
#include "vtee_proto.h"

#include <ctype.h>
#include <errno.h>
#include <linux/vm_sockets.h>
#include <openssl/evp.h>
#include <openssl/objects.h>
#include <openssl/rand.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define ANDROID_KEY_ATTESTATION_OID "1.3.6.1.4.1.11129.2.1.17"

typedef struct {
    int direct_mode;
    int direct_vtak_mode;
    int has_boot_key;
    uint8_t boot_key[32];
    int has_boot_hash;
    uint8_t boot_hash[32];
    uint32_t expected_os_version;
    uint32_t expected_os_patch;
    uint32_t expected_vendor_patch;
    uint32_t expected_boot_patch;
    uint8_t app_id[2048];
    uint32_t app_id_len;
} proof_opts_t;

/* Sample DER AttestationApplicationId for io.github.vvb2060.keyattestation */
static const uint8_t DEFAULT_APP_ID_DER[] = {
    0x30, 0x4E,
    0x31, 0x28,
    0x30, 0x26,
    0x04, 0x21,
    'i','o','.','g','i','t','h','u','b','.','v','v','b','2','0','6','0','.','k','e','y','a','t','t','e','s','t','a','t','i','o','n',
    0x02, 0x01, 0x01,
    0x31, 0x22,
    0x04, 0x20,
    0xAA, 0xBB, 0xCC, 0xDD, 0x11, 0x22, 0x33, 0x44,
    0x55, 0x66, 0x77, 0x88, 0x99, 0x00, 0xAA, 0xBB,
    0xCC, 0xDD, 0xEE, 0xFF, 0x10, 0x20, 0x30, 0x40,
    0x50, 0x60, 0x70, 0x80, 0x90, 0xA0, 0xB0, 0xC0
};

static void *dummy_onCreate(void *args) { (void)args; return NULL; }
static void dummy_onDestroy(void *ud) { (void)ud; }
static binder_status_t dummy_onTransact(AIBinder *b, transaction_code_t c, const AParcel *in, AParcel *out) {
    (void)b; (void)c; (void)in; (void)out;
    return STATUS_INVALID_OPERATION;
}

static const uint8_t *find_subseq(const uint8_t *hay, size_t hlen, const uint8_t *needle, size_t nlen) {
    if (nlen == 0 || hlen < nlen) return NULL;
    for (size_t i = 0; i <= hlen - nlen; i++) {
        if (memcmp(hay + i, needle, nlen) == 0) return hay + i;
    }
    return NULL;
}

static double elapsed_ms(const struct timespec *t0, const struct timespec *t1) {
    return (double)(t1->tv_sec - t0->tv_sec) * 1000.0 + (double)(t1->tv_nsec - t0->tv_nsec) / 1e6;
}

static int read_bin32_file(const char *path, uint8_t out[32]) {
    FILE *fp = fopen(path, "rb");
    if (!fp) return -1;
    uint8_t buf[128];
    size_t n = fread(buf, 1, sizeof(buf), fp);
    fclose(fp);
    if (n == 32) {
        memcpy(out, buf, 32);
        return 0;
    }
    return -1;
}

static int decode_hex(const char *hex, uint8_t *out, size_t max_out, uint32_t *out_len) {
    size_t n = 0;
    for (const char *p = hex; *p; p++) {
        if (isspace((unsigned char)*p) || *p == ':') continue;
        if (!isxdigit((unsigned char)p[0]) || !isxdigit((unsigned char)p[1]) || n >= max_out) return -1;
        unsigned v = 0;
        if (sscanf(p, "%2x", &v) != 1) return -1;
        out[n++] = (uint8_t)v;
        p++;
    }
    *out_len = (uint32_t)n;
    return n > 0 ? 0 : -1;
}

static size_t encode_ctx_uint_der(uint32_t tag_num, uint64_t val, uint8_t *out) {
    uint8_t ibuf[9];
    size_t in = 0;
    if (val == 0) {
        ibuf[0] = 0;
        in = 1;
    } else {
        uint8_t tmp[9];
        size_t tn = 0;
        uint64_t v = val;
        while (v > 0) {
            tmp[sizeof(tmp) - 1 - tn] = (uint8_t)(v & 0xFFu);
            v >>= 8;
            tn++;
        }
        size_t start = sizeof(tmp) - tn;
        if (tmp[start] & 0x80u) {
            ibuf[0] = 0x00;
            memcpy(ibuf + 1, tmp + start, tn);
            in = tn + 1;
        } else {
            memcpy(ibuf, tmp + start, tn);
            in = tn;
        }
    }

    size_t pos = 0;
    if (tag_num < 31u) {
        out[pos++] = (uint8_t)(0xA0u | tag_num);
    } else {
        out[pos++] = 0xBFu;
        uint8_t enc[6];
        size_t n = 0;
        uint32_t v = tag_num;
        do {
            enc[sizeof(enc) - 1 - n] = (uint8_t)(v & 0x7Fu);
            v >>= 7;
            n++;
        } while (v > 0);
        for (size_t i = 0; i + 1 < n; i++) {
            enc[sizeof(enc) - n + i] |= 0x80u;
        }
        memcpy(out + pos, enc + sizeof(enc) - n, n);
        pos += n;
    }
    out[pos++] = (uint8_t)(2u + in);
    out[pos++] = 0x02u;
    out[pos++] = (uint8_t)in;
    memcpy(out + pos, ibuf, in);
    pos += in;
    return pos;
}

static int connect_vsock(uint32_t cid, uint32_t port) {
    struct sockaddr_vm addr;
    memset(&addr, 0, sizeof(addr));
    addr.svm_family = AF_VSOCK;
    addr.svm_cid = cid;
    addr.svm_port = port;
    for (int i = 0; i < 40; i++) {
        int fd = socket(AF_VSOCK, SOCK_STREAM, 0);
        if (fd < 0) return -1;
        if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) == 0) return fd;
        close(fd);
        usleep(100000);
    }
    return -1;
}

static int call_generate_key(
    const km_ndk_t *n,
    AIBinder *km,
    int with_attestation,
    const uint8_t *challenge,
    uint32_t challenge_len,
    const uint8_t *app_id,
    uint32_t app_id_len,
    km_creation_parsed_t *parsed_out,
    int32_t *svc_err_out
) {
    AParcel *in = NULL;
    AParcel *out = NULL;
    if (n->AIBinder_prepareTransaction(km, &in) != STATUS_OK || !in) {
        fprintf(stderr, "  AIBinder_prepareTransaction(generateKey) failed\n");
        return -1;
    }

    static const uint8_t test_serial[8] = {0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88};
    int32_t param_count = with_attestation ? 16 : 10;
    n->AParcel_writeInt32(in, param_count);
    km_write_param_i32(n, in, KM_TAG_ALGORITHM, KM_VAL_ALGORITHM, KM_ALG_EC);
    km_write_param_i32(n, in, KM_TAG_EC_CURVE, KM_VAL_EC_CURVE, KM_EC_CURVE_P_256);
    km_write_param_i32(n, in, KM_TAG_KEY_SIZE, KM_VAL_INT, 256);
    km_write_param_i32(n, in, KM_TAG_PURPOSE, KM_VAL_PURPOSE, KM_PURPOSE_SIGN);
    km_write_param_i32(n, in, KM_TAG_PURPOSE, KM_VAL_PURPOSE, KM_PURPOSE_VERIFY);
    km_write_param_i32(n, in, KM_TAG_DIGEST, KM_VAL_DIGEST, KM_DIGEST_SHA_2_256);
    km_write_param_bool(n, in, KM_TAG_NO_AUTH_REQUIRED, true);
    km_write_param_i64(n, in, KM_TAG_CREATION_DATETIME, KM_VAL_DATETIME, 1765980000000LL);
    km_write_param_i64(n, in, KM_TAG_CERTIFICATE_NOT_BEFORE, KM_VAL_DATETIME, 1704067200000LL);
    km_write_param_i64(n, in, KM_TAG_CERTIFICATE_NOT_AFTER, KM_VAL_DATETIME, 2051222400000LL);
    if (with_attestation) {
        km_write_param_i64(n, in, KM_TAG_ACTIVE_DATETIME, KM_VAL_DATETIME, 1797400000000LL);
        km_write_param_i64(n, in, KM_TAG_ORIGINATION_EXPIRE_DATETIME, KM_VAL_DATETIME, 1897400000000LL);
        km_write_param_i64(n, in, KM_TAG_USAGE_EXPIRE_DATETIME, KM_VAL_DATETIME, 1897400000000LL);
        km_write_param_bytes(n, in, KM_TAG_CERTIFICATE_SERIAL, test_serial, (int32_t)sizeof(test_serial));
        km_write_param_bytes(n, in, KM_TAG_ATTESTATION_CHALLENGE, challenge, (int32_t)challenge_len);
        km_write_param_bytes(n, in, KM_TAG_ATTESTATION_APPLICATION_ID, app_id, (int32_t)app_id_len);
    }
    n->AParcel_writeInt32(in, 0); /* @nullable AttestationKey = null */

    binder_status_t st = n->AIBinder_transact(km, KM_TXN_GENERATE_KEY, &in, &out, 0);
    if (st != STATUS_OK || !out) {
        fprintf(stderr, "  AIBinder_transact(generateKey) binder error=%d\n", st);
        if (out) n->AParcel_delete(out);
        return -1;
    }

    int rc = km_parse_creation_result(n, out, parsed_out, svc_err_out);
    n->AParcel_delete(out);
    return rc;
}

static int call_hw_sign(
    const km_ndk_t *n,
    AIBinder *km,
    const AIBinder_Class *op_cls,
    const km_bytes_t *key_blob,
    const uint8_t *msg,
    int32_t msg_len,
    km_bytes_t *sig_out
) {
    AParcel *in = NULL, *out = NULL;
    if (n->AIBinder_prepareTransaction(km, &in) != STATUS_OK || !in) return -1;

    n->AParcel_writeInt32(in, KM_PURPOSE_SIGN);
    n->AParcel_writeByteArray(in, (const int8_t *)key_blob->data, key_blob->len);
    n->AParcel_writeInt32(in, 2); /* params: ALGORITHM, DIGEST */
    km_write_param_i32(n, in, KM_TAG_ALGORITHM, KM_VAL_ALGORITHM, KM_ALG_EC);
    km_write_param_i32(n, in, KM_TAG_DIGEST, KM_VAL_DIGEST, KM_DIGEST_SHA_2_256);
    n->AParcel_writeInt32(in, 0); /* @nullable HardwareAuthToken = null */

    binder_status_t bst = n->AIBinder_transact(km, KM_TXN_BEGIN, &in, &out, 0);
    if (bst != STATUS_OK || !out) {
        fprintf(stderr, "  begin() binder error=%d\n", bst);
        if (out) n->AParcel_delete(out);
        return -1;
    }

    AStatus *st = NULL;
    if (n->AParcel_readStatusHeader(out, &st) != STATUS_OK || !st || !n->AStatus_isOk(st)) {
        int32_t se = st ? n->AStatus_getServiceSpecificError(st) : -1;
        fprintf(stderr, "  begin() HAL error=%d ex=%d\n", se, st ? n->AStatus_getExceptionCode(st) : -1);
        if (st) n->AStatus_delete(st);
        n->AParcel_delete(out);
        return -1;
    }
    n->AStatus_delete(st);

    int32_t bnn = 0, bsz = 0, pcount = 0;
    int64_t challenge = 0;
    AIBinder *op_binder = NULL;
    if (n->AParcel_readInt32(out, &bnn) != STATUS_OK || bnn != 1 ||
        n->AParcel_readInt32(out, &bsz) != STATUS_OK ||
        n->AParcel_readInt64(out, &challenge) != STATUS_OK ||
        n->AParcel_readInt32(out, &pcount) != STATUS_OK) {
        n->AParcel_delete(out);
        return -1;
    }
    for (int32_t i = 0; i < pcount; i++) {
        int32_t pnn = 0, psz = 0;
        n->AParcel_readInt32(out, &pnn);
        int32_t sp = n->AParcel_getDataPosition(out);
        n->AParcel_readInt32(out, &psz);
        n->AParcel_setDataPosition(out, sp + psz);
    }
    if (n->AParcel_readStrongBinder(out, &op_binder) != STATUS_OK || !op_binder) {
        n->AParcel_delete(out);
        return -1;
    }
    n->AParcel_delete(out);
    out = NULL;

    if (!n->AIBinder_associateClass(op_binder, op_cls)) {
        fprintf(stderr, "  AIBinder_associateClass(IKeyMintOperation) failed\n");
        n->AIBinder_decStrong(op_binder);
        return -1;
    }

    if (n->AIBinder_prepareTransaction(op_binder, &in) != STATUS_OK || !in) {
        n->AIBinder_decStrong(op_binder);
        return -1;
    }
    n->AParcel_writeByteArray(in, (const int8_t *)msg, msg_len);
    n->AParcel_writeByteArray(in, NULL, -1); /* @nullable signature */
    n->AParcel_writeInt32(in, 0);            /* @nullable authToken */
    n->AParcel_writeInt32(in, 0);            /* @nullable timestampToken */
    n->AParcel_writeByteArray(in, NULL, -1); /* @nullable confirmationToken */

    bst = n->AIBinder_transact(op_binder, KM_OP_TXN_FINISH, &in, &out, 0);
    n->AIBinder_decStrong(op_binder);
    if (bst != STATUS_OK || !out) {
        fprintf(stderr, "  operation::finish() binder error=%d\n", bst);
        if (out) n->AParcel_delete(out);
        return -1;
    }

    if (n->AParcel_readStatusHeader(out, &st) != STATUS_OK || !st || !n->AStatus_isOk(st)) {
        int32_t se = st ? n->AStatus_getServiceSpecificError(st) : -1;
        fprintf(stderr, "  operation::finish() HAL error=%d\n", se);
        if (st) n->AStatus_delete(st);
        n->AParcel_delete(out);
        return -1;
    }
    n->AStatus_delete(st);

    int rc = (n->AParcel_readByteArray(out, sig_out, km_byte_alloc) == STATUS_OK) ? 0 : -1;
    n->AParcel_delete(out);
    return rc;
}

static int call_delete_key_rc(const km_ndk_t *n, AIBinder *km, const km_bytes_t *key_blob) {
    AParcel *in = NULL, *out = NULL;
    if (n->AIBinder_prepareTransaction(km, &in) != STATUS_OK || !in) return -1;
    n->AParcel_writeByteArray(in, (const int8_t *)key_blob->data, key_blob->len);
    int ok = 0;
    if (n->AIBinder_transact(km, KM_TXN_DELETE_KEY, &in, &out, 0) == STATUS_OK && out) {
        AStatus *st = NULL;
        if (n->AParcel_readStatusHeader(out, &st) == STATUS_OK && st) {
            ok = n->AStatus_isOk(st) ? 1 : 0;
            n->AStatus_delete(st);
        }
    }
    if (out) n->AParcel_delete(out);
    return ok ? 0 : -1;
}

static void call_delete_key(const km_ndk_t *n, AIBinder *km, const km_bytes_t *key_blob) {
    (void)call_delete_key_rc(n, km, key_blob);
}

static int check_leaf_serial_and_validity(const uint8_t *leaf_der, size_t leaf_len,
                                          int *serial_ok_out, int *validity_tags_ok_out) {
    *serial_ok_out = 0;
    *validity_tags_ok_out = 0;
    const uint8_t *p = leaf_der;
    X509 *x = d2i_X509(NULL, &p, (long)leaf_len);
    if (!x) return -1;

    static const uint8_t exp_serial[8] = {0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88};
    const ASN1_INTEGER *sn = X509_get0_serialNumber(x);
    if (sn && ASN1_STRING_length(sn) == 8 &&
        memcmp(ASN1_STRING_get0_data(sn), exp_serial, 8) == 0) {
        *serial_ok_out = 1;
    }

    ASN1_OBJECT *obj = OBJ_txt2obj(ANDROID_KEY_ATTESTATION_OID, 1);
    int idx = obj ? X509_get_ext_by_OBJ(x, obj, -1) : -1;
    ASN1_OBJECT_free(obj);
    X509_EXTENSION *ext = (idx >= 0) ? X509_get_ext(x, idx) : NULL;
    ASN1_OCTET_STRING *oct = ext ? X509_EXTENSION_get_data(ext) : NULL;
    if (oct) {
        const uint8_t *ed = ASN1_STRING_get0_data(oct);
        size_t elen = (size_t)ASN1_STRING_length(oct);
        uint8_t t400[16], t401[16], t402[16];
        size_t l400 = encode_ctx_uint_der(400u, 1797400000000ULL, t400);
        size_t l401 = encode_ctx_uint_der(401u, 1897400000000ULL, t401);
        size_t l402 = encode_ctx_uint_der(402u, 1897400000000ULL, t402);
        if (find_subseq(ed, elen, t400, l400) != NULL &&
            find_subseq(ed, elen, t401, l401) != NULL &&
            find_subseq(ed, elen, t402, l402) != NULL) {
            *validity_tags_ok_out = 1;
        }
    }
    X509_free(x);
    return (*serial_ok_out && *validity_tags_ok_out) ? 0 : -1;
}

static int verify_attestation_result(
    const uint8_t *const *certs,
    const uint32_t *cert_lens,
    uint32_t cert_count,
    const uint8_t *challenge,
    size_t challenge_len,
    const uint8_t *msg,
    size_t msg_len,
    const km_bytes_t *hw_sig,
    const proof_opts_t *opts
) {
    if (cert_count < 2 || cert_count > 16) return -1;

    X509 *xs[16] = {0};
    int parse_ok = 1;
    for (uint32_t i = 0; i < cert_count; i++) {
        const uint8_t *xp = certs[i];
        xs[i] = d2i_X509(NULL, &xp, (long)cert_lens[i]);
        if (!xs[i]) { parse_ok = 0; break; }
    }

    int chain_verify_live = 0;
    int chain_verify_notime = 0;
    if (parse_ok) {
        X509_STORE *store = X509_STORE_new();
        STACK_OF(X509) *untrusted = sk_X509_new_null();
        if (store && untrusted) {
            X509_STORE_add_cert(store, xs[cert_count - 1]);
            for (uint32_t i = 1; i + 1 < cert_count; i++) {
                sk_X509_push(untrusted, xs[i]);
            }
            X509_STORE_CTX *ctx1 = X509_STORE_CTX_new();
            if (ctx1 && X509_STORE_CTX_init(ctx1, store, xs[0], untrusted) == 1) {
                chain_verify_live = (X509_verify_cert(ctx1) == 1);
            }
            X509_STORE_CTX_free(ctx1);

            X509_STORE_set_flags(store, X509_V_FLAG_NO_CHECK_TIME);
            X509_STORE_CTX *ctx2 = X509_STORE_CTX_new();
            if (ctx2 && X509_STORE_CTX_init(ctx2, store, xs[0], untrusted) == 1) {
                chain_verify_notime = (X509_verify_cert(ctx2) == 1);
            }
            X509_STORE_CTX_free(ctx2);
        }
        sk_X509_free(untrusted);
        X509_STORE_free(store);
    }

    EVP_PKEY *leaf_pub = (parse_ok && xs[0]) ? X509_get0_pubkey(xs[0]) : NULL;
    int hw_sig_ok = 0;
    if (leaf_pub) {
        EVP_MD_CTX *mctx = EVP_MD_CTX_new();
        if (mctx &&
            EVP_DigestVerifyInit(mctx, NULL, EVP_sha256(), NULL, leaf_pub) == 1 &&
            EVP_DigestVerify(mctx, hw_sig->data, (size_t)hw_sig->len, msg, msg_len) == 1) {
            hw_sig_ok = 1;
        }
        EVP_MD_CTX_free(mctx);
    }

    ASN1_OBJECT *obj = OBJ_txt2obj(ANDROID_KEY_ATTESTATION_OID, 1);
    int oid_idx = (parse_ok && xs[0] && obj) ? X509_get_ext_by_OBJ(xs[0], obj, -1) : -1;
    ASN1_OBJECT_free(obj);
    X509_EXTENSION *ext = (oid_idx >= 0) ? X509_get_ext(xs[0], oid_idx) : NULL;
    ASN1_OCTET_STRING *oct = ext ? X509_EXTENSION_get_data(ext) : NULL;

    int ch_ok = 0, app_id_ok = 0, rot_ok = 0, patches_ok = 0;
    if (oct) {
        const uint8_t *ed = ASN1_STRING_get0_data(oct);
        size_t elen = (size_t)ASN1_STRING_length(oct);

        ch_ok = find_subseq(ed, elen, challenge, challenge_len) != NULL;
        app_id_ok = find_subseq(ed, elen, opts->app_id, opts->app_id_len) != NULL;

        if (opts->has_boot_key && opts->has_boot_hash) {
            uint8_t rot_pattern[74];
            rot_pattern[0] = 0x04; rot_pattern[1] = 0x20;
            memcpy(rot_pattern + 2, opts->boot_key, 32);
            rot_pattern[34] = 0x01; rot_pattern[35] = 0x01; rot_pattern[36] = 0xFF;
            rot_pattern[37] = 0x0A; rot_pattern[38] = 0x01; rot_pattern[39] = 0x00;
            rot_pattern[40] = 0x04; rot_pattern[41] = 0x20;
            memcpy(rot_pattern + 42, opts->boot_hash, 32);
            rot_ok = find_subseq(ed, elen, rot_pattern, sizeof(rot_pattern)) != NULL;
        } else {
            const uint8_t locked_verified[6] = {0x01, 0x01, 0xFF, 0x0A, 0x01, 0x00};
            rot_ok = find_subseq(ed, elen, locked_verified, sizeof(locked_verified)) != NULL;
        }

        uint8_t p705[16], p706[16], p718[16], p719[16];
        size_t n705 = encode_ctx_uint_der(705u, opts->expected_os_version, p705);
        size_t n706 = encode_ctx_uint_der(706u, opts->expected_os_patch, p706);
        size_t n718 = encode_ctx_uint_der(718u, opts->expected_vendor_patch, p718);
        size_t n719 = encode_ctx_uint_der(719u, opts->expected_boot_patch, p719);
        patches_ok = (find_subseq(ed, elen, p705, n705) != NULL &&
                      find_subseq(ed, elen, p706, n706) != NULL &&
                      find_subseq(ed, elen, p718, n718) != NULL &&
                      find_subseq(ed, elen, p719, n719) != NULL);
    }

    printf("  Crypto check: certs=%u chain_verify_live=%d chain_verify_notime=%d hw_silicon_sig_verify=%d oid_idx=%d ch_ok=%d app_id_ok=%d rot_exact_match=%d patches_ok=%d\n",
           cert_count, chain_verify_live, chain_verify_notime, hw_sig_ok, oid_idx,
           ch_ok, app_id_ok, rot_ok, patches_ok);

    for (uint32_t i = 0; i < cert_count; i++) X509_free(xs[i]);
    return (chain_verify_live == 1 && hw_sig_ok == 1 && oid_idx >= 0 &&
            ch_ok == 1 && app_id_ok == 1 && rot_ok == 1 && patches_ok == 1) ? 0 : -1;
}

static int extract_cert_subject_der(
    const uint8_t *cert_der,
    size_t cert_len,
    uint8_t *out,
    size_t cap,
    uint32_t *len_out
) {
    const uint8_t *p = cert_der;
    X509 *x = d2i_X509(NULL, &p, (long)cert_len);
    if (!x) return -1;
    int slen = i2d_X509_NAME(X509_get_subject_name(x), NULL);
    if (slen <= 0 || (size_t)slen > cap) {
        X509_free(x);
        return -1;
    }
    uint8_t *wp = out;
    if (i2d_X509_NAME(X509_get_subject_name(x), &wp) != slen) {
        X509_free(x);
        return -1;
    }
    *len_out = (uint32_t)slen;
    X509_free(x);
    return 0;
}

static int check_leaf_has_dev_ids(const uint8_t *leaf_der, size_t leaf_len) {
    const uint8_t *p = leaf_der;
    X509 *x = d2i_X509(NULL, &p, (long)leaf_len);
    if (!x) return 0;
    ASN1_OBJECT *obj = OBJ_txt2obj(ANDROID_KEY_ATTESTATION_OID, 1);
    int idx = obj ? X509_get_ext_by_OBJ(x, obj, -1) : -1;
    ASN1_OBJECT_free(obj);
    X509_EXTENSION *ext = (idx >= 0) ? X509_get_ext(x, idx) : NULL;
    ASN1_OCTET_STRING *oct = ext ? X509_EXTENSION_get_data(ext) : NULL;
    int ok = 0;
    if (oct) {
        const uint8_t *ed = ASN1_STRING_get0_data(oct);
        size_t elen = (size_t)ASN1_STRING_length(oct);
        ok = (find_subseq(ed, elen, (const uint8_t *)"OnePlus", 7) != NULL &&
              find_subseq(ed, elen, (const uint8_t *)"OP5D55L1", 8) != NULL &&
              find_subseq(ed, elen, (const uint8_t *)"CPH2649IN", 9) != NULL &&
              find_subseq(ed, elen, (const uint8_t *)"CPH2649", 7) != NULL);
    }
    X509_free(x);
    return ok;
}

static int call_generate_vtak_key(
    const km_ndk_t *n,
    AIBinder *km,
    const uint8_t *challenge,
    uint32_t challenge_len,
    km_creation_parsed_t *parsed_out,
    int32_t *svc_err_out
) {
    AParcel *in = NULL, *out = NULL;
    if (n->AIBinder_prepareTransaction(km, &in) != STATUS_OK || !in) return -1;

    static const uint8_t subj_der[] = {
        0x30, 0x1F, 0x31, 0x1D, 0x30, 0x1B, 0x06, 0x03, 0x55, 0x04, 0x03, 0x13, 0x14,
        'A','n','d','r','o','i','d',' ','K','e','y','s','t','o','r','e',' ','K','e','y'
    };
    int32_t param_count = (challenge && challenge_len > 0) ? 10 : 9;
    n->AParcel_writeInt32(in, param_count);
    km_write_param_i32(n, in, KM_TAG_ALGORITHM, KM_VAL_ALGORITHM, KM_ALG_EC);
    km_write_param_i32(n, in, KM_TAG_EC_CURVE, KM_VAL_EC_CURVE, KM_EC_CURVE_P_256);
    km_write_param_i32(n, in, KM_TAG_KEY_SIZE, KM_VAL_INT, 256);
    km_write_param_i32(n, in, KM_TAG_PURPOSE, KM_VAL_PURPOSE, KM_PURPOSE_ATTEST_KEY);
    km_write_param_bool(n, in, KM_TAG_NO_AUTH_REQUIRED, true);
    km_write_param_i64(n, in, KM_TAG_CREATION_DATETIME, KM_VAL_DATETIME, 1765980000000LL);
    km_write_param_i64(n, in, KM_TAG_CERTIFICATE_NOT_BEFORE, KM_VAL_DATETIME, 1704067200000LL);
    km_write_param_i64(n, in, KM_TAG_CERTIFICATE_NOT_AFTER, KM_VAL_DATETIME, 2051222400000LL);
    km_write_param_bytes(n, in, KM_TAG_CERTIFICATE_SUBJECT, subj_der, (int32_t)sizeof(subj_der));
    if (challenge && challenge_len > 0) {
        km_write_param_bytes(n, in, KM_TAG_ATTESTATION_CHALLENGE, challenge, (int32_t)challenge_len);
    }
    n->AParcel_writeInt32(in, 0); /* @nullable AttestationKey = null */

    binder_status_t st = n->AIBinder_transact(km, KM_TXN_GENERATE_KEY, &in, &out, 0);
    if (st != STATUS_OK || !out) {
        if (out) n->AParcel_delete(out);
        return -1;
    }
    int rc = km_parse_creation_result(n, out, parsed_out, svc_err_out);
    n->AParcel_delete(out);
    return rc;
}

static int call_generate_vtak_child_key(
    const km_ndk_t *n,
    AIBinder *km,
    const km_bytes_t *vtak_blob,
    const uint8_t *issuer_subj_der,
    uint32_t issuer_subj_len,
    const uint8_t *challenge,
    uint32_t challenge_len,
    const uint8_t *app_id,
    uint32_t app_id_len,
    km_creation_parsed_t *parsed_out,
    int32_t *svc_err_out
) {
    AParcel *in = NULL, *out = NULL;
    if (n->AIBinder_prepareTransaction(km, &in) != STATUS_OK || !in) return -1;

    n->AParcel_writeInt32(in, 17);
    km_write_param_i32(n, in, KM_TAG_ALGORITHM, KM_VAL_ALGORITHM, KM_ALG_EC);
    km_write_param_i32(n, in, KM_TAG_EC_CURVE, KM_VAL_EC_CURVE, KM_EC_CURVE_P_256);
    km_write_param_i32(n, in, KM_TAG_KEY_SIZE, KM_VAL_INT, 256);
    km_write_param_i32(n, in, KM_TAG_PURPOSE, KM_VAL_PURPOSE, KM_PURPOSE_SIGN);
    km_write_param_i32(n, in, KM_TAG_PURPOSE, KM_VAL_PURPOSE, KM_PURPOSE_VERIFY);
    km_write_param_i32(n, in, KM_TAG_DIGEST, KM_VAL_DIGEST, KM_DIGEST_SHA_2_256);
    km_write_param_bool(n, in, KM_TAG_NO_AUTH_REQUIRED, true);
    km_write_param_i64(n, in, KM_TAG_CREATION_DATETIME, KM_VAL_DATETIME, 1765980000000LL);
    km_write_param_i64(n, in, KM_TAG_CERTIFICATE_NOT_BEFORE, KM_VAL_DATETIME, 1704067200000LL);
    km_write_param_i64(n, in, KM_TAG_CERTIFICATE_NOT_AFTER, KM_VAL_DATETIME, 2051222400000LL);
    km_write_param_bytes(n, in, KM_TAG_ATTESTATION_CHALLENGE, challenge, (int32_t)challenge_len);
    km_write_param_bytes(n, in, KM_TAG_ATTESTATION_APPLICATION_ID, app_id, (int32_t)app_id_len);
    km_write_param_bytes(n, in, KM_TAG_ATTESTATION_ID_BRAND, (const uint8_t *)"OnePlus", 7);
    km_write_param_bytes(n, in, KM_TAG_ATTESTATION_ID_DEVICE, (const uint8_t *)"OP5D55L1", 8);
    km_write_param_bytes(n, in, KM_TAG_ATTESTATION_ID_PRODUCT, (const uint8_t *)"CPH2649IN", 9);
    km_write_param_bytes(n, in, KM_TAG_ATTESTATION_ID_MANUFACTURER, (const uint8_t *)"OnePlus", 7);
    km_write_param_bytes(n, in, KM_TAG_ATTESTATION_ID_MODEL, (const uint8_t *)"CPH2649", 7);

    /* Non-null AttestationKey parcelable (km_parcel_begin writes nonNull=1 + size placeholder) */
    int32_t ak_sp = 0;
    km_parcel_begin(n, in, &ak_sp);
    n->AParcel_writeByteArray(in, (const int8_t *)vtak_blob->data, vtak_blob->len);
    n->AParcel_writeInt32(in, 0); /* attestKeyParams = [] */
    n->AParcel_writeByteArray(in, (const int8_t *)issuer_subj_der, (int32_t)issuer_subj_len);
    km_parcel_end(n, in, ak_sp);

    binder_status_t st = n->AIBinder_transact(km, KM_TXN_GENERATE_KEY, &in, &out, 0);
    if (st != STATUS_OK || !out) {
        if (out) n->AParcel_delete(out);
        return -1;
    }
    int rc = km_parse_creation_result(n, out, parsed_out, svc_err_out);
    n->AParcel_delete(out);
    return rc;
}

static int run_direct_vtak_proof(
    const km_ndk_t *n,
    const AIBinder_Class *km_cls,
    const AIBinder_Class *op_cls,
    const char *label,
    const char *svc_name,
    uint32_t sec_level,
    const proof_opts_t *opts
) {
    printf("\n=== Direct VTAK AttestKey Proof: %s (%s) ===\n", label, svc_name);
    AIBinder *km = n->AServiceManager_checkService(svc_name);
    if (!km) {
        printf("  SKIP: service not found\n");
        return -1;
    }
    if (!n->AIBinder_associateClass(km, km_cls)) {
        n->AIBinder_decStrong(km);
        return -1;
    }

    uint8_t ak_ch[32];
    RAND_bytes(ak_ch, sizeof(ak_ch));
    uint8_t child_ch[32];
    RAND_bytes(child_ch, sizeof(child_ch));

    km_creation_parsed_t ak_res = {0};
    int32_t ak_err = 0;
    if (call_generate_vtak_key(n, km, ak_ch, sizeof(ak_ch), &ak_res, &ak_err) != 0 ||
        ak_res.key_blob.len < (int32_t)VTEE_VTAK_HDR_LEN ||
        memcmp(ak_res.key_blob.data, "VTAK", 4) != 0 ||
        ak_res.cert_count < 5 || ak_res.leaf_cert.len <= 0) {
        printf("  [1] FAIL: generate VTAK key failed err=%d blob_len=%d certs=%d\n",
               ak_err, ak_res.key_blob.len, ak_res.cert_count);
        km_creation_parsed_free(&ak_res);
        n->AIBinder_decStrong(km);
        return -1;
    }
    printf("  [1] Direct HAL generateKey(PURPOSE_ATTEST_KEY): OK (VTAK blob=%dB, certs=%d)\n",
           ak_res.key_blob.len, ak_res.cert_count);

    uint8_t vtak_subj[512];
    uint32_t vtak_subj_len = 0;
    if (extract_cert_subject_der(ak_res.leaf_cert.data, (size_t)ak_res.leaf_cert.len,
                                 vtak_subj, sizeof(vtak_subj), &vtak_subj_len) != 0) {
        printf("  [1b] FAIL: extract VTAK subject failed\n");
        call_delete_key(n, km, &ak_res.key_blob);
        km_creation_parsed_free(&ak_res);
        n->AIBinder_decStrong(km);
        return -1;
    }

    km_creation_parsed_t ch_res = {0};
    int32_t ch_err = 0;
    int child_ok = (call_generate_vtak_child_key(n, km, &ak_res.key_blob,
                                                 vtak_subj, vtak_subj_len,
                                                 child_ch, sizeof(child_ch),
                                                 opts->app_id, opts->app_id_len,
                                                 &ch_res, &ch_err) == 0 &&
                    ch_res.key_blob.len > 0 &&
                    (ch_res.key_blob.len < 4 || memcmp(ch_res.key_blob.data, "VTAK", 4) != 0) &&
                    ch_res.cert_count == 1 && ch_res.leaf_cert.len > 0);
    if (!child_ok) {
        printf("  [2] FAIL: generate child key with VTAK failed err=%d blob_len=%d certs=%d\n",
               ch_err, ch_res.key_blob.len, ch_res.cert_count);
        call_delete_key(n, km, &ak_res.key_blob);
        km_creation_parsed_free(&ch_res);
        km_creation_parsed_free(&ak_res);
        n->AIBinder_decStrong(km);
        return -1;
    }
    printf("  [2] Direct HAL child generateKey(VTAK + DeviceIDs): OK (hw_blob=%dB, certs=%d, leaf=%dB)\n",
           ch_res.key_blob.len, ch_res.cert_count, ch_res.leaf_cert.len);

    const uint8_t msg[] = "gunyah-vtee-vtak-child-silicon-proof";
    km_bytes_t hw_sig = {0};
    int s_rc = call_hw_sign(n, km, op_cls, &ch_res.key_blob, msg, (int32_t)(sizeof(msg) - 1), &hw_sig);
    int del1 = call_delete_key_rc(n, km, &ch_res.key_blob);
    int del2 = call_delete_key_rc(n, km, &ak_res.key_blob);
    n->AIBinder_decStrong(km);
    if (s_rc != 0 || hw_sig.len <= 0 || del1 != 0 || del2 != 0) {
        printf("  [3] FAIL: hw_sign=%d sig=%d del_child=%d del_vtak=%d\n",
               s_rc, hw_sig.len, del1, del2);
        km_bytes_free(&hw_sig);
        km_creation_parsed_free(&ch_res);
        km_creation_parsed_free(&ak_res);
        return -1;
    }
    printf("  [3] Real silicon child sign + deleteKey(child & VTAK): OK (sig=%dB)\n", hw_sig.len);

    const uint8_t *certs[16] = {0};
    uint32_t cert_lens[16] = {0};
    uint32_t ccount = (uint32_t)(2 + ak_res.extra_cert_count);
    certs[0] = ch_res.leaf_cert.data;
    cert_lens[0] = (uint32_t)ch_res.leaf_cert.len;
    certs[1] = ak_res.leaf_cert.data;
    cert_lens[1] = (uint32_t)ak_res.leaf_cert.len;
    for (int32_t i = 0; i < ak_res.extra_cert_count && i < 14; i++) {
        certs[i + 2] = ak_res.extra_certs[i].data;
        cert_lens[i + 2] = (uint32_t)ak_res.extra_certs[i].len;
    }

    int vrc = verify_attestation_result(certs, cert_lens, ccount,
                                        child_ch, sizeof(child_ch),
                                        msg, sizeof(msg) - 1, &hw_sig, opts);
    int dev_ids_ok = check_leaf_has_dev_ids(ch_res.leaf_cert.data, (size_t)ch_res.leaf_cert.len);
    printf("  DeviceID check: dev_ids_ok=%d\n", dev_ids_ok);

    /* Path 2: unattested VTAK (no ATTESTATION_CHALLENGE) must return 1 self-signed cert (<700B) */
    int ss_ok = 0;
    km_creation_parsed_t ss_res = {0};
    int32_t ss_err = 0;
    AIBinder *km2 = n->AServiceManager_checkService(svc_name);
    if (km2 && n->AIBinder_associateClass(km2, km_cls) &&
        call_generate_vtak_key(n, km2, NULL, 0, &ss_res, &ss_err) == 0 &&
        ss_res.key_blob.len >= (int32_t)VTEE_VTAK_HDR_LEN &&
        memcmp(ss_res.key_blob.data, "VTAK", 4) == 0 &&
        ss_res.cert_count == 1 && ss_res.leaf_cert.len > 0 && ss_res.leaf_cert.len < 700) {
        const uint8_t *sp = ss_res.leaf_cert.data;
        X509 *sx = d2i_X509(NULL, &sp, (long)ss_res.leaf_cert.len);
        EVP_PKEY *spub = sx ? X509_get_pubkey(sx) : NULL;
        ASN1_OBJECT *att_obj = OBJ_txt2obj(ANDROID_KEY_ATTESTATION_OID, 1);
        int has_att_oid = (sx && att_obj && X509_get_ext_by_OBJ(sx, att_obj, -1) >= 0);
        int self_sig = (sx && spub && X509_verify(sx, spub) == 1 &&
                        X509_NAME_cmp(X509_get_subject_name(sx), X509_get_issuer_name(sx)) == 0 &&
                        !has_att_oid);

        uint8_t ss_subj[512];
        uint32_t ss_subj_len = 0;
        uint8_t ss_child_ch[32];
        RAND_bytes(ss_child_ch, sizeof(ss_child_ch));
        km_creation_parsed_t ss_ch = {0};
        int32_t ss_ch_err = 0;
        if (self_sig &&
            extract_cert_subject_der(ss_res.leaf_cert.data, (size_t)ss_res.leaf_cert.len,
                                     ss_subj, sizeof(ss_subj), &ss_subj_len) == 0 &&
            call_generate_vtak_child_key(n, km2, &ss_res.key_blob,
                                         ss_subj, ss_subj_len,
                                         ss_child_ch, sizeof(ss_child_ch),
                                         opts->app_id, opts->app_id_len,
                                         &ss_ch, &ss_ch_err) == 0 &&
            ss_ch.key_blob.len > 0 && ss_ch.cert_count == 1 && ss_ch.leaf_cert.len > 0) {
            const uint8_t *cp = ss_ch.leaf_cert.data;
            X509 *cx = d2i_X509(NULL, &cp, (long)ss_ch.leaf_cert.len);
            int child_ver = (cx && spub && X509_verify(cx, spub) == 1);
            int ss_dev_ids = check_leaf_has_dev_ids(ss_ch.leaf_cert.data, (size_t)ss_ch.leaf_cert.len);
            X509_free(cx);
            if (child_ver && ss_dev_ids) {
                ss_ok = 1;
                printf("  Self-signed VTAK check: ss_certs=%d ss_leaf=%dB self_signed_ok=1 child_verify_ok=1 dev_ids_ok=1\n",
                       ss_res.cert_count, ss_res.leaf_cert.len);
            }
        }
        if (ss_ch.key_blob.len > 0) call_delete_key(n, km2, &ss_ch.key_blob);
        call_delete_key(n, km2, &ss_res.key_blob);
        km_creation_parsed_free(&ss_ch);
        ASN1_OBJECT_free(att_obj);
        EVP_PKEY_free(spub);
        X509_free(sx);
    } else {
        printf("  Self-signed VTAK check: FAIL err=%d certs=%d leaf=%dB\n",
               ss_err, ss_res.cert_count, ss_res.leaf_cert.len);
    }
    if (km2) n->AIBinder_decStrong(km2);
    km_creation_parsed_free(&ss_res);

    int final_rc = (vrc == 0 && dev_ids_ok == 1 && ss_ok == 1) ? 0 : -1;
    printf("  DIRECT_VTAK_PROOF(%s)=%s\n",
           sec_level == VTEE_SEC_STRONGBOX ? "strongbox" : "tee",
           final_rc == 0 ? "PASS" : "FAIL");

    km_bytes_free(&hw_sig);
    km_creation_parsed_free(&ch_res);
    km_creation_parsed_free(&ak_res);
    return final_rc;
}

static int run_direct_hal_proof(
    const km_ndk_t *n,
    const AIBinder_Class *km_cls,
    const AIBinder_Class *op_cls,
    const char *label,
    const char *svc_name,
    uint32_t sec_level,
    const proof_opts_t *opts
) {
    printf("\n=== Direct Shimmed HAL Proof: %s (%s) ===\n", label, svc_name);
    AIBinder *km = n->AServiceManager_checkService(svc_name);
    if (!km) {
        printf("  SKIP: service not found\n");
        return -1;
    }
    if (!n->AIBinder_associateClass(km, km_cls)) {
        printf("  FAIL: AIBinder_associateClass failed\n");
        n->AIBinder_decStrong(km);
        return -1;
    }

    uint8_t challenge[32];
    RAND_bytes(challenge, sizeof(challenge));

    struct timespec t0, t1, t2, t3;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    km_creation_parsed_t hw_res = {0};
    int32_t hw_err = 0;
    int hw_rc = call_generate_key(n, km, 1, challenge, sizeof(challenge),
                                  opts->app_id, opts->app_id_len, &hw_res, &hw_err);
    clock_gettime(CLOCK_MONOTONIC, &t1);
    if (hw_rc != 0 || hw_res.key_blob.len <= 0 || hw_res.cert_count < 2 || hw_res.leaf_cert.len <= 0) {
        printf("  [1] FAIL: Direct generateKey WITH attestation failed rc=%d hw_err=%d certs=%d\n",
               hw_rc, hw_err, hw_res.cert_count);
        km_creation_parsed_free(&hw_res);
        n->AIBinder_decStrong(km);
        return -1;
    }
    printf("  [1] Direct HAL generateKey WITH attestation: OK (%.2fms, keyBlob=%dB, certs=%d, leaf=%dB)\n",
           elapsed_ms(&t0, &t1), hw_res.key_blob.len, hw_res.cert_count, hw_res.leaf_cert.len);

    const uint8_t msg[] = "gunyah-vtee-direct-shimmed-hal-proof";
    km_bytes_t hw_sig = {0};
    clock_gettime(CLOCK_MONOTONIC, &t2);
    int s_rc = call_hw_sign(n, km, op_cls, &hw_res.key_blob, msg, (int32_t)(sizeof(msg) - 1), &hw_sig);
    clock_gettime(CLOCK_MONOTONIC, &t3);

    call_delete_key(n, km, &hw_res.key_blob);
    n->AIBinder_decStrong(km);

    if (s_rc != 0 || hw_sig.len <= 0) {
        printf("  [2] FAIL: Real hardware sign failed\n");
        km_bytes_free(&hw_sig);
        km_creation_parsed_free(&hw_res);
        return -1;
    }
    printf("  [2] Real silicon ECDSA sign: OK (%.2fms, sig=%dB)\n", elapsed_ms(&t2, &t3), hw_sig.len);

    const uint8_t *certs[16] = {0};
    uint32_t cert_lens[16] = {0};
    uint32_t ccount = (uint32_t)(1 + hw_res.extra_cert_count);
    certs[0] = hw_res.leaf_cert.data;
    cert_lens[0] = (uint32_t)hw_res.leaf_cert.len;
    for (int32_t i = 0; i < hw_res.extra_cert_count && i < 15; i++) {
        certs[i + 1] = hw_res.extra_certs[i].data;
        cert_lens[i + 1] = (uint32_t)hw_res.extra_certs[i].len;
    }

    int vrc = verify_attestation_result(certs, cert_lens, ccount,
                                        challenge, sizeof(challenge),
                                        msg, sizeof(msg) - 1, &hw_sig, opts);
    if (ccount >= 2) {
        const uint8_t *ip = certs[1];
        X509 *icert = d2i_X509(NULL, &ip, (long)cert_lens[1]);
        if (icert) {
            char isubj[160] = {0};
            X509_NAME_oneline(X509_get_subject_name(icert), isubj, sizeof(isubj));
            printf("  Intermediate[1] subject: %s\n", isubj);
            X509_free(icert);
        }
    }
    int serial_ok = 0, validity_tags_ok = 0;
    check_leaf_serial_and_validity(certs[0], cert_lens[0], &serial_ok, &validity_tags_ok);
    printf("  Serial/Validity check: serial_ok=%d validity_tags_ok=%d\n", serial_ok, validity_tags_ok);
    if (serial_ok != 1 || validity_tags_ok != 1) vrc = -1;
    printf("  DIRECT_HAL_PROOF(%s)=%s\n",
           sec_level == VTEE_SEC_STRONGBOX ? "strongbox" : "tee",
           vrc == 0 ? "PASS" : "FAIL");

    km_bytes_free(&hw_sig);
    km_creation_parsed_free(&hw_res);
    return vrc;
}

static int run_hal_proof(
    const km_ndk_t *n,
    const AIBinder_Class *km_cls,
    const AIBinder_Class *op_cls,
    const char *label,
    const char *svc_name,
    uint32_t sec_level,
    const proof_opts_t *opts,
    uint32_t cid,
    uint32_t port
) {
    printf("\n=== Testing %s (%s) ===\n", label, svc_name);
    AIBinder *km = n->AServiceManager_checkService(svc_name);
    if (!km) {
        printf("  SKIP: service not found\n");
        return -1;
    }
    if (!n->AIBinder_associateClass(km, km_cls)) {
        printf("  FAIL: AIBinder_associateClass failed\n");
        n->AIBinder_decStrong(km);
        return -1;
    }

    /* 1. Probe raw hardware WITH attestation challenge + app_id */
    uint8_t challenge[32];
    RAND_bytes(challenge, sizeof(challenge));
    km_creation_parsed_t raw_res = {0};
    int32_t raw_err = 0;
    int raw_rc = call_generate_key(n, km, 1, challenge, sizeof(challenge),
                                   opts->app_id, opts->app_id_len, &raw_res, &raw_err);
    if (raw_rc == 0) {
        printf("  [1] Raw HAL WITH attestation: OK (certs=%d, keyBlob=%dB)\n",
               raw_res.cert_count, raw_res.key_blob.len);
        call_delete_key(n, km, &raw_res.key_blob);
    } else {
        printf("  [1] Raw HAL WITH attestation: rejected as expected (rc=%d hw_err=%d)\n", raw_rc, raw_err);
    }
    km_creation_parsed_free(&raw_res);

    /* 2. Generate real hardware keyBlob WITHOUT attestation, extract SPKI with pure-C DER parser */
    struct timespec t0, t1, t2, t3;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    km_creation_parsed_t hw_res = {0};
    int32_t hw_err = 0;
    int hw_rc = call_generate_key(n, km, 0, NULL, 0, NULL, 0, &hw_res, &hw_err);
    clock_gettime(CLOCK_MONOTONIC, &t1);
    if (hw_rc != 0 || hw_res.key_blob.len <= 0 || hw_res.leaf_cert.len <= 0) {
        printf("  [2] FAIL: Raw HAL stripped generateKey failed rc=%d hw_err=%d\n", hw_rc, hw_err);
        km_creation_parsed_free(&hw_res);
        n->AIBinder_decStrong(km);
        return -1;
    }

    uint8_t spki_buf[VTEE_MAX_SPKI];
    uint32_t spki_len = 0;
    if (km_extract_spki_from_x509(hw_res.leaf_cert.data, (size_t)hw_res.leaf_cert.len,
                                  spki_buf, sizeof(spki_buf), &spki_len) != 0) {
        printf("  [2] FAIL: pure-C km_extract_spki_from_x509 failed\n");
        km_creation_parsed_free(&hw_res);
        n->AIBinder_decStrong(km);
        return -1;
    }
    printf("  [2] Raw HAL stripped generateKey: OK (%.2fms, keyBlob=%dB, self_cert=%dB, pureC_SPKI=%uB)\n",
           elapsed_ms(&t0, &t1), hw_res.key_blob.len, hw_res.leaf_cert.len, spki_len);

    /* 3. Ask Gunyah EL2 vTEE over AF_VSOCK to attest this REAL hardware SPKI */
    int vfd = connect_vsock(cid, port);
    if (vfd < 0) {
        printf("  [3] FAIL: connect AF_VSOCK failed\n");
        km_creation_parsed_free(&hw_res);
        n->AIBinder_decStrong(km);
        return -1;
    }

    vtee_attest_req_t areq;
    memset(&areq, 0, sizeof(areq));
    areq.security_level = sec_level;
    areq.algorithm = VTEE_ALG_EC;
    areq.key_size = 256u;
    areq.ec_curve = KM_EC_CURVE_P_256;
    areq.purpose_mask = (1u << KM_PURPOSE_SIGN) | (1u << KM_PURPOSE_VERIFY);
    areq.digest_mask = (1u << KM_DIGEST_SHA_2_256);
    areq.no_auth_required = 1u;
    areq.has_creation_datetime = 1u;
    areq.creation_datetime_ms = 1765980000000LL;
    areq.has_not_before = 1u;
    areq.not_before_ms = 1704067200000LL;
    areq.has_not_after = 1u;
    areq.not_after_ms = 2051222400000LL;
    areq.challenge_len = sizeof(challenge);
    memcpy(areq.challenge, challenge, sizeof(challenge));
    areq.app_id_len = opts->app_id_len;
    memcpy(areq.app_id, opts->app_id, opts->app_id_len);
    areq.spki_len = spki_len;
    memcpy(areq.spki_der, spki_buf, spki_len);

    vtee_hdr_t req_hdr = {VTEE_MAGIC, VTEE_PROTO_VER, VTEE_OP_ATTEST_CERT, 0, sizeof(areq)};
    clock_gettime(CLOCK_MONOTONIC, &t1);
    if (vtee_write_exact(vfd, &req_hdr, sizeof(req_hdr)) != 0 ||
        vtee_write_exact(vfd, &areq, sizeof(areq)) != 0) {
        close(vfd);
        km_creation_parsed_free(&hw_res);
        n->AIBinder_decStrong(km);
        return -1;
    }

    vtee_hdr_t rh = {0};
    if (vtee_read_exact(vfd, &rh, sizeof(rh)) != 0 || rh.version != VTEE_PROTO_VER ||
        rh.status != VTEE_STATUS_OK ||
        rh.payload_len < sizeof(vtee_attest_resp_hdr_t) || rh.payload_len > VTEE_MAX_RESP_PAYLOAD) {
        printf("  [3] FAIL: Gunyah vTEE response invalid\n");
        close(vfd);
        km_creation_parsed_free(&hw_res);
        n->AIBinder_decStrong(km);
        return -1;
    }
    uint8_t *vpayload = (uint8_t *)malloc(rh.payload_len);
    if (!vpayload || vtee_read_exact(vfd, vpayload, rh.payload_len) != 0) {
        free(vpayload);
        close(vfd);
        km_creation_parsed_free(&hw_res);
        n->AIBinder_decStrong(km);
        return -1;
    }
    clock_gettime(CLOCK_MONOTONIC, &t2);
    close(vfd);

    vtee_attest_resp_hdr_t ah;
    memcpy(&ah, vpayload, sizeof(ah));
    if (ah.cert_count < 2 || ah.cert_count > 16) {
        printf("  [3] FAIL: unexpected cert_count=%u\n", ah.cert_count);
        free(vpayload);
        km_creation_parsed_free(&hw_res);
        n->AIBinder_decStrong(km);
        return -1;
    }
    const uint8_t *certs[16] = {0};
    uint32_t cert_lens[16] = {0};
    const uint8_t *cur = vpayload + sizeof(ah);
    uint32_t rem = rh.payload_len - (uint32_t)sizeof(ah);
    for (uint32_t i = 0; i < ah.cert_count; i++) {
        if (rem < 4) { free(vpayload); km_creation_parsed_free(&hw_res); n->AIBinder_decStrong(km); return -1; }
        memcpy(&cert_lens[i], cur, 4);
        cur += 4;
        rem -= 4;
        if (cert_lens[i] == 0 || cert_lens[i] > rem) { free(vpayload); km_creation_parsed_free(&hw_res); n->AIBinder_decStrong(km); return -1; }
        certs[i] = cur;
        cur += cert_lens[i];
        rem -= cert_lens[i];
    }
    printf("  [3] Gunyah EL2 attest(real SPKI): OK (vsock_rtt=%.2fms, vm_sign=%uus, certs=%u, leaf=%uB)\n",
           elapsed_ms(&t1, &t2), ah.sign_us, ah.cert_count, cert_lens[0]);

    /* 4. Sign a payload using the REAL silicon private key inside QTEE / NXP StrongBox */
    const uint8_t msg[] = "gunyah-vtee-real-silicon-key-attestation-proof";
    km_bytes_t hw_sig = {0};
    clock_gettime(CLOCK_MONOTONIC, &t2);
    int s_rc = call_hw_sign(n, km, op_cls, &hw_res.key_blob, msg, (int32_t)(sizeof(msg) - 1), &hw_sig);
    clock_gettime(CLOCK_MONOTONIC, &t3);

    call_delete_key(n, km, &hw_res.key_blob);
    km_creation_parsed_free(&hw_res);
    n->AIBinder_decStrong(km);

    if (s_rc != 0 || hw_sig.len <= 0) {
        printf("  [4] FAIL: Real hardware sign failed\n");
        km_bytes_free(&hw_sig);
        free(vpayload);
        return -1;
    }
    printf("  [4] Real silicon ECDSA sign: OK (%.2fms, sig=%dB)\n", elapsed_ms(&t2, &t3), hw_sig.len);

    int vrc = verify_attestation_result(certs, cert_lens, ah.cert_count,
                                        challenge, sizeof(challenge),
                                        msg, sizeof(msg) - 1, &hw_sig, opts);
    printf("  HAL_PROOF(%s)=%s\n", sec_level == VTEE_SEC_STRONGBOX ? "strongbox" : "tee", vrc == 0 ? "PASS" : "FAIL");

    km_bytes_free(&hw_sig);
    free(vpayload);
    return vrc;
}

int main(int argc, char **argv) {
    proof_opts_t opts;
    memset(&opts, 0, sizeof(opts));
    opts.expected_os_version = 160000u;
    opts.expected_os_patch = 202611u;
    opts.expected_vendor_patch = 20261101u;
    opts.expected_boot_patch = 20261101u;
    memcpy(opts.app_id, DEFAULT_APP_ID_DER, sizeof(DEFAULT_APP_ID_DER));
    opts.app_id_len = (uint32_t)sizeof(DEFAULT_APP_ID_DER);

    uint32_t cid = VTEE_DEFAULT_CID;
    uint32_t port = VTEE_DEFAULT_PORT;
    int pos_idx = 0;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--direct") == 0) {
            opts.direct_mode = 1;
        } else if (strcmp(argv[i], "--direct-vtak") == 0) {
            opts.direct_vtak_mode = 1;
        } else if (strcmp(argv[i], "--boot-key") == 0 && i + 1 < argc) {
            if (read_bin32_file(argv[++i], opts.boot_key) != 0) {
                fprintf(stderr, "Invalid --boot-key\n");
                return 2;
            }
            opts.has_boot_key = 1;
        } else if (strcmp(argv[i], "--boot-hash") == 0 && i + 1 < argc) {
            if (read_bin32_file(argv[++i], opts.boot_hash) != 0) {
                fprintf(stderr, "Invalid --boot-hash\n");
                return 2;
            }
            opts.has_boot_hash = 1;
        } else if (strcmp(argv[i], "--app-id") == 0 && i + 1 < argc) {
            if (decode_hex(argv[++i], opts.app_id, sizeof(opts.app_id), &opts.app_id_len) != 0) {
                fprintf(stderr, "Invalid --app-id hex\n");
                return 2;
            }
        } else if (strcmp(argv[i], "--os-version") == 0 && i + 1 < argc) {
            opts.expected_os_version = (uint32_t)strtoul(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--os-patch") == 0 && i + 1 < argc) {
            opts.expected_os_patch = (uint32_t)strtoul(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--vendor-patch") == 0 && i + 1 < argc) {
            opts.expected_vendor_patch = (uint32_t)strtoul(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--boot-patch") == 0 && i + 1 < argc) {
            opts.expected_boot_patch = (uint32_t)strtoul(argv[++i], NULL, 10);
        } else if (argv[i][0] != '-') {
            if (pos_idx == 0) cid = (uint32_t)strtoul(argv[i], NULL, 10);
            else if (pos_idx == 1) port = (uint32_t)strtoul(argv[i], NULL, 10);
            pos_idx++;
        } else {
            fprintf(stderr, "Unknown option: %s\n", argv[i]);
            return 2;
        }
    }

    km_ndk_t n;
    if (km_ndk_load(&n) != 0) {
        fprintf(stderr, "Failed to load libbinder_ndk.so\n");
        return 1;
    }

    AIBinder_Class *km_cls = n.AIBinder_Class_define(KM_IKEYMINT_DESC, dummy_onCreate, dummy_onDestroy, dummy_onTransact);
    AIBinder_Class *op_cls = n.AIBinder_Class_define(KM_IOP_DESC, dummy_onCreate, dummy_onDestroy, dummy_onTransact);
    if (!km_cls || !op_cls) {
        fprintf(stderr, "AIBinder_Class_define failed\n");
        return 1;
    }

    int rc1, rc2;
    if (opts.direct_vtak_mode) {
        rc1 = run_direct_vtak_proof(&n, km_cls, op_cls, "Qualcomm QTEE KeyMint",
                                    "android.hardware.security.keymint.IKeyMintDevice/default",
                                    VTEE_SEC_TEE, &opts);
        rc2 = run_direct_vtak_proof(&n, km_cls, op_cls, "NXP Javacard StrongBox",
                                    "android.hardware.security.keymint.IKeyMintDevice/strongbox",
                                    VTEE_SEC_STRONGBOX, &opts);
    } else if (opts.direct_mode) {
        rc1 = run_direct_hal_proof(&n, km_cls, op_cls, "Qualcomm QTEE KeyMint",
                                   "android.hardware.security.keymint.IKeyMintDevice/default",
                                   VTEE_SEC_TEE, &opts);
        rc2 = run_direct_hal_proof(&n, km_cls, op_cls, "NXP Javacard StrongBox",
                                   "android.hardware.security.keymint.IKeyMintDevice/strongbox",
                                   VTEE_SEC_STRONGBOX, &opts);
    } else {
        rc1 = run_hal_proof(&n, km_cls, op_cls, "Qualcomm QTEE KeyMint",
                            "android.hardware.security.keymint.IKeyMintDevice/default",
                            VTEE_SEC_TEE, &opts, cid, port);
        rc2 = run_hal_proof(&n, km_cls, op_cls, "NXP Javacard StrongBox",
                            "android.hardware.security.keymint.IKeyMintDevice/strongbox",
                            VTEE_SEC_STRONGBOX, &opts, cid, port);
    }

    return (rc1 == 0 && rc2 == 0) ? 0 : 1;
}
