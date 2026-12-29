#define _GNU_SOURCE
#include "vtee_proto.h"

#include <errno.h>
#include <fcntl.h>
#include <linux/reboot.h>
#include <linux/vm_sockets.h>
#include <openssl/asn1.h>
#include <openssl/bio.h>
#include <openssl/bn.h>
#include <openssl/crypto.h>
#include <openssl/ec.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/objects.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/utsname.h>
#include <time.h>
#include <unistd.h>

#include "rkpvb2_der.h"

#define ANDROID_KEY_ATTESTATION_OID "1.3.6.1.4.1.11129.2.1.17"

typedef struct {
    EVP_PKEY *ca_key;
    X509 *ca_leaf;
    uint8_t *chain_der[VTEE_MAX_CA_CHAIN];
    uint32_t chain_len[VTEE_MAX_CA_CHAIN];
    uint32_t chain_count;
    uint8_t *rkp_patched_der;
    uint32_t rkp_patched_len;
    uint8_t rkp_sig[RKPVB2_SIG_MAX];
    uint32_t rkp_sig_len;
    EVP_PKEY *sb_subca_key;
    X509 *sb_subca_cert;
    uint8_t *sb_subca_der;
    uint32_t sb_subca_len;
} vtee_ca_state_t;

typedef struct {
    uint32_t ready;
    uint32_t os_version;
    uint32_t os_patchlevel;
    uint32_t vendor_patchlevel;
    uint32_t boot_patchlevel;
    uint32_t strongbox_subca;
    uint32_t rkp_passthrough;
    uint32_t hide_strongbox;
    uint8_t boot_key[32];
    uint8_t boot_hash[32];
} vtee_config_t;

typedef struct {
    uint8_t *data;
    size_t len;
    size_t cap;
    int err;
} der_buf_t;

static void der_init(der_buf_t *b, size_t initial_cap) {
    b->data = (uint8_t *)malloc(initial_cap);
    b->len = 0;
    b->cap = b->data ? initial_cap : 0;
    b->err = b->data ? 0 : 1;
}

static void der_free(der_buf_t *b) {
    free(b->data);
    b->data = NULL;
    b->len = 0;
    b->cap = 0;
}

static void der_ensure(der_buf_t *b, size_t extra) {
    if (b->err) return;
    if (b->len + extra <= b->cap) return;
    size_t ncap = b->cap ? b->cap * 2 : 256;
    while (ncap < b->len + extra) ncap *= 2;
    uint8_t *nd = (uint8_t *)realloc(b->data, ncap);
    if (!nd) {
        b->err = 1;
        return;
    }
    b->data = nd;
    b->cap = ncap;
}

static void der_put_bytes(der_buf_t *b, const void *p, size_t n) {
    der_ensure(b, n);
    if (b->err || n == 0) return;
    memcpy(b->data + b->len, p, n);
    b->len += n;
}

static void der_put_u8(der_buf_t *b, uint8_t v) {
    der_put_bytes(b, &v, 1);
}

static void der_put_len(der_buf_t *b, size_t len) {
    if (len < 0x80u) {
        der_put_u8(b, (uint8_t)len);
        return;
    }
    uint8_t tmp[sizeof(size_t)];
    size_t n = 0;
    size_t v = len;
    while (v > 0) {
        tmp[sizeof(tmp) - 1 - n] = (uint8_t)(v & 0xffu);
        v >>= 8;
        n++;
    }
    der_put_u8(b, (uint8_t)(0x80u | n));
    der_put_bytes(b, tmp + sizeof(tmp) - n, n);
}

static void der_put_tlv(der_buf_t *b, uint8_t tag, const void *val, size_t len) {
    der_put_u8(b, tag);
    der_put_len(b, len);
    der_put_bytes(b, val, len);
}

static void der_put_uint_tag(der_buf_t *b, uint8_t tag, uint64_t val) {
    uint8_t buf[9];
    if (val == 0) {
        buf[0] = 0;
        der_put_tlv(b, tag, buf, 1);
        return;
    }
    size_t n = 0;
    uint64_t v = val;
    while (v > 0) {
        buf[sizeof(buf) - 1 - n] = (uint8_t)(v & 0xffu);
        v >>= 8;
        n++;
    }
    size_t start = sizeof(buf) - n;
    if (buf[start] & 0x80u) {
        start--;
        buf[start] = 0x00u;
        n++;
    }
    der_put_tlv(b, tag, buf + start, n);
}

static void der_put_ctx_explicit(der_buf_t *b, uint32_t tag_num, const uint8_t *inner, size_t inner_len) {
    if (tag_num < 31u) {
        der_put_u8(b, (uint8_t)(0xA0u | tag_num));
    } else {
        der_put_u8(b, 0xBFu);
        uint8_t enc[6];
        size_t n = 0;
        uint32_t v = tag_num;
        do {
            enc[sizeof(enc) - 1 - n] = (uint8_t)(v & 0x7fu);
            v >>= 7;
            n++;
        } while (v > 0);
        for (size_t i = 0; i + 1 < n; i++) {
            enc[sizeof(enc) - n + i] |= 0x80u;
        }
        der_put_bytes(b, enc + sizeof(enc) - n, n);
    }
    der_put_len(b, inner_len);
    der_put_bytes(b, inner, inner_len);
}

static void der_put_ctx_int(der_buf_t *b, uint32_t tag_num, uint64_t val) {
    der_buf_t tmp;
    der_init(&tmp, 16);
    der_put_uint_tag(&tmp, 0x02u, val);
    if (!tmp.err) der_put_ctx_explicit(b, tag_num, tmp.data, tmp.len);
    else b->err = 1;
    der_free(&tmp);
}

static void der_put_ctx_octet(der_buf_t *b, uint32_t tag_num, const uint8_t *data, size_t len) {
    der_buf_t tmp;
    der_init(&tmp, len + 16);
    der_put_tlv(&tmp, 0x04u, data, len);
    if (!tmp.err) der_put_ctx_explicit(b, tag_num, tmp.data, tmp.len);
    else b->err = 1;
    der_free(&tmp);
}

static void der_put_ctx_int_set_from_mask(der_buf_t *b, uint32_t tag_num, uint32_t mask) {
    der_buf_t elems, set_buf;
    der_init(&elems, 32);
    der_init(&set_buf, 32);
    for (uint32_t i = 0; i < 32; i++) {
        if (mask & (1u << i)) {
            der_put_uint_tag(&elems, 0x02u, i);
        }
    }
    der_put_tlv(&set_buf, 0x31u, elems.data, elems.len); /* SET OF INTEGER */
    if (!elems.err && !set_buf.err) {
        der_put_ctx_explicit(b, tag_num, set_buf.data, set_buf.len);
    } else {
        b->err = 1;
    }
    der_free(&elems);
    der_free(&set_buf);
}

static int build_attestation_ext_der(const vtee_config_t *cfg, const vtee_attest_req_t *req, der_buf_t *out) {
    der_buf_t rot, rot_seq, sw, sw_seq, tee, tee_seq, kd_body, seq;
    der_init(&rot, 128);
    der_init(&rot_seq, 128);
    der_init(&sw, 512);
    der_init(&sw_seq, 512);
    der_init(&tee, 512);
    der_init(&tee_seq, 512);
    der_init(&kd_body, 1024);
    der_init(&seq, 1024);

    /* RootOfTrust ::= SEQUENCE { verifiedBootKey, deviceLocked=TRUE, verifiedBootState=VERIFIED(0), verifiedBootHash } */
    der_put_tlv(&rot, 0x04u, cfg->boot_key, 32);
    uint8_t b_true = 0xFFu;
    der_put_tlv(&rot, 0x01u, &b_true, 1);
    der_put_uint_tag(&rot, 0x0Au, 0u); /* VERIFIED = 0 */
    der_put_tlv(&rot, 0x04u, cfg->boot_hash, 32);
    der_put_tlv(&rot_seq, 0x30u, rot.data, rot.len);

    /* softwareEnforced AuthorizationList in strict ascending tag order:
     * [400], [401], [402], [701], [709] */
    if (req->has_active_datetime && req->active_datetime_ms >= 0) {
        der_put_ctx_int(&sw, 400u, (uint64_t)req->active_datetime_ms);
    }
    if (req->has_orig_expire_datetime && req->orig_expire_datetime_ms >= 0) {
        der_put_ctx_int(&sw, 401u, (uint64_t)req->orig_expire_datetime_ms);
    }
    if (req->has_usage_expire_datetime && req->usage_expire_datetime_ms >= 0) {
        der_put_ctx_int(&sw, 402u, (uint64_t)req->usage_expire_datetime_ms);
    }
    if (req->has_creation_datetime && req->creation_datetime_ms >= 0) {
        der_put_ctx_int(&sw, 701u, (uint64_t)req->creation_datetime_ms);
    }
    if (req->app_id_len > 0 && req->app_id_len <= VTEE_MAX_APP_ID) {
        der_put_ctx_octet(&sw, 709u, req->app_id, req->app_id_len);
    }
    der_put_tlv(&sw_seq, 0x30u, sw.data, sw.len);

    /* teeEnforced AuthorizationList in strict ascending tag order:
     * [1],[2],[3],[4],[5],[6],[10],[200],[203],[405],[503],[504],[505],[506],[507],[508],[509],
     * [702],[704],[705],[706],[710..717],[718],[719],[723] */
    if (req->purpose_mask != 0) der_put_ctx_int_set_from_mask(&tee, 1u, req->purpose_mask);
    if (req->algorithm != 0) der_put_ctx_int(&tee, 2u, req->algorithm);
    if (req->key_size != 0) der_put_ctx_int(&tee, 3u, req->key_size);
    if (req->block_mode_mask != 0) der_put_ctx_int_set_from_mask(&tee, 4u, req->block_mode_mask);
    if (req->digest_mask != 0) der_put_ctx_int_set_from_mask(&tee, 5u, req->digest_mask);
    if (req->padding_mask != 0) der_put_ctx_int_set_from_mask(&tee, 6u, req->padding_mask);
    if (req->algorithm == VTEE_ALG_EC) der_put_ctx_int(&tee, 10u, req->ec_curve);
    if (req->algorithm == VTEE_ALG_RSA && req->rsa_public_exponent != 0) {
        der_put_ctx_int(&tee, 200u, req->rsa_public_exponent);
    }
    if (req->algorithm == VTEE_ALG_RSA && req->mgf_digest_mask != 0) {
        der_put_ctx_int_set_from_mask(&tee, 203u, req->mgf_digest_mask);
    }
    if (req->has_usage_count_limit && req->usage_count_limit != 0) {
        der_put_ctx_int(&tee, 405u, req->usage_count_limit);
    }
    if (req->no_auth_required != 0) {
        uint8_t null_val[2] = {0x05u, 0x00u};
        der_put_ctx_explicit(&tee, 503u, null_val, sizeof(null_val));
    }
    if (req->has_user_auth_type && req->user_auth_type != 0) {
        der_put_ctx_int(&tee, 504u, req->user_auth_type);
    }
    if (req->has_auth_timeout) {
        der_put_ctx_int(&tee, 505u, req->auth_timeout);
    }
    if (req->allow_while_on_body != 0) {
        uint8_t null_val[2] = {0x05u, 0x00u};
        der_put_ctx_explicit(&tee, 506u, null_val, sizeof(null_val));
    }
    if (req->trusted_user_presence_req != 0) {
        uint8_t null_val[2] = {0x05u, 0x00u};
        der_put_ctx_explicit(&tee, 507u, null_val, sizeof(null_val));
    }
    if (req->trusted_confirmation_req != 0) {
        uint8_t null_val[2] = {0x05u, 0x00u};
        der_put_ctx_explicit(&tee, 508u, null_val, sizeof(null_val));
    }
    if (req->unlocked_device_req != 0) {
        uint8_t null_val[2] = {0x05u, 0x00u};
        der_put_ctx_explicit(&tee, 509u, null_val, sizeof(null_val));
    }
    der_put_ctx_int(&tee, 702u, 0u); /* origin = GENERATED (0) */
    der_put_ctx_explicit(&tee, 704u, rot_seq.data, rot_seq.len);
    der_put_ctx_int(&tee, 705u, cfg->os_version);
    der_put_ctx_int(&tee, 706u, cfg->os_patchlevel);
    if (req->id_brand_len > 0 && req->id_brand_len <= VTEE_MAX_ATT_ID) {
        der_put_ctx_octet(&tee, 710u, req->id_brand, req->id_brand_len);
    }
    if (req->id_device_len > 0 && req->id_device_len <= VTEE_MAX_ATT_ID) {
        der_put_ctx_octet(&tee, 711u, req->id_device, req->id_device_len);
    }
    if (req->id_product_len > 0 && req->id_product_len <= VTEE_MAX_ATT_ID) {
        der_put_ctx_octet(&tee, 712u, req->id_product, req->id_product_len);
    }
    if (req->id_serial_len > 0 && req->id_serial_len <= VTEE_MAX_ATT_ID) {
        der_put_ctx_octet(&tee, 713u, req->id_serial, req->id_serial_len);
    }
    if (req->id_imei_len > 0 && req->id_imei_len <= VTEE_MAX_ATT_ID) {
        der_put_ctx_octet(&tee, 714u, req->id_imei, req->id_imei_len);
    }
    if (req->id_meid_len > 0 && req->id_meid_len <= VTEE_MAX_ATT_ID) {
        der_put_ctx_octet(&tee, 715u, req->id_meid, req->id_meid_len);
    }
    if (req->id_manufacturer_len > 0 && req->id_manufacturer_len <= VTEE_MAX_ATT_ID) {
        der_put_ctx_octet(&tee, 716u, req->id_manufacturer, req->id_manufacturer_len);
    }
    if (req->id_model_len > 0 && req->id_model_len <= VTEE_MAX_ATT_ID) {
        der_put_ctx_octet(&tee, 717u, req->id_model, req->id_model_len);
    }
    der_put_ctx_int(&tee, 718u, cfg->vendor_patchlevel);
    der_put_ctx_int(&tee, 719u, cfg->boot_patchlevel);
    if (req->id_second_imei_len > 0 && req->id_second_imei_len <= VTEE_MAX_ATT_ID) {
        der_put_ctx_octet(&tee, 723u, req->id_second_imei, req->id_second_imei_len);
    }
    der_put_tlv(&tee_seq, 0x30u, tee.data, tee.len);

    /* KeyDescription (version 300 = KeyMint V3) */
    der_put_uint_tag(&kd_body, 0x02u, 300u);
    der_put_uint_tag(&kd_body, 0x0Au, req->security_level);
    der_put_uint_tag(&kd_body, 0x02u, 300u);
    der_put_uint_tag(&kd_body, 0x0Au, req->security_level);
    der_put_tlv(&kd_body, 0x04u, req->challenge, req->challenge_len);
    der_put_tlv(&kd_body, 0x04u, "", 0); /* uniqueId */
    der_put_bytes(&kd_body, sw_seq.data, sw_seq.len);
    der_put_bytes(&kd_body, tee_seq.data, tee_seq.len);

    der_put_tlv(&seq, 0x30u, kd_body.data, kd_body.len);

    int err = rot.err || rot_seq.err || sw.err || sw_seq.err ||
              tee.err || tee_seq.err || kd_body.err || seq.err;
    der_free(&rot);
    der_free(&rot_seq);
    der_free(&sw);
    der_free(&sw_seq);
    der_free(&tee);
    der_free(&tee_seq);
    der_free(&kd_body);

    if (err) {
        der_free(&seq);
        return -1;
    }
    *out = seq;
    return 0;
}

static int add_ext_str(X509 *cert, X509 *issuer, int nid, const char *val) {
    X509V3_CTX ctx;
    X509V3_set_ctx_nodb(&ctx);
    X509V3_set_ctx(&ctx, issuer, cert, NULL, NULL, 0);
    X509_EXTENSION *ex = X509V3_EXT_conf_nid(NULL, &ctx, nid, val);
    if (!ex) return -1;
    int ok = X509_add_ext(cert, ex, -1);
    X509_EXTENSION_free(ex);
    return ok ? 0 : -1;
}

static void free_ca_state(vtee_ca_state_t *st) {
    EVP_PKEY_free(st->ca_key);
    st->ca_key = NULL;
    X509_free(st->ca_leaf);
    st->ca_leaf = NULL;
    EVP_PKEY_free(st->sb_subca_key);
    st->sb_subca_key = NULL;
    X509_free(st->sb_subca_cert);
    st->sb_subca_cert = NULL;
    free(st->sb_subca_der);
    st->sb_subca_der = NULL;
    st->sb_subca_len = 0;
    for (uint32_t i = 0; i < VTEE_MAX_CA_CHAIN; i++) {
        free(st->chain_der[i]);
        st->chain_der[i] = NULL;
        st->chain_len[i] = 0;
    }
    st->chain_count = 0;
    free(st->rkp_patched_der);
    st->rkp_patched_der = NULL;
    st->rkp_patched_len = 0;
    memset(st->rkp_sig, 0, sizeof(st->rkp_sig));
    st->rkp_sig_len = 0;
}

static int ensure_strongbox_subca(vtee_ca_state_t *ca) {
    if (!ca || !ca->ca_key || !ca->ca_leaf) return -1;
    if (ca->sb_subca_key && ca->sb_subca_cert && ca->sb_subca_der && ca->sb_subca_len > 0) {
        return 0;
    }

    EVP_PKEY *k = EVP_EC_gen("P-256");
    X509 *sub = X509_new();
    if (!k || !sub) {
        EVP_PKEY_free(k);
        X509_free(sub);
        return -1;
    }

    X509_set_version(sub, 2);

    uint8_t sbuf[16];
    int sn_ok = 0;
    if (RAND_bytes(sbuf, (int)sizeof(sbuf)) == 1) {
        sbuf[0] = (uint8_t)((sbuf[0] & 0x7Fu) | 0x01u);
        BIGNUM *bn = BN_bin2bn(sbuf, (int)sizeof(sbuf), NULL);
        if (bn) {
            ASN1_INTEGER *sn = BN_to_ASN1_INTEGER(bn, NULL);
            if (sn && X509_set_serialNumber(sub, sn) == 1) sn_ok = 1;
            ASN1_INTEGER_free(sn);
            BN_free(bn);
        }
    }
    if (!sn_ok) ASN1_INTEGER_set(X509_get_serialNumber(sub), 0x5B01);

    if (X509_set1_notBefore(sub, X509_get0_notBefore(ca->ca_leaf)) != 1 ||
        X509_set1_notAfter(sub, X509_get0_notAfter(ca->ca_leaf)) != 1 ||
        X509_set_pubkey(sub, k) != 1) {
        EVP_PKEY_free(k);
        X509_free(sub);
        return -1;
    }

    X509_NAME *subj = X509_get_subject_name(sub);
    X509_NAME_add_entry_by_txt(subj, "O", MBSTRING_ASC, (const unsigned char *)"StrongBox", -1, -1, 0);
    X509_NAME_add_entry_by_txt(subj, "CN", MBSTRING_ASC, (const unsigned char *)"StrongBox Keymaster", -1, -1, 0);
    X509_set_issuer_name(sub, X509_get_subject_name(ca->ca_leaf));

    int ext_ok = (add_ext_str(sub, NULL, NID_basic_constraints, "critical,CA:TRUE") == 0 &&
                  add_ext_str(sub, NULL, NID_key_usage, "critical,keyCertSign") == 0 &&
                  add_ext_str(sub, NULL, NID_subject_key_identifier, "hash") == 0);
    if (ext_ok && X509_get_ext_by_NID(ca->ca_leaf, NID_subject_key_identifier, -1) >= 0) {
        if (add_ext_str(sub, ca->ca_leaf, NID_authority_key_identifier, "keyid") != 0) {
            ext_ok = 0;
        }
    }
    if (!ext_ok || X509_sign(sub, ca->ca_key, EVP_sha256()) <= 0) {
        EVP_PKEY_free(k);
        X509_free(sub);
        return -1;
    }

    int dlen = i2d_X509(sub, NULL);
    uint8_t *der = dlen > 0 ? (uint8_t *)malloc((size_t)dlen) : NULL;
    uint8_t *p = der;
    if (!der || i2d_X509(sub, &p) != dlen) {
        free(der);
        EVP_PKEY_free(k);
        X509_free(sub);
        return -1;
    }

    ca->sb_subca_key = k;
    ca->sb_subca_cert = sub;
    ca->sb_subca_der = der;
    ca->sb_subca_len = (uint32_t)dlen;
    printf("[vTEE-VM] generated StrongBox SubCA der=%uB\n", ca->sb_subca_len);
    return 0;
}

static int init_default_ca(vtee_ca_state_t *st) {
    memset(st, 0, sizeof(*st));
    EVP_PKEY *pkey = EVP_EC_gen("P-256");
    if (!pkey) return -1;

    X509 *cert = X509_new();
    if (!cert) {
        EVP_PKEY_free(pkey);
        return -1;
    }
    X509_set_version(cert, 2);
    ASN1_INTEGER_set(X509_get_serialNumber(cert), 1);
    X509_gmtime_adj(X509_getm_notBefore(cert), -86400L);
    X509_gmtime_adj(X509_getm_notAfter(cert), 3650L * 86400L);
    X509_set_pubkey(cert, pkey);

    X509_NAME *name = X509_get_subject_name(cert);
    X509_NAME_add_entry_by_txt(name, "O", MBSTRING_ASC, (const unsigned char *)"Gunyah-vTEE", -1, -1, 0);
    X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC, (const unsigned char *)"Gunyah-vTEE-Test-CA", -1, -1, 0);
    X509_set_issuer_name(cert, name);

    if (add_ext_str(cert, cert, NID_basic_constraints, "critical,CA:TRUE") != 0 ||
        add_ext_str(cert, cert, NID_key_usage, "critical,keyCertSign,cRLSign") != 0 ||
        X509_sign(cert, pkey, EVP_sha256()) <= 0) {
        X509_free(cert);
        EVP_PKEY_free(pkey);
        return -1;
    }

    int len = i2d_X509(cert, NULL);
    uint8_t *der = len > 0 ? (uint8_t *)malloc((size_t)len) : NULL;
    uint8_t *p = der;
    if (!der || i2d_X509(cert, &p) != len) {
        free(der);
        X509_free(cert);
        EVP_PKEY_free(pkey);
        return -1;
    }

    st->ca_key = pkey;
    st->ca_leaf = cert;
    st->chain_der[0] = der;
    st->chain_len[0] = (uint32_t)len;
    st->chain_count = 1;
    return 0;
}

static int apply_provision_ca(
    vtee_ca_state_t *ec_ca,
    vtee_ca_state_t *rsa_ca,
    const uint8_t *payload,
    uint32_t payload_len,
    const char *label
) {
    if (payload_len < sizeof(vtee_provision_hdr_t)) return -1;
    vtee_provision_hdr_t ph;
    memcpy(&ph, payload, sizeof(ph));
    if ((ph.algorithm != VTEE_ALG_EC && ph.algorithm != VTEE_ALG_RSA) ||
        ph.key_pem_len == 0 || ph.cert_count == 0 || ph.cert_count > VTEE_MAX_CA_CHAIN) {
        return -1;
    }
    if ((uint64_t)sizeof(ph) + ph.key_pem_len + ph.chain_der_total_len != payload_len) return -1;

    const uint8_t *key_pem = payload + sizeof(ph);
    BIO *kbio = BIO_new_mem_buf(key_pem, (int)ph.key_pem_len);
    EVP_PKEY *new_key = kbio ? PEM_read_bio_PrivateKey(kbio, NULL, NULL, NULL) : NULL;
    BIO_free(kbio);
    if (!new_key) return -1;

    vtee_ca_state_t next;
    memset(&next, 0, sizeof(next));
    next.ca_key = new_key;
    next.chain_count = ph.cert_count;

    const uint8_t *cur = key_pem + ph.key_pem_len;
    uint32_t rem = ph.chain_der_total_len;
    for (uint32_t i = 0; i < ph.cert_count; i++) {
        if (rem < 4) {
            free_ca_state(&next);
            return -1;
        }
        uint32_t clen = 0;
        memcpy(&clen, cur, 4);
        cur += 4;
        rem -= 4;
        if (clen == 0 || clen > rem) {
            free_ca_state(&next);
            return -1;
        }
        const uint8_t *xp = cur;
        X509 *xc = d2i_X509(NULL, &xp, (long)clen);
        if (!xc) {
            free_ca_state(&next);
            return -1;
        }
        if (i == 0) next.ca_leaf = xc;
        else X509_free(xc);

        next.chain_der[i] = (uint8_t *)malloc(clen);
        if (!next.chain_der[i]) {
            free_ca_state(&next);
            return -1;
        }
        memcpy(next.chain_der[i], cur, clen);
        next.chain_len[i] = clen;
        cur += clen;
        rem -= clen;
    }

    if (rem != 0 || !next.ca_leaf || X509_check_private_key(next.ca_leaf, next.ca_key) != 1) {
        free_ca_state(&next);
        return -1;
    }

    if (next.chain_count > 0 && next.chain_der[0] && next.chain_len[0] >= 128u && next.chain_len[0] <= 2048u) {
        uint8_t *pder = (uint8_t *)malloc(next.chain_len[0]);
        if (pder) {
            struct rkpvb2_der_res rres;
            memcpy(pder, next.chain_der[0], next.chain_len[0]);
            if (rkpvb2_process_cert_der(pder, (int)next.chain_len[0], &rres) && rres.edited) {
                next.rkp_patched_der = pder;
                next.rkp_patched_len = next.chain_len[0];
                next.rkp_sig_len = (uint32_t)rres.sig_len;
                if (rres.sig_len > 0 && rres.sig_len <= RKPVB2_SIG_MAX) {
                    memcpy(next.rkp_sig, rres.sig, (size_t)rres.sig_len);
                }
            } else {
                free(pder);
            }
        }
    }

    vtee_ca_state_t *dst = (ph.algorithm == VTEE_ALG_RSA) ? rsa_ca : ec_ca;
    free_ca_state(dst);
    *dst = next;
    printf("[vTEE-VM] provisioned CA slot=%s alg=%s certs=%u rkp_patch=%d sig_len=%u\n",
           label ? label : "tee",
           ph.algorithm == VTEE_ALG_RSA ? "rsa" : "ecdsa", dst->chain_count,
           dst->rkp_patched_der ? 1 : 0, dst->rkp_sig_len);
    return 0;
}

static vtee_ca_state_t *select_ca_for_req(
    uint32_t sec_level,
    uint32_t algorithm,
    vtee_ca_state_t *ec_ca,
    vtee_ca_state_t *rsa_ca,
    vtee_ca_state_t *sb_ec_ca,
    vtee_ca_state_t *sb_rsa_ca,
    int *is_dedicated_sb
) {
    if (is_dedicated_sb) *is_dedicated_sb = 0;
    if (sec_level == VTEE_SEC_STRONGBOX && (sb_ec_ca->ca_key || sb_rsa_ca->ca_key)) {
        if (is_dedicated_sb) *is_dedicated_sb = 1;
        if (algorithm == VTEE_ALG_RSA && sb_rsa_ca->ca_key) return sb_rsa_ca;
        return sb_ec_ca->ca_key ? sb_ec_ca : sb_rsa_ca;
    }
    if (algorithm == VTEE_ALG_RSA && rsa_ca->ca_key) return rsa_ca;
    return ec_ca->ca_key ? ec_ca : rsa_ca;
}

/* ---------------- EL2 In-Memory Package Allowlist & RKP Patchlist ---------------- */
static char g_allowlist[VTEE_MAX_ALLOWLIST][VTEE_MAX_ALLOWLIST_PKG];
static uint32_t g_allowlist_count = 0;
static char g_patchlist[VTEE_MAX_ALLOWLIST][VTEE_MAX_ALLOWLIST_PKG];
static uint32_t g_patchlist_count = 0;

static void set_pkg_list(
    char dst[VTEE_MAX_ALLOWLIST][VTEE_MAX_ALLOWLIST_PKG],
    uint32_t *dst_count,
    const uint8_t *buf,
    uint32_t len
) {
    *dst_count = 0;
    if (!buf || len == 0) return;

    uint32_t i = 0;
    while (i < len && *dst_count < VTEE_MAX_ALLOWLIST) {
        /* Advance to start of line */
        while (i < len && (buf[i] == '\r' || buf[i] == '\n' || buf[i] == ' ' || buf[i] == '\t')) {
            i++;
        }
        if (i >= len) break;
        if (buf[i] == '#') {
            while (i < len && buf[i] != '\n' && buf[i] != '\r') i++;
            continue;
        }
        /* Read tokens on this line until EOL or '#' */
        while (i < len && buf[i] != '\n' && buf[i] != '\r' && *dst_count < VTEE_MAX_ALLOWLIST) {
            while (i < len && (buf[i] == ' ' || buf[i] == '\t')) i++;
            if (i >= len || buf[i] == '\n' || buf[i] == '\r') break;
            if (buf[i] == '#') {
                while (i < len && buf[i] != '\n' && buf[i] != '\r') i++;
                break;
            }
            uint32_t start = i;
            while (i < len && buf[i] != ' ' && buf[i] != '\t' &&
                   buf[i] != '\r' && buf[i] != '\n' && buf[i] != '#') {
                i++;
            }
            uint32_t end = i;
            while (end > start && (buf[end - 1] == '!' || buf[end - 1] == '?')) {
                end--;
            }
            uint32_t tlen = end - start;
            if (tlen > 0 && tlen < VTEE_MAX_ALLOWLIST_PKG) {
                memcpy(dst[*dst_count], buf + start, tlen);
                dst[*dst_count][tlen] = '\0';
                (*dst_count)++;
            }
        }
    }
}

static void set_allowlist(const uint8_t *buf, uint32_t len) {
    set_pkg_list(g_allowlist, &g_allowlist_count, buf, len);
}

static void set_patchlist(const uint8_t *buf, uint32_t len) {
    set_pkg_list(g_patchlist, &g_patchlist_count, buf, len);
}

static int der_read_tlv(
    const uint8_t *buf,
    uint32_t len,
    uint32_t *off,
    uint8_t *tag_out,
    const uint8_t **val_out,
    uint32_t *val_len_out
) {
    uint32_t pos = *off;
    if (pos + 2u > len) return -1;
    uint8_t tag = buf[pos];
    if ((tag & 0x1Fu) == 0x1Fu) return -1;
    uint8_t l0 = buf[pos + 1u];
    if (l0 == 0x80u) return -1;

    uint32_t hdr_len = 2u;
    uint32_t vlen = 0;
    if (l0 < 0x80u) {
        vlen = l0;
    } else {
        uint32_t nbytes = (uint32_t)(l0 & 0x7Fu);
        if (nbytes == 0 || nbytes > 4u || pos + 2u + nbytes > len) return -1;
        for (uint32_t k = 0; k < nbytes; k++) {
            vlen = (vlen << 8) | buf[pos + 2u + k];
        }
        hdr_len = 2u + nbytes;
    }

    if (pos + hdr_len > len || vlen > len - (pos + hdr_len)) return -1;
    if (tag_out) *tag_out = tag;
    if (val_out) *val_out = buf + pos + hdr_len;
    if (val_len_out) *val_len_out = vlen;
    *off = pos + hdr_len + vlen;
    return 0;
}

static int app_id_matches_list(
    const uint8_t *der,
    uint32_t len,
    const char list[VTEE_MAX_ALLOWLIST][VTEE_MAX_ALLOWLIST_PKG],
    uint32_t count
) {
    if (count == 0 || !der || len == 0) return 0;

    uint32_t off = 0;
    uint8_t tag = 0;
    const uint8_t *seq_val = NULL;
    uint32_t seq_len = 0;
    if (der_read_tlv(der, len, &off, &tag, &seq_val, &seq_len) != 0 || tag != 0x30u) {
        return 0;
    }

    uint32_t so = 0;
    const uint8_t *set_val = NULL;
    uint32_t set_len = 0;
    if (der_read_tlv(seq_val, seq_len, &so, &tag, &set_val, &set_len) != 0 || tag != 0x31u) {
        return 0;
    }

    uint32_t po = 0;
    while (po < set_len) {
        const uint8_t *pi_val = NULL;
        uint32_t pi_len = 0;
        if (der_read_tlv(set_val, set_len, &po, &tag, &pi_val, &pi_len) != 0 || tag != 0x30u) {
            return 0;
        }
        uint32_t io = 0;
        const uint8_t *pkg_val = NULL;
        uint32_t pkg_len = 0;
        if (der_read_tlv(pi_val, pi_len, &io, &tag, &pkg_val, &pkg_len) != 0 || tag != 0x04u) {
            return 0;
        }
        for (uint32_t k = 0; k < count; k++) {
            size_t alen = strlen(list[k]);
            if (pkg_len == alen && memcmp(pkg_val, list[k], alen) == 0) {
                return 1;
            }
        }
    }
    return 0;
}

static int app_id_is_allowed(const uint8_t *der, uint32_t len) {
    if (g_allowlist_count == 0) return 1;
    return app_id_matches_list(der, len, g_allowlist, g_allowlist_count);
}

static int app_id_in_patchlist(const uint8_t *der, uint32_t len) {
    if (g_patchlist_count == 0) return 0;
    return app_id_matches_list(der, len, g_patchlist, g_patchlist_count);
}

static void build_key_usage_str(uint32_t purpose_mask, char *buf, size_t cap) {
    int need_sign = (purpose_mask & ((1u << 2) | (1u << 3))) != 0; /* SIGN / VERIFY */
    int need_agree = (purpose_mask & (1u << 6)) != 0;            /* AGREE_KEY */
    int need_enc = (purpose_mask & ((1u << 0) | (1u << 1) | (1u << 5))) != 0; /* ENCRYPT / DECRYPT / WRAP_KEY */
    int need_attest = (purpose_mask & (1u << 7)) != 0;           /* ATTEST_KEY */

    if (!need_sign && !need_agree && !need_enc && !need_attest) {
        need_sign = 1;
    }

    size_t off = (size_t)snprintf(buf, cap, "critical");
    if (need_sign && off < cap) off += (size_t)snprintf(buf + off, cap - off, ",digitalSignature");
    if (need_enc && off < cap) off += (size_t)snprintf(buf + off, cap - off, ",keyEncipherment,dataEncipherment");
    if (need_agree && off < cap) off += (size_t)snprintf(buf + off, cap - off, ",keyAgreement");
    if (need_attest && off < cap) snprintf(buf + off, cap - off, ",keyCertSign");
}

static int derive_vtak_seal_key(
    const vtee_ca_state_t *ec_ca,
    const vtee_ca_state_t *rsa_ca,
    uint8_t key_out[32]
) {
    EVP_PKEY *root = (ec_ca && ec_ca->ca_key) ? ec_ca->ca_key
                   : ((rsa_ca && rsa_ca->ca_key) ? rsa_ca->ca_key : NULL);
    if (!root) return -1;

    PKCS8_PRIV_KEY_INFO *p8 = EVP_PKEY2PKCS8(root);
    if (!p8) return -1;
    int p8len = i2d_PKCS8_PRIV_KEY_INFO(p8, NULL);
    if (p8len <= 0) {
        PKCS8_PRIV_KEY_INFO_free(p8);
        return -1;
    }
    uint8_t *buf = (uint8_t *)malloc((size_t)p8len);
    uint8_t *p = buf;
    if (!buf || i2d_PKCS8_PRIV_KEY_INFO(p8, &p) != p8len) {
        if (buf) {
            OPENSSL_cleanse(buf, (size_t)p8len);
            free(buf);
        }
        PKCS8_PRIV_KEY_INFO_free(p8);
        return -1;
    }
    PKCS8_PRIV_KEY_INFO_free(p8);

    static const char k_domain[] = "Gunyah-vTEE-VTAK-Seal-v1";
    EVP_MD_CTX *m = EVP_MD_CTX_new();
    unsigned int mdlen = 0;
    int rc = -1;
    if (m &&
        EVP_DigestInit_ex(m, EVP_sha256(), NULL) == 1 &&
        EVP_DigestUpdate(m, k_domain, sizeof(k_domain) - 1) == 1 &&
        EVP_DigestUpdate(m, buf, (size_t)p8len) == 1 &&
        EVP_DigestFinal_ex(m, key_out, &mdlen) == 1 &&
        mdlen == 32u) {
        rc = 0;
    }
    EVP_MD_CTX_free(m);
    OPENSSL_cleanse(buf, (size_t)p8len);
    free(buf);
    return rc;
}

static int derive_vtak_seal_key_boot(
    const vtee_config_t *cfg,
    uint8_t key_out[32]
) {
    if (!cfg) return -1;
    uint8_t nonzero = 0;
    for (size_t i = 0; i < sizeof(cfg->boot_key); i++) {
        nonzero |= cfg->boot_key[i];
    }
    if (!nonzero) return -1;

    static const char k_domain[] = "Gunyah-vTEE-VTAK-BootSeal-v2";
    EVP_MD_CTX *m = EVP_MD_CTX_new();
    unsigned int mdlen = 0;
    int rc = -1;
    if (m &&
        EVP_DigestInit_ex(m, EVP_sha256(), NULL) == 1 &&
        EVP_DigestUpdate(m, k_domain, sizeof(k_domain) - 1) == 1 &&
        EVP_DigestUpdate(m, cfg->boot_key, sizeof(cfg->boot_key)) == 1 &&
        EVP_DigestFinal_ex(m, key_out, &mdlen) == 1 &&
        mdlen == 32u) {
        rc = 0;
    }
    EVP_MD_CTX_free(m);
    return rc;
}

static int vtak_seal_key(
    const vtee_config_t *cfg,
    const vtee_ca_state_t *ec_ca,
    const vtee_ca_state_t *rsa_ca,
    uint32_t sec_level,
    uint32_t alg,
    EVP_PKEY *pkey,
    uint8_t *blob_out,
    size_t blob_cap,
    uint32_t *blob_len_out
) {
    uint8_t seal_key[32];
    if (derive_vtak_seal_key_boot(cfg, seal_key) != 0 &&
        derive_vtak_seal_key(ec_ca, rsa_ca, seal_key) != 0) {
        OPENSSL_cleanse(seal_key, sizeof(seal_key));
        return -1;
    }

    PKCS8_PRIV_KEY_INFO *p8 = EVP_PKEY2PKCS8(pkey);
    if (!p8) {
        OPENSSL_cleanse(seal_key, sizeof(seal_key));
        return -1;
    }
    int ptlen = i2d_PKCS8_PRIV_KEY_INFO(p8, NULL);
    if (ptlen <= 0 || VTEE_VTAK_HDR_LEN + (size_t)ptlen > blob_cap) {
        PKCS8_PRIV_KEY_INFO_free(p8);
        OPENSSL_cleanse(seal_key, sizeof(seal_key));
        return -1;
    }
    uint8_t *pt = (uint8_t *)malloc((size_t)ptlen);
    uint8_t *pp = pt;
    if (!pt || i2d_PKCS8_PRIV_KEY_INFO(p8, &pp) != ptlen) {
        if (pt) {
            OPENSSL_cleanse(pt, (size_t)ptlen);
            free(pt);
        }
        PKCS8_PRIV_KEY_INFO_free(p8);
        OPENSSL_cleanse(seal_key, sizeof(seal_key));
        return -1;
    }
    PKCS8_PRIV_KEY_INFO_free(p8);

    blob_out[0] = 'V';
    blob_out[1] = 'T';
    blob_out[2] = 'A';
    blob_out[3] = 'K';
    blob_out[4] = 1u;
    blob_out[5] = (uint8_t)(sec_level & 0xFFu);
    blob_out[6] = (uint8_t)(alg & 0xFFu);
    blob_out[7] = (uint8_t)((alg >> 8) & 0xFFu);
    if (RAND_bytes(blob_out + 8, 12) != 1) {
        OPENSSL_cleanse(pt, (size_t)ptlen);
        free(pt);
        OPENSSL_cleanse(seal_key, sizeof(seal_key));
        return -1;
    }

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int aad_len = 0, outl = 0, finl = 0, ok = 0;
    if (ctx &&
        EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) == 1 &&
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, 12, NULL) == 1 &&
        EVP_EncryptInit_ex(ctx, NULL, NULL, seal_key, blob_out + 8) == 1 &&
        EVP_EncryptUpdate(ctx, NULL, &aad_len, blob_out, 8) == 1 &&
        EVP_EncryptUpdate(ctx, blob_out + VTEE_VTAK_HDR_LEN, &outl, pt, ptlen) == 1 &&
        EVP_EncryptFinal_ex(ctx, blob_out + VTEE_VTAK_HDR_LEN + outl, &finl) == 1 &&
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, 16, blob_out + 20) == 1 &&
        (size_t)(outl + finl) == (size_t)ptlen) {
        *blob_len_out = VTEE_VTAK_HDR_LEN + (uint32_t)(outl + finl);
        ok = 1;
    }

    EVP_CIPHER_CTX_free(ctx);
    OPENSSL_cleanse(pt, (size_t)ptlen);
    free(pt);
    OPENSSL_cleanse(seal_key, sizeof(seal_key));
    return ok ? 0 : -1;
}

static int vtak_unseal_with_key(
    const uint8_t seal_key[32],
    const uint8_t *blob,
    uint32_t blob_len,
    EVP_PKEY **pkey_out
) {
    uint32_t ctlen = blob_len - VTEE_VTAK_HDR_LEN;
    uint8_t *pt = (uint8_t *)malloc(ctlen);
    if (!pt) return -1;

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int aad_len = 0, outl = 0, finl = 0, ok = 0;
    if (ctx &&
        EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) == 1 &&
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, 12, NULL) == 1 &&
        EVP_DecryptInit_ex(ctx, NULL, NULL, seal_key, blob + 8) == 1 &&
        EVP_DecryptUpdate(ctx, NULL, &aad_len, blob, 8) == 1 &&
        EVP_DecryptUpdate(ctx, pt, &outl, blob + VTEE_VTAK_HDR_LEN, (int)ctlen) == 1 &&
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, 16, (void *)(blob + 20)) == 1 &&
        EVP_DecryptFinal_ex(ctx, pt + outl, &finl) == 1 &&
        (uint32_t)(outl + finl) == ctlen) {
        const uint8_t *p = pt;
        PKCS8_PRIV_KEY_INFO *p8 = d2i_PKCS8_PRIV_KEY_INFO(NULL, &p, (long)ctlen);
        if (p8) {
            *pkey_out = EVP_PKCS82PKEY(p8);
            PKCS8_PRIV_KEY_INFO_free(p8);
            if (*pkey_out) ok = 1;
        }
    }

    EVP_CIPHER_CTX_free(ctx);
    OPENSSL_cleanse(pt, ctlen);
    free(pt);
    return ok ? 0 : -1;
}

static int vtak_unseal_key(
    const vtee_config_t *cfg,
    const vtee_ca_state_t *ec_ca,
    const vtee_ca_state_t *rsa_ca,
    uint32_t expected_sec,
    const uint8_t *blob,
    uint32_t blob_len,
    EVP_PKEY **pkey_out
) {
    *pkey_out = NULL;
    if (!blob || blob_len <= VTEE_VTAK_HDR_LEN || blob_len > VTEE_MAX_VTAK_BLOB) return -1;
    if (memcmp(blob, "VTAK", 4) != 0 || blob[4] != 1u || blob[5] != (uint8_t)(expected_sec & 0xFFu)) {
        return -1;
    }

    uint8_t seal_key[32];
    int rc = -1;
    if (derive_vtak_seal_key_boot(cfg, seal_key) == 0) {
        rc = vtak_unseal_with_key(seal_key, blob, blob_len, pkey_out);
    }
    if (rc != 0 && derive_vtak_seal_key(ec_ca, rsa_ca, seal_key) == 0) {
        rc = vtak_unseal_with_key(seal_key, blob, blob_len, pkey_out);
    }
    OPENSSL_cleanse(seal_key, sizeof(seal_key));
    return rc;
}

static int sign_attestation_leaf(
    const vtee_ca_state_t *st,
    const vtee_config_t *cfg,
    const vtee_attest_req_t *req,
    EVP_PKEY *signer_override,
    const X509_NAME *issuer_override,
    EVP_PKEY *leaf_pub_override,
    int is_ca_attest_key,
    uint8_t **out_leaf_der,
    uint32_t *out_leaf_len,
    uint32_t *out_sign_us
) {
    EVP_PKEY *signer_key = signer_override ? signer_override : (st ? st->ca_key : NULL);
    if (!signer_key) return -1;

    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);

    EVP_PKEY *leaf_pub = NULL;
    if (leaf_pub_override) {
        if (EVP_PKEY_up_ref(leaf_pub_override) == 1) {
            leaf_pub = leaf_pub_override;
        }
    } else if (req->spki_len > 0) {
        if (req->spki_len > VTEE_MAX_SPKI) return -1;
        const uint8_t *sp = req->spki_der;
        leaf_pub = d2i_PUBKEY(NULL, &sp, (long)req->spki_len);
    } else {
        leaf_pub = EVP_EC_gen("P-256");
    }

    X509 *leaf = X509_new();
    if (!leaf_pub || !leaf) {
        EVP_PKEY_free(leaf_pub);
        X509_free(leaf);
        return -1;
    }

    X509_set_version(leaf, 2);

    int serial_set = 0;
    if (req->serial_len > 0 && req->serial_len <= VTEE_MAX_CERT_SERIAL) {
        BIGNUM *bn = BN_bin2bn(req->serial_bytes, (int)req->serial_len, NULL);
        if (bn) {
            ASN1_INTEGER *serial_asn1 = BN_to_ASN1_INTEGER(bn, NULL);
            if (serial_asn1) {
                if (X509_set_serialNumber(leaf, serial_asn1) == 1) serial_set = 1;
                ASN1_INTEGER_free(serial_asn1);
            }
            BN_free(bn);
        }
    }
    if (!serial_set) ASN1_INTEGER_set(X509_get_serialNumber(leaf), 1);

    if (!req->has_not_before ||
        !ASN1_TIME_set(X509_getm_notBefore(leaf), (time_t)(req->not_before_ms / 1000))) {
        X509_gmtime_adj(X509_getm_notBefore(leaf), -86400L);
    }
    if (!req->has_not_after ||
        !ASN1_TIME_set(X509_getm_notAfter(leaf), (time_t)(req->not_after_ms / 1000))) {
        X509_gmtime_adj(X509_getm_notAfter(leaf), 3650L * 86400L);
    }

    X509_set_pubkey(leaf, leaf_pub);

    int subj_set = 0;
    if (req->subject_len > 0 && req->subject_len <= VTEE_MAX_CERT_SUBJECT) {
        const uint8_t *sp = req->subject_der;
        X509_NAME *dsubj = d2i_X509_NAME(NULL, &sp, (long)req->subject_len);
        if (dsubj) {
            if (X509_set_subject_name(leaf, dsubj) == 1) subj_set = 1;
            X509_NAME_free(dsubj);
        }
    }
    if (!subj_set) {
        X509_NAME *subj = X509_get_subject_name(leaf);
        X509_NAME_add_entry_by_txt(subj, "CN", MBSTRING_ASC, (const unsigned char *)"Android Keystore Key", -1, -1, 0);
    }
    int self_signed = (signer_override != NULL && leaf_pub_override != NULL &&
                       signer_override == leaf_pub_override && issuer_override == NULL);
    if (issuer_override) {
        X509_set_issuer_name(leaf, (X509_NAME *)issuer_override);
    } else if (self_signed) {
        X509_set_issuer_name(leaf, X509_get_subject_name(leaf));
    } else if (signer_override) {
        X509_NAME *def_iss = X509_NAME_new();
        if (def_iss) {
            X509_NAME_add_entry_by_txt(def_iss, "CN", MBSTRING_ASC, (const unsigned char *)"Android Keystore Key", -1, -1, 0);
            X509_set_issuer_name(leaf, def_iss);
            X509_NAME_free(def_iss);
        }
    } else if (st && st->ca_leaf) {
        X509_set_issuer_name(leaf, X509_get_subject_name(st->ca_leaf));
    }

    char ku_str[128];
    build_key_usage_str(req->purpose_mask, ku_str, sizeof(ku_str));
    X509 *ext_issuer = signer_override ? NULL : (st ? st->ca_leaf : NULL);
    if (add_ext_str(leaf, ext_issuer, NID_key_usage, ku_str) != 0) {
        EVP_PKEY_free(leaf_pub);
        X509_free(leaf);
        return -1;
    }
    if (is_ca_attest_key &&
        add_ext_str(leaf, NULL, NID_basic_constraints, "critical,CA:TRUE") != 0) {
        EVP_PKEY_free(leaf_pub);
        X509_free(leaf);
        return -1;
    }
    if ((is_ca_attest_key || signer_override) &&
        add_ext_str(leaf, NULL, NID_subject_key_identifier, "hash") != 0) {
        EVP_PKEY_free(leaf_pub);
        X509_free(leaf);
        return -1;
    }
    if (signer_override && !self_signed) {
        X509 *tmp_iss = X509_new();
        int aki_ok = (tmp_iss != NULL &&
                      X509_set_pubkey(tmp_iss, signer_override) == 1 &&
                      add_ext_str(tmp_iss, NULL, NID_subject_key_identifier, "hash") == 0 &&
                      add_ext_str(leaf, tmp_iss, NID_authority_key_identifier, "keyid:always") == 0);
        X509_free(tmp_iss);
        if (!aki_ok) {
            EVP_PKEY_free(leaf_pub);
            X509_free(leaf);
            return -1;
        }
    }

    if (req->challenge_len > 0) {
        der_buf_t kd_der;
        if (build_attestation_ext_der(cfg, req, &kd_der) != 0) {
            EVP_PKEY_free(leaf_pub);
            X509_free(leaf);
            return -1;
        }

        ASN1_OBJECT *att_obj = OBJ_txt2obj(ANDROID_KEY_ATTESTATION_OID, 1);
        ASN1_OCTET_STRING *att_oct = ASN1_OCTET_STRING_new();
        X509_EXTENSION *att_ext = NULL;
        if (!att_obj || !att_oct || !ASN1_OCTET_STRING_set(att_oct, kd_der.data, (int)kd_der.len)) {
            der_free(&kd_der);
            ASN1_OBJECT_free(att_obj);
            ASN1_OCTET_STRING_free(att_oct);
            EVP_PKEY_free(leaf_pub);
            X509_free(leaf);
            return -1;
        }
        att_ext = X509_EXTENSION_create_by_OBJ(NULL, att_obj, 0, att_oct);
        ASN1_OBJECT_free(att_obj);
        ASN1_OCTET_STRING_free(att_oct);
        der_free(&kd_der);
        if (!att_ext || !X509_add_ext(leaf, att_ext, -1)) {
            X509_EXTENSION_free(att_ext);
            EVP_PKEY_free(leaf_pub);
            X509_free(leaf);
            return -1;
        }
        X509_EXTENSION_free(att_ext);
    }

    if (X509_sign(leaf, signer_key, EVP_sha256()) <= 0) {
        EVP_PKEY_free(leaf_pub);
        X509_free(leaf);
        return -1;
    }

    int len = i2d_X509(leaf, NULL);
    uint8_t *der = len > 0 ? (uint8_t *)malloc((size_t)len) : NULL;
    uint8_t *p = der;
    if (!der || i2d_X509(leaf, &p) != len) {
        free(der);
        EVP_PKEY_free(leaf_pub);
        X509_free(leaf);
        return -1;
    }

    clock_gettime(CLOCK_MONOTONIC, &t1);
    long us = (t1.tv_sec - t0.tv_sec) * 1000000L + (t1.tv_nsec - t0.tv_nsec) / 1000L;
    if (us < 0) us = 0;

    *out_leaf_der = der;
    *out_leaf_len = (uint32_t)len;
    *out_sign_us = (uint32_t)us;

    EVP_PKEY_free(leaf_pub);
    X509_free(leaf);
    return 0;
}

static int send_resp(int cfd, uint16_t op, uint32_t status, const void *payload, uint32_t len) {
    vtee_hdr_t h;
    h.magic = VTEE_MAGIC;
    h.version = VTEE_PROTO_VER;
    h.op = op;
    h.status = status;
    h.payload_len = len;
    if (vtee_write_exact(cfd, &h, sizeof(h)) != 0) return -1;
    if (len > 0 && vtee_write_exact(cfd, payload, len) != 0) return -1;
    return 0;
}

/* ---------------- Gunyah EL2 vTEE SOTER Engine ---------------- */
#define SOTER_ERR_OK 0
#define SOTER_ERR_ASK_ABSENT (-5)
#define SOTER_ERR_NO_KEY (-5)
#define SOTER_ERR_USER_NOT_AUTHENTICATED (-26)
#define SOTER_ERR_BAD_PARAM (-202)
#define SOTER_ERR_EMPTY_CHALLENGE (-203)
#define SOTER_ERR_BAD_SESSION (-204)
#define SOTER_ERR_INTERNAL (-1000)

typedef struct {
    int active;
    int32_t uid;
    uint64_t counter;
    EVP_PKEY *pkey;
} soter_ask_slot_t;

typedef struct {
    int active;
    int32_t uid;
    char alias[VTEE_SOTER_MAX_ALIAS];
    uint64_t counter;
    EVP_PKEY *pkey;
} soter_auth_slot_t;

typedef struct {
    int active;
    int64_t id;
    int32_t uid;
    char alias[VTEE_SOTER_MAX_ALIAS];
    uint8_t challenge[VTEE_SOTER_MAX_CHALLENGE];
    uint32_t challenge_len;
} soter_sess_slot_t;

typedef struct {
    EVP_PKEY *attk;
    int cpuid_ready;
    char cpuid[17];
    soter_ask_slot_t asks[16];
    soter_auth_slot_t auths[64];
    soter_sess_slot_t sessions[32];
    int64_t next_sess;
} soter_state_t;

static soter_state_t g_soter;

static void soter_init_state(void) {
    memset(&g_soter, 0, sizeof(g_soter));
    g_soter.next_sess = 0x50730001LL;
}

static void soter_free_state(void) {
    EVP_PKEY_free(g_soter.attk);
    g_soter.attk = NULL;
    for (size_t i = 0; i < sizeof(g_soter.asks) / sizeof(g_soter.asks[0]); i++) {
        EVP_PKEY_free(g_soter.asks[i].pkey);
        g_soter.asks[i].pkey = NULL;
        g_soter.asks[i].active = 0;
    }
    for (size_t i = 0; i < sizeof(g_soter.auths) / sizeof(g_soter.auths[0]); i++) {
        EVP_PKEY_free(g_soter.auths[i].pkey);
        g_soter.auths[i].pkey = NULL;
        g_soter.auths[i].active = 0;
    }
    memset(&g_soter, 0, sizeof(g_soter));
}

static int soter_ensure_attk(void) {
    if (g_soter.attk) return 0;
    g_soter.attk = EVP_RSA_gen(2048);
    return g_soter.attk ? 0 : -1;
}

static void soter_ensure_cpuid(const vtee_config_t *cfg) {
    if (g_soter.cpuid_ready) return;
    uint8_t zero[32] = {0};
    if (!cfg || memcmp(cfg->boot_key, zero, sizeof(zero)) == 0) {
        memcpy(g_soter.cpuid, "7310578350219486", 17);
        g_soter.cpuid_ready = 1;
        return;
    }
    static const char k_tag[] = "VTEE_SOTER_CPUID";
    uint8_t md[32];
    unsigned int mdlen = 0;
    EVP_MD_CTX *m = EVP_MD_CTX_new();
    int ok = (m &&
              EVP_DigestInit_ex(m, EVP_sha256(), NULL) == 1 &&
              EVP_DigestUpdate(m, cfg->boot_key, 32) == 1 &&
              EVP_DigestUpdate(m, k_tag, sizeof(k_tag) - 1) == 1 &&
              EVP_DigestFinal_ex(m, md, &mdlen) == 1 &&
              mdlen == 32u);
    EVP_MD_CTX_free(m);
    if (!ok) {
        memcpy(g_soter.cpuid, "7310578350219486", 17);
    } else {
        for (size_t i = 0; i < 8; i++) {
            snprintf(g_soter.cpuid + i * 2, 3, "%02x", md[i]);
        }
        g_soter.cpuid[16] = '\0';
    }
    g_soter.cpuid_ready = 1;
}

static soter_ask_slot_t *soter_find_ask(int32_t uid) {
    for (size_t i = 0; i < sizeof(g_soter.asks) / sizeof(g_soter.asks[0]); i++) {
        if (g_soter.asks[i].active && g_soter.asks[i].uid == uid) {
            return &g_soter.asks[i];
        }
    }
    return NULL;
}

static soter_auth_slot_t *soter_find_auth(int32_t uid, const char *alias) {
    for (size_t i = 0; i < sizeof(g_soter.auths) / sizeof(g_soter.auths[0]); i++) {
        if (g_soter.auths[i].active && g_soter.auths[i].uid == uid &&
            strcmp(g_soter.auths[i].alias, alias) == 0) {
            return &g_soter.auths[i];
        }
    }
    return NULL;
}

static int soter_rsa_pss_sign(
    EVP_PKEY *pkey,
    const uint8_t *msg,
    size_t msg_len,
    uint8_t *sig_out,
    size_t *sig_len
) {
    if (!pkey || !msg || !sig_out || !sig_len) return -1;
    EVP_MD_CTX *mctx = EVP_MD_CTX_new();
    EVP_PKEY_CTX *pctx = NULL;
    if (!mctx) return -1;
    int ok = (EVP_DigestSignInit(mctx, &pctx, EVP_sha256(), NULL, pkey) == 1 &&
              pctx != NULL &&
              EVP_PKEY_CTX_set_rsa_padding(pctx, RSA_PKCS1_PSS_PADDING) == 1 &&
              EVP_PKEY_CTX_set_rsa_pss_saltlen(pctx, 20) == 1 &&
              EVP_PKEY_CTX_set_rsa_mgf1_md(pctx, EVP_sha256()) == 1 &&
              EVP_DigestSign(mctx, sig_out, sig_len, msg, msg_len) == 1);
    EVP_MD_CTX_free(mctx);
    return ok ? 0 : -1;
}

static int soter_build_pubkey_blob(
    const vtee_config_t *cfg,
    EVP_PKEY *subject_key,
    EVP_PKEY *signing_key,
    int32_t uid,
    uint64_t counter,
    uint8_t *out,
    size_t out_cap,
    uint32_t *out_len
) {
    if (!subject_key || !signing_key || !out || !out_len) return -1;
    soter_ensure_cpuid(cfg);

    int spki_len = i2d_PUBKEY(subject_key, NULL);
    if (spki_len <= 0 || spki_len > 1024) return -1;
    uint8_t spki_der[1024];
    uint8_t *sp = spki_der;
    if (i2d_PUBKEY(subject_key, &sp) != spki_len) return -1;

    char b64_pub[1536];
    int b64_len = EVP_EncodeBlock((unsigned char *)b64_pub, spki_der, spki_len);
    if (b64_len <= 0 || (size_t)b64_len >= sizeof(b64_pub)) return -1;
    b64_pub[b64_len] = '\0';

    char json_buf[1700];
    int jlen = snprintf(json_buf, sizeof(json_buf),
                        "{\"pub_key\":\"%s\",\"counter\":%llu,\"cpu_id\":\"%s\",\"uid\":%d}",
                        b64_pub, (unsigned long long)counter, g_soter.cpuid, uid);
    if (jlen <= 0 || (size_t)jlen >= sizeof(json_buf)) return -1;

    uint8_t sig[512];
    size_t sig_len = sizeof(sig);
    if (soter_rsa_pss_sign(signing_key, (const uint8_t *)json_buf, (size_t)jlen,
                           sig, &sig_len) != 0) {
        return -1;
    }

    size_t total = 4u + (size_t)jlen + sig_len;
    if (total > out_cap) return -1;

    uint32_t raw_le = (uint32_t)jlen;
    memcpy(out, &raw_le, 4);
    memcpy(out + 4, json_buf, (size_t)jlen);
    memcpy(out + 4 + (size_t)jlen, sig, sig_len);
    *out_len = (uint32_t)total;
    return 0;
}

static void soter_handle_req(
    int cfd,
    const vtee_config_t *cfg,
    const vtee_soter_req_t *req
) {
    uint8_t resp_buf[sizeof(vtee_soter_resp_hdr_t) + VTEE_SOTER_MAX_DATA];
    vtee_soter_resp_hdr_t *rh = (vtee_soter_resp_hdr_t *)resp_buf;
    uint8_t *data = resp_buf + sizeof(vtee_soter_resp_hdr_t);
    memset(rh, 0, sizeof(*rh));
    rh->soter_err = SOTER_ERR_INTERNAL;

    char alias[VTEE_SOTER_MAX_ALIAS];
    memset(alias, 0, sizeof(alias));
    if (req->alias_len > 0) {
        size_t clen = req->alias_len < sizeof(alias) - 1 ? req->alias_len : sizeof(alias) - 1;
        memcpy(alias, req->alias, clen);
        alias[clen] = '\0';
    }

    switch (req->cmd) {
    case VTEE_SOTER_VERIFY_ATTK:
    case VTEE_SOTER_GEN_ATTK:
        rh->soter_err = (soter_ensure_attk() == 0) ? SOTER_ERR_OK : SOTER_ERR_INTERNAL;
        break;

    case VTEE_SOTER_GET_DEVICE_ID:
        soter_ensure_cpuid(cfg);
        rh->data_len = 16u;
        memcpy(data, g_soter.cpuid, 16u);
        rh->soter_err = SOTER_ERR_OK;
        break;

    case VTEE_SOTER_EXPORT_ATTK:
        if (soter_ensure_attk() == 0) {
            BIO *bio = BIO_new(BIO_s_mem());
            if (bio && PEM_write_bio_PUBKEY(bio, g_soter.attk) == 1) {
                BUF_MEM *bptr = NULL;
                BIO_get_mem_ptr(bio, &bptr);
                if (bptr && bptr->length > 0 && bptr->length <= VTEE_SOTER_MAX_DATA) {
                    memcpy(data, bptr->data, bptr->length);
                    rh->data_len = (uint32_t)bptr->length;
                    rh->soter_err = SOTER_ERR_OK;
                }
            }
            BIO_free(bio);
        }
        break;

    case VTEE_SOTER_GEN_ASK: {
        EVP_PKEY *k = EVP_RSA_gen(2048);
        if (!k) break;
        soter_ask_slot_t *slot = soter_find_ask(req->uid);
        if (!slot) {
            for (size_t i = 0; i < sizeof(g_soter.asks) / sizeof(g_soter.asks[0]); i++) {
                if (!g_soter.asks[i].active) {
                    slot = &g_soter.asks[i];
                    break;
                }
            }
            if (!slot) slot = &g_soter.asks[0];
        }
        EVP_PKEY_free(slot->pkey);
        slot->active = 1;
        slot->uid = req->uid;
        slot->counter = slot->counter ? (slot->counter + 1u) : 1u;
        slot->pkey = k;
        rh->soter_err = SOTER_ERR_OK;
        break;
    }

    case VTEE_SOTER_HAS_ASK:
        rh->soter_err = soter_find_ask(req->uid) ? SOTER_ERR_OK : SOTER_ERR_ASK_ABSENT;
        break;

    case VTEE_SOTER_EXPORT_ASK: {
        soter_ask_slot_t *ask = soter_find_ask(req->uid);
        uint32_t dlen = 0;
        if (!ask || !ask->pkey) {
            rh->soter_err = SOTER_ERR_ASK_ABSENT;
        } else if (soter_ensure_attk() == 0 &&
                   soter_build_pubkey_blob(cfg, ask->pkey, g_soter.attk, req->uid,
                                           ask->counter, data, VTEE_SOTER_MAX_DATA,
                                           &dlen) == 0) {
            rh->data_len = dlen;
            rh->soter_err = SOTER_ERR_OK;
        }
        break;
    }

    case VTEE_SOTER_GEN_AUTH: {
        if (alias[0] == '\0') {
            rh->soter_err = SOTER_ERR_BAD_PARAM;
            break;
        }
        soter_ask_slot_t *ask = soter_find_ask(req->uid);
        if (!ask || !ask->pkey) {
            rh->soter_err = SOTER_ERR_ASK_ABSENT;
            break;
        }
        EVP_PKEY *k = EVP_RSA_gen(2048);
        if (!k) break;
        soter_auth_slot_t *slot = soter_find_auth(req->uid, alias);
        if (!slot) {
            for (size_t i = 0; i < sizeof(g_soter.auths) / sizeof(g_soter.auths[0]); i++) {
                if (!g_soter.auths[i].active) {
                    slot = &g_soter.auths[i];
                    break;
                }
            }
            if (!slot) slot = &g_soter.auths[0];
        }
        EVP_PKEY_free(slot->pkey);
        slot->active = 1;
        slot->uid = req->uid;
        snprintf(slot->alias, sizeof(slot->alias), "%s", alias);
        slot->counter = slot->counter ? (slot->counter + 1u) : 1u;
        slot->pkey = k;
        rh->soter_err = SOTER_ERR_OK;
        break;
    }

    case VTEE_SOTER_HAS_AUTH:
        if (alias[0] == '\0') {
            rh->soter_err = SOTER_ERR_BAD_PARAM;
        } else {
            rh->soter_err = soter_find_auth(req->uid, alias) ? SOTER_ERR_OK : SOTER_ERR_NO_KEY;
        }
        break;

    case VTEE_SOTER_EXPORT_AUTH: {
        if (alias[0] == '\0') {
            rh->soter_err = SOTER_ERR_BAD_PARAM;
            break;
        }
        soter_ask_slot_t *ask = soter_find_ask(req->uid);
        soter_auth_slot_t *auth = soter_find_auth(req->uid, alias);
        uint32_t dlen = 0;
        if (!ask || !ask->pkey || !auth || !auth->pkey) {
            rh->soter_err = SOTER_ERR_NO_KEY;
        } else if (soter_build_pubkey_blob(cfg, auth->pkey, ask->pkey, req->uid,
                                           auth->counter, data, VTEE_SOTER_MAX_DATA,
                                           &dlen) == 0) {
            rh->data_len = dlen;
            rh->soter_err = SOTER_ERR_OK;
        }
        break;
    }

    case VTEE_SOTER_REMOVE_AUTH:
        if (alias[0] == '\0') {
            rh->soter_err = SOTER_ERR_BAD_PARAM;
            break;
        }
        for (size_t i = 0; i < sizeof(g_soter.auths) / sizeof(g_soter.auths[0]); i++) {
            if (g_soter.auths[i].active && g_soter.auths[i].uid == req->uid &&
                strcmp(g_soter.auths[i].alias, alias) == 0) {
                EVP_PKEY_free(g_soter.auths[i].pkey);
                g_soter.auths[i].pkey = NULL;
                g_soter.auths[i].active = 0;
            }
        }
        for (size_t i = 0; i < sizeof(g_soter.sessions) / sizeof(g_soter.sessions[0]); i++) {
            if (g_soter.sessions[i].active && g_soter.sessions[i].uid == req->uid &&
                strcmp(g_soter.sessions[i].alias, alias) == 0) {
                g_soter.sessions[i].active = 0;
            }
        }
        rh->soter_err = SOTER_ERR_OK;
        break;

    case VTEE_SOTER_REMOVE_ALL_UID:
        for (size_t i = 0; i < sizeof(g_soter.asks) / sizeof(g_soter.asks[0]); i++) {
            if (g_soter.asks[i].active && g_soter.asks[i].uid == req->uid) {
                EVP_PKEY_free(g_soter.asks[i].pkey);
                g_soter.asks[i].pkey = NULL;
                g_soter.asks[i].active = 0;
            }
        }
        for (size_t i = 0; i < sizeof(g_soter.auths) / sizeof(g_soter.auths[0]); i++) {
            if (g_soter.auths[i].active && g_soter.auths[i].uid == req->uid) {
                EVP_PKEY_free(g_soter.auths[i].pkey);
                g_soter.auths[i].pkey = NULL;
                g_soter.auths[i].active = 0;
            }
        }
        for (size_t i = 0; i < sizeof(g_soter.sessions) / sizeof(g_soter.sessions[0]); i++) {
            if (g_soter.sessions[i].active && g_soter.sessions[i].uid == req->uid) {
                g_soter.sessions[i].active = 0;
            }
        }
        rh->soter_err = SOTER_ERR_OK;
        break;

    case VTEE_SOTER_INIT_SIGN: {
        if (alias[0] == '\0') {
            rh->soter_err = SOTER_ERR_BAD_PARAM;
            break;
        }
        if (req->challenge_len == 0 || req->challenge_len > VTEE_SOTER_MAX_CHALLENGE) {
            rh->soter_err = SOTER_ERR_EMPTY_CHALLENGE;
            break;
        }
        if (!soter_find_auth(req->uid, alias)) {
            rh->soter_err = SOTER_ERR_NO_KEY;
            break;
        }
        soter_sess_slot_t *sess = NULL;
        for (size_t i = 0; i < sizeof(g_soter.sessions) / sizeof(g_soter.sessions[0]); i++) {
            if (!g_soter.sessions[i].active) {
                sess = &g_soter.sessions[i];
                break;
            }
        }
        if (!sess) sess = &g_soter.sessions[0];
        sess->active = 1;
        sess->id = g_soter.next_sess++;
        sess->uid = req->uid;
        snprintf(sess->alias, sizeof(sess->alias), "%s", alias);
        sess->challenge_len = req->challenge_len;
        memcpy(sess->challenge, req->challenge, req->challenge_len);
        rh->session = sess->id;
        rh->soter_err = SOTER_ERR_OK;
        break;
    }

    case VTEE_SOTER_FINISH_SIGN: {
        soter_sess_slot_t *sess = NULL;
        for (size_t i = 0; i < sizeof(g_soter.sessions) / sizeof(g_soter.sessions[0]); i++) {
            if (g_soter.sessions[i].active && g_soter.sessions[i].id == req->session) {
                sess = &g_soter.sessions[i];
                break;
            }
        }
        if (!sess) {
            rh->soter_err = SOTER_ERR_BAD_SESSION;
            break;
        }
        sess->active = 0;
        soter_auth_slot_t *auth = soter_find_auth(sess->uid, sess->alias);
        if (!auth || !auth->pkey) {
            rh->soter_err = SOTER_ERR_NO_KEY;
            break;
        }
        /* Reject unauthenticated finishSign: real QTEE SOTER TA enforces
         * hardware biometric authentication (HAT) bound to this session. */
        rh->data_len = 0;
        rh->soter_err = SOTER_ERR_USER_NOT_AUTHENTICATED;
        break;
    }

    default:
        rh->soter_err = SOTER_ERR_BAD_PARAM;
        break;
    }

    send_resp(cfd, VTEE_OP_SOTER, VTEE_STATUS_OK,
              resp_buf, (uint32_t)(sizeof(*rh) + rh->data_len));
}

int main(void) {
    signal(SIGPIPE, SIG_IGN);
    setvbuf(stdout, NULL, _IONBF, 0);
    setvbuf(stderr, NULL, _IONBF, 0);

    mkdir("/dev", 0755);
    mkdir("/proc", 0555);
    mkdir("/sys", 0555);
    mount("devtmpfs", "/dev", "devtmpfs", 0, NULL);
    mount("proc", "/proc", "proc", 0, NULL);
    mount("sysfs", "/sys", "sysfs", 0, NULL);

    printf("[vTEE-VM] booting PID=%d proto=v%u\n", (int)getpid(), VTEE_PROTO_VER);

    vtee_ca_state_t ec_ca, rsa_ca, sb_ec_ca, sb_rsa_ca;
    memset(&ec_ca, 0, sizeof(ec_ca));
    memset(&rsa_ca, 0, sizeof(rsa_ca));
    memset(&sb_ec_ca, 0, sizeof(sb_ec_ca));
    memset(&sb_rsa_ca, 0, sizeof(sb_rsa_ca));
    if (init_default_ca(&ec_ca) != 0) {
        printf("[vTEE-VM] FATAL: init_default_ca failed\n");
        ERR_print_errors_fp(stdout);
        for (;;) sleep(60);
    }

    vtee_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.os_version = 160000u;
    cfg.os_patchlevel = 202611u;
    cfg.vendor_patchlevel = 20261101u;
    cfg.boot_patchlevel = 20261101u;
    soter_init_state();

    int sfd = -1;
    for (int i = 0; i < 30; i++) {
        sfd = socket(AF_VSOCK, SOCK_STREAM, 0);
        if (sfd >= 0) {
            int yes = 1;
            setsockopt(sfd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
            struct sockaddr_vm addr;
            memset(&addr, 0, sizeof(addr));
            addr.svm_family = AF_VSOCK;
            addr.svm_cid = VMADDR_CID_ANY;
            addr.svm_port = VTEE_DEFAULT_PORT;
            if (bind(sfd, (struct sockaddr *)&addr, sizeof(addr)) == 0 && listen(sfd, 16) == 0) {
                break;
            }
            close(sfd);
            sfd = -1;
        }
        usleep(100000);
    }

    if (sfd < 0) {
        printf("[vTEE-VM] FATAL: AF_VSOCK bind/listen failed errno=%d (%s)\n", errno, strerror(errno));
        for (;;) sleep(60);
    }

    struct utsname uts;
    memset(&uts, 0, sizeof(uts));
    uname(&uts);

    printf("[vTEE-VM] READY port=%u ca=EC-P256 ca_der=%u kernel=%s\n",
           VTEE_DEFAULT_PORT, ec_ca.chain_len[0], uts.release);

    uint64_t sign_count = 0;
    int running = 1;
    while (running) {
        int cfd = accept(sfd, NULL, NULL);
        if (cfd < 0) {
            if (errno == EINTR) continue;
            break;
        }

        vtee_hdr_t req_hdr;
        if (vtee_read_exact(cfd, &req_hdr, sizeof(req_hdr)) != 0 ||
            req_hdr.magic != VTEE_MAGIC ||
            req_hdr.version != VTEE_PROTO_VER) {
            close(cfd);
            continue;
        }

        if (req_hdr.op == VTEE_OP_PING || req_hdr.op == VTEE_OP_PING_V2) {
            vtee_ping_v2_resp_t p2;
            memset(&p2, 0, sizeof(p2));
            p2.base.pid = (uint32_t)getpid();
            p2.base.ec_ca_ready = (ec_ca.ca_key && ec_ca.ca_leaf) ? 1u : 0u;
            p2.base.ec_chain_count = ec_ca.chain_count;
            p2.base.rsa_ca_ready = (rsa_ca.ca_key && rsa_ca.ca_leaf) ? 1u : 0u;
            p2.base.rsa_chain_count = rsa_ca.chain_count;
            p2.base.config_ready = cfg.ready;
            p2.base.os_version = cfg.os_version;
            p2.base.os_patchlevel = cfg.os_patchlevel;
            p2.base.vendor_patchlevel = cfg.vendor_patchlevel;
            p2.base.boot_patchlevel = cfg.boot_patchlevel;
            p2.base.sign_count = sign_count;
            p2.base.strongbox_subca = cfg.strongbox_subca;
            p2.base.rkp_passthrough = cfg.rkp_passthrough;
            snprintf(p2.base.uname_release, sizeof(p2.base.uname_release), "%s", uts.release);
            if (req_hdr.op == VTEE_OP_PING) {
                send_resp(cfd, VTEE_OP_PING, VTEE_STATUS_OK, &p2.base, sizeof(p2.base));
            } else {
                p2.sb_ec_ca_ready = (sb_ec_ca.ca_key && sb_ec_ca.ca_leaf) ? 1u : 0u;
                p2.sb_ec_chain_count = sb_ec_ca.chain_count;
                p2.sb_rsa_ca_ready = (sb_rsa_ca.ca_key && sb_rsa_ca.ca_leaf) ? 1u : 0u;
                p2.sb_rsa_chain_count = sb_rsa_ca.chain_count;
                p2.allowlist_count = g_allowlist_count;
                p2.hide_strongbox = cfg.hide_strongbox;
                p2.patchlist_count = g_patchlist_count;
                p2.rkp_patch_ready = (ec_ca.rkp_patched_der ? 1u : 0u) |
                                     (sb_ec_ca.rkp_patched_der ? 2u : 0u) |
                                     (rsa_ca.rkp_patched_der ? 4u : 0u) |
                                     (sb_rsa_ca.rkp_patched_der ? 8u : 0u);
                send_resp(cfd, VTEE_OP_PING_V2, VTEE_STATUS_OK, &p2, sizeof(p2));
            }
        } else if (req_hdr.op == VTEE_OP_SET_CONFIG && req_hdr.payload_len == sizeof(vtee_config_req_t)) {
            vtee_config_req_t creq;
            if (vtee_read_exact(cfd, &creq, sizeof(creq)) != 0) {
                send_resp(cfd, VTEE_OP_SET_CONFIG, VTEE_STATUS_ERR, NULL, 0);
            } else {
                cfg.os_version = creq.os_version;
                cfg.os_patchlevel = creq.os_patchlevel;
                cfg.vendor_patchlevel = creq.vendor_patchlevel;
                cfg.boot_patchlevel = creq.boot_patchlevel;
                cfg.strongbox_subca = creq.strongbox_subca;
                cfg.rkp_passthrough = creq.rkp_passthrough;
                cfg.hide_strongbox = creq.hide_strongbox;
                memcpy(cfg.boot_key, creq.boot_key, 32);
                memcpy(cfg.boot_hash, creq.boot_hash, 32);
                if (creq.host_time_sec > 1700000000LL) {
                    struct timespec ts = { .tv_sec = (time_t)creq.host_time_sec, .tv_nsec = 0 };
                    clock_settime(CLOCK_REALTIME, &ts);
                }
                cfg.ready = 1u;
                printf("[vTEE-VM] config os=%u patch=%u vendor_patch=%u boot_patch=%u sb_subca=%u rkp_pass=%u hide_sb=%u\n",
                       cfg.os_version, cfg.os_patchlevel, cfg.vendor_patchlevel,
                       cfg.boot_patchlevel, cfg.strongbox_subca, cfg.rkp_passthrough, cfg.hide_strongbox);
                send_resp(cfd, VTEE_OP_SET_CONFIG, VTEE_STATUS_OK, NULL, 0);
            }
        } else if ((req_hdr.op == VTEE_OP_PROVISION_CA || req_hdr.op == VTEE_OP_PROVISION_SB_CA) &&
                   req_hdr.payload_len > 0 && req_hdr.payload_len <= VTEE_MAX_RESP_PAYLOAD) {
            int is_sb = (req_hdr.op == VTEE_OP_PROVISION_SB_CA);
            uint8_t *pbuf = (uint8_t *)malloc(req_hdr.payload_len);
            if (!pbuf || vtee_read_exact(cfd, pbuf, req_hdr.payload_len) != 0 ||
                apply_provision_ca(is_sb ? &sb_ec_ca : &ec_ca,
                                   is_sb ? &sb_rsa_ca : &rsa_ca,
                                   pbuf, req_hdr.payload_len,
                                   is_sb ? "strongbox" : "tee") != 0) {
                send_resp(cfd, req_hdr.op, VTEE_STATUS_ERR, NULL, 0);
            } else {
                send_resp(cfd, req_hdr.op, VTEE_STATUS_OK, NULL, 0);
            }
            if (pbuf) {
                OPENSSL_cleanse(pbuf, req_hdr.payload_len);
                free(pbuf);
            }
        } else if (req_hdr.op == VTEE_OP_CLEAR_SB_CA && req_hdr.payload_len == 0) {
            free_ca_state(&sb_ec_ca);
            free_ca_state(&sb_rsa_ca);
            printf("[vTEE-VM] cleared StrongBox CA slots\n");
            send_resp(cfd, VTEE_OP_CLEAR_SB_CA, VTEE_STATUS_OK, NULL, 0);
        } else if (req_hdr.op == VTEE_OP_SET_ALLOWLIST && req_hdr.payload_len <= VTEE_MAX_ALLOWLIST_PAYLOAD) {
            uint8_t *abuf = NULL;
            int ok = 1;
            if (req_hdr.payload_len > 0) {
                abuf = (uint8_t *)malloc(req_hdr.payload_len);
                if (!abuf || vtee_read_exact(cfd, abuf, req_hdr.payload_len) != 0) ok = 0;
            }
            if (ok) {
                set_allowlist(abuf, req_hdr.payload_len);
                printf("[vTEE-VM] allowlist count=%u\n", g_allowlist_count);
                send_resp(cfd, VTEE_OP_SET_ALLOWLIST, VTEE_STATUS_OK, NULL, 0);
            } else {
                send_resp(cfd, VTEE_OP_SET_ALLOWLIST, VTEE_STATUS_ERR, NULL, 0);
            }
            free(abuf);
        } else if (req_hdr.op == VTEE_OP_SET_PATCHLIST && req_hdr.payload_len <= VTEE_MAX_ALLOWLIST_PAYLOAD) {
            uint8_t *pbuf = NULL;
            int ok = 1;
            if (req_hdr.payload_len > 0) {
                pbuf = (uint8_t *)malloc(req_hdr.payload_len);
                if (!pbuf || vtee_read_exact(cfd, pbuf, req_hdr.payload_len) != 0) ok = 0;
            }
            if (ok) {
                set_patchlist(pbuf, req_hdr.payload_len);
                printf("[vTEE-VM] patchlist count=%u\n", g_patchlist_count);
                send_resp(cfd, VTEE_OP_SET_PATCHLIST, VTEE_STATUS_OK, NULL, 0);
            } else {
                send_resp(cfd, VTEE_OP_SET_PATCHLIST, VTEE_STATUS_ERR, NULL, 0);
            }
            free(pbuf);
        } else if (req_hdr.op == VTEE_OP_CHECK_APP && req_hdr.payload_len <= VTEE_MAX_APP_ID) {
            uint8_t abuf[VTEE_MAX_APP_ID];
            if (req_hdr.payload_len > 0 && vtee_read_exact(cfd, abuf, req_hdr.payload_len) != 0) {
                send_resp(cfd, VTEE_OP_CHECK_APP, VTEE_STATUS_ERR, NULL, 0);
            } else {
                vtee_check_app_resp_t cr;
                cr.allow = (uint32_t)app_id_is_allowed(abuf, req_hdr.payload_len);
                cr.rkp_passthrough = cfg.rkp_passthrough;
                cr.hide_strongbox = cfg.hide_strongbox;
                send_resp(cfd, VTEE_OP_CHECK_APP, VTEE_STATUS_OK, &cr, sizeof(cr));
            }
        } else if (req_hdr.op == VTEE_OP_GEN_ATTEST_KEY && req_hdr.payload_len == sizeof(vtee_attest_req_t)) {
            vtee_attest_req_t areq;
            if (vtee_read_exact(cfd, &areq, sizeof(areq)) != 0 ||
                areq.challenge_len > VTEE_MAX_CHALLENGE) {
                send_resp(cfd, VTEE_OP_GEN_ATTEST_KEY, VTEE_STATUS_ERR, NULL, 0);
            } else {
                int attested = (areq.challenge_len > 0);
                if (attested && !app_id_is_allowed(areq.app_id, areq.app_id_len)) {
                    send_resp(cfd, VTEE_OP_GEN_ATTEST_KEY, VTEE_STATUS_PASSTHROUGH, NULL, 0);
                } else {
                int is_dedicated_sb = 0;
                vtee_ca_state_t *ca = select_ca_for_req(areq.security_level, areq.algorithm,
                                                        &ec_ca, &rsa_ca, &sb_ec_ca, &sb_rsa_ca,
                                                        &is_dedicated_sb);
                int use_sb_subca = (attested && !is_dedicated_sb && cfg.strongbox_subca != 0 &&
                                    areq.security_level == VTEE_SEC_STRONGBOX &&
                                    ensure_strongbox_subca(ca) == 0);
                EVP_PKEY *vtak_key = NULL;
                if (areq.algorithm == VTEE_ALG_RSA) {
                    unsigned int bits = (areq.key_size >= 2048u && areq.key_size <= 4096u) ? areq.key_size : 2048u;
                    vtak_key = EVP_RSA_gen(bits);
                } else {
                    const char *cname = (areq.ec_curve == 2u || areq.key_size == 384u) ? "P-384" : "P-256";
                    vtak_key = EVP_EC_gen(cname);
                }
                uint8_t vtak_blob[VTEE_MAX_VTAK_BLOB];
                uint32_t vtak_blob_len = 0;
                uint8_t *leaf_der = NULL;
                uint32_t leaf_len = 0, sign_us = 0;
                vtee_ca_state_t *sign_ca = attested ? ca : NULL;
                EVP_PKEY *s_ov = attested ? (use_sb_subca ? ca->sb_subca_key : NULL) : vtak_key;
                const X509_NAME *i_ov = (attested && use_sb_subca) ? X509_get_subject_name(ca->sb_subca_cert) : NULL;
                if (!vtak_key ||
                    vtak_seal_key(&cfg, &ec_ca, &rsa_ca, areq.security_level,
                                  areq.algorithm ? areq.algorithm : VTEE_ALG_EC,
                                  vtak_key, vtak_blob, sizeof(vtak_blob), &vtak_blob_len) != 0 ||
                    sign_attestation_leaf(sign_ca, &cfg, &areq, s_ov, i_ov, vtak_key, 1,
                                          &leaf_der, &leaf_len, &sign_us) != 0) {
                    send_resp(cfd, VTEE_OP_GEN_ATTEST_KEY, VTEE_STATUS_ERR, NULL, 0);
                } else {
                    uint32_t extra_chain = attested ? ca->chain_count : 0u;
                    int use_rkp_patch = (attested && ca->rkp_patched_der != NULL &&
                                         app_id_in_patchlist(areq.app_id, areq.app_id_len));
                    size_t total = sizeof(vtee_gen_vtak_resp_hdr_t) + vtak_blob_len + 4u + leaf_len +
                                   (use_sb_subca ? (4u + ca->sb_subca_len) : 0u);
                    for (uint32_t i = 0; i < extra_chain; i++) {
                        uint32_t clen = (i == 0 && use_rkp_patch) ? ca->rkp_patched_len : ca->chain_len[i];
                        total += 4u + clen;
                    }
                    uint8_t *buf = (uint8_t *)malloc(total);
                    if (buf) {
                        vtee_gen_vtak_resp_hdr_t gh;
                        gh.sign_us = sign_us;
                        gh.vtak_blob_len = vtak_blob_len;
                        gh.cert_count = 1u + (use_sb_subca ? 1u : 0u) + extra_chain;
                        size_t off = 0;
                        memcpy(buf + off, &gh, sizeof(gh));
                        off += sizeof(gh);
                        memcpy(buf + off, vtak_blob, vtak_blob_len);
                        off += vtak_blob_len;
                        memcpy(buf + off, &leaf_len, 4);
                        off += 4;
                        memcpy(buf + off, leaf_der, leaf_len);
                        off += leaf_len;
                        if (use_sb_subca) {
                            memcpy(buf + off, &ca->sb_subca_len, 4);
                            off += 4;
                            memcpy(buf + off, ca->sb_subca_der, ca->sb_subca_len);
                            off += ca->sb_subca_len;
                        }
                        for (uint32_t i = 0; i < extra_chain; i++) {
                            const uint8_t *cptr = (i == 0 && use_rkp_patch) ? ca->rkp_patched_der : ca->chain_der[i];
                            uint32_t clen = (i == 0 && use_rkp_patch) ? ca->rkp_patched_len : ca->chain_len[i];
                            memcpy(buf + off, &clen, 4);
                            off += 4;
                            memcpy(buf + off, cptr, clen);
                            off += clen;
                        }
                        send_resp(cfd, VTEE_OP_GEN_ATTEST_KEY, VTEE_STATUS_OK, buf, (uint32_t)total);
                        free(buf);
                        sign_count++;
                    } else {
                        send_resp(cfd, VTEE_OP_GEN_ATTEST_KEY, VTEE_STATUS_ERR, NULL, 0);
                    }
                }
                OPENSSL_cleanse(vtak_blob, sizeof(vtak_blob));
                free(leaf_der);
                EVP_PKEY_free(vtak_key);
                }
            }
        } else if (req_hdr.op == VTEE_OP_ATTEST_CERT && req_hdr.payload_len == sizeof(vtee_attest_req_t)) {
            vtee_attest_req_t areq;
            if (vtee_read_exact(cfd, &areq, sizeof(areq)) != 0 ||
                areq.challenge_len == 0 || areq.challenge_len > VTEE_MAX_CHALLENGE) {
                send_resp(cfd, VTEE_OP_ATTEST_CERT, VTEE_STATUS_ERR, NULL, 0);
            } else if (areq.vtak_blob_len > 0) {
                EVP_PKEY *vtak_key = NULL;
                X509_NAME *issuer_name = NULL;
                uint8_t *leaf_der = NULL;
                uint32_t leaf_len = 0, sign_us = 0;
                if (areq.issuer_subject_len > 0 && areq.issuer_subject_len <= VTEE_MAX_CERT_SUBJECT) {
                    const uint8_t *ip = areq.issuer_subject_der;
                    issuer_name = d2i_X509_NAME(NULL, &ip, (long)areq.issuer_subject_len);
                }
                if (areq.spki_len == 0 || areq.spki_len > VTEE_MAX_SPKI ||
                    vtak_unseal_key(&cfg, &ec_ca, &rsa_ca, areq.security_level,
                                    areq.vtak_blob, areq.vtak_blob_len, &vtak_key) != 0 ||
                    sign_attestation_leaf(NULL, &cfg, &areq, vtak_key, issuer_name, NULL, 0,
                                          &leaf_der, &leaf_len, &sign_us) != 0) {
                    send_resp(cfd, VTEE_OP_ATTEST_CERT, VTEE_STATUS_ERR, NULL, 0);
                } else {
                    size_t total = sizeof(vtee_attest_resp_hdr_t) + 4u + leaf_len;
                    uint8_t *buf = (uint8_t *)malloc(total);
                    if (buf) {
                        vtee_attest_resp_hdr_t rh;
                        rh.sign_us = sign_us;
                        rh.cert_count = 1u;
                        memcpy(buf, &rh, sizeof(rh));
                        memcpy(buf + sizeof(rh), &leaf_len, 4);
                        memcpy(buf + sizeof(rh) + 4u, leaf_der, leaf_len);
                        send_resp(cfd, VTEE_OP_ATTEST_CERT, VTEE_STATUS_OK, buf, (uint32_t)total);
                        free(buf);
                        sign_count++;
                    } else {
                        send_resp(cfd, VTEE_OP_ATTEST_CERT, VTEE_STATUS_ERR, NULL, 0);
                    }
                }
                free(leaf_der);
                X509_NAME_free(issuer_name);
                EVP_PKEY_free(vtak_key);
            } else if (!app_id_is_allowed(areq.app_id, areq.app_id_len)) {
                send_resp(cfd, VTEE_OP_ATTEST_CERT, VTEE_STATUS_PASSTHROUGH, NULL, 0);
            } else {
                int is_dedicated_sb = 0;
                vtee_ca_state_t *ca = select_ca_for_req(areq.security_level, areq.algorithm,
                                                        &ec_ca, &rsa_ca, &sb_ec_ca, &sb_rsa_ca,
                                                        &is_dedicated_sb);
                int use_sb_subca = (!is_dedicated_sb && cfg.strongbox_subca != 0 &&
                                    areq.security_level == VTEE_SEC_STRONGBOX &&
                                    ensure_strongbox_subca(ca) == 0);
                uint8_t *leaf_der = NULL;
                uint32_t leaf_len = 0, sign_us = 0;
                EVP_PKEY *s_ov = use_sb_subca ? ca->sb_subca_key : NULL;
                const X509_NAME *i_ov = use_sb_subca ? X509_get_subject_name(ca->sb_subca_cert) : NULL;
                if (sign_attestation_leaf(ca, &cfg, &areq, s_ov, i_ov, NULL, 0,
                                          &leaf_der, &leaf_len, &sign_us) != 0) {
                    send_resp(cfd, VTEE_OP_ATTEST_CERT, VTEE_STATUS_ERR, NULL, 0);
                } else {
                    int use_rkp_patch = (ca->rkp_patched_der != NULL &&
                                         app_id_in_patchlist(areq.app_id, areq.app_id_len));
                    size_t total = sizeof(vtee_attest_resp_hdr_t) + 4u + leaf_len +
                                   (use_sb_subca ? (4u + ca->sb_subca_len) : 0u);
                    for (uint32_t i = 0; i < ca->chain_count; i++) {
                        uint32_t clen = (i == 0 && use_rkp_patch) ? ca->rkp_patched_len : ca->chain_len[i];
                        total += 4u + clen;
                    }
                    uint8_t *buf = (uint8_t *)malloc(total);
                    if (buf) {
                        vtee_attest_resp_hdr_t rh;
                        rh.sign_us = sign_us;
                        rh.cert_count = 1u + (use_sb_subca ? 1u : 0u) + ca->chain_count;
                        size_t off = 0;
                        memcpy(buf + off, &rh, sizeof(rh));
                        off += sizeof(rh);
                        memcpy(buf + off, &leaf_len, 4);
                        off += 4;
                        memcpy(buf + off, leaf_der, leaf_len);
                        off += leaf_len;
                        if (use_sb_subca) {
                            memcpy(buf + off, &ca->sb_subca_len, 4);
                            off += 4;
                            memcpy(buf + off, ca->sb_subca_der, ca->sb_subca_len);
                            off += ca->sb_subca_len;
                        }
                        for (uint32_t i = 0; i < ca->chain_count; i++) {
                            const uint8_t *cptr = (i == 0 && use_rkp_patch) ? ca->rkp_patched_der : ca->chain_der[i];
                            uint32_t clen = (i == 0 && use_rkp_patch) ? ca->rkp_patched_len : ca->chain_len[i];
                            memcpy(buf + off, &clen, 4);
                            off += 4;
                            memcpy(buf + off, cptr, clen);
                            off += clen;
                        }
                        send_resp(cfd, VTEE_OP_ATTEST_CERT, VTEE_STATUS_OK, buf, (uint32_t)total);
                        free(buf);
                        sign_count++;
                    } else {
                        send_resp(cfd, VTEE_OP_ATTEST_CERT, VTEE_STATUS_ERR, NULL, 0);
                    }
                    free(leaf_der);
                }
            }
        } else if (req_hdr.op == VTEE_OP_SOTER && req_hdr.payload_len == sizeof(vtee_soter_req_t)) {
            vtee_soter_req_t sreq;
            if (vtee_read_exact(cfd, &sreq, sizeof(sreq)) != 0) {
                send_resp(cfd, VTEE_OP_SOTER, VTEE_STATUS_ERR, NULL, 0);
            } else {
                soter_handle_req(cfd, &cfg, &sreq);
            }
        } else if (req_hdr.op == VTEE_OP_SHUTDOWN) {
            send_resp(cfd, VTEE_OP_SHUTDOWN, VTEE_STATUS_OK, NULL, 0);
            shutdown(cfd, SHUT_WR);
            uint8_t drain[16];
            read(cfd, drain, sizeof(drain));
            running = 0;
        } else {
            send_resp(cfd, req_hdr.op, VTEE_STATUS_ERR, NULL, 0);
        }
        close(cfd);
    }

    close(sfd);
    soter_free_state();
    free_ca_state(&ec_ca);
    free_ca_state(&rsa_ca);
    free_ca_state(&sb_ec_ca);
    free_ca_state(&sb_rsa_ca);

    printf("[vTEE-VM] shutting down\n");
    sync();
    reboot(LINUX_REBOOT_CMD_POWER_OFF);
    for (;;) sleep(60);
    return 0;
}
