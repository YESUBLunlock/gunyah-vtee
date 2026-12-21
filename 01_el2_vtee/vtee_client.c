#include "vtee_proto.h"

#include <errno.h>
#include <linux/vm_sockets.h>
#include <openssl/asn1.h>
#include <openssl/evp.h>
#include <openssl/objects.h>
#include <openssl/rand.h>
#include <openssl/sha.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define ANDROID_KEY_ATTESTATION_OID "1.3.6.1.4.1.11129.2.1.17"

static const uint8_t *find_subseq(const uint8_t *hay, size_t hlen, const uint8_t *needle, size_t nlen) {
    if (nlen == 0 || hlen < nlen) return NULL;
    for (size_t i = 0; i <= hlen - nlen; i++) {
        if (memcmp(hay + i, needle, nlen) == 0) return hay + i;
    }
    return NULL;
}

static int connect_vsock(uint32_t cid, uint32_t port) {
    struct sockaddr_vm addr;
    memset(&addr, 0, sizeof(addr));
    addr.svm_family = AF_VSOCK;
    addr.svm_cid = cid;
    addr.svm_port = port;

    for (int i = 0; i < 50; i++) {
        int fd = socket(AF_VSOCK, SOCK_STREAM, 0);
        if (fd < 0) return -1;
        if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) == 0) {
            return fd;
        }
        int err = errno;
        close(fd);
        if (err != ECONNREFUSED && err != ENODEV && err != ETIMEDOUT) {
            errno = err;
            return -1;
        }
        usleep(100000);
    }
    return -1;
}

static double elapsed_ms(const struct timespec *t0, const struct timespec *t1) {
    return (double)(t1->tv_sec - t0->tv_sec) * 1000.0 + (double)(t1->tv_nsec - t0->tv_nsec) / 1e6;
}

static int verify_attest_chain(
    const uint8_t *const *certs_der,
    const uint32_t *cert_lens,
    uint32_t cert_count,
    const vtee_attest_req_t *req
) {
    if (cert_count < 2) return -1;

    X509 *xs[16] = {0};
    for (uint32_t i = 0; i < cert_count; i++) {
        const uint8_t *p = certs_der[i];
        xs[i] = d2i_X509(NULL, &p, (long)cert_lens[i]);
        if (!xs[i]) {
            fprintf(stderr, "d2i_X509 failed at idx=%u\n", i);
            for (uint32_t j = 0; j < i; j++) X509_free(xs[j]);
            return -1;
        }
    }

    X509_STORE *store = X509_STORE_new();
    STACK_OF(X509) *untrusted = sk_X509_new_null();
    X509_STORE_CTX *ctx = X509_STORE_CTX_new();
    int chain_ok = 0;
    if (store && untrusted && ctx) {
        X509_STORE_add_cert(store, xs[cert_count - 1]);
        for (uint32_t i = 1; i + 1 < cert_count; i++) {
            sk_X509_push(untrusted, xs[i]);
        }
        if (X509_STORE_CTX_init(ctx, store, xs[0], untrusted) == 1) {
            chain_ok = X509_verify_cert(ctx);
            if (chain_ok != 1) {
                fprintf(stderr, "  X509_verify_cert err=%d (%s)\n",
                        X509_STORE_CTX_get_error(ctx),
                        X509_verify_cert_error_string(X509_STORE_CTX_get_error(ctx)));
            }
        }
    }
    X509_STORE_CTX_free(ctx);
    sk_X509_free(untrusted);
    X509_STORE_free(store);

    ASN1_OBJECT *obj = OBJ_txt2obj(ANDROID_KEY_ATTESTATION_OID, 1);
    int idx = obj ? X509_get_ext_by_OBJ(xs[0], obj, -1) : -1;
    ASN1_OBJECT_free(obj);
    X509_EXTENSION *ext = (idx >= 0) ? X509_get_ext(xs[0], idx) : NULL;
    ASN1_OCTET_STRING *oct = ext ? X509_EXTENSION_get_data(ext) : NULL;

    int challenge_ok = 0;
    int rot_ok = 0;
    if (oct) {
        const uint8_t *ed = ASN1_STRING_get0_data(oct);
        size_t elen = (size_t)ASN1_STRING_length(oct);
        challenge_ok = find_subseq(ed, elen, req->challenge, req->challenge_len) != NULL;
        const uint8_t locked_verified[6] = {0x01, 0x01, 0xFF, 0x0A, 0x01, 0x00};
        rot_ok = find_subseq(ed, elen, locked_verified, sizeof(locked_verified)) != NULL;
    }

    char subj[128] = {0}, iss[128] = {0};
    X509_NAME_oneline(X509_get_subject_name(xs[0]), subj, sizeof(subj));
    X509_NAME_oneline(X509_get_issuer_name(xs[0]), iss, sizeof(iss));

    uint8_t c1_sha[32] = {0};
    SHA256(certs_der[1], cert_lens[1], c1_sha);
    printf("  subject=%s issuer=%s\n", subj, iss);
    printf("  cert1_len=%u cert1_sha256=%02x%02x%02x%02x%02x%02x%02x%02x\n",
           cert_lens[1], c1_sha[0], c1_sha[1], c1_sha[2], c1_sha[3],
           c1_sha[4], c1_sha[5], c1_sha[6], c1_sha[7]);
    printf("  chain_verify=%d oid_idx=%d challenge_match=%d rot_locked_green=%d\n",
           chain_ok, idx, challenge_ok, rot_ok);

    for (uint32_t i = 0; i < cert_count; i++) X509_free(xs[i]);
    return (chain_ok == 1 && idx >= 0 && challenge_ok && rot_ok) ? 0 : -1;
}

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "Usage: %s <ping|attest <tee|strongbox>|shutdown> [cid] [port]\n", argv[0]);
        return 2;
    }

    const char *cmd = argv[1];
    int arg_off = 2;
    uint32_t sec_level = VTEE_SEC_TEE;
    const char *test_app = NULL;
    if (strcmp(cmd, "attest") == 0) {
        if (argc < 3) {
            fprintf(stderr, "Usage: %s attest <tee|strongbox> [--app pkg] [cid] [port]\n", argv[0]);
            return 2;
        }
        sec_level = (strcmp(argv[2], "strongbox") == 0) ? VTEE_SEC_STRONGBOX : VTEE_SEC_TEE;
        arg_off = 3;
        if (arg_off + 1 < argc && strcmp(argv[arg_off], "--app") == 0) {
            test_app = argv[arg_off + 1];
            arg_off += 2;
        }
    }

    uint32_t cid = (argc > arg_off) ? (uint32_t)strtoul(argv[arg_off], NULL, 10) : VTEE_DEFAULT_CID;
    uint32_t port = (argc > arg_off + 1) ? (uint32_t)strtoul(argv[arg_off + 1], NULL, 10) : VTEE_DEFAULT_PORT;

    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    int fd = connect_vsock(cid, port);
    if (fd < 0) {
        fprintf(stderr, "connect(AF_VSOCK cid=%u port=%u) failed: %s\n", cid, port, strerror(errno));
        return 1;
    }

    vtee_hdr_t req_hdr;
    memset(&req_hdr, 0, sizeof(req_hdr));
    req_hdr.magic = VTEE_MAGIC;
    req_hdr.version = VTEE_PROTO_VER;

    if (strcmp(cmd, "ping") == 0) {
        req_hdr.op = VTEE_OP_PING_V2;
        if (vtee_write_exact(fd, &req_hdr, sizeof(req_hdr)) == 0) {
            vtee_hdr_t rh;
            vtee_ping_v2_resp_t p2;
            if (vtee_read_exact(fd, &rh, sizeof(rh)) == 0 &&
                rh.version == VTEE_PROTO_VER &&
                rh.status == VTEE_STATUS_OK &&
                rh.payload_len == sizeof(p2) &&
                vtee_read_exact(fd, &p2, sizeof(p2)) == 0) {
                clock_gettime(CLOCK_MONOTONIC, &t1);
                p2.base.uname_release[sizeof(p2.base.uname_release) - 1] = '\0';
                printf("PING OK: rtt=%.2fms vm_pid=%u ec_ca=%u ec_certs=%u rsa_ca=%u rsa_certs=%u sb_ec_ca=%u sb_ec_certs=%u sb_rsa_ca=%u sb_rsa_certs=%u allowlist=%u patchlist=%u rkp_patch=%u config_ready=%u os=%u patch=%u/%u/%u sb_subca=%u rkp_pass=%u hide_sb=%u sign_count=%llu guest_kernel=%s\n",
                       elapsed_ms(&t0, &t1), p2.base.pid,
                       p2.base.ec_ca_ready, p2.base.ec_chain_count,
                       p2.base.rsa_ca_ready, p2.base.rsa_chain_count,
                       p2.sb_ec_ca_ready, p2.sb_ec_chain_count,
                       p2.sb_rsa_ca_ready, p2.sb_rsa_chain_count,
                       p2.allowlist_count, p2.patchlist_count, p2.rkp_patch_ready,
                       p2.base.config_ready, p2.base.os_version,
                       p2.base.os_patchlevel, p2.base.vendor_patchlevel, p2.base.boot_patchlevel,
                       p2.base.strongbox_subca, p2.base.rkp_passthrough, p2.hide_strongbox,
                       (unsigned long long)p2.base.sign_count, p2.base.uname_release);
                close(fd);
                return 0;
            }
        }
        close(fd);

        fd = connect_vsock(cid, port);
        if (fd < 0) return 1;
        req_hdr.op = VTEE_OP_PING;
        if (vtee_write_exact(fd, &req_hdr, sizeof(req_hdr)) != 0) {
            close(fd);
            return 1;
        }
        vtee_hdr_t rh;
        vtee_ping_resp_t pr;
        if (vtee_read_exact(fd, &rh, sizeof(rh)) != 0 ||
            rh.version != VTEE_PROTO_VER ||
            rh.status != VTEE_STATUS_OK ||
            rh.payload_len != sizeof(pr) ||
            vtee_read_exact(fd, &pr, sizeof(pr)) != 0) {
            close(fd);
            return 1;
        }
        clock_gettime(CLOCK_MONOTONIC, &t1);
        pr.uname_release[sizeof(pr.uname_release) - 1] = '\0';
        printf("PING OK: rtt=%.2fms vm_pid=%u ec_ca=%u ec_certs=%u rsa_ca=%u rsa_certs=%u config_ready=%u os=%u patch=%u/%u/%u sb_subca=%u rkp_pass=%u sign_count=%llu guest_kernel=%s\n",
               elapsed_ms(&t0, &t1), pr.pid,
               pr.ec_ca_ready, pr.ec_chain_count,
               pr.rsa_ca_ready, pr.rsa_chain_count,
               pr.config_ready, pr.os_version,
               pr.os_patchlevel, pr.vendor_patchlevel, pr.boot_patchlevel,
               pr.strongbox_subca, pr.rkp_passthrough, (unsigned long long)pr.sign_count, pr.uname_release);
        close(fd);
        return 0;
    }

    if (strcmp(cmd, "shutdown") == 0) {
        req_hdr.op = VTEE_OP_SHUTDOWN;
        if (vtee_write_exact(fd, &req_hdr, sizeof(req_hdr)) != 0) {
            close(fd);
            return 1;
        }
        vtee_hdr_t rh;
        if (vtee_read_exact(fd, &rh, sizeof(rh)) != 0 || rh.status != VTEE_STATUS_OK) {
            close(fd);
            return 1;
        }
        clock_gettime(CLOCK_MONOTONIC, &t1);
        printf("SHUTDOWN OK: rtt=%.2fms\n", elapsed_ms(&t0, &t1));
        close(fd);
        return 0;
    }

    if (strcmp(cmd, "attest") == 0) {
        vtee_attest_req_t areq;
        memset(&areq, 0, sizeof(areq));
        areq.security_level = sec_level;
        areq.algorithm = VTEE_ALG_EC;
        areq.key_size = 256u;
        areq.ec_curve = 1u;
        areq.purpose_mask = (1u << 2) | (1u << 3);
        areq.digest_mask = (1u << 4);
        areq.no_auth_required = 1u;
        areq.challenge_len = 32u;
        RAND_bytes(areq.challenge, (int)areq.challenge_len);
        if (test_app) {
            size_t plen = strlen(test_app);
            if (plen > 0 && plen < 110) {
                uint8_t *a = areq.app_id;
                uint32_t pi_len = (uint32_t)(2u + plen);
                uint32_t set_len = 2u + pi_len;
                uint32_t seq_len = 2u + set_len;
                a[0] = 0x30u; a[1] = (uint8_t)seq_len;
                a[2] = 0x31u; a[3] = (uint8_t)set_len;
                a[4] = 0x30u; a[5] = (uint8_t)pi_len;
                a[6] = 0x04u; a[7] = (uint8_t)plen;
                memcpy(a + 8, test_app, plen);
                areq.app_id_len = 2u + seq_len;
            }
        }

        req_hdr.op = VTEE_OP_ATTEST_CERT;
        req_hdr.payload_len = sizeof(areq);
        if (vtee_write_exact(fd, &req_hdr, sizeof(req_hdr)) != 0 ||
            vtee_write_exact(fd, &areq, sizeof(areq)) != 0) {
            close(fd);
            return 1;
        }

        vtee_hdr_t rh;
        if (vtee_read_exact(fd, &rh, sizeof(rh)) != 0 ||
            rh.magic != VTEE_MAGIC ||
            rh.version != VTEE_PROTO_VER ||
            rh.status != VTEE_STATUS_OK ||
            rh.payload_len < sizeof(vtee_attest_resp_hdr_t) ||
            rh.payload_len > VTEE_MAX_RESP_PAYLOAD) {
            fprintf(stderr, "ATTEST failed: status=%u len=%u\n", rh.status, rh.payload_len);
            close(fd);
            return 1;
        }

        uint8_t *payload = (uint8_t *)malloc(rh.payload_len);
        if (!payload || vtee_read_exact(fd, payload, rh.payload_len) != 0) {
            free(payload);
            close(fd);
            return 1;
        }
        clock_gettime(CLOCK_MONOTONIC, &t1);
        close(fd);

        vtee_attest_resp_hdr_t ah;
        memcpy(&ah, payload, sizeof(ah));
        if (ah.cert_count < 2 || ah.cert_count > 16) {
            fprintf(stderr, "Unexpected cert_count=%u\n", ah.cert_count);
            free(payload);
            return 1;
        }

        const uint8_t *certs[16] = {0};
        uint32_t cert_lens[16] = {0};
        const uint8_t *cur = payload + sizeof(ah);
        uint32_t rem = rh.payload_len - (uint32_t)sizeof(ah);
        for (uint32_t i = 0; i < ah.cert_count; i++) {
            if (rem < 4) { free(payload); return 1; }
            memcpy(&cert_lens[i], cur, 4);
            cur += 4;
            rem -= 4;
            if (cert_lens[i] == 0 || cert_lens[i] > rem) { free(payload); return 1; }
            certs[i] = cur;
            cur += cert_lens[i];
            rem -= cert_lens[i];
        }

        printf("ATTEST(%s) rtt=%.2fms vm_sign=%uus certs=%u leaf_der=%uB root_der=%uB\n",
               sec_level == VTEE_SEC_STRONGBOX ? "strongbox" : "tee",
               elapsed_ms(&t0, &t1), ah.sign_us, ah.cert_count,
               cert_lens[0], cert_lens[ah.cert_count - 1]);

        int vrc = verify_attest_chain(certs, cert_lens, ah.cert_count, &areq);
        free(payload);
        printf("VERIFY=%s\n", vrc == 0 ? "PASS" : "FAIL");
        return vrc == 0 ? 0 : 1;
    }

    close(fd);
    fprintf(stderr, "Unknown subcommand: %s\n", cmd);
    return 2;
}
