#include "vtee_proto.h"

#include <ctype.h>
#include <errno.h>
#include <linux/vm_sockets.h>
#include <openssl/bio.h>
#include <openssl/crypto.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include "rkpvb2_der.h"

static int connect_vsock(uint32_t cid, uint32_t port) {
    struct sockaddr_vm addr;
    memset(&addr, 0, sizeof(addr));
    addr.svm_family = AF_VSOCK;
    addr.svm_cid = cid;
    addr.svm_port = port;

    for (int i = 0; i < 60; i++) {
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

static char *read_entire_file(const char *path, size_t *len_out) {
    FILE *fp = fopen(path, "rb");
    if (!fp) return NULL;
    if (fseek(fp, 0, SEEK_END) != 0) {
        fclose(fp);
        return NULL;
    }
    long sz = ftell(fp);
    if (sz < 0 || sz > 4 * 1024 * 1024) {
        fclose(fp);
        return NULL;
    }
    rewind(fp);
    char *buf = (char *)malloc((size_t)sz + 1);
    if (!buf) {
        fclose(fp);
        return NULL;
    }
    size_t n = fread(buf, 1, (size_t)sz, fp);
    fclose(fp);
    if (n != (size_t)sz) {
        OPENSSL_cleanse(buf, (size_t)sz);
        free(buf);
        return NULL;
    }
    buf[sz] = '\0';
    if (len_out) *len_out = (size_t)sz;
    return buf;
}

static int hex_val(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
    return -1;
}

static int decode_hex_32(const char *hex, uint8_t out[32]) {
    size_t n = 0;
    uint8_t tmp[32];
    for (const char *p = hex; *p && n < 32; p++) {
        if (isspace((unsigned char)*p) || *p == ':') continue;
        int hi = hex_val(p[0]);
        int lo = p[1] ? hex_val(p[1]) : -1;
        if (hi < 0 || lo < 0) return -1;
        tmp[n++] = (uint8_t)((hi << 4) | lo);
        p++;
    }
    if (n != 32) return -1;
    memcpy(out, tmp, 32);
    return 0;
}

static int read_bin32(const char *path, uint8_t out[32]) {
    size_t len = 0;
    char *buf = read_entire_file(path, &len);
    if (!buf) return -1;
    int rc = -1;
    if (len == 32) {
        memcpy(out, buf, 32);
        rc = 0;
    } else if (len >= 64 && len <= 128) {
        rc = decode_hex_32(buf, out);
    }
    OPENSSL_cleanse(buf, len);
    free(buf);
    return rc;
}

static int parse_patch_date(const char *s, uint32_t *yyyymm, uint32_t *yyyymmdd) {
    unsigned y = 0, m = 0, d = 1;
    if (sscanf(s, "%u-%u-%u", &y, &m, &d) >= 2 && y >= 2000 && m >= 1 && m <= 12 && d >= 1 && d <= 31) {
        if (yyyymm) *yyyymm = y * 100u + m;
        if (yyyymmdd) *yyyymmdd = y * 10000u + m * 100u + d;
        return 0;
    }
    unsigned raw = 0;
    if (sscanf(s, "%u", &raw) == 1) {
        if (raw >= 20000101u) {
            if (yyyymm) *yyyymm = raw / 100u;
            if (yyyymmdd) *yyyymmdd = raw;
            return 0;
        }
        if (raw >= 200001u && raw <= 209912u) {
            if (yyyymm) *yyyymm = raw;
            if (yyyymmdd) *yyyymmdd = raw * 100u + 1u;
            return 0;
        }
    }
    return -1;
}

static int load_security_patch(const char *path, vtee_config_req_t *cfg) {
    size_t len = 0;
    char *buf = read_entire_file(path, &len);
    if (!buf) return -1;

    char *save = NULL;
    for (char *line = strtok_r(buf, "\r\n", &save); line; line = strtok_r(NULL, "\r\n", &save)) {
        while (*line && isspace((unsigned char)*line)) line++;
        if (*line == '\0' || *line == '#') continue;

        char *eq = strchr(line, '=');
        if (!eq) {
            uint32_t ym = 0, ymd = 0;
            if (parse_patch_date(line, &ym, &ymd) == 0) {
                cfg->os_patchlevel = ym;
                cfg->vendor_patchlevel = ymd;
                cfg->boot_patchlevel = ymd;
            }
            continue;
        }
        *eq = '\0';
        char *key = line;
        char *val = eq + 1;
        while (*val && isspace((unsigned char)*val)) val++;

        uint32_t ym = 0, ymd = 0;
        if (parse_patch_date(val, &ym, &ymd) != 0) continue;

        if (strcmp(key, "all") == 0) {
            cfg->os_patchlevel = ym;
            cfg->vendor_patchlevel = ymd;
            cfg->boot_patchlevel = ymd;
        } else if (strcmp(key, "system") == 0) {
            cfg->os_patchlevel = ym;
        } else if (strcmp(key, "vendor") == 0) {
            cfg->vendor_patchlevel = ymd;
        } else if (strcmp(key, "boot") == 0) {
            cfg->boot_patchlevel = ymd;
        }
    }

    free(buf);
    return 0;
}

static char *normalize_pem(const char *src, size_t src_len, size_t *out_len) {
    char *out = (char *)malloc(src_len + 4);
    if (!out) return NULL;

    size_t pos = 0;
    size_t i = 0;
    while (i < src_len) {
        size_t ls = i;
        while (i < src_len && src[i] != '\n' && src[i] != '\r') i++;
        size_t le = i;
        while (i < src_len && (src[i] == '\n' || src[i] == '\r')) i++;

        while (ls < le && isspace((unsigned char)src[ls])) ls++;
        while (le > ls && isspace((unsigned char)src[le - 1])) le--;
        if (le > ls) {
            memcpy(out + pos, src + ls, le - ls);
            pos += (le - ls);
            out[pos++] = '\n';
        }
    }
    out[pos] = '\0';
    if (out_len) *out_len = pos;
    return out;
}

static int send_config(uint32_t cid, uint32_t port, const vtee_config_req_t *cfg) {
    int fd = connect_vsock(cid, port);
    if (fd < 0) return -1;

    vtee_hdr_t hdr = {VTEE_MAGIC, VTEE_PROTO_VER, VTEE_OP_SET_CONFIG, 0, sizeof(*cfg)};
    int rc = -1;
    if (vtee_write_exact(fd, &hdr, sizeof(hdr)) == 0 &&
        vtee_write_exact(fd, cfg, sizeof(*cfg)) == 0) {
        vtee_hdr_t rh = {0};
        if (vtee_read_exact(fd, &rh, sizeof(rh)) == 0 &&
            rh.magic == VTEE_MAGIC &&
            rh.version == VTEE_PROTO_VER &&
            rh.status == VTEE_STATUS_OK) {
            rc = 0;
        }
    }
    close(fd);
    return rc;
}

static int send_simple_op(uint32_t cid, uint32_t port, uint16_t op, const void *payload, uint32_t payload_len) {
    int fd = connect_vsock(cid, port);
    if (fd < 0) return -1;

    vtee_hdr_t hdr = {VTEE_MAGIC, VTEE_PROTO_VER, op, 0, payload_len};
    int rc = -1;
    if (vtee_write_exact(fd, &hdr, sizeof(hdr)) == 0 &&
        (payload_len == 0 || vtee_write_exact(fd, payload, payload_len) == 0)) {
        vtee_hdr_t rh = {0};
        if (vtee_read_exact(fd, &rh, sizeof(rh)) == 0 &&
            rh.magic == VTEE_MAGIC &&
            rh.version == VTEE_PROTO_VER &&
            rh.status == VTEE_STATUS_OK) {
            rc = 0;
        }
    }
    close(fd);
    return rc;
}

static int send_provision_ca(
    uint32_t cid,
    uint32_t port,
    uint16_t op,
    uint32_t alg,
    const char *key_pem,
    size_t key_pem_len,
    uint8_t *const *certs_der,
    const uint32_t *cert_lens,
    uint32_t cert_count
) {
    uint32_t chain_total = 0;
    for (uint32_t i = 0; i < cert_count; i++) {
        chain_total += 4u + cert_lens[i];
    }

    size_t payload_len = sizeof(vtee_provision_hdr_t) + key_pem_len + chain_total;
    uint8_t *payload = (uint8_t *)malloc(payload_len);
    if (!payload) return -1;

    vtee_provision_hdr_t ph;
    ph.algorithm = alg;
    ph.key_pem_len = (uint32_t)key_pem_len;
    ph.cert_count = cert_count;
    ph.chain_der_total_len = chain_total;

    size_t off = 0;
    memcpy(payload + off, &ph, sizeof(ph));
    off += sizeof(ph);
    memcpy(payload + off, key_pem, key_pem_len);
    off += key_pem_len;
    for (uint32_t i = 0; i < cert_count; i++) {
        memcpy(payload + off, &cert_lens[i], 4);
        off += 4;
        memcpy(payload + off, certs_der[i], cert_lens[i]);
        off += cert_lens[i];
    }

    int fd = connect_vsock(cid, port);
    int rc = -1;
    if (fd >= 0) {
        vtee_hdr_t hdr = {VTEE_MAGIC, VTEE_PROTO_VER, op, 0, (uint32_t)payload_len};
        if (vtee_write_exact(fd, &hdr, sizeof(hdr)) == 0 &&
            vtee_write_exact(fd, payload, payload_len) == 0) {
            vtee_hdr_t rh = {0};
            if (vtee_read_exact(fd, &rh, sizeof(rh)) == 0 &&
                rh.magic == VTEE_MAGIC &&
                rh.version == VTEE_PROTO_VER &&
                rh.status == VTEE_STATUS_OK) {
                rc = 0;
            }
        }
        close(fd);
    }

    OPENSSL_cleanse(payload, payload_len);
    free(payload);
    return rc;
}

static int parse_and_provision_keybox(const char *path, uint32_t cid, uint32_t port, uint16_t op, const char *slot_label) {
    size_t xml_len = 0;
    char *xml = read_entire_file(path, &xml_len);
    if (!xml) {
        fprintf(stderr, "Failed to read keybox: %s\n", path);
        return -1;
    }

    int provisioned_any = 0;
    const char *cur = xml;
    while ((cur = strstr(cur, "<Key")) != NULL) {
        if (!isspace((unsigned char)cur[4]) && cur[4] != '>') {
            cur += 4;
            continue;
        }
        const char *tag_end = strchr(cur, '>');
        const char *key_end = strstr(cur, "</Key>");
        if (!tag_end || !key_end || tag_end > key_end) break;

        uint32_t alg = 0;
        for (const char *p = cur; p < tag_end; p++) {
            if (strncasecmp(p, "ecdsa", 5) == 0) { alg = VTEE_ALG_EC; break; }
            if (strncasecmp(p, "rsa", 3) == 0) { alg = VTEE_ALG_RSA; break; }
        }
        if (alg == 0) {
            cur = key_end + 6;
            continue;
        }

        const char *pk_open = strstr(tag_end, "<PrivateKey");
        const char *pk_gt = pk_open ? strchr(pk_open, '>') : NULL;
        const char *pk_close = pk_gt ? strstr(pk_gt + 1, "</PrivateKey>") : NULL;
        if (!pk_open || !pk_gt || !pk_close || pk_close > key_end) {
            cur = key_end + 6;
            continue;
        }

        size_t norm_key_len = 0;
        char *norm_key = normalize_pem(pk_gt + 1, (size_t)(pk_close - (pk_gt + 1)), &norm_key_len);
        if (!norm_key || norm_key_len == 0) {
            free(norm_key);
            cur = key_end + 6;
            continue;
        }

        uint8_t *certs_der[VTEE_MAX_CA_CHAIN] = {0};
        uint32_t cert_lens[VTEE_MAX_CA_CHAIN] = {0};
        uint32_t cert_count = 0;

        const char *cpos = tag_end;
        while (cert_count < VTEE_MAX_CA_CHAIN) {
            const char *c_open = strstr(cpos, "<Certificate");
            if (!c_open || c_open > key_end) break;
            if (!isspace((unsigned char)c_open[12]) && c_open[12] != '>') {
                cpos = c_open + 12;
                continue;
            }
            const char *c_gt = strchr(c_open, '>');
            const char *c_close = c_gt ? strstr(c_gt + 1, "</Certificate>") : NULL;
            if (!c_gt || !c_close || c_close > key_end) break;

            size_t c_pem_len = 0;
            char *c_pem = normalize_pem(c_gt + 1, (size_t)(c_close - (c_gt + 1)), &c_pem_len);
            if (c_pem) {
                BIO *bio = BIO_new_mem_buf(c_pem, (int)c_pem_len);
                X509 *xc = bio ? PEM_read_bio_X509(bio, NULL, NULL, NULL) : NULL;
                BIO_free(bio);
                free(c_pem);
                if (xc) {
                    int dlen = i2d_X509(xc, NULL);
                    if (dlen > 0) {
                        uint8_t *der = (uint8_t *)malloc((size_t)dlen);
                        uint8_t *dp = der;
                        if (der && i2d_X509(xc, &dp) == dlen) {
                            certs_der[cert_count] = der;
                            cert_lens[cert_count] = (uint32_t)dlen;
                            cert_count++;
                        } else {
                            free(der);
                        }
                    }
                    X509_free(xc);
                }
            }
            cpos = c_close + 14;
        }

        if (cert_count > 0) {
            if (send_provision_ca(cid, port, op, alg, norm_key, norm_key_len, certs_der, cert_lens, cert_count) != 0) {
                fprintf(stderr, "PROVISION slot=%s alg=%s certs=%u FAILED\n",
                        slot_label, alg == VTEE_ALG_RSA ? "rsa" : "ecdsa", cert_count);
                for (uint32_t i = 0; i < cert_count; i++) free(certs_der[i]);
                OPENSSL_cleanse(norm_key, norm_key_len);
                free(norm_key);
                OPENSSL_cleanse(xml, xml_len);
                free(xml);
                return -1;
            }
            printf("PROVISION slot=%s alg=%s certs=%u OK\n",
                   slot_label, alg == VTEE_ALG_RSA ? "rsa" : "ecdsa", cert_count);
            provisioned_any = 1;
        }

        for (uint32_t i = 0; i < cert_count; i++) free(certs_der[i]);
        OPENSSL_cleanse(norm_key, norm_key_len);
        free(norm_key);
        cur = key_end + 6;
    }

    OPENSSL_cleanse(xml, xml_len);
    free(xml);
    if (!provisioned_any) {
        fprintf(stderr, "No valid keybox slots found in %s\n", path);
        return -1;
    }
    return 0;
}

static int send_pkg_list_file(uint32_t cid, uint32_t port, uint16_t op, const char *path, const char *label) {
    if (!path) {
        int rc = send_simple_op(cid, port, op, NULL, 0);
        if (rc != 0) {
            fprintf(stderr, "%s clear failed\n", label);
            return -1;
        }
        printf("%s OK cleared\n", label);
        return 0;
    }
    size_t plen = 0;
    char *pbuf = read_entire_file(path, &plen);
    if (!pbuf) {
        fprintf(stderr, "Failed to read %s: %s\n", label, path);
        return -1;
    }
    if (plen > VTEE_MAX_ALLOWLIST_PAYLOAD) {
        fprintf(stderr, "%s too large (%zu > %u): %s\n",
                label, plen, VTEE_MAX_ALLOWLIST_PAYLOAD, path);
        free(pbuf);
        return -1;
    }
    int rc = send_simple_op(cid, port, op, pbuf, (uint32_t)plen);
    free(pbuf);
    if (rc != 0) {
        fprintf(stderr, "%s send failed\n", label);
        return -1;
    }
    printf("%s OK path=%s bytes=%zu\n", label, path, plen);
    return 0;
}

static void print_rkp_sig_from_x509(X509 *xc, int *printed) {
    if (!xc) return;
    int dlen = i2d_X509(xc, NULL);
    if (dlen <= 0 || dlen > 2048) return;
    uint8_t *der = (uint8_t *)malloc((size_t)dlen);
    uint8_t *dp = der;
    if (der && i2d_X509(xc, &dp) == dlen) {
        struct rkpvb2_der_res rres;
        if (rkpvb2_process_cert_der(der, dlen, &rres) && rres.edited && rres.sig_len > 0) {
            if (*printed > 0) printf(",");
            for (int i = 0; i < rres.sig_len; i++) {
                printf("%02x", rres.sig[i]);
            }
            (*printed)++;
        }
    }
    free(der);
}

static int print_rkp_sig_from_keybox(const char *path) {
    size_t xml_len = 0;
    char *xml = read_entire_file(path, &xml_len);
    if (!xml) {
        fprintf(stderr, "Failed to read keybox: %s\n", path);
        return 1;
    }
    int printed = 0;
    int saw_xml_key = 0;
    const char *cur = xml;
    while ((cur = strstr(cur, "<Key")) != NULL) {
        if (!isspace((unsigned char)cur[4]) && cur[4] != '>') {
            cur += 4;
            continue;
        }
        saw_xml_key = 1;
        const char *tag_end = strchr(cur, '>');
        const char *key_end = strstr(cur, "</Key>");
        if (!tag_end || !key_end || tag_end > key_end) break;

        const char *c_open = strstr(tag_end, "<Certificate");
        if (c_open && c_open < key_end) {
            const char *c_gt = strchr(c_open, '>');
            const char *c_close = c_gt ? strstr(c_gt + 1, "</Certificate>") : NULL;
            if (c_gt && c_close && c_close < key_end) {
                size_t c_pem_len = 0;
                char *c_pem = normalize_pem(c_gt + 1, (size_t)(c_close - (c_gt + 1)), &c_pem_len);
                if (c_pem) {
                    BIO *bio = BIO_new_mem_buf(c_pem, (int)c_pem_len);
                    X509 *xc = bio ? PEM_read_bio_X509(bio, NULL, NULL, NULL) : NULL;
                    BIO_free(bio);
                    free(c_pem);
                    if (xc) {
                        print_rkp_sig_from_x509(xc, &printed);
                        X509_free(xc);
                    }
                }
            }
        }
        cur = key_end + 6;
    }

    /* Fallback: plain PEM certificate chain (e.g. sb_hw_chain.pem) */
    if (!saw_xml_key && strstr(xml, "-----BEGIN CERTIFICATE-----") != NULL) {
        BIO *bio = BIO_new_mem_buf(xml, (int)xml_len);
        X509 *xc = bio ? PEM_read_bio_X509(bio, NULL, NULL, NULL) : NULL;
        BIO_free(bio);
        if (xc) {
            print_rkp_sig_from_x509(xc, &printed);
            X509_free(xc);
        }
    }

    if (printed > 0) printf("\n");
    OPENSSL_cleanse(xml, xml_len);
    free(xml);
    return 0;
}

int main(int argc, char **argv) {
    const char *keybox_path = NULL;
    const char *sb_keybox_path = NULL;
    const char *allowlist_path = NULL;
    const char *patchlist_path = NULL;
    const char *print_rkp_sig_path = NULL;
    int clear_patchlist = 0;
    int only_patchlist = 0;
    const char *boot_key_path = NULL;
    const char *boot_hash_path = NULL;
    const char *boot_hash_hex = NULL;
    const char *patch_path = NULL;
    uint32_t os_version = 160000u;
    uint32_t strongbox_subca = 0u;
    uint32_t rkp_passthrough = 0u;
    uint32_t hide_strongbox = 0u;
    uint32_t cid = VTEE_DEFAULT_CID;
    uint32_t port = VTEE_DEFAULT_PORT;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--keybox") == 0 && i + 1 < argc) {
            keybox_path = argv[++i];
        } else if (strcmp(argv[i], "--strongbox-keybox") == 0 && i + 1 < argc) {
            sb_keybox_path = argv[++i];
        } else if (strcmp(argv[i], "--allowlist") == 0 && i + 1 < argc) {
            allowlist_path = argv[++i];
        } else if (strcmp(argv[i], "--rkp-patchlist") == 0 && i + 1 < argc) {
            patchlist_path = argv[++i];
            clear_patchlist = 0;
        } else if (strcmp(argv[i], "--clear-patchlist") == 0) {
            patchlist_path = NULL;
            clear_patchlist = 1;
        } else if (strcmp(argv[i], "--only-patchlist") == 0 && i + 1 < argc) {
            patchlist_path = argv[++i];
            only_patchlist = 1;
            clear_patchlist = 0;
        } else if (strcmp(argv[i], "--only-clear-patchlist") == 0) {
            patchlist_path = NULL;
            only_patchlist = 1;
            clear_patchlist = 1;
        } else if (strcmp(argv[i], "--print-rkp-sig") == 0 && i + 1 < argc) {
            print_rkp_sig_path = argv[++i];
        } else if (strcmp(argv[i], "--boot-key") == 0 && i + 1 < argc) {
            boot_key_path = argv[++i];
        } else if (strcmp(argv[i], "--boot-hash") == 0 && i + 1 < argc) {
            boot_hash_path = argv[++i];
        } else if (strcmp(argv[i], "--boot-hash-hex") == 0 && i + 1 < argc) {
            boot_hash_hex = argv[++i];
        } else if (strcmp(argv[i], "--patch") == 0 && i + 1 < argc) {
            patch_path = argv[++i];
        } else if (strcmp(argv[i], "--os-version") == 0 && i + 1 < argc) {
            os_version = (uint32_t)strtoul(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--strongbox-subca") == 0) {
            strongbox_subca = 1u;
        } else if (strcmp(argv[i], "--rkp-passthrough") == 0) {
            rkp_passthrough |= VTEE_RKP_FLAG_PASSTHROUGH;
        } else if (strcmp(argv[i], "--sb-passthrough") == 0) {
            rkp_passthrough |= VTEE_RKP_FLAG_SB_PASSTHROUGH;
        } else if (strcmp(argv[i], "--hide-strongbox") == 0) {
            hide_strongbox = 1u;
        } else if (strcmp(argv[i], "--cid") == 0 && i + 1 < argc) {
            cid = (uint32_t)strtoul(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--port") == 0 && i + 1 < argc) {
            port = (uint32_t)strtoul(argv[++i], NULL, 10);
        } else {
            fprintf(stderr, "Usage: %s [--keybox path] [--strongbox-keybox path] [--allowlist path] [--rkp-patchlist path|--clear-patchlist|--only-patchlist path|--only-clear-patchlist] [--print-rkp-sig path] [--boot-key path] [--boot-hash path|--boot-hash-hex hex] [--patch path] [--os-version 160000] [--strongbox-subca] [--rkp-passthrough] [--hide-strongbox] [--cid 10] [--port 5000]\n", argv[0]);
            return 2;
        }
    }

    if (print_rkp_sig_path) {
        return print_rkp_sig_from_keybox(print_rkp_sig_path);
    }

    if (only_patchlist) {
        return send_pkg_list_file(cid, port, VTEE_OP_SET_PATCHLIST,
                                  clear_patchlist ? NULL : patchlist_path, "PATCHLIST") == 0 ? 0 : 1;
    }

    vtee_config_req_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.os_version = os_version;
    cfg.os_patchlevel = 202611u;
    cfg.vendor_patchlevel = 20261101u;
    cfg.boot_patchlevel = 20261101u;
    cfg.strongbox_subca = strongbox_subca;
    cfg.rkp_passthrough = rkp_passthrough;
    cfg.hide_strongbox = hide_strongbox;

    if (patch_path && load_security_patch(patch_path, &cfg) != 0) {
        fprintf(stderr, "Failed to parse security_patch: %s\n", patch_path);
        return 1;
    }
    if (boot_key_path && read_bin32(boot_key_path, cfg.boot_key) != 0) {
        fprintf(stderr, "Failed to read 32-byte boot_key: %s\n", boot_key_path);
        return 1;
    }
    if (boot_hash_path && read_bin32(boot_hash_path, cfg.boot_hash) != 0) {
        fprintf(stderr, "Failed to read 32-byte boot_hash: %s\n", boot_hash_path);
        return 1;
    } else if (boot_hash_hex && decode_hex_32(boot_hash_hex, cfg.boot_hash) != 0) {
        fprintf(stderr, "Invalid --boot-hash-hex\n");
        return 1;
    }

    cfg.host_time_sec = (int64_t)time(NULL);
    if (send_config(cid, port, &cfg) != 0) {
        fprintf(stderr, "CONFIG send failed\n");
        return 1;
    }
    printf("CONFIG OK os=%u patch=%u vendor=%u boot=%u sb_subca=%u rkp_pass=%u hide_sb=%u\n",
           cfg.os_version, cfg.os_patchlevel, cfg.vendor_patchlevel, cfg.boot_patchlevel,
           cfg.strongbox_subca, cfg.rkp_passthrough, cfg.hide_strongbox);

    if (keybox_path && parse_and_provision_keybox(keybox_path, cid, port, VTEE_OP_PROVISION_CA, "tee") != 0) {
        return 1;
    }

    if (sb_keybox_path) {
        if (parse_and_provision_keybox(sb_keybox_path, cid, port, VTEE_OP_PROVISION_SB_CA, "strongbox") != 0) {
            return 1;
        }
    } else {
        if (send_simple_op(cid, port, VTEE_OP_CLEAR_SB_CA, NULL, 0) != 0) {
            fprintf(stderr, "WARN: CLEAR_SB_CA failed\n");
        }
    }

    if (allowlist_path) {
        if (send_pkg_list_file(cid, port, VTEE_OP_SET_ALLOWLIST, allowlist_path, "ALLOWLIST") != 0) {
            return 1;
        }
    } else {
        if (send_simple_op(cid, port, VTEE_OP_SET_ALLOWLIST, NULL, 0) != 0) {
            fprintf(stderr, "WARN: SET_ALLOWLIST clear failed\n");
        }
    }

    if (patchlist_path) {
        if (send_pkg_list_file(cid, port, VTEE_OP_SET_PATCHLIST, patchlist_path, "PATCHLIST") != 0) {
            return 1;
        }
    } else if (clear_patchlist) {
        if (send_pkg_list_file(cid, port, VTEE_OP_SET_PATCHLIST, NULL, "PATCHLIST") != 0) {
            return 1;
        }
    }
    return 0;
}
