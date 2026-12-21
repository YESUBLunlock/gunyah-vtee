/*
 * vtee_rkpsign.c — Standalone Android ARM64 RKP keybox.xml signer
 *
 * Uses Android's built-in /system/lib64/libcrypto.so (via dlopen),
 * /system/bin/curl, and QTEE 0x3122 CSR oracle via kmcli to mint a
 * complete ECDSA P-256 keybox.xml (private key + Google RKP cert chain).
 *
 * Links only against libc + libdl (zero Termux/external runtime deps).
 */
#define _GNU_SOURCE
#include <ctype.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#define NID_X9_62_prime256v1 415
#define DEFAULT_ENDPOINT "https://remoteprovisioning.grapheneos.org"
#define FALLBACK_ENDPOINT "https://remoteprovisioning.googleapis.com"
#define DEFAULT_KMCLI "/data/adb/modules/gunyah_vtee/bin/kmcli"

/* ---------- Dynamic BoringSSL (/system/lib64/libcrypto.so) ---------- */
typedef void EC_KEY;
typedef void EC_GROUP;
typedef void EC_POINT;
typedef void BIGNUM;
typedef void BN_CTX;

static EC_KEY *(*p_EC_KEY_new_by_curve_name)(int);
static int (*p_EC_KEY_generate_key)(EC_KEY *);
static const EC_POINT *(*p_EC_KEY_get0_public_key)(const EC_KEY *);
static const EC_GROUP *(*p_EC_KEY_get0_group)(const EC_KEY *);
static int (*p_EC_POINT_get_affine_coordinates_GFp)(
    const EC_GROUP *, const EC_POINT *, BIGNUM *, BIGNUM *, BN_CTX *);
static BIGNUM *(*p_BN_new)(void);
static void (*p_BN_free)(BIGNUM *);
static int (*p_BN_bn2binpad)(const BIGNUM *, uint8_t *, int);
static int (*p_i2d_ECPrivateKey)(EC_KEY *, uint8_t **);
static void (*p_EC_KEY_free)(EC_KEY *);

static int load_libcrypto(void) {
  void *h = dlopen("/system/lib64/libcrypto.so", RTLD_NOW);
  if (!h) {
    fprintf(stderr, "dlopen libcrypto.so failed: %s\n", dlerror());
    return -1;
  }
#define LOAD(sym)                                            \
  do {                                                       \
    *(void **)(&p_##sym) = dlsym(h, #sym);                   \
    if (!p_##sym) {                                          \
      fprintf(stderr, "dlsym(%s) failed\n", #sym);           \
      return -1;                                             \
    }                                                        \
  } while (0)
  LOAD(EC_KEY_new_by_curve_name);
  LOAD(EC_KEY_generate_key);
  LOAD(EC_KEY_get0_public_key);
  LOAD(EC_KEY_get0_group);
  LOAD(EC_POINT_get_affine_coordinates_GFp);
  LOAD(BN_new);
  LOAD(BN_free);
  LOAD(BN_bn2binpad);
  LOAD(i2d_ECPrivateKey);
  LOAD(EC_KEY_free);
#undef LOAD
  return 0;
}

static void secure_zero(void *p, size_t n) {
  volatile uint8_t *v = (volatile uint8_t *)p;
  while (n--) *v++ = 0;
}

/* ---------- Growable byte buffer ---------- */
typedef struct {
  uint8_t *data;
  size_t len;
  size_t cap;
} Buf;

static int buf_reserve(Buf *b, size_t extra) {
  if (b->len + extra <= b->cap) return 0;
  size_t ncap = b->cap ? b->cap * 2 : 256;
  while (ncap < b->len + extra) ncap *= 2;
  uint8_t *nd = (uint8_t *)realloc(b->data, ncap);
  if (!nd) return -1;
  b->data = nd;
  b->cap = ncap;
  return 0;
}

static int buf_put(Buf *b, const void *p, size_t n) {
  if (buf_reserve(b, n) != 0) return -1;
  memcpy(b->data + b->len, p, n);
  b->len += n;
  return 0;
}

static int buf_put1(Buf *b, uint8_t c) { return buf_put(b, &c, 1); }

static void buf_free(Buf *b) {
  if (b->data) {
    secure_zero(b->data, b->cap);
    free(b->data);
  }
  b->data = NULL;
  b->len = b->cap = 0;
}

/* ---------- CBOR encoder helpers ---------- */
static int cbor_head(Buf *b, uint8_t major, uint64_t val) {
  uint8_t m = (uint8_t)(major << 5);
  if (val < 24) return buf_put1(b, (uint8_t)(m | val));
  if (val <= 0xff) {
    uint8_t t[2] = {(uint8_t)(m | 24), (uint8_t)val};
    return buf_put(b, t, 2);
  }
  if (val <= 0xffff) {
    uint8_t t[3] = {(uint8_t)(m | 25), (uint8_t)(val >> 8), (uint8_t)val};
    return buf_put(b, t, 3);
  }
  uint8_t t[5] = {(uint8_t)(m | 26), (uint8_t)(val >> 24),
                  (uint8_t)(val >> 16), (uint8_t)(val >> 8), (uint8_t)val};
  return buf_put(b, t, 5);
}

static int cbor_bstr(Buf *b, const uint8_t *p, size_t n) {
  return (cbor_head(b, 2, n) == 0 && buf_put(b, p, n) == 0) ? 0 : -1;
}

static int cbor_tstr(Buf *b, const char *s) {
  size_t n = strlen(s);
  return (cbor_head(b, 3, n) == 0 && buf_put(b, s, n) == 0) ? 0 : -1;
}

/* ---------- Minimal recursive CBOR reader ---------- */
typedef struct {
  const uint8_t *buf;
  size_t len;
  size_t pos;
} CborR;

static int cbor_read_head(CborR *r, uint8_t *major, uint64_t *val) {
  if (r->pos >= r->len) return -1;
  uint8_t ib = r->buf[r->pos++];
  *major = ib >> 5;
  uint8_t ai = ib & 0x1f;
  if (ai < 24) {
    *val = ai;
    return 0;
  }
  if (ai == 24) {
    if (r->pos + 1 > r->len) return -1;
    *val = r->buf[r->pos++];
    return 0;
  }
  if (ai == 25) {
    if (r->pos + 2 > r->len) return -1;
    *val = ((uint64_t)r->buf[r->pos] << 8) | r->buf[r->pos + 1];
    r->pos += 2;
    return 0;
  }
  if (ai == 26) {
    if (r->pos + 4 > r->len) return -1;
    *val = ((uint64_t)r->buf[r->pos] << 24) |
           ((uint64_t)r->buf[r->pos + 1] << 16) |
           ((uint64_t)r->buf[r->pos + 2] << 8) | r->buf[r->pos + 3];
    r->pos += 4;
    return 0;
  }
  if (ai == 27) {
    if (r->pos + 8 > r->len) return -1;
    uint64_t v = 0;
    for (int i = 0; i < 8; i++) v = (v << 8) | r->buf[r->pos++];
    *val = v;
    return 0;
  }
  return -1;
}

static int cbor_skip(CborR *r, int depth) {
  if (depth > 32) return -1;
  uint8_t maj;
  uint64_t val;
  if (cbor_read_head(r, &maj, &val) != 0) return -1;
  switch (maj) {
    case 0:
    case 1:
    case 7:
      return 0;
    case 2:
    case 3:
      if (val > r->len - r->pos) return -1;
      r->pos += (size_t)val;
      return 0;
    case 4:
      for (uint64_t i = 0; i < val; i++) {
        if (cbor_skip(r, depth + 1) != 0) return -1;
      }
      return 0;
    case 5:
      for (uint64_t i = 0; i < val; i++) {
        if (cbor_skip(r, depth + 1) != 0) return -1;
        if (cbor_skip(r, depth + 1) != 0) return -1;
      }
      return 0;
    case 6:
      return cbor_skip(r, depth + 1);
    default:
      return -1;
  }
}

/* Extract bstr at integer key `want_key` from top-level CBOR map */
static int cbor_map_get_bstr(const uint8_t *data, size_t len, uint64_t want_key,
                             const uint8_t **out_ptr, size_t *out_len) {
  CborR r = {data, len, 0};
  uint8_t maj;
  uint64_t cnt;
  if (cbor_read_head(&r, &maj, &cnt) != 0 || maj != 5) return -1;
  for (uint64_t i = 0; i < cnt; i++) {
    uint8_t kmaj;
    uint64_t kval;
    if (cbor_read_head(&r, &kmaj, &kval) != 0) return -1;
    if (kmaj == 0 && kval == want_key) {
      uint8_t vmaj;
      uint64_t vlen;
      if (cbor_read_head(&r, &vmaj, &vlen) != 0 || vmaj != 2) return -1;
      if (vlen > r.len - r.pos) return -1;
      *out_ptr = r.buf + r.pos;
      *out_len = (size_t)vlen;
      return 0;
    }
    if (kmaj == 2 || kmaj == 3) {
      if (kval > r.len - r.pos) return -1;
      r.pos += (size_t)kval;
    } else if (kmaj == 4 || kmaj == 5 || kmaj == 6) {
      return -1;
    }
    if (cbor_skip(&r, 0) != 0) return -1;
  }
  return -1;
}

/* Parse fetchEekChain response: array [eek_chains, challenge_bstr, ...] */
static int parse_fetch_eek_challenge(const uint8_t *data, size_t len,
                                     uint8_t *out, size_t out_cap,
                                     size_t *out_len) {
  CborR r = {data, len, 0};
  uint8_t maj;
  uint64_t cnt;
  if (cbor_read_head(&r, &maj, &cnt) != 0 || maj != 4 || cnt < 2) return -1;
  if (cbor_skip(&r, 0) != 0) return -1; /* skip index 0 (eek chains) */
  uint8_t cmaj;
  uint64_t clen;
  if (cbor_read_head(&r, &cmaj, &clen) != 0 || cmaj != 2) return -1;
  if (clen == 0 || clen > out_cap || clen > r.len - r.pos) return -1;
  memcpy(out, r.buf + r.pos, (size_t)clen);
  *out_len = (size_t)clen;
  return 0;
}

/* Parse signCertificates response: [shared_chain_bstr, [leaf0_bstr, ...]]
   (also unwraps outer 1-element array if present, matching rp/xu.m) */
static int parse_sign_certs_response(const uint8_t *data, size_t len,
                                     Buf *concat_der) {
  CborR r = {data, len, 0};
  uint8_t maj;
  uint64_t cnt;
  if (cbor_read_head(&r, &maj, &cnt) != 0 || maj != 4 || cnt == 0) return -1;

  /* Peek whether element 0 is a nested array */
  size_t saved = r.pos;
  uint8_t m0;
  uint64_t v0;
  if (cbor_read_head(&r, &m0, &v0) != 0) return -1;
  if (m0 == 4) {
    /* Unwrap nested array as outer list */
    cnt = v0;
    if (cnt < 2) return -1;
    if (cbor_read_head(&r, &m0, &v0) != 0) return -1;
  } else {
    r.pos = saved;
    if (cnt < 2) return -1;
    if (cbor_read_head(&r, &m0, &v0) != 0) return -1;
  }

  const uint8_t *shared = NULL;
  size_t shared_len = 0;
  if (m0 == 2) {
    if (v0 > r.len - r.pos) return -1;
    shared = r.buf + r.pos;
    shared_len = (size_t)v0;
    r.pos += shared_len;
  } else {
    return -1;
  }

  /* Element 1: array of leaf bstrs */
  uint8_t m1;
  uint64_t lcnt;
  if (cbor_read_head(&r, &m1, &lcnt) != 0 || m1 != 4 || lcnt < 1) return -1;
  uint8_t lm;
  uint64_t llen;
  if (cbor_read_head(&r, &lm, &llen) != 0 || lm != 2 || llen == 0 ||
      llen > r.len - r.pos)
    return -1;
  const uint8_t *leaf0 = r.buf + r.pos;

  /* Full X.509 chain order: leaf0 followed by shared intermediates + root */
  if (buf_put(concat_der, leaf0, (size_t)llen) != 0) return -1;
  if (shared_len > 0 && buf_put(concat_der, shared, shared_len) != 0) return -1;
  return 0;
}

/* ---------- DER X.509 certificate splitter ---------- */
typedef struct {
  const uint8_t *ptr;
  size_t len;
} Slice;

static int split_der_certs(const uint8_t *buf, size_t len, Slice *out,
                           int max_out) {
  size_t pos = 0;
  int n = 0;
  while (pos < len && n < max_out) {
    if (pos + 2 > len || buf[pos] != 0x30) return -1;
    uint8_t lb = buf[pos + 1];
    size_t hdr = 2, clen = 0;
    if (lb < 0x80) {
      clen = lb;
    } else if (lb == 0x81 && pos + 3 <= len) {
      hdr = 3;
      clen = buf[pos + 2];
    } else if (lb == 0x82 && pos + 4 <= len) {
      hdr = 4;
      clen = ((size_t)buf[pos + 2] << 8) | buf[pos + 3];
    } else if (lb == 0x83 && pos + 5 <= len) {
      hdr = 5;
      clen = ((size_t)buf[pos + 2] << 16) | ((size_t)buf[pos + 3] << 8) |
             buf[pos + 4];
    } else {
      return -1;
    }
    if (pos + hdr + clen > len) return -1;
    out[n].ptr = buf + pos;
    out[n].len = hdr + clen;
    pos += hdr + clen;
    n++;
  }
  return (pos == len && n > 0) ? n : -1;
}

/* ---------- Base64 / Base64url / Hex ---------- */
static const char B64_STD[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
static const char B64_URL[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

static int b64_encode(const uint8_t *in, size_t len, int url_nopad,
                      int wrap_col, const char *indent, Buf *out) {
  const char *tab = url_nopad ? B64_URL : B64_STD;
  int col = 0;
  size_t ind_len = indent ? strlen(indent) : 0;
  if (wrap_col > 0 && ind_len > 0 && buf_put(out, indent, ind_len) != 0)
    return -1;
  for (size_t i = 0; i < len; i += 3) {
    uint32_t v = (uint32_t)in[i] << 16;
    if (i + 1 < len) v |= (uint32_t)in[i + 1] << 8;
    if (i + 2 < len) v |= (uint32_t)in[i + 2];
    char q[4];
    int emit = 4;
    q[0] = tab[(v >> 18) & 63];
    q[1] = tab[(v >> 12) & 63];
    q[2] = (i + 1 < len) ? tab[(v >> 6) & 63] : '=';
    q[3] = (i + 2 < len) ? tab[v & 63] : '=';
    if (url_nopad) {
      if (i + 1 >= len) emit = 2;
      else if (i + 2 >= len) emit = 3;
    }
    for (int k = 0; k < emit; k++) {
      if (wrap_col > 0 && col == wrap_col) {
        if (buf_put1(out, '\n') != 0) return -1;
        if (ind_len > 0 && buf_put(out, indent, ind_len) != 0) return -1;
        col = 0;
      }
      if (buf_put1(out, (uint8_t)q[k]) != 0) return -1;
      col++;
    }
  }
  return 0;
}

static char *hex_encode(const uint8_t *in, size_t len) {
  static const char H[] = "0123456789abcdef";
  char *s = (char *)malloc(len * 2 + 1);
  if (!s) return NULL;
  for (size_t i = 0; i < len; i++) {
    s[i * 2] = H[in[i] >> 4];
    s[i * 2 + 1] = H[in[i] & 0xf];
  }
  s[len * 2] = '\0';
  return s;
}

/* ---------- File & Subprocess Helpers ---------- */
static int write_file_all(const char *path, const uint8_t *buf, size_t len,
                          mode_t mode) {
  int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, mode);
  if (fd < 0) return -1;
  size_t off = 0;
  while (off < len) {
    ssize_t w = write(fd, buf + off, len - off);
    if (w < 0) {
      if (errno == EINTR) continue;
      close(fd);
      return -1;
    }
    off += (size_t)w;
  }
  fchmod(fd, mode);
  close(fd);
  return 0;
}

static int read_file_all(const char *path, Buf *out) {
  int fd = open(path, O_RDONLY);
  if (fd < 0) return -1;
  uint8_t tmp[4096];
  ssize_t n;
  while ((n = read(fd, tmp, sizeof(tmp))) > 0) {
    if (buf_put(out, tmp, (size_t)n) != 0) {
      close(fd);
      return -1;
    }
  }
  close(fd);
  return (n < 0) ? -1 : 0;
}

static int run_argv(char *const argv[], const char *extra_ld_path,
                    Buf *stdout_cap) {
  int pipefd[2] = {-1, -1};
  if (stdout_cap && pipe(pipefd) != 0) return -1;
  pid_t pid = fork();
  if (pid < 0) {
    if (stdout_cap) {
      close(pipefd[0]);
      close(pipefd[1]);
    }
    return -1;
  }
  if (pid == 0) {
    if (extra_ld_path) setenv("LD_LIBRARY_PATH", extra_ld_path, 1);
    if (stdout_cap) {
      close(pipefd[0]);
      dup2(pipefd[1], STDOUT_FILENO);
      dup2(pipefd[1], STDERR_FILENO);
      close(pipefd[1]);
    }
    execv(argv[0], argv);
    _exit(127);
  }
  if (stdout_cap) {
    close(pipefd[1]);
    uint8_t tmp[1024];
    ssize_t n;
    while ((n = read(pipefd[0], tmp, sizeof(tmp))) > 0) {
      buf_put(stdout_cap, tmp, (size_t)n);
    }
    close(pipefd[0]);
  }
  int status = 0;
  while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
  return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

static int http_post_cbor(const char *url, const char *req_path,
                          const char *resp_path) {
  char *argv[] = {"/system/bin/curl",
                  "-fsS",
                  "--max-time",
                  "20",
                  "-H",
                  "Content-Type: application/cbor",
                  "-H",
                  "Accept: application/cbor",
                  "--data-binary",
                  NULL,
                  "-o",
                  (char *)resp_path,
                  (char *)url,
                  NULL};
  char at_path[512];
  snprintf(at_path, sizeof(at_path), "@%s", req_path);
  argv[9] = at_path;
  Buf cap = {0};
  int rc = run_argv(argv, NULL, &cap);
  if (rc != 0 && cap.len > 0) {
    fprintf(stderr, "curl(%s) rc=%d: %.*s\n", url, rc, (int)cap.len,
            (const char *)cap.data);
  }
  buf_free(&cap);
  return rc;
}

static int get_prop_str(const char *name, char *out, size_t out_cap) {
  char *argv[] = {"/system/bin/getprop", (char *)name, NULL};
  Buf cap = {0};
  int rc = run_argv(argv, NULL, &cap);
  if (rc != 0 || cap.len == 0) {
    buf_free(&cap);
    return -1;
  }
  size_t n = cap.len;
  while (n > 0 && (cap.data[n - 1] == '\n' || cap.data[n - 1] == '\r')) n--;
  if (n == 0 || n >= out_cap) {
    buf_free(&cap);
    return -1;
  }
  memcpy(out, cap.data, n);
  out[n] = '\0';
  buf_free(&cap);
  return 0;
}

/* ---------- Keypair & XML Builder ---------- */
static int gen_p256_keypair(uint8_t pub65[65], Buf *priv_der) {
  EC_KEY *ec = p_EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
  if (!ec) return -1;
  if (p_EC_KEY_generate_key(ec) != 1) {
    p_EC_KEY_free(ec);
    return -1;
  }
  const EC_GROUP *grp = p_EC_KEY_get0_group(ec);
  const EC_POINT *pt = p_EC_KEY_get0_public_key(ec);
  BIGNUM *x = p_BN_new();
  BIGNUM *y = p_BN_new();
  int ok = -1;
  if (grp && pt && x && y &&
      p_EC_POINT_get_affine_coordinates_GFp(grp, pt, x, y, NULL) == 1 &&
      p_BN_bn2binpad(x, pub65 + 1, 32) == 32 &&
      p_BN_bn2binpad(y, pub65 + 33, 32) == 32) {
    pub65[0] = 0x04;
    int dlen = p_i2d_ECPrivateKey(ec, NULL);
    if (dlen > 0 && buf_reserve(priv_der, (size_t)dlen) == 0) {
      uint8_t *p = priv_der->data;
      if (p_i2d_ECPrivateKey(ec, &p) == dlen) {
        priv_der->len = (size_t)dlen;
        ok = 0;
      }
    }
  }
  if (x) p_BN_free(x);
  if (y) p_BN_free(y);
  p_EC_KEY_free(ec);
  return ok;
}

/* Build 77-byte COSE_Key CBOR for P-256: {1:2, 3:-7, -1:1, -2:x32, -3:y32} */
static void encode_cose_p256(const uint8_t pub65[65], uint8_t out77[77]) {
  static const uint8_t HDR[7] = {0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01};
  memcpy(out77, HDR, 7);
  out77[7] = 0x21;
  out77[8] = 0x58;
  out77[9] = 0x20;
  memcpy(out77 + 10, pub65 + 1, 32);
  out77[42] = 0x22;
  out77[43] = 0x58;
  out77[44] = 0x20;
  memcpy(out77 + 45, pub65 + 33, 32);
}

/* Build 0x3122 request CBOR: { 4: bstr(challenge), 57: bstr(0x81 || cose77) } */
static int build_kmcli_payload(const uint8_t *challenge, size_t ch_len,
                               const uint8_t cose77[77], Buf *out) {
  uint8_t arr78[78];
  arr78[0] = 0x81;
  memcpy(arr78 + 1, cose77, 77);
  if (cbor_head(out, 5, 2) != 0) return -1;
  if (cbor_head(out, 0, 4) != 0 || cbor_bstr(out, challenge, ch_len) != 0)
    return -1;
  if (cbor_head(out, 0, 57) != 0 || cbor_bstr(out, arr78, sizeof(arr78)) != 0)
    return -1;
  return 0;
}

static int build_keybox_xml(const uint8_t *priv_der, size_t priv_len,
                            const Slice *certs, int ncerts, Buf *xml) {
  const char *head =
      "<?xml version=\"1.0\"?>\n"
      "<AndroidAttestation>\n"
      "    <NumberOfKeyboxes>1</NumberOfKeyboxes>\n"
      "    <Keybox DeviceID=\"generic\">\n"
      "        <Key algorithm=\"ecdsa\">\n"
      "            <PrivateKey format=\"pem\">\n"
      "            -----BEGIN EC PRIVATE KEY-----\n";
  if (buf_put(xml, head, strlen(head)) != 0) return -1;
  if (b64_encode(priv_der, priv_len, 0, 64, "            ", xml) != 0)
    return -1;
  char mid[256];
  snprintf(mid, sizeof(mid),
           "\n            -----END EC PRIVATE KEY-----\n"
           "            </PrivateKey>\n"
           "            <CertificateChain>\n"
           "            <NumberOfCertificates>%d</NumberOfCertificates>\n",
           ncerts);
  if (buf_put(xml, mid, strlen(mid)) != 0) return -1;
  for (int i = 0; i < ncerts; i++) {
    const char *ch =
        "            <Certificate format=\"pem\">\n"
        "                -----BEGIN CERTIFICATE-----\n";
    const char *cf =
        "\n                -----END CERTIFICATE-----\n"
        "            </Certificate>\n";
    if (buf_put(xml, ch, strlen(ch)) != 0) return -1;
    if (b64_encode(certs[i].ptr, certs[i].len, 0, 64, "                ",
                   xml) != 0)
      return -1;
    if (buf_put(xml, cf, strlen(cf)) != 0) return -1;
  }
  const char *tail =
      "            </CertificateChain>\n"
      "        </Key>\n"
      "    </Keybox>\n"
      "</AndroidAttestation>\n";
  return buf_put(xml, tail, strlen(tail));
}

static int mem_contains(const uint8_t *hay, size_t hlen, const uint8_t *ndl,
                        size_t nlen) {
  if (nlen == 0 || nlen > hlen) return 0;
  for (size_t i = 0; i + nlen <= hlen; i++) {
    if (memcmp(hay + i, ndl, nlen) == 0) return 1;
  }
  return 0;
}

/* ---------- Offline Self-Test (zero network, zero QTEE calls) ---------- */
static int run_selftest(void) {
  uint8_t pub65[65];
  Buf priv = {0};
  if (gen_p256_keypair(pub65, &priv) != 0 || pub65[0] != 0x04 || priv.len < 100) {
    fprintf(stderr, "SELFTEST FAIL: keygen\n");
    buf_free(&priv);
    return 1;
  }
  uint8_t cose77[77];
  encode_cose_p256(pub65, cose77);

  /* Test fetchEekChain parser on synthetic CBOR [[], h'deadbeef'] */
  uint8_t syn_eek[] = {0x82, 0x80, 0x44, 0xde, 0xad, 0xbe, 0xef};
  uint8_t ch[64];
  size_t ch_len = 0;
  if (parse_fetch_eek_challenge(syn_eek, sizeof(syn_eek), ch, sizeof(ch),
                                &ch_len) != 0 ||
      ch_len != 4 || ch[0] != 0xde || ch[3] != 0xef) {
    fprintf(stderr, "SELFTEST FAIL: eek parser\n");
    buf_free(&priv);
    return 1;
  }

  /* Test 0x3122 payload & key-61 CSR extraction */
  Buf pay = {0};
  if (build_kmcli_payload(ch, ch_len, cose77, &pay) != 0 || pay.len != 89) {
    fprintf(stderr, "SELFTEST FAIL: kmcli payload len=%zu\n", pay.len);
    buf_free(&priv);
    buf_free(&pay);
    return 1;
  }
  uint8_t syn_csr_map[] = {0xa2, 0x01, 0x00, 0x18, 0x3d, 0x43, 0xaa, 0xbb, 0xcc};
  const uint8_t *csr_p = NULL;
  size_t csr_n = 0;
  if (cbor_map_get_bstr(syn_csr_map, sizeof(syn_csr_map), 61, &csr_p, &csr_n) !=
          0 ||
      csr_n != 3 || csr_p[0] != 0xaa) {
    fprintf(stderr, "SELFTEST FAIL: csr map key 61\n");
    buf_free(&priv);
    buf_free(&pay);
    return 1;
  }

  /* Test signCertificates parser + DER splitter */
  uint8_t syn_sign[] = {
      0x82, 0x44, 0x30, 0x02, 0x05, 0x00, /* shared cert: 30 02 05 00 */
      0x81, 0x44, 0x30, 0x02, 0x05, 0x01  /* leaf0 cert:  30 02 05 01 */
  };
  Buf concat = {0};
  Slice certs[4];
  if (parse_sign_certs_response(syn_sign, sizeof(syn_sign), &concat) != 0 ||
      split_der_certs(concat.data, concat.len, certs, 4) != 2 ||
      certs[0].ptr[3] != 0x01 || certs[1].ptr[3] != 0x00) {
    fprintf(stderr, "SELFTEST FAIL: sign parser / DER split\n");
    buf_free(&priv);
    buf_free(&pay);
    buf_free(&concat);
    return 1;
  }

  /* Test XML formatting & b64url */
  Buf xml = {0}, b64u = {0};
  if (build_keybox_xml(priv.data, priv.len, certs, 2, &xml) != 0 ||
      b64_encode(ch, ch_len, 1, 0, NULL, &b64u) != 0) {
    fprintf(stderr, "SELFTEST FAIL: xml/b64url\n");
    buf_free(&priv);
    buf_free(&pay);
    buf_free(&concat);
    buf_free(&xml);
    buf_free(&b64u);
    return 1;
  }
  printf("SELFTEST OK priv_der=%zu payload=%zu xml=%zu b64u=%.*s\n", priv.len,
         pay.len, xml.len, (int)b64u.len, (const char *)b64u.data);
  buf_free(&priv);
  buf_free(&pay);
  buf_free(&concat);
  buf_free(&xml);
  buf_free(&b64u);
  return 0;
}

int main(int argc, char **argv) {
  const char *out_path = NULL;
  const char *endpoint = DEFAULT_ENDPOINT;
  const char *kmcli = DEFAULT_KMCLI;
  const char *fp_arg = NULL;
  int selftest = 0;

  for (int i = 1; i < argc; i++) {
    if (strcmp(argv[i], "--selftest") == 0) selftest = 1;
    else if (strcmp(argv[i], "--out") == 0 && i + 1 < argc) out_path = argv[++i];
    else if (strcmp(argv[i], "--endpoint") == 0 && i + 1 < argc) endpoint = argv[++i];
    else if (strcmp(argv[i], "--kmcli") == 0 && i + 1 < argc) kmcli = argv[++i];
    else if (strcmp(argv[i], "--fingerprint") == 0 && i + 1 < argc) fp_arg = argv[++i];
  }

  if (load_libcrypto() != 0) return 2;
  if (selftest) return run_selftest();
  if (!out_path) {
    fprintf(stderr, "Usage: %s --out <keybox.xml> [--endpoint <url>] [--kmcli <path>]\n", argv[0]);
    return 1;
  }

  char fp[256];
  if (fp_arg && fp_arg[0]) {
    snprintf(fp, sizeof(fp), "%s", fp_arg);
  } else if (get_prop_str("ro.build.fingerprint", fp, sizeof(fp)) != 0) {
    fprintf(stderr, "ERROR: empty ro.build.fingerprint\n");
    return 3;
  }

  char workdir[256];
  snprintf(workdir, sizeof(workdir), "/data/adb/gunyah_vtee/.rkpsign_%d", (int)getpid());
  if (mkdir(workdir, 0700) != 0 && errno != EEXIST) {
    fprintf(stderr, "ERROR: cannot create %s\n", workdir);
    return 3;
  }

  int rc = 1;
  uint8_t pub65[65] = {0};
  Buf priv_der = {0}, eek_req = {0}, eek_resp = {0}, km_pay = {0},
      csr_raw = {0}, signed_resp = {0}, concat_der = {0}, xml_out = {0},
      b64_ch = {0};
  char *hex_pay = NULL;

  char p_eek_req[300], p_eek_resp[300], p_csr_bin[300], p_csr_cbor[300], p_signed[300];
  snprintf(p_eek_req, sizeof(p_eek_req), "%s/eek_req.cbor", workdir);
  snprintf(p_eek_resp, sizeof(p_eek_resp), "%s/eek_resp.cbor", workdir);
  snprintf(p_csr_bin, sizeof(p_csr_bin), "%s/csr.bin", workdir);
  snprintf(p_csr_cbor, sizeof(p_csr_cbor), "%s/csr.cbor", workdir);
  snprintf(p_signed, sizeof(p_signed), "%s/signed.cbor", workdir);

  /* [1/5] Generate P-256 keypair */
  printf("[1/5] Generating P-256 keypair...\n");
  fflush(stdout);
  if (gen_p256_keypair(pub65, &priv_der) != 0) {
    fprintf(stderr, "ERROR: P-256 keygen failed\n");
    goto cleanup;
  }
  uint8_t cose77[77];
  encode_cose_p256(pub65, cose77);

  /* [2/5] fetchEekChain */
  printf("[2/5] Fetching RKP challenge (%s)...\n", endpoint);
  fflush(stdout);
  if (cbor_head(&eek_req, 5, 2) != 0 || cbor_tstr(&eek_req, "fingerprint") != 0 ||
      cbor_tstr(&eek_req, fp) != 0 || cbor_tstr(&eek_req, "id") != 0 ||
      cbor_head(&eek_req, 0, 42) != 0 ||
      write_file_all(p_eek_req, eek_req.data, eek_req.len, 0600) != 0) {
    fprintf(stderr, "ERROR: encode fetchEekChain request failed\n");
    goto cleanup;
  }

  char url[512];
  snprintf(url, sizeof(url), "%s/v1:fetchEekChain", endpoint);
  const char *active_ep = endpoint;
  if (http_post_cbor(url, p_eek_req, p_eek_resp) != 0) {
    if (strcmp(endpoint, FALLBACK_ENDPOINT) != 0) {
      fprintf(stderr, "Retrying with fallback endpoint %s...\n", FALLBACK_ENDPOINT);
      active_ep = FALLBACK_ENDPOINT;
      snprintf(url, sizeof(url), "%s/v1:fetchEekChain", active_ep);
      if (http_post_cbor(url, p_eek_req, p_eek_resp) != 0) goto cleanup;
    } else {
      goto cleanup;
    }
  }
  if (read_file_all(p_eek_resp, &eek_resp) != 0) {
    fprintf(stderr, "ERROR: read fetchEekChain response failed\n");
    goto cleanup;
  }
  uint8_t challenge[64];
  size_t ch_len = 0;
  if (parse_fetch_eek_challenge(eek_resp.data, eek_resp.len, challenge,
                                sizeof(challenge), &ch_len) != 0) {
    fprintf(stderr, "ERROR: parse fetchEekChain challenge failed\n");
    goto cleanup;
  }
  printf("      challenge=%zuB\n", ch_len);
  fflush(stdout);

  /* [3/5] QTEE 0x3122 CSR via kmcli */
  printf("[3/5] Signing RKP CSR via QTEE...\n");
  fflush(stdout);
  if (build_kmcli_payload(challenge, ch_len, cose77, &km_pay) != 0) goto cleanup;
  hex_pay = hex_encode(km_pay.data, km_pay.len);
  if (!hex_pay) goto cleanup;

  char *km_argv[] = {(char *)kmcli, "3122", hex_pay, p_csr_bin, NULL};
  Buf km_out = {0};
  int km_rc = run_argv(km_argv, "/system/lib64:/vendor/lib64", &km_out);
  int ta_ok = (km_rc == 0 && km_out.len > 0 &&
               mem_contains(km_out.data, km_out.len,
                            (const uint8_t *)"retcode = 0x00000000", 20));
  if (!ta_ok) {
    /* Initialize RKP context via KmInstallKeybox once, then retry kmcli */
    buf_free(&km_out);
    char *init_argv[] = {"/vendor/bin/KmInstallKeybox", "Keybox_file",
                         "Device_ID", "true", "rkp", NULL};
    Buf init_out = {0};
    run_argv(init_argv, "/system/lib64:/vendor/lib64:/vendor/lib64/hw", &init_out);
    buf_free(&init_out);
    km_rc = run_argv(km_argv, "/system/lib64:/vendor/lib64", &km_out);
    ta_ok = (km_rc == 0 && km_out.len > 0 &&
             mem_contains(km_out.data, km_out.len,
                          (const uint8_t *)"retcode = 0x00000000", 20));
  }
  if (!ta_ok) {
    fprintf(stderr, "ERROR: QTEE TA rejected (rc=%d): %.*s\n", km_rc,
            (int)(km_out.len > 512 ? 512 : km_out.len),
            km_out.data ? (const char *)km_out.data : "");
    buf_free(&km_out);
    goto cleanup;
  }
  buf_free(&km_out);

  if (read_file_all(p_csr_bin, &csr_raw) != 0) {
    fprintf(stderr, "ERROR: read csr.bin failed\n");
    goto cleanup;
  }
  const uint8_t *csr_ptr = NULL;
  size_t csr_len = 0;
  if (cbor_map_get_bstr(csr_raw.data, csr_raw.len, 61, &csr_ptr, &csr_len) != 0 ||
      csr_len == 0) {
    fprintf(stderr, "ERROR: CSR map missing key 61\n");
    goto cleanup;
  }
  if (write_file_all(p_csr_cbor, csr_ptr, csr_len, 0600) != 0) goto cleanup;
  printf("      csr=%zuB\n", csr_len);
  fflush(stdout);

  /* [4/5] signCertificates */
  printf("[4/5] Submitting CSR to RKP server...\n");
  fflush(stdout);
  if (b64_encode(challenge, ch_len, 1, 0, NULL, &b64_ch) != 0 ||
      buf_put1(&b64_ch, 0) != 0)
    goto cleanup;
  snprintf(url, sizeof(url), "%s/v1:signCertificates?challenge=%s", active_ep,
           (const char *)b64_ch.data);
  if (http_post_cbor(url, p_csr_cbor, p_signed) != 0) goto cleanup;
  if (read_file_all(p_signed, &signed_resp) != 0) goto cleanup;
  if (parse_sign_certs_response(signed_resp.data, signed_resp.len,
                                &concat_der) != 0) {
    fprintf(stderr, "ERROR: parse signCertificates response failed\n");
    goto cleanup;
  }

  Slice certs[12];
  int ncerts = split_der_certs(concat_der.data, concat_der.len, certs, 12);
  if (ncerts < 2) {
    fprintf(stderr, "ERROR: invalid cert chain count=%d\n", ncerts);
    goto cleanup;
  }
  if (!mem_contains(certs[0].ptr, certs[0].len, pub65, 65)) {
    fprintf(stderr, "ERROR: leaf cert public key mismatch!\n");
    goto cleanup;
  }

  /* [5/5] Write keybox.xml */
  printf("[5/5] Writing keybox.xml (%d certs, keypair verified)...\n", ncerts);
  fflush(stdout);
  if (build_keybox_xml(priv_der.data, priv_der.len, certs, ncerts, &xml_out) !=
      0) {
    fprintf(stderr, "ERROR: build XML failed\n");
    goto cleanup;
  }
  if (write_file_all(out_path, xml_out.data, xml_out.len, 0600) != 0) {
    fprintf(stderr, "ERROR: write %s failed\n", out_path);
    goto cleanup;
  }
  printf("RKPSIGN_OK certs=%d out=%s\n", ncerts, out_path);
  rc = 0;

cleanup:
  secure_zero(pub65, sizeof(pub65));
  buf_free(&priv_der);
  buf_free(&eek_req);
  buf_free(&eek_resp);
  buf_free(&km_pay);
  buf_free(&csr_raw);
  buf_free(&signed_resp);
  buf_free(&concat_der);
  buf_free(&xml_out);
  buf_free(&b64_ch);
  free(hex_pay);
  unlink(p_eek_req);
  unlink(p_eek_resp);
  unlink(p_csr_bin);
  unlink(p_csr_cbor);
  unlink(p_signed);
  rmdir(workdir);
  return rc;
}
