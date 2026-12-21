/*
 * kmcli.c — Raw Qualcomm KeyMint TA command sender via libkeymasterdeviceutils.so
 *
 * Usage: LD_LIBRARY_PATH=/system/lib64:/vendor/lib64 kmcli <cmd_hex> <payload_hex> <out_path>
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define KM_BUF_SIZE 40960U
#define KM_MAX_PAYLOAD (KM_BUF_SIZE - 8U)

typedef void (*km_ctor_t)(void *self, int sec_level);
typedef void (*km_dtor_t)(void *self);
typedef int (*km_send_t)(void *self, void *req, uint32_t req_len, void *resp,
                         uint32_t resp_len);

static int hex_nibble(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

static size_t parse_hex(const char *s, uint8_t *out, size_t max_len) {
  size_t n = 0;
  while (*s && n < max_len) {
    while (*s == ' ' || *s == ':') s++;
    if (!s[0] || !s[1]) break;
    int hi = hex_nibble(s[0]);
    int lo = hex_nibble(s[1]);
    if (hi < 0 || lo < 0) break;
    out[n++] = (uint8_t)((hi << 4) | lo);
    s += 2;
  }
  return n;
}

int main(int argc, char **argv) {
  setvbuf(stdout, NULL, _IONBF, 0);
  if (argc < 4) {
    puts("usage: kmcli <cmd_hex> <payload_hex> <out_path>");
    return 1;
  }

  uint32_t cmd = (uint32_t)strtoul(argv[1], NULL, 16);
  const char *hex_in = argv[2];
  const char *out_path = argv[3];

  uint8_t *req = (uint8_t *)calloc(1, KM_BUF_SIZE);
  uint8_t *resp = (uint8_t *)calloc(1, KM_BUF_SIZE);
  if (!req || !resp) {
    puts("malloc failed");
    free(req);
    free(resp);
    return 2;
  }

  memcpy(req, &cmd, sizeof(cmd));
  size_t pay_len = parse_hex(hex_in, req + 4, KM_BUF_SIZE - 4);
  uint32_t req_len = (uint32_t)(4 + pay_len);
  printf("cmd=0x%x payload_len=%zu req_len=%u\n", cmd, pay_len, req_len);

  void *h = dlopen("/vendor/lib64/libkeymasterdeviceutils.so",
                   RTLD_NOW | RTLD_GLOBAL);
  if (!h) {
    printf("dlopen deviceutils failed: %s\n", dlerror());
    free(req);
    free(resp);
    return 2;
  }

  km_ctor_t ctor = (km_ctor_t)dlsym(
      h, "_ZN14keymasterutils14KeymasterUtilsC1E26keymaster_security_level_t");
  km_dtor_t dtor =
      (km_dtor_t)dlsym(h, "_ZN14keymasterutils14KeymasterUtilsD1Ev");
  km_send_t send_cmd = (km_send_t)dlsym(
      h, "_ZN14keymasterutils14KeymasterUtils8send_cmdEPvjS1_j");
  if (!ctor || !send_cmd) {
    puts("dlsym failed");
    free(req);
    free(resp);
    return 2;
  }

  void *obj = calloc(1, 64);
  if (!obj) {
    puts("malloc failed");
    free(req);
    free(resp);
    return 2;
  }

  ctor(obj, 1 /* KEYMASTER_TRUSTED_ENVIRONMENT */);
  int rc = send_cmd(obj, req, req_len, resp, KM_BUF_SIZE);
  printf("KeymasterUtils::send_cmd -> %d\n", rc);
  if (rc != 0) {
    if (dtor) dtor(obj);
    free(obj);
    free(req);
    free(resp);
    return 5;
  }

  int32_t ta_ret = 0;
  uint32_t out_len = 0;
  memcpy(&ta_ret, resp, 4);
  memcpy(&out_len, resp + 4, 4);
  printf("TA retcode = 0x%08x (%d), payload_len = %u\n", (uint32_t)ta_ret,
         ta_ret, out_len);

  uint32_t wlen = out_len < KM_MAX_PAYLOAD ? out_len : KM_MAX_PAYLOAD;
  if (wlen > 0) {
    int fd = open(out_path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd >= 0) {
      ssize_t nw = write(fd, resp + 8, wlen);
      close(fd);
      if (nw == (ssize_t)wlen) {
        printf("payload -> %s (%u bytes)\n", out_path, wlen);
      }
    }
  }

  if (dtor) dtor(obj);
  free(obj);
  free(req);
  free(resp);
  return 0;
}
