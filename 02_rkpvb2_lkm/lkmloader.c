/*
 * lkmloader.c — Minimal ARM64 Android LKM loader with in-memory vermagic patch
 *
 * Usage: lkmloader <module.ko> [param1=val1 param2=val2 ...]
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/utsname.h>
#include <unistd.h>

#ifndef __NR_init_module
#define __NR_init_module 105
#endif

static int patch_vermagic(uint8_t *buf, size_t len) {
  struct utsname u;
  if (uname(&u) != 0) return -1;

  const char key[] = "vermagic=";
  const size_t klen = sizeof(key) - 1;

  for (size_t i = 0; i + klen < len; i++) {
    if (memcmp(buf + i, key, klen) != 0) continue;
    if (i > 0 && buf[i - 1] != '\0') continue;

    size_t val_start = i + klen;
    size_t val_end = val_start;
    while (val_end < len && buf[val_end] != '\0') val_end++;
    if (val_end >= len) return -1;

    /* Find the suffix starting at first space (" SMP preempt mod_unload ...") */
    const char *orig = (const char *)(buf + val_start);
    const char *sp = strchr(orig, ' ');
    if (!sp) return 0;

    char patched[256];
    int n = snprintf(patched, sizeof(patched), "%s%s", u.release, sp);
    if (n <= 0 || (size_t)n >= sizeof(patched)) return -1;

    /* Compute available NUL-padded slot length in .modinfo */
    size_t slot_end = val_end;
    while (slot_end + 1 < len && buf[slot_end + 1] == '\0') slot_end++;
    size_t orig_len = val_end - val_start;
    if ((size_t)n == orig_len && memcmp(orig, patched, orig_len) == 0) {
      return 0; /* Already matches uname -r */
    }
    if ((size_t)n > (slot_end - val_start)) {
      fprintf(stderr, "[-] vermagic patch failed (buffer too small)\n");
      return -1;
    }
    memset(buf + val_start, 0, orig_len);
    memcpy(buf + val_start, patched, (size_t)n);
    printf("[!] Vermagic patched to: '%s'\n", patched);
    return 0;
  }
  return 0;
}

int main(int argc, char **argv) {
  if (argc < 2) {
    fprintf(stderr, "Usage: %s <module.ko> [args...]\n", argv[0]);
    return 1;
  }

  int fd = open(argv[1], O_RDONLY);
  if (fd < 0) {
    perror("[-] open module");
    return 1;
  }
  struct stat st;
  if (fstat(fd, &st) != 0 || st.st_size <= 64) {
    fprintf(stderr, "[-] Invalid module size\n");
    close(fd);
    return 1;
  }
  size_t sz = (size_t)st.st_size;
  uint8_t *buf = (uint8_t *)malloc(sz);
  if (!buf) {
    close(fd);
    return 1;
  }
  size_t off = 0;
  while (off < sz) {
    ssize_t n = read(fd, buf + off, sz - off);
    if (n <= 0) {
      if (n < 0 && errno == EINTR) continue;
      fprintf(stderr, "[-] Failed reading module\n");
      free(buf);
      close(fd);
      return 1;
    }
    off += (size_t)n;
  }
  close(fd);

  if (buf[0] != 0x7f || buf[1] != 'E' || buf[2] != 'L' || buf[3] != 'F' ||
      buf[4] != 2) {
    fprintf(stderr, "[-] Invalid or unsupported ELF64 image\n");
    free(buf);
    return 1;
  }

  patch_vermagic(buf, sz);

  /* Join argv[2..] with single spaces */
  size_t plen = 1;
  for (int i = 2; i < argc; i++) plen += strlen(argv[i]) + 1;
  char *params = (char *)calloc(1, plen);
  if (!params) {
    free(buf);
    return 1;
  }
  for (int i = 2; i < argc; i++) {
    if (i > 2) strcat(params, " ");
    strcat(params, argv[i]);
  }

  long rc = syscall(__NR_init_module, buf, (unsigned long)sz, params);
  if (rc != 0) {
    fprintf(stderr, "[-] init_module failed: %s (errno=%d)\n", strerror(errno),
            errno);
    free(params);
    free(buf);
    return 2;
  }

  printf("[+] Loaded: %s\n", argv[1]);
  free(params);
  free(buf);
  return 0;
}
