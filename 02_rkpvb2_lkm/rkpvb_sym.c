#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <elf.h>

static uint64_t find_dynsym(const char *path, const char *symname, uint64_t *out_min_vaddr) {
    FILE *f = fopen(path, "rb");
    if (!f) return 0;
    Elf64_Ehdr eh;
    if (fread(&eh, 1, sizeof(eh), f) != sizeof(eh)) { fclose(f); return 0; }
    if (memcmp(eh.e_ident, ELFMAG, SELFMAG) != 0 || eh.e_ident[EI_CLASS] != ELFCLASS64) {
        fclose(f); return 0;
    }

    uint64_t min_vaddr = UINT64_MAX;
    if (eh.e_phoff && eh.e_phnum) {
        fseek(f, (long)eh.e_phoff, SEEK_SET);
        for (uint16_t i = 0; i < eh.e_phnum; i++) {
            Elf64_Phdr ph;
            if (fread(&ph, 1, sizeof(ph), f) != sizeof(ph)) break;
            if (ph.p_type == PT_LOAD && ph.p_offset == 0 && ph.p_vaddr < min_vaddr) {
                min_vaddr = ph.p_vaddr;
            }
        }
    }
    if (min_vaddr == UINT64_MAX) min_vaddr = 0;
    if (out_min_vaddr) *out_min_vaddr = min_vaddr;

    if (!eh.e_shoff || !eh.e_shnum) { fclose(f); return 0; }
    Elf64_Shdr *shdrs = (Elf64_Shdr *)calloc(eh.e_shnum, sizeof(Elf64_Shdr));
    if (!shdrs) { fclose(f); return 0; }
    fseek(f, (long)eh.e_shoff, SEEK_SET);
    if (fread(shdrs, sizeof(Elf64_Shdr), eh.e_shnum, f) != eh.e_shnum) {
        free(shdrs); fclose(f); return 0;
    }

    uint64_t res = 0;
    for (uint16_t i = 0; i < eh.e_shnum && !res; i++) {
        if (shdrs[i].sh_type != SHT_DYNSYM || shdrs[i].sh_link >= eh.e_shnum) continue;
        Elf64_Shdr *ss = &shdrs[i];
        Elf64_Shdr *st = &shdrs[ss->sh_link];
        size_t nsyms = ss->sh_size / sizeof(Elf64_Sym);
        Elf64_Sym *syms = (Elf64_Sym *)malloc(ss->sh_size);
        char *strs = (char *)malloc(st->sh_size + 1);
        if (!syms || !strs) { free(syms); free(strs); break; }
        fseek(f, (long)ss->sh_offset, SEEK_SET);
        size_t r1 = fread(syms, 1, ss->sh_size, f);
        fseek(f, (long)st->sh_offset, SEEK_SET);
        size_t r2 = fread(strs, 1, st->sh_size, f);
        strs[st->sh_size] = '\0';
        if (r1 == ss->sh_size && r2 == st->sh_size) {
            for (size_t j = 0; j < nsyms; j++) {
                if (syms[j].st_name < st->sh_size && syms[j].st_value != 0 &&
                    strcmp(strs + syms[j].st_name, symname) == 0) {
                    res = syms[j].st_value;
                    break;
                }
            }
        }
        free(syms);
        free(strs);
    }
    free(shdrs);
    fclose(f);
    return res;
}

static uint64_t find_map_base(const char *pid, const char *target_path) {
    char mpath[128];
    snprintf(mpath, sizeof(mpath), "/proc/%s/maps", pid);
    FILE *f = fopen(mpath, "r");
    if (!f) return 0;
    char line[1024];
    uint64_t base = 0;
    while (fgets(line, sizeof(line), f)) {
        unsigned long long start = 0, end = 0, off = 0;
        char perms[8] = {0}, dev[32] = {0}, path[512] = {0};
        unsigned long long ino = 0;
        if (sscanf(line, "%llx-%llx %7s %llx %31s %llu %511s",
                   &start, &end, perms, &off, dev, &ino, path) == 7) {
            if (off == 0 && perms[0] == 'r' && strcmp(path, target_path) == 0) {
                base = (uint64_t)start;
                break;
            }
        }
    }
    fclose(f);
    return base;
}

int main(int argc, char **argv) {
    const char *pid = (argc >= 2) ? argv[1] : "self";
    const char *so = (argc >= 3) ? argv[2] : "/apex/com.android.conscrypt/lib64/libcrypto.so";
    uint64_t base = find_map_base(pid, so);
    if (!base) { fprintf(stderr, "ERR: base not found for %s in pid %s\n", so, pid); return 1; }
    uint64_t min_vaddr = 0;
    uint64_t off_d2i = find_dynsym(so, "d2i_X509", &min_vaddr);
    uint64_t off_ecdsa = find_dynsym(so, "ECDSA_verify", NULL);
    if (!off_d2i || !off_ecdsa) {
        fprintf(stderr, "ERR: syms not found d2i=0x%llx ecdsa=0x%llx\n",
                (unsigned long long)off_d2i, (unsigned long long)off_ecdsa);
        return 2;
    }
    uint64_t va_d2i = base + (off_d2i - min_vaddr);
    uint64_t va_ecdsa = base + (off_ecdsa - min_vaddr);
    printf("BASE=0x%llx\n", (unsigned long long)base);
    printf("OFF_D2I=0x%llx\n", (unsigned long long)(off_d2i - min_vaddr));
    printf("OFF_ECDSA=0x%llx\n", (unsigned long long)(off_ecdsa - min_vaddr));
    printf("BP_D2I=0x%llx\n", (unsigned long long)va_d2i);
    printf("BP_ECDSA=0x%llx\n", (unsigned long long)va_ecdsa);
    return 0;
}
