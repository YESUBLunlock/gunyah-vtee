#!/usr/bin/env python3
import struct
import sys

OLD_SYM = b"AIBinder_Class_define"
NEW_SYM = b"VTEE_Binder_Cls_defin"
SHIM_SO = b"libvtee_hal_shim.so\x00"

assert len(OLD_SYM) == len(NEW_SYM)

PT_LOAD = 1
PT_DYNAMIC = 2
PT_GNU_RELRO = 0x6474E552

DT_NULL = 0
DT_NEEDED = 1
DT_STRTAB = 5
DT_STRSZ = 10


def main():
    if len(sys.argv) not in (3, 5):
        print(f"Usage: {sys.argv[0]} <orig.so> <out_patched.so> [old_sym new_sym]", file=sys.stderr)
        return 2

    in_path, out_path = sys.argv[1], sys.argv[2]
    old_sym = sys.argv[3].encode() if len(sys.argv) == 5 else OLD_SYM
    new_sym = sys.argv[4].encode() if len(sys.argv) == 5 else NEW_SYM
    if len(old_sym) != len(new_sym):
        raise RuntimeError(f"Symbol length mismatch: {len(old_sym)} != {len(new_sym)}")
    data = bytearray(open(in_path, "rb").read())

    if data[:4] != b"\x7fELF" or data[4] != 2 or data[5] != 1:
        raise RuntimeError("Expected 64-bit little-endian ELF")
    e_machine = struct.unpack_from("<H", data, 18)[0]
    if e_machine != 183:  # EM_AARCH64
        raise RuntimeError(f"Expected EM_AARCH64, got {e_machine}")

    e_phoff, e_shoff = struct.unpack_from("<QQ", data, 32)
    e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHHHH", data, 54)

    # 1. Locate sections (.dynsym, .dynstr, .gnu.version, .gnu.hash, .dynamic)
    shstr_off = struct.unpack_from("<Q", data, e_shoff + e_shstrndx * e_shentsize + 24)[0]
    sections = {}
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link, sh_info, sh_addralign, sh_entsize = struct.unpack_from(
            "<IIQQQQIIQQ", data, off
        )
        name = bytes(data[shstr_off + sh_name :]).split(b"\x00", 1)[0].decode()
        sections[name] = (i, off, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_entsize)

    dynstr_idx, dynstr_sh_off, _, _, dynstr_va, dynstr_off, dynstr_sz, _ = sections[".dynstr"]
    _, _, _, _, dynsym_va, dynsym_off, dynsym_sz, dynsym_ent = sections[".dynsym"]
    _, _, _, _, _, versym_off, versym_sz, _ = sections[".gnu.version"]
    _, _, _, _, _, gnuhash_off, _, _ = sections[".gnu.hash"]
    _, dyn_sh_off, _, _, dyn_va, dyn_off, dyn_sz, _ = sections[".dynamic"]

    gnu_hash_symoffset = struct.unpack_from("<I", data, gnuhash_off + 4)[0]

    # 2. Replace old_sym -> new_sym in .dynstr and verify exact invariants in .dynsym & .gnu.version
    dynstr_slice = bytes(data[dynstr_off : dynstr_off + dynstr_sz])
    target_bytes = old_sym + b"\x00"
    cnt = dynstr_slice.count(target_bytes)
    if cnt != 1:
        raise RuntimeError(f"Expected 1 occurrence of {target_bytes!r} in .dynstr, found {cnt}")
    rel_name_off = dynstr_slice.index(target_bytes)
    abs_name_off = dynstr_off + rel_name_off

    sym_idx = None
    num_syms = dynsym_sz // dynsym_ent
    for idx in range(num_syms):
        st_name, st_info, st_other, st_shndx, st_value, st_size = struct.unpack_from(
            "<IBBHQQ", data, dynsym_off + idx * dynsym_ent
        )
        if st_name == rel_name_off:
            if sym_idx is not None:
                raise RuntimeError(f"Multiple dynsym entries point to {old_sym.decode()}")
            if st_shndx != 0:
                raise RuntimeError(f"Symbol {idx} is not SHN_UNDEF (shndx={st_shndx})")
            if idx >= gnu_hash_symoffset:
                raise RuntimeError(f"Symbol {idx} >= gnu_hash symoffset ({gnu_hash_symoffset})")
            sym_idx = idx

    if sym_idx is None:
        raise RuntimeError(f"No .dynsym entry found for {old_sym.decode()}")

    data[abs_name_off : abs_name_off + len(old_sym)] = new_sym
    struct.pack_into("<H", data, versym_off + sym_idx * 2, 1)  # VER_NDX_GLOBAL

    # 3. Append SHIM_SO into zero gap at end of LOAD[1] (R segment)
    load1_ph_idx = None
    load3_ph_idx = None
    dyn_ph_idx = None
    relro_ph_idx = None

    for i in range(e_phnum):
        ph_off = e_phoff + i * e_phentsize
        p_type, p_flags, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align = struct.unpack_from(
            "<IIQQQQQQ", data, ph_off
        )
        if p_type == PT_LOAD and p_offset == 0:
            load1_ph_idx = i
        elif p_type == PT_LOAD and p_offset <= dyn_off < p_offset + p_filesz:
            load3_ph_idx = i
        elif p_type == PT_DYNAMIC:
            dyn_ph_idx = i
        elif p_type == PT_GNU_RELRO:
            relro_ph_idx = i

    if None in (load1_ph_idx, load3_ph_idx, dyn_ph_idx, relro_ph_idx):
        raise RuntimeError("Failed to locate required program headers")

    ph1_off = e_phoff + load1_ph_idx * e_phentsize
    _, _, l1_off, l1_va, _, l1_fsz, l1_msz, _ = struct.unpack_from("<IIQQQQQQ", data, ph1_off)
    if l1_off != 0 or l1_va != 0 or l1_fsz != l1_msz:
        raise RuntimeError("Unexpected LOAD[1] layout")

    shim_str_off = l1_fsz
    shim_str_pad = 32
    if len(SHIM_SO) > shim_str_pad:
        raise RuntimeError("SHIM_SO exceeds 32-byte extension")
    if any(b != 0 for b in data[shim_str_off : shim_str_off + shim_str_pad]):
        raise RuntimeError(f"Non-zero bytes in LOAD[1] gap at {hex(shim_str_off)}")

    data[shim_str_off : shim_str_off + len(SHIM_SO)] = SHIM_SO
    new_l1_sz = l1_fsz + shim_str_pad
    struct.pack_into("<QQ", data, ph1_off + 32, new_l1_sz, new_l1_sz)

    new_strsz = (shim_str_off - dynstr_off) + len(SHIM_SO)

    # 4. Relocate .dynamic into zero gap inside LOAD[3] / PT_GNU_RELRO, prepending DT_NEEDED(SHIM_SO)
    ph3_off = e_phoff + load3_ph_idx * e_phentsize
    _, _, l3_off, l3_va, _, l3_fsz, l3_msz, _ = struct.unpack_from("<IIQQQQQQ", data, ph3_off)
    if l3_va != l3_off:
        raise RuntimeError("Expected LOAD[3] vaddr == offset")

    new_dyn_off = (l3_off + l3_fsz + 15) & ~15
    dyn_entries = []
    saw_null = False
    for off in range(dyn_off, dyn_off + dyn_sz, 16):
        d_tag, d_val = struct.unpack_from("<qQ", data, off)
        if d_tag == DT_STRSZ:
            d_val = new_strsz
        if d_tag == DT_NULL:
            saw_null = True
            dyn_entries.append((d_tag, d_val))
            break
        dyn_entries.append((d_tag, d_val))
    if not saw_null:
        raise RuntimeError("DT_NULL not found in .dynamic")

    # Prepend DT_NEEDED for libvtee_hal_shim.so right at the start of .dynamic
    new_dyn_entries = [(DT_NEEDED, shim_str_off - dynstr_off)] + dyn_entries
    new_dyn_sz = len(new_dyn_entries) * 16
    new_dyn_end = new_dyn_off + new_dyn_sz

    if new_dyn_end > l3_off + l3_msz:
        raise RuntimeError("Relocated .dynamic exceeds LOAD[3] p_memsz / RELRO page")
    if any(b != 0 for b in data[new_dyn_off:new_dyn_end]):
        raise RuntimeError(f"Non-zero bytes in LOAD[3] gap at {hex(new_dyn_off)}")

    for i, (d_tag, d_val) in enumerate(new_dyn_entries):
        struct.pack_into("<qQ", data, new_dyn_off + i * 16, d_tag, d_val)

    new_l3_fsz = new_dyn_end - l3_off
    struct.pack_into("<Q", data, ph3_off + 32, new_l3_fsz)

    # Update PT_DYNAMIC
    ph_dyn_off = e_phoff + dyn_ph_idx * e_phentsize
    struct.pack_into("<QQQQQ", data, ph_dyn_off + 8, new_dyn_off, new_dyn_off, new_dyn_off, new_dyn_sz, new_dyn_sz)

    # Update PT_GNU_RELRO
    ph_relro_off = e_phoff + relro_ph_idx * e_phentsize
    _, _, r_off, _, _, r_fsz, r_msz, _ = struct.unpack_from("<IIQQQQQQ", data, ph_relro_off)
    if r_off == l3_off and new_l3_fsz > r_fsz:
        struct.pack_into("<Q", data, ph_relro_off + 32, new_l3_fsz)

    # Update .dynstr section header sh_size so Bionic ElfReader::ReadDynamicSection() accepts appended DT_NEEDED
    struct.pack_into("<Q", data, dynstr_sh_off + 32, new_strsz)

    # Update .dynamic section header (sh_addr, sh_offset, sh_size)
    struct.pack_into("<QQQ", data, dyn_sh_off + 16, new_dyn_off, new_dyn_off, new_dyn_sz)

    with open(out_path, "wb") as fp:
        fp.write(data)

    print(
        f"PATCHED {out_path}: sym[{sym_idx}] {old_sym.decode()} -> {new_sym.decode()} "
        f"(versym=1), DT_NEEDED={SHIM_SO[:-1].decode()} @ {hex(shim_str_off)}, "
        f"new .dynamic @ {hex(new_dyn_off)} ({len(new_dyn_entries)} entries, strsz={hex(new_strsz)})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
