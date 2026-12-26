/* <LICENSES> */
/*
 * Copyright (c) 2026 Emilio Navarrete Lineros <enavarre@outlook.com>
 *
 * Permission to use, copy, modify, and distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 */

/*
 * Copyright (c) 1995, 1996 Erik Theisen.  All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 * 3. The name of the author may not be used to endorse or promote products
 *    derived from this software without specific prior written permission
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR ``AS IS'' AND ANY EXPRESS OR
 * IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES
 * OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED.
 * IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT,
 * INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT
 * NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
 * DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
 * THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
 * (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF
 * THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */
/* </LICENSES> */

/* <CODE> */
//! `<sys/exec_elf.h>`: the ELF ABI header file, formerly known as "elf_abi.h".
//!
//! Upstream: sys/sys/exec_elf.h @ 3ce1f3f79392
//! LZ: sys/sys/exec_elf.rs@e8249449d905
//!
//! Status: `wip`. Milestone M6 (part b) ports the 64-bit ELF header and program header,
//! the identification, type, machine, version, segment type and segment flag constants
//! `exec_elf.c` reads: both targets are 64-bit (`ELFSIZE 64`, so `Elf_Ehdr` is
//! `Elf64_Ehdr`). M8 (`sys_execve` of static PIE programs) adds the dynamic entry
//! (`Elf64_Dyn`, for `DT_TEXTREL`), the kernel-only auxiliary vector (`Aux64Info`, the
//! `AUX_*` ids, `ELF_AUX_ENTRIES`, `ELF_AUX_WORDS`). N8.9d (core dumps) adds the section
//! header, `ET_CORE`, `PN_XNUM`, `PF_ISVNODE` and `struct elfcore_procinfo`; symbols and
//! relocations have no user in the kernel.
//!
//! ## Redesign
//! - N8.9b: the ELF header, the program header, the note header, the dynamic entry and the
//!   auxiliary vector's entry are `AbiPod` through [`crate::abi_pod!`], so a loader reads them
//!   from a file's bytes with `hal::mem::pod::at` (LZ: a macro over `ptr::read_unaligned`)
//!   and copies the vector out as the bytes it is (`Aux64Info::to_bytes` is gone).
//! - `ELF_TRUNC`, `ELF_ROUND` and `elfround` wrap, as the C's unsigned arithmetic does: their
//!   operands come from the file (LZ's plain `-` and `+` panicked a kernel built with
//!   overflow checks for `p_align == 0` or an address near the end of the space).
//! - N8.9d: `struct elfcore_procinfo`'s `cpi_name` is bytes (the C's `int8_t`): it holds the
//!   process's name, which the kernel keeps as bytes; the layout is the same, the sign is not.
//! - N9.0.7: `c_abi!` binds every public item to its C name, and `crate::check` holds its value
//!   or layout to the header's in every build.
//! - N9.0.11: `ELF_TARG_VER`, from `kernel::proc::exec_elf`. `ELF_TARG_CLASS`,
//!   `ELF_TARG_DATA` and `ELF_TARG_MACH` are `<machine/exec.h>`'s, and stay there.

crate::c_abi! {
    after "sys/types.h";
    kernel after "sys/types.h", "machine/exec.h";
    kernel PF_ISVNODE, ELF_AUX_ENTRIES, ELF_AUX_WORDS, ELFROUNDSIZE,
        aux_id::AUX_null, aux_id::AUX_ignore, aux_id::AUX_execfd, aux_id::AUX_phdr,
        aux_id::AUX_phent, aux_id::AUX_phnum, aux_id::AUX_pagesz, aux_id::AUX_base,
        aux_id::AUX_flags, aux_id::AUX_entry, aux_id::AUX_hwcap, aux_id::AUX_hwcap2,
        aux_id::AUX_sun_uid, aux_id::AUX_sun_ruid, aux_id::AUX_sun_gid, aux_id::AUX_sun_rgid,
        aux_id::AUX_openbsd_timekeep, aux_id::AUX_openbsd_execpath;
    // `ELF_NO_ADDR` is `ELF64_NO_ADDR` on LP64, a `_KERNEL` value behind a public macro.
    kernel const ELF64_NO_ADDR = ELF_NO_ADDR;
    // `ELF_MAX_VALID_PHDR` is `kern/exec_elf.c`'s, no header's.
    rust ELF_MAX_VALID_PHDR;
    typedef Elf64_Addr = Elf64Addr;
    typedef Elf64_Off = Elf64Off;
    typedef Elf64_Word = Elf64Word;
    typedef Elf64_Xword = Elf64Xword;
    typedef Elf64_Half = Elf64Half;
    typedef Elf64_Shalf = Elf64Shalf;
    typedef Elf64_Ehdr = Elf64Ehdr;
    typedef Elf64_Shdr = Elf64Shdr;
    typedef Elf64_Phdr = Elf64Phdr;
    typedef Elf64_Note = Elf64Note;
    typedef Elf64_Dyn = Elf64Dyn;
    struct elfcore_procinfo = ElfcoreProcinfo;
    differs sign ElfcoreProcinfo.cpi_name "the C's is int8_t, ours the bytes of a name";
    kernel typedef Aux64Info = Aux64Info;
    typedef Elf64_Shdr = ElfShdr;
    typedef Elf64_Ehdr = ElfEhdr;
    typedef Elf64_Phdr = ElfPhdr;
    typedef Elf64_Note = ElfNote;
    typedef Elf64_Dyn = ElfDyn;
    kernel typedef Aux64Info = AuxInfo;
}

/// `Elf64_Addr`.
pub type Elf64Addr = u64;
/// `Elf64_Off`.
pub type Elf64Off = u64;
/// `Elf64_Word`.
pub type Elf64Word = u32;
/// `Elf64_Xword`.
pub type Elf64Xword = u64;
/// `Elf64_Half`.
pub type Elf64Half = u16;

/// `EI_NIDENT`: size of `e_ident[]`.
pub const EI_NIDENT: usize = 16;

/// `EI_MAG0`: file ID.
pub const EI_MAG0: usize = 0;
/// `EI_MAG1`.
pub const EI_MAG1: usize = 1;
/// `EI_MAG2`.
pub const EI_MAG2: usize = 2;
/// `EI_MAG3`.
pub const EI_MAG3: usize = 3;
/// `EI_CLASS`: file class.
pub const EI_CLASS: usize = 4;
/// `EI_DATA`: data encoding.
pub const EI_DATA: usize = 5;
/// `EI_VERSION`: ELF header version.
pub const EI_VERSION: usize = 6;
/// `EI_OSABI`: OS/ABI ID.
pub const EI_OSABI: usize = 7;
/// `EI_ABIVERSION`: ABI version.
pub const EI_ABIVERSION: usize = 8;

/// `ELFMAG`: the magic, `e_ident[EI_MAG0..=EI_MAG3]`.
pub const ELFMAG: [u8; 4] = [0x7f, b'E', b'L', b'F'];

/// `ELFCLASS64`: 64-bit objs.
pub const ELFCLASS64: u8 = 2;
/// `ELFDATA2LSB`: little-endian.
pub const ELFDATA2LSB: u8 = 1;
/// `EV_CURRENT`: the current version.
pub const EV_CURRENT: u32 = 1;
/// `ELF_TARG_VER`: the version the kernel loads.
pub const ELF_TARG_VER: u32 = 1;
/// `ELFOSABI_SYSV`: UNIX System V ABI.
pub const ELFOSABI_SYSV: u8 = 0;
/// `ELFOSABI_OPENBSD`.
pub const ELFOSABI_OPENBSD: u8 = 12;

/// `ET_EXEC`: executable file.
pub const ET_EXEC: u16 = 2;
/// `ET_DYN`: shared object file.
pub const ET_DYN: u16 = 3;
/// `ET_CORE`: core file.
pub const ET_CORE: u16 = 4;

/// `EM_AMD64` (`EM_X86_64`).
pub const EM_AMD64: u16 = 62;
/// `EM_AARCH64`: ARM 64-bit architecture (AArch64).
pub const EM_AARCH64: u16 = 183;

/// `Elf64_Ehdr`: the ELF header.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct Elf64Ehdr {
    /// `e_ident`: Id bytes.
    pub e_ident: [u8; EI_NIDENT],
    /// `e_type`: file type.
    pub e_type: Elf64Half,
    /// `e_machine`: machine type.
    pub e_machine: Elf64Half,
    /// `e_version`: version number.
    pub e_version: Elf64Word,
    /// `e_entry`: entry point.
    pub e_entry: Elf64Addr,
    /// `e_phoff`: program hdr offset.
    pub e_phoff: Elf64Off,
    /// `e_shoff`: section hdr offset.
    pub e_shoff: Elf64Off,
    /// `e_flags`: processor flags.
    pub e_flags: Elf64Word,
    /// `e_ehsize`: sizeof ehdr.
    pub e_ehsize: Elf64Half,
    /// `e_phentsize`: program header entry size.
    pub e_phentsize: Elf64Half,
    /// `e_phnum`: number of program headers.
    pub e_phnum: Elf64Half,
    /// `e_shentsize`: section header entry size.
    pub e_shentsize: Elf64Half,
    /// `e_shnum`: number of section headers.
    pub e_shnum: Elf64Half,
    /// `e_shstrndx`: string table index.
    pub e_shstrndx: Elf64Half,
}

crate::abi_pod!(Elf64Ehdr {
    e_ident: [u8; EI_NIDENT],
    e_type: Elf64Half,
    e_machine: Elf64Half,
    e_version: Elf64Word,
    e_entry: Elf64Addr,
    e_phoff: Elf64Off,
    e_shoff: Elf64Off,
    e_flags: Elf64Word,
    e_ehsize: Elf64Half,
    e_phentsize: Elf64Half,
    e_phnum: Elf64Half,
    e_shentsize: Elf64Half,
    e_shnum: Elf64Half,
    e_shstrndx: Elf64Half,
});

/// `PN_XNUM`: the `e_phnum` of a file with this many program headers or more; the count is
/// then the first section header's `sh_info`.
pub const PN_XNUM: u16 = 0xffff;

/// `Elf64_Shdr`: a section header.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct Elf64Shdr {
    /// `sh_name`: section name (`.shstrtab` index).
    pub sh_name: Elf64Word,
    /// `sh_type`: section type (`SHT_*`).
    pub sh_type: Elf64Word,
    /// `sh_flags`: section flags.
    pub sh_flags: Elf64Xword,
    /// `sh_addr`: virtual address.
    pub sh_addr: Elf64Addr,
    /// `sh_offset`: file offset.
    pub sh_offset: Elf64Off,
    /// `sh_size`: section size.
    pub sh_size: Elf64Xword,
    /// `sh_link`: link to another section.
    pub sh_link: Elf64Word,
    /// `sh_info`: misc info.
    pub sh_info: Elf64Word,
    /// `sh_addralign`: memory alignment.
    pub sh_addralign: Elf64Xword,
    /// `sh_entsize`: table entry size.
    pub sh_entsize: Elf64Xword,
}

crate::abi_pod!(Elf64Shdr {
    sh_name: Elf64Word,
    sh_type: Elf64Word,
    sh_flags: Elf64Xword,
    sh_addr: Elf64Addr,
    sh_offset: Elf64Off,
    sh_size: Elf64Xword,
    sh_link: Elf64Word,
    sh_info: Elf64Word,
    sh_addralign: Elf64Xword,
    sh_entsize: Elf64Xword,
});

/// `Elf_Shdr` (`ELFSIZE 64`).
pub type ElfShdr = Elf64Shdr;

/// `SHT_NULL`: inactive.
pub const SHT_NULL: u32 = 0;
/// `SHT_STRTAB`: string table section.
pub const SHT_STRTAB: u32 = 3;

/// `ELF_SHSTRTAB`: section header string table.
pub const ELF_SHSTRTAB: &str = ".shstrtab";

/// `Elf64_Phdr`: a program header.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct Elf64Phdr {
    /// `p_type`: entry type.
    pub p_type: Elf64Word,
    /// `p_flags`: flags.
    pub p_flags: Elf64Word,
    /// `p_offset`: offset.
    pub p_offset: Elf64Off,
    /// `p_vaddr`: virtual address.
    pub p_vaddr: Elf64Addr,
    /// `p_paddr`: physical address.
    pub p_paddr: Elf64Addr,
    /// `p_filesz`: file size.
    pub p_filesz: Elf64Xword,
    /// `p_memsz`: memory size.
    pub p_memsz: Elf64Xword,
    /// `p_align`: memory & file alignment.
    pub p_align: Elf64Xword,
}

crate::abi_pod!(Elf64Phdr {
    p_type: Elf64Word,
    p_flags: Elf64Word,
    p_offset: Elf64Off,
    p_vaddr: Elf64Addr,
    p_paddr: Elf64Addr,
    p_filesz: Elf64Xword,
    p_memsz: Elf64Xword,
    p_align: Elf64Xword,
});

/// `Elf_Ehdr` (`ELFSIZE 64`).
pub type ElfEhdr = Elf64Ehdr;
/// `Elf_Phdr`.
pub type ElfPhdr = Elf64Phdr;

/// `PT_NULL`: unused.
pub const PT_NULL: u32 = 0;
/// `PT_LOAD`: loadable segment.
pub const PT_LOAD: u32 = 1;
/// `PT_DYNAMIC`: dynamic linking section.
pub const PT_DYNAMIC: u32 = 2;
/// `PT_INTERP`: the RTLD.
pub const PT_INTERP: u32 = 3;
/// `PT_NOTE`: auxiliary information.
pub const PT_NOTE: u32 = 4;
/// `PT_SHLIB`: reserved - purpose undefined.
pub const PT_SHLIB: u32 = 5;
/// `PT_PHDR`: program header.
pub const PT_PHDR: u32 = 6;
/// `PT_TLS`: thread local storage.
pub const PT_TLS: u32 = 7;
/// `PT_GNU_EH_FRAME`.
pub const PT_GNU_EH_FRAME: u32 = 0x6474_e550;
/// `PT_GNU_RELRO`.
pub const PT_GNU_RELRO: u32 = 0x6474_e552;
/// `PT_OPENBSD_MUTABLE`: like bss, but not immutable.
pub const PT_OPENBSD_MUTABLE: u32 = 0x65a3_dbe5;
/// `PT_OPENBSD_RANDOMIZE`: fill with random data.
pub const PT_OPENBSD_RANDOMIZE: u32 = 0x65a3_dbe6;
/// `PT_OPENBSD_WXNEEDED`: program performs W^X violations.
pub const PT_OPENBSD_WXNEEDED: u32 = 0x65a3_dbe7;
/// `PT_OPENBSD_NOBTCFI`: no branch target CFI.
pub const PT_OPENBSD_NOBTCFI: u32 = 0x65a3_dbe8;
/// `PT_OPENBSD_SYSCALLS`: syscall locations.
pub const PT_OPENBSD_SYSCALLS: u32 = 0x65a3_dbe9;
/// `PT_OPENBSD_BOOTDATA`: section for boot arguments.
pub const PT_OPENBSD_BOOTDATA: u32 = 0x65a4_1be6;

/// `PF_X`: executable.
pub const PF_X: u32 = 0x1;
/// `PF_W`: writable.
pub const PF_W: u32 = 0x2;
/// `PF_R`: readable.
pub const PF_R: u32 = 0x4;
/// `PF_ISVNODE`: for coredump segments: the memory maps a file.
pub const PF_ISVNODE: u32 = 0x0010_0000;
/// `PF_OPENBSD_MUTABLE`.
pub const PF_OPENBSD_MUTABLE: u32 = 0x0800_0000;

/// `Elf64_Note`: a note header; the name and the descriptor follow, each padded to
/// `ELFROUNDSIZE`.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct Elf64Note {
    /// `namesz`.
    pub namesz: Elf64Word,
    /// `descsz`.
    pub descsz: Elf64Word,
    /// `type`.
    pub r#type: Elf64Word,
}

crate::abi_pod!(Elf64Note {
    namesz: Elf64Word,
    descsz: Elf64Word,
    r#type: Elf64Word,
});

/// `Elf_Note`.
pub type ElfNote = Elf64Note;

/// `Elf64_Dyn`: an entry of the `_DYNAMIC` array.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct Elf64Dyn {
    /// `d_tag`: controls meaning of `d_val`.
    pub d_tag: Elf64Xword,
    /// `d_un`: the union of `d_ptr` (program virtual address) and `d_val` (multiple
    /// meanings, see `d_tag`); both are 64-bit words.
    pub d_un: Elf64Xword,
}

crate::abi_pod!(Elf64Dyn {
    d_tag: Elf64Xword,
    d_un: Elf64Xword,
});

/// `Elf_Dyn`.
pub type ElfDyn = Elf64Dyn;

/// `DT_NULL`: marks end of `_DYNAMIC` array.
pub const DT_NULL: u64 = 0;
/// `DT_TEXTREL`: allow rel. mod. to unwritable seg.
pub const DT_TEXTREL: u64 = 22;

/// `NT_OPENBSD_PROF`: the binary is profiled.
pub const NT_OPENBSD_PROF: u32 = 2;
/// `NT_OPENBSD_PROCINFO`: note is a "elfcore_procinfo" structure.
pub const NT_OPENBSD_PROCINFO: u32 = 10;
/// `NT_OPENBSD_AUXV`: note is a bunch of Auxiliary Vectors, terminated by an `AT_NULL` entry.
pub const NT_OPENBSD_AUXV: u32 = 11;
/// `NT_OPENBSD_REGS`: note is a "reg" structure.
pub const NT_OPENBSD_REGS: u32 = 20;
/// `NT_OPENBSD_FPREGS`: note is a "fpreg" structure.
pub const NT_OPENBSD_FPREGS: u32 = 21;
/// `NT_OPENBSD_PACMASK`: note is two pointer masks (code and data) of the pointer
/// authentication's bits.
pub const NT_OPENBSD_PACMASK: u32 = 24;

/// `ELFCORE_PROCINFO_VERSION`.
pub const ELFCORE_PROCINFO_VERSION: u32 = 1;

/// `struct elfcore_procinfo`: the descriptor of an `NT_OPENBSD_PROCINFO` note. Its first
/// members are version 1's; a later version may only add after them.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct ElfcoreProcinfo {
    /// `cpi_version`: `ELFCORE_PROCINFO_VERSION`.
    pub cpi_version: u32,
    /// `cpi_cpisize`: `sizeof(elfcore_procinfo)`.
    pub cpi_cpisize: u32,
    /// `cpi_signo`: killing signal.
    pub cpi_signo: u32,
    /// `cpi_sigcode`: signal code.
    pub cpi_sigcode: u32,
    /// `cpi_sigpend`: pending signals.
    pub cpi_sigpend: u32,
    /// `cpi_sigmask`: blocked signals.
    pub cpi_sigmask: u32,
    /// `cpi_sigignore`: ignored signals.
    pub cpi_sigignore: u32,
    /// `cpi_sigcatch`: signals being caught by user.
    pub cpi_sigcatch: u32,
    /// `cpi_pid`: process ID.
    pub cpi_pid: i32,
    /// `cpi_ppid`: parent process ID.
    pub cpi_ppid: i32,
    /// `cpi_pgrp`: process group ID.
    pub cpi_pgrp: i32,
    /// `cpi_sid`: session ID.
    pub cpi_sid: i32,
    /// `cpi_ruid`: real user ID.
    pub cpi_ruid: u32,
    /// `cpi_euid`: effective user ID.
    pub cpi_euid: u32,
    /// `cpi_svuid`: saved user ID.
    pub cpi_svuid: u32,
    /// `cpi_rgid`: real group ID.
    pub cpi_rgid: u32,
    /// `cpi_egid`: effective group ID.
    pub cpi_egid: u32,
    /// `cpi_svgid`: saved group ID.
    pub cpi_svgid: u32,
    /// `cpi_name`: copy of `pr->ps_comm`.
    pub cpi_name: [u8; 32],
}

crate::abi_pod!(ElfcoreProcinfo {
    cpi_version: u32,
    cpi_cpisize: u32,
    cpi_signo: u32,
    cpi_sigcode: u32,
    cpi_sigpend: u32,
    cpi_sigmask: u32,
    cpi_sigignore: u32,
    cpi_sigcatch: u32,
    cpi_pid: i32,
    cpi_ppid: i32,
    cpi_pgrp: i32,
    cpi_sid: i32,
    cpi_ruid: u32,
    cpi_euid: u32,
    cpi_svuid: u32,
    cpi_rgid: u32,
    cpi_egid: u32,
    cpi_svgid: u32,
    cpi_name: [u8; 32],
});

/// `ELFROUNDSIZE`: `sizeof(Elf_Word)`.
pub const ELFROUNDSIZE: usize = size_of::<Elf64Word>();

/// `elfround(x)`: `roundup(x, ELFROUNDSIZE)`.
pub const fn elfround(x: usize) -> usize {
    x.wrapping_add(ELFROUNDSIZE - 1) & !(ELFROUNDSIZE - 1)
}

/// `ELF_MAX_VALID_PHDR`: don't allow an insane amount of sections.
pub const ELF_MAX_VALID_PHDR: u16 = 32;

/// `IS_ELF(ehdr)`.
pub fn is_elf(ehdr: &Elf64Ehdr) -> bool {
    ehdr.e_ident[EI_MAG0..=EI_MAG3] == ELFMAG
}

/// `ELF_TRUNC(addr, align)`: wrapping, as the C's (an `align` of 0 gives 0).
pub const fn elf_trunc(addr: u64, align: u64) -> u64 {
    addr & !align.wrapping_sub(1)
}

/// `ELF_ROUND(addr, align)`: wrapping, as the C's.
pub const fn elf_round(addr: u64, align: u64) -> u64 {
    elf_trunc(addr.wrapping_add(align).wrapping_sub(1), align)
}

/// `ELF_NO_ADDR`: "no address" marker in `exec_elf.c`.
pub const ELF_NO_ADDR: u64 = u64::MAX;

/// `Elf64_Shalf`.
pub type Elf64Shalf = i32;

/// `Aux64Info`: one entry of the auxiliary vector `exec_elf_fixup` copies out after the
/// environment (kernel and `ld.so` only, not part of the ABI headers).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct Aux64Info {
    /// `au_id`: 32-bit id.
    pub au_id: Elf64Shalf,
    /// The four bytes the C compiler leaves between `au_id` and `au_v`, zero.
    pub _pad: u32,
    /// `au_v`: 64-bit value.
    pub au_v: Elf64Xword,
}

crate::abi_pod!(Aux64Info {
    au_id: Elf64Shalf,
    _pad: u32,
    au_v: Elf64Xword,
});

/// `AuxInfo` (`ELFSIZE 64`).
pub type AuxInfo = Aux64Info;

/// The `enum AuxID` members, with the C's spelling (`AUX_null`, `AUX_phdr`, ...).
#[allow(non_upper_case_globals)] // the C enumerators are lower case after the prefix
pub mod aux_id {
    /// `AUX_null`.
    pub const AUX_null: i32 = 0;
    /// `AUX_ignore`.
    pub const AUX_ignore: i32 = 1;
    /// `AUX_execfd`.
    pub const AUX_execfd: i32 = 2;
    /// `AUX_phdr`: `&phdr[0]`.
    pub const AUX_phdr: i32 = 3;
    /// `AUX_phent`: `sizeof(phdr[0])`.
    pub const AUX_phent: i32 = 4;
    /// `AUX_phnum`: # phdr entries.
    pub const AUX_phnum: i32 = 5;
    /// `AUX_pagesz`: PAGESIZE.
    pub const AUX_pagesz: i32 = 6;
    /// `AUX_base`: base addr for ld.so or static PIE.
    pub const AUX_base: i32 = 7;
    /// `AUX_flags`: processor flags.
    pub const AUX_flags: i32 = 8;
    /// `AUX_entry`: a.out entry.
    pub const AUX_entry: i32 = 9;
    /// `AUX_hwcap`: processor flags.
    pub const AUX_hwcap: i32 = 25;
    /// `AUX_hwcap2`: processor flags (continued).
    pub const AUX_hwcap2: i32 = 26;
    /// `AUX_sun_uid`: euid.
    pub const AUX_sun_uid: i32 = 2000;
    /// `AUX_sun_ruid`: ruid.
    pub const AUX_sun_ruid: i32 = 2001;
    /// `AUX_sun_gid`: egid.
    pub const AUX_sun_gid: i32 = 2002;
    /// `AUX_sun_rgid`: rgid.
    pub const AUX_sun_rgid: i32 = 2003;
    /// `AUX_openbsd_timekeep`: userland clock_gettime.
    pub const AUX_openbsd_timekeep: i32 = 4000;
    /// `AUX_openbsd_execpath`: realpath'd executable path.
    pub const AUX_openbsd_execpath: i32 = 4001;
}

/// `ELF_AUX_ENTRIES`: how many entries are in the `AuxInfo` array we pass to the process.
pub const ELF_AUX_ENTRIES: usize = 12;
/// `ELF_AUX_WORDS`: the same, in pointer-sized words of the new stack.
pub const ELF_AUX_WORDS: usize = size_of::<AuxInfo>() * ELF_AUX_ENTRIES / size_of::<usize>();

const _: () = {
    assert!(size_of::<Elf64Ehdr>() == 64);
    assert!(size_of::<Elf64Phdr>() == 56);
    assert!(size_of::<Elf64Shdr>() == 64);
    assert!(size_of::<ElfcoreProcinfo>() == 104);
    assert!(size_of::<Elf64Note>() == 12);
    assert!(size_of::<Elf64Dyn>() == 16);
    assert!(size_of::<Aux64Info>() == 16);
    assert!(ELF_AUX_WORDS == 24);
};
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;

    /// The rounding macros on ordinary values and on what a crafted file may hold: the
    /// results are the C's, whose unsigned arithmetic wraps.
    #[test]
    fn rounding_wraps_as_the_c() {
        assert_eq!(elf_trunc(0x1234_5678, 0x1000), 0x1234_5000);
        assert_eq!(elf_round(0x1234_5678, 0x1000), 0x1234_6000);
        assert_eq!(elf_round(0x1000, 0x1000), 0x1000);
        // An alignment of 0: `addr & ~(0 - 1)`.
        assert_eq!(elf_trunc(0x1234, 0), 0);
        assert_eq!(elf_round(0x1234, 0), 0);
        assert_eq!(elf_round(0, 0), 0);
        // Past the end of the address space.
        assert_eq!(elf_round(u64::MAX, 0x1000), 0);
        assert_eq!(elf_trunc(u64::MAX, 0x1000), 0xffff_ffff_ffff_f000);
        assert_eq!(
            [elfround(0), elfround(1), elfround(4), elfround(5)],
            [0, 4, 4, 8]
        );
        assert_eq!(elfround(u32::MAX as usize), 0x1_0000_0000);
        assert_eq!(elfround(usize::MAX), 0);
    }

    /// What a core file is made of, against the C's header.
    #[test]
    #[ignore = "needs OPENBSD_SRC (just test-ref)"]
    fn the_core_constants_are_the_headers() {
        let defs = crate::reftest::defines("sys/sys/exec_elf.h");
        for (name, value) in [
            ("ELFOSABI_SYSV", i64::from(ELFOSABI_SYSV)),
            ("ELFOSABI_OPENBSD", i64::from(ELFOSABI_OPENBSD)),
            ("ET_CORE", i64::from(ET_CORE)),
            ("PN_XNUM", i64::from(PN_XNUM)),
            ("SHT_NULL", i64::from(SHT_NULL)),
            ("SHT_STRTAB", i64::from(SHT_STRTAB)),
            ("PF_ISVNODE", i64::from(PF_ISVNODE)),
            ("NT_OPENBSD_PROCINFO", i64::from(NT_OPENBSD_PROCINFO)),
            ("NT_OPENBSD_AUXV", i64::from(NT_OPENBSD_AUXV)),
            ("NT_OPENBSD_REGS", i64::from(NT_OPENBSD_REGS)),
            ("NT_OPENBSD_FPREGS", i64::from(NT_OPENBSD_FPREGS)),
            ("NT_OPENBSD_PACMASK", i64::from(NT_OPENBSD_PACMASK)),
            (
                "ELFCORE_PROCINFO_VERSION",
                i64::from(ELFCORE_PROCINFO_VERSION),
            ),
            ("ELF_AUX_ENTRIES", ELF_AUX_ENTRIES as i64),
        ] {
            assert_eq!(crate::reftest::int(&defs, name), Some(value), "{name}");
        }
        assert_eq!(
            defs.get("ELF_SHSTRTAB").map(|s| s.trim_matches('"')),
            Some(ELF_SHSTRTAB)
        );
    }
}
/* </TESTS> */
