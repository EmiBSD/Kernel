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
 * Copyright (c) 1996 Per Fogelstrom
 * All rights reserved.
 *
 * Copyright (c) 1994 Christos Zoulas
 * All rights reserved.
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
 *
 */

/*
 * Copyright (c) 2001 Wasabi Systems, Inc.
 * All rights reserved.
 *
 * Written by Jason R. Thorpe for Wasabi Systems, Inc.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 * 3. All advertising materials mentioning features or use of this software
 *    must display the following acknowledgement:
 *	This product includes software developed for the NetBSD Project by
 *	Wasabi Systems, Inc.
 * 4. The name of Wasabi Systems, Inc. may not be used to endorse
 *    or promote products derived from this software without specific prior
 *    written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY WASABI SYSTEMS, INC. ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED
 * TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR
 * PURPOSE ARE DISCLAIMED.  IN NO EVENT SHALL WASABI SYSTEMS, INC
 * BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
 * CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 * SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 * INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 * CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 * ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 */
/* </LICENSES> */

/* <CODE> */
//! `exec_elf.c`: the exec format of ELF binaries, and the loading of their interpreter.
//!
//! Upstream: sys/kern/exec_elf.c @ 3ce1f3f79392
//! LZ: sys/kern/exec_elf.rs@e8249449d905
//!
//! [`Elf64`]'s check (`exec_elf_makecmds`) reads the header and the program headers, verifies
//! that the binary is OpenBSD's, and queues the vmcmds of its segments and its stack.
//! [`exec_elf_fixup`] runs past `execve`'s point of no return: it loads the interpreter
//! ([`elf_load_file`]), runs the vmcmds in the new address space and writes the auxiliary
//! vector.
//!
//! ## Deviations
//! - `coredump_elf` and its helpers are a module of their own, `coredump_elf` (LZ's gap,
//!   closed).
//! - `elf_os_pt_note_name`'s two padding loops `continue` their own loop in the C, so they
//!   check nothing; nothing is checked here either (docs/OPENBSD_BUGS.md 641, kept: a note
//!   the C accepts would be refused).
//! - Decision 48 (the user, 2026-11-07): the note name "EmiBSD" has the same id as "OpenBSD",
//!   for Userland's binaries. Every numeric value is the C's.
//! - `elf_load_file` does not `VOP_CLOSE` the interpreter, which nothing opened, and reads its
//!   attributes into a local; the C closes it and overwrites the package's
//!   (docs/OPENBSD_BUGS.md 644).
//! - The first command of the base segment is the base of the relative ones; the C marks every
//!   command of that segment `VMCMD_BASE` and counts from the last (docs/OPENBSD_BUGS.md 642).
//!
//! ## Redesign
//! - The file is read through one function, [`read_at`], whole or `ENOEXEC`, into a buffer of
//!   the caller's; every structure is a copy out of a checked slice (`hal::mem::pod::at`) or an
//!   owned array of them ([`Phdrs`]). LZ read them through raw slices (3 `unsafe` with its
//!   macro).
//! - The program headers are read once per file; the C reads the table again for the notes.
//! - The notes are an iterator over the segment's bytes ([`Notes`]) that only shrinks: no
//!   offset to check against a length somewhere else.
//! - `elf_load_psection` returns what it computed ([`Psection`]) instead of writing through
//!   three pointers, `elf_read_pintable` an owned table or none instead of a count and a
//!   pointer, `elf_adjustpins` the [`PinTable`] the process takes.
//! - The arithmetic of the file's numbers wraps, as the C's unsigned; the module denies any
//!   operator that could panic instead (`clippy::arithmetic_side_effects`: LZ's `+` panicked
//!   a kernel with overflow checks on a crafted binary). What the map, the fault and the
//!   vnode pager add to a segment's numbers afterwards wraps there too, and is bounded there.
//! - `loadmap[]` is gone: the placement walks the `PT_LOAD` headers themselves.
#![cfg_attr(
    not(any(test, feature = "doubles")),
    deny(clippy::arithmetic_side_effects)
)]

use core::ops::Deref;
use core::sync::atomic::{AtomicU64, Ordering};

use hal::arch::current::param::PAGE_SIZE;
use hal::arch::current::vmparam::{BRKSIZ, VM_MAXUSER_ADDRESS, VM_MIN_ADDRESS};
use hal::mem::malloc::{M_WAITOK, MArray};
use hal::mem::pod;
use hal::user::{UserPtr, bytes_of_mut, zeroed};
use hal::vm::param::{round_page, trunc_page};
use sysdefs::base::errno::Errno;
use sysdefs::base::param::MAXPATHLEN;
use sysdefs::file::uio::UioRw;
use sysdefs::fs::mount::MNT_NOEXEC;
use sysdefs::fs::namei::UNVEIL_READ;
use sysdefs::proc::exec_elf::aux_id::{
    AUX_base, AUX_entry, AUX_flags, AUX_hwcap, AUX_hwcap2, AUX_null, AUX_openbsd_execpath,
    AUX_openbsd_timekeep, AUX_pagesz, AUX_phdr, AUX_phent, AUX_phnum,
};
use sysdefs::proc::exec_elf::{
    AuxInfo, DT_TEXTREL, EI_CLASS, EI_DATA, EI_VERSION, ELF_AUX_ENTRIES, ELF_MAX_VALID_PHDR,
    ELF_NO_ADDR, ELFCLASS64, ELFDATA2LSB, EM_AARCH64, EM_AMD64, ET_DYN, ET_EXEC, EV_CURRENT,
    ElfDyn, ElfEhdr, ElfNote, ElfPhdr, NT_OPENBSD_PROF, PF_OPENBSD_MUTABLE, PF_R, PF_W, PF_X,
    PT_DYNAMIC, PT_GNU_RELRO, PT_INTERP, PT_LOAD, PT_NOTE, PT_OPENBSD_MUTABLE, PT_OPENBSD_NOBTCFI,
    PT_OPENBSD_RANDOMIZE, PT_OPENBSD_SYSCALLS, PT_OPENBSD_WXNEEDED, PT_PHDR, PT_SHLIB, elf_round,
    elf_trunc, elfround, is_elf,
};
use sysdefs::proc::pledge::PLEDGE_RPATH;
use sysdefs::proc::syscall::{SYS_MAXSYSCALL, SYS_kbind};
use sysdefs::vm::mman::{PROT_EXEC, PROT_READ, PROT_WRITE};

use crate::fs::lookup::{namei, ndinit};
use crate::fs::namei::{FOLLOW, LOCKLEAF, LOOKUP, Nameidata, NiDirp, PathBuf, pathbuf_get};
use crate::fs::subr::vput;
use crate::fs::vnode::{VREAD, VREG, Vattr, Vnode};
use crate::fs::vnops::{RdwrBuf, vn_marktext, vn_rdwr};
use crate::fs::vops::{Cred, vop_access, vop_getattr};
use crate::proc::exec::{
    ELF_RANDOMIZE_LIMIT, EXEC_NOBTCFI, EXEC_PROFILE, EXEC_WXNEEDED, ExecFormat, ExecPackage, M_TEMP,
};
use crate::proc::exec_subr::{
    ExecVmcmd, VMCMD_BASE, VMCMD_IMMUTABLE, VMCMD_RELATIVE, VMCMD_TEXTREL, Vmcmd, VmcmdFile,
    VmcmdSet, exec_process_vmcmds, exec_setup_stack,
};
use crate::proc::{BOGO_PC, PinTable, ProcGlue, Thread};
use crate::vm::map::{VM_MAP_PINSYSCALL_ONCE, Vmspace, uvm_map_hint, uvm_map_mquery, uvm_map_pie};
use crate::vm::mmap::M_PINSYSCALL;
use crate::vm::types::{UVM_UNKNOWN_OFFSET, VmProt};

/// `elf_note_names[]`: the note names of the system's binaries (`ELF_NOTE_NAME_OPENBSD`).
/// "EmiBSD" is decision 48's.
const ELF_NOTE_NAMES: [&[u8]; 2] = [b"OpenBSD", b"EmiBSD"];

/// The largest note segment the kernel reads.
const ELF_NOTES_MAX: u64 = 1024;

/// The largest dynamic section searched for `DT_TEXTREL`.
const ELF_DYNAMIC_MAX: u64 = 64 * 1024;

/// `sizeof(struct pinsyscalls)`: the offset and the number of a system call.
const PINSYSCALL_SIZE: u64 = 2 * size_of::<u32>() as u64;

/// `ELF_TARG_CLASS` (`<machine/exec.h>`): the class of the binaries both machines run.
pub(crate) const ELF_TARG_CLASS: u8 = ELFCLASS64;
/// `ELF_TARG_DATA`: their byte order.
pub(crate) const ELF_TARG_DATA: u8 = ELFDATA2LSB;
/// `ELF_TARG_MACH`: this machine.
pub(crate) const ELF_TARG_MACH: u16 = if cfg!(target_arch = "aarch64") {
    EM_AARCH64
} else {
    EM_AMD64
};
/// `ELF_TARG_VER`: their version.
const ELF_TARG_VER: u32 = EV_CURRENT;

/// `__HAVE_CPU_HWCAP`, `__HAVE_CPU_HWCAP2` (`<machine/elf.h>`): arm64's; amd64 has neither.
const HAVE_CPU_HWCAP: bool = cfg!(target_arch = "aarch64");

/// The exec switch's second row: 64-bit ELF.
pub struct Elf64;

/// The program headers of a file, read whole (`ph`, `malloc(M_TEMP)`): at most
/// `ELF_MAX_VALID_PHDR`, which [`elf_check_header`] checked.
struct Phdrs(MArray<ElfPhdr>);

impl Phdrs {
    /// The table `eh` places in the file.
    fn read<P: ProcGlue>(
        p: &Thread<P>,
        vp: &'static Vnode<P>,
        eh: &ElfEhdr,
    ) -> Result<Self, Errno> {
        let n = usize::from(eh.e_phnum);
        let mut ph =
            MArray::new(M_TEMP, M_WAITOK, n, |_| zeroed::<ElfPhdr>()).ok_or(Errno::ENOMEM)?;
        read_at(p, vp, eh.e_phoff, bytes_of_mut(&mut ph))?;
        Ok(Phdrs(ph))
    }

    /// The headers of the segments to load.
    fn loads(&self) -> impl Iterator<Item = &ElfPhdr> {
        self.iter().filter(|pp| pp.p_type == PT_LOAD)
    }
}

impl Deref for Phdrs {
    type Target = [ElfPhdr];

    fn deref(&self) -> &[ElfPhdr] {
        &self.0
    }
}

/// What [`elf_load_psection`] says of the segment it queued.
struct Psection {
    /// `*addr`: where the segment starts, aligned as it asks.
    addr: u64,
    /// `*size`: its size in memory from there.
    size: u64,
    /// `*prot`: its protection.
    prot: VmProt,
}

/// The notes of a `PT_NOTE` segment: each one's header and its name's bytes, padding
/// included. Ends at the first that does not fit in what is left.
struct Notes<'b>(&'b [u8]);

impl<'b> Iterator for Notes<'b> {
    type Item = (ElfNote, &'b [u8]);

    fn next(&mut self) -> Option<Self::Item> {
        let np: ElfNote = pod::at(self.0, 0)?;
        let rest = self.0.get(size_of::<ElfNote>()..)?;
        // elfround() of a 32-bit size does not wrap in 64 bits; one that wraps the C's 32 is
        // past any segment's end here.
        let (name, rest) = rest.split_at_checked(elfround(np.namesz as usize))?;
        let (_desc, rest) = rest.split_at_checked(elfround(np.descsz as usize))?;
        self.0 = rest;
        Some((np, name))
    }
}

/// `hwcap`: the processor capabilities the machine reports as `AUX_hwcap`.
pub static HWCAP: AtomicU64 = AtomicU64::new(0);
/// `hwcap2`: the continuation, `AUX_hwcap2`.
pub static HWCAP2: AtomicU64 = AtomicU64::new(0);

impl ExecFormat for Elf64 {
    const HDRSZ: usize = size_of::<ElfEhdr>();

    /// `exec_elf_makecmds`: prepare an Elf binary's exec package.
    ///
    /// First, set of the various offsets/lengths in the exec package.
    ///
    /// Then, mark the text image busy (so it can be demand paged) or error out if this is not
    /// possible. Finally, set up vmcmds for the text, data, bss, and stack segments.
    fn check<'a, P: ProcGlue>(
        p: &'a Thread<P>,
        epp: &mut ExecPackage<'a, P>,
        _ndp: &mut Nameidata<'_, P>,
    ) -> Result<(), Errno> {
        exec_elf_makecmds(p, epp)
    }
}

/// Check header for validity; `ENOEXEC` if error.
fn elf_check_header(ehdr: &ElfEhdr) -> Result<(), Errno> {
    // We need to check magic, class size, endianness, and version before we look at the
    // rest of the Elf_Ehdr structure. These few elements are represented in a machine
    // independent fashion.
    let ident = is_elf(ehdr)
        && ehdr.e_ident[EI_CLASS] == ELF_TARG_CLASS
        && ehdr.e_ident[EI_DATA] == ELF_TARG_DATA
        && u32::from(ehdr.e_ident[EI_VERSION]) == ELF_TARG_VER;
    // Now check the machine dependent header
    let machine = ehdr.e_machine == ELF_TARG_MACH && ehdr.e_version == ELF_TARG_VER;
    // Don't allow an insane amount of sections.
    if ident && machine && ehdr.e_phnum <= ELF_MAX_VALID_PHDR {
        Ok(())
    } else {
        Err(Errno::ENOEXEC)
    }
}

/// `p_align`'s check: none, or a power of two.
fn check_align(pp: &ElfPhdr) -> Result<(), Errno> {
    if pp.p_align > 1 && !pp.p_align.is_power_of_two() {
        return Err(Errno::EINVAL);
    }
    Ok(())
}

/// A `PT_LOAD` segment's sizes: some memory, and no more of the file than of it.
fn check_load(pp: &ElfPhdr) -> Result<(), Errno> {
    if pp.p_filesz > pp.p_memsz || pp.p_memsz == 0 {
        return Err(Errno::EINVAL);
    }
    Ok(())
}

/// `trunc_page(x)` over a file's address.
const fn trunc_page64(x: u64) -> u64 {
    trunc_page(x as usize) as u64
}

/// `round_page(x)` over a file's address, wrapping as the C's.
const fn round_page64(x: u64) -> u64 {
    round_page(x as usize) as u64
}

/// `elf_load_psection`: queues the vmcmds that map segment `ph` of `vp` at `at`, or where
/// the segment asks (`ELF_NO_ADDR`).
fn elf_load_psection<P: ProcGlue>(
    vcset: &mut VmcmdSet<P>,
    vp: &'static Vnode<P>,
    ph: &ElfPhdr,
    at: u64,
    flags: u32,
) -> Result<Psection, Errno> {
    let mut flags = flags;
    let vaddr = ph.p_vaddr;
    let page = trunc_page64(vaddr);
    let aligned = if ph.p_align > 1 {
        elf_trunc(vaddr, ph.p_align)
    } else {
        vaddr
    };

    // If the user specified an address, then we load there.
    let (addr, base) = if at == ELF_NO_ADDR {
        (aligned, page)
    } else {
        let addr = if ph.p_align > 1 {
            elf_trunc(at, ph.p_align)
        } else {
            at
        };
        // page align vaddr
        (addr, addr.wrapping_add(page).wrapping_sub(aligned))
    };
    let diff = vaddr.wrapping_sub(aligned);
    let bdiff = vaddr.wrapping_sub(page);

    // Enforce W^X and map W|X segments without X permission initially. The dynamic linker
    // will make these read-only and add back X permission after relocation processing.
    // Static executables with W|X segments will probably crash.
    let write = ph.p_flags & PF_W != 0;
    let exec = ph.p_flags & PF_X != 0;
    let mut prot: VmProt = 0;
    if ph.p_flags & PF_R != 0 {
        prot |= PROT_READ;
    }
    if write {
        prot |= PROT_WRITE;
    } else if exec {
        prot |= PROT_EXEC;
    }

    // Apply immutability as much as possible, but not text/rodata segments of textrel
    // binaries, or RELRO or PT_OPENBSD_MUTABLE sections, or LOADS marked
    // PF_OPENBSD_MUTABLE, or LOADS which violate W^X. Userland (meaning crt0 or ld.so)
    // will repair those regions.
    let textrel = flags & VMCMD_TEXTREL != 0 && !write;
    if !(write && exec) && ph.p_flags & PF_OPENBSD_MUTABLE == 0 && !textrel {
        flags |= VMCMD_IMMUTABLE;
    }

    let offset = ph.p_offset.wrapping_sub(bdiff);
    let lsize = ph.p_filesz.wrapping_add(bdiff);
    // The segment's first command starts where the segment does: it alone is the base.
    let mut mark = flags & VMCMD_BASE;
    let mut push = |ev_proc, len: u64, addr: u64, offset: u64| {
        let ev_flags = (flags & !VMCMD_BASE) | core::mem::take(&mut mark);
        vcset.push(ExecVmcmd {
            ev_proc,
            ev_len: len as usize,
            ev_addr: addr as usize,
            ev_offset: offset as usize,
            ev_prot: prot,
            ev_flags,
        })
    };

    // Because the pagedvn pager can't handle zero fill of the last data page if it's not
    // page aligned we map the last page readvn.
    if write {
        let psize = trunc_page64(lsize);
        if psize > 0 {
            push(Vmcmd::MapPagedvn(VmcmdFile::hold(vp)), psize, base, offset)?;
        }
        if psize != lsize {
            push(
                Vmcmd::MapReadvn(VmcmdFile::hold(vp)),
                lsize.wrapping_sub(psize),
                base.wrapping_add(psize),
                offset.wrapping_add(psize),
            )?;
        }
    } else {
        let psize = round_page64(lsize);
        push(Vmcmd::MapPagedvn(VmcmdFile::hold(vp)), psize, base, offset)?;
    }

    // Check if we need to extend the size of the segment
    let rm = round_page64(addr.wrapping_add(ph.p_memsz).wrapping_add(diff));
    let rf = round_page64(addr.wrapping_add(ph.p_filesz).wrapping_add(diff));
    if rm != rf {
        push(Vmcmd::MapZero, rm.wrapping_sub(rf), rf, 0)?;
    }
    Ok(Psection {
        addr,
        size: ph.p_memsz.wrapping_add(diff),
        prot,
    })
}

/// `elf_read_from`: read from the file into `buf` at `off`: all of it, or `ENOEXEC` when the
/// file is shorter.
fn read_at<P: ProcGlue>(
    p: &Thread<P>,
    vp: &'static Vnode<P>,
    off: u64,
    buf: &mut [u8],
) -> Result<(), Errno> {
    let mut resid = 0usize;
    vn_rdwr(
        UioRw::UIO_READ,
        vp,
        RdwrBuf::Kernel(buf),
        off.cast_signed(),
        0,
        Cred::real(p.ucred()),
        Some(&mut resid),
        Some(p),
    )?;
    // See if we got all of it
    if resid != 0 {
        return Err(Errno::ENOEXEC);
    }
    Ok(())
}

/// `elf_adjustpins`: rebase the pin offsets inside a base,len window for the text segment
/// only: the table a process takes, for the text at `offset` in `[base, base + len)`.
fn elf_adjustpins(base: usize, len: usize, mut pins: MArray<u32>, offset: u32) -> PinTable {
    // Adjust offsets, base, len
    for pin in pins.iter_mut() {
        if *pin != u32::MAX && *pin != 0 {
            *pin = pin.wrapping_sub(offset);
        }
    }
    PinTable {
        start: base.wrapping_add(offset as usize),
        end: base.wrapping_add(len),
        pins: Some(pins),
    }
}

/// `elf_read_pintable`: reads the `PT_OPENBSD_SYSCALLS` table (`struct pinsyscalls { u_int
/// offset; u_int sysno; }`) and builds the pin table: indexed by system call number, 0 =
/// invalid, -1 = allowed from anywhere (several sites), else the offset from the text base.
/// `None` when the segment is malformed or an entry is out of range.
fn elf_read_pintable<P: ProcGlue>(
    p: &Thread<P>,
    vp: &'static Vnode<P>,
    pp: &ElfPhdr,
    is_ldso: bool,
    len: usize,
) -> Option<MArray<u32>> {
    /// `SYS_kbind`, as an index.
    const KBIND: usize = SYS_kbind as usize;
    /// The largest table: two entries a system call.
    const MAX: u64 = SYS_MAXSYSCALL as u64 * 2 * PINSYSCALL_SIZE;
    const { assert!(SYS_kbind > 0 && KBIND < SYS_MAXSYSCALL) };

    if pp.p_filesz > MAX || !pp.p_filesz.is_multiple_of(PINSYSCALL_SIZE) {
        return None;
    }
    let nsyscalls = pp.p_filesz.checked_div(PINSYSCALL_SIZE)? as usize;
    let mut syscalls = MArray::new(M_PINSYSCALL, M_WAITOK, nsyscalls, |_| [0u32; 2])?;
    read_at(p, vp, pp.p_offset, bytes_of_mut(&mut syscalls)).ok()?;

    // Validate, and calculate pintable size
    // XXX see ld.so/loader.c
    let mut npins = if is_ldso { KBIND } else { 0 };
    for &[offset, sysno] in syscalls.iter() {
        let sysno = sysno as usize;
        if sysno == 0 || sysno >= SYS_MAXSYSCALL || offset as usize > len {
            return None;
        }
        npins = npins.max(sysno);
    }

    // Fill pintable: 0 = invalid, -1 = allowed, else offset from base
    let mut pins = MArray::new(M_PINSYSCALL, M_WAITOK, npins.wrapping_add(1), |_| 0u32)?;
    for &[offset, sysno] in syscalls.iter() {
        let slot = pins.get_mut(sysno as usize)?;
        *slot = if *slot != 0 { u32::MAX } else { offset }; // -1: duplicated
    }
    if is_ldso {
        *pins.get_mut(KBIND)? = u32::MAX; // XXX see ld.so/loader.c
    }
    Some(pins)
}

/// `elf_load_file`: load a file (interpreter/library) pointed to by path [stolen from
/// `coff_load_shlib()`]. Made slightly generic so it might be used externally.
fn elf_load_file<P: ProcGlue>(
    p: &Thread<P>,
    path: &[u8],
    epp: &mut ExecPackage<'_, P>,
) -> Result<(), Errno> {
    let mut nd = ndinit(LOOKUP, FOLLOW | LOCKLEAF, NiDirp::Sys(path), p);
    nd.ni_pledge = PLEDGE_RPATH;
    nd.ni_unveil = UNVEIL_READ;
    namei(&mut nd)?;
    let vp = nd.ni_vp.ok_or(Errno::ENOENT)?;

    let error = elf_load_vnode(p, vp, epp);
    vput(vp);
    error
}

/// The body of [`elf_load_file`] once `namei` found `vp` (locked).
fn elf_load_vnode<P: ProcGlue>(
    p: &Thread<P>,
    vp: &'static Vnode<P>,
    epp: &mut ExecPackage<'_, P>,
) -> Result<(), Errno> {
    let cred = Cred::real(p.ucred());
    if vp.vtype() != VREG {
        return Err(Errno::EACCES);
    }
    vop_getattr(vp, &mut Vattr::new(), cred, p)?;
    if vp.mount().is_some_and(|mp| mp.flag() & MNT_NOEXEC != 0) {
        return Err(Errno::EACCES);
    }
    vop_access(vp, VREAD, cred, p)?;

    let mut eh = [zeroed::<ElfEhdr>()];
    read_at(p, vp, 0, bytes_of_mut(&mut eh))?;
    let [eh] = eh;
    elf_check_header(&eh)?;
    if eh.e_type != ET_DYN {
        return Err(Errno::ENOEXEC);
    }

    let ph = Phdrs::read(p, vp, &eh)?;
    let mut file_align = PAGE_SIZE as u64;
    for pp in ph.iter() {
        check_align(pp)?;
        if pp.p_type == PT_LOAD {
            check_load(pp)?;
            file_align = file_align.max(pp.p_align);
        }
    }
    if ph.loads().next().is_none() {
        return Err(Errno::EINVAL);
    }
    let pos = elf_place(p, &ph, file_align)?;

    // Load all the necessary sections
    let mut randomizequota = ELF_RANDOMIZE_LIMIT as u64;
    let mut base_ph: Option<&ElfPhdr> = None;
    let mut syscall_ph: Option<&ElfPhdr> = None;
    let mut text_start = u64::MAX;
    let mut text_end = 0u64;
    for pp in ph.iter() {
        match pp.p_type {
            PT_LOAD => {
                let (at, flags) = match base_ph {
                    None => (pos, VMCMD_BASE),
                    Some(b) => (pp.p_vaddr.wrapping_sub(b.p_vaddr), VMCMD_RELATIVE),
                };
                base_ph.get_or_insert(pp);
                let s = elf_load_psection(&mut epp.ep_vmcmds, vp, pp, at, flags)?;
                // If entry is within this section it must be text
                if eh.e_entry >= pp.p_vaddr && eh.e_entry < pp.p_vaddr.wrapping_add(s.size) {
                    // LOAD containing e_entry may not be writable
                    if s.prot & PROT_WRITE != 0 {
                        return Err(Errno::ENOEXEC);
                    }
                    let mut entry = s
                        .addr
                        .wrapping_add(eh.e_entry)
                        .wrapping_sub(elf_trunc(pp.p_vaddr, pp.p_align));
                    if flags == VMCMD_RELATIVE {
                        entry = entry.wrapping_add(pos);
                    }
                    epp.ep_entry = entry as usize;
                    epp.ep_interpaddr = pos as usize;
                }
                if s.prot & PROT_EXEC != 0 {
                    text_start = text_start.min(s.addr);
                    text_end = text_end.max(s.addr.wrapping_add(s.size));
                }
            }
            PT_OPENBSD_SYSCALLS => syscall_ph = Some(pp),
            _ => load_other(&mut epp.ep_vmcmds, pp, pos, &mut randomizequota)?,
        }
    }

    // nothing executable or no pin table
    let syscall_ph = syscall_ph.ok_or(Errno::EINVAL)?;
    if text_start == u64::MAX {
        return Err(Errno::EINVAL);
    }
    let len = text_end as usize;
    if let Some(pins) = elf_read_pintable(p, vp, syscall_ph, true, len) {
        let pin = elf_adjustpins(pos as usize, len, pins, text_start as u32);
        drop(p.process().ps_pin.replace(pin));
    }

    vn_marktext(vp);
    Ok(())
}

/// Where the interpreter `ph` goes in `p`'s address space (`elf_load_file`'s `pos`): where a
/// non-fixed `mmap(NULL, ...)` would (i.e. something safely out of the way) and every segment
/// finds its place at its distance from the base. `ENOMEM` when nowhere does.
///
/// A segment that does not fit moves the base forward to where it does, and the walk starts
/// over; the base only grows, below the address space's end, so the walk ends.
fn elf_place<P: ProcGlue>(p: &Thread<P>, ph: &Phdrs, file_align: u64) -> Result<u64, Errno> {
    P::with_user_vmspace(p, |vm| {
        elf_place_in(vm.ok_or(Errno::EFAULT)?, ph, file_align)
    })
}

/// [`elf_place`] in `vm`, `p`'s address space.
fn elf_place_in(vm: &Vmspace, ph: &Phdrs, file_align: u64) -> Result<u64, Errno> {
    let brk = vm.vm_daddr.load(Ordering::Relaxed);
    let brk_end = brk.wrapping_add(BRKSIZ);

    let hint = uvm_map_hint(vm, PROT_EXEC, VM_MIN_ADDRESS, VM_MAXUSER_ADDRESS);
    let mut pos = elf_round(hint as u64, file_align);
    let mut looped = false;
    'place: loop {
        for (i, pp) in ph.loads().enumerate() {
            let vaddr = trunc_page64(pp.p_vaddr);
            let memsz = round_page64(pp.p_vaddr.wrapping_add(pp.p_memsz).wrapping_sub(vaddr));

            let mut addr = trunc_page64(pos.wrapping_add(vaddr)) as usize;
            let size = round_page(addr.wrapping_add(memsz as usize)).wrapping_sub(addr);

            // CRAP - map_findspace does not avoid daddr+BRKSIZ
            if addr.wrapping_add(size) > brk && addr < brk_end {
                addr = round_page(brk_end);
            }

            let uoff = if i == 0 { 0 } else { UVM_UNKNOWN_OFFSET };
            // A size past the whole address space fits nowhere.
            if size > VM_MAXUSER_ADDRESS
                || uvm_map_mquery(&vm.vm_map, &mut addr, size, uoff, 0).is_err()
            {
                if looped {
                    return Err(Errno::ENOMEM);
                }
                looped = true;
                pos = 0;
                continue 'place;
            }
            if addr as u64 != pos.wrapping_add(vaddr) {
                // base changed.
                pos = elf_round((addr as u64).wrapping_sub(vaddr), file_align);
                continue 'place;
            }
        }
        return Ok(pos);
    }
}

/// The segments a program and its interpreter treat alike: `PT_OPENBSD_RANDOMIZE`, within
/// what is left of `quota`, and the ones left mutable. `base` is where the file is loaded.
fn load_other<P: ProcGlue>(
    vcset: &mut VmcmdSet<P>,
    pp: &ElfPhdr,
    base: u64,
    quota: &mut u64,
) -> Result<(), Errno> {
    let ev_proc = match pp.p_type {
        PT_OPENBSD_RANDOMIZE => {
            *quota = quota.checked_sub(pp.p_memsz).ok_or(Errno::ENOMEM)?;
            Vmcmd::Randomize
        }
        PT_GNU_RELRO | PT_OPENBSD_MUTABLE => Vmcmd::Mutable,
        // DT_DEBUG is not ready on mips (only): PT_DYNAMIC needs nothing. Not fatal, we don't
        // need to understand everything :-)
        _ => return Ok(()),
    };
    vcset.push(ExecVmcmd {
        ev_proc,
        ev_len: pp.p_memsz as usize,
        ev_addr: pp.p_vaddr.wrapping_add(base) as usize,
        ev_offset: 0,
        ev_prot: 0,
        ev_flags: 0,
    })
}

/// [`Elf64`]'s check; on an error the interpreter's name and the vmcmds are given back.
pub fn exec_elf_makecmds<P: ProcGlue>(
    p: &Thread<P>,
    epp: &mut ExecPackage<'_, P>,
) -> Result<(), Errno> {
    let error = makecmds(p, epp);
    if error.is_err() {
        epp.ep_interp = None;
        epp.ep_vmcmds.kill();
    }
    error
}

/// `exec_elf_makecmds` up to its `bad:` label (where `error` still 0 is `ENOEXEC`).
fn makecmds<P: ProcGlue>(p: &Thread<P>, epp: &mut ExecPackage<'_, P>) -> Result<(), Errno> {
    let eh: ElfEhdr = pod::at(epp.hdr(), 0).ok_or(Errno::ENOEXEC)?;
    elf_check_header(&eh)?;
    if eh.e_type != ET_EXEC && eh.e_type != ET_DYN {
        return Err(Errno::ENOEXEC);
    }
    let vp = epp.file().ok_or(Errno::ENOEXEC)?;

    // check if vnode is in open for writing, because we want to demand-page out of it. if
    // it is, don't do it, for various reasons.
    if vp.writecount() != 0 {
        #[cfg(feature = "diagnostic")]
        if vp.flag() & crate::fs::vnode::VTEXT != 0 {
            crate::assert::kpanic(format_args!("exec: a VTEXT vnode has writecount != 0"));
        }
        return Err(Errno::ETXTBSY);
    }

    // Allocate space to hold all the program headers, and read them from the file
    let ph = Phdrs::read(p, vp, &eh)?;

    epp.ep_tsize = ELF_NO_ADDR as usize;
    epp.ep_dsize = ELF_NO_ADDR as usize;

    let mut has_phdr = false;
    for pp in ph.iter() {
        check_align(pp)?;
        match pp.p_type {
            PT_INTERP if epp.ep_interp.is_none() => {
                epp.ep_interp = Some(read_interp(p, vp, pp)?);
            }
            PT_LOAD => check_load(pp)?,
            PT_PHDR => has_phdr = true,
            _ => {}
        }
    }
    let base_ph = ph.loads().next();

    // Verify this is an OpenBSD executable. If it's marked that way via a PT_NOTE then also
    // check for a PT_OPENBSD_WXNEEDED segment.
    elf_os_pt_note(p, epp, vp, &ph)?;

    let mut exe_base = 0u64;
    let mut textrel = 0u32;
    if eh.e_type == ET_DYN {
        // need phdr and load sections for PIE
        let base_ph = base_ph
            .filter(|b| has_phdr && b.p_vaddr == 0)
            .ok_or(Errno::EINVAL)?;
        // randomize exe_base for PIE
        exe_base = uvm_map_pie(base_ph.p_align as usize) as u64;
        if ph.iter().any(|pp| has_textrel(p, vp, pp)) {
            textrel = VMCMD_TEXTREL;
        }
    }

    // Load all the necessary sections
    let mut phdr = 0u64;
    let mut exe_end = 0u64;
    let mut randomizequota = ELF_RANDOMIZE_LIMIT as u64;
    let mut syscall_ph: Option<&ElfPhdr> = None;
    for pp in ph.iter() {
        match pp.p_type {
            PT_LOAD => {
                let (at, flags) = match base_ph {
                    Some(b) if exe_base != 0 && core::ptr::eq(b, pp) => (exe_base, VMCMD_BASE),
                    Some(b) if exe_base != 0 => {
                        (pp.p_vaddr.wrapping_sub(b.p_vaddr), VMCMD_RELATIVE)
                    }
                    _ => (ELF_NO_ADDR, 0),
                };

                // Calculates size of text and data segments by starting at first and going
                // to end of last. 'rwx' sections are treated as data. this is correct for
                // BSS_PLT, but may not be for DATA_PLT, is fine for TEXT_PLT.
                let s = elf_load_psection(&mut epp.ep_vmcmds, vp, pp, at, flags | textrel)?;

                // Update exe_base in case alignment was off. For PIE, addr is relative to
                // exe_base so adjust it (non PIE exe_base is 0 so no change).
                let addr = if flags == VMCMD_BASE {
                    exe_base = s.addr;
                    s.addr
                } else {
                    s.addr.wrapping_add(exe_base)
                } as usize;
                let size = s.size as usize;

                // Decide whether it's text or data by looking at the protection of the
                // section
                if s.prot & PROT_WRITE != 0 {
                    // data section
                    grow(&mut epp.ep_daddr, &mut epp.ep_dsize, addr, size);
                } else if s.prot & PROT_EXEC != 0 {
                    // text section
                    grow(&mut epp.ep_taddr, &mut epp.ep_tsize, addr, size);
                    if epp.ep_interp.is_none() {
                        exe_end = epp.ep_taddr.wrapping_add(epp.ep_tsize) as u64; // end of TEXT
                    }
                }
            }
            PT_SHLIB => return Err(Errno::ENOEXEC),
            // Note address of program headers (in text segment)
            PT_PHDR => phdr = pp.p_vaddr,
            PT_OPENBSD_SYSCALLS if epp.ep_interp.is_none() => syscall_ph = Some(pp),
            // PT_INTERP: already did this one
            _ => load_other(&mut epp.ep_vmcmds, pp, exe_base, &mut randomizequota)?,
        }
    }

    if let Some(pp) = syscall_ph {
        let len = exe_end.wrapping_sub(exe_base) as usize;
        if let Some(pins) = elf_read_pintable(p, vp, pp, false, len) {
            let offset = (epp.ep_taddr as u64).wrapping_sub(exe_base) as u32;
            epp.ep_pin = elf_adjustpins(exe_base as usize, len, pins, offset);
        }
    }

    // Strangely some linux programs may have all load sections marked writeable, in this
    // case, textsize is not -1, but rather 0;
    if epp.ep_tsize == ELF_NO_ADDR as usize {
        epp.ep_tsize = 0;
    }
    // Another possibility is that it has all load sections marked read-only. Fake a
    // zero-sized data segment right after the text segment.
    if epp.ep_dsize == ELF_NO_ADDR as usize {
        epp.ep_daddr = round_page(epp.ep_taddr.wrapping_add(epp.ep_tsize));
        epp.ep_dsize = 0;
    }

    epp.ep_entry = eh.e_entry.wrapping_add(exe_base) as usize; // updated if ld.so loads
    epp.ep_entrymain = epp.ep_entry;
    epp.ep_phdraddr = phdr.wrapping_add(exe_base) as usize;
    epp.ep_interpaddr = exe_base as usize;

    vn_marktext(vp);
    exec_setup_stack(p, epp)
}

/// The text or data segment `[*start, *start + *len)` grown to hold `[addr, addr + size)`,
/// or set to it when there is none yet (`ELF_NO_ADDR`).
fn grow(start: &mut usize, len: &mut usize, addr: usize, size: usize) {
    if *len == ELF_NO_ADDR as usize {
        (*start, *len) = (addr, size);
    } else if addr < *start {
        *len = len.wrapping_add(*start).wrapping_sub(addr);
        *start = addr;
    } else {
        *len = addr.wrapping_add(size).wrapping_sub(*start);
    }
}

/// `PT_INTERP`'s path, as long as a pathname may be, with its NUL.
fn read_interp<P: ProcGlue>(
    p: &Thread<P>,
    vp: &'static Vnode<P>,
    pp: &ElfPhdr,
) -> Result<PathBuf, Errno> {
    if pp.p_filesz < 2 || pp.p_filesz > MAXPATHLEN as u64 {
        return Err(Errno::ENOEXEC);
    }
    let mut interp = pathbuf_get::<P>().ok_or(Errno::ENOMEM)?;
    let buf = &mut interp[..pp.p_filesz as usize];
    read_at(p, vp, pp.p_offset, buf)?;
    if buf.last() != Some(&0) {
        return Err(Errno::ENOEXEC);
    }
    Ok(interp)
}

/// Check if DYNAMIC contains `DT_TEXTREL`. A section too large or that cannot be read
/// contains nothing.
fn has_textrel<P: ProcGlue>(p: &Thread<P>, vp: &'static Vnode<P>, pp: &ElfPhdr) -> bool {
    if pp.p_type != PT_DYNAMIC || pp.p_filesz > ELF_DYNAMIC_MAX {
        return false;
    }
    let filesz = pp.p_filesz as usize;
    let n = filesz.div_ceil(size_of::<ElfDyn>());
    let Some(mut dt) = MArray::new(M_TEMP, M_WAITOK, n, |_| zeroed::<ElfDyn>()) else {
        return false;
    };
    // The last entry of a section that is not whole entries is read, and not looked at.
    read_at(p, vp, pp.p_offset, &mut bytes_of_mut(&mut dt)[..filesz]).is_ok()
        && dt[..filesz.div_euclid(size_of::<ElfDyn>())]
            .iter()
            .any(|d| d.d_tag == DT_TEXTREL)
}

/// `exec_elf_fixup`: phase II of load. It is now safe to load the interpreter. Info collected
/// when loading the program is available for setup of the interpreter.
pub fn exec_elf_fixup<P: ProcGlue>(
    p: &Thread<P>,
    epp: &mut ExecPackage<'_, P>,
) -> Result<(), Errno> {
    match epp.ep_interp.take() {
        // disable kbind() and pinsyscalls() in programs that don't use ld.so
        None => {
            p.process().ps_kbind_addr.set(BOGO_PC);
            P::with_user_vmspace(p, |vm| {
                if let Some(vm) = vm {
                    vm.vm_map.modflags(VM_MAP_PINSYSCALL_ONCE, 0);
                }
            });
        }
        Some(interp) => {
            let len = interp.iter().position(|&c| c == 0).unwrap_or(MAXPATHLEN);
            if let Err(error) = elf_load_file(p, &interp[..len], epp) {
                epp.ep_vmcmds.kill();
                return Err(error);
            }
        }
    }
    // We have to do this ourselves...
    exec_process_vmcmds(p, &mut epp.ep_vmcmds)?;

    // Push extra arguments on the stack needed by dynamically linked binaries
    UserPtr::<AuxInfo>::new(epp.ep_auxinfo).copyout_slice(&auxinfo(p, epp))
}

/// The auxiliary vector of `p`'s new image, `AUX_null` and zeroes at its end.
fn auxinfo<P: ProcGlue>(p: &Thread<P>, epp: &ExecPackage<'_, P>) -> [AuxInfo; ELF_AUX_ENTRIES] {
    let eh: ElfEhdr = pod::at(epp.hdr(), 0).unwrap_or(zeroed());
    let hwcap = |id, cap: &AtomicU64| HAVE_CPU_HWCAP.then(|| (id, cap.load(Ordering::Relaxed)));
    let entries = [
        Some((AUX_phdr, epp.ep_phdraddr as u64)),
        Some((AUX_phent, u64::from(eh.e_phentsize))),
        Some((AUX_phnum, u64::from(eh.e_phnum))),
        Some((AUX_pagesz, PAGE_SIZE as u64)),
        Some((AUX_base, epp.ep_interpaddr as u64)),
        Some((AUX_flags, 0)),
        Some((AUX_entry, epp.ep_entrymain as u64)),
        hwcap(AUX_hwcap, &HWCAP),
        hwcap(AUX_hwcap2, &HWCAP2),
        Some((AUX_openbsd_timekeep, p.process().ps_timekeep.get() as u64)),
        Some((AUX_openbsd_execpath, epp.ep_execpath as u64)),
        Some((AUX_null, 0)),
    ];
    let mut ai = [AuxInfo::default(); ELF_AUX_ENTRIES];
    for (a, (au_id, au_v)) in ai.iter_mut().zip(entries.into_iter().flatten()) {
        a.au_id = au_id;
        a.au_v = au_v;
    }
    ai
}

/// `elf_os_pt_note_name`: whether the note's name is one of the system's. `name` is what
/// follows the note's header, at least `namesz` bytes.
fn elf_os_pt_note_name(np: &ElfNote, name: &[u8]) -> bool {
    // verify name padding (after the NUL) is NUL; verify desc padding is NUL: the C's loops
    // `continue` themselves and check nothing (see the module's deviations).
    ELF_NOTE_NAMES.iter().any(|known| {
        np.namesz as usize > known.len()
            && name
                .strip_prefix(*known)
                .is_some_and(|rest| rest.first() == Some(&0))
    })
}

/// `elf_os_pt_note`: reads the `PT_NOTE` segments and the OpenBSD-specific segment types: sets
/// `EXEC_WXNEEDED`, `EXEC_NOBTCFI` and `EXEC_PROFILE` on the package; `ENOEXEC` unless a note
/// of the system's is among them. A segment that cannot be read ends the search, not the exec.
fn elf_os_pt_note<P: ProcGlue>(
    p: &Thread<P>,
    epp: &mut ExecPackage<'_, P>,
    vp: &'static Vnode<P>,
    ph: &Phdrs,
) -> Result<(), Errno> {
    let mut ours = false;
    let mut buf: Option<MArray<u8>> = None;
    for pp in ph.iter() {
        match pp.p_type {
            PT_OPENBSD_WXNEEDED => epp.ep_flags |= EXEC_WXNEEDED,
            PT_OPENBSD_NOBTCFI => epp.ep_flags |= EXEC_NOBTCFI,
            PT_NOTE if pp.p_filesz <= ELF_NOTES_MAX => {
                let filesz = pp.p_filesz as usize;
                if buf.as_ref().is_none_or(|b| b.len() < filesz) {
                    buf = MArray::new(M_TEMP, M_WAITOK, filesz, |_| 0u8);
                }
                let Some(np) = buf.as_mut().and_then(|b| b.get_mut(..filesz)) else {
                    break;
                };
                if read_at(p, vp, pp.p_offset, np).is_err() {
                    break;
                }
                for (note, name) in Notes(np) {
                    if elf_os_pt_note_name(&note, name) {
                        ours = true;
                        if note.r#type == NT_OPENBSD_PROF {
                            epp.ep_flags |= EXEC_PROFILE;
                        }
                    }
                }
            }
            _ => {}
        }
    }
    if ours { Ok(()) } else { Err(Errno::ENOEXEC) }
}

const _: () = {
    // The entry point sanity check in check_exec compares against this.
    assert!(VM_MAXUSER_ADDRESS > 0);
};

/// ELF images for the loader's tests and benches, shared with `bsd`'s differential test
/// (which reaches them through the `doubles` feature): three small binaries built from
/// parts, and a seeded generator (no crate, U17) of mutations of an image.
#[cfg(any(test, feature = "doubles"))]
pub mod testelf {
    use std::vec::Vec;

    use hal::user::bytes_of;

    use super::*;
    pub use crate::net::pfkeyv2_parsemessage::testmsg::Rng;

    /// Where the notes of the built images are.
    pub const NOTES: usize = 0x500;
    /// Where their pin tables are.
    pub const PINS: usize = 0x600;
    /// Where the interpreter's path is.
    pub const INTERP: usize = 0x700;
    /// The interpreter's path.
    pub const LDSO: &[u8] = b"/usr/libexec/ld.so\0";

    /// An image being built: its header's two variable members, its program headers and the
    /// bytes at some offsets; the rest is zeros.
    #[derive(Clone)]
    pub struct Image {
        /// `e_type`.
        pub e_type: u16,
        /// `e_entry`.
        pub e_entry: u64,
        /// The program headers, right behind the ELF header.
        pub phdrs: Vec<ElfPhdr>,
        /// Bytes and where they go.
        pub parts: Vec<(usize, Vec<u8>)>,
        /// The file's length.
        pub len: usize,
    }

    impl Image {
        /// The file.
        pub fn bytes(&self) -> Vec<u8> {
            let mut eh: ElfEhdr = zeroed();
            eh.e_ident[..4].copy_from_slice(b"\x7fELF");
            eh.e_ident[EI_CLASS] = ELF_TARG_CLASS;
            eh.e_ident[EI_DATA] = ELF_TARG_DATA;
            eh.e_ident[EI_VERSION] = ELF_TARG_VER as u8;
            eh.e_type = self.e_type;
            eh.e_machine = ELF_TARG_MACH;
            eh.e_version = ELF_TARG_VER;
            eh.e_entry = self.e_entry;
            eh.e_phoff = size_of::<ElfEhdr>() as u64;
            eh.e_ehsize = size_of::<ElfEhdr>() as u16;
            eh.e_phentsize = size_of::<ElfPhdr>() as u16;
            eh.e_phnum = self.phdrs.len() as u16;

            let mut v = std::vec![0u8; self.len];
            let mut put = |at: usize, bytes: &[u8]| v[at..][..bytes.len()].copy_from_slice(bytes);
            put(0, bytes_of(core::slice::from_ref(&eh)));
            put(size_of::<ElfEhdr>(), bytes_of(&self.phdrs));
            for (at, bytes) in &self.parts {
                put(*at, bytes);
            }
            v
        }

        /// The first program header of type `p_type`.
        pub fn ph(&mut self, p_type: u32) -> &mut ElfPhdr {
            match self.phdrs.iter_mut().find(|pp| pp.p_type == p_type) {
                Some(pp) => pp,
                None => std::panic!("testelf: no program header {p_type:#x}"),
            }
        }

        /// The image without its program headers of type `p_type`.
        pub fn without(mut self, p_type: u32) -> Self {
            self.phdrs.retain(|pp| pp.p_type != p_type);
            self
        }
    }

    /// A program header whose addresses are the file's offsets.
    pub fn phdr(p_type: u32, p_flags: u32, at: usize, filesz: usize, align: usize) -> ElfPhdr {
        ElfPhdr {
            p_type,
            p_flags,
            p_offset: at as u64,
            p_vaddr: at as u64,
            p_paddr: at as u64,
            p_filesz: filesz as u64,
            p_memsz: filesz as u64,
            p_align: align as u64,
        }
    }

    /// A note: the header, the name padded to 4 bytes, the descriptor padded to 4 bytes.
    pub fn note(name: &[u8], ty: u32, desc: &[u8]) -> Vec<u8> {
        let mut n = Vec::new();
        for word in [name.len() as u32, desc.len() as u32, ty] {
            n.extend_from_slice(&word.to_ne_bytes());
        }
        for part in [name, desc] {
            n.extend_from_slice(part);
            n.resize(n.len().next_multiple_of(4), 0);
        }
        n
    }

    /// `struct pinsyscalls` pairs as bytes.
    pub fn pairs(entries: &[(u32, u32)]) -> Vec<u8> {
        entries
            .iter()
            .flat_map(|&(offset, sysno)| [offset, sysno])
            .flat_map(u32::to_ne_bytes)
            .collect()
    }

    /// A static PIE as `cc -static` makes one: headers and read-only data at 0, text at
    /// `0x1000`, data and bss at `0x2000`, the OpenBSD segments and its note.
    pub fn static_pie() -> Image {
        let notes = note(b"OpenBSD\0", 1, &[0; 4]);
        let pins = pairs(&[(0x1010, 1), (0x1020, 4), (0x1030, 197)]);
        let mut data = phdr(PT_LOAD, PF_R | PF_W, 0x2000, 0x300, 0x1000);
        data.p_memsz = 0x2300; // bss
        Image {
            e_type: ET_DYN,
            e_entry: 0x1100,
            phdrs: std::vec![
                phdr(PT_PHDR, PF_R, 0x40, 11 * size_of::<ElfPhdr>(), 8),
                phdr(PT_LOAD, PF_R, 0, 0x800, 0x1000),
                phdr(PT_LOAD, PF_R | PF_X, 0x1000, 0x800, 0x1000),
                data,
                phdr(PT_DYNAMIC, PF_R | PF_W, 0x2040, 0x40, 8),
                phdr(PT_GNU_RELRO, PF_R, 0x2000, 0x200, 1),
                phdr(PT_NOTE, PF_R, NOTES, notes.len(), 4),
                phdr(PT_OPENBSD_RANDOMIZE, PF_R | PF_W, 0x2100, 0x28, 8),
                phdr(PT_OPENBSD_MUTABLE, PF_R | PF_W, 0x2200, 0x100, 8),
                phdr(PT_OPENBSD_SYSCALLS, PF_R, PINS, pins.len(), 4),
                phdr(PT_PHDR + 0x100, 0, 0, 0, 0), // a type nobody knows
            ],
            parts: std::vec![(NOTES, notes), (PINS, pins)],
            len: 0x2300,
        }
    }

    /// The same program linked with `ld.so`: an interpreter, no pin table of its own.
    pub fn dynamic_pie() -> Image {
        let mut image = static_pie().without(PT_OPENBSD_SYSCALLS);
        image
            .phdrs
            .insert(1, phdr(PT_INTERP, PF_R, INTERP, LDSO.len(), 1));
        image.parts.push((INTERP, LDSO.to_vec()));
        image
    }

    /// A program linked at a fixed address (`-nopie`): text at 1 GiB, data a page above it.
    pub fn fixed() -> Image {
        const AT: u64 = 1 << 30;
        let mut image = static_pie();
        image.e_type = ET_EXEC;
        image.e_entry += AT;
        for pp in &mut image.phdrs {
            pp.p_vaddr += AT;
        }
        image
    }

    /// `image` with one to four changes that a loader must survive: a program header's
    /// member set to a value at the edge of something, its type changed, a header byte or
    /// any other flipped, the program headers counted or placed elsewhere, the file cut.
    pub fn mutate(rng: &mut Rng, image: &[u8]) -> Vec<u8> {
        const EH: usize = size_of::<ElfEhdr>();
        const PH: usize = size_of::<ElfPhdr>();
        const TYPES: [u32; 13] = [
            PT_LOAD,
            PT_DYNAMIC,
            PT_INTERP,
            PT_NOTE,
            PT_SHLIB,
            PT_PHDR,
            PT_GNU_RELRO,
            PT_OPENBSD_MUTABLE,
            PT_OPENBSD_RANDOMIZE,
            PT_OPENBSD_WXNEEDED,
            PT_OPENBSD_NOBTCFI,
            PT_OPENBSD_SYSCALLS,
            0,
        ];
        let mut v = image.to_vec();
        let phnum = usize::from(u16::from_ne_bytes([v[56], v[57]])) as u64;
        for _ in 0..=rng.below(4) {
            let i = rng.below(phnum) as usize;
            match rng.below(16) {
                // offset, vaddr, paddr, filesz, memsz or align of a program header
                0..=6 => {
                    let at = EH + i * PH + 8 + rng.below(6) as usize * 8;
                    let old = read_u64(&v, at);
                    let new = edge(rng, old, image.len() as u64);
                    v[at..at + 8].copy_from_slice(&new.to_ne_bytes());
                }
                7 | 8 => {
                    let ty = TYPES[rng.below(TYPES.len() as u64) as usize];
                    v[EH + i * PH..][..4].copy_from_slice(&ty.to_ne_bytes());
                }
                9 => v[EH + i * PH + 4] = rng.below(8) as u8,
                10 => v[56] = rng.below(40) as u8,
                11 => {
                    let phoff = edge(rng, EH as u64, image.len() as u64);
                    v[32..40].copy_from_slice(&phoff.to_ne_bytes());
                }
                12 | 13 => {
                    let at = NOTES + rng.below(0x240) as usize;
                    v[at] = rng.byte();
                }
                14 => {
                    let at = rng.below(EH as u64) as usize;
                    v[at] ^= 1 << rng.below(8);
                }
                _ => {
                    let at = rng.below(v.len() as u64) as usize;
                    v[at] = rng.byte();
                }
            }
        }
        if rng.one_in(8) {
            v.truncate(rng.below(image.len() as u64) as usize);
        }
        v
    }

    /// The 64-bit word at `at`.
    fn read_u64(v: &[u8], at: usize) -> u64 {
        let mut w = [0u8; 8];
        w.copy_from_slice(&v[at..at + 8]);
        u64::from_ne_bytes(w)
    }

    /// A value a check may have forgotten: next to 0, a page, the file's length, the end of
    /// the address space or 2^64, near `old`, or any.
    fn edge(rng: &mut Rng, old: u64, len: u64) -> u64 {
        let near = match rng.below(9) {
            0 => 0,
            1 => PAGE_SIZE as u64,
            2 => len,
            3 => VM_MAXUSER_ADDRESS as u64,
            4 => 1 << 63,
            5 => ELF_RANDOMIZE_LIMIT as u64,
            6 => 1 << rng.below(64),
            7 => return rng.next_u64(),
            _ => old,
        };
        near.wrapping_add(rng.below(17)).wrapping_sub(8)
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // The loader over files of the kernel's test file system: the header's checks, the notes,
    // the pin table, the vmcmds of a static, a dynamic and a fixed program, seeded mutations
    // of them, and OpenBSD's own static PIE programs when `just userland` has built them. The
    // interpreter's load over a real address space too.

    use std::path::PathBuf as HostPath;
    use std::vec::Vec;
    use std::{assert, assert_eq, eprintln, fs, vec};

    use hal::arch::current::param::PAGE_MASK;
    use hal::arch::current::vmparam::MAXDSIZ;
    use sysdefs::proc::exec_elf::ELF_AUX_WORDS;
    use sysdefs::proc::syscall::{SYS_exit, SYS_getentropy, SYS_mmap, SYS_write};
    use sysdefs::vm::mman::{MADV_NORMAL, MAP_INHERIT_COPY};

    use super::testelf::{Image, Rng, dynamic_pie, fixed, mutate, note, pairs, phdr, static_pie};
    use super::*;
    use crate::fs::testfs::{self, F, TestGlue, UBUF, set_contents};
    use crate::proc::exec::testexec::{Fx, nid, package};
    use crate::proc::exec::{check_exec, map_image};
    use crate::vm::fault::{VM_FAULT_INVALID, uvm_fault};
    use crate::vm::map::{uvm_map_protect, uvm_mapanon, uvm_unmap, uvmspace_exec};
    use crate::vm::types::{UVM_FLAG_COPYONW, uvm_mapflag};
    use crate::vm::unix::sys_obreak;
    use sysdefs::proc::resource::RLIMIT_STACK;

    type T = Thread<TestGlue>;

    /// The format's check of `bytes`.
    fn check(p: &'static T, bytes: &[u8]) -> (Result<(), Errno>, ExecPackage<'static, TestGlue>) {
        let mut pack = package(p, bytes);
        let error = exec_elf_makecmds(p, &mut pack);
        (error, pack)
    }

    /// A command as the tests compare it.
    #[derive(Debug, PartialEq, Eq)]
    struct Cmd(&'static str, usize, usize, usize, VmProt, u32);

    /// The package's commands, but the stack's two.
    fn cmds(pack: &ExecPackage<'_, TestGlue>) -> Vec<Cmd> {
        let n = pack.ep_vmcmds.len().saturating_sub(2);
        let name = |c: &Vmcmd<TestGlue>| match c {
            Vmcmd::MapPagedvn(_) => "paged",
            Vmcmd::MapReadvn(_) => "read",
            Vmcmd::MapZero => "zero",
            Vmcmd::Randomize => "random",
            Vmcmd::Mutable => "mutable",
        };
        pack.ep_vmcmds
            .iter()
            .take(n)
            .map(|c| {
                Cmd(
                    name(&c.ev_proc),
                    c.ev_addr,
                    c.ev_len,
                    c.ev_offset,
                    c.ev_prot,
                    c.ev_flags,
                )
            })
            .collect()
    }

    /// The note of bytes `n` with its name's bytes cut to `cut`.
    fn named(n: &[u8], cut: usize) -> bool {
        let np: ElfNote = pod::at(n, 0).unwrap();
        let body = &n[size_of::<ElfNote>()..];
        elf_os_pt_note_name(&np, &body[..cut.min(body.len())])
    }

    #[test]
    fn note_name_knows_openbsd() {
        assert!(named(&note(b"OpenBSD\0", 1, &[0; 4]), 8));
        assert!(named(&note(b"OpenBSD\0", NT_OPENBSD_PROF, &[]), 8));
    }

    /// Decision 48: "EmiBSD" is the same note as "OpenBSD", profiling flag included.
    #[test]
    fn note_name_knows_emibsd() {
        assert!(named(&note(b"EmiBSD\0", 1, &[0; 4]), 8));
        assert!(named(&note(b"EmiBSD\0", NT_OPENBSD_PROF, &[]), 8));
    }

    /// A name cut short by the body is refused, never read past.
    #[test]
    fn note_name_refuses_a_short_body() {
        let n = note(b"EmiBSD\0", 1, &[]);
        for cut in [5, 6, 0] {
            assert!(!named(&n, cut), "{cut} bytes of the name");
        }
    }

    #[test]
    fn note_name_refuses_others() {
        for name in [
            &b"GNU\0"[..],
            b"OpenBSE\0",
            b"OpenBSD",
            b"OpenBSDx\0",
            b"EmiBSE\0",
            b"EmiBSD",
            b"EmiBSDx\0",
            b"emibsd\0",
        ] {
            assert!(!named(&note(name, 1, &[0; 4]), usize::MAX), "{name:?}");
        }
    }

    /// Row 641: a note whose padding is not zeros is still the system's, as in the C.
    #[test]
    fn a_note_s_padding_is_not_looked_at() {
        let mut n = note(b"OpenBSD\0\0", 1, &[1]);
        let len = n.len();
        n[size_of::<ElfNote>() + 9..][..3].fill(0xff);
        n[len - 3..].fill(0xff);
        assert!(named(&n, usize::MAX));
        assert_eq!(Notes(&n).count(), 1);
    }

    /// The program headers `phs` as a table.
    fn table(phs: &[ElfPhdr]) -> Phdrs {
        Phdrs(MArray::new(M_TEMP, M_WAITOK, phs.len(), |i| phs[i]).unwrap())
    }

    /// Decision 48 end to end: `elf_os_pt_note`'s verdict and `EXEC_PROFILE` for an
    /// "EmiBSD" note, an "OpenBSD" one, and a note the kernel does not know.
    #[test]
    fn pt_note_verdict_by_name() {
        let fx = Fx::new();
        let cases: [(&[u8], u32, Result<(), Errno>, bool); 4] = [
            (b"EmiBSD\0", NT_OPENBSD_PROF, Ok(()), true),
            (b"EmiBSD\0", 1, Ok(()), false),
            (b"OpenBSD\0", 1, Ok(()), false),
            (b"GNU\0", 1, Err(Errno::ENOEXEC), false),
        ];
        for (name, ty, verdict, profiled) in cases {
            let image = note(name, ty, &[0; 4]);
            let mut pack = package(fx.p, &image);
            let vp = pack.file().unwrap();
            let ph = table(&[phdr(PT_NOTE, PF_R, 0, image.len(), 4)]);
            assert_eq!(
                elf_os_pt_note(fx.p, &mut pack, vp, &ph),
                verdict,
                "{name:?}"
            );
            assert_eq!(pack.ep_flags & EXEC_PROFILE != 0, profiled, "{name:?}");
        }
    }

    /// The segments that are flags, whatever the notes say; a note segment over 1,024 bytes
    /// is not looked at, one that cannot be read ends the search.
    #[test]
    fn the_note_segments_and_the_flag_segments() {
        let fx = Fx::new();
        let ours = note(b"OpenBSD\0", 1, &[0; 4]);
        let mut image = vec![0u8; 0x800];
        image[..ours.len()].copy_from_slice(&ours);
        let notes = |at, len| phdr(PT_NOTE, PF_R, at, len, 4);
        let wx = phdr(PT_OPENBSD_WXNEEDED, 0, 0, 0, 0);
        let btcfi = phdr(PT_OPENBSD_NOBTCFI, 0, 0, 0, 0);
        let refused = Err(Errno::ENOEXEC);
        let both = EXEC_WXNEEDED | EXEC_NOBTCFI;
        for (phs, verdict, flags) in [
            (vec![notes(0, ours.len()), wx, btcfi], Ok(()), both),
            (vec![wx], refused, EXEC_WXNEEDED),
            (vec![notes(0, 1024)], Ok(()), 0),
            (vec![notes(0, 1025)], refused, 0),
            (
                vec![notes(0x7f0, 0x40), wx, notes(0, ours.len())],
                refused,
                0,
            ),
            (vec![], refused, 0),
        ] {
            let mut pack = package(fx.p, &image);
            let vp = pack.file().unwrap();
            let n = phs.len();
            let ph = table(&phs);
            let got = elf_os_pt_note(fx.p, &mut pack, vp, &ph);
            assert_eq!((got, pack.ep_flags), (verdict, flags), "{n} headers");
        }
    }

    /// P3: any 1,024 bytes: the walk ends, and every note it gives lies in them, one after
    /// the other.
    #[test]
    fn the_notes_walk_ends_inside_the_segment() {
        let mut rng = Rng(0x0e1f);
        let mut seen = 0;
        for _ in 0..20_000 {
            let len = rng.below(1025) as usize;
            let mut b = rng.bytes(len);
            // most random sizes are huge: plant small ones, and ones that wrap 32 bits
            let mut at = 0;
            while at + 12 <= len && !rng.one_in(6) {
                let sizes = [rng.below(40) as u32, rng.below(40) as u32];
                b[at..at + 4].copy_from_slice(&sizes[0].to_ne_bytes());
                b[at + 4..at + 8].copy_from_slice(&sizes[1].to_ne_bytes());
                at += 12 + elfround(sizes[0] as usize) + elfround(sizes[1] as usize);
            }
            if len >= 8 && rng.one_in(4) {
                b[4..8].copy_from_slice(&(u32::MAX - rng.below(4) as u32).to_ne_bytes());
            }
            let start = b.as_ptr().addr();
            let mut end = 0;
            for (np, name) in Notes(&b) {
                let from = name.as_ptr().addr() - start;
                assert!(from >= end + size_of::<ElfNote>());
                assert_eq!(name.len(), elfround(np.namesz as usize));
                end = from + name.len() + elfround(np.descsz as usize);
                assert!(end <= len);
                let _ = elf_os_pt_note_name(&np, name);
                seen += 1;
            }
        }
        assert!(seen > 20_000, "{seen} notes");
    }

    #[test]
    fn adjustpins_rebases_offsets_only() {
        let _fx = Fx::new();
        let pins = [0u32, 0x1010, u32::MAX, 0x1020];
        let pins = MArray::new(M_PINSYSCALL, M_WAITOK, 4, |i| pins[i]).unwrap();
        let t = elf_adjustpins(0x10_0000, 0x2000, pins, 0x1000);
        assert_eq!(t.pins.as_deref(), Some(&[0, 0x10, u32::MAX, 0x20][..]));
        assert_eq!((t.start, t.end), (0x10_1000, 0x10_2000));
    }

    /// The table of the `PT_OPENBSD_SYSCALLS` segment of bytes `image` for `len` bytes of text.
    fn pintable(p: &'static T, image: &[u8], is_ldso: bool, len: usize) -> Option<Vec<u32>> {
        let pack = package(p, image);
        let ph = phdr(PT_OPENBSD_SYSCALLS, PF_R, 0, image.len(), 4);
        elf_read_pintable(p, pack.file().unwrap(), &ph, is_ldso, len).map(|t| t.to_vec())
    }

    #[test]
    fn pintable_records_sites_duplicates_and_kbind() {
        let fx = Fx::new();
        let image = pairs(&[(0x100, 1), (0x200, 4), (0x300, 4), (0x40, 3)]);
        assert_eq!(
            pintable(fx.p, &image, false, 0x1000),
            Some(vec![0, 0x100, 0, 0x40, u32::MAX])
        );
        // ld.so's table always allows kbind(2) from anywhere.
        let t = pintable(fx.p, &image, true, 0x1000).unwrap();
        assert_eq!(t.len(), SYS_kbind as usize + 1);
        assert_eq!(t[SYS_kbind as usize], u32::MAX);
    }

    #[test]
    fn pintable_refuses_bad_tables() {
        let fx = Fx::new();
        // system call 0, a number past the table, an offset past the text, a ragged size
        for image in [
            pairs(&[(0x10, 0)]),
            pairs(&[(0x10, SYS_MAXSYSCALL as u32)]),
            pairs(&[(0x1001, 1)]),
            vec![0u8; 12],
        ] {
            assert_eq!(pintable(fx.p, &image, false, 0x1000), None);
        }
    }

    /// P5: random tables against the C's two loops: refused for a number or an offset out of
    /// bounds, else one slot a system call up to the largest one named, never more than
    /// `SYS_MAXSYSCALL`; a table too large, or past the file's end, is none.
    #[test]
    fn pintable_stays_inside_its_bounds() {
        let fx = Fx::new();
        let mut rng = Rng(0x9145);
        let (mut good, mut bad) = (0, 0);
        for _ in 0..4_000 {
            let wild = rng.one_in(3);
            let len = rng.below(0x4000) as usize;
            let n = rng.below(40) as usize;
            let entries: Vec<(u32, u32)> = (0..n)
                .map(|_| {
                    let any = wild && rng.one_in(8);
                    let offset = if any {
                        rng.next_u64()
                    } else {
                        rng.below(len as u64 + 1)
                    };
                    let sysno = if any {
                        rng.below(1024)
                    } else {
                        1 + rng.below(330)
                    };
                    (offset as u32, sysno as u32)
                })
                .collect();
            let is_ldso = rng.one_in(2);
            let fits =
                |&(o, s): &(u32, u32)| s != 0 && (s as usize) < SYS_MAXSYSCALL && o as usize <= len;
            let want = entries.iter().all(fits).then(|| {
                let kbind = SYS_kbind as usize;
                let top = entries.iter().map(|e| e.1 as usize).max().unwrap_or(0);
                let mut t = vec![0u32; top.max(if is_ldso { kbind } else { 0 }) + 1];
                for &(o, s) in &entries {
                    let slot = &mut t[s as usize];
                    *slot = if *slot != 0 { u32::MAX } else { o };
                }
                if is_ldso {
                    t[kbind] = u32::MAX;
                }
                t
            });
            if want.is_some() {
                good += 1;
            } else {
                bad += 1;
            }
            assert_eq!(pintable(fx.p, &pairs(&entries), is_ldso, len), want);
        }
        assert!(good > 1_000 && bad > 300, "{good} good, {bad} bad");

        let most = SYS_MAXSYSCALL * 2;
        assert!(pintable(fx.p, &pairs(&vec![(1, 1); most]), false, 16).is_some());
        assert!(pintable(fx.p, &pairs(&vec![(1, 1); most + 1]), false, 16).is_none());
        let pack = package(fx.p, &[0; 16]);
        let past = phdr(PT_OPENBSD_SYSCALLS, PF_R, 8, 16, 4);
        assert!(elf_read_pintable(fx.p, pack.file().unwrap(), &past, false, 16).is_none());
    }

    #[test]
    fn read_from_the_file_is_bounded() {
        let fx = Fx::new();
        let pack = package(fx.p, &[1, 2, 3, 4]);
        let vp = pack.file().unwrap();
        let mut buf = [0u8; 2];
        assert_eq!(read_at(fx.p, vp, 2, &mut buf), Ok(()));
        assert_eq!(buf, [3, 4]);
        for off in [3, 4, 1 << 40] {
            assert_eq!(read_at(fx.p, vp, off, &mut buf), Err(Errno::ENOEXEC));
        }
        // vn_rdwr's: a negative offset
        assert_eq!(read_at(fx.p, vp, 1 << 63, &mut buf), Err(Errno::EINVAL));
    }

    #[test]
    fn auxv_layout() {
        // twelve 16-byte entries, 24 stack words, au_id then four zero bytes then au_v
        assert_eq!(ELF_AUX_WORDS * size_of::<usize>(), ELF_AUX_ENTRIES * 16);
        let mut a = AuxInfo::default();
        a.au_id = AUX_openbsd_timekeep;
        a.au_v = 0x1122_3344_5566_7788;
        let b = hal::user::bytes_of(core::slice::from_ref(&a));
        assert_eq!(&b[0..4], &4000i32.to_ne_bytes());
        assert_eq!(&b[4..8], &[0, 0, 0, 0]);
        assert_eq!(&b[8..16], &0x1122_3344_5566_7788u64.to_ne_bytes());
    }

    /// Each member of the header the C checks, one at a time.
    #[test]
    fn a_header_of_another_system_is_refused() {
        let good = static_pie().bytes();
        let eh = |b: &[u8]| pod::at::<ElfEhdr>(b, 0).unwrap();
        assert_eq!(elf_check_header(&eh(&good)), Ok(()));
        for (at, byte) in [
            (0, 0x7e),       // the magic
            (EI_CLASS, 1),   // 32 bits
            (EI_DATA, 2),    // big endian
            (EI_VERSION, 0), // e_ident's version
            (18, 3),         // e_machine: a 386
            (20, 2),         // e_version
            (56, 33),        // e_phnum: more than ELF_MAX_VALID_PHDR
        ] {
            let mut b = good.clone();
            b[at] = byte;
            assert_eq!(elf_check_header(&eh(&b)), Err(Errno::ENOEXEC), "byte {at}");
        }
        let mut b = good;
        b[56] = ELF_MAX_VALID_PHDR as u8;
        assert_eq!(elf_check_header(&eh(&b)), Ok(()));
        // the kernel does not look at e_phentsize, as the C
        b[54] = 1;
        assert_eq!(elf_check_header(&eh(&b)), Ok(()));
    }

    const R: VmProt = PROT_READ;
    const RX: VmProt = PROT_READ | PROT_EXEC;
    const RW: VmProt = PROT_READ | PROT_WRITE;

    /// A static PIE: the commands of its three segments, the first at the random base and the
    /// others relative to it, the last page of the data read, not mapped, its bss zeroed; the
    /// random bytes and the ranges left mutable; the pin table over the text alone.
    #[test]
    fn a_static_pie_s_commands() {
        let fx = Fx::new();
        let (error, pack) = check(fx.p, &static_pie().bytes());
        assert_eq!(error, Ok(()));
        let base = pack.ep_interpaddr;
        assert!(base != 0 && base.is_multiple_of(PAGE_SIZE));
        let (im, rel) = (VMCMD_IMMUTABLE, VMCMD_RELATIVE | VMCMD_IMMUTABLE);
        assert_eq!(
            cmds(&pack),
            [
                Cmd("paged", base, 0x1000, 0, R, VMCMD_BASE | im),
                Cmd("paged", 0x1000, 0x1000, 0x1000, RX, rel),
                Cmd("read", 0x2000, 0x300, 0x2000, RW, rel),
                Cmd("zero", 0x3000, 0x2000, 0, RW, rel),
                Cmd("mutable", base + 0x2000, 0x200, 0, 0, 0),
                Cmd("random", base + 0x2100, 0x28, 0, 0, 0),
                Cmd("mutable", base + 0x2200, 0x100, 0, 0, 0),
            ]
        );
        assert_eq!((pack.ep_taddr, pack.ep_tsize), (base + 0x1000, 0x800));
        assert_eq!((pack.ep_daddr, pack.ep_dsize), (base + 0x2000, 0x2300));
        assert_eq!(pack.ep_entry, base + 0x1100);
        assert_eq!(pack.ep_entrymain, pack.ep_entry);
        assert_eq!(pack.ep_phdraddr, base + 0x40);
        assert_eq!(pack.ep_flags, 0);
        assert!(pack.ep_interp.is_none());
        let pin = &pack.ep_pin;
        assert_eq!((pin.start, pin.end), (base + 0x1000, base + 0x1800));
        let pins = pin.pins.as_deref().unwrap();
        assert_eq!(pins.len(), 198);
        assert_eq!((pins[1], pins[4], pins[197]), (0x10, 0x20, 0x30));
        assert_eq!(pins.iter().filter(|&&pin| pin != 0).count(), 3);
    }

    /// A dynamic program: its interpreter's name, no pin table of its own (even with a
    /// segment for one), otherwise the static one's commands.
    #[test]
    fn a_dynamic_pie_names_its_interpreter() {
        let fx = Fx::new();
        let mut image = dynamic_pie();
        let (_, st) = check(fx.p, &static_pie().bytes());
        let want = cmds(&st).len();
        for _ in 0..2 {
            let (error, pack) = check(fx.p, &image.bytes());
            assert_eq!(error, Ok(()));
            let interp = pack.ep_interp.as_ref().unwrap();
            assert_eq!(&interp[..testelf::LDSO.len()], testelf::LDSO);
            assert!(pack.ep_pin.pins.is_none());
            assert_eq!(cmds(&pack).len(), want);
            let pins = phdr(PT_OPENBSD_SYSCALLS, PF_R, testelf::PINS, 24, 4);
            image.phdrs.push(pins);
        }
    }

    /// A program linked at an address loads there, with no base command and no slide.
    #[test]
    fn a_fixed_program_loads_where_it_asks() {
        let fx = Fx::new();
        let at = 1usize << 30;
        let (error, pack) = check(fx.p, &fixed().bytes());
        assert_eq!(error, Ok(()));
        let im = VMCMD_IMMUTABLE;
        assert_eq!(
            cmds(&pack)[..4],
            [
                Cmd("paged", at, 0x1000, 0, R, im),
                Cmd("paged", at + 0x1000, 0x1000, 0x1000, RX, im),
                Cmd("read", at + 0x2000, 0x300, 0x2000, RW, im),
                Cmd("zero", at + 0x3000, 0x2000, 0, RW, im),
            ]
        );
        assert_eq!(pack.ep_entry, at + 0x1100);
        assert_eq!((pack.ep_interpaddr, pack.ep_phdraddr), (0, at + 0x40));
        // the window of the pins starts at the text and ends with it
        assert_eq!(pack.ep_pin.start, at + 0x1000);

        // Row 643: a program with no executable segment has no text: 0, where the C reads an
        // uninitialised address.
        let mut image = fixed();
        image.phdrs[2].p_flags = PF_R;
        let (error, pack) = check(fx.p, &image.bytes());
        assert_eq!(error, Ok(()));
        assert_eq!((pack.ep_taddr, pack.ep_tsize), (0, 0));
        // and one with nothing writable an empty data segment right behind its text
        let mut image = fixed();
        image.phdrs[3].p_flags = PF_R;
        let (error, pack) = check(fx.p, &image.bytes());
        assert_eq!(error, Ok(()));
        assert_eq!((pack.ep_daddr, pack.ep_dsize), (at + 0x2000, 0));
    }

    /// W^X and immutability by segment: a writable text is mapped without execution and left
    /// mutable; so is one marked mutable, and the read-only ones of a program with text
    /// relocations.
    #[test]
    fn a_segment_s_protection_and_mutability() {
        let fx = Fx::new();
        let flags_of = |image: &Image| -> Vec<(VmProt, u32)> {
            let (error, pack) = check(fx.p, &image.bytes());
            assert_eq!(error, Ok(()));
            let of = |c: &Cmd| (c.4, c.5 & (VMCMD_IMMUTABLE | VMCMD_TEXTREL));
            cmds(&pack)[..3].iter().map(of).collect()
        };
        const IM: u32 = VMCMD_IMMUTABLE;
        assert_eq!(flags_of(&static_pie()), [(R, IM), (RX, IM), (RW, IM)]);

        let mut wx = static_pie();
        wx.phdrs[3].p_flags = PF_R | PF_W | PF_X;
        assert_eq!(flags_of(&wx), [(R, IM), (RX, IM), (RW, 0)]);

        let mut marked = static_pie();
        marked.phdrs[2].p_flags |= PF_OPENBSD_MUTABLE;
        assert_eq!(flags_of(&marked), [(R, IM), (RX, 0), (RW, IM)]);

        let mut textrel = static_pie();
        textrel
            .parts
            .push((0x2050, DT_TEXTREL.to_ne_bytes().to_vec()));
        let t = VMCMD_TEXTREL;
        assert_eq!(flags_of(&textrel), [(R, t), (RX, t), (RW, IM | t)]);
        // a dynamic section past 64 KiB, or past the file, has no DT_TEXTREL
        textrel.ph(PT_DYNAMIC).p_filesz = 64 * 1024 + 1;
        assert_eq!(flags_of(&textrel), [(R, IM), (RX, IM), (RW, IM)]);
        textrel.ph(PT_DYNAMIC).p_filesz = 0x1000;
        assert_eq!(flags_of(&textrel), [(R, IM), (RX, IM), (RW, IM)]);
    }

    /// What a crafted program is refused for, and with what.
    #[test]
    fn a_malformed_program_is_refused() {
        use Errno::{EINVAL, ENOEXEC, ENOMEM};
        type Change = fn(&mut Image);
        let fx = Fx::new();
        let cases: [(&str, Change, Errno); 17] = [
            ("e_type", |i| i.e_type = 1, ENOEXEC),
            ("no phdr", |i| i.ph(PT_PHDR).p_type = 0, EINVAL),
            ("base not at 0", |i| i.ph(PT_LOAD).p_vaddr = 0x1000, EINVAL),
            ("p_align", |i| i.ph(PT_LOAD).p_align = 0x1800, EINVAL),
            ("any p_align", |i| i.ph(PT_GNU_RELRO).p_align = 3, EINVAL),
            (
                "filesz over memsz",
                |i| i.ph(PT_LOAD).p_filesz = 0x801,
                EINVAL,
            ),
            (
                "no memory",
                |i| (i.phdrs[1].p_filesz, i.phdrs[1].p_memsz) = (0, 0),
                EINVAL,
            ),
            ("no note", |i| i.ph(PT_NOTE).p_type = 0, ENOEXEC),
            ("shlib", |i| i.ph(PT_GNU_RELRO).p_type = PT_SHLIB, ENOEXEC),
            (
                "too much randomness",
                |i| i.ph(PT_OPENBSD_RANDOMIZE).p_memsz = ELF_RANDOMIZE_LIMIT as u64 + 1,
                ENOMEM,
            ),
            (
                "too much randomness in two",
                |i| {
                    i.ph(PT_OPENBSD_RANDOMIZE).p_memsz = ELF_RANDOMIZE_LIMIT as u64;
                    let more = phdr(PT_OPENBSD_RANDOMIZE, PF_R, 0x2100, 1, 1);
                    i.phdrs.push(more);
                },
                ENOMEM,
            ),
            (
                "no loads",
                |i| i.phdrs.retain(|p| p.p_type != PT_LOAD),
                EINVAL,
            ),
            (
                "the file ends in the headers",
                |i| i.phdrs[0].p_type = 0,
                EINVAL,
            ),
            (
                "an empty interpreter",
                |i| i.phdrs.push(phdr(PT_INTERP, PF_R, testelf::INTERP, 1, 1)),
                ENOEXEC,
            ),
            (
                "a long interpreter",
                |i| i.phdrs.push(phdr(PT_INTERP, PF_R, 0, MAXPATHLEN + 1, 1)),
                ENOEXEC,
            ),
            (
                "an interpreter with no NUL",
                |i| {
                    i.phdrs.push(phdr(PT_INTERP, PF_R, testelf::INTERP, 4, 1));
                    i.parts.push((testelf::INTERP, b"/lib".to_vec()));
                },
                ENOEXEC,
            ),
            (
                "an interpreter past the file",
                |i| i.phdrs.push(phdr(PT_INTERP, PF_R, 0x22ff, 2, 1)),
                ENOEXEC,
            ),
        ];
        for (what, change, error) in cases {
            let mut image = static_pie();
            change(&mut image);
            let (got, pack) = check(fx.p, &image.bytes());
            assert_eq!(got, Err(error), "{what}");
            assert!(
                pack.ep_vmcmds.is_empty() && pack.ep_interp.is_none(),
                "{what}"
            );
        }
        // a file that ends in its program headers, or in its ELF header
        let whole = static_pie().bytes();
        for len in [0, 10, 63, 64, 0x100] {
            assert_eq!(check(fx.p, &whole[..len]).0, Err(ENOEXEC), "{len} bytes");
        }
        assert_eq!(check(fx.p, &whole).0, Ok(()));
    }

    /// Row 642: the segments of a program whose base segment takes two commands (here one of
    /// the file and one of zeros) go to their distance from its start: the entry point is in
    /// the text, the data at `ep_daddr`.
    #[test]
    fn the_base_segment_s_first_command_is_the_base() {
        let fx = Fx::with_vm();
        let mut image = static_pie();
        image.phdrs.retain(|pp| match pp.p_type {
            PT_GNU_RELRO | PT_OPENBSD_RANDOMIZE | PT_OPENBSD_MUTABLE => false,
            _ => true,
        });
        image.phdrs[1].p_memsz = 0x4800;
        image.phdrs[2].p_vaddr = 0x5000;
        image.phdrs[3].p_vaddr = 0x6000;
        // no byte of the file to copy to the host's few user pages
        image.phdrs[3].p_filesz = 0;
        image.e_entry = 0x5100;
        fx.limit(RLIMIT_STACK, 0x20_0000);
        set_contents(F, &image.bytes());
        let mut nd = nid(fx.p, b"/f");
        let mut pack = ExecPackage::new(b"/f").unwrap();
        crate::proc::exec::check_exec(fx.p, &mut pack, &mut nd).unwrap();
        let base = pack.ep_interpaddr;
        let marks: Vec<_> = cmds(&pack)
            .iter()
            .map(|c| (c.0, c.1, c.5 & (VMCMD_BASE | VMCMD_RELATIVE)))
            .collect();
        assert_eq!(
            marks,
            [
                ("paged", base, VMCMD_BASE),
                ("zero", base + 0x1000, 0),
                ("paged", 0x5000, VMCMD_RELATIVE),
                ("zero", 0x6000, VMCMD_RELATIVE),
            ]
        );
        assert_eq!(exec_process_vmcmds(fx.p, &mut pack.ep_vmcmds), Ok(()));
        let g = fx.vm().vm_map.lock_read();
        let prot = |at: usize| g.lookup(at).map(|e| (e.start(), e.protection()));
        assert_eq!(pack.ep_entry, base + 0x5100);
        assert_eq!(prot(pack.ep_entry), Some((base + 0x5000, RX)));
        assert_eq!(pack.ep_daddr, base + 0x6000);
        assert_eq!(prot(pack.ep_daddr), Some((base + 0x6000, RW)));
        assert_eq!(prot(base + 0x4000).map(|(_, prot)| prot), Some(R));
    }

    /// Row 646: a base segment whose size wraps to nothing leaves no command, so the segments
    /// that count from it have no base. The C's checks let the program through (the next data
    /// segment writes the size over) and it stops there; here the exec fails.
    #[test]
    fn a_base_segment_that_maps_nothing_is_refused() {
        let fx = Fx::with_vm();
        let mut image = static_pie();
        let base = &mut image.phdrs[1];
        base.p_flags = PF_R | PF_W;
        (base.p_filesz, base.p_memsz) = (0, u64::MAX - 1);
        let (error, mut pack) = check(fx.p, &image.bytes());
        assert_eq!(error, Ok(()));
        assert_eq!(pack.ep_dsize, 0x4300);
        assert_eq!(
            cmds(&pack)[0].5 & (VMCMD_BASE | VMCMD_RELATIVE),
            VMCMD_RELATIVE
        );
        assert_eq!(
            exec_process_vmcmds(fx.p, &mut pack.ep_vmcmds),
            Err(Errno::ENOEXEC)
        );
    }

    /// P1: 10,000 mutations of the three programs, and random bytes behind a good header:
    /// always an answer, one of the four errors the C has, nothing kept after one, and (a
    /// debug build) no overflow.
    #[test]
    fn mutated_programs_are_answered() {
        let fx = Fx::new();
        let mut rng = Rng(0xe1f);
        let images: Vec<Vec<u8>> = userland_binaries()
            .into_iter()
            .map(|(_, bytes)| bytes)
            .chain([static_pie(), dynamic_pie(), fixed()].map(|i| i.bytes()))
            .collect();
        let held =
            [M_TEMP, crate::proc::exec::M_EXEC, M_PINSYSCALL].map(crate::testutil::malloc_out);
        let (mut ok, mut refused) = (0, 0);
        for i in 0..10_000 {
            let bytes = if i % 20 == 0 {
                let mut b = rng.bytes(0x400);
                let header = static_pie().bytes();
                b[..64].copy_from_slice(&header[..64]);
                b[56] = rng.below(16) as u8;
                b
            } else {
                // the last three are small; a real program is a case in eight
                let real = images.len() - 3;
                let at = match rng.one_in(8) && real > 0 {
                    true => rng.below(real as u64) as usize,
                    false => real + rng.below(3) as usize,
                };
                mutate(&mut rng, &images[at])
            };
            let (got, pack) = check(fx.p, &bytes);
            match got {
                Ok(()) => {
                    ok += 1;
                    assert!(pack.ep_vmcmds.len() >= 2);
                }
                Err(Errno::ENOEXEC | Errno::EINVAL | Errno::ENOMEM | Errno::ETXTBSY) => {
                    refused += 1;
                    assert!(pack.ep_vmcmds.is_empty() && pack.ep_interp.is_none());
                }
                Err(e) => std::panic!("case {i}: {e:?}"),
            }
        }
        assert!(
            ok > 2_000 && refused > 2_000,
            "{ok} loaded, {refused} refused"
        );
        assert_eq!(
            [M_TEMP, crate::proc::exec::M_EXEC, M_PINSYSCALL].map(crate::testutil::malloc_out),
            held
        );
    }

    /// OpenBSD's static PIE programs, when `just userland` built them for this machine.
    fn userland_binaries() -> Vec<(HostPath, Vec<u8>)> {
        let arch = if cfg!(target_arch = "aarch64") {
            "arm64"
        } else {
            "amd64"
        };
        let root = HostPath::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/userland")
            .join(arch)
            .join("root");
        let mut out = Vec::new();
        for name in ["sbin/init", "bin/ksh", "bin/echo", "bin/ls"] {
            let path = root.join(name);
            if let Ok(bytes) = fs::read(&path) {
                out.push((path, bytes));
            }
        }
        if out.is_empty() {
            eprintln!("exec_elf tests: no target/userland/{arch} binaries; run `just userland`");
        }
        out
    }

    #[test]
    fn userland_static_pie_headers() {
        let fx = Fx::new();
        for (path, image) in userland_binaries() {
            let mut pack = package(fx.p, &image);
            let vp = pack.file().unwrap();
            let eh: ElfEhdr = pod::at(pack.hdr(), 0).unwrap();
            assert_eq!(elf_check_header(&eh), Ok(()), "{}", path.display());
            assert_eq!(eh.e_type, ET_DYN, "{}: static PIE", path.display());

            let ph = Phdrs::read(fx.p, vp, &eh).unwrap();
            let has = |t: u32| ph.iter().any(|pp| pp.p_type == t);
            assert!(!has(PT_INTERP), "{}: no ld.so", path.display());
            for t in [
                PT_PHDR,
                PT_OPENBSD_SYSCALLS,
                PT_OPENBSD_RANDOMIZE,
                PT_GNU_RELRO,
            ] {
                assert!(has(t), "{}: {t:#x}", path.display());
            }
            assert_eq!(
                ph.loads().next().map(|pp| pp.p_vaddr),
                Some(0),
                "PIE base segment at 0"
            );
            // the OpenBSD note, as exec_elf_makecmds insists
            assert_eq!(elf_os_pt_note(fx.p, &mut pack, vp, &ph), Ok(()));
        }
    }

    #[test]
    fn userland_pie_load_and_pins() {
        let fx = Fx::new();
        for (path, image) in userland_binaries() {
            let path = path.display();
            let (error, pack) = check(fx.p, &image);
            assert_eq!(error, Ok(()), "{path}");
            // the first command maps the base segment at the base, the rest are relative,
            // file-backed commands are page aligned in the file
            let base = pack.ep_interpaddr;
            let cmds = cmds(&pack);
            assert_eq!(cmds[0].1, base);
            assert!(cmds[0].5 & VMCMD_BASE != 0);
            for c in &cmds[1..] {
                match c.0 {
                    "mutable" | "random" => assert!(c.1 >= base),
                    _ => assert!(c.5 & VMCMD_RELATIVE != 0, "{path}"),
                }
                if c.0 == "paged" {
                    assert_eq!((c.1 | c.2 | c.3) & (PAGE_SIZE - 1), 0);
                }
            }
            // the pin table over the text: libc's startup and exit are pinned; every pinned
            // site lies in the text
            let pin = &pack.ep_pin;
            assert_eq!(pin.start, pack.ep_taddr);
            assert_eq!(pin.end, pack.ep_taddr + pack.ep_tsize);
            let t = pin.pins.as_deref().unwrap();
            assert!(t.len() > SYS_write as usize, "{path}: {} pins", t.len());
            for sysno in [SYS_exit, SYS_mmap, SYS_getentropy] {
                assert!(t[sysno as usize] != 0, "{path}: syscall {sysno} pinned");
            }
            let inside = |&pin: &u32| pin == 0 || pin == u32::MAX || (pin as usize) < pack.ep_tsize;
            assert!(t.iter().all(inside), "{path}: a pin outside the text");
        }
    }

    /// `image` with bss alone for data and no segment that writes to it: no byte of the file
    /// to copy to the host's few user pages.
    fn no_copy(mut image: Image) -> Image {
        image.phdrs.retain(|pp| {
            !matches!(
                pp.p_type,
                PT_DYNAMIC | PT_GNU_RELRO | PT_OPENBSD_RANDOMIZE | PT_OPENBSD_MUTABLE
            )
        });
        let data = image.phdrs.iter_mut().find(|pp| pp.p_flags & PF_W != 0);
        let data = data.unwrap();
        (data.p_offset, data.p_filesz) = (0x2000, 0);
        image
    }

    /// An `ld.so`: read-only data at 0, text at `0x1000`, bss alone at `0x2000`.
    fn ldso() -> Image {
        no_copy(static_pie())
    }

    /// A segment to load of `image` moved, or grown, to an edge: whole pages from 0, a file's
    /// or a program's usual numbers, the end of the user's addresses, 2^63 or 2^64, as often
    /// as not with the same few bytes more in the file and in memory.
    fn move_a_segment(rng: &mut Rng, image: &mut Image) {
        const PAGE: u64 = PAGE_SIZE as u64;
        let mut edge = || {
            let at = match rng.below(6) {
                0 => 0,
                1 => 1 << 63,
                2 => VM_MAXUSER_ADDRESS as u64,
                3 => 1 << (12 + rng.below(52)),
                _ => 0x4000,
            };
            at.wrapping_add(rng.below(9) * PAGE).wrapping_sub(4 * PAGE)
        };
        let (a, b) = (edge(), edge());
        let inside = if rng.one_in(2) { rng.below(PAGE) } else { 0 };
        let loads: Vec<usize> = (0..image.phdrs.len())
            .filter(|&i| image.phdrs[i].p_type == PT_LOAD)
            .collect();
        let pp = &mut image.phdrs[loads[rng.below(loads.len() as u64) as usize]];
        match rng.below(5) {
            0 => pp.p_offset = a,
            1 => pp.p_vaddr = a,
            2 => (pp.p_filesz, pp.p_memsz) = (a.min(b), a.max(b)),
            3 => (pp.p_filesz, pp.p_memsz) = (a, a),
            _ => pp.p_memsz = a,
        }
        pp.p_offset = pp.p_offset.wrapping_add(inside);
        pp.p_vaddr = pp.p_vaddr.wrapping_add(inside);
        if rng.one_in(6) {
            pp.p_align = [0, 1, PAGE, 1 << 21][rng.below(4) as usize];
        }
    }

    /// The process's address space after an exec, whole or not: its mappings are whole pages
    /// of the user's addresses, and each can be faulted in, protected and unmapped in part,
    /// room found beside them and `break(2)` called, whatever the answers.
    fn use_the_space(fx: &Fx, rng: &mut Rng) -> usize {
        let vm = fx.vm();
        let map = &vm.vm_map;
        let used: Vec<(usize, usize)> = {
            let g = map.lock_read();
            let used = g.state().addr.iter().filter(|e| e.start() < e.end());
            used.map(|e| (e.start(), e.end())).collect()
        };
        for &(start, end) in &used {
            assert_eq!((start | end) & PAGE_MASK, 0, "{start:#x}-{end:#x}");
            assert!(start >= VM_MIN_ADDRESS && end <= VM_MAXUSER_ADDRESS);
            let middle = trunc_page(start + (end - start) / 2);
            for va in [start, middle, end - 1] {
                for access in [PROT_READ, PROT_WRITE, PROT_EXEC] {
                    let _ = uvm_fault(map, va, VM_FAULT_INVALID, access, None);
                }
            }
            let _ = uvm_map_protect(fx.p, map, middle, end, R, 0, false, true);
            uvm_unmap(map, start, middle.max(start + PAGE_SIZE));
        }
        for size in [PAGE_SIZE, 1 << 62, 0usize.wrapping_sub(2 * PAGE_SIZE)] {
            let flags = uvm_mapflag(R, RW, MAP_INHERIT_COPY, MADV_NORMAL, UVM_FLAG_COPYONW);
            let mut addr = 0;
            let got = uvm_mapanon(map, &mut addr, size, 0, flags);
            assert_eq!(got.is_ok(), size == PAGE_SIZE, "{size:#x}: {got:?}");
        }
        let brk = vm.vm_daddr.load(Ordering::Relaxed);
        let _ = sys_obreak(fx.p, vm, brk.wrapping_add(rng.below(1 << 20) as usize));
        let _ = sys_obreak(fx.p, vm, usize::MAX);
        used.len()
    }

    /// P1 with the vmcmds run, by the code `execve` runs them with: 60,000 programs and
    /// interpreters whose segments lie at the edges of what 64 bits hold. Each is refused, or
    /// maps whole pages, or stops with an error where the process would be killed; what is
    /// mapped then works, and no sum of the map's or the fault handler's stops a kernel with
    /// overflow checks.
    #[test]
    fn mutated_programs_run_their_commands() {
        let fx = Fx::with_vm();
        fx.limits(&[
            (RLIMIT_STACK, 8 << 20),
            (sysdefs::proc::resource::RLIMIT_DATA, MAXDSIZ as u64),
        ]);
        let mut rng = Rng(0x9b);
        let images = [ldso(), no_copy(dynamic_pie()), no_copy(fixed())];
        let (mut whole, mut stopped, mut refused, mut mappings) = ([0; 2], 0, 0, 0);
        for i in 0..60_000 {
            let mut image = images[rng.below(3) as usize].clone();
            for _ in 0..=rng.below(2) {
                move_a_segment(&mut rng, &mut image);
            }
            let mut bytes = image.bytes();
            if rng.one_in(4) {
                bytes = mutate(&mut rng, &bytes);
            }
            set_contents(F, &bytes);
            let vm = fx.vm();
            assert!(uvmspace_exec(vm, VM_MIN_ADDRESS, VM_MAXUSER_ADDRESS).is_none());
            let mut pack = ExecPackage::new(b"/f").unwrap();
            let interpreter = i % 2 == 1;
            let error = if interpreter {
                pack.ep_daddr = 0x2000_0000;
                vm.vm_daddr.store(pack.ep_daddr, Ordering::Relaxed);
                elf_load_file(fx.p, b"/f", &mut pack)
            } else {
                check_exec(fx.p, &mut pack, &mut nid(fx.p, b"/f"))
            };
            if error.is_err() {
                refused += 1;
                continue;
            }
            match map_image(fx.p, vm, &mut pack) {
                Ok(()) => whole[usize::from(interpreter)] += 1,
                Err(_) => stopped += 1,
            }
            mappings += use_the_space(&fx, &mut rng);
        }
        assert!(
            whole[0] > 3_000 && whole[1] > 1_000 && stopped > 5_000,
            "{whole:?} mapped whole, {stopped} stopped, {refused} refused"
        );
        assert!(mappings > 20_000, "{mappings} mappings");
    }

    /// The interpreter loaded: placed page aligned in the address space with its segments'
    /// distances kept, the package's entry point its own, its pin table the process's in
    /// place of what it had, the program's attributes untouched and no close of a file nothing
    /// opened (row 644).
    #[test]
    fn the_interpreter_is_placed_and_entered() {
        let fx = Fx::with_vm();
        let pins = crate::testutil::malloc_out(M_PINSYSCALL);
        let own = MArray::new(M_PINSYSCALL, M_WAITOK, 330, |_| 7u32).unwrap();
        let before = PinTable {
            start: 1,
            end: 2,
            pins: Some(own),
        };
        drop(fx.p.process().ps_pin.replace(before));
        set_contents(F, &ldso().bytes());
        let _ = testfs::last_close();
        let counts = testfs::usecounts();

        let mut pack = ExecPackage::new(b"/a").unwrap();
        pack.ep_vap.va_mode = 0o4711;
        pack.ep_vap.va_uid = 42;
        assert_eq!(elf_load_file(fx.p, b"/f", &mut pack), Ok(()));
        let pos = pack.ep_interpaddr;
        assert!(pos != 0 && pos.is_multiple_of(PAGE_SIZE));
        assert_eq!(pack.ep_entry, pos + 0x1100);
        assert_eq!((pack.ep_vap.va_mode, pack.ep_vap.va_uid), (0o4711, 42));
        assert_eq!(testfs::last_close(), None);
        assert!(!testfs::any_locked());
        let got: Vec<_> = pack
            .ep_vmcmds
            .iter()
            .map(|c| (c.ev_addr, c.ev_flags & (VMCMD_BASE | VMCMD_RELATIVE)))
            .collect();
        assert_eq!(
            got,
            [
                (pos, VMCMD_BASE),
                (0x1000, VMCMD_RELATIVE),
                (0x2000, VMCMD_RELATIVE)
            ]
        );
        {
            let pin = fx.p.process().ps_pin.read();
            // `len` is the text's end from the base, as the C's
            assert_eq!((pin.start, pin.end), (pos + 0x1000, pos + 0x1800));
            assert_eq!(pin.pins.as_deref().map(<[u32]>::len), Some(198));
        }
        assert_eq!(
            crate::testutil::malloc_out(M_PINSYSCALL) - pins,
            198 * 4,
            "one table"
        );
        drop(pack);
        assert_eq!(testfs::usecounts(), counts);
        drop(fx.p.process().ps_pin.replace(PinTable::NONE));
        assert_eq!(crate::testutil::malloc_out(M_PINSYSCALL), pins);
    }

    /// What an interpreter is refused for; its commands are the caller's to kill
    /// (`exec_elf_fixup`), its vnode put.
    #[test]
    fn an_unfit_interpreter_is_refused() {
        type Change = fn(&mut Image);
        use Errno::{EACCES, EINVAL, ENOENT, ENOEXEC, ENOMEM};
        let fx = Fx::with_vm();
        set_contents(F, &ldso().bytes());
        let counts = testfs::usecounts();
        let load = |path: &[u8]| {
            let mut pack = ExecPackage::new(b"/a").unwrap();
            let error = elf_load_file(fx.p, path, &mut pack);
            drop(pack);
            assert_eq!(testfs::usecounts(), counts);
            assert!(!testfs::any_locked());
            error
        };
        assert_eq!(load(b"/f"), Ok(()));
        assert_eq!(load(b"/nosuch"), Err(ENOENT));
        assert_eq!(load(b"/a"), Err(EACCES));
        testfs::set_deny_mode(VREAD);
        assert_eq!(load(b"/f"), Err(EACCES));
        testfs::set_deny_mode(0);
        let mp = testfs::vnode_of(F).and_then(Vnode::mount).unwrap();
        mp.flag_set(MNT_NOEXEC);
        assert_eq!(load(b"/f"), Err(EACCES));
        mp.flag_clr(MNT_NOEXEC);
        let cases: [(&str, Change, Errno); 8] = [
            ("a program", |i| i.e_type = ET_EXEC, ENOEXEC),
            ("p_align", |i| i.phdrs[0].p_align = 3, EINVAL),
            ("filesz over memsz", |i| i.phdrs[1].p_memsz = 1, EINVAL),
            (
                "no loads",
                |i| i.phdrs.retain(|p| p.p_type != PT_LOAD),
                EINVAL,
            ),
            ("a writable entry", |i| i.phdrs[2].p_flags |= PF_W, ENOEXEC),
            ("no text", |i| i.phdrs[2].p_flags = PF_R, EINVAL),
            (
                "no pin table",
                |i| i.ph(PT_OPENBSD_SYSCALLS).p_type = 0,
                EINVAL,
            ),
            (
                "no space holds it",
                |i| i.phdrs[3].p_memsz = VM_MAXUSER_ADDRESS as u64,
                ENOMEM,
            ),
        ];
        for (what, change, error) in cases {
            let mut image = ldso();
            change(&mut image);
            set_contents(F, &image.bytes());
            assert_eq!(load(b"/f"), Err(error), "{what}");
        }
        // The end of the address space, where the C's additions wrap: an answer, not a
        // panic, and not a placement across it.
        let mut rng = Rng(0x1d50);
        for _ in 0..500 {
            set_contents(F, &mutate(&mut rng, &ldso().bytes()));
            let _ = load(b"/f");
        }
    }

    /// Row 647: an interpreter whose first segment starts inside a page (`p_align` 1) and
    /// whose size in the file wraps to nothing. Its command maps nothing, so nobody looks at
    /// its address, and the bss that follows counts from it: `EINVAL`, not a mapping that
    /// starts inside a page. The same file with a first segment of zeros alone, page
    /// aligned, loads.
    #[test]
    fn an_interpreter_is_mapped_page_aligned_or_not_at_all() {
        let fx = Fx::with_vm();
        let mut image = ldso();
        // the zeros right behind the base, before a command that would refuse the address
        image.phdrs.swap(2, 3);
        let load = |image: &Image| {
            set_contents(F, &image.bytes());
            let mut pack = ExecPackage::new(b"/a").unwrap();
            assert_eq!(elf_load_file(fx.p, b"/f", &mut pack), Ok(()));
            let c: Vec<_> = pack
                .ep_vmcmds
                .iter()
                .map(|c| (c.ev_addr, c.ev_len))
                .collect();
            let error = exec_process_vmcmds(fx.p, &mut pack.ep_vmcmds);
            let g = fx.vm().vm_map.lock_read();
            let used = g.state().addr.iter().filter(|e| e.start() < e.end());
            let used: Vec<_> = used.map(|e| (e.start(), e.end())).collect();
            (pack.ep_interpaddr, c, error, used)
        };

        let base = &mut image.phdrs[1];
        (base.p_vaddr, base.p_align) = (0x10, 1);
        (base.p_filesz, base.p_memsz) = (0u64.wrapping_sub(0x20), 0u64.wrapping_sub(0x20));
        let (pos, c, error, used) = load(&image);
        assert_eq!(c[0], (pos - 0x10, 0));
        assert_eq!(c[1], (0x1000, 0x3000));
        assert_eq!(error, Err(Errno::EINVAL));
        assert_eq!(used, []);

        let base = &mut image.phdrs[1];
        (base.p_vaddr, base.p_align) = (0, 0x1000);
        (base.p_filesz, base.p_memsz) = (0, 0x800);
        let (pos, c, error, used) = load(&image);
        assert_eq!(c[0], (pos, 0));
        assert_eq!(error, Ok(()));
        assert_eq!(
            used,
            [
                (pos, pos + 0x1000),
                (pos + 0x1000, pos + 0x2000),
                (pos + 0x2000, pos + 0x5000)
            ]
        );
    }

    /// Phase II for both kinds of program: the auxiliary vector at `ep_auxinfo`, the kbind
    /// address no program has for a static one.
    #[test]
    fn the_fixup_writes_the_auxiliary_vector() {
        let fx = Fx::with_vm();
        let pr = fx.p.process();
        for dynamic in [false, true] {
            pr.ps_kbind_addr.set(0);
            pr.ps_timekeep.set(0x7000);
            let mut pack = package(fx.p, &dynamic_pie().bytes());
            set_contents(F, &ldso().bytes());
            pack.ep_auxinfo = UBUF;
            pack.ep_phdraddr = 0x40_0040;
            pack.ep_interpaddr = 0x40_0000;
            pack.ep_entry = 0x40_1100;
            pack.ep_entrymain = 0x40_1100;
            pack.ep_execpath = 0x9000;
            if dynamic {
                let mut path = pathbuf_get::<TestGlue>().unwrap();
                path[..3].copy_from_slice(b"/f\0");
                pack.ep_interp = Some(path);
            }
            assert_eq!(exec_elf_fixup(fx.p, &mut pack), Ok(()));
            assert!(pack.ep_vmcmds.is_empty() && pack.ep_interp.is_none());
            assert_eq!(pr.ps_kbind_addr.get() == BOGO_PC, !dynamic);

            let mut ai = [AuxInfo::default(); ELF_AUX_ENTRIES];
            UserPtr::<AuxInfo>::new(UBUF).copyin_slice(&mut ai).unwrap();
            let base = pack.ep_interpaddr as u64;
            assert_eq!(base == 0x40_0000, !dynamic);
            let mut want = vec![
                (AUX_phdr, 0x40_0040),
                (AUX_phent, 56),
                (AUX_phnum, 11),
                (AUX_pagesz, PAGE_SIZE as u64),
                (AUX_base, base),
                (AUX_flags, 0),
                (AUX_entry, 0x40_1100),
            ];
            if HAVE_CPU_HWCAP {
                want.push((AUX_hwcap, HWCAP.load(Ordering::Relaxed)));
                want.push((AUX_hwcap2, HWCAP2.load(Ordering::Relaxed)));
            }
            want.extend([
                (AUX_openbsd_timekeep, 0x7000),
                (AUX_openbsd_execpath, 0x9000),
            ]);
            want.resize(ELF_AUX_ENTRIES, (AUX_null, 0));
            let got: Vec<_> = ai.iter().map(|a| (a.au_id, a.au_v)).collect();
            assert_eq!(got, want);
        }
    }
}
/* </TESTS> */
