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

/*
 * Copyright (c) 2014 Patrick Wildt <patrick@blueri.se>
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
 * This file may seem a bit stylized, but that so that it's easier to port.
 * Functions to be implemented here are:
 *
 * process_read_regs(proc, regs)
 *	Get the current user-visible register set from the process
 *	and copy it into the regs structure (<machine/reg.h>).
 *	The process is stopped at the time read_regs is called.
 *
 * process_write_regs(proc, regs)
 *	Update the current register set from the passed in regs
 *	structure.  Take care to avoid clobbering special CPU
 *	registers or privileged bits in the PSL.
 *	The process is stopped at the time write_regs is called.
 *
 * process_sstep(proc, sstep)
 *	Arrange for the process to trap or not trap depending on sstep
 *	after executing a single instruction.
 *
 * process_set_pc(proc)
 *	Set the process's program counter.
 */
/* </LICENSES> */

/* <CODE> */
//! `coredump_elf`: the bytes of an ELF core file (`kern/exec_elf.c`, "Start of routines
//! related to dumping core", with arm64's note of `process_machdep.c`).
//!
//! Upstream: sys/kern/exec_elf.c @ 3ce1f3f79392
//! Upstream: sys/arch/arm64/arm64/process_machdep.c @ 3ce1f3f79392
//!
//! Normally we lay out core files like this:
//!
//! ```text
//! [ELF Header] [Program headers] [Notes] [data for PT_LOAD segments]
//! ```
//!
//! However, from 65535 segments on the count overflows its field of the ELF header, so the
//! standard specifies putting a magic number there and saving the real count in the
//! `sh_info` field of the first *section* header, which requires generating a section header.
//! To avoid confusing tools a `.shstrtab` section is included as well, so all the indexes look
//! valid:
//!
//! ```text
//! [ELF Header] [Section Headers] [.shstrtab] [Program headers] [Notes] [data ...]
//! ```
//!
//! ## Deviations
//! - Each thread's floating-point registers are its own (docs/OPENBSD_BUGS.md, row 802;
//!   decision 66): the C saves the running CPU's into every other thread first.
//! - A process without auxiliary vectors (none since its last exec) has no note of them and no
//!   room for one: the C counts it, so that every later offset is wrong (row 804).
//! - The section headers' panic that printed a size for an offset (row 809) is gone with the
//!   three it was of: there is one computation of each offset, asserted against the file's.
//! - The arrays can be refused for want of memory (`ENOMEM`) from about 30,000 segments or
//!   2,000 threads on, sooner than the C's exact ones.
//! - A dump that fails while its notes are made (`ENOMEM`; `EIO`, a thread whose registers
//!   cannot be read) leaves no file, and an older core as it was: the C made or cut the file
//!   before, and leaves it empty.
//! - `PT_WCOOKIE`: sparc64's alone. `SMALL_KERNEL`: not configured.
//!
//! ## Redesign
//! - The map is walked once, into an array that grows ([`Segments`]); the ELF header, which
//!   counts the segments, is written after it. The bytes and their order in the file are the
//!   C's.
//! - The notes are built once, in memory ([`Notes`]), and their size is that of what was
//!   built: the C runs the same code twice, the first time for the size. The registers of all
//!   the threads are read under one hold of `ps_mtx`, the auxiliary vectors when the notes are
//!   written.
//! - The offsets are a pure function of the two sizes ([`core_layout`]).
//! - The headers and the notes are made before there is a file ([`CoreImage`]), so the notes
//!   have the process's own ids whatever the file is written as (row 806). What they say
//!   of the pending signals is of that moment, a little sooner than in the C.
//! - A thread's registers are read only once it left its CPU (`hal::cpu::thread::read_regs`),
//!   which the C trusts a comment for: a thread is counted as stopped a few instructions
//!   before it stops, and the dump waits for those ([`thread_notes`]).
//! - The cost of that: the C reads the registers with no lock; here all of them are copied
//!   into the buffer under one hold of `ps_mtx`, which is at `IPL_HIGH`, and each sibling's
//!   under the scheduler's lock after a look at every CPU. A process of thousands of threads
//!   keeps interrupts out of that CPU for as long; not measured (docs/ROADMAP.md, N12).
//! - The signal trampoline, which the process may only execute, is written from the kernel's
//!   own code and fill ([`sigcode_image`]), not through a mapping of the object.

use core::ops::Range;

use hal::arch::current::param::PAGE_SIZE;
use hal::cpu::thread::{CTX_LIVE, Fpreg, PACMASK, Reg, ThreadLayout, read_regs};
use hal::mem::malloc::{M_CANFAIL, M_WAITOK, MArray};
use hal::sync::klock;
use hal::user::{bytes_of, zeroed};
use sysdefs::base::errno::Errno;
use sysdefs::proc::exec_elf::{
    EI_ABIVERSION, EI_CLASS, EI_DATA, EI_NIDENT, EI_OSABI, EI_VERSION, ELF_AUX_WORDS, ELF_SHSTRTAB,
    ELFCORE_PROCINFO_VERSION, ELFMAG, ELFOSABI_SYSV, ELFROUNDSIZE, ET_CORE, EV_CURRENT, ElfEhdr,
    ElfNote, ElfPhdr, ElfShdr, ElfcoreProcinfo, NT_OPENBSD_AUXV, NT_OPENBSD_FPREGS,
    NT_OPENBSD_PACMASK, NT_OPENBSD_PROCINFO, NT_OPENBSD_REGS, PF_ISVNODE, PF_R, PF_W, PF_X,
    PN_XNUM, PT_LOAD, PT_NOTE, SHT_STRTAB, elfround,
};
use sysdefs::proc::proc_::THREAD_PID_OFFSET;
use sysdefs::vm::mman::{PROT_EXEC, PROT_READ, PROT_WRITE};

use super::coredump::{
    CoreData, CoredumpIostate, core_killed, core_yield, coredump_unmap, coredump_write,
};
use super::exec::{M_TEMP, sigcode_image, sigcode_size};
use super::exec_elf::{ELF_TARG_CLASS, ELF_TARG_DATA, ELF_TARG_MACH};
use super::{ProcGlue, Thread};
use crate::assert::kassert;
use crate::base::prf::snprintf;
use crate::vm::map::Vmspace;
use crate::vm::types::CoredumpSeg;
use crate::vm::unix::uvm_coredump_walkmap;

/// `"OpenBSD"`, with its NUL.
const NOTE_NAME: &[u8] = b"OpenBSD\0";
/// The longest name of a thread's notes, padded: `OpenBSD@<tid>` of a 32-bit id.
const THREAD_NAME_MAX: usize = 20;
/// The bytes of an `NT_OPENBSD_AUXV` note's descriptor.
const AUXV_SIZE: usize = ELF_AUX_WORDS * size_of::<usize>();
/// `shstrtab.shstrtab`: the string table, the empty name first.
const SHSTRTAB_SIZE: usize = 1 + ELF_SHSTRTAB.len() + 1;
/// The section headers and their string table, together.
const SECTIONS_SIZE: usize = 2 * size_of::<ElfShdr>() + SHSTRTAB_SIZE;
/// How many segments [`Segments`] starts with room for.
const SEGMENTS_MIN: usize = 64;

/// The registers of a thread, or that it still runs.
type Regs = Option<(Reg, Fpreg)>;

/// The headers that depend on how much the file holds, and where its parts go.
#[derive(Debug)]
struct CoreLayout {
    /// The ELF header.
    ehdr: ElfEhdr,
    /// The section headers and the string table, for too many segments.
    sections: Option<[u8; SECTIONS_SIZE]>,
    /// `notestart`.
    notestart: usize,
    /// `secstart`: the first segment's data.
    secstart: usize,
}

/// The program headers of the dumped segments, in address order, and the notes' at the end.
struct Segments {
    /// `psections`, the rest zero.
    phdrs: MArray<ElfPhdr>,
    /// How many are in use.
    n: usize,
}

impl Segments {
    fn alloc(n: usize) -> Result<MArray<ElfPhdr>, Errno> {
        MArray::new(M_TEMP, M_WAITOK | M_CANFAIL, n, |_| zeroed()).ok_or(Errno::ENOMEM)
    }

    fn new() -> Result<Self, Errno> {
        Ok(Segments {
            phdrs: Self::alloc(SEGMENTS_MIN)?,
            n: 0,
        })
    }

    /// Adds `phdr`, in twice the room when there is none.
    fn push(&mut self, phdr: ElfPhdr) -> Result<(), Errno> {
        if self.n == self.phdrs.len() {
            let mut phdrs = Self::alloc(2 * self.n)?;
            phdrs[..self.n].copy_from_slice(&self.phdrs);
            self.phdrs = phdrs;
        }
        self.phdrs[self.n] = phdr;
        self.n += 1;
        Ok(())
    }

    /// The headers.
    fn as_slice(&self) -> &[ElfPhdr] {
        &self.phdrs[..self.n]
    }

    /// Gives every header its place in the file, one after the other from `off` on; the
    /// answer is where the last one ends.
    fn place(&mut self, mut off: usize) -> usize {
        for phdr in &mut self.phdrs[..self.n] {
            phdr.p_offset = off as u64;
            off += phdr.p_filesz as usize;
        }
        off
    }
}

/// The notes, as they go to the file.
struct Notes {
    /// The bytes, the rest zero.
    bytes: MArray<u8>,
    /// How many are in use.
    len: usize,
    /// Where the auxiliary vectors go, which are read when they are written.
    auxv: Option<Range<usize>>,
}

impl Notes {
    /// Room for the notes of a process of `nthreads` threads.
    fn new(nthreads: usize) -> Result<Self, Errno> {
        const HDR: usize = size_of::<ElfNote>();
        const PROCESS: usize =
            2 * (HDR + NOTE_NAME.len()) + size_of::<ElfcoreProcinfo>() + AUXV_SIZE;
        const THREAD: usize = 3 * (HDR + THREAD_NAME_MAX)
            + size_of::<Reg>()
            + size_of::<Fpreg>()
            + size_of::<[u64; 2]>();
        let size = nthreads
            .checked_mul(THREAD)
            .and_then(|n| n.checked_add(PROCESS))
            .ok_or(Errno::ENOMEM)?;
        let bytes = MArray::new(M_TEMP, M_WAITOK | M_CANFAIL, size, |_| 0).ok_or(Errno::ENOMEM)?;
        Ok(Notes {
            bytes,
            len: 0,
            auxv: None,
        })
    }

    /// The next `n` bytes and their padding, zero.
    fn take(&mut self, n: usize) -> Result<&mut [u8], Errno> {
        let end = self.len + elfround(n);
        let b = self.bytes.get_mut(self.len..end).ok_or(Errno::ENOMEM)?;
        self.len = end;
        b.fill(0);
        Ok(&mut b[..n])
    }

    /// `coredump_writenote_elf`'s first two pieces: a note's header and its `name` (its NUL
    /// with it).
    fn header(&mut self, name: &[u8], ty: u32, descsz: usize) -> Result<(), Errno> {
        let nhdr = ElfNote {
            namesz: name.len() as u32,
            descsz: descsz as u32,
            r#type: ty,
        };
        self.take(size_of::<ElfNote>())?
            .copy_from_slice(bytes_of(core::slice::from_ref(&nhdr)));
        self.take(name.len())?.copy_from_slice(name);
        Ok(())
    }

    /// `coredump_writenote_elf`: a whole note.
    fn note(&mut self, name: &[u8], ty: u32, desc: &[u8]) -> Result<(), Errno> {
        self.header(name, ty, desc.len())?;
        self.take(desc.len())?.copy_from_slice(desc);
        Ok(())
    }

    /// `coredump_note_elf`: the notes of the thread `tid`, whose registers are `regs`, and the
    /// machine's own (`coredump_note_elf_md`: the bits of a code and of a data address that
    /// are its authentication's).
    fn thread(&mut self, tid: i32, (reg, fpreg): &(Reg, Fpreg)) -> Result<(), Errno> {
        let mut name = [0; THREAD_NAME_MAX];
        let n = snprintf(
            &mut name,
            format_args!("OpenBSD@{}", tid + THREAD_PID_OFFSET),
        ) + 1;
        let name = name.get(..n).ok_or(Errno::ENOMEM)?;
        self.note(name, NT_OPENBSD_REGS, bytes_of(core::slice::from_ref(reg)))?;
        self.note(
            name,
            NT_OPENBSD_FPREGS,
            bytes_of(core::slice::from_ref(fpreg)),
        )?;
        if let Some(mask) = PACMASK {
            self.note(name, NT_OPENBSD_PACMASK, bytes_of(&[mask, mask]))?;
        }
        Ok(())
    }

    /// The bytes.
    fn as_slice(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

/// All of a core file but the process's memory, made before there is a file.
pub(super) struct CoreImage {
    /// The program headers, the notes' at the end.
    segs: Segments,
    /// The notes.
    notes: Notes,
    /// The other headers and the offsets.
    layout: CoreLayout,
    /// How large the file will be, headers, notes and memory.
    size: usize,
}

impl CoreImage {
    /// Walks the map `vm` of `p`'s process to get all the segments' addresses and lengths, and
    /// makes the notes, whose size is one of the headers'.
    pub(super) fn new<G: ProcGlue>(p: &Thread<G>, vm: &Vmspace) -> Result<Self, Errno> {
        let mut segs = Segments::new()?;
        uvm_coredump_walkmap(p, vm, &mut |seg| segs.push(coredump_walk_elf(&seg)))?;
        let notes = coredump_notes_elf(p)?;

        // Get the count of segments, plus one for the PT_NOTE.
        let layout = core_layout(segs.n + 1, notes.len);
        let size = segs.place(layout.secstart);
        segs.push(ElfPhdr {
            p_type: PT_NOTE,
            p_flags: PF_R,
            p_offset: layout.notestart as u64,
            p_vaddr: 0,
            p_paddr: 0,
            p_filesz: notes.len as u64,
            p_memsz: 0,
            p_align: ELFROUNDSIZE as u64,
        })?;
        Ok(CoreImage {
            segs,
            notes,
            layout,
            size,
        })
    }

    /// The size of the file.
    pub(super) fn size(&self) -> usize {
        self.size
    }
}

/// `coredump_elf`: writes the process of `p` as the ELF core file `image` into `io`, and gives
/// back the memory that is in it.
pub(super) fn coredump_elf<G: ProcGlue>(
    p: &Thread<G>,
    image: &CoreImage,
    io: &mut CoredumpIostate<'_, G>,
) -> Result<(), Errno> {
    let CoreImage {
        segs,
        notes,
        layout,
        ..
    } = image;

    // Write out the ELF header. If a section header is needed to store extension info, write
    // it out after the ELF header and before the program headers.
    let ehdr = bytes_of(core::slice::from_ref(&layout.ehdr));
    coredump_write(io, CoreData::Kernel(ehdr))?;
    if let Some(sections) = &layout.sections {
        coredump_write(io, CoreData::Kernel(sections))?;
    }
    coredump_write(io, CoreData::Kernel(bytes_of(segs.as_slice())))?;

    kassert!(io.offset() as usize == layout.notestart);
    write_notes(p, io, notes)?;

    // Pass 3: finally, write the sections themselves.
    let sigcode = p.process().ps_sigcode.get();
    for phdr in &segs.as_slice()[..segs.n - 1] {
        let (addr, len) = (phdr.p_vaddr as usize, phdr.p_filesz as usize);
        if len == 0 {
            continue;
        }
        kassert!(io.offset() as u64 == phdr.p_offset);

        // Since the sigcode is mapped execute-only, we can't read it. So write the kernel's
        // copy of it instead.
        if addr == sigcode && len == sigcode_size() {
            let mut image =
                MArray::new(M_TEMP, M_WAITOK | M_CANFAIL, len, |_| 0).ok_or(Errno::ENOMEM)?;
            sigcode_image(&mut image);
            coredump_write(io, CoreData::Kernel(&image))?;
        } else {
            let isvnode = phdr.p_flags & PF_ISVNODE != 0;
            coredump_write(io, CoreData::User { addr, len, isvnode })?;
        }

        coredump_unmap(io, addr, addr + len);
    }
    Ok(())
}

/// `coredump_walk_elf`: the program header of a segment, its place in the file aside.
fn coredump_walk_elf(seg: &CoredumpSeg) -> ElfPhdr {
    let mut p_flags = 0;
    for (on, flag) in [
        (seg.prot & PROT_READ != 0, PF_R),
        (seg.prot & PROT_WRITE != 0, PF_W),
        (seg.prot & PROT_EXEC != 0, PF_X),
        (seg.isvnode, PF_ISVNODE),
    ] {
        if on {
            p_flags |= flag;
        }
    }
    ElfPhdr {
        p_type: PT_LOAD,
        p_flags,
        p_offset: 0,
        p_vaddr: seg.start as u64,
        p_paddr: 0,
        p_filesz: (seg.realend - seg.start) as u64,
        p_memsz: (seg.end - seg.start) as u64,
        p_align: PAGE_SIZE as u64,
    }
}

/// `coredump_setup_elf`: the ELF header, the extension for too many segments and the offsets,
/// of a core file with `npsections` program headers, the notes' among them, and `notesize`
/// bytes of notes.
fn core_layout(npsections: usize, notesize: usize) -> CoreLayout {
    let mut e_ident = [0; EI_NIDENT];
    e_ident[..ELFMAG.len()].copy_from_slice(&ELFMAG);
    e_ident[EI_CLASS] = ELF_TARG_CLASS;
    e_ident[EI_DATA] = ELF_TARG_DATA;
    e_ident[EI_VERSION] = EV_CURRENT as u8;
    // XXX Should be the OSABI/ABI version of the executable.
    e_ident[EI_OSABI] = ELFOSABI_SYSV;
    e_ident[EI_ABIVERSION] = 0;
    let mut ehdr = ElfEhdr {
        e_ident,
        e_type: ET_CORE,
        // XXX This should be the e_machine of the executable.
        e_machine: ELF_TARG_MACH,
        e_version: EV_CURRENT,
        e_ehsize: size_of::<ElfEhdr>() as u16,
        e_phentsize: size_of::<ElfPhdr>() as u16,
        ..zeroed()
    };

    let mut phoff = size_of::<ElfEhdr>();
    let mut sections = None;
    if npsections < usize::from(PN_XNUM) {
        ehdr.e_phnum = npsections as u16;
    } else {
        // too many segments, use extension setup
        ehdr.e_shoff = phoff as u64;
        ehdr.e_phnum = PN_XNUM;
        ehdr.e_shentsize = size_of::<ElfShdr>() as u16;
        ehdr.e_shnum = 2;
        ehdr.e_shstrndx = 1;
        sections = Some(core_sections(npsections));
        phoff += SECTIONS_SIZE;
    }
    ehdr.e_phoff = phoff as u64;

    let notestart = phoff + npsections * size_of::<ElfPhdr>();
    CoreLayout {
        ehdr,
        sections,
        notestart,
        secstart: notestart + notesize,
    }
}

/// The section headers that carry the count of `npsections` program headers: the first holds
/// it, the second is the string table's, which follows.
fn core_sections(npsections: usize) -> [u8; SECTIONS_SIZE] {
    const HDRS: usize = 2 * size_of::<ElfShdr>();
    let shdrs = [
        ElfShdr {
            sh_info: npsections as u32,
            ..zeroed()
        },
        ElfShdr {
            sh_name: 1, // offset in .shstrtab
            sh_type: SHT_STRTAB,
            sh_offset: (size_of::<ElfEhdr>() + HDRS) as u64,
            sh_size: SHSTRTAB_SIZE as u64,
            sh_addralign: 1,
            ..zeroed()
        },
    ];
    let mut b = [0; SECTIONS_SIZE];
    b[..HDRS].copy_from_slice(bytes_of(&shdrs));
    b[HDRS + 1..HDRS + 1 + ELF_SHSTRTAB.len()].copy_from_slice(ELF_SHSTRTAB.as_bytes());
    b
}

/// `coredump_notes_elf`: the process's notes, the dumping thread's and then every other
/// thread's.
fn coredump_notes_elf<G: ProcGlue>(p: &Thread<G>) -> Result<Notes, Errno> {
    let pr = p.process();
    kassert!(!p.has_sibling() || !pr.ps_single.get().is_null());

    let mut notes = Notes::new(pr.ps_threadcnt.get() as usize)?;
    let cpi = procinfo(p);
    notes.note(
        NOTE_NAME,
        NT_OPENBSD_PROCINFO,
        bytes_of(core::slice::from_ref(&cpi)),
    )?;
    if pr.ps_auxinfo.get() != 0 {
        notes.header(NOTE_NAME, NT_OPENBSD_AUXV, AUXV_SIZE)?;
        let start = notes.len;
        notes.take(AUXV_SIZE)?;
        notes.auxv = Some(start..notes.len);
    }
    thread_notes(p, &mut notes, read_regs)?;
    Ok(notes)
}

/// The `elfcore_procinfo` of `p`'s process, whose signal `p` took.
fn procinfo<G: ProcGlue>(p: &Thread<G>) -> ElfcoreProcinfo {
    use core::sync::atomic::Ordering::Relaxed;

    let pr = p.process();
    let cred = p.ucred();
    let comm = pr.comm();
    let r = klock::reader();
    let mut cpi = ElfcoreProcinfo {
        cpi_version: ELFCORE_PROCINFO_VERSION,
        cpi_cpisize: size_of::<ElfcoreProcinfo>() as u32,
        cpi_signo: p.p_sisig.get() as u32,
        cpi_sigcode: p.p_sicode.get() as u32,
        cpi_sigpend: p.p_siglist.load(Relaxed) | pr.ps_siglist.load(Relaxed),
        cpi_sigmask: p.p_sigmask.get(),
        cpi_sigignore: 0,
        cpi_sigcatch: 0,
        cpi_pid: pr.ps_pid,
        cpi_ppid: pr.ps_ppid.get(),
        cpi_pgrp: pr.pgid(&r),
        cpi_sid: pr
            .session(&r)
            .and_then(super::Session::leader_pid)
            .unwrap_or(0),
        cpi_ruid: cred.cr_ruid.get(),
        cpi_euid: cred.cr_uid.get(),
        cpi_svuid: cred.cr_svuid.get(),
        cpi_rgid: cred.cr_rgid.get(),
        cpi_egid: cred.cr_gid.get(),
        cpi_svgid: cred.cr_svgid.get(),
        cpi_name: [0; 32],
    };
    {
        let g = pr.ps_mtx.lock();
        let acts = pr.sigacts().get(&g);
        cpi.cpi_sigignore = acts.ps_sigignore;
        cpi.cpi_sigcatch = acts.ps_sigcatch;
    }
    let n = comm.len().min(cpi.cpi_name.len() - 1);
    cpi.cpi_name[..n].copy_from_slice(&comm[..n]);
    cpi
}

/// The register notes: the thread that caused the coredump first, then the others of the
/// process in their order. Since we're dumping core, they have been stopped and the list can't
/// change; but a thread says that it stops before it leaves its CPU, and until it did its
/// registers are not in memory (`read` answers `None`): then all of this is done again after
/// letting others run. A thread that is not on its way there is `EIO`, and so is `p` itself,
/// which runs this.
fn thread_notes<G: ProcGlue>(
    p: &Thread<G>,
    notes: &mut Notes,
    read: impl Fn(&Thread<G>) -> Regs,
) -> Result<(), Errno> {
    let pr = p.process();
    let start = notes.len;
    loop {
        let g = pr.ps_mtx.lock();
        let others = pr.ps_threads.iter(&g).filter(|q| !core::ptr::eq(*q, p));
        let mut running = false;
        for q in core::iter::once(p).chain(others) {
            let Some(regs) = read(q) else {
                if core::ptr::eq(q, p) || q.machine().ctx() != CTX_LIVE {
                    return Err(Errno::EIO);
                }
                running = true;
                break;
            };
            notes.thread(q.p_tid.get(), &regs)?;
        }
        drop(g);
        if !running {
            return Ok(());
        }

        notes.len = start;
        core_killed(p)?;
        core_yield::<G>();
    }
}

/// Writes the notes, the auxiliary vectors from where the process has them.
fn write_notes<G: ProcGlue>(
    p: &Thread<G>,
    io: &mut CoredumpIostate<'_, G>,
    notes: &Notes,
) -> Result<(), Errno> {
    let b = notes.as_slice();
    let Some(auxv) = notes.auxv.clone() else {
        return coredump_write(io, CoreData::Kernel(b));
    };
    coredump_write(io, CoreData::Kernel(&b[..auxv.start]))?;
    coredump_write(
        io,
        CoreData::User {
            addr: p.process().ps_auxinfo.get(),
            len: auxv.len(),
            isvnode: false,
        },
    )?;
    coredump_write(io, CoreData::Kernel(&b[auxv.end..]))
}

const _: () = {
    // Every size of the notes is a multiple of their padding, so a note's descriptor ends
    // where the next one starts.
    assert!(size_of::<ElfcoreProcinfo>().is_multiple_of(ELFROUNDSIZE));
    assert!(size_of::<Reg>().is_multiple_of(ELFROUNDSIZE));
    assert!(size_of::<Fpreg>().is_multiple_of(ELFROUNDSIZE));
    assert!(THREAD_NAME_MAX.is_multiple_of(ELFROUNDSIZE));
};
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // Host tests for an ELF core file's bytes. The reader below is written from the ELF
    // specification and core(5), not from the writer: it knows no type of this module.

    use std::cell::Cell;
    use std::rc::Rc;
    use std::vec::Vec;
    use std::{assert, assert_eq, format, vec};

    use core::sync::atomic::Ordering;

    use hal::cpu::thread::set_thread_regs;
    use hal::ds::pin::pin_static;
    use hal::mem::pool::PoolBox;
    use hal::user::UserPtr;
    use sysdefs::sig::signal::{SIGKILL, SIGSEGV, sigmask};
    use sysdefs::vm::mman::{MADV_NORMAL, MAP_INHERIT_COPY};

    use super::super::coredump::tests::{Core, USER, on_yield};
    use super::super::coredump::{NOSUIDCOREDUMP, coredump};
    use super::*;
    use crate::fs::testfs::{self, Kind, ROOT, TestGlue, UBUF, tree_add};
    use crate::proc::{enternewpgrp, pgrp_alloc, session_alloc, thread_alloc};
    use crate::testutil::mem_vnode;
    use crate::vm::amap::{AMAP_REFALL, amap_ref, amap_unref};
    use crate::vm::fault::{FaultMapGuard, VM_FAULT_INVALID, uvm_fault};
    use crate::vm::map::{uvm_map, uvm_map_protect, uvm_mapanon};
    use crate::vm::types::{
        UVM_FLAG_CONCEAL, UVM_FLAG_COPYONW, UVM_FLAG_FIXED, UVM_FLAG_OVERLAY, VmProt, uvm_mapflag,
    };
    use crate::vm::vnode::uvn_attach;
    use sysdefs::proc::proc_::PS_SUGID;
    use sysdefs::proc::resource::RLIMIT_CORE;

    const RW: VmProt = PROT_READ | PROT_WRITE;

    fn u16_at(b: &[u8], at: usize) -> usize {
        u16::from_le_bytes(b[at..at + 2].try_into().unwrap()).into()
    }

    fn u32_at(b: &[u8], at: usize) -> u32 {
        u32::from_le_bytes(b[at..at + 4].try_into().unwrap())
    }

    fn u64_at(b: &[u8], at: usize) -> usize {
        u64::from_le_bytes(b[at..at + 8].try_into().unwrap()) as usize
    }

    /// A program header, as it is in the file.
    #[derive(Debug)]
    struct Phdr {
        ty: u32,
        flags: u32,
        offset: usize,
        vaddr: usize,
        filesz: usize,
        memsz: usize,
        align: usize,
    }

    /// A note.
    #[derive(Debug, PartialEq)]
    struct Note {
        name: Vec<u8>,
        ty: u32,
        desc: Vec<u8>,
    }

    /// A 64-bit little-endian core file of less than 65,535 segments, read back.
    struct File {
        bytes: Vec<u8>,
        /// The segments of memory.
        loads: Vec<Phdr>,
        notes: Vec<Note>,
    }

    /// The notes of a `PT_NOTE` segment, which they fill.
    fn read_notes(mut b: &[u8]) -> Vec<Note> {
        let mut notes = Vec::new();
        while !b.is_empty() {
            let (namesz, descsz) = (u32_at(b, 0) as usize, u32_at(b, 4) as usize);
            let desc = 12 + namesz.next_multiple_of(4);
            let end = desc + descsz.next_multiple_of(4);
            assert_eq!(b[12 + namesz - 1], 0, "the name's NUL is counted");
            assert!(b[12 + namesz..desc].iter().all(|&c| c == 0));
            assert!(b[desc + descsz..end].iter().all(|&c| c == 0));
            notes.push(Note {
                name: b[12..12 + namesz - 1].to_vec(),
                ty: u32_at(b, 8),
                desc: b[desc..desc + descsz].to_vec(),
            });
            b = &b[end..];
        }
        notes
    }

    impl File {
        fn read(bytes: Vec<u8>) -> File {
            let b = &bytes[..];
            assert_eq!(b[..16], *b"\x7fELF\x02\x01\x01\0\0\0\0\0\0\0\0\0");
            assert_eq!(u16_at(b, 16), 4, "a core file");
            assert_eq!(u16_at(b, 18), usize::from(ELF_TARG_MACH));
            assert_eq!(u32_at(b, 20), 1);
            assert_eq!((u64_at(b, 24), u64_at(b, 32), u64_at(b, 40)), (0, 64, 0));
            assert_eq!(u32_at(b, 48), 0);
            let sizes = [52, 54, 58, 60, 62].map(|at| u16_at(b, at));
            assert_eq!(sizes, [64, 56, 0, 0, 0]);
            let n = u16_at(b, 56);
            let mut phdrs: Vec<Phdr> = b[64..64 + 56 * n]
                .chunks(56)
                .map(|h| {
                    assert_eq!(u64_at(h, 24), 0, "no physical address");
                    Phdr {
                        ty: u32_at(h, 0),
                        flags: u32_at(h, 4),
                        offset: u64_at(h, 8),
                        vaddr: u64_at(h, 16),
                        filesz: u64_at(h, 32),
                        memsz: u64_at(h, 40),
                        align: u64_at(h, 48),
                    }
                })
                .collect();

            // the notes' header is the last, their bytes the first
            let note = phdrs.pop().expect("one at least");
            assert_eq!((note.ty, note.flags, note.vaddr), (4, 4, 0));
            assert_eq!((note.memsz, note.align), (0, 4));
            assert_eq!(note.offset, 64 + 56 * n);
            let mut at = note.offset + note.filesz;
            let notes = read_notes(&b[note.offset..at]);

            // then each segment's, in the order of their addresses, with nothing between them
            let mut end = 0;
            for ph in &phdrs {
                assert_eq!((ph.ty, ph.align, ph.offset), (1, PAGE_SIZE, at));
                assert!(ph.filesz <= ph.memsz && ph.vaddr >= end, "{ph:?}");
                at += ph.filesz;
                end = ph.vaddr + ph.memsz;
            }
            assert_eq!(b.len(), at, "nothing after the last");
            File {
                bytes,
                loads: phdrs,
                notes,
            }
        }

        /// A segment's bytes.
        fn data(&self, ph: &Phdr) -> &[u8] {
            &self.bytes[ph.offset..ph.offset + ph.filesz]
        }
    }

    /// Dumps the process of `core` and reads the file.
    fn dump(core: &Core) -> File {
        assert_eq!(core.dump(), Ok(()), "{:?}", testfs::take_log());
        let idx = core.file(ROOT).expect("the file");
        File::read(testfs::contents(idx).expect("kept"))
    }

    fn mapflags(prot: VmProt, flags: u32) -> u32 {
        let max = RW | PROT_EXEC;
        uvm_mapflag(
            prot,
            max,
            MAP_INHERIT_COPY,
            MADV_NORMAL,
            UVM_FLAG_FIXED | UVM_FLAG_COPYONW | flags,
        )
    }

    /// Page `page` of the tests' user memory.
    fn va(page: usize) -> usize {
        USER + page * PAGE_SIZE
    }

    fn map_anon(vm: &Vmspace, page: usize, npages: usize, prot: VmProt, flags: u32) {
        let mut at = va(page);
        let flags = mapflags(prot, flags);
        uvm_mapanon(&vm.vm_map, &mut at, npages * PAGE_SIZE, 0, flags).expect("mapanon");
    }

    fn touch(vm: &Vmspace, page: usize) {
        uvm_fault(&vm.vm_map, va(page), VM_FAULT_INVALID, PROT_WRITE, None).expect("a write");
    }

    /// The byte at `i` of the tests' user memory.
    fn pattern(i: usize) -> u8 {
        (i % 251) as u8 ^ (i / PAGE_SIZE) as u8
    }

    /// Fills the 32 pages of the tests' user memory.
    fn fill() {
        let b: Vec<u8> = (0..32 * PAGE_SIZE).map(pattern).collect();
        UserPtr::<u8>::new(USER).copyout_slice(&b).expect("copyout");
    }

    /// Every kind of mapping there is, and those that are not dumped: the segments, their
    /// flags and their bytes.
    #[test]
    fn a_core_holds_the_memory_that_belongs_in_it() {
        let core = Core::new();
        let vm = core.fx.vm();
        fill();
        // with holes: pages 0, 1 and 4 of 8
        map_anon(vm, 0, 8, RW, UVM_FLAG_OVERLAY);
        for page in [0, 1, 4] {
            touch(vm, page);
        }
        // never touched
        map_anon(vm, 9, 2, RW, UVM_FLAG_OVERLAY);
        // its amap is another's too
        map_anon(vm, 12, 2, RW | PROT_EXEC, UVM_FLAG_OVERLAY);
        touch(vm, 12);
        let amap = {
            let guard = vm.vm_map.lock_read();
            let e = guard.lookup(va(12)).expect("mapped");
            FaultMapGuard::aref(&guard, e).expect("an amap").0
        };
        amap_ref(&amap, 0, 0, AMAP_REFALL);
        // a file's, private and writable
        let vp = mem_vnode(vec![1; 2 * PAGE_SIZE]);
        let uobj = uvn_attach(vp, RW).expect("attached");
        let mut at = va(15);
        let size = 2 * PAGE_SIZE;
        uvm_map(&vm.vm_map, &mut at, size, Some(uobj), 0, 0, mapflags(RW, 0)).expect("map");
        // not dumped: concealed, unreadable, never written
        map_anon(vm, 18, 1, RW, UVM_FLAG_OVERLAY | UVM_FLAG_CONCEAL);
        map_anon(vm, 20, 1, 0, UVM_FLAG_OVERLAY);
        map_anon(vm, 22, 1, PROT_READ, 0);
        touch(vm, 18);
        // written, then made read-only
        map_anon(vm, 24, 1, RW, UVM_FLAG_OVERLAY);
        touch(vm, 24);
        uvm_map_protect(
            core.p(),
            &vm.vm_map,
            va(24),
            va(25),
            PROT_READ,
            0,
            false,
            false,
        )
        .expect("mprotect");

        let file = dump(&core);
        let got: Vec<_> = file
            .loads
            .iter()
            .map(|ph| {
                let page = (ph.vaddr - USER) / PAGE_SIZE;
                assert_eq!(ph.vaddr, va(page));
                let sizes = (ph.filesz / PAGE_SIZE, ph.memsz / PAGE_SIZE);
                assert!((ph.filesz | ph.memsz).is_multiple_of(PAGE_SIZE));
                (page, sizes.0, sizes.1, ph.flags)
            })
            .collect();
        const VNODE: u32 = 0x0010_0000;
        assert_eq!(
            got,
            [
                (0, 2, 4, 6),
                (4, 1, 4, 6),
                (9, 0, 2, 6),
                (12, 2, 2, 7),
                (15, 2, 2, 6 | VNODE),
                (24, 1, 1, 4),
            ]
        );
        for ph in &file.loads {
            let data = file.data(ph);
            let from = ph.vaddr - USER;
            let same = data
                .iter()
                .enumerate()
                .all(|(i, &b)| b == pattern(from + i));
            assert!(same, "the segment at {from:#x}");
        }

        // and none of it is mapped any more
        let guard = vm.vm_map.lock_read();
        for ph in file.loads.iter().filter(|ph| ph.filesz != 0) {
            assert!(guard.lookup(ph.vaddr).is_none_or(|e| e.start() > ph.vaddr));
        }
        assert!(guard.lookup(va(18)).is_some());
        drop(guard);
        assert_eq!(amap.refs(), 1, "the other's reference is its own");
        amap_unref(&amap, 0, 0, true);
    }

    /// Row 805: the limit is the size of the file, with the memory the process mapped itself,
    /// which the C does not count, and without the pages it never touched.
    #[test]
    fn the_limit_counts_what_the_file_would_hold() {
        let core = Core::new();
        let vm = core.fx.vm();
        fill();
        map_anon(vm, 0, 8, RW, UVM_FLAG_OVERLAY);
        for page in [0, 1, 4] {
            touch(vm, page);
        }
        let size = CoreImage::new(core.p(), vm).expect("room").size();
        assert!(size > 3 * PAGE_SIZE && size < 4 * PAGE_SIZE, "{size}");
        core.fx.limit(RLIMIT_CORE, size as u64 - 1);
        assert_eq!(core.dump(), Err(Errno::EFBIG));
        assert_eq!(core.file(ROOT), None);
        core.fx.limit(RLIMIT_CORE, size as u64);
        assert_eq!(dump(&core).bytes.len(), size);
    }

    /// A process with nothing to dump has its notes alone; the header and `PROCINFO`, byte for
    /// byte.
    #[test]
    fn the_header_and_procinfo_are_these_bytes() {
        let core = Core::new();
        let p = core.p();
        let pr = p.process();
        enternewpgrp(
            p.process_ref(),
            pgrp_alloc::<TestGlue>(),
            Some(session_alloc()),
        );
        pr.ps_ppid.set(77);
        pr.set_comm(b"sixteen-or-more-and-more");
        p.p_sisig.set(SIGSEGV);
        p.p_sicode.set(2);
        p.p_siglist.store(0x10, Ordering::Relaxed);
        pr.ps_siglist.store(0x0100_0000, Ordering::Relaxed);
        p.p_sigmask.set(0x0a0b_0c0d);
        {
            let mut g = pr.ps_mtx.lock();
            let acts = pr.sigacts().get_mut(&mut g);
            acts.ps_sigignore = 0x0102_0304;
            acts.ps_sigcatch = 0x0506_0708;
        }
        core.ids(1000, 2000);
        let notes = coredump_notes_elf(p).expect("the notes");
        p.p_siglist.store(0, Ordering::Relaxed);
        pr.ps_siglist.store(0, Ordering::Relaxed);
        let b = notes.as_slice();
        let mut want = Vec::new();
        for word in [8, 104, 10] {
            want.extend_from_slice(&u32::to_le_bytes(word));
        }
        want.extend_from_slice(b"OpenBSD\0");
        let words: [u32; 18] = [
            1,
            104,
            11,
            2,
            0x0100_0010,
            0x0a0b_0c0d,
            0x0102_0304,
            0x0506_0708,
            1,
            77,
            1,
            1,
            1000,
            2000,
            2001,
            1100,
            2100,
            2101,
        ];
        for word in words {
            want.extend_from_slice(&word.to_le_bytes());
        }
        let mut name = pr.comm().to_vec();
        name.resize(32, 0);
        want.extend_from_slice(&name);
        assert_eq!(b[..want.len()], want);

        let mut ehdr = vec![0x7f, b'E', b'L', b'F', 2, 1, 1, 0];
        ehdr.extend_from_slice(&[0; 8]);
        ehdr.extend_from_slice(&[4, 0]);
        ehdr.extend_from_slice(&ELF_TARG_MACH.to_le_bytes());
        ehdr.extend_from_slice(&[1, 0, 0, 0]);
        ehdr.extend_from_slice(&[0; 8]);
        ehdr.extend_from_slice(&[64, 0, 0, 0, 0, 0, 0, 0]);
        ehdr.extend_from_slice(&[0; 12]);
        ehdr.extend_from_slice(&[64, 0, 56, 0, 7, 0, 0, 0, 0, 0, 0, 0]);
        let layout = core_layout(7, 100);
        assert_eq!(bytes_of(core::slice::from_ref(&layout.ehdr)), ehdr);
        assert_eq!((layout.notestart, layout.secstart), (456, 556));
        assert!(layout.sections.is_none());
    }

    /// 65,533 segments and the notes still fit the header's count; from one more on it is in
    /// the first section header.
    #[test]
    fn too_many_segments_are_counted_in_a_section_header() {
        for nsegments in [0xfffd, 0xfffe, 0xffff] {
            let n = nsegments + 1;
            let l = core_layout(n, 1000);
            let b = bytes_of(core::slice::from_ref(&l.ehdr));
            let tail = [54, 56, 58, 60, 62].map(|at| u16_at(b, at));
            let (phoff, shoff) = (u64_at(b, 32), u64_at(b, 40));
            assert_eq!(l.notestart, phoff + 56 * n);
            assert_eq!(l.secstart, l.notestart + 1000);
            if nsegments == 0xfffd {
                assert_eq!((tail, phoff, shoff), ([56, 0xfffe, 0, 0, 0], 64, 0));
                assert!(l.sections.is_none());
                continue;
            }
            assert_eq!((tail, shoff), ([56, 0xffff, 64, 2, 1], 64));
            assert_eq!(phoff, 64 + 2 * 64 + 11);
            let mut want = vec![0; 128];
            want[44..48].copy_from_slice(&(n as u32).to_le_bytes()); // sh_info
            want[64] = 1; // sh_name
            want[64 + 4] = 3; // SHT_STRTAB
            want[64 + 24] = 192; // sh_offset
            want[64 + 32] = 11; // sh_size
            want[64 + 48] = 1; // sh_addralign
            want.extend_from_slice(b"\0.shstrtab\0");
            assert_eq!(l.sections.expect("the extension")[..], want);
        }
    }

    /// The array of the segments keeps them all as it grows, and places each after the last.
    #[test]
    fn the_segments_grow_and_are_placed_in_order() {
        let _core = Core::new();
        let mut segs = Segments::new().expect("room");
        let size = |i: usize| (i % 3) * PAGE_SIZE;
        for i in 0..3 * SEGMENTS_MIN + 1 {
            let seg = CoredumpSeg {
                nsegment: i as i32,
                start: va(4 * i),
                realend: va(4 * i) + size(i),
                end: va(4 * i + 3),
                prot: PROT_READ,
                isvnode: false,
            };
            segs.push(coredump_walk_elf(&seg)).expect("room");
        }
        let end = segs.place(1000);
        let mut off = 1000;
        for (i, ph) in segs.as_slice().iter().enumerate() {
            let got = (
                ph.p_vaddr as usize,
                ph.p_offset as usize,
                ph.p_filesz as usize,
            );
            assert_eq!(got, (va(4 * i), off, size(i)));
            off += size(i);
        }
        assert_eq!(end, off);
        assert_eq!(segs.as_slice().len(), 3 * SEGMENTS_MIN + 1);
    }

    /// The registers of thread `n`, told apart from any other's.
    fn regs(n: i32) -> (Reg, Fpreg) {
        let (mut reg, mut fpreg): (Reg, Fpreg) = (zeroed(), zeroed());
        reg.r_pc = n as u64;
        reg.r_reg[19] = n as u64 + 1;
        fpreg.fp_reg[8] = u128::from(n as u64) << 64;
        fpreg.fp_cr = n as u32;
        (reg, fpreg)
    }

    /// A thread `tid` of `core`'s process, at the head of its list or at the end, never run.
    fn sibling(core: &Core, tid: i32, head: bool) -> &'static Thread<TestGlue> {
        let pr = core.p().process();
        let t: &'static Thread<TestGlue> =
            PoolBox::leak(thread_alloc::<TestGlue>(core.p().process_ref()));
        t.p_tid.set(tid);
        let mut g = pr.ps_mtx.lock();
        if head {
            pr.ps_threads.insert_head(&mut g, pin_static(t));
        } else {
            pr.ps_threads.insert_tail(&mut g, pin_static(t));
        }
        drop(g);
        pr.ps_threadcnt.set(pr.ps_threadcnt.get() + 1);
        pr.ps_single.set(core::ptr::from_ref(core.p()));
        t
    }

    /// The notes a thread has.
    fn notes_of(tid: i32) -> Vec<Note> {
        let (reg, fpreg) = regs(tid);
        let name = format!("OpenBSD@{}", tid + 100_000).into_bytes();
        let mask = PACMASK.expect("the host has one");
        [
            (20, bytes_of(core::slice::from_ref(&reg))),
            (21, bytes_of(core::slice::from_ref(&fpreg))),
            (24, bytes_of(&[mask, mask])),
        ]
        .map(|(ty, desc)| Note {
            name: name.clone(),
            ty,
            desc: desc.to_vec(),
        })
        .into()
    }

    /// The process's notes, the vectors as they are in its memory, then the thread that took
    /// the signal, wherever it is in the list, then the others in their order: each with its
    /// own registers (row 802).
    #[test]
    fn every_thread_has_its_own_registers() {
        let core = Core::new();
        let p = core.p();
        p.p_tid.set(7);
        let threads = [
            (p, 7),
            (sibling(&core, 9, true), 9),
            (sibling(&core, 8, false), 8),
        ];
        for (t, n) in threads {
            let (reg, fpreg) = regs(n);
            set_thread_regs(t, reg, fpreg);
        }
        let auxv: Vec<u64> = (0..24).map(|i| 0x1111 * i).collect();
        UserPtr::<u64>::new(UBUF)
            .copyout_slice(&auxv)
            .expect("copyout");
        p.process().ps_auxinfo.set(UBUF);

        let file = dump(&core);
        let mut notes = file.notes.into_iter();
        let info = notes.next().expect("PROCINFO");
        assert_eq!(
            (&info.name[..], info.ty, info.desc.len()),
            (&b"OpenBSD"[..], 10, 104)
        );
        let vectors = Note {
            name: b"OpenBSD".to_vec(),
            ty: 11,
            desc: bytes_of(&auxv[..]).to_vec(),
        };
        assert_eq!(notes.next(), Some(vectors));
        let rest: Vec<Note> = notes.collect();
        let want: Vec<Note> = [7, 9, 8].into_iter().flat_map(notes_of).collect();
        assert_eq!(rest, want);
    }

    /// Row 804: without vectors there is neither a note of them nor room for one, and what
    /// follows is where the headers say (which `File::read` checks).
    #[test]
    fn a_process_without_vectors_has_no_note_of_them() {
        let core = Core::new();
        fill();
        map_anon(core.fx.vm(), 0, 1, RW, UVM_FLAG_OVERLAY);
        touch(core.fx.vm(), 0);
        core.p().process().ps_auxinfo.set(0);
        let file = dump(&core);
        let types: Vec<u32> = file.notes.iter().map(|n| n.ty).collect();
        assert_eq!(types, [10, 20, 21, 24]);
        assert_eq!(file.loads.len(), 1);
        assert_eq!(
            file.data(&file.loads[0])[..100],
            (0..100).map(pattern).collect::<Vec<_>>()
        );
    }

    /// Row 806: a core that goes to the system's directory is written as root, and its first
    /// note has the ids the process had.
    #[test]
    fn a_core_under_var_crash_has_the_process_s_ids() {
        let core = Core::new();
        let var = tree_add(b"var", ROOT, Kind::Dir, None);
        let crash = tree_add(b"crash", var, Kind::Dir, None);
        let p = core.p();
        core.ids(1000, 2000);
        p.process().ps_flags.fetch_or(PS_SUGID, Ordering::Relaxed);
        NOSUIDCOREDUMP.store(2, Ordering::Relaxed);
        assert_eq!(coredump(p), Ok(()));
        assert_eq!((p.ucred().cr_uid.get(), p.ucred().cr_gid.get()), (0, 0));
        let idx = core.file(crash).expect("/var/crash/prog.core");
        assert_eq!(testfs::node_attr(idx), (0o600, 0, 1), "root's file");
        let file = File::read(testfs::contents(idx).expect("kept"));
        let ids: Vec<u32> = (0..6)
            .map(|i| u32_at(&file.notes[0].desc, 48 + 4 * i))
            .collect();
        assert_eq!(ids, [1000, 2000, 2001, 1100, 2100, 2101]);
    }

    /// The vectors are read when they are written: where the process says they are is its own
    /// affair, and an address with nothing there ends the dump.
    #[test]
    fn vectors_that_are_not_there_end_the_dump() {
        let core = Core::new();
        core.p().process().ps_auxinfo.set(USER + (64 << 20));
        assert_eq!(core.dump(), Err(Errno::EFAULT));
        assert_eq!(testfs::take_log().len(), 1);
    }

    /// A thread that counts as stopped and is still on its CPU is waited for, letting others
    /// run, and the notes hold every thread once; `SIGKILL` ends the wait.
    #[test]
    fn a_thread_on_its_way_to_stop_is_waited_for() {
        let core = Core::new();
        let p = core.p();
        p.p_tid.set(7);
        let late = sibling(&core, 9, false);
        for (t, n) in [(p, 7), (late, 9)] {
            let (reg, fpreg) = regs(n);
            set_thread_regs(t, reg, fpreg);
        }
        let running = Rc::new(Cell::new(3));
        let left = running.clone();
        on_yield(move || left.set(left.get() - 1));
        let read = |t: &Thread<TestGlue>| {
            if core::ptr::eq(t, late) && running.get() > 0 {
                return None;
            }
            read_regs(t)
        };
        let mut notes = Notes::new(2).expect("room");
        assert_eq!(thread_notes(p, &mut notes, read), Ok(()));
        assert_eq!(running.get(), 0);
        let want: Vec<Note> = [7, 9].into_iter().flat_map(notes_of).collect();
        assert_eq!(read_notes(notes.as_slice()), want);

        // the thread that dumps is on no such way: no wait, whatever its context says
        assert_eq!(p.machine().ctx(), CTX_LIVE);
        let reads = Cell::new(0);
        let mut notes = Notes::new(2).expect("room");
        let r = thread_notes(p, &mut notes, |_| {
            reads.set(reads.get() + 1);
            None
        });
        assert_eq!((r, reads.get()), (Err(Errno::EIO), 1));

        // never at rest
        on_yield(|| {
            p.process()
                .ps_siglist
                .fetch_or(sigmask(SIGKILL), Ordering::Relaxed);
        });
        let mut notes = Notes::new(2).expect("room");
        let never = |t: &Thread<TestGlue>| {
            if core::ptr::eq(t, late) {
                return None;
            }
            read_regs(t)
        };
        assert_eq!(thread_notes(p, &mut notes, never), Err(Errno::EINTR));
        p.process().ps_siglist.store(0, Ordering::Relaxed);
    }

    /// A thread that is not on its way to a stop (it never ran) has no registers: the dump
    /// ends and does not wait for it.
    #[test]
    fn a_thread_that_never_ran_has_no_registers() {
        let core = Core::new();
        let _new = sibling(&core, 9, false);
        assert_eq!(core.dump(), Err(Errno::EIO));
        assert_eq!(core.file(ROOT), None, "nothing was made");
    }

    /// P2: the room asked for is enough for any count of threads, whatever their ids, and what
    /// was built reads back.
    #[test]
    fn the_notes_of_any_number_of_threads_read_back() {
        let _core = Core::new();
        let mut seed = 0x2545_f491u32;
        for nthreads in 1..=64 {
            let mut notes = Notes::new(nthreads).expect("room");
            let tids: Vec<i32> = (0..nthreads)
                .map(|_| {
                    seed ^= seed << 13;
                    seed ^= seed >> 17;
                    seed ^= seed << 5;
                    // the longest name there is, now and then
                    match seed % 8 {
                        0 => i32::MAX - 100_000,
                        _ => (seed % 500_000) as i32,
                    }
                })
                .collect();
            for &tid in &tids {
                notes.thread(tid, &regs(tid)).expect("it fits");
            }
            let want: Vec<Note> = tids.iter().copied().flat_map(notes_of).collect();
            assert_eq!(read_notes(notes.as_slice()), want);
            let size = |n: &Note| 12 + (n.name.len() + 1).next_multiple_of(4) + n.desc.len();
            assert_eq!(notes.len, want.iter().map(size).sum::<usize>());
        }
    }
}
/* </TESTS> */
