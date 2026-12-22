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
 * Copyright (c) 1993, 1994 Christopher G. Demetriou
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
 * 3. All advertising materials mentioning features or use of this software
 *    must display the following acknowledgement:
 *      This product includes software developed by Christopher G. Demetriou.
 * 4. The name of the author may not be used to endorse or promote products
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

/*-
 * Copyright (c) 1994 Christopher G. Demetriou
 * Copyright (c) 1993 Theo de Raadt
 * Copyright (c) 1992, 1993
 *	The Regents of the University of California.  All rights reserved.
 * (c) UNIX System Laboratories, Inc.
 * All or some portions of this file are derived from material licensed
 * to the University of California by American Telephone and Telegraph
 * Co. or Unix System Laboratories, Inc. and are reproduced herein with
 * the permission of UNIX System Laboratories, Inc.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 * 3. Neither the name of the University nor the names of its contributors
 *    may be used to endorse or promote products derived from this software
 *    without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE REGENTS AND CONTRIBUTORS ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL THE REGENTS OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 *
 *	@(#)exec.h	8.3 (Berkeley) 1/21/94
 */
/* </LICENSES> */

/* <CODE> */
//! `exec_subr.c`: the vmcmds that build an address space, and the stack's setup.
//!
//! Upstream: sys/kern/exec_subr.c @ 3ce1f3f79392
//! Upstream: sys/sys/exec.h @ 3ce1f3f79392
//! LZ: sys/kern/exec_subr.rs@e8249449d905
//! LZ: sys/sys/exec.rs@e8249449d905
//!
//! An exec format's check ([`crate::proc::exec::ExecFormat`]) queues the steps that build the
//! new image in the package's [`VmcmdSet`]; `execve(2)` runs them past its point of no return
//! ([`exec_process_vmcmds`]), when the old address space is gone.
//!
//! ## Deviations
//! - `vmcmd_map_zero` makes the range immutable only when it was mapped; the C calls
//!   `uvm_map_immutable` after a failed `uvm_map` too, on whatever was there
//!   (docs/OPENBSD_BUGS.md 645: the exec has failed either way).
//! - `vmcmd_map_zero` refuses an address inside a page with `EINVAL`, as its two siblings do;
//!   the C asserts there is none, and the file can give one (docs/OPENBSD_BUGS.md 647).
//! - A `VMCMD_RELATIVE` command with no `VMCMD_BASE` before it is `ENOEXEC`: the C reads
//!   through a NULL `base_vc` (`DIAGNOSTIC` panics; docs/OPENBSD_BUGS.md 646).
//! - A command's memory that rounds up past the end of the address space is `ENOMEM`; the
//!   C's `round_page` wraps to an empty mapping.
//! - `mallocarray(M_WAITOK)` and `malloc(M_WAITOK)` that cannot answer (before `malloc(9)`
//!   is up) are `ENOMEM`; in the C they never fail.
//! - `PMAP_CHECK_COPYIN`'s `uvm_map_check_copyin_add` is amd64's (N10): arm64 does not define
//!   it.
//!
//! ## Redesign
//! - `ev_proc`, a function pointer, and `ev_vp`, a vnode that only two of the five
//!   procedures read, are one closed enum, [`Vmcmd`]: a command that maps a file names it,
//!   and no other can. The vnode's reference (`new_vmcmd`'s `vref`) is a value,
//!   [`VmcmdFile`], whose drop is `kill_vmcmds`'s `vrele`.
//! - `struct exec_vmcmd_set` is [`VmcmdSet`]: `EXEC_DEFAULT_VMCMD_SETSIZE` commands inline,
//!   then a `malloc(M_EXEC)`ed array doubled as `vmcmdset_extend` does. Its drop is
//!   `kill_vmcmds`. LZ used a `Vec`.
//! - The base of the relative commands is an `Option<usize>`, not a pointer into the array.
//! - The arithmetic of a command's addresses wraps as the C's `u_long`s; the module denies
//!   any operator that could panic instead (`clippy::arithmetic_side_effects`): the numbers
//!   come from the file.
//! - `vmcmd_randomize`'s buffer is an owned array of at most a page (the C's is always a
//!   page), wiped before its drop on every path; LZ made its slice from a raw pointer (1
//!   `unsafe`).
#![cfg_attr(
    not(any(test, feature = "doubles")),
    deny(clippy::arithmetic_side_effects)
)]

use hal::arch::current::param::{PAGE_MASK, PAGE_SHIFT, PAGE_SIZE};
use hal::arch::current::vmparam::{MAXSSIZ, USRSTACK, VM_MIN_STACK_ADDRESS};
use hal::mem::malloc::{M_WAITOK, MArray};
use hal::user::UserPtr;
use hal::vm::param::trunc_page;
use sysdefs::base::errno::Errno;
use sysdefs::vm::mman::{
    MADV_NORMAL, MAP_INHERIT_COPY, PROT_EXEC, PROT_NONE, PROT_READ, PROT_WRITE,
};

use crate::dev::rnd::{
    arc4random, arc4random_buf, arc4random_ctx_buf, arc4random_ctx_free, arc4random_ctx_new,
    arc4random_uniform,
};
use crate::file::uio::UioRw;
use crate::fs::subr::{vref, vrele};
use crate::fs::vnode::{IO_UNIT, Vnode};
use crate::fs::vnops::{RdwrBuf, vn_rdwr};
use crate::fs::vops::Cred;
use crate::proc::exec::{ELF_RANDOMIZE_LIMIT, ExecPackage, M_EXEC, M_TEMP};
use crate::proc::resource::RLIMIT_STACK;
use crate::proc::{ProcGlue, Thread};
use crate::sched::sched_pause;
use crate::vm::map::{Vmspace, uvm_map, uvm_map_immutable, uvm_map_protect};
use crate::vm::types::{
    PROT_MASK, UVM_FLAG_COPYONW, UVM_FLAG_FIXED, UVM_FLAG_OVERLAY, UVM_FLAG_STACK,
    UVM_UNKNOWN_OFFSET, VmProt, uvm_mapflag,
};
use crate::vm::vnode::uvn_attach;

/// `EXEC_DEFAULT_VMCMD_SETSIZE`: the commands a set holds before it allocates.
pub const EXEC_DEFAULT_VMCMD_SETSIZE: usize = 12;

/// `VMCMD_RELATIVE`: `ev_addr` is relative to the base entry.
pub const VMCMD_RELATIVE: u32 = 0x0001;
/// `VMCMD_BASE`: marks the base entry.
pub const VMCMD_BASE: u32 = 0x0002;
/// `VMCMD_STACK`: create with `UVM_FLAG_STACK`.
pub const VMCMD_STACK: u32 = 0x0004;
/// `VMCMD_IMMUTABLE`: immutable mapping.
pub const VMCMD_IMMUTABLE: u32 = 0x0010;
/// `VMCMD_TEXTREL`: text relocations.
pub const VMCMD_TEXTREL: u32 = 0x0020;

/// `RANDOMIZE_CTX_THRESHOLD`: below this many bytes `vmcmd_randomize` uses the global
/// generator directly.
const RANDOMIZE_CTX_THRESHOLD: usize = 512;

/// `MAXSSIZ_GUARD`: the guard below the stack's maximum extent.
const MAXSSIZ_GUARD: usize = 1024 * 1024;

/// What an exec format reads the executable from: `ep_vp`'s vnode, or the interpreter's.
pub enum ExecFile<P: ProcGlue> {
    /// A vnode.
    Vnode(&'static Vnode<P>),
    /// The thread's test image (`crate::proc::exec::testimage`): host tests and benches only.
    #[cfg(any(test, feature = "doubles"))]
    Image,
}

impl<P: ProcGlue> Clone for ExecFile<P> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<P: ProcGlue> Copy for ExecFile<P> {}

impl<P: ProcGlue> ExecFile<P> {
    /// The vnode behind the file.
    pub fn vnode(self) -> Option<&'static Vnode<P>> {
        match self {
            ExecFile::Vnode(vp) => Some(vp),
            #[cfg(any(test, feature = "doubles"))]
            ExecFile::Image => None,
        }
    }
}

/// The file a command maps or reads (`ev_vp`), referenced while the command holds it:
/// `new_vmcmd`'s `vref`, given back by the drop (`kill_vmcmds`'s `vrele`).
pub struct VmcmdFile<P: ProcGlue>(ExecFile<P>);

impl<P: ProcGlue> VmcmdFile<P> {
    /// `vref(vp)`: the command's own reference to `file`.
    pub fn hold(file: ExecFile<P>) -> Self {
        if let Some(vp) = file.vnode() {
            vref(vp);
        }
        VmcmdFile(file)
    }

    /// The file.
    pub fn file(&self) -> ExecFile<P> {
        self.0
    }
}

impl<P: ProcGlue> Drop for VmcmdFile<P> {
    fn drop(&mut self) {
        if let Some(vp) = self.0.vnode() {
            vrele(vp);
        }
    }
}

/// What an `exec_vmcmd` does (`ev_proc`), with the file it does it to.
pub enum Vmcmd<P: ProcGlue> {
    /// `vmcmd_map_pagedvn`: map a range of the file, demand paged.
    MapPagedvn(VmcmdFile<P>),
    /// `vmcmd_map_readvn`: read a range of the file into fresh pages.
    MapReadvn(VmcmdFile<P>),
    /// `vmcmd_map_zero`: zero-filled pages.
    MapZero,
    /// `vmcmd_randomize`: fill with random data (`PT_OPENBSD_RANDOMIZE`).
    Randomize,
    /// `vmcmd_mutable`: let the range be changed (`PT_OPENBSD_MUTABLE`).
    Mutable,
}

/// `struct exec_vmcmd`: one step of building the address space.
pub struct ExecVmcmd<P: ProcGlue> {
    /// `ev_proc` and `ev_vp`.
    pub ev_proc: Vmcmd<P>,
    /// `ev_len`: bytes of memory to be mapped.
    pub ev_len: usize,
    /// `ev_addr`: user virtual address.
    pub ev_addr: usize,
    /// `ev_offset`: offset in the file.
    pub ev_offset: usize,
    /// `ev_prot`: protections for the segment.
    pub ev_prot: VmProt,
    /// `ev_flags`: `VMCMD_*`.
    pub ev_flags: u32,
}

/// `struct exec_vmcmd_set`: the vmcmds, in order; the first
/// [`EXEC_DEFAULT_VMCMD_SETSIZE`] in the set itself (`evs_start`), more in an array of twice
/// the size each time it fills.
pub struct VmcmdSet<P: ProcGlue> {
    /// `evs_start`.
    start: [Option<ExecVmcmd<P>>; EXEC_DEFAULT_VMCMD_SETSIZE],
    /// `evs_cmds` once it is not `evs_start` (`evs_cnt` is its length).
    more: Option<MArray<Option<ExecVmcmd<P>>>>,
    /// `evs_used`: the commands in use, all before the first free slot.
    used: usize,
}

impl<P: ProcGlue> VmcmdSet<P> {
    /// `VMCMDSET_INIT`.
    pub const fn new() -> Self {
        Self {
            start: [const { None }; EXEC_DEFAULT_VMCMD_SETSIZE],
            more: None,
            used: 0,
        }
    }

    /// `evs_used`.
    pub fn len(&self) -> usize {
        self.used
    }

    /// Whether the set has no command.
    pub fn is_empty(&self) -> bool {
        self.used == 0
    }

    /// The set's slots: `evs_cmds[..evs_cnt]`.
    fn slots(&mut self) -> &mut [Option<ExecVmcmd<P>>] {
        match self.more.as_mut() {
            Some(m) => m,
            None => &mut self.start,
        }
    }

    /// The commands, in order.
    pub fn iter(&self) -> impl Iterator<Item = &ExecVmcmd<P>> {
        let slots: &[Option<ExecVmcmd<P>>] = match self.more.as_ref() {
            Some(m) => m,
            None => &self.start,
        };
        slots.iter().map_while(Option::as_ref)
    }

    /// `new_vmcmd` (`NEW_VMCMD`, `NEW_VMCMD2`): one more command at the end. `ENOMEM` when the
    /// larger array cannot be had (the command, and its file's reference, go).
    pub fn push(&mut self, cmd: ExecVmcmd<P>) -> Result<(), Errno> {
        if self.used == self.slots().len() {
            self.extend()?;
        }
        let used = self.used;
        let slot = self.slots().get_mut(used).ok_or(Errno::ENOMEM)?;
        *slot = Some(cmd);
        self.used = used.wrapping_add(1);
        Ok(())
    }

    /// `vmcmdset_extend`: the commands moved into an array of twice the size; the old one, if
    /// it was not the set's own, is freed.
    fn extend(&mut self) -> Result<(), Errno> {
        let old = self.slots();
        let n = old.len().wrapping_mul(2);
        let nv = MArray::new(M_EXEC, M_WAITOK, n, |i| {
            old.get_mut(i).and_then(Option::take)
        });
        self.more = Some(nv.ok_or(Errno::ENOMEM)?);
        Ok(())
    }

    /// `kill_vmcmds`: the commands dropped (each gives its file's reference back), the array
    /// freed, the set empty again.
    pub fn kill(&mut self) {
        self.slots().iter_mut().for_each(|c| *c = None);
        self.more = None;
        self.used = 0;
    }
}

impl<P: ProcGlue> Default for VmcmdSet<P> {
    fn default() -> Self {
        Self::new()
    }
}

/// A command's plain members, as its procedure takes them.
struct Range {
    /// `ev_len`.
    len: usize,
    /// `ev_offset`.
    offset: usize,
    /// `ev_prot`.
    prot: VmProt,
    /// `ev_flags`.
    flags: u32,
}

impl Range {
    /// `VMCMD_IMMUTABLE`'s last step, the range at `addr` made immutable. Its result is
    /// ignored, as the C's.
    fn immutable(&self, vm: &Vmspace, addr: usize) {
        if self.flags & VMCMD_IMMUTABLE != 0 {
            let end = round_page(addr.wrapping_add(self.len));
            let _ = uvm_map_immutable(&vm.vm_map, addr, end, true);
        }
    }
}

/// `round_page(x)` over the C's `u_long`: wraps at the end of the address space.
pub(crate) const fn round_page(x: usize) -> usize {
    x.wrapping_add(PAGE_MASK) & !PAGE_MASK
}

/// `round_page(ev_len)` as a mapping's size: `ENOMEM` for a length no address space holds.
fn map_size(len: usize) -> Result<usize, Errno> {
    match round_page(len) {
        0 => Err(Errno::ENOMEM),
        sz => Ok(sz),
    }
}

/// `exec_process_vmcmds`: runs the package's vmcmds in order, resolving `VMCMD_RELATIVE`
/// addresses against the last `VMCMD_BASE` command, then kills the set. The first error
/// stops the run.
pub fn exec_process_vmcmds<P: ProcGlue>(p: &Thread<P>, evs: &mut VmcmdSet<P>) -> Result<(), Errno> {
    let error = run_vmcmds(p, evs);
    evs.kill();
    error
}

/// [`exec_process_vmcmds`]'s loop.
fn run_vmcmds<P: ProcGlue>(p: &Thread<P>, evs: &mut VmcmdSet<P>) -> Result<(), Errno> {
    let vm = P::user_vmspace(p).ok_or(Errno::EFAULT)?;
    let mut base: Option<usize> = None;
    for vcp in evs.slots().iter_mut().map_while(Option::as_mut) {
        if vcp.ev_flags & VMCMD_RELATIVE != 0 {
            vcp.ev_addr = vcp.ev_addr.wrapping_add(base.ok_or(Errno::ENOEXEC)?);
        }
        exec_run_vmcmd(p, vm, vcp)?;
        // A command of no length is a base as any other: a first segment that is all zeros
        // has one of the file's before its zeros, and the C counts from it too. Nobody has
        // looked at its address, which may lie inside a page; the procedures that map look
        // at theirs, the sum.
        if vcp.ev_flags & VMCMD_BASE != 0 {
            base = Some(vcp.ev_addr);
        }
    }
    Ok(())
}

/// `(*vcp->ev_proc)(p, vcp)`: one command, its address final, in `vm`, `p`'s address space.
pub fn exec_run_vmcmd<P: ProcGlue>(
    p: &Thread<P>,
    vm: &Vmspace,
    cmd: &mut ExecVmcmd<P>,
) -> Result<(), Errno> {
    let at = Range {
        len: cmd.ev_len,
        offset: cmd.ev_offset,
        prot: cmd.ev_prot,
        flags: cmd.ev_flags,
    };
    let addr = &mut cmd.ev_addr;
    match &cmd.ev_proc {
        Vmcmd::MapPagedvn(f) => vmcmd_map_pagedvn(vm, f.file(), addr, &at),
        Vmcmd::MapReadvn(f) => vmcmd_map_readvn(p, vm, f.file(), addr, &at),
        Vmcmd::MapZero => vmcmd_map_zero(vm, addr, &at),
        Vmcmd::Mutable => {
            vmcmd_mutable(vm, *addr, at.len);
            Ok(())
        }
        Vmcmd::Randomize => vmcmd_randomize::<P>(*addr, at.len),
    }
}

/// `vmcmd_map_pagedvn`: handle vmcmd which specifies that a vnode should be mmap'd.
/// appropriate for handling demand-paged text and data segments.
fn vmcmd_map_pagedvn<P: ProcGlue>(
    vm: &Vmspace,
    file: ExecFile<P>,
    addr: &mut usize,
    cmd: &Range,
) -> Result<(), Errno> {
    // note that if you're going to map part of a process as being paged from a vnode, that
    // vnode had damn well better be marked as VTEXT. that's handled in the routine which
    // sets up the vmcmd to call this routine.

    // map the vnode in using uvm_map.
    if cmd.len == 0 {
        return Ok(());
    }
    if (cmd.offset | *addr | cmd.len) & PAGE_MASK != 0 {
        return Err(Errno::EINVAL);
    }
    let vp = file.vnode().ok_or(Errno::EINVAL)?;

    // first, attach to the object
    let uobj = uvn_attach(vp, PROT_READ | PROT_EXEC).ok_or(Errno::ENOMEM)?;

    // do the map
    let error = uvm_map(
        &vm.vm_map,
        addr,
        cmd.len,
        Some(uobj.clone()),
        cmd.offset.cast_signed() as i64,
        0,
        uvm_mapflag(
            cmd.prot,
            PROT_MASK,
            MAP_INHERIT_COPY,
            MADV_NORMAL,
            UVM_FLAG_COPYONW | UVM_FLAG_FIXED,
        ),
    );
    if error.is_err() {
        // error: detach from object
        uobj.detach();
        return error;
    }
    cmd.immutable(vm, *addr);
    Ok(())
}

/// `vmcmd_map_readvn`: handle vmcmd which specifies that a vnode should be read from.
/// appropriate for non-demand-paged text/data segments, i.e. impure objects (a la OMAGIC and
/// NMAGIC).
fn vmcmd_map_readvn<P: ProcGlue>(
    p: &Thread<P>,
    vm: &Vmspace,
    file: ExecFile<P>,
    addr: &mut usize,
    cmd: &Range,
) -> Result<(), Errno> {
    if cmd.len == 0 {
        return Ok(());
    }
    if *addr & PAGE_MASK != 0 {
        return Err(Errno::EINVAL);
    }
    let vp = file.vnode().ok_or(Errno::EINVAL)?;
    let prot = cmd.prot;

    uvm_map(
        &vm.vm_map,
        addr,
        map_size(cmd.len)?,
        None,
        UVM_UNKNOWN_OFFSET,
        0,
        uvm_mapflag(
            prot | PROT_WRITE,
            PROT_MASK,
            MAP_INHERIT_COPY,
            MADV_NORMAL,
            UVM_FLAG_FIXED | UVM_FLAG_OVERLAY | UVM_FLAG_COPYONW,
        ),
    )?;

    vn_rdwr(
        UioRw::UIO_READ,
        vp,
        RdwrBuf::User {
            addr: *addr,
            len: cmd.len,
        },
        cmd.offset.cast_signed() as i64,
        IO_UNIT,
        Cred::real(p.ucred()),
        None,
        Some(p),
    )?;

    if prot & PROT_WRITE == 0 {
        // we had to map in the area at PROT_WRITE so that vn_rdwr() could write to it.
        // however, the caller seems to want it mapped read-only, so now we are going to
        // have to call uvm_map_protect() to fix up the protection. ICK.
        uvm_map_protect(
            p,
            &vm.vm_map,
            *addr,
            round_page(addr.wrapping_add(cmd.len)),
            prot,
            0,
            false,
            true,
        )?;
    }
    cmd.immutable(vm, *addr);
    Ok(())
}

/// `vmcmd_map_zero`: handle vmcmd which specifies a zero-filled address space region.
fn vmcmd_map_zero(vm: &Vmspace, addr: &mut usize, cmd: &Range) -> Result<(), Errno> {
    if cmd.len == 0 {
        return Ok(());
    }
    if *addr & PAGE_MASK != 0 {
        return Err(Errno::EINVAL);
    }

    let stack = if cmd.flags & VMCMD_STACK != 0 {
        UVM_FLAG_STACK
    } else {
        0
    };
    uvm_map(
        &vm.vm_map,
        addr,
        map_size(cmd.len)?,
        None,
        UVM_UNKNOWN_OFFSET,
        0,
        uvm_mapflag(
            cmd.prot,
            PROT_MASK,
            MAP_INHERIT_COPY,
            MADV_NORMAL,
            UVM_FLAG_FIXED | UVM_FLAG_COPYONW | stack,
        ),
    )?;
    cmd.immutable(vm, *addr);
    Ok(())
}

/// `vmcmd_mutable`: handle vmcmd which changes an address space region back to mutable.
fn vmcmd_mutable(vm: &Vmspace, addr: usize, len: usize) {
    if len == 0 {
        return;
    }

    // ev_addr, ev_len may be misaligned, so maximize the region
    let _ = uvm_map_immutable(
        &vm.vm_map,
        trunc_page(addr),
        round_page(addr.wrapping_add(len)),
        false,
    );
}

/// `vmcmd_randomize`: handle vmcmd which specifies a randomized address space region.
fn vmcmd_randomize<P: ProcGlue>(addr: usize, len: usize) -> Result<(), Errno> {
    if len == 0 {
        return Ok(());
    }
    if len > ELF_RANDOMIZE_LIMIT {
        return Err(Errno::EINVAL);
    }

    let size = len.min(PAGE_SIZE);
    let mut page = MArray::new(M_TEMP, M_WAITOK, size, |_| 0u8).ok_or(Errno::ENOMEM)?;
    let error = randomize::<P>(&mut page, addr, len);
    // the bytes went to userland: no copy of them stays in the kernel's memory
    hal::mem::explicit_bzero(&mut page);
    error
}

/// [`vmcmd_randomize`]'s copies of random bytes to the `len` bytes at `addr`, through `page`,
/// which its caller wipes.
fn randomize<P: ProcGlue>(page: &mut [u8], addr: usize, len: usize) -> Result<(), Errno> {
    if len < RANDOMIZE_CTX_THRESHOLD {
        let buf = &mut page[..len];
        arc4random_buf(buf);
        return UserPtr::<u8>::new(addr).copyout_slice(buf);
    }

    let mut slot = None;
    let ctx = arc4random_ctx_new(&mut slot);
    let mut left = len;
    let mut to = addr;
    let mut error = Ok(());
    while left != 0 {
        let sublen = left.min(page.len());
        let buf = &mut page[..sublen];
        arc4random_ctx_buf(ctx, buf);
        error = UserPtr::<u8>::new(to).copyout_slice(buf);
        if error.is_err() {
            break;
        }
        to = to.wrapping_add(sublen);
        left = left.wrapping_sub(sublen);
        sched_pause::<P>();
    }
    arc4random_ctx_free(&mut slot);
    error
}

/// `exec_setup_stack`: Set up the stack segment for an executable.
///
/// Note that the `ep_ssize` parameter must be set to be the current stack limit; this is
/// adjusted in the body of `execve()` to yield the appropriate stack segment usage once the
/// argument length is calculated.
pub fn exec_setup_stack<P: ProcGlue>(
    p: &Thread<P>,
    epp: &mut ExecPackage<'_, P>,
) -> Result<(), Errno> {
    /// Where the stack's maximum extent and its guard start, before the random distance.
    const TOP: usize = USRSTACK - MAXSSIZ - MAXSSIZ_GUARD;
    /// The distances the random placement chooses among, in pages.
    const PAGES: usize = (TOP - VM_MIN_STACK_ADDRESS) >> PAGE_SHIFT;

    // MACHINE_STACK_GROWS_UP: neither arm64 nor amd64.
    let limit = usize::try_from(p.lim_cur(RLIMIT_STACK)).unwrap_or(usize::MAX);
    epp.ep_ssize = round_page(limit);

    // VM_MIN_STACK_ADDRESS is defined on both.
    let dist = match u32::try_from(PAGES) {
        Ok(pages) => arc4random_uniform(pages),
        Err(_) => arc4random(),
    };
    let dist = (dist as usize) << PAGE_SHIFT;

    epp.ep_maxsaddr = TOP.wrapping_sub(dist);
    epp.ep_minsaddr = USRSTACK.wrapping_sub(dist);

    // set up commands for stack. note that this takes *two*, one to map the part of the
    // stack which we can access, and one to map the part which we can't.
    //
    // arguably, it could be made into one, but that would require the addition of another
    // mapping proc, which is unnecessary
    //
    // note that in memory, things assumed to be: 0 ....... ep_maxsaddr <stack> ep_minsaddr
    let bottom = epp.ep_minsaddr.wrapping_sub(epp.ep_ssize);
    epp.ep_vmcmds.push(ExecVmcmd {
        ev_proc: Vmcmd::MapZero,
        ev_len: bottom.wrapping_sub(epp.ep_maxsaddr),
        ev_addr: epp.ep_maxsaddr,
        ev_offset: 0,
        ev_prot: PROT_NONE,
        ev_flags: VMCMD_IMMUTABLE,
    })?;
    epp.ep_vmcmds.push(ExecVmcmd {
        ev_proc: Vmcmd::MapZero,
        ev_len: epp.ep_ssize,
        ev_addr: bottom,
        ev_offset: 0,
        ev_prot: PROT_READ | PROT_WRITE,
        ev_flags: VMCMD_STACK | VMCMD_IMMUTABLE,
    })
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // Host tests for `exec_subr.c`: the set of commands and what it owns, the commands run in
    // a real address space (the kernel's page system on the host), the stack's two.

    use std::vec::Vec;
    use std::{assert, assert_eq};

    use super::*;
    use crate::fs::testfs::{self, F, TestGlue, UBUF, UBUF_LEN};
    use crate::proc::exec::testexec::{Fx, nid};
    use crate::proc::exec::{check_exec, testimage};
    use crate::proc::exec_elf::testelf;
    use crate::testutil::malloc_out;
    use crate::vm::map::{UVM_ET_IMMUTABLE, UVM_ET_STACK};

    const RW: VmProt = PROT_READ | PROT_WRITE;

    fn cmd(ev_proc: Vmcmd<TestGlue>, addr: usize, len: usize, flags: u32) -> ExecVmcmd<TestGlue> {
        ExecVmcmd {
            ev_proc,
            ev_len: len,
            ev_addr: addr,
            ev_offset: 0,
            ev_prot: RW,
            ev_flags: flags,
        }
    }

    /// The commands of `cmds` run: the error, and the set empty after it.
    fn run<const N: usize>(fx: &Fx, cmds: [ExecVmcmd<TestGlue>; N]) -> Result<(), Errno> {
        let mut set = VmcmdSet::new();
        for c in cmds {
            set.push(c).unwrap();
        }
        let error = exec_process_vmcmds(fx.p, &mut set);
        assert!(set.is_empty() && set.iter().next().is_none());
        error
    }

    /// The mappings of the address space: `(start, end, prot, immutable)`.
    fn maps(fx: &Fx) -> Vec<(usize, usize, VmProt, bool)> {
        let g = fx.vm().vm_map.lock_read();
        let all = g.state().addr.iter().filter(|e| e.start() < e.end());
        all.map(|e| {
            let immutable = e.etype() & UVM_ET_IMMUTABLE != 0;
            (e.start(), e.end(), e.protection(), immutable)
        })
        .collect()
    }

    /// The set grows from its own twelve commands to an array of twice as many each time, in
    /// order; the array is `malloc(M_EXEC)`'s, and goes with `kill` or with the set.
    #[test]
    fn the_set_doubles_and_keeps_its_order() {
        let _fx = Fx::new();
        let held = malloc_out(M_EXEC);
        let mut set = VmcmdSet::<TestGlue>::new();
        assert!(set.is_empty());
        for i in 0..100 {
            set.push(cmd(Vmcmd::MapZero, i, 1, 0)).unwrap();
            assert_eq!(set.len(), i + 1);
            assert_eq!(malloc_out(M_EXEC) > held, i >= EXEC_DEFAULT_VMCMD_SETSIZE);
            // the smallest of 12, 24, 48, ... that holds them
            let slots = (0..).map(|n| 12 << n).find(|&slots| slots > i).unwrap();
            assert_eq!(set.slots().len(), slots);
        }
        let addrs: Vec<usize> = set.iter().map(|c| c.ev_addr).collect();
        assert_eq!(addrs, (0..100).collect::<Vec<_>>());
        set.kill();
        assert!(set.is_empty() && set.slots().len() == EXEC_DEFAULT_VMCMD_SETSIZE);
        assert_eq!(malloc_out(M_EXEC), held);
    }

    /// A command that names a file references its vnode until it goes, wherever it was put.
    #[test]
    fn a_command_references_its_file() {
        let fx = Fx::new();
        let mut nd = nid(fx.p, b"/f");
        testfs::set_contents(F, &testelf::static_pie().bytes());
        let mut pack = ExecPackage::new(b"/f").unwrap();
        check_exec(fx.p, &mut pack, &mut nd).unwrap();
        let file = pack.file().unwrap();
        pack.ep_vmcmds.kill();
        let one = testfs::usecounts()[F];
        let mut set = VmcmdSet::new();
        for _ in 0..30 {
            set.push(cmd(Vmcmd::MapReadvn(VmcmdFile::hold(file)), 0, 1, 0))
                .unwrap();
        }
        assert_eq!(testfs::usecounts()[F], one + 30);
        set.kill();
        assert_eq!(testfs::usecounts()[F], one);
        set.push(cmd(Vmcmd::MapPagedvn(VmcmdFile::hold(file)), 0, 1, 0))
            .unwrap();
        drop(set);
        assert_eq!(testfs::usecounts()[F], one);
    }

    /// Relative commands go to their distance from the base command; the protections and the
    /// immutable mark are each command's; a mutable one takes the mark off its pages again.
    #[test]
    fn the_commands_build_the_address_space() {
        let fx = Fx::with_vm();
        let base = 0x4000_0000;
        let mut text = cmd(Vmcmd::MapZero, 0x4000, 0x1000, VMCMD_RELATIVE);
        text.ev_prot = PROT_READ | PROT_EXEC;
        assert_eq!(
            run(
                &fx,
                [
                    cmd(Vmcmd::MapZero, base, 0x1800, VMCMD_BASE | VMCMD_IMMUTABLE),
                    text,
                    cmd(
                        Vmcmd::MapZero,
                        0x8000,
                        0x4000,
                        VMCMD_RELATIVE | VMCMD_IMMUTABLE
                    ),
                    cmd(Vmcmd::Mutable, base + 0x9010, 0x20, 0),
                    // nothing to do, wherever
                    cmd(Vmcmd::MapZero, 0x123, 0, 0),
                    cmd(Vmcmd::Mutable, 0x123, 0, 0),
                    cmd(Vmcmd::Randomize, 0x123, 0, 0),
                ]
            ),
            Ok(())
        );
        assert_eq!(
            maps(&fx),
            [
                (base, base + 0x2000, RW, true),
                (base + 0x4000, base + 0x5000, PROT_READ | PROT_EXEC, false),
                (base + 0x8000, base + 0x9000, RW, true),
                (base + 0x9000, base + 0xa000, RW, false),
                (base + 0xa000, base + 0xc000, RW, true),
            ]
        );
    }

    /// Row 646: a relative command with no base before it is `ENOEXEC`, not a NULL read; the
    /// first error stops the run.
    #[test]
    fn a_relative_command_needs_a_base() {
        let fx = Fx::with_vm();
        let base = 0x4000_0000;
        let zero = |addr, flags| cmd(Vmcmd::MapZero, addr, 0x1000, flags);
        assert_eq!(
            run(&fx, [zero(0x1000, VMCMD_RELATIVE), zero(base, VMCMD_BASE)]),
            Err(Errno::ENOEXEC)
        );
        assert!(maps(&fx).is_empty());
    }

    /// Row 647: a base of no length places the commands that count from it, and one that lies
    /// inside a page makes each of them `EINVAL`, the zero-filled one too.
    #[test]
    fn a_base_of_no_length_places_the_others() {
        let fx = Fx::with_vm();
        testfs::set_contents(F, &testelf::static_pie().bytes());
        let mut pack = ExecPackage::new(b"/f").unwrap();
        check_exec(fx.p, &mut pack, &mut nid(fx.p, b"/f")).unwrap();
        let file = pack.file().unwrap();
        pack.ep_vmcmds.kill();
        let paged = |addr, len, flags| {
            let mut c = cmd(Vmcmd::MapPagedvn(VmcmdFile::hold(file)), addr, len, flags);
            c.ev_prot = PROT_READ;
            c
        };
        let read = || {
            let ev_proc = Vmcmd::MapReadvn(VmcmdFile::hold(file));
            cmd(ev_proc, 0x1000, 0x10, VMCMD_RELATIVE)
        };
        let zero = || cmd(Vmcmd::MapZero, 0x1000, 0x1000, VMCMD_RELATIVE);
        let base = 0x4000_0000;
        for at in [base + 1, base + 0xff0] {
            let first = || paged(at, 0, VMCMD_BASE);
            assert_eq!(run(&fx, [first(), zero()]), Err(Errno::EINVAL));
            assert_eq!(run(&fx, [first(), read()]), Err(Errno::EINVAL));
            let second = paged(0x1000, 0x1000, VMCMD_RELATIVE);
            assert_eq!(run(&fx, [first(), second]), Err(Errno::EINVAL));
            assert_eq!(
                run(&fx, [cmd(Vmcmd::MapZero, at, 0x1000, 0)]),
                Err(Errno::EINVAL)
            );
        }
        assert!(maps(&fx).is_empty());
        assert_eq!(run(&fx, [paged(base, 0, VMCMD_BASE), zero()]), Ok(()));
        assert_eq!(maps(&fx), [(base + 0x1000, base + 0x2000, RW, false)]);
    }

    /// Row 645: a zero-filled range that could not be mapped is an error and leaves what was
    /// there as it was, not immutable.
    #[test]
    fn a_failed_mapping_marks_nothing() {
        let fx = Fx::with_vm();
        let at = 0x4000_0000;
        let zero = |len, flags| cmd(Vmcmd::MapZero, at, len, flags);
        assert_eq!(run(&fx, [zero(0x1000, 0)]), Ok(()));
        assert!(run(&fx, [zero(0x2000, VMCMD_IMMUTABLE)]).is_err());
        assert_eq!(maps(&fx), [(at, at + 0x1000, RW, false)]);
        // sizes and addresses past the end of the address space
        for (addr, len) in [
            (at, usize::MAX),
            (at, usize::MAX - 0x1000),
            (usize::MAX & !PAGE_MASK, 0x2000),
        ] {
            let got = run(&fx, [cmd(Vmcmd::MapZero, addr, len, VMCMD_IMMUTABLE)]);
            assert!(got.is_err(), "{addr:#x} {len:#x}");
        }
        assert_eq!(maps(&fx), [(at, at + 0x1000, RW, false)]);
    }

    /// The two commands that need a file: mapped page aligned from a vnode, whose object the
    /// mapping then holds, or refused.
    #[test]
    fn a_file_is_mapped_page_aligned() {
        let fx = Fx::with_vm();
        testfs::set_contents(F, &testelf::static_pie().bytes());
        let mut nd = nid(fx.p, b"/f");
        let mut pack = ExecPackage::new(b"/f").unwrap();
        check_exec(fx.p, &mut pack, &mut nd).unwrap();
        let file = pack.file().unwrap();
        pack.ep_vmcmds.kill();
        let at = 0x4000_0000;
        let paged = |addr, len, offset| {
            let mut c = cmd(Vmcmd::MapPagedvn(VmcmdFile::hold(file)), addr, len, 0);
            (c.ev_offset, c.ev_prot) = (offset, PROT_READ);
            c
        };
        for (addr, len, offset) in [(at + 1, 0x1000, 0), (at, 0x1001, 0), (at, 0x1000, 0x10)] {
            assert_eq!(
                run(&fx, [paged(addr, len, offset)]),
                Err(Errno::EINVAL),
                "{addr:#x} {len:#x} {offset:#x}"
            );
        }
        let counts = testfs::usecounts();
        assert_eq!(
            run(&fx, [paged(at, 0, 1), paged(at, 0x2000, 0x1000)]),
            Ok(())
        );
        assert_eq!(maps(&fx), [(at, at + 0x2000, PROT_READ, false)]);
        assert_eq!(testfs::usecounts()[F], counts[F] + 1, "the object's");
        // mapped again over it: refused, the object's new reference given back
        assert!(run(&fx, [paged(at, 0x1000, 0)]).is_err());
        let vm = fx.vm();
        crate::vm::map::uvm_unmap(&vm.vm_map, at, at + 0x2000);
        // a file read in has to go to a page's start
        let read = |addr| cmd(Vmcmd::MapReadvn(VmcmdFile::hold(file)), addr, 0x10, 0);
        assert_eq!(run(&fx, [read(at + 0x10)]), Err(Errno::EINVAL));
        // an image in memory has no vnode to map
        testimage::set(&[0; 16]);
        for ev_proc in [Vmcmd::MapPagedvn, Vmcmd::MapReadvn] {
            let c = cmd(ev_proc(VmcmdFile::hold(ExecFile::Image)), at, 0x1000, 0);
            assert_eq!(run(&fx, [c]), Err(Errno::EINVAL));
        }
    }

    /// `PT_OPENBSD_RANDOMIZE`: random bytes over the whole range and not one more, by either
    /// of its two ways; over the limit `EINVAL`, outside the user's memory `EFAULT`; its
    /// buffer is given back.
    #[test]
    fn random_bytes_fill_the_range() {
        let fx = Fx::with_vm();
        let held = malloc_out(M_TEMP);
        let zeros = [0u8; UBUF_LEN];
        let mut got = [0u8; UBUF_LEN];
        for len in [1usize, 28, 511, 512, 1000, UBUF_LEN - 32] {
            UserPtr::<u8>::new(UBUF).copyout_slice(&zeros).unwrap();
            let random = cmd(Vmcmd::Randomize, UBUF + 16, len, 0);
            assert_eq!(run(&fx, [random]), Ok(()));
            UserPtr::<u8>::new(UBUF).copyin_slice(&mut got).unwrap();
            assert!(got[..16].iter().chain(&got[16 + len..]).all(|&b| b == 0));
            let set = got[16..16 + len].iter().filter(|&&b| b != 0).count();
            assert!(set * 10 >= len * 9 || len < 100, "{set} of {len}");
            assert!(len == 1 || set > 0);
        }
        let random = |len| cmd(Vmcmd::Randomize, 0x10, len, 0);
        let most = ELF_RANDOMIZE_LIMIT;
        assert_eq!(run(&fx, [random(most + 1)]), Err(Errno::EINVAL));
        assert_eq!(run(&fx, [random(most)]), Err(Errno::EFAULT));
        assert_eq!(run(&fx, [random(4)]), Err(Errno::EFAULT));
        assert_eq!(malloc_out(M_TEMP), held);
    }

    /// The stack's two commands: the part up to the limit and, below it down to the largest
    /// a stack may be, a range nothing may touch; both under the top, a random number of pages
    /// from it.
    #[test]
    fn the_stack_is_two_ranges() {
        let fx = Fx::with_vm();
        let mut tops = Vec::new();
        for (limit, size) in [(8 << 20, 8 << 20), (0x1001, 0x2000)] {
            fx.limit(RLIMIT_STACK, limit);
            let mut pack = ExecPackage::new(b"x").unwrap();
            exec_setup_stack(fx.p, &mut pack).unwrap();
            assert_eq!(pack.ep_ssize, size);
            assert_eq!(pack.ep_minsaddr - pack.ep_maxsaddr, MAXSSIZ + MAXSSIZ_GUARD);
            assert!(pack.ep_minsaddr <= USRSTACK && pack.ep_maxsaddr >= VM_MIN_STACK_ADDRESS);
            let c: Vec<_> = pack.ep_vmcmds.iter().collect();
            assert_eq!(c.len(), 2);
            assert_eq!((c[0].ev_addr, c[0].ev_prot), (pack.ep_maxsaddr, PROT_NONE));
            assert_eq!(c[0].ev_addr + c[0].ev_len, c[1].ev_addr);
            assert_eq!(c[1].ev_addr + c[1].ev_len, pack.ep_minsaddr);
            assert_eq!((c[1].ev_len, c[1].ev_prot), (size, RW));
            tops.push(pack.ep_minsaddr);

            let (bottom, top) = (pack.ep_minsaddr - size, pack.ep_minsaddr);
            assert_eq!(exec_process_vmcmds(fx.p, &mut pack.ep_vmcmds), Ok(()));
            let m = maps(&fx);
            assert_eq!(
                m,
                [
                    (pack.ep_maxsaddr, bottom, PROT_NONE, true),
                    (bottom, top, RW, true)
                ]
            );
            {
                let g = fx.vm().vm_map.lock_read();
                assert!(g.lookup(bottom).unwrap().etype() & UVM_ET_STACK != 0);
                assert!(g.lookup(bottom - 1).unwrap().etype() & UVM_ET_STACK == 0);
            }
            // the next exec's empty address space
            assert!(
                crate::vm::map::uvmspace_exec(
                    fx.vm(),
                    hal::arch::current::vmparam::VM_MIN_ADDRESS,
                    hal::arch::current::vmparam::VM_MAXUSER_ADDRESS
                )
                .is_none()
            );
            assert!(maps(&fx).is_empty());
        }
        assert!(tops[0] != tops[1], "a random number of pages: {tops:x?}");
    }

    /// The sizes the C's macros give at the edges.
    #[test]
    fn sizes_round_as_the_c_s() {
        assert_eq!(round_page(0), 0);
        assert_eq!(round_page(1), PAGE_SIZE);
        assert_eq!(round_page(PAGE_SIZE), PAGE_SIZE);
        assert_eq!(round_page(usize::MAX), 0, "wraps, as the C's");
        assert_eq!(map_size(usize::MAX), Err(Errno::ENOMEM));
        assert_eq!(map_size(PAGE_SIZE + 1), Ok(2 * PAGE_SIZE));
    }
}
/* </TESTS> */
