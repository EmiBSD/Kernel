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
/* </LICENSES> */

/* <CODE> */
//! amd64's copies to and from user memory, `copy.S`, behind `hal::user`'s typed copies, and the
//! places a fault in one resumes at.
//!
//! Upstream: sys/arch/amd64/amd64/copy.S @ 3ce1f3f79392
//! LZ: sys/arch/amd64/amd64/copy.rs@e8249449d905
//!
//! **What the assembly checks**, the C's, each kept: the user range's end does not overflow
//! (`jc`) and is not above `VM_MAXUSER_ADDRESS` (`ja`) before the first access, for `copyin` and
//! `copyout`; `copyinstr` and `copyoutstr` stop at `VM_MAXUSER_ADDRESS`, and at `len` with
//! `ENAMETOOLONG`; `pcb_onfault` (the running thread's pcb, `ci_curpcb`) is saved, pointed at the
//! routine's fault exit for the copy and put back on every exit, so a page fault that nobody
//! serves is `EFAULT` (`trap.rs`'s recovery). `copyin32` also refuses an address that is not a
//! multiple of 4, and its four bytes are one access. The kernel side is a slice here, so only the
//! user address can be wrong; but for [`copy_raw`], whose kernel side is its caller's to answer
//! for.
//!
//! **User memory is open** only between `STAC` and `CLAC`, where the C has them, for a CPU with
//! SMAP. Both are places of the `.codepatch` table: until N10.7 patches them each is the `lfence`
//! the C has before `cpu_attach`, and `CR4.SMAP` is off.
//!
//! ## Deviations
//! - No retguard.
//! - A copy with no thread's pcb on the CPU answers `EFAULT` without entering the routine
//!   (`no_thread_efault`), as arm64's.
//!
//! ## Redesign
//! - As arm64's `copy.rs`: safe functions over slices, `kcopy` by direction, [`copy_raw`] for a
//!   window's legs.
//! - LZ had the C's `.nofault` table; [`is_copy_fault`] is its two rows.
//! - [`phys_copy`] (N10.4.14) is the crash dump's: between pages of the direct map, with no fault exit.

use core::arch::{asm, global_asm};
use core::mem::offset_of;

use super::include::codepatch::{CPTAG_CLAC, CPTAG_STAC};
use super::include::pcb::Pcb;
use super::include::vmparam::VM_MAXUSER_ADDRESS;
use super::msr::Msr;
use super::switch::with_curpcb;
use crate::cpu::CORE_CURPCB;
use crate::user::{DumpCopy, RawCopy};
use sysdefs::base::errno::Errno;

global_asm!(
    include_str!("copy.S"),
    CI_CURPCB = const CORE_CURPCB,
    PCB_ONFAULT = const offset_of!(Pcb, pcb_onfault),
    VM_MAXUSER_ADDRESS = const VM_MAXUSER_ADDRESS,
    CPTAG_STAC = const CPTAG_STAC,
    CPTAG_CLAC = const CPTAG_CLAC,
    EFAULT = const Errno::EFAULT.as_i32(),
    ENAMETOOLONG = const Errno::ENAMETOOLONG.as_i32(),
    options(att_syntax)
);

/// The C entry points; every one returns 0 or an errno.
mod sym {
    // SAFETY: the items name the routines defined above in this crate (`copy.S`) by their symbols,
    // with the C prototypes they implement (System V: the arguments in `%rdi`, `%rsi`, `%rdx`
    // and `%rcx`, the `int` result in `%eax`, the direction flag clear on every exit); each call
    // site states what its arguments must be. The two fault exits, and the two places inside
    // `rdmsr_safe`, are declared for their addresses and never called.
    unsafe extern "C" {
        pub(super) fn copyin(uaddr: *const u8, kaddr: *mut u8, len: usize) -> i32;
        pub(super) fn copyout(kaddr: *const u8, uaddr: *mut u8, len: usize) -> i32;
        pub(super) fn kcopy(src: *const u8, dst: *mut u8, len: usize) -> i32;
        pub(super) fn copyinstr(
            uaddr: *const u8,
            kaddr: *mut u8,
            len: usize,
            done: *mut usize,
        ) -> i32;
        pub(super) fn copyoutstr(
            kaddr: *const u8,
            uaddr: *mut u8,
            len: usize,
            done: *mut usize,
        ) -> i32;
        pub(super) fn copy_fault();
        pub(super) fn copystr_fault();
        pub(super) fn rdmsr_safe(msr: u32, data: *mut u64) -> i32;
        pub(super) fn rdmsr_safe_fault();
        pub(super) fn rdmsr_resume();
    }
}

/// Whether a copy may resume at `onfault` (`__nofault_start[]`): it is one of the two exits.
pub(super) fn is_copy_fault(onfault: usize) -> bool {
    onfault == sym::copy_fault as *const () as usize
        || onfault == sym::copystr_fault as *const () as usize
}

/// `rdmsr_safe(msr, &data)`: what the register has, `None` when the processor has no such register.
pub(super) fn rdmsr_safe(msr: Msr) -> Option<u64> {
    let mut data = 0;
    // SAFETY: the routine (`copy.S`) reads the register, which changes nothing, and stores it at
    // `data`, a `u64` of this frame that nothing else names. When the processor refuses, the trap
    // handler goes on at `rdmsr_resume` ([`rdmsr_recovery`]), which answers 1 with the stack as it
    // was at the read, so the routine returns to here either way.
    (unsafe { sym::rdmsr_safe(msr as u32, &raw mut data) } == 0).then_some(data)
}

/// Where a general protection fault at `rip` goes on: `rdmsr_safe`'s other end, when it is the read
/// of the register that the processor refused; `None` for every other fault.
pub(super) fn rdmsr_recovery(rip: usize) -> Option<usize> {
    (rip == sym::rdmsr_safe_fault as *const () as usize)
        .then_some(sym::rdmsr_resume as *const () as usize)
}

/// `EFAULT` when `ci_curpcb` is null: every routine arms its fault exit through it, which is a write
/// to the pcb. Once it is not null it stays so for the copy: a thread that sleeps in one comes back
/// with its own.
fn no_thread_efault() -> Result<(), Errno> {
    if with_curpcb(|pcb| pcb.is_none()) {
        Err(Errno::EFAULT)
    } else {
        Ok(())
    }
}

/// An assembly routine's `int` as a `Result`.
fn errno(rc: i32) -> Result<(), Errno> {
    if rc == 0 {
        Ok(())
    } else {
        Err(Errno::from_raw(rc).unwrap_or(Errno::EFAULT))
    }
}

/// `copyin(uaddr, kbuf, kbuf.len())`: `EFAULT` when the user range is not mapped user memory.
pub(crate) fn copyin(uaddr: usize, kbuf: &mut [u8]) -> Result<(), Errno> {
    no_thread_efault()?;
    let ua = core::ptr::with_exposed_provenance::<u8>(uaddr);
    // SAFETY: the kernel side is `kbuf`, valid for writes of its length and borrowed exclusively
    // for the call; the routine writes only inside it. The user side is checked by the routine to
    // end at or below `VM_MAXUSER_ADDRESS`, without overflow, before it is read, and a fault there
    // exits with `EFAULT` (the module's checks); user memory holds no Rust object, so the read
    // invalidates no reference. What the routine stores besides is its fault exit, in the running
    // thread's `pcb_onfault`, a `Cell` of this CPU's: the test above found the pcb.
    errno(unsafe { sym::copyin(ua, kbuf.as_mut_ptr(), kbuf.len()) })
}

/// `copyin32(uaddr, &v)`: the aligned 32-bit word at `uaddr`, read in one access.
pub(crate) fn copyin32(uaddr: usize) -> Result<u32, Errno> {
    if !uaddr.is_multiple_of(size_of::<u32>()) {
        return Err(Errno::EFAULT);
    }
    // copyin(9) is implemented as a single operation for four aligned bytes: one `movsl`.
    let mut word = [0u8; 4];
    copyin(uaddr, &mut word)?;
    Ok(u32::from_ne_bytes(word))
}

/// `copyout(kbuf, uaddr, kbuf.len())`.
pub(crate) fn copyout(kbuf: &[u8], uaddr: usize) -> Result<(), Errno> {
    no_thread_efault()?;
    let ua = core::ptr::with_exposed_provenance_mut::<u8>(uaddr);
    // SAFETY: as for `copyin`, the kernel side `kbuf` only read and the user side written after
    // the same checks.
    errno(unsafe { sym::copyout(kbuf.as_ptr(), ua, kbuf.len()) })
}

/// `copyinstr(uaddr, kbuf, kbuf.len(), &done)`: the bytes copied, the NUL included.
pub(crate) fn copyinstr(uaddr: usize, kbuf: &mut [u8]) -> Result<usize, Errno> {
    no_thread_efault()?;
    let mut done = 0usize;
    let ua = core::ptr::with_exposed_provenance::<u8>(uaddr);
    // SAFETY: as for `copyin`: the routine writes at most `kbuf.len()` bytes into `kbuf` and reads
    // no user address from `VM_MAXUSER_ADDRESS` on; `done` is a local it writes once.
    errno(unsafe { sym::copyinstr(ua, kbuf.as_mut_ptr(), kbuf.len(), &raw mut done) })?;
    Ok(done)
}

/// `copyoutstr(kbuf, uaddr, kbuf.len(), &done)`: the bytes copied, the NUL included.
pub(crate) fn copyoutstr(kbuf: &[u8], uaddr: usize) -> Result<usize, Errno> {
    no_thread_efault()?;
    let mut done = 0usize;
    let ua = core::ptr::with_exposed_provenance_mut::<u8>(uaddr);
    // SAFETY: as for `copyinstr`, with the kernel side `kbuf` only read, at most its length, and
    // the user side written.
    errno(unsafe { sym::copyoutstr(kbuf.as_ptr(), ua, kbuf.len(), &raw mut done) })?;
    Ok(done)
}

/// `kcopy(kaddr, kbuf, len)`: the bytes at the kernel address `kaddr`; a fault that nobody serves
/// is `EFAULT` instead of a panic.
///
/// # Safety
///
/// `[kaddr, kaddr + kbuf.len())` holds no Rust object that anything writes during the copy (a page
/// of it that is not mapped is allowed: that fault is the `EFAULT`).
pub(crate) unsafe fn kcopy_in(kaddr: usize, kbuf: &mut [u8]) -> Result<(), Errno> {
    no_thread_efault()?;
    let s = core::ptr::with_exposed_provenance::<u8>(kaddr);
    // SAFETY: the routine reads the caller's range, by its guarantee no Rust object that is written
    // meanwhile, and writes `kbuf`, borrowed exclusively for the call, never past its length.
    errno(unsafe { sym::kcopy(s, kbuf.as_mut_ptr(), kbuf.len()) })
}

/// `kcopy(kbuf, kaddr, len)`.
///
/// # Safety
///
/// `[kaddr, kaddr + kbuf.len())` holds no Rust object that anything references during the copy (a
/// page of it that is not mapped is allowed).
pub(crate) unsafe fn kcopy_out(kbuf: &[u8], kaddr: usize) -> Result<(), Errno> {
    no_thread_efault()?;
    let d = core::ptr::with_exposed_provenance_mut::<u8>(kaddr);
    // SAFETY: the routine reads `kbuf`, borrowed for the call, never past its length, and writes the
    // caller's range, by its guarantee no Rust object's memory.
    errno(unsafe { sym::kcopy(kbuf.as_ptr(), d, kbuf.len()) })
}

/// `copyout(src, dst, len)`, `copyin(src, dst, len)` or `kcopy(src, dst, len)`, as `kind` says,
/// between raw addresses: a `hal::user::ForeignWindow`'s legs to and from a uio's iovecs, where
/// neither side is a slice. A fault that nobody serves on either side is `EFAULT`.
///
/// # Safety
///
/// Each kernel side (`src` of `Out`, `dst` of `In`, both of `Kernel`) is `len` bytes that hold no
/// Rust object anything references during the copy (a page of it that is not mapped is allowed). A
/// user side may be any address: the routine checks it.
pub(crate) unsafe fn copy_raw(
    kind: RawCopy,
    src: usize,
    dst: usize,
    len: usize,
) -> Result<(), Errno> {
    no_thread_efault()?;
    let s = core::ptr::with_exposed_provenance::<u8>(src);
    let d = core::ptr::with_exposed_provenance_mut::<u8>(dst);
    // SAFETY: the kernel sides are the caller's: by its guarantee no Rust object is referenced
    // there during the copy, so reading or writing them invalidates no reference. A user side is
    // checked by the routine to end at or below `VM_MAXUSER_ADDRESS`, without overflow, before
    // the first access, and holds no Rust object. A fault on either side exits with `EFAULT`. No
    // slice or reference of either is made here.
    errno(unsafe {
        match kind {
            RawCopy::Out => sym::copyout(s, d, len),
            RawCopy::In => sym::copyin(s, d, len),
            RawCopy::Kernel => sym::kcopy(s, d, len),
        }
    })
}

/// The `memcpy` of `dumpsys` to `dumpmem_vaddr`: a page of the machine's memory to the crash dump's
/// own below 4 GB, by words. It uses no stack, asks for no thread and cannot fault.
pub(crate) fn phys_copy(copy: &DumpCopy) {
    let (from, to, len) = copy.parts();
    // SAFETY: a `DumpCopy` is made by `DumpBounce::fill` alone, which has checked what this counts
    // on (its docs): `len / 8` words at `from` and at `to` are addresses of the direct map, which
    // maps all of them for the kernel's whole run, so no access faults; the two have no byte in
    // common; and the words at `to` are the bounce's, which are writable and which nothing else, of
    // Rust's or of a device's, names. The words at `from` are any memory of the machine: objects,
    // the running stack, the page tables. They are only read, and by the instruction, never by a
    // load of Rust's: the block may read memory (it does not say `nomem`), so the compiler has
    // written what it keeps in registers to whatever object this code can reach, and what another
    // CPU writes meanwhile gives a word that is old or new, which is what a dump says of a machine
    // that was not stopped. No value of Rust's is made of those words. The instruction goes
    // forward, since the direction flag is clear on entry to every block, and changes the three
    // registers named and nothing else.
    unsafe {
        asm!(
            "rep movsq",
            inout("rcx") len / size_of::<u64>() => _,
            inout("rsi") from => _,
            inout("rdi") to => _,
            options(nostack, preserves_flags)
        );
    }
}
/* </CODE> */
