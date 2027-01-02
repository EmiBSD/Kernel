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
//! `UserPtr<T>`, `AbiPod` and `abi_pod!`: the typed `copyin(9)`/`copyout(9)`.
//!
//! The C copies a structure with `copyin(uaddr, &obj, sizeof(obj))`, trusting the type to be
//! plain bytes; LZ marks such types with an `unsafe trait AbiPod` and an `unsafe impl` per
//! type (about 200, `sys/machine/copy.rs`), each an `unsafe` the type's owner must vouch for.
//! Here (decision 17) [`AbiPod`] is a safe trait whose impls only [`abi_pod!`] writes (and the
//! primitives below): the macro checks at compile time that every field listed is exactly of
//! the type listed, that every field type is itself `AbiPod`, and that the fields, in the
//! order listed, tile the structure with no byte of padding, and that they are all its fields
//! (an exhaustive destructuring: a field left out, even a zero-sized one, or a union does not
//! compile). So every byte
//! of a value is initialised, every bit pattern is a valid value, and the one `unsafe` that
//! views a value as bytes lives here. `cargo xtask lz check` refuses an `impl AbiPod` written
//! by hand (the premise the byte views' `SAFETY:` arguments rest on, like `Adapter`'s).
//!
//! A [`UserPtr<T>`] is a user address typed by what it points at: [`UserPtr::copyin`] and
//! [`UserPtr::copyout`] move a whole `T`, the slice forms move `[T]` (`kevent(2)`'s arrays),
//! [`UserPtr::copyinstr`] a NUL-terminated string. The copies themselves are the machine's,
//! `hal`'s own since N4.8b (`arch/arm64/copy.rs`: `copy.S` and `copystr.S` with
//! `pcb_onfault`; the host's double, `arch/host/copy.rs`): safe functions whose kernel side
//! is the byte slice they are given and whose user side the assembly checks (user half, no
//! overflow, unprivileged accesses, a fault `EFAULT`), so they alias nothing of the kernel's.
//! The machine's kernel copies (`kcopy_in`, `kcopy_out`) reach kernel memory by address and
//! are `unsafe`: `hal` calls them only through a [`ForeignWindow`], the one
//! [`KcopyToken`], the one [`XsKcopyToken`] and the one [`BufKcopyToken`], below.
//!
//! A [`ForeignWindow`] is a run of kernel virtual addresses onto pages of another address
//! space (`uvm_io`'s `uvm_map_extract` of a process's range into `kernel_map` for
//! `kern.proc_args`, `sys_kbind`'s of the caller's own page): those pages are also mapped
//! and written by their own process, so no Rust reference to them may exist, and a page may
//! go away under the copy. The window is never referenced: [`ForeignWindow::read_at`] and
//! [`ForeignWindow::write_at`] copy through it with the machine's `kcopy`, which turns a
//! fault into `EFAULT` (`pcb_onfault`), as the C's `uiomove`/`kcopy` on the window do. Only
//! the kernel map's token mints one ([`KernelMapper::foreign_window`]): its holder vouches,
//! as for every address it maps, that the range is its own and that no Rust object lives in
//! it (`sys/hal/mem/trust.rs`); the window bounds every copy (one past its end panics). Since
//! N5.9 a window is also made over a memory object the kernel maps itself (tmpfs's aobj,
//! whose pages a user mapping of the same file may write meanwhile), and copies straight to
//! and from a uio's iovecs: to and from user addresses the assembly checks (`copyout_at`,
//! `copyin_at`), and to and from kernel buffers for the one holder of the
//! [`WindowKcopyToken`] (`kcopy_to`, `kcopy_from`): `kernel::file::uio`'s window leg of
//! `uiomove`, so no other code that holds a window can name a kernel address to it.
//!
//! A [`KcopyToken`] is the one holder of `kcopy` onto kernel addresses it names itself:
//! `uiomove(9)` (`kernel::file::uio`), whose `UIO_SYSSPACE` iovecs are kernel buffers their
//! builders vouch for (`struct uio`'s contract), takes it once ([`KcopyToken::take`]). It is
//! decision 30's documented trust, as the memory bridges' (`sys/hal/mem/trust.rs`): nothing
//! here can check the addresses, and the token goes when such an iovec is a type that lends
//! its buffer.
//!
//! A user copy may fault on a page of a file, which the pager reads in without the net lock: so
//! none is made while the running process holds that lock for writing through a witness, or lent to
//! a proof (`hal::sync::netlock::held_fast`), as each asserts under `diagnostic`, and the host's
//! double always.
//!
//! **Where `hal` has no copy of the machine's** (amd64 until N10): every copy fails with
//! `EFAULT`, as before a registration did.
//!
//! ## Redesign
//! - `copyin(uaddr, &obj, sizeof(obj))` -> `UserPtr::<T>::new(uaddr).copyin()`, returning the
//!   value; `copyout(&obj, uaddr, sizeof(obj))` -> `.copyout(&obj)`. The size is the type's,
//!   so it cannot disagree with the object.
//! - The `unsafe impl AbiPod for T {}` of each owner -> `abi_pod!(T { field: Type, ... })`
//!   beside the type, checked by the compiler; the legacy trait of `sys/machine/copy.rs` stays
//!   for its legacy users until each type's owner moves.
//! - N3.5 S0: `kcopy(src, dst, len)` onto a window of extracted pages, an `unsafe fn` over two
//!   raw pointers in LZ (`uvm_mmap.rs` `sys_kbind`, `uvm_io.rs`'s slice over the window) ->
//!   [`ForeignWindow`], minted by the kernel map's token, whose `read_at`/`write_at` copy a
//!   bounded range through the bridge's `kcopy_in`/`kcopy_out`: the copy is the machine's,
//!   with its fault recovery; the kernel never holds a reference to the foreign pages.
//! - N4.7a: an ioctl's argument arrives in the kernel as the bytes `sys_ioctl` copied in
//!   (`FileOps::ioctl`'s `data: &mut [u8]`, the C's `caddr_t data` cast to the command's
//!   structure); [`pod_from_bytes`] and [`pod_to_bytes`] are that cast for an `AbiPod` type,
//!   a copy over the byte views below (no `unsafe` of their own), bounded by the slice. LZ's
//!   `ioctl_arg`/`ioctl_ret` (`sys/sys/ioctl.rs`, three `unsafe` over the legacy trait) stay
//!   for their legacy users.
//! - N4.6b: [`bytes_of`] and [`bytes_of_mut`] are public (no new `unsafe`: the two blocks were
//!   here), so that `bsd`'s `SysctlPlain` is a blanket over `AbiPod` and its 12 `unsafe impl`s
//!   go.
//! - N5.9t1: a window's second maker, the kernel's `uvm_map(kernel_map, .., aobj, ..)`
//!   (`kernel::vm::km::ObjectWindow`, tmpfs's data path), and its legs straight to and from a
//!   uio's iovecs: [`ForeignWindow::copyout_at`], [`ForeignWindow::copyin_at`],
//!   [`ForeignWindow::kcopy_to`] and [`ForeignWindow::kcopy_from`], one private `raw` over the
//!   machine's `copy_raw` (the C's `uiomove((void *)va + off, n, uio)`: one copy per byte, no
//!   bounce, no slice of the window). The two kernel-address legs take a
//!   [`WindowKcopyToken`], one per kernel, taken by `kernel::file::uio` (review 1's B2: a safe
//!   copy onto any kernel address its caller names, open to whoever holds a window, would
//!   have been the arbitrary kernel write decision 13 of N4.8 refused).
//! - N4.8b: the `UserCopy` bridge is gone: the copies are the machine's, `hal`'s own
//!   (`crate::arch::current::copy`); `bsd`'s `uiomove`'s `UIO_SYSSPACE` leg, an `unsafe`
//!   `kcopy` over raw pointers in LZ (`kern_subr.rs`), is the [`KcopyToken`]'s safe copy
//!   (the user's decision 13 of N4.8: `kcopy` itself `pub(crate)`, behind the window and the
//!   token).
//! - N7.10c (the user's F1, 2026-12-17): a third token of the same shape, [`XsKcopyToken`],
//!   for a SCSI transfer's data the kernel has only as an address (the C's `memcpy` to and
//!   from `xs->data` in an adapter); its two copies and the [`KcopyToken`]'s share two private
//!   functions (`vouched_kcopy_in`, `vouched_kcopy_out`) that hold the two `unsafe` blocks
//!   the [`KcopyToken`] had, so the third holder adds none.
//! - N7.12b (the user's F1, 2026-12-19): a fourth of the same shape, [`BufKcopyToken`], for
//!   a busy buffer's data the kernel has only as an address (physio's window or bounce,
//!   softraid's chunk I/O), which a disk driver that moves the bytes
//!   with the CPU (rd(4), vnd(4): the C's `memcpy` to and from `bp->b_data`) reaches through
//!   `kernel::fs::buf`'s `BufRef::data_read`/`data_write`, never the token; its copies go
//!   through the same two private functions, so it adds no `unsafe` either.
//! - N9.7: a fifth, [`PhysKcopyToken`], for `/dev/mem` (mm(4)), which names physical addresses
//!   and borrowed `uiomove`'s [`KcopyToken`] until then: each token has one holder and one kind
//!   of address again. It takes the physical address and maps it itself, so its holder can
//!   name nothing outside the direct map; its copies go through the same two functions.
//! - N10.4.14: [`DumpBounce`], the memory below 4 GB that a crash dump's pages go through (the C's
//!   `memcpy` to `dumpmem_vaddr` in `dumpsys`): the one place its copies write is the memory it was
//!   made of. They are not the tokens': a dump copies any page of the machine, the running stack
//!   too, and in a panic between two threads, so its copy is one of the machine's (`phys_copy`), with
//!   no fault to come back from and nothing on the stack.

use core::marker::PhantomData;
use core::mem::MaybeUninit;
#[cfg(any(not(target_os = "none"), target_arch = "x86_64"))]
use core::ops::Range;
#[cfg(any(not(target_os = "none"), target_arch = "x86_64"))]
use sysdefs::base::param::PAGE_SIZE;
use sysdefs::base::pod::AbiPod;

use core::sync::atomic::{AtomicBool, Ordering};

use crate::assert::{hal_panic, kassert};
use crate::sync::netlock::held_fast;
#[cfg(any(not(target_os = "none"), target_arch = "x86_64"))]
use crate::sync::once::OnceStatic;
use crate::vm::pmap;
#[cfg(any(
    not(target_os = "none"),
    target_arch = "x86_64",
    target_arch = "aarch64"
))]
use crate::vm::pmap::KernelMapper;
use sysdefs::base::errno::Errno;
use sysdefs::base::types::{Paddr, Vaddr};

/// The machine's copies (`copy.S`, `copystr.S`; the host's double).
use crate::arch::current::copy as machine;

/// Which machine routine a raw copy is (`arch/<machine>/copy.rs`'s `copy_raw`): the legs of a
/// [`ForeignWindow`] to and from a uio's iovecs, where neither side is a slice.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RawCopy {
    /// `copyout(src, dst, len)`: the kernel's `src` to the user's `dst`.
    Out,
    /// `copyin(src, dst, len)`: the user's `src` to the kernel's `dst`.
    In,
    /// `kcopy(src, dst, len)`: kernel to kernel, a fault being `EFAULT`.
    Kernel,
}

/// The direction of a [`ForeignWindow`]'s raw leg, seen from the window.
#[cfg(any(
    not(target_os = "none"),
    target_arch = "x86_64",
    target_arch = "aarch64"
))]
#[derive(Clone, Copy)]
enum WindowLeg {
    /// The window to a user address (`copyout`).
    ToUser,
    /// A user address to the window (`copyin`).
    FromUser,
    /// The window to a kernel buffer (`kcopy`).
    ToKernel,
    /// A kernel buffer to the window (`kcopy`).
    FromKernel,
}

/// A run of kernel virtual addresses onto pages no Rust object occupies: another address
/// space's (`uvm_io`'s and `sys_kbind`'s extracted window) or a memory object's (tmpfs's
/// `uvm_map` of its aobj): copied through, never referenced. Made only by the kernel map's
/// token ([`KernelMapper::foreign_window`]), which it borrows.
#[cfg(any(
    not(target_os = "none"),
    target_arch = "x86_64",
    target_arch = "aarch64"
))]
pub struct ForeignWindow<'m> {
    va: Vaddr,
    len: usize,
    _token: &'m KernelMapper,
}

#[cfg(any(
    not(target_os = "none"),
    target_arch = "x86_64",
    target_arch = "aarch64"
))]
impl ForeignWindow<'_> {
    /// The window's first address.
    pub fn va(&self) -> Vaddr {
        self.va
    }

    /// The window's length in bytes.
    pub fn len(&self) -> usize {
        self.len
    }

    /// Whether the window is empty.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// `kcopy(va + off, buf, buf.len())`: the window's bytes from `off` into `buf`; `EFAULT`
    /// when a page faults (or where `hal` has no copy). A range past the window's end panics:
    /// the C would copy beyond what it extracted.
    pub fn read_at(&self, off: usize, buf: &mut [u8]) -> Result<(), Errno> {
        let kva = self.at(off, buf.len());
        if buf.is_empty() {
            return Ok(());
        }
        // SAFETY: `[kva, kva + buf.len())` lies inside the window (`at` checked it), which the
        // kernel map's token minted over a range its holder's `uvm_map_extract` or `uvm_map`
        // of an aobj not marked as viewed by `hal` put in the kernel map (the token's
        // contract, `foreign_window`): pages no Rust object occupies, mapped while the window
        // lives; another mapping of the same pages may write them meanwhile, which the copy
        // tolerates (it is the C's `kcopy`, no reference made), and a page not resident yet
        // faults in (`uvm_fault`) or is `EFAULT` (`pcb_onfault`). `buf` is the caller's,
        // borrowed for the copy.
        unsafe { machine::kcopy_in(kva, buf) }
    }

    /// `kcopy(src, va + off, src.len())`: `src` into the window from `off`; `EFAULT` when a
    /// page faults (or where `hal` has no copy). A range past the window's end panics.
    pub fn write_at(&self, off: usize, src: &[u8]) -> Result<(), Errno> {
        let kva = self.at(off, src.len());
        if src.is_empty() {
            return Ok(());
        }
        // SAFETY: as in `read_at`: the range lies inside the window, the pages of an
        // extracted range or of an aobj not marked as viewed by `hal`, which no Rust object
        // occupies, mapped while the window lives; another mapping may write them meanwhile
        // (no reference is made), and a page not resident yet faults in or is `EFAULT`.
        unsafe { machine::kcopy_out(src, kva) }
    }

    /// `copyout(va + off, uaddr, n)`: `n` bytes of the window from `off` to the user address
    /// `uaddr`, with no kernel slice between (a `UIO_USERSPACE` read of the C's
    /// `uiomove((void *)va + off, n, uio)`); `EFAULT` when a page of either side faults (or
    /// where `hal` has no copy). A range past the window's end panics.
    pub fn copyout_at(&self, off: usize, uaddr: usize, n: usize) -> Result<(), Errno> {
        self.raw(WindowLeg::ToUser, off, uaddr, n)
    }

    /// `copyin(uaddr, va + off, n)`: `n` bytes from the user address `uaddr` into the window
    /// from `off` (a `UIO_USERSPACE` write); `EFAULT` when a page of either side faults. A
    /// range past the window's end panics.
    pub fn copyin_at(&self, off: usize, uaddr: usize, n: usize) -> Result<(), Errno> {
        self.raw(WindowLeg::FromUser, off, uaddr, n)
    }

    /// `kcopy(va + off, kva, n)`: `n` bytes of the window from `off` to the kernel buffer at
    /// `kva`, for the holder of the [`WindowKcopyToken`] alone (`kernel::file::uio`'s window leg
    /// of `uiomove`, whose `kva` is a `UIO_SYSSPACE` read's iovec: its builder vouches for the
    /// buffer, `struct uio`'s contract); `EFAULT` when a page faults. A range past the
    /// window's end panics.
    pub fn kcopy_to(
        &self,
        _token: &WindowKcopyToken,
        off: usize,
        kva: usize,
        n: usize,
    ) -> Result<(), Errno> {
        self.raw(WindowLeg::ToKernel, off, kva, n)
    }

    /// `kcopy(kva, va + off, n)`: `n` bytes of the kernel buffer at `kva` (a `UIO_SYSSPACE`
    /// write's iovec, vouched for as in [`ForeignWindow::kcopy_to`]) into the window from
    /// `off`, for the [`WindowKcopyToken`]'s holder alone; `EFAULT` when a page faults. A
    /// range past the window's end panics.
    pub fn kcopy_from(
        &self,
        _token: &WindowKcopyToken,
        off: usize,
        kva: usize,
        n: usize,
    ) -> Result<(), Errno> {
        self.raw(WindowLeg::FromKernel, off, kva, n)
    }

    /// The four raw legs: the window's `n` bytes at `off` and the address `other`, in the
    /// direction and with the routine `leg` names.
    fn raw(&self, leg: WindowLeg, off: usize, other: usize, n: usize) -> Result<(), Errno> {
        let kva = self.at(off, n);
        if n == 0 {
            return Ok(());
        }
        kassert!(matches!(leg, WindowLeg::ToKernel | WindowLeg::FromKernel) || !held_fast());
        let (kind, src, dst) = match leg {
            WindowLeg::ToUser => (RawCopy::Out, kva, other),
            WindowLeg::FromUser => (RawCopy::In, other, kva),
            WindowLeg::ToKernel => (RawCopy::Kernel, kva, other),
            WindowLeg::FromKernel => (RawCopy::Kernel, other, kva),
        };
        // SAFETY: the window's side, `[kva, kva + n)`, lies inside the window (`at`
        // checked it), which the kernel map's token minted over a range its holder's
        // `uvm_map_extract` or `uvm_map` of an aobj not marked as viewed by `hal` put in
        // the kernel map (the token's
        // contract, `foreign_window`): pages no Rust object occupies, mapped while the
        // window lives; another mapping of the same pages may write them meanwhile, which
        // the copy tolerates (no reference is made), and a page not resident yet faults
        // in (`uvm_fault`) or is `EFAULT`. The other side is a user address the routine
        // checks (`ToUser`, `FromUser`), or a kernel buffer of at least `n` bytes that no
        // Rust reference covers during the copy (`ToKernel`, `FromKernel`): those two legs
        // are reached only through a `&WindowKcopyToken` (`kcopy_to`, `kcopy_from`), whose
        // one holder, `kernel::file::uio` (taken once at boot, never lent), passes only a
        // `UIO_SYSSPACE` iovec's address, whose builder vouches for it (`struct uio`'s
        // contract, the trust `KcopyToken` documents; `Uio`'s public fields let kernel code
        // build such an iovec, the same trust `uiomove` rests on, not new in kind).
        unsafe { machine::copy_raw(kind, src, dst, n) }
    }

    /// The address of `n` bytes at `off`, checked to lie inside the window.
    fn at(&self, off: usize, n: usize) -> usize {
        match off.checked_add(n) {
            Some(end) if end <= self.len => self.va.as_usize() + off,
            _ => hal_panic(format_args!(
                "ForeignWindow: {n} bytes at {off:#x} past the window's {:#x}",
                self.len
            )),
        }
    }
}

#[cfg(any(
    not(target_os = "none"),
    target_arch = "x86_64",
    target_arch = "aarch64"
))]
impl KernelMapper {
    /// The window `[va, va + len)` onto foreign pages the kernel map holds there (`uvm_io`'s
    /// and `sys_kbind`'s extracted range, tmpfs's mapped object). Nothing here checks the
    /// range: `write_at` through a window is a write to any kernel address its maker names,
    /// the strongest primitive the token gives. The token's contract, beside every address it
    /// maps: its holder mints a window only over a range its own `uvm_map_extract` returned
    /// into the kernel map (pages of another address space, no Rust object among them), or a
    /// range its own `uvm_map(kernel_map, .., uobj, ..)` of a memory object returned (the
    /// pages of an aobj not marked as viewed by `hal`, `kernel::vm::aobj::UAO_FLAG_HALVIEW`,
    /// which `uvm_map_object_window` refuses: they hold no Rust object and fault in on first
    /// touch through
    /// `uvm_fault(kernel_map)`, a failed fault being `EFAULT` by `pcb_onfault`, as the C's
    /// `uiomove` from the same address), and unmaps that range only after the window is gone;
    /// the kernel-address legs ([`ForeignWindow::kcopy_to`], [`ForeignWindow::kcopy_from`])
    /// take the [`WindowKcopyToken`], whose one holder (`kernel::file::uio`) names only
    /// `UIO_SYSSPACE` iovecs whose builders vouch for them.
    /// (N3.5 S1 makes the first a type: windows minted only from the extract's or the map's
    /// result, `kernel::vm::km::KernelWindow` and `ObjectWindow`.) A range that wraps the
    /// address space panics.
    pub fn foreign_window(&self, va: Vaddr, len: usize) -> ForeignWindow<'_> {
        if va.as_usize().checked_add(len).is_none() {
            hal_panic(format_args!(
                "foreign_window: {len:#x} bytes at {:#x} wrap the address space",
                va.as_usize()
            ));
        }
        ForeignWindow {
            va,
            len,
            _token: self,
        }
    }
}

/// A user address of a `T` (or of the first of several): typed, never dereferenced by the
/// kernel, only copied through.
#[repr(transparent)]
pub struct UserPtr<T> {
    addr: usize,
    _t: PhantomData<fn() -> T>,
}

impl<T> Clone for UserPtr<T> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<T> Copy for UserPtr<T> {}

impl<T> PartialEq for UserPtr<T> {
    fn eq(&self, other: &Self) -> bool {
        self.addr == other.addr
    }
}

impl<T> Eq for UserPtr<T> {}

impl<T> core::fmt::Debug for UserPtr<T> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "UserPtr({:#x})", self.addr)
    }
}

impl<T> UserPtr<T> {
    /// The user address `addr`, typed (the system call's argument, as the ABI passes it).
    pub const fn new(addr: usize) -> Self {
        Self {
            addr,
            _t: PhantomData,
        }
    }

    /// The address.
    pub const fn addr(self) -> usize {
        self.addr
    }

    /// Whether the address is `NULL`.
    pub const fn is_null(self) -> bool {
        self.addr == 0
    }

    /// The address of the `n`th `T` from this one (`uaddr + n * sizeof(T)`); `None` on
    /// overflow.
    pub fn checked_add(self, n: usize) -> Option<Self> {
        let bytes = n.checked_mul(size_of::<T>())?;
        Some(Self::new(self.addr.checked_add(bytes)?))
    }
}

impl<T: AbiPod> UserPtr<T> {
    /// `copyin(uaddr, &obj, sizeof(obj))`: the `T` at this address. `EFAULT` when it is not
    /// mapped user memory.
    pub fn copyin(self) -> Result<T, Errno> {
        let mut obj = zeroed::<T>();
        self.copyin_slice(core::slice::from_mut(&mut obj))?;
        Ok(obj)
    }

    /// `copyout(&obj, uaddr, sizeof(obj))`.
    pub fn copyout(self, obj: &T) -> Result<(), Errno> {
        self.copyout_slice(core::slice::from_ref(obj))
    }

    /// `copyin(uaddr, objs, n * sizeof(T))`: `objs.len()` values from this address on.
    #[inline]
    pub fn copyin_slice(self, objs: &mut [T]) -> Result<(), Errno> {
        kassert!(!held_fast());
        machine::copyin(self.addr, bytes_of_mut(objs))
    }

    /// `copyout(objs, uaddr, n * sizeof(T))`.
    #[inline]
    pub fn copyout_slice(self, objs: &[T]) -> Result<(), Errno> {
        kassert!(!held_fast());
        machine::copyout(bytes_of(objs), self.addr)
    }
}

impl UserPtr<u8> {
    /// `copyinstr(uaddr, kbuf, kbuf.len(), &done)`: the NUL-terminated string at this address
    /// into `kbuf`; the bytes copied, the NUL included. `ENAMETOOLONG` when it does not fit,
    /// `EFAULT` when it is not mapped.
    pub fn copyinstr(self, kbuf: &mut [u8]) -> Result<usize, Errno> {
        kassert!(!held_fast());
        machine::copyinstr(self.addr, kbuf)
    }

    /// `copyoutstr(kbuf, uaddr, kbuf.len(), &done)`: the NUL-terminated string at the start of
    /// `kbuf` to this address; the bytes copied, the NUL included.
    pub fn copyoutstr(self, kbuf: &[u8]) -> Result<usize, Errno> {
        kassert!(!held_fast());
        machine::copyoutstr(kbuf, self.addr)
    }
}

impl UserPtr<u32> {
    /// `copyin32(uaddr, &v)`: the 32-bit word at this address in one access, as a futex is
    /// read; `EFAULT` when it is misaligned or not mapped.
    pub fn copyin32(self) -> Result<u32, Errno> {
        kassert!(!held_fast());
        machine::copyin32(self.addr)
    }
}

/// The right to `kcopy` onto kernel addresses its holder names itself (`uiomove`'s
/// `UIO_SYSSPACE` leg, the user's decision 13 of N4.8): one per kernel, taken once, at boot
/// (`kernel::base::init::register_early`, the image's first act, before any user process runs;
/// an earlier take by anyone panics the boot there). The holder is `kernel::file::uio` (decision 74's D3; `bsd`'s
/// `uiomove` until N9.7): it keeps the token in a private static with no accessor and uses it in
/// the one leg of its walk that copies an iovec's bytes, so the rest of the kernel crate, whose
/// later takes get `None`, can reach a kernel address only through a `Uio` it builds. The
/// ABI, linked into the image (decision 47), cannot name it
/// (`abi-check` R6 keeps `abi` to `kernel::api`, `sysdefs` and `hal::syscall`'s types), runs
/// no function before the first system call (`entry` calls it; decision 56), and R5 refuses
/// it a static that could keep a token.
///
/// The holder's contract (decision 30's documented trust, `sys/hal/mem/trust.rs`): every address
/// it passes is a kernel buffer of at least the length copied that its builder owns for the
/// copy (a `UIO_SYSSPACE` iovec's, `struct uio`'s contract), holding no Rust object that
/// something else references during the copy; nothing here can check it. A page that is
/// not mapped is `EFAULT` (`pcb_onfault`), as the C's `kcopy`, and so is any copy with no
/// thread running on the CPU. Gone when a `UIO_SYSSPACE` iovec is a type that lends its
/// buffer instead of an address.
pub struct KcopyToken {
    _private: (),
}

/// The one token.
static KCOPY_TOKEN: KcopyToken = KcopyToken { _private: () };
/// Whether [`KCOPY_TOKEN`] was taken.
static KCOPY_TAKEN: AtomicBool = AtomicBool::new(false);

impl KcopyToken {
    /// The token, to its first taker only; `None` afterwards.
    pub fn take() -> Option<&'static KcopyToken> {
        if KCOPY_TAKEN.swap(true, Ordering::AcqRel) {
            None
        } else {
            Some(&KCOPY_TOKEN)
        }
    }

    /// `kcopy(kva, buf, buf.len())`: the bytes at the kernel address `kva` into `buf`;
    /// `EFAULT` when a page faults (or where `hal` has no copy).
    pub fn kcopy_in(&self, kva: usize, buf: &mut [u8]) -> Result<(), Errno> {
        vouched_kcopy_in(kva, buf)
    }

    /// `kcopy(buf, kva, buf.len())`: `buf` to the kernel address `kva`; `EFAULT` when a page
    /// faults (or where `hal` has no copy).
    pub fn kcopy_out(&self, buf: &[u8], kva: usize) -> Result<(), Errno> {
        vouched_kcopy_out(buf, kva)
    }
}

/// The machine's `kcopy(kva, buf, buf.len())` for the holder of a token of this module
/// ([`KcopyToken`], [`XsKcopyToken`], [`BufKcopyToken`], [`PhysKcopyToken`]): private, so no
/// path reaches it but a token's method, whose holder vouches for `kva` (the tokens' contract).
fn vouched_kcopy_in(kva: usize, buf: &mut [u8]) -> Result<(), Errno> {
    // SAFETY: this function is private to the module and its only callers are
    // `KcopyToken::kcopy_in`, `XsKcopyToken::kcopy_in`, `BufKcopyToken::kcopy_in` and
    // `PhysKcopyToken::phys_in`, so it
    // runs only for the one holder of a token, taken once per kernel (their `take`). Each
    // token's contract (its type's docs, decision 30's documented trust) makes that holder
    // vouch that `kva` names a kernel buffer of at least `buf.len()` bytes that no Rust
    // object writes during the copy (a `UIO_SYSSPACE` iovec's buffer; a SCSI transfer's data,
    // which its issuer keeps mapped and unreferenced until `scsi_done`; a busy buffer's
    // `b_data` range, which `kernel::fs::buf` stays inside and whose memory the code that
    // stored `b_data` (`Buf::set_data_addr`'s callers, listed in `BufKcopyToken`'s docs)
    // keeps mapped and unreferenced until `biodone`). `/dev/mem`'s is the exception: its range
    // is the direct map's (`direct_range`), any physical memory, which other CPUs may be
    // writing; the bytes are only read, by the machine's copy routine and not by a Rust load,
    // into `buf`, for which every value is valid, so a torn read is a wrong byte for the
    // superuser who asked and nothing else. The copy makes no reference of the
    // range, and a page that is not mapped is
    // `EFAULT` (`pcb_onfault`). `buf` is the caller's slice, borrowed exclusively for the
    // copy.
    unsafe { machine::kcopy_in(kva, buf) }
}

/// The machine's `kcopy(buf, kva, buf.len())` for the holder of a token of this module, as
/// [`vouched_kcopy_in`].
fn vouched_kcopy_out(buf: &[u8], kva: usize) -> Result<(), Errno> {
    // SAFETY: private to the module, called only by `KcopyToken::kcopy_out`,
    // `XsKcopyToken::kcopy_out`, `BufKcopyToken::kcopy_out` and
    // `PhysKcopyToken::phys_out`, so only for a token's one
    // holder, who vouches (the tokens' contract) that `kva` names a kernel buffer of at least
    // `buf.len()` bytes which no Rust reference covers during the copy (nothing reads or
    // writes it through Rust meanwhile: a `UIO_SYSSPACE` iovec's buffer, a SCSI transfer's
    // data until `scsi_done`, a busy buffer's `b_data` range, kept so until `biodone` by the
    // code that stored `b_data`, `BufKcopyToken`'s docs); the copy writes
    // through no reference, and a page that is not mapped is `EFAULT`. A write to `/dev/mem`
    // is outside that promise, as it is outside the kernel's: the superuser, below securelevel 1
    // or with `kern.allowkmem`, chose the physical address (`mmopen`), as somebody at ddb or a
    // device with bus mastership does, and what the memory held is theirs to have spoilt
    // (`sys/hal/mem/trust.rs`, `PhysKcopyToken`).
    unsafe { machine::kcopy_out(buf, kva) }
}

/// The right to a [`ForeignWindow`]'s kernel-address legs ([`ForeignWindow::kcopy_to`],
/// [`ForeignWindow::kcopy_from`]), the [`KcopyToken`]'s shape for the kernel's window leg
/// of `uiomove` (`kernel::file::uio::uiomove_window`, N5.9t1, the main session's decision on
/// review 1): one per kernel, taken once, by `kernel::file::uio` at boot with the other tokens, the
/// `KcopyToken` first (`kernel::base::init::register_early`, before any user process runs, the
/// [`KcopyToken`]'s argument) and by the host tests' doubles' install; later takes get
/// `None`, so no other module of any crate can hold it, and `kernel::file::uio` keeps it private
/// (never `Clone`, never lent).
///
/// The holder's contract, the `KcopyToken`'s (decision 30's documented trust,
/// `sys/hal/mem/trust.rs`): every kernel address it passes is a `UIO_SYSSPACE` iovec's buffer
/// of at least the length copied that its builder owns for the copy (`struct uio`'s
/// contract), holding no Rust object that something else references during the copy;
/// nothing here can check it. It goes when a sysspace iovec is typed.
pub struct WindowKcopyToken {
    _private: (),
}

/// The one window token.
static WINDOW_KCOPY_TOKEN: WindowKcopyToken = WindowKcopyToken { _private: () };
/// Whether [`WINDOW_KCOPY_TOKEN`] was taken.
static WINDOW_KCOPY_TAKEN: AtomicBool = AtomicBool::new(false);

impl WindowKcopyToken {
    /// The token, to its first taker only; `None` afterwards.
    pub fn take() -> Option<&'static WindowKcopyToken> {
        if WINDOW_KCOPY_TAKEN.swap(true, Ordering::AcqRel) {
            None
        } else {
            Some(&WINDOW_KCOPY_TOKEN)
        }
    }
}

/// The right to `kcopy` between a slice and a SCSI transfer's data that the kernel has only
/// as an address (`kernel::dev::scsi::scsiconf`'s `ScsiXfer::data_read`/`data_write`, N7.10c,
/// the user's F1 of 2026-12-17): raw-device I/O, whose buffers physio maps for the transfer
/// and never lends as a slice (the pages are shared with user space), and a crash dump's
/// range. Any adapter that moves a transfer's bytes itself (the C's `memcpy` to and from
/// `xs->data`: umass(4), softraid's disciplines, a PIO controller) goes through it. One per
/// kernel, the [`KcopyToken`]'s shape: taken once, by `kernel::dev::scsi::scsiconf` at boot
/// (`kernel::base::init::register_early`, before any user process runs, the [`KcopyToken`]'s
/// argument) and by the host tests' doubles' install; later takes get `None`, and its holder
/// keeps it private (never `Clone`, never lent).
///
/// The holder's contract (decision 30's documented trust, `sys/hal/mem/trust.rs`): every
/// address it passes lies inside a transfer's data range (`xs->data`, `xs->datalen`), which
/// the transfer's issuer keeps mapped, and names by no Rust reference, until `scsi_done` gives
/// the transfer back (a buffer's `B_BUSY`, physio's window until `B_DONE`, `sddump`'s
/// promise); nothing here can check it. A page that is not mapped is `EFAULT`. Gone when
/// typed pages give such data a type of its own (`MappedBytes`, STATUS's blocker).
pub struct XsKcopyToken {
    _private: (),
}

/// The one SCSI data token.
static XS_KCOPY_TOKEN: XsKcopyToken = XsKcopyToken { _private: () };
/// Whether [`XS_KCOPY_TOKEN`] was taken.
static XS_KCOPY_TAKEN: AtomicBool = AtomicBool::new(false);

impl XsKcopyToken {
    /// The token, to its first taker only; `None` afterwards.
    pub fn take() -> Option<&'static XsKcopyToken> {
        if XS_KCOPY_TAKEN.swap(true, Ordering::AcqRel) {
            None
        } else {
            Some(&XS_KCOPY_TOKEN)
        }
    }

    /// `memcpy(buf, (char *)xs->data + off, buf.len())`: the bytes at the kernel address `kva`
    /// (inside a transfer's data, the holder's contract) into `buf`; `EFAULT` when a page
    /// faults (or where `hal` has no copy).
    pub fn kcopy_in(&self, kva: usize, buf: &mut [u8]) -> Result<(), Errno> {
        vouched_kcopy_in(kva, buf)
    }

    /// `memcpy((char *)xs->data + off, buf, buf.len())`: `buf` to the kernel address `kva`
    /// (inside a transfer's data); `EFAULT` when a page faults (or where `hal` has no copy).
    pub fn kcopy_out(&self, buf: &[u8], kva: usize) -> Result<(), Errno> {
        vouched_kcopy_out(buf, kva)
    }
}

/// The right to `kcopy` between a slice and a busy buffer's data that the kernel has only as
/// an address (`kernel::fs::buf`'s `BufRef::data_read`/`data_write`, N7.12b, the user's F1 of
/// 2026-12-19): physio's window or bounce buffer, softraid's chunk I/O (whose data is a SCSI
/// transfer's, by address). A disk driver that moves a buffer's bytes
/// with the CPU (the C's `memcpy` to and from `bp->b_data`: rd(4), vnd(4)) goes through those
/// two methods, never the token. One per kernel, the [`KcopyToken`]'s shape: taken once, by
/// `kernel::fs::buf` at boot (`kernel::base::init::register_early`, before any user process runs,
/// the [`KcopyToken`]'s argument) and by the host tests' doubles' install; later takes get
/// `None`, and its holder keeps it private (never `Clone`, never lent).
///
/// The contract (decision 30's documented trust, `sys/hal/mem/trust.rs`) has two halves.
/// The holder, `kernel::fs::buf`, passes only an address inside a busy buffer's data range
/// (`b_data` plus an offset, within `b_bcount`) of a buffer that has no view (a mapped buffer
/// is copied as its slice). That this range is kernel memory, mapped and named by no Rust
/// reference until `biodone` gives the buffer back, is upheld by whoever stores `b_data`
/// with `Buf::set_data_addr` (`pub`, so it is trust, not a type): physio
/// (`sys/kernel/fs/physio.rs:230`, the bounce, and `:235`, the window, both kept until the
/// transfer's `biowait`; `:275` puts the user's address back once the transfer is done and
/// the buffer no longer goes to a driver) and softraid (`sys/kernel/dev/softraid.rs:827`, its
/// own DMA buffer for a metadata transfer until its `biowait`; `:2336`, a SCSI transfer's
/// data, which the transfer's issuer keeps until `scsi_done`) and wd(4)'s crash dump
/// (`sys/kernel/dev/ata/wd.rs:1100`, the memory that `dumpsys` has mapped, each step polled to its
/// end before the call returns); `bsd`'s own callers are gone (N9.4). The cluster read's
/// `set_data_addr(0)` (`sys/kernel/fs/bio.rs:1454`, a child buffer over its master's pages) is
/// harmless: the holder refuses a NULL `b_data` (`data_kva`, `EINVAL`) and copies nothing.
/// Nothing here can check either half. A page that is not mapped is `EFAULT`. Gone when typed
/// pages give `b_data` a type of its own (`MappedBytes`, STATUS's blocker).
pub struct BufKcopyToken {
    _private: (),
}

/// The one buffer data token.
static BUF_KCOPY_TOKEN: BufKcopyToken = BufKcopyToken { _private: () };
/// Whether [`BUF_KCOPY_TOKEN`] was taken.
static BUF_KCOPY_TAKEN: AtomicBool = AtomicBool::new(false);

impl BufKcopyToken {
    /// The token, to its first taker only; `None` afterwards.
    pub fn take() -> Option<&'static BufKcopyToken> {
        if BUF_KCOPY_TAKEN.swap(true, Ordering::AcqRel) {
            None
        } else {
            Some(&BUF_KCOPY_TOKEN)
        }
    }

    /// `memcpy(buf, (char *)bp->b_data + off, buf.len())`: the bytes at the kernel address
    /// `kva` (inside a busy buffer's data, the holder's contract) into `buf`; `EFAULT` when a
    /// page faults (or where `hal` has no copy).
    pub fn kcopy_in(&self, kva: usize, buf: &mut [u8]) -> Result<(), Errno> {
        vouched_kcopy_in(kva, buf)
    }

    /// `memcpy((char *)bp->b_data + off, buf, buf.len())`: `buf` to the kernel address `kva`
    /// (inside a busy buffer's data); `EFAULT` when a page faults (or where `hal` has no copy).
    pub fn kcopy_out(&self, buf: &[u8], kva: usize) -> Result<(), Errno> {
        vouched_kcopy_out(buf, kva)
    }
}

/// The right to `kcopy` between a slice and physical memory, for `/dev/mem` (mm(4)'s minor 0:
/// the C maps the page at `vmmap` and calls `uiomove` on it). The holder names a physical
/// address and nothing else: the token maps it through the direct map ([`direct_range`]), so an
/// address that is not physical memory the direct map reaches is `EFAULT` and no other kernel
/// address can be named (an offset that wrapped the sum, which the C's `pmap_enter` would have
/// cut to a frame number, included). One per kernel, the [`KcopyToken`]'s shape: taken once, by
/// mm(4) at boot (`kernel::base::init::register_early`, before any user process runs), later takes get `None`,
/// and its holder keeps it in a private static (never `Clone`, never lent).
///
/// The contract (`sys/hal/mem/trust.rs`): the holder copies only for an open `/dev/mem`, whose
/// `open` made the C's check (`securelevel <= 0` or `kern.allowkmem`, on a node only root may
/// open). What the memory holds is nobody's to vouch for: physical memory includes the kernel's
/// own, Rust objects too, and the superuser may read and write it, as in the C.
pub struct PhysKcopyToken {
    _private: (),
}

/// The one physical memory token.
static PHYS_KCOPY_TOKEN: PhysKcopyToken = PhysKcopyToken { _private: () };
/// Whether [`PHYS_KCOPY_TOKEN`] was taken.
static PHYS_KCOPY_TAKEN: AtomicBool = AtomicBool::new(false);

impl PhysKcopyToken {
    /// The token, to its first taker only; `None` afterwards.
    pub fn take() -> Option<&'static PhysKcopyToken> {
        if PHYS_KCOPY_TAKEN.swap(true, Ordering::AcqRel) {
            None
        } else {
            Some(&PHYS_KCOPY_TOKEN)
        }
    }

    /// The bytes of physical memory at `pa` into `buf`; `EFAULT` when the range is not all in
    /// the direct map, or when a page of it faults.
    pub fn phys_in(&self, pa: Paddr, buf: &mut [u8]) -> Result<(), Errno> {
        vouched_kcopy_in(direct_range(pa, buf.len())?, buf)
    }

    /// `buf` to physical memory at `pa`; `EFAULT` as [`PhysKcopyToken::phys_in`].
    pub fn phys_out(&self, buf: &[u8], pa: Paddr) -> Result<(), Errno> {
        vouched_kcopy_out(buf, direct_range(pa, buf.len())?)
    }
}

/// How many ranges of memory a [`DumpBounce`] knows, `VM_PHYSSEG_MAX` of the machine that has one.
#[cfg(any(not(target_os = "none"), target_arch = "x86_64"))]
const DUMP_RANGES: usize = 16;

/// `dumpmem_vaddr` and `dumpmem_sz`: the memory that a crash dump's pages above 4 GB go through, on a
/// machine whose disks may not reach them. It is written by [`DumpBounce::fill`] alone, which never
/// leaves it. One per kernel, the tokens' shape: made once, by the machine's start
/// (`init_x86_64`), before the boot closes the slot ([`DumpBounce::close`]); later calls get `None`.
///
/// The contract (`sys/hal/mem/trust.rs`): the maker took the range out of the machine's memory for
/// good (`uvm_page_physsteal_within`), so nothing else is there, of Rust's or of a device's, and
/// `memory` is memory, whose pages answer a read with bytes and no side effect.
#[cfg(any(not(target_os = "none"), target_arch = "x86_64"))]
pub struct DumpBounce {
    pa: usize,
    size: usize,
    /// The machine's memory: what is not one of the ranges is empty.
    memory: [Range<usize>; DUMP_RANGES],
}

/// The machine's: `None` once the slot is closed without one.
#[cfg(any(not(target_os = "none"), target_arch = "x86_64"))]
static DUMP_BOUNCE: OnceStatic<Option<DumpBounce>> = OnceStatic::new();

/// Bytes of memory that the crash dump copies to its bounce, for the machine's `phys_copy`.
/// [`DumpBounce::fill`] alone makes one, and whoever has one may count on this: `len` is a multiple
/// of 8; `[from, from + len)` and `[to, to + len)` are kernel addresses of the direct map, which has
/// all of them mapped; they have no byte in common; and the second is the bounce's own, writable, with
/// no object of Rust's or of a device's in it.
#[cfg(any(not(target_os = "none"), target_arch = "x86_64"))]
pub(crate) struct DumpCopy {
    from: usize,
    to: usize,
    len: usize,
}

#[cfg(any(not(target_os = "none"), target_arch = "x86_64"))]
impl DumpCopy {
    /// `(from, to, len)`.
    pub(crate) fn parts(&self) -> (usize, usize, usize) {
        (self.from, self.to, self.len)
    }
}

#[cfg(any(not(target_os = "none"), target_arch = "x86_64"))]
impl DumpBounce {
    /// Makes it of the `size` bytes of physical memory at `pa`, for a dump of `memory`; `None` when
    /// the slot is taken or closed, when the bytes are not whole pages, when one of the ranges is not
    /// all in the direct map, or when there are more than [`DUMP_RANGES`].
    pub fn keep(
        pa: Paddr,
        size: usize,
        memory: impl IntoIterator<Item = Range<usize>>,
    ) -> Option<&'static DumpBounce> {
        direct_range(pa, size).ok()?;
        if !pa.as_usize().is_multiple_of(PAGE_SIZE) || !size.is_multiple_of(PAGE_SIZE) {
            return None;
        }
        let mut b = DumpBounce {
            pa: pa.as_usize(),
            size,
            memory: [const { 0..0 }; DUMP_RANGES],
        };
        let mut slots = b.memory.iter_mut();
        for r in memory {
            direct_range(Paddr::new(r.start), r.end.checked_sub(r.start)?).ok()?;
            *slots.next()? = r;
        }
        DUMP_BOUNCE.set(Some(b)).ok()?;
        DUMP_BOUNCE.get()?.as_ref()
    }

    /// Whoever comes after this gets none from [`DumpBounce::keep`]: the boot's, once the machine's
    /// start has made its own or has no need of one.
    pub fn close() {
        let _ = DUMP_BOUNCE.set(None);
    }

    /// Its bytes.
    pub fn size(&self) -> usize {
        self.size
    }

    /// Copies the `len` bytes of physical memory at `from` to its start: its own kernel address, for
    /// the disk that writes them. `EFAULT`, with nothing copied, when `len` is more than its size or
    /// no multiple of 8, when the bytes are not all of one range of the memory, or when some are its
    /// own. One copy, by the machine's instructions: no page of it can fault, so it needs no thread
    /// on the CPU, and nothing of the copy is on a stack, which may be what is copied.
    pub fn fill(&self, from: Paddr, len: usize) -> Result<usize, Errno> {
        let from = from.as_usize();
        let end = from.checked_add(len).ok_or(Errno::EFAULT)?;
        let known = self.memory.iter().any(|r| r.start <= from && end <= r.end);
        let apart = end <= self.pa || self.pa + self.size <= from;
        if len > self.size || !len.is_multiple_of(8) || !known || !apart {
            return Err(Errno::EFAULT);
        }
        let to = pmap::direct_map(Paddr::new(self.pa)).as_usize();
        machine::phys_copy(&DumpCopy {
            from: pmap::direct_map(Paddr::new(from)).as_usize(),
            to,
            len,
        });
        Ok(to)
    }
}

/// The direct map's address of the `len` bytes of physical memory at `pa`; `EFAULT` when the
/// first or the last of them is not in the direct map (one range with no hole in its
/// addresses), or the sum wraps.
fn direct_range(pa: Paddr, len: usize) -> Result<usize, Errno> {
    let last = pa
        .as_usize()
        .checked_add(len.saturating_sub(1))
        .ok_or(Errno::EFAULT)?;
    let direct = |pa: Paddr| pmap::direct_unmap(pmap::direct_map(pa)) == Some(pa);
    if direct(pa) && direct(Paddr::new(last)) {
        Ok(pmap::direct_map(pa).as_usize())
    } else {
        Err(Errno::EFAULT)
    }
}

/// The `T` an ioctl's argument bytes hold (`*(struct winsize *)data`): its first
/// `size_of::<T>()` bytes, copied out; `None` when `b` is shorter (the C's `IOCPARM_LEN`
/// always covers it, so a short slice is a caller's mistake the kernel reports, never reads
/// past).
pub fn pod_from_bytes<T: AbiPod>(b: &[u8]) -> Option<T> {
    let src = b.get(..size_of::<T>())?;
    let mut v = zeroed::<T>();
    bytes_of_mut(core::slice::from_mut(&mut v)).copy_from_slice(src);
    Some(v)
}

/// `*(struct winsize *)data = *v`: the bytes of `v` into the first `size_of::<T>()` bytes of
/// an ioctl's argument; `false` (nothing written) when `b` is shorter.
pub fn pod_to_bytes<T: AbiPod>(v: &T, b: &mut [u8]) -> bool {
    match b.get_mut(..size_of::<T>()) {
        Some(dst) => {
            dst.copy_from_slice(bytes_of(core::slice::from_ref(v)));
            true
        }
        None => false,
    }
}

/// The all-zero `T`.
pub fn zeroed<T: AbiPod>() -> T {
    // SAFETY: every bit pattern of an `AbiPod` type is a valid value (its contract, which
    // `abi_pod!` checks and nothing else implements), the all-zero one included.
    unsafe { MaybeUninit::<T>::zeroed().assume_init() }
}

/// The bytes of `objs`.
pub fn bytes_of<T: AbiPod>(objs: &[T]) -> &[u8] {
    // SAFETY: an `AbiPod` type has no padding (its contract), so every byte of the slice's
    // `size_of_val(objs)` bytes is initialised and may be read as a `u8` while `objs` is
    // borrowed; `u8` has alignment 1.
    unsafe { core::slice::from_raw_parts(objs.as_ptr().cast::<u8>(), size_of_val(objs)) }
}

/// The bytes of `objs`, writable.
pub fn bytes_of_mut<T: AbiPod>(objs: &mut [T]) -> &mut [u8] {
    // SAFETY: as for `bytes_of`, and since every bit pattern is a valid `T` (the contract),
    // whatever is written through the bytes leaves valid `T`s; `&mut` makes this the only
    // view while it lives.
    unsafe { core::slice::from_raw_parts_mut(objs.as_mut_ptr().cast::<u8>(), size_of_val(objs)) }
}

/// A value's own bytes, for every [`AbiPod`] type: `value.as_bytes()` is [`bytes_of`] of one
/// element. The data shapes of `sysdefs` hold no byte reinterpretation (decision 54), so what
/// the C does with `(u_int8_t *)&x` is this trait, in scope where it is done.
pub trait AbiBytes: AbiPod {
    /// The value's bytes, in memory order.
    fn as_bytes(&self) -> &[u8] {
        bytes_of(core::slice::from_ref(self))
    }

    /// The value's bytes, writable: every bit pattern is a valid value.
    fn as_bytes_mut(&mut self) -> &mut [u8] {
        bytes_of_mut(core::slice::from_mut(self))
    }
}

impl<T: AbiPod> AbiBytes for T {}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil;

    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    #[repr(C)]
    struct Kevent {
        ident: u64,
        filter: i16,
        flags: u16,
        fflags: u32,
        data: i64,
        udata: u64,
    }

    sysdefs::abi_pod!(Kevent {
        ident: u64,
        filter: i16,
        flags: u16,
        fflags: u32,
        data: i64,
        udata: u64,
    });

    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    #[repr(C)]
    struct Nested {
        k: [Kevent; 2],
        tag: [u8; 8],
    }

    sysdefs::abi_pod!(Nested {
        k: [Kevent; 2],
        tag: [u8; 8]
    });

    fn ev(i: u64) -> Kevent {
        Kevent {
            ident: i,
            filter: -1,
            flags: 0x11,
            fflags: 3,
            data: -9,
            udata: 0xdead,
        }
    }

    #[test]
    fn an_ioctl_argument_reads_and_writes_as_its_structure() {
        // The bytes of a `struct kevent` as sys_ioctl hands them over (a little longer than
        // the structure: IOCPARM_LEN rounds nothing here, the slice may be longer).
        let mut data = [0u8; 40];
        assert!(pod_to_bytes(&ev(7), &mut data));
        assert_eq!(&data[..8], &7u64.to_ne_bytes());
        assert_eq!(&data[8..10], &(-1i16).to_ne_bytes());
        assert_eq!(
            &data[32..],
            &[0u8; 8],
            "past the structure nothing is written"
        );
        assert_eq!(pod_from_bytes::<Kevent>(&data), Some(ev(7)));
        assert_eq!(
            pod_from_bytes::<i32>(&[1, 0, 0, 0, 9]),
            Some(i32::from_ne_bytes([1, 0, 0, 0]))
        );
        // A slice shorter than the structure: refused, nothing read or written.
        assert_eq!(pod_from_bytes::<Kevent>(&data[..31]), None);
        let mut short = [0xeeu8; 31];
        assert!(!pod_to_bytes(&ev(1), &mut short));
        assert_eq!(short, [0xee; 31]);
        // A nested structure round-trips too.
        let n = Nested {
            k: [ev(1), ev(2)],
            tag: *b"abcdefgh",
        };
        let mut nb = [0u8; size_of::<Nested>()];
        assert!(pod_to_bytes(&n, &mut nb));
        assert_eq!(pod_from_bytes::<Nested>(&nb), Some(n));
    }

    /// A holding that the pager cannot let go refuses every user copy, before it is made: a
    /// witness's, or a detached one while it is lent or its cells are read. A detached one that
    /// nothing has, and a reader's, do not.
    #[test]
    fn no_user_copy_is_made_with_the_net_lock_held_fast() {
        use std::panic::{AssertUnwindSafe, catch_unwind};

        use crate::sync::netlock::{self, NETLOCK, NetHeld};

        testutil::install();
        let _s = netlock::tests::serial();
        let u = UserPtr::<u32>::new(testutil::user_base() + 0x400);
        let copies: [&dyn Fn() -> bool; 6] = [
            &|| u.copyout(&7).is_ok(),
            &|| u.copyin().is_ok(),
            &|| u.copyin32().is_ok(),
            &|| UserPtr::<u8>::new(u.addr()).copyoutstr(b"ab\0").is_ok(),
            &|| {
                let to = &mut [0; 4];
                UserPtr::<u8>::new(u.addr()).copyinstr(to).is_ok()
            },
            &|| u.copyout_slice(&[]).is_ok(),
        ];
        for (n, copy) in copies.iter().enumerate() {
            let w = NETLOCK.write();
            assert!(netlock::held_fast());
            let refused = catch_unwind(AssertUnwindSafe(copy)).is_err();
            drop(w);
            assert!(refused, "{n}");

            assert!(!netlock::held_fast() && copy(), "{n}");
            let r = NETLOCK.read();
            assert!(!netlock::held_fast() && copy(), "{n}");
            drop(r);
            netlock::lock();
            assert!(!netlock::held_fast() && copy(), "{n}");
            // Lent to a proof, or read through the net cells, a detached holding stays too.
            let refused = || catch_unwind(AssertUnwindSafe(copy)).is_err();
            assert!(netlock::lend_detached(|_| refused()), "{n}");
            let net = NetHeld::new();
            let cells = net.reader();
            assert!(refused(), "{n}");
            drop(cells);
            assert!(copy(), "{n}");
            netlock::unlock();
        }
    }

    #[test]
    fn a_structure_round_trips_through_user_memory() {
        testutil::install();
        let u = UserPtr::<Kevent>::new(testutil::user_base());
        u.copyout(&ev(4)).unwrap();
        assert_eq!(u.copyin(), Ok(ev(4)));
    }

    #[test]
    fn slices_and_nested_structures_round_trip() {
        testutil::install();
        let u = UserPtr::<Nested>::new(testutil::user_base() + 1024);
        let n = Nested {
            k: [ev(1), ev(2)],
            tag: *b"kqueue\0\0",
        };
        u.copyout_slice(&[n, n]).unwrap();
        let mut back = [zeroed::<Nested>(); 2];
        u.copyin_slice(&mut back).unwrap();
        assert_eq!(back, [n, n]);
        assert_eq!(
            u.checked_add(1).map(UserPtr::addr),
            Some(u.addr() + size_of::<Nested>())
        );
    }

    #[test]
    fn an_unmapped_address_is_efault() {
        testutil::install();
        assert_eq!(UserPtr::<u32>::new(8).copyin(), Err(Errno::EFAULT));
        assert_eq!(
            UserPtr::<u32>::new(usize::MAX - 2).copyout(&1),
            Err(Errno::EFAULT)
        );
        assert_eq!(UserPtr::<u64>::new(usize::MAX).checked_add(1), None);
    }

    #[test]
    fn a_word_is_read_aligned_or_refused() {
        testutil::install();
        let at = testutil::user_base() + 3072;
        UserPtr::<u32>::new(at).copyout(&0x1234_5678).unwrap();
        assert_eq!(UserPtr::<u32>::new(at).copyin32(), Ok(0x1234_5678));
        // copyin32's alignment check: a misaligned word is EFAULT even when mapped.
        assert_eq!(UserPtr::<u32>::new(at + 2).copyin32(), Err(Errno::EFAULT));
        assert_eq!(UserPtr::<u32>::new(8).copyin32(), Err(Errno::EFAULT));
    }

    #[test]
    fn a_string_is_copied_with_its_nul_or_refused() {
        testutil::install();
        let u = UserPtr::<u8>::new(testutil::user_base() + 2048);
        assert_eq!(u.copyoutstr(b"/etc/rc\0"), Ok(8));
        let mut k = [0u8; 16];
        assert_eq!(u.copyinstr(&mut k), Ok(8));
        assert_eq!(&k[..8], b"/etc/rc\0");
        let mut short = [0u8; 4];
        assert_eq!(u.copyinstr(&mut short), Err(Errno::ENAMETOOLONG));
    }

    #[test]
    fn a_foreign_window_copies_through_the_bridge() {
        testutil::install();
        let base = testutil::foreign_base();
        let w = testutil::pmap_boot()
            .mapper
            .foreign_window(Vaddr::new(base + 64), 128);
        assert_eq!(
            (w.va(), w.len(), w.is_empty()),
            (Vaddr::new(base + 64), 128, false)
        );
        w.write_at(8, b"kbind").unwrap();
        let mut back = [0u8; 5];
        w.read_at(8, &mut back).unwrap();
        assert_eq!(&back, b"kbind");
        assert_eq!(testutil::foreign_bytes(64 + 8, 5), b"kbind");
        // The last byte, and an empty copy at the end.
        w.write_at(127, &[9]).unwrap();
        w.read_at(128, &mut []).unwrap();
        assert_eq!(testutil::foreign_bytes(64 + 127, 1), [9]);
    }

    #[test]
    fn a_window_copies_straight_to_and_from_user_and_kernel_addresses() {
        // The raw legs (N5.9t1): the window's bytes to user memory and back, and to and from a
        // kernel buffer named by its address (a UIO_SYSSPACE iovec's), with no slice of the
        // window between.
        testutil::install();
        let base = testutil::foreign_base();
        let w = testutil::pmap_boot()
            .mapper
            .foreign_window(Vaddr::new(base + 1024), 256);
        let user = testutil::user_base() + 4096;
        w.write_at(16, b"tmpfs-page").unwrap();
        w.copyout_at(16, user, 10).unwrap();
        assert_eq!(
            crate::arch::host::copy::user_bytes(user, 10).as_deref(),
            Some(&b"tmpfs-page"[..])
        );
        UserPtr::<[u8; 4]>::new(user + 64).copyout(b"uio!").unwrap();
        w.copyin_at(200, user + 64, 4).unwrap();
        assert_eq!(testutil::foreign_bytes(1024 + 200, 4), b"uio!");

        // The kernel legs need the window token, one per process: this test is its taker.
        let token = WindowKcopyToken::take().expect("the first take");
        assert!(WindowKcopyToken::take().is_none(), "a second take");
        let mut kbuf = [0u8; 10];
        let kva = kbuf.as_mut_ptr().expose_provenance();
        w.kcopy_to(token, 16, kva, 10).unwrap();
        assert_eq!(&kbuf, b"tmpfs-page");
        let src = *b"sysspace";
        w.kcopy_from(token, 100, src.as_ptr().expose_provenance(), 8)
            .unwrap();
        assert_eq!(testutil::foreign_bytes(1024 + 100, 8), b"sysspace");

        // An empty leg at the end copies nothing; a user side outside user memory is EFAULT.
        w.copyout_at(256, 8, 0).unwrap();
        assert_eq!(w.copyout_at(0, 8, 4), Err(Errno::EFAULT));
        assert_eq!(w.copyin_at(0, usize::MAX - 2, 4), Err(Errno::EFAULT));
    }

    #[test]
    #[should_panic(expected = "past the window's")]
    fn a_raw_leg_past_the_window_panics() {
        testutil::install();
        let w = testutil::pmap_boot()
            .mapper
            .foreign_window(Vaddr::new(testutil::foreign_base()), 16);
        let _ = w.copyout_at(8, testutil::user_base(), 9);
    }

    #[test]
    fn a_foreign_window_onto_nothing_faults() {
        testutil::install();
        let base = testutil::foreign_base();
        let w = testutil::pmap_boot()
            .mapper
            .foreign_window(Vaddr::new(base + testutil::FOREIGN_LEN - 4), 16);
        let mut buf = [0u8; 16];
        assert_eq!(w.read_at(0, &mut buf), Err(Errno::EFAULT));
        assert_eq!(w.write_at(0, &buf), Err(Errno::EFAULT));
        assert_eq!(w.read_at(0, &mut buf[..4]), Ok(()));
    }

    #[test]
    #[should_panic(expected = "past the window's")]
    fn a_copy_past_the_window_panics() {
        testutil::install();
        let w = testutil::pmap_boot()
            .mapper
            .foreign_window(Vaddr::new(testutil::foreign_base()), 16);
        let mut buf = [0u8; 4];
        let _ = w.read_at(13, &mut buf);
    }

    #[test]
    #[should_panic(expected = "past the window's")]
    fn an_offset_that_overflows_panics() {
        testutil::install();
        let w = testutil::pmap_boot()
            .mapper
            .foreign_window(Vaddr::new(testutil::foreign_base()), 16);
        let _ = w.write_at(usize::MAX, &[1]);
    }

    #[test]
    #[should_panic(expected = "wrap the address space")]
    fn a_window_that_wraps_panics() {
        testutil::install();
        let _ = testutil::pmap_boot()
            .mapper
            .foreign_window(Vaddr::new(usize::MAX - 2), 16);
    }

    /// The token goes to its first taker alone, and copies kernel memory both ways: here the
    /// host's own buffers (the token's holder vouches for them), a fault in the doubles'
    /// address space being `EFAULT`.
    #[test]
    fn the_kcopy_token_is_taken_once_and_copies() {
        let t = KcopyToken::take().expect("the first take");
        assert!(KcopyToken::take().is_none(), "a second take");
        let src = [1u8, 2, 3, 4, 5, 6, 7, 8];
        let mut dst = [0u8; 8];
        t.kcopy_in(core::ptr::from_ref(&src).expose_provenance(), &mut dst)
            .unwrap();
        assert_eq!(dst, src);
        let mut out = [0u8; 8];
        t.kcopy_out(&src[..4], core::ptr::from_mut(&mut out).expose_provenance())
            .unwrap();
        assert_eq!(out, [1, 2, 3, 4, 0, 0, 0, 0]);
        let mut buf = [0u8; 4];
        assert_eq!(t.kcopy_in(0x10, &mut buf), Err(Errno::EFAULT));
        assert_eq!(t.kcopy_out(&buf, 0x10), Err(Errno::EFAULT));
    }

    #[test]
    fn the_scsi_data_token_is_taken_once_and_copies() {
        let t = XsKcopyToken::take().expect("the first take");
        assert!(XsKcopyToken::take().is_none(), "a second take");
        let src = [9u8, 8, 7, 6, 5, 4, 3, 2];
        let mut dst = [0u8; 8];
        t.kcopy_in(core::ptr::from_ref(&src).expose_provenance(), &mut dst)
            .unwrap();
        assert_eq!(dst, src);
        let mut out = [0u8; 8];
        let at = core::ptr::from_mut(&mut out).expose_provenance() + 2;
        t.kcopy_out(&src[..3], at).unwrap();
        assert_eq!(out, [0, 0, 9, 8, 7, 0, 0, 0]);
        let mut buf = [0u8; 4];
        assert_eq!(t.kcopy_in(0x10, &mut buf), Err(Errno::EFAULT));
        assert_eq!(t.kcopy_out(&buf, 0x10), Err(Errno::EFAULT));
    }

    #[test]
    fn the_buffer_data_token_is_taken_once_and_copies() {
        let t = BufKcopyToken::take().expect("the first take");
        assert!(BufKcopyToken::take().is_none(), "a second take");
        let src = [1u8, 3, 5, 7, 9, 11, 13, 15];
        let mut dst = [0u8; 4];
        let at = core::ptr::from_ref(&src).expose_provenance() + 4;
        t.kcopy_in(at, &mut dst).unwrap();
        assert_eq!(dst, [9, 11, 13, 15]);
        let mut out = [0u8; 8];
        let at = core::ptr::from_mut(&mut out).expose_provenance() + 5;
        t.kcopy_out(&src[..3], at).unwrap();
        assert_eq!(out, [0, 0, 0, 0, 0, 1, 3, 5]);
        let mut buf = [0u8; 4];
        assert_eq!(t.kcopy_in(0x10, &mut buf), Err(Errno::EFAULT));
        assert_eq!(t.kcopy_out(&buf, 0x10), Err(Errno::EFAULT));
    }

    #[test]
    fn the_physical_memory_token_is_taken_once_and_copies() {
        // The doubles' direct map is the identity, so a frame of theirs is the test's buffer.
        let t = PhysKcopyToken::take().expect("the first take");
        assert!(PhysKcopyToken::take().is_none(), "a second take");
        let src = [2u8, 4, 6, 8, 10, 12, 14, 16];
        let mut dst = [0u8; 3];
        let at = core::ptr::from_ref(&src).expose_provenance() + 2;
        t.phys_in(Paddr::new(at), &mut dst).unwrap();
        assert_eq!(dst, [6, 8, 10]);
        let mut out = [0u8; 8];
        let at = core::ptr::from_mut(&mut out).expose_provenance() + 1;
        t.phys_out(&src[..2], Paddr::new(at)).unwrap();
        assert_eq!(out, [0, 2, 4, 0, 0, 0, 0, 0]);
        // Nothing there, and a range that wraps past the last address: EFAULT, the buffer
        // as it was.
        let mut buf = [7u8; 4];
        assert_eq!(t.phys_in(Paddr::new(0x10), &mut buf), Err(Errno::EFAULT));
        assert_eq!(t.phys_out(&buf, Paddr::new(0x10)), Err(Errno::EFAULT));
        let end = Paddr::new(usize::MAX - 2);
        assert_eq!(t.phys_in(end, &mut buf), Err(Errno::EFAULT));
        assert_eq!(t.phys_out(&buf, end), Err(Errno::EFAULT));
        assert_eq!(buf, [7; 4]);
    }

    /// The dump's memory is made once, takes what fits of the memory it was told of, and is the only
    /// thing written; and once the slot is settled nobody makes another.
    #[test]
    fn a_dump_s_page_goes_through_its_own_memory() {
        const P: usize = PAGE_SIZE;
        #[repr(C, align(4096))]
        struct Pages([u8; 6 * P]);
        const _: () = assert!(align_of::<Pages>() == P);

        // The test's for the whole run: whoever has it may write there at any time. The first two
        // pages are the bounce, and the memory is all but the last one.
        let mut pages = std::boxed::Box::new(Pages([0xee; 6 * P]));
        for (i, b) in pages.0[2 * P..].iter_mut().enumerate() {
            *b = (i * 7 + i / P) as u8;
        }
        let want = pages.0.to_vec();
        let base = (&raw mut *std::boxed::Box::leak(pages)).expose_provenance();
        let at = |off: usize| Paddr::new(base + off);
        let memory = || [base..base + 3 * P, base + 3 * P..base + 5 * P];

        // Not whole pages, past the direct map, or memory that ends before it starts: none, and the
        // slot is as it was.
        assert!(DumpBounce::keep(at(8), P, memory()).is_none());
        assert!(DumpBounce::keep(at(0), P + 8, memory()).is_none());
        assert!(DumpBounce::keep(Paddr::new(usize::MAX - P + 1), 2 * P, memory()).is_none());
        #[allow(clippy::reversed_empty_ranges, reason = "what is refused")]
        let backwards = [base + P..base];
        assert!(DumpBounce::keep(at(0), P, backwards).is_none());
        let many = (0..=DUMP_RANGES).map(|_| base..base + P);
        assert!(DumpBounce::keep(at(0), P, many).is_none());

        let b = DumpBounce::keep(at(0), 2 * P, memory()).expect("the first");
        assert!(DumpBounce::keep(at(0), P, memory()).is_none(), "a second");
        DumpBounce::close();
        assert!(DumpBounce::keep(at(0), P, memory()).is_none(), "closed");
        assert_eq!(b.size(), 2 * P);

        let read = |off: usize, n: usize| {
            let mut got = std::vec![0u8; n];
            vouched_kcopy_in(base + off, &mut got).unwrap();
            got
        };
        for (from, len) in [(2 * P, 0), (2 * P, P), (3 * P, 2 * P), (4 * P + 8, 512)] {
            assert_eq!(b.fill(at(from), len), Ok(base), "{from:#x} {len:#x}");
            assert_eq!(read(0, len), want[from..from + len]);
        }
        let full = read(0, 2 * P);
        // More than it takes, no whole words, over the end of a range, of what is no memory, its own
        // bytes, and a sum that wraps.
        for (from, len) in [
            (3 * P, 2 * P + 8),
            (3 * P, 12),
            (2 * P, 2 * P),
            (5 * P, P),
            (P, P),
            (0, 8),
            (usize::MAX - base - 7, 16),
        ] {
            assert_eq!(b.fill(at(from), len), Err(Errno::EFAULT), "{from:#x}");
        }
        assert_eq!(read(0, 2 * P), full);
        assert_eq!(read(2 * P, 4 * P), want[2 * P..]);
    }
}
/* </TESTS> */
