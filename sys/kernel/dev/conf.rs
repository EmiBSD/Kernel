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

/*-
 * Copyright (c) 1990, 1993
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
 *	@(#)conf.h	8.3 (Berkeley) 1/21/94
 */
/* </LICENSES> */

/* <CODE> */
//! `<sys/conf.h>`'s device switches as the kernel's roles: `struct cdevsw` is
//! [`CharDevice`], `struct bdevsw` is [`BlockDevice`], one method per member of the C's
//! structures, and a row of either switch is a value that implements the role (decisions 45
//! and 46). The tables themselves (`cdevsw[]`, `bdevsw[]`, `nchrdev`, `chrtoblktbl[]`) are
//! each machine's `conf.c`, reached through the device switch (`kernel::fs::spec::DevSwitch`).
//!
//! Upstream: sys/sys/conf.h @ 3ce1f3f79392
//! LZ: sys/sys/conf.rs@e8249449d905
//!
//! ## Deviations
//! - `d_mmap` answers `Option<Paddr>`: `None` where the C returns `-1`, and where its slot
//!   holds `enodev` cast to `paddr_t (*)()` (which "returns" 19, an address `udv_attach`
//!   recognises by the function, not the value): both mean "no mapping" (LZ's, kept).
//!
//! ## Redesign
//! - LZ's `struct Cdevsw` and `struct Bdevsw` (`sys/sys/conf.rs`, still `bsd`'s for its
//!   tables) are records of `fn` pointers filled by the `cdev_*_init` constructors, a slot the
//!   macro leaves empty being `enodev`, `nullop` or NULL cast to the slot's type. Here a row
//!   is a type that implements [`CharDevice`] (or [`BlockDevice`]); the trait's default for
//!   each member is what `cdev_notdef()` (`bdev_notdef()`) puts there (`enodev`, `d_tty` 0,
//!   `d_type` and `d_flags` 0, `seltrue_kqfilter`; for a block row `enodev` and a `d_psize` of
//!   0), so a driver writes exactly the entries its `cdev_*_init` macro names, a `nullop`
//!   entry as an explicit `Ok(())`, a NULL `d_kqfilter` as `Err(EOPNOTSUPP)` (what
//!   `spec_kqfilter` answers for it). [`NotDef`] is `cdev_notdef()` and `bdev_notdef()`.
//! - A driver the C's table names with a count of 0 (`cdev_disk_init(NWD,wd)`, `NWD` 0 on
//!   arm64), or that has no unit on this machine, is [`NoUnit`]: `enxio` where the macros'
//!   `dev_init` puts it, with the row's `d_type`. The C's rows differ among themselves in the
//!   entries their macros leave `enodev` (lpt's `d_read`); those are asked only of an open
//!   device, and none opens.
//! - A row's identity is its driver's type (a `TypeId`), never a
//!   function's address: the C asks "is this row audio(4)'s?" as `cdevsw[maj].d_open ==
//!   audioopen` (pledge(2), the "locate the major number" loops), and in Rust two instances
//!   of a generic function may have different addresses in different codegen units, and two
//!   identical functions may share one; a `TypeId` is exact. The question is
//!   `kernel::fs::spec::cdev_is::<G, D>(maj)` and the loop `chr_major_of::<G, D>()`.
//!   No row can answer for another (N8.8b): the answer is `sealed::RowType`'s, a supertrait
//!   of both roles in a private module, whose one impl covers every type, so a row writes
//!   nothing and a second impl does not compile.
//! - `d_type` is [`DevKind`] (`D_DISK`, `D_TTY` or neither); `d_flags` stays the C's word
//!   (`D_CLONE`).
//! - `d_tty` answers a counted handle of the tty ([`TtyRef`]), never a `&'static`: the
//!   kernel's tty is counted, and a borrowed pointer would have to leak a count per call.
//! - `d_dump` takes the bytes as a slice where the C takes an address and a length.
//! - `d_strategy` takes the buffer as the vnode layer passes it on ([`IoBuf`]: its owner's
//!   token or a buffer `bsd` lent).
//! - `pluartcnattach`'s `cdevsw[maj] = pluartdev` (a console driver that is not com(4) takes
//!   com's slot) is [`SerialSlot`], the one row of a table that changes: a row that passes
//!   every entry on, to com's row until a console driver gives it its own, once. The table is
//!   constant data; the slot costs one indirect call more than a plain row.

use hal::sync::once::OnceStatic;
use sysdefs::base::errno::Errno;
use sysdefs::base::types::{Daddr, Dev, Off, Paddr};

use crate::file::event::{Knote, seltrue_kqfilter};
use crate::file::uio::Uio;
use crate::fs::buf::Buf;
use crate::fs::vops::IoBuf;
use crate::proc::{ProcGlue, Thread};
use crate::tty::{Tty, TtyRef};

// Types for d_type

/// `D_DISK`: a disk.
pub const D_DISK: u32 = 1;
/// `D_TTY`: a terminal.
pub const D_TTY: u32 = 2;

// Flags for d_flags

/// `D_CLONE`: clone upon open.
pub const D_CLONE: u32 = 0x0001;

/// `d_type`: what kind of device a row is (`D_DISK`, `D_TTY`, or 0 for neither).
#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DevKind {
    /// Neither a disk nor a terminal (`d_type` 0).
    Other = 0,
    /// `D_DISK`.
    Disk = D_DISK,
    /// `D_TTY`.
    Tty = D_TTY,
}

impl DevKind {
    /// The kind of the C's `d_type` word: a word that is neither `D_DISK` nor `D_TTY` is
    /// [`DevKind::Other`] (no row of the C's tables has another value).
    pub const fn of(d_type: u32) -> Self {
        match d_type {
            D_DISK => DevKind::Disk,
            D_TTY => DevKind::Tty,
            _ => DevKind::Other,
        }
    }
}

/// The rows' identity, out of the drivers' reach.
mod sealed {
    use core::any::TypeId;

    /// What the C compares as the address of a row's `d_open` (`cdevsw[maj].d_open ==
    /// audioopen`): the type of the row. The supertrait of [`CharDevice`](super::CharDevice)
    /// and [`BlockDevice`](super::BlockDevice): the module is private and the one impl covers
    /// every type, so no driver's row answers another's.
    pub trait RowType: 'static {
        /// The row's type.
        fn row_type(&self) -> TypeId;
    }

    impl<T: 'static> RowType for T {
        fn row_type(&self) -> TypeId {
            TypeId::of::<T>()
        }
    }
}

/// `cdev_notdef()` and `bdev_notdef()`: the row of a major no driver has, every entry the
/// trait's default (`enodev`, `seltrue_kqfilter`, no tty, no mapping, type and flags 0).
pub struct NotDef;

/// `struct cdevsw`: a character device's row of the switch, one method per member. Every
/// default is `cdev_notdef()`'s entry, so a driver overrides exactly the entries its
/// `cdev_*_init` macro names.
pub trait CharDevice<G: ProcGlue>: sealed::RowType + Sync {
    /// `d_open`: `(*cdevsw[major(dev)].d_open)(dev, oflags, devtype, p)`.
    fn open(&self, _dev: Dev, _oflags: i32, _devtype: i32, _p: &Thread<G>) -> Result<(), Errno> {
        Err(Errno::ENODEV)
    }

    /// `d_close`: the thread may be NULL (`spec_close` of a vnode no thread closes).
    fn close(
        &self,
        _dev: Dev,
        _fflag: i32,
        _devtype: i32,
        _p: Option<&Thread<G>>,
    ) -> Result<(), Errno> {
        Err(Errno::ENODEV)
    }

    /// `d_read`.
    fn read(&self, _dev: Dev, _uio: &mut Uio<'_, G>, _ioflag: i32) -> Result<(), Errno> {
        Err(Errno::ENODEV)
    }

    /// `d_write`.
    fn write(&self, _dev: Dev, _uio: &mut Uio<'_, G>, _ioflag: i32) -> Result<(), Errno> {
        Err(Errno::ENODEV)
    }

    /// `d_ioctl`: `data` is the kernel copy of the argument (`caddr_t data`).
    fn ioctl(
        &self,
        _dev: Dev,
        _cmd: u64,
        _data: &mut [u8],
        _fflag: i32,
        _p: &Thread<G>,
    ) -> Result<(), Errno> {
        Err(Errno::ENODEV)
    }

    /// `d_stop`: stop output on the tty `tp`.
    fn stop(&self, _tp: &Tty<G>, _rw: i32) -> Result<(), Errno> {
        Err(Errno::ENODEV)
    }

    /// `d_tty`: the tty of `dev`, a counted handle; `None` where the C's slot is 0 (not a
    /// tty) or the function finds none.
    fn tty(&self, _dev: Dev) -> Option<TtyRef<G>> {
        None
    }

    /// `d_mmap`: the physical address behind `off`, `None` for no mapping (the C's `-1`, or
    /// a slot of `enodev`).
    fn mmap(&self, _dev: Dev, _off: Off, _prot: i32) -> Option<Paddr> {
        None
    }

    /// `d_type`.
    fn kind(&self) -> DevKind {
        DevKind::Other
    }

    /// `d_flags` (`D_CLONE`).
    fn flags(&self) -> u32 {
        0
    }

    /// `d_kqfilter`: `cdev_notdef()`'s is `seltrue_kqfilter`; a row whose C slot is NULL
    /// answers `Err(EOPNOTSUPP)`, what `spec_kqfilter` returns for it.
    fn kqfilter(&self, _dev: Dev, kn: &Knote<G>) -> Result<(), Errno> {
        seltrue_kqfilter(kn)
    }
}

/// `struct bdevsw`: a block device's row of the switch, one method per member (`d_flags` is
/// commented out in the C's structure). Every default is `bdev_notdef()`'s entry.
pub trait BlockDevice<G: ProcGlue>: sealed::RowType + Sync {
    /// `d_open`.
    fn open(&self, _dev: Dev, _oflags: i32, _devtype: i32, _p: &Thread<G>) -> Result<(), Errno> {
        Err(Errno::ENODEV)
    }

    /// `d_close`: the thread may be NULL.
    fn close(
        &self,
        _dev: Dev,
        _fflag: i32,
        _devtype: i32,
        _p: Option<&Thread<G>>,
    ) -> Result<(), Errno> {
        Err(Errno::ENODEV)
    }

    /// `d_strategy`: start the transfer of `bp`. `bdev_notdef()`'s is `enodev` cast to
    /// `void (*)(struct buf *)`: the call returns and the buffer is left busy as it came, its
    /// token parked in it for whoever holds it by address (no `biodone`).
    fn strategy(&self, bp: IoBuf) {
        if let IoBuf::Token(t) = bp {
            Buf::park(t);
        }
    }

    /// `d_ioctl`.
    fn ioctl(
        &self,
        _dev: Dev,
        _cmd: u64,
        _data: &mut [u8],
        _fflag: i32,
        _p: &Thread<G>,
    ) -> Result<(), Errno> {
        Err(Errno::ENODEV)
    }

    /// `d_dump`: write `data` at block `blkno` of `dev` (a crash dump).
    fn dump(&self, _dev: Dev, _blkno: Daddr, _data: &[u8]) -> Result<(), Errno> {
        Err(Errno::ENODEV)
    }

    /// `d_psize`: the partition's size in `DEV_BSIZE` blocks, -1 when it cannot be a dump
    /// area; 0 for a row without the function (the C's NULL slot, which `dumpconf` and
    /// `dumpsys` test before calling).
    fn psize(&self, _dev: Dev) -> Daddr {
        0
    }

    /// `d_type`.
    fn kind(&self) -> DevKind {
        DevKind::Other
    }
}

impl<G: ProcGlue> CharDevice<G> for NotDef {}

impl<G: ProcGlue> BlockDevice<G> for NotDef {}

/// The row of a driver without a unit: every entry `enxio`, what `dev_init` puts there for a
/// count of 0, and the kind of its macro, which the special files ask before the open (a
/// disk's under `securelevel(7)`).
pub struct NoUnit(pub DevKind);

impl<G: ProcGlue> CharDevice<G> for NoUnit {
    fn open(&self, _dev: Dev, _oflags: i32, _devtype: i32, _p: &Thread<G>) -> Result<(), Errno> {
        Err(Errno::ENXIO)
    }

    fn close(
        &self,
        _dev: Dev,
        _fflag: i32,
        _devtype: i32,
        _p: Option<&Thread<G>>,
    ) -> Result<(), Errno> {
        Err(Errno::ENXIO)
    }

    fn read(&self, _dev: Dev, _uio: &mut Uio<'_, G>, _ioflag: i32) -> Result<(), Errno> {
        Err(Errno::ENXIO)
    }

    fn write(&self, _dev: Dev, _uio: &mut Uio<'_, G>, _ioflag: i32) -> Result<(), Errno> {
        Err(Errno::ENXIO)
    }

    fn ioctl(
        &self,
        _dev: Dev,
        _cmd: u64,
        _data: &mut [u8],
        _fflag: i32,
        _p: &Thread<G>,
    ) -> Result<(), Errno> {
        Err(Errno::ENXIO)
    }

    fn stop(&self, _tp: &Tty<G>, _rw: i32) -> Result<(), Errno> {
        Err(Errno::ENXIO)
    }

    fn kind(&self) -> DevKind {
        self.0
    }
}

/// `bdev_disk_init(0, ..)`: a `d_psize` of 0 and a strategy that leaves the buffer as it came
/// are the trait's own.
impl<G: ProcGlue> BlockDevice<G> for NoUnit {
    fn open(&self, _dev: Dev, _oflags: i32, _devtype: i32, _p: &Thread<G>) -> Result<(), Errno> {
        Err(Errno::ENXIO)
    }

    fn close(
        &self,
        _dev: Dev,
        _fflag: i32,
        _devtype: i32,
        _p: Option<&Thread<G>>,
    ) -> Result<(), Errno> {
        Err(Errno::ENXIO)
    }

    fn ioctl(
        &self,
        _dev: Dev,
        _cmd: u64,
        _data: &mut [u8],
        _fflag: i32,
        _p: &Thread<G>,
    ) -> Result<(), Errno> {
        Err(Errno::ENXIO)
    }

    fn dump(&self, _dev: Dev, _blkno: Daddr, _data: &[u8]) -> Result<(), Errno> {
        Err(Errno::ENXIO)
    }

    fn kind(&self) -> DevKind {
        self.0
    }
}

/// com(4)'s slot of `cdevsw[]`, which the driver of the serial console takes over at boot when
/// it is not com (`pluartcnattach`'s `cdevsw[maj] = pluartdev`): every entry is that driver's
/// row's once it took the slot, and the row's of before until then.
pub struct SerialSlot<G: ProcGlue> {
    /// The row that answers until a console driver takes the slot.
    before: &'static dyn CharDevice<G>,
    /// The console driver's row.
    taken: OnceStatic<&'static dyn CharDevice<G>>,
}

impl<G: ProcGlue> SerialSlot<G> {
    /// A slot that `before` answers.
    pub const fn new(before: &'static dyn CharDevice<G>) -> Self {
        Self {
            before,
            taken: OnceStatic::new(),
        }
    }

    /// `cdevsw[maj] = row`: once, while the console attaches; `false` when a driver has the
    /// slot already.
    pub fn take(&self, row: &'static dyn CharDevice<G>) -> bool {
        self.taken.set(row).is_ok()
    }

    /// Whether a console driver has the slot.
    pub fn is_taken(&self) -> bool {
        self.taken.get().is_some()
    }

    /// The row that answers now.
    fn row(&self) -> &'static dyn CharDevice<G> {
        match self.taken.get() {
            Some(row) => *row,
            None => self.before,
        }
    }
}

impl<G: ProcGlue> CharDevice<G> for SerialSlot<G> {
    fn open(&self, dev: Dev, oflags: i32, devtype: i32, p: &Thread<G>) -> Result<(), Errno> {
        self.row().open(dev, oflags, devtype, p)
    }

    fn close(
        &self,
        dev: Dev,
        fflag: i32,
        devtype: i32,
        p: Option<&Thread<G>>,
    ) -> Result<(), Errno> {
        self.row().close(dev, fflag, devtype, p)
    }

    fn read(&self, dev: Dev, uio: &mut Uio<'_, G>, ioflag: i32) -> Result<(), Errno> {
        self.row().read(dev, uio, ioflag)
    }

    fn write(&self, dev: Dev, uio: &mut Uio<'_, G>, ioflag: i32) -> Result<(), Errno> {
        self.row().write(dev, uio, ioflag)
    }

    fn ioctl(
        &self,
        dev: Dev,
        cmd: u64,
        data: &mut [u8],
        fflag: i32,
        p: &Thread<G>,
    ) -> Result<(), Errno> {
        self.row().ioctl(dev, cmd, data, fflag, p)
    }

    fn stop(&self, tp: &Tty<G>, rw: i32) -> Result<(), Errno> {
        self.row().stop(tp, rw)
    }

    fn tty(&self, dev: Dev) -> Option<TtyRef<G>> {
        self.row().tty(dev)
    }

    fn mmap(&self, dev: Dev, off: Off, prot: i32) -> Option<Paddr> {
        self.row().mmap(dev, off, prot)
    }

    fn kind(&self) -> DevKind {
        self.row().kind()
    }

    fn flags(&self) -> u32 {
        self.row().flags()
    }

    fn kqfilter(&self, dev: Dev, kn: &Knote<G>) -> Result<(), Errno> {
        self.row().kqfilter(dev, kn)
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use core::any::TypeId;

    use super::*;
    use crate::file::event::{EVFILT_READ, EVFILT_USER, kqueue_alloc, kqueue_init};
    use crate::file::event::{test_knote, test_knote_drop};
    use crate::file::uio::Iovec;
    use crate::fs::testfs::{TestGlue, test_thread};

    #[test]
    fn d_type_s_words_are_the_c_s() {
        assert_eq!(DevKind::Other as u32, 0);
        assert_eq!(DevKind::Disk as u32, D_DISK);
        assert_eq!(DevKind::Tty as u32, D_TTY);
        for k in [DevKind::Other, DevKind::Disk, DevKind::Tty] {
            assert_eq!(DevKind::of(k as u32), k);
        }
        assert_eq!(DevKind::of(7), DevKind::Other);
    }

    /// `NoUnit` answers `enxio`, `dev_init`'s for a count of 0, with its macro's kind.
    #[test]
    fn a_driver_without_a_unit_answers_enxio() {
        let (_g, p) = test_thread();
        for kind in [DevKind::Disk, DevKind::Tty, DevKind::Other] {
            let row = NoUnit(kind);
            let c: &dyn CharDevice<TestGlue> = &row;
            let mut iov = [Iovec::new()];
            let mut b = [0u8; 4];
            let mut uio = Uio::kernel_read(&mut iov, &mut b, None);
            assert_eq!(c.open(0, 0, 0, p), Err(Errno::ENXIO));
            assert_eq!(c.close(0, 0, 0, None), Err(Errno::ENXIO));
            assert_eq!(c.read(0, &mut uio, 0), Err(Errno::ENXIO));
            assert_eq!(c.write(0, &mut uio, 0), Err(Errno::ENXIO));
            assert_eq!(uio.uio_resid, 4);
            assert_eq!(c.ioctl(0, 0, &mut [], 0, p), Err(Errno::ENXIO));
            assert_eq!(c.mmap(0, 0, 0), None);
            assert!(c.tty(0).is_none());
            assert_eq!((c.kind(), c.flags()), (kind, 0));
            let b: &dyn BlockDevice<TestGlue> = &row;
            assert_eq!(b.open(0, 0, 0, p), Err(Errno::ENXIO));
            assert_eq!(b.close(0, 0, 0, None), Err(Errno::ENXIO));
            assert_eq!(b.ioctl(0, 0, &mut [], 0, p), Err(Errno::ENXIO));
            assert_eq!(b.dump(0, 0, &[]), Err(Errno::ENXIO));
            assert_eq!((b.psize(0), b.kind()), (0, kind));
        }
    }

    /// `NotDef` answers as `cdev_notdef()` and `bdev_notdef()`, entry by entry.
    #[test]
    fn notdef_is_the_c_s_empty_row() {
        let (_g, p) = test_thread();
        let c: &dyn CharDevice<TestGlue> = &NotDef;
        let dev = sysdefs::base::types::makedev(9, 0);
        assert_eq!(c.open(dev, 0, 0, p), Err(Errno::ENODEV));
        assert_eq!(c.close(dev, 0, 0, Some(p)), Err(Errno::ENODEV));
        assert_eq!(c.close(dev, 0, 0, None), Err(Errno::ENODEV));
        let mut buf = [0u8; 4];
        let mut iov = [Iovec::default()];
        let mut uio = Uio::kernel_read(&mut iov, &mut buf, None);
        assert_eq!(c.read(dev, &mut uio, 0), Err(Errno::ENODEV));
        let out = [0u8; 4];
        let mut iov = [Iovec::default()];
        let mut uio = Uio::kernel_write(&mut iov, &out, None);
        assert_eq!(c.write(dev, &mut uio, 0), Err(Errno::ENODEV));
        assert_eq!(uio.uio_resid, 4, "nothing moved");
        let mut data = [0u8; 8];
        assert_eq!(c.ioctl(dev, 0, &mut data, 0, p), Err(Errno::ENODEV));
        let tp = crate::tty::ttymalloc::<TestGlue>(0);
        assert_eq!(c.stop(&tp, 0), Err(Errno::ENODEV));
        assert!(c.tty(dev).is_none());
        assert_eq!(c.mmap(dev, 0, 0), None);
        assert_eq!(c.kind(), DevKind::Other);
        assert_eq!(c.flags(), 0);
        assert_eq!(c.row_type(), TypeId::of::<NotDef>());
        // d_kqfilter: seltrue_kqfilter, which takes the read and write filters alone.
        let _ = kqueue_init::<TestGlue>();
        let kq = kqueue_alloc::<TestGlue>(p.process().fd_ref()).expect("kqueue");
        let hold = test_knote(&kq, 1);
        let kn = hold.kn();
        kn.kn_kevent.filter.set(EVFILT_USER);
        assert_eq!(c.kqfilter(dev, kn), Err(Errno::EINVAL));
        kn.kn_kevent.filter.set(EVFILT_READ);
        assert_eq!(c.kqfilter(dev, kn), Ok(()));
        test_knote_drop(&kq, hold);

        let b: &dyn BlockDevice<TestGlue> = &NotDef;
        assert_eq!(b.open(dev, 0, 0, p), Err(Errno::ENODEV));
        assert_eq!(b.close(dev, 0, 0, None), Err(Errno::ENODEV));
        assert_eq!(b.ioctl(dev, 0, &mut data, 0, p), Err(Errno::ENODEV));
        assert_eq!(b.dump(dev, 0, &out), Err(Errno::ENODEV));
        assert_eq!(b.psize(dev), 0);
        assert_eq!(b.kind(), DevKind::Other);
        assert_eq!(b.row_type(), TypeId::of::<NotDef>());
    }

    /// A row's identity is its type: two rows of different drivers differ, a row and
    /// `NotDef` differ, two rows of one driver agree, whatever entries they override.
    #[test]
    fn a_row_s_identity_is_its_driver_s_type() {
        struct A;
        impl CharDevice<TestGlue> for A {
            fn kind(&self) -> DevKind {
                DevKind::Tty
            }
        }
        struct B;
        impl CharDevice<TestGlue> for B {}
        let (a, a2, b): (&dyn CharDevice<TestGlue>, &dyn CharDevice<TestGlue>, _) =
            (&A, &A, &B as &dyn CharDevice<TestGlue>);
        let c: &dyn CharDevice<TestGlue> = &NotDef;
        assert_eq!(a.row_type(), a2.row_type());
        assert_eq!(a.row_type(), TypeId::of::<A>());
        assert_ne!(a.row_type(), b.row_type());
        assert_ne!(b.row_type(), c.row_type());
        assert_eq!(a.kind(), DevKind::Tty);
    }

    /// The serial slot passes every entry on to com's row, and to the console driver's once
    /// that took it; the slot is taken once.
    #[test]
    fn the_serial_slot_passes_on_to_the_row_that_has_it() {
        /// A row whose every entry answers `E`, a word of its own where the entry has one.
        struct Row(Errno, u32);
        impl CharDevice<TestGlue> for Row {
            fn open(&self, _: Dev, _: i32, _: i32, _: &Thread<TestGlue>) -> Result<(), Errno> {
                Err(self.0)
            }
            fn close(
                &self,
                _: Dev,
                _: i32,
                _: i32,
                _: Option<&Thread<TestGlue>>,
            ) -> Result<(), Errno> {
                Err(self.0)
            }
            fn read(&self, _: Dev, _: &mut Uio<'_, TestGlue>, _: i32) -> Result<(), Errno> {
                Err(self.0)
            }
            fn write(&self, _: Dev, _: &mut Uio<'_, TestGlue>, _: i32) -> Result<(), Errno> {
                Err(self.0)
            }
            fn ioctl(
                &self,
                _: Dev,
                _: u64,
                _: &mut [u8],
                _: i32,
                _: &Thread<TestGlue>,
            ) -> Result<(), Errno> {
                Err(self.0)
            }
            fn stop(&self, _: &Tty<TestGlue>, _: i32) -> Result<(), Errno> {
                Err(self.0)
            }
            fn tty(&self, _: Dev) -> Option<TtyRef<TestGlue>> {
                Some(crate::tty::ttymalloc::<TestGlue>(self.1 as i32))
            }
            fn mmap(&self, _: Dev, _: Off, _: i32) -> Option<Paddr> {
                Some(Paddr::new(self.1 as usize))
            }
            fn kind(&self) -> DevKind {
                DevKind::Tty
            }
            fn flags(&self) -> u32 {
                self.1
            }
            fn kqfilter(&self, _: Dev, _: &Knote<TestGlue>) -> Result<(), Errno> {
                Err(self.0)
            }
        }
        static COM: Row = Row(Errno::ENXIO, 4096);
        static CONSOLE: Row = Row(Errno::EIO, 8192);
        static SLOT: SerialSlot<TestGlue> = SerialSlot::new(&COM);

        let (_g, p) = test_thread();
        let dev = sysdefs::base::types::makedev(8, 0);
        let _ = kqueue_init::<TestGlue>();
        let kq = kqueue_alloc::<TestGlue>(p.process().fd_ref()).expect("kqueue");
        let hold = test_knote(&kq, 1);
        let ask = |want: &Row| {
            let row: &dyn CharDevice<TestGlue> = &SLOT;
            let no = Err(want.0);
            assert_eq!(row.open(dev, 0, 0, p), no);
            assert_eq!(row.close(dev, 0, 0, None), no);
            let mut iov = [Iovec::default()];
            assert_eq!(
                row.read(dev, &mut Uio::kernel_read(&mut iov, &mut [], None), 0),
                no
            );
            let mut iov = [Iovec::default()];
            assert_eq!(
                row.write(dev, &mut Uio::kernel_write(&mut iov, &[], None), 0),
                no
            );
            assert_eq!(row.ioctl(dev, 0, &mut [], 0, p), no);
            assert_eq!(row.stop(&crate::tty::ttymalloc::<TestGlue>(0), 0), no);
            assert!(row.tty(dev).is_some());
            assert_eq!(row.mmap(dev, 0, 0), Some(Paddr::new(want.1 as usize)));
            assert_eq!((row.kind(), row.flags()), (DevKind::Tty, want.1));
            assert_eq!(row.kqfilter(dev, hold.kn()), no);
        };
        assert!(!SLOT.is_taken());
        ask(&COM);
        assert!(SLOT.take(&CONSOLE) && SLOT.is_taken());
        ask(&CONSOLE);
        assert!(!SLOT.take(&COM));
        ask(&CONSOLE);
        test_knote_drop(&kq, hold);
    }
}
/* </TESTS> */
