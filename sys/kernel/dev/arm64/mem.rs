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
 * Copyright (c) 1982, 1986, 1990, 1993
 *	The Regents of the University of California.  All rights reserved.
 *
 * This code is derived from software contributed to Berkeley by
 * the Systems Programming Group of the University of Utah Computer
 * Science Department.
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
 */

/*
 * Copyright (c) 1988 University of Utah.
 *
 * This code is derived from software contributed to Berkeley by
 * the Systems Programming Group of the University of Utah Computer
 * Science Department.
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
 *	This product includes software developed by the University of
 *	California, Berkeley and its contributors.
 * 4. Neither the name of the University nor the names of its contributors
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
 */
/* </LICENSES> */

/* <CODE> */
//! mm(4), the memory special file (`/dev/mem`, `/dev/kmem`, `/dev/null`, `/dev/zero`), major 2
//! of arm64's `cdevsw[]`: `arch/arm64/arm64/mem.c`.
//!
//! Upstream: sys/arch/arm64/arm64/mem.c @ 3ce1f3f79392
//! LZ: sys/arch/arm64/arm64/mem.rs@e8249449d905
//!
//! ## Redesign
//! - The C's five functions, pasted into `cdevsw[2]` by `cdev_mm_init(1,mm)`, are the entries
//!   of the row [`MemDev`] (`kernel::dev::conf::CharDevice`), over any process glue; `mmread`
//!   and `mmwrite` are the C's one `mmrw` (`<sys/conf.h>` defines both names as it).
//! - `physlock` is a [`RawRwlock`] whose witness [`mmrw`] holds for minor 0; every way out gives
//!   it back.
//! - The copy of physical memory is `hal`'s [`PhysKcopyToken`]'s, which this module alone
//!   holds and never lends: it takes a physical address and maps it itself, so this file names
//!   no kernel address.
//!
//! ## Deviations
//! - `option APERTURE` (minor 4) is not configured, as in arm64's GENERIC.
//! - `/dev/mem` (minor 0): the C maps each physical page at `vmmap` (one reserved page) with
//!   `pmap_enter` under `physlock`. The kernel has a direct map, which the C's arm64 does not;
//!   the page is reached through it, a page at a time under `physlock` as in C, and copied
//!   through a small buffer, so an address with nothing behind it, or past the direct map,
//!   fails with `EFAULT`.
//! - `/dev/kmem` (minor 1) checks the range with `uvm_kernacc` (`uvm_glue.c`), which LZ did not
//!   port: the read or write is reported and fails.
//! - `/dev/zero` reads come from a zeroed buffer on the stack, `MEM_CHUNK` bytes per step,
//!   instead of the shared `malloc`ed `zeropage` (a slice of it per reader would alias).

use core::marker::PhantomData;
use core::sync::atomic::{AtomicI32, Ordering};

use hal::sync::once::OnceStatic;
use hal::sync::rwlock::{RW_INTR, RawRwlock};
use hal::user::PhysKcopyToken;
use sysdefs::base::errno::Errno;
use sysdefs::base::param::PAGE_SIZE;
use sysdefs::base::types::{Dev, Off, Paddr, minor};
use sysdefs::file::filio::FIOASYNC;
use sysdefs::file::uio::UioRw;

use crate::assert::kpanic;
use crate::base::prf::unported;
use crate::base::sysctl::{ALLOWKMEM, SECURELEVEL};
use crate::dev::conf::CharDevice;
use crate::file::uio::{Uio, uiomove};
use crate::proc::{ProcGlue, Thread, suser};
use crate::vm::page::PHYSMEM;

/// The bytes `/dev/mem` and `/dev/zero` move per step.
const MEM_CHUNK: usize = 512;

/// The minor of `/dev/mem`: physical memory.
const MEM: u32 = 0;
/// The minor of `/dev/kmem`: the kernel's virtual memory.
const KMEM: u32 = 1;
/// The minor of `/dev/null`.
const NULL: u32 = 2;
/// The minor of `/dev/zero`.
const ZERO: u32 = 12;

/// `physlock`: lock against other uses of shared vmmap.
static PHYSLOCK: RawRwlock = RawRwlock::new("mmrw");

/// The one token for physical memory, `/dev/mem`'s alone.
static PHYS_KCOPY: OnceStatic<&'static PhysKcopyToken> = OnceStatic::new();

/// `cdev_mm_init(1,mm)`: mm(4)'s row of the device switch.
pub struct MemDev<G>(PhantomData<fn() -> G>);

impl<G> MemDev<G> {
    /// The row (zero-sized), for the machine's table.
    pub const NEW: Self = Self(PhantomData);
}

/// Takes `/dev/mem`'s token at boot, before any user process runs; another call keeps it.
/// `panic(9)` if somebody else took it.
pub fn mem_kcopy_take() {
    if PHYS_KCOPY.get().is_some() {
        return;
    }
    match PhysKcopyToken::take() {
        Some(t) => {
            let _ = PHYS_KCOPY.set(t);
        }
        None => kpanic(format_args!("/dev/mem: its token was taken")),
    }
}

/// `mmopen`: physical and kernel memory only below securelevel 1, or with `kern.allowkmem`
/// (the two words of [`crate::base::sysctl`]; a host test gives its own, as `ufs_setattr`'s).
fn mmopen(dev: Dev, securelevel: &AtomicI32, allowkmem: &AtomicI32) -> Result<(), Errno> {
    match minor(dev) {
        MEM | KMEM => {
            if securelevel.load(Ordering::Relaxed) <= 0 || allowkmem.load(Ordering::Relaxed) != 0 {
                Ok(())
            } else {
                Err(Errno::EPERM)
            }
        }
        NULL | ZERO => Ok(()),
        // APERTURE (minor 4): not configured.
        _ => Err(Errno::ENXIO),
    }
}

/// `/dev/mem`: moves up to the end of the page at `uio_offset` (and at most `MEM_CHUNK`
/// bytes) between physical memory and the uio.
fn mm_physrw<G: ProcGlue>(uio: &mut Uio<'_, G>) -> Result<(), Errno> {
    let mut buf = [0u8; MEM_CHUNK];
    let o = uio.uio_offset as usize & (PAGE_SIZE - 1);
    let c = uio.uio_resid.min(PAGE_SIZE - o).min(MEM_CHUNK);
    let pa = Paddr::new(uio.uio_offset as usize);
    let Some(phys) = PHYS_KCOPY.get() else {
        kpanic(format_args!("/dev/mem before its token was taken"));
    };

    // The physical side is the C's `uiomove((caddr_t)vmmap + o, c, uio)`'s kernel buffer (a
    // fault there is `EFAULT`).
    if uio.uio_rw == UioRw::UIO_READ {
        phys.phys_in(pa, &mut buf[..c])?;
        uiomove(&mut buf[..c], uio)
    } else {
        uiomove(&mut buf[..c], uio)?;
        phys.phys_out(&buf[..c], pa)
    }
}

/// `mmrw` (also `mmread` and `mmwrite`).
fn mmrw<G: ProcGlue>(dev: Dev, uio: &mut Uio<'_, G>) -> Result<(), Errno> {
    // lock against other uses of shared vmmap
    let _physlock = match minor(dev) {
        MEM => Some(PHYSLOCK.write_flags(RW_INTR)?),
        _ => None,
    };
    while uio.uio_resid > 0 {
        let Some(iov) = uio.uio_iov.first() else {
            kpanic(format_args!("mmrw"));
        };
        let iov_len = iov.iov_len;
        if iov_len == 0 {
            uio.next_iov();
            continue;
        }
        match minor(dev) {
            MEM => mm_physrw(uio)?,

            // v = uio->uio_offset; c = ulmin(iov->iov_len, MAXPHYS); uvm_kernacc, then
            // uiomove(v, c, uio).
            KMEM => return Err(unported!("mmrw: /dev/kmem (uvm_kernacc, uvm_glue.c)")),

            NULL => {
                if uio.uio_rw == UioRw::UIO_WRITE {
                    uio.uio_resid = 0;
                }
                return Ok(());
            }

            ZERO => {
                if uio.uio_rw == UioRw::UIO_WRITE {
                    uio.uio_resid = 0;
                    return Ok(());
                }
                let mut zeros = [0u8; MEM_CHUNK];
                uiomove(&mut zeros[..iov_len.min(MEM_CHUNK)], uio)?;
            }

            _ => return Err(Errno::ENXIO),
        }
    }
    Ok(())
}

/// `mmmmap`: `/dev/mem` is the only one that makes sense through this interface. For
/// `/dev/kmem` any physaddr we return here could be transient and hence incorrect or invalid
/// at a later time. `/dev/null` just doesn't make any sense and `/dev/zero` is a hack that is
/// handled via the default pager in mmap(). Past the end of physical memory (a device's
/// registers) only the superuser maps; no thread at all is not one. `physmem` is in pages.
fn mmmmap<G: ProcGlue>(dev: Dev, off: Off, physmem: usize) -> Option<Paddr> {
    if minor(dev) != MEM {
        return None;
    }

    // minor device 0 is physical memory

    if off as usize >= physmem * PAGE_SIZE
        && G::with_curproc(|p| p.is_none_or(|p| suser(p).is_err()))
    {
        return None;
    }
    Some(Paddr::new(off as usize))
}

impl<G: ProcGlue> CharDevice<G> for MemDev<G> {
    fn open(&self, dev: Dev, _oflags: i32, _devtype: i32, _p: &Thread<G>) -> Result<(), Errno> {
        mmopen(dev, &SECURELEVEL, &ALLOWKMEM)
    }

    /// `mmclose`. APERTURE: not configured.
    fn close(
        &self,
        _dev: Dev,
        _fflag: i32,
        _devtype: i32,
        _p: Option<&Thread<G>>,
    ) -> Result<(), Errno> {
        Ok(())
    }

    fn read(&self, dev: Dev, uio: &mut Uio<'_, G>, _ioflag: i32) -> Result<(), Errno> {
        mmrw(dev, uio)
    }

    fn write(&self, dev: Dev, uio: &mut Uio<'_, G>, _ioflag: i32) -> Result<(), Errno> {
        mmrw(dev, uio)
    }

    /// `mmioctl`.
    fn ioctl(
        &self,
        _dev: Dev,
        cmd: u64,
        _data: &mut [u8],
        _fflag: i32,
        _p: &Thread<G>,
    ) -> Result<(), Errno> {
        if cmd == FIOASYNC {
            // handled by fd layer
            return Ok(());
        }

        Err(Errno::ENOTTY)
    }

    fn mmap(&self, dev: Dev, off: Off, _prot: i32) -> Option<Paddr> {
        mmmmap::<G>(dev, off, PHYSMEM.load(Ordering::Relaxed))
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use std::vec::Vec;

    use super::*;
    use crate::dev::conf::DevKind;
    use crate::fs::testfs::{TestGlue, test_thread};
    use crate::proc::cred::{CredRef, Ucred};
    use hal::sync::rwlock::RW_NOSLEEP;
    use sysdefs::base::types::makedev;
    use sysdefs::file::uio::Iovec;

    /// `cdevsw[2]`'s device numbers.
    const fn mm(m: u32) -> Dev {
        makedev(2, m)
    }

    /// `mmopen`'s table: the minor, `kern.securelevel`, `kern.allowkmem` and the answer.
    #[test]
    fn memory_opens_below_securelevel_1_or_with_allowkmem() {
        let eperm = Err(Errno::EPERM);
        for m in [MEM, KMEM] {
            for (level, allow, want) in [
                (-1, 0, Ok(())),
                (0, 0, Ok(())),
                (1, 0, eperm),
                (2, 0, eperm),
                (1, 1, Ok(())),
                (2, 1, Ok(())),
                (0, 1, Ok(())),
            ] {
                let got = mmopen(mm(m), &AtomicI32::new(level), &AtomicI32::new(allow));
                assert_eq!(got, want, "minor {m}, level {level}, allowkmem {allow}");
            }
        }
        let strict = (AtomicI32::new(2), AtomicI32::new(0));
        for m in 0..256 {
            let want = match m {
                MEM | KMEM => eperm,
                NULL | ZERO => Ok(()),
                _ => Err(Errno::ENXIO),
            };
            assert_eq!(mmopen(mm(m), &strict.0, &strict.1), want, "minor {m}");
        }
    }

    /// The row's other entries: `cdev_mm_init`'s, with `d_type` and `d_flags` 0 and no tty.
    #[test]
    fn the_row_is_cdev_mm_init_s() {
        let (_g, p) = test_thread();
        let row: &dyn CharDevice<TestGlue> = &MemDev::NEW;
        assert_eq!((row.kind(), row.flags()), (DevKind::Other, 0));
        assert_eq!(row.open(mm(NULL), 0, 0, p), Ok(()));
        assert_eq!(row.open(mm(4), 0, 0, p), Err(Errno::ENXIO));
        assert_eq!(row.close(mm(MEM), 0, 0, None), Ok(()));
        assert_eq!(row.ioctl(mm(MEM), FIOASYNC, &mut [0; 4], 0, p), Ok(()));
        assert_eq!(row.ioctl(mm(MEM), 0, &mut [0; 4], 0, p), Err(Errno::ENOTTY));
        let tp = crate::tty::ttymalloc::<TestGlue>(0);
        assert_eq!(row.stop(&tp, 0), Err(Errno::ENODEV));
        crate::tty::ttyfree(&tp);
        assert!(row.tty(mm(MEM)).is_none());
    }

    /// `/dev/null` reads nothing and swallows a write whole; `/dev/zero` fills every buffer,
    /// past `MEM_CHUNK` and an empty iovec, and swallows a write; an unknown minor is `ENXIO`.
    #[test]
    fn null_and_zero_answer_as_the_c_s() {
        let (_g, _p) = test_thread();
        let row: &dyn CharDevice<TestGlue> = &MemDev::NEW;

        let mut buf = [7u8; 16];
        let mut iov = [Iovec::new()];
        let mut uio = Uio::kernel_read(&mut iov, &mut buf, None);
        assert_eq!(row.read(mm(NULL), &mut uio, 0), Ok(()));
        assert_eq!(uio.uio_resid, 16);
        assert_eq!(row.read(mm(5), &mut uio, 0), Err(Errno::ENXIO));
        assert_eq!(buf, [7; 16]);

        for m in [NULL, ZERO] {
            let mut iov = [Iovec::new()];
            let mut uio = Uio::kernel_write(&mut iov, &buf, None);
            assert_eq!(row.write(mm(m), &mut uio, 0), Ok(()));
            assert_eq!(uio.uio_resid, 0);
        }

        let mut a = [7u8; 3];
        let mut none = [0u8; 0];
        let mut b: Vec<u8> = std::vec![7; 2 * MEM_CHUNK + 5];
        let mut iov = [const { Iovec::new() }; 3];
        let bufs = [&mut a[..], &mut none[..], &mut b[..]];
        let mut uio = Uio::kernel_readv(&mut iov, bufs, None);
        assert_eq!(row.read(mm(ZERO), &mut uio, 0), Ok(()));
        assert_eq!(uio.uio_resid, 0);
        assert!(a.iter().chain(&b).all(|&x| x == 0));
    }

    /// `/dev/mem` copies between physical memory and the uio, page by page and `MEM_CHUNK` at
    /// a time, and answers `EFAULT` where nothing is; `/dev/kmem` says that it is not ported.
    /// `physlock` is free after each.
    #[test]
    fn mem_copies_physical_memory() {
        let (_g, _p) = test_thread();
        mem_kcopy_take();
        mem_kcopy_take();
        let row: &dyn CharDevice<TestGlue> = &MemDev::NEW;

        // The doubles' direct map is the identity, so a frame of theirs is the test's buffer.
        let phys: Vec<u8> = (0..PAGE_SIZE + 700).map(|i| i as u8).collect();
        let at = phys.as_ptr().expose_provenance();
        let mut out = std::vec![0u8; phys.len() - 3];
        let mut iov = [Iovec::new()];
        let mut uio = Uio::kernel_read(&mut iov, &mut out, None);
        uio.uio_offset = (at + 3) as Off;
        assert_eq!(row.read(mm(MEM), &mut uio, 0), Ok(()));
        assert_eq!(
            (uio.uio_resid, uio.uio_offset as usize),
            (0, at + phys.len())
        );
        assert!(out == phys[3..]);

        let mut frame = std::vec![0u8; 600];
        let at = frame.as_mut_ptr().expose_provenance();
        let mut iov = [Iovec::new()];
        let mut uio = Uio::kernel_write(&mut iov, &phys[..598], None);
        uio.uio_offset = (at + 1) as Off;
        assert_eq!(row.write(mm(MEM), &mut uio, 0), Ok(()));
        assert!(frame[1..599] == phys[..598] && frame[0] == 0 && frame[599] == 0);

        for off in [0x10, -1] {
            let mut iov = [Iovec::new()];
            let mut uio = Uio::kernel_read(&mut iov, &mut out, None);
            uio.uio_offset = off;
            assert_eq!(row.read(mm(MEM), &mut uio, 0), Err(Errno::EFAULT));
            assert!(PHYSLOCK.write_flags(RW_NOSLEEP).is_ok());
        }
        let mut iov = [Iovec::new()];
        let mut uio = Uio::kernel_read(&mut iov, &mut out, None);
        assert_eq!(row.read(mm(KMEM), &mut uio, 0), Err(Errno::ENOSYS));
    }

    /// `mmmmap`: `/dev/mem` alone maps, inside physical memory for anyone, past it (a
    /// negative offset is past it) for the superuser.
    #[test]
    fn only_dev_mem_maps_and_past_the_memory_only_the_superuser() {
        let (_g, p) = test_thread();
        let end = (4 * PAGE_SIZE) as Off;
        for m in 1..=ZERO {
            assert_eq!(mmmmap::<TestGlue>(mm(m), 0, 4), None, "minor {m}");
        }
        let ask = |off| mmmmap::<TestGlue>(mm(MEM), off, 4);
        assert!(suser(p).is_ok());
        for off in [0, end - 1, end, -1] {
            assert_eq!(ask(off), Some(Paddr::new(off as usize)));
        }
        let mut cr = Ucred::new();
        cr.cr_uid.set(1000);
        drop(p.set_cred(CredRef::new(cr)));
        assert_eq!(ask(end - 1), Some(Paddr::new(end as usize - 1)));
        assert_eq!((ask(end), ask(-1)), (None, None));
        TestGlue::set_curproc(None);
        assert_eq!(ask(0), Some(Paddr::new(0)));
        assert_eq!(ask(end), None);
    }
}
/* </TESTS> */
