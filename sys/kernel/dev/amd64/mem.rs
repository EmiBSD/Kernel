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
 * Copyright (c) 1988 University of Utah.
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
 *
 *	@(#)mem.c	8.3 (Berkeley) 1/12/94
 */
/* </LICENSES> */

/* <CODE> */
//! mm(4) on amd64: `/dev/mem` and the devices beside it, `/dev/xf86` (the aperture driver) among
//! them, major 2 of `cdevsw[]`. The loop of a read or a write is `kernel::dev::mm`'s, one for every
//! machine.
//!
//! Upstream: sys/arch/amd64/amd64/mem.c @ 3ce1f3f79392
//! LZ: sys/arch/amd64/amd64/mem.rs@e8249449d905
//!
//! **Who may have what.** Physical and kernel memory open below securelevel 1, or with
//! `kern.allowkmem`; the aperture for the superuser, when `machdep.allowaperture` lets it, one at a
//! time unless that is 3. A process maps of `/dev/mem` what the kernel does not use
//! ([`amd64_pa_used`]), the superuser all of it; of the aperture, that and the screen's memory and the
//! BIOS's (1), or the whole first megabyte (2 and 3).
//!
//! ## Deviations
//! - An offset past the 52 bits of a physical address maps nothing ([`PA_END`]), whoever asks
//!   (OPENBSD_BUGS 1543).
//! - `/dev/kmem` (minor 1) has the C's check of the addresses, which fails with `EFAULT`; the copy of
//!   the kernel's own addresses is not here, as on arm64: a read or a write that the check lets by is
//!   reported and fails.
//! - `option MTRR`: the memory type registers are the processor's, which N10.4.5 attaches: until then
//!   `MEMRANGE_GET` and `MEMRANGE_SET` are a visible gap.
//! - [`ALLOWAPERTURE`] stays 0, as the C's starts: the variable that sets it, `machdep.allowaperture`,
//!   is N10.4.14's.
//!
//! ## Redesign
//! - The C's functions are the entries of the row [`MemDev`], over any process glue, as arm64's.
//! - LZ configured no `option APERTURE`, which GENERIC has, and refused a mapping by anybody but the
//!   superuser: both are written from the C.
//! - What may be mapped is a function of the offset and of what is asked of the page
//!   ([`mmmmap`]), and the aperture's count a value ([`Aperture`]), which the host tests drive.
//! - `ap_open_count`'s test and its increment are one step: two that open it at once are not both
//!   let in, whatever lock is held.

use core::marker::PhantomData;
use core::sync::atomic::{AtomicI32, AtomicU32, Ordering};

use sysdefs::base::errno::Errno;
use sysdefs::base::types::{Dev, Off, Paddr, minor};
use sysdefs::dev::memrange::{MEMRANGE_GET, MEMRANGE_SET, MEMRANGE_WC_RANGE};
use sysdefs::file::filio::FIOASYNC;
use sysdefs::file::uio::UioRw;
use sysdefs::vm::mman::{PROT_READ, PROT_WRITE};

use crate::base::memmap::{KERNEL_LAYOUT, amd64_pa_used};
use crate::base::prf::unported;
use crate::base::sysctl::{ALLOWKMEM, SECURELEVEL};
use crate::dev::conf::CharDevice;
use crate::dev::mm::{self, KMEM, MEM, NULL, ZERO, memory_opens};
use crate::file::uio::Uio;
use crate::fs::buf::MAXPHYS;
use crate::proc::{ProcGlue, Thread, suser};
use crate::vm::glue::uvm_kernacc;
use crate::vm::km::PMAP_WC;

/// The minor of the aperture driver, `/dev/xf86`.
const APERTURE: u32 = 4;

/// `VGA_START`: the first byte of the screen's memory.
const VGA_START: u64 = 0xa_0000;
/// `BIOS_END`: the last byte of the BIOS's.
const BIOS_END: u64 = 0xf_ffff;

/// The end of the physical addresses that a page table entry can hold (`PG_FRAME`): the bits above
/// say other things there.
pub(super) const PA_END: u64 = 1 << 52;

/// `allowaperture`: `machdep.allowaperture`.
pub static ALLOWAPERTURE: AtomicI32 = AtomicI32::new(0);

/// `ap_open_count`: how many have the aperture open.
struct Aperture(AtomicU32);

/// The machine's.
static AP_OPEN_COUNT: Aperture = Aperture(AtomicU32::new(0));

impl Aperture {
    /// One more, when `allow` (`allowaperture`) lets it: only one simultaneous open unless it is 3.
    fn open(&self, allow: i32) -> Result<(), Errno> {
        let more = |n: u32| (n == 0 || allow >= 3).then(|| n.saturating_add(1));
        if allow != 0
            && self
                .0
                .try_update(Ordering::Relaxed, Ordering::Relaxed, more)
                .is_ok()
        {
            Ok(())
        } else {
            Err(Errno::EPERM)
        }
    }

    /// The last close: nobody has it.
    fn close(&self) {
        self.0.store(0, Ordering::Relaxed);
    }
}

/// `cdev_mm_init(1,mm)`: mm(4)'s row of the device switch.
pub struct MemDev<G>(PhantomData<fn() -> G>);

impl<G> MemDev<G> {
    /// The row (zero-sized), for the machine's table.
    pub const NEW: Self = Self(PhantomData);
}

/// `mmopen`, the words of `kern.securelevel`, `kern.allowkmem` and `machdep.allowaperture` given: a
/// host test gives its own.
fn mmopen<G: ProcGlue>(
    dev: Dev,
    p: &Thread<G>,
    (securelevel, allowkmem): (&AtomicI32, &AtomicI32),
    (aperture, allow): (&Aperture, i32),
) -> Result<(), Errno> {
    match minor(dev) {
        MEM | KMEM => memory_opens(securelevel, allowkmem),
        NULL | ZERO => Ok(()),
        APERTURE => {
            suser(p).map_err(|_| Errno::EPERM)?;
            aperture.open(allow)
        }
        _ => Err(Errno::ENXIO),
    }
}

/// `mmrw`'s case of minor device 1, kernel memory: the check of the C's `c` bytes at `uio_offset`;
/// what follows it, the copy, is the deviation above.
fn kmem<G: ProcGlue>(uio: &mut Uio<'_, G>, iov_len: usize) -> Result<(), Errno> {
    let v = uio.uio_offset as usize;
    let c = iov_len.min(MAXPHYS);
    let write = uio.uio_rw == UioRw::UIO_WRITE;
    let prot = if write { PROT_WRITE } else { PROT_READ };
    let allowed = KERNEL_LAYOUT
        .get()
        .is_some_and(|l| l.kmem_allows(v, c, write, || uvm_kernacc(v, c, prot)));
    if !allowed {
        return Err(Errno::EFAULT);
    }
    Err(unported!("mmrw: /dev/kmem, the copy of a kernel address"))
}

/// `mmmmap`'s answer for the aperture at `pa`, by `allowaperture`; `used` is `amd64_pa_used`'s.
fn aperture_maps(allow: i32, pa: u64, used: bool) -> bool {
    match allow {
        // Allow mapping of the VGA framebuffer & BIOS only
        1 => (VGA_START..=BIOS_END).contains(&pa) || !used,
        // Allow mapping of the whole 1st megabyte for x86emu
        2 | 3 => pa <= BIOS_END || !used,
        _ => false,
    }
}

/// `mmmmap`: the physical address that `/dev/mem` and the aperture map at `off`, with the flag of a
/// write combining mapping when the aperture is asked for one; `None` for what may not be mapped and
/// for every other minor. No thread at all is not the superuser.
fn mmmmap<G: ProcGlue>(
    dev: Dev,
    off: Off,
    allow: i32,
    used: impl FnOnce(Paddr) -> bool,
) -> Option<Paddr> {
    // An offset below 0 is past every address.
    let off = off as u64;
    let (pa, flag) = match minor(dev) {
        // Check if a write combining mapping is requested.
        APERTURE if off >= MEMRANGE_WC_RANGE => (off - MEMRANGE_WC_RANGE, PMAP_WC),
        MEM | APERTURE => (off, 0),
        _ => return None,
    };
    if pa >= PA_END {
        return None;
    }
    let at = Paddr::new(pa as usize);
    let may = if minor(dev) == MEM {
        G::with_curproc(|p| p.is_some_and(|p| suser(p).is_ok())) || !used(at)
    } else {
        aperture_maps(allow, pa, used(at))
    };
    may.then(|| Paddr::new(at.as_usize() | flag))
}

/// `mmioctl`.
fn mmioctl(dev: Dev, cmd: u64) -> Result<(), Errno> {
    match (cmd, minor(dev)) {
        // handled by fd layer
        (FIOASYNC, _) => Ok(()),
        // mem_ioctl()
        (MEMRANGE_GET | MEMRANGE_SET, MEM | APERTURE) => Err(unported!(
            "amd64 gap N10.4.5: mem_ioctl, the memory type registers (MTRR)"
        )),
        _ => Err(Errno::ENOTTY),
    }
}

impl<G: ProcGlue> CharDevice<G> for MemDev<G> {
    fn open(&self, dev: Dev, _oflags: i32, _devtype: i32, p: &Thread<G>) -> Result<(), Errno> {
        let allow = ALLOWAPERTURE.load(Ordering::Relaxed);
        mmopen(dev, p, (&SECURELEVEL, &ALLOWKMEM), (&AP_OPEN_COUNT, allow))
    }

    /// `mmclose`.
    fn close(
        &self,
        dev: Dev,
        _fflag: i32,
        _devtype: i32,
        _p: Option<&Thread<G>>,
    ) -> Result<(), Errno> {
        if minor(dev) == APERTURE {
            AP_OPEN_COUNT.close();
        }
        Ok(())
    }

    fn read(&self, dev: Dev, uio: &mut Uio<'_, G>, _ioflag: i32) -> Result<(), Errno> {
        mm::mmrw(dev, uio, kmem)
    }

    fn write(&self, dev: Dev, uio: &mut Uio<'_, G>, _ioflag: i32) -> Result<(), Errno> {
        mm::mmrw(dev, uio, kmem)
    }

    fn ioctl(
        &self,
        dev: Dev,
        cmd: u64,
        _data: &mut [u8],
        _fflag: i32,
        _p: &Thread<G>,
    ) -> Result<(), Errno> {
        mmioctl(dev, cmd)
    }

    fn mmap(&self, dev: Dev, off: Off, _prot: i32) -> Option<Paddr> {
        let allow = ALLOWAPERTURE.load(Ordering::Relaxed);
        mmmmap::<G>(dev, off, allow, amd64_pa_used)
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // Who opens each minor, what each maps, and what of the kernel's memory it gives. The loop of a
    // read is tested with arm64's row, which has it too.

    use sysdefs::base::types::makedev;
    use sysdefs::file::uio::Iovec;

    use super::*;
    use crate::dev::conf::DevKind;
    use crate::fs::testfs::{TestGlue, test_thread};
    use crate::proc::cred::{CredRef, Ucred};

    /// `cdevsw[2]`'s device numbers.
    const fn mm(m: u32) -> Dev {
        makedev(2, m)
    }

    /// The thread is a user's from now on.
    fn not_root(p: &Thread<TestGlue>) {
        let mut cr = Ucred::new();
        cr.cr_uid.set(1000);
        drop(p.set_cred(CredRef::new(cr)));
    }

    #[test]
    fn each_minor_opens_as_the_c_s() {
        let (_g, p) = test_thread();
        let eperm = Err(Errno::EPERM);
        let open = |m, level, kmem, allow| {
            let words = (&AtomicI32::new(level), &AtomicI32::new(kmem));
            mmopen(mm(m), p, words, (&Aperture(AtomicU32::new(0)), allow))
        };
        for m in 0..256 {
            for (level, kmem, memory) in [(0, 0, Ok(())), (1, 0, eperm), (2, 1, Ok(()))] {
                for (allow, aperture) in [(0, eperm), (1, Ok(())), (3, Ok(()))] {
                    let want = match m {
                        MEM | KMEM => memory,
                        NULL | ZERO => Ok(()),
                        APERTURE => aperture,
                        _ => Err(Errno::ENXIO),
                    };
                    assert_eq!(
                        open(m, level, kmem, allow),
                        want,
                        "{m} {level} {kmem} {allow}"
                    );
                }
            }
        }
        // The aperture is the superuser's, whatever the variable says.
        not_root(p);
        for allow in [0, 1, 2, 3] {
            assert_eq!(open(APERTURE, 0, 0, allow), eperm);
        }
        assert_eq!(
            open(MEM, 0, 0, 0),
            Ok(()),
            "the node's mode is the check there"
        );
    }

    #[test]
    fn one_has_the_aperture_unless_it_is_3() {
        let a = Aperture(AtomicU32::new(0));
        for allow in [0, -1] {
            let want = if allow == 0 {
                Err(Errno::EPERM)
            } else {
                Ok(())
            };
            assert_eq!(a.open(allow), want);
            a.close();
        }
        for allow in [1, 2] {
            assert_eq!(a.open(allow), Ok(()));
            assert_eq!(a.open(allow), Err(Errno::EPERM));
            assert_eq!(a.open(3), Ok(()));
            a.close();
        }
        assert_eq!(a.open(1), Ok(()));
        assert_eq!(a.open(0), Err(Errno::EPERM));
    }

    #[test]
    fn a_user_maps_of_dev_mem_what_is_not_used() {
        let (_g, p) = test_thread();
        let ask = |m, off: Off, used| mmmmap::<TestGlue>(mm(m), off, 0, |_| used);
        let at = |off: Off| Some(Paddr::new(off as usize));
        let last = (PA_END - 4096) as Off;
        // The superuser: any physical address, and none that is not one.
        for off in [0, 0xfee0_0000, last] {
            assert_eq!(ask(MEM, off, true), at(off));
        }
        let none = [
            PA_END as Off,
            (PA_END + 0x100_0000) as Off,
            MEMRANGE_WC_RANGE as Off,
            Off::MAX,
            Off::MIN,
            -1,
            -4096,
        ];
        for off in none {
            assert_eq!(ask(MEM, off, false), None, "{off:#x}");
        }
        not_root(p);
        for off in [0, 0xfee0_0000, last] {
            assert_eq!(ask(MEM, off, true), None);
            assert_eq!(ask(MEM, off, false), at(off));
        }
        for off in none {
            assert_eq!(ask(MEM, off, false), None, "{off:#x}");
        }
        TestGlue::set_curproc(None);
        assert_eq!((ask(MEM, 0, true), ask(MEM, 0, false)), (None, at(0)));
        for m in (1..256).filter(|&m| m != APERTURE) {
            assert_eq!(ask(m, 0, false), None, "minor {m}");
        }
    }

    #[test]
    fn the_aperture_maps_by_its_variable() {
        // The superuser's too: the variable is the only say.
        let (_g, _p) = test_thread();
        let ask = |allow, off: u64, used| {
            let pa = mmmmap::<TestGlue>(mm(APERTURE), off as Off, allow, |_| used);
            pa.map(|pa| pa.as_usize() as u64)
        };
        for (off, one, two) in [
            (0, false, true),
            (0x9_f000, false, true),
            (0xa_0000, true, true),
            (0xf_f000, true, true),
            (0x10_0000, false, false),
            (0x4000_0000, false, false),
        ] {
            for wc in [0, MEMRANGE_WC_RANGE] {
                let flag = if wc == 0 { 0 } else { PMAP_WC as u64 };
                for (allow, used_too) in [(0, false), (1, one), (2, two), (3, two), (4, false)] {
                    let want = |may: bool| may.then_some(off | flag);
                    assert_eq!(
                        ask(allow, off + wc, true),
                        want(used_too),
                        "{allow} {off:#x}"
                    );
                    let free = (1..=3).contains(&allow);
                    assert_eq!(ask(allow, off + wc, false), want(free), "{allow} {off:#x}");
                }
            }
        }
        for off in [
            PA_END,
            PA_END + 0xa_0000,
            MEMRANGE_WC_RANGE - 4096,
            MEMRANGE_WC_RANGE + PA_END,
            1 << 63,
            u64::MAX,
        ] {
            for allow in 0..4 {
                assert_eq!(ask(allow, off, false), None, "{allow} {off:#x}");
            }
        }
    }

    #[test]
    fn the_row_and_its_ioctls() {
        let (_g, p) = test_thread();
        let row: &dyn CharDevice<TestGlue> = &MemDev::NEW;
        assert_eq!((row.kind(), row.flags()), (DevKind::Other, 0));
        assert_eq!(row.open(mm(NULL), 0, 0, p), Ok(()));
        assert_eq!(row.open(mm(APERTURE), 0, 0, p), Err(Errno::EPERM));
        assert_eq!(row.close(mm(APERTURE), 0, 0, None), Ok(()));
        assert_eq!(row.mmap(mm(APERTURE), 0, 0), None);
        assert_eq!(ALLOWAPERTURE.load(Ordering::Relaxed), 0);

        let ask = |m, cmd| row.ioctl(mm(m), cmd, &mut [0; 16], 0, p);
        for m in [MEM, KMEM, NULL, APERTURE, ZERO] {
            assert_eq!(ask(m, FIOASYNC), Ok(()));
            assert_eq!(ask(m, 0), Err(Errno::ENOTTY));
            let want = match m {
                MEM | APERTURE => Errno::ENOSYS, // the gap
                _ => Errno::ENOTTY,
            };
            for cmd in [MEMRANGE_GET, MEMRANGE_SET] {
                assert_eq!(ask(m, cmd), Err(want), "minor {m}");
            }
        }
        // The kernel's memory: no address passes before the machine's layout is known.
        let mut buf = [0u8; 8];
        let mut iov = [Iovec::new()];
        let mut uio = Uio::kernel_read(&mut iov, &mut buf, None);
        assert_eq!(row.read(mm(KMEM), &mut uio, 0), Err(Errno::EFAULT));
        assert_eq!(row.read(mm(APERTURE), &mut uio, 0), Err(Errno::ENXIO));
        assert_eq!(row.read(mm(NULL), &mut uio, 0), Ok(()));
    }
}
/* </TESTS> */
