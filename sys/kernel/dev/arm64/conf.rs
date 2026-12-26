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
 * Copyright (c) 1994, 1995 Charles M. Hannum.  All rights reserved.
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
 *	This product includes software developed by Charles Hannum.
 * 4. The name of the author may not be used to endorse or promote products
 *    derived from this software without specific prior written permission.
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
//! arm64's device switch tables: `arch/arm64/arm64/conf.c`.
//!
//! The major numbers are ABI: `MAKEDEV(8)` creates `/dev` nodes with them, so every row keeps
//! the C's index.
//!
//! Upstream: sys/arch/arm64/arm64/conf.c @ 3ce1f3f79392
//! LZ: sys/arch/arm64/arm64/conf.rs@e8249449d905
//!
//! ## Redesign
//! - LZ's tables are records of `fn` pointers in `Cell`s, which `pluartcnattach` writes at
//!   boot. Here `cdevsw[]` and `bdevsw[]` are constant arrays of the drivers' rows
//!   (`kernel::dev::conf`'s roles), and the one major that changes, com(4)'s, is a
//!   [`SerialSlot`] ([`SERIAL`]).
//! - The machine hands the tables to the special files as data ([`conf_init`],
//!   `kernel::fs::spec::DevSwitch`): `iskmemdev`, `iszerodev` and `getnulldev` are that
//!   type's, over `mem_no` and the minors given here.
//! - The tables are written over any process glue ([`cdevsw`], [`bdevsw`]) and made once for
//!   the kernel's, so the host tests ask the same rows over their own.
//!
//! ## Deviations
//! - A driver LZ did not port (ch, uk, dt, tun, video, ...: each line says it) has the empty
//!   row [`NotDef`], whose open answers `ENODEV`, where the C's row of a driver configured
//!   with no unit answers `ENXIO` ([`NoUnit`]). So have block major 1 (`bdev_swap_init(1,sw)`:
//!   `swstrategy` is `uvm_swap.c`'s, not ported) and, without the feature `fuse`, fuse(4).
//! - com(4), midi(4) and gpio(4), which the C configures here, have no unit on this machine:
//!   their sources are frozen until N10, and their row answers what theirs would without one.
//! - `findblkmajor` and `dev_rawpart` (the boot disk heuristics) are not here: nothing calls
//!   them on arm64.

use sysdefs::base::types::{Dev, makedev};

use super::mem::MemDev;
use crate::Kern;
use crate::base::log::KlogDev;
use crate::dev::audio::AudioDev;
use crate::dev::bio::BioDev;
use crate::dev::conf::{BlockDevice, CharDevice, DevKind, NoUnit, NotDef, SerialSlot};
use crate::dev::cons::CnDev;
use crate::dev::diskmap::DiskmapDev;
use crate::dev::ipmi::IpmiDev;
use crate::dev::rd::RdDev;
use crate::dev::rnd::RandomDev;
use crate::dev::scsi::cd::CdDev;
use crate::dev::scsi::sd::SdDev;
use crate::dev::usb::ucom::UcomDev;
use crate::dev::usb::ugen::UgenDev;
use crate::dev::usb::uhid::UhidDev;
use crate::dev::usb::usb::UsbDev;
use crate::dev::vnd::VndDev;
use crate::dev::wscons::wsdisplay::WsdisplayDev;
use crate::dev::wscons::wskbd::WskbdDev;
use crate::dev::wscons::wsmouse::WsmouseDev;
use crate::dev::wscons::wsmux::WsmuxDev;
use crate::file::descrip::FiledescDev;
use crate::fs::spec::{DevSwitch, register_devsw};
use crate::net::bpf::BpfDev;
use crate::net::pf::pf_ioctl::PfDev;
use crate::proc::ProcGlue;
use crate::tty::pty::{PtcDev, PtmDev, PtsDev};
use crate::tty::tty_tty::CttyDev;
use sysdefs::base::param::NODEV;

/// fuse(4)'s row, `cdev_fuse_init(NFUSE,fuse)`.
#[cfg(feature = "fuse")]
const fn fuse<G: ProcGlue>() -> &'static dyn CharDevice<G> {
    &crate::fs::fuse::fuse_device::FuseDev::NEW
}

/// The kernel has no fuse(4).
#[cfg(not(feature = "fuse"))]
const fn fuse<G: ProcGlue>() -> &'static dyn CharDevice<G> {
    &NotDef
}

/// `cdevsw[]`, com(4)'s major answered by `serial`.
#[rustfmt::skip] // a line per major
const fn cdevsw<G: ProcGlue>(
    serial: &'static SerialSlot<G>,
) -> [&'static dyn CharDevice<G>; 101] {
    [
        &CnDev::NEW, // 0: virtual console
        &CttyDev::NEW, // 1: controlling terminal
        &MemDev::NEW, // 2: /dev/{null,mem,kmem,...}
        &NoUnit(DevKind::Disk), // 3: ST506/ESDI/IDE disk (wd: count 0)
        &NotDef, // 4: was /dev/drum
        &PtsDev::NEW, // 5: pseudo-tty slave
        &PtcDev::NEW, // 6: pseudo-tty master
        &KlogDev::NEW, // 7: /dev/klog
        serial, // 8: serial port (com: no unit; pluart takes it over)
        &NotDef, // 9: was floppy disk
        &NotDef, // 10
        &NotDef, // 11: Sony CD-ROM
        &WsdisplayDev::NEW, // 12: frame buffers, etc.
        &SdDev::NEW, // 13: SCSI disk
        &NotDef, // 14: was SCSI tape
        &CdDev::NEW, // 15: SCSI CD-ROM
        &NoUnit(DevKind::Other), // 16: parallel printer (lpt: count 0)
        &NotDef, // 17: SCSI autochanger (ch: not ported)
        &NotDef, // 18: was concatenated disk driver
        &NotDef, // 19
        &NotDef, // 20: unknown SCSI (uk: not ported)
        &NotDef, // 21
        &FiledescDev::NEW, // 22: file descriptor pseudo-device
        &BpfDev::NEW, // 23: Berkeley packet filter
        &NotDef, // 24
        &NotDef, // 25
        &NotDef, // 26
        &NotDef, // 27
        &NotDef, // 28: was LKM
        &NotDef, // 29
        &NotDef, // 30: dynamic tracer (dt: not ported)
        &NotDef, // 31
        &NotDef, // 32
        &NotDef, // 33
        &NotDef, // 34
        &NotDef, // 35: Microsoft mouse
        &NotDef, // 36: Logitech mouse
        &NotDef, // 37: extended PS/2 mouse
        &NotDef, // 38: was Cyclom serial port
        &NotDef, // 39: Mitsumi CD-ROM
        &NotDef, // 40: network tunnel (tun: not ported)
        &VndDev::NEW, // 41: vnode disk driver
        &AudioDev::NEW, // 42: generic audio I/O
        &NotDef, // 43
        &NotDef, // 44: generic video I/O (video: not ported)
        &RandomDev::NEW, // 45: random data source
        &NotDef, // 46
        &RdDev::NEW, // 47: ram disk driver
        &NotDef, // 48
        &NotDef, // 49: Bt848 video capture (bktr: not ported)
        &NotDef, // 50: kernel symbols (ksyms: not ported)
        &NotDef, // 51: kernel statistics (kstat: not ported)
        &NoUnit(DevKind::Other), // 52: MIDI I/O (no unit)
        &NotDef, // 53: was sequencer I/O
        &NotDef, // 54: was RAIDframe disk driver
        &NotDef, // 55
        &NotDef, // 56: i4b main device
        &NotDef, // 57: i4b control device
        &NotDef, // 58: i4b raw b-channel access
        &NotDef, // 59: i4b trace device
        &NotDef, // 60: i4b phone device
        &UsbDev::NEW, // 61: USB controller
        &UhidDev::NEW, // 62: USB generic HID
        &UgenDev::NEW, // 63: USB generic driver
        &NotDef, // 64: USB printers (ulpt: not ported)
        &NotDef, // 65: urio
        &UcomDev::NEW, // 66: USB tty
        &WskbdDev::NEW, // 67: keyboards
        &WsmouseDev::NEW, // 68: mice
        &WsmuxDev::NEW, // 69: ws multiplexor
        &NotDef, // 70: /dev/openprom (openprom: not ported)
        &NotDef, // 71: EFI (efi: not ported)
        &NotDef, // 72: PCI user (USER_PCICONF not configured)
        &PfDev::NEW, // 73: packet filter
        &NotDef, // 74: ALTQ (deprecated)
        &NotDef, // 75
        &NotDef, // 76: generic radio I/O (radio: not ported)
        &NotDef, // 77: was USB scanners
        &NotDef, // 78: was system call tracing
        &BioDev::NEW, // 79: ioctl tunnel
        &NotDef, // 80
        &PtmDev::NEW, // 81: pseudo-tty ptm device
        &NotDef, // 82: devices hot plugging (hotplug: not ported)
        &NotDef, // 83: apm (acpiapm: not ported)
        &NotDef, // 84
        &NotDef, // 85
        &NotDef, // 86
        &NotDef, // 87: drm (not ported)
        &NoUnit(DevKind::Other), // 88: GPIO interface (no unit)
        &NotDef, // 89: vscsi (not ported)
        &DiskmapDev::NEW, // 90: disk mapper
        &NotDef, // 91: pppx (not ported)
        fuse(), // 92: fuse
        &NotDef, // 93: Ethernet network tunnel (tap: not ported)
        &NotDef, // 94
        &NotDef, // 95
        &IpmiDev::NEW, // 96: ipmi
        &NotDef, // 97: was switch(4)
        &NotDef, // 98: FIDO/U2F security key (fido: not ported)
        &NotDef, // 99: PPP Access Concentrator (pppac: not ported)
        &NotDef, // 100: USB joystick/gamecontroller (ujoy: not ported)
    ]
}

/// `bdevsw[]`.
#[rustfmt::skip] // a line per major
const fn bdevsw<G: ProcGlue>() -> [&'static dyn BlockDevice<G>; 19] {
    [
        &NoUnit(DevKind::Disk), // 0: ST506/ESDI/IDE disk (wd: count 0)
        &NotDef, // 1: swap pseudo-device (sw)
        &NotDef, // 2: was floppy diskette
        &NotDef, // 3
        &SdDev::NEW, // 4: SCSI disk
        &NotDef, // 5: was SCSI tape
        &CdDev::NEW, // 6: SCSI CD-ROM
        &NotDef, // 7
        &NotDef, // 8
        &NotDef, // 9
        &NotDef, // 10
        &NotDef, // 11
        &NotDef, // 12
        &NotDef, // 13
        &VndDev::NEW, // 14: vnode disk driver
        &NotDef, // 15: was Sony CD-ROM
        &NotDef, // 16: was concatenated disk driver
        &RdDev::NEW, // 17: ram disk driver
        &NotDef, // 18
    ]
}

/// com(4)'s character major, which a console driver that is not com takes over.
pub const SERIAL_MAJOR: u32 = 8;

/// `cdevsw[8]`: no com(4) has a unit here; pluart(4)'s console takes it over at boot
/// (`cdevsw[maj] = pluartdev`).
pub static SERIAL: SerialSlot<Kern> = SerialSlot::new(&NoUnit(DevKind::Tty));

/// The kernel's `cdevsw[]`.
static CDEVSW: [&dyn CharDevice<Kern>; 101] = cdevsw(&SERIAL);

/// The kernel's `bdevsw[]`.
static BDEVSW: [&dyn BlockDevice<Kern>; 19] = bdevsw();

/// `mem_no`: major device number of memory special file.
const MEM_NO: u32 = 2;

/// The minors of `mem_no` that are memory: `/dev/mem` and `/dev/kmem`.
const KMEM_MINORS: [u32; 2] = [0, 1];

/// `swapdev`: a fake device, used only inside the kernel to get to `swstrategy`. It is never
/// given to a user: `swstrategy` changes the buffer's device and block before it calls the
/// real driver, which would confuse whoever hashes by them. `/dev/drum` was the raw device
/// users had instead.
pub const SWAPDEV: Dev = makedev(1, 0);

/// `chrtoblktbl[]`: the block major of each character major that is a disk's.
static CHRTOBLKTBL: [Dev; 48] = {
    let mut t = [NODEV; 48];
    t[3] = 0; // wd
    t[13] = 4; // sd
    t[15] = 6; // cd
    t[41] = 14; // vnd
    t[47] = 17; // rd
    t
};

/// This machine's switch over the given arrays.
const fn switch<G: ProcGlue>(
    cdevsw: &'static [&'static dyn CharDevice<G>],
    bdevsw: &'static [&'static dyn BlockDevice<G>],
) -> DevSwitch<G> {
    DevSwitch {
        cdevsw,
        bdevsw,
        chrtoblktbl: &CHRTOBLKTBL,
        mem_no: MEM_NO,
        kmem_minors: &KMEM_MINORS,
    }
}

/// Hands the machine's `cdevsw[]` and `bdevsw[]` to the special files, once, before the first
/// device is opened; `false` when a switch is there already.
pub fn conf_init() -> bool {
    register_devsw::<Kern>(switch(&CDEVSW, &BDEVSW))
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // The rows and the numbers of the machine's switch, over the tests' own glue: each row is
    // what `<sys/conf.h>`'s macro makes of its driver, on its major alone, in both machines'
    // `conf.c` where the C's tree is at hand; pledge(2)'s questions about what device a node is.

    use std::boxed::Box;
    use std::sync::MutexGuard;
    use std::vec::Vec;

    use core::any::TypeId;
    use core::ptr;

    use super::*;
    use crate::dev::conf::D_CLONE;
    use crate::dev::cons::{
        CN_LOWPRI, ConsDev, ConsReg, ConsTestLock, cn_entry, cn_register, cn_select, cons_test_lock,
    };
    use crate::dev::disk::blktochr;
    use crate::file::event::{
        KnHold, KqRef, fd_kqlist_insert, kqueue_alloc, kqueue_init, kqueue_purge, kqueue_terminate,
        test_knote, test_knote_drop,
    };
    use crate::file::uio::Uio;
    use crate::fs::bio::{biowait_buf, brelse_parked, geteblk};
    use crate::fs::buf::{B_RAW, B_READ};
    use crate::fs::spec;
    use crate::fs::subr::{bdevvp, cdevvp};
    use crate::fs::testfs::{TestFiles, TestGlue, another_thread, test_thread, test_thread_cached};
    use crate::fs::vnode::{IO_NDELAY, VCHR, Vnode};
    use crate::fs::vops::IoBuf;
    use crate::proc::Thread;
    use sysdefs::base::errno::Errno;
    use sysdefs::file::event::{EVFILT_READ, EVFILT_WRITE};
    use sysdefs::file::stat::{S_IFBLK, S_IFCHR};
    use sysdefs::file::uio::{UioRw, UioSeg};

    /// The switch of the tests' glue, its serial slot free: the rows of this file, which every
    /// question of [`spec`] then asks (the test thread's switch, registered before the test
    /// file system's own).
    fn install() -> &'static SerialSlot<TestGlue> {
        let slot: &'static _ = Box::leak(Box::new(SerialSlot::new(&NoUnit(DevKind::Tty))));
        let c: &'static _ = Box::leak(Box::new(cdevsw(slot)));
        let b: &'static _ = Box::leak(Box::new(bdevsw()));
        assert!(register_devsw::<TestGlue>(switch(c, b)));
        slot
    }

    /// The memory's guard, a thread and the free serial slot, over [`install`]'s switch.
    fn setup() -> (
        MutexGuard<'static, ()>,
        &'static Thread<TestGlue>,
        &'static SerialSlot<TestGlue>,
    ) {
        let slot = install();
        let (g, p) = test_thread();
        (g, p, slot)
    }

    /// The registered switch.
    fn sw() -> &'static DevSwitch<TestGlue> {
        spec::devsw::<TestGlue>()
    }

    /// The numbers of `conf.c`: the memory device, `/dev/null`, `/dev/zero`, `swapdev` and the
    /// tables' lengths.
    #[test]
    fn the_numbers_are_conf_c_s() {
        let (_g, _p, _s) = setup();
        let sw = sw();
        assert_eq!((sw.nchrdev(), sw.nblkdev()), (101, 19));
        for m in 0..256 {
            assert_eq!(sw.iskmemdev(makedev(2, m)), m < 2, "{m}");
            assert_eq!(sw.iszerodev(makedev(2, m)), m == 12, "{m}");
        }
        assert!(!sw.iskmemdev(makedev(3, 0)) && !sw.iszerodev(makedev(3, 12)));
        assert_eq!(sw.getnulldev(), makedev(2, 2));
        assert_eq!(SWAPDEV, makedev(1, 0));
    }

    /// `chrtoblk` and `blktochr` (`subr_xxx.c`) over `chrtoblktbl[]`: the five disks, each way
    /// and with the minor kept, and `NODEV` for every other major.
    #[test]
    fn the_disks_majors_convert_each_way() {
        let (_g, _p, _s) = setup();
        let disks = [(3, 0), (13, 4), (15, 6), (41, 14), (47, 17)];
        for maj in 0..256 {
            let want = disks.iter().find(|d| d.0 == maj);
            let want = want.map_or(NODEV, |d| makedev(d.1, 77));
            assert_eq!(sw().chrtoblk(makedev(maj, 77)), want, "character {maj}");
            let want = disks.iter().find(|d| d.1 == maj);
            let want = want.map_or(NODEV, |d| makedev(d.0, 77));
            assert_eq!(blktochr::<TestGlue>(makedev(maj, 77)), want, "block {maj}");
        }
    }

    /// The kernel's own tables hold the same rows, `SERIAL` in com's place, and a registered
    /// switch is not replaced.
    #[test]
    fn the_kernel_s_switch_has_every_row_once() {
        for (maj, (kern, test)) in CDEVSW.iter().zip(cdevsw::<Kern>(&SERIAL)).enumerate() {
            assert_eq!(kern.row_type(), test.row_type(), "{maj}");
        }
        assert_eq!(
            CDEVSW[SERIAL_MAJOR as usize].row_type(),
            TypeId::of::<SerialSlot<Kern>>()
        );
        assert_eq!(BDEVSW[17].row_type(), CDEVSW[47].row_type());
        let first = conf_init();
        assert!(!conf_init(), "a second switch ({first})");
        assert_eq!(spec::chr_major_of::<Kern, MemDev<Kern>>(), Some(MEM_NO));
    }

    /// What a row's `d_kqfilter` is, as its macro writes it.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Kq {
        /// `dev_init(c,n,kqfilter)`: the driver's.
        Own,
        /// `ttkqfilter`: the filter of the tty `d_tty` finds.
        Tty,
        /// NULL (`0`): `spec_kqfilter` answers `EOPNOTSUPP`.
        Null,
        /// `seltrue_kqfilter`: every read and write filter is ready.
        Seltrue,
    }

    /// The `cdev_*_init` macros of `<sys/conf.h>` the native rows are written with: the
    /// entries the macro names (`o`pen `c`lose `r`ead `w`rite `i`octl `s`top `t`ty `m`map),
    /// those it sets to `nullop`, `d_type`, `d_flags` and `d_kqfilter`. An entry in neither
    /// string is `enodev` (`d_tty` 0). Written from the C, not from the rows.
    type Macro = (&'static str, &'static str, &'static str, DevKind, u32, Kq);
    const MACROS: &[Macro] = &[
        ("cdev_cn_init", "ocrwis", "", DevKind::Tty, 0, Kq::Own),
        ("cdev_ctty_init", "orwi", "cs", DevKind::Tty, 0, Kq::Own),
        ("cdev_mm_init", "ocrwim", "", DevKind::Other, 0, Kq::Seltrue),
        ("cdev_tty_init", "ocrwist", "", DevKind::Tty, 0, Kq::Tty),
        ("cdev_ptc_init", "ocrwit", "s", DevKind::Tty, 0, Kq::Own),
        ("cdev_ptm_init", "oci", "", DevKind::Other, 0, Kq::Null),
        ("cdev_log_init", "ocri", "", DevKind::Other, 0, Kq::Own),
        ("cdev_fd_init", "o", "", DevKind::Other, 0, Kq::Null),
        (
            "cdev_bpf_init",
            "ocrwi",
            "",
            DevKind::Other,
            D_CLONE,
            Kq::Own,
        ),
        ("cdev_pf_init", "oci", "", DevKind::Other, D_CLONE, Kq::Null),
        ("cdev_random_init", "ocrwi", "", DevKind::Other, 0, Kq::Own),
        ("cdev_bio_init", "oci", "", DevKind::Other, 0, Kq::Null),
        (
            "cdev_fuse_init",
            "ocrw",
            "",
            DevKind::Other,
            D_CLONE,
            Kq::Own,
        ),
        ("cdev_ipmi_init", "oci", "", DevKind::Other, 0, Kq::Seltrue),
        ("cdev_disk_init", "ocrwi", "", DevKind::Disk, 0, Kq::Seltrue),
        ("cdev_audio_init", "ocrwi", "", DevKind::Other, 0, Kq::Own),
        (
            "cdev_wsdisplay_init",
            "ocrwistm",
            "",
            DevKind::Tty,
            0,
            Kq::Own,
        ),
        ("cdev_mouse_init", "ocri", "", DevKind::Other, 0, Kq::Own),
        ("cdev_usb_init", "oci", "", DevKind::Other, 0, Kq::Null),
        ("cdev_usbdev_init", "ocrwi", "", DevKind::Other, 0, Kq::Own),
    ];

    /// One native row: its major in arm64's and amd64's `cdevsw[]`, its macro, the driver's
    /// name the macro pastes, and the two questions asked by its type.
    struct Native {
        maj: u32,
        init: &'static str,
        name: &'static str,
        is: fn(u32) -> bool,
        major_of: fn() -> Option<u32>,
    }

    /// The line of driver `D`'s row.
    const fn native<D: CharDevice<TestGlue>>(
        maj: u32,
        init: &'static str,
        name: &'static str,
    ) -> Native {
        Native {
            maj,
            init,
            name,
            is: spec::cdev_is::<TestGlue, D>,
            major_of: spec::chr_major_of::<TestGlue, D>,
        }
    }

    /// Every native character row but the serial slot's, in the order of `conf.c`.
    const NATIVE: &[Native] = &[
        native::<CnDev<TestGlue>>(0, "cdev_cn_init", "cn"),
        native::<CttyDev<TestGlue>>(1, "cdev_ctty_init", "ctty"),
        native::<MemDev<TestGlue>>(2, "cdev_mm_init", "mm"),
        native::<PtsDev<TestGlue>>(5, "cdev_tty_init", "pts"),
        native::<PtcDev<TestGlue>>(6, "cdev_ptc_init", "ptc"),
        native::<KlogDev<TestGlue>>(7, "cdev_log_init", "log"),
        native::<WsdisplayDev<TestGlue>>(12, "cdev_wsdisplay_init", "wsdisplay"),
        native::<SdDev<TestGlue>>(13, "cdev_disk_init", "sd"),
        native::<CdDev<TestGlue>>(15, "cdev_disk_init", "cd"),
        native::<FiledescDev<TestGlue>>(22, "cdev_fd_init", "filedesc"),
        native::<BpfDev<TestGlue>>(23, "cdev_bpf_init", "bpf"),
        native::<VndDev<TestGlue>>(41, "cdev_disk_init", "vnd"),
        native::<AudioDev<TestGlue>>(42, "cdev_audio_init", "audio"),
        native::<RandomDev<TestGlue>>(45, "cdev_random_init", "random"),
        native::<RdDev<TestGlue>>(47, "cdev_disk_init", "rd"),
        native::<UsbDev<TestGlue>>(61, "cdev_usb_init", "usb"),
        native::<UhidDev<TestGlue>>(62, "cdev_usbdev_init", "uhid"),
        native::<UgenDev<TestGlue>>(63, "cdev_usbdev_init", "ugen"),
        native::<UcomDev<TestGlue>>(66, "cdev_tty_init", "ucom"),
        native::<WskbdDev<TestGlue>>(67, "cdev_mouse_init", "wskbd"),
        native::<WsmouseDev<TestGlue>>(68, "cdev_mouse_init", "wsmouse"),
        native::<WsmuxDev<TestGlue>>(69, "cdev_mouse_init", "wsmux"),
        native::<PfDev<TestGlue>>(73, "cdev_pf_init", "pf"),
        native::<BioDev<TestGlue>>(79, "cdev_bio_init", "bio"),
        native::<PtmDev<TestGlue>>(81, "cdev_ptm_init", "ptm"),
        native::<DiskmapDev<TestGlue>>(90, "cdev_disk_init", "diskmap"),
        #[cfg(feature = "fuse")]
        native::<crate::fs::fuse::fuse_device::FuseDev<TestGlue>>(92, "cdev_fuse_init", "fuse"),
        native::<IpmiDev<TestGlue>>(96, "cdev_ipmi_init", "ipmi"),
    ];

    /// The majors of the drivers without a unit here, their macros and their drivers' names.
    const NO_UNIT: &[(u32, &str, &str)] = &[
        (3, "cdev_disk_init", "wd"),
        (SERIAL_MAJOR, "cdev_tty_init", "com"),
        (16, "cdev_lpt_init", "lpt"),
        (52, "cdev_midi_init", "midi"),
        (88, "cdev_gpio_init", "gpio"),
    ];

    fn macro_of(init: &str) -> &'static Macro {
        MACROS.iter().find(|m| m.0 == init).unwrap()
    }

    /// A knote of a new kqueue of `p`, attached to no object.
    fn owned_knote(p: &Thread<TestGlue>) -> (KqRef<TestGlue>, KnHold<TestGlue>) {
        let _ = kqueue_init::<TestGlue>();
        let kq = kqueue_alloc::<TestGlue>(p.process().fd_ref()).unwrap();
        fd_kqlist_insert(&kq);
        let h = test_knote(&kq, 1);
        (kq, h)
    }

    /// Gives back an [`owned_knote`] and its kqueue.
    fn owned_knote_drop(p: &Thread<TestGlue>, kq: KqRef<TestGlue>, h: KnHold<TestGlue>) {
        test_knote_drop(&kq, h);
        kqueue_purge(Some(p), &kq);
        kqueue_terminate(Some(p), &kq);
        assert_eq!(kq.refs(), 1);
    }

    /// `EVFILT_READ` asked of `row` for `dev` on a knote of `p`.
    fn kqfilter_of(
        row: &dyn CharDevice<TestGlue>,
        dev: Dev,
        p: &Thread<TestGlue>,
    ) -> Result<(), Errno> {
        filter_of(row, dev, EVFILT_READ, p).0
    }

    /// `d_read` or `d_write` of `row` with no byte to move, without blocking.
    fn rw_of(row: &dyn CharDevice<TestGlue>, dev: Dev, rw: UioRw) -> Result<(), Errno> {
        let write = matches!(rw, UioRw::UIO_WRITE);
        let mut uio = Uio {
            uio_iov: &mut [],
            uio_offset: 0,
            uio_resid: 0,
            uio_segflg: UioSeg::UIO_SYSSPACE,
            uio_rw: rw,
            uio_procp: None,
        };
        if write {
            row.write(dev, &mut uio, IO_NDELAY)
        } else {
            row.read(dev, &mut uio, IO_NDELAY)
        }
    }

    /// `row` against its macro: `d_type`, `d_flags`, every entry the macro leaves out
    /// (`ENODEV`, no tty, no mapping), every `nullop` (`Ok`) and the kinds of `d_kqfilter` that
    /// need no driver (a tty's: `ENXIO` for a unit without one). The entries the macro names
    /// are `every_named_entry_is_the_drivers`'s.
    fn row_is_its_macro_s(
        row: &dyn CharDevice<TestGlue>,
        maj: u32,
        m: &Macro,
        p: &Thread<TestGlue>,
    ) {
        let &(init, members, nullop, kind, flags, kq) = m;
        let dev = makedev(maj, 1000);
        assert_eq!(row.kind(), kind, "{init} {maj}: d_type");
        assert_eq!(row.flags(), flags, "{init} {maj}: d_flags");
        let out = |c: char| !members.contains(c) && !nullop.contains(c);
        let no = Err(Errno::ENODEV);
        if out('o') {
            assert_eq!(row.open(dev, 0, 0, p), no, "{init} {maj}: d_open");
        }
        if out('c') {
            assert_eq!(row.close(dev, 0, 0, Some(p)), no, "{init} {maj}: d_close");
        } else if nullop.contains('c') {
            assert_eq!(
                row.close(dev, 0, 0, Some(p)),
                Ok(()),
                "{init} {maj}: d_close"
            );
        }
        if out('r') {
            assert_eq!(rw_of(row, dev, UioRw::UIO_READ), no, "{init} {maj}: d_read");
        }
        if out('w') {
            assert_eq!(
                rw_of(row, dev, UioRw::UIO_WRITE),
                no,
                "{init} {maj}: d_write"
            );
        }
        if out('i') {
            assert_eq!(
                row.ioctl(dev, 0, &mut [], 0, p),
                no,
                "{init} {maj}: d_ioctl"
            );
        }
        let tty = crate::tty::ttymalloc::<TestGlue>(0);
        let tp = &*tty;
        if out('s') {
            assert_eq!(row.stop(tp, 0), no, "{init} {maj}: d_stop");
        } else if nullop.contains('s') {
            assert_eq!(row.stop(tp, 0), Ok(()), "{init} {maj}: d_stop");
        }
        crate::tty::ttyfree(tp);
        assert!(row.tty(dev).is_none(), "{init} {maj}: d_tty");
        assert_eq!(row.mmap(dev, 0, 0), None, "{init} {maj}: d_mmap");
        match kq {
            Kq::Own => {}
            Kq::Tty => assert_eq!(
                kqfilter_of(row, dev, p),
                Err(Errno::ENXIO),
                "{init} {maj}: d_kqfilter"
            ),
            Kq::Seltrue => assert_eq!(kqfilter_of(row, dev, p), Ok(()), "{init} {maj}: d_kqfilter"),
            Kq::Null => assert_eq!(
                kqfilter_of(row, dev, p),
                Err(Errno::EOPNOTSUPP),
                "{init} {maj}: d_kqfilter"
            ),
        }
    }

    /// (a) Each native row is what `<sys/conf.h>`'s macro makes of its driver.
    #[test]
    fn the_native_rows_are_their_macros() {
        let (_g, p, _s) = setup();
        for n in NATIVE {
            row_is_its_macro_s(sw().cdev(n.maj), n.maj, macro_of(n.init), p);
        }
    }

    /// What a named entry answers for a unit that is not there.
    #[derive(Clone, Copy)]
    enum Want {
        /// The C driver's literal answer.
        Is(Result<(), Errno>),
        /// The C indexes its softcs unchecked, or the answer depends on the host's state:
        /// not the default's (`ENODEV`; for `d_kqfilter`, `seltrue_kqfilter`'s 0).
        Own,
        /// `filedescopen`: `ENODEV`, the default's answer, with the descriptor left in
        /// `p_dupfd`.
        Dupfd,
        /// `randomkqfilter`: 0 as `seltrue_kqfilter`, with other filter operations.
        OtherFilter,
    }

    /// A console that prints nothing.
    struct Quiet;

    impl ConsDev for Quiet {
        fn getc(&self, _dev: Dev) -> i32 {
            0
        }
        fn putc(&self, _dev: Dev, _c: i32) {}
    }

    /// The console forwarding to `dev` until the lock is dropped, which deselects it. Taken
    /// after the memory's lock, as pluart(4)'s tests take it.
    fn console_forwards_to(dev: Dev) -> ConsTestLock {
        static QUIET: Quiet = Quiet;
        static QUIET_CN: ConsReg = ConsReg::new();
        let lock = cons_test_lock();
        let id = cn_register(&QUIET_CN, &QUIET, CN_LOWPRI);
        cn_select(id);
        cn_entry(id).cn_dev.set(dev);
        lock
    }

    /// `d_kqfilter` of `row` for `filter`: the answer and the filter operations the knote
    /// was given (their address).
    fn filter_of(
        row: &dyn CharDevice<TestGlue>,
        dev: Dev,
        filter: i16,
        p: &Thread<TestGlue>,
    ) -> (Result<(), Errno>, usize) {
        let (kq, h) = owned_knote(p);
        h.kn().kn_filter().set(filter);
        let r = row.kqfilter(dev, h.kn());
        let mut fop = 0;
        if r.is_ok() {
            let ops = h.kn().fop();
            fop = ptr::from_ref(ops) as usize;
            if let Some(detach) = ops.f_detach {
                detach(h.kn());
            }
        }
        owned_knote_drop(p, kq, h);
        (r, fop)
    }

    const ENXIO: Want = Want::Is(Err(Errno::ENXIO));
    const OK: Want = Want::Is(Ok(()));
    const EIO: Want = Want::Is(Err(Errno::EIO));
    const EINVAL: Want = Want::Is(Err(Errno::EINVAL));
    const ENOTTY: Want = Want::Is(Err(Errno::ENOTTY));
    const EACCES: Want = Want::Is(Err(Errno::EACCES));
    const OWN: Want = Want::Own;

    /// Every entry conf.h's macro names, by row: the major, the member (`o`pen, `c`lose,
    /// `r`ead, `w`rite, `i`octl, `s`top, `k`qfilter), the open or close flags and the answer.
    /// The unit is 1000, which no driver has; each row's entries are asked in this order.
    /// The comments are lines of `sys/` in the C tree.
    #[rustfmt::skip]
    const NAMED: &[(u32, char, i32, Want)] = &[
        // cn forwards to the console device, here a pts that is not there (dev/cons.c).
        (0, 'o', 1, ENXIO),  // 55-79, then tty_pty.c:205-208
        (0, 'r', 0, ENXIO),  // 106-123
        (0, 'w', 0, ENXIO),  // 126-140
        (0, 'i', 0, ENXIO),  // 149-178
        (0, 's', 0, OK),     // 143-146
        (0, 'k', 0, ENXIO),  // 182-198
        (0, 'c', 1, ENXIO),  // 82-103
        // ctty (kern/tty_tty.c): the test's process has no controlling terminal; `c` and `s`
        // are nullop, asked by the test above.
        (1, 'o', 1, ENXIO),  // 57-58
        (1, 'r', 0, EIO),    // 71-72
        (1, 'w', 0, EIO),    // 85-86
        (1, 'i', 0, EIO),    // 100-101
        (1, 'k', 0, ENXIO),  // 149-152
        // mm (arch/arm64/arm64/mem.c): a minor that is no device; its close asks nothing.
        (2, 'o', 1, ENXIO),  // 130-131
        (2, 'r', 0, OK),     // 162: nothing asked
        (2, 'w', 0, OK),     // 162
        (2, 'i', 0, ENOTTY), // 257
        (2, 'c', 1, OK),     // 137-144
        // pts (kern/tty_pty.c); past `npty` only the open checks.
        (5, 'o', 1, ENXIO),  // 230-237, check_pty 205-208
        (5, 'r', 0, OWN),    // 281, unchecked
        (5, 'w', 0, OWN),    // 333
        (5, 'i', 0, OWN),    // ptyioctl, unchecked
        (5, 's', 0, OK),     // 362-381
        (5, 'c', 1, OWN),    // 268
        // ptc (kern/tty_pty.c); `s` is nullop, asked by the test above.
        (6, 'o', 1, ENXIO),  // 402-409
        (6, 'r', 0, OWN),    // 437
        (6, 'w', 0, OWN),    // 504
        (6, 'i', 0, OWN),    // ptyioctl
        (6, 'k', 0, OWN),    // 745
        (6, 'c', 1, OWN),    // 425
        // log (crate::base::log).
        (7, 'o', 1, OK),     // 209-218
        (7, 'r', 0, OWN),    // 245-255: EWOULDBLOCK when the buffer is empty
        (7, 'i', 0, ENOTTY), // 472-473
        (7, 'k', 0, EINVAL), // 312-328, asked with EVFILT_WRITE
        (7, 'c', 1, OK),     // 222-241
        // wsdisplay (dev/wscons/wsdisplay.c).
        (12, 'o', 1, ENXIO), // 852-855
        (12, 'r', 0, OWN),   // 965-973, unchecked
        (12, 'w', 0, OWN),   // 989
        (12, 'i', 0, OWN),   // 1032
        (12, 's', 0, OK),    // 1532-1542
        (12, 'k', 0, OWN),   // 1430
        (12, 'c', 1, OWN),   // 902-910
        // sd (scsi/sd.c): physio(9) of no bytes is 0.
        (13, 'o', 1, ENXIO), // 318-320
        (13, 'r', 0, OK),    // 818-820
        (13, 'w', 0, OK),    // 824-826
        (13, 'i', 0, ENXIO), // 842-844
        (13, 'c', 1, ENXIO), // 468-470
        // cd (scsi/cd.c).
        (15, 'o', 1, ENXIO), // 281-283
        (15, 'r', 0, OK),    // 701-703
        (15, 'w', 0, OK),    // 707-709
        (15, 'i', 0, ENXIO), // 724-726
        (15, 'c', 1, ENXIO), // 391-393
        // filedesc (kern/kern_descrip.c).
        (22, 'o', 1, Want::Dupfd), // 1356-1369
        // bpf (net/bpf.c).
        (23, 'o', 1, ENXIO), // 371-377
        (23, 'r', 0, OWN),   // 444-455
        (23, 'w', 0, OWN),   // 629-641
        (23, 'i', 0, OWN),   // 775-781, unchecked
        (23, 'k', 0, ENXIO), // 1235-1237
        (23, 'c', 1, OWN),   // 410-415
        // vnd (dev/vnd.c).
        (41, 'o', 1, ENXIO), // 183-184
        (41, 'r', 0, OK),    // 364-366
        (41, 'w', 0, OK),    // 370-372
        (41, 'i', 0, ENXIO), // 411-412
        (41, 'c', 1, ENXIO), // 250-251
        // audio (dev/audio.c).
        (42, 'o', 1, ENXIO), // 2026-2028
        (42, 'r', 0, ENXIO), // 2076-2078
        (42, 'w', 0, ENXIO), // 2099-2101
        (42, 'i', 0, ENXIO), // 2122-2124
        (42, 'k', 0, ENXIO), // 2159-2161
        (42, 'c', 1, ENXIO), // 2053-2055
        // random (dev/rnd.c).
        (45, 'o', 1, OK),    // 675-677
        (45, 'r', 0, OK),    // 701-702: nothing asked
        (45, 'w', 0, OK),    // 732-733
        (45, 'i', 0, ENOTTY), // 796-803
        (45, 'k', 0, Want::OtherFilter), // 760-773
        (45, 'c', 1, OK),    // 681-683
        // rd (dev/rd.c).
        (47, 'o', 1, ENXIO), // 158-160
        (47, 'r', 0, OK),    // 343-345
        (47, 'w', 0, OK),    // 349-351
        (47, 'i', 0, ENXIO), // 259-261
        (47, 'c', 1, ENXIO), // 190-192
        // usb (dev/usb/usb.c).
        (61, 'o', 1, ENXIO), // 488-492
        (61, 'i', 0, OWN),   // 558-566, unchecked
        (61, 'c', 1, OK),    // 501-503
        // uhid (dev/usb/uhid.c).
        (62, 'o', 1, ENXIO), // 204-206
        (62, 'r', 0, ENXIO), // 309-310
        (62, 'w', 0, ENXIO), // 355-356
        (62, 'i', 0, ENXIO), // 405-406
        (62, 'k', 0, ENXIO), // 453-454
        (62, 'c', 1, ENXIO), // 244-245
        // ugen (dev/usb/ugen.c).
        (63, 'o', 1, ENXIO), // 270-271
        (63, 'r', 0, OWN),   // 643, unchecked
        (63, 'w', 0, OWN),   // 749
        (63, 'i', 0, OWN),   // 1237
        (63, 'k', 0, OWN),   // 1310
        (63, 'c', 1, EIO),   // 409-414
        // ucom (dev/usb/ucom.c).
        (66, 'o', 1, ENXIO), // 321-325
        (66, 'r', 0, EIO),   // 625-626
        (66, 'w', 0, EIO),   // 646-647
        (66, 'i', 0, EIO),   // 678-679
        (66, 's', 0, OK),    // 1059-1075
        (66, 'c', 1, EIO),   // 575-579
        // wskbd (dev/wscons/wskbd.c).
        (67, 'o', 1, ENXIO), // 839-842
        (67, 'r', 0, OWN),   // 946, unchecked
        (67, 'i', 0, OWN),   // 971
        (67, 'k', 0, OWN),   // 1290
        (67, 'c', 2, OWN),   // 897
        // wsmouse (dev/wscons/wsmouse.c).
        (68, 'o', 1, ENXIO), // 299-302
        (68, 'r', 0, OWN),   // 390, unchecked
        (68, 'i', 0, OWN),   // 415
        (68, 'k', 0, OWN),   // 534
        (68, 'c', 2, OWN),   // 338
        // wsmux (dev/wscons/wsmux.c).
        (69, 'o', 1, ENXIO), // 140-147, 188-191
        (69, 'r', 0, OWN),   // 346, unchecked
        (69, 'i', 0, OWN),   // 373
        (69, 'k', 0, OWN),   // 561
        (69, 'c', 2, OWN),   // 288
        // pf (net/pf_ioctl.c): closing a unit nobody opened is 0.
        (73, 'o', 1, ENXIO),  // 315-316
        (73, 'i', 0, EACCES), // 2052: no such request without FWRITE
        (73, 'c', 1, OK),     // 324-343
        // bio (dev/bio.c).
        (79, 'o', 1, OK),    // 77-79
        (79, 'i', 0, ENOTTY), // 124-125
        (79, 'c', 1, OK),    // 83-85
        // ptm (kern/tty_pty.c).
        (81, 'o', 1, OK),    // 1065-1067
        (81, 'i', 0, EINVAL), // 1200-1202
        (81, 'c', 1, OK),    // 1072-1074
        // diskmap (dev/diskmap.c).
        (90, 'o', 1, OK),    // 42-44
        (90, 'r', 0, ENXIO), // 150-152
        (90, 'w', 0, ENXIO), // 156-158
        (90, 'i', 0, ENOTTY), // 54-65
        (90, 'c', 1, OK),    // 48-50
        // fuse (miscfs/fuse/fuse_device.c); `r` and `w` answer `ENODEV` (261-263, 346-348).
        (92, 'o', 0x800, Want::Is(Err(Errno::EBUSY))), // 203-204, O_EXCL
        (92, 'k', 0, EINVAL), // 499-501
        (92, 'c', 1, Want::Is(Err(Errno::EBADF))), // 230-232
        // ipmi (dev/ipmi.c).
        (96, 'o', 1, ENXIO), // 1624-1627
        (96, 'i', 0, ENXIO), // 1653-1654
        (96, 'c', 1, ENXIO), // 1634-1637
        // The serial slot's pluart (dev/ic/pluart.c); `r`, `w` and `i` answer `ENODEV` for a
        // unit without a tty (721-749).
        (8, 'o', 1, ENXIO),  // 563-567
        (8, 's', 0, OK),     // 795-797
        (8, 'c', 1, OWN),    // 686-689, unchecked
    ];

    /// Members whose answer for a missing unit is the default's, so only a present unit
    /// tells them apart; `t` (`d_tty`) and `m` (`d_mmap`) of every row are such members.
    /// Each is asked through the driver's row by the test named:
    ///
    /// - fuse `r`, `w`: `crate::fs::fuse::fuse_device` (feature `fuse`),
    ///   `read_needs_a_mount_and_honours_ndelay`;
    /// - pluart `r`, `w`, `i`, `t`: `crate::dev::ic::pluart`,
    ///   `the_row_answers_a_counted_tty_and_the_console_finds_its_major`;
    /// - pts and ptc `t`: `crate::tty::pty`, `each_side_s_row_names_its_side`;
    /// - ucom `t`: `crate::dev::usb::ucom`, `the_row_answers_the_ports_tty`;
    /// - wsdisplay `t`, `m`: `crate::dev::wscons::wsdisplay`,
    ///   `the_row_answers_the_screens_tty_and_maps`.
    const ASKED_ELSEWHERE: &[(u32, char)] = &[(92, 'r'), (92, 'w'), (8, 'r'), (8, 'w'), (8, 'i')];

    /// The page memory and the buffer cache's pages of the tests with a buffer.
    const CACHED: (usize, i64) = (4 << 20, 64);

    /// (b) Every entry a row's macro names is the driver's and not the trait's default.
    #[test]
    fn every_named_entry_is_the_drivers() {
        use crate::dev::ic::pluart::PluartRow;
        static ROW: PluartRow<TestGlue> = PluartRow::NEW;
        install();
        // The disks' physio(9) takes a buffer header: a cache of this test's memory.
        let (_g, p) = test_thread_cached(CACHED.0, CACHED.1);
        crate::fs::bufq::bufq_test_reset();
        let _console = console_forwards_to(makedev(5, 1000));

        // The table is complete: every member of every row, `t` and `m` apart.
        let rows = NATIVE
            .iter()
            .map(|n| (n.maj, macro_of(n.init)))
            .chain([(SERIAL_MAJOR, macro_of("cdev_tty_init"))]);
        for (maj, &(init, members, _, _, _, kq)) in rows {
            let own_filter = matches!(kq, Kq::Own).then_some('k');
            for c in members.chars().chain(own_filter) {
                if c != 't' && c != 'm' {
                    assert!(
                        NAMED.iter().any(|e| (e.0, e.1) == (maj, c))
                            || ASKED_ELSEWHERE.contains(&(maj, c)),
                        "{init} {maj}: {c} is not asked"
                    );
                }
            }
        }

        // What `seltrue_kqfilter` gives a knote (sd's is the default).
        let (_, seltrue) = filter_of(sw().cdev(13), makedev(13, 1000), EVFILT_READ, p);
        let tty = crate::tty::ttymalloc::<TestGlue>(0);
        let tp = &*tty;
        for &(maj, c, flag, want) in NAMED {
            if maj == 92 && !cfg!(feature = "fuse") {
                continue;
            }
            let row: &dyn CharDevice<TestGlue> = if maj == SERIAL_MAJOR {
                &ROW
            } else {
                sw().cdev(maj)
            };
            let dev = makedev(maj, 1000);
            let mode = S_IFCHR as i32;
            // log's filter says which way it was asked; the others are asked to read.
            let filter = if maj == 7 { EVFILT_WRITE } else { EVFILT_READ };
            let mut fop = 0;
            let got = match c {
                'o' => row.open(dev, flag, mode, p),
                'c' => row.close(dev, flag, mode, Some(p)),
                'r' => rw_of(row, dev, UioRw::UIO_READ),
                'w' => rw_of(row, dev, UioRw::UIO_WRITE),
                'i' => row.ioctl(dev, 0, &mut [0u8; 256], 0, p),
                's' => row.stop(tp, 0),
                'k' => {
                    let (r, ops) = filter_of(row, dev, filter, p);
                    fop = ops;
                    r
                }
                _ => std::panic!("{maj}: no member {c}"),
            };
            match want {
                Want::Is(want) => assert_eq!(got, want, "{maj} {c}"),
                Want::Own if c == 'k' => assert_ne!(got, Ok(()), "{maj} {c}"),
                Want::Own => assert_ne!(got, Err(Errno::ENODEV), "{maj} {c}"),
                Want::Dupfd => {
                    assert_eq!(got, Err(Errno::ENODEV), "{maj} {c}");
                    assert_eq!(p.p_dupfd.get(), 1000, "{maj} {c}");
                }
                Want::OtherFilter => {
                    assert_eq!(got, Ok(()), "{maj} {c}");
                    assert_ne!(fop, seltrue, "{maj} {c}");
                }
            }
        }
        crate::tty::ttyfree(tp);
    }

    /// (c) A driver's type is found on its major and on no other, and every major answers one
    /// of four ways: a driver of these tests' table, a driver without a unit, the serial slot
    /// or the empty row.
    #[test]
    fn each_native_row_is_on_its_major_alone() {
        let (_g, _p, _s) = setup();
        for n in NATIVE {
            let on: Vec<u32> = (0..256).filter(|&maj| (n.is)(maj)).collect();
            assert_eq!(on, [n.maj], "{}", n.name);
            assert_eq!((n.major_of)(), Some(n.maj), "{}", n.name);
        }
        for maj in 0..256 {
            let row = sw().cdev(maj).row_type();
            let want = if maj == SERIAL_MAJOR {
                Some(TypeId::of::<SerialSlot<TestGlue>>())
            } else if NO_UNIT.iter().any(|n| n.0 == maj) {
                Some(TypeId::of::<NoUnit>())
            } else if NATIVE.iter().any(|n| n.maj == maj) {
                None // its driver's, asked above
            } else {
                Some(TypeId::of::<NotDef>())
            };
            assert!(want.is_none_or(|w| w == row), "{maj}");
        }
    }

    /// `ptmattach` finds the slaves' major by their row's type: 5, the host's and the
    /// machines'.
    #[test]
    fn ptmattach_finds_the_slaves_major() {
        let (_g, _p, _s) = setup();
        crate::tty::pty::ptyattach::<TestGlue>(1);
        assert_eq!(crate::tty::pty::pts_major::<TestGlue>(), 5);
    }

    /// The disks' block majors (`bdevsw[]` of both machines' `conf.c`), with their character
    /// majors.
    const DISKS: [(u32, u32); 4] = [(4, 13), (6, 15), (14, 41), (17, 47)];

    /// The block rows: a disk's is its driver's type, the one of its character row, and
    /// answers as its driver does for a unit that is not there; wd's has no unit; every other
    /// major is the empty row.
    #[test]
    fn the_disks_block_rows_are_their_character_rows_drivers() {
        install();
        let (_g, p) = test_thread_cached(CACHED.0, CACHED.1);
        crate::fs::bufq::bufq_test_reset();
        for maj in 0..256 {
            let row = sw().bdev(maj);
            let Some(&(_, cmaj)) = DISKS.iter().find(|d| d.0 == maj) else {
                let want = if maj == 0 {
                    TypeId::of::<NoUnit>()
                } else {
                    TypeId::of::<NotDef>()
                };
                assert_eq!(row.row_type(), want, "{maj}");
                continue;
            };
            assert_eq!(row.row_type(), sw().cdev(cmaj).row_type(), "{maj}");
            // Past every driver's units.
            let dev = makedev(maj, 1000);
            let mode = S_IFBLK as i32;
            assert_eq!(row.kind(), DevKind::Disk, "{maj}");
            assert_eq!(row.open(dev, 0, mode, p), Err(Errno::ENXIO), "{maj}");
            assert_eq!(
                row.ioctl(dev, 0, &mut [0u8; 256], 0, p),
                Err(Errno::ENXIO),
                "{maj}"
            );
            assert_eq!(row.dump(dev, 0, &[]), Err(Errno::ENXIO), "{maj}");
            assert_eq!(row.psize(dev), -1, "{maj}");
            assert_eq!(row.close(dev, 0, mode, Some(p)), Err(Errno::ENXIO), "{maj}");
            // d_strategy: ENXIO in the buffer, which comes back done and parked.
            let t = geteblk(512);
            t.buf().set_dev(dev);
            t.buf().set_blkno(0);
            t.buf().set_bcount(512);
            t.buf().set(B_READ | B_RAW);
            let r = t.counted().expect("a buffer of the cache");
            let bp = r.get().expect("the buffer");
            row.strategy(IoBuf::Token(t));
            assert_eq!(biowait_buf(bp), Err(Errno::ENXIO), "{maj}");
            assert!(brelse_parked(bp), "{maj}: the buffer's token is not back");
        }
    }

    /// The serial slot (`cdevsw[maj] = pluartdev`): a tty without a unit answers com's major
    /// until a console driver takes the slot; then the driver's row does, and a second driver
    /// is refused (the C's loops for `comopen` run off the table).
    #[test]
    fn the_serial_slot_is_com_s_until_a_console_takes_it() {
        use crate::dev::ic::pluart::PluartRow;
        static ROW: PluartRow<TestGlue> = PluartRow::NEW;
        static CN: CnDev<TestGlue> = CnDev::NEW;
        let (_g, p, slot) = setup();
        let dev = makedev(SERIAL_MAJOR, 0);
        assert!(!slot.is_taken());
        assert_eq!(sw().cdev_type(SERIAL_MAJOR), DevKind::Tty as u32);
        assert_eq!(sw().cdev_open(dev, 0, 0, p), Err(Errno::ENXIO));
        assert_eq!(
            spec::chr_major_of::<TestGlue, SerialSlot<TestGlue>>(),
            Some(SERIAL_MAJOR)
        );
        assert!(slot.take(&ROW));
        assert!(slot.is_taken() && !slot.take(&CN));
        row_is_its_macro_s(
            sw().cdev(SERIAL_MAJOR),
            SERIAL_MAJOR,
            macro_of("cdev_tty_init"),
            p,
        );
    }

    /// The table of these tests against the C: the line of each native row, and of each driver
    /// without a unit, in both machines' `conf.c` (`cdev_xxx_init(count,name), /* maj: .. */`)
    /// has its macro, its driver's name and its major.
    #[test]
    #[ignore = "reads the C reference ($OPENBSD_SRC)"]
    fn the_native_rows_are_conf_c_s() {
        use std::string::String;
        let src = std::env::var("OPENBSD_SRC").unwrap();
        for arch in ["arm64", "amd64"] {
            let path = std::format!("{src}/sys/arch/{arch}/{arch}/conf.c");
            let text = std::fs::read_to_string(&path).unwrap();
            let rows = NATIVE.iter().map(|n| (n.maj, n.init, n.name));
            for (maj, init, name) in rows.chain(NO_UNIT.iter().copied()) {
                let at = std::format!("/* {maj}:");
                // An entry is one line, or two when its arguments wrap (wsdisplay, wsmouse):
                // then the next line, which closes it, belongs to it.
                let all: Vec<&str> = text.lines().collect();
                let lines: Vec<String> = all
                    .iter()
                    .enumerate()
                    .filter(|(_, l)| l.contains(&at) && l.trim_start().starts_with("cdev_"))
                    .map(|(i, l)| {
                        let mut entry = String::from(*l);
                        if l.matches('(').count() > l.matches(')').count() {
                            entry.push_str(all[i + 1]);
                        }
                        // The comment (`/* maj: what */`) stands between the arguments of a
                        // wrapped entry.
                        if let (Some(a), Some(b)) = (entry.find("/*"), entry.find("*/")) {
                            entry.replace_range(a..b + 2, "");
                        }
                        entry.chars().filter(|c| !c.is_whitespace()).collect()
                    })
                    .collect();
                let [line] = lines.as_slice() else {
                    std::panic!("{path}: {} lines for major {}", lines.len(), maj);
                };
                assert!(
                    line.starts_with(&std::format!("{init}("))
                        && line.contains(&std::format!(",{name})")),
                    "{path}: {line}: not {init}(.., {name})"
                );
            }
        }
    }

    /// `bdevsw[]`, `chrtoblktbl[]`, `mem_no` and `swapdev` against arm64's `conf.c`.
    #[test]
    #[ignore = "reads the C reference ($OPENBSD_SRC)"]
    fn the_block_rows_and_the_conversions_are_conf_c_s() {
        let src = std::env::var("OPENBSD_SRC").unwrap();
        let text = std::fs::read_to_string(std::format!("{src}/sys/arch/arm64/arm64/conf.c"));
        let text = text.unwrap();
        // One line per major: how it starts, and the driver it names.
        let blk: Vec<&str> = text
            .lines()
            .map(str::trim_start)
            .filter(|l| l.starts_with("bdev_") && !l.starts_with("bdev_decl"))
            .collect();
        assert_eq!(blk.len(), 19);
        for (maj, line) in blk.iter().enumerate() {
            let maj = maj as u32;
            assert!(line.contains(&std::format!("/* {maj}")), "{line}");
            let disk = [(0, "wd"), (4, "sd"), (6, "cd"), (14, "vnd"), (17, "rd")];
            let is = disk
                .iter()
                .find(|d| line.contains(&std::format!(",{})", d.1)));
            assert_eq!(
                is.map(|d| d.0),
                disk.iter().map(|d| d.0).find(|&m| m == maj)
            );
        }
        let tbl: Vec<&str> = text
            .lines()
            .skip_while(|l| !l.contains("chrtoblktbl[] = {"))
            .skip(1)
            .take_while(|l| !l.starts_with('}'))
            .filter(|l| !l.contains("VCHR"))
            .collect();
        assert_eq!(tbl.len(), CHRTOBLKTBL.len());
        for (maj, (line, want)) in tbl.iter().zip(CHRTOBLKTBL).enumerate() {
            let blk = line.split("*/").nth(1).unwrap();
            let blk = blk.trim().split(',').next().unwrap();
            let got = if blk == "NODEV" {
                NODEV
            } else {
                blk.parse().unwrap()
            };
            assert_eq!(got, want, "{maj}: {line}");
        }
        assert!(text.contains(&std::format!("mem_no = {MEM_NO};")));
        assert!(text.contains("swapdev = makedev(1, 0);"));
    }

    // pledge(2)'s ioctls that ask what device a node is (`crate::proc::pledge::pledge_ioctl`
    // over this switch's rows). Every thread
    // here also has "error", so a violation answers `ENOSYS` instead of the `SIGABRT`.

    use core::sync::atomic::Ordering;

    use crate::file::{DTYPE_VNODE, FileGlue, FileRef, fnew};
    use crate::fs::spec::CLONE_SHIFT;
    use crate::fs::vnode::VBLK;
    use crate::proc::pledge::pledge_ioctl;
    use sysdefs::dev::audioio::{
        AUDIO_GETDEV, AUDIO_GETPAR, AUDIO_GETPOS, AUDIO_MIXER_DEVINFO, AUDIO_MIXER_READ,
        AUDIO_MIXER_WRITE, AUDIO_SETPAR, AUDIO_START, AUDIO_STOP,
    };
    use sysdefs::dev::biovar::BIOCDISK;
    use sysdefs::dev::dkio::{DIOCGDINFO, DIOCGPDINFO, DIOCMAP, DIOCRLDINFO, DIOCWDINFO};
    use sysdefs::dev::termios::TIOCUCNTL;
    use sysdefs::dev::tty::PTMGET;
    use sysdefs::net::bpf::BIOCGSTATS;
    use sysdefs::net::pfvar::{DIOCNATLOOK, DIOCXCOMMIT};
    use sysdefs::proc::pledge::{
        PLEDGE_AUDIO, PLEDGE_BPF, PLEDGE_DISKLABEL, PLEDGE_ERROR, PLEDGE_PF, PLEDGE_RPATH,
        PLEDGE_STDIO, PLEDGE_TTY, PLEDGE_WPATH,
    };
    use sysdefs::proc::proc_::PS_PLEDGE;

    /// A thread of a process pledged to `promises` (plus "error").
    fn pledged(promises: u64) -> &'static Thread<TestGlue> {
        let p = another_thread(2);
        let pr = p.process();
        pr.ps_flags.fetch_or(PS_PLEDGE, Ordering::Relaxed);
        pr.ps_pledge
            .store(promises | PLEDGE_ERROR, Ordering::Relaxed);
        p.p_pledge.set(Some(promises | PLEDGE_ERROR));
        p
    }

    /// The node `vp`, open: a vnode file of `p`.
    fn vnode_file(
        p: &'static Thread<TestGlue>,
        vp: &'static Vnode<TestGlue>,
    ) -> FileRef<TestFiles> {
        let fp = fnew(p).unwrap();
        let (ops, data) = TestFiles::vnode_file(vp);
        fp.install(DTYPE_VNODE, ops, data);
        fp
    }

    /// `/dev`'s node of `dev`, open.
    fn device_file(p: &'static Thread<TestGlue>, dev: Dev) -> FileRef<TestFiles> {
        let vp = cdevvp(dev).unwrap().unwrap();
        assert_eq!(vp.vtype(), VCHR);
        vnode_file(p, vp)
    }

    /// The ptc arm (N8.8b: `d_open == ptcopen` made the type test for `PtcDev`): vmd's
    /// `TIOCUCNTL` is allowed with "tty rpath wpath" on a pty master's node only, never on the
    /// slave's or `/dev/null`'s, and never without the three promises.
    #[test]
    fn the_ptc_arm_allows_a_master_s_node_only() {
        let (_g, _p, _s) = setup();
        let vmd = pledged(PLEDGE_STDIO | PLEDGE_TTY | PLEDGE_RPATH | PLEDGE_WPATH);
        let ptc = device_file(vmd, makedev(6, 0));
        let pts = device_file(vmd, makedev(5, 0));
        let null = device_file(vmd, sw().getnulldev());
        assert_eq!(pledge_ioctl(vmd, TIOCUCNTL, &ptc), Ok(()));
        for other in [&pts, &null] {
            assert_eq!(pledge_ioctl(vmd, TIOCUCNTL, other), Err(Errno::ENOSYS));
        }
        for promises in [
            PLEDGE_STDIO | PLEDGE_TTY | PLEDGE_RPATH,
            PLEDGE_STDIO | PLEDGE_TTY | PLEDGE_WPATH,
            PLEDGE_STDIO | PLEDGE_RPATH | PLEDGE_WPATH,
        ] {
            assert_eq!(
                pledge_ioctl(pledged(promises), TIOCUCNTL, &ptc),
                Err(Errno::ENOSYS),
                "{promises:#x}"
            );
        }
    }

    /// The bpf arm (N8.8b: `d_open == bpfopen` made the type test for `BpfDev`): tcpdump's
    /// privsep asks `BIOCGSTATS` with "bpf" on `/dev/bpf`'s nodes only, and never without the
    /// promise.
    #[test]
    fn the_bpf_arm_allows_dev_bpf_only() {
        let (_g, _p, _s) = setup();
        let tcpdump = pledged(PLEDGE_STDIO | PLEDGE_BPF);
        let bpf = device_file(tcpdump, makedev(23, 0));
        let pts = device_file(tcpdump, makedev(5, 0));
        let null = device_file(tcpdump, sw().getnulldev());
        assert_eq!(pledge_ioctl(tcpdump, BIOCGSTATS, &bpf), Ok(()));
        for other in [&pts, &null] {
            assert_eq!(pledge_ioctl(tcpdump, BIOCGSTATS, other), Err(Errno::ENOSYS));
        }
        assert_eq!(
            pledge_ioctl(pledged(PLEDGE_STDIO), BIOCGSTATS, &bpf),
            Err(Errno::ENOSYS)
        );
    }

    /// The pf arm (N8.7: `d_open == pfopen` made the type test for `PfDev`): relayd's and
    /// ftp-proxy's requests with "pf" on `/dev/pf`'s nodes only, a clone's among them, never
    /// without the promise, and never a request that is not of the list.
    #[test]
    fn the_pf_arm_allows_dev_pf_only() {
        let (_g, _p, _s) = setup();
        let proxy = pledged(PLEDGE_STDIO | PLEDGE_PF);
        let pf = device_file(proxy, makedev(73, 0));
        let clone = device_file(proxy, makedev(73, 1 << CLONE_SHIFT));
        let bpf = device_file(proxy, makedev(23, 0));
        let null = device_file(proxy, sw().getnulldev());
        for node in [&pf, &clone] {
            assert_eq!(pledge_ioctl(proxy, DIOCNATLOOK, node), Ok(()));
            assert_eq!(pledge_ioctl(proxy, DIOCXCOMMIT, node), Ok(()));
            assert_eq!(
                pledge_ioctl(proxy, sysdefs::net::pfvar::DIOCSTART, node),
                Err(Errno::ENOSYS)
            );
        }
        for other in [&bpf, &null] {
            assert_eq!(pledge_ioctl(proxy, DIOCNATLOOK, other), Err(Errno::ENOSYS));
        }
        assert_eq!(
            pledge_ioctl(pledged(PLEDGE_STDIO), DIOCNATLOOK, &pf),
            Err(Errno::ENOSYS)
        );
    }

    /// The disklabel arms (N8.8b): `d_type == D_DISK` made the role's `kind()`, on a disk's
    /// character and block nodes alike, and `d_ioctl == diskmapioctl` the type test for
    /// `DiskmapDev`; `/dev/diskmap` is a disk to the first, as the C's `cdev_disk_init`
    /// makes it. Refused on the pty's nodes and `/dev/null`'s, and without "disklabel".
    #[test]
    fn the_disklabel_arms_ask_for_a_disk_and_for_diskmap() {
        let (_g, _p, _s) = setup();
        let disklabel = pledged(PLEDGE_STDIO | PLEDGE_DISKLABEL);
        let diskmap = device_file(disklabel, makedev(90, 0));
        let sd = device_file(disklabel, makedev(13, 0));
        let null = device_file(disklabel, sw().getnulldev());
        let pts = device_file(disklabel, makedev(5, 0));
        let vp = bdevvp(makedev(4, 0)).unwrap().unwrap();
        assert_eq!(vp.vtype(), VBLK);
        let block = vnode_file(disklabel, vp);
        for com in [DIOCGDINFO, DIOCGPDINFO, DIOCRLDINFO, DIOCWDINFO, BIOCDISK] {
            for disk in [&diskmap, &sd, &block] {
                assert_eq!(pledge_ioctl(disklabel, com, disk), Ok(()), "{com:#x}");
            }
            for other in [&null, &pts] {
                assert_eq!(pledge_ioctl(disklabel, com, other), Err(Errno::ENOSYS));
            }
            assert_eq!(
                pledge_ioctl(pledged(PLEDGE_STDIO), com, &sd),
                Err(Errno::ENOSYS)
            );
        }
        assert_eq!(pledge_ioctl(disklabel, DIOCMAP, &diskmap), Ok(()));
        for other in [&sd, &block, &null, &pts] {
            assert_eq!(pledge_ioctl(disklabel, DIOCMAP, other), Err(Errno::ENOSYS));
        }
        assert_eq!(
            pledge_ioctl(pledged(PLEDGE_STDIO), DIOCMAP, &diskmap),
            Err(Errno::ENOSYS)
        );
    }

    /// The ptm arm (N8.8b: `d_open == ptmopen` made the type test for `PtmDev`): `PTMGET`
    /// is allowed with "tty rpath wpath" on `/dev/ptm` only, never on a pty's nodes, and
    /// never without the three promises.
    #[test]
    fn the_ptm_arm_allows_dev_ptm_only() {
        let (_g, _p, _s) = setup();
        let sshd = pledged(PLEDGE_STDIO | PLEDGE_TTY | PLEDGE_RPATH | PLEDGE_WPATH);
        let ptm = device_file(sshd, makedev(81, 0));
        let ptc = device_file(sshd, makedev(6, 0));
        let pts = device_file(sshd, makedev(5, 0));
        assert_eq!(pledge_ioctl(sshd, PTMGET, &ptm), Ok(()));
        for other in [&ptc, &pts] {
            assert_eq!(pledge_ioctl(sshd, PTMGET, other), Err(Errno::ENOSYS));
        }
        for promises in [
            PLEDGE_STDIO | PLEDGE_TTY | PLEDGE_RPATH,
            PLEDGE_STDIO | PLEDGE_TTY | PLEDGE_WPATH,
            PLEDGE_STDIO | PLEDGE_RPATH | PLEDGE_WPATH,
        ] {
            assert_eq!(
                pledge_ioctl(pledged(promises), PTMGET, &ptm),
                Err(Errno::ENOSYS),
                "{promises:#x}"
            );
        }
    }

    /// The audio arm (N8.8a: `d_open == audioopen` made the kernel switch's type test): the
    /// audio ioctls are allowed with "audio" on audio(4)'s node only, never on `/dev/null`'s
    /// (another row of the same switch), and never without the promise.
    #[test]
    fn the_audio_arm_allows_audio_s_node_only() {
        let (_g, _p, _s) = setup();
        let audio = pledged(PLEDGE_STDIO | PLEDGE_AUDIO);
        let snd = device_file(audio, makedev(42, 0));
        let null = device_file(audio, sw().getnulldev());
        let stdio = pledged(PLEDGE_STDIO);
        for com in [
            AUDIO_GETDEV,
            AUDIO_GETPOS,
            AUDIO_GETPAR,
            AUDIO_SETPAR,
            AUDIO_START,
            AUDIO_STOP,
            AUDIO_MIXER_DEVINFO,
            AUDIO_MIXER_READ,
            AUDIO_MIXER_WRITE,
        ] {
            assert_eq!(pledge_ioctl(audio, com, &snd), Ok(()), "{com:#x}");
            assert_eq!(
                pledge_ioctl(audio, com, &null),
                Err(Errno::ENOSYS),
                "{com:#x}"
            );
            assert_eq!(
                pledge_ioctl(stdio, com, &snd),
                Err(Errno::ENOSYS),
                "{com:#x}"
            );
        }
    }
}
/* </TESTS> */
