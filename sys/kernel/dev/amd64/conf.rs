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
//! amd64's device switch tables: which driver each device number is.
//!
//! The major numbers are ABI: `MAKEDEV(8)` creates `/dev` nodes with them, so every row keeps
//! the C's index.
//!
//! Upstream: sys/arch/amd64/amd64/conf.c @ 3ce1f3f79392
//! LZ: sys/arch/amd64/amd64/conf.rs@e8249449d905
//!
//! ## Deviations
//! - A driver that a later step brings has the C's empty row, [`NotDef`], until then: each line names
//!   the step, and [`conf_init`] says them once at boot. Its open answers `ENODEV`.
//! - So has, with no step, each driver that is not ported (st, ch, uk, dt, tun, ...: its line says
//!   it), whose C row answers `ENXIO` when no unit is there; and block major 1
//!   (`bdev_swap_init(1,sw)`: `swstrategy` is `uvm_swap.c`'s) and, without the feature `fuse`, fuse(4).
//! - `constab[]` is `base::amd64::machdep`'s, whose `init_x86_64` hands it to `cninit`.
//!
//! ## Redesign
//! - `findblkmajor` is the disk layer's (`kernel::dev::disk`), over `nam2blk[]`, and `dev_rawpart`
//!   its one caller's (`dkcsum`).
//! - The tables are constant arrays of the drivers' rows, over any process glue, handed to the special
//!   files as data, as arm64's (`kernel::dev::arm64::conf`, whose tests ask each row of the drivers
//!   that both machines have against the macro of `<sys/conf.h>` that the C writes it with).

use sysdefs::base::param::NODEV;
use sysdefs::base::types::{Dev, makedev};

use super::mem::MemDev;
use super::nvram::NvramDev;
use crate::Kern;
use crate::base::log::KlogDev;
use crate::base::prf::unported;
use crate::dev::ata::wd::WdDev;
use crate::dev::audio::AudioDev;
use crate::dev::bio::BioDev;
use crate::dev::conf::{BlockDevice, CharDevice, NotDef};
use crate::dev::cons::CnDev;
use crate::dev::diskmap::DiskmapDev;
use crate::dev::ic::com_tty::ComDev;
use crate::dev::ic::lpt::LptDev;
use crate::dev::ipmi::IpmiDev;
use crate::dev::isa::spkr::SpkrDev;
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

/// wsdisplay(4)'s character major, which the console needs before the switch is made.
pub const WSDISPLAYMAJOR: u32 = 12;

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

/// `cdevsw[]`.
#[rustfmt::skip] // a line per major
const fn cdevsw<G: ProcGlue>() -> [&'static dyn CharDevice<G>; 102] {
    [
        &CnDev::NEW, // 0: virtual console
        &CttyDev::NEW, // 1: controlling terminal
        &MemDev::NEW, // 2: /dev/{null,mem,kmem,...}
        &WdDev::NEW, // 3: ST506/ESDI/IDE disk
        &NotDef, // 4: was /dev/drum
        &PtsDev::NEW, // 5: pseudo-tty slave
        &PtcDev::NEW, // 6: pseudo-tty master
        &KlogDev::NEW, // 7: /dev/klog
        &ComDev::NEW, // 8: serial port
        &NotDef, // 9: floppy disk (fd: N10.6.12)
        &NotDef, // 10: vmm (not ported)
        &NotDef, // 11: Sony CD-ROM
        &WsdisplayDev::NEW, // 12: frame buffers, etc.
        &SdDev::NEW, // 13: SCSI disk
        &NotDef, // 14: SCSI tape (st: not ported)
        &CdDev::NEW, // 15: SCSI CD-ROM
        &LptDev::NEW, // 16: parallel printer
        &NotDef, // 17: SCSI autochanger (ch: not ported)
        &NotDef, // 18: kexec (not ported)
        &NotDef, // 19: kcov (not ported)
        &NotDef, // 20: unknown SCSI (uk: not ported)
        &NotDef, // 21
        &FiledescDev::NEW, // 22: file descriptor pseudo-device
        &BpfDev::NEW, // 23: Berkeley packet filter
        &NotDef, // 24
        &NotDef, // 25
        &NotDef, // 26
        &SpkrDev::NEW, // 27: PC speaker
        &NotDef, // 28: was LKM
        &NotDef, // 29
        &NotDef, // 30: dynamic tracer (dt: not ported)
        &NotDef, // 31
        &NotDef, // 32
        &NotDef, // 33
        &NotDef, // 34
        &NotDef, // 35: Microsoft mouse
        &NotDef, // 36: Logitech mouse
        &NotDef, // 37: Extended PS/2 mouse
        &NotDef, // 38: Cyclom serial port (cy: not ported)
        &NotDef, // 39: Mitsumi CD-ROM
        &NotDef, // 40: network tunnel (tun: not ported)
        &VndDev::NEW, // 41: vnode disk driver
        &AudioDev::NEW, // 42: generic audio I/O
        &NotDef, // 43
        &NotDef, // 44: generic video I/O (video: not ported)
        &RandomDev::NEW, // 45: random data source
        &NotDef, // 46: performance counters (pctr: not ported)
        &RdDev::NEW, // 47: ram disk driver
        &NotDef, // 48
        &NotDef, // 49: Bt848 video capture device (bktr: not ported)
        &NotDef, // 50: Kernel symbols device (ksyms: not ported)
        &NotDef, // 51: Kernel statistics (kstat: not ported)
        &NotDef, // 52: MIDI I/O (midi: N10.6.10)
        &NotDef, // 53: was: sequencer I/O
        &NotDef, // 54: was: RAIDframe disk driver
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
        &NotDef, // 70: was: /dev/crypto
        &NotDef, // 71: Cyclades-Z serial port (cztty: not ported)
        &NotDef, // 72: PCI user (pci: not ported)
        &PfDev::NEW, // 73: packet filter
        &NotDef, // 74: ALTQ (deprecated)
        &NotDef, // 75
        &NotDef, // 76: generic radio I/O (radio: not ported)
        &NotDef, // 77: was USB scanners
        &NotDef, // 78
        &BioDev::NEW, // 79: ioctl tunnel
        &NotDef, // 80
        &PtmDev::NEW, // 81: pseudo-tty ptm device
        &NotDef, // 82: devices hot plugging (hotplug: not ported)
        &NotDef, // 83: ACPI (acpi: not ported)
        &NotDef, // 84: EFI (efi: not ported)
        &NvramDev::NEW, // 85: NVRAM interface
        &NotDef, // 86
        &NotDef, // 87: drm (not ported)
        &NotDef, // 88: gpio (not ported)
        &NotDef, // 89: vscsi (not ported)
        &DiskmapDev::NEW, // 90: disk mapper
        &NotDef, // 91: pppx (not ported)
        fuse(), // 92: fuse
        &NotDef, // 93: Ethernet network tunnel (tap: not ported)
        &NotDef, // 94: virtio console (viocon: N10.6.16)
        &NotDef, // 95: pvbus(4) control interface (pvbus: not ported)
        &IpmiDev::NEW, // 96: ipmi
        &NotDef, // 97: was switch(4)
        &NotDef, // 98: FIDO/U2F security keys (fido: not ported)
        &NotDef, // 99: PPP Access Concentrator (pppac: not ported)
        &NotDef, // 100: USB joystick/gamecontroller (ujoy: not ported)
        &NotDef, // 101: PSP (psp: not ported)
    ]
}

/// `bdevsw[]`.
#[rustfmt::skip] // a line per major
const fn bdevsw<G: ProcGlue>() -> [&'static dyn BlockDevice<G>; 20] {
    [
        &WdDev::NEW, // 0: ST506/ESDI/IDE disk
        &NotDef, // 1: swap pseudo-device (sw)
        &NotDef, // 2: floppy diskette (fd: N10.6.12)
        &NotDef, // 3
        &SdDev::NEW, // 4: SCSI disk
        &NotDef, // 5: was: SCSI tape
        &CdDev::NEW, // 6: SCSI CD-ROM
        &NotDef, // 7
        &NotDef, // 8
        &NotDef, // 9
        &NotDef, // 10
        &NotDef, // 11
        &NotDef, // 12
        &NotDef, // 13
        &VndDev::NEW, // 14: vnode disk driver
        &NotDef, // 15: was: Sony CD-ROM
        &NotDef, // 16: was: concatenated disk driver
        &RdDev::NEW, // 17: ram disk driver
        &NotDef, // 18
        &NotDef, // 19: was: RAIDframe disk driver
    ]
}

/// The kernel's `cdevsw[]`.
static CDEVSW: [&dyn CharDevice<Kern>; 102] = cdevsw();

/// The kernel's `bdevsw[]`.
static BDEVSW: [&dyn BlockDevice<Kern>; 20] = bdevsw();

/// `mem_no`: major device number of memory special file.
const MEM_NO: u32 = 2;

/// The minors of `mem_no` that are memory: `/dev/mem` and `/dev/kmem`.
const KMEM_MINORS: [u32; 2] = [0, 1];

/// `swapdev`: a fake device, used only inside the kernel to get to `swstrategy`. It is never given
/// to a user: `swstrategy` changes the buffer's device and block before it calls the real driver.
pub const SWAPDEV: Dev = makedev(1, 0);

/// `chrtoblktbl[]`: the block major of each character major that is a disk's.
static CHRTOBLKTBL: [Dev; 48] = {
    let mut t = [NODEV; 48];
    t[3] = 0; // wd
    t[9] = 2; // fd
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
/// device is opened; `false` when a switch is there already. The rows that wait for their step are
/// said here.
pub fn conf_init() -> bool {
    let _ = unported!("amd64 gap N10.6: cdevsw[] and bdevsw[], fd midi viocon");
    register_devsw::<Kern>(switch(&CDEVSW, &BDEVSW))
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // Each driver on its major alone, in the order of the C's tables. What each row answers is
    // asked by the tests of arm64's switch, which has every driver of these.

    use std::boxed::Box;
    use std::sync::MutexGuard;
    use std::vec::Vec;

    use super::*;
    use crate::dev::disk::blktochr;
    use crate::fs::spec;
    use crate::fs::testfs::{TestGlue, test_thread};

    /// Whether a major is a driver's.
    type Is = fn(u32) -> bool;

    #[cfg(feature = "fuse")]
    const FUSE: Option<Is> =
        Some(spec::cdev_is::<TestGlue, crate::fs::fuse::fuse_device::FuseDev<TestGlue>>);
    #[cfg(not(feature = "fuse"))]
    const FUSE: Option<Is> = None;

    /// Every row of the C's `cdevsw[]` that names a driver: its major, the driver, and the question
    /// by its type when it is here.
    #[rustfmt::skip] // a line per major
    const DRIVERS: &[(u32, &str, Option<Is>)] = &[
        (0, "cn", Some(spec::cdev_is::<TestGlue, CnDev<TestGlue>>)),
        (1, "ctty", Some(spec::cdev_is::<TestGlue, CttyDev<TestGlue>>)),
        (2, "mm", Some(spec::cdev_is::<TestGlue, MemDev<TestGlue>>)),
        (3, "wd", Some(spec::cdev_is::<TestGlue, WdDev<TestGlue>>)),
        (5, "pts", Some(spec::cdev_is::<TestGlue, PtsDev<TestGlue>>)),
        (6, "ptc", Some(spec::cdev_is::<TestGlue, PtcDev<TestGlue>>)),
        (7, "log", Some(spec::cdev_is::<TestGlue, KlogDev<TestGlue>>)),
        (8, "com", Some(spec::cdev_is::<TestGlue, ComDev<TestGlue>>)),
        (9, "fd", None),
        (10, "vmm", None),
        (WSDISPLAYMAJOR, "wsdisplay", Some(spec::cdev_is::<TestGlue, WsdisplayDev<TestGlue>>)),
        (13, "sd", Some(spec::cdev_is::<TestGlue, SdDev<TestGlue>>)),
        (14, "st", None),
        (15, "cd", Some(spec::cdev_is::<TestGlue, CdDev<TestGlue>>)),
        (16, "lpt", Some(spec::cdev_is::<TestGlue, LptDev<TestGlue>>)),
        (17, "ch", None),
        (18, "kexec", None),
        (19, "kcov", None),
        (20, "uk", None),
        (22, "filedesc", Some(spec::cdev_is::<TestGlue, FiledescDev<TestGlue>>)),
        (23, "bpf", Some(spec::cdev_is::<TestGlue, BpfDev<TestGlue>>)),
        (27, "spkr", Some(spec::cdev_is::<TestGlue, SpkrDev<TestGlue>>)),
        (30, "dt", None),
        (38, "cy", None),
        (40, "tun", None),
        (41, "vnd", Some(spec::cdev_is::<TestGlue, VndDev<TestGlue>>)),
        (42, "audio", Some(spec::cdev_is::<TestGlue, AudioDev<TestGlue>>)),
        (44, "video", None),
        (45, "random", Some(spec::cdev_is::<TestGlue, RandomDev<TestGlue>>)),
        (46, "pctr", None),
        (47, "rd", Some(spec::cdev_is::<TestGlue, RdDev<TestGlue>>)),
        (49, "bktr", None),
        (50, "ksyms", None),
        (51, "kstat", None),
        (52, "midi", None),
        (61, "usb", Some(spec::cdev_is::<TestGlue, UsbDev<TestGlue>>)),
        (62, "uhid", Some(spec::cdev_is::<TestGlue, UhidDev<TestGlue>>)),
        (63, "ugen", Some(spec::cdev_is::<TestGlue, UgenDev<TestGlue>>)),
        (64, "ulpt", None),
        (66, "ucom", Some(spec::cdev_is::<TestGlue, UcomDev<TestGlue>>)),
        (67, "wskbd", Some(spec::cdev_is::<TestGlue, WskbdDev<TestGlue>>)),
        (68, "wsmouse", Some(spec::cdev_is::<TestGlue, WsmouseDev<TestGlue>>)),
        (69, "wsmux", Some(spec::cdev_is::<TestGlue, WsmuxDev<TestGlue>>)),
        (71, "cztty", None),
        (72, "pci", None),
        (73, "pf", Some(spec::cdev_is::<TestGlue, PfDev<TestGlue>>)),
        (76, "radio", None),
        (79, "bio", Some(spec::cdev_is::<TestGlue, BioDev<TestGlue>>)),
        (81, "ptm", Some(spec::cdev_is::<TestGlue, PtmDev<TestGlue>>)),
        (82, "hotplug", None),
        (83, "acpi", None),
        (84, "efi", None),
        (85, "nvram", Some(spec::cdev_is::<TestGlue, NvramDev<TestGlue>>)),
        (87, "drm", None),
        (88, "gpio", None),
        (89, "vscsi", None),
        (90, "diskmap", Some(spec::cdev_is::<TestGlue, DiskmapDev<TestGlue>>)),
        (91, "pppx", None),
        (92, "fuse", FUSE),
        (93, "tap", None),
        (94, "viocon", None),
        (95, "pvbus", None),
        (96, "ipmi", Some(spec::cdev_is::<TestGlue, IpmiDev<TestGlue>>)),
        (98, "fido", None),
        (99, "pppac", None),
        (100, "ujoy", None),
        (101, "psp", None),
    ];

    /// `bdevsw[]`'s.
    const DISKS: &[(u32, &str, Option<Is>)] = &[
        (0, "wd", Some(spec::bdev_is::<TestGlue, WdDev<TestGlue>>)),
        (1, "sw", None),
        (2, "fd", None),
        (4, "sd", Some(spec::bdev_is::<TestGlue, SdDev<TestGlue>>)),
        (6, "cd", Some(spec::bdev_is::<TestGlue, CdDev<TestGlue>>)),
        (14, "vnd", Some(spec::bdev_is::<TestGlue, VndDev<TestGlue>>)),
        (17, "rd", Some(spec::bdev_is::<TestGlue, RdDev<TestGlue>>)),
    ];

    /// The switch of the tests' glue, these tables, and the memory's guard.
    fn setup() -> MutexGuard<'static, ()> {
        let c: &'static _ = Box::leak(Box::new(cdevsw()));
        let b: &'static _ = Box::leak(Box::new(bdevsw()));
        assert!(register_devsw::<TestGlue>(switch(c, b)));
        test_thread().0
    }

    #[test]
    fn each_driver_is_on_its_major_alone() {
        let _g = setup();
        let of = |table: &[(u32, &'static str, Option<Is>)], empty: Is| {
            for &(maj, name, is) in table {
                let on: Vec<u32> = (0..256).filter(|&m| is.unwrap_or(empty)(m)).collect();
                match is {
                    Some(_) => assert_eq!(on, [maj], "{name}"),
                    None => assert!(on.contains(&maj), "{name}"),
                }
            }
            let here = |m| table.iter().any(|d| d.0 == m && d.2.is_some());
            for maj in 0..256 {
                assert_eq!(empty(maj), !here(maj), "{maj}");
            }
        };
        of(DRIVERS, spec::cdev_is::<TestGlue, NotDef>);
        of(DISKS, spec::bdev_is::<TestGlue, NotDef>);
    }

    #[test]
    fn the_kernel_s_tables_have_the_same_rows() {
        assert_eq!((CDEVSW.len(), BDEVSW.len()), (102, 20));
        for (maj, (kern, test)) in CDEVSW.iter().zip(cdevsw::<Kern>()).enumerate() {
            assert_eq!(kern.row_type(), test.row_type(), "{maj}");
        }
        for (maj, (kern, test)) in BDEVSW.iter().zip(bdevsw::<Kern>()).enumerate() {
            assert_eq!(kern.row_type(), test.row_type(), "{maj}");
        }
    }

    #[test]
    fn the_numbers_and_the_conversions_are_conf_c_s() {
        let _g = setup();
        let sw = spec::devsw::<TestGlue>();
        assert_eq!((sw.nchrdev(), sw.nblkdev()), (102, 20));
        for m in 0..256 {
            assert_eq!(sw.iskmemdev(makedev(2, m)), m < 2, "{m}");
            assert_eq!(sw.iszerodev(makedev(2, m)), m == 12, "{m}");
        }
        assert_eq!((sw.getnulldev(), SWAPDEV), (makedev(2, 2), makedev(1, 0)));

        for maj in 0..256 {
            // A disk's two majors are its driver's in the two tables.
            let name = |t: &[(u32, &'static str, Option<Is>)]| {
                t.iter().find(|d| d.0 == maj).map_or("", |d| d.1)
            };
            let other = |t: &[(u32, &'static str, Option<Is>)], name: &str| {
                let d = t.iter().find(|d| d.1 == name);
                d.map_or(NODEV, |d| makedev(d.0, 77))
            };
            let dev = makedev(maj, 77);
            assert_eq!(sw.chrtoblk(dev), other(DISKS, name(DRIVERS)), "{maj}");
            assert_eq!(
                blktochr::<TestGlue>(dev),
                other(DRIVERS, name(DISKS)),
                "{maj}"
            );
        }
    }

    /// The tables of these tests against the C: in the order of `conf.c`'s entries, the driver of
    /// each, and every other one `notdef`.
    #[test]
    #[ignore = "reads the C reference ($OPENBSD_SRC)"]
    fn the_majors_are_conf_c_s() {
        let src = std::env::var("OPENBSD_SRC").unwrap();
        let text =
            std::fs::read_to_string(std::format!("{src}/sys/arch/amd64/amd64/conf.c")).unwrap();
        for (head, prefix, table) in [
            ("cdevsw[] =", "cdev_", DRIVERS),
            ("bdevsw[] =", "bdev_", DISKS),
        ] {
            let start = text.find(head).unwrap() + head.len();
            let body = &text[start..];
            let body = &body[..body.find("};").unwrap()];
            // PCI user: GENERIC has the option, whose other branch is a second entry.
            let body = body.replace("#else\n\tcdev_notdef(),\n", "");
            let entries: Vec<&str> = body
                .match_indices(prefix)
                .map(|(at, _)| {
                    let args = &body[at..];
                    let args = &args[args.find('(').unwrap() + 1..args.find("),").unwrap()];
                    let last = args.rsplit([',', '/']).next().unwrap();
                    last.trim()
                })
                .collect();
            let len = if prefix == "cdev_" { 102 } else { 20 };
            assert_eq!(entries.len(), len);
            for (maj, name) in entries.iter().enumerate() {
                let want = table.iter().find(|d| d.0 as usize == maj);
                assert_eq!(*name, want.map_or("", |d| d.1), "{prefix} {maj}");
            }
        }
    }
}
/* </TESTS> */
