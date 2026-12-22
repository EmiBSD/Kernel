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
//! Upstream: sys/arch/arm64/arm64/conf.c @ 3ce1f3f79392
//!
//! The major numbers are ABI: `MAKEDEV(8)` creates `/dev` nodes with them, so every slot keeps
//! the C's index, and the comment on each line is the C's.
//!
//! ## Deviations
//! - A slot whose driver is not ported holds `cdev_notdef()` (`bdev_notdef()`), where the C
//!   writes the driver's initialiser with a count (`cdev_disk_init(NWD,wd)`): its entry points
//!   answer `ENODEV` instead of the `ENXIO` a count of 0 would give, and `d_type` is 0. The
//!   drivers whose entries are in these tables are `wd` (0 block, 3 character, M16a; `NWD` is
//!   0 on arm64, and since N7.7h wd(4) is not built here: its slots are
//!   `bdev_disk_init(NWD, ..)` and `cdev_disk_init(NWD, ..)` over stand-ins that answer
//!   `ENXIO`, which a count of 0 never stores, as the C's macros never read the names they
//!   paste), `ctty` (1), `mm` (2), `com` (8), `lpt` (16, `NLPT` 0), `midi` (52), `pf` (73) and
//!   `gpio` (88). Every other driver present (`cn` 0, `pts`/`ptc` 5 and 6, `log` 7,
//!   `wsdisplay` 12, `sd` 4 block and 13 character, `cd` 6 and 15, `filedesc` 22, `bpf` 23,
//!   `vnd` 14 and 41, `audio` 42, `random` 45, `rd` 17 and 47, `usb` 61, `uhid` 62, `ugen` 63,
//!   `ucom` 66, `wskbd`, `wsmouse` and `wsmux` 67 to 69, `bio` 79, `ptm` 81, `diskmap` 90,
//!   `fuse` 92 (feature `fuse`) and `ipmi` 96) is a native row of the kernel's switch
//!   (`sys::specdev::cdev_role`, N8.8b): its slot here holds `cdev_notdef()`
//!   (`bdev_notdef()`), which the lookup never reads.
//! - The tables are [`Devsw`]s; `nblkdev`/`nchrdev` are their lengths. A native row of the
//!   kernel's switch (`sys::specdev::cdev_role_native`) answers its major instead of this
//!   table's entry (N8.8b).
//! - `findblkmajor`/`dev_rawpart` (the boot disk heuristics) are not here: `dk_mountroot`
//!   is not ported. `<machine/conf.h>`'s initialisers (`cdev_openprom_init`,
//!   `cdev_acpiapm_init`) are for drivers that are not ported.
//! - `com` (8) is configured (`com* at fdt?`), but no `com` attaches on QEMU's `virt`: the
//!   PL011 console takes the slot over at boot, as the C's `pluartcnattach` does
//!   (`cdevsw[maj] = pluartdev`: the lookup's serial slot, `sys::specdev::serial_row_set`).

use core::cell::Cell;

use crate::arch::arm64::arm64::mem::{mmclose, mmioctl, mmmmap, mmopen, mmrw};
use crate::dev::gpio::gpio::{NGPIO, gpioclose, gpioioctl, gpioopen};
use crate::dev::ic::com::{comclose, comioctl, comopen, comread, comstop, comtty, comwrite};
use crate::dev::ic::lpt::{lptclose, lptopen, lptwrite};
use crate::dev::midi::{NMIDI, midiclose, midiioctl, midikqfilter, midiopen, midiread, midiwrite};
use crate::kern::tty_tty::{cttyioctl, cttykqfilter, cttyopen, cttyread, cttywrite};
use crate::machine::conf::Devsw;
use crate::net::pf_ioctl::{NPF, pfclose, pfioctl, pfopen};
use crate::sys::conf::{
    Bdevsw, Cdevsw, bdev_disk_init, bdev_notdef, cdev_ctty_init, cdev_disk_init, cdev_gpio_init,
    cdev_lpt_init, cdev_midi_init, cdev_mm_init, cdev_notdef, cdev_pf_init, cdev_tty_init,
};
use crate::sys::errno::Errno;
use crate::sys::param::NODEV;
use crate::sys::types::{Dev, major, makedev, minor};

/// `NLPT`: arm64's GENERIC has no `lpt` (M16d).
pub const NLPT: i32 = 0;

/// `NCOM`: `com* at fdt?` and `com* at acpi?` in GENERIC.
pub const NCOM: i32 = 1;

/// `NWSDISPLAY`: `wsdisplay* at simplefb?` in GENERIC (M13; its other lines wait for viogpu, the drm drivers, ssdfb and udl).
pub const NWSDISPLAY: i32 = 1;

/// `NWD`: config(8)'s count for `wd*` (`wd.h`): GENERIC has no `wd`: the entry points answer `ENXIO`, as the C's `NWD` of 0 makes them
/// (wd(4) is built for `machine_x86` only since N7.7h: its slots pass stand-ins that answer `ENXIO`,
/// which `bdev_disk_init`/`cdev_disk_init` never store with a count of 0).
pub const NWD: i32 = 0;

/// An empty block slot.
const fn bnotdef() -> Cell<Bdevsw> {
    Cell::new(bdev_notdef())
}

/// An empty character slot.
const fn cnotdef() -> Cell<Cdevsw> {
    Cell::new(cdev_notdef())
}

/// `bdevsw[]`.
pub static BDEVSW: Devsw<Bdevsw, 19> = Devsw([
    // 0: ST506/ESDI/IDE disk (`bdev_disk_init(NWD,wd)`, `NWD` 0: wd is not built)
    Cell::new(bdev_disk_init(
        NWD,
        |_, _, _, _| Err(Errno::ENXIO),
        |_, _, _, _| Err(Errno::ENXIO),
        |_| {},
        |_, _, _, _, _| Err(Errno::ENXIO),
        |_, _, _, _| Err(Errno::ENXIO),
        |_| 0,
    )),
    bnotdef(), // 1: swap pseudo-device (sw: uvm_swap.c, not ported)
    bnotdef(), // 2: was floppy diskette
    bnotdef(), // 3
    bnotdef(), // 4: SCSI disk (the kernel's row)
    bnotdef(), // 5: was: SCSI tape
    bnotdef(), // 6: SCSI CD-ROM (the kernel's row)
    bnotdef(), // 7
    bnotdef(), // 8
    bnotdef(), // 9
    bnotdef(), // 10
    bnotdef(), // 11
    bnotdef(), // 12
    bnotdef(), // 13
    bnotdef(), // 14: vnode disk driver (the kernel's row)
    bnotdef(), // 15: was: Sony CD-ROM
    bnotdef(), // 16: was: concatenated disk driver
    bnotdef(), // 17: ram disk driver (the kernel's row)
    bnotdef(), // 18
]);

/// `cdevsw[]`.
pub static CDEVSW: Devsw<Cdevsw, 101> = Devsw([
    cnotdef(), // 0: virtual console (the kernel's row)
    // 1: controlling terminal
    Cell::new(cdev_ctty_init(
        1,
        cttyopen,
        cttyread,
        cttywrite,
        cttyioctl,
        cttykqfilter,
    )),
    // 2: /dev/{null,mem,kmem,...}
    Cell::new(cdev_mm_init(
        1, mmopen, mmclose, mmrw, mmrw, mmioctl, mmmmap,
    )),
    // 3: ST506/ESDI/IDE disk (`cdev_disk_init(NWD,wd)`, `NWD` 0: wd is not built)
    Cell::new(cdev_disk_init(
        NWD,
        |_, _, _, _| Err(Errno::ENXIO),
        |_, _, _, _| Err(Errno::ENXIO),
        |_, _, _| Err(Errno::ENXIO),
        |_, _, _| Err(Errno::ENXIO),
        |_, _, _, _, _| Err(Errno::ENXIO),
    )),
    cnotdef(), // 4 was /dev/drum
    cnotdef(), // 5: pseudo-tty slave (the kernel's row)
    cnotdef(), // 6: pseudo-tty master (the kernel's row)
    cnotdef(), // 7: /dev/klog (the kernel's row)
    // 8: serial port
    Cell::new(cdev_tty_init(
        NCOM, comopen, comclose, comread, comwrite, comioctl, comstop, comtty,
    )),
    cnotdef(), // 9: was floppy disk
    cnotdef(), // 10
    cnotdef(), // 11: Sony CD-ROM
    cnotdef(), // 12: frame buffers, etc. (the kernel's row)
    cnotdef(), // 13: SCSI disk (the kernel's row)
    cnotdef(), // 14: was: SCSI tape
    cnotdef(), // 15: SCSI CD-ROM (the kernel's row)
    // 16: parallel printer (NLPT 0: every slot answers ENXIO, as in the C)
    Cell::new(cdev_lpt_init(NLPT, lptopen, lptclose, lptwrite)),
    cnotdef(), // 17: SCSI autochanger (ch: not ported)
    cnotdef(), // 18: was: concatenated disk driver
    cnotdef(), // 19
    cnotdef(), // 20: unknown SCSI (uk: not ported)
    cnotdef(), // 21
    cnotdef(), // 22: file descriptor pseudo-device (the kernel's row)
    cnotdef(), // 23: Berkeley packet filter (the kernel's row)
    cnotdef(), // 24
    cnotdef(), // 25
    cnotdef(), // 26
    cnotdef(), // 27
    cnotdef(), // 28 was LKM
    cnotdef(), // 29
    cnotdef(), // 30: dynamic tracer (dt: not ported)
    cnotdef(), // 31
    cnotdef(), // 32
    cnotdef(), // 33
    cnotdef(), // 34
    cnotdef(), // 35: Microsoft mouse
    cnotdef(), // 36: Logitech mouse
    cnotdef(), // 37: Extended PS/2 mouse
    cnotdef(), // 38: was: Cyclom serial port
    cnotdef(), // 39: Mitsumi CD-ROM
    cnotdef(), // 40: network tunnel (tun: not ported)
    cnotdef(), // 41: vnode disk driver (the kernel's row)
    cnotdef(), // 42: generic audio I/O (the kernel's row)
    cnotdef(), // 43
    cnotdef(), // 44: generic video I/O (video: not ported)
    cnotdef(), // 45: random data source (the kernel's row)
    cnotdef(), // 46
    cnotdef(), // 47: ram disk driver (the kernel's row)
    cnotdef(), // 48
    cnotdef(), // 49: Bt848 video capture device (bktr: not ported)
    cnotdef(), // 50: Kernel symbols device (ksyms: not ported)
    cnotdef(), // 51: kernel statistics (kstat: not ported)
    // 52: MIDI I/O
    Cell::new(cdev_midi_init(
        NMIDI,
        midiopen,
        midiclose,
        midiread,
        midiwrite,
        midiioctl,
        midikqfilter,
    )),
    cnotdef(), // 53 was: sequencer I/O
    cnotdef(), // 54 was: RAIDframe disk driver
    cnotdef(), // 55:
    // The following slots are reserved for isdn4bsd.
    cnotdef(),                                                        // 56: i4b main device
    cnotdef(),                                                        // 57: i4b control device
    cnotdef(),                                              // 58: i4b raw b-channel access
    cnotdef(),                                              // 59: i4b trace device
    cnotdef(),                                              // 60: i4b phone device
    cnotdef(),                                              // 61: USB controller (the kernel's row)
    cnotdef(), // 62: USB generic HID (the kernel's row)
    cnotdef(), // 63: USB generic driver (the kernel's row)
    cnotdef(), // 64: USB printers (ulpt: not ported)
    cnotdef(), // 65: urio
    cnotdef(), // 66: USB tty (the kernel's row)
    cnotdef(), // 67: keyboards (the kernel's row)
    cnotdef(), // 68: mice (the kernel's row)
    cnotdef(), // 69: ws multiplexor (the kernel's row)
    cnotdef(), // 70: /dev/openprom (openprom: not ported)
    cnotdef(), // 71: EFI (efi: not ported)
    cnotdef(), // 72: PCI user (USER_PCICONF not configured)
    Cell::new(cdev_pf_init(NPF, pfopen, pfclose, pfioctl)), // 73: packet filter
    cnotdef(), // 74: ALTQ (deprecated)
    cnotdef(), // 75
    cnotdef(), // 76: generic radio I/O (radio: not ported)
    cnotdef(), // 77: was USB scanners
    cnotdef(), // 78: was: system call tracing
    cnotdef(), // 79: ioctl tunnel (the kernel's row)
    cnotdef(), // 80
    cnotdef(), // 81: pseudo-tty ptm device (the kernel's row)
    cnotdef(), // 82: devices hot plugging (hotplug: not ported)
    cnotdef(), // 83: apm (acpiapm: not ported)
    cnotdef(), // 84
    cnotdef(), // 85
    cnotdef(), // 86
    cnotdef(), // 87: drm (not ported)
    Cell::new(cdev_gpio_init(NGPIO, gpioopen, gpioclose, gpioioctl)), // 88: GPIO interface
    cnotdef(), // 89: vscsi (not ported)
    cnotdef(), // 90: disk mapper (the kernel's row)
    cnotdef(), // 91: pppx (not ported)
    cnotdef(), // 92: fuse (the kernel's row)
    cnotdef(), // 93: Ethernet network tunnel (tap: not ported)
    cnotdef(), // 94
    cnotdef(), // 95
    cnotdef(), // 96: ipmi (the kernel's row)
    cnotdef(), // 97: was switch(4)
    cnotdef(), // 98: FIDO/U2F security key (fido: not ported)
    cnotdef(), // 99: PPP Access Concentrator (pppac: not ported)
    cnotdef(), // 100: USB joystick/gamecontroller (ujoy: not ported)
]);

/// `mem_no`: major device number of memory special file.
pub const MEM_NO: u32 = 2;

/// `swapdev`: the fake device implemented in `sw.c` used only internally to get to
/// `swstrategy`. It cannot be provided to the users, because the `swstrategy` routine munches
/// the `b_dev` and `b_blkno` entries before calling the appropriate driver. This would
/// horribly confuse, e.g. the hashing routines. Instead, `/dev/drum` is provided as a
/// character (raw) device.
pub const SWAPDEV: Dev = makedev(1, 0);

/// `chrtoblktbl[]`: the block major of each character major (`nchrtoblktbl` is its length).
pub static CHRTOBLKTBL: [Dev; 48] = [
    // VCHR      VBLK
    NODEV, // 0
    NODEV, // 1
    NODEV, // 2
    0,     // 3: wd
    NODEV, // 4
    NODEV, // 5
    NODEV, // 6
    NODEV, // 7
    NODEV, // 8
    NODEV, // 9: was fd
    NODEV, // 10
    NODEV, // 11
    NODEV, // 12
    4,     // 13: sd
    NODEV, // 14
    6,     // 15: cd
    NODEV, // 16
    NODEV, // 17
    NODEV, // 18
    NODEV, // 19
    NODEV, // 20
    NODEV, // 21
    NODEV, // 22
    NODEV, // 23
    NODEV, // 24
    NODEV, // 25
    NODEV, // 26
    NODEV, // 27
    NODEV, // 28
    NODEV, // 29
    NODEV, // 30
    NODEV, // 31
    NODEV, // 32
    NODEV, // 33
    NODEV, // 34
    NODEV, // 35
    NODEV, // 36
    NODEV, // 37
    NODEV, // 38
    NODEV, // 39
    NODEV, // 40
    14,    // 41: vnd
    NODEV, // 42
    NODEV, // 43
    NODEV, // 44
    NODEV, // 45
    NODEV, // 46
    17,    // 47: rd
];

/// `iskmemdev`: returns true if dev is /dev/mem or /dev/kmem.
pub fn iskmemdev(dev: Dev) -> bool {
    major(dev) == MEM_NO && minor(dev) < 2
}

/// `iszerodev`: returns true if dev is /dev/zero.
pub fn iszerodev(dev: Dev) -> bool {
    major(dev) == MEM_NO && minor(dev) == 12
}

/// `getnulldev`: the device number of /dev/null.
pub fn getnulldev() -> Dev {
    makedev(MEM_NO, 2)
}
/* </CODE> */
