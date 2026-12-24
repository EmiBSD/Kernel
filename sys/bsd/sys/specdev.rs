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
 * Copyright (c) 1990, 1993
 *	The Regents of the University of California.  All rights reserved.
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
 *	@(#)specdev.h	8.3 (Berkeley) 8/10/94
 */
/* </LICENSES> */

/* <CODE> */
//! `<sys/specdev.h>` as `bsd` names it. Since N5.2 `struct specinfo`, the hash of device vnodes,
//! the cloning devices and the special files' operations are the kernel crate's
//! (`kernel::fs::spec`); this module is their face for the `bsd` file systems: the `spec_*`
//! operations with the `struct vop_*_args` their tables hold (`ffs_specvops`, ...), over the
//! kernel's, and `bsd`'s device switch (`machine::conf`'s `cdevsw[]` and `bdevsw[]`) as the
//! kernel's `Devsw` (a bridge until the device switch moves, N7.2).
//!
//! Upstream: sys/sys/specdev.h @ 3ce1f3f79392
//!
//! ## Deviations
//! - `vp->v_op = &spec_vops` is `vp.set_ops_id(VopsId::SPEC)` (the kernel's table has a fixed
//!   id); the `spec_*` functions here serve the file systems' own special-file tables.

use core::any::TypeId;

use crate::dev::cfdrivers::NAUDIO;
use crate::kern::proc_glue::BsdProcGlue;
use crate::machine::conf::{
    bdev_role, bdevsw, cdev_role, cdevsw, getnulldev, iskmemdev, iszerodev, nblkdev, nchrdev,
};
use crate::sys::buf::lend;
use crate::sys::conf::DevTypeOpen;
use crate::sys::errno::Errno;
use crate::sys::event::Knote;
use crate::sys::proc::Proc;
use crate::sys::tty::Tty;
use crate::sys::types::{Daddr, Dev, Off, Paddr};
use crate::sys::uio::Uio;
use crate::sys::vnode::{
    VopAccessArgs, VopAdvlockArgs, VopCloseArgs, VopFsyncArgs, VopGetattrArgs, VopInactiveArgs,
    VopIoctlArgs, VopKqfilterArgs, VopOpenArgs, VopPathconfArgs, VopPrintArgs, VopReadArgs,
    VopSetattrArgs, VopStrategyArgs, VopWriteArgs,
};
use hal::sync::once::OnceStatic;
use kernel::base::log::KlogDev;
use kernel::dev::audio::AudioDev;
use kernel::dev::bio::BioDev;
use kernel::dev::conf::{BlockDevice, CharDevice, DevKind, NotDef};
use kernel::dev::cons::{CONSMAJOR, CnDev};
use kernel::dev::diskmap::DiskmapDev;
use kernel::dev::ipmi::IpmiDev;
use kernel::dev::rd::RdDev;
use kernel::dev::rnd::RandomDev;
use kernel::dev::scsi::cd::CdDev;
use kernel::dev::scsi::sd::SdDev;
use kernel::dev::usb::ucom::UcomDev;
use kernel::dev::usb::ugen::UgenDev;
use kernel::dev::usb::uhid::UhidDev;
use kernel::dev::usb::usb::UsbDev;
use kernel::dev::vnd::VndDev;
use kernel::dev::wscons::wsdisplay::WsdisplayDev;
use kernel::dev::wscons::wskbd::WskbdDev;
use kernel::dev::wscons::wsmouse::WsmouseDev;
use kernel::dev::wscons::wsmux::WsmuxDev;
use kernel::file::descrip::FiledescDev;
#[cfg(feature = "fuse")]
use kernel::fs::fuse::fuse_device::FuseDev;
use kernel::fs::spec::{self, Devsw};
use kernel::fs::vops::IoBuf;
use kernel::net::bpf::BpfDev;
use kernel::net::pf::pf_ioctl::PfDev;
use kernel::tty::pty::{PtcDev, PtmDev, PtsDev};
use kernel::tty::tty_tty::CttyDev;

pub use kernel::fs::spec::{CLONE_MAPSZ, CLONE_SHIFT, SPECHSZ, spechash};

/// `struct specinfo`: the kernel's.
pub type Specinfo = kernel::fs::spec::Specinfo<BsdProcGlue>;

/// Open a special file.
pub fn spec_open(ap: &mut VopOpenArgs<'_>) -> Result<(), Errno> {
    spec::spec_open(ap.a_vp, ap.a_mode, ap.a_cred, ap.a_p)
}

/// Vnode op for read.
pub fn spec_read(ap: &mut VopReadArgs<'_, '_>) -> Result<(), Errno> {
    spec::spec_read(ap.a_vp, ap.a_uio, ap.a_ioflag)
}

/// `spec_inactive`: unlocks the vnode.
pub fn spec_inactive(ap: &mut VopInactiveArgs<'_>) -> Result<(), Errno> {
    spec::spec_inactive(ap.a_vp)
}

/// Vnode op for write.
pub fn spec_write(ap: &mut VopWriteArgs<'_, '_>) -> Result<(), Errno> {
    spec::spec_write(ap.a_vp, ap.a_uio, ap.a_ioflag)
}

/// Device ioctl operation.
pub fn spec_ioctl(ap: &mut VopIoctlArgs<'_>) -> Result<(), Errno> {
    spec::spec_ioctl(ap.a_vp, ap.a_command, ap.a_data, ap.a_fflag, ap.a_p)
}

/// `spec_kqfilter`: the driver's `d_kqfilter`, or `seltrue_kqfilter` for poll/select.
pub fn spec_kqfilter(ap: &mut VopKqfilterArgs<'_>) -> Result<(), Errno> {
    spec::spec_kqfilter(ap.a_vp, ap.a_kn)
}

/// Synch buffers associated with a block device.
pub fn spec_fsync(ap: &mut VopFsyncArgs<'_>) -> Result<(), Errno> {
    spec::spec_fsync(ap.a_vp, ap.a_waitfor)
}

/// `spec_strategy`: `bdevsw[major(bp->b_dev)].d_strategy(bp)`, the lent buffer passed on as
/// it came.
pub fn spec_strategy(ap: &mut VopStrategyArgs) -> Result<(), Errno> {
    spec::spec_strategy::<BsdProcGlue>(IoBuf::Lent(ap.a_bp))
}

/// Device close routine.
pub fn spec_close(ap: &mut VopCloseArgs<'_>) -> Result<(), Errno> {
    spec::spec_close(ap.a_vp, ap.a_fflag, ap.a_cred, ap.a_p)
}

/// `spec_getattr`: a clone reads its parent's attributes.
pub fn spec_getattr(ap: &mut VopGetattrArgs<'_>) -> Result<(), Errno> {
    spec::spec_getattr(ap.a_vp, ap.a_vap, ap.a_cred, ap.a_p)
}

/// `spec_setattr`: a clone sets its parent's attributes.
pub fn spec_setattr(ap: &mut VopSetattrArgs<'_>) -> Result<(), Errno> {
    spec::spec_setattr(ap.a_vp, ap.a_vap, ap.a_cred, ap.a_p)
}

/// `spec_access`: a clone answers with its parent's permissions.
pub fn spec_access(ap: &mut VopAccessArgs<'_>) -> Result<(), Errno> {
    spec::spec_access(ap.a_vp, ap.a_mode, ap.a_cred, ap.a_p)
}

/// Print out the contents of a special device vnode.
pub fn spec_print(ap: &mut VopPrintArgs) -> Result<(), Errno> {
    spec::spec_print(ap.a_vp)
}

/// Return POSIX pathconf information applicable to special devices.
pub fn spec_pathconf(ap: &mut VopPathconfArgs<'_>) -> Result<(), Errno> {
    spec::spec_pathconf(ap.a_name, ap.a_retval)
}

/// Special device advisory byte-level locks.
pub fn spec_advlock(ap: &mut VopAdvlockArgs<'_>) -> Result<(), Errno> {
    spec::spec_advlock(ap.a_vp, ap.a_id, ap.a_op, ap.a_fl, ap.a_flags)
}

/// `cdevsw[maj]` of `bsd`'s table as a row of the kernel's switch, for a row whose driver has
/// no role yet: each entry is the old `fn` pointer, read from the machine's table at each call,
/// with `BsdDevsw`'s
/// conversions of before the roles (docs/SCAFFOLDING.md: N8.8b converts the shims' rows, N9 and
/// N10 the rest).
#[derive(Clone, Copy)]
pub struct LegacyCdev(u32);

/// `bdevsw[maj]` of `bsd`'s table as a row of the kernel's switch (as [`LegacyCdev`]).
#[derive(Clone, Copy)]
pub struct LegacyBdev(u32);

/// Every major a device number can name (`major()` is eight bits).
const NMAJOR: usize = 256;

/// One legacy character row per major.
static LEGACY_CDEV: [LegacyCdev; NMAJOR] = {
    let mut t = [LegacyCdev(0); NMAJOR];
    let mut maj = 0;
    while maj < NMAJOR {
        t[maj] = LegacyCdev(maj as u32);
        maj += 1;
    }
    t
};

/// One legacy block row per major.
static LEGACY_BDEV: [LegacyBdev; NMAJOR] = {
    let mut t = [LegacyBdev(0); NMAJOR];
    let mut maj = 0;
    while maj < NMAJOR {
        t[maj] = LegacyBdev(maj as u32);
        maj += 1;
    }
    t
};

/// The legacy character row of `maj`: past the machine's table it reads `cdev_notdef()`
/// (`machine::conf::cdevsw`'s answer), past every major the empty row itself.
pub fn legacy_cdev(maj: u32) -> &'static dyn CharDevice<BsdProcGlue> {
    match LEGACY_CDEV.get(maj as usize) {
        Some(row) => row,
        None => &NotDef,
    }
}

/// The legacy block row of `maj` (as [`legacy_cdev`]).
pub fn legacy_bdev(maj: u32) -> &'static dyn BlockDevice<BsdProcGlue> {
    match LEGACY_BDEV.get(maj as usize) {
        Some(row) => row,
        None => &NotDef,
    }
}

/// audio(4)'s character major, `cdev_audio_init(NAUDIO,audio)`'s index in both machines'
/// `conf.c` (arm64 and amd64: 42).
pub const AUDIO_MAJOR: u32 = 42;

/// com(4)'s character major, `cdev_tty_init(NCOM,com)`'s index in both machines' `conf.c`: the
/// slot a console driver that is not com takes over (`cdevsw[maj] = pluartdev`).
pub const SERIAL_MAJOR: u32 = 8;

/// The serial slot: the row a console driver put in com's place ([`serial_row_set`]), unset
/// while com's own row answers.
static SERIAL_ROW: OnceStatic<&'static dyn CharDevice<BsdProcGlue>> = OnceStatic::new();

/// `cdevsw[maj] = pluartdev` (`pluartcnattach`'s KLUDGE), `maj` com's: once, on the boot CPU
/// in `consinit`; `false` when a driver has the slot already.
pub fn serial_row_set(row: &'static dyn CharDevice<BsdProcGlue>) -> bool {
    SERIAL_ROW.set(row).is_ok()
}

/// audio(4), `cdev_audio_init(NAUDIO,audio)`.
static AUDIO_ROW: AudioDev<BsdProcGlue> = AudioDev::NEW;
/// `/dev/console`'s row, `cdev_cn_init(1,cn)`.
static CN_ROW: CnDev<BsdProcGlue> = CnDev::NEW;
/// The controlling terminal, `cdev_ctty_init(1,ctty)`.
static CTTY_ROW: CttyDev<BsdProcGlue> = CttyDev::NEW;
/// The pseudo-terminals' slaves, `cdev_tty_init(NPTY,pts)`.
static PTS_ROW: PtsDev<BsdProcGlue> = PtsDev::NEW;
/// The pseudo-terminals' masters, `cdev_ptc_init(NPTY,ptc)`.
static PTC_ROW: PtcDev<BsdProcGlue> = PtcDev::NEW;
/// `/dev/ptm`, `cdev_ptm_init(NPTY,ptm)`.
static PTM_ROW: PtmDev<BsdProcGlue> = PtmDev::NEW;
/// sd(4), `cdev_disk_init(NSD,sd)` and `bdev_disk_init(NSD,sd)`.
static SD_ROW: SdDev<BsdProcGlue> = SdDev::NEW;
/// cd(4), `cdev_disk_init(NCD,cd)` and `bdev_disk_init(NCD,cd)`.
static CD_ROW: CdDev<BsdProcGlue> = CdDev::NEW;
/// vnd(4), `cdev_disk_init(NVND,vnd)` and `bdev_disk_init(NVND,vnd)`.
static VND_ROW: VndDev<BsdProcGlue> = VndDev::NEW;
/// rd(4), `cdev_disk_init(NRD,rd)` and `bdev_disk_init(NRD,rd)`.
static RD_ROW: RdDev<BsdProcGlue> = RdDev::NEW;
/// `/dev/diskmap`, `cdev_disk_init(1,diskmap)`.
static DISKMAP_ROW: DiskmapDev<BsdProcGlue> = DiskmapDev::NEW;
/// `/dev/klog`, `cdev_log_init(1,log)`.
static KLOG_ROW: KlogDev<BsdProcGlue> = KlogDev::NEW;
/// `/dev/fd/N`, `cdev_fd_init(1,filedesc)`.
static FILEDESC_ROW: FiledescDev<BsdProcGlue> = FiledescDev::NEW;
/// `/dev/bpf`, `cdev_bpf_init(NBPFILTER,bpf)`.
static BPF_ROW: BpfDev<BsdProcGlue> = BpfDev::NEW;
/// `/dev/random`, `cdev_random_init(1,random)`.
static RANDOM_ROW: RandomDev<BsdProcGlue> = RandomDev::NEW;
/// `/dev/pf`, `cdev_pf_init(NPF,pf)`.
static PF_ROW: PfDev<BsdProcGlue> = PfDev::NEW;
/// `/dev/bio`, `cdev_bio_init(NBIO,bio)`.
static BIO_ROW: BioDev<BsdProcGlue> = BioDev::NEW;
/// `/dev/fuse0`, `cdev_fuse_init(NFUSE,fuse)`.
#[cfg(feature = "fuse")]
static FUSE_ROW: FuseDev<BsdProcGlue> = FuseDev::NEW;
/// `/dev/ipmi`, `cdev_ipmi_init(NIPMI,ipmi)`.
static IPMI_ROW: IpmiDev<BsdProcGlue> = IpmiDev::NEW;
/// wsdisplay(4), `cdev_wsdisplay_init(NWSDISPLAY,wsdisplay)`.
static WSDISPLAY_ROW: WsdisplayDev<BsdProcGlue> = WsdisplayDev::NEW;
/// wskbd(4), `cdev_mouse_init(NWSKBD,wskbd)`.
static WSKBD_ROW: WskbdDev<BsdProcGlue> = WskbdDev::NEW;
/// wsmouse(4), `cdev_mouse_init(NWSMOUSE,wsmouse)`.
static WSMOUSE_ROW: WsmouseDev<BsdProcGlue> = WsmouseDev::NEW;
/// wsmux(4), `cdev_mouse_init(NWSMUX,wsmux)`.
static WSMUX_ROW: WsmuxDev<BsdProcGlue> = WsmuxDev::NEW;
/// usb(4), `cdev_usb_init(NUSB,usb)`.
static USB_ROW: UsbDev<BsdProcGlue> = UsbDev::NEW;
/// uhid(4), `cdev_usbdev_init(NUHID,uhid)`.
static UHID_ROW: UhidDev<BsdProcGlue> = UhidDev::NEW;
/// ugen(4), `cdev_usbdev_init(NUGEN,ugen)`.
static UGEN_ROW: UgenDev<BsdProcGlue> = UgenDev::NEW;
/// ucom(4), `cdev_tty_init(NUCOM,ucom)`.
static UCOM_ROW: UcomDev<BsdProcGlue> = UcomDev::NEW;

/// The role of character major `maj` on a machine whose native rows are this tree's: the
/// row of each driver the kernel has, by the major both machines' `conf.c` give it; every
/// other major the legacy row. A row the C counts (`NAUDIO`) is native when its count is not
/// 0. arm64's `Conf::cdev_role` and the host
/// machine's call it, so the code the host tests prove is the code arm64 runs; amd64 keeps
/// `Conf`'s default (every row legacy) until N10.
pub fn cdev_role_native(maj: u32) -> &'static dyn CharDevice<BsdProcGlue> {
    match maj {
        CONSMAJOR => &CN_ROW,
        1 => &CTTY_ROW,
        5 => &PTS_ROW,
        6 => &PTC_ROW,
        7 => &KLOG_ROW,
        SERIAL_MAJOR => match SERIAL_ROW.get() {
            Some(row) => *row,
            None => legacy_cdev(maj),
        },
        12 => &WSDISPLAY_ROW,
        13 => &SD_ROW,
        15 => &CD_ROW,
        22 => &FILEDESC_ROW,
        23 => &BPF_ROW,
        41 => &VND_ROW,
        AUDIO_MAJOR if NAUDIO > 0 => &AUDIO_ROW,
        45 => &RANDOM_ROW,
        47 => &RD_ROW,
        61 => &USB_ROW,
        62 => &UHID_ROW,
        63 => &UGEN_ROW,
        66 => &UCOM_ROW,
        67 => &WSKBD_ROW,
        68 => &WSMOUSE_ROW,
        69 => &WSMUX_ROW,
        73 => &PF_ROW,
        79 => &BIO_ROW,
        81 => &PTM_ROW,
        90 => &DISKMAP_ROW,
        #[cfg(feature = "fuse")]
        92 => &FUSE_ROW,
        96 => &IPMI_ROW,
        _ => legacy_cdev(maj),
    }
}

/// The role of block major `maj` (as [`cdev_role_native`]): the disks the kernel has, by
/// the majors both machines' `bdevsw[]` give them.
pub fn bdev_role_native(maj: u32) -> &'static dyn BlockDevice<BsdProcGlue> {
    match maj {
        4 => &SD_ROW,
        6 => &CD_ROW,
        14 => &VND_ROW,
        17 => &RD_ROW,
        _ => legacy_bdev(maj),
    }
}

/// `for (maj = 0; maj < nchrdev; maj++) if (cdevsw[maj].d_open == open) break;` for a driver
/// whose row is still legacy: the first major whose row in the switch is the table's and
/// opens with `open`, `None` when no row does (a console driver took the slot, too).
pub fn legacy_major_of(open: DevTypeOpen) -> Option<u32> {
    (0..nchrdev()).find(|&maj| {
        cdev_role(maj).row_type() == TypeId::of::<LegacyCdev>()
            && core::ptr::fn_addr_eq(cdevsw(maj).d_open, open)
    })
}

impl CharDevice<BsdProcGlue> for LegacyCdev {
    fn open(&self, dev: Dev, oflags: i32, devtype: i32, p: &Proc) -> Result<(), Errno> {
        (cdevsw(self.0).d_open)(dev, oflags, devtype, p)
    }

    fn close(&self, dev: Dev, fflag: i32, devtype: i32, p: Option<&Proc>) -> Result<(), Errno> {
        (cdevsw(self.0).d_close)(dev, fflag, devtype, p)
    }

    fn read(&self, dev: Dev, uio: &mut Uio<'_>, ioflag: i32) -> Result<(), Errno> {
        (cdevsw(self.0).d_read)(dev, uio, ioflag)
    }

    fn write(&self, dev: Dev, uio: &mut Uio<'_>, ioflag: i32) -> Result<(), Errno> {
        (cdevsw(self.0).d_write)(dev, uio, ioflag)
    }

    fn ioctl(
        &self,
        dev: Dev,
        cmd: u64,
        data: &mut [u8],
        fflag: i32,
        p: &Proc,
    ) -> Result<(), Errno> {
        (cdevsw(self.0).d_ioctl)(dev, cmd, data, fflag, p)
    }

    fn stop(&self, tp: &Tty, rw: i32) -> Result<(), Errno> {
        (cdevsw(self.0).d_stop)(tp, rw)
    }

    fn mmap(&self, dev: Dev, off: Off, prot: i32) -> Option<Paddr> {
        (cdevsw(self.0).d_mmap)(dev, off, prot)
    }

    fn kind(&self) -> DevKind {
        DevKind::of(cdevsw(self.0).d_type)
    }

    fn flags(&self) -> u32 {
        cdevsw(self.0).d_flags
    }

    /// `d_kqfilter`; a NULL slot answers `EOPNOTSUPP` (`spec_kqfilter`'s answer for it).
    fn kqfilter(&self, dev: Dev, kn: &Knote) -> Result<(), Errno> {
        match cdevsw(self.0).d_kqfilter {
            Some(f) => f(dev, kn),
            None => Err(Errno::EOPNOTSUPP),
        }
    }
}

impl BlockDevice<BsdProcGlue> for LegacyBdev {
    fn open(&self, dev: Dev, oflags: i32, devtype: i32, p: &Proc) -> Result<(), Errno> {
        (bdevsw(self.0).d_open)(dev, oflags, devtype, p)
    }

    fn close(&self, dev: Dev, fflag: i32, devtype: i32, p: Option<&Proc>) -> Result<(), Errno> {
        (bdevsw(self.0).d_close)(dev, fflag, devtype, p)
    }

    fn strategy(&self, bp: IoBuf) {
        // A driver's strategy takes the C's `struct buf *`: a lent buffer as it came, a token
        // lent (parked in its buffer) for the driver's `biodone` to take back.
        let bp = match bp {
            IoBuf::Lent(bp) => bp,
            IoBuf::Token(t) => lend(t),
        };
        (bdevsw(self.0).d_strategy)(bp);
    }

    fn ioctl(
        &self,
        dev: Dev,
        cmd: u64,
        data: &mut [u8],
        fflag: i32,
        p: &Proc,
    ) -> Result<(), Errno> {
        (bdevsw(self.0).d_ioctl)(dev, cmd, data, fflag, p)
    }

    /// `d_dump`: the C's address and length of the bytes, which the driver only reads.
    fn dump(&self, dev: Dev, blkno: Daddr, data: &[u8]) -> Result<(), Errno> {
        (bdevsw(self.0).d_dump)(dev, blkno, data.as_ptr().cast_mut(), data.len())
    }

    fn psize(&self, dev: Dev) -> Daddr {
        bdevsw(self.0).d_psize.map_or(0, |psize| psize(dev))
    }

    fn kind(&self) -> DevKind {
        DevKind::of(bdevsw(self.0).d_type)
    }
}

/// `bsd`'s device switch, `machine::conf`'s tables, as the kernel's special files call it
/// (bridges.toml `Devsw`; registered by `hal_bridges_register`): the machine's rows
/// (`Conf::cdev_role`, `Conf::bdev_role`: a native row where the machine has one, else the
/// legacy row of its table), the lengths and the memory device's rules. The entries are the
/// kernel's provided methods.
pub struct BsdDevsw;

/// The one [`BsdDevsw`].
pub static BSD_DEVSW: BsdDevsw = BsdDevsw;

impl Devsw<BsdProcGlue> for BsdDevsw {
    fn nchrdev(&self) -> u32 {
        nchrdev()
    }

    fn nblkdev(&self) -> u32 {
        nblkdev()
    }

    fn cdev(&self, maj: u32) -> &dyn CharDevice<BsdProcGlue> {
        cdev_role(maj)
    }

    fn bdev(&self, maj: u32) -> &dyn BlockDevice<BsdProcGlue> {
        bdev_role(maj)
    }

    fn chrtoblk(&self, dev: Dev) -> Dev {
        crate::kern::subr_xxx::chrtoblk(dev)
    }

    fn iskmemdev(&self, dev: Dev) -> bool {
        iskmemdev(dev)
    }

    fn iszerodev(&self, dev: Dev) -> bool {
        iszerodev(dev)
    }

    fn getnulldev(&self) -> Dev {
        getnulldev()
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use std::vec::Vec;
    use std::{assert, assert_eq};

    use core::ptr;

    use super::*;
    use crate::machine::conf::{chrtoblktbl, mem_no};
    use crate::sys::types::makedev;
    use crate::sys::unistd::{_PC_CHOWN_RESTRICTED, _PC_LINK_MAX, _PC_NAME_MAX};
    use crate::sys::vnode::{VCHR, VopsId, cdevvp, vrele};
    use kernel::dev::conf::D_CLONE;

    #[test]
    fn the_device_switch_is_machine_conf_s() {
        let sw: &dyn Devsw<BsdProcGlue> = &BSD_DEVSW;
        assert_eq!(sw.nchrdev(), nchrdev());
        assert_eq!(sw.nblkdev(), nblkdev());
        for maj in 0..nchrdev() {
            assert_eq!(sw.cdev_type(maj), cdev_role(maj).kind() as u32);
            assert_eq!(sw.cdev_flags(maj), cdev_role(maj).flags());
            if cdev_role(maj).row_type() == TypeId::of::<LegacyCdev>() {
                assert_eq!(sw.cdev_type(maj), cdevsw(maj).d_type);
                assert_eq!(sw.cdev_flags(maj), cdevsw(maj).d_flags);
            }
        }
        for maj in 0..nblkdev() {
            assert_eq!(sw.bdev_type(maj), bdev_role(maj).kind() as u32);
            if bdev_role(maj).row_type() == TypeId::of::<LegacyBdev>() {
                assert_eq!(sw.bdev_type(maj), bdevsw(maj).d_type);
            }
        }
        let mem = mem_no();
        assert!(sw.iskmemdev(makedev(mem, 0)) && sw.iskmemdev(makedev(mem, 1)));
        assert!(!sw.iskmemdev(makedev(mem, 2)));
        assert!(sw.iszerodev(makedev(mem, 12)) && !sw.iszerodev(makedev(mem, 2)));
        for (maj, _) in chrtoblktbl().iter().enumerate() {
            let dev = makedev(maj as u32, 3);
            assert_eq!(sw.chrtoblk(dev), crate::kern::subr_xxx::chrtoblk(dev));
        }
    }

    /// Every major's legacy row answers its table row's `d_type` and `d_flags`, and is the
    /// adapter's type; past every major, the empty row.
    #[test]
    fn every_major_s_legacy_row_answers_its_table_row() {
        assert!(nchrdev() as usize <= NMAJOR && nblkdev() as usize <= NMAJOR);
        for maj in 0..NMAJOR as u32 {
            let c = legacy_cdev(maj);
            assert_eq!(c.kind() as u32, cdevsw(maj).d_type, "cdevsw[{maj}].d_type");
            assert_eq!(c.flags(), cdevsw(maj).d_flags, "cdevsw[{maj}].d_flags");
            assert_eq!(c.row_type(), TypeId::of::<LegacyCdev>());
            let b = legacy_bdev(maj);
            assert_eq!(b.kind() as u32, bdevsw(maj).d_type, "bdevsw[{maj}].d_type");
            assert_eq!(b.row_type(), TypeId::of::<LegacyBdev>());
        }
        assert_eq!(
            legacy_cdev(NMAJOR as u32).row_type(),
            TypeId::of::<NotDef>()
        );
        assert_eq!(legacy_bdev(u32::MAX).row_type(), TypeId::of::<NotDef>());
    }

    /// The kernel's provided entries reach the legacy row's `fn` pointer: an empty slot
    /// answers `cdev_notdef()`'s `ENODEV` through the switch.
    #[test]
    fn the_switch_s_entries_reach_the_legacy_rows() {
        let (_g, _p) = crate::kern::vfs_subr::tests::setup();
        let p = crate::kern::proc_glue::test_thread(crate::kern::proc_glue::test_process(1));
        let sw: &dyn Devsw<BsdProcGlue> = &BSD_DEVSW;
        // The host's row 3 is empty (cdev_notdef()), every bdevsw[] row too.
        assert!(ptr::fn_addr_eq(cdevsw(3).d_ioctl, cdevsw(200).d_ioctl));
        let mut data = [0u8; 4];
        assert_eq!(
            sw.cdev_ioctl(makedev(3, 0), 0, &mut data, 0, p),
            Err(Errno::ENODEV)
        );
        assert_eq!(sw.cdev_open(makedev(3, 0), 0, 0, p), Err(Errno::ENODEV));
        assert_eq!(sw.cdev_close(makedev(3, 0), 0, 0, None), Err(Errno::ENODEV));
        assert_eq!(sw.bdev_open(makedev(1, 0), 0, 0, p), Err(Errno::ENODEV));
        assert_eq!(sw.bdev_psize(makedev(1, 0)), 0);
        for maj in 0..nchrdev() {
            assert_eq!(sw.cdev(maj).row_type(), cdev_role(maj).row_type());
        }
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
    const fn native<D: CharDevice<BsdProcGlue>>(
        maj: u32,
        init: &'static str,
        name: &'static str,
    ) -> Native {
        Native {
            maj,
            init,
            name,
            is: spec::cdev_is::<BsdProcGlue, D>,
            major_of: spec::chr_major_of::<BsdProcGlue, D>,
        }
    }

    /// Every native character row but the serial slot's, in the order of `conf.c`.
    const NATIVE: &[Native] = &[
        native::<CnDev<BsdProcGlue>>(0, "cdev_cn_init", "cn"),
        native::<CttyDev<BsdProcGlue>>(1, "cdev_ctty_init", "ctty"),
        native::<PtsDev<BsdProcGlue>>(5, "cdev_tty_init", "pts"),
        native::<PtcDev<BsdProcGlue>>(6, "cdev_ptc_init", "ptc"),
        native::<KlogDev<BsdProcGlue>>(7, "cdev_log_init", "log"),
        native::<WsdisplayDev<BsdProcGlue>>(12, "cdev_wsdisplay_init", "wsdisplay"),
        native::<SdDev<BsdProcGlue>>(13, "cdev_disk_init", "sd"),
        native::<CdDev<BsdProcGlue>>(15, "cdev_disk_init", "cd"),
        native::<FiledescDev<BsdProcGlue>>(22, "cdev_fd_init", "filedesc"),
        native::<BpfDev<BsdProcGlue>>(23, "cdev_bpf_init", "bpf"),
        native::<VndDev<BsdProcGlue>>(41, "cdev_disk_init", "vnd"),
        native::<kernel::dev::audio::AudioDev<BsdProcGlue>>(42, "cdev_audio_init", "audio"),
        native::<RandomDev<BsdProcGlue>>(45, "cdev_random_init", "random"),
        native::<RdDev<BsdProcGlue>>(47, "cdev_disk_init", "rd"),
        native::<UsbDev<BsdProcGlue>>(61, "cdev_usb_init", "usb"),
        native::<UhidDev<BsdProcGlue>>(62, "cdev_usbdev_init", "uhid"),
        native::<UgenDev<BsdProcGlue>>(63, "cdev_usbdev_init", "ugen"),
        native::<UcomDev<BsdProcGlue>>(66, "cdev_tty_init", "ucom"),
        native::<WskbdDev<BsdProcGlue>>(67, "cdev_mouse_init", "wskbd"),
        native::<WsmouseDev<BsdProcGlue>>(68, "cdev_mouse_init", "wsmouse"),
        native::<WsmuxDev<BsdProcGlue>>(69, "cdev_mouse_init", "wsmux"),
        native::<PfDev<BsdProcGlue>>(73, "cdev_pf_init", "pf"),
        native::<BioDev<BsdProcGlue>>(79, "cdev_bio_init", "bio"),
        native::<PtmDev<BsdProcGlue>>(81, "cdev_ptm_init", "ptm"),
        native::<DiskmapDev<BsdProcGlue>>(90, "cdev_disk_init", "diskmap"),
        #[cfg(feature = "fuse")]
        native::<FuseDev<BsdProcGlue>>(92, "cdev_fuse_init", "fuse"),
        native::<IpmiDev<BsdProcGlue>>(96, "cdev_ipmi_init", "ipmi"),
    ];

    fn macro_of(init: &str) -> &'static Macro {
        MACROS.iter().find(|m| m.0 == init).unwrap()
    }

    /// `EVFILT_READ` asked of `row` for `dev` on a knote of `p`.
    fn kqfilter_of(row: &dyn CharDevice<BsdProcGlue>, dev: Dev, p: &Proc) -> Result<(), Errno> {
        use crate::kern::kern_event::tests::{owned_knote, owned_knote_drop};
        let (kq, h) = owned_knote(p);
        h.kn().kn_filter().set(crate::sys::event::EVFILT_READ);
        let r = row.kqfilter(dev, h.kn());
        if r.is_ok()
            && let Some(detach) = h.kn().fop().f_detach
        {
            detach(h.kn());
        }
        owned_knote_drop(p, kq, h);
        r
    }

    /// `d_read` or `d_write` of `row` with no byte to move, without blocking.
    fn rw_of(
        row: &dyn CharDevice<BsdProcGlue>,
        dev: Dev,
        rw: crate::sys::uio::UioRw,
    ) -> Result<(), Errno> {
        use crate::sys::uio::{UioRw, UioSeg};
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
            row.write(dev, &mut uio, crate::sys::vnode::IO_NDELAY)
        } else {
            row.read(dev, &mut uio, crate::sys::vnode::IO_NDELAY)
        }
    }

    /// `row` against its macro: `d_type`, `d_flags`, every entry the macro leaves out
    /// (`ENODEV`, no tty, no mapping), every `nullop` (`Ok`) and the kinds of `d_kqfilter` that
    /// need no driver (a tty's: `ENXIO` for a unit without one). The entries the macro names
    /// are `every_named_entry_is_the_drivers`'s.
    fn row_is_its_macro_s(row: &dyn CharDevice<BsdProcGlue>, maj: u32, m: &Macro, p: &Proc) {
        use crate::sys::uio::UioRw;
        let &(init, members, nullop, kind, flags, kq) = m;
        let dev = makedev(maj, 1000);
        assert_eq!(row.kind(), kind, "{init} {maj}: d_type");
        assert_eq!(row.flags(), flags, "{init} {maj}: d_flags");
        assert_ne!(row.row_type(), TypeId::of::<LegacyCdev>(), "{init} {maj}");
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
        let tp = crate::kern::tty::ttymalloc(0);
        if out('s') {
            assert_eq!(row.stop(tp, 0), no, "{init} {maj}: d_stop");
        } else if nullop.contains('s') {
            assert_eq!(row.stop(tp, 0), Ok(()), "{init} {maj}: d_stop");
        }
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
        let (_g, p) = crate::kern::vfs_subr::tests::setup();
        for n in NATIVE {
            row_is_its_macro_s(cdev_role(n.maj), n.maj, macro_of(n.init), p);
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

    /// The current thread while it lives (physio(9) asks for one), none after.
    struct Curproc;

    impl Curproc {
        fn set(p: &'static Proc) -> Curproc {
            use crate::machine::{Machine, cpu::Cpu};
            Machine::set_curproc(Machine::curcpu(), Some(p));
            Curproc
        }
    }

    impl Drop for Curproc {
        fn drop(&mut self) {
            use crate::machine::{Machine, cpu::Cpu};
            Machine::set_curproc(Machine::curcpu(), None);
        }
    }

    /// The console forwarding to `dev` while it lives.
    struct Console(Dev);

    impl Console {
        fn forward_to(dev: Dev) -> Console {
            let cons = kernel::dev::cons::cn_tab().unwrap();
            let old = cons.cn_dev.get();
            cons.cn_dev.set(dev);
            Console(old)
        }
    }

    impl Drop for Console {
        fn drop(&mut self) {
            kernel::dev::cons::cn_tab().unwrap().cn_dev.set(self.0);
        }
    }

    /// `d_kqfilter` of `row` for `filter`: the answer and the filter operations the knote
    /// was given (their address).
    fn filter_of(
        row: &dyn CharDevice<BsdProcGlue>,
        dev: Dev,
        filter: i16,
        p: &Proc,
    ) -> (Result<(), Errno>, usize) {
        use crate::kern::kern_event::tests::{owned_knote, owned_knote_drop};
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
        // log (kern/subr_log.c).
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
    /// - fuse `r`, `w`: `kernel::fs::fuse::fuse_device` (feature `fuse`),
    ///   `read_needs_a_mount_and_honours_ndelay`;
    /// - pluart `r`, `w`, `i`, `t`: `kernel::dev::ic::pluart`,
    ///   `the_row_answers_a_counted_tty_and_the_console_finds_its_major`;
    /// - pts and ptc `t`: `kernel::tty::pty`, `each_side_s_row_names_its_side`;
    /// - ucom `t`: `kernel::dev::usb::ucom`, `the_row_answers_the_ports_tty`;
    /// - wsdisplay `t`, `m`: `kernel::dev::wscons::wsdisplay`,
    ///   `the_row_answers_the_screens_tty_and_maps`.
    const ASKED_ELSEWHERE: &[(u32, char)] = &[(92, 'r'), (92, 'w'), (8, 'r'), (8, 'w'), (8, 'i')];

    /// (b) Every entry a row's macro names is the driver's and not the trait's default.
    #[test]
    fn every_named_entry_is_the_drivers() {
        use crate::sys::event::{EVFILT_READ, EVFILT_WRITE};
        use crate::sys::uio::UioRw;
        use kernel::dev::ic::pluart::PluartRow;
        static ROW: PluartRow<BsdProcGlue> = PluartRow::NEW;
        let (_g, p) = crate::kern::vfs_subr::tests::setup();
        let _user = Curproc::set(p);
        let _console = Console::forward_to(makedev(5, 1000));
        // The disks' physio(9) takes a buffer header: a cache of this test's memory.
        kernel::fs::bio::bio_test_reset();
        kernel::fs::bufq::bufq_test_reset();
        crate::sys::buf::bufinit();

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
        let (_, seltrue) = filter_of(cdev_role(13), makedev(13, 1000), EVFILT_READ, p);
        let tp = crate::kern::tty::ttymalloc(0);
        for &(maj, c, flag, want) in NAMED {
            if maj == 92 && !cfg!(feature = "fuse") {
                continue;
            }
            let row: &dyn CharDevice<BsdProcGlue> = if maj == SERIAL_MAJOR {
                &ROW
            } else {
                cdev_role(maj)
            };
            let dev = makedev(maj, 1000);
            let mode = crate::sys::stat::S_IFCHR as i32;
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
    }

    /// (c) A driver's type is found on its major and on no other, and every major that
    /// answers a native row is in the table of these tests (the serial slot apart: its test
    /// fills it, once in the process).
    #[test]
    fn each_native_row_is_on_its_major_alone() {
        let (_g, _p) = crate::kern::vfs_subr::tests::setup();
        for n in NATIVE {
            let on: Vec<u32> = (0..NMAJOR as u32).filter(|&maj| (n.is)(maj)).collect();
            assert_eq!(on, [n.maj], "{}", n.name);
            assert_eq!((n.major_of)(), Some(n.maj), "{}", n.name);
        }
        let routed: Vec<u32> = (0..NMAJOR as u32)
            .filter(|&maj| maj != SERIAL_MAJOR)
            .filter(|&maj| cdev_role(maj).row_type() != TypeId::of::<LegacyCdev>())
            .collect();
        let named: Vec<u32> = NATIVE.iter().map(|n| n.maj).collect();
        assert_eq!(routed, named);
        // the legacy rows are no driver's, even the table's own row 42
        assert!(!spec::cdev_is::<BsdProcGlue, LegacyCdev>(42));
        assert_eq!(legacy_cdev(42).row_type(), TypeId::of::<LegacyCdev>());
    }

    /// `ptmattach` finds the slaves' major by their row's type: 5, the host's and the
    /// machines'.
    #[test]
    fn ptmattach_finds_the_slaves_major() {
        let (_g, _p) = crate::kern::vfs_subr::tests::setup();
        kernel::tty::pty::ptyattach::<BsdProcGlue>(1);
        assert_eq!(kernel::tty::pty::pts_major::<BsdProcGlue>(), 5);
    }

    /// The disks' block majors (`bdevsw[]` of both machines' `conf.c`), with their character
    /// majors.
    const DISKS: [(u32, u32); 4] = [(4, 13), (6, 15), (14, 41), (17, 47)];

    /// The block rows: a disk's is its driver's type, the one of its character row, and
    /// answers as its driver does for a unit that is not there; every other major is the
    /// legacy row.
    #[test]
    fn the_disks_block_rows_are_their_character_rows_drivers() {
        let (_g, p) = crate::kern::vfs_subr::tests::setup();
        // The buffers of d_strategy's step: a cache of this test's memory.
        kernel::fs::bio::bio_test_reset();
        kernel::fs::bufq::bufq_test_reset();
        crate::sys::buf::bufinit();
        for maj in 0..NMAJOR as u32 {
            let row = bdev_role(maj);
            let Some(&(_, cmaj)) = DISKS.iter().find(|d| d.0 == maj) else {
                assert_eq!(row.row_type(), TypeId::of::<LegacyBdev>(), "{maj}");
                continue;
            };
            assert_eq!(row.row_type(), cdev_role(cmaj).row_type(), "{maj}");
            // Unit 62: past every driver's units.
            let dev = makedev(maj, 1000);
            let ask = |row: &dyn BlockDevice<BsdProcGlue>| {
                (
                    row.kind(),
                    row.open(dev, 0, crate::sys::stat::S_IFBLK as i32, p),
                    row.ioctl(dev, 0, &mut [0u8; 256], 0, p),
                    row.dump(dev, 0, &[]),
                    row.psize(dev),
                    row.close(dev, 0, crate::sys::stat::S_IFBLK as i32, Some(p)),
                )
            };
            let want = (
                DevKind::Disk,
                Err(Errno::ENXIO),
                Err(Errno::ENXIO),
                Err(Errno::ENXIO),
                -1,
                Err(Errno::ENXIO),
            );
            assert_eq!(ask(row), want, "{maj}");
            assert_eq!(row.kind(), DevKind::Disk);
            // d_strategy: ENXIO in the buffer, which comes back done, whether its owner's
            // token or the buffer itself is given.
            for lent in [false, true] {
                let bp = crate::sys::buf::geteblk(512);
                bp.set_dev(dev);
                bp.set_blkno(0);
                bp.set_bcount(512);
                bp.set(crate::sys::buf::B_READ | crate::sys::buf::B_RAW);
                row.strategy(if lent {
                    IoBuf::Lent(bp)
                } else {
                    IoBuf::Token(crate::sys::buf::token_of(bp))
                });
                assert_eq!(crate::sys::buf::biowait(bp), Err(Errno::ENXIO), "{maj}");
                crate::sys::buf::brelse(bp);
            }
        }
    }

    /// The serial slot (`cdevsw[maj] = pluartdev`): com's row answers its major until a
    /// console driver takes the slot; then the driver's does, com is on no major (the C's
    /// loops for `comopen` run off the table), and a second driver is refused.
    #[test]
    fn the_serial_slot_is_com_s_until_a_console_takes_it() {
        use crate::dev::ic::com::comopen;
        use kernel::dev::ic::pluart::PluartRow;
        static ROW: PluartRow<BsdProcGlue> = PluartRow::NEW;
        let (_g, p) = crate::kern::vfs_subr::tests::setup();
        type Pluart = PluartRow<BsdProcGlue>;
        // No other test takes the slot, and this one runs once in the process.
        assert_eq!(legacy_major_of(comopen), Some(SERIAL_MAJOR));
        assert_eq!(spec::chr_major_of::<BsdProcGlue, Pluart>(), None);
        assert_eq!(
            cdev_role(SERIAL_MAJOR).row_type(),
            TypeId::of::<LegacyCdev>()
        );
        assert!(serial_row_set(&ROW));
        assert!(spec::cdev_is::<BsdProcGlue, Pluart>(SERIAL_MAJOR));
        assert_eq!(
            spec::chr_major_of::<BsdProcGlue, Pluart>(),
            Some(SERIAL_MAJOR)
        );
        assert_eq!(legacy_major_of(comopen), None);
        assert!(!serial_row_set(&CN_ROW));
        assert!(spec::cdev_is::<BsdProcGlue, Pluart>(SERIAL_MAJOR));
        row_is_its_macro_s(
            cdev_role(SERIAL_MAJOR),
            SERIAL_MAJOR,
            macro_of("cdev_tty_init"),
            p,
        );
    }

    /// The table of these tests against the C: each native row's line in both machines'
    /// `conf.c` (`cdev_xxx_init(count,name), /* maj: .. */`) has its macro, its driver's name
    /// and its major.
    #[test]
    #[ignore = "reads the C reference ($OPENBSD_SRC)"]
    fn the_native_rows_are_conf_c_s() {
        use std::string::String;
        let src = std::env::var("OPENBSD_SRC").unwrap();
        for arch in ["arm64", "amd64"] {
            let path = std::format!("{src}/sys/arch/{arch}/{arch}/conf.c");
            let text = std::fs::read_to_string(&path).unwrap();
            for n in NATIVE {
                let at = std::format!("/* {}:", n.maj);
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
                    std::panic!("{path}: {} lines for major {}", lines.len(), n.maj);
                };
                assert!(
                    line.starts_with(&std::format!("{}(", n.init))
                        && line.contains(&std::format!(",{})", n.name)),
                    "{path}: {line}: not {}(.., {})",
                    n.init,
                    n.name
                );
            }
        }
    }

    #[test]
    fn the_spec_shims_answer_as_the_kernel_s_special_files() {
        let (_g, _p) = crate::kern::vfs_subr::tests::setup();
        // A device vnode, the kernel's spec_vops.
        let vp = cdevvp(makedev(2, 2)).unwrap().unwrap();
        assert_eq!(vp.ops_id(), VopsId::SPEC);
        assert_eq!(vp.vtype(), VCHR);
        for (name, want) in [(_PC_LINK_MAX, Ok(())), (_PC_CHOWN_RESTRICTED, Ok(()))] {
            let mut rv = 0;
            assert_eq!(
                spec_pathconf(&mut VopPathconfArgs {
                    a_vp: vp,
                    a_name: name,
                    a_retval: &mut rv,
                }),
                want
            );
            let mut krv = 0;
            assert_eq!(spec::spec_pathconf(name, &mut krv), want);
            assert_eq!(rv, krv);
        }
        let mut rv = 0;
        assert_eq!(
            spec_pathconf(&mut VopPathconfArgs {
                a_vp: vp,
                a_name: _PC_NAME_MAX,
                a_retval: &mut rv,
            }),
            Err(Errno::EINVAL)
        );
        assert_eq!(spec_print(&mut VopPrintArgs { a_vp: vp }), Ok(()));
        // A character device's fsync has nothing to flush.
        let p = crate::kern::proc_glue::test_thread(crate::kern::proc_glue::test_process(1));
        assert_eq!(
            spec_fsync(&mut VopFsyncArgs {
                a_vp: vp,
                a_cred: kernel::fs::vops::Cred::NOCRED,
                a_waitfor: 0,
                a_p: p,
            }),
            Ok(())
        );
        let _ = vrele(vp);
    }

    // pledge(2)'s ioctls that ask what device a node is (`kernel::proc::pledge::pledge_ioctl`
    // over this switch's rows; carried from `bsd`'s `kern_pledge.rs` at N8.9c). Every thread
    // here also has "error", so a violation answers `ENOSYS` instead of the `SIGABRT`.

    use core::sync::atomic::Ordering;

    use crate::sys::file::DTYPE_VNODE;
    use crate::sys::proc::PS_PLEDGE;
    use crate::sys::vnode::{VBLK, VNOPS, bdevvp};
    use kernel::proc::pledge::pledge_ioctl;
    use kernel::tty::PTMGET;
    use kernel::tty::termios::TIOCUCNTL;
    use sysdefs::dev::audioio::{
        AUDIO_GETDEV, AUDIO_GETPAR, AUDIO_GETPOS, AUDIO_MIXER_DEVINFO, AUDIO_MIXER_READ,
        AUDIO_MIXER_WRITE, AUDIO_SETPAR, AUDIO_START, AUDIO_STOP,
    };
    use sysdefs::dev::biovar::BIOCDISK;
    use sysdefs::dev::dkio::{DIOCGDINFO, DIOCGPDINFO, DIOCMAP, DIOCRLDINFO, DIOCWDINFO};
    use sysdefs::net::bpf::BIOCGSTATS;
    use sysdefs::net::pfvar::{DIOCNATLOOK, DIOCXCOMMIT};
    use sysdefs::proc::pledge::{
        PLEDGE_AUDIO, PLEDGE_BPF, PLEDGE_DISKLABEL, PLEDGE_ERROR, PLEDGE_PF, PLEDGE_RPATH,
        PLEDGE_STDIO, PLEDGE_TTY, PLEDGE_WPATH,
    };

    /// A thread of a process pledged to `promises` (plus "error").
    fn pledged(promises: u64) -> &'static Proc {
        let pr = crate::kern::proc_glue::test_process(1);
        let p = crate::kern::proc_glue::test_thread(pr);
        pr.set_main_static(hal::ds::pin::pin_static(p));
        pr.ps_flags.fetch_or(PS_PLEDGE, Ordering::Relaxed);
        pr.ps_pledge
            .store(promises | PLEDGE_ERROR, Ordering::Relaxed);
        p.p_pledge.set(Some(promises | PLEDGE_ERROR));
        p
    }

    /// `/dev`'s node of `dev`, open: a vnode file of `p`.
    fn device_file(p: &'static Proc, dev: Dev) -> crate::sys::file::FileRef {
        let vp = cdevvp(dev).unwrap().unwrap();
        assert_eq!(vp.vtype(), VCHR);
        let fp = crate::kern::kern_descrip::fnew(p).unwrap();
        fp.install(
            DTYPE_VNODE,
            &VNOPS,
            crate::kern::kern_descrip::BsdFileData::vnode(vp),
        );
        fp
    }

    /// The ptc arm (N8.8b: `d_open == ptcopen` made the type test for `PtcDev`): vmd's
    /// `TIOCUCNTL` is allowed with "tty rpath wpath" on a pty master's node only, never on the
    /// slave's or `/dev/null`'s, and never without the three promises.
    #[test]
    fn the_ptc_arm_allows_a_master_s_node_only() {
        let (_g, _p) = crate::kern::vfs_subr::tests::setup();
        let vmd = pledged(PLEDGE_STDIO | PLEDGE_TTY | PLEDGE_RPATH | PLEDGE_WPATH);
        drop(vmd.set_cred(kernel::proc::cred::crget()));
        let ptc = device_file(vmd, makedev(6, 0));
        let pts = device_file(vmd, makedev(5, 0));
        let null = device_file(vmd, getnulldev());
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
        let (_g, _p) = crate::kern::vfs_subr::tests::setup();
        let tcpdump = pledged(PLEDGE_STDIO | PLEDGE_BPF);
        drop(tcpdump.set_cred(kernel::proc::cred::crget()));
        let bpf = device_file(tcpdump, makedev(23, 0));
        let pts = device_file(tcpdump, makedev(5, 0));
        let null = device_file(tcpdump, getnulldev());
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
        let (_g, _p) = crate::kern::vfs_subr::tests::setup();
        let proxy = pledged(PLEDGE_STDIO | PLEDGE_PF);
        drop(proxy.set_cred(kernel::proc::cred::crget()));
        let pf = device_file(proxy, makedev(73, 0));
        let clone = device_file(proxy, makedev(73, 1 << CLONE_SHIFT));
        let bpf = device_file(proxy, makedev(23, 0));
        let null = device_file(proxy, getnulldev());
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
        let (_g, _p) = crate::kern::vfs_subr::tests::setup();
        let disklabel = pledged(PLEDGE_STDIO | PLEDGE_DISKLABEL);
        drop(disklabel.set_cred(kernel::proc::cred::crget()));
        let diskmap = device_file(disklabel, makedev(90, 0));
        let sd = device_file(disklabel, makedev(13, 0));
        let null = device_file(disklabel, getnulldev());
        let pts = device_file(disklabel, makedev(5, 0));
        let vp = bdevvp(makedev(4, 0)).unwrap().unwrap();
        assert_eq!(vp.vtype(), VBLK);
        let block = crate::kern::kern_descrip::fnew(disklabel).unwrap();
        block.install(
            DTYPE_VNODE,
            &VNOPS,
            crate::kern::kern_descrip::BsdFileData::vnode(vp),
        );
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
        let (_g, _p) = crate::kern::vfs_subr::tests::setup();
        let sshd = pledged(PLEDGE_STDIO | PLEDGE_TTY | PLEDGE_RPATH | PLEDGE_WPATH);
        drop(sshd.set_cred(kernel::proc::cred::crget()));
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
        let (_g, _p) = crate::kern::vfs_subr::tests::setup();
        let audio = pledged(PLEDGE_STDIO | PLEDGE_AUDIO);
        drop(audio.set_cred(kernel::proc::cred::crget()));
        let snd = device_file(audio, makedev(42, 0));
        let null = device_file(audio, getnulldev());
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
