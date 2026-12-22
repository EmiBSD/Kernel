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

use crate::kern::proc_glue::BsdProcGlue;
use crate::machine::conf::{
    bdev_role, bdevsw, cdev_role, cdevsw, iskmemdev, iszerodev, nblkdev, nchrdev,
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
use hal::mem::pool::PoolArc;
use hal::sync::once::OnceStatic;
use kernel::base::log::KlogDev;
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
use kernel::tty::TtyRef;
use kernel::tty::pty::{PtcDev, PtmDev, PtsDev};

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

/// `/dev/console`'s row, `cdev_cn_init(1,cn)`.
static CN_ROW: CnDev<BsdProcGlue> = CnDev::NEW;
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
        AUDIO_MAJOR if crate::dev::audio::NAUDIO > 0 => &crate::dev::audio::AUDIO_ROW,
        45 => &RANDOM_ROW,
        47 => &RD_ROW,
        61 => &USB_ROW,
        62 => &UHID_ROW,
        63 => &UGEN_ROW,
        66 => &UCOM_ROW,
        67 => &WSKBD_ROW,
        68 => &WSMOUSE_ROW,
        69 => &WSMUX_ROW,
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

    /// `d_tty`: the legacy function's tty, counted (`PoolArc::from_ref` of the pool item the
    /// tty lives in; a count the function leaked stays its own, docs/SCAFFOLDING.md). A tty
    /// with no pool home answers `None` where the C returns it; no caller asks a row for its
    /// tty yet (N8.8b gives this entry a caller, with such ttys handled, or removes it).
    fn tty(&self, dev: Dev) -> Option<TtyRef<BsdProcGlue>> {
        cdevsw(self.0)
            .d_tty
            .and_then(|f| f(dev))
            .and_then(PoolArc::from_ref)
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

    /// The name search of the drivers whose row was legacy (N7.9b1); every one of them is
    /// native since N8.8b and finds its major by its row's type
    /// (`kernel::fs::spec::chr_major_of`), so no name is known (the method goes with the
    /// legacy thunks).
    fn chr_major(&self, _name: &'static [u8]) -> Option<u32> {
        None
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
            assert_eq!(sw.cdev_type(maj), cdevsw(maj).d_type);
            assert_eq!(sw.cdev_flags(maj), cdevsw(maj).d_flags);
        }
        for maj in 0..nblkdev() {
            assert_eq!(sw.bdev_type(maj), bdevsw(maj).d_type);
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

    /// N8.8a's exit 3: on every major, past the table too, the kernel's type test for
    /// audio(4)'s row (`spec::cdev_is`, pledge's audio arm) agrees with the C's address
    /// compare of the table row's `d_open` with `audioopen`, and one major is audio's: the
    /// machine's roles route its table's audio row, and no other, to the kernel's.
    #[test]
    fn the_type_test_agrees_with_the_address_compare() {
        use crate::dev::audio::audioopen;
        use kernel::dev::audio::AudioDev;
        let (_g, _p) = crate::kern::vfs_subr::tests::setup();
        let mut audio = Vec::new();
        for maj in 0..NMAJOR as u32 {
            let by_type = spec::cdev_is::<BsdProcGlue, AudioDev<BsdProcGlue>>(maj);
            let by_addr = ptr::fn_addr_eq(cdevsw(maj).d_open, audioopen as DevTypeOpen);
            assert_eq!(by_type, by_addr, "cdevsw[{maj}]");
            if by_type {
                audio.push(maj);
            }
        }
        assert_eq!(audio, [AUDIO_MAJOR]);
        assert_eq!(
            spec::chr_major_of::<BsdProcGlue, AudioDev<BsdProcGlue>>(),
            Some(AUDIO_MAJOR)
        );
        // the legacy rows are not audio(4)'s, even the table's own row 42
        assert!(!spec::cdev_is::<BsdProcGlue, LegacyCdev>(42));
        assert_eq!(legacy_cdev(42).row_type(), TypeId::of::<LegacyCdev>());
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
    /// need no driver (a tty's: `ENXIO` for a unit without one). An entry the macro names is
    /// the driver's own tests' business, except that it is there: test (b) below.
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

    /// The current thread while it lives (physio(9) asks for one), none after: a test that
    /// fails leaves none behind either.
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

    /// What every entry of `row` answers for a unit that is not there, in the order a user
    /// meets them: open, read, write, an unknown ioctl, kqueue, the tty, the mapping, close.
    fn answers(row: &dyn CharDevice<BsdProcGlue>, dev: Dev, p: &Proc) -> Vec<std::string::String> {
        use crate::sys::fcntl::{FNONBLOCK, FREAD, FWRITE};
        use crate::sys::uio::UioRw;
        use std::format;
        let flags = FREAD | FWRITE | FNONBLOCK;
        let mode = crate::sys::stat::S_IFCHR as i32;
        let mut v = Vec::new();
        v.push(format!("open {:?}", row.open(dev, flags, mode, p)));
        v.push(format!("read {:?}", rw_of(row, dev, UioRw::UIO_READ)));
        v.push(format!("write {:?}", rw_of(row, dev, UioRw::UIO_WRITE)));
        let mut data = [0u8; 256];
        v.push(format!(
            "ioctl {:?}",
            row.ioctl(dev, 0, &mut data, flags, p)
        ));
        v.push(format!("kqfilter {:?}", kqfilter_of(row, dev, p)));
        v.push(format!("tty {}", row.tty(dev).is_some()));
        v.push(format!("mmap {:?}", row.mmap(dev, 0, 0)));
        v.push(format!("close {:?}", row.close(dev, flags, mode, Some(p))));
        v
    }

    /// (b) While the table keeps the drivers' `fn` pointers (N8.8b's last commit drops them),
    /// each native row and the table's row of its major agree entry by entry, for a unit
    /// that is not there (minor 1000: past every driver's units).
    #[test]
    fn the_native_rows_agree_with_the_table_s() {
        let (_g, p) = crate::kern::vfs_subr::tests::setup();
        let _user = Curproc::set(p);
        // The disks' physio(9) takes a buffer header: a cache of this test's memory.
        kernel::fs::bio::bio_test_reset();
        kernel::fs::bufq::bufq_test_reset();
        crate::sys::buf::bufinit();
        for n in NATIVE {
            let dev = makedev(n.maj, 1000);
            let (role, table) = (cdev_role(n.maj), legacy_cdev(n.maj));
            assert_ne!(
                cdevsw(n.maj).d_type
                    + cdevsw(n.maj).d_flags
                    + u32::from(!ptr::fn_addr_eq(cdevsw(n.maj).d_open, cdevsw(200).d_open)),
                0,
                "{} is not in the host's table",
                n.name
            );
            assert_eq!(role.kind(), table.kind(), "{}", n.name);
            assert_eq!(role.flags(), table.flags(), "{}", n.name);
            let want = answers(table, dev, p);
            assert_eq!(answers(role, dev, p), want, "{}", n.name);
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
    }

    /// The disks' block majors (`bdevsw[]` of both machines' `conf.c`), with their character
    /// majors.
    const DISKS: [(u32, u32); 4] = [(4, 13), (6, 15), (14, 41), (17, 47)];

    /// The block rows: a disk's is its driver's type, the one of its character row, and
    /// answers as the table's does for a unit that is not there; every other major is the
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
            assert!(ptr::fn_addr_eq(bdevsw(maj).d_open, cdevsw(cmaj).d_open));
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
            assert_eq!(ask(row), ask(legacy_bdev(maj)), "{maj}");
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
                let lines: Vec<String> = text
                    .lines()
                    .filter(|l| l.contains(&at) && l.trim_start().starts_with("cdev_"))
                    .map(|l| l.chars().filter(|c| !c.is_whitespace()).collect())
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
                a_cred: crate::sys::ucred::NOCRED,
                a_waitfor: 0,
                a_p: p,
            }),
            Ok(())
        );
        let _ = vrele(vp);
    }
}
/* </TESTS> */
