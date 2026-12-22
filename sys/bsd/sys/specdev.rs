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
use kernel::dev::conf::{BlockDevice, CharDevice, DevKind, NotDef};
use kernel::fs::spec::{self, Devsw};
use kernel::fs::vops::IoBuf;
use kernel::tty::TtyRef;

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
/// no role yet: each entry is the old `fn` pointer, read from the machine's table at each call
/// (a console driver may rewrite the slot at boot, `cdevsw_set`), with `BsdDevsw`'s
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

/// The role of character major `maj` on a machine whose native rows are this tree's
/// (N8.8a): audio(4)'s ([`AUDIO_MAJOR`], when `NAUDIO > 0`, the C's count) is the kernel's
/// `AUDIO_ROW`, every other the legacy row. arm64's `Conf::cdev_role` and the host
/// machine's call it, so the code the host tests prove is the code arm64 runs; amd64 keeps
/// `Conf`'s default (every row legacy) until N10. N8.8b adds the other shims' rows.
pub fn cdev_role_native(maj: u32) -> &'static dyn CharDevice<BsdProcGlue> {
    match maj {
        AUDIO_MAJOR if crate::dev::audio::NAUDIO > 0 => &crate::dev::audio::AUDIO_ROW,
        _ => legacy_cdev(maj),
    }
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

    /// The row whose `d_open` is the driver's (by address, as the C's loops and LZ's
    /// `BsdCons::attached_unit` compared), for the drivers whose row is still legacy:
    /// pluart(4), the console's KLUDGE row, and the wscons devices' rows (N7.9b5), which the
    /// kernel's wsdisplay, wskbd and wsmouse name, uhid's (N7.10b), whose detach revokes its
    /// nodes, and ucom's and ugen's (N7.10e), whose detaches revoke their nodes. audio(4)'s
    /// row is native since N8.8a, found by its type (`kernel::fs::spec::chr_major_of`).
    fn chr_major(&self, name: &'static [u8]) -> Option<u32> {
        let open: DevTypeOpen = match name {
            b"pluart" => crate::dev::ic::pluart::pluartopen,
            b"wsdisplay" => crate::dev::wscons::wsdisplay::wsdisplayopen,
            b"wskbd" => crate::dev::wscons::wskbd::wskbdopen,
            b"wsmouse" => crate::dev::wscons::wsmouse::wsmouseopen,
            b"sd" => crate::scsi::sd::sdopen,
            b"cd" => crate::scsi::cd::cdopen,
            b"uhid" => crate::dev::usb::uhid::uhidopen,
            b"ucom" => crate::dev::usb::ucom::ucomopen,
            b"ugen" => crate::dev::usb::ugen::ugenopen,
            _ => return None,
        };
        (0..nchrdev()).find(|&maj| core::ptr::fn_addr_eq(cdevsw(maj).d_open, open))
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use std::vec::Vec;
    use std::{assert, assert_eq};

    use core::any::TypeId;
    use core::ptr;

    use super::*;
    use crate::machine::conf::{chrtoblktbl, mem_no};
    use crate::sys::types::makedev;
    use crate::sys::unistd::{_PC_CHOWN_RESTRICTED, _PC_LINK_MAX, _PC_NAME_MAX};
    use crate::sys::vnode::{VCHR, VopsId, cdevvp, vrele};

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
