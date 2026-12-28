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

/*
 * Copyright (c) 1989, 1993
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
 *	@(#)spec_vnops.c	8.8 (Berkeley) 11/21/94
 */
/*
 * Copyright (c) 2006 Pedro Martelletto <pedro@ambientworks.net>
 * Copyright (c) 2006 Thordur Bjornsson <thib@openbsd.org>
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
 * Copyright (c) 1982, 1986, 1991, 1993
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
 *	@(#)subr_xxx.c	8.1 (Berkeley) 6/10/93
 */
/* </LICENSES> */

/* <CODE> */
//! Special files: the information kept about a device vnode (`struct specinfo`,
//! `<sys/specdev.h>`), the hash of device vnodes (`speclisth`), and their operations
//! (`spec_vops`, `spec_vnops.c`), which pass open, close, read, write and ioctl to the
//! device's driver through the device switch and clone `D_CLONE` character devices.
//!
//! Upstream: sys/sys/specdev.h @ 3ce1f3f79392
//! Upstream: sys/kern/spec_vnops.c @ 3ce1f3f79392
//! Upstream: sys/kern/subr_xxx.c @ 3ce1f3f79392
//! LZ: sys/sys/specdev.rs@3c62ede68802
//! LZ: sys/kern/spec_vnops.rs@3c62ede68802
//! LZ: sys/kern/subr_xxx.rs@e8249449d905
//!
//! ## Deviations
//! - The block size of a block device's reads and writes comes from its disk label, as in the
//!   C, by `DIOCGDINFO` through the switch's `d_ioctl` ([`spec_bsize`]), where the C asks
//!   `DIOCGPART` for the address of the partition in the driver's label: the same label, the
//!   same tests of the driver and one ioctl a call, but the label's 404 bytes are copied, and
//!   no address is followed. A block size over `MAXBSIZE`, which a crafted label can name, is
//!   none (OPENBSD_BUGS, row 1240).
//! - `spec_close` counts a terminal's references without those of the `/dev/tty` calls at work
//!   on it (`vcount_less_ctty`, N8.8c): the C's calls hold none (OPENBSD_BUGS 610), and what
//!   the close does is what the C's does.
//! - A block device is read and written up to its end, and through whatever pieces of the
//!   block the cache holds ([`spec_reach`]): the C takes `bsize` bytes of a buffer that may be
//!   shorter (OPENBSD_BUGS, row 1077).
//!
//! ## Redesign
//! - `struct specinfo`, `malloc(M_VNODE)`ed by `checkalias` and freed by `vgonel`, reached
//!   through `v_specinfo` -> [`Specinfo<G>`] owned by its vnode (`v_un`'s `MBox`, freed when
//!   `vgonel` takes it back); its words atomics and links, the advisory locks (`si_lockf`,
//!   `bsd`'s `lockf` until N5.3) the vnode's glue member. `si_hashchain` is the bucket's
//!   number. The clone bitmap a device's aliases share (`si_ci.ci_bitmap`, freed once by the
//!   last alias in the C's protocol) is a counted pool item, "clonemap" (D-N5.2-3, the
//!   user's: `vmstat -m` gains the row, `M_VNODE` loses the 128 bytes), dropped by the last
//!   alias that holds it; its bits are atomics, set and cleared under the kernel lock as the
//!   C's `setbit`/`clrbit`.
//! - `spec_open_clone`'s `struct cloneinfo` in the parent's `v_data` (`M_TEMP`, read back
//!   and freed by `vn_open`) -> the clone recorded in the parent's specinfo
//!   ([`clone_restore`] takes it back): the parent's node word is never overwritten, so
//!   nothing between the two can read a cloneinfo as a node. The allocation that no longer
//!   goes through `malloc(9)` is `spec_open_clone`'s `malloc(sizeof(struct cloneinfo),
//!   M_TEMP, M_WAITOK)` with `vn_open`'s `free(cip, M_TEMP, sizeof(*cip))`: one 16-byte
//!   `M_TEMP` malloc and free per open of a `D_CLONE` device; what replaces it is the
//!   specinfo's `clone` link, one word of the parent's specinfo (`M_VNODE`, allocated once
//!   per device vnode by `checkalias`, not per open). So `vmstat -m`'s `temp` row counts one
//!   request fewer per clone open (`ks_calls`; its in-use and memory figures are the same
//!   after the open, the C's block being freed within it): the user accepted it on
//!   2026-10-29, beside D-N5.2-2's recycled mounts and D-N5.2-3's "clonemap" row; nothing
//!   else userland sees changes.
//! - The device switch is data, [`DevSwitch<G>`] (N9.1), as the C's `conf.c` has it: the two
//!   arrays, `chrtoblktbl[]` and `mem_no`, handed over once by the machine
//!   ([`register_devsw`]) and held by value in the VFS tables. Until then it was the trait
//!   `Devsw<G>`, a bridge, because the arrays were `bsd`'s; its methods keep their names here.
//!   A buffer passes to the driver's strategy as it came ([`IoBuf`]). A row is a value of the
//!   roles `CharDevice<G>` and `BlockDevice<G>` (`kernel::dev::conf`, N8.8a). A row's identity
//!   is its type: `cdev_is::<G, D>(maj)` asks pledge(2)'s `cdevsw[maj].d_open == xxopen`, and
//!   `chr_major_of::<G, D>()` is the C's "locate the major number" loop. Cost per entry: one
//!   indirect call, as the C's; before it the test that the switch is there, the table's
//!   bound and the load of the row's two words, where the C loads one word at a constant
//!   address without a check. The trait made it two indirect calls (three for a row still
//!   `bsd`'s). No lock or spl transition is added: the C takes none around a dispatch.
//! - `subr_xxx.c`: `bdevsw_lookup` is [`DevSwitch::bdev`] and `chrtoblk` a method beside it;
//!   `blktochr` is `kernel::dev::disk`'s and `assertwaitok` `hal::sync::sleep`'s. The stubs
//!   `enodev`, `enxio`, `eopnotsupp` and `nullop`, the C's fillers of function tables, are the
//!   roles' default methods and `NoUnit`.
//! - `speclisth` is a leaf mutex at `IPL_NONE` the C does not have (it covers the chains
//!   with the kernel lock, D-N5.2-13); each walk that sleeps (`checkalias`, `vcount`, the
//!   revoke of an alias) finds under it, leaves it and restarts from the head after the
//!   sleep, as the C's `goto loop`.

use crate::file::LockOwner;
use core::any::TypeId;
use core::marker::PhantomData;
use core::sync::atomic::{AtomicI32, AtomicI64, AtomicU8, Ordering};
use sysdefs::base::errno::Errno;
use sysdefs::base::param::{DEV_BSHIFT, NODEV};
use sysdefs::base::syslimits::{LINK_MAX, MAX_CANON, MAX_INPUT};
use sysdefs::base::types::{Daddr, Dev, Register, major, makedev, minor};
use sysdefs::dev::disklabel::{Disklabel, FS_BSDFFS, Partition, diskpart};
use sysdefs::dev::dkio::DIOCGDINFO;
use sysdefs::file::fcntl::{FREAD, FWRITE, Flock};
use sysdefs::file::stat;
use sysdefs::file::uio::UioRw;
use sysdefs::fs::mount::{MNT_NODEV, MNT_WAIT};
use sysdefs::proc::unistd::{
    _PC_CHOWN_RESTRICTED, _PC_LINK_MAX, _PC_MAX_CANON, _PC_MAX_INPUT, _PC_TIMESTAMP_RESOLUTION,
    _PC_VDISABLE, _POSIX_VDISABLE,
};

use hal::ds::link::Link;
use hal::ds::list::ListEntry;
use hal::mem::pool::PoolArc;
use hal::user::AbiBytes;

use super::bio::{self, DirtyPick, DirtyScan};
use super::buf::{B_BUSY, B_DELWRI, Buf, BufRef, MAXPHYS};
use super::default;
use super::mount::Mount;
use super::subr::{
    cdevvp, vcount, vcount_less_ctty, vfinddev, vfs, vfs_mountedon, vinvalbuf, vput, vrele,
};
use super::vnode::{
    LK_EXCLUSIVE, LK_RETRY, V_SAVE, VBAD, VBLK, VCHR, VCLONE, VCLONED, VDIR, VFIFO, VISTTY, VLNK,
    VNODE_MTX, VNON, VREG, VSOCK, VXLOCK, Vattr, Vnode, vn_lock,
};
use super::vops::{
    Cred, IoBuf, Vnops, vop_access, vop_getattr, vop_islocked, vop_setattr, vop_unlock,
};
use crate::assert::kpanic;
use crate::dev::conf::{BlockDevice, CharDevice, NotDef};
pub use crate::dev::conf::{D_CLONE, D_DISK, D_TTY};
use crate::file::FileGlue;
use crate::file::event::{__EV_POLL, __EV_SELECT, Knote, seltrue_kqfilter};
use crate::file::uio::Uio;
use crate::proc::{ProcGlue, Thread};

/// `CLONE_SHIFT`: we use the upper 16 bits of the minor to record the clone instance. This
/// gives us 8 bits for encoding the real minor number.
pub const CLONE_SHIFT: u32 = 8;
/// `CLONE_MAPSZ`: the bytes of a cloning device's bitmap.
pub const CLONE_MAPSZ: usize = 128;
/// `SPECHSZ`: buckets of the special device hash.
pub const SPECHSZ: usize = 64;

/// `BLKDEV_IOSIZE`: I/O size for block devices (`<sys/param.h>`, `PAGE_SIZE`).
pub(crate) const BLKDEV_IOSIZE: i32 = sysdefs::base::param::PAGE_SIZE as i32;

/// `btodb(x)`: bytes to device blocks.
const fn btodb(x: i64) -> Daddr {
    x >> DEV_BSHIFT
}

/// The bucket number of no chain.
const NO_CHAIN: u8 = u8::MAX;

/// `SPECHASH(rdev)`: the `speclisth` bucket of a device.
pub const fn spechash(rdev: Dev) -> usize {
    ((rdev >> 5).wrapping_add(rdev) as usize) & (SPECHSZ - 1)
}

/// A cloning device's bitmap (`si_ci.ci_bitmap`): one bit per instance, shared by the
/// device's aliases.
pub type CloneBits = [core::sync::atomic::AtomicU8; CLONE_MAPSZ];
/// A counted handle to a [`CloneBits`] ("clonemap").
pub type CloneMap = PoolArc<CloneBits>;

/// `isclr(map, i)`.
fn isclr(map: &CloneBits, i: usize) -> bool {
    map[i / 8].load(Ordering::Relaxed) & (1 << (i % 8)) == 0
}

/// `setbit(map, i)`.
fn setbit(map: &CloneBits, i: usize) {
    map[i / 8].fetch_or(1 << (i % 8), Ordering::Relaxed);
}

/// `clrbit(map, i)`.
fn clrbit(map: &CloneBits, i: usize) {
    map[i / 8].fetch_and(!(1 << (i % 8)), Ordering::Relaxed);
}

/// `struct specinfo`: the information maintained about special devices. Made by
/// `checkalias`, owned by its vnode, freed by `vgonel`.
pub struct Specinfo<G: ProcGlue> {
    /// `si_hashchain`: the `speclisth` bucket the vnode is on ([`NO_CHAIN`] for none).
    hashchain: AtomicU8,
    /// `si_mountpoint`: the file system mounted from this device.
    mountpoint: Link<Mount<G>>,
    /// `si_rdev`: the device.
    rdev: AtomicI32,
    /// `si_lastr`: last read block, for read-ahead.
    lastr: AtomicI64,
    /// `si_ci.ci_parent`: pointer back to parent device (a clone).
    ci_parent: Link<Vnode<G>>,
    /// `si_ci.ci_bitmap`: bitmap of devices cloned off us (a cloning device's).
    ci_bitmap: Option<CloneMap>,
    /// The clone `spec_open_clone` made for the open in progress (`struct cloneinfo`'s
    /// `ci_vp`), until [`clone_restore`] takes it.
    clone: Link<Vnode<G>>,
}

impl<G: ProcGlue> Specinfo<G> {
    /// `checkalias`'s new specinfo of `rdev`, on the chain `bucket`.
    pub(super) fn new(rdev: Dev, bucket: usize, bitmap: Option<CloneMap>) -> Self {
        Self {
            hashchain: AtomicU8::new(bucket as u8),
            mountpoint: Link::new(),
            rdev: AtomicI32::new(rdev),
            lastr: AtomicI64::new(0),
            ci_parent: Link::new(),
            ci_bitmap: bitmap,
            clone: Link::new(),
        }
    }

    /// `si_rdev`.
    pub fn rdev(&self) -> Dev {
        self.rdev.load(Ordering::Relaxed)
    }

    /// `si_mountpoint`.
    pub fn mountpoint(&self) -> Option<&'static Mount<G>> {
        self.mountpoint.get()
    }

    /// `si_mountpoint = mp`.
    pub fn set_mountpoint(&self, mp: Option<&'static Mount<G>>) {
        self.mountpoint.set(mp);
    }

    /// `si_ci.ci_parent`.
    pub fn parent(&self) -> Option<&'static Vnode<G>> {
        self.ci_parent.get()
    }

    /// The `speclisth` bucket the vnode is on, `None` for none.
    pub(super) fn hashchain(&self) -> Option<usize> {
        match self.hashchain.load(Ordering::Relaxed) {
            NO_CHAIN => None,
            b => Some(usize::from(b)),
        }
    }

    /// The vnode left its chain.
    pub(super) fn clear_hashchain(&self) {
        self.hashchain.store(NO_CHAIN, Ordering::Relaxed);
    }

    /// A clone of the bitmap handle (an alias of a cloning device shares it).
    pub(super) fn bitmap(&self) -> Option<CloneMap> {
        self.ci_bitmap.clone()
    }
}

/// `si_specnext`'s adapter: a `speclisth` chain.
pub struct BySpecnext<G: ProcGlue>(PhantomData<G>);

impl<G: ProcGlue> hal::ds::list::ListAdapter for BySpecnext<G> {
    type Elem = Vnode<G>;
    fn entry(e: &Vnode<G>) -> &ListEntry<Vnode<G>> {
        &e.specnext
    }
}

/// The device switch: the machine's `conf.c` as data (`cdevsw[]`, `bdevsw[]`, `chrtoblktbl[]`,
/// `mem_no`), and the C's functions over it. A row is a value of the role
/// [`CharDevice`] or [`BlockDevice`]; an entry of a row is called through the methods here, the
/// C's `(*cdevsw[major(dev)].d_x)(..)`. The machine's module holds the arrays and hands the
/// switch over once ([`register_devsw`]).
pub struct DevSwitch<G: ProcGlue> {
    /// `cdevsw[]`, by character major; `nchrdev` is its length.
    pub cdevsw: &'static [&'static dyn CharDevice<G>],
    /// `bdevsw[]`, by block major; `nblkdev` is its length.
    pub bdevsw: &'static [&'static dyn BlockDevice<G>],
    /// `chrtoblktbl[]`: the block major of each character major, `NODEV` for none
    /// (`nchrtoblktbl` is its length).
    pub chrtoblktbl: &'static [Dev],
    /// `mem_no`: the major of the memory special file.
    pub mem_no: u32,
    /// The minors of `mem_no` that are the machine's memory (`iskmemdev`): `/dev/mem`,
    /// `/dev/kmem` and what else the machine counts among them.
    pub kmem_minors: &'static [u32],
}

impl<G: ProcGlue> DevSwitch<G> {
    /// `nchrdev`.
    pub fn nchrdev(&self) -> u32 {
        self.cdevsw.len() as u32
    }
    /// `nblkdev`.
    pub fn nblkdev(&self) -> u32 {
        self.bdevsw.len() as u32
    }
    /// `cdevsw[maj]`: the character row of major `maj`. A major past the table answers an
    /// empty row ([`NotDef`]'s entries; the C indexes the array without a check there, which
    /// its callers rule out beforehand).
    pub fn cdev(&self, maj: u32) -> &'static dyn CharDevice<G> {
        match self.cdevsw.get(maj as usize) {
            Some(row) => *row,
            None => &NotDef,
        }
    }
    /// `bdevsw[maj]`: the block row of major `maj`; past the table, an empty row (see
    /// [`DevSwitch::cdev`]).
    pub fn bdev(&self, maj: u32) -> &'static dyn BlockDevice<G> {
        match self.bdevsw.get(maj as usize) {
            Some(row) => *row,
            None => &NotDef,
        }
    }
    /// `chrtoblk(dev)`: the block device of a character device, `NODEV` for none.
    pub fn chrtoblk(&self, dev: Dev) -> Dev {
        if major(dev) >= self.nchrdev() {
            return NODEV;
        }
        match self.chrtoblktbl.get(major(dev) as usize) {
            Some(&blkmaj) if blkmaj != NODEV => makedev(blkmaj as u32, minor(dev)),
            _ => NODEV,
        }
    }
    /// `iskmemdev(dev)`: `/dev/mem` or `/dev/kmem`.
    pub fn iskmemdev(&self, dev: Dev) -> bool {
        major(dev) == self.mem_no && self.kmem_minors.contains(&minor(dev))
    }
    /// `iszerodev(dev)`: `/dev/zero` (`mmap(2)`'s private mapping of it).
    pub fn iszerodev(&self, dev: Dev) -> bool {
        major(dev) == self.mem_no && minor(dev) == 12
    }
    /// `getnulldev()`: `/dev/null`'s device number on this machine.
    pub fn getnulldev(&self) -> Dev {
        makedev(self.mem_no, 2)
    }
    /// `cdevsw[maj].d_type`.
    pub fn cdev_type(&self, maj: u32) -> u32 {
        self.cdev(maj).kind() as u32
    }
    /// `cdevsw[maj].d_flags`.
    pub fn cdev_flags(&self, maj: u32) -> u32 {
        self.cdev(maj).flags()
    }
    /// `bdevsw[maj].d_type`.
    pub fn bdev_type(&self, maj: u32) -> u32 {
        self.bdev(maj).kind() as u32
    }
    /// `(*cdevsw[major(dev)].d_open)(dev, oflags, devtype, p)`.
    pub fn cdev_open(
        &self,
        dev: Dev,
        oflags: i32,
        devtype: i32,
        p: &Thread<G>,
    ) -> Result<(), Errno> {
        self.cdev(major(dev)).open(dev, oflags, devtype, p)
    }
    /// `(*cdevsw[major(dev)].d_close)(dev, fflag, devtype, p)`.
    pub fn cdev_close(
        &self,
        dev: Dev,
        fflag: i32,
        devtype: i32,
        p: Option<&Thread<G>>,
    ) -> Result<(), Errno> {
        self.cdev(major(dev)).close(dev, fflag, devtype, p)
    }
    /// `(*cdevsw[major(dev)].d_read)(dev, uio, ioflag)`.
    pub fn cdev_read(&self, dev: Dev, uio: &mut Uio<'_, G>, ioflag: i32) -> Result<(), Errno> {
        self.cdev(major(dev)).read(dev, uio, ioflag)
    }
    /// `(*cdevsw[major(dev)].d_write)(dev, uio, ioflag)`.
    pub fn cdev_write(&self, dev: Dev, uio: &mut Uio<'_, G>, ioflag: i32) -> Result<(), Errno> {
        self.cdev(major(dev)).write(dev, uio, ioflag)
    }
    /// `(*cdevsw[major(dev)].d_ioctl)(dev, cmd, data, fflag, p)`.
    pub fn cdev_ioctl(
        &self,
        dev: Dev,
        cmd: u64,
        data: &mut [u8],
        fflag: i32,
        p: &Thread<G>,
    ) -> Result<(), Errno> {
        self.cdev(major(dev)).ioctl(dev, cmd, data, fflag, p)
    }
    /// `(*cdevsw[major(dev)].d_kqfilter)(dev, kn)`; a row whose C slot is NULL answers
    /// `EOPNOTSUPP` (`spec_kqfilter`'s and `cnkqfilter`'s answer for it).
    pub fn cdev_kqfilter(&self, dev: Dev, kn: &Knote<G>) -> Result<(), Errno> {
        self.cdev(major(dev)).kqfilter(dev, kn)
    }
    /// `(*bdevsw[major(dev)].d_open)(dev, oflags, devtype, p)`.
    pub fn bdev_open(
        &self,
        dev: Dev,
        oflags: i32,
        devtype: i32,
        p: &Thread<G>,
    ) -> Result<(), Errno> {
        self.bdev(major(dev)).open(dev, oflags, devtype, p)
    }
    /// `(*bdevsw[major(dev)].d_close)(dev, fflag, devtype, p)`.
    pub fn bdev_close(
        &self,
        dev: Dev,
        fflag: i32,
        devtype: i32,
        p: Option<&Thread<G>>,
    ) -> Result<(), Errno> {
        self.bdev(major(dev)).close(dev, fflag, devtype, p)
    }
    /// `(*bdevsw[major(dev)].d_ioctl)(dev, cmd, data, fflag, p)`.
    pub fn bdev_ioctl(
        &self,
        dev: Dev,
        cmd: u64,
        data: &mut [u8],
        fflag: i32,
        p: &Thread<G>,
    ) -> Result<(), Errno> {
        self.bdev(major(dev)).ioctl(dev, cmd, data, fflag, p)
    }
    /// `(*bdevsw[major(bp->b_dev)].d_strategy)(bp)`.
    pub fn bdev_strategy(&self, bp: IoBuf) {
        let maj = major(bp.buf().dev());
        self.bdev(maj).strategy(bp);
    }
    /// `(*bdevsw[major(dev)].d_psize)(dev)`: the partition's size in `DEV_BSIZE` blocks, -1
    /// when it cannot be a dump area (not swap), 0 for a slot without the function (the C
    /// calls only a disk's: `dumpconf`, `dumpsys`, N7.boot9).
    pub fn bdev_psize(&self, dev: Dev) -> Daddr {
        self.bdev(major(dev)).psize(dev)
    }
    /// `(*bdevsw[major(dev)].d_dump)(dev, blkno, va, size)`: `size` bytes of the kernel's memory to
    /// the partition, with nothing asleep (`dumpsys`).
    pub fn bdev_dump(&self, dev: Dev, blkno: Daddr, va: usize, size: usize) -> Result<(), Errno> {
        self.bdev(major(dev)).dump(dev, blkno, va, size)
    }
}

/// The device switch of `G`'s subsystem; `panic(9)` before it is registered (no device vnode
/// exists then).
pub fn devsw<G: ProcGlue>() -> &'static DevSwitch<G> {
    match vfs::<G>().devsw.get() {
        Some(d) => d,
        None => kpanic(format_args!("the device switch is not registered")),
    }
}

/// The device switch of `G`'s subsystem, `None` before it is registered (a console driver's
/// attach in the host tests, which register none).
pub(crate) fn try_devsw<G: ProcGlue>() -> Option<&'static DevSwitch<G>> {
    vfs::<G>().devsw.get()
}

/// Registers `G`'s device switch, once (`kernel::base::init::register_late`); `false` when one was.
pub fn register_devsw<G: ProcGlue>(d: DevSwitch<G>) -> bool {
    vfs::<G>().devsw.set(d).is_ok()
}

/// Whether the character row of major `maj` is the driver `D`'s: the C's
/// `cdevsw[major(vp->v_rdev)].d_open == xxopen` (pledge(2)'s device checks), asked of the
/// row's type (sealed in `kernel::dev::conf`) instead of a function's address. One call and a
/// compare, as the C's one load and compare. `false` before a switch is registered (no
/// device vnode exists then).
pub fn cdev_is<G: ProcGlue, D: CharDevice<G>>(maj: u32) -> bool {
    try_devsw::<G>().is_some_and(|sw| sw.cdev(maj).row_type() == TypeId::of::<D>())
}

/// Whether the block row of major `maj` is the driver `D`'s (as [`cdev_is`]).
pub fn bdev_is<G: ProcGlue, D: BlockDevice<G>>(maj: u32) -> bool {
    try_devsw::<G>().is_some_and(|sw| sw.bdev(maj).row_type() == TypeId::of::<D>())
}

/// The character major of the driver `D`: the C's "Locate the major number" loop, `for
/// (maj = 0; maj < nchrdev; maj++) if (cdevsw[maj].d_open == xxopen) break;`, one row and
/// one compare a step, the first row that is `D`'s; `None` when the loop reaches `nchrdev`
/// (or before a switch is registered: a driver's host test with no switch).
pub fn chr_major_of<G: ProcGlue, D: CharDevice<G>>() -> Option<u32> {
    let sw = try_devsw::<G>()?;
    let want = TypeId::of::<D>();
    (0..sw.nchrdev()).find(|&maj| sw.cdev(maj).row_type() == want)
}

/// The device switches of the host tests.
#[cfg(any(test, feature = "doubles"))]
impl<G: ProcGlue> DevSwitch<G> {
    /// A switch of `nchrdev` character and `nblkdev` block majors: the given rows by major,
    /// `other` and `bother` on every other one. No conversion between them and nothing that is
    /// the machine's memory; `/dev/null` is minor 2 of major 2. Its tables are the test's, never given back.
    pub fn of_rows(
        nchrdev: usize,
        rows: &[(u32, &'static dyn CharDevice<G>)],
        other: &'static dyn CharDevice<G>,
        nblkdev: usize,
        brows: &[(u32, &'static dyn BlockDevice<G>)],
        bother: &'static dyn BlockDevice<G>,
    ) -> Self {
        let mut c = std::vec![other; nchrdev];
        for &(maj, row) in rows {
            c[maj as usize] = row;
        }
        let mut b = std::vec![bother; nblkdev];
        for &(maj, row) in brows {
            b[maj as usize] = row;
        }
        Self {
            cdevsw: std::vec::Vec::leak(c),
            bdevsw: std::vec::Vec::leak(b),
            chrtoblktbl: &[],
            mem_no: 2,
            kmem_minors: &[],
        }
    }

    /// Registers arm64's 101 character majors with the given rows, the others empty (the first
    /// switch of a test thread's glue stays): the tests that need a driver's row in the switch.
    #[cfg(test)]
    pub(crate) fn register_rows(rows: &[(u32, &'static dyn CharDevice<G>)]) {
        let _ = register_devsw::<G>(Self::of_rows(101, rows, &NotDef, 0, &[], &NotDef));
    }
}

/// `spec_vops`: the operations of a special (device) vnode.
pub struct SpecVops<G: ProcGlue>(PhantomData<G>);

impl<G: ProcGlue> SpecVops<G> {
    /// The table.
    pub const TABLE: SpecVops<G> = SpecVops(PhantomData);
}

/// The slots `spec_vops` and the special-file tables of the file systems share (the C's
/// "XXX: Keep in sync with spec_vops" in `ffs_specvops`): `lookup` (generic), the
/// badops, `open`, `ioctl`, `kqfilter`, `bmap` (generic), `strategy`, `pathconf` and
/// `advlock`, written once for [`SpecVops`] and `ufs`'s `UfsSpecVnops` (`impl Vnops<G>`
/// bodies of a glue `G: ProcGlue`).
macro_rules! spec_shared_slots {
    () => {
        fn lookup(
            &self,
            _dvp: &'static crate::fs::vnode::Vnode<G>,
            vpp: &mut Option<&'static crate::fs::vnode::Vnode<G>>,
            _cnp: &mut crate::fs::vops::Cn<'_, G>,
        ) -> Result<(), sysdefs::base::errno::Errno> {
            crate::fs::default::vop_generic_lookup(vpp)
        }
        fn create(
            &self,
            _: &'static crate::fs::vnode::Vnode<G>,
            _: &mut Option<&'static crate::fs::vnode::Vnode<G>>,
            _: &mut crate::fs::vops::Cn<'_, G>,
            _: &mut crate::fs::vnode::Vattr,
        ) -> Result<(), sysdefs::base::errno::Errno> {
            crate::fs::default::vop_generic_badop()
        }
        fn mknod(
            &self,
            _: &'static crate::fs::vnode::Vnode<G>,
            _: &mut Option<&'static crate::fs::vnode::Vnode<G>>,
            _: &mut crate::fs::vops::Cn<'_, G>,
            _: &mut crate::fs::vnode::Vattr,
        ) -> Result<(), sysdefs::base::errno::Errno> {
            crate::fs::default::vop_generic_badop()
        }
        fn open(
            &self,
            vp: &'static crate::fs::vnode::Vnode<G>,
            mode: i32,
            cred: crate::fs::vops::Cred<'_>,
            p: &crate::proc::Thread<G>,
        ) -> Result<(), sysdefs::base::errno::Errno> {
            crate::fs::spec::spec_open(vp, mode, cred, p)
        }
        fn ioctl(
            &self,
            vp: &'static crate::fs::vnode::Vnode<G>,
            command: u64,
            data: &mut [u8],
            fflag: i32,
            _cred: crate::fs::vops::Cred<'_>,
            p: &crate::proc::Thread<G>,
        ) -> Result<(), sysdefs::base::errno::Errno> {
            crate::fs::spec::spec_ioctl(vp, command, data, fflag, p)
        }
        fn kqfilter(
            &self,
            vp: &'static crate::fs::vnode::Vnode<G>,
            _fflag: i32,
            kn: &crate::file::event::Knote<G>,
        ) -> Result<(), sysdefs::base::errno::Errno> {
            crate::fs::spec::spec_kqfilter(vp, kn)
        }
        fn remove(
            &self,
            _: &'static crate::fs::vnode::Vnode<G>,
            _: &'static crate::fs::vnode::Vnode<G>,
            _: &mut crate::fs::vops::Cn<'_, G>,
        ) -> Result<(), sysdefs::base::errno::Errno> {
            crate::fs::default::vop_generic_badop()
        }
        fn link(
            &self,
            _: &'static crate::fs::vnode::Vnode<G>,
            _: &'static crate::fs::vnode::Vnode<G>,
            _: &mut crate::fs::vops::Cn<'_, G>,
        ) -> Result<(), sysdefs::base::errno::Errno> {
            crate::fs::default::vop_generic_badop()
        }
        fn rename(
            &self,
            _: &'static crate::fs::vnode::Vnode<G>,
            _: &'static crate::fs::vnode::Vnode<G>,
            _: &mut crate::fs::vops::Cn<'_, G>,
            _: &'static crate::fs::vnode::Vnode<G>,
            _: Option<&'static crate::fs::vnode::Vnode<G>>,
            _: &mut crate::fs::vops::Cn<'_, G>,
        ) -> Result<(), sysdefs::base::errno::Errno> {
            crate::fs::default::vop_generic_badop()
        }
        fn mkdir(
            &self,
            _: &'static crate::fs::vnode::Vnode<G>,
            _: &mut Option<&'static crate::fs::vnode::Vnode<G>>,
            _: &mut crate::fs::vops::Cn<'_, G>,
            _: &mut crate::fs::vnode::Vattr,
        ) -> Result<(), sysdefs::base::errno::Errno> {
            crate::fs::default::vop_generic_badop()
        }
        fn rmdir(
            &self,
            _: &'static crate::fs::vnode::Vnode<G>,
            _: &'static crate::fs::vnode::Vnode<G>,
            _: &mut crate::fs::vops::Cn<'_, G>,
        ) -> Result<(), sysdefs::base::errno::Errno> {
            crate::fs::default::vop_generic_badop()
        }
        fn symlink(
            &self,
            _: &'static crate::fs::vnode::Vnode<G>,
            _: &mut Option<&'static crate::fs::vnode::Vnode<G>>,
            _: &mut crate::fs::vops::Cn<'_, G>,
            _: &mut crate::fs::vnode::Vattr,
            _: &[u8],
        ) -> Result<(), sysdefs::base::errno::Errno> {
            crate::fs::default::vop_generic_badop()
        }
        fn readdir(
            &self,
            _: &'static crate::fs::vnode::Vnode<G>,
            _: &mut crate::file::uio::Uio<'_, G>,
            _: crate::fs::vops::Cred<'_>,
            _: &mut i32,
        ) -> Result<(), sysdefs::base::errno::Errno> {
            crate::fs::default::vop_generic_badop()
        }
        fn readlink(
            &self,
            _: &'static crate::fs::vnode::Vnode<G>,
            _: &mut crate::file::uio::Uio<'_, G>,
            _: crate::fs::vops::Cred<'_>,
        ) -> Result<(), sysdefs::base::errno::Errno> {
            crate::fs::default::vop_generic_badop()
        }
        fn abortop(
            &self,
            _: &'static crate::fs::vnode::Vnode<G>,
            _: &mut crate::fs::vops::Cn<'_, G>,
        ) -> Result<(), sysdefs::base::errno::Errno> {
            crate::fs::default::vop_generic_badop()
        }
        fn bmap(
            &self,
            vp: &'static crate::fs::vnode::Vnode<G>,
            bn: sysdefs::base::types::Daddr,
            vpp: Option<&mut Option<&'static crate::fs::vnode::Vnode<G>>>,
            bnp: Option<&mut sysdefs::base::types::Daddr>,
            runp: Option<&mut i32>,
        ) -> Result<(), sysdefs::base::errno::Errno> {
            crate::fs::default::vop_generic_bmap(vp, bn, vpp, bnp, runp)
        }
        fn strategy(
            &self,
            _vp: &'static crate::fs::vnode::Vnode<G>,
            bp: crate::fs::vops::IoBuf,
        ) -> Result<(), sysdefs::base::errno::Errno> {
            crate::fs::spec::spec_strategy::<G>(bp)
        }
        fn pathconf(
            &self,
            _vp: &'static crate::fs::vnode::Vnode<G>,
            name: i32,
            retval: &mut sysdefs::base::types::Register,
        ) -> Result<(), sysdefs::base::errno::Errno> {
            crate::fs::spec::spec_pathconf(name, retval)
        }
        fn advlock(
            &self,
            vp: &'static crate::fs::vnode::Vnode<G>,
            id: crate::file::LockOwner,
            op: i32,
            fl: &mut sysdefs::file::fcntl::Flock,
            flags: i32,
        ) -> Result<(), sysdefs::base::errno::Errno> {
            crate::fs::spec::spec_advlock(vp, id, op, fl, flags)
        }
    };
}
pub(crate) use spec_shared_slots;

impl<G: ProcGlue> Vnops<G> for SpecVops<G> {
    spec_shared_slots!();
    fn close(
        &self,
        vp: &'static Vnode<G>,
        fflag: i32,
        cred: Cred<'_>,
        p: Option<&Thread<G>>,
    ) -> Result<(), Errno> {
        spec_close(vp, fflag, cred, p)
    }
    fn access(
        &self,
        vp: &'static Vnode<G>,
        mode: i32,
        cred: Cred<'_>,
        p: &Thread<G>,
    ) -> Result<(), Errno> {
        spec_access(vp, mode, cred, p)
    }
    fn getattr(
        &self,
        vp: &'static Vnode<G>,
        vap: &mut Vattr,
        cred: Cred<'_>,
        p: &Thread<G>,
    ) -> Result<(), Errno> {
        spec_getattr(vp, vap, cred, p)
    }
    fn setattr(
        &self,
        vp: &'static Vnode<G>,
        vap: &mut Vattr,
        cred: Cred<'_>,
        p: &Thread<G>,
    ) -> Result<(), Errno> {
        spec_setattr(vp, vap, cred, p)
    }
    fn read(
        &self,
        vp: &'static Vnode<G>,
        uio: &mut Uio<'_, G>,
        ioflag: i32,
        _cred: Cred<'_>,
    ) -> Result<(), Errno> {
        spec_read(vp, uio, ioflag)
    }
    fn write(
        &self,
        vp: &'static Vnode<G>,
        uio: &mut Uio<'_, G>,
        ioflag: i32,
        _cred: Cred<'_>,
    ) -> Result<(), Errno> {
        spec_write(vp, uio, ioflag)
    }
    fn revoke(&self, vp: &'static Vnode<G>, flags: i32) -> Result<(), Errno> {
        default::vop_generic_revoke(vp, flags)
    }
    fn fsync(
        &self,
        vp: &'static Vnode<G>,
        _cred: Cred<'_>,
        waitfor: i32,
        _p: &Thread<G>,
    ) -> Result<(), Errno> {
        spec_fsync(vp, waitfor)
    }
    fn inactive(&self, vp: &'static Vnode<G>, _p: Option<&Thread<G>>) -> Result<(), Errno> {
        spec_inactive(vp)
    }
    fn reclaim(&self, _vp: &'static Vnode<G>, _p: Option<&Thread<G>>) -> Result<(), Errno> {
        Ok(()) // nullop
    }
    fn lock(&self, _vp: &'static Vnode<G>, _flags: i32) -> Result<(), Errno> {
        Ok(()) // nullop
    }
    fn unlock(&self, _vp: &'static Vnode<G>) -> Result<(), Errno> {
        Ok(()) // nullop
    }
    fn islocked(&self, _vp: &'static Vnode<G>) -> i32 {
        0 // nullop
    }
    fn print(&self, vp: &'static Vnode<G>) -> Result<(), Errno> {
        spec_print(vp)
    }
    fn bwrite(&self, bp: IoBuf) -> Result<(), Errno> {
        default::vop_generic_bwrite(bp)
    }
}

/// The securelevel `spec_open` checks (`kern.securelevel`).
fn securelevel() -> i32 {
    crate::base::sysctl::SECURELEVEL.load(Ordering::Relaxed)
}

/// Open a special file.
pub fn spec_open<G: ProcGlue>(
    vp: &'static Vnode<G>,
    mode: i32,
    cred: Cred<'_>,
    p: &Thread<G>,
) -> Result<(), Errno> {
    let dev = vp.rdev();
    let maj = major(dev);
    let sw = devsw::<G>();

    // Don't allow open if fs is mounted -nodev.
    if vp.mount().is_some_and(|mp| mp.flag() & MNT_NODEV != 0) {
        return Err(Errno::ENXIO);
    }

    match vp.vtype() {
        VCHR => {
            if maj >= sw.nchrdev() {
                return Err(Errno::ENXIO);
            }
            if !cred.is_fscred() && mode & FWRITE != 0 {
                // When running in very secure mode, do not allow opens for writing of any
                // disk character devices.
                if securelevel() >= 2 && sw.cdev_type(maj) == D_DISK {
                    return Err(Errno::EPERM);
                }
                // When running in secure mode, do not allow opens for writing of /dev/mem,
                // /dev/kmem, or character devices whose corresponding block devices are
                // currently mounted.
                if securelevel() >= 1 {
                    let bdev = sw.chrtoblk(dev);
                    if bdev != NODEV
                        && let Some(bvp) = vfinddev::<G>(bdev, VBLK)
                        && bvp.usecount() > 0
                    {
                        vfs_mountedon(bvp)?;
                    }
                    if sw.iskmemdev(dev) {
                        return Err(Errno::EPERM);
                    }
                }
            }
            if sw.cdev_type(maj) == D_TTY {
                vp.flag_set(VISTTY);
            }
            if sw.cdev_flags(maj) & D_CLONE != 0 {
                return spec_open_clone(vp, mode, p);
            }
            let _ = vop_unlock(vp);
            let error = sw.cdev_open(dev, mode, stat::S_IFCHR as i32, p);
            let _ = vn_lock(vp, LK_EXCLUSIVE | LK_RETRY);
            error
        }

        VBLK => {
            if maj >= sw.nblkdev() {
                return Err(Errno::ENXIO);
            }
            // When running in very secure mode, do not allow opens for writing of any disk
            // block devices.
            if securelevel() >= 2
                && !cred.is_fscred()
                && mode & FWRITE != 0
                && sw.bdev_type(maj) == D_DISK
            {
                return Err(Errno::EPERM);
            }
            // Do not allow opens of block devices that are currently mounted.
            vfs_mountedon(vp)?;
            sw.bdev_open(dev, mode, stat::S_IFBLK as i32, p)
        }
        VNON | VLNK | VDIR | VREG | VBAD | VFIFO | VSOCK => Ok(()),
    }
}

/// Vnode op for read.
pub fn spec_read<G: ProcGlue>(
    vp: &'static Vnode<G>,
    uio: &mut Uio<'_, G>,
    ioflag: i32,
) -> Result<(), Errno> {
    #[cfg(feature = "diagnostic")]
    if uio.uio_rw != UioRw::UIO_READ {
        kpanic(format_args!("spec_read mode"));
    }
    #[cfg(not(feature = "diagnostic"))]
    let _ = UioRw::UIO_READ;
    if uio.uio_resid == 0 {
        return Ok(());
    }

    match vp.vtype() {
        VCHR => {
            let _ = vop_unlock(vp);
            let dev = vp.rdev();
            let error = devsw::<G>().cdev_read(dev, uio, ioflag);
            let _ = vn_lock(vp, LK_EXCLUSIVE | LK_RETRY);
            error
        }

        VBLK => {
            if uio.uio_offset < 0 {
                return Err(Errno::EINVAL);
            }
            let bsize = spec_bsize(vp, uio.uio_procp);
            let bscale = btodb(i64::from(bsize));
            loop {
                let bn = btodb(uio.uio_offset) & !(bscale - 1);
                let on = (uio.uio_offset % i64::from(bsize)) as usize;
                let lastr = vp
                    .with_specinfo(|si| si.lastr.load(Ordering::Relaxed))
                    .unwrap_or_else(|| kpanic(format_args!("spec_read: no specinfo")));
                let (bp, error) = if lastr + bscale == bn {
                    let nextbn = bn + bscale;
                    bio::breadn(&vp.bufs, bn, bsize, &[nextbn], &[bsize])
                } else {
                    bio::bread(&vp.bufs, bn, bsize)
                };
                let _ = vp.with_specinfo(|si| si.lastr.store(bn, Ordering::Relaxed));
                if let Err(error) = error {
                    bio::brelse(bp);
                    return Err(error);
                }
                // As in the C, no further than this block, whose next may be another buffer.
                let left = bsize as usize - on;
                let (mut bp, on) = spec_reach(vp, bp, bn, on, bsize)?;
                let n = bio::valid_len(&bp).saturating_sub(on);
                let n = n.min(left).min(uio.uio_resid);
                let error = <G::FileGlue as FileGlue>::uiomove(&mut bp.data()[on..on + n], uio);
                bio::brelse(bp);
                error?;
                if uio.uio_resid == 0 || n == 0 {
                    return Ok(());
                }
            }
        }

        _ => kpanic(format_args!("spec_read type")),
    }
}

/// `spec_inactive`: nothing to do but unlock.
pub fn spec_inactive<G: ProcGlue>(vp: &'static Vnode<G>) -> Result<(), Errno> {
    let _ = vop_unlock(vp);
    Ok(())
}

/// Vnode op for write.
pub fn spec_write<G: ProcGlue>(
    vp: &'static Vnode<G>,
    uio: &mut Uio<'_, G>,
    ioflag: i32,
) -> Result<(), Errno> {
    #[cfg(feature = "diagnostic")]
    if uio.uio_rw != UioRw::UIO_WRITE {
        kpanic(format_args!("spec_write mode"));
    }

    match vp.vtype() {
        VCHR => {
            let _ = vop_unlock(vp);
            let dev = vp.rdev();
            let error = devsw::<G>().cdev_write(dev, uio, ioflag);
            let _ = vn_lock(vp, LK_EXCLUSIVE | LK_RETRY);
            error
        }

        VBLK => {
            if uio.uio_resid == 0 {
                return Ok(());
            }
            if uio.uio_offset < 0 {
                return Err(Errno::EINVAL);
            }
            let bsize = spec_bsize(vp, uio.uio_procp);
            let bscale = btodb(i64::from(bsize));
            loop {
                let bn = btodb(uio.uio_offset) & !(bscale - 1);
                let on = (uio.uio_offset % i64::from(bsize)) as usize;
                let (bp, error) = bio::bread(&vp.bufs, bn, bsize);
                if let Err(error) = error {
                    bio::brelse(bp);
                    return Err(error);
                }
                // As in the C, no further than this block, whose next may be another buffer.
                let left = bsize as usize - on;
                let (mut bp, on) = spec_reach(vp, bp, bn, on, bsize)?;
                let n = bio::valid_len(&bp).saturating_sub(on);
                let n = n.min(left).min(uio.uio_resid);
                if n == 0 {
                    // The device's end.
                    bio::brelse(bp);
                    return Ok(());
                }
                let error = <G::FileGlue as FileGlue>::uiomove(&mut bp.data()[on..on + n], uio);
                if n == left || n + on == bp.bytes().len() {
                    bio::bawrite(bp);
                } else {
                    bio::bdwrite(bp);
                }
                error?;
                if uio.uio_resid == 0 {
                    return Ok(());
                }
            }
        }

        _ => kpanic(format_args!("spec_write type")),
    }
}

/// Not in the C (OPENBSD_BUGS, row 1077): the buffer with the byte `on` of the `size`
/// bytes at the block `bn`, whose read gave `bp`, and where the byte is in it. A shorter buffer
/// ends before the byte: a file system on the device reads in blocks of its own, and the next
/// one is read then; or the device ends there, and the buffer has nothing at the offset.
fn spec_reach<G: ProcGlue>(
    vp: &'static Vnode<G>,
    mut bp: BufRef,
    mut bn: Daddr,
    mut on: usize,
    size: i32,
) -> Result<(BufRef, usize), Errno> {
    let mut size = size as usize;
    loop {
        let have = bio::valid_len(&bp);
        if have > on || have == 0 || !have.is_multiple_of(1 << DEV_BSHIFT) {
            return Ok((bp, on));
        }
        bio::brelse(bp);
        bn += btodb(have as i64);
        on -= have;
        size -= have;
        let (next, error) = bio::bread(&vp.bufs, bn, size as i32);
        if let Err(error) = error {
            bio::brelse(next);
            return Err(error);
        }
        bp = next;
    }
}

/// The block size of a block device's I/O: the FFS block that the device's label gives its
/// partition, `BLKDEV_IOSIZE` when it gives none or the driver has no label (see the module's
/// deviations). `p` is the transfer's thread, for the driver's `d_ioctl`.
///
/// Never inlined: the label is off the stack before the transfer begins.
#[inline(never)]
fn spec_bsize<G: ProcGlue>(vp: &'static Vnode<G>, p: Option<&Thread<G>>) -> i32 {
    let dev = vp.rdev();
    let sw = devsw::<G>();
    let Some(p) = p.filter(|_| major(dev) < sw.nblkdev()) else {
        return BLKDEV_IOSIZE;
    };
    let mut lp = Disklabel::zeroed();
    if sw
        .bdev_ioctl(dev, DIOCGDINFO, lp.as_bytes_mut(), FREAD, p)
        .is_err()
    {
        return BLKDEV_IOSIZE;
    }
    lp.d_partitions
        .get(diskpart(dev) as usize)
        .and_then(ffs_bsize)
        .unwrap_or(BLKDEV_IOSIZE)
}

/// The block size of an FFS partition, `frag * fsize` of its `p_fragblock`; `None` for another
/// type of partition, for one without a fragment size, and for a block larger than a buffer
/// can be, for which the C asks the cache (OPENBSD_BUGS, row 1240).
fn ffs_bsize(pp: &Partition) -> Option<i32> {
    /// `log2(MAXBSIZE)`: 64 KB.
    const MAXBSHIFT: u32 = MAXPHYS.trailing_zeros();
    let bshift = u32::from(pp.p_fragblock >> 3) + 12;
    let frag = pp.p_fragblock & 0x07;
    (pp.p_fstype == FS_BSDFFS && frag != 0 && bshift <= MAXBSHIFT).then(|| 1 << bshift)
}

/// Device ioctl operation.
pub fn spec_ioctl<G: ProcGlue>(
    vp: &'static Vnode<G>,
    command: u64,
    data: &mut [u8],
    fflag: i32,
    p: &Thread<G>,
) -> Result<(), Errno> {
    let dev = vp.rdev();
    match vp.vtype() {
        VCHR => devsw::<G>().cdev_ioctl(dev, command, data, fflag, p),
        VBLK => devsw::<G>().bdev_ioctl(dev, command, data, fflag, p),
        _ => kpanic(format_args!("spec_ioctl")),
    }
}

/// `spec_kqfilter`: the driver's `d_kqfilter`, or `seltrue_kqfilter` for poll/select.
pub fn spec_kqfilter<G: ProcGlue>(vp: &'static Vnode<G>, kn: &Knote<G>) -> Result<(), Errno> {
    let dev = vp.rdev();
    match vp.vtype() {
        VCHR => devsw::<G>().cdev_kqfilter(dev, kn),
        _ if kn.has_flags(__EV_POLL | __EV_SELECT) => seltrue_kqfilter(kn),
        _ => Err(Errno::EOPNOTSUPP),
    }
}

/// Synch buffers associated with a block device.
pub fn spec_fsync<G: ProcGlue>(vp: &'static Vnode<G>, waitfor: i32) -> Result<(), Errno> {
    if vp.vtype() == VCHR {
        return Ok(());
    }
    // Flush all dirty buffers associated with a block device.
    loop {
        // loop: the cache's scan of the dirty list (from its head after each write).
        let pick = |bp: &Buf| {
            if bp.isset(B_BUSY) {
                return DirtyPick::Skip;
            }
            if !bp.isset(B_DELWRI) {
                kpanic(format_args!("spec_fsync: not dirty"));
            }
            DirtyPick::Take
        };
        if let DirtyScan::Taken(t) =
            bio::vnode_dirty_scan(&vp.bufs, "spec_fsync", 0, hal::sync::sleep::INFSLP, pick)
        {
            bio::bawrite(t);
            continue;
        }
        if waitfor == MNT_WAIT {
            let _ = bio::vwaitforio(&vp.bufs, 0, "spec_fsync", hal::sync::sleep::INFSLP);

            #[cfg(feature = "diagnostic")]
            if !vp.bufs.dirty_is_empty() {
                super::subr::vprint(Some("spec_fsync: dirty"), vp);
                continue;
            }
        }
        return Ok(());
    }
}

/// `spec_strategy`: `bdevsw[major(bp->b_dev)].d_strategy(bp)`.
pub fn spec_strategy<G: ProcGlue>(bp: IoBuf) -> Result<(), Errno> {
    devsw::<G>().bdev_strategy(bp);
    Ok(())
}

/// Device close routine.
pub fn spec_close<G: ProcGlue>(
    vp: &'static Vnode<G>,
    fflag: i32,
    cred: Cred<'_>,
    p: Option<&Thread<G>>,
) -> Result<(), Errno> {
    let dev = vp.rdev();
    let sw = devsw::<G>();
    let mut clone = false;

    let xlocked = {
        let g = VNODE_MTX.lock();
        vp.vlock.get(&g).lflag & VXLOCK != 0
    };

    match vp.vtype() {
        VCHR => {
            // Hack: a tty device that is a controlling terminal has a reference from the
            // session structure. We cannot easily tell that a character device is a
            // controlling terminal, unless it is the closing process' controlling terminal.
            // In that case, if the reference count is 2 (this last descriptor plus the
            // session), release the reference from the session.
            //
            // The /dev/tty calls at work on it count one each, which the C's do not: they are
            // left out here and below, so the last descriptor's close is still the last.
            if vcount_less_ctty(vp) == 2
                && let Some(p) = p
                && session_ttyvp_take(p, vp)
            {
                let _ = vrele(vp);
            }
            if sw.cdev_flags(major(dev)) & D_CLONE != 0 {
                clone = true;
            } else {
                // If the vnode is locked, then we are in the midst of forcibly closing the
                // device, otherwise we only close on last reference.
                if vcount_less_ctty(vp) > 1 && !xlocked {
                    return Ok(());
                }
            }
        }

        VBLK => {
            // On last close of a block device (that isn't mounted) we must invalidate any in
            // core blocks, so that we can, for instance, change floppy disks. In order to do
            // that, we must lock the vnode. If we are coming from vclean(), the vnode is
            // already locked.
            if !xlocked {
                let _ = vn_lock(vp, LK_EXCLUSIVE | LK_RETRY);
            }
            let error = vinvalbuf(vp, V_SAVE, cred, p, 0, hal::sync::sleep::INFSLP);
            if !xlocked {
                let _ = vop_unlock(vp);
            }
            error?;
            // We do not want to really close the device if it is still in use unless we are
            // trying to close it forcibly. Since every use (buffer, vnode, swap, cmap) holds a
            // reference to the vnode, and because we mark any other vnodes that alias this
            // device, when the sum of the reference counts on all the aliased vnodes descends
            // to one, we are on last close.
            if vcount(vp) > 1 && !xlocked {
                return Ok(());
            }
        }

        _ => kpanic(format_args!("spec_close: not special")),
    }

    // release lock if held and this isn't coming from vclean()
    let relock = vop_islocked(vp) != 0 && !xlocked;
    if relock {
        let _ = vop_unlock(vp);
    }
    let error = if vp.vtype() == VCHR {
        sw.cdev_close(dev, fflag, stat::S_IFCHR as i32, p)
    } else {
        sw.bdev_close(dev, fflag, stat::S_IFBLK as i32, p)
    };
    if relock {
        let _ = vn_lock(vp, LK_EXCLUSIVE | LK_RETRY);
    }

    if error.is_ok()
        && clone
        && let Some(pvp) = vp.specparent()
    {
        // get parent device
        let _ = pvp.with_specinfo(|psi| {
            if let Some(map) = &psi.ci_bitmap {
                clrbit(map, (minor(dev) >> CLONE_SHIFT) as usize);
            }
        });
        let _ = vrele(pvp);
    }

    error
}

/// `spec_getattr`: a clone answers with its parent's attributes; other device vnodes have
/// none of their own.
pub fn spec_getattr<G: ProcGlue>(
    vp: &'static Vnode<G>,
    vap: &mut Vattr,
    cred: Cred<'_>,
    p: &Thread<G>,
) -> Result<(), Errno> {
    if vp.flag() & VCLONE == 0 {
        return Err(Errno::EBADF);
    }
    let Some(parent) = vp.specparent() else {
        return Err(Errno::EBADF);
    };

    let _ = vn_lock(parent, LK_EXCLUSIVE | LK_RETRY);
    let error = vop_getattr(parent, vap, cred, p);
    let _ = vop_unlock(parent);

    error
}

/// `spec_setattr`: a clone sets its parent's attributes.
pub fn spec_setattr<G: ProcGlue>(
    vp: &'static Vnode<G>,
    vap: &mut Vattr,
    cred: Cred<'_>,
    p: &Thread<G>,
) -> Result<(), Errno> {
    if vp.flag() & VCLONE == 0 {
        return Err(Errno::EBADF);
    }
    let Some(parent) = vp.specparent() else {
        return Err(Errno::EBADF);
    };

    let _ = vn_lock(parent, LK_EXCLUSIVE | LK_RETRY);
    let error = vop_setattr(parent, vap, cred, p);
    let _ = vop_unlock(parent);

    error
}

/// `spec_access`: a clone checks its parent's permissions.
pub fn spec_access<G: ProcGlue>(
    vp: &'static Vnode<G>,
    mode: i32,
    cred: Cred<'_>,
    p: &Thread<G>,
) -> Result<(), Errno> {
    if vp.flag() & VCLONE == 0 {
        return Err(Errno::EBADF);
    }
    let Some(parent) = vp.specparent() else {
        return Err(Errno::EBADF);
    };

    let _ = vn_lock(parent, LK_EXCLUSIVE | LK_RETRY);
    let error = vop_access(parent, mode, cred, p);
    let _ = vop_unlock(parent);

    error
}

/// Print out the contents of a special device vnode.
pub fn spec_print<G: ProcGlue>(vp: &'static Vnode<G>) -> Result<(), Errno> {
    if cfg!(any(feature = "debug", feature = "diagnostic")) {
        crate::base::prf::printf(format_args!(
            "tag VT_NON, dev {}, {}\n",
            major(vp.rdev()),
            minor(vp.rdev())
        ));
    }
    Ok(())
}

/// Return POSIX pathconf information applicable to special devices.
#[allow(clippy::match_same_arms, reason = "the C keeps the cases apart")]
pub fn spec_pathconf(name: i32, retval: &mut Register) -> Result<(), Errno> {
    *retval = match name {
        _PC_LINK_MAX => LINK_MAX as Register,
        _PC_MAX_CANON => MAX_CANON as Register,
        _PC_MAX_INPUT => MAX_INPUT as Register,
        _PC_CHOWN_RESTRICTED => 1,
        _PC_VDISABLE => Register::from(_POSIX_VDISABLE),
        _PC_TIMESTAMP_RESOLUTION => 1,
        _ => return Err(Errno::EINVAL),
    };

    Ok(())
}

/// `spec_close`'s release of the session's controlling terminal: when the closing thread's
/// session's `s_ttyvp` is `vp`, it is cleared and `true` returned (the caller `vrele`s the
/// vnode); `false` otherwise. Under the kernel lock, as `spec_close` runs.
fn session_ttyvp_take<G: ProcGlue>(p: &Thread<G>, vp: &'static Vnode<G>) -> bool {
    let r = hal::sync::klock::reader();
    match p.process().session(&r) {
        Some(s) if s.ttyvp.points_to(vp) => {
            s.ttyvp.set(None);
            true
        }
        _ => false,
    }
}

/// Special device advisory byte-level locks (`lf_advlock(&vp->v_speclockf, 0, ...)`: the
/// device's lock list on the vnode, `Vnode::speclockf`).
pub fn spec_advlock<G: ProcGlue>(
    vp: &'static Vnode<G>,
    id: LockOwner,
    op: i32,
    fl: &mut Flock,
    flags: i32,
) -> Result<(), Errno> {
    if !vp.has_specinfo() {
        kpanic(format_args!("spec_advlock: no specinfo"));
    }
    super::lockf::lf_advlock::<G>(&vp.speclockf, 0, id, op, fl, flags)
}

/// `spec_open_clone(ap)`: opens a new instance of a `D_CLONE` character device: a new vnode
/// whose minor carries the instance number, recorded in the parent's bitmap; the parent is
/// marked `VCLONED` and remembers the clone for [`clone_restore`].
pub fn spec_open_clone<G: ProcGlue>(
    vp: &'static Vnode<G>,
    mode: i32,
    p: &Thread<G>,
) -> Result<(), Errno> {
    let rdev = vp.rdev();

    // CLONE_DEBUG: not configured.

    if minor(rdev) >= 1 << CLONE_SHIFT {
        return Err(Errno::ENXIO);
    }

    let Some(map) = vp.with_specinfo(Specinfo::bitmap).flatten() else {
        return Err(Errno::ENXIO);
    };
    let nbits = CLONE_MAPSZ * u8::BITS as usize;
    let mut i = 1;
    while i < nbits {
        if isclr(&map, i) {
            setbit(&map, i);
            break;
        }
        i += 1;
    }

    if i == nbits {
        return Err(Errno::EBUSY); // too many open instances
    }

    let Ok(Some(cvp)) = cdevvp::<G>(makedev(
        major(rdev),
        ((i as u32) << CLONE_SHIFT) | minor(rdev),
    )) else {
        clrbit(&map, i);
        return Err(Errno::ENFILE); // out of vnodes
    };

    let _ = vop_unlock(vp);

    let error = devsw::<G>().cdev_open(cvp.rdev(), mode, stat::S_IFCHR as i32, p);

    let _ = vn_lock(vp, LK_EXCLUSIVE | LK_RETRY);

    if let Err(error) = error {
        vput(cvp);
        clrbit(&map, i);
        return Err(error); // device open failed
    }

    cvp.flag_set(VCLONE);

    let _ = cvp.with_specinfo(|si| si.ci_parent.set(Some(vp)));
    let _ = vp.with_specinfo(|si| si.clone.set(Some(cvp)));
    vp.flag_set(VCLONED);

    Ok(()) // device cloned
}

/// `vn_open`'s restore after `VOP_OPEN` of a `VCLONED` vnode: the parent loses `VCLONED`
/// and the clone it recorded, which is returned (the open goes on with it). `None` for a
/// vnode that was not cloned.
pub fn clone_restore<G: ProcGlue>(vp: &'static Vnode<G>) -> Option<&'static Vnode<G>> {
    if vp.flag() & VCLONED == 0 {
        return None;
    }
    vp.flag_clr(VCLONED);
    let ci_vp = vp.with_specinfo(|si| {
        let c = si.clone.get();
        si.clone.set(None);
        c
    });
    match ci_vp.flatten() {
        Some(c) => Some(c),
        None => kpanic(format_args!(
            "vn_open: VCLONED vnode {vp:p} without a clone"
        )),
    }
}

// SPECHASH's mask needs a power of two.
const _: () = assert!(SPECHSZ.is_power_of_two());
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use std::vec::Vec;
    use std::{assert, assert_eq, vec};

    use super::*;
    use crate::fs::subr::getnewvnode_id;
    use crate::fs::testfs::{TestGlue, setup_root};
    use crate::fs::ufs::ffs::testffs::{self, attach, crafted, devvp, pattern, set_disk};
    use crate::fs::vnode::{LK_EXCLUSIVE, LK_RETRY, VT_NON, VopsId, vn_lock};
    use crate::fs::vops::vop_unlock;
    use sysdefs::file::uio::{Iovec, UioRw, UioSeg};

    #[test]
    fn a_cloning_device_s_aliases_share_its_bitmap() {
        let (_g, _mp) = setup_root();
        let dev = makedev(3, 0);
        let parent = cdevvp::<TestGlue>(dev).unwrap().unwrap();
        let map = parent
            .with_specinfo(Specinfo::bitmap)
            .flatten()
            .expect("a clone bitmap");
        let alias = getnewvnode_id::<TestGlue>(VT_NON, None, VopsId::SPEC).unwrap();
        alias.set_vtype(VCHR);
        assert!(super::super::subr::checkalias(alias, dev, None).is_none());
        let amap = alias
            .with_specinfo(Specinfo::bitmap)
            .flatten()
            .expect("the alias's");
        assert!(PoolArc::ptr_eq(&map, &amap));
        setbit(&map, 5);
        assert!(!isclr(&amap, 5));
        clrbit(&amap, 5);
        assert!(isclr(&map, 5));
        // A clone (an instance in the minor's upper bits) gets none.
        let clone = cdevvp::<TestGlue>(makedev(3, 1 << CLONE_SHIFT))
            .unwrap()
            .unwrap();
        assert!(clone.with_specinfo(Specinfo::bitmap).flatten().is_none());
    }

    #[test]
    fn clone_restore_takes_back_the_recorded_clone_once() {
        let (_g, _mp) = setup_root();
        let parent = cdevvp::<TestGlue>(makedev(3, 0)).unwrap().unwrap();
        assert!(clone_restore(parent).is_none(), "not VCLONED");
        let clone = cdevvp::<TestGlue>(makedev(3, 2 << CLONE_SHIFT))
            .unwrap()
            .unwrap();
        let _ = parent.with_specinfo(|si| si.clone.set(Some(clone)));
        parent.flag_set(VCLONED);
        assert!(clone_restore(parent).is_some_and(|c| core::ptr::eq(c, clone)));
        assert_eq!(parent.flag() & VCLONED, 0);
        assert!(clone_restore(parent).is_none());
    }

    /// The provided entries call the row of the device's major: the test switch's tty, disk
    /// and cloning rows answer their own `d_type`, `d_flags` and entries.
    #[test]
    fn the_switch_s_entries_call_the_major_s_row() {
        use crate::fs::testfs::{CLOSES, OPENS, test_thread};
        let (_g, p) = test_thread();
        let sw = devsw::<TestGlue>();
        assert_eq!(sw.cdev_type(1), D_TTY);
        assert_eq!(sw.cdev_type(2), D_DISK);
        assert_eq!(sw.bdev_type(2), D_DISK);
        assert_eq!(sw.bdev_type(1), 0);
        assert_eq!(sw.cdev_flags(3), D_CLONE);
        assert_eq!(sw.cdev_flags(1), 0);
        let opens = OPENS.load(Ordering::SeqCst);
        assert_eq!(sw.cdev_open(makedev(1, 0), 0, 0, p), Ok(()));
        assert!(OPENS.load(Ordering::SeqCst) > opens);
        let closes = CLOSES.load(Ordering::SeqCst);
        assert_eq!(sw.bdev_close(makedev(2, 0), 0, 0, None), Ok(()));
        assert!(CLOSES.load(Ordering::SeqCst) > closes);
        let mut data = [0u8; 4];
        assert_eq!(
            sw.cdev_ioctl(makedev(2, 0), 0, &mut data, 0, p),
            Err(Errno::ENOTTY)
        );
        crate::fs::testfs::set_psize(77);
        assert_eq!(sw.bdev_psize(makedev(2, 1)), 77);
    }

    /// A row's identity is its type: `cdev_is` true for the row's driver, false for another
    /// and for the empty row; `chr_major_of` finds the first row of a driver, misses one no
    /// row has.
    #[test]
    fn cdev_is_and_chr_major_of_ask_the_row_s_type() {
        use crate::dev::conf::NotDef;
        use crate::fs::testfs::{TestBdev, TestCdev, test_thread};
        let (_g, _p) = test_thread();
        assert!(cdev_is::<TestGlue, TestCdev>(1));
        // Past the table: the empty row, never a driver's.
        assert!(!cdev_is::<TestGlue, TestCdev>(200));
        assert!(cdev_is::<TestGlue, NotDef>(200));
        assert!(bdev_is::<TestGlue, NotDef>(200));
        assert!(!cdev_is::<TestGlue, NotDef>(1));
        assert!(bdev_is::<TestGlue, TestBdev>(2));
        assert!(!bdev_is::<TestGlue, NotDef>(2));
        assert_eq!(chr_major_of::<TestGlue, TestCdev>(), Some(0));
        assert_eq!(chr_major_of::<TestGlue, NotDef>(), None);
    }

    #[test]
    fn spechash_is_the_c_s() {
        assert_eq!(spechash(0), 0);
        assert_eq!(
            spechash(makedev(3, 0)),
            ((makedev(3, 0) >> 5) + makedev(3, 0)) as usize & 63
        );
        let mut r = 0;
        assert_eq!(spec_pathconf(_PC_LINK_MAX, &mut r), Ok(()));
        assert_eq!(r, LINK_MAX as Register);
        assert_eq!(spec_pathconf(-1, &mut r), Err(Errno::EINVAL));
    }

    /// `n` bytes at `off` of testffs's block device by `spec_read`: the result and the bytes.
    fn bdev_read(off: usize, n: usize) -> (Result<(), Errno>, Vec<u8>) {
        bdev_read_by(off, n, None)
    }

    /// [`bdev_read`] for the thread `p`.
    fn bdev_read_by(
        off: usize,
        n: usize,
        p: Option<&Thread<TestGlue>>,
    ) -> (Result<(), Errno>, Vec<u8>) {
        let mut out = vec![0xa5u8; n];
        let mut iov = [Iovec::new()];
        let mut uio = Uio::kernel_read(&mut iov, &mut out, p);
        uio.uio_offset = off as i64;
        let vp = devvp();
        vn_lock(vp, LK_EXCLUSIVE | LK_RETRY).unwrap();
        let r = spec_read(vp, &mut uio, 0);
        vop_unlock(vp).unwrap();
        let got = n - uio.uio_resid;
        out.truncate(got);
        (r, out)
    }

    /// `data` written at `off` of it by `spec_write`: the result and how many bytes went.
    fn bdev_write(off: usize, data: &[u8]) -> (Result<(), Errno>, usize) {
        bdev_write_by(off, data, None)
    }

    /// [`bdev_write`] for the thread `p`.
    fn bdev_write_by(
        off: usize,
        data: &[u8],
        p: Option<&Thread<TestGlue>>,
    ) -> (Result<(), Errno>, usize) {
        let mut iov = [Iovec {
            iov_base: data.as_ptr().cast_mut().cast(),
            iov_len: data.len(),
        }];
        let mut uio = Uio {
            uio_iov: &mut iov,
            uio_offset: off as i64,
            uio_resid: data.len(),
            uio_segflg: UioSeg::UIO_SYSSPACE,
            uio_rw: UioRw::UIO_WRITE,
            uio_procp: p,
        };
        let vp = devvp();
        vn_lock(vp, LK_EXCLUSIVE | LK_RETRY).unwrap();
        let r = spec_write(vp, &mut uio, 0);
        vop_unlock(vp).unwrap();
        (r, data.len() - uio.uio_resid)
    }

    /// The disk blocks that the cache has of the device before a test uses it: none, some
    /// that begin or cut its blocks, and all.
    fn cached(size: usize) -> [Vec<usize>; 4] {
        let all = (0..size).step_by(512);
        [
            Vec::new(),
            all.clone().step_by(3).collect(),
            all.clone().step_by(8).collect(),
            all.collect(),
        ]
    }

    #[test]
    fn a_block_device_is_read_to_its_end() {
        // OPENBSD_BUGS, 1077.
        let (_g, _p) = attach(Vec::new());
        for sectors in 1..=25 {
            let disk = pattern(sectors * 512, 5);
            crafted::read_device(&[]);
            set_disk(disk.to_vec());
            for some in cached(disk.len()) {
                for (off, n) in [(0, disk.len() + 5000), (300, 100), (500, 6000)] {
                    crafted::read_device(&some);
                    let want = &disk[off.min(disk.len())..(off + n).min(disk.len())];
                    let (r, got) = bdev_read(off, n);
                    assert_eq!(
                        (r, got.len()),
                        (Ok(()), want.len()),
                        "{sectors} {off} {some:?}"
                    );
                    assert!(got == want, "{sectors} {off} {some:?}");
                }
            }
            // At the end there is nothing.
            assert_eq!(
                bdev_read(disk.len(), 100),
                (Ok(()), Vec::new()),
                "{sectors}"
            );
        }
    }

    #[test]
    fn a_block_device_is_read_block_by_block_from_a_longer_buffer() {
        // The cache may have a file system's block of 16 KB and, later, the device's own.
        let (_g, _p) = attach(pattern(32 << 10, 5).to_vec());
        crafted::read_device(&[]);
        let (t, r) = bio::bread(&devvp().bufs, 0, 16 << 10);
        assert_eq!((t.bytes().len(), r), (16 << 10, Ok(())));
        bio::brelse(t);
        assert_eq!(bdev_write(5000, b"new"), (Ok(()), 3));
        let mut want = pattern(32 << 10, 5);
        want[5000..5003].copy_from_slice(b"new");
        let (r, got) = bdev_read(0, 40 << 10);
        assert_eq!((r, got.len()), (Ok(()), 32 << 10));
        assert!(got == want[..]);
    }

    std::thread_local! {
        /// The type and `p_fragblock` of the partition that the test's label describes.
        static LABEL: core::cell::Cell<(u8, u8)> = const { core::cell::Cell::new((0, 0)) };
    }

    /// Gives testffs's device a driver whose label has its partition so.
    fn labelled(fstype: u8, fragblock: u8) {
        LABEL.set((fstype, fragblock));
        crate::fs::testfs::set_bdev_ioctl(Some(|dev, cmd, data| {
            assert_eq!(cmd, DIOCGDINFO);
            let mut lp = Disklabel::zeroed();
            let pp = &mut lp.d_partitions[diskpart(dev) as usize];
            (pp.p_fstype, pp.p_fragblock) = LABEL.get();
            data.copy_from_slice(lp.as_bytes());
            Ok(())
        }));
    }

    #[test]
    fn a_block_device_s_block_is_its_label_s() {
        use sysdefs::dev::disklabel::{FS_MSDOS, disklabelv1_ffs_fragblock as fragblock};
        let (_g, p) = attach(Vec::new());
        let bsize = || spec_bsize(devvp(), Some(p));
        // A driver with no label.
        assert_eq!(bsize(), BLKDEV_IOSIZE);
        for (fsize, frag) in [(512, 8), (2048, 8), (4096, 8), (4096, 1), (8192, 8)] {
            labelled(FS_BSDFFS, fragblock(fsize, frag));
            assert_eq!(bsize(), (fsize * frag) as i32);
            labelled(FS_MSDOS, fragblock(fsize, frag));
            assert_eq!(bsize(), BLKDEV_IOSIZE);
        }
        // OPENBSD_BUGS, 1240: whatever a label says, a size that a buffer can have.
        for i in 0..=u8::MAX {
            labelled(FS_BSDFFS, i);
            let want = match (i >> 3, i & 7) {
                (_, 0) | (5.., _) => BLKDEV_IOSIZE,
                (b, _) => 4096 << b,
            };
            assert_eq!(bsize(), want, "{i:#x}");
        }
        assert_eq!(spec_bsize(devvp(), None), BLKDEV_IOSIZE);
        crate::fs::testfs::set_bdev_ioctl(None);
    }

    #[test]
    fn a_labelled_device_is_read_and_written_in_its_blocks() {
        let (_g, p) = attach(pattern(40 << 10, 5).to_vec());
        labelled(
            FS_BSDFFS,
            sysdefs::dev::disklabel::disklabelv1_ffs_fragblock(2048, 8),
        );
        crafted::read_device(&[]);
        let blocks = |want: [bool; 3]| {
            for (i, want) in want.into_iter().enumerate() {
                let bn = btodb((i * 16) as i64 * 1024);
                assert_eq!(bio::incore(&devvp().bufs, bn), want, "{i}");
                // No buffer of the default size beside the block's.
                assert!(!bio::incore(&devvp().bufs, bn + btodb(4096)), "{i}");
            }
        };
        blocks([false; 3]);
        assert_eq!(bdev_write_by(5000, b"new", Some(p)), (Ok(()), 3));
        blocks([true, false, false]);
        let mut want = pattern(40 << 10, 5);
        want[5000..5003].copy_from_slice(b"new");
        // To the device's end, which cuts the third block.
        let (r, got) = bdev_read_by(0, 64 << 10, Some(p));
        assert_eq!((r, got.len()), (Ok(()), want.len()));
        assert!(got == want[..]);
        assert!(bio::incore(&devvp().bufs, btodb(32 << 10)));
        crafted::read_device(&[]);
        assert!(testffs::disk() == want[..]);
        crate::fs::testfs::set_bdev_ioctl(None);
    }

    #[test]
    fn a_block_device_is_written_to_its_end() {
        // OPENBSD_BUGS, 1077.
        let (_g, _p) = attach(Vec::new());
        for sectors in 1..=25 {
            let disk = pattern(sectors * 512, 5);
            let new = pattern(disk.len() + 5000, 11);
            for some in cached(disk.len()) {
                for (off, n) in [(0, new.len()), (300, 100), (500, 6000)] {
                    crafted::read_device(&[]);
                    set_disk(disk.to_vec());
                    crafted::read_device(&some);
                    let n = n.min(new.len());
                    let fits = n.min(disk.len().saturating_sub(off));
                    let r = bdev_write(off, &new[..n]);
                    assert_eq!(r, (Ok(()), fits), "{sectors} {off} {some:?}");
                    crafted::read_device(&[]);
                    let mut want = disk.to_vec();
                    want[off..off + fits].copy_from_slice(&new[..fits]);
                    assert!(testffs::disk() == want, "{sectors} {off} {some:?}");
                }
            }
        }
    }
}
/* </TESTS> */
