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
 * Copyright (c) 1990, 1993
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
/* </LICENSES> */

/* <CODE> */
//! vnd(4): the vnode disk driver, a disk whose sectors are the bytes of a file (or of a
//! block device): file system images become mountable disks.
//!
//! Upstream: sys/dev/vnd.c @ 3ce1f3f79392
//! LZ: sys/dev/vnd.rs@e8249449d905
//!
//! There is a security issue involved with this driver. Once mounted all access to the
//! contents of the "mapped" file via the special file is controlled by the permissions on
//! the special file, the protection of the mapped file is ignored (effectively, by using
//! root credentials in all transactions).
//!
//! `bsd`'s `vndattach` (`pseudo-device vnd 4` in `pdevinit[]`) calls [`vndattach`], which
//! makes the units `vnd0` .. `vnd3`; they are not in the device tree and have no
//! `cfdriver`, as in C. vnconfig(8) configures a unit over a file with `VNDIOCSET`
//! (`/dev/rvndNc`), which opens the file, records its size and attaches the disk. The block
//! (`bdevsw[14]`) and character (`cdevsw[41]`) entries, `bsd`'s thunks until the device
//! switch moves (N8), read and write the file through [`vndstrategy`], which turns each
//! buffer into a `vn_rdwr` on the file at the partition's offset; an image with no
//! disklabel gets the label [`vndgetdisklabel`] fabricates (the raw partition covers the
//! whole file) plus what `readdisklabel` spoofs from its first sector (a FAT boot sector
//! gives partition `i`).
//!
//! ## Deviations
//! - [`vndgetdisklabel`] builds the label in the caller's local, not in the in-core label
//!   [`vndstrategy`] checks transfers against (the disk's label words are read by the
//!   strategy meanwhile): when no partition is open it first publishes the fabricated label
//!   as `initdisklabel` leaves it (what the C's in-core label holds while `readdisklabel`
//!   reads: the raw partition, the sector size and the geometry do not change during the
//!   read), and `vndopen` and `DIOCRLDINFO` install the result, as rd(4) does. `DIOCWDINFO`
//!   writes a copy of the in-core label for the same reason.
//! - `VNDIOCSET`'s clamped `vnd_keylen` and returned `vnd_size` are written back into the
//!   ioctl buffer only when the ioctl succeeds (`sys_ioctl` copies nothing out on an
//!   error).
//! - The rounding of a request up to a multiple of `d_secsize` divides ([`vnd_round`]);
//!   the C's mask, applied to every request of an unencrypted unit, is right only for a
//!   power of two, and `VNDIOCSET` takes the sector size from the user (`vnconfig -t`'s
//!   disktype, `vnd_secsize`): at another size even an exact request grows to no multiple
//!   of it (1000 bytes at 1000 give 1032) and the label check refuses every transfer with
//!   `EINVAL`, where here such a unit works (the user's F4, 2026-12-19;
//!   `docs/OPENBSD_BUGS.md`, 451).
//! - `VNDIOCCLR` drops the unit's key with its configuration (the C frees `sc_keyctx` and
//!   leaves the pointer until the next `VNDIOCSET`: 452); the schedule is wiped when its
//!   last holder (a transfer in flight) lets it go.
//! - `VNDIOCGET` reads the unit it names under that unit's disk lock, so a `VNDIOCCLR` of it
//!   cannot close the file under its `VOP_GETATTR` (the C takes no lock: 453); the wait
//!   is uninterruptible, so `VNDIOCGET` never answers `EINTR`, as the C's, but it may wait
//!   behind another operation's file I/O on that unit, and `vndclose` behind its
//!   `VOP_GETATTR`.
//! - `VNDIOCSET`'s copy of the user's key is wiped on every path, a failed one included (the
//!   C wipes it only once the schedule is made: 454).
//! - `vndbdevsize` asks the block device for its label (`VOP_IOCTL(DIOCGDINFO)`) and reads
//!   the partition's size from it, where the C asks `DIOCGPART` for pointers into the
//!   driver's in-core label: the same number, the kernel follows no address a driver hands
//!   out (softraid's form). A device that answers neither gives 0, as the C.
//! - A buffer the kernel has by address only (physio's window, a softraid chunk's
//!   transfer) is transferred through a bounce of `b_bcount` bytes; its copy faulting ends
//!   the transfer with the copy's error (`EFAULT`) and `B_ERROR`, nothing transferred. A
//!   read copies back the bytes the file gave (`b_bcount - b_resid`); the C's buffer keeps
//!   whatever its tail held.
//! - Kept as the C (455): an encrypted transfer whose length is not a multiple of
//!   `DEV_BSIZE` (a unit configured with a sector size such as 768, `vnconfig -t`) leaves
//!   its tail past the last whole `DEV_BSIZE` in plaintext on the file, as OpenBSD writes
//!   it, so an image written by OpenBSD reads back the same here.
//! - `VNDDEBUG`'s `DNPRINTF` tracing is not configured (it is off in GENERIC); the
//!   `DIAGNOSTIC` "sloppy" message is behind the `diagnostic` feature.
//!
//! ## Redesign
//! - N7.12b part E (N7.7e): LZ's `struct vnd_softc` (a `#[repr(C)]` legacy device with its
//!   `DiskSlot`, the mutable members in `Cell`s, `sc_keyctx` a `malloc`'d pointer, the
//!   softcs an `AtomicPtr` to a `mallocarray` read through `unsafe`) -> [`VndUnit`]: the
//!   name, the disk ([`DiskRef`]) and the configuration [`VndState`] inside the mutex that
//!   guards it, in a table [`vndattach`] fills once ([`OnceStatic`]`<MArray<VndUnit>>`, the
//!   C's `mallocarray`). The file is the vnode's buffer list (`&'static VnodeBufs`, the
//!   vnode recovered by its owner's type, as softraid's chunks), the credentials a counted
//!   [`CredRef`] and the key a counted Blowfish schedule (`MArc<MBox<BlfCtx>>`, keyed in
//!   place, wiped when dropped).
//! - [`vndstrategy`] takes the busy buffer as its token ([`BufRef`]): one hold of the
//!   unit's mutex copies out the vnode and counted handles of the credentials and the key
//!   (the C reads the softc with no lock; a `VNDIOCCLR` racing a transfer can no longer
//!   free what it uses), then the C's rounding, bounds check and `vn_rdwr` over the
//!   buffer's view (LZ's `vnd_rdwr`, an iovec made from `b_data`'s address, is gone). A
//!   buffer with no view goes through a bounce (`MArray<u8>`, `M_WAITOK`) and
//!   `BufRef::data_read`/`data_write`: one more copy of at most `MAXPHYS` (N12's line,
//!   until `b_data` is typed over typed pages). The encryption walks the buffer's whole
//!   `DEV_BSIZE` sectors as arrays (`as_chunks_mut`), the C's `size / bsize` loop.
//! - The disk lock is a guard dropped on every path; `VNDIOCSET`'s `goto fail` is a
//!   labelled block; the configuration is written inside the unit's mutex under the disk
//!   lock, as the C writes it under `disk_lock`, and `vndclear` takes it out before it
//!   closes the file.
//! - N8.8b: [`VndDev`] is vnd(4)'s row in both tables of the device switch, its entries the
//!   functions below.

use core::marker::PhantomData;
use core::mem;

use hal::cpu::intr::IPL_NONE;
use hal::mem::explicit_bzero;
use hal::mem::malloc::{M_NOWAIT, M_WAITOK, MArc, MArray, MBox};
use hal::mem::pod;
use hal::sync::mutex::Mutexed;
use hal::sync::once::OnceStatic;
use hal::user::{UserPtr, bytes_of_mut};
use libkern::string::strlcpy::strlcpy;
use sysdefs::base::errno::Errno;
use sysdefs::base::pod::AbiPod;
use sysdefs::base::types::{Daddr, Dev, Off, major};
use sysdefs::dev::disklabel::{
    DISKMAGIC, Disklabel, disklabeldev, diskpart, diskunit, dl_getpsize, dl_setdsize,
};
use sysdefs::dev::dkio::{
    DIOCGDINFO, DIOCGPART, DIOCGPDINFO, DIOCRLDINFO, DIOCSDINFO, DIOCWDINFO, Partinfo,
};
use sysdefs::dev::vndioctl::{VNDIOCCLR, VNDIOCGET, VNDIOCSET, VNDNLEN, VndIoctl, VndUser};
use sysdefs::file::fcntl::{FREAD, FWRITE};

use crate::assert::kpanic;
use crate::base::log::snprintf;
use crate::base::prf::printf;
use crate::dev::conf::{BlockDevice, CharDevice, DevKind};
use crate::dev::device::M_DEVBUF;
use crate::dev::disk::{
    Disk, DiskRef, LabelGeom, bounds_check_with_label, disk_attach_unit, disk_closepart,
    disk_detach, disk_openpart, dkcksum, initdisklabel, setdisklabel,
};
use crate::dev::disksubr::{readdisklabel, writedisklabel};
use crate::file::uio::{Uio, UioRw};
use crate::fs::bio::{VnodeBufs, biodone, biowait};
use crate::fs::buf::{B_ERROR, B_READ, B_WRITE, BufRef};
use crate::fs::lookup::ndinit;
use crate::fs::namei::{NiDirp, UNVEIL_READ, UNVEIL_WRITE};
use crate::fs::physio::{minphys, physio};
use crate::fs::vnode::{IO_NOCACHE, IO_NOLIMIT, IO_SYNC, VBLK, Vattr, Vnode};
use crate::fs::vnops::{RdwrBuf, vn_close, vn_open, vn_rdwr};
use crate::fs::vops::{Cred, IoBuf, vop_getattr, vop_ioctl, vop_unlock};
use crate::proc::cred::{CredRef, crdup};
use crate::proc::{ProcGlue, Thread, suser};
use ::crypto::cipher::blf::{BLF_MAXUTILIZED, BlfCtx};

/// `DEV_BSIZE`.
const DEV_BSIZE: usize = 512;

/// `M_TEMP`.
const M_TEMP: i32 = 127;

// sc_flags
/// `VNF_INITED`: the unit is configured over a file.
pub const VNF_INITED: i32 = 0x0001;
/// `VNF_HAVELABEL`: the label has been read.
pub const VNF_HAVELABEL: i32 = 0x0002;
/// `VNF_READONLY`: the file could only be opened for reading.
pub const VNF_READONLY: i32 = 0x0004;

/// The Blowfish schedule of a unit configured with a key: counted, so a transfer in
/// flight keeps it; wiped when the last handle goes (`BlfCtx`'s `Drop`).
type Key = MArc<MBox<BlfCtx>>;

/// What `VNDIOCSET` configures and `vndclear` forgets: `struct vnd_softc`'s members past
/// the device and the disk.
pub struct VndState {
    /// `sc_flags`: flags (`VNF_*`).
    flags: i32,
    /// `sc_type`: `d_type` we are emulating.
    ty: u16,
    /// `sc_size`: size of vnd in sectors.
    size: usize,
    /// `sc_secsize`: sector size in bytes.
    secsize: usize,
    /// `sc_nsectors`: # of sectors per track.
    nsectors: usize,
    /// `sc_ntracks`: # of tracks per cylinder.
    ntracks: usize,
    /// `sc_file`: file we're covering.
    file: [u8; VNDNLEN],
    /// `sc_vp`: the file, by its vnode's buffers (the vnode is their owner).
    vp: Option<&'static VnodeBufs>,
    /// `sc_cred`: credentials (`vndsetcred`'s copy).
    cred: Option<CredRef>,
    /// `sc_keyctx`: key context, `None` without a key.
    key: Option<Key>,
}

impl VndState {
    /// An unconfigured unit.
    const EMPTY: Self = Self {
        flags: 0,
        ty: 0,
        size: 0,
        secsize: 0,
        nsectors: 0,
        ntracks: 0,
        file: [0; VNDNLEN],
        vp: None,
        cred: None,
        key: None,
    };

    /// `VNDRW(v)`: the open mode of the file.
    fn rw(&self) -> i32 {
        if self.flags & VNF_READONLY != 0 {
            FREAD
        } else {
            FREAD | FWRITE
        }
    }
}

/// `struct vnd_softc`: a unit, its disk and its configuration.
pub struct VndUnit {
    /// `sc_dev.dv_xname`, NUL-padded.
    xname: [u8; 16],
    /// `sc_dk`.
    dk: DiskRef,
    /// The rest of the softc, under its mutex (taken alone, never across a sleep).
    st: Mutexed<VndState>,
}

impl VndUnit {
    /// The unit's name (`vndN`).
    pub fn name(&self) -> &[u8] {
        let n = self.xname.iter().position(|&c| c == 0).unwrap_or(16);
        &self.xname[..n]
    }

    /// The disk.
    pub fn disk(&self) -> &DiskRef {
        &self.dk
    }

    /// `sc_flags`.
    pub fn flags(&self) -> i32 {
        self.st.lock().flags
    }
}

/// vnd(4)'s two rows of the device switch, `cdev_disk_init(NVND,vnd)` and
/// `bdev_disk_init(NVND,vnd)`: one driver, one type, both roles.
pub struct VndDev<G>(PhantomData<fn() -> G>);

impl<G> VndDev<G> {
    /// The row (zero-sized), for the machine's table.
    pub const NEW: Self = Self(PhantomData);
}

/// `vnd_softc`, `numvnd`: the units [`vndattach`] made.
static VND: OnceStatic<MArray<VndUnit>> = OnceStatic::new();

/// The units (none before [`vndattach`]).
fn units() -> &'static [VndUnit] {
    VND.get().map_or(&[], |u| &u[..])
}

/// `numvnd`: the units [`vndattach`] made.
pub fn numvnd() -> usize {
    units().len()
}

/// `&vnd_softc[unit]`, or `None` when `unit >= numvnd` (the C's `ENXIO` checks).
pub fn vnd_unit(unit: u32) -> Option<&'static VndUnit> {
    units().get(usize::try_from(unit).ok()?)
}

/// The vnode whose buffers `bufs` are.
fn vnode_of<G: ProcGlue>(bufs: &'static VnodeBufs) -> &'static Vnode<G> {
    match bufs.owner().as_any().downcast_ref::<Vnode<G>>() {
        Some(vp) => vp,
        None => kpanic(format_args!("vnd: a file that is not a vnode")),
    }
}

/// `vndencrypt`: encrypts (or decrypts) `addr`, the sectors from `off` on, a `DEV_BSIZE`
/// sector at a time in CBC mode, each with the encrypted sector number as its IV. Only
/// whole sectors are encrypted, as the C's `size / bsize` loop: a tail shorter than
/// `DEV_BSIZE` stays as it is (OPENBSD_BUGS 455, kept as the C).
pub fn vndencrypt(ctx: &BlfCtx, addr: &mut [u8], off: Daddr, encrypt: bool) {
    for (off, sector) in (off..).zip(addr.as_chunks_mut::<DEV_BSIZE>().0) {
        let mut iv = off.to_ne_bytes();
        ctx.ecb_encrypt(&mut iv);
        if encrypt {
            ctx.cbc_encrypt(&iv, sector);
        } else {
            ctx.cbc_decrypt(&iv, sector);
        }
    }
}

/// `vndattach(num)`: makes `num` units; called by `main()` at boot time, once.
pub fn vndattach(num: i32) {
    let Ok(n) = usize::try_from(num) else {
        return;
    };
    if n == 0 {
        return;
    }
    let made = MArray::new(M_DEVBUF, M_NOWAIT, n, |i| {
        let mut xname = [0u8; 16];
        let len = snprintf(&mut xname, format_args!("vnd{i}"));
        // disk_construct, with the name VNDIOCSET's attach gives (the unit's own xname).
        let dk = Disk::new(&xname[..len.min(15)], 0);
        VndUnit {
            xname,
            dk,
            st: Mutexed::new(IPL_NONE, VndState::EMPTY),
        }
    });
    let Some(made) = made else {
        printf(format_args!("WARNING: no memory for vnode disks\n"));
        return;
    };
    if VND.set(made).is_err() {
        kpanic(format_args!("vndattach: called twice"));
    }
}

/// `vndopen`.
pub fn vndopen<G: ProcGlue>(dev: Dev, flags: i32, mode: i32) -> Result<(), Errno> {
    let u = vnd_unit(diskunit(dev)).ok_or(Errno::ENXIO)?;

    // The lock's drop is `bad:`'s disk_unlock.
    let _lock = u.dk.lock()?;

    let fl = u.st.lock().flags;
    if flags & FWRITE != 0 && fl & VNF_READONLY != 0 {
        return Err(Errno::EROFS);
    }

    let mut haslabel = fl & VNF_HAVELABEL != 0;
    if fl & VNF_INITED != 0 && !haslabel && u.dk.openmask() == 0 {
        u.st.lock().flags |= VNF_HAVELABEL;
        haslabel = true;
        let mut lp = Disklabel::zeroed();
        let _ = vndgetdisklabel::<G>(dev, u, &mut lp, false);
        u.dk.label_store(&lp);
    }

    disk_openpart(&u.dk, diskpart(dev), mode, haslabel)
}

/// `vndgetdisklabel`: load the label information on the named device: the label the
/// geometry of `VNDIOCSET` gives (one partition, the raw one, covering the file), then
/// what `readdisklabel` finds or spoofs.
pub fn vndgetdisklabel<G: ProcGlue>(
    dev: Dev,
    u: &VndUnit,
    lp: &mut Disklabel,
    spoofonly: bool,
) -> Result<(), Errno> {
    let (secsize, nsectors, ntracks, size, ty) = {
        let st = u.st.lock();
        (st.secsize, st.nsectors, st.ntracks, st.size, st.ty)
    };
    *lp = Disklabel::zeroed();

    // `VNDIOCSET` checked that the geometry fits the label's 32-bit fields.
    lp.d_secsize = secsize as u32;
    lp.d_nsectors = nsectors as u32;
    lp.d_ntracks = ntracks as u32;
    lp.d_secpercyl = lp.d_ntracks.wrapping_mul(lp.d_nsectors);
    if lp.d_secpercyl != 0 {
        lp.d_ncylinders = (size / lp.d_secpercyl as usize) as u32;
    }

    strncpy(&mut lp.d_typename, b"vnd device");
    lp.d_type = ty;
    strncpy(&mut lp.d_packname, b"fictitious");
    dl_setdsize(lp, size as u64);
    lp.d_version = 1;

    lp.d_magic = DISKMAGIC;
    lp.d_magic2 = DISKMAGIC;
    lp.d_checksum = dkcksum(lp);

    // The label vndstrategy checks the reads below against (the module's deviations).
    if u.dk.openmask() == 0 {
        let mut incore = *lp;
        if initdisklabel(&mut incore).is_ok() {
            u.dk.label_store(&incore);
        }
    }

    // Call the generic disklabel extraction routine
    let mut io = label_io::<G>;
    readdisklabel::<G>(disklabeldev(dev), &mut io, lp, spoofonly)
}

/// `strncpy(dst, src, sizeof(dst))`: `src`, then NULs to the end of `dst`.
fn strncpy(dst: &mut [u8], src: &[u8]) {
    let n = src.len().min(dst.len());
    dst[..n].copy_from_slice(&src[..n]);
    dst[n..].fill(0);
}

/// `vndclose`.
pub fn vndclose(dev: Dev, _flags: i32, mode: i32) -> Result<(), Errno> {
    let u = vnd_unit(diskunit(dev)).ok_or(Errno::ENXIO)?;

    let _lock = u.dk.lock_nointr();

    disk_closepart(&u.dk, diskpart(dev), mode);

    // The C keeps, under `#if 0`, a reset of VNF_HAVELABEL once the last partition closes.

    // The lock's drop is disk_unlock.
    Ok(())
}

/// What a transfer needs of its unit's configuration, copied out in one hold.
struct Held {
    vp: &'static VnodeBufs,
    cred: Option<CredRef>,
    key: Option<Key>,
}

/// `vndstrategy`: reads or writes the buffer's sectors from or to the file, synchronously.
pub fn vndstrategy<G: ProcGlue>(mut t: BufRef) {
    let dev = t.buf().dev();
    let held = vnd_unit(diskunit(dev)).and_then(|u| {
        let st = u.st.lock();
        if st.flags & VNF_HAVELABEL == 0 {
            return None;
        }
        // VNF_HAVELABEL is only set on a configured unit, which has its vnode.
        Some((
            u,
            Held {
                vp: st.vp?,
                cred: st.cred.clone(),
                key: st.key.clone(),
            },
        ))
    });

    match held {
        None => {
            let b = t.buf();
            b.set_error(Some(Errno::ENXIO));
            // bad:
            b.set(B_ERROR);
            b.set_resid(usize::try_from(b.bcount()).unwrap_or(0));
        }
        Some((u, h)) => {
            let g = u.dk.geom(diskpart(dev));
            vnd_transfer::<G>(u, &mut t, &h, &g);
        }
    }

    // done: (`biodone` masks the block interrupts itself)
    biodone(t);
}

/// `((origbcount + secsize - 1) & ~(secsize - 1))`, by division (the module's deviations):
/// `bcount` up to a multiple of `secsize`; as it is when `secsize` is not positive or
/// `bcount` negative (the bounds check refuses it), the largest count when it overflows.
pub fn vnd_round(bcount: i64, secsize: i64) -> i64 {
    let (Ok(n), Ok(s)) = (u64::try_from(bcount), u64::try_from(secsize)) else {
        return bcount;
    };
    if s == 0 {
        return bcount;
    }
    n.div_ceil(s)
        .checked_mul(s)
        .and_then(|r| i64::try_from(r).ok())
        .unwrap_or(i64::MAX)
}

/// The transfer of [`vndstrategy`], once the unit and its label are known.
fn vnd_transfer<G: ProcGlue>(u: &VndUnit, t: &mut BufRef, h: &Held, g: &LabelGeom) {
    let b = t.buf();
    // Many of the distrib scripts assume they can issue arbitrary sized requests to raw
    // vnd devices irrespective of the emulated disk geometry.
    //
    // To continue supporting this, round the block count up to a multiple of d_secsize for
    // bounds_check_with_label(), and then restore afterwards.
    //
    // We only do this for non-encrypted vnd, because encryption requires operating on
    // blocks at a time.
    let origbcount = b.bcount();
    if h.key.is_none() {
        b.set_bcount(vnd_round(origbcount, i64::from(g.secsize)));
        #[cfg(feature = "diagnostic")]
        if b.bcount() != origbcount {
            G::with_curproc(|p| {
                if let Some(p) = p {
                    let pr = p.process();
                    printf(format_args!(
                        "{}: sloppy {} from proc {} ({}): blkno {} bcount {}\n",
                        crate::base::prf::Str(u.name()),
                        if b.isset(B_READ) { "read" } else { "write" },
                        pr.ps_pid,
                        crate::base::prf::Str(&pr.comm()),
                        b.blkno(),
                        origbcount
                    ));
                }
            });
        }
    }
    #[cfg(not(feature = "diagnostic"))]
    let _ = u;

    if !bounds_check_with_label(b, g) {
        b.set_bcount(origbcount);
        b.set_resid(usize::try_from(origbcount).unwrap_or(0));
        return;
    }

    if origbcount < b.bcount() {
        b.set_bcount(origbcount);
    }

    let off = (g.poffset.wrapping_mul(u64::from(g.secsize)))
        .wrapping_add((b.blkno() as u64).wrapping_mul(DEV_BSIZE as u64)) as Off;
    let blkno = b.blkno();
    let read = b.isset(B_READ);
    let len = usize::try_from(b.bcount()).unwrap_or(0);
    let key: Option<&BlfCtx> = h.key.as_deref().map(|k| &**k);
    let vp = vnode_of::<G>(h.vp);
    let cred = h.cred.as_deref().map_or(Cred::NULL, Cred::real);

    // Use IO_NOLIMIT because upper layer has already checked I/O for limits, so there is
    // no need to do it again.
    //
    // We use IO_NOCACHE because this data should be cached at the upper layer, so there is
    // no need to cache it again.
    let rdwr = |data: &mut [u8], resid: &mut usize| {
        let (rw, buf) = if read {
            (UioRw::UIO_READ, RdwrBuf::Kernel(data))
        } else {
            (UioRw::UIO_WRITE, RdwrBuf::KernelRead(data))
        };
        G::with_curproc(|p| {
            vn_rdwr(
                rw,
                vp,
                buf,
                off,
                IO_NOCACHE | IO_SYNC | IO_NOLIMIT,
                cred,
                Some(resid),
                p,
            )
        })
    };

    let mut resid = len;
    let error = if t.is_mapped() {
        // The C's transfer, through the buffer's view.
        let data = &mut t.data()[..len];
        if let Some(k) = key
            && !read
        {
            vndencrypt(k, data, blkno, true);
        }
        let error = rdwr(data, &mut resid);
        // Data in buffer cache needs to be in clear
        if let Some(k) = key {
            vndencrypt(k, data, blkno, false);
        }
        error
    } else {
        vnd_bounce(t, len, blkno, read, key, &mut resid, rdwr)
    };

    let b = t.buf();
    b.set_resid(resid);
    b.set_error(error.err());
    if error.is_err() {
        b.set(B_ERROR);
    }
}

/// The transfer of a buffer the kernel has by address only: `len` bytes through a bounce,
/// the buffer's bytes copied in before a write and the file's out after a read.
fn vnd_bounce(
    t: &mut BufRef,
    len: usize,
    blkno: Daddr,
    read: bool,
    key: Option<&BlfCtx>,
    resid: &mut usize,
    rdwr: impl FnOnce(&mut [u8], &mut usize) -> Result<(), Errno>,
) -> Result<(), Errno> {
    let Some(mut bounce) = MArray::new(M_TEMP, M_WAITOK, len, |_| 0u8) else {
        return Err(Errno::ENOMEM);
    };
    if !read {
        t.data_read(0, &mut bounce)?;
        if let Some(k) = key {
            vndencrypt(k, &mut bounce, blkno, true);
        }
    }
    rdwr(&mut bounce, resid)?;
    if read {
        if let Some(k) = key {
            vndencrypt(k, &mut bounce, blkno, false);
        }
        let done = len.saturating_sub(*resid);
        t.data_write(0, &bounce[..done])?;
    }
    Ok(())
}

/// The label code's strategy routine (`vndstrategy`, then `biowait`).
fn label_io<G: ProcGlue>(t: BufRef) -> (BufRef, Result<(), Errno>) {
    let Some(r) = t.counted() else {
        kpanic(format_args!("vnd: a label buffer outside the cache"));
    };
    vndstrategy::<G>(t);
    biowait(r)
}

/// `vndread`: the raw device's read, straight into the user's buffer (physio(9)).
pub fn vndread<G: ProcGlue>(dev: Dev, uio: &mut Uio<'_, G>, _flags: i32) -> Result<(), Errno> {
    vnd_physio::<G>(dev, B_READ, uio)
}

/// `vndwrite`: the raw device's write, straight from the user's buffer (physio(9)).
pub fn vndwrite<G: ProcGlue>(dev: Dev, uio: &mut Uio<'_, G>, _flags: i32) -> Result<(), Errno> {
    vnd_physio::<G>(dev, B_WRITE, uio)
}

/// `physio(vndstrategy, dev, flags, minphys, uio)` for the current thread.
fn vnd_physio<G: ProcGlue>(dev: Dev, flags: i64, uio: &mut Uio<'_, G>) -> Result<(), Errno> {
    G::with_curproc(|p| {
        let Some(p) = p else {
            kpanic(format_args!("physio: no curproc"));
        };
        physio(&mut vndstrategy::<G>, dev, flags, minphys, uio, p)
    })
}

/// `vndbdevsize`: the size in sectors of the partition a block device vnode is, from its
/// driver's label (the module's deviations); 0 when the driver cannot tell.
pub fn vndbdevsize<G: ProcGlue>(vp: &'static Vnode<G>, p: &Thread<G>) -> usize {
    let mut lp = Disklabel::zeroed();
    if vop_ioctl(
        vp,
        DIOCGDINFO,
        bytes_of_mut(core::slice::from_mut(&mut lp)),
        FREAD,
        Cred::NOCRED,
        p,
    )
    .is_err()
    {
        return 0;
    }
    lp.d_partitions
        .get(diskpart(vp.rdev()) as usize)
        .map_or(0, |part| dl_getpsize(part) as usize)
}

/// `*(T *)addr`: the ioctl's argument, `EINVAL` for a request too short (the ioctl layer's
/// `IOCPARM_LEN` copy never is).
fn ioctl_arg<T: AbiPod>(data: &[u8]) -> Result<T, Errno> {
    pod::at(data, 0).ok_or(Errno::EINVAL)
}

/// `*(T *)addr = *v`: the ioctl's answer, `EINVAL` for a request too short.
fn ioctl_ret<T: AbiPod>(data: &mut [u8], v: &T) -> Result<(), Errno> {
    if pod::put(data, 0, v) {
        Ok(())
    } else {
        Err(Errno::EINVAL)
    }
}

/// `vndioctl`.
pub fn vndioctl<G: ProcGlue>(
    dev: Dev,
    cmd: u64,
    addr: &mut [u8],
    flag: i32,
    p: &Thread<G>,
) -> Result<(), Errno> {
    let unit = diskunit(dev);

    suser(p)?;
    let u = vnd_unit(unit).ok_or(Errno::ENXIO)?;

    match cmd {
        VNDIOCSET => vndioctl_set::<G>(dev, u, addr, p),

        VNDIOCCLR => {
            let _lock = u.dk.lock()?;
            if u.st.lock().flags & VNF_INITED == 0 {
                return Err(Errno::ENXIO);
            }

            // Don't unconfigure if any other partitions are open or if both the character
            // and block flavors of this partition are open.
            let pmask = 1u64 << diskpart(dev);
            if u.dk.openmask() & !pmask != 0
                || (u.dk.bopenmask() & pmask != 0 && u.dk.copenmask() & pmask != 0)
            {
                return Err(Errno::EBUSY);
            }

            // Free crypto key: it goes with the configuration (wiped with its last handle).
            vndclear::<G>(u);

            // Detach the disk.
            disk_detach(&u.dk);
            // The lock's drop is disk_unlock.
            Ok(())
        }

        VNDIOCGET => {
            let mut vnu: VndUser = ioctl_arg(addr)?;

            if vnu.vnu_unit == -1 {
                vnu.vnu_unit = unit as i32;
            }
            if usize::try_from(vnu.vnu_unit).is_ok_and(|n| n >= numvnd()) {
                return Err(Errno::ENXIO);
            }
            if vnu.vnu_unit < 0 {
                return Err(Errno::EINVAL);
            }

            let u = vnd_unit(vnu.vnu_unit as u32).ok_or(Errno::ENXIO)?;

            // The named unit's disk lock keeps a VNDIOCCLR out (453); uninterruptible, as
            // the C's VNDIOCGET never sleeps interruptibly.
            let _lock = u.dk.lock_nointr();
            let (fl, vp) = {
                let st = u.st.lock();
                if st.flags & VNF_INITED != 0 {
                    strlcpy(&mut vnu.vnu_file, &st.file);
                }
                (st.flags, st.vp)
            };
            match vp {
                Some(vp) if fl & VNF_INITED != 0 => {
                    let mut vattr = Vattr::new();
                    vop_getattr(vnode_of::<G>(vp), &mut vattr, Cred::real(p.ucred()), p)?;
                    vnu.vnu_dev = vattr.va_fsid as Dev;
                    vnu.vnu_ino = vattr.va_fileid;
                }
                _ => {
                    vnu.vnu_dev = 0;
                    vnu.vnu_ino = 0;
                }
            }

            ioctl_ret(addr, &vnu)
        }

        DIOCRLDINFO | DIOCGPDINFO | DIOCGDINFO | DIOCGPART | DIOCWDINFO | DIOCSDINFO => {
            if u.st.lock().flags & VNF_HAVELABEL == 0 {
                return Err(Errno::ENOTTY);
            }
            vndioctl_label::<G>(dev, u, cmd, addr, flag)
        }

        _ => Err(Errno::ENOTTY),
    }
}

/// The label ioctls of a labelled unit.
fn vndioctl_label<G: ProcGlue>(
    dev: Dev,
    u: &VndUnit,
    cmd: u64,
    addr: &mut [u8],
    flag: i32,
) -> Result<(), Errno> {
    match cmd {
        DIOCRLDINFO => {
            let mut lp = Disklabel::zeroed();
            let _ = vndgetdisklabel::<G>(dev, u, &mut lp, false);
            u.dk.label_store(&lp);
            Ok(())
        }

        DIOCGPDINFO => {
            let mut lp = Disklabel::zeroed();
            let _ = vndgetdisklabel::<G>(dev, u, &mut lp, true);
            ioctl_ret(addr, &lp)
        }

        DIOCGDINFO => {
            let mut lp = Disklabel::zeroed();
            u.dk.label(&mut lp);
            ioctl_ret(addr, &lp)
        }

        DIOCGPART => {
            let pi = Partinfo {
                disklab: u.dk.label_ptr().addr(),
                part: u.dk.partition_ptr(diskpart(dev)).addr(),
            };
            ioctl_ret(addr, &pi)
        }

        // DIOCWDINFO, DIOCSDINFO
        _ => {
            if flag & FWRITE == 0 {
                return Err(Errno::EBADF);
            }

            let _lock = u.dk.lock()?;

            let mut nlp: Disklabel = ioctl_arg(addr)?;
            let mut olp = Disklabel::zeroed();
            u.dk.label(&mut olp);
            let mut error = setdisklabel(&mut olp, &mut nlp, /* sc->sc_dk.dk_openmask */ 0);
            if error.is_ok() {
                u.dk.label_store(&olp);
                if cmd == DIOCWDINFO {
                    let mut io = label_io::<G>;
                    error = writedisklabel(disklabeldev(dev), &mut io, &mut olp);
                }
            }

            // The lock's drop is disk_unlock.
            error
        }
    }
}

/// `char key[BLF_MAXUTILIZED]` of `VNDIOCSET`, wiped when it goes (454).
struct KeyBuf([u8; BLF_MAXUTILIZED]);

impl Drop for KeyBuf {
    fn drop(&mut self) {
        explicit_bzero(&mut self.0);
    }
}

/// `VNDIOCSET`: configure the unit over the file `vnd_file` names.
fn vndioctl_set<G: ProcGlue>(
    dev: Dev,
    u: &VndUnit,
    addr: &mut [u8],
    p: &Thread<G>,
) -> Result<(), Errno> {
    let mut vio: VndIoctl = ioctl_arg(addr)?;
    let mut name = [0u8; VNDNLEN];
    let mut key = KeyBuf([0u8; BLF_MAXUTILIZED]);

    if u.st.lock().flags & VNF_INITED != 0 {
        return Err(Errno::EBUSY);
    }

    // Geometry eventually has to fit into label fields
    let uint_max = u32::MAX as usize;
    if vio.vnd_secsize > uint_max
        || vio.vnd_secsize == 0
        || vio.vnd_ntracks > uint_max
        || vio.vnd_nsectors > uint_max
    {
        return Err(Errno::EINVAL);
    }

    UserPtr::<u8>::new(vio.vnd_file).copyinstr(&mut name)?;

    if vio.vnd_keylen > 0 {
        if vio.vnd_keylen as usize > key.0.len() {
            vio.vnd_keylen = key.0.len() as i32;
        }

        UserPtr::<u8>::new(vio.vnd_key).copyin_slice(&mut key.0[..vio.vnd_keylen as usize])?;
    }
    let keylen = usize::try_from(vio.vnd_keylen).unwrap_or(0);

    // Open for read and write first. This lets vn_open() weed out directories, sockets,
    // etc. so we don't have to worry about them.
    let mut rw = FREAD | FWRITE;
    let vp = {
        let mut nd = ndinit(0, 0, NiDirp::Sys(&name), p);
        nd.ni_unveil = UNVEIL_READ | UNVEIL_WRITE;
        let mut error = vn_open(&mut nd, FREAD | FWRITE, 0);
        if error == Err(Errno::EROFS) {
            nd = ndinit(0, 0, NiDirp::Sys(&name), p);
            nd.ni_unveil = UNVEIL_READ | UNVEIL_WRITE;
            rw = FREAD;
            error = vn_open(&mut nd, FREAD, 0);
        }
        error?;
        match nd.ni_vp {
            Some(vp) => vp,
            None => kpanic(format_args!("vndioctl: vn_open without a vnode")),
        }
    };
    let mut vplocked = true;
    let mut cred: Option<CredRef> = None;

    let error: Errno = 'fail: {
        let mut vattr = Vattr::new();
        if let Err(e) = vop_getattr(vp, &mut vattr, Cred::real(p.ucred()), p) {
            break 'fail e;
        }

        // Cannot put a vnd on top of a vnd
        if major(vattr.va_fsid as Dev) == major(dev) {
            break 'fail Errno::EINVAL;
        }

        match vndsetcred::<G>(p, vp) {
            Ok(c) => cred = Some(c),
            Err(e) => break 'fail e,
        }

        let _ = vop_unlock(vp);
        vplocked = false;

        let size = if vp.vtype() == VBLK {
            // XXX is size 0 ok?
            vndbdevsize::<G>(vp, p)
        } else {
            (vattr.va_size / vio.vnd_secsize as u64) as usize
        };

        let lock = match u.dk.lock() {
            Ok(l) => l,
            Err(e) => break 'fail e,
        };
        if u.st.lock().flags & VNF_INITED != 0 {
            drop(lock);
            break 'fail Errno::EBUSY;
        }

        // The schedule, made before the unit's mutex is taken (the malloc may sleep).
        let ctx = if keylen > 0 {
            let Some(mut ctx) = MBox::new(M_DEVBUF, M_WAITOK, BlfCtx::default()) else {
                kpanic(format_args!("vndioctl: out of memory"));
            };
            ctx.set_key(&key.0[..keylen]);
            explicit_bzero(&mut key.0[..keylen]);
            match MArc::new(M_DEVBUF, M_WAITOK, ctx) {
                Some(k) => Some(k),
                None => kpanic(format_args!("vndioctl: out of memory")),
            }
        } else {
            None
        };

        {
            let mut st = u.st.lock();
            // Set geometry for device.
            st.ty = vio.vnd_type;
            st.secsize = vio.vnd_secsize;
            st.ntracks = vio.vnd_ntracks;
            st.nsectors = vio.vnd_nsectors;
            st.size = size;

            if rw == FREAD {
                st.flags |= VNF_READONLY;
            } else {
                st.flags &= !VNF_READONLY;
            }

            st.file = name;
            st.key = ctx;
            st.vp = Some(&vp.bufs);
            st.cred = cred.take();
            vio.vnd_size = (size as u64).wrapping_mul(vio.vnd_secsize as u64) as Off;
            st.flags |= VNF_INITED;
        }

        // Attach the disk (its dk_name, the unit's xname, given at vndattach's construct).
        disk_attach_unit::<G>(u.name(), diskunit(dev) as i32, &u.dk);

        drop(lock);

        return ioctl_ret(addr, &vio);
    };

    // fail:
    if vplocked {
        let _ = vop_unlock(vp);
    }
    let _ = vn_close(vp, rw, Cred::real(p.ucred()), Some(p));
    // crfree(cred): the unit's reference, never placed, goes.
    drop(cred);
    Err(error)
}

/// `vndsetcred`: duplicate the current processes' credentials. Since we are called only as
/// the result of a SET ioctl and only root can do that, any future access to this "disk"
/// is essentially as root. Note that credentials may change if some other uid can write
/// directly to the mapped file (NFS).
pub fn vndsetcred<G: ProcGlue>(p: &Thread<G>, vp: &'static Vnode<G>) -> Result<CredRef, Errno> {
    let new = crdup(p.ucred());
    let Some(mut buf) = MArray::new(M_TEMP, M_WAITOK, DEV_BSIZE, |_| 0u8) else {
        kpanic(format_args!("vndsetcred: out of memory"));
    };

    // XXX: Horrible kludge to establish credentials for NFS
    let error = vn_rdwr(
        UioRw::UIO_READ,
        vp,
        RdwrBuf::Kernel(&mut buf[..]),
        0,
        0,
        Cred::real(&new),
        None,
        Some(p),
    );

    drop(buf);
    // crfree(new) on an error: the handle's drop.
    error.map(|()| new)
}

/// `vndclear`: closes the file and forgets the configuration (and the key with it).
pub fn vndclear<G: ProcGlue>(u: &VndUnit) {
    let (vp, rw, cred, key) = {
        let mut st = u.st.lock();
        let old = mem::replace(&mut *st, VndState::EMPTY);
        let rw = old.rw();
        (old.vp, rw, old.cred, old.key)
    };
    let Some(vp) = vp else {
        kpanic(format_args!("vndioctl: null vp"));
    };

    G::with_curproc(|p| {
        // XXX
        let _ = vn_close(
            vnode_of::<G>(vp),
            rw,
            cred.as_deref().map_or(Cred::NULL, Cred::real),
            p,
        );
    });
    // crfree(sc->sc_cred), and the key's handle.
    drop(cred);
    drop(key);
}

/// `vndsize`: we don't support swapping to vnd anymore.
pub fn vndsize(_dev: Dev) -> Daddr {
    -1
}

/// `vnddump`: not implemented (the dump's address, a number, is not read).
pub fn vnddump(_dev: Dev, _blkno: Daddr, _va: usize, _size: usize) -> Result<(), Errno> {
    Err(Errno::ENXIO)
}

impl<G: ProcGlue> CharDevice<G> for VndDev<G> {
    fn open(&self, dev: Dev, oflags: i32, devtype: i32, _p: &Thread<G>) -> Result<(), Errno> {
        vndopen::<G>(dev, oflags, devtype)
    }

    fn close(
        &self,
        dev: Dev,
        fflag: i32,
        devtype: i32,
        _p: Option<&Thread<G>>,
    ) -> Result<(), Errno> {
        vndclose(dev, fflag, devtype)
    }

    fn read(&self, dev: Dev, uio: &mut Uio<'_, G>, ioflag: i32) -> Result<(), Errno> {
        vndread::<G>(dev, uio, ioflag)
    }

    fn write(&self, dev: Dev, uio: &mut Uio<'_, G>, ioflag: i32) -> Result<(), Errno> {
        vndwrite::<G>(dev, uio, ioflag)
    }

    fn ioctl(
        &self,
        dev: Dev,
        cmd: u64,
        data: &mut [u8],
        fflag: i32,
        p: &Thread<G>,
    ) -> Result<(), Errno> {
        vndioctl::<G>(dev, cmd, data, fflag, p)
    }

    fn kind(&self) -> DevKind {
        DevKind::Disk
    }
}

impl<G: ProcGlue> BlockDevice<G> for VndDev<G> {
    fn open(&self, dev: Dev, oflags: i32, devtype: i32, _p: &Thread<G>) -> Result<(), Errno> {
        vndopen::<G>(dev, oflags, devtype)
    }

    fn close(
        &self,
        dev: Dev,
        fflag: i32,
        devtype: i32,
        _p: Option<&Thread<G>>,
    ) -> Result<(), Errno> {
        vndclose(dev, fflag, devtype)
    }

    fn strategy(&self, bp: IoBuf) {
        vndstrategy::<G>(bp.into_owned());
    }

    fn ioctl(
        &self,
        dev: Dev,
        cmd: u64,
        data: &mut [u8],
        fflag: i32,
        p: &Thread<G>,
    ) -> Result<(), Errno> {
        vndioctl::<G>(dev, cmd, data, fflag, p)
    }

    fn dump(&self, dev: Dev, blkno: Daddr, data: &[u8]) -> Result<(), Errno> {
        vnddump(dev, blkno, data.as_ptr().expose_provenance(), data.len())
    }

    fn psize(&self, dev: Dev) -> Daddr {
        vndsize(dev)
    }

    fn kind(&self) -> DevKind {
        DevKind::Disk
    }
}

/// Host tests: every unit's configuration forgotten (its file, credentials and key are an
/// earlier test's memory, leaked with it, never dropped into the next); the table stays,
/// as the C's `vnd_softc`, made once.
#[cfg(any(test, feature = "doubles"))]
pub fn vnd_test_reset() {
    for u in units() {
        mem::forget(mem::replace(&mut *u.st.lock(), VndState::EMPTY));
    }
}
/* </CODE> */

/* <TESTS> */
// Over tmpfs (`just test` builds the kernel's tests with its file systems).
#[cfg(all(test, feature = "tmpfs"))]
mod tests {
    // Host tests for vnd(4) over a tmpfs file: attach and the open rules of unconfigured
    // units; `VNDIOCSET`'s checks and its cleanup on failure; a configured unit: the
    // fabricated label, reads, writes, sloppy requests, the end of the disk, a buffer by
    // address only (the bounce), the label ioctls, `VNDIOCGET`, `VNDIOCCLR`; a FAT image's
    // spoofed label; Blowfish encryption both ways; the read-only flag; the rounding (451)
    // and `vndbdevsize` over a disk double.

    use std::boxed::Box;
    use std::sync::MutexGuard;
    use std::vec::Vec;
    use std::{assert, assert_eq, assert_ne, vec};

    use super::*;
    use crate::fs::bio::{brelse, geteblk};
    use crate::fs::buf::{B_BUSY, B_DONE, Buf};
    use crate::fs::subr::{bdevvp, vrele};
    use crate::fs::testfs::{TestGlue, set_bdev_ioctl};
    use crate::fs::tmpfs::testtmpfs::setup_root;
    use crate::testutil::USER_BASE;
    use sysdefs::base::types::makedev;
    use sysdefs::dev::disklabel::{DTYPE_VND, FS_MSDOS, RAW_PART, dl_setpsize, makediskdev};
    use sysdefs::file::fcntl::O_CREAT;
    use sysdefs::file::stat::{S_IFBLK, S_IFCHR};

    type P = &'static Thread<TestGlue>;

    /// `pseudo-device vnd 4`.
    const NVND: i32 = 4;
    /// vnd's block major (`bdevsw[14]` on both archs).
    const VND_BMAJ: u32 = 14;
    /// The backing file's sectors.
    const SECTORS: usize = 64;
    /// Where the tests write `vnd_file` and `vnd_key` in the user address space.
    const UFILE: usize = USER_BASE + 0x3_6000;
    const UKEY: usize = USER_BASE + 0x3_6400;

    /// A tmpfs root and its thread; the disk list empty; the units made once (as `main`
    /// does) and unconfigured.
    fn setup() -> (MutexGuard<'static, ()>, P) {
        let (g, p, _mp) = setup_root();
        crate::dev::disk::disk_test_reset();
        if !VND.is_set() {
            vndattach(NVND);
        }
        vnd_test_reset();
        (g, p)
    }

    /// `path` created (mode 0600) holding `bytes`.
    fn make_file(p: P, path: &[u8], bytes: &[u8]) {
        let mut nd = ndinit(0, 0, NiDirp::Sys(path), p);
        vn_open(&mut nd, FREAD | FWRITE | O_CREAT, 0o600).expect("create");
        let vp = nd.ni_vp.expect("a vnode");
        let _ = vop_unlock(vp);
        vn_rdwr(
            UioRw::UIO_WRITE,
            vp,
            RdwrBuf::KernelRead(bytes),
            0,
            0,
            Cred::real(p.ucred()),
            None,
            Some(p),
        )
        .expect("write");
        vn_close(vp, FREAD | FWRITE, Cred::real(p.ucred()), Some(p)).expect("close");
    }

    /// The bytes of `path`.
    fn file(p: P, path: &[u8], len: usize) -> Vec<u8> {
        let mut nd = ndinit(0, 0, NiDirp::Sys(path), p);
        vn_open(&mut nd, FREAD, 0).expect("open");
        let vp = nd.ni_vp.expect("a vnode");
        let _ = vop_unlock(vp);
        let mut b = vec![0u8; len];
        vn_rdwr(
            UioRw::UIO_READ,
            vp,
            RdwrBuf::Kernel(&mut b),
            0,
            0,
            Cred::real(p.ucred()),
            None,
            Some(p),
        )
        .expect("read");
        vn_close(vp, FREAD, Cred::real(p.ucred()), Some(p)).expect("close");
        b
    }

    /// The sectors of an image whose sector i holds the byte i.
    fn image(sectors: usize) -> Vec<u8> {
        (0..sectors * DEV_BSIZE)
            .map(|i| (i / DEV_BSIZE) as u8)
            .collect()
    }

    /// `VNDIOCSET` of unit `unit` (through `dev`'s major) over `path`, with `key`.
    fn set(p: P, dev: Dev, path: &[u8], secsize: usize, key: &[u8]) -> Result<VndIoctl, Errno> {
        let mut nul = path.to_vec();
        nul.push(0);
        UserPtr::<u8>::new(UFILE)
            .copyout_slice(&nul)
            .expect("user path");
        UserPtr::<u8>::new(UKEY)
            .copyout_slice(key)
            .expect("user key");
        let vio = VndIoctl {
            vnd_file: UFILE,
            vnd_secsize: secsize,
            vnd_nsectors: 100,
            vnd_ntracks: 1,
            vnd_key: UKEY,
            vnd_keylen: key.len() as i32,
            vnd_type: DTYPE_VND,
            ..VndIoctl::default()
        };
        let mut data = vec![0u8; size_of::<VndIoctl>()];
        ioctl_ret(&mut data, &vio)?;
        vndioctl::<TestGlue>(dev, VNDIOCSET, &mut data, FREAD, p)?;
        ioctl_arg(&data)
    }

    /// `VNDIOCCLR` through `dev`.
    fn clr(p: P, dev: Dev) -> Result<(), Errno> {
        let mut data = vec![0u8; size_of::<VndIoctl>()];
        vndioctl::<TestGlue>(dev, VNDIOCCLR, &mut data, FREAD, p)
    }

    /// `VNDIOCGET` of `unit` through `dev`.
    fn get(p: P, dev: Dev, unit: i32) -> Result<VndUser, Errno> {
        let mut vnu = VndUser::zeroed();
        vnu.vnu_unit = unit;
        let mut data = vec![0u8; size_of::<VndUser>()];
        ioctl_ret(&mut data, &vnu)?;
        vndioctl::<TestGlue>(dev, VNDIOCGET, &mut data, FREAD, p)?;
        ioctl_arg(&data)
    }

    /// A cache buffer of `len` bytes for `dev` at `blkno`, reading or writing, through the
    /// strategy and back.
    fn mapped(dev: Dev, blkno: Daddr, len: usize, read: bool, fill: u8) -> BufRef {
        let mut t = geteblk(len);
        t.data().fill(fill);
        let b = t.buf();
        b.set_dev(dev);
        b.set_blkno(blkno);
        b.set_bcount(len as i64);
        b.clr(B_READ | B_WRITE | B_DONE);
        b.set(B_BUSY | if read { B_READ } else { B_WRITE });
        let (t, _) = label_io::<TestGlue>(t);
        t
    }

    /// A buffer the kernel has by address only (`len` leaked bytes of `fill`), for `dev` at
    /// `blkno`, through the strategy: its header and its bytes.
    fn by_address(
        dev: Dev,
        blkno: Daddr,
        len: usize,
        read: bool,
        fill: u8,
    ) -> (&'static Buf, &'static [u8]) {
        let page: &'static mut [u8] = Box::leak(vec![fill; len].into_boxed_slice());
        let bp: &'static Buf = Box::leak(Box::new(Buf::new()));
        bp.set_data_addr(page.as_mut_ptr().expose_provenance());
        bp.set_dev(dev);
        bp.set_blkno(blkno);
        bp.set_bcount(len as i64);
        bp.set(B_BUSY | if read { B_READ } else { B_WRITE });
        let t = BufRef::foreign(bp);
        assert!(!t.is_mapped());
        vndstrategy::<TestGlue>(t);
        (bp, page)
    }

    #[test]
    fn the_rounding_divides_by_any_sector_size() {
        // (bcount, secsize, rounded): the C's mask agrees for powers of two; 1000 is 451's
        // case, where the mask gives 2048 for 1500 and 1040 for 1001 (checked below).
        let table: [(i64, i64, i64); 12] = [
            (0, 512, 0),
            (1, 512, 512),
            (512, 512, 512),
            (513, 512, 1024),
            (100, 2048, 2048),
            (4096, 2048, 4096),
            (1, 1000, 1000),
            (1001, 1000, 2000),
            (1500, 1000, 2000),
            (2000, 1000, 2000),
            (-1, 512, -1),
            (i64::MAX, 1000, i64::MAX),
        ];
        for (bcount, secsize, rounded) in table {
            assert_eq!(vnd_round(bcount, secsize), rounded, "{bcount} {secsize}");
            if secsize.count_ones() == 1 && bcount >= 0 && bcount < i64::MAX - secsize {
                assert_eq!((bcount + secsize - 1) & !(secsize - 1), rounded);
            }
        }
        assert_eq!(vnd_round(7, 0), 7);
        // The C's mask at 1000 (451): neither a multiple of 1000 nor the division's answer.
        let mask = |bcount: i64, secsize: i64| (bcount + secsize - 1) & !(secsize - 1);
        assert_eq!(mask(1000, 1000), 1032);
        assert_eq!(vnd_round(1000, 1000), 1000);
        assert_eq!(mask(1500, 1000), 2048);
        assert_eq!(mask(1001, 1000), 1040);
        assert_eq!(vnd_round(1500, 1000), 2000);
        assert_eq!(vnd_round(1001, 1000), 2000);
    }

    #[test]
    fn unconfigured_units_open_raw_and_refuse_io() {
        let (_g, p) = setup();

        assert_eq!(numvnd(), NVND as usize);
        assert_eq!(vnd_unit(3).expect("vnd3").name(), b"vnd3");
        assert_eq!(vnd_unit(3).expect("vnd3").disk().name(), b"vnd3");
        assert!(vnd_unit(NVND as u32).is_none());

        // The raw partition of an unconfigured unit opens (vnconfig needs it); others do not.
        let raw = makediskdev(VND_BMAJ, 1, RAW_PART);
        let u = vnd_unit(1).expect("vnd1");
        let chr = S_IFCHR as i32;
        vndopen::<TestGlue>(raw, FREAD, chr).expect("raw open");
        assert_eq!(u.disk().copenmask(), 1 << RAW_PART);
        vndclose(raw, FREAD, chr).expect("close");
        assert_eq!(u.disk().openmask(), 0);
        assert_eq!(
            vndopen::<TestGlue>(makediskdev(VND_BMAJ, 1, 0), FREAD, S_IFBLK as i32),
            Err(Errno::ENXIO)
        );
        assert_eq!(
            vndopen::<TestGlue>(makediskdev(VND_BMAJ, 4, RAW_PART), FREAD, chr),
            Err(Errno::ENXIO)
        );

        // No label, no I/O.
        let t = mapped(raw, 0, DEV_BSIZE, true, 0);
        assert!(t.buf().isset(B_DONE | B_ERROR));
        assert_eq!(t.buf().error(), Some(Errno::ENXIO));
        assert_eq!(t.buf().resid(), DEV_BSIZE);
        brelse(t);

        let mut data = vec![0u8; size_of::<Disklabel>()];
        assert_eq!(
            vndioctl::<TestGlue>(raw, DIOCGDINFO, &mut data, FREAD, p),
            Err(Errno::ENOTTY)
        );
        assert_eq!(
            vndioctl::<TestGlue>(raw, 0, &mut data, FREAD, p),
            Err(Errno::ENOTTY)
        );
        assert_eq!(clr(p, raw), Err(Errno::ENXIO));

        // VNDIOCGET: unit -1 is the unit asked, a free unit has no inode.
        let vnu = get(p, raw, -1).expect("VNDIOCGET");
        assert_eq!((vnu.vnu_unit, vnu.vnu_ino, vnu.vnu_dev), (1, 0, 0));
        assert_eq!(get(p, raw, NVND), Err(Errno::ENXIO));
        assert_eq!(get(p, raw, -2), Err(Errno::EINVAL));

        assert_eq!(vndsize(raw), -1);
        assert_eq!(vnddump(raw, 0, 0, 0), Err(Errno::ENXIO));
    }

    #[test]
    fn vndiocset_checks_its_arguments_and_cleans_up() {
        let (_g, p) = setup();
        make_file(p, b"/b.img", &image(4));
        let raw = makediskdev(VND_BMAJ, 0, RAW_PART);

        // Geometry eventually has to fit into label fields.
        assert_eq!(
            set(p, raw, b"/b.img", 0, &[]).map(|_| ()),
            Err(Errno::EINVAL)
        );
        let vio = VndIoctl {
            vnd_secsize: DEV_BSIZE,
            vnd_ntracks: u32::MAX as usize + 1,
            ..VndIoctl::default()
        };
        let mut data = vec![0u8; size_of::<VndIoctl>()];
        ioctl_ret(&mut data, &vio).expect("argument");
        assert_eq!(
            vndioctl::<TestGlue>(raw, VNDIOCSET, &mut data, FREAD, p),
            Err(Errno::EINVAL)
        );

        // No such file; vn_open weeds out directories.
        assert_eq!(
            set(p, raw, b"/none", DEV_BSIZE, &[]).map(|_| ()),
            Err(Errno::ENOENT)
        );
        assert_eq!(
            set(p, raw, b"/", DEV_BSIZE, &[]).map(|_| ()),
            Err(Errno::EISDIR)
        );

        // Through a device of the file system's own major, the file looks like it sits on a
        // vnd. The failure path unlocks and closes the file (a second try would find it
        // locked), and wipes the key it copied in.
        let mut va = Vattr::new();
        {
            let mut nd = ndinit(0, 0, NiDirp::Sys(b"/b.img"), p);
            vn_open(&mut nd, FREAD, 0).expect("open");
            let vp = nd.ni_vp.expect("a vnode");
            vop_getattr(vp, &mut va, Cred::real(p.ucred()), p).expect("getattr");
            let _ = vop_unlock(vp);
            vn_close(vp, FREAD, Cred::real(p.ucred()), Some(p)).expect("close");
        }
        let same = makediskdev(major(va.va_fsid as Dev), 0, RAW_PART);
        for _ in 0..2 {
            assert_eq!(
                set(p, same, b"/b.img", DEV_BSIZE, b"k").map(|_| ()),
                Err(Errno::EINVAL)
            );
        }
        let u = vnd_unit(0).expect("vnd0");
        assert_eq!(u.flags(), 0);
        assert!(u.st.lock().vp.is_none());

        // A configured unit is busy.
        set(p, raw, b"/b.img", DEV_BSIZE, &[]).expect("VNDIOCSET");
        assert_eq!(
            set(p, raw, b"/b.img", DEV_BSIZE, &[]).map(|_| ()),
            Err(Errno::EBUSY)
        );
        clr(p, raw).expect("VNDIOCCLR");
    }

    #[test]
    fn a_configured_unit_reads_and_writes_its_file() {
        let (_g, p) = setup();
        make_file(p, b"/x.img", &image(SECTORS));
        let raw = makediskdev(VND_BMAJ, 0, RAW_PART);
        let chr = S_IFCHR as i32;
        let u = vnd_unit(0).expect("vnd0");

        let vio = set(p, raw, b"/x.img", DEV_BSIZE, &[]).expect("VNDIOCSET");
        assert_eq!(vio.vnd_size, (SECTORS * DEV_BSIZE) as Off);
        assert_eq!(u.flags(), VNF_INITED);
        assert!(u.disk().is_attached());

        // The first open reads the label: the file (sector i holds the byte i) has none, so
        // the fabricated one, initialised, covers the file.
        vndopen::<TestGlue>(raw, FREAD, chr).expect("open");
        assert_eq!(u.flags(), VNF_INITED | VNF_HAVELABEL);
        let mut lp = Disklabel::zeroed();
        u.disk().label(&mut lp);
        assert_eq!(&lp.d_typename[..10], b"vnd device");
        assert_eq!(&lp.d_packname[..10], b"fictitious");
        assert_eq!(lp.d_type, DTYPE_VND);
        assert_eq!(
            (lp.d_secsize, lp.d_nsectors, lp.d_ntracks, lp.d_secpercyl),
            (512, 100, 1, 100)
        );
        assert_eq!(
            dl_getpsize(&lp.d_partitions[RAW_PART as usize]),
            SECTORS as u64
        );

        // Read sector 2, write sector 3.
        let t = mapped(raw, 2, DEV_BSIZE, true, 0xee);
        assert!(t.buf().isset(B_DONE) && !t.buf().isset(B_ERROR));
        assert_eq!(t.buf().resid(), 0);
        assert!(t.bytes().iter().all(|&b| b == 2));
        brelse(t);
        let t = mapped(raw, 3, DEV_BSIZE, false, 0xab);
        assert!(!t.buf().isset(B_ERROR));
        brelse(t);
        let f = file(p, b"/x.img", SECTORS * DEV_BSIZE);
        assert!(f[3 * DEV_BSIZE..4 * DEV_BSIZE].iter().all(|&b| b == 0xab));
        assert!(f[4 * DEV_BSIZE..5 * DEV_BSIZE].iter().all(|&b| b == 4));

        // A sloppy request: rounded up for the bounds check, done at its own size.
        let t = mapped(raw, 5, 100, true, 0xee);
        assert!(!t.buf().isset(B_ERROR));
        assert_eq!(t.buf().bcount(), 100);
        assert_eq!(t.buf().resid(), 0);
        assert!(t.bytes()[..100].iter().all(|&b| b == 5));
        brelse(t);

        // At the end of the disk: nothing transferred, no error.
        let t = mapped(raw, SECTORS as Daddr, DEV_BSIZE, true, 0xee);
        assert!(!t.buf().isset(B_ERROR));
        assert_eq!(t.buf().resid(), DEV_BSIZE);
        brelse(t);

        // By address only (physio's window, a softraid chunk's): through the bounce.
        let (bp, page) = by_address(raw, 6, 2 * DEV_BSIZE, true, 0);
        assert!(bp.isset(B_DONE) && !bp.isset(B_ERROR));
        assert_eq!(bp.resid(), 0);
        assert!(page[..DEV_BSIZE].iter().all(|&b| b == 6));
        assert!(page[DEV_BSIZE..].iter().all(|&b| b == 7));
        let (bp, _) = by_address(raw, 8, DEV_BSIZE, false, 0x5a);
        assert!(!bp.isset(B_ERROR));
        let f = file(p, b"/x.img", SECTORS * DEV_BSIZE);
        assert!(f[8 * DEV_BSIZE..9 * DEV_BSIZE].iter().all(|&b| b == 0x5a));
        // A short read at the end: the bytes the file gave, the rest as it was.
        let (bp, page) = by_address(raw, SECTORS as Daddr - 1, 2 * DEV_BSIZE, true, 0x77);
        assert!(!bp.isset(B_ERROR));
        assert_eq!(bp.bcount(), DEV_BSIZE as i64);
        assert!(page[..DEV_BSIZE].iter().all(|&b| b == (SECTORS - 1) as u8));
        // One whose address faults: the copy's error, nothing transferred.
        let bp: &'static Buf = Box::leak(Box::new(Buf::new()));
        bp.set_data_addr(0x1000);
        bp.set_dev(raw);
        bp.set_blkno(9);
        bp.set_bcount(DEV_BSIZE as i64);
        bp.set(B_BUSY | B_WRITE);
        vndstrategy::<TestGlue>(BufRef::foreign(bp));
        assert!(bp.isset(B_ERROR));
        assert_eq!(bp.error(), Some(Errno::EFAULT));

        // The label ioctls.
        let mut data = vec![0u8; size_of::<Disklabel>()];
        vndioctl::<TestGlue>(raw, DIOCGDINFO, &mut data, FREAD, p).expect("DIOCGDINFO");
        assert_eq!(pod::at::<Disklabel>(&data, 0), Some(lp));
        vndioctl::<TestGlue>(raw, DIOCGPDINFO, &mut data, FREAD, p).expect("DIOCGPDINFO");
        let mut pi = vec![0u8; size_of::<Partinfo>()];
        vndioctl::<TestGlue>(raw, DIOCGPART, &mut pi, FREAD, p).expect("DIOCGPART");
        assert_ne!(pod::at::<Partinfo>(&pi, 0).expect("partinfo").part, 0);
        assert_eq!(
            vndioctl::<TestGlue>(raw, DIOCSDINFO, &mut data, FREAD, p),
            Err(Errno::EBADF)
        );
        vndioctl::<TestGlue>(raw, DIOCRLDINFO, &mut data, FREAD, p).expect("DIOCRLDINFO");

        // VNDIOCGET names the file and its inode.
        let vnu = get(p, raw, 0).expect("VNDIOCGET");
        assert_eq!(&vnu.vnu_file[..7], b"/x.img\0");
        let mut va = Vattr::new();
        let st_vp = u.st.lock().vp.expect("configured");
        vop_getattr(
            vnode_of::<TestGlue>(st_vp),
            &mut va,
            Cred::real(p.ucred()),
            p,
        )
        .expect("getattr");
        assert_eq!(vnu.vnu_ino, va.va_fileid);
        assert_eq!(vnu.vnu_dev, va.va_fsid as Dev);

        // Busy while another partition, or both flavours of this one, are open.
        vndopen::<TestGlue>(raw, FREAD, S_IFBLK as i32).expect("blk open");
        assert_eq!(clr(p, raw), Err(Errno::EBUSY));
        vndclose(raw, FREAD, S_IFBLK as i32).expect("close");
        clr(p, raw).expect("VNDIOCCLR");
        vndclose(raw, FREAD, chr).expect("close");
        assert_eq!(u.flags(), 0);
        {
            let st = u.st.lock();
            assert!(st.vp.is_none() && st.cred.is_none() && st.key.is_none());
            assert_eq!(st.file[0], 0);
        }
        assert!(!u.disk().is_attached());
        // The file is closed: it opens for writing again (no writer count left behind).
        make_file(p, b"/x.img", &image(1));
    }

    #[test]
    fn a_fat_image_gets_partition_i() {
        let (_g, p) = setup();
        let mut img = vec![0u8; SECTORS * DEV_BSIZE];
        img[0] = 0xeb;
        img[2] = 0x90;
        img[11..13].copy_from_slice(&512u16.to_le_bytes());
        img[16] = 2;
        make_file(p, b"/fat.img", &img);
        let raw = makediskdev(VND_BMAJ, 2, RAW_PART);
        let chr = S_IFCHR as i32;
        set(p, raw, b"/fat.img", DEV_BSIZE, &[]).expect("VNDIOCSET");
        vndopen::<TestGlue>(raw, FREAD, chr).expect("open");
        let u = vnd_unit(2).expect("vnd2");
        let mut lp = Disklabel::zeroed();
        u.disk().label(&mut lp);
        let i = usize::from(b'i' - b'a');
        assert_eq!(lp.d_partitions[i].p_fstype, FS_MSDOS);
        assert_eq!(dl_getpsize(&lp.d_partitions[i]), SECTORS as u64);
        // Partition i opens now.
        let pi = makediskdev(VND_BMAJ, 2, i as u32);
        vndopen::<TestGlue>(pi, FREAD, chr).expect("open i");
        vndclose(pi, FREAD, chr).expect("close i");
        vndclose(raw, FREAD, chr).expect("close");
        clr(p, raw).expect("VNDIOCCLR");
    }

    #[test]
    fn an_encrypted_unit_keeps_its_file_encrypted() {
        let (_g, p) = setup();
        make_file(p, b"/k.img", &image(8));
        let raw = makediskdev(VND_BMAJ, 3, RAW_PART);
        let chr = S_IFCHR as i32;
        set(p, raw, b"/k.img", DEV_BSIZE, b"a vnd key").expect("VNDIOCSET");
        vndopen::<TestGlue>(raw, FREAD, chr).expect("open");

        // The file holds ciphertext; the buffer is back in clear after the write.
        let t = mapped(raw, 1, 2 * DEV_BSIZE, false, 0x5a);
        assert!(!t.buf().isset(B_ERROR));
        assert!(t.bytes()[..2 * DEV_BSIZE].iter().all(|&b| b == 0x5a));
        brelse(t);
        let on_disk = file(p, b"/k.img", 8 * DEV_BSIZE)[DEV_BSIZE..3 * DEV_BSIZE].to_vec();
        assert_ne!(on_disk, vec![0x5au8; 2 * DEV_BSIZE]);
        // Each sector has its own IV: equal plaintext sectors differ on disk.
        assert_ne!(on_disk[..DEV_BSIZE], on_disk[DEV_BSIZE..]);

        // Reading decrypts, through the view and through the bounce.
        let t = mapped(raw, 2, DEV_BSIZE, true, 0);
        assert!(!t.buf().isset(B_ERROR));
        assert!(t.bytes()[..DEV_BSIZE].iter().all(|&b| b == 0x5a));
        brelse(t);
        let (bp, page) = by_address(raw, 1, 2 * DEV_BSIZE, true, 0);
        assert!(!bp.isset(B_ERROR));
        assert!(page.iter().all(|&b| b == 0x5a));
        // A write by address encrypts the bounce, not the buffer.
        let (bp, page) = by_address(raw, 4, DEV_BSIZE, false, 0x33);
        assert!(!bp.isset(B_ERROR));
        assert!(page.iter().all(|&b| b == 0x33));
        let f = file(p, b"/k.img", 8 * DEV_BSIZE);
        assert_ne!(&f[4 * DEV_BSIZE..5 * DEV_BSIZE], &[0x33u8; DEV_BSIZE][..]);

        // vndencrypt is its own inverse with the same sector number.
        let key = u_key(3);
        let mut sector = on_disk[..DEV_BSIZE].to_vec();
        vndencrypt(&key, &mut sector, 1, false);
        assert!(sector.iter().all(|&b| b == 0x5a));
        vndencrypt(&key, &mut sector, 1, true);
        assert_eq!(sector, on_disk[..DEV_BSIZE]);
        // A 768-byte sector (455, kept as the C): the first DEV_BSIZE is encrypted, the
        // 256-byte tail stays plaintext, and decrypting gives the whole sector back.
        let mut odd = vec![0x5au8; 768];
        vndencrypt(&key, &mut odd, 1, true);
        assert_eq!(odd[..DEV_BSIZE], on_disk[..DEV_BSIZE]);
        assert!(odd[DEV_BSIZE..].iter().all(|&b| b == 0x5a));
        vndencrypt(&key, &mut odd, 1, false);
        assert!(odd.iter().all(|&b| b == 0x5a));
        drop(key);

        // An encrypted unit does not round: a sloppy request fails the bounds check.
        let t = mapped(raw, 0, 100, true, 0);
        assert!(t.buf().isset(B_ERROR));
        brelse(t);

        vndclose(raw, FREAD, chr).expect("close");
        clr(p, raw).expect("VNDIOCCLR");
        assert!(vnd_unit(3).expect("vnd3").st.lock().key.is_none());
    }

    /// A handle of unit `unit`'s key.
    fn u_key(unit: u32) -> Key {
        vnd_unit(unit)
            .expect("unit")
            .st
            .lock()
            .key
            .clone()
            .expect("a key")
    }

    #[test]
    fn a_read_only_unit_refuses_a_writer() {
        let (_g, p) = setup();
        make_file(p, b"/r.img", &image(4));
        let raw = makediskdev(VND_BMAJ, 1, RAW_PART);
        let chr = S_IFCHR as i32;
        set(p, raw, b"/r.img", DEV_BSIZE, &[]).expect("VNDIOCSET");
        // As VNDIOCSET leaves a file it could only open for reading.
        let u = vnd_unit(1).expect("vnd1");
        u.st.lock().flags |= VNF_READONLY;
        assert_eq!(
            vndopen::<TestGlue>(raw, FREAD | FWRITE, chr),
            Err(Errno::EROFS)
        );
        vndopen::<TestGlue>(raw, FREAD, chr).expect("reader");
        vndclose(raw, FREAD, chr).expect("close");
        // vndclear closes the file with the mode it was opened with (VNDRW).
        u.st.lock().flags &= !VNF_READONLY;
        clr(p, raw).expect("VNDIOCCLR");
    }

    #[test]
    fn a_block_device_is_sized_by_its_partition() {
        let (_g, p) = setup();
        let vp = bdevvp::<TestGlue>(makedev(2, 3))
            .expect("bdevvp")
            .expect("a vnode");

        // A driver without the ioctl: 0, as the C.
        assert_eq!(vndbdevsize(vp, p), 0);

        set_bdev_ioctl(Some(|dev, cmd, data| {
            if cmd != DIOCGDINFO {
                return Err(Errno::ENOTTY);
            }
            let mut lp = Disklabel::zeroed();
            dl_setpsize(&mut lp.d_partitions[diskpart(dev) as usize], 0x1_2345_6789);
            if pod::put(data, 0, &lp) {
                Ok(())
            } else {
                Err(Errno::EINVAL)
            }
        }));
        assert_eq!(vndbdevsize(vp, p), 0x1_2345_6789);
        set_bdev_ioctl(None);
        vrele(vp);
    }
}
/* </TESTS> */
