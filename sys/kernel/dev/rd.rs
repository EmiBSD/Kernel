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
 * Copyright (c) 2011 Matthew Dempsky <matthew@dempsky.org>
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
/* </LICENSES> */

/* <CODE> */
//! rd(4): the RAM disk, a disk whose sectors are the bytes of a file system image the kernel
//! carries (OpenBSD's install and rescue kernel, `bsd.rd`, roots on one).
//!
//! Upstream: sys/dev/rd.c @ 3ce1f3f79392
//! LZ: sys/dev/rd.rs@e8249449d905
//!
//! [`rdattach`] (a pseudo-device of `pdevinit[]`) takes the image `hal` holds
//! ([`hal::mem::rdimage`]) and attaches `rd0` by hand ([`RdDriver`], no parent, the C's fake
//! `cfdata` [`RD_CF`]); the block (`bdevsw[17]`) and character (`cdevsw[47]`) rows ([`RdDev`])
//! open, read and write the image through
//! [`rdstrategy`], with the label [`rdgetdisklabel`] spoofs and `readdisklabel` reads from
//! sector 1 of the image (`disklabel(5)`'s `rdroot`: partition `a` holds the root file
//! system).
//!
//! ## Deviations
//! - The image is the compiled-in one or none: with the feature `miniroot` (the C's
//!   `option MINIROOTSIZE`) it is the array `rd_root_image[ROOTBYTES]` that `rdsetroot(8)`
//!   (`cargo xtask rdsetroot`) fills in the kernel file, under the C's symbol names, lent to
//!   the device at attach; without it the image is empty (size 0) and `rd0` still attaches,
//!   as the C always attaches one. An empty image has no label to read: [`rdgetdisklabel`]
//!   returns the spoofed label (initialised, DUID zero) without calling `readdisklabel`
//!   (M14c). The C never runs with an empty image; there the read of sector 1 hits the end
//!   of the disk, ends with no error and nothing transferred, and the label check looks at
//!   the stale contents of the buffer, which on an installed arm64 system sometimes were the
//!   root disk's label, so `rd0` got the root's DUID and opendev(3) refused the duplicate.
//! - [`rdgetdisklabel`] writes the label being read into its caller's local, not into the
//!   in-core label [`rdstrategy`] checks transfers against (the disk's label words are
//!   read by the strategy meanwhile): when no partition is open it first publishes the
//!   initialised label (`initdisklabel` of the spoofed one, which is what the C's in-core
//!   label holds while `readdisklabel` reads: the raw partition, the sector size and the
//!   geometry do not change during the read), and the caller stores the result.
//!   `DIOCWDINFO` writes a copy of the in-core label for the same reason.
//! - A buffer whose data the kernel has by address only (physio's window, a softraid chunk's
//!   transfer) that faults ends the transfer with the copy's error (`EFAULT`) and
//!   `B_ERROR`, nothing transferred; the C's `memcpy` would fault in the kernel.
//!
//! ## Redesign
//! - N7.12b part E (N7.7e): LZ's `struct rd_softc` (a `#[repr(C)]` header with the device
//!   first, an `unsafe impl Softc`), its legacy `cfattach`, `rd_root_image` as a raw pointer
//!   and the image copied with `ptr::copy_nonoverlapping` -> [`RdDriver`], a typed driver
//!   attached by hand (`config_attach_by_hand`) whose softc [`RdSoftc`] owns its disk and
//!   the image it was lent: `&'static [AtomicU64]`, memory every CPU reads and writes with
//!   no lock (the C has none: a disk is serialised by its users), copied a word at a time
//!   with relaxed loads and stores (the C's `memcpy`; a sector is 64 words). The exported
//!   array itself, its banner and `rd_root_size` are `hal`'s (`hal::mem::rdimage`, N9.1):
//!   their two `export_name`s are the only `unsafe` the image needs.
//! - The strategy takes the busy buffer as its token ([`BufRef`]); a mapped buffer is
//!   copied through its view (the C's one copy), a buffer the kernel has by address only
//!   through a 512-byte sector on the stack and `BufRef::data_read`/`data_write` (one more
//!   copy: N12's line, until `b_data` is typed over typed pages). The offset is computed
//!   saturating (the C's "XXX: Worry about overflow"): an offset past the image transfers
//!   nothing, as the C's clamp.
//! - `rdlookup`'s reference is a counted handle ([`DevRef`]) dropped after `biodone`, as
//!   the C's `device_unref`; the disk lock is a guard dropped on every path.
//! - N8.8b: [`RdDev`] is rd(4)'s row in both tables of the device switch, its entries the
//!   functions below. `disk_gone`'s walk of `cdevsw` finds it by its type
//!   (`chr_major_of`), so a detach revokes the character nodes too, as the C's (the switch
//!   named no `rd` before).

use core::marker::PhantomData;
use core::sync::atomic::{AtomicU64, Ordering};

use hal::cpu::intr::IPL_NONE;
use hal::mem::pod;
use hal::mem::rdimage::rd_root;
use hal::sync::mutex::Mutexed;
use sysdefs::base::errno::Errno;
use sysdefs::base::pod::AbiPod;
use sysdefs::base::types::{Daddr, Dev};
use sysdefs::dev::disklabel::{
    DISKMAGIC, DTYPE_SCSI, Disklabel, MAXPARTITIONS, disklabeldev, diskminor, diskpart, diskunit,
    dl_setdsize,
};
use sysdefs::dev::dkio::{
    DIOCGDINFO, DIOCGPART, DIOCGPDINFO, DIOCRLDINFO, DIOCSDINFO, DIOCWDINFO, Partinfo,
};
use sysdefs::file::fcntl::FWRITE;

use crate::assert::kpanic;
use crate::dev::autoconf::{config_attach_by_hand, device_lookup};
use crate::dev::conf::{BlockDevice, CharDevice, DevKind};
use crate::dev::device::{
    Aux, Bus, Cfdata, DV_DISK, DevRef, Devclass, Device, Driver, FSTATE_NOTFOUND, Ident, Match,
    Typed, UnitTable,
};
use crate::dev::disk::{
    Disk, DiskRef, LabelGeom, bounds_check_with_label, disk_attach, disk_closepart, disk_detach,
    disk_openpart, dkcksum, findblkmajor, initdisklabel, setdisklabel, swapconf_rdroot,
};
use crate::dev::disksubr::{readdisklabel, writedisklabel};
use crate::file::uio::Uio;
use crate::fs::bio::{biodone, biowait};
use crate::fs::buf::{B_ERROR, B_READ, B_WRITE, BufRef};
use crate::fs::physio::{minphys, physio};
use crate::fs::spec::chr_major_of;
use crate::fs::subr::vdevgone;
use crate::fs::vnode::{VBLK, VCHR};
use crate::fs::vops::IoBuf;
use crate::kern::Kern;
use crate::proc::{ProcGlue, Thread};

/// `DEV_BSIZE`, `DEV_BSHIFT`.
const DEV_BSIZE: usize = 512;
const DEV_BSHIFT: u32 = 9;

/// The image's bytes in a word.
const WORD: usize = size_of::<AtomicU64>();

/// The image [`rdattach`] lends (`rd_root_image`, `rd_root_size`): its words and its
/// size in bytes, at most the words' bytes.
#[derive(Clone, Copy)]
struct Image {
    words: &'static [AtomicU64],
    bytes: usize,
}

impl Image {
    /// No image: size 0.
    const EMPTY: Self = Self {
        words: &[],
        bytes: 0,
    };

    /// `dst.len()` bytes of the image from byte `at`, a word at a time; bytes past the
    /// words read 0 (the caller stays inside `bytes`).
    fn read(&self, mut at: usize, dst: &mut [u8]) {
        let mut rest = dst;
        while !rest.is_empty() {
            let b = at % WORD;
            let n = (WORD - b).min(rest.len());
            let w = self
                .words
                .get(at / WORD)
                .map_or(0, |w| w.load(Ordering::Relaxed))
                .to_ne_bytes();
            let (head, tail) = rest.split_at_mut(n);
            head.copy_from_slice(&w[b..b + n]);
            rest = tail;
            at += n;
        }
    }

    /// `src` into the image from byte `at`, a word at a time (a partial word read, merged
    /// and stored; the C's `memcpy` is no more atomic); bytes past the words are dropped
    /// (the caller stays inside `bytes`).
    fn write(&self, mut at: usize, src: &[u8]) {
        let mut rest = src;
        while !rest.is_empty() {
            let b = at % WORD;
            let n = (WORD - b).min(rest.len());
            let (head, tail) = rest.split_at(n);
            if let Some(w) = self.words.get(at / WORD) {
                let mut bytes = [0u8; WORD];
                if n != WORD {
                    bytes = w.load(Ordering::Relaxed).to_ne_bytes();
                }
                bytes[b..b + n].copy_from_slice(head);
                w.store(u64::from_ne_bytes(bytes), Ordering::Relaxed);
            }
            rest = tail;
            at += n;
        }
    }
}

/// `struct rd_softc`: the disk and the image it reads and writes.
pub struct RdSoftc {
    /// `sc_dk`.
    sc_dk: DiskRef,
    /// `rd_root_image`, `rd_root_size`, as lent when the unit attached.
    image: Image,
}

impl RdSoftc {
    /// The disk.
    pub fn disk(&self) -> &DiskRef {
        &self.sc_dk
    }

    /// `rd_root_size`: the image's size in bytes, 0 without one.
    pub fn root_size(&self) -> usize {
        self.image.bytes
    }
}

/// rd's bus: none (the C's `rdattach` attaches its units by hand with a fake `cfdata`, no
/// parent and no arguments).
pub struct ByHand;

/// rd(4)'s driver (`rd_ca`, `rd_cd`) over the process glue `G`; the
/// kernel's is [`RD`].
pub struct RdDriver<G>(PhantomData<fn() -> G>);

/// rd(4)'s two rows of the device switch, `cdev_disk_init(NRD,rd)` and
/// `bdev_disk_init(NRD,rd)`: one driver, one type, both roles.
pub struct RdDev<G>(PhantomData<fn() -> G>);

impl<G> RdDev<G> {
    /// The row (zero-sized), for the machine's table.
    pub const NEW: Self = Self(PhantomData);
}

/// The image lent by [`rd_root_image_set`], copied into the softc at attach.
static RD_IMAGE: Mutexed<Image> = Mutexed::new(IPL_NONE, Image::EMPTY);

/// `rd_cd.cd_devs`, `cd_ndevs`.
static RD_UNITS: UnitTable = UnitTable::new();

impl Bus for ByHand {
    type Args = ();
    const MISS: &'static str = "not attached by hand";
}

/// `rd_root_image`, `rd_root_size`: lends the driver its image,
/// `bytes` bytes of `words` (clamped to them, and to the C's 32-bit `rd_root_size`). Called
/// before `rd0` attaches; the unit attached afterwards keeps it.
pub fn rd_root_image_set(words: &'static [AtomicU64], bytes: usize) {
    let bytes = bytes
        .min(words.len().saturating_mul(WORD))
        .min(u32::MAX as usize);
    *RD_IMAGE.lock() = Image { words, bytes };
}

/// rd(4) over the kernel's own glue: the attachment of [`rdattach`]'s row.
static RD: Typed<RdDriver<Kern>> = Typed::NEW;

/// `rdattach`'s fake `cf`.
static RD_CF: Cfdata = Cfdata::new(&RD, 0, FSTATE_NOTFOUND, &[], 0, &[], 0, 0);

/// `rdattach(num)`: attaches the one unit there is, over the kernel's root image. A kernel
/// that carries one is `bsd.rd` and roots on it (`config bsd root on rd0a swap on rd0b`).
pub fn rdattach(_num: i32) {
    let (words, bytes) = rd_root();
    if !words.is_empty() {
        rd_root_image_set(words, bytes as usize);
        swapconf_rdroot();
    }
    // There's only one rd_root_image, so only attach one rd.
    let num = 1i32;

    // XXX: Fake up more?

    for i in 0..num {
        // Allocate the softc and initialize it, attach it to the device tree (rd_cd's array
        // of exactly `num` units, alldevs), and finish initializing (rd_attach, no parent).
        let _ = config_attach_by_hand(&RD_CF, i, &Aux::Typed(&()));
    }
}

impl<G: ProcGlue> Driver for RdDriver<G> {
    const NAME: &'static [u8] = b"rd";
    const CLASS: Devclass = DV_DISK;
    type Bus = ByHand;
    type Softc = RdSoftc;

    fn units() -> &'static UnitTable {
        &RD_UNITS
    }

    /// The zeroed softc with the disk `rd_attach` lists under the device's name, and the
    /// image lent so far.
    fn softc(id: &Ident<'_>) -> RdSoftc {
        RdSoftc {
            sc_dk: Disk::new(id.xname, 0),
            image: *RD_IMAGE.lock(),
        }
    }

    /// `rd_match`: rd never attaches through autoconfiguration.
    fn probe(_parent: Option<&DevRef>, _m: &Match, _args: &()) -> i32 {
        0
    }

    /// `rd_attach`: attaches the disk.
    fn attach(_parent: Option<&DevRef>, dev: &DevRef, sc: &RdSoftc, _args: &()) {
        disk_attach::<G>(Some(dev), &sc.sc_dk);
    }

    /// `rd_detach`.
    fn detach(dev: &DevRef, sc: &RdSoftc, _flags: i32) -> Result<(), Errno> {
        disk_gone::<G>(dev);

        // Detach disk.
        disk_detach(&sc.sc_dk);
        Ok(())
    }
}

/// `disk_gone(rdopen, unit)`: the vnodes of every partition of the disk revoked, on rd's
/// block major and on its character major.
fn disk_gone<G: ProcGlue>(dv: &Device) {
    // Locate the lowest minor number to be detached.
    let mn = diskminor(dv.unit() as u32, 0);
    let mx = mn + MAXPARTITIONS as u32 - 1;

    if let Ok(bmaj) = u32::try_from(findblkmajor(dv)) {
        vdevgone::<G>(bmaj, mn, mx, VBLK);
    }
    if let Some(cmaj) = chr_major_of::<G, RdDev<G>>() {
        vdevgone::<G>(cmaj, mn, mx, VCHR);
    }
}

/// `rdlookup(unit)` (`disk_lookup(&rd_cd, unit)`): the device of `unit` with a reference,
/// when it is active and its disk is attached.
fn rdlookup(unit: u32) -> Option<DevRef> {
    let dv = device_lookup(&RD_UNITS, i32::try_from(unit).ok()?)?;
    if !softc_of(&dv).sc_dk.is_attached() {
        return None;
    }
    Some(dv)
}

/// `(struct rd_softc *)dv`.
fn softc_of(dv: &Device) -> &RdSoftc {
    match dv.softc().downcast_ref::<RdSoftc>() {
        Some(sc) => sc,
        None => kpanic(format_args!("rd: a device that is not an rd softc")),
    }
}

/// `rdopen`.
pub fn rdopen<G: ProcGlue>(dev: Dev, _flag: i32, fmt: i32) -> Result<(), Errno> {
    let unit = diskunit(dev);
    let part = diskpart(dev);

    let dv = rdlookup(unit).ok_or(Errno::ENXIO)?;
    let sc = softc_of(&dv);

    let _lock = sc.sc_dk.lock()?;

    if sc.sc_dk.openmask() == 0 {
        // Load the partition info if not already loaded.
        let mut lp = Disklabel::zeroed();
        let error = rdgetdisklabel::<G>(dev, sc, &mut lp, false);
        sc.sc_dk.label_store(&lp);
        error?;
    }

    // The lock's drop is disk_unlock, the handle's device_unref.
    disk_openpart(&sc.sc_dk, part, fmt, true)
}

/// `rdclose`.
pub fn rdclose(dev: Dev, _flag: i32, fmt: i32) -> Result<(), Errno> {
    let part = diskpart(dev);

    let dv = rdlookup(diskunit(dev)).ok_or(Errno::ENXIO)?;
    let sc = softc_of(&dv);

    let _lock = sc.sc_dk.lock_nointr();
    disk_closepart(&sc.sc_dk, part, fmt);
    Ok(())
}

/// `rdstrategy`: copies between the buffer and the image.
pub fn rdstrategy(mut t: BufRef) {
    let dv = rdlookup(diskunit(t.buf().dev()));
    let error = match &dv {
        None => Err(Errno::ENXIO),
        Some(dv) => {
            let sc = softc_of(dv);
            let g = sc.sc_dk.geom(diskpart(t.buf().dev()));
            // Validate the request.
            if bounds_check_with_label(t.buf(), &g) {
                rd_transfer(sc, &mut t, &g)
            } else {
                Ok(())
            }
        }
    };
    if let Err(e) = error {
        // bad:
        let b = t.buf();
        b.set_error(Some(e));
        b.set(B_ERROR);
        b.set_resid(usize::try_from(b.bcount()).unwrap_or(0));
    }

    // done: (`biodone` masks the block interrupts itself)
    biodone(t);
    drop(dv);
}

/// The transfer of [`rdstrategy`], once the request is validated: `b_bcount` bytes at the
/// partition's offset plus `b_blkno`, as far as the image goes; `b_resid` what was not.
fn rd_transfer(sc: &RdSoftc, t: &mut BufRef, g: &LabelGeom) -> Result<(), Errno> {
    let image = sc.image;
    let size = image.bytes as u64;
    let b = t.buf();
    let off = g
        .poffset
        .saturating_mul(u64::from(g.secsize))
        .saturating_add((b.blkno() as u64).saturating_mul(DEV_BSIZE as u64))
        .min(size);
    let bcount = usize::try_from(b.bcount()).unwrap_or(0);
    let xfer = bcount.min((size - off) as usize);
    let read = b.isset(B_READ);
    let off = off as usize;

    if t.is_mapped() {
        // The C's one copy, through the buffer's view.
        let data = t.data().get_mut(..xfer).ok_or(Errno::EINVAL)?;
        if read {
            image.read(off, data);
        } else {
            image.write(off, data);
        }
    } else {
        // By address only: a sector at a time through the stack.
        let mut sector = [0u8; DEV_BSIZE];
        let mut done = 0;
        while done < xfer {
            let n = (xfer - done).min(DEV_BSIZE);
            let s = &mut sector[..n];
            if read {
                image.read(off + done, s);
                t.data_write(done, s)?;
            } else {
                t.data_read(done, s)?;
                image.write(off + done, s);
            }
            done += n;
        }
    }
    t.buf().set_resid(bcount - xfer);
    Ok(())
}

/// The label code's strategy routine (`rdstrategy`, then `biowait`).
fn label_io(t: BufRef) -> (BufRef, Result<(), Errno>) {
    let Some(r) = t.counted() else {
        kpanic(format_args!("rd: a label buffer outside the cache"));
    };
    rdstrategy(t);
    biowait(r)
}

/// `*(T *)data`: the ioctl's argument, `EINVAL` for a request too short (the ioctl layer's
/// `IOCPARM_LEN` copy never is).
fn ioctl_arg<T: AbiPod>(data: &[u8]) -> Result<T, Errno> {
    pod::at(data, 0).ok_or(Errno::EINVAL)
}

/// `*(T *)data = *v`: the ioctl's answer, `EINVAL` for a request too short.
fn ioctl_ret<T: AbiPod>(data: &mut [u8], v: &T) -> Result<(), Errno> {
    if pod::put(data, 0, v) {
        Ok(())
    } else {
        Err(Errno::EINVAL)
    }
}

/// `rdioctl`.
pub fn rdioctl<G: ProcGlue>(dev: Dev, cmd: u64, data: &mut [u8], fflag: i32) -> Result<(), Errno> {
    let dv = rdlookup(diskunit(dev)).ok_or(Errno::ENXIO)?;
    let sc = softc_of(&dv);

    // done: the handle's drop is device_unref.
    match cmd {
        DIOCRLDINFO => {
            let mut lp = Disklabel::zeroed();
            let _ = rdgetdisklabel::<G>(dev, sc, &mut lp, false);
            sc.sc_dk.label_store(&lp);
            Ok(())
        }

        DIOCGPDINFO => {
            let mut lp = Disklabel::zeroed();
            let _ = rdgetdisklabel::<G>(dev, sc, &mut lp, true);
            ioctl_ret(data, &lp)
        }

        DIOCGDINFO => {
            let mut lp = Disklabel::zeroed();
            sc.sc_dk.label(&mut lp);
            ioctl_ret(data, &lp)
        }

        DIOCGPART => {
            let pi = Partinfo {
                disklab: sc.sc_dk.label_ptr().addr(),
                part: sc.sc_dk.partition_ptr(diskpart(dev)).addr(),
            };
            ioctl_ret(data, &pi)
        }

        DIOCWDINFO | DIOCSDINFO => {
            if fflag & FWRITE == 0 {
                return Err(Errno::EBADF);
            }

            let _lock = sc.sc_dk.lock()?;

            let mut nlp: Disklabel = ioctl_arg(data)?;
            let mut olp = Disklabel::zeroed();
            sc.sc_dk.label(&mut olp);
            let mut error = setdisklabel(&mut olp, &mut nlp, sc.sc_dk.openmask());
            if error.is_ok() {
                sc.sc_dk.label_store(&olp);
                if cmd == DIOCWDINFO {
                    let mut io = label_io;
                    error = writedisklabel(disklabeldev(dev), &mut io, &mut olp);
                }
            }

            // The lock's drop is disk_unlock.
            error
        }

        _ => Ok(()),
    }
}

/// `rdgetdisklabel`: spoofs a label for the whole image and reads the one it carries.
pub fn rdgetdisklabel<G: ProcGlue>(
    dev: Dev,
    sc: &RdSoftc,
    lp: &mut Disklabel,
    spoofonly: bool,
) -> Result<(), Errno> {
    // At most u32::MAX (`rd_root_image_set`).
    let rd_root_size = sc.image.bytes as u32;
    *lp = Disklabel::zeroed();

    lp.d_secsize = DEV_BSIZE as u32;
    lp.d_ntracks = 1;
    lp.d_nsectors = rd_root_size >> DEV_BSHIFT;
    lp.d_ncylinders = 1;
    lp.d_secpercyl = lp.d_nsectors;
    if lp.d_secpercyl == 0 {
        lp.d_secpercyl = 100;
        // as long as it's not 0 - readdisklabel divides by it
    }

    strncpy(&mut lp.d_typename, b"RAM disk");
    lp.d_type = DTYPE_SCSI;
    strncpy(&mut lp.d_packname, b"fictitious");
    dl_setdsize(lp, u64::from(lp.d_nsectors));
    lp.d_version = 1;

    lp.d_magic = DISKMAGIC;
    lp.d_magic2 = DISKMAGIC;
    lp.d_checksum = dkcksum(lp);

    // The label rdstrategy checks the reads below against (the module's deviations).
    if sc.sc_dk.openmask() == 0 {
        let mut incore = *lp;
        if initdisklabel(&mut incore).is_ok() {
            sc.sc_dk.label_store(&incore);
        }
    }

    // No image (the module's deviations): there is no label to read, and a read of the
    // empty disk ends at once with nothing transferred.
    if rd_root_size == 0 {
        return initdisklabel(lp);
    }

    // Call the generic disklabel extraction routine.
    let mut io = label_io;
    readdisklabel::<G>(disklabeldev(dev), &mut io, lp, spoofonly)
}

/// `strncpy(dst, src, sizeof(dst))`: `src`, then NULs to the end of `dst`.
fn strncpy(dst: &mut [u8], src: &[u8]) {
    let n = src.len().min(dst.len());
    dst[..n].copy_from_slice(&src[..n]);
    dst[n..].fill(0);
}

/// `rdread`: the raw device's read, straight into the user's buffer (physio(9)).
pub fn rdread<G: ProcGlue>(dev: Dev, uio: &mut Uio<'_, G>, _ioflag: i32) -> Result<(), Errno> {
    rd_physio::<G>(dev, B_READ, uio)
}

/// `rdwrite`: the raw device's write, straight from the user's buffer (physio(9)).
pub fn rdwrite<G: ProcGlue>(dev: Dev, uio: &mut Uio<'_, G>, _ioflag: i32) -> Result<(), Errno> {
    rd_physio::<G>(dev, B_WRITE, uio)
}

/// `physio(rdstrategy, dev, flags, minphys, uio)` for the current thread.
fn rd_physio<G: ProcGlue>(dev: Dev, flags: i64, uio: &mut Uio<'_, G>) -> Result<(), Errno> {
    G::with_curproc(|p| {
        let Some(p) = p else {
            kpanic(format_args!("physio: no curproc"));
        };
        physio(&mut rdstrategy, dev, flags, minphys, uio, p)
    })
}

/// `rddump`: rd cannot take a dump (the dump's address, a number, is not read).
pub fn rddump(_dev: Dev, _blkno: Daddr, _va: usize, _size: usize) -> Result<(), Errno> {
    Err(Errno::ENXIO)
}

/// `rdsize`: rd is no swap device.
pub fn rdsize(_dev: Dev) -> Daddr {
    -1
}

impl<G: ProcGlue> CharDevice<G> for RdDev<G> {
    fn open(&self, dev: Dev, oflags: i32, devtype: i32, _p: &Thread<G>) -> Result<(), Errno> {
        rdopen::<G>(dev, oflags, devtype)
    }

    fn close(
        &self,
        dev: Dev,
        fflag: i32,
        devtype: i32,
        _p: Option<&Thread<G>>,
    ) -> Result<(), Errno> {
        rdclose(dev, fflag, devtype)
    }

    fn read(&self, dev: Dev, uio: &mut Uio<'_, G>, ioflag: i32) -> Result<(), Errno> {
        rdread::<G>(dev, uio, ioflag)
    }

    fn write(&self, dev: Dev, uio: &mut Uio<'_, G>, ioflag: i32) -> Result<(), Errno> {
        rdwrite::<G>(dev, uio, ioflag)
    }

    fn ioctl(
        &self,
        dev: Dev,
        cmd: u64,
        data: &mut [u8],
        fflag: i32,
        _p: &Thread<G>,
    ) -> Result<(), Errno> {
        rdioctl::<G>(dev, cmd, data, fflag)
    }

    fn kind(&self) -> DevKind {
        DevKind::Disk
    }
}

impl<G: ProcGlue> BlockDevice<G> for RdDev<G> {
    fn open(&self, dev: Dev, oflags: i32, devtype: i32, _p: &Thread<G>) -> Result<(), Errno> {
        rdopen::<G>(dev, oflags, devtype)
    }

    fn close(
        &self,
        dev: Dev,
        fflag: i32,
        devtype: i32,
        _p: Option<&Thread<G>>,
    ) -> Result<(), Errno> {
        rdclose(dev, fflag, devtype)
    }

    fn strategy(&self, bp: IoBuf) {
        rdstrategy(bp.into_owned());
    }

    fn ioctl(
        &self,
        dev: Dev,
        cmd: u64,
        data: &mut [u8],
        fflag: i32,
        _p: &Thread<G>,
    ) -> Result<(), Errno> {
        rdioctl::<G>(dev, cmd, data, fflag)
    }

    fn dump(&self, dev: Dev, blkno: Daddr, data: &[u8]) -> Result<(), Errno> {
        rddump(dev, blkno, data.as_ptr().expose_provenance(), data.len())
    }

    fn psize(&self, dev: Dev) -> Daddr {
        rdsize(dev)
    }

    fn kind(&self) -> DevKind {
        DevKind::Disk
    }
}

/// Host tests: the unit table forgotten (its node is an earlier test's memory, leaked with
/// it, never dropped into the next) and the lent image cleared.
#[cfg(any(test, feature = "doubles"))]
pub fn rd_test_reset() {
    RD_UNITS.forget(&mut crate::dev::autoconf::TREE.lock());
    *RD_IMAGE.lock() = Image::EMPTY;
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // Host tests for rd(4): attach by hand, the spoofed label (with an image and without),
    // and `rdstrategy`'s reads, writes, end of disk and missing unit over an image in test
    // memory, through a mapped buffer and through one the kernel has by address only; the
    // image's word copies at every alignment.

    use std::boxed::Box;
    use std::vec::Vec;
    use std::{assert, assert_eq, vec};

    use super::*;
    use crate::dev::device::{ConfigRow, DriverOps};
    use crate::fs::bio::geteblk;
    use crate::fs::buf::{B_BUSY, B_DONE, Buf};
    use crate::fs::testfs::TestGlue;
    use sysdefs::dev::disklabel::{RAW_PART, dl_getpsize, makediskdev};

    /// Image sectors.
    const SECTORS: usize = 64;

    /// rd's attachment over the tests' glue.
    static RD: Typed<RdDriver<TestGlue>> = Typed::NEW;

    /// `rdattach`'s fake `cfdata`.
    struct Row;

    impl ConfigRow for Row {
        fn driver(&'static self) -> &'static dyn DriverOps {
            &RD
        }
        fn parents(&self) -> &'static [i16] {
            &[]
        }
        fn starunit1(&self) -> i16 {
            0
        }
        fn unit(&self) -> i16 {
            0
        }
        fn set_unit(&self, _unit: i16) {}
        fn fstate(&self) -> i16 {
            0
        }
        fn set_fstate(&self, _fstate: i16) {}
    }

    static ROW: Row = Row;

    /// Fresh memory and buffer cache, no rd unit, the disk list empty; `rd0` attached over
    /// an image of `sectors` sectors where sector i holds the byte i (none for 0).
    fn setup(sectors: usize) -> (std::sync::MutexGuard<'static, ()>, &'static [AtomicU64]) {
        let g = crate::testutil::bufcache_install(4 << 20, 64);
        crate::dev::autoconf::autoconf_test_reset();
        crate::dev::disk::disk_test_reset();
        rd_test_reset();
        let words: Vec<AtomicU64> = (0..sectors * DEV_BSIZE / WORD)
            .map(|w| {
                let b = (w * WORD / DEV_BSIZE) as u8;
                AtomicU64::new(u64::from_ne_bytes([b; WORD]))
            })
            .collect();
        let words: &'static [AtomicU64] = Box::leak(words.into_boxed_slice());
        if sectors != 0 {
            rd_root_image_set(words, sectors * DEV_BSIZE);
        }
        let _dv = config_attach_by_hand(&ROW, 0, &Aux::Typed(&()));
        (g, words)
    }

    /// The image's bytes.
    fn bytes_of(words: &[AtomicU64]) -> Vec<u8> {
        words
            .iter()
            .flat_map(|w| w.load(Ordering::Relaxed).to_ne_bytes())
            .collect()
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
        let (t, _) = label_io(t);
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
        rdstrategy(t);
        (bp, page)
    }

    #[test]
    fn the_image_is_copied_by_words_at_any_alignment() {
        let words: Vec<AtomicU64> = (0..4).map(|_| AtomicU64::new(0)).collect();
        let image = Image {
            words: Box::leak(words.into_boxed_slice()),
            bytes: 32,
        };
        let src: Vec<u8> = (1..=32).collect();
        for off in 0..32 {
            for len in 0..=32 - off {
                image.write(0, &[0u8; 32]);
                image.write(off, &src[..len]);
                let mut all = [0u8; 32];
                image.read(0, &mut all);
                assert!(all[..off].iter().all(|&b| b == 0), "{off} {len}");
                assert_eq!(&all[off..off + len], &src[..len], "{off} {len}");
                assert!(all[off + len..].iter().all(|&b| b == 0), "{off} {len}");
                let mut back = vec![0u8; len];
                image.read(off, &mut back);
                assert_eq!(back, &src[..len]);
            }
        }
        // Past the words: nothing written, zeros read.
        image.write(30, &[7u8; 8]);
        let mut tail = [9u8; 8];
        image.read(30, &mut tail);
        assert_eq!(tail, [7, 7, 0, 0, 0, 0, 0, 0]);
    }

    #[test]
    fn rd_reads_and_writes_its_image() {
        let (_g, words) = setup(SECTORS);

        let dv = rdlookup(0).expect("rd0 attached");
        assert_eq!(dv.xname(), "rd0");
        assert_eq!(softc_of(&dv).disk().name(), b"rd0");
        assert_eq!(softc_of(&dv).root_size(), SECTORS * DEV_BSIZE);
        assert!(rdlookup(1).is_none());

        // The label rdstrategy checks the label read against is the spoofed one, published
        // before the read; the image (sector i holds the byte i) has no label, MBR, ISO 9660
        // or UDF volume.
        let raw = makediskdev(17, 0, RAW_PART);
        let mut lp = Disklabel::zeroed();
        assert!(rdgetdisklabel::<TestGlue>(raw, softc_of(&dv), &mut lp, false).is_err());
        assert_eq!(&lp.d_typename[..8], b"RAM disk");
        assert_eq!(&lp.d_packname[..10], b"fictitious");
        assert_eq!(lp.d_nsectors as usize, SECTORS);
        let mut incore = Disklabel::zeroed();
        softc_of(&dv).disk().label(&mut incore);
        assert_eq!(
            dl_getpsize(&incore.d_partitions[RAW_PART as usize]),
            SECTORS as u64
        );
        drop(dv);

        // Read sector 2 through rd0c.
        let t = mapped(raw, 2, DEV_BSIZE, true, 0xee);
        assert!(t.buf().isset(B_DONE) && !t.buf().isset(B_ERROR));
        assert_eq!(t.buf().resid(), 0);
        assert!(t.bytes().iter().all(|&b| b == 2));
        crate::fs::bio::brelse(t);

        // Write sector 3.
        let t = mapped(raw, 3, DEV_BSIZE, false, 0xee);
        assert!(!t.buf().isset(B_ERROR));
        crate::fs::bio::brelse(t);
        let img = bytes_of(words);
        assert!(img[3 * DEV_BSIZE..4 * DEV_BSIZE].iter().all(|&b| b == 0xee));
        assert!(img[4 * DEV_BSIZE..5 * DEV_BSIZE].iter().all(|&b| b == 4));

        // Past the end: truncated by the label check, then the end of the disk.
        let t = mapped(raw, SECTORS as Daddr - 1, 2 * DEV_BSIZE, true, 0);
        assert_eq!(t.buf().bcount(), DEV_BSIZE as i64);
        assert_eq!(t.buf().resid(), 0);
        crate::fs::bio::brelse(t);
        let t = mapped(raw, SECTORS as Daddr, DEV_BSIZE, true, 0);
        assert!(!t.buf().isset(B_ERROR));
        assert_eq!(t.buf().resid(), DEV_BSIZE);
        crate::fs::bio::brelse(t);

        // No unit 1.
        let t = mapped(makediskdev(17, 1, RAW_PART), 0, DEV_BSIZE, true, 0);
        assert!(t.buf().isset(B_ERROR));
        assert_eq!(t.buf().error(), Some(Errno::ENXIO));
        assert_eq!(t.buf().resid(), DEV_BSIZE);
        crate::fs::bio::brelse(t);

        // A buffer by address only (physio's window, a softraid chunk's): two sectors read
        // and one written through the stack's sector.
        let (bp, page) = by_address(raw, 5, 2 * DEV_BSIZE, true, 0);
        assert!(bp.isset(B_DONE) && !bp.isset(B_ERROR));
        assert_eq!(bp.resid(), 0);
        assert!(page[..DEV_BSIZE].iter().all(|&b| b == 5));
        assert!(page[DEV_BSIZE..].iter().all(|&b| b == 6));
        let (bp, _) = by_address(raw, 7, DEV_BSIZE, false, 0x5a);
        assert!(!bp.isset(B_ERROR));
        let img = bytes_of(words);
        assert!(img[7 * DEV_BSIZE..8 * DEV_BSIZE].iter().all(|&b| b == 0x5a));
        // One whose address faults: the copy's error, nothing transferred.
        let bp: &'static Buf = Box::leak(Box::new(Buf::new()));
        bp.set_data_addr(0x1000);
        bp.set_dev(raw);
        bp.set_blkno(9);
        bp.set_bcount(DEV_BSIZE as i64);
        bp.set(B_BUSY | B_READ);
        rdstrategy(BufRef::foreign(bp));
        assert!(bp.isset(B_ERROR));
        assert_eq!(bp.error(), Some(Errno::EFAULT));
        assert_eq!(bp.resid(), DEV_BSIZE);

        // DIOCGDINFO copies the in-core label out; DIOCSDINFO needs the device open for
        // writing; DIOCGPART names the in-core label by address.
        let mut data = vec![0u8; size_of::<Disklabel>()];
        assert_eq!(rdioctl::<TestGlue>(raw, DIOCGDINFO, &mut data, 0), Ok(()));
        assert_eq!(pod::at::<Disklabel>(&data, 0), Some(incore));
        assert_eq!(
            rdioctl::<TestGlue>(raw, DIOCSDINFO, &mut data, 0),
            Err(Errno::EBADF)
        );
        let mut pi = vec![0u8; size_of::<Partinfo>()];
        assert_eq!(rdioctl::<TestGlue>(raw, DIOCGPART, &mut pi, 0), Ok(()));
        assert_ne!(pod::at::<Partinfo>(&pi, 0).expect("partinfo").disklab, 0);
        assert_eq!(
            rdioctl::<TestGlue>(makediskdev(17, 1, 0), DIOCGDINFO, &mut data, 0),
            Err(Errno::ENXIO)
        );

        // An image without a label does not open (the C's `goto unlock`), with the error of
        // the last attempt readdisklabel made: checkdisklabel's ENOENT when no spoof is
        // configured, the EINVAL of iso_disklabelspoof (`option CD9660`) or of
        // udf_disklabelspoof (`option UDF`) when one is, as arm64's GENERIC and RAMDISK and
        // this kernel's build have both (disksubr.c's readdisklabel).
        let unlabelled = if cfg!(any(feature = "cd9660", feature = "udf")) {
            Errno::EINVAL
        } else {
            Errno::ENOENT
        };
        assert_eq!(
            rdopen::<TestGlue>(raw, 0, sysdefs::file::stat::S_IFCHR as i32),
            Err(unlabelled)
        );

        assert_eq!(rddump(raw, 0, 0, 0), Err(Errno::ENXIO));
        assert_eq!(rdsize(raw), -1);
    }

    #[test]
    fn an_empty_image_attaches_and_spoofs_its_label_alone() {
        let (_g, _) = setup(0);
        let dv = rdlookup(0).expect("rd0 attached");
        let sc = softc_of(&dv);
        assert_eq!(sc.root_size(), 0);

        let raw = makediskdev(17, 0, RAW_PART);
        let mut lp = Disklabel::zeroed();
        assert_eq!(rdgetdisklabel::<TestGlue>(raw, sc, &mut lp, false), Ok(()));
        // The spoofed label, initialised: the raw partition and no DUID read from any disk.
        assert_eq!(lp.d_nsectors, 0);
        assert_eq!(lp.d_secpercyl, 100);
        assert_eq!(lp.d_uid, [0u8; 8]);
        assert_eq!((lp.d_magic, lp.d_magic2), (DISKMAGIC, DISKMAGIC));
        drop(dv);

        // It opens (the raw partition), and the masks follow open and close.
        let chr = sysdefs::file::stat::S_IFCHR as i32;
        assert_eq!(rdopen::<TestGlue>(raw, 0, chr), Ok(()));
        let dv = rdlookup(0).expect("rd0");
        assert_ne!(softc_of(&dv).disk().openmask(), 0);
        assert_eq!(rdclose(raw, 0, chr), Ok(()));
        assert_eq!(softc_of(&dv).disk().openmask(), 0);

        // Any transfer ends at once, nothing transferred.
        drop(dv);
        let t = mapped(raw, 0, DEV_BSIZE, true, 0x11);
        assert!(!t.buf().isset(B_ERROR));
        crate::fs::bio::brelse(t);
    }

    /// `pseudo-device rd 1`: one unit whatever the count, over the kernel's image: none in a
    /// kernel without `miniroot`, which then keeps its generic root.
    #[test]
    fn the_pseudo_device_is_one_unit_over_the_kernel_s_image() {
        let _g = crate::testutil::bufcache_install(4 << 20, 64);
        crate::dev::autoconf::autoconf_test_reset();
        crate::dev::disk::disk_test_reset();
        rd_test_reset();
        rdattach(4);
        let dv = RD_UNITS.get(0).unwrap();
        assert_eq!((dv.xname(), RD_UNITS.len()), ("rd0", 1));
        assert_eq!(dv.softc().downcast_ref::<RdSoftc>().unwrap().image.bytes, 0);
        drop(dv);
        rd_test_reset();
        crate::dev::autoconf::autoconf_test_reset();
        crate::dev::disk::disk_test_reset();
    }
}
/* </TESTS> */
