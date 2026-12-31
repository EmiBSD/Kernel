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

/*-
 * Copyright (c) 1998, 2003, 2004 The NetBSD Foundation, Inc.
 * All rights reserved.
 *
 * This code is derived from software contributed to The NetBSD Foundation
 * by Charles M. Hannum.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE NETBSD FOUNDATION, INC. AND CONTRIBUTORS
 * ``AS IS'' AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED
 * TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR
 * PURPOSE ARE DISCLAIMED.  IN NO EVENT SHALL THE FOUNDATION OR CONTRIBUTORS
 * BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
 * CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 * SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 * INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 * CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 * ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 */

/*
 * Originally written by Julian Elischer (julian@dialix.oz.au)
 * for TRW Financial Systems for use under the MACH(2.5) operating system.
 *
 * TRW Financial Systems, in accordance with their agreement with Carnegie
 * Mellon University, makes this software available to CMU to distribute
 * or use in any manner that they see fit as long as this message is kept with
 * the software. For this reason TFS also grants any other persons or
 * organisations permission to use or modify this software.
 *
 * TFS supplies this software to be publicly redistributed
 * on the understanding that TFS is not responsible for the correct
 * functioning of this software in any circumstances.
 *
 * Ported to run under 386BSD by Julian Elischer (julian@dialix.oz.au) Sept 1992
 */

/*-
 * Copyright (c) 1998 The NetBSD Foundation, Inc.
 * All rights reserved.
 *
 * This code is derived from software contributed to The NetBSD Foundation
 * by Charles M. Hannum.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE NETBSD FOUNDATION, INC. AND CONTRIBUTORS
 * ``AS IS'' AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED
 * TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR
 * PURPOSE ARE DISCLAIMED.  IN NO EVENT SHALL THE FOUNDATION OR CONTRIBUTORS
 * BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
 * CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 * SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 * INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 * CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 * ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 */

/*
 * Originally written by Julian Elischer (julian@dialix.oz.au)
 * for TRW Financial Systems for use under the MACH(2.5) operating system.
 *
 * TRW Financial Systems, in accordance with their agreement with Carnegie
 * Mellon University, makes this software available to CMU to distribute
 * or use in any manner that they see fit as long as this message is kept with
 * the software. For this reason TFS also grants any other persons or
 * organisations permission to use or modify this software.
 *
 * TFS supplies this software to be publicly redistributed
 * on the understanding that TFS is not responsible for the correct
 * functioning of this software in any circumstances.
 *
 * Ported to run under 386BSD by Julian Elischer (julian@dialix.oz.au) Sept 1992
 */
/* </LICENSES> */

/* <CODE> */
//! sd(4): the SCSI disk driver. It attaches to every direct-access, reduced-direct-access
//! and optical device a `scsibus` finds, reads its capacity and geometry, and turns the
//! buffers of the block and character devices into READ and WRITE commands on its link.
//!
//! Upstream: sys/scsi/sd.c @ 3ce1f3f79392
//! Upstream: sys/scsi/sdvar.h @ 3ce1f3f79392
//! LZ: sys/scsi/sd.rs@e8249449d905
//! LZ: sys/scsi/sdvar.rs@e8249449d905
//!
//! `sdattach` spins the disk up, reads its capacity (READ CAPACITY (10) or (16)), its thin
//! provisioning VPD pages and its geometry mode pages (`sd_get_parms`), prints the
//! `sd0: 64MB, 512 bytes/sector, 131072 sectors` line, turns the write cache on and attaches
//! the disk. The block and character entries open the disk (loading its label through
//! `readdisklabel`), queue buffers on the softc's queue (`sdstrategy`), and `sdstart`, the
//! link's transfer handler, makes one SCSI transfer of each, completed by `sd_buf_done`.
//! `sdioctl` handles the disk label, cache and eject commands and hands the rest to
//! `scsi_do_ioctl`.
//!
//! ## Deviations
//! - `dma_alloc(9)` is not used (U104): the fixed-size reply buffers (`scsi_read_cap_data*`,
//!   `scsi_vpd_*`, the mode sense buffer) are locals, as LZ has them, and the midlayer moves
//!   their bytes through the transfer's own buffer (`scsi_base`'s `XsData::Owned`); every
//!   command here is synchronous. The allocation failures the C tests for them cannot
//!   happen (`sd_get_parms`' `PR_NOWAIT` buffer included: its "no buffer, go validate" path
//!   is gone). `sd_thin_pages`' page of variable length comes from `malloc(9)` (`M_TEMP`),
//!   `M_NOWAIT` when the command may not sleep.
//! - The C's `-1` returns (`sd_read_cap*`, `sd_get_parms`) are `Err(EIO)`; every caller only
//!   tests for non-zero, and `sdopen` turns a failed `sd_get_parms` into `ENXIO` as the C
//!   does.
//! - The in-core label is built apart, in a block of `malloc(9)` (`M_TEMP`, `M_WAITOK`: over
//!   1 KB, held while the disk is read; LZ had a local). A label being read is never the
//!   one `sdstrategy` and `sdstart` check): `sdgetdisklabel` publishes the initialised label
//!   when no partition is open (what the C's in-core label holds while `readdisklabel` reads
//!   into it), and `sdopen` and `DIOCRLDINFO` install the result. `DIOCWDINFO` writes a copy
//!   of the in-core label. (The C's `DIOCRLDINFO` has the same block; its `sdopen` and
//!   `DIOCWDINFO` work on the softc's label and allocate nothing.)
//! - `sdopen` has no thread argument (the C never reads it), so `sdsize` opens through it
//!   directly (LZ's `sdopen_noproc` is gone). `sdread` and `sdwrite` hand physio the current
//!   thread, which the C's physio takes itself.
//! - `sd_buf_done` reads the buffer from `xs.bp`, which `sdstart` sets to the buffer the
//!   C keeps in `xs->cookie`, and the softc from `xs.owner`.
//! - `viscpy` stops at the end of the source field: the C keeps reading past `len` source
//!   bytes while it skips unprintable ones (OPENBSD_BUGS row 117, as LZ).
//! - `sddump` clears its recursion flag on every return; the C leaves it set when it
//!   fails, so a second dump after a failed one answers `EFAULT` (row 118). A label without
//!   a sector size makes it answer `EFAULT` where the C divides by zero.
//! - `sdioctl`'s `caddr_t addr` is the kernel copy of the argument as a byte slice
//!   (`d_ioctl`'s type); the structures are read out of it and written back (`DIOCGCACHE`,
//!   `DIOCINQ`, `DIOCGPDINFO`, ...), where the C changes them in place.
//! - `SCSIDEBUG` is not configured: the `SC_DEBUG` sites and `sd_get_parms`' geometry check
//!   are comments. `notyet` is not defined: `sd_vpd_thin`'s choice of a delete method
//!   (`sd_unmap`, `sd_write_same_16`, which the C does not have either) is a comment.
//!   `SD_DUMP_NOT_TRUSTED` is not defined: `sddump` writes.
//! - `sddump` is polled, and amd64's crash dump alone calls it (`kernel::base::amd64::dump`): arm64's C
//!   writes no memory through `d_dump` (the transfer is `#if 0`). The sector number of what it writes
//!   is whole: a transfer that ends past 2^32 sectors is a WRITE (16) (OPENBSD_BUGS row 1747).
//! - Once the machine goes down (`rebooting`), `sdsize` answers by the label in core, as `sddump`
//!   writes by it: it opens nothing, so it waits for no lock and for no command, whoever has the disk.
//!   A disk that is gone is then the write's to find ("device bad").
//!
//! ## Redesign
//! - The softc is the device's typed softc (`Driver`, N7.6): its link a counted `LinkRef`
//!   set once at attach, its disk a `DiskRef`, its queue a `BufqRef` set once at attach (the
//!   discipline depends on what attach learns), its flags an `AtomicI32`, and its parameters
//!   relaxed atomics, one per member of `struct disk_parms`: `sdstart` reads `disksize` for
//!   every transfer, at interrupt time, where the C reads a plain field; a lock around them
//!   (the brief's `Mutexed`) would add a lock pair per transfer the C does not have.
//!   `sd_get_parms` still works on a copy and stores it whole, as the C.
//! - The transfer handler is an `MBox<ScsiXshandler>` of its own, pinned for `scsi_xsh_add`
//!   without a handle per call; its owner, the softc, comes back to `sdstart` as the
//!   handler's argument, and `sdstart` lends a clone of it to the transfer (`xs.owner`), which
//!   `sd_buf_done` reads: one reference count per transfer the C (a pointer in
//!   `link->device_softc`) does not have.
//! - `sdstart` and `sdminphys` read the ANSI version the probe found from the softc, where
//!   the attach cached it (and the device type), not from `link->inqdata`, which the kernel
//!   keeps under a mutex: no lock per transfer. The inquiry data does not change after the
//!   probe.
//! - `sdlookup` is `device_lookup` (the kernel's, under the tree's mutex) and the disk's
//!   own `is_attached`, where the C walks `disklist` without a lock: one mutex pair per
//!   `sdstrategy` the C does not have, `device_lookup`'s (N12, with the tree's lock).
//! - The transfer is the owned box of U97 (`XsBox`): `sdstart` fills it and hands it to
//!   `scsi_xs_exec`; `sd_buf_done` gets it back by value, retries by handing it on again,
//!   and ends by `scsi_xs_put`. The buffer travels in `xs.bp` (its token) and comes back to
//!   `biodone` from there.
//! - The ioctls read and write their structures through `ioctl_arg` and `ioctl_ret` over
//!   `AbiPod` (docs/IDIOMS.md, the ioctl argument row), where LZ had a helper per
//!   structure.
//! - `sddetach` also breaks the two references that would keep the softc alive: the
//!   handler's owner (`scsi_xsh_clear`) and the link's device (`link->device_softc`).
//! - `disk_gone(sdopen, unit)`'s walks of the switch tables are the two rows of sd(4): the
//!   block major `findblkmajor` names and the character major whose row is [`SdDev`]
//!   (`chr_major_of`).
//! - N8.8b: [`SdDev`] is sd(4)'s row in both tables of the device switch, its entries the
//!   functions below; [`sddump`] is given an address and a length, which the transfer reads
//!   (`XsData::Range`).

use core::marker::PhantomData;
use core::mem::{offset_of, size_of};
use core::sync::atomic::{AtomicBool, AtomicI32, AtomicU8, AtomicU32, AtomicU64, Ordering};
use sysdefs::base::param::DEV_BSIZE;

use hal::mem::malloc::{M_NOWAIT, M_WAITOK, MArray, MBox};
use hal::mem::pod;
use hal::mem::pool::AnyArc;
use hal::sync::once::OnceStatic;
use hal::user::{bytes_of_mut, zeroed};
use libkern::string::strlcpy::strlcpy;
use sysdefs::base::errno::Errno;
use sysdefs::base::malloc::M_TEMP;
use sysdefs::base::pod::AbiPod;
use sysdefs::base::types::{Daddr, Dev};
use sysdefs::dev::disklabel::{
    DISKLABEL_SIZE, DISKMAGIC, DTYPE_FLOPPY, DTYPE_SCSI, Disklabel, FS_SWAP, MAXPARTITIONS,
    RAW_PART, disklabeldev, diskminor, diskpart, diskunit, dl_setdsize,
};
use sysdefs::dev::dkio::{
    DIOCCACHESYNC, DIOCEJECT, DIOCGCACHE, DIOCGDINFO, DIOCGPART, DIOCGPDINFO, DIOCINQ, DIOCLOCK,
    DIOCRLDINFO, DIOCSCACHE, DIOCSDINFO, DIOCWDINFO, DkCache, DkInquiry, Partinfo,
};
use sysdefs::dev::mtio::{MTIOCTOP, MTOFFL, Mtop};
use sysdefs::dev::scsiio::{SCIOCCOMMAND, SCIOCDEBUG, SCIOCIDENTIFY};
use sysdefs::file::fcntl::FWRITE;
use sysdefs::file::stat::{S_IFBLK, S_IFCHR};
use sysdefs::proc::reboot::RB_POWERDOWN;

use crate::assert::kpanic;
use crate::base::prf::{Str, printf, snprintf};
use crate::base::reboot::rebooting;
use crate::dev::autoconf::{config_boothowto, device_lookup};
use crate::dev::conf::{BlockDevice, CharDevice, DevKind};
use crate::dev::device::{
    CD_COCOVM, DV_DISK, DVACT_DEACTIVATE, DVACT_POWERDOWN, DVACT_RESUME, DVACT_SUSPEND, DevRef,
    Devclass, Device, Driver, Ident, M_DEVBUF, Match, UnitTable,
};
use crate::dev::disk::{
    Disk, DiskRef, bounds_check_with_label, disk_attach, disk_busy, disk_closepart, disk_detach,
    disk_openpart, disk_unbusy, dkcksum, findblkmajor, initdisklabel, label_alloc, setdisklabel,
};
use crate::dev::disksubr::{readdisklabel, writedisklabel};
use crate::dev::scsi::scsi_all::{
    PR_ALLOW, PR_PREVENT, READ_CAP_16_TPE, SENSE_NOT_READY_BECOMING_READY,
    SENSE_NOT_READY_INIT_REQUIRED, SI_PG_SERIAL, SI_PG_SUPPORTED, SID_TYPE, SKEY_NOT_READY,
    SMH_DSP_WRITE_PROT, SMS_PF, SSD_ERRCODE, SSD_ERRCODE_CURRENT, SSD_ERRCODE_DEFERRED, SSD_KEY,
    ScsiGeneric, ScsiInquiryData, ScsiModeSenseBuf, ScsiReadCapData, ScsiReadCapData16, ScsiVpdHdr,
    ScsiVpdSerial, T_DIRECT, T_FIXED, T_OPTICAL, T_RDIRECT, T_REMOV, asc_ascq,
};
use crate::dev::scsi::scsi_base::{
    scsi_delay, scsi_do_mode_sense, scsi_inquire_vpd, scsi_interpret_sense, scsi_mode_select,
    scsi_mode_select_big, scsi_parse_blkdesc, scsi_prevent, scsi_read_cap_10, scsi_read_cap_16,
    scsi_start, scsi_test_unit_ready, scsi_xs_exec, scsi_xs_get, scsi_xs_put, scsi_xs_sync,
    scsi_xsh_add, scsi_xsh_clear, scsi_xsh_del, scsi_xsh_set,
};
use crate::dev::scsi::scsi_disk::{
    PAGE_CACHING_MODE, PAGE_FLEX_GEOMETRY, PAGE_REDUCED_GEOMETRY, PAGE_RIGID_GEOMETRY,
    PG_CACHE_FL_RCD, PG_CACHE_FL_WCE, PageCachingMode, PageFlexGeometry, PageReducedGeometry,
    PageRigidGeometry, READ_10, READ_12, READ_16, READ_COMMAND, SI_PG_DISK_LIMITS,
    SI_PG_DISK_LIMITS_LEN_THIN, SI_PG_DISK_THIN, SSS_LOEJ, SSS_START, SSS_STOP, SYNCHRONIZE_CACHE,
    ScsiRw, ScsiRw10, ScsiRw12, ScsiRw16, ScsiSynchronizeCache, ScsiVpdDiskLimits, ScsiVpdDiskThin,
    WRITE_10, WRITE_12, WRITE_16, WRITE_COMMAND,
};
use crate::dev::scsi::scsi_ioctl::scsi_do_ioctl;
use crate::dev::scsi::scsiconf::{
    _2btol, _3btol, _4btol, _5btol, _8btol, _lto2b, _lto3b, _lto4b, _lto8b, Done, LinkRef,
    SCSI_AUTOCONF, SCSI_DATA_IN, SCSI_DATA_OUT, SCSI_IGNORE_ILLEGAL_REQUEST,
    SCSI_IGNORE_MEDIA_CHANGE, SCSI_IGNORE_NOT_READY, SCSI_NOSLEEP, SCSI_REV_2, SCSI_REV_SPC2,
    SCSI_SILENT, SDEV_ATAPI, SDEV_EJECTING, SDEV_MEDIA_LOADED, SDEV_NOSYNCCACHE, SDEV_OPEN,
    SDEV_READONLY, SDEV_REMOVABLE, SDEV_UFI, SDEV_UMASS, ScsiAttachArgs, ScsiInquiryPattern,
    ScsiXfer, ScsiXshandler, Scsibus, TEST_READY_RETRIES, XS_BUSY, XS_NOERROR, XS_SENSE,
    XS_SHORTSENSE, XS_TIMEOUT, XsBox, XsData, scsi_autoconf, scsi_inqmatch, scsi_strvis,
    sid_ansii_rev,
};
use crate::file::uio::Uio;
use crate::fs::bio::{biodone, biowait};
use crate::fs::buf::{B_ERROR, B_READ, B_WRITE, BUFQ_DEFAULT, BUFQ_FIFO, Buf, BufRef};
use crate::fs::bufq::{
    BufqRef, bufq_dequeue, bufq_destroy, bufq_drain, bufq_init, bufq_peek, bufq_queue,
};
use crate::fs::physio::{minphys, physio};
use crate::fs::spec::chr_major_of;
use crate::fs::subr::vdevgone;
use crate::fs::vnode::{VBLK, VCHR};
use crate::fs::vops::IoBuf;
use crate::proc::{ProcGlue, Thread};

/// `SDF_THIN`: disk is thin provisioned.
pub const SDF_THIN: i32 = 0x01;
/// `SDF_DIRTY`: disk is dirty; needs cache flush.
pub const SDF_DIRTY: i32 = 0x20;
/// `SDF_DYING`: dying, when deactivated.
pub const SDF_DYING: i32 = 0x40;

/// `struct disk_parms`: what `sd_get_parms` learnt of the disk.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DiskParms {
    /// `heads`: number of heads.
    pub heads: u32,
    /// `cyls`: number of cylinders.
    pub cyls: u32,
    /// `sectors`: number of sectors/track.
    pub sectors: u32,
    /// `secsize`: number of bytes/sector.
    pub secsize: u32,
    /// `disksize`: total number sectors.
    pub disksize: u64,
    /// `unmap_sectors`: maximum sectors/unmap.
    pub unmap_sectors: u32,
    /// `unmap_descs`: maximum descriptors/unmap.
    pub unmap_descs: u32,
}

/// `sc->params`, a member a word (the module's redesign: `sdstart` reads `disksize` at
/// interrupt time without a lock, as the C reads the plain field). Written by the open and
/// attach paths, under the disk lock or before the disk is attached, as the C writes it.
struct Params {
    heads: AtomicU32,
    cyls: AtomicU32,
    sectors: AtomicU32,
    secsize: AtomicU32,
    disksize: AtomicU64,
    unmap_sectors: AtomicU32,
    unmap_descs: AtomicU32,
}

impl Params {
    /// All zero, as in an `M_ZERO` softc.
    const fn new() -> Self {
        Self {
            heads: AtomicU32::new(0),
            cyls: AtomicU32::new(0),
            sectors: AtomicU32::new(0),
            secsize: AtomicU32::new(0),
            disksize: AtomicU64::new(0),
            unmap_sectors: AtomicU32::new(0),
            unmap_descs: AtomicU32::new(0),
        }
    }

    /// `dp = sc->params`.
    fn get(&self) -> DiskParms {
        DiskParms {
            heads: self.heads.load(Ordering::Relaxed),
            cyls: self.cyls.load(Ordering::Relaxed),
            sectors: self.sectors.load(Ordering::Relaxed),
            secsize: self.secsize.load(Ordering::Relaxed),
            disksize: self.disksize.load(Ordering::Relaxed),
            unmap_sectors: self.unmap_sectors.load(Ordering::Relaxed),
            unmap_descs: self.unmap_descs.load(Ordering::Relaxed),
        }
    }

    /// `sc->params = dp`.
    fn set(&self, dp: &DiskParms) {
        self.heads.store(dp.heads, Ordering::Relaxed);
        self.cyls.store(dp.cyls, Ordering::Relaxed);
        self.sectors.store(dp.sectors, Ordering::Relaxed);
        self.secsize.store(dp.secsize, Ordering::Relaxed);
        self.disksize.store(dp.disksize, Ordering::Relaxed);
        self.unmap_sectors
            .store(dp.unmap_sectors, Ordering::Relaxed);
        self.unmap_descs.store(dp.unmap_descs, Ordering::Relaxed);
    }

    /// `sc->params.disksize`.
    fn disksize(&self) -> u64 {
        self.disksize.load(Ordering::Relaxed)
    }

    /// `sc->params.disksize = n; sc->params.secsize = s` (READ CAPACITY's answer).
    fn set_capacity(&self, disksize: u64, secsize: u32) {
        self.disksize.store(disksize, Ordering::Relaxed);
        self.secsize.store(secsize, Ordering::Relaxed);
    }
}

/// `struct sd_softc`: the disk, its queue, its link and what the driver learnt of it.
pub struct SdSoftc {
    /// `sc_dk`.
    sc_dk: DiskRef,
    /// `sc_bufq`: the buffers `sdstrategy` queued for `sdstart`, made by `sdattach`.
    sc_bufq: OnceStatic<BufqRef>,
    /// `flags`: `SDF_*`.
    flags: AtomicI32,
    /// `sc_link`: contains our targ, lun, etc.; set by `sdattach`.
    sc_link: OnceStatic<LinkRef>,
    /// `SID_ANSII_REV(&link->inqdata)`, read at attach (the module's redesign).
    inq_rev: AtomicU8,
    /// `link->inqdata.device & SID_TYPE`, read at attach.
    inq_type: AtomicU8,
    /// `params`.
    params: Params,
    /// `sc_xsh`: runs `sdstart` when the link has an opening; boxed, so it stays pinned.
    sc_xsh: MBox<ScsiXshandler>,
}

impl SdSoftc {
    /// The zeroed softc of the disk `xname` (`config_make_softc`'s `M_ZERO`, with the disk
    /// `disk_attach` will list under that name): `M_NOWAIT`, `panic(9)` when there is no
    /// memory, as the softc's own allocation.
    pub fn new(xname: &[u8]) -> Self {
        let Some(sc_xsh) = MBox::new(M_DEVBUF, M_NOWAIT, ScsiXshandler::new()) else {
            kpanic(format_args!(
                "config_make_softc: allocation for device softc failed"
            ));
        };
        Self {
            sc_dk: Disk::new(xname, 0),
            sc_bufq: OnceStatic::new(),
            flags: AtomicI32::new(0),
            sc_link: OnceStatic::new(),
            inq_rev: AtomicU8::new(0),
            inq_type: AtomicU8::new(0),
            params: Params::new(),
            sc_xsh,
        }
    }

    /// `ISSET(sc->flags, f)`.
    pub fn isset(&self, f: i32) -> bool {
        self.flags.load(Ordering::Relaxed) & f != 0
    }

    /// `SET(sc->flags, f)`.
    pub fn set(&self, f: i32) {
        self.flags.fetch_or(f, Ordering::Relaxed);
    }

    /// `CLR(sc->flags, f)`.
    pub fn clr(&self, f: i32) {
        self.flags.fetch_and(!f, Ordering::Relaxed);
    }

    /// `sc->sc_link`: `panic(9)` before `sdattach`, where the C would read NULL.
    pub fn link(&self) -> &LinkRef {
        match self.sc_link.get() {
            Some(link) => link,
            None => kpanic(format_args!("sd: no scsi_link")),
        }
    }

    /// `sc->sc_dk`.
    pub fn disk(&self) -> &DiskRef {
        &self.sc_dk
    }

    /// `sc->params`, copied.
    pub fn params(&self) -> DiskParms {
        self.params.get()
    }

    /// `&sc->sc_bufq`: `panic(9)` before `sdattach`'s `bufq_init`.
    fn bufq(&self) -> &BufqRef {
        match self.sc_bufq.get() {
            Some(bq) => bq,
            None => kpanic(format_args!("sd: the queue is not initialised")),
        }
    }

    /// `SID_ANSII_REV(&sc->sc_link->inqdata)`.
    fn ansii_rev(&self) -> u8 {
        self.inq_rev.load(Ordering::Relaxed)
    }

    /// `sc->sc_link->inqdata.device & SID_TYPE`.
    fn device_type(&self) -> u8 {
        self.inq_type.load(Ordering::Relaxed)
    }
}

/// sd(4) for the process glue `G` (`sd_ca`, `sd_cd`): the configuration rows name
/// `Typed<SdDriver<G>>`.
pub struct SdDriver<G>(PhantomData<fn() -> G>);

/// sd(4)'s two rows of the device switch, `cdev_disk_init(NSD,sd)` and
/// `bdev_disk_init(NSD,sd)`: one driver, one type, both roles.
pub struct SdDev<G>(PhantomData<fn() -> G>);

impl<G> SdDev<G> {
    /// The row (zero-sized), for the machine's table.
    pub const NEW: Self = Self(PhantomData);
}

/// `sd_cd.cd_devs`, `cd_ndevs`.
static SD_UNITS: UnitTable = UnitTable::new();

/// `sd_patterns`: every direct-access, reduced-direct-access and optical device, fixed or
/// removable, whatever its strings.
static SD_PATTERNS: [ScsiInquiryPattern; 6] = [
    pattern(T_DIRECT, T_FIXED),
    pattern(T_DIRECT, T_REMOV),
    pattern(T_RDIRECT, T_FIXED),
    pattern(T_RDIRECT, T_REMOV),
    pattern(T_OPTICAL, T_FIXED),
    pattern(T_OPTICAL, T_REMOV),
];

/// `sddoingadump`: a dump is running (its recursion guard).
static SDDOINGADUMP: AtomicBool = AtomicBool::new(false);

/// One of [`SD_PATTERNS`]: a type and removability, empty strings.
const fn pattern(r#type: u8, removable: i32) -> ScsiInquiryPattern {
    ScsiInquiryPattern {
        r#type,
        removable,
        vendor: b"",
        product: b"",
        revision: b"",
    }
}

/// `sdlookup(unit)` (`disk_lookup(&sd_cd, unit)`): the device of `unit` with a reference,
/// when it is active and its disk is attached.
fn sdlookup(unit: u32) -> Option<DevRef> {
    let dv = device_lookup(&SD_UNITS, i32::try_from(unit).ok()?)?;
    if !softc_of(&dv).sc_dk.is_attached() {
        return None;
    }
    Some(dv)
}

/// `(struct sd_softc *)dv`.
fn softc_of(dv: &Device) -> &SdSoftc {
    sd_owner(dv.softc())
}

/// The softc in a handler's owner or a transfer's (`link->device_softc`).
fn sd_owner(owner: &AnyArc) -> &SdSoftc {
    match owner.downcast_ref::<SdSoftc>() {
        Some(sc) => sc,
        None => kpanic(format_args!("sd: an owner that is not an sd softc")),
    }
}

/// `scsi_autoconf`, the flags of the commands autoconfiguration sends.
fn autoconf() -> i32 {
    scsi_autoconf.load(Ordering::Relaxed)
}

/// `sdmatch`: the priority of the best pattern the link's inquiry data matches.
pub fn sdmatch(sa: &ScsiAttachArgs) -> i32 {
    let inq = sa.sa_sc_link.inqdata();
    scsi_inqmatch(&inq, &SD_PATTERNS).1
}

/// `sdattach`: the routine called by the low level scsi routine when it discovers a device
/// suitable for this driver.
pub fn sdattach<G: ProcGlue>(dev: &DevRef, sc: &SdSoftc, sa: &ScsiAttachArgs) {
    // SC_DEBUG(link, SDEV_DB2, ("sdattach:\n")).
    let sd_autoconf =
        autoconf() | SCSI_SILENT | SCSI_IGNORE_ILLEGAL_REQUEST | SCSI_IGNORE_MEDIA_CHANGE;
    let mut sortby = BUFQ_DEFAULT;

    // Store information needed to contact our base driver.
    let link = &sa.sa_sc_link;
    if sc.sc_link.set(link.clone()).is_err() {
        kpanic(format_args!("{}: attached twice", dev.xname()));
    }
    let inq = link.inqdata();
    sc.inq_rev.store(sid_ansii_rev(&inq), Ordering::Relaxed);
    sc.inq_type.store(inq.device & SID_TYPE, Ordering::Relaxed);
    link.set_interpret_sense(sd_interpret_sense);
    let _ = link.set_dev(Some(dev.clone()));

    if link.flags_isset(SDEV_ATAPI) && link.flags_isset(SDEV_REMOVABLE) {
        link.quirks.fetch_or(SDEV_NOSYNCCACHE, Ordering::Relaxed);
    }

    // Use the subdriver to request information regarding the drive. We cannot use
    // interrupts yet, so the request must specify this.
    printf(format_args!("\n"));

    scsi_xsh_set(&sc.sc_xsh, link, sdstart, dev.softc().clone());

    // Spin up non-UMASS devices ready or not.
    if !link.flags_isset(SDEV_UMASS) {
        let _ = scsi_start(link, i32::from(SSS_START), sd_autoconf);
    }

    // Some devices (e.g. BlackBerry Pearl) won't admit they have media loaded unless its
    // been locked in.
    if link.flags_isset(SDEV_REMOVABLE) {
        let _ = scsi_prevent(link, i32::from(PR_PREVENT), sd_autoconf);
    }

    // Check that it is still responding and ok.
    let mut error = scsi_test_unit_ready(link, TEST_READY_RETRIES * 3, sd_autoconf);
    if error.is_ok() {
        error = sd_get_parms(sc, sd_autoconf);
    }

    if link.flags_isset(SDEV_REMOVABLE) {
        let _ = scsi_prevent(link, i32::from(PR_ALLOW), sd_autoconf);
    }

    if error.is_ok() {
        let dp = sc.params.get();
        // sd_get_parms kept a power of two between 512 and 64k.
        printf(format_args!(
            "{}: {}MB, {} bytes/sector, {} sectors",
            dev.xname(),
            dp.disksize / u64::from(1_048_576 / dp.secsize),
            dp.secsize,
            dp.disksize
        ));
        if sc.isset(SDF_THIN) {
            sortby = BUFQ_FIFO;
            printf(format_args!(", thin"));
        }
        if link.flags_isset(SDEV_READONLY) {
            printf(format_args!(", readonly"));
        }
        printf(format_args!("\n"));
    }

    // Initialize disk structures (the disk's name is the device's, given at the softc).
    let _ = sc.sc_bufq.set(bufq_init(sortby));

    // Enable write cache by default.
    let mut dkc: DkCache = zeroed();
    if sd_ioctl_cache(sc, DIOCGCACHE, &mut dkc).is_ok() && dkc.wrcache == 0 {
        dkc.wrcache = 1;
        let _ = sd_ioctl_cache(sc, DIOCSCACHE, &mut dkc);
    }

    // Attach disk.
    disk_attach::<G>(Some(dev), &sc.sc_dk);
}

/// `sdactivate`: suspend, power down, resume or deactivate the disk.
pub fn sdactivate(sc: &SdSoftc, act: i32) -> Result<(), Errno> {
    if sc.isset(SDF_DYING) {
        return Err(Errno::ENXIO);
    }
    let link = sc.link();

    match act {
        DVACT_SUSPEND => {
            // We flush the cache, since we our next step before DVACT_POWERDOWN might be a
            // hibernate operation.
            if sc.isset(SDF_DIRTY) {
                let _ = sd_flush(sc, SCSI_AUTOCONF);
            }
        }
        DVACT_POWERDOWN => {
            // Stop the disk. Stopping the disk should flush the cache, but we are paranoid
            // so we flush the cache first. We're cold at this point, so we poll for
            // completion.
            if sc.isset(SDF_DIRTY) {
                let _ = sd_flush(sc, SCSI_AUTOCONF);
            }
            if config_boothowto() & RB_POWERDOWN != 0 {
                let _ = scsi_start(
                    link,
                    i32::from(SSS_STOP),
                    SCSI_IGNORE_ILLEGAL_REQUEST | SCSI_IGNORE_NOT_READY | SCSI_AUTOCONF,
                );
            }
        }
        DVACT_RESUME => {
            let _ = scsi_start(
                link,
                i32::from(SSS_START),
                SCSI_IGNORE_ILLEGAL_REQUEST | SCSI_AUTOCONF,
            );
        }
        DVACT_DEACTIVATE => {
            sc.set(SDF_DYING);
            let _ = scsi_xsh_del(&sc.sc_xsh);
        }
        _ => {}
    }
    Ok(())
}

/// `sddetach`: the queue drained and destroyed, the partitions' vnodes revoked, the disk
/// detached; then the handler's owner and the link's device let go (the module's redesign).
pub fn sddetach<G: ProcGlue>(dv: &Device, sc: &SdSoftc) -> Result<(), Errno> {
    let bq = sc.bufq();
    bufq_drain(bq);

    disk_gone::<G>(dv);

    // Detach disk.
    bufq_destroy(bq);
    disk_detach(&sc.sc_dk);

    // The softc's references to itself: through its handler's owner, and through the
    // link's device, which holds the softc that holds the link.
    scsi_xsh_clear(&sc.sc_xsh);
    if let Some(link) = sc.sc_link.get() {
        let _ = link.set_dev(None);
    }
    Ok(())
}

/// `disk_gone(sdopen, unit)`: the vnodes of every partition of the disk revoked, on sd's
/// block major and on its character major.
fn disk_gone<G: ProcGlue>(dv: &Device) {
    // Locate the lowest minor number to be detached.
    let unit = dv.unit() as u32;
    let mn = diskminor(unit, 0);
    let mx = mn + MAXPARTITIONS as u32 - 1;

    let bmaj = findblkmajor(dv);
    if let Ok(bmaj) = u32::try_from(bmaj) {
        vdevgone::<G>(bmaj, mn, mx, VBLK);
    }
    if let Some(cmaj) = chr_major_of::<G, SdDev<G>>() {
        vdevgone::<G>(cmaj, mn, mx, VCHR);
    }
}

/// `sdopen`: opens the device, making sure the partition info is as up-to-date as can be.
pub fn sdopen<G: ProcGlue>(dev: Dev, flag: i32, fmt: i32) -> Result<(), Errno> {
    let unit = diskunit(dev);
    let part = diskpart(dev);

    let rawopen = part == RAW_PART && fmt as u32 == S_IFCHR;

    let dv = sdlookup(unit).ok_or(Errno::ENXIO)?;
    let sc = softc_of(&dv);
    if sc.isset(SDF_DYING) {
        return Err(Errno::ENXIO);
    }
    let link = sc.link();

    // SC_DEBUG(link, SDEV_DB1, ("sdopen: dev=0x%x (unit %d (of %d), partition %d)\n", ..)).

    if flag & FWRITE != 0 && link.flags_isset(SDEV_READONLY) {
        return Err(Errno::EACCES);
    }
    let _lock = sc.sc_dk.lock()?;
    // die: the lock's drop is disk_unlock, the handle's device_unref.
    sdopen_locked::<G>(sc, link, dev, part, fmt, rawopen)
}

/// The body of [`sdopen`] under the disk lock: every `goto die` is a return.
fn sdopen_locked<G: ProcGlue>(
    sc: &SdSoftc,
    link: &LinkRef,
    dev: Dev,
    part: u32,
    fmt: i32,
    rawopen: bool,
) -> Result<(), Errno> {
    if sc.isset(SDF_DYING) {
        return Err(Errno::ENXIO);
    }

    let mut error = Ok(());
    // Whether to go on at `out` (open the partition) or straight to `bad`.
    let out = 'open: {
        if sc.sc_dk.openmask() != 0 {
            // If any partition is open, but the disk has been invalidated, disallow further
            // opens of non-raw partition.
            if !link.flags_isset(SDEV_MEDIA_LOADED) {
                if rawopen {
                    break 'open true;
                }
                error = Err(Errno::EIO);
                break 'open false;
            }
            break 'open true;
        }

        // Spin up non-UMASS devices ready or not.
        if !link.flags_isset(SDEV_UMASS) {
            let silent = if rawopen { SCSI_SILENT } else { 0 };
            let _ = scsi_start(
                link,
                i32::from(SSS_START),
                silent | SCSI_IGNORE_ILLEGAL_REQUEST | SCSI_IGNORE_MEDIA_CHANGE,
            );
        }

        // Use sd_interpret_sense() for sense errors.
        //
        // But only after spinning the disk up! Just in case a broken device returns
        // "Initialization command required." and causes a loop of scsi_start() calls.
        if sc.isset(SDF_DYING) {
            return Err(Errno::ENXIO);
        }
        link.flags_set(SDEV_OPEN);

        // Try to prevent the unloading of a removable device while it's open. But allow the
        // open to proceed if the device can't be locked in.
        if link.flags_isset(SDEV_REMOVABLE) {
            let _ = scsi_prevent(
                link,
                i32::from(PR_PREVENT),
                SCSI_SILENT | SCSI_IGNORE_ILLEGAL_REQUEST | SCSI_IGNORE_MEDIA_CHANGE,
            );
        }

        // Check that it is still responding and ok.
        if sc.isset(SDF_DYING) {
            return Err(Errno::ENXIO);
        }
        if let Err(e) = scsi_test_unit_ready(
            link,
            TEST_READY_RETRIES,
            SCSI_SILENT | SCSI_IGNORE_ILLEGAL_REQUEST | SCSI_IGNORE_MEDIA_CHANGE,
        ) {
            if rawopen {
                break 'open true;
            }
            error = Err(e);
            break 'open false;
        }

        // Load the physical device parameters.
        if sc.isset(SDF_DYING) {
            return Err(Errno::ENXIO);
        }
        link.flags_set(SDEV_MEDIA_LOADED);
        if sd_get_parms(sc, if rawopen { SCSI_SILENT } else { 0 }).is_err() {
            if sc.isset(SDF_DYING) {
                return Err(Errno::ENXIO);
            }
            link.flags_clr(SDEV_MEDIA_LOADED);
            error = Err(Errno::ENXIO);
            break 'open false;
        }
        // SC_DEBUG(link, SDEV_DB3, ("Params loaded\n")).

        // Load the partition info if not already loaded.
        // (In a block, where the C fills the in-core label: this frame is under the read of
        // the label.)
        let mut lp = label_alloc(M_TEMP);
        error = sdgetdisklabel::<G>(dev, sc, &mut lp, false);
        sc.sc_dk.label_store(&lp);
        drop(lp);
        // SC_DEBUG(link, SDEV_DB3, ("Disklabel loaded\n")).
        !matches!(error, Err(Errno::EIO | Errno::ENXIO))
    };

    if out {
        error = disk_openpart(&sc.sc_dk, part, fmt, true);
        // SC_DEBUG(link, SDEV_DB3, ("open complete\n")).

        // It's OK to fall through because dk_openmask is now non-zero.
    }

    // bad:
    if sc.sc_dk.openmask() == 0 {
        if sc.isset(SDF_DYING) {
            return Err(Errno::ENXIO);
        }
        if link.flags_isset(SDEV_REMOVABLE) {
            let _ = scsi_prevent(
                link,
                i32::from(PR_ALLOW),
                SCSI_SILENT | SCSI_IGNORE_ILLEGAL_REQUEST | SCSI_IGNORE_MEDIA_CHANGE,
            );
        }
        if sc.isset(SDF_DYING) {
            return Err(Errno::ENXIO);
        }
        link.flags_clr(SDEV_OPEN | SDEV_MEDIA_LOADED);
    }

    error
}

/// `sdclose`: closes the device. Only called if we are the last occurrence of an open
/// device. Convenient now but usually a pain.
pub fn sdclose(dev: Dev, flag: i32, fmt: i32) -> Result<(), Errno> {
    let part = diskpart(dev);

    let dv = sdlookup(diskunit(dev)).ok_or(Errno::ENXIO)?;
    let sc = softc_of(&dv);
    if sc.isset(SDF_DYING) {
        return Err(Errno::ENXIO);
    }
    let link = sc.link();

    let _lock = sc.sc_dk.lock_nointr();

    disk_closepart(&sc.sc_dk, part, fmt);

    if (flag & FWRITE != 0 || sc.sc_dk.openmask() == 0) && sc.isset(SDF_DIRTY) {
        let _ = sd_flush(sc, 0);
    }

    if sc.sc_dk.openmask() == 0 {
        if sc.isset(SDF_DYING) {
            return Err(Errno::ENXIO);
        }
        if link.flags_isset(SDEV_REMOVABLE) {
            let _ = scsi_prevent(
                link,
                i32::from(PR_ALLOW),
                SCSI_IGNORE_ILLEGAL_REQUEST | SCSI_IGNORE_NOT_READY | SCSI_SILENT,
            );
        }
        if sc.isset(SDF_DYING) {
            return Err(Errno::ENXIO);
        }
        link.flags_clr(SDEV_OPEN | SDEV_MEDIA_LOADED);

        if link.flags_isset(SDEV_EJECTING) {
            let _ = scsi_start(link, i32::from(SSS_STOP | SSS_LOEJ), 0);
            if sc.isset(SDF_DYING) {
                return Err(Errno::ENXIO);
            }
            link.flags_clr(SDEV_EJECTING);
        }

        let _ = scsi_xsh_del(&sc.sc_xsh);
    }

    // die: the lock's drop is disk_unlock, the handle's device_unref.
    Ok(())
}

/// `sdstrategy`: actually translate the requested transfer into one the physical driver can
/// understand. The transfer is described by a buf and will include only one physical
/// transfer.
pub fn sdstrategy(t: BufRef) {
    let Some(dv) = sdlookup(diskunit(t.buf().dev())) else {
        return sdstrategy_bad(t, Errno::ENXIO);
    };
    let sc = softc_of(&dv);
    if sc.isset(SDF_DYING) {
        return sdstrategy_bad(t, Errno::ENXIO);
    }
    let link = sc.link();

    // SC_DEBUG(link, SDEV_DB2, ("sdstrategy: %ld bytes @ blk %lld\n", ..)).

    // If the device has been made invalid, error out.
    if !link.flags_isset(SDEV_MEDIA_LOADED) {
        let e = if link.flags_isset(SDEV_OPEN) {
            Errno::EIO
        } else {
            Errno::ENODEV
        };
        return sdstrategy_bad(t, e);
    }

    // Validate the request.
    let g = sc.sc_dk.geom(diskpart(t.buf().dev()));
    if !bounds_check_with_label(t.buf(), &g) {
        // done:
        biodone(t);
        return;
    }

    // Place it in the queue of disk activities for this disk.
    bufq_queue(sc.bufq(), t);

    // Tell the device to get going on the transfer if it's not doing anything, otherwise
    // just wait for completion.
    let _ = scsi_xsh_add(sc.sc_xsh.as_pin());
}

/// `sdstrategy`'s `bad:`: the buffer failed with `e` and finished (`biodone` masks the
/// block interrupts itself).
fn sdstrategy_bad(t: BufRef, e: Errno) {
    let b = t.buf();
    b.set_error(Some(e));
    b.set(B_ERROR);
    b.set_resid(usize::try_from(b.bcount()).unwrap_or(0));
    biodone(t);
}

/// `(struct T *)generic`: the CDB in `generic` seen as `T`.
fn cdb_mut<T: AbiPod>(generic: &mut ScsiGeneric) -> &mut T {
    match pod::view_mut(bytes_of_mut(core::slice::from_mut(generic)), 0) {
        Some(cmd) => cmd,
        None => kpanic(format_args!("sd: a CDB longer than struct scsi_generic")),
    }
}

/// `sd_cmd_rw6`: READ (6) or WRITE (6) of `nsecs` sectors at `secno` in `generic`; the
/// CDB's length.
pub fn sd_cmd_rw6(generic: &mut ScsiGeneric, read: bool, secno: u64, nsecs: u32) -> usize {
    let cmd = cdb_mut::<ScsiRw>(generic);
    cmd.opcode = if read { READ_COMMAND } else { WRITE_COMMAND };
    _lto3b(secno as u32, &mut cmd.addr);
    cmd.length = nsecs as u8;
    size_of::<ScsiRw>()
}

/// `sd_cmd_rw10`: READ (10) or WRITE (10).
pub fn sd_cmd_rw10(generic: &mut ScsiGeneric, read: bool, secno: u64, nsecs: u32) -> usize {
    let cmd = cdb_mut::<ScsiRw10>(generic);
    cmd.opcode = if read { READ_10 } else { WRITE_10 };
    _lto4b(secno as u32, &mut cmd.addr);
    _lto2b(nsecs, &mut cmd.length);
    size_of::<ScsiRw10>()
}

/// `sd_cmd_rw12`: READ (12) or WRITE (12).
pub fn sd_cmd_rw12(generic: &mut ScsiGeneric, read: bool, secno: u64, nsecs: u32) -> usize {
    let cmd = cdb_mut::<ScsiRw12>(generic);
    cmd.opcode = if read { READ_12 } else { WRITE_12 };
    _lto4b(secno as u32, &mut cmd.addr);
    _lto4b(nsecs, &mut cmd.length);
    size_of::<ScsiRw12>()
}

/// `sd_cmd_rw16`: READ (16) or WRITE (16).
pub fn sd_cmd_rw16(generic: &mut ScsiGeneric, read: bool, secno: u64, nsecs: u32) -> usize {
    let cmd = cdb_mut::<ScsiRw16>(generic);
    cmd.opcode = if read { READ_16 } else { WRITE_16 };
    _lto8b(secno, &mut cmd.addr);
    _lto4b(nsecs, &mut cmd.length);
    size_of::<ScsiRw16>()
}

/// The CDB `sdstart` builds for `nsecs` sectors at `secno`: READ/WRITE (6) for a SCSI-1
/// device (not ATAPI, not USB) when both fit, (16) for a disk past 2^32 sectors, else (10),
/// or (12) for a count past 16 bits.
fn sd_cmd_rw(
    generic: &mut ScsiGeneric,
    old: bool,
    disksize: u64,
    read: bool,
    secno: u64,
    nsecs: u32,
) -> usize {
    if old && secno & 0x1f_ffff == secno && nsecs & 0xff == nsecs {
        sd_cmd_rw6(generic, read, secno, nsecs)
    } else if disksize > u64::from(u32::MAX) {
        sd_cmd_rw16(generic, read, secno, nsecs)
    } else if u16::try_from(nsecs).is_ok() {
        sd_cmd_rw10(generic, read, secno, nsecs)
    } else {
        sd_cmd_rw12(generic, read, secno, nsecs)
    }
}

/// `sdstart`: the link's transfer handler. It takes the next buffer `sdstrategy` queued
/// and makes the transfer `xs` its command; the completion (`sd_buf_done`) finishes the
/// buffer, and the handler is queued again while buffers wait.
///
/// This routine is also called after other non-queued requests have been made of the scsi
/// driver, to ensure that the queue continues to be drained.
pub fn sdstart(owner: AnyArc, mut xs: XsBox) {
    let sc = sd_owner(&owner);

    if sc.isset(SDF_DYING) {
        scsi_xs_put(xs);
        return;
    }
    let link = sc.link();
    if !link.flags_isset(SDEV_MEDIA_LOADED) {
        bufq_drain(sc.bufq());
        scsi_xs_put(xs);
        return;
    }

    let Some(t) = bufq_dequeue(sc.bufq()) else {
        scsi_xs_put(xs);
        return;
    };
    let b = t.buf();
    let read = b.isset(B_READ);

    xs.flags |= if read { SCSI_DATA_IN } else { SCSI_DATA_OUT };
    xs.timeout = 60000;
    xs.data = XsData::Buf;
    xs.datalen = usize::try_from(b.bcount()).unwrap_or(0);
    xs.done = Done::Call(sd_buf_done);

    let g = sc.sc_dk.geom(diskpart(b.dev()));
    let secno = g.poffset + g.blktosec(b.blkno() as u64);
    let nsecs = howmany(b.bcount() as u64, g.secsize) as u32;

    let old = !link.flags_isset(SDEV_ATAPI | SDEV_UMASS) && sc.ansii_rev() < SCSI_REV_2;
    xs.cmdlen = sd_cmd_rw(&mut xs.cmd, old, sc.params.disksize(), read, secno, nsecs);

    xs.bp = Some(t);
    // The transfer holds the softc until sd_buf_done; this call keeps its own handle for
    // what follows the exec (one counted clone a transfer, named in the Redesign).
    let held = owner.clone();
    xs.owner = Some(owner);
    let sc = sd_owner(&held);
    disk_busy(&sc.sc_dk);
    if !read {
        sc.set(SDF_DIRTY);
    }
    scsi_xs_exec(xs);

    // Move onto the next io.
    if bufq_peek(sc.bufq()) {
        let _ = scsi_xsh_add(sc.sc_xsh.as_pin());
    }
}

/// `howmany(n, secsize)`: `panic(9)` for a label without a sector size, where the C
/// divides by zero.
fn howmany(n: u64, secsize: u32) -> u64 {
    match n.checked_add(u64::from(secsize).saturating_sub(1)) {
        Some(m) if secsize != 0 => m / u64::from(secsize),
        _ => kpanic(format_args!("sdstart: a label without a sector size")),
    }
}

/// What [`sd_buf_done`] does with a transfer once it has read the error.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BufDone {
    /// The buffer is finished (`biodone`).
    Finish,
    /// The command is sent again.
    Retry,
}

/// The buffer of a transfer `sdstart` made.
fn xs_buf(xs: &ScsiXfer) -> &Buf {
    match &xs.bp {
        Some(t) => t.buf(),
        None => kpanic(format_args!("sd_buf_done: a transfer without its buffer")),
    }
}

/// `sd_buf_done`'s `retry:` label: sends the command again while retries are left, else
/// fails the buffer (`default:`).
fn sd_buf_retry(xs: &mut ScsiXfer) -> BufDone {
    let left = xs.retries;
    xs.retries = left.wrapping_sub(1);
    if left != 0 {
        return BufDone::Retry;
    }
    sd_buf_fail(xs);
    BufDone::Finish
}

/// `sd_buf_done`'s `default:`: the buffer failed (`EIO` unless an error was set).
fn sd_buf_fail(xs: &ScsiXfer) {
    let b = xs_buf(xs);
    if b.error().is_none() {
        b.set_error(Some(Errno::EIO));
    }
    b.set(B_ERROR);
    b.set_resid(usize::try_from(b.bcount()).unwrap_or(0));
}

/// The buffer succeeded, with the residual the adapter reported.
fn sd_buf_ok(xs: &ScsiXfer) {
    let b = xs_buf(xs);
    b.set_error(None);
    b.clr(B_ERROR);
    b.set_resid(xs.resid);
}

/// `sd_buf_done`'s switch on `xs->error`: the buffer's result set, and whether the command
/// goes again.
fn sd_buf_verdict(xs: &mut ScsiXfer) -> BufDone {
    match xs.error {
        XS_NOERROR => {
            sd_buf_ok(xs);
            BufDone::Finish
        }

        XS_SENSE | XS_SHORTSENSE => {
            // SC_DEBUG_SENSE(xs).
            match sd_interpret_sense(xs) {
                Ok(()) => {
                    sd_buf_ok(xs);
                    BufDone::Finish
                }
                Err(Errno::ERESTART) => sd_buf_retry(xs),
                Err(e) => {
                    let b = xs_buf(xs);
                    b.set_error(Some(e));
                    b.set(B_ERROR);
                    xs.retries = 0;
                    sd_buf_retry(xs)
                }
            }
        }

        XS_BUSY => {
            if xs.retries != 0 && scsi_delay(xs, 1) != Err(Errno::ERESTART) {
                xs.retries = 0;
            }
            sd_buf_retry(xs)
        }

        XS_TIMEOUT => sd_buf_retry(xs),

        _ => {
            sd_buf_fail(xs);
            BufDone::Finish
        }
    }
}

/// `sd_buf_done`: the transfer `sdstart` made is back: its buffer finished, or the command
/// sent again.
pub fn sd_buf_done(mut xs: XsBox) {
    let Some(owner) = xs.owner.take() else {
        kpanic(format_args!("sd_buf_done: a transfer without its softc"));
    };

    if sd_buf_verdict(&mut xs) == BufDone::Retry {
        xs.owner = Some(owner);
        scsi_xs_exec(xs);
        return;
    }

    let sc = sd_owner(&owner);
    let Some(t) = xs.bp.take() else {
        kpanic(format_args!("sd_buf_done: a transfer without its buffer"));
    };
    let b = t.buf();
    disk_unbusy(
        &sc.sc_dk,
        b.bcount() - xs.resid as i64,
        b.blkno(),
        b.isset(B_READ),
    );

    biodone(t);
    scsi_xs_put(xs);
}

/// `sdminphys`: trims a physio piece to what the device and its adapter move at once.
pub fn sdminphys(bp: &Buf) {
    let Some(dv) = sdlookup(diskunit(bp.dev())) else {
        return; // XXX - right way to fail this?
    };
    let sc = softc_of(&dv);
    if sc.isset(SDF_DYING) {
        return;
    }
    let link = sc.link();

    // If the device is ancient, we want to make sure that the transfer fits into a 6-byte
    // cdb.
    //
    // XXX Note that the SCSI-I spec says that 256-block transfers are allowed in a 6-byte
    // read/write, and are specified by setting the "length" to 0. However, we're
    // conservative here, allowing only 255-block transfers in case an ancient device gets
    // confused by length == 0. A length of 0 in a 10-byte read/write actually means 0
    // blocks.
    if !link.flags_isset(SDEV_ATAPI | SDEV_UMASS) && sc.ansii_rev() < SCSI_REV_2 {
        let max = i64::from(sc.sc_dk.geom(RAW_PART).secsize) * 0xff;
        if bp.bcount() > max {
            bp.set_bcount(max);
        }
    }

    if !link.bus.adapter.dev_minphys(bp, link) {
        minphys(bp);
    }
}

/// `sdread`: a raw read, through physio.
pub fn sdread<G: ProcGlue>(dev: Dev, uio: &mut Uio<'_, G>, _ioflag: i32) -> Result<(), Errno> {
    sd_physio::<G>(dev, B_READ, uio)
}

/// `sdwrite`: a raw write, through physio.
pub fn sdwrite<G: ProcGlue>(dev: Dev, uio: &mut Uio<'_, G>, _ioflag: i32) -> Result<(), Errno> {
    sd_physio::<G>(dev, B_WRITE, uio)
}

/// `physio(sdstrategy, dev, flags, sdminphys, uio)` for the current thread.
fn sd_physio<G: ProcGlue>(dev: Dev, flags: i64, uio: &mut Uio<'_, G>) -> Result<(), Errno> {
    G::with_curproc(|p| {
        let Some(p) = p else {
            kpanic(format_args!("physio: no curproc"));
        };
        physio(&mut sdstrategy, dev, flags, sdminphys, uio, p)
    })
}

/// `*(T *)addr`: the ioctl's argument, `EINVAL` for a request too short (the ioctl
/// layer's `IOCPARM_LEN` copy never is).
fn ioctl_arg<T: AbiPod>(addr: &[u8]) -> Result<T, Errno> {
    pod::at(addr, 0).ok_or(Errno::EINVAL)
}

/// `*(T *)addr = *v`: the ioctl's answer, `EINVAL` for a request too short.
fn ioctl_ret<T: AbiPod>(addr: &mut [u8], v: &T) -> Result<(), Errno> {
    if pod::put(addr, 0, v) {
        Ok(())
    } else {
        Err(Errno::EINVAL)
    }
}

/// `sdioctl`: performs special action on behalf of the user. Knows about the internals of
/// this device.
pub fn sdioctl<G: ProcGlue>(dev: Dev, cmd: u64, addr: &mut [u8], flag: i32) -> Result<(), Errno> {
    let part = diskpart(dev);

    let dv = sdlookup(diskunit(dev)).ok_or(Errno::ENXIO)?;
    let sc = softc_of(&dv);
    if sc.isset(SDF_DYING) {
        return Err(Errno::ENXIO);
    }
    let link = sc.link();

    // SC_DEBUG(link, SDEV_DB2, ("sdioctl 0x%lx\n", cmd)).

    // If the device is not valid, abandon ship.
    if !link.flags_isset(SDEV_MEDIA_LOADED) {
        let raw_ok = matches!(
            cmd,
            DIOCLOCK | DIOCEJECT | SCIOCIDENTIFY | SCIOCCOMMAND | SCIOCDEBUG
        ) && part == RAW_PART;
        if !raw_ok {
            return Err(if link.flags_isset(SDEV_OPEN) {
                Errno::EIO
            } else {
                Errno::ENODEV
            });
        }
    }

    // exit: the handle's drop is device_unref.
    match cmd {
        DIOCRLDINFO => {
            let mut lp = label_alloc(M_TEMP);
            let _ = sdgetdisklabel::<G>(dev, sc, &mut lp, false);
            sc.sc_dk.label_store(&lp);
            Ok(())
        }

        DIOCGPDINFO => {
            let mut lp = label_alloc(M_TEMP);
            let _ = sdgetdisklabel::<G>(dev, sc, &mut lp, true);
            ioctl_ret(addr, &*lp)
        }

        DIOCGDINFO => {
            let mut lp = Disklabel::zeroed();
            sc.sc_dk.label(&mut lp);
            ioctl_ret(addr, &lp)
        }

        DIOCGPART => {
            let pi = Partinfo {
                disklab: sc.sc_dk.label_ptr().addr(),
                part: sc.sc_dk.partition_ptr(part).addr(),
            };
            ioctl_ret(addr, &pi)
        }

        DIOCWDINFO | DIOCSDINFO => {
            if flag & FWRITE == 0 {
                return Err(Errno::EBADF);
            }

            let _lock = sc.sc_dk.lock()?;

            let mut nlp = label_alloc(M_TEMP);
            let arg = addr.get(..DISKLABEL_SIZE).ok_or(Errno::EINVAL)?;
            bytes_of_mut(core::slice::from_mut(&mut *nlp)).copy_from_slice(arg);
            let mut olp = label_alloc(M_TEMP);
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

        DIOCLOCK => {
            let how = if ioctl_arg::<i32>(addr)? != 0 {
                PR_PREVENT
            } else {
                PR_ALLOW
            };
            scsi_prevent(link, i32::from(how), 0)
        }

        MTIOCTOP | DIOCEJECT => {
            if cmd == MTIOCTOP && ioctl_arg::<Mtop>(addr)?.mt_op != MTOFFL {
                return Err(Errno::EIO);
            }
            // FALLTHROUGH
            if !link.flags_isset(SDEV_REMOVABLE) {
                return Err(Errno::ENOTTY);
            }
            link.flags_set(SDEV_EJECTING);
            Ok(())
        }

        DIOCINQ => match scsi_do_ioctl(link, cmd, addr, flag) {
            Err(Errno::ENOTTY) => {
                let mut di: DkInquiry = zeroed();
                sd_ioctl_inquiry(sc, &mut di)?;
                ioctl_ret(addr, &di)
            }
            error => error,
        },

        DIOCSCACHE | DIOCGCACHE => {
            if cmd == DIOCSCACHE && flag & FWRITE == 0 {
                return Err(Errno::EBADF);
            }
            // FALLTHROUGH
            let mut dkc: DkCache = ioctl_arg(addr)?;
            let error = sd_ioctl_cache(sc, cmd, &mut dkc);
            ioctl_ret(addr, &dkc)?;
            error
        }

        DIOCCACHESYNC => {
            if flag & FWRITE == 0 {
                return Err(Errno::EBADF);
            }
            if sc.isset(SDF_DIRTY) || ioctl_arg::<i32>(addr)? != 0 {
                sd_flush(sc, 0)
            } else {
                Ok(())
            }
        }

        _ => {
            if part != RAW_PART {
                return Err(Errno::ENOTTY);
            }
            scsi_do_ioctl(link, cmd, addr, flag)
        }
    }
}

/// `sd_ioctl_inquiry`: `DIOCINQ` when the adapter has no answer: the identification
/// strings of the inquiry data and the unit serial number VPD page.
pub fn sd_ioctl_inquiry(sc: &SdSoftc, di: &mut DkInquiry) -> Result<(), Errno> {
    let mut vpd = ScsiVpdSerial::default();

    if sc.isset(SDF_DYING) {
        return Err(Errno::ENXIO);
    }
    let link = sc.link();

    *di = zeroed();
    let inq = link.inqdata();
    scsi_strvis(&mut di.vendor, &inq.vendor);
    scsi_strvis(&mut di.product, &inq.product);
    scsi_strvis(&mut di.revision, &inq.revision);

    // the serial vpd page is optional
    let page = bytes_of_mut(core::slice::from_mut(&mut vpd));
    if scsi_inquire_vpd(link, page, SI_PG_SERIAL, 0).is_ok() {
        scsi_strvis(&mut di.serial, &vpd.serial);
    } else {
        let n = vpd.serial.len();
        strlcpy(&mut di.serial[..n], b"(unknown)");
    }

    Ok(())
}

/// `sd_ioctl_cache`: `DIOCGCACHE` and `DIOCSCACHE` through the caching mode page, unless
/// the adapter has its own answer.
pub fn sd_ioctl_cache(sc: &SdSoftc, cmd: u64, dkc: &mut DkCache) -> Result<(), Errno> {
    if sc.isset(SDF_DYING) {
        return Err(Errno::ENXIO);
    }
    let link = sc.link();

    if link.flags_isset(SDEV_UMASS) {
        return Err(Errno::EOPNOTSUPP);
    }

    // See if the adapter has special handling.
    match scsi_do_ioctl(link, cmd, bytes_of_mut(core::slice::from_mut(dkc)), 0) {
        Err(Errno::ENOTTY) => {}
        rv => return rv,
    }

    let mut buf = ScsiModeSenseBuf::new();

    if sc.isset(SDF_DYING) {
        return Err(Errno::ENXIO);
    }
    let (mode, big) = scsi_do_mode_sense(
        link,
        i32::from(PAGE_CACHING_MODE),
        &mut buf,
        (size_of::<PageCachingMode>() - 4) as i32,
        autoconf() | SCSI_SILENT,
    )?;
    // The page lies inside the buffer (scsi_mode_sense_page's bound).
    let Some(fl) = mode
        .map(|off| off + offset_of!(PageCachingMode, flags))
        .filter(|&fl| fl < buf.buf.len())
    else {
        return Err(Errno::EIO);
    };

    let flags = buf.buf[fl];
    let wrcache = u32::from(flags & PG_CACHE_FL_WCE != 0);
    let rdcache = u32::from(flags & PG_CACHE_FL_RCD == 0);

    match cmd {
        DIOCGCACHE => {
            dkc.wrcache = wrcache;
            dkc.rdcache = rdcache;
            Ok(())
        }

        DIOCSCACHE => {
            if dkc.wrcache == wrcache && dkc.rdcache == rdcache {
                return Ok(());
            }

            let mut flags = flags;
            if dkc.wrcache != 0 {
                flags |= PG_CACHE_FL_WCE;
            } else {
                flags &= !PG_CACHE_FL_WCE;
            }
            if dkc.rdcache != 0 {
                flags &= !PG_CACHE_FL_RCD;
            } else {
                flags |= PG_CACHE_FL_RCD;
            }
            buf.buf[fl] = flags;

            if sc.isset(SDF_DYING) {
                return Err(Errno::ENXIO);
            }
            let mflags = autoconf() | SCSI_SILENT;
            if big {
                scsi_mode_select_big(link, i32::from(SMS_PF), &mut buf.buf, mflags, 20000)
            } else {
                scsi_mode_select(link, i32::from(SMS_PF), &mut buf.buf, mflags, 20000)
            }
        }

        _ => Ok(()),
    }
}

/// The label code's strategy routine (`sdstrategy`, then `biowait`).
fn label_io(t: BufRef) -> (BufRef, Result<(), Errno>) {
    let Some(r) = t.counted() else {
        kpanic(format_args!("sd: a label buffer outside the cache"));
    };
    sdstrategy(t);
    biowait(r)
}

/// `viscpy(dst, src, len)`: the printable bytes of the field `src`, up to its first NUL,
/// NUL-terminated in `dst` (which has room for `src.len() + 1`); how many were copied.
pub fn viscpy(dst: &mut [u8], src: &[u8]) -> usize {
    let mut n = 0;
    for &c in src.iter().take_while(|&&c| c != 0) {
        if !(0x20..0x80).contains(&c) {
            continue;
        }
        if let Some(d) = dst.get_mut(n) {
            *d = c;
            n += 1;
        }
    }
    if let Some(d) = dst.get_mut(n) {
        *d = 0;
    }
    n
}

/// `strncpy(dst, src, sizeof(dst))`: `src`, then NULs to the end of `dst`.
fn strncpy(dst: &mut [u8], src: &[u8]) {
    let n = src.len().min(dst.len());
    dst[..n].copy_from_slice(&src[..n]);
    dst[n..].fill(0);
}

/// `d_packname`: `"<vendor> <product>"` when it fits, else as much of `<product>` as fits,
/// unterminated.
fn packname(inq: &ScsiInquiryData, out: &mut [u8; 16]) {
    let mut vendor = [0u8; 9];
    let mut product = [0u8; 17];
    let vlen = viscpy(&mut vendor, &inq.vendor);
    let plen = viscpy(&mut product, &inq.product);
    let mut packname = [0u8; 17]; // sizeof(lp->d_packname) + 1
    let mut len = snprintf(
        &mut packname,
        format_args!("{} {}", Str(&vendor[..vlen]), Str(&product[..plen])),
    );
    if len > out.len() {
        len = strlcpy(&mut packname, &product[..plen]).min(out.len());
    }
    // It is safe to use len as the count of characters to copy because packname is
    // sizeof(lp->d_packname)+1, the string in packname is always null terminated and len
    // does not count the terminating null. d_packname is not a null terminated string.
    out[..len].copy_from_slice(&packname[..len]);
}

/// `sdgetdisklabel`: loads the label information on the named device into `lp`.
pub fn sdgetdisklabel<G: ProcGlue>(
    dev: Dev,
    sc: &SdSoftc,
    lp: &mut Disklabel,
    spoofonly: bool,
) -> Result<(), Errno> {
    if sc.isset(SDF_DYING) {
        return Err(Errno::ENXIO);
    }
    let link = sc.link();
    let dp = sc.params.get();

    bytes_of_mut(core::slice::from_mut(lp)).fill(0);

    lp.d_secsize = dp.secsize;
    lp.d_ntracks = dp.heads;
    lp.d_nsectors = dp.sectors;
    lp.d_ncylinders = dp.cyls;
    lp.d_secpercyl = lp.d_ntracks.wrapping_mul(lp.d_nsectors);
    if lp.d_secpercyl == 0 {
        lp.d_secpercyl = 100;
        // As long as it's not 0 - readdisklabel divides by it.
    }

    if link.flags_isset(SDEV_UFI) {
        lp.d_type = DTYPE_FLOPPY;
        strncpy(&mut lp.d_typename, b"USB floppy disk");
    } else {
        lp.d_type = DTYPE_SCSI;
        if sc.device_type() == T_OPTICAL {
            strncpy(&mut lp.d_typename, b"SCSI optical");
        } else {
            strncpy(&mut lp.d_typename, b"SCSI disk");
        }
    }

    // Try to fit '<vendor> <product>' into d_packname. If that doesn't fit then leave out
    // '<vendor> ' and use only as much of '<product>' as does fit.
    packname(&link.inqdata(), &mut lp.d_packname);

    dl_setdsize(lp, dp.disksize);
    lp.d_version = 1;

    lp.d_magic = DISKMAGIC;
    lp.d_magic2 = DISKMAGIC;
    lp.d_checksum = dkcksum(lp);

    // The label sdstrategy checks the reads below against (the module's deviations).
    if sc.sc_dk.openmask() == 0 {
        sd_incore_label(sc, lp);
    }

    // Call the generic disklabel extraction routine.
    let mut io = label_io;
    readdisklabel::<G>(disklabeldev(dev), &mut io, lp, spoofonly)
}

/// The in-core label for the reads of the disk's own: `lp` as `initdisklabel` leaves it.
///
/// Never inlined: its copy is off the stack before the label is read.
#[inline(never)]
fn sd_incore_label(sc: &SdSoftc, lp: &Disklabel) {
    let mut incore = *lp;
    if initdisklabel(&mut incore).is_ok() {
        sc.sc_dk.label_store(&incore);
    }
}

/// `sd_interpret_sense`: checks errors. Lets the generic code handle everything except a
/// few categories of LUN not ready errors on open devices.
pub fn sd_interpret_sense(xs: &mut ScsiXfer) -> Result<(), Errno> {
    let sense = xs.sense;
    let serr = sense.error_code & SSD_ERRCODE;

    // Let the generic code handle everything except a few categories of LUN not ready
    // errors on open devices.
    if !xs.link().flags_isset(SDEV_OPEN)
        || (serr != SSD_ERRCODE_CURRENT && serr != SSD_ERRCODE_DEFERRED)
        || sense.flags & SSD_KEY != SKEY_NOT_READY
        || sense.extra_len < 6
    {
        return scsi_interpret_sense(xs);
    }

    if xs.flags & SCSI_IGNORE_NOT_READY != 0 {
        return Ok(());
    }

    match asc_ascq(&sense) {
        SENSE_NOT_READY_BECOMING_READY => {
            // SC_DEBUG(link, SDEV_DB1, ("becoming ready.\n")).
            scsi_delay(xs, 5)
        }

        SENSE_NOT_READY_INIT_REQUIRED => {
            // SC_DEBUG(link, SDEV_DB1, ("spinning up\n")).
            match scsi_start(
                xs.link(),
                i32::from(SSS_START),
                SCSI_IGNORE_ILLEGAL_REQUEST | SCSI_NOSLEEP,
            ) {
                Ok(()) => Err(Errno::ERESTART),
                // Can't issue the command. Fall back on a delay.
                Err(Errno::ENOMEM) => scsi_delay(xs, 5),
                // SC_DEBUG(link, SDEV_DB1, ("spin up failed (%#x)\n", retval)).
                Err(e) => Err(e),
            }
        }

        _ => scsi_interpret_sense(xs),
    }
}

/// `sdsize`: the size of a swap partition in `DEV_BSIZE` blocks (`d_psize`), -1 for any
/// other partition or a disk that cannot be opened.
pub fn sdsize<G: ProcGlue>(dev: Dev) -> Daddr {
    let Some(dv) = sdlookup(diskunit(dev)) else {
        return -1;
    };
    let sc = softc_of(&dv);
    if sc.isset(SDF_DYING) {
        return -1;
    }

    let part = diskpart(dev);
    if rebooting() {
        return sd_label_size(sc, part);
    }
    let omask = sc.sc_dk.openmask() & (1u64 << part);

    if omask == 0 && sdopen::<G>(dev, 0, S_IFBLK as i32).is_err() {
        return -1;
    }

    if sc.isset(SDF_DYING) {
        return -1;
    }
    let mut size = if sc.link().flags_isset(SDEV_MEDIA_LOADED) {
        sd_label_size(sc, part)
    } else {
        -1
    };
    if omask == 0 && sdclose(dev, 0, S_IFBLK as i32).is_err() {
        size = -1;
    }

    // exit: the handle's drop is device_unref.
    size
}

/// The size in `DEV_BSIZE` blocks that the label in core gives partition `part`, -1 for one that is
/// not swap. It takes no lock.
fn sd_label_size(sc: &SdSoftc, part: u32) -> Daddr {
    let g = sc.sc_dk.geom(part);
    if g.fstype == FS_SWAP {
        g.sectoblk(g.psize) as Daddr
    } else {
        -1
    }
}

/// `sddump`: dumps memory (`size` bytes at the kernel address `va`) into the partition of
/// `dev`, starting at its block `blkno`; polled, as a dump runs.
pub fn sddump(dev: Dev, blkno: Daddr, va: usize, size: usize) -> Result<(), Errno> {
    // Check if recursive dump; if so, punt.
    if SDDOINGADUMP.load(Ordering::Relaxed) {
        return Err(Errno::EFAULT);
    }
    if blkno < 0 {
        return Err(Errno::EINVAL);
    }

    // Mark as active early.
    SDDOINGADUMP.store(true, Ordering::Relaxed);
    // Check for acceptable drive number.
    let rv = i32::try_from(diskunit(dev))
        .ok()
        .and_then(|unit| SD_UNITS.get(unit)) // Decompose unit & partition.
        .ok_or(Errno::ENXIO)
        .and_then(|dv| sddump_write(softc_of(&dv), diskpart(dev), blkno as u64, va, size));
    SDDOINGADUMP.store(false, Ordering::Relaxed);
    rv
}

/// The body of [`sddump`] under its recursion flag.
fn sddump_write(
    sc: &SdSoftc,
    part: u32,
    blkno: u64,
    mut va: usize,
    size: usize,
) -> Result<(), Errno> {
    // XXX Can't check that the media was initialized (SDEV_MEDIA_LOADED), since the media
    // might have been marked `invalid' by successful unmounting of all filesystems.

    // Convert to disk sectors. Request must be a multiple of size.
    let g = sc.sc_dk.geom(part);
    let sectorsize = u64::from(g.secsize);
    if sectorsize == 0 || !(size as u64).is_multiple_of(sectorsize) {
        return Err(Errno::EFAULT);
    }
    if g.blkspersec() == 0 || !blkno.is_multiple_of(g.blkspersec()) {
        return Err(Errno::EFAULT);
    }
    let mut totwrt = size as u64 / sectorsize;
    let mut blkno = g.blktosec(blkno);

    let nsects = g.psize;
    let sectoff = g.poffset;

    // Check transfer bounds against partition size.
    if blkno + totwrt > nsects {
        return Err(Errno::EINVAL);
    }

    // Offset block number to start of partition.
    blkno += sectoff;

    while totwrt > 0 {
        // The most that a WRITE (10) counts.
        let nwrt = totwrt.min(u64::from(u16::MAX)) as u32;
        let len = (u64::from(nwrt) * sectorsize) as usize;

        let Some(mut xs) = scsi_xs_get(sc.link(), SCSI_NOSLEEP | SCSI_DATA_OUT) else {
            return Err(Errno::ENOMEM);
        };

        xs.timeout = 10000;
        xs.data = XsData::Range { addr: va, len };
        xs.datalen = len;

        // By where the transfer goes, not by the capacity: a label that says more sectors than the disk
        // has is the disk's to refuse.
        xs.cmdlen = if blkno + u64::from(nwrt) > u64::from(u32::MAX) {
            sd_cmd_rw16(&mut xs.cmd, false, blkno, nwrt)
        } else {
            sd_cmd_rw10(&mut xs.cmd, false, blkno, nwrt)
        };

        let (xs, rv) = scsi_xs_sync(xs);
        scsi_xs_put(xs);
        if rv.is_err() {
            return Err(Errno::ENXIO);
        }

        // Update block count.
        totwrt -= u64::from(nwrt);
        blkno += u64::from(nwrt);
        va += len;
    }

    Ok(())
}

/// `sd_read_cap_10`: the capacity by READ CAPACITY (10); clears `SDF_THIN`.
pub fn sd_read_cap_10(sc: &SdSoftc, flags: i32) -> Result<(), Errno> {
    let mut rdcap = ScsiReadCapData::default();

    if sc.isset(SDF_DYING) {
        return Err(Errno::EIO);
    }

    scsi_read_cap_10(sc.link(), &mut rdcap, flags)?;
    let last = _4btol(&rdcap.addr);
    if last == 0 {
        return Err(Errno::EIO);
    }
    sc.params
        .set_capacity(u64::from(last) + 1, _4btol(&rdcap.length));
    sc.clr(SDF_THIN);
    Ok(())
}

/// `sd_read_cap_16`: the capacity by READ CAPACITY (16); `SDF_THIN` as the device says.
pub fn sd_read_cap_16(sc: &SdSoftc, flags: i32) -> Result<(), Errno> {
    let mut rdcap = ScsiReadCapData16::default();

    if sc.isset(SDF_DYING) {
        return Err(Errno::EIO);
    }

    scsi_read_cap_16(sc.link(), &mut rdcap, flags)?;
    let last = _8btol(&rdcap.addr);
    if last == 0 {
        return Err(Errno::EIO);
    }
    sc.params
        .set_capacity(last.wrapping_add(1), _4btol(&rdcap.length));
    if _2btol(&rdcap.lowest_aligned) & u32::from(READ_CAP_16_TPE) != 0 {
        sc.set(SDF_THIN);
    } else {
        sc.clr(SDF_THIN);
    }
    Ok(())
}

/// `sd_read_cap`: the capacity by the READ CAPACITY the device's version calls for.
pub fn sd_read_cap(sc: &SdSoftc, flags: i32) -> Result<(), Errno> {
    let flags = flags & !SCSI_IGNORE_ILLEGAL_REQUEST;

    // post-SPC2 (i.e. post-SCSI-3) devices can start with 16 byte read capacity commands.
    // Older devices start with the 10 byte version and move up to the 16 byte version if the
    // device says it has more sectors than can be reported via the 10 byte read capacity.
    if sc.ansii_rev() > SCSI_REV_SPC2 {
        sd_read_cap_16(sc, flags).or_else(|_| sd_read_cap_10(sc, flags))
    } else {
        let rv = sd_read_cap_10(sc, flags);
        if rv.is_ok() && sc.params.disksize() == 0x1_0000_0000 {
            sd_read_cap_16(sc, flags)
        } else {
            rv
        }
    }
}

/// `PR_NOWAIT` or `PR_WAITOK` as the command's flags say, for `malloc(9)`.
fn mflags(flags: i32) -> i32 {
    if flags & SCSI_NOSLEEP != 0 {
        M_NOWAIT
    } else {
        M_WAITOK
    }
}

/// `sd_thin_pages`: whether the device lists both the block limits and the thin
/// provisioning VPD pages.
pub fn sd_thin_pages(sc: &SdSoftc, flags: i32) -> Result<(), Errno> {
    let mut hdr = ScsiVpdHdr::default();

    if sc.isset(SDF_DYING) {
        return Err(Errno::ENXIO);
    }
    scsi_inquire_vpd(
        sc.link(),
        bytes_of_mut(core::slice::from_mut(&mut hdr)),
        SI_PG_SUPPORTED,
        flags,
    )?;

    let len = _2btol(&hdr.page_length) as usize;

    let hlen = size_of::<ScsiVpdHdr>();
    let Some(mut pg) = MArray::new(M_TEMP, mflags(flags), hlen + len, |_| 0u8) else {
        return Err(Errno::ENOMEM);
    };

    if sc.isset(SDF_DYING) {
        return Err(Errno::ENXIO);
    }
    scsi_inquire_vpd(sc.link(), &mut pg, SI_PG_SUPPORTED, flags)?;

    // An empty list reads the zero the C's zeroed allocation holds past it.
    let pages = pg.get(hlen..).unwrap_or(&[]);
    if pages.first().copied().unwrap_or(0) != SI_PG_SUPPORTED {
        return Err(Errno::EIO);
    }

    let score = pages
        .iter()
        .skip(1)
        .filter(|&&p| p == SI_PG_DISK_LIMITS || p == SI_PG_DISK_THIN)
        .count();

    if score < 2 {
        return Err(Errno::EOPNOTSUPP);
    }
    Ok(())
}

/// `sd_vpd_block_limits`: the unmap limits of the block limits VPD page.
pub fn sd_vpd_block_limits(sc: &SdSoftc, flags: i32) -> Result<(), Errno> {
    let mut pg = ScsiVpdDiskLimits::default();

    if sc.isset(SDF_DYING) {
        return Err(Errno::ENXIO);
    }
    scsi_inquire_vpd(
        sc.link(),
        bytes_of_mut(core::slice::from_mut(&mut pg)),
        SI_PG_DISK_LIMITS,
        flags,
    )?;

    if _2btol(&pg.hdr.page_length) == u32::from(SI_PG_DISK_LIMITS_LEN_THIN) {
        sc.params
            .unmap_sectors
            .store(_4btol(&pg.max_unmap_lba_count), Ordering::Relaxed);
        sc.params
            .unmap_descs
            .store(_4btol(&pg.max_unmap_desc_count), Ordering::Relaxed);
        Ok(())
    } else {
        Err(Errno::EOPNOTSUPP)
    }
}

/// `sd_vpd_thin`: the thin provisioning VPD page (read; its delete method is `notyet`).
pub fn sd_vpd_thin(sc: &SdSoftc, flags: i32) -> Result<(), Errno> {
    let mut pg = ScsiVpdDiskThin::default();

    if sc.isset(SDF_DYING) {
        return Err(Errno::ENXIO);
    }
    scsi_inquire_vpd(
        sc.link(),
        bytes_of_mut(core::slice::from_mut(&mut pg)),
        SI_PG_DISK_THIN,
        flags,
    )?;

    // notyet: VPD_DISK_THIN_TPU chooses sd_unmap, VPD_DISK_THIN_TPWS sd_write_same_16 (and
    // one unmap descriptor), anything else EOPNOTSUPP.
    Ok(())
}

/// `sd_thin_params`: the thin provisioning pages, limits and method.
pub fn sd_thin_params(sc: &SdSoftc, flags: i32) -> Result<(), Errno> {
    sd_thin_pages(sc, flags)?;
    sd_vpd_block_limits(sc, flags)?;
    sd_vpd_thin(sc, flags)
}

/// The mode page `T` at `off` in `buf`, zeros past the buffer's end (a device may leave off
/// the last bytes of a geometry page: what is missing reads as zero).
fn mode_page<T: AbiPod>(buf: &ScsiModeSenseBuf, off: usize) -> T {
    let mut page: T = zeroed();
    let src = buf.buf.get(off..).unwrap_or(&[]);
    let dst = bytes_of_mut(core::slice::from_mut(&mut page));
    let n = dst.len().min(src.len());
    dst[..n].copy_from_slice(&src[..n]);
    page
}

/// `sd_get_parms`: fills out the disk parameter structure; `Err` when it cannot be
/// completed. The caller is responsible for clearing the `SDEV_MEDIA_LOADED` flag if the
/// structure cannot be completed.
pub fn sd_get_parms(sc: &SdSoftc, flags: i32) -> Result<(), Errno> {
    let link = sc.link();

    sd_read_cap(sc, flags).map_err(|_| Errno::EIO)?;

    if sc.isset(SDF_THIN) && sd_thin_params(sc, flags).is_err() {
        // we don't know the unmap limits, so we can't use this shizz
        sc.clr(SDF_THIN);
    }

    // Work on a copy of the values initialized by sd_read_cap() and sd_thin_params().
    let mut dp = sc.params.get();

    let mut buf = ScsiModeSenseBuf::new();
    let silent = flags | SCSI_SILENT;

    'validate: {
        if sc.isset(SDF_DYING) {
            return Err(Errno::EIO);
        }

        // Ask for page 0 (vendor specific) mode sense data to find READONLY info. The only
        // thing USB devices will ask for.
        //
        // page0 == NULL is a valid situation.
        let page0 = scsi_do_mode_sense(link, 0, &mut buf, 1, silent);
        if sc.isset(SDF_DYING) {
            return Err(Errno::EIO);
        }
        // The C's `big` is the last call's out parameter.
        let mut big = false;
        if let Ok((_, b)) = page0 {
            big = b;
            let dev_spec = if big {
                buf.hdr_big().dev_spec
            } else {
                buf.hdr().dev_spec
            };
            if dev_spec & SMH_DSP_WRITE_PROT != 0 {
                link.flags_set(SDEV_READONLY);
            } else {
                link.flags_clr(SDEV_READONLY);
            }
        }

        // Many UMASS devices choke when asked about their geometry. Most don't have a
        // meaningful geometry anyway, so just fake it if sd_read_cap() worked.
        if link.flags_isset(SDEV_UMASS) && dp.disksize > 0 {
            break 'validate;
        }

        match sc.device_type() {
            T_OPTICAL => {
                // No more information needed or available.
            }

            T_RDIRECT => {
                // T_RDIRECT supports only PAGE_REDUCED_GEOMETRY (6).
                if let Ok((reduced, big)) = scsi_do_mode_sense(
                    link,
                    i32::from(PAGE_REDUCED_GEOMETRY),
                    &mut buf,
                    size_of::<PageReducedGeometry>() as i32,
                    silent,
                ) {
                    scsi_parse_blkdesc(link, &buf, big, None, None, Some(&mut dp.secsize));
                    if let Some(off) = reduced {
                        let reduced: PageReducedGeometry = mode_page(&buf, off);
                        if dp.disksize == 0 {
                            dp.disksize = _5btol(&reduced.sectors);
                        }
                        if dp.secsize == 0 {
                            dp.secsize = _2btol(&reduced.bytes_s);
                        }
                    }
                }
            }

            _ => {
                // NOTE: Some devices leave off the last four bytes of PAGE_RIGID_GEOMETRY
                // and PAGE_FLEX_GEOMETRY mode sense pages. The only information in those
                // four bytes is RPM information so accept the page. The extra bytes will be
                // zero and RPM will end up with the default value of 3600.
                let mut err = Ok((None, big));
                if !link.flags_isset(SDEV_ATAPI) || !link.flags_isset(SDEV_REMOVABLE) {
                    err = scsi_do_mode_sense(
                        link,
                        i32::from(PAGE_RIGID_GEOMETRY),
                        &mut buf,
                        (size_of::<PageRigidGeometry>() - 4) as i32,
                        silent,
                    );
                }
                if let Ok((rigid, big)) = err {
                    scsi_parse_blkdesc(link, &buf, big, None, None, Some(&mut dp.secsize));
                    if let Some(off) = rigid {
                        let rigid: PageRigidGeometry = mode_page(&buf, off);
                        dp.heads = u32::from(rigid.nheads);
                        dp.cyls = _3btol(&rigid.ncyl);
                        let hc = dp.heads.wrapping_mul(dp.cyls);
                        if hc > 0 {
                            dp.sectors = (dp.disksize / u64::from(hc)) as u32;
                        }
                    }
                } else {
                    if sc.isset(SDF_DYING) {
                        return Err(Errno::EIO);
                    }
                    if let Ok((flex, big)) = scsi_do_mode_sense(
                        link,
                        i32::from(PAGE_FLEX_GEOMETRY),
                        &mut buf,
                        (size_of::<PageFlexGeometry>() - 4) as i32,
                        silent,
                    ) {
                        scsi_parse_blkdesc(link, &buf, big, None, None, Some(&mut dp.secsize));
                        if let Some(off) = flex {
                            let flex: PageFlexGeometry = mode_page(&buf, off);
                            dp.sectors = u32::from(flex.ph_sec_tr);
                            dp.heads = u32::from(flex.nheads);
                            dp.cyls = _2btol(&flex.ncyl);
                            if dp.secsize == 0 {
                                dp.secsize = _2btol(&flex.bytes_s);
                            }
                            if dp.disksize == 0 {
                                dp.disksize = u64::from(dp.cyls)
                                    * u64::from(dp.heads)
                                    * u64::from(dp.sectors);
                            }
                        }
                    }
                }
            }
        }
    }

    // validate:
    sd_validate_parms(&mut dp)?;
    sc.params.set(&dp);
    Ok(())
}

/// `sd_get_parms`' `validate:`: a disk with sectors, a sector size that is a power of two
/// between 512 and 64k (0 is `DEV_BSIZE`), and a geometry for whatever is still unknown.
fn sd_validate_parms(dp: &mut DiskParms) -> Result<(), Errno> {
    if dp.disksize == 0 {
        return Err(Errno::EIO);
    }

    // Restrict secsize values to powers of two between 512 and 64k.
    match dp.secsize {
        0 => dp.secsize = DEV_BSIZE as u32,
        // 0x200 == 512, == DEV_BSIZE on all architectures.
        0x200 | 0x400 | 0x800 | 0x1000 | 0x2000 | 0x4000 | 0x8000 | 0x10000 => {}
        _ => {
            // SC_DEBUG(sc->sc_link, SDEV_DB1, ("sd_get_parms: bad secsize: %#x\n", ..)).
            return Err(Errno::EIO);
        }
    }

    // XXX THINK ABOUT THIS!! Using values such that sectors * heads * cyls is <= disk_size
    // can lead to wasted space. We need a more careful calculation/validation to make
    // everything work out optimally.
    if dp.disksize > 0xffff_ffff && dp.heads.wrapping_mul(dp.sectors) < 0xffff {
        dp.heads = 511;
        dp.sectors = 255;
        dp.cyls = 0;
    }

    // Use standard geometry values for anything we still don't know.
    if dp.heads == 0 {
        dp.heads = 255;
    }
    if dp.sectors == 0 {
        dp.sectors = 63;
    }
    if dp.cyls == 0 {
        // Both are non-zero here, so is their product.
        dp.cyls = (dp.disksize / (u64::from(dp.heads) * u64::from(dp.sectors))) as u32;
        if dp.cyls == 0 {
            // Put everything into one cylinder.
            dp.heads = 1;
            dp.cyls = 1;
            dp.sectors = dp.disksize as u32;
        }
    }

    // SCSIDEBUG (not configured): disksize against cyls * heads * sectors.
    Ok(())
}

/// `sd_flush`: SYNCHRONIZE CACHE of the whole disk; clears `SDF_DIRTY` when it worked.
pub fn sd_flush(sc: &SdSoftc, flags: i32) -> Result<(), Errno> {
    if sc.isset(SDF_DYING) {
        return Err(Errno::ENXIO);
    }
    let link = sc.link();

    if link.quirks() & SDEV_NOSYNCCACHE != 0 {
        return Ok(());
    }

    // Issue a SYNCHRONIZE CACHE. Address 0, length 0 means "all remaining blocks starting at
    // address 0". Ignore ILLEGAL REQUEST in the event that the command is not supported by
    // the device.
    let Some(mut xs) = scsi_xs_get(link, flags | SCSI_IGNORE_ILLEGAL_REQUEST) else {
        // SC_DEBUG(link, SDEV_DB1, ("cache sync failed to get xs\n")).
        return Err(Errno::EIO);
    };

    xs.cmd_mut::<ScsiSynchronizeCache>().opcode = SYNCHRONIZE_CACHE;
    xs.cmdlen = size_of::<ScsiSynchronizeCache>();
    xs.timeout = 100000;

    let (xs, error) = scsi_xs_sync(xs);

    scsi_xs_put(xs);

    if error.is_ok() {
        sc.clr(SDF_DIRTY);
    }
    // else SC_DEBUG(link, SDEV_DB1, ("cache sync failed\n")).

    error
}

impl<G: ProcGlue> Driver for SdDriver<G> {
    const NAME: &'static [u8] = b"sd";
    const CLASS: Devclass = DV_DISK;
    const MODE: i32 = CD_COCOVM;
    type Bus = Scsibus;
    type Softc = SdSoftc;

    fn units() -> &'static UnitTable {
        &SD_UNITS
    }

    fn softc(id: &Ident<'_>) -> SdSoftc {
        SdSoftc::new(id.xname)
    }

    fn probe(_parent: Option<&DevRef>, _m: &Match, sa: &ScsiAttachArgs) -> i32 {
        sdmatch(sa)
    }

    fn attach(_parent: Option<&DevRef>, dev: &DevRef, sc: &SdSoftc, sa: &ScsiAttachArgs) {
        sdattach::<G>(dev, sc, sa);
    }

    fn detach(dev: &DevRef, sc: &SdSoftc, _flags: i32) -> Result<(), Errno> {
        sddetach::<G>(dev, sc)
    }

    fn activate(_dev: &DevRef, sc: &SdSoftc, act: i32) -> Option<Result<(), Errno>> {
        Some(sdactivate(sc, act))
    }
}

impl<G: ProcGlue> CharDevice<G> for SdDev<G> {
    fn open(&self, dev: Dev, oflags: i32, devtype: i32, _p: &Thread<G>) -> Result<(), Errno> {
        sdopen::<G>(dev, oflags, devtype)
    }

    fn close(
        &self,
        dev: Dev,
        fflag: i32,
        devtype: i32,
        _p: Option<&Thread<G>>,
    ) -> Result<(), Errno> {
        sdclose(dev, fflag, devtype)
    }

    fn read(&self, dev: Dev, uio: &mut Uio<'_, G>, ioflag: i32) -> Result<(), Errno> {
        sdread::<G>(dev, uio, ioflag)
    }

    fn write(&self, dev: Dev, uio: &mut Uio<'_, G>, ioflag: i32) -> Result<(), Errno> {
        sdwrite::<G>(dev, uio, ioflag)
    }

    fn ioctl(
        &self,
        dev: Dev,
        cmd: u64,
        data: &mut [u8],
        fflag: i32,
        _p: &Thread<G>,
    ) -> Result<(), Errno> {
        sdioctl::<G>(dev, cmd, data, fflag)
    }

    fn kind(&self) -> DevKind {
        DevKind::Disk
    }
}

impl<G: ProcGlue> BlockDevice<G> for SdDev<G> {
    fn open(&self, dev: Dev, oflags: i32, devtype: i32, _p: &Thread<G>) -> Result<(), Errno> {
        sdopen::<G>(dev, oflags, devtype)
    }

    fn close(
        &self,
        dev: Dev,
        fflag: i32,
        devtype: i32,
        _p: Option<&Thread<G>>,
    ) -> Result<(), Errno> {
        sdclose(dev, fflag, devtype)
    }

    fn strategy(&self, bp: IoBuf) {
        sdstrategy(bp.into_owned());
    }

    fn ioctl(
        &self,
        dev: Dev,
        cmd: u64,
        data: &mut [u8],
        fflag: i32,
        _p: &Thread<G>,
    ) -> Result<(), Errno> {
        sdioctl::<G>(dev, cmd, data, fflag)
    }

    fn dump(&self, dev: Dev, blkno: Daddr, va: usize, size: usize) -> Result<(), Errno> {
        sddump(dev, blkno, va, size)
    }

    fn psize(&self, dev: Dev) -> Daddr {
        sdsize::<G>(dev)
    }

    fn kind(&self) -> DevKind {
        DevKind::Disk
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // Host tests for sd(4): the inquiry strings of the label (`viscpy`, `d_packname`), the
    // READ/WRITE CDBs and their choice, the geometry's validation (a table), and over a fake
    // adapter the capacity (10 and 16), the mode pages of `sd_get_parms`, the cache flush,
    // the cache ioctls, the thin provisioning pages, the sense of a not-ready disk, and a
    // buffer through `sdstart` and `sd_buf_done` (read and write, a retry, a failure, no
    // media).
    use super::*;
    use crate::dev::scsi::scsi_all::{INQUIRY, MODE_SELECT, MODE_SENSE, START_STOP, ScsiSenseData};
    use crate::dev::scsi::scsi_base::{
        scsi_copy_internal_data, scsi_done, scsi_init, scsi_iopool_init,
    };
    use crate::dev::scsi::scsi_disk::{READ_CAPACITY, READ_CAPACITY_16};
    use crate::dev::scsi::scsiconf::{
        BusShared, SCSI_RETRIES, SDEV_NO_ADAPTER_TARGET, ScsiAdapter, ScsiLink, XS_DRIVER_STUFFUP,
    };
    use crate::fs::buf::B_DONE;
    use alloc::boxed::Box;
    use alloc::vec::Vec;
    use hal::mem::malloc::MArc;
    use hal::user::bytes_of;
    use std::collections::VecDeque;
    use std::sync::Mutex;
    use std::vec;

    /// A command the fake adapter was given.
    #[derive(Clone, Debug)]
    struct Cmd {
        cdb: Vec<u8>,
        flags: i32,
        datalen: usize,
        out: Vec<u8>,
    }

    /// One scripted answer.
    #[derive(Default)]
    struct Reply {
        error: i32,
        sense: ScsiSenseData,
        data: Vec<u8>,
        resid: usize,
    }

    /// The fake adapter's script and record.
    #[derive(Default)]
    struct FakeState {
        cmds: Mutex<Vec<Cmd>>,
        replies: Mutex<VecDeque<Reply>>,
    }

    impl FakeState {
        fn reply(&self, r: Reply) {
            self.replies.lock().expect("replies").push_back(r);
        }

        fn error(&self, error: i32) {
            self.reply(Reply {
                error,
                ..Reply::default()
            });
        }

        fn data(&self, data: &[u8]) {
            self.reply(Reply {
                data: data.to_vec(),
                ..Reply::default()
            });
        }

        fn cmds(&self) -> Vec<Cmd> {
            self.cmds.lock().expect("cmds").clone()
        }

        fn opcodes(&self) -> Vec<u8> {
            self.cmds().iter().map(|c| c.cdb[0]).collect()
        }
    }

    /// An adapter that completes every command at once, from its script (an empty script
    /// answers `XS_NOERROR` with no data).
    struct FakeAdapter(MArc<FakeState>);

    impl ScsiAdapter for FakeAdapter {
        fn scsi_cmd(&self, mut xs: XsBox) {
            let s = &*self.0;
            let cdb = bytes_of(core::slice::from_ref(&xs.cmd))[..xs.cmdlen].to_vec();
            s.cmds.lock().expect("cmds").push(Cmd {
                cdb,
                flags: xs.flags,
                datalen: xs.datalen,
                out: xs.data_bytes().map(<[u8]>::to_vec).unwrap_or_default(),
            });
            let r = s
                .replies
                .lock()
                .expect("replies")
                .pop_front()
                .unwrap_or_default();
            xs.error = r.error;
            xs.sense = r.sense;
            if r.data.is_empty() {
                xs.resid = r.resid;
            } else {
                scsi_copy_internal_data(&mut xs, &r.data);
            }
            scsi_done(xs);
        }
    }

    /// A link on a fake adapter called `xname`.
    fn fake_link(xname: &[u8]) -> (MArc<FakeState>, LinkRef) {
        crate::testutil::install();
        scsi_init();
        let st = MArc::new(M_DEVBUF, M_WAITOK, FakeState::default()).expect("state");
        let mut adapter_xname = [0u8; 16];
        adapter_xname[..xname.len()].copy_from_slice(xname);
        let bus = BusShared {
            adapter: Box::new(FakeAdapter(st.clone())),
            pool: None,
            adapter_xname,
            quirks: 0,
            flags: 0,
            openings: 4,
            buswidth: 8,
            adapter_target: SDEV_NO_ADAPTER_TARGET,
            luns: 8,
            bus_unit: 0,
        };
        let bus = MArc::new(M_DEVBUF, M_WAITOK, bus).expect("bus");
        let link = LinkRef::new(ScsiLink::new(bus, 1, 0), M_WAITOK).expect("link");
        assert!(link.set_pool(scsi_iopool_init(None, M_WAITOK).expect("pool")));
        (st, link)
    }

    /// An sd softc called `xname` on a fake adapter, as `sdattach` leaves it before its
    /// commands (the link and its inquiry's version and type noted, the media loaded, the
    /// queue made, the transfer handler set), as a handler's owner.
    fn fake_sd(xname: &[u8], rev: u8, dtype: u8) -> (MArc<FakeState>, AnyArc) {
        let (st, link) = fake_link(xname);
        let sc = MArc::new(M_DEVBUF, M_WAITOK, SdSoftc::new(xname)).expect("softc");
        assert!(sc.sc_link.set(link.clone()).is_ok());
        sc.inq_rev.store(rev, Ordering::Relaxed);
        sc.inq_type.store(dtype, Ordering::Relaxed);
        link.set_interpret_sense(sd_interpret_sense);
        link.flags_set(SDEV_MEDIA_LOADED);
        assert!(sc.sc_bufq.set(bufq_init(BUFQ_FIFO)).is_ok());
        let owner = MArc::erase(sc);
        scsi_xsh_set(&sd_owner(&owner).sc_xsh, &link, sdstart, owner.clone());
        (st, owner)
    }

    fn sense(skey: u8, asc_ascq: u16) -> ScsiSenseData {
        let mut s = ScsiSenseData::new();
        s.error_code = SSD_ERRCODE_CURRENT;
        s.flags = skey;
        s.extra_len = 10;
        s.add_sense_code = (asc_ascq >> 8) as u8;
        s.add_sense_code_qual = asc_ascq as u8;
        s
    }

    /// A MODE SENSE (6) reply: the header (no block descriptor, `dev_spec`), then `page`.
    fn mode6(dev_spec: u8, page: &[u8]) -> Vec<u8> {
        let mut v = vec![(3 + page.len()) as u8, 0, dev_spec, 0];
        v.extend_from_slice(page);
        v
    }

    /// READ CAPACITY (10)'s reply: the last block and the block length.
    fn cap10(last: u32, len: u32) -> Vec<u8> {
        let mut v = vec![0u8; 8];
        v[..4].copy_from_slice(&last.to_be_bytes());
        v[4..].copy_from_slice(&len.to_be_bytes());
        v
    }

    #[test]
    fn viscpy_skips_the_unprintable_and_stops_at_nul_or_the_field_end() {
        // (source field, what lands in dst before its NUL)
        let table: &[(&[u8], &[u8])] = &[
            (b"QEMU    ", b"QEMU    "),
            (b"AB\x01C\x7fD\x80E", b"ABC\x7fDE"),
            (b"AB\0CD", b"AB"),
            (b"", b""),
            (b"\x1f\xff", b""),
        ];
        for &(src, want) in table {
            let mut dst = [0xaau8; 9];
            let n = viscpy(&mut dst, src);
            assert_eq!(&dst[..n], want, "{src:?}");
            assert_eq!(dst[n], 0, "terminated");
        }
        // A destination shorter than the field: as much as fits, terminated only when there
        // is room left.
        let mut dst = [0xaau8; 4];
        assert_eq!(viscpy(&mut dst, b"ABCDEFG"), 4);
        assert_eq!(&dst, b"ABCD");
    }

    #[test]
    fn the_packname_is_vendor_and_product_or_the_product_alone() {
        let mut inq: ScsiInquiryData = zeroed();
        inq.vendor[..2].copy_from_slice(b"AB");
        inq.product[..2].copy_from_slice(b"CD");
        let mut out = [0u8; 16];
        packname(&inq, &mut out);
        assert_eq!(&out, b"AB CD\0\0\0\0\0\0\0\0\0\0\0");

        // "QEMU     QEMU HARDDISK   " does not fit: the product alone, unterminated.
        inq.vendor = *b"QEMU    ";
        inq.product = *b"QEMU HARDDISK   ";
        let mut out = [0xaau8; 16];
        packname(&inq, &mut out);
        assert_eq!(&out, b"QEMU HARDDISK   ");
    }

    #[test]
    fn the_read_and_write_cdbs() {
        let cdb = |g: &ScsiGeneric, n: usize| bytes_of(core::slice::from_ref(g))[..n].to_vec();

        let mut g = ScsiGeneric::default();
        assert_eq!(sd_cmd_rw6(&mut g, true, 0x12_3456, 0x80), 6);
        assert_eq!(cdb(&g, 6), [0x08, 0x12, 0x34, 0x56, 0x80, 0]);

        let mut g = ScsiGeneric::default();
        assert_eq!(sd_cmd_rw10(&mut g, false, 0x0102_0304, 0x0506), 10);
        assert_eq!(cdb(&g, 10), [0x2a, 0, 1, 2, 3, 4, 0, 5, 6, 0]);

        let mut g = ScsiGeneric::default();
        assert_eq!(sd_cmd_rw12(&mut g, true, 0x0102_0304, 0x0001_0000), 12);
        assert_eq!(cdb(&g, 12), [0xa8, 0, 1, 2, 3, 4, 0, 1, 0, 0, 0, 0]);

        let mut g = ScsiGeneric::default();
        assert_eq!(sd_cmd_rw16(&mut g, false, 0x0102_0304_0506_0708, 9), 16);
        assert_eq!(
            cdb(&g, 16),
            [0x8a, 0, 1, 2, 3, 4, 5, 6, 7, 8, 0, 0, 0, 9, 0, 0]
        );
    }

    #[test]
    fn sdstart_chooses_the_cdb_by_device_disk_and_count() {
        // (a SCSI-1 device, disksize, secno, nsecs, opcode)
        let big = 1u64 << 33;
        let table: &[(bool, u64, u64, u32, u8)] = &[
            (true, 1000, 0x1f_ffff, 0xff, READ_COMMAND),
            (true, 1000, 0x20_0000, 0xff, READ_10),
            (true, 1000, 0, 0x100, READ_10),
            (false, 1000, 0, 1, READ_10),
            (false, 1000, 0, 0xffff, READ_10),
            (false, 1000, 0, 0x1_0000, READ_12),
            (false, big, 0, 1, READ_16),
            (true, big, 1, 1, READ_COMMAND),
        ];
        for &(old, disksize, secno, nsecs, op) in table {
            let mut g = ScsiGeneric::default();
            let _ = sd_cmd_rw(&mut g, old, disksize, true, secno, nsecs);
            assert_eq!(g.opcode, op, "{old} {disksize} {secno} {nsecs}");
        }
    }

    #[test]
    fn the_geometry_is_validated_and_completed() {
        let dp = |disksize, secsize, heads, cyls, sectors| DiskParms {
            heads,
            cyls,
            sectors,
            secsize,
            disksize,
            ..DiskParms::default()
        };
        let big = 1u64 << 33;
        // (given, what the validation leaves, or None for EIO)
        let table: &[(DiskParms, Option<DiskParms>)] = &[
            (dp(0, 512, 0, 0, 0), None),
            (dp(100, 520, 0, 0, 0), None),
            (dp(100, 0x2_0000, 0, 0, 0), None),
            (dp(1 << 20, 0, 0, 0, 0), Some(dp(1 << 20, 512, 255, 65, 63))),
            (
                dp(1 << 20, 4096, 16, 0, 0),
                Some(dp(1 << 20, 4096, 16, 1040, 63)),
            ),
            (dp(1 << 20, 512, 4, 10, 8), Some(dp(1 << 20, 512, 4, 10, 8))),
            (dp(100, 512, 0, 0, 0), Some(dp(100, 512, 1, 1, 100))),
            (
                dp(big, 512, 0, 0, 0),
                Some(dp(big, 512, 511, (big / (511 * 255)) as u32, 255)),
            ),
            (
                dp(big, 512, 256, 0, 256),
                Some(dp(big, 512, 256, (big / (256 * 256)) as u32, 256)),
            ),
        ];
        for (given, want) in table {
            let mut d = *given;
            match want {
                None => assert_eq!(sd_validate_parms(&mut d), Err(Errno::EIO), "{given:?}"),
                Some(w) => {
                    assert_eq!(sd_validate_parms(&mut d), Ok(()), "{given:?}");
                    assert_eq!(d, *w, "{given:?}");
                }
            }
        }
    }

    #[test]
    fn read_capacity_10_and_16() {
        let (st, owner) = fake_sd(b"sdc0", SCSI_REV_2, T_DIRECT);
        let sc = sd_owner(&owner);

        st.data(&cap10(0xfff, 512));
        assert_eq!(sd_read_cap(sc, 0), Ok(()));
        assert_eq!((sc.params.disksize(), sc.params().secsize), (0x1000, 512));
        assert_eq!(st.opcodes(), [READ_CAPACITY]);

        // A last block of 0 is no disk.
        st.data(&[0; 8]);
        assert_eq!(sd_read_cap_10(sc, 0), Err(Errno::EIO));

        // 2^32 sectors by READ CAPACITY (10): asked again by (16), which says thin.
        st.data(&cap10(u32::MAX, 4096));
        let mut d16 = vec![0u8; size_of::<ScsiReadCapData16>()];
        d16[..8].copy_from_slice(&(1u64 << 32).to_be_bytes());
        d16[8..12].copy_from_slice(&4096u32.to_be_bytes());
        d16[14..16].copy_from_slice(&READ_CAP_16_TPE.to_be_bytes());
        st.data(&d16);
        assert_eq!(sd_read_cap(sc, 0), Ok(()));
        assert_eq!(
            (sc.params.disksize(), sc.params().secsize),
            ((1 << 32) + 1, 4096)
        );
        assert!(sc.isset(SDF_THIN));
        assert_eq!(st.opcodes()[2..], [READ_CAPACITY, READ_CAPACITY_16]);

        // A post-SPC2 device starts with (16); its failure falls back on (10), which clears
        // the thin flag.
        sc.inq_rev.store(SCSI_REV_SPC2 + 1, Ordering::Relaxed);
        st.error(XS_DRIVER_STUFFUP);
        st.data(&cap10(0xfff, 512));
        assert_eq!(sd_read_cap(sc, 0), Ok(()));
        assert_eq!(sc.params.disksize(), 0x1000);
        assert!(!sc.isset(SDF_THIN));
        let ops = st.opcodes();
        assert_eq!(ops[ops.len() - 2..], [READ_CAPACITY_16, READ_CAPACITY]);
    }

    #[test]
    fn get_parms_reads_page_0_and_the_rigid_geometry() {
        let (st, owner) = fake_sd(b"sdp0", 0, T_DIRECT);
        let sc = sd_owner(&owner);
        let link = sc.link();

        // 0x20000 sectors of 512 bytes; page 0 says write protected; the rigid page has
        // 0x40 cylinders and 8 heads.
        st.data(&cap10(0x1_ffff, 512));
        st.data(&mode6(SMH_DSP_WRITE_PROT, &[0, 0]));
        let mut rigid = vec![0u8; size_of::<PageRigidGeometry>() - 4];
        rigid[0] = PAGE_RIGID_GEOMETRY;
        rigid[1] = (rigid.len() - 2) as u8;
        rigid[2..5].copy_from_slice(&[0, 0, 0x40]);
        rigid[5] = 8;
        st.data(&mode6(0, &rigid));
        assert_eq!(sd_get_parms(sc, 0), Ok(()));
        let dp = sc.params();
        assert_eq!(
            (dp.disksize, dp.secsize, dp.heads, dp.cyls, dp.sectors),
            (0x20000, 512, 8, 0x40, 0x20000 / (8 * 0x40))
        );
        assert!(link.flags_isset(SDEV_READONLY));
        assert_eq!(st.opcodes(), [READ_CAPACITY, MODE_SENSE, MODE_SENSE]);
        let cmds = st.cmds();
        assert_eq!(cmds[1].cdb[2], 0, "page 0");
        assert_eq!(cmds[2].cdb[2] & 0x3f, PAGE_RIGID_GEOMETRY);

        // Writable now; no rigid page (the flexible one is asked, and has none either):
        // the geometry learnt before stays, as the C works on a copy of `sc->params`.
        st.data(&cap10(0x1_ffff, 512));
        st.data(&mode6(0, &[0, 0]));
        st.error(XS_DRIVER_STUFFUP);
        st.error(XS_DRIVER_STUFFUP);
        assert_eq!(sd_get_parms(sc, 0), Ok(()));
        assert!(!link.flags_isset(SDEV_READONLY));
        let dp = sc.params();
        assert_eq!(
            (dp.heads, dp.sectors, dp.cyls),
            (8, 0x20000 / (8 * 0x40), 0x40)
        );
        let cmds = st.cmds();
        assert_eq!(cmds.last().expect("flex").cdb[2] & 0x3f, PAGE_FLEX_GEOMETRY);

        // No capacity: EIO, the parameters untouched.
        st.error(XS_DRIVER_STUFFUP);
        assert_eq!(sd_get_parms(sc, 0), Err(Errno::EIO));
        assert_eq!(sc.params(), dp);
    }

    #[test]
    fn flush_sends_synchronize_cache_unless_the_device_has_none() {
        let (st, owner) = fake_sd(b"sdf0", 0, T_DIRECT);
        let sc = sd_owner(&owner);
        sc.set(SDF_DIRTY);
        assert_eq!(sd_flush(sc, 0), Ok(()));
        assert!(!sc.isset(SDF_DIRTY));
        let c = &st.cmds()[0];
        assert_eq!(c.cdb, [SYNCHRONIZE_CACHE, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        assert_ne!(c.flags & SCSI_IGNORE_ILLEGAL_REQUEST, 0);

        // A failed flush leaves the disk dirty.
        sc.set(SDF_DIRTY);
        st.error(XS_DRIVER_STUFFUP);
        assert_eq!(sd_flush(sc, 0), Err(Errno::EIO));
        assert!(sc.isset(SDF_DIRTY));

        // SDEV_NOSYNCCACHE: nothing sent.
        let n = st.cmds().len();
        sc.link()
            .quirks
            .fetch_or(SDEV_NOSYNCCACHE, Ordering::Relaxed);
        assert_eq!(sd_flush(sc, 0), Ok(()));
        assert_eq!(st.cmds().len(), n);

        // A dying disk: ENXIO.
        sc.set(SDF_DYING);
        assert_eq!(sd_flush(sc, 0), Err(Errno::ENXIO));
    }

    #[test]
    fn the_cache_ioctls_read_and_write_the_caching_page() {
        let (st, owner) = fake_sd(b"sdk0", 0, T_DIRECT);
        let sc = sd_owner(&owner);
        let mut page = vec![0u8; size_of::<PageCachingMode>()];
        page[0] = PAGE_CACHING_MODE;
        page[1] = (page.len() - 2) as u8;
        page[2] = PG_CACHE_FL_RCD; // the write cache off, the read cache off

        st.data(&mode6(0, &page));
        let mut dkc: DkCache = zeroed();
        assert_eq!(sd_ioctl_cache(sc, DIOCGCACHE, &mut dkc), Ok(()));
        assert_eq!((dkc.wrcache, dkc.rdcache), (0, 0));

        // Asked for what it has: no MODE SELECT.
        st.data(&mode6(0, &page));
        assert_eq!(sd_ioctl_cache(sc, DIOCSCACHE, &mut dkc), Ok(()));
        assert_eq!(st.opcodes(), [MODE_SENSE, MODE_SENSE]);

        // Both caches on: the page goes back with WCE set and RCD clear.
        st.data(&mode6(0, &page));
        dkc.wrcache = 1;
        dkc.rdcache = 1;
        assert_eq!(sd_ioctl_cache(sc, DIOCSCACHE, &mut dkc), Ok(()));
        let cmds = st.cmds();
        let sel = cmds.last().expect("select");
        assert_eq!(sel.cdb[0], MODE_SELECT);
        assert_eq!(sel.cdb[1], SMS_PF);
        assert_eq!(sel.out[0], 0, "data_length is reserved");
        assert_eq!(sel.out[4 + 2], PG_CACHE_FL_WCE);

        // A UMASS device has no cache page to ask.
        sc.link().flags_set(SDEV_UMASS);
        assert_eq!(
            sd_ioctl_cache(sc, DIOCGCACHE, &mut dkc),
            Err(Errno::EOPNOTSUPP)
        );
    }

    #[test]
    fn thin_provisioning_needs_both_pages() {
        let (st, owner) = fake_sd(b"sdt0", 0, T_DIRECT);
        let sc = sd_owner(&owner);
        let list = |pages: &[u8]| {
            let mut v = vec![0, SI_PG_SUPPORTED, 0, pages.len() as u8];
            v.extend_from_slice(pages);
            v
        };

        // The list: SI_PG_SUPPORTED first, then both pages.
        let l = list(&[SI_PG_SUPPORTED, SI_PG_DISK_LIMITS, SI_PG_DISK_THIN]);
        st.data(&l[..4]);
        st.data(&l);
        assert_eq!(sd_thin_pages(sc, 0), Ok(()));
        assert_eq!(st.opcodes(), [INQUIRY, INQUIRY]);

        // One page: EOPNOTSUPP.
        let l = list(&[SI_PG_SUPPORTED, SI_PG_DISK_THIN]);
        st.data(&l[..4]);
        st.data(&l);
        assert_eq!(sd_thin_pages(sc, 0), Err(Errno::EOPNOTSUPP));

        // A list that does not start with its own page: EIO.
        let l = list(&[SI_PG_DISK_LIMITS, SI_PG_DISK_THIN]);
        st.data(&l[..4]);
        st.data(&l);
        assert_eq!(sd_thin_pages(sc, 0), Err(Errno::EIO));
    }

    #[test]
    fn a_not_ready_open_disk_spins_up() {
        let (st, owner) = fake_sd(b"sds0", 0, T_DIRECT);
        let sc = sd_owner(&owner);
        let link = sc.link();
        let mut xs = scsi_xs_get(link, 0).expect("xs");

        // Not open: the generic code (no retries left: EIO).
        xs.sense = sense(SKEY_NOT_READY, SENSE_NOT_READY_INIT_REQUIRED);
        xs.retries = 0;
        assert_eq!(sd_interpret_sense(&mut xs), Err(Errno::EIO));
        assert!(st.cmds().is_empty());

        // Open: START STOP UNIT, then the command again.
        link.flags_set(SDEV_OPEN);
        assert_eq!(sd_interpret_sense(&mut xs), Err(Errno::ERESTART));
        let c = &st.cmds()[0];
        assert_eq!(c.cdb[0], START_STOP);
        assert_eq!(c.cdb[4], SSS_START);

        // SCSI_IGNORE_NOT_READY: nothing to do.
        xs.flags |= SCSI_IGNORE_NOT_READY;
        assert_eq!(sd_interpret_sense(&mut xs), Ok(()));
        assert_eq!(st.cmds().len(), 1);
        scsi_xs_put(xs);
    }

    /// A driver's buffer of `bcount` bytes at block `blkno`, leaked for the test.
    fn buf(flags: i64, blkno: Daddr, bcount: i64) -> &'static Buf {
        let bp: &'static Buf = Box::leak(Box::new(Buf::new()));
        bp.set(flags);
        bp.set_blkno(blkno);
        bp.set_bcount(bcount);
        bp
    }

    /// Queues `bp` and asks for an opening, as `sdstrategy` does past its checks.
    fn start(sc: &SdSoftc, bp: &'static Buf) {
        bufq_queue(sc.bufq(), BufRef::foreign(bp));
        let _ = scsi_xsh_add(sc.sc_xsh.as_pin());
    }

    #[test]
    fn a_buffer_goes_through_sdstart_and_sd_buf_done() {
        // The label is stored under the kernel lock, as `sdgetdisklabel`'s callers hold it.
        let _locked = crate::testutil::kernel_locked();
        let (st, owner) = fake_sd(b"sdb0", 0, T_DIRECT);
        let sc = sd_owner(&owner);
        let mut lp = Disklabel::zeroed();
        lp.d_secsize = 512;
        lp.d_npartitions = 16;
        lp.d_partitions[0].p_offset = 64;
        lp.d_partitions[0].p_size = 4096;
        sc.disk().label_store(&lp);
        sc.params.set_capacity(4096 + 64, 512);

        // A read of 8 sectors at block 8 of partition a: READ (6) of sector 72 on a SCSI-1
        // device, with the residual the adapter left.
        st.reply(Reply {
            resid: 512,
            ..Reply::default()
        });
        let bp = buf(B_READ, 8, 4096);
        start(sc, bp);
        assert!(bp.isset(B_DONE));
        assert_eq!(
            (bp.error(), bp.isset(B_ERROR), bp.resid()),
            (None, false, 512)
        );
        let c = &st.cmds()[0];
        assert_eq!(c.cdb, [READ_COMMAND, 0, 0, 72, 8, 0]);
        assert_ne!(c.flags & SCSI_DATA_IN, 0);
        assert_eq!(c.datalen, 4096);
        assert!(!sc.isset(SDF_DIRTY));

        // A write on a SCSI-2 device: WRITE (10), the disk dirty; a timeout sent again.
        sc.inq_rev.store(SCSI_REV_2, Ordering::Relaxed);
        st.error(XS_TIMEOUT);
        let bp = buf(B_WRITE, 0, 1024);
        start(sc, bp);
        assert!(bp.isset(B_DONE) && !bp.isset(B_ERROR));
        let cmds = st.cmds();
        assert_eq!(cmds.len(), 3, "the timeout's retry");
        assert_eq!(cmds[1].cdb, [WRITE_10, 0, 0, 0, 0, 64, 0, 0, 2, 0]);
        assert_eq!(cmds[2].cdb, cmds[1].cdb);
        assert_ne!(cmds[1].flags & SCSI_DATA_OUT, 0);
        assert!(sc.isset(SDF_DIRTY));

        // An adapter failure: EIO, the whole count left.
        st.error(XS_DRIVER_STUFFUP);
        let bp = buf(B_READ, 0, 512);
        start(sc, bp);
        assert!(bp.isset(B_DONE) && bp.isset(B_ERROR));
        assert_eq!((bp.error(), bp.resid()), (Some(Errno::EIO), 512));

        // Retries run out: the fifth timeout fails the buffer.
        let n = st.cmds().len();
        for _ in 0..=SCSI_RETRIES {
            st.error(XS_TIMEOUT);
        }
        let bp = buf(B_READ, 0, 512);
        start(sc, bp);
        assert_eq!(st.cmds().len() - n, SCSI_RETRIES as usize + 1);
        assert_eq!(bp.error(), Some(Errno::EIO));

        // No media: the queue is drained (ENXIO), nothing sent.
        let n = st.cmds().len();
        sc.link().flags_clr(SDEV_MEDIA_LOADED);
        let bp = buf(B_READ, 0, 512);
        start(sc, bp);
        assert!(bp.isset(B_DONE) && bp.isset(B_ERROR));
        assert_eq!(bp.error(), Some(Errno::ENXIO));
        assert_eq!(st.cmds().len(), n);
    }

    /// A dump's transfer goes to the sector it was given, whole: below 2^32 by a WRITE (10), and by a
    /// WRITE (16) from the first one that ends past it, whatever the disk says its capacity is.
    #[test]
    fn a_dump_s_sector_number_is_whole() {
        const LAST: u64 = u32::MAX as u64;
        let _locked = crate::testutil::kernel_locked();
        let (st, owner) = fake_sd(b"sdw0", SCSI_REV_2, T_DIRECT);
        let sc = sd_owner(&owner);
        let mut lp = Disklabel::zeroed();
        lp.d_secsize = 512;
        lp.d_npartitions = 16;
        // Partition b: 2^33 sectors from sector 64 on.
        lp.d_partitions[1].p_offset = 64;
        lp.d_partitions[1].p_sizeh = 2;
        lp.d_partitions[1].p_fstype = FS_SWAP;
        sc.disk().label_store(&lp);
        // Smaller than its label says: what is asked for is not made to fit.
        sc.params.set_capacity(4096, 512);

        let mem = [0x5au8; 4096];
        let va = mem.as_ptr().expose_provenance();
        for (sector, opcode) in [
            (64, WRITE_10),
            (LAST - 8, WRITE_10),
            (LAST - 7, WRITE_16),
            (LAST, WRITE_16),
            (LAST + 1, WRITE_16),
            ((1 << 33) + 56, WRITE_16),
        ] {
            let n = st.cmds().len();
            assert_eq!(sddump_write(sc, 1, sector - 64, va, mem.len()), Ok(()));
            let cmds = st.cmds();
            assert_eq!(cmds.len(), n + 1, "{sector}");
            let c = &cmds[n];
            assert_eq!(c.cdb[0], opcode, "{sector}");
            let (to, count) = if opcode == WRITE_10 {
                let to = u32::from_be_bytes(c.cdb[2..6].try_into().expect("4"));
                let count = u16::from_be_bytes(c.cdb[7..9].try_into().expect("2"));
                (u64::from(to), u32::from(count))
            } else {
                let to = u64::from_be_bytes(c.cdb[2..10].try_into().expect("8"));
                let count = u32::from_be_bytes(c.cdb[10..14].try_into().expect("4"));
                (to, count)
            };
            assert_eq!((to, count, c.datalen), (sector, 8, mem.len()));
            assert_ne!(c.flags & SCSI_NOSLEEP, 0);
        }

        // Past the partition: nothing is sent; and the disk's refusal ends the dump.
        let n = st.cmds().len();
        let past = (1 << 33) - 7;
        assert_eq!(sddump_write(sc, 1, past, va, mem.len()), Err(Errno::EINVAL));
        assert_eq!(st.cmds().len(), n);
        st.error(XS_DRIVER_STUFFUP);
        assert_eq!(sddump_write(sc, 1, LAST, va, 512), Err(Errno::ENXIO));
    }

    /// The size a machine that goes down asks for is the label's in core, with the disk's lock in
    /// somebody's hands: no command, and -1 for what is not swap.
    #[test]
    fn the_size_by_the_label_waits_for_nobody() {
        let _locked = crate::testutil::kernel_locked();
        let (st, owner) = fake_sd(b"sdz0", SCSI_REV_2, T_DIRECT);
        let sc = sd_owner(&owner);
        let mut lp = Disklabel::zeroed();
        lp.d_secsize = 4096;
        lp.d_npartitions = 16;
        lp.d_partitions[0].p_size = 100;
        lp.d_partitions[1].p_size = 1000;
        lp.d_partitions[1].p_fstype = FS_SWAP;
        sc.disk().label_store(&lp);
        let _held = sc.disk().lock_nointr();
        assert_eq!(sd_label_size(sc, 0), -1);
        assert_eq!(sd_label_size(sc, 1), 8000);
        assert!(st.cmds().is_empty());
    }
}
/* </TESTS> */
