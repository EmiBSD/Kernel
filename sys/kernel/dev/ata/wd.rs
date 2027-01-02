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
 * Copyright (c) 1998, 2001 Manuel Bouyer.  All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *	notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *	notice, this list of conditions and the following disclaimer in the
 *	documentation and/or other materials provided with the distribution.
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

/*-
 * Copyright (c) 1998, 2003, 2004 The NetBSD Foundation, Inc.
 * All rights reserved.
 *
 * This code is derived from software contributed to The NetBSD Foundation
 * by Charles M. Hannum and by Onno van der Linden.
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
/* </LICENSES> */

/* <CODE> */
//! wd(4): an ATA disk on an IDE controller's channel.
//!
//! Upstream: sys/dev/ata/wd.c @ 3ce1f3f79392
//! LZ: sys/dev/ata/wd.rs@e8249449d905
//!
//! A buffer that [`wdstrategy`] is given is in one place at a time, and whoever has it is the only one
//! that can touch its data: the disk's queue, until [`wdstart`] takes it out; the transfer that the
//! controller has ([`AtaBio`]), until [`wddone`] gets it back; the softc (`sc_bp`), while it waits to
//! be tried again; and then `biodone`'s.
//!
//! How many transfers the disk may still start (`openings`) is counted with the kernel lock held at
//! `IPL_BIO`, which every way in has: `wdstrategy`, the controller when it gives a transfer back, and
//! the timeout of a transfer that is tried again.
//!
//! ## Deviations
//! - A buffer that waits to be tried again when its disk goes away ends with `ENXIO`, and one that
//!   fails, or cannot be asked for, on a drive that is gone is not tried again (OPENBSD_BUGS 2209).
//! - [`wddump`] clears its recursion flag on every return, and answers `ENXIO` when the drive went away
//!   and `EFAULT` for a label without a sector size (OPENBSD_BUGS 2210).
//! - A flush that its controller did not run is said and answers `EIO`, one for a drive that went away
//!   too ([`wd_flushcache`], OPENBSD_BUGS 2213).
//! - Once the machine goes down (`rebooting`), [`wdsize`] answers by the label in core, as sd(4)'s does:
//!   it opens nothing, so it waits for no lock and for no command, whoever has the disk.
//! - A drive that says that it has no heads or no sectors has a label with one of each
//!   (OPENBSD_BUGS 2211), and the size of one whose sectors are counted in two words, or by its
//!   cylinders, is a product of 64 bits (OPENBSD_BUGS 2212).
//! - The label in core while the disk's own is read is the default one, as in sd(4)
//!   ([`wd_incore_label`]): [`wdstrategy`] checks those reads against it.
//! - `wdioctl`'s `caddr_t addr` is the kernel copy of the argument as a byte slice (`d_ioctl`'s type).
//! - `B_FORMAT` and `WD_DUMP_NOT_TRUSTED` are not defined: there is no `wdformat`, and `wddump` writes.
//!
//! ## Redesign
//! - The softc is the device's typed softc. What a transfer needs is made for each one
//!   ([`AtaBio::new`]), so a dump and a transfer in course have nothing in common.
//! - Of the IDENTIFY block the softc keeps the four things that it is asked for later ([`Params`]);
//!   the block itself is attach's.
//! - Whether a command is polled or slept for (`AT_POLL`, `AT_WAIT`) is the function that runs it, which
//!   [`wd_get_params`], [`wd_flushcache`] and [`wd_standby`] are given.
//! - [`wddump`] is given an address and a length, as `d_dump`: the one buffer that it writes by,
//!   [`WD_DUMP`], is made when the first disk attaches, so that a dump takes no lock of the buffer
//!   cache's.

use alloc::boxed::Box;
use core::marker::PhantomData;
use core::sync::atomic::{AtomicBool, AtomicI32, AtomicU8, AtomicU64, Ordering};

use hal::cpu::intr::{IPL_BIO, splraise};
use hal::mem::malloc::{M_NOWAIT, MBox};
use hal::mem::pod;
use hal::mem::pool::AnyArc;
use hal::sync::klock::kernel_assert_locked;
use hal::sync::mutex::Mutexed;
use hal::sync::once::OnceStatic;
use hal::user::bytes_of_mut;
use libkern::string::strlcpy::strlcpy;
use sysdefs::base::errno::Errno;
use sysdefs::base::malloc::M_TEMP;
use sysdefs::base::param::DEV_BSIZE;
use sysdefs::base::pod::AbiPod;
use sysdefs::base::types::{Daddr, Dev};
use sysdefs::dev::disklabel::{
    DISKLABEL_SIZE, DISKMAGIC, DTYPE_ESDI, DTYPE_ST506, Disklabel, MAXPARTITIONS, disklabeldev,
    diskminor, diskpart, diskunit, dl_setdsize,
};
use sysdefs::dev::dkio::{
    DIOCCACHESYNC, DIOCGDINFO, DIOCGPART, DIOCGPDINFO, DIOCRLDINFO, DIOCSDINFO, DIOCWDINFO,
    Partinfo,
};
use sysdefs::file::fcntl::FWRITE;
use sysdefs::file::stat::S_IFBLK;
use sysdefs::proc::reboot::RB_POWERDOWN;

use crate::assert::kpanic;
use crate::base::log::LOG_PRINTF;
use crate::base::prf::{Str, printf, snprintf};
use crate::base::reboot::rebooting;
use crate::dev::ata::ata::{ata_get_params, ata_perror};
use crate::dev::ata::atareg::{
    ATA_CFG_FIXED, ATAPI_CMD2_48AD, W_ADDRSEC, W_ADDRSECXT, W_CAPABILITIES1, W_CMD2_EN, W_CMDSET82,
    W_CONFIG, W_CYLINDERS, W_HEADS, W_MODEL, W_MULTI, W_SECTORS, WDC_CAP_LBA, WDC_CMD1_AHEAD,
    WDC_CMD1_CACHE,
};
use crate::dev::ata::atascsi_host::AtaIdentify;
use crate::dev::ata::atavar::{
    AT_DF, AT_ERROR, AT_TIMEOU, AtaAtapiAttach, CmdFail, DRIVE_RESET, DriveState, NERRS_MAX, T_ATA,
    WdcCommand,
};
use crate::dev::ata::wdvar::{
    ATA_CORR, ATA_LBA, ATA_LBA48, ATA_READ, ATA_SINGLE, AtaBio, AtaError, Geom,
};
use crate::dev::autoconf::{config_boothowto, device_lookup};
use crate::dev::conf::{BlockDevice, CharDevice, DevKind};
use crate::dev::device::{
    CD_COCOVM, DV_DISK, DVACT_POWERDOWN, DVACT_RESUME, DevRef, Devclass, Device, Driver, Ident,
    M_DEVBUF, Match, UnitTable,
};
use crate::dev::disk::{
    Disk, DiskRef, LabelGeom, bounds_check_with_label, disk_attach, disk_busy, disk_closepart,
    disk_detach, disk_openpart, disk_unbusy, diskerr, dkcksum, findblkmajor, initdisklabel,
    label_alloc, setdisklabel,
};
use crate::dev::disksubr::{readdisklabel, writedisklabel};
use crate::dev::ic::wdc::{BioOwner, DriveRef, Settle, Wdc};
use crate::dev::ic::wdcreg::{
    SET_FEATURES, WDCC_FLUSHCACHE, WDCC_FLUSHCACHE_EXT, WDCC_SEC_FREEZE_LOCK, WDCC_STANDBY_IMMED,
    WDCE_ABRT, WDCE_MC, WDCE_MCR, WDCS_DRDY, WDSF_EN_WR_CACHE, WDSF_READAHEAD_EN,
};
use crate::file::uio::Uio;
use crate::fs::bio::{biodone, biowait};
use crate::fs::buf::{B_ERROR, B_READ, B_WRITE, BUFQ_DEFAULT, Buf, BufRef};
use crate::fs::bufq::{BufqRef, bufq_dequeue, bufq_destroy, bufq_drain, bufq_init, bufq_queue};
use crate::fs::physio::{minphys, physio};
use crate::fs::spec::chr_major_of;
use crate::fs::subr::vdevgone;
use crate::fs::vnode::{VBLK, VCHR};
use crate::fs::vops::IoBuf;
use crate::proc::{ProcGlue, Thread};
use crate::time::timeout::{KCLOCK_NONE, Timeout};

/// `LBA48_THRESHOLD`: 128GB / DEV_BSIZE.
const LBA48_THRESHOLD: u64 = 0x0fff_ffff;
/// `WDIORETRIES_SINGLE`: number of retries before single-sector.
const WDIORETRIES_SINGLE: u8 = 4;
/// `WDIORETRIES`: number of retries before giving up.
const WDIORETRIES: u8 = 5;
/// `RECOVERYTIME_MSEC`: time to wait before retrying a cmd.
const RECOVERYTIME_MSEC: u64 = 500;

/// `WDF_LOADED`: parameters loaded.
const WDF_LOADED: i32 = 0x10;
/// `WDF_LBA`: using LBA mode.
const WDF_LBA: i32 = 0x40;
/// `WDF_LBA48`: using 48-bit LBA mode.
const WDF_LBA48: i32 = 0x80;

/// The bytes of a drive's model (`atap_model`).
const MODEL: usize = 40;

/// `sc_params`: what is asked later of what the drive said of itself.
#[derive(Clone, Copy)]
struct Params {
    /// `atap_cylinders`: 0 until the drive said something.
    cylinders: u16,
    /// `atap_heads`.
    heads: u16,
    /// `atap_sectors`.
    sectors: u16,
    /// `atap_model`.
    model: [u8; MODEL],
}

impl Params {
    /// What `id` says.
    fn of(id: &AtaIdentify) -> Self {
        Self {
            cylinders: id.word(W_CYLINDERS),
            heads: id.word(W_HEADS),
            sectors: id.word(W_SECTORS),
            model: *model_of(id),
        }
    }
}

/// `struct wd_softc`: the disk, its queue, its drive and what the driver learnt of it.
pub struct WdSoftc {
    /// `sc_dk`.
    sc_dk: DiskRef,
    /// `sc_bufq`: what [`wdstrategy`] queued, made when the drive answers at attach.
    sc_bufq: OnceStatic<BufqRef>,
    /// `drvp`: the drive, set at attach.
    drvp: OnceStatic<DriveRef>,
    /// `sc_flags`: `WDF_*`.
    sc_flags: AtomicI32,
    /// `sc_capacity`: the disk's sectors.
    sc_capacity: AtomicU64,
    /// `sc_multi`: the sectors of each step of a multi-sector transfer.
    sc_multi: AtomicU8,
    /// `openings`: how many more transfers the drive may have (the module's documentation).
    openings: AtomicU8,
    /// `retries`: how often the transfer in course was tried again.
    retries: AtomicU8,
    /// `sc_params`.
    sc_params: Mutexed<Params>,
    /// `sc_bp`: the buffer that waits to be tried again.
    sc_bp: Mutexed<Option<BufRef>>,
    /// `sc_restart_timeout`: when it is.
    sc_restart_timeout: MBox<Timeout>,
}

impl WdSoftc {
    /// The zeroed softc of the disk `xname`: `M_NOWAIT`, `panic(9)` when there is no memory, as the
    /// softc's own allocation.
    fn new(xname: &[u8]) -> Self {
        let Some(sc_restart_timeout) = MBox::new(M_DEVBUF, M_NOWAIT, Timeout::unset()) else {
            kpanic(format_args!(
                "config_make_softc: allocation for device softc failed"
            ));
        };
        let params = Params {
            cylinders: 0,
            heads: 0,
            sectors: 0,
            model: [0; MODEL],
        };
        Self {
            sc_dk: Disk::new(xname, 0),
            sc_bufq: OnceStatic::new(),
            drvp: OnceStatic::new(),
            sc_flags: AtomicI32::new(0),
            sc_capacity: AtomicU64::new(0),
            sc_multi: AtomicU8::new(1),
            openings: AtomicU8::new(0),
            retries: AtomicU8::new(0),
            sc_params: Mutexed::new(IPL_BIO, params),
            sc_bp: Mutexed::new(IPL_BIO, None),
            sc_restart_timeout,
        }
    }

    /// Whether any flag of `f` is set.
    fn isset(&self, f: i32) -> bool {
        self.sc_flags.load(Ordering::Relaxed) & f != 0
    }

    /// Sets the flags `f`.
    fn set(&self, f: i32) {
        self.sc_flags.fetch_or(f, Ordering::Relaxed);
    }

    /// The drive: `panic(9)` before [`wdattach`].
    fn drive(&self) -> &DriveRef {
        match self.drvp.get() {
            Some(drv) => drv,
            None => kpanic(format_args!("wd: no drive")),
        }
    }

    /// The queue: `panic(9)` before [`wdattach`] made it.
    fn bufq(&self) -> &BufqRef {
        match self.sc_bufq.get() {
            Some(bq) => bq,
            None => kpanic(format_args!("wd: the queue is not initialised")),
        }
    }

    /// `dv_xname`, to print.
    fn name(&self) -> Str<'_> {
        Str(self.sc_dk.name())
    }

    /// The drive is set up again before its next transfer, if it ever was.
    fn set_up_again(&self) {
        self.drive().with(|d| {
            if d.state > DriveState::Recal {
                d.set(DRIVE_RESET);
            }
        });
    }

    /// The transfer's flags that say how this drive's sectors are named, and its label's geometry
    /// (`g`), which only one that has no LBA goes by.
    fn addressing(&self, g: &LabelGeom) -> (u16, Geom) {
        let mut geom = Geom {
            secsize: g.secsize,
            nsectors: g.nsectors,
            ..Geom::default()
        };
        if self.isset(WDF_LBA) {
            return (ATA_LBA, geom);
        }
        (geom.ntracks, geom.ncylinders) = self.sc_dk.tracks_cylinders();
        (0, geom)
    }
}

/// wd(4) for the process glue `G` (`wd_ca`, `wd_cd`): the configuration rows name
/// `Typed<WdDriver<G>>`.
pub struct WdDriver<G>(PhantomData<fn() -> G>);

/// wd(4)'s two rows of the device switch, `cdev_disk_init(NWD,wd)` and `bdev_disk_init(NWD,wd)`.
pub struct WdDev<G>(PhantomData<fn() -> G>);

impl<G> WdDev<G> {
    /// The row (zero-sized), for the machine's table.
    pub const NEW: Self = Self(PhantomData);
}

/// `wd_cd.cd_devs`, `cd_ndevs`.
static WD_UNITS: UnitTable = UnitTable::new();

/// `wddoingadump`: a dump is running (its recursion guard).
static WDDOINGADUMP: AtomicBool = AtomicBool::new(false);
/// `wddumprecalibrated`: the drive was set up for the dump.
static WDDUMPRECALIBRATED: AtomicBool = AtomicBool::new(false);
/// The buffer that a dump writes by.
static WD_DUMP_BUF: Buf = Buf::new();
/// It, while no dump has it: taken out of the buffer cache's hands when the first disk attaches.
static WD_DUMP: Mutexed<Option<BufRef>> = Mutexed::new(IPL_BIO, None);

/// `wdlookup(unit)` (`disk_lookup(&wd_cd, unit)`): the device of `unit` with a reference, when it is
/// active and its disk is attached.
fn wdlookup(unit: u32) -> Option<DevRef> {
    let dv = device_lookup(&WD_UNITS, i32::try_from(unit).ok()?)?;
    if !softc_of(&dv).sc_dk.is_attached() {
        return None;
    }
    Some(dv)
}

/// `(struct wd_softc *)dv`.
fn softc_of(dv: &Device) -> &WdSoftc {
    wd_owner(dv.softc())
}

/// The softc that a transfer or a timeout names.
fn wd_owner(owner: &AnyArc) -> &WdSoftc {
    match owner.downcast_ref::<WdSoftc>() {
        Some(sc) => sc,
        None => kpanic(format_args!("wd: an owner that is not a wd softc")),
    }
}

/// `wdprobe`.
fn wdprobe(m: &Match, aa: &AtaAtapiAttach) -> i32 {
    let is =
        |i, v: u8| matches!(m.row().loc(i), None | Some(-1)) || m.row().loc(i) == Some(v.into());
    (aa.aa_type == T_ATA && is(0, aa.aa_channel) && is(1, aa.aa_drv_data.number())).into()
}

/// `atap_model` of `id`.
fn model_of(id: &AtaIdentify) -> &[u8; MODEL] {
    let at = id.as_bytes()[2 * W_MODEL..].first_chunk();
    at.unwrap_or(&[0; MODEL])
}

/// The model as [`wdattach`] prints it, in `out`, and its length: up to its first NUL, each run of
/// blanks as one and none at the end.
fn squeeze(model: &[u8; MODEL], out: &mut [u8; MODEL]) -> usize {
    let (mut n, mut blank) = (0, false);
    for &c in model.iter().take_while(|&&c| c != 0) {
        if c == b' ' {
            blank = true;
            continue;
        }
        if blank {
            out[n] = b' ';
            n += 1;
            blank = false;
        }
        out[n] = c;
        n += 1;
    }
    n
}

/// `wdattach`.
fn wdattach<G: ProcGlue>(dev: &DevRef, sc: &WdSoftc, aa: &AtaAtapiAttach) {
    sc.openings.store(aa.aa_openings, Ordering::Relaxed);
    if sc.drvp.set(aa.aa_drv_data.clone()).is_err() {
        kpanic(format_args!("{}: attached twice", dev.xname()));
    }
    let drv = sc.drive();
    drv.with(|d| {
        strlcpy(&mut d.drive_name, sc.sc_dk.name());
        d.cf_flags = dev.row().flags();
        d.n_dmaerrs = NERRS_MAX - 2;
    });

    // read our drive info
    let run = |c| drv.run(c);
    let Ok(Some(id)) = wd_get_params(sc, run) else {
        printf(format_args!("{}: IDENTIFY failed\n", sc.name()));
        return;
    };
    wd_describe(sc, &id);

    let features = [
        (
            id.word(W_CMDSET82) & WDC_CMD1_AHEAD != 0,
            SET_FEATURES,
            WDSF_READAHEAD_EN,
            "enable look ahead",
        ),
        (
            id.word(W_CMDSET82) & WDC_CMD1_CACHE != 0,
            SET_FEATURES,
            WDSF_EN_WR_CACHE,
            "enable write cache",
        ),
        // FREEZE LOCK the drive so malicious users can't lock it on us. As there is no harm in issuing
        // this to drives that don't support the security feature set we just send it, and don't bother
        // checking if the drive sends a command abort to tell us it doesn't support it.
        (true, WDCC_SEC_FREEZE_LOCK, 0, "freeze lock"),
    ];
    drop(id);
    for (_, r_command, r_features, what) in features.into_iter().filter(|f| f.0) {
        let c = WdcCommand {
            r_command,
            r_features,
            timeout: 1000,
            ..WdcCommand::default()
        };
        if run(c).is_err() {
            printf(format_args!(
                "{}: {what} command didn't complete\n",
                sc.name()
            ));
        }
    }

    // Initialize disk structures (the disk's name is the device's, given at the softc).
    let _ = sc.sc_bufq.set(bufq_init(BUFQ_DEFAULT));
    sc.sc_restart_timeout
        .set_shared(wdrestart, dev.softc().clone(), KCLOCK_NONE, 0);
    let mut dump = WD_DUMP.lock();
    if dump.is_none() && !WDDOINGADUMP.load(Ordering::Relaxed) {
        *dump = Some(BufRef::foreign(&WD_DUMP_BUF));
    }
    drop(dump);

    // Attach disk.
    disk_attach::<G>(Some(dev), &sc.sc_dk);
}

/// The part of [`wdattach`] that says what the drive is, and keeps what its transfers go by.
fn wd_describe(sc: &WdSoftc, id: &AtaIdentify) {
    let mut buf = [0; MODEL];
    let n = squeeze(model_of(id), &mut buf);
    printf(format_args!(": <{}>\n", Str(&buf[..n])));

    let _ = sc.drive().polled(|ch, d| ch.probe_caps(d, id));

    let multi = id.word(W_MULTI).to_le_bytes()[0].max(1);
    sc.sc_multi.store(multi, Ordering::Relaxed);

    // use 48-bit LBA if enabled
    let lba48 = id.word(W_CMD2_EN) & ATAPI_CMD2_48AD != 0;
    // Prior to ATA-4, LBA was optional.
    let lba = id.word(W_CAPABILITIES1) & WDC_CAP_LBA != 0;
    sc.set(if lba48 { WDF_LBA48 } else { 0 } | if lba { WDF_LBA } else { 0 });

    let (cyl, head, sec) = (id.word(W_CYLINDERS), id.word(W_HEADS), id.word(W_SECTORS));
    let words = |first: usize, n: usize| {
        (0..n).fold(0, |v, i| v | u64::from(id.word(first + i)) << (16 * i))
    };
    let capacity = if lba48 {
        words(W_ADDRSECXT, 4)
    } else if lba {
        words(W_ADDRSEC, 2)
    } else {
        u64::from(cyl) * u64::from(head) * u64::from(sec)
    };
    sc.sc_capacity.store(capacity, Ordering::Relaxed);

    let mb = capacity / (1_048_576 / DEV_BSIZE as u64);
    printf(format_args!("{}: {multi}-sector PIO,", sc.name()));
    if lba48 {
        printf(format_args!(" LBA48, {mb}MB, {capacity} sectors\n"));
    } else if lba {
        printf(format_args!(" LBA, {mb}MB, {capacity} sectors\n"));
    } else {
        printf(format_args!(
            " CHS, {mb}MB, {cyl} cyl, {head} head, {sec} sec, {capacity} sectors\n"
        ));
    }
}

/// `wdactivate`: power down or resume the disk.
fn wdactivate(sc: &WdSoftc, act: i32) {
    let Some(drv) = sc.drvp.get() else {
        return;
    };
    match act {
        DVACT_POWERDOWN => {
            let _ = wd_flushcache(sc, |c| drv.run(c));
            if config_boothowto() & RB_POWERDOWN != 0 {
                wd_standby(sc, |c| drv.run(c));
            }
        }
        DVACT_RESUME => {
            let _ = drv.polled(|ch, _| ch.resume());
            let _ = wd_get_params(sc, |c| drv.run(c));
        }
        _ => {}
    }
}

/// `wddetach`. Its channel is going away ([`wdcdetach`](crate::dev::ic::wdc::wdcdetach)), so that none
/// of the disk's transfers is running.
fn wddetach<G: ProcGlue>(dv: &Device, sc: &WdSoftc) {
    let _ = sc.sc_restart_timeout.del();
    sc.sc_restart_timeout.clear();

    let Some(bq) = sc.sc_bufq.get() else {
        // Its drive never said what it is: there is no disk.
        return;
    };
    bufq_drain(bq);
    let waiting = sc.sc_bp.lock().take();
    if let Some(bp) = waiting {
        // What comes after this is asked of the drive, and refused there.
        sc.openings.fetch_add(1, Ordering::Relaxed);
        wdfinish(sc, bp, Err(Errno::ENXIO));
    }

    disk_gone::<G>(dv);

    // Detach disk.
    bufq_destroy(bq);
    disk_detach(&sc.sc_dk);
}

/// `disk_gone(wdopen, unit)`: the vnodes of every partition of the disk revoked, on wd's block major
/// and on its character major.
fn disk_gone<G: ProcGlue>(dv: &Device) {
    // Locate the lowest minor number to be detached.
    let mn = diskminor(dv.unit() as u32, 0);
    let mx = mn + MAXPARTITIONS as u32 - 1;

    if let Ok(bmaj) = u32::try_from(findblkmajor(dv)) {
        vdevgone::<G>(bmaj, mn, mx, VBLK);
    }
    if let Some(cmaj) = chr_major_of::<G, WdDev<G>>() {
        vdevgone::<G>(cmaj, mn, mx, VCHR);
    }
}

/// `wdstrategy`: read/write routine for a buffer. Validates the arguments and schedules the transfer.
/// Does not wait for the transfer to complete.
pub fn wdstrategy(t: BufRef) {
    let Some(dv) = wdlookup(diskunit(t.buf().dev())) else {
        return wdstrategy_bad(t, Errno::ENXIO);
    };
    let sc = softc_of(&dv);

    // If device invalidated (e.g. media change, door open), error.
    if !sc.isset(WDF_LOADED) {
        return wdstrategy_bad(t, Errno::EIO);
    }

    // Validate the request.
    let g = sc.sc_dk.geom(diskpart(t.buf().dev()));
    if !bounds_check_with_label(t.buf(), &g) {
        // done:
        biodone(t);
        return;
    }

    // Check that the number of sectors can fit in a byte.
    if t.buf().bcount() / i64::from(g.secsize.max(1)) > i64::from(u8::MAX) {
        return wdstrategy_bad(t, Errno::EINVAL);
    }

    // Queue transfer on drive, activate drive and controller if idle.
    bufq_queue(sc.bufq(), t);
    let s = splraise(IPL_BIO);
    wdstart(sc, dv.softc());
    drop(s);
}

/// `wdstrategy`'s `bad:`: the buffer failed with `e` and finished (`biodone` masks the block interrupts
/// itself).
fn wdstrategy_bad(t: BufRef, e: Errno) {
    let b = t.buf();
    b.set_error(Some(e));
    b.set(B_ERROR);
    b.set_resid(usize::try_from(b.bcount()).unwrap_or(0));
    biodone(t);
}

/// `wdstart`: queue a drive for I/O. With the kernel lock held, at `IPL_BIO`. `owner` is `sc`.
fn wdstart(sc: &WdSoftc, owner: &AnyArc) {
    kernel_assert_locked();
    while sc.openings.load(Ordering::Relaxed) > 0 {
        // Is there a buf for us ?
        let Some(bp) = bufq_dequeue(sc.bufq()) else {
            return;
        };
        // Make the command. First lock the device
        sc.openings.fetch_sub(1, Ordering::Relaxed);

        sc.retries.store(0, Ordering::Relaxed);
        wdstart_buf(sc, owner, bp);
    }
}

/// `__wdstart`: the transfer of `bp`, for the first time or again. When it cannot be made now it is
/// tried in a second; on a drive that is gone it ends.
fn wdstart_buf(sc: &WdSoftc, owner: &AnyArc, bp: BufRef) {
    let b = bp.buf();
    let g = sc.sc_dk.geom(diskpart(b.dev()));
    let bcount = usize::try_from(b.bcount()).unwrap_or(0);
    let blkno = g.blktosec((b.blkno() as u64).wrapping_add(g.sectoblk(g.poffset)));
    let nsecs = (bcount as u64).div_ceil(u64::from(g.secsize.max(1)));

    let (mut flags, geom) = sc.addressing(&g);
    // If we're retrying, retry in single-sector mode. This will give us the sector number of the
    // problem, and will eventually allow the transfer to succeed.
    if sc.retries.load(Ordering::Relaxed) >= WDIORETRIES_SINGLE {
        flags |= ATA_SINGLE;
    }
    // use LBA48 only if really need
    if sc.isset(WDF_LBA48) && ((blkno + nsecs).saturating_sub(1) >= LBA48_THRESHOLD || nsecs > 0xff)
    {
        flags |= ATA_LBA48;
    }
    if b.isset(B_READ) {
        flags |= ATA_READ;
    }
    let multi = sc.sc_multi.load(Ordering::Relaxed);

    // Instrumentation.
    disk_busy(&sc.sc_dk);
    let bio = AtaBio::new(bp, blkno, bcount, flags, multi, geom);
    let back = BioOwner {
        wd: owner.clone(),
        done: wddone,
    };
    if let Some(bio) = sc.drive().bio(bio, back) {
        // WDC_TRY_AGAIN
        if sc.drive().is_gone() {
            bio.data.buf().set_resid(bcount);
            wdfinish(sc, bio.data, Err(Errno::ENXIO));
            sc.openings.fetch_add(1, Ordering::Relaxed);
            return;
        }
        *sc.sc_bp.lock() = Some(bio.data);
        let _ = sc.sc_restart_timeout.as_pin().add_sec(1);
    }
}

/// `wddone`: the controller gives the transfer `bio` back. With the kernel lock held, at `IPL_BIO`.
fn wddone(arg: &AnyArc, bio: AtaBio) {
    let sc = wd_owner(arg);
    bio.data.buf().set_resid(bio.bcount);
    let end = match bio.error {
        AtaError::NoDev => Err(Errno::ENXIO),
        // No try would be another.
        AtaError::Fault => Err(Errno::EIO),
        AtaError::None => Ok(()),
        // Don't care about media change bits
        AtaError::Error if bio.r_error != 0 && bio.r_error & !(WDCE_MC | WDCE_MCR) == 0 => Ok(()),
        // Nobody would try it again.
        _ if sc.drive().is_gone() => Err(Errno::ENXIO),
        _ if wd_failed(sc, &bio) => {
            *sc.sc_bp.lock() = Some(bio.data);
            let _ = sc.sc_restart_timeout.as_pin().add_msec(RECOVERYTIME_MSEC);
            return;
        }
        _ => Err(Errno::EIO),
    };
    if end.is_ok() && (bio.isset(ATA_CORR) || sc.retries.load(Ordering::Relaxed) > 0) {
        printf(format_args!("{}: soft error (corrected)\n", sc.name()));
    }
    wdfinish(sc, bio.data, end);
    sc.openings.fetch_add(1, Ordering::Relaxed);
    wdstart(sc, arg);
}

/// `wddone`'s `retry:`: the drive failed `bio`, which is said, and its channel is reset. Whether `bio`
/// is worth another try.
///
/// Never inlined: its text is off the stack before the next transfer starts.
#[inline(never)]
fn wd_failed(sc: &WdSoftc, bio: &AtaBio) -> bool {
    let drv = sc.drive();
    let mut buf = [0; 192];
    let errbuf = match bio.error {
        AtaError::Dma => "DMA error",
        AtaError::Df => "device fault",
        AtaError::Timeout => "device timeout",
        _ => match drv.with(|d| ata_perror(d, bio.r_error)) {
            Some(text) => {
                let n = snprintf(&mut buf, format_args!("{text}")).min(buf.len() - 1);
                str::from_utf8(&buf[..n]).unwrap_or("")
            }
            None => "",
        },
    };
    // Just reset and retry. Can we do more ?
    drv.reset_channel(Settle::Wait);

    let bp = bio.data.buf();
    let g = sc.sc_dk.geom(diskpart(bp.dev()));
    diskerr(bp, "wd", errbuf, LOG_PRINTF, bio.blkdone as i32, Some(&g));
    let again = sc.retries.load(Ordering::Relaxed) < WDIORETRIES;
    if again {
        sc.retries.fetch_add(1, Ordering::Relaxed);
        printf(format_args!(", retrying\n"));
    } else {
        printf(format_args!("\n"));
    }
    again
}

/// The end of a transfer: `bp`, whose residual count is set, ended as `r` says.
fn wdfinish(sc: &WdSoftc, bp: BufRef, r: Result<(), Errno>) {
    let b = bp.buf();
    if let Err(e) = r {
        b.set(B_ERROR);
        b.set_error(Some(e));
    }
    let done = b.bcount() - b.resid() as i64;
    disk_unbusy(&sc.sc_dk, done, b.blkno(), b.isset(B_READ));
    biodone(bp);
}

/// `wdrestart`: the transfer that waited is tried again. On a channel that went away it ends there.
fn wdrestart(arg: &AnyArc) {
    let sc = wd_owner(arg);
    let _s = splraise(IPL_BIO);
    let waiting = sc.sc_bp.lock().take();
    if let Some(bp) = waiting {
        disk_unbusy(&sc.sc_dk, 0, 0, bp.buf().isset(B_READ));
        wdstart_buf(sc, arg, bp);
        wdstart(sc, arg);
    }
}

/// `wdread`, `wdwrite`: `physio(wdstrategy, dev, flags, minphys, uio)` for the current thread.
fn wd_physio<G: ProcGlue>(dev: Dev, flags: i64, uio: &mut Uio<'_, G>) -> Result<(), Errno> {
    G::with_curproc(|p| {
        let Some(p) = p else {
            kpanic(format_args!("physio: no curproc"));
        };
        physio(&mut wdstrategy, dev, flags, minphys, uio, p)
    })
}

/// `wdopen`.
pub fn wdopen<G: ProcGlue>(dev: Dev, fmt: i32) -> Result<(), Errno> {
    let dv = wdlookup(diskunit(dev)).ok_or(Errno::ENXIO)?;
    let sc = softc_of(&dv);
    let drv = sc.drive();
    if drv.is_gone() {
        return Err(Errno::ENXIO);
    }

    // The lock's drop is disk_unlock, the handle's device_unref.
    let _lock = sc.sc_dk.lock()?;
    if sc.sc_dk.openmask() != 0 {
        // If any partition is open, but the disk has been invalidated, disallow further opens.
        if !sc.isset(WDF_LOADED) {
            return Err(Errno::EIO);
        }
    } else if !sc.isset(WDF_LOADED) {
        sc.set(WDF_LOADED);

        // Load the physical device parameters.
        let _ = wd_get_params(sc, |c| drv.exec(c));

        // Load the partition info if not already loaded.
        let mut lp = label_alloc(M_TEMP);
        let r = wdgetdisklabel::<G>(dev, sc, &mut lp, false);
        sc.sc_dk.label_store(&lp);
        if r == Err(Errno::EIO) {
            return r;
        }
    }
    disk_openpart(&sc.sc_dk, diskpart(dev), fmt, true)
}

/// `wdclose`.
pub fn wdclose(dev: Dev, fmt: i32) -> Result<(), Errno> {
    let dv = wdlookup(diskunit(dev)).ok_or(Errno::ENXIO)?;
    let sc = softc_of(&dv);

    let _lock = sc.sc_dk.lock_nointr();

    disk_closepart(&sc.sc_dk, diskpart(dev), fmt);

    if sc.sc_dk.openmask() == 0 {
        let _ = wd_flushcache(sc, |c| sc.drive().exec(c));
    }
    Ok(())
}

/// `strncpy(dst, src, sizeof(dst))`: `src` up to its first NUL, then NULs to the end of `dst`.
fn strncpy(dst: &mut [u8], src: &[u8]) {
    let src = src.split(|&c| c == 0).next().unwrap_or(src);
    let n = src.len().min(dst.len());
    dst[..n].copy_from_slice(&src[..n]);
    dst[n..].fill(0);
}

/// `wdgetdefaultlabel`: the label of a disk that has none, in `lp`, by what the drive said of itself.
fn wdgetdefaultlabel(sc: &WdSoftc, lp: &mut Disklabel) {
    bytes_of_mut(core::slice::from_mut(lp)).fill(0);
    let params = *sc.sc_params.lock();
    let capacity = sc.sc_capacity.load(Ordering::Relaxed);

    lp.d_secsize = DEV_BSIZE as u32;
    dl_setdsize(lp, capacity);
    lp.d_ntracks = u32::from(params.heads.max(1));
    lp.d_nsectors = u32::from(params.sectors.max(1));
    lp.d_secpercyl = lp.d_ntracks * lp.d_nsectors;
    lp.d_ncylinders = (capacity / u64::from(lp.d_secpercyl)) as u32;
    if sc.drive().with(|d| d.ata_vers) == Some(-1) {
        lp.d_type = DTYPE_ST506;
        strncpy(&mut lp.d_typename, b"ST506/MFM/RLL");
    } else {
        lp.d_type = DTYPE_ESDI;
        strncpy(&mut lp.d_typename, b"ESDI/IDE disk");
    }
    strncpy(&mut lp.d_packname, &params.model);
    lp.d_version = 1;

    lp.d_magic = DISKMAGIC;
    lp.d_magic2 = DISKMAGIC;
    lp.d_checksum = dkcksum(lp);
}

/// `wdgetdisklabel`: fabricate a default disk label, and try to read the correct one.
fn wdgetdisklabel<G: ProcGlue>(
    dev: Dev,
    sc: &WdSoftc,
    lp: &mut Disklabel,
    spoofonly: bool,
) -> Result<(), Errno> {
    wdgetdefaultlabel(sc, lp);

    // The label that wdstrategy checks the reads below against.
    if sc.sc_dk.openmask() == 0 {
        wd_incore_label(sc, lp);
    }

    sc.set_up_again();
    let mut io = label_io;
    let error = readdisklabel::<G>(disklabeldev(dev), &mut io, lp, spoofonly);
    sc.set_up_again();
    error
}

/// The label code's strategy routine ([`wdstrategy`], then `biowait`).
fn label_io(t: BufRef) -> (BufRef, Result<(), Errno>) {
    let Some(r) = t.counted() else {
        kpanic(format_args!("wd: a label buffer outside the cache"));
    };
    wdstrategy(t);
    biowait(r)
}

/// The label in core for the reads of the disk's own: `lp` as `initdisklabel` leaves it.
///
/// Never inlined: its copy is off the stack before the label is read.
#[inline(never)]
fn wd_incore_label(sc: &WdSoftc, lp: &Disklabel) {
    let mut incore = *lp;
    if initdisklabel(&mut incore).is_ok() {
        sc.sc_dk.label_store(&incore);
    }
}

/// The ioctl's answer `v` in its argument: `EINVAL` for one too short, which the ioctl layer's never is.
fn ioctl_ret<T: AbiPod>(addr: &mut [u8], v: &T) -> Result<(), Errno> {
    if pod::put(addr, 0, v) {
        Ok(())
    } else {
        Err(Errno::EINVAL)
    }
}

/// `wdioctl`.
pub fn wdioctl<G: ProcGlue>(dev: Dev, cmd: u64, addr: &mut [u8], flag: i32) -> Result<(), Errno> {
    let dv = wdlookup(diskunit(dev)).ok_or(Errno::ENXIO)?;
    let sc = softc_of(&dv);

    if !sc.isset(WDF_LOADED) {
        return Err(Errno::EIO);
    }

    // exit: the handle's drop is device_unref.
    match cmd {
        DIOCRLDINFO => {
            let mut lp = label_alloc(M_TEMP);
            let _ = wdgetdisklabel::<G>(dev, sc, &mut lp, false);
            sc.sc_dk.label_store(&lp);
            Ok(())
        }

        DIOCGPDINFO => {
            let mut lp = label_alloc(M_TEMP);
            let _ = wdgetdisklabel::<G>(dev, sc, &mut lp, true);
            ioctl_ret(addr, &*lp)
        }

        DIOCGDINFO => {
            let mut lp = label_alloc(M_TEMP);
            sc.sc_dk.label(&mut lp);
            ioctl_ret(addr, &*lp)
        }

        DIOCGPART => {
            let pi = Partinfo {
                disklab: sc.sc_dk.label_ptr().addr(),
                part: sc.sc_dk.partition_ptr(diskpart(dev)).addr(),
            };
            ioctl_ret(addr, &pi)
        }

        DIOCWDINFO | DIOCSDINFO => {
            if flag & FWRITE == 0 {
                return Err(Errno::EBADF);
            }

            // Its drop is disk_unlock.
            let _lock = sc.sc_dk.lock()?;

            let mut nlp = label_alloc(M_TEMP);
            let arg = addr.get(..DISKLABEL_SIZE).ok_or(Errno::EINVAL)?;
            bytes_of_mut(core::slice::from_mut(&mut *nlp)).copy_from_slice(arg);
            let mut olp = label_alloc(M_TEMP);
            sc.sc_dk.label(&mut olp);
            setdisklabel(&mut olp, &mut nlp, sc.sc_dk.openmask())?;
            sc.sc_dk.label_store(&olp);
            sc.set_up_again();
            if cmd == DIOCWDINFO {
                let mut io = label_io;
                return writedisklabel(disklabeldev(dev), &mut io, &mut olp);
            }
            Ok(())
        }

        DIOCCACHESYNC => {
            if flag & FWRITE == 0 {
                return Err(Errno::EBADF);
            }
            wd_flushcache(sc, |c| sc.drive().exec(c))
        }

        _ => sc.drive().ioctl(cmd, addr, flag),
    }
}

/// `wdsize`: the size of a partition in `DEV_BSIZE` blocks (`d_psize`), -1 for a disk that cannot be
/// opened.
pub fn wdsize<G: ProcGlue>(dev: Dev) -> Daddr {
    let Some(dv) = wdlookup(diskunit(dev)) else {
        return -1;
    };
    let sc = softc_of(&dv);
    let part = diskpart(dev);
    let size = || {
        let g = sc.sc_dk.geom(part);
        g.sectoblk(g.psize) as Daddr
    };
    if rebooting() {
        return size();
    }

    let omask = sc.sc_dk.openmask() & (1u64 << part);
    if omask == 0 && wdopen::<G>(dev, S_IFBLK as i32).is_err() {
        return -1;
    }
    let size = size();
    if omask == 0 && wdclose(dev, S_IFBLK as i32).is_err() {
        return -1;
    }
    size
}

/// `wddump`: dump core after a system crash: `size` bytes at the kernel address `va` into the partition
/// of `dev`, from its block `blkno`. Polled.
pub fn wddump(dev: Dev, blkno: Daddr, va: usize, size: usize) -> Result<(), Errno> {
    // Check if recursive dump; if so, punt.
    if WDDOINGADUMP.swap(true, Ordering::Relaxed) {
        return Err(Errno::EFAULT);
    }
    let unit = i32::try_from(diskunit(dev)).ok();
    let rv = unit
        .and_then(|unit| WD_UNITS.get(unit))
        .filter(|dv| softc_of(dv).sc_dk.is_attached())
        .ok_or(Errno::ENXIO)
        .and_then(|dv| wddump_write(softc_of(&dv), diskpart(dev), blkno, va, size));
    WDDOINGADUMP.store(false, Ordering::Relaxed);
    rv
}

/// The body of [`wddump`] under its recursion flag.
fn wddump_write(
    sc: &WdSoftc,
    part: u32,
    blkno: Daddr,
    va: usize,
    size: usize,
) -> Result<(), Errno> {
    let drv = sc.drive();
    // Make sure it was initialized.
    if drv.with(|d| d.state) != Some(DriveState::Ready) {
        return Err(Errno::ENXIO);
    }

    // Convert to disk sectors. Request must be a multiple of size.
    let g = sc.sc_dk.geom(part);
    let secsize = g.secsize as usize;
    if secsize < DEV_BSIZE || !size.is_multiple_of(secsize) {
        return Err(Errno::EFAULT);
    }
    let nblks = (size / secsize) as u64;
    let blkno = u64::try_from(blkno).map_err(|_| Errno::EINVAL)? / g.blkspersec();

    // Check transfer bounds against partition size.
    if blkno.checked_add(nblks).is_none_or(|end| end > g.psize) {
        return Err(Errno::EINVAL);
    }

    // Recalibrate, if first dump transfer.
    if !WDDUMPRECALIBRATED.swap(true, Ordering::Relaxed) {
        drv.with(|d| d.state = DriveState::Recal);
    }

    // Its only other holder is an attachment.
    let mut held = WD_DUMP.lock_if_free().ok_or(Errno::EIO)?;
    let mut data = held.take().ok_or(Errno::EIO)?;

    let (mut flags, geom) = sc.addressing(&g);
    if sc.isset(WDF_LBA48) {
        flags |= ATA_LBA48;
    }
    let multi = sc.sc_multi.load(Ordering::Relaxed);
    let step = usize::from(multi) * secsize;
    let mut rv = Ok(());
    for off in (0..size).step_by(step) {
        let len = step.min(size - off);
        let b = data.buf();
        b.set_flags(B_WRITE);
        b.set_bcount(len as i64);
        b.set_data_addr(va + off);
        // Offset block number to start of partition.
        let to = blkno + g.poffset + (off / secsize) as u64;
        let mut bio = AtaBio::new(data, to, len, flags, multi, geom);
        rv = drv.polled(|ch, d| ch.bio_poll(d, &mut bio));
        rv = rv.and_then(|()| wddump_end(drv, &bio));
        data = bio.data;
        if rv.is_err() {
            break;
        }
    }
    data.buf().set_data_addr(0);
    *held = Some(data);
    rv
}

/// How a step of a dump ended, which is said when it failed.
fn wddump_end(drv: &DriveRef, bio: &AtaBio) -> Result<(), Errno> {
    match bio.error {
        AtaError::None => return Ok(()),
        AtaError::NoDev => return Err(Errno::ENXIO),
        AtaError::Fault => return Err(Errno::EFAULT),
        AtaError::Timeout => printf(format_args!("wddump: device timed out\n")),
        AtaError::Df => printf(format_args!("wddump: drive fault\n")),
        AtaError::Dma => printf(format_args!("wddump: DMA error\n")),
        AtaError::Error => match drv.with(|d| ata_perror(d, bio.r_error)) {
            Some(text) => printf(format_args!("wddump: {text}\n")),
            None => printf(format_args!("wddump: \n")),
        },
    }
    Err(Errno::EIO)
}

/// `wd_get_params`: asks the drive who it is, and keeps it. `run` runs the command. `None` when it did
/// not say and what it once said stays.
fn wd_get_params(
    sc: &WdSoftc,
    run: impl FnOnce(WdcCommand) -> Result<WdcCommand, CmdFail>,
) -> Result<Option<Box<AtaIdentify>>, CmdFail> {
    let drv = sc.drive();
    let drive_flags = drv.with(|d| d.drive_flags).unwrap_or(0);
    let id = match ata_get_params(drive_flags, run) {
        Ok(id) => id,
        Err(CmdFail::Again) => return Err(CmdFail::Again),
        // If we already have drive parameters, reuse them.
        Err(CmdFail::Err) if sc.sc_params.lock().cylinders != 0 => return Ok(None),
        Err(CmdFail::Err) => {
            // Mark it as pre-ATA
            drv.with(|d| d.ata_vers = -1);
            st506()
        }
    };
    *sc.sc_params.lock() = Params::of(&id);
    Ok(Some(id))
}

/// We `know' there's a drive here; just assume it's old. This geometry is only used to read the MBR and
/// print a (false) attach message.
///
/// Never inlined: its copy of the block is off the stack before anything is run with it.
#[inline(never)]
fn st506() -> Box<AtaIdentify> {
    let mut b = [0u8; 512];
    b[2 * W_MODEL..][..5].copy_from_slice(b"ST506");
    for (w, v) in [
        (W_CONFIG, ATA_CFG_FIXED),
        (W_CYLINDERS, 1024),
        (W_HEADS, 8),
        (W_SECTORS, 17),
        (W_MULTI, 1),
    ] {
        b[2 * w..][..2].copy_from_slice(&v.to_le_bytes());
    }
    Box::new(AtaIdentify::from_bytes(b))
}

/// `wd_flushcache`: what the drive has in its cache is written. `run` runs the command.
fn wd_flushcache(
    sc: &WdSoftc,
    run: impl FnOnce(WdcCommand) -> Result<WdcCommand, CmdFail>,
) -> Result<(), Errno> {
    // WDCC_FLUSHCACHE is here since ATA-4
    if sc.drive().with(|d| d.ata_vers).is_none_or(|v| v < 4) {
        return Err(Errno::EIO);
    }
    let name = sc.name();
    let Ok(c) = run(WdcCommand {
        r_command: if sc.isset(WDF_LBA48) {
            WDCC_FLUSHCACHE_EXT
        } else {
            WDCC_FLUSHCACHE
        },
        r_st_bmask: WDCS_DRDY,
        r_st_pmask: WDCS_DRDY,
        timeout: 30000, // 30s timeout
        ..WdcCommand::default()
    }) else {
        printf(format_args!(
            "{name}: flush cache command didn't complete\n"
        ));
        return Err(Errno::EIO);
    };
    if c.isset(AT_TIMEOU) {
        printf(format_args!("{name}: flush cache command timeout\n"));
    } else if c.isset(AT_ERROR) {
        // command not supported
        if c.r_error == WDCE_ABRT {
            return Err(Errno::ENODEV);
        }
        printf(format_args!(
            "{name}: flush cache command: error 0x{:x}\n",
            c.r_error
        ));
    } else if c.isset(AT_DF) {
        printf(format_args!("{name}: flush cache command: drive fault\n"));
    } else {
        return Ok(());
    }
    Err(Errno::EIO)
}

/// `wd_standby`: the drive stops. `run` runs the command.
fn wd_standby(sc: &WdSoftc, run: impl FnOnce(WdcCommand) -> Result<WdcCommand, CmdFail>) {
    let name = sc.name();
    let Ok(c) = run(WdcCommand {
        r_command: WDCC_STANDBY_IMMED,
        r_st_bmask: WDCS_DRDY,
        r_st_pmask: WDCS_DRDY,
        timeout: 30000, // 30s timeout
        ..WdcCommand::default()
    }) else {
        printf(format_args!("{name}: standby command didn't complete\n"));
        return;
    };
    if c.isset(AT_TIMEOU) {
        printf(format_args!("{name}: standby command timeout\n"));
    }
    if c.isset(AT_DF) {
        printf(format_args!("{name}: standby command: drive fault\n"));
    }
    // Ignore error register, it shouldn't report anything else than COMMAND ABORTED, which means the
    // device doesn't support standby
}

impl<G: ProcGlue> Driver for WdDriver<G> {
    const NAME: &'static [u8] = b"wd";
    const CLASS: Devclass = DV_DISK;
    const MODE: i32 = CD_COCOVM;
    type Bus = Wdc;
    type Softc = WdSoftc;

    fn units() -> &'static UnitTable {
        &WD_UNITS
    }

    fn softc(id: &Ident<'_>) -> WdSoftc {
        WdSoftc::new(id.xname)
    }

    fn probe(_parent: Option<&DevRef>, m: &Match, aa: &AtaAtapiAttach) -> i32 {
        wdprobe(m, aa)
    }

    fn attach(_parent: Option<&DevRef>, dev: &DevRef, sc: &WdSoftc, aa: &AtaAtapiAttach) {
        wdattach::<G>(dev, sc, aa);
    }

    fn detach(dev: &DevRef, sc: &WdSoftc, _flags: i32) -> Result<(), Errno> {
        wddetach::<G>(dev, sc);
        Ok(())
    }

    fn activate(_dev: &DevRef, sc: &WdSoftc, act: i32) -> Option<Result<(), Errno>> {
        wdactivate(sc, act);
        Some(Ok(()))
    }
}

impl<G: ProcGlue> CharDevice<G> for WdDev<G> {
    fn open(&self, dev: Dev, _oflags: i32, devtype: i32, _p: &Thread<G>) -> Result<(), Errno> {
        wdopen::<G>(dev, devtype)
    }

    fn close(
        &self,
        dev: Dev,
        _fflag: i32,
        devtype: i32,
        _p: Option<&Thread<G>>,
    ) -> Result<(), Errno> {
        wdclose(dev, devtype)
    }

    fn read(&self, dev: Dev, uio: &mut Uio<'_, G>, _ioflag: i32) -> Result<(), Errno> {
        wd_physio::<G>(dev, B_READ, uio)
    }

    fn write(&self, dev: Dev, uio: &mut Uio<'_, G>, _ioflag: i32) -> Result<(), Errno> {
        wd_physio::<G>(dev, B_WRITE, uio)
    }

    fn ioctl(
        &self,
        dev: Dev,
        cmd: u64,
        data: &mut [u8],
        fflag: i32,
        _p: &Thread<G>,
    ) -> Result<(), Errno> {
        wdioctl::<G>(dev, cmd, data, fflag)
    }

    fn kind(&self) -> DevKind {
        DevKind::Disk
    }
}

impl<G: ProcGlue> BlockDevice<G> for WdDev<G> {
    fn open(&self, dev: Dev, _oflags: i32, devtype: i32, _p: &Thread<G>) -> Result<(), Errno> {
        wdopen::<G>(dev, devtype)
    }

    fn close(
        &self,
        dev: Dev,
        _fflag: i32,
        devtype: i32,
        _p: Option<&Thread<G>>,
    ) -> Result<(), Errno> {
        wdclose(dev, devtype)
    }

    fn strategy(&self, bp: IoBuf) {
        wdstrategy(bp.into_owned());
    }

    fn ioctl(
        &self,
        dev: Dev,
        cmd: u64,
        data: &mut [u8],
        fflag: i32,
        _p: &Thread<G>,
    ) -> Result<(), Errno> {
        wdioctl::<G>(dev, cmd, data, fflag)
    }

    fn dump(&self, dev: Dev, blkno: Daddr, va: usize, size: usize) -> Result<(), Errno> {
        wddump(dev, blkno, va, size)
    }

    fn psize(&self, dev: Dev) -> Daddr {
        wdsize::<G>(dev)
    }

    fn kind(&self) -> DevKind {
        DevKind::Disk
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // Host tests of wd(4) over the scripted drives of `testwdc`, each attached through its channel's own
    // `wdcattach`: what attach says and asks; open, label and ioctls; a buffer to the drive and back;
    // errors, each with its tries; the numbers that need 48 bits; a disk that goes away with a buffer
    // that waits; and the dump, with a transfer of the machine's in course.
    use core::cell::RefCell;
    use std::format;
    use std::string::String;
    use std::sync::{Arc, Mutex, MutexGuard, mpsc};
    use std::vec::Vec;
    use std::{assert, assert_eq, thread, thread_local, vec};

    use super::*;
    use crate::dev::ata::atavar::{DRIVE_ATA, DRIVE_DMA};
    use crate::dev::autoconf::config_rootfound;
    use crate::dev::autoconf::tests::{add_row, root_install, row_loc};
    use crate::dev::device::{Aux, DV_DULL, FSTATE_STAR, Root, Typed};
    use crate::dev::ic::wdc::testwdc::{
        Back, GEOM, IDLE, Ide, Machine, NSECT, PIO, Reply, buffer, meanwhile, pattern, set_in_ddb,
        when_said,
    };
    use crate::dev::ic::wdc::{Channel, ChannelRef, WdcQueue, wdcattach, wdcdetach};
    use crate::dev::ic::wdcreg::{
        WDCC_CHECK_PWR, WDCC_IDENTIFY, WDCC_READ, WDCC_READMULTI, WDCC_READMULTI_EXT, WDCC_RECAL,
        WDCC_SETMULTI, WDCC_WRITEMULTI, WDCE_UNC, WDCS_CORR, WDCS_DWF, WDCS_ERR,
    };
    use crate::dev::ic::wdcvar::{DmaEnd, WDC_CAPABILITY_DATA16, WDC_CAPABILITY_DMA, WdcCaps};
    use crate::fs::buf::{B_BUSY, B_DONE};
    use crate::fs::testfs::TestGlue;
    use crate::testutil::{self, printf_count_here};
    use sysdefs::dev::disklabel::{RAW_PART, dl_getdsize, dl_getpsize, makediskdev};
    use sysdefs::file::stat::S_IFCHR;

    /// A controller's that has a DMA engine.
    const DMA: WdcCaps = WdcCaps {
        cap: WDC_CAPABILITY_DATA16 | WDC_CAPABILITY_DMA,
        ..PIO
    };

    /// The disk's row, and its controller's.
    static WD: Typed<WdDriver<TestGlue>> = Typed::NEW;
    static AT_ROOT: Typed<AtRoot> = Typed::NEW;
    static AT_UNITS: UnitTable = UnitTable::new();

    thread_local! {
        /// The channel that the controller attaches with.
        static MADE: RefCell<Option<(ChannelRef, Box<Channel>)>> = const { RefCell::new(None) };
    }

    /// `wdc0 at root`.
    struct AtRoot;
    impl Driver for AtRoot {
        const NAME: &'static [u8] = b"wdc";
        const CLASS: Devclass = DV_DULL;
        type Bus = Root;
        type Softc = ();
        fn units() -> &'static UnitTable {
            &AT_UNITS
        }
        fn softc(_id: &Ident<'_>) {}
        fn probe(_parent: Option<&DevRef>, _m: &Match, _args: &()) -> i32 {
            1
        }
        fn attach(_parent: Option<&DevRef>, dev: &DevRef, _sc: &(), _args: &()) {
            let (ch, c) = MADE.with(|m| m.borrow_mut().take()).expect("a channel");
            wdcattach(dev, &ch, c);
        }
    }

    /// `wd0` on `wdc0`.
    struct Wd {
        m: Machine,
        ch: ChannelRef,
        wdc: DevRef,
        _mem: MutexGuard<'static, ()>,
    }

    /// `wd0c`.
    fn raw() -> Dev {
        makediskdev(0, 0, RAW_PART)
    }

    impl Wd {
        /// The disk attached, once `first` has said what its bus is like.
        fn new(first: impl FnOnce(&mut Ide)) -> Self {
            Self::with(PIO, first)
        }

        /// The same on a controller that can do `caps`.
        fn with(caps: WdcCaps, first: impl FnOnce(&mut Ide)) -> Self {
            let m = Machine::new();
            root_install(&AT_ROOT);
            let mem = testutil::bufcache_install(4 << 20, 64);
            crate::dev::disk::disk_test_reset();
            WDDUMPRECALIBRATED.store(false, Ordering::Relaxed);
            add_row(row_loc(&WD, &[0], &[-1, -1], 0, FSTATE_STAR, 0));
            first(&mut m.ide());
            let ch = ChannelRef::new(&WdcQueue::new().expect("a queue"), 0);
            m.keep(&ch);
            MADE.with(|at| *at.borrow_mut() = Some((ch.clone(), m.channel(caps))));
            let wdc = config_rootfound(b"wdc", &Aux::Typed(&())).expect("wdc0");
            Self {
                m,
                ch,
                wdc,
                _mem: mem,
            }
        }

        /// The same, open.
        fn open(first: impl FnOnce(&mut Ide)) -> Self {
            let wd = Self::new(first);
            assert_eq!(
                wd.asleep(|| wdopen::<TestGlue>(raw(), S_IFCHR as i32)),
                Ok(())
            );
            wd.m.ide().said.clear();
            wd
        }

        /// Runs `f`, whose sleeps the drive ends.
        fn asleep<R>(&self, f: impl FnOnce() -> R) -> R {
            let (serve, ch) = (self.m.server(), self.ch.clone());
            testutil::on_sleep(Some(Box::new(move || {
                serve(&ch);
            })));
            let r = f();
            testutil::on_sleep(None);
            r
        }

        fn dev(&self) -> DevRef {
            WD_UNITS.get(0).expect("wd0")
        }

        /// The drive is an ATA-4 one, as its controller finds by its modes.
        fn ata4(&self) {
            self.ch.drive_ref(0).with(|d| d.ata_vers = 4);
        }

        /// The time of a transfer that waits is over; whether one did.
        fn restart(&self) -> bool {
            let dv = self.dev();
            let waited = softc_of(&dv).sc_restart_timeout.del();
            if waited {
                wdrestart(dv.softc());
            }
            waited
        }
    }

    /// `len` bytes of `fill` for sector `blkno`, queued: their header and themselves.
    fn queue(blkno: Daddr, len: usize, read: bool, fill: u8) -> (&'static Buf, &'static [u8]) {
        let page: &'static mut [u8] = vec![fill; len].leak();
        let bp: &'static Buf = Box::leak(Box::new(Buf::new()));
        bp.set_data_addr(page.as_mut_ptr().expose_provenance());
        bp.set_dev(raw());
        bp.set_blkno(blkno);
        bp.set_bcount(len as i64);
        bp.set(B_BUSY | if read { B_READ } else { B_WRITE });
        wdstrategy(BufRef::foreign(bp));
        (bp, page)
    }

    /// A transfer that is not the disk's: sector `blkno`, read.
    fn other(blkno: u64) -> AtaBio {
        AtaBio::new(buffer(512, 0), blkno, 512, ATA_LBA | ATA_READ, 1, GEOM)
    }

    /// How a buffer ended.
    fn end(bp: &Buf) -> (bool, Option<Errno>, usize) {
        (bp.isset(B_DONE), bp.error(), bp.resid())
    }

    /// The bytes of sector `lba` of a disk that nobody wrote.
    fn sector(lba: u64) -> Vec<u8> {
        (0..256)
            .flat_map(|i| pattern(lba, i).to_le_bytes())
            .collect()
    }

    #[test]
    fn a_model_s_blanks() {
        for (model, out) in [
            (&b"QEMU HARDDISK   "[..], "QEMU HARDDISK"),
            (b"  A   B", " A B"),
            (b"A\0B", "A"),
            (b"", ""),
            (
                b"0123456789012345678901234567890123456789",
                "0123456789012345678901234567890123456789",
            ),
        ] {
            let mut field = [b' '; MODEL];
            field[..model.len()].copy_from_slice(model);
            let mut buf = [0; MODEL];
            let n = squeeze(&field, &mut buf);
            assert_eq!(&buf[..n], out.as_bytes());
        }
    }

    /// What attach prints, what it asks, and what a drive that has more is told.
    #[test]
    fn an_attachment() {
        let wd = Wd::new(|ide| ide.disks[0].ident[82] = WDC_CMD1_AHEAD | WDC_CMD1_CACHE);
        for line in [
            "wd0 at wdc0 channel 0 drive 0: <QEMU HARDDISK>\n",
            "wd0: 16-sector PIO, LBA, 9MB, 20000 sectors\n",
        ] {
            assert_eq!(printf_count_here(line), 1, "{line}");
        }
        let said = &wd.m.ide().said;
        let asked: Vec<_> = said.iter().map(|s| (s.cmd, s.features)).collect();
        assert!(asked.ends_with(&[
            (SET_FEATURES, WDSF_READAHEAD_EN),
            (SET_FEATURES, WDSF_EN_WR_CACHE),
            (WDCC_SEC_FREEZE_LOCK, 0),
        ]));
        assert!(wdlookup(0).is_some() && wdlookup(1).is_none());
        // Its channel was told its name.
        let drv = wd.ch.drive_ref(0);
        assert_eq!(
            drv.with(|d| format!("{}", d.name())),
            Some(String::from("wd0"))
        );
    }

    /// A drive that refuses to say who it is is an old one, and one that has no geometry gets one of
    /// each: nothing divides by what it said.
    #[test]
    fn a_drive_without_a_geometry() {
        let wd = Wd::open(|ide| {
            for _ in 0..4 {
                ide.next(WDCC_IDENTIFY, Reply::Fails(IDLE | WDCS_ERR, WDCE_ABRT));
            }
        });
        for line in [
            ": <ST506>\n",
            "wd0: 1-sector PIO, CHS, 68MB, 1024 cyl, 8 head, 17 sec, 139264 sectors\n",
        ] {
            assert_eq!(printf_count_here(line), 1, "{line}");
        }
        let dv = wd.dev();
        let mut lp = Disklabel::zeroed();
        wdgetdefaultlabel(softc_of(&dv), &mut lp);
        assert_eq!((lp.d_type, lp.d_secpercyl), (DTYPE_ST506, 8 * 17));
        assert!(lp.d_typename.starts_with(b"ST506/MFM/RLL\0"));
        drop(wd);

        let wd = Wd::open(|ide| {
            ide.disks[0].ident[W_HEADS] = 0;
            ide.disks[0].ident[W_SECTORS] = 0;
        });
        let dv = wd.dev();
        wdgetdefaultlabel(softc_of(&dv), &mut lp);
        assert_eq!((lp.d_ntracks, lp.d_nsectors, lp.d_secpercyl), (1, 1, 1));
        assert_eq!((lp.d_type, lp.d_ncylinders), (DTYPE_ESDI, NSECT));
    }

    /// The sizes that take two words, or a product of more than 32 bits.
    #[test]
    fn a_big_drive_s_size() {
        for (words, size) in [
            (vec![(60, 0xffff), (61, 0xffff)], 0xffff_ffff),
            (
                vec![(49, 0), (1, 0xffff), (3, 0xff), (6, 0xffff)],
                0xffff * 0xff * 0xffff_u64,
            ),
            (
                vec![
                    (W_CMD2_EN, ATAPI_CMD2_48AD),
                    (100, 1),
                    (101, 2),
                    (102, 3),
                    (103, 0),
                ],
                0x3_0002_0001,
            ),
        ] {
            let wd = Wd::new(|ide| {
                for (w, v) in words {
                    ide.disks[0].ident[w] = v;
                }
            });
            let dv = wd.dev();
            let mut lp = Disklabel::zeroed();
            wdgetdefaultlabel(softc_of(&dv), &mut lp);
            assert_eq!(dl_getdsize(&lp), size);
        }
    }

    /// A buffer to the drive and back, and those that never get there.
    #[test]
    fn reads_and_writes() {
        let wd = Wd::new(|_| {});
        // Nobody opened it.
        let (bp, _) = queue(0, 512, true, 0);
        assert_eq!(end(bp), (true, Some(Errno::EIO), 512));
        drop(wd);

        let wd = Wd::open(|_| {});
        let (one, page) = queue(7, 1024, true, 0);
        let (two, _) = queue(30, 20 * 512, false, 0xa5);
        assert!(!one.isset(B_DONE) && !two.isset(B_DONE));
        wd.m.serve(&wd.ch);
        assert_eq!((end(one), end(two)), ((true, None, 0), (true, None, 0)));
        assert_eq!(page, [sector(7), sector(8)].concat());
        let asked = wd.m.ide().heard();
        assert_eq!(
            asked,
            [WDCC_RECAL, WDCC_SETMULTI, WDCC_READMULTI, WDCC_WRITEMULTI]
        );
        {
            let ide = wd.m.ide();
            let media = &ide.disks[0].media;
            assert!(media.keys().copied().eq(30..50));
            assert!(media.values().flatten().all(|&w| w == 0xa5a5));
        }

        // The last sector; past it there is the end, and further away an error.
        let last = Daddr::from(NSECT) - 1;
        let (bp, page) = queue(last, 1024, true, 0xee);
        wd.m.serve(&wd.ch);
        assert_eq!((end(bp), bp.bcount()), ((true, None, 0), 512));
        assert_eq!(page[..512], sector(last as u64));
        assert!(page[512..].iter().all(|&b| b == 0xee));
        assert_eq!(end(queue(last + 1, 512, true, 0).0), (true, None, 512));
        assert_eq!(
            end(queue(last + 2, 512, true, 0).0),
            (true, Some(Errno::EINVAL), 512)
        );
        // More sectors than a byte counts.
        let n = 256 * 512;
        assert_eq!(end(queue(0, n, true, 0).0), (true, Some(Errno::EINVAL), n));
        assert!(wd.m.ide().disks[0].media.len() == 20);
    }

    /// An error, with its try and its correction; and one that stays, sector by sector at the end.
    #[test]
    fn errors_and_their_tries() {
        let wd = Wd::open(|_| {});
        wd.m.ide()
            .next(WDCC_READMULTI, Reply::Fails(IDLE | WDCS_ERR, WDCE_UNC));
        let (bp, page) = queue(7, 1024, true, 0);
        wd.m.serve(&wd.ch);
        assert!(!bp.isset(B_DONE));
        assert!(wd.restart());
        wd.m.serve(&wd.ch);
        assert_eq!(end(bp), (true, None, 0));
        assert_eq!(page, [sector(7), sector(8)].concat());
        assert!(!wd.restart());
        let line = "wd0c: uncorrectable data error reading fsbn 7 of 7-8 \
                    (wd0 bn 7; cn 0 tn 0 sn 7), retrying\n";
        assert_eq!(printf_count_here(line), 1);
        assert_eq!(printf_count_here("wd0: soft error (corrected)\n"), 1);

        // The next one begins its tries again: six times in all, the last two a sector at a time.
        wd.m.ide().said.clear();
        for cmd in [WDCC_READMULTI, WDCC_READ] {
            for _ in 0..if cmd == WDCC_READ { 2 } else { 4 } {
                wd.m.ide().next(cmd, Reply::Fails(IDLE | WDCS_DWF, 0));
            }
        }
        let (bp, _) = queue(9, 1024, true, 0);
        let (after, _) = queue(40, 512, true, 0);
        let mut tries = 1;
        wd.m.serve(&wd.ch);
        while wd.restart() {
            tries += 1;
            wd.m.serve(&wd.ch);
        }
        assert_eq!(tries, 6);
        assert_eq!(end(bp), (true, Some(Errno::EIO), 1024));
        assert_eq!(end(after), (true, None, 0), "what was behind it");
        let count = printf_count_here("wd0c: device fault reading fsbn 9 of 9-10 ");
        assert_eq!(count, 6);
        let said: Vec<_> = {
            let ide = wd.m.ide();
            let reads = ide
                .said
                .iter()
                .filter(|s| matches!(s.cmd, WDCC_READ | WDCC_READMULTI));
            reads.map(|s| (s.lba, s.count)).collect()
        };
        assert_eq!(
            said,
            [(9, 2), (9, 2), (9, 2), (9, 2), (9, 1), (9, 1), (40, 1)]
        );
    }

    /// After an error both drives are waited for before the error is said and before either is told
    /// anything: here drive 0 does not come back, and drive 1 has its transfer only then.
    #[test]
    fn a_reset_waits_for_the_drives() {
        let wd = Wd::open(|ide| ide.disks[1].there = true);
        wd.ch.drive_ref(1).with(|d| d.drive_flags = DRIVE_ATA);
        wd.m.ide()
            .next(WDCC_READMULTI, Reply::Fails(IDLE | WDCS_ERR, WDCE_UNC));
        let (bp, _) = queue(7, 1024, true, 0);
        let back = Back::new();
        let d = wd.ch.drive_ref(1);
        assert!(d.bio(other(1), Back::owner(&back)).is_none());
        // Drive 0 takes ten times what a reset may.
        wd.m.ide().disks[0].resets = 310_000_000;
        let resets = wd.m.ide().resets;
        while wd.m.ide().resets == resets {
            let t = wd.m.ide().now;
            let heard = wd.m.ide().said.len();
            let bus = wd.m.bus();
            meanwhile(move || {
                let ide = bus();
                let (reset, now, said) = (ide.resets > resets, ide.now, ide.said.len());
                drop(ide);
                if reset && now - t < 31_000_000 {
                    assert_eq!(said, heard, "a command before the drives are back");
                    assert_eq!(printf_count_here("reading fsbn 7"), 0);
                }
            });
            assert!(wd.m.wait_intr());
            assert_eq!(wd.ch.intr(), 1);
            if wd.m.ide().resets > resets {
                assert!(wd.m.ide().now - t >= 31_000_000);
            }
        }
        let lines = "wdc0 channel 0: reset failed for drive 0\n\
                     wd0c: uncorrectable data error reading fsbn 7 of 7-8 \
                     (wd0 bn 7; cn 0 tn 0 sn 7), retrying\n";
        assert_eq!(printf_count_here(lines), 1);
        assert!(!bp.isset(B_DONE));
        let next = wd.m.ide().said.last().map(|s| (s.drive, s.cmd));
        assert_eq!(next, Some((1, WDCC_RECAL)));
    }

    /// What is no error: the media change bits alone, and what the drive corrected.
    #[test]
    fn errors_that_are_none() {
        let wd = Wd::open(|_| {});
        wd.m.ide()
            .next(WDCC_READMULTI, Reply::Also(WDCS_ERR, WDCE_MC | WDCE_MCR));
        let (bp, _) = queue(7, 1024, true, 0);
        wd.m.serve(&wd.ch);
        assert_eq!(end(bp), (true, None, 0));
        assert_eq!(printf_count_here("wd0: soft error (corrected)\n"), 0);
        wd.m.ide().next(WDCC_READMULTI, Reply::Also(WDCS_CORR, 0));
        let (bp, _) = queue(7, 1024, true, 0);
        wd.m.serve(&wd.ch);
        assert_eq!(end(bp), (true, None, 0));
        assert_eq!(printf_count_here("wd0: soft error (corrected)\n"), 1);
    }

    /// 48 bits when the number, or the count, needs them.
    #[test]
    fn where_28_bits_end() {
        let wd = Wd::open(|ide| {
            let id = &mut ide.disks[0].ident;
            id[W_CMD2_EN] = ATAPI_CMD2_48AD;
            id[61] = 0x0fff;
            id[100] = 0x10;
            id[101] = 0x1000;
        });
        for (blkno, cmd) in [
            (0x0fff_fffd, WDCC_READMULTI),
            (0x0fff_fffe, WDCC_READMULTI_EXT),
            (0x0fff_ffff, WDCC_READMULTI_EXT),
        ] {
            let (bp, page) = queue(blkno, 1024, true, 0);
            wd.m.serve(&wd.ch);
            assert_eq!(end(bp), (true, None, 0), "{blkno:#x}");
            assert_eq!(page[..512], sector(blkno as u64));
            let said = *wd.m.ide().said.last().expect("a command");
            assert_eq!((said.cmd, said.lba), (cmd, blkno as u64));
        }
    }

    /// The label and the ioctls.
    #[test]
    fn open_close_and_ioctls() {
        let wd = Wd::new(|_| {});
        let mut data = vec![0u8; DISKLABEL_SIZE];
        let ioctl = |cmd, data: &mut [u8], flag| wdioctl::<TestGlue>(raw(), cmd, data, flag);
        assert_eq!(ioctl(DIOCGDINFO, &mut data, 0), Err(Errno::EIO));
        assert_eq!(
            wdopen::<TestGlue>(makediskdev(0, 1, 2), 0),
            Err(Errno::ENXIO)
        );
        assert_eq!(
            wd.asleep(|| wdopen::<TestGlue>(raw(), S_IFCHR as i32)),
            Ok(())
        );
        // A partition that is not there.
        let d = makediskdev(0, 0, 3);
        assert_eq!(
            wd.asleep(|| wdopen::<TestGlue>(d, S_IFCHR as i32)),
            Err(Errno::ENXIO)
        );

        assert_eq!(ioctl(DIOCGDINFO, &mut data, 0), Ok(()));
        let lp = pod::at::<Disklabel>(&data, 0).expect("a label");
        assert!(lp.d_typename.starts_with(b"ESDI/IDE disk"));
        assert!(lp.d_packname.starts_with(b"QEMU HARDDISK"));
        assert_eq!(
            dl_getpsize(&lp.d_partitions[RAW_PART as usize]),
            u64::from(NSECT)
        );
        assert_eq!(wdsize::<TestGlue>(raw()), Daddr::from(NSECT));
        assert_eq!(ioctl(DIOCGDINFO, &mut [0; 8], 0), Err(Errno::EINVAL));

        assert_eq!(ioctl(DIOCSDINFO, &mut data, 0), Err(Errno::EBADF));
        assert_eq!(ioctl(DIOCSDINFO, &mut data, FWRITE), Ok(()));
        let again = wd.ch.drive_ref(0).with(|d| d.isset(DRIVE_RESET));
        assert_eq!(again, Some(true), "the drive is set up by its new label");
        let mut pi = vec![0u8; size_of::<Partinfo>()];
        assert_eq!(ioctl(DIOCGPART, &mut pi, 0), Ok(()));
        assert_ne!(pod::at::<Partinfo>(&pi, 0).expect("partinfo").disklab, 0);

        // The flush: refused to who only reads; done; refused by the drive; a fault.
        let sync = |flag| wd.asleep(|| ioctl(DIOCCACHESYNC, &mut [0; 4], flag));
        assert_eq!(sync(0), Err(Errno::EBADF));
        // A drive that is not known to be of ATA-4 is not asked.
        assert_eq!(sync(FWRITE), Err(Errno::EIO));
        wd.ata4();
        wd.m.ide().said.clear();
        assert_eq!(sync(FWRITE), Ok(()));
        assert_eq!(wd.m.ide().heard(), [WDCC_FLUSHCACHE]);
        for (reply, e, line) in [
            (
                Reply::Fails(IDLE | WDCS_ERR, WDCE_ABRT),
                Errno::ENODEV,
                None,
            ),
            (
                Reply::Fails(IDLE | WDCS_ERR, WDCE_UNC),
                Errno::EIO,
                Some("wd0: flush cache command: error 0x40\n"),
            ),
            (
                Reply::Fails(IDLE | WDCS_DWF, 0),
                Errno::EIO,
                Some("wd0: flush cache command: drive fault\n"),
            ),
        ] {
            wd.m.ide().next(WDCC_FLUSHCACHE, reply);
            assert_eq!(sync(FWRITE), Err(e));
            assert!(line.is_none_or(|l| printf_count_here(l) == 1), "{line:?}");
        }
        // The last close flushes too.
        wd.m.ide().said.clear();
        assert_eq!(wd.asleep(|| wdclose(raw(), S_IFCHR as i32)), Ok(()));
        assert_eq!(wd.m.ide().heard(), [WDCC_FLUSHCACHE]);
    }

    /// The machine goes down, and comes back.
    #[test]
    fn power() {
        let wd = Wd::open(|_| {});
        let dv = wd.dev();
        wd.ata4();
        wdactivate(softc_of(&dv), DVACT_POWERDOWN);
        assert_eq!(wd.m.ide().heard(), [WDCC_FLUSHCACHE]);
        let resets = wd.m.ide().resets;
        wdactivate(softc_of(&dv), DVACT_RESUME);
        assert_eq!(wd.m.ide().resets, resets + 2);
        assert_eq!(wd.m.ide().heard(), [WDCC_IDENTIFY]);
        // It is set up again by its next transfer.
        let (bp, _) = queue(7, 512, true, 0);
        wd.m.serve(&wd.ch);
        assert_eq!(end(bp), (true, None, 0));
        assert_eq!(wd.m.ide().heard()[0], WDCC_RECAL);
    }

    /// The disk goes away with a buffer that waits to be tried again and one behind it: both end.
    #[test]
    fn a_disk_that_goes_away() {
        let wd = Wd::open(|_| {});
        wd.m.ide()
            .next(WDCC_READMULTI, Reply::Fails(IDLE | WDCS_ERR, WDCE_UNC));
        let (one, _) = queue(7, 1024, true, 0);
        let (two, _) = queue(9, 1024, true, 0);
        wd.m.serve(&wd.ch);
        assert!(!one.isset(B_DONE) && !two.isset(B_DONE));
        assert_eq!(wdcdetach(&wd.wdc, &wd.ch, 0), Ok(()));
        // The residual count is the transfer's: the second never was one.
        assert_eq!(end(one), (true, Some(Errno::ENXIO), 1024));
        assert_eq!(end(two), (true, Some(Errno::ENXIO), 0));
        assert!(wdlookup(0).is_none());
        assert_eq!(
            end(queue(7, 512, true, 0).0),
            (true, Some(Errno::ENXIO), 512)
        );
        assert_eq!(wdopen::<TestGlue>(raw(), 0), Err(Errno::ENXIO));
    }

    /// The same while another processor has a transfer of the disk's that failed and did not give it
    /// back yet: who detaches waits for it, and it is not tried again.
    #[test]
    fn a_disk_that_goes_away_meanwhile() {
        let wd = Wd::with(DMA, |_| {});
        assert_eq!(
            wd.asleep(|| wdopen::<TestGlue>(raw(), S_IFCHR as i32)),
            Ok(())
        );
        let (d, back) = (wd.ch.drive_ref(0), Back::new());
        d.with(|d| d.set(DRIVE_DMA));
        wd.m.ide().talks = true;
        assert!(d.bio(other(0), Back::owner(&back)).is_none());
        let (bp, _) = queue(7, 1024, true, 0);
        let (behind, _) = queue(9, 1024, true, 0);
        // The recalibration, and then the read.
        assert!(wd.m.wait_intr());
        assert_eq!(wd.ch.intr(), 1);
        assert!(wd.m.wait_intr());
        wd.m.ide().dma_ends.push_back(DmaEnd::Over(true));
        // As that one is back the drive stops: the disk's first is not ready for its command.
        wd.m.ide().next(WDCC_CHECK_PWR, Reply::Hangs);
        *back.then.lock().expect("then") = Some(Box::new(move |_| {
            let hung = d.polled(|ch, n| ch.command_short(n, WDCC_CHECK_PWR));
            assert_eq!(hung, Ok(()));
        }));

        let resets = wd.m.ide().resets;
        let (at, here) = mpsc::channel();
        let (go, going) = mpsc::channel();
        let (ch, processor) = (wd.ch.clone(), wd.m.processor());
        let other = thread::spawn(move || {
            processor();
            when_said(move || {
                at.send(()).expect("who detaches");
                going.recv().expect("who detaches");
            });
            ch.intr()
        });
        here.recv().expect("the other processor");
        testutil::on_sleep(Some(Box::new(move || {
            go.send(()).expect("the other processor");
        })));
        assert_eq!(wdcdetach(&wd.wdc, &wd.ch, 0), Ok(()));
        testutil::on_sleep(None);
        assert_eq!(other.join().expect("the other processor"), 1);
        // Who let the lock go last said it.
        assert_eq!(printf_count_here("wdc0:0:0: not ready"), 1);
        assert_eq!(back.take()[0].error, AtaError::None);
        assert_eq!(end(bp), (true, Some(Errno::ENXIO), 1024));
        assert_eq!(end(behind).1, Some(Errno::ENXIO));
        assert_eq!(wd.m.ide().resets, resets);
        assert!(wdlookup(0).is_none());
    }

    /// No memory for a transfer: it is tried in a second, or, when the drive is going away, answered
    /// at once.
    #[test]
    fn no_memory_for_a_transfer() {
        let wd = Wd::open(|_| {});
        let dv = wd.dev();
        testutil::fail_pool("wdcxfer", 1);
        let (bp, _) = queue(7, 1024, true, 0);
        assert!(!bp.isset(B_DONE) && softc_of(&dv).sc_restart_timeout.pending());
        assert!(wd.restart());
        wd.m.serve(&wd.ch);
        assert_eq!(end(bp), (true, None, 0));

        let (back, late) = (Back::new(), Arc::new(Mutex::new(Vec::new())));
        let d = wd.ch.drive_ref(0);
        assert!(d.bio(other(0), Back::owner(&back)).is_none());
        let asked = late.clone();
        *back.then.lock().expect("then") = Some(Box::new(move |_| {
            testutil::fail_pool("wdcxfer", 2);
            for blkno in [7, 9] {
                let (bp, _) = queue(blkno, 1024, true, 0);
                asked.lock().expect("late").push(end(bp));
            }
        }));
        assert_eq!(wdcdetach(&wd.wdc, &wd.ch, 0), Ok(()));
        assert_eq!(back.take()[0].error, AtaError::NoDev);
        let gone = (true, Some(Errno::ENXIO), 1024);
        assert_eq!(*late.lock().expect("late"), [gone, gone]);
        assert!(!softc_of(&dv).sc_restart_timeout.pending());
    }

    /// A dump, with a transfer of the machine's in course: that is forgotten and the memory written.
    #[test]
    fn a_dump() {
        let wd = Wd::new(|_| {});
        let image: &[u8] = (0..20 * 512)
            .map(|i| (i / 512) as u8)
            .collect::<Vec<_>>()
            .leak();
        let va = image.as_ptr().expose_provenance();
        // The drive was never used: it is not written.
        let dump = |blkno, size| wddump(raw(), blkno, va, size);
        assert_eq!(dump(100, 512), Err(Errno::ENXIO));
        assert_eq!(
            wd.asleep(|| wdopen::<TestGlue>(raw(), S_IFCHR as i32)),
            Ok(())
        );
        let (bp, _) = queue(7, 512, true, 0);
        wd.m.serve(&wd.ch);
        assert_eq!(end(bp), (true, None, 0));

        // What cannot be written, and no failure is the last one's.
        assert_eq!(dump(100, 100), Err(Errno::EFAULT));
        assert_eq!(dump(Daddr::from(NSECT), 512), Err(Errno::EINVAL));
        assert_eq!(dump(Daddr::from(NSECT) - 1, 1024), Err(Errno::EINVAL));
        assert_eq!(dump(-1, 512), Err(Errno::EINVAL));
        assert_eq!(wddump(makediskdev(0, 1, 2), 0, va, 512), Err(Errno::ENXIO));

        let (bp, _) = queue(7, 1024, true, 0);
        set_in_ddb(true);
        wd.m.ide().said.clear();
        assert_eq!(dump(100, image.len()), Ok(()));
        assert!(!bp.isset(B_DONE), "nobody is told any more");
        for (i, s) in image.chunks(512).enumerate() {
            let ide = wd.m.ide();
            let words = &ide.disks[0].media[&(100 + i as u64)];
            assert!(
                words.iter().all(|w| w.to_le_bytes() == [s[0]; 2]),
                "sector {i}"
            );
        }
        let counts: Vec<_> = {
            let ide = wd.m.ide();
            let writes = ide.said.iter().filter(|s| s.cmd == WDCC_WRITEMULTI);
            writes.map(|s| (s.lba, s.count)).collect()
        };
        assert_eq!(counts, [(100, 16), (116, 4)]);

        // An error ends it, and is said.
        wd.m.ide()
            .next(WDCC_WRITEMULTI, Reply::Fails(IDLE | WDCS_DWF, 0));
        assert_eq!(dump(200, 1024), Err(Errno::EIO));
        assert_eq!(printf_count_here("wddump: drive fault\n"), 1);
        assert_eq!(dump(200, 1024), Ok(()));
        set_in_ddb(false);
    }
}
/* </TESTS> */
