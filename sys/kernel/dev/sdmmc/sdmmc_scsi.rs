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
 * Copyright (c) 2006 Uwe Stuehler <uwe@openbsd.org>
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
//! A SCSI adapter emulation to access SD/MMC memory cards: each card found in the slot is a
//! target of a `scsibus` (target 0 is the host); INQUIRY, READ CAPACITY and the no-op
//! commands are answered at once, READ and WRITE (6 and 10) are queued on the slot's task
//! thread, which runs them through `sdmmc_mem_read_block` and `sdmmc_mem_write_block`.
//!
//! Upstream: sys/dev/sdmmc/sdmmc_scsi.h @ 3ce1f3f79392
//! Upstream: sys/dev/sdmmc/sdmmc_scsi.c @ 3ce1f3f79392
//! LZ: sys/dev/sdmmc/sdmmc_scsi.rs@e8249449d905
//!
//! ## Deviations
//! - Bug 418 (docs/OPENBSD_BUGS.md): `sdmmc_scsi_detach` loops at `splbio` until the run
//!   queue is empty, but `sdmmc_stimeout` takes off it only a ccb whose task is still
//!   queued; a transfer the thread had taken, or a polled one waiting for the bus lock the
//!   detach holds, never leaves it, and the C's detach spins for ever. Here the detach walks
//!   the run queue once: every transfer still in its ccb (its runner, which takes it only
//!   under the bus lock, has not started) ends `XS_DRIVER_STUFFUP` at once, and the
//!   `scsibus` is detached with the bus lock released ([`sdmmc_scsi_free`]), so a
//!   polled caller that waited for the lock returns and gives its opening back before the
//!   midlayer's detach waits for it. A READ or WRITE that arrives after the walk ends
//!   `XS_DRIVER_STUFFUP`; INQUIRY, READ CAPACITY and the no-ops are still answered from the
//!   targets' [`CardInfo`], copied at attach, until the `scsibus` is detached (the C, whose
//!   detach holds the bus lock throughout, never sees one).
//! - READ CAPACITY reports the card's `sector_size`, at most 512 bytes since the CSD's
//!   decode cuts it there (`sdmmc_mem.rs`), so the capacity and the READ and WRITE block
//!   counts (512 bytes) agree; the C reports the card's 1024 or 2048 on a host whose limit
//!   allows it (bug 416, docs/OPENBSD_BUGS.md; the user's answer of 2026-12-19).
//! - A target without a card in `sdmmc_minphys` gets `minphys` where the C dereferences NULL
//!   (the midlayer sends it only for the cards' targets).
//! - Not configured, as in GENERIC: `SDMMC_DEBUG` (the `DPRINTF`s) and `HIBERNATE`
//!   (`sdmmc_scsi_hibernate_io` is not written, as in nvme.rs and ahci.rs).
//!
//! ## Redesign
//! - `struct sdmmc_scsi_softc` ([`SdmmcScsiSoftc`]) is a counted handle the slot's bus holds
//!   (`sc_scsibus`, [`SdmmcBus::scbus`] under the bus lock) and the adapter
//!   ([`SdmmcAdapter`], `sdmmc_switch`) and the io pool's source ([`SdmmcIo`]) hold, so
//!   `scsi_cmd` reaches it with no lookup. The targets are [`CardInfo`]s copied from the
//!   functions at attach: what the C reads through `tgt->card` with no lock (the
//!   capacity, the sector size, the CID), and the function's name for the transfers.
//! - The ccbs are an array under `sc_ccb_mtx` ([`Ccbs`]) with a free and a run queue on one
//!   index link each (`kernel::base::idxq`, O(1) as the C's TAILQs). A ccb owns its
//!   transfer while it is queued (`ccb_xs` is the `XsBox`): whoever takes the box ends the
//!   transfer, the runner under the bus lock ([`sdmmc_complete_xs`], [`sdmmc_scsi_task`]),
//!   the time-out with the task still queued ([`sdmmc_stimeout`]) or the detach.
//! - A ccb's task is [`Task::Xs`] of its slot on the bus's task queue; its time-out is a
//!   `Timeout` per slot set once at attach with `(softc, slot)` (U365, as ahci's), armed with
//!   `xs.timeout` per queued command and deleted when the transfer ends; the detach waits
//!   for each with `del_barrier` and clears it, which breaks the softc's cycle through the
//!   timeouts' arguments.
//! - `sdmmc_scsi_detach` is two steps: [`sdmmc_scsi_detach`] under the bus lock (the walk
//!   of bug 418, the softc taken off the bus), then [`sdmmc_scsi_free`] with the lock
//!   released (`config_detach` of the `scsibus`, the time-outs, the last handles);
//!   `sdmmc_card_detach`, which holds the lock's guard by value, releases it between the two
//!   and takes it again to power the card down, so the C's order holds.
//! - [`sdmmc_start_xs`] arms the time-out and queues the task before it releases the ccbs'
//!   mutex, where the C does both after its `splx`: the detach's walk, which takes that
//!   mutex, so never falls between the transfer queued and its task, which would leave a
//!   time-out or a task behind for a transfer the walk had already ended (a task that, past
//!   a new card's attach, would run the new emulation's ccb of the same slot). No lock is
//!   taken more often: the wheel's lock and the task mutex nest in the ccbs' mutex, in the
//!   order the walk and [`sdmmc_stimeout`] already take them.
//! - Lock and spl transitions per READ or WRITE: the C's `sc_ccb_mtx` twice (alloc, free),
//!   `splbio` three times (start, complete, free) and `sc_lock` once; here the ccbs' mutex
//!   five times (alloc, start, the runner's take, the done's flags, free), the task mutex
//!   once (`splsdmmc` as the C's) and the bus lock once. The two more are the box taken
//!   under the mutex, which the C reads unlocked, and the done's read of `ccb_flags`, which
//!   the C reads at `splbio`; none is a sleep.

use core::slice;

use hal::cpu::intr::IPL_BIO;
use hal::mem::malloc::{M_NOWAIT, M_WAITOK, MArc, MArray, MBox};
use hal::mem::pool::AnyArc;
use hal::sync::mutex::Mutexed;
use hal::sync::slot::LoanSlot;
use hal::user::bytes_of;
use sysdefs::base::errno::Errno;

use crate::assert::kpanic;
use crate::base::idxq::{IdxAdapter, IdxLink, IdxQueue};
use crate::base::prf::printf;
use crate::dev::autoconf::{config_detach, config_found};
use crate::dev::device::{Aux, DETACH_FORCE, DevRef, M_DEVBUF};
use crate::dev::scsi::scsi_all::{
    INQUIRY, SI_EVPD, SID_REMOVABLE, SID_SCSI2_ALEN, SID_SCSI2_RESPONSE, START_STOP, ScsiInquiry,
    ScsiInquiryData, ScsiReadCapData, T_DIRECT, TEST_UNIT_READY,
};
use crate::dev::scsi::scsi_base::{scsi_copy_internal_data, scsi_done, scsi_iopool_init};
use crate::dev::scsi::scsi_disk::{
    READ_10, READ_CAPACITY, READ_COMMAND, SRW_TOPADDR, SYNCHRONIZE_CACHE, ScsiRw, ScsiRw10,
    WRITE_10, WRITE_COMMAND,
};
use crate::dev::scsi::scsiconf::{
    _2btol, _3btol, _4btol, _lto4b, IoSource, SCSI_DATA_IN, SCSI_POLL, SCSI_REV_2, ScsiAdapter,
    ScsiIo, ScsiLink, ScsiXfer, ScsibusAttachArgs, XS_DRIVER_STUFFUP, XS_NOERROR, XsBox, scsiprint,
};
use crate::dev::sdmmc::sdmmc::sdmmc_add_task;
use crate::dev::sdmmc::sdmmc_mem::{sdmmc_mem_read_block, sdmmc_mem_write_block};
use crate::dev::sdmmc::sdmmcvar::{
    BusState, FnId, SMC_CAPS_NONREMOVABLE, SdmmcBus, SdmmcCid, SdmmcCore, Task,
};
use crate::fs::bio::DEV_BSHIFT;
use crate::fs::buf::Buf;
use crate::fs::physio::minphys;
use crate::time::timeout::{KCLOCK_NONE, Timeout};

/// `SDMMC_SCSIID_HOST`.
pub const SDMMC_SCSIID_HOST: u16 = 0x00;
/// `SDMMC_SCSIID_MAX`.
pub const SDMMC_SCSIID_MAX: usize = 0x0f;

/// `SDMMC_SCSI_MAXCMDS`.
pub const SDMMC_SCSI_MAXCMDS: usize = 8;

/// `SDMMC_CCB_F_ERR`.
pub const SDMMC_CCB_F_ERR: i32 = 0x0001;

/// `struct sdmmc_scsi_target`: what the emulation answers for a card, copied from its
/// function at attach (the C's `card` pointer, read with no lock).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CardInfo {
    /// The function on the bus's list.
    pub sf: FnId,
    /// `csd.capacity`: the card's sectors.
    pub capacity: u32,
    /// `csd.sector_size`.
    pub sector_size: u32,
    /// `cid`.
    pub cid: SdmmcCid,
}

/// The `ccb_state` of a ccb.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SdmmcCcbState {
    /// `SDMMC_CCB_FREE`.
    Free,
    /// `SDMMC_CCB_READY`.
    Ready,
    /// `SDMMC_CCB_QUEUED`.
    Queued,
}

/// `struct sdmmc_ccb`: a transfer's opening.
pub struct SdmmcCcb {
    /// `ccb_xs`: the transfer, owned while it is queued and nobody runs it.
    xs: Option<XsBox>,
    /// `ccb_flags`: `SDMMC_CCB_F_*`.
    flags: i32,
    /// `ccb_blockno`.
    blockno: u32,
    /// `ccb_blockcnt`.
    blockcnt: u32,
    /// `ccb_state`.
    state: SdmmcCcbState,
    /// `ccb_link`: on the free or the run queue.
    link: IdxLink,
}

impl SdmmcCcb {
    /// A free ccb.
    fn new() -> Self {
        Self {
            xs: None,
            flags: 0,
            blockno: 0,
            blockcnt: 0,
            state: SdmmcCcbState::Free,
            link: IdxLink::default(),
        }
    }
}

/// The ccbs' family of links (`struct sdmmc_ccb_list`).
pub struct CcbLink;

impl IdxAdapter for CcbLink {
    type Elem = SdmmcCcb;
    fn link(e: &SdmmcCcb) -> &IdxLink {
        &e.link
    }
    fn link_mut(e: &mut SdmmcCcb) -> &mut IdxLink {
        &mut e.link
    }
}

/// What `sc_ccb_mtx` (and the C's `splbio`) guards: the ccbs and their two queues.
pub struct Ccbs {
    /// `sc_ccbs`.
    ccb: [SdmmcCcb; SDMMC_SCSI_MAXCMDS],
    /// `sc_ccb_freeq`.
    freeq: IdxQueue<CcbLink>,
    /// `sc_ccb_runq`.
    runq: IdxQueue<CcbLink>,
    /// The emulation detached: a transfer is no longer queued.
    gone: bool,
}

impl Ccbs {
    /// Every ccb free, on the free queue in order.
    fn new() -> Self {
        let mut c = Self {
            ccb: core::array::from_fn(|_| SdmmcCcb::new()),
            freeq: IdxQueue::new(),
            runq: IdxQueue::new(),
            gone: false,
        };
        for i in 0..SDMMC_SCSI_MAXCMDS {
            c.freeq.insert_tail(&mut c.ccb, i);
        }
        c
    }
}

/// `struct sdmmc_scsi_softc`: the emulation of one card stack's bus.
pub struct SdmmcScsiSoftc {
    /// The slot's bus (the C's `sc`, the adapter softc).
    core: MArc<SdmmcCore>,
    /// `sc_tgt`: target 0 is the host, the cards from 1.
    tgt: MArray<Option<CardInfo>>,
    /// `sc_ccbs` and the queues, under `sc_ccb_mtx`.
    ccbs: Mutexed<Ccbs>,
    /// The ccbs' time-outs (the C's `xs->stimeout`), one per slot.
    tmo: MArray<MBox<Timeout>>,
    /// `sc_child`: the scsibus.
    child: Mutexed<Option<DevRef>>,
}

impl SdmmcScsiSoftc {
    /// `sc_ntargets`.
    pub fn ntargets(&self) -> usize {
        self.tgt.len()
    }

    /// The card of `target`, if it is one.
    pub fn card(&self, target: usize) -> Option<CardInfo> {
        self.tgt.get(target).copied().flatten()
    }
}

/// `sdmmc_switch`: the adapter scsibus calls, on the emulation.
pub struct SdmmcAdapter(pub MArc<SdmmcScsiSoftc>);

/// The io pool's source of `sdmmc_ccb_alloc`/`sdmmc_ccb_free`, on the emulation.
pub struct SdmmcIo(pub MArc<SdmmcScsiSoftc>);

/// A ccb's time-out argument (`timeout_set(&xs->stimeout, sdmmc_stimeout, ccb)`).
struct XsSlot {
    /// The emulation.
    sc: MArc<SdmmcScsiSoftc>,
    /// The ccb's slot.
    slot: usize,
}

/// `sdmmc_scsi_attach`: the emulation built from the bus's functions and a `scsibus`
/// attached over it; the bus lock held by the caller.
pub fn sdmmc_scsi_attach(core: &MArc<SdmmcCore>, dev: &DevRef, bus: &mut SdmmcBus) {
    let Some(sc) = sdmmc_scsi_alloc(core, &bus.st) else {
        printf(format_args!("{}: can't allocate ccbs\n", core.name));
        return;
    };
    bus.scbus = Some(sc.clone());

    let saa = sdmmc_scsi_saa(&sc);
    if let Some(child) = config_found(dev, &Aux::Typed(&saa), Some(&scsiprint)) {
        *sc.child.lock() = Some(child);
    } else {
        printf(format_args!("{}: can't attach scsibus\n", core.name));
        bus.scbus = None;
        sdmmc_scsi_free(Some(sc));
    }
}

/// The emulation of `st`'s functions: each card that sent a CID in the identification
/// stage gets a SCSI ID > 0, whether it is a memory card or not (at most
/// `SDMMC_SCSIID_MAX`); its ccbs free and their time-outs set. `None` when the ccbs cannot
/// be allocated (the C's `M_NOWAIT`).
pub fn sdmmc_scsi_alloc(core: &MArc<SdmmcCore>, st: &BusState) -> Option<MArc<SdmmcScsiSoftc>> {
    let ntargets = (1 + st.fns.len()).min(SDMMC_SCSIID_MAX + 1);
    let Some(tgt) = MArray::new(M_DEVBUF, M_WAITOK, ntargets, |t| {
        let id = FnId::new(u8::try_from(t.checked_sub(1)?).ok()?);
        let f = st.sf(id);
        Some(CardInfo {
            sf: id,
            capacity: f.csd.capacity as u32,
            sector_size: f.csd.sector_size as u32,
            cid: f.cid,
        })
    }) else {
        kpanic(format_args!(
            "sdmmc_scsi_attach: M_WAITOK allocation failed"
        ));
    };

    // Preallocate some ccbs and initialize the ccb lists.
    let tmo = sdmmc_timeouts()?;
    let sc = MArc::new(
        M_DEVBUF,
        M_NOWAIT,
        SdmmcScsiSoftc {
            core: core.clone(),
            tgt,
            ccbs: Mutexed::new(IPL_BIO, Ccbs::new()),
            tmo,
            child: Mutexed::new(IPL_BIO, None),
        },
    )?;
    for (slot, tmo) in sc.tmo.iter().enumerate() {
        let arg = XsSlot {
            sc: sc.clone(),
            slot,
        };
        let Some(arg) = MArc::new(M_DEVBUF, M_WAITOK, arg) else {
            kpanic(format_args!(
                "sdmmc_scsi_attach: allocation of a timeout failed"
            ));
        };
        tmo.set_shared(sdmmc_stimeout_fn, MArc::erase(arg), KCLOCK_NONE, 0);
    }
    Some(sc)
}

/// A time-out per ccb, not yet set.
fn sdmmc_timeouts() -> Option<MArray<MBox<Timeout>>> {
    let mut made = MArray::new(M_DEVBUF, M_NOWAIT, SDMMC_SCSI_MAXCMDS, |_| {
        MBox::new(M_DEVBUF, M_NOWAIT, Timeout::unset())
    })?;
    if made.iter().any(Option::is_none) {
        return None;
    }
    MArray::new(M_DEVBUF, M_NOWAIT, SDMMC_SCSI_MAXCMDS, |i| {
        match made[i].take() {
            Some(t) => t,
            None => kpanic(format_args!(
                "sdmmc_scsi_attach: ccb {i} without its timeout"
            )),
        }
    })
}

/// The attach's `struct scsibus_attach_args`: the host at `SDMMC_SCSIID_HOST`, one target
/// per card, one LUN, one opening, the adapter and its io pool over `sc`.
pub fn sdmmc_scsi_saa(sc: &MArc<SdmmcScsiSoftc>) -> ScsibusAttachArgs {
    let Some(pool) = scsi_iopool_init(Some(alloc::boxed::Box::new(SdmmcIo(sc.clone()))), M_WAITOK)
    else {
        kpanic(format_args!(
            "{}: allocation of the io pool failed",
            sc.core.name
        ));
    };
    ScsibusAttachArgs {
        saa_adapter: LoanSlot::new(Some(alloc::boxed::Box::new(SdmmcAdapter(sc.clone())))),
        saa_pool: Some(pool),
        saa_wwpn: 0,
        saa_wwnn: 0,
        saa_quirks: 0,
        saa_flags: 0,
        saa_openings: 1,
        saa_adapter_target: SDMMC_SCSIID_HOST,
        saa_adapter_buswidth: sc.ntargets() as u16,
        saa_luns: 1,
    }
}

/// `sdmmc_scsi_detach`'s first half, the bus lock held: the emulation taken off the bus and
/// its open transfers ended in one walk of the run queue (bug 418); the caller hands it to
/// [`sdmmc_scsi_free`] with the lock released.
#[must_use = "the scsibus detaches in sdmmc_scsi_free, once the bus lock is released"]
pub fn sdmmc_scsi_detach(bus: &mut SdmmcBus) -> Option<MArc<SdmmcScsiSoftc>> {
    let sc = bus.scbus.take()?;

    // Complete all open scsi xfers.
    let mut taken: [Option<XsBox>; SDMMC_SCSI_MAXCMDS] = Default::default();
    {
        let mut g = sc.ccbs.lock();
        let c = &mut *g;
        c.gone = true;
        let mut tasks = sc.core.tasks.lock();
        let mut next = c.runq.first();
        while let Some(slot) = next {
            next = c.runq.next(&c.ccb, slot);
            c.ccb[slot].flags |= SDMMC_CCB_F_ERR;
            tasks.del(Task::Xs(slot as u8));
            taken[slot] = c.ccb[slot].xs.take();
        }
    }
    for (slot, xs) in taken.into_iter().enumerate() {
        if let Some(xs) = xs {
            sdmmc_done_xs(&sc, slot, xs, false);
        }
    }
    Some(sc)
}

/// `sdmmc_scsi_detach`'s second half, no lock held: the scsibus detached, the time-outs
/// stopped and cleared (their arguments hold the emulation), the emulation dropped.
pub fn sdmmc_scsi_free(sc: Option<MArc<SdmmcScsiSoftc>>) {
    let Some(sc) = sc else {
        return;
    };
    let child = sc.child.lock().take();
    if let Some(child) = child {
        let _ = config_detach(child, DETACH_FORCE);
    }
    for tmo in sc.tmo.iter() {
        let _ = tmo.del_barrier();
        tmo.clear();
    }
}

/// `sdmmc_ccb_alloc`: the pool's `io_get`, the first free ccb.
pub fn sdmmc_ccb_alloc(sc: &SdmmcScsiSoftc) -> Option<ScsiIo> {
    let mut g = sc.ccbs.lock();
    let c = &mut *g;
    let slot = c.freeq.pop_head(&mut c.ccb)?;
    c.ccb[slot].state = SdmmcCcbState::Ready;
    Some(ScsiIo(slot + 1))
}

/// `sdmmc_ccb_free`: the pool's `io_put`, the ccb off the run queue if it is on it and back
/// on the free queue.
pub fn sdmmc_ccb_free(sc: &SdmmcScsiSoftc, io: ScsiIo) {
    let slot = sdmmc_ccb_slot(io);
    let mut g = sc.ccbs.lock();
    let c = &mut *g;
    if c.ccb[slot].state == SdmmcCcbState::Queued {
        c.runq.remove(&mut c.ccb, slot);
    }
    let ccb = &mut c.ccb[slot];
    ccb.state = SdmmcCcbState::Free;
    ccb.flags = 0;
    c.freeq.insert_tail(&mut c.ccb, slot);
}

/// The ccb's slot of an opening from [`sdmmc_ccb_alloc`].
fn sdmmc_ccb_slot(io: ScsiIo) -> usize {
    match io.0.checked_sub(1) {
        Some(slot) if slot < SDMMC_SCSI_MAXCMDS => slot,
        _ => kpanic(format_args!("sdmmc: opening {} is not a ccb", io.0)),
    }
}

/// `sdmmc_scsi_decode_rw`: the block number and count of a READ or WRITE (6 or 10).
/// XXX move to some sort of "scsi emulation layer".
pub fn sdmmc_scsi_decode_rw(xs: &ScsiXfer) -> (u32, u32) {
    if xs.cmdlen == 6 {
        let rw = xs.cmd_as::<ScsiRw>();
        let blockno = _3btol(&rw.addr) & ((u32::from(SRW_TOPADDR) << 16) | 0xffff);
        let blockcnt = if rw.length != 0 {
            u32::from(rw.length)
        } else {
            0x100
        };
        (blockno, blockcnt)
    } else {
        let rw10 = xs.cmd_as::<ScsiRw10>();
        (_4btol(&rw10.addr), _2btol(&rw10.length))
    }
}

/// `sdmmc_scsi_cmd`: the adapter's `scsi_cmd`.
pub fn sdmmc_scsi_cmd(sc: &MArc<SdmmcScsiSoftc>, mut xs: XsBox) {
    let (target, lun) = {
        let link = xs.link();
        (usize::from(link.target), link.lun)
    };
    let card = match sc.card(target) {
        Some(card) if lun == 0 => card,
        _ => {
            // XXX should be XS_SENSE and sense filled out
            xs.error = XS_DRIVER_STUFFUP;
            scsi_done(xs);
            return;
        }
    };

    xs.error = XS_NOERROR;

    match xs.cmd.opcode {
        READ_COMMAND | READ_10 | WRITE_COMMAND | WRITE_10 => {
            // Deal with I/O outside the switch.
        }
        INQUIRY => {
            sdmmc_inquiry(sc, &card, xs);
            return;
        }
        TEST_UNIT_READY | START_STOP | SYNCHRONIZE_CACHE => {
            scsi_done(xs);
            return;
        }
        READ_CAPACITY => {
            let rcd = sdmmc_read_cap_data(card.capacity, card.sector_size);
            let bytes = bytes_of(slice::from_ref(&rcd));
            let n = xs.datalen.min(bytes.len());
            let _ = xs.data_write(0, &bytes[..n]);
            scsi_done(xs);
            return;
        }
        _ => {
            xs.error = XS_DRIVER_STUFFUP;
            scsi_done(xs);
            return;
        }
    }

    // A read or write operation.
    let (blockno, blockcnt) = sdmmc_scsi_decode_rw(&xs);

    if blockno >= card.capacity
        || u64::from(blockno) + u64::from(blockcnt) > u64::from(card.capacity)
    {
        xs.error = XS_DRIVER_STUFFUP;
        scsi_done(xs);
        return;
    }

    let Some(io) = xs.io else {
        kpanic(format_args!("sdmmc_scsi_cmd: a transfer without a ccb"));
    };
    sdmmc_start_xs(sc, sdmmc_ccb_slot(io), xs, blockno, blockcnt);
}

/// The READ CAPACITY reply: the last sector and the sector size.
pub fn sdmmc_read_cap_data(capacity: u32, sector_size: u32) -> ScsiReadCapData {
    let mut rcd = ScsiReadCapData::default();
    _lto4b(capacity.wrapping_sub(1), &mut rcd.addr);
    _lto4b(sector_size, &mut rcd.length);
    rcd
}

/// The INQUIRY reply for a card of manufacturer `mid`, product name `pnm` and revision
/// `rev`.
pub fn sdmmc_inquiry_data(mid: i32, pnm: &[u8; 8], rev: i32, removable: bool) -> ScsiInquiryData {
    let vendor: &[u8] = match mid {
        0x02 | 0x03 | 0x45 => b"Sandisk",
        0x11 => b"Toshiba",
        0x13 => b"Micron",
        0x15 => b"Samsung",
        0x27 => b"Apacer",
        0x70 => b"Kingston",
        0x90 => b"Hynix",
        _ => b"SD/MMC",
    };

    let mut inq = ScsiInquiryData::new();
    inq.device = T_DIRECT;
    if removable {
        inq.dev_qual2 = SID_REMOVABLE;
    }
    inq.version = SCSI_REV_2;
    inq.response_format = SID_SCSI2_RESPONSE;
    inq.additional_length = SID_SCSI2_ALEN as u8;
    // strlcpy(vendor), strlcpy(product): the name up to its NUL, zeros after it.
    inq.vendor[..vendor.len()].copy_from_slice(vendor);
    let n = pnm.iter().position(|&c| c == 0).unwrap_or(pnm.len());
    inq.product[..n].copy_from_slice(&pnm[..n]);
    inq.revision = sdmmc_revision(rev);
    inq
}

/// `snprintf(revision, sizeof(revision), "%04X", rev)` into five bytes: the first four
/// digits of the upper-case hexadecimal, padded with zeros to four.
fn sdmmc_revision(rev: i32) -> [u8; 4] {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let v = rev as u32;
    let ndigits = ((32 - v.leading_zeros() as usize).div_ceil(4)).max(4);
    let mut out = [0u8; 4];
    for (i, o) in out.iter_mut().enumerate() {
        let shift = 4 * (ndigits - 1 - i);
        *o = HEX[((v >> shift) & 0xf) as usize];
    }
    out
}

/// `sdmmc_inquiry`: answers INQUIRY (not the vital product data pages).
pub fn sdmmc_inquiry(sc: &SdmmcScsiSoftc, card: &CardInfo, mut xs: XsBox) {
    if xs.cmdlen != size_of::<ScsiInquiry>() || xs.cmd_as::<ScsiInquiry>().flags & SI_EVPD != 0 {
        xs.error = XS_DRIVER_STUFFUP;
    } else {
        let inq = sdmmc_inquiry_data(
            card.cid.mid,
            &card.cid.pnm,
            card.cid.rev,
            !sc.core.has_caps(SMC_CAPS_NONREMOVABLE),
        );
        scsi_copy_internal_data(&mut xs, bytes_of(slice::from_ref(&inq)));
    }

    // done:
    scsi_done(xs);
}

/// `sdmmc_start_xs`: a read or write queued on the slot's thread (run at once when
/// polled).
pub fn sdmmc_start_xs(
    sc: &MArc<SdmmcScsiSoftc>,
    slot: usize,
    mut xs: XsBox,
    blockno: u32,
    blockcnt: u32,
) {
    let poll = xs.flags & SCSI_POLL != 0;
    let timeout = u64::try_from(xs.timeout).unwrap_or(0);
    {
        let mut g = sc.ccbs.lock();
        let c = &mut *g;
        if c.gone {
            drop(g);
            xs.error = XS_DRIVER_STUFFUP;
            scsi_done(xs);
            return;
        }
        let ccb = &mut c.ccb[slot];
        ccb.xs = Some(xs);
        ccb.blockno = blockno;
        ccb.blockcnt = blockcnt;
        ccb.state = SdmmcCcbState::Queued;
        c.runq.insert_tail(&mut c.ccb, slot);
        if !poll {
            // Under the mutex: the detach's walk sees the task it unqueues.
            let _ = sc.tmo[slot].as_pin().add_msec(timeout);
            sdmmc_add_task(&sc.core, Task::Xs(slot as u8));
        }
    }

    if poll {
        sdmmc_complete_xs(sc, slot);
    }
}

/// `sdmmc_complete_xs`: a queued read or write run by its caller (a polled one), under the
/// bus lock; nothing when the transfer already ended (the detach took it).
pub fn sdmmc_complete_xs(sc: &MArc<SdmmcScsiSoftc>, slot: usize) {
    let r = {
        let mut g = sc.core.bus.write();
        sdmmc_complete_locked(sc, &mut g, slot)
    };
    if let Some((xs, r)) = r {
        sdmmc_done_xs(sc, slot, xs, r.is_err());
    }
}

/// [`Task::Xs`]: the bus's thread runs the transfer of `slot` (`sdmmc_complete_xs` as the
/// ccb's task).
pub fn sdmmc_scsi_task(core: &SdmmcCore, slot: usize) {
    let mut g = core.bus.write();
    // A queued task's emulation is the bus's: the detach unqueues its tasks.
    let Some(sc) = g.scbus.clone() else {
        return;
    };
    let r = sdmmc_complete_locked(&sc, &mut g, slot);
    drop(g);
    if let Some((xs, r)) = r {
        sdmmc_done_xs(&sc, slot, xs, r.is_err());
    }
}

/// The transfer of `slot` taken from its ccb and moved, the bus lock held: its box and the
/// result; `None` when the box is gone (ended by the time-out or the detach).
fn sdmmc_complete_locked(
    sc: &SdmmcScsiSoftc,
    bus: &mut SdmmcBus,
    slot: usize,
) -> Option<(XsBox, Result<(), Errno>)> {
    let (xs, blockno, blockcnt) = {
        let mut g = sc.ccbs.lock();
        let ccb = g.ccb.get_mut(slot)?;
        (ccb.xs.take()?, ccb.blockno, ccb.blockcnt)
    };
    let Some(card) = sc.card(usize::from(xs.link().target)) else {
        kpanic(format_args!(
            "sdmmc_complete_xs: a transfer without its card"
        ));
    };
    let len = (blockcnt as usize) << DEV_BSHIFT;
    Some(if xs.flags & SCSI_DATA_IN != 0 {
        sdmmc_mem_read_block(&sc.core, bus, card.sf, blockno, xs, len)
    } else {
        sdmmc_mem_write_block(&sc.core, bus, card.sf, blockno, xs, len)
    })
}

/// `sdmmc_done_xs`: a ccb's transfer ended (`XS_DRIVER_STUFFUP` when it `failed` or its ccb
/// is marked `SDMMC_CCB_F_ERR`).
pub fn sdmmc_done_xs(sc: &SdmmcScsiSoftc, slot: usize, mut xs: XsBox, failed: bool) {
    let _ = sc.tmo[slot].del();

    xs.resid = 0;
    if failed {
        xs.error = XS_DRIVER_STUFFUP;
    }
    if sc.ccbs.lock().ccb[slot].flags & SDMMC_CCB_F_ERR != 0 {
        xs.error = XS_DRIVER_STUFFUP;
    }

    scsi_done(xs);
}

/// The time-outs' function: [`sdmmc_stimeout`] of the slot.
fn sdmmc_stimeout_fn(arg: &AnyArc) {
    let Some(a) = arg.downcast_ref::<XsSlot>() else {
        kpanic(format_args!("sdmmc_stimeout: not a ccb"));
    };
    sdmmc_stimeout(&a.sc, a.slot);
}

/// `sdmmc_stimeout`: a queued transfer timed out: its ccb marked `SDMMC_CCB_F_ERR`, and
/// ended now if its task is still queued (else its runner ends it).
pub fn sdmmc_stimeout(sc: &SdmmcScsiSoftc, slot: usize) {
    let xs = {
        let mut g = sc.ccbs.lock();
        let Some(ccb) = g.ccb.get_mut(slot) else {
            return;
        };
        ccb.flags |= SDMMC_CCB_F_ERR;
        let mut tasks = sc.core.tasks.lock();
        if tasks.pending(Task::Xs(slot as u8)) {
            tasks.del(Task::Xs(slot as u8));
            ccb.xs.take()
        } else {
            None
        }
    };
    if let Some(xs) = xs {
        sdmmc_done_xs(sc, slot, xs, false);
    }
}

/// `sdmmc_minphys`: a transfer limited to the most the card and the host move at once.
pub fn sdmmc_minphys(sc: &SdmmcScsiSoftc, bp: &Buf, link: &ScsiLink) {
    let Some(card) = sc.card(usize::from(link.target)) else {
        minphys(bp);
        return;
    };
    // limit to max. transfer size supported by card/host
    let max_xfer = sc.core.max_xfer as i64;
    let limit = i64::from(card.sector_size) * max_xfer;
    if max_xfer != 0 && bp.bcount() > limit {
        bp.set_bcount(limit);
    } else {
        minphys(bp);
    }
}

impl ScsiAdapter for SdmmcAdapter {
    /// `sdmmc_scsi_cmd`.
    fn scsi_cmd(&self, xs: XsBox) {
        sdmmc_scsi_cmd(&self.0, xs);
    }

    /// `sdmmc_minphys`.
    fn dev_minphys(&self, bp: &Buf, link: &ScsiLink) -> bool {
        sdmmc_minphys(&self.0, bp, link);
        true
    }
}

impl IoSource for SdmmcIo {
    /// `sdmmc_ccb_alloc`.
    fn io_get(&self) -> Option<ScsiIo> {
        sdmmc_ccb_alloc(&self.0)
    }

    /// `sdmmc_ccb_free`.
    fn io_put(&self, io: ScsiIo) {
        sdmmc_ccb_free(&self.0, io);
    }
}

// HIBERNATE: not configured (sdmmc_scsi_hibernate_io).
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use alloc::boxed::Box;
    use alloc::vec::Vec;
    use core::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex, PoisonError};

    use sysdefs::base::pod::AbiPod;

    use super::*;
    use crate::dev::scsi::scsi_base::tests::link_with;
    use crate::dev::scsi::scsi_base::{scsi_xs_exec, scsi_xs_get, scsi_xs_put, scsi_xs_sync};
    use crate::dev::scsi::scsiconf::{Done, LinkRef, SCSI_DATA_OUT, SCSI_NOSLEEP, XsData};
    use crate::dev::sdmmc::sdmmc::fake::{Bus, Kind, SECTORS, Slot, attach, wait_until};
    use crate::dev::sdmmc::sdmmc::{sdmmc_card_attach, sdmmc_card_detach};
    use crate::testutil;

    /// CMD17 and CMD18: a single and a multiple block read.
    const READ_OPS: [u16; 2] = [17, 18];
    /// CMD24 and CMD25: a single and a multiple block write.
    const WRITE_OPS: [u16; 2] = [24, 25];

    #[test]
    fn inquiry_reply_of_qemus_card() {
        // QEMU's CID: MID 0xaa, PNM "QEMU!", PRV 0x01: "<SD/MMC, QEMU!, 0001> removable".
        let mut pnm = [0u8; 8];
        pnm[..5].copy_from_slice(b"QEMU!");
        let inq = sdmmc_inquiry_data(0xaa, &pnm, 1, true);
        assert_eq!(&inq.vendor, b"SD/MMC\0\0");
        assert_eq!(&inq.product[..6], b"QEMU!\0");
        assert!(inq.product[5..].iter().all(|&c| c == 0));
        assert_eq!(&inq.revision, b"0001");
        assert_eq!(inq.dev_qual2, SID_REMOVABLE);
        assert_eq!(inq.version, SCSI_REV_2);
        assert_eq!(inq.additional_length, 31);
        // A Sandisk card, not removable; a revision of more than four digits is cut.
        let inq = sdmmc_inquiry_data(0x45, &pnm, 0x12345, false);
        assert_eq!(&inq.vendor, b"Sandisk\0");
        assert_eq!(&inq.revision, b"1234");
        assert_eq!(inq.dev_qual2, 0);
        // An eight-letter vendor and product fill their fields.
        let inq = sdmmc_inquiry_data(0x70, b"ABCDEFGH", 0xbeef, true);
        assert_eq!(&inq.vendor, b"Kingston");
        assert_eq!(&inq.product[..9], b"ABCDEFGH\0");
        assert_eq!(&inq.revision, b"BEEF");
    }

    #[test]
    fn read_capacity_reply() {
        let rcd = sdmmc_read_cap_data(131_072, 512);
        assert_eq!(
            bytes_of(slice::from_ref(&rcd)),
            &[0, 1, 0xff, 0xff, 0, 0, 2, 0]
        );
        // An SDIO function's target: no capacity, the last sector wraps as the C's int.
        let rcd = sdmmc_read_cap_data(0, 0);
        assert_eq!(
            bytes_of(slice::from_ref(&rcd)),
            &[0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0]
        );
    }

    /// An adapter that is never called: the decode tests build the transfers.
    struct NoAdapter;

    impl ScsiAdapter for NoAdapter {
        fn scsi_cmd(&self, xs: XsBox) {
            scsi_xs_put(xs);
        }
    }

    /// READ(10) or WRITE(10) of `blocks` at `lba`.
    fn rw10(opcode: u8, lba: u32, blocks: u16) -> ScsiRw10 {
        let mut c = ScsiRw10 {
            opcode,
            ..ScsiRw10::default()
        };
        _lto4b(lba, &mut c.addr);
        c.length = blocks.to_be_bytes();
        c
    }

    /// READ(6) or WRITE(6) of `blocks` (0: 256) at `lba`.
    fn rw6(opcode: u8, lba: u32, blocks: u8) -> ScsiRw {
        let a = lba.to_be_bytes();
        ScsiRw {
            opcode,
            addr: [a[1], a[2], a[3]],
            length: blocks,
            control: 0,
        }
    }

    /// A transfer of `link` for `cdb` (`cmdlen` bytes) with `datalen` bytes of the
    /// midlayer's own buffer, `flags` added and no retry.
    fn cmd<T: AbiPod>(
        link: &LinkRef,
        get: i32,
        cdb: &T,
        cmdlen: usize,
        datalen: usize,
        flags: i32,
    ) -> XsBox {
        let mut xs = scsi_xs_get(link, get).expect("a transfer");
        xs.set_cmd(cdb);
        xs.cmdlen = cmdlen;
        if datalen > 0 {
            xs.data =
                XsData::Owned(MArray::new(M_DEVBUF, M_WAITOK, datalen, |_| 0u8).expect("data"));
        }
        xs.datalen = datalen;
        xs.flags |= flags;
        xs.retries = 0;
        xs
    }

    #[test]
    fn the_rw_commands_are_decoded() {
        let _mem = testutil::MEMORY
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        testutil::install();
        let link = link_with(1, None, Box::new(NoAdapter), b"sdmmcfake", 0);
        // READ(6): the address's top byte holds five bits; a length of 0 is 256 blocks.
        let xs = cmd(
            &link,
            SCSI_NOSLEEP,
            &rw6(READ_COMMAND, 0xff_1234, 0),
            6,
            0,
            0,
        );
        assert_eq!(sdmmc_scsi_decode_rw(&xs), (0x1f_1234, 0x100));
        scsi_xs_put(xs);
        let xs = cmd(&link, SCSI_NOSLEEP, &rw6(WRITE_COMMAND, 7, 3), 6, 0, 0);
        assert_eq!(sdmmc_scsi_decode_rw(&xs), (7, 3));
        scsi_xs_put(xs);
        let xs = cmd(
            &link,
            SCSI_NOSLEEP,
            &rw10(READ_10, 0x0102_0304, 0x0506),
            10,
            0,
            0,
        );
        assert_eq!(sdmmc_scsi_decode_rw(&xs), (0x0102_0304, 0x0506));
        scsi_xs_put(xs);
    }

    /// The transfers a `Done::Call` handed back, from any thread, in order.
    static DONE: Mutex<Vec<XsBox>> = Mutex::new(Vec::new());

    /// The transfers' `done`: kept for the test.
    fn record(xs: XsBox) {
        DONE.lock().unwrap_or_else(PoisonError::into_inner).push(xs);
    }

    /// The transfers done so far, taken.
    fn done() -> Vec<XsBox> {
        core::mem::take(&mut *DONE.lock().unwrap_or_else(PoisonError::into_inner))
    }

    /// An emulation installed on `bus`'s card (the tests' autoconf has no `scsibus` row) and
    /// a link (target 1) over it with `openings`.
    fn install(bus: &Bus, openings: u16) -> (MArc<SdmmcScsiSoftc>, LinkRef) {
        let core = bus.core();
        let mut b = core.bus.write();
        let sc = sdmmc_scsi_alloc(core, &b.st).expect("the emulation");
        b.scbus = Some(sc.clone());
        drop(b);
        let link = link_with(
            openings,
            Some(Box::new(SdmmcIo(sc.clone()))),
            Box::new(SdmmcAdapter(sc.clone())),
            b"scsibus9",
            0,
        );
        (sc, link)
    }

    /// A bus whose task thread could not be made, its card attached by hand: no task runs
    /// unless the test runs it.
    fn quiet(slot: &Arc<Slot>, openings: u16) -> (Bus, MArc<SdmmcScsiSoftc>, LinkRef) {
        let name = core::str::from_utf8(testutil::KTHREAD_CREATE_FAILS).expect("a name");
        let bus = attach(name, slot, 0, 0, None);
        let core = bus.core().clone();
        core.present.store(true, Ordering::Relaxed);
        sdmmc_card_attach(&core, &bus.dev);
        let (sc, link) = install(&bus, openings);
        let _ = done();
        (bus, sc, link)
    }

    /// The ccb of `slot`: its state, whether it holds its transfer, its flags.
    fn ccb(sc: &SdmmcScsiSoftc, slot: usize) -> (SdmmcCcbState, bool, i32) {
        let g = sc.ccbs.lock();
        let c = &g.ccb[slot];
        (c.state, c.xs.is_some(), c.flags)
    }

    /// The ccbs on the run and the free queue.
    fn queues(sc: &SdmmcScsiSoftc) -> (usize, usize) {
        let g = sc.ccbs.lock();
        (g.runq.len(), g.freeq.len())
    }

    /// The commands of `ops` the card saw.
    fn seen(slot: &Slot, ops: [u16; 2]) -> usize {
        ops.iter().map(|&op| slot.count(op)).sum()
    }

    #[test]
    fn the_card_attach_offers_a_scsibus_with_one_target_per_card() {
        let slot = Slot::new(Kind::Sd);
        let bus = attach("sdmmc60", &slot, 0, 0, None);
        assert_eq!(bus.settled().len(), 1);
        // The tests' autoconf has no scsibus row: the C's failure path, the emulation freed.
        assert_eq!(testutil::printf_count("sdmmc60: can't attach scsibus\n"), 1);
        let core = bus.core();
        assert!(core.bus.write().scbus.is_none());

        let sc = sdmmc_scsi_alloc(core, &core.bus.write().st).expect("the emulation");
        assert_eq!(sc.ntargets(), 2);
        assert_eq!(sc.card(0), None, "target 0 is the host");
        let card = sc.card(1).expect("the card");
        assert_eq!(card.sf, FnId::new(0));
        assert_eq!(card.capacity, SECTORS as u32);
        assert_eq!(card.sector_size, 512);
        assert_eq!(card.cid.mid, 0xaa);
        assert_eq!(queues(&sc), (0, SDMMC_SCSI_MAXCMDS));

        let saa = sdmmc_scsi_saa(&sc);
        assert_eq!(saa.saa_adapter_target, SDMMC_SCSIID_HOST);
        assert_eq!(saa.saa_adapter_buswidth, 2);
        assert_eq!((saa.saa_luns, saa.saa_openings), (1, 1));
        assert_eq!((saa.saa_quirks, saa.saa_flags), (0, 0));
        drop(saa);
        sdmmc_scsi_free(Some(sc));
    }

    #[test]
    fn inquiry_capacity_and_the_no_ops_are_answered_at_once() {
        let slot = Slot::new(Kind::Sd);
        let bus = attach("sdmmc61", &slot, SMC_CAPS_NONREMOVABLE, 0, None);
        assert_eq!(bus.settled().len(), 1);
        let (_sc, link) = install(&bus, 1);

        let inquiry = ScsiInquiry {
            opcode: INQUIRY,
            length: [0, size_of::<ScsiInquiryData>() as u8],
            ..ScsiInquiry::default()
        };
        let n = size_of::<ScsiInquiryData>();
        let (mut xs, r) = scsi_xs_sync(cmd(&link, SCSI_NOSLEEP, &inquiry, 6, n, SCSI_DATA_IN));
        assert_eq!(r, Ok(()));
        let data = xs.data_slice_mut().expect("the reply").to_vec();
        assert_eq!(&data[8..16], b"SD/MMC\0\0");
        assert_eq!(&data[16..22], b"QEMU!\0");
        assert_eq!(data[1], 0, "a non-removable slot");
        scsi_xs_put(xs);

        // The vital product data pages are not emulated.
        let evpd = ScsiInquiry {
            flags: SI_EVPD,
            ..inquiry
        };
        let (xs, r) = scsi_xs_sync(cmd(&link, SCSI_NOSLEEP, &evpd, 6, n, SCSI_DATA_IN));
        assert!(r.is_err());
        assert_eq!(xs.error, XS_DRIVER_STUFFUP);
        scsi_xs_put(xs);

        let rc = ScsiRw10 {
            opcode: READ_CAPACITY,
            ..ScsiRw10::default()
        };
        let (mut xs, r) = scsi_xs_sync(cmd(&link, SCSI_NOSLEEP, &rc, 10, 8, SCSI_DATA_IN));
        assert_eq!(r, Ok(()));
        assert_eq!(
            xs.data_slice_mut().expect("the reply"),
            &[0, 1, 0xff, 0xff, 0, 0, 2, 0]
        );
        scsi_xs_put(xs);

        for opcode in [TEST_UNIT_READY, START_STOP, SYNCHRONIZE_CACHE] {
            let c = ScsiRw10 {
                opcode,
                ..ScsiRw10::default()
            };
            let (xs, r) = scsi_xs_sync(cmd(&link, SCSI_NOSLEEP, &c, 10, 0, 0));
            assert_eq!(r, Ok(()), "{opcode:#x}");
            scsi_xs_put(xs);
        }
        // MODE SENSE is not emulated.
        let c = ScsiRw10 {
            opcode: 0x1a,
            ..ScsiRw10::default()
        };
        let (xs, r) = scsi_xs_sync(cmd(&link, SCSI_NOSLEEP, &c, 6, 0, 0));
        assert!(r.is_err());
        scsi_xs_put(xs);
        assert_eq!(seen(&slot, READ_OPS) + seen(&slot, WRITE_OPS), 0);
    }

    /// `pattern`'s `n` bytes seeded by `seed`.
    fn pattern(n: usize, seed: u8) -> Vec<u8> {
        (0..n)
            .map(|i| (i as u8).wrapping_mul(29).wrapping_add(seed))
            .collect()
    }

    /// `cdb` run through `link` and waited for, with `data` written first (a WRITE) or
    /// `len` bytes read back (a READ).
    fn rw<T: AbiPod>(
        link: &LinkRef,
        cdb: &T,
        cmdlen: usize,
        data: &[u8],
        len: usize,
        flags: i32,
    ) -> (Vec<u8>, Result<(), Errno>) {
        let n = data.len().max(len);
        let dir = if data.is_empty() {
            SCSI_DATA_IN
        } else {
            SCSI_DATA_OUT
        };
        let mut xs = cmd(link, 0, cdb, cmdlen, n, dir | flags);
        if !data.is_empty() {
            xs.data_write(0, data).expect("the data");
        }
        let (mut xs, r) = scsi_xs_sync(xs);
        let back = xs.data_slice_mut().map(|d| d.to_vec()).unwrap_or_default();
        scsi_xs_put(xs);
        (back, r)
    }

    #[test]
    fn reads_and_writes_run_on_the_task_thread() {
        let slot = Slot::new(Kind::Sd);
        let bus = attach("sdmmc62", &slot, 0, 0, None);
        assert_eq!(bus.settled().len(), 1);
        let (sc, link) = install(&bus, 1);

        let data = pattern(8 * 512, 3);
        let w = rw10(WRITE_10, 100, 8);
        assert_eq!(rw(&link, &w, 10, &data, 0, 0).1, Ok(()));
        assert!(seen(&slot, WRITE_OPS) >= 1);
        let r = rw10(READ_10, 100, 8);
        let (back, res) = rw(&link, &r, 10, &[], 8 * 512, 0);
        assert_eq!(res, Ok(()));
        assert_eq!(back, data);

        let one = pattern(512, 9);
        assert_eq!(
            rw(&link, &rw6(WRITE_COMMAND, 7, 1), 6, &one, 0, 0).1,
            Ok(())
        );
        let (back, res) = rw(&link, &rw6(READ_COMMAND, 7, 1), 6, &[], 512, 0);
        assert_eq!(res, Ok(()));
        assert_eq!(back, one);

        // Past the card's end: refused before anything is queued.
        let reads = seen(&slot, READ_OPS);
        let r = rw10(READ_10, SECTORS as u32 - 1, 2);
        assert!(rw(&link, &r, 10, &[], 1024, 0).1.is_err());
        let r = rw10(READ_10, SECTORS as u32, 1);
        assert!(rw(&link, &r, 10, &[], 512, 0).1.is_err());
        assert_eq!(seen(&slot, READ_OPS), reads);
        assert_eq!(queues(&sc), (0, SDMMC_SCSI_MAXCMDS));
    }

    #[test]
    fn a_polled_transfer_runs_in_its_caller() {
        // No task thread: only a polled transfer can end.
        let slot = Slot::new(Kind::Sd);
        let (bus, sc, link) = quiet(&slot, 1);
        let data = pattern(2 * 512, 5);
        let w = rw10(WRITE_10, 40, 2);
        let mut xs = cmd(
            &link,
            SCSI_NOSLEEP,
            &w,
            10,
            data.len(),
            SCSI_DATA_OUT | SCSI_POLL,
        );
        xs.data_write(0, &data).expect("the data");
        xs.done = Done::Call(record);
        scsi_xs_exec(xs);
        let back = done();
        assert_eq!(back.len(), 1, "ended before scsi_cmd returned");
        assert_eq!(back[0].error, XS_NOERROR);
        assert_eq!(back[0].resid, 0);
        assert!(!bus.core().tasks.lock().pending(Task::Xs(0)));
        for xs in back {
            scsi_xs_put(xs);
        }
        assert_eq!(queues(&sc), (0, SDMMC_SCSI_MAXCMDS));
        let (back, r) = rw(&link, &rw10(READ_10, 40, 2), 10, &[], data.len(), SCSI_POLL);
        assert_eq!(r, Ok(()));
        assert_eq!(back, data);
    }

    /// A READ of one block at `lba` queued through `link` (not polled), ended into [`DONE`];
    /// its ccb's slot.
    fn queue_read(link: &LinkRef, lba: u32) -> usize {
        let mut xs = cmd(
            link,
            SCSI_NOSLEEP,
            &rw10(READ_10, lba, 1),
            10,
            512,
            SCSI_DATA_IN,
        );
        xs.done = Done::Call(record);
        let slot = sdmmc_ccb_slot(xs.io.expect("an opening"));
        scsi_xs_exec(xs);
        slot
    }

    #[test]
    fn a_time_out_before_the_thread_takes_the_task_ends_the_transfer() {
        let slot = Slot::new(Kind::Sd);
        let (bus, sc, link) = quiet(&slot, 1);
        let core = bus.core().clone();
        let s = queue_read(&link, 3);
        assert!(core.tasks.lock().pending(Task::Xs(s as u8)));
        assert_eq!(ccb(&sc, s), (SdmmcCcbState::Queued, true, 0));
        assert!(done().is_empty());

        sdmmc_stimeout(&sc, s);
        let back = done();
        assert_eq!(back.len(), 1);
        assert_eq!(back[0].error, XS_DRIVER_STUFFUP);
        assert!(!core.tasks.lock().pending(Task::Xs(s as u8)));
        assert_eq!(seen(&slot, READ_OPS), 0, "the card was never read");
        for xs in back {
            scsi_xs_put(xs);
        }
        assert_eq!(ccb(&sc, s), (SdmmcCcbState::Free, false, 0));
        assert_eq!(queues(&sc), (0, SDMMC_SCSI_MAXCMDS));
    }

    #[test]
    fn a_time_out_after_the_thread_took_the_task_fails_the_transfer_its_runner_ends() {
        let slot = Slot::new(Kind::Sd);
        let (bus, sc, link) = quiet(&slot, 1);
        let core = bus.core().clone();
        let s = queue_read(&link, 3);
        // The thread takes the task, then the time-out fires before it runs.
        assert_eq!(core.tasks.lock().pop(), Some(Task::Xs(s as u8)));
        sdmmc_stimeout(&sc, s);
        assert!(done().is_empty(), "left to its runner, as the C");
        assert_eq!(ccb(&sc, s), (SdmmcCcbState::Queued, true, SDMMC_CCB_F_ERR));

        sdmmc_scsi_task(&core, s);
        let back = done();
        assert_eq!(back.len(), 1);
        assert_eq!(back[0].error, XS_DRIVER_STUFFUP);
        assert_eq!(seen(&slot, READ_OPS), 1, "the runner moved the block");
        for xs in back {
            scsi_xs_put(xs);
        }
        assert_eq!(ccb(&sc, s), (SdmmcCcbState::Free, false, 0));
    }

    #[test]
    fn a_detach_ends_the_queued_and_the_waiting_transfers_in_one_pass() {
        // Bug 418: the C's detach loops until the run queue is empty, which a polled
        // transfer waiting for the bus lock never leaves.
        let slot = Slot::new(Kind::Sd);
        let (bus, sc, link) = quiet(&slot, 2);
        let core = bus.core().clone();
        let queued = queue_read(&link, 3);

        let mut g = core.bus.write();
        let w = rw10(WRITE_10, 9, 1);
        let mut xs = cmd(&link, SCSI_NOSLEEP, &w, 10, 512, SCSI_DATA_OUT | SCSI_POLL);
        xs.done = Done::Call(record);
        let polled = sdmmc_ccb_slot(xs.io.expect("an opening"));
        let runner = std::thread::spawn(move || scsi_xs_exec(xs));
        wait_until("the polled transfer queued", || {
            ccb(&sc, polled) == (SdmmcCcbState::Queued, true, 0)
        });

        // The C's order: the emulation is detached and freed (the bus's handle and the
        // time-outs' arguments given back) before the card is powered down.
        let at_power_off = std::sync::Arc::new(AtomicUsize::new(0));
        let (n, s) = (at_power_off.clone(), sc.clone());
        let before = MArc::count(&sc);
        slot.st().on_power_off = Some(Box::new(move || {
            n.store(MArc::count(&s), Ordering::Relaxed);
        }));
        sdmmc_card_detach(&core, g, DETACH_FORCE);
        runner.join().expect("the polled caller returned");
        assert_eq!(
            at_power_off.load(Ordering::Relaxed),
            before - 1 - SDMMC_SCSI_MAXCMDS
        );

        let back = done();
        assert_eq!(back.len(), 2);
        assert!(back.iter().all(|xs| xs.error == XS_DRIVER_STUFFUP));
        assert!(!core.tasks.lock().pending(Task::Xs(queued as u8)));
        assert!(core.bus.write().scbus.is_none());
        assert_eq!(seen(&slot, READ_OPS) + seen(&slot, WRITE_OPS), 0);
        for xs in back {
            scsi_xs_put(xs);
        }
        assert_eq!(queues(&sc), (0, SDMMC_SCSI_MAXCMDS));

        // A transfer after the detach ends at once.
        let s = queue_read(&link, 3);
        let back = done();
        assert_eq!(back.len(), 1);
        assert_eq!(back[0].error, XS_DRIVER_STUFFUP);
        assert!(!core.tasks.lock().pending(Task::Xs(s as u8)));
        for xs in back {
            scsi_xs_put(xs);
        }
    }

    #[test]
    fn a_transfer_is_cut_to_what_the_host_moves_at_once() {
        let slot = Slot::new(Kind::Sd);
        let bus = attach("sdmmc63", &slot, 0, 0, None);
        assert_eq!(bus.settled().len(), 1);
        let (sc, link) = install(&bus, 1);
        // max_xfer 0: minphys alone.
        let bp = Buf::new();
        bp.set_bcount(1 << 20);
        sdmmc_minphys(&sc, &bp, &link);
        assert_eq!(bp.bcount(), crate::fs::buf::MAXPHYS as i64);
        bp.set_bcount(4096);
        assert!(SdmmcAdapter(sc.clone()).dev_minphys(&bp, &link));
        assert_eq!(bp.bcount(), 4096);
    }
}
/* </TESTS> */
