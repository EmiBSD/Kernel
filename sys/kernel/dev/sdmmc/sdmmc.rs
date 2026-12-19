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
//! `sdmmc(4)`: the host controller independent SD/MMC bus driver, based on information from
//! SanDisk SD Card Product Manual Revision 2.2 (SanDisk), SDIO Simple Specification Version
//! 1.0 (SDIO) and the Linux "mmc" driver.
//!
//! Upstream: sys/dev/sdmmc/sdmmc.c @ 3ce1f3f79392
//! LZ: sys/dev/sdmmc/sdmmc.rs@e8249449d905
//!
//! One `sdmmc` attaches per card slot, below its host controller (`sdmmc* at sdhc?`). Attach
//! starts a kernel thread that runs the slot's tasks: the discovery task powers the card up,
//! identifies its I/O functions and memory cards (`sdmmc_io.rs`, `sdmmc_mem.rs`) and attaches
//! the SCSI emulation for memory (`sdmmc_scsi.rs`) and the drivers of the I/O functions; the
//! SCSI emulation queues its transfers on the same thread. Every command goes through the
//! chip's `exec_command` under the slot's `sc_lock`.
//!
//! ## Deviations
//! - The C's 0/1 returns (`sdmmc_enable`, `sdmmc_scan`, `sdmmc_init`, `sdmmc_set_bus_power`,
//!   `sdmmc_send_if_cond`, `sdmmc_set_relative_addr`) are `Result<(), Errno>`, with `EIO`
//!   for the bare 1.
//! - `sdmmc_attach` with `SMC_CAPS_DMA` and no DMA tag prints the map's failure ("can't
//!   create DMA map") where the C would call through a NULL tag; a host-supplied map
//!   (`saa.dmap`) is not taken (U369: no host of this tree supplies one).
//! - The bus keeps a buffer for a PIO transfer whose data the kernel has only as an address
//!   (`SdmmcBus::bounce`), made at attach on a host without DMA or with
//!   `SMC_CAPS_SINGLE_ONLY`; the C hands the host the data's address. A transfer the kernel
//!   maps is moved in place, as the C's.
//! - The dead `wakeup(cmd)` of `sdmmc_mmc_command` goes: nothing sleeps on a command.
//! - `sdmmc_card_detach` releases the bus lock while the memory card's `scsibus` detaches
//!   and takes it again to power the card down (`sdmmc_scsi.rs`, bug 418); the C holds
//!   it throughout. The order of the steps is the C's.
//! - Not configured, as in GENERIC: `SDMMC_IOCTL` (`sdmmc_ioctl` and its `bio_register` are
//!   not written, U369) and `SDMMC_DEBUG` (`sdmmc_dump_command`, the `DPRINTF`s).
//!
//! ## Redesign
//! - The node's softc ([`SdmmcSoftc`]) holds the bus, an [`SdmmcCore`], set once by attach;
//!   a host reaches it with [`sdmmc_core`] after its `config_found` (the C casts the child
//!   `struct device *` to the softc). The core holds no handle of its node: the task thread
//!   is handed both ([`SdmmcThread`]), so the node, its softc and the core never hold each
//!   other in a cycle, and the thread's handles go when it exits.
//! - `sc_lock` guards [`SdmmcBus`]; every function of the C that asserts it takes
//!   `&mut BusState` (or `&mut SdmmcBus`): the borrow is the assertion and no callee can
//!   release the lock its caller holds (bug 414). The command functions take the core for
//!   the chip and the state for what the command changes.
//! - The task list is a closed enum on an index queue under a mutex at `IPL_SDMMC`
//!   ([`TaskState`]): queueing, dequeueing and the pending test are O(1), as the C's TAILQ.
//!   The thread is a [`thread::Start::Shared`] start; `sc_task_thread` is
//!   [`TaskState::thread`], cleared under the mutex the detach sleeps with, so its wakeup
//!   cannot be lost.
//! - `sdmmc_function_alloc` makes a [`Function`] by value; the list
//!   ([`BusState::fns`]) owns it, and `sdmmc_function_free` is the list's clear.
//! - `sdmmc_holds_root_device` compares the root's grandparent with the node by handle.

use core::sync::atomic::{AtomicBool, Ordering};

use hal::mem::malloc::{M_WAITOK, MArc, MArray, MBox};
use hal::mem::pool::AnyArc;
use hal::sync::mutex::Mutexed;
use hal::sync::rwlock::{Rwlocked, WriteGuard};
use hal::sync::sleep::{INFSLP, PWAIT, cold, tsleep_nsec, wakeup};
use hal::sync::slot::LoanSlot;
use sysdefs::base::errno::Errno;

use crate::assert::kpanic;
use crate::base::prf::printf;
use crate::dev::autoconf::{config_activate_children, config_pending_decr, config_pending_incr};
use crate::dev::bus_dma::{MapReq, XsMap};
use crate::dev::device::{
    DETACH_FORCE, DV_DULL, DVACT_RESUME, DVACT_SUSPEND, DevRef, Devclass, Driver, Ident, M_DEVBUF,
    Match, Typed, UnitTable,
};
use crate::dev::disk::rootdv;
use crate::dev::sdmmc::sdmmc_io::{
    sdmmc_intr_task, sdmmc_io_attach, sdmmc_io_detach, sdmmc_io_enable, sdmmc_io_init,
    sdmmc_io_scan,
};
use crate::dev::sdmmc::sdmmc_mem::{sdmmc_mem_enable, sdmmc_mem_init, sdmmc_mem_scan};
use crate::dev::sdmmc::sdmmc_scsi::{
    sdmmc_scsi_attach, sdmmc_scsi_detach, sdmmc_scsi_free, sdmmc_scsi_task,
};
use crate::dev::sdmmc::sdmmcchip::{
    SDMMC_SDCLK_400KHZ, SDMMC_SDCLK_OFF, SDMMC_TIMING_LEGACY, Sdmmcbus, SdmmcbusAttachArgs,
};
use crate::dev::sdmmc::sdmmcreg::{
    MMC_APP_CMD, MMC_GO_IDLE_STATE, MMC_R1_APP_CMD, MMC_SELECT_CARD, MMC_SET_RELATIVE_ADDR,
    SD_OCR_VOL_MASK, SD_SEND_IF_COND, SD_SEND_RELATIVE_ADDR, mmc_arg_rca, mmc_r1, sd_r6_rca,
};
use crate::dev::sdmmc::sdmmcvar::{
    BusState, FnId, Function, IPL_SDMMC, SCF_CMD_AC, SCF_CMD_BC, SCF_CMD_BCR, SCF_RSP_R0,
    SCF_RSP_R1, SCF_RSP_R6, SCF_RSP_R7, SDMMC_MAXNSEGS, SFF_ERROR, SMC_CAPS_4BIT_MODE,
    SMC_CAPS_8BIT_MODE, SMC_CAPS_DMA, SMC_CAPS_MMC_DDR52, SMC_CAPS_MMC_HIGHSPEED,
    SMC_CAPS_MMC_HS200, SMC_CAPS_NONREMOVABLE, SMC_CAPS_SD_HIGHSPEED, SMC_CAPS_SINGLE_ONLY,
    SMC_CAPS_UHS_SDR50, SMC_CAPS_UHS_SDR104, SMF_CARD_ATTACHED, SMF_IO_MODE, SMF_MEM_MODE,
    SMF_SD_MODE, SdmmcBus, SdmmcCommand, SdmmcCore, Task, TaskState,
};
use crate::fs::buf::MAXPHYS;
use crate::proc::thread;
use crate::time::clock::delay;

/// `sdmmc_cd`'s units.
static SDMMC_UNITS: UnitTable = UnitTable::new();

/// `sdmmc_ca` with `sdmmc_cd`: `sdmmc* at sdhc?`.
pub static SDMMC: Typed<SdmmcDriver> = Typed::NEW;

/// The driver `sdmmc(4)`.
pub struct SdmmcDriver;

/// The node's softc: the bus its attach made.
pub struct SdmmcSoftc {
    /// The bus; unset when the attach failed (no DMA map).
    pub core: hal::sync::once::OnceStatic<MArc<SdmmcCore>>,
}

/// What the task thread runs with: the bus and its node (for the children it attaches).
pub struct SdmmcThread {
    /// The bus.
    pub core: MArc<SdmmcCore>,
    /// The `sdmmc` node.
    pub dev: DevRef,
}

impl Driver for SdmmcDriver {
    const NAME: &'static [u8] = b"sdmmc";
    const CLASS: Devclass = DV_DULL;
    type Bus = Sdmmcbus;
    type Softc = SdmmcSoftc;
    fn units() -> &'static UnitTable {
        &SDMMC_UNITS
    }
    fn softc(_id: &Ident<'_>) -> SdmmcSoftc {
        SdmmcSoftc {
            core: hal::sync::once::OnceStatic::new(),
        }
    }
    fn probe(_parent: Option<&DevRef>, _m: &Match, saa: &SdmmcbusAttachArgs) -> i32 {
        sdmmc_match(saa)
    }
    fn attach(_parent: Option<&DevRef>, dev: &DevRef, sc: &SdmmcSoftc, saa: &SdmmcbusAttachArgs) {
        sdmmc_attach(dev, sc, saa);
    }
    fn detach(_dev: &DevRef, sc: &SdmmcSoftc, _flags: i32) -> Result<(), Errno> {
        sdmmc_detach(sc);
        Ok(())
    }
    fn activate(dev: &DevRef, sc: &SdmmcSoftc, act: i32) -> Option<Result<(), Errno>> {
        Some(sdmmc_activate(dev, sc, act))
    }
}

/// `sdmmc_match`: the host names the bus `"sdmmc"`.
pub fn sdmmc_match(saa: &SdmmcbusAttachArgs) -> i32 {
    i32::from(saa.busname == SdmmcDriver::NAME)
}

/// The attach line's words for the host's capabilities (`": 4-bit, sd high-speed, dma"`),
/// each handed to `out` in order.
pub fn sdmmc_caps_words(caps: u32, mut out: impl FnMut(&'static str)) {
    if caps & SMC_CAPS_8BIT_MODE != 0 {
        out(": 8-bit");
    } else if caps & SMC_CAPS_4BIT_MODE != 0 {
        out(": 4-bit");
    } else {
        out(": 1-bit");
    }
    for (cap, word) in [
        (SMC_CAPS_SD_HIGHSPEED, ", sd high-speed"),
        (SMC_CAPS_UHS_SDR50, ", sdr50"),
        (SMC_CAPS_UHS_SDR104, ", sdr104"),
        (SMC_CAPS_MMC_HIGHSPEED, ", mmc high-speed"),
        (SMC_CAPS_MMC_DDR52, ", ddr52"),
        (SMC_CAPS_MMC_HS200, ", hs200"),
        (SMC_CAPS_DMA, ", dma"),
    ] {
        if caps & cap != 0 {
            out(word);
        }
    }
}

/// The unit's name, kept for the kernel's life: the bus's, its lock's and its thread's.
fn sdmmc_name(dev: &DevRef) -> &'static str {
    let Some(b) = MBox::new(M_DEVBUF, M_WAITOK, *dev.xname_bytes()) else {
        kpanic(format_args!("{}: no memory for the name", dev.xname()));
    };
    let b: &'static [u8; 16] = MBox::leak(b);
    let n = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    match core::str::from_utf8(&b[..n]) {
        Ok(s) => s,
        Err(_) => "sdmmc",
    }
}

/// `sdmmc_attach`.
pub fn sdmmc_attach(dev: &DevRef, sc: &SdmmcSoftc, saa: &SdmmcbusAttachArgs) {
    sdmmc_caps_words(saa.caps, |w| printf(format_args!("{w}")));
    printf(format_args!("\n"));

    let Some(chip) = saa.chip.take() else {
        kpanic(format_args!(
            "{}: no chip in the attach arguments",
            dev.xname()
        ));
    };
    let name = sdmmc_name(dev);
    let max_seg = if saa.max_seg != 0 {
        saa.max_seg
    } else {
        MAXPHYS
    };

    let mut dmap = None;
    if saa.caps & SMC_CAPS_DMA != 0 {
        let req = MapReq {
            size: MAXPHYS,
            nsegments: SDMMC_MAXNSEGS,
            maxsegsz: max_seg,
            boundary: saa.dma_boundary,
            nowait: true,
            allocnow: true,
            dma64: false,
        };
        if let Some(Ok(m)) = saa.dmat.map(|t| XsMap::create(t, &req)) {
            dmap = Some(m);
        } else {
            printf(format_args!("{name}: can't create DMA map\n"));
            return;
        }
    }
    let bounce_len = if saa.caps & SMC_CAPS_SINGLE_ONLY != 0 {
        chip.host_maxblklen()
    } else if saa.caps & SMC_CAPS_DMA == 0 {
        MAXPHYS
    } else {
        0
    };
    let bounce =
        (bounce_len != 0).then(
            || match MArray::new(M_DEVBUF, M_WAITOK, bounce_len, |_| 0u8) {
                Some(b) => b,
                None => kpanic(format_args!("{name}: no memory for the bounce buffer")),
            },
        );

    let core = SdmmcCore {
        name,
        chip,
        dmat: saa.dmat,
        caps: saa.caps,
        max_seg,
        max_xfer: saa.max_xfer,
        bus: Rwlocked::new(
            name,
            SdmmcBus {
                st: BusState::new(saa.flags),
                dmap: LoanSlot::new(dmap),
                bounce,
                scbus: None,
            },
        ),
        tasks: Mutexed::new(IPL_SDMMC, TaskState::new()),
        intrq: Mutexed::new(hal::cpu::intr::IPL_HIGH, None),
        present: AtomicBool::new(false),
        config_pending: AtomicBool::new(false),
    };
    let Some(core) = MArc::new(M_DEVBUF, M_WAITOK, core) else {
        kpanic(format_args!("{name}: no memory for the bus"));
    };
    if sc.core.set(core.clone()).is_err() {
        kpanic(format_args!("{name}: attached twice"));
    }

    // Create the event thread that will attach and detach cards and perform other lengthy
    // operations. Enter config_pending state until the discovery task has run for the
    // first time.
    core.config_pending.store(true, Ordering::Relaxed);
    config_pending_incr();
    let Some(arg) = MArc::new(
        M_DEVBUF,
        M_WAITOK,
        SdmmcThread {
            core,
            dev: dev.clone(),
        },
    ) else {
        kpanic(format_args!("{name}: no memory for the task thread"));
    };
    thread::create_deferred(thread::Start::Shared(sdmmc_create_thread, MArc::erase(arg)));
}

/// `sdmmc_detach`: the task thread told to finish (it detaches the card), and waited for;
/// the DMA map destroyed.
pub fn sdmmc_detach(sc: &SdmmcSoftc) {
    let Some(core) = sc.core.get() else {
        return;
    };
    {
        let mut g = core.tasks.lock();
        g.dying = 1;
        while g.thread {
            wakeup(&raw const core.tasks);
            let _ = g.sleep_nsec(die_chan(core), PWAIT, "mmcdie", INFSLP);
        }
    }
    drop(core.bus.write().dmap.take());
}

/// `sdmmc_activate`.
pub fn sdmmc_activate(dev: &DevRef, sc: &SdmmcSoftc, act: i32) -> Result<(), Errno> {
    let core = sc.core.get();
    match act {
        DVACT_SUSPEND => {
            let rv = config_activate_children(dev, act);
            // If card in slot, cause a detach/re-attach.
            if let Some(core) = core
                && core.present.load(Ordering::Relaxed)
                && !core.has_caps(SMC_CAPS_NONREMOVABLE)
                && !sdmmc_holds_root_device(dev)
            {
                core.tasks.lock().dying = -1;
            }
            rv
        }
        DVACT_RESUME => {
            if let Some(core) = core {
                wakeup(&raw const core.tasks);
            }
            config_activate_children(dev, act)
        }
        _ => config_activate_children(dev, act),
    }
}

/// `sdmmc_holds_root_device`: the root disk is a grandchild of this bus (its `sd` on the
/// bus's `scsibus`).
pub fn sdmmc_holds_root_device(dev: &DevRef) -> bool {
    rootdv().is_some_and(|r| {
        r.parent()
            .and_then(|p| p.parent())
            .is_some_and(|gp| MArc::ptr_eq(gp, dev))
    })
}

/// `sdmmc_create_thread` (`kthread_create_deferred`'s function): the bus's task thread,
/// named after the unit.
#[allow(
    clippy::needless_pass_by_value,
    reason = "the start's handle: given to the thread, or dropped with a failed creation"
)]
fn sdmmc_create_thread(arg: AnyArc) {
    let Some(t) = arg.downcast_ref::<SdmmcThread>() else {
        kpanic(format_args!("sdmmc_create_thread: not a bus"));
    };
    let core = t.core.clone();
    core.tasks.lock().thread = true;
    if thread::create(
        core.name.as_bytes(),
        thread::Start::Shared(sdmmc_task_thread, arg),
    )
    .is_err()
    {
        core.tasks.lock().thread = false;
        printf(format_args!("{}: can't create task thread\n", core.name));
    }
}

/// `sdmmc_task_thread`: runs the queued tasks until the bus detaches; a suspend's request
/// (`sc_dying == -1`) detaches the card and starts over with a discovery.
#[allow(
    clippy::needless_pass_by_value,
    reason = "the thread owns its handle: dropped here, before the thread exits"
)]
fn sdmmc_task_thread(arg: AnyArc) {
    let Some(t) = arg.downcast_ref::<SdmmcThread>() else {
        kpanic(format_args!("sdmmc_task_thread: not a bus"));
    };
    let core = &t.core;
    loop {
        sdmmc_needs_discover(core);
        let mut g = core.tasks.lock();
        while g.dying == 0 {
            while let Some(task) = g.pop() {
                drop(g);
                sdmmc_run_task(t, task);
                g = core.tasks.lock();
            }
            if g.dying != 0 {
                break;
            }
            let _ = g.sleep_nsec(&raw const core.tasks, PWAIT, "mmctsk", INFSLP);
        }
        drop(g);

        if core.present.load(Ordering::Relaxed) {
            sdmmc_card_detach(core, core.bus.write(), DETACH_FORCE);
        }

        // During a suspend, the card is detached since we do not know if it is the same
        // upon wakeup. Go re-discover the bus. `sc_dying` is read again: a host detach
        // during the card's detach set it to 1, and its sleeper waits for this thread.
        let mut g = core.tasks.lock();
        if g.dying == -1 {
            core.present.store(false, Ordering::Relaxed);
            g.dying = 0;
            continue;
        }
        g.thread = false;
        wakeup(die_chan(core));
        break;
    }
}

/// A task's function with its argument (`task->func(task->arg)`).
fn sdmmc_run_task(t: &SdmmcThread, task: Task) {
    match task {
        Task::Discover => sdmmc_discover_task(&t.core, &t.dev),
        Task::Intr => sdmmc_intr_task(&t.core),
        Task::Xs(slot) => sdmmc_scsi_task(&t.core, usize::from(slot)),
    }
}

/// `sdmmc_add_task`: `task` queued (once) and the thread woken.
pub fn sdmmc_add_task(core: &SdmmcCore, task: Task) {
    let mut g = core.tasks.lock();
    g.add(task);
    wakeup(&raw const core.tasks);
}

/// `sdmmc_del_task`: `task` off the queue if it is on it.
pub fn sdmmc_del_task(core: &SdmmcCore, task: Task) {
    core.tasks.lock().del(task);
}

/// `sdmmc_needs_discover`: what a host calls when a card may have come or gone (from its
/// interrupt too): the discovery task queued unless it is already.
pub fn sdmmc_needs_discover(core: &SdmmcCore) {
    let mut g = core.tasks.lock();
    if !g.pending(Task::Discover) {
        g.add(Task::Discover);
        wakeup(&raw const core.tasks);
    }
}

/// `sdmmc_discover_task`: a card that appeared is attached, one that went is detached; the
/// first run ends the attach's `config_pending`.
pub fn sdmmc_discover_task(core: &MArc<SdmmcCore>, dev: &DevRef) {
    if core.chip.card_detect() {
        if !core.present.load(Ordering::Relaxed) {
            core.present.store(true, Ordering::Relaxed);
            sdmmc_card_attach(core, dev);
        }
    } else if core.present.load(Ordering::Relaxed) {
        core.present.store(false, Ordering::Relaxed);
        sdmmc_card_detach(core, core.bus.write(), DETACH_FORCE);
    }

    if core.config_pending.swap(false, Ordering::Relaxed) {
        config_pending_decr();
    }
}

/// `sdmmc_card_attach`: called from process context when a card is present.
pub fn sdmmc_card_attach(core: &MArc<SdmmcCore>, dev: &DevRef) {
    let mut b = core.bus.write();
    let bus = &mut *b;
    bus.st.flags &= !SMF_CARD_ATTACHED;

    let ok = 'attach: {
        // Power up the card (or card stack).
        if sdmmc_enable(core, &mut bus.st).is_err() {
            printf(format_args!("{}: can't enable card\n", core.name));
            break 'attach false;
        }
        // Scan for I/O functions and memory cards on the bus, allocating a function for
        // each.
        if sdmmc_scan(core, &mut bus.st).is_err() {
            printf(format_args!("{}: no functions\n", core.name));
            break 'attach false;
        }
        // Initialize the I/O functions and memory cards.
        if sdmmc_init(core, &mut bus.st).is_err() {
            printf(format_args!("{}: init failed\n", core.name));
            break 'attach false;
        }
        // Attach SCSI emulation for memory cards.
        if bus.st.has_flag(SMF_MEM_MODE) {
            sdmmc_scsi_attach(core, dev, bus);
        }
        // Attach I/O function drivers.
        if bus.st.has_flag(SMF_IO_MODE) {
            sdmmc_io_attach(core, dev, &mut bus.st);
        }
        true
    };
    if ok {
        bus.st.flags |= SMF_CARD_ATTACHED;
    } else {
        sdmmc_card_detach(core, b, DETACH_FORCE);
    }
}

/// `sdmmc_card_detach`: called from process context with `DETACH_*` flags when cards are
/// gone: the children detached, the card powered down, the functions freed, in the C's
/// order. The caller's bus lock is taken by value: it is released while the `scsibus`
/// detaches ([`sdmmc_scsi_free`], bug 418) and taken again to power the card down.
pub fn sdmmc_card_detach<'a>(core: &'a SdmmcCore, mut b: WriteGuard<'a, SdmmcBus>, _flags: i32) {
    if b.st.has_flag(SMF_CARD_ATTACHED) {
        // Detach I/O function drivers.
        if b.st.has_flag(SMF_IO_MODE) {
            sdmmc_io_detach(core, &mut b.st);
        }
        // Detach the SCSI emulation for memory cards. Only this thread and polled
        // transfers take the bus lock, and the emulation turns the latter away once it is
        // gone, so the lock is released while the scsibus waits for its openings.
        if b.st.has_flag(SMF_MEM_MODE) {
            let scsi = sdmmc_scsi_detach(&mut b);
            if scsi.is_some() {
                drop(b);
                sdmmc_scsi_free(scsi);
                b = core.bus.write();
            }
        }
        b.st.flags &= !SMF_CARD_ATTACHED;
    }
    let st = &mut b.st;

    // Power down.
    sdmmc_disable(core, st);

    // Free all function records.
    st.fns.clear();
    st.function_count = 0;
    st.fn0 = None;
}

/// `sdmmc_enable`: the card powered at the host's voltages and the lowest clock, then its
/// I/O functions and memory set up.
pub fn sdmmc_enable(core: &SdmmcCore, st: &mut BusState) -> Result<(), Errno> {
    let r = 'enable: {
        // Calculate the equivalent of the card OCR from the host capabilities and select
        // the maximum supported bus voltage.
        let host_ocr = core.chip.host_ocr();
        if let Err(e) = core.chip.bus_power(host_ocr) {
            printf(format_args!("{}: can't supply bus power\n", core.name));
            break 'enable Err(e);
        }
        // Select the minimum clock frequency.
        if let Err(e) = core.chip.bus_clock(SDMMC_SDCLK_400KHZ, SDMMC_TIMING_LEGACY) {
            printf(format_args!("{}: can't supply clock\n", core.name));
            break 'enable Err(e);
        }
        // XXX wait for card to power up
        sdmmc_delay(250_000);

        // Initialize SD I/O card function(s).
        if let Err(e) = sdmmc_io_enable(core, st) {
            break 'enable Err(e);
        }
        // Initialize SD/MMC memory card(s).
        if st.has_flag(SMF_MEM_MODE) {
            sdmmc_mem_enable(core, st)
        } else {
            Ok(())
        }
    };
    if r.is_err() {
        sdmmc_disable(core, st);
    }
    r
}

/// `sdmmc_disable`: no card selected, the bus's clock and power off.
pub fn sdmmc_disable(core: &SdmmcCore, st: &mut BusState) {
    // XXX complete commands if card is still present.
    // Make sure no card is still selected.
    let _ = sdmmc_select_card(core, st, None);
    // Turn off bus power and clock.
    let _ = core.chip.bus_clock(SDMMC_SDCLK_OFF, SDMMC_TIMING_LEGACY);
    let _ = core.chip.bus_power(0);
}

/// `sdmmc_set_bus_power`: the lowest bus voltage supported by the card and the host.
pub fn sdmmc_set_bus_power(
    core: &SdmmcCore,
    _st: &mut BusState,
    host_ocr: u32,
    card_ocr: u32,
) -> Result<(), Errno> {
    // Mask off unsupported voltage levels and select the lowest.
    let ocr = sdmmc_lowest_ocr(host_ocr, card_ocr);
    if ocr == 0 || core.chip.bus_power(ocr).is_err() {
        return Err(Errno::EIO);
    }
    Ok(())
}

/// The OCR `sdmmc_set_bus_power` asks the chip for: the voltages both sides support, cut to
/// the lowest one and the one above it.
pub fn sdmmc_lowest_ocr(host_ocr: u32, card_ocr: u32) -> u32 {
    let mut host_ocr = host_ocr & card_ocr;
    for bit in 4..23 {
        if host_ocr & (1 << bit) != 0 {
            host_ocr &= 3 << bit;
            break;
        }
    }
    host_ocr
}

/// `sdmmc_function_alloc`: a function of the bus, not yet on its list.
pub fn sdmmc_function_alloc(core: &SdmmcCore) -> Function {
    Function::new(u32::try_from(core.chip.host_maxblklen()).unwrap_or(u32::MAX))
}

/// `sdmmc_scan`: scan for I/O functions and memory cards on the bus, allocating a function
/// for each.
pub fn sdmmc_scan(core: &SdmmcCore, st: &mut BusState) -> Result<(), Errno> {
    // Scan for I/O functions.
    if st.has_flag(SMF_IO_MODE) {
        sdmmc_io_scan(core, st);
    }
    // Scan for memory cards on the bus.
    if st.has_flag(SMF_MEM_MODE) {
        sdmmc_mem_scan(core, st);
    }
    // There should be at least one function now.
    if st.fns.is_empty() {
        printf(format_args!("{}: can't identify card\n", core.name));
        return Err(Errno::EIO);
    }
    Ok(())
}

/// `sdmmc_init`: initialize all the distinguished functions of the card, be it I/O or
/// memory functions.
pub fn sdmmc_init(core: &SdmmcCore, st: &mut BusState) -> Result<(), Errno> {
    // Initialize all identified card functions.
    for sf in st.ids() {
        if st.has_flag(SMF_IO_MODE) && sdmmc_io_init(core, st, sf).is_err() {
            printf(format_args!("{}: i/o init failed\n", core.name));
        }
        if st.has_flag(SMF_MEM_MODE) && sdmmc_mem_init(core, st, sf).is_err() {
            printf(format_args!("{}: mem init failed\n", core.name));
        }
    }
    // Any good functions left after initialization?
    if st.fns.iter().any(|f| !f.has_flag(SFF_ERROR)) {
        return Ok(());
    }
    // No, we should probably power down the card.
    Err(Errno::EIO)
}

/// The wait channel of `sdmmc_delay` (the C's `&sdmmc_delay`): nothing wakes it.
static MMCDLY: u8 = 0;

/// `sdmmc_delay`: a sleep when the kernel is not cold and the wait is past a tick, else a
/// spin.
pub fn sdmmc_delay(usecs: u32) {
    let tick = u32::try_from(crate::time::timeout::tick()).unwrap_or(0);
    if !cold() && usecs > tick {
        let _ = tsleep_nsec(&raw const MMCDLY, PWAIT, "mmcdly", u64::from(usecs) * 1000);
    } else {
        delay(usecs);
    }
}

/// `sdmmc_app_command`: CMD55 to the selected card, then `cmd`; `ENODEV` when the card does
/// not take application commands.
pub fn sdmmc_app_command(
    core: &SdmmcCore,
    st: &mut BusState,
    cmd: &mut SdmmcCommand<'_>,
) -> Result<(), Errno> {
    let arg = st.card.map_or(0, |c| mmc_arg_rca(st.sf(c).rca));
    let mut acmd = SdmmcCommand::new(MMC_APP_CMD, arg, SCF_CMD_AC | SCF_RSP_R1);
    sdmmc_mmc_command(core, st, &mut acmd)?;
    if mmc_r1(&acmd.resp) & MMC_R1_APP_CMD == 0 {
        // Card does not support application commands.
        return Err(Errno::ENODEV);
    }
    sdmmc_mmc_command(core, st, cmd)
}

/// `sdmmc_mmc_command`: execute an MMC command and its data transfer. All interactions with
/// the host controller to complete the command happen in the context of the current
/// process.
pub fn sdmmc_mmc_command(
    core: &SdmmcCore,
    _st: &mut BusState,
    cmd: &mut SdmmcCommand<'_>,
) -> Result<(), Errno> {
    core.chip.exec_command(cmd);
    match cmd.error {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

/// `sdmmc_go_idle_state`: send the "GO IDLE STATE" command.
pub fn sdmmc_go_idle_state(core: &SdmmcCore, st: &mut BusState) {
    let mut cmd = SdmmcCommand::new(MMC_GO_IDLE_STATE, 0, SCF_CMD_BC | SCF_RSP_R0);
    let _ = sdmmc_mmc_command(core, st, &mut cmd);
}

/// `sdmmc_send_if_cond`: send the "SEND_IF_COND" command, to check operating condition.
pub fn sdmmc_send_if_cond(core: &SdmmcCore, st: &mut BusState, card_ocr: u32) -> Result<(), Errno> {
    let pat: u8 = 0x23; // any pattern will do here
    let arg = (u32::from(card_ocr & SD_OCR_VOL_MASK != 0) << 8) | u32::from(pat);
    let mut cmd = SdmmcCommand::new(SD_SEND_IF_COND, arg, SCF_CMD_BCR | SCF_RSP_R7);
    if sdmmc_mmc_command(core, st, &mut cmd).is_err() {
        return Err(Errno::EIO);
    }
    if cmd.resp[0] as u8 != pat {
        return Err(Errno::EIO);
    }
    Ok(())
}

/// `sdmmc_set_relative_addr`: retrieve (SD) or set (MMC) the relative card address of `sf`.
pub fn sdmmc_set_relative_addr(
    core: &SdmmcCore,
    st: &mut BusState,
    sf: &mut Function,
) -> Result<(), Errno> {
    let sd = st.has_flag(SMF_SD_MODE);
    let mut cmd = if sd {
        SdmmcCommand::new(SD_SEND_RELATIVE_ADDR, 0, SCF_CMD_BCR | SCF_RSP_R6)
    } else {
        SdmmcCommand::new(
            MMC_SET_RELATIVE_ADDR,
            mmc_arg_rca(sf.rca),
            SCF_CMD_AC | SCF_RSP_R1,
        )
    };
    if sdmmc_mmc_command(core, st, &mut cmd).is_err() {
        return Err(Errno::EIO);
    }
    if sd {
        sf.rca = sd_r6_rca(&cmd.resp);
    }
    Ok(())
}

/// `sdmmc_select_card`: `sf` selected (`None`: every card deselected); nothing is sent when
/// it is the selected card, or has its address.
pub fn sdmmc_select_card(
    core: &SdmmcCore,
    st: &mut BusState,
    sf: Option<FnId>,
) -> Result<(), Errno> {
    let same = st.card == sf
        || match (st.card, sf) {
            (Some(c), Some(s)) => st.sf(c).rca == st.sf(s).rca,
            _ => false,
        };
    if same {
        st.card = sf;
        return Ok(());
    }

    let (arg, flags) = match sf {
        None => (0, SCF_CMD_AC | SCF_RSP_R0),
        Some(s) => (mmc_arg_rca(st.sf(s).rca), SCF_CMD_AC | SCF_RSP_R1),
    };
    let mut cmd = SdmmcCommand::new(MMC_SELECT_CARD, arg, flags);
    let r = sdmmc_mmc_command(core, st, &mut cmd);
    if r.is_ok() || sf.is_none() {
        st.card = sf;
    }
    r
}

/// The bus of the `sdmmc` node `dev`: what a host keeps after its `config_found` to call
/// [`sdmmc_needs_discover`] and `sdmmc_card_intr` (the C's `hp->sdmmc`); `None` for another
/// node, or one whose attach failed.
pub fn sdmmc_core(dev: &DevRef) -> Option<MArc<SdmmcCore>> {
    dev.softc()
        .downcast_ref::<SdmmcSoftc>()
        .and_then(|sc| sc.core.get().cloned())
}

/// The functions' records of a card a test identified (host tests).
#[cfg(test)]
pub(crate) fn sdmmc_functions(core: &SdmmcCore) -> alloc::vec::Vec<Function> {
    core.bus.write().st.fns.clone()
}

/// The channel `sdmmc_detach` sleeps on and the exiting thread wakes (the C's `sc`).
fn die_chan(core: &SdmmcCore) -> *const SdmmcCore {
    core
}

/// Host tests: a host controller with one card in its slot, an SD memory card or an SDIO
/// card of a few functions, answering the commands the bus sends as the cards do (an SDHC
/// card of 64 MiB with QEMU's registers), with a log of every command and failures to
/// inject.
#[cfg(test)]
pub(crate) mod fake {
    use alloc::boxed::Box;
    use alloc::collections::BTreeMap;
    use alloc::vec::Vec;
    use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
    use std::time::{Duration, Instant};

    use super::*;
    use crate::dev::autoconf::config_rootfound;
    use crate::dev::autoconf::tests::setup_root;
    use crate::dev::bus_dma::DmaRef;
    use crate::dev::device::{Aux, ConfigRow, Device, DriverOps};
    use crate::dev::pv::virtio::test_node;

    use sysdefs::base::errno::Errno;

    use crate::dev::sdmmc::sdmmcchip::SdmmcChip;
    use crate::dev::sdmmc::sdmmcreg::{
        MMC_OCR_3_2V_3_3V, MMC_OCR_3_3V_3_4V, MMC_OCR_HCS, MMC_OCR_MEM_READY, MMC_R1_APP_CMD,
        MMC_R1_READY_FOR_DATA,
    };
    use crate::dev::sdmmc::sdmmcvar::{CmdData, SCF_CMD_READ, SdmmcCommand, SdmmcResponse};

    /// The card in the slot.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) enum Kind {
        /// An SDHC memory card.
        Sd,
        /// An SDIO card with this many functions (no memory).
        Sdio(u8),
    }

    /// The voltages the card takes (2.7-3.6 V).
    pub(crate) const CARD_OCR: u32 = 0x00ff_8000;
    /// The card's address (CMD3's answer).
    pub(crate) const RCA: u16 = 0x4567;
    /// The SD card's sectors (64 MiB).
    pub(crate) const SECTORS: u32 = 131_072;

    /// The slot's state, the card's and what the host was asked.
    pub(crate) struct State {
        /// A card in the slot.
        pub present: bool,
        /// Which.
        pub kind: Kind,
        /// The host's voltages.
        pub host_ocr: u32,
        /// The host's longest block.
        pub maxblklen: usize,
        /// The SD card supports SDR104 (a UHS-I card).
        pub uhs: bool,
        /// Every command, as `(opcode, argument)`.
        pub log: Vec<(u16, u32)>,
        /// The command that fails, and how.
        pub fail: Option<(u16, Errno)>,
        /// CMD13 answers "busy" this many more times.
        pub busy: u32,
        /// The card's address, 0 before CMD3.
        pub rca: u16,
        /// The next command is an application command (after CMD55).
        pub app: bool,
        /// The SD card's written sectors (the others read as zeroes).
        pub blocks: BTreeMap<u32, Vec<u8>>,
        /// The DMA transfers, as `(opcode, segments, their bytes, the command's length)`.
        pub dma: Vec<(u16, usize, usize, usize)>,
        /// The SDIO card's registers, by function and address.
        pub regs: BTreeMap<(u32, u32), u8>,
        /// The card interrupt's mask (`card_intr_mask`).
        pub intr_mask: bool,
        /// The length of `log` when the card interrupt was last masked.
        pub masked_at: Option<usize>,
        /// `card_intr_ack` calls.
        pub acks: usize,
        /// `bus_clock` calls.
        pub clocks: Vec<(i32, i32)>,
        /// `bus_width` calls.
        pub widths: Vec<i32>,
        /// `bus_power` calls.
        pub powers: Vec<u32>,
        /// Run once (no lock held) when the host powers the card down: what another
        /// thread does meanwhile.
        pub on_power_off: Option<Box<dyn FnOnce() + Send>>,
    }

    /// The slot, shared by the chip the bus owns and the test.
    pub(crate) struct Slot(Mutex<State>);

    impl Slot {
        /// A slot holding a `kind` card, on a 3.3 V host of 512-byte blocks.
        pub(crate) fn new(kind: Kind) -> Arc<Slot> {
            let mut regs = BTreeMap::new();
            if let Kind::Sdio(n) = kind {
                sdio_registers(&mut regs, u32::from(n));
            }
            Arc::new(Slot(Mutex::new(State {
                present: true,
                kind,
                host_ocr: MMC_OCR_3_2V_3_3V | MMC_OCR_3_3V_3_4V,
                maxblklen: 512,
                uhs: false,
                log: Vec::new(),
                fail: None,
                busy: 0,
                rca: 0,
                app: false,
                blocks: BTreeMap::new(),
                dma: Vec::new(),
                regs,
                intr_mask: false,
                masked_at: None,
                acks: 0,
                clocks: Vec::new(),
                widths: Vec::new(),
                powers: Vec::new(),
                on_power_off: None,
            })))
        }

        /// The state, locked.
        pub(crate) fn st(&self) -> MutexGuard<'_, State> {
            self.0.lock().unwrap_or_else(PoisonError::into_inner)
        }

        /// How many commands `opcode` were sent.
        pub(crate) fn count(&self, opcode: u16) -> usize {
            self.st().log.iter().filter(|(o, _)| *o == opcode).count()
        }

        /// The SDIO register `reg` of function `func`.
        pub(crate) fn reg(&self, func: u32, reg: u32) -> u8 {
            self.st().regs.get(&(func, reg)).copied().unwrap_or(0)
        }
    }

    /// The SDIO card's registers: function 0's CIS pointer and CIS (its ids and two strings),
    /// each function's CIS pointer and a CIS naming it SDIO.
    fn sdio_registers(regs: &mut BTreeMap<(u32, u32), u8>, n: u32) {
        let mut put = |addr: u32, bytes: &[u8]| {
            for (i, &b) in bytes.iter().enumerate() {
                regs.insert((0, addr + i as u32), b);
            }
        };
        for f in 0..=n {
            let cis = 0x1000 + 0x100 * f;
            put(
                0x09 + 0x100 * f,
                &[cis as u8, (cis >> 8) as u8, (cis >> 16) as u8],
            );
        }
        put(
            0x1000,
            &[
                0x20, 0x04, 0xd0, 0x02, 0x29, 0x43, // MANFID
                0x15, 0x0d, 0x01, 0x00, b'F', b'a', b'k', b'e', 0, b'S', b'D', b'I', b'O', 0,
                0xff, // VERS_1
                0xff, // END
            ],
        );
        for f in 1..=n {
            put(0x1000 + 0x100 * f, &[0x21, 0x02, 0x0c, 0x00, 0xff]);
        }
    }

    /// `len` bits of `val` set at bit `start` of a response, as `MMC_RSP_BITS` reads them.
    pub(crate) fn rsp_set(resp: &mut SdmmcResponse, start: u32, len: u32, val: u32) {
        let mut bytes = [0u8; 16];
        for (i, w) in resp.iter().enumerate() {
            bytes[i * 4..i * 4 + 4].copy_from_slice(&w.to_ne_bytes());
        }
        for k in 0..len {
            let bit = (start - 8 + k) as usize;
            if (val >> k) & 1 != 0 {
                bytes[bit / 8] |= 1 << (bit % 8);
            } else {
                bytes[bit / 8] &= !(1 << (bit % 8));
            }
        }
        for (i, w) in resp.iter_mut().enumerate() {
            *w = u32::from_ne_bytes([
                bytes[i * 4],
                bytes[i * 4 + 1],
                bytes[i * 4 + 2],
                bytes[i * 4 + 3],
            ]);
        }
    }

    /// The SD card's CID: manufacturer 0xaa, "XY", "QEMU!", revision 1, serial 0xdeadbeef.
    pub(crate) fn sd_cid() -> SdmmcResponse {
        let mut r = [0; 4];
        rsp_set(&mut r, 120, 8, 0xaa);
        rsp_set(&mut r, 104, 16, 0x5859);
        for (i, &c) in b"QEMU!".iter().enumerate() {
            rsp_set(&mut r, 96 - 8 * i as u32, 8, u32::from(c));
        }
        rsp_set(&mut r, 56, 8, 0x01);
        rsp_set(&mut r, 24, 32, 0xdead_beef);
        rsp_set(&mut r, 8, 12, 0x0e2);
        r
    }

    /// The SD card's CSD 2.0: 64 MiB, with the switch command class.
    pub(crate) fn sd_csd() -> SdmmcResponse {
        let mut r = [0; 4];
        rsp_set(&mut r, 126, 2, 1);
        rsp_set(&mut r, 96, 8, 0x32);
        rsp_set(&mut r, 84, 12, 0x5b5);
        rsp_set(&mut r, 80, 4, 9);
        rsp_set(&mut r, 48, 22, SECTORS / 1024 - 1);
        r
    }

    /// The chip: the host side of the slot.
    pub(crate) struct FakeChip(pub(crate) Arc<Slot>);

    impl SdmmcChip for FakeChip {
        fn host_reset(&self) -> Result<(), Errno> {
            Ok(())
        }
        fn host_ocr(&self) -> u32 {
            self.0.st().host_ocr
        }
        fn host_maxblklen(&self) -> usize {
            self.0.st().maxblklen
        }
        fn card_detect(&self) -> bool {
            self.0.st().present
        }
        fn bus_power(&self, ocr: u32) -> Result<(), Errno> {
            let hook = {
                let mut st = self.0.st();
                st.powers.push(ocr);
                if ocr == 0 {
                    st.on_power_off.take()
                } else {
                    None
                }
            };
            if let Some(hook) = hook {
                hook();
            }
            Ok(())
        }
        fn bus_clock(&self, freq: i32, timing: i32) -> Result<(), Errno> {
            self.0.st().clocks.push((freq, timing));
            Ok(())
        }
        fn bus_width(&self, width: i32) -> Result<(), Errno> {
            self.0.st().widths.push(width);
            Ok(())
        }
        fn exec_command(&self, cmd: &mut SdmmcCommand<'_>) {
            let mut st = self.0.st();
            st.log.push((cmd.opcode, cmd.arg));
            let app = core::mem::take(&mut st.app);
            if let Some((op, e)) = st.fail
                && op == cmd.opcode
            {
                cmd.error = Some(e);
                return;
            }
            if !st.present {
                cmd.error = Some(Errno::ETIMEDOUT);
                return;
            }
            cmd.error = match st.kind {
                Kind::Sd => sd_command(&mut st, cmd, app),
                Kind::Sdio(n) => sdio_command(&mut st, cmd, n),
            }
            .err();
        }
        fn has_card_intr(&self) -> bool {
            matches!(self.0.st().kind, Kind::Sdio(_))
        }
        fn card_intr_mask(&self, enable: bool) {
            let mut st = self.0.st();
            st.intr_mask = enable;
            if !enable {
                st.masked_at = Some(st.log.len());
            }
        }
        fn card_intr_ack(&self) {
            self.0.st().acks += 1;
        }
        fn signal_voltage(&self, _v: i32) -> Result<(), Errno> {
            Ok(())
        }
    }

    /// An SDHC card's answer to `cmd` (`app`: after CMD55).
    fn sd_command(st: &mut State, cmd: &mut SdmmcCommand<'_>, app: bool) -> Result<(), Errno> {
        let rca = u32::from(st.rca) << 16;
        match (cmd.opcode, app) {
            (0, _) => st.rca = 0,
            (55, _) => {
                st.app = true;
                cmd.resp[0] = MMC_R1_APP_CMD | MMC_R1_READY_FOR_DATA;
            }
            (41, true) => {
                cmd.resp[0] = CARD_OCR;
                if cmd.arg != 0 {
                    cmd.resp[0] |= MMC_OCR_MEM_READY | (cmd.arg & MMC_OCR_HCS);
                }
            }
            (8, _) => cmd.resp[0] = cmd.arg & 0xfff,
            (2, _) if st.rca == 0 => cmd.resp = sd_cid(),
            (3, _) => {
                st.rca = RCA;
                cmd.resp[0] = u32::from(RCA) << 16;
            }
            (9, _) if cmd.arg == rca => cmd.resp = sd_csd(),
            (7 | 12 | 16, _) | (6, true) => cmd.resp[0] = MMC_R1_READY_FOR_DATA,
            (13, _) => {
                if st.busy > 0 {
                    st.busy -= 1;
                    cmd.resp[0] = 0;
                } else {
                    cmd.resp[0] = MMC_R1_READY_FOR_DATA;
                }
            }
            (51, true) => fill(cmd, &[0x02, 0xb5, 0x80, 0x00, 0, 0, 0, 0]),
            (6, false) => {
                // The switch function status: group 1 supports default and high speed (and
                // SDR104 on a UHS-I card).
                let mut status = [0u8; 64];
                status[12] = 0x80;
                status[13] = if st.uhs { 0x0b } else { 0x03 };
                fill(cmd, &status);
            }
            (17 | 18 | 24 | 25, _) => {
                let read = cmd.flags & SCF_CMD_READ != 0;
                let opcode = cmd.opcode;
                let blk = cmd.arg;
                match &mut cmd.data {
                    CmdData::Pio(buf) => {
                        for (i, b) in buf.chunks_mut(512).enumerate() {
                            let n = blk + i as u32;
                            if read {
                                match st.blocks.get(&n) {
                                    Some(d) => b.copy_from_slice(&d[..b.len()]),
                                    None => b.fill(0),
                                }
                            } else {
                                st.blocks.insert(n, b.to_vec());
                            }
                        }
                    }
                    CmdData::Dma { segs, len } => {
                        let bytes = segs.iter().map(|s| s.len).sum();
                        st.dma.push((opcode, segs.len(), bytes, *len));
                    }
                    CmdData::None => return Err(Errno::EINVAL),
                }
                cmd.resp[0] = MMC_R1_READY_FOR_DATA;
            }
            _ => return Err(Errno::ETIMEDOUT),
        }
        Ok(())
    }

    /// An SDIO card of `n` functions' answer to `cmd`.
    fn sdio_command(st: &mut State, cmd: &mut SdmmcCommand<'_>, n: u8) -> Result<(), Errno> {
        let func = (cmd.arg >> 28) & 7;
        let reg = (cmd.arg >> 9) & 0x1ffff;
        let write = cmd.arg & (1 << 31) != 0;
        match cmd.opcode {
            0 => st.rca = 0,
            5 => {
                cmd.resp[0] = (u32::from(n) << 28) | CARD_OCR;
                if cmd.arg != 0 {
                    cmd.resp[0] |= 1 << 31;
                }
            }
            3 => {
                st.rca = RCA;
                cmd.resp[0] = u32::from(RCA) << 16;
            }
            7 => cmd.resp[0] = MMC_R1_READY_FOR_DATA,
            52 => {
                let data = (cmd.arg & 0xff) as u8;
                if write {
                    let old = st.regs.get(&(func, reg)).copied().unwrap_or(0);
                    // The reset bit of CCCR 0x06 is not kept; an enable bit makes its
                    // function ready.
                    if !(func == 0 && reg == 0x06) {
                        st.regs.insert((func, reg), data);
                    }
                    if func == 0 && reg == 0x02 {
                        st.regs.insert((0, 0x03), data);
                    }
                    let back = if cmd.arg & (1 << 27) != 0 { old } else { data };
                    cmd.resp[0] = u32::from(back);
                } else {
                    cmd.resp[0] = u32::from(st.regs.get(&(func, reg)).copied().unwrap_or(0));
                }
            }
            53 => {
                let inc = cmd.arg & (1 << 26) != 0;
                let CmdData::Pio(buf) = &mut cmd.data else {
                    return Err(Errno::EINVAL);
                };
                for (i, b) in buf.iter_mut().enumerate() {
                    let r = if inc { reg + i as u32 } else { reg };
                    if write {
                        st.regs.insert((func, r), *b);
                    } else {
                        *b = st.regs.get(&(func, r)).copied().unwrap_or(0);
                    }
                }
            }
            _ => return Err(Errno::ETIMEDOUT),
        }
        Ok(())
    }

    /// A read command's data: `bytes`.
    fn fill(cmd: &mut SdmmcCommand<'_>, bytes: &[u8]) {
        if let CmdData::Pio(buf) = &mut cmd.data {
            let n = buf.len().min(bytes.len());
            buf[..n].copy_from_slice(&bytes[..n]);
        }
        cmd.resp[0] = MMC_R1_READY_FOR_DATA;
    }

    /// A `sdmmc* at sdhc?` row.
    pub(crate) struct Row;

    impl ConfigRow for Row {
        fn driver(&'static self) -> &'static dyn DriverOps {
            &SDMMC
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
        fn flags(&self) -> i32 {
            0
        }
    }

    pub(crate) static ROW: Row = Row;

    /// `f` true within ten seconds, polled.
    pub(crate) fn wait_until(what: &str, mut f: impl FnMut() -> bool) {
        let t0 = Instant::now();
        while !f() {
            assert!(t0.elapsed() < Duration::from_secs(10), "{what}");
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// A bus attached by hand over a fake slot, the machine's lock held; its detach (the
    /// task thread finished and waited for) at the drop.
    pub(crate) struct Bus {
        pub(crate) dev: DevRef,
        pub(crate) core: Option<MArc<SdmmcCore>>,
        pub(crate) _mem: MutexGuard<'static, ()>,
    }

    impl Bus {
        pub(crate) fn core(&self) -> &MArc<SdmmcCore> {
            self.core.as_ref().expect("a bus")
        }

        pub(crate) fn sc(&self) -> &SdmmcSoftc {
            self.dev
                .softc()
                .downcast_ref::<SdmmcSoftc>()
                .expect("sdmmc")
        }

        /// The functions once the first discovery ran.
        pub(crate) fn settled(&self) -> Vec<Function> {
            let core = self.core();
            wait_until("the first discovery", || {
                !core.config_pending.load(Ordering::Relaxed)
            });
            sdmmc_functions(core)
        }
    }

    impl Drop for Bus {
        fn drop(&mut self) {
            sdmmc_detach(self.sc());
        }
    }

    /// `sdmmc_attach` of the node `name` over `slot` with the host's `caps` and `flags`.
    pub(crate) fn attach(
        name: &str,
        slot: &Arc<Slot>,
        caps: u32,
        flags: i32,
        dmat: Option<DmaRef>,
    ) -> Bus {
        let mem = setup_root(&SDMMC);
        let parent = test_node(&ROW, "sdhc0");
        let mut xname = [0u8; 16];
        xname[..name.len()].copy_from_slice(name.as_bytes());
        let id = Ident {
            class: DV_DULL,
            unit: 0,
            xname: &xname,
            row: &ROW,
            parent: Some(&parent),
        };
        let dev = Device::new(&id, 0, SDMMC.make_softc(&id));
        let saa = SdmmcbusAttachArgs {
            busname: b"sdmmc",
            chip: LoanSlot::new(Some(Box::new(FakeChip(slot.clone())))),
            dmat,
            flags,
            caps,
            max_seg: 0,
            max_xfer: 0,
            dma_boundary: 0,
        };
        SDMMC.attach(Some(&parent), &dev, &Aux::Typed(&saa));
        let core = sdmmc_core(&dev);
        Bus {
            dev,
            core,
            _mem: mem,
        }
    }

    /// `sdmmc0` attached at the root over `slot` (a node of the device list, which
    /// `config_activate_children` walks), with the host's `caps`.
    pub(crate) fn attach_root(slot: &Arc<Slot>, caps: u32) -> Bus {
        let mem = setup_root(&SDMMC);
        let saa = SdmmcbusAttachArgs {
            busname: b"sdmmc",
            chip: LoanSlot::new(Some(Box::new(FakeChip(slot.clone())))),
            dmat: None,
            flags: 0,
            caps,
            max_seg: 0,
            max_xfer: 0,
            dma_boundary: 0,
        };
        let dev = config_rootfound(b"sdmmc", &Aux::Typed(&saa)).expect("sdmmc0");
        let core = sdmmc_core(&dev);
        Bus {
            dev,
            core,
            _mem: mem,
        }
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use alloc::boxed::Box;
    use alloc::vec::Vec;
    use core::sync::atomic::AtomicUsize;
    use std::string::String;
    use std::sync::PoisonError;

    use super::fake::{Bus, Kind, RCA, SECTORS, Slot, attach, attach_root, wait_until};
    use super::*;
    use crate::dev::bus_dma::{DmaRef, FakeDmaTag};
    use crate::dev::scsi::scsi_base::tests::link_with;
    use crate::dev::scsi::scsi_base::{scsi_xs_get, scsi_xs_put};
    use crate::dev::scsi::scsiconf::{LinkRef, SCSI_NOSLEEP, ScsiAdapter, XsBox, XsData};
    use crate::dev::sdmmc::sdmmc_io::{
        IntrId, sdmmc_card_intr, sdmmc_intr_disestablish, sdmmc_intr_establish,
        sdmmc_io_function_disable, sdmmc_io_function_enable, sdmmc_io_read_1, sdmmc_io_read_2,
        sdmmc_io_read_4, sdmmc_io_read_multi_1, sdmmc_io_read_region_1, sdmmc_io_rw_direct,
        sdmmc_io_set_blocklen, sdmmc_io_set_bus_width, sdmmc_io_set_highspeed, sdmmc_io_write_1,
        sdmmc_io_write_4, sdmmc_io_write_multi_1, sdmmc_io_write_region_1, sdmmc_io_xchg,
    };
    use crate::dev::sdmmc::sdmmc_ioreg::{
        SD_ARG_CMD52_READ, SD_IO_CCCR_INT_ENABLE, SD_IO_RW_DIRECT,
    };
    use crate::dev::sdmmc::sdmmc_mem::{
        sdmmc_decode_csd, sdmmc_mem_execute_tuning, sdmmc_mem_read_block, sdmmc_mem_write_block,
    };
    use crate::dev::sdmmc::sdmmcchip::SDMMC_TIMING_HIGHSPEED;
    use crate::dev::sdmmc::sdmmcreg::{
        MMC_OCR_1_65V_1_95V, MMC_OCR_2_9V_3_0V, MMC_OCR_3_0V_3_1V, MMC_OCR_3_2V_3_3V,
        MMC_OCR_3_3V_3_4V,
    };
    use crate::dev::sdmmc::sdmmcvar::{
        SFF_SDHC, SMC_CAPS_UHS_SDR104, SMF_STOP_AFTER_MULTIPLE, SMF_UHS_MODE,
    };
    use crate::testutil;

    #[test]
    fn the_lowest_common_voltage_is_chosen() {
        // sdhc's 3.3 V host and a card that takes 2.7-3.6 V: 3.2-3.4 V.
        let host = MMC_OCR_3_2V_3_3V | MMC_OCR_3_3V_3_4V;
        let card = 0x00ff_8000;
        assert_eq!(sdmmc_lowest_ocr(host, card), host);
        // A host with 1.8, 3.0 and 3.3 V and a card from 2.9 V up: 2.9-3.1 V.
        let host = MMC_OCR_1_65V_1_95V
            | MMC_OCR_2_9V_3_0V
            | MMC_OCR_3_0V_3_1V
            | MMC_OCR_3_2V_3_3V
            | MMC_OCR_3_3V_3_4V;
        assert_eq!(
            sdmmc_lowest_ocr(host, 0x00fe_0000),
            MMC_OCR_2_9V_3_0V | MMC_OCR_3_0V_3_1V
        );
        // Nothing in common.
        assert_eq!(sdmmc_lowest_ocr(MMC_OCR_1_65V_1_95V, 0x00ff_8000), 0);
    }

    /// The attach line's tail for `caps`.
    fn caps_line(caps: u32) -> String {
        let mut s = String::new();
        sdmmc_caps_words(caps, |w| s.push_str(w));
        s
    }

    #[test]
    fn the_attach_line_names_the_hosts_capabilities() {
        assert_eq!(caps_line(0), ": 1-bit");
        assert_eq!(
            caps_line(SMC_CAPS_4BIT_MODE | SMC_CAPS_SD_HIGHSPEED | SMC_CAPS_DMA),
            ": 4-bit, sd high-speed, dma"
        );
        assert_eq!(
            caps_line(
                SMC_CAPS_8BIT_MODE
                    | SMC_CAPS_4BIT_MODE
                    | SMC_CAPS_UHS_SDR50
                    | SMC_CAPS_UHS_SDR104
                    | SMC_CAPS_MMC_HIGHSPEED
                    | SMC_CAPS_MMC_DDR52
                    | SMC_CAPS_MMC_HS200
            ),
            ": 8-bit, sdr50, sdr104, mmc high-speed, ddr52, hs200"
        );
    }

    /// An adapter that is never called: the tests hand the transfers to the bus.
    struct NoAdapter;

    impl ScsiAdapter for NoAdapter {
        fn scsi_cmd(&self, xs: XsBox) {
            scsi_xs_put(xs);
        }
    }

    /// A link whose transfers carry the test's data.
    fn link() -> LinkRef {
        link_with(4, None, Box::new(NoAdapter), b"sdmmcfake", 0)
    }

    /// A transfer of `link` holding `data` in the midlayer's own buffer.
    fn xfer(link: &LinkRef, data: &[u8]) -> XsBox {
        let mut xs = scsi_xs_get(link, SCSI_NOSLEEP).expect("a transfer");
        xs.data = XsData::Owned(
            MArray::new(M_DEVBUF, M_WAITOK, data.len(), |i| data[i]).expect("the data"),
        );
        xs.datalen = data.len();
        xs
    }

    /// `data` written at `blk` of the card.
    fn write(bus: &Bus, link: &LinkRef, blk: u32, data: &[u8]) -> Result<(), Errno> {
        let core = bus.core();
        let mut b = core.bus.write();
        let (xs, r) = sdmmc_mem_write_block(
            core,
            &mut b,
            FnId::new(0),
            blk,
            xfer(link, data),
            data.len(),
        );
        drop(b);
        scsi_xs_put(xs);
        r
    }

    /// `len` bytes read at `blk` of the card.
    fn read(bus: &Bus, link: &LinkRef, blk: u32, len: usize) -> (Vec<u8>, Result<(), Errno>) {
        let core = bus.core();
        let mut b = core.bus.write();
        let zero = std::vec![0u8; len];
        let (mut xs, r) =
            sdmmc_mem_read_block(core, &mut b, FnId::new(0), blk, xfer(link, &zero), len);
        drop(b);
        let data = xs.data_slice_mut().expect("the data").to_vec();
        scsi_xs_put(xs);
        (data, r)
    }

    /// `n` bytes of a pattern seeded by `seed`.
    fn pattern(n: usize, seed: u8) -> Vec<u8> {
        (0..n)
            .map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed))
            .collect()
    }

    #[test]
    fn an_sd_card_is_identified_and_initialized() {
        let slot = Slot::new(Kind::Sd);
        let bus = attach(
            "sdmmc40",
            &slot,
            SMC_CAPS_4BIT_MODE | SMC_CAPS_SD_HIGHSPEED,
            0,
            None,
        );
        assert_eq!(testutil::printf_count_here(": 4-bit, sd high-speed\n"), 1);
        let fns = bus.settled();
        assert_eq!(fns.len(), 1);
        let f = &fns[0];
        assert_eq!(f.rca, RCA);
        assert!(f.has_flag(SFF_SDHC));
        assert!(!f.has_flag(SFF_ERROR));
        assert_eq!(f.csd.capacity, SECTORS as i32);
        assert_eq!(f.csd.sector_size, 512);
        assert_eq!(f.cid.mid, 0xaa);
        assert_eq!(&f.cid.pnm[..6], b"QEMU!\0");
        assert_eq!(f.cid.psn, 0xdead_beef_u32 as i32);
        assert_eq!((f.scr.sd_spec, f.scr.bus_width), (2, 5));
        // High speed switched to, at 4 bits.
        assert_eq!(f.csd.tran_speed, 50000);
        {
            let st = slot.st();
            assert!(st.widths.contains(&4));
            assert!(st.clocks.contains(&(50000, SDMMC_TIMING_HIGHSPEED)));
            assert_eq!(
                st.powers.first(),
                Some(&(MMC_OCR_3_2V_3_3V | MMC_OCR_3_3V_3_4V))
            );
        }
        {
            let b = bus.core().bus.write();
            assert!(b.st.has_flag(SMF_CARD_ATTACHED | SMF_MEM_MODE | SMF_SD_MODE));
            assert!(!b.st.has_flag(SMF_IO_MODE));
            assert_eq!(b.st.fn0, Some(FnId::new(0)));
        }
        // The detach waits for the thread, which powers the card down.
        drop(bus);
        let st = slot.st();
        assert_eq!(st.powers.last(), Some(&0));
        assert_eq!(
            st.clocks.last(),
            Some(&(SDMMC_SDCLK_OFF, SDMMC_TIMING_LEGACY))
        );
        assert_eq!(st.log.last(), Some(&(MMC_SELECT_CARD, 0)));
    }

    #[test]
    fn a_standard_capacity_card_is_counted_in_512_byte_sectors() {
        // Bug 416: the C keeps the card's own block length (1024 or 2048) as the sector size
        // when the host's limit allows it, while the SCSI emulation's READ and WRITE count
        // 512-byte blocks. A CSD 1.0 of C_SIZE 4095 and C_SIZE_MULT 7 (2^21 blocks), by
        // READ_BL_LEN and the host's longest block: the size in bytes is kept, in 512-byte
        // sectors.
        let slot = Slot::new(Kind::Sd);
        let bus = attach("sdmmc47", &slot, SMC_CAPS_4BIT_MODE, 0, None);
        let cases: [(u32, usize); 7] = [
            (9, 512),
            (10, 512),
            (10, 1024),
            (10, 2048),
            (11, 512),
            (11, 1024),
            (11, 2048),
        ];
        for (bl_len, maxblklen) in cases {
            slot.st().maxblklen = maxblklen;
            let mut csd = [0; 4];
            fake::rsp_set(&mut csd, 80, 4, bl_len);
            fake::rsp_set(&mut csd, 62, 12, 4095);
            fake::rsp_set(&mut csd, 47, 3, 7);
            let mut f = Function::new(512);
            assert!(sdmmc_decode_csd(bus.core(), true, &csd, &mut f).is_ok());
            assert!(!f.has_flag(SFF_SDHC));
            let bytes = (1u64 << 21) << bl_len;
            let what = (bl_len, maxblklen);
            assert_eq!(f.csd.sector_size, 512, "{what:?}");
            assert_eq!(f.csd.capacity as u64 * 512, bytes, "{what:?}");
        }
    }

    #[test]
    fn blocks_are_moved_by_pio_with_the_stop_the_host_wants() {
        let slot = Slot::new(Kind::Sd);
        let bus = attach(
            "sdmmc41",
            &slot,
            SMC_CAPS_4BIT_MODE,
            SMF_STOP_AFTER_MULTIPLE,
            None,
        );
        assert_eq!(bus.settled().len(), 1);
        let link = link();
        for (blk, n) in [(0u32, 1usize), (8, 8), (100, 128)] {
            let data = pattern(n * 512, blk as u8);
            assert_eq!(write(&bus, &link, blk, &data), Ok(()));
            let (back, r) = read(&bus, &link, blk, n * 512);
            assert_eq!(r, Ok(()));
            assert!(back == data, "{n} blocks at {blk}");
        }
        assert_eq!(slot.st().blocks.len(), 1 + 8 + 128);

        // A multiple read is stopped with the card's address, a write without (the C's).
        let rca = u32::from(RCA) << 16;
        slot.st().log.clear();
        assert_eq!(read(&bus, &link, 8, 8 * 512).1, Ok(()));
        assert_eq!(slot.st().log, [(18, 8), (12, rca), (13, rca)]);
        slot.st().log.clear();
        assert_eq!(write(&bus, &link, 16, &pattern(4096, 3)), Ok(()));
        assert_eq!(slot.st().log, [(25, 16), (12, 0), (13, rca)]);

        // A single block needs no stop; a busy card is asked again until it is ready.
        slot.st().log.clear();
        slot.st().busy = 3;
        assert_eq!(write(&bus, &link, 1, &pattern(512, 9)), Ok(()));
        assert_eq!(slot.count(24), 1);
        assert_eq!(slot.count(12), 0);
        assert_eq!(slot.count(13), 4);

        // A failed command fails the transfer.
        slot.st().fail = Some((18, Errno::EIO));
        assert_eq!(read(&bus, &link, 0, 1024).1, Err(Errno::EIO));
        slot.st().fail = None;
    }

    #[test]
    fn a_card_that_stays_busy_fails_the_transfer_at_its_time_out() {
        // Bug 415: the C asks CMD13 until the card is ready, with no bound. Here the
        // transfer's own time-out (1 ms) ends the loop with the card still busy (far fewer
        // answers than it would give), the transfer fails, and the slot works again after.
        let slot = Slot::new(Kind::Sd);
        let bus = attach("sdmmc46", &slot, SMC_CAPS_4BIT_MODE, 0, None);
        assert_eq!(bus.settled().len(), 1);
        let link = link();
        const BUSY: u32 = 1_000_000;
        for read in [false, true] {
            slot.st().log.clear();
            slot.st().busy = BUSY;
            let mut xs = xfer(&link, &pattern(512, 4));
            xs.timeout = 1;
            let core = bus.core();
            let mut b = core.bus.write();
            let (xs, r) = if read {
                sdmmc_mem_read_block(core, &mut b, FnId::new(0), 2, xs, 512)
            } else {
                sdmmc_mem_write_block(core, &mut b, FnId::new(0), 2, xs, 512)
            };
            drop(b);
            scsi_xs_put(xs);
            assert_eq!(r, Err(Errno::ETIMEDOUT), "read {read}");
            let asked = slot.count(13);
            assert!(asked >= 1 && asked < BUSY as usize, "read {read}: {asked}");
            slot.st().busy = 0;
            assert_eq!(write(&bus, &link, 2, &pattern(512, 5)), Ok(()));
        }
    }

    #[test]
    fn a_single_only_host_moves_one_block_per_command() {
        let slot = Slot::new(Kind::Sd);
        let bus = attach("sdmmc42", &slot, SMC_CAPS_SINGLE_ONLY, 0, None);
        assert_eq!(bus.settled().len(), 1);
        let link = link();
        let data = pattern(8 * 512, 5);
        slot.st().log.clear();
        assert_eq!(write(&bus, &link, 40, &data), Ok(()));
        let writes: Vec<u32> = slot
            .st()
            .log
            .iter()
            .filter(|(o, _)| *o == 24)
            .map(|(_, a)| *a)
            .collect();
        assert_eq!(writes, (40..48).collect::<Vec<u32>>());
        let (back, r) = read(&bus, &link, 40, 8 * 512);
        assert_eq!(r, Ok(()));
        assert!(back == data);
        assert_eq!(slot.count(17), 8);
        assert_eq!(slot.count(18) + slot.count(25), 0);
    }

    #[test]
    fn a_dma_host_moves_the_transfer_through_the_bus_map() {
        let slot = Slot::new(Kind::Sd);
        let tag = FakeDmaTag::make();
        let dmat: DmaRef = Box::leak(Box::new(tag));
        let bus = attach(
            "sdmmc43",
            &slot,
            SMC_CAPS_4BIT_MODE | SMC_CAPS_DMA,
            0,
            Some(dmat),
        );
        assert_eq!(testutil::printf_count_here(": 4-bit, dma\n"), 1);
        assert_eq!(bus.settled().len(), 1);
        assert_eq!(tag.creates.load(Ordering::Relaxed), 1);
        let link = link();
        for (blk, n, op) in [(0u32, 1usize, 24u16), (8, 8, 25), (64, 128, 25)] {
            assert_eq!(write(&bus, &link, blk, &pattern(n * 512, 1)), Ok(()));
            let &(o, nsegs, bytes, len) = slot.st().dma.last().expect("a transfer");
            assert_eq!((o, bytes, len), (op, n * 512, n * 512));
            assert!((1..=SDMMC_MAXNSEGS).contains(&nsegs));
        }
        assert_eq!(read(&bus, &link, 8, 8 * 512).1, Ok(()));
        assert_eq!(slot.st().dma.last().map(|d| (d.0, d.3)), Some((18, 4096)));
        assert_eq!(tag.loads.load(Ordering::Relaxed), 4);
        assert_eq!(tag.unloads.load(Ordering::Relaxed), 4);
        // A failed command still unloads the map, and gives the transfer back.
        slot.st().fail = Some((17, Errno::EIO));
        assert_eq!(read(&bus, &link, 0, 512).1, Err(Errno::EIO));
        slot.st().fail = None;
        assert_eq!(tag.unloads.load(Ordering::Relaxed), 5);
        // The detach destroys the map.
        drop(bus);
        assert_eq!(tag.destroys.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn a_dma_host_without_a_tag_stops_the_attach() {
        let slot = Slot::new(Kind::Sd);
        let bus = attach("sdmmc44", &slot, SMC_CAPS_DMA, 0, None);
        assert_eq!(
            testutil::printf_count_here("sdmmc44: can't create DMA map\n"),
            1
        );
        assert!(bus.core.is_none());
        assert!(slot.st().log.is_empty());
    }

    #[test]
    fn a_thread_that_cannot_be_created_is_reported() {
        let slot = Slot::new(Kind::Sd);
        let name = core::str::from_utf8(testutil::KTHREAD_CREATE_FAILS).expect("a name");
        let bus = attach(name, &slot, 0, 0, None);
        assert_eq!(
            testutil::printf_count_here("tkthread-fails: can't create task thread\n"),
            1
        );
        let core = bus.core();
        assert!(!core.tasks.lock().thread);
        // No discovery ran: the attach's config_pending stays, as the C's.
        assert!(core.config_pending.load(Ordering::Relaxed));
        assert!(slot.st().log.is_empty());
    }

    #[test]
    fn a_removed_card_is_detached_and_an_inserted_one_attached() {
        let slot = Slot::new(Kind::Sd);
        let bus = attach("sdmmc45", &slot, 0, 0, None);
        assert_eq!(bus.settled().len(), 1);
        let core = bus.core().clone();

        slot.st().present = false;
        sdmmc_needs_discover(&core);
        wait_until("the card's detach", || {
            !core.present.load(Ordering::Relaxed) && sdmmc_functions(&core).is_empty()
        });
        assert!(!core.bus.write().st.has_flag(SMF_CARD_ATTACHED));
        assert_eq!(slot.st().powers.last(), Some(&0));

        slot.st().present = true;
        sdmmc_needs_discover(&core);
        wait_until("the card's attach", || sdmmc_functions(&core).len() == 1);
        assert_eq!(slot.count(MMC_ALL_SEND_CID_OP), 2 + 2);
    }

    /// CMD2, `MMC_ALL_SEND_CID`: each identification sends it until the card is silent.
    const MMC_ALL_SEND_CID_OP: u16 = 2;

    #[test]
    fn a_suspend_detaches_the_card_and_the_resume_finds_it_again() {
        let slot = Slot::new(Kind::Sd);
        let bus = attach_root(&slot, 0);
        assert_eq!(bus.settled().len(), 1);
        let core = bus.core().clone();
        let cids = slot.count(MMC_ALL_SEND_CID_OP);

        assert_eq!(sdmmc_activate(&bus.dev, bus.sc(), DVACT_SUSPEND), Ok(()));
        assert_eq!(core.tasks.lock().dying, -1);
        assert_eq!(sdmmc_activate(&bus.dev, bus.sc(), DVACT_RESUME), Ok(()));
        wait_until("the card found again", || {
            slot.count(MMC_ALL_SEND_CID_OP) == 2 * cids
                && core.tasks.lock().dying == 0
                && sdmmc_functions(&core).len() == 1
        });
        assert!(core.present.load(Ordering::Relaxed));

        // A non-removable slot keeps its card over a suspend.
        drop(bus);
        let slot = Slot::new(Kind::Sd);
        let bus = attach_root(&slot, SMC_CAPS_NONREMOVABLE);
        assert_eq!(bus.settled().len(), 1);
        assert_eq!(sdmmc_activate(&bus.dev, bus.sc(), DVACT_SUSPEND), Ok(()));
        assert_eq!(bus.core().tasks.lock().dying, 0);
    }

    #[test]
    fn a_host_detach_during_a_suspends_card_detach_ends_the_thread() {
        // The review's S1: the thread reads sc_dying again after the card's detach, as the
        // C (sdmmc.c:269-272); a snapshot taken before it would reset a host detach's 1 to
        // 0 and the detach would sleep on "mmcdie" for ever.
        let slot = Slot::new(Kind::Sd);
        let bus = attach_root(&slot, 0);
        assert_eq!(bus.settled().len(), 1);
        let core = bus.core().clone();
        let c = core.clone();
        slot.st().on_power_off = Some(Box::new(move || c.tasks.lock().dying = 1));

        assert_eq!(sdmmc_activate(&bus.dev, bus.sc(), DVACT_SUSPEND), Ok(()));
        assert_eq!(sdmmc_activate(&bus.dev, bus.sc(), DVACT_RESUME), Ok(()));
        wait_until("the thread's exit", || !core.tasks.lock().thread);
        assert_eq!(core.tasks.lock().dying, 1);
        assert!(sdmmc_functions(&core).is_empty(), "no new discovery");
    }

    #[test]
    fn a_card_that_needs_tuning_on_a_host_without_it_fails_its_init() {
        // Bug 419: a UHS-I card at SDR104 needs the host's tuning, which this host lacks:
        // the C calls through its NULL entry; here the entry answers EINVAL.
        let slot = Slot::new(Kind::Sd);
        slot.st().uhs = true;
        let bus = attach("sdmmc48", &slot, SMC_CAPS_UHS_SDR104, 0, None);
        let fns = bus.settled();
        assert_eq!(
            testutil::printf_count("sdmmc48: can't execute SD tuning\n"),
            1
        );
        assert_eq!(testutil::printf_count("sdmmc48: mem init failed\n"), 1);
        // The function is kept (init flags no error), as the C's.
        assert_eq!(fns.len(), 1);
        assert_eq!(fns[0].csd.tran_speed, 208_000);

        let core = bus.core();
        let b = core.bus.write();
        assert!(b.st.has_flag(SMF_UHS_MODE));
        assert_eq!(
            sdmmc_mem_execute_tuning(core, &b.st, FnId::new(0)),
            Err(Errno::EINVAL)
        );
    }

    #[test]
    fn an_sdio_card_is_scanned_and_its_functions_offered() {
        let slot = Slot::new(Kind::Sdio(2));
        let bus = attach("sdmmc49", &slot, SMC_CAPS_4BIT_MODE, 0, None);
        let fns = bus.settled();
        assert_eq!(fns.len(), 3);
        assert_eq!(
            fns.iter().map(|f| (f.number, f.rca)).collect::<Vec<_>>(),
            [(0, RCA), (1, RCA), (2, RCA)]
        );
        assert_eq!(
            (fns[0].cis.manufacturer, fns[0].cis.product),
            (0x02d0, 0x4329)
        );
        assert_eq!(fns[0].cis.info(1), Some(&b"SDIO"[..]));
        assert_eq!(fns[1].cis.function, 0x0c);
        for n in 1..=2 {
            let line = std::format!(
                "\"Fake, SDIO\" manufacturer 0x02d0, product 0x4329 at sdmmc49 function {n} \
                 not configured\n"
            );
            assert_eq!(testutil::printf_count(&line), 1, "{line}");
        }
        {
            let b = bus.core().bus.write();
            assert!(b.st.has_flag(SMF_IO_MODE | SMF_CARD_ATTACHED));
            assert!(!b.st.has_flag(SMF_MEM_MODE));
            assert_eq!(b.st.function_count, 2);
        }
        // No high speed asked: the legacy clock for the card.
        assert!(slot.st().clocks.contains(&(25000, SDMMC_TIMING_LEGACY)));
    }

    #[test]
    fn the_sdio_registers_are_reached_by_cmd52_and_cmd53() {
        let slot = Slot::new(Kind::Sdio(1));
        let bus = attach("sdmmc50", &slot, 0, 0, None);
        assert_eq!(bus.settled().len(), 2);
        let core = bus.core();
        let mut b = core.bus.write();
        let st = &mut b.st;
        let (f0, f1) = (FnId::new(0), FnId::new(1));

        sdmmc_io_write_1(core, st, f0, 0x20, 0x77);
        assert_eq!(sdmmc_io_read_1(core, st, f0, 0x20), 0x77);
        assert_eq!(sdmmc_io_read_1(core, st, f0, 0x1000), 0x20);

        assert_eq!(sdmmc_io_function_enable(core, st, f1), Ok(()));
        assert_eq!(slot.reg(0, 0x02), 0x02);
        sdmmc_io_function_disable(core, st, f1);
        assert_eq!(slot.reg(0, 0x02), 0);

        sdmmc_io_set_blocklen(core, st, f1, 0);
        assert_eq!((slot.reg(0, 0x110), slot.reg(0, 0x111)), (0x00, 0x02));
        assert_eq!(st.sf(f1).cur_blklen, 512);

        // 600 bytes: one block, then 88 in byte mode.
        let n53 = slot.count(53);
        let mut data = pattern(600, 7);
        assert_eq!(
            sdmmc_io_write_region_1(core, st, f1, 0x40, &mut data),
            Ok(())
        );
        assert_eq!(slot.count(53), n53 + 2);
        assert_eq!(slot.reg(1, 0x40 + 599), data[599]);
        let mut back = std::vec![0u8; 600];
        assert_eq!(
            sdmmc_io_read_region_1(core, st, f1, 0x40, &mut back),
            Ok(())
        );
        assert!(back == data);

        let mut fifo = [9u8, 8, 7];
        assert_eq!(
            sdmmc_io_write_multi_1(core, st, f1, 0x10, &mut fifo),
            Ok(())
        );
        assert_eq!(slot.reg(1, 0x10), 7);
        let mut out = [0u8; 3];
        assert_eq!(sdmmc_io_read_multi_1(core, st, f1, 0x10, &mut out), Ok(()));
        assert_eq!(out, [7, 7, 7]);

        sdmmc_io_write_4(core, st, f1, 0x80, 0x1122_3344);
        assert_eq!(sdmmc_io_read_4(core, st, f1, 0x80), 0x1122_3344);
        let ne = 0x1122_3344u32.to_ne_bytes();
        assert_eq!(
            sdmmc_io_read_2(core, st, f1, 0x80),
            u16::from_ne_bytes([ne[0], ne[1]])
        );

        sdmmc_io_write_1(core, st, f1, 0x30, 5);
        let mut x = 9;
        assert_eq!(sdmmc_io_xchg(core, st, f1, 0x30, &mut x), Ok(()));
        assert_eq!((x, slot.reg(1, 0x30)), (5, 9));

        // High speed needs the card's support bit.
        assert_eq!(sdmmc_io_set_highspeed(core, st, f0, true), Err(Errno::EIO));
        sdmmc_io_write_1(core, st, f0, 0x13, 0x01);
        assert_eq!(sdmmc_io_set_highspeed(core, st, f0, true), Ok(()));
        assert_eq!(slot.reg(0, 0x13), 0x03);
        sdmmc_io_set_bus_width(core, st, f0, 4);
        assert_eq!(slot.reg(0, 0x07) & 0x03, 0x02);
    }

    #[test]
    fn a_card_that_cannot_be_selected_leaves_the_lock_with_its_caller() {
        // Bug 414: the C's sdmmc_io_rw_direct releases the caller's lock when the select
        // fails; here the caller's guard is all there is.
        let slot = Slot::new(Kind::Sdio(1));
        let bus = attach("sdmmc51", &slot, 0, 0, None);
        assert_eq!(bus.settled().len(), 2);
        let core = bus.core();
        let mut b = core.bus.write();
        let st = &mut b.st;

        slot.st().fail = Some((MMC_SELECT_CARD, Errno::EIO));
        // The deselect forgets the card even when its command fails, as the C's.
        assert_eq!(sdmmc_select_card(core, st, None), Err(Errno::EIO));
        assert_eq!(st.card, None);
        let n52 = slot.count(52);
        let mut d = 0x5a;
        assert_eq!(
            sdmmc_io_rw_direct(
                core,
                st,
                Some(FnId::new(1)),
                0x1000,
                &mut d,
                SD_ARG_CMD52_READ
            ),
            Err(Errno::EIO)
        );
        assert_eq!(d, 0x5a);
        assert_eq!(slot.count(52), n52);
        slot.st().fail = None;
        // The same guard goes on: the next access selects the card and reads.
        assert_eq!(sdmmc_io_read_1(core, st, FnId::new(0), 0x1000), 0x20);
        assert_eq!(st.card, Some(FnId::new(0)));
    }

    /// A card interrupt handler: counts its runs, and disestablishes itself on its first
    /// when it holds its own cookie.
    struct Handler {
        core: MArc<SdmmcCore>,
        me: std::sync::Mutex<Option<IntrId>>,
        runs: AtomicUsize,
    }

    fn handler(core: &MArc<SdmmcCore>) -> MArc<Handler> {
        MArc::new(
            M_DEVBUF,
            M_WAITOK,
            Handler {
                core: core.clone(),
                me: std::sync::Mutex::new(None),
                runs: AtomicUsize::new(0),
            },
        )
        .expect("a handler")
    }

    fn handler_run(arg: &AnyArc) -> i32 {
        let h = arg.downcast_ref::<Handler>().expect("a handler");
        h.runs.fetch_add(1, Ordering::Relaxed);
        let me = h.me.lock().unwrap_or_else(PoisonError::into_inner).take();
        if let Some(id) = me {
            let mut b = h.core.bus.write();
            sdmmc_intr_disestablish(&h.core, &mut b.st, id);
        }
        1
    }

    #[test]
    fn a_handler_disestablished_while_the_handlers_run_is_not_freed_under_the_walk() {
        // Bug 421: the C's TAILQ_FOREACH reads the freed handler's link.
        let slot = Slot::new(Kind::Sdio(1));
        let bus = attach("sdmmc52", &slot, 0, 0, None);
        assert_eq!(bus.settled().len(), 2);
        let core = bus.core();
        let (a, z) = (handler(core), handler(core));
        let ida;
        let idz;
        {
            let mut b = core.bus.write();
            ida = sdmmc_intr_establish(core, &mut b.st, handler_run, MArc::erase(a.clone()), "a");
            idz = sdmmc_intr_establish(core, &mut b.st, handler_run, MArc::erase(z.clone()), "z");
        }
        assert!(slot.st().intr_mask);
        assert_eq!(slot.reg(0, SD_IO_CCCR_INT_ENABLE as u32) & 1, 1);
        *a.me.lock().unwrap_or_else(PoisonError::into_inner) = ida;

        // The first handler removes itself; the second still runs in the same pass.
        sdmmc_card_intr(core);
        wait_until("the first interrupt", || slot.st().acks == 1);
        assert_eq!(a.runs.load(Ordering::Relaxed), 1);
        assert_eq!(z.runs.load(Ordering::Relaxed), 1);
        sdmmc_card_intr(core);
        wait_until("the second interrupt", || slot.st().acks == 2);
        assert_eq!(a.runs.load(Ordering::Relaxed), 1);
        assert_eq!(z.runs.load(Ordering::Relaxed), 2);
        assert!(slot.st().intr_mask);

        // The last one masks the interrupt on the host, then disables it on the card (its
        // CMD52 read and write come after the mask, as the C's).
        {
            let mut b = core.bus.write();
            sdmmc_intr_disestablish(core, &mut b.st, idz.expect("a cookie"));
        }
        assert!(!slot.st().intr_mask);
        {
            let st = slot.st();
            let at = st.masked_at.expect("masked");
            assert_eq!(
                st.log[at..]
                    .iter()
                    .filter(|(op, _)| *op == SD_IO_RW_DIRECT)
                    .count(),
                2
            );
        }
        assert_eq!(slot.reg(0, SD_IO_CCCR_INT_ENABLE as u32) & 1, 0);
        assert!(core.intrq.lock().is_none());
    }

    #[test]
    fn a_host_without_card_interrupts_takes_no_handler() {
        let slot = Slot::new(Kind::Sd);
        let bus = attach("sdmmc53", &slot, 0, 0, None);
        assert_eq!(bus.settled().len(), 1);
        let core = bus.core();
        let h = handler(core);
        let mut b = core.bus.write();
        assert!(sdmmc_intr_establish(core, &mut b.st, handler_run, MArc::erase(h), "h").is_none());
        drop(b);
        // Its interrupt is not queued.
        sdmmc_card_intr(core);
        assert!(!core.tasks.lock().pending(Task::Intr));
    }
}
/* </TESTS> */
