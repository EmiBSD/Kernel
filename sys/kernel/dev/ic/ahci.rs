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
 * Copyright (c) 2006 David Gwynne <dlg@openbsd.org>
 * Copyright (c) 2010 Conformal Systems LLC <info@conformal.com>
 * Copyright (c) 2010 Jonathan Matthew <jonathan@d14n.org>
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
//! `ahci(4)` in the kernel: the Serial ATA Advanced Host Controller Interface driver, the
//! controller half of every AHCI front (`ahci_pci`), offered to atascsi(4) as its host.
//!
//! Upstream: sys/dev/ic/ahci.c @ 3ce1f3f79392
//! LZ: sys/dev/ic/ahci.rs@e8249449d905
//!
//! ## Deviations
//! - `HIBERNATE` is not configured: `ahci_hibernate_io_start`, `ahci_hibernate_io_poll`,
//!   `ahci_hibernate_load_prdt` and `ahci_hibernate_io` are not compiled, as in a kernel
//!   without that option. `AHCI_DEBUG` is not defined: the `DPRINTF`s and the verbose
//!   capability report of `ahci_attach` are not compiled. `AHCI_COALESCE` is not defined:
//!   command coalescing (`ahci_attach`, `ahci_enable_interrupts`, `ahci_default_port_start`,
//!   `ahci_port_stop`, `ahci_intr`) is not compiled. `DIAGNOSTIC` is feature `diagnostic`
//!   (`kassert!`, `ahci_put_ccb`'s and `ahci_ata_cmd_done`'s state reports).
//! - A slot number the controller reports past `sc_ncmds` (`CMD.CCS` on a task file error,
//!   and on the ATI IPMS quirk) and an NCQ log page's tag past it fail every active command
//!   (the C's own `failall`) where the C indexes past `ap_ccbs` (bugs 384 and 385,
//!   OPENBSD_BUGS; LZ panicked).
//! - `ahci_port_alloc` makes the port's record last, so a failed allocation of it is told
//!   after the DMA memory's, not before.
//! - The functions that return the C's 0/1 or an errno return `Result<(), Errno>` (`EIO` for
//!   the C's 1; the PMP reads `Result<u32, Errno>`); `ahci_port_stop` names the register that
//!   did not stop (`Err("CR")`, `Err("FR")`) for the C's 1 and 2; `ahci_port_read_ncq_error`
//!   returns the errored slot. `ahci_default_port_start` returns nothing: it cannot fail, so
//!   the C's "failed to start" branches after it are not written.
//! - A transfer's data map is always loaded without sleeping ([`XsMap::load`] is
//!   `BUS_DMA_NOWAIT`), where the C sleeps unless `ATA_F_NOWAIT` (ahci.c:1778-1779): the
//!   load runs under the port's `IPL_BIO` mutex, and a load short of resources fails the
//!   command (`"error %d loading dmamap"`) instead of sleeping. No sleep is allowed under
//!   that mutex, and each slot's map takes its resources when the port is allocated
//!   (`ahci_port_alloc`'s `XsMap::create`, `BUS_DMA_ALLOCNOW`).
//! - `ahci_ata_get_xfer` and `ahci_ata_cmd` on a port that is not there answer no slot and a
//!   failed command where the C follows a `NULL` port.
//! - `ahci_port_intr`, after an error on a port multiplier port, reports "unable to
//!   softreset" and port-resets the port when its soft reset failed, and goes on when it
//!   succeeded, where the C tests for success and does the opposite (bug 387,
//!   OPENBSD_BUGS; the user's answer of 2026-12-19).
//! - That recovery sets the commands out (`ap_active`, `ap_active_cnt`, `ap_sactive`) and
//!   the pending list aside while the port multiplier port's soft and port resets run, as
//!   `ahci_get_err_ccb` does for the port's own resets, and brings them back after; the C
//!   leaves them counted out, so the resets' first poll completes the errored command and
//!   any other out as successes, no data moved, on every path, and its
//!   `KASSERT(state == ATA_S_ONCHIP)` panics a `DIAGNOSTIC` kernel when the recovery goes on
//!   (bug 459, OPENBSD_BUGS; the user's answer of 2026-12-19). Here the errored
//!   command comes back as an error (`EIO`) on every path, the giving up included, also when
//!   the controller named neither its slot in `CMD.CCS` nor its CI bit (marked before the
//!   fatal end, whose `ci_saved & active` misses it); the other command out runs again where
//!   the recovery goes on (and fails with the port when it gives up); the `kassert!` holds.
//! - After a command error the errored command's completion may start a waiting command
//!   while the port is still stopped (its CI bit written with ST clear; AHCI 1.3.1 does not
//!   say what such a write leaves: 3.3.14 makes PxCI valid only while PxCMD.ST is set and
//!   clears it when ST goes from 1 to 0). The C re-issues only the commands out before the
//!   error and never restarts a port that gave up, so on a controller that drops such a write
//!   the command does not run until its timeout, whose last poll completes it as a success
//!   (bug 460, OPENBSD_BUGS; the user's answer of 2026-12-19). Here, per controller
//!   kind: one that dropped the write (its CI bit reads 0 while ST is still clear) gets the
//!   command written again after the restart, as `ahci_ata_cmd_timeout` re-issues what its
//!   reset aborted (a queued one with its SACT bit); one that kept it (the bit reads 1) runs
//!   it once when ST is set and gets no second write (CI alone decides, also for a queued
//!   command: a controller that keeps CI but drops SACT is not covered); a port the recovery
//!   left running (the port multiplier port's, started by `ahci_pmp_probe_timeout`) took the
//!   first write and gets none; on a port that gave up the command fails at once, as
//!   `ahci_ata_cmd`'s `failcmd`.
//! - The port's own give-up after an error whose slot the controller named neither in
//!   `CMD.CCS` nor in CI fails the errored command (`EIO`), which the C completes as a
//!   success (its fatal end's `ci_saved & active` misses it): marked before the fatal end,
//!   as the port multiplier port's give-up does (bug 461, OPENBSD_BUGS; the user's
//!   answer of 2026-12-19).
//! - A fail-all that is not fatal restarts the port, as the IFS path's does: the C's exit
//!   before the error path's stop (`CMD.CCS` naming a slot whose CI bit is clear with two
//!   standard commands out) leaves the port stopped, so the commands its failures start and
//!   every later one wait for their timeouts; here they run, and so after bug 384's slot
//!   checks (bug 462, OPENBSD_BUGS; the user's answer of 2026-12-19).
//! - The port multiplier support is `kernel::dev::ic::ahci_pmp` (its own deviations there).
//!
//! ## Redesign
//! - N7.7b (U312-U319): LZ's port kept the C's shape over raw pointers (`ap_ccbs` and the
//!   DMA memory through accessors, `sc_ports` as `Cell<Option<NonNull>>`, the volatile
//!   members as atomics, `ccb_done` a `Cell` of a function pointer); here every function
//!   takes the port's [`PortState`] under its lock (`&mut`), and the controller's [`Hba`].
//!   A port's lock is taken at the entry points only: the atascsi methods, the interrupt (per
//!   port), a slot's timeout, the attach, the activation and the detach. What the C runs
//!   under `splbio` with the kernel lock (`ahci_poll`'s waits, the resets, the PMP probe)
//!   runs under that lock, which raises to `IPL_BIO` as the C's `splbio`.
//! - atascsi's transfer is owned: `ahci_ata_cmd` takes the `AtaXfer`, keeps it in its slot
//!   (its SCSI transfer in the slot's `XsMap` while the data is loaded) and gives it back
//!   through `ata_complete` after the port's lock is released, `DONE_BATCH` at a time (the
//!   C calls `ata_complete` under `splbio`); a polled command, and one that fails before it
//!   reaches the chip, stays in its caller's place.
//! - Costs against the C: an entry takes its port's lock once (the C's `splbio` pair, or
//!   `ap_ccb_mtx` in `ata_get_xfer` and `ata_put_xfer`); the interrupt takes each pending
//!   port's lock once where the C runs under the kernel lock alone. A transfer is moved into
//!   its slot and out of it (one copy each way of the C's in-place `ccb_xa`). The port table
//!   is read through a `ReadMostly` cell per entry (one reader count) where the C reads a
//!   pointer. `ahci_port_intr` keeps the commands out before its completions (two words, a
//!   few masks after them, bug 460); a restart after an error whose completions started a
//!   command reads CMD and CI once each before the start (none otherwise).

use alloc::boxed::Box;
use core::cmp::max;

use hal::cpu::barrier;
use hal::cpu::intr::{IPL_BIO, splraise};
use hal::dev::dma::{DmaBuf, DmaReq, DmaSync};
use hal::mem::malloc::{M_NOWAIT, M_WAITOK, MArc, MArray, MBox};
use hal::mem::pool::AnyArc;
use hal::sync::mutex::{Mutexed, MutexedGuard};
use hal::sync::once::OnceStatic;
use hal::sync::slot::ReadMostly;
use sysdefs::base::errno::Errno;
use sysdefs::base::param::PAGE_SIZE;

use crate::assert::{kassert, kpanic};
use crate::base::idxq::{IdxLink, IdxQueue};
use crate::base::prf::{Bitmask, Str, printf};
#[cfg(not(test))]
use crate::dev::ata::atascsi::ata_complete;
use crate::dev::ata::atascsi::{atascsi_attach, atascsi_detach};
use crate::dev::ata::atascsi_host::{
    ASAA_CAP_NCQ, ASAA_CAP_PMP_NCQ, ATA_C_READ_LOG_EXT, ATA_F_GET_RFIS, ATA_F_NCQ, ATA_F_NOWAIT,
    ATA_F_PACKET, ATA_F_PIO, ATA_F_POLL, ATA_F_READ, ATA_F_WRITE, ATA_FIS_CONTROL_SRST,
    ATA_FIS_TYPE_D2H, ATA_FIS_TYPE_H2D, ATA_H2D_FLAGS_CMD, ATA_LOG_10H_TYPE_NOTQUEUED,
    ATA_LOG_10H_TYPE_TAG_MASK, AtaData, AtaFisD2h, AtaFisH2d, AtaHost, AtaPortType, AtaState,
    AtaXfer, AtascsiAttachArgs, SATA_SIGNATURE_ATAPI, SATA_SIGNATURE_PORT_MULTIPLIER,
};
use crate::dev::autoconf::config_activate_children;
use crate::dev::bus_dma::{Dir, MapReq, XsMap};
use crate::dev::device::{DVACT_POWERDOWN, DVACT_RESUME, DevRef, M_DEVBUF};
use crate::dev::ic::ahci_pmp::{
    ahci_pmp_cmd_done, ahci_pmp_port_portreset, ahci_pmp_port_probe, ahci_pmp_port_softreset,
    ahci_pmp_probe_timeout, ahci_port_detect_pmp,
};
use crate::dev::ic::ahcireg::{
    AHCI_CMD_LIST_FLAG_A, AHCI_CMD_LIST_FLAG_C, AHCI_CMD_LIST_FLAG_PMP_SHIFT, AHCI_CMD_LIST_FLAG_R,
    AHCI_CMD_LIST_FLAG_W, AHCI_MAX_PORTS, AHCI_MAX_PRDT, AHCI_PFMT_IS, AHCI_PFMT_TFD_STS,
    AHCI_PORT_SIZE, AHCI_PRDT_FLAG_INTR, AHCI_PREG_CI, AHCI_PREG_CI_ALL_SLOTS, AHCI_PREG_CLB,
    AHCI_PREG_CLBU, AHCI_PREG_CMD, AHCI_PREG_CMD_CLO, AHCI_PREG_CMD_CR, AHCI_PREG_CMD_FR,
    AHCI_PREG_CMD_FRE, AHCI_PREG_CMD_ICC, AHCI_PREG_CMD_ICC_ACTIVE, AHCI_PREG_CMD_POD,
    AHCI_PREG_CMD_ST, AHCI_PREG_CMD_SUD, AHCI_PREG_FB, AHCI_PREG_FBU, AHCI_PREG_IE,
    AHCI_PREG_IE_DHRE, AHCI_PREG_IE_DPE, AHCI_PREG_IE_HBFE, AHCI_PREG_IE_IFE, AHCI_PREG_IE_IPME,
    AHCI_PREG_IE_OFE, AHCI_PREG_IE_SDBE, AHCI_PREG_IE_TFEE, AHCI_PREG_IE_UFE, AHCI_PREG_IS,
    AHCI_PREG_IS_DHRS, AHCI_PREG_IS_HBFS, AHCI_PREG_IS_IFS, AHCI_PREG_IS_IPMS, AHCI_PREG_IS_OFS,
    AHCI_PREG_IS_TFES, AHCI_PREG_IS_UFS, AHCI_PREG_SACT, AHCI_PREG_SCTL, AHCI_PREG_SCTL_DET,
    AHCI_PREG_SCTL_DET_INIT, AHCI_PREG_SCTL_DET_NONE, AHCI_PREG_SCTL_IPM_DISABLED,
    AHCI_PREG_SCTL_SPD_ANY, AHCI_PREG_SCTL_SPD_GEN1, AHCI_PREG_SERR, AHCI_PREG_SERR_DIAG_X,
    AHCI_PREG_SIG, AHCI_PREG_SSTS, AHCI_PREG_SSTS_DET, AHCI_PREG_SSTS_DET_DEV,
    AHCI_PREG_SSTS_DET_DEV_NE, AHCI_PREG_SSTS_DET_PHYOFFLINE, AHCI_PREG_SSTS_SPD,
    AHCI_PREG_SSTS_SPD_GEN1, AHCI_PREG_SSTS_SPD_GEN2, AHCI_PREG_SSTS_SPD_GEN3, AHCI_PREG_TFD,
    AHCI_PREG_TFD_STS_BSY, AHCI_PREG_TFD_STS_DRQ, AHCI_PREG_TFD_STS_ERR, AHCI_REG_CAP,
    AHCI_REG_CAP_SCLO, AHCI_REG_CAP_SMPS, AHCI_REG_CAP_SNCQ, AHCI_REG_CAP_SSNTF, AHCI_REG_CAP_SSS,
    AHCI_REG_GHC, AHCI_REG_GHC_AE, AHCI_REG_GHC_HR, AHCI_REG_GHC_IE, AHCI_REG_IS, AHCI_REG_PI,
    AHCI_REG_VS, AHCI_REG_VS_0_95, AHCI_REG_VS_1_0, AHCI_REG_VS_1_1, AHCI_REG_VS_1_2,
    AHCI_REG_VS_1_3, AHCI_REG_VS_1_3_1, AhciCmdHdr, AhciCmdTable, AhciPrdt, AhciRfis,
    ahci_port_region, ahci_preg_cmd_ccs, ahci_reg_cap_ncs,
};
use crate::dev::ic::ahcivar::{
    AHCI_F_IPMS_PROBE, AHCI_F_NO_NCQ, AP_S_ERROR_RECOVERY, AP_S_FATAL_ERROR, AP_S_NORMAL,
    AP_S_PMP_PORT_PROBE, AP_S_PMP_PROBE, Ahci, AhciHost, CcbDone, Hba, Load, Port, PortState, Regs,
    Slot, SlotArg,
};
use crate::dev::pci::pcivar::DmaRef;
use crate::fs::buf::MAXPHYS;
use crate::time::clock::delay;
use crate::time::timeout::{KCLOCK_NONE, Timeout};

/// The transfers one pass takes out of their slots before it drops the port's lock to give
/// them back (a few hundred bytes of stack).
const DONE_BATCH: usize = 4;

/// `DEV_BSIZE`: the error scratch page (`ap_err_scratch`).
const AHCI_ERR_SCRATCH: usize = 512;

/// The size of a command header in the command list.
const HDR: usize = core::mem::size_of::<AhciCmdHdr>();

/// The size of a command table.
pub(super) const TBL: usize = core::mem::size_of::<AhciCmdTable>();

/// The received FIS area.
const RFIS: usize = core::mem::size_of::<AhciRfis>();

/// Where the D2H register FIS sits in the received FIS area (`ap_rfis->rfis`).
const RFIS_D2H: usize = 0x40;

/// Where the ATAPI command sits in a command table (`acmd`).
const TBL_ACMD: usize = 0x40;

/// Where the PRDT starts in a command table.
const TBL_PRDT: usize = 0x80;

/// The `flags` of a command header with a 5-dword FIS.
pub(super) const CFL_5: u16 = 5;

/// `ahci_poll`'s `timeout_fn`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum PollTimeout {
    /// `ahci_pmp_probe_timeout`.
    PmpProbe,
    /// `ahci_ata_cmd_timeout`.
    AtaCmd,
}

/// How `ahci_port_intr`'s error path ends (its `goto failall` and `goto fatal`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ErrEnd {
    /// On to the completions.
    Normal,
    /// `failall`: every active slot fails.
    FailAll,
    /// `fatal`: the port is given up, then `failall`.
    Fatal,
}

/// Transfers taken out of their slots, given back to atascsi once the lock is released.
struct Batch {
    /// The transfers.
    xa: [Option<AtaXfer>; DONE_BATCH],
}

impl Batch {
    /// None yet.
    fn new() -> Batch {
        Batch {
            xa: [const { None }; DONE_BATCH],
        }
    }

    /// Up to `DONE_BATCH` of the port's finished slots taken; whether more remain.
    fn take(&mut self, st: &mut PortState) -> bool {
        for cell in &mut self.xa {
            if st.done == 0 {
                break;
            }
            let slot = st.done.trailing_zeros() as usize;
            st.done &= !(1u32 << slot);
            // A polled transfer left unfinished went back already (`ahci_ata_cmd_locked`).
            if st.slots[slot].xa.is_some() {
                ahci_take_xa(st, slot, cell);
            }
        }
        st.done != 0
    }

    /// `ata_complete` of each, in slot order.
    fn complete(&mut self) {
        for cell in &mut self.xa {
            if let Some(xa) = cell {
                ahci_complete(xa);
            }
            *cell = None;
        }
    }
}

/// `printf`'s `DEVNAME(sc)` and `PORTNAME(ap)`.
pub(super) fn devname(sc: &Hba) -> Str<'_> {
    let n = sc
        .xname
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(sc.xname.len());
    Str(&sc.xname[..n])
}

/// The transfer of a finished slot into `to`, an empty place, with what the driver knows of it: its
/// state and its D2H FIS (`ccb_xa` is the transfer in the C).
fn ahci_take_xa(st: &mut PortState, slot: usize, to: &mut Option<AtaXfer>) {
    let s = &mut st.slots[slot];
    core::mem::swap(&mut s.xa, to);
    let Some(xa) = to else {
        kpanic(format_args!(
            "ahci: slot {slot} finished without a transfer"
        ));
    };
    xa.state = s.state;
    xa.rfis = s.rfis;
}

/// `ata_complete(xa)`; in the host tests the transfer goes to the test that issued it.
fn ahci_complete(xa: &mut AtaXfer) {
    #[cfg(test)]
    tests::DONE.with(|d| {
        let husk = AtaXfer::polled(xa.port, xa.pmp_port, xa.tag);
        d.borrow_mut().push(core::mem::replace(xa, husk));
    });
    #[cfg(not(test))]
    ata_complete(xa);
}

/// `f` on the port's state under its lock, then the transfers it finished given back after
/// the lock (as many passes as they take).
fn ahci_port_run<R>(sc: &Hba, ap: &Port, f: impl FnOnce(&Hba, &Port, &mut PortState) -> R) -> R {
    let mut st = ap.st.lock();
    let r = f(sc, ap, &mut st);
    if st.done != 0 {
        ahci_run_done(ap, st);
    }
    r
}

/// The port's finished transfers given back, `DONE_BATCH` per pass of its lock, which comes held.
/// Not inlined: the batch is on the stack only while there is something to give back, not under
/// every command and interrupt.
#[inline(never)]
fn ahci_run_done<'a>(ap: &'a Port, mut st: MutexedGuard<'a, PortState>) {
    let mut b = Batch::new();
    loop {
        let more = b.take(&mut st);
        drop(st);
        b.complete();
        if !more {
            break;
        }
        st = ap.st.lock();
    }
}

/// `size` bytes of zeroed, page-aligned, coherent DMA memory (`ahci_dmamem_alloc`).
fn ahci_dmamem_alloc(sc: &Hba, size: usize) -> Option<DmaBuf> {
    let req = DmaReq {
        size,
        align: PAGE_SIZE,
        nowait: true,
        zero: true,
        coherent: true,
        ..DmaReq::default()
    };
    DmaBuf::alloc(sc.dmat.memory(), &req).ok()
}

/// `ahci_attach`: the controller reset, its ports allocated and reset, the devices found, the
/// core published into `core` and atascsi attached over it, the interrupts enabled. The
/// registers back when it failed (the front unmaps them), after the controller is disabled.
pub fn ahci_attach(
    dev: &DevRef,
    core: &OnceStatic<MArc<Ahci>>,
    regs: Regs,
    dmat: DmaRef,
    flags: i32,
) -> Result<(), Regs> {
    let mut hba = Hba {
        regs,
        dmat,
        xname: *dev.xname_bytes(),
        cf_flags: dev.row().flags(),
        flags,
        cap: 0,
        ncmds: 0,
    };

    if ahci_init(&hba).is_err() {
        // The error was printed by ahci_init.
        ahci_write(&hba, AHCI_REG_GHC, 0);
        return Err(hba.regs);
    }

    printf(format_args!("\n"));

    hba.cap = ahci_read(&hba, AHCI_REG_CAP);
    let pi = ahci_read(&hba, AHCI_REG_PI);

    // ahci_port_alloc takes a slot for the error recovery of NCQ, so at least 2 slots, which
    // leaves at least 1 to atascsi on a controller without NCQ.
    hba.ncmds = max(2, ahci_reg_cap_ncs(hba.cap) as usize);

    let mut ports: [Option<MArc<Port>>; AHCI_MAX_PORTS] = [const { None }; AHCI_MAX_PORTS];
    for i in 0..AHCI_MAX_PORTS {
        if pi & (1u32 << i) == 0 {
            // No memory for a port that is not implemented.
            continue;
        }
        match ahci_port_alloc(&hba, i) {
            Ok(ap) => {
                ahci_port_portreset_start(&hba, &ap, &mut ap.st.lock());
                ports[i] = Some(ap);
            }
            Err(Errno::ENOMEM) => {
                for ap in ports.iter_mut().filter_map(Option::take) {
                    ahci_port_free(&hba, ap);
                }
                ahci_write(&hba, AHCI_REG_GHC, 0);
                return Err(hba.regs);
            }
            Err(_) => {}
        }
    }

    // Device detection polled until every port has a device, or for a second.
    for _ in 0..1000 {
        let mut done = true;
        for ap in ports.iter().flatten() {
            if ahci_port_portreset_poll(&hba, ap.num).is_err() {
                done = false;
            }
        }
        if done {
            break;
        }
        delay(1000);
    }

    // Detection finished on every port that initialised.
    for port in &mut ports {
        if let Some(ap) = port.take() {
            *port = ahci_port_detect(&hba, ap);
        }
    }

    let ncmds = hba.ncmds;
    let mut capability = 0;
    if hba.flags & AHCI_F_NO_NCQ == 0 && ncmds > 2 && hba.cap & AHCI_REG_CAP_SNCQ != 0 {
        capability |= ASAA_CAP_NCQ | ASAA_CAP_PMP_NCQ;
    }

    let Some(sc) = MArc::new(M_DEVBUF, M_WAITOK, Ahci::new(hba, &mut ports)) else {
        kpanic(format_args!("ahci_attach: allocation of the softc failed"));
    };
    for cell in &sc.ports {
        if let Some(ap) = cell.read().as_ref() {
            ahci_port_set_timeouts(&sc, ap);
        }
    }
    if core.set(sc.clone()).is_err() {
        kpanic(format_args!("{}: attached twice", devname(&sc.hba)));
    }

    let aaa = AtascsiAttachArgs {
        aaa_host: Box::new(AhciHost(sc.clone())),
        aaa_dmat: dmat,
        aaa_nports: AHCI_MAX_PORTS,
        aaa_ncmds: ncmds - 1,
        aaa_capability: capability,
    };
    *sc.atascsi.lock() = atascsi_attach(dev, aaa);

    // Every residual bit of the interrupt status flushed, then the interrupts enabled.
    let is = ahci_read(&sc.hba, AHCI_REG_IS);
    ahci_write(&sc.hba, AHCI_REG_IS, is);
    ahci_write(&sc.hba, AHCI_REG_GHC, AHCI_REG_GHC_AE | AHCI_REG_GHC_IE);

    Ok(())
}

/// Every slot's timeout of `ap` pointed at `ahci_ata_cmd_timeout` with its slot.
fn ahci_port_set_timeouts(sc: &MArc<Ahci>, ap: &Port) {
    for (slot, tmo) in ap.tmo.iter().enumerate() {
        let arg = SlotArg {
            sc: sc.clone(),
            port: ap.num,
            slot,
        };
        let Some(arg) = MArc::new(M_DEVBUF, M_WAITOK, arg) else {
            kpanic(format_args!("ahci_attach: allocation of a timeout failed"));
        };
        tmo.set_shared(ahci_ata_cmd_timeout_fn, MArc::erase(arg), KCLOCK_NONE, 0);
    }
}

/// `ahci_detach`: atascsi detached (its error returned, the controller kept), then every port
/// freed.
pub fn ahci_detach(sc: &Ahci, flags: i32) -> Result<(), Errno> {
    let atascsi = sc.atascsi.lock().clone();
    if let Some(a) = atascsi {
        atascsi_detach(&a, flags)?;
        let gone = sc.atascsi.lock().take();
        drop(gone);
    }

    for cell in &sc.ports {
        let ap = {
            let _s = splraise(IPL_BIO);
            cell.replace(None)
        };
        if let Some(ap) = ap {
            ahci_port_free(&sc.hba, ap);
        }
    }

    Ok(())
}

/// `ahci_activate`: on resume the controller enabled again and every port initialised before
/// the children; on power down the children first, then every port stopped.
pub fn ahci_activate(sc: &Ahci, dev: &DevRef, act: i32) -> Result<(), Errno> {
    let hba = &sc.hba;
    match act {
        DVACT_RESUME => {
            // ahci enabled, the global interrupts disabled.
            ahci_write(hba, AHCI_REG_GHC, AHCI_REG_GHC_AE);
            // The parameters the firmware set restored.
            ahci_write(hba, AHCI_REG_CAP, hba.cap);
            for cell in &sc.ports {
                if let Some(ap) = cell.read().as_ref() {
                    let _ = ahci_port_run(hba, ap, ahci_port_init);
                }
            }
            ahci_write(hba, AHCI_REG_GHC, AHCI_REG_GHC_AE | AHCI_REG_GHC_IE);
            config_activate_children(dev, act)
        }
        DVACT_POWERDOWN => {
            let rv = config_activate_children(dev, act);
            for cell in &sc.ports {
                if let Some(ap) = cell.read().as_ref() {
                    let _st = ap.st.lock();
                    let _ = ahci_port_stop(hba, ap.num, true);
                }
            }
            rv
        }
        _ => config_activate_children(dev, act),
    }
}

/// `ahci_init`: the controller reset if it was enabled, AHCI mode on with the interrupts
/// off, the firmware's parameters restored and the revision checked (" AHCI <rev>").
fn ahci_init(sc: &Hba) -> Result<(), Errno> {
    // The firmware's parameters saved, staggered spin-up enabled.
    let cap = (ahci_read(sc, AHCI_REG_CAP) & AHCI_REG_CAP_SMPS) | AHCI_REG_CAP_SSS;
    let pi = ahci_read(sc, AHCI_REG_PI);

    if ahci_read(sc, AHCI_REG_GHC) & AHCI_REG_GHC_AE != 0 {
        // The controller reset.
        ahci_write(sc, AHCI_REG_GHC, AHCI_REG_GHC_HR);
        if ahci_wait_ne(sc, AHCI_REG_GHC, AHCI_REG_GHC_HR, AHCI_REG_GHC_HR).is_err() {
            printf(format_args!(" unable to reset controller\n"));
            return Err(Errno::EIO);
        }
    }

    // ahci enabled, the global interrupts disabled.
    ahci_write(sc, AHCI_REG_GHC, AHCI_REG_GHC_AE);

    // The parameters restored.
    ahci_write(sc, AHCI_REG_CAP, cap);
    ahci_write(sc, AHCI_REG_PI, pi);

    let reg = ahci_read(sc, AHCI_REG_VS);
    let Some(revision) = ahci_revision(reg) else {
        printf(format_args!(" unsupported AHCI revision 0x{reg:08x}\n"));
        return Err(Errno::EIO);
    };
    printf(format_args!(" AHCI {revision}"));

    Ok(())
}

/// The revision `ahci_init` prints for the VS register, `None` when unsupported.
pub fn ahci_revision(vs: u32) -> Option<&'static str> {
    match vs {
        AHCI_REG_VS_0_95 => Some("0.95"),
        AHCI_REG_VS_1_0 => Some("1.0"),
        AHCI_REG_VS_1_1 => Some("1.1"),
        AHCI_REG_VS_1_2 => Some("1.2"),
        AHCI_REG_VS_1_3 => Some("1.3"),
        AHCI_REG_VS_1_3_1 => Some("1.3.1"),
        _ => None,
    }
}

/// `ahci_enable_interrupts`.
pub(super) fn ahci_enable_interrupts(sc: &Hba, p: usize) {
    let ipme = if sc.cap & AHCI_REG_CAP_SSNTF != 0 {
        AHCI_PREG_IE_IPME
    } else {
        0
    };
    ahci_pwrite(
        sc,
        p,
        AHCI_PREG_IE,
        AHCI_PREG_IE_TFEE
            | AHCI_PREG_IE_HBFE
            | AHCI_PREG_IE_IFE
            | AHCI_PREG_IE_OFE
            | AHCI_PREG_IE_DPE
            | AHCI_PREG_IE_UFE
            | ipme
            | AHCI_PREG_IE_SDBE
            | AHCI_PREG_IE_DHRE,
    );
}

/// The register writes of `ahci_port_free`: the port disabled and its interrupts flushed.
fn ahci_port_disable(sc: &Hba, p: usize) {
    ahci_pwrite(sc, p, AHCI_PREG_CMD, 0);
    ahci_pwrite(sc, p, AHCI_PREG_IE, 0);
    let is = ahci_pread(sc, p, AHCI_PREG_IS);
    ahci_pwrite(sc, p, AHCI_PREG_IS, is);
    ahci_write(sc, AHCI_REG_IS, 1u32 << p);
}

/// The `ahci_port_alloc` failure that the C's `freeport` handles after the register window
/// exists: the port disabled (its memory is dropped by the caller).
fn ahci_port_fail(sc: &Hba, p: usize, e: Errno) -> Result<MArc<Port>, Errno> {
    ahci_port_disable(sc, p);
    Err(e)
}

/// `ahci_port_alloc`: port `p`'s memory and command slots, the port deinitialised if it was
/// running, its FIS reception enabled. `ENOMEM` stops the attach; `ENXIO` skips the port.
fn ahci_port_alloc(sc: &Hba, p: usize) -> Result<MArc<Port>, Errno> {
    let name = devname(sc);
    let scratch_req = DmaReq {
        size: AHCI_ERR_SCRATCH,
        nowait: true,
        zero: true,
        ..DmaReq::default()
    };
    let Ok(err_scratch) = DmaBuf::alloc(sc.dmat.memory(), &scratch_req) else {
        printf(format_args!(
            "{name}: unable to allocate DMA scratch buf for port {p}\n"
        ));
        return Err(Errno::ENOMEM);
    };

    if ahci_port_region(p) + AHCI_PORT_SIZE > sc.regs.len() {
        // The C's rc is still ENOMEM here, which ends the attach.
        printf(format_args!(
            "{name}: unable to create register window for port {p}\n"
        ));
        return Err(Errno::ENOMEM);
    }

    // The port's interrupts disabled.
    ahci_pwrite(sc, p, AHCI_PREG_IE, 0);

    // Sec 10.1.2: the port deinitialised if it is already running.
    let cmd = ahci_pread(sc, p, AHCI_PREG_CMD);
    if cmd & (AHCI_PREG_CMD_ST | AHCI_PREG_CMD_CR | AHCI_PREG_CMD_FRE | AHCI_PREG_CMD_FR) != 0
        || ahci_pread(sc, p, AHCI_PREG_SCTL) & AHCI_PREG_SCTL_DET != 0
    {
        if let Err(r) = ahci_port_stop(sc, p, true) {
            printf(format_args!(
                "{name}: unable to disable {r}, ignoring port {p}\n"
            ));
            return ahci_port_fail(sc, p, Errno::ENXIO);
        }
        // DET written to zero.
        ahci_pwrite(sc, p, AHCI_PREG_SCTL, 0);
    }

    // The received FIS area and its address.
    let Some(rfis) = ahci_dmamem_alloc(sc, RFIS) else {
        printf(format_args!(
            "{name}: unable to allocate DMA memory for port {p}\n"
        ));
        return ahci_port_fail(sc, p, Errno::ENOMEM);
    };
    let dva = rfis.seg().addr;
    ahci_pwrite(sc, p, AHCI_PREG_FBU, (dva >> 32) as u32);
    ahci_pwrite(sc, p, AHCI_PREG_FB, dva as u32);

    // FIS reception enabled and the port activated.
    let cmd = (ahci_pread(sc, p, AHCI_PREG_CMD) & !AHCI_PREG_CMD_ICC)
        | AHCI_PREG_CMD_FRE
        | AHCI_PREG_CMD_POD
        | AHCI_PREG_CMD_SUD;
    ahci_pwrite(sc, p, AHCI_PREG_CMD, cmd | AHCI_PREG_CMD_ICC_ACTIVE);

    // A port that did not activate is skipped.
    let cmd = ahci_pread(sc, p, AHCI_PREG_CMD) & !AHCI_PREG_CMD_ICC;
    if cmd & AHCI_PREG_CMD_FRE == 0 {
        return ahci_port_fail(sc, p, Errno::ENXIO);
    }

    // A slot per command (the C's ccb array): first its map.
    let ncmds = sc.ncmds;
    let Some(mut maps) = MArray::new(M_DEVBUF, M_NOWAIT, ncmds, |_| None::<XsMap>) else {
        printf(format_args!(
            "{name}: unable to allocate command list for port {p}\n"
        ));
        return ahci_port_fail(sc, p, Errno::ENOMEM);
    };

    // The command list and the command tables.
    let (Some(mut cmd_list), Some(cmd_table)) = (
        ahci_dmamem_alloc(sc, ncmds * HDR),
        ahci_dmamem_alloc(sc, ncmds * TBL),
    ) else {
        printf(format_args!(
            "{name}: unable to allocate DMA memory for port {p}\n"
        ));
        return ahci_port_fail(sc, p, Errno::ENOMEM);
    };

    let dva = cmd_list.seg().addr;
    ahci_pwrite(sc, p, AHCI_PREG_CLBU, (dva >> 32) as u32);
    ahci_pwrite(sc, p, AHCI_PREG_CLB, dva as u32);

    let req = MapReq {
        size: MAXPHYS,
        nsegments: AHCI_MAX_PRDT,
        maxsegsz: 4 * 1024 * 1024,
        boundary: 0,
        nowait: true,
        allocnow: true,
        dma64: false,
    };
    let table = cmd_table.seg().addr;
    for (i, m) in maps.iter_mut().enumerate() {
        let Ok(map) = XsMap::create(sc.dmat, &req) else {
            printf(format_args!(
                "{name}: unable to create dmamap for port {p} ccb {i}\n"
            ));
            return ahci_port_fail(sc, p, Errno::ENOMEM);
        };
        *m = Some(map);
        // Each header points at its slot's table.
        cmd_list.write::<u64>(i * HDR + 8, (table + (i * TBL) as u64).to_le());
    }

    let slots = MArray::new(M_DEVBUF, M_NOWAIT, ncmds, |i| {
        let Some(map) = maps[i].take() else {
            kpanic(format_args!("ahci_port_alloc: slot {i} without its map"));
        };
        Slot {
            map,
            xa: None,
            state: AtaState::Complete,
            flags: 0,
            pmp_port: 0,
            rfis: AtaFisD2h::default(),
            datalen: 0,
            load: Load::None,
            done: CcbDone::Ata,
            entry: IdxLink::new(),
        }
    });
    let tmo = ahci_timeouts(ncmds);
    let (Some(slots), Some(tmo)) = (slots, tmo) else {
        printf(format_args!(
            "{name}: unable to allocate command list for port {p}\n"
        ));
        return ahci_port_fail(sc, p, Errno::ENOMEM);
    };

    let mut st = PortState {
        slots,
        free: IdxQueue::new(),
        pending: IdxQueue::new(),
        active: 0,
        active_cnt: 0,
        sactive: 0,
        pmp_ncq_port: 0,
        state: AP_S_NORMAL,
        pmp_ports: 0,
        pmp_ignore_ifs: false,
        err_busy: false,
        err_saved_sactive: 0,
        err_saved_active: 0,
        err_saved_active_cnt: 0,
        saved_cmd: 0,
        rfis,
        cmd_list,
        cmd_table,
        err_scratch,
        done: 0,
    };
    for i in 0..ncmds {
        ahci_put_ccb(sc, &mut st, i);
    }

    // The slot of the error recovery, off the free list.
    let err = ncmds - 1;
    st.free.remove(&mut st.slots, err);
    st.slots[err].state = AtaState::Complete;

    // The ICC change waited for.
    let _ = ahci_pwait_clr(sc, p, AHCI_PREG_CMD, AHCI_PREG_CMD_ICC, 1);

    let port = Port {
        num: p,
        st: Mutexed::new(IPL_BIO, st),
        tmo,
    };
    match MArc::try_new(M_DEVBUF, M_NOWAIT, port) {
        Ok(ap) => Ok(ap),
        Err(port) => {
            printf(format_args!(
                "{name}: unable to allocate memory for port {p}\n"
            ));
            let r = ahci_port_fail(sc, p, Errno::ENOMEM);
            drop(port);
            r
        }
    }
}

/// A timeout per slot, not yet set (`ahci_port_set_timeouts` sets them once the core
/// exists).
fn ahci_timeouts(ncmds: usize) -> Option<MArray<MBox<Timeout>>> {
    let mut made = MArray::new(M_DEVBUF, M_NOWAIT, ncmds, |_| {
        MBox::new(M_DEVBUF, M_NOWAIT, Timeout::unset())
    })?;
    if made.iter().any(Option::is_none) {
        return None;
    }
    MArray::new(M_DEVBUF, M_NOWAIT, ncmds, |i| match made[i].take() {
        Some(t) => t,
        None => kpanic(format_args!(
            "ahci_port_alloc: slot {i} without its timeout"
        )),
    })
}

/// `ahci_port_detect`: detection finished on port `ap`, the device's link speed printed, the
/// port started; `None` when the port was freed.
fn ahci_port_detect(sc: &Hba, ap: MArc<Port>) -> Option<MArc<Port>> {
    let name = devname(sc);
    let p = ap.num;
    let ok = {
        let mut st = ap.st.lock();
        let st = &mut *st;
        match ahci_port_portreset_finish(sc, &ap, st, true) {
            Err(Errno::ENODEV) => {
                match ahci_pread(sc, p, AHCI_PREG_SSTS) & AHCI_PREG_SSTS_DET {
                    AHCI_PREG_SSTS_DET_DEV_NE => printf(format_args!(
                        "{name}: device not communicating on port {p}\n"
                    )),
                    AHCI_PREG_SSTS_DET_PHYOFFLINE => {
                        printf(format_args!("{name}: PHY offline on port {p}\n"));
                    }
                    _ => {}
                }
                false
            }
            Err(Errno::EBUSY) => {
                let tfd = ahci_pread(sc, p, AHCI_PREG_TFD);
                printf(format_args!(
                    "{name}: device on port {p} didn't come ready, TFD: 0x{}\n",
                    Bitmask(u64::from(tfd), AHCI_PFMT_TFD_STS)
                ));
                // A soft reset tried, to clear busy.
                if ahci_port_softreset(sc, &ap, st).is_err() {
                    printf(format_args!(
                        "{name}: unable to communicate with device on port {p}\n"
                    ));
                    false
                } else {
                    true
                }
            }
            _ => true,
        }
    };
    if !ok {
        ahci_port_free(sc, ap);
        return None;
    }

    // The current link speed.
    let speed = match ahci_pread(sc, p, AHCI_PREG_SSTS) & AHCI_PREG_SSTS_SPD {
        AHCI_PREG_SSTS_SPD_GEN1 => Some("1.5Gb/s"),
        AHCI_PREG_SSTS_SPD_GEN2 => Some("3.0Gb/s"),
        AHCI_PREG_SSTS_SPD_GEN3 => Some("6.0Gb/s"),
        _ => None,
    };
    if let Some(speed) = speed {
        printf(format_args!("{name}: port {p}: {speed}\n"));
    }

    // Command transfers enabled on the port.
    ahci_default_port_start(sc, p, false);

    // The port's interrupts flushed.
    let is = ahci_pread(sc, p, AHCI_PREG_IS);
    ahci_pwrite(sc, p, AHCI_PREG_IS, is);
    ahci_write(sc, AHCI_REG_IS, 1u32 << p);
    ahci_enable_interrupts(sc, p);

    Some(ap)
}

/// `ahci_port_free`: the port disabled, its timeouts stopped and cleared (their arguments
/// hold the core), its memory dropped with the last handle.
fn ahci_port_free(sc: &Hba, ap: MArc<Port>) {
    // The port disabled and its interrupts flushed.
    ahci_port_disable(sc, ap.num);
    for tmo in ap.tmo.iter() {
        tmo.del_barrier();
        tmo.clear();
    }
    // bus_space(9) says the subregion's handle is not freed.
    drop(ap);
}

/// `ahci_port_init`: a port reinitialised on resume (`ahci_port_alloc`'s register half, then
/// `ahci_port_portreset`); the C's errno.
fn ahci_port_init(sc: &Hba, ap: &Port, st: &mut PortState) -> Result<(), Errno> {
    let name = devname(sc);
    let p = ap.num;

    // The port's interrupts disabled.
    ahci_pwrite(sc, p, AHCI_PREG_IE, 0);

    // Sec 10.1.2: the port deinitialised if it is already running.
    let cmd = ahci_pread(sc, p, AHCI_PREG_CMD);
    if cmd & (AHCI_PREG_CMD_ST | AHCI_PREG_CMD_CR | AHCI_PREG_CMD_FRE | AHCI_PREG_CMD_FR) != 0
        || ahci_pread(sc, p, AHCI_PREG_SCTL) & AHCI_PREG_SCTL_DET != 0
    {
        if let Err(r) = ahci_port_stop(sc, p, true) {
            printf(format_args!(
                "{name}: unable to disable {r}, ignoring port {p}\n"
            ));
            return Err(Errno::ENXIO);
        }
        // DET written to zero.
        ahci_pwrite(sc, p, AHCI_PREG_SCTL, 0);
    }

    // The received FIS area's address.
    let dva = st.rfis.seg().addr;
    ahci_pwrite(sc, p, AHCI_PREG_FBU, (dva >> 32) as u32);
    ahci_pwrite(sc, p, AHCI_PREG_FB, dva as u32);

    // FIS reception enabled and the port activated.
    let cmd = (ahci_pread(sc, p, AHCI_PREG_CMD) & !AHCI_PREG_CMD_ICC)
        | AHCI_PREG_CMD_FRE
        | AHCI_PREG_CMD_POD
        | AHCI_PREG_CMD_SUD;
    ahci_pwrite(sc, p, AHCI_PREG_CMD, cmd | AHCI_PREG_CMD_ICC_ACTIVE);

    // A port that did not activate is skipped.
    let cmd = ahci_pread(sc, p, AHCI_PREG_CMD) & !AHCI_PREG_CMD_ICC;
    if cmd & AHCI_PREG_CMD_FRE == 0 {
        return Err(Errno::ENXIO);
    }

    // The command list's address.
    let dva = st.cmd_list.seg().addr;
    ahci_pwrite(sc, p, AHCI_PREG_CLBU, (dva >> 32) as u32);
    ahci_pwrite(sc, p, AHCI_PREG_CLB, dva as u32);

    // The ICC change waited for.
    let _ = ahci_pwait_clr(sc, p, AHCI_PREG_CMD, AHCI_PREG_CMD_ICC, 1);

    // The port reset.
    match ahci_port_portreset(sc, ap, st, true) {
        Err(Errno::ENODEV) => {
            match ahci_pread(sc, p, AHCI_PREG_SSTS) & AHCI_PREG_SSTS_DET {
                AHCI_PREG_SSTS_DET_DEV_NE => printf(format_args!(
                    "{name}: device not communicating on port {p}\n"
                )),
                AHCI_PREG_SSTS_DET_PHYOFFLINE => {
                    printf(format_args!("{name}: PHY offline on port {p}\n"));
                }
                _ => {}
            }
            return Err(Errno::ENODEV);
        }
        Err(Errno::EBUSY) => {
            let tfd = ahci_pread(sc, p, AHCI_PREG_TFD);
            printf(format_args!(
                "{name}: device on port {p} didn't come ready, TFD: 0x{}\n",
                Bitmask(u64::from(tfd), AHCI_PFMT_TFD_STS)
            ));
            // A soft reset tried, to clear busy.
            if let Err(e) = ahci_port_softreset(sc, ap, st) {
                printf(format_args!(
                    "{name}: unable to communicate with device on port {p}\n"
                ));
                return Err(e);
            }
        }
        _ => {}
    }

    if st.pmp_ports > 0 {
        for pp in 0..st.pmp_ports {
            // A port reset first might be needed here.
            if ahci_pmp_port_softreset(sc, ap, st, pp).is_err() {
                printf(format_args!(
                    "{name}.{pp}: unable to probe PMP port due to softreset failure\n"
                ));
                continue;
            }
            let sig = ahci_port_signature(sc, p);
            printf(format_args!(
                "{name}.{pp}: port signature returned {}\n",
                sig as i32
            ));
        }
    }

    // Command transfers enabled on the port.
    ahci_default_port_start(sc, p, false);

    // The port's interrupts flushed.
    let is = ahci_pread(sc, p, AHCI_PREG_IS);
    ahci_pwrite(sc, p, AHCI_PREG_IS, is);
    ahci_write(sc, AHCI_REG_IS, 1u32 << p);
    ahci_enable_interrupts(sc, p);

    Ok(())
}

/// `ahci_default_port_start` (`ahci_port_start`): FRE on, and ST unless `fre_only`.
pub(super) fn ahci_default_port_start(sc: &Hba, p: usize, fre_only: bool) {
    let mut r = (ahci_pread(sc, p, AHCI_PREG_CMD) & !AHCI_PREG_CMD_ICC) | AHCI_PREG_CMD_FRE;
    if !fre_only {
        r |= AHCI_PREG_CMD_ST;
    }
    ahci_pwrite(sc, p, AHCI_PREG_CMD, r);
}

/// `ahci_port_stop`: ST off (and FRE when `stop_fis_rx`), CR (and FR) waited for to go off;
/// the register that did not.
pub(super) fn ahci_port_stop(sc: &Hba, p: usize, stop_fis_rx: bool) -> Result<(), &'static str> {
    let mut r = ahci_pread(sc, p, AHCI_PREG_CMD) & !AHCI_PREG_CMD_ICC & !AHCI_PREG_CMD_ST;
    if stop_fis_rx {
        r &= !AHCI_PREG_CMD_FRE;
    }
    ahci_pwrite(sc, p, AHCI_PREG_CMD, r);

    if ahci_pwait_clr(sc, p, AHCI_PREG_CMD, AHCI_PREG_CMD_CR, 1).is_err() {
        return Err("CR");
    }
    if stop_fis_rx && ahci_pwait_clr(sc, p, AHCI_PREG_CMD, AHCI_PREG_CMD_FR, 1).is_err() {
        return Err("FR");
    }
    Ok(())
}

/// `ahci_port_clo`: a command list override, which clears TFD.STS's BSY and DRQ by force.
pub(super) fn ahci_port_clo(sc: &Hba, p: usize) -> Result<(), Errno> {
    // Only where the controller supports it.
    if ahci_read(sc, AHCI_REG_CAP) & AHCI_REG_CAP_SCLO == 0 {
        return Err(Errno::EIO);
    }

    let cmd = ahci_pread(sc, p, AHCI_PREG_CMD) & !AHCI_PREG_CMD_ICC;
    #[cfg(feature = "diagnostic")]
    if cmd & AHCI_PREG_CMD_ST != 0 {
        printf(format_args!(
            "{}: CLO requested while port running\n",
            devname(sc)
        ));
    }
    ahci_pwrite(sc, p, AHCI_PREG_CMD, cmd | AHCI_PREG_CMD_CLO);

    if ahci_pwait_clr(sc, p, AHCI_PREG_CMD, AHCI_PREG_CMD_CLO, 1).is_err() {
        printf(format_args!("{}: CLO did not complete\n", devname(sc)));
        return Err(Errno::EIO);
    }
    Ok(())
}

/// Writes an internal command into slot `slot`: its table zeroed, a FIS of `fis_type`, port
/// multiplier port `pmp` and `control`, no PRDT, the header's `flags`.
pub(super) fn ahci_internal_fis(st: &mut PortState, slot: usize, pmp: u8, control: u8, flags: u16) {
    st.cmd_table.zero(slot * TBL, TBL);
    ahci_rewrite_fis(st, slot, pmp, control, flags);
}

/// [`ahci_internal_fis`] without zeroing the table (the C's second FIS of a reset, written
/// over the first).
fn ahci_rewrite_fis(st: &mut PortState, slot: usize, pmp: u8, control: u8, flags: u16) {
    let fis = AtaFisH2d {
        r#type: ATA_FIS_TYPE_H2D,
        flags: pmp,
        control,
        ..AtaFisH2d::default()
    };
    st.cmd_table.write(slot * TBL, fis);
    st.cmd_list.write::<u16>(slot * HDR + 2, 0);
    st.cmd_list.write::<u16>(slot * HDR, flags.to_le());
}

/// `ahci_port_softreset`: AHCI soft reset, section 10.4.1, on the error slot.
fn ahci_port_softreset(sc: &Hba, ap: &Port, st: &mut PortState) -> Result<(), Errno> {
    let name = devname(sc);
    let p = ap.num;
    let oldstate = st.state;
    st.state = AP_S_ERROR_RECOVERY;

    // The command register saved.
    let cmd = ahci_pread(sc, p, AHCI_PREG_CMD) & !AHCI_PREG_CMD_ICC;

    let mut ccb = None;
    let rc = 'err: {
        // The port idled.
        if ahci_port_stop(sc, p, false).is_err() {
            printf(format_args!(
                "{name}: failed to stop port, cannot softreset\n"
            ));
            break 'err Err(Errno::EIO);
        }

        // A CLO when the device seems hung.
        if ahci_pread(sc, p, AHCI_PREG_TFD) & (AHCI_PREG_TFD_STS_BSY | AHCI_PREG_TFD_STS_DRQ) != 0 {
            let _ = ahci_port_clo(sc, p);
        }

        // The port's errors cleared so TFD may transfer.
        let serr = ahci_pread(sc, p, AHCI_PREG_SERR);
        ahci_pwrite(sc, p, AHCI_PREG_SERR, serr);

        // The port restarted.
        ahci_default_port_start(sc, p, false);

        // Whether CLO worked.
        if ahci_pwait_clr(
            sc,
            p,
            AHCI_PREG_TFD,
            AHCI_PREG_TFD_STS_BSY | AHCI_PREG_TFD_STS_DRQ,
            1,
        )
        .is_err()
        {
            let how = if ahci_read(sc, AHCI_REG_CAP) & AHCI_REG_CAP_SCLO != 0 {
                "failed"
            } else {
                "unsupported"
            };
            printf(format_args!("{name}: CLO {how}, need port reset\n"));
            break 'err Err(Errno::EBUSY);
        }

        // The first D2H command, with SRST, clearing the busy and reset flags.
        let slot = ahci_get_err_ccb(sc, p, st);
        ccb = Some(slot);
        ahci_internal_fis(
            st,
            slot,
            0,
            ATA_FIS_CONTROL_SRST,
            CFL_5 | AHCI_CMD_LIST_FLAG_C | AHCI_CMD_LIST_FLAG_R | AHCI_CMD_LIST_FLAG_W,
        );
        st.slots[slot].state = AtaState::Pending;
        if ahci_poll(sc, ap, st, slot, 1000, None).is_err() {
            break 'err Err(Errno::EIO);
        }

        // The second, which reads the status and completes the reset.
        ahci_rewrite_fis(st, slot, 0, 0, CFL_5 | AHCI_CMD_LIST_FLAG_W);
        st.slots[slot].state = AtaState::Pending;
        if ahci_poll(sc, ap, st, slot, 1000, None).is_err() {
            break 'err Err(Errno::EIO);
        }

        if ahci_pwait_clr(
            sc,
            p,
            AHCI_PREG_TFD,
            AHCI_PREG_TFD_STS_BSY | AHCI_PREG_TFD_STS_DRQ | AHCI_PREG_TFD_STS_ERR,
            1,
        )
        .is_err()
        {
            let tfd = ahci_pread(sc, p, AHCI_PREG_TFD);
            printf(format_args!(
                "{name}: device didn't come ready after reset, TFD: 0x{}\n",
                Bitmask(u64::from(tfd), AHCI_PFMT_TFD_STS)
            ));
            break 'err Err(Errno::EBUSY);
        }
        Ok(())
    };

    if let Some(slot) = ccb {
        // A failed command aborted by stopping command DMA.
        if rc.is_err() && st.active & (1u32 << slot) != 0 {
            printf(format_args!(
                "{name}: stopping the port, softreset slot {slot} was still active.\n"
            ));
            let _ = ahci_port_stop(sc, p, false);
        }
        st.slots[slot].state = AtaState::Error;
        ahci_put_err_ccb(sc, p, st, slot);
    }

    // The command register restored.
    ahci_pwrite(sc, p, AHCI_PREG_CMD, cmd);
    st.state = oldstate;

    rc
}

/// `ahci_flush_tfd`: SERR's X bit cleared.
pub(super) fn ahci_flush_tfd(sc: &Hba, p: usize) {
    let r = ahci_pread(sc, p, AHCI_PREG_SERR);
    if r & AHCI_PREG_SERR_DIAG_X != 0 {
        ahci_pwrite(sc, p, AHCI_PREG_SERR, AHCI_PREG_SERR_DIAG_X);
    }
}

/// `ahci_active_mask`: CI, with SACT when the controller does NCQ.
pub(super) fn ahci_active_mask(sc: &Hba, p: usize) -> u32 {
    let mut mask = ahci_pread(sc, p, AHCI_PREG_CI);
    if sc.cap & AHCI_REG_CAP_SNCQ != 0 {
        mask |= ahci_pread(sc, p, AHCI_PREG_SACT);
    }
    mask
}

/// What a device signature names: only its high half counts.
pub fn ahci_signature_type(sig: u32) -> AtaPortType {
    if sig & 0xffff_0000 == SATA_SIGNATURE_ATAPI & 0xffff_0000 {
        AtaPortType::Atapi
    } else if sig & 0xffff_0000 == SATA_SIGNATURE_PORT_MULTIPLIER & 0xffff_0000 {
        AtaPortType::Pm
    } else {
        AtaPortType::Disk
    }
}

/// `ahci_port_signature`: what the port's SIG register names.
pub(super) fn ahci_port_signature(sc: &Hba, p: usize) -> AtaPortType {
    ahci_signature_type(ahci_pread(sc, p, AHCI_PREG_SIG))
}

/// The SControl value of a COMRESET: generation 1 when the config flags force it.
pub(super) fn ahci_sctl_comreset(sc: &Hba) -> u32 {
    let speed = if sc.cf_flags & 0x01 != 0 {
        AHCI_PREG_SCTL_SPD_GEN1
    } else {
        AHCI_PREG_SCTL_SPD_ANY
    };
    AHCI_PREG_SCTL_IPM_DISABLED | AHCI_PREG_SCTL_DET_INIT | speed
}

/// `ahci_port_comreset`: AHCI port reset, section 10.4.2.
fn ahci_port_comreset(sc: &Hba, p: usize) {
    let mut r = ahci_sctl_comreset(sc);
    ahci_pwrite(sc, p, AHCI_PREG_SCTL, r);
    // At least 1 ms for the COMRESET to be sent.
    delay(10000);
    r &= !AHCI_PREG_SCTL_DET_INIT;
    r |= AHCI_PREG_SCTL_DET_NONE;
    ahci_pwrite(sc, p, AHCI_PREG_SCTL, r);
    delay(10000);
}

/// `ahci_port_portreset_start`: CMD saved, ST cleared, detection started (COMRESET).
fn ahci_port_portreset_start(sc: &Hba, ap: &Port, st: &mut PortState) {
    let p = ap.num;
    st.saved_cmd = ahci_pread(sc, p, AHCI_PREG_CMD) & !AHCI_PREG_CMD_ICC;

    // ST cleared, a failure ignored.
    let _ = ahci_port_stop(sc, p, false);

    // Device detection.
    ahci_pwrite(sc, p, AHCI_PREG_SCTL, 0);
    delay(10000);
    ahci_port_comreset(sc, p);
}

/// `ahci_port_portreset_poll`: `EAGAIN` until a device is present and communicating.
fn ahci_port_portreset_poll(sc: &Hba, p: usize) -> Result<(), Errno> {
    if ahci_pread(sc, p, AHCI_PREG_SSTS) & AHCI_PREG_SSTS_DET != AHCI_PREG_SSTS_DET_DEV {
        return Err(Errno::EAGAIN);
    }
    Ok(())
}

/// `ahci_port_portreset_wait`: [`ahci_port_portreset_poll`] for up to a second.
fn ahci_port_portreset_wait(sc: &Hba, p: usize) {
    for _ in 0..1000 {
        if ahci_port_portreset_poll(sc, p).is_ok() {
            break;
        }
        delay(1000);
    }
}

/// `ahci_port_portreset_finish`: the device waited for (one more COMRESET when it does not
/// come ready), a port multiplier looked for when `pmp`, CMD restored. `ENODEV` without a
/// device, `EBUSY` when it did not come ready.
fn ahci_port_portreset_finish(
    sc: &Hba,
    ap: &Port,
    st: &mut PortState,
    pmp: bool,
) -> Result<(), Errno> {
    let p = ap.num;
    let mut pmp = pmp;
    let mut retries = 0;

    let rc = loop {
        let rc;
        if ahci_port_portreset_poll(sc, p).is_err() {
            rc = Err(Errno::ENODEV);
            if ahci_pread(sc, p, AHCI_PREG_SSTS) & AHCI_PREG_SSTS_DET == 0 {
                break rc;
            }
            // This may be a port multiplier with no device on its port 0: the PMP check is
            // still done when asked for.
        } else {
            // SERR cleared (the X bit too), so TFD can update.
            let serr = ahci_pread(sc, p, AHCI_PREG_SERR);
            ahci_pwrite(sc, p, AHCI_PREG_SERR, serr);

            // The device waited for.
            if ahci_pwait_clr(
                sc,
                p,
                AHCI_PREG_TFD,
                AHCI_PREG_TFD_STS_BSY | AHCI_PREG_TFD_STS_DRQ | AHCI_PREG_TFD_STS_ERR,
                3,
            )
            .is_err()
            {
                // Even when the device does not wake up, a port multiplier is looked for.
                if retries == 0 {
                    retries = 1;
                    ahci_port_comreset(sc, p);
                    ahci_port_portreset_wait(sc, p);
                    continue;
                }
                rc = Err(Errno::EBUSY);
            } else {
                rc = Ok(());
            }
        }

        if pmp && ahci_port_detect_pmp(sc, ap, st).is_err() {
            // Reset again, without PMP support.
            pmp = false;
            retries = 0;
            ahci_port_comreset(sc, p);
            ahci_port_portreset_wait(sc, p);
            continue;
        }
        break rc;
    };

    // The port's state restored.
    ahci_pwrite(sc, p, AHCI_PREG_CMD, st.saved_cmd);
    st.saved_cmd = 0;
    rc
}

/// `ahci_port_portreset`.
fn ahci_port_portreset(sc: &Hba, ap: &Port, st: &mut PortState, pmp: bool) -> Result<(), Errno> {
    ahci_port_portreset_start(sc, ap, st);
    ahci_port_portreset_wait(sc, ap.num);
    ahci_port_portreset_finish(sc, ap, st, pmp)
}

/// `ahci_load_prdt_seg`: a PRDT entry for `len` bytes at `addr`.
pub fn ahci_load_prdt_seg(addr: u64, len: u32, flags: u32) -> AhciPrdt {
    let flags = flags | len.wrapping_sub(1);
    AhciPrdt {
        dba: addr.to_le(),
        reserved: 0,
        flags: flags.to_le(),
    }
}

/// `ahci_load_prdt`: slot `slot`'s data (`src`) loaded and described in its PRDT, synced for
/// the device. The map's error, printed.
fn ahci_load_prdt(sc: &Hba, st: &mut PortState, slot: usize, src: Load) -> Result<(), Errno> {
    let PortState {
        slots,
        cmd_list,
        cmd_table,
        err_scratch,
        ..
    } = st;
    let s = &mut slots[slot];

    if s.datalen == 0 {
        cmd_list.write::<u16>(slot * HDR + 2, 0);
        s.load = Load::None;
        return Ok(());
    }

    let read = s.flags & ATA_F_READ != 0;
    let last_flags = if s.flags & ATA_F_PIO != 0 {
        AHCI_PRDT_FLAG_INTR
    } else {
        0
    };
    let datalen = s.datalen;
    let ops = if read {
        DmaSync::PREREAD
    } else {
        DmaSync::PREWRITE
    };
    let prdt = slot * TBL + TBL_PRDT;

    let one = match src {
        Load::Map => {
            let xs = s.xa.as_mut().and_then(|xa| xa.xs.take());
            let loaded = match xs {
                Some(xs) => {
                    let dir = if read { Dir::FromDevice } else { Dir::ToDevice };
                    s.map.load(xs, datalen, dir).map_err(|(xs, e)| {
                        if let Some(xa) = s.xa.as_mut() {
                            xa.xs = Some(xs);
                        }
                        e
                    })
                }
                None => Err(Errno::EINVAL),
            };
            if let Err(e) = loaded {
                printf(format_args!(
                    "{}: error {} loading dmamap\n",
                    devname(sc),
                    e as i32
                ));
                return Err(e);
            }
            let segs = s.map.segs();
            let n = segs.len();
            for (i, seg) in segs.iter().enumerate() {
                let flags = if i + 1 == n { last_flags } else { 0 };
                cmd_table.write(
                    prdt + i * size_of::<AhciPrdt>(),
                    ahci_load_prdt_seg(seg.addr, seg.len as u32, flags),
                );
            }
            cmd_list.write::<u16>(slot * HDR + 2, (n as u16).to_le());
            s.map.sync(ops);
            None
        }
        Load::Owned => match s.xa.as_ref().map(|xa| &xa.data) {
            Some(AtaData::Owned(buf)) if datalen <= buf.len() => Some((buf.seg().addr, buf)),
            _ => None,
        }
        .map(|(addr, buf)| {
            buf.sync(0, datalen, ops);
            addr
        }),
        Load::Scratch => {
            err_scratch.sync(0, datalen, ops);
            Some(err_scratch.seg().addr)
        }
        Load::None => None,
    };

    match (src, one) {
        (Load::Map, _) => {}
        (_, Some(addr)) => {
            cmd_table.write(prdt, ahci_load_prdt_seg(addr, datalen as u32, last_flags));
            cmd_list.write::<u16>(slot * HDR + 2, 1u16.to_le());
        }
        (_, None) => {
            // Data the slot cannot reach (none, or a buffer shorter than datalen).
            printf(format_args!(
                "{}: error {} loading dmamap\n",
                devname(sc),
                Errno::EINVAL as i32
            ));
            return Err(Errno::EINVAL);
        }
    }
    s.load = src;
    Ok(())
}

/// `ahci_unload_prdt`: slot `slot`'s data synced back and unloaded (the SCSI transfer back in
/// its `AtaXfer`), the residual count set.
fn ahci_unload_prdt(st: &mut PortState, slot: usize) {
    let PortState {
        slots,
        cmd_list,
        err_scratch,
        ..
    } = st;
    let s = &mut slots[slot];
    if s.load == Load::None {
        return;
    }
    let read = s.flags & ATA_F_READ != 0;
    let ops = if read {
        DmaSync::POSTREAD
    } else {
        DmaSync::POSTWRITE
    };
    match s.load {
        Load::Map => {
            s.map.sync(ops);
            let xs = s.map.unload();
            if let Some(xa) = s.xa.as_mut() {
                xa.xs = xs;
            }
        }
        Load::Owned => {
            if let Some(AtaData::Owned(buf)) = s.xa.as_ref().map(|xa| &xa.data) {
                buf.sync(0, s.datalen, ops);
            }
        }
        Load::Scratch => err_scratch.sync(0, s.datalen, ops),
        Load::None => {}
    }
    s.load = Load::None;

    let resid = if s.flags & ATA_F_NCQ != 0 {
        0
    } else {
        let prdbc = u32::from_le(cmd_list.read::<u32>(slot * HDR + 4)) as usize;
        s.datalen.saturating_sub(prdbc)
    };
    if let Some(xa) = s.xa.as_mut() {
        xa.resid = resid;
    }
}

/// `ahci_poll`: slot `slot` started and the port polled for it, a millisecond at a time, at
/// most `timeout` times; `tfn` run when it errored or did not finish.
pub(super) fn ahci_poll(
    sc: &Hba,
    ap: &Port,
    st: &mut PortState,
    slot: usize,
    timeout: i32,
    tfn: Option<PollTimeout>,
) -> Result<(), Errno> {
    ahci_start(sc, ap.num, st, slot);
    let mut timeout = timeout;
    loop {
        if ahci_port_intr(sc, ap, st, AHCI_PREG_CI_ALL_SLOTS) & (1u32 << slot) != 0 {
            return Ok(());
        }
        if st.slots[slot].state == AtaState::Error {
            // As if it had timed out.
            ahci_poll_timeout(sc, ap, st, slot, tfn);
            return Err(Errno::EIO);
        }
        delay(1000);
        timeout -= 1;
        if timeout <= 0 {
            break;
        }
    }
    // The timeout run with the port's lock held, so the interrupt cannot interfere.
    ahci_poll_timeout(sc, ap, st, slot, tfn);
    Err(Errno::EIO)
}

/// `timeout_fn(ccb)` of [`ahci_poll`].
fn ahci_poll_timeout(
    sc: &Hba,
    ap: &Port,
    st: &mut PortState,
    slot: usize,
    tfn: Option<PollTimeout>,
) {
    match tfn {
        Some(PollTimeout::PmpProbe) => ahci_pmp_probe_timeout(sc, ap, st, slot),
        Some(PollTimeout::AtaCmd) => ahci_ata_cmd_timeout(sc, ap, st, slot),
        None => {}
    }
}

/// `ahci_start`: slot `slot` synced and put on the chip, or on the pending list: NCQ only with
/// no standard command out and none waiting (and for one port multiplier port at a time), a
/// standard command only with no NCQ command out and at most 2 at a time.
fn ahci_start(sc: &Hba, p: usize, st: &mut PortState, slot: usize) {
    // The transferred byte count zeroed.
    st.cmd_list.write::<u32>(slot * HDR + 4, 0);

    // The command header and table synced, the received FIS area readied.
    st.cmd_list.sync(slot * HDR, HDR, DmaSync::PREWRITE);
    st.cmd_table.sync(slot * TBL, TBL, DmaSync::PREWRITE);
    st.rfis.sync(0, RFIS, DmaSync::PREREAD);

    let bit = 1u32 << slot;
    let flags = st.slots[slot].flags;
    let pmp_port = st.slots[slot].pmp_port;
    if flags & ATA_F_NCQ != 0 {
        if st.active != 0
            || !st.pending.is_empty()
            || (st.sactive != 0 && st.pmp_ncq_port != pmp_port)
        {
            st.pending.insert_tail(&mut st.slots, slot);
        } else {
            kassert!(st.active_cnt == 0);
            st.sactive |= bit;
            st.slots[slot].state = AtaState::Onchip;
            ahci_pwrite(sc, p, AHCI_PREG_SACT, bit);
            ahci_pwrite(sc, p, AHCI_PREG_CI, bit);
            st.pmp_ncq_port = pmp_port;
        }
    } else if st.sactive != 0 || st.active_cnt == 2 {
        // Every NCQ command finished before a standard one.
        st.pending.insert_tail(&mut st.slots, slot);
    } else if st.active_cnt < 2 {
        st.active |= bit;
        st.slots[slot].state = AtaState::Onchip;
        ahci_pwrite(sc, p, AHCI_PREG_CI, bit);
        st.active_cnt += 1;
    }
}

/// `ahci_issue_pending_ncq_commands`: the NCQ commands at the head of the pending list
/// started together (with a port multiplier, those of one of its ports).
fn ahci_issue_pending_ncq_commands(sc: &Hba, p: usize, st: &mut PortState) {
    kassert!(st.active_cnt == 0);

    let Some(mut next) = st.pending.first() else {
        return;
    };
    if st.slots[next].flags & ATA_F_NCQ == 0 {
        return;
    }
    if st.sactive != 0 && st.pmp_ncq_port != st.slots[next].pmp_port {
        return;
    }

    st.pmp_ncq_port = st.slots[next].pmp_port;
    let mut sact_change = 0u32;
    loop {
        st.pending.remove(&mut st.slots, next);
        sact_change |= 1u32 << next;
        st.slots[next].state = AtaState::Onchip;
        match st.pending.first() {
            Some(n)
                if st.slots[n].flags & ATA_F_NCQ != 0
                    && st.slots[n].pmp_port == st.pmp_ncq_port =>
            {
                next = n;
            }
            _ => break,
        }
    }
    st.sactive |= sact_change;
    ahci_pwrite(sc, p, AHCI_PREG_SACT, sact_change);
    ahci_pwrite(sc, p, AHCI_PREG_CI, sact_change);
}

/// `ahci_issue_pending_commands`: after a command finished (`last_was_ncq`), the pending
/// commands that may run started.
pub(super) fn ahci_issue_pending_commands(
    sc: &Hba,
    p: usize,
    st: &mut PortState,
    last_was_ncq: bool,
) {
    match st.pending.first() {
        Some(next) if st.slots[next].flags & ATA_F_NCQ != 0 => {
            if last_was_ncq {
                // Otherwise it would have been started already.
                kassert!(st.slots[next].pmp_port != st.pmp_ncq_port);
            } else {
                st.active_cnt = st.active_cnt.wrapping_sub(1);
            }
            // NCQ only with no standard command out, and the NCQ commands of other port
            // multiplier ports finished.
            if st.active == 0 {
                ahci_issue_pending_ncq_commands(sc, p, st);
            } else {
                kassert!(st.active_cnt == 1);
            }
        }
        Some(mut next) => {
            if st.sactive != 0 || last_was_ncq {
                kassert!(st.active_cnt == 0);
            }
            // Every NCQ command finished before a standard one.
            if st.sactive != 0 {
                return;
            }
            // Up to 2 standard commands on the chip at a time.
            loop {
                st.pending.remove(&mut st.slots, next);
                st.active |= 1u32 << next;
                st.slots[next].state = AtaState::Onchip;
                ahci_pwrite(sc, p, AHCI_PREG_CI, 1u32 << next);
                if last_was_ncq {
                    st.active_cnt += 1;
                }
                if st.active_cnt == 2 {
                    break;
                }
                kassert!(st.active_cnt == 1);
                match st.pending.first() {
                    Some(n) if st.slots[n].flags & ATA_F_NCQ == 0 => next = n,
                    _ => break,
                }
            }
        }
        None if !last_was_ncq => {
            kassert!(st.active_cnt == 1 || st.active_cnt == 2);
            // A standard command finished, none waiting to start.
            st.active_cnt = st.active_cnt.wrapping_sub(1);
        }
        None => {
            kassert!(st.active_cnt == 0);
            // An NCQ command finished.
        }
    }
}

/// `ahci_intr`: every port whose bit is set in the global interrupt status served, then the
/// status acknowledged; 0 when it was not this controller's.
pub fn ahci_intr(sc: &Ahci) -> i32 {
    let hba = &sc.hba;
    let mut is = ahci_read(hba, AHCI_REG_IS);
    if is == 0 || is == 0xffff_ffff {
        return 0;
    }
    let ack = is;

    while is != 0 {
        let port = is.trailing_zeros() as usize;
        if let Some(ap) = sc.ports[port].read().as_ref() {
            ahci_port_run(hba, ap, |hba, ap, st| {
                ahci_port_intr(hba, ap, st, AHCI_PREG_CI_ALL_SLOTS)
            });
        }
        is &= !(1u32 << port);
    }

    ahci_write(hba, AHCI_REG_IS, ack);
    1
}

/// The slots `ahci_port_intr` reads completions from (`*active`): `ap_sactive` when NCQ
/// commands were out at its start, `ap_active` otherwise.
fn active_of(st: &mut PortState, ncq: bool) -> &mut u32 {
    if ncq { &mut st.sactive } else { &mut st.active }
}

/// `ahci_port_intr`: the port's interrupt status read (and acknowledged when every slot is
/// looked at), an error recovered from (AHCI 1.1, 6.2.2.1 and 6.2.2.2), the finished slots
/// of `ci_mask` completed; the slots completed.
fn ahci_port_intr(sc: &Hba, ap: &Port, st: &mut PortState, ci_mask: u32) -> u32 {
    let name = devname(sc);
    let p = ap.num;
    let mut processed = 0u32;
    let mut need_restart = false;
    let mut process_error = false;

    let mut is = ahci_pread(sc, p, AHCI_PREG_IS);

    // The port's interrupt acknowledged only when every slot is looked at.
    if ci_mask == AHCI_PREG_CI_ALL_SLOTS {
        ahci_pwrite(sc, p, AHCI_PREG_IS, is);
    }

    // With NCQ commands out SActive is read instead of CI.
    let ncq = st.sactive != 0;
    let mut ci_saved = if ncq {
        kassert!(st.active == 0);
        kassert!(st.active_cnt == 0);
        ahci_pread(sc, p, AHCI_PREG_SACT)
    } else {
        ahci_pread(sc, p, AHCI_PREG_CI)
    };

    if is & AHCI_PREG_IS_TFES != 0 {
        process_error = true;
    } else if is & AHCI_PREG_IS_DHRS != 0 {
        let tfd = ahci_pread(sc, p, AHCI_PREG_TFD);
        let cmd = ahci_pread(sc, p, AHCI_PREG_CMD);
        let _serr = ahci_pread(sc, p, AHCI_PREG_SERR);
        if tfd & AHCI_PREG_TFD_STS_ERR != 0 && cmd & AHCI_PREG_CMD_CR == 0 {
            process_error = true;
        } else {
            // The rfis is copied back in the normal execution path.
            ahci_pwrite(sc, p, AHCI_PREG_IS, AHCI_PREG_IS_DHRS);
        }
    }

    let mut end = ErrEnd::Normal;

    // A command failed.
    if process_error {
        end = 'err: {
            let tfd = ahci_pread(sc, p, AHCI_PREG_TFD);
            let serr = ahci_pread(sc, p, AHCI_PREG_SERR);

            let mut err_slot = None;
            if st.sactive == 0 {
                // The errored slot is easy to tell from CMD.
                let mut slot = ahci_preg_cmd_ccs(ahci_pread(sc, p, AHCI_PREG_CMD)) as usize;
                if ci_saved & (1u32 << slot) == 0 {
                    // The controller did not report the right slot: with one command out
                    // that one, otherwise every active command fails.
                    if st.active_cnt == 1 && st.active != 0 {
                        slot = st.active.trailing_zeros() as usize;
                    } else {
                        break 'err ErrEnd::FailAll;
                    }
                }
                if slot >= sc.ncmds {
                    // A slot past ap_ccbs (bug 384).
                    break 'err ErrEnd::FailAll;
                }
                // The taskfile data received kept from the RFIS.
                st.slots[slot].rfis = st.rfis.read::<AtaFisD2h>(RFIS_D2H);
                err_slot = Some(slot);
            }
            // Otherwise the error is read from the log page.

            // ST off, which clears CI and SACT.
            let _ = ahci_port_stop(sc, p, false);
            need_restart = true;

            // SERR cleared to capture new errors.
            ahci_pwrite(sc, p, AHCI_PREG_SERR, serr);

            // The interrupts that can be recovered from acknowledged.
            ahci_pwrite(sc, p, AHCI_PREG_IS, AHCI_PREG_IS_TFES | AHCI_PREG_IS_IFS);
            is = ahci_pread(sc, p, AHCI_PREG_IS);

            // A device that has not cleared its busy status idled.
            if tfd & (AHCI_PREG_TFD_STS_BSY | AHCI_PREG_TFD_STS_DRQ) != 0 {
                if st.state == AP_S_PMP_PORT_PROBE || st.state == AP_S_ERROR_RECOVERY {
                    // The port cannot be reset here: the operation fails and the port
                    // still works.
                } else if let (true, Some(slot)) = (st.pmp_ports != 0, err_slot) {
                    let pmp_port = i32::from(st.slots[slot].pmp_port);
                    printf(format_args!(
                        "{name}: error on PMP port {pmp_port}, idling device\n"
                    ));
                    // The commands out, and those waiting behind them, set aside while
                    // the resets' commands run on slot 1, as `ahci_get_err_ccb` does, so
                    // that their completions do not run early (bug 459: the C leaves
                    // them counted out and the resets' first poll completes them as
                    // successes; `ahci_pmp_cmd_done` would start the waiting ones).
                    let aside = (st.active, st.active_cnt, st.sactive);
                    let waiting = core::mem::take(&mut st.pending);
                    st.active = 0;
                    st.active_cnt = 0;
                    st.sactive = 0;
                    // The port reset follows a soft reset that failed (bug 387: the C
                    // tests for success).
                    let reset = ahci_pmp_port_softreset(sc, ap, st, pmp_port).is_ok() || {
                        printf(format_args!(
                            "{name}: unable to softreset port {pmp_port}\n"
                        ));
                        ahci_pmp_port_portreset(sc, ap, st, pmp_port).is_ok()
                    };
                    // Slot 1 given back after each command: nothing out but the
                    // commands set aside, which come back.
                    kassert!(st.active == 0 && st.active_cnt == 0 && st.sactive == 0);
                    kassert!(st.pending.is_empty());
                    (st.active, st.active_cnt, st.sactive) = aside;
                    st.pending = waiting;
                    if !reset {
                        printf(format_args!(
                            "{name}: failed to port  reset {pmp_port}, giving up on it\n"
                        ));
                        // The errored command fails with the port also when its CI bit was
                        // clear (the CCS fallback above), which the fatal end's
                        // `ci_saved & active` misses (bug 459).
                        st.slots[slot].state = AtaState::Error;
                        break 'err ErrEnd::Fatal;
                    }
                } else {
                    printf(format_args!("{name}: attempting to idle device\n"));
                    if ahci_port_softreset(sc, ap, st).is_err() {
                        printf(format_args!("{name}: failed to soft reset device\n"));
                        if ahci_port_portreset(sc, ap, st, false).is_err() {
                            printf(format_args!(
                                "{name}: failed to port reset device, give up on it\n"
                            ));
                            // The errored command fails with the port also when its CI bit
                            // was clear (the CCS fallback above), which the fatal end's
                            // `ci_saved & active` misses (bug 461).
                            if let Some(slot) = err_slot {
                                st.slots[slot].state = AtaState::Error;
                            }
                            break 'err ErrEnd::Fatal;
                        }
                    }
                }
                // The device was reset: no extended information.
            } else if st.sactive != 0 {
                // The NCQ error recovered from log page 10h: queued commands are out for
                // one port multiplier port at a time, so the device is known.
                let pmp = st.pmp_ncq_port;
                let Ok(slot) = ahci_port_read_ncq_error(sc, ap, st, pmp) else {
                    break 'err ErrEnd::FailAll;
                };
                if st.slots[slot].state != AtaState::Onchip {
                    printf(format_args!(
                        "{name}: NCQ errored slot {slot} is idle ({ci_saved:08x} active)\n"
                    ));
                    break 'err ErrEnd::FailAll;
                }
                err_slot = Some(slot);
            } else {
                // No reset: the log could give extended information.
            }

            // Without the errored slot, the port reset and every active slot failed.
            let Some(slot) = err_slot else {
                if ahci_port_softreset(sc, ap, st).is_err()
                    && ahci_port_portreset(sc, ap, st, false).is_err()
                {
                    printf(format_args!(
                        "{name}: couldn't reset after NCQ error, disabling device.\n"
                    ));
                    break 'err ErrEnd::Fatal;
                }
                printf(format_args!(
                    "{name}: couldn't recover NCQ error, failing all outstanding commands.\n"
                ));
                break 'err ErrEnd::FailAll;
            };

            // The failed command cleared in the saved CI so its completion runs.
            ci_saved &= !(1u32 << slot);

            // The error noted in the transfer.
            kassert!(st.slots[slot].state == AtaState::Onchip);
            st.slots[slot].state = AtaState::Error;

            // Only one standard command may be out now.
            if st.sactive == 0 && ci_saved != 0 {
                kassert!(ci_saved.is_power_of_two());
            }
            ErrEnd::Normal
        };
    }

    if end == ErrEnd::Normal {
        // ATI SBx00 controllers answer a PMP probe with IPMS when a normal SATA device is
        // attached.
        if st.state == AP_S_PMP_PROBE
            && sc.flags & AHCI_F_IPMS_PROBE != 0
            && is & AHCI_PREG_IS_IPMS != 0
        {
            let slot = ahci_preg_cmd_ccs(ahci_pread(sc, p, AHCI_PREG_CMD)) as usize;
            if slot < sc.ncmds {
                st.slots[slot].state = AtaState::Error;
            } else {
                // A slot past ap_ccbs (bug 384).
                end = ErrEnd::FailAll;
            }
            ahci_pwrite(sc, p, AHCI_PREG_IS, AHCI_PREG_IS_IPMS);
            is &= !AHCI_PREG_IS_IPMS;
        }
    }

    if end == ErrEnd::Normal {
        if is & AHCI_PREG_IS_IFS != 0 {
            // An interface fatal error (the C's test of `ap_pmp_ignore_ifs` is commented
            // out, so every one) fails the active commands and restarts the port.
            need_restart = true;
            ahci_pwrite(sc, p, AHCI_PREG_SERR, u32::MAX);
            ahci_pwrite(sc, p, AHCI_PREG_IS, AHCI_PREG_IS_IFS);
            end = ErrEnd::FailAll;
        } else if is
            & (AHCI_PREG_IS_TFES
                | AHCI_PREG_IS_HBFS
                | AHCI_PREG_IS_IFS
                | AHCI_PREG_IS_OFS
                | AHCI_PREG_IS_UFS)
            != 0
        {
            // The errors left are fatal.
            printf(format_args!(
                "{name}: unrecoverable errors (IS: {}), disabling port.\n",
                Bitmask(u64::from(is), AHCI_PFMT_IS)
            ));
            end = ErrEnd::Fatal;
        } else if st.state == AP_S_FATAL_ERROR {
            // A port that will not recover fails every command.
            end = ErrEnd::Fatal;
        }
    }

    if end != ErrEnd::Normal {
        if end == ErrEnd::Fatal {
            st.state = AP_S_FATAL_ERROR;
        }

        // The port shut down.
        let _ = ahci_port_stop(sc, p, true);

        // Every active slot errored.
        let mut ci_masked = ci_saved & *active_of(st, ncq);
        while ci_masked != 0 {
            let slot = ci_masked.trailing_zeros() as usize;
            ci_masked &= !(1u32 << slot);
            st.slots[slot].state = AtaState::Error;
        }

        // The completion runs for every active slot.
        ci_saved &= !*active_of(st, ncq);

        // A fail-all that is not fatal restarts the port, as the IFS path's does (bug 462:
        // the C's exits before the error path's stop, `CMD.CCS` naming a slot whose CI bit
        // is clear with two standard commands out, leave `need_restart` clear, and so do
        // bug 384's slot checks here, so the port stayed stopped for every later command).
        if end == ErrEnd::FailAll {
            need_restart = true;
        }

        // No restart when the problems were deemed fatal.
        if st.state == AP_S_FATAL_ERROR {
            need_restart = false;
        }
    }

    // The commands out before the completions run: a completion may start a waiting command
    // (`ahci_issue_pending_commands`) while the port is stopped (bug 460).
    let before = (st.active, st.sactive);

    // A slot is complete once its bit in CI is clear some time after it was set; a poll may
    // look at some slots only.
    let mut ci_masked = !ci_saved & *active_of(st, ncq) & ci_mask;
    while ci_masked != 0 {
        let slot = ci_masked.trailing_zeros() as usize;
        let bit = 1u32 << slot;
        ci_masked &= !bit;

        st.cmd_list.sync(slot * HDR, HDR, DmaSync::POSTWRITE);
        st.cmd_table.sync(slot * TBL, TBL, DmaSync::POSTWRITE);
        st.rfis.sync(0, RFIS, DmaSync::POSTREAD);

        *active_of(st, ncq) &= !bit;

        // The rfis copied into the slot when asked for.
        if st.slots[slot].state == AtaState::Onchip && st.slots[slot].flags & ATA_F_GET_RFIS != 0 {
            st.slots[slot].rfis = st.rfis.read::<AtaFisD2h>(RFIS_D2H);
        }

        processed |= bit;

        ahci_ccb_done(sc, ap, st, slot);
    }

    // What the completions started, its CI bit written with the port stopped when the error
    // path stopped it (bug 460: the C re-issues only `ci_saved` below, and never restarts a
    // port that gave up, so a controller that drops such a write never runs them).
    let kept = (st.active & before.0, st.sactive & before.1);
    let started = (st.active & !kept.0, st.sactive & !kept.1);

    if st.state == AP_S_FATAL_ERROR {
        // A command for a port that gave up fails at once, as `ahci_ata_cmd`'s `failcmd`; its
        // completion may start the next waiting one, which fails in turn.
        loop {
            let (standard, queued) = (st.active & !kept.0, st.sactive & !kept.1);
            let (bits, q) = if queued != 0 {
                (queued, true)
            } else {
                (standard, false)
            };
            if bits == 0 {
                break;
            }
            let slot = bits.trailing_zeros() as usize;
            let bit = 1u32 << slot;
            st.cmd_list.sync(slot * HDR, HDR, DmaSync::POSTWRITE);
            st.cmd_table.sync(slot * TBL, TBL, DmaSync::POSTWRITE);
            *active_of(st, q) &= !bit;
            st.slots[slot].state = AtaState::Error;
            processed |= bit;
            ahci_ccb_done(sc, ap, st, slot);
        }
    }

    if need_restart {
        // The commands the completions above started on a stopped port that the controller
        // did not keep: their CI bits read 0 while ST is still clear (nothing between the
        // completions and here changes ST; AHCI 1.3.1 does not say what a CI write made with
        // ST clear leaves, so a controller may drop it or keep it and run it once ST is set).
        // On a running port, or when kept, the first write counts, and a second could run a
        // finished command again. CI alone decides for a queued command too: it is the bit
        // that makes the controller fetch the command, and a lost one has its SACT bit
        // written again with it (writing 1 to a set SACT bit changes nothing).
        let lost = if started == (0, 0) || ahci_pread(sc, p, AHCI_PREG_CMD) & AHCI_PREG_CMD_ST != 0
        {
            (0, 0)
        } else {
            let ci = ahci_pread(sc, p, AHCI_PREG_CI);
            (started.0 & !ci, started.1 & !ci)
        };

        // Command DMA restarted on the port.
        ahci_default_port_start(sc, p, false);

        // The commands still out enabled again, and those a dropping controller lost
        // (bug 460), as `ahci_ata_cmd_timeout` re-issues every command its reset aborted.
        // Only commands still out: since a fail-all restarts too (bug 462), the CI bit of no
        // command that bug 384's slot checks fail on (a slot past `sc_ncmds`) is not
        // written back.
        let (standard, queued) = if ncq {
            (lost.0, (ci_saved & kept.1) | lost.1)
        } else {
            ((ci_saved & kept.0) | lost.0, lost.1)
        };
        #[cfg(feature = "diagnostic")]
        for (bits, q) in [(standard, false), (queued, true)] {
            let mut tmp = bits;
            while tmp != 0 {
                let slot = tmp.trailing_zeros() as usize;
                tmp &= !(1u32 << slot);
                kassert!(st.slots[slot].state == AtaState::Onchip);
                kassert!((st.slots[slot].flags & ATA_F_NCQ != 0) == q);
            }
        }
        if queued != 0 {
            ahci_pwrite(sc, p, AHCI_PREG_SACT, queued);
            ahci_pwrite(sc, p, AHCI_PREG_CI, queued);
        }
        if standard != 0 {
            ahci_pwrite(sc, p, AHCI_PREG_CI, standard);
        }
    }

    processed
}

/// `ccb->ccb_done(ccb)`.
fn ahci_ccb_done(sc: &Hba, ap: &Port, st: &mut PortState, slot: usize) {
    match st.slots[slot].done {
        CcbDone::Ata => ahci_ata_cmd_done(sc, ap, st, slot),
        CcbDone::Pmp => ahci_pmp_cmd_done(sc, ap.num, st, slot),
        CcbDone::Empty => ahci_empty_done(st, slot),
    }
}

/// `ahci_get_ccb`: a free slot, taken off the free list (`ATA_S_SETUP`).
fn ahci_get_ccb(st: &mut PortState) -> Option<usize> {
    let slot = st.free.first()?;
    kassert!(st.slots[slot].state == AtaState::Put);
    st.free.remove(&mut st.slots, slot);
    st.slots[slot].state = AtaState::Setup;
    Some(slot)
}

/// `ahci_put_ccb`: slot `slot` back on the free list (`ATA_S_PUT`).
fn ahci_put_ccb(sc: &Hba, st: &mut PortState, slot: usize) {
    // `DIAGNOSTIC`'s check, also in the host tests, which count its line.
    #[cfg(any(test, feature = "diagnostic"))]
    {
        let s = st.slots[slot].state;
        if s != AtaState::Complete && s != AtaState::Timeout && s != AtaState::Error {
            printf(format_args!(
                "{}: invalid ata_xfer state {:02x} in ahci_put_ccb, slot {slot}\n",
                devname(sc),
                s as i32
            ));
        }
    }
    #[cfg(not(any(test, feature = "diagnostic")))]
    let _ = sc;
    st.slots[slot].state = AtaState::Put;
    st.free.insert_tail(&mut st.slots, slot);
}

/// `ahci_get_err_ccb`: the error recovery's slot, the commands out set aside (so their
/// completions do not run early).
fn ahci_get_err_ccb(sc: &Hba, p: usize, st: &mut PortState) -> usize {
    // No command may be active on the chip.
    let sact = ahci_pread(sc, p, AHCI_PREG_SACT);
    if sact != 0 {
        printf(format_args!("ahci_get_err_ccb but SACT {sact:08x} != 0?\n"));
    }
    kassert!(ahci_pread(sc, p, AHCI_PREG_CI) == 0);
    kassert!(!st.err_busy);
    st.err_busy = true;

    // The outstanding commands' state saved, then none pretended out.
    st.err_saved_active = st.active;
    st.err_saved_active_cnt = st.active_cnt;
    st.err_saved_sactive = st.sactive;
    st.active = 0;
    st.active_cnt = 0;
    st.sactive = 0;

    // The slot atascsi was told to leave (aaa_ncmds is one less).
    let slot = sc.ncmds - 1;
    let s = &mut st.slots[slot];
    s.flags = 0;
    s.state = AtaState::Setup;
    s.done = CcbDone::Empty;
    slot
}

/// `ahci_put_err_ccb`: the error slot given back, the commands out restored.
fn ahci_put_err_ccb(sc: &Hba, p: usize, st: &mut PortState, slot: usize) {
    kassert!(st.err_busy);

    // No command may be active on the chip.
    let sact = ahci_pread(sc, p, AHCI_PREG_SACT);
    if sact != 0 {
        printf(format_args!("ahci_put_err_ccb but SACT {sact:08x} != 0?\n"));
    }
    kassert!(ahci_pread(sc, p, AHCI_PREG_CI) == 0);
    kassert!(slot == sc.ncmds - 1);

    // The outstanding commands' state restored.
    st.sactive = st.err_saved_sactive;
    st.active_cnt = st.err_saved_active_cnt;
    st.active = st.err_saved_active;
    st.err_busy = false;
}

/// `ahci_port_read_ncq_error`: READ LOG EXT of page 10h on the error slot (the port idled
/// already); the errored slot, its D2H FIS kept. `ESRCH` when the page says the error was
/// not an NCQ one; `EINVAL` when its tag is past `sc_ncmds` (bug 385).
fn ahci_port_read_ncq_error(
    sc: &Hba,
    ap: &Port,
    st: &mut PortState,
    pmp_port: u8,
) -> Result<usize, Errno> {
    let name = devname(sc);
    let p = ap.num;
    let oldstate = st.state;
    st.state = AP_S_ERROR_RECOVERY;

    // The command register saved.
    let cmd = ahci_pread(sc, p, AHCI_PREG_CMD) & !AHCI_PREG_CMD_ICC;

    // The port, idled already, started.
    kassert!(cmd & AHCI_PREG_CMD_CR == 0);
    ahci_default_port_start(sc, p, false);

    // The error slot readied for READ LOG EXT, page 10h, 1 sector.
    let slot = ahci_get_err_ccb(sc, p, st);
    st.slots[slot].flags = ATA_F_NOWAIT | ATA_F_READ | ATA_F_POLL;
    st.slots[slot].datalen = AHCI_ERR_SCRATCH;

    st.cmd_table.zero(slot * TBL, TBL);
    let fis = AtaFisH2d {
        r#type: ATA_FIS_TYPE_H2D,
        flags: ATA_H2D_FLAGS_CMD | pmp_port,
        command: ATA_C_READ_LOG_EXT,
        // The queued error log page (10h).
        lba_low: 0x10,
        // Sectors: 1.
        sector_count: 1,
        ..AtaFisH2d::default()
    };
    st.cmd_table.write(slot * TBL, fis);
    let flags = CFL_5 | (u16::from(pmp_port) << AHCI_CMD_LIST_FLAG_PMP_SHIFT);
    st.cmd_list.write::<u16>(slot * HDR, flags.to_le());

    let rc = 'err: {
        if ahci_load_prdt(sc, st, slot, Load::Scratch).is_err() {
            // The caller must abort every command.
            break 'err Err(Errno::ENOMEM);
        }
        st.slots[slot].state = AtaState::Pending;
        if ahci_poll(sc, ap, st, slot, 1000, None).is_err()
            || st.slots[slot].state == AtaState::Error
        {
            break 'err Err(Errno::EIO);
        }
        Ok(())
    };

    // A failed command aborted by stopping command DMA.
    if rc.is_err() && st.active & (1u32 << slot) != 0 {
        printf(format_args!(
            "{name}: log page read failed, slot {slot} was still active.\n"
        ));
        let _ = ahci_port_stop(sc, p, false);
    }

    // The error slot done with.
    ahci_unload_prdt(st, slot);
    ahci_put_err_ccb(sc, p, st, slot);

    // The failed register set and tag taken from the scratch page.
    let found = rc.and_then(|()| {
        let log = st.err_scratch.read::<AtaFisD2h>(0);
        if log.r#type & ATA_LOG_10H_TYPE_NOTQUEUED != 0 {
            // Not an NCQ error?
            printf(format_args!(
                "{name}: read NCQ error page, but not an NCQ error?\n"
            ));
            return Err(Errno::ESRCH);
        }
        let err_slot = usize::from(log.r#type & ATA_LOG_10H_TYPE_TAG_MASK);
        if err_slot >= sc.ncmds {
            return Err(Errno::EINVAL);
        }
        // The log record kept as a D2H register FIS.
        st.slots[err_slot].rfis = AtaFisD2h {
            r#type: ATA_FIS_TYPE_D2H,
            flags: 0,
            ..log
        };
        Ok(err_slot)
    });

    // The command register restored.
    ahci_pwrite(sc, p, AHCI_PREG_CMD, cmd);
    st.state = oldstate;

    found
}

/// `ahci_read`: a global register, after a read barrier.
pub(super) fn ahci_read(sc: &Hba, r: usize) -> u32 {
    barrier();
    sc.regs.read(r)
}

/// `ahci_write`: a global register, then a write barrier.
fn ahci_write(sc: &Hba, r: usize, v: u32) {
    sc.regs.write(r, v);
    barrier();
}

/// `ahci_wait_ne`: up to a second for `r & mask` to differ from `target`.
fn ahci_wait_ne(sc: &Hba, r: usize, mask: u32, target: u32) -> Result<(), Errno> {
    for _ in 0..1000 {
        if ahci_read(sc, r) & mask != target {
            return Ok(());
        }
        delay(1000);
    }
    Err(Errno::EIO)
}

/// `ahci_pread`: a register of port `p`'s window.
pub(super) fn ahci_pread(sc: &Hba, p: usize, r: usize) -> u32 {
    ahci_read(sc, ahci_port_region(p) + r)
}

/// `ahci_pwrite`: a register of port `p`'s window.
pub(super) fn ahci_pwrite(sc: &Hba, p: usize, r: usize, v: u32) {
    ahci_write(sc, ahci_port_region(p) + r, v);
}

/// `ahci_pwait_eq`: up to `n` seconds for `r & mask` of port `p` to be `target`.
fn ahci_pwait_eq(
    sc: &Hba,
    p: usize,
    r: usize,
    mask: u32,
    target: u32,
    n: u32,
) -> Result<(), Errno> {
    for _ in 0..n * 1000 {
        if ahci_pread(sc, p, r) & mask == target {
            return Ok(());
        }
        delay(1000);
    }
    Err(Errno::EIO)
}

/// `ahci_pwait_clr`: every bit of `b` waited for to clear.
pub(super) fn ahci_pwait_clr(sc: &Hba, p: usize, r: usize, b: u32, n: u32) -> Result<(), Errno> {
    ahci_pwait_eq(sc, p, r, b, 0, n)
}

/// The port cell of `port`, read: what every atascsi method starts from.
fn ahci_port_cell(sc: &Ahci, port: usize) -> Option<&ReadMostly<Option<MArc<Port>>>> {
    sc.ports.get(port)
}

impl AtaHost for AhciHost {
    /// `ahci_ata_probe`: the port's signature, or the port multiplier port's probe.
    fn ata_probe(&self, port: usize, lun: usize) -> AtaPortType {
        let sc = &*self.0;
        let Some(cell) = ahci_port_cell(sc, port) else {
            return AtaPortType::None;
        };
        let g = cell.read();
        let Some(ap) = g.as_ref() else {
            return AtaPortType::None;
        };
        if lun != 0 {
            let pmp_port = i32::try_from(lun - 1).unwrap_or(i32::MAX);
            ahci_port_run(&sc.hba, ap, |hba, ap, st| {
                if pmp_port >= st.pmp_ports {
                    AtaPortType::None
                } else {
                    ahci_pmp_port_probe(hba, ap, st, pmp_port)
                }
            })
        } else {
            ahci_port_signature(&sc.hba, port)
        }
    }

    /// `ahci_ata_free`: nothing.
    fn ata_free(&self, _port: usize, _lun: usize) {}

    /// `ahci_ata_get_xfer`.
    fn ata_get_xfer(&self, port: usize) -> Option<u8> {
        let g = ahci_port_cell(&self.0, port)?.read();
        let ap = g.as_ref()?;
        let slot = ahci_get_ccb(&mut ap.st.lock())?;
        u8::try_from(slot).ok()
    }

    /// `ahci_ata_put_xfer`, after `atascsi_io_put`'s `xa->state = ATA_S_COMPLETE`: the slot
    /// is marked complete first, so a command atascsi answered itself (never issued, still
    /// `Setup`) or a tag the NCQ log's drop loop gives back passes `ahci_put_ccb`'s check.
    fn ata_put_xfer(&self, port: usize, tag: u8) {
        let Some(cell) = ahci_port_cell(&self.0, port) else {
            return;
        };
        if let Some(ap) = cell.read().as_ref() {
            let mut st = ap.st.lock();
            let slot = usize::from(tag);
            st.slots[slot].state = AtaState::Complete;
            ahci_put_ccb(&self.0.hba, &mut st, slot);
        }
    }

    /// `ahci_ata_cmd`.
    fn ata_cmd(&self, xa: &mut Option<AtaXfer>) {
        ahci_ata_cmd(&self.0, xa);
    }
}

/// `ahci_ata_cmd`: `cmd` issued on its slot, which takes it; polled to its end with `ATA_F_POLL`. A
/// port in the fatal state, or data that cannot be loaded, fails it at once (`failcmd`). A command
/// that is over when this returns is back in `cmd`.
fn ahci_ata_cmd(sc: &Ahci, cmd: &mut Option<AtaXfer>) {
    let Some(xa) = cmd else {
        return;
    };
    let Some(cell) = ahci_port_cell(sc, xa.port) else {
        xa.state = AtaState::Error;
        return;
    };
    let g = cell.read();
    let Some(ap) = g.as_ref() else {
        xa.state = AtaState::Error;
        return;
    };
    ahci_port_run(&sc.hba, ap, |hba, ap, st| {
        ahci_ata_cmd_locked(hba, ap, st, cmd);
    });
}

/// [`ahci_ata_cmd`] under the port's lock.
fn ahci_ata_cmd_locked(sc: &Hba, ap: &Port, st: &mut PortState, cmd: &mut Option<AtaXfer>) {
    let Some(xa) = cmd else {
        return;
    };
    let slot = usize::from(xa.tag);

    if st.state == AP_S_FATAL_ERROR {
        // failcmd.
        st.slots[slot].state = AtaState::Error;
        xa.state = AtaState::Error;
        return;
    }

    let mut flags = CFL_5 | (u16::from(xa.pmp_port) << AHCI_CMD_LIST_FLAG_PMP_SHIFT);
    if xa.flags & ATA_F_WRITE != 0 {
        flags |= AHCI_CMD_LIST_FLAG_W;
    }
    if xa.flags & ATA_F_PACKET != 0 {
        flags |= AHCI_CMD_LIST_FLAG_A;
    }
    st.cmd_list.write::<u16>(slot * HDR, flags.to_le());

    // The FIS (and the ATAPI command) into the slot's table (atascsi wrote them there).
    st.cmd_table.write(slot * TBL, xa.fis);
    if xa.flags & ATA_F_PACKET != 0 {
        st.cmd_table.write(slot * TBL + TBL_ACMD, xa.packetcmd);
    }

    let src = match xa.data {
        AtaData::None => Load::None,
        AtaData::Xs => Load::Map,
        AtaData::Owned(_) => Load::Owned,
    };
    let poll = xa.flags & ATA_F_POLL != 0;
    let timeout = xa.timeout;
    {
        let s = &mut st.slots[slot];
        s.flags = xa.flags;
        s.pmp_port = xa.pmp_port;
        s.datalen = xa.datalen;
        s.rfis = AtaFisD2h::default();
        s.done = CcbDone::Ata;
        s.xa = None;
        core::mem::swap(&mut s.xa, cmd);
    }

    if ahci_load_prdt(sc, st, slot, src).is_err() {
        // failcmd.
        st.slots[slot].state = AtaState::Error;
        return ahci_take_xa(st, slot, cmd);
    }

    st.slots[slot].state = AtaState::Pending;
    if poll {
        let timeout = i32::try_from(timeout).unwrap_or(i32::MAX);
        let _ = ahci_poll(sc, ap, st, slot, timeout, Some(PollTimeout::AtaCmd));
        // The transfer is atascsi's again whatever its state (the C's `ata_polled` reads
        // it in place): a slot the poll left unfinished is unloaded first.
        st.done &= !(1u32 << slot);
        ahci_unload_prdt(st, slot);
        ahci_take_xa(st, slot, cmd);
    } else {
        let _ = ap.tmo[slot].as_pin().add_msec(u64::from(timeout));
        ahci_start(sc, ap.num, st, slot);
    }
}

/// `ahci_ata_cmd_done`: the timeout deleted, the next commands started, the data unloaded,
/// the transfer owed to atascsi unless it timed out (the timeout gives it back itself).
fn ahci_ata_cmd_done(sc: &Hba, ap: &Port, st: &mut PortState, slot: usize) {
    let _ = ap.tmo[slot].del();

    let s = st.slots[slot].state;
    if s == AtaState::Onchip || s == AtaState::Error {
        let ncq = st.slots[slot].flags & ATA_F_NCQ != 0;
        ahci_issue_pending_commands(sc, ap.num, st, ncq);
    }

    ahci_unload_prdt(st, slot);

    match st.slots[slot].state {
        AtaState::Onchip => st.slots[slot].state = AtaState::Complete,
        AtaState::Error | AtaState::Timeout => {}
        #[cfg(feature = "diagnostic")]
        s => printf(format_args!(
            "{}: invalid ata_xfer state {:02x} in ahci_ata_cmd_done, slot {slot}\n",
            devname(sc),
            s as i32
        )),
        #[cfg(not(feature = "diagnostic"))]
        _ => {}
    }

    if st.slots[slot].state != AtaState::Timeout {
        st.done |= 1u32 << slot;
    }
}

/// A slot's timeout (`ahci_ata_cmd_timeout` from the timeout wheel): its argument is the
/// [`SlotArg`] the attach set.
fn ahci_ata_cmd_timeout_fn(arg: &AnyArc) {
    let Some(a) = arg.downcast_ref::<SlotArg>() else {
        kpanic(format_args!("ahci_ata_cmd_timeout: not ahci's slot"));
    };
    let sc = &*a.sc;
    let Some(cell) = ahci_port_cell(sc, a.port) else {
        return;
    };
    if let Some(ap) = cell.read().as_ref() {
        ahci_port_run(&sc.hba, ap, |hba, ap, st| {
            ahci_ata_cmd_timeout(hba, ap, st, a.slot);
        });
    }
}

/// `ahci_ata_cmd_timeout`: a command of slot `slot` that timed out completed with a timeout
/// error, the port reset when it had reached the chip, the other commands restarted.
fn ahci_ata_cmd_timeout(sc: &Hba, ap: &Port, st: &mut PortState, slot: usize) {
    let p = ap.num;
    let bit = 1u32 << slot;
    let ncq = st.slots[slot].flags & ATA_F_NCQ != 0;

    let started = if st.slots[slot].state == AtaState::Pending {
        // Timed out before it reached the chip.
        st.pending.remove(&mut st.slots, slot);
        false
    } else if st.slots[slot].state == AtaState::Onchip && ahci_port_intr(sc, ap, st, bit) != 0 {
        // A last poll of the port completed it.
        return;
    } else if st.slots[slot].state != AtaState::Onchip {
        // Handled already.
        return;
    } else if ahci_pread(sc, p, if ncq { AHCI_PREG_SACT } else { AHCI_PREG_CI }) & bit == 0
        && *active_of(st, ncq) & bit != 0
    {
        // Completed, but the interrupt handler did not see it.
        *active_of(st, ncq) &= !bit;
        ahci_ccb_done(sc, ap, st, slot);
        return;
    } else {
        true
    };

    // The slot completed with a timeout error: neither the pending commands nor atascsi's
    // completion run from here.
    st.slots[slot].state = AtaState::Timeout;
    *active_of(st, ncq) &= !bit;
    ahci_ccb_done(sc, ap, st, slot);

    // The port reset to abort the command.
    if started {
        if ahci_port_softreset(sc, ap, st).is_err()
            && ahci_port_portreset(sc, ap, st, false).is_err()
        {
            printf(format_args!(
                "{}: failed to reset port during timeout handling, disabling it\n",
                devname(sc)
            ));
            st.state = AP_S_FATAL_ERROR;
        }

        // The other commands the reset aborted restarted.
        let a = *active_of(st, ncq);
        if a != 0 {
            if ncq {
                ahci_pwrite(sc, p, AHCI_PREG_SACT, a);
            }
            ahci_pwrite(sc, p, AHCI_PREG_CI, a);
        }
    }

    // The pending commands issued.
    if started {
        ahci_issue_pending_commands(sc, p, st, ncq);
    } else if st.active == 0 {
        ahci_issue_pending_ncq_commands(sc, p, st);
    }

    // The timed out transfer owed to atascsi (it may issue new I/O).
    st.done |= bit;
}

/// `ahci_empty_done`.
fn ahci_empty_done(st: &mut PortState, slot: usize) {
    if st.slots[slot].state != AtaState::Error {
        st.slots[slot].state = AtaState::Complete;
    }
}

/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // Host tests of ahci(4): LZ's three (the revisions and signatures, the PRDT entries, the
    // port multiplier's register FIS), then the driver over a scripted controller
    // (`FakeHba`): the attach and its messages, an unsupported revision, a port without a
    // device, polled commands and their FIS, a task file error, the start rules (two
    // standard commands at a time, NCQ apart), completions by CI and by SActive given back
    // after the lock in batches, the timeouts (pending, on the chip, already done), the
    // slots past `sc_ncmds` (bugs 384, 385), the recovery of an error on a port multiplier
    // port (bugs 387, 388, 459) and the detach.

    use core::cell::RefCell;
    use std::sync::MutexGuard;
    use std::vec::Vec;
    use std::{assert, assert_eq};

    use super::*;
    use crate::dev::ata::atascsi_host::{ATA_PORT_T_ATAPI, ATA_PORT_T_DISK, ATA_PORT_T_PM};
    use crate::dev::autoconf::config_rootfound;
    use crate::dev::bus_dma::FakeDmaTag;
    use crate::dev::device::{Aux, Bus, DV_DULL, Devclass, Driver, Match, Typed, UnitTable};
    use crate::dev::ic::ahcireg::AHCI_PREG_IS_SDBS;
    use crate::dev::ic::ahcivar::{FAKE_SSTS_UP, FakeHba, FakeMode};
    use crate::testutil;

    std::thread_local! {
        /// The transfers `ata_complete` was given on this thread.
        pub(super) static DONE: RefCell<Vec<AtaXfer>> = const { RefCell::new(Vec::new()) };
    }

    /// The transfers given back since the last call.
    fn done() -> Vec<AtaXfer> {
        DONE.with(|d| core::mem::take(&mut *d.borrow_mut()))
    }

    #[test]
    fn revisions_and_signatures() {
        // QEMU's ich9-ahci reports AHCI 1.0.
        assert_eq!(ahci_revision(0x0001_0000), Some("1.0"));
        assert_eq!(ahci_revision(0x0000_0905), Some("0.95"));
        assert_eq!(ahci_revision(0x0001_0301), Some("1.3.1"));
        assert_eq!(ahci_revision(0x0002_0000), None);
        assert_eq!(ahci_signature_type(0x0000_0101), ATA_PORT_T_DISK);
        assert_eq!(ahci_signature_type(0xeb14_0101), ATA_PORT_T_ATAPI);
        assert_eq!(ahci_signature_type(0x9669_0101), ATA_PORT_T_PM);
        // Only the high half counts.
        assert_eq!(ahci_signature_type(0xeb14_0000), ATA_PORT_T_ATAPI);
    }

    #[test]
    fn prdt_entries() {
        let prd = ahci_load_prdt_seg(0x1234_5000, 4096, 0);
        assert_eq!(u64::from_le(prd.dba), 0x1234_5000);
        assert_eq!(u32::from_le(prd.flags), 4095);
        let prd = ahci_load_prdt_seg(0x8000, 512, AHCI_PRDT_FLAG_INTR);
        assert_eq!(u32::from_le(prd.flags), 0x8000_01ff);
    }

    /// The test root's bus: no arguments.
    struct RootBus;

    impl Bus for RootBus {
        type Args = ();
        const MISS: &'static str = "not ahci's tests' root";
    }

    /// The root the tests attach the core to: `ahci0`.
    struct RootDriver;

    static ROOT_UNITS: UnitTable = UnitTable::new();
    static ROOT: Typed<RootDriver> = Typed::NEW;

    impl Driver for RootDriver {
        const NAME: &'static [u8] = b"ahci";
        const CLASS: Devclass = DV_DULL;
        type Bus = RootBus;
        type Softc = ();
        fn units() -> &'static UnitTable {
            &ROOT_UNITS
        }
        fn softc(_id: &crate::dev::device::Ident<'_>) {}
        fn probe(_parent: Option<&DevRef>, _m: &Match, _args: &()) -> i32 {
            1
        }
        fn attach(_parent: Option<&DevRef>, _dev: &DevRef, _sc: &(), _args: &()) {}
    }

    /// Eight command slots, staggered spin-up, NCQ.
    const CAP8: u32 = (7 << 8) | AHCI_REG_CAP_SNCQ;

    /// Sixteen command slots, NCQ.
    const CAP16: u32 = (15 << 8) | AHCI_REG_CAP_SNCQ;

    /// A machine with `ahci0` at its root, the memory lock held.
    struct Machine {
        hba: &'static FakeHba,
        dev: DevRef,
        core: &'static OnceStatic<MArc<Ahci>>,
        _mem: MutexGuard<'static, ()>,
    }

    impl Machine {
        /// The core the attach published.
        fn core(&self) -> &MArc<Ahci> {
            self.core.get().expect("a core")
        }

        /// Port `p`.
        fn port(&self, p: usize) -> MArc<Port> {
            self.core().ports[p]
                .read()
                .as_ref()
                .expect("a port")
                .clone()
        }

        /// atascsi's view of the controller.
        fn host(&self) -> AhciHost {
            AhciHost(self.core().clone())
        }

        /// A transfer on port 0 of a slot atascsi took, with `flags` and `timeout` ms.
        fn xfer(&self, flags: u32, timeout: u32) -> AtaXfer {
            let tag = self.host().ata_get_xfer(0).expect("a free slot");
            let mut xa = AtaXfer::polled(0, 0, tag);
            xa.flags = flags;
            xa.timeout = timeout;
            xa.fis.command = 0xec;
            xa
        }

        /// The `CI` writes of port `p` since `from`.
        fn issued(&self, p: usize, from: usize) -> Vec<u32> {
            self.hba.ctl().ports[p].issued[from..].to_vec()
        }

        /// The commands left on port `p`'s chip finished, as the controller says it.
        fn finish(&self, p: usize, ncq: bool) {
            let mut c = self.hba.ctl();
            let w = &mut c.ports[p].r;
            if ncq {
                w[AHCI_PREG_SACT / 4] = 0;
                w[AHCI_PREG_IS / 4] |= AHCI_PREG_IS_SDBS;
            } else {
                w[AHCI_PREG_CI / 4] = 0;
                w[AHCI_PREG_IS / 4] |= AHCI_PREG_IS_DHRS;
            }
            c.glob[AHCI_REG_IS / 4] |= 1 << p;
        }
    }

    /// The machine before the attach: a controller of `cap` and implemented ports `pi`.
    fn machine(cap: u32, pi: u32) -> Machine {
        let mem = crate::dev::autoconf::tests::setup_root(&ROOT);
        let _ = done();
        let Some(dev) = config_rootfound(b"ahci", &Aux::Typed(&())) else {
            panic!("ahci0");
        };
        let core: &'static OnceStatic<MArc<Ahci>> = Box::leak(Box::new(OnceStatic::new()));
        Machine {
            hba: FakeHba::make(cap, pi),
            dev,
            core,
            _mem: mem,
        }
    }

    /// `ahci_attach` on `m` with the front's `flags`.
    fn attach_on(m: &Machine, flags: i32) -> Result<(), Regs> {
        let dmat: DmaRef = Box::leak(Box::new(FakeDmaTag::make()));
        ahci_attach(&m.dev, m.core, Regs::Fake(m.hba), dmat, flags)
    }

    /// An attached controller of `cap` with a disk on port 0.
    fn attached(cap: u32, flags: i32) -> Machine {
        let m = machine(cap, 1);
        assert!(attach_on(&m, flags).is_ok());
        m
    }

    /// A transfer that came back at once.
    fn over(host: &AhciHost, xa: AtaXfer) -> AtaXfer {
        let mut cmd = Some(xa);
        host.ata_cmd(&mut cmd);
        cmd.expect("queued")
    }

    /// `xa` issued, and the controller's now.
    fn queued(host: &AhciHost, xa: AtaXfer) {
        let mut cmd = Some(xa);
        host.ata_cmd(&mut cmd);
        assert!(cmd.is_none(), "over already");
    }

    #[test]
    fn attach_prints_and_enables() {
        let m = machine(CAP8, 1);
        let rev = testutil::printf_count_here(" AHCI 1.0\n");
        let speed = testutil::printf_count_here("ahci0: port 0: 1.5Gb/s\n");
        assert!(attach_on(&m, 0).is_ok());
        assert_eq!(testutil::printf_count_here(" AHCI 1.0\n"), rev + 1);
        assert_eq!(
            testutil::printf_count_here("ahci0: port 0: 1.5Gb/s\n"),
            speed + 1
        );
        let c = m.hba.ctl();
        assert_eq!(c.glob[AHCI_REG_GHC / 4], AHCI_REG_GHC_AE | AHCI_REG_GHC_IE);
        // CAP kept but for the bits the attach restores (staggered spin-up set).
        assert_eq!(c.glob[AHCI_REG_CAP / 4], CAP8 | AHCI_REG_CAP_SSS);
        let cmd = c.ports[0].r[AHCI_PREG_CMD / 4];
        assert_eq!(cmd & AHCI_PREG_CMD_ST, AHCI_PREG_CMD_ST);
        assert_eq!(cmd & AHCI_PREG_CMD_FRE, AHCI_PREG_CMD_FRE);
        assert!(c.ports[0].r[AHCI_PREG_IE / 4] & AHCI_PREG_IE_DHRE != 0);
        drop(c);
        assert_eq!(m.core().hba.ncmds, 8);
        assert!(m.core().ports[1].read().is_none());
        // The error slot is not atascsi's: seven to hand out.
        let host = m.host();
        let tags: Vec<u8> = (0..8).map_while(|_| host.ata_get_xfer(0)).collect();
        assert_eq!(tags, [0, 1, 2, 3, 4, 5, 6]);
        assert_eq!(host.ata_probe(0, 0), ATA_PORT_T_DISK);
        assert_eq!(host.ata_probe(1, 0), AtaPortType::None);
        // No port multiplier: its ports are not there.
        assert_eq!(host.ata_probe(0, 1), AtaPortType::None);
    }

    #[test]
    fn attach_refuses_an_unsupported_revision() {
        let m = machine(CAP8, 1);
        m.hba.ctl().glob[AHCI_REG_VS / 4] = 0x0002_0000;
        let n = testutil::printf_count_here(" unsupported AHCI revision 0x00020000\n");
        assert!(attach_on(&m, 0).is_err());
        assert_eq!(
            testutil::printf_count_here(" unsupported AHCI revision 0x00020000\n"),
            n + 1
        );
        assert_eq!(m.hba.ctl().glob[AHCI_REG_GHC / 4], 0);
        assert!(m.core.get().is_none());
    }

    #[test]
    fn attach_frees_a_port_without_device() {
        let m = machine(CAP8, 0b11);
        {
            let mut c = m.hba.ctl();
            c.ports[1].present = false;
            c.ports[1].r[AHCI_PREG_SSTS / 4] = 0;
        }
        assert!(attach_on(&m, 0).is_ok());
        assert!(m.core().ports[0].read().is_some());
        assert!(m.core().ports[1].read().is_none());
        // The port freed was disabled.
        assert_eq!(m.hba.ctl().ports[1].r[AHCI_PREG_CMD / 4], 0);
        assert_eq!(m.hba.ctl().ports[0].r[AHCI_PREG_SSTS / 4], FAKE_SSTS_UP);
    }

    #[test]
    fn polled_command_completes_with_its_fis() {
        let m = attached(CAP8, 0);
        let from = m.issued(0, 0).len();
        let xa = m.xfer(ATA_F_POLL | ATA_F_WRITE, 100);
        let tag = xa.tag;
        let xa = over(&m.host(), xa);
        assert_eq!(xa.state, AtaState::Complete);
        assert_eq!(m.issued(0, from), [1u32 << tag]);
        {
            let ap = m.port(0);
            let st = ap.st.lock();
            let slot = usize::from(tag);
            let fis = st.cmd_table.read::<AtaFisH2d>(slot * TBL);
            assert_eq!((fis.r#type, fis.command), (ATA_FIS_TYPE_H2D, 0xec));
            let flags = u16::from_le(st.cmd_list.read::<u16>(slot * HDR));
            assert_eq!(flags, CFL_5 | AHCI_CMD_LIST_FLAG_W);
            assert_eq!(st.active, 0);
            assert_eq!(st.slots[slot].state, AtaState::Complete);
        }
        m.host().ata_put_xfer(0, tag);
        assert!(done().is_empty());
    }

    #[test]
    fn a_command_for_a_port_that_gave_up_stays_in_its_place() {
        // The command never reaches the slot: it is its maker's still, as an error, and nobody
        // completes it a second time.
        for flags in [ATA_F_READ, ATA_F_READ | ATA_F_POLL] {
            let m = attached(CAP8, 0);
            let xa = m.xfer(flags, 100);
            let slot = usize::from(xa.tag);
            m.port(0).st.lock().state = AP_S_FATAL_ERROR;
            let from = m.issued(0, 0).len();
            let xa = over(&m.host(), xa);
            assert_eq!((usize::from(xa.tag), xa.state), (slot, AtaState::Error));
            assert_eq!(m.issued(0, from), [0u32; 0], "{flags:#x}");
            let ap = m.port(0);
            let st = ap.st.lock();
            assert!(st.slots[slot].xa.is_none());
            assert_eq!(st.slots[slot].state, AtaState::Error);
            assert_eq!((st.active, st.active_cnt), (0, 0));
            assert!(st.pending.is_empty());
            drop(st);
            assert!(done().is_empty());
        }
    }

    #[test]
    fn a_command_whose_data_cannot_be_loaded_comes_back_once() {
        // The slot has the command by then, and gives it back to its place.
        let m = attached(CAP8, 0);
        let failed = "ahci0: error 22 loading dmamap\n";
        let n = testutil::printf_count_here(failed);
        let mut xa = m.xfer(ATA_F_READ, 100);
        // A transfer's data without the transfer.
        xa.data = AtaData::Xs;
        xa.datalen = 512;
        let slot = usize::from(xa.tag);
        let from = m.issued(0, 0).len();
        let xa = over(&m.host(), xa);
        assert_eq!(testutil::printf_count_here(failed), n + 1);
        assert_eq!((usize::from(xa.tag), xa.state), (slot, AtaState::Error));
        assert!(matches!(xa.data, AtaData::Xs) && xa.xs.is_none());
        assert_eq!(m.issued(0, from), [0u32; 0]);
        {
            let ap = m.port(0);
            let st = ap.st.lock();
            assert!(st.slots[slot].xa.is_none());
            assert_eq!(st.slots[slot].state, AtaState::Error);
            assert_eq!((st.active, st.active_cnt), (0, 0));
            assert!(st.pending.is_empty());
        }
        assert!(done().is_empty());
        // The slot is good for the next one.
        m.host().ata_put_xfer(0, slot as u8);
        let xa = over(&m.host(), m.xfer(ATA_F_POLL, 100));
        assert_eq!(xa.state, AtaState::Complete);
    }

    #[test]
    fn a_slot_put_back_unissued_is_complete() {
        // atascsi answers INQUIRY, READ CAPACITY, TUR, ... itself and puts the slot back
        // still in Setup (`atascsi_io_put` marks it complete first in the C).
        let m = attached(CAP8, 0);
        let invalid = testutil::printf_count_here("invalid ata_xfer state");
        let tag = m.host().ata_get_xfer(0).expect("a free slot");
        let slot = usize::from(tag);
        assert_eq!(m.port(0).st.lock().slots[slot].state, AtaState::Setup);
        m.host().ata_put_xfer(0, tag);
        let ap = m.port(0);
        let st = ap.st.lock();
        assert_eq!(st.slots[slot].state, AtaState::Put);
        assert_eq!(st.free.last(), Some(slot));
        assert_eq!(
            testutil::printf_count_here("invalid ata_xfer state"),
            invalid
        );
    }

    #[test]
    fn task_file_error_fails_the_command_only() {
        let m = attached(CAP8, 0);
        let xa = m.xfer(ATA_F_POLL, 100);
        m.hba.ctl().ports[0].mode = FakeMode::Tfes(u32::from(xa.tag));
        let xa = over(&m.host(), xa);
        assert_eq!(xa.state, AtaState::Error);
        let ap = m.port(0);
        let st = ap.st.lock();
        assert_eq!(st.state, AP_S_NORMAL);
        // The port restarted.
        assert!(m.hba.ctl().ports[0].r[AHCI_PREG_CMD / 4] & AHCI_PREG_CMD_ST != 0);
    }

    /// Queued commands on port 0 with the ATA `flags` given, for port multiplier port 1 with
    /// `pmp` (slot 1, which the port multiplier's own commands need, left free), left on the
    /// chip as `ahci_start` lets them (two standard commands at a time, NCQ only with none
    /// out), the others waiting; then the first failed by the controller with the device
    /// busy (`TFD.BSY`), as [`busy_error`] hands it to `ahci_port_intr`. With `fallback`, `CMD.CCS` names a
    /// free slot and the failed command's CI bit is clear (the controller reported neither).
    /// The commands issued from then on, counted from that moment, that the controller
    /// leaves on the chip are `hang`; the port multiplier's register reads answer `ssts`
    /// (the received D2H FIS's count, which the scripted controller never writes). The
    /// slots, in that order.
    fn busy_setup(
        m: &Machine,
        pmp: bool,
        hang: &[usize],
        ssts: u8,
        flags: &[u32],
        fallback: bool,
    ) -> Vec<usize> {
        let ap = m.port(0);
        {
            let mut st = ap.st.lock();
            st.pmp_ports = if pmp { 2 } else { 0 };
            st.rfis.write::<u8>(RFIS_D2H + 12, ssts);
        }
        m.hba.ctl().ports[0].mode = FakeMode::Hang;
        let mut tags = Vec::new();
        let mut spare = Vec::new();
        while tags.len() < flags.len() {
            let tag = m.host().ata_get_xfer(0).expect("a free slot");
            if tag == 1 {
                spare.push(tag)
            } else {
                tags.push(tag)
            }
        }
        for tag in spare {
            m.host().ata_put_xfer(0, tag);
        }
        for (&tag, &f) in tags.iter().zip(flags) {
            let mut xa = AtaXfer::polled(0, u8::from(pmp), tag);
            xa.flags = f;
            xa.timeout = 1000;
            xa.fis.command = 0xec;
            queued(&m.host(), xa);
        }
        {
            let mut c = m.hba.ctl();
            let base = c.ports[0].issued.len();
            let fp = &mut c.ports[0];
            fp.mode = FakeMode::Complete;
            fp.hang = hang.iter().map(|i| base + i).collect();
            let w = &mut fp.r;
            w[AHCI_PREG_IS / 4] |= AHCI_PREG_IS_TFES;
            w[AHCI_PREG_TFD / 4] = AHCI_PREG_TFD_STS_BSY | 0x50;
            let mut ccs = u32::from(tags[0]);
            if fallback {
                let free = (2u8..7).find(|s| !tags.contains(s)).expect("a free slot");
                ccs = u32::from(free);
                w[AHCI_PREG_CI / 4] &= !(1u32 << tags[0]);
            }
            w[AHCI_PREG_CMD / 4] = (w[AHCI_PREG_CMD / 4] & !0x1f00) | (ccs << 8);
            c.glob[AHCI_REG_IS / 4] |= 1;
        }
        tags.iter().map(|&t| usize::from(t)).collect()
    }

    /// [`busy_setup`], then the port's interrupt with every slot looked at.
    fn busy_error(
        m: &Machine,
        pmp: bool,
        hang: &[usize],
        ssts: u8,
        flags: &[u32],
        fallback: bool,
    ) -> Vec<usize> {
        let slots = busy_setup(m, pmp, hang, ssts, flags, fallback);
        let ap = m.port(0);
        ahci_port_run(&m.core().hba, &ap, |hba, ap, st| {
            ahci_port_intr(hba, ap, st, AHCI_PREG_CI_ALL_SLOTS)
        });
        slots
    }

    /// The transfers given back since the last look, as (slot, state), in slot order.
    fn done_states() -> Vec<(usize, AtaState)> {
        let mut d: Vec<_> = done()
            .iter()
            .map(|xa| (usize::from(xa.tag), xa.state))
            .collect();
        d.sort_by_key(|e| e.0);
        d
    }

    #[test]
    fn pmp_port_error_sets_the_commands_out_aside_while_it_resets() {
        // Bug 387: the C prints "unable to softreset" and port-resets the port multiplier
        // port when its soft reset succeeded. Each of the soft reset's three tries issues
        // four commands on slot 1 (the PHY status read and write, the SError write, the SRST
        // FIS), the fourth being the reset; the port reset that follows a failed one finds a
        // device when the register reads answer SStatus DET 3, and the port unplugged (it
        // gives up) when they answer 0.
        // Bug 459: the C runs those commands with the errored command and the other one
        // still counted out, so the reset's first poll completes both as successes.
        let unable = "ahci0: unable to softreset port 1\n";
        let giving_up = "ahci0: failed to port  reset 1, giving up on it\n";
        let soft_fails: &[usize] = &[3, 7, 11];
        let dev = AHCI_PREG_SSTS_DET_DEV as u8;
        // (the commands left on the chip, SStatus, the soft reset fails, the port gives up)
        let cases = [
            (&[][..], 0, false, false),
            (soft_fails, dev, true, false),
            (soft_fails, 0, true, true),
        ];
        for (hang, ssts, soft_fail, gives_up) in cases {
            let m = attached(CAP8, 0);
            let (u, g) = (
                testutil::printf_count_here(unable),
                testutil::printf_count_here(giving_up),
            );
            let [x, y, z] = busy_error(&m, true, hang, ssts, &[0, 0, 0], false)[..] else {
                panic!("three slots");
            };
            let path = (hang, ssts);
            let n = usize::from(soft_fail);
            assert_eq!(testutil::printf_count_here(unable), u + n, "{path:?}");
            let n = usize::from(gives_up);
            assert_eq!(testutil::printf_count_here(giving_up), g + n, "{path:?}");
            let ap = m.port(0);
            let fatal = ap.st.lock().state == AP_S_FATAL_ERROR;
            assert_eq!(fatal, gives_up, "{path:?}");
            if gives_up {
                // Every command fails with the port, the errored one as an error, and the
                // waiting one, which the errored one's completion started, at once (bug 460).
                let want = [
                    (x, AtaState::Error),
                    (y, AtaState::Error),
                    (z, AtaState::Error),
                ];
                assert_eq!(done_states(), want, "{path:?}");
                continue;
            }
            // The errored command alone comes back, as an error; the one waiting is started
            // by its completion, and the other one out is restarted with the port. The soft
            // reset's first command went out with ST clear, was kept and timed out, and
            // `ahci_pmp_probe_timeout` restarted the port: the waiting one's write counted
            // and is not made again.
            assert_eq!(done_states(), [(x, AtaState::Error)], "{path:?}");
            let issued = m.issued(0, 0);
            let last = &issued[issued.len() - 2..];
            assert_eq!(last, [1u32 << z, 1u32 << y], "{path:?}");
            // The scripted controller finished both at once: the next interrupt gives them
            // back, and nothing is left counted out.
            ahci_port_run(&m.core().hba, &ap, |hba, ap, st| {
                ahci_port_intr(hba, ap, st, AHCI_PREG_CI_ALL_SLOTS)
            });
            let want = [(y, AtaState::Complete), (z, AtaState::Complete)];
            assert_eq!(done_states(), want, "{path:?}");
            let st = ap.st.lock();
            assert_eq!(
                (st.active, st.active_cnt, st.sactive),
                (0, 0, 0),
                "{path:?}"
            );
            assert!(st.pending.is_empty(), "{path:?}");
        }
    }

    #[test]
    fn pmp_port_give_up_fails_the_command_the_controller_did_not_name() {
        // Bug 459's giving up when `CMD.CCS` names a slot whose CI bit is clear: the one
        // command out is taken as the errored one, and its own CI bit is clear too, so the
        // fatal end's `ci_saved & active` misses it; the C completes it as a success. Both
        // resets fail (the soft reset's three tries left on the chip, the port found
        // unplugged).
        let giving_up = "ahci0: failed to port  reset 1, giving up on it\n";
        let m = attached(CAP8, 0);
        let g = testutil::printf_count_here(giving_up);
        let [x] = busy_error(&m, true, &[3, 7, 11], 0, &[0], true)[..] else {
            panic!("one slot");
        };
        assert_eq!(testutil::printf_count_here(giving_up), g + 1);
        let ap = m.port(0);
        assert_eq!(ap.st.lock().state, AP_S_FATAL_ERROR);
        assert_eq!(done_states(), [(x, AtaState::Error)]);
        let st = ap.st.lock();
        assert_eq!((st.active, st.active_cnt, st.sactive), (0, 0, 0));
    }

    #[test]
    fn pmp_port_give_up_fails_the_waiting_command_with_the_port() {
        // Bug 460. The port gives up: the soft reset's three tries are left on the chip (3,
        // 7, 11; 12 is its SError write) and so is the port reset's first command (13). The
        // errored command's completion starts the waiting one on the port the fatal end
        // stopped, which nothing restarts; the C leaves it counted out until its timeout,
        // whose last poll completes it as a success when the controller dropped that write
        // (AHCI 1.3.1, 3.3.14). It fails at once, as a command for a port that gave up.
        let hang: Vec<usize> = [3, 7, 11].into_iter().chain(13..=20).collect();
        let m = attached(CAP8, 0);
        let [x, y, z] = busy_error(&m, true, &hang, 0, &[0, 0, 0], false)[..] else {
            panic!("three slots");
        };
        let ap = m.port(0);
        assert_eq!(ap.st.lock().state, AP_S_FATAL_ERROR);
        let want = [
            (x, AtaState::Error),
            (y, AtaState::Error),
            (z, AtaState::Error),
        ];
        assert_eq!(done_states(), want);
        let st = ap.st.lock();
        assert_eq!((st.active, st.active_cnt, st.sactive), (0, 0, 0));
        assert!(st.pending.is_empty());
        // Its write was the last, with the port stopped.
        let c = m.hba.ctl();
        assert_eq!(c.ports[0].issued.last(), Some(&(1u32 << z)));
        assert_eq!(c.ports[0].r[AHCI_PREG_CMD / 4] & AHCI_PREG_CMD_ST, 0);
    }

    /// The commands' bits in the `CI` writes since `from`, in order.
    fn writes_of(m: &Machine, from: usize, bits: u32) -> Vec<u32> {
        m.issued(0, from)
            .into_iter()
            .filter(|w| w & bits != 0)
            .collect()
    }

    #[test]
    fn port_recovery_issues_the_waiting_command_once_the_port_runs() {
        // Bug 460 on the port's own recovery: its soft reset fails (the device stays busy,
        // no CLO) and the port reset succeeds; both restore the CMD saved with ST clear, so
        // the waiting command the errored one's completion starts is written to a stopped
        // port. A controller that drops that write (`st_gate`) never runs it in the C: the
        // restart writes it again with the command out. One that keeps it runs it when ST
        // is set, and the restart does not write it again: written twice, a command that
        // finished at the start would run twice.
        for dropped in [true, false] {
            let m = attached(CAP8, 0);
            m.hba.ctl().ports[0].st_gate = dropped;
            let from = m.issued(0, 0).len();
            let [x, y, z] = busy_error(&m, false, &[], 0, &[0, 0, 0], false)[..] else {
                panic!("three slots");
            };
            let ap = m.port(0);
            assert_eq!(ap.st.lock().state, AP_S_NORMAL);
            assert_eq!(done_states(), [(x, AtaState::Error)], "dropped {dropped}");
            let (y, z) = (1u32 << y, 1u32 << z);
            let want = if dropped {
                std::vec![y, z, y | z]
            } else {
                std::vec![y, z, y]
            };
            assert_eq!(writes_of(&m, from, y | z), want, "dropped {dropped}");
            assert!(m.hba.ctl().ports[0].r[AHCI_PREG_CMD / 4] & AHCI_PREG_CMD_ST != 0);
            // The controller ran both: the next interrupt gives them back, once each.
            ahci_port_run(&m.core().hba, &ap, |hba, ap, st| {
                ahci_port_intr(hba, ap, st, AHCI_PREG_CI_ALL_SLOTS)
            });
            let (ys, zs) = (y.trailing_zeros() as usize, z.trailing_zeros() as usize);
            let want = [(ys, AtaState::Complete), (zs, AtaState::Complete)];
            assert_eq!(done_states(), want, "dropped {dropped}");
            let st = ap.st.lock();
            assert_eq!((st.active, st.active_cnt, st.sactive), (0, 0, 0));
        }
    }

    #[test]
    fn port_recovery_issues_a_waiting_ncq_command_once_the_port_runs() {
        // Bug 460 with NCQ: a standard command out and an NCQ one waiting behind it (NCQ
        // only with no standard command out). The standard one fails and the port recovers;
        // its completion starts the NCQ one (SACT and CI) on the stopped port. Dropped, the
        // restart writes SACT and CI again; kept, it runs when ST is set.
        for dropped in [true, false] {
            let m = attached(CAP8, 0);
            m.hba.ctl().ports[0].st_gate = dropped;
            let from = m.issued(0, 0).len();
            let [x, n] = busy_error(&m, false, &[], 0, &[0, ATA_F_NCQ], false)[..] else {
                panic!("two slots");
            };
            let ap = m.port(0);
            assert_eq!(done_states(), [(x, AtaState::Error)], "dropped {dropped}");
            let bit = 1u32 << n;
            let want = if dropped {
                std::vec![bit, bit]
            } else {
                std::vec![bit]
            };
            assert_eq!(writes_of(&m, from, bit), want, "dropped {dropped}");
            assert_eq!(ap.st.lock().sactive, bit);
            ahci_port_run(&m.core().hba, &ap, |hba, ap, st| {
                ahci_port_intr(hba, ap, st, AHCI_PREG_CI_ALL_SLOTS)
            });
            assert_eq!(
                done_states(),
                [(n, AtaState::Complete)],
                "dropped {dropped}"
            );
            let st = ap.st.lock();
            assert_eq!((st.active, st.active_cnt, st.sactive), (0, 0, 0));
        }
    }

    #[test]
    fn poll_of_one_slot_restarts_only_the_commands_still_on_the_chip() {
        // The restart writes the commands still out when the error was read (`ci_saved`) and
        // those started since, not every command counted out: a poll of one slot (a timeout's
        // last poll) leaves out a command that finished but is not yet completed, and a
        // second write would run it again. Two commands out; the second finished; the first
        // fails while only its own slot is polled, and the port recovers.
        let m = attached(CAP8, 0);
        let from = m.issued(0, 0).len();
        let [x, y] = busy_setup(&m, false, &[], 0, &[0, 0], false)[..] else {
            panic!("two slots");
        };
        m.hba.ctl().ports[0].r[AHCI_PREG_CI / 4] &= !(1u32 << y);
        let ap = m.port(0);
        let got = ahci_port_run(&m.core().hba, &ap, |hba, ap, st| {
            ahci_port_intr(hba, ap, st, 1u32 << x)
        });
        assert_eq!(got, 1u32 << x);
        assert_eq!(done_states(), [(x, AtaState::Error)]);
        assert_eq!(ap.st.lock().active, 1u32 << y);
        // Written once, at its start.
        assert_eq!(writes_of(&m, from, 1u32 << y), [1u32 << y]);
        ahci_port_run(&m.core().hba, &ap, |hba, ap, st| {
            ahci_port_intr(hba, ap, st, AHCI_PREG_CI_ALL_SLOTS)
        });
        assert_eq!(done_states(), [(y, AtaState::Complete)]);
        let st = ap.st.lock();
        assert_eq!((st.active, st.active_cnt, st.sactive), (0, 0, 0));
    }

    #[test]
    fn port_give_up_fails_the_command_the_controller_did_not_name() {
        // Bug 461: the port's own recovery gives up (the device stays busy, no CLO, and no
        // device answers the COMRESET) after an error whose slot the controller named
        // neither in `CMD.CCS` nor in CI; the C completes the one command out as a success.
        let giving_up = "ahci0: failed to port reset device, give up on it\n";
        let m = attached(CAP8, 0);
        m.hba.ctl().ports[0].present = false;
        let g = testutil::printf_count_here(giving_up);
        let [x] = busy_error(&m, false, &[], 0, &[0], true)[..] else {
            panic!("one slot");
        };
        assert_eq!(testutil::printf_count_here(giving_up), g + 1);
        let ap = m.port(0);
        assert_eq!(ap.st.lock().state, AP_S_FATAL_ERROR);
        assert_eq!(done_states(), [(x, AtaState::Error)]);
        let st = ap.st.lock();
        assert_eq!((st.active, st.active_cnt, st.sactive), (0, 0, 0));
    }

    #[test]
    fn pmp_port_soft_reset_succeeds_when_a_retry_does() {
        // Bug 388: the C keeps a failed try's EBUSY when a later try succeeds. A try is four
        // commands on slot 1 (the PHY status read and write, the SError write, the SRST FIS)
        // and the signature FIS; the commands named are left on the chip and time out (each
        // time-out polls 1,000 or 5,000 times: the cases are few).
        let cases: [(&[usize], Result<(), Errno>); 4] = [
            (&[], Ok(())),
            (&[3], Ok(())),
            (&[4], Ok(())),
            (&[3, 7, 11], Err(Errno::EBUSY)),
        ];
        for (hang, want) in cases {
            let m = attached(CAP8, 0);
            {
                let mut c = m.hba.ctl();
                let base = c.ports[0].issued.len();
                c.ports[0].hang = hang.iter().map(|i| base + i).collect();
            }
            let ap = m.port(0);
            let rc = ahci_port_run(&m.core().hba, &ap, |hba, ap, st| {
                ahci_pmp_port_softreset(hba, ap, st, 1)
            });
            assert_eq!(rc, want, "{hang:?}");
            // Slot 1 given back, nothing left out.
            let st = ap.st.lock();
            assert_eq!((st.active, st.active_cnt), (0, 0), "{hang:?}");
            assert_eq!(st.slots[1].state, AtaState::Put, "{hang:?}");
        }
    }

    #[test]
    fn fail_all_with_two_out_restarts_the_port() {
        // Bug 462: `CMD.CCS` names a free slot while two standard commands are out, both
        // still in CI, so neither is known to be the errored one and both fail. The C's
        // exit to `failall` comes before the error path's stop and `need_restart`, and the
        // fail-all end stops the port and leaves it stopped: the waiting command its
        // failures start, and every later one, never run (each waits for its timeout).
        // Here the port restarts: the waiting one runs once, whether the controller dropped
        // its CI write made with ST clear or kept it (bug 460), and so does a later one.
        for dropped in [true, false] {
            let m = attached(CAP8, 0);
            m.hba.ctl().ports[0].st_gate = dropped;
            let from = m.issued(0, 0).len();
            let [x, y, z] = busy_setup(&m, false, &[], 0, &[0, 0, 0], false)[..] else {
                panic!("three slots");
            };
            {
                let mut c = m.hba.ctl();
                let w = &mut c.ports[0].r;
                let free = (2u32..7)
                    .find(|&s| ![x, y, z].contains(&(s as usize)))
                    .expect("a free slot");
                w[AHCI_PREG_CMD / 4] = (w[AHCI_PREG_CMD / 4] & !0x1f00) | (free << 8);
                assert_eq!(w[AHCI_PREG_CI / 4], (1 << x) | (1 << y));
            }
            let ap = m.port(0);
            ahci_port_run(&m.core().hba, &ap, |hba, ap, st| {
                ahci_port_intr(hba, ap, st, AHCI_PREG_CI_ALL_SLOTS)
            });
            assert_eq!(ap.st.lock().state, AP_S_NORMAL);
            let want = [(x, AtaState::Error), (y, AtaState::Error)];
            assert_eq!(done_states(), want, "dropped {dropped}");
            let bit = 1u32 << z;
            let want = if dropped {
                std::vec![bit, bit]
            } else {
                std::vec![bit]
            };
            assert_eq!(writes_of(&m, from, bit), want, "dropped {dropped}");
            assert!(m.hba.ctl().ports[0].r[AHCI_PREG_CMD / 4] & AHCI_PREG_CMD_ST != 0);
            ahci_port_run(&m.core().hba, &ap, |hba, ap, st| {
                ahci_port_intr(hba, ap, st, AHCI_PREG_CI_ALL_SLOTS)
            });
            assert_eq!(
                done_states(),
                [(z, AtaState::Complete)],
                "dropped {dropped}"
            );
            // A later command runs on the port.
            m.hba.ctl().ports[0].r[AHCI_PREG_TFD / 4] = 0x50;
            let xa = over(&m.host(), m.xfer(ATA_F_POLL, 100));
            assert_eq!(xa.state, AtaState::Complete, "dropped {dropped}");
            let st = ap.st.lock();
            assert_eq!((st.active, st.active_cnt, st.sactive), (0, 0, 0));
        }
    }

    #[test]
    fn errored_slot_past_the_slots_fails_all() {
        // Bug 384: CMD.CCS names slot 31 of a controller of eight.
        let m = attached(CAP8, 0);
        let xa = m.xfer(ATA_F_POLL, 100);
        {
            let mut c = m.hba.ctl();
            c.ports[0].mode = FakeMode::Tfes(31);
            c.ports[0].r[AHCI_PREG_CI / 4] = 1 << 31;
        }
        let xa = over(&m.host(), xa);
        assert_eq!(xa.state, AtaState::Error);
        let ap = m.port(0);
        assert_eq!(ap.st.lock().active, 0);
        // Not fatal: the port restarted (bug 462) and runs the next command.
        let mut c = m.hba.ctl();
        assert!(c.ports[0].r[AHCI_PREG_CMD / 4] & AHCI_PREG_CMD_ST != 0);
        c.ports[0].mode = FakeMode::Complete;
        drop(c);
        let xa = over(&m.host(), m.xfer(ATA_F_POLL, 100));
        assert_eq!(xa.state, AtaState::Complete);
    }

    #[test]
    fn ipms_slot_past_the_slots_fails_all() {
        // Bug 384, the ATI quirk's side: an IPMS naming slot 31 while a port multiplier is
        // probed.
        let m = attached(CAP8, AHCI_F_IPMS_PROBE);
        m.hba.ctl().ports[0].mode = FakeMode::Hang;
        let xa = m.xfer(0, 1000);
        queued(&m.host(), xa);
        let ap = m.port(0);
        {
            let mut c = m.hba.ctl();
            let w = &mut c.ports[0].r;
            w[AHCI_PREG_IS / 4] |= AHCI_PREG_IS_IPMS;
            w[AHCI_PREG_CMD / 4] |= 31 << 8;
        }
        ahci_port_run(&m.core().hba, &ap, |hba, ap, st| {
            st.state = AP_S_PMP_PROBE;
            ahci_port_intr(hba, ap, st, AHCI_PREG_CI_ALL_SLOTS);
            st.state = AP_S_NORMAL;
        });
        let d = done();
        assert_eq!(d.len(), 1);
        assert_eq!(d[0].state, AtaState::Error);
        // Not fatal: the port restarted (bug 462), where the C's IPMS path never stops it.
        assert!(m.hba.ctl().ports[0].r[AHCI_PREG_CMD / 4] & AHCI_PREG_CMD_ST != 0);
    }

    #[test]
    fn ncq_log_tag_past_the_slots_fails_all() {
        // Bug 385: the NCQ error log names tag 31 of a controller of eight.
        let m = attached(CAP8, 0);
        let xa = m.xfer(ATA_F_POLL | ATA_F_NCQ, 100);
        let tag = xa.tag;
        m.hba.ctl().ports[0].mode = FakeMode::Tfes(u32::from(tag));
        {
            let ap = m.port(0);
            let mut st = ap.st.lock();
            let log = AtaFisD2h {
                r#type: 31,
                ..AtaFisD2h::default()
            };
            st.err_scratch.write(0, log);
        }
        let xa = over(&m.host(), xa);
        assert_eq!(xa.state, AtaState::Error);
        assert_eq!(m.port(0).st.lock().sactive, 0);
    }

    #[test]
    fn standard_commands_two_at_a_time_ncq_apart() {
        let m = attached(CAP8, 0);
        m.hba.ctl().ports[0].mode = FakeMode::Hang;
        let host = m.host();
        let from = m.issued(0, 0).len();
        let a = m.xfer(0, 1000);
        let b = m.xfer(0, 1000);
        let c = m.xfer(0, 1000);
        let n = m.xfer(ATA_F_NCQ, 1000);
        let (ta, tb, tc, tn) = (a.tag, b.tag, c.tag, n.tag);
        for xa in [a, b, c, n] {
            queued(&host, xa);
        }
        // Two standard commands on the chip, the third and the NCQ one waiting.
        assert_eq!(m.issued(0, from), [1u32 << ta, 1u32 << tb]);
        {
            let ap = m.port(0);
            let st = ap.st.lock();
            assert_eq!(st.active_cnt, 2);
            assert_eq!(st.pending.len(), 2);
        }

        // Both done: the third starts, the NCQ command still waits for it.
        m.finish(0, false);
        assert_eq!(ahci_intr(m.core()), 1);
        let d = done();
        assert_eq!(d.iter().map(|x| x.tag).collect::<Vec<_>>(), [ta, tb]);
        assert!(d.iter().all(|x| x.state == AtaState::Complete));
        assert_eq!(m.issued(0, from + 2), [1u32 << tc]);

        // The third done: the NCQ command goes on the chip through SActive.
        m.finish(0, false);
        assert_eq!(ahci_intr(m.core()), 1);
        assert_eq!(done().len(), 1);
        assert_eq!(m.issued(0, from + 3), [1u32 << tn]);
        assert_eq!(m.port(0).st.lock().sactive, 1u32 << tn);

        m.finish(0, true);
        assert_eq!(ahci_intr(m.core()), 1);
        let d = done();
        assert_eq!((d.len(), d[0].tag, d[0].state), (1, tn, AtaState::Complete));
        let ap = m.port(0);
        let st = ap.st.lock();
        assert_eq!((st.active, st.sactive, st.active_cnt), (0, 0, 0));
        assert!(st.pending.is_empty());
    }

    #[test]
    fn many_completions_come_back_in_batches() {
        let m = attached(CAP16, 0);
        m.hba.ctl().ports[0].mode = FakeMode::Hang;
        let host = m.host();
        let mut tags = Vec::new();
        for _ in 0..9 {
            let xa = m.xfer(ATA_F_NCQ, 1000);
            tags.push(xa.tag);
            queued(&host, xa);
        }
        assert_eq!(m.port(0).st.lock().sactive.count_ones(), 9);
        m.finish(0, true);
        assert_eq!(ahci_intr(m.core()), 1);
        let d = done();
        assert_eq!(d.iter().map(|x| x.tag).collect::<Vec<_>>(), tags);
        assert_eq!(m.port(0).st.lock().done, 0);
        // Not this controller's interrupt.
        assert_eq!(ahci_intr(m.core()), 0);
    }

    #[test]
    fn timeout_of_a_pending_command() {
        let m = attached(CAP8, 0);
        m.hba.ctl().ports[0].mode = FakeMode::Hang;
        let host = m.host();
        let xs: Vec<AtaXfer> = (0..3).map(|_| m.xfer(0, 1000)).collect();
        let tc = xs[2].tag;
        for xa in xs {
            queued(&host, xa);
        }
        let ap = m.port(0);
        ahci_port_run(&m.core().hba, &ap, |hba, ap, st| {
            ahci_ata_cmd_timeout(hba, ap, st, usize::from(tc));
        });
        let d = done();
        assert_eq!((d.len(), d[0].tag, d[0].state), (1, tc, AtaState::Timeout));
        let st = ap.st.lock();
        assert!(st.pending.is_empty());
        assert_eq!(st.active_cnt, 2);
    }

    #[test]
    fn timeout_of_a_command_on_the_chip() {
        let m = attached(CAP8, 0);
        m.hba.ctl().ports[0].mode = FakeMode::Hang;
        let xa = m.xfer(0, 1000);
        let tag = xa.tag;
        queued(&m.host(), xa);
        // The reset that aborts it is answered.
        m.hba.ctl().ports[0].mode = FakeMode::Complete;
        let ap = m.port(0);
        ahci_port_run(&m.core().hba, &ap, |hba, ap, st| {
            ahci_ata_cmd_timeout(hba, ap, st, usize::from(tag));
        });
        let d = done();
        assert_eq!((d.len(), d[0].tag, d[0].state), (1, tag, AtaState::Timeout));
        {
            let st = ap.st.lock();
            assert_eq!((st.active, st.active_cnt), (0, 0));
            assert_eq!(st.state, AP_S_NORMAL);
        }
        // A second run finds it handled.
        ahci_port_run(&m.core().hba, &ap, |hba, ap, st| {
            ahci_ata_cmd_timeout(hba, ap, st, usize::from(tag));
        });
        assert!(done().is_empty());
    }

    #[test]
    fn timeout_finds_a_command_done() {
        let m = attached(CAP8, 0);
        m.hba.ctl().ports[0].mode = FakeMode::Hang;
        let xa = m.xfer(0, 1000);
        let tag = xa.tag;
        queued(&m.host(), xa);
        // Finished without the interrupt: the last poll completes it.
        m.hba.ctl().ports[0].r[AHCI_PREG_CI / 4] = 0;
        let ap = m.port(0);
        ahci_port_run(&m.core().hba, &ap, |hba, ap, st| {
            ahci_ata_cmd_timeout(hba, ap, st, usize::from(tag));
        });
        let d = done();
        assert_eq!((d.len(), d[0].state), (1, AtaState::Complete));
    }

    #[test]
    fn detach_frees_the_ports() {
        let m = attached(CAP8, 0);
        assert!(ahci_detach(m.core(), 0).is_ok());
        assert!(m.core().ports[0].read().is_none());
        assert!(m.core().atascsi.lock().is_none());
        assert_eq!(m.hba.ctl().ports[0].r[AHCI_PREG_CMD / 4], 0);
        // A command for a port that is gone fails.
        let xa = AtaXfer::polled(0, 0, 0);
        assert_eq!(over(&m.host(), xa).state, AtaState::Error);
        assert!(m.host().ata_get_xfer(0).is_none());
    }
}
/* </TESTS> */
