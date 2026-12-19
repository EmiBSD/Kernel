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
//! ahci(4)'s port multiplier support in the kernel: the probe of a port multiplier behind a
//! port, its identification, the resets and probes of its ports, and its register commands,
//! on command slot 1 (`ahci_get_pmp_ccb`).
//!
//! Upstream: sys/dev/ic/ahci.c @ 3ce1f3f79392
//! LZ: sys/dev/ic/ahci.rs@e8249449d905
//!
//! ## Deviations
//! - The functions that return the C's 0/1 return `Result<(), Errno>` (`EIO` or `EBUSY` for
//!   the C's 1); `ahci_pmp_read` and `ahci_pmp_phy_status` return the register,
//!   `ahci_pmp_identify` the port count.
//! - `ahci_get_pmp_ccb` on a controller of one or two command slots (`sc_ncmds` is then 2,
//!   and slot 1 the error slot, on no list) is `panic(9)` where the C's `TAILQ_REMOVE`
//!   corrupts the free list (bug 389, docs/OPENBSD_BUGS.md).
//! - `ahci_pmp_identify` leaves the port count of a SiI3726 that reports none at 0 where the
//!   C's decrement wraps to -1 (bug 386).
//! - `ahci_pmp_port_softreset` succeeds when a retry succeeds after a failed try, so a port
//!   multiplier port that answers on the second try is probed; the C keeps the failed try's
//!   `EBUSY` (bug 388, docs/OPENBSD_BUGS.md; the user's answer of 2026-12-19).
//! - Kept as the C: `ahci_pmp_read` and `ahci_pmp_write` run on slot 1's command header as
//!   the last command left it.
//!
//! ## Redesign
//! - N7.7b: split out of `ahci.rs` (LZ's one file, 3,430 lines) so neither file passes the
//!   kernel's size bound; the functions keep the C's names and take the port's state under
//!   its lock (`&mut PortState`) and the controller's `Hba`, as the rest of the driver
//!   (`kernel::dev::ic::ahci`, whose `## Redesign` is this file's too). The helpers they
//!   share are that module's, `pub(super)`.

use sysdefs::base::errno::Errno;

use crate::assert::{kassert, kpanic};
use crate::base::prf::{Bitmask, printf};
use crate::dev::ata::atascsi_host::{
    ATA_C_READ_PM, ATA_C_WRITE_PM, ATA_F_GET_RFIS, ATA_F_NCQ, ATA_F_POLL, ATA_FIS_CONTROL_4BIT,
    ATA_FIS_CONTROL_SRST, ATA_FIS_TYPE_H2D, ATA_H2D_DEVICE_LBA, ATA_H2D_FLAGS_CMD, AtaFisH2d,
    AtaPortType, AtaState,
};
use crate::dev::ata::pmreg::{
    SATA_PFMT_PM_FEA, SATA_PFMT_PM_REV, SATA_PMP_CONTROL_PORT, SATA_PMREG_FEA, SATA_PMREG_FEAEN,
    SATA_PMREG_SCTL, SATA_PMREG_SERR, SATA_PMREG_SSTS,
};
use crate::dev::ic::ahci::{
    CFL_5, PollTimeout, TBL, ahci_active_mask, ahci_default_port_start, ahci_enable_interrupts,
    ahci_flush_tfd, ahci_internal_fis, ahci_issue_pending_commands, ahci_poll, ahci_port_clo,
    ahci_port_signature, ahci_port_stop, ahci_pread, ahci_pwait_clr, ahci_pwrite, ahci_read,
    ahci_sctl_comreset, devname,
};
use crate::dev::ic::ahcireg::{
    AHCI_CMD_LIST_FLAG_C, AHCI_CMD_LIST_FLAG_PMP, AHCI_CMD_LIST_FLAG_PMP_SHIFT,
    AHCI_CMD_LIST_FLAG_R, AHCI_PREG_CI, AHCI_PREG_CMD, AHCI_PREG_CMD_ICC, AHCI_PREG_CMD_PMA,
    AHCI_PREG_IE, AHCI_PREG_IS, AHCI_PREG_IS_IFS, AHCI_PREG_SACT, AHCI_PREG_SCTL_DET_NONE,
    AHCI_PREG_SCTL_IPM_DISABLED, AHCI_PREG_SERR, AHCI_PREG_SERR_DIAG_X, AHCI_PREG_SNTF,
    AHCI_PREG_SSTS_DET, AHCI_PREG_SSTS_DET_DEV, AHCI_PREG_TFD, AHCI_PREG_TFD_STS_BSY,
    AHCI_PREG_TFD_STS_DRQ, AHCI_REG_CAP, AHCI_REG_CAP_SCLO, AHCI_REG_CAP_SPM, AHCI_REG_CAP_SSNTF,
};
use crate::dev::ic::ahcivar::{
    AHCI_F_NO_PMP, AP_S_NORMAL, AP_S_PMP_PORT_PROBE, AP_S_PMP_PROBE, CcbDone, Hba, Port, PortState,
};
use crate::time::clock::delay;

/// `ahci_pmp_port_softreset`: a soft reset of port multiplier port `pmp_port`, on slot 1,
/// tried three times; `EBUSY` when the last try failed (a try that succeeds after a failed
/// one succeeds: bug 388, the C keeps the earlier try's `EBUSY`).
pub(super) fn ahci_pmp_port_softreset(
    sc: &Hba,
    ap: &Port,
    st: &mut PortState,
    pmp_port: i32,
) -> Result<(), Errno> {
    let name = devname(sc);
    let p = ap.num;
    let pmp = pmp_port as u8;
    let pmp_flag = (pmp_port as u16) << AHCI_CMD_LIST_FLAG_PMP_SHIFT;

    // Spurious IFS errors ignored while resetting.
    st.pmp_ignore_ifs = true;

    let mut count = 2;
    // Every try sets it: `EBUSY` when it failed, success when it succeeded.
    let mut rc;
    let mut ccb = None;
    loop {
        let done = 'body: {
            if let Some(slot) = ccb.take() {
                ahci_put_pmp_ccb(sc, p, st, slot);
            }
            if ahci_pmp_phy_status(sc, ap, st, pmp_port).is_err() {
                printf(format_args!(
                    "{name}.{pmp_port}: unable to clear PHY status\n"
                ));
            }
            ahci_pwrite(sc, p, AHCI_PREG_SERR, u32::MAX);
            // Maybe not on the first loop.
            ahci_pwrite(sc, p, AHCI_PREG_IS, AHCI_PREG_IS_IFS);
            let _ = ahci_pmp_write(sc, ap, st, pmp_port, SATA_PMREG_SERR, u32::MAX);

            // The first soft reset FIS.
            let slot = ahci_get_pmp_ccb(sc, p, st);
            ccb = Some(slot);
            ahci_internal_fis(
                st,
                slot,
                pmp,
                ATA_FIS_CONTROL_SRST | ATA_FIS_CONTROL_4BIT,
                CFL_5 | AHCI_CMD_LIST_FLAG_C | AHCI_CMD_LIST_FLAG_R | pmp_flag,
            );
            st.slots[slot].state = AtaState::Pending;
            if ahci_poll(sc, ap, st, slot, 1000, Some(PollTimeout::PmpProbe)).is_err() {
                printf(format_args!(
                    "{name}.{pmp_port}: PMP port softreset cmd failed\n"
                ));
                rc = Err(Errno::EBUSY);
                // Maybe a delay to let it settle.
                break 'body false;
            }

            // The signature FIS.
            ahci_internal_fis(st, slot, pmp, ATA_FIS_CONTROL_4BIT, CFL_5 | pmp_flag);
            st.slots[slot].state = AtaState::Pending;
            if ahci_poll(sc, ap, st, slot, 5000, Some(PollTimeout::PmpProbe)).is_err() {
                rc = Err(Errno::EBUSY);
                break 'body false;
            }
            st.cmd_table.write::<u8>(slot * TBL + 15, 0);
            // This try's result is the reset's, whatever an earlier one gave (bug 388).
            rc = Ok(());
            true
        };
        if done || count == 0 {
            break;
        }
        count -= 1;
    }

    if let Some(slot) = ccb.take() {
        ahci_put_pmp_ccb(sc, p, st, slot);
    }

    // Cleaned up a bit.
    let _ = ahci_pmp_write(sc, ap, st, pmp_port, SATA_PMREG_SERR, u32::MAX);
    ahci_pwrite(sc, p, AHCI_PREG_SERR, u32::MAX);
    ahci_pwrite(sc, p, AHCI_PREG_IS, AHCI_PREG_IS_IFS);
    st.pmp_ignore_ifs = false;

    rc
}

/// `ahci_pmp_port_probe`: what is on port multiplier port `pmp_port` (port and soft reset,
/// then the signature).
pub(super) fn ahci_pmp_port_probe(
    sc: &Hba,
    ap: &Port,
    st: &mut PortState,
    pmp_port: i32,
) -> AtaPortType {
    let name = devname(sc);
    st.state = AP_S_PMP_PORT_PROBE;

    if ahci_pmp_port_portreset(sc, ap, st, pmp_port).is_err() {
        printf(format_args!(
            "{name}.{pmp_port}: unable to probe PMP port; portreset failed\n"
        ));
        st.state = AP_S_NORMAL;
        return AtaPortType::None;
    }

    if ahci_pmp_port_softreset(sc, ap, st, pmp_port).is_err() {
        printf(format_args!(
            "{name}.{pmp_port}: unable to probe PMP port due to softreset failure\n"
        ));
        st.state = AP_S_NORMAL;
        return AtaPortType::None;
    }

    let sig = ahci_port_signature(sc, ap.num);
    st.state = AP_S_NORMAL;
    sig
}

/// `ahci_pmp_probe_timeout`: a port multiplier command that timed out (or errored) taken off
/// the pending list or off the chip.
pub(super) fn ahci_pmp_probe_timeout(sc: &Hba, ap: &Port, st: &mut PortState, slot: usize) {
    let p = ap.num;
    let bit = 1u32 << slot;
    match st.slots[slot].state {
        AtaState::Pending => {
            st.pending.remove(&mut st.slots, slot);
            st.slots[slot].state = AtaState::Timeout;
        }
        // ERROR is mostly here for the ATI SBx00 quirk.
        AtaState::Onchip | AtaState::Error => {
            // The command cleared on the chip.
            kassert!(st.active == bit && st.sactive == 0);
            let _ = ahci_port_stop(sc, p, false);
            ahci_default_port_start(sc, p, false);
            if ahci_active_mask(sc, p) != 0 {
                let _ = ahci_port_stop(sc, p, false);
                ahci_default_port_start(sc, p, false);
                let mask = ahci_active_mask(sc, p);
                if mask != 0 {
                    printf(format_args!(
                        "{}: ahci_pmp_probe_timeout: failed to clear active cmds: {mask:08x}\n",
                        devname(sc)
                    ));
                }
            }
            st.slots[slot].state = AtaState::Timeout;
            st.active &= !bit;
            kassert!(st.active_cnt > 0);
            st.active_cnt = st.active_cnt.wrapping_sub(1);
        }
        s => kpanic(format_args!(
            "{}: ahci_pmp_probe_timeout: ccb in bad state {}",
            devname(sc),
            s as i32
        )),
    }
}

/// `ahci_pmp_port_portreset`: a COMRESET of port multiplier port `pmp_port` through its
/// registers.
pub(super) fn ahci_pmp_port_portreset(
    sc: &Hba,
    ap: &Port,
    st: &mut PortState,
    pmp_port: i32,
) -> Result<(), Errno> {
    let name = devname(sc);
    let p = ap.num;

    // The command register saved.
    let cmd = ahci_pread(sc, p, AHCI_PREG_CMD) & !AHCI_PREG_CMD_ICC;

    let rc = 'err: {
        // Power management off and the PHY disabled.
        if ahci_pmp_write(sc, ap, st, pmp_port, SATA_PMREG_SERR, u32::MAX).is_err() {
            break 'err Err(Errno::EIO);
        }
        let data = AHCI_PREG_SCTL_IPM_DISABLED;
        if ahci_pmp_write(sc, ap, st, pmp_port, SATA_PMREG_SCTL, data).is_err() {
            break 'err Err(Errno::EIO);
        }
        delay(10000);

        // COMRESET started.
        let data = ahci_sctl_comreset(sc);
        if ahci_pmp_write(sc, ap, st, pmp_port, SATA_PMREG_SCTL, data).is_err() {
            break 'err Err(Errno::EIO);
        }

        // A while to settle down.
        delay(100_000);

        if ahci_pmp_phy_status(sc, ap, st, pmp_port).is_err() {
            printf(format_args!("{name}.{pmp_port}: cannot clear PHY status\n"));
        }

        // Negotiation started.
        let _ = ahci_pmp_write(sc, ap, st, pmp_port, SATA_PMREG_SERR, u32::MAX);
        let data = AHCI_PREG_SCTL_IPM_DISABLED | AHCI_PREG_SCTL_DET_NONE;
        if ahci_pmp_write(sc, ap, st, pmp_port, SATA_PMREG_SCTL, data).is_err() {
            break 'err Err(Errno::EIO);
        }

        // A while to detect.
        let mut found = false;
        for _ in 0..3 {
            let Ok(data) = ahci_pmp_read(sc, ap, st, pmp_port, SATA_PMREG_SSTS) else {
                break 'err Err(Errno::EIO);
            };
            if data & AHCI_PREG_SSTS_DET != 0 {
                found = true;
                break;
            }
            delay(100_000);
        }
        if !found {
            printf(format_args!("{name}.{pmp_port}: port is unplugged\n"));
            break 'err Err(Errno::EIO);
        }

        // Longer to negotiate fully.
        let mut found = false;
        for _ in 0..30 {
            let Ok(data) = ahci_pmp_read(sc, ap, st, pmp_port, SATA_PMREG_SSTS) else {
                break 'err Err(Errno::EIO);
            };
            if data & AHCI_PREG_SSTS_DET == AHCI_PREG_SSTS_DET_DEV {
                found = true;
                break;
            }
            delay(100_000);
        }
        if !found {
            printf(format_args!(
                "{name}.{pmp_port}: device is not negotiating\n"
            ));
            break 'err Err(Errno::EIO);
        }

        // A device; cleaned up a bit.
        delay(100_000);
        let _ = ahci_pmp_write(sc, ap, st, pmp_port, SATA_PMREG_SERR, u32::MAX);
        ahci_pwrite(sc, p, AHCI_PREG_SERR, u32::MAX);
        ahci_pwrite(sc, p, AHCI_PREG_IS, AHCI_PREG_IS_IFS);
        Ok(())
    };

    // The port's state restored.
    ahci_pwrite(sc, p, AHCI_PREG_CMD, cmd);
    rc
}

/// `ahci_port_detect_pmp`: a port multiplier probed (twice, the second try gets the right
/// signature) and identified; without one the port reset to work without PMA.
pub(super) fn ahci_port_detect_pmp(sc: &Hba, ap: &Port, st: &mut PortState) -> Result<(), Errno> {
    let name = devname(sc);
    let p = ap.num;

    if sc.flags & AHCI_F_NO_PMP != 0 || ahci_read(sc, AHCI_REG_CAP) & AHCI_REG_CAP_SPM == 0 {
        return Ok(());
    }

    let ctl = SATA_PMP_CONTROL_PORT as u8;
    let mut rc = Ok(());
    let mut pmp_rc: Result<(), Errno>;
    let mut count = 2;
    let mut ccb = None;
    loop {
        let stop = 'body: {
            if let Some(slot) = ccb.take() {
                ahci_put_pmp_ccb(sc, p, st, slot);
            }

            let _ = ahci_port_stop(sc, p, false);
            st.state = AP_S_PMP_PROBE;

            // PMA set in CMD.
            let mut cmd = ahci_pread(sc, p, AHCI_PREG_CMD) & !AHCI_PREG_CMD_ICC;
            if cmd & AHCI_PREG_CMD_PMA == 0 {
                cmd |= AHCI_PREG_CMD_PMA;
                ahci_pwrite(sc, p, AHCI_PREG_CMD, cmd);
            }

            // The errors flushed and a CLO requested whatever the state, then the port
            // started.
            let r = ahci_pread(sc, p, AHCI_PREG_SERR);
            if r & AHCI_PREG_SERR_DIAG_X != 0 {
                ahci_pwrite(sc, p, AHCI_PREG_SERR, AHCI_PREG_SERR_DIAG_X);
            }
            let _ = ahci_port_clo(sc, p);

            // The port's errors cleared so TFD may transfer.
            let r = ahci_pread(sc, p, AHCI_PREG_SERR);
            ahci_pwrite(sc, p, AHCI_PREG_SERR, r);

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
                pmp_rc = Err(Errno::EBUSY);
                break 'body true;
            }

            // The first command, with SRST, clearing the busy and reset flags.
            let slot = ahci_get_pmp_ccb(sc, p, st);
            ccb = Some(slot);
            ahci_internal_fis(
                st,
                slot,
                ctl,
                ATA_FIS_CONTROL_SRST | ATA_FIS_CONTROL_4BIT,
                CFL_5 | AHCI_CMD_LIST_FLAG_C | AHCI_CMD_LIST_FLAG_R | AHCI_CMD_LIST_FLAG_PMP,
            );
            st.slots[slot].state = AtaState::Pending;
            if ahci_poll(sc, ap, st, slot, 1000, Some(PollTimeout::PmpProbe)).is_err() {
                pmp_rc = Err(Errno::EBUSY);
                break 'body false;
            }

            if ahci_pwait_clr(
                sc,
                p,
                AHCI_PREG_TFD,
                AHCI_PREG_TFD_STS_BSY | AHCI_PREG_TFD_STS_DRQ,
                1,
            )
            .is_err()
            {
                printf(format_args!(
                    "{name}: port busy after first PMP probe FIS\n"
                ));
            }

            // The errors cleared in case the device did not reset cleanly.
            ahci_flush_tfd(sc, p);
            let r = ahci_pread(sc, p, AHCI_PREG_SERR);
            ahci_pwrite(sc, p, AHCI_PREG_SERR, r);

            // The second, which reads the status and completes the reset.
            ahci_internal_fis(
                st,
                slot,
                ctl,
                ATA_FIS_CONTROL_4BIT,
                CFL_5 | AHCI_CMD_LIST_FLAG_PMP,
            );
            st.slots[slot].state = AtaState::Pending;
            if ahci_poll(sc, ap, st, slot, 5000, Some(PollTimeout::PmpProbe)).is_err() {
                pmp_rc = Err(Errno::EBUSY);
                break 'body false;
            }

            // At least one retry seems needed to get the right signature.
            st.cmd_table.write::<u8>(slot * TBL + 15, 0);
            pmp_rc = Ok(());
            false
        };
        count -= 1;
        if stop || count == 0 {
            break;
        }
    }

    if let Some(slot) = ccb.take() {
        ahci_put_pmp_ccb(sc, p, st, slot);
    }

    if st.state == AP_S_PMP_PROBE {
        st.state = AP_S_NORMAL;
    }

    if pmp_rc.is_ok() && ahci_port_signature(sc, p) != AtaPortType::Pm {
        pmp_rc = Err(Errno::EBUSY);
    }

    if pmp_rc.is_ok() {
        match ahci_pmp_identify(sc, ap, st) {
            Ok(n) => st.pmp_ports = n,
            Err(_) => pmp_rc = Err(Errno::EBUSY),
        }
    }

    // Without a port multiplier, PMA off and the port reset again.
    if pmp_rc.is_err() {
        let _ = ahci_port_stop(sc, p, false);
        let _ = ahci_port_clo(sc, p);
        let cmd = ahci_pread(sc, p, AHCI_PREG_CMD) & !AHCI_PREG_CMD_ICC & !AHCI_PREG_CMD_PMA;
        ahci_pwrite(sc, p, AHCI_PREG_CMD, cmd);

        ahci_pwrite(sc, p, AHCI_PREG_IE, 0);
        let _ = ahci_port_stop(sc, p, false);
        if sc.cap & AHCI_REG_CAP_SSNTF != 0 {
            ahci_pwrite(sc, p, AHCI_PREG_SNTF, u32::MAX);
        }
        ahci_flush_tfd(sc, p);
        ahci_pwrite(sc, p, AHCI_PREG_SERR, u32::MAX);

        ahci_pwrite(sc, p, AHCI_PREG_IS, u32::MAX);

        ahci_enable_interrupts(sc, p);

        rc = pmp_rc;
    }

    rc
}

/// `ahci_get_pmp_ccb`: slot 1, which some port multiplier commands need (the one that clears
/// SRST and fetches the signature), with the chip idle. `panic(9)` when slot 1 is not free
/// (bug 389).
fn ahci_get_pmp_ccb(sc: &Hba, p: usize, st: &mut PortState) -> usize {
    let sact = ahci_pread(sc, p, AHCI_PREG_SACT);
    if sact != 0 {
        printf(format_args!("ahci_get_pmp_ccb; SACT {sact:08x} != 0\n"));
    }
    kassert!(ahci_pread(sc, p, AHCI_PREG_CI) == 0);

    let slot = 1;
    kassert!(st.slots[slot].state == AtaState::Put);
    st.slots[slot].flags = 0;
    st.slots[slot].done = CcbDone::Pmp;
    st.free.remove(&mut st.slots, slot);
    slot
}

/// `ahci_put_pmp_ccb`: slot 1 back on the free list, the chip idle.
fn ahci_put_pmp_ccb(sc: &Hba, p: usize, st: &mut PortState, slot: usize) {
    kassert!(slot == 1);

    let sact = ahci_pread(sc, p, AHCI_PREG_SACT);
    if sact != 0 {
        printf(format_args!("ahci_put_pmp_ccb but SACT {sact:08x} != 0?\n"));
    }
    kassert!(ahci_pread(sc, p, AHCI_PREG_CI) == 0);

    st.slots[slot].state = AtaState::Put;
    st.free.insert_tail(&mut st.slots, slot);
}

/// `ahci_pmp_cmd_done`.
pub(super) fn ahci_pmp_cmd_done(sc: &Hba, p: usize, st: &mut PortState, slot: usize) {
    let s = st.slots[slot].state;
    if s == AtaState::Onchip || s == AtaState::Error {
        let ncq = st.slots[slot].flags & ATA_F_NCQ != 0;
        ahci_issue_pending_commands(sc, p, st, ncq);
    }
    st.slots[slot].state = AtaState::Complete;
}

/// The FIS of a port multiplier register access: READ PORT MULTIPLIER or WRITE PORT
/// MULTIPLIER of register `which` of port `target` (`data` for a write).
fn ahci_pmp_fis(fis: &mut AtaFisH2d, command: u8, target: i32, which: i32, data: u32) {
    fis.r#type = ATA_FIS_TYPE_H2D;
    fis.flags = ATA_H2D_FLAGS_CMD | SATA_PMP_CONTROL_PORT as u8;
    fis.command = command;
    fis.features = which as u8;
    fis.device = target as u8 | ATA_H2D_DEVICE_LBA;
    if command == ATA_C_WRITE_PM {
        fis.sector_count = data as u8;
        fis.lba_low = (data >> 8) as u8;
        fis.lba_mid = (data >> 16) as u8;
        fis.lba_high = (data >> 24) as u8;
    }
    fis.control = ATA_FIS_CONTROL_4BIT;
}

/// A port multiplier register command on slot 1 (its header as the last command left it, as
/// the C's).
fn ahci_pmp_cmd(
    sc: &Hba,
    ap: &Port,
    st: &mut PortState,
    command: u8,
    target: i32,
    which: i32,
    data: u32,
) -> Result<u32, Errno> {
    let slot = ahci_get_pmp_ccb(sc, ap.num, st);
    let read = command == ATA_C_READ_PM;
    {
        let s = &mut st.slots[slot];
        s.flags = if read {
            ATA_F_POLL | ATA_F_GET_RFIS
        } else {
            ATA_F_POLL
        };
        s.pmp_port = SATA_PMP_CONTROL_PORT as u8;
        s.state = AtaState::Pending;
    }

    st.cmd_table.zero(slot * TBL, TBL);
    let mut fis = AtaFisH2d::default();
    ahci_pmp_fis(&mut fis, command, target, which, data);
    st.cmd_table.write(slot * TBL, fis);

    let rv = ahci_poll(sc, ap, st, slot, 1000, Some(PollTimeout::PmpProbe)).map(|()| {
        let r = &st.slots[slot].rfis;
        u32::from(r.sector_count)
            | (u32::from(r.lba_low) << 8)
            | (u32::from(r.lba_mid) << 16)
            | (u32::from(r.lba_high) << 24)
    });

    ahci_put_pmp_ccb(sc, ap.num, st, slot);
    rv
}

/// `ahci_pmp_read`: register `which` of port multiplier port `target`.
fn ahci_pmp_read(
    sc: &Hba,
    ap: &Port,
    st: &mut PortState,
    target: i32,
    which: i32,
) -> Result<u32, Errno> {
    ahci_pmp_cmd(sc, ap, st, ATA_C_READ_PM, target, which, 0)
}

/// `ahci_pmp_write`: `data` into register `which` of port multiplier port `target`.
fn ahci_pmp_write(
    sc: &Hba,
    ap: &Port,
    st: &mut PortState,
    target: i32,
    which: i32,
    data: u32,
) -> Result<(), Errno> {
    ahci_pmp_cmd(sc, ap, st, ATA_C_WRITE_PM, target, which, data).map(|_| ())
}

/// `ahci_pmp_phy_status`: SStatus of port multiplier port `target`, its SError cleared.
fn ahci_pmp_phy_status(sc: &Hba, ap: &Port, st: &mut PortState, target: i32) -> Result<u32, Errno> {
    let data = ahci_pmp_read(sc, ap, st, target, SATA_PMREG_SSTS)?;
    ahci_pmp_write(sc, ap, st, target, SATA_PMREG_SERR, u32::MAX)?;
    Ok(data)
}

/// `ahci_pmp_identify`: the port multiplier's chip, revision, ports and features read and
/// printed; its port count (a SiI3726's SEMB port left out).
pub(super) fn ahci_pmp_identify(sc: &Hba, ap: &Port, st: &mut PortState) -> Result<i32, Errno> {
    let name = devname(sc);
    let regs = (|| {
        Ok::<_, Errno>((
            ahci_pmp_read(sc, ap, st, 15, 0)?,
            ahci_pmp_read(sc, ap, st, 15, 1)?,
            ahci_pmp_read(sc, ap, st, 15, 2)?,
            ahci_pmp_read(sc, ap, st, 15, SATA_PMREG_FEA)?,
            ahci_pmp_read(sc, ap, st, 15, SATA_PMREG_FEAEN)?,
        ))
    })();
    let Ok((chipid, rev, nports, features, enabled)) = regs else {
        printf(format_args!(
            "{name}: port multiplier identification failed\n"
        ));
        return Err(Errno::EIO);
    };

    let mut nports = nports & 0x0f;

    // The SEMB port of a SiI3726 ignored (a chip that reports no port stays at 0: bug 386).
    if chipid == 0x3726_1095 {
        nports = nports.saturating_sub(1);
    }

    printf(format_args!(
        "{name}: port multiplier found: chip={chipid:08x} rev=0x{} nports={nports}, features: 0x{}, enabled: 0x{}\n",
        Bitmask(u64::from(rev), SATA_PFMT_PM_REV),
        Bitmask(u64::from(features), SATA_PFMT_PM_FEA),
        Bitmask(u64::from(enabled), SATA_PFMT_PM_FEA)
    ));

    Ok(nports as i32)
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // Host tests of the port multiplier support: LZ's register FIS test (the commands run over
    // the scripted controller are `ahci`'s tests).

    use std::assert_eq;

    use super::*;

    #[test]
    fn pmp_register_fis() {
        let mut fis = AtaFisH2d::default();
        ahci_pmp_fis(&mut fis, ATA_C_WRITE_PM, 3, SATA_PMREG_SCTL, 0x0403_0201);
        assert_eq!(fis.r#type, ATA_FIS_TYPE_H2D);
        assert_eq!(fis.flags, ATA_H2D_FLAGS_CMD | 0x0f);
        assert_eq!((fis.command, fis.features, fis.device), (0xe8, 2, 0x43));
        assert_eq!(
            [fis.sector_count, fis.lba_low, fis.lba_mid, fis.lba_high],
            [1, 2, 3, 4]
        );
        assert_eq!(fis.control, ATA_FIS_CONTROL_4BIT);
        let mut fis = AtaFisH2d::default();
        ahci_pmp_fis(&mut fis, ATA_C_READ_PM, 15, 2, 0xffff_ffff);
        assert_eq!((fis.command, fis.device, fis.sector_count), (0xe4, 0x4f, 0));
    }
}
/* </TESTS> */
