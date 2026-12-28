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
//! `<dev/ic/ahcivar.h>` in the kernel: what ahci(4) keeps per controller and per port, and the
//! command slots of a port (the C's `struct ahci_ccb`); the functions are [`super::ahci`].
//!
//! Upstream: sys/dev/ic/ahcivar.h @ 3ce1f3f79392
//! LZ: sys/dev/ic/ahcivar.rs@e8249449d905
//!
//! ## Deviations
//! - `AHCI_DEBUG` is not defined (`NO_AHCI_DEBUG`): `ap_name` does not exist and `PORTNAME(ap)`
//!   is the controller's name. `AHCI_COALESCE` is not defined: `ap_num` and the `sc_ccc_*`
//!   members do not exist. `ap_err_busy` always exists; only `kassert!` (`DIAGNOSTIC`) reads it.
//! - `sc_port_start` is gone: no attachment in the pinned tree sets it, so `ahci_port_start` is
//!   `ahci_default_port_start` (the `NULL` the C's `ahci_attach` replaces).
//!
//! ## Redesign
//! - N7.7b (U312-U316): the softc is two records. [`Hba`] is what does not change once the
//!   controller is reset (the registers, the DMA tag, the name, `sc_cap`, `sc_ncmds`,
//!   `sc_flags`, the config flags), built before any port; [`Ahci`] is the controller as the
//!   system holds it: the `Hba`, `sc_ports` as [`ReadMostly`] cells of counted [`Port`]s (the
//!   interrupt and atascsi read them, the attach and the detach write them) and
//!   `sc_atascsi`. The ports exist before the core, so a failed attach gives the registers
//!   back to the front (the C's `unmap`).
//! - `struct ahci_port`'s mutable half and its ccbs are one [`PortState`] inside the port's
//!   `Mutexed` at `IPL_BIO`: the C's `ap_ccb_mtx` (the free list) and the `splbio` and kernel
//!   lock that guard the rest (`ap_active`, `ap_sactive`, the pending list, `ap_state`) are
//!   one lock. The command list, the command tables, the received FIS area and the error
//!   scratch page are `DmaBuf`s of the state (`ahci_dmamem_alloc`, `dma_alloc(9)`), written
//!   and read through `DmaBuf::write` and `DmaBuf::read` with `ahcireg`'s `AbiPod` records.
//! - `struct ahci_ccb`, whose first member was the `struct ata_xfer` atascsi wrote, is a
//!   [`Slot`]: its map (an `XsMap`, which owns the SCSI transfer while it is loaded), the
//!   driver's own view of the command (`state`, `flags`, `pmp_port`, the D2H FIS) and the
//!   owned `AtaXfer` atascsi handed to `ata_cmd`, given back whole when the command is over
//!   (docs/IDIOMS.md, "An owned transfer through a host trait"). `ccb_done` is the closed
//!   enum [`CcbDone`]. The free and pending `TAILQ`s are two `IdxQueue`s over the slots
//!   through their one `entry` link, as the C's one `ccb_entry` serves both.
//! - Each slot's `stimeout` is an `MBox<Timeout>` of the [`Port`] (pinned where it is), set
//!   once per port with a counted [`SlotArg`] (`timeout_set` per command in the C); the
//!   cycle the argument makes (the core holds the port, the timeout the core) is broken by
//!   `ahci_port_free`, which deletes and clears every timeout first.
//! - An `ata_complete` the C calls under `splbio` is a bit of [`PortState::done`]: the
//!   transfers are taken out of their slots under the lock and given to atascsi after it is
//!   released (a completion may issue the next command on the same port).

use hal::cpu::intr::IPL_BIO;
use hal::dev::dma::DmaBuf;
use hal::dev::mmio::{Mmio, RegBlock};
use hal::mem::malloc::{MArc, MArray, MBox};
use hal::sync::mutex::Mutexed;
use hal::sync::slot::ReadMostly;

use crate::base::idxq::{IdxAdapter, IdxLink, IdxQueue};
use crate::dev::ata::atascsi::AtascsiRef;
use crate::dev::ata::atascsi_host::{AtaFisD2h, AtaState, AtaXfer};
use crate::dev::bus_dma::XsMap;
use crate::dev::ic::ahcireg::AHCI_MAX_PORTS;
use crate::dev::pci::pcivar::DmaRef;
use crate::time::timeout::Timeout;

/// `AP_S_NORMAL`.
pub const AP_S_NORMAL: u32 = 0;
/// `AP_S_PMP_PROBE`.
pub const AP_S_PMP_PROBE: u32 = 1;
/// `AP_S_PMP_PORT_PROBE`.
pub const AP_S_PMP_PORT_PROBE: u32 = 2;
/// `AP_S_ERROR_RECOVERY`.
pub const AP_S_ERROR_RECOVERY: u32 = 3;
/// `AP_S_FATAL_ERROR`.
pub const AP_S_FATAL_ERROR: u32 = 4;

/// `AHCI_F_NO_NCQ`.
pub const AHCI_F_NO_NCQ: i32 = 1 << 0;
/// `AHCI_F_IPMS_PROBE`: IPMS on a failed PMP probe.
pub const AHCI_F_IPMS_PROBE: i32 = 1 << 1;
/// `AHCI_F_NO_PMP`: the PMP capability ignored.
pub const AHCI_F_NO_PMP: i32 = 1 << 2;
/// `AHCI_F_NO_MSI`: MSI disabled.
pub const AHCI_F_NO_MSI: i32 = 1 << 3;

/// The global registers' block, the least a front maps (the ports' windows follow it).
pub struct AhciRegs;

impl RegBlock for AhciRegs {
    const SIZE: usize = 0x100;
}

/// How the controller's registers are reached (`sc_iot`, `sc_ioh`, `sc_ios`): the front's
/// mapping or, in the host tests, the scripted controller.
pub enum Regs {
    /// `bus_space_read_4`/`write_4` through the front's mapping.
    Hw(Mmio<AhciRegs>),
    /// The host tests' scripted controller.
    #[cfg(test)]
    Fake(&'static FakeHba),
}

impl Regs {
    /// `bus_space_read_4(iot, ioh, r)`.
    pub(crate) fn read(&self, r: usize) -> u32 {
        match self {
            Regs::Hw(m) => m.read_at::<u32>(r),
            #[cfg(test)]
            Regs::Fake(f) => f.read(r),
        }
    }

    /// `bus_space_write_4(iot, ioh, r, v)`.
    pub(crate) fn write(&self, r: usize, v: u32) {
        match self {
            Regs::Hw(m) => m.write_at::<u32>(r, v),
            #[cfg(test)]
            Regs::Fake(f) => f.write(r, v),
        }
    }

    /// `sc_ios`: the mapping's length, which a port's window must fit in
    /// (`bus_space_subregion`).
    pub(crate) fn len(&self) -> usize {
        match self {
            Regs::Hw(m) => m.len(),
            #[cfg(test)]
            Regs::Fake(f) => f.len(),
        }
    }

    /// `bus_space_unmap(iot, ioh, ios)`: the front's mapping given back (the scripted
    /// controller has none).
    pub(crate) fn unmap(self) {
        match self {
            Regs::Hw(m) => crate::dev::pci::pci_map::pci_mapreg_unmap(m),
            #[cfg(test)]
            Regs::Fake(_) => {}
        }
    }
}

/// What does not change in a controller once `ahci_init` has reset it: the part of `struct
/// ahci_softc` every function reads.
pub struct Hba {
    /// `sc_iot`, `sc_ioh`, `sc_ios`.
    pub(crate) regs: Regs,
    /// `sc_dmat`.
    pub(crate) dmat: DmaRef,
    /// `sc_dev.dv_xname`.
    pub(crate) xname: [u8; 16],
    /// `sc_dev.dv_cfdata->cf_flags`: bit 0 forces the first generation's speed.
    pub(crate) cf_flags: i32,
    /// `sc_flags`: `AHCI_F_*`, the front's quirks.
    pub(crate) flags: i32,
    /// `sc_cap`: CAP as `ahci_attach` read it after the reset.
    pub(crate) cap: u32,
    /// `sc_ncmds`: the command slots of every port, at least 2.
    pub(crate) ncmds: usize,
}

/// `ccb_done`: what a slot's completion runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CcbDone {
    /// `ahci_ata_cmd_done`: atascsi's command.
    Ata,
    /// `ahci_pmp_cmd_done`: a port multiplier's register or reset command.
    Pmp,
    /// `ahci_empty_done`: the error recovery's command.
    Empty,
}

/// What a slot's PRDT was loaded from (`ahci_load_prdt`), for `ahci_unload_prdt`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Load {
    /// Nothing (`datalen` 0).
    None,
    /// The SCSI transfer of the slot's `AtaXfer`, held by the slot's map.
    Map,
    /// The `AtaXfer`'s own buffer (`AtaData::Owned`).
    Owned,
    /// The port's error scratch page (the NCQ log page).
    Scratch,
}

/// `struct ahci_ccb`: one command slot of a port.
pub(crate) struct Slot {
    /// `ccb_dmamap`.
    pub(crate) map: XsMap,
    /// The transfer atascsi issued on the slot, from `ata_cmd` to its completion.
    pub(crate) xa: Option<AtaXfer>,
    /// `ccb_xa.state`.
    pub(crate) state: AtaState,
    /// `ccb_xa.flags`: `ATA_F_*`.
    pub(crate) flags: u32,
    /// `ccb_xa.pmp_port`.
    pub(crate) pmp_port: u8,
    /// `ccb_xa.rfis`: the D2H FIS kept for the command (`ATA_F_GET_RFIS`, an error).
    pub(crate) rfis: AtaFisD2h,
    /// `ccb_xa.datalen`.
    pub(crate) datalen: usize,
    /// What the PRDT holds.
    pub(crate) load: Load,
    /// `ccb_done`.
    pub(crate) done: CcbDone,
    /// `ccb_entry`: the free or the pending list.
    pub(crate) entry: IdxLink,
}

/// `ap_ccb_free`'s link.
pub(crate) struct FreeQ;

impl IdxAdapter for FreeQ {
    type Elem = Slot;
    fn link(e: &Slot) -> &IdxLink {
        &e.entry
    }
    fn link_mut(e: &mut Slot) -> &mut IdxLink {
        &mut e.entry
    }
}

/// `ap_ccb_pending`'s link (the same `ccb_entry`: a slot is on one list at most).
pub(crate) struct PendQ;

impl IdxAdapter for PendQ {
    type Elem = Slot;
    fn link(e: &Slot) -> &IdxLink {
        &e.entry
    }
    fn link_mut(e: &mut Slot) -> &mut IdxLink {
        &mut e.entry
    }
}

/// `struct ahci_port`'s members that change, under the port's lock.
pub(crate) struct PortState {
    /// `ap_ccbs`, `sc_ncmds` of them.
    pub(crate) slots: MArray<Slot>,
    /// `ap_ccb_free`.
    pub(crate) free: IdxQueue<FreeQ>,
    /// `ap_ccb_pending`.
    pub(crate) pending: IdxQueue<PendQ>,
    /// `ap_active`: the standard commands on the chip.
    pub(crate) active: u32,
    /// `ap_active_cnt`: how many (at most 2).
    pub(crate) active_cnt: u32,
    /// `ap_sactive`: the NCQ commands on the chip.
    pub(crate) sactive: u32,
    /// `ap_pmp_ncq_port`: the port multiplier port the NCQ commands are for.
    pub(crate) pmp_ncq_port: u8,
    /// `ap_state`: `AP_S_*`.
    pub(crate) state: u32,
    /// `ap_pmp_ports`: the port multiplier's ports, 0 without one.
    pub(crate) pmp_ports: i32,
    /// `ap_pmp_ignore_ifs`.
    pub(crate) pmp_ignore_ifs: bool,
    /// `ap_err_busy` (`DIAGNOSTIC`): the error slot is taken.
    pub(crate) err_busy: bool,
    /// `ap_err_saved_sactive`.
    pub(crate) err_saved_sactive: u32,
    /// `ap_err_saved_active`.
    pub(crate) err_saved_active: u32,
    /// `ap_err_saved_active_cnt`.
    pub(crate) err_saved_active_cnt: u32,
    /// `ap_saved_cmd`: CMD across a port reset.
    pub(crate) saved_cmd: u32,
    /// `ap_dmamem_rfis` (`ap_rfis` is its memory).
    pub(crate) rfis: DmaBuf,
    /// `ap_dmamem_cmd_list`: a command header per slot.
    pub(crate) cmd_list: DmaBuf,
    /// `ap_dmamem_cmd_table`: a command table per slot.
    pub(crate) cmd_table: DmaBuf,
    /// `ap_err_scratch`: the NCQ error log page's memory.
    pub(crate) err_scratch: DmaBuf,
    /// The slots whose transfer is over and owed to atascsi (`ata_complete`), given back
    /// once the lock is released.
    pub(crate) done: u32,
}

/// `struct ahci_port`: an implemented port with a device, counted by the core's table and
/// by whoever works on it.
pub struct Port {
    /// `ap_port`: the port's number (its register window, `AHCI_PORT_REGION`).
    pub(crate) num: usize,
    /// The rest, behind `ap_ccb_mtx` and `splbio`.
    pub(crate) st: Mutexed<PortState>,
    /// Each slot's `ccb_xa.stimeout`.
    pub(crate) tmo: MArray<MBox<Timeout>>,
}

/// A slot's timeout argument (`timeout_set(&xa->stimeout, ahci_ata_cmd_timeout, ccb)`).
pub(crate) struct SlotArg {
    /// The controller.
    pub(crate) sc: MArc<Ahci>,
    /// The port's number.
    pub(crate) port: usize,
    /// The slot.
    pub(crate) slot: usize,
}

/// `struct ahci_softc` as the front and atascsi hold it.
pub struct Ahci {
    /// What does not change.
    pub(crate) hba: Hba,
    /// `sc_ports`.
    pub(crate) ports: [ReadMostly<Option<MArc<Port>>>; AHCI_MAX_PORTS],
    /// `sc_atascsi`: taken by the detach once atascsi is gone (it holds the core back).
    pub(crate) atascsi: Mutexed<Option<AtascsiRef>>,
}

impl Ahci {
    /// A core over `hba` with the ports `ahci_attach` kept.
    pub(crate) fn new(hba: Hba, ports: &mut [Option<MArc<Port>>; AHCI_MAX_PORTS]) -> Ahci {
        Ahci {
            hba,
            ports: core::array::from_fn(|i| ReadMostly::new(ports[i].take())),
            atascsi: Mutexed::new(IPL_BIO, None),
        }
    }
}

/// The atascsi methods' cookie (`aaa_cookie`): the core, for `AtaHost`.
pub(crate) struct AhciHost(pub(crate) MArc<Ahci>);
/// Host tests: how the scripted controller answers a command issued on a port (a `CI` write).
#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FakeMode {
    /// Done at once: its bits leave `CI` and `SACT`, the port's and the controller's
    /// interrupt status say so.
    Complete,
    /// Left on the chip.
    Hang,
    /// A task file error naming this slot in `CMD.CCS`, the command left on the chip; the
    /// commands after it complete.
    Tfes(u32),
}

/// Host tests: one port of the scripted controller.
#[cfg(test)]
pub(crate) struct FakePort {
    /// The window's registers, by word.
    pub(crate) r: [u32; 32],
    /// How a command is answered.
    pub(crate) mode: FakeMode,
    /// A device answers a COMRESET.
    pub(crate) present: bool,
    /// The `CI` writes, in order.
    pub(crate) issued: std::vec::Vec<u32>,
    /// The indexes in `issued` of the `CI` writes left on the chip whatever `mode` says.
    pub(crate) hang: std::vec::Vec<usize>,
    /// A `CI` write made while `CMD.ST` is clear is dropped, as a controller may (AHCI 1.3.1
    /// leaves such a write unspecified: `PxCI` is valid only while `PxCMD.ST` is set); it is
    /// still counted in `issued`. Otherwise the controller keeps its bits and runs them when
    /// ST is set (`kept`).
    pub(crate) st_gate: bool,
    /// The `CI` bits written while `CMD.ST` was clear and kept, run (as `mode` says, when it
    /// is `Complete`) when ST is set; forgotten when ST is cleared, with `CI`.
    pub(crate) kept: u32,
}

/// Host tests: the scripted controller's registers.
#[cfg(test)]
pub(crate) struct FakeState {
    /// The global registers, by word.
    pub(crate) glob: [u32; 64],
    /// The ports.
    pub(crate) ports: [FakePort; AHCI_MAX_PORTS],
    /// The mapping's length.
    pub(crate) len: usize,
}

/// Host tests: a scripted AHCI controller (registers only: what it would write in host
/// memory the tests write themselves).
#[cfg(test)]
pub struct FakeHba(std::sync::Mutex<FakeState>);

#[cfg(test)]
impl FakeHba {
    /// A controller of `cap` and implemented ports `pi`, AHCI 1.0, a disk on every port that
    /// answers every command at once.
    pub(crate) fn make(cap: u32, pi: u32) -> &'static FakeHba {
        use crate::dev::ic::ahcireg::{
            AHCI_PREG_SIG, AHCI_PREG_SSTS, AHCI_PREG_TFD, AHCI_REG_CAP, AHCI_REG_PI, AHCI_REG_VS,
            AHCI_REG_VS_1_0,
        };
        let mut glob = [0u32; 64];
        glob[AHCI_REG_CAP / 4] = cap;
        glob[AHCI_REG_PI / 4] = pi;
        glob[AHCI_REG_VS / 4] = AHCI_REG_VS_1_0;
        let ports = core::array::from_fn(|_| {
            let mut r = [0u32; 32];
            r[AHCI_PREG_SSTS / 4] = FAKE_SSTS_UP;
            r[AHCI_PREG_SIG / 4] = 0x0000_0101;
            r[AHCI_PREG_TFD / 4] = 0x50;
            FakePort {
                r,
                mode: FakeMode::Complete,
                present: true,
                issued: std::vec::Vec::new(),
                hang: std::vec::Vec::new(),
                st_gate: false,
                kept: 0,
            }
        });
        std::boxed::Box::leak(std::boxed::Box::new(FakeHba(std::sync::Mutex::new(
            FakeState {
                glob,
                ports,
                len: 0x100 + AHCI_MAX_PORTS * 0x80,
            },
        ))))
    }

    /// The registers, to script or to read.
    pub(crate) fn ctl(&self) -> std::sync::MutexGuard<'_, FakeState> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// A register.
    fn read(&self, r: usize) -> u32 {
        let st = self.ctl();
        if r < 0x100 {
            st.glob[r / 4]
        } else {
            st.ports[(r - 0x100) / 0x80].r[((r - 0x100) % 0x80) / 4]
        }
    }

    /// A register written, and what the controller does about it.
    fn write(&self, r: usize, v: u32) {
        use crate::dev::ic::ahcireg::{
            AHCI_PREG_CI, AHCI_PREG_CMD, AHCI_PREG_CMD_CLO, AHCI_PREG_CMD_CR, AHCI_PREG_CMD_FR,
            AHCI_PREG_CMD_FRE, AHCI_PREG_CMD_ICC, AHCI_PREG_CMD_ST, AHCI_PREG_IS,
            AHCI_PREG_IS_DHRS, AHCI_PREG_IS_SDBS, AHCI_PREG_IS_TFES, AHCI_PREG_SACT,
            AHCI_PREG_SCTL, AHCI_PREG_SCTL_DET, AHCI_PREG_SCTL_DET_INIT, AHCI_PREG_SERR,
            AHCI_PREG_SSTS, AHCI_PREG_TFD, AHCI_REG_CAP, AHCI_REG_CAP_SMPS, AHCI_REG_CAP_SSS,
            AHCI_REG_GHC, AHCI_REG_GHC_HR, AHCI_REG_IS,
        };
        let mut st = self.ctl();
        if r < 0x100 {
            match r {
                AHCI_REG_GHC => st.glob[r / 4] = v & !AHCI_REG_GHC_HR,
                // Only the HwInit bits of CAP take a write.
                AHCI_REG_CAP => {
                    let keep = AHCI_REG_CAP_SMPS | AHCI_REG_CAP_SSS;
                    st.glob[r / 4] = (st.glob[r / 4] & !keep) | (v & keep);
                }
                AHCI_REG_IS => st.glob[r / 4] &= !v,
                _ => st.glob[r / 4] = v,
            }
            return;
        }
        let p = (r - 0x100) / 0x80;
        let off = (r - 0x100) % 0x80;
        let mut raise = false;
        {
            let fp = &mut st.ports[p];
            let w = &mut fp.r;
            match off {
                AHCI_PREG_IS | AHCI_PREG_SERR => w[off / 4] &= !v,
                AHCI_PREG_CMD => {
                    let ccs = w[off / 4] & FAKE_CCS;
                    let mut c = v & !(AHCI_PREG_CMD_CLO
                        | AHCI_PREG_CMD_ICC
                        | AHCI_PREG_CMD_CR
                        | AHCI_PREG_CMD_FR
                        | FAKE_CCS);
                    if c & AHCI_PREG_CMD_ST != 0 {
                        c |= AHCI_PREG_CMD_CR;
                        // The commands kept while ST was clear run now.
                        let run = core::mem::take(&mut fp.kept);
                        if run != 0 && w[off / 4] & AHCI_PREG_CMD_ST == 0 {
                            let ncq = w[AHCI_PREG_SACT / 4] & run != 0;
                            w[AHCI_PREG_CI / 4] &= !run;
                            w[AHCI_PREG_SACT / 4] &= !run;
                            w[AHCI_PREG_IS / 4] |= if ncq {
                                AHCI_PREG_IS_SDBS
                            } else {
                                AHCI_PREG_IS_DHRS
                            };
                            raise = true;
                        }
                    } else {
                        w[AHCI_PREG_CI / 4] = 0;
                        w[AHCI_PREG_SACT / 4] = 0;
                        fp.kept = 0;
                    }
                    if c & AHCI_PREG_CMD_FRE != 0 {
                        c |= AHCI_PREG_CMD_FR;
                    }
                    w[off / 4] = c | ccs;
                }
                AHCI_PREG_SCTL => {
                    w[off / 4] = v;
                    if v & AHCI_PREG_SCTL_DET == AHCI_PREG_SCTL_DET_INIT {
                        w[AHCI_PREG_SSTS / 4] = 0;
                    } else if fp.present {
                        w[AHCI_PREG_SSTS / 4] = FAKE_SSTS_UP;
                        w[AHCI_PREG_TFD / 4] = 0x50;
                    }
                }
                AHCI_PREG_SACT => w[off / 4] |= v,
                AHCI_PREG_CI if w[AHCI_PREG_CMD / 4] & AHCI_PREG_CMD_ST == 0 => {
                    let hung = fp.hang.contains(&fp.issued.len());
                    fp.issued.push(v);
                    if !fp.st_gate {
                        w[off / 4] |= v;
                        if !hung && fp.mode == FakeMode::Complete {
                            fp.kept |= v;
                        }
                    }
                }
                AHCI_PREG_CI => {
                    let mode = if fp.hang.contains(&fp.issued.len()) {
                        FakeMode::Hang
                    } else {
                        fp.mode
                    };
                    fp.issued.push(v);
                    w[off / 4] |= v;
                    match mode {
                        FakeMode::Complete => {
                            let ncq = w[AHCI_PREG_SACT / 4] & v != 0;
                            w[off / 4] &= !v;
                            w[AHCI_PREG_SACT / 4] &= !v;
                            w[AHCI_PREG_IS / 4] |= if ncq {
                                AHCI_PREG_IS_SDBS
                            } else {
                                AHCI_PREG_IS_DHRS
                            };
                            raise = true;
                        }
                        FakeMode::Hang => {}
                        FakeMode::Tfes(ccs) => {
                            fp.mode = FakeMode::Complete;
                            w[AHCI_PREG_IS / 4] |= AHCI_PREG_IS_TFES;
                            w[AHCI_PREG_TFD / 4] = 0x51;
                            w[AHCI_PREG_CMD / 4] = (w[AHCI_PREG_CMD / 4] & !FAKE_CCS) | (ccs << 8);
                            raise = true;
                        }
                    }
                }
                _ => w[off / 4] = v,
            }
        }
        if raise {
            st.glob[AHCI_REG_IS / 4] |= 1 << p;
        }
    }

    /// The mapping's length.
    fn len(&self) -> usize {
        self.ctl().len
    }
}

/// Host tests: SSTS of a port whose device answered (`DET` 3, generation 1, active).
#[cfg(test)]
pub(crate) const FAKE_SSTS_UP: u32 = 0x113;

/// Host tests: CMD's `CCS` field.
#[cfg(test)]
const FAKE_CCS: u32 = 0x1f00;
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // Host tests of the scripted controller the driver's tests run over: its register
    // routing and the behaviours they rely on.

    use std::assert_eq;

    use super::*;
    use crate::dev::ic::ahcireg::{
        AHCI_PREG_CI, AHCI_PREG_CMD, AHCI_PREG_CMD_CR, AHCI_PREG_CMD_ST, AHCI_PREG_IS,
        AHCI_PREG_IS_DHRS, AHCI_PREG_SCTL, AHCI_PREG_SCTL_DET_INIT, AHCI_PREG_SSTS, AHCI_REG_CAP,
        AHCI_REG_CAP_SSS, AHCI_REG_GHC, AHCI_REG_GHC_AE, AHCI_REG_GHC_HR, AHCI_REG_IS,
        ahci_port_region,
    };

    #[test]
    fn fake_controller_registers() {
        let f = FakeHba::make(7 << 8, 1);
        let r = Regs::Fake(f);
        assert_eq!(r.len(), 0x100 + AHCI_MAX_PORTS * 0x80);
        // The reset bit clears itself; CAP takes only its HwInit bits.
        r.write(AHCI_REG_GHC, AHCI_REG_GHC_HR | AHCI_REG_GHC_AE);
        assert_eq!(r.read(AHCI_REG_GHC), AHCI_REG_GHC_AE);
        r.write(AHCI_REG_CAP, AHCI_REG_CAP_SSS);
        assert_eq!(r.read(AHCI_REG_CAP), (7 << 8) | AHCI_REG_CAP_SSS);
        // A COMRESET drops the link, its end brings the device back.
        let p = ahci_port_region(0);
        r.write(p + AHCI_PREG_SCTL, AHCI_PREG_SCTL_DET_INIT);
        assert_eq!(r.read(p + AHCI_PREG_SSTS), 0);
        r.write(p + AHCI_PREG_SCTL, 0);
        assert_eq!(r.read(p + AHCI_PREG_SSTS), FAKE_SSTS_UP);
        // ST runs the port; a command is answered at once and raises the interrupts.
        r.write(p + AHCI_PREG_CMD, AHCI_PREG_CMD_ST);
        assert_eq!(
            r.read(p + AHCI_PREG_CMD),
            AHCI_PREG_CMD_ST | AHCI_PREG_CMD_CR
        );
        r.write(p + AHCI_PREG_CI, 1 << 3);
        assert_eq!(r.read(p + AHCI_PREG_CI), 0);
        assert_eq!(r.read(p + AHCI_PREG_IS), AHCI_PREG_IS_DHRS);
        assert_eq!(r.read(AHCI_REG_IS), 1);
        // The status registers are write-one-to-clear.
        r.write(p + AHCI_PREG_IS, AHCI_PREG_IS_DHRS);
        r.write(AHCI_REG_IS, 1);
        assert_eq!((r.read(p + AHCI_PREG_IS), r.read(AHCI_REG_IS)), (0, 0));
        assert_eq!(f.ctl().ports[0].issued, [1u32 << 3]);
    }
}
/* </TESTS> */
