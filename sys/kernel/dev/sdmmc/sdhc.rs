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
//! `sdhc(4)`: the SD Host Controller driver, based on the SD Host Controller Standard
//! Simplified Specification Version 1.00 (www.sdcard.org).
//!
//! Upstream: sys/dev/sdmmc/sdhc.c @ 3ce1f3f79392
//! LZ: sys/dev/sdmmc/sdhc.rs@e8249449d905
//!
//! An attachment (`sdhc_pci`, ...) maps one standard register set per slot and calls
//! [`sdhc_host_found`], which resets the host, reads its capabilities (spec version, base
//! clock, voltages, block length, ADMA2), allocates the ADMA2 descriptor page and attaches the
//! `sdmmc(4)` bus with the host as its [`SdmmcChip`]. Commands are started by writing the
//! command register; their completion, the buffer-ready events and the DMA completion are
//! waited for by sleeping on the host's soft interrupt status (polling the status register
//! while cold), which [`sdhc_intr`] fills.
//!
//! ## Deviations
//! - Bug 1800 (docs/OPENBSD_BUGS.md): a host whose bus does not attach is dropped with its
//!   ADMA2 descriptor page, which the C leaks (it frees the host, never the page, its map
//!   or its segment).
//! - Bug 1804: a command's block count is computed in `usize` and checked against
//!   `SDHC_BLOCK_COUNT_MAX` before it is narrowed to the 16-bit register, where the C
//!   narrows first (65,636 one-byte blocks become 100 and pass its check); a command with
//!   data and a block length of 0, which the C divides by, and a block size past 16 bits,
//!   which it truncates, are `EINVAL` too, without a message (the C has none to print).
//! - Bug 1807: a card event or a card interrupt before the bus is attached (the C passes the
//!   NULL `hp->sdmmc` on; LZ panicked) is dropped: the bus's thread discovers the card when
//!   it starts (`sdmmc.c`'s `sdmmc_task_thread`). `sdhc_needs_discover` skips a host without
//!   a bus for the same reason.
//! - Bug 1810: a cold wait that ends on an error or a time-out soft-resets the command and
//!   data lines and returns 0, as the warm one does; the C's `sdhc_wait_intr_cold` returns
//!   the status with `SDHC_ERROR_INTERRUPT` set, which `sdhc_exec_command` and
//!   `sdhc_transfer_data` take for success.
//! - `sdhc_host_found`'s 1 for an unknown or out-of-range base clock is `EIO`; a failed bus
//!   attach is `Ok`, as the C's 0.
//! - A command whose DMA segments and terminator do not fit the descriptor page is `EINVAL`
//!   (unreachable: the bus loads at most `SDMMC_MAXNSEGS`, 17, of the page's 341).
//! - `sdhc_hibernate_init` is not written: HIBERNATE is not compiled (N10, with the amd64
//!   kernel that has it).
//! - Not configured: `SDHC_DEBUG` (`sdhc_dump_regs`, the `DPRINTF`s). `DIAGNOSTIC` is feature
//!   `diagnostic` (`bus_clock`'s "command in progress", `bus_width`'s `KASSERT`).
//!
//! ## Redesign
//! - LZ's `SdhcHost` (malloc'd and written in place, every member a `Cell`, handed to the bus
//!   as a raw `sdmmc_chipset_handle_t`, `sdmmc` a raw device pointer, the ADMA2 page a raw
//!   address written with `write_volatile`) -> a counted [`SdhcHost`]: the registers and what
//!   the capabilities say are fixed or set once before the bus attaches (atomics, written
//!   before the bus can call the host); what the interrupt and the command path share
//!   (`intr_status`, `intr_error_status`, the registers saved at suspend, the descriptor
//!   page) is [`HostState`] inside a `Mutexed` at `IPL_SDMMC`, the C's `splsdmmc()`; the bus
//!   is a counted `ReadMostly` cell written at `IPL_SDMMC` once `config_found` returns. The
//!   bus gets the host as a boxed [`SdhcChip`] (`sdhc_functions` with its handle).
//! - The ADMA2 page is a `DmaBuf` (the C's `bus_dmamem_alloc`, `_map`, `bus_dmamap_create`,
//!   `_load`), its descriptors written with `DmaBuf::write` at the segment's index and freed
//!   with the host. A command's data is `CmdData`: the bus's loaded segments or a slice the
//!   PIO loop fills or drains four bytes a register access.
//! - The 32-bit access mode's shadow registers go: the block size, block count and transfer
//!   mode shadows were only ever read back by the command register's write that follows
//!   them in `sdhc_start_command`, so that sequence is one function ([`Hregs::command`]) that
//!   writes the C's words in the C's order; `sdhc_write_2` of one of those four registers in
//!   that mode is a broken precondition.
//! - The C's `splsdmmc()` sections that touch no host state (`host_reset`, `bus_power`,
//!   `bus_clock`, `bus_width`) raise the level with a guard; those that do take the mutex. A
//!   DMA transfer waits for its interrupts and syncs the page under one hold of the mutex
//!   (one spl pair where the C takes one per wait); a failed wait gives the mutex up for the
//!   soft reset, whose delays may sleep. `sdhc_wait_intr_cold` holds the mutex for its
//!   polling loop (the C's has no spl: nothing else runs while cold).
//! - The interrupt acknowledges and folds its status into the host's under one hold of the
//!   mutex and wakes the command path once; card events go to the bus after the mutex is
//!   left (lock order: the host's state is a leaf).
//! - Cost against the C: a card event or an SDIO card interrupt reads the bus cell (one
//!   `ReadMostly` reader count pair the C's plain pointer does not take); a command's path
//!   takes the C's spl transitions or one fewer (above). `sdhc_intr` takes the host's
//!   state mutex once per host that reports command or error bits, where the C's
//!   `hp->intr_status |=` relied on the kernel lock. [`Sdhc::host`] clones a handle (one
//!   atomic count pair) per host and call in `sdhc_activate`, `sdhc_shutdown` and
//!   `sdhc_needs_discover`, where the C reads `sc_host[n]`; none is a hot path. The bus's
//!   PIO bounce is `sdmmc_mem`'s. All are N12's (`docs/ROADMAP.md`).

use alloc::boxed::Box;
use core::sync::atomic::{AtomicI32, AtomicU32, AtomicUsize, Ordering};

use hal::cpu::intr::splraise;
use hal::dev::dma::{DmaBuf, DmaReq, DmaSeg, DmaSync};
use hal::mem::malloc::{M_WAITOK, MArc};
use hal::sync::mutex::{Mutexed, MutexedGuard};
use hal::sync::sleep::{PWAIT, cold, wakeup};
use hal::sync::slot::{LoanSlot, ReadMostly};
use sysdefs::base::errno::Errno;
use sysdefs::base::param::PAGE_SIZE;

use crate::assert::{kassert, kpanic};
use crate::base::prf::printf;
use crate::dev::autoconf::{config_activate_children, config_found};
use crate::dev::device::{Aux, DVACT_POWERDOWN, DVACT_RESUME, DVACT_SUSPEND, M_DEVBUF};
use crate::dev::sdmmc::sdhcreg::{
    SDHC_1_8V_SIGNAL_EN, SDHC_4BIT_MODE, SDHC_8BIT_MODE, SDHC_8BIT_MODE_SUPP, SDHC_64BIT_DMA_SUPP,
    SDHC_ADMA_SYSTEM_ADDR, SDHC_ADMA2_ACT_TRANS, SDHC_ADMA2_END, SDHC_ADMA2_SUPP, SDHC_ADMA2_VALID,
    SDHC_ARGUMENT, SDHC_AUTO_CMD12_ENABLE, SDHC_BLOCK_COUNT, SDHC_BLOCK_COUNT_ENABLE,
    SDHC_BLOCK_COUNT_MAX, SDHC_BLOCK_GAP_EVENT, SDHC_BLOCK_SIZE, SDHC_BUFFER_READ_ENABLE,
    SDHC_BUFFER_READ_READY, SDHC_BUFFER_WRITE_ENABLE, SDHC_BUFFER_WRITE_READY, SDHC_BUS_POWER,
    SDHC_CAPABILITIES, SDHC_CAPABILITIES2, SDHC_CARD_INSERTED, SDHC_CARD_INSERTION,
    SDHC_CARD_INTERRUPT, SDHC_CARD_REMOVAL, SDHC_CLOCK_CTL, SDHC_CMD_INHIBIT_MASK,
    SDHC_CMD_TIMEOUT_ERROR, SDHC_COMMAND, SDHC_COMMAND_COMPLETE, SDHC_COMMAND_INDEX_MASK,
    SDHC_COMMAND_INDEX_SHIFT, SDHC_CRC_CHECK_ENABLE, SDHC_DATA, SDHC_DATA_PRESENT_SELECT,
    SDHC_DATA_TIMEOUT_ERROR, SDHC_DDR50_SUPP, SDHC_DMA_ENABLE, SDHC_DMA_INTERRUPT, SDHC_DMA_SELECT,
    SDHC_DMA_SELECT_ADMA32, SDHC_DMA_SELECT_ADMA64, SDHC_EINTR_SIGNAL_EN, SDHC_EINTR_SIGNAL_MASK,
    SDHC_EINTR_STATUS, SDHC_EINTR_STATUS_EN, SDHC_EINTR_STATUS_MASK, SDHC_ERROR_INTERRUPT,
    SDHC_HIGH_SPEED, SDHC_HIGH_SPEED_SUPP, SDHC_HOST_CTL, SDHC_HOST_CTL_VERSION, SDHC_HOST_CTL2,
    SDHC_INDEX_CHECK_ENABLE, SDHC_INTCLK_ENABLE, SDHC_INTCLK_STABLE, SDHC_LED_ON,
    SDHC_MAX_BLK_LEN_512, SDHC_MAX_BLK_LEN_1024, SDHC_MAX_BLK_LEN_2048, SDHC_MAX_BLK_LEN_MASK,
    SDHC_MAX_BLK_LEN_SHIFT, SDHC_MULTI_BLOCK_MODE, SDHC_NINTR_SIGNAL_EN, SDHC_NINTR_STATUS,
    SDHC_NINTR_STATUS_EN, SDHC_NINTR_STATUS_MASK, SDHC_NO_RESPONSE, SDHC_POWER_CTL,
    SDHC_PRESENT_STATE, SDHC_READ_MODE, SDHC_RESET_ALL, SDHC_RESET_CMD, SDHC_RESET_DAT,
    SDHC_RESP_LEN_48, SDHC_RESP_LEN_48_CHK_BUSY, SDHC_RESP_LEN_136, SDHC_RESPONSE,
    SDHC_SDCLK_DIV_MAX, SDHC_SDCLK_DIV_MAX_V3, SDHC_SDCLK_ENABLE, SDHC_SOFTWARE_RESET,
    SDHC_SPEC_V3, SDHC_SPEC_VERS_4_10, SDHC_SPEC_VERS_4_20, SDHC_TIMEOUT_CTL, SDHC_TIMEOUT_MAX,
    SDHC_TRANSFER_COMPLETE, SDHC_TRANSFER_MODE, SDHC_UHS_MODE_SELECT_DDR50,
    SDHC_UHS_MODE_SELECT_MASK, SDHC_VOLTAGE_1_8V, SDHC_VOLTAGE_3_0V, SDHC_VOLTAGE_3_3V,
    SDHC_VOLTAGE_SHIFT, SDHC_VOLTAGE_SUPP_1_8V, SDHC_VOLTAGE_SUPP_3_0V, SDHC_VOLTAGE_SUPP_3_3V,
    SdhcAdma2Descriptor32, SdhcAdma2Descriptor64, sdhc_base_freq_khz, sdhc_base_freq_khz_v3,
    sdhc_sdclk_div, sdhc_sdclk_div_v3, sdhc_spec_version,
};
use crate::dev::sdmmc::sdhcvar::{
    Regs, SDHC_F_32BIT_ACCESS, SDHC_F_NO_HS_BIT, SDHC_F_NONREMOVABLE, SDHC_F_NOPWR0, Sdhc,
};
use crate::dev::sdmmc::sdmmc::{sdmmc_core, sdmmc_delay, sdmmc_needs_discover};
use crate::dev::sdmmc::sdmmc_io::sdmmc_card_intr;
use crate::dev::sdmmc::sdmmc_ioreg::SD_IO_RW_EXTENDED;
use crate::dev::sdmmc::sdmmcchip::{
    SDMMC_SDCLK_OFF, SDMMC_SIGNAL_VOLTAGE_180, SDMMC_SIGNAL_VOLTAGE_330, SDMMC_TIMING_LEGACY,
    SDMMC_TIMING_MMC_DDR52, SdmmcChip, SdmmcbusAttachArgs,
};
use crate::dev::sdmmc::sdmmcreg::{
    MMC_OCR_1_65V_1_95V, MMC_OCR_2_9V_3_0V, MMC_OCR_3_0V_3_1V, MMC_OCR_3_2V_3_3V, MMC_OCR_3_3V_3_4V,
};
use crate::dev::sdmmc::sdmmcvar::{
    CmdData, IPL_SDMMC, SCF_CMD_READ, SCF_ITSDONE, SCF_RSP_136, SCF_RSP_BSY, SCF_RSP_CRC,
    SCF_RSP_IDX, SCF_RSP_PRESENT, SMC_CAPS_4BIT_MODE, SMC_CAPS_8BIT_MODE, SMC_CAPS_DMA,
    SMC_CAPS_MMC_DDR52, SMC_CAPS_MMC_HIGHSPEED, SMC_CAPS_NONREMOVABLE, SMC_CAPS_SD_HIGHSPEED,
    SdmmcCommand, SdmmcCore,
};
use crate::time::clock::delay;

/* Timeouts in seconds */
/// `SDHC_COMMAND_TIMEOUT`.
pub const SDHC_COMMAND_TIMEOUT: u64 = 1;
/// `SDHC_BUFFER_TIMEOUT`.
pub const SDHC_BUFFER_TIMEOUT: u64 = 1;
/// `SDHC_TRANSFER_TIMEOUT`.
pub const SDHC_TRANSFER_TIMEOUT: u64 = 1;
/// `SDHC_DMA_TIMEOUT`.
pub const SDHC_DMA_TIMEOUT: u64 = 3;

/* flag values */
/// `SHF_USE_DMA`: the host moves data by ADMA2.
pub const SHF_USE_DMA: i32 = 0x0001;
/// `SHF_USE_DMA64`: with 64-bit descriptors.
pub const SHF_USE_DMA64: i32 = 0x0002;
/// `SHF_USE_32BIT_ACCESS`: the registers take 32-bit accesses only.
pub const SHF_USE_32BIT_ACCESS: i32 = 0x0004;

/// Nanoseconds in a second, for the waits' time-outs.
const NSEC_PER_SEC: u64 = 1_000_000_000;

/// `HREAD*`/`HWRITE*` (`sdhc_read_1`, `_2`, `sdhc_write_1`, `_2`): a slot's registers, read
/// and written as the controller takes them. On a controller with 32-bit access only an 8-
/// or 16-bit access is a read-modify-write of the word that holds it.
pub struct Hregs {
    /// `iot`, `ioh`.
    regs: Regs,
    /// `SHF_USE_32BIT_ACCESS`.
    access32: bool,
}

impl Hregs {
    /// `sdhc_read_1`.
    fn read_1(&self, off: usize) -> u8 {
        if self.access32 {
            let reg = self.regs.read_4(off & !3);
            return (reg >> ((off & 3) * 8)) as u8;
        }
        self.regs.read_1(off)
    }

    /// `sdhc_read_2`.
    fn read_2(&self, off: usize) -> u16 {
        if self.access32 {
            let reg = self.regs.read_4(off & !2);
            return (reg >> ((off & 2) * 8)) as u16;
        }
        self.regs.read_2(off)
    }

    /// `HREAD4`.
    fn read_4(&self, off: usize) -> u32 {
        self.regs.read_4(off)
    }

    /// `sdhc_write_1`.
    fn write_1(&self, off: usize, v: u8) {
        if self.access32 {
            let shift = (off & 3) * 8;
            let mut reg = self.regs.read_4(off & !3);
            reg &= !(0xff << shift);
            reg |= u32::from(v) << shift;
            self.regs.write_4(off & !3, reg);
            return;
        }
        self.regs.write_1(off, v);
    }

    /// `sdhc_write_2` of a register other than the four [`Hregs::command`] writes (in the
    /// 32-bit mode the C keeps those in shadows the command register's write flushes).
    fn write_2(&self, off: usize, v: u16) {
        if self.access32 {
            if matches!(
                off,
                SDHC_BLOCK_SIZE | SDHC_BLOCK_COUNT | SDHC_TRANSFER_MODE | SDHC_COMMAND
            ) {
                kpanic(format_args!(
                    "sdhc_write_2: register {off:#x} is the command's (32-bit access)"
                ));
            }
            let shift = (off & 2) * 8;
            let mut reg = self.regs.read_4(off & !2);
            reg &= !(0xffff << shift);
            reg |= u32::from(v) << shift;
            self.regs.write_4(off & !2, reg);
            return;
        }
        self.regs.write_2(off, v);
    }

    /// `HWRITE4`.
    fn write_4(&self, off: usize, v: u32) {
        self.regs.write_4(off, v);
    }

    /// `HCLR1`.
    fn clr1(&self, off: usize, bits: u8) {
        self.write_1(off, self.read_1(off) & !bits);
    }

    /// `HSET1`.
    fn set1(&self, off: usize, bits: u8) {
        self.write_1(off, self.read_1(off) | bits);
    }

    /// `HCLR2`.
    fn clr2(&self, off: usize, bits: u16) {
        self.write_2(off, self.read_2(off) & !bits);
    }

    /// `HSET2`.
    fn set2(&self, off: usize, bits: u16) {
        self.write_2(off, self.read_2(off) | bits);
    }

    /// The end of `sdhc_start_command`: the transfer mode, block size, block count, argument
    /// and command registers written, the last one starting the command (1.5). With 32-bit
    /// access the C's shadows come out as the words it writes when the command register is
    /// written: the argument, then block size with count, then transfer mode with command.
    fn command(&self, mode: u16, blksize: u16, blkcount: u16, arg: u32, command: u16) {
        if self.access32 {
            self.regs.write_4(SDHC_ARGUMENT, arg);
            self.regs.write_4(
                SDHC_BLOCK_SIZE,
                (u32::from(blkcount) << 16) | u32::from(blksize),
            );
            self.regs.write_4(
                SDHC_TRANSFER_MODE,
                (u32::from(command) << 16) | u32::from(mode),
            );
            return;
        }
        self.regs.write_2(SDHC_TRANSFER_MODE, mode);
        self.regs.write_2(SDHC_BLOCK_SIZE, blksize);
        self.regs.write_2(SDHC_BLOCK_COUNT, blkcount);
        self.regs.write_4(SDHC_ARGUMENT, arg);
        self.regs.write_2(SDHC_COMMAND, command);
    }
}

/// What the interrupt and the command path of a host share: the C's members it reads and
/// writes at `splsdmmc()`.
pub struct HostState {
    /// `intr_status`: soft interrupt status.
    pub(crate) intr_status: u16,
    /// `intr_error_status`: soft error status.
    pub(crate) intr_error_status: u16,
    /// `regs`: the first registers, saved at suspend and restored at resume.
    pub(crate) regs: [u8; 14],
    /// `adma2` with `adma_map` and `adma_segs`: the descriptor page, with `SHF_USE_DMA`.
    pub(crate) adma2: Option<DmaBuf>,
}

/// `struct sdhc_host`: one SD card slot's standard register set and state.
pub struct SdhcHost {
    /// `sc`: the host controller.
    sc: MArc<Sdhc>,
    /// `iot`, `ioh` with `SHF_USE_32BIT_ACCESS`.
    r: Hregs,
    /// `version`: the specification version register.
    version: u16,
    /// `clkbase`: base clock frequency in kHz (set before the bus attaches).
    clkbase: AtomicU32,
    /// `maxblklen`: maximum block length (set before the bus attaches).
    maxblklen: AtomicUsize,
    /// `flags`: `SHF_*` (set before the bus attaches).
    flags: AtomicI32,
    /// `ocr`: the OCR the capabilities give (set before the bus attaches).
    ocr: AtomicU32,
    /// What the interrupt shares, at `IPL_SDMMC`.
    st: Mutexed<HostState>,
    /// `sdmmc`: the bus's core, once `config_found` returned it.
    sdmmc: ReadMostly<Option<MArc<SdmmcCore>>>,
}

impl SdhcHost {
    /// `ISSET(hp->flags, f)`.
    fn has_flag(&self, f: i32) -> bool {
        self.flags.load(Ordering::Relaxed) & f != 0
    }

    /// `SDHC_SPEC_VERSION(hp->version)`.
    fn spec(&self) -> u16 {
        sdhc_spec_version(self.version)
    }

    /// `&hp->intr_status`, the command path's wait channel.
    fn chan(&self) -> *const Mutexed<HostState> {
        &raw const self.st
    }

    /// The controller the host belongs to.
    pub fn sc(&self) -> &Sdhc {
        &self.sc
    }

    /// What the interrupt shares (the host tests' window on it).
    #[cfg(test)]
    pub(crate) fn state(&self) -> hal::sync::mutex::MutexedGuard<'_, HostState> {
        self.st.lock()
    }
}

/// `sdhc_functions` with its handle (`saa.sct`, `saa.sch`): a host as the bus's chip.
pub struct SdhcChip(pub MArc<SdhcHost>);

/// `sdhc_write_2` for an attachment's hook (the GL9755 stops host 0's clock): any register
/// but the four the command start writes (block size, block count, transfer mode, command),
/// which a 32-bit access controller writes as one sequence.
pub fn sdhc_write_2(hp: &SdhcHost, off: usize, v: u16) {
    hp.r.write_2(off, v);
}

/// The ADMA2 descriptor page of `sdhc_host_found`: one zeroed, coherent page from the
/// controller's tag (the C's `bus_dmamem_alloc`, `bus_dmamem_map`, `bus_dmamap_create`,
/// `bus_dmamap_load`; one owner frees all four).
fn sdhc_adma_alloc(sc: &Sdhc) -> Result<DmaBuf, Errno> {
    let Some(dmat) = sc.dmat else {
        return Err(Errno::EINVAL);
    };
    let req = DmaReq {
        size: PAGE_SIZE,
        align: PAGE_SIZE,
        boundary: PAGE_SIZE,
        zero: true,
        coherent: true,
        ..DmaReq::default()
    };
    DmaBuf::alloc(dmat.memory(), &req)
}

/// Called by the attachment driver: for each SD card slot there is one SD host controller
/// standard register set (1.3). The host is reset, its capabilities read (`capmask` cleared,
/// `capset` set; the high half for `SDHC_CAPABILITIES2`) and the sdmmc bus attached over it.
/// `EIO` when the base clock is unknown or out of range; a bus that does not attach is `Ok`
/// (the C's 0), the host dropped either way.
pub fn sdhc_host_found(
    sc: &MArc<Sdhc>,
    regs: Regs,
    usedma: bool,
    capmask: u64,
    capset: u64,
) -> Result<(), Errno> {
    // Allocate one more host structure.
    let slot = sc.nhosts.load(Ordering::Acquire);
    let Some(cell) = sc.hosts.get(slot) else {
        kpanic(format_args!(
            "{}: sdhc_host_found: more hosts than slots",
            sc.xname()
        ));
    };
    let r = Hregs {
        regs,
        access32: sc.flags & SDHC_F_32BIT_ACCESS != 0,
    };
    // Store specification version.
    let version = r.read_2(SDHC_HOST_CTL_VERSION);
    let host = SdhcHost {
        sc: sc.clone(),
        flags: AtomicI32::new(if r.access32 { SHF_USE_32BIT_ACCESS } else { 0 }),
        r,
        version,
        clkbase: AtomicU32::new(0),
        maxblklen: AtomicUsize::new(0),
        ocr: AtomicU32::new(0),
        st: Mutexed::new(
            IPL_SDMMC,
            HostState {
                intr_status: 0,
                intr_error_status: 0,
                regs: [0; 14],
                adma2: None,
            },
        ),
        sdmmc: ReadMostly::new(None),
    };
    let Some(hp) = MArc::new(M_DEVBUF, M_WAITOK, host) else {
        kpanic(format_args!("sdhc_host_found: M_WAITOK allocation failed"));
    };
    // Published before the reset enables its interrupts, as the C's `sc_host[]`.
    let old = {
        let _s = splraise(IPL_SDMMC);
        cell.replace(Some(hp.clone()))
    };
    drop(old);
    sc.nhosts.store(slot + 1, Ordering::Release);

    let error = 'err: {
        // Reset the host controller and enable interrupts.
        let _ = sdhc_host_reset(&hp);

        // Determine host capabilities.
        let mut caps = hp.r.read_4(SDHC_CAPABILITIES);
        caps &= !(capmask as u32);
        caps |= capset as u32;

        // Use DMA if the host system and the controller support it.
        let mut flags = hp.flags.load(Ordering::Relaxed);
        if usedma && caps & SDHC_ADMA2_SUPP != 0 {
            flags |= SHF_USE_DMA;
            if caps & SDHC_64BIT_DMA_SUPP != 0 {
                flags |= SHF_USE_DMA64;
            }
        }

        // Determine the base clock frequency. (2.2.24)
        let spec = hp.spec();
        let mut clkbase = 0;
        let mut max_clock: u32;
        if spec >= SDHC_SPEC_V3 {
            // SDHC 3.0 supports 10-255 MHz.
            max_clock = 255_000;
            if sdhc_base_freq_khz_v3(caps) != 0 {
                clkbase = sdhc_base_freq_khz_v3(caps);
            }
        } else {
            // SDHC 1.0/2.0 supports only 10-63 MHz.
            max_clock = 63_000;
            if sdhc_base_freq_khz(caps) != 0 {
                clkbase = sdhc_base_freq_khz(caps);
            }
        }
        if clkbase == 0 {
            // Make sure we can clock down to 400 kHz.
            max_clock = 400 * SDHC_SDCLK_DIV_MAX_V3 as u32;
            clkbase = sc.clkbase;
        }
        if clkbase == 0 {
            // The attachment driver must tell us.
            printf(format_args!(
                "{}: base clock frequency unknown\n",
                sc.xname()
            ));
            break 'err Err(Errno::EIO);
        } else if !(10_000..=max_clock).contains(&clkbase) {
            printf(format_args!(
                "{}: base clock frequency out of range: {} MHz\n",
                sc.xname(),
                clkbase / 1000
            ));
            break 'err Err(Errno::EIO);
        }
        hp.clkbase.store(clkbase, Ordering::Relaxed);

        let (major, minor) = match spec {
            SDHC_SPEC_VERS_4_10 => (4, 10),
            SDHC_SPEC_VERS_4_20 => (4, 20),
            _ => (u32::from(spec) + 1, 0),
        };
        printf(format_args!(
            "{}: SDHC {}.{:02}, {} MHz base clock\n",
            sc.xname(),
            major,
            minor,
            clkbase / 1000
        ));

        // XXX Set the data timeout counter value according to capabilities. (2.2.15)

        // Determine SD bus voltage levels supported by the controller.
        let mut ocr = 0;
        if caps & SDHC_VOLTAGE_SUPP_1_8V != 0 {
            ocr |= MMC_OCR_1_65V_1_95V;
        }
        if caps & SDHC_VOLTAGE_SUPP_3_0V != 0 {
            ocr |= MMC_OCR_2_9V_3_0V | MMC_OCR_3_0V_3_1V;
        }
        if caps & SDHC_VOLTAGE_SUPP_3_3V != 0 {
            ocr |= MMC_OCR_3_2V_3_3V | MMC_OCR_3_3V_3_4V;
        }
        hp.ocr.store(ocr, Ordering::Relaxed);

        // Determine the maximum block length supported by the host controller. (2.2.24)
        let maxblklen = match (caps >> SDHC_MAX_BLK_LEN_SHIFT) & SDHC_MAX_BLK_LEN_MASK {
            SDHC_MAX_BLK_LEN_512 => 512,
            SDHC_MAX_BLK_LEN_1024 => 1024,
            SDHC_MAX_BLK_LEN_2048 => 2048,
            _ => 1,
        };
        hp.maxblklen.store(maxblklen, Ordering::Relaxed);

        if flags & SHF_USE_DMA != 0 {
            // Allocate ADMA2 descriptor memory.
            if let Ok(page) = sdhc_adma_alloc(sc) {
                hp.st.lock().adma2 = Some(page);
            } else {
                printf(format_args!(
                    "{}: can't allocate DMA descriptor table\n",
                    sc.xname()
                ));
                flags &= !SHF_USE_DMA;
            }
        }
        hp.flags.store(flags, Ordering::Relaxed);

        // Attach the generic SD/MMC bus driver. (The bus driver must not invoke any chipset
        // functions before it is attached.)
        let mut caps_saa = SMC_CAPS_4BIT_MODE;
        if flags & SHF_USE_DMA != 0 {
            caps_saa |= SMC_CAPS_DMA;
        }
        if caps & SDHC_HIGH_SPEED_SUPP != 0 {
            caps_saa |= SMC_CAPS_SD_HIGHSPEED;
        }
        if caps & SDHC_HIGH_SPEED_SUPP != 0 {
            caps_saa |= SMC_CAPS_MMC_HIGHSPEED;
        }
        if spec >= SDHC_SPEC_V3 {
            let mut caps2 = hp.r.read_4(SDHC_CAPABILITIES2);
            caps2 &= !((capmask >> 32) as u32);
            caps2 |= (capset >> 32) as u32;

            if caps & SDHC_8BIT_MODE_SUPP != 0 {
                caps_saa |= SMC_CAPS_8BIT_MODE;
            }
            if caps2 & SDHC_DDR50_SUPP != 0 {
                caps_saa |= SMC_CAPS_MMC_DDR52;
            }
        }
        if sc.flags & SDHC_F_NONREMOVABLE != 0 {
            caps_saa |= SMC_CAPS_NONREMOVABLE;
        }
        let saa = SdmmcbusAttachArgs {
            busname: b"sdmmc",
            chip: LoanSlot::new(Some(Box::new(SdhcChip(hp.clone())))),
            dmat: sc.dmat,
            flags: 0,
            caps: caps_saa,
            max_seg: 0,
            max_xfer: 0,
            dma_boundary: sc.dma_boundary,
        };
        let child = config_found(&sc.dev, &Aux::Typed(&saa), None);
        // A bus that did not attach leaves the chip in the arguments: dropped here.
        drop(saa);
        let Some(child) = child else {
            break 'err Ok(());
        };
        let core = sdmmc_core(&child);
        let old = {
            let _s = splraise(IPL_SDMMC);
            hp.sdmmc.replace(core)
        };
        drop(old);
        return Ok(());
    };

    // err: the host unpublished, then dropped with its descriptor page (bug 1800).
    let old = {
        let _s = splraise(IPL_SDMMC);
        cell.replace(None)
    };
    sc.nhosts.store(slot, Ordering::Release);
    drop(old);
    drop(hp);
    error
}

/// `sdhc_activate`: the attachment's `ca_activate` hands its device's actions here.
pub fn sdhc_activate(sc: &Sdhc, act: i32) -> Result<(), Errno> {
    match act {
        DVACT_SUSPEND => {
            let rv = config_activate_children(&sc.dev, act);
            // Save the host controller state.
            for n in 0..sc.nhosts() {
                let Some(hp) = sc.host(n) else {
                    continue;
                };
                let mut regs = [0u8; 14];
                for (i, r) in regs.iter_mut().enumerate() {
                    *r = hp.r.read_1(i);
                }
                hp.st.lock().regs = regs;
            }
            rv
        }
        DVACT_RESUME => {
            // Restore the host controller state.
            for n in 0..sc.nhosts() {
                let Some(hp) = sc.host(n) else {
                    continue;
                };
                let _ = sdhc_host_reset(&hp);
                let regs = hp.st.lock().regs;
                for (i, r) in regs.iter().enumerate() {
                    hp.r.write_1(i, *r);
                }
            }
            config_activate_children(&sc.dev, act)
        }
        DVACT_POWERDOWN => {
            let rv = config_activate_children(&sc.dev, act);
            sdhc_shutdown(sc);
            rv
        }
        _ => config_activate_children(&sc.dev, act),
    }
}

/// Shutdown hook established by or called from the attachment driver.
pub fn sdhc_shutdown(sc: &Sdhc) {
    // XXX chip locks up if we don't disable it before reboot.
    for n in 0..sc.nhosts() {
        if let Some(hp) = sc.host(n) {
            let _ = sdhc_host_reset(&hp);
        }
    }
}

/// Reset the host controller. Called during initialization, when cards are removed, upon
/// resume, and during error recovery.
pub fn sdhc_host_reset(hp: &SdhcHost) -> Result<(), Errno> {
    let _s = splraise(IPL_SDMMC);

    // Disable all interrupts.
    hp.r.write_2(SDHC_NINTR_SIGNAL_EN, 0);

    // Reset the entire host controller and wait up to 100ms for the controller to clear the
    // reset bit.
    sdhc_soft_reset(hp, SDHC_RESET_ALL)?;

    // Set data timeout counter value to max for now.
    hp.r.write_1(SDHC_TIMEOUT_CTL, SDHC_TIMEOUT_MAX);

    // Enable interrupts.
    let imask = SDHC_CARD_REMOVAL
        | SDHC_CARD_INSERTION
        | SDHC_BUFFER_READ_READY
        | SDHC_BUFFER_WRITE_READY
        | SDHC_DMA_INTERRUPT
        | SDHC_BLOCK_GAP_EVENT
        | SDHC_TRANSFER_COMPLETE
        | SDHC_COMMAND_COMPLETE;

    hp.r.write_2(SDHC_NINTR_STATUS_EN, imask);
    hp.r.write_2(SDHC_EINTR_STATUS_EN, SDHC_EINTR_STATUS_MASK);
    hp.r.write_2(SDHC_NINTR_SIGNAL_EN, imask);
    hp.r.write_2(SDHC_EINTR_SIGNAL_EN, SDHC_EINTR_SIGNAL_MASK);
    Ok(())
}

/// `sdhc_host_ocr`: the voltages the capabilities list.
pub fn sdhc_host_ocr(hp: &SdhcHost) -> u32 {
    hp.ocr.load(Ordering::Relaxed)
}

/// `sdhc_host_maxblklen`.
pub fn sdhc_host_maxblklen(hp: &SdhcHost) -> usize {
    hp.maxblklen.load(Ordering::Relaxed)
}

/// Return true if the card is currently inserted.
pub fn sdhc_card_detect(hp: &SdhcHost) -> bool {
    if let Some(inserted) = hp.sc.front.card_detect(&hp.sc) {
        return inserted;
    }
    hp.r.read_4(SDHC_PRESENT_STATE) & SDHC_CARD_INSERTED != 0
}

/// The highest bus voltage `ocr` asks that the host's `hp_ocr` supplies: the power control
/// register's voltage field (`SDHC_VOLTAGE_*`), or `None` for none.
pub fn sdhc_select_vdd(ocr: u32, hp_ocr: u32) -> Option<u8> {
    let ocr = ocr & hp_ocr;
    if ocr & (MMC_OCR_3_2V_3_3V | MMC_OCR_3_3V_3_4V) != 0 {
        Some(SDHC_VOLTAGE_3_3V)
    } else if ocr & (MMC_OCR_2_9V_3_0V | MMC_OCR_3_0V_3_1V) != 0 {
        Some(SDHC_VOLTAGE_3_0V)
    } else if ocr & MMC_OCR_1_65V_1_95V != 0 {
        Some(SDHC_VOLTAGE_1_8V)
    } else {
        None
    }
}

/// Set or change SD bus voltage and enable or disable SD bus power.
pub fn sdhc_bus_power(hp: &SdhcHost, ocr: u32) -> Result<(), Errno> {
    let s = splraise(IPL_SDMMC);

    // If power is disabled, reset the host and return now.
    if ocr == 0 {
        hp.r.write_1(SDHC_POWER_CTL, 0);
        drop(s);
        let _ = sdhc_host_reset(hp);
        return Ok(());
    }

    // Select the maximum voltage according to capabilities.
    let Some(vdd) = sdhc_select_vdd(ocr, sdhc_host_ocr(hp)) else {
        // Unsupported voltage level requested.
        return Err(Errno::EINVAL);
    };
    let on = (vdd << SDHC_VOLTAGE_SHIFT) | SDHC_BUS_POWER;

    // Return if no change to powered bus voltage.
    if hp.r.read_1(SDHC_POWER_CTL) == on {
        return Ok(());
    }

    // Disable bus power before voltage change.
    if hp.sc.flags & SDHC_F_NOPWR0 == 0 {
        hp.r.write_1(SDHC_POWER_CTL, 0);
    }

    // Enable bus power. Wait at least 1 ms (or 74 clocks) plus voltage ramp until power
    // rises.
    hp.r.write_1(SDHC_POWER_CTL, on);
    sdmmc_delay(10_000);

    // The host system may not power the bus due to battery low, etc. In that case, the host
    // controller should clear the bus power bit.
    if hp.r.read_1(SDHC_POWER_CTL) & SDHC_BUS_POWER == 0 {
        return Err(Errno::ENXIO);
    }
    Ok(())
}

/// Return the smallest possible base clock frequency divisor value for the CLOCK_CTL
/// register to produce `freq` (kHz) from a host of `version` clocked at `clkbase` kHz: -1
/// when there is none.
pub fn sdhc_clock_divisor(version: u16, clkbase: u32, freq: u32) -> i32 {
    if sdhc_spec_version(version) >= SDHC_SPEC_V3 {
        if clkbase <= freq {
            return 0;
        }
        let mut div = 2;
        while div <= SDHC_SDCLK_DIV_MAX_V3 {
            if clkbase / div as u32 <= freq {
                return div / 2;
            }
            div += 2;
        }
    } else {
        let mut div = 1;
        while div <= SDHC_SDCLK_DIV_MAX {
            if clkbase / div as u32 <= freq {
                return div / 2;
            }
            div *= 2;
        }
    }
    // No divisor found.
    -1
}

/// Set or change SDCLK frequency or disable the SD clock.
pub fn sdhc_bus_clock(hp: &SdhcHost, freq: i32, timing: i32) -> Result<(), Errno> {
    let sc = &*hp.sc;
    let _s = splraise(IPL_SDMMC);

    sc.front.bus_clock_pre(sc, freq, timing);

    // Must not stop the clock if commands are in progress.
    #[cfg(feature = "diagnostic")]
    if hp.r.read_4(SDHC_PRESENT_STATE) & SDHC_CMD_INHIBIT_MASK != 0 && sdhc_card_detect(hp) {
        printf(format_args!(
            "sdhc_sdclk_frequency_select: command in progress\n"
        ));
    }

    // Stop SD clock before changing the frequency.
    hp.r.write_2(SDHC_CLOCK_CTL, 0);
    if freq == SDMMC_SDCLK_OFF {
        return Ok(());
    }

    if sc.flags & SDHC_F_NO_HS_BIT == 0 {
        if timing == SDMMC_TIMING_LEGACY {
            hp.r.clr1(SDHC_HOST_CTL, SDHC_HIGH_SPEED);
        } else {
            hp.r.set1(SDHC_HOST_CTL, SDHC_HIGH_SPEED);
        }
    }

    if hp.spec() >= SDHC_SPEC_V3 && timing == SDMMC_TIMING_MMC_DDR52 {
        hp.r.clr2(SDHC_HOST_CTL2, SDHC_UHS_MODE_SELECT_MASK);
        hp.r.set2(SDHC_HOST_CTL2, SDHC_UHS_MODE_SELECT_DDR50);
    }

    // Set the minimum base clock frequency divisor.
    let div = sdhc_clock_divisor(hp.version, hp.clkbase.load(Ordering::Relaxed), freq as u32);
    if div < 0 {
        // Invalid base clock frequency or `freq` value.
        return Err(Errno::EINVAL);
    }
    let sdclk = if hp.spec() >= SDHC_SPEC_V3 {
        sdhc_sdclk_div_v3(div)
    } else {
        sdhc_sdclk_div(div)
    };
    hp.r.write_2(SDHC_CLOCK_CTL, sdclk as u16);

    // Start internal clock. Wait 10ms for stabilization.
    hp.r.set2(SDHC_CLOCK_CTL, SDHC_INTCLK_ENABLE);
    let mut stable = false;
    for _ in 0..1000 {
        if hp.r.read_2(SDHC_CLOCK_CTL) & SDHC_INTCLK_STABLE != 0 {
            stable = true;
            break;
        }
        sdmmc_delay(10);
    }
    if !stable {
        return Err(Errno::ETIMEDOUT);
    }

    // Enable SD clock.
    hp.r.set2(SDHC_CLOCK_CTL, SDHC_SDCLK_ENABLE);

    sc.front.bus_clock_post(sc, freq, timing);
    Ok(())
}

/// `sdhc_bus_width`: 1, 4 or 8 data lines.
pub fn sdhc_bus_width(hp: &SdhcHost, width: i32) -> Result<(), Errno> {
    if width != 1 && width != 4 && width != 8 {
        return Err(Errno::EINVAL);
    }

    let _s = splraise(IPL_SDMMC);

    let mut reg = hp.r.read_1(SDHC_HOST_CTL);
    reg &= !SDHC_4BIT_MODE;
    if hp.spec() >= SDHC_SPEC_V3 {
        reg &= !SDHC_8BIT_MODE;
    }
    if width == 4 {
        reg |= SDHC_4BIT_MODE;
    } else if width == 8 {
        kassert!(hp.spec() >= SDHC_SPEC_V3);
        reg |= SDHC_8BIT_MODE;
    }
    hp.r.write_1(SDHC_HOST_CTL, reg);
    Ok(())
}

/// `sdhc_card_intr_mask`: the card interrupt enabled or disabled (the bus calls it with its
/// interrupt list locked at `IPL_HIGH`, the C's `splhigh()`).
pub fn sdhc_card_intr_mask(hp: &SdhcHost, enable: bool) {
    if enable {
        hp.r.set2(SDHC_NINTR_STATUS_EN, SDHC_CARD_INTERRUPT);
        hp.r.set2(SDHC_NINTR_SIGNAL_EN, SDHC_CARD_INTERRUPT);
    } else {
        hp.r.clr2(SDHC_NINTR_SIGNAL_EN, SDHC_CARD_INTERRUPT);
        hp.r.clr2(SDHC_NINTR_STATUS_EN, SDHC_CARD_INTERRUPT);
    }
}

/// `sdhc_card_intr_ack`: the card interrupt the interrupt handler masked enabled again.
pub fn sdhc_card_intr_ack(hp: &SdhcHost) {
    hp.r.set2(SDHC_NINTR_STATUS_EN, SDHC_CARD_INTERRUPT);
}

/// `sdhc_signal_voltage`: 3.3 or 1.8 V signalling.
pub fn sdhc_signal_voltage(hp: &SdhcHost, signal_voltage: i32) -> Result<(), Errno> {
    if let Some(r) = hp.sc.front.signal_voltage(&hp.sc, signal_voltage) {
        return r;
    }

    if hp.spec() < SDHC_SPEC_V3 {
        return Err(Errno::EINVAL);
    }

    match signal_voltage {
        SDMMC_SIGNAL_VOLTAGE_180 => hp.r.set2(SDHC_HOST_CTL2, SDHC_1_8V_SIGNAL_EN),
        SDMMC_SIGNAL_VOLTAGE_330 => hp.r.clr2(SDHC_HOST_CTL2, SDHC_1_8V_SIGNAL_EN),
        _ => return Err(Errno::EINVAL),
    }

    // Regulator output shall be stable within 5 ms.
    sdmmc_delay(5000);

    // Host controller clears this bit if 1.8V signalling fails.
    if signal_voltage == SDMMC_SIGNAL_VOLTAGE_180
        && hp.r.read_2(SDHC_HOST_CTL2) & SDHC_1_8V_SIGNAL_EN == 0
    {
        return Err(Errno::EIO);
    }
    Ok(())
}

/// `sdhc_wait_state`: the present state register's `mask` bits equal `value` within 100 ms.
pub fn sdhc_wait_state(hp: &SdhcHost, mask: u32, value: u32) -> Result<(), Errno> {
    for _ in 0..10 {
        if hp.r.read_4(SDHC_PRESENT_STATE) & mask == value {
            return Ok(());
        }
        sdmmc_delay(10_000);
    }
    Err(Errno::ETIMEDOUT)
}

/// `sdhc_exec_command`: the command sent, its response read and its data moved; the result
/// is `cmd.error`, and `SCF_ITSDONE` is set in `cmd.flags` either way.
pub fn sdhc_exec_command(hp: &SdhcHost, cmd: &mut SdmmcCommand<'_>) {
    // Start the MMC command, or mark `cmd` as failed and return.
    if let Err(e) = sdhc_start_command(hp, cmd) {
        cmd.error = Some(e);
        cmd.flags |= SCF_ITSDONE;
        return;
    }

    // Wait until the command phase is done, or until the command is marked done for any
    // other reason.
    if sdhc_wait_intr(hp, SDHC_COMMAND_COMPLETE, SDHC_COMMAND_TIMEOUT) == 0 {
        cmd.error = Some(Errno::ETIMEDOUT);
        cmd.flags |= SCF_ITSDONE;
        return;
    }

    // The host controller removes bits [0:7] from the response data (CRC) and we pass the
    // data up unchanged to the bus driver (without padding).
    if cmd.error.is_none() && cmd.flags & SCF_RSP_PRESENT != 0 {
        if cmd.flags & SCF_RSP_136 != 0 {
            let mut p = [0u8; 16];
            for (i, w) in cmd.resp.iter().enumerate() {
                p[4 * i..4 * i + 4].copy_from_slice(&w.to_ne_bytes());
            }
            for (i, b) in p.iter_mut().enumerate().take(15) {
                *b = hp.r.read_1(SDHC_RESPONSE + i);
            }
            for (i, w) in cmd.resp.iter_mut().enumerate() {
                *w = u32::from_ne_bytes([p[4 * i], p[4 * i + 1], p[4 * i + 2], p[4 * i + 3]]);
            }
        } else {
            cmd.resp[0] = hp.r.read_4(SDHC_RESPONSE);
        }
    }

    // If the command has data to transfer in any direction, execute the transfer now.
    if cmd.error.is_none() && !matches!(cmd.data, CmdData::None) {
        sdhc_transfer_data(hp, cmd);
    }

    // Turn off the LED.
    hp.r.clr1(SDHC_HOST_CTL, SDHC_LED_ON);

    cmd.flags |= SCF_ITSDONE;
}

/// The transfer mode register of a command moving `blkcount` blocks (2.2.5).
pub fn sdhc_transfer_mode(cmd: &SdmmcCommand<'_>, blkcount: u16, use_dma: bool) -> u16 {
    let mut mode: u16 = 0;
    if cmd.flags & SCF_CMD_READ != 0 {
        mode |= SDHC_READ_MODE;
    }
    if blkcount > 0 {
        mode |= SDHC_BLOCK_COUNT_ENABLE;
        if blkcount > 1 {
            mode |= SDHC_MULTI_BLOCK_MODE;
            if cmd.opcode != SD_IO_RW_EXTENDED {
                mode |= SDHC_AUTO_CMD12_ENABLE;
            }
        }
    }
    if matches!(cmd.data, CmdData::Dma { .. }) && cmd.datalen() > 0 && use_dma {
        mode |= SDHC_DMA_ENABLE;
    }
    mode
}

/// The command register of a command (2.2.6).
pub fn sdhc_command_reg(cmd: &SdmmcCommand<'_>) -> u16 {
    let mut command = (cmd.opcode & SDHC_COMMAND_INDEX_MASK) << SDHC_COMMAND_INDEX_SHIFT;

    if cmd.flags & SCF_RSP_CRC != 0 {
        command |= SDHC_CRC_CHECK_ENABLE;
    }
    if cmd.flags & SCF_RSP_IDX != 0 {
        command |= SDHC_INDEX_CHECK_ENABLE;
    }
    if !matches!(cmd.data, CmdData::None) {
        command |= SDHC_DATA_PRESENT_SELECT;
    }

    if cmd.flags & SCF_RSP_PRESENT == 0 {
        command |= SDHC_NO_RESPONSE;
    } else if cmd.flags & SCF_RSP_136 != 0 {
        command |= SDHC_RESP_LEN_136;
    } else if cmd.flags & SCF_RSP_BSY != 0 {
        command |= SDHC_RESP_LEN_48_CHK_BUSY;
    } else {
        command |= SDHC_RESP_LEN_48;
    }
    command
}

/// The ADMA2 descriptor table of `segs` written into `page` (`desc64`: the 64-bit format),
/// ended by a descriptor whose attribute is 0; `EINVAL` when it does not fit.
pub fn sdhc_adma2_write(page: &mut DmaBuf, segs: &[DmaSeg], desc64: bool) -> Result<(), Errno> {
    let size = if desc64 {
        size_of::<SdhcAdma2Descriptor64>()
    } else {
        size_of::<SdhcAdma2Descriptor32>()
    };
    if (segs.len() + 1) * size > page.len() {
        return Err(Errno::EINVAL);
    }
    let nsegs = segs.len();
    for (seg, s) in segs.iter().enumerate() {
        let paddr = s.addr;
        // A 65,536-byte segment is a length of 0; the register is 16 bits.
        let len = (s.len & 0xffff) as u16;
        let mut attr = SDHC_ADMA2_VALID | SDHC_ADMA2_ACT_TRANS;
        if seg == nsegs - 1 {
            attr |= SDHC_ADMA2_END;
        }
        if desc64 {
            let d = SdhcAdma2Descriptor64 {
                attribute: attr.to_le(),
                length: len.to_le(),
                address_lo: (paddr as u32).to_le(),
                address_hi: ((paddr >> 32) as u32).to_le(),
            };
            page.write(seg * size, d);
        } else {
            let d = SdhcAdma2Descriptor32 {
                attribute: attr.to_le(),
                length: len.to_le(),
                address: (paddr as u32).to_le(),
            };
            page.write(seg * size, d);
        }
    }
    // The terminating descriptor: attribute 0 (the attribute is the first member).
    page.write(nsegs * size, 0u16.to_le());
    Ok(())
}

/// `sdhc_start_command`: the command's registers programmed and the command started.
pub fn sdhc_start_command(hp: &SdhcHost, cmd: &SdmmcCommand<'_>) -> Result<(), Errno> {
    let datalen = cmd.datalen();
    let mut blksize = 0usize;
    let mut blkcount = 0usize;

    // The maximum block length for commands should be the minimum of the host buffer size and
    // the card buffer size. (1.7.2)

    // Fragment the data into proper blocks.
    if datalen > 0 {
        if cmd.blklen == 0 {
            // The C divides by it (bug 1804).
            return Err(Errno::EINVAL);
        }
        blksize = datalen.min(cmd.blklen);
        blkcount = datalen / blksize;
        if !datalen.is_multiple_of(blksize) {
            // XXX: Split this command. (1.7.4)
            printf(format_args!(
                "{}: data not a multiple of {} bytes\n",
                hp.sc.xname(),
                blksize
            ));
            return Err(Errno::EINVAL);
        }
    }

    // Check limit imposed by 9-bit block count. (1.7.2)
    if blkcount > usize::from(SDHC_BLOCK_COUNT_MAX) {
        printf(format_args!("{}: too much data\n", hp.sc.xname()));
        return Err(Errno::EINVAL);
    }
    let Ok(blksize) = u16::try_from(blksize) else {
        // The C truncates it (bug 1804).
        return Err(Errno::EINVAL);
    };
    let blkcount = blkcount as u16;

    let use_dma = hp.has_flag(SHF_USE_DMA);
    let dma64 = hp.has_flag(SHF_USE_DMA64);

    // Prepare transfer mode register value. (2.2.5)
    let mode = sdhc_transfer_mode(cmd, blkcount, use_dma);

    // Prepare command register value. (2.2.6)
    let command = sdhc_command_reg(cmd);

    // Wait until command and data inhibit bits are clear. (1.5)
    sdhc_wait_state(hp, SDHC_CMD_INHIBIT_MASK, 0)?;

    let mut g = hp.st.lock();

    // Alert the user not to remove the card.
    hp.r.set1(SDHC_HOST_CTL, SDHC_LED_ON);

    // Set DMA start address if SHF_USE_DMA is set.
    match (&cmd.data, g.adma2.as_mut()) {
        (CmdData::Dma { segs, .. }, Some(page)) if use_dma => {
            if let Err(e) = sdhc_adma2_write(page, segs, dma64) {
                drop(g);
                hp.r.clr1(SDHC_HOST_CTL, SDHC_LED_ON);
                return Err(e);
            }
            page.sync(0, PAGE_SIZE, DmaSync::PREWRITE);

            hp.r.clr1(SDHC_HOST_CTL, SDHC_DMA_SELECT);
            if dma64 {
                hp.r.set1(SDHC_HOST_CTL, SDHC_DMA_SELECT_ADMA64);
            } else {
                hp.r.set1(SDHC_HOST_CTL, SDHC_DMA_SELECT_ADMA32);
            }
            hp.r.write_4(SDHC_ADMA_SYSTEM_ADDR, page.seg().addr as u32);
        }
        _ => hp.r.clr1(SDHC_HOST_CTL, SDHC_DMA_SELECT),
    }

    // We're starting a new command, reset state.
    g.intr_status = 0;

    // Start a CPU data transfer. Writing to the high order byte of the SDHC_COMMAND register
    // triggers the SD command. (1.5)
    hp.r.command(mode, blksize, blkcount, cmd.arg, command);
    drop(g);
    Ok(())
}

/// `sdhc_transfer_data`: the command's data moved, by DMA or through the buffer data port.
pub fn sdhc_transfer_data(hp: &SdhcHost, cmd: &mut SdmmcCommand<'_>) {
    let read = cmd.flags & SCF_CMD_READ != 0;
    let blklen = cmd.blklen;
    let error = match &mut cmd.data {
        CmdData::None => None,
        CmdData::Dma { .. } => {
            let mut error = None;
            let mut g = hp.st.lock();
            loop {
                let (g2, status) = sdhc_wait_intr_locked(
                    hp,
                    g,
                    SDHC_DMA_INTERRUPT | SDHC_TRANSFER_COMPLETE,
                    SDHC_DMA_TIMEOUT,
                );
                g = g2;
                if status & SDHC_TRANSFER_COMPLETE != 0 {
                    break;
                }
                if status == 0 {
                    error = Some(Errno::ETIMEDOUT);
                    break;
                }
            }
            if let Some(page) = g.adma2.as_ref() {
                page.sync(0, PAGE_SIZE, DmaSync::POSTWRITE);
            }
            drop(g);
            error
        }
        CmdData::Pio(data) => {
            let mask = if read {
                SDHC_BUFFER_READ_ENABLE
            } else {
                SDHC_BUFFER_WRITE_ENABLE
            };
            let mut error = None;
            let mut pos = 0;
            while pos < data.len() {
                if sdhc_wait_intr(
                    hp,
                    SDHC_BUFFER_READ_READY | SDHC_BUFFER_WRITE_READY,
                    SDHC_BUFFER_TIMEOUT,
                ) == 0
                {
                    error = Some(Errno::ETIMEDOUT);
                    break;
                }
                if let Err(e) = sdhc_wait_state(hp, mask, mask) {
                    error = Some(e);
                    break;
                }
                let i = (data.len() - pos).min(blklen);
                let chunk = &mut data[pos..pos + i];
                if read {
                    sdhc_read_data(hp, chunk);
                } else {
                    sdhc_write_data(hp, chunk);
                }
                pos += i;
            }
            if error.is_none()
                && sdhc_wait_intr(hp, SDHC_TRANSFER_COMPLETE, SDHC_TRANSFER_TIMEOUT) == 0
            {
                error = Some(Errno::ETIMEDOUT);
            }
            error
        }
    };
    if error.is_some() {
        cmd.error = error;
    }
    cmd.flags |= SCF_ITSDONE;
}

/// `sdhc_read_data`: `data` filled from the buffer data port, four bytes a read.
pub fn sdhc_read_data(hp: &SdhcHost, data: &mut [u8]) {
    let (words, tail) = data.as_chunks_mut::<4>();
    for w in words {
        *w = hp.r.read_4(SDHC_DATA).to_ne_bytes();
    }
    if !tail.is_empty() {
        let mut rv = hp.r.read_4(SDHC_DATA);
        for b in tail {
            *b = rv as u8;
            rv >>= 8;
        }
    }
}

/// `sdhc_write_data`: `data` written to the buffer data port, four bytes a write.
pub fn sdhc_write_data(hp: &SdhcHost, data: &[u8]) {
    let (words, tail) = data.as_chunks::<4>();
    for w in words {
        hp.r.write_4(SDHC_DATA, u32::from_ne_bytes(*w));
    }
    if !tail.is_empty() {
        let rv = tail
            .iter()
            .enumerate()
            .fold(0u32, |rv, (i, &b)| rv | (u32::from(b) << (8 * i)));
        hp.r.write_4(SDHC_DATA, rv);
    }
}

/// Prepare for another command: the reset bits `mask` set, and waited for to clear for
/// 100 ms.
pub fn sdhc_soft_reset(hp: &SdhcHost, mask: u8) -> Result<(), Errno> {
    hp.r.write_1(SDHC_SOFTWARE_RESET, mask);
    for _ in 0..10 {
        if hp.r.read_1(SDHC_SOFTWARE_RESET) & mask == 0 {
            return Ok(());
        }
        sdmmc_delay(10_000);
        hp.r.write_1(SDHC_SOFTWARE_RESET, 0);
    }
    hp.r.write_1(SDHC_SOFTWARE_RESET, 0);
    Err(Errno::ETIMEDOUT)
}

/// `sdhc_wait_intr_cold`: while cold, the interrupt status register polled every microsecond
/// for `secs` seconds for one of `mask` (or an error), acknowledged and folded into the
/// host's as the interrupt would; the bits of `mask` found, `SDHC_ERROR_INTERRUPT` on a time
/// or timeout error.
fn sdhc_wait_intr_cold(hp: &SdhcHost, st: &mut HostState, mask: u16, secs: u64) -> u16 {
    let mask = mask | SDHC_ERROR_INTERRUPT;
    let mut usecs = secs * 1_000_000;
    let mut status = st.intr_status;
    while status & mask == 0 {
        status = hp.r.read_2(SDHC_NINTR_STATUS);
        if status & SDHC_NINTR_STATUS_MASK != 0 {
            hp.r.write_2(SDHC_NINTR_STATUS, status);
            if status & SDHC_ERROR_INTERRUPT != 0 {
                let error = hp.r.read_2(SDHC_EINTR_STATUS);
                hp.r.write_2(SDHC_EINTR_STATUS, error);
                st.intr_status |= status;

                if error & (SDHC_CMD_TIMEOUT_ERROR | SDHC_DATA_TIMEOUT_ERROR) != 0 {
                    break;
                }
            }

            if status
                & (SDHC_BUFFER_READ_READY
                    | SDHC_BUFFER_WRITE_READY
                    | SDHC_COMMAND_COMPLETE
                    | SDHC_TRANSFER_COMPLETE)
                != 0
            {
                st.intr_status |= status;
                break;
            }

            if status & SDHC_CARD_INTERRUPT != 0 {
                hp.r.set2(SDHC_NINTR_STATUS_EN, SDHC_CARD_INTERRUPT);
            }
            continue;
        }

        delay(1);
        if usecs == 0 {
            status |= SDHC_ERROR_INTERRUPT;
            break;
        }
        usecs -= 1;
    }

    st.intr_status &= !(status & mask);
    status & mask
}

/// `sdhc_wait_intr` with the host's state held by `g`: one of `mask` (or an error) waited
/// for `secs` seconds by sleeping on the host (polling while cold), taken out of the soft
/// status; 0 on an error or a time-out, after a soft reset of the command and data lines
/// (the state given up for it, its delays may sleep). The guard comes back.
fn sdhc_wait_intr_locked<'a>(
    hp: &'a SdhcHost,
    mut g: MutexedGuard<'a, HostState>,
    mask: u16,
    secs: u64,
) -> (MutexedGuard<'a, HostState>, u16) {
    let status = if cold() {
        sdhc_wait_intr_cold(hp, &mut g, mask, secs)
    } else {
        let mask = mask | SDHC_ERROR_INTERRUPT;
        let mut status = g.intr_status & mask;
        while status == 0 {
            if g.sleep_nsec(hp.chan(), PWAIT, "hcintr", secs * NSEC_PER_SEC)
                == Err(Errno::EWOULDBLOCK)
            {
                status |= SDHC_ERROR_INTERRUPT;
                break;
            }
            status = g.intr_status & mask;
        }
        g.intr_status &= !status;
        status
    };

    // Command timeout has higher priority than command complete. The C returns the cold
    // poll's error status as it is, which its callers read as success (bug 1810): both
    // paths end here.
    if status & SDHC_ERROR_INTERRUPT != 0 {
        g.intr_error_status = 0;
        drop(g);
        let _ = sdhc_soft_reset(hp, SDHC_RESET_DAT | SDHC_RESET_CMD);
        return (hp.st.lock(), 0);
    }
    (g, status)
}

/// `sdhc_wait_intr`: [`sdhc_wait_intr_locked`] under its own hold of the host's state.
pub fn sdhc_wait_intr(hp: &SdhcHost, mask: u16, secs: u64) -> u16 {
    let (g, status) = sdhc_wait_intr_locked(hp, hp.st.lock(), mask, secs);
    drop(g);
    status
}

/// Established by the attachment driver at interrupt priority `IPL_SDMMC`: 1 when one of the
/// controller's hosts raised it.
pub fn sdhc_intr(sc: &Sdhc) -> i32 {
    let mut done = 0;

    // We got an interrupt, but we don't know from which slot.
    for cell in sc.hosts.iter().take(sc.nhosts()) {
        let hg = cell.read();
        let Some(hp) = hg.as_ref() else {
            continue;
        };

        // Find out which interrupts are pending.
        let status = hp.r.read_2(SDHC_NINTR_STATUS);
        if status & SDHC_NINTR_STATUS_MASK == 0 {
            continue; // no interrupt for us
        }

        // Acknowledge the interrupts we are about to handle.
        hp.r.write_2(SDHC_NINTR_STATUS, status);

        // Claim this interrupt.
        done = 1;

        // Service error interrupts, then the command related ones: the blocking process woken
        // once for both.
        let mut wake = false;
        let mut error_status = 0;
        if status & SDHC_ERROR_INTERRUPT != 0 {
            // Acknowledge error interrupts.
            let error = hp.r.read_2(SDHC_EINTR_STATUS);
            hp.r.write_2(SDHC_EINTR_STATUS, error);
            if error & (SDHC_CMD_TIMEOUT_ERROR | SDHC_DATA_TIMEOUT_ERROR) != 0 {
                error_status = error;
                wake = true;
            }
        }
        if status
            & (SDHC_BUFFER_READ_READY
                | SDHC_BUFFER_WRITE_READY
                | SDHC_COMMAND_COMPLETE
                | SDHC_TRANSFER_COMPLETE)
            != 0
        {
            wake = true;
        }
        if wake {
            let mut g = hp.st.lock();
            g.intr_error_status |= error_status;
            g.intr_status |= status;
            drop(g);
            wakeup(hp.chan());
        }

        // Wake up the sdmmc event thread to scan for cards.
        if status & (SDHC_CARD_REMOVAL | SDHC_CARD_INSERTION) != 0
            && let Some(core) = hp.sdmmc.read().as_ref()
        {
            sdmmc_needs_discover(core);
        }

        // Service SD card interrupts.
        if status & SDHC_CARD_INTERRUPT != 0 {
            hp.r.clr2(SDHC_NINTR_STATUS_EN, SDHC_CARD_INTERRUPT);
            if let Some(core) = hp.sdmmc.read().as_ref() {
                sdmmc_card_intr(core);
            }
        }
    }
    done
}

/// `sdhc_needs_discover`: every host's bus told to look for a card.
pub fn sdhc_needs_discover(sc: &Sdhc) {
    for n in 0..sc.nhosts() {
        if let Some(hp) = sc.host(n)
            && let Some(core) = hp.sdmmc.read().as_ref()
        {
            sdmmc_needs_discover(core);
        }
    }
}

impl SdmmcChip for SdhcChip {
    fn host_reset(&self) -> Result<(), Errno> {
        sdhc_host_reset(&self.0)
    }
    fn host_ocr(&self) -> u32 {
        sdhc_host_ocr(&self.0)
    }
    fn host_maxblklen(&self) -> usize {
        sdhc_host_maxblklen(&self.0)
    }
    fn card_detect(&self) -> bool {
        sdhc_card_detect(&self.0)
    }
    fn bus_power(&self, ocr: u32) -> Result<(), Errno> {
        sdhc_bus_power(&self.0, ocr)
    }
    fn bus_clock(&self, freq: i32, timing: i32) -> Result<(), Errno> {
        sdhc_bus_clock(&self.0, freq, timing)
    }
    fn bus_width(&self, width: i32) -> Result<(), Errno> {
        sdhc_bus_width(&self.0, width)
    }
    fn exec_command(&self, cmd: &mut SdmmcCommand<'_>) {
        sdhc_exec_command(&self.0, cmd);
    }
    fn has_card_intr(&self) -> bool {
        true
    }
    fn card_intr_mask(&self, enable: bool) {
        sdhc_card_intr_mask(&self.0, enable);
    }
    fn card_intr_ack(&self) {
        sdhc_card_intr_ack(&self.0);
    }
    fn signal_voltage(&self, v: i32) -> Result<(), Errno> {
        sdhc_signal_voltage(&self.0, v)
    }
    // execute_tuning: the C leaves it NULL; the trait's default answers EINVAL (bug 1806).
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // Host tests of sdhc(4) over a scripted controller (`FakeSdhc`), cold (the commands poll
    // as at boot): the attach of v2, v3 and v4.10 hosts and their bus's capabilities, a base
    // clock unknown or out of range, a descriptor page that cannot be had, a bus that does
    // not attach (bug 1800), the clock divisors and voltages, the command and mode
    // registers, the ADMA2 tables, the block counts the C narrows (bug 1804), responses,
    // time-outs (bug 1810), the 32-bit access words, PIO and DMA transfers, the interrupt
    // before a bus (bug 1807) and with a waiter, suspend and resume, power, clock and width.

    use core::cell::{Cell, RefCell};
    use std::sync::MutexGuard;
    use std::vec::Vec;
    use std::{assert, assert_eq, assert_ne, vec};

    use super::*;
    use crate::dev::autoconf::config_rootfound;
    use crate::dev::autoconf::tests::{add_row, row_loc, setup_root};
    use crate::dev::bus_dma::{DmaRef, FakeDmaTag};
    use crate::dev::device::{
        Aux, Bus, DV_DULL, DVACT_RESUME, DVACT_SUSPEND, DevRef, Devclass, Driver, FSTATE_STAR,
        Ident, Match, Typed, UnitTable,
    };
    use crate::dev::sdmmc::sdhcreg::SDHC_BASE_FREQ_SHIFT;
    use crate::dev::sdmmc::sdhcvar::{FakeMode, FakeSdhc, NoFront};
    use crate::dev::sdmmc::sdmmcchip::Sdmmcbus;
    use crate::dev::sdmmc::sdmmcvar::{SCF_CMD_ADTC, SCF_RSP_R1, SCF_RSP_R1B, SCF_RSP_R2};
    use crate::testutil;

    std::thread_local! {
        /// What this thread's bus driver was given at each attach: the capabilities, the
        /// chip's OCR and whether a DMA tag came (a counter of this test's own, never shared
        /// with another test's thread).
        static BUSES: RefCell<Vec<(u32, u32, bool)>> = const { RefCell::new(Vec::new()) };
        /// The bus driver refuses the host.
        static REFUSE: Cell<bool> = const { Cell::new(false) };
    }

    /// The test root's bus: no arguments.
    struct RootBus;

    impl Bus for RootBus {
        type Args = ();
        const MISS: &'static str = "not sdhc's tests' root";
    }

    /// The root the controller's hosts hang from: `sdhc0`.
    struct RootDriver;

    static ROOT_UNITS: UnitTable = UnitTable::new();
    static ROOT: Typed<RootDriver> = Typed::NEW;

    impl Driver for RootDriver {
        const NAME: &'static [u8] = b"sdhc";
        const CLASS: Devclass = DV_DULL;
        type Bus = RootBus;
        type Softc = ();
        fn units() -> &'static UnitTable {
            &ROOT_UNITS
        }
        fn softc(_id: &Ident<'_>) {}
        fn probe(_parent: Option<&DevRef>, _m: &Match, _args: &()) -> i32 {
            1
        }
        fn attach(_parent: Option<&DevRef>, _dev: &DevRef, _sc: &(), _args: &()) {}
    }

    /// A bus driver that records what each host gave it (the real one is sdmmc(4)'s).
    struct BusDriver;

    static BUS_UNITS: UnitTable = UnitTable::new();
    static BUS: Typed<BusDriver> = Typed::NEW;

    impl Driver for BusDriver {
        const NAME: &'static [u8] = b"sdmmc";
        const CLASS: Devclass = DV_DULL;
        type Bus = Sdmmcbus;
        type Softc = ();
        fn units() -> &'static UnitTable {
            &BUS_UNITS
        }
        fn softc(_id: &Ident<'_>) {}
        fn probe(_parent: Option<&DevRef>, _m: &Match, saa: &SdmmcbusAttachArgs) -> i32 {
            i32::from(!REFUSE.with(Cell::get) && saa.busname == b"sdmmc")
        }
        fn attach(_parent: Option<&DevRef>, _dev: &DevRef, _sc: &(), saa: &SdmmcbusAttachArgs) {
            let ocr = saa.chip.take().map_or(0, |c| c.host_ocr());
            BUSES.with(|b| b.borrow_mut().push((saa.caps, ocr, saa.dmat.is_some())));
        }
    }

    /// QEMU's sdhci-pci: SDHC 2.00, 52 MHz, ADMA2, high speed, 3.3 V.
    const QEMU_VERSION: u16 = 0x0001;
    const QEMU_CAPS: u32 = (0x34 << SDHC_BASE_FREQ_SHIFT)
        | SDHC_ADMA2_SUPP
        | SDHC_HIGH_SPEED_SUPP
        | SDHC_VOLTAGE_SUPP_3_3V;

    /// A controller at the root, the memory lock held, cold.
    struct Machine {
        fake: &'static FakeSdhc,
        sc: MArc<Sdhc>,
        dmat: &'static FakeDmaTag,
        tag: DmaRef,
        _mem: MutexGuard<'static, ()>,
    }

    impl Machine {
        /// `sdhc_host_found` of the next slot over the scripted controller.
        fn found(&self, usedma: bool, capmask: u64, capset: u64) -> Result<(), Errno> {
            sdhc_host_found(&self.sc, Regs::Fake(self.fake), usedma, capmask, capset)
        }

        /// Host `n`.
        fn host(&self, n: usize) -> MArc<SdhcHost> {
            self.sc.host(n).expect("a host")
        }

        /// The register of `width` bytes at `off`.
        fn reg(&self, off: usize, width: usize) -> u32 {
            self.fake.ctl().get(off, width)
        }
    }

    /// The machine before any host: `nslots` slots, the attachment's `flags`.
    fn machine(version: u16, caps: u32, nslots: usize, flags: u32) -> Machine {
        let mem = setup_root(&ROOT);
        add_row(row_loc(&BUS, &[0], &[], 0, FSTATE_STAR, 0));
        testutil::set_cold(true);
        BUSES.with(|b| b.borrow_mut().clear());
        REFUSE.with(|r| r.set(false));
        let Some(dev) = config_rootfound(b"sdhc", &Aux::Typed(&())) else {
            panic!("sdhc0");
        };
        let dmat = FakeDmaTag::make();
        let tag: DmaRef = Box::leak(Box::new(dmat));
        let Some(sc) = Sdhc::new(dev, nslots, flags, 0, Some(tag), 0, Box::new(NoFront)) else {
            panic!("the controller");
        };
        Machine {
            fake: FakeSdhc::make(version, caps),
            sc,
            dmat,
            tag,
            _mem: mem,
        }
    }

    /// QEMU's host, attached with DMA when `usedma`.
    fn qemu(usedma: bool) -> Machine {
        let m = machine(QEMU_VERSION, QEMU_CAPS, 1, 0);
        assert_eq!(m.found(usedma, 0, 0), Ok(()));
        m
    }

    /// What the bus drivers were given on this thread.
    fn buses() -> Vec<(u32, u32, bool)> {
        BUSES.with(|b| b.borrow().clone())
    }

    #[test]
    fn a_v2_host_attaches_its_bus() {
        let line = "sdhc0: SDHC 2.00, 52 MHz base clock\n";
        let before = testutil::printf_count_here(line);
        let m = qemu(true);
        assert_eq!(testutil::printf_count_here(line), before + 1);
        assert_eq!(m.sc.nhosts(), 1);
        assert_eq!(
            buses(),
            vec![(
                SMC_CAPS_4BIT_MODE | SMC_CAPS_DMA | SMC_CAPS_SD_HIGHSPEED | SMC_CAPS_MMC_HIGHSPEED,
                MMC_OCR_3_2V_3_3V | MMC_OCR_3_3V_3_4V,
                true
            )]
        );
        let hp = m.host(0);
        assert!(hp.has_flag(SHF_USE_DMA));
        assert!(!hp.has_flag(SHF_USE_DMA64));
        assert_eq!(sdhc_host_maxblklen(&hp), 512);
        assert_eq!(hp.clkbase.load(Ordering::Relaxed), 52_000);
        assert_eq!(m.dmat.mem.allocs.load(Ordering::Relaxed), 1);
        assert!(hp.state().adma2.is_some());
        // The reset enabled the interrupts.
        let imask = SDHC_CARD_REMOVAL
            | SDHC_CARD_INSERTION
            | SDHC_BUFFER_READ_READY
            | SDHC_BUFFER_WRITE_READY
            | SDHC_DMA_INTERRUPT
            | SDHC_BLOCK_GAP_EVENT
            | SDHC_TRANSFER_COMPLETE
            | SDHC_COMMAND_COMPLETE;
        assert_eq!(m.reg(SDHC_NINTR_SIGNAL_EN, 2), u32::from(imask));
        assert_eq!(
            m.reg(SDHC_EINTR_STATUS_EN, 2),
            u32::from(SDHC_EINTR_STATUS_MASK)
        );
        assert_eq!(m.reg(SDHC_TIMEOUT_CTL, 1), u32::from(SDHC_TIMEOUT_MAX));
    }

    #[test]
    fn a_v3_host_gives_8bit_and_ddr52_unless_masked() {
        let caps = (200 << SDHC_BASE_FREQ_SHIFT)
            | SDHC_ADMA2_SUPP
            | SDHC_64BIT_DMA_SUPP
            | SDHC_8BIT_MODE_SUPP
            | SDHC_VOLTAGE_SUPP_1_8V
            | (SDHC_MAX_BLK_LEN_2048 << SDHC_MAX_BLK_LEN_SHIFT);
        let m = machine(0x0002, caps, 2, SDHC_F_NONREMOVABLE);
        m.fake.ctl().set(SDHC_CAPABILITIES2, 4, SDHC_DDR50_SUPP);
        let line = "sdhc0: SDHC 3.00, 200 MHz base clock\n";
        let before = testutil::printf_count_here(line);
        assert_eq!(m.found(true, 0, 0), Ok(()));
        // The second host has DDR50 masked off through the high half.
        assert_eq!(m.found(false, u64::from(SDHC_DDR50_SUPP) << 32, 0), Ok(()));
        assert_eq!(testutil::printf_count_here(line), before + 2);
        assert_eq!(m.sc.nhosts(), 2);
        let base = SMC_CAPS_4BIT_MODE | SMC_CAPS_8BIT_MODE | SMC_CAPS_NONREMOVABLE;
        assert_eq!(
            buses(),
            vec![
                (
                    base | SMC_CAPS_DMA | SMC_CAPS_MMC_DDR52,
                    MMC_OCR_1_65V_1_95V,
                    true
                ),
                (base, MMC_OCR_1_65V_1_95V, true),
            ]
        );
        assert!(m.host(0).has_flag(SHF_USE_DMA64));
        assert_eq!(sdhc_host_maxblklen(&m.host(0)), 2048);
        assert!(!m.host(1).has_flag(SHF_USE_DMA));
    }

    #[test]
    fn a_v4_10_host_prints_its_minor() {
        let m = machine(SDHC_SPEC_VERS_4_10, 200 << SDHC_BASE_FREQ_SHIFT, 1, 0);
        let line = "sdhc0: SDHC 4.10, 200 MHz base clock\n";
        let before = testutil::printf_count_here(line);
        assert_eq!(m.found(false, 0, 0), Ok(()));
        assert_eq!(testutil::printf_count_here(line), before + 1);
    }

    #[test]
    fn a_base_clock_unknown_or_out_of_range_fails_the_host() {
        let m = machine(QEMU_VERSION, SDHC_VOLTAGE_SUPP_3_3V, 1, 0);
        let unknown = "sdhc0: base clock frequency unknown\n";
        let before = testutil::printf_count_here(unknown);
        assert_eq!(m.found(true, 0, 0), Err(Errno::EIO));
        assert_eq!(testutil::printf_count_here(unknown), before + 1);
        assert_eq!(m.sc.nhosts(), 0);
        assert!(m.sc.host(0).is_none());
        assert!(buses().is_empty());
        // The fixture holds the memory lock: the next one takes it again.
        drop(m);

        // 5 MHz is below what a v2 host may run at.
        let m = machine(QEMU_VERSION, 5 << SDHC_BASE_FREQ_SHIFT, 1, 0);
        let range = "sdhc0: base clock frequency out of range: 5 MHz\n";
        let before = testutil::printf_count_here(range);
        assert_eq!(m.found(true, 0, 0), Err(Errno::EIO));
        assert_eq!(testutil::printf_count_here(range), before + 1);
        assert_eq!(m.sc.nhosts(), 0);
    }

    #[test]
    fn a_descriptor_page_that_cannot_be_had_leaves_pio() {
        let m = machine(QEMU_VERSION, QEMU_CAPS, 1, 0);
        m.dmat.mem.fail.store(1, Ordering::Relaxed);
        let line = "sdhc0: can't allocate DMA descriptor table\n";
        let before = testutil::printf_count_here(line);
        assert_eq!(m.found(true, 0, 0), Ok(()));
        assert_eq!(testutil::printf_count_here(line), before + 1);
        assert!(!m.host(0).has_flag(SHF_USE_DMA));
        assert_eq!(buses()[0].0 & SMC_CAPS_DMA, 0);
    }

    #[test]
    fn a_bus_that_does_not_attach_frees_the_page() {
        // Bug 1800: the C frees the host and leaks its descriptor page.
        let m = machine(QEMU_VERSION, QEMU_CAPS, 1, 0);
        REFUSE.with(|r| r.set(true));
        assert_eq!(m.found(true, 0, 0), Ok(()));
        assert_eq!(m.sc.nhosts(), 0);
        assert!(m.sc.host(0).is_none());
        assert_eq!(m.dmat.mem.allocs.load(Ordering::Relaxed), 1);
        assert_eq!(m.dmat.mem.frees.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn clock_divisors() {
        // (version, base kHz, wanted kHz, divisor field)
        for (version, base, freq, div) in [
            (QEMU_VERSION, 52_000, 400, 128),
            (QEMU_VERSION, 52_000, 25_000, 2),
            (QEMU_VERSION, 52_000, 52_000, 0),
            (QEMU_VERSION, 52_000, 100, -1),
            (0x0002, 200_000, 400, 250),
            (0x0002, 200_000, 200_000, 0),
            (0x0002, 200_000, 50_000, 2),
            (0x0002, 200_000, 50, -1),
        ] {
            assert_eq!(
                sdhc_clock_divisor(version, base, freq),
                div,
                "{version} {base} {freq}"
            );
        }
    }

    #[test]
    fn the_highest_voltage_both_sides_have() {
        let all = MMC_OCR_1_65V_1_95V | MMC_OCR_2_9V_3_0V | MMC_OCR_3_3V_3_4V;
        assert_eq!(sdhc_select_vdd(all, all), Some(SDHC_VOLTAGE_3_3V));
        assert_eq!(
            sdhc_select_vdd(all, MMC_OCR_3_0V_3_1V | MMC_OCR_2_9V_3_0V),
            Some(SDHC_VOLTAGE_3_0V)
        );
        assert_eq!(
            sdhc_select_vdd(MMC_OCR_1_65V_1_95V, all),
            Some(SDHC_VOLTAGE_1_8V)
        );
        assert_eq!(
            sdhc_select_vdd(MMC_OCR_3_2V_3_3V, MMC_OCR_1_65V_1_95V),
            None
        );
    }

    #[test]
    fn command_and_mode_registers() {
        let cmd = SdmmcCommand::new(0, 0, 0);
        assert_eq!(sdhc_command_reg(&cmd), SDHC_NO_RESPONSE);
        let cmd = SdmmcCommand::new(17, 0, SCF_CMD_ADTC | SCF_CMD_READ | SCF_RSP_R1);
        assert_eq!(
            sdhc_command_reg(&cmd),
            (17 << SDHC_COMMAND_INDEX_SHIFT)
                | SDHC_CRC_CHECK_ENABLE
                | SDHC_INDEX_CHECK_ENABLE
                | SDHC_RESP_LEN_48
        );
        let cmd = SdmmcCommand::new(2, 0, SCF_RSP_R2);
        assert_eq!(
            sdhc_command_reg(&cmd),
            (2 << SDHC_COMMAND_INDEX_SHIFT) | SDHC_CRC_CHECK_ENABLE | SDHC_RESP_LEN_136
        );
        let cmd = SdmmcCommand::new(7, 0, SCF_RSP_R1B);
        assert_eq!(
            sdhc_command_reg(&cmd) & SDHC_RESP_LEN_48_CHK_BUSY,
            SDHC_RESP_LEN_48_CHK_BUSY
        );

        let mut buf = [0u8; 1024];
        let cmd = SdmmcCommand::new(18, 0, SCF_CMD_READ | SCF_RSP_R1)
            .with_data(CmdData::Pio(&mut buf), 512);
        assert_eq!(
            sdhc_command_reg(&cmd) & SDHC_DATA_PRESENT_SELECT,
            SDHC_DATA_PRESENT_SELECT
        );
        assert_eq!(sdhc_transfer_mode(&cmd, 0, true), SDHC_READ_MODE);
        assert_eq!(
            sdhc_transfer_mode(&cmd, 1, true),
            SDHC_READ_MODE | SDHC_BLOCK_COUNT_ENABLE
        );
        assert_eq!(
            sdhc_transfer_mode(&cmd, 2, true),
            SDHC_READ_MODE
                | SDHC_BLOCK_COUNT_ENABLE
                | SDHC_MULTI_BLOCK_MODE
                | SDHC_AUTO_CMD12_ENABLE
        );
        // SDIO's extended read stops by its own count, and PIO data is never DMA.
        let mut buf = [0u8; 1024];
        let cmd = SdmmcCommand::new(SD_IO_RW_EXTENDED, 0, SCF_RSP_R1)
            .with_data(CmdData::Pio(&mut buf), 512);
        assert_eq!(
            sdhc_transfer_mode(&cmd, 2, true),
            SDHC_BLOCK_COUNT_ENABLE | SDHC_MULTI_BLOCK_MODE
        );
        let segs = [DmaSeg {
            addr: 0x1000,
            len: 1024,
        }];
        let cmd = SdmmcCommand::new(25, 0, SCF_RSP_R1).with_data(
            CmdData::Dma {
                segs: &segs,
                len: 1024,
            },
            512,
        );
        assert_eq!(sdhc_transfer_mode(&cmd, 2, false) & SDHC_DMA_ENABLE, 0);
        assert_eq!(
            sdhc_transfer_mode(&cmd, 2, true) & SDHC_DMA_ENABLE,
            SDHC_DMA_ENABLE
        );
    }

    /// A descriptor page of the machine's tag.
    fn page(m: &Machine) -> DmaBuf {
        let req = DmaReq {
            size: PAGE_SIZE,
            align: PAGE_SIZE,
            zero: true,
            ..DmaReq::default()
        };
        DmaBuf::alloc(m.tag.memory(), &req).expect("a page")
    }

    #[test]
    fn adma2_tables_in_both_formats() {
        let m = machine(QEMU_VERSION, QEMU_CAPS, 1, 0);
        let mut p = page(&m);
        let segs = [
            DmaSeg {
                addr: 0x1_2345_6000,
                len: 4096,
            },
            DmaSeg {
                addr: 0x8000,
                len: 65_536,
            },
        ];
        let trans = SDHC_ADMA2_VALID | SDHC_ADMA2_ACT_TRANS;

        assert_eq!(sdhc_adma2_write(&mut p, &segs, false), Ok(()));
        let d: SdhcAdma2Descriptor32 = p.read(0);
        assert_eq!(
            (
                u16::from_le(d.attribute),
                u16::from_le(d.length),
                u32::from_le(d.address)
            ),
            (trans, 4096, 0x2345_6000)
        );
        let d: SdhcAdma2Descriptor32 = p.read(8);
        // 65,536 bytes is a length of 0.
        assert_eq!(
            (
                u16::from_le(d.attribute),
                u16::from_le(d.length),
                u32::from_le(d.address)
            ),
            (trans | SDHC_ADMA2_END, 0, 0x8000)
        );
        assert_eq!(u16::from_le(p.read::<u16>(16)), 0);

        assert_eq!(sdhc_adma2_write(&mut p, &segs, true), Ok(()));
        let d: SdhcAdma2Descriptor64 = p.read(0);
        assert_eq!(
            (
                u16::from_le(d.attribute),
                u32::from_le(d.address_lo),
                u32::from_le(d.address_hi)
            ),
            (trans, 0x2345_6000, 1)
        );
        let d: SdhcAdma2Descriptor64 = p.read(12);
        assert_eq!(u16::from_le(d.attribute), trans | SDHC_ADMA2_END);
        assert_eq!(u16::from_le(p.read::<u16>(24)), 0);

        // The most a page holds with its terminator: 511 short, 340 long descriptors.
        let many = vec![DmaSeg { addr: 0, len: 512 }; 512];
        assert_eq!(sdhc_adma2_write(&mut p, &many[..511], false), Ok(()));
        assert_eq!(sdhc_adma2_write(&mut p, &many, false), Err(Errno::EINVAL));
        assert_eq!(sdhc_adma2_write(&mut p, &many[..340], true), Ok(()));
        assert_eq!(
            sdhc_adma2_write(&mut p, &many[..341], true),
            Err(Errno::EINVAL)
        );
    }

    /// `exec_command` of `cmd` on host 0.
    fn exec(m: &Machine, cmd: &mut SdmmcCommand<'_>) {
        sdhc_exec_command(&m.host(0), cmd);
        assert!(cmd.flags & SCF_ITSDONE != 0);
    }

    #[test]
    fn block_counts_the_c_narrows_are_refused() {
        // Bug 1804.
        let m = qemu(false);
        let mut buf = vec![0u8; 65_636];

        // A block length of 0, which the C divides by.
        let mut cmd = SdmmcCommand::new(17, 0, SCF_CMD_READ | SCF_RSP_R1)
            .with_data(CmdData::Pio(&mut buf[..512]), 0);
        exec(&m, &mut cmd);
        assert_eq!(cmd.error, Some(Errno::EINVAL));

        // 65,636 one-byte blocks: 100 once narrowed to 16 bits.
        let line = "sdhc0: too much data\n";
        let before = testutil::printf_count_here(line);
        let mut cmd = SdmmcCommand::new(18, 0, SCF_CMD_READ | SCF_RSP_R1)
            .with_data(CmdData::Pio(&mut buf), 1);
        exec(&m, &mut cmd);
        assert_eq!(cmd.error, Some(Errno::EINVAL));
        // 513 blocks, the C's own limit.
        let mut cmd = SdmmcCommand::new(18, 0, SCF_CMD_READ | SCF_RSP_R1)
            .with_data(CmdData::Pio(&mut buf[..513]), 1);
        exec(&m, &mut cmd);
        assert_eq!(cmd.error, Some(Errno::EINVAL));
        assert_eq!(testutil::printf_count_here(line), before + 2);

        // A block size past 16 bits, which the C truncates.
        let mut cmd = SdmmcCommand::new(18, 0, SCF_CMD_READ | SCF_RSP_R1)
            .with_data(CmdData::Pio(&mut buf[..65_600]), 65_600);
        exec(&m, &mut cmd);
        assert_eq!(cmd.error, Some(Errno::EINVAL));

        let line = "sdhc0: data not a multiple of 2 bytes\n";
        let before = testutil::printf_count_here(line);
        let mut cmd = SdmmcCommand::new(18, 0, SCF_CMD_READ | SCF_RSP_R1)
            .with_data(CmdData::Pio(&mut buf[..3]), 2);
        exec(&m, &mut cmd);
        assert_eq!(cmd.error, Some(Errno::EINVAL));
        assert_eq!(testutil::printf_count_here(line), before + 1);

        // None of them reached the controller.
        assert!(m.fake.ctl().cmds.is_empty());
    }

    #[test]
    fn a_command_returns_its_response() {
        let m = qemu(false);
        m.fake.ctl().resp = [0x0302_0100, 0x0706_0504, 0x0b0a_0908, 0xff0e_0d0c];
        let mut cmd = SdmmcCommand::new(13, 0x1234_0000, SCF_RSP_R1);
        exec(&m, &mut cmd);
        assert_eq!(cmd.error, None);
        assert_eq!(cmd.resp[0], 0x0302_0100);
        {
            let c = m.fake.ctl();
            assert_eq!(c.cmds.len(), 1);
            assert_eq!(c.cmds[0].arg, 0x1234_0000);
            assert_eq!(
                c.cmds[0].command,
                (13 << SDHC_COMMAND_INDEX_SHIFT)
                    | SDHC_CRC_CHECK_ENABLE
                    | SDHC_INDEX_CHECK_ENABLE
                    | SDHC_RESP_LEN_48
            );
        }
        // The LED is off again.
        assert_eq!(m.reg(SDHC_HOST_CTL, 1) & u32::from(SDHC_LED_ON), 0);

        // A long response: the 15 bytes the controller keeps, the last byte left alone.
        let mut cmd = SdmmcCommand::new(2, 0, SCF_RSP_R2);
        exec(&m, &mut cmd);
        assert_eq!(cmd.error, None);
        assert_eq!(
            cmd.resp,
            [0x0302_0100, 0x0706_0504, 0x0b0a_0908, 0x000e_0d0c]
        );
    }

    #[test]
    fn a_time_out_is_an_error_and_resets_the_lines() {
        // Bug 1810: the C's cold wait hands the error status back, read as success.
        let m = qemu(false);
        m.fake.ctl().mode = FakeMode::Timeout;
        let from = m.fake.ctl().log.len();
        let mut cmd = SdmmcCommand::new(8, 0x1aa, SCF_RSP_R1);
        exec(&m, &mut cmd);
        assert_eq!(cmd.error, Some(Errno::ETIMEDOUT));
        let c = m.fake.ctl();
        assert!(c.log[from..].contains(&(
            SDHC_SOFTWARE_RESET,
            1,
            u32::from(SDHC_RESET_DAT | SDHC_RESET_CMD),
            true
        )));
        // The error was acknowledged and nothing is left in the host's soft status.
        assert_eq!(c.get(SDHC_EINTR_STATUS, 2), 0);
        assert_eq!(c.get(SDHC_NINTR_STATUS, 2), 0);
        drop(c);
        let st = m.host(0);
        assert_eq!(st.state().intr_status, 0);
    }

    #[test]
    fn thirty_two_bit_access_writes_whole_words() {
        let m = machine(QEMU_VERSION, QEMU_CAPS, 1, SDHC_F_32BIT_ACCESS);
        assert_eq!(m.found(false, 0, 0), Ok(()));
        let from = m.fake.ctl().log.len();
        let mut buf = [0u8; 8];
        let mut cmd = SdmmcCommand::new(17, 0xabcd, SCF_CMD_READ | SCF_RSP_R1)
            .with_data(CmdData::Pio(&mut buf), 8);
        exec(&m, &mut cmd);
        assert_eq!(cmd.error, None);
        let c = m.fake.ctl();
        let log = &c.log[from..];
        assert!(log.iter().all(|&(_, width, _, _)| width == 4));
        let words: Vec<(usize, u32)> = log
            .iter()
            .filter(|&&(off, _, _, write)| {
                write && matches!(off, SDHC_ARGUMENT | SDHC_BLOCK_SIZE | SDHC_TRANSFER_MODE)
            })
            .map(|&(off, _, v, _)| (off, v))
            .collect();
        let mode = SDHC_READ_MODE | SDHC_BLOCK_COUNT_ENABLE;
        let command =
            sdhc_command_reg(&SdmmcCommand::new(17, 0, SCF_RSP_R1)) | SDHC_DATA_PRESENT_SELECT;
        assert_eq!(
            words,
            vec![
                (SDHC_ARGUMENT, 0xabcd),
                (SDHC_BLOCK_SIZE, (1 << 16) | 8),
                (
                    SDHC_TRANSFER_MODE,
                    (u32::from(command) << 16) | u32::from(mode)
                ),
            ]
        );
    }

    #[test]
    fn pio_reads_and_writes_move_the_words() {
        let m = qemu(false);
        m.fake.ctl().data.extend([
            0x0403_0201,
            0x0807_0605,
            0xff0b_0a09,
            0x1413_1211,
            0x1817_1615,
        ]);
        // One block of 11 bytes: the tail is the low bytes of the last word.
        let mut buf = [0u8; 11];
        let mut cmd = SdmmcCommand::new(17, 0, SCF_CMD_READ | SCF_RSP_R1)
            .with_data(CmdData::Pio(&mut buf), 11);
        exec(&m, &mut cmd);
        assert_eq!(cmd.error, None);
        assert_eq!(buf, [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11]);
        // Two blocks of 4 bytes: a multiple-block read with the automatic stop.
        let mut buf = [0u8; 8];
        let mut cmd = SdmmcCommand::new(18, 0, SCF_CMD_READ | SCF_RSP_R1)
            .with_data(CmdData::Pio(&mut buf), 4);
        exec(&m, &mut cmd);
        assert_eq!(cmd.error, None);
        assert_eq!(buf, [0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18]);
        assert_eq!(
            m.fake.ctl().cmds[1].mode,
            SDHC_READ_MODE
                | SDHC_BLOCK_COUNT_ENABLE
                | SDHC_MULTI_BLOCK_MODE
                | SDHC_AUTO_CMD12_ENABLE
        );

        let mut buf = [1u8, 2, 3, 4, 5, 6, 7];
        let mut cmd = SdmmcCommand::new(24, 0, SCF_RSP_R1).with_data(CmdData::Pio(&mut buf), 7);
        exec(&m, &mut cmd);
        assert_eq!(cmd.error, None);
        assert_eq!(m.fake.ctl().written, vec![0x0403_0201, 0x0007_0605]);
    }

    #[test]
    fn a_dma_command_writes_its_table() {
        let m = qemu(true);
        let segs = [
            DmaSeg {
                addr: 0x4000,
                len: 512,
            },
            DmaSeg {
                addr: 0x9000,
                len: 512,
            },
        ];
        let mut cmd = SdmmcCommand::new(18, 0, SCF_CMD_READ | SCF_RSP_R1).with_data(
            CmdData::Dma {
                segs: &segs,
                len: 1024,
            },
            512,
        );
        exec(&m, &mut cmd);
        assert_eq!(cmd.error, None);
        let hp = m.host(0);
        let st = hp.state();
        let Some(p) = st.adma2.as_ref() else {
            panic!("a descriptor page");
        };
        assert_eq!(m.reg(SDHC_ADMA_SYSTEM_ADDR, 4), p.seg().addr as u32);
        let d: SdhcAdma2Descriptor32 = p.read(8);
        assert_eq!(u32::from_le(d.address), 0x9000);
        assert_eq!(
            u16::from_le(d.attribute),
            SDHC_ADMA2_VALID | SDHC_ADMA2_ACT_TRANS | SDHC_ADMA2_END
        );
        drop(st);
        assert_eq!(
            m.reg(SDHC_HOST_CTL, 1) & u32::from(SDHC_DMA_SELECT),
            u32::from(SDHC_DMA_SELECT_ADMA32)
        );
        assert_ne!(m.fake.ctl().cmds[0].mode & SDHC_DMA_ENABLE, 0);
    }

    #[test]
    fn an_interrupt_before_the_bus_is_dropped() {
        // Bug 1807: the C hands the bus's NULL on. The test bus has no sdmmc(4) core.
        let m = qemu(false);
        assert!(m.host(0).sdmmc.read().is_none());
        assert_eq!(sdhc_intr(&m.sc), 0);
        {
            let mut c = m.fake.ctl();
            c.raise(SDHC_CARD_INSERTION | SDHC_CARD_INTERRUPT);
            let en = c.get(SDHC_NINTR_STATUS_EN, 2) | u32::from(SDHC_CARD_INTERRUPT);
            c.set(SDHC_NINTR_STATUS_EN, 2, en);
        }
        assert_eq!(sdhc_intr(&m.sc), 1);
        assert_eq!(m.reg(SDHC_NINTR_STATUS, 2), 0);
        assert_eq!(
            m.reg(SDHC_NINTR_STATUS_EN, 2) & u32::from(SDHC_CARD_INTERRUPT),
            0
        );
        sdhc_needs_discover(&m.sc);
    }

    #[test]
    fn the_interrupt_hands_its_status_to_the_waiter() {
        let m = qemu(false);
        let hp = m.host(0);
        m.fake.ctl().raise(SDHC_COMMAND_COMPLETE);
        assert_eq!(sdhc_intr(&m.sc), 1);
        assert_eq!(hp.state().intr_status, SDHC_COMMAND_COMPLETE);
        // Warm: the status is there, so no sleep.
        testutil::set_cold(false);
        assert_eq!(
            sdhc_wait_intr(&hp, SDHC_COMMAND_COMPLETE, 1),
            SDHC_COMMAND_COMPLETE
        );
        assert_eq!(hp.state().intr_status, 0);

        // A time-out error: kept as the error status, and the waiter gets 0 after the reset.
        {
            let mut c = m.fake.ctl();
            c.set(SDHC_EINTR_STATUS, 2, u32::from(SDHC_DATA_TIMEOUT_ERROR));
            c.raise(SDHC_ERROR_INTERRUPT);
        }
        assert_eq!(sdhc_intr(&m.sc), 1);
        assert_eq!(hp.state().intr_error_status, SDHC_DATA_TIMEOUT_ERROR);
        assert_eq!(m.reg(SDHC_EINTR_STATUS, 2), 0);
        assert_eq!(sdhc_wait_intr(&hp, SDHC_TRANSFER_COMPLETE, 1), 0);
        let st = hp.state();
        assert_eq!((st.intr_status, st.intr_error_status), (0, 0));
    }

    #[test]
    fn suspend_and_resume_restore_the_first_registers() {
        let m = qemu(false);
        let saved: Vec<u8> = (1..=14).collect();
        m.fake.ctl().r[..14].copy_from_slice(&saved);
        assert_eq!(sdhc_activate(&m.sc, DVACT_SUSPEND), Ok(()));
        m.fake.ctl().r[..14].fill(0);
        assert_eq!(sdhc_activate(&m.sc, DVACT_RESUME), Ok(()));
        assert_eq!(m.fake.ctl().r[..14], saved[..]);
        // The resume reset the host first.
        assert_eq!(m.reg(SDHC_TIMEOUT_CTL, 1), u32::from(SDHC_TIMEOUT_MAX));
    }

    #[test]
    fn power_clock_and_width() {
        let m = qemu(false);
        let hp = m.host(0);
        let ocr = MMC_OCR_3_2V_3_3V | MMC_OCR_3_3V_3_4V;
        assert_eq!(sdhc_bus_power(&hp, ocr), Ok(()));
        assert_eq!(
            m.reg(SDHC_POWER_CTL, 1),
            u32::from((SDHC_VOLTAGE_3_3V << SDHC_VOLTAGE_SHIFT) | SDHC_BUS_POWER)
        );
        assert_eq!(sdhc_bus_power(&hp, MMC_OCR_1_65V_1_95V), Err(Errno::EINVAL));
        assert_eq!(sdhc_bus_power(&hp, 0), Ok(()));
        assert_eq!(m.reg(SDHC_POWER_CTL, 1), 0);
        m.fake.ctl().no_power = true;
        assert_eq!(sdhc_bus_power(&hp, ocr), Err(Errno::ENXIO));

        assert_eq!(sdhc_bus_clock(&hp, 400, SDMMC_TIMING_LEGACY), Ok(()));
        assert_eq!(
            m.reg(SDHC_CLOCK_CTL, 2),
            sdhc_sdclk_div(128) as u32
                | u32::from(SDHC_INTCLK_ENABLE | SDHC_INTCLK_STABLE | SDHC_SDCLK_ENABLE)
        );
        assert_eq!(m.reg(SDHC_HOST_CTL, 1) & u32::from(SDHC_HIGH_SPEED), 0);
        assert_eq!(sdhc_bus_clock(&hp, 50_000, SDMMC_TIMING_MMC_DDR52), Ok(()));
        assert_ne!(m.reg(SDHC_HOST_CTL, 1) & u32::from(SDHC_HIGH_SPEED), 0);
        assert_eq!(
            sdhc_bus_clock(&hp, SDMMC_SDCLK_OFF, SDMMC_TIMING_LEGACY),
            Ok(())
        );
        assert_eq!(m.reg(SDHC_CLOCK_CTL, 2), 0);
        assert_eq!(
            sdhc_bus_clock(&hp, 100, SDMMC_TIMING_LEGACY),
            Err(Errno::EINVAL)
        );

        assert_eq!(sdhc_bus_width(&hp, 4), Ok(()));
        assert_ne!(m.reg(SDHC_HOST_CTL, 1) & u32::from(SDHC_4BIT_MODE), 0);
        assert_eq!(sdhc_bus_width(&hp, 1), Ok(()));
        assert_eq!(m.reg(SDHC_HOST_CTL, 1) & u32::from(SDHC_4BIT_MODE), 0);
        assert_eq!(sdhc_bus_width(&hp, 3), Err(Errno::EINVAL));
        // A v2 host has no 1.8 V signalling.
        assert_eq!(
            sdhc_signal_voltage(&hp, SDMMC_SIGNAL_VOLTAGE_180),
            Err(Errno::EINVAL)
        );
        assert!(sdhc_card_detect(&hp));
    }
}
/* </TESTS> */
