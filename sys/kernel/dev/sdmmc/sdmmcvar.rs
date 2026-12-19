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
//! `<dev/sdmmc/sdmmcvar.h>`: the SD/MMC bus's records: the commands sent to the cards, one
//! function per memory card or SDIO function found in a slot, and the decoded CSD, CID, SCR
//! and CIS.
//!
//! Upstream: sys/dev/sdmmc/sdmmcvar.h @ 3ce1f3f79392
//! LZ: sys/dev/sdmmc/sdmmcvar.rs@e8249449d905
//!
//! The functions the header declares live in `sdmmc.rs`, `sdmmc_io.rs`, `sdmmc_cis.rs` and
//! `sdmmc_mem.rs`, the modules of the C files that define them; `struct sdmmc_softc` is
//! [`SdmmcCore`], the slot's bus, with what its lock guards in [`SdmmcBus`].
//!
//! ## Deviations
//! - The ioctl structures and numbers (`struct bio_sdmmc_command`, `struct bio_sdmmc_debug`,
//!   `SDIOCEXECMMC`, `SDIOCEXECAPP`, `SDIOCSETDEBUG`) are not written: `SDMMC_IOCTL` is not
//!   configured, no `bio_register` exists, and userland reaches none of them (U369).
//! - `cis1_info[]` of `struct sdmmc_cis` names its strings by [`Cis1Info`]: an offset into
//!   `cis1_info_buf` or a static string, where the C keeps pointers into the structure itself
//!   (or to string literals); the structure stays `Copy`.
//! - `c_error` is an `Option<Errno>` (`None` for 0).
//! - The host's fields of a command in progress (`c_resid`, `c_buf`) are the host's own
//!   locals: the command record carries only what the bus and the host exchange.
//! - `c_flags` and the `SCF_*` bits are `u32`, `c_blklen` a `usize`, `c_datalen` the length
//!   of the command's data ([`SdmmcCommand::datalen`]).
//!
//! ## Redesign
//! - `struct sdmmc_command`'s `c_data`, `c_datalen` and `c_dmamap` are one field, the data the
//!   command moves ([`CmdData`]): nothing, a slice of kernel memory the host moves by PIO
//!   (the C's `c_dmamap == NULL`), or the segments of the bus's loaded DMA map (the C's
//!   `c_dmamap->dm_segs`). The command borrows the data for its run, so a host can neither
//!   keep it nor reach memory that is not the command's.
//! - `c_task` goes: no command is ever queued as a task (the C's tasks are [`Task`], U361).
//! - `struct sdmmc_function` ([`Function`]) is a plain record in the bus's list, under the
//!   bus's lock with the list; a [`FnId`] (an index into the list) stands for the C's
//!   `struct sdmmc_function *` (`sc_card`, `sc_fn0`, a target's card). Its `sc` back pointer
//!   and its `sf_list` link go (the list owns it), and so does `cookie` (`cookies[]` is not
//!   written: U369). `child` is a counted handle of the function's driver.
//! - `struct sdmmc_task` (a function, its argument, a TAILQ link and `onqueue`) is [`Task`],
//!   a closed enum of the bus's own jobs (the discovery, the SDIO interrupt, a SCSI
//!   transfer's slot), each with one node of an index queue ([`TaskState`]): the function a
//!   task runs is the enum's arm, its argument the bus, `onqueue` the node's link.
//!   `sdmmc_init_task` is the node's place, `sdmmc_task_pending` [`TaskState::pending`].
//! - `struct sdmmc_softc` is split by what guards each member: [`SdmmcCore`] holds what is
//!   fixed at attach (the chip, the capabilities, the transfer limits) and the locks;
//!   `sc_lock` is an `Rwlocked<`[`SdmmcBus`]`>` over the members it guards ([`BusState`]:
//!   the mode flags, the function list, the selected card, function 0; the DMA map); the
//!   task list with `sc_dying` and `sc_task_thread` is a `Mutexed<`[`TaskState`]`>` at
//!   `IPL_SDMMC` (`splsdmmc`); `SMF_CARD_PRESENT` and `SMF_CONFIG_PENDING`, which the C sets
//!   and reads outside `sc_lock` (the task thread, `sdmmc_activate`), are atomics.
//!   `SDMMC_ASSERT_LOCKED` and `rw_assert_wrlock` are a function's `&mut BusState`: the
//!   borrow is the assertion, and no callee can give the lock up under its caller.
//! - `struct sdmmc_attach_args` hands an SDIO function's driver the bus and the function's
//!   [`FnId`] ([`SdmmcAttachArgs`]) on the bus [`Sdmmc`].

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::sync::atomic::AtomicBool;

use hal::cpu::intr::IPL_BIO;
use hal::dev::dma::DmaSeg;
use hal::mem::malloc::{MArc, MArray};
use hal::sync::mutex::Mutexed;
use hal::sync::rwlock::Rwlocked;
use hal::sync::slot::LoanSlot;
use sysdefs::base::errno::Errno;
use sysdefs::base::param::PAGE_SIZE;

use crate::base::idxq::{IdxAdapter, IdxLink, IdxQueue};
use crate::dev::bus_dma::{DmaRef, XsMap};
use crate::dev::device::{Bus, DevRef};
use crate::dev::sdmmc::sdmmc_io::IntrList;
use crate::dev::sdmmc::sdmmc_scsi::{SDMMC_SCSI_MAXCMDS, SdmmcScsiSoftc};
use crate::dev::sdmmc::sdmmcchip::SdmmcChip;
use crate::fs::buf::MAXPHYS;

/// `SCF_ITSDONE`: command is complete.
pub const SCF_ITSDONE: u32 = 0x0001;
/// `SCF_CMD_AC`.
pub const SCF_CMD_AC: u32 = 0x0000;
/// `SCF_CMD_ADTC`.
pub const SCF_CMD_ADTC: u32 = 0x0010;
/// `SCF_CMD_BC`.
pub const SCF_CMD_BC: u32 = 0x0020;
/// `SCF_CMD_BCR`.
pub const SCF_CMD_BCR: u32 = 0x0030;
/// `SCF_CMD_READ`: read command (data expected).
pub const SCF_CMD_READ: u32 = 0x0040;
/// `SCF_RSP_BSY`.
pub const SCF_RSP_BSY: u32 = 0x0100;
/// `SCF_RSP_136`.
pub const SCF_RSP_136: u32 = 0x0200;
/// `SCF_RSP_CRC`.
pub const SCF_RSP_CRC: u32 = 0x0400;
/// `SCF_RSP_IDX`.
pub const SCF_RSP_IDX: u32 = 0x0800;
/// `SCF_RSP_PRESENT`.
pub const SCF_RSP_PRESENT: u32 = 0x1000;
/* response types */
/// `SCF_RSP_R0`: none.
pub const SCF_RSP_R0: u32 = 0;
/// `SCF_RSP_R1`.
pub const SCF_RSP_R1: u32 = SCF_RSP_PRESENT | SCF_RSP_CRC | SCF_RSP_IDX;
/// `SCF_RSP_R1B`.
pub const SCF_RSP_R1B: u32 = SCF_RSP_PRESENT | SCF_RSP_CRC | SCF_RSP_IDX | SCF_RSP_BSY;
/// `SCF_RSP_R2`.
pub const SCF_RSP_R2: u32 = SCF_RSP_PRESENT | SCF_RSP_CRC | SCF_RSP_136;
/// `SCF_RSP_R3`.
pub const SCF_RSP_R3: u32 = SCF_RSP_PRESENT;
/// `SCF_RSP_R4`.
pub const SCF_RSP_R4: u32 = SCF_RSP_PRESENT;
/// `SCF_RSP_R5`.
pub const SCF_RSP_R5: u32 = SCF_RSP_PRESENT | SCF_RSP_CRC | SCF_RSP_IDX;
/// `SCF_RSP_R5B`.
pub const SCF_RSP_R5B: u32 = SCF_RSP_PRESENT | SCF_RSP_CRC | SCF_RSP_IDX | SCF_RSP_BSY;
/// `SCF_RSP_R6`.
pub const SCF_RSP_R6: u32 = SCF_RSP_PRESENT | SCF_RSP_CRC | SCF_RSP_IDX;
/// `SCF_RSP_R7`.
pub const SCF_RSP_R7: u32 = SCF_RSP_PRESENT | SCF_RSP_CRC | SCF_RSP_IDX;

/// `SCF_CMD(flags)`: the command type bits.
pub const fn scf_cmd(flags: u32) -> u32 {
    flags & 0x00f0
}

/// `SDMMC_VENDOR_INVALID`.
pub const SDMMC_VENDOR_INVALID: u16 = 0xffff;
/// `SDMMC_PRODUCT_INVALID`.
pub const SDMMC_PRODUCT_INVALID: u16 = 0xffff;
/// `SDMMC_FUNCTION_INVALID`.
pub const SDMMC_FUNCTION_INVALID: u8 = 0xff;

/// `SFF_ERROR`: function is poo; ignore it.
pub const SFF_ERROR: i32 = 0x0001;
/// `SFF_SDHC`: SD High Capacity card.
pub const SFF_SDHC: i32 = 0x0002;

/// `SDMMC_MAXNSEGS`.
pub const SDMMC_MAXNSEGS: usize = (MAXPHYS / PAGE_SIZE) + 1;

/// `SMF_SD_MODE`: host in SD mode (MMC otherwise).
pub const SMF_SD_MODE: i32 = 0x0001;
/// `SMF_IO_MODE`: host in I/O mode (SD mode only).
pub const SMF_IO_MODE: i32 = 0x0002;
/// `SMF_MEM_MODE`: host in memory mode (SD or MMC).
pub const SMF_MEM_MODE: i32 = 0x0004;
/// `SMF_UHS_MODE`: host in UHS mode.
pub const SMF_UHS_MODE: i32 = 0x0010;
/// `SMF_CARD_PRESENT`: card presence noticed.
pub const SMF_CARD_PRESENT: i32 = 0x0020;
/// `SMF_CARD_ATTACHED`: card driver(s) attached.
pub const SMF_CARD_ATTACHED: i32 = 0x0040;
/// `SMF_STOP_AFTER_MULTIPLE`: send a stop after a multiple cmd.
pub const SMF_STOP_AFTER_MULTIPLE: i32 = 0x0080;
/// `SMF_CONFIG_PENDING`: config_pending_incr() called.
pub const SMF_CONFIG_PENDING: i32 = 0x0100;

/// `SMC_CAPS_AUTO_STOP`: send CMD12 automagically by host.
pub const SMC_CAPS_AUTO_STOP: u32 = 0x0001;
/// `SMC_CAPS_4BIT_MODE`: 4-bits data bus width.
pub const SMC_CAPS_4BIT_MODE: u32 = 0x0002;
/// `SMC_CAPS_DMA`: DMA transfer.
pub const SMC_CAPS_DMA: u32 = 0x0004;
/// `SMC_CAPS_SPI_MODE`: SPI mode.
pub const SMC_CAPS_SPI_MODE: u32 = 0x0008;
/// `SMC_CAPS_POLL_CARD_DET`: polling card detect.
pub const SMC_CAPS_POLL_CARD_DET: u32 = 0x0010;
/// `SMC_CAPS_SINGLE_ONLY`: only single read/write.
pub const SMC_CAPS_SINGLE_ONLY: u32 = 0x0020;
/// `SMC_CAPS_8BIT_MODE`: 8-bits data bus width.
pub const SMC_CAPS_8BIT_MODE: u32 = 0x0040;
/// `SMC_CAPS_MULTI_SEG_DMA`: multiple segment DMA transfer.
pub const SMC_CAPS_MULTI_SEG_DMA: u32 = 0x0080;
/// `SMC_CAPS_SD_HIGHSPEED`: SD high-speed timing.
pub const SMC_CAPS_SD_HIGHSPEED: u32 = 0x0100;
/// `SMC_CAPS_MMC_HIGHSPEED`: MMC high-speed timing.
pub const SMC_CAPS_MMC_HIGHSPEED: u32 = 0x0200;
/// `SMC_CAPS_UHS_SDR50`: UHS SDR50 timing.
pub const SMC_CAPS_UHS_SDR50: u32 = 0x0400;
/// `SMC_CAPS_UHS_SDR104`: UHS SDR104 timing.
pub const SMC_CAPS_UHS_SDR104: u32 = 0x0800;
/// `SMC_CAPS_UHS_DDR50`: UHS DDR50 timing.
pub const SMC_CAPS_UHS_DDR50: u32 = 0x1000;
/// `SMC_CAPS_UHS_MASK`.
pub const SMC_CAPS_UHS_MASK: u32 = 0x1c00;
/// `SMC_CAPS_MMC_DDR52`: eMMC DDR52 timing.
pub const SMC_CAPS_MMC_DDR52: u32 = 0x2000;
/// `SMC_CAPS_MMC_HS200`: eMMC HS200 timing.
pub const SMC_CAPS_MMC_HS200: u32 = 0x4000;
/// `SMC_CAPS_MMC_HS400`: eMMC HS400 timing.
pub const SMC_CAPS_MMC_HS400: u32 = 0x8000;
/// `SMC_CAPS_NONREMOVABLE`: non-removable devices.
pub const SMC_CAPS_NONREMOVABLE: u32 = 0x10000;

/// `IPL_SDMMC`.
pub const IPL_SDMMC: i32 = IPL_BIO;

/// `struct sdmmc_csd`.
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct SdmmcCsd {
    /// `csdver`: CSD structure format.
    pub csdver: i32,
    /// `mmcver`: MMC version (for CID format).
    pub mmcver: i32,
    /// `capacity`: total number of sectors.
    pub capacity: i32,
    /// `sector_size`: sector size in bytes.
    pub sector_size: i32,
    /// `read_bl_len`: block length for reads.
    pub read_bl_len: i32,
    /// `tran_speed`: transfer speed (kbit/s).
    pub tran_speed: i32,
    /// `ccc`: Card Command Class for SD.
    pub ccc: i32,
}

/// `struct sdmmc_cid`.
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct SdmmcCid {
    /// `mid`: manufacturer identification number.
    pub mid: i32,
    /// `oid`: OEM/product identification number.
    pub oid: i32,
    /// `pnm`: product name (MMC v1 has the longest).
    pub pnm: [u8; 8],
    /// `rev`: product revision.
    pub rev: i32,
    /// `psn`: product serial number.
    pub psn: i32,
    /// `mdt`: manufacturing date.
    pub mdt: i32,
}

/// `struct sdmmc_scr`.
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct SdmmcScr {
    /// `sd_spec`.
    pub sd_spec: i32,
    /// `bus_width`.
    pub bus_width: i32,
}

/// `sdmmc_response`.
pub type SdmmcResponse = [u32; 4];

/// The data a command moves (`c_data`, `c_datalen`, `c_dmamap`; the module's redesign).
pub enum CmdData<'a> {
    /// No data (`c_data == NULL`, `c_datalen == 0`).
    None,
    /// Kernel memory the host moves by PIO, the whole slice (`c_dmamap == NULL`): read into
    /// with `SCF_CMD_READ`, written from without.
    Pio(&'a mut [u8]),
    /// The bus's loaded DMA map (`c_dmamap`): its segments and the bytes they cover.
    Dma {
        /// `dm_segs[0 .. dm_nsegs]`.
        segs: &'a [DmaSeg],
        /// `c_datalen`: `dm_mapsize`.
        len: usize,
    },
}

/// `struct sdmmc_command`: one command for the cards, built on the caller's stack and lent
/// to the host's `exec_command` for its run.
pub struct SdmmcCommand<'a> {
    /// `c_opcode`: SD or MMC command index.
    pub opcode: u16,
    /// `c_arg`: SD/MMC command argument.
    pub arg: u32,
    /// `c_resp`: response buffer.
    pub resp: SdmmcResponse,
    /// `c_data`, `c_datalen`, `c_dmamap`: the data.
    pub data: CmdData<'a>,
    /// `c_blklen`: block length.
    pub blklen: usize,
    /// `c_flags`: `SCF_*`.
    pub flags: u32,
    /// `c_error`: errno value on completion.
    pub error: Option<Errno>,
}

impl<'a> SdmmcCommand<'a> {
    /// `bzero(&cmd, sizeof cmd)` and the opcode, argument and flags set: no data, no
    /// response, no error.
    pub const fn new(opcode: u16, arg: u32, flags: u32) -> Self {
        Self {
            opcode,
            arg,
            resp: [0; 4],
            data: CmdData::None,
            blklen: 0,
            flags,
            error: None,
        }
    }

    /// The command with `data` to move in blocks of `blklen` bytes.
    #[must_use]
    pub fn with_data(mut self, data: CmdData<'a>, blklen: usize) -> Self {
        self.data = data;
        self.blklen = blklen;
        self
    }

    /// `c_datalen`: the bytes the command moves.
    pub fn datalen(&self) -> usize {
        match &self.data {
            CmdData::None => 0,
            CmdData::Pio(b) => b.len(),
            CmdData::Dma { len, .. } => *len,
        }
    }
}

/// One string of `cis1_info[]`: where the C keeps a `char *`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cis1Info {
    /// A NUL-terminated string at this offset of `cis1_info_buf`.
    Buf(usize),
    /// A string literal (`sdmmc_check_cis_quirks`).
    Static(&'static [u8]),
}

/// `struct sdmmc_cis`: decoded PC Card 16 based Card Information Structure (CIS), per card
/// (function 0) and per function (1 and greater).
#[derive(Clone, Copy, Debug)]
pub struct SdmmcCis {
    /// `manufacturer`.
    pub manufacturer: u16,
    /// `product`.
    pub product: u16,
    /// `function`.
    pub function: u8,
    /// `cis1_major`.
    pub cis1_major: u8,
    /// `cis1_minor`.
    pub cis1_minor: u8,
    /// `cis1_info_buf`.
    pub cis1_info_buf: [u8; 256],
    /// `cis1_info`.
    pub cis1_info: [Option<Cis1Info>; 4],
}

impl SdmmcCis {
    /// A zeroed CIS.
    pub const fn new() -> Self {
        Self {
            manufacturer: 0,
            product: 0,
            function: 0,
            cis1_major: 0,
            cis1_minor: 0,
            cis1_info_buf: [0; 256],
            cis1_info: [None; 4],
        }
    }

    /// `cis1_info[i]` as the bytes before its NUL, `None` for the C's NULL.
    pub fn info(&self, i: usize) -> Option<&[u8]> {
        match self.cis1_info.get(i).copied().flatten()? {
            Cis1Info::Buf(start) => {
                let s = self.cis1_info_buf.get(start..).unwrap_or(&[]);
                Some(&s[..s.iter().position(|&c| c == 0).unwrap_or(s.len())])
            }
            Cis1Info::Static(s) => Some(s),
        }
    }
}

impl Default for SdmmcCis {
    fn default() -> Self {
        Self::new()
    }
}

/// A function of the bus's list (the C's `struct sdmmc_function *`): its index, stable from
/// its insertion until `sdmmc_card_detach` empties the list (the module's redesign).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FnId(u8);

impl FnId {
    /// The function at `i` of the list.
    pub const fn new(i: u8) -> Self {
        Self(i)
    }

    /// Its index in the list.
    pub const fn index(self) -> usize {
        self.0 as usize
    }
}

/// `struct sdmmc_function`: either an SD card I/O function or a SD/MMC memory card from a
/// "stack of cards" that responded to CMD2. For a combo card with one I/O function and one
/// memory card, there will be two of these records. Each card slot has such a list.
#[derive(Clone)]
pub struct Function {
    /* common members */
    /// `rca`: relative card address.
    pub rca: u16,
    /// `flags`: `SFF_*`.
    pub flags: i32,
    /* SD card I/O function members */
    /// `number`: I/O function number or -1.
    pub number: i32,
    /// `child`: function driver.
    pub child: Option<DevRef>,
    /// `cis`: decoded CIS.
    pub cis: SdmmcCis,
    /// `cur_blklen`: current block length.
    pub cur_blklen: u32,
    /* SD/MMC memory card members */
    /// `csd`: decoded CSD value.
    pub csd: SdmmcCsd,
    /// `cid`: decoded CID value.
    pub cid: SdmmcCid,
    /// `raw_cid`: temp. storage for decoding.
    pub raw_cid: SdmmcResponse,
    /// `scr`: decoded SCR value.
    pub scr: SdmmcScr,
}

impl Function {
    /// `sdmmc_function_alloc`'s record (`M_ZERO`): no I/O function number, the CIS's ids
    /// invalid, the current block length the host's longest.
    pub fn new(cur_blklen: u32) -> Self {
        let mut cis = SdmmcCis::new();
        cis.manufacturer = SDMMC_VENDOR_INVALID;
        cis.product = SDMMC_PRODUCT_INVALID;
        cis.function = SDMMC_FUNCTION_INVALID;
        Self {
            rca: 0,
            flags: 0,
            number: -1,
            child: None,
            cis,
            cur_blklen,
            csd: SdmmcCsd::default(),
            cid: SdmmcCid::default(),
            raw_cid: [0; 4],
            scr: SdmmcScr::default(),
        }
    }

    /// `ISSET(sf->flags, f)`.
    pub fn has_flag(&self, f: i32) -> bool {
        self.flags & f != 0
    }
}
/// A job of the bus's task thread: `struct sdmmc_task`'s function and argument, of which
/// the C has three (`sdmmc_discover_task`, `sdmmc_intr_task`, a SCSI transfer's
/// `sdmmc_complete_xs`), all the bus's own. Each has one node of [`TaskState`]'s queue, so
/// a task is queued once at most, as the C's `onqueue` makes it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Task {
    /// `sc_discover_task`: `sdmmc_discover_task(sc)`.
    Discover,
    /// `sc_intr_task`: `sdmmc_intr_task(sc)`.
    Intr,
    /// `ccb->ccb_task`: `sdmmc_complete_xs(ccb)` of the SCSI emulation's ccb in this slot
    /// (below [`SDMMC_SCSI_MAXCMDS`]).
    Xs(u8),
}

impl Task {
    /// The task's node in [`TaskState::nodes`].
    pub const fn node(self) -> usize {
        match self {
            Task::Discover => 0,
            Task::Intr => 1,
            Task::Xs(slot) => 2 + slot as usize,
        }
    }

    /// The task whose node is `i`.
    pub fn of(i: usize) -> Option<Task> {
        match i {
            0 => Some(Task::Discover),
            1 => Some(Task::Intr),
            i if i < SDMMC_TASK_NODES => u8::try_from(i - 2).ok().map(Task::Xs),
            _ => None,
        }
    }
}

/// The nodes of the task queue: one per [`Task`].
pub const SDMMC_TASK_NODES: usize = 2 + SDMMC_SCSI_MAXCMDS;

/// A task's node: its link on the queue (`next`, and `onqueue` as whether it is linked).
#[derive(Default)]
pub struct TaskNode {
    link: IdxLink,
}

/// The queue's family of links.
pub struct TaskLink;

impl IdxAdapter for TaskLink {
    type Elem = TaskNode;
    fn link(e: &TaskNode) -> &IdxLink {
        &e.link
    }
    fn link_mut(e: &mut TaskNode) -> &mut IdxLink {
        &mut e.link
    }
}

/// What `splsdmmc` guards: `sc_tskq` over the tasks' nodes, `sc_dying` and whether the task
/// thread runs (`sc_task_thread != NULL`).
pub struct TaskState {
    /// The tasks' nodes, [`Task::node`] each.
    pub nodes: [TaskNode; SDMMC_TASK_NODES],
    /// `sc_tskq`.
    pub q: IdxQueue<TaskLink>,
    /// `sc_dying`: 1 when the bus detaches, -1 when a suspend asks the thread to detach the
    /// card and discover it again.
    pub dying: i8,
    /// `sc_task_thread != NULL`.
    pub thread: bool,
}

impl TaskState {
    /// An empty queue, the thread not made.
    pub fn new() -> Self {
        Self {
            nodes: core::array::from_fn(|_| TaskNode::default()),
            q: IdxQueue::new(),
            dying: 0,
            thread: false,
        }
    }

    /// `sdmmc_task_pending(task)`: the task is queued.
    pub fn pending(&self, t: Task) -> bool {
        self.nodes.get(t.node()).is_some_and(|n| n.link.is_linked())
    }

    /// `TAILQ_INSERT_TAIL(&sc->sc_tskq, task, next)`; a queued task stays where it is.
    pub fn add(&mut self, t: Task) {
        if !self.pending(t) {
            self.q.insert_tail(&mut self.nodes, t.node());
        }
    }

    /// `sdmmc_del_task(task)`: off the queue if it is on it.
    pub fn del(&mut self, t: Task) {
        if self.pending(t) {
            self.q.remove(&mut self.nodes, t.node());
        }
    }

    /// `TAILQ_FIRST` taken off the queue.
    pub fn pop(&mut self) -> Option<Task> {
        self.q.pop_head(&mut self.nodes).and_then(Task::of)
    }
}

impl Default for TaskState {
    fn default() -> Self {
        Self::new()
    }
}

/// The members of `struct sdmmc_softc` that `sc_lock` guards, but for the DMA map.
pub struct BusState {
    /// `sc_flags`'s mode bits (`SMF_SD_MODE`, `SMF_IO_MODE`, `SMF_MEM_MODE`,
    /// `SMF_UHS_MODE`, `SMF_CARD_ATTACHED`, `SMF_STOP_AFTER_MULTIPLE`, the host's flags).
    pub flags: i32,
    /// `sf_head`: the functions found, in the C's order. It only grows until
    /// `sdmmc_card_detach` empties it, so a [`FnId`] names one function for a card's life.
    pub fns: Vec<Function>,
    /// `sc_card`: the selected card.
    pub card: Option<FnId>,
    /// `sc_fn0`: function 0 (or the first memory card).
    pub fn0: Option<FnId>,
    /// `sc_function_count`: the SDIO functions but 0.
    pub function_count: i32,
}

impl BusState {
    /// The bus's state at attach, with the host's `flags`.
    pub fn new(flags: i32) -> Self {
        Self {
            flags,
            fns: Vec::new(),
            card: None,
            fn0: None,
            function_count: 0,
        }
    }

    /// `ISSET(sc->sc_flags, f)`.
    pub fn has_flag(&self, f: i32) -> bool {
        self.flags & f != 0
    }

    /// The function `sf` names.
    pub fn sf(&self, sf: FnId) -> &Function {
        match self.fns.get(sf.index()) {
            Some(f) => f,
            None => crate::assert::kpanic(format_args!("sdmmc: no function {}", sf.index())),
        }
    }

    /// The function `sf` names, to change.
    pub fn sf_mut(&mut self, sf: FnId) -> &mut Function {
        match self.fns.get_mut(sf.index()) {
            Some(f) => f,
            None => crate::assert::kpanic(format_args!("sdmmc: no function {}", sf.index())),
        }
    }

    /// `SIMPLEQ_INSERT_TAIL(&sc->sf_head, sf, sf_list)`: the new function's name.
    pub fn insert(&mut self, f: Function) -> FnId {
        let id = self.next_id();
        self.fns.push(f);
        id
    }

    /// The name the next function inserted takes.
    pub fn next_id(&self) -> FnId {
        match u8::try_from(self.fns.len()) {
            Ok(i) => FnId::new(i),
            Err(_) => crate::assert::kpanic(format_args!("sdmmc: too many functions")),
        }
    }

    /// The functions' names, in the list's order.
    pub fn ids(&self) -> impl Iterator<Item = FnId> + use<> {
        (0..self.fns.len()).filter_map(|i| u8::try_from(i).ok().map(FnId::new))
    }
}

/// What `sc_lock` guards: the bus's state and its DMA map (`sc_dmap`), siblings, so a
/// command can borrow the map's segments while it changes the state.
pub struct SdmmcBus {
    /// The state.
    pub st: BusState,
    /// `sc_dmap`: made at attach on a host with `SMC_CAPS_DMA`; in a slot, which is `Sync`
    /// for a map that is only `Send` (reached through `get_mut` under the write lock).
    pub dmap: LoanSlot<Option<XsMap>>,
    /// The bus's buffer for a PIO transfer whose data the kernel has only as an address:
    /// made at attach on a host without DMA (`MAXPHYS` bytes) or with `SMC_CAPS_SINGLE_ONLY`
    /// (one block, the host's longest).
    pub bounce: Option<MArray<u8>>,
    /// `sc_scsibus`: the memory card's SCSI emulation, while it is attached.
    pub scbus: Option<MArc<SdmmcScsiSoftc>>,
}

/// `struct sdmmc_softc`: one slot's bus.
pub struct SdmmcCore {
    /// `DEVNAME(sc)`, the unit's name, made once per attach: also the task thread's and the
    /// bus lock's name.
    pub name: &'static str,
    /// `sct`, `sch`: the host's chip.
    pub chip: Box<dyn SdmmcChip>,
    /// `sc_dmat`.
    pub dmat: Option<DmaRef>,
    /// `sc_caps`.
    pub caps: u32,
    /// `sc_max_seg`: the longest DMA segment.
    pub max_seg: usize,
    /// `sc_max_xfer`: the most blocks a transfer moves (0: no limit but `minphys`).
    pub max_xfer: usize,
    /// `sc_lock`.
    pub bus: Rwlocked<SdmmcBus>,
    /// `splsdmmc`'s data.
    pub tasks: Mutexed<TaskState>,
    /// `sc_intrq`: the SDIO interrupt handlers (`splhigh`), a list replaced whole.
    pub intrq: Mutexed<Option<MArc<IntrList>>>,
    /// `SMF_CARD_PRESENT`.
    pub present: AtomicBool,
    /// `SMF_CONFIG_PENDING`.
    pub config_pending: AtomicBool,
}

impl SdmmcCore {
    /// `ISSET(sc->sc_caps, c)`.
    pub fn has_caps(&self, c: u32) -> bool {
        self.caps & c != 0
    }
}

/// `struct sdmmc_attach_args`: an SDIO function found on the bus, for its driver.
pub struct SdmmcAttachArgs {
    /// The bus.
    pub core: MArc<SdmmcCore>,
    /// `sf`: the function.
    pub sf: FnId,
    /// `sf->number`.
    pub number: i32,
}

/// The bus an SDIO function's driver attaches to (`sdmmc_io_attach`'s `config_found_sm`).
pub struct Sdmmc;

impl Bus for Sdmmc {
    type Args = SdmmcAttachArgs;
    const MISS: &'static str = "not a sdmmc_attach_args";
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;
    use crate::reftest;

    #[test]
    fn cis_strings_come_from_the_buffer_or_a_literal() {
        let mut cis = SdmmcCis::new();
        cis.cis1_info_buf[..9].copy_from_slice(b"abc\0defg\0");
        cis.cis1_info[0] = Some(Cis1Info::Buf(0));
        cis.cis1_info[1] = Some(Cis1Info::Buf(4));
        cis.cis1_info[2] = Some(Cis1Info::Static(b"SDW-820"));
        assert_eq!(cis.info(0), Some(&b"abc"[..]));
        assert_eq!(cis.info(1), Some(&b"defg"[..]));
        assert_eq!(cis.info(2), Some(&b"SDW-820"[..]));
        assert_eq!(cis.info(3), None);
        assert_eq!(cis.info(4), None);
    }

    #[test]
    fn a_command_counts_its_data() {
        assert_eq!(scf_cmd(SCF_CMD_ADTC | SCF_CMD_READ | SCF_RSP_R1), 0x50);
        let mut buf = [0u8; 8];
        let cmd = SdmmcCommand::new(51, 0, SCF_CMD_ADTC | SCF_CMD_READ)
            .with_data(CmdData::Pio(&mut buf), 8);
        assert_eq!((cmd.datalen(), cmd.blklen), (8, 8));
        let segs = [DmaSeg::default(); 2];
        let cmd = SdmmcCommand::new(18, 0, 0).with_data(
            CmdData::Dma {
                segs: &segs,
                len: 4096,
            },
            512,
        );
        assert_eq!(cmd.datalen(), 4096);
        assert_eq!(SdmmcCommand::new(0, 0, 0).datalen(), 0);
    }

    #[test]
    fn a_new_function_is_the_allocators() {
        let sf = Function::new(512);
        assert_eq!((sf.number, sf.cur_blklen, sf.flags), (-1, 512, 0));
        assert_eq!(sf.cis.manufacturer, SDMMC_VENDOR_INVALID);
        assert_eq!(sf.cis.product, SDMMC_PRODUCT_INVALID);
        assert_eq!(sf.cis.function, SDMMC_FUNCTION_INVALID);
        assert_eq!(FnId::new(3).index(), 3);
        assert_eq!(SDMMC_MAXNSEGS, 17);
    }

    #[test]
    #[ignore = "reads the C reference (just test-ref)"]
    fn defines_match_the_reference() {
        let defs = reftest::defines("sys/dev/sdmmc/sdmmcvar.h");
        let ours: &[(&str, i64)] = &[
            ("SCF_ITSDONE", SCF_ITSDONE.into()),
            ("SCF_CMD_AC", SCF_CMD_AC.into()),
            ("SCF_CMD_ADTC", SCF_CMD_ADTC.into()),
            ("SCF_CMD_BC", SCF_CMD_BC.into()),
            ("SCF_CMD_BCR", SCF_CMD_BCR.into()),
            ("SCF_CMD_READ", SCF_CMD_READ.into()),
            ("SCF_RSP_BSY", SCF_RSP_BSY.into()),
            ("SCF_RSP_136", SCF_RSP_136.into()),
            ("SCF_RSP_CRC", SCF_RSP_CRC.into()),
            ("SCF_RSP_IDX", SCF_RSP_IDX.into()),
            ("SCF_RSP_PRESENT", SCF_RSP_PRESENT.into()),
            ("SCF_RSP_R0", SCF_RSP_R0.into()),
            ("SCF_RSP_R1", SCF_RSP_R1.into()),
            ("SCF_RSP_R1B", SCF_RSP_R1B.into()),
            ("SCF_RSP_R2", SCF_RSP_R2.into()),
            ("SCF_RSP_R3", SCF_RSP_R3.into()),
            ("SCF_RSP_R4", SCF_RSP_R4.into()),
            ("SCF_RSP_R5", SCF_RSP_R5.into()),
            ("SCF_RSP_R5B", SCF_RSP_R5B.into()),
            ("SCF_RSP_R6", SCF_RSP_R6.into()),
            ("SCF_RSP_R7", SCF_RSP_R7.into()),
            ("SDMMC_VENDOR_INVALID", SDMMC_VENDOR_INVALID.into()),
            ("SDMMC_PRODUCT_INVALID", SDMMC_PRODUCT_INVALID.into()),
            ("SDMMC_FUNCTION_INVALID", SDMMC_FUNCTION_INVALID.into()),
            ("SFF_ERROR", SFF_ERROR.into()),
            ("SFF_SDHC", SFF_SDHC.into()),
            ("SMF_SD_MODE", SMF_SD_MODE.into()),
            ("SMF_IO_MODE", SMF_IO_MODE.into()),
            ("SMF_MEM_MODE", SMF_MEM_MODE.into()),
            ("SMF_UHS_MODE", SMF_UHS_MODE.into()),
            ("SMF_CARD_PRESENT", SMF_CARD_PRESENT.into()),
            ("SMF_CARD_ATTACHED", SMF_CARD_ATTACHED.into()),
            ("SMF_STOP_AFTER_MULTIPLE", SMF_STOP_AFTER_MULTIPLE.into()),
            ("SMF_CONFIG_PENDING", SMF_CONFIG_PENDING.into()),
            ("SMC_CAPS_AUTO_STOP", SMC_CAPS_AUTO_STOP.into()),
            ("SMC_CAPS_4BIT_MODE", SMC_CAPS_4BIT_MODE.into()),
            ("SMC_CAPS_DMA", SMC_CAPS_DMA.into()),
            ("SMC_CAPS_SPI_MODE", SMC_CAPS_SPI_MODE.into()),
            ("SMC_CAPS_POLL_CARD_DET", SMC_CAPS_POLL_CARD_DET.into()),
            ("SMC_CAPS_SINGLE_ONLY", SMC_CAPS_SINGLE_ONLY.into()),
            ("SMC_CAPS_8BIT_MODE", SMC_CAPS_8BIT_MODE.into()),
            ("SMC_CAPS_MULTI_SEG_DMA", SMC_CAPS_MULTI_SEG_DMA.into()),
            ("SMC_CAPS_SD_HIGHSPEED", SMC_CAPS_SD_HIGHSPEED.into()),
            ("SMC_CAPS_MMC_HIGHSPEED", SMC_CAPS_MMC_HIGHSPEED.into()),
            ("SMC_CAPS_UHS_SDR50", SMC_CAPS_UHS_SDR50.into()),
            ("SMC_CAPS_UHS_SDR104", SMC_CAPS_UHS_SDR104.into()),
            ("SMC_CAPS_UHS_DDR50", SMC_CAPS_UHS_DDR50.into()),
            ("SMC_CAPS_UHS_MASK", SMC_CAPS_UHS_MASK.into()),
            ("SMC_CAPS_MMC_DDR52", SMC_CAPS_MMC_DDR52.into()),
            ("SMC_CAPS_MMC_HS200", SMC_CAPS_MMC_HS200.into()),
            ("SMC_CAPS_MMC_HS400", SMC_CAPS_MMC_HS400.into()),
            ("SMC_CAPS_NONREMOVABLE", SMC_CAPS_NONREMOVABLE.into()),
        ];
        for &(name, v) in ours {
            assert_eq!(reftest::int(&defs, name), Some(v), "{name}");
        }
    }
}
/* </TESTS> */
