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
 * Copyright (c) 2007 David Gwynne <dlg@openbsd.org>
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
//! The interface between atascsi and the SATA host controller drivers (`ahci(4)`), OpenBSD's
//! `atascsi.h`: the ATA commands and features they issue, the FIS layouts, the transfer that
//! moves between the two layers (`struct ata_xfer`, here [`AtaXfer`]), and what a controller
//! offers atascsi (`struct atascsi_methods`, here the trait [`AtaHost`]). The translation
//! layer itself is [`super::atascsi`].
//!
//! Upstream: sys/dev/ata/atascsi.c @ 3ce1f3f79392, sys/dev/ata/atascsi.h @ 3ce1f3f79392
//! LZ: sys/dev/ata/atascsi.rs@e8249449d905
//!
//! ## Deviations
//! - A new transfer's FIS starts zeroed but for its type and its port multiplier port, where
//!   the C's keeps what the slot's previous command left in the command table (bug 383,
//!   [`super::atascsi`]'s deviations).
//!
//! ## Redesign
//! - N7.7b: LZ's `atascsi.rs` merged `atascsi.h` into the port of `atascsi.c`; the kernel
//!   splits them again along the C's own line, so a controller driver names this module and
//!   the translation layer stays the other (the merged file passed the slice's 3,400 lines).
//! - `ATA_S_*` and `ATA_PORT_T_*` are the enums [`AtaState`] and [`AtaPortType`], the C's
//!   names kept as constants of them; `ATA_F_*` are `u32`, the transfer's `flags`.
//! - `struct ata_identify`, a `#[repr(C)]` record of 100-odd members in LZ, is
//!   [`AtaIdentify`]: the 512 bytes the device sent, read by word number (`letoh16` of the
//!   word), the members atascsi reads named by their word.
//! - `struct ata_xfer`, the head of the controller's command block that both layers write
//!   through one pointer, is the owned [`AtaXfer`] ([`super::atascsi`]'s redesign; U311,
//!   docs/IDIOMS.md "An owned transfer through a host trait"); `struct atascsi_methods` and
//!   its `void *` cookie are the trait [`AtaHost`] (U310), `aaa_minphys` its default method.

use alloc::boxed::Box;

use hal::dev::dma::DmaBuf;
use sysdefs::abi_pod;

use crate::assert::kpanic;
use crate::dev::ata::atareg::{
    SATA_HOST_PWR_MGMT, SATA_NATIVE_CMDQ, SATA_SIGNAL_GEN1, SATA_SIGNAL_GEN2, WDC_CMD1_AHEAD,
    WDC_CMD1_CACHE, WDC_EXT_UDMA_MODES,
};
use crate::dev::ata::atascsi::AtascsiRef;
use crate::dev::bus_dma::DmaTag;
use crate::dev::scsi::scsiconf::{ScsiLink, XsBox};
use crate::fs::buf::Buf;

/*
 * ATA commands
 */

/// `ATA_C_READDMA_EXT`.
pub const ATA_C_READDMA_EXT: u8 = 0x25;
/// `ATA_C_READ_LOG_EXT`.
pub const ATA_C_READ_LOG_EXT: u8 = 0x2f;
/// `ATA_C_WRITEDMA_EXT`.
pub const ATA_C_WRITEDMA_EXT: u8 = 0x35;
/// `ATA_C_READ_FPDMA`.
pub const ATA_C_READ_FPDMA: u8 = 0x60;
/// `ATA_C_WRITE_FPDMA`.
pub const ATA_C_WRITE_FPDMA: u8 = 0x61;
/// `ATA_C_PACKET`.
pub const ATA_C_PACKET: u8 = 0xa0;
/// `ATA_C_IDENTIFY_PACKET`.
pub const ATA_C_IDENTIFY_PACKET: u8 = 0xa1;
/// `ATA_C_READDMA`.
pub const ATA_C_READDMA: u8 = 0xc8;
/// `ATA_C_WRITEDMA`.
pub const ATA_C_WRITEDMA: u8 = 0xca;
/// `ATA_C_STANDBY_IMMED`.
pub const ATA_C_STANDBY_IMMED: u8 = 0xe0;
/// `ATA_C_READ_PM`.
pub const ATA_C_READ_PM: u8 = 0xe4;
/// `ATA_C_WRITE_PM`.
pub const ATA_C_WRITE_PM: u8 = 0xe8;
/// `ATA_C_FLUSH_CACHE`.
pub const ATA_C_FLUSH_CACHE: u8 = 0xe7;
/// `ATA_C_FLUSH_CACHE_EXT`: lba48.
pub const ATA_C_FLUSH_CACHE_EXT: u8 = 0xea;
/// `ATA_C_IDENTIFY`.
pub const ATA_C_IDENTIFY: u8 = 0xec;
/// `ATA_C_SET_FEATURES`.
pub const ATA_C_SET_FEATURES: u8 = 0xef;
/// `ATA_C_SEC_FREEZE_LOCK`.
pub const ATA_C_SEC_FREEZE_LOCK: u8 = 0xf5;
/// `ATA_C_DSM`.
pub const ATA_C_DSM: u8 = 0x06;

/*
 * ATA SET FEATURES subcommands (feature field)
 */

/// `ATA_SF_WRITECACHE_EN`.
pub const ATA_SF_WRITECACHE_EN: u8 = 0x02;
/// `ATA_SF_XFERMODE`.
pub const ATA_SF_XFERMODE: u8 = 0x03;
/// `ATA_SF_SATA_FEATURE_EN`.
pub const ATA_SF_SATA_FEATURE_EN: u8 = 0x10;
/// `ATA_SF_XFERMODE_UDMA`.
pub const ATA_SF_XFERMODE_UDMA: u8 = 0x40;
/// `ATA_SF_SATA_FEATURE_DIS`.
pub const ATA_SF_SATA_FEATURE_DIS: u8 = 0x90;
/// `ATA_SF_LOOKAHEAD_EN`.
pub const ATA_SF_LOOKAHEAD_EN: u8 = 0xaa;

/*
 * ATA SET FEATURES args (count field)
 */

/// `ATA_SF_SATA_DEVIPS`: Device-initiated power management.
pub const ATA_SF_SATA_DEVIPS: u8 = 0x03;
/// `ATA_SF_SATA_DEVAPS`: Device Automatic Partial to Slumber transitions.
pub const ATA_SF_SATA_DEVAPS: u8 = 0x07;
/// `ATA_SF_SATA_DEVSLEEP`: DevSleep power management state.
pub const ATA_SF_SATA_DEVSLEEP: u8 = 0x09;

/// `ATA_ID_VALIDINFO_ULTRADMA`.
pub const ATA_ID_VALIDINFO_ULTRADMA: u16 = WDC_EXT_UDMA_MODES;
/// `ATA_ID_ADD_SUPPORT_DRT`.
pub const ATA_ID_ADD_SUPPORT_DRT: u16 = 0x4000;

/// `ATA_QDEPTH(_q)`.
pub const fn ata_qdepth(q: u16) -> i32 {
    (q & 0x1f) as i32 + 1
}

/// `ATA_SATACAP_GEN1`.
pub const ATA_SATACAP_GEN1: u16 = SATA_SIGNAL_GEN1;
/// `ATA_SATACAP_GEN2`.
pub const ATA_SATACAP_GEN2: u16 = SATA_SIGNAL_GEN2;
/// `ATA_SATACAP_GEN3`.
pub const ATA_SATACAP_GEN3: u16 = 0x0008;
/// `ATA_SATACAP_NCQ`.
pub const ATA_SATACAP_NCQ: u16 = SATA_NATIVE_CMDQ;
/// `ATA_SATACAP_HIPM`.
pub const ATA_SATACAP_HIPM: u16 = SATA_HOST_PWR_MGMT;
/// `ATA_SATACAP_HOSTAPS`.
pub const ATA_SATACAP_HOSTAPS: u16 = 0x2000;
/// `ATA_SATACAP_DEVAPS`.
pub const ATA_SATACAP_DEVAPS: u16 = 0x4000;
/// `ATA_SATAFSUP_DIPM`.
pub const ATA_SATAFSUP_DIPM: u16 = 0x0008;
/// `ATA_SATAFSUP_DEVSLP`.
pub const ATA_SATAFSUP_DEVSLP: u16 = 0x0100;
/// `ATA_SATAFEN_DIPM`.
pub const ATA_SATAFEN_DIPM: u16 = 0x0008;
/// `ATA_SATAFEN_DEVSLP`.
pub const ATA_SATAFEN_DEVSLP: u16 = 0x0100;
/// `ATA_ID_F87_WWN`.
pub const ATA_ID_F87_WWN: u16 = 1 << 8;
/// `ATA_ID_P2L_SECT_MASK`.
pub const ATA_ID_P2L_SECT_MASK: u16 = 0xc000;
/// `ATA_ID_P2L_SECT_VALID`.
pub const ATA_ID_P2L_SECT_VALID: u16 = 0x4000;
/// `ATA_ID_P2L_SECT_SET`.
pub const ATA_ID_P2L_SECT_SET: u16 = 0x2000;
/// `ATA_ID_P2L_SECT_SIZESET`.
pub const ATA_ID_P2L_SECT_SIZESET: u16 = 0x1000;
/// `ATA_ID_P2L_SECT_SIZE`.
pub const ATA_ID_P2L_SECT_SIZE: u16 = 0x000f;
/// `ATA_ID_FORM_MASK`.
pub const ATA_ID_FORM_MASK: u16 = 0x000f;
/// `ATA_ID_DATA_SET_MGMT_TRIM`.
pub const ATA_ID_DATA_SET_MGMT_TRIM: u16 = 0x0001;
/// `ATA_ID_LALIGN_MASK`.
pub const ATA_ID_LALIGN_MASK: u16 = 0xc000;
/// `ATA_ID_LALIGN_VALID`.
pub const ATA_ID_LALIGN_VALID: u16 = 0x4000;
/// `ATA_ID_LALIGN`.
pub const ATA_ID_LALIGN: u16 = 0x3fff;

/*
 * IDENTIFY DEVICE data
 */

/// `ATA_IDENTIFY_WRITECACHE`.
pub const ATA_IDENTIFY_WRITECACHE: u16 = WDC_CMD1_CACHE;
/// `ATA_IDENTIFY_LOOKAHEAD`.
pub const ATA_IDENTIFY_LOOKAHEAD: u16 = WDC_CMD1_AHEAD;

/*
 * ATA DSM (Data Set Management) subcommands
 */

/// `ATA_DSM_TRIM`.
pub const ATA_DSM_TRIM: u8 = 0x01;

/// `ATA_DSM_TRIM_DESC(_lba, _len)`: one TRIM range entry.
pub const fn ata_dsm_trim_desc(lba: u64, len: u32) -> u64 {
    lba | ((len as u64) << 48)
}

/// `ATA_DSM_TRIM_MAX_LEN`.
pub const ATA_DSM_TRIM_MAX_LEN: u32 = 0xffff;

/*
 * Frame Information Structures
 */

/// `ATA_FIS_LENGTH`.
pub const ATA_FIS_LENGTH: usize = 20;

/// `ATA_FIS_TYPE_H2D`.
pub const ATA_FIS_TYPE_H2D: u8 = 0x27;
/// `ATA_H2D_FLAGS_CMD`.
pub const ATA_H2D_FLAGS_CMD: u8 = 1 << 7;
/// `ATA_H2D_FEATURES_DMA`.
pub const ATA_H2D_FEATURES_DMA: u8 = 1 << 0;
/// `ATA_H2D_FEATURES_DIR`.
pub const ATA_H2D_FEATURES_DIR: u8 = 1 << 2;
/// `ATA_H2D_FEATURES_DIR_READ`.
pub const ATA_H2D_FEATURES_DIR_READ: u8 = 1 << 2;
/// `ATA_H2D_FEATURES_DIR_WRITE`.
pub const ATA_H2D_FEATURES_DIR_WRITE: u8 = 0 << 2;
/// `ATA_H2D_DEVICE_LBA`.
pub const ATA_H2D_DEVICE_LBA: u8 = 0x40;
/// `ATA_FIS_CONTROL_SRST`.
pub const ATA_FIS_CONTROL_SRST: u8 = 0x04;
/// `ATA_FIS_CONTROL_4BIT`.
pub const ATA_FIS_CONTROL_4BIT: u8 = 0x08;

/// `ATA_FIS_TYPE_D2H`.
pub const ATA_FIS_TYPE_D2H: u8 = 0x34;
/// `ATA_D2H_FLAGS_INTR`.
pub const ATA_D2H_FLAGS_INTR: u8 = 1 << 6;

/// `ATA_LOG_10H_TYPE_NOTQUEUED`.
pub const ATA_LOG_10H_TYPE_NOTQUEUED: u8 = 0x80;
/// `ATA_LOG_10H_TYPE_TAG_MASK`.
pub const ATA_LOG_10H_TYPE_TAG_MASK: u8 = 0x1f;

/*
 * SATA registers
 */

/// `SATA_SStatus_DET`.
#[allow(non_upper_case_globals)] // the C name
pub const SATA_SStatus_DET: u32 = 0x00f;
/// `SATA_SStatus_DET_NODEV`.
#[allow(non_upper_case_globals)] // the C name
pub const SATA_SStatus_DET_NODEV: u32 = 0x000;
/// `SATA_SStatus_DET_NOPHY`.
#[allow(non_upper_case_globals)] // the C name
pub const SATA_SStatus_DET_NOPHY: u32 = 0x001;
/// `SATA_SStatus_DET_DEV`.
#[allow(non_upper_case_globals)] // the C name
pub const SATA_SStatus_DET_DEV: u32 = 0x003;
/// `SATA_SStatus_DET_OFFLINE`.
#[allow(non_upper_case_globals)] // the C name
pub const SATA_SStatus_DET_OFFLINE: u32 = 0x004;
/// `SATA_SStatus_SPD`.
#[allow(non_upper_case_globals)] // the C name
pub const SATA_SStatus_SPD: u32 = 0x0f0;
/// `SATA_SStatus_SPD_NONE`.
#[allow(non_upper_case_globals)] // the C name
pub const SATA_SStatus_SPD_NONE: u32 = 0x000;
/// `SATA_SStatus_SPD_1_5`.
#[allow(non_upper_case_globals)] // the C name
pub const SATA_SStatus_SPD_1_5: u32 = 0x010;
/// `SATA_SStatus_SPD_3_0`.
#[allow(non_upper_case_globals)] // the C name
pub const SATA_SStatus_SPD_3_0: u32 = 0x020;
/// `SATA_SStatus_SPD_6_0`.
#[allow(non_upper_case_globals)] // the C name
pub const SATA_SStatus_SPD_6_0: u32 = 0x030;
/// `SATA_SStatus_IPM`.
#[allow(non_upper_case_globals)] // the C name
pub const SATA_SStatus_IPM: u32 = 0xf00;
/// `SATA_SStatus_IPM_NODEV`.
#[allow(non_upper_case_globals)] // the C name
pub const SATA_SStatus_IPM_NODEV: u32 = 0x000;
/// `SATA_SStatus_IPM_ACTIVE`.
#[allow(non_upper_case_globals)] // the C name
pub const SATA_SStatus_IPM_ACTIVE: u32 = 0x100;
/// `SATA_SStatus_IPM_PARTIAL`.
#[allow(non_upper_case_globals)] // the C name
pub const SATA_SStatus_IPM_PARTIAL: u32 = 0x200;
/// `SATA_SStatus_IPM_SLUMBER`.
#[allow(non_upper_case_globals)] // the C name
pub const SATA_SStatus_IPM_SLUMBER: u32 = 0x600;
/// `SATA_SStatus_IPM_DEVSLEEP`.
#[allow(non_upper_case_globals)] // the C name
pub const SATA_SStatus_IPM_DEVSLEEP: u32 = 0x800;

/// `SATA_SIGNATURE_PORT_MULTIPLIER`.
pub const SATA_SIGNATURE_PORT_MULTIPLIER: u32 = 0x96690101;
/// `SATA_SIGNATURE_ATAPI`.
pub const SATA_SIGNATURE_ATAPI: u32 = 0xeb140101;
/// `SATA_SIGNATURE_DISK`.
pub const SATA_SIGNATURE_DISK: u32 = 0x00000101;

/// `ATA_F_READ`.
pub const ATA_F_READ: u32 = 1 << 0;
/// `ATA_F_WRITE`.
pub const ATA_F_WRITE: u32 = 1 << 1;
/// `ATA_F_NOWAIT`.
pub const ATA_F_NOWAIT: u32 = 1 << 2;
/// `ATA_F_POLL`.
pub const ATA_F_POLL: u32 = 1 << 3;
/// `ATA_F_PIO`.
pub const ATA_F_PIO: u32 = 1 << 4;
/// `ATA_F_PACKET`.
pub const ATA_F_PACKET: u32 = 1 << 5;
/// `ATA_F_NCQ`.
pub const ATA_F_NCQ: u32 = 1 << 6;
/// `ATA_F_DONE`.
pub const ATA_F_DONE: u32 = 1 << 7;
/// `ATA_F_GET_RFIS`.
pub const ATA_F_GET_RFIS: u32 = 1 << 8;
/// `ATA_FMT_FLAGS`: the `%b` format of `ATA_F_*`.
pub const ATA_FMT_FLAGS: &[u8] =
    b"\x10\x09GET_RFIS\x08DONE\x07NCQ\x06PACKET\x05PIO\x04POLL\x03NOWAIT\x02WRITE\x01READ";

/// `ATA_S_SETUP`.
pub const ATA_S_SETUP: AtaState = AtaState::Setup;
/// `ATA_S_PENDING`.
pub const ATA_S_PENDING: AtaState = AtaState::Pending;
/// `ATA_S_COMPLETE`.
pub const ATA_S_COMPLETE: AtaState = AtaState::Complete;
/// `ATA_S_ERROR`.
pub const ATA_S_ERROR: AtaState = AtaState::Error;
/// `ATA_S_TIMEOUT`.
pub const ATA_S_TIMEOUT: AtaState = AtaState::Timeout;
/// `ATA_S_ONCHIP`.
pub const ATA_S_ONCHIP: AtaState = AtaState::Onchip;
/// `ATA_S_PUT`.
pub const ATA_S_PUT: AtaState = AtaState::Put;
/// `ATA_S_DONE`.
pub const ATA_S_DONE: AtaState = AtaState::Done;

/// `ASAA_CAP_NCQ`.
pub const ASAA_CAP_NCQ: i32 = 1 << 0;
/// `ASAA_CAP_NEEDS_RESERVED`.
pub const ASAA_CAP_NEEDS_RESERVED: i32 = 1 << 1;
/// `ASAA_CAP_PMP_NCQ`.
pub const ASAA_CAP_PMP_NCQ: i32 = 1 << 2;

/// `ATA_PORT_T_NONE`.
pub const ATA_PORT_T_NONE: AtaPortType = AtaPortType::None;
/// `ATA_PORT_T_DISK`.
pub const ATA_PORT_T_DISK: AtaPortType = AtaPortType::Disk;
/// `ATA_PORT_T_ATAPI`.
pub const ATA_PORT_T_ATAPI: AtaPortType = AtaPortType::Atapi;
/// `ATA_PORT_T_PM`.
pub const ATA_PORT_T_PM: AtaPortType = AtaPortType::Pm;

/// `ATA_PORT_T_*`: what `ata_probe` found on a port.
#[repr(i32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AtaPortType {
    /// Nothing.
    None = 0,
    /// A disk.
    Disk = 1,
    /// An ATAPI device.
    Atapi = 2,
    /// A port multiplier.
    Pm = 3,
}

/// `ATA_S_*`: where a transfer is (`xa->state`).
#[repr(i32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AtaState {
    /// Being built.
    Setup = 0,
    /// Queued by the controller.
    Pending = 1,
    /// Done without error.
    Complete = 2,
    /// Done with an error.
    Error = 3,
    /// Timed out.
    Timeout = 4,
    /// On the chip.
    Onchip = 5,
    /// Back on the controller's free list.
    Put = 6,
    /// Finished.
    Done = 7,
}

/// `struct ata_identify`: the IDENTIFY (PACKET) DEVICE data, 256 little-endian words, read by
/// word number (`W_*`).
#[derive(Clone, Copy)]
pub struct AtaIdentify {
    /// The 512 bytes the device sent.
    bytes: [u8; 512],
}

impl AtaIdentify {
    /// All zero (a port multiplier's port record, which has no IDENTIFY data).
    pub const fn zeroed() -> Self {
        Self { bytes: [0; 512] }
    }

    /// The data the device sent.
    pub const fn from_bytes(bytes: [u8; 512]) -> Self {
        Self { bytes }
    }

    /// The data as the 512 bytes the device sent.
    pub fn as_bytes(&self) -> &[u8; 512] {
        &self.bytes
    }

    /// `letoh16` of word `w` (below 256).
    pub fn word(&self, w: usize) -> u16 {
        u16::from_le_bytes([self.bytes[2 * w], self.bytes[2 * w + 1]])
    }

    /// The `len` bytes from word `w`: a string member (`serial`, `model`, ...).
    pub(super) fn field(&self, w: usize, len: usize) -> &[u8] {
        &self.bytes[2 * w..2 * w + len]
    }
}

/// `struct ata_fis_h2d`: a Register Host to Device FIS.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AtaFisH2d {
    /// `type`: `ATA_FIS_TYPE_H2D`.
    pub r#type: u8,
    /// `flags`: `ATA_H2D_FLAGS_CMD` and the port multiplier port.
    pub flags: u8,
    /// `command`.
    pub command: u8,
    /// `features`.
    pub features: u8,
    /// `lba_low`.
    pub lba_low: u8,
    /// `lba_mid`.
    pub lba_mid: u8,
    /// `lba_high`.
    pub lba_high: u8,
    /// `device`.
    pub device: u8,
    /// `lba_low_exp`.
    pub lba_low_exp: u8,
    /// `lba_mid_exp`.
    pub lba_mid_exp: u8,
    /// `lba_high_exp`.
    pub lba_high_exp: u8,
    /// `features_exp`.
    pub features_exp: u8,
    /// `sector_count`.
    pub sector_count: u8,
    /// `sector_count_exp`.
    pub sector_count_exp: u8,
    /// `reserved0`.
    pub reserved0: u8,
    /// `control`.
    pub control: u8,
    /// `reserved1`.
    pub reserved1: u8,
    /// `reserved2`.
    pub reserved2: u8,
    /// `reserved3`.
    pub reserved3: u8,
    /// `reserved4`.
    pub reserved4: u8,
}

abi_pod!(AtaFisH2d {
    r#type: u8,
    flags: u8,
    command: u8,
    features: u8,
    lba_low: u8,
    lba_mid: u8,
    lba_high: u8,
    device: u8,
    lba_low_exp: u8,
    lba_mid_exp: u8,
    lba_high_exp: u8,
    features_exp: u8,
    sector_count: u8,
    sector_count_exp: u8,
    reserved0: u8,
    control: u8,
    reserved1: u8,
    reserved2: u8,
    reserved3: u8,
    reserved4: u8,
});

/// `struct ata_fis_d2h`: a Register Device to Host FIS.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AtaFisD2h {
    /// `type`: `ATA_FIS_TYPE_D2H`.
    pub r#type: u8,
    /// `flags`.
    pub flags: u8,
    /// `status`.
    pub status: u8,
    /// `error`.
    pub error: u8,
    /// `lba_low`.
    pub lba_low: u8,
    /// `lba_mid`.
    pub lba_mid: u8,
    /// `lba_high`.
    pub lba_high: u8,
    /// `device`.
    pub device: u8,
    /// `lba_low_exp`.
    pub lba_low_exp: u8,
    /// `lba_mid_exp`.
    pub lba_mid_exp: u8,
    /// `lba_high_exp`.
    pub lba_high_exp: u8,
    /// `reserved0`.
    pub reserved0: u8,
    /// `sector_count`.
    pub sector_count: u8,
    /// `sector_count_exp`.
    pub sector_count_exp: u8,
    /// `reserved1`.
    pub reserved1: u8,
    /// `reserved2`.
    pub reserved2: u8,
    /// `reserved3`.
    pub reserved3: u8,
    /// `reserved4`.
    pub reserved4: u8,
    /// `reserved5`.
    pub reserved5: u8,
    /// `reserved6`.
    pub reserved6: u8,
}

abi_pod!(AtaFisD2h {
    r#type: u8,
    flags: u8,
    status: u8,
    error: u8,
    lba_low: u8,
    lba_mid: u8,
    lba_high: u8,
    device: u8,
    lba_low_exp: u8,
    lba_mid_exp: u8,
    lba_high_exp: u8,
    reserved0: u8,
    sector_count: u8,
    sector_count_exp: u8,
    reserved1: u8,
    reserved2: u8,
    reserved3: u8,
    reserved4: u8,
    reserved5: u8,
    reserved6: u8,
});

/// `struct ata_log_page_10h`: SATA log page 10h, which looks like a D2H FIS with the errored
/// tag number in the first byte (the controller reads it after an NCQ error).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct AtaLogPage10h {
    /// `err_regs`.
    pub err_regs: AtaFisD2h,
    /// `reserved`: up to byte 256.
    pub reserved: [u8; 236],
    /// `vendor_specific`.
    pub vendor_specific: [u8; 255],
    /// `checksum`.
    pub checksum: u8,
}

abi_pod!(AtaLogPage10h {
    err_regs: AtaFisD2h,
    reserved: [u8; 236],
    vendor_specific: [u8; 255],
    checksum: u8,
});

/// What a transfer moves (`xa->data`, `xa->datalen`).
pub enum AtaData {
    /// Nothing.
    None,
    /// The SCSI transfer's own data (`xs->data`), `datalen` bytes of it: the controller loads
    /// the transfer it holds in [`AtaXfer::xs`] into its `XsMap` and gives it back loaded no
    /// more before it completes the command.
    Xs,
    /// A buffer of this layer's (IDENTIFY's data, the TRIM range list), DMA memory of the
    /// controller's tag, `datalen` bytes of it: the controller syncs it around the command
    /// (`DmaBuf::sync`) and gives it back in the transfer.
    Owned(DmaBuf),
}

/// `xa->complete` and what `atascsi_private` pointed at: the C's eight completions.
pub(super) enum AtaDone {
    /// `atascsi_disk_cmd_done`.
    DiskCmd,
    /// `atascsi_disk_write_same_16_done`.
    WriteSame16,
    /// `atascsi_disk_unmap_done`.
    Unmap,
    /// `atascsi_disk_sync_done`.
    Sync,
    /// `atascsi_passthru_done`.
    Passthru,
    /// `atascsi_disk_start_stop_done`, with the atascsi that issues the STANDBY IMMEDIATE.
    StartStop(AtascsiRef),
    /// `atascsi_atapi_cmd_done`.
    Atapi,
    /// `ata_polled_complete`: an internal command, always `ATA_F_POLL`, given back in
    /// the caller's `Option`, to the function that issued it.
    Polled,
}

/// `struct ata_xfer`: one ATA command, built by this layer, held by the controller while it
/// runs, and given back whole ([`ata_complete`](super::atascsi::ata_complete), or in place by
/// [`AtaHost::ata_cmd`]).
pub struct AtaXfer {
    /// `fis`: the command FIS, which the controller copies into its command table.
    pub fis: AtaFisH2d,
    /// `rfis`: the D2H FIS the device answered with, when asked for (`ATA_F_GET_RFIS`).
    pub rfis: AtaFisD2h,
    /// `packetcmd`: the ATAPI command (`ATA_F_PACKET`).
    pub packetcmd: [u8; 16],
    /// `tag`: the command slot (`xs->io` less one).
    pub tag: u8,
    /// The controller's port (the SCSI target).
    pub port: usize,
    /// `pmp_port`: the port multiplier's port, 0 without one.
    pub pmp_port: u8,
    /// `data`.
    pub data: AtaData,
    /// `datalen`.
    pub datalen: usize,
    /// `resid`: what the controller did not move.
    pub resid: usize,
    /// `timeout`: in milliseconds.
    pub timeout: u32,
    /// `flags`: `ATA_F_*`.
    pub flags: u32,
    /// `state`: `ATA_S_*`, the controller's to set.
    pub state: AtaState,
    /// The SCSI transfer the command carries out (`atascsi_private`); `None` for an internal
    /// command.
    pub xs: Option<XsBox>,
    /// `complete`.
    pub(super) done: AtaDone,
}

impl AtaXfer {
    /// A transfer of slot `tag` on `port` (port multiplier port `pmp_port`) that completes
    /// with `done`: its FIS zeroed but for the type and the port (see the module's
    /// deviations), state `ATA_S_SETUP`, nothing to move.
    pub(super) fn new(port: usize, pmp_port: u8, tag: u8, done: AtaDone) -> Self {
        let fis = AtaFisH2d {
            r#type: ATA_FIS_TYPE_H2D,
            flags: ATA_H2D_FLAGS_CMD | pmp_port,
            ..AtaFisH2d::default()
        };
        Self {
            fis,
            rfis: AtaFisD2h::default(),
            packetcmd: [0; 16],
            tag,
            port,
            pmp_port,
            data: AtaData::None,
            datalen: 0,
            resid: 0,
            timeout: 0,
            flags: 0,
            state: ATA_S_SETUP,
            xs: None,
            done,
        }
    }

    /// [`AtaXfer::new`] in `cmd`, the place on its maker's stack that it is issued from. Not
    /// inlined: the value is made in this frame, which is gone when the command is issued.
    #[inline(never)]
    pub(super) fn place(
        cmd: &mut Option<AtaXfer>,
        port: usize,
        pmp_port: u8,
        tag: u8,
        done: AtaDone,
    ) -> &mut AtaXfer {
        cmd.insert(Self::new(port, pmp_port, tag, done))
    }

    /// Host tests of a controller driver: an internal, polled transfer of slot `tag` on `port`.
    #[cfg(any(test, feature = "doubles"))]
    pub fn polled(port: usize, pmp_port: u8, tag: u8) -> Self {
        let mut xa = Self::new(port, pmp_port, tag, AtaDone::Polled);
        xa.flags = ATA_F_POLL;
        xa
    }

    /// `xa->atascsi_private` as the transfer it carries out; `panic(9)` without one (`what`
    /// names the completion).
    pub(super) fn take_xs(&mut self, what: &str) -> XsBox {
        match self.xs.take() {
            Some(xs) => xs,
            None => kpanic(format_args!("{what}: ata_xfer without a scsi_xfer")),
        }
    }
}

/// `struct atascsi_attach_args`.
pub struct AtascsiAttachArgs {
    /// `aaa_cookie` and `aaa_methods`: the controller.
    pub aaa_host: Box<dyn AtaHost>,
    /// The controller's DMA tag, for this layer's own buffers (IDENTIFY, TRIM).
    pub aaa_dmat: &'static dyn DmaTag,
    /// `aaa_nports`.
    pub aaa_nports: usize,
    /// `aaa_ncmds`: the command slots per port (the tags are below it).
    pub aaa_ncmds: usize,
    /// `aaa_capability`: `ASAA_CAP_*`.
    pub aaa_capability: i32,
}

/// `struct atascsi_methods` (and `aaa_minphys`): what a controller driver offers this layer,
/// entry for entry. Every entry is called without this layer's cells read.
pub trait AtaHost: Send + Sync + 'static {
    /// `ata_probe`: what is on `port` (`lun` 0) or on a port multiplier's port (`lun` less
    /// one).
    fn ata_probe(&self, port: usize, lun: usize) -> AtaPortType;

    /// `ata_free`: the port (`lun` as above) is forgotten.
    fn ata_free(&self, port: usize, lun: usize);

    /// `ata_get_xfer`: a free command slot of `port`, its tag (below `aaa_ncmds`), held until
    /// [`AtaHost::ata_put_xfer`]; `None` when none is free.
    fn ata_get_xfer(&self, port: usize) -> Option<u8>;

    /// `ata_put_xfer`: the slot back on the free list. The caller is done with the transfer
    /// (`atascsi_io_put` sets `ATA_S_COMPLETE` before it puts the transfer back), so the host
    /// takes the slot as complete whatever state it was left in: `Setup` for a command
    /// atascsi answered itself, never issued.
    fn ata_put_xfer(&self, port: usize, tag: u8);

    /// `ata_cmd`: issues `xa` on its slot (`xa.port`, `xa.tag`), taking it out of its place: `None`
    /// after the call is a command that the controller holds, which comes back through
    /// [`ata_complete`](super::atascsi::ata_complete) when it is over, called after the controller's
    /// own locks are released (a completion may issue the next command, `ata_cmd` again). One still
    /// there is over already, with its `state` set, and is the caller's to complete: an `ATA_F_POLL`
    /// command, always, or one the controller failed before it reached the chip (the C's `failcmd`,
    /// which completes in `ata_cmd`). In its place and not by value: the drivers' stacks are below.
    fn ata_cmd(&self, xa: &mut Option<AtaXfer>);

    /// `aaa_minphys`: trims `bp`'s count to what the controller moves at once; `true` when it
    /// has one (the C's non-NULL entry), `false` (the default) to leave it to the caller.
    fn minphys(&self, _bp: &Buf, _link: &ScsiLink) -> bool {
        false
    }
}

const _: () = {
    assert!(core::mem::size_of::<AtaFisH2d>() == ATA_FIS_LENGTH);
    assert!(core::mem::size_of::<AtaFisD2h>() == ATA_FIS_LENGTH);
    assert!(core::mem::size_of::<AtaLogPage10h>() == 512);
};
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use std::assert_eq;

    use super::*;

    #[test]
    fn trim_descriptors_and_qdepth() {
        assert_eq!(ata_dsm_trim_desc(0x1234, 8), 0x0008_0000_0000_1234);
        assert_eq!(ata_qdepth(31), 32);
        assert_eq!(ata_qdepth(0xffff), 32);
    }

    #[test]
    #[ignore = "needs OPENBSD_SRC (just test-ref)"]
    fn values_match_the_c_header() {
        let defs = crate::reftest::defines("sys/dev/ata/atascsi.h");
        let mut names = crate::reftest::assert_defines!(defs;
            ATA_C_READDMA_EXT, ATA_C_READ_LOG_EXT, ATA_C_WRITEDMA_EXT, ATA_C_READ_FPDMA,
            ATA_C_WRITE_FPDMA, ATA_C_PACKET, ATA_C_IDENTIFY_PACKET, ATA_C_READDMA, ATA_C_WRITEDMA,
            ATA_C_STANDBY_IMMED, ATA_C_READ_PM, ATA_C_WRITE_PM, ATA_C_FLUSH_CACHE,
            ATA_C_FLUSH_CACHE_EXT, ATA_C_IDENTIFY, ATA_C_SET_FEATURES, ATA_C_SEC_FREEZE_LOCK,
            ATA_C_DSM, ATA_SF_WRITECACHE_EN, ATA_SF_XFERMODE, ATA_SF_SATA_FEATURE_EN,
            ATA_SF_XFERMODE_UDMA, ATA_SF_SATA_FEATURE_DIS, ATA_SF_LOOKAHEAD_EN, ATA_SF_SATA_DEVIPS,
            ATA_SF_SATA_DEVAPS, ATA_SF_SATA_DEVSLEEP, ATA_ID_VALIDINFO_ULTRADMA,
            ATA_ID_ADD_SUPPORT_DRT, ATA_SATACAP_GEN1, ATA_SATACAP_GEN2, ATA_SATACAP_GEN3,
            ATA_SATACAP_NCQ, ATA_SATACAP_HIPM, ATA_SATACAP_HOSTAPS, ATA_SATACAP_DEVAPS,
            ATA_SATAFSUP_DIPM, ATA_SATAFSUP_DEVSLP, ATA_SATAFEN_DIPM, ATA_SATAFEN_DEVSLP,
            ATA_ID_F87_WWN, ATA_ID_P2L_SECT_MASK, ATA_ID_P2L_SECT_VALID, ATA_ID_P2L_SECT_SET,
            ATA_ID_P2L_SECT_SIZESET, ATA_ID_P2L_SECT_SIZE, ATA_ID_FORM_MASK,
            ATA_ID_DATA_SET_MGMT_TRIM, ATA_ID_LALIGN_MASK, ATA_ID_LALIGN_VALID, ATA_ID_LALIGN,
            ATA_IDENTIFY_WRITECACHE, ATA_IDENTIFY_LOOKAHEAD, ATA_DSM_TRIM, ATA_DSM_TRIM_MAX_LEN,
            ATA_FIS_LENGTH, ATA_FIS_TYPE_H2D, ATA_H2D_FLAGS_CMD, ATA_H2D_FEATURES_DMA,
            ATA_H2D_FEATURES_DIR, ATA_H2D_FEATURES_DIR_READ, ATA_H2D_FEATURES_DIR_WRITE,
            ATA_H2D_DEVICE_LBA, ATA_FIS_CONTROL_SRST, ATA_FIS_CONTROL_4BIT, ATA_FIS_TYPE_D2H,
            ATA_D2H_FLAGS_INTR, ATA_LOG_10H_TYPE_NOTQUEUED, ATA_LOG_10H_TYPE_TAG_MASK,
            SATA_SStatus_DET, SATA_SStatus_DET_NODEV, SATA_SStatus_DET_NOPHY,
            SATA_SStatus_DET_DEV, SATA_SStatus_DET_OFFLINE, SATA_SStatus_SPD,
            SATA_SStatus_SPD_NONE, SATA_SStatus_SPD_1_5, SATA_SStatus_SPD_3_0,
            SATA_SStatus_SPD_6_0, SATA_SStatus_IPM, SATA_SStatus_IPM_NODEV,
            SATA_SStatus_IPM_ACTIVE, SATA_SStatus_IPM_PARTIAL, SATA_SStatus_IPM_SLUMBER,
            SATA_SStatus_IPM_DEVSLEEP, SATA_SIGNATURE_PORT_MULTIPLIER, SATA_SIGNATURE_ATAPI,
            SATA_SIGNATURE_DISK, ATA_F_READ, ATA_F_WRITE, ATA_F_NOWAIT, ATA_F_POLL, ATA_F_PIO,
            ATA_F_PACKET, ATA_F_NCQ, ATA_F_DONE, ATA_F_GET_RFIS, ATA_S_SETUP, ATA_S_PENDING,
            ATA_S_COMPLETE, ATA_S_ERROR, ATA_S_TIMEOUT, ATA_S_ONCHIP, ATA_S_PUT, ATA_S_DONE,
            ASAA_CAP_NCQ, ASAA_CAP_NEEDS_RESERVED, ASAA_CAP_PMP_NCQ, ATA_PORT_T_NONE,
            ATA_PORT_T_DISK, ATA_PORT_T_ATAPI, ATA_PORT_T_PM,
        );
        // The `%b` string and the include guard are not simple defines.
        names.extend(["ATA_FMT_FLAGS", "_DEV_ATA_ATASCSI_H_"]);
        crate::reftest::assert_complete(&defs, "ATA_", &names);
        crate::reftest::assert_complete(&defs, "SATA_", &names);
        crate::reftest::assert_complete(&defs, "ASAA_", &names);
        assert_eq!(
            ATA_FMT_FLAGS,
            b"\x10\x09GET_RFIS\x08DONE\x07NCQ\x06PACKET\x05PIO\x04POLL\x03NOWAIT\x02WRITE\x01READ"
        );
    }
}
/* </TESTS> */
