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
 * Copyright (c) 1998, 2001 Manuel Bouyer.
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
/* </LICENSES> */

/* <CODE> */
//! The ATA/ATAPI drive parameter block, the 512 bytes that an IDENTIFY DEVICE (or IDENTIFY PACKET
//! DEVICE) command returns: the numbers of its words and the bits of each. The block itself is
//! [`AtaIdentify`](super::atascsi_host::AtaIdentify), read by word number.
//!
//! Upstream: sys/dev/ata/atareg.h @ 3ce1f3f79392
//! LZ: sys/dev/ata/atareg.rs@e8249449d905
//!
//! The bit names say who uses them: `WDC_*` are common to ATA and ATAPI, `ATA_*` are ATA
//! only and `ATAPI_*` ATAPI only.
//!
//! ## Deviations
//! - `ATAPI_CFG_TYPE(x)` is the `const fn` [`ATAPI_CFG_TYPE`].
//!
//! ## Redesign
//! - `struct ataparams`, a `#[repr(C)]` record of 90 members that LZ read out of the bytes with two
//!   `unsafe` blocks, is the kernel's one IDENTIFY block, which atascsi(4) had already: `struct
//!   ataparams` and `struct ata_identify` are two C views of the same 512 bytes. A member is its
//!   word's number here (`W_*`), for both users; where the C names a byte of a word, the word's high
//!   or low byte is taken where it is read.

/*
 * Drive parameter structure for ATA/ATAPI.
 * Bit fields: WDC_* : common to ATA/ATAPI
 *             ATA_* : ATA only
 *             ATAPI_* : ATAPI only.
 */

// atap_config, word 0: general configuration.

/// `WDC_CFG_ATAPI_MASK`.
pub const WDC_CFG_ATAPI_MASK: u16 = 0xc000;
/// `WDC_CFG_ATAPI`.
pub const WDC_CFG_ATAPI: u16 = 0x8000;
/// `ATA_CFG_REMOVABLE`.
pub const ATA_CFG_REMOVABLE: u16 = 0x0080;
/// `ATA_CFG_FIXED`.
pub const ATA_CFG_FIXED: u16 = 0x0040;
/// `ATAPI_CFG_TYPE_MASK`.
pub const ATAPI_CFG_TYPE_MASK: u16 = 0x1f00;
/// `ATAPI_CFG_TYPE_DIRECT`.
pub const ATAPI_CFG_TYPE_DIRECT: u16 = 0x00;
/// `ATAPI_CFG_TYPE_SEQUENTIAL`.
pub const ATAPI_CFG_TYPE_SEQUENTIAL: u16 = 0x01;
/// `ATAPI_CFG_TYPE_CDROM`.
pub const ATAPI_CFG_TYPE_CDROM: u16 = 0x05;
/// `ATAPI_CFG_TYPE_OPTICAL`.
pub const ATAPI_CFG_TYPE_OPTICAL: u16 = 0x07;
/// `ATAPI_CFG_TYPE_NODEVICE`.
pub const ATAPI_CFG_TYPE_NODEVICE: u16 = 0x1F;
/// `ATAPI_CFG_REMOV`.
pub const ATAPI_CFG_REMOV: u16 = 0x0080;
/// `ATAPI_CFG_DRQ_MASK`.
pub const ATAPI_CFG_DRQ_MASK: u16 = 0x0060;
/// `ATAPI_CFG_STD_DRQ`.
pub const ATAPI_CFG_STD_DRQ: u16 = 0x0000;
/// `ATAPI_CFG_IRQ_DRQ`.
pub const ATAPI_CFG_IRQ_DRQ: u16 = 0x0020;
/// `ATAPI_CFG_ACCEL_DRQ`.
pub const ATAPI_CFG_ACCEL_DRQ: u16 = 0x0040;
/// `ATAPI_CFG_CMD_MASK`.
pub const ATAPI_CFG_CMD_MASK: u16 = 0x0003;
/// `ATAPI_CFG_CMD_12`.
pub const ATAPI_CFG_CMD_12: u16 = 0x0000;
/// `ATAPI_CFG_CMD_16`.
pub const ATAPI_CFG_CMD_16: u16 = 0x0001;

// atap_capabilities1, word 49: capability flags.

/// `WDC_CAP_IORDY`.
pub const WDC_CAP_IORDY: u16 = 0x0800;
/// `WDC_CAP_IORDY_DSBL`.
pub const WDC_CAP_IORDY_DSBL: u16 = 0x0400;
/// `WDC_CAP_LBA`.
pub const WDC_CAP_LBA: u16 = 0x0200;
/// `WDC_CAP_DMA`.
pub const WDC_CAP_DMA: u16 = 0x0100;
/// `ATA_CAP_STBY`.
pub const ATA_CAP_STBY: u16 = 0x2000;
/// `ATAPI_CAP_INTERL_DMA`.
pub const ATAPI_CAP_INTERL_DMA: u16 = 0x8000;
/// `ATAPI_CAP_CMD_QUEUE`.
pub const ATAPI_CAP_CMD_QUEUE: u16 = 0x4000;
/// `ATAPI_CAP_OVERLP`.
pub const ATAPI_CAP_OVERLP: u16 = 0x2000;
/// `ATAPI_CAP_ATA_RST`.
pub const ATAPI_CAP_ATA_RST: u16 = 0x1000;

// atap_extensions, word 53: extensions supported.

/// `WDC_EXT_UDMA_MODES`.
pub const WDC_EXT_UDMA_MODES: u16 = 0x0004;
/// `WDC_EXT_MODES`.
pub const WDC_EXT_MODES: u16 = 0x0002;
/// `WDC_EXT_GEOM`.
pub const WDC_EXT_GEOM: u16 = 0x0001;

// atap_curmulti, word 59: current multi-sector setting.

/// `WDC_MULTI_VALID`.
pub const WDC_MULTI_VALID: u16 = 0x0100;
/// `WDC_MULTI_MASK`.
pub const WDC_MULTI_MASK: u16 = 0x00ff;

// atap_queuedepth, word 75.

/// `WDC_QUEUE_DEPTH_MASK`.
pub const WDC_QUEUE_DEPTH_MASK: u16 = 0x1f;

// atap_sata_caps, word 76: SATA capabilities.

/// `SATA_SIGNAL_GEN1`: SATA Gen-1 signaling speed.
pub const SATA_SIGNAL_GEN1: u16 = 0x0002;
/// `SATA_SIGNAL_GEN2`: SATA Gen-2 signaling speed.
pub const SATA_SIGNAL_GEN2: u16 = 0x0004;
/// `SATA_NATIVE_CMDQ`: native command queuing.
pub const SATA_NATIVE_CMDQ: u16 = 0x0100;
/// `SATA_HOST_PWR_MGMT`: power management (host).
pub const SATA_HOST_PWR_MGMT: u16 = 0x0200;

// atap_sata_features_supp, word 78: SATA features supported.

/// `SATA_NONZERO_OFFSETS`: non-zero buffer offsets.
pub const SATA_NONZERO_OFFSETS: u16 = 0x0002;
/// `SATA_DMA_SETUP_AUTO`: DMA setup auto-activate.
pub const SATA_DMA_SETUP_AUTO: u16 = 0x0004;
/// `SATA_DRIVE_PWR_MGMT`: power management (device).
pub const SATA_DRIVE_PWR_MGMT: u16 = 0x0008;

// atap_ata_major, word 80: major version number.

/// `WDC_VER_ATA1`.
pub const WDC_VER_ATA1: u16 = 0x0002;
/// `WDC_VER_ATA2`.
pub const WDC_VER_ATA2: u16 = 0x0004;
/// `WDC_VER_ATA3`.
pub const WDC_VER_ATA3: u16 = 0x0008;
/// `WDC_VER_ATA4`.
pub const WDC_VER_ATA4: u16 = 0x0010;
/// `WDC_VER_ATA5`.
pub const WDC_VER_ATA5: u16 = 0x0020;
/// `WDC_VER_ATA6`.
pub const WDC_VER_ATA6: u16 = 0x0040;
/// `WDC_VER_ATA7`.
pub const WDC_VER_ATA7: u16 = 0x0080;
/// `WDC_VER_ATA8`.
pub const WDC_VER_ATA8: u16 = 0x0100;
/// `WDC_VER_ATA9`.
pub const WDC_VER_ATA9: u16 = 0x0200;
/// `WDC_VER_ATA10`.
pub const WDC_VER_ATA10: u16 = 0x0400;
/// `WDC_VER_ATA11`.
pub const WDC_VER_ATA11: u16 = 0x0800;
/// `WDC_VER_ATA12`.
pub const WDC_VER_ATA12: u16 = 0x1000;
/// `WDC_VER_ATA13`.
pub const WDC_VER_ATA13: u16 = 0x2000;
/// `WDC_VER_ATA14`.
pub const WDC_VER_ATA14: u16 = 0x4000;

// atap_cmd_set1, word 82 (and atap_cmd1_en, word 85): command set supported.

/// `WDC_CMD1_NOP`.
pub const WDC_CMD1_NOP: u16 = 0x4000;
/// `WDC_CMD1_RB`.
pub const WDC_CMD1_RB: u16 = 0x2000;
/// `WDC_CMD1_WB`.
pub const WDC_CMD1_WB: u16 = 0x1000;
/// `WDC_CMD1_HPA`.
pub const WDC_CMD1_HPA: u16 = 0x0400;
/// `WDC_CMD1_DVRST`.
pub const WDC_CMD1_DVRST: u16 = 0x0200;
/// `WDC_CMD1_SRV`.
pub const WDC_CMD1_SRV: u16 = 0x0100;
/// `WDC_CMD1_RLSE`.
pub const WDC_CMD1_RLSE: u16 = 0x0080;
/// `WDC_CMD1_AHEAD`.
pub const WDC_CMD1_AHEAD: u16 = 0x0040;
/// `WDC_CMD1_CACHE`.
pub const WDC_CMD1_CACHE: u16 = 0x0020;
/// `WDC_CMD1_PKT`.
pub const WDC_CMD1_PKT: u16 = 0x0010;
/// `WDC_CMD1_PM`.
pub const WDC_CMD1_PM: u16 = 0x0008;
/// `WDC_CMD1_REMOV`.
pub const WDC_CMD1_REMOV: u16 = 0x0004;
/// `WDC_CMD1_SEC`.
pub const WDC_CMD1_SEC: u16 = 0x0002;
/// `WDC_CMD1_SMART`.
pub const WDC_CMD1_SMART: u16 = 0x0001;

// atap_cmd_set2, word 83 (and atap_cmd2_en, word 86): command set supported.

/// `ATAPI_CMD2_FCE`: Flush Cache Ext supported.
pub const ATAPI_CMD2_FCE: u16 = 0x2000;
/// `ATAPI_CMD2_FC`: Flush Cache supported.
pub const ATAPI_CMD2_FC: u16 = 0x1000;
/// `ATAPI_CMD2_DCO`: Device Configuration Overlay supported.
pub const ATAPI_CMD2_DCO: u16 = 0x0800;
/// `ATAPI_CMD2_48AD`: 48bit address supported.
pub const ATAPI_CMD2_48AD: u16 = 0x0400;
/// `ATAPI_CMD2_AAM`: Automatic Acoustic Management supported.
pub const ATAPI_CMD2_AAM: u16 = 0x0200;
/// `ATAPI_CMD2_SM`: Set Max security extension supported.
pub const ATAPI_CMD2_SM: u16 = 0x0100;
/// `ATAPI_CMD2_SF`: Set Features subcommand required.
pub const ATAPI_CMD2_SF: u16 = 0x0040;
/// `ATAPI_CMD2_PUIS`: Power up in standby supported.
pub const ATAPI_CMD2_PUIS: u16 = 0x0020;
/// `WDC_CMD2_RMSN`.
pub const WDC_CMD2_RMSN: u16 = 0x0010;
/// `ATA_CMD2_APM`.
pub const ATA_CMD2_APM: u16 = 0x0008;
/// `ATA_CMD2_CFA`.
pub const ATA_CMD2_CFA: u16 = 0x0004;
/// `ATA_CMD2_RWQ`.
pub const ATA_CMD2_RWQ: u16 = 0x0002;
/// `WDC_CMD2_DM`: Download Microcode supported.
pub const WDC_CMD2_DM: u16 = 0x0001;

// atap_cmd_ext, word 84: command/features supported, extension.

/// `ATAPI_CMDE_IIUF`: IDLE IMMEDIATE with UNLOAD FEATURE.
pub const ATAPI_CMDE_IIUF: u16 = 0x2000;
/// `ATAPI_CMDE_MSER`: Media serial number supported.
pub const ATAPI_CMDE_MSER: u16 = 0x0004;
/// `ATAPI_CMDE_TEST`: SMART self-test supported.
pub const ATAPI_CMDE_TEST: u16 = 0x0002;
/// `ATAPI_CMDE_SLOG`: SMART error logging supported.
pub const ATAPI_CMDE_SLOG: u16 = 0x0001;

// atap_hwreset_res, word 93: hardware reset value.

/// `ATA_HWRES_CBLID`: CBLID above Vih.
pub const ATA_HWRES_CBLID: u16 = 0x2000;
/// `ATA_HWRES_D1_PDIAG`: Device 1 PDIAG detect OK.
pub const ATA_HWRES_D1_PDIAG: u16 = 0x0800;
/// `ATA_HWRES_D1_CSEL`: Device 1 used CSEL for address.
pub const ATA_HWRES_D1_CSEL: u16 = 0x0400;
/// `ATA_HWRES_D1_JUMP`: Device 1 jumpered to address.
pub const ATA_HWRES_D1_JUMP: u16 = 0x0200;
/// `ATA_HWRES_D0_SEL`: Device 0 responds when Dev 1 selected.
pub const ATA_HWRES_D0_SEL: u16 = 0x0040;
/// `ATA_HWRES_D0_DASP`: Device 0 DASP detect OK.
pub const ATA_HWRES_D0_DASP: u16 = 0x0020;
/// `ATA_HWRES_D0_PDIAG`: Device 0 PDIAG detect OK.
pub const ATA_HWRES_D0_PDIAG: u16 = 0x0010;
/// `ATA_HWRES_D0_DIAG`: Device 0 diag OK.
pub const ATA_HWRES_D0_DIAG: u16 = 0x0008;
/// `ATA_HWRES_D0_CSEL`: Device 0 used CSEL for address.
pub const ATA_HWRES_D0_CSEL: u16 = 0x0004;
/// `ATA_HWRES_D0_JUMP`: Device 0 jumpered to address.
pub const ATA_HWRES_D0_JUMP: u16 = 0x0002;

// atap_rmsn_supp, word 127: removable media status notification.

/// `WDC_RMSN_SUPP_MASK`.
pub const WDC_RMSN_SUPP_MASK: u16 = 0x0003;
/// `WDC_RMSN_SUPP`.
pub const WDC_RMSN_SUPP: u16 = 0x0001;

// atap_sec_st, word 128: security status.

/// `WDC_SEC_LEV_MAX`.
pub const WDC_SEC_LEV_MAX: u16 = 0x0100;
/// `WDC_SEC_ESE_SUPP`.
pub const WDC_SEC_ESE_SUPP: u16 = 0x0020;
/// `WDC_SEC_EXP`.
pub const WDC_SEC_EXP: u16 = 0x0010;
/// `WDC_SEC_FROZEN`.
pub const WDC_SEC_FROZEN: u16 = 0x0008;
/// `WDC_SEC_LOCKED`.
pub const WDC_SEC_LOCKED: u16 = 0x0004;
/// `WDC_SEC_EN`.
pub const WDC_SEC_EN: u16 = 0x0002;
/// `WDC_SEC_SUPP`.
pub const WDC_SEC_SUPP: u16 = 0x0001;

// atap_cfa_power, word 160: CFA power mode.

/// `ATAPI_CFA_MAX_MASK`.
pub const ATAPI_CFA_MAX_MASK: u16 = 0x0FFF;
/// `ATAPI_CFA_MODE1_DIS`: CFA Mode 1 Disabled.
pub const ATAPI_CFA_MODE1_DIS: u16 = 0x1000;
/// `ATAPI_CFA_MODE1_REQ`: CFA Mode 1 Required.
pub const ATAPI_CFA_MODE1_REQ: u16 = 0x2000;
/// `ATAPI_CFA_WORD160`: Word 160 supported.
pub const ATAPI_CFA_WORD160: u16 = 0x8000;

// The numbers of the words that the kernel reads, each by the member of `struct ataparams` (and of
// atascsi.h's `struct ata_identify` where it has another name).

/// `atap_config`: general configuration.
pub const W_CONFIG: usize = 0;
/// `atap_cylinders`: # of non-removable cylinders.
pub const W_CYLINDERS: usize = 1;
/// `atap_heads`: # of heads.
pub const W_HEADS: usize = 3;
/// `atap_sectors`: # of sectors.
pub const W_SECTORS: usize = 6;
/// `atap_serial`: 10 words, serial number.
pub const W_SERIAL: usize = 10;
/// `atap_revision` (`firmware`): 4 words, firmware revision.
pub const W_FIRMWARE: usize = 23;
/// `atap_model`: 20 words, model number.
pub const W_MODEL: usize = 27;
/// `atap_multi`: maximum sectors per irq (ATA).
pub const W_MULTI: usize = 47;
/// `atap_capabilities1`: capability flags.
pub const W_CAPABILITIES1: usize = 49;
/// The high byte is `atap_oldpiotiming`: old PIO timing mode.
pub const W_OLDPIOTIMING: usize = 51;
/// `atap_extensions` (`validinfo`): extensions supported.
pub const W_VALIDINFO: usize = 53;
/// `atap_capacity` (`addrsec`): 2 words, total capacity (LBA only).
pub const W_ADDRSEC: usize = 60;
/// The low byte is `atap_dmamode_supp`, the multiword DMA modes supported; the high one
/// `atap_dmamode_act`, the active one.
pub const W_DMAMODE: usize = 63;
/// The low byte is `atap_piomode_supp`: PIO modes supported.
pub const W_PIOMODE: usize = 64;
/// `atap_queuedepth` (`qdepth`).
pub const W_QDEPTH: usize = 75;
/// `atap_sata_caps` (`satacap`): SATA capabilities.
pub const W_SATACAP: usize = 76;
/// `atap_ata_major`: Major version number.
pub const W_ATA_MAJOR: usize = 80;
/// `atap_cmd_set1` (`cmdset82`): command set supported.
pub const W_CMDSET82: usize = 82;
/// `atap_cmd_set2` (`cmdset83`): command set supported.
pub const W_CMDSET83: usize = 83;
/// `atap_cmd2_en`: the second command set, what of it is enabled.
pub const W_CMD2_EN: usize = 86;
/// The low byte is `atap_udmamode_supp`, the Ultra-DMA modes supported; the high one
/// `atap_udmamode_act`, the active one (`ultradma`).
pub const W_ULTRADMA: usize = 88;
/// `atap_max_lba` (`addrsecxt`): 4 words, Max. user LBA add.
pub const W_ADDRSECXT: usize = 100;

/// `sizeof(struct ataparams)`: one 512-byte IDENTIFY block.
pub const ATAPARAMS_LEN: usize = 512;

/// `ATAPI_CFG_TYPE(x)`: the ATAPI device type of `atap_config`.
#[allow(non_snake_case)] // the C macro's name
pub const fn ATAPI_CFG_TYPE(x: u16) -> u16 {
    (x & ATAPI_CFG_TYPE_MASK) >> 8
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;
    use crate::dev::ata::atascsi_host::AtaIdentify;

    #[test]
    fn the_words_are_where_the_c_has_them() {
        // The words as bytes: what the C reads as bytes is a half of its word.
        let mut tb = [0u8; ATAPARAMS_LEN];
        for (w, v) in [
            (W_CONFIG, 0x0040u16),
            (W_CYLINDERS, 16383),
            (W_MULTI, 0x8010),
            (W_OLDPIOTIMING, 0x0200),
            (W_DMAMODE, 0x0407),
            (W_PIOMODE, 0x0003),
            (W_ULTRADMA, 0x203f),
            (W_ADDRSECXT + 1, 2),
        ] {
            tb[2 * w..2 * w + 2].copy_from_slice(&v.to_le_bytes());
        }
        let id = AtaIdentify::from_bytes(tb);
        assert_eq!(id.word(W_CONFIG), ATA_CFG_FIXED);
        assert_eq!(id.word(W_CYLINDERS), 16383);
        assert_eq!(tb[2 * 47], 16, "atap_multi, low byte");
        assert_eq!(tb[2 * 51 + 1], 2, "atap_oldpiotiming");
        assert_eq!((tb[2 * 63], tb[2 * 63 + 1]), (0x07, 0x04), "multiword DMA");
        assert_eq!(tb[2 * 64], 0x03, "atap_piomode_supp");
        assert_eq!((tb[2 * 88], tb[2 * 88 + 1]), (0x3f, 0x20), "Ultra-DMA");
        assert_eq!(id.word(101), 2, "atap_max_lba[1]");
        // The strings: 20, 8 and 40 bytes, one after the other but for two words.
        assert_eq!(W_SERIAL + 10 + 3, W_FIRMWARE);
        assert_eq!(W_FIRMWARE + 4, W_MODEL);
        assert_eq!(W_MODEL + 20, W_MULTI);
    }

    #[test]
    fn atapi_device_type() {
        assert_eq!(ATAPI_CFG_TYPE(0x8580), ATAPI_CFG_TYPE_CDROM);
        assert_eq!(ATAPI_CFG_TYPE(0x9f00), ATAPI_CFG_TYPE_NODEVICE);
    }

    #[test]
    #[ignore = "needs OPENBSD_SRC (just test-ref)"]
    fn values_match_the_c_header() {
        let defs = crate::reftest::defines("sys/dev/ata/atareg.h");
        let names = crate::reftest::assert_defines!(defs;
            WDC_CFG_ATAPI_MASK, WDC_CFG_ATAPI, ATA_CFG_REMOVABLE, ATA_CFG_FIXED,
            ATAPI_CFG_TYPE_MASK, ATAPI_CFG_TYPE_DIRECT, ATAPI_CFG_TYPE_SEQUENTIAL,
            ATAPI_CFG_TYPE_CDROM, ATAPI_CFG_TYPE_OPTICAL, ATAPI_CFG_TYPE_NODEVICE,
            ATAPI_CFG_REMOV, ATAPI_CFG_DRQ_MASK, ATAPI_CFG_STD_DRQ, ATAPI_CFG_IRQ_DRQ,
            ATAPI_CFG_ACCEL_DRQ, ATAPI_CFG_CMD_MASK, ATAPI_CFG_CMD_12, ATAPI_CFG_CMD_16,
            WDC_CAP_IORDY, WDC_CAP_IORDY_DSBL, WDC_CAP_LBA, WDC_CAP_DMA, ATA_CAP_STBY,
            ATAPI_CAP_INTERL_DMA, ATAPI_CAP_CMD_QUEUE, ATAPI_CAP_OVERLP, ATAPI_CAP_ATA_RST,
            WDC_EXT_UDMA_MODES, WDC_EXT_MODES, WDC_EXT_GEOM, WDC_MULTI_VALID, WDC_MULTI_MASK,
            WDC_QUEUE_DEPTH_MASK, SATA_SIGNAL_GEN1, SATA_SIGNAL_GEN2, SATA_NATIVE_CMDQ,
            SATA_HOST_PWR_MGMT, SATA_NONZERO_OFFSETS, SATA_DMA_SETUP_AUTO, SATA_DRIVE_PWR_MGMT,
            WDC_VER_ATA1, WDC_VER_ATA2, WDC_VER_ATA3, WDC_VER_ATA4, WDC_VER_ATA5, WDC_VER_ATA6,
            WDC_VER_ATA7, WDC_VER_ATA8, WDC_VER_ATA9, WDC_VER_ATA10, WDC_VER_ATA11,
            WDC_VER_ATA12, WDC_VER_ATA13, WDC_VER_ATA14, WDC_CMD1_NOP, WDC_CMD1_RB,
            WDC_CMD1_WB, WDC_CMD1_HPA, WDC_CMD1_DVRST, WDC_CMD1_SRV, WDC_CMD1_RLSE,
            WDC_CMD1_AHEAD, WDC_CMD1_CACHE, WDC_CMD1_PKT, WDC_CMD1_PM, WDC_CMD1_REMOV,
            WDC_CMD1_SEC, WDC_CMD1_SMART, ATAPI_CMD2_FCE, ATAPI_CMD2_FC, ATAPI_CMD2_DCO,
            ATAPI_CMD2_48AD, ATAPI_CMD2_AAM, ATAPI_CMD2_SM, ATAPI_CMD2_SF, ATAPI_CMD2_PUIS,
            WDC_CMD2_RMSN, ATA_CMD2_APM, ATA_CMD2_CFA, ATA_CMD2_RWQ, WDC_CMD2_DM,
            ATAPI_CMDE_IIUF, ATAPI_CMDE_MSER, ATAPI_CMDE_TEST, ATAPI_CMDE_SLOG,
            ATA_HWRES_CBLID, ATA_HWRES_D1_PDIAG, ATA_HWRES_D1_CSEL, ATA_HWRES_D1_JUMP,
            ATA_HWRES_D0_SEL, ATA_HWRES_D0_DASP, ATA_HWRES_D0_PDIAG, ATA_HWRES_D0_DIAG,
            ATA_HWRES_D0_CSEL, ATA_HWRES_D0_JUMP, WDC_RMSN_SUPP_MASK, WDC_RMSN_SUPP,
            WDC_SEC_LEV_MAX, WDC_SEC_ESE_SUPP, WDC_SEC_EXP, WDC_SEC_FROZEN, WDC_SEC_LOCKED,
            WDC_SEC_EN, WDC_SEC_SUPP, ATAPI_CFA_MAX_MASK, ATAPI_CFA_MODE1_DIS,
            ATAPI_CFA_MODE1_REQ, ATAPI_CFA_WORD160,
        );
        for prefix in ["WDC_", "ATA_", "ATAPI_", "SATA_"] {
            crate::reftest::assert_complete(&defs, prefix, &names);
        }
    }
}
/* </TESTS> */
