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
//! Routines for SD/MMC memory cards: power-up and identification (OCR, CID, CSD, RCA), the
//! SD (SCR, bus width, switch function) and MMC (EXT_CSD, bus width, timing) setup, and the
//! block reads and writes the SCSI emulation issues.
//!
//! Upstream: sys/dev/sdmmc/sdmmc_mem.c @ 3ce1f3f79392
//! LZ: sys/dev/sdmmc/sdmmc_mem.rs@e8249449d905
//!
//! ## Deviations
//! - The C's 0/1 returns (`sdmmc_mem_enable`'s 1, `sdmmc_decode_csd`, `sdmmc_decode_cid`)
//!   are `Result<(), Errno>` with `EIO` for the 1; `sdmmc_mem_send_op_cond` returns the OCR
//!   in its `Ok` (the C's `*ocrp`).
//! - `sdmmc_mem_init` sends `sdmmc_select_card` and `sdmmc_mem_set_blocklen` and drops their
//!   result: the C stores `error = 1` and overwrites it on the next line.
//! - The SCR, the switch status and the EXT_CSD are read into buffers on the thread's stack
//!   (8, 64 and 512 bytes) the host moves by PIO, where the C `malloc`s the first two
//!   (`M_NOWAIT`, `ENOMEM` on failure) and copies the third: no allocation can fail.
//! - The CMD13 ready loop after a transfer gives up when the transfer's own time-out
//!   (`xs.timeout`, from the loop's start) has passed with the card still busy, and the
//!   transfer fails (`ETIMEDOUT`, so `XS_DRIVER_STUFFUP` and `EIO` to sd(4)'s caller), where
//!   the C's loop has no bound ("XXX time out") and a card that stays busy holds the thread
//!   and the bus lock for ever (bug 415, docs/OPENBSD_BUGS.md; the user's answer of
//!   2026-12-19). The C applies `xs.timeout` only while the command waits in the queue.
//! - A card's `sector_size` is at most 512 bytes (`DEV_BSIZE`), its capacity counted in
//!   those sectors, as the C does on a host whose longest block is 512: the SCSI
//!   emulation's READ CAPACITY reports it, and its READ and WRITE count their blocks in 512
//!   bytes and address a standard capacity card at `blkno << 9`. The C keeps the card's own
//!   block length (1024 or 2048 on an SDSC card of 2 GB or more, on a host whose limit
//!   allows it), so sd(4) saw a disk two or four times too large and its blocks at the
//!   wrong offsets (bug 416, docs/OPENBSD_BUGS.md; the user's answer of 2026-12-19). CMD16
//!   sets 512 then, the block length the SD specification requires of such cards.
//! - A card whose `sector_size` is 0 (a host answering 0 to `host_maxblklen`) has its
//!   capacity left as read and its transfers sent as single-block commands, where the C
//!   divides by zero.
//! - Not configured, as in GENERIC: `SDMMC_DEBUG` (`sdmmc_print_cid`, the `DPRINTF`s) and
//!   `HIBERNATE` (`sdmmc_mem_hibernate_write`, amd64's at N10).
//!
//! ## Redesign
//! - Every function that asserts `sc_lock` takes `&mut BusState` (`sdmmc.rs`); a function
//!   is a [`FnId`] into the bus's list, and the record being identified (not yet on the
//!   list) a `&mut Function`.
//! - [`sdmmc_mem_read_block`] and [`sdmmc_mem_write_block`] move a SCSI transfer: its
//!   caller holds the bus lock (the C's functions take it), and the transfer goes in and
//!   comes back with the result. By DMA the bus's map loads the transfer
//!   (`XsMap::load`, synced before and, on success, after the command, then unloaded); by
//!   PIO the host is handed the data as a slice: the transfer's own when the kernel maps it,
//!   else the bus's bounce buffer, copied in before a write and out after a read.
//! - The command's data is a [`CmdData`]: the bus map's segments or a slice, never an
//!   address and a map side by side.
//! - Cost against the C: the ready loop's bound (bug 415) reads the uptime from the counter
//!   once before the loop and once per busy answer, beside a CMD13 round trip each.

use hal::dev::dma::DmaSync;
use sysdefs::base::errno::Errno;

use crate::base::prf::printf;
use crate::dev::bus_dma::Dir;
use crate::dev::scsi::scsiconf::XsBox;
use crate::dev::sdmmc::sdmmc::{
    sdmmc_app_command, sdmmc_delay, sdmmc_function_alloc, sdmmc_go_idle_state, sdmmc_mmc_command,
    sdmmc_select_card, sdmmc_send_if_cond, sdmmc_set_bus_power, sdmmc_set_relative_addr,
};
use crate::dev::sdmmc::sdmmcchip::{
    SDMMC_SDCLK_25MHZ, SDMMC_SIGNAL_VOLTAGE_180, SDMMC_TIMING_HIGHSPEED, SDMMC_TIMING_LEGACY,
    SDMMC_TIMING_MMC_DDR52, SDMMC_TIMING_MMC_HS200, SDMMC_TIMING_UHS_SDR50,
    SDMMC_TIMING_UHS_SDR104,
};
use crate::dev::sdmmc::sdmmcreg::{
    EXT_CSD_BUS_WIDTH, EXT_CSD_BUS_WIDTH_1, EXT_CSD_BUS_WIDTH_4, EXT_CSD_BUS_WIDTH_4_DDR,
    EXT_CSD_BUS_WIDTH_8, EXT_CSD_BUS_WIDTH_8_DDR, EXT_CSD_CARD_TYPE, EXT_CSD_CARD_TYPE_F_26M,
    EXT_CSD_CARD_TYPE_F_52M, EXT_CSD_CARD_TYPE_F_DDR52_1_8V, EXT_CSD_CARD_TYPE_F_HS200_1_8V,
    EXT_CSD_CMD_SET_NORMAL, EXT_CSD_HS_TIMING, EXT_CSD_HS_TIMING_HS, EXT_CSD_HS_TIMING_HS200,
    EXT_CSD_SEC_COUNT, MMC_ALL_SEND_CID, MMC_CSD_CSDVER_1_0, MMC_CSD_CSDVER_2_0,
    MMC_CSD_CSDVER_EXT_CSD, MMC_CSD_MMCVER_1_0, MMC_CSD_MMCVER_1_4, MMC_CSD_MMCVER_2_0,
    MMC_CSD_MMCVER_3_1, MMC_CSD_MMCVER_4_0, MMC_OCR_ACCESS_MODE_MASK, MMC_OCR_ACCESS_MODE_SECTOR,
    MMC_OCR_HCS, MMC_OCR_MEM_READY, MMC_OCR_S18A, MMC_R1_READY_FOR_DATA, MMC_READ_BLOCK_MULTIPLE,
    MMC_READ_BLOCK_SINGLE, MMC_SEND_CSD, MMC_SEND_EXT_CSD, MMC_SEND_OP_COND, MMC_SEND_STATUS,
    MMC_SET_BLOCKLEN, MMC_STOP_TRANSMISSION, MMC_SWITCH, MMC_SWITCH_MODE_WRITE_BYTE,
    MMC_WRITE_BLOCK_MULTIPLE, MMC_WRITE_BLOCK_SINGLE, SCR_SD_BUS_WIDTHS_4BIT, SCR_SD_SPEC_VER_1_10,
    SD_ACCESS_MODE_DDR50, SD_ACCESS_MODE_SDR12, SD_ACCESS_MODE_SDR25, SD_ACCESS_MODE_SDR50,
    SD_ACCESS_MODE_SDR104, SD_APP_OP_COND, SD_APP_SEND_SCR, SD_APP_SET_BUS_WIDTH,
    SD_ARG_BUS_WIDTH_1, SD_ARG_BUS_WIDTH_4, SD_CSD_CCC_SWITCH, SD_CSD_CSDVER_1_0,
    SD_CSD_CSDVER_2_0, SD_CSD_V2_BL_LEN, SD_SEND_SWITCH_FUNC, SD_VOLTAGE_SWITCH, mmc_arg_rca,
    mmc_cid_mdt_v1, mmc_cid_mid_v1, mmc_cid_mid_v2, mmc_cid_oid_v2, mmc_cid_pnm_v1_cpy,
    mmc_cid_pnm_v2_cpy, mmc_cid_psn_v1, mmc_cid_psn_v2, mmc_cid_rev_v1, mmc_csd_capacity,
    mmc_csd_csdver, mmc_csd_mmcver, mmc_csd_read_bl_len, mmc_r1, mmc_r3, scr_sd_bus_widths,
    scr_sd_spec, scr_structure, sd_cid_mdt, sd_cid_mid, sd_cid_oid, sd_cid_pnm_cpy, sd_cid_psn,
    sd_cid_rev, sd_csd_capacity, sd_csd_ccc, sd_csd_csdver, sd_csd_read_bl_len, sd_csd_v2_capacity,
    sfunc_status_group,
};
use crate::dev::sdmmc::sdmmcvar::{
    BusState, CmdData, FnId, Function, SCF_CMD_AC, SCF_CMD_ADTC, SCF_CMD_BCR, SCF_CMD_READ,
    SCF_RSP_R1, SCF_RSP_R1B, SCF_RSP_R2, SCF_RSP_R3, SFF_ERROR, SFF_SDHC, SMC_CAPS_4BIT_MODE,
    SMC_CAPS_8BIT_MODE, SMC_CAPS_DMA, SMC_CAPS_MMC_DDR52, SMC_CAPS_MMC_HIGHSPEED,
    SMC_CAPS_MMC_HS200, SMC_CAPS_SD_HIGHSPEED, SMC_CAPS_SINGLE_ONLY, SMC_CAPS_UHS_DDR50,
    SMC_CAPS_UHS_SDR50, SMC_CAPS_UHS_SDR104, SMF_IO_MODE, SMF_MEM_MODE, SMF_SD_MODE,
    SMF_STOP_AFTER_MULTIPLE, SMF_UHS_MODE, SdmmcBus, SdmmcCommand, SdmmcCore, SdmmcResponse,
};
use crate::time::clock::delay;
use crate::time::tc::nsecuptime;
use sysdefs::base::param::DEV_BSHIFT;

/// `sdmmc_bitfield512_t`: the 512-bit switch function status, as `__bitfield` reads it.
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct SdmmcBitfield512 {
    /// `_bits`.
    pub bits: [u32; 512 / 32],
}

/// One entry of `switch_group0_functions[]`.
pub struct SwitchGroup0Function {
    /// `name`.
    pub name: &'static str,
    /// `v`: the host capability that allows it.
    pub v: u32,
    /// `freq`: the bus clock (kHz).
    pub freq: i32,
}

/// `switch_group0_functions[]`: the access modes of function group 1.
pub static SWITCH_GROUP0_FUNCTIONS: [SwitchGroup0Function; 5] = [
    // Default/SDR12
    SwitchGroup0Function {
        name: "Default/SDR12",
        v: 0,
        freq: 25000,
    },
    // High-Speed/SDR25
    SwitchGroup0Function {
        name: "High-Speed/SDR25",
        v: SMC_CAPS_SD_HIGHSPEED,
        freq: 50000,
    },
    // SDR50
    SwitchGroup0Function {
        name: "SDR50",
        v: SMC_CAPS_UHS_SDR50,
        freq: 100_000,
    },
    // SDR104
    SwitchGroup0Function {
        name: "SDR104",
        v: SMC_CAPS_UHS_SDR104,
        freq: 208_000,
    },
    // DDR50
    SwitchGroup0Function {
        name: "DDR50",
        v: SMC_CAPS_UHS_DDR50,
        freq: 50000,
    },
];

/// `sdmmc_mmc_timings[]`: the MMC bus clock (kHz) of each timing (the two the C does not
/// name are 0).
pub static SDMMC_MMC_TIMINGS: [i32; 6] = {
    let mut t = [0; 6];
    t[SDMMC_TIMING_LEGACY as usize] = 26000;
    t[SDMMC_TIMING_HIGHSPEED as usize] = 52000;
    t[SDMMC_TIMING_MMC_DDR52 as usize] = 52000;
    t[SDMMC_TIMING_MMC_HS200 as usize] = 200_000;
    t
};

/// `sdmmc_mem_enable`: initialize SD/MMC memory cards and memory in SDIO "combo" cards.
pub fn sdmmc_mem_enable(core: &SdmmcCore, st: &mut BusState) -> Result<(), Errno> {
    // Set host mode to SD "combo" card or SD memory-only.
    st.flags &= !SMF_UHS_MODE;
    st.flags |= SMF_SD_MODE | SMF_MEM_MODE;

    // Reset memory (*must* do that before CMD55 or CMD1).
    sdmmc_go_idle_state(core, st);

    // Read the SD/MMC memory OCR value by issuing CMD55 followed by ACMD41 to read the OCR
    // value from memory-only SD cards. MMC cards will not respond to CMD55 or ACMD41 and
    // this is how we distinguish them from SD cards.
    let card_ocr = loop {
        if let Ok(ocr) = sdmmc_mem_send_op_cond(core, st, 0) {
            break ocr;
        }
        if st.has_flag(SMF_SD_MODE) && !st.has_flag(SMF_IO_MODE) {
            // Not a SD card, switch to MMC mode.
            st.flags &= !SMF_SD_MODE;
            continue;
        }
        if !st.has_flag(SMF_SD_MODE) {
            return Err(Errno::EIO);
        }
        // Not a "combo" card.
        st.flags &= !SMF_MEM_MODE;
        return Ok(());
    };

    // Set the lowest voltage supported by the card and host.
    let mut host_ocr = core.chip.host_ocr();
    if sdmmc_set_bus_power(core, st, host_ocr, card_ocr).is_err() {
        return Err(Errno::EIO);
    }

    // Tell the card(s) to enter the idle state (again).
    sdmmc_go_idle_state(core, st);

    host_ocr &= card_ocr; // only allow the common voltages
    let mut ocr = 0;
    if st.has_flag(SMF_SD_MODE) {
        if sdmmc_send_if_cond(core, st, card_ocr).is_ok() {
            ocr |= MMC_OCR_HCS;
        }
        if core.chip.host_ocr() & MMC_OCR_S18A != 0 {
            ocr |= MMC_OCR_S18A;
        }
    }
    host_ocr |= ocr;

    // Send the new OCR value until all cards are ready.
    let Ok(new_ocr) = sdmmc_mem_send_op_cond(core, st, host_ocr) else {
        return Err(Errno::EIO);
    };

    if st.has_flag(SMF_SD_MODE) && new_ocr & MMC_OCR_S18A != 0 {
        // Card and host support low voltage mode, begin switch sequence.
        let mut cmd = SdmmcCommand::new(SD_VOLTAGE_SWITCH, 0, SCF_CMD_AC | SCF_RSP_R1);
        sdmmc_mmc_command(core, st, &mut cmd)?;
        sdmmc_mem_signal_voltage(core, SDMMC_SIGNAL_VOLTAGE_180)?;
        st.flags |= SMF_UHS_MODE;
    }
    Ok(())
}

/// `sdmmc_mem_signal_voltage`: the clock stopped, the host's signalling voltage changed,
/// then SDR12 timing.
pub fn sdmmc_mem_signal_voltage(core: &SdmmcCore, signal_voltage: i32) -> Result<(), Errno> {
    // Stop the clock
    core.chip.bus_clock(0, SDMMC_TIMING_LEGACY)?;
    delay(1000);

    // Card switch command was successful, update host controller signal voltage setting.
    core.chip.signal_voltage(signal_voltage)?;
    delay(5000);

    // Switch to SDR12 timing
    core.chip
        .bus_clock(SDMMC_SDCLK_25MHZ, SDMMC_TIMING_LEGACY)?;
    delay(1000);
    Ok(())
}

/// `sdmmc_mem_scan`: read the CSD and CID from all cards and assign each card a unique
/// relative card address (RCA). CMD2 is ignored by SDIO-only cards.
pub fn sdmmc_mem_scan(core: &SdmmcCore, st: &mut BusState) {
    // CMD2 is a broadcast command understood by SD cards and MMC cards. All cards begin
    // to respond to the command, but back off if another card drives the CMD line to a
    // different level. Only one card will get its entire response through. That card
    // remains silent once it has been assigned a RCA.
    for _ in 0..100 {
        let mut cmd = SdmmcCommand::new(MMC_ALL_SEND_CID, 0, SCF_CMD_BCR | SCF_RSP_R2);
        if sdmmc_mmc_command(core, st, &mut cmd).is_err() {
            // ETIMEDOUT: no more cards there.
            break;
        }

        // In MMC mode, find the next available RCA.
        let mut next_rca: u16 = 1;
        if !st.has_flag(SMF_SD_MODE) {
            next_rca = next_rca.wrapping_add(st.fns.len() as u16);
        }

        // Allocate a function record.
        let mut sf = sdmmc_function_alloc(core);
        sf.rca = next_rca;

        // Remember the CID returned in the CMD2 response for later decoding.
        sf.raw_cid = cmd.resp;

        // Silence the card by assigning it a unique RCA, or querying it for its RCA in the
        // case of SD.
        if sdmmc_set_relative_addr(core, st, &mut sf).is_err() {
            printf(format_args!("{}: can't set mem RCA\n", core.name));
            break;
        }

        // If this is a memory-only card, the card responding first becomes an alias for
        // SDIO function 0.
        if st.fn0.is_none() {
            st.fn0 = Some(st.next_id());
        }
        st.insert(sf);
    }

    // All cards are either inactive or awaiting further commands. Read the CSDs and decode
    // the raw CID for each card.
    let sd = st.has_flag(SMF_SD_MODE);
    for id in st.ids() {
        let rca = st.sf(id).rca;
        let mut cmd = SdmmcCommand::new(MMC_SEND_CSD, mmc_arg_rca(rca), SCF_CMD_AC | SCF_RSP_R2);
        if sdmmc_mmc_command(core, st, &mut cmd).is_err() {
            st.sf_mut(id).flags |= SFF_ERROR;
            continue;
        }
        let sf = st.sf_mut(id);
        let raw_cid = sf.raw_cid;
        if sdmmc_decode_csd(core, sd, &cmd.resp, sf).is_err()
            || sdmmc_decode_cid(core, sd, &raw_cid, sf).is_err()
        {
            sf.flags |= SFF_ERROR;
        }
    }
}

/// `sdmmc_decode_csd`: the CSD register of `sf` (SD in `sd` mode, else MMC), its sector
/// size cut to the host's longest block and to `DEV_BSIZE` (bug 416), and its capacity
/// counted in those sectors.
pub fn sdmmc_decode_csd(
    core: &SdmmcCore,
    sd: bool,
    resp: &SdmmcResponse,
    sf: &mut Function,
) -> Result<(), Errno> {
    let csd = &mut sf.csd;
    if sd {
        // CSD version 1.0 corresponds to SD system specification version 1.0 - 1.10.
        // (SanDisk, 3.5.3)
        csd.csdver = sd_csd_csdver(resp);
        match csd.csdver {
            SD_CSD_CSDVER_2_0 => {
                sf.flags |= SFF_SDHC;
                csd.capacity = sd_csd_v2_capacity(resp);
                csd.read_bl_len = SD_CSD_V2_BL_LEN;
            }
            SD_CSD_CSDVER_1_0 => {
                csd.capacity = sd_csd_capacity(resp);
                csd.read_bl_len = sd_csd_read_bl_len(resp);
            }
            v => {
                printf(format_args!(
                    "{}: unknown SD CSD structure version 0x{:x}\n",
                    core.name, v
                ));
                return Err(Errno::EIO);
            }
        }
        csd.ccc = sd_csd_ccc(resp);
    } else {
        csd.csdver = mmc_csd_csdver(resp);
        if csd.csdver == MMC_CSD_CSDVER_1_0
            || csd.csdver == MMC_CSD_CSDVER_2_0
            || csd.csdver == MMC_CSD_CSDVER_EXT_CSD
        {
            csd.mmcver = mmc_csd_mmcver(resp);
            csd.capacity = mmc_csd_capacity(resp);
            csd.read_bl_len = mmc_csd_read_bl_len(resp);
        } else {
            printf(format_args!(
                "{}: unknown MMC CSD structure version 0x{:x}\n",
                core.name, csd.csdver
            ));
            return Err(Errno::EIO);
        }
    }

    let bl = 1i32.wrapping_shl(csd.read_bl_len as u32);
    let maxblklen = i32::try_from(core.chip.host_maxblklen()).unwrap_or(i32::MAX);
    // Never past DEV_BSIZE: the SCSI emulation's READ and WRITE count 512-byte blocks and
    // address a standard capacity card at `blkno << 9` (bug 416, the C keeps 1024 or 2048).
    csd.sector_size = bl.min(maxblklen).min(1 << DEV_BSHIFT);
    if csd.sector_size > 0 && csd.sector_size < bl {
        csd.capacity = csd.capacity.wrapping_mul(bl / csd.sector_size);
    }
    Ok(())
}

/// `sdmmc_decode_cid`: the CID register of `sf` (SD in `sd` mode, else by the MMC version
/// its CSD gave).
pub fn sdmmc_decode_cid(
    core: &SdmmcCore,
    sd: bool,
    resp: &SdmmcResponse,
    sf: &mut Function,
) -> Result<(), Errno> {
    let cid = &mut sf.cid;
    if sd {
        cid.mid = sd_cid_mid(resp);
        cid.oid = sd_cid_oid(resp);
        sd_cid_pnm_cpy(resp, &mut cid.pnm);
        cid.rev = sd_cid_rev(resp);
        cid.psn = sd_cid_psn(resp);
        cid.mdt = sd_cid_mdt(resp);
    } else {
        match sf.csd.mmcver {
            MMC_CSD_MMCVER_1_0 | MMC_CSD_MMCVER_1_4 => {
                cid.mid = mmc_cid_mid_v1(resp);
                mmc_cid_pnm_v1_cpy(resp, &mut cid.pnm);
                cid.rev = mmc_cid_rev_v1(resp);
                cid.psn = mmc_cid_psn_v1(resp);
                cid.mdt = mmc_cid_mdt_v1(resp);
            }
            MMC_CSD_MMCVER_2_0 | MMC_CSD_MMCVER_3_1 | MMC_CSD_MMCVER_4_0 => {
                cid.mid = mmc_cid_mid_v2(resp);
                cid.oid = mmc_cid_oid_v2(resp);
                mmc_cid_pnm_v2_cpy(resp, &mut cid.pnm);
                cid.psn = mmc_cid_psn_v2(resp);
            }
            v => {
                printf(format_args!("{}: unknown MMC version {}\n", core.name, v));
                return Err(Errno::EIO);
            }
        }
    }
    Ok(())
}

/// `sdmmc_mem_send_scr`: ACMD51, the SCR's 8 bytes as the card sends them.
pub fn sdmmc_mem_send_scr(core: &SdmmcCore, st: &mut BusState) -> Result<[u8; 8], Errno> {
    let mut buf = [0u8; 8];
    let mut cmd = SdmmcCommand::new(SD_APP_SEND_SCR, 0, SCF_CMD_ADTC | SCF_CMD_READ | SCF_RSP_R1)
        .with_data(CmdData::Pio(&mut buf), 8);
    sdmmc_app_command(core, st, &mut cmd)?;
    Ok(buf)
}

/// The SCR as a response `MMC_RSP_BITS` reads ("change the raw SCR to a response").
pub fn sdmmc_scr_response(raw: &[u8; 8]) -> SdmmcResponse {
    let mut resp: SdmmcResponse = [0; 4];
    resp[0] = u32::from_be_bytes([raw[4], raw[5], raw[6], raw[7]]) >> 8; // LSW
    resp[1] = u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]); // MSW
    resp[0] |= (resp[1] & 0xff) << 24;
    resp[1] >>= 8;
    resp
}

/// `sdmmc_mem_decode_scr`: the SCR's spec version and bus widths into `sf`; `EINVAL` for a
/// structure version but 0.
pub fn sdmmc_mem_decode_scr(raw: &[u8; 8], sf: &mut Function) -> Result<(), Errno> {
    let resp = sdmmc_scr_response(raw);
    let ver = scr_structure(&resp);
    sf.scr.sd_spec = scr_sd_spec(&resp);
    sf.scr.bus_width = scr_sd_bus_widths(&resp);
    if ver != 0 {
        return Err(Errno::EINVAL);
    }
    Ok(())
}

/// `sdmmc_mem_send_cxd_data`: a register block (EXT_CSD) read into `data`.
pub fn sdmmc_mem_send_cxd_data(
    core: &SdmmcCore,
    st: &mut BusState,
    opcode: u16,
    data: &mut [u8],
) -> Result<(), Errno> {
    let len = data.len();
    let mut flags = SCF_CMD_ADTC | SCF_CMD_READ;
    if opcode == MMC_SEND_EXT_CSD {
        flags |= SCF_RSP_R1;
    } else {
        flags |= SCF_RSP_R2;
    }
    let mut cmd = SdmmcCommand::new(opcode, 0, flags).with_data(CmdData::Pio(data), len);
    sdmmc_mmc_command(core, st, &mut cmd)
}

/// `sdmmc_mem_set_bus_width`: ACMD6 to the card, then the host, at 1 or 4 bits.
pub fn sdmmc_mem_set_bus_width(
    core: &SdmmcCore,
    st: &mut BusState,
    width: i32,
) -> Result<(), Errno> {
    let arg = match width {
        1 => SD_ARG_BUS_WIDTH_1,
        4 => SD_ARG_BUS_WIDTH_4,
        _ => return Err(Errno::EINVAL),
    };
    let mut cmd = SdmmcCommand::new(SD_APP_SET_BUS_WIDTH, arg, SCF_RSP_R1 | SCF_CMD_AC);
    sdmmc_app_command(core, st, &mut cmd)?;
    core.chip.bus_width(width)
}

/// The CMD6 argument: the mode in bit 31, `function` in its group's nibble, every other
/// group's nibble 0xf ("no change").
pub const fn sdmmc_switch_arg(mode: i32, group: i32, function: i32) -> u32 {
    let gsft = ((group - 1) << 2) as u32;
    (((mode != 0) as u32) << 31) | ((function as u32) << gsft) | (0x00ff_ffff & !(0xf << gsft))
}

/// `sdmmc_mem_sd_switch`: CMD6 (SD) in `mode` 0 (check) or 1 (switch) for `function` of
/// `group`; the 512-bit status, as `__bitfield` reads it.
pub fn sdmmc_mem_sd_switch(
    core: &SdmmcCore,
    st: &mut BusState,
    sf: FnId,
    mode: i32,
    group: i32,
    function: i32,
) -> Result<SdmmcBitfield512, Errno> {
    let f = st.sf(sf);
    if f.scr.sd_spec >= SCR_SD_SPEC_VER_1_10 && f.csd.ccc & SD_CSD_CCC_SWITCH == 0 {
        return Err(Errno::EINVAL);
    }
    if group <= 0 || group > 6 || !(0..=15).contains(&function) {
        return Err(Errno::EINVAL);
    }

    let mut buf = [0u8; 64];
    let mut cmd = SdmmcCommand::new(
        SD_SEND_SWITCH_FUNC,
        sdmmc_switch_arg(mode, group, function),
        SCF_CMD_ADTC | SCF_CMD_READ | SCF_RSP_R1,
    )
    .with_data(CmdData::Pio(&mut buf), 64);
    sdmmc_mmc_command(core, st, &mut cmd)?;
    let mut status = SdmmcBitfield512::default();
    let (words, _) = buf.as_chunks::<4>();
    for (w, b) in status.bits.iter_mut().zip(words) {
        *w = u32::from_ne_bytes(*b);
    }
    sdmmc_be512_to_bitfield512(&mut status);
    Ok(status)
}

/// `sdmmc_mem_mmc_switch`: CMD6 (MMC): writes `value` into EXT_CSD byte `index`.
pub fn sdmmc_mem_mmc_switch(
    core: &SdmmcCore,
    st: &mut BusState,
    set: u8,
    index: u8,
    value: u8,
) -> Result<(), Errno> {
    let arg = (MMC_SWITCH_MODE_WRITE_BYTE << 24)
        | (u32::from(index) << 16)
        | (u32::from(value) << 8)
        | u32::from(set);
    let mut cmd = SdmmcCommand::new(MMC_SWITCH, arg, SCF_RSP_R1B | SCF_CMD_AC);
    sdmmc_mmc_command(core, st, &mut cmd)
}

/// `sdmmc_mem_init`: initialize a SD/MMC memory card.
pub fn sdmmc_mem_init(core: &SdmmcCore, st: &mut BusState, sf: FnId) -> Result<(), Errno> {
    // The C's `error = 1` here is overwritten below.
    let _ =
        sdmmc_select_card(core, st, Some(sf)).and_then(|()| sdmmc_mem_set_blocklen(core, st, sf));
    if st.has_flag(SMF_SD_MODE) {
        sdmmc_mem_sd_init(core, st, sf)
    } else {
        sdmmc_mem_mmc_init(core, st, sf)
    }
}

/// `sdmmc_be512_to_bitfield512`: makes a 512-bit big-endian quantity
/// `__bitfield()`-compatible.
pub fn sdmmc_be512_to_bitfield512(buf: &mut SdmmcBitfield512) {
    let n = buf.bits.len();
    for i in 0..n / 2 {
        let tmp0 = buf.bits[i];
        let tmp1 = buf.bits[n - 1 - i];
        buf.bits[i] = u32::from_be(tmp1);
        buf.bits[n - 1 - i] = u32::from_be(tmp0);
    }
}

/// `sdmmc_mem_select_transfer_mode`: the fastest access mode both sides support.
pub fn sdmmc_mem_select_transfer_mode(core: &SdmmcCore, st: &BusState, support_func: i32) -> i32 {
    let has = |mode: i32| support_func & (1 << mode) != 0;
    if st.has_flag(SMF_UHS_MODE) {
        if core.has_caps(SMC_CAPS_UHS_SDR104) && has(SD_ACCESS_MODE_SDR104) {
            return SD_ACCESS_MODE_SDR104;
        }
        if core.has_caps(SMC_CAPS_UHS_DDR50) && has(SD_ACCESS_MODE_DDR50) {
            return SD_ACCESS_MODE_DDR50;
        }
        if core.has_caps(SMC_CAPS_UHS_SDR50) && has(SD_ACCESS_MODE_SDR50) {
            return SD_ACCESS_MODE_SDR50;
        }
    }
    if core.has_caps(SMC_CAPS_SD_HIGHSPEED) && has(SD_ACCESS_MODE_SDR25) {
        return SD_ACCESS_MODE_SDR25;
    }
    SD_ACCESS_MODE_SDR12
}

/// `sdmmc_mem_execute_tuning`: the host tuned for the card's UHS (SD) or HS200 (MMC)
/// speed; nothing for any other speed.
pub fn sdmmc_mem_execute_tuning(core: &SdmmcCore, st: &BusState, sf: FnId) -> Result<(), Errno> {
    let speed = st.sf(sf).csd.tran_speed;
    let timing = if st.has_flag(SMF_SD_MODE) {
        if !st.has_flag(SMF_UHS_MODE) {
            return Ok(());
        }
        match speed {
            100_000 => SDMMC_TIMING_UHS_SDR50,
            208_000 => SDMMC_TIMING_UHS_SDR104,
            _ => return Ok(()),
        }
    } else {
        match speed {
            200_000 => SDMMC_TIMING_MMC_HS200,
            _ => return Ok(()),
        }
    };
    core.chip.execute_tuning(timing)
}

/// `sdmmc_mem_sd_init`: an SD card's clock, SCR, bus width and access mode.
pub fn sdmmc_mem_sd_init(core: &SdmmcCore, st: &mut BusState, sf: FnId) -> Result<(), Errno> {
    let name = core.name;
    // All SD cards are supposed to support Default Speed mode with frequencies up to 25
    // MHz. Bump up the clock frequency now as data transfers don't seem to work on the
    // Realtek RTS5229 host controller if it is running at a low clock frequency. Reading
    // the SCR requires a data transfer.
    if let Err(e) = core.chip.bus_clock(SDMMC_SDCLK_25MHZ, SDMMC_TIMING_LEGACY) {
        printf(format_args!("{name}: can't change bus clock\n"));
        return Err(e);
    }

    let raw_scr = match sdmmc_mem_send_scr(core, st) {
        Ok(r) => r,
        Err(e) => {
            printf(format_args!("{name}: SD_SEND_SCR send failed\n"));
            return Err(e);
        }
    };
    sdmmc_mem_decode_scr(&raw_scr, st.sf_mut(sf))?;

    if core.has_caps(SMC_CAPS_4BIT_MODE)
        && st.sf(sf).scr.bus_width & SCR_SD_BUS_WIDTHS_4BIT != 0
        && let Err(e) = sdmmc_mem_set_bus_width(core, st, 4)
    {
        printf(format_args!("{name}: can't change bus width\n"));
        return Err(e);
    }

    let mut best_func = 0;
    let mut support_func = 0;
    let f = st.sf(sf);
    if f.scr.sd_spec >= SCR_SD_SPEC_VER_1_10 && f.csd.ccc & SD_CSD_CCC_SWITCH != 0 {
        let status = match sdmmc_mem_sd_switch(core, st, sf, 0, 1, 0) {
            Ok(s) => s,
            Err(e) => {
                printf(format_args!("{name}: switch func mode 0 failed\n"));
                return Err(e);
            }
        };
        support_func = sfunc_status_group(&status.bits, 1);

        let uhs = (1 << SD_ACCESS_MODE_SDR50)
            | (1 << SD_ACCESS_MODE_DDR50)
            | (1 << SD_ACCESS_MODE_SDR104);
        if !st.has_flag(SMF_UHS_MODE) && support_func & uhs != 0 {
            // XXX UHS-I card started in 1.8V mode, switch now
            if let Err(e) = sdmmc_mem_signal_voltage(core, SDMMC_SIGNAL_VOLTAGE_180) {
                printf(format_args!("{name}: failed to recover UHS card\n"));
                return Err(e);
            }
            st.flags |= SMF_UHS_MODE;
        }

        best_func = sdmmc_mem_select_transfer_mode(core, st, support_func);
    }

    if best_func != 0 {
        if let Err(e) = sdmmc_mem_sd_switch(core, st, sf, 1, 1, best_func) {
            printf(format_args!(
                "{name}: switch func mode 1 failed: group 1 function {best_func}(0x{support_func:2x})\n"
            ));
            return Err(e);
        }
        let speed = SWITCH_GROUP0_FUNCTIONS
            .get(best_func as usize)
            .map_or(0, |f| f.freq);
        st.sf_mut(sf).csd.tran_speed = speed;

        // Wait 400KHz x 8 clock (2.5us * 8 + slop)
        delay(25);

        // change bus clock
        if let Err(e) = core.chip.bus_clock(speed, SDMMC_TIMING_HIGHSPEED) {
            printf(format_args!("{name}: can't change bus clock\n"));
            return Err(e);
        }

        // execute tuning (UHS)
        if let Err(e) = sdmmc_mem_execute_tuning(core, st, sf) {
            printf(format_args!("{name}: can't execute SD tuning\n"));
            return Err(e);
        }
    }
    Ok(())
}

/// `sdmmc_mem_mmc_init`: an MMC card's clock, and from MMC 4.0 its EXT_CSD: bus width,
/// timing, sector count.
pub fn sdmmc_mem_mmc_init(core: &SdmmcCore, st: &mut BusState, sf: FnId) -> Result<(), Errno> {
    let name = core.name;
    let mut speed = 20000;
    let mut timing = SDMMC_TIMING_LEGACY;

    if let Err(e) = core.chip.bus_clock(speed, timing) {
        printf(format_args!("{name}: can't change bus clock\n"));
        return Err(e);
    }

    if st.sf(sf).csd.mmcver < MMC_CSD_MMCVER_4_0 {
        return Ok(());
    }

    // read EXT_CSD
    let mut ext_csd = [0u8; 512];
    if let Err(e) = sdmmc_mem_send_cxd_data(core, st, MMC_SEND_EXT_CSD, &mut ext_csd) {
        st.sf_mut(sf).flags |= SFF_ERROR;
        printf(format_args!("{name}: can't read EXT_CSD\n"));
        return Err(e);
    }

    let card_type = ext_csd[EXT_CSD_CARD_TYPE as usize];
    if card_type & EXT_CSD_CARD_TYPE_F_HS200_1_8V != 0 && core.has_caps(SMC_CAPS_MMC_HS200) {
        speed = 200_000;
        timing = SDMMC_TIMING_MMC_HS200;
    } else if card_type & EXT_CSD_CARD_TYPE_F_DDR52_1_8V != 0 && core.has_caps(SMC_CAPS_MMC_DDR52) {
        speed = 52000;
        timing = SDMMC_TIMING_MMC_DDR52;
    } else if card_type & EXT_CSD_CARD_TYPE_F_52M != 0 && core.has_caps(SMC_CAPS_MMC_HIGHSPEED) {
        speed = 52000;
        timing = SDMMC_TIMING_HIGHSPEED;
    } else if card_type & EXT_CSD_CARD_TYPE_F_26M != 0 {
        speed = 26000;
    } else {
        printf(format_args!("{name}: unknown CARD_TYPE 0x{card_type:x}\n"));
    }

    let (width, mut value) = if core.has_caps(SMC_CAPS_8BIT_MODE) {
        (8, EXT_CSD_BUS_WIDTH_8)
    } else if core.has_caps(SMC_CAPS_4BIT_MODE) {
        (4, EXT_CSD_BUS_WIDTH_4)
    } else {
        (1, EXT_CSD_BUS_WIDTH_1)
    };

    if width != 1 {
        sdmmc_mem_mmc_switch(core, st, EXT_CSD_CMD_SET_NORMAL, EXT_CSD_BUS_WIDTH, value)?;
        let _ = core.chip.bus_width(width);
        // XXXX: need bus test? (using by CMD14 & CMD19)
        sdmmc_delay(10000);
    }

    if timing != SDMMC_TIMING_LEGACY {
        value = if timing == SDMMC_TIMING_MMC_HS200 {
            EXT_CSD_HS_TIMING_HS200
        } else {
            // SDMMC_TIMING_MMC_DDR52, SDMMC_TIMING_HIGHSPEED
            EXT_CSD_HS_TIMING_HS
        };

        // switch to high speed timing
        if let Err(e) =
            sdmmc_mem_mmc_switch(core, st, EXT_CSD_CMD_SET_NORMAL, EXT_CSD_HS_TIMING, value)
        {
            printf(format_args!("{name}: can't change timing\n"));
            return Err(e);
        }
        sdmmc_delay(10000);
    }

    st.sf_mut(sf).csd.tran_speed = SDMMC_MMC_TIMINGS[timing as usize];

    if timing != SDMMC_TIMING_LEGACY {
        // read EXT_CSD again
        if let Err(e) = sdmmc_mem_send_cxd_data(core, st, MMC_SEND_EXT_CSD, &mut ext_csd) {
            printf(format_args!("{name}: can't re-read EXT_CSD\n"));
            return Err(e);
        }
        if ext_csd[EXT_CSD_HS_TIMING as usize] != value {
            printf(format_args!("{name}, HS_TIMING set failed\n"));
            return Err(Errno::EINVAL);
        }
    }

    if let Err(e) = core.chip.bus_clock(speed, SDMMC_TIMING_HIGHSPEED) {
        printf(format_args!("{name}: can't change bus clock\n"));
        return Err(e);
    }

    if timing == SDMMC_TIMING_MMC_DDR52 {
        // The C leaves `value` as it was for a 1-bit bus.
        if width == 4 {
            value = EXT_CSD_BUS_WIDTH_4_DDR;
        } else if width == 8 {
            value = EXT_CSD_BUS_WIDTH_8_DDR;
        }
        if let Err(e) =
            sdmmc_mem_mmc_switch(core, st, EXT_CSD_CMD_SET_NORMAL, EXT_CSD_BUS_WIDTH, value)
        {
            printf(format_args!("{name}: can't switch to DDR\n"));
            return Err(e);
        }
        sdmmc_delay(10000);

        if let Err(e) = core.chip.signal_voltage(SDMMC_SIGNAL_VOLTAGE_180) {
            printf(format_args!("{name}: can't switch signalling voltage\n"));
            return Err(e);
        }

        if let Err(e) = core.chip.bus_clock(speed, timing) {
            printf(format_args!("{name}: can't change bus clock\n"));
            return Err(e);
        }
        sdmmc_delay(10000);
    }

    let i = EXT_CSD_SEC_COUNT as usize;
    let sectors = u32::from_le_bytes([ext_csd[i], ext_csd[i + 1], ext_csd[i + 2], ext_csd[i + 3]]);
    if sectors > (2u32 * 1024 * 1024 * 1024) / 512 {
        let f = st.sf_mut(sf);
        f.flags |= SFF_SDHC;
        f.csd.capacity = sectors as i32;
    }

    if timing == SDMMC_TIMING_MMC_HS200 {
        // execute tuning (HS200)
        if let Err(e) = sdmmc_mem_execute_tuning(core, st, sf) {
            printf(format_args!("{name}: can't execute MMC tuning\n"));
            return Err(e);
        }
    }
    Ok(())
}

/// `sdmmc_mem_send_op_cond`: get or set the card's memory OCR value (SD or MMC); the OCR
/// the card answered.
pub fn sdmmc_mem_send_op_cond(core: &SdmmcCore, st: &mut BusState, ocr: u32) -> Result<u32, Errno> {
    // If we change the OCR value, retry the command until the OCR we receive in response
    // has the "CARD BUSY" bit set, meaning that all cards are ready for identification.
    let mut r = Ok(0);
    for _ in 0..100 {
        let mut cmd = SdmmcCommand::new(0, ocr, SCF_CMD_BCR | SCF_RSP_R3);
        let e = if st.has_flag(SMF_SD_MODE) {
            cmd.opcode = SD_APP_OP_COND;
            sdmmc_app_command(core, st, &mut cmd)
        } else {
            cmd.arg &= !MMC_OCR_ACCESS_MODE_MASK;
            cmd.arg |= MMC_OCR_ACCESS_MODE_SECTOR;
            cmd.opcode = MMC_SEND_OP_COND;
            sdmmc_mmc_command(core, st, &mut cmd)
        };
        e?;
        r = Ok(mmc_r3(&cmd.resp));
        if mmc_r3(&cmd.resp) & MMC_OCR_MEM_READY != 0 || ocr == 0 {
            return r;
        }
        r = Err(Errno::ETIMEDOUT);
        sdmmc_delay(10000);
    }
    r
}

/// `sdmmc_mem_set_blocklen`: set the read block length appropriately for this card,
/// according to the card CSD register value.
pub fn sdmmc_mem_set_blocklen(core: &SdmmcCore, st: &mut BusState, sf: FnId) -> Result<(), Errno> {
    let arg = st.sf(sf).csd.sector_size as u32;
    let mut cmd = SdmmcCommand::new(MMC_SET_BLOCKLEN, arg, SCF_CMD_AC | SCF_RSP_R1);
    sdmmc_mmc_command(core, st, &mut cmd)
}

/// The block address argument of a read or write: the block number on a high capacity
/// card, the byte offset (`blkno << 9`) on the others.
fn sdmmc_mem_blkarg(sf: &Function, blkno: u32) -> u32 {
    if sf.has_flag(SFF_SDHC) {
        blkno
    } else {
        blkno.wrapping_shl(9)
    }
}

/// The CMD13 loop after a transfer: until the card says it is ready for data, for at most
/// `timeout_ms` milliseconds, the transfer's own time-out (bug 415: the C's loop has no
/// bound, "XXX time out"). `ETIMEDOUT` when the card is still busy then; it always asks
/// once.
fn sdmmc_mem_wait_ready(
    core: &SdmmcCore,
    st: &mut BusState,
    rca: u16,
    timeout_ms: u64,
) -> Result<(), Errno> {
    // The uptime from the counter itself: it moves before the clock interrupts run.
    let deadline = nsecuptime().saturating_add(timeout_ms.saturating_mul(1_000_000));
    loop {
        let mut cmd = SdmmcCommand::new(MMC_SEND_STATUS, mmc_arg_rca(rca), SCF_CMD_AC | SCF_RSP_R1);
        sdmmc_mmc_command(core, st, &mut cmd)?;
        if mmc_r1(&cmd.resp) & MMC_R1_READY_FOR_DATA != 0 {
            return Ok(());
        }
        if nsecuptime() >= deadline {
            return Err(Errno::ETIMEDOUT);
        }
    }
}

/// `sdmmc_mem_read_block_subr` (`read`) and `sdmmc_mem_write_block_subr`: one transfer
/// command of `data` at block `blkno` of `sf`, the stop after a multiple-block one when the
/// host wants it, then the ready loop, bounded by the transfer's time-out (`timeout_ms`).
fn sdmmc_mem_rw_block_subr(
    core: &SdmmcCore,
    st: &mut BusState,
    sf: FnId,
    blkno: u32,
    data: CmdData<'_>,
    read: bool,
    timeout_ms: u64,
) -> Result<(), Errno> {
    sdmmc_select_card(core, st, Some(sf))?;

    let f = st.sf(sf);
    let (rca, arg) = (f.rca, sdmmc_mem_blkarg(f, blkno));
    let blklen = usize::try_from(f.csd.sector_size).unwrap_or(0);
    let mut cmd = SdmmcCommand::new(0, arg, 0);
    cmd.data = data;
    cmd.blklen = blklen;
    let multiple = blklen != 0 && cmd.datalen() / blklen > 1;
    if read {
        cmd.opcode = if multiple {
            MMC_READ_BLOCK_MULTIPLE
        } else {
            MMC_READ_BLOCK_SINGLE
        };
        cmd.flags = SCF_CMD_ADTC | SCF_CMD_READ | SCF_RSP_R1;
    } else {
        cmd.opcode = if multiple {
            MMC_WRITE_BLOCK_MULTIPLE
        } else {
            MMC_WRITE_BLOCK_SINGLE
        };
        cmd.flags = SCF_CMD_ADTC | SCF_RSP_R1;
    }
    sdmmc_mmc_command(core, st, &mut cmd)?;

    if st.has_flag(SMF_STOP_AFTER_MULTIPLE) && multiple {
        // The C sends the read's stop with the card's address, the write's without.
        let arg = if read { mmc_arg_rca(rca) } else { 0 };
        let mut cmd = SdmmcCommand::new(MMC_STOP_TRANSMISSION, arg, SCF_CMD_AC | SCF_RSP_R1B);
        sdmmc_mmc_command(core, st, &mut cmd)?;
    }

    sdmmc_mem_wait_ready(core, st, rca, timeout_ms)
}

/// `len` bytes of `xs`'s data from `off` handed to `f` as a slice the host moves by PIO:
/// the data itself when the kernel maps it, else the bus's bounce buffer (copied from the
/// data before a write, into it after a read that succeeded).
fn sdmmc_mem_pio(
    bus: &mut SdmmcBus,
    xs: &mut XsBox,
    off: usize,
    len: usize,
    read: bool,
    f: impl FnOnce(&mut BusState, &mut [u8]) -> Result<(), Errno>,
) -> Result<(), Errno> {
    let SdmmcBus { st, bounce, .. } = bus;
    if let Some(s) = xs.data_slice_mut() {
        let buf = s
            .get_mut(off..off.checked_add(len).ok_or(Errno::EINVAL)?)
            .ok_or(Errno::EINVAL)?;
        return f(st, buf);
    }
    let b = bounce
        .as_mut()
        .and_then(|b| b.get_mut(..len))
        .ok_or(Errno::EINVAL)?;
    if !read {
        xs.data_read(off, b)?;
    }
    f(st, b)?;
    if read {
        xs.data_write(off, b)?;
    }
    Ok(())
}

/// `sdmmc_mem_read_block` (`read`) and `sdmmc_mem_write_block`: `len` bytes of `xs`'s data
/// from block `blkno` of `sf`, with the bus lock held: one block at a time on a
/// `SMC_CAPS_SINGLE_ONLY` host, by PIO on a host without DMA, else through the bus's map;
/// each command's ready loop bounded by `xs.timeout`. The transfer comes back with the
/// result.
fn sdmmc_mem_rw_block(
    core: &SdmmcCore,
    bus: &mut SdmmcBus,
    sf: FnId,
    blkno: u32,
    mut xs: XsBox,
    len: usize,
    read: bool,
) -> (XsBox, Result<(), Errno>) {
    let tmo = u64::try_from(xs.timeout).unwrap_or(0);
    if core.has_caps(SMC_CAPS_SINGLE_ONLY) {
        let ss = usize::try_from(bus.st.sf(sf).csd.sector_size).unwrap_or(0);
        let mut r = Ok(());
        for i in 0..len.checked_div(ss).unwrap_or(0) {
            let blk = blkno.wrapping_add(i as u32);
            r = sdmmc_mem_pio(bus, &mut xs, i * ss, ss, read, |st, buf| {
                sdmmc_mem_rw_block_subr(core, st, sf, blk, CmdData::Pio(buf), read, tmo)
            });
            if r.is_err() {
                break;
            }
        }
        return (xs, r);
    }

    if !core.has_caps(SMC_CAPS_DMA) {
        let r = sdmmc_mem_pio(bus, &mut xs, 0, len, read, |st, buf| {
            sdmmc_mem_rw_block_subr(core, st, sf, blkno, CmdData::Pio(buf), read, tmo)
        });
        return (xs, r);
    }

    // DMA transfer
    let SdmmcBus { st, dmap, .. } = bus;
    let Some(map) = dmap.get_mut().as_mut() else {
        return (xs, Err(Errno::EINVAL));
    };
    let dir = if read { Dir::FromDevice } else { Dir::ToDevice };
    if let Err((xs, e)) = map.load(xs, len, dir) {
        return (xs, Err(e));
    }
    map.sync(if read {
        DmaSync::PREREAD
    } else {
        DmaSync::PREWRITE
    });
    let r = sdmmc_mem_rw_block_subr(
        core,
        st,
        sf,
        blkno,
        CmdData::Dma {
            segs: map.segs(),
            len,
        },
        read,
        tmo,
    );
    if r.is_ok() {
        map.sync(if read {
            DmaSync::POSTREAD
        } else {
            DmaSync::POSTWRITE
        });
    }
    match map.unload() {
        Some(xs) => (xs, r),
        None => crate::assert::kpanic(format_args!("{}: the map lost its transfer", core.name)),
    }
}

/// `sdmmc_mem_read_block`: `len` bytes into `xs` from block `blkno` of `sf`; the bus lock
/// held by the caller (the C's function takes it).
pub fn sdmmc_mem_read_block(
    core: &SdmmcCore,
    bus: &mut SdmmcBus,
    sf: FnId,
    blkno: u32,
    xs: XsBox,
    len: usize,
) -> (XsBox, Result<(), Errno>) {
    sdmmc_mem_rw_block(core, bus, sf, blkno, xs, len, true)
}

/// `sdmmc_mem_write_block`: `len` bytes of `xs` to block `blkno` of `sf`; the bus lock
/// held by the caller.
pub fn sdmmc_mem_write_block(
    core: &SdmmcCore,
    bus: &mut SdmmcBus,
    sf: FnId,
    blkno: u32,
    xs: XsBox,
    len: usize,
) -> (XsBox, Result<(), Errno>) {
    sdmmc_mem_rw_block(core, bus, sf, blkno, xs, len, false)
}

/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;
    use crate::dev::sdmmc::sdmmcreg::SCR_SD_BUS_WIDTHS_4BIT;

    #[test]
    fn the_raw_scr_becomes_a_response() {
        // QEMU's SCR: 0x02b5_8000_0000_0000 big-endian: structure 0, SD spec 2 (bits 59:56),
        // bus widths 0x5 (bits 51:48).
        let raw: [u8; 8] = [0x02, 0xb5, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00];
        let resp = sdmmc_scr_response(&raw);
        assert_eq!(scr_structure(&resp), 0);
        assert_eq!(scr_sd_spec(&resp), 2);
        assert_eq!(scr_sd_bus_widths(&resp), 0x5);
        assert_ne!(scr_sd_bus_widths(&resp) & SCR_SD_BUS_WIDTHS_4BIT, 0);

        let mut f = Function::new(512);
        assert_eq!(sdmmc_mem_decode_scr(&raw, &mut f), Ok(()));
        assert_eq!((f.scr.sd_spec, f.scr.bus_width), (2, 0x5));
        // A structure version but 0 is refused, the fields decoded all the same.
        let raw: [u8; 8] = [0x12, 0xb5, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00];
        assert_eq!(sdmmc_mem_decode_scr(&raw, &mut f), Err(Errno::EINVAL));
        assert_eq!(f.scr.sd_spec, 2);
    }

    #[test]
    fn the_switch_status_is_reversed_for_bitfield() {
        // Byte 13 of the big-endian status (bits 399:392) and byte 12 (407:400): group 1's
        // support bits 415:400 are bytes 12..13.
        let mut be = [0u8; 64];
        be[12] = 0x80;
        be[13] = 0x03; // high-speed and default supported
        let mut st = SdmmcBitfield512::default();
        for (w, b) in st.bits.iter_mut().zip(be.chunks_exact(4)) {
            *w = u32::from_ne_bytes([b[0], b[1], b[2], b[3]]);
        }
        sdmmc_be512_to_bitfield512(&mut st);
        assert_eq!(sfunc_status_group(&st.bits, 1), 0x8003);
    }

    #[test]
    fn switch_arguments() {
        // Check mode, group 1, function 0: every other group "no change".
        assert_eq!(sdmmc_switch_arg(0, 1, 0), 0x00ff_fff0);
        // Switch mode, group 1, function 1 (high speed).
        assert_eq!(sdmmc_switch_arg(1, 1, 1), 0x80ff_fff1);
        assert_eq!(sdmmc_switch_arg(1, 2, 3), 0x80ff_ff3f);
    }

    #[test]
    fn the_timing_tables() {
        assert_eq!(SDMMC_MMC_TIMINGS, [26000, 52000, 0, 0, 52000, 200000]);
        assert_eq!(SWITCH_GROUP0_FUNCTIONS[1].freq, 50000);
        assert_eq!(SWITCH_GROUP0_FUNCTIONS[1].v, SMC_CAPS_SD_HIGHSPEED);
    }

    #[test]
    fn a_block_address_is_a_byte_offset_below_sdhc() {
        let mut f = Function::new(512);
        assert_eq!(sdmmc_mem_blkarg(&f, 3), 3 << 9);
        f.flags |= SFF_SDHC;
        assert_eq!(sdmmc_mem_blkarg(&f, 3), 3);
    }
}
/* </TESTS> */
