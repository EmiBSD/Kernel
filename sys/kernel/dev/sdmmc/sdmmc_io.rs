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
//! Routines for SD I/O cards: the I/O functions' power-up, scan and setup, the drivers of
//! the functions, CMD52 and CMD53 register accesses, and the card interrupt's handlers.
//!
//! Upstream: sys/dev/sdmmc/sdmmc_io.c @ 3ce1f3f79392
//! LZ: sys/dev/sdmmc/sdmmc_io.rs@e8249449d905
//!
//! ## Deviations
//! - The C's 0/1 returns (`sdmmc_io_enable`, `sdmmc_io_init`) are `Result<(), Errno>`, with
//!   `EIO` for the 1; `sdmmc_io_function_ready` and `sdmmc_io_set_highspeed` are a `bool`
//!   and a `Result`.
//! - CMD53 (`sdmmc_io_rw_extended`) moves its data by PIO on every host: the bus's DMA map
//!   loads SCSI transfers only, and no SDIO function driver exists yet to bring a buffer
//!   the map could load (N7.7d section 9: designed with the first SDIO child).
//! - `sdmmc_intr_establish` reads and writes the card's interrupt enable (CMD52) before it
//!   takes the handlers' lock, where the C does both at `splhigh`; the caller holds the bus
//!   lock either way (the C's `rw_assert_wrlock` of `sdmmc_intr_enable`). Its `M_CANFAIL`
//!   allocation is the handler's and the new list's (`None` when either fails).
//! - A function driver's attach runs under the bus lock the caller holds, as the C's
//!   `config_found_sm` does; the bus offers it no access yet (the first SDIO driver
//!   designs one).
//! - Not configured, as in GENERIC: `SDMMC_DEBUG` (`DPRINTF`s; `sdmmc_verbose` is 0).
//!
//! ## Redesign
//! - Every function that asserts `sc_lock` takes `&mut BusState`; a function is a
//!   [`FnId`]. `sdmmc_io_rw_direct` no longer releases the lock when the card cannot be
//!   selected (bug 414: the C's `rw_exit` releases a lock its caller holds and releases
//!   again): the borrow makes that impossible.
//! - The interrupt handlers are a list replaced whole ([`IntrList`]) under a mutex at
//!   `IPL_HIGH` (`splhigh`): `sdmmc_intr_task` takes a counted handle of the list and runs
//!   each handler with no lock held, so a handler disestablished meanwhile (its own, or
//!   another's) is never freed under the walk (bug 421: the C follows the freed handler's
//!   link). A handler is a function and its counted argument ([`IntrHandler`]), its cookie
//!   an [`IntrId`]. Cost against the C: establish and disestablish copy the list, O(n)
//!   where the C links or unlinks one element, n at most the card's seven functions; the
//!   walk takes the mutex once where the C raises and lowers the level twice per handler.
//! - `sdmmc_submatch` goes: the `scsibus` the C skips cannot take an SDIO function's
//!   arguments (`Sdmmc`'s), so its probe answers 0.
//! - `sdmmc_print` is [`sdmmc_print`] over function 0's CIS and the function's number.

use alloc::vec::Vec;
use core::sync::atomic::{AtomicI32, Ordering};

use hal::mem::malloc::{M_WAITOK, MArc};
use hal::mem::pool::AnyArc;
use hal::sync::sleep::tsleep_nsec;
use sysdefs::base::errno::Errno;

use crate::assert::{kassert, kpanic};
use crate::base::prf::{Str, printf};
use crate::dev::autoconf::{config_detach, config_found};
use crate::dev::device::{Aux, DETACH_FORCE, DevRef, M_DEVBUF, QUIET, UNCONF};
use crate::dev::sdmmc::sdmmc::{
    sdmmc_add_task, sdmmc_delay, sdmmc_function_alloc, sdmmc_mmc_command, sdmmc_select_card,
    sdmmc_set_bus_power, sdmmc_set_relative_addr,
};
use crate::dev::sdmmc::sdmmc_cis::{sdmmc_check_cis_quirks, sdmmc_print_cis, sdmmc_read_cis};
use crate::dev::sdmmc::sdmmc_ioreg::{
    CCCR_BUS_WIDTH_1, CCCR_BUS_WIDTH_4, CCCR_BUS_WIDTH_MASK, CCCR_CTL_RES, CCCR_SPEED_EHS,
    CCCR_SPEED_MASK, CCCR_SPEED_SHS, SD_ARG_CMD52_DATA_MASK, SD_ARG_CMD52_DATA_SHIFT,
    SD_ARG_CMD52_EXCHANGE, SD_ARG_CMD52_FUNC_MASK, SD_ARG_CMD52_FUNC_SHIFT, SD_ARG_CMD52_READ,
    SD_ARG_CMD52_REG_MASK, SD_ARG_CMD52_REG_SHIFT, SD_ARG_CMD52_WRITE, SD_ARG_CMD53_BLOCK_MODE,
    SD_ARG_CMD53_FUNC_MASK, SD_ARG_CMD53_FUNC_SHIFT, SD_ARG_CMD53_INCREMENT,
    SD_ARG_CMD53_LENGTH_MASK, SD_ARG_CMD53_LENGTH_MAX, SD_ARG_CMD53_LENGTH_SHIFT,
    SD_ARG_CMD53_READ, SD_ARG_CMD53_REG_MASK, SD_ARG_CMD53_REG_SHIFT, SD_ARG_CMD53_WRITE,
    SD_IO_CCCR_BUS_WIDTH, SD_IO_CCCR_CTL, SD_IO_CCCR_FN_ENABLE, SD_IO_CCCR_FN_READY,
    SD_IO_CCCR_INT_ENABLE, SD_IO_CCCR_SPEED, SD_IO_FBR_BLOCKLEN, SD_IO_OCR_MASK,
    SD_IO_OCR_MEM_PRESENT, SD_IO_OCR_MEM_READY, SD_IO_RW_DIRECT, SD_IO_RW_EXTENDED,
    SD_IO_SEND_OP_COND, mmc_r4, sd_io_fbr_base, sd_io_ocr_num_functions, sd_r5_data,
};
use crate::dev::sdmmc::sdmmcchip::{
    SDMMC_SDCLK_25MHZ, SDMMC_SDCLK_50MHZ, SDMMC_TIMING_HIGHSPEED, SDMMC_TIMING_LEGACY,
};
use crate::dev::sdmmc::sdmmcvar::{
    BusState, CmdData, FnId, SCF_CMD_AC, SCF_CMD_BCR, SCF_CMD_READ, SCF_RSP_R4, SCF_RSP_R5,
    SDMMC_PRODUCT_INVALID, SDMMC_VENDOR_INVALID, SFF_ERROR, SMC_CAPS_4BIT_MODE,
    SMC_CAPS_SD_HIGHSPEED, SMF_IO_MODE, SMF_MEM_MODE, SMF_SD_MODE, SdmmcAttachArgs, SdmmcCis,
    SdmmcCommand, SdmmcCore, Task,
};

/// `sdmmc_verbose`: 0, as without `SDMMC_DEBUG`; 1 prints each function's CIS at init.
pub static SDMMC_VERBOSE: AtomicI32 = AtomicI32::new(0);

/// `PPAUSE`, the priority of `sdmmc_io_function_enable`'s pause.
pub(crate) const PPAUSE: i32 = 40;

/// The wait channel of that pause (the C's `nowake`): nothing wakes it.
static NOWAKE: u8 = 0;

/// `struct sdmmc_intr_handler`: an SDIO function's interrupt handler.
pub struct IntrHandler {
    /// `ih_name`.
    pub name: &'static str,
    /// `ih_fun`.
    fun: fn(&AnyArc) -> i32,
    /// `ih_arg`, counted.
    arg: AnyArc,
}

/// `sc_intrq`: the handlers, in the order they were established; replaced whole by each
/// establish and disestablish, so a walk keeps the list it started with.
pub struct IntrList(Vec<MArc<IntrHandler>>);

/// The cookie of an established handler (`sdmmc_intr_establish`'s `void *`).
pub struct IntrId(MArc<IntrHandler>);

/// `sdmmc_io_enable`: initialize SD I/O card functions (before memory cards). The host
/// system and controller must support card interrupts in order to use I/O functions.
pub fn sdmmc_io_enable(core: &SdmmcCore, st: &mut BusState) -> Result<(), Errno> {
    // Set host mode to SD "combo" card.
    st.flags |= SMF_SD_MODE | SMF_IO_MODE | SMF_MEM_MODE;

    // Reset I/O functions.
    sdmmc_io_reset(core, st);

    // Read the I/O OCR value, determine the number of I/O functions and whether memory is
    // also present (a "combo card") by issuing CMD5. SD memory-only and MMC cards do not
    // respond to CMD5.
    let Ok(mut card_ocr) = sdmmc_io_send_op_cond(core, st, 0) else {
        // No SDIO card; switch to SD memory-only mode.
        st.flags &= !SMF_IO_MODE;
        return Ok(());
    };

    // Parse the additional bits in the I/O OCR value.
    if card_ocr & SD_IO_OCR_MEM_PRESENT == 0 {
        // SDIO card without memory (not a "combo card").
        st.flags &= !SMF_MEM_MODE;
    }
    st.function_count = sd_io_ocr_num_functions(card_ocr);
    if st.function_count == 0 {
        // Useless SDIO card without any I/O functions.
        st.flags &= !SMF_IO_MODE;
        return Ok(());
    }
    card_ocr &= SD_IO_OCR_MASK;

    // Set the lowest voltage supported by the card and host.
    let host_ocr = core.chip.host_ocr();
    if sdmmc_set_bus_power(core, st, host_ocr, card_ocr).is_err() {
        printf(format_args!(
            "{}: can't supply voltage requested by card\n",
            core.name
        ));
        return Err(Errno::EIO);
    }

    // Send the new OCR value until all cards are ready.
    if sdmmc_io_send_op_cond(core, st, host_ocr).is_err() {
        printf(format_args!("{}: can't send I/O OCR\n", core.name));
        return Err(Errno::EIO);
    }
    Ok(())
}

/// `sdmmc_io_scan`: function records for the SD card's I/O functions (function 0 first).
pub fn sdmmc_io_scan(core: &SdmmcCore, st: &mut BusState) {
    let mut sf0 = sdmmc_function_alloc(core);
    sf0.number = 0;
    if sdmmc_set_relative_addr(core, st, &mut sf0).is_err() {
        printf(format_args!("{}: can't set I/O RCA\n", core.name));
        return;
    }
    let rca = sf0.rca;
    let id0 = st.insert(sf0);
    st.fn0 = Some(id0);

    // Verify that the RCA has been set by selecting the card.
    if sdmmc_select_card(core, st, Some(id0)).is_err() {
        printf(format_args!(
            "{}: can't select I/O RCA {}\n",
            core.name, rca
        ));
        st.sf_mut(id0).flags |= SFF_ERROR;
        return;
    }

    for i in 1..=st.function_count {
        let mut sf = sdmmc_function_alloc(core);
        sf.number = i;
        sf.rca = rca;
        st.insert(sf);
    }
}

/// `sdmmc_io_init`: initialize an SDIO card function: its CIS, and for function 0 the
/// bus's speed and width.
pub fn sdmmc_io_init(core: &SdmmcCore, st: &mut BusState, sf: FnId) -> Result<(), Errno> {
    if sdmmc_read_cis(core, st, sf).is_err() {
        printf(format_args!("{}: can't read CIS\n", core.name));
        st.sf_mut(sf).flags |= SFF_ERROR;
        return Err(Errno::EIO);
    }

    sdmmc_check_cis_quirks(st.sf_mut(sf));

    if SDMMC_VERBOSE.load(Ordering::Relaxed) != 0 {
        let f = st.sf(sf);
        sdmmc_print_cis(core.name, &f.cis, f.number);
    }

    if st.sf(sf).number == 0 {
        if core.has_caps(SMC_CAPS_SD_HIGHSPEED)
            && sdmmc_io_set_highspeed(core, st, sf, true).is_ok()
        {
            let _ = core
                .chip
                .bus_clock(SDMMC_SDCLK_50MHZ, SDMMC_TIMING_HIGHSPEED);
            if core.has_caps(SMC_CAPS_4BIT_MODE) {
                sdmmc_io_set_bus_width(core, st, sf, 4);
                let _ = core.chip.bus_width(4);
            }
        } else {
            let _ = core.chip.bus_clock(SDMMC_SDCLK_25MHZ, SDMMC_TIMING_LEGACY);
        }
    }
    Ok(())
}

/// The bus's function 0, which the C reads through `sc->sc_fn0` (a NULL deref when there
/// is none, which no SDIO card's path reaches).
fn sdmmc_fn0(st: &BusState) -> FnId {
    match st.fn0 {
        Some(f) => f,
        None => kpanic(format_args!("sdmmc: no function 0")),
    }
}

/// `sdmmc_io_function_ready`: whether the function is ready to operate.
pub fn sdmmc_io_function_ready(core: &SdmmcCore, st: &mut BusState, sf: FnId) -> bool {
    let number = st.sf(sf).number;
    if number == 0 {
        return true; // FN0 is always ready
    }
    let fn0 = sdmmc_fn0(st);
    let rv = sdmmc_io_read_1(core, st, fn0, SD_IO_CCCR_FN_READY);
    (i32::from(rv) & (1 << number)) != 0
}

/// `sdmmc_io_function_enable`: enable the I/O function; `ETIMEDOUT` when it does not
/// become ready within five pauses of a second.
pub fn sdmmc_io_function_enable(
    core: &SdmmcCore,
    st: &mut BusState,
    sf: FnId,
) -> Result<(), Errno> {
    let number = st.sf(sf).number;
    if number == 0 {
        return Ok(()); // FN0 is always enabled
    }
    let fn0 = sdmmc_fn0(st);
    let mut rv = sdmmc_io_read_1(core, st, fn0, SD_IO_CCCR_FN_ENABLE);
    rv |= 1u8.wrapping_shl(number as u32);
    sdmmc_io_write_1(core, st, fn0, SD_IO_CCCR_FN_ENABLE, rv);

    sdmmc_io_wait_ready(
        || sdmmc_io_function_ready(core, st, sf),
        || {
            let _ = tsleep_nsec(&raw const NOWAKE, PPAUSE, "pause", 1_000_000_000);
        },
    )
}

/// The C's `while (!ready && retry-- > 0) pause; return retry >= 0 ? 0 : ETIMEDOUT;` with
/// `retry = 5`: at most six readiness tests and five pauses, `ETIMEDOUT` when the sixth
/// test fails.
fn sdmmc_io_wait_ready(
    mut ready: impl FnMut() -> bool,
    mut pause: impl FnMut(),
) -> Result<(), Errno> {
    let mut retry: i32 = 5;
    loop {
        if ready() {
            break;
        }
        let left = retry;
        retry -= 1;
        if left <= 0 {
            break;
        }
        pause();
    }
    if retry >= 0 {
        Ok(())
    } else {
        Err(Errno::ETIMEDOUT)
    }
}

/// `sdmmc_io_function_disable`: disable the I/O function.
pub fn sdmmc_io_function_disable(core: &SdmmcCore, st: &mut BusState, sf: FnId) {
    let number = st.sf(sf).number;
    if number == 0 {
        return; // FN0 is always enabled
    }
    let fn0 = sdmmc_fn0(st);
    let mut rv = sdmmc_io_read_1(core, st, fn0, SD_IO_CCCR_FN_ENABLE);
    rv &= !1u8.wrapping_shl(number as u32);
    sdmmc_io_write_1(core, st, fn0, SD_IO_CCCR_FN_ENABLE, rv);
}

/// `sdmmc_io_attach`: a driver for each I/O function but 0.
pub fn sdmmc_io_attach(core: &MArc<SdmmcCore>, dev: &DevRef, st: &mut BusState) {
    let cis0 = st.fn0.map(|f| st.sf(f).cis).unwrap_or_default();
    for sf in st.ids() {
        let number = st.sf(sf).number;
        if number < 1 {
            continue;
        }
        let saa = SdmmcAttachArgs {
            core: core.clone(),
            sf,
            number,
        };
        let print = |_aux: &Aux<'_>, pnp: Option<&[u8]>| sdmmc_print(&cis0, number, pnp);
        st.sf_mut(sf).child = config_found(dev, &Aux::Typed(&saa), Some(&print));
    }
}

/// `sdmmc_print`: an I/O function as autoconf names it: function 0's CIS strings and ids
/// with the parent when no driver took it (`pnp`), else its number and three strings.
pub fn sdmmc_print(cis: &SdmmcCis, number: i32, pnp: Option<&[u8]>) -> i32 {
    if let Some(pnp) = pnp {
        if number == 0 {
            return QUIET;
        }
        let mut i = 0;
        while i < 4 {
            let Some(s) = cis.info(i) else {
                break;
            };
            printf(format_args!(
                "{}{}",
                if i != 0 { ", " } else { "\"" },
                Str(s)
            ));
            i += 1;
        }
        if i != 0 {
            printf(format_args!("\""));
        }
        if cis.manufacturer != SDMMC_VENDOR_INVALID || cis.product != SDMMC_PRODUCT_INVALID {
            printf(format_args!("{}", if i != 0 { " " } else { "" }));
            if cis.manufacturer != SDMMC_VENDOR_INVALID {
                printf(format_args!(
                    "manufacturer 0x{:04x}{}",
                    cis.manufacturer,
                    if cis.product == SDMMC_PRODUCT_INVALID {
                        ""
                    } else {
                        ", "
                    }
                ));
            }
            if cis.product != SDMMC_PRODUCT_INVALID {
                printf(format_args!("product 0x{:04x}", cis.product));
            }
        }
        printf(format_args!(" at {}", Str(pnp)));
    }
    printf(format_args!(" function {number}"));
    if pnp.is_none() {
        let mut i = 0;
        while i < 3 {
            let Some(s) = cis.info(i) else {
                break;
            };
            printf(format_args!(
                "{}{}",
                if i != 0 { ", " } else { " \"" },
                Str(s)
            ));
            i += 1;
        }
        if i != 0 {
            printf(format_args!("\""));
        }
    }
    UNCONF
}

/// `sdmmc_io_detach`: the functions' drivers detached.
pub fn sdmmc_io_detach(core: &SdmmcCore, st: &mut BusState) {
    for f in &mut st.fns {
        if let Some(child) = f.child.take() {
            let _ = config_detach(child, DETACH_FORCE);
        }
    }
    kassert!(core.intrq.lock().is_none());
}

/// The CMD52 argument: `arg` (read, write, exchange) with the function, register and data
/// fields.
pub const fn sdmmc_io_cmd52_arg(number: i32, reg: i32, data: u8, arg: u32) -> u32 {
    let mut arg = arg;
    arg |= (number as u32 & SD_ARG_CMD52_FUNC_MASK) << SD_ARG_CMD52_FUNC_SHIFT;
    arg |= (reg as u32 & SD_ARG_CMD52_REG_MASK) << SD_ARG_CMD52_REG_SHIFT;
    arg |= (data as u32 & SD_ARG_CMD52_DATA_MASK) << SD_ARG_CMD52_DATA_SHIFT;
    arg
}

/// The CMD53 argument: `arg` with the function, register and length fields.
pub const fn sdmmc_io_cmd53_arg(number: i32, reg: i32, len: i32, arg: u32) -> u32 {
    let mut arg = arg;
    arg |= (number as u32 & SD_ARG_CMD53_FUNC_MASK) << SD_ARG_CMD53_FUNC_SHIFT;
    arg |= (reg as u32 & SD_ARG_CMD53_REG_MASK) << SD_ARG_CMD53_REG_SHIFT;
    arg |= (len as u32 & SD_ARG_CMD53_LENGTH_MASK) << SD_ARG_CMD53_LENGTH_SHIFT;
    arg
}

/// `sdmmc_io_rw_direct`: CMD52 to register `reg` of `sf` (`None`: function 0 with no card
/// selected), `*data` sent and replaced by the card's answer. The card is selected first;
/// a failure to select returns with the caller's lock still held (bug 414).
pub fn sdmmc_io_rw_direct(
    core: &SdmmcCore,
    st: &mut BusState,
    sf: Option<FnId>,
    reg: i32,
    data: &mut u8,
    arg: u32,
) -> Result<(), Errno> {
    // Make sure the card is selected.
    sdmmc_select_card(core, st, sf)?;

    let number = sf.map_or(0, |f| st.sf(f).number);
    let arg = sdmmc_io_cmd52_arg(number, reg, *data, arg);
    let mut cmd = SdmmcCommand::new(SD_IO_RW_DIRECT, arg, SCF_CMD_AC | SCF_RSP_R5);
    let r = sdmmc_mmc_command(core, st, &mut cmd);
    *data = sd_r5_data(&cmd.resp);
    r
}

/// `sdmmc_io_rw_extended_subr`: CMD53. Useful values of `arg` to pass in are either
/// `SD_ARG_CMD53_READ` or `SD_ARG_CMD53_WRITE`. `SD_ARG_CMD53_INCREMENT` may be ORed into
/// `arg` to access successive register locations instead of accessing the same register
/// many times. `SD_ARG_CMD53_BLOCK_MODE` may be ORed into `arg` to indicate that the length
/// is a number of blocks. `data` holds the transfer (`len` bytes, or `len` blocks of the
/// function's block length); `EINVAL` when it is shorter.
pub fn sdmmc_io_rw_extended_subr(
    core: &SdmmcCore,
    st: &mut BusState,
    sf: FnId,
    reg: i32,
    data: &mut [u8],
    len: i32,
    arg: u32,
) -> Result<(), Errno> {
    let f = st.sf(sf);
    let blklen = f.cur_blklen as usize;
    let ulen = usize::try_from(len).map_err(|_| Errno::EINVAL)?;
    let (datalen, cblklen) = if arg & SD_ARG_CMD53_BLOCK_MODE != 0 {
        (ulen.checked_mul(blklen).ok_or(Errno::EINVAL)?, blklen)
    } else {
        (ulen, ulen.min(blklen))
    };
    let arg = sdmmc_io_cmd53_arg(f.number, reg, len, arg);
    let mut flags = SCF_CMD_AC | SCF_RSP_R5;
    if arg & SD_ARG_CMD53_WRITE == 0 {
        flags |= SCF_CMD_READ;
    }
    let buf = data.get_mut(..datalen).ok_or(Errno::EINVAL)?;
    let mut cmd =
        SdmmcCommand::new(SD_IO_RW_EXTENDED, arg, flags).with_data(CmdData::Pio(buf), cblklen);
    sdmmc_mmc_command(core, st, &mut cmd)
}

/// `sdmmc_io_rw_extended`: CMD53 of `data` (by PIO: the module's deviations).
pub fn sdmmc_io_rw_extended(
    core: &SdmmcCore,
    st: &mut BusState,
    sf: FnId,
    reg: i32,
    data: &mut [u8],
    len: i32,
    arg: u32,
) -> Result<(), Errno> {
    sdmmc_io_rw_extended_subr(core, st, sf, reg, data, len, arg)
}

/// `sdmmc_io_read_1`.
pub fn sdmmc_io_read_1(core: &SdmmcCore, st: &mut BusState, sf: FnId, reg: i32) -> u8 {
    let mut data = 0u8;
    let _ = sdmmc_io_rw_direct(core, st, Some(sf), reg, &mut data, SD_ARG_CMD52_READ);
    data
}

/// `sdmmc_io_write_1`.
pub fn sdmmc_io_write_1(core: &SdmmcCore, st: &mut BusState, sf: FnId, reg: i32, data: u8) {
    let mut data = data;
    let _ = sdmmc_io_rw_direct(core, st, Some(sf), reg, &mut data, SD_ARG_CMD52_WRITE);
}

/// `sdmmc_io_read_2`.
pub fn sdmmc_io_read_2(core: &SdmmcCore, st: &mut BusState, sf: FnId, reg: i32) -> u16 {
    let mut data = [0u8; 2];
    let _ = sdmmc_io_rw_extended_subr(
        core,
        st,
        sf,
        reg,
        &mut data,
        2,
        SD_ARG_CMD53_READ | SD_ARG_CMD53_INCREMENT,
    );
    u16::from_ne_bytes(data)
}

/// `sdmmc_io_write_2`.
pub fn sdmmc_io_write_2(core: &SdmmcCore, st: &mut BusState, sf: FnId, reg: i32, data: u16) {
    let mut data = data.to_ne_bytes();
    let _ = sdmmc_io_rw_extended_subr(
        core,
        st,
        sf,
        reg,
        &mut data,
        2,
        SD_ARG_CMD53_WRITE | SD_ARG_CMD53_INCREMENT,
    );
}

/// `sdmmc_io_read_4`.
pub fn sdmmc_io_read_4(core: &SdmmcCore, st: &mut BusState, sf: FnId, reg: i32) -> u32 {
    let mut data = [0u8; 4];
    let _ = sdmmc_io_rw_extended_subr(
        core,
        st,
        sf,
        reg,
        &mut data,
        4,
        SD_ARG_CMD53_READ | SD_ARG_CMD53_INCREMENT,
    );
    u32::from_ne_bytes(data)
}

/// `sdmmc_io_write_4`.
pub fn sdmmc_io_write_4(core: &SdmmcCore, st: &mut BusState, sf: FnId, reg: i32, data: u32) {
    let mut data = data.to_ne_bytes();
    let _ = sdmmc_io_rw_extended_subr(
        core,
        st,
        sf,
        reg,
        &mut data,
        4,
        SD_ARG_CMD53_WRITE | SD_ARG_CMD53_INCREMENT,
    );
}

/// The block loop of the `*_multi_1` and `*_region_1` accesses: whole blocks first (at
/// most `SD_ARG_CMD53_LENGTH_MAX` per command), then the rest in byte mode; `increment`
/// advances the register with the data.
fn sdmmc_io_rw_blocks(
    core: &SdmmcCore,
    st: &mut BusState,
    sf: FnId,
    reg: i32,
    data: &mut [u8],
    dir: u32,
    increment: bool,
) -> Result<(), Errno> {
    let blklen = st.sf(sf).cur_blklen as usize;
    let inc = if increment { SD_ARG_CMD53_INCREMENT } else { 0 };
    let mut reg = reg;
    let mut off = 0usize;
    let mut left = data.len();

    while blklen != 0 && left >= blklen {
        let blocks = (left / blklen).min(SD_ARG_CMD53_LENGTH_MAX as usize);
        let n = blocks * blklen;
        sdmmc_io_rw_extended(
            core,
            st,
            sf,
            reg,
            &mut data[off..off + n],
            blocks as i32,
            dir | inc | SD_ARG_CMD53_BLOCK_MODE,
        )?;
        if increment {
            reg += n as i32;
        }
        off += n;
        left -= n;
    }

    if left != 0 {
        sdmmc_io_rw_extended(core, st, sf, reg, &mut data[off..], left as i32, dir | inc)
    } else {
        Ok(())
    }
}

/// `sdmmc_io_read_multi_1`: `data.len()` bytes read from one register.
pub fn sdmmc_io_read_multi_1(
    core: &SdmmcCore,
    st: &mut BusState,
    sf: FnId,
    reg: i32,
    data: &mut [u8],
) -> Result<(), Errno> {
    sdmmc_io_rw_blocks(core, st, sf, reg, data, SD_ARG_CMD53_READ, false)
}

/// `sdmmc_io_write_multi_1`: `data` written to one register.
pub fn sdmmc_io_write_multi_1(
    core: &SdmmcCore,
    st: &mut BusState,
    sf: FnId,
    reg: i32,
    data: &mut [u8],
) -> Result<(), Errno> {
    sdmmc_io_rw_blocks(core, st, sf, reg, data, SD_ARG_CMD53_WRITE, false)
}

/// `sdmmc_io_read_region_1`: `data.len()` bytes read from successive registers.
pub fn sdmmc_io_read_region_1(
    core: &SdmmcCore,
    st: &mut BusState,
    sf: FnId,
    reg: i32,
    data: &mut [u8],
) -> Result<(), Errno> {
    sdmmc_io_rw_blocks(core, st, sf, reg, data, SD_ARG_CMD53_READ, true)
}

/// `sdmmc_io_write_region_1`: `data` written to successive registers.
pub fn sdmmc_io_write_region_1(
    core: &SdmmcCore,
    st: &mut BusState,
    sf: FnId,
    reg: i32,
    data: &mut [u8],
) -> Result<(), Errno> {
    sdmmc_io_rw_blocks(core, st, sf, reg, data, SD_ARG_CMD53_WRITE, true)
}

/// `sdmmc_io_xchg`: CMD52 write with exchange: `*data` sent, the register's old value back.
pub fn sdmmc_io_xchg(
    core: &SdmmcCore,
    st: &mut BusState,
    sf: FnId,
    reg: i32,
    data: &mut u8,
) -> Result<(), Errno> {
    sdmmc_io_rw_direct(
        core,
        st,
        Some(sf),
        reg,
        data,
        SD_ARG_CMD52_WRITE | SD_ARG_CMD52_EXCHANGE,
    )
}

/// `sdmmc_io_reset`: reset the I/O functions of the card.
pub fn sdmmc_io_reset(core: &SdmmcCore, st: &mut BusState) {
    let mut data = CCCR_CTL_RES;
    if sdmmc_io_rw_direct(
        core,
        st,
        None,
        SD_IO_CCCR_CTL,
        &mut data,
        SD_ARG_CMD52_WRITE,
    )
    .is_ok()
    {
        sdmmc_delay(100_000);
    }
}

/// `sdmmc_io_send_op_cond`: get or set the card's I/O OCR value (SDIO); the OCR answered.
pub fn sdmmc_io_send_op_cond(core: &SdmmcCore, st: &mut BusState, ocr: u32) -> Result<u32, Errno> {
    // If we change the OCR value, retry the command until the OCR we receive in response
    // has the "CARD BUSY" bit set, meaning that all cards are ready for identification.
    let mut r = Ok(0);
    for _ in 0..100 {
        let mut cmd = SdmmcCommand::new(SD_IO_SEND_OP_COND, ocr, SCF_CMD_BCR | SCF_RSP_R4);
        sdmmc_mmc_command(core, st, &mut cmd)?;
        r = Ok(mmc_r4(&cmd.resp));
        if mmc_r4(&cmd.resp) & SD_IO_OCR_MEM_READY != 0 || ocr == 0 {
            return r;
        }
        r = Err(Errno::ETIMEDOUT);
        sdmmc_delay(10000);
    }
    r
}

/// `sdmmc_intr_enable`: the card's interrupt enable bit of `sf` set.
pub fn sdmmc_intr_enable(core: &SdmmcCore, st: &mut BusState, sf: FnId) {
    let fn0 = sdmmc_fn0(st);
    let number = st.sf(sf).number;
    let mut imask = sdmmc_io_read_1(core, st, fn0, SD_IO_CCCR_INT_ENABLE);
    imask |= 1u8.wrapping_shl(number as u32);
    sdmmc_io_write_1(core, st, fn0, SD_IO_CCCR_INT_ENABLE, imask);
}

/// `sdmmc_intr_disable`: the card's interrupt enable bit of `sf` cleared.
pub fn sdmmc_intr_disable(core: &SdmmcCore, st: &mut BusState, sf: FnId) {
    let fn0 = sdmmc_fn0(st);
    let number = st.sf(sf).number;
    let mut imask = sdmmc_io_read_1(core, st, fn0, SD_IO_CCCR_INT_ENABLE);
    imask &= !1u8.wrapping_shl(number as u32);
    sdmmc_io_write_1(core, st, fn0, SD_IO_CCCR_INT_ENABLE, imask);
}

/// `sdmmc_intr_establish`: a handler for the SDIO card interrupt. Because the interrupt may
/// be shared with different SDIO functions, multiple handlers can be established. `None`
/// on a host without card interrupts, or when no memory is left.
pub fn sdmmc_intr_establish(
    core: &SdmmcCore,
    st: &mut BusState,
    fun: fn(&AnyArc) -> i32,
    arg: AnyArc,
    name: &'static str,
) -> Option<IntrId> {
    if !core.chip.has_card_intr() {
        return None;
    }
    let ih = MArc::new(M_DEVBUF, M_WAITOK, IntrHandler { name, fun, arg })?;

    let cur = core.intrq.lock().clone();
    let mut v = Vec::new();
    if let Some(l) = &cur {
        v.try_reserve(l.0.len() + 1).ok()?;
        v.extend(l.0.iter().cloned());
    }
    let first = v.is_empty();
    v.try_reserve(1).ok()?;
    v.push(ih.clone());
    let list = MArc::new(M_DEVBUF, M_WAITOK, IntrList(v))?;

    if first {
        let fn0 = sdmmc_fn0(st);
        sdmmc_intr_enable(core, st, fn0);
        core.chip.card_intr_mask(true);
    }
    let old = core.intrq.lock().replace(list);
    drop(old);
    Some(IntrId(ih))
}

/// `sdmmc_intr_disestablish`: the handler `id` removed; the last one masks the card
/// interrupt.
#[allow(
    clippy::needless_pass_by_value,
    reason = "the handle is the caller's no more: disestablishing consumes it, as the C frees ih"
)]
pub fn sdmmc_intr_disestablish(core: &SdmmcCore, st: &mut BusState, id: IntrId) {
    let IntrId(ih) = id;
    if !core.chip.has_card_intr() {
        return;
    }
    let cur = core.intrq.lock().clone();
    let mut v = Vec::new();
    if let Some(l) = &cur {
        if v.try_reserve(l.0.len()).is_err() {
            kpanic(format_args!("{}: no memory for the handlers", core.name));
        }
        v.extend(l.0.iter().filter(|h| !MArc::ptr_eq(h, &ih)).cloned());
    }
    let list = if v.is_empty() {
        None
    } else {
        match MArc::new(M_DEVBUF, M_WAITOK, IntrList(v)) {
            Some(l) => Some(l),
            None => kpanic(format_args!("{}: no memory for the handlers", core.name)),
        }
    };
    let last = list.is_none();
    let old = core::mem::replace(&mut *core.intrq.lock(), list);
    drop(old);
    if last {
        core.chip.card_intr_mask(false);
        let fn0 = sdmmc_fn0(st);
        sdmmc_intr_disable(core, st, fn0);
    }
}

/// `sdmmc_card_intr`: what the host controller calls from its own interrupt handler for an
/// SDIO interrupt from the card: the handlers' task queued.
pub fn sdmmc_card_intr(core: &SdmmcCore) {
    if !core.chip.has_card_intr() {
        return;
    }
    sdmmc_add_task(core, Task::Intr);
}

/// `sdmmc_intr_task`: the established handlers called, each with no lock held, over the
/// list as it was when the task began; then the host acknowledges the interrupt.
pub fn sdmmc_intr_task(core: &SdmmcCore) {
    let list = core.intrq.lock().clone();
    if let Some(list) = list {
        for ih in &list.0 {
            // XXX examine return value and do evcount stuff
            let _ = (ih.fun)(&ih.arg);
        }
    }
    core.chip.card_intr_ack();
}

/// `sdmmc_io_set_blocklen`: the function's block length (0: the host's, at most 512); a
/// length past the host's is ignored.
pub fn sdmmc_io_set_blocklen(core: &SdmmcCore, st: &mut BusState, sf: FnId, blklen: u32) {
    let max = u32::try_from(core.chip.host_maxblklen()).unwrap_or(u32::MAX);
    if blklen > max {
        return;
    }
    let blklen = if blklen == 0 { 512.min(max) } else { blklen };
    let fn0 = sdmmc_fn0(st);
    let base = sd_io_fbr_base(st.sf(sf).number) + SD_IO_FBR_BLOCKLEN;
    sdmmc_io_write_1(core, st, fn0, base, (blklen & 0xff) as u8);
    sdmmc_io_write_1(core, st, fn0, base + 1, ((blklen >> 8) & 0xff) as u8);
    st.sf_mut(sf).cur_blklen = blklen;
}

/// `sdmmc_io_set_bus_width`: the card's bus width (4 bits, or 1).
pub fn sdmmc_io_set_bus_width(core: &SdmmcCore, st: &mut BusState, sf: FnId, width: i32) {
    let mut rv = sdmmc_io_read_1(core, st, sf, SD_IO_CCCR_BUS_WIDTH);
    rv &= !CCCR_BUS_WIDTH_MASK;
    rv |= if width == 4 {
        CCCR_BUS_WIDTH_4
    } else {
        CCCR_BUS_WIDTH_1
    };
    sdmmc_io_write_1(core, st, sf, SD_IO_CCCR_BUS_WIDTH, rv);
}

/// `sdmmc_io_set_highspeed`: the card's high speed enabled (or disabled); `EIO` (the C's 1)
/// when the card does not support it.
pub fn sdmmc_io_set_highspeed(
    core: &SdmmcCore,
    st: &mut BusState,
    sf: FnId,
    enable: bool,
) -> Result<(), Errno> {
    let mut rv = sdmmc_io_read_1(core, st, sf, SD_IO_CCCR_SPEED);
    if enable && rv & CCCR_SPEED_SHS == 0 {
        return Err(Errno::EIO);
    }
    rv &= !CCCR_SPEED_MASK;
    if enable {
        rv |= CCCR_SPEED_EHS;
    }
    sdmmc_io_write_1(core, st, sf, SD_IO_CCCR_SPEED, rv);
    Ok(())
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;
    use crate::dev::sdmmc::sdmmcvar::Cis1Info;
    use crate::testutil;

    #[test]
    fn a_function_gets_six_readiness_tests_and_five_pauses() {
        // The review's S2: the C's `retry-- > 0` (sdmmc_io.c:253-255).
        for ready_at in 1..=8u32 {
            let (mut tests, mut pauses) = (0u32, 0u32);
            let r = sdmmc_io_wait_ready(
                || {
                    tests += 1;
                    tests >= ready_at
                },
                || pauses += 1,
            );
            if ready_at <= 6 {
                assert_eq!(r, Ok(()), "ready at test {ready_at}");
                assert_eq!((tests, pauses), (ready_at, ready_at - 1));
            } else {
                assert_eq!(r, Err(Errno::ETIMEDOUT), "ready at test {ready_at}");
                assert_eq!((tests, pauses), (6, 5));
            }
        }
    }

    #[test]
    fn cmd52_and_cmd53_arguments() {
        // Write 0x08 to CCCR 0x06 of function 0 (sdmmc_io_reset).
        assert_eq!(
            sdmmc_io_cmd52_arg(0, SD_IO_CCCR_CTL, CCCR_CTL_RES, SD_ARG_CMD52_WRITE),
            0x8000_0c08
        );
        // Read register 0x1ffff of function 7: the fields are masked.
        assert_eq!(
            sdmmc_io_cmd52_arg(7, 0x3ffff, 0, SD_ARG_CMD52_READ),
            0x7000_0000 | (0x1ffff << 9)
        );
        // A 4-byte incrementing read of register 0x10 of function 1.
        assert_eq!(
            sdmmc_io_cmd53_arg(1, 0x10, 4, SD_ARG_CMD53_READ | SD_ARG_CMD53_INCREMENT),
            0x1400_2004
        );
        // 512 blocks wrap to 0 in the 9-bit count, as in the C.
        assert_eq!(
            sdmmc_io_cmd53_arg(1, 0, 512, 0) & SD_ARG_CMD53_LENGTH_MASK,
            0
        );
    }

    /// Function 0's CIS of a card with two strings and its ids.
    fn cis() -> SdmmcCis {
        let mut cis = SdmmcCis::new();
        cis.cis1_info_buf[..10].copy_from_slice(b"Acme\0WiFi\0");
        cis.cis1_info[0] = Some(Cis1Info::Buf(0));
        cis.cis1_info[1] = Some(Cis1Info::Buf(5));
        cis.manufacturer = 0x02d0;
        cis.product = 0x4329;
        cis
    }

    #[test]
    fn a_function_prints_as_autoconf_names_it() {
        let cis = cis();
        // Function 0 is never named; a function no driver took, with the card's strings.
        assert_eq!(sdmmc_print(&cis, 0, Some(b"sdmmc7")), QUIET);
        assert_eq!(sdmmc_print(&cis, 2, Some(b"sdmmc7")), UNCONF);
        assert_eq!(
            testutil::printf_count_here(
                "\"Acme, WiFi\" manufacturer 0x02d0, product 0x4329 at sdmmc7 function 2"
            ),
            1
        );
        // The attach line's tail of a function a driver took.
        assert_eq!(sdmmc_print(&cis, 3, None), UNCONF);
        assert_eq!(testutil::printf_count_here(" function 3 \"Acme, WiFi\""), 1);

        // No strings, no product: the manufacturer alone.
        let mut bare = SdmmcCis::new();
        bare.manufacturer = 0x0092;
        bare.product = SDMMC_PRODUCT_INVALID;
        sdmmc_print(&bare, 1, Some(b"sdmmc8"));
        assert_eq!(
            testutil::printf_count_here("manufacturer 0x0092 at sdmmc8 function 1"),
            1
        );
    }
}
/* </TESTS> */
