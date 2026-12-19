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
//! Routines to decode the Card Information Structure of SD I/O cards: the CIS pointer of a
//! function, the tuples the bus uses (`FUNCID`, `MANFID`, `VERS_1`), and the quirks of
//! cards whose CIS lacks them.
//!
//! Upstream: sys/dev/sdmmc/sdmmc_cis.c @ 3ce1f3f79392
//! LZ: sys/dev/sdmmc/sdmmc_cis.rs@e8249449d905
//!
//! ## Deviations
//! - `sdmmc_read_cis` returns `Result<(), Errno>` (`EIO` for the C's 1). The `VERS_1`
//!   strings are recorded as offsets into `cis1_info_buf` ([`Cis1Info::Buf`]), the quirk
//!   strings as [`Cis1Info::Static`].
//! - `DPRINTF`s (`SDMMC_DEBUG`, not configured) are comments.
//!
//! ## Redesign
//! - The functions take the bus's locked state (`&mut BusState`, the C's
//!   `rw_assert_wrlock`) and a function's [`FnId`]; `sdmmc_read_cis` decodes into the
//!   function's own CIS (the only `cis` the C passes it).
//! - The tuple walk is [`sdmmc_parse_cis`], over a register read function, so the parser is
//!   tested on the host; `sdmmc_read_cis` gives it CMD52 reads of function 0.
//! - `sdmmc_print_cis` and `sdmmc_check_cis_quirks` take the CIS and the function they
//!   read, not the bus.

use sysdefs::base::errno::Errno;

use crate::assert::kpanic;
use crate::base::prf::{Str, printf};
use crate::dev::sdmmc::sdmmc_io::sdmmc_io_read_1;
use crate::dev::sdmmc::sdmmc_ioreg::{
    SD_IO_CCCR_CISPTR, SD_IO_CCCR_SIZE, SD_IO_CIS_SIZE, SD_IO_CIS_START, SD_IO_CISTPL_END,
    SD_IO_CISTPL_FUNCID, SD_IO_CISTPL_MANFID, SD_IO_CISTPL_NULL, SD_IO_CISTPL_VERS_1,
    TPLFID_FUNCTION_SDIO,
};
use crate::dev::sdmmc::sdmmcdevs::{SDMMC_PRODUCT_SPECTEC_SDW820, SDMMC_VENDOR_SPECTEC};
use crate::dev::sdmmc::sdmmcvar::{BusState, Cis1Info, FnId, Function, SdmmcCis, SdmmcCore};

/// Function 0, through which every CIS is read.
fn sdmmc_cis_fn0(st: &BusState) -> FnId {
    match st.fn0 {
        Some(f) => f,
        None => kpanic(format_args!("sdmmc: no function 0")),
    }
}

/// `sdmmc_cisptr`: the function's CIS pointer, from its CCCR/FBR.
pub fn sdmmc_cisptr(core: &SdmmcCore, st: &mut BusState, sf: FnId) -> u32 {
    let sf0 = sdmmc_cis_fn0(st);
    let reg = SD_IO_CCCR_CISPTR + (st.sf(sf).number * SD_IO_CCCR_SIZE);
    let mut cisptr = u32::from(sdmmc_io_read_1(core, st, sf0, reg));
    cisptr |= u32::from(sdmmc_io_read_1(core, st, sf0, reg + 1)) << 8;
    cisptr |= u32::from(sdmmc_io_read_1(core, st, sf0, reg + 2)) << 16;
    cisptr
}

/// `sdmmc_read_cis`: decodes the function's CIS into its record.
pub fn sdmmc_read_cis(core: &SdmmcCore, st: &mut BusState, sf: FnId) -> Result<(), Errno> {
    let sf0 = sdmmc_cis_fn0(st);
    let reg = sdmmc_cisptr(core, st, sf) as i32;
    let mut cis = st.sf(sf).cis;
    let r = sdmmc_parse_cis(core.name, reg, &mut cis, |r| {
        sdmmc_io_read_1(core, st, sf0, r)
    });
    st.sf_mut(sf).cis = cis;
    r
}

/// The tuple walk of `sdmmc_read_cis` from CIS address `reg`, each byte read by `read`.
pub fn sdmmc_parse_cis(
    devname: &str,
    reg: i32,
    cis: &mut SdmmcCis,
    mut read: impl FnMut(i32) -> u8,
) -> Result<(), Errno> {
    let mut reg = reg;
    if !(SD_IO_CIS_START..(SD_IO_CIS_START + SD_IO_CIS_SIZE - 16)).contains(&reg) {
        printf(format_args!("{devname}: bad CIS ptr {reg:#x}\n"));
        return Err(Errno::EIO);
    }

    loop {
        let tplcode = read(reg);
        reg += 1;
        if tplcode == SD_IO_CISTPL_END {
            break;
        }
        if tplcode == SD_IO_CISTPL_NULL {
            continue;
        }

        let tpllen = read(reg);
        reg += 1;

        match tplcode {
            SD_IO_CISTPL_FUNCID => {
                if tpllen < 2 {
                    printf(format_args!("{devname}: bad CISTPL_FUNCID length\n"));
                    reg += i32::from(tpllen);
                    continue;
                }
                cis.function = read(reg);
                reg += i32::from(tpllen);
            }
            SD_IO_CISTPL_MANFID => {
                if tpllen < 4 {
                    printf(format_args!("{devname}: bad CISTPL_MANFID length\n"));
                    reg += i32::from(tpllen);
                    continue;
                }
                cis.manufacturer = u16::from(read(reg)) | (u16::from(read(reg + 1)) << 8);
                cis.product = u16::from(read(reg + 2)) | (u16::from(read(reg + 3)) << 8);
                reg += 4;
            }
            SD_IO_CISTPL_VERS_1 => {
                if tpllen < 2 {
                    printf(format_args!("{devname}: CISTPL_VERS_1 too short\n"));
                    reg += i32::from(tpllen);
                    continue;
                }
                cis.cis1_major = read(reg);
                cis.cis1_minor = read(reg + 1);
                reg += 2;

                // At most four NUL-terminated strings, up to an 0xff, in the buffer's
                // first 252 bytes.
                let mut count = 0;
                let mut start = 0;
                let mut i = 0usize;
                while count < 4 && i + 4 < cis.cis1_info_buf.len() {
                    let ch = read(reg + i as i32);
                    if ch == 0xff {
                        break;
                    }
                    cis.cis1_info_buf[i] = ch;
                    if ch == 0 {
                        cis.cis1_info[count] = Some(Cis1Info::Buf(start));
                        start = i + 1;
                        count += 1;
                    }
                    i += 1;
                }
                reg += i32::from(tpllen) - 2;
            }
            _ => {
                // DPRINTF: unknown tuple code, skipped.
                reg += i32::from(tpllen);
            }
        }
    }
    Ok(())
}

/// `sdmmc_print_cis`: the function's CIS, for `sdmmc_verbose`.
pub fn sdmmc_print_cis(name: &str, cis: &SdmmcCis, number: i32) {
    printf(format_args!(
        "{name}: CIS version {}.{}\n",
        cis.cis1_major, cis.cis1_minor
    ));

    printf(format_args!("{name}: CIS info: "));
    for i in 0..4 {
        let Some(info) = cis.info(i) else {
            break;
        };
        if i != 0 {
            printf(format_args!(", "));
        }
        printf(format_args!("{}", Str(info)));
    }
    printf(format_args!("\n"));

    printf(format_args!(
        "{name}: Manufacturer code 0x{:x}, product 0x{:x}\n",
        cis.manufacturer, cis.product
    ));

    printf(format_args!("{name}: function {number}: "));
    if cis.function == TPLFID_FUNCTION_SDIO {
        printf(format_args!("SDIO"));
    } else {
        printf(format_args!("unknown ({})", cis.function));
    }
    printf(format_args!("\n"));
}

/// `sdmmc_check_cis_quirks`: the strings of a card whose CIS lacks its `VERS_1` tuple.
pub fn sdmmc_check_cis_quirks(sf: &mut Function) {
    let cis = &mut sf.cis;
    if cis.manufacturer == SDMMC_VENDOR_SPECTEC && cis.product == SDMMC_PRODUCT_SPECTEC_SDW820 {
        // This card lacks the VERS_1 tuple.
        cis.cis1_major = 0x01;
        cis.cis1_minor = 0x00;
        cis.cis1_info[0] = Some(Cis1Info::Static(b"Spectec"));
        cis.cis1_info[1] = Some(Cis1Info::Static(b"SDIO WLAN Card"));
        cis.cis1_info[2] = Some(Cis1Info::Static(b"SDW-820"));
        cis.cis1_info[3] = Some(Cis1Info::Static(b""));
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_cis_is_parsed() {
        let mut mem = [0u8; 0x1100];
        let tuples: &[u8] = &[
            0x00, // NULL
            0x21, 0x02, 0x0c, 0x00, // FUNCID: SDIO
            0x20, 0x04, 0xd0, 0x02, 0x29, 0x43, // MANFID: 0x02d0, 0x4329
            0x15, 0x0a, 0x01, 0x00, b'a', b'b', 0, b'c', 0, 0xff, 0, 0, // VERS_1
            0x99, 0x01, 0x00, // unknown tuple, skipped
            0xff, // END
        ];
        mem[0x1000..0x1000 + tuples.len()].copy_from_slice(tuples);
        let mut cis = SdmmcCis::new();
        let r = sdmmc_parse_cis("sdmmc0", 0x1000, &mut cis, |r| mem[r as usize]);
        assert!(r.is_ok());
        assert_eq!(cis.function, TPLFID_FUNCTION_SDIO);
        assert_eq!((cis.manufacturer, cis.product), (0x02d0, 0x4329));
        assert_eq!((cis.cis1_major, cis.cis1_minor), (1, 0));
        assert_eq!(cis.info(0), Some(&b"ab"[..]));
        assert_eq!(cis.info(1), Some(&b"c"[..]));
        assert_eq!(cis.info(2), None);
    }

    #[test]
    fn a_bad_cis_pointer_is_refused() {
        let mut cis = SdmmcCis::new();
        assert!(sdmmc_parse_cis("sdmmc0", 0x10, &mut cis, |_| 0xff).is_err());
        assert!(sdmmc_parse_cis("sdmmc0", 0x17ff0, &mut cis, |_| 0xff).is_err());
        assert!(sdmmc_parse_cis("sdmmc0", 0x1000, &mut cis, |_| 0xff).is_ok());
    }

    #[test]
    fn the_spectec_card_gets_its_strings() {
        let mut f = Function::new(512);
        f.cis.manufacturer = SDMMC_VENDOR_SPECTEC;
        f.cis.product = SDMMC_PRODUCT_SPECTEC_SDW820;
        sdmmc_check_cis_quirks(&mut f);
        assert_eq!(f.cis.info(1), Some(&b"SDIO WLAN Card"[..]));
        assert_eq!(f.cis.info(3), Some(&b""[..]));

        let mut g = Function::new(512);
        sdmmc_check_cis_quirks(&mut g);
        assert_eq!(g.cis.info(0), None);
    }
}
/* </TESTS> */
