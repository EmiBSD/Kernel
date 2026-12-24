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
/* </LICENSES> */

/* <CODE> */
//! Bus-independent chip drivers: OpenBSD `sys/dev/ic/`.
//!
//! What is left of it in `bsd`: com(4) and lpt(4) with their headers, and the register headers
//! only amd64's drivers name. Those drivers (`ac97`, `dc`, `dp8390`, `fxp`, `ne2000`,
//! `pcdisplay*`, `pckbc`, `rtl80x9`, `siop*`, `vga*`, `wdc`, with the headers that name more
//! than registers) are frozen until N10 in `sys/frozen/dev/ic/`, in no crate (N9.0.4). ahci(4)
//! is the kernel's since N7.7b (`kernel::dev::ic::ahci`) and re(4) since N7.8a.

#[forbid(unsafe_code)]
pub mod am79900reg;
#[forbid(unsafe_code)]
pub mod ax88190reg;
pub mod com;
#[forbid(unsafe_code)]
pub mod comreg;
pub mod comvar;
#[forbid(unsafe_code)]
pub mod dp8390reg;
#[forbid(unsafe_code)]
pub mod fxpreg;
#[forbid(unsafe_code)]
pub mod i8042reg;
#[forbid(unsafe_code)]
pub mod i8237reg;
#[forbid(unsafe_code)]
pub mod i8253reg;
#[forbid(unsafe_code)]
pub mod lancereg;
pub mod lpt;
#[forbid(unsafe_code)]
pub mod lptreg;
pub mod lptvar;
#[forbid(unsafe_code)]
pub mod mc146818reg;
#[forbid(unsafe_code)]
pub mod mc6845reg;
#[forbid(unsafe_code)]
pub mod ne2000reg;
#[forbid(unsafe_code)]
pub mod nec765reg;
#[forbid(unsafe_code)]
pub mod ns16550reg;
#[forbid(unsafe_code)]
pub mod rtl80x9reg;
#[forbid(unsafe_code)]
pub mod siopreg;
/* </CODE> */
