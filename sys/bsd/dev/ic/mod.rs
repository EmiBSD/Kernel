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
//! The chip drivers only amd64's GENERIC configures and that name the SCSI midlayer
//! (`siop`, `siop_common`, `siopvar`, `siopvar_common`; N7.4's U106) are built for
//! `machine_x86` only, as the display chips (`pcdisplay*`, `vga*`), `pckbc` and `ac97` (the
//! codec layer of auich and eap, amd64's, N7.12a); `siopreg`
//! names nothing and stays built. `wdc` stays built: `dev/ata`'s `wd` and `ata` call into it,
//! and arm64's `conf.rs` names wd(4)'s switch entries.

#[cfg(machine_x86)]
pub mod ac97;
pub mod ahci;
#[forbid(unsafe_code)]
pub mod ahcireg;
pub mod ahcivar;
#[forbid(unsafe_code)]
pub mod am79900reg;
#[forbid(unsafe_code)]
pub mod ax88190reg;
pub mod com;
#[forbid(unsafe_code)]
pub mod comreg;
pub mod comvar;
pub mod dc;
pub mod dcreg;
pub mod dp8390;
#[forbid(unsafe_code)]
pub mod dp8390reg;
pub mod dp8390var;
pub mod fxp;
#[forbid(unsafe_code)]
pub mod fxpreg;
pub mod fxpvar;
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
pub mod mpi;
#[forbid(unsafe_code)]
pub mod mpireg;
pub mod mpivar;
pub mod ne2000;
#[forbid(unsafe_code)]
pub mod ne2000reg;
pub mod ne2000var;
#[forbid(unsafe_code)]
pub mod nec765reg;
#[forbid(unsafe_code)]
pub mod ns16550reg;
pub mod nvme;
#[forbid(unsafe_code)]
pub mod nvmeio;
pub mod nvmereg;
pub mod nvmevar;
#[cfg(machine_x86)]
#[forbid(unsafe_code)]
pub mod pcdisplay;
#[cfg(machine_x86)]
#[forbid(unsafe_code)]
pub mod pcdisplay_chars;
#[cfg(machine_x86)]
pub mod pcdisplay_subr;
#[cfg(machine_x86)]
pub mod pcdisplayvar;
#[cfg(machine_x86)]
pub mod pckbc;
#[cfg(machine_x86)]
pub mod pckbcvar;
#[forbid(unsafe_code)]
pub mod pluart;
pub mod re;
#[forbid(unsafe_code)]
pub mod rtl80x9;
#[forbid(unsafe_code)]
pub mod rtl80x9reg;
pub mod rtl81x9reg;
#[cfg(machine_x86)]
pub mod siop;
#[cfg(machine_x86)]
pub mod siop_common;
#[forbid(unsafe_code)]
pub mod siopreg;
#[cfg(machine_x86)]
pub mod siopvar;
#[cfg(machine_x86)]
pub mod siopvar_common;
#[cfg(machine_x86)]
pub mod vga;
#[cfg(machine_x86)]
#[forbid(unsafe_code)]
pub mod vga_subr;
#[cfg(machine_x86)]
#[forbid(unsafe_code)]
pub mod vgareg;
#[cfg(machine_x86)]
pub mod vgavar;
pub mod wdc;
#[forbid(unsafe_code)]
pub mod wdcevent;
#[forbid(unsafe_code)]
pub mod wdcreg;
pub mod wdcvar;
/* </CODE> */
