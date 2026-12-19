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
//! names nothing and stays built. wdc(4) (`wdc`, `wdcevent`, `wdcreg`, `wdcvar`) is built for
//! `machine_x86` only with `dev/ata` since N7.7h (no arm64 row attaches it, arm64's device
//! switch writes wd's slots in the C's `NWD` 0 form, and its pool stands on `bsd`'s SCSI edge,
//! which goes with its last arm64 user), until N10 writes it native. ahci(4) is the kernel's
//! since N7.7b (`kernel::dev::ic::ahci`, its front `kernel::dev::pci::ahci_pci`). re(4) (`re`,
//! `rtl81x9reg`) is the kernel's since N7.8a; the chips whose PHYs or NE2000 core name its
//! mii(4) (`dc`, `dcreg`, `fxp`, `fxpvar`, `dp8390`, `dp8390var`, `ne2000`, `ne2000var`,
//! `rtl80x9`) have no arm64 attachment and are built for `machine_x86` only with them (N7.8a's
//! U281), until N10 redesigns them over the kernel's mii(4).

#[cfg(machine_x86)]
pub mod ac97;
#[forbid(unsafe_code)]
pub mod am79900reg;
#[forbid(unsafe_code)]
pub mod ax88190reg;
pub mod com;
#[forbid(unsafe_code)]
pub mod comreg;
pub mod comvar;
#[cfg(machine_x86)]
pub mod dc;
#[cfg(machine_x86)]
pub mod dcreg;
#[cfg(machine_x86)]
pub mod dp8390;
#[forbid(unsafe_code)]
pub mod dp8390reg;
#[cfg(machine_x86)]
pub mod dp8390var;
#[cfg(machine_x86)]
pub mod fxp;
#[forbid(unsafe_code)]
pub mod fxpreg;
#[cfg(machine_x86)]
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
#[cfg(machine_x86)]
pub mod ne2000;
#[forbid(unsafe_code)]
pub mod ne2000reg;
#[cfg(machine_x86)]
pub mod ne2000var;
#[forbid(unsafe_code)]
pub mod nec765reg;
#[forbid(unsafe_code)]
pub mod ns16550reg;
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
#[cfg(machine_x86)]
#[forbid(unsafe_code)]
pub mod rtl80x9;
#[forbid(unsafe_code)]
pub mod rtl80x9reg;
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
#[cfg(machine_x86)]
pub mod wdc;
#[cfg(machine_x86)]
#[forbid(unsafe_code)]
pub mod wdcevent;
#[cfg(machine_x86)]
#[forbid(unsafe_code)]
pub mod wdcreg;
#[cfg(machine_x86)]
pub mod wdcvar;
/* </CODE> */
