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
//! The machine-independent device drivers' chip halves in the kernel: OpenBSD's `sys/dev/ic/`.
//! pluart(4) (`pluart`) since N7.3c; its attachments are `kernel::dev::fdt::pluart_fdt` and
//! `kernel::dev::acpi::pluart_acpi`. nvme(4) (`nvme`) and its registers (`nvmereg`) since N7.7a;
//! its attachment is `kernel::dev::pci::nvme_pci`. re(4) (`re`) and its registers
//! (`rtl81x9reg`) since N7.8a; its attachment is `kernel::dev::pci::if_re_pci`.
//! ahci(4) (`ahci`, with `ahcivar` and its port multiplier support `ahci_pmp`) and its
//! registers (`ahcireg`) since N7.7b; its attachment is `kernel::dev::pci::ahci_pci`.
//! com(4)'s console half (`com`) and its registers (`comreg`) since N10.4.1, its driver
//! (`com_tty`) since N10.4.13: amd64's, whose ports they are, and the host tests'; its attachments
//! are `kernel::dev::isa::com_isa` and `kernel::dev::acpi::com_acpi`. So are the i8253's registers (`i8253reg`), N10.4.5's, and
//! the mc146818's (`mc146818reg`), N10.4.8's: amd64's `clock` and `rtc` have them. The PC's keyboard
//! controller, pckbc(4) (`pckbc`), and its registers (`i8042reg`) are here since N10.6.1; its
//! attachment is `kernel::dev::isa::pckbc_isa`. So are the parallel port's driver, lpt(4) (`lpt`), and
//! its registers (`lptreg`) since N10.6.4; its attachments are `kernel::dev::isa::lpt_isa` and
//! `kernel::dev::puc::lpt_puc`. An IDE controller's channel (`wdc`), how it reaches its registers
//! (`wdcvar`), their names (`wdcreg`) and its trace (`wdcevent`) are here since N10.6.5; its
//! attachment is `kernel::dev::isa::wdc_isa`. pluart(4) is arm64's: its attachments are.

pub mod ahci;
pub mod ahci_pmp;
pub mod ahcireg;
pub mod ahcivar;
#[cfg(any(not(target_os = "none"), target_arch = "x86_64"))]
pub mod com;
#[cfg(any(not(target_os = "none"), target_arch = "x86_64"))]
pub mod com_tty;
#[cfg(any(not(target_os = "none"), target_arch = "x86_64"))]
pub mod comreg;
#[cfg(any(not(target_os = "none"), target_arch = "x86_64"))]
pub mod i8042reg;
#[cfg(any(not(target_os = "none"), target_arch = "x86_64"))]
pub mod i8253reg;
#[cfg(any(not(target_os = "none"), target_arch = "x86_64"))]
pub mod lpt;
#[cfg(any(not(target_os = "none"), target_arch = "x86_64"))]
pub mod lptreg;
#[cfg(any(not(target_os = "none"), target_arch = "x86_64"))]
pub mod mc146818reg;
pub mod mpi;
pub mod mpireg;
pub mod nvme;
pub mod nvmereg;
#[cfg(any(not(target_os = "none"), target_arch = "x86_64"))]
pub mod pckbc;
#[cfg(target_arch = "aarch64")]
pub mod pluart;
pub mod re;
pub mod rtl81x9reg;
#[cfg(any(not(target_os = "none"), target_arch = "x86_64"))]
pub mod wdc;
#[cfg(any(not(target_os = "none"), target_arch = "x86_64"))]
pub mod wdcevent;
#[cfg(any(not(target_os = "none"), target_arch = "x86_64"))]
pub mod wdcreg;
#[cfg(any(not(target_os = "none"), target_arch = "x86_64"))]
pub mod wdcvar;
/* </CODE> */
