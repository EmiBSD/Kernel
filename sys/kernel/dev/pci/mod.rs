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
//! The PCI bus in the kernel: OpenBSD's `sys/dev/pci/` (N7.5). The headers, moved as LZ
//! has them (N7.5a): `pcireg` (the configuration space's registers), `pcidevs` (the vendor
//! and product ids) and `ppbreg` (the PCI-PCI bridge's registers), with `pci_subr` (the
//! attach line's descriptions) and `pci_quirks`; `bsd`'s `dev::pci` re-exports them under
//! their old paths until its PCI code is gone. Written here beside `bsd`'s, which the image
//! uses until N7.5d: `pcivar` (the types and the host bridge's [`pcivar::PciChipset`]),
//! `pci_map` (BAR decoding and assignment), `pci` (pci(4)) and `ppb` (ppb(4), N7.5c).
//! `azalia` and `azalia_codec` (N7.12c part A): azalia(4)'s codec walk and generic codec
//! support over [`azalia::HdaLink`], not wired until part B writes the controller.
//! nvme(4)'s front (`nvme_pci`) since N7.7a; re(4)'s (`if_re_pci`) since N7.8a;
//! ahci(4)'s (`ahci_pci`) since N7.7b; sdhc(4)'s (`sdhc_pci`) since N7.7d.
//! `virtio_pcireg` (N7.3d): virtio_pci(4)'s registers and capabilities; `virtio_pci`
//! (N7.3d): the virtio PCI transport, a native driver of the core's `VirtioTransport`.
//! puc(4), the cards with serial and parallel ports, with its table (`puc`, `pucdata`, `pucvar`,
//! N10.6.4).

pub mod ahci_pci;
pub mod azalia;
pub mod azalia_codec;
pub mod ehci_pci;
pub mod gcu_reg;
pub mod gcu_var;
pub mod if_em;
pub mod if_em_hw;
pub mod if_em_osdep;
pub mod if_em_soc;
pub mod if_re_pci;
pub mod if_vmx;
pub mod if_vmxreg;
pub mod mpi_pci;
pub mod nvme_pci;
pub mod ohci_pci;
#[allow(clippy::module_inception)] // OpenBSD's sys/dev/pci/pci.c
pub mod pci;
pub mod pci_map;
pub mod pci_quirks;
pub mod pci_subr;
pub mod pcidevs;
pub mod pcireg;
pub mod pcivar;
pub mod ppb;
pub mod ppbreg;
// The cards with serial and parallel ports (N10.6.4): amd64's, and the host tests'.
#[cfg(any(not(target_os = "none"), target_arch = "x86_64"))]
pub mod puc;
#[cfg(any(not(target_os = "none"), target_arch = "x86_64"))]
pub mod pucdata;
#[cfg(any(not(target_os = "none"), target_arch = "x86_64"))]
pub mod pucvar;
pub mod sdhc_pci;
pub mod uhci_pci;
pub mod virtio_pci;
pub mod virtio_pcireg;
pub mod xhci_pci;
/* </CODE> */
