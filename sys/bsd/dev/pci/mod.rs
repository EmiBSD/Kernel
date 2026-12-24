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
//! The PCI bus: OpenBSD `sys/dev/pci/`.
//!
//! What is left of it in `bsd`: the register headers only amd64's drivers name (`cy82c693reg`,
//! `cy82c693var`, `eapreg`, `ichreg`, `piixreg`, `pciidereg` and the chip headers
//! `pciide_*_reg`), and the old paths of the kernel's `pcireg`, `ppbreg`, `pcidevs`, `pci_subr`
//! and `pci_quirks`. The bus, its virtio transport and every front end arm64 configures are the
//! kernel's (`kernel::dev::pci`, N7). The drivers only amd64's GENERIC configures (decision 51:
//! auich, eap, ichiic, if_dc_pci, if_fxp_pci, if_ne_pci, if_pcn, pciide with cy82c693 and the
//! chip headers that call into it, piixpm, puc, siop_pci, vmwpvs, vga_pci) are frozen until N10
//! in `sys/frozen/dev/pci/`, in no crate (N9.0.4).

#[forbid(unsafe_code)]
pub mod cy82c693reg;
#[forbid(unsafe_code)]
pub mod cy82c693var;
#[forbid(unsafe_code)]
pub mod eapreg;
#[forbid(unsafe_code)]
pub mod ichreg;
pub use kernel::dev::pci::pci_quirks; // moved into the kernel (N7.5a)
pub use kernel::dev::pci::pci_subr; // moved into the kernel (N7.5a)
pub use kernel::dev::pci::pcidevs; // moved into the kernel (N7.5a)
#[forbid(unsafe_code)]
pub mod pciide_acard_reg;
#[forbid(unsafe_code)]
pub mod pciide_acer_reg;
#[forbid(unsafe_code)]
pub mod pciide_amd_reg;
#[forbid(unsafe_code)]
pub mod pciide_apollo_reg;
#[forbid(unsafe_code)]
pub mod pciide_cmd_reg;
#[forbid(unsafe_code)]
pub mod pciide_cy693_reg;
#[forbid(unsafe_code)]
pub mod pciide_hpt_reg;
#[forbid(unsafe_code)]
pub mod pciide_ite_reg;
#[forbid(unsafe_code)]
pub mod pciide_ixp_reg;
#[forbid(unsafe_code)]
pub mod pciide_jmicron_reg;
#[forbid(unsafe_code)]
pub mod pciide_natsemi_reg;
#[forbid(unsafe_code)]
pub mod pciide_nforce_reg;
#[forbid(unsafe_code)]
pub mod pciide_piix_reg;
#[forbid(unsafe_code)]
pub mod pciide_rdc_reg;
#[forbid(unsafe_code)]
pub mod pciide_sis_reg;
#[forbid(unsafe_code)]
pub mod pciidereg;
pub use kernel::dev::pci::pcireg; // moved into the kernel (N7.5a)
#[forbid(unsafe_code)]
pub mod piixreg;
pub use kernel::dev::pci::ppbreg; // moved into the kernel (N7.5a)
/* </CODE> */
