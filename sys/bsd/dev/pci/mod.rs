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
//! `pcireg`, `pcivar`, `ppbreg` and `pcidevs` are the headers (`pcireg`, `ppbreg` and
//! `pcidevs` are the kernel's since N7.5a, re-exported here under their old paths); `pci` the bus driver
//! (`pci* at mainbus0`), `pci_map` the BAR decoding and mapping, `pci_subr` the attach-line
//! descriptions and `pci_quirks` the multi/mono-function quirk table (both the kernel's since
//! N7.5a, re-exported here); `virtio_pci` (with
//! `virtio_pcireg`) is the virtio transport (`virtio* at pci?`), `nvme_pci` the NVM
//! Express front-end (`nvme* at pci?`), `ahci_pci` the AHCI SATA front-end (`ahci* at
//! pci?`), `siop_pci` (with `siop_pci_common`) the Symbios SCSI front-end (`siop* at
//! pci?`) (M13); `mpi_pci` the LSI Fusion-MPT front-end (`mpi* at pci?`, M16a); `auich` the Intel ICH AC'97 audio controller (`auich* at pci?`), `azalia` (with
//! `azalia_codec`) the HD Audio controller (`azalia* at pci?`) (M12); `puc` (with `pucvar`
//! and `pucdata`) the "universal" communication card driver (`puc* at pci?`, M13); `if_vmx` (with
//! `if_vmxreg`) VMware's VMXNET3 NIC (`vmx* at pci?`, M13); `ichiic` (with `ichreg`) and `piixpm` (with
//! `piixreg`) the ICH and PIIX4 SMBus controllers (`ichiic* at pci?`, `piixpm* at pci?`, M16e); `ehci_pci` the EHCI front-end
//! (`ehci* at pci?`, M16b); `uhci_pci` the UHCI front-end (`uhci* at pci?`, M16b);
//! `ohci_pci` the OHCI front-end (`ohci* at pci?`, M16b) (the three compiled out until their
//! controllers move over the kernel's USB core, N7.10a.e/o/u; xHCI's front-end is the
//! kernel's since the N7.10a flip); `vmwpvs` VMware's paravirtual SCSI
//! adapter (`vmwpvs* at pci?`, M16a); `sdhc_pci` the SD Host Controller front-end (`sdhc* at
//! pci?`, M16a); `pciide` the PCI IDE controllers (`pciide* at pci?`, M16a), with
//! `pciidereg`, `pciidevar`, the chip headers `pciide_*_reg` and the Cypress 82C693 glue
//! (`cy82c693`, `cy82c693reg`, `cy82c693var`). The machine side
//! (configuration access, tags, interrupts) is `machine::pci_machdep`.
//!
//! Decision 51 (U1 = B) and N7.5's U90: the drivers that name the PCI API and that only
//! amd64's GENERIC configures (auich, eap, ichiic, if_dc_pci, if_fxp_pci, if_ne_pci, if_pcn,
//! pciide with cy82c693 and the chip headers that call into it, piixpm, puc with pucvar and
//! pucdata, siop_pci, vmwpvs, vga_pci) are built for `machine_x86` only: arm64 configures
//! none of them, and pci's move into the kernel (N7.5) then keeps a legacy edge for the 13
//! arm64 front ends alone. They come back with amd64 at N10.

pub mod ahci_pci;
#[cfg(machine_x86)]
pub mod auich;
pub mod azalia;
#[forbid(unsafe_code)]
pub mod azalia_codec;
#[cfg(machine_x86)]
pub mod cy82c693;
#[forbid(unsafe_code)]
pub mod cy82c693reg;
#[forbid(unsafe_code)]
pub mod cy82c693var;
#[cfg(machine_x86)]
pub mod eap;
#[forbid(unsafe_code)]
pub mod eapreg;
#[cfg(any())] // ehci(4)'s front-end: N7.10a.e
pub mod ehci_pci;
#[forbid(unsafe_code)]
pub mod gcu_reg;
#[forbid(unsafe_code)]
pub mod gcu_var;
#[cfg(machine_x86)]
pub mod ichiic;
#[forbid(unsafe_code)]
pub mod ichreg;
#[cfg(machine_x86)]
pub mod if_dc_pci;
pub mod if_em;
pub mod if_em_hw;
#[forbid(unsafe_code)]
pub mod if_em_osdep;
pub mod if_em_soc;
#[cfg(machine_x86)]
pub mod if_fxp_pci;
#[cfg(machine_x86)]
pub mod if_ne_pci;
#[cfg(machine_x86)]
pub mod if_pcn;
pub mod if_re_pci;
pub mod if_vmx;
#[forbid(unsafe_code)]
pub mod if_vmxreg;
pub mod mpi_pci;
pub mod nvme_pci;
#[cfg(any())] // ohci(4)'s front-end: N7.10a.o
pub mod ohci_pci;
// pci(4) and its BAR decoding are the kernel's (N7.5a, the image's since N7.5d); the legacy
// drivers reach them through the edge under LZ's module names.
pub use pci_native as pci;
pub use pci_native as pci_map;
pub mod pci_native;
pub use kernel::dev::pci::pci_quirks; // moved into the kernel (N7.5a)
pub use kernel::dev::pci::pci_subr; // moved into the kernel (N7.5a)
pub use kernel::dev::pci::pcidevs; // moved into the kernel (N7.5a)
#[cfg(machine_x86)]
pub mod pciide;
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
#[cfg(machine_x86)]
#[forbid(unsafe_code)]
pub mod pciide_pdc202xx_reg;
#[forbid(unsafe_code)]
pub mod pciide_piix_reg;
#[forbid(unsafe_code)]
pub mod pciide_rdc_reg;
#[cfg(machine_x86)]
pub mod pciide_sii3112_reg;
#[forbid(unsafe_code)]
pub mod pciide_sis_reg;
#[cfg(machine_x86)]
#[forbid(unsafe_code)]
pub mod pciide_svwsata_reg;
#[forbid(unsafe_code)]
pub mod pciidereg;
#[cfg(machine_x86)]
pub mod pciidevar;
pub use kernel::dev::pci::pcireg; // moved into the kernel (N7.5a)
pub mod pcivar;
#[cfg(machine_x86)]
pub mod piixpm;
#[forbid(unsafe_code)]
pub mod piixreg;
pub use kernel::dev::pci::ppbreg; // moved into the kernel (N7.5a)
#[cfg(machine_x86)]
pub mod puc;
#[cfg(machine_x86)]
#[forbid(unsafe_code)]
pub mod pucdata;
#[cfg(machine_x86)]
pub mod pucvar;
pub mod sdhc_pci;
#[cfg(machine_x86)]
pub mod siop_pci;
#[cfg(machine_x86)]
pub mod siop_pci_common;
#[cfg(any())] // uhci(4)'s front-end: N7.10a.u
pub mod uhci_pci;
#[cfg(machine_x86)]
pub mod vga_pci;
#[cfg(machine_x86)]
pub mod vga_pcivar;
pub mod virtio_pci;
#[forbid(unsafe_code)]
pub mod virtio_pcireg;
#[cfg(machine_x86)]
pub mod vmwpvs;
/* </CODE> */
