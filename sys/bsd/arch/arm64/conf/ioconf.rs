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
//! The arm64 kernel's autoconfiguration tables: what `config(8)` writes into `ioconf.c` from
//! `arch/arm64/conf/GENERIC`, for the devices whose drivers are ported. Not an OpenBSD file:
//! `ioconf.c` is generated, and `config(8)` is replaced here by these hand-written tables
//! (`docs/ARCHITECTURE.md`, "Deviations"); `machine::autoconf` hands them to
//! `subr_autoconf.rs`.
//!
//! GENERIC lines present: `mainbus0 at root`, `ampintc* at fdt? early 1`, `agtimer* at fdt?`,
//! `virtio* at fdt?`, `vio* at virtio?`, `vioblk* at virtio?`, `scsibus* at scsi?`,
//! `sd* at scsibus?`, `softraid0 at root` and `scsibus* at softraid?` (conf/GENERIC),
//! `pluart* at fdt?`,
//! `plrtc* at fdt?`, `efi0 at mainbus?`, `simplebus* at fdt?`, `ampintcmsi* at fdt? early
//! 1`, `pciecam* at fdt?`, `pci* at pciecam?`, `virtio* at pci?`, `xhci* at pci?`, `usb* at
//! xhci?`, `uhub* at usb?`, `uhub* at uhub?`, `umass* at uhub?` and `scsibus* at scsi?` below
//! it, `uhidev* at uhub?`, `ukbd* at uhidev?` (M12), `ums* at uhidev?`,
//! `wsmouse* at ums? mux 0`, `uwacom* at uhidev?` and `wsmouse* at uwacom? mux 0` (M16b), `uhid* at uhidev?`, `uaudio* at uhub?`, `audio* at uaudio?`, `ugen* at uhub?` (M16b), `cpu0 at mainbus?`
//! and, with `MULTIPROCESSOR`, `GENERIC.MP`'s `cpu* at mainbus?`;
//! `azalia* at pci?` and `audio* at azalia?` (M12); `vioscsi* at virtio?` and `cd* at
//! scsibus?`, `psci* at fdt? early 1`, `ahci* at pci?`, `nvme* at pci?`, `mpi* at pci?` (M16a), `sdhc* at pci?` and `sdmmc*
//! at sdhc?` (M16a), `em* at pci?`, `simplefb* at
//! fdt?` and `wsdisplay* at simplefb?` (M13);
//! `re* at pci?`, `rgephy* at mii?`, `rlphy* at mii?` and `ukphy* at mii?` (M13);
//! `vmx* at pci?` (M13); `wskbd* at ukbd? mux 1` and `pseudo-device wsmux 2` (M13);
//! arm64 ACPI (M14): `acpi0 at mainbus?` (the `acpi_fdt` attachment), `acpimcfg* at acpi?`,
//! `acpiiort* at acpi?`, `acpipci* at acpi?`, `pci* at acpipci?` and `pluart* at acpi?`
//! (the kernel's drivers since N7.11a; `pluart* at acpi?` named row 6's `PLUART` until
//! N7.14b, which gave it a typed driver of its own, `PLUART_ACPI`, over the same units);
//! M16f: `smmu* at acpiiort?`, `smmu* at fdt?`, `plgpio* at fdt? early 1`, `gpiokeys* at
//! fdt?`, `agintc* at fdt? early 1` and `agintcmsi* at fdt? early 1` (the `smmu* at fdt?`
//! row's driver is the kernel's since N7.11b, `SMMU_FDT`, the `smmu* at acpiiort?` row's
//! since N7.11a, `SMMU_ACPI`: both number from the kernel's `SMMU_UNITS`, the C's one
//! `smmu_cd`);
//! `ppb* at pci?` and `pci* at ppb?` (M16e); `ipmi* at acpi?` and `ipmi* at fdt?` (M16e;
//! QEMU's `virt` has no IPMI device; `ipmi* at iic?` waits for `ipmi_i2c.c`, SSIF, and the
//! iic(4) stack; the FDT row's driver is the kernel's since N7.12b, `IPMI_FDT`, the ACPI
//! row's since N7.11a, `IPMI_ACPI`: both number from the kernel's `ipmi_cd` units);
//! M16b: `ehci* at pci?` and `usb* at ehci?`, `uhci* at pci?` and `usb* at uhci?`, `ohci* at pci?` and `usb* at ohci?`,
//! `cdce* at uhub?`, `uftdi* at uhub?` and `ucom* at uftdi?`;
//! M16d: `viomb* at virtio?`, `viornd* at virtio?`, `viogpu* at virtio?` and `wsdisplay* at
//! viogpu?` (merged into the `wsdisplay* at simplefb?` entry, as config(8) merges the lines of
//! one device with the same locators);
//! `pseudo-device pf`, `pseudo-device pflog`, `pseudo-device pty 16`, `pseudo-device vnd 4`,
//! `pseudo-device bpfilter`, `pseudo-device loop`, `pseudo-device wg`, `pseudo-device pfsync`,
//! `pseudo-device pflow`.
//! The `fdt` attribute (`files.arm64`: `define fdt {[early = 0]}`) is carried by `mainbus`,
//! `simplebus`, `ampintc` (`device ampintc: fdt`, whose GICv2m frames `ampintcmsi`
//! attach below it) and `agintc` (`device agintc: fdt`, whose ITS `agintcmsi` attaches
//! below it). Every other GENERIC
//! line waits for its driver (`smbios0 at efi?`, the devices at `virtio?` but `vio*`,
//! `vioblk*`, `viomb*`, `viornd*`, `vioscsi*` and `viogpu*`, the devices at `pci?` but `virtio*`, `xhci*`, `ehci*`, `uhci*`, `ohci*`, `azalia*`, `ahci*`, `nvme*`, `mpi*`, `sdhc*`, `ppb*`,
//! `em*`, `re*` and `vmx*`, the PHYs at `mii?` but `rgephy*`, `rlphy*` and `ukphy*`, the other devices at `acpi?` (`acpiac*`, `acpibtn*`, `acpicpu*`, `ahci*`, `com*`, `xhci*`,
//! ...), `ahci*` at `fdt?`, `sdhc*` at `acpi?` and `fdt?`, `sdmmc*` at the other SD/MMC
//! controllers, `bwfm*` at `sdmmc?`, `ehci*` at `acpi?` and `fdt?`, the other host
//! bridges, `usb*` at the other host controllers, the devices at `uhub?` but `uhub*`,
//! `umass*`, `uhidev*`, `uaudio*`, `cdce*`, `uftdi*` and `ugen*`, the devices at `uhidev?` but `ukbd*`, `ums*`, `uwacom*` and `uhid*`, every `wskbd*`
//! but the one at `ukbd?`, every `wsmouse*` but the ones at `ums?` and `uwacom?`, every `ucom*` but the one at `uftdi?`, ...),
//! as do the other pseudo-devices (`pdevinit[]`). Each entry keeps `config(8)`'s layout:
//! attachment, driver, unit, state, locators, flags, parents (indices into `CFDATA`), the
//! start of its locator names and the first unit a starred entry may take.

use crate::sys::staticcell::StaticCell;

use crate::dev::audio::{AUDIO, AUDIO_CD};
use crate::dev::bio::bioattach;
use crate::dev::ic::pluart::{PLUART_ACPI, PLUART_CD, PLUART_FDT};
use crate::dev::ipmi::IPMI_CD;
use crate::dev::rd::rdattach;
use crate::dev::softraid::{SOFTRAID, SOFTRAID_CD};
use crate::dev::usb::ucom::{UCOM, UCOM_CD};
use crate::dev::usb::uftdi::{UFTDI, UFTDI_CD};
use crate::dev::usb::ugen::{UGEN, UGEN_CD};
use crate::dev::usb::uhid::{UHID, UHID_CD};
use crate::dev::usb::ukbd::{UKBD, UKBD_CD};
use crate::dev::usb::ums::{UMS, UMS_CD};
use crate::dev::usb::uwacom::{UWACOM, UWACOM_CD};
use crate::dev::vnd::{NVND, vndattach};
use crate::dev::wscons::wsdisplay::{WSDISPLAY, WSDISPLAY_CD};
use crate::dev::wscons::wskbd::{WSKBD, WSKBD_CD};
use crate::dev::wscons::wsmouse::{WSMOUSE, WSMOUSE_CD};
use crate::dev::wscons::wsmux::wsmuxattach;
use crate::kern::proc_glue::BsdProcGlue;
use crate::kern::tty_pty::ptyattach;
use crate::net::bpf::bpfilterattach;
use crate::net::if_enc::encattach;
use crate::net::if_loop::loopattach;
use crate::net::if_pflog::pflogattach;
use crate::net::if_pflow::pflowattach;
use crate::net::if_pfsync::pfsyncattach;
use crate::net::if_wg::wgattach;
use crate::net::pf_ioctl::pfattach;
use crate::scsi::cd::{CD, CD_CD};
use crate::scsi::sd::{SD, SD_CD};
use crate::sys::device::{
    CD_COCOVM, CD_SKIPHIBERNATE, CFATTACH_NATIVE, Cfdata, Cfdriver, DV_DULL, DV_IFNET,
    FSTATE_NOTFOUND, FSTATE_STAR, Pdevinit,
};
use kernel::dev::acpi::acpige::ACPIGE;
use kernel::dev::acpi::acpimcfg::ACPIMCFG;
use kernel::dev::acpi::ipmi_acpi::IPMI_ACPI;
use kernel::dev::arm64::acpi_machdep::AcpiFdtDriver;
use kernel::dev::arm64::acpiiort::ACPIIORT;
use kernel::dev::arm64::acpipci::ACPIPCI;
use kernel::dev::arm64::agintc::{AGINTC_CA, AGINTCMSI_CA};
use kernel::dev::arm64::agtimer::AGTIMER;
use kernel::dev::arm64::ampintc::{AMPINTC_CA, AMPINTCMSI_CA};
use kernel::dev::arm64::cpu::CpuDriver;
use kernel::dev::arm64::efi_machdep::EFI;
use kernel::dev::arm64::mainbus::MAINBUS;
use kernel::dev::arm64::simplebus::SIMPLEBUS;
use kernel::dev::arm64::smmu_acpi::SMMU_ACPI;
use kernel::dev::arm64::smmu_fdt::SMMU_FDT;
use kernel::dev::fdt::gpiokeys::GpiokeysDriver;
use kernel::dev::fdt::ipmi_fdt::IPMI_FDT;
use kernel::dev::fdt::pciecam::PCIECAM;
use kernel::dev::fdt::plgpio::PLGPIO;
use kernel::dev::fdt::plrtc::PLRTC;
use kernel::dev::fdt::psci::PSCI;
use kernel::dev::fdt::simplefb::SimplefbDriver;
use kernel::dev::fdt::virtio_mmio::VIRTIO_MMIO;
use kernel::dev::mii::rgephy::RGEPHY;
use kernel::dev::mii::rlphy::RLPHY;
use kernel::dev::mii::ukphy::UKPHY;
use kernel::dev::pci::ahci_pci::AHCI_PCI;
use kernel::dev::pci::azalia::AZALIA;
use kernel::dev::pci::ehci_pci::EHCI;
use kernel::dev::pci::if_em::EM;
use kernel::dev::pci::if_re_pci::RE;
use kernel::dev::pci::if_vmx::VMX;
use kernel::dev::pci::mpi_pci::MPI;
use kernel::dev::pci::nvme_pci::NVME_PCI;
use kernel::dev::pci::ohci_pci::OHCI;
use kernel::dev::pci::pci::PCI;
use kernel::dev::pci::ppb::PPB;
use kernel::dev::pci::sdhc_pci::SDHC_PCI;
use kernel::dev::pci::uhci_pci::UHCI;
use kernel::dev::pci::virtio_pci::VIRTIO_PCI;
use kernel::dev::pci::xhci_pci::XHCI;
use kernel::dev::pv::if_vio::VIO;
use kernel::dev::pv::vioblk::VIOBLK;
use kernel::dev::pv::viogpu::ViogpuDriver;
use kernel::dev::pv::viomb::VIOMB;
use kernel::dev::pv::viornd::VIORND;
use kernel::dev::pv::vioscsi::VIOSCSI;
use kernel::dev::scsi::scsiconf::SCSIBUS;
use kernel::dev::sdmmc::sdmmc::SDMMC;
use kernel::dev::usb::if_cdce::CDCE;
use kernel::dev::usb::uaudio::UAUDIO;
use kernel::dev::usb::uhidev::UHIDEV;
use kernel::dev::usb::uhub::UHUB;
use kernel::dev::usb::umass::UMASS;
use kernel::dev::usb::usb::USB;
#[cfg(feature = "fuse")]
use kernel::fs::fuse::fuse_device::{NFUSE, fuseattach};
use kernel::net::if_vlan::vlanattach;

/// `mainbus_cd`: the name `cfdata[0]` prints in UKC's listings and the driver
/// `machine::autoconf::mainbus_cd` names; the driver itself is the kernel's
/// (`kernel::dev::arm64::mainbus::MAINBUS`, the row's `Cfdata::native`). Scaffolding
/// (docs/SCAFFOLDING.md) until the machine's table is the kernel's (N9.1).
pub static MAINBUS_CD: Cfdriver = Cfdriver::new(b"mainbus", DV_DULL, 0);

/// `ampintc_cd` and `ampintcmsi_cd`: the names `cfdata[1]` and `cfdata[13]` print in UKC's
/// listings; the drivers are the kernel's (`kernel::dev::arm64::ampintc`, the rows'
/// `Cfdata::native`, N7.2a2). Scaffolding (docs/SCAFFOLDING.md) until the machine's table is
/// the kernel's (N9.1).
pub static AMPINTC_CD: Cfdriver = Cfdriver::new(b"ampintc", DV_DULL, 0);

/// `ampintcmsi_cd`, as [`AMPINTC_CD`].
pub static AMPINTCMSI_CD: Cfdriver = Cfdriver::new(b"ampintcmsi", DV_DULL, 0);

/// `efi_cd`: the name `cfdata[8]` prints in UKC's listings; the driver is the kernel's
/// (`kernel::dev::arm64::efi_machdep::EFI`, the row's `Cfdata::native`, N7.2b2a). Scaffolding
/// (docs/SCAFFOLDING.md) until the machine's table is the kernel's (N9.1).
pub static EFI_CD: Cfdriver = Cfdriver::new(b"efi", DV_DULL, 0);

/// `plrtc_cd`: the name `cfdata[7]` prints in UKC's listings; the driver is the kernel's
/// (`kernel::dev::fdt::plrtc::PLRTC`, the row's `Cfdata::native`, N7.2b2a). Scaffolding
/// (docs/SCAFFOLDING.md) until the machine's table is the kernel's (N9.1).
pub static PLRTC_CD: Cfdriver = Cfdriver::new(b"plrtc", DV_DULL, 0);

/// `agtimer_cd`: the name `cfdata[2]` prints in UKC's listings; the driver is the kernel's
/// (`kernel::dev::arm64::agtimer::AGTIMER`, the row's `Cfdata::native`, N7.2b2b). Scaffolding
/// (docs/SCAFFOLDING.md) until the machine's table is the kernel's (N9.1).
pub static AGTIMER_CD: Cfdriver = Cfdriver::new(b"agtimer", DV_DULL, 0);

/// `cpu_cd`: the name `cfdata[19]` and `cfdata[76]` print in UKC's listings; the driver is the
/// kernel's (`kernel::dev::arm64::cpu::CpuDriver`, the rows' `Cfdata::native`, N7.2c c2).
/// Scaffolding (docs/SCAFFOLDING.md) until the machine's table is the kernel's (N9.1).
pub static CPU_CD: Cfdriver = Cfdriver::new(b"cpu", DV_DULL, 0);

/// The kernel's `cpu(4)` over `bsd`'s glue (its `struct cpu_info` and scheduler state), the
/// attachment both `cpu` rows name: scaffolding until N8/N9 (docs/SCAFFOLDING.md).
static CPU: kernel::dev::device::Typed<CpuDriver<BsdProcGlue>> = kernel::dev::device::Typed::NEW;

/// `psci_cd`: the name `cfdata[29]` prints in UKC's listings; the driver is the kernel's
/// (`kernel::dev::fdt::psci::PSCI`, the row's `Cfdata::native`, N7.2b2a). Scaffolding
/// (docs/SCAFFOLDING.md) until the machine's table is the kernel's (N9.1).
pub static PSCI_CD: Cfdriver = Cfdriver::new(b"psci", DV_DULL, 0);

/// `virtio_cd`: the name `cfdata[3]` and `cfdata[16]` print in UKC's listings, `CD_COCOVM` as
/// the C's; the drivers are the kernel's (`kernel::dev::fdt::virtio_mmio::VIRTIO_MMIO` and
/// `kernel::dev::pci::virtio_pci::VIRTIO_PCI`, the rows' `Cfdata::native`, whose units are one
/// table, `VIRTIO_UNITS`, N7.3d). Scaffolding (docs/SCAFFOLDING.md) until the machine's table is
/// the kernel's (N9.1).
pub static VIRTIO_CD: Cfdriver = Cfdriver::new(b"virtio", DV_DULL, CD_COCOVM);

/// `vio_cd`: the name `cfdata[4]` prints in UKC's listings, `DV_IFNET` and `CD_COCOVM` as the
/// C's; the driver is the kernel's (`kernel::dev::pv::if_vio::VIO`, the row's
/// `Cfdata::native`, N7.3b). Scaffolding (docs/SCAFFOLDING.md) until the machine's table is the
/// kernel's (N9.1).
pub static VIO_CD: Cfdriver = Cfdriver::new(b"vio", DV_IFNET, CD_COCOVM);

/// `vioblk_cd`: the name `cfdata[5]` prints in UKC's listings, `CD_COCOVM` as the C's; the
/// driver is the kernel's (`kernel::dev::pv::vioblk::VIOBLK`, the row's `Cfdata::native`,
/// N7.4c). Scaffolding (docs/SCAFFOLDING.md) until the machine's table is the kernel's (N9.1).
pub static VIOBLK_CD: Cfdriver = Cfdriver::new(b"vioblk", DV_DULL, CD_COCOVM);

/// `scsibus_cd`: the name `cfdata[9]` prints in UKC's listings, `CD_COCOVM` as the C's; the
/// driver is the kernel's (`kernel::dev::scsi::scsiconf::SCSIBUS`, the row's
/// `Cfdata::native`, N7.4f; here since N7.7h, with the SCSI edge gone). Scaffolding
/// (docs/SCAFFOLDING.md) until the machine's table is the kernel's (N9.1).
pub static SCSIBUS_CD: Cfdriver = Cfdriver::new(b"scsibus", DV_DULL, CD_COCOVM);

/// `vioscsi_cd`: the name `cfdata[27]` prints in UKC's listings, `CD_COCOVM` as the C's; the
/// driver is the kernel's (`kernel::dev::pv::vioscsi::VIOSCSI`, the row's `Cfdata::native`,
/// N7.4c). Scaffolding (docs/SCAFFOLDING.md) until the machine's table is the kernel's (N9.1).
pub static VIOSCSI_CD: Cfdriver = Cfdriver::new(b"vioscsi", DV_DULL, CD_COCOVM);

/// `viomb_cd`: the name `cfdata[70]` prints in UKC's listings; the driver is the kernel's
/// (`kernel::dev::pv::viomb::VIOMB`, the row's `Cfdata::native`, N7.3a). Scaffolding
/// (docs/SCAFFOLDING.md) until the machine's table is the kernel's (N9.1).
pub static VIOMB_CD: Cfdriver = Cfdriver::new(b"viomb", DV_DULL, 0);

/// `viornd_cd`: the name `cfdata[71]` prints in UKC's listings, `CD_COCOVM` as the C's; the
/// driver is the kernel's (`kernel::dev::pv::viornd::VIORND`, the row's `Cfdata::native`,
/// N7.3a). Scaffolding (docs/SCAFFOLDING.md) until the machine's table is the kernel's (N9.1).
pub static VIORND_CD: Cfdriver = Cfdriver::new(b"viornd", DV_DULL, CD_COCOVM);

/// `simplefb_cd`: the name `cfdata[33]` prints in UKC's listings; the driver is the kernel's
/// (`kernel::dev::fdt::simplefb::SimplefbDriver`, the row's `Cfdata::native`, N7.9a/c).
/// Scaffolding (docs/SCAFFOLDING.md) until the machine's table is the kernel's (N9.1).
pub static SIMPLEFB_CD: Cfdriver = Cfdriver::new(b"simplefb", DV_DULL, 0);

/// The kernel's simplefb over `bsd`'s glue (the console's `wsdisplay_cnattach`): scaffolding
/// until N8 (docs/SCAFFOLDING.md).
static SIMPLEFB: kernel::dev::device::Typed<SimplefbDriver<BsdProcGlue>> =
    kernel::dev::device::Typed::NEW;

/// `viogpu_cd`: the name `cfdata[72]` prints in UKC's listings; the driver is the kernel's
/// (`kernel::dev::pv::viogpu::ViogpuDriver`, the row's `Cfdata::native`, N7.9a/c).
/// Scaffolding (docs/SCAFFOLDING.md) until the machine's table is the kernel's (N9.1).
pub static VIOGPU_CD: Cfdriver = Cfdriver::new(b"viogpu", DV_DULL, 0);

/// The kernel's viogpu over `bsd`'s glue, as [`SIMPLEFB`].
static VIOGPU: kernel::dev::device::Typed<ViogpuDriver<BsdProcGlue>> =
    kernel::dev::device::Typed::NEW;

/// `plgpio_cd`: the name `cfdata[49]` prints in UKC's listings; the driver is the kernel's
/// (`kernel::dev::fdt::plgpio::PLGPIO`, the row's `Cfdata::native`, N7.12b). Scaffolding
/// (docs/SCAFFOLDING.md) until the machine's table is the kernel's (N9.1).
pub static PLGPIO_CD: Cfdriver = Cfdriver::new(b"plgpio", DV_DULL, 0);

/// `gpiokeys_cd`: the name `cfdata[50]` prints in UKC's listings; the driver is the kernel's
/// (`kernel::dev::fdt::gpiokeys::GpiokeysDriver`, the row's `Cfdata::native`, N7.12b).
/// Scaffolding (docs/SCAFFOLDING.md) until the machine's table is the kernel's (N9.1).
pub static GPIOKEYS_CD: Cfdriver = Cfdriver::new(b"gpiokeys", DV_DULL, 0);

/// The kernel's gpiokeys(4) over `bsd`'s glue (the power button's signal to init):
/// scaffolding until the process glue is the kernel's (docs/SCAFFOLDING.md).
static GPIOKEYS: kernel::dev::device::Typed<GpiokeysDriver<BsdProcGlue>> =
    kernel::dev::device::Typed::NEW;

/// The kernel's acpi(4) attachment (`acpi_fdt`, N7.11a part C) over `bsd`'s glue (the acpi
/// thread's `kthread_create_deferred`, the power button): `cfdata[41]`'s driver since N7.11a
/// part D. Scaffolding until the process glue is the kernel's (docs/SCAFFOLDING.md).
pub static ACPI_FDT: kernel::dev::device::Typed<AcpiFdtDriver<BsdProcGlue>> =
    kernel::dev::device::Typed::NEW;

/// `acpi_cd`, `acpimcfg_cd`, `acpiiort_cd`, `acpipci_cd` and `smmu_cd`: the names
/// `cfdata[41]` to `cfdata[44]`, `cfdata[47]` and `cfdata[48]` print in UKC's listings; the
/// drivers are the kernel's (`kernel::dev::arm64::acpi_machdep`, `kernel::dev::acpi::acpimcfg`,
/// `kernel::dev::arm64::{acpiiort, acpipci, smmu_acpi, smmu_fdt}`, the rows'
/// `Cfdata::native`, N7.11a part D; the stubs moved here from `bsd`'s deleted files).
/// Scaffolding (docs/SCAFFOLDING.md) until the machine's table is the kernel's (N9.1).
pub static ACPI_CD: Cfdriver = Cfdriver::new(b"acpi", DV_DULL, CD_COCOVM);

/// `acpimcfg_cd`, as [`ACPI_CD`].
pub static ACPIMCFG_CD: Cfdriver = Cfdriver::new(b"acpimcfg", DV_DULL, CD_COCOVM);

/// `acpiiort_cd`, as [`ACPI_CD`].
pub static ACPIIORT_CD: Cfdriver = Cfdriver::new(b"acpiiort", DV_DULL, 0);

/// `acpipci_cd`, as [`ACPI_CD`].
pub static ACPIPCI_CD: Cfdriver = Cfdriver::new(b"acpipci", DV_DULL, 0);

/// `smmu_cd`, as [`ACPI_CD`].
pub static SMMU_CD: Cfdriver = Cfdriver::new(b"smmu", DV_DULL, 0);

/// `acpige_cd`: the name `cfdata[77]` prints in UKC's listings; the driver is the kernel's
/// (`kernel::dev::acpi::acpige::ACPIGE`, the row's `Cfdata::native`, N7.14c, written from
/// the C: LZ never ported it). Scaffolding (docs/SCAFFOLDING.md) until the machine's table
/// is the kernel's (N9.1).
pub static ACPIGE_CD: Cfdriver = Cfdriver::new(b"acpige", DV_DULL, 0);

/// `agintc_cd` and `agintcmsi_cd`: the names `cfdata[51]` and `cfdata[52]` print in UKC's
/// listings; the drivers are the kernel's (`kernel::dev::arm64::agintc`, the rows'
/// `Cfdata::native`, N7.2a3). Scaffolding (docs/SCAFFOLDING.md) until the machine's table is
/// the kernel's (N9.1).
pub static AGINTC_CD: Cfdriver = Cfdriver::new(b"agintc", DV_DULL, 0);

/// `agintcmsi_cd`, as [`AGINTC_CD`].
pub static AGINTCMSI_CD: Cfdriver = Cfdriver::new(b"agintcmsi", DV_DULL, 0);

/// `simplebus_cd`: the name `cfdata[12]` prints in UKC's listings; the driver is the kernel's
/// (`kernel::dev::arm64::simplebus::SIMPLEBUS`, the row's `Cfdata::native`, N7.2b1b; the stub
/// moved here from `bsd`'s `simplebus.rs` with that file, N7.2a3). Scaffolding
/// (docs/SCAFFOLDING.md) until the machine's table is the kernel's (N9.1).
pub static SIMPLEBUS_CD: Cfdriver = Cfdriver::new(b"simplebus", DV_DULL, 0);

/// `pciecam_cd`: the name `cfdata[14]` prints in UKC's listings; the driver is the kernel's
/// (`kernel::dev::fdt::pciecam::PCIECAM`, the row's `Cfdata::native`, N7.5d). Scaffolding
/// (docs/SCAFFOLDING.md) until the machine's table is the kernel's (N9.1).
pub static PCIECAM_CD: Cfdriver = Cfdriver::new(b"pciecam", DV_DULL, 0);

/// `pci_cd`: the name `cfdata[15]`, `cfdata[46]` and `cfdata[54]` print in UKC's listings,
/// `CD_COCOVM` as the C's; the driver is the kernel's (`kernel::dev::pci::pci::PCI`, the
/// rows' `Cfdata::native`, N7.5d). Scaffolding (docs/SCAFFOLDING.md) until the machine's
/// table is the kernel's (N9.1).
pub static PCI_CD: Cfdriver = Cfdriver::new(b"pci", DV_DULL, CD_COCOVM);

/// `ppb_cd`: the name `cfdata[53]` prints in UKC's listings, `CD_COCOVM` as the C's; the
/// driver is the kernel's (`kernel::dev::pci::ppb::PPB`, the row's `Cfdata::native`, N7.5d).
/// Scaffolding (docs/SCAFFOLDING.md) until the machine's table is the kernel's (N9.1).
pub static PPB_CD: Cfdriver = Cfdriver::new(b"ppb", DV_DULL, CD_COCOVM);

/// `ahci_cd`: the name `cfdata[30]` prints in UKC's listings; the driver is the kernel's
/// (`kernel::dev::pci::ahci_pci::AHCI_PCI`, the row's `Cfdata::native`, N7.7b). Scaffolding
/// (docs/SCAFFOLDING.md) until the machine's table is the kernel's (N9.1).
pub static AHCI_CD: Cfdriver = Cfdriver::new(b"ahci", DV_DULL, 0);

/// `nvme_cd`: the name `cfdata[31]` prints in UKC's listings; the driver is the kernel's
/// (`kernel::dev::pci::nvme_pci::NVME_PCI`, the row's `Cfdata::native`, N7.7a). Scaffolding
/// (docs/SCAFFOLDING.md) until the machine's table is the kernel's (N9.1).
pub static NVME_CD: Cfdriver = Cfdriver::new(b"nvme", DV_DULL, 0);

/// `xhci_cd`: the name `cfdata[20]` prints in UKC's listings, `CD_SKIPHIBERNATE` as the C's;
/// the driver is the kernel's (`kernel::dev::pci::xhci_pci::XHCI`, the row's
/// `Cfdata::native`, N7.10a). Scaffolding (docs/SCAFFOLDING.md) until the machine's table is
/// the kernel's (N9.1).
pub static XHCI_CD: Cfdriver = Cfdriver::new(b"xhci", DV_DULL, CD_SKIPHIBERNATE);

/// `vmx_cd`: the name `cfdata[39]` prints in UKC's listings; the driver is the kernel's
/// (`kernel::dev::pci::if_vmx::VMX`, the row's `Cfdata::native`, N7.8c). Scaffolding
/// (docs/SCAFFOLDING.md) until the machine's table is the kernel's (N9.1).
pub static VMX_CD: Cfdriver = Cfdriver::new(b"vmx", DV_IFNET, 0);

/// `re_cd`: the name `cfdata[34]` prints in UKC's listings; the driver is the kernel's
/// (`kernel::dev::pci::if_re_pci::RE`, the row's `Cfdata::native`, N7.8a). Scaffolding
/// (docs/SCAFFOLDING.md) until the machine's table is the kernel's (N9.1).
pub static RE_CD: Cfdriver = Cfdriver::new(b"re", DV_IFNET, 0);

/// `em_cd`: the name `cfdata[32]` prints in UKC's listings; the driver is the kernel's
/// (`kernel::dev::pci::if_em::EM`, the row's `Cfdata::native`, N7.8b). Scaffolding
/// (docs/SCAFFOLDING.md) until the machine's table is the kernel's (N9.1).
pub static EM_CD: Cfdriver = Cfdriver::new(b"em", DV_IFNET, 0);

/// `rgephy_cd`: the name `cfdata[35]` prints in UKC's listings; the driver is the kernel's
/// (`kernel::dev::mii::rgephy::RGEPHY`, the row's `Cfdata::native`, N7.8a). Scaffolding
/// (docs/SCAFFOLDING.md) until the machine's table is the kernel's (N9.1).
pub static RGEPHY_CD: Cfdriver = Cfdriver::new(b"rgephy", DV_DULL, 0);

/// `rlphy_cd`: the name `cfdata[36]` prints in UKC's listings; the driver is the kernel's
/// (`kernel::dev::mii::rlphy::RLPHY`, the row's `Cfdata::native`, N7.8a). Scaffolding
/// (docs/SCAFFOLDING.md) until the machine's table is the kernel's (N9.1).
pub static RLPHY_CD: Cfdriver = Cfdriver::new(b"rlphy", DV_DULL, 0);

/// `ukphy_cd`: the name `cfdata[37]` prints in UKC's listings; the driver is the kernel's
/// (`kernel::dev::mii::ukphy::UKPHY`, the row's `Cfdata::native`, N7.8a). Scaffolding
/// (docs/SCAFFOLDING.md) until the machine's table is the kernel's (N9.1).
pub static UKPHY_CD: Cfdriver = Cfdriver::new(b"ukphy", DV_DULL, 0);

/// `mpi_cd`: the name `cfdata[73]` prints in UKC's listings; the driver is the kernel's
/// (`kernel::dev::pci::mpi_pci::MPI`, the row's `Cfdata::native`, N7.7c). Scaffolding
/// (docs/SCAFFOLDING.md) until the machine's table is the kernel's (N9.1).
pub static MPI_CD: Cfdriver = Cfdriver::new(b"mpi", DV_DULL, 0);

/// `sdhc_cd`: the name `cfdata[74]` prints in UKC's listings; the driver is the kernel's
/// (`kernel::dev::pci::sdhc_pci::SDHC_PCI`, the row's `Cfdata::native`, N7.7d). Scaffolding
/// (docs/SCAFFOLDING.md) until the machine's table is the kernel's (N9.1).
pub static SDHC_CD: Cfdriver = Cfdriver::new(b"sdhc", DV_DULL, 0);

/// `sdmmc_cd`: the name `cfdata[75]` prints in UKC's listings; the driver is the kernel's
/// (`kernel::dev::sdmmc::sdmmc::SDMMC`, the row's `Cfdata::native`, N7.7d). Scaffolding
/// (docs/SCAFFOLDING.md) until the machine's table is the kernel's (N9.1).
pub static SDMMC_CD: Cfdriver = Cfdriver::new(b"sdmmc", DV_DULL, 0);

/// `usb_cd`: the name `cfdata[21]` prints in UKC's listings; the driver is the kernel's
/// (`kernel::dev::usb::usb::USB`, the row's `Cfdata::native`, N7.10a). Scaffolding
/// (docs/SCAFFOLDING.md) until the machine's table is the kernel's (N9.1).
pub static USB_CD: Cfdriver = Cfdriver::new(b"usb", DV_DULL, 0);

/// `uhub_cd`: the name `cfdata[22]` and `cfdata[23]` print in UKC's listings; the driver is
/// the kernel's (`kernel::dev::usb::uhub::UHUB`, the rows' `Cfdata::native`, N7.10a).
/// Scaffolding (docs/SCAFFOLDING.md) until the machine's table is the kernel's (N9.1).
pub static UHUB_CD: Cfdriver = Cfdriver::new(b"uhub", DV_DULL, 0);

/// `uhidev_cd`: the name `cfdata[25]` prints in UKC's listings; the driver is the kernel's
/// (`kernel::dev::usb::uhidev::UHIDEV`, the row's `Cfdata::native`, N7.10b). Scaffolding
/// (docs/SCAFFOLDING.md) until the machine's table is the kernel's (N9.1).
pub static UHIDEV_CD: Cfdriver = Cfdriver::new(b"uhidev", DV_DULL, 0);

/// `uaudio_cd`: the name `cfdata[62]` prints in UKC's listings; the driver is the kernel's
/// (`kernel::dev::usb::uaudio::UAUDIO`, the row's `Cfdata::native`, N7.10d). Scaffolding
/// (docs/SCAFFOLDING.md) until the machine's table is the kernel's (N9.1).
pub static UAUDIO_CD: Cfdriver = Cfdriver::new(b"uaudio", DV_DULL, 0);

/// `umass_cd`: the name `cfdata[24]` prints in UKC's listings; the driver is the kernel's
/// (`kernel::dev::usb::umass::UMASS`, the row's `Cfdata::native`, N7.10c). Scaffolding
/// (docs/SCAFFOLDING.md) until the machine's table is the kernel's (N9.1).
pub static UMASS_CD: Cfdriver = Cfdriver::new(b"umass", DV_DULL, 0);

/// `azalia_cd`: the name `cfdata[17]` prints in UKC's listings, `CD_SKIPHIBERNATE` as the
/// C's; the driver is the kernel's (`kernel::dev::pci::azalia::AZALIA`, the row's
/// `Cfdata::native`, N7.12c). Scaffolding (docs/SCAFFOLDING.md) until the machine's table is
/// the kernel's (N9.1).
pub static AZALIA_CD: Cfdriver = Cfdriver::new(b"azalia", DV_DULL, CD_SKIPHIBERNATE);

/// `ehci_cd`: the name `cfdata[64]` prints in UKC's listings, `CD_SKIPHIBERNATE` as the C's;
/// the driver is the kernel's (`kernel::dev::pci::ehci_pci::EHCI`, the row's
/// `Cfdata::native`, N7.10a.e). Scaffolding (docs/SCAFFOLDING.md) until the machine's table
/// is the kernel's (N9.1).
pub static EHCI_CD: Cfdriver = Cfdriver::new(b"ehci", DV_DULL, CD_SKIPHIBERNATE);
/// `uhci_cd`: as `ehci_cd` (above); since N7.10a.u the driver is the kernel's
/// (`kernel::dev::pci::uhci_pci::UHCI`, the row's `Cfdata::native`).
pub static UHCI_CD: Cfdriver = Cfdriver::new(b"uhci", DV_DULL, CD_SKIPHIBERNATE);
/// `ohci_cd`: as `ehci_cd` (above); since N7.10a.o the driver is the kernel's
/// (`kernel::dev::pci::ohci_pci::OHCI`, the row's `Cfdata::native`).
pub static OHCI_CD: Cfdriver = Cfdriver::new(b"ohci", DV_DULL, CD_SKIPHIBERNATE);

/// `cdce_cd`: the name `cfdata[67]` prints in UKC's listings, `DV_IFNET` as the C's; the
/// driver is the kernel's (`kernel::dev::usb::if_cdce::CDCE`, the row's `Cfdata::native`,
/// N7.10e). Scaffolding (docs/SCAFFOLDING.md) until the machine's table is the kernel's (N9.1).
pub static CDCE_CD: Cfdriver = Cfdriver::new(b"cdce", DV_IFNET, 0);

/// `pv[]` for children of the `fdt` attribute: `mainbus0` (`cfdata[0]`), `ampintc*`
/// (`cfdata[1]`), `simplebus*` (`cfdata[12]`) and `agintc*` (`cfdata[51]`).
const PV_FDT: &[i16] = &[0, 1, 12, 51];

/// `pv[]` for children of `mainbus0` (`cfdata[0]`) through `mainbus` itself.
const PV_MAINBUS: &[i16] = &[0];

/// `loc[]` of `early 1`.
const LOC_EARLY_1: &[i64] = &[1];

/// `loc[]` of `early 0`, the default.
const LOC_EARLY_0: &[i64] = &[0];

/// `pv[]` for children of `virtio*` (`cfdata[3]` at fdt, `cfdata[16]` at pci).
const PV_VIRTIO: &[i16] = &[3, 16];

/// `pv[]` for children of `pciecam*` (`cfdata[14]`) through the `pcibus` attribute.
const PV_PCIECAM: &[i16] = &[14];

/// `loc[]` of an entry at `pcibus` with the default `bus = -1` (`conf/files`: `define pcibus
/// {[bus = -1]}`).
const LOC_PCIBUS_UNK: &[i64] = &[-1];

/// `pv[]` for children of `pci*` (`cfdata[15]` at pciecam, `cfdata[46]` at acpipci,
/// `cfdata[54]` at ppb).
const PV_PCI: &[i16] = &[15, 46, 54];

/// `pv[]` for children of `ppb*` (`cfdata[53]`) through the `pcibus` attribute.
const PV_PPB: &[i16] = &[53];

/// `pv[]` for children of `acpi0` (`cfdata[41]`).
const PV_ACPI: &[i16] = &[41];

/// `pv[]` for children of `acpipci*` (`cfdata[44]`) through the `pcibus` attribute.
const PV_ACPIPCI: &[i16] = &[44];

/// `pv[]` for children of `acpiiort*` (`cfdata[43]`).
const PV_ACPIIORT: &[i16] = &[43];

/// `loc[]` of an entry at `pci` with the defaults `dev = -1, function = -1` (`conf/files`:
/// `device pci {[dev = -1], [function = -1]}`).
const LOC_PCI_UNK: &[i64] = &[-1, -1];

/// `pv[]` for children of the `usbus` attribute, carried by `xhci*` (`cfdata[20]`), `ehci*`
/// (`cfdata[64]`), `uhci*` (`cfdata[65]`) and `ohci*` (`cfdata[66]`): `usb* at xhci?`, `usb* at ehci?`, `usb* at
/// uhci?` and `usb* at ohci?` are one entry, as config(8) merges them.
const PV_USBUS: &[i16] = &[20, 64, 65, 66];

/// `pv[]` for children of `usb*` (`cfdata[21]`).
const PV_USB: &[i16] = &[21];

/// `pv[]` for children of the `uhub` attribute, carried by both `uhub*` entries
/// (`cfdata[22]`, `cfdata[23]`).
const PV_UHUB: &[i16] = &[22, 23];

/// `loc[]` of an entry at `uhub` with the defaults `port = -1, configuration = -1,
/// interface = -1, vendor = -1, product = -1, release = -1` (`dev/usb/files.usb`: `device
/// uhub {[port = -1], ...}`).
const LOC_UHUB_UNK: &[i64] = &[-1, -1, -1, -1, -1, -1];

/// `pv[]` for children of `uhidev*` (`cfdata[25]`): the `uhidbus` attribute (`files.usb`:
/// `define uhidbus {[reportid = -1]}`) is carried by `uhidev` alone here.
const PV_UHIDEV: &[i16] = &[25];

/// `loc[]` of an entry at `uhidbus` with the default `reportid = -1`.
const LOC_UHIDBUS_UNK: &[i64] = &[-1];

/// `pv[]` for children of the `audio` attribute, carried by `azalia*` (`cfdata[17]`) and
/// `uaudio*` (`cfdata[62]`): `config(8)` merges `audio* at azalia?` and `audio* at
/// uaudio?` into one entry.
const PV_AZALIA: &[i16] = &[17, 62];

/// `pv[]` for children of the `scsi` attribute, carried by `vioblk*` (`cfdata[5]`),
/// `softraid0` (`cfdata[11]`), `umass*` (`cfdata[24]`), `vioscsi*` (`cfdata[27]`), `ahci*`
/// (`cfdata[30]`, through atascsi), `nvme*` (`cfdata[31]`) and, M16a, `mpi*` (`cfdata[73]`)
/// and `sdmmc*` (`cfdata[75]`).
const PV_VIOBLK: &[i16] = &[5, 11, 24, 27, 30, 31, 73, 75];

/// `pv[]` for children of `sdhc*` (`cfdata[74]`) through the `sdmmcbus` attribute
/// (`conf/files`: `define sdmmcbus {}`, no locators).
const PV_SDHC: &[i16] = &[74];

/// `pv[]` for children of `scsibus*` (`cfdata[9]`).
const PV_SCSIBUS: &[i16] = &[9];

/// `loc[]` of an entry at `scsibus` with the defaults `target = -1, lun = -1`
/// (`scsi/files.scsi`: `device scsibus {[target = -1], [lun = -1]}`).
const LOC_SCSIBUS_UNK: &[i64] = &[-1, -1];

/// `pv[]` for children of the `mii` attribute, carried by `re*` (`cfdata[34]`).
const PV_MII: &[i16] = &[34];

/// `loc[]` of an entry at `mii` with the default `phy = -1` (`conf/files`: `define mii {[phy =
/// -1]}`).
const LOC_MII_UNK: &[i64] = &[-1];

/// `pv[]` for children of the `wsemuldisplaydev` attribute: `simplefb*` (`cfdata[33]`) and
/// `viogpu*` (`cfdata[72]`, M16d): `config(8)` merges `wsdisplay* at simplefb?` and
/// `wsdisplay* at viogpu?` into one entry.
const PV_SIMPLEFB: &[i16] = &[33, 72];

/// `loc[]` of an entry at `wsemuldisplaydev` with the defaults `console = -1, primary = -1,
/// mux = 1` (`conf/files`: `define wsemuldisplaydev {[console = -1], [primary = -1], [mux =
/// 1]}`).
const LOC_WSEMULDISPLAYDEV_UNK: &[i64] = &[-1, -1, 1];

/// `pv[]` for children of `ukbd*` (`cfdata[26]`): the `wskbddev` attribute.
const PV_UKBD: &[i16] = &[26];

/// `loc[]` of `wskbd* at ukbd? mux 1`: `console = -1` (`conf/files`: `define wskbddev
/// {[console = -1], [mux = 1]}`), `mux 1`.
const LOC_WSKBDDEV_MUX1: &[i64] = &[-1, 1];

/// `pv[]` for children of `ums*` (`cfdata[57]`): the `wsmousedev` attribute.
const PV_UMS: &[i16] = &[57];

/// `pv[]` for children of `uwacom*` (`cfdata[59]`): the `wsmousedev` attribute.
const PV_UWACOM: &[i16] = &[59];

/// `loc[]` of `wsmouse* at ums? mux 0` and `wsmouse* at uwacom? mux 0`: `mux = 0` (`conf/files`:
/// `define wsmousedev {[mux = 0]}`).
const LOC_WSMOUSEDEV_MUX0: &[i64] = &[0];

// `cf_locnames`: where an entry's run of locator names starts in `LOCNAMP`; an entry without
// locators has 0, the empty run at `LOCNAMP[0]`.
/// `cf_locnames` of an entry at `fdt`: `early`.
const LN_FDT: i32 = 1;
/// `cf_locnames` of an entry at `scsibus`: `target`, `lun`.
const LN_SCSIBUS: i32 = 3;
/// `cf_locnames` of an entry at `pcibus`: `bus`.
const LN_PCIBUS: i32 = 6;
/// `cf_locnames` of an entry at `pci`: `dev`, `function`.
const LN_PCI: i32 = 8;
/// `cf_locnames` of an entry at `uhub`: `port`, `configuration`, `interface`, `vendor`, `product`, `release`.
const LN_UHUB: i32 = 11;
/// `cf_locnames` of an entry at `uhidbus`: `reportid`.
const LN_UHIDBUS: i32 = 18;
/// `cf_locnames` of an entry at `mii`: `phy`.
const LN_MII: i32 = 20;
/// `cf_locnames` of an entry at `wsemuldisplaydev`: `console`, `primary`, `mux`.
const LN_WSEMULDISPLAYDEV: i32 = 22;
/// `cf_locnames` of an entry at `wskbddev`: `console`, `mux`.
const LN_WSKBDDEV: i32 = 26;
/// `cf_locnames` of an entry at `wsmousedev`: `mux`.
const LN_WSMOUSEDEV: i32 = 29;
/// `cf_locnames` of an entry at `ucombus`: `portno`.
const LN_UCOMBUS: i32 = 31;

/// `pv[]` for children of `uftdi*` (`cfdata[68]`): the `ucombus` attribute (`files.usb`:
/// `define ucombus {[portno = -1]}`) is carried by `uftdi` alone here.
const PV_UFTDI: &[i16] = &[68];

/// `loc[]` of an entry at `ucombus` with the default `portno = -1`.
const LOC_UCOMBUS_UNK: &[i64] = &[-1];

/// `{0}`: the free slots `config(8)` leaves at the end of `cfdata[]` for UKC's `add`.
const NFREE: usize = 8;

/// How many `cfdata[]` entries: `cpu*` comes with `MULTIPROCESSOR` (`GENERIC.MP`).
const NCFDATA: usize = if cfg!(feature = "multiprocessor") {
    78
} else {
    77
};

/// `cfdata[]`, edited by UKC (`boot -c`) before autoconfiguration reads it
/// (`machine::autoconf::ioconf_mut`).
pub static CFDATA: StaticCell<[Cfdata; NCFDATA + NFREE]> = StaticCell::new([
    // 0: mainbus0 at root (the kernel's driver, N7.2b1b)
    Cfdata::new(
        &CFATTACH_NATIVE,
        &MAINBUS_CD,
        0,
        FSTATE_NOTFOUND,
        &[],
        0,
        &[],
        0,
        0,
    )
    .native(&MAINBUS),
    // 1: ampintc* at fdt? early 1 (the kernel's driver, N7.2a2)
    Cfdata::new(
        &CFATTACH_NATIVE,
        &AMPINTC_CD,
        0,
        FSTATE_STAR,
        LOC_EARLY_1,
        0,
        PV_FDT,
        LN_FDT,
        0,
    )
    .native(&AMPINTC_CA),
    // 2: agtimer* at fdt? (the kernel's driver, N7.2b2b)
    Cfdata::new(
        &CFATTACH_NATIVE,
        &AGTIMER_CD,
        0,
        FSTATE_STAR,
        LOC_EARLY_0,
        0,
        PV_FDT,
        LN_FDT,
        0,
    )
    .native(&AGTIMER),
    // 3: virtio* at fdt? (the kernel's driver, N7.3d)
    Cfdata::new(
        &CFATTACH_NATIVE,
        &VIRTIO_CD,
        0,
        FSTATE_STAR,
        LOC_EARLY_0,
        0,
        PV_FDT,
        LN_FDT,
        0,
    )
    .native(&VIRTIO_MMIO),
    // 4: vio* at virtio? (the kernel's driver, N7.3b)
    Cfdata::new(
        &CFATTACH_NATIVE,
        &VIO_CD,
        0,
        FSTATE_STAR,
        &[],
        0,
        PV_VIRTIO,
        0,
        0,
    )
    .native(&VIO),
    // 5: vioblk* at virtio? (the kernel's driver, N7.4c)
    Cfdata::new(
        &CFATTACH_NATIVE,
        &VIOBLK_CD,
        0,
        FSTATE_STAR,
        &[],
        0,
        PV_VIRTIO,
        0,
        0,
    )
    .native(&VIOBLK),
    // 6: pluart* at fdt? (the kernel's driver, N7.3c)
    Cfdata::new(
        &CFATTACH_NATIVE,
        &PLUART_CD,
        0,
        FSTATE_STAR,
        LOC_EARLY_0,
        0,
        PV_FDT,
        LN_FDT,
        0,
    )
    .native(&PLUART_FDT),
    // 7: plrtc* at fdt? (the kernel's driver, N7.2b2a)
    Cfdata::new(
        &CFATTACH_NATIVE,
        &PLRTC_CD,
        0,
        FSTATE_STAR,
        LOC_EARLY_0,
        0,
        PV_FDT,
        LN_FDT,
        0,
    )
    .native(&PLRTC),
    // 8: efi0 at mainbus? (the kernel's driver, N7.2b2a)
    Cfdata::new(
        &CFATTACH_NATIVE,
        &EFI_CD,
        0,
        FSTATE_NOTFOUND,
        &[],
        0,
        PV_MAINBUS,
        0,
        0,
    )
    .native(&EFI),
    // 9: scsibus* at scsi? (vioblk, umass, vioscsi, ahci, nvme, mpi, sdmmc), and at softraid? (GENERIC's `scsibus* at
    // softraid?`) (the kernel's driver, N7.4f)
    Cfdata::new(
        &CFATTACH_NATIVE,
        &SCSIBUS_CD,
        0,
        FSTATE_STAR,
        &[],
        0,
        PV_VIOBLK,
        0,
        0,
    )
    .native(&SCSIBUS),
    // 10: sd* at scsibus? (the kernel's driver, N7.4f)
    Cfdata::new(
        &CFATTACH_NATIVE,
        &SD_CD,
        0,
        FSTATE_STAR,
        LOC_SCSIBUS_UNK,
        0,
        PV_SCSIBUS,
        LN_SCSIBUS,
        0,
    )
    .native(&SD),
    // 11: softraid0 at root (the kernel's driver, N7.7f)
    Cfdata::new(
        &CFATTACH_NATIVE,
        &SOFTRAID_CD,
        0,
        FSTATE_NOTFOUND,
        &[],
        0,
        &[],
        0,
        0,
    )
    .native(&SOFTRAID),
    // 12: simplebus* at fdt? (the kernel's driver, N7.2b1b)
    Cfdata::new(
        &CFATTACH_NATIVE,
        &SIMPLEBUS_CD,
        0,
        FSTATE_STAR,
        LOC_EARLY_0,
        0,
        PV_FDT,
        LN_FDT,
        0,
    )
    .native(&SIMPLEBUS),
    // 13: ampintcmsi* at fdt? early 1 (the kernel's driver, N7.2a2)
    Cfdata::new(
        &CFATTACH_NATIVE,
        &AMPINTCMSI_CD,
        0,
        FSTATE_STAR,
        LOC_EARLY_1,
        0,
        PV_FDT,
        LN_FDT,
        0,
    )
    .native(&AMPINTCMSI_CA),
    // 14: pciecam* at fdt?
    Cfdata::new(
        &CFATTACH_NATIVE,
        &PCIECAM_CD,
        0,
        FSTATE_STAR,
        LOC_EARLY_0,
        0,
        PV_FDT,
        LN_FDT,
        0,
    )
    .native(&PCIECAM),
    // 15: pci* at pciecam?
    Cfdata::new(
        &CFATTACH_NATIVE,
        &PCI_CD,
        0,
        FSTATE_STAR,
        LOC_PCIBUS_UNK,
        0,
        PV_PCIECAM,
        LN_PCIBUS,
        0,
    )
    .native(&PCI),
    // 16: virtio* at pci? (the kernel's driver, N7.3d)
    Cfdata::new(
        &CFATTACH_NATIVE,
        &VIRTIO_CD,
        0,
        FSTATE_STAR,
        LOC_PCI_UNK,
        0,
        PV_PCI,
        LN_PCI,
        0,
    )
    .native(&VIRTIO_PCI),
    // 17: azalia* at pci? (the kernel's driver, N7.12c)
    Cfdata::new(
        &CFATTACH_NATIVE,
        &AZALIA_CD,
        0,
        FSTATE_STAR,
        LOC_PCI_UNK,
        0,
        PV_PCI,
        LN_PCI,
        0,
    )
    .native(&AZALIA),
    // 18: audio* at azalia?, audio* at uaudio? (the kernel's driver, N7.12a)
    Cfdata::new(
        &CFATTACH_NATIVE,
        &AUDIO_CD,
        0,
        FSTATE_STAR,
        &[],
        0,
        PV_AZALIA,
        0,
        0,
    )
    .native(&AUDIO),
    // 19: cpu0 at mainbus? (the kernel's driver, N7.2c c2)
    Cfdata::new(
        &CFATTACH_NATIVE,
        &CPU_CD,
        0,
        FSTATE_NOTFOUND,
        &[],
        0,
        PV_MAINBUS,
        0,
        0,
    )
    .native(&CPU),
    // 20: xhci* at pci?
    Cfdata::new(
        &CFATTACH_NATIVE,
        &XHCI_CD,
        0,
        FSTATE_STAR,
        LOC_PCI_UNK,
        0,
        PV_PCI,
        LN_PCI,
        0,
    )
    .native(&XHCI),
    // 21: usb* at xhci?, usb* at ehci?, usb* at uhci?, usb* at ohci?
    Cfdata::new(
        &CFATTACH_NATIVE,
        &USB_CD,
        0,
        FSTATE_STAR,
        &[],
        0,
        PV_USBUS,
        0,
        0,
    )
    .native(&USB),
    // 22: uhub* at usb?
    Cfdata::new(
        &CFATTACH_NATIVE,
        &UHUB_CD,
        0,
        FSTATE_STAR,
        &[],
        0,
        PV_USB,
        0,
        0,
    )
    .native(&UHUB),
    // 23: uhub* at uhub?
    Cfdata::new(
        &CFATTACH_NATIVE,
        &UHUB_CD,
        0,
        FSTATE_STAR,
        LOC_UHUB_UNK,
        0,
        PV_UHUB,
        LN_UHUB,
        0,
    )
    .native(&UHUB),
    // 24: umass* at uhub?
    Cfdata::new(
        &CFATTACH_NATIVE,
        &UMASS_CD,
        0,
        FSTATE_STAR,
        LOC_UHUB_UNK,
        0,
        PV_UHUB,
        LN_UHUB,
        0,
    )
    .native(&UMASS),
    // 25: uhidev* at uhub? (the kernel's driver, N7.10b)
    Cfdata::new(
        &CFATTACH_NATIVE,
        &UHIDEV_CD,
        0,
        FSTATE_STAR,
        LOC_UHUB_UNK,
        0,
        PV_UHUB,
        LN_UHUB,
        0,
    )
    .native(&UHIDEV),
    // 26: ukbd* at uhidev? (the kernel's driver, N7.10b)
    Cfdata::new(
        &CFATTACH_NATIVE,
        &UKBD_CD,
        0,
        FSTATE_STAR,
        LOC_UHIDBUS_UNK,
        0,
        PV_UHIDEV,
        LN_UHIDBUS,
        0,
    )
    .native(&UKBD),
    // 27: vioscsi* at virtio? (the kernel's driver, N7.4c)
    Cfdata::new(
        &CFATTACH_NATIVE,
        &VIOSCSI_CD,
        0,
        FSTATE_STAR,
        &[],
        0,
        PV_VIRTIO,
        0,
        0,
    )
    .native(&VIOSCSI),
    // 28: cd* at scsibus? (the kernel's driver, N7.4f)
    Cfdata::new(
        &CFATTACH_NATIVE,
        &CD_CD,
        0,
        FSTATE_STAR,
        LOC_SCSIBUS_UNK,
        0,
        PV_SCSIBUS,
        LN_SCSIBUS,
        0,
    )
    .native(&CD),
    // 29: psci* at fdt? early 1 (the kernel's driver, N7.2b2a)
    Cfdata::new(
        &CFATTACH_NATIVE,
        &PSCI_CD,
        0,
        FSTATE_STAR,
        LOC_EARLY_1,
        0,
        PV_FDT,
        LN_FDT,
        0,
    )
    .native(&PSCI),
    // 30: ahci* at pci? flags 0x0000
    Cfdata::new(
        &CFATTACH_NATIVE,
        &AHCI_CD,
        0,
        FSTATE_STAR,
        LOC_PCI_UNK,
        0,
        PV_PCI,
        LN_PCI,
        0,
    )
    .native(&AHCI_PCI),
    // 31: nvme* at pci?
    Cfdata::new(
        &CFATTACH_NATIVE,
        &NVME_CD,
        0,
        FSTATE_STAR,
        LOC_PCI_UNK,
        0,
        PV_PCI,
        LN_PCI,
        0,
    )
    .native(&NVME_PCI),
    // 32: em* at pci? (the kernel's driver, N7.8b)
    Cfdata::new(
        &CFATTACH_NATIVE,
        &EM_CD,
        0,
        FSTATE_STAR,
        LOC_PCI_UNK,
        0,
        PV_PCI,
        LN_PCI,
        0,
    )
    .native(&EM),
    // 33: simplefb* at fdt? (the kernel's driver, N7.9a/c)
    Cfdata::new(
        &CFATTACH_NATIVE,
        &SIMPLEFB_CD,
        0,
        FSTATE_STAR,
        LOC_EARLY_0,
        0,
        PV_FDT,
        LN_FDT,
        0,
    )
    .native(&SIMPLEFB),
    // 34: re* at pci? (the kernel's driver, N7.8a)
    Cfdata::new(
        &CFATTACH_NATIVE,
        &RE_CD,
        0,
        FSTATE_STAR,
        LOC_PCI_UNK,
        0,
        PV_PCI,
        LN_PCI,
        0,
    )
    .native(&RE),
    // 35: rgephy* at mii? (the kernel's driver, N7.8a)
    Cfdata::new(
        &CFATTACH_NATIVE,
        &RGEPHY_CD,
        0,
        FSTATE_STAR,
        LOC_MII_UNK,
        0,
        PV_MII,
        LN_MII,
        0,
    )
    .native(&RGEPHY),
    // 36: rlphy* at mii? (the kernel's driver, N7.8a)
    Cfdata::new(
        &CFATTACH_NATIVE,
        &RLPHY_CD,
        0,
        FSTATE_STAR,
        LOC_MII_UNK,
        0,
        PV_MII,
        LN_MII,
        0,
    )
    .native(&RLPHY),
    // 37: ukphy* at mii? (the kernel's driver, N7.8a)
    Cfdata::new(
        &CFATTACH_NATIVE,
        &UKPHY_CD,
        0,
        FSTATE_STAR,
        LOC_MII_UNK,
        0,
        PV_MII,
        LN_MII,
        0,
    )
    .native(&UKPHY),
    // 38: wsdisplay* at simplefb?, wsdisplay* at viogpu? (the kernel's driver, N7.9b5)
    Cfdata::new(
        &CFATTACH_NATIVE,
        &WSDISPLAY_CD,
        0,
        FSTATE_STAR,
        LOC_WSEMULDISPLAYDEV_UNK,
        0,
        PV_SIMPLEFB,
        LN_WSEMULDISPLAYDEV,
        0,
    )
    .native(&WSDISPLAY),
    // 39: vmx* at pci? (the kernel's driver, N7.8c)
    Cfdata::new(
        &CFATTACH_NATIVE,
        &VMX_CD,
        0,
        FSTATE_STAR,
        LOC_PCI_UNK,
        0,
        PV_PCI,
        LN_PCI,
        0,
    )
    .native(&VMX),
    // 40: wskbd* at ukbd? mux 1 (the kernel's driver, N7.9b5)
    Cfdata::new(
        &CFATTACH_NATIVE,
        &WSKBD_CD,
        0,
        FSTATE_STAR,
        LOC_WSKBDDEV_MUX1,
        0,
        PV_UKBD,
        LN_WSKBDDEV,
        0,
    )
    .native(&WSKBD),
    // 41: acpi0 at mainbus? (attach acpi at fdt with acpi_fdt; the kernel's driver, N7.11a)
    Cfdata::new(
        &CFATTACH_NATIVE,
        &ACPI_CD,
        0,
        FSTATE_NOTFOUND,
        LOC_EARLY_0,
        0,
        PV_MAINBUS,
        LN_FDT,
        0,
    )
    .native(&ACPI_FDT),
    // 42: acpimcfg* at acpi? (the kernel's driver, N7.11a)
    Cfdata::new(
        &CFATTACH_NATIVE,
        &ACPIMCFG_CD,
        0,
        FSTATE_STAR,
        &[],
        0,
        PV_ACPI,
        0,
        0,
    )
    .native(&ACPIMCFG),
    // 43: acpiiort* at acpi? (the kernel's driver, N7.11a)
    Cfdata::new(
        &CFATTACH_NATIVE,
        &ACPIIORT_CD,
        0,
        FSTATE_STAR,
        &[],
        0,
        PV_ACPI,
        0,
        0,
    )
    .native(&ACPIIORT),
    // 44: acpipci* at acpi? (the kernel's driver, N7.11a)
    Cfdata::new(
        &CFATTACH_NATIVE,
        &ACPIPCI_CD,
        0,
        FSTATE_STAR,
        &[],
        0,
        PV_ACPI,
        0,
        0,
    )
    .native(&ACPIPCI),
    // 45: pluart* at acpi? (the kernel's driver, N7.11a; its own since N7.14b)
    Cfdata::new(
        &CFATTACH_NATIVE,
        &PLUART_CD,
        0,
        FSTATE_STAR,
        &[],
        0,
        PV_ACPI,
        0,
        0,
    )
    .native(&PLUART_ACPI),
    // 46: pci* at acpipci?
    Cfdata::new(
        &CFATTACH_NATIVE,
        &PCI_CD,
        0,
        FSTATE_STAR,
        LOC_PCIBUS_UNK,
        0,
        PV_ACPIPCI,
        LN_PCIBUS,
        0,
    )
    .native(&PCI),
    // 47: smmu* at acpiiort? (the kernel's driver, N7.11a)
    Cfdata::new(
        &CFATTACH_NATIVE,
        &SMMU_CD,
        0,
        FSTATE_STAR,
        &[],
        0,
        PV_ACPIIORT,
        0,
        0,
    )
    .native(&SMMU_ACPI),
    // 48: smmu* at fdt? (the kernel's driver, N7.11b; `smmu_cd` shared with row 47)
    Cfdata::new(
        &CFATTACH_NATIVE,
        &SMMU_CD,
        0,
        FSTATE_STAR,
        LOC_EARLY_0,
        0,
        PV_FDT,
        LN_FDT,
        0,
    )
    .native(&SMMU_FDT),
    // 49: plgpio* at fdt? early 1 (the kernel's driver, N7.12b)
    Cfdata::new(
        &CFATTACH_NATIVE,
        &PLGPIO_CD,
        0,
        FSTATE_STAR,
        LOC_EARLY_1,
        0,
        PV_FDT,
        LN_FDT,
        0,
    )
    .native(&PLGPIO),
    // 50: gpiokeys* at fdt? (the kernel's driver, N7.12b)
    Cfdata::new(
        &CFATTACH_NATIVE,
        &GPIOKEYS_CD,
        0,
        FSTATE_STAR,
        LOC_EARLY_0,
        0,
        PV_FDT,
        LN_FDT,
        0,
    )
    .native(&GPIOKEYS),
    // 51: agintc* at fdt? early 1 (the kernel's driver, N7.2a3)
    Cfdata::new(
        &CFATTACH_NATIVE,
        &AGINTC_CD,
        0,
        FSTATE_STAR,
        LOC_EARLY_1,
        0,
        PV_FDT,
        LN_FDT,
        0,
    )
    .native(&AGINTC_CA),
    // 52: agintcmsi* at fdt? early 1 (the kernel's driver, N7.2a3)
    Cfdata::new(
        &CFATTACH_NATIVE,
        &AGINTCMSI_CD,
        0,
        FSTATE_STAR,
        LOC_EARLY_1,
        0,
        PV_FDT,
        LN_FDT,
        0,
    )
    .native(&AGINTCMSI_CA),
    // 53: ppb* at pci?
    Cfdata::new(
        &CFATTACH_NATIVE,
        &PPB_CD,
        0,
        FSTATE_STAR,
        LOC_PCI_UNK,
        0,
        PV_PCI,
        LN_PCI,
        0,
    )
    .native(&PPB),
    // 54: pci* at ppb?
    Cfdata::new(
        &CFATTACH_NATIVE,
        &PCI_CD,
        0,
        FSTATE_STAR,
        LOC_PCIBUS_UNK,
        0,
        PV_PPB,
        LN_PCIBUS,
        0,
    )
    .native(&PCI),
    // 55: ipmi* at acpi? (the kernel's driver, N7.11a; `ipmi_cd` shared with row 56)
    Cfdata::new(
        &CFATTACH_NATIVE,
        &IPMI_CD,
        0,
        FSTATE_STAR,
        &[],
        0,
        PV_ACPI,
        0,
        0,
    )
    .native(&IPMI_ACPI),
    // 56: ipmi* at fdt? (the kernel's driver, N7.12b)
    Cfdata::new(
        &CFATTACH_NATIVE,
        &IPMI_CD,
        0,
        FSTATE_STAR,
        LOC_EARLY_0,
        0,
        PV_FDT,
        LN_FDT,
        0,
    )
    .native(&IPMI_FDT),
    // 57: ums* at uhidev? (the kernel's driver, N7.10b)
    Cfdata::new(
        &CFATTACH_NATIVE,
        &UMS_CD,
        0,
        FSTATE_STAR,
        LOC_UHIDBUS_UNK,
        0,
        PV_UHIDEV,
        LN_UHIDBUS,
        0,
    )
    .native(&UMS),
    // 58: wsmouse* at ums? mux 0 (the kernel's driver, N7.9b5)
    Cfdata::new(
        &CFATTACH_NATIVE,
        &WSMOUSE_CD,
        0,
        FSTATE_STAR,
        LOC_WSMOUSEDEV_MUX0,
        0,
        PV_UMS,
        LN_WSMOUSEDEV,
        0,
    )
    .native(&WSMOUSE),
    // 59: uwacom* at uhidev? (the kernel's driver, N7.10b)
    Cfdata::new(
        &CFATTACH_NATIVE,
        &UWACOM_CD,
        0,
        FSTATE_STAR,
        LOC_UHIDBUS_UNK,
        0,
        PV_UHIDEV,
        LN_UHIDBUS,
        0,
    )
    .native(&UWACOM),
    // 60: wsmouse* at uwacom? mux 0 (the kernel's driver, N7.9b5)
    Cfdata::new(
        &CFATTACH_NATIVE,
        &WSMOUSE_CD,
        0,
        FSTATE_STAR,
        LOC_WSMOUSEDEV_MUX0,
        0,
        PV_UWACOM,
        LN_WSMOUSEDEV,
        0,
    )
    .native(&WSMOUSE),
    // 61: uhid* at uhidev? (the kernel's driver, N7.10b)
    Cfdata::new(
        &CFATTACH_NATIVE,
        &UHID_CD,
        0,
        FSTATE_STAR,
        LOC_UHIDBUS_UNK,
        0,
        PV_UHIDEV,
        LN_UHIDBUS,
        0,
    )
    .native(&UHID),
    // 62: uaudio* at uhub? (the kernel's driver, N7.10d)
    Cfdata::new(
        &CFATTACH_NATIVE,
        &UAUDIO_CD,
        0,
        FSTATE_STAR,
        LOC_UHUB_UNK,
        0,
        PV_UHUB,
        LN_UHUB,
        0,
    )
    .native(&UAUDIO),
    // 63: ugen* at uhub?
    Cfdata::new(
        &CFATTACH_NATIVE,
        &UGEN_CD,
        0,
        FSTATE_STAR,
        LOC_UHUB_UNK,
        0,
        PV_UHUB,
        LN_UHUB,
        0,
    )
    .native(&UGEN),
    // 64: ehci* at pci?
    Cfdata::new(
        &CFATTACH_NATIVE,
        &EHCI_CD,
        0,
        FSTATE_STAR,
        LOC_PCI_UNK,
        0,
        PV_PCI,
        LN_PCI,
        0,
    )
    .native(&EHCI),
    // 65: uhci* at pci?
    Cfdata::new(
        &CFATTACH_NATIVE,
        &UHCI_CD,
        0,
        FSTATE_STAR,
        LOC_PCI_UNK,
        0,
        PV_PCI,
        LN_PCI,
        0,
    )
    .native(&UHCI),
    // 66: ohci* at pci?
    Cfdata::new(
        &CFATTACH_NATIVE,
        &OHCI_CD,
        0,
        FSTATE_STAR,
        LOC_PCI_UNK,
        0,
        PV_PCI,
        LN_PCI,
        0,
    )
    .native(&OHCI),
    // 67: cdce* at uhub?
    Cfdata::new(
        &CFATTACH_NATIVE,
        &CDCE_CD,
        0,
        FSTATE_STAR,
        LOC_UHUB_UNK,
        0,
        PV_UHUB,
        LN_UHUB,
        0,
    )
    .native(&CDCE),
    // 68: uftdi* at uhub? (the kernel's driver, N7.10e)
    Cfdata::new(
        &CFATTACH_NATIVE,
        &UFTDI_CD,
        0,
        FSTATE_STAR,
        LOC_UHUB_UNK,
        0,
        PV_UHUB,
        LN_UHUB,
        0,
    )
    .native(&UFTDI),
    // 69: ucom* at uftdi? (the kernel's driver, N7.10e)
    Cfdata::new(
        &CFATTACH_NATIVE,
        &UCOM_CD,
        0,
        FSTATE_STAR,
        LOC_UCOMBUS_UNK,
        0,
        PV_UFTDI,
        LN_UCOMBUS,
        0,
    )
    .native(&UCOM),
    // 70: viomb* at virtio? (M16d; the kernel's driver, N7.3a)
    Cfdata::new(
        &CFATTACH_NATIVE,
        &VIOMB_CD,
        0,
        FSTATE_STAR,
        &[],
        0,
        PV_VIRTIO,
        0,
        0,
    )
    .native(&VIOMB),
    // 71: viornd* at virtio? (M16d; the kernel's driver, N7.3a)
    Cfdata::new(
        &CFATTACH_NATIVE,
        &VIORND_CD,
        0,
        FSTATE_STAR,
        &[],
        0,
        PV_VIRTIO,
        0,
        0,
    )
    .native(&VIORND),
    // 72: viogpu* at virtio? (M16d; the kernel's driver, N7.9a/c)
    Cfdata::new(
        &CFATTACH_NATIVE,
        &VIOGPU_CD,
        0,
        FSTATE_STAR,
        &[],
        0,
        PV_VIRTIO,
        0,
        0,
    )
    .native(&VIOGPU),
    // 73: mpi* at pci? (M16a; the kernel's driver, N7.7c)
    Cfdata::new(
        &CFATTACH_NATIVE,
        &MPI_CD,
        0,
        FSTATE_STAR,
        LOC_PCI_UNK,
        0,
        PV_PCI,
        LN_PCI,
        0,
    )
    .native(&MPI),
    // 74: sdhc* at pci? (M16a; the kernel's driver, N7.7d)
    Cfdata::new(
        &CFATTACH_NATIVE,
        &SDHC_CD,
        0,
        FSTATE_STAR,
        LOC_PCI_UNK,
        0,
        PV_PCI,
        LN_PCI,
        0,
    )
    .native(&SDHC_PCI),
    // 75: sdmmc* at sdhc? (M16a; the kernel's driver, N7.7d)
    Cfdata::new(
        &CFATTACH_NATIVE,
        &SDMMC_CD,
        0,
        FSTATE_STAR,
        &[],
        0,
        PV_SDHC,
        0,
        0,
    )
    .native(&SDMMC),
    // 76: cpu* at mainbus? (GENERIC.MP; the kernel's driver, N7.2c c2)
    #[cfg(feature = "multiprocessor")]
    Cfdata::new(
        &CFATTACH_NATIVE,
        &CPU_CD,
        1,
        FSTATE_STAR,
        &[],
        0,
        PV_MAINBUS,
        0,
        1,
    )
    .native(&CPU),
    // 77: acpige* at acpi? (N7.14c; the kernel's driver, written from the C)
    Cfdata::new(
        &CFATTACH_NATIVE,
        &ACPIGE_CD,
        0,
        FSTATE_STAR,
        &[],
        0,
        PV_ACPI,
        0,
        0,
    )
    .native(&ACPIGE),
    // The free slots.
    Cfdata::free(),
    Cfdata::free(),
    Cfdata::free(),
    Cfdata::free(),
    Cfdata::free(),
    Cfdata::free(),
    Cfdata::free(),
    Cfdata::free(),
]);

/// `cfroots[]`: `mainbus0`, `softraid0`.
pub static CFROOTS: StaticCell<[i16; 2]> = StaticCell::new([0, 11]);

/// The number of `pdevinit[]` entries.
const NPDEVINIT: usize = 14 + cfg!(feature = "fuse") as usize;

/// `pdevinit[]`: the pseudo-devices of the MI `conf/GENERIC` whose attach functions are
/// ported, in `ioconf.c`'s order (`pseudo-device pf`, `pseudo-device pflog`, `pseudo-device
/// pfsync`, `pseudo-device pflow`, `pseudo-device enc`, `pseudo-device pty 16`, `pseudo-device
/// vnd 4`, `pseudo-device bpfilter`, `pseudo-device loop`, `pseudo-device vlan` (N7.8d, the
/// kernel's vlan(4) and svlan(4)), `pseudo-device wg`, `pseudo-device bio 1`, `pseudo-device fuse` under feature `fuse`; all but pty and vnd with a count of 1), then
/// the machine GENERIC's `pseudo-device wsmux 2` (M13), then `pseudo-device rd 1`, which is not in
/// GENERIC but in the RAMDISK kernels (`arch/arm64/conf/RAMDISK*`): this kernel boots its root
/// from rd0a (M8).
pub static PDEVINIT: StaticCell<[Pdevinit; NPDEVINIT]> = StaticCell::new([
    Pdevinit {
        pdev_attach: pfattach,
        pdev_count: 1,
    },
    Pdevinit {
        pdev_attach: pflogattach,
        pdev_count: 1,
    },
    Pdevinit {
        pdev_attach: pfsyncattach,
        pdev_count: 1,
    },
    Pdevinit {
        pdev_attach: pflowattach,
        pdev_count: 1,
    },
    Pdevinit {
        pdev_attach: encattach,
        pdev_count: 1,
    },
    Pdevinit {
        pdev_attach: ptyattach,
        pdev_count: 16,
    },
    Pdevinit {
        pdev_attach: vndattach,
        pdev_count: NVND,
    },
    Pdevinit {
        pdev_attach: bpfilterattach,
        pdev_count: 1,
    },
    Pdevinit {
        pdev_attach: loopattach,
        pdev_count: 1,
    },
    Pdevinit {
        pdev_attach: vlanattach::<BsdProcGlue>,
        pdev_count: 1,
    },
    Pdevinit {
        pdev_attach: wgattach,
        pdev_count: 1,
    },
    Pdevinit {
        pdev_attach: bioattach,
        pdev_count: 1,
    },
    #[cfg(feature = "fuse")]
    Pdevinit {
        pdev_attach: fuseattach::<BsdProcGlue>,
        pdev_count: NFUSE,
    },
    Pdevinit {
        pdev_attach: wsmuxattach,
        pdev_count: 2,
    },
    Pdevinit {
        pdev_attach: rdattach,
        pdev_count: 1,
    },
]);

/// `pdevnames[]`: the pseudo-devices' names, in `PDEVINIT`'s order.
pub static PDEVNAMES: [&[u8]; NPDEVINIT] = [
    b"pf",
    b"pflog",
    b"pfsync",
    b"pflow",
    b"enc",
    b"pty",
    b"vnd",
    b"bpfilter",
    b"loop",
    b"vlan",
    b"wg",
    b"bio",
    #[cfg(feature = "fuse")]
    b"fuse",
    b"wsmux",
    b"rd",
];

/// `locnames[]`: every locator name of the entries above, once.
pub static LOCNAMES: [&[u8]; 18] = [
    b"early",
    b"target",
    b"lun",
    b"bus",
    b"dev",
    b"function",
    b"port",
    b"configuration",
    b"interface",
    b"vendor",
    b"product",
    b"release",
    b"reportid",
    b"phy",
    b"console",
    b"primary",
    b"mux",
    b"portno",
];

/// `locnamp[]`: one run of indices into `LOCNAMES` per locator attribute, each ended by `-1`
/// (`config(8)` writes one per parent device; `mkioconf.c`'s XXX asks for this compression).
pub static LOCNAMP: [i16; 33] = [
    -1, 0, -1, 1, 2, -1, 3, -1, 4, 5, -1, 6, 7, 8, 9, 10, 11, -1, 12, -1, 13, -1, 14, 15, 16, -1,
    14, 16, -1, 16, -1, 17, -1,
];
/* </CODE> */
