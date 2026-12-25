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
//! arm64's `ioconf.c`: what `config(8)` writes from `arch/arm64/conf/GENERIC` (with
//! `GENERIC.MP`'s `cpu*`), for the devices whose drivers exist. Not an OpenBSD file: the C's is
//! generated, and `config(8)` is replaced here by these hand-written tables
//! (docs/ARCHITECTURE.md, "Deviations").
//!
//! One row of [`CFDATA`] is one GENERIC line, named by its comment (`cargo xtask drivers` reads
//! it): the driver, the unit, the state (`FSTATE_STAR` for `name*`), the locators, the flags,
//! the potential parents as indices into the table, where the row's locator names start in
//! [`LOCNAMP`], and the first unit a starred row may take. As `config(8)` does, the lines of
//! one device with the same locators are one row with several parents. **The order is the
//! attach order**, which `dmesg` shows, and the index is what `boot -c` calls a device.
//!
//! The `fdt` attribute (`files.arm64`: `define fdt {[early = 0]}`) is carried by `mainbus`,
//! `simplebus`, `ampintc` (`device ampintc: fdt`, whose GICv2m frames `ampintcmsi` attaches to)
//! and `agintc` (whose ITS `agintcmsi` attaches to).
//!
//! GENERIC's lines that are not here have no driver yet, among them: `smbios0 at efi?`, the
//! other PHYs at `mii?`, the other devices at `acpi?` (`acpiac*`, `acpibtn*`, `acpicpu*`,
//! `ahci*`, `com*`, `xhci*`, `sdhc*`, ...), `ahci*`, `sdhc*` and `ehci*` at `fdt?`, `bwfm*` at
//! `sdmmc?`, the other host bridges and SD/MMC controllers, the devices at `uhub?` and
//! `uhidev?` but those below, the other `wskbd*`, `wsmouse*` and `ucom*` lines, `ipmi* at iic?`
//! (`ipmi_i2c.c`) and the pseudo-devices that [`PDEVINIT`] does not list. QEMU's `virt` has no
//! IPMI device.
//!
//! LZ: sys/arch/arm64/conf/ioconf.rs@e8249449d905
//!
//! ## Redesign
//! - A row names its driver, a `Typed` static, and nothing else names it (LZ: a `cfattach` and a
//!   `cfdriver` per row, the second kept in `bsd` as a stub for the name UKC prints).
//! - The tables are constant and lent as one [`Ioconf`]: `boot -c` edits a copy
//!   (`autoconf::user_config`), where the C and LZ write `cfdata[]` itself; only `cf_unit` and
//!   `cf_fstate`, which attaching writes, are atomics. `config(8)`'s eight free slots are the
//!   copy's (`userconf::IoconfEdit`).
//! - `pdevnames[]` is each `pdevinit[]` entry's own name.
//! - `nam2blk[]` is here: arm64's `autoconf.c` has it, and it is a table of the machine's devices
//!   as the others are.

use crate::dev::acpi::acpige::ACPIGE;
use crate::dev::acpi::acpimcfg::ACPIMCFG;
use crate::dev::acpi::ipmi_acpi::IPMI_ACPI;
use crate::dev::acpi::pluart_acpi::PluartAcpi;
use crate::dev::arm64::acpi_machdep::AcpiFdtDriver;
use crate::dev::arm64::acpiiort::ACPIIORT;
use crate::dev::arm64::acpipci::ACPIPCI;
use crate::dev::arm64::agintc::{AGINTC_CA, AGINTCMSI_CA};
use crate::dev::arm64::agtimer::AGTIMER;
use crate::dev::arm64::ampintc::{AMPINTC_CA, AMPINTCMSI_CA};
use crate::dev::arm64::cpu::CpuDriver;
use crate::dev::arm64::efi_machdep::EFI;
use crate::dev::arm64::mainbus::MAINBUS;
use crate::dev::arm64::simplebus::SIMPLEBUS;
use crate::dev::arm64::smmu_acpi::SMMU_ACPI;
use crate::dev::arm64::smmu_fdt::SMMU_FDT;
use crate::dev::audio::Audio;
use crate::dev::bio::bioattach;
use crate::dev::device::{Cfdata, FSTATE_NOTFOUND, FSTATE_STAR, Ioconf, Pdevinit, Typed};
use crate::dev::disk::Nam2blk;
use crate::dev::fdt::gpiokeys::GpiokeysDriver;
use crate::dev::fdt::ipmi_fdt::IPMI_FDT;
use crate::dev::fdt::pciecam::PCIECAM;
use crate::dev::fdt::plgpio::PLGPIO;
use crate::dev::fdt::plrtc::PLRTC;
use crate::dev::fdt::pluart_fdt::PluartFdt;
use crate::dev::fdt::psci::PSCI;
use crate::dev::fdt::simplefb::SimplefbDriver;
use crate::dev::fdt::virtio_mmio::VIRTIO_MMIO;
use crate::dev::mii::rgephy::RGEPHY;
use crate::dev::mii::rlphy::RLPHY;
use crate::dev::mii::ukphy::UKPHY;
use crate::dev::pci::ahci_pci::AHCI_PCI;
use crate::dev::pci::azalia::AZALIA;
use crate::dev::pci::ehci_pci::EHCI;
use crate::dev::pci::if_em::EM;
use crate::dev::pci::if_re_pci::RE;
use crate::dev::pci::if_vmx::VMX;
use crate::dev::pci::mpi_pci::MPI;
use crate::dev::pci::nvme_pci::NVME_PCI;
use crate::dev::pci::ohci_pci::OHCI;
use crate::dev::pci::pci::PCI;
use crate::dev::pci::ppb::PPB;
use crate::dev::pci::sdhc_pci::SDHC_PCI;
use crate::dev::pci::uhci_pci::UHCI;
use crate::dev::pci::virtio_pci::VIRTIO_PCI;
use crate::dev::pci::xhci_pci::XHCI;
use crate::dev::pv::if_vio::VIO;
use crate::dev::pv::vioblk::VIOBLK;
use crate::dev::pv::viogpu::ViogpuDriver;
use crate::dev::pv::viomb::VIOMB;
use crate::dev::pv::viornd::VIORND;
use crate::dev::pv::vioscsi::VIOSCSI;
use crate::dev::rd::rdattach;
use crate::dev::scsi::cd::CdDriver;
use crate::dev::scsi::scsiconf::SCSIBUS;
use crate::dev::scsi::sd::SdDriver;
use crate::dev::sdmmc::sdmmc::SDMMC;
use crate::dev::softraid::SoftraidDriver;
use crate::dev::usb::if_cdce::CDCE;
use crate::dev::usb::uaudio::UAUDIO;
use crate::dev::usb::ucom::UcomDriver;
use crate::dev::usb::uftdi::UftdiDriver;
use crate::dev::usb::ugen::UgenDriver;
use crate::dev::usb::uhid::UhidDriver;
use crate::dev::usb::uhidev::UHIDEV;
use crate::dev::usb::uhub::UHUB;
use crate::dev::usb::ukbd::UkbdDriver;
use crate::dev::usb::umass::UMASS;
use crate::dev::usb::ums::UmsDriver;
use crate::dev::usb::usb::USB;
use crate::dev::usb::uwacom::UwacomDriver;
use crate::dev::vnd::vndattach;
use crate::dev::wscons::wsdisplay::WsdisplayDriver;
use crate::dev::wscons::wskbd::WskbdDriver;
use crate::dev::wscons::wsmouse::WsmouseDriver;
use crate::dev::wscons::wsmux::wsmuxattach;
#[cfg(feature = "fuse")]
use crate::fs::fuse::fuse_device::{NFUSE, fuseattach};
use crate::kern::Kern;
use crate::net::bpf::bpfilterattach;
use crate::net::if_enc::encattach;
use crate::net::if_loop::loopattach;
use crate::net::if_pflog::pflogattach;
use crate::net::if_pflow::pflowattach;
use crate::net::if_pfsync::pfsyncattach;
use crate::net::if_vlan::vlanattach;
use crate::net::if_wg::wgattach;
use crate::net::pf::pf_ioctl::pfattach;
use crate::netinet::in_pcb::Inpcb;
use crate::tty::pty::ptyattach;

// The attachments of the drivers that are generic over the process glue, for the kernel's
// own ([`Kern`]); the others' are in their modules.
static ACPI_FDT: Typed<AcpiFdtDriver<Kern>> = Typed::NEW;
static AUDIO: Typed<Audio<Kern>> = Typed::NEW;
static CD: Typed<CdDriver<Kern>> = Typed::NEW;
static CPU: Typed<CpuDriver<Kern>> = Typed::NEW;
static GPIOKEYS: Typed<GpiokeysDriver<Kern>> = Typed::NEW;
static PLUART_ACPI: Typed<PluartAcpi<Kern>> = Typed::NEW;
static PLUART_FDT: Typed<PluartFdt<Kern>> = Typed::NEW;
static SD: Typed<SdDriver<Kern>> = Typed::NEW;
static SIMPLEFB: Typed<SimplefbDriver<Kern>> = Typed::NEW;
static SOFTRAID: Typed<SoftraidDriver<Kern>> = Typed::NEW;
static UCOM: Typed<UcomDriver<Kern>> = Typed::NEW;
static UFTDI: Typed<UftdiDriver<Kern>> = Typed::NEW;
static UGEN: Typed<UgenDriver<Kern>> = Typed::NEW;
static UHID: Typed<UhidDriver<Kern>> = Typed::NEW;
static UKBD: Typed<UkbdDriver<Kern>> = Typed::NEW;
static UMS: Typed<UmsDriver<Kern>> = Typed::NEW;
static UWACOM: Typed<UwacomDriver<Kern>> = Typed::NEW;
static VIOGPU: Typed<ViogpuDriver<Kern>> = Typed::NEW;
static WSDISPLAY: Typed<WsdisplayDriver<Kern>> = Typed::NEW;
static WSKBD: Typed<WskbdDriver<Kern>> = Typed::NEW;
static WSMOUSE: Typed<WsmouseDriver<Kern>> = Typed::NEW;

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
/// (`cfdata[30]`, through atascsi), `nvme*` (`cfdata[31]`) and, `mpi*` (`cfdata[73]`)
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
/// `viogpu*` (`cfdata[72]`): `config(8)` merges `wsdisplay* at simplefb?` and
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

/// `cfdata[]`: the devices, in attach order.
pub static CFDATA: [Cfdata; 78] = [
    // 0: mainbus0 at root
    Cfdata::new(&MAINBUS, 0, FSTATE_NOTFOUND, &[], 0, &[], 0, 0),
    // 1: ampintc* at fdt? early 1
    Cfdata::new(
        &AMPINTC_CA,
        0,
        FSTATE_STAR,
        LOC_EARLY_1,
        0,
        PV_FDT,
        LN_FDT,
        0,
    ),
    // 2: agtimer* at fdt?
    Cfdata::new(&AGTIMER, 0, FSTATE_STAR, LOC_EARLY_0, 0, PV_FDT, LN_FDT, 0),
    // 3: virtio* at fdt?
    Cfdata::new(
        &VIRTIO_MMIO,
        0,
        FSTATE_STAR,
        LOC_EARLY_0,
        0,
        PV_FDT,
        LN_FDT,
        0,
    ),
    // 4: vio* at virtio?
    Cfdata::new(&VIO, 0, FSTATE_STAR, &[], 0, PV_VIRTIO, 0, 0),
    // 5: vioblk* at virtio?
    Cfdata::new(&VIOBLK, 0, FSTATE_STAR, &[], 0, PV_VIRTIO, 0, 0),
    // 6: pluart* at fdt?
    Cfdata::new(
        &PLUART_FDT,
        0,
        FSTATE_STAR,
        LOC_EARLY_0,
        0,
        PV_FDT,
        LN_FDT,
        0,
    ),
    // 7: plrtc* at fdt?
    Cfdata::new(&PLRTC, 0, FSTATE_STAR, LOC_EARLY_0, 0, PV_FDT, LN_FDT, 0),
    // 8: efi0 at mainbus?
    Cfdata::new(&EFI, 0, FSTATE_NOTFOUND, &[], 0, PV_MAINBUS, 0, 0),
    // 9: scsibus* at scsi? (vioblk, umass, vioscsi, ahci, nvme, mpi, sdmmc), scsibus* at softraid?
    Cfdata::new(&SCSIBUS, 0, FSTATE_STAR, &[], 0, PV_VIOBLK, 0, 0),
    // 10: sd* at scsibus?
    Cfdata::new(
        &SD,
        0,
        FSTATE_STAR,
        LOC_SCSIBUS_UNK,
        0,
        PV_SCSIBUS,
        LN_SCSIBUS,
        0,
    ),
    // 11: softraid0 at root
    Cfdata::new(&SOFTRAID, 0, FSTATE_NOTFOUND, &[], 0, &[], 0, 0),
    // 12: simplebus* at fdt?
    Cfdata::new(
        &SIMPLEBUS,
        0,
        FSTATE_STAR,
        LOC_EARLY_0,
        0,
        PV_FDT,
        LN_FDT,
        0,
    ),
    // 13: ampintcmsi* at fdt? early 1
    Cfdata::new(
        &AMPINTCMSI_CA,
        0,
        FSTATE_STAR,
        LOC_EARLY_1,
        0,
        PV_FDT,
        LN_FDT,
        0,
    ),
    // 14: pciecam* at fdt?
    Cfdata::new(&PCIECAM, 0, FSTATE_STAR, LOC_EARLY_0, 0, PV_FDT, LN_FDT, 0),
    // 15: pci* at pciecam?
    Cfdata::new(
        &PCI,
        0,
        FSTATE_STAR,
        LOC_PCIBUS_UNK,
        0,
        PV_PCIECAM,
        LN_PCIBUS,
        0,
    ),
    // 16: virtio* at pci?
    Cfdata::new(
        &VIRTIO_PCI,
        0,
        FSTATE_STAR,
        LOC_PCI_UNK,
        0,
        PV_PCI,
        LN_PCI,
        0,
    ),
    // 17: azalia* at pci?
    Cfdata::new(&AZALIA, 0, FSTATE_STAR, LOC_PCI_UNK, 0, PV_PCI, LN_PCI, 0),
    // 18: audio* at azalia?, audio* at uaudio?
    Cfdata::new(&AUDIO, 0, FSTATE_STAR, &[], 0, PV_AZALIA, 0, 0),
    // 19: cpu0 at mainbus?
    Cfdata::new(&CPU, 0, FSTATE_NOTFOUND, &[], 0, PV_MAINBUS, 0, 0),
    // 20: xhci* at pci?
    Cfdata::new(&XHCI, 0, FSTATE_STAR, LOC_PCI_UNK, 0, PV_PCI, LN_PCI, 0),
    // 21: usb* at xhci?, usb* at ehci?, usb* at uhci?, usb* at ohci?
    Cfdata::new(&USB, 0, FSTATE_STAR, &[], 0, PV_USBUS, 0, 0),
    // 22: uhub* at usb?
    Cfdata::new(&UHUB, 0, FSTATE_STAR, &[], 0, PV_USB, 0, 0),
    // 23: uhub* at uhub?
    Cfdata::new(&UHUB, 0, FSTATE_STAR, LOC_UHUB_UNK, 0, PV_UHUB, LN_UHUB, 0),
    // 24: umass* at uhub?
    Cfdata::new(&UMASS, 0, FSTATE_STAR, LOC_UHUB_UNK, 0, PV_UHUB, LN_UHUB, 0),
    // 25: uhidev* at uhub?
    Cfdata::new(
        &UHIDEV,
        0,
        FSTATE_STAR,
        LOC_UHUB_UNK,
        0,
        PV_UHUB,
        LN_UHUB,
        0,
    ),
    // 26: ukbd* at uhidev?
    Cfdata::new(
        &UKBD,
        0,
        FSTATE_STAR,
        LOC_UHIDBUS_UNK,
        0,
        PV_UHIDEV,
        LN_UHIDBUS,
        0,
    ),
    // 27: vioscsi* at virtio?
    Cfdata::new(&VIOSCSI, 0, FSTATE_STAR, &[], 0, PV_VIRTIO, 0, 0),
    // 28: cd* at scsibus?
    Cfdata::new(
        &CD,
        0,
        FSTATE_STAR,
        LOC_SCSIBUS_UNK,
        0,
        PV_SCSIBUS,
        LN_SCSIBUS,
        0,
    ),
    // 29: psci* at fdt? early 1
    Cfdata::new(&PSCI, 0, FSTATE_STAR, LOC_EARLY_1, 0, PV_FDT, LN_FDT, 0),
    // 30: ahci* at pci? flags 0x0000
    Cfdata::new(&AHCI_PCI, 0, FSTATE_STAR, LOC_PCI_UNK, 0, PV_PCI, LN_PCI, 0),
    // 31: nvme* at pci?
    Cfdata::new(&NVME_PCI, 0, FSTATE_STAR, LOC_PCI_UNK, 0, PV_PCI, LN_PCI, 0),
    // 32: em* at pci?
    Cfdata::new(&EM, 0, FSTATE_STAR, LOC_PCI_UNK, 0, PV_PCI, LN_PCI, 0),
    // 33: simplefb* at fdt?
    Cfdata::new(&SIMPLEFB, 0, FSTATE_STAR, LOC_EARLY_0, 0, PV_FDT, LN_FDT, 0),
    // 34: re* at pci?
    Cfdata::new(&RE, 0, FSTATE_STAR, LOC_PCI_UNK, 0, PV_PCI, LN_PCI, 0),
    // 35: rgephy* at mii?
    Cfdata::new(&RGEPHY, 0, FSTATE_STAR, LOC_MII_UNK, 0, PV_MII, LN_MII, 0),
    // 36: rlphy* at mii?
    Cfdata::new(&RLPHY, 0, FSTATE_STAR, LOC_MII_UNK, 0, PV_MII, LN_MII, 0),
    // 37: ukphy* at mii?
    Cfdata::new(&UKPHY, 0, FSTATE_STAR, LOC_MII_UNK, 0, PV_MII, LN_MII, 0),
    // 38: wsdisplay* at simplefb?, wsdisplay* at viogpu?
    Cfdata::new(
        &WSDISPLAY,
        0,
        FSTATE_STAR,
        LOC_WSEMULDISPLAYDEV_UNK,
        0,
        PV_SIMPLEFB,
        LN_WSEMULDISPLAYDEV,
        0,
    ),
    // 39: vmx* at pci?
    Cfdata::new(&VMX, 0, FSTATE_STAR, LOC_PCI_UNK, 0, PV_PCI, LN_PCI, 0),
    // 40: wskbd* at ukbd? mux 1
    Cfdata::new(
        &WSKBD,
        0,
        FSTATE_STAR,
        LOC_WSKBDDEV_MUX1,
        0,
        PV_UKBD,
        LN_WSKBDDEV,
        0,
    ),
    // 41: acpi0 at mainbus? (attach acpi at fdt with acpi_fdt)
    Cfdata::new(
        &ACPI_FDT,
        0,
        FSTATE_NOTFOUND,
        LOC_EARLY_0,
        0,
        PV_MAINBUS,
        LN_FDT,
        0,
    ),
    // 42: acpimcfg* at acpi?
    Cfdata::new(&ACPIMCFG, 0, FSTATE_STAR, &[], 0, PV_ACPI, 0, 0),
    // 43: acpiiort* at acpi?
    Cfdata::new(&ACPIIORT, 0, FSTATE_STAR, &[], 0, PV_ACPI, 0, 0),
    // 44: acpipci* at acpi?
    Cfdata::new(&ACPIPCI, 0, FSTATE_STAR, &[], 0, PV_ACPI, 0, 0),
    // 45: pluart* at acpi?
    Cfdata::new(&PLUART_ACPI, 0, FSTATE_STAR, &[], 0, PV_ACPI, 0, 0),
    // 46: pci* at acpipci?
    Cfdata::new(
        &PCI,
        0,
        FSTATE_STAR,
        LOC_PCIBUS_UNK,
        0,
        PV_ACPIPCI,
        LN_PCIBUS,
        0,
    ),
    // 47: smmu* at acpiiort?
    Cfdata::new(&SMMU_ACPI, 0, FSTATE_STAR, &[], 0, PV_ACPIIORT, 0, 0),
    // 48: smmu* at fdt? (one unit numbering with row 47's)
    Cfdata::new(&SMMU_FDT, 0, FSTATE_STAR, LOC_EARLY_0, 0, PV_FDT, LN_FDT, 0),
    // 49: plgpio* at fdt? early 1
    Cfdata::new(&PLGPIO, 0, FSTATE_STAR, LOC_EARLY_1, 0, PV_FDT, LN_FDT, 0),
    // 50: gpiokeys* at fdt?
    Cfdata::new(&GPIOKEYS, 0, FSTATE_STAR, LOC_EARLY_0, 0, PV_FDT, LN_FDT, 0),
    // 51: agintc* at fdt? early 1
    Cfdata::new(
        &AGINTC_CA,
        0,
        FSTATE_STAR,
        LOC_EARLY_1,
        0,
        PV_FDT,
        LN_FDT,
        0,
    ),
    // 52: agintcmsi* at fdt? early 1
    Cfdata::new(
        &AGINTCMSI_CA,
        0,
        FSTATE_STAR,
        LOC_EARLY_1,
        0,
        PV_FDT,
        LN_FDT,
        0,
    ),
    // 53: ppb* at pci?
    Cfdata::new(&PPB, 0, FSTATE_STAR, LOC_PCI_UNK, 0, PV_PCI, LN_PCI, 0),
    // 54: pci* at ppb?
    Cfdata::new(
        &PCI,
        0,
        FSTATE_STAR,
        LOC_PCIBUS_UNK,
        0,
        PV_PPB,
        LN_PCIBUS,
        0,
    ),
    // 55: ipmi* at acpi? (one unit numbering with row 56's)
    Cfdata::new(&IPMI_ACPI, 0, FSTATE_STAR, &[], 0, PV_ACPI, 0, 0),
    // 56: ipmi* at fdt?
    Cfdata::new(&IPMI_FDT, 0, FSTATE_STAR, LOC_EARLY_0, 0, PV_FDT, LN_FDT, 0),
    // 57: ums* at uhidev?
    Cfdata::new(
        &UMS,
        0,
        FSTATE_STAR,
        LOC_UHIDBUS_UNK,
        0,
        PV_UHIDEV,
        LN_UHIDBUS,
        0,
    ),
    // 58: wsmouse* at ums? mux 0
    Cfdata::new(
        &WSMOUSE,
        0,
        FSTATE_STAR,
        LOC_WSMOUSEDEV_MUX0,
        0,
        PV_UMS,
        LN_WSMOUSEDEV,
        0,
    ),
    // 59: uwacom* at uhidev?
    Cfdata::new(
        &UWACOM,
        0,
        FSTATE_STAR,
        LOC_UHIDBUS_UNK,
        0,
        PV_UHIDEV,
        LN_UHIDBUS,
        0,
    ),
    // 60: wsmouse* at uwacom? mux 0
    Cfdata::new(
        &WSMOUSE,
        0,
        FSTATE_STAR,
        LOC_WSMOUSEDEV_MUX0,
        0,
        PV_UWACOM,
        LN_WSMOUSEDEV,
        0,
    ),
    // 61: uhid* at uhidev?
    Cfdata::new(
        &UHID,
        0,
        FSTATE_STAR,
        LOC_UHIDBUS_UNK,
        0,
        PV_UHIDEV,
        LN_UHIDBUS,
        0,
    ),
    // 62: uaudio* at uhub?
    Cfdata::new(
        &UAUDIO,
        0,
        FSTATE_STAR,
        LOC_UHUB_UNK,
        0,
        PV_UHUB,
        LN_UHUB,
        0,
    ),
    // 63: ugen* at uhub?
    Cfdata::new(&UGEN, 0, FSTATE_STAR, LOC_UHUB_UNK, 0, PV_UHUB, LN_UHUB, 0),
    // 64: ehci* at pci?
    Cfdata::new(&EHCI, 0, FSTATE_STAR, LOC_PCI_UNK, 0, PV_PCI, LN_PCI, 0),
    // 65: uhci* at pci?
    Cfdata::new(&UHCI, 0, FSTATE_STAR, LOC_PCI_UNK, 0, PV_PCI, LN_PCI, 0),
    // 66: ohci* at pci?
    Cfdata::new(&OHCI, 0, FSTATE_STAR, LOC_PCI_UNK, 0, PV_PCI, LN_PCI, 0),
    // 67: cdce* at uhub?
    Cfdata::new(&CDCE, 0, FSTATE_STAR, LOC_UHUB_UNK, 0, PV_UHUB, LN_UHUB, 0),
    // 68: uftdi* at uhub?
    Cfdata::new(&UFTDI, 0, FSTATE_STAR, LOC_UHUB_UNK, 0, PV_UHUB, LN_UHUB, 0),
    // 69: ucom* at uftdi?
    Cfdata::new(
        &UCOM,
        0,
        FSTATE_STAR,
        LOC_UCOMBUS_UNK,
        0,
        PV_UFTDI,
        LN_UCOMBUS,
        0,
    ),
    // 70: viomb* at virtio?
    Cfdata::new(&VIOMB, 0, FSTATE_STAR, &[], 0, PV_VIRTIO, 0, 0),
    // 71: viornd* at virtio?
    Cfdata::new(&VIORND, 0, FSTATE_STAR, &[], 0, PV_VIRTIO, 0, 0),
    // 72: viogpu* at virtio?
    Cfdata::new(&VIOGPU, 0, FSTATE_STAR, &[], 0, PV_VIRTIO, 0, 0),
    // 73: mpi* at pci?
    Cfdata::new(&MPI, 0, FSTATE_STAR, LOC_PCI_UNK, 0, PV_PCI, LN_PCI, 0),
    // 74: sdhc* at pci?
    Cfdata::new(&SDHC_PCI, 0, FSTATE_STAR, LOC_PCI_UNK, 0, PV_PCI, LN_PCI, 0),
    // 75: sdmmc* at sdhc?
    Cfdata::new(&SDMMC, 0, FSTATE_STAR, &[], 0, PV_SDHC, 0, 0),
    // 76: cpu* at mainbus? (GENERIC.MP)
    Cfdata::new(&CPU, 1, FSTATE_STAR, &[], 0, PV_MAINBUS, 0, 1),
    // 77: acpige* at acpi?
    Cfdata::new(&ACPIGE, 0, FSTATE_STAR, &[], 0, PV_ACPI, 0, 0),
];

/// `cfroots[]`: `mainbus0`, `softraid0`.
static CFROOTS: [i16; 2] = [0, 11];

/// How many pseudo-devices.
const NPDEVINIT: usize = 14 + cfg!(feature = "fuse") as usize;

/// `pdevinit[]` and `pdevnames[]`: the pseudo-devices of the machine-independent GENERIC with
/// their counts, in its order (`pseudo-device pty 16`, `vnd 4`; 1 where the line has none),
/// then the machine's `wsmux 2`, then `rd 1`, which is the RAMDISK kernels': this kernel can
/// boot its root from rd0a.
pub static PDEVINIT: [Pdevinit; NPDEVINIT] = [
    Pdevinit::new(b"pf", pfattach::<Kern>, 1),
    Pdevinit::new(b"pflog", pflogattach, 1),
    Pdevinit::new(b"pfsync", pfsyncattach::<Kern, Inpcb<Kern>>, 1),
    Pdevinit::new(b"pflow", pflowattach::<Kern>, 1),
    Pdevinit::new(b"enc", encattach, 1),
    Pdevinit::new(b"pty", ptyattach::<Kern>, 16),
    Pdevinit::new(b"vnd", vndattach, 4),
    Pdevinit::new(b"bpfilter", bpfilterattach::<Kern>, 1),
    Pdevinit::new(b"loop", loopattach, 1),
    Pdevinit::new(b"vlan", vlanattach::<Kern>, 1),
    Pdevinit::new(b"wg", wgattach::<Kern>, 1),
    Pdevinit::new(b"bio", bioattach, 1),
    #[cfg(feature = "fuse")]
    Pdevinit::new(b"fuse", fuseattach::<Kern>, NFUSE),
    Pdevinit::new(b"wsmux", wsmuxattach, 2),
    Pdevinit::new(b"rd", rdattach, 1),
];

/// `locnames[]`: every locator name of the entries above, once.
static LOCNAMES: [&[u8]; 18] = [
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
static LOCNAMP: [i16; 33] = [
    -1, 0, -1, 1, 2, -1, 3, -1, 4, 5, -1, 6, 7, 8, 9, 10, 11, -1, 12, -1, 13, -1, 14, 15, 16, -1,
    14, 16, -1, 16, -1, 17, -1,
];

/// `nam2blk[]` (`arch/arm64/arm64/autoconf.c`).
static NAM2BLK: [Nam2blk; 5] = [
    Nam2blk {
        name: b"wd",
        maj: 0,
    },
    Nam2blk {
        name: b"sd",
        maj: 4,
    },
    Nam2blk {
        name: b"cd",
        maj: 6,
    },
    Nam2blk {
        name: b"vnd",
        maj: 14,
    },
    Nam2blk {
        name: b"rd",
        maj: 17,
    },
];

/// The tables autoconfiguration starts from (`boot -c` edits a copy).
pub static IOCONF: Ioconf = Ioconf {
    cfdata: &CFDATA,
    roots: &CFROOTS,
    pdevinit: &PDEVINIT,
    locnames: &LOCNAMES,
    locnamp: &LOCNAMP,
    nam2blk: &NAM2BLK,
};
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use std::format;
    use std::string::String;

    use super::*;
    use crate::dev::conf::DevKind;
    use crate::dev::device::ConfigRow;

    /// The rows as LZ's table and its `cfdriver`s named them, in attach order: the driver, and
    /// the unit of a row that is not starred or `*` (`1*` is a starred row that starts there).
    const ROWS: [&str; 78] = [
        "mainbus0",
        "ampintc*",
        "agtimer*",
        "virtio*",
        "vio*",
        "vioblk*",
        "pluart*",
        "plrtc*",
        "efi0",
        "scsibus*",
        "sd*",
        "softraid0",
        "simplebus*",
        "ampintcmsi*",
        "pciecam*",
        "pci*",
        "virtio*",
        "azalia*",
        "audio*",
        "cpu0",
        "xhci*",
        "usb*",
        "uhub*",
        "uhub*",
        "umass*",
        "uhidev*",
        "ukbd*",
        "vioscsi*",
        "cd*",
        "psci*",
        "ahci*",
        "nvme*",
        "em*",
        "simplefb*",
        "re*",
        "rgephy*",
        "rlphy*",
        "ukphy*",
        "wsdisplay*",
        "vmx*",
        "wskbd*",
        "acpi0",
        "acpimcfg*",
        "acpiiort*",
        "acpipci*",
        "pluart*",
        "pci*",
        "smmu*",
        "smmu*",
        "plgpio*",
        "gpiokeys*",
        "agintc*",
        "agintcmsi*",
        "ppb*",
        "pci*",
        "ipmi*",
        "ipmi*",
        "ums*",
        "wsmouse*",
        "uwacom*",
        "wsmouse*",
        "uhid*",
        "uaudio*",
        "ugen*",
        "ehci*",
        "uhci*",
        "ohci*",
        "cdce*",
        "uftdi*",
        "ucom*",
        "viomb*",
        "viornd*",
        "viogpu*",
        "mpi*",
        "sdhc*",
        "sdmmc*",
        "cpu1*",
        "acpige*",
    ];

    #[test]
    fn the_rows_are_config_s_in_attach_order() {
        for (i, (cf, want)) in CFDATA.iter().zip(ROWS).enumerate() {
            let star = cf.fstate() == FSTATE_STAR;
            assert!(star || cf.fstate() == FSTATE_NOTFOUND, "row {i}");
            let unit = match (star, cf.unit()) {
                (true, 0) => String::new(),
                (_, u) => format!("{u}"),
            };
            let name = core::str::from_utf8(cf.driver().name()).unwrap();
            assert_eq!(
                format!("{name}{unit}{}", if star { "*" } else { "" }),
                want,
                "row {i}"
            );
        }
    }

    #[test]
    fn a_row_has_parents_in_the_table_unless_it_is_a_root() {
        for (i, cf) in CFDATA.iter().enumerate() {
            assert!(
                cf.parents
                    .iter()
                    .all(|&p| usize::try_from(p).is_ok_and(|p| p < CFDATA.len())),
                "row {i}"
            );
            let root = CFROOTS.iter().any(|&r| usize::try_from(r) == Ok(i));
            assert_eq!(cf.parents.is_empty(), root, "row {i}");
        }
        let names = CFROOTS.map(|r| CFDATA[r as usize].driver().name());
        assert_eq!(names, [&b"mainbus"[..], b"softraid"]);
    }

    /// Each row's locators have a name each: its run of `locnamp[]` is as long.
    #[test]
    fn a_row_s_locators_have_their_names() {
        for (i, cf) in CFDATA.iter().enumerate() {
            let run = &LOCNAMP[cf.locnames as usize..];
            let names = run.iter().take_while(|&&n| n != -1).count();
            assert_eq!(names, cf.loc.len(), "row {i}");
        }
        let used = LOCNAMP.iter().copied().max();
        assert_eq!(used, Some(LOCNAMES.len() as i16 - 1));
    }

    #[test]
    fn the_pseudo_devices_are_in_config_s_order() {
        let mut want = std::vec![
            (&b"pf"[..], 1),
            (b"pflog", 1),
            (b"pfsync", 1),
            (b"pflow", 1),
            (b"enc", 1),
            (b"pty", 16),
            (b"vnd", 4),
            (b"bpfilter", 1),
            (b"loop", 1),
            (b"vlan", 1),
            (b"wg", 1),
            (b"bio", 1),
        ];
        #[cfg(feature = "fuse")]
        want.push((b"fuse", NFUSE));
        want.extend([(&b"wsmux"[..], 2), (b"rd", 1)]);
        let got: std::vec::Vec<_> = PDEVINIT.iter().map(|p| (p.name, p.count)).collect();
        assert_eq!(got, want);
    }

    /// `findblkmajor`'s names have a disk's row of the switch each (wd's has no unit).
    #[test]
    fn every_disk_name_has_its_row_of_the_switch() {
        let _ = crate::dev::arm64::conf::conf_init();
        let sw = crate::fs::spec::devsw::<Kern>();
        for n in &NAM2BLK {
            let kind = sw.bdev_type(n.maj as u32);
            assert_eq!(kind, DevKind::Disk as u32, "major {}", n.maj);
        }
    }
}
/* </TESTS> */
