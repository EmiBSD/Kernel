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
//! What `config(8)` would generate from amd64's GENERIC: the rows of the drivers there are.
//! Not an OpenBSD file; arm64's (`kernel::dev::arm64::ioconf`) says how the tables are laid out.
//!
//! ## Deviations
//! - The rows are those of the drivers that N10.4 to N10.6 have brought, each step's in the order in which
//!   `config(8)` puts GENERIC's. A row comes with its driver; LZ's table, whole, stays in the frozen
//!   tree until the last one is here.

use crate::dev::acpi::acpihpet::ACPIHPET;
use crate::dev::acpi::acpimadt::ACPIMADT;
use crate::dev::acpi::acpimcfg::ACPIMCFG;
use crate::dev::acpi::acpiprt::ACPIPRT;
use crate::dev::acpi::acpitimer::ACPITIMER;
use crate::dev::acpi::com_acpi::ComAcpi;
use crate::dev::amd64::acpi_machdep::AcpiBiosDriver;
use crate::dev::amd64::acpipci::ACPIPCI;
use crate::dev::amd64::bios::BIOS;
use crate::dev::amd64::cpu::CPU;
use crate::dev::amd64::efifb::EfifbDriver;
use crate::dev::amd64::ioapic::IOAPIC;
use crate::dev::amd64::mainbus::MAINBUS;
use crate::dev::amd64::nvram::nvramattach;
use crate::dev::ata::wd::WdDriver;
use crate::dev::audio::Audio;
use crate::dev::bio::bioattach;
use crate::dev::device::{
    Cfdata, FSTATE_DNOTFOUND, FSTATE_NOTFOUND, FSTATE_STAR, Ioconf, Pdevinit, Typed,
};
use crate::dev::disk::Nam2blk;
use crate::dev::isa::com_isa::ComIsa;
use crate::dev::isa::isa::IsaDriver;
use crate::dev::isa::lpt_isa::LptIsa;
use crate::dev::isa::pckbc_isa::PckbcIsa;
use crate::dev::isa::pcppi::PcppiIsa;
use crate::dev::isa::spkr::SpkrDriver;
use crate::dev::isa::wdc_isa::WdcIsa;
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
use crate::dev::pci::puc::PUC;
use crate::dev::pci::sdhc_pci::SDHC_PCI;
use crate::dev::pci::uhci_pci::UHCI;
use crate::dev::pci::virtio_pci::VIRTIO_PCI;
use crate::dev::pci::xhci_pci::XHCI;
use crate::dev::pckbc::pckbd::PckbdDriver;
use crate::dev::pckbc::pms::PmsDriver;
use crate::dev::puc::com_puc::ComPuc;
use crate::dev::puc::lpt_puc::LptPuc;
use crate::dev::pv::if_vio::VIO;
use crate::dev::pv::vioblk::VIOBLK;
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

/// `acpi_ca`, with the kernel's glue (docs/SCAFFOLDING.md, the glue generic).
static ACPI_BIOS: Typed<AcpiBiosDriver<Kern>> = Typed::NEW;
/// `cd_cd`/`cd_ca`, with the kernel's glue.
static CD: Typed<CdDriver<Kern>> = Typed::NEW;
/// `sd_cd`/`sd_ca`, with the kernel's glue.
static SD: Typed<SdDriver<Kern>> = Typed::NEW;
/// `softraid_ca`, with the kernel's glue.
static SOFTRAID: Typed<SoftraidDriver<Kern>> = Typed::NEW;
/// `isa_ca`.
static ISA: Typed<IsaDriver> = Typed::NEW;
/// `com_acpi_ca`, with the kernel's glue.
static COM_ACPI: Typed<ComAcpi<Kern>> = Typed::NEW;
/// `com_isa_ca`, with the kernel's glue.
static COM_ISA: Typed<ComIsa<Kern>> = Typed::NEW;
/// `lpt_isa_ca`.
static LPT_ISA: Typed<LptIsa> = Typed::NEW;
/// `com_puc_ca`, with the kernel's glue.
static COM_PUC: Typed<ComPuc<Kern>> = Typed::NEW;
/// `lpt_puc_ca`, with the kernel's glue.
static LPT_PUC: Typed<LptPuc<Kern>> = Typed::NEW;
/// `pckbc_isa_ca`.
static PCKBC_ISA: Typed<PckbcIsa> = Typed::NEW;
/// `pckbd_ca`, with the kernel's glue.
static PCKBD: Typed<PckbdDriver<Kern>> = Typed::NEW;
/// `pms_ca`, with the kernel's glue.
static PMS: Typed<PmsDriver<Kern>> = Typed::NEW;
/// `wskbd_ca`, with the kernel's glue.
static WSKBD: Typed<WskbdDriver<Kern>> = Typed::NEW;
/// `wsmouse_ca`, with the kernel's glue.
static WSMOUSE: Typed<WsmouseDriver<Kern>> = Typed::NEW;
/// `pcppi_ca`.
static PCPPI: Typed<PcppiIsa> = Typed::NEW;
/// `spkr_ca`.
static SPKR: Typed<SpkrDriver> = Typed::NEW;
/// `audio_ca`, with the kernel's glue.
static AUDIO: Typed<Audio<Kern>> = Typed::NEW;
/// `ucom_ca`, with the kernel's glue.
static UCOM: Typed<UcomDriver<Kern>> = Typed::NEW;
/// `uftdi_ca`, with the kernel's glue.
static UFTDI: Typed<UftdiDriver<Kern>> = Typed::NEW;
/// `ugen_ca`, with the kernel's glue.
static UGEN: Typed<UgenDriver<Kern>> = Typed::NEW;
/// `uhid_ca`, with the kernel's glue.
static UHID: Typed<UhidDriver<Kern>> = Typed::NEW;
/// `ukbd_ca`, with the kernel's glue.
static UKBD: Typed<UkbdDriver<Kern>> = Typed::NEW;
/// `ums_ca`, with the kernel's glue.
static UMS: Typed<UmsDriver<Kern>> = Typed::NEW;
/// `uwacom_ca`, with the kernel's glue.
static UWACOM: Typed<UwacomDriver<Kern>> = Typed::NEW;
/// `efifb_ca`, with the kernel's glue.
static EFIFB: Typed<EfifbDriver<Kern>> = Typed::NEW;
/// `wsdisplay_emul_ca`, with the kernel's glue.
static WSDISPLAY: Typed<WsdisplayDriver<Kern>> = Typed::NEW;
/// `wdc_isa_ca`.
static WDC_ISA: Typed<WdcIsa> = Typed::NEW;
/// `wd_ca`, with the kernel's glue.
static WD: Typed<WdDriver<Kern>> = Typed::NEW;

/// `pv[]` for children of `mainbus0` (`cfdata[0]`).
const PV_MAINBUS: &[i16] = &[0];
/// `pv[]` for children of `pci*`, at mainbus0 and at ppb (`cfdata[2]`, `cfdata[20]`).
const PV_PCI: &[i16] = &[2, 20];
/// `pv[]` for children of `virtio*` (`cfdata[3]`).
const PV_VIRTIO: &[i16] = &[3];
/// `pv[]` for children of the `scsi` attribute, carried by `vioblk*` (`cfdata[5]`), by `ahci*`,
/// through its atascsi (`cfdata[9]`), by `nvme*` (`cfdata[33]`), by `vioscsi*` (`cfdata[34]`), by
/// `umass*` (`cfdata[52]`), by `sdmmc*` (`cfdata[64]`) and by `mpi*` (`cfdata[65]`), and of
/// `softraid0` (`cfdata[32]`).
const PV_SCSI: &[i16] = &[5, 9, 32, 33, 34, 52, 64, 65];
/// `pv[]` for children of `scsibus*` (`cfdata[6]`).
const PV_SCSIBUS: &[i16] = &[6];
/// `pv[]` for children of `bios0` (`cfdata[10]`).
const PV_BIOS: &[i16] = &[10];
/// `pv[]` for children of `acpi0` (`cfdata[11]`).
const PV_ACPI: &[i16] = &[11];
/// `pv[]` for children of `ppb*` (`cfdata[19]`).
const PV_PPB: &[i16] = &[19];
/// `pv[]` for children of `isa0` (`cfdata[21]`).
const PV_ISA: &[i16] = &[21];
/// `pv[]` for children of `pckbc0` (`cfdata[35]`).
const PV_PCKBC: &[i16] = &[35];
/// `pv[]` for children of `pckbd*` (`cfdata[36]`).
const PV_PCKBD: &[i16] = &[36];
/// `pv[]` for children of `pms*` (`cfdata[37]`).
const PV_PMS: &[i16] = &[37];
/// `pv[]` for children of `pcppi0` (`cfdata[40]`).
const PV_PCPPI: &[i16] = &[40];
/// `pv[]` for children of the `usbus` attribute, carried by `xhci*` (`cfdata[42]`), `ehci*`
/// (`cfdata[43]`), `uhci*` (`cfdata[44]`) and `ohci*` (`cfdata[45]`): GENERIC's four lines of
/// `usb*` are one row, as `config(8)` merges them.
const PV_USBUS: &[i16] = &[42, 43, 44, 45];
/// `pv[]` for children of `usb*` (`cfdata[46]`).
const PV_USB: &[i16] = &[46];
/// `pv[]` for children of `uhub*`, at usb and at uhub (`cfdata[47]`, `cfdata[48]`).
const PV_UHUB: &[i16] = &[47, 48];
/// `pv[]` for children of `uftdi*` (`cfdata[49]`).
const PV_UFTDI: &[i16] = &[49];
/// `pv[]` for children of `uhidev*` (`cfdata[53]`).
const PV_UHIDEV: &[i16] = &[53];
/// `pv[]` for children of `ums*` (`cfdata[54]`).
const PV_UMS: &[i16] = &[54];
/// `pv[]` for children of `uwacom*` (`cfdata[56]`).
const PV_UWACOM: &[i16] = &[56];
/// `pv[]` for children of `ukbd*` (`cfdata[58]`).
const PV_UKBD: &[i16] = &[58];
/// `pv[]` for children of `sdhc*` (`cfdata[63]`).
const PV_SDHC: &[i16] = &[63];
/// `pv[]` for children of the `mii` attribute, carried by `re*` (`cfdata[67]`).
const PV_MII: &[i16] = &[67];
/// `pv[]` for children of the `audio` attribute, carried by `uaudio*` (`cfdata[51]`) and by
/// `azalia*` (`cfdata[72]`): one row of `audio*`, merged as `usb*`'s.
const PV_AUDIO: &[i16] = &[51, 72];
/// `pv[]` for children of `efifb0` (`cfdata[76]`).
const PV_EFIFB: &[i16] = &[76];
/// `pv[]` for children of `puc*` (`cfdata[79]`).
const PV_PUC: &[i16] = &[79];
/// `pv[]` for children of `wdc*`, both of isa's (`cfdata[82]`, `cfdata[83]`). `wd* at pciide?` has the
/// same locators and flags: pciide(4)'s row joins this list (N10.6.6).
const PV_WDC: &[i16] = &[82, 83];

/// `loc[]` at `pcibus` with the default `bus = -1`.
const LOC_PCIBUS_UNK: &[i64] = &[-1];
/// `loc[]` at `pci` with the defaults `dev = -1, function = -1`.
const LOC_PCI_UNK: &[i64] = &[-1, -1];
/// `loc[]` at `scsibus` with the defaults `target = -1, lun = -1`.
const LOC_SCSIBUS_UNK: &[i64] = &[-1, -1];
/// `loc[]` at `acpi` with the default `addr = -1`.
const LOC_ACPI_UNK: &[i64] = &[-1];
/// `loc[]` at `isa` with every default.
const LOC_ISA_UNK: &[i64] = &[-1, 0, -1, 0, -1, -1, -1];
/// `loc[]` at `pckbcslot` with the default `slot = -1`.
const LOC_PCKBCSLOT_UNK: &[i64] = &[-1];
/// `loc[]` at `wskbddev` with the default `console = -1`, and `mux 1`.
const LOC_WSKBDDEV_MUX1: &[i64] = &[-1, 1];
/// `loc[]` at `wsmousedev`: `mux 0`.
const LOC_WSMOUSEDEV_MUX0: &[i64] = &[0];
/// `loc[]` at `uhub` with every default: `port`, `configuration`, `interface`, `vendor`, `product`
/// and `release`, all -1.
const LOC_UHUB_UNK: &[i64] = &[-1, -1, -1, -1, -1, -1];
/// `loc[]` at `uhidbus` with the default `reportid = -1`.
const LOC_UHIDBUS_UNK: &[i64] = &[-1];
/// `loc[]` at `ucombus` with the default `portno = -1`.
const LOC_UCOMBUS_UNK: &[i64] = &[-1];
/// `loc[]` at `mii` with the default `phy = -1`.
const LOC_MII_UNK: &[i64] = &[-1];
/// `loc[]` at `wsemuldisplaydev` with the defaults `console = -1, primary = -1, mux = 1`.
const LOC_WSEMULDISPLAYDEV_UNK: &[i64] = &[-1, -1, 1];
/// `loc[]` at `puc` with the default `port = -1`.
const LOC_PUC_UNK: &[i64] = &[-1];
/// `loc[]` at `wdc` with the defaults `channel = -1, drive = -1`.
const LOC_WDC_UNK: &[i64] = &[-1, -1];

/// `cf_locnames` at `pcibus`: `bus`.
const LN_PCIBUS: i32 = 1;
/// `cf_locnames` at `pci`: `dev`, `function`.
const LN_PCI: i32 = 3;
/// `cf_locnames` at `scsibus`: `target`, `lun`.
const LN_SCSIBUS: i32 = 6;
/// `cf_locnames` at `acpi`: `addr`.
const LN_ACPI: i32 = 9;
/// `cf_locnames` at `isa`: `port`, `size`, `iomem`, `iosiz`, `irq`, `drq`, `drq2`.
const LN_ISA: i32 = 11;
/// `cf_locnames` at `pckbcslot`: `slot`.
const LN_PCKBCSLOT: i32 = 19;
/// `cf_locnames` at `wskbddev`: `console`, `mux`.
const LN_WSKBDDEV: i32 = 21;
/// `cf_locnames` at `wsmousedev`: `mux`.
const LN_WSMOUSEDEV: i32 = 24;
/// `cf_locnames` at `uhub`: `port`, `configuration`, `interface`, `vendor`, `product`, `release`.
const LN_UHUB: i32 = 26;
/// `cf_locnames` at `uhidbus`: `reportid`.
const LN_UHIDBUS: i32 = 33;
/// `cf_locnames` at `ucombus`: `portno`.
const LN_UCOMBUS: i32 = 35;
/// `cf_locnames` at `mii`: `phy`.
const LN_MII: i32 = 37;
/// `cf_locnames` at `wsemuldisplaydev`: `console`, `primary`, `mux`.
const LN_WSEMULDISPLAYDEV: i32 = 39;
/// `cf_locnames` at `puc`: `port`.
const LN_PUC: i32 = 43;
/// `cf_locnames` at `wdc`: `channel`, `drive`.
const LN_WDC: i32 = 45;

/// `cfdata[]`.
#[rustfmt::skip] // a line per row
static CFDATA: [Cfdata; 85] = [
    // 0: mainbus0 at root
    Cfdata::new(&MAINBUS, 0, FSTATE_NOTFOUND, &[], 0, &[], 0, 0),
    // 1: cpu0 at mainbus?
    Cfdata::new(&CPU, 0, FSTATE_NOTFOUND, &[], 0, PV_MAINBUS, 0, 0),
    // 2: pci* at mainbus0
    Cfdata::new(&PCI, 0, FSTATE_STAR, LOC_PCIBUS_UNK, 0, PV_MAINBUS, LN_PCIBUS, 0),
    // 3: virtio* at pci?
    Cfdata::new(&VIRTIO_PCI, 0, FSTATE_STAR, LOC_PCI_UNK, 0, PV_PCI, LN_PCI, 0),
    // 4: vio* at virtio?
    Cfdata::new(&VIO, 0, FSTATE_STAR, &[], 0, PV_VIRTIO, 0, 0),
    // 5: vioblk* at virtio?
    Cfdata::new(&VIOBLK, 0, FSTATE_STAR, &[], 0, PV_VIRTIO, 0, 0),
    // 6: scsibus* at scsi? (vioblk, ahci, nvme, vioscsi, umass, sdmmc, mpi), scsibus* at softraid?
    Cfdata::new(&SCSIBUS, 0, FSTATE_STAR, &[], 0, PV_SCSI, 0, 0),
    // 7: sd* at scsibus?
    Cfdata::new(&SD, 0, FSTATE_STAR, LOC_SCSIBUS_UNK, 0, PV_SCSIBUS, LN_SCSIBUS, 0),
    // 8: cd* at scsibus?
    Cfdata::new(&CD, 0, FSTATE_STAR, LOC_SCSIBUS_UNK, 0, PV_SCSIBUS, LN_SCSIBUS, 0),
    // 9: ahci* at pci? flags 0x0000
    Cfdata::new(&AHCI_PCI, 0, FSTATE_STAR, LOC_PCI_UNK, 0, PV_PCI, LN_PCI, 0),
    // 10: bios0 at mainbus0
    Cfdata::new(&BIOS, 0, FSTATE_NOTFOUND, &[], 0, PV_MAINBUS, 0, 0),
    // 11: acpi0 at bios0
    Cfdata::new(&ACPI_BIOS, 0, FSTATE_NOTFOUND, &[], 0, PV_BIOS, 0, 0),
    // 12: acpitimer* at acpi?
    Cfdata::new(&ACPITIMER, 0, FSTATE_STAR, LOC_ACPI_UNK, 0, PV_ACPI, LN_ACPI, 0),
    // 13: acpihpet* at acpi?
    Cfdata::new(&ACPIHPET, 0, FSTATE_STAR, LOC_ACPI_UNK, 0, PV_ACPI, LN_ACPI, 0),
    // 14: acpimadt0 at acpi?
    Cfdata::new(&ACPIMADT, 0, FSTATE_NOTFOUND, LOC_ACPI_UNK, 0, PV_ACPI, LN_ACPI, 0),
    // 15: ioapic* at mainbus?
    Cfdata::new(&IOAPIC, 0, FSTATE_STAR, &[], 0, PV_MAINBUS, 0, 0),
    // 16: acpiprt* at acpi?
    Cfdata::new(&ACPIPRT, 0, FSTATE_STAR, LOC_ACPI_UNK, 0, PV_ACPI, LN_ACPI, 0),
    // 17: acpipci* at acpi?
    Cfdata::new(&ACPIPCI, 0, FSTATE_STAR, LOC_ACPI_UNK, 0, PV_ACPI, LN_ACPI, 0),
    // 18: acpimcfg* at acpi?
    Cfdata::new(&ACPIMCFG, 0, FSTATE_STAR, LOC_ACPI_UNK, 0, PV_ACPI, LN_ACPI, 0),
    // 19: ppb* at pci?
    Cfdata::new(&PPB, 0, FSTATE_STAR, LOC_PCI_UNK, 0, PV_PCI, LN_PCI, 0),
    // 20: pci* at ppb?
    Cfdata::new(&PCI, 0, FSTATE_STAR, LOC_PCIBUS_UNK, 0, PV_PPB, LN_PCIBUS, 0),
    // 21: isa0 at mainbus0
    Cfdata::new(&ISA, 0, FSTATE_NOTFOUND, &[], 0, PV_MAINBUS, 0, 0),
    // 22: com0 at isa? port 0x3f8 irq 4
    Cfdata::new(&COM_ISA, 0, FSTATE_NOTFOUND, &[0x3f8, 0, -1, 0, 4, -1, -1], 0, PV_ISA, LN_ISA, 0),
    // 23: com1 at isa? port 0x2f8 irq 3
    Cfdata::new(&COM_ISA, 1, FSTATE_NOTFOUND, &[0x2f8, 0, -1, 0, 3, -1, -1], 0, PV_ISA, LN_ISA, 0),
    // 24: com2 at isa? port 0x3e8 irq 5
    Cfdata::new(&COM_ISA, 2, FSTATE_NOTFOUND, &[0x3e8, 0, -1, 0, 5, -1, -1], 0, PV_ISA, LN_ISA, 0),
    // 25: com3 at isa? disable port 0x2e8 irq 9
    Cfdata::new(&COM_ISA, 3, FSTATE_DNOTFOUND, &[0x2e8, 0, -1, 0, 9, -1, -1], 0, PV_ISA, LN_ISA, 0),
    // 26: com0 at acpi? addr 0x3f8
    Cfdata::new(&COM_ACPI, 0, FSTATE_NOTFOUND, &[0x3f8], 0, PV_ACPI, LN_ACPI, 0),
    // 27: com1 at acpi? addr 0x2f8
    Cfdata::new(&COM_ACPI, 1, FSTATE_NOTFOUND, &[0x2f8], 0, PV_ACPI, LN_ACPI, 0),
    // 28: com2 at acpi? addr 0x3e8
    Cfdata::new(&COM_ACPI, 2, FSTATE_NOTFOUND, &[0x3e8], 0, PV_ACPI, LN_ACPI, 0),
    // 29: com3 at acpi? addr 0x2e8
    Cfdata::new(&COM_ACPI, 3, FSTATE_NOTFOUND, &[0x2e8], 0, PV_ACPI, LN_ACPI, 0),
    // 30: com* at acpi?
    Cfdata::new(&COM_ACPI, 4, FSTATE_STAR, LOC_ACPI_UNK, 0, PV_ACPI, LN_ACPI, 4),
    // 31: cpu* at mainbus? (GENERIC.MP)
    Cfdata::new(&CPU, 1, FSTATE_STAR, &[], 0, PV_MAINBUS, 0, 1),
    // 32: softraid0 at root (sys/conf/GENERIC, which amd64's includes before its own devices)
    Cfdata::new(&SOFTRAID, 0, FSTATE_NOTFOUND, &[], 0, &[], 0, 0),
    // 33: nvme* at pci? (sys/arch/amd64/conf/GENERIC:473)
    Cfdata::new(&NVME_PCI, 0, FSTATE_STAR, LOC_PCI_UNK, 0, PV_PCI, LN_PCI, 0),
    // 34: vioscsi* at virtio? (sys/arch/amd64/conf/GENERIC:728)
    Cfdata::new(&VIOSCSI, 0, FSTATE_STAR, &[], 0, PV_VIRTIO, 0, 0),
    // 35: pckbc0 at isa? flags 0x00
    Cfdata::new(&PCKBC_ISA, 0, FSTATE_NOTFOUND, LOC_ISA_UNK, 0, PV_ISA, LN_ISA, 0),
    // 36: pckbd* at pckbc?
    Cfdata::new(&PCKBD, 0, FSTATE_STAR, LOC_PCKBCSLOT_UNK, 0, PV_PCKBC, LN_PCKBCSLOT, 0),
    // 37: pms* at pckbc?
    Cfdata::new(&PMS, 0, FSTATE_STAR, LOC_PCKBCSLOT_UNK, 0, PV_PCKBC, LN_PCKBCSLOT, 0),
    // 38: wskbd* at pckbd? mux 1
    Cfdata::new(&WSKBD, 0, FSTATE_STAR, LOC_WSKBDDEV_MUX1, 0, PV_PCKBD, LN_WSKBDDEV, 0),
    // 39: wsmouse* at pms? mux 0
    Cfdata::new(&WSMOUSE, 0, FSTATE_STAR, LOC_WSMOUSEDEV_MUX0, 0, PV_PMS, LN_WSMOUSEDEV, 0),
    // 40: pcppi0 at isa?
    Cfdata::new(&PCPPI, 0, FSTATE_NOTFOUND, LOC_ISA_UNK, 0, PV_ISA, LN_ISA, 0),
    // 41: spkr0 at pcppi?
    Cfdata::new(&SPKR, 0, FSTATE_NOTFOUND, &[], 0, PV_PCPPI, 0, 0),
    // 42: xhci* at pci? (sys/arch/amd64/conf/GENERIC:229)
    Cfdata::new(&XHCI, 0, FSTATE_STAR, LOC_PCI_UNK, 0, PV_PCI, LN_PCI, 0),
    // 43: ehci* at pci? (sys/arch/amd64/conf/GENERIC:230)
    Cfdata::new(&EHCI, 0, FSTATE_STAR, LOC_PCI_UNK, 0, PV_PCI, LN_PCI, 0),
    // 44: uhci* at pci? (sys/arch/amd64/conf/GENERIC:232)
    Cfdata::new(&UHCI, 0, FSTATE_STAR, LOC_PCI_UNK, 0, PV_PCI, LN_PCI, 0),
    // 45: ohci* at pci? (sys/arch/amd64/conf/GENERIC:234)
    Cfdata::new(&OHCI, 0, FSTATE_STAR, LOC_PCI_UNK, 0, PV_PCI, LN_PCI, 0),
    // 46: usb* at xhci?, usb* at ehci?, usb* at uhci?, usb* at ohci? (sys/arch/amd64/conf/GENERIC:239-242)
    Cfdata::new(&USB, 0, FSTATE_STAR, &[], 0, PV_USBUS, 0, 0),
    // 47: uhub* at usb? (sys/arch/amd64/conf/GENERIC:245)
    Cfdata::new(&UHUB, 0, FSTATE_STAR, &[], 0, PV_USB, 0, 0),
    // 48: uhub* at uhub? (sys/arch/amd64/conf/GENERIC:246)
    Cfdata::new(&UHUB, 0, FSTATE_STAR, LOC_UHUB_UNK, 0, PV_UHUB, LN_UHUB, 0),
    // 49: uftdi* at uhub? (sys/arch/amd64/conf/GENERIC:259)
    Cfdata::new(&UFTDI, 0, FSTATE_STAR, LOC_UHUB_UNK, 0, PV_UHUB, LN_UHUB, 0),
    // 50: ucom* at uftdi? (sys/arch/amd64/conf/GENERIC:260)
    Cfdata::new(&UCOM, 0, FSTATE_STAR, LOC_UCOMBUS_UNK, 0, PV_UFTDI, LN_UCOMBUS, 0),
    // 51: uaudio* at uhub? (sys/arch/amd64/conf/GENERIC:287)
    Cfdata::new(&UAUDIO, 0, FSTATE_STAR, LOC_UHUB_UNK, 0, PV_UHUB, LN_UHUB, 0),
    // 52: umass* at uhub? (sys/arch/amd64/conf/GENERIC:292)
    Cfdata::new(&UMASS, 0, FSTATE_STAR, LOC_UHUB_UNK, 0, PV_UHUB, LN_UHUB, 0),
    // 53: uhidev* at uhub? (sys/arch/amd64/conf/GENERIC:295)
    Cfdata::new(&UHIDEV, 0, FSTATE_STAR, LOC_UHUB_UNK, 0, PV_UHUB, LN_UHUB, 0),
    // 54: ums* at uhidev? (sys/arch/amd64/conf/GENERIC:296)
    Cfdata::new(&UMS, 0, FSTATE_STAR, LOC_UHIDBUS_UNK, 0, PV_UHIDEV, LN_UHIDBUS, 0),
    // 55: wsmouse* at ums? mux 0 (sys/arch/amd64/conf/GENERIC:297)
    Cfdata::new(&WSMOUSE, 0, FSTATE_STAR, LOC_WSMOUSEDEV_MUX0, 0, PV_UMS, LN_WSMOUSEDEV, 0),
    // 56: uwacom* at uhidev? (sys/arch/amd64/conf/GENERIC:302)
    Cfdata::new(&UWACOM, 0, FSTATE_STAR, LOC_UHIDBUS_UNK, 0, PV_UHIDEV, LN_UHIDBUS, 0),
    // 57: wsmouse* at uwacom? mux 0 (sys/arch/amd64/conf/GENERIC:303)
    Cfdata::new(&WSMOUSE, 0, FSTATE_STAR, LOC_WSMOUSEDEV_MUX0, 0, PV_UWACOM, LN_WSMOUSEDEV, 0),
    // 58: ukbd* at uhidev? (sys/arch/amd64/conf/GENERIC:304)
    Cfdata::new(&UKBD, 0, FSTATE_STAR, LOC_UHIDBUS_UNK, 0, PV_UHIDEV, LN_UHIDBUS, 0),
    // 59: wskbd* at ukbd? mux 1 (sys/arch/amd64/conf/GENERIC:305)
    Cfdata::new(&WSKBD, 0, FSTATE_STAR, LOC_WSKBDDEV_MUX1, 0, PV_UKBD, LN_WSKBDDEV, 0),
    // 60: uhid* at uhidev? (sys/arch/amd64/conf/GENERIC:310)
    Cfdata::new(&UHID, 0, FSTATE_STAR, LOC_UHIDBUS_UNK, 0, PV_UHIDEV, LN_UHIDBUS, 0),
    // 61: cdce* at uhub? (sys/arch/amd64/conf/GENERIC:325)
    Cfdata::new(&CDCE, 0, FSTATE_STAR, LOC_UHUB_UNK, 0, PV_UHUB, LN_UHUB, 0),
    // 62: ugen* at uhub? (sys/arch/amd64/conf/GENERIC:339)
    Cfdata::new(&UGEN, 0, FSTATE_STAR, LOC_UHUB_UNK, 0, PV_UHUB, LN_UHUB, 0),
    // 63: sdhc* at pci? (sys/arch/amd64/conf/GENERIC:377)
    Cfdata::new(&SDHC_PCI, 0, FSTATE_STAR, LOC_PCI_UNK, 0, PV_PCI, LN_PCI, 0),
    // 64: sdmmc* at sdhc? (sys/arch/amd64/conf/GENERIC:378)
    Cfdata::new(&SDMMC, 0, FSTATE_STAR, &[], 0, PV_SDHC, 0, 0),
    // 65: mpi* at pci? (sys/arch/amd64/conf/GENERIC:452)
    Cfdata::new(&MPI, 0, FSTATE_STAR, LOC_PCI_UNK, 0, PV_PCI, LN_PCI, 0),
    // 66: em* at pci? (sys/arch/amd64/conf/GENERIC:538)
    Cfdata::new(&EM, 0, FSTATE_STAR, LOC_PCI_UNK, 0, PV_PCI, LN_PCI, 0),
    // 67: re* at pci? (sys/arch/amd64/conf/GENERIC:551)
    Cfdata::new(&RE, 0, FSTATE_STAR, LOC_PCI_UNK, 0, PV_PCI, LN_PCI, 0),
    // 68: vmx* at pci? (sys/arch/amd64/conf/GENERIC:566)
    Cfdata::new(&VMX, 0, FSTATE_STAR, LOC_PCI_UNK, 0, PV_PCI, LN_PCI, 0),
    // 69: rlphy* at mii? (sys/arch/amd64/conf/GENERIC:626)
    Cfdata::new(&RLPHY, 0, FSTATE_STAR, LOC_MII_UNK, 0, PV_MII, LN_MII, 0),
    // 70: rgephy* at mii? (sys/arch/amd64/conf/GENERIC:637)
    Cfdata::new(&RGEPHY, 0, FSTATE_STAR, LOC_MII_UNK, 0, PV_MII, LN_MII, 0),
    // 71: ukphy* at mii? (sys/arch/amd64/conf/GENERIC:645)
    Cfdata::new(&UKPHY, 0, FSTATE_STAR, LOC_MII_UNK, 0, PV_MII, LN_MII, 0),
    // 72: azalia* at pci? (sys/arch/amd64/conf/GENERIC:658)
    Cfdata::new(&AZALIA, 0, FSTATE_STAR, LOC_PCI_UNK, 0, PV_PCI, LN_PCI, 0),
    // 73: audio* at azalia?, audio* at uaudio? (sys/arch/amd64/conf/GENERIC:288,690,692)
    Cfdata::new(&AUDIO, 0, FSTATE_STAR, &[], 0, PV_AUDIO, 0, 0),
    // 74: viomb* at virtio? (sys/arch/amd64/conf/GENERIC:726)
    Cfdata::new(&VIOMB, 0, FSTATE_STAR, &[], 0, PV_VIRTIO, 0, 0),
    // 75: viornd* at virtio? (sys/arch/amd64/conf/GENERIC:727)
    Cfdata::new(&VIORND, 0, FSTATE_STAR, &[], 0, PV_VIRTIO, 0, 0),
    // 76: efifb0 at mainbus? (sys/arch/amd64/conf/GENERIC:440)
    Cfdata::new(&EFIFB, 0, FSTATE_NOTFOUND, &[], 0, PV_MAINBUS, 0, 0),
    // 77: wsdisplay0 at efifb? (sys/arch/amd64/conf/GENERIC:441)
    Cfdata::new(&WSDISPLAY, 0, FSTATE_NOTFOUND, LOC_WSEMULDISPLAYDEV_UNK, 0, PV_EFIFB, LN_WSEMULDISPLAYDEV, 0),
    // 78: lpt0 at isa? port 0x378 irq 7 (sys/arch/amd64/conf/GENERIC:435)
    Cfdata::new(&LPT_ISA, 0, FSTATE_NOTFOUND, &[0x378, 0, -1, 0, 7, -1, -1], 0, PV_ISA, LN_ISA, 0),
    // 79: puc* at pci? (sys/arch/amd64/conf/GENERIC:373)
    Cfdata::new(&PUC, 0, FSTATE_STAR, LOC_PCI_UNK, 0, PV_PCI, LN_PCI, 0),
    // 80: com* at puc? (sys/arch/amd64/conf/GENERIC:429)
    Cfdata::new(&COM_PUC, 4, FSTATE_STAR, LOC_PUC_UNK, 0, PV_PUC, LN_PUC, 4),
    // 81: lpt* at puc? (sys/arch/amd64/conf/GENERIC:438)
    Cfdata::new(&LPT_PUC, 1, FSTATE_STAR, LOC_PUC_UNK, 0, PV_PUC, LN_PUC, 1),
    // 82: wdc0 at isa? disable port 0x1f0 irq 14 flags 0x00 (sys/arch/amd64/conf/GENERIC:498)
    Cfdata::new(&WDC_ISA, 0, FSTATE_DNOTFOUND, &[0x1f0, 0, -1, 0, 14, -1, -1], 0, PV_ISA, LN_ISA, 0),
    // 83: wdc1 at isa? disable port 0x170 irq 15 flags 0x00 (sys/arch/amd64/conf/GENERIC:499)
    Cfdata::new(&WDC_ISA, 1, FSTATE_DNOTFOUND, &[0x170, 0, -1, 0, 15, -1, -1], 0, PV_ISA, LN_ISA, 0),
    // 84: wd* at wdc? flags 0x0000 (sys/arch/amd64/conf/GENERIC:503)
    Cfdata::new(&WD, 0, FSTATE_STAR, LOC_WDC_UNK, 0, PV_WDC, LN_WDC, 0),
];

/// `locnames[]`: the names of the locators.
static LOCNAMES: [&[u8]; 27] = [
    b"bus",
    b"dev",
    b"function",
    b"target",
    b"lun",
    b"addr",
    b"port",
    b"size",
    b"iomem",
    b"iosiz",
    b"irq",
    b"drq",
    b"drq2",
    b"slot",
    b"console",
    b"mux",
    b"configuration",
    b"interface",
    b"vendor",
    b"product",
    b"release",
    b"reportid",
    b"portno",
    b"phy",
    b"primary",
    b"channel",
    b"drive",
];
/// `locnamp[]`: the empty run, then pcibus's, pci's, scsibus's, acpi's, isa's, pckbcslot's,
/// wskbddev's, wsmousedev's, uhub's, uhidbus's, ucombus's, mii's,
/// wsemuldisplaydev's, puc's and wdc's, each in the order of a row's.
static LOCNAMP: [i16; 48] = [
    -1, 0, -1, 1, 2, -1, 3, 4, -1, 5, -1, 6, 7, 8, 9, 10, 11, 12, -1, 13, -1, 14, 15, -1, 15, -1,
    6, 16, 17, 18, 19, 20, -1, 21, -1, 22, -1, 23, -1, 14, 24, 15, -1, 6, -1, 25, 26, -1,
];

/// `nam2blk[]` (autoconf.c:286): the block majors, by the driver's name.
static NAM2BLK: [Nam2blk; 6] = [
    Nam2blk {
        name: b"wd",
        maj: 0,
    },
    Nam2blk {
        name: b"fd",
        maj: 2,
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

/// How many pseudo-devices.
const NPDEVINIT: usize = 15 + cfg!(feature = "fuse") as usize;

/// `pdevinit[]`: the pseudo-devices of the machine-independent GENERIC, those that are ported, with
/// their counts and in its order; then the machine's, `nvram 1` and `wsmux 2`; and `rd 1`, which is
/// the RAMDISK kernels': as arm64's, this kernel can boot its root from rd0a.
static PDEVINIT: [Pdevinit; NPDEVINIT] = [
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
    Pdevinit::new(b"nvram", nvramattach, 1),
    Pdevinit::new(b"wsmux", wsmuxattach, 2),
    Pdevinit::new(b"rd", rdattach, 1),
];

/// The tables `kernel::dev::autoconf` reads.
pub static IOCONF: Ioconf = Ioconf {
    cfdata: &CFDATA,
    // `mainbus0`, `softraid0`.
    roots: &[0, 32],
    pdevinit: &PDEVINIT,
    locnames: &LOCNAMES,
    locnamp: &LOCNAMP,
    nam2blk: &NAM2BLK,
};
/* </CODE> */
