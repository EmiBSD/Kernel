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
//! - The rows are those of the drivers that N10.4 and N10.5 have brought, each step's in the order in which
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
use crate::dev::bio::bioattach;
use crate::dev::device::{
    Cfdata, FSTATE_DNOTFOUND, FSTATE_NOTFOUND, FSTATE_STAR, Ioconf, Pdevinit, Typed,
};
use crate::dev::disk::Nam2blk;
use crate::dev::isa::com_isa::ComIsa;
use crate::dev::isa::isa::IsaDriver;
use crate::dev::isa::pckbc_isa::PckbcIsa;
use crate::dev::isa::pcppi::PcppiIsa;
use crate::dev::isa::spkr::SpkrDriver;
use crate::dev::pci::ahci_pci::AHCI_PCI;
use crate::dev::pci::nvme_pci::NVME_PCI;
use crate::dev::pci::pci::PCI;
use crate::dev::pci::ppb::PPB;
use crate::dev::pci::virtio_pci::VIRTIO_PCI;
use crate::dev::pckbc::pckbd::PckbdDriver;
use crate::dev::pckbc::pms::PmsDriver;
use crate::dev::pv::if_vio::VIO;
use crate::dev::pv::vioblk::VIOBLK;
use crate::dev::pv::vioscsi::VIOSCSI;
use crate::dev::rd::rdattach;
use crate::dev::scsi::cd::CdDriver;
use crate::dev::scsi::scsiconf::SCSIBUS;
use crate::dev::scsi::sd::SdDriver;
use crate::dev::softraid::SoftraidDriver;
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

/// `efifb_ca`, with the kernel's glue.
static EFIFB: Typed<EfifbDriver<Kern>> = Typed::NEW;
/// `wsdisplay_emul_ca`, with the kernel's glue.
static WSDISPLAY: Typed<WsdisplayDriver<Kern>> = Typed::NEW;

/// `pv[]` for children of `mainbus0` (`cfdata[0]`).
const PV_MAINBUS: &[i16] = &[0];
/// `pv[]` for children of `pci*`, at mainbus0 and at ppb (`cfdata[2]`, `cfdata[20]`).
const PV_PCI: &[i16] = &[2, 20];
/// `pv[]` for children of `virtio*` (`cfdata[3]`).
const PV_VIRTIO: &[i16] = &[3];
/// `pv[]` for children of the `scsi` attribute, carried by `vioblk*` (`cfdata[5]`), by `ahci*`,
/// through its atascsi (`cfdata[9]`), by `nvme*` (`cfdata[33]`) and by `vioscsi*` (`cfdata[34]`),
/// and of `softraid0` (`cfdata[32]`).
const PV_SCSI: &[i16] = &[5, 9, 32, 33, 34];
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
/// `pv[]` for children of `efifb0` (`cfdata[42]`).
const PV_EFIFB: &[i16] = &[42];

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
/// `loc[]` at `wsemuldisplaydev` with the defaults `console = -1, primary = -1, mux = 1`.
const LOC_WSEMULDISPLAYDEV_UNK: &[i64] = &[-1, -1, 1];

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
/// `cf_locnames` at `wsemuldisplaydev`: `console`, `primary`, `mux`.
const LN_WSEMULDISPLAYDEV: i32 = 26;

/// `cfdata[]`.
#[rustfmt::skip] // a line per row
static CFDATA: [Cfdata; 44] = [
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
    // 6: scsibus* at scsi? (vioblk, ahci, nvme, vioscsi), scsibus* at softraid?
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
    // 42: efifb0 at mainbus? (sys/arch/amd64/conf/GENERIC:440)
    Cfdata::new(&EFIFB, 0, FSTATE_NOTFOUND, &[], 0, PV_MAINBUS, 0, 0),
    // 43: wsdisplay0 at efifb? (sys/arch/amd64/conf/GENERIC:441)
    Cfdata::new(&WSDISPLAY, 0, FSTATE_NOTFOUND, LOC_WSEMULDISPLAYDEV_UNK, 0, PV_EFIFB, LN_WSEMULDISPLAYDEV, 0),
];

/// `locnames[]`: the names of the locators.
static LOCNAMES: [&[u8]; 17] = [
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
    b"primary",
];
/// `locnamp[]`: the empty run, then pcibus's, pci's, scsibus's, acpi's, isa's, pckbcslot's,
/// wskbddev's, wsmousedev's and wsemuldisplaydev's, each in the order of a row's.
static LOCNAMP: [i16; 30] = [
    -1, 0, -1, 1, 2, -1, 3, 4, -1, 5, -1, 6, 7, 8, 9, 10, 11, 12, -1, 13, -1, 14, 15, -1, 15, -1,
    14, 16, 15, -1,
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
