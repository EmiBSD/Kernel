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
//! Devices (N7, docs/ROADMAP.md): the device tree, autoconfiguration and the driver
//! interface (`subr_autoconf.c`, `<sys/device.h>`, N7.1a); the interrupt handler and arm64's
//! interrupt core (N7.2a1); the drivers follow from N7.2 (the device tree's `dev/fdt`: psci(4) and
//! plrtc(4), N7.2b2a); the virtio core and its children (`dev/pv`, N7.3a); intrmap(9) and
//! `bus_dma(9)`'s map half (N7.3b); the device switch's roles (`conf`, N8.8a); the console table (`cons`, N7.9b1) and wscons (`wscons`: its event queue, N7.9b1); the raster fonts
//! (`wsfont`, N7.9a/c); the raster operations (`rasops`, N7.9a/c); the PCI bus (`pci`, N7.5); the SCSI
//! wire formats (`scsi`, N7.4d); audio(4) (`audio`, N7.12a), its mu-law conversions (`mulaw`) and its hardware interface
//! (`audio_if`); mii(4) and its PHYs (`mii`, N7.8a); bio(4) (`bio`) and softraid(4)'s metadata area and types (`softraidvar`), core (`softraid`) and its
//! RAID 0, RAID 1, RAID 5, RAID 6 and CONCAT disciplines (`softraid_raid0`, `softraid_raid1`,
//! `softraid_raid5`, `softraid_raid6`, `softraid_concat`, N7.7f), CRYPTO and RAID 1C
//! (`softraid_crypto`, `softraid_raid1c`, N8.3); the SATA port multiplier's registers
//! and atascsi(4), the SCSI to ATA layer of the SATA host controllers (`ata`, N7.7b); ipmi(4)
//! (`ipmi`, `ipmivar`, N7.12b); loadfirmware(9) (`firmload`, N7.12b); the firmware's SMBIOS tables
//! (`smbios`, N10.4.4); the ISA bus and com(4)'s place on it (`isa`, N10.4.13); the PS/2
//! keyboard and mouse (`pckbc`, N10.6.1).

pub mod acpi;
// amd64's (N10): for the host tests, its device switch and mm(4) alone.
#[cfg(any(not(target_os = "none"), target_arch = "x86_64"))]
pub mod amd64;
#[cfg(target_arch = "aarch64")]
pub mod arm64;
pub mod ata;
pub mod audio;
pub mod audio_if;
pub mod autoconf;
pub mod bio;
pub mod bus_dma;
pub mod bus_dma_load;
pub mod clock_subr;
pub mod conf;
pub mod cons;
pub mod consfile;
pub mod device;
pub mod disk;
pub mod diskmap;
pub mod disksubr;
pub mod evcount;
#[cfg(target_arch = "aarch64")]
pub mod fdt;
pub mod firmload;
pub mod hid;
pub mod ic;
pub mod intr;
pub mod intrmap;
pub mod ipmi;
pub mod ipmivar;
// The ISA bus (N10.4.13): amd64's, and the host tests'.
#[cfg(any(not(target_os = "none"), target_arch = "x86_64"))]
pub mod isa;
pub mod mii;
pub mod mm;
pub mod mulaw;
pub mod ofw;
pub mod pci;
// The PS/2 keyboard and mouse (N10.6.1): amd64's, and the host tests'.
#[cfg(any(not(target_os = "none"), target_arch = "x86_64"))]
pub mod pckbc;
// The CPU's I/O ports (N10.3.2): amd64's, and the host tests'.
#[cfg(any(not(target_os = "none"), target_arch = "x86_64"))]
pub mod pio;
// The ports of puc(4) (N10.6.4): amd64's, and the host tests'.
#[cfg(any(not(target_os = "none"), target_arch = "x86_64"))]
pub mod puc;
pub mod pv;
pub mod rasops;
pub mod rd;
pub mod rnd;
pub mod scsi;
pub mod sdmmc;
pub mod sensors;
// The firmware's tables (N10.4.4): amd64's bios(4), and the host tests'.
#[cfg(any(not(target_os = "none"), target_arch = "x86_64"))]
pub mod smbios;
pub mod softraid;
pub mod softraid_concat;
pub mod softraid_crypto;
pub mod softraid_raid0;
pub mod softraid_raid1;
pub mod softraid_raid1c;
pub mod softraid_raid5;
pub mod softraid_raid6;
pub mod softraidvar;
// A part of a card's registers (N10.6.4): amd64's, and the host tests'.
#[cfg(any(not(target_os = "none"), target_arch = "x86_64"))]
pub mod subregion;
pub mod usb;
#[cfg(feature = "boot_config")]
pub mod userconf;
pub mod vnd;
pub mod watchdog;
pub mod wscons;
pub mod wsfont;

/// The machine that is built, by function: what the shared code calls a machine's module by.
#[cfg(target_arch = "x86_64")]
pub use self::amd64 as machine;
#[cfg(target_arch = "aarch64")]
pub use self::arm64 as machine;
/* </CODE> */
