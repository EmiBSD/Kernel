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

/*
 * Copyright (c) 2014 Patrick Wildt <patrick@blueri.se>
 * Copyright (c) 2005 Dale Rahn <drahn@dalerahn.com>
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
//! What `cfdata[]`, `pdevinit[]` and `consinit` name of the drivers that are the kernel's: the
//! `cfdriver` names (`struct cfdriver sd_cd` and its like), the typed attachments over
//! `bsd`'s glue, `config(8)`'s counts, the pseudo-device attach stubs, `pluart_init_cons`
//! (`pluart_fdt.c`) and `sysctl_ucominit`. The legacy device switch's entry points those files
//! also held are gone: the switch's rows are the drivers' own roles (`sys::specdev`).
//!
//! Upstream: sys/dev/ic/pluart.c @ 3ce1f3f79392
//! Upstream: sys/dev/ic/pluartvar.h @ 3ce1f3f79392
//! Upstream: sys/dev/fdt/pluart_fdt.c @ 3ce1f3f79392
//! LZ: sys/dev/ic/pluart.rs@e8249449d905
//! LZ: sys/dev/fdt/pluart_fdt.rs@e8249449d905
//!
//! ## Deviations
//! - None of its own; the drivers' are the kernel modules'.
//!
//! ## Redesign
//! - N8.8b: one file, machine-independent, in place of the per-driver shims of `dev/`,
//!   `dev/usb/`, `dev/wscons/`, `dev/ic/pluart.rs` and `scsi/` (docs/SCAFFOLDING.md: it
//!   goes when the machine's table is the kernel's, N9). amd64 re-points its `ioconf.rs`
//!   to it at N10. Since N8.3 also softraid(4)'s two names, which kept a file of their own
//!   while CRYPTO and RAID 1C were `bsd`'s.

use alloc::vec::Vec;

use kernel::dev::audio::Audio;
use kernel::dev::device::Typed;
use kernel::dev::ic::pluart as kpluart;
use kernel::dev::scsi::cd::CdDriver;
use kernel::dev::scsi::sd::SdDriver;
use kernel::dev::softraid::SoftraidDriver;
use kernel::dev::usb::ucom as kucom;
use kernel::dev::usb::ucom::UcomDriver;
use kernel::dev::usb::uftdi::UftdiDriver;
use kernel::dev::usb::ugen as kugen;
use kernel::dev::usb::ugen::UgenDriver;
use kernel::dev::usb::uhid::UhidDriver;
use kernel::dev::usb::ukbd::UkbdDriver;
use kernel::dev::usb::ums::UmsDriver;
use kernel::dev::usb::uwacom::UwacomDriver;
use kernel::dev::wscons::wsdisplay::WsdisplayDriver;
use kernel::dev::wscons::wskbd::WskbdDriver;
use kernel::dev::wscons::wsmouse::WsmouseDriver;
use sysdefs::base::types::Paddr;

use crate::dev::ic::com::comopen;
use crate::kern::proc_glue::BsdProcGlue;
use crate::machine::fdt::{fdt_find_cons, stdout_node};
use crate::sys::device::{CD_COCOVM, Cfdriver, DV_DISK, DV_DULL, DV_TTY};
use crate::sys::errno::Errno;
use crate::sys::specdev::{SERIAL_MAJOR, legacy_major_of, serial_row_set};
use crate::sys::termios::B115200;
use crate::sys::ttydefaults::TTYDEF_CFLAG;
use crate::sys::types::makedev;
use kernel::dev::cons::{CN_MIDPRI, cn_entry, cn_register, cn_select};
use kernel::dev::ofw::fdt::fdt_get_reg;

/// `NAUDIO`: `audio* at ...` is configured (`needs-flag`).
pub const NAUDIO: i32 = 1;
/// `NBIO`: the count `config(8)` writes into `bio.h` for `pseudo-device bio 1`.
pub const NBIO: i32 = 1;
/// `NCD`: the count `config(8)` writes for `cd* at scsibus?`.
pub const NCD: i32 = 1;
/// `NSD`: the count `config(8)` writes for `sd* at scsibus?`.
pub const NSD: i32 = 1;
/// `NUCOM`: `ucom* at uftdi?` is configured (`needs-flag`; GENERIC has it).
pub const NUCOM: i32 = 1;
/// `NUGEN`: `ugen* at uhub?` is configured (`needs-flag`).
pub const NUGEN: i32 = kugen::NUGEN;
/// `NUHID`: `uhid* at uhidev?` is configured (`needs-flag`).
pub const NUHID: i32 = 1;
/// `NUSB`: the count `config(8)` writes into `usb.h` for `usb*` (nonzero in GENERIC; only
/// whether it is zero matters, to `cdev_usb_init`).
pub const NUSB: i32 = 1;
/// `NVND`: vnd(4) units (`pseudo-device vnd 4` in GENERIC).
pub const NVND: i32 = 4;
/// `NWSKBD`: `wskbd* at ...` is configured (`needs-flag`).
pub const NWSKBD: i32 = 1;
/// `NWSMOUSE`: `wsmouse* at ...` is configured (`needs-flag`).
pub const NWSMOUSE: i32 = 1;
/// `NWSMUX`: `pseudo-device wsmux` is configured (`needs-flag`; GENERIC's count, 2, is the
/// `pdevinit[]` entry's).
pub const NWSMUX: i32 = 1;

// `cfdata[]`'s rows print these names (UKC); the rows' drivers are the kernel's
// (`Cfdata::native`).
/// `audio_cd`.
pub static AUDIO_CD: Cfdriver = Cfdriver::new(b"audio", DV_DULL, 0);
/// audio(4), the kernel's driver over `bsd`'s glue: `cfdata[]`'s row.
pub static AUDIO: Typed<Audio<BsdProcGlue>> = Typed::NEW;
/// `cd_cd`.
pub static CD_CD: Cfdriver = Cfdriver::new(b"cd", DV_DISK, CD_COCOVM);
/// cd(4), the kernel's driver over `bsd`'s glue: `cfdata[]`'s row.
pub static CD: Typed<CdDriver<BsdProcGlue>> = Typed::NEW;
/// `sd_cd`.
pub static SD_CD: Cfdriver = Cfdriver::new(b"sd", DV_DISK, CD_COCOVM);
/// sd(4), the kernel's driver over `bsd`'s glue: `cfdata[]`'s row.
pub static SD: Typed<SdDriver<BsdProcGlue>> = Typed::NEW;
/// `softraid_cd`.
pub static SOFTRAID_CD: Cfdriver = Cfdriver::new(b"softraid", DV_DULL, CD_COCOVM);
/// softraid(4), the kernel's driver over `bsd`'s glue: `cfdata[]`'s row.
pub static SOFTRAID: Typed<SoftraidDriver<BsdProcGlue>> = Typed::NEW;
/// `ucom_cd`.
pub static UCOM_CD: Cfdriver = Cfdriver::new(b"ucom", DV_TTY, 0);
/// ucom(4), the kernel's driver over `bsd`'s glue: `cfdata[]`'s row.
pub static UCOM: Typed<UcomDriver<BsdProcGlue>> = Typed::NEW;
/// `uftdi_cd`.
pub static UFTDI_CD: Cfdriver = Cfdriver::new(b"uftdi", DV_DULL, 0);
/// uftdi(4), the kernel's driver over `bsd`'s glue: `cfdata[]`'s row.
pub static UFTDI: Typed<UftdiDriver<BsdProcGlue>> = Typed::NEW;
/// `ugen_cd`.
pub static UGEN_CD: Cfdriver = Cfdriver::new(b"ugen", DV_DULL, 0);
/// ugen(4), the kernel's driver over `bsd`'s glue: `cfdata[]`'s row.
pub static UGEN: Typed<UgenDriver<BsdProcGlue>> = Typed::NEW;
/// `uhid_cd`.
pub static UHID_CD: Cfdriver = Cfdriver::new(b"uhid", DV_DULL, 0);
/// uhid(4), the kernel's driver over `bsd`'s glue: `cfdata[]`'s row.
pub static UHID: Typed<UhidDriver<BsdProcGlue>> = Typed::NEW;
/// `ukbd_cd`.
pub static UKBD_CD: Cfdriver = Cfdriver::new(b"ukbd", DV_DULL, 0);
/// ukbd(4), the kernel's driver over `bsd`'s glue: `cfdata[]`'s row.
pub static UKBD: Typed<UkbdDriver<BsdProcGlue>> = Typed::NEW;
/// `ums_cd`.
pub static UMS_CD: Cfdriver = Cfdriver::new(b"ums", DV_DULL, 0);
/// ums(4), the kernel's driver over `bsd`'s glue: `cfdata[]`'s row.
pub static UMS: Typed<UmsDriver<BsdProcGlue>> = Typed::NEW;
/// `uwacom_cd`.
pub static UWACOM_CD: Cfdriver = Cfdriver::new(b"uwacom", DV_DULL, 0);
/// uwacom(4), the kernel's driver over `bsd`'s glue: `cfdata[]`'s row.
pub static UWACOM: Typed<UwacomDriver<BsdProcGlue>> = Typed::NEW;
/// `wsdisplay_cd`.
pub static WSDISPLAY_CD: Cfdriver = Cfdriver::new(b"wsdisplay", DV_TTY, 0);
/// wsdisplay(4), the kernel's driver over `bsd`'s glue: `cfdata[]`'s row.
pub static WSDISPLAY: Typed<WsdisplayDriver<BsdProcGlue>> = Typed::NEW;
/// `wskbd_cd`.
pub static WSKBD_CD: Cfdriver = Cfdriver::new(b"wskbd", DV_TTY, 0);
/// wskbd(4), the kernel's driver over `bsd`'s glue: `cfdata[]`'s row.
pub static WSKBD: Typed<WskbdDriver<BsdProcGlue>> = Typed::NEW;
/// `wsmouse_cd`.
pub static WSMOUSE_CD: Cfdriver = Cfdriver::new(b"wsmouse", DV_TTY, 0);
/// wsmouse(4), the kernel's driver over `bsd`'s glue: `cfdata[]`'s row.
pub static WSMOUSE: Typed<WsmouseDriver<BsdProcGlue>> = Typed::NEW;
/// `pluart_cd`'s name, which `cfdata[]`'s two `pluart*` rows print (UKC).
pub static PLUART_CD: Cfdriver = Cfdriver::new(b"pluart", DV_TTY, 0);

/// The kernel's pluart(4) on the device tree over `bsd`'s glue: `cfdata[]`'s `pluart* at
/// fdt?` row names it.
pub static PLUART_FDT: Typed<kernel::dev::fdt::pluart_fdt::PluartFdt<BsdProcGlue>> = Typed::NEW;

/// The kernel's pluart(4) on ACPI over `bsd`'s glue: `cfdata[]`'s `pluart* at acpi?` row
/// names it.
pub static PLUART_ACPI: Typed<kernel::dev::acpi::pluart_acpi::PluartAcpi<BsdProcGlue>> = Typed::NEW;

/// `pluartdev`: the kernel's row, which the console puts in com's slot.
static PLUART_ROW: kpluart::PluartRow<BsdProcGlue> = kpluart::PluartRow::NEW;

/// `bioattach`: the pseudo-device's attach function; nothing to do.
pub fn bioattach(_nunits: i32) {}

/// `sysctl_ucominit`: `hw.ucomnames`.
pub fn sysctl_ucominit() -> Vec<u8> {
    kucom::sysctl_ucominit::<BsdProcGlue>()
}

/// `pluart_init_cons` (`pluart_fdt.c`) with `pluartcnattach`'s half that is the console
/// table's: the PL011 `/chosen` names becomes the console (the kernel's `pluartcnattach`
/// maps it), in com's character device slot. `ENOMEM` when its registers cannot be mapped,
/// `ENXIO` when no `com` slot exists, as the C's.
pub fn pluart_init_cons() -> Result<(), Errno> {
    let Some(node) = fdt_find_cons(b"arm,pl011") else {
        return Ok(());
    };
    let Ok(reg) = fdt_get_reg(Some(node), 0) else {
        return Ok(());
    };

    kpluart::pluartcnattach(
        stdout_node(),
        Paddr::new(reg.addr as usize),
        B115200 as i32,
        TTYDEF_CFLAG,
    )?;

    // Look for major of com(4) to replace (the lookup's slot is that major's).
    if legacy_major_of(comopen) != Some(SERIAL_MAJOR) {
        return Err(Errno::ENXIO);
    }

    let cn = cn_register(&kpluart::PLUARTCN, &kpluart::PLUARTCONS, CN_MIDPRI);
    cn_select(cn);
    cn_entry(cn).cn_dev.set(makedev(SERIAL_MAJOR, 0));
    serial_row_set(&PLUART_ROW); // KLUDGE

    Ok(())
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use std::{assert, assert_eq};

    use super::*;
    use crate::kern::subr_pool::tests::setup_real_memory;
    use crate::sys::specdev::BSD_DEVSW;
    use crate::sys::types::makedev;
    use kernel::dev::usb::usb as kusb;
    use kernel::fs::spec::Devsw;
    use sysdefs::dev::usb::usb::*;

    #[test]
    fn the_driver_names_are_the_c_s() {
        let names: [(&Cfdriver, &[u8]); 14] = [
            (&AUDIO_CD, b"audio"),
            (&CD_CD, b"cd"),
            (&PLUART_CD, b"pluart"),
            (&SD_CD, b"sd"),
            (&UCOM_CD, b"ucom"),
            (&UFTDI_CD, b"uftdi"),
            (&UGEN_CD, b"ugen"),
            (&UHID_CD, b"uhid"),
            (&UKBD_CD, b"ukbd"),
            (&UMS_CD, b"ums"),
            (&UWACOM_CD, b"uwacom"),
            (&WSDISPLAY_CD, b"wsdisplay"),
            (&WSKBD_CD, b"wskbd"),
            (&WSMOUSE_CD, b"wsmouse"),
        ];
        for (cd, name) in names {
            assert_eq!(cd.cd_name, name);
        }
    }

    #[test]
    fn the_counts_are_config_s() {
        assert_eq!([NCD, NSD, NUCOM, NUGEN, NUHID], [1; 5]);
        bioattach(NBIO);
        assert_eq!(NBIO, 1);
    }

    /// cd(4) is no swap device: no size, no dump.
    #[test]
    fn a_cd_has_no_size_and_does_not_dump() {
        assert_eq!(kernel::dev::scsi::cd::cdsize(0), -1);
        assert!(kernel::dev::scsi::cd::cddump(0, 0, 0, 0).is_err());
    }

    #[test]
    fn the_device_switch_reaches_the_kernel_s_bio() {
        let _g = setup_real_memory();
        let p = crate::kern::proc_glue::test_thread(crate::kern::proc_glue::test_process(1));
        let dev = makedev(79, 0);
        BSD_DEVSW.cdev_open(dev, 0, 0, p).expect("open");
        assert_eq!(
            BSD_DEVSW.cdev_ioctl(dev, 0x2000_7401, &mut [0u8; 64], 0, p),
            Err(Errno::ENOTTY)
        );
        BSD_DEVSW.cdev_close(dev, 0, 0, Some(p)).expect("close");
    }

    /// The header's structures read through the kernel's checked views (`hal::mem::pod`),
    /// which replaced the byte views `UsbWire` and `usb_wire_at` (N7.10e part Z): the same
    /// bounds and the same values.
    #[test]
    fn the_headers_structures_read_through_the_checked_views() {
        use hal::mem::pod::{view, view_mut};
        let bytes = [9u8, UDESC_CONFIG, 0x20, 0x00, 1, 1, 0, 0x80, 50, 0xff];
        let cd = view::<UsbConfigDescriptor>(&bytes, 0).unwrap();
        assert_eq!(ugetw(cd.wTotalLength), 32);
        assert_eq!(cd.bMaxPower, 50);
        assert!(view::<UsbConfigDescriptor>(&bytes, 2).is_none());
        assert!(view::<UsbDescriptor>(&bytes, usize::MAX).is_none());
        let mut raw = [0u8; core::mem::size_of::<UsbHubDescriptor>()];
        let hd = view_mut::<UsbHubDescriptor>(&mut raw, 0).unwrap();
        hd.DeviceRemovable[1] = 0x04;
        assert_eq!(uhd_not_remov(hd, 10), 1);
        assert_eq!(uhd_not_remov(hd, 9), 0);
    }

    #[test]
    fn a_bus_that_is_not_there_does_not_open() {
        assert_eq!(kusb::usbopen(makedev(61, 127), 0, 0), Err(Errno::ENXIO));
    }
}
/* </TESTS> */
