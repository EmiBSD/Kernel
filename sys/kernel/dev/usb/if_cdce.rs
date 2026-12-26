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
 * Copyright (c) 1997, 1998, 1999, 2000-2003 Bill Paul <wpaul@windriver.com>
 * Copyright (c) 2003 Craig Boston
 * Copyright (c) 2004 Daniel Hartmeier
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 * 3. All advertising materials mentioning features or use of this software
 *    must display the following acknowledgement:
 *	This product includes software developed by Bill Paul.
 * 4. Neither the name of the author nor the names of any co-contributors
 *    may be used to endorse or promote products derived from this software
 *    without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY Bill Paul AND CONTRIBUTORS ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL Bill Paul, THE VOICES IN HIS HEAD OR
 * THE CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL,
 * EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO,
 * PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS;
 * OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY,
 * WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR
 * OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF
 * ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */
/* </LICENSES> */

/* <CODE> */
//! cdce(4): USB Communication Device Class, Ethernet Networking Control Model (and Mobile
//! Direct Line Model) Ethernet adapters.
//!
//! Upstream: sys/dev/usb/if_cdce.c @ 3ce1f3f79392
//! LZ: sys/dev/usb/if_cdce.rs@e8249449d905
//!
//! USB Communication Device Class (Ethernet Networking Control Model):
//! <https://www.usb.org/sites/default/files/CDC1.2_WMC1.1_012011.zip>
//!
//! `cdce_match` takes a device of the `cdce_devs[]` table, or an interface of the CDC class
//! with the Ethernet networking or mobile direct line subclass. `cdce_attach` reads the class
//! descriptors (the union descriptor names the data interface, the Ethernet descriptor the
//! string holding the MAC address), finds the interrupt endpoint of the control interface
//! and, walking the data interface's alternate settings, the first one with a bulk-in and a
//! bulk-out endpoint, then attaches an Ethernet interface. `cdce_init` opens the pipes and
//! starts the one receive transfer; `cdce_start` copies a frame into the one transmit
//! transfer (with a CRC appended for devices that want it) and `cdce_txeof` starts the next.
//!
//! ## Deviations
//! - `CDCE_DEBUG` is not in GENERIC: the `DPRINTF`s are absent. So is the decoding of the
//!   interrupt pipe's notifications in `cdce_intr`, whose every arm only prints under
//!   `CDCE_DEBUG`: the function keeps its status handling (a stalled pipe is cleared).
//! - `bpfilter` is configured (`NBPFILTER > 0`): `cdce_start` taps the frame with
//!   `bpf_mtap` as the C does.
//! - The MAC address string is read into a zeroed descriptor: digits past the length the
//!   device sent read as 0 (the C reads them from an uninitialised stack descriptor;
//!   docs/OPENBSD_BUGS.md row 225, F3).
//! - `cdce_encap` stops a frame longer than the transfer buffer (`CDCE_BUFSZ`, the CRC
//!   included) at the buffer's end; the C overruns it (the interface's MTU keeps the frame
//!   within 1514 bytes, so this never happens; row 226).
//! - A transmit transfer that fails frees its mbuf (the C leaves it on the chain, where the
//!   next frame overwrites it: one mbuf leaked per error; row 227), and a second
//!   `cdce_init` after one that failed past the receive list frees the receive mbuf it
//!   replaces (the C overwrites it; row 228).
//! - What the C dereferences without a NULL test is skipped as LZ does (row 229, F2): a
//!   control or data interface without a descriptor, a device without a configuration, a
//!   class descriptor cut by the configuration's end (a union is skipped, an Ethernet one
//!   leaves the address to `ether_fakeaddr`), and a receive completion with no mbuf on the
//!   chain (the transfer is started again).
//!
//! ## Redesign
//! - N7.10e: cdce(4) is the kernel's: `CdceDriver` (not generic: no process glue), its
//!   interface's driver a `NetDriver` ([`CdceIf`]: `if_start`, `if_ioctl`, `if_watchdog`).
//!   LZ's softc was handed to the stack as `if_softc` and to every callback as a raw pointer;
//!   the records are now the softc, the leaked interface record and the counted core of
//!   `if_cdcereg` (its docs).
//! - The callbacks get the core as their counted argument and pass it on when they start
//!   the next transfer; the pipes, the transfers and the mbufs move in and out of the core's
//!   `LoanSlot` in one claim each, outside every USB call, `if_input` and `m_freem`. The
//!   transmit path takes the handles in one claim, stores the frame in a second and marks
//!   the queue busy before the transfer starts (the C's `c->cdce_mbuf = m` before
//!   `usbd_transfer`; `OACTIVE` moved before it too, so a completion that comes back at once,
//!   were USB's soft interrupt MPSAFE, frees the frame and clears it for good), and taps the
//!   frame in a third once the transfer is under way (the C taps after `cdce_encap`; bpf's
//!   tap is the one call made inside a claim, and it does not reach the driver); a failed
//!   transfer takes the frame back for `cdce_start` to free. The receive path takes the mbuf and the handles in one claim and puts the
//!   new cluster (or the old one, on a short frame or no memory) back in a second. No
//!   `spl` call is added: those of the C stay, and the claims change no priority level.
//! - A frame goes into the transfer's buffer segment by segment, the CRC computed over the
//!   same segments (`ether_crc32_le_update`), one copy as the C's `m_copydata` into the DMA
//!   buffer; a received frame is copied out of it into the spare cluster, one copy as the
//!   C's `memcpy`. The transfer's buffer lock is taken once per frame.
//! - `cdce_stop` takes the whole state in one claim and closes, frees and drops outside it.
//!   `cdce_newbuf` answers the new cluster (`MGETHDR` and `MCLGET` are `m_clget_hdr`, one
//!   failure line as the C's two); the old cluster's reuse (`cdce_newbuf(sc, c, m)`, which
//!   the C never calls) is the receive path's put-back.

use hal::cpu::intr::{IPL_NET, splraise};
use hal::mem::malloc::{M_WAITOK, MArc, MBox};
use hal::mem::pool::AnyArc;
use hal::sync::slot::{LoanSlot, ReadMostly};
use sysdefs::base::errno::Errno;
use sysdefs::dev::usb::usb::{
    UDESC_CS_INTERFACE, UE_BULK, UE_DIR_IN, UE_DIR_OUT, UE_INTERRUPT, UICLASS_CDC,
    UISUBCLASS_ETHERNET_NETWORKING_CONTROL_MODEL, UISUBCLASS_MOBILE_DIRECT_LINE_MODEL,
    USBD_SHORT_XFER_OK, UsbDescriptor, UsbStringDescriptor, ue_get_dir, ue_get_xfertype, ugetw,
};
use sysdefs::dev::usb::usbcdc::{
    UDESCSUB_CDC_ENF, UDESCSUB_CDC_UNION, UsbCdcEthernetDescriptor, UsbCdcNotification,
    UsbCdcUnionDescriptor,
};
use sysdefs::net::bpf::BPF_DIRECTION_OUT;
use sysdefs::net::if_::{IFF_BROADCAST, IFF_MULTICAST, IFF_RUNNING, IFF_SIMPLEX, IFF_UP};
use sysdefs::net::mbuf::{M_DONTWAIT, MCLBYTES};
use sysdefs::net::sockio::{SIOCSIFADDR, SIOCSIFFLAGS};
use sysdefs::netinet::if_ether::{ETHER_ADDR_LEN, ETHER_ALIGN, ETHER_HDR_LEN};

use crate::assert::kpanic;
use crate::base::prf::{Str, printf};
use crate::dev::device::{DV_IFNET, DevRef, Devclass, Driver, Ident, M_DEVBUF, Match, UnitTable};
use crate::dev::usb::if_cdcereg::{
    CDCE_BUFSZ, CDCE_CRC32, CDCE_SWAPUNION, Cdce, CdceCore, CdceIf, CdceState, CdceType,
};
use crate::dev::usb::usb_subr::{usbd_errstr, usbd_get_string_desc};
use crate::dev::usb::usbdevs::{
    USB_PRODUCT_ACERLABS_M5632, USB_PRODUCT_AMBIT_NTL_250, USB_PRODUCT_COMPAQ_IPAQLINUX,
    USB_PRODUCT_GMATE_YP3X00, USB_PRODUCT_MOTOROLA2_USBLAN, USB_PRODUCT_MOTOROLA2_USBLAN2,
    USB_PRODUCT_PROLIFIC_PL2501, USB_PRODUCT_SHARP_A300, USB_PRODUCT_SHARP_C700,
    USB_PRODUCT_SHARP_C750, USB_PRODUCT_SHARP_SL5500, USB_PRODUCT_SHARP_SL5600,
    USB_VENDOR_ACERLABS, USB_VENDOR_AMBIT, USB_VENDOR_COMPAQ, USB_VENDOR_GMATE,
    USB_VENDOR_MOTOROLA2, USB_VENDOR_PROLIFIC, USB_VENDOR_SHARP,
};
use crate::dev::usb::usbdi::{
    UMATCH_IFACECLASS_GENERIC, UMATCH_NONE, UMATCH_VENDOR_PRODUCT, USBD_CANCELLED,
    USBD_DEFAULT_INTERVAL, USBD_EXCLUSIVE_USE, USBD_FORCE_SHORT_XFER, USBD_IN_PROGRESS,
    USBD_NO_COPY, USBD_NO_TIMEOUT, USBD_NORMAL_COMPLETION, USBD_NOT_STARTED, USBD_STALLED, Usb,
    UsbAttachArg, UsbDevno, UsbdStatus, splusb, usb_lookup, usbd_alloc_buffer, usbd_alloc_xfer,
    usbd_claim_iface, usbd_clear_endpoint_stall_async, usbd_close_pipe, usbd_deactivate,
    usbd_desc_iter_init, usbd_desc_iter_next, usbd_free_xfer, usbd_get_config_descriptor,
    usbd_get_interface_descriptor, usbd_get_no_alts, usbd_iface_claimed,
    usbd_interface2endpoint_descriptor, usbd_is_dying, usbd_open_pipe, usbd_open_pipe_intr,
    usbd_set_interface, usbd_setup_xfer, usbd_transfer, usbd_xfer_copy_out,
};
use crate::dev::usb::usbdivar::{PipeRef, XferRef};
use crate::net::bpf::bpf_mtap;
use crate::net::if_::{if_attach, if_detach, if_input};
use crate::net::if_ethersubr::{
    Arpcom, ether_crc32_le_update, ether_fakeaddr, ether_ifattach, ether_ifdetach, ether_ioctl,
    ether_sprintf,
};
use crate::net::if_var::{Ifnet, NetDriver};
use crate::net::ifq::{ifq_clr_oactive, ifq_dequeue, ifq_empty, ifq_is_oactive, ifq_set_oactive};
use crate::net::mbuf::{Mbuf, MbufBox, MbufList, m_adj, m_clget_hdr, ml_enqueue};
use crate::time::clock::delay;

/// `cdce_devs[]`: the devices that need a flag or that do not say they are CDC.
static CDCE_DEVS: [CdceType; 12] = [
    entry(USB_VENDOR_ACERLABS, USB_PRODUCT_ACERLABS_M5632, 0),
    entry(USB_VENDOR_PROLIFIC, USB_PRODUCT_PROLIFIC_PL2501, 0),
    entry(USB_VENDOR_SHARP, USB_PRODUCT_SHARP_SL5500, CDCE_CRC32),
    entry(USB_VENDOR_SHARP, USB_PRODUCT_SHARP_A300, CDCE_CRC32),
    entry(USB_VENDOR_SHARP, USB_PRODUCT_SHARP_SL5600, CDCE_CRC32),
    entry(USB_VENDOR_SHARP, USB_PRODUCT_SHARP_C700, CDCE_CRC32),
    entry(USB_VENDOR_SHARP, USB_PRODUCT_SHARP_C750, CDCE_CRC32),
    entry(
        USB_VENDOR_MOTOROLA2,
        USB_PRODUCT_MOTOROLA2_USBLAN,
        CDCE_CRC32,
    ),
    entry(
        USB_VENDOR_MOTOROLA2,
        USB_PRODUCT_MOTOROLA2_USBLAN2,
        CDCE_CRC32,
    ),
    entry(USB_VENDOR_GMATE, USB_PRODUCT_GMATE_YP3X00, 0),
    entry(USB_VENDOR_COMPAQ, USB_PRODUCT_COMPAQ_IPAQLINUX, 0),
    entry(USB_VENDOR_AMBIT, USB_PRODUCT_AMBIT_NTL_250, CDCE_SWAPUNION),
];

/// The units cdce(4) attached (`cdce_cd.cd_devs`).
pub static CDCE_UNITS: UnitTable = UnitTable::new();

/// cdce(4): `cfdata[]`'s row names it.
pub static CDCE: crate::dev::device::Typed<CdceDriver> = crate::dev::device::Typed::NEW;

/// One row of `cdce_devs[]`.
const fn entry(vendor: u16, product: u16, flags: u16) -> CdceType {
    CdceType {
        cdce_dev: UsbDevno {
            ud_vendor: vendor,
            ud_product: product,
        },
        cdce_flags: flags,
    }
}

/// `cdce_lookup(v, p)`.
fn cdce_lookup(vendor: i32, product: i32) -> Option<&'static CdceType> {
    usb_lookup(&CDCE_DEVS, vendor as u16, product as u16)
}

/// `cdce_cd`, `cdce_ca`.
pub struct CdceDriver;

impl Driver for CdceDriver {
    const NAME: &'static [u8] = b"cdce";
    const CLASS: Devclass = DV_IFNET;
    type Bus = Usb;
    type Softc = Cdce;
    fn units() -> &'static UnitTable {
        &CDCE_UNITS
    }
    fn softc(_id: &Ident<'_>) -> Cdce {
        Cdce::new()
    }
    fn probe(_parent: Option<&DevRef>, _m: &Match, uaa: &UsbAttachArg) -> i32 {
        cdce_match(uaa)
    }
    fn attach(_parent: Option<&DevRef>, dev: &DevRef, sc: &Cdce, uaa: &UsbAttachArg) {
        cdce_attach(dev, sc, uaa);
    }
    fn detach(_dev: &DevRef, sc: &Cdce, _flags: i32) -> Result<(), Errno> {
        cdce_detach(sc)
    }
}

/// The MAC address of the Ethernet descriptor's string: twelve hexadecimal digits as UTF-16
/// characters (a character that is not a digit gives its low four bits, as the C's).
fn cdce_eaddr_from_string(s: &UsbStringDescriptor) -> [u8; ETHER_ADDR_LEN] {
    let mut enaddr = [0u8; ETHER_ADDR_LEN];
    for (i, w) in s.bString.iter().take(ETHER_ADDR_LEN * 2).enumerate() {
        let c = u32::from(ugetw(*w));
        let v = match c {
            0x30..=0x39 => c - 0x30,
            0x41..=0x46 => c - 0x41 + 10,
            0x61..=0x66 => c - 0x61 + 10,
            _ => c,
        } & 0xf;
        enaddr[i / 2] |= if i % 2 == 0 { (v << 4) as u8 } else { v as u8 };
    }
    enaddr
}

/// `cdce_match`.
pub fn cdce_match(uaa: &UsbAttachArg) -> i32 {
    let Some(iface) = uaa.iface.as_ref() else {
        return UMATCH_NONE;
    };
    let Some(id) = usbd_get_interface_descriptor(iface) else {
        return UMATCH_NONE;
    };

    if cdce_lookup(uaa.vendor, uaa.product).is_some() {
        return UMATCH_VENDOR_PRODUCT;
    }

    if id.bInterfaceClass == UICLASS_CDC
        && (id.bInterfaceSubClass == UISUBCLASS_ETHERNET_NETWORKING_CONTROL_MODEL
            || id.bInterfaceSubClass == UISUBCLASS_MOBILE_DIRECT_LINE_MODEL)
    {
        return UMATCH_IFACECLASS_GENERIC;
    }

    UMATCH_NONE
}

/// What the class descriptors of the configuration say: the data interface's number (-1
/// for none) and the Ethernet descriptor (`Some(None)` for one cut by the configuration's
/// end); `Err` after the C's line for a second Ethernet descriptor.
type ClassDescs = (i32, Option<Option<UsbCdcEthernetDescriptor>>);

/// The walk of the configuration's descriptors in `cdce_attach`.
fn cdce_class_descs(
    cfg: &crate::dev::usb::usbdivar::ConfigRef,
    ctl_ifcno: i32,
    flags: u16,
    name: &str,
) -> Result<ClassDescs, ()> {
    let mut data_ifcno = -1;
    let mut ethd = None;
    let mut iter = usbd_desc_iter_init(cfg);
    while let Some(off) = usbd_desc_iter_next(&mut iter) {
        let Some(desc) = iter.at::<UsbDescriptor>(off) else {
            continue;
        };
        if desc.bDescriptorType != UDESC_CS_INTERFACE {
            continue;
        }
        match desc.bDescriptorSubtype {
            UDESCSUB_CDC_UNION => {
                let Some(ud) = iter.at::<UsbCdcUnionDescriptor>(off) else {
                    continue;
                };
                let (master, slave) = (
                    i32::from(ud.bMasterInterface),
                    i32::from(ud.bSlaveInterface[0]),
                );
                if flags & CDCE_SWAPUNION == 0 && master == ctl_ifcno {
                    data_ifcno = slave;
                }
                if flags & CDCE_SWAPUNION != 0 && slave == ctl_ifcno {
                    data_ifcno = master;
                }
            }
            UDESCSUB_CDC_ENF => {
                if ethd.is_some() {
                    printf(format_args!("{name}: "));
                    printf(format_args!("extra ethernet descriptor\n"));
                    return Err(());
                }
                ethd = Some(iter.at::<UsbCdcEthernetDescriptor>(off));
            }
            _ => {}
        }
    }
    Ok((data_ifcno, ethd))
}

/// `cdce_attach`.
pub fn cdce_attach(dev: &DevRef, sc: &Cdce, uaa: &UsbAttachArg) {
    let xname = *dev.xname_bytes();
    let name = dev.xname();
    let udev = &uaa.device;

    let Some(ctl_iface) = uaa.iface.clone() else {
        return;
    };
    let Some(id) = usbd_get_interface_descriptor(&ctl_iface) else {
        return;
    };
    let ctl_ifcno = i32::from(id.bInterfaceNumber);

    let flags = cdce_lookup(uaa.vendor, uaa.product).map_or(0, |t| t.cdce_flags);

    // Get the data interface no. and capabilities
    let Some(cfg) = usbd_get_config_descriptor(udev) else {
        return;
    };
    let Ok((data_ifcno, ethd)) = cdce_class_descs(&cfg, ctl_ifcno, flags, name) else {
        return;
    };

    let data_iface = if data_ifcno == -1 {
        Some(ctl_iface.clone())
    } else {
        let mut found = None;
        for (i, iface) in uaa.ifaces().iter().enumerate() {
            if usbd_iface_claimed(udev, i) {
                continue;
            }
            let id = usbd_get_interface_descriptor(iface);
            if id.is_some_and(|id| i32::from(id.bInterfaceNumber) == data_ifcno) {
                found = Some(iface.clone());
                usbd_claim_iface(udev, i);
            }
        }
        found
    };
    let Some(data_iface) = data_iface else {
        printf(format_args!("{name}: no data interface\n"));
        return;
    };

    let mut intr_no = -1;
    let mut intr_size = 0;
    let mut i = 0;
    while i < id.bNumEndpoints && intr_no == -1 {
        let Some(ed) = usbd_interface2endpoint_descriptor(&ctl_iface, i) else {
            printf(format_args!(
                "{name}: no descriptor for interrupt endpoint {i}\n"
            ));
            return;
        };
        if ue_get_dir(ed.bEndpointAddress) == UE_DIR_IN
            && ue_get_xfertype(ed.bmAttributes) == UE_INTERRUPT
        {
            intr_no = i32::from(ed.bEndpointAddress);
            intr_size = size_of::<UsbCdcNotification>() as u32;
        }
        i += 1;
    }

    let Some(id) = usbd_get_interface_descriptor(&data_iface) else {
        return;
    };
    let numalts = usbd_get_no_alts(cfg.bytes(), i32::from(id.bInterfaceNumber));

    // The C's softc is zeroed: with no alternate setting the endpoints stay 0.
    let (mut bulkin_no, mut bulkout_no) = (0, 0);
    for j in 0..numalts {
        if usbd_set_interface(&data_iface, j).is_err() {
            printf(format_args!(
                "{name}: interface alternate setting {j} failed\n"
            ));
            return;
        }
        // Find endpoints.
        let Some(id) = usbd_get_interface_descriptor(&data_iface) else {
            return;
        };
        bulkin_no = -1;
        bulkout_no = -1;
        for i in 0..id.bNumEndpoints {
            let Some(ed) = usbd_interface2endpoint_descriptor(&data_iface, i) else {
                printf(format_args!(
                    "{name}: no descriptor for bulk endpoint {i}\n"
                ));
                return;
            };
            let dir = ue_get_dir(ed.bEndpointAddress);
            if ue_get_xfertype(ed.bmAttributes) == UE_BULK {
                if dir == UE_DIR_IN {
                    bulkin_no = i32::from(ed.bEndpointAddress);
                } else if dir == UE_DIR_OUT {
                    bulkout_no = i32::from(ed.bEndpointAddress);
                }
            }
        }
        if bulkin_no != -1 && bulkout_no != -1 {
            break;
        }
    }
    if bulkin_no == -1 {
        printf(format_args!("{name}: could not find data bulk in\n"));
        return;
    }
    if bulkout_no == -1 {
        printf(format_args!("{name}: could not find data bulk out\n"));
        return;
    }

    // found:
    let _s = splraise(IPL_NET);

    let Some(ifb) = MBox::new(
        M_DEVBUF,
        M_WAITOK,
        CdceIf {
            ac: Arpcom::new(),
            core: ReadMostly::new(None),
        },
    ) else {
        kpanic(format_args!("cdce_attach: no memory for the interface"));
    };
    let ifc: &'static CdceIf = MBox::leak(ifb);
    let ifp = &ifc.ac.ac_if;
    ifp.if_arpcom.set(Some(&ifc.ac));

    // The string read into a zeroed descriptor (row 225, F3).
    let mut eaddr_str: UsbStringDescriptor = hal::user::zeroed();
    let have_eaddr = ethd.flatten().is_some_and(|ethd| {
        usbd_get_string_desc(udev, i32::from(ethd.iMacAddress), 0, &mut eaddr_str).is_ok()
    });
    if have_eaddr {
        ifc.ac.ac_enaddr.set(cdce_eaddr_from_string(&eaddr_str));
    } else {
        ether_fakeaddr(ifp);
    }

    printf(format_args!(
        "{name}: address {}\n",
        Str(&ether_sprintf(&ifc.ac.ac_enaddr.get()))
    ));

    let Some(core) = MArc::new(
        M_DEVBUF,
        M_WAITOK,
        CdceCore {
            ifc,
            xname,
            udev: udev.clone(),
            ctl_iface,
            data_iface,
            intr_no,
            intr_size,
            bulkin_no,
            bulkout_no,
            flags,
            rxeof_errors: core::sync::atomic::AtomicU32::new(0),
            st: LoanSlot::new(CdceState::default()),
        },
    ) else {
        kpanic(format_args!("cdce_attach: no memory for the softc"));
    };
    drop(ifc.core.replace(Some(core)));

    ifp.if_flags
        .set(IFF_BROADCAST | IFF_SIMPLEX | IFF_MULTICAST);
    if ifp.if_driver.set(ifc).is_err() {
        kpanic(format_args!("cdce_attach: an interface with a driver"));
    }
    ifp.if_xname.set(xname);

    if_attach(ifp);
    ether_ifattach(&ifc.ac);

    let _ = sc.ifc.set(ifc);
    sc.attached
        .store(true, core::sync::atomic::Ordering::Relaxed);
}

/// `cdce_detach`.
pub fn cdce_detach(sc: &Cdce) -> Result<(), Errno> {
    if !sc.attached.load(core::sync::atomic::Ordering::Relaxed) {
        return Ok(());
    }
    let Some(ifc) = sc.ifc() else {
        return Ok(());
    };
    let ifp = &ifc.ac.ac_if;

    let _s = splusb();

    if ifp.if_flags.get() & IFF_RUNNING != 0
        && let Some(core) = ifc.core()
    {
        cdce_stop(&core);
    }

    ether_ifdetach(ifp);
    if_detach(ifp);

    // The stack calls the driver no more: the record keeps only its emptied slot.
    drop(ifc.core.replace(None));

    sc.attached
        .store(false, core::sync::atomic::Ordering::Relaxed);
    Ok(())
}

/// `cdce_start`: `arg` is the core's counted handle, for the transfer.
fn cdce_start(core: &CdceCore, arg: &AnyArc, ifp: &'static Ifnet) {
    if usbd_is_dying(&core.udev) || ifq_is_oactive(ifp.if_snd()) {
        return;
    }

    let Some(m_head) = ifq_dequeue(ifp.if_snd()) else {
        return;
    };

    // The frame is the chain's from here (freed by `cdce_txeof` or by the stop), tapped by
    // `cdce_encap` once its transfer is under way; a failed one gives it back.
    if let Err(m) = cdce_encap(core, arg, ifp, m_head) {
        drop(m);
        ifq_set_oactive(ifp.if_snd());
        return;
    }

    ifp.if_timer.set(6);
}

/// The frame `m` (at most `CDCE_BUFSZ` bytes, the CRC included) written by `put(offset,
/// bytes)`, segment by segment, with the 32-bit CRC appended when `crc32`; its length.
fn cdce_frame(m: &Mbuf, crc32: bool, mut put: impl FnMut(usize, &[u8])) -> usize {
    let extra = if crc32 { 4 } else { 0 };
    let len = usize::try_from(m.m_pkthdr().len.get())
        .unwrap_or(0)
        .min(CDCE_BUFSZ - extra);
    let mut crc = 0xffff_ffffu32;
    let mut off = 0;
    let mut seg = Some(m);
    while let Some(s) = seg
        && off < len
    {
        let d = s.data();
        let n = d.len().min(len - off);
        put(off, &d[..n]);
        if crc32 {
            crc = ether_crc32_le_update(crc, &d[..n]);
        }
        off += n;
        seg = s.m_next().get();
    }
    if crc32 {
        // Some devices want a 32-bit CRC appended to every frame (in the host's order, as
        // the C's `bcopy` of the word).
        put(off, &(crc ^ !0u32).to_ne_bytes());
    }
    off + extra
}

/// `cdce_encap`: the frame `m` copied into the transmit transfer, which is started; the
/// frame becomes the chain's (`c->cdce_mbuf = m`) and the queue busy before the transfer
/// starts, so a completion that comes back at once (on another CPU, were USB's soft
/// interrupt MPSAFE) frees it and clears `OACTIVE` for good; the tap (the C's, in
/// `cdce_start`) follows a started transfer. On failure the frame comes back (`None` when a
/// completion already took it), for `cdce_start` to free, after `cdce_stop`.
fn cdce_encap(
    core: &CdceCore,
    arg: &AnyArc,
    ifp: &Ifnet,
    m: MbufBox,
) -> Result<(), Option<MbufBox>> {
    let (Some(xfer), Some(pipe)) = core.st.update(|s| (s.tx.clone(), s.bulkout.clone())) else {
        return Err(Some(m));
    };

    let len = {
        let mut og = xfer.owned.lock();
        let Some(buf) = og.dmabuf.as_mut() else {
            return Err(Some(m));
        };
        let room = buf.len();
        cdce_frame(&m, core.flags & CDCE_CRC32 != 0, |off, b| {
            let n = b.len().min(room.saturating_sub(off));
            buf.copy_in(off, &b[..n]);
        })
    };

    usbd_setup_xfer(
        &xfer,
        &pipe,
        Some(arg.clone()),
        len as u32,
        USBD_FORCE_SHORT_XFER | USBD_NO_COPY,
        10000,
        Some(cdce_txeof),
    );
    drop(core.st.update(|s| s.tx_mbuf.replace(m)));
    ifq_set_oactive(ifp.if_snd());
    let err = usbd_transfer(&xfer);
    if err != USBD_IN_PROGRESS {
        // c->cdce_mbuf = NULL: the frame is the caller's again (EIO).
        let m = core.st.update(|s| s.tx_mbuf.take());
        cdce_stop(core);
        return Err(m);
    }

    // The frame as the chain holds it (gone if its completion already freed it); bpf's tap
    // is the one call a claim makes, and it does not reach this driver.
    core.st.update(|s| {
        if let Some(m) = s.tx_mbuf.as_ref() {
            let _ = bpf_mtap(&ifp.if_bpf, m, BPF_DIRECTION_OUT);
        }
    });

    Ok(())
}

/// `usbd_close_pipe` of a pipe taken off the state, with the C's line on failure.
fn cdce_close_pipe(core: &CdceCore, pipe: Option<PipeRef>, what: &str) {
    if let Some(p) = pipe {
        let err = usbd_close_pipe(p);
        if err.is_err() {
            printf(format_args!(
                "{}: close {what} pipe failed: {}\n",
                core.name(),
                usbd_errstr(err)
            ));
        }
    }
}

/// `cdce_stop`.
pub fn cdce_stop(core: &CdceCore) {
    let ifp = core.ifp();

    ifp.if_timer.set(0);
    ifp.if_flags.set(ifp.if_flags.get() & !IFF_RUNNING);
    ifq_clr_oactive(ifp.if_snd());

    let st = core.st.update(core::mem::take);

    cdce_close_pipe(core, st.bulkin, "rx");
    cdce_close_pipe(core, st.bulkout, "tx");
    cdce_close_pipe(core, st.intr, "interrupt");

    drop(st.rx_mbuf);
    if let Some(x) = st.rx {
        usbd_free_xfer(x);
    }
    drop(st.tx_mbuf);
    if let Some(x) = st.tx {
        usbd_free_xfer(x);
    }
}

/// `cdce_ioctl`.
fn cdce_ioctl(
    ifc: &CdceIf,
    ifp: &'static Ifnet,
    command: u64,
    data: &mut [u8],
) -> Result<(), Errno> {
    let Some(core) = ifc.core() else {
        return Err(Errno::ENXIO);
    };
    if usbd_is_dying(&core.udev) {
        return Err(Errno::ENXIO);
    }

    let _s = splraise(IPL_NET);

    let mut error = Ok(());
    match command {
        SIOCSIFADDR => {
            ifp.if_flags.set(ifp.if_flags.get() | IFF_UP);
            if ifp.if_flags.get() & IFF_RUNNING == 0 {
                cdce_init(&core);
            }
        }
        SIOCSIFFLAGS => {
            if ifp.if_flags.get() & IFF_UP != 0 {
                if ifp.if_flags.get() & IFF_RUNNING != 0 {
                    error = Err(Errno::ENETRESET);
                } else {
                    cdce_init(&core);
                }
            } else if ifp.if_flags.get() & IFF_RUNNING != 0 {
                cdce_stop(&core);
            }
        }
        _ => {
            error = ether_ioctl(ifp, &ifc.ac, command, data);
        }
    }

    if error == Err(Errno::ENETRESET) {
        error = Ok(());
    }
    error
}

/// `cdce_watchdog`.
fn cdce_watchdog(core: &CdceCore, ifp: &'static Ifnet) {
    if usbd_is_dying(&core.udev) {
        return;
    }

    ifp.if_oerrors().set(ifp.if_oerrors().get() + 1);
    printf(format_args!("{}: watchdog timeout\n", core.name()));
}

/// `cdce_init`.
pub fn cdce_init(core: &MArc<CdceCore>) {
    let ifp = core.ifp();
    let arg = MArc::erase(core.clone());

    let _s = splraise(IPL_NET);

    if core.intr_no != -1 && core.st.update(|s| s.intr.is_none()) {
        match usbd_open_pipe_intr(
            &core.ctl_iface,
            core.intr_no as u8,
            USBD_SHORT_XFER_OK,
            Some(arg.clone()),
            core.intr_size,
            cdce_intr,
            USBD_DEFAULT_INTERVAL,
        ) {
            Ok(p) => drop(core.st.update(|s| s.intr.replace(p))),
            Err(err) => {
                printf(format_args!(
                    "{}: open interrupt pipe failed: {}\n",
                    core.name(),
                    usbd_errstr(err)
                ));
                return;
            }
        }
    }

    if cdce_tx_list_init(core).is_err() {
        printf(format_args!("{}: tx list init failed\n", core.name()));
        return;
    }

    if cdce_rx_list_init(core).is_err() {
        printf(format_args!("{}: rx list init failed\n", core.name()));
        return;
    }

    // Maybe set multicast / broadcast here???

    match usbd_open_pipe(&core.data_iface, core.bulkin_no as u8, USBD_EXCLUSIVE_USE) {
        Ok(p) => drop(core.st.update(|s| s.bulkin.replace(p))),
        Err(err) => {
            printf(format_args!(
                "{}: open rx pipe failed: {}\n",
                core.name(),
                usbd_errstr(err)
            ));
            return;
        }
    }

    match usbd_open_pipe(&core.data_iface, core.bulkout_no as u8, USBD_EXCLUSIVE_USE) {
        Ok(p) => drop(core.st.update(|s| s.bulkout.replace(p))),
        Err(err) => {
            printf(format_args!(
                "{}: open tx pipe failed: {}\n",
                core.name(),
                usbd_errstr(err)
            ));
            return;
        }
    }

    cdce_rx_start(core, arg);

    ifp.if_flags.set(ifp.if_flags.get() | IFF_RUNNING);
    ifq_clr_oactive(ifp.if_snd());
}

/// The receive transfer set up and started (`cdce_init`'s loop, `cdce_rxeof`'s `done:`).
fn cdce_rx_start(core: &CdceCore, arg: AnyArc) {
    let (Some(xfer), Some(pipe)) = core.st.update(|s| (s.rx.clone(), s.bulkin.clone())) else {
        return;
    };
    usbd_setup_xfer(
        &xfer,
        &pipe,
        Some(arg),
        CDCE_BUFSZ as u32,
        USBD_SHORT_XFER_OK | USBD_NO_COPY,
        USBD_NO_TIMEOUT,
        Some(cdce_rxeof),
    );
    let _ = usbd_transfer(&xfer);
}

/// `cdce_newbuf(sc, c, NULL)`: a new cluster for the receive chain, its data
/// `ETHER_ALIGN` bytes in; `None` after the C's line when there is no memory.
fn cdce_newbuf(core: &CdceCore) -> Option<MbufBox> {
    let Some(m) = m_clget_hdr(M_DONTWAIT, MCLBYTES as u32) else {
        printf(format_args!(
            "{}: no memory for rx list -- packet dropped!\n",
            core.name()
        ));
        return None;
    };
    m.m_len().set(MCLBYTES as u32);
    m.m_pkthdr().len.set(MCLBYTES as i32);
    m_adj(&m, ETHER_ALIGN as i32);
    Some(m)
}

/// `cdce_newbuf(sc, c, m)`: the cluster of a frame that was not passed on made whole again
/// for the next one.
fn cdce_reuse(m: &Mbuf) {
    let len = (MCLBYTES - ETHER_ALIGN) as u32;
    m.m_len().set(len);
    m.m_pkthdr().len.set(len as i32);
}

/// A transfer of the core's device with a buffer of `CDCE_BUFSZ` bytes, stored by `put`
/// before the buffer is asked for (the C's `c->cdce_xfer` is set first).
fn cdce_alloc_xfer(
    core: &CdceCore,
    put: impl FnOnce(&mut CdceState, XferRef),
) -> Result<(), Errno> {
    let Some(xfer) = usbd_alloc_xfer(&core.udev) else {
        return Err(Errno::ENOBUFS);
    };
    let buf = usbd_alloc_buffer(&xfer, CDCE_BUFSZ as u32);
    core.st.update(|s| put(s, xfer));
    buf.map_err(|_| Errno::ENOBUFS)
}

/// `cdce_rx_list_init`.
fn cdce_rx_list_init(core: &CdceCore) -> Result<(), Errno> {
    let m = cdce_newbuf(core).ok_or(Errno::ENOBUFS)?;
    let (old, have) = core.st.update(|s| (s.rx_mbuf.replace(m), s.rx.is_some()));
    drop(old);
    if !have {
        cdce_alloc_xfer(core, |s, x| s.rx = Some(x))?;
    }
    Ok(())
}

/// `cdce_tx_list_init`.
fn cdce_tx_list_init(core: &CdceCore) -> Result<(), Errno> {
    let (old, have) = core.st.update(|s| (s.tx_mbuf.take(), s.tx.is_some()));
    drop(old);
    if !have {
        cdce_alloc_xfer(core, |s, x| s.tx = Some(x))?;
    }
    Ok(())
}

/// The core a callback's argument is.
fn core_of(priv_: Option<&AnyArc>) -> Option<(&CdceCore, &AnyArc)> {
    let arg = priv_?;
    Some((arg.downcast_ref::<CdceCore>()?, arg))
}

/// `cdce_rxeof`: a receive transfer completed; hands the frame to the stack and starts the
/// next transfer.
fn cdce_rxeof(xfer: &XferRef, priv_: Option<&AnyArc>, status: UsbdStatus) {
    let Some((core, arg)) = core_of(priv_) else {
        return;
    };
    let ifp = core.ifp();

    if usbd_is_dying(&core.udev) || ifp.if_flags.get() & IFF_RUNNING == 0 {
        return;
    }

    'done: {
        if status != USBD_NORMAL_COMPLETION {
            if status == USBD_NOT_STARTED || status == USBD_CANCELLED {
                return;
            }
            let errors = core
                .rxeof_errors
                .load(core::sync::atomic::Ordering::Relaxed);
            if errors == 0 {
                printf(format_args!(
                    "{}: usb error on rx: {}\n",
                    core.name(),
                    usbd_errstr(status)
                ));
            }
            if status == USBD_STALLED
                && let Some(pipe) = core.st.update(|s| s.bulkin.clone())
            {
                let _ = usbd_clear_endpoint_stall_async(&pipe);
            }
            delay(errors.wrapping_mul(10000));
            core.rxeof_errors.store(
                errors.wrapping_add(1),
                core::sync::atomic::Ordering::Relaxed,
            );
            if errors > 10 {
                printf(format_args!(
                    "{}: too many errors, disabling\n",
                    core.name()
                ));
                usbd_deactivate(&core.udev);
                return;
            }
            break 'done;
        }

        core.rxeof_errors
            .store(0, core::sync::atomic::Ordering::Relaxed);

        // `usbd_get_xfer_status(xfer, .., &total_len, ..)`.
        let mut total_len = xfer.actlen.get() as i32;
        if core.flags & CDCE_CRC32 != 0 {
            total_len -= 4; // Strip off added CRC
        }
        if total_len <= 1 {
            break 'done;
        }

        let Some(mut m) = core.st.update(|s| s.rx_mbuf.take()) else {
            break 'done;
        };
        let n = (total_len as usize).min(CDCE_BUFSZ);
        if let Some(d) = m.data_mut() {
            let n = n.min(d.len());
            let _ = usbd_xfer_copy_out(xfer, 0, &mut d[..n]);
        }

        if (total_len as usize) < ETHER_HDR_LEN {
            ifp.if_ierrors().set(ifp.if_ierrors().get() + 1);
            drop(core.st.update(|s| s.rx_mbuf.replace(m)));
            break 'done;
        }

        let Some(new) = cdce_newbuf(core) else {
            ifp.if_ierrors().set(ifp.if_ierrors().get() + 1);
            cdce_reuse(&m);
            drop(core.st.update(|s| s.rx_mbuf.replace(m)));
            break 'done;
        };
        drop(core.st.update(|s| s.rx_mbuf.replace(new)));

        m.m_pkthdr().len.set(total_len);
        m.m_len().set(total_len as u32);
        let mut ml = MbufList::new();
        ml_enqueue(&mut ml, m);

        let _s = splraise(IPL_NET);
        if_input(ifp, &mut ml);
    }

    // done: Setup new transfer.
    cdce_rx_start(core, arg.clone());
}

/// `cdce_txeof`: a transmit transfer completed; frees the frame and starts the next one.
fn cdce_txeof(xfer: &XferRef, priv_: Option<&AnyArc>, status: UsbdStatus) {
    let Some((core, arg)) = core_of(priv_) else {
        return;
    };
    let ifp = core.ifp();

    if usbd_is_dying(&core.udev) {
        return;
    }

    let _s = splraise(IPL_NET);

    ifp.if_timer.set(0);
    ifq_clr_oactive(ifp.if_snd());

    if status != USBD_NORMAL_COMPLETION {
        if status == USBD_NOT_STARTED || status == USBD_CANCELLED {
            return;
        }
        ifp.if_oerrors().set(ifp.if_oerrors().get() + 1);
        printf(format_args!(
            "{}: usb error on tx: {}\n",
            core.name(),
            usbd_errstr(status)
        ));
        // The frame is freed here; the C leaves it on the chain (row 227).
        let (m, pipe) = core.st.update(|s| (s.tx_mbuf.take(), s.bulkout.clone()));
        drop(m);
        if status == USBD_STALLED
            && let Some(pipe) = pipe
        {
            let _ = usbd_clear_endpoint_stall_async(&pipe);
        }
        return;
    }

    // `usbd_get_xfer_status(c->cdce_xfer, .., &err)`: the transfer's own status.
    let err = xfer.status.get();
    drop(core.st.update(|s| s.tx_mbuf.take()));

    if err.is_err() {
        ifp.if_oerrors().set(ifp.if_oerrors().get() + 1);
    }

    if !ifq_empty(ifp.if_snd()) {
        cdce_start(core, arg, ifp);
    }
}

/// `cdce_intr`: the interrupt pipe's notifications (decoded only under `CDCE_DEBUG`).
fn cdce_intr(_xfer: &XferRef, priv_: Option<&AnyArc>, status: UsbdStatus) {
    let Some((core, _)) = core_of(priv_) else {
        return;
    };

    if status == USBD_CANCELLED {
        return;
    }

    // Any other failure is only printed under `CDCE_DEBUG`; a stall is cleared.
    if status == USBD_STALLED
        && let Some(pipe) = core.st.update(|s| s.intr.clone())
    {
        let _ = usbd_clear_endpoint_stall_async(&pipe);
    }
}

impl NetDriver for CdceIf {
    /// `cdce_start`.
    fn start(&self, ifp: &'static Ifnet) {
        if let Some(core) = self.core() {
            let arg = MArc::erase(core.clone());
            cdce_start(&core, &arg, ifp);
        }
    }

    /// `cdce_ioctl`.
    fn ioctl(&self, ifp: &'static Ifnet, cmd: u64, data: &mut [u8]) -> Result<(), Errno> {
        cdce_ioctl(self, ifp, cmd, data)
    }

    fn has_watchdog(&self) -> bool {
        true
    }

    /// `cdce_watchdog`.
    fn watchdog(&self, ifp: &'static Ifnet) {
        if let Some(core) = self.core() {
            cdce_watchdog(&core, ifp);
        }
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // cdce(4) over the USB test double and the network stack's fixture: the device table,
    // the MAC string, the frame's copy with and without the CRC, the attach from the class
    // descriptors (union, swapped union, none; the alternate settings walked), the interface
    // brought up, a frame each way, the receive errors and a stall, a failed transmit
    // freeing its frame, and the detach of a running interface.

    use alloc::boxed::Box;
    use alloc::vec;
    use alloc::vec::Vec;
    use core::sync::atomic::Ordering;
    use std::sync::MutexGuard;

    use sysdefs::dev::usb::usb::{
        UDESC_CONFIG, UDESC_ENDPOINT, UDESC_INTERFACE, UDESC_STRING, UICLASS_CDC_DATA,
        UR_CLEAR_FEATURE, UR_GET_DESCRIPTOR, UT_READ, UT_READ_DEVICE,
    };
    use sysdefs::dev::usb::usbcdc::UDESCSUB_CDC_HEADER;

    use super::*;
    use crate::dev::device::{Aux, ConfigRow, Device, DriverOps};
    use crate::dev::usb::usb_subr::usbd_set_config_index;
    use crate::dev::usb::usbdi::fake_hc::{self, Attached, Event, FakeHc, attach, serialize};
    use crate::dev::usb::usbdi::{USBD_IOERROR, UsbdStatus};
    use crate::net::ifq::{ifiq_len, ifq_enqueue};
    use crate::net::mbuf::{m_copyback, m_gethdr};
    use sysdefs::net::mbuf::MT_DATA;

    /// `UISUBCLASS_ETHERNET_NETWORKING_CONTROL_MODEL`, short.
    const ECM: u8 = UISUBCLASS_ETHERNET_NETWORKING_CONTROL_MODEL;
    /// `UDESC_CS_INTERFACE`, short.
    const CS: u8 = UDESC_CS_INTERFACE;

    /// A CDC Ethernet device: the control interface 0 (header, union 0 -> 1, Ethernet with
    /// the MAC in string 4, interrupt-in 3), the data interface 1 with no endpoint in
    /// setting 0 and bulk-in 1 and bulk-out 2 in setting 1.
    #[rustfmt::skip]
    const CDESC: [u8; 80] = [
        9, UDESC_CONFIG, 80, 0, 2, 1, 0, 0x80, 0,
        9, UDESC_INTERFACE, 0, 0, 1, UICLASS_CDC, ECM, 0, 0,
        5, CS, UDESCSUB_CDC_HEADER, 0x10, 0x01,
        5, CS, UDESCSUB_CDC_UNION, 0, 1,
        13, CS, UDESCSUB_CDC_ENF, 4, 0, 0, 0, 0, 0xea, 0x05, 0, 0, 0,
        7, UDESC_ENDPOINT, 0x83, UE_INTERRUPT, 16, 0, 9,
        9, UDESC_INTERFACE, 1, 0, 0, UICLASS_CDC_DATA, 0, 0, 0,
        9, UDESC_INTERFACE, 1, 1, 2, UICLASS_CDC_DATA, 0, 0, 0,
        7, UDESC_ENDPOINT, 0x81, UE_BULK, 64, 0, 0,
        7, UDESC_ENDPOINT, 0x02, UE_BULK, 64, 0, 0,
    ];

    /// [`CDESC`] as the Ambit cable modem has it: master and slave swapped (1 -> 0), and no
    /// Ethernet descriptor.
    #[rustfmt::skip]
    const CDESC_SWAP: [u8; 67] = [
        9, UDESC_CONFIG, 67, 0, 2, 1, 0, 0x80, 0,
        9, UDESC_INTERFACE, 0, 0, 1, UICLASS_CDC, ECM, 0, 0,
        5, CS, UDESCSUB_CDC_HEADER, 0x10, 0x01,
        5, CS, UDESCSUB_CDC_UNION, 1, 0,
        7, UDESC_ENDPOINT, 0x83, UE_INTERRUPT, 16, 0, 9,
        9, UDESC_INTERFACE, 1, 0, 0, UICLASS_CDC_DATA, 0, 0, 0,
        9, UDESC_INTERFACE, 1, 1, 2, UICLASS_CDC_DATA, 0, 0, 0,
        7, UDESC_ENDPOINT, 0x81, UE_BULK, 64, 0, 0,
        7, UDESC_ENDPOINT, 0x02, UE_BULK, 64, 0, 0,
    ];

    /// One interface, no union and no interrupt endpoint: the data endpoints are the control
    /// interface's own.
    #[rustfmt::skip]
    const CDESC_ONE: [u8; 45] = [
        9, UDESC_CONFIG, 45, 0, 1, 1, 0, 0x80, 0,
        9, UDESC_INTERFACE, 0, 0, 2, UICLASS_CDC, ECM, 0, 0,
        13, CS, UDESCSUB_CDC_ENF, 4, 0, 0, 0, 0, 0xea, 0x05, 0, 0, 0,
        7, UDESC_ENDPOINT, 0x81, UE_BULK, 64, 0, 0,
        7, UDESC_ENDPOINT, 0x02, UE_BULK, 64, 0, 0,
    ];

    /// String 4: the MAC address.
    const MAC: &[u8; 12] = b"5254001234aB";

    /// The device model: configuration 0 is `cdesc`, string 4 is [`MAC`], any other read
    /// answers zeros, any write is taken.
    fn answer(cdesc: &'static [u8]) -> fake_hc::Answer {
        Box::new(move |_addr, req| {
            let value = ugetw(req.wValue);
            let len = usize::from(ugetw(req.wLength));
            if req.bmRequestType == UT_READ_DEVICE && req.bRequest == UR_GET_DESCRIPTOR {
                if (value >> 8) as u8 == UDESC_CONFIG {
                    return Ok(cdesc[..len.min(cdesc.len())].to_vec());
                }
                if (value >> 8) as u8 == UDESC_STRING && value & 0xff == 4 {
                    let mut s = vec![2 + 2 * MAC.len() as u8, UDESC_STRING];
                    for &c in MAC {
                        s.extend([c, 0]);
                    }
                    s.truncate(len);
                    return Ok(s);
                }
            }
            if req.bmRequestType & UT_READ != 0 {
                Ok(vec![0; len])
            } else {
                Ok(Vec::new())
            }
        })
    }

    /// A `cdce* at uhub?` row.
    struct Row;

    impl ConfigRow for Row {
        fn driver(&'static self) -> &'static dyn DriverOps {
            &CDCE
        }
        fn parents(&self) -> &'static [i16] {
            &[]
        }
        fn starunit1(&self) -> i16 {
            0
        }
        fn unit(&self) -> i16 {
            0
        }
        fn set_unit(&self, _unit: i16) {}
        fn fstate(&self) -> i16 {
            0
        }
        fn set_fstate(&self, _fstate: i16) {}
    }

    static ROW: Row = Row;

    /// A device on a bus of the test double with cdce(4) attached to its interface 0.
    struct CdceDev {
        hc: &'static FakeHc,
        a: Attached,
        dev: DevRef,
        _n: MutexGuard<'static, ()>,
        _s: MutexGuard<'static, ()>,
    }

    impl CdceDev {
        /// The device of `cdesc`, configured, cdce(4) matched and attached.
        fn make(cdesc: &'static [u8], vendor: i32, product: i32) -> Self {
            let s = serialize();
            let n = crate::net::if_::tests::setup();
            let hc = FakeHc::make();
            let a = attach(hc);
            hc.set_answer(answer(cdesc));
            fake_hc::XFER_POOL_EMPTY.store(false, Ordering::Relaxed);
            assert_eq!(
                usbd_set_config_index(&a.dev, 0, false),
                USBD_NORMAL_COMPLETION
            );
            let cfg = usbd_get_config_descriptor(&a.dev).expect("configured");
            let uaa = UsbAttachArg {
                port: 1,
                configno: 1,
                ifaceno: 0,
                vendor,
                product,
                release: 0,
                device: a.dev.clone(),
                iface: Some(cfg.ifaces()[0].clone()),
                usegeneric: 0,
                config: Some(cfg.clone()),
                cookie: 0,
            };
            assert_ne!(cdce_match(&uaa), UMATCH_NONE);
            let xname = *b"cdce0\0\0\0\0\0\0\0\0\0\0\0";
            let id = Ident {
                class: DV_IFNET,
                unit: 0,
                xname: &xname,
                row: &ROW,
                parent: None,
            };
            let dev = Device::new(&id, 0, CDCE.make_softc(&id));
            hal::sync::klock::kernel_lock();
            CDCE.attach(None, &dev, &Aux::Typed(&uaa));
            hal::sync::klock::kernel_unlock();
            fake_hc::take_log();
            let _ = hc.take_requests();
            Self {
                hc,
                a,
                dev,
                _n: n,
                _s: s,
            }
        }

        /// The interface record.
        fn ifc(&self) -> &'static CdceIf {
            self.dev
                .softc()
                .downcast_ref::<Cdce>()
                .and_then(Cdce::ifc)
                .expect("attached")
        }

        /// The core.
        fn core(&self) -> MArc<CdceCore> {
            self.ifc().core().expect("core")
        }

        /// The interface brought up (`ifconfig cdce0 up`).
        fn up(&self) {
            let ifp = self.core().ifp();
            ifp.if_flags.set(ifp.if_flags.get() | IFF_UP);
            assert_eq!(self.ifc().ioctl(ifp, SIOCSIFFLAGS, &mut [0u8; 32]), Ok(()));
            assert_ne!(ifp.if_flags.get() & IFF_RUNNING, 0);
        }

        /// cdce detached, as `config_detach` calls it (the kernel lock, the stack's threads
        /// beside for `if_detach`).
        fn detach(&self) {
            hal::sync::klock::kernel_lock();
            let r = crate::net::if_::tests::with_smr_thread(|| CDCE.detach(&self.dev, 0));
            hal::sync::klock::kernel_unlock();
            assert_eq!(r, Ok(()));
            assert!(self.ifc().core().is_none(), "the core slot is emptied");
        }
    }

    /// The events of the log, emptied, without the transfers' own numbers.
    fn opens_and_closes() -> Vec<Event> {
        fake_hc::take_log()
            .into_iter()
            .filter(|e| matches!(e, Event::Open(_) | Event::Close(_)))
            .collect()
    }

    /// A packet of `data`.
    fn packet(data: &[u8]) -> MbufBox {
        let mut m = m_gethdr(M_DONTWAIT, MT_DATA).expect("mbuf");
        m.m_len().set(0);
        m.m_pkthdr().len.set(0);
        m_copyback(&mut m, 0, data, M_DONTWAIT).expect("copied");
        m
    }

    #[test]
    fn the_table_names_the_flagged_devices() {
        let t = cdce_lookup(
            i32::from(USB_VENDOR_SHARP),
            i32::from(USB_PRODUCT_SHARP_SL5500),
        );
        assert_eq!(t.map(|t| t.cdce_flags), Some(CDCE_CRC32));
        let t = cdce_lookup(
            i32::from(USB_VENDOR_MOTOROLA2),
            i32::from(USB_PRODUCT_MOTOROLA2_USBLAN2),
        );
        assert_eq!(t.map(|t| t.cdce_flags), Some(CDCE_CRC32));
        let t = cdce_lookup(
            i32::from(USB_VENDOR_AMBIT),
            i32::from(USB_PRODUCT_AMBIT_NTL_250),
        );
        assert_eq!(t.map(|t| t.cdce_flags), Some(CDCE_SWAPUNION));
        let t = cdce_lookup(
            i32::from(USB_VENDOR_PROLIFIC),
            i32::from(USB_PRODUCT_PROLIFIC_PL2501),
        );
        assert_eq!(t.map(|t| t.cdce_flags), Some(0));
        assert!(cdce_lookup(0x1234, 0x5678).is_none());
        assert_eq!(CDCE_DEVS.len(), 12);
    }

    /// A string descriptor of the UTF-16 characters `s`, the rest zero.
    fn string(s: &[u8]) -> UsbStringDescriptor {
        let mut d: UsbStringDescriptor = hal::user::zeroed();
        for (i, &c) in s.iter().enumerate() {
            d.bString[i] = u16::from(c).to_le_bytes();
        }
        d
    }

    #[test]
    fn the_mac_string_is_twelve_hex_digits() {
        // (characters, address)
        let cases: [(&[u8], [u8; 6]); 4] = [
            (b"5254001234aB", [0x52, 0x54, 0x00, 0x12, 0x34, 0xab]),
            (b"FFffEE001122", [0xff, 0xff, 0xee, 0x00, 0x11, 0x22]),
            // A short string: the digits the device did not send are the zeroed
            // descriptor's (row 225, F3).
            (b"0200", [0x02, 0x00, 0, 0, 0, 0]),
            // Not a digit: its low four bits, as the C's `c &= 0xf` ('g' is 0x67).
            (b"g1z2:3.4-5+6", [0x71, 0xa2, 0xa3, 0xe4, 0xd5, 0xb6]),
        ];
        for (s, addr) in cases {
            assert_eq!(cdce_eaddr_from_string(&string(s)), addr, "{s:?}");
        }
    }

    /// The frame `cdce_frame` writes for `m`.
    fn frame_of(m: &Mbuf, crc32: bool) -> Vec<u8> {
        let mut out = vec![0u8; CDCE_BUFSZ];
        let n = cdce_frame(m, crc32, |off, b| {
            out[off..off + b.len()].copy_from_slice(b)
        });
        out.truncate(n);
        out
    }

    #[test]
    fn a_frame_is_copied_segment_by_segment_with_its_crc() {
        let _s = serialize();
        let _n = crate::net::if_::tests::setup();
        // The CRC-32 check value: "123456789" -> 0xcbf43926.
        let m = packet(b"123456789");
        assert_eq!(frame_of(&m, false), b"123456789");
        let f = frame_of(&m, true);
        assert_eq!(&f[..9], b"123456789");
        assert_eq!(f[9..], 0xcbf4_3926u32.to_ne_bytes());
        drop(m);

        // A chain of several mbufs, its CRC over all of them.
        let data: Vec<u8> = (0..1000u32).map(|i| (i * 7 + 3) as u8).collect();
        let m = packet(&data);
        assert!(m.m_next().get().is_some(), "a chain");
        assert_eq!(frame_of(&m, false), data);
        let f = frame_of(&m, true);
        let crc = ether_crc32_le_update(0xffff_ffff, &data) ^ !0;
        assert_eq!(f.len(), 1004);
        assert_eq!(f[1000..], crc.to_ne_bytes());
        drop(m);

        // Longer than the buffer: cut at CDCE_BUFSZ, the CRC included (row 226).
        let data: Vec<u8> = (0..1600u32).map(|i| i as u8).collect();
        let m = packet(&data);
        assert_eq!(frame_of(&m, false), data[..CDCE_BUFSZ]);
        let f = frame_of(&m, true);
        assert_eq!(f.len(), CDCE_BUFSZ);
        let crc = ether_crc32_le_update(0xffff_ffff, &data[..CDCE_BUFSZ - 4]) ^ !0;
        assert_eq!(f[CDCE_BUFSZ - 4..], crc.to_ne_bytes());
    }

    #[test]
    fn cdce_attaches_from_the_union_and_walks_the_alternate_settings() {
        let d = CdceDev::make(&CDESC, 0x1234, 0x5678);
        let core = d.core();
        assert_eq!(core.intr_no, 0x83);
        assert_eq!(core.intr_size as usize, size_of::<UsbCdcNotification>());
        assert_eq!((core.bulkin_no, core.bulkout_no), (0x81, 0x02));
        assert_eq!(core.flags, 0);
        let data = usbd_get_interface_descriptor(&core.data_iface).expect("idesc");
        assert_eq!(
            (data.bInterfaceNumber, data.bAlternateSetting),
            (1, 1),
            "the data interface's first setting with both bulk endpoints"
        );
        assert!(
            usbd_iface_claimed(&d.a.dev, 1),
            "the data interface claimed"
        );
        let ifp = core.ifp();
        assert_eq!(
            d.ifc().ac.ac_enaddr.get(),
            [0x52, 0x54, 0x00, 0x12, 0x34, 0xab]
        );
        assert_eq!(
            ifp.if_flags.get(),
            IFF_BROADCAST | IFF_SIMPLEX | IFF_MULTICAST
        );
        ifp.if_xname.with_str(|n| assert_eq!(n, b"cdce0"));
        assert!(ifp.if_arpcom.get().is_some());
        drop(core);
        d.detach();
    }

    #[test]
    fn a_swapped_union_and_no_ethernet_descriptor() {
        let d = CdceDev::make(
            &CDESC_SWAP,
            i32::from(USB_VENDOR_AMBIT),
            i32::from(USB_PRODUCT_AMBIT_NTL_250),
        );
        let core = d.core();
        assert_eq!(core.flags, CDCE_SWAPUNION);
        let data = usbd_get_interface_descriptor(&core.data_iface).expect("idesc");
        assert_eq!(data.bInterfaceNumber, 1, "the master is the data interface");
        // No Ethernet descriptor: ether_fakeaddr's locally administered address.
        let ea = d.ifc().ac.ac_enaddr.get();
        assert_eq!(ea[0] & 0x03, 0x02);
        drop(core);
        d.detach();
    }

    #[test]
    fn frames_move_both_ways_and_the_detach_stops_a_running_interface() {
        let d = CdceDev::make(&CDESC_ONE, 0x1234, 0x5678);
        let core = d.core();
        let ifp = core.ifp();
        assert!(
            MArc::ptr_eq(&core.ctl_iface, &core.data_iface),
            "no union: the control interface carries the data"
        );
        assert_eq!(core.intr_no, -1);
        assert_eq!(
            d.ifc().ac.ac_enaddr.get(),
            [0x52, 0x54, 0x00, 0x12, 0x34, 0xab]
        );

        d.up();
        assert_eq!(opens_and_closes(), [Event::Open(0x81), Event::Open(0x02)]);
        assert_eq!(d.hc.inflight(), 1, "the receive transfer");

        // A frame of 60 bytes: copied into the spare cluster, handed to the stack, a new
        // cluster in its place and the transfer started again.
        d.hc.fill.store(0x10, Ordering::Relaxed);
        assert!(d.hc.complete_head(USBD_NORMAL_COMPLETION, 60));
        assert_eq!(ifiq_len(ifp.if_rcv()), 1);
        assert_eq!(ifp.if_ierrors().get(), 0);
        assert_eq!(d.hc.inflight(), 1);
        assert!(core.st.update(|s| s.rx_mbuf.is_some()));

        // Too short for an Ethernet header: counted, the cluster kept.
        assert!(d.hc.complete_head(USBD_NORMAL_COMPLETION, 10));
        assert_eq!(ifp.if_ierrors().get(), 1);
        assert_eq!(ifiq_len(ifp.if_rcv()), 1);

        // A stall is counted, clears the endpoint and starts the transfer again; a good
        // completion resets the count.
        assert!(d.hc.complete_head(USBD_STALLED, 0));
        assert_eq!(core.rxeof_errors.load(Ordering::Relaxed), 1);
        assert!(
            d.hc.take_requests()
                .iter()
                .any(|r| r.bRequest == UR_CLEAR_FEATURE && ugetw(r.wIndex) == 0x81)
        );
        assert_eq!(d.hc.inflight(), 1);
        assert!(d.hc.complete_head(USBD_NORMAL_COMPLETION, 0));
        assert_eq!(core.rxeof_errors.load(Ordering::Relaxed), 0);
        assert_eq!(d.hc.inflight(), 1);

        // A frame out: copied into the transmit transfer, which is started, the interface
        // busy until it completes.
        let data: Vec<u8> = (0..100u32).map(|i| i as u8).collect();
        ifq_enqueue(ifp.if_snd(), packet(&data)).expect("queued");
        d.ifc().start(ifp);
        assert!(ifq_is_oactive(ifp.if_snd()));
        assert_eq!(ifp.if_timer.get(), 6);
        assert_eq!(d.hc.inflight(), 2);
        let tx = core.st.update(|s| s.tx.clone()).expect("tx");
        assert_eq!(tx.length.get(), 100);
        let mut sent = vec![0u8; 100];
        assert_eq!(usbd_xfer_copy_out(&tx, 0, &mut sent), 100);
        assert_eq!(sent, data);
        assert!(core.st.update(|s| s.tx_mbuf.is_some()));

        // The receive transfer completes empty (started again behind), then the transmit
        // one, failed: counted, its frame freed (the C keeps it, row 227), not busy.
        assert!(d.hc.complete_head(USBD_NORMAL_COMPLETION, 0));
        assert!(d.hc.complete_head(USBD_IOERROR, 0));
        assert_eq!(ifp.if_oerrors().get(), 1);
        assert!(core.st.update(|s| s.tx_mbuf.is_none()));
        assert!(!ifq_is_oactive(ifp.if_snd()));
        assert_eq!(ifp.if_timer.get(), 0);

        // Another frame, completed: freed, nothing more to send.
        ifq_enqueue(ifp.if_snd(), packet(&data)).expect("queued");
        d.ifc().start(ifp);
        assert!(d.hc.complete_head(USBD_NORMAL_COMPLETION, 0));
        assert!(d.hc.complete_head(USBD_NORMAL_COMPLETION, 100));
        assert_eq!(ifp.if_oerrors().get(), 1);
        assert!(core.st.update(|s| s.tx_mbuf.is_none()));

        // The watchdog counts an output error.
        d.ifc().watchdog(ifp);
        assert_eq!(ifp.if_oerrors().get(), 2);

        // An I/O error is counted and the transfer queued again, but usbdi stops a data
        // pipe's queue on it (usbdi.c's "should we stop the queue on all errors?"), so the
        // receive side waits, as in the C.
        assert!(d.hc.complete_head(USBD_IOERROR, 0));
        assert_eq!(core.rxeof_errors.load(Ordering::Relaxed), 1);
        assert_eq!(d.hc.inflight(), 0);

        // Detached while running: the stop closes both pipes and frees the transfers.
        fake_hc::take_log();
        drop(core);
        d.detach();
        assert_eq!(opens_and_closes(), [Event::Close(0x81), Event::Close(0x02)]);
        assert_eq!(d.hc.inflight(), 0);
        assert_eq!(
            ifiq_len(ifp.if_rcv()),
            0,
            "if_detach purged the input queue"
        );
        assert_eq!(
            d.ifc().ioctl(ifp, SIOCSIFFLAGS, &mut [0u8; 32]),
            Err(Errno::ENXIO),
            "the record outlives the device, its core gone"
        );
    }

    #[test]
    fn the_match_takes_the_table_and_the_cdc_ethernet_interfaces() {
        let _s = serialize();
        let _n = crate::net::if_::tests::setup();
        let hc = FakeHc::make();
        let a = attach(hc);
        hc.set_answer(answer(&CDESC));
        fake_hc::XFER_POOL_EMPTY.store(false, Ordering::Relaxed);
        assert_eq!(
            usbd_set_config_index(&a.dev, 0, false),
            USBD_NORMAL_COMPLETION
        );
        let cfg = usbd_get_config_descriptor(&a.dev).expect("configured");
        let uaa = |iface: Option<usize>, vendor: u16, product: u16| UsbAttachArg {
            port: 1,
            configno: 1,
            ifaceno: 0,
            vendor: i32::from(vendor),
            product: i32::from(product),
            release: 0,
            device: a.dev.clone(),
            iface: iface.map(|i| cfg.ifaces()[i].clone()),
            usegeneric: 0,
            config: Some(cfg.clone()),
            cookie: 0,
        };
        assert_eq!(cdce_match(&uaa(Some(0), 1, 2)), UMATCH_IFACECLASS_GENERIC);
        assert_eq!(
            cdce_match(&uaa(Some(1), 1, 2)),
            UMATCH_NONE,
            "the data class"
        );
        assert_eq!(
            cdce_match(&uaa(Some(1), USB_VENDOR_SHARP, USB_PRODUCT_SHARP_C750)),
            UMATCH_VENDOR_PRODUCT
        );
        assert_eq!(
            cdce_match(&uaa(None, USB_VENDOR_SHARP, USB_PRODUCT_SHARP_C750)),
            UMATCH_NONE,
            "a whole device"
        );
    }

    /// The status values the tests complete with.
    const _: [UsbdStatus; 2] = [USBD_IOERROR, USBD_STALLED];
}
/* </TESTS> */
