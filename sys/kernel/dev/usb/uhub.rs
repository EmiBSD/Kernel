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
 * Copyright (c) 1998 The NetBSD Foundation, Inc.
 * All rights reserved.
 *
 * This code is derived from software contributed to The NetBSD Foundation
 * by Lennart Augustsson (lennart@augustsson.net) at
 * Carlstedt Research & Technology.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE NETBSD FOUNDATION, INC. AND CONTRIBUTORS
 * ``AS IS'' AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED
 * TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR
 * PURPOSE ARE DISCLAIMED.  IN NO EVENT SHALL THE FOUNDATION OR CONTRIBUTORS
 * BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
 * CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 * SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 * INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 * CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 * ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 */
/* </LICENSES> */

/* <CODE> */
//! uhub(4): the USB hub driver (`uhub.c`), the root hub's and every hub's: it powers the
//! ports, watches their changes through its interrupt pipe, and explores them (a connect is a
//! reset and a new device, a disconnect the device's detach).
//!
//! Upstream: sys/dev/usb/uhub.c @ 3ce1f3f79392
//! LZ: sys/dev/usb/uhub.rs@e8249449d905
//!
//! ## Deviations
//! - `UHUB_DEBUG` is not in GENERIC: the `DPRINTF`s and the debug attach line are absent.
//! - The ports and the transaction translators start zeroed: the C leaves members it does
//!   not set (`usbd_port.status`) uninitialised, which Rust may not read.
//! - `uhub_explore` returns the errno as an `i32` (`usbd_hub.explore`'s type);
//!   `uhub_port_connect` returns `Err(())` for the C's -1.
//! - Row 125 of `docs/OPENBSD_BUGS.md`: the C keeps the ports' change bits in a `uint32_t`
//!   with `1 << port` and `buffer[i] << (i * 8)`, undefined from bit 32 on (a hub of more than
//!   31 ports; LZ drops those bits), and clears a bit in the explore (`&= ~`) while the
//!   interrupt sets others (`|=`) at the soft interrupt's level, which can lose one; here the
//!   map holds 256 bits, each set and cleared atomically.
//! - Row 126: a failure after the interrupt pipe is open (the transaction translators' memory)
//!   frees the status buffer and the hub without closing the pipe, whose transfer goes on
//!   writing into the freed buffer and calling back with the softc; here the pipe is closed.
//!
//! ## Redesign
//! - uhub(4) is one native driver (`UhubDriver`, `UHUB`) on the bus `Usb`: the C's two
//!   `cfattach` (`uhub_ca` at usb, `uhub_uhub_ca` at uhub) are the same functions over one
//!   `cfdriver`, so the configuration's two rows name the same driver.
//! - The hub (`struct usbd_hub`), its ports and their transaction translators are counted
//!   blocks the hub device owns (`UsbdDevice::hub`); the hub names the softc (`hubsoftc`) and
//!   a translator its hub: cycles `uhub_detach` breaks (the device's hub emptied, each port's
//!   translator and parent forgotten), and the bad path of the attach breaks too.
//! - The status buffer is the interrupt transfer's own DMA buffer, read by
//!   `usbd_xfer_copy_out` in `uhub_intr`; the pipe's argument is the softc's handle (a cycle
//!   the pipe's close breaks).
//! - The softc keeps its own node (`me`), the parent `usbd_new_device` attaches a port's
//!   device under, from the end of a good attach to the detach (a cycle the detach breaks).

use core::sync::atomic::{AtomicU32, Ordering};

use alloc::vec::Vec;

use hal::mem::malloc::{M_NOWAIT, MArc, MArray};
use hal::mem::pool::AnyArc;
use hal::sync::slot::ReadMostly;
use sysdefs::base::errno::Errno;
use sysdefs::dev::usb::usb::{
    UDCLASS_HUB, UDPROTO_FSHUB, UDPROTO_HSHUBSTT, UE_INTERRUPT, UHD_PWRON_FACTOR, UHD_TT_THINK,
    UHF_C_BH_PORT_RESET, UHF_C_PORT_CONNECTION, UHF_C_PORT_ENABLE, UHF_C_PORT_LINK_STATE,
    UHF_C_PORT_RESET, UHF_PORT_ENABLE, UHF_PORT_POWER, UPS_C_BH_PORT_RESET, UPS_C_CONNECT_STATUS,
    UPS_C_PORT_ENABLED, UPS_C_PORT_LINK_STATE, UPS_C_PORT_RESET, UPS_CURRENT_CONNECT_STATUS,
    UPS_HIGH_SPEED, UPS_LOW_SPEED, UPS_PORT_ENABLED, UPS_PORT_POWER, UPS_PORT_POWER_SS,
    USB_EXTRA_POWER_UP_TIME, USB_HUB_MAX_DEPTH, USB_MAX_POWER, USB_MIN_POWER,
    USB_PORT_POWERUP_DELAY, USB_POWER_DOWN_TIME, USB_SPEED_FULL, USB_SPEED_HIGH, USB_SPEED_LOW,
    USB_SPEED_SUPER, USBD_SHORT_XFER_OK, UsbHubDescriptor, UsbHubSsDescriptor, UsbPortStatus,
    ue_get_xfertype, ugetw,
};

use crate::base::prf::printf;
use crate::dev::device::{DV_DULL, DevRef, Devclass, Driver, Ident, Match, Typed, UnitTable};
use crate::dev::usb::usb::usb_needs_explore;
use crate::dev::usb::usb_subr::{
    usbd_delay_ms, usbd_detach, usbd_errstr, usbd_new_device, usbd_reset_port,
};
use crate::dev::usb::usbdi::{
    UMATCH_DEVCLASS_DEVSUBCLASS, UMATCH_NONE, USBD_NORMAL_COMPLETION, USBD_STALLED, Usb,
    UsbAttachArg, UsbdStatus, usbd_clear_endpoint_stall_async, usbd_close_pipe,
    usbd_get_device_descriptor, usbd_interface2endpoint_descriptor, usbd_is_dying,
    usbd_open_pipe_intr, usbd_xfer_copy_out,
};
use crate::dev::usb::usbdi_util::{
    usbd_clear_port_feature, usbd_get_hub_descriptor, usbd_get_hub_ss_descriptor,
    usbd_get_port_status, usbd_set_hub_depth, usbd_set_port_feature,
};
use crate::dev::usb::usbdivar::{
    DeviceRef, HubRef, M_USB, PipeRef, PortRef, TtRef, USBD_RESTART_MAX, UsbdHub, UsbdPort, UsbdTt,
    XferRef,
};
use crate::net::if_var::AtomicCell;

/// `UHUB_INTR_INTERVAL`, in ms.
const UHUB_INTR_INTERVAL: i32 = 255;

/// The words of the ports' change map: bit `p` for port `p` (0 the hub), 255 ports at most.
const STATUS_WORDS: usize = 8;

/// `struct uhub_softc`.
pub struct UhubSoftc {
    /// `sc_hub`: the hub's USB device.
    hub: ReadMostly<Option<DeviceRef>>,
    /// The hub's own node, the parent of its ports' devices (a good attach to the detach).
    me: ReadMostly<Option<DevRef>>,
    /// `sc_ipipe`: the interrupt pipe.
    ipipe: ReadMostly<Option<PipeRef>>,
    /// `sc_status`: the ports whose status changed (the interrupt's bits) or is to be read
    /// at least once, bit `p` for port `p`.
    status: [AtomicU32; STATUS_WORDS],
    /// `sc_statuslen`: the interrupt's length, `(nports + 1 + 7) / 8` bytes.
    statuslen: AtomicCell<u32>,
    /// `sc_running`.
    running: AtomicCell<u8>,
}

impl UhubSoftc {
    /// The softc before the attach (`ca_devsize` bytes, zeroed).
    fn new() -> Self {
        Self {
            hub: ReadMostly::new(None),
            me: ReadMostly::new(None),
            ipipe: ReadMostly::new(None),
            status: [const { AtomicU32::new(0) }; STATUS_WORDS],
            statuslen: AtomicCell::new(),
            running: AtomicCell::new(),
        }
    }

    /// The ports of `bits` (bit `8 * i + b` of byte `i`) added to the map.
    fn status_set_bytes(&self, bits: &[u8]) {
        for (i, &b) in bits.iter().enumerate() {
            if let Some(w) = self.status.get(i / 4) {
                w.fetch_or(u32::from(b) << ((i % 4) * 8), Ordering::Relaxed);
            }
        }
    }

    /// Port `port` added to the map.
    fn status_set(&self, port: usize) {
        if let Some(w) = self.status.get(port / 32) {
            w.fetch_or(1 << (port % 32), Ordering::Relaxed);
        }
    }

    /// Whether port `port` is in the map, taken out of it.
    fn status_take(&self, port: usize) -> bool {
        self.status.get(port / 32).is_some_and(|w| {
            let bit = 1 << (port % 32);
            w.fetch_and(!bit, Ordering::Relaxed) & bit != 0
        })
    }

    /// Whether port `port` is in the map.
    fn status_has(&self, port: usize) -> bool {
        self.status
            .get(port / 32)
            .is_some_and(|w| w.load(Ordering::Relaxed) & (1 << (port % 32)) != 0)
    }
}

/// uhub(4)'s `cfattach`es and `cfdriver` (`uhub_ca`, `uhub_uhub_ca`, `uhub_cd`).
pub struct UhubDriver;

/// `uhub_cd.cd_devs`.
static UHUB_UNITS: UnitTable = UnitTable::new();

/// The driver the `uhub* at usb?` and `uhub* at uhub?` rows name.
pub static UHUB: Typed<UhubDriver> = Typed::NEW;

/// `UHUB_PROTO(sc)`: the hub device's protocol.
fn uhub_proto(dev: &DeviceRef) -> u8 {
    dev.ddesc().bDeviceProtocol
}

/// `UHUB_IS_HIGH_SPEED(sc)`.
fn uhub_is_high_speed(dev: &DeviceRef) -> bool {
    uhub_proto(dev) != UDPROTO_FSHUB
}

/// `UHUB_IS_SINGLE_TT(sc)`.
fn uhub_is_single_tt(dev: &DeviceRef) -> bool {
    uhub_proto(dev) == UDPROTO_HSHUBSTT
}

impl Driver for UhubDriver {
    const NAME: &'static [u8] = b"uhub";
    const CLASS: Devclass = DV_DULL;
    type Bus = Usb;
    type Softc = UhubSoftc;
    fn units() -> &'static UnitTable {
        &UHUB_UNITS
    }
    fn softc(_id: &Ident<'_>) -> UhubSoftc {
        UhubSoftc::new()
    }
    fn probe(_parent: Option<&DevRef>, _m: &Match, uaa: &UsbAttachArg) -> i32 {
        uhub_match(uaa)
    }
    fn attach(_parent: Option<&DevRef>, dev: &DevRef, sc: &UhubSoftc, uaa: &UsbAttachArg) {
        uhub_attach(dev, sc, uaa);
    }
    fn detach(dev: &DevRef, sc: &UhubSoftc, flags: i32) -> Result<(), Errno> {
        uhub_detach(dev, sc, flags)
    }
}

/// `uhub_match`: an interface of a hub class device. The subclass for hubs seems to be 0 for
/// some and 1 for others, so it is ignored.
pub fn uhub_match(uaa: &UsbAttachArg) -> i32 {
    if uaa.iface.is_none() {
        return UMATCH_NONE;
    }

    let dd = usbd_get_device_descriptor(&uaa.device);
    if dd.bDeviceClass == UDCLASS_HUB {
        return UMATCH_DEVCLASS_DEVSUBCLASS;
    }
    UMATCH_NONE
}

/// The hub's descriptor, as `uhub_attach` reads it: the number of ports, the power delay and
/// (high speed) the translator's think time; the error of the first read.
fn uhub_get_hub_descriptor(dev: &DeviceRef) -> (UsbdStatus, u8, i32, u16) {
    if dev.speed.get() == USB_SPEED_SUPER {
        let mut ss = hal::user::zeroed::<UsbHubSsDescriptor>();
        let err = usbd_get_hub_ss_descriptor(dev, &mut ss, 1);
        let nports = ss.bNbrPorts;
        let powerdelay = i32::from(ss.bPwrOn2PwrGood) * UHD_PWRON_FACTOR;
        if err == USBD_NORMAL_COMPLETION && nports > 7 {
            let _ = usbd_get_hub_ss_descriptor(dev, &mut ss, nports);
        }
        (err, nports, powerdelay, 0)
    } else {
        let mut hs = hal::user::zeroed::<UsbHubDescriptor>();
        let err = usbd_get_hub_descriptor(dev, &mut hs, 1);
        let nports = hs.bNbrPorts;
        let powerdelay = i32::from(hs.bPwrOn2PwrGood) * UHD_PWRON_FACTOR;
        let ttthink = ugetw(hs.wHubCharacteristics) & UHD_TT_THINK;
        if err == USBD_NORMAL_COMPLETION && nports > 7 {
            let _ = usbd_get_hub_descriptor(dev, &mut hs, nports);
        }
        (err, nports, powerdelay, ttthink)
    }
}

/// `uhub_attach`: the hub's descriptor read, its ports made and powered, its interrupt pipe
/// opened; the explore of its parent bus finishes the setup. A hub that cannot be had keeps
/// no hub (`dev->hub` NULL) and prints why.
pub fn uhub_attach(me: &DevRef, sc: &UhubSoftc, uaa: &UsbAttachArg) {
    let dev = uaa.device.clone();
    drop(sc.hub.replace(Some(dev.clone())));
    let xname = me.xname();
    let depth = dev.depth.get();

    if depth > USB_HUB_MAX_DEPTH {
        printf(format_args!(
            "{xname}: hub depth ({USB_HUB_MAX_DEPTH}) exceeded, hub ignored\n"
        ));
        return;
    }

    // Super-Speed hubs need to know their depth to be able to parse the bits of the
    // route-string that correspond to their downstream port number. This does not apply to
    // root hubs.
    if depth != 0
        && dev.speed.get() == USB_SPEED_SUPER
        && usbd_set_hub_depth(&dev, i32::from(depth) - 1) != USBD_NORMAL_COMPLETION
    {
        printf(format_args!("{xname}: unable to set HUB depth\n"));
        return;
    }

    // Get hub descriptor.
    let (err, nports, powerdelay, ttthink) = uhub_get_hub_descriptor(&dev);
    if err != USBD_NORMAL_COMPLETION {
        return;
    }

    if nports == 0 {
        printf(format_args!("{xname}: no ports, hub ignored\n"));
        uhub_attach_bad(&dev, sc);
        return;
    }

    let n = usize::from(nports);
    let mut made: Vec<PortRef> = Vec::new();
    if made.try_reserve_exact(n).is_err() {
        return;
    }
    for p in 0..n {
        let Some(up) = UsbdPort::alloc((p + 1) as u8) else {
            return;
        };
        made.push(up);
    }
    let Some(ports) = MArray::new(M_USB, M_NOWAIT, n, |i| made[i].clone()) else {
        return;
    };
    drop(made);
    let single_tt = uhub_is_single_tt(&dev);
    let Some(hub) = MArc::new(
        M_USB,
        M_NOWAIT,
        UsbdHub {
            explore: uhub_explore,
            hubsoftc: Some(me.softc().clone()),
            ports,
            powerdelay: AtomicCell::new(),
            ttthink: AtomicCell::new(),
            multi: AtomicCell::new(),
        },
    ) else {
        return;
    };
    hub.powerdelay.set(powerdelay as u8);
    hub.ttthink.set((ttthink >> 5) as u8);
    hub.multi.set(u8::from(!single_tt));
    drop(dev.hub.replace(Some(hub.clone())));

    let self_powered = dev.self_powered.get() != 0;
    let parent_bus_powered = dev
        .powersrc
        .read()
        .as_ref()
        .and_then(|p| p.parent.read().clone())
        .is_some_and(|p| p.self_powered.get() == 0);
    if !self_powered && parent_bus_powered {
        printf(format_args!(
            "{xname}: bus powered hub connected to bus powered hub, ignored\n"
        ));
        uhub_attach_bad(&dev, sc);
        return;
    }

    // Set up interrupt pipe.
    let Some(iface) = uaa.iface.clone() else {
        printf(format_args!("{xname}: no endpoint descriptor\n"));
        uhub_attach_bad(&dev, sc);
        return;
    };
    let Some(ed) = usbd_interface2endpoint_descriptor(&iface, 0) else {
        printf(format_args!("{xname}: no endpoint descriptor\n"));
        uhub_attach_bad(&dev, sc);
        return;
    };
    if ue_get_xfertype(ed.bmAttributes) != UE_INTERRUPT {
        printf(format_args!("{xname}: bad interrupt endpoint\n"));
        uhub_attach_bad(&dev, sc);
        return;
    }

    let statuslen = (u32::from(nports) + 1).div_ceil(8);
    sc.statuslen.set(statuslen);

    let Ok(pipe) = usbd_open_pipe_intr(
        &iface,
        ed.bEndpointAddress,
        USBD_SHORT_XFER_OK,
        Some(me.softc().clone()),
        statuslen,
        uhub_intr,
        UHUB_INTR_INTERVAL,
    ) else {
        printf(format_args!("{xname}: cannot open interrupt pipe\n"));
        uhub_attach_bad(&dev, sc);
        return;
    };
    drop(sc.ipipe.replace(Some(pipe)));

    // Wait with power off for a while.
    usbd_delay_ms(&dev, USB_POWER_DOWN_TIME);

    // To have the best chance of success we do things in the exact same order as Windoze98.
    // This should not be necessary, but some devices do not follow the USB specs to the
    // letter. These are the events on the bus when a hub is attached:
    //  Get device and config descriptors (see attach code)
    //  Get hub descriptor (see above)
    //  For all ports
    //     turn on power
    //     wait for power to become stable
    // (all below happens in explore code)
    //  For all ports
    //     clear C_PORT_CONNECTION
    //  For all ports
    //     get port status
    //     if device connected
    //        wait 100 ms
    //        turn on reset
    //        wait
    //        clear C_PORT_RESET
    //        get port status
    //        proceed with device attachment

    let high_speed = uhub_is_high_speed(&dev);
    let mut tts: Vec<TtRef> = Vec::new();
    if high_speed {
        let ntt = if single_tt { 1 } else { n };
        if tts.try_reserve_exact(ntt).is_err() {
            uhub_attach_bad(&dev, sc);
            return;
        }
        for _ in 0..ntt {
            let Some(tt) = MArc::new(
                M_USB,
                M_NOWAIT,
                UsbdTt {
                    hub: ReadMostly::new(None),
                    hcpriv: ReadMostly::new(None),
                },
            ) else {
                uhub_attach_bad(&dev, sc);
                return;
            };
            tts.push(tt);
        }
    }
    // Set up data structures
    for (p, up) in hub.ports.iter().enumerate() {
        drop(up.device.replace(None));
        drop(up.parent.replace(Some(dev.clone())));
        // Self powered hub, give ports maximum current.
        up.power.set(if self_powered {
            USB_MAX_POWER
        } else {
            USB_MIN_POWER
        });
        up.restartcnt.set(0);
        up.reattach.set(0);
        if high_speed {
            let tt = &tts[if single_tt { 0 } else { p }];
            drop(tt.hub.replace(Some(hub.clone())));
            drop(tt.hcpriv.replace(None));
            drop(up.tt.replace(Some(tt.clone())));
        } else {
            drop(up.tt.replace(None));
        }
    }

    for port in 1..=n {
        // Turn the power on.
        let err = usbd_set_port_feature(&dev, port as i32, UHF_PORT_POWER);
        if err != USBD_NORMAL_COMPLETION {
            printf(format_args!(
                "{xname}: port {port} power on failed, {}\n",
                usbd_errstr(err)
            ));
        }
        // Make sure we check the port status at least once.
        sc.status_set(port);
    }

    // Wait for stable power.
    let has_parent = dev
        .powersrc
        .read()
        .as_ref()
        .is_some_and(|p| p.parent.read().is_some());
    if has_parent {
        usbd_delay_ms(
            &dev,
            u32::try_from(powerdelay).unwrap_or(0) + USB_EXTRA_POWER_UP_TIME,
        );
    }

    // The usual exploration will finish the setup.
    drop(sc.me.replace(Some(me.clone())));
    sc.running.set(1);
}

/// `uhub_attach`'s `bad:`: the hub given up (its memory goes with the device's handle) and,
/// OPENBSD_BUGS row 142, the interrupt pipe closed when it was open.
fn uhub_attach_bad(dev: &DeviceRef, sc: &UhubSoftc) {
    if let Some(pipe) = sc.ipipe.replace(None) {
        let _ = usbd_close_pipe(pipe);
    }
    if let Some(hub) = dev.hub.replace(None) {
        uhub_free_hub(&hub);
    }
}

/// `uhub_explore`: each port whose status changed (or is to be read once, or is to be
/// reattached) handled: an enable change, a reset, a connect change (the device detached
/// and, connected, a new one); then the hubs below explored in turn. The errno, as an `int`.
pub fn uhub_explore(dev: &DeviceRef) -> i32 {
    let Some(hub) = dev.hub.read().clone() else {
        return Errno::ENXIO as i32;
    };
    let Some(sc) = hub
        .hubsoftc
        .as_ref()
        .and_then(|a| a.downcast_ref::<UhubSoftc>())
    else {
        return Errno::ENXIO as i32;
    };
    let Some(hubdev) = sc.hub.read().clone() else {
        return Errno::ENXIO as i32;
    };

    if usbd_is_dying(&hubdev) {
        return Errno::EIO as i32;
    }

    if sc.running.get() == 0 {
        return Errno::ENXIO as i32;
    }

    // Ignore hubs that are too deep.
    if hubdev.depth.get() > USB_HUB_MAX_DEPTH {
        return Errno::EOPNOTSUPP as i32;
    }

    // Set with `sc_running` at the end of a good attach.
    let Some(me) = sc.me.read().clone() else {
        return Errno::ENXIO as i32;
    };

    for (i, up) in hub.ports.iter().enumerate() {
        let port = i + 1;
        let p = port as i32;
        let mut change: u16 = 0;
        let mut status: u16 = 0;

        if sc.status_has(port) || up.reattach.get() != 0 {
            let _ = sc.status_take(port);

            let mut ps = UsbPortStatus::default();
            if usbd_get_port_status(dev, p, &mut ps) != USBD_NORMAL_COMPLETION {
                continue;
            }
            up.set_status(&ps);

            status = ugetw(ps.wPortStatus);
            change = ugetw(ps.wPortChange);
        }

        if up.reattach.get() != 0 {
            change |= UPS_C_CONNECT_STATUS;
            up.reattach.set(0);
        }

        if change & UPS_C_PORT_ENABLED != 0 {
            let _ = usbd_clear_port_feature(&hubdev, p, UHF_C_PORT_ENABLE);
            if change & UPS_C_CONNECT_STATUS != 0 {
                // Ignore the port error if the device vanished.
            } else if status & UPS_PORT_ENABLED != 0 {
                printf(format_args!(
                    "{}: illegal enable change, port {port}\n",
                    me.xname()
                ));
            } else {
                // Port error condition.
                let restarts = up.restartcnt.get();
                if restarts != 0 {
                    // no message first time
                    printf(format_args!(
                        "{}: port error, restarting port {port}\n",
                        me.xname()
                    ));
                }

                up.restartcnt.set(restarts.wrapping_add(1));
                if restarts < USBD_RESTART_MAX {
                    change |= UPS_C_CONNECT_STATUS;
                } else {
                    printf(format_args!(
                        "{}: port error, giving up port {port}\n",
                        me.xname()
                    ));
                }
            }
        }

        if change & UPS_C_PORT_RESET != 0 {
            let _ = usbd_clear_port_feature(&hubdev, p, UHF_C_PORT_RESET);
            change |= UPS_C_CONNECT_STATUS;
        }

        if change & UPS_C_BH_PORT_RESET != 0 && hubdev.speed.get() == USB_SPEED_SUPER {
            let _ = usbd_clear_port_feature(&hubdev, p, UHF_C_BH_PORT_RESET);
        }

        if change & UPS_C_CONNECT_STATUS != 0 {
            if uhub_port_connect(&me, &hubdev, up, port, status).is_err() {
                continue;
            }

            // The port set up succeeded, reset error count.
            up.restartcnt.set(0);
        }

        if change & UPS_C_PORT_LINK_STATE != 0 {
            let _ = usbd_clear_port_feature(&hubdev, p, UHF_C_PORT_LINK_STATE);
        }

        // Recursive explore.
        // Both handles bound before the explore, which sleeps: no read guard is held across
        // it (a scrutinee's temporary would live to the end of the `if let`).
        let child = up.device.read().clone();
        let h = child.as_ref().and_then(|c| c.hub.read().clone());
        if let Some(child) = child
            && let Some(h) = h
        {
            let _ = (h.explore)(&child);
        }
    }

    0
}

/// `uhub_detach`: called from process context when the hub is gone: the interrupt pipe
/// closed, the devices on its ports detached, the hub given up (and the cycles through it
/// broken).
pub fn uhub_detach(me: &DevRef, sc: &UhubSoftc, _flags: i32) -> Result<(), Errno> {
    let dev = sc.hub.read().clone();
    let Some(hub) = dev.as_ref().and_then(|d| d.hub.read().clone()) else {
        // Must be partially working
        drop(sc.hub.replace(None));
        return Ok(());
    };

    if let Some(pipe) = sc.ipipe.replace(None) {
        let _ = usbd_close_pipe(pipe);
    }

    for rup in hub.ports.iter() {
        let child = rup.device.read().clone();
        if let Some(child) = child {
            let _ = usbd_detach(&child, me);
            drop(rup.device.replace(None));
        }
    }

    uhub_free_hub(&hub);
    if let Some(dev) = &dev {
        drop(dev.hub.replace(None));
    }
    drop(sc.me.replace(None));
    drop(sc.hub.replace(None));

    Ok(())
}

/// The cycles through a hub broken before its last handle goes: each translator's hub and
/// each port's translator and parent forgotten (the C's frees of the translators and ports).
fn uhub_free_hub(hub: &HubRef) {
    for up in hub.ports.iter() {
        if let Some(tt) = up.tt.replace(None) {
            drop(tt.hub.replace(None));
        }
        drop(up.parent.replace(None));
    }
}

/// `uhub_intr`: some port has changed status. Remember the ports that need attention and
/// notify the USB task thread that we need to be explored again.
pub fn uhub_intr(xfer: &XferRef, priv_: Option<&AnyArc>, status: UsbdStatus) {
    let Some(sc) = priv_.and_then(|a| a.downcast_ref::<UhubSoftc>()) else {
        return;
    };
    let Some(hubdev) = sc.hub.read().clone() else {
        return;
    };

    if usbd_is_dying(&hubdev) {
        return;
    }

    if status == USBD_STALLED {
        let pipe = sc.ipipe.read().clone();
        if let Some(pipe) = pipe {
            let _ = usbd_clear_endpoint_stall_async(&pipe);
        }
    } else if status == USBD_NORMAL_COMPLETION {
        let mut bits = [0u8; STATUS_WORDS * 4];
        let n = (xfer.actlen.get() as usize).min(bits.len());
        let n = usbd_xfer_copy_out(xfer, 0, &mut bits[..n]);
        sc.status_set_bytes(&bits[..n]);

        usb_needs_explore(&hubdev, false);
    }
}

/// `uhub_port_connect`: a connect status change on `port` handled: the device that was
/// there detached, and a device connected now reset, given an address and attached. `Err`
/// for the C's -1 (the port is to be looked at again).
fn uhub_port_connect(
    me: &DevRef,
    hubdev: &DeviceRef,
    up: &PortRef,
    port: usize,
    status: u16,
) -> Result<(), ()> {
    let p = port as i32;

    // We have a connect status change, handle it.
    let _ = usbd_clear_port_feature(hubdev, p, UHF_C_PORT_CONNECTION);

    // If there is already a device on the port the change status must mean that is has
    // disconnected. Looking at the current connect status is not enough to figure this out
    // since a new unit may have been connected before we handle the disconnect.
    let old = up.device.read().clone();
    if let Some(old) = old {
        // Disconnected
        let _ = usbd_detach(&old, me);
        drop(up.device.replace(None));
    }

    // Nothing connected, just ignore it.
    if status & UPS_CURRENT_CONNECT_STATUS == 0 {
        return Ok(());
    }

    // Connected
    if status & (UPS_PORT_POWER | UPS_PORT_POWER_SS) == 0 {
        printf(format_args!(
            "{}: connected port {port} has no power\n",
            me.xname()
        ));
        return Err(());
    }

    // Wait for maximum device power up time.
    usbd_delay_ms(hubdev, USB_PORT_POWERUP_DELAY);

    // Reset port, which implies enabling it.
    if usbd_reset_port(hubdev, p).is_err() {
        printf(format_args!("{}: port {port} reset failed\n", me.xname()));
        return Err(());
    }
    // Get port status again, it might have changed during reset
    let mut ps = UsbPortStatus::default();
    if usbd_get_port_status(hubdev, p, &mut ps) != USBD_NORMAL_COMPLETION {
        return Err(());
    }
    up.set_status(&ps);

    let mut status = ugetw(ps.wPortStatus);

    // Nothing connected, just ignore it.
    if status & UPS_CURRENT_CONNECT_STATUS == 0 {
        return Err(());
    }

    // Figure out device speed. This is a bit tricky because UPS_PORT_POWER_SS and
    // UPS_LOW_SPEED share the same bit.
    if status & UPS_PORT_POWER == 0 {
        status &= !UPS_PORT_POWER_SS;
    }

    let hub_speed = hubdev.speed.get();
    let mut speed = if status & UPS_HIGH_SPEED != 0 {
        USB_SPEED_HIGH
    } else if status & UPS_LOW_SPEED != 0 {
        USB_SPEED_LOW
    } else if status & UPS_PORT_POWER != 0 {
        USB_SPEED_FULL
    } else {
        // If there is no power bit set, it is certainly a Super Speed device, so use the
        // speed of its parent hub.
        hub_speed
    };

    // Reduce the speed, otherwise we won't setup the proper transfer methods.
    if speed > hub_speed {
        speed = hub_speed;
    }

    // Get device info and set its address.
    let bus = hubdev.bus().clone();
    let depth = i32::from(hubdev.depth.get()) + 1;
    if usbd_new_device(me, &bus, depth, i32::from(speed), p, up) != USBD_NORMAL_COMPLETION {
        // The unit refused to accept a new address, or had some other serious problem.
        // Since we cannot leave at 0 we have to disable the port instead.
        printf(format_args!(
            "{}: device problem, disabling port {port}\n",
            me.xname()
        ));
        let _ = usbd_clear_port_feature(hubdev, p, UHF_PORT_ENABLE);

        return Err(());
    }

    Ok(())
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
pub(crate) mod tests {
    use alloc::vec;
    use alloc::vec::Vec;
    use std::sync::MutexGuard;

    use sysdefs::dev::usb::usb::{
        UHF_PORT_RESET, UR_CLEAR_FEATURE, UR_GET_STATUS, UR_SET_FEATURE, UT_READ_CLASS_OTHER,
        UT_WRITE_CLASS_OTHER,
    };

    use super::*;
    use crate::dev::autoconf::tests::{add_row, row_loc};
    use crate::dev::autoconf::{config_detach, config_found, config_suspend};
    use crate::dev::device::{
        Aux, DETACH_FORCE, DVACT_QUIESCE, DVACT_RESUME, DVACT_WAKEUP, FSTATE_STAR,
    };
    use crate::dev::usb::usb::{USB, usb_test_taskq_reset, usb_test_wait_explore, usbctlprint};
    use crate::dev::usb::usb_subr::fake_dev::{self, WorldRef};
    use crate::dev::usb::usbdi::fake_hc::{Attached, FakeHc, attach, serialize};
    use crate::testutil::printf_count;

    /// A bus whose root hub is device 0 of the world (a two-port hub), with usb(4) and uhub(4)
    /// attached and the first explore done.
    pub(crate) struct HubBus {
        pub(crate) hc: &'static FakeHc,
        pub(crate) a: Attached,
        pub(crate) w: WorldRef,
        pub(crate) usb: DevRef,
        root: Option<DeviceRef>,
        _m: MutexGuard<'static, ()>,
        _s: MutexGuard<'static, ()>,
    }

    impl HubBus {
        /// Made under `s`, the USB tests' lock (taken first, so a test can count lines).
        pub(crate) fn make(w: WorldRef, s: MutexGuard<'static, ()>) -> Self {
            crate::testutil::install();
            let hc = FakeHc::make();
            let a = attach(hc);
            fake_dev::install(hc, &w);
            let (m, top) = crate::dev::usb::usb_subr::tests::root();
            usb_test_taskq_reset();
            // usb at usbtst, uhub at usb, uhub at uhub.
            add_row(row_loc(&USB, &[0], &[], 0, FSTATE_STAR, 0));
            add_row(row_loc(&UHUB, &[1], &[], 0, FSTATE_STAR, 0));
            add_row(row_loc(&UHUB, &[2, 3], &[], 0, FSTATE_STAR, 0));

            hal::sync::klock::kernel_lock();
            let usb = config_found(&top, &Aux::Typed(&a.bus.clone()), Some(&usbctlprint))
                .unwrap_or_else(|| panic!("usb0"));
            hal::sync::klock::kernel_unlock();
            usb_test_wait_explore(&usb);
            let root = a.bus.st.lock().root_hub.clone();
            Self {
                hc,
                a,
                w,
                usb,
                root,
                _m: m,
                _s: s,
            }
        }

        /// The root hub.
        pub(crate) fn root(&self) -> &DeviceRef {
            self.root.as_ref().unwrap_or_else(|| panic!("root hub"))
        }

        /// The root hub's uhub(4) softc.
        fn sc(&self) -> AnyArc {
            let hub = self.root().hub.read().clone();
            let hub = hub.unwrap_or_else(|| panic!("a hub"));
            hub.hubsoftc.clone().unwrap_or_else(|| panic!("a softc"))
        }

        /// Port `port` (from 1) of the root hub.
        fn port(&self, port: usize) -> PortRef {
            let hub = self.root().hub.read().clone();
            let hub = hub.unwrap_or_else(|| panic!("a hub"));
            hub.ports[port - 1].clone()
        }

        /// The hub port requests sent so far for `port`, emptied: (request, feature).
        fn port_requests(&self, port: u16) -> Vec<(u8, u16)> {
            self.hc
                .take_requests()
                .into_iter()
                .filter(|r| {
                    (r.bmRequestType == UT_READ_CLASS_OTHER
                        || r.bmRequestType == UT_WRITE_CLASS_OTHER)
                        && ugetw(r.wIndex) == port
                })
                .map(|r| (r.bRequest, ugetw(r.wValue)))
                .collect()
        }

        /// usb(4) detached, and uhub(4) and the devices below with it.
        pub(crate) fn detach(self) {
            hal::sync::klock::kernel_lock();
            assert_eq!(config_detach(self.usb.clone(), DETACH_FORCE), Ok(()));
            hal::sync::klock::kernel_unlock();
        }
    }

    /// `GET_STATUS` of a port.
    const GS: (u8, u16) = (UR_GET_STATUS, 0);

    /// `CLEAR_FEATURE(f)` of a port.
    fn cf(f: i32) -> (u8, u16) {
        (UR_CLEAR_FEATURE, f as u16)
    }

    /// `SET_FEATURE(f)` of a port.
    fn sf(f: i32) -> (u8, u16) {
        (UR_SET_FEATURE, f as u16)
    }

    /// `uhub_match`: an interface of a hub class device only, whatever its subclass.
    #[test]
    fn match_hub_interfaces() {
        let _s = serialize();
        let hc = FakeHc::make();
        let a = attach(hc);
        let rows: [(u8, bool, i32); 4] = [
            (UDCLASS_HUB, true, UMATCH_DEVCLASS_DEVSUBCLASS),
            (UDCLASS_HUB, false, UMATCH_NONE),
            (0xff, true, UMATCH_NONE),
            (0, true, UMATCH_NONE),
        ];
        for (class, iface, want) in rows {
            let mut dd = a.dev.ddesc();
            dd.bDeviceClass = class;
            a.dev.set_ddesc(&dd);
            let uaa = UsbAttachArg {
                port: 0,
                configno: 1,
                ifaceno: 0,
                vendor: 0,
                product: 0,
                release: 0,
                device: a.dev.clone(),
                iface: iface.then(|| a.iface.clone()),
                usegeneric: 0,
                config: None,
                cookie: 0,
            };
            assert_eq!(uhub_match(&uaa), want, "class {class:#x} iface {iface}");
        }
    }

    /// The ports' change map (row 141): an interrupt's bytes set bits beyond 31 (a hub of up
    /// to 255 ports), and the explore's take clears one bit without losing the others.
    #[test]
    fn status_map_holds_every_port() {
        let sc = UhubSoftc::new();
        let mut bits = [0u8; 32];
        bits[0] = 0x06; // ports 1 and 2
        bits[4] = 0x01; // port 32
        bits[31] = 0x80; // port 255
        sc.status_set_bytes(&bits);
        sc.status_set(40);
        for p in [1, 2, 32, 40, 255] {
            assert!(sc.status_has(p), "port {p}");
        }
        for p in [0, 3, 31, 33, 254] {
            assert!(!sc.status_has(p), "port {p}");
        }
        assert!(sc.status_take(32));
        assert!(!sc.status_take(32));
        assert!(sc.status_has(40) && sc.status_has(1) && sc.status_has(255));
        // Bytes past the map and ports past 255 are ignored, never a fault.
        sc.status_set_bytes(&[0xff; 40]);
        sc.status_set(256);
        assert!(!sc.status_has(256) && !sc.status_take(256));
    }

    /// A hub found at the root: its attach line, both ports powered and read once, the
    /// device on port 1 reset (the C's order: connection change cleared, reset, its end
    /// awaited and cleared, the status read again), given address 2 and attached below the
    /// hub; then unplugged, which the hub's interrupt reports and the explore detaches; and
    /// the hub detached with the bus.
    #[test]
    fn hub_explores_connects_and_disconnects() {
        crate::testutil::install();
        let s = serialize();
        let w = fake_dev::World::make(
            vec![
                fake_dev::hub(2, 0x1111, 0x2222),
                fake_dev::device(0, 0x1234, 0x5678, 64, 50),
            ],
            Some(0),
        );
        fake_dev::lock(&w).plug(0, 1, 1, UPS_HIGH_SPEED);
        let hub_line =
            "uhub0 at usb0 configuration 1 interface 0 \"Hub Maker Test Hub\" rev 2.00/1.00 addr 1";
        let dev_line = "\"Acme Widget\" rev 2.00/1.00 addr 2 at uhub0 port 1 not configured";
        let (h0, d0) = (printf_count(hub_line), printf_count(dev_line));

        let b = HubBus::make(w, s);
        assert_eq!(printf_count(hub_line), h0 + 1);
        assert_eq!(printf_count(dev_line), d0 + 1);

        let anysc = b.sc();
        let sc = anysc
            .downcast_ref::<UhubSoftc>()
            .unwrap_or_else(|| panic!("uhub softc"));
        assert_eq!(sc.running.get(), 1);
        assert_eq!(sc.statuslen.get(), 1);
        assert!(sc.ipipe.read().is_some());
        assert!(!sc.status_has(1) && !sc.status_has(2));
        let hub = b.root().hub.read().clone().unwrap_or_else(|| panic!("hub"));
        assert_eq!(hub.ports.len(), 2);
        assert_eq!(hub.powerdelay.get(), 2);
        assert_eq!(hub.multi.get(), 0, "a single TT hub");
        let (p1, p2) = (b.port(1), b.port(2));
        let tt = p1.tt.read().clone().unwrap_or_else(|| panic!("tt"));
        assert!(p2.tt.read().as_ref().is_some_and(|t| TtRef::ptr_eq(t, &tt)));
        assert!(
            tt.hub
                .read()
                .as_ref()
                .is_some_and(|h| HubRef::ptr_eq(h, &hub))
        );
        assert!(
            p1.parent
                .read()
                .as_ref()
                .is_some_and(|d| DeviceRef::ptr_eq(d, b.root()))
        );
        let child = b.a.bus.device(2).unwrap_or_else(|| panic!("device 2"));
        assert!(
            p1.device
                .read()
                .as_ref()
                .is_some_and(|d| DeviceRef::ptr_eq(d, &child))
        );
        assert_eq!(child.depth.get(), 1);
        assert_eq!(child.speed.get(), USB_SPEED_HIGH);
        assert!(p2.device.read().is_none());
        assert_eq!(fake_dev::lock(&b.w).devs[1].addr, 2);
        drop(child);
        drop(hub);
        drop(tt);

        // Unplugged: the interrupt says port 1 changed (bit 1 of its byte).
        fake_dev::lock(&b.w).unplug(0, 1);
        let _ = b.hc.take_requests();
        b.hc.fill.store(0x02, core::sync::atomic::Ordering::Relaxed);
        assert!(b.hc.complete_head(USBD_NORMAL_COMPLETION, 1));
        usb_test_wait_explore(&b.usb);
        assert!(p1.device.read().is_none());
        assert!(b.a.bus.device(2).is_none());
        assert_eq!(
            b.port_requests(1),
            vec![GS, cf(UHF_C_PORT_CONNECTION)],
            "the disconnect: status, connection change cleared"
        );
        assert!(b.port_requests(2).is_empty());

        drop(anysc);
        drop((p1, p2));
        let bus = b.a.bus.clone();
        b.detach();
        assert!(bus.st.lock().root_hub.is_none());
    }

    /// The first explore's requests on the connected port: `GET_STATUS`, the connection
    /// change cleared, `SET_FEATURE(PORT_RESET)`, `GET_STATUS` until the reset change,
    /// `CLEAR_FEATURE(C_PORT_RESET)`, `GET_STATUS` again; the empty port is read once.
    #[test]
    fn hub_resets_a_connected_port() {
        let s = serialize();
        let w = fake_dev::World::make(
            vec![
                fake_dev::hub(2, 0x1111, 0x2222),
                fake_dev::device(0, 0x1234, 0x5678, 64, 50),
            ],
            Some(0),
        );
        fake_dev::lock(&w).plug(0, 1, 1, UPS_HIGH_SPEED);
        let b = HubBus::make(w, s);
        let all = b.hc.take_requests();
        let port = |n: u16| -> Vec<(u8, u16)> {
            all.iter()
                .filter(|r| {
                    (r.bmRequestType == UT_READ_CLASS_OTHER
                        || r.bmRequestType == UT_WRITE_CLASS_OTHER)
                        && ugetw(r.wIndex) == n
                })
                .map(|r| (r.bRequest, ugetw(r.wValue)))
                .collect()
        };
        assert_eq!(
            port(1),
            vec![
                sf(UHF_PORT_POWER),
                GS,
                cf(UHF_C_PORT_CONNECTION),
                sf(UHF_PORT_RESET),
                GS,
                cf(UHF_C_PORT_RESET),
                GS,
            ]
        );
        assert_eq!(port(2), vec![sf(UHF_PORT_POWER), GS]);
        b.detach();
    }

    /// One row of the port status table: the port's status and change as the hub reports
    /// them, the port's state before, what the explore sends and prints, and the state after.
    struct Row {
        what: &'static str,
        status: u16,
        change: u16,
        bit: bool,
        reattach: u8,
        restarts: u8,
        sent: &'static [(u8, i32)],
        printed: &'static [&'static str],
        restarts_after: u8,
    }

    const GET: (u8, i32) = (UR_GET_STATUS, 0);
    const CLR: u8 = UR_CLEAR_FEATURE;

    /// `uhub_explore`'s port status bits to actions, from the C, on the empty port 2 of a root
    /// hub: which changes are cleared, when the port's connection is handled (a detach and,
    /// connected, a reset), the error counting and its messages.
    #[test]
    fn port_status_bits_to_actions() {
        let rows = [
            Row {
                what: "no bit, nothing to read",
                status: UPS_PORT_POWER,
                change: UPS_C_PORT_LINK_STATE,
                bit: false,
                reattach: 0,
                restarts: 0,
                sent: &[],
                printed: &[],
                restarts_after: 0,
            },
            Row {
                what: "read, no change",
                status: UPS_PORT_POWER,
                change: 0,
                bit: true,
                reattach: 0,
                restarts: 0,
                sent: &[GET],
                printed: &[],
                restarts_after: 0,
            },
            Row {
                what: "enable change on an enabled port",
                status: UPS_PORT_POWER | UPS_PORT_ENABLED,
                change: UPS_C_PORT_ENABLED,
                bit: true,
                reattach: 0,
                restarts: 0,
                sent: &[GET, (CLR, UHF_C_PORT_ENABLE)],
                printed: &["uhub0: illegal enable change, port 2\n"],
                restarts_after: 0,
            },
            Row {
                what: "first port error: no message, the connection handled",
                status: UPS_PORT_POWER,
                change: UPS_C_PORT_ENABLED,
                bit: true,
                reattach: 0,
                restarts: 0,
                sent: &[GET, (CLR, UHF_C_PORT_ENABLE), (CLR, UHF_C_PORT_CONNECTION)],
                printed: &[],
                restarts_after: 0,
            },
            Row {
                what: "port error again: restarting",
                status: UPS_PORT_POWER,
                change: UPS_C_PORT_ENABLED,
                bit: true,
                reattach: 0,
                restarts: 1,
                sent: &[GET, (CLR, UHF_C_PORT_ENABLE), (CLR, UHF_C_PORT_CONNECTION)],
                printed: &["uhub0: port error, restarting port 2\n"],
                restarts_after: 0,
            },
            Row {
                what: "port error past the limit: giving up",
                status: UPS_PORT_POWER,
                change: UPS_C_PORT_ENABLED,
                bit: true,
                reattach: 0,
                restarts: USBD_RESTART_MAX,
                sent: &[GET, (CLR, UHF_C_PORT_ENABLE)],
                printed: &[
                    "uhub0: port error, restarting port 2\n",
                    "uhub0: port error, giving up port 2\n",
                ],
                restarts_after: USBD_RESTART_MAX + 1,
            },
            Row {
                what: "enable change of a vanished device: ignored",
                status: UPS_PORT_POWER,
                change: UPS_C_PORT_ENABLED | UPS_C_CONNECT_STATUS,
                bit: true,
                reattach: 0,
                restarts: 0,
                sent: &[GET, (CLR, UHF_C_PORT_ENABLE), (CLR, UHF_C_PORT_CONNECTION)],
                printed: &[],
                restarts_after: 0,
            },
            Row {
                what: "reset change: cleared, the connection handled",
                status: UPS_PORT_POWER,
                change: UPS_C_PORT_RESET,
                bit: true,
                reattach: 0,
                restarts: 0,
                sent: &[GET, (CLR, UHF_C_PORT_RESET), (CLR, UHF_C_PORT_CONNECTION)],
                printed: &[],
                restarts_after: 0,
            },
            Row {
                what: "warm reset change on a high speed hub: left",
                status: UPS_PORT_POWER,
                change: UPS_C_BH_PORT_RESET,
                bit: true,
                reattach: 0,
                restarts: 0,
                sent: &[GET],
                printed: &[],
                restarts_after: 0,
            },
            Row {
                what: "link state change: cleared",
                status: UPS_PORT_POWER,
                change: UPS_C_PORT_LINK_STATE,
                bit: true,
                reattach: 0,
                restarts: 0,
                sent: &[GET, (CLR, UHF_C_PORT_LINK_STATE)],
                printed: &[],
                restarts_after: 0,
            },
            Row {
                what: "reattach: the status read, the connection handled",
                status: UPS_PORT_POWER,
                change: 0,
                bit: false,
                reattach: 1,
                restarts: 0,
                sent: &[GET, (CLR, UHF_C_PORT_CONNECTION)],
                printed: &[],
                restarts_after: 0,
            },
            Row {
                what: "connected without power: the port given up, the link change left",
                status: UPS_CURRENT_CONNECT_STATUS,
                change: UPS_C_CONNECT_STATUS | UPS_C_PORT_LINK_STATE,
                bit: true,
                reattach: 0,
                restarts: 2,
                sent: &[GET, (CLR, UHF_C_PORT_CONNECTION)],
                printed: &["uhub0: connected port 2 has no power\n"],
                restarts_after: 2,
            },
        ];

        let s = serialize();
        let w = fake_dev::World::make(vec![fake_dev::hub(2, 0x1111, 0x2222)], Some(0));
        let b = HubBus::make(w, s);
        let anysc = b.sc();
        let sc = anysc
            .downcast_ref::<UhubSoftc>()
            .unwrap_or_else(|| panic!("uhub softc"));
        let up = b.port(2);
        for r in &rows {
            {
                let mut g = fake_dev::lock(&b.w);
                if let Some((_, ports)) = g.devs[0].hub.as_mut() {
                    ports[1].status = r.status;
                    ports[1].change = r.change;
                }
            }
            if r.bit {
                sc.status_set(2);
            }
            up.reattach.set(r.reattach);
            up.restartcnt.set(r.restarts);
            let before: Vec<usize> = r.printed.iter().map(|m| printf_count(m)).collect();
            let _ = b.hc.take_requests();

            assert_eq!(uhub_explore(b.root()), 0, "{}", r.what);

            let want: Vec<(u8, u16)> = r.sent.iter().map(|&(q, f)| (q, f as u16)).collect();
            assert_eq!(b.port_requests(2), want, "{}", r.what);
            for (m, n) in r.printed.iter().zip(before) {
                assert_eq!(printf_count(m), n + 1, "{}: {m}", r.what);
            }
            assert_eq!(up.restartcnt.get(), r.restarts_after, "{}", r.what);
            assert_eq!(up.reattach.get(), 0, "{}", r.what);
            assert!(!sc.status_has(2), "{}", r.what);
            assert!(up.device.read().is_none(), "{}", r.what);
        }
        drop(up);
        drop(anysc);
        b.detach();
    }

    /// A root hub whose descriptor has no ports: uhub(4) ignores it and the device keeps no
    /// hub, so usb(4) finds no root hub (`root device is not a hub`) and the bus dies.
    #[test]
    fn hub_without_ports_is_ignored() {
        crate::testutil::install();
        let s = serialize();
        let w = fake_dev::World::make(vec![fake_dev::hub(0, 0x1111, 0x2222)], Some(0));
        let msg = "uhub0: no ports, hub ignored\n";
        let root = "usb0: root device is not a hub\n";
        let (m0, r0) = (printf_count(msg), printf_count(root));
        let b = HubBus::make(w, s);
        assert_eq!(printf_count(msg), m0 + 1);
        assert_eq!(printf_count(root), r0 + 1);
        assert!(b.root.is_none());
        assert_eq!(b.a.bus.dying.get(), 1);
        // The refused device is still usb0's child, and goes with it (row 991).
        let gone = "uhub0 detached\n";
        let g0 = printf_count(gone);
        b.detach();
        assert_eq!(printf_count(gone), g0 + 1);
    }

    /// The same bus quiesced and woken: the refused device goes at the quiesce, so the wakeup
    /// attaches one new device to the port and leaves none behind (row 991).
    #[test]
    fn a_refused_root_hub_goes_at_the_quiesce() {
        crate::testutil::install();
        let s = serialize();
        let w = fake_dev::World::make(vec![fake_dev::hub(0, 0x1111, 0x2222)], Some(0));
        let gone = "uhub0 detached\n";
        let msg = "uhub0: no ports, hub ignored\n";
        let (g0, m0) = (printf_count(gone), printf_count(msg));
        let b = HubBus::make(w, s);
        hal::sync::klock::kernel_lock();
        assert_eq!(config_suspend(&b.usb, DVACT_QUIESCE), Ok(()));
        assert_eq!(printf_count(gone), g0 + 1);
        // The controller, started again, has its root hub at address 0.
        {
            let mut world = fake_dev::lock(&b.w);
            world.devs[0].addr = 0;
            world.devs[0].config = 0;
            world.default = Some(0);
        }
        assert_eq!(config_suspend(&b.usb, DVACT_RESUME), Ok(()));
        assert_eq!(config_suspend(&b.usb, DVACT_WAKEUP), Ok(()));
        hal::sync::klock::kernel_unlock();
        assert_eq!(printf_count(msg), m0 + 2);
        b.detach();
        assert_eq!(printf_count(gone), g0 + 2);
    }
}
/* </TESTS> */
