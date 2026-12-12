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
//! The USB stack's internal structures: `<dev/usb/usbdivar.h>`, what the host controller
//! drivers and the stack share (`struct usbd_bus`, `usbd_device`, `usbd_interface`,
//! `usbd_pipe`, `usbd_xfer` and the two method tables).
//!
//! Upstream: sys/dev/usb/usbdivar.h @ 3ce1f3f79392
//! LZ: sys/dev/usb/usbdivar.rs@e8249449d905
//!
//! A bus ([`BusRef`]) is made by its host controller with the controller's table of bus
//! methods ([`UsbBus`]); a device ([`DeviceRef`]) names its bus; a pipe ([`PipeRef`]) is
//! opened on an endpoint ([`EndpointRef`]) of a device and carries the controller's table of
//! pipe methods ([`UsbPipe`]); a transfer ([`XferRef`]) comes from the controller's pool
//! (`allocx`) and is queued on a pipe. The configuration a device runs is one counted record
//! ([`ConfigRef`]): the configuration descriptor's bytes and its interfaces.
//!
//! ## Deviations
//! - `usbd_bus.pipe_size` and `usbd_pipe.pipe_size` are gone: a controller's pipe state is its
//!   own [`UsbPipe`] value, not a larger allocation that starts with the pipe.
//! - `usbd_xfer.buffer` is gone: the transfer owns its DMA buffer and callers copy through
//!   `usbd_xfer_copy_in` and `usbd_xfer_copy_out` (`usbdi.rs`).
//! - `usbd_xfer.hcpriv` is gone: what a controller keeps for a transfer in flight lives in its
//!   own records, beside a handle of the transfer.
//! - `usbd_interface.pipes` (a list only ever tested for emptiness, `usbd_set_interface`) is
//!   the count of pipes open on the interface, [`UsbdInterface::npipes`].
//! - `usbd_bus.use_polling` is an `int`-wide counter (the C's `char`, incremented and
//!   decremented by `usbd_set_polling`).
//! - `busy_free` (`DIAGNOSTIC`) is always on ([`UsbdXfer::busy_free`]): the checks it serves
//!   refuse a transfer queued twice and a completion of a transfer not on its queue (GENERIC
//!   has `option DIAGNOSTIC`, so the same as the C there; `usbdi.rs`).
//!
//! ## Redesign
//! - N7.10a.c1, written beside `bsd`'s copy (the class drivers keep LZ's until their slices,
//!   through the legacy edge).
//! - Ownership: LZ's `&'static` objects handed around as the C's pointers, freed by `unsafe`
//!   functions on the caller's word, become counted handles: the bus, the devices, the
//!   configurations, the interfaces and their alternate settings, the endpoints and the pipes
//!   are `MArc`s (`M_USB`), the transfers `PoolArc`s of their controller's pool. Cycles the C
//!   breaks by freeing (a device and its default pipe, a pipe and its repeating transfer, a
//!   configuration and its interfaces, a transfer and its caller's argument) are broken where
//!   the C frees (`usbd_close_pipe`, `usbd_free_xfer`, `usb_free_device`).
//! - N7.10a flip: [`UsbdDevice::legacy`], the slot of `bsd`'s legacy edge (the shadow device
//!   its class drivers hold), emptied by `usb_free_device` (scaffolding, docs/SCAFFOLDING.md).
//! - The two method tables are traits (decision 46, `docs/ZERO_UNSAFE.md` 0.11): [`UsbBus`],
//!   made by the controller and owned by its bus, and [`UsbPipe`], made by the controller's
//!   `open_pipe` and owned by the pipe. LZ's casts from the core's head to the controller's
//!   larger structure go: the controller reaches its pipe state through `&self`.
//! - The transfer (U111): the words the C reads and writes bare (`status`, `actlen`, `length`,
//!   `flags`, `timeout`, `done`, `rqflags`, `nframes`, the request) are relaxed atomics, the
//!   members that hold handles (`pipe`, `priv`, `callback`, the DMA buffer, the frame lengths)
//!   one `Mutexed` at `IPL_SOFTUSB` ([`UsbdXfer::owned`]), and the queue link a `PinEntry`.
//!   A transfer is aliased across sleeps (the synchronous waiter, a controller's abort, its
//!   timeout and abort task, its in-flight table), which is why it is counted rather than
//!   moved (`docs/IDIOMS.md`, "a transfer aliased across sleeps").
//! - The configuration descriptor is atomic bytes ([`UsbdConfig`]): `usbd_parse_idesc`
//!   corrects a high speed endpoint's `wMaxPacketSize` in place (`usb_subr.c`), which
//!   userland reads back through `USB_DEVICE_GET_CDESC`; everything else reads copies. An
//!   endpoint keeps its own copy of its descriptor, so a controller reads it without the
//!   configuration.
//! - An interface's alternate setting (`idesc`, `altindex`, `endpoints`, `nendpt`) is one
//!   counted record swapped whole ([`IfaceAlt`]): a failed `usbd_set_interface` leaves the old
//!   setting in place (`docs/OPENBSD_BUGS.md` row 110, `usb_subr.rs`).
//! - `usbd_dump_*` (`USB_DEBUG`, not in GENERIC) are not written, as LZ.

use alloc::boxed::Box;
use core::sync::atomic::{AtomicBool, AtomicU8, Ordering};

use hal::cpu::softintr::SoftHandle;
use hal::ds::pinlist::{PinEntry, PinList};
use hal::mem::malloc::{M_NOWAIT, MArc, MArray};
use hal::mem::pool::{AnyArc, PR_NOWAIT, PoolArc, PoolHome, TypedPool};
use hal::sync::mutex::{Mutexed, MutexedGuard};
use hal::sync::once::OnceStatic;
use hal::sync::slot::ReadMostly;
use sysdefs::base::pod::AbiPod;
use sysdefs::dev::usb::usb::{
    UE_DIR_IN, USB_MAX_DEVICES, UT_READ, UsbDeviceDescriptor, UsbDeviceRequest, UsbDeviceStats,
    UsbEndpointDescriptor, UsbEndpointSsCompDescriptor, UsbInterfaceDescriptor, UsbPortStatus,
};

use crate::assert::kpanic;
use crate::dev::bus_dma::DmaTag;
use crate::dev::device::DevRef;
use crate::dev::usb::usb_mem::UsbDma;
use crate::dev::usb::usb_quirks::{USBD_NO_QUIRK, UsbdQuirks};
use crate::dev::usb::usbdi::{
    IPL_SOFTUSB, USBD_NORMAL_COMPLETION, UsbTask, UsbdCallback, UsbdStatus, usb_insert_transfer,
    usbd_pipe_first,
};
use crate::net::bpf::BpfTap;
use crate::net::if_var::{AtomicBytes, AtomicCell};
use crate::time::timeout::Timeout;

/// `M_USB`: USB general (`<sys/malloc.h>`).
pub const M_USB: i32 = 101;
/// `M_USBDEV`: USB device driver.
pub const M_USBDEV: i32 = 102;
/// `M_USBHC`: USB host controller.
pub const M_USBHC: i32 = 103;

/// `USB_DMA_COHERENT`: `usb_allocmem`'s flag for coherent memory.
pub const USB_DMA_COHERENT: i32 = 1 << 0;

/// A counted bus: `struct usbd_bus *`.
pub type BusRef = MArc<UsbdBus>;
/// A counted device: `struct usbd_device *`.
pub type DeviceRef = MArc<UsbdDevice>;
/// A counted configuration (`cdesc` and `ifaces` of `struct usbd_device`).
pub type ConfigRef = MArc<UsbdConfig>;
/// A counted interface: `struct usbd_interface *`.
pub type IfaceRef = MArc<UsbdInterface>;
/// A counted alternate setting of an interface.
pub type AltRef = MArc<IfaceAlt>;
/// A counted endpoint: `struct usbd_endpoint *`.
pub type EndpointRef = MArc<UsbdEndpoint>;
/// A counted pipe: `struct usbd_pipe *`.
pub type PipeRef = MArc<UsbdPipe>;
/// A counted transfer: `struct usbd_xfer *`, an item of its controller's pool.
pub type XferRef = PoolArc<UsbdXfer>;
/// A counted hub: `struct usbd_hub *`.
pub type HubRef = MArc<UsbdHub>;
/// A counted hub port: `struct usbd_port *`.
pub type PortRef = MArc<UsbdPort>;
/// A counted transaction translator: `struct usbd_tt *`.
pub type TtRef = MArc<UsbdTt>;

/// An endpoint descriptor's bytes (`USB_ENDPOINT_DESCRIPTOR_SIZE`).
const ED_SIZE: usize = size_of::<UsbEndpointDescriptor>();
/// The device descriptor's bytes.
const DD_SIZE: usize = size_of::<UsbDeviceDescriptor>();
/// A device request's bytes.
const REQ_SIZE: usize = size_of::<UsbDeviceRequest>();
/// A port status's bytes.
const PS_SIZE: usize = size_of::<UsbPortStatus>();
/// The longest structure read out of a configuration at a time.
const READ_MAX: usize = 64;

/// A wire structure copied out of `bytes` (`size_of::<T>()` of them at least).
fn wire_from<T: AbiPod>(bytes: &[u8]) -> T {
    match hal::mem::pod::at::<T>(bytes, 0) {
        Some(v) => v,
        None => kpanic(format_args!("usb: a wire structure past its bytes")),
    }
}

/// A wire structure's bytes, `N` of them (`N == size_of::<T>()`).
fn wire_bytes<T: AbiPod, const N: usize>(v: &T) -> [u8; N] {
    let mut b = [0u8; N];
    if !hal::mem::pod::put(&mut b, 0, v) {
        kpanic(format_args!("usb: a wire structure longer than its bytes"));
    }
    b
}

/// `struct usbd_endpoint`: an endpoint of the current setting (or a device's pipe 0), with its
/// own copy of its descriptor.
pub struct UsbdEndpoint {
    /// `edesc`: the endpoint descriptor (a copy; pipe 0's is rewritten by `usbd_new_device`
    /// once the device descriptor tells its packet size).
    edesc: AtomicBytes<ED_SIZE>,
    /// `esscd`: the super speed companion descriptor, if any (set at the parse).
    esscd: Option<UsbEndpointSsCompDescriptor>,
    /// `refcnt`: pipes open on the endpoint.
    pub refcnt: AtomicCell<i32>,
    /// `savedtoggle`.
    pub savedtoggle: AtomicCell<i32>,
}

impl UsbdEndpoint {
    /// An endpoint with these descriptors, no pipe open.
    pub fn new(ed: &UsbEndpointDescriptor, esscd: Option<UsbEndpointSsCompDescriptor>) -> Self {
        let edesc = AtomicBytes::new();
        edesc.set(wire_bytes(ed));
        Self {
            edesc,
            esscd,
            refcnt: AtomicCell::new(),
            savedtoggle: AtomicCell::new(),
        }
    }

    /// A counted endpoint (`M_USB`, `M_NOWAIT`); `None` when `malloc` has no memory.
    pub fn alloc(
        ed: &UsbEndpointDescriptor,
        esscd: Option<UsbEndpointSsCompDescriptor>,
    ) -> Option<EndpointRef> {
        MArc::new(M_USB, M_NOWAIT, Self::new(ed, esscd))
    }

    /// `*ep->edesc`: a copy of the endpoint descriptor.
    pub fn edesc(&self) -> UsbEndpointDescriptor {
        wire_from(&self.edesc.get())
    }

    /// `*ep->edesc = *ed`: pipe 0's descriptor rewritten (`usbd_new_device`).
    pub fn set_edesc(&self, ed: &UsbEndpointDescriptor) {
        self.edesc.set(wire_bytes(ed));
    }

    /// `ep->esscd`: a copy of the companion descriptor, `None` for NULL.
    pub fn esscd(&self) -> Option<UsbEndpointSsCompDescriptor> {
        self.esscd
    }
}

/// `struct usbd_tt`: a hub's transaction translator.
pub struct UsbdTt {
    /// `hub`: the hub that holds it.
    pub hub: ReadMostly<Option<HubRef>>,
    /// `hcpriv`: the host controller's data.
    pub hcpriv: ReadMostly<Option<AnyArc>>,
}

/// `struct usbd_port`: a port of a hub.
pub struct UsbdPort {
    /// `status`: the port's last `GET_STATUS`.
    status: AtomicBytes<PS_SIZE>,
    /// `power`: mA of current on port.
    pub power: AtomicCell<u16>,
    /// `portno`.
    pub portno: u8,
    /// `restartcnt`.
    pub restartcnt: AtomicCell<u8>,
    /// `reattach`.
    pub reattach: AtomicCell<u8>,
    /// `device`: the connected device; the port owns it.
    pub device: ReadMostly<Option<DeviceRef>>,
    /// `parent`: the port's hub's device (cleared when the hub goes, which breaks the cycle
    /// hub, ports, device).
    pub parent: ReadMostly<Option<DeviceRef>>,
    /// `tt`: transaction translator (if any).
    pub tt: ReadMostly<Option<TtRef>>,
}

/// `USBD_RESTART_MAX`.
pub const USBD_RESTART_MAX: u8 = 5;

impl UsbdPort {
    /// Port `portno` of a hub, nothing connected; `None` when `malloc` has no memory.
    pub fn alloc(portno: u8) -> Option<PortRef> {
        MArc::new(
            M_USB,
            M_NOWAIT,
            UsbdPort {
                status: AtomicBytes::new(),
                power: AtomicCell::new(),
                portno,
                restartcnt: AtomicCell::new(),
                reattach: AtomicCell::new(),
                device: ReadMostly::new(None),
                parent: ReadMostly::new(None),
                tt: ReadMostly::new(None),
            },
        )
    }

    /// `port->status`.
    pub fn status(&self) -> UsbPortStatus {
        wire_from(&self.status.get())
    }

    /// `port->status = *st`.
    pub fn set_status(&self, st: &UsbPortStatus) {
        self.status.set(wire_bytes(st));
    }
}

/// `struct usbd_hub`'s `explore`: the hub's port scan.
pub type UsbdExploreFn = fn(hub: &DeviceRef) -> i32;

/// `struct usbd_hub`: what makes a device a hub.
pub struct UsbdHub {
    /// `explore`.
    pub explore: UsbdExploreFn,
    /// `hubsoftc`: the hub driver's softc.
    pub hubsoftc: Option<AnyArc>,
    /// `ports[0..nports]`.
    pub ports: MArray<PortRef>,
    /// `powerdelay`.
    pub powerdelay: AtomicCell<u8>,
    /// `ttthink`.
    pub ttthink: AtomicCell<u8>,
    /// `multi`.
    pub multi: AtomicCell<u8>,
}

/// `usbd_bus`'s members `usb.c` and `usb_subr.c` change under `splusb()`.
pub struct BusState {
    /// `root_hub`.
    pub root_hub: Option<DeviceRef>,
    /// `devices[USB_MAX_DEVICES]`: the devices by address.
    pub devices: [Option<DeviceRef>; USB_MAX_DEVICES],
    /// `flags`: `USB_BUS_*`.
    pub flags: i32,
}

/// `USB_BUS_CONFIG_PENDING`.
pub const USB_BUS_CONFIG_PENDING: i32 = 0x01;
/// `USB_BUS_DISCONNECTING`.
pub const USB_BUS_DISCONNECTING: i32 = 0x02;
/// `USBREV_UNKNOWN`.
pub const USBREV_UNKNOWN: i32 = 0;
/// `USBREV_PRE_1_0`.
pub const USBREV_PRE_1_0: i32 = 1;
/// `USBREV_1_0`.
pub const USBREV_1_0: i32 = 2;
/// `USBREV_1_1`.
pub const USBREV_1_1: i32 = 3;
/// `USBREV_2_0`.
pub const USBREV_2_0: i32 = 4;
/// `USBREV_3_0`.
pub const USBREV_3_0: i32 = 5;
/// `USBREV_STR`.
pub const USBREV_STR: [&str; 6] = ["unknown", "pre 1.0", "1.0", "1.1", "2.0", "3.0"];

/// `struct usbd_bus`: a host controller's bus.
pub struct UsbdBus {
    /// `methods`.
    ops: Box<dyn UsbBus>,
    /// `dmatag`.
    dmatag: &'static dyn DmaTag,
    /// `dmaflags`'s `BUS_DMA_64BIT`: the controller reaches every bus address.
    pub dma64: bool,
    /// `usbrev`: `USBREV_*`.
    pub usbrev: i32,
    /// `bpf`: the word bpf(4) names the tap by while it has listeners, made for ever by the
    /// bus's first usb(4) attach (`bpfsattach` keeps it as a `&'static`).
    pub bpf: OnceStatic<&'static BpfTap>,
    /// The unit of the usb(4) attached to the bus (`usb_tap`'s `uph_bus`).
    pub usbctl_unit: AtomicCell<i32>,
    /// `usbctl`: the usb(4) attached to the bus (`usb_attach`), cleared by `usb_detach`,
    /// which breaks the cycle through its softc.
    pub usbctl: ReadMostly<Option<DevRef>>,
    /// `bdev.dv_xname`: the host controller's name, for the core's messages (`usb_attach`
    /// copies it from its parent, the controller).
    pub bdev_name: AtomicBytes<16>,
    /// `root_hub`, `devices`, `flags`.
    pub st: Mutexed<BusState>,
    /// `use_polling`.
    pub use_polling: AtomicCell<i32>,
    /// `dying`.
    pub dying: AtomicCell<u8>,
    /// `stats.uds_requests`, by transfer type.
    stats: [AtomicCell<u64>; 4],
    /// `intr_context`.
    pub intr_context: AtomicCell<i32>,
    /// `no_intrs`.
    pub no_intrs: AtomicCell<u32>,
    /// `soft`: the soft interrupt's handle (`usb_attach`), emptied by `usb_detach`. Read by
    /// `usb_schedsoftintr` from the controller's interrupt, which every arm64 controller
    /// establishes at `IPL_USB` (`IPL_BIO`), xhci(4) and ehci(4) `MPSAFE`; so both writes run
    /// at `splhardusb()`: the interrupt cannot land on the writer's own CPU while it holds the
    /// cell (the one deadlock of `ReadMostly`), and another CPU's handler only spins in `read`
    /// for the replacement's few stores (a wait, never a sleep or a lock). The reader holds
    /// the cell across `SoftHandle::schedule`, so the detach's replacement waits for a
    /// schedule in progress, and the handler is disestablished (and waited for) after it.
    pub soft: ReadMostly<Option<SoftHandle>>,
}

impl UsbdBus {
    /// A bus for a controller: its methods, its DMA tag (`dmatag`, `dmaflags`) and its USB
    /// revision; `None` when `malloc` has no memory (`M_NOWAIT`).
    pub fn alloc(
        ops: Box<dyn UsbBus>,
        dmatag: &'static dyn DmaTag,
        dma64: bool,
        usbrev: i32,
    ) -> Option<BusRef> {
        MArc::new(
            M_USB,
            M_NOWAIT,
            UsbdBus {
                ops,
                dmatag,
                dma64,
                usbrev,
                bpf: OnceStatic::new(),
                usbctl_unit: AtomicCell::new(),
                usbctl: ReadMostly::new(None),
                bdev_name: AtomicBytes::new(),
                st: Mutexed::new(
                    IPL_SOFTUSB,
                    BusState {
                        root_hub: None,
                        devices: [const { None }; USB_MAX_DEVICES],
                        flags: 0,
                    },
                ),
                use_polling: AtomicCell::new(),
                dying: AtomicCell::new(),
                stats: [const { AtomicCell::new() }; 4],
                intr_context: AtomicCell::new(),
                no_intrs: AtomicCell::new(),
                soft: ReadMostly::new(None),
            },
        )
    }

    /// `bus->methods`.
    pub fn ops(&self) -> &dyn UsbBus {
        &*self.ops
    }

    /// `bus->dmatag`.
    pub fn dmatag(&self) -> &'static dyn DmaTag {
        self.dmatag
    }

    /// `bus->stats`.
    pub fn stats(&self) -> UsbDeviceStats {
        UsbDeviceStats {
            uds_requests: core::array::from_fn(|i| self.stats[i].get()),
        }
    }

    /// `++bus->stats.uds_requests[t]` (`t` a `UE_*` transfer type).
    pub fn count_request(&self, t: usize) {
        if let Some(c) = self.stats.get(t) {
            c.set(c.get().wrapping_add(1));
        }
    }

    /// `bus->devices[addr]`, counted.
    pub fn device(&self, addr: usize) -> Option<DeviceRef> {
        self.st.lock().devices.get(addr).and_then(Clone::clone)
    }
}

/// `usbd_device`'s `serial`, `vendor` and `product` (NULL: `None`).
#[derive(Default)]
pub struct DeviceStrings {
    /// `serial`: serial number.
    pub serial: Option<MArray<u8>>,
    /// `vendor`: vendor string.
    pub vendor: Option<MArray<u8>>,
    /// `product`: product string.
    pub product: Option<MArray<u8>>,
}

/// `USBD_NOLANG`.
pub const USBD_NOLANG: i32 = -1;

/// `struct usbd_device`: a device on a bus.
pub struct UsbdDevice {
    /// `bus`: our controller.
    bus: BusRef,
    /// `default_pipe`: pipe 0 (closed by `usb_free_device`, which breaks the cycle).
    pub default_pipe: ReadMostly<Option<PipeRef>>,
    /// `dying`: hardware removed.
    pub dying: AtomicCell<u8>,
    /// `ref_cnt`: # of procs using device.
    pub ref_cnt: AtomicCell<u8>,
    /// `address`: device address.
    pub address: AtomicCell<u8>,
    /// `config`: current configuration #.
    pub config: AtomicCell<u8>,
    /// `depth`: distance from root hub.
    pub depth: AtomicCell<u8>,
    /// `speed`: low/full/high speed.
    pub speed: AtomicCell<u8>,
    /// `self_powered`: flag for self powered.
    pub self_powered: AtomicCell<u8>,
    /// `power`: mA the device uses.
    pub power: AtomicCell<u16>,
    /// `langid`: language for strings (`USBD_NOLANG`); an `int`, as in C, so no language
    /// id a device reports is taken for `USBD_NOLANG`.
    pub langid: AtomicCell<i32>,
    /// `powersrc`: upstream hub port, or none.
    pub powersrc: ReadMostly<Option<PortRef>>,
    /// `myhub`: upstream hub.
    pub myhub: ReadMostly<Option<DeviceRef>>,
    /// `myhsport`: closest high speed port.
    pub myhsport: ReadMostly<Option<PortRef>>,
    /// `def_ep` and `def_ep_desc`: pipe 0's endpoint, its descriptor its own.
    def_ep: EndpointRef,
    /// `ddesc`: device descriptor.
    ddesc: AtomicBytes<DD_SIZE>,
    /// `cdesc` and `ifaces`: the current configuration, `None` unconfigured.
    cfg: ReadMostly<Option<ConfigRef>>,
    /// `quirks`: device quirks, always set.
    quirks: ReadMostly<&'static UsbdQuirks>,
    /// `hub`: only if this is a hub.
    pub hub: ReadMostly<Option<HubRef>>,
    /// `subdevs[0..ndevs]`: the drivers attached to the device.
    pub subdevs: Mutexed<Option<MArray<Option<DevRef>>>>,
    /// `ndevs`: # of subdevs.
    pub ndevs: AtomicCell<i32>,
    /// `serial`, `vendor`, `product`.
    pub strings: Mutexed<DeviceStrings>,
    /// The legacy edge's shadow of this device (`bsd`'s `dev/usb/usb_native.rs`), made the
    /// first time a driver of `bsd` is offered the device and dropped by
    /// [`usb_free_device`](crate::dev::usb::usb_subr::usb_free_device), where the C frees
    /// the device: the shadow holds the device, so the slot is emptied there to give it
    /// back. Scaffolding
    /// (docs/SCAFFOLDING.md) until the last class driver of `bsd` is the kernel's.
    pub legacy: ReadMostly<Option<AnyArc>>,
}

impl UsbdDevice {
    /// A device on `bus` whose pipe 0 is `def_ep`, nothing else known yet (`usbd_new_device`'s
    /// `malloc(M_ZERO)`); `None` when `malloc` has no memory.
    pub fn alloc(bus: &BusRef, def_ep: EndpointRef) -> Option<DeviceRef> {
        MArc::new(
            M_USB,
            M_NOWAIT,
            UsbdDevice {
                bus: bus.clone(),
                default_pipe: ReadMostly::new(None),
                dying: AtomicCell::new(),
                ref_cnt: AtomicCell::new(),
                address: AtomicCell::new(),
                config: AtomicCell::new(),
                depth: AtomicCell::new(),
                speed: AtomicCell::new(),
                self_powered: AtomicCell::new(),
                power: AtomicCell::new(),
                langid: AtomicCell::new(),
                powersrc: ReadMostly::new(None),
                myhub: ReadMostly::new(None),
                myhsport: ReadMostly::new(None),
                def_ep,
                ddesc: AtomicBytes::new(),
                cfg: ReadMostly::new(None),
                quirks: ReadMostly::new(&USBD_NO_QUIRK),
                hub: ReadMostly::new(None),
                subdevs: Mutexed::new(IPL_SOFTUSB, None),
                ndevs: AtomicCell::new(),
                strings: Mutexed::new(IPL_SOFTUSB, DeviceStrings::default()),
                legacy: ReadMostly::new(None),
            },
        )
    }

    /// `dev->bus`.
    pub fn bus(&self) -> &BusRef {
        &self.bus
    }

    /// `&dev->def_ep`.
    pub fn def_ep(&self) -> &EndpointRef {
        &self.def_ep
    }

    /// `dev->default_pipe`, counted.
    pub fn default_pipe(&self) -> Option<PipeRef> {
        self.default_pipe.read().clone()
    }

    /// `dev->ddesc`: a copy of the device descriptor.
    pub fn ddesc(&self) -> UsbDeviceDescriptor {
        wire_from(&self.ddesc.get())
    }

    /// `dev->ddesc = *dd`.
    pub fn set_ddesc(&self, dd: &UsbDeviceDescriptor) {
        self.ddesc.set(wire_bytes(dd));
    }

    /// The current configuration (`cdesc` and `ifaces`), counted; `None` unconfigured.
    pub fn cfg(&self) -> Option<ConfigRef> {
        self.cfg.read().clone()
    }

    /// The configuration replaced by `cfg` (`usbd_set_config_index`, `usb_free_device`); the
    /// old one back, for the caller to drop outside the slot.
    pub fn set_cfg(&self, cfg: Option<ConfigRef>) -> Option<ConfigRef> {
        self.cfg.replace(cfg)
    }

    /// `dev->quirks`.
    pub fn quirks(&self) -> &'static UsbdQuirks {
        *self.quirks.read()
    }

    /// `dev->quirks = q`.
    pub fn set_quirks(&self, q: &'static UsbdQuirks) {
        self.quirks.replace(q);
    }

    /// `&dev->ifaces[ifaceno]`, counted; `None` unconfigured or past `bNumInterfaces`.
    pub fn iface(&self, ifaceno: usize) -> Option<IfaceRef> {
        self.cfg.read().as_ref()?.ifaces().get(ifaceno).cloned()
    }
}

/// The current configuration of a device: `usbd_device.cdesc` (its `wTotalLength` bytes) and
/// `ifaces` (`bNumInterfaces` of them), made and replaced whole.
pub struct UsbdConfig {
    /// `cdesc`'s bytes, atomic: `usbd_parse_idesc` corrects a high speed endpoint's packet
    /// size in place.
    cdesc: MArray<AtomicU8>,
    /// `ifaces` (`None` for a configuration of no interface).
    ifaces: Option<MArray<IfaceRef>>,
}

impl UsbdConfig {
    /// The bytes of a configuration descriptor (`M_USB`), for the parse that makes its
    /// interfaces; `None` when `malloc` has no memory.
    pub fn bytes_alloc(cdesc: &[u8]) -> Option<MArray<AtomicU8>> {
        MArray::new(M_USB, M_NOWAIT, cdesc.len(), |i| AtomicU8::new(cdesc[i]))
    }

    /// A configuration of the bytes made by [`UsbdConfig::bytes_alloc`] and its interfaces.
    pub fn alloc(cdesc: MArray<AtomicU8>, ifaces: Option<MArray<IfaceRef>>) -> Option<ConfigRef> {
        MArc::new(M_USB, M_NOWAIT, UsbdConfig { cdesc, ifaces })
    }

    /// The descriptor's length (its `wTotalLength`, as fetched).
    pub fn len(&self) -> usize {
        self.cdesc.len()
    }

    /// Whether the descriptor holds no byte (never, past `usbd_set_config_index`).
    pub fn is_empty(&self) -> bool {
        self.cdesc.is_empty()
    }

    /// `ifaces[0..bNumInterfaces]`.
    pub fn ifaces(&self) -> &[IfaceRef] {
        self.ifaces.as_deref().unwrap_or(&[])
    }

    /// The descriptor's bytes.
    pub fn bytes(&self) -> &[AtomicU8] {
        &self.cdesc
    }
}

/// `dst.len()` bytes of `cdesc` from `off` (fewer at its end); how many.
pub fn cdesc_copy(cdesc: &[AtomicU8], off: usize, dst: &mut [u8]) -> usize {
    let src = cdesc.get(off..).unwrap_or(&[]);
    let n = src.len().min(dst.len());
    for (d, s) in dst.iter_mut().zip(&src[..n]) {
        *d = s.load(Ordering::Relaxed);
    }
    n
}

/// The `T` at byte `off` of `cdesc`, `None` when it does not fit.
pub fn cdesc_at<T: AbiPod>(cdesc: &[AtomicU8], off: usize) -> Option<T> {
    let want = size_of::<T>();
    if want > READ_MAX {
        kpanic(format_args!("usb: a descriptor read of {want} bytes"));
    }
    let mut buf = [0u8; READ_MAX];
    let n = cdesc_copy(cdesc, off, &mut buf[..want]);
    hal::mem::pod::at::<T>(&buf[..n], 0)
}

/// `v` written at byte `off` of `cdesc`; `false` when it does not fit.
pub fn cdesc_put<T: AbiPod>(cdesc: &[AtomicU8], off: usize, v: &T) -> bool {
    let want = size_of::<T>();
    let mut buf = [0u8; READ_MAX];
    let Some(dst) = cdesc.get(off..off.saturating_add(want)) else {
        return false;
    };
    if want > READ_MAX || !hal::mem::pod::put(&mut buf[..want], 0, v) {
        return false;
    }
    for (d, s) in dst.iter().zip(&buf[..want]) {
        d.store(*s, Ordering::Relaxed);
    }
    true
}

/// An interface's alternate setting: `idesc`, `altindex` and `endpoints[0..nendpt]`.
pub struct IfaceAlt {
    /// `idesc`, a copy.
    pub idesc: UsbInterfaceDescriptor,
    /// Where `idesc` lies in the configuration descriptor.
    pub idesc_off: usize,
    /// `altindex`.
    pub altindex: i32,
    /// `endpoints[0..nendpt]` (`None` for none: `malloc` makes no block of 0 bytes).
    pub endpoints: Option<MArray<EndpointRef>>,
}

impl IfaceAlt {
    /// `endpoints[0..nendpt]`.
    pub fn endpoints(&self) -> &[EndpointRef] {
        self.endpoints.as_deref().unwrap_or(&[])
    }
}

/// `struct usbd_interface`: an interface of the current configuration.
pub struct UsbdInterface {
    /// `device` (the cycle device, configuration, interface is broken when the configuration
    /// goes).
    device: DeviceRef,
    /// `index`.
    pub index: i32,
    /// `idesc`, `altindex`, `endpoints`, `nendpt`: the alternate setting, swapped whole.
    alt: ReadMostly<Option<AltRef>>,
    /// `priv`: the driver's data.
    pub priv_: ReadMostly<Option<AnyArc>>,
    /// `pipes`: how many pipes are open on the interface.
    pub npipes: AtomicCell<u32>,
    /// `claimed`.
    pub claimed: AtomicCell<u8>,
}

impl UsbdInterface {
    /// Interface `index` of `device`, no setting yet (`usbd_fill_iface_data` gives it one);
    /// `None` when `malloc` has no memory.
    pub fn alloc(device: &DeviceRef, index: i32) -> Option<IfaceRef> {
        MArc::new(
            M_USB,
            M_NOWAIT,
            UsbdInterface {
                device: device.clone(),
                index,
                alt: ReadMostly::new(None),
                priv_: ReadMostly::new(None),
                npipes: AtomicCell::new(),
                claimed: AtomicCell::new(),
            },
        )
    }

    /// `iface->device`.
    pub fn device(&self) -> &DeviceRef {
        &self.device
    }

    /// The current alternate setting, counted; `None` before the first fill.
    pub fn alt(&self) -> Option<AltRef> {
        self.alt.read().clone()
    }

    /// The setting replaced by `alt`; the old one back, for the caller to drop.
    pub fn set_alt(&self, alt: AltRef) -> Option<AltRef> {
        self.alt.replace(Some(alt))
    }

    /// `*iface->idesc`, a copy; `None` before the first fill.
    pub fn idesc(&self) -> Option<UsbInterfaceDescriptor> {
        self.alt.read().as_ref().map(|a| a.idesc)
    }

    /// `iface->altindex`.
    pub fn altindex(&self) -> i32 {
        self.alt.read().as_ref().map_or(0, |a| a.altindex)
    }

    /// `iface->nendpt`.
    pub fn nendpt(&self) -> usize {
        self.alt.read().as_ref().map_or(0, |a| a.endpoints().len())
    }

    /// `&iface->endpoints[i]`, counted.
    pub fn endpoint(&self, i: usize) -> Option<EndpointRef> {
        self.alt.read().as_ref()?.endpoints().get(i).cloned()
    }
}

/// `usbd_pipe`'s members the queue's lock keeps (`splusb()` in C).
pub struct PipeQ {
    /// `running`.
    pub running: bool,
    /// `aborting`.
    pub aborting: bool,
    /// `repeat`.
    pub repeat: bool,
    /// `intrxfer`: used for repeating requests.
    pub intrxfer: Option<XferRef>,
}

/// `struct usbd_pipe`: an open pipe.
pub struct UsbdPipe {
    /// `iface`: `None` for a device's default pipe.
    iface: Option<IfaceRef>,
    /// `device`.
    device: DeviceRef,
    /// `endpoint`.
    endpoint: EndpointRef,
    /// `interval`.
    pub interval: i32,
    /// `methods`: the controller's, set by `usbd_setup_pipe` from `open_pipe`.
    ops: OnceStatic<Box<dyn UsbPipe>>,
    /// `running`, `aborting`, `repeat`, `intrxfer`; the lock `queue` is bound to.
    pub q: Mutexed<PipeQ>,
    /// `queue`: the transfers queued on the pipe, each counted by the queue (a reference
    /// parked by `usb_insert_transfer`, adopted back by its removal).
    pub queue: PinList<XferQueue>,
}

impl UsbdPipe {
    /// A pipe on `ep` of `device` (and `iface`), with no methods yet; `None` when `malloc`
    /// has no memory.
    pub fn alloc(
        device: &DeviceRef,
        iface: Option<&IfaceRef>,
        ep: &EndpointRef,
        interval: i32,
    ) -> Option<PipeRef> {
        MArc::new(
            M_USB,
            M_NOWAIT,
            UsbdPipe {
                iface: iface.cloned(),
                device: device.clone(),
                endpoint: ep.clone(),
                interval,
                ops: OnceStatic::new(),
                q: Mutexed::new(
                    IPL_SOFTUSB,
                    PipeQ {
                        running: false,
                        aborting: false,
                        repeat: false,
                        intrxfer: None,
                    },
                ),
                queue: PinList::new(),
            },
        )
    }

    /// `pipe->iface`.
    pub fn iface(&self) -> Option<&IfaceRef> {
        self.iface.as_ref()
    }

    /// `pipe->device`.
    pub fn device(&self) -> &DeviceRef {
        &self.device
    }

    /// `pipe->endpoint`.
    pub fn endpoint(&self) -> &EndpointRef {
        &self.endpoint
    }

    /// `pipe->methods`; `panic(9)` before the controller's `open_pipe` gave them.
    pub fn ops(&self) -> &dyn UsbPipe {
        match self.ops.get() {
            Some(m) => &**m,
            None => kpanic(format_args!("usbd_pipe without methods")),
        }
    }

    /// `pipe->methods = m`, once (`usbd_setup_pipe`).
    pub fn set_ops(&self, m: Box<dyn UsbPipe>) {
        if self.ops.set(m).is_err() {
            kpanic(format_args!("usbd_pipe: methods set twice"));
        }
    }

    /// The queue's lock (`splusb()`).
    pub fn lock(&self) -> MutexedGuard<'_, PipeQ> {
        self.q.lock()
    }

    /// `pipe->repeat`.
    pub fn repeat(&self) -> bool {
        self.q.lock().repeat
    }

    /// `pipe->running`.
    pub fn running(&self) -> bool {
        self.q.lock().running
    }

    /// `pipe->aborting`.
    pub fn aborting(&self) -> bool {
        self.q.lock().aborting
    }
}

/// `usbd_xfer`'s members that hold handles, under one lock at `IPL_SOFTUSB`.
#[derive(Default)]
pub struct XferOwned {
    /// `pipe`.
    pub pipe: Option<PipeRef>,
    /// `priv`: the caller's argument to the callback.
    pub priv_: Option<AnyArc>,
    /// `callback`.
    pub callback: Option<UsbdCallback>,
    /// `dmabuf`: the transfer's DMA buffer (`URQ_AUTO_DMABUF` or `URQ_DEV_DMABUF`).
    pub dmabuf: Option<UsbDma>,
    /// `frlengths[0..nframes]`: an isochronous transfer's frame lengths, the controller's
    /// actual ones after the completion.
    pub frlengths: Option<MArray<u16>>,
}

/// `usbd_xfer.status`, a relaxed atomic word.
pub struct StatusCell(AtomicCell<i32>);

impl StatusCell {
    /// `USBD_NORMAL_COMPLETION`.
    pub const fn new() -> Self {
        Self(AtomicCell::new())
    }

    /// The status.
    pub fn get(&self) -> UsbdStatus {
        UsbdStatus::from_i32(self.0.get())
    }

    /// Stores `s`.
    pub fn set(&self, s: UsbdStatus) {
        self.0.set(s as i32);
    }
}

impl Default for StatusCell {
    fn default() -> Self {
        Self::new()
    }
}

/// `XFER_FREE`.
pub const XFER_FREE: u32 = 0x4255_5359;
/// `XFER_ONQU`.
pub const XFER_ONQU: u32 = 0x4f4e_5155;
/// `URQ_REQUEST`.
pub const URQ_REQUEST: u32 = 0x01;
/// `URQ_AUTO_DMABUF`.
pub const URQ_AUTO_DMABUF: u32 = 0x10;
/// `URQ_DEV_DMABUF`.
pub const URQ_DEV_DMABUF: u32 = 0x20;

/// `struct usbd_xfer`: a transfer, an item of its controller's pool ([`XferRef`]).
pub struct UsbdXfer {
    /// The item's home: the queue's handle back from a reference ([`PoolArc::from_ref`]).
    home: PoolHome<UsbdXfer>,
    /// `length`.
    pub length: AtomicCell<u32>,
    /// `actlen`.
    pub actlen: AtomicCell<u32>,
    /// `flags`: `USBD_*` request flags.
    pub flags: AtomicCell<u16>,
    /// `timeout`, in ms.
    pub timeout: AtomicCell<u32>,
    /// `status`.
    pub status: StatusCell,
    /// `done` (`volatile char`): set by `usb_transfer_complete` under [`UsbdXfer::owned`],
    /// which the synchronous waiter sleeps on.
    done: AtomicBool,
    /// `busy_free`: `XFER_FREE` or `XFER_ONQU`.
    pub busy_free: AtomicCell<u32>,
    /// `request`: for control pipes.
    request: AtomicBytes<REQ_SIZE>,
    /// `nframes`: for isoc.
    pub nframes: AtomicCell<u32>,
    /// `rqflags`: `URQ_*`.
    pub rqflags: AtomicCell<u32>,
    /// `device`: set once, by `usbd_alloc_xfer`.
    device: OnceStatic<DeviceRef>,
    /// `pipe`, `priv`, `callback`, `dmabuf`, `frlengths`.
    pub owned: Mutexed<XferOwned>,
    /// `next`: on `usbd_pipe.queue`.
    entry: PinEntry<UsbdXfer>,
    /// `abort_task`.
    pub abort_task: UsbTask,
    /// `timeout_handle`.
    pub timeout_handle: Timeout,
}

hal::pool_home!(UsbdXfer, home);

hal::pin_adapter!(
    /// `SIMPLEQ_ENTRY(usbd_xfer) next`: `usbd_pipe.queue`.
    pub XferQueue: UsbdXfer, entry
);

impl UsbdXfer {
    /// A fresh transfer (`pool_get(.., PR_ZERO)`): what a controller's `allocx` places in its
    /// pool's item ([`usbd_xfer_pool_get`]).
    pub fn new() -> Self {
        Self {
            home: PoolHome::new(),
            length: AtomicCell::new(),
            actlen: AtomicCell::new(),
            flags: AtomicCell::new(),
            timeout: AtomicCell::new(),
            status: StatusCell::new(),
            done: AtomicBool::new(false),
            busy_free: AtomicCell::new(),
            request: AtomicBytes::new(),
            nframes: AtomicCell::new(),
            rqflags: AtomicCell::new(),
            device: OnceStatic::new(),
            owned: Mutexed::new(IPL_SOFTUSB, XferOwned::default()),
            entry: PinEntry::new(),
            abort_task: UsbTask::new(),
            timeout_handle: Timeout::unset(),
        }
    }

    /// `xfer->device`; `panic(9)` on a transfer `usbd_alloc_xfer` did not hand out.
    pub fn device(&self) -> &DeviceRef {
        match self.device.get() {
            Some(d) => d,
            None => kpanic(format_args!("usbd_xfer without a device")),
        }
    }

    /// `xfer->device = dev`, once (`usbd_alloc_xfer`).
    pub(crate) fn set_device(&self, dev: &DeviceRef) {
        if self.device.set(dev.clone()).is_err() {
            kpanic(format_args!("usbd_xfer: handed out twice"));
        }
    }

    /// `xfer->pipe`, counted; `None` before `usbd_setup_xfer`.
    pub fn pipe(&self) -> Option<PipeRef> {
        self.owned.lock().pipe.clone()
    }

    /// `xfer->done`.
    pub fn done(&self) -> bool {
        self.done.load(Ordering::Acquire)
    }

    /// `xfer->done = v`.
    pub(crate) fn set_done(&self, v: bool) {
        self.done.store(v, Ordering::Release);
    }

    /// `xfer->request`.
    pub fn request(&self) -> UsbDeviceRequest {
        wire_from(&self.request.get())
    }

    /// `xfer->request = *req`.
    pub fn set_request(&self, req: &UsbDeviceRequest) {
        self.request.set(wire_bytes(req));
    }

    /// The transfer's wait channel (`tsleep_nsec(xfer, ..)`).
    pub fn chan(&self) -> *const UsbdXfer {
        self
    }
}

impl Default for UsbdXfer {
    fn default() -> Self {
        Self::new()
    }
}

/// `USBTAP_DIR_OUT`.
pub const USBTAP_DIR_OUT: u8 = 0;
/// `USBTAP_DIR_IN`.
pub const USBTAP_DIR_IN: u8 = 1;
/// `UHUB_UNK_CONFIGURATION`.
pub const UHUB_UNK_CONFIGURATION: i32 = -1;
/// `UHUB_UNK_INTERFACE`.
pub const UHUB_UNK_INTERFACE: i32 = -1;

/// `struct usbd_bus_methods`: what the core asks of a host controller for its bus. Made by the
/// controller as a `Box<dyn UsbBus>` and owned by the bus ([`UsbdBus::alloc`]).
pub trait UsbBus: Send + Sync + 'static {
    /// `open_pipe`: the controller's methods and state for `pipe`, a new pipe on
    /// `pipe.endpoint()` of `pipe.device()` (`usbd_setup_pipe`); the error is the C's status.
    fn open_pipe(&self, pipe: &PipeRef) -> Result<Box<dyn UsbPipe>, UsbdStatus>;

    /// `dev_setaddr`: gives `dev` the address `addr`, 0 on success (the C's `int`). Every
    /// controller's table fills it (uhci with `usbd_set_address`, ehci and ohci with their own
    /// that reopen pipe 0 after the request, xhci with its address command, dwc2), so it is
    /// required: the C's `NULL` would mean "send nothing" (`usb_subr.c`'s "if the HC didn't do
    /// it already"), which no table uses.
    fn dev_setaddr(&self, dev: &DeviceRef, addr: i32) -> i32;

    /// `soft_intr`: the bus's soft interrupt work (completions), also run by
    /// `usbd_set_polling`.
    fn soft_intr(&self);

    /// `do_poll`: polls the controller for completions (`usbd_dopoll`).
    fn do_poll(&self);

    /// `allocx`: a transfer of the controller's pool ([`usbd_xfer_pool_get`]), `None` when it
    /// has none.
    fn allocx(&self) -> Option<XferRef>;

    /// `freex`: gives a transfer back to the controller (its handle; the item goes back to its
    /// pool with the last one).
    fn freex(&self, x: XferRef);
}

/// `struct usbd_pipe_methods`: what the core asks of a host controller for one pipe. Made by
/// [`UsbBus::open_pipe`] and owned by the pipe; one implementation per kind of pipe of the
/// controller (root control, root interrupt, control, bulk, interrupt, isochronous), as the
/// C's static tables, holding the controller's per-pipe state and a counted handle of the
/// controller.
///
/// The core holds none of its locks across a call of these methods, and calls
/// [`UsbPipe::done`] on every completion of a transfer, its own included (a polled
/// synchronous transfer that times out, `usbd_transfer`), as the C does: there the controller
/// must forget what it keeps of that transfer in flight, which xhci's `xhci_noop` does not
/// (U120, `docs/OPENBSD_BUGS.md` row 109, fixed in xhci.rs, whose `done` forgets it).
///
/// `Any`, so the controller that made a pipe finds its own state again from the core's pipe
/// (`p.ops()` upcast and downcast, `docs/IDIOMS.md` row 283), where the C casts
/// `struct usbd_pipe *` to its own `struct xhci_pipe *`.
pub trait UsbPipe: core::any::Any + Send + Sync + 'static {
    /// `transfer`: queues `x` and starts the pipe's head when the pipe was idle
    /// (`usb_insert_transfer`, then `start(SIMPLEQ_FIRST(&pipe->queue))`, what every
    /// controller's non-isochronous `transfer` does); an isochronous pipe overrides it.
    fn transfer(&self, p: &PipeRef, x: &XferRef) -> UsbdStatus {
        let err = usb_insert_transfer(x);
        if err != USBD_NORMAL_COMPLETION {
            return err;
        }
        match usbd_pipe_first(p) {
            Some(first) => self.start(p, &first),
            None => kpanic(format_args!("usb: a pipe's queue empty after an insert")),
        }
    }

    /// `start`: starts `x`, the head of `p`'s queue; `USBD_IN_PROGRESS` when it runs.
    fn start(&self, p: &PipeRef, x: &XferRef) -> UsbdStatus;

    /// `abort`: aborts `x` and completes it (`usb_transfer_complete`, which takes it off the
    /// queue).
    fn abort(&self, p: &PipeRef, x: &XferRef);

    /// `close`: the controller's teardown of the pipe.
    fn close(&self, p: &PipeRef);

    /// `cleartoggle`: resets the controller's data toggle (NULL in some tables: nothing).
    fn cleartoggle(&self, _p: &PipeRef) {}

    /// `done`: the controller's work after a completion (`usb_transfer_complete`).
    fn done(&self, p: &PipeRef, x: &XferRef);
}

/// A controller's `allocx`: a fresh transfer of its pool (`pool_get(pool, PR_NOWAIT |
/// PR_ZERO)`); the pool is made by `TypedPool::init_recorded`, so the queue can count the
/// transfers it holds.
pub fn usbd_xfer_pool_get(pool: &'static TypedPool<UsbdXfer>) -> Option<XferRef> {
    pool.get_homed(PR_NOWAIT, UsbdXfer::new)
}

/// `usbd_xfer_isread`: whether the transfer moves data from the device.
pub fn usbd_xfer_isread(xfer: &UsbdXfer) -> bool {
    if xfer.rqflags.get() & URQ_REQUEST != 0 {
        return xfer.request().bmRequestType & UT_READ != 0;
    }
    xfer.pipe()
        .is_some_and(|p| p.endpoint().edesc().bEndpointAddress & UE_DIR_IN != 0)
}
/* </CODE> */
