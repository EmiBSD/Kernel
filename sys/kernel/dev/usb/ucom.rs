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
 * Copyright (c) 1998, 2000 The NetBSD Foundation, Inc.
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
//! ucom(4): the tty layer for USB serial ports. A USB serial driver (`uftdi(4)`, ...)
//! attaches a `ucom` child with its endpoints and its methods; `ucom` makes the tty
//! (`/dev/ttyU*`, `/dev/cuaU*`), opens the bulk pipes at the first open and moves the bytes
//! between the tty's queues and the transfers.
//!
//! Upstream: sys/dev/usb/ucom.c @ 3ce1f3f79392
//! LZ: sys/dev/usb/ucom.rs@e8249449d905
//!
//! This code is very heavily based on the 16550 driver, `com.c`. The minor number is the unit
//! (`UCOMUNIT`, 7 bits) and the call-out bit (`UCOMCUA`, `0x80`). The first open of a unit
//! opens the bulk-in and bulk-out pipes, allocates the transfers, calls the driver's
//! `ucom_open` and starts the read transfer; `ucomreadcb` feeds the bytes to the line
//! discipline's `l_rint` and starts the next read, `ucomstart` writes the contiguous run of
//! the output queue as one transfer and `ucomwritecb` flushes what was written from the queue
//! and calls `l_start`. `sc_lock` serialises opens and closes; `sc_refcnt` lets `ucom_detach`
//! wait for the entry points that are running.
//!
//! ## Deviations
//! - `UCOM_DEBUG` is not in GENERIC: the `DPRINTF`s are absent, and so are the `DIAGNOSTIC`
//!   lines of `ucomstart` and `ucomstartread` (a port with no transfer sends or reads
//!   nothing). `ucom_hwiflow` is the C's (`#if 0`) body-less function and `ucomstop` the C's
//!   (`#if 0`) stub returning 0.
//! - `ucomparam` works on a copy of the requested termios (`SOFTCAR` forces `CLOCAL` and
//!   clears `HUPCL` in the copy); the C changes the caller's (LZ's slip, kept until the
//!   tty's side is decided). Userland sees it: `ttioctl` copies the caller's `c_cflag` into
//!   the tty after `t_param` (`kern/tty.c:885-897`, `sys/kernel/tty/mod.rs:2506-2513`), so on
//!   a port with `TIOCFLAG_SOFTCAR` a `tcsetattr` without `CLOCAL` leaves `CLOCAL` off and
//!   `HUPCL` on here, where the C keeps `CLOCAL` and clears `HUPCL`: with no carrier the
//!   tty is no longer `TS_ISOPEN`, and the last close drops DTR and RTS and waits a second
//!   (`ucom_shutdown`), where the C's stays open and closes without the hang-up.
//! - `ucomread`, `ucomwrite`, `ucomclose` and `ucomioctl` answer `EIO` for a unit that is not
//!   attached, as the C's `sc == NULL` test (`ucomread` and `ucomwrite` dereference
//!   `cd_devs[unit]` in the C, LZ's `EIO`, kept: F2); a softc whose attach did not finish
//!   counts as dying.
//! - The HID-based ports (`sc_uhidev`: the pipes and transfers of a uhidev(4), for uslhcom(4)
//!   and ucycom(4), `ucom.c:398-411`) are gone (U169): no such driver is in the tree. A port
//!   with no bulk-in endpoint (`bulkin` -1) opens no pipe and moves no byte, where the C took
//!   the HID device's; with it go the C's `fail_3`/`fail_4`, which freed uhidev's transfers
//!   on that branch.
//! - Fixed (C and LZ; the user's answer of 2026-11-29 for pluart's same slip, F1):
//!   `ucom_do_open` stores `tp->t_dev = dev` (`ucom.c:444`) before its refusals, so an open
//!   that fails (`TS_XCLUDE` without the superuser, `cuaU0` while open, a non-blocking
//!   `ttyU0` while the cua is in use, an interrupted wait for the carrier, a line discipline
//!   that refuses) leaves an open tty renamed after the device it asked for (`kern.ttys`,
//!   `pstat -t`). Here `t_dev` is stored in the first open's block and again right before
//!   `l_open`, as pluart(4)'s (the register's row 211).
//! - Fixed (C and LZ): `ucomwritecb` clears the stall of the bulk-in pipe when a write fails
//!   (`ucom.c:1093`); here the bulk-out pipe's, the endpoint that stalled (row 212).
//! - Fixed (C and LZ): `ucomwritecb`'s `cc -= sc_opkthdrlen` (`ucom.c:1105`) wraps when a
//!   completion moved less than the packet's header, and the flush then empties the output
//!   queue. On the bulk pipes a short write completes as `USBD_SHORT_XFER`, an error, so
//!   only the HID branch, which tests no status, reached it; here it stops at 0 (row 213).
//! - Fixed (C): `ucom_do_open`'s `goto fail_2` when the input buffer cannot be allocated
//!   leaves `sc_ixfer` allocated (`ucom.c:394`); here every failure of the first open gives
//!   back what it made (row 214).
//! - Fixed (C): `ucom_do_open` reads `t.c_iflag` and `t.c_cc` of a `struct termios` on its
//!   stack that nothing set (`ucom.c:349`, `:453-467`), through uftdi's `ucom_param`
//!   (`uftdi.c:1097-1103`): the termios is zeroed first (row 215, with uftdi's own site).
//! - `hw.ucomnames` ([`sysctl_ucominit`]) is built at each call, in an allocation of
//!   `(units + 1) * 64` bytes as the C's; the C rebuilds it at every call too
//!   (`ucom_change` is set and never cleared), and the `NULL` its `RW_INTR` lock answers to
//!   an interrupted reader (`ucom.c:1261`, which `sysctl_rdstring` dereferences) cannot occur:
//!   there is no lock to interrupt (row 216). LZ's fixed 1,024-byte buffer, which dropped
//!   the names past about 46 ports, is gone (U168).
//!
//! ## Redesign
//! - N8.8b: [`UcomDev`] is its row of the device switch, its entries the functions
//!   below, `d_stop` and `d_tty` with them.
//! - N7.10e: ucom(4) is the kernel's, generic over the process glue (`UcomDriver<G>`);
//!   `bsd` keeps the driver's static, `ucom_cd` and the device switch's entry points over its
//!   glue until the switch moves (N8). LZ's softc was a `#[repr(C)]` struct with the base
//!   device first, raw pointers to its pipes, transfers, buffers and tty, the parent's
//!   methods as a table of function pointers and a `*mut c_void`, and `ucom_cd.cd_devs[]`
//!   read with no lock.
//! - The softc is counted ([`UcomSoftc`]): what the attach learns (the parent's device and
//!   interface, the endpoints, the sizes, the methods: `ucomvar`'s [`UcomMethods`], the
//!   parent's core behind a box) is set once; the tty is set once at attach and
//!   retired by the detach (`ttyfree`); the modem bits, flags and counts are atomics (the
//!   C's bare fields under the kernel lock); `sc_open` lives inside `sc_lock` ("ucomlk",
//!   `rw_enter_write` as `ucom_lock`). The pipes and transfers are one record under a lock at
//!   `IPL_SOFTUSB` (`splusb()`), cloned out and never held across a `usbd` call, a method, a
//!   line discipline call or a sleep. The last close and the detach take them out of the
//!   record before they close them, so the callbacks' "is this a bulk port" (the C's
//!   `sc_bulkin_pipe != NULL`, still set while the C's close aborts the pipe) is the port's
//!   kind, fixed at attach (`sc_bulkin_no != -1`), and a transfer that fails in that window
//!   stops as the C's does. The input and output buffers are owned arrays lent to
//!   one user at a time (`LoanSlot`): the read callback holds the input one across `l_rint`,
//!   whose echo re-enters `ucomstart`, which borrows the output one.
//! - The tty's driver is [`UcomTty`] (`t_oproc = ucomstart`, `t_param = ucomparam`), one for
//!   every port of the glue, which finds the port by `UCOMUNIT(tp->t_dev)` in [`UCOM_PORTS`]
//!   (the C's `ucom_cd.cd_devs[]`, a table under a lock at `IPL_TTY`): `ucomstart` runs from
//!   the USB soft interrupt (`l_start` in `ucomwritecb`), where the unit table's lock cannot
//!   be taken (U163). The device switch's entry points find it in the unit table.
//! - The transfers' argument is the softc's counted handle (the C's `(void *)sc`): a cycle the
//!   C's frees cut (`usbd_free_xfer` forgets the argument) at the last close and the detach.
//! - The output goes from the output queue into the output buffer through `ucom_write` (or a
//!   copy) and from there into the transfer's buffer (`usbd_xfer_copy_in`); the input from
//!   the transfer's buffer into the input buffer (`usbd_xfer_copy_out`): one copy more each
//!   way than the C's `USBD_NO_COPY`, which hands the controller the driver's own buffer.

use alloc::vec::Vec;
use core::marker::PhantomData;
use core::ptr;
use core::sync::atomic::{AtomicBool, AtomicI32, AtomicU8, Ordering};

use hal::cpu::intr::{IPL_TTY, splraise};
use hal::mem::malloc::{M_WAITOK, MArray};
use hal::mem::pool::AnyArc;
use hal::sync::mutex::Mutexed;
use hal::sync::once::OnceStatic;
use hal::sync::rwlock::Rwlocked;
use hal::sync::sleep::PCATCH;
use hal::sync::slot::LoanSlot;
use hal::user::{pod_from_bytes, pod_to_bytes};
use sysdefs::base::errno::Errno;
use sysdefs::base::types::{Dev, minor};
use sysdefs::dev::usb::usb::USBD_SHORT_XFER_OK;
use sysdefs::file::fcntl::{FNONBLOCK, FREAD, FWRITE, O_NONBLOCK};

use crate::base::prf::{Str, printf, snprintf};
use crate::dev::conf::{CharDevice, DevKind};
use crate::dev::device::{
    Aux, DV_TTY, DVF_ACTIVE, DevRef, Devclass, Driver, Ident, M_DEVBUF, Match, UNCONF, UnitTable,
};
use crate::dev::usb::ucomvar::{
    UCOM_SET_BREAK, UCOM_SET_DTR, UCOM_SET_RTS, UCOM_UNK_PORTNO, UCOMBUSCF_PORTNO, UMCR_DTR,
    UMCR_RTS, UMSR_CTS, UMSR_DCD, UMSR_DSR, UMSR_RI, UMSR_TERI, UcomAttachArgs, UcomMethods,
    Ucombus,
};
use crate::dev::usb::usb_subr::usbd_get_location;
use crate::dev::usb::usbdi::{
    IPL_SOFTUSB, USBD_CANCELLED, USBD_EXCLUSIVE_USE, USBD_IN_PROGRESS, USBD_INVAL, USBD_IOERROR,
    USBD_NO_COPY, USBD_NO_TIMEOUT, USBD_NORMAL_COMPLETION, UsbdStatus, splusb, usbd_alloc_buffer,
    usbd_alloc_xfer, usbd_clear_endpoint_stall_async, usbd_close_pipe, usbd_free_buffer,
    usbd_free_xfer, usbd_get_xfer_status, usbd_is_dying, usbd_open_pipe, usbd_setup_xfer,
    usbd_transfer, usbd_xfer_copy_in, usbd_xfer_copy_out,
};
use crate::dev::usb::usbdi_util::{usb_detach_wait, usb_detach_wakeup};
use crate::dev::usb::usbdivar::{DeviceRef, IfaceRef, M_USBDEV, PipeRef, XferRef};
use crate::file::event::Knote;
use crate::file::uio::{Uio, UioMove};
use crate::fs::spec::{chr_major_of, try_devsw};
use crate::fs::subr::vdevgone;
use crate::fs::vnode::VCHR;
use crate::proc::{ProcGlue, Thread, suser};
use crate::time::clock::sec_to_nsec;
use crate::tty::{
    TTCLOS, TTOPEN, Tty, TtyDriver, TtyRef, linesw, ttioctl, ttkqfilter_row, ttsetwater, ttwakeup,
    ttwakeupwr, ttychars, ttyclose, ttyflush, ttyfree, ttymalloc, ttysleep, ttytstamp,
};
use sysdefs::dev::termios::{
    CLOCAL, CRTSCTS, HUPCL, MDMBUF, TIOCCBRK, TIOCCDTR, TIOCFLAG_CLOCAL, TIOCFLAG_CRTSCTS,
    TIOCFLAG_MDMBUF, TIOCFLAG_SOFTCAR, TIOCGFLAGS, TIOCM_CD, TIOCM_CTS, TIOCM_DSR, TIOCM_DTR,
    TIOCM_RI, TIOCM_RTS, TIOCMBIC, TIOCMBIS, TIOCMGET, TIOCMSET, TIOCSBRK, TIOCSDTR, TIOCSFLAGS,
    TTYDEF_CFLAG, TTYDEF_IFLAG, TTYDEF_LFLAG, TTYDEF_OFLAG, TTYDEF_SPEED, Termios,
};
use sysdefs::dev::tty::{
    TS_BUSY, TS_CARR_ON, TS_FLUSH, TS_ISOPEN, TS_TIMEOUT, TS_TTSTOP, TS_WOPEN, TS_XCLUDE, TTIPRI,
};

/// `UCOMUNIT_MASK`.
pub const UCOMUNIT_MASK: u32 = 0x7f;
/// `UCOMCUA_MASK`.
pub const UCOMCUA_MASK: u32 = 0x80;

/// `UCOMUNIT(x)`.
pub const fn ucomunit(x: Dev) -> u32 {
    minor(x) & UCOMUNIT_MASK
}

/// `UCOMCUA(x)`.
pub const fn ucomcua(x: Dev) -> u32 {
    minor(x) & UCOMCUA_MASK
}

/// `ROUTEROOTPORT(_x)`.
pub const fn routerootport(x: u32) -> u32 {
    x & 0xff
}

/// `ROUTESTRING(_x)`.
pub const fn routestring(x: u32) -> u32 {
    (x >> 8) & 0xfffff
}

/// What `ucom_attach` learns from its parent (`sc_uparent` .. `sc_portno`), set once.
struct UcomCfg<G: ProcGlue> {
    /// `sc_dev.dv_xname`, for the lines the callbacks print.
    xname: [u8; 16],
    /// `sc_uparent`: USB device.
    udev: DeviceRef,
    /// `sc_iface`: data interface.
    iface: Option<IfaceRef>,
    /// `sc_bulkin_no`: bulk in endpoint address.
    bulkin_no: i32,
    /// `sc_bulkout_no`: bulk out endpoint address.
    bulkout_no: i32,
    /// `sc_ibufsize`: read buffer size.
    ibufsize: u32,
    /// `sc_ibufsizepad`: read buffer size padded.
    ibufsizepad: u32,
    /// `sc_obufsize`: write buffer size.
    obufsize: u32,
    /// `sc_opkthdrlen`: header length of output packet.
    opkthdrlen: u32,
    /// `sc_methods` with `sc_parent`.
    methods: alloc::boxed::Box<dyn UcomMethods<G>>,
    /// `sc_portno`.
    portno: i32,
}

/// The pipes and transfers of an open port, under `splusb()`.
#[derive(Default)]
struct UcomIo {
    /// `sc_bulkin_pipe`: bulk in pipe.
    ipipe: Option<PipeRef>,
    /// `sc_bulkout_pipe`: bulk out pipe.
    opipe: Option<PipeRef>,
    /// `sc_ixfer`: read request.
    ixfer: Option<XferRef>,
    /// `sc_oxfer`: write request.
    oxfer: Option<XferRef>,
}

/// ucom(4)'s row of the device switch, `cdev_tty_init(NUCOM,ucom)`.
pub struct UcomDev<G>(PhantomData<fn() -> G>);

impl<G> UcomDev<G> {
    /// The row (zero-sized), for the machine's table.
    pub const NEW: Self = Self(PhantomData);
}

/// `struct ucom_softc`.
pub struct UcomSoftc<G: ProcGlue> {
    /// What the attach learnt from the parent.
    cfg: OnceStatic<UcomCfg<G>>,
    /// `sc_tty`: our tty, made by the attach, retired by the detach.
    tty: OnceStatic<TtyRef<G>>,
    /// `sc_lock` (lock during open) with `sc_open`.
    lock: Rwlocked<bool>,
    /// `sc_lsr`.
    lsr: AtomicU8,
    /// `sc_msr`.
    msr: AtomicU8,
    /// `sc_mcr`.
    mcr: AtomicU8,
    /// `sc_tx_stopped`.
    tx_stopped: AtomicU8,
    /// `sc_swflags`.
    swflags: AtomicI32,
    /// `sc_cua`.
    cua: AtomicBool,
    /// `sc_error`: set (`EIO`) when the read callback found the device gone.
    error: AtomicBool,
    /// `sc_refcnt`.
    refcnt: AtomicI32,
    /// The pipes and transfers.
    io: Mutexed<UcomIo>,
    /// `sc_ibuf`: read buffer (`sc_ibufsizepad` bytes), while open.
    ibuf: LoanSlot<Option<MArray<u8>>>,
    /// `sc_obuf`: write buffer (`sc_obufsize + sc_opkthdrlen` bytes), while open.
    obuf: LoanSlot<Option<MArray<u8>>>,
}

impl<G: ProcGlue> UcomSoftc<G> {
    /// The softc before the attach (zeroed, in the C).
    fn new() -> Self {
        Self {
            cfg: OnceStatic::new(),
            tty: OnceStatic::new(),
            lock: Rwlocked::new("ucomlk", false),
            lsr: AtomicU8::new(0),
            msr: AtomicU8::new(0),
            mcr: AtomicU8::new(0),
            tx_stopped: AtomicU8::new(0),
            swflags: AtomicI32::new(0),
            cua: AtomicBool::new(false),
            error: AtomicBool::new(false),
            refcnt: AtomicI32::new(0),
            io: Mutexed::new(
                IPL_SOFTUSB,
                UcomIo {
                    ipipe: None,
                    opipe: None,
                    ixfer: None,
                    oxfer: None,
                },
            ),
            ibuf: LoanSlot::new(None),
            obuf: LoanSlot::new(None),
        }
    }

    /// `sc_tty`, once attached.
    pub fn tty(&self) -> Option<&TtyRef<G>> {
        self.tty.get()
    }

    /// `usbd_is_dying(sc->sc_uparent)`; a softc whose attach did not finish counts as
    /// dying.
    fn dying(&self) -> bool {
        self.cfg.get().is_none_or(|c| usbd_is_dying(&c.udev))
    }

    /// `sc_dev.dv_xname`, as the callbacks print it.
    fn xname(&self) -> &[u8] {
        self.cfg.get().map_or(&[], |c| xname_of(&c.xname))
    }

    /// `sc_bulkin_pipe != NULL`, read as what it means: the port moves its bytes on bulk
    /// pipes. The C's pipe stays set until `usbd_close_pipe` returns (`ucom.c:1219-1222`),
    /// so a transfer that fails while the last close or the detach aborts it still takes the
    /// bulk branch; here the pipes leave the record before they are closed, so the test is
    /// the port's kind, fixed at attach (`sc_bulkin_no`), not the handle.
    fn bulk(&self) -> bool {
        self.cfg.get().is_some_and(|c| c.bulkin_no != -1)
    }

    /// `&sc` as a wait channel (`ucom_shutdown`'s).
    fn chan(&self) -> *const () {
        ptr::from_ref(self).cast()
    }
}

/// `ucom_cd`, `ucom_ca`.
pub struct UcomDriver<G: ProcGlue>(PhantomData<fn() -> G>);

/// `ucom_cd.cd_devs`, as autoconf keeps them (the device switch's entry points).
pub static UCOM_UNITS: UnitTable = UnitTable::new();

impl<G: ProcGlue> Driver for UcomDriver<G> {
    const NAME: &'static [u8] = b"ucom";
    const CLASS: Devclass = DV_TTY;
    type Bus = Ucombus<G>;
    type Softc = UcomSoftc<G>;
    fn units() -> &'static UnitTable {
        &UCOM_UNITS
    }
    fn softc(_id: &Ident<'_>) -> UcomSoftc<G> {
        UcomSoftc::new()
    }
    fn probe(_parent: Option<&DevRef>, _m: &Match, _uca: &UcomAttachArgs<G>) -> i32 {
        ucom_match()
    }
    fn attach(_parent: Option<&DevRef>, dev: &DevRef, sc: &UcomSoftc<G>, uca: &UcomAttachArgs<G>) {
        ucom_attach(dev, sc, uca);
    }
    fn detach(dev: &DevRef, sc: &UcomSoftc<G>, flags: i32) -> Result<(), Errno> {
        ucom_detach(dev, sc, flags)
    }
}

/// `ucomstart` and `ucomparam`: the tty driver of every port of the glue `G`, which finds
/// the port by the tty's device number in [`UCOM_PORTS`].
pub struct UcomTty<G: ProcGlue>(PhantomData<fn() -> G>);

impl<G: ProcGlue> UcomTty<G> {
    /// The driver every port's tty is given (`t_oproc`, `t_param`).
    const THIS: Self = Self(PhantomData);
}

/// `ucom_cd.cd_devs[]` for the tty's driver: the attached ports by unit, under one lock at
/// `IPL_TTY`, as `ucomstart` (from the USB soft interrupt's `l_start`) finds its port
/// where the unit table's lock (`IPL_NONE`) cannot be taken. Never held across a call out.
static UCOM_PORTS: Mutexed<Option<MArray<Option<AnyArc>>>> = Mutexed::new(IPL_TTY, None);

/// The port of unit `unit` entered in [`UCOM_PORTS`], the table grown to hold it
/// (`config_make_softc`'s "expand the array", done again for the table at `IPL_TTY`).
fn ports_enter(unit: i32, sc: AnyArc) {
    let Ok(i) = usize::try_from(unit) else {
        return;
    };
    let mut sc = Some(sc);
    loop {
        let len = {
            let mut g = UCOM_PORTS.lock();
            match g.as_mut() {
                Some(t) if i < t.len() => {
                    t[i] = sc.take();
                    return;
                }
                Some(t) => t.len(),
                None => 0,
            }
        };
        // The bigger array is made outside the lock, then the slots move into it if the
        // table has not grown meanwhile.
        let want = (i + 1).next_power_of_two().max(4).max(len * 2);
        let Some(mut grown) = MArray::new(M_DEVBUF, M_WAITOK, want, |_| None) else {
            printf(format_args!("ucom: no memory for the port table\n"));
            return;
        };
        let old = {
            let mut g = UCOM_PORTS.lock();
            if g.as_ref().map_or(0, |t| t.len()) == len {
                if let Some(t) = g.as_mut() {
                    for (n, o) in grown.iter_mut().zip(t.iter_mut()) {
                        *n = o.take();
                    }
                }
                g.replace(grown)
            } else {
                Some(grown)
            }
        };
        drop(old);
    }
}

/// The port of unit `unit` taken out of [`UCOM_PORTS`] (its detach), dropped after the lock.
fn ports_leave(unit: i32) {
    let old = {
        let mut g = UCOM_PORTS.lock();
        g.as_mut()
            .and_then(|t| t.get_mut(usize::try_from(unit).ok()?))
            .and_then(Option::take)
    };
    drop(old);
}

/// `ucom_cd.cd_devs[unit]` for the tty's driver: the port's counted handle (the type erased:
/// the caller names it back), `None` outside the table or for an empty slot.
fn ucom_port(unit: u32) -> Option<AnyArc> {
    let g = UCOM_PORTS.lock();
    g.as_ref()?.get(unit as usize)?.clone()
}

/// The slots of [`UCOM_PORTS`] (`ucom_cd.cd_ndevs`).
fn ucom_nports() -> usize {
    UCOM_PORTS.lock().as_ref().map_or(0, |t| t.len())
}

/// `ucom_cd.cd_devs[UCOMUNIT(dev)]` for the device switch: the port's node, `None` for a
/// unit not attached.
fn ucom_lookup(dev: Dev) -> Option<DevRef> {
    UCOM_UNITS.get(i32::try_from(ucomunit(dev)).ok()?)
}

/// The port's softc behind its node, `None` for another glue's.
fn ucom_softc<G: ProcGlue>(dv: &DevRef) -> Option<&UcomSoftc<G>> {
    dv.softc().downcast_ref()
}

/// The reference the entry points hold (`sc_refcnt++`), given back with the detach's wakeup
/// when it is the last (`--sc_refcnt < 0`).
fn with_ref<G: ProcGlue, R>(dv: &DevRef, sc: &UcomSoftc<G>, f: impl FnOnce() -> R) -> R {
    sc.refcnt.fetch_add(1, Ordering::AcqRel);
    let r = f();
    if sc.refcnt.fetch_sub(1, Ordering::AcqRel) - 1 < 0 {
        usb_detach_wakeup(dv);
    }
    r
}

/// `ucom_lock(sc)`: `sc_lock` taken for writing (`rw_enter_write`, not interruptible), with
/// `sc_open` in it.
fn ucom_lock<G: ProcGlue>(sc: &UcomSoftc<G>) -> hal::sync::rwlock::WriteGuard<'_, bool> {
    sc.lock.write()
}

/// The `int` an ioctl's argument holds.
fn int_arg(data: &[u8]) -> Result<i32, Errno> {
    pod_from_bytes::<i32>(data).ok_or(Errno::EINVAL)
}

/// Returns an `int` through an ioctl's argument.
fn int_ret(data: &mut [u8], v: i32) -> Result<(), Errno> {
    if pod_to_bytes(&v, data) {
        Ok(())
    } else {
        Err(Errno::EINVAL)
    }
}

/// `ucom_match`: any port its parent offers.
pub fn ucom_match() -> i32 {
    1
}

/// `ucom_attach`: the port's tty made and the port entered for its driver; the line ends
/// with the port's location (`usb<bus>.<root port>.<route>.<interface>`).
pub fn ucom_attach<G: ProcGlue>(dev: &DevRef, sc: &UcomSoftc<G>, uca: &UcomAttachArgs<G>) {
    if let Some(info) = uca.info {
        printf(format_args!(", {info}"));
    }

    let Some(methods) = uca.take_methods() else {
        // A parent hands each child its own methods (`UcomAttachArgs::new`): a second attach
        // of the same arguments finds none and leaves the port dying.
        printf(format_args!(": no methods\n"));
        return;
    };
    let cfg = UcomCfg {
        xname: *dev.xname_bytes(),
        udev: uca.device.clone(),
        iface: uca.iface.clone(),
        bulkout_no: uca.bulkout,
        bulkin_no: uca.bulkin,
        ibufsize: uca.ibufsize,
        ibufsizepad: uca.ibufsizepad,
        obufsize: uca.obufsize,
        opkthdrlen: uca.opkthdrlen,
        methods,
        portno: uca.portno,
    };

    // "usb000.000.00000.000" is at most 20 bytes: it always fits the C's 32.
    if let Some(iface) = uca.iface.as_ref()
        && let Some((bus, route, ifaceno)) = usbd_get_location(&uca.device, iface)
    {
        printf(format_args!(
            ": usb{}.{}.{:05x}.{}",
            bus,
            routerootport(route),
            routestring(route),
            ifaceno
        ));
    }
    printf(format_args!("\n"));

    let tp = ttymalloc::<G>(1_000_000);
    // tp->t_oproc = ucomstart; tp->t_param = ucomparam.
    tp.set_driver(&UcomTty::<G>::THIS);
    let _ = sc.tty.set(tp);
    sc.cua.store(false, Ordering::Relaxed);
    let _ = sc.cfg.set(cfg);

    ports_enter(dev.unit(), dev.softc().clone());
}

/// The pipes and transfers of the port taken out of their record, to close and free with
/// no lock held.
fn ucom_take_io<G: ProcGlue>(sc: &UcomSoftc<G>) -> UcomIo {
    core::mem::take(&mut *sc.io.lock())
}

/// The pipes closed and the transfers (with their buffers) freed: `ucom_detach`'s and
/// `ucom_cleanup`'s common half.
fn ucom_close_io(io: UcomIo) {
    if let Some(p) = io.ipipe {
        usbd_close_pipe(p);
    }
    if let Some(p) = io.opipe {
        usbd_close_pipe(p);
    }
    if let Some(x) = io.ixfer {
        usbd_free_buffer(&x);
        usbd_free_xfer(x);
    }
    if let Some(x) = io.oxfer {
        usbd_free_buffer(&x);
        usbd_free_xfer(x);
    }
}

/// `ucom_detach`: the pipes closed, the entry points inside waited for, the vnodes of the
/// open instances gone, the tty closed and retired, the port out of the table.
pub fn ucom_detach<G: ProcGlue>(dev: &DevRef, sc: &UcomSoftc<G>, _flags: i32) -> Result<(), Errno> {
    let tp = sc.tty();

    ucom_close_io(ucom_take_io(sc));
    drop(sc.ibuf.replace(None));
    drop(sc.obuf.replace(None));

    {
        let _s = splusb();
        // `--sc_refcnt >= 0`: the old count was above 0.
        if sc.refcnt.fetch_sub(1, Ordering::AcqRel) > 0 {
            // Wake up anyone waiting
            if let Some(tp) = tp {
                tp.t_state_clr(TS_CARR_ON);
                tp.set_t_cflag(tp.t_cflag() & !(CLOCAL | MDMBUF));
                ttyflush(tp, FREAD | FWRITE);
            }
            usb_detach_wait(dev);
        }
    }

    // locate the major number (no device switch registered: only the host tests, as
    // uhid's)
    let maj = try_devsw::<G>().map_or(0, |sw| {
        chr_major_of::<G, UcomDev<G>>().unwrap_or_else(|| sw.nchrdev())
    });

    // Nuke the vnodes for any open instances.
    let mn = u32::try_from(dev.unit()).unwrap_or(0);
    vdevgone::<G>(maj, mn, mn, VCHR);
    vdevgone::<G>(maj, mn | UCOMCUA_MASK, mn | UCOMCUA_MASK, VCHR);

    // Detach and free the tty.
    if let Some(tp) = tp {
        let _ = linesw(tp).close(tp, FNONBLOCK, None);
        let s = splraise(IPL_TTY);
        tp.t_state_clr(TS_BUSY | TS_FLUSH);
        let _ = ttyclose(tp);
        drop(s);
        ttyfree(tp);
    }

    ports_leave(dev.unit());
    Ok(())
}

/// `ucom_shutdown`: hang up if necessary. Wait a bit, so the other side has time to notice
/// even if we immediately open the port again.
pub fn ucom_shutdown<G: ProcGlue>(sc: &UcomSoftc<G>) {
    let Some(tp) = sc.tty() else {
        return;
    };
    if tp.t_cflag() & HUPCL != 0 {
        ucom_dtr(sc, false);
        ucom_rts(sc, false);
        let _ = hal::sync::sleep::tsleep_nsec(sc.chan(), TTIPRI, TTCLOS, sec_to_nsec(1));
    }
}

/// `ucomopen`.
pub fn ucomopen<G: ProcGlue>(dev: Dev, flag: i32, mode: i32, p: &Thread<G>) -> Result<(), Errno> {
    let Some(dv) = ucom_lookup(dev) else {
        return Err(Errno::ENXIO);
    };
    let Some(sc) = ucom_softc::<G>(&dv) else {
        return Err(Errno::ENXIO);
    };

    sc.error.store(false, Ordering::Relaxed);

    if sc.dying() {
        return Err(Errno::EIO);
    }

    if dv.flags() & DVF_ACTIVE == 0 {
        return Err(Errno::ENXIO);
    }

    with_ref(&dv, sc, || ucom_do_open(sc, dv.softc(), dev, flag, mode, p))
}

/// The first open's pipes, transfers and buffers, in the record and the slots; on a failure
/// whatever was made is given back (the C's `fail_0` .. `fail_4`, by ownership).
fn ucom_open_pipes<G: ProcGlue>(sc: &UcomSoftc<G>, cfg: &UcomCfg<G>) -> Result<(), Errno> {
    if cfg.bulkin_no == -1 {
        // A HID-based port's pipes (U169: no such parent is in the tree).
        return Ok(());
    }
    let Some(iface) = cfg.iface.as_ref() else {
        return Err(Errno::EIO);
    };

    // Open the bulk pipes
    let Ok(ipipe) = usbd_open_pipe(iface, cfg.bulkin_no as u8, 0) else {
        return Err(Errno::EIO);
    };
    let Ok(opipe) = usbd_open_pipe(iface, cfg.bulkout_no as u8, USBD_EXCLUSIVE_USE) else {
        usbd_close_pipe(ipipe);
        return Err(Errno::EIO);
    };
    let mut io = UcomIo {
        ipipe: Some(ipipe),
        opipe: Some(opipe),
        ixfer: None,
        oxfer: None,
    };

    // Allocate a request and an input buffer and start reading.
    let made = (|| {
        let ixfer = usbd_alloc_xfer(&cfg.udev).ok_or(Errno::ENOMEM)?;
        let ixfer = io.ixfer.insert(ixfer);
        usbd_alloc_buffer(ixfer, cfg.ibufsizepad).map_err(|_| Errno::ENOMEM)?;
        let ibuf = MArray::new(M_USBDEV, M_WAITOK, cfg.ibufsizepad as usize, |_| 0u8)
            .ok_or(Errno::ENOMEM)?;

        let oxfer = usbd_alloc_xfer(&cfg.udev).ok_or(Errno::ENOMEM)?;
        let oxfer = io.oxfer.insert(oxfer);
        let olen = cfg.obufsize + cfg.opkthdrlen;
        usbd_alloc_buffer(oxfer, olen).map_err(|_| Errno::ENOMEM)?;
        let obuf = MArray::new(M_USBDEV, M_WAITOK, olen as usize, |_| 0u8).ok_or(Errno::ENOMEM)?;
        Ok((ibuf, obuf))
    })();
    match made {
        Ok((ibuf, obuf)) => {
            drop(sc.ibuf.replace(Some(ibuf)));
            drop(sc.obuf.replace(Some(obuf)));
            let old = core::mem::replace(&mut *sc.io.lock(), io);
            ucom_close_io(old);
            Ok(())
        }
        Err(e) => {
            ucom_close_io(io);
            Err(e)
        }
    }
}

/// `ucom_do_open`: the first open opens the pipes and starts reading; every open of the tty
/// device waits for the carrier (unless `CLOCAL`) and the call-out device.
pub fn ucom_do_open<G: ProcGlue>(
    sc: &UcomSoftc<G>,
    me: &AnyArc,
    dev: Dev,
    flag: i32,
    _mode: i32,
    p: &Thread<G>,
) -> Result<(), Errno> {
    let Some(cfg) = sc.cfg.get() else {
        return Err(Errno::EIO);
    };
    let Some(tp) = sc.tty() else {
        return Err(Errno::EIO);
    };

    // open the pipes if this is the first open
    let mut open = ucom_lock(sc);
    let s = splusb();
    if !*open {
        ucom_open_pipes(sc, cfg)?;

        if let Err(e) = cfg.methods.open(cfg.portno) {
            drop(s);
            ucom_cleanup(sc, &mut open);
            return Err(e);
        }

        ucom_status_change(sc);

        let _ = ucomstartread(sc, me);
        *open = true;
    }
    drop(s);
    let s = splraise(IPL_TTY);
    drop(open);
    drop(s);

    let s = if !tp.t_state_isset(TS_ISOPEN) {
        // The first open names the tty (the C's `t_dev = dev` comes before the refusals:
        // fixed, the deviations).
        tp.t_dev.set(dev);
        tp.t_state_set(TS_WOPEN);
        ttychars(tp);

        // Initialize the termios status to the defaults. Add in the sticky bits from
        // TIOCSFLAGS. (The C's termios is on its stack with `c_iflag` and `c_cc` unset:
        // zeroed here.)
        let mut t = Termios::zeroed();
        t.c_ispeed = 0;
        t.c_ospeed = TTYDEF_SPEED as i32;
        t.c_cflag = TTYDEF_CFLAG;
        let swflags = sc.swflags.load(Ordering::Relaxed);
        if swflags & TIOCFLAG_CLOCAL != 0 {
            t.c_cflag |= CLOCAL;
        }
        if swflags & TIOCFLAG_CRTSCTS != 0 {
            t.c_cflag |= CRTSCTS;
        }
        if swflags & TIOCFLAG_MDMBUF != 0 {
            t.c_cflag |= MDMBUF;
        }

        // Make sure ucomparam() will do something.
        tp.set_t_ospeed(0);
        let _ = ucomparam_sc(sc, tp, &t);
        tp.set_t_iflag(TTYDEF_IFLAG);
        tp.set_t_oflag(TTYDEF_OFLAG);
        tp.set_t_lflag(TTYDEF_LFLAG);

        let s = splraise(IPL_TTY);
        ttsetwater(tp);

        // Turn on DTR. We must always do this, even if carrier is not present, because
        // otherwise we'd have to use TIOCSDTR immediately after setting CLOCAL, which
        // applications do not expect. We always assert DTR while the device is open unless
        // explicitly requested to deassert it.
        ucom_dtr(sc, true);
        // When not using CRTSCTS, RTS follows DTR.
        if t.c_cflag & CRTSCTS == 0 {
            ucom_rts(sc, true);
        }

        ucom_hwiflow(sc);

        if swflags & TIOCFLAG_SOFTCAR != 0
            || ucomcua(dev) != 0
            || sc.msr.load(Ordering::Relaxed) & UMSR_DCD != 0
            || tp.t_cflag() & MDMBUF != 0
        {
            tp.t_state_set(TS_CARR_ON);
        } else {
            tp.t_state_clr(TS_CARR_ON);
        }
        s
    } else if tp.t_state_isset(TS_XCLUDE) && suser(p).is_err() {
        return Err(Errno::EBUSY);
    } else {
        splraise(IPL_TTY)
    };

    if ucomcua(dev) != 0 {
        if tp.t_state_isset(TS_ISOPEN) {
            // Someone is already dialed in
            return Err(Errno::EBUSY);
        }
        sc.cua.store(true, Ordering::Relaxed);
    } else if flag & O_NONBLOCK != 0 {
        // tty (not cua) device, wait for carrier
        if sc.cua.load(Ordering::Relaxed) {
            return Err(Errno::EBUSY);
        }
    } else {
        while sc.cua.load(Ordering::Relaxed)
            || (tp.t_cflag() & CLOCAL == 0 && !tp.t_state_isset(TS_CARR_ON))
        {
            tp.t_state_set(TS_WOPEN);
            let error = ttysleep(
                tp,
                ptr::from_ref(&tp.t_rawq).cast(),
                TTIPRI | PCATCH,
                TTOPEN,
            );

            if sc.dying() {
                return Err(Errno::EIO);
            }

            // If TS_WOPEN has been reset, that means the cua device has been closed. We don't
            // want to fail in that case, so just go around again.
            if let Err(e) = error
                && tp.t_state_isset(TS_WOPEN)
            {
                tp.t_state_clr(TS_WOPEN);
                drop(s);
                return ucom_open_bad(sc, e);
            }
        }
    }
    drop(s);

    // The open succeeds: the tty is this device's (the deviations).
    tp.t_dev.set(dev);
    if let Err(e) = linesw(tp).open(dev, tp, p) {
        return ucom_open_bad(sc, e);
    }

    Ok(())
}

/// `ucom_do_open`'s `bad:`: the port's pipes closed again, `error` returned.
fn ucom_open_bad<G: ProcGlue>(sc: &UcomSoftc<G>, error: Errno) -> Result<(), Errno> {
    let mut open = ucom_lock(sc);
    ucom_cleanup(sc, &mut open);
    drop(open);
    Err(error)
}

/// `ucomclose`.
pub fn ucomclose<G: ProcGlue>(
    dev: Dev,
    flag: i32,
    mode: i32,
    p: Option<&Thread<G>>,
) -> Result<(), Errno> {
    let dv = ucom_lookup(dev).ok_or(Errno::EIO)?;
    let sc = ucom_softc::<G>(&dv).ok_or(Errno::EIO)?;
    if sc.dying() {
        return Err(Errno::EIO);
    }

    with_ref(&dv, sc, || ucom_do_close(sc, flag, mode, p))
}

/// `ucom_do_close`.
pub fn ucom_do_close<G: ProcGlue>(
    sc: &UcomSoftc<G>,
    flag: i32,
    _mode: i32,
    p: Option<&Thread<G>>,
) -> Result<(), Errno> {
    let Some(tp) = sc.tty() else {
        return Ok(());
    };

    if !tp.t_state_isset(TS_ISOPEN) {
        return Ok(());
    }

    let mut open = ucom_lock(sc);

    let _ = linesw(tp).close(tp, flag, p);
    let s = splraise(IPL_TTY);
    tp.t_state_clr(TS_BUSY | TS_FLUSH);
    sc.cua.store(false, Ordering::Relaxed);
    let _ = ttyclose(tp);
    drop(s);
    ucom_cleanup(sc, &mut open);

    if let Some(cfg) = sc.cfg.get() {
        cfg.methods.close(cfg.portno);
    }

    drop(open);

    Ok(())
}

/// `ucomread`.
pub fn ucomread<G: ProcGlue>(dev: Dev, uio: &mut dyn UioMove, flag: i32) -> Result<(), Errno> {
    let dv = ucom_lookup(dev).ok_or(Errno::EIO)?;
    let sc = ucom_softc::<G>(&dv).ok_or(Errno::EIO)?;
    if sc.dying() {
        return Err(Errno::EIO);
    }

    if sc.error.load(Ordering::Relaxed) {
        return Err(Errno::EIO);
    }

    let tp = sc.tty().ok_or(Errno::EIO)?;
    with_ref(&dv, sc, || linesw(tp).read(tp, uio, flag))
}

/// `ucomwrite`.
pub fn ucomwrite<G: ProcGlue>(dev: Dev, uio: &mut dyn UioMove, flag: i32) -> Result<(), Errno> {
    let dv = ucom_lookup(dev).ok_or(Errno::EIO)?;
    let sc = ucom_softc::<G>(&dv).ok_or(Errno::EIO)?;
    if sc.dying() {
        return Err(Errno::EIO);
    }

    let tp = sc.tty().ok_or(Errno::EIO)?;
    with_ref(&dv, sc, || linesw(tp).write(tp, uio, flag))
}

/// `ucomtty`: our tty even if the device is dying, in order to properly close it in the
/// detach routine.
pub fn ucomtty<G: ProcGlue>(dev: Dev) -> Option<TtyRef<G>> {
    let dv = ucom_lookup(dev)?;
    ucom_softc::<G>(&dv)?.tty().cloned()
}

/// `ucomioctl`.
pub fn ucomioctl<G: ProcGlue>(
    dev: Dev,
    cmd: u64,
    data: &mut [u8],
    flag: i32,
    p: &Thread<G>,
) -> Result<(), Errno> {
    let dv = ucom_lookup(dev).ok_or(Errno::EIO)?;
    let sc = ucom_softc::<G>(&dv).ok_or(Errno::EIO)?;
    if sc.dying() {
        return Err(Errno::EIO);
    }

    with_ref(&dv, sc, || ucom_do_ioctl(sc, cmd, data, flag, p))
}

/// `ucom_do_ioctl`: the line discipline's, the terminal's and the driver's ioctls, then the
/// modem's.
pub fn ucom_do_ioctl<G: ProcGlue>(
    sc: &UcomSoftc<G>,
    cmd: u64,
    data: &mut [u8],
    flag: i32,
    p: &Thread<G>,
) -> Result<(), Errno> {
    let (Some(tp), Some(cfg)) = (sc.tty(), sc.cfg.get()) else {
        return Err(Errno::EIO);
    };

    if linesw(tp).ioctl(tp, cmd, data, flag, p)? {
        return Ok(());
    }

    if ttioctl(tp, cmd, data, flag, p)? {
        return Ok(());
    }

    match cfg.methods.ioctl(cfg.portno, cmd, data, flag, p) {
        Err(Errno::ENOTTY) => {}
        r => return r,
    }

    let _s = splraise(IPL_TTY);

    match cmd {
        TIOCSBRK => ucom_break(sc, true),
        TIOCCBRK => ucom_break(sc, false),
        TIOCSDTR => ucom_dtr(sc, true),
        TIOCCDTR => ucom_dtr(sc, false),
        TIOCGFLAGS => int_ret(data, sc.swflags.load(Ordering::Relaxed))?,
        TIOCSFLAGS => {
            suser(p)?;
            sc.swflags.store(int_arg(data)?, Ordering::Relaxed);
        }
        TIOCMSET | TIOCMBIS | TIOCMBIC => tiocm_to_ucom(sc, cmd, int_arg(data)?),
        TIOCMGET => int_ret(data, ucom_to_tiocm(sc))?,
        _ => return Err(Errno::ENOTTY),
    }

    Ok(())
}

/// `tiocm_to_ucom`: the modem control bits of `ttybits` set, cleared or replaced (`how`),
/// and DTR and RTS sent to the device when they changed.
pub fn tiocm_to_ucom<G: ProcGlue>(sc: &UcomSoftc<G>, how: u64, ttybits: i32) {
    let mut combits = 0u8;
    if ttybits & TIOCM_DTR != 0 {
        combits |= UMCR_DTR;
    }
    if ttybits & TIOCM_RTS != 0 {
        combits |= UMCR_RTS;
    }

    match how {
        TIOCMBIC => {
            sc.mcr.fetch_and(!combits, Ordering::Relaxed);
        }
        TIOCMBIS => {
            sc.mcr.fetch_or(combits, Ordering::Relaxed);
        }
        TIOCMSET => {
            let mcr = sc.mcr.load(Ordering::Relaxed);
            sc.mcr
                .store((mcr & !(UMCR_DTR | UMCR_RTS)) | combits, Ordering::Relaxed);
        }
        _ => {}
    }

    let mcr = sc.mcr.load(Ordering::Relaxed);
    if how == TIOCMSET || combits & UMCR_DTR != 0 {
        ucom_dtr(sc, mcr & UMCR_DTR != 0);
    }
    if how == TIOCMSET || combits & UMCR_RTS != 0 {
        ucom_rts(sc, mcr & UMCR_RTS != 0);
    }
}

/// `ucom_to_tiocm`: the modem control and status bits as `TIOCMGET` answers them.
pub fn ucom_to_tiocm<G: ProcGlue>(sc: &UcomSoftc<G>) -> i32 {
    let mut ttybits = 0;

    let combits = sc.mcr.load(Ordering::Relaxed);
    if combits & UMCR_DTR != 0 {
        ttybits |= TIOCM_DTR;
    }
    if combits & UMCR_RTS != 0 {
        ttybits |= TIOCM_RTS;
    }

    let combits = sc.msr.load(Ordering::Relaxed);
    if combits & UMSR_DCD != 0 {
        ttybits |= TIOCM_CD;
    }
    if combits & UMSR_CTS != 0 {
        ttybits |= TIOCM_CTS;
    }
    if combits & UMSR_DSR != 0 {
        ttybits |= TIOCM_DSR;
    }
    if combits & (UMSR_RI | UMSR_TERI) != 0 {
        ttybits |= TIOCM_RI;
    }

    // #if 0: TIOCM_LE from sc_ier.

    ttybits
}

/// `ucom_set(sc_parent, sc_portno, reg, onoff)`.
fn ucom_set<G: ProcGlue>(sc: &UcomSoftc<G>, reg: i32, onoff: bool) {
    if let Some(cfg) = sc.cfg.get() {
        cfg.methods.set(cfg.portno, reg, onoff);
    }
}

/// `ucom_break`.
pub fn ucom_break<G: ProcGlue>(sc: &UcomSoftc<G>, onoff: bool) {
    ucom_set(sc, UCOM_SET_BREAK, onoff);
}

/// `ucom_dtr`.
pub fn ucom_dtr<G: ProcGlue>(sc: &UcomSoftc<G>, onoff: bool) {
    ucom_set(sc, UCOM_SET_DTR, onoff);
}

/// `ucom_rts`.
pub fn ucom_rts<G: ProcGlue>(sc: &UcomSoftc<G>, onoff: bool) {
    ucom_set(sc, UCOM_SET_RTS, onoff);
}

/// `ucom_status_change`: the line and modem status read again from the driver; a change of
/// CTS or DCD time-stamped, a change of DCD told to the line discipline.
pub fn ucom_status_change<G: ProcGlue>(sc: &UcomSoftc<G>) {
    let status = sc.cfg.get().and_then(|c| c.methods.get_status(c.portno));
    let Some((lsr, msr)) = status else {
        sc.lsr.store(0, Ordering::Relaxed);
        sc.msr.store(0, Ordering::Relaxed);
        return;
    };
    let old_msr = sc.msr.load(Ordering::Relaxed);
    sc.lsr.store(lsr, Ordering::Relaxed);
    sc.msr.store(msr, Ordering::Relaxed);

    let Some(tp) = sc.tty() else {
        return;
    };
    ttytstamp(
        tp,
        i32::from(old_msr & UMSR_CTS),
        i32::from(msr & UMSR_CTS),
        i32::from(old_msr & UMSR_DCD),
        i32::from(msr & UMSR_DCD),
    );

    if (msr ^ old_msr) & UMSR_DCD != 0 {
        let _ = linesw(tp).modem(tp, msr & UMSR_DCD != 0);
    }
}

/// `ucomparam` for the port `sc`: the line's speed and control flags set on the tty and sent
/// to the driver, if they changed.
fn ucomparam_sc<G: ProcGlue>(sc: &UcomSoftc<G>, tp: &Tty<G>, t: &Termios) -> Result<(), Errno> {
    if sc.dying() {
        return Err(Errno::EIO);
    }
    let Some(cfg) = sc.cfg.get() else {
        return Err(Errno::EIO);
    };

    // Check requested parameters.
    if t.c_ispeed != 0 && t.c_ispeed != t.c_ospeed {
        return Err(Errno::EINVAL);
    }

    // For the console, always force CLOCAL and !HUPCL, so that the port is always active.
    let mut t = *t;
    if sc.swflags.load(Ordering::Relaxed) & TIOCFLAG_SOFTCAR != 0 {
        t.c_cflag |= CLOCAL;
        t.c_cflag &= !HUPCL;
    }

    // If there were no changes, don't do anything. This avoids dropping input and improves
    // performance when all we did was frob things like VMIN and VTIME.
    if tp.t_ospeed() == t.c_ospeed && tp.t_cflag() == t.c_cflag {
        return Ok(());
    }

    // XXX lcr = ISSET(sc->sc_lcr, LCR_SBREAK) | cflag2lcr(t->c_cflag);

    // And copy to tty.
    tp.set_t_ispeed(0);
    tp.set_t_ospeed(t.c_ospeed);
    tp.set_t_cflag(t.c_cflag);

    // When not using CRTSCTS, RTS follows DTR. This assumes that the ucom_param() call will
    // enable these signals for real.
    let mcr = if t.c_cflag & CRTSCTS == 0 {
        UMCR_DTR | UMCR_RTS
    } else {
        UMCR_DTR
    };
    sc.mcr.store(mcr, Ordering::Relaxed);

    cfg.methods.param(cfg.portno, &t)?;

    // XXX worry about CHWFLOW

    // Update the tty layer's idea of the carrier bit, in case we changed CLOCAL or MDMBUF.
    // We don't hang up here; we only do that by explicit request.
    let _ = linesw(tp).modem(tp, true /* XXX carrier */);

    // #if 0: restart a stopped output when !CHWFLOW.

    Ok(())
}

/// `ucom_hwiflow`: (un)block input via hw flowcontrol (its body is `#if 0` in the C).
pub fn ucom_hwiflow<G: ProcGlue>(_sc: &UcomSoftc<G>) {}

impl<G: ProcGlue> TtyDriver<G> for UcomTty<G> {
    /// `ucomstart`.
    fn start(&self, tp: &Tty<G>) {
        ucomstart(tp);
    }

    /// `ucomparam`.
    fn param(&self, tp: &Tty<G>, t: &Termios) -> Result<(), Errno> {
        ucomparam(tp, t)
    }
}

/// `ucomparam`: the tty's `t_param`, for the port its device number names.
pub fn ucomparam<G: ProcGlue>(tp: &Tty<G>, t: &Termios) -> Result<(), Errno> {
    let Some(me) = ucom_port(ucomunit(tp.t_dev.get())) else {
        return Err(Errno::EIO);
    };
    let Some(sc) = me.downcast_ref::<UcomSoftc<G>>() else {
        return Err(Errno::EIO);
    };
    ucomparam_sc(sc, tp, t)
}

/// `ucomstart`: the tty's `t_oproc`: the first contiguous run of the output queue (at most
/// `sc_obufsize` bytes) made into a packet and sent on the bulk-out pipe.
pub fn ucomstart<G: ProcGlue>(tp: &Tty<G>) {
    let Some(me) = ucom_port(ucomunit(tp.t_dev.get())) else {
        return;
    };
    let Some(sc) = me.downcast_ref::<UcomSoftc<G>>() else {
        return;
    };
    let Some(cfg) = sc.cfg.get() else {
        return;
    };
    if usbd_is_dying(&cfg.udev) {
        return;
    }

    let _s = splraise(IPL_TTY);
    if tp.t_state_isset(TS_BUSY | TS_TIMEOUT | TS_TTSTOP) {
        return;
    }
    if sc.tx_stopped.load(Ordering::Relaxed) != 0 {
        return;
    }

    ttwakeupwr(tp);
    if tp.t_outq.c_cc.get() == 0 {
        return;
    }

    let (opipe, oxfer) = {
        let io = sc.io.lock();
        (io.opipe.clone(), io.oxfer.clone())
    };
    let (Some(opipe), Some(oxfer)) = (opipe, oxfer) else {
        return;
    };
    let mut obuf = sc.obuf.lend();
    let Some(buf) = obuf.as_mut() else {
        return;
    };

    // Grab the first contiguous region of buffer space, at most `sc_obufsize` bytes, into
    // the packet.
    let cnt = tp.t_outq.peek_with(cfg.obufsize as usize, |data| {
        (!data.is_empty()).then(|| cfg.methods.write(cfg.portno, &mut buf[..], data))
    });
    let Some(cnt) = cnt else {
        return;
    };

    tp.t_state_set(TS_BUSY);

    usbd_setup_xfer(
        &oxfer,
        &opipe,
        Some(me.clone()),
        cnt as u32,
        USBD_NO_COPY,
        USBD_NO_TIMEOUT,
        Some(ucomwritecb::<G>),
    );
    if usbd_xfer_copy_in(&oxfer, 0, &buf[..cnt]).is_err() {
        tp.t_state_clr(TS_BUSY);
        return;
    }
    drop(obuf);
    // What can we do on error?
    let _ = usbd_transfer(&oxfer);
}

/// `ucomstop`: nothing to stop (its body is `#if 0` in the C).
pub fn ucomstop<G: ProcGlue>(_tp: &Tty<G>, _flag: i32) -> Result<(), Errno> {
    Ok(())
}

/// `ucomwritecb`: a packet sent: its bytes flushed from the output queue (less the header)
/// and the output started again.
pub fn ucomwritecb<G: ProcGlue>(xfer: &XferRef, priv_: Option<&AnyArc>, status: UsbdStatus) {
    let Some(sc) = priv_.and_then(|a| a.downcast_ref::<UcomSoftc<G>>()) else {
        return;
    };
    let Some(tp) = sc.tty() else {
        return;
    };

    let sent = 'sent: {
        if status == USBD_CANCELLED || sc.dying() {
            break 'sent false;
        }

        if sc.bulk() && status != USBD_NORMAL_COMPLETION {
            // The bulk-out pipe stalled (the C clears the bulk-in one: fixed, the deviations);
            // a pipe already out of the record is being closed, and nothing is cleared.
            let opipe = sc.io.lock().opipe.clone();
            if let Some(p) = opipe {
                let _ = usbd_clear_endpoint_stall_async(&p);
            }
            // XXX we should restart after some delay.
            break 'sent false;
        }
        true
    };
    if !sent {
        let _s = splraise(IPL_TTY);
        tp.t_state_clr(TS_BUSY);
        return;
    }

    let (_, cc, _) = usbd_get_xfer_status(xfer);
    // convert from USB bytes to tty bytes (a short packet moves no tty byte: fixed)
    let cc = cc.saturating_sub(sc.cfg.get().map_or(0, |c| c.opkthdrlen));

    let _s = splraise(IPL_TTY);
    tp.t_state_clr(TS_BUSY);
    if tp.t_state_isset(TS_FLUSH) {
        tp.t_state_clr(TS_FLUSH);
    } else {
        tp.t_outq.ndflush(cc as i32);
    }
    let _ = linesw(tp).start(tp);
}

/// `ucomstartread`: the read transfer started on the bulk-in pipe, `me` its argument (the
/// port's counted handle).
pub fn ucomstartread<G: ProcGlue>(sc: &UcomSoftc<G>, me: &AnyArc) -> UsbdStatus {
    let (ipipe, ixfer) = {
        let io = sc.io.lock();
        (io.ipipe.clone(), io.ixfer.clone())
    };
    let Some(ixfer) = ixfer else {
        return USBD_INVAL;
    };
    let Some(cfg) = sc.cfg.get() else {
        return USBD_INVAL;
    };

    if let Some(ipipe) = ipipe {
        usbd_setup_xfer(
            &ixfer,
            &ipipe,
            Some(me.clone()),
            cfg.ibufsize,
            USBD_SHORT_XFER_OK | USBD_NO_COPY,
            USBD_NO_TIMEOUT,
            Some(ucomreadcb::<G>),
        );
        let err = usbd_transfer(&ixfer);
        if err != USBD_IN_PROGRESS {
            return err;
        }
    }

    USBD_NORMAL_COMPLETION
}

/// `ucomreadcb`: a packet received: its data (past the driver's header) given to the line
/// discipline, and the next read started.
pub fn ucomreadcb<G: ProcGlue>(xfer: &XferRef, priv_: Option<&AnyArc>, status: UsbdStatus) {
    let Some(me) = priv_ else {
        return;
    };
    let Some(sc) = me.downcast_ref::<UcomSoftc<G>>() else {
        return;
    };
    let (Some(tp), Some(cfg)) = (sc.tty(), sc.cfg.get()) else {
        return;
    };
    let rint = linesw(tp);

    if status == USBD_CANCELLED || status == USBD_IOERROR || usbd_is_dying(&cfg.udev) {
        // Send something to wake upper layer
        sc.error.store(true, Ordering::Relaxed);
        let _s = splraise(IPL_TTY);
        let _ = rint.rint(i32::from(b'\n'), tp);
        ttwakeup(tp);
        return;
    }

    if status != USBD_NORMAL_COMPLETION && sc.bulk() {
        // A pipe already out of the record is being closed: nothing to clear, and no read
        // started again either way.
        let ipipe = sc.io.lock().ipipe.clone();
        if let Some(p) = ipipe {
            let _ = usbd_clear_endpoint_stall_async(&p);
        }
        // XXX we should restart after some delay.
        return;
    }

    {
        let mut ibuf = sc.ibuf.lend();
        let Some(buf) = ibuf.as_mut() else {
            return;
        };
        let (_, cc, _) = usbd_get_xfer_status(xfer);
        let cc = (cc as usize).min(buf.len());
        let cc = usbd_xfer_copy_out(xfer, 0, &mut buf[..cc]);
        let buf = &buf[..cc];
        let data = buf
            .get(cfg.methods.read(sc, cfg.portno, buf))
            .unwrap_or(&[]);

        let _s = splraise(IPL_TTY);
        // Give characters to tty layer.
        for (i, &c) in data.iter().enumerate() {
            if rint.rint(i32::from(c), tp) == -1 {
                // XXX what should we do?
                printf(format_args!(
                    "{}: lost {} chars\n",
                    Str(sc.xname()),
                    data.len() - i - 1
                ));
                break;
            }
        }
    }

    if ucomstartread(sc, me) != USBD_NORMAL_COMPLETION {
        printf(format_args!("{}: read start failed\n", Str(sc.xname())));
        // XXX what should we dow now?
    }
}

/// `ucom_cleanup`: the port closed (`sc_open` cleared in `open`, the caller's `sc_lock`):
/// hung up, its pipes closed and its transfers and buffers freed.
pub fn ucom_cleanup<G: ProcGlue>(sc: &UcomSoftc<G>, open: &mut bool) {
    *open = false;

    ucom_shutdown(sc);
    ucom_close_io(ucom_take_io(sc));
    drop(sc.ibuf.replace(None));
    drop(sc.obuf.replace(None));
}

/// `sysctl_ucominit`: `hw.ucomnames`, the attached ports with their locations
/// (`<xname>:usb<bus>.<root port>.<route>.<interface>`), comma-separated.
pub fn sysctl_ucominit<G: ProcGlue>() -> Vec<u8> {
    ucomnames(ucom_nports(), |unit| {
        let me = ucom_port(u32::try_from(unit).ok()?)?;
        let sc = me.downcast_ref::<UcomSoftc<G>>()?;
        let cfg = sc.cfg.get()?;
        let iface = cfg.iface.as_ref()?;
        let loc = usbd_get_location(&cfg.udev, iface)?;
        Some((cfg.xname, loc))
    })
}

/// `sysctl_ucominit`'s string for `nports` slots, `port(unit)` naming the port of each
/// (its `dv_xname` and its location: bus, route, interface), in an allocation of 64 bytes a
/// slot and one more, as the C's; a name that does not fit is left out.
fn ucomnames(
    nports: usize,
    mut port: impl FnMut(usize) -> Option<([u8; 16], (u8, u32, u8))>,
) -> Vec<u8> {
    // +1 entry so the allocation is never zero-sized
    let ucomslen = (nports + 1) * 64;
    let mut ucoms = Vec::with_capacity(ucomslen);
    // dv_xname + ":usb000.000.00000.000,"
    let mut name = [0u8; 64];
    for unit in 0..nports {
        let Some((xname, (bus, route, ifaceno))) = port(unit) else {
            continue;
        };
        let rslt = snprintf(
            &mut name,
            format_args!(
                "{}:usb{}.{}.{:05x}.{},",
                Str(xname_of(&xname)),
                bus,
                routerootport(route),
                routestring(route),
                ifaceno
            ),
        );
        if rslt < name.len() && ucoms.len() + rslt < ucomslen {
            ucoms.extend_from_slice(&name[..rslt]);
        }
    }

    // Remove trailing ','.
    ucoms.pop();

    ucoms
}

/// A `dv_xname` without its terminating NULs.
fn xname_of(xname: &[u8; 16]) -> &[u8] {
    let n = xname.iter().position(|&b| b == 0).unwrap_or(xname.len());
    &xname[..n]
}

/// `ucomprint`: `ucom at <parent>` (when no driver took the port) and the port number.
pub fn ucomprint<G: ProcGlue>(aux: &Aux<'_>, pnp: Option<&[u8]>) -> i32 {
    let Some(uca) = aux.downcast_ref::<UcomAttachArgs<G>>() else {
        return UNCONF;
    };

    if let Some(pnp) = pnp {
        printf(format_args!("ucom at {}", Str(pnp)));
    }
    if uca.portno != UCOM_UNK_PORTNO {
        printf(format_args!(" portno {}", uca.portno));
    }
    UNCONF
}

/// `ucomsubmatch`: a row whose `portno` locator names another port does not match.
pub fn ucomsubmatch<G: ProcGlue>(parent: Option<&DevRef>, m: &Match, aux: &Aux<'_>) -> i32 {
    let Some(uca) = aux.downcast_ref::<UcomAttachArgs<G>>() else {
        return 0;
    };
    let row = m.row();
    let cf_portno = row
        .loc(UCOMBUSCF_PORTNO)
        .unwrap_or(i64::from(UCOM_UNK_PORTNO));

    if uca.portno != UCOM_UNK_PORTNO
        && cf_portno != i64::from(UCOM_UNK_PORTNO)
        && cf_portno != i64::from(uca.portno)
    {
        return 0;
    }
    row.driver().probe(parent, m, aux)
}

impl<G: ProcGlue> CharDevice<G> for UcomDev<G> {
    fn open(&self, dev: Dev, oflags: i32, devtype: i32, p: &Thread<G>) -> Result<(), Errno> {
        ucomopen::<G>(dev, oflags, devtype, p)
    }

    fn close(
        &self,
        dev: Dev,
        fflag: i32,
        devtype: i32,
        p: Option<&Thread<G>>,
    ) -> Result<(), Errno> {
        ucomclose::<G>(dev, fflag, devtype, p)
    }

    fn read(&self, dev: Dev, uio: &mut Uio<'_, G>, ioflag: i32) -> Result<(), Errno> {
        ucomread::<G>(dev, uio, ioflag)
    }

    fn write(&self, dev: Dev, uio: &mut Uio<'_, G>, ioflag: i32) -> Result<(), Errno> {
        ucomwrite::<G>(dev, uio, ioflag)
    }

    fn ioctl(
        &self,
        dev: Dev,
        cmd: u64,
        data: &mut [u8],
        fflag: i32,
        p: &Thread<G>,
    ) -> Result<(), Errno> {
        ucomioctl::<G>(dev, cmd, data, fflag, p)
    }

    fn stop(&self, tp: &Tty<G>, rw: i32) -> Result<(), Errno> {
        ucomstop::<G>(tp, rw)
    }

    fn tty(&self, dev: Dev) -> Option<TtyRef<G>> {
        ucomtty::<G>(dev)
    }

    fn kind(&self) -> DevKind {
        DevKind::Tty
    }

    fn kqfilter(&self, dev: Dev, kn: &Knote<G>) -> Result<(), Errno> {
        ttkqfilter_row(self, dev, kn)
    }
}

/// Forgets the ports table: its slots are an earlier test's memory when each test gets fresh
/// kernel memory (`testing.md`); the table is never freed here.
#[cfg(any(test, feature = "doubles"))]
pub fn ucom_test_reset() {
    let old = UCOM_PORTS.lock().take();
    core::mem::forget(old);
}

/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // ucom(4) attached by a test parent over the USB test double: the attach, the first open
    // and its failures, the refusals, the modem ioctls, a packet written and one read, the
    // hang-up at the last close, the detach with an open port, and `hw.ucomnames`.

    use alloc::boxed::Box;
    use alloc::vec;
    use core::sync::atomic::AtomicUsize;
    use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

    use sysdefs::base::types::makedev;
    use sysdefs::dev::usb::usb::{UR_CLEAR_FEATURE, ugetw};

    use super::*;
    use crate::dev::autoconf::tests::{add_row, row_loc};
    use crate::dev::autoconf::{config_detach, config_found_sm};
    use crate::dev::device::{DETACH_FORCE, FSTATE_STAR, Typed};
    use crate::dev::usb::usbdi::fake_hc::{self, Attached, Event, FakeHc, XFER_POOL_EMPTY};
    use crate::dev::usb::usbdi::{USBD_STALLED, usbd_deactivate, usbd_pipe_first};
    use crate::file::event::tests::{Kg, setup, thread_of};
    use crate::testutil::printf_count;
    use sysdefs::dev::termios::{CREAD, ICANON, TIOCM_CAR, Tcflag};

    /// The rows' ucom.
    static UCOM: Typed<UcomDriver<Kg>> = Typed::NEW;

    /// What one test's parent saw (each test has its own: no counter is shared).
    #[derive(Default)]
    struct Log {
        /// `ucom_set`'s calls: (register, on).
        sets: Mutex<Vec<(i32, bool)>>,
        /// `ucom_param`'s `c_cflag`s.
        params: Mutex<Vec<Tcflag>>,
        /// `ucom_open`'s calls.
        opens: AtomicUsize,
        /// `ucom_close`'s calls.
        closes: AtomicUsize,
        /// What the next `ucom_open` answers.
        open_err: Mutex<Option<Errno>>,
        /// The modem status `ucom_get_status` answers.
        msr: AtomicU8,
        /// The header bytes of a packet (read and written).
        hdr: AtomicUsize,
    }

    /// `Mutex::lock`, through a poisoned lock.
    fn lk<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
        m.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The test parent's methods.
    struct TPort(Arc<Log>);

    impl UcomMethods<Kg> for TPort {
        fn get_status(&self, _portno: i32) -> Option<(u8, u8)> {
            Some((0, self.0.msr.load(Ordering::Relaxed)))
        }
        fn set(&self, _portno: i32, reg: i32, onoff: bool) {
            lk(&self.0.sets).push((reg, onoff));
        }
        fn param(&self, _portno: i32, t: &Termios) -> Result<(), Errno> {
            lk(&self.0.params).push(t.c_cflag);
            Ok(())
        }
        fn open(&self, _portno: i32) -> Result<(), Errno> {
            self.0.opens.fetch_add(1, Ordering::Relaxed);
            lk(&self.0.open_err).take().map_or(Ok(()), Err)
        }
        fn close(&self, _portno: i32) {
            self.0.closes.fetch_add(1, Ordering::Relaxed);
        }
        fn read(&self, _port: &UcomSoftc<Kg>, _portno: i32, buf: &[u8]) -> core::ops::Range<usize> {
            self.0.hdr.load(Ordering::Relaxed).min(buf.len())..buf.len()
        }
        fn write(&self, _portno: i32, to: &mut [u8], from: &[u8]) -> usize {
            let h = self.0.hdr.load(Ordering::Relaxed);
            to[..h].fill(0xee);
            let n = from.len().min(to.len() - h);
            to[h..h + n].copy_from_slice(&from[..n]);
            h + n
        }
    }

    /// A port of the test parent on a device of the test double, attached.
    struct Port {
        hc: &'static FakeHc,
        _a: Attached,
        dev: DevRef,
        log: Arc<Log>,
        _m: MutexGuard<'static, ()>,
        _s: MutexGuard<'static, ()>,
    }

    impl Port {
        /// Port 1, its packets of `obufsize` bytes after a header of `hdr`.
        fn make(obufsize: u32, hdr: u32) -> Self {
            Self::make_at(1, obufsize, hdr)
        }

        /// Port `portno`, its packets of `obufsize` bytes after a header of `hdr`.
        fn make_at(portno: i32, obufsize: u32, hdr: u32) -> Self {
            let s = fake_hc::serialize();
            let hc = FakeHc::make();
            let a = fake_hc::attach(hc);
            let (m, top) = crate::dev::usb::usb_subr::tests::root();
            add_row(row_loc(&UCOM, &[0], &[-1], 0, FSTATE_STAR, 0));
            ucom_test_reset();
            fake_hc::take_log();
            let log = Arc::new(Log::default());
            log.msr.store(UMSR_DCD, Ordering::Relaxed);
            log.hdr.store(hdr as usize, Ordering::Relaxed);
            let uca = UcomAttachArgs::new(
                portno,
                0x81,
                0x02,
                64,
                64,
                obufsize,
                hdr,
                None,
                a.dev.clone(),
                Some(a.iface.clone()),
                Box::new(TPort(log.clone())),
            );
            hal::sync::klock::kernel_lock();
            let dev = config_found_sm(
                &top,
                &Aux::Typed(&uca),
                Some(&ucomprint::<Kg>),
                Some(&ucomsubmatch::<Kg>),
            );
            hal::sync::klock::kernel_unlock();
            Self {
                hc,
                _a: a,
                dev: dev.expect("ucom"),
                log,
                _m: m,
                _s: s,
            }
        }

        fn sc(&self) -> &UcomSoftc<Kg> {
            ucom_softc::<Kg>(&self.dev).expect("ucom softc")
        }

        fn tp(&self) -> &Tty<Kg> {
            self.sc().tty().expect("tty")
        }

        fn tty_dev(&self) -> Dev {
            makedev(66, u32::try_from(self.dev.unit()).expect("unit"))
        }

        fn cua_dev(&self) -> Dev {
            self.tty_dev() | UCOMCUA_MASK as Dev
        }

        /// The packet in flight on the bulk-out pipe, if any.
        fn packet(&self) -> Option<Vec<u8>> {
            let opipe = self.sc().io.lock().opipe.clone()?;
            let x = usbd_pipe_first(&opipe)?;
            let mut b = vec![0u8; x.length.get() as usize];
            let n = usbd_xfer_copy_out(&x, 0, &mut b);
            b.truncate(n);
            Some(b)
        }
    }

    #[test]
    fn minor_numbers_and_route_fields_are_the_c_s() {
        // (dev, unit, cua)
        let cases = [
            (makedev(66, 0), 0, 0),
            (makedev(66, 5), 5, 0),
            (makedev(66, 0x85), 5, UCOMCUA_MASK),
            (makedev(66, 0x7f), 0x7f, 0),
        ];
        for (dev, unit, cua) in cases {
            assert_eq!(ucomunit(dev), unit, "{dev:#x}");
            assert_eq!(ucomcua(dev), cua, "{dev:#x}");
        }
        let route = 0x0123_4505;
        assert_eq!(routerootport(route), 0x05);
        assert_eq!(routestring(route), 0x1_2345);
    }

    #[test]
    fn modem_control_bits_map_as_tiocm_says() {
        let sc = UcomSoftc::<Kg>::new();
        // (how, bits, mcr before, mcr after)
        let cases = [
            (TIOCMBIS, TIOCM_DTR, 0, UMCR_DTR),
            (TIOCMBIS, TIOCM_RTS, UMCR_DTR, UMCR_DTR | UMCR_RTS),
            (TIOCMBIC, TIOCM_DTR, UMCR_DTR | UMCR_RTS, UMCR_RTS),
            (TIOCMSET, TIOCM_DTR, UMCR_RTS, UMCR_DTR),
            (TIOCMSET, 0, UMCR_DTR | UMCR_RTS, 0),
        ];
        for (how, bits, before, after) in cases {
            sc.mcr.store(before, Ordering::Relaxed);
            tiocm_to_ucom(&sc, how, bits);
            assert_eq!(sc.mcr.load(Ordering::Relaxed), after, "{how:#x} {bits:#o}");
        }
        // (mcr, msr, TIOCMGET)
        let cases = [
            (0, 0, 0),
            (UMCR_DTR | UMCR_RTS, 0, TIOCM_DTR | TIOCM_RTS),
            (0, UMSR_DCD | UMSR_CTS, TIOCM_CAR | TIOCM_CTS),
            (0, UMSR_DSR, TIOCM_DSR),
            (0, UMSR_RI, TIOCM_RI),
            (0, UMSR_TERI, TIOCM_RI),
        ];
        for (mcr, msr, want) in cases {
            sc.mcr.store(mcr, Ordering::Relaxed);
            sc.msr.store(msr, Ordering::Relaxed);
            assert_eq!(ucom_to_tiocm(&sc), want, "{mcr:#x} {msr:#x}");
        }
    }

    #[test]
    fn hw_ucomnames_is_sized_and_cut_as_the_c() {
        let name = |unit: usize| {
            let mut x = [0u8; 16];
            let s = alloc::format!("ucom{unit}");
            x[..s.len()].copy_from_slice(s.as_bytes());
            Some((x, (0u8, 0x0000_0501u32, 0u8)))
        };
        assert_eq!(ucomnames(0, name), b"");
        assert_eq!(ucomnames(4, |_| None), b"");
        assert_eq!(ucomnames(1, name), b"ucom0:usb0.1.00005.0");
        // An empty slot is skipped.
        assert_eq!(
            ucomnames(3, |u| if u == 1 { None } else { name(u) }),
            b"ucom0:usb0.1.00005.0,ucom2:usb0.1.00005.0"
        );
        // Sixty ports: past LZ's 1,024 bytes, inside the C's (60 + 1) * 64.
        let all = ucomnames(60, name);
        assert!(all.len() > 1024, "{}", all.len());
        assert_eq!(all.split(|&b| b == b',').count(), 60);
        assert!(all.ends_with(b"ucom59:usb0.1.00005.0"));
        // Bus 255, root port 255, route 0xfffff, interface 255: the longest location.
        let long = ucomnames(1, |_| {
            Some((*b"ucom127\0\0\0\0\0\0\0\0\0", (255, u32::MAX, 255)))
        });
        assert_eq!(long, b"ucom127:usb255.255.fffff.255");
    }

    #[test]
    fn open_runs_the_first_open_and_refuses_as_the_c() {
        let d = Port::make(64, 0);
        let p = setup(8711);
        let (tty, cua) = (d.tty_dev(), d.cua_dev());
        let sc = d.sc();
        assert!(ucom_port(ucomunit(tty)).is_some());
        assert_eq!(ucomopen::<Kg>(makedev(66, 99), 0, 0, p), Err(Errno::ENXIO));
        sc.swflags.store(TIOCFLAG_SOFTCAR, Ordering::Relaxed);

        // The first open: both pipes, the read started, the parent's open, DTR and RTS up.
        assert_eq!(ucomopen::<Kg>(tty, 0, 0, p), Ok(()));
        assert_eq!(
            fake_hc::take_log()
                .iter()
                .filter(|e| matches!(e, Event::Open(_)))
                .count(),
            2
        );
        assert_eq!(d.hc.inflight(), 1);
        assert_eq!(d.log.opens.load(Ordering::Relaxed), 1);
        assert_eq!(
            lk(&d.log.sets).as_slice(),
            &[(UCOM_SET_DTR, true), (UCOM_SET_RTS, true)]
        );
        let tp = d.tp();
        assert!(tp.t_state_isset(TS_ISOPEN | TS_CARR_ON));
        assert_eq!(tp.t_dev.get(), tty);
        // SOFTCAR: CLOCAL forced, HUPCL cleared, in what the parent was given.
        let cflag = lk(&d.log.params).last().copied().expect("param");
        assert_eq!(cflag & (CLOCAL | HUPCL | CREAD), CLOCAL | CREAD);
        assert_eq!(tp.t_lflag() & ICANON, ICANON);

        // The call-out device while the tty is open: EBUSY, and the tty keeps its name (F1).
        assert_eq!(ucomopen::<Kg>(cua, 0, 0, p), Err(Errno::EBUSY));
        assert_eq!(tp.t_dev.get(), tty);
        // TS_XCLUDE: only the superuser opens it again.
        tp.t_state_set(TS_XCLUDE);
        let user = thread_of(8712);
        let mut ids = crate::proc::cred::Ucred::new();
        ids.cr_uid.set(1000);
        drop(
            user.process()
                .set_ucred(crate::proc::cred::CredRef::new(ids)),
        );
        drop(user.set_cred(user.process().ucred()));
        assert_eq!(ucomopen::<Kg>(tty, 0, 0, user), Err(Errno::EBUSY));
        assert_eq!(ucomopen::<Kg>(tty, 0, 0, p), Ok(()));
        tp.t_state_clr(TS_XCLUDE);
        assert_eq!(d.log.opens.load(Ordering::Relaxed), 1);

        // The modem ioctls.
        let mut w = [0u8; 4];
        assert_eq!(ucomioctl::<Kg>(tty, TIOCMGET, &mut w, 0, p), Ok(()));
        assert_eq!(i32::from_ne_bytes(w), TIOCM_DTR | TIOCM_RTS | TIOCM_CAR);
        w = TIOCM_RTS.to_ne_bytes();
        assert_eq!(ucomioctl::<Kg>(tty, TIOCMBIC, &mut w, 0, p), Ok(()));
        assert_eq!(lk(&d.log.sets).last(), Some(&(UCOM_SET_RTS, false)));
        assert_eq!(ucomioctl::<Kg>(tty, TIOCSBRK, &mut w, 0, p), Ok(()));
        assert_eq!(lk(&d.log.sets).last(), Some(&(UCOM_SET_BREAK, true)));
        w = 0x1234i32.to_ne_bytes();
        assert_eq!(
            ucomioctl::<Kg>(tty, TIOCSFLAGS, &mut w, 0, user),
            Err(Errno::EPERM)
        );
        w = (TIOCFLAG_SOFTCAR | TIOCFLAG_CLOCAL).to_ne_bytes();
        assert_eq!(ucomioctl::<Kg>(tty, TIOCSFLAGS, &mut w, 0, p), Ok(()));
        w = [0; 4];
        assert_eq!(ucomioctl::<Kg>(tty, TIOCGFLAGS, &mut w, 0, p), Ok(()));
        assert_eq!(i32::from_ne_bytes(w), TIOCFLAG_SOFTCAR | TIOCFLAG_CLOCAL);
        assert_eq!(
            ucomioctl::<Kg>(tty, 0x2000_7400 | 99, &mut w, 0, p),
            Err(Errno::ENOTTY)
        );

        // The last close: the line discipline's, the parent's, the pipes closed.
        assert_eq!(ucomclose::<Kg>(tty, 0, 0, Some(p)), Ok(()));
        assert!(!tp.t_state_isset(TS_ISOPEN));
        assert_eq!(d.log.closes.load(Ordering::Relaxed), 1);
        assert_eq!(d.hc.inflight(), 0);
        assert!(sc.io.lock().ipipe.is_none());
        assert!(!*sc.lock.write());
        // The read cancelled by the close set the error a read reports until the next open.
        assert_eq!(ucomread::<Kg>(tty, &mut NoUio, 0), Err(Errno::EIO));
    }

    /// `d_tty` of the switch's row is the open port's tty.
    #[test]
    fn the_row_answers_the_ports_tty() {
        static ROW: UcomDev<Kg> = UcomDev::NEW;
        let d = Port::make(64, 0);
        let p = setup(8719);
        let row: &dyn CharDevice<Kg> = &ROW;
        assert_eq!(ucomopen::<Kg>(d.tty_dev(), 0, 0, p), Ok(()));
        let tp = row.tty(d.tty_dev()).expect("the port's tty");
        assert!(core::ptr::eq(&*tp, d.tp()));
        assert_eq!(ucomclose::<Kg>(d.tty_dev(), 0, 0, Some(p)), Ok(()));
    }

    /// A uio that moves nothing (`ucomread`'s refusal comes first).
    struct NoUio;

    impl UioMove for NoUio {
        fn resid(&self) -> usize {
            0
        }
        fn uiomove(&mut self, _buf: &mut [u8]) -> Result<(), Errno> {
            Ok(())
        }
        fn nonblock(&self) -> bool {
            true
        }
        fn is_write(&self) -> bool {
            false
        }
        fn set_resid(&mut self, _resid: usize) {}
    }

    #[test]
    fn a_failing_first_open_gives_back_what_it_made() {
        let d = Port::make(64, 0);
        let p = setup(8721);
        let tty = d.tty_dev();
        let sc = d.sc();
        sc.swflags.store(TIOCFLAG_SOFTCAR, Ordering::Relaxed);
        let opens = |log: &[Event]| log.iter().filter(|e| matches!(e, Event::Open(_))).count();
        let closes = |log: &[Event]| log.iter().filter(|e| matches!(e, Event::Close(_))).count();

        // The bulk-in pipe refused: EIO, nothing open.
        d.hc.refuse_open.store(true, Ordering::Relaxed);
        assert_eq!(ucomopen::<Kg>(tty, 0, 0, p), Err(Errno::EIO));
        let log = fake_hc::take_log();
        assert_eq!((opens(&log), closes(&log)), (1, 0));

        // No transfer: ENOMEM, both pipes closed again (row 214's ladder).
        XFER_POOL_EMPTY.store(true, Ordering::Relaxed);
        let r = ucomopen::<Kg>(tty, 0, 0, p);
        XFER_POOL_EMPTY.store(false, Ordering::Relaxed);
        assert_eq!(r, Err(Errno::ENOMEM));
        let log = fake_hc::take_log();
        assert_eq!((opens(&log), closes(&log)), (2, 2));
        assert!(sc.io.lock().ixfer.is_none());

        // The parent's open refused: its error, the port cleaned up.
        *lk(&d.log.open_err) = Some(Errno::EACCES);
        assert_eq!(ucomopen::<Kg>(tty, 0, 0, p), Err(Errno::EACCES));
        let log = fake_hc::take_log();
        assert_eq!((opens(&log), closes(&log)), (2, 2));
        assert_eq!(d.hc.inflight(), 0);
        assert!(sc.io.lock().oxfer.is_none());
        assert!(!*sc.lock.write());
        assert!(!d.tp().t_state_isset(TS_ISOPEN));

        // And then it opens.
        assert_eq!(ucomopen::<Kg>(tty, 0, 0, p), Ok(()));
        assert_eq!(ucomclose::<Kg>(tty, 0, 0, Some(p)), Ok(()));
    }

    #[test]
    fn a_packet_is_written_and_what_was_sent_flushed() {
        let d = Port::make(4, 1);
        let p = setup(8731);
        let tty = d.tty_dev();
        let sc = d.sc();
        sc.swflags.store(TIOCFLAG_SOFTCAR, Ordering::Relaxed);
        assert_eq!(ucomopen::<Kg>(tty, 0, 0, p), Ok(()));
        let tp = d.tp();

        // One packet: the header and at most `obufsize` bytes.
        assert_eq!(tp.t_outq.b_to_q(b"hello"), 0);
        ucomstart(tp);
        assert!(tp.t_state_isset(TS_BUSY));
        assert_eq!(
            d.packet().as_deref(),
            Some(&[0xee, b'h', b'e', b'l', b'l'][..])
        );
        // Busy: no second packet.
        ucomstart(tp);
        assert_eq!(d.hc.inflight(), 2);
        // The read, ahead of it on the double, completed empty: it goes behind the packet.
        let skip_read = || assert!(d.hc.complete_head(USBD_NORMAL_COMPLETION, 0));
        skip_read();

        // Sent: the four bytes flushed (not the header), the rest started.
        assert!(d.hc.complete_head(USBD_NORMAL_COMPLETION, 5));
        assert_eq!(tp.t_outq.c_cc.get(), 1);
        assert_eq!(d.packet().as_deref(), Some(&[0xee, b'o'][..]));
        skip_read();

        // A completion shorter than the packet is the controller's `USBD_SHORT_XFER` (a write
        // has no `USBD_SHORT_XFER_OK`): an error, nothing flushed, and (row 212) the stall of
        // the bulk-out endpoint cleared, not the bulk-in's.
        d.hc.take_requests();
        assert!(d.hc.complete_head(USBD_NORMAL_COMPLETION, 0));
        assert!(!tp.t_state_isset(TS_BUSY));
        assert_eq!(tp.t_outq.c_cc.get(), 1);
        let reqs = d.hc.take_requests();
        assert!(
            reqs.iter()
                .any(|r| r.bRequest == UR_CLEAR_FEATURE && ugetw(r.wIndex) == 0x02),
            "{reqs:?}"
        );
        assert!(!reqs.iter().any(|r| ugetw(r.wIndex) == 0x81));

        let _ = tp.t_outq.ndflush(1);
        assert_eq!(ucomclose::<Kg>(tty, 0, 0, Some(p)), Ok(()));
    }

    #[test]
    fn a_packet_read_goes_to_the_line_past_the_header() {
        let d = Port::make(64, 1);
        let p = setup(8741);
        let tty = d.tty_dev();
        let sc = d.sc();
        sc.swflags.store(TIOCFLAG_SOFTCAR, Ordering::Relaxed);
        assert_eq!(ucomopen::<Kg>(tty, 0, 0, p), Ok(()));
        let tp = d.tp();

        // "ABCD" with a header byte: "BCD" on the raw queue, and its echo written.
        d.hc.fill.store(b'A', Ordering::Relaxed);
        assert!(d.hc.complete_head(USBD_NORMAL_COMPLETION, 4));
        assert_eq!(tp.t_rawq.c_cc.get(), 3);
        // The echo's first byte sent at once (the rest waits for it), the next read started
        // behind it.
        assert_eq!(d.packet().as_deref(), Some(&[0xee, b'B'][..]));
        assert_eq!(d.hc.inflight(), 2);
        assert!(d.hc.complete_head(USBD_NORMAL_COMPLETION, 2));
        assert_eq!(d.packet().as_deref(), Some(&[0xee, b'C', b'D'][..]));
        assert!(d.hc.complete_head(USBD_NORMAL_COMPLETION, 1));

        // A packet of the header alone gives the line nothing.
        assert!(d.hc.complete_head(USBD_NORMAL_COMPLETION, 1));
        assert_eq!(tp.t_rawq.c_cc.get(), 3);

        assert_eq!(ucomclose::<Kg>(tty, 0, 0, Some(p)), Ok(()));
    }

    #[test]
    fn the_last_close_hangs_up_with_hupcl() {
        let d = Port::make(64, 0);
        let p = setup(8751);
        // The call-out device waits for no carrier; HUPCL is the default.
        let cua = d.cua_dev();
        assert_eq!(ucomopen::<Kg>(cua, 0, 0, p), Ok(()));
        assert_eq!(d.tp().t_cflag() & HUPCL, HUPCL);
        lk(&d.log.sets).clear();
        assert_eq!(ucomclose::<Kg>(cua, 0, 0, Some(p)), Ok(()));
        assert_eq!(
            lk(&d.log.sets).as_slice(),
            &[(UCOM_SET_DTR, false), (UCOM_SET_RTS, false)]
        );
        assert!(!d.sc().cua.load(Ordering::Relaxed));
    }

    #[test]
    fn detach_closes_an_open_port_and_empties_its_slot() {
        let d = Port::make(64, 0);
        let p = setup(8761);
        let tty = d.tty_dev();
        d.sc().swflags.store(TIOCFLAG_SOFTCAR, Ordering::Relaxed);
        assert_eq!(ucomopen::<Kg>(tty, 0, 0, p), Ok(()));
        let tp = d.sc().tty().expect("tty").clone();
        assert!(tp.t_state_isset(TS_ISOPEN));

        hal::sync::klock::kernel_lock();
        assert_eq!(config_detach(d.dev.clone(), DETACH_FORCE), Ok(()));
        hal::sync::klock::kernel_unlock();
        assert!(!tp.t_state_isset(TS_ISOPEN));
        assert_eq!(d.hc.inflight(), 0);
        assert!(ucom_port(ucomunit(tty)).is_none());
        assert!(ucomtty::<Kg>(tty).is_none());
        assert_eq!(
            ucomioctl::<Kg>(tty, TIOCMGET, &mut [0; 4], 0, p),
            Err(Errno::EIO)
        );
        assert_eq!(sysctl_ucominit::<Kg>(), b"");
    }

    #[test]
    fn a_bulk_port_stops_on_an_error_while_its_pipes_close() {
        let d = Port::make(4, 1);
        let p = setup(8771);
        let tty = d.tty_dev();
        let sc = d.sc();
        sc.swflags.store(TIOCFLAG_SOFTCAR, Ordering::Relaxed);
        assert_eq!(ucomopen::<Kg>(tty, 0, 0, p), Ok(()));
        let tp = d.tp();
        assert_eq!(tp.t_outq.b_to_q(b"hello"), 0);
        ucomstart(tp);
        assert!(tp.t_state_isset(TS_BUSY));
        assert_eq!(d.hc.inflight(), 2);

        // The last close's (or the detach's) window: the pipes out of the record, not yet
        // closed, where the C's `sc_bulkin_pipe` is still set.
        let io = ucom_take_io(sc);
        d.hc.take_requests();
        let failed = printf_count("read start failed");

        // The read fails: nothing to the line and no read started, as the C's bulk branch.
        assert!(d.hc.complete_head(USBD_STALLED, 4));
        assert_eq!(tp.t_rawq.c_cc.get(), 0);
        assert_eq!(printf_count("read start failed"), failed);
        // The write fails: the port no longer busy, nothing flushed, nothing restarted.
        assert!(d.hc.complete_head(USBD_STALLED, 5));
        assert!(!tp.t_state_isset(TS_BUSY));
        assert_eq!(tp.t_outq.c_cc.get(), 5);
        assert_eq!(d.hc.inflight(), 0);
        // No stall cleared on a pipe being closed.
        assert!(d.hc.take_requests().is_empty());

        *sc.io.lock() = io;
        let _ = tp.t_outq.ndflush(5);
        assert_eq!(ucomclose::<Kg>(tty, 0, 0, Some(p)), Ok(()));
    }

    #[test]
    fn detach_wakes_an_opener_waiting_for_the_carrier() {
        use core::time::Duration;
        use std::time::Instant;

        let d = Port::make(64, 0);
        let _p = setup(8781);
        let tty = d.tty_dev();
        let tp = d.sc().tty().expect("tty").clone();
        let me = ucom_port(ucomunit(tty)).expect("port");
        // No carrier and no TIOCFLAG_SOFTCAR: an open of the tty device waits in "ttyopn".
        d.log.msr.store(0, Ordering::Relaxed);
        let q = thread_of(8782);
        let opened = Arc::new(AtomicBool::new(false));
        let opener = {
            let opened = opened.clone();
            std::thread::spawn(move || {
                hal::sync::klock::kernel_lock();
                let r = ucomopen::<Kg>(tty, 0, 0, q);
                hal::sync::klock::kernel_unlock();
                opened.store(true, Ordering::SeqCst);
                r
            })
        };
        let start = Instant::now();
        while !tp.t_state_isset(TS_WOPEN) {
            assert!(
                start.elapsed() < Duration::from_secs(10),
                "the opener never waits"
            );
            std::thread::sleep(Duration::from_millis(1));
        }
        // `TS_WOPEN` is set right before the sleep: give it the time to get there.
        std::thread::sleep(Duration::from_millis(50));
        assert!(!opened.load(Ordering::SeqCst));

        // The host's kernel lock excludes nothing, so the opener, woken by the detach's flush,
        // may give its reference back (`usb_detach_wakeup`) before the detach sleeps in
        // `usb_detach_wait`: the C's sleeper cannot run before the detacher sleeps, since it
        // needs the kernel lock. Once the opener is back, its wakeup is repeated until the
        // detach is over, as the kernel lock's order would have delivered it.
        let detached = Arc::new(AtomicBool::new(false));
        let kicker = {
            let (opened, detached, dev) = (opened.clone(), detached.clone(), d.dev.clone());
            std::thread::spawn(move || {
                while !detached.load(Ordering::SeqCst) {
                    if opened.load(Ordering::SeqCst) {
                        usb_detach_wakeup(&dev);
                    }
                    std::thread::sleep(Duration::from_millis(1));
                }
            })
        };

        let line = alloc::format!("usb_detach_wait: {} didn't detach", d.dev.xname());
        let lines = printf_count(&line);
        // The device gone first, as uhub's detach does (`usbd_detach`).
        usbd_deactivate(&d._a.dev);
        hal::sync::klock::kernel_lock();
        assert_eq!(config_detach(d.dev.clone(), DETACH_FORCE), Ok(()));
        hal::sync::klock::kernel_unlock();
        detached.store(true, Ordering::SeqCst);
        kicker.join().expect("kicker");
        if !opened.load(Ordering::SeqCst) {
            // Only if the detach's flush did not wake it: let the test fail, not hang.
            hal::sync::sleep::wakeup(ptr::from_ref(&tp.t_rawq));
        }
        assert_eq!(opener.join().expect("opener"), Err(Errno::EIO));
        assert_eq!(printf_count(&line), lines);
        // The opener's reference was the last: `--sc_refcnt < 0`, the detach's wakeup.
        let sc = me.downcast_ref::<UcomSoftc<Kg>>().expect("softc");
        assert_eq!(sc.refcnt.load(Ordering::SeqCst), -1);
        assert!(!tp.t_state_isset(TS_ISOPEN));
    }

    #[test]
    fn the_attach_line_and_the_portno_locator() {
        let n = printf_count(" portno 77\n");
        let d = Port::make_at(77, 64, 0);
        // `ucom0 at usbtst0 portno 77`: the location is not known on the double (no hub).
        assert_eq!(printf_count(" portno 77\n"), n + 1);
        assert_eq!(d.dev.xname(), "ucom0");
        assert_eq!(sysctl_ucominit::<Kg>(), b"");
    }
}
/* </TESTS> */
