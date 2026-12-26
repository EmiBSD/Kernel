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
//! uhid(4): the generic USB HID driver, a child of `uhidev(4)`: `/dev/uhid*` gives a program
//! the input reports of a report ID (`read(2)`, queued in a clist), lets it send output
//! reports (`write(2)`) and the report ioctls of `uhidev_ioctl`.
//!
//! Upstream: sys/dev/usb/uhid.c @ 3ce1f3f79392, sys/dev/usb/uhid.h @ 3ce1f3f79392
//! LZ: sys/dev/usb/uhid.rs@e8249449d905
//!
//! `uhid_match` takes any report ID that no better driver claimed
//! (`UMATCH_IFACECLASS_GENERIC`). `uhid_intr` queues each input report (without its report
//! ID); `uhid_do_open` opens the interrupt pipe through `uhidev_open` and `uhid_do_read`
//! drains the queue, sleeping when it is empty.
//!
//! ## Deviations
//! - `UHID_DEBUG` is not in GENERIC: the `DPRINTF`s are absent. `fido(4)` and `ujoy(4)`
//!   (GENERIC's `fido* at uhidev?` and `ujoy* at uhidev?`, which share `uhid_lookup`,
//!   `uhid_do_open` and the `uhid*` entry points) are not ported (F4): `NFIDO` and `NUJOY`
//!   are 0, so the entry points reach uhid's units alone and `uhid_lookup` reads the unit
//!   (the C's test of the device switch's `d_open` names uhid's row whenever they run).
//! - `uhid_do_ioctl` maps the `Ok(false)` of `uhidev_ioctl` (the C's -1) to `ENOTTY` as the
//!   C does.
//! - A device whose header is not set yet (an attach that found no memory) counts as dying.
//!
//! ## Redesign
//! - N8.8b: [`UhidDev`] is its row of the device switch, its entries the functions
//!   below.
//! - N7.10b: uhid(4) is the kernel's, generic over the process glue (`UhidDriver<G>`; the
//!   select record and the sleeps are `<G>`); `bsd` keeps the driver's static and the device
//!   switch's six entry points over its glue until the switch moves (N8). LZ's softc was a
//!   `#[repr(C)]` struct whose first member was the `uhidev` header the parent cast back.
//! - The softc is counted (`UhidSoftc<G>`); its attach registers its header and its handler
//!   with uhidev(4) (`UhidevAttachArg::register`: the handler holds the softc, a cycle the
//!   parent's detach breaks). `sc_obuf` is an owned buffer under a sleeping lock (the write
//!   holds it across `uiomove` and the report), made at open and dropped at close.
//! - The read sleeps as the C's (`"uhidrea"`, `PZERO | PCATCH`, on the queue's address) with
//!   `sleep_setup` before the queue is looked at again: the C raises `splusb()` around the
//!   test and the sleep, which the kernel does not keep across a sleep; a report queued
//!   between the test and the sleep finds the sleeper already on the queue.
//! - The knote filter is an `impl Filter<G>` (`uhidread_filtops`), its hook the softc's
//!   counted handle; the klist is the kernel lock's, as the C's.

use alloc::boxed::Box;
use core::marker::PhantomData;
use core::ptr;
use core::sync::atomic::{AtomicI32, AtomicU8, Ordering};

use hal::mem::malloc::{M_WAITOK, MArc, MArray};
use hal::sync::once::OnceStatic;
use hal::sync::rwlock::Rwlocked;
use hal::sync::sleep::{INFSLP, PCATCH};
use hal::user::{pod_to_bytes, zeroed};
use sysdefs::base::errno::Errno;
use sysdefs::base::param::PZERO;
use sysdefs::base::types::{Dev, minor};
use sysdefs::dev::usb::usb::{USB_GET_DEVICEINFO, UsbDeviceInfo};
use sysdefs::dev::usb::usbhid::UHID_OUTPUT_REPORT;
use sysdefs::file::event::{EVFILT_READ, EVFILT_WRITE};
use sysdefs::file::filio::FIOASYNC;

use crate::assert::kpanic;
use crate::base::prf::printf;
use crate::dev::conf::CharDevice;
use crate::dev::device::{DV_DULL, DevRef, Devclass, Driver, Ident, Match, UnitTable};
use crate::dev::usb::uhidev::{
    Uhidbus, Uhidev, UhidevAttachArg, UhidevChild, uhidev_close, uhidev_ioctl, uhidev_open,
    uhidev_set_report,
};
use crate::dev::usb::usb_subr::usbd_fill_deviceinfo;
use crate::dev::usb::usbdi::{IPL_USB, UMATCH_IFACECLASS_GENERIC, UMATCH_NONE, usbd_is_dying};
use crate::dev::usb::usbdi_util::{usb_detach_wait, usb_detach_wakeup};
use crate::dev::usb::usbdivar::M_USBDEV;
use crate::file::event::{FILTEROP_ISFD, Filter, Filterops, Knote, seltrue_kqfilter};
use crate::file::select::{Selinfo, selwakeup};
use crate::file::uio::{Uio, UioMove};
use crate::fs::spec::{chr_major_of, try_devsw};
use crate::fs::subr::vdevgone;
use crate::fs::vnode::{IO_NDELAY, VCHR};
use crate::proc::{ProcGlue, Thread};
use crate::sched::{sleep_finish, sleep_setup, wakeup_all};
use crate::tty::clist::Clist;

/// `UHID_ASLP`: waiting for device data (`sc_state`).
pub const UHID_ASLP: u8 = 0x01;

/// `UHID_CHUNK`: chunk size for read.
pub const UHID_CHUNK: usize = 128;
/// `UHID_BSIZE`: buffer size.
pub const UHID_BSIZE: i32 = 1020;

/// `NUHID`: `uhid* at uhidev?` is configured (`needs-count`; GENERIC has it).
pub const NUHID: i32 = 1;

/// uhid(4)'s row of the device switch, `cdev_usbdev_init(NUHID,uhid)`.
pub struct UhidDev<G>(PhantomData<fn() -> G>);

impl<G> UhidDev<G> {
    /// The row (zero-sized), for the machine's table.
    pub const NEW: Self = Self(PhantomData);
}

/// `struct uhid_softc`.
pub struct UhidSoftc<G: ProcGlue> {
    /// `sc_hdev`: the `uhidev` header, once the attach made it.
    hdev: OnceStatic<MArc<Uhidev>>,
    /// `sc_obuf`: the output report buffer (`sc_osize` bytes), while open.
    obuf: Rwlocked<Option<MArray<u8>>>,
    /// `sc_q`: the input reports.
    q: Clist,
    /// `sc_rsel`.
    rsel: Selinfo<G>,
    /// `sc_state`: driver state, `UHID_ASLP`.
    state: AtomicU8,
    /// `sc_refcnt`.
    refcnt: AtomicI32,
}

impl<G: ProcGlue> UhidSoftc<G> {
    /// The softc before the attach (zeroed, in the C).
    fn new() -> Self {
        Self {
            hdev: OnceStatic::new(),
            obuf: Rwlocked::new("uhidobuf", None),
            q: Clist::new_at(IPL_USB),
            rsel: Selinfo::new(),
            state: AtomicU8::new(0),
            refcnt: AtomicI32::new(0),
        }
    }

    /// `sc_hdev`, once attached.
    pub fn hdev(&self) -> Option<&MArc<Uhidev>> {
        self.hdev.get()
    }

    /// `&sc->sc_q`: the readers' channel.
    fn chan(&self) -> usize {
        ptr::from_ref(&self.q).addr()
    }

    /// `usbd_is_dying(sc->sc_hdev.sc_udev)`; a softc with no header counts as dying.
    fn dying(&self) -> bool {
        self.hdev().is_none_or(|h| usbd_is_dying(h.udev()))
    }

    /// `&uhidread_filtops`.
    const READ_FILTOPS: Filterops<G> = Filterops::of::<UhidRead>();
}

/// `uhid_cd`, `uhid_ca`.
pub struct UhidDriver<G: ProcGlue>(PhantomData<fn() -> G>);

/// `uhid_cd.cd_devs`.
pub static UHID_UNITS: UnitTable = UnitTable::new();

impl<G: ProcGlue> Driver for UhidDriver<G> {
    const NAME: &'static [u8] = b"uhid";
    const CLASS: Devclass = DV_DULL;
    type Bus = Uhidbus;
    type Softc = UhidSoftc<G>;
    fn units() -> &'static UnitTable {
        &UHID_UNITS
    }
    fn softc(_id: &Ident<'_>) -> UhidSoftc<G> {
        UhidSoftc::new()
    }
    fn probe(_parent: Option<&DevRef>, _m: &Match, uha: &UhidevAttachArg) -> i32 {
        uhid_match(uha)
    }
    fn attach(_parent: Option<&DevRef>, dev: &DevRef, sc: &UhidSoftc<G>, uha: &UhidevAttachArg) {
        uhid_attach::<G>(dev, sc, uha);
    }
    fn detach(dev: &DevRef, sc: &UhidSoftc<G>, flags: i32) -> Result<(), Errno> {
        uhid_detach::<G>(dev, sc, flags)
    }
}

/// The handler uhid registers with uhidev(4) (`sc_intr = uhid_intr`).
struct UhidIntr<G: ProcGlue>(MArc<UhidSoftc<G>>);

impl<G: ProcGlue> UhidevChild for UhidIntr<G> {
    fn intr(&self, report: &mut [u8]) {
        uhid_intr(&self.0, report);
    }
}

/// `UHIDUNIT(dev)`.
pub const fn uhidunit(dev: Dev) -> u32 {
    minor(dev)
}

/// `uhid_lookup`: the node and the softc of the device number `dev`.
pub fn uhid_lookup<G: ProcGlue>(dev: Dev) -> Result<(DevRef, MArc<UhidSoftc<G>>), Errno> {
    let unit = i32::try_from(uhidunit(dev)).map_err(|_| Errno::ENXIO)?;
    let dv = UHID_UNITS.get(unit).ok_or(Errno::ENXIO)?;
    let sc = dv
        .softc()
        .clone()
        .downcast_arc::<UhidSoftc<G>>()
        .ok_or(Errno::ENXIO)?;
    Ok((dv, sc))
}

/// `uhid_match`: any report ID the better drivers left.
pub fn uhid_match(uha: &UhidevAttachArg) -> i32 {
    if uha.claim_multiple_reportid() {
        return UMATCH_NONE;
    }

    UMATCH_IFACECLASS_GENERIC
}

/// `uhid_attach`.
pub fn uhid_attach<G: ProcGlue>(dev: &DevRef, sc: &UhidSoftc<G>, uha: &UhidevAttachArg) {
    let me = dev.softc().clone().downcast_arc::<UhidSoftc<G>>();
    let hdev = MArc::new(M_USBDEV, M_WAITOK, Uhidev::new(&uha.parent, uha.reportid));
    let (Some(me), Some(hdev)) = (me, hdev) else {
        printf(format_args!(": no memory\n"));
        return;
    };
    uha.register(hdev.clone(), Box::new(UhidIntr(me)));
    let _ = sc.hdev.set(hdev.clone());

    printf(format_args!(
        ": input={}, output={}, feature={}\n",
        hdev.isize, hdev.osize, hdev.fsize
    ));
}

/// `uhid_detach`: the readers woken and waited for, the vnodes of the open instances gone,
/// the knotes invalidated.
pub fn uhid_detach<G: ProcGlue>(dev: &DevRef, sc: &UhidSoftc<G>, _flags: i32) -> Result<(), Errno> {
    if sc.hdev().is_some_and(|h| h.is_open()) && sc.refcnt.fetch_sub(1, Ordering::AcqRel) > 0 {
        // Wake everyone
        wakeup_all::<G>(sc.chan());
        // Wait for processes to go away.
        usb_detach_wait(dev);
    }

    // locate the major number
    let maj = try_devsw::<G>().map_or(0, |sw| {
        chr_major_of::<G, UhidDev<G>>().unwrap_or_else(|| sw.nchrdev())
    });

    // Nuke the vnodes for any open instances (calls close).
    let mn = u32::try_from(dev.unit()).unwrap_or(0);
    vdevgone::<G>(maj, mn, mn, VCHR);

    sc.rsel.si_note.invalidate();

    Ok(())
}

/// `uhid_intr`: an input report (without its report ID): queue it and wake the readers.
pub fn uhid_intr<G: ProcGlue>(sc: &UhidSoftc<G>, data: &[u8]) {
    let _ = sc.q.b_to_q(data);

    if sc.state.fetch_and(!UHID_ASLP, Ordering::AcqRel) & UHID_ASLP != 0 {
        wakeup_all::<G>(sc.chan());
    }
    selwakeup(&sc.rsel);
}

/// `uhidopen`.
pub fn uhidopen<G: ProcGlue>(dev: Dev, flag: i32, mode: i32, p: &Thread<G>) -> Result<(), Errno> {
    uhid_do_open::<G>(dev, flag, mode, p)
}

/// `uhid_do_open`.
pub fn uhid_do_open<G: ProcGlue>(
    dev: Dev,
    _flag: i32,
    _mode: i32,
    _p: &Thread<G>,
) -> Result<(), Errno> {
    let (_dv, sc) = uhid_lookup::<G>(dev)?;

    if sc.dying() {
        return Err(Errno::ENXIO);
    }
    let Some(hdev) = sc.hdev() else {
        return Err(Errno::ENXIO);
    };

    if hdev.is_open() {
        return Err(Errno::EBUSY);
    }

    sc.q.clalloc(UHID_BSIZE, false);

    if let Err(error) = uhidev_open(hdev) {
        sc.q.clfree();
        return Err(error);
    }

    let size = usize::try_from(hdev.osize).unwrap_or(0);
    let obuf = MArray::new(M_USBDEV, M_WAITOK, size, |_| 0u8);
    drop(core::mem::replace(&mut *sc.obuf.write(), obuf));

    Ok(())
}

/// `uhidclose`.
pub fn uhidclose<G: ProcGlue>(
    dev: Dev,
    _flag: i32,
    _mode: i32,
    _p: Option<&Thread<G>>,
) -> Result<(), Errno> {
    let (_dv, sc) = uhid_lookup::<G>(dev)?;

    sc.q.clfree();
    drop(sc.obuf.write().take());
    if let Some(hdev) = sc.hdev() {
        uhidev_close(hdev);
    }

    Ok(())
}

/// `uhid_do_read`: sleep until a report is queued (`IO_NDELAY`: `EWOULDBLOCK`), then move
/// as many chunks as the caller has room for.
pub fn uhid_do_read<G: ProcGlue>(
    sc: &UhidSoftc<G>,
    uio: &mut dyn UioMove,
    flag: i32,
) -> Result<(), Errno> {
    let mut error: Result<(), Errno> = Ok(());
    let mut buffer = [0u8; UHID_CHUNK];

    while sc.q.c_cc.get() == 0 {
        if flag & IO_NDELAY != 0 {
            return Err(Errno::EWOULDBLOCK);
        }
        sc.state.fetch_or(UHID_ASLP, Ordering::AcqRel);
        // On the sleep queue before the queue is looked at again (the module's Redesign).
        sleep_setup::<G>(sc.chan(), PZERO | PCATCH, "uhidrea");
        error = sleep_finish::<G>(INFSLP, sc.q.c_cc.get() == 0);
        if sc.dying() {
            error = Err(Errno::EIO);
        }
        if error.is_err() {
            sc.state.fetch_and(!UHID_ASLP, Ordering::AcqRel);
            break;
        }
    }

    // Transfer as many chunks as possible.
    while sc.q.c_cc.get() > 0 && uio.resid() > 0 && error.is_ok() {
        let cc = usize::try_from(sc.q.c_cc.get()).unwrap_or(0);
        let length = cc.min(uio.resid()).min(buffer.len());

        // Remove a small chunk from the input queue.
        let n = sc.q.q_to_b(&mut buffer[..length]);

        // Copy the data to the user process.
        error = uio.uiomove(&mut buffer[..n]);
    }

    error
}

/// The reference the entry points hold (`sc_refcnt++`), given back with the detach's wakeup
/// when it is the last (`--sc_refcnt < 0`).
fn with_ref<G: ProcGlue, R>(dv: &DevRef, sc: &UhidSoftc<G>, f: impl FnOnce() -> R) -> R {
    sc.refcnt.fetch_add(1, Ordering::AcqRel);
    let r = f();
    if sc.refcnt.fetch_sub(1, Ordering::AcqRel) - 1 < 0 {
        usb_detach_wakeup(dv);
    }
    r
}

/// `uhidread`.
pub fn uhidread<G: ProcGlue>(dev: Dev, uio: &mut dyn UioMove, flag: i32) -> Result<(), Errno> {
    let (dv, sc) = uhid_lookup::<G>(dev)?;
    with_ref(&dv, &sc, || uhid_do_read(&sc, uio, flag))
}

/// `uhid_do_write`: send `uio` as an output report, zero-padded to the report size.
pub fn uhid_do_write<G: ProcGlue>(
    sc: &UhidSoftc<G>,
    uio: &mut dyn UioMove,
    _flag: i32,
) -> Result<(), Errno> {
    if sc.dying() {
        return Err(Errno::EIO);
    }
    let Some(hdev) = sc.hdev() else {
        return Err(Errno::EIO);
    };

    let size = usize::try_from(hdev.osize).unwrap_or(0);
    let resid = uio.resid();
    if resid > size {
        return Err(Errno::EMSGSIZE);
    }
    let mut g = sc.obuf.write();
    // The buffer of the open (the C's `sc_obuf`, which the open always makes).
    let Some(obuf) = g.as_mut() else {
        return Err(Errno::EIO);
    };
    let obuf = &mut obuf[..size];
    if resid < size {
        // don't leak kernel memory to the USB device
        obuf[resid..].fill(0);
    }
    uio.uiomove(&mut obuf[..resid])?;

    match uhidev_set_report(
        &hdev.parent,
        i32::from(UHID_OUTPUT_REPORT),
        i32::from(hdev.report_id),
        obuf,
    ) {
        Ok(n) if n == size => Ok(()),
        _ => Err(Errno::EIO),
    }
}

/// `uhidwrite`.
pub fn uhidwrite<G: ProcGlue>(dev: Dev, uio: &mut dyn UioMove, flag: i32) -> Result<(), Errno> {
    let (dv, sc) = uhid_lookup::<G>(dev)?;
    with_ref(&dv, &sc, || uhid_do_write(&sc, uio, flag))
}

/// `uhid_do_ioctl`: `FIOASYNC` (handled above), the device info, then `uhidev`'s report
/// ioctls; `ENOTTY` for any other.
pub fn uhid_do_ioctl<G: ProcGlue>(
    sc: &UhidSoftc<G>,
    cmd: u64,
    addr: &mut [u8],
    flag: i32,
    _p: &Thread<G>,
) -> Result<(), Errno> {
    if sc.dying() {
        return Err(Errno::EIO);
    }
    let Some(hdev) = sc.hdev() else {
        return Err(Errno::EIO);
    };

    match cmd {
        FIOASYNC => {
            // All handled in the upper FS layer.
        }

        USB_GET_DEVICEINFO => {
            let mut di: UsbDeviceInfo = zeroed();
            usbd_fill_deviceinfo(hdev.udev(), &mut di);
            if !pod_to_bytes(&di, addr) {
                return Err(Errno::EINVAL);
            }
        }

        // USB_GET_REPORT_DESC, USB_GET_REPORT, USB_SET_REPORT, USB_GET_REPORT_ID and the rest.
        _ => {
            return match uhidev_ioctl(hdev, cmd, addr, flag) {
                Ok(true) => Ok(()),
                Ok(false) => Err(Errno::ENOTTY),
                Err(e) => Err(e),
            };
        }
    }
    Ok(())
}

/// `uhidioctl`.
pub fn uhidioctl<G: ProcGlue>(
    dev: Dev,
    cmd: u64,
    addr: &mut [u8],
    flag: i32,
    p: &Thread<G>,
) -> Result<(), Errno> {
    let (dv, sc) = uhid_lookup::<G>(dev)?;
    with_ref(&dv, &sc, || uhid_do_ioctl(&sc, cmd, addr, flag, p))
}

/// The read filter of a uhid knote (`uhidread_filtops`).
struct UhidRead;

/// `kn->kn_hook` of a uhid knote: its softc.
fn kn_uhid<G: ProcGlue>(kn: &Knote<G>) -> &UhidSoftc<G> {
    match kn.hook_shared::<UhidSoftc<G>>() {
        Some(sc) => sc,
        None => kpanic(format_args!("knote {kn:p}: no uhid")),
    }
}

impl<G: ProcGlue> Filter<G> for UhidRead {
    const FLAGS: i32 = FILTEROP_ISFD;

    /// `filt_uhidrdetach`.
    fn detach(kn: &Knote<G>) {
        kn_uhid(kn).rsel.si_note.remove(kn);
    }

    /// `filt_uhidread`: readable when reports are queued; their size is the data.
    fn event(kn: &Knote<G>, _hint: i64) -> bool {
        let sc = kn_uhid(kn);

        kn.kn_data().set(i64::from(sc.q.c_cc.get()));
        kn.kn_data().get() > 0
    }
}

/// `uhidkqfilter`.
pub fn uhidkqfilter<G: ProcGlue>(dev: Dev, kn: &Knote<G>) -> Result<(), Errno> {
    let (_dv, sc) = uhid_lookup::<G>(dev)?;

    if sc.dying() {
        return Err(Errno::ENXIO);
    }

    match kn.kn_filter().get() {
        EVFILT_READ => kn.kn_fop.set(Some(&UhidSoftc::<G>::READ_FILTOPS)),
        EVFILT_WRITE => return seltrue_kqfilter::<G>(kn),
        _ => return Err(Errno::EINVAL),
    }

    // kn->kn_hook = sc
    if kn.set_hook_shared(MArc::erase(sc.clone())).is_err() {
        kpanic(format_args!("uhidkqfilter: knote {kn:p} has a hook"));
    }
    sc.rsel.si_note.insert(kn);

    Ok(())
}

impl<G: ProcGlue> CharDevice<G> for UhidDev<G> {
    fn open(&self, dev: Dev, oflags: i32, devtype: i32, p: &Thread<G>) -> Result<(), Errno> {
        uhidopen::<G>(dev, oflags, devtype, p)
    }

    fn close(
        &self,
        dev: Dev,
        fflag: i32,
        devtype: i32,
        p: Option<&Thread<G>>,
    ) -> Result<(), Errno> {
        uhidclose::<G>(dev, fflag, devtype, p)
    }

    fn read(&self, dev: Dev, uio: &mut Uio<'_, G>, ioflag: i32) -> Result<(), Errno> {
        uhidread::<G>(dev, uio, ioflag)
    }

    fn write(&self, dev: Dev, uio: &mut Uio<'_, G>, ioflag: i32) -> Result<(), Errno> {
        uhidwrite::<G>(dev, uio, ioflag)
    }

    fn ioctl(
        &self,
        dev: Dev,
        cmd: u64,
        data: &mut [u8],
        fflag: i32,
        p: &Thread<G>,
    ) -> Result<(), Errno> {
        uhidioctl::<G>(dev, cmd, data, fflag, p)
    }

    fn kqfilter(&self, dev: Dev, kn: &Knote<G>) -> Result<(), Errno> {
        uhidkqfilter::<G>(dev, kn)
    }
}

/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // uhid(4) over uhidev(4) over the USB test double: the attach line, the open, the
    // reports queued by the interrupt and read in chunks, the padded write, the ioctls, the
    // read filter, the close and the detach.

    use alloc::vec;
    use alloc::vec::Vec;

    use sysdefs::base::types::makedev;
    use sysdefs::dev::usb::usb::USB_GET_REPORT_ID;

    use super::*;
    use crate::dev::device::Typed;
    use crate::dev::usb::uhidev::tests::{HidDev, ONE_ID, child_dev, deliver, hdev_of};
    use crate::file::event::tests::{Kg, new_kqueue, setup};
    use crate::file::event::{test_knote, test_knote_drop};
    use crate::testutil::printf_count;
    use sysdefs::file::event::EVFILT_TIMER;

    /// The rows' uhid.
    static UHID: Typed<UhidDriver<Kg>> = Typed::NEW;

    /// A uio moving at most `room` bytes: a read's destination or a write's `src`.
    struct Io {
        room: usize,
        src: Vec<u8>,
        got: Vec<u8>,
        write: bool,
    }

    impl Io {
        fn read(room: usize) -> Self {
            Self {
                room,
                src: Vec::new(),
                got: Vec::new(),
                write: false,
            }
        }

        fn write(src: &[u8]) -> Self {
            Self {
                room: src.len(),
                src: src.to_vec(),
                got: Vec::new(),
                write: true,
            }
        }
    }

    impl UioMove for Io {
        fn resid(&self) -> usize {
            self.room
        }

        fn uiomove(&mut self, buf: &mut [u8]) -> Result<(), Errno> {
            let n = buf.len().min(self.room);
            if self.write {
                let done = self.src.len() - self.room;
                buf[..n].copy_from_slice(&self.src[done..done + n]);
            } else {
                self.got.extend_from_slice(&buf[..n]);
            }
            self.room -= n;
            Ok(())
        }

        fn nonblock(&self) -> bool {
            false
        }

        fn is_write(&self) -> bool {
            self.write
        }

        fn set_resid(&mut self, resid: usize) {
            self.room = resid;
        }
    }

    #[test]
    fn uhid_queues_reports_and_reads_writes_and_filters_them() {
        let d = HidDev::make(&ONE_ID, ONE_ID.len() as u16, false, &UHID);
        let line = ": input=4, output=1, feature=0\n";
        let n = printf_count(line);
        let dev = d.attach();
        assert_eq!(printf_count(line), n + 1);
        let core = HidDev::core(&dev);
        let cdev = child_dev(&core, 0);
        let devno = makedev(0, u32::try_from(cdev.unit()).expect("unit"));
        let (_, sc) = uhid_lookup::<Kg>(devno).expect("uhid");
        assert!(MArc::ptr_eq(sc.hdev().expect("hdev"), &hdev_of(&core, 0)));
        assert_eq!(
            uhid_lookup::<Kg>(makedev(0, 77)).map(|_| ()),
            Err(Errno::ENXIO)
        );

        let p = setup(8611);
        assert_eq!(uhidopen::<Kg>(devno, 0, 0, p), Ok(()));
        assert_eq!(uhidopen::<Kg>(devno, 0, 0, p), Err(Errno::EBUSY));
        assert_eq!(d.hc.inflight(), 1);

        // Nothing queued: a non-blocking read would block.
        let mut r = Io::read(8);
        assert_eq!(
            uhidread::<Kg>(devno, &mut r, IO_NDELAY),
            Err(Errno::EWOULDBLOCK)
        );

        // A report queued; a sleeper's flag cleared by its wakeup.
        sc.state.store(UHID_ASLP, Ordering::Relaxed);
        deliver(d.hc, &core, 0x10, 4);
        assert_eq!(sc.state.load(Ordering::Relaxed), 0);
        assert_eq!(sc.q.c_cc.get(), 4);

        // The read filter: readable, its data the bytes queued.
        let (_kfd, kq) = new_kqueue(p);
        let h = test_knote(&kq, 1);
        let kn = h.kn();
        kn.kn_kevent.filter.set(EVFILT_TIMER);
        assert_eq!(uhidkqfilter::<Kg>(devno, kn), Err(Errno::EINVAL));
        kn.kn_kevent.filter.set(EVFILT_READ);
        assert_eq!(uhidkqfilter::<Kg>(devno, kn), Ok(()));
        assert!(!sc.rsel.si_note.is_empty());
        let event_fn = kn.fop().f_event.expect("f_event");
        assert!(event_fn(kn, 0));
        assert_eq!(kn.kn_data().get(), 4);

        // Read in two pieces, then nothing left.
        let mut r = Io::read(3);
        assert_eq!(uhidread::<Kg>(devno, &mut r, IO_NDELAY), Ok(()));
        assert_eq!(r.got, vec![0x10, 0x11, 0x12]);
        let mut r = Io::read(8);
        assert_eq!(uhidread::<Kg>(devno, &mut r, IO_NDELAY), Ok(()));
        assert_eq!(r.got, vec![0x13]);
        assert!(!event_fn(kn, 0));
        (kn.fop().f_detach.expect("f_detach"))(kn);
        assert!(sc.rsel.si_note.is_empty());
        test_knote_drop(&kq, h);

        // A write larger than the output report; a short one padded with zeros.
        d.hc.take_written();
        assert_eq!(
            uhidwrite::<Kg>(devno, &mut Io::write(&[1, 2]), 0),
            Err(Errno::EMSGSIZE)
        );
        assert_eq!(uhidwrite::<Kg>(devno, &mut Io::write(&[0x42]), 0), Ok(()));
        assert_eq!(uhidwrite::<Kg>(devno, &mut Io::write(&[]), 0), Ok(()));
        assert_eq!(d.hc.take_written(), vec![vec![0x42], vec![0]]);

        // The ioctls: the upper layer's, uhidev's, and the rest.
        assert_eq!(uhidioctl::<Kg>(devno, FIOASYNC, &mut [0; 4], 0, p), Ok(()));
        let mut id = [0xff; 4];
        assert_eq!(
            uhidioctl::<Kg>(devno, USB_GET_REPORT_ID, &mut id, 0, p),
            Ok(())
        );
        assert_eq!(i32::from_ne_bytes(id), 0);
        let mut di = vec![0u8; size_of::<UsbDeviceInfo>()];
        assert_eq!(
            uhidioctl::<Kg>(devno, USB_GET_DEVICEINFO, &mut di, 0, p),
            Ok(())
        );
        assert_eq!(
            uhidioctl::<Kg>(devno, USB_GET_DEVICEINFO, &mut [0; 4], 0, p),
            Err(Errno::EINVAL)
        );
        assert_eq!(
            uhidioctl::<Kg>(devno, 0x1234, &mut [], 0, p),
            Err(Errno::ENOTTY)
        );

        // The close: the pipe closed, the buffer gone.
        assert_eq!(uhidclose::<Kg>(devno, 0, 0, Some(p)), Ok(()));
        assert_eq!(d.hc.inflight(), 0);
        assert!(sc.obuf.read().is_none());
        assert!(!hdev_of(&core, 0).is_open());
        assert_eq!(sc.refcnt.load(Ordering::Relaxed), 0);

        drop((sc, cdev, core));
        d.detach(dev);
        assert_eq!(uhid_lookup::<Kg>(devno).map(|_| ()), Err(Errno::ENXIO));
    }
}
/* </TESTS> */
