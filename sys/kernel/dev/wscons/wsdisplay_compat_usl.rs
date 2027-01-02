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
 * Copyright (c) 1998
 *	Matthias Drochner.  All rights reserved.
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
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR ``AS IS'' AND ANY EXPRESS OR
 * IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES
 * OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED.
 * IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT,
 * INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT
 * NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
 * DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
 * THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
 * (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF
 * THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 *
 */
/* </LICENSES> */

/* <CODE> */
//! `wsdisplay(4)`'s USL compatibility (`option WSDISPLAY_COMPAT_USL`): the System V
//! virtual terminal ioctls (`VT_*`) and the PC console's keyboard and mode ioctls (`KD*`),
//! for X servers and other programs written for them. A process that takes a screen with
//! `VT_SETMODE`/`VT_PROCESS` is signalled before the screen is switched away from it and
//! back to it, and answers with `VT_RELDISP`; the screen switch waits for the answer (at
//! most `WSCOMPAT_USL_SYNCTIMEOUT` seconds) through the screen's process
//! ([`UslSyncdata`]), which wsdisplay's switch calls.
//!
//! Upstream: sys/dev/wscons/wsdisplay_compat_usl.c @ 3ce1f3f79392
//! LZ: sys/dev/wscons/wsdisplay_compat_usl.rs@e8249449d905
//!
//! Uncalled until the image flips to the kernel's wscons (N7.9b5): `bsd`'s copy is the one
//! that runs until then (U59).
//!
//! ## Deviations
//! - `*(long *)data`, the argument of the `_IO` commands (`VT_ACTIVATE`, `KDSETMODE`, ...),
//!   is the 8-byte value `sys_ioctl` stores in the argument buffer for `IOC_VOID` (LZ's).
//! - `KDMKTONE`'s and `KDGETLED`'s arguments start zeroed where the C leaves the members it
//!   does not set uninitialised (the bell's `pitch`, `period` and `volume` without their
//!   `which` bit, `KDGETLED`'s `intarg`).
//! - `struct usl_syncdata` is three allocations (the record and its two timeouts, which
//!   stay where their wheel links them): `usl_sync_init` answers `ENOMEM` when any fails,
//!   as the C's one.
//! - `DPRINTF` (`WSDISPLAY_DEBUG`) is not configured; its messages are comments.
//!
//! ## Redesign
//! - `struct wscons_syncops` with `usl_syncops` and the screen's `void *` cookie -> the
//!   screen holds its [`UslSyncdata`] (wsdisplay's `wsscreen_attach_sync`), counted, and
//!   wsdisplay's switch calls [`usl_detachproc`], [`usl_attachproc`] and [`usl_sync_check`]
//!   directly: the USL code is the only implementation (the C's table has one row).
//!   `usl_sync_done`'s `free` is the screen letting go of its handle and the record letting
//!   go of the screen and of its timeouts' handles: the record's handle and the screen's
//!   make a cycle while the process holds the screen, broken by [`usl_sync_done`], which
//!   every path that lets the process go runs (`VT_SETMODE`'s `VT_AUTO`, the screen's last
//!   close, the process found dead by a check).
//! - `s_process` is the process's address, compared and never followed: the process is
//!   found again by `prfind(s_pid)` under the kernel lock to be signalled, as the C's check
//!   just did. `s_flags` is a relaxed atomic; `s_callback` with `s_cbarg` -> a
//!   `WsSwitchCb` under a `Mutexed`, never held across the call.
//! - The ioctls' `int` results are `Result<bool, Errno>`, `Ok(false)` for the C's -1 ("not
//!   mine"), and `usl_sync_check` returns a `bool`. The `KDMKTONE` bell and the LED bits are
//!   computed by [`usl_mktone`], [`usl_led_to_wskbd`] and [`usl_wskbd_to_led`].
//! - Generic over the glue ([`ProcGlue`]), as wsdisplay.

use core::ptr;
use core::sync::atomic::{AtomicI32, Ordering};

use hal::cpu::intr::IPL_TTY;
use hal::mem::malloc::{M_NOWAIT, MArc, MBox};
use hal::mem::pool::AnyArc;
use hal::sync::klock;
use hal::sync::mutex::Mutexed;
use sysdefs::base::errno::Errno;
use sysdefs::base::pod::AbiPod;
use sysdefs::base::types::Pid;
use sysdefs::dev::wscons::io::{
    WSDISPLAYIO_MODE_EMUL, WSDISPLAYIO_MODE_MAPPED, WSDISPLAYIO_SMODE, WSKBD_BELL_DOPERIOD,
    WSKBD_BELL_DOPITCH, WSKBD_LED_CAPS, WSKBD_LED_NUM, WSKBD_LED_SCROLL, WSKBDIO_COMPLEXBELL,
    WSKBDIO_GETLEDS, WSKBDIO_SETLEDS, WskbdBellData,
};
#[cfg(feature = "wsdisplay_compat_rawkbd")]
use sysdefs::dev::wscons::io::{WSKBD_RAW, WSKBD_TRANSLATED, WSKBDIO_GETMODE, WSKBDIO_SETMODE};
#[cfg(feature = "wsdisplay_compat_rawkbd")]
use sysdefs::dev::wscons::usl::{K_RAW, K_XLATE, KDGKBMODE, KDSKBMODE};
use sysdefs::dev::wscons::usl::{
    KD_GRAPHICS, KD_TEXT, KDDISABIO, KDENABIO, KDGETLED, KDMKTONE, KDSETLED, KDSETMODE, KDSETRAD,
    LED_CAP, LED_NUM, LED_SCR, VT_ACKACQ, VT_ACTIVATE, VT_AUTO, VT_FALSE, VT_GETACTIVE, VT_GETMODE,
    VT_GETSTATE, VT_OPENQRY, VT_PROCESS, VT_RELDISP, VT_SETMODE, VT_TRUE, VT_WAITACTIVE, VtMode,
    VtStat,
};
use sysdefs::file::fcntl::FWRITE;
use sysdefs::sig::signal::NSIG;

use crate::dev::device::M_DEVBUF;
use crate::dev::wscons::wsdisplay::{
    WsScreen, WsSwitchCb, WsdisplaySoftc, wsdisplay_getactivescreen, wsdisplay_internal_ioctl,
    wsdisplay_maxscreenidx, wsdisplay_screenstate, wsdisplay_switch, wsscreen_attach_sync,
    wsscreen_detach_sync, wsscreen_lookup_sync, wsscreen_switchwait,
};
use crate::proc::{ProcGlue, Thread, prfind};
use crate::sig::prsignal;
use crate::time::timeout::{KCLOCK_NONE, Timeout};

/// `SF_DETACHPENDING`.
const SF_DETACHPENDING: i32 = 1;
/// `SF_ATTACHPENDING`.
const SF_ATTACHPENDING: i32 = 2;

/// `WSCOMPAT_USL_SYNCTIMEOUT`: seconds (`wscompat_usl_synctimeout`).
const WSCOMPAT_USL_SYNCTIMEOUT: i32 = 5;

/// `PCVT_SYSBEEPF`: the PC speaker's timer frequency, for `KDMKTONE`'s pitch.
const PCVT_SYSBEEPF: i32 = 1_193_182;

/// `struct usl_syncdata`: the process that controls a screen's switches (`VT_PROCESS`).
#[allow(
    clippy::struct_field_names,
    reason = "struct usl_syncdata's member names, for grep-ability"
)]
pub struct UslSyncdata<G: ProcGlue> {
    /// `s_scr`: the screen, a handle until [`usl_sync_done`] lets it go.
    s_scr: Mutexed<Option<MArc<WsScreen<G>>>>,
    /// `s_process`: the process's address, compared, never followed.
    s_process: usize,
    /// `s_pid`.
    s_pid: Pid,
    /// `s_flags`: `SF_*`.
    s_flags: AtomicI32,
    /// `s_acqsig`.
    s_acqsig: i32,
    /// `s_relsig`.
    s_relsig: i32,
    /// `s_frsig`: unused.
    s_frsig: i32,
    /// `s_callback` with `s_cbarg`.
    s_callback: Mutexed<Option<WsSwitchCb>>,
    /// `s_attach_ch`.
    s_attach_ch: MBox<Timeout>,
    /// `s_detach_ch`.
    s_detach_ch: MBox<Timeout>,
}

impl<G: ProcGlue> UslSyncdata<G> {
    /// `s_flags & f`.
    fn pending(&self, f: i32) -> bool {
        self.s_flags.load(Ordering::Relaxed) & f != 0
    }

    /// `(*s_callback)(s_cbarg, error, waitok)` when there is one; its result is the next
    /// switch step's, which the C ignores here.
    fn callback(&self, error: Result<(), Errno>, waitok: bool) {
        let cb = *self.s_callback.lock();
        if let Some(cb) = cb {
            let _ = cb.call(error, waitok);
        }
    }
}

/// `*(long *)data`: the argument of an `_IO` command, the 8 bytes `sys_ioctl` stores (0
/// when the buffer is shorter).
fn long_arg(data: &[u8]) -> i64 {
    let mut b = [0u8; 8];
    let n = data.len().min(8);
    b[..n].copy_from_slice(&data[..n]);
    i64::from_ne_bytes(b)
}

/// `*(T *)data`: an ioctl's argument, `EINVAL` for a request too short.
fn arg<T: AbiPod>(data: &[u8]) -> Result<T, Errno> {
    hal::mem::pod::at(data, 0).ok_or(Errno::EINVAL)
}

/// `*(T *)data = v`: an ioctl's answer, `EINVAL` for a request too short.
fn ret<T: AbiPod>(data: &mut [u8], v: &T) -> Result<(), Errno> {
    if hal::mem::pod::put(data, 0, v) {
        Ok(())
    } else {
        Err(Errno::EINVAL)
    }
}

/// `usl_sync_init`: the process of thread `p` controls screen `scr`'s switches, signalled
/// with `acqsig` and `relsig`; `EBUSY` while another live process does.
fn usl_sync_init<G: ProcGlue>(
    scr: &MArc<WsScreen<G>>,
    p: &Thread<G>,
    acqsig: i32,
    relsig: i32,
    frsig: i32,
) -> Result<(), Errno> {
    let bad = |s: i32| s <= 0 || s >= NSIG;
    if bad(acqsig) || bad(relsig) || bad(frsig) {
        return Err(Errno::EINVAL);
    }
    let attach_ch = MBox::new(M_DEVBUF, M_NOWAIT, Timeout::unset()).ok_or(Errno::ENOMEM)?;
    let detach_ch = MBox::new(M_DEVBUF, M_NOWAIT, Timeout::unset()).ok_or(Errno::ENOMEM)?;
    let pr = p.process();
    let sd = MArc::new(
        M_DEVBUF,
        M_NOWAIT,
        UslSyncdata {
            s_scr: Mutexed::new(IPL_TTY, Some(scr.clone())),
            s_process: ptr::from_ref(pr).addr(),
            s_pid: pr.ps_pid,
            s_flags: AtomicI32::new(0),
            s_acqsig: acqsig,
            s_relsig: relsig,
            s_frsig: frsig,
            s_callback: Mutexed::new(IPL_TTY, None),
            s_attach_ch: attach_ch,
            s_detach_ch: detach_ch,
        },
    )
    .ok_or(Errno::ENOMEM)?;
    sd.s_attach_ch.set_shared(
        usl_attachtimeout::<G>,
        MArc::erase(sd.clone()),
        KCLOCK_NONE,
        0,
    );
    sd.s_detach_ch.set_shared(
        usl_detachtimeout::<G>,
        MArc::erase(sd.clone()),
        KCLOCK_NONE,
        0,
    );
    if let Err(e) = wsscreen_attach_sync(scr, sd.clone()) {
        // The record goes with its last handle: the timeouts' and the screen's let go.
        sd.s_attach_ch.clear();
        sd.s_detach_ch.clear();
        drop(sd.s_scr.lock().take());
        return Err(e);
    }
    Ok(())
}

/// `usl_sync_done`: the process lets the screen go: a pending detach is acknowledged, a
/// pending attach fails (`ENXIO`), the screen's record let go and the cycles broken.
pub fn usl_sync_done<G: ProcGlue>(sd: &UslSyncdata<G>) {
    if sd.pending(SF_DETACHPENDING) {
        let _ = sd.s_detach_ch.del();
        sd.callback(Ok(()), false);
    }
    if sd.pending(SF_ATTACHPENDING) {
        let _ = sd.s_attach_ch.del();
        sd.callback(Err(Errno::ENXIO), false);
    }
    let scr = sd.s_scr.lock().take();
    if let Some(scr) = scr {
        let _ = wsscreen_detach_sync(&scr);
    }
    sd.s_attach_ch.clear();
    sd.s_detach_ch.clear();
}

/// The process, found again by its pid, when it is still the one that took the screen
/// (`sd->s_process == prfind(sd->s_pid)`), a handle on it.
fn usl_process<G: ProcGlue>(sd: &UslSyncdata<G>) -> Option<crate::proc::ProcessRef<G>> {
    klock::kernel_assert_locked();
    let r = klock::reader();
    prfind::<G, _>(&r, sd.s_pid)
        .filter(|pr| ptr::from_ref(*pr).addr() == sd.s_process)
        .map(G::process_ref)
}

/// `usl_sync_check`: whether the process that took the screen is alive; a dead one's record
/// is done.
pub fn usl_sync_check<G: ProcGlue>(sd: &UslSyncdata<G>) -> bool {
    if usl_process(sd).is_some() {
        return true;
    }
    // usl_sync_check: process %d died
    usl_sync_done(sd);
    false
}

/// `usl_sync_get`: the screen's process, if one took it.
fn usl_sync_get<G: ProcGlue>(scr: &WsScreen<G>) -> Option<MArc<UslSyncdata<G>>> {
    wsscreen_lookup_sync(scr).ok()
}

/// Signal `sig` to the process, while it is the one that took the screen.
fn usl_signal<G: ProcGlue>(sd: &UslSyncdata<G>, sig: i32) {
    if let Some(pr) = usl_process(sd) {
        prsignal(&pr, sig);
    }
}

/// `usl_detachproc`: the switch away from the process's screen asks it to let go
/// (`s_relsig`); its `VT_RELDISP` or the timeout finishes the step through `callback`
/// (`EAGAIN`). A process gone lets the switch go on at once.
pub fn usl_detachproc<G: ProcGlue>(
    sd: &UslSyncdata<G>,
    _waitok: bool,
    callback: Option<WsSwitchCb>,
) -> Result<(), Errno> {
    if !usl_sync_check(sd) {
        return Ok(());
    }

    // we really need a callback
    let Some(callback) = callback else {
        return Err(Errno::EINVAL);
    };

    // Normally, this is called from the controlling process. It is supposed to reply with
    // a VT_RELDISP ioctl(), so it is not useful to tsleep() here.
    *sd.s_callback.lock() = Some(callback);
    sd.s_flags.fetch_or(SF_DETACHPENDING, Ordering::Relaxed);
    usl_signal(sd, sd.s_relsig);
    let _ = sd.s_detach_ch.as_pin().add_sec(WSCOMPAT_USL_SYNCTIMEOUT);

    Err(Errno::EAGAIN)
}

/// `usl_detachack`: the process's answer to the release (`VT_RELDISP`).
fn usl_detachack<G: ProcGlue>(sd: &UslSyncdata<G>, ack: bool) -> Result<(), Errno> {
    if !sd.pending(SF_DETACHPENDING) {
        // usl_detachack: not detaching
        return Err(Errno::EINVAL);
    }

    let _ = sd.s_detach_ch.del();
    sd.s_flags.fetch_and(!SF_DETACHPENDING, Ordering::Relaxed);

    sd.callback(if ack { Ok(()) } else { Err(Errno::EIO) }, true);

    Ok(())
}

/// `usl_detachtimeout`: the process did not answer the release in time.
fn usl_detachtimeout<G: ProcGlue>(arg: &AnyArc) {
    let Some(sd) = arg.downcast_ref::<UslSyncdata<G>>() else {
        return;
    };
    // usl_detachtimeout

    if !sd.pending(SF_DETACHPENDING) {
        // usl_detachtimeout: not detaching
        return;
    }

    sd.s_flags.fetch_and(!SF_DETACHPENDING, Ordering::Relaxed);

    sd.callback(Err(Errno::EIO), false);

    let _ = usl_sync_check(sd);
}

/// `usl_attachproc`: the switch to the process's screen tells it (`s_acqsig`); its
/// `VT_RELDISP VT_ACKACQ` or the timeout finishes the step through `callback` (`EAGAIN`).
pub fn usl_attachproc<G: ProcGlue>(
    sd: &UslSyncdata<G>,
    _waitok: bool,
    callback: Option<WsSwitchCb>,
) -> Result<(), Errno> {
    if !usl_sync_check(sd) {
        return Ok(());
    }

    // we really need a callback
    let Some(callback) = callback else {
        return Err(Errno::EINVAL);
    };

    *sd.s_callback.lock() = Some(callback);
    sd.s_flags.fetch_or(SF_ATTACHPENDING, Ordering::Relaxed);
    usl_signal(sd, sd.s_acqsig);
    let _ = sd.s_attach_ch.as_pin().add_sec(WSCOMPAT_USL_SYNCTIMEOUT);

    Err(Errno::EAGAIN)
}

/// `usl_attachack`: the process's acknowledgement of the screen (`VT_ACKACQ`).
fn usl_attachack<G: ProcGlue>(sd: &UslSyncdata<G>, ack: bool) -> Result<(), Errno> {
    if !sd.pending(SF_ATTACHPENDING) {
        // usl_attachack: not attaching
        return Err(Errno::EINVAL);
    }

    let _ = sd.s_attach_ch.del();
    sd.s_flags.fetch_and(!SF_ATTACHPENDING, Ordering::Relaxed);

    sd.callback(if ack { Ok(()) } else { Err(Errno::EIO) }, true);

    Ok(())
}

/// `usl_attachtimeout`: the process did not acknowledge the screen in time.
fn usl_attachtimeout<G: ProcGlue>(arg: &AnyArc) {
    let Some(sd) = arg.downcast_ref::<UslSyncdata<G>>() else {
        return;
    };
    // usl_attachtimeout

    if !sd.pending(SF_ATTACHPENDING) {
        // usl_attachtimeout: not attaching
        return;
    }

    sd.s_flags.fetch_and(!SF_ATTACHPENDING, Ordering::Relaxed);

    sd.callback(Err(Errno::EIO), false);

    let _ = usl_sync_check(sd);
}

/// `idx = *(long *)data - 1` into the C's `int`.
fn vt_index(data: &[u8]) -> i32 {
    long_arg(data).wrapping_sub(1) as i32
}

/// `wsdisplay_usl_ioctl1`: the USL ioctls of the display, before the screen's (`Ok(false)`:
/// not one of them).
pub fn wsdisplay_usl_ioctl1<G: ProcGlue>(
    sc: &WsdisplaySoftc<G>,
    cmd: u64,
    data: &mut [u8],
    flag: i32,
) -> Result<bool, Errno> {
    match cmd {
        VT_OPENQRY => {
            let maxidx = wsdisplay_maxscreenidx(sc);
            for idx in 0..=maxidx {
                if wsdisplay_screenstate(sc, idx).is_ok() {
                    ret(data, &(idx + 1))?;
                    return Ok(true);
                }
            }
            Err(Errno::ENXIO)
        }
        VT_GETACTIVE => {
            let idx = wsdisplay_getactivescreen(sc);
            ret(data, &(idx + 1))?;
            Ok(true)
        }
        VT_ACTIVATE => {
            if flag & FWRITE == 0 {
                return Err(Errno::EACCES);
            }
            let idx = vt_index(data);
            if idx < 0 {
                return Err(Errno::EINVAL);
            }
            wsdisplay_switch(sc, idx, true).map(|()| true)
        }
        VT_WAITACTIVE => {
            if flag & FWRITE == 0 {
                return Err(Errno::EACCES);
            }
            let idx = vt_index(data);
            if idx < 0 {
                return Err(Errno::EINVAL);
            }
            wsscreen_switchwait(sc, idx).map(|()| true)
        }
        VT_GETSTATE => {
            let mut ss = arg::<VtStat>(data)?;
            let idx = wsdisplay_getactivescreen(sc);
            ss.v_active = (idx + 1) as u16;
            ss.v_state = 0;
            let maxidx = wsdisplay_maxscreenidx(sc);
            for idx in 0..=maxidx {
                if wsdisplay_screenstate(sc, idx) == Err(Errno::EBUSY) {
                    ss.v_state |= 1 << (idx + 1);
                }
            }
            ret(data, &ss)?;
            Ok(true)
        }
        _ => Ok(false),
    }
}

/// `KDMKTONE`'s bell from its argument `d`: the period (ms) in the high half, the PC
/// timer's divisor in the low half; 0 the default bell.
fn usl_mktone(d: i32) -> WskbdBellData {
    let mut bd = WskbdBellData::default();
    if d != 0 {
        if d >> 16 != 0 {
            bd.which = WSKBD_BELL_DOPERIOD;
            bd.period = (d >> 16) as u32; // ms
        }
        if d & 0xffff != 0 {
            bd.which |= WSKBD_BELL_DOPITCH;
            bd.pitch = (PCVT_SYSBEEPF / (d & 0xffff)) as u32; // Hz
        }
    }
    bd
}

/// `KDSETLED`'s `LED_*` bits as wskbd's `WSKBD_LED_*`.
fn usl_led_to_wskbd(d: i32) -> i32 {
    let mut leds = 0;
    if d & LED_CAP != 0 {
        leds |= WSKBD_LED_CAPS;
    }
    if d & LED_NUM != 0 {
        leds |= WSKBD_LED_NUM;
    }
    if d & LED_SCR != 0 {
        leds |= WSKBD_LED_SCROLL;
    }
    leds
}

/// `KDGETLED`'s answer: wskbd's `WSKBD_LED_*` bits as `LED_*`.
fn usl_wskbd_to_led(leds: i32) -> i32 {
    let mut d = 0;
    if leds & WSKBD_LED_CAPS != 0 {
        d |= LED_CAP;
    }
    if leds & WSKBD_LED_NUM != 0 {
        d |= LED_NUM;
    }
    if leds & WSKBD_LED_SCROLL != 0 {
        d |= LED_SCR;
    }
    d
}

/// `wsdisplay_usl_ioctl2`: the USL ioctls of screen `scr` (`Ok(false)`: not one of them),
/// the keyboard and mode ones converted to wsdisplay's and the keyboards' ioctls.
pub fn wsdisplay_usl_ioctl2<G: ProcGlue>(
    sc: &WsdisplaySoftc<G>,
    scr: &MArc<WsScreen<G>>,
    cmd: u64,
    data: &mut [u8],
    flag: i32,
    p: &Thread<G>,
) -> Result<bool, Errno> {
    let writes = flag & FWRITE != 0;
    // The converted request and its argument (the C's `req` and `arg`).
    let mut buf = [0u8; size_of::<WskbdBellData>()];
    let (req, len) = match cmd {
        VT_SETMODE => {
            if !writes {
                return Err(Errno::EACCES);
            }
            let newmode = arg::<VtMode>(data)?;
            if newmode.mode == VT_PROCESS {
                usl_sync_init(
                    scr,
                    p,
                    i32::from(newmode.acqsig),
                    i32::from(newmode.relsig),
                    i32::from(newmode.frsig),
                )?;
            } else if let Some(sd) = usl_sync_get(scr) {
                usl_sync_done(&sd);
            }
            return Ok(true);
        }
        VT_GETMODE => {
            let mut cmode = arg::<VtMode>(data)?;
            match usl_sync_get(scr) {
                Some(sd) => {
                    cmode.mode = VT_PROCESS;
                    cmode.relsig = sd.s_relsig as i16;
                    cmode.acqsig = sd.s_acqsig as i16;
                    cmode.frsig = sd.s_frsig as i16;
                }
                None => cmode.mode = VT_AUTO,
            }
            ret(data, &cmode)?;
            return Ok(true);
        }
        VT_RELDISP => {
            if !writes {
                return Err(Errno::EACCES);
            }
            let d = long_arg(data) as i32;
            let sd = usl_sync_get(scr).ok_or(Errno::EINVAL)?;
            return match d {
                VT_FALSE | VT_TRUE => usl_detachack(&sd, d == VT_TRUE).map(|()| true),
                VT_ACKACQ => usl_attachack(&sd, true).map(|()| true),
                _ => Err(Errno::EINVAL),
            };
        }

        KDENABIO | KDDISABIO => {
            if !writes {
                return Err(Errno::EACCES);
            }
            // This is a lie, but non-x86 platforms are not supposed to issue these ioctls
            // anyway.
            return Ok(true);
        }

        KDSETRAD => {
            if !writes {
                return Err(Errno::EACCES);
            }
            // XXX ignore for now
            return Ok(true);
        }

        // the following are converted to wsdisplay ioctls
        KDSETMODE => {
            if !writes {
                return Err(Errno::EACCES);
            }
            let mode = match long_arg(data) as i32 {
                KD_GRAPHICS => WSDISPLAYIO_MODE_MAPPED,
                KD_TEXT => WSDISPLAYIO_MODE_EMUL,
                _ => return Err(Errno::EINVAL),
            };
            buf[..4].copy_from_slice(&mode.to_ne_bytes());
            (WSDISPLAYIO_SMODE, 4)
        }
        KDMKTONE => {
            if !writes {
                return Err(Errno::EACCES);
            }
            let bd = usl_mktone(long_arg(data) as i32);
            ret(&mut buf, &bd)?;
            (WSKBDIO_COMPLEXBELL, size_of::<WskbdBellData>())
        }
        KDSETLED => {
            if !writes {
                return Err(Errno::EACCES);
            }
            let leds = usl_led_to_wskbd(long_arg(data) as i32);
            buf[..4].copy_from_slice(&leds.to_ne_bytes());
            (WSKBDIO_SETLEDS, 4)
        }
        KDGETLED => (WSKBDIO_GETLEDS, 4),
        #[cfg(feature = "wsdisplay_compat_rawkbd")]
        KDSKBMODE => {
            if !writes {
                return Err(Errno::EACCES);
            }
            let mode = match long_arg(data) as i32 {
                K_RAW => WSKBD_RAW,
                K_XLATE => WSKBD_TRANSLATED,
                _ => return Err(Errno::EINVAL),
            };
            buf[..4].copy_from_slice(&mode.to_ne_bytes());
            (WSKBDIO_SETMODE, 4)
        }
        #[cfg(feature = "wsdisplay_compat_rawkbd")]
        KDGKBMODE => (WSKBDIO_GETMODE, 4),
        _ => return Ok(false),
    };

    if !wsdisplay_internal_ioctl(sc, scr, req, &mut buf[..len], flag, Some(p))? {
        return Ok(false);
    }

    let intarg = arg::<i32>(&buf)?;
    match cmd {
        KDGETLED => ret(data, &usl_wskbd_to_led(intarg))?,
        #[cfg(feature = "wsdisplay_compat_rawkbd")]
        KDGKBMODE => ret(data, &(if intarg == WSKBD_RAW { K_RAW } else { K_XLATE }))?,
        _ => {}
    }

    Ok(true)
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
pub(crate) mod tests {
    // Host tests of the USL compatibility: the `_IO` argument, the bell and the LEDs, and a
    // `VT_PROCESS` process on wsdisplay's test display (units 12 to 14): a switch released
    // and acquired by its `VT_RELDISP` answers, a release that times out on the wheel and a
    // process that exits after it, and a process let go of in the middle of a switch, each
    // ending with the record's cycle with its screen broken (the handles counted back).

    use std::sync::MutexGuard;

    use sysdefs::sig::signal::{SIGUSR1, SIGUSR2, sigmask};

    use super::*;
    use crate::dev::wscons::wsdisplay::SC_SWITCHPENDING;
    use crate::dev::wscons::wsdisplay::tests::{Fixture, Sc};
    use crate::file::event::tests::{Kg, T, setup};

    /// The timeout wheel, the tests' that tick it: a test here leaves a timeout pending
    /// while a ticking one could run it early.
    fn wheel() -> MutexGuard<'static, ()> {
        let g = crate::time::timeout::tests::LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        crate::time::timeout::startup(100, 10_000, 10_000_000);
        g
    }

    /// A thread of process `pid` on its process's list, where a process signal finds it,
    /// with the signal actions set up.
    pub(crate) fn process(pid: i32) -> T {
        let p = setup(pid);
        crate::sig::test_sigacts(p.process());
        crate::sig::siginit(p.process());
        {
            let pr = p.process();
            let mut g = pr.ps_mtx.lock();
            pr.ps_threads
                .insert_tail(&mut g, hal::ds::pin::pin_static(p));
        }
        p.process().ps_threadcnt.set(1);
        p
    }

    /// Whether signal `sig` is pending for `p`'s process, taken off when it is.
    pub(crate) fn take_signal(p: T, sig: i32) -> bool {
        let m = sigmask(sig);
        let pr = p.process();
        let pending =
            (pr.ps_siglist.load(Ordering::Relaxed) | p.p_siglist.load(Ordering::Relaxed)) & m != 0;
        pr.ps_siglist.fetch_and(!m, Ordering::Relaxed);
        p.p_siglist.fetch_and(!m, Ordering::Relaxed);
        pending
    }

    /// `ioctl(VT_SETMODE)` on `scr` by `p`: `VT_PROCESS` released by `SIGUSR1`, acquired by
    /// `SIGUSR2`, or `VT_AUTO`.
    fn setmode(sc: &Sc, scr: &MArc<WsScreen<Kg>>, p: T, mode: u8) -> Result<bool, Errno> {
        let m = VtMode {
            mode,
            waitv: 0,
            relsig: SIGUSR1 as i16,
            acqsig: SIGUSR2 as i16,
            frsig: SIGUSR1 as i16,
        };
        let mut data = [0u8; size_of::<VtMode>()];
        ret(&mut data, &m).unwrap();
        wsdisplay_usl_ioctl2(sc, scr, VT_SETMODE, &mut data, FWRITE, p)
    }

    /// `ioctl(VT_RELDISP, d)` on `scr` by `p`.
    fn reldisp(sc: &Sc, scr: &MArc<WsScreen<Kg>>, p: T, d: i32) -> Result<bool, Errno> {
        let mut data = i64::from(d).to_ne_bytes();
        wsdisplay_usl_ioctl2(sc, scr, VT_RELDISP, &mut data, FWRITE, p)
    }

    /// The process's record on `scr`, with the screen's handles and the record's counted:
    /// the screen's slot and its two timeouts hold the record, the record holds the screen.
    fn record(scr: &MArc<WsScreen<Kg>>, scr_refs: usize) -> MArc<UslSyncdata<Kg>> {
        let sd = usl_sync_get(scr).expect("a VT_PROCESS record");
        assert_eq!(
            MArc::count(&sd),
            4,
            "the screen, two timeouts and this handle"
        );
        assert_eq!(
            MArc::count(scr),
            scr_refs + 1,
            "the record holds its screen"
        );
        sd
    }

    /// The record let go of: no handle but `sd`, the screen's handles as before it.
    fn assert_done(sd: &MArc<UslSyncdata<Kg>>, scr: &MArc<WsScreen<Kg>>, scr_refs: usize) {
        assert!(usl_sync_get(scr).is_none());
        assert!(sd.s_scr.lock().is_none());
        assert!(!sd.s_attach_ch.pending() && !sd.s_detach_ch.pending());
        assert_eq!(MArc::count(sd), 1, "the cycle is broken");
        assert_eq!(MArc::count(scr), scr_refs, "the screen's handles are back");
    }

    #[test]
    fn long_argument_of_io_commands() {
        assert_eq!(long_arg(&3i64.to_ne_bytes()), 3);
        assert_eq!(long_arg(&(-1i64).to_ne_bytes()), -1);
        assert_eq!(long_arg(&[]), 0);
        // The C's `int idx = *(long *)data - 1`: the low 32 bits.
        assert_eq!(vt_index(&1i64.to_ne_bytes()), 0);
        assert_eq!(vt_index(&0i64.to_ne_bytes()), -1);
        assert_eq!(vt_index(&0x1_0000_0001i64.to_ne_bytes()), 0);
    }

    #[test]
    fn sync_timeout_is_the_c_default() {
        assert_eq!(WSCOMPAT_USL_SYNCTIMEOUT, 5);
    }

    #[test]
    fn mktone_period_and_pitch() {
        // 0: the default bell.
        assert_eq!(usl_mktone(0), WskbdBellData::default());
        // 100 ms at divisor 1193 (1000 Hz).
        let bd = usl_mktone((100 << 16) | 1193);
        assert_eq!(bd.which, WSKBD_BELL_DOPERIOD | WSKBD_BELL_DOPITCH);
        assert_eq!(bd.period, 100);
        assert_eq!(bd.pitch, 1000);
        // A pitch alone, and a period alone.
        let bd = usl_mktone(1193);
        assert_eq!((bd.which, bd.period), (WSKBD_BELL_DOPITCH, 0));
        let bd = usl_mktone(50 << 16);
        assert_eq!(
            (bd.which, bd.period, bd.pitch),
            (WSKBD_BELL_DOPERIOD, 50, 0)
        );
    }

    #[test]
    fn led_bits_both_ways() {
        for d in 0..8 {
            assert_eq!(usl_wskbd_to_led(usl_led_to_wskbd(d)), d);
        }
        assert_eq!(
            usl_led_to_wskbd(LED_CAP | LED_SCR),
            WSKBD_LED_CAPS | WSKBD_LED_SCROLL
        );
        assert_eq!(usl_wskbd_to_led(WSKBD_LED_NUM), LED_NUM);
    }

    #[test]
    fn a_process_screen_is_released_and_acquired_by_its_answers() {
        let _w = wheel();
        let p = process(130);
        let f = Fixture::new(12, 2);
        let sc = &*f.sc;
        let (s0, s1) = (f.scr(0), f.scr(1));
        let (refs0, refs1) = (MArc::count(&s0), MArc::count(&s1));

        // The process takes both screens.
        assert_eq!(setmode(sc, &s0, p, VT_PROCESS), Ok(true));
        assert_eq!(setmode(sc, &s1, p, VT_PROCESS), Ok(true));
        let (sd0, sd1) = (record(&s0, refs0), record(&s1, refs1));
        // A live process holds its screen: another may not take it.
        assert_eq!(setmode(sc, &s0, p, VT_PROCESS), Err(Errno::EBUSY));

        // The switch asks the process to release screen 0 and waits for its answer.
        assert_eq!(wsdisplay_switch(sc, 1, true), Ok(()));
        assert!(sc.flag(SC_SWITCHPENDING));
        assert_eq!(wsdisplay_getactivescreen(sc), 0);
        assert!(take_signal(p, SIGUSR1), "the release signal");
        assert!(sd0.s_detach_ch.pending());
        // An acquire answer while releasing: not attaching.
        assert_eq!(reldisp(sc, &s0, p, VT_ACKACQ), Err(Errno::EINVAL));

        // VT_RELDISP VT_TRUE: screen 1 is shown and its process told to acquire it.
        assert_eq!(reldisp(sc, &s0, p, VT_TRUE), Ok(true));
        assert!(!sd0.s_detach_ch.pending());
        assert_eq!(wsdisplay_getactivescreen(sc), 1);
        assert!(sc.flag(SC_SWITCHPENDING), "waiting for the acquire");
        assert!(take_signal(p, SIGUSR2), "the acquire signal");
        assert!(sd1.s_attach_ch.pending());

        // VT_RELDISP VT_ACKACQ ends the switch; a second answer finds nothing pending.
        assert_eq!(reldisp(sc, &s1, p, VT_ACKACQ), Ok(true));
        assert!(!sc.flag(SC_SWITCHPENDING));
        assert!(!sd1.s_attach_ch.pending());
        assert_eq!(reldisp(sc, &s1, p, VT_ACKACQ), Err(Errno::EINVAL));
        assert_eq!(reldisp(sc, &s1, p, VT_TRUE), Err(Errno::EINVAL));

        // Back to 0, the release refused (VT_FALSE): the switch fails, screen 1 stays.
        assert_eq!(wsdisplay_switch(sc, 0, true), Ok(()));
        assert!(take_signal(p, SIGUSR1));
        assert_eq!(reldisp(sc, &s1, p, VT_FALSE), Ok(true));
        assert!(!sc.flag(SC_SWITCHPENDING));
        assert_eq!(wsdisplay_getactivescreen(sc), 1);
        assert!(!take_signal(p, SIGUSR2), "screen 0 was not acquired");

        // VT_AUTO lets both screens go: the cycles are broken.
        assert_eq!(setmode(sc, &s0, p, VT_AUTO), Ok(true));
        assert_eq!(setmode(sc, &s1, p, VT_AUTO), Ok(true));
        assert_done(&sd0, &s0, refs0);
        assert_done(&sd1, &s1, refs1);
        // VT_RELDISP with no process: EINVAL.
        assert_eq!(reldisp(sc, &s1, p, VT_TRUE), Err(Errno::EINVAL));
    }

    #[test]
    fn a_release_unanswered_times_out_and_a_process_gone_is_let_go() {
        let _w = wheel();
        let p = process(131);
        let f = Fixture::new(13, 2);
        let sc = &*f.sc;
        let s0 = f.scr(0);
        let refs0 = MArc::count(&s0);
        assert_eq!(setmode(sc, &s0, p, VT_PROCESS), Ok(true));
        let sd = record(&s0, refs0);

        // No answer: after WSCOMPAT_USL_SYNCTIMEOUT seconds the wheel runs the detach
        // timeout, which fails the switch (EIO); the live process keeps its screen.
        assert_eq!(wsdisplay_switch(sc, 1, true), Ok(()));
        assert!(take_signal(p, SIGUSR1));
        let hz = crate::time::timeout::hz();
        let mut ticks = 0;
        while sd.s_detach_ch.pending() && ticks < 2 * WSCOMPAT_USL_SYNCTIMEOUT * hz {
            crate::time::timeout::tick_once();
            ticks += 1;
        }
        assert!(!sd.s_detach_ch.pending(), "the timeout ran");
        assert!(
            ticks >= WSCOMPAT_USL_SYNCTIMEOUT * hz,
            "not before its time: {ticks}"
        );
        assert!(!sc.flag(SC_SWITCHPENDING));
        assert_eq!(wsdisplay_getactivescreen(sc), 0);
        assert!(!sd.pending(SF_DETACHPENDING));
        assert!(MArc::ptr_eq(&usl_sync_get(&s0).expect("kept"), &sd));
        // An answer after the timeout: not detaching.
        assert_eq!(reldisp(sc, &s0, p, VT_TRUE), Err(Errno::EINVAL));

        // The process exits (off its pid chain): the next switch finds it gone, lets its
        // record go and goes on at once.
        {
            let t = Kg::tables();
            let mut w = klock::witness();
            t.pidhash(p.process().ps_pid).remove(&mut w, p.process());
        }
        assert_eq!(wsdisplay_switch(sc, 1, true), Ok(()));
        assert!(!sc.flag(SC_SWITCHPENDING));
        assert_eq!(wsdisplay_getactivescreen(sc), 1);
        assert!(!take_signal(p, SIGUSR1), "a process gone is not signalled");
        assert_done(&sd, &s0, refs0);
    }

    #[test]
    fn a_process_let_go_in_the_middle_of_a_switch_lets_it_finish() {
        let _w = wheel();
        let p = process(132);
        let f = Fixture::new(14, 2);
        let sc = &*f.sc;
        let (s0, s1) = (f.scr(0), f.scr(1));
        let (refs0, refs1) = (MArc::count(&s0), MArc::count(&s1));
        assert_eq!(setmode(sc, &s0, p, VT_PROCESS), Ok(true));
        assert_eq!(setmode(sc, &s1, p, VT_PROCESS), Ok(true));
        let (sd0, sd1) = (record(&s0, refs0), record(&s1, refs1));

        // The release is pending when the process lets screen 0 go (its last close of the
        // screen, as it exits): the release counts as given and the switch goes on.
        assert_eq!(wsdisplay_switch(sc, 1, true), Ok(()));
        assert!(sd0.pending(SF_DETACHPENDING));
        usl_sync_done(&sd0);
        assert_done(&sd0, &s0, refs0);
        assert_eq!(wsdisplay_getactivescreen(sc), 1);
        assert!(sd1.pending(SF_ATTACHPENDING), "screen 1's process told");

        // The acquire is pending when it lets screen 1 go: the switch ends with ENXIO and,
        // the old screen let go of, goes back to screen 0.
        usl_sync_done(&sd1);
        assert_done(&sd1, &s1, refs1);
        assert!(!sc.flag(SC_SWITCHPENDING));
        assert_eq!(wsdisplay_getactivescreen(sc), 0);
    }
}
/* </TESTS> */
