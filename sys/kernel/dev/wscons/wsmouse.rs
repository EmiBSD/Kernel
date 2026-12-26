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
 * Copyright (c) 1996, 1997 Christopher G. Demetriou.  All rights reserved.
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
 *      This product includes software developed by Christopher G. Demetriou
 *	for the NetBSD Project.
 * 4. The name of the author may not be used to endorse or promote products
 *    derived from this software without specific prior written permission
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
 */

/*
 * Copyright (c) 1992, 1993
 *	The Regents of the University of California.  All rights reserved.
 *
 * This software was developed by the Computer Systems Engineering group
 * at Lawrence Berkeley Laboratory under DARPA contract BG 91-66 and
 * contributed to Berkeley.
 *
 * All advertising materials mentioning features or use of this software
 * must display the following acknowledgement:
 *	This product includes software developed by the University of
 *	California, Lawrence Berkeley Laboratory.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 * 3. Neither the name of the University nor the names of its contributors
 *    may be used to endorse or promote products derived from this software
 *    without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE REGENTS AND CONTRIBUTORS ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL THE REGENTS OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 *
 *	@(#)ms.c	8.1 (Berkeley) 6/11/93
 */

/*
 * Copyright (c) 2015, 2016 Ulf Brosziewski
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
 * Copyright (c) 1996, 1997 Christopher G. Demetriou.  All rights reserved.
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
 *      This product includes software developed by Christopher G. Demetriou
 *	for the NetBSD Project.
 * 4. The name of the author may not be used to endorse or promote products
 *    derived from this software without specific prior written permission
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
 */

/*
 * Copyright (c) 2015, 2016 Ulf Brosziewski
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
//! `wsmouse(4)`: the wscons mouse driver (`wsmouse* at ums? mux 0`, `/dev/wsmouse*`), with
//! `<dev/wscons/wsmousevar.h>`, the interface between mouse drivers and it. Turns the input
//! a mouse or touchpad driver reports into `wscons_event`s for the reader of the mouse or of
//! the mux it is in.
//!
//! Upstream: sys/dev/wscons/wsmouse.c @ 3ce1f3f79392
//! Upstream: sys/dev/wscons/wsmousevar.h @ 3ce1f3f79392
//! LZ: sys/dev/wscons/wsmouse.rs@e8249449d905
//! LZ: sys/dev/wscons/wsmousevar.rs@e8249449d905
//!
//! A mouse driver (`ums(4)`, `pms(4)`, a touchpad driver) attaches a `wsmouse` child with a
//! [`WsMouseArgs`] ([`Aux::Typed`]), which joins the mux its `mux` locator names (`mux 0`,
//! `/dev/wsmouse`). The driver reports its input with [`wsmouse_buttons`],
//! [`wsmouse_motion`], [`wsmouse_position`], [`wsmouse_touch`], [`wsmouse_mtstate`],
//! [`wsmouse_mtframe`] or [`wsmouse_set`], and ends each report with
//! [`wsmouse_input_sync`] (or reports a whole frame with [`wsmouse_input_frame`] or
//! [`wsmouse_touch_frame`], the C's `WSMOUSE_INPUT` and `WSMOUSE_TOUCH`): multitouch
//! state becomes single-touch and pointer state (the pointer-controlling slot of
//! [`wsmouse_ptr_ctrl`]), a touchpad in compat mode goes through `wstpad.rs`, and what
//! changed becomes button, motion (scaled, inverted, swapped), scroll and touch events,
//! closed by a `WSCONS_EVENT_SYNC`, in the queue of whoever has the mouse open (directly or
//! through its mux). A full queue drops the frame and sets `RESYNC`, so the next one reports
//! the absolute position again. `WSMOUSEIO_GETPARAMS` and `WSMOUSEIO_SETPARAMS` read and
//! change the filters ([`wsmouse_get_params`], [`wsmouse_set_params`]).
//!
//! Uncalled until the image flips to it (N7.9b5): `bsd`'s copies attach the mice until
//! then.
//!
//! ## Deviations
//! - The kernel configuration is GENERIC's: `NWSMUX > 0` (the mux paths are compiled).
//! - `wsmouseread` answers `EINVAL` for a mouse without a queue in every build; only its
//!   message is behind the `diagnostic` feature. Without `DIAGNOSTIC` the C goes on to
//!   `wsevent_read` with a NULL `me_evp` (`wsmouse.c:406`).
//! - The entry points answer `ENXIO` for a minor without a mouse where the C indexes
//!   `wsmouse_cd.cd_devs` unchecked (only `wsmouseopen` checks there).
//! - Arithmetic on the values a device or a user gives (coordinates and their deltas, the
//!   scale and inversion filters, the tracking distance, the `WSMOUSEIO_SETPARAMS` values)
//!   never traps: the C's `int` arithmetic overflows there (undefined, wrapping on the
//!   machines OpenBSD runs on). The coordinate bookkeeping (`set_x`, `set_y`, the
//!   inversions, `WSMOUSE_REL_X`/`Y`) wraps as the C's machines do; the products that
//!   scale a value (`scale`, the X/Y ratio of `wsmouse_configure`, the squared distances of
//!   `wsmouse_mtframe` and its `tracking_maxdist`) are computed wide and saturated at
//!   `INT_MAX`, so they differ from the C only where its `int` overflows (a squared
//!   distance past `INT_MAX`, `wsmouse.c:1344`, `:1353`, `:1363`); `wsmouse_matching`'s
//!   sums wrap as the C's do above its exact range (`INT_MAX / 2`, `wsmouse.c:1250`), and
//!   no input of `0 ..= INT_MAX` makes it index out of bounds; `wsmouse_hysteresis`
//!   compares the magnitudes wide (`abs(INT_MIN)`, `wsmouse.c:862`). Every value the C's
//!   `int` holds gives the C's result.
//! - `wsmouse_param_ioctl` copies the values out after the input's lock is left (the C
//!   calls `copyout` at `spltty`, `wsmouse.c:473`): a copy to the user may fault and sleep,
//!   which a mutex may not.
//! - `struct wsmouse_accessops`' `ioctl` takes no `struct proc *`: no mouse driver reads it
//!   (`ums_ioctl` hands it to `uhidev_ioctl`, which ignores it for the requests a mouse
//!   gets).
//!
//! ## Redesign
//! - N8.8b: [`WsmouseDev`] is its row of the device switch, its entries the functions
//!   below.
//! - `struct wsmouse_accessops` with its `accesscookie` -> the [`WsMouse`] trait, given as a
//!   value: the parent's [`WsMouseArgs::ops`] makes it for the attaching child from the
//!   parent's node, and the softc owns it (a `bsd` driver's table and cookie reach it through
//!   an adapter at N7.9b5). `struct wsmousedev_attach_args` is [`WsMouseArgs`], read from
//!   [`Aux::Typed`]; `wsmousedevcf_mux` is the row's locator [`WSMOUSEDEVCF_MUX`].
//! - `wsmouse_srcops` and the casts between `struct device`, `struct wsevsrc` and the softc
//!   -> the softc implements [`WsSource`]; a mux holds it as a counted handle
//!   ([`WsevsrcRef::of`]).
//! - `sc_input` is in a `Mutexed` at `IPL_TTY` (U67), with beside it a counted handle of the
//!   queue the input goes to (the C's `input->evar`, a pointer to `sc_base.me_evp`): the
//!   driver's reports, the sync, the tap timeout and the parameter ioctls take that lock
//!   where the C relies on `spltty` and the kernel lock; LZ's `UnsafeCell` with a busy flag
//!   is gone. The handle is lent from the open to the close, set and cleared with
//!   `me_evp` ([`WsmouseSoftc::set_evp`]), so the sync does not take the source's links
//!   lock to find its queue. The lock is never held across an allocation, a copy to or
//!   from the user, a sleep or a driver's operation: what `wsmouse_configure` and
//!   `wsmouse_mt_init` allocate (the slots, the tracking matrix, the touchpad state and its
//!   timeout) is made before the lock is taken and installed under it ([`MtMem`],
//!   `wstpad.rs`'s `wstpad_alloc`), and the tap timeout is stopped after it is left.
//! - The driver interface takes the child's node (`&DevRef`) and is generic over the
//!   process glue (`G: ProcGlue`, scaffolding while `bsd` lives); its bodies are methods of
//!   [`WsmouseInput`] named without the `wsmouse_` prefix (`WsmouseInput::touch`), so one
//!   report calling another (`wsmouse_set` -> `wsmouse_position`) does not take the lock
//!   twice. `WSMOUSE_INPUT` and `WSMOUSE_TOUCH` are [`wsmouse_input_frame`] and
//!   [`wsmouse_touch_frame`], one lock for the report and its sync; a driver whose report
//!   is another sequence of calls (hidms(4)'s absolute positions before `WSMOUSE_INPUT`,
//!   uwacom(4)'s position and buttons) writes it under one lock too, through
//!   [`wsmouse_frame`] (N7.10b).
//! - `wsmouse_input_sync`'s and `wstpad_tap_timeout`'s frame is written under one guard of
//!   the queue's ring ([`WsBatch`](crate::dev::wscons::wsevent::WsBatch)); the C takes `ws_mtx` to read `ws_put`, once per event
//!   to read `ws_get`, and once to publish. A full ring drops the frame as the C's.
//! - Lock order: the input's mutex (`IPL_TTY`), then the queue's ring mutex inside it, and
//!   nothing else. The readers' wakeup (`wsevent_wakeup`: `selwakeup`, the knotes, and
//!   `pgsigio`, which takes the kernel lock) runs after the input's lock is left
//!   (`sync_and_wake`, the end of `wstpad_tap_timeout`), with a counted handle of the queue
//!   cloned under it: the C wakes at `spltty` with no mutex held (`wsmouse.c:1197`,
//!   `wstpad.c:948`), and a kernel lock taken under the input's mutex would deadlock
//!   against a holder of the kernel lock that reports or fires the tap timeout.
//! - The cost against the C: a report (`wsmouse_buttons`, ..) takes the input's lock once
//!   where the C's driver is already at `spltty`; a sync takes it once and the ring's guard
//!   once (the C: `ws_mtx` 2 + n times for n events), then `wsevent_wakeup`'s two as the
//!   C's; a published frame also counts the queue's handle in and out (one atomic pair, no
//!   lock) to wake it with the input's lock left. `wsmouse_input_frame` and `wsmouse_touch_frame` take the input's lock once for
//!   what the C's macros do in three or four calls. `wsmouse_configure` and
//!   `wsmouse_mt_init` take it twice (a look, then the install), at attach time.
//! - `sc_refcnt` and `sc_dying` are atomics (the read and ioctl paths count themselves in
//!   and out without a lock, the C's kernel lock); the detach's wait channel is the
//!   softc's address, as the C's.
//! - `enum wsmouseval` and `enum wsmousehw_type` are `i32` constants of the C's names
//!   ([`Wsmouseval`], [`WsmousehwType`]), the `int`s they are in C; `WSMOUSE_IS_MT_CODE`
//!   is [`wsmouse_is_mt_code`].
//! - `wsmouse_mt_init`'s and `wsmouse_configure`'s -1 are `Err(EINVAL)`;
//!   `wsmouse_set_mode` returns `false` for the C's -1 (an unknown mode). `wsmouse_mtframe`
//!   takes the points as a slice. `wsmouse_get_hw` returns a copy of the hardware
//!   description, and a driver fills it with [`wsmouse_set_hw`], a closure run under the
//!   input's lock: the C's pointer, kept by its drivers across `wsmouse_configure`, would
//!   be a guard of that lock held into the configuration and the driver's own code.
//! - N7.14b (U92, U493): `wsmouse_ca` is a [`Driver`] on the `wsmousedev` attribute's bus,
//!   [`WsMouseDev`], whose arguments are [`WsMouseArgs`]; its `Typed` static is the machine's
//!   (`kernel::dev::arm64::ioconf`), which both `wsmouse` rows name. The softc's own `M_NOWAIT` blocks are made
//!   in `softc()`, which panics with `config_make_softc`'s text when one fails, then `Typed`'s
//!   block, as the hand-written `make_softc` did.

use alloc::boxed::Box;
use core::marker::PhantomData;
use core::ptr;
use core::sync::atomic::{AtomicBool, AtomicI32, Ordering};

use hal::cpu::intr::IPL_TTY;
use hal::mem::malloc::{M_NOWAIT, M_WAITOK, MArc, MArray};
use hal::mem::pool::AnyArc;
use hal::sync::mutex::{Mutexed, MutexedGuard};
use hal::sync::once::OnceStatic;
use hal::user::UserPtr;
use sysdefs::base::errno::Errno;
use sysdefs::base::param::PZERO;
use sysdefs::base::pod::AbiPod;
use sysdefs::base::types::{Dev, minor};
use sysdefs::dev::termios::{TIOCGPGRP, TIOCSPGRP};
use sysdefs::dev::wscons::io::{
    WSCONS_EVENT_SYNC, WSCONS_EVENT_TOUCH_RESET, WSCONS_EVENT_TOUCH_WIDTH, WSMOUSE_COMPAT,
    WSMOUSE_NATIVE, WSMOUSECFG_DECELERATION, WSMOUSECFG_DX_MAX, WSMOUSECFG_DX_SCALE,
    WSMOUSECFG_DY_MAX, WSMOUSECFG_DY_SCALE, WSMOUSECFG_LOG_EVENTS, WSMOUSECFG_LOG_INPUT,
    WSMOUSECFG_MAX, WSMOUSECFG_PRESSURE_HI, WSMOUSECFG_PRESSURE_LO, WSMOUSECFG_REVERSE_SCROLLING,
    WSMOUSECFG_SMOOTHING, WSMOUSECFG_STRONG_HYSTERESIS, WSMOUSECFG_SWAPXY, WSMOUSECFG_TRKMAXDIST,
    WSMOUSECFG_X_HYSTERESIS, WSMOUSECFG_X_INV, WSMOUSECFG_Y_HYSTERESIS, WSMOUSECFG_Y_INV,
    WSMOUSEIO_GETPARAMS, WSMOUSEIO_SETPARAMS, WSMUX_MOUSE, WsconsEvent, WsmouseParam,
    WsmouseParameters,
};
use sysdefs::file::fcntl::{FREAD, FWRITE};
use sysdefs::file::filio::{FIOASYNC, FIOGETOWN, FIOSETOWN};
use sysdefs::time::_time::Timespec;

use crate::assert::kpanic;
use crate::base::prf::{Str, printf};
use crate::dev::conf::CharDevice;
use crate::dev::device::{
    Aux, Bus, DV_TTY, DVACT_DEACTIVATE, DevRef, Devclass, Driver, Ident, M_DEVBUF, Match, UNCONF,
    UnitTable,
};
use crate::dev::wscons::wsevent::{Wseventvar, wsevent_kqfilter};
use crate::dev::wscons::wsmouseinput::{
    ABS_W_EV, ABS_Z_EV, BTN_DOWN_EV, BTN_UP_EV, BtnState, CONFIGURED, DELTA_W_EV, DELTA_Z_EV,
    EVQ_RESULT_NONE, EVQ_RESULT_OVERFLOW, EVQ_RESULT_SUCCESS, EvqAccess, HSCROLL_EV, LOG_EVENTS,
    LOG_INPUT, MT_TRACKING, MTS_SIZE, MTS_TOUCH, MTS_X, MTS_Y, MotionState, MtSlot, MtState,
    Position, RESYNC, REVERSE_SCROLLING, SMOOTHING_MASK, SYNC_CONTACTS, SYNC_DELTAS, SYNC_POSITION,
    SYNC_PRESSURE, SYNC_TOUCH_WIDTH, SYNC_X, SYNC_Y, TPAD_COMPAT_MODE, TPAD_NATIVE_MODE,
    TouchState, VSCROLL_EV, WsmouseInput, abs_x_ev, abs_y_ev, delta_x_ev, delta_y_ev, devname, ffs,
    foreachbit, is_touchpad, logtime, matrix_size,
};
use crate::dev::wscons::wsmux::{
    WSMOUSEDEVCF_MUX, WsSource, Wsevsrc, WsevsrcRef, WsmuxSoftc, wsmux_attach_sc, wsmux_detach_sc,
    wsmux_getmux,
};
use crate::dev::wscons::wstpad::{
    Tpad, wstpad_alloc, wstpad_cleanup, wstpad_compat_convert, wstpad_configure, wstpad_get_param,
    wstpad_init_deceleration, wstpad_reset, wstpad_set_param, wstpad_stop,
};
use crate::file::event::Knote;
use crate::file::uio::{Uio, UioMove};
use crate::fs::spec::{chr_major_of, try_devsw};
use crate::fs::subr::vdevgone;
use crate::fs::vnode::VCHR;
use crate::proc::{ProcGlue, Thread};
use crate::sched::{tsleep_nsec, wakeup_all};
use crate::sig::sigio::{sigio_getown, sigio_setown};
use crate::time::tc::getnanotime;

/// `WSMOUSE_DEFAULT_PRESSURE`: drivers for touchpads that don't report pressure values can
/// pass it to `wsmouse_touch` or `wsmouse_mtstate`. Use a synaptics-compatible value.
///
/// A pressure value of 0 signals that a touch has been released (coordinates will be
/// ignored). Based on its pressure argument, `wsmouse_touch` will normalize the contact
/// count (drivers for touch devices that don't recognize multiple contacts can always pass 0
/// as contact count to `wsmouse_touch`).
pub const WSMOUSE_DEFAULT_PRESSURE: i32 = 45;

/// `enum wsmouseval`: type codes for `wsmouse_set`. `REL_X/Y`, `MT_REL_X/Y`, and
/// `TOUCH_WIDTH` cannot be reported by other functions. Please note that `REL_X/Y` values
/// are deltas to be applied to the absolute coordinates and don't represent "pure" relative
/// motion.
pub type Wsmouseval = i32;
/// `WSMOUSE_REL_X`.
pub const WSMOUSE_REL_X: Wsmouseval = 0;
/// `WSMOUSE_ABS_X`.
pub const WSMOUSE_ABS_X: Wsmouseval = 1;
/// `WSMOUSE_REL_Y`.
pub const WSMOUSE_REL_Y: Wsmouseval = 2;
/// `WSMOUSE_ABS_Y`.
pub const WSMOUSE_ABS_Y: Wsmouseval = 3;
/// `WSMOUSE_PRESSURE`.
pub const WSMOUSE_PRESSURE: Wsmouseval = 4;
/// `WSMOUSE_CONTACTS`.
pub const WSMOUSE_CONTACTS: Wsmouseval = 5;
/// `WSMOUSE_TOUCH_WIDTH`.
pub const WSMOUSE_TOUCH_WIDTH: Wsmouseval = 6;
/// `WSMOUSE_MT_REL_X`.
pub const WSMOUSE_MT_REL_X: Wsmouseval = 7;
/// `WSMOUSE_MT_ABS_X`.
pub const WSMOUSE_MT_ABS_X: Wsmouseval = 8;
/// `WSMOUSE_MT_REL_Y`.
pub const WSMOUSE_MT_REL_Y: Wsmouseval = 9;
/// `WSMOUSE_MT_ABS_Y`.
pub const WSMOUSE_MT_ABS_Y: Wsmouseval = 10;
/// `WSMOUSE_MT_PRESSURE`.
pub const WSMOUSE_MT_PRESSURE: Wsmouseval = 11;

/// `WSMOUSE_MT_SLOTS_MAX`.
pub const WSMOUSE_MT_SLOTS_MAX: i32 = 10;
/// `WSMOUSE_MT_INIT_TRACKING`.
pub const WSMOUSE_MT_INIT_TRACKING: i32 = 1;

/// `enum wsmousehw_type`.
pub type WsmousehwType = i32;
/// `WSMOUSEHW_RAW`.
pub const WSMOUSEHW_RAW: WsmousehwType = 0;
/// `WSMOUSEHW_MOUSE`.
pub const WSMOUSEHW_MOUSE: WsmousehwType = 1;
/// `WSMOUSEHW_TOUCHPAD`.
pub const WSMOUSEHW_TOUCHPAD: WsmousehwType = 2;
/// `WSMOUSEHW_CLICKPAD`.
pub const WSMOUSEHW_CLICKPAD: WsmousehwType = 3;
/// `WSMOUSEHW_TPANEL`.
pub const WSMOUSEHW_TPANEL: WsmousehwType = 4;

/// `WSMOUSEHW_LR_DOWN` (`wsmousehw.flags`): invert Y-coordinates.
pub const WSMOUSEHW_LR_DOWN: i32 = 1 << 0;
/// `WSMOUSEHW_MT_TRACKING`: allocate the buffers for `wsmouse_mtframe()`.
pub const WSMOUSEHW_MT_TRACKING: i32 = 1 << 1;

/// `WSMOUSE_IS_MT_CODE(code)`.
pub const fn wsmouse_is_mt_code(code: Wsmouseval) -> bool {
    code >= WSMOUSE_MT_REL_X && code <= WSMOUSE_MT_PRESSURE
}

/// `struct mtpoint`: a point of a multitouch frame (`wsmouse_mtframe`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Mtpoint {
    /// `x`.
    pub x: i32,
    /// `y`.
    pub y: i32,
    /// `pressure`.
    pub pressure: i32,
    /// `slot`: an output field, set by `wsmouse_mtframe`.
    pub slot: i32,
}

/// `struct wsmousehw`: the more or less minimal hardware description for the default
/// configuration.
///
/// Drivers that report coordinates with a downward orientation must set the flag
/// `WSMOUSEHW_LR_DOWN`. Drivers for MT hardware must provide the number of slots. If they
/// use `wsmouse_mtframe()`, `WSMOUSEHW_MT_TRACKING` must be set.
///
/// The resolution values are optional.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Wsmousehw {
    /// `type`: `WSMOUSE_TYPE_*`, cf. `wsconsio.h`.
    pub type_: i32,
    /// `hw_type`: `WSMOUSEHW_*`.
    pub hw_type: WsmousehwType,
    /// `x_min`.
    pub x_min: i32,
    /// `x_max`.
    pub x_max: i32,
    /// `y_min`.
    pub y_min: i32,
    /// `y_max`.
    pub y_max: i32,
    /// `h_res`.
    pub h_res: i32,
    /// `v_res`.
    pub v_res: i32,
    /// `flags`: `WSMOUSEHW_*`.
    pub flags: i32,
    /// `mt_slots`.
    pub mt_slots: i32,
    /// `contacts_max`: inclusive (not needed for MT touchpads).
    pub contacts_max: i32,
}

/// `struct wsmousedev_attach_args`: what a mouse driver hands the wsmouse it attaches (as
/// [`Aux::Typed`]).
pub struct WsMouseArgs {
    /// `accessops` with `accesscookie`: the mouse's operations, made for the wsmouse that
    /// attaches, given the parent's node.
    pub ops: fn(&DevRef) -> Box<dyn WsMouse>,
}

/// config(8)'s `wsmousedev` attribute: the bus a pointer driver offers its wsmouse on, for its
/// [`Driver`](crate::dev::device::Driver)'s `type Bus`; its arguments are [`WsMouseArgs`].
pub struct WsMouseDev;

impl Bus for WsMouseDev {
    type Args = WsMouseArgs;
    const MISS: &'static str = "not a mouse";
}

/// The memory of the multitouch slots, made outside the input's lock ([`mt_alloc`]) and
/// installed by `wsmouse_mt_init` under it.
#[derive(Default)]
pub struct MtMem {
    /// The `num_slots` slots, zeroed.
    slots: Option<MArray<MtSlot>>,
    /// The tracking matrix and its work space, with tracking.
    matrix: Option<MArray<i32>>,
}

/// What `wsmouse_configure` may install, made before the input's lock is taken: the
/// multitouch slots (`None`: the slots stay as they are) and the touchpad state.
#[derive(Default)]
pub struct ConfigMem {
    /// For `wsmouse_mt_init`.
    pub mt: Option<MtMem>,
    /// For `wstpad_init`.
    pub tp: Option<Tpad>,
}

/// What a configuration of the input as it stands will allocate (read under the lock).
#[derive(Clone, Copy)]
pub struct ConfigNeeds {
    /// The slots `wsmouse_mt_init` will make: their number and tracking.
    mt: Option<(i32, bool)>,
    /// Whether `wstpad_init` will make the touchpad state.
    tp: bool,
}

impl ConfigNeeds {
    /// The needs of `input`'s configuration.
    pub fn of(input: &WsmouseInput) -> Self {
        let mut needs = ConfigNeeds {
            mt: None,
            tp: false,
        };
        if input.flags & CONFIGURED == 0 {
            let tracking = input.hw.flags & WSMOUSEHW_MT_TRACKING != 0;
            if !input.mt_unchanged(input.hw.mt_slots, tracking) {
                needs.mt = Some((input.hw.mt_slots, tracking));
            }
            needs.tp = is_touchpad(input) && input.tp.is_none();
        }
        needs
    }

    /// The memory, made with no lock held; the touchpad's tap timeout calls back with the
    /// softc `me`.
    pub fn alloc<G: ProcGlue>(self, me: &AnyArc) -> ConfigMem {
        ConfigMem {
            mt: self
                .mt
                .map(|(n, tracking)| mt_alloc(n, tracking).unwrap_or_default()),
            tp: if self.tp { wstpad_alloc::<G>(me) } else { None },
        }
    }
}

/// `sc_input` with the queue it goes to (the C's `input->evar`, which points at
/// `sc_base.me_evp`), under one lock.
pub struct InputCell<G: ProcGlue> {
    /// `sc_input`.
    pub input: WsmouseInput,
    /// `*input->evar`: the queue the events go to, `None` while nobody has the mouse open.
    evar: Option<MArc<Wseventvar<G>>>,
}

impl<G: ProcGlue> InputCell<G> {
    /// The input and its queue, both lent.
    pub fn split(&mut self) -> (&mut WsmouseInput, Option<&MArc<Wseventvar<G>>>) {
        (&mut self.input, self.evar.as_ref())
    }
}

/// wsmouse(4)'s row of the device switch, `cdev_mouse_init(NWSMOUSE,wsmouse)`.
pub struct WsmouseDev<G>(PhantomData<fn() -> G>);

impl<G> WsmouseDev<G> {
    /// The row (zero-sized), for the machine's table.
    pub const NEW: Self = Self(PhantomData);
}

/// `struct wsmouse_softc`.
pub struct WsmouseSoftc<G: ProcGlue> {
    /// `sc_base`.
    pub sc_base: Wsevsrc<G>,
    /// `sc_accessops` with `sc_accesscookie`: the driver's, from the attach.
    accessops: OnceStatic<Box<dyn WsMouse>>,
    /// `sc_input`, with the queue it goes to, at `IPL_TTY` (the driver's interrupt).
    sc_input: Mutexed<InputCell<G>>,
    /// `sc_refcnt`.
    sc_refcnt: AtomicI32,
    /// `sc_dying`: device is being detached.
    sc_dying: AtomicBool,
}

impl<G: ProcGlue> WsmouseSoftc<G> {
    /// A mouse named `xname` of unit `unit`, closed, unattached; `None` without memory.
    pub fn new(xname: [u8; 16], unit: i32, flags: i32) -> Option<Self> {
        Some(Self {
            sc_base: Wsevsrc::new(xname, unit, flags)?,
            accessops: OnceStatic::new(),
            sc_input: Mutexed::new(
                IPL_TTY,
                InputCell {
                    input: WsmouseInput::new(xname),
                    evar: None,
                },
            ),
            sc_refcnt: AtomicI32::new(0),
            sc_dying: AtomicBool::new(false),
        })
    }

    /// `&sc->sc_input`, with its queue, until the guard drops.
    pub fn input(&self) -> MutexedGuard<'_, InputCell<G>> {
        self.sc_input.lock()
    }

    /// `sc_accessops = ops`, once (the attach).
    pub fn set_ops(&self, ops: Box<dyn WsMouse>) -> Result<(), Box<dyn WsMouse>> {
        self.accessops.set(ops)
    }

    /// `sc_accessops` with its cookie: `panic(9)` before the attach set them.
    fn ops(&self) -> &dyn WsMouse {
        match self.accessops.get() {
            Some(ops) => ops.as_ref(),
            None => kpanic(format_args!("{}: no accessops", self.sc_base.xname())),
        }
    }

    /// `sc_base.me_evp = evp`, and the input's `*evar` with it: the old handle, for the
    /// caller.
    fn set_evp(&self, evp: Option<MArc<Wseventvar<G>>>) -> Option<MArc<Wseventvar<G>>> {
        self.input().evar.clone_from(&evp);
        self.sc_base.set_evp(evp)
    }

    /// The detach's wait channel (`sc`).
    fn chan(&self) -> usize {
        ptr::from_ref(self).addr()
    }
}

/// `wsmouse_cd` with `wsmouse_ca`: the driver.
pub struct WsmouseDriver<G: ProcGlue>(PhantomData<fn() -> G>);

/// `wsmouse_cd`'s `cd_devs`: the attached mice, as autoconf keeps them.
pub static WSMOUSE_UNITS: UnitTable = UnitTable::new();

/// `struct wsmouse_accessops` with its `accesscookie`: a mouse's operations (must be
/// provided by all mice).
pub trait WsMouse: Send + Sync {
    /// `enable`.
    fn enable(&self) -> Result<(), Errno>;
    /// `ioctl`: `Ok(true)` handled, `Ok(false)` not the driver's (the C's -1).
    fn ioctl(&self, cmd: u64, data: &mut [u8], flag: i32) -> Result<bool, Errno>;
    /// `disable`.
    fn disable(&self);
}

/// `(struct wsmouse_softc *)dev`: the mouse behind its node, `None` for another driver's
/// node.
pub fn wsmouse_softc<G: ProcGlue>(dev: &DevRef) -> Option<&WsmouseSoftc<G>> {
    dev.softc().downcast_ref()
}

/// The mouse behind `dev`, which a mouse driver hands in: `panic(9)` for another node.
fn sc_of<G: ProcGlue>(dev: &DevRef) -> &WsmouseSoftc<G> {
    match wsmouse_softc(dev) {
        Some(sc) => sc,
        None => kpanic(format_args!("{}: not a wsmouse", dev.xname())),
    }
}

/// `wsmouse_cd.cd_devs[unit]`: the node and its softc, `None` when no mouse is attached
/// there.
fn wsmouse_sc<G: ProcGlue>(unit: i32) -> Option<(DevRef, MArc<WsmouseSoftc<G>>)> {
    let node = WSMOUSE_UNITS.get(unit)?;
    let sc = node.softc().clone().downcast_arc::<WsmouseSoftc<G>>()?;
    Some((node, sc))
}

/// The ioctl's argument, of type `T` (`*(T *)data`): `EINVAL` for a request too short.
fn arg<T: AbiPod>(data: &[u8]) -> Result<T, Errno> {
    hal::mem::pod::at(data, 0).ok_or(Errno::EINVAL)
}

/// The ioctl's answer (`*(T *)data = v`): `EINVAL` for a request too short.
fn ret<T: AbiPod>(data: &mut [u8], v: &T) -> Result<(), Errno> {
    if hal::mem::pod::put(data, 0, v) {
        Ok(())
    } else {
        Err(Errno::EINVAL)
    }
}

/// `value` cut to the range of an `int`.
pub(crate) fn sat(value: i64) -> i32 {
    i32::try_from(value).unwrap_or(if value < 0 { i32::MIN } else { i32::MAX })
}

/// "locate the major number": the device switch's row whose open is `wsmouseopen`, its
/// `nchrdev` when none is (as the C's loop leaves it), 0 before the switch is registered.
fn wsmouse_major<G: ProcGlue>() -> u32 {
    try_devsw::<G>().map_or(0, |sw| {
        chr_major_of::<G, WsmouseDev<G>>().unwrap_or_else(|| sw.nchrdev())
    })
}

/// `wsmousedevprint`: print function (for parent devices).
pub fn wsmousedevprint(_aux: &Aux<'_>, pnp: Option<&[u8]>) -> i32 {
    if let Some(pnp) = pnp {
        printf(format_args!("wsmouse at {}", Str(pnp)));
    }
    UNCONF
}

/// `wsmouse_match`.
pub fn wsmouse_match() -> i32 {
    1
}

/// `wsmouse_attach`.
pub fn wsmouse_attach<G: ProcGlue>(parent: Option<&DevRef>, dev: &DevRef, ap: &WsMouseArgs) {
    let Some(sc) = dev.softc().clone().downcast_arc::<WsmouseSoftc<G>>() else {
        kpanic(format_args!("{}: not a wsmouse", dev.xname()));
    };
    let Some(parent) = parent else {
        kpanic(format_args!("{}: a mouse without its device", dev.xname()));
    };
    let _ = sc.set_ops((ap.ops)(parent));

    // input->evar is the handle the open lends; DEVNAME is the name the softc was made
    // with.
    let mux = dev.row().loc(WSMOUSEDEVCF_MUX).unwrap_or(0);
    if mux >= 0 {
        let mux = i32::try_from(mux).unwrap_or(i32::MAX);
        match wsmux_attach_sc(wsmux_getmux::<G>(mux), WsevsrcRef::of(&sc)) {
            Err(error) => printf(format_args!(" attach error={}", error as i32)),
            Ok(()) => printf(format_args!(" mux {mux}")),
        }
    }

    printf(format_args!("\n"));
}

/// `wsmouse_activate`.
pub fn wsmouse_activate<G: ProcGlue>(dev: &DevRef, act: i32) -> Result<(), Errno> {
    if act == DVACT_DEACTIVATE {
        sc_of::<G>(dev).sc_dying.store(true, Ordering::Relaxed);
    }
    Ok(())
}

/// `wsmouse_detach`: detach a mouse. To keep track of users of the softc we keep a
/// reference count that's incremented while inside, e.g., read. If the mouse is active and
/// the reference count is > 0 (0 is the normal state) we post an event and then wait for
/// the process that had the reference to wake us up again. Then we blow away the vnode and
/// return (which will deallocate the softc).
pub fn wsmouse_detach<G: ProcGlue>(dev: &DevRef, _flags: i32) -> Result<(), Errno> {
    let Some(sc) = dev.softc().clone().downcast_arc::<WsmouseSoftc<G>>() else {
        kpanic(format_args!("{}: not a wsmouse", dev.xname()));
    };

    // Tell parent mux we're leaving.
    if sc.sc_base.parent().is_some() {
        wsmux_detach_sc(&WsevsrcRef::of(&sc));
    }

    // If we're open ...
    if let Some(evar) = sc.sc_base.evp()
        && sc.sc_refcnt.fetch_sub(1, Ordering::AcqRel) > 0
    {
        // Wake everyone by generating a dummy event.
        evar.lock().put_dummy();
        evar.wsevent_wakeup();
        // Wait for processes to go away.
        if tsleep_nsec::<G>(sc.chan(), PZERO, "wsmdet", 60_000_000_000).is_err() {
            printf(format_args!(
                "wsmouse_detach: {} didn't detach\n",
                sc.sc_base.xname()
            ));
        }
    }

    // locate the major number
    let maj = wsmouse_major::<G>();

    // Nuke the vnodes for any open instances (calls close).
    let mn = u32::try_from(dev.unit()).unwrap_or(0);
    vdevgone::<G>(maj, mn, mn, VCHR);

    let tp = wsmouse_input_cleanup(&mut sc.input().input);
    if let Some(tp) = tp {
        wstpad_stop(tp);
    }

    Ok(())
}

/// `wsmouseopen`.
pub fn wsmouseopen<G: ProcGlue>(
    dev: Dev,
    flags: i32,
    _mode: i32,
    _p: &Thread<G>,
) -> Result<(), Errno> {
    // make sure it was attached
    let (_, sc) = wsmouse_sc::<G>(minor(dev) as i32).ok_or(Errno::ENXIO)?;

    if sc.sc_dying.load(Ordering::Relaxed) {
        return Err(Errno::EIO);
    }

    if flags & (FREAD | FWRITE) == FWRITE {
        // always allow open for write so ioctl() is possible.
        return Ok(());
    }

    if sc.sc_base.parent().is_some() {
        // Grab the mouse out of the greedy hands of the mux.
        wsmux_detach_sc(&WsevsrcRef::of(&sc));
    }

    if sc.sc_base.is_open() {
        return Err(Errno::EBUSY);
    }

    let evar = sc.sc_base.me_evar();
    if evar.wsevent_init().is_err() {
        return Err(Errno::EBUSY);
    }

    let error = wsmousedoopen(&sc, evar);
    if error.is_err() {
        evar.wsevent_fini();
    }
    error
}

/// `wsmouseclose`.
pub fn wsmouseclose<G: ProcGlue>(
    dev: Dev,
    flags: i32,
    _mode: i32,
    _p: Option<&Thread<G>>,
) -> Result<(), Errno> {
    let (node, sc) = wsmouse_sc::<G>(minor(dev) as i32).ok_or(Errno::ENXIO)?;

    if flags & (FREAD | FWRITE) == FWRITE {
        // Not open for read
        return Ok(());
    }

    let evar = sc.set_evp(None);
    sc.ops().disable();
    if let Some(evar) = evar {
        evar.wsevent_fini();
    }

    if sc.sc_base.parent().is_none() {
        let mux = node.row().loc(WSMOUSEDEVCF_MUX).unwrap_or(0);
        if mux >= 0 {
            let mux = i32::try_from(mux).unwrap_or(i32::MAX);
            if let Err(error) = wsmux_attach_sc(wsmux_getmux::<G>(mux), WsevsrcRef::of(&sc)) {
                printf(format_args!(
                    "{}: can't attach mux (error={})\n",
                    sc.sc_base.xname(),
                    error as i32
                ));
            }
        }
    }

    Ok(())
}

/// `wsmousedoopen`.
pub fn wsmousedoopen<G: ProcGlue>(
    sc: &WsmouseSoftc<G>,
    evp: &MArc<Wseventvar<G>>,
) -> Result<(), Errno> {
    // The device could already be attached to a mux.
    sc.sc_base.open_evp(evp)?;
    {
        let mut cell = sc.input();
        cell.evar = Some(evp.clone());
        wsmouse_input_reset(&mut cell.input);
    }

    // enable the device, and punt if that's not possible
    let error = sc.ops().enable();
    if error.is_err() {
        drop(sc.set_evp(None));
    }
    error
}

/// `wsmouseread`.
pub fn wsmouseread<G: ProcGlue>(dev: Dev, uio: &mut dyn UioMove, flags: i32) -> Result<(), Errno> {
    let (_, sc) = wsmouse_sc::<G>(minor(dev) as i32).ok_or(Errno::ENXIO)?;

    if sc.sc_dying.load(Ordering::Relaxed) {
        return Err(Errno::EIO);
    }

    let Some(evar) = sc.sc_base.evp() else {
        #[cfg(feature = "diagnostic")]
        printf(format_args!("wsmouseread: evp == NULL\n"));
        return Err(Errno::EINVAL);
    };

    sc.sc_refcnt.fetch_add(1, Ordering::AcqRel);
    let mut error = evar.wsevent_read(uio, flags);
    if sc.sc_refcnt.fetch_sub(1, Ordering::AcqRel) - 1 < 0 {
        wakeup_all::<G>(sc.chan());
        error = Err(Errno::EIO);
    }
    error
}

/// `wsmouseioctl`.
pub fn wsmouseioctl<G: ProcGlue>(
    dev: Dev,
    cmd: u64,
    data: &mut [u8],
    flag: i32,
    p: &Thread<G>,
) -> Result<(), Errno> {
    let (_, sc) = wsmouse_sc::<G>(minor(dev) as i32).ok_or(Errno::ENXIO)?;
    wsmousedoioctl(&sc, cmd, data, flag, Some(p))
}

/// `wsmousedoioctl`: a wrapper around the ioctl() workhorse to make reference counting
/// easy.
pub fn wsmousedoioctl<G: ProcGlue>(
    sc: &WsmouseSoftc<G>,
    cmd: u64,
    data: &mut [u8],
    flag: i32,
    p: Option<&Thread<G>>,
) -> Result<(), Errno> {
    sc.sc_refcnt.fetch_add(1, Ordering::AcqRel);
    let error = wsmouse_do_ioctl(sc, cmd, data, flag, p);
    if sc.sc_refcnt.fetch_sub(1, Ordering::AcqRel) - 1 < 0 {
        wakeup_all::<G>(sc.chan());
    }
    error
}

/// `wsmouse_param_ioctl`: `WSMOUSEIO_GETPARAMS` and `WSMOUSEIO_SETPARAMS` with the user
/// array `params` of `nparams` pairs.
pub fn wsmouse_param_ioctl<G: ProcGlue>(
    sc: &WsmouseSoftc<G>,
    cmd: u64,
    params: usize,
    nparams: u32,
) -> Result<(), Errno> {
    if params == 0 || nparams > WSMOUSECFG_MAX {
        return Err(Errno::EINVAL);
    }

    let mut buf = MArray::new(M_DEVBUF, M_WAITOK, nparams as usize, |_| {
        WsmouseParam::default()
    })
    .ok_or(Errno::ENOMEM)?;
    UserPtr::<WsmouseParam>::new(params).copyin_slice(&mut buf)?;

    if cmd == WSMOUSEIO_SETPARAMS {
        sc.input()
            .input
            .set_params(&buf, None)
            .map_err(|_| Errno::EINVAL)
    } else {
        let got = sc.input().input.get_params(&mut buf);
        got.map_err(|_| Errno::EINVAL)?;
        UserPtr::<WsmouseParam>::new(params).copyout_slice(&buf)
    }
}

/// `wsmouse_do_ioctl`.
pub fn wsmouse_do_ioctl<G: ProcGlue>(
    sc: &WsmouseSoftc<G>,
    cmd: u64,
    data: &mut [u8],
    flag: i32,
    _p: Option<&Thread<G>>,
) -> Result<(), Errno> {
    if sc.sc_dying.load(Ordering::Relaxed) {
        return Err(Errno::EIO);
    }

    // Try the generic ioctls that the wsmouse interface supports.

    if matches!(cmd, FIOASYNC | FIOSETOWN | TIOCSPGRP) && flag & FWRITE == 0 {
        return Err(Errno::EACCES);
    }

    match cmd {
        FIOASYNC => {
            let evar = sc.sc_base.evp().ok_or(Errno::EINVAL)?;
            let on = arg::<i32>(data)? != 0;
            evar.lock().set_async(on);
            return Ok(());
        }
        FIOGETOWN | TIOCGPGRP => {
            let evar = sc.sc_base.evp().ok_or(Errno::EINVAL)?;
            return ret(data, &sigio_getown(&evar.ws_sigio, cmd));
        }
        FIOSETOWN | TIOCSPGRP => {
            let evar = sc.sc_base.evp().ok_or(Errno::EINVAL)?;
            return sigio_setown::<G>(&evar.ws_sigio, cmd, arg::<i32>(data)?);
        }
        WSMOUSEIO_GETPARAMS | WSMOUSEIO_SETPARAMS => {
            let a: WsmouseParameters = arg(data)?;
            return wsmouse_param_ioctl(sc, cmd, a.params, a.nparams);
        }
        _ => {}
    }

    // Try the mouse driver for WSMOUSEIO ioctls. It returns -1 if it didn't recognize the
    // request.
    match sc.ops().ioctl(cmd, data, flag) {
        Ok(true) => Ok(()),
        Ok(false) => Err(Errno::ENOTTY),
        Err(error) => Err(error),
    }
}

/// `wsmousekqfilter`.
pub fn wsmousekqfilter<G: ProcGlue>(dev: Dev, kn: &Knote<G>) -> Result<(), Errno> {
    let (_, sc) = wsmouse_sc::<G>(minor(dev) as i32).ok_or(Errno::ENXIO)?;

    let evar = sc.sc_base.evp().ok_or(Errno::ENXIO)?;
    wsevent_kqfilter(&evar, kn)
}

/// `wsmouse_mux_open`.
pub fn wsmouse_mux_open<G: ProcGlue>(
    sc: &WsmouseSoftc<G>,
    evp: &MArc<Wseventvar<G>>,
) -> Result<(), Errno> {
    wsmousedoopen(sc, evp)
}

/// `wsmouse_mux_close`.
pub fn wsmouse_mux_close<G: ProcGlue>(sc: &WsmouseSoftc<G>) -> Result<(), Errno> {
    sc.ops().disable();
    drop(sc.set_evp(None));

    Ok(())
}

/// `wsmouse_add_mux`: `WSMUXIO_ADD_DEVICE` of `wsmouse<unit>` to the mux `muxsc`.
pub fn wsmouse_add_mux<G: ProcGlue>(unit: i32, muxsc: &'static WsmuxSoftc<G>) -> Result<(), Errno> {
    let (_, sc) = wsmouse_sc::<G>(unit).ok_or(Errno::ENXIO)?;

    if sc.sc_base.parent().is_some() || sc.sc_base.is_open() {
        return Err(Errno::EBUSY);
    }

    wsmux_attach_sc(Some(muxsc), WsevsrcRef::of(&sc))
}

/// The input of the mouse `dev`, for `f`, under its lock.
fn with_input<G: ProcGlue, R>(dev: &DevRef, f: impl FnOnce(&mut WsmouseInput) -> R) -> R {
    f(&mut sc_of::<G>(dev).input().input)
}

/// `wsmouse_buttons`: report button state.
pub fn wsmouse_buttons<G: ProcGlue>(dev: &DevRef, buttons: u32) {
    with_input::<G, _>(dev, |input| input.buttons(buttons));
}

/// `wsmouse_motion`: report motion deltas (dx, dy, dz, dw).
pub fn wsmouse_motion<G: ProcGlue>(dev: &DevRef, dx: i32, dy: i32, dz: i32, dw: i32) {
    with_input::<G, _>(dev, |input| input.motion(dx, dy, dz, dw));
}

/// `set_x`.
fn set_x(pos: &mut Position, x: i32, sync: &mut u32, mask: u32) {
    if *sync & mask != 0 {
        if x == pos.x {
            return;
        }
        pos.x = pos.x.wrapping_sub(pos.dx);
        pos.acc_dx = pos.acc_dx.wrapping_sub(pos.dx);
    }
    pos.dx = x.wrapping_sub(pos.x);
    if pos.dx != 0 {
        pos.x = x;
        if (pos.dx > 0) == (pos.acc_dx > 0) {
            pos.acc_dx = pos.acc_dx.wrapping_add(pos.dx);
        } else {
            pos.acc_dx = pos.dx;
        }
        *sync |= mask;
    }
}

/// `set_y`.
fn set_y(pos: &mut Position, y: i32, sync: &mut u32, mask: u32) {
    if *sync & mask != 0 {
        if y == pos.y {
            return;
        }
        pos.y = pos.y.wrapping_sub(pos.dy);
        pos.acc_dy = pos.acc_dy.wrapping_sub(pos.dy);
    }
    pos.dy = y.wrapping_sub(pos.y);
    if pos.dy != 0 {
        pos.y = y;
        if (pos.dy > 0) == (pos.acc_dy > 0) {
            pos.acc_dy = pos.acc_dy.wrapping_add(pos.dy);
        } else {
            pos.acc_dy = pos.dy;
        }
        *sync |= mask;
    }
}

/// `cleardeltas`.
fn cleardeltas(pos: &mut Position) {
    pos.dx = 0;
    pos.acc_dx = 0;
    pos.dy = 0;
    pos.acc_dy = 0;
}

/// `wsmouse_position`: report absolute coordinates (x, y).
pub fn wsmouse_position<G: ProcGlue>(dev: &DevRef, x: i32, y: i32) {
    with_input::<G, _>(dev, |input| input.position(x, y));
}

/// `normalized_pressure`.
fn normalized_pressure(input: &WsmouseInput, pressure: i32) -> i32 {
    let limit = input.touch.min_pressure.max(1);

    if pressure >= limit {
        pressure
    } else if pressure < 0 {
        limit
    } else {
        0
    }
}

/// `wsmouse_touch`: report (single-)touch input (pressure, contacts).
pub fn wsmouse_touch<G: ProcGlue>(dev: &DevRef, pressure: i32, contacts: i32) {
    with_input::<G, _>(dev, |input| input.touch(pressure, contacts));
}

/// `wsmouse_mtstate`: report slot-based multitouch input (slot, x, y, pressure).
pub fn wsmouse_mtstate<G: ProcGlue>(dev: &DevRef, slot: i32, x: i32, y: i32, pressure: i32) {
    with_input::<G, _>(dev, |input| input.mtstate(slot, x, y, pressure));
}

/// `wsmouse_set`: report a single value (type, value, aux).
pub fn wsmouse_set<G: ProcGlue>(dev: &DevRef, type_: Wsmouseval, value: i32, aux: i32) {
    with_input::<G, _>(dev, |input| input.set(type_, value, aux));
}

impl WsmouseInput {
    /// The body of `wsmouse_buttons`.
    pub fn buttons(&mut self, buttons: u32) {
        let btn = &mut self.btn;

        if btn.sync != 0 {
            // Restore the old state.
            btn.buttons ^= btn.sync;
        }

        btn.sync = btn.buttons ^ buttons;
        btn.buttons = buttons;
    }

    /// The body of `wsmouse_motion`.
    pub fn motion(&mut self, dx: i32, dy: i32, dz: i32, dw: i32) {
        let motion = &mut self.motion;

        motion.dx = dx;
        motion.dy = dy;
        motion.dz = dz;
        motion.dw = dw;
        if dx != 0 || dy != 0 || dz != 0 || dw != 0 {
            motion.sync |= SYNC_DELTAS;
        }
    }

    /// The body of `wsmouse_position`.
    pub fn position(&mut self, x: i32, y: i32) {
        let motion = &mut self.motion;

        set_x(&mut motion.pos, x, &mut motion.sync, SYNC_X);
        set_y(&mut motion.pos, y, &mut motion.sync, SYNC_Y);
    }

    /// The body of `wsmouse_touch`.
    pub fn touch(&mut self, pressure: i32, contacts: i32) {
        let pressure = normalized_pressure(self, pressure);
        let contacts = if pressure != 0 { contacts.max(1) } else { 0 };
        let touch = &mut self.touch;

        if pressure == 0 || pressure != touch.pressure {
            // pressure == 0: Drivers may report possibly arbitrary coordinates in this
            // case; touch_update will correct them.
            touch.pressure = pressure;
            touch.sync |= SYNC_PRESSURE;
        }
        if contacts != touch.contacts {
            touch.contacts = contacts;
            touch.sync |= SYNC_CONTACTS;
        }
    }

    /// The body of `wsmouse_mtstate`.
    pub fn mtstate(&mut self, slot: i32, x: i32, y: i32, pressure: i32) {
        if slot < 0 || slot >= self.mt.num_slots {
            return;
        }
        let pressure = normalized_pressure(self, pressure);
        let mt = &mut self.mt;

        let bit = 1u32 << slot;
        mt.frame |= bit;

        let mut mts = mt.slots()[slot as usize];

        let [sync_touch, sync_x, sync_y, sync_pressure] = &mut mt.sync;
        set_x(&mut mts.pos, x, sync_x, bit);
        set_y(&mut mts.pos, y, sync_y, bit);

        // Is this a new touch?
        if (mt.touches & bit) == (*sync_touch & bit) {
            cleardeltas(&mut mts.pos);
        }

        if pressure != mts.pressure {
            mts.pressure = pressure;
            *sync_pressure |= bit;

            if pressure != 0 {
                if mt.touches & bit == 0 {
                    mt.num_touches += 1;
                    mt.touches |= bit;
                    *sync_touch |= bit;

                    *sync_x |= bit;
                    *sync_y |= bit;
                }
            } else if mt.touches & bit != 0 {
                mt.num_touches -= 1;
                mt.touches ^= bit;
                *sync_touch |= bit;
                mt.ptr_mask &= mt.touches;
            }
        }
        mt.slots_mut()[slot as usize] = mts;
    }

    /// The body of `wsmouse_set`.
    pub fn set(&mut self, type_: Wsmouseval, mut value: i32, aux: i32) {
        let mut mts = MtSlot::default();
        if wsmouse_is_mt_code(type_) {
            if aux < 0 || aux >= self.mt.num_slots {
                return;
            }
            mts = self.mt.slots()[aux as usize];
        }

        match type_ {
            WSMOUSE_REL_X | WSMOUSE_ABS_X => {
                if type_ == WSMOUSE_REL_X {
                    value = value.wrapping_add(self.motion.pos.x);
                }
                self.position(value, self.motion.pos.y);
            }
            WSMOUSE_REL_Y | WSMOUSE_ABS_Y => {
                if type_ == WSMOUSE_REL_Y {
                    value = value.wrapping_add(self.motion.pos.y);
                }
                self.position(self.motion.pos.x, value);
            }
            WSMOUSE_PRESSURE => self.touch(value, self.touch.contacts),
            WSMOUSE_CONTACTS => {
                // Contact counts can be overridden by wsmouse_touch.
                if value != self.touch.contacts {
                    self.touch.contacts = value;
                    self.touch.sync |= SYNC_CONTACTS;
                }
            }
            WSMOUSE_TOUCH_WIDTH => {
                if value != self.touch.width {
                    self.touch.width = value;
                    self.touch.sync |= SYNC_TOUCH_WIDTH;
                }
            }
            WSMOUSE_MT_REL_X | WSMOUSE_MT_ABS_X => {
                if type_ == WSMOUSE_MT_REL_X {
                    value = value.wrapping_add(mts.pos.x);
                }
                self.mtstate(aux, value, mts.pos.y, mts.pressure);
            }
            WSMOUSE_MT_REL_Y | WSMOUSE_MT_ABS_Y => {
                if type_ == WSMOUSE_MT_REL_Y {
                    value = value.wrapping_add(mts.pos.y);
                }
                self.mtstate(aux, mts.pos.x, value, mts.pressure);
            }
            WSMOUSE_MT_PRESSURE => self.mtstate(aux, mts.pos.x, mts.pos.y, value),
            _ => {}
        }
    }
}

/// `wsmouse_touch_update`: make touch and motion state consistent.
pub fn wsmouse_touch_update(input: &mut WsmouseInput) {
    let motion = &mut input.motion;
    let touch = &mut input.touch;

    if touch.pressure == 0 {
        // There may be zero coordinates, or coordinates of touches with pressure values
        // below min_pressure.
        if motion.sync & SYNC_POSITION != 0 {
            // Restore valid coordinates.
            motion.pos.x = motion.pos.x.wrapping_sub(motion.pos.dx);
            motion.pos.y = motion.pos.y.wrapping_sub(motion.pos.dy);
            motion.sync &= !SYNC_POSITION;
        }

        if touch.prev_contacts == 0 {
            touch.sync &= !SYNC_PRESSURE;
        }
    }

    if touch.sync & SYNC_CONTACTS != 0 {
        // Suppress pointer movement.
        cleardeltas(&mut motion.pos);
    }

    if touch.sync & SYNC_PRESSURE != 0 && touch.min_pressure != 0 {
        if touch.pressure >= input.filter.pressure_hi {
            touch.min_pressure = input.filter.pressure_lo;
        } else if touch.pressure < input.filter.pressure_lo {
            touch.min_pressure = input.filter.pressure_hi;
        }
    }
}

/// `wsmouse_mt_update`: normalize multitouch state.
pub fn wsmouse_mt_update(input: &mut WsmouseInput) {
    // The same as above: There may be arbitrary coordinates if (pressure == 0). Clear the
    // sync flags for touches that have been released.
    if input.mt.frame & !input.mt.touches != 0 {
        for i in MTS_X..MTS_SIZE {
            input.mt.sync[i] &= input.mt.touches;
        }
    }
}

/// `wsmouse_hysteresis`: return TRUE if a coordinate update may be noise. The magnitudes
/// are compared wide (the module's Deviations).
pub fn wsmouse_hysteresis(input: &WsmouseInput, pos: &Position) -> bool {
    i64::from(pos.acc_dx).abs() < i64::from(input.filter.h.hysteresis)
        && i64::from(pos.acc_dy).abs() < i64::from(input.filter.v.hysteresis)
}

/// `wsmouse_ptr_ctrl`: select the pointer-controlling MT slot.
///
/// Pointer-control is assigned to slots with non-zero motion deltas if at least one such
/// slot exists. This function doesn't impose any restrictions on the way drivers use
/// `wsmouse_mtstate()`, it covers partial, unordered, and "delta-filtered" input.
///
/// The "cycle" is the set of slots with X/Y updates in previous sync operations; it will be
/// cleared and rebuilt whenever a slot that is being updated is already a member. If a cycle
/// ends that doesn't contain the pointer-controlling slot, a new slot will be selected.
pub fn wsmouse_ptr_ctrl(input: &mut WsmouseInput) {
    input.mt.prev_ptr = input.mt.ptr;

    if input.mt.num_touches <= 1 {
        input.mt.ptr = input.mt.touches;
        input.mt.ptr_cycle = input.mt.ptr;
        return;
    }

    let mt = &input.mt;
    let mut updates = (mt.sync[MTS_X] | mt.sync[MTS_Y]) & !mt.sync[MTS_TOUCH];
    for slot in foreachbit(updates) {
        // Touches that just produce noise are no problem if the frequency of zero deltas
        // is high enough, but there might be no guarantee for that.
        if wsmouse_hysteresis(input, &mt.slots()[slot as usize].pos) {
            updates ^= 1 << slot;
        }
    }

    let mt = &mut input.mt;
    // If there is no pointer-controlling slot, or if it should be masked, select a new one.
    let mut select = (mt.ptr & mt.touches & !mt.ptr_mask) == 0;

    // Remove slots without coordinate deltas from the cycle.
    mt.ptr_cycle &= !(mt.frame ^ updates);

    if mt.ptr_cycle & updates != 0 {
        select |= (mt.ptr_cycle & mt.ptr) == 0;
        mt.ptr_cycle = updates;
    } else {
        mt.ptr_cycle |= updates;
    }
    if select {
        let slot = if mt.ptr_cycle & !mt.ptr_mask != 0 {
            ffs(mt.ptr_cycle & !mt.ptr_mask) - 1
        } else if mt.touches & !mt.ptr_mask != 0 {
            ffs(mt.touches & !mt.ptr_mask) - 1
        } else {
            ffs(mt.touches) - 1
        };
        mt.ptr = 1u32.wrapping_shl(slot as u32);
    }
}

/// `wsmouse_mt_convert`: derive touch and motion state from MT state.
pub fn wsmouse_mt_convert(input: &mut WsmouseInput) {
    wsmouse_ptr_ctrl(input);

    let pressure = if input.mt.ptr != 0 {
        let slot = (ffs(input.mt.ptr) - 1) as usize;
        let (ptr, prev_ptr) = (input.mt.ptr, input.mt.prev_ptr);
        let mts = &mut input.mt.slots_mut()[slot];
        if mts.pos.x != input.motion.pos.x {
            input.motion.sync |= SYNC_X;
        }
        if mts.pos.y != input.motion.pos.y {
            input.motion.sync |= SYNC_Y;
        }
        if ptr != prev_ptr {
            // Suppress pointer movement.
            mts.pos.dx = 0;
            mts.pos.dy = 0;
        }
        input.motion.pos = mts.pos;

        mts.pressure
    } else {
        0
    };

    let num_touches = input.mt.num_touches;
    input.touch(pressure, num_touches);
}

/// `wsmouse_evq_put`: put an event behind the frame's put index, or record the overflow.
pub fn wsmouse_evq_put(evq: &mut EvqAccess<'_>, ev_type: u32, ev_value: i32) {
    let ev = WsconsEvent {
        type_: ev_type,
        value: ev_value,
        time: evq.ts,
    };
    if evq.batch.push(ev) {
        evq.result |= EVQ_RESULT_SUCCESS;
    } else {
        evq.result = EVQ_RESULT_OVERFLOW;
    }
}

/// `wsmouse_btn_sync`.
pub fn wsmouse_btn_sync(btn: &BtnState, evq: &mut EvqAccess<'_>) {
    for button in foreachbit(btn.sync) {
        let bit = 1u32 << button;
        let ev_type = if btn.buttons & bit != 0 {
            BTN_DOWN_EV
        } else {
            BTN_UP_EV
        };
        wsmouse_evq_put(evq, ev_type, button);
    }
}

/// `scale`: scale with a [*.12] fixed-point factor and a remainder; computed wide and cut
/// to an `int` (the module's Deviations).
fn scale(val: i32, factor: i32, rmdr: &mut i32) -> i32 {
    let val = i64::from(val) * i64::from(factor) + i64::from(*rmdr);
    if val >= 0 {
        *rmdr = (val & 0xfff) as i32;
        sat(val >> 12)
    } else {
        *rmdr = -((-val & 0xfff) as i32);
        sat(-(-val >> 12))
    }
}

/// `wsmouse_motion_sync`.
pub fn wsmouse_motion_sync(input: &mut WsmouseInput, evq: &mut EvqAccess<'_>) {
    let (delta_x, delta_y) = (delta_x_ev(input), delta_y_ev(input));
    let (abs_x, abs_y) = (abs_x_ev(input), abs_y_ev(input));
    let touchpad = is_touchpad(input);
    let flags = input.flags;
    let motion = &input.motion;
    let h = &mut input.filter.h;
    let v = &mut input.filter.v;

    if motion.sync & SYNC_DELTAS != 0 {
        let mut dx = if h.inv != 0 {
            motion.dx.wrapping_neg()
        } else {
            motion.dx
        };
        let mut dy = if v.inv != 0 {
            motion.dy.wrapping_neg()
        } else {
            motion.dy
        };
        if h.scale != 0 {
            dx = scale(dx, h.scale, &mut h.rmdr);
        }
        if v.scale != 0 {
            dy = scale(dy, v.scale, &mut v.rmdr);
        }
        if dx != 0 {
            wsmouse_evq_put(evq, delta_x, dx);
        }
        if dy != 0 {
            wsmouse_evq_put(evq, delta_y, dy);
        }
        if motion.dz != 0 {
            let dz = if flags & REVERSE_SCROLLING != 0 {
                motion.dz.wrapping_neg()
            } else {
                motion.dz
            };
            if touchpad {
                wsmouse_evq_put(evq, VSCROLL_EV, dz);
            } else {
                wsmouse_evq_put(evq, DELTA_Z_EV, dz);
            }
        }
        if motion.dw != 0 {
            let dw = if flags & REVERSE_SCROLLING != 0 {
                motion.dw.wrapping_neg()
            } else {
                motion.dw
            };
            if touchpad {
                wsmouse_evq_put(evq, HSCROLL_EV, dw);
            } else {
                wsmouse_evq_put(evq, DELTA_W_EV, dw);
            }
        }
    }
    if motion.sync & SYNC_POSITION != 0 {
        if motion.sync & SYNC_X != 0 {
            let x = if h.inv != 0 {
                h.inv.wrapping_sub(motion.pos.x)
            } else {
                motion.pos.x
            };
            wsmouse_evq_put(evq, abs_x, x);
        }
        if motion.sync & SYNC_Y != 0 {
            let y = if v.inv != 0 {
                v.inv.wrapping_sub(motion.pos.y)
            } else {
                motion.pos.y
            };
            wsmouse_evq_put(evq, abs_y, y);
        }
        if motion.pos.dx == 0 && motion.pos.dy == 0 && flags & TPAD_NATIVE_MODE != 0 {
            // Suppress pointer motion.
            wsmouse_evq_put(evq, WSCONS_EVENT_TOUCH_RESET, 0);
        }
    }
}

/// `wsmouse_touch_sync`.
pub fn wsmouse_touch_sync(input: &WsmouseInput, evq: &mut EvqAccess<'_>) {
    let touch = &input.touch;

    if touch.sync & SYNC_PRESSURE != 0 {
        wsmouse_evq_put(evq, ABS_Z_EV, touch.pressure);
    }
    if touch.sync & SYNC_CONTACTS != 0 {
        wsmouse_evq_put(evq, ABS_W_EV, touch.contacts);
    }
    if touch.sync & SYNC_TOUCH_WIDTH != 0 && input.flags & TPAD_NATIVE_MODE != 0 {
        wsmouse_evq_put(evq, WSCONS_EVENT_TOUCH_WIDTH, touch.width);
    }
}

/// `wsmouse_log_input`: `WSMOUSECFG_LOG_INPUT`'s line of the report.
pub fn wsmouse_log_input(input: &WsmouseInput, ts: &Timespec) {
    let motion = &input.motion;

    let t_sync = input.touch.sync & SYNC_CONTACTS != 0;
    let mt_sync =
        input.mt.frame != 0 && (input.mt.sync[MTS_TOUCH] != 0 || input.mt.ptr != input.mt.prev_ptr);

    if motion.sync != 0 || mt_sync || t_sync || input.btn.sync != 0 {
        printf(format_args!("[{}-in][{:04}]", devname(input), logtime(ts)));
    } else {
        return;
    }

    if motion.sync & SYNC_POSITION != 0 {
        printf(format_args!(" abs:{},{}", motion.pos.x, motion.pos.y));
    }
    if motion.sync & SYNC_DELTAS != 0 {
        printf(format_args!(
            " rel:{},{},{},{}",
            motion.dx, motion.dy, motion.dz, motion.dw
        ));
    }
    if mt_sync {
        printf(format_args!(
            " mt:0x{:02x}:{}",
            input.mt.touches,
            ffs(input.mt.ptr) - 1
        ));
    } else if t_sync {
        printf(format_args!(" t:{}", input.touch.contacts));
    }
    if input.btn.sync != 0 {
        printf(format_args!(" btn:0x{:02x}", input.btn.buttons));
    }
    printf(format_args!("\n"));
}

/// `wsmouse_log_events`: `WSMOUSECFG_LOG_EVENTS`'s line of the events not yet published.
pub fn wsmouse_log_events(input: &WsmouseInput, evq: &EvqAccess<'_>) {
    let mut evs = evq.batch.staged().peekable();
    if evs.peek().is_some() {
        printf(format_args!(
            "[{}-ev][{:04}]",
            devname(input),
            logtime(&evq.ts)
        ));
        for ev in evs {
            printf(format_args!(" {}:{}", ev.type_, ev.value));
        }
        printf(format_args!("\n"));
    }
}

/// `clear_sync_flags`.
fn clear_sync_flags(input: &mut WsmouseInput) {
    input.btn.sync = 0;
    input.sbtn.sync = 0;
    input.motion.sync = 0;
    input.touch.sync = 0;
    input.touch.prev_contacts = input.touch.contacts;
    if input.mt.frame != 0 {
        input.mt.frame = 0;
        input.mt.sync = [0; MTS_SIZE];
    }
}

/// `wsmouse_input_sync`: synchronize (generate wscons events).
pub fn wsmouse_input_sync<G: ProcGlue>(dev: &DevRef) {
    sync_and_wake(sc_of::<G>(dev).input());
}

/// The sync of a report under `cell`'s lock, then the readers woken with the lock left:
/// `wsevent_wakeup` signals the queue's owner (`pgsigio` takes the kernel lock), which must
/// never nest inside the input's mutex (the lock order of the module's Redesign).
fn sync_and_wake<G: ProcGlue>(mut cell: MutexedGuard<'_, InputCell<G>>) {
    let (input, evar) = cell.split();
    let Some(evar) = evar else {
        return;
    };
    if input_sync(input, evar) {
        let evar = evar.clone();
        drop(cell);
        evar.wsevent_wakeup();
    }
}

/// `WSMOUSE_INPUT(sc_wsmousedev, btns, dx, dy, dz, dw)`: process standard mouse input,
/// under one lock of the input.
pub fn wsmouse_input_frame<G: ProcGlue>(
    dev: &DevRef,
    btns: u32,
    dx: i32,
    dy: i32,
    dz: i32,
    dw: i32,
) {
    let mut cell = sc_of::<G>(dev).input();
    cell.input.buttons(btns);
    cell.input.motion(dx, dy, dz, dw);
    sync_and_wake(cell);
}

/// `WSMOUSE_TOUCH(sc_wsmousedev, btns, x, y, pressure, contacts)`: process standard
/// touchpad input, under one lock of the input.
pub fn wsmouse_touch_frame<G: ProcGlue>(
    dev: &DevRef,
    btns: u32,
    x: i32,
    y: i32,
    pressure: i32,
    contacts: i32,
) {
    let mut cell = sc_of::<G>(dev).input();
    cell.input.buttons(btns);
    cell.input.position(x, y);
    cell.input.touch(pressure, contacts);
    sync_and_wake(cell);
}

/// A driver's report and its `wsmouse_input_sync`, under one lock of the input: `f` makes
/// the report's calls on the input (the bodies of `wsmouse_buttons`, `wsmouse_motion`,
/// `wsmouse_position`, `wsmouse_set`, ...), then the frame is synced and the readers woken
/// with the lock left.
pub fn wsmouse_frame<G: ProcGlue>(dev: &DevRef, f: impl FnOnce(&mut WsmouseInput)) {
    let mut cell = sc_of::<G>(dev).input();
    f(&mut cell.input);
    sync_and_wake(cell);
}

/// The body of `wsmouse_input_sync`, the input's lock held: the frame is written under one
/// guard of `evar`'s ring and published at its end. `true` when a frame was published: the
/// caller wakes the readers once the input's lock is left ([`sync_and_wake`]).
pub fn input_sync<G: ProcGlue>(input: &mut WsmouseInput, evar: &Wseventvar<G>) -> bool {
    let mut ring = evar.lock();
    let mut evq = EvqAccess {
        batch: ring.batch(),
        ts: getnanotime(),
        result: EVQ_RESULT_NONE,
    };

    hal::random::enqueue_randomness(
        input.btn.buttons
            ^ input.motion.dx as u32
            ^ input.motion.dy as u32
            ^ input.motion.pos.x as u32
            ^ input.motion.pos.y as u32
            ^ input.motion.dz as u32
            ^ input.motion.dw as u32,
    );

    if input.mt.frame != 0 {
        wsmouse_mt_update(input);
        wsmouse_mt_convert(input);
    }
    if input.touch.sync != 0 {
        wsmouse_touch_update(input);
    }

    if input.flags & LOG_INPUT != 0 {
        wsmouse_log_input(input, &evq.ts);
    }

    if input.flags & TPAD_COMPAT_MODE != 0 {
        wstpad_compat_convert(input, &mut evq);
    }

    if input.flags & RESYNC != 0 {
        input.flags &= !RESYNC;
        input.motion.sync &= SYNC_POSITION;
    }

    if input.btn.sync != 0 {
        wsmouse_btn_sync(&input.btn, &mut evq);
    }
    if input.sbtn.sync != 0 {
        wsmouse_btn_sync(&input.sbtn, &mut evq);
    }
    if input.motion.sync != 0 {
        wsmouse_motion_sync(input, &mut evq);
    }
    if input.touch.sync != 0 {
        wsmouse_touch_sync(input, &mut evq);
    }
    // No MT events are generated yet.

    let mut published = false;
    if evq.result == EVQ_RESULT_SUCCESS {
        wsmouse_evq_put(&mut evq, WSCONS_EVENT_SYNC, 0);
        if evq.result == EVQ_RESULT_SUCCESS {
            if input.flags & LOG_EVENTS != 0 {
                wsmouse_log_events(input, &evq);
            }
            published = true;
        }
    }
    let result = evq.result;
    let EvqAccess { batch, .. } = evq;
    // An uncommitted frame is never published: dropping the batch leaves the ring as it
    // was.
    if published {
        batch.commit();
    }
    drop(ring);

    if result == EVQ_RESULT_OVERFLOW {
        input.flags |= RESYNC;
    } else {
        clear_sync_flags(input);
    }
    published
}

/// `wsmouse_id_to_slot`: assign or look up a slot number for a tracking ID (id); -1 when
/// there is none.
pub fn wsmouse_id_to_slot<G: ProcGlue>(dev: &DevRef, id: i32) -> i32 {
    with_input::<G, _>(dev, |input| input.id_to_slot(id))
}

impl WsmouseInput {
    /// The body of `wsmouse_id_to_slot`.
    pub fn id_to_slot(&mut self, id: i32) -> i32 {
        let mt = &mut self.mt;

        if mt.num_slots == 0 {
            return -1;
        }

        for slot in foreachbit(mt.touches) {
            if mt.slots()[slot as usize].id == id {
                return slot;
            }
        }
        let slot = ffs(!(mt.touches | mt.frame)) - 1;
        if slot >= 0 && slot < mt.num_slots {
            mt.frame |= 1 << slot;
            mt.slots_mut()[slot as usize].id = id;
            slot
        } else {
            -1
        }
    }
}

/// `wsmouse_matching`: find a minimum-weight matching for an m-by-n matrix.
///
/// m must be greater than or equal to n. The size of the buffer must be at least 3m + 3n.
///
/// On return, the first m elements of the buffer contain the row-to-column mappings, i.e.,
/// buffer[i] is the column index for row i, or -1 if there is no assignment for that row
/// (which may happen if n < m).
///
/// Wrong results because of overflows will not occur with input values in the range of 0
/// to INT_MAX / 2 inclusive.
///
/// Above that range the sums wrap as the C's do, and the result is the C's. No input makes
/// it index out of bounds or loop: every index it follows is structural (a row is visited
/// once per column, an unassigned row always exists while `m >= n`, and the path back
/// follows columns added earlier), whatever the values compare as.
///
/// The function applies the Dinic-Kronrod algorithm. It is not modern or popular, but it
/// seems to be a good choice for small matrices at least. The original form of the
/// algorithm is modified as follows: There is no initial search for row minima, the initial
/// assignments are in a "virtual" column with the index -1 and zero values. This permits
/// inputs with n < m, and it simplifies the reassignments.
pub fn wsmouse_matching(matrix: &[i32], m: usize, n: usize, buffer: &mut [i32]) {
    let (r2c, rest) = buffer.split_at_mut(m); // row-to-column assignments
    let (red, rest) = rest.split_at_mut(m); // reduced values of the assignments
    let (mc, rest) = rest.split_at_mut(m); // row-wise minimal elements of cs
    let (cs, rest) = rest.split_at_mut(n); // the column set
    let (c2r, rest) = rest.split_at_mut(n); // column-to-row assignments in cs
    let cd = &mut rest[..n]; // column deltas (reduction)

    r2c.fill(-1);
    red.fill(0);
    for col in 0..n {
        let mut delta = i32::MAX;
        let mut row = 0;
        for i in 0..m {
            let d = matrix[i * n + col].wrapping_sub(red[i]);
            if d < delta || (d == delta && r2c[i] < 0) {
                delta = d;
                row = i;
            }
        }
        cd[col] = delta;
        if r2c[row] < 0 {
            r2c[row] = col as i32;
            continue;
        }
        mc.fill(col as i32);
        let mut k = 0;
        loop {
            let j = r2c[row];
            if j < 0 {
                break;
            }
            let j = j as usize;
            cs[k] = j as i32;
            k += 1;
            c2r[j] = row as i32;
            mc[row] -= n as i32;
            delta = i32::MAX;
            for i in 0..m {
                let p = &matrix[i * n..(i + 1) * n];
                if mc[i] >= 0 {
                    let mut d = p[mc[i] as usize].wrapping_sub(cd[mc[i] as usize]);
                    let e = p[j].wrapping_sub(cd[j]);
                    if e < d {
                        d = e;
                        mc[i] = j as i32;
                    }
                    d = d.wrapping_sub(red[i]);
                    if d < delta || (d == delta && r2c[i] < 0) {
                        delta = d;
                        row = i;
                    }
                }
            }
            cd[col] = cd[col].wrapping_add(delta);
            for &c in &cs[..k] {
                cd[c as usize] = cd[c as usize].wrapping_add(delta);
                red[c2r[c as usize] as usize] = red[c2r[c as usize] as usize].wrapping_sub(delta);
            }
        }
        let mut j = mc[row];
        loop {
            r2c[row] = j;
            if j == col as i32 {
                break;
            }
            row = c2r[j as usize] as usize;
            j = mc[row] + n as i32;
        }
    }
}

/// `wsmouse_mtframe`: report multitouch input (the points of `pt`).
///
/// Assign slot numbers to the points in the pt array, and update all slots by calling
/// wsmouse_mtstate internally. The slot numbers are passed to the caller in the pt->slot
/// fields.
///
/// The slot assignment pairs the points with points of the previous frame in such a way
/// that the sum of the squared distances is minimal. Using squares instead of simple
/// distances favours assignments with more uniform distances, and it is faster.
pub fn wsmouse_mtframe<G: ProcGlue>(dev: &DevRef, pt: &mut [Mtpoint]) {
    with_input::<G, _>(dev, |input| input.mtframe(pt));
}

impl WsmouseInput {
    /// The body of `wsmouse_mtframe`.
    pub fn mtframe(&mut self, pt: &mut [Mtpoint]) {
        let maxdist = self.filter.tracking_maxdist;
        let mt = &mut self.mt;
        if mt.num_slots == 0 || mt.matrix.is_none() {
            return;
        }

        let size = pt.len().min(mt.num_slots as usize);
        let pt = &mut pt[..size];
        let touches = mt.touches;
        let num_touches = mt.num_touches as usize;
        let Some((slots, buf)) = mt.tracking() else {
            return;
        };
        // The squared distances, wide, saturated only past `INT_MAX`, where the C's `int`
        // overflows (the module's Deviations).
        let dist2 = |p: &Mtpoint, s: &MtSlot| {
            let dx = i64::from(p.x) - i64::from(s.pos.x);
            let dy = i64::from(p.y) - i64::from(s.pos.y);
            sat(dx.saturating_mul(dx).saturating_add(dy.saturating_mul(dy)))
        };
        let mut k = 0;
        let (m, n) = if num_touches >= size {
            for slot in foreachbit(touches) {
                for p in pt.iter() {
                    buf[k] = dist2(p, &slots[slot as usize]);
                    k += 1;
                }
            }
            (num_touches, size)
        } else {
            for p in pt.iter() {
                for slot in foreachbit(touches) {
                    buf[k] = dist2(p, &slots[slot as usize]);
                    k += 1;
                }
            }
            (size, num_touches)
        };
        let (matrix, rest) = buf.split_at_mut(k);
        wsmouse_matching(matrix, m, n, rest);

        let (r2c, rest) = rest.split_at_mut(m);
        let c2r = &mut rest[..n.max(m)];
        let maxdist = if maxdist != 0 {
            sat(i64::from(maxdist) * i64::from(maxdist))
        } else {
            i32::MAX
        };
        for i in 0..m {
            let j = r2c[i];
            if j >= 0 {
                if matrix[i * n + j as usize] <= maxdist {
                    c2r[j as usize] = i as i32;
                } else {
                    c2r[j as usize] = -1;
                    r2c[i] = -1;
                }
            }
        }

        // The assignments go out of the buffer: the slots change below.
        let mut points_of = [0i32; WSMOUSE_MT_SLOTS_MAX as usize];
        let mut slots_of = [0i32; WSMOUSE_MT_SLOTS_MAX as usize];
        let (p_new, p_old) = if n == size {
            (&c2r[..size], &r2c[..num_touches])
        } else {
            (&r2c[..size], &c2r[..num_touches])
        };
        points_of[..size].copy_from_slice(p_new);
        slots_of[..num_touches].copy_from_slice(p_old);

        for i in 0..size {
            if points_of[i] < 0 {
                let slot = ffs(!(self.mt.touches | self.mt.frame)) - 1;
                if slot < 0 || slot >= self.mt.num_slots {
                    break;
                }
                self.mtstate(slot, pt[i].x, pt[i].y, pt[i].pressure);
                pt[i].slot = slot;
            }
        }

        for (k, slot) in foreachbit(touches).enumerate() {
            let i = slots_of[k];
            if i >= 0 {
                let p = &mut pt[i as usize];
                self.mtstate(slot, p.x, p.y, p.pressure);
                p.slot = slot;
            } else {
                self.mtstate(slot, 0, 0, 0);
            }
        }
    }
}

/// `free_mt_slots`.
fn free_mt_slots(input: &mut WsmouseInput) {
    if input.mt.num_slots != 0 {
        input.mt.num_slots = 0;
        input.mt.slots = None;
        input.mt.matrix = None;
    }
}

/// The memory `wsmouse_mt_init` installs for `num_slots` slots and, with `tracking`, their
/// tracking matrix: `None` for no slot (the C's -1 after the free) or no memory.
pub fn mt_alloc(num_slots: i32, tracking: bool) -> Option<MtMem> {
    let n = num_slots.clamp(0, WSMOUSE_MT_SLOTS_MAX) as usize;
    if n == 0 {
        return None;
    }
    let slots = MArray::new(M_DEVBUF, M_WAITOK, n, |_| MtSlot::default())?;
    let matrix = if tracking {
        Some(MArray::new(
            M_DEVBUF,
            M_WAITOK,
            matrix_size(n) / size_of::<i32>(),
            |_| 0,
        )?)
    } else {
        None
    };
    Some(MtMem {
        slots: Some(slots),
        matrix,
    })
}

/// `wsmouse_mt_init`: initialize MT structures (num_slots, tracking): allocate the MT slots
/// and, if necessary, the buffers for MT tracking. `Err(EINVAL)` for the C's -1 (no slots).
pub fn wsmouse_mt_init<G: ProcGlue>(
    dev: &DevRef,
    num_slots: i32,
    tracking: bool,
) -> Result<(), Errno> {
    let sc = sc_of::<G>(dev);
    if sc.input().input.mt_unchanged(num_slots, tracking) {
        return Ok(());
    }
    let mem = mt_alloc(num_slots, tracking);
    sc.input().input.mt_init(num_slots, tracking, mem)
}

impl WsmouseInput {
    /// Whether `wsmouse_mt_init` of `num_slots` and `tracking` keeps the slots as they are.
    pub fn mt_unchanged(&self, num_slots: i32, tracking: bool) -> bool {
        num_slots == self.mt.num_slots && tracking == (self.flags & MT_TRACKING != 0)
    }

    /// The body of `wsmouse_mt_init`, with the memory [`mt_alloc`] made for it.
    pub fn mt_init(
        &mut self,
        num_slots: i32,
        tracking: bool,
        mem: Option<MtMem>,
    ) -> Result<(), Errno> {
        if self.mt_unchanged(num_slots, tracking) {
            return Ok(());
        }

        free_mt_slots(self);

        if tracking {
            self.flags |= MT_TRACKING;
        } else {
            self.flags &= !MT_TRACKING;
        }
        let n = num_slots.clamp(0, WSMOUSE_MT_SLOTS_MAX);
        if n != 0
            && let Some(mem) = mem
            && mem.slots.as_ref().is_some_and(|s| s.len() == n as usize)
            && mem.matrix.is_some() == tracking
        {
            self.mt.slots = mem.slots;
            self.mt.matrix = mem.matrix;
            self.mt.num_slots = n;
            return Ok(());
        }
        Err(Errno::EINVAL)
    }

    /// The body of `wsmouse_get_params`.
    pub fn get_params(&mut self, params: &mut [WsmouseParam]) -> Result<(), Errno> {
        for param in params.iter_mut() {
            let key = param.key;
            param.value = match key {
                WSMOUSECFG_DX_SCALE => self.filter.h.scale,
                WSMOUSECFG_DY_SCALE => self.filter.v.scale,
                WSMOUSECFG_PRESSURE_LO => self.filter.pressure_lo,
                WSMOUSECFG_PRESSURE_HI => self.filter.pressure_hi,
                WSMOUSECFG_TRKMAXDIST => self.filter.tracking_maxdist,
                WSMOUSECFG_SWAPXY => self.filter.swapxy,
                WSMOUSECFG_X_INV => self.filter.h.inv,
                WSMOUSECFG_Y_INV => self.filter.v.inv,
                WSMOUSECFG_REVERSE_SCROLLING => i32::from(self.flags & REVERSE_SCROLLING != 0),
                WSMOUSECFG_DX_MAX => self.filter.h.dmax,
                WSMOUSECFG_DY_MAX => self.filter.v.dmax,
                WSMOUSECFG_X_HYSTERESIS => self.filter.h.hysteresis,
                WSMOUSECFG_Y_HYSTERESIS => self.filter.v.hysteresis,
                WSMOUSECFG_DECELERATION => self.filter.dclr,
                WSMOUSECFG_STRONG_HYSTERESIS => 0, // The feature has been removed.
                WSMOUSECFG_SMOOTHING => (self.filter.mode & SMOOTHING_MASK) as i32,
                WSMOUSECFG_LOG_INPUT => i32::from(self.flags & LOG_INPUT != 0),
                WSMOUSECFG_LOG_EVENTS => i32::from(self.flags & LOG_EVENTS != 0),
                _ => wstpad_get_param(self, key)?,
            };
        }

        Ok(())
    }

    /// The body of `wsmouse_set_params`. `tp` is the touchpad state a configuration may
    /// install (made outside the lock; none from the ioctl: a touchpad parameter needs the
    /// state to be there already).
    pub fn set_params(&mut self, params: &[WsmouseParam], tp: Option<Tpad>) -> Result<(), Errno> {
        let mut needreset = false;

        for param in params {
            let (key, val) = (param.key, param.value);
            match key {
                WSMOUSECFG_PRESSURE_LO => {
                    self.filter.pressure_lo = val;
                    if val > self.filter.pressure_hi {
                        self.filter.pressure_hi = val;
                    }
                    self.touch.min_pressure = self.filter.pressure_hi;
                }
                WSMOUSECFG_PRESSURE_HI => {
                    self.filter.pressure_hi = val;
                    if val < self.filter.pressure_lo {
                        self.filter.pressure_lo = val;
                    }
                    self.touch.min_pressure = val;
                }
                WSMOUSECFG_X_HYSTERESIS => self.filter.h.hysteresis = val,
                WSMOUSECFG_Y_HYSTERESIS => self.filter.v.hysteresis = val,
                WSMOUSECFG_DECELERATION => {
                    self.filter.dclr = val;
                    wstpad_init_deceleration(self);
                }
                WSMOUSECFG_DX_SCALE => self.filter.h.scale = val,
                WSMOUSECFG_DY_SCALE => self.filter.v.scale = val,
                WSMOUSECFG_TRKMAXDIST => self.filter.tracking_maxdist = val,
                WSMOUSECFG_SWAPXY => self.filter.swapxy = val,
                WSMOUSECFG_X_INV => self.filter.h.inv = val,
                WSMOUSECFG_Y_INV => self.filter.v.inv = val,
                WSMOUSECFG_REVERSE_SCROLLING => set_flag(&mut self.flags, REVERSE_SCROLLING, val),
                WSMOUSECFG_DX_MAX => self.filter.h.dmax = val,
                WSMOUSECFG_DY_MAX => self.filter.v.dmax = val,
                WSMOUSECFG_SMOOTHING => {
                    self.filter.mode &= !SMOOTHING_MASK;
                    self.filter.mode |= val as u32 & SMOOTHING_MASK;
                }
                WSMOUSECFG_LOG_INPUT => set_flag(&mut self.flags, LOG_INPUT, val),
                WSMOUSECFG_LOG_EVENTS => set_flag(&mut self.flags, LOG_EVENTS, val),
                _ => {
                    needreset = true;
                    wstpad_set_param(self, key, val)?;
                }
            }
        }

        // Reset soft-states if touchpad parameters changed
        if needreset {
            wstpad_reset(self);
            return wstpad_configure(self, tp);
        }

        Ok(())
    }

    /// The body of `wsmouse_set_mode`.
    pub fn set_mode(&mut self, mode: i32) -> bool {
        if mode == WSMOUSE_COMPAT {
            self.flags &= !TPAD_NATIVE_MODE;
            self.flags |= TPAD_COMPAT_MODE;
            true
        } else if mode == WSMOUSE_NATIVE {
            self.flags &= !TPAD_COMPAT_MODE;
            self.flags |= TPAD_NATIVE_MODE;
            true
        } else {
            false
        }
    }

    /// The body of `wsmouse_configure`, with the memory [`ConfigNeeds::alloc`] made for it.
    pub fn configure(
        &mut self,
        params: Option<&[WsmouseParam]>,
        mem: ConfigMem,
    ) -> Result<(), Errno> {
        let ConfigMem { mt, mut tp } = mem;
        if self.flags & CONFIGURED == 0 {
            if self.hw.x_max != 0 && self.hw.y_max != 0 && self.hw.flags & WSMOUSEHW_LR_DOWN != 0 {
                self.filter.v.inv = self.hw.y_max.wrapping_add(self.hw.y_min);
            }
            self.filter.ratio = 1 << 12;
            if self.hw.h_res > 0 && self.hw.v_res > 0 {
                self.filter.ratio = sat(i64::from(self.filter.ratio) * i64::from(self.hw.h_res)
                    / i64::from(self.hw.v_res));
            }
            let tracking = self.hw.flags & WSMOUSEHW_MT_TRACKING != 0;
            let mt_ok = if self.mt_unchanged(self.hw.mt_slots, tracking) {
                true
            } else {
                self.mt_init(self.hw.mt_slots, tracking, mt).is_ok()
            };
            if !mt_ok {
                printf(format_args!(
                    "wsmouse_configure: MT initialization failed.\n"
                ));
                return Err(Errno::EINVAL);
            }
            if is_touchpad(self) && wstpad_configure(self, tp.take()).is_err() {
                printf(format_args!("wstpad_configure: Initialization failed.\n"));
                return Err(Errno::EINVAL);
            }
            self.flags |= CONFIGURED;
            if let Some(params) = params {
                self.set_params(params, None)?;
            }
        }
        if is_touchpad(self) {
            self.set_mode(WSMOUSE_COMPAT);
        }

        Ok(())
    }
}

/// `flags |= flag` for a non-zero `val`, `flags &= ~flag` for 0.
fn set_flag(flags: &mut u32, flag: u32, val: i32) {
    if val != 0 {
        *flags |= flag;
    } else {
        *flags &= !flag;
    }
}

/// `wsmouse_get_params`: read parameter values (`EINVAL` or `wstpad_get_param`'s error for
/// an unknown key).
pub fn wsmouse_get_params<G: ProcGlue>(
    dev: &DevRef,
    params: &mut [WsmouseParam],
) -> Result<(), Errno> {
    with_input::<G, _>(dev, |input| input.get_params(params))
}

/// `wsmouse_set_params`: set parameter values.
pub fn wsmouse_set_params<G: ProcGlue>(dev: &DevRef, params: &[WsmouseParam]) -> Result<(), Errno> {
    with_input::<G, _>(dev, |input| input.set_params(params, None))
}

/// `wsmouse_set_mode`: switch between compatibility mode and native mode; `false` for an
/// unknown mode (the C's -1).
pub fn wsmouse_set_mode<G: ProcGlue>(dev: &DevRef, mode: i32) -> bool {
    with_input::<G, _>(dev, |input| input.set_mode(mode))
}

/// `wsmouse_get_hw`: the hardware description, read (a copy, taken under the input's
/// lock); a driver writes it with [`wsmouse_set_hw`].
pub fn wsmouse_get_hw<G: ProcGlue>(dev: &DevRef) -> Wsmousehw {
    with_input::<G, _>(dev, |input| input.hw)
}

/// `hw = wsmouse_get_hw(..); hw->... = ..;`: `f` fills the hardware description a driver
/// gives before `wsmouse_configure`, under the input's lock, which is left when `f`
/// returns. `f` must not call back into the mouse (its lock is held).
pub fn wsmouse_set_hw<G: ProcGlue, R>(dev: &DevRef, f: impl FnOnce(&mut Wsmousehw) -> R) -> R {
    with_input::<G, _>(dev, |input| f(&mut input.hw))
}

/// `wsmouse_configure`: create a default configuration based on the hardware infos in the
/// 'hw' fields. The 'params' argument is optional, hardware drivers can use it to modify
/// the generic defaults. Up to now this function is only useful for touchpads.
pub fn wsmouse_configure<G: ProcGlue>(
    dev: &DevRef,
    params: Option<&[WsmouseParam]>,
) -> Result<(), Errno> {
    let sc = sc_of::<G>(dev);
    let mem = {
        let cell = sc.input();
        ConfigNeeds::of(&cell.input)
    }
    .alloc::<G>(dev.softc());
    sc.input().input.configure(params, mem)
}

/// `wsmouse_input_reset`: clear the input state (the open of the mouse).
pub fn wsmouse_input_reset(input: &mut WsmouseInput) {
    input.btn = BtnState::default();
    input.motion = MotionState::default();
    input.touch = TouchState::default();
    input.touch.min_pressure = input.filter.pressure_hi;
    let num_slots = input.mt.num_slots;
    if num_slots != 0 {
        let (slots, matrix) = (input.mt.slots.take(), input.mt.matrix.take());
        input.mt = MtState::default();
        input.mt.num_slots = num_slots;
        input.mt.slots = slots;
        input.mt.matrix = matrix;
        input.mt.slots_mut().fill(MtSlot::default());
    }
    if input.tp.is_some() {
        wstpad_reset(input);
    }
}

/// `wsmouse_input_cleanup`: free the input's allocations (the detach of the mouse). The
/// touchpad state comes back for [`wstpad_stop`], with the input's lock left.
pub fn wsmouse_input_cleanup(input: &mut WsmouseInput) -> Option<Tpad> {
    let tp = wstpad_cleanup(input);

    free_mt_slots(input);
    tp
}

impl<G: ProcGlue> WsSource<G> for WsmouseSoftc<G> {
    fn src_type(&self) -> i32 {
        WSMUX_MOUSE
    }
    fn evsrc(&self) -> &Wsevsrc<G> {
        &self.sc_base
    }
    fn dopen(&self, evp: &MArc<Wseventvar<G>>) -> Result<(), Errno> {
        wsmouse_mux_open(self, evp)
    }
    fn dclose(&self) -> Result<(), Errno> {
        wsmouse_mux_close(self)
    }
    fn dioctl(
        &self,
        cmd: u64,
        data: &mut [u8],
        flag: i32,
        p: Option<&Thread<G>>,
    ) -> Result<(), Errno> {
        wsmousedoioctl(self, cmd, data, flag, p)
    }
}

impl<G: ProcGlue> Driver for WsmouseDriver<G> {
    const NAME: &'static [u8] = b"wsmouse";
    const CLASS: Devclass = DV_TTY;
    type Bus = WsMouseDev;
    type Softc = WsmouseSoftc<G>;

    fn units() -> &'static UnitTable {
        &WSMOUSE_UNITS
    }
    fn softc(id: &Ident<'_>) -> WsmouseSoftc<G> {
        match WsmouseSoftc::<G>::new(*id.xname, id.unit, M_NOWAIT) {
            Some(sc) => sc,
            None => kpanic(format_args!(
                "config_make_softc: allocation for device softc failed"
            )),
        }
    }
    fn probe(_parent: Option<&DevRef>, _m: &Match, _ap: &WsMouseArgs) -> i32 {
        wsmouse_match()
    }
    fn attach(parent: Option<&DevRef>, dev: &DevRef, _sc: &WsmouseSoftc<G>, ap: &WsMouseArgs) {
        wsmouse_attach::<G>(parent, dev, ap);
    }
    fn detach(dev: &DevRef, _sc: &WsmouseSoftc<G>, flags: i32) -> Result<(), Errno> {
        wsmouse_detach::<G>(dev, flags)
    }
    fn activate(dev: &DevRef, _sc: &WsmouseSoftc<G>, act: i32) -> Option<Result<(), Errno>> {
        Some(wsmouse_activate::<G>(dev, act))
    }
}

impl<G: ProcGlue> CharDevice<G> for WsmouseDev<G> {
    fn open(&self, dev: Dev, oflags: i32, devtype: i32, p: &Thread<G>) -> Result<(), Errno> {
        wsmouseopen::<G>(dev, oflags, devtype, p)
    }

    fn close(
        &self,
        dev: Dev,
        fflag: i32,
        devtype: i32,
        p: Option<&Thread<G>>,
    ) -> Result<(), Errno> {
        wsmouseclose::<G>(dev, fflag, devtype, p)
    }

    fn read(&self, dev: Dev, uio: &mut Uio<'_, G>, ioflag: i32) -> Result<(), Errno> {
        wsmouseread::<G>(dev, uio, ioflag)
    }

    fn ioctl(
        &self,
        dev: Dev,
        cmd: u64,
        data: &mut [u8],
        fflag: i32,
        p: &Thread<G>,
    ) -> Result<(), Errno> {
        wsmouseioctl::<G>(dev, cmd, data, fflag, p)
    }

    fn kqfilter(&self, dev: Dev, kn: &Knote<G>) -> Result<(), Errno> {
        wsmousekqfilter::<G>(dev, kn)
    }
}

/// Host tests: the unit table back to empty, as its mice are an earlier test's memory when a
/// test of `bsd`'s gives each test fresh kernel memory; forgotten, never freed. The
/// kernel's own tests number their mice apart instead.
#[cfg(any(test, feature = "doubles"))]
pub fn wsmouse_test_reset() {
    let mut w = crate::dev::autoconf::TREE.lock();
    WSMOUSE_UNITS.forget(&mut w);
}

/* </CODE> */

/* <TESTS> */
#[cfg(test)]
pub(crate) mod tests {
    // Host tests of the mouse: a fake driver reports through the interface `ums(4)` will use,
    // and the events that reach the queue are checked: buttons, motion and scrolling, the
    // filters (scale with remainder, inversion, swapped axes, reversed scrolling), absolute
    // positions and touches, the queue overflow and `RESYNC` (the frame is published whole or
    // not at all), multitouch pointer control, slot tracking (`wsmouse_mtframe` over
    // `wsmouse_matching`), the parameter ioctls, the configuration's allocations made outside
    // the input's lock, values at the ends of `int`, and a mouse attached by autoconf that
    // joins, leaves and rejoins its mux. `wstpad.rs`'s tests use `mouse` and `drain`.

    use core::sync::atomic::AtomicI32;
    use std::vec::Vec;

    use sysdefs::base::types::makedev;
    use sysdefs::dev::wscons::io::{
        WSCONS_EVENT_HSCROLL, WSCONS_EVENT_MOUSE_ABSOLUTE_X, WSCONS_EVENT_MOUSE_ABSOLUTE_Y,
        WSCONS_EVENT_MOUSE_DELTA_W, WSCONS_EVENT_MOUSE_DELTA_X, WSCONS_EVENT_MOUSE_DELTA_Y,
        WSCONS_EVENT_MOUSE_DELTA_Z, WSCONS_EVENT_MOUSE_DOWN, WSCONS_EVENT_MOUSE_UP,
        WSCONS_EVENT_TOUCH_CONTACTS, WSCONS_EVENT_TOUCH_PRESSURE, WSCONS_EVENT_VSCROLL,
        WSMOUSE_TYPE_USB, WSMOUSEIO_GTYPE, WSMUXIO_ADD_DEVICE, WSMUXIO_LIST_DEVICES,
        WSMUXIO_REMOVE_DEVICE, WsmuxDevice, WsmuxDeviceList,
    };

    use super::*;
    use crate::dev::autoconf::tests::row_loc;
    use crate::dev::device::{ConfigRow, Device, DriverOps, FSTATE_NOTFOUND, Typed};
    use crate::dev::pv::virtio::test_node;
    use crate::dev::wscons::wsevent::WSEVENT_QSIZE;
    use crate::dev::wscons::wsmux::{wsmux_do_close, wsmux_do_ioctl, wsmux_do_open};
    use crate::file::event::tests::Kg;
    use crate::fs::vnode::IO_NDELAY;
    use crate::testutil;

    /// How many times the fake driver was enabled minus disabled.
    static ENABLED: AtomicI32 = AtomicI32::new(0);

    /// The fake driver: it answers `WSMOUSEIO_GTYPE` (a USB mouse) and nothing else.
    struct FakeMouse;

    impl WsMouse for FakeMouse {
        fn enable(&self) -> Result<(), Errno> {
            ENABLED.fetch_add(1, Ordering::Relaxed);
            Ok(())
        }
        fn ioctl(&self, cmd: u64, data: &mut [u8], _flag: i32) -> Result<bool, Errno> {
            if cmd == WSMOUSEIO_GTYPE {
                ret(data, &WSMOUSE_TYPE_USB)?;
                return Ok(true);
            }
            Ok(false)
        }
        fn disable(&self) {
            ENABLED.fetch_sub(1, Ordering::Relaxed);
        }
    }

    /// `an_attached_mouse_feeds_its_mux`'s own count: `ENABLED` is shared with every other
    /// test that opens a `FakeMouse`, and those run in parallel with it.
    static UNIT30_ENABLED: AtomicI32 = AtomicI32::new(0);

    /// The fake driver of `an_attached_mouse_feeds_its_mux`: `FakeMouse` counted apart.
    struct Unit30Mouse;

    impl WsMouse for Unit30Mouse {
        fn enable(&self) -> Result<(), Errno> {
            UNIT30_ENABLED.fetch_add(1, Ordering::Relaxed);
            Ok(())
        }
        fn ioctl(&self, cmd: u64, data: &mut [u8], flag: i32) -> Result<bool, Errno> {
            FakeMouse.ioctl(cmd, data, flag)
        }
        fn disable(&self) {
            UNIT30_ENABLED.fetch_sub(1, Ordering::Relaxed);
        }
    }

    fn unit30_ops(_parent: &DevRef) -> Box<dyn WsMouse> {
        Box::new(Unit30Mouse)
    }

    /// A row of nothing: the fixture's node is never attached.
    struct NoRow;

    impl ConfigRow for NoRow {
        fn driver(&'static self) -> &'static dyn DriverOps {
            panic!("never attached")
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

    static NO_ROW: NoRow = NoRow;

    /// A mouse over the fake driver, opened directly: its own queue receives the events.
    pub(crate) struct Mouse {
        /// The softc.
        pub sc: MArc<WsmouseSoftc<Kg>>,
        /// Its node, holding the softc as autoconf's would.
        pub dev: DevRef,
    }

    pub(crate) fn mouse() -> Mouse {
        testutil::install();
        let mut xname = [0u8; 16];
        xname[..9].copy_from_slice(b"wsmouse99");
        let sc = WsmouseSoftc::<Kg>::new(xname, 99, M_NOWAIT)
            .and_then(|sc| MArc::new(M_DEVBUF, M_NOWAIT, sc))
            .unwrap();
        assert!(sc.set_ops(Box::new(FakeMouse)).is_ok());
        let id = Ident {
            class: DV_TTY,
            unit: 99,
            xname: &xname,
            row: &NO_ROW,
            parent: None,
        };
        let dev = Device::new(&id, 0, MArc::erase(sc.clone()));
        let evar = sc.sc_base.me_evar();
        evar.wsevent_init().unwrap();
        wsmousedoopen(&sc, evar).unwrap();
        Mouse { sc, dev }
    }

    /// A reader of `room` bytes.
    struct Reader {
        room: usize,
        got: Vec<u8>,
    }

    impl UioMove for Reader {
        fn resid(&self) -> usize {
            self.room - self.got.len()
        }
        fn uiomove(&mut self, buf: &mut [u8]) -> Result<(), Errno> {
            let n = buf.len().min(self.resid());
            self.got.extend_from_slice(&buf[..n]);
            Ok(())
        }
        fn nonblock(&self) -> bool {
            true
        }
        fn is_write(&self) -> bool {
            false
        }
        fn set_resid(&mut self, resid: usize) {
            self.room = self.got.len() + resid;
        }
    }

    /// Every queued event of `evar`, read as `read(2)` reads them, emptying the queue.
    fn read_all(evar: &Wseventvar<Kg>) -> Vec<WsconsEvent> {
        const EV: usize = size_of::<WsconsEvent>();
        let mut r = Reader {
            room: EV * WSEVENT_QSIZE as usize,
            got: Vec::new(),
        };
        match evar.wsevent_read(&mut r, IO_NDELAY) {
            Ok(()) => {}
            Err(Errno::EWOULDBLOCK) => return Vec::new(),
            Err(e) => panic!("wsevent_read: {e:?}"),
        }
        r.got
            .chunks(EV)
            .map(|c| arg::<WsconsEvent>(c).unwrap())
            .collect()
    }

    /// The (type, value) of every queued event, emptying the queue.
    pub(crate) fn drain(m: &Mouse) -> Vec<(u32, i32)> {
        let evar = m.sc.sc_base.evp().unwrap();
        read_all(&evar)
            .into_iter()
            .map(|e| (e.type_, e.value))
            .collect()
    }

    const DOWN: u32 = WSCONS_EVENT_MOUSE_DOWN;
    const UP: u32 = WSCONS_EVENT_MOUSE_UP;
    const DX: u32 = WSCONS_EVENT_MOUSE_DELTA_X;
    const DY: u32 = WSCONS_EVENT_MOUSE_DELTA_Y;
    const DZ: u32 = WSCONS_EVENT_MOUSE_DELTA_Z;
    const DW: u32 = WSCONS_EVENT_MOUSE_DELTA_W;
    const AX: u32 = WSCONS_EVENT_MOUSE_ABSOLUTE_X;
    const AY: u32 = WSCONS_EVENT_MOUSE_ABSOLUTE_Y;
    const PRESSURE: u32 = WSCONS_EVENT_TOUCH_PRESSURE;
    const CONTACTS: u32 = WSCONS_EVENT_TOUCH_CONTACTS;
    const SYNC: u32 = WSCONS_EVENT_SYNC;

    fn set(m: &Mouse, pairs: &[(i32, i32)]) -> Result<(), Errno> {
        let params: Vec<WsmouseParam> = pairs
            .iter()
            .map(|&(key, value)| WsmouseParam { key, value })
            .collect();
        wsmouse_set_params::<Kg>(&m.dev, &params)
    }

    /// `WSMOUSE_INPUT(dev, btns, dx, dy, dz, dw)`.
    fn input(m: &Mouse, btns: u32, dx: i32, dy: i32, dz: i32, dw: i32) {
        wsmouse_input_frame::<Kg>(&m.dev, btns, dx, dy, dz, dw);
    }

    /// `WSMOUSE_TOUCH(dev, btns, x, y, pressure, contacts)`.
    fn touch(m: &Mouse, btns: u32, x: i32, y: i32, pressure: i32, contacts: i32) {
        wsmouse_touch_frame::<Kg>(&m.dev, btns, x, y, pressure, contacts);
    }

    #[test]
    fn buttons_motion_and_wheels_become_one_frame() {
        let m = mouse();
        assert!(ENABLED.load(Ordering::Relaxed) > 0);

        input(&m, 0b101, 3, -2, 1, -1);
        let evs = read_all(&m.sc.sc_base.evp().unwrap());
        assert_eq!(
            evs.iter().map(|e| (e.type_, e.value)).collect::<Vec<_>>(),
            [
                (DOWN, 0),
                (DOWN, 2),
                (DX, 3),
                (DY, -2),
                (DZ, 1),
                (DW, -1),
                (SYNC, 0)
            ]
        );
        // One time stamp for the whole frame.
        assert!(evs.iter().all(|e| e.time == evs[0].time));

        input(&m, 0b100, 0, 0, 0, 0);
        assert_eq!(drain(&m), [(UP, 0), (SYNC, 0)]);
        // Nothing changed: no events, not even a SYNC.
        input(&m, 0b100, 0, 0, 0, 0);
        assert!(drain(&m).is_empty());

        // A change that is undone before the sync is no change.
        wsmouse_buttons::<Kg>(&m.dev, 0b110);
        wsmouse_buttons::<Kg>(&m.dev, 0b100);
        wsmouse_input_sync::<Kg>(&m.dev);
        assert!(drain(&m).is_empty());
    }

    #[test]
    fn filters_scale_invert_swap_and_reverse() {
        let m = mouse();

        // Half speed: the remainder carries the half pixel over.
        set(&m, &[(WSMOUSECFG_DX_SCALE, 2048)]).unwrap();
        input(&m, 0, 3, 0, 0, 0);
        input(&m, 0, 3, 0, 0, 0);
        input(&m, 0, -3, 0, 0, 0);
        input(&m, 0, -3, 0, 0, 0);
        assert_eq!(
            drain(&m),
            [
                (DX, 1),
                (SYNC, 0),
                (DX, 2),
                (SYNC, 0),
                (DX, -1),
                (SYNC, 0),
                (DX, -2),
                (SYNC, 0)
            ]
        );
        // 1 * 0.5 with an empty remainder is no event at all.
        input(&m, 0, 1, 0, 0, 0);
        assert!(drain(&m).is_empty());

        set(
            &m,
            &[
                (WSMOUSECFG_DX_SCALE, 0),
                (WSMOUSECFG_X_INV, 1),
                (WSMOUSECFG_SWAPXY, 1),
                (WSMOUSECFG_REVERSE_SCROLLING, 1),
            ],
        )
        .unwrap();
        input(&m, 0, 5, 7, 2, 3);
        assert_eq!(
            drain(&m),
            [(DY, -5), (DX, 7), (DZ, -2), (DW, -3), (SYNC, 0)]
        );

        // A touchpad's wheels are scroll events.
        m.sc.input().input.hw.hw_type = WSMOUSEHW_TOUCHPAD;
        set(&m, &[(WSMOUSECFG_REVERSE_SCROLLING, 0)]).unwrap();
        input(&m, 0, 0, 0, 2, 3);
        assert_eq!(
            drain(&m),
            [
                (WSCONS_EVENT_VSCROLL, 2),
                (WSCONS_EVENT_HSCROLL, 3),
                (SYNC, 0)
            ]
        );
    }

    #[test]
    fn absolute_positions_and_touches() {
        let m = mouse();

        touch(&m, 0, 100, 200, 50, 0);
        assert_eq!(
            drain(&m),
            [
                (AX, 100),
                (AY, 200),
                (PRESSURE, 50),
                (CONTACTS, 1),
                (SYNC, 0)
            ]
        );
        // Only Y moved; inverted Y is (inv - y).
        set(&m, &[(WSMOUSECFG_Y_INV, 1000)]).unwrap();
        touch(&m, 0, 100, 250, 50, 0);
        assert_eq!(drain(&m), [(AY, 750), (SYNC, 0)]);

        // The release: pressure 0 drops the (arbitrary) coordinates the driver reports.
        touch(&m, 0, 0, 0, 0, 0);
        assert_eq!(drain(&m), [(PRESSURE, 0), (CONTACTS, 0), (SYNC, 0)]);
        let cell = m.sc.input();
        assert_eq!(
            (cell.input.motion.pos.x, cell.input.motion.pos.y),
            (100, 250)
        );
    }

    #[test]
    fn pressure_limits_and_hysteresis() {
        let m = mouse();
        let mut cell = m.sc.input();
        let input = &mut cell.input;

        // Below the threshold a touch is no touch; a negative pressure is "at the limit".
        input.filter.pressure_lo = 20;
        input.filter.pressure_hi = 30;
        input.touch.min_pressure = 30;
        input.touch(25, 1);
        assert_eq!((input.touch.pressure, input.touch.contacts), (0, 0));
        input.touch(-1, 0);
        assert_eq!((input.touch.pressure, input.touch.contacts), (30, 1));
        // Once touching, the low limit applies until the touch ends.
        wsmouse_touch_update(input);
        assert_eq!(input.touch.min_pressure, 20);
        input.touch.sync = 0;
        input.touch.prev_contacts = 1; // as the sync leaves it
        input.touch(10, 1);
        wsmouse_touch_update(input);
        assert_eq!(input.touch.min_pressure, 30);

        input.filter.h.hysteresis = 4;
        input.filter.v.hysteresis = 4;
        let mut pos = Position {
            acc_dx: 3,
            acc_dy: -3,
            ..Position::default()
        };
        assert!(wsmouse_hysteresis(input, &pos));
        pos.acc_dy = -4;
        assert!(!wsmouse_hysteresis(input, &pos));

        // Deltas accumulate while they keep their direction.
        let mut sync = 0;
        set_x(&mut pos, 2, &mut sync, SYNC_X);
        set_x(&mut pos, 2, &mut sync, SYNC_X);
        assert_eq!((pos.x, pos.dx, pos.acc_dx, sync), (2, 2, 5, SYNC_X));
        // A second report before the sync replaces the first one's delta.
        set_x(&mut pos, 4, &mut sync, SYNC_X);
        assert_eq!((pos.x, pos.dx, pos.acc_dx), (4, 4, 7));
        sync = 0;
        set_x(&mut pos, 1, &mut sync, SYNC_X);
        assert_eq!((pos.dx, pos.acc_dx), (-3, -3));
    }

    #[test]
    fn a_full_queue_drops_the_frame_and_resyncs() {
        let m = mouse();
        let evar = m.sc.sc_base.evp().unwrap();

        // Room for one event (the ring keeps a slot empty): the frame needs four.
        {
            let mut ring = evar.lock();
            for _ in 0..WSEVENT_QSIZE - 2 {
                ring.put_dummy();
            }
        }
        input(&m, 1, 4, 0, 0, 0);
        wsmouse_position::<Kg>(&m.dev, 10, 10);
        wsmouse_input_sync::<Kg>(&m.dev);
        assert_eq!(
            evar.lock().len(),
            WSEVENT_QSIZE - 2,
            "nothing published, not even the event that fit"
        );
        assert_ne!(m.sc.input().input.flags & RESYNC, 0);

        // With room again the button and the position come back; the stale delta does not.
        assert_eq!(read_all(&evar).len(), WSEVENT_QSIZE as usize - 2);
        wsmouse_input_sync::<Kg>(&m.dev);
        assert_eq!(drain(&m), [(DOWN, 0), (AX, 10), (AY, 10), (SYNC, 0)]);
        assert_eq!(m.sc.input().input.flags & RESYNC, 0);
    }

    #[test]
    fn the_pointer_follows_the_moving_touch() {
        let m = mouse();
        let d = &m.dev;
        wsmouse_mt_init::<Kg>(d, 3, false).unwrap();
        assert!(
            wsmouse_mt_init::<Kg>(d, 3, false).is_ok(),
            "same layout: nothing to do"
        );

        wsmouse_mtstate::<Kg>(d, 0, 100, 100, 50);
        wsmouse_input_sync::<Kg>(d);
        assert_eq!(
            drain(&m),
            [
                (AX, 100),
                (AY, 100),
                (PRESSURE, 50),
                (CONTACTS, 1),
                (SYNC, 0)
            ]
        );
        assert_eq!(m.sc.input().input.mt.ptr, 0b01);

        // A second touch does not take the pointer.
        wsmouse_mtstate::<Kg>(d, 1, 500, 500, 60);
        wsmouse_input_sync::<Kg>(d);
        assert_eq!(drain(&m), [(CONTACTS, 2), (SYNC, 0)]);

        // Moving only the second touch: after a whole cycle without the first one moving,
        // the pointer jumps to it, without a jump of the deltas.
        for (i, x) in [510, 520, 530].into_iter().enumerate() {
            wsmouse_mtstate::<Kg>(d, 1, x, x, 60);
            wsmouse_input_sync::<Kg>(d);
            let ptr = m.sc.input().input.mt.ptr;
            assert_eq!(ptr, if i < 2 { 0b01 } else { 0b10 }, "frame {i}");
        }
        let evs = drain(&m);
        assert_eq!(
            evs[evs.len() - 4..],
            [(AX, 530), (AY, 530), (PRESSURE, 60), (SYNC, 0)]
        );
        assert_eq!(m.sc.input().input.motion.pos.dx, 0);

        // Lifting the first touch leaves the second in control.
        wsmouse_mtstate::<Kg>(d, 0, 0, 0, 0);
        wsmouse_input_sync::<Kg>(d);
        assert_eq!(drain(&m), [(CONTACTS, 1), (SYNC, 0)]);
        let cell = m.sc.input();
        assert_eq!(
            (
                cell.input.mt.touches,
                cell.input.mt.ptr,
                cell.input.mt.num_touches
            ),
            (0b10, 0b10, 1)
        );
    }

    #[test]
    fn set_routes_single_values() {
        let m = mouse();
        let d = &m.dev;
        wsmouse_mt_init::<Kg>(d, 2, false).unwrap();
        assert!(wsmouse_is_mt_code(WSMOUSE_MT_PRESSURE));

        wsmouse_set::<Kg>(d, WSMOUSE_ABS_X, 10, 0);
        wsmouse_set::<Kg>(d, WSMOUSE_REL_X, 5, 0);
        wsmouse_set::<Kg>(d, WSMOUSE_ABS_Y, 7, 0);
        wsmouse_set::<Kg>(d, WSMOUSE_MT_PRESSURE, 40, 1);
        wsmouse_set::<Kg>(d, WSMOUSE_MT_ABS_X, 300, 1);
        wsmouse_set::<Kg>(d, WSMOUSE_MT_REL_Y, 20, 1);
        wsmouse_set::<Kg>(d, WSMOUSE_MT_ABS_X, 1, 9); // no such slot
        wsmouse_set::<Kg>(d, WSMOUSE_TOUCH_WIDTH, 3, 0);
        let cell = m.sc.input();
        let input = &cell.input;
        assert_eq!((input.motion.pos.x, input.motion.pos.y), (15, 7));
        let s = input.mt.slots()[1];
        assert_eq!((s.pos.x, s.pos.y, s.pressure), (300, 20, 40));
        assert_eq!(input.mt.touches, 0b10);
        assert_eq!(input.touch.width, 3);
    }

    fn pt(x: i32, y: i32) -> Mtpoint {
        Mtpoint {
            x,
            y,
            pressure: 50,
            slot: -1,
        }
    }

    #[test]
    fn tracking_ids_and_frames_keep_their_slots() {
        let m = mouse();
        let d = &m.dev;
        assert_eq!(wsmouse_id_to_slot::<Kg>(d, 7), -1, "no slots yet");
        wsmouse_mt_init::<Kg>(d, 2, false).unwrap();
        assert_eq!(wsmouse_id_to_slot::<Kg>(d, 7), 0);
        assert_eq!(wsmouse_id_to_slot::<Kg>(d, 9), 1);
        assert_eq!(
            wsmouse_id_to_slot::<Kg>(d, 11),
            -1,
            "both slots taken this frame"
        );
        wsmouse_mtstate::<Kg>(d, 0, 1, 1, 50);
        wsmouse_input_sync::<Kg>(d);
        assert_eq!(wsmouse_id_to_slot::<Kg>(d, 7), 0, "a known touch");

        // Point-based input with tracking.
        wsmouse_mt_init::<Kg>(d, 3, true).unwrap();
        let mut pts = [pt(10, 10), pt(100, 100)];
        wsmouse_mtframe::<Kg>(d, &mut pts);
        assert_eq!((pts[0].slot, pts[1].slot), (0, 1));
        wsmouse_input_sync::<Kg>(d);

        // The same touches in the other order, slightly moved.
        let mut pts = [pt(102, 101), pt(11, 12)];
        wsmouse_mtframe::<Kg>(d, &mut pts);
        assert_eq!((pts[0].slot, pts[1].slot), (1, 0));
        wsmouse_input_sync::<Kg>(d);

        // One touch left: the nearest slot keeps it, the other is released.
        let mut pts = [pt(12, 12)];
        wsmouse_mtframe::<Kg>(d, &mut pts);
        assert_eq!(pts[0].slot, 0);
        wsmouse_input_sync::<Kg>(d);
        assert_eq!(m.sc.input().input.mt.touches, 0b001);

        // Beyond the tracking distance a point is a new touch.
        set(&m, &[(WSMOUSECFG_TRKMAXDIST, 5)]).unwrap();
        let mut pts = [pt(200, 200)];
        wsmouse_mtframe::<Kg>(d, &mut pts);
        assert_eq!(pts[0].slot, 1);
        wsmouse_input_sync::<Kg>(d);
        assert_eq!(m.sc.input().input.mt.touches, 0b010);

        let tp = wsmouse_input_cleanup(&mut m.sc.input().input);
        assert!(tp.is_none(), "a mouse has no touchpad state");
        assert!(m.sc.input().input.mt.slots.is_none());
    }

    /// A tiny deterministic generator for the matching test.
    fn lcg(seed: &mut u32) -> i32 {
        *seed = seed.wrapping_mul(1_103_515_245).wrapping_add(12345);
        ((*seed >> 16) % 1000) as i32
    }

    /// The minimum of the sum over every assignment of the n columns to distinct rows.
    fn brute_force(matrix: &[i32], m: usize, n: usize) -> i32 {
        fn go(matrix: &[i32], m: usize, n: usize, col: usize, used: &mut [bool]) -> i32 {
            if col == n {
                return 0;
            }
            let mut best = i32::MAX;
            for row in 0..m {
                if !used[row] {
                    used[row] = true;
                    let rest = go(matrix, m, n, col + 1, used);
                    used[row] = false;
                    best = best.min(matrix[row * n + col] + rest);
                }
            }
            best
        }
        go(matrix, m, n, 0, &mut [false; 8])
    }

    #[test]
    fn matching_finds_the_minimum_weight_assignment() {
        let mut seed = 1;
        for (m, n) in [(1, 1), (2, 2), (3, 2), (4, 4), (5, 3), (6, 6), (4, 0)] {
            for _ in 0..30 {
                let matrix: Vec<i32> = (0..m * n).map(|_| lcg(&mut seed)).collect();
                let mut buffer = std::vec![0; 3 * m + 3 * n];
                wsmouse_matching(&matrix, m, n, &mut buffer);
                let r2c = &buffer[..m];
                let mut seen = std::vec![false; n];
                let mut sum = 0;
                for (row, &col) in r2c.iter().enumerate() {
                    if col >= 0 {
                        assert!(!seen[col as usize], "column {col} twice");
                        seen[col as usize] = true;
                        sum += matrix[row * n + col as usize];
                    }
                }
                assert!(seen.iter().all(|&s| s), "every column assigned");
                assert_eq!(sum, brute_force(&matrix, m, n), "{m}x{n} {matrix:?}");
            }
        }
    }

    /// Any input of `0 ..= INT_MAX` (the squared distances `wsmouse_mtframe` gives it),
    /// beyond the range where the C's sums are exact, still yields an assignment: every
    /// column once, no index out of bounds, no endless path.
    #[test]
    fn matching_is_total_up_to_int_max() {
        let mut seed: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut next = || {
            seed = seed
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            let v = i32::try_from((seed >> 33) % (1u64 << 31)).unwrap();
            // Edges more often than chance: 0, INT_MAX / 2 + 1, INT_MAX.
            match seed % 7 {
                0 => 0,
                1 => i32::MAX,
                2 => i32::MAX / 2 + 1,
                _ => v,
            }
        };
        for m in 1..=WSMOUSE_MT_SLOTS_MAX as usize {
            for n in 0..=m {
                for _ in 0..40 {
                    let matrix: Vec<i32> = (0..m * n).map(|_| next()).collect();
                    let mut buffer = std::vec![0; 3 * m + 3 * n];
                    wsmouse_matching(&matrix, m, n, &mut buffer);
                    let mut seen = std::vec![false; n];
                    for &col in &buffer[..m] {
                        if col >= 0 {
                            let col = usize::try_from(col).unwrap();
                            assert!(col < n && !seen[col], "{m}x{n} {matrix:?}");
                            seen[col] = true;
                        }
                    }
                    assert!(seen.iter().all(|&s| s), "{m}x{n} {matrix:?}");
                }
            }
        }
    }

    /// Squared distances between `INT_MAX / 2` and `INT_MAX` are the C's exact values: the
    /// tracking distance and the choice between two candidates see them as the C does.
    #[test]
    fn large_distances_keep_the_c_pairing() {
        // TRKMAXDIST 40000 (1.6e9 squared): a point 1.8e9 away is a new touch.
        let m = mouse();
        let d = &m.dev;
        wsmouse_mt_init::<Kg>(d, 3, true).unwrap();
        let mut pts = [pt(1, 1)];
        wsmouse_mtframe::<Kg>(d, &mut pts);
        assert_eq!(pts[0].slot, 0);
        wsmouse_input_sync::<Kg>(d);
        set(&m, &[(WSMOUSECFG_TRKMAXDIST, 40_000)]).unwrap();
        let mut pts = [pt(30_001, 30_001)];
        wsmouse_mtframe::<Kg>(d, &mut pts);
        assert_eq!(pts[0].slot, 1, "1.8e9 > 40000^2: unpaired");
        wsmouse_input_sync::<Kg>(d);
        assert_eq!(m.sc.input().input.mt.touches, 0b010);

        // No limit: of two candidates 2.0e9 and 1.8e9 away, the nearer keeps the slot.
        let m = mouse();
        let d = &m.dev;
        wsmouse_mt_init::<Kg>(d, 3, true).unwrap();
        let mut pts = [pt(1, 1)];
        wsmouse_mtframe::<Kg>(d, &mut pts);
        wsmouse_input_sync::<Kg>(d);
        let mut pts = [pt(31_624, 31_624), pt(30_001, 30_001)];
        wsmouse_mtframe::<Kg>(d, &mut pts);
        assert_eq!((pts[0].slot, pts[1].slot), (1, 0), "no tie at INT_MAX / 2");
        wsmouse_input_sync::<Kg>(d);
    }

    /// Where the parameter test lays its pairs out in the host's user memory (a range no
    /// other test writes).
    const UPARAMS: usize = testutil::USER_BASE + 0xfa00;

    /// The pairs at `UPARAMS`, as a user program would lay them out.
    fn put_pairs(pairs: &[WsmouseParam]) {
        UserPtr::<WsmouseParam>::new(UPARAMS)
            .copyout_slice(pairs)
            .unwrap();
    }

    /// The `n` pairs at `UPARAMS`.
    fn get_pairs<const N: usize>() -> [WsmouseParam; N] {
        let mut out = [WsmouseParam::default(); N];
        UserPtr::<WsmouseParam>::new(UPARAMS)
            .copyin_slice(&mut out)
            .unwrap();
        out
    }

    #[test]
    fn parameter_ioctls_copy_in_and_out() {
        let m = mouse();
        let sc = &*m.sc;

        let pairs = [
            WsmouseParam {
                key: WSMOUSECFG_DX_SCALE,
                value: 8192,
            },
            WsmouseParam {
                key: WSMOUSECFG_SMOOTHING,
                value: 13,
            },
            WsmouseParam {
                key: WSMOUSECFG_LOG_EVENTS,
                value: 1,
            },
            WsmouseParam {
                key: WSMOUSECFG_PRESSURE_LO,
                value: 40,
            },
        ];
        let mut data = [0u8; size_of::<WsmouseParameters>()];
        put_pairs(&pairs);
        let mut args = WsmouseParameters {
            params: UPARAMS,
            nparams: pairs.len() as u32,
            ..WsmouseParameters::default()
        };
        ret(&mut data, &args).unwrap();
        wsmouse_do_ioctl(sc, WSMOUSEIO_SETPARAMS, &mut data, FWRITE, None).unwrap();
        {
            let cell = sc.input();
            let input = &cell.input;
            assert_eq!(input.filter.h.scale, 8192);
            assert_eq!(input.filter.mode, 13 & SMOOTHING_MASK);
            assert_ne!(input.flags & LOG_EVENTS, 0);
            assert_eq!(
                (input.filter.pressure_lo, input.filter.pressure_hi),
                (40, 40)
            );
        }

        let out = [
            WsmouseParam {
                key: WSMOUSECFG_SMOOTHING,
                value: 0,
            },
            WsmouseParam {
                key: WSMOUSECFG_STRONG_HYSTERESIS,
                value: 9,
            },
            WsmouseParam {
                key: WSMOUSECFG_PRESSURE_HI,
                value: 0,
            },
            WsmouseParam {
                key: WSMOUSECFG_LOG_EVENTS,
                value: 0,
            },
        ];
        put_pairs(&out);
        ret(&mut data, &args).unwrap();
        wsmouse_do_ioctl(sc, WSMOUSEIO_GETPARAMS, &mut data, FREAD, None).unwrap();
        assert_eq!(
            get_pairs::<4>().map(|p| p.value),
            [(13 & SMOOTHING_MASK) as i32, 0, 40, 1]
        );

        // An unknown key, too many pairs, no array.
        put_pairs(&[WsmouseParam {
            key: 1000,
            value: 0,
        }]);
        args.nparams = 1;
        ret(&mut data, &args).unwrap();
        assert_eq!(
            wsmouse_do_ioctl(sc, WSMOUSEIO_GETPARAMS, &mut data, FREAD, None),
            Err(Errno::EINVAL)
        );
        args.nparams = WSMOUSECFG_MAX + 1;
        ret(&mut data, &args).unwrap();
        assert_eq!(
            wsmouse_do_ioctl(sc, WSMOUSEIO_GETPARAMS, &mut data, FREAD, None),
            Err(Errno::EINVAL)
        );
        args.params = 0;
        args.nparams = 1;
        ret(&mut data, &args).unwrap();
        assert_eq!(
            wsmouse_do_ioctl(sc, WSMOUSEIO_SETPARAMS, &mut data, FWRITE, None),
            Err(Errno::EINVAL)
        );
        // A request too short for its argument.
        assert_eq!(
            wsmouse_do_ioctl(sc, WSMOUSEIO_SETPARAMS, &mut data[..4], FWRITE, None),
            Err(Errno::EINVAL)
        );

        // The driver's ioctls, and the rest.
        let mut t = [0u8; 4];
        wsmouse_do_ioctl(sc, WSMOUSEIO_GTYPE, &mut t, FREAD, None).unwrap();
        assert_eq!(arg::<u32>(&t), Ok(WSMOUSE_TYPE_USB));
        assert_eq!(
            wsmouse_do_ioctl(sc, WSMOUSEIO_GTYPE + 1, &mut t, FREAD, None),
            Err(Errno::ENOTTY)
        );
        assert_eq!(
            wsmouse_do_ioctl(sc, FIOASYNC, &mut t, FREAD, None),
            Err(Errno::EACCES)
        );
        sc.sc_dying.store(true, Ordering::Relaxed);
        assert_eq!(
            wsmouse_do_ioctl(sc, WSMOUSEIO_GTYPE, &mut t, FREAD, None),
            Err(Errno::EIO)
        );
    }

    #[test]
    fn modes_and_configuration() {
        let m = mouse();
        let d = &m.dev;
        let modes = || m.sc.input().input.flags & (TPAD_NATIVE_MODE | TPAD_COMPAT_MODE);

        assert!(wsmouse_set_mode::<Kg>(d, WSMOUSE_NATIVE));
        assert_eq!(modes(), TPAD_NATIVE_MODE);
        assert!(wsmouse_set_mode::<Kg>(d, WSMOUSE_COMPAT));
        assert_eq!(modes(), TPAD_COMPAT_MODE);
        assert!(!wsmouse_set_mode::<Kg>(d, 7));
        m.sc.input().input.flags = 0;

        wsmouse_set_hw::<Kg, _>(d, |hw| {
            hw.type_ = WSMOUSE_TYPE_USB as i32;
            hw.hw_type = WSMOUSEHW_MOUSE;
            hw.x_max = 1000;
            hw.y_min = 10;
            hw.y_max = 600;
            hw.h_res = 30;
            hw.v_res = 20;
            hw.flags = WSMOUSEHW_LR_DOWN;
        });
        // The driver's description read back as a copy, with no lock held into the
        // configuration that follows (the C's `hw` pointer kept across it).
        let hw = wsmouse_get_hw::<Kg>(d);
        assert_eq!(
            (hw.x_max, hw.y_min, hw.flags),
            (1000, 10, WSMOUSEHW_LR_DOWN)
        );
        let params = [WsmouseParam {
            key: WSMOUSECFG_DY_SCALE,
            value: 4096,
        }];
        wsmouse_configure::<Kg>(d, Some(&params)).unwrap();
        assert_eq!(wsmouse_get_hw::<Kg>(d).x_max, hw.x_max);
        {
            let cell = m.sc.input();
            let input = &cell.input;
            assert_eq!(input.filter.v.inv, 610);
            assert_eq!(input.filter.ratio, (1 << 12) * 30 / 20);
            assert_eq!(input.filter.v.scale, 4096);
            assert_ne!(input.flags & CONFIGURED, 0);
            assert_eq!(
                input.flags & TPAD_COMPAT_MODE,
                0,
                "a mouse has no compat mode"
            );
        }
        // Configured once: a second call changes nothing.
        m.sc.input().input.filter.v.inv = 0;
        wsmouse_configure::<Kg>(d, None).unwrap();
        assert_eq!(m.sc.input().input.filter.v.inv, 0);
    }

    /// The configuration reads what it will allocate under the input's lock, allocates with
    /// no lock held, and installs under the lock again: an MT touchpad needs its slots and
    /// its touchpad state, a configured input nothing.
    #[test]
    fn configure_allocates_outside_the_lock() {
        let m = mouse();
        wsmouse_set_hw::<Kg, _>(&m.dev, |hw| {
            hw.hw_type = WSMOUSEHW_TOUCHPAD;
            hw.x_max = 3000;
            hw.y_max = 2000;
            hw.mt_slots = 3;
            hw.flags = WSMOUSEHW_MT_TRACKING;
        });
        let needs = ConfigNeeds::of(&m.sc.input().input);
        assert_eq!(needs.mt, Some((3, true)));
        assert!(needs.tp);
        let mem = needs.alloc::<Kg>(m.dev.softc());
        let mt = mem.mt.as_ref().unwrap();
        assert_eq!(mt.slots.as_ref().map(|s| s.len()), Some(3));
        assert!(mt.matrix.is_some(), "tracking: the matrix too");
        assert!(mem.tp.is_some());
        m.sc.input().input.configure(None, mem).unwrap();
        {
            let cell = m.sc.input();
            assert_eq!(cell.input.mt.num_slots, 3);
            assert!(cell.input.tp.is_some());
            assert_ne!(cell.input.flags & TPAD_COMPAT_MODE, 0);
            let again = ConfigNeeds::of(&cell.input);
            assert!(again.mt.is_none() && !again.tp, "configured: nothing more");
        }
        let tp = wsmouse_input_cleanup(&mut m.sc.input().input);
        crate::dev::wscons::wstpad::wstpad_stop(tp.unwrap());

        // Without the memory the MT layout fails, as the C's malloc failing would.
        let m = mouse();
        m.sc.input().input.hw.mt_slots = 2;
        let mem = ConfigMem {
            mt: Some(MtMem::default()),
            tp: None,
        };
        assert_eq!(m.sc.input().input.configure(None, mem), Err(Errno::EINVAL));
    }

    /// Values at the ends of `int` from the driver or the parameters never trap: the scale
    /// and the ratio are saturated, the positions wrap, the matching's distances are capped.
    #[test]
    fn extreme_values_do_not_trap() {
        assert_eq!(
            (sat(i64::MAX), sat(i64::MIN), sat(-5), sat(7)),
            (i32::MAX, i32::MIN, -5, 7)
        );
        let mut rmdr = 0;
        assert_eq!(scale(i32::MAX, i32::MAX, &mut rmdr), i32::MAX);
        let mut rmdr = 0;
        assert_eq!(scale(i32::MIN, i32::MAX, &mut rmdr), i32::MIN);

        let m = mouse();
        set(
            &m,
            &[
                (WSMOUSECFG_DX_SCALE, i32::MAX),
                (WSMOUSECFG_DY_SCALE, i32::MIN),
                (WSMOUSECFG_X_INV, i32::MIN),
                (WSMOUSECFG_X_HYSTERESIS, i32::MAX),
                (WSMOUSECFG_TRKMAXDIST, i32::MAX),
            ],
        )
        .unwrap();
        input(&m, 0, i32::MIN, i32::MAX, i32::MIN, i32::MAX);
        input(&m, 0, i32::MAX, i32::MIN, i32::MAX, i32::MIN);
        touch(&m, 0, i32::MIN, i32::MAX, i32::MAX, 3);
        touch(&m, 0, i32::MAX, i32::MIN, i32::MIN, 0);
        drain(&m);

        // Configured with resolutions at the ends of int.
        wsmouse_set_hw::<Kg, _>(&m.dev, |hw| {
            hw.h_res = i32::MAX;
            hw.v_res = 1;
            hw.y_min = i32::MAX;
            hw.y_max = i32::MAX;
            hw.x_max = 1;
            hw.flags = WSMOUSEHW_LR_DOWN | WSMOUSEHW_MT_TRACKING;
            hw.mt_slots = 2;
        });
        wsmouse_configure::<Kg>(&m.dev, None).unwrap();
        {
            let cell = m.sc.input();
            assert_eq!(cell.input.filter.ratio, i32::MAX);
            assert_eq!(cell.input.filter.v.inv, i32::MAX.wrapping_add(i32::MAX));
        }
        // Tracked points as far apart as int allows.
        let mut pts = [pt(i32::MIN, i32::MIN), pt(i32::MAX, i32::MAX)];
        wsmouse_mtframe::<Kg>(&m.dev, &mut pts);
        wsmouse_input_sync::<Kg>(&m.dev);
        let mut pts = [pt(i32::MAX, i32::MIN), pt(i32::MIN, i32::MAX)];
        wsmouse_mtframe::<Kg>(&m.dev, &mut pts);
        assert_ne!(pts[0].slot, pts[1].slot);
        wsmouse_input_sync::<Kg>(&m.dev);
        drain(&m);
    }

    /// A mux's device list.
    fn list(mux: &'static WsmuxSoftc<Kg>) -> Vec<(i32, i32)> {
        let mut data = [0u8; size_of::<WsmuxDeviceList>()];
        wsmux_do_ioctl(mux, WSMUXIO_LIST_DEVICES, &mut data, FREAD, None).unwrap();
        let l: WsmuxDeviceList = arg(&data).unwrap();
        l.devices[..l.ndevices as usize]
            .iter()
            .map(|d| (d.type_, d.idx))
            .collect()
    }

    fn mux_ioctl(mux: &'static WsmuxSoftc<Kg>, cmd: u64, idx: i32) -> Result<(), Errno> {
        let mut data = [0u8; size_of::<WsmuxDevice>()];
        ret(
            &mut data,
            &WsmuxDevice {
                type_: WSMUX_MOUSE,
                idx,
            },
        )
        .unwrap();
        wsmux_do_ioctl(mux, cmd, &mut data, FWRITE, None)
    }

    /// `wsmouse30 at tms0 mux 0`: the unit and the mux, `/dev/wsmouse`'s, are this test's
    /// alone (the mux tests use 2 to 29 and leave 30 and 31 unmade).
    #[test]
    fn an_attached_mouse_feeds_its_mux() {
        let p = crate::file::event::tests::setup(7941);
        wsmouse_test_reset();
        // `config_attach`'s part, by hand (no autoconf glue in this test): the node and its
        // softc made by the driver, entered in its unit table, then the driver's attach.
        static THIS: Typed<WsmouseDriver<Kg>> = Typed::NEW;
        let row = row_loc(&THIS, &[], &[0], 30, FSTATE_NOTFOUND, 0);
        let parent = test_node(&NO_ROW, "tms0");
        let mut xname = [0u8; 16];
        xname[..9].copy_from_slice(b"wsmouse30");
        let id = Ident {
            class: DV_TTY,
            unit: 30,
            xname: &xname,
            row,
            parent: Some(&parent),
        };
        let dev = Device::new(&id, 0, THIS.make_softc(&id));
        {
            let mut w = crate::dev::autoconf::TREE.lock();
            WSMOUSE_UNITS.grow(&mut w, 30);
            let _none = WSMOUSE_UNITS.set(&mut w, 30, Some(dev.clone()));
        }
        let args = WsMouseArgs { ops: unit30_ops };
        THIS.attach(Some(&parent), &dev, &Aux::Typed(&args));
        let unit = dev.unit();
        assert_eq!(unit, 30);
        let (_, sc) = wsmouse_sc::<Kg>(unit).unwrap();
        let mux = wsmux_getmux::<Kg>(0).unwrap();
        assert_eq!(list(mux), [(WSMUX_MOUSE, unit)]);
        assert!(sc.sc_base.parent().is_some());

        // An open mux receives the mouse's events.
        let evar = mux.sc_base.me_evar();
        evar.wsevent_init().unwrap();
        wsmux_do_open(mux, evar).unwrap();
        wsmouse_input_frame::<Kg>(&dev, 1, 0, 2, 0, 0);
        let got: Vec<(u32, i32)> = read_all(evar)
            .into_iter()
            .map(|e| (e.type_, e.value))
            .collect();
        assert_eq!(got, [(DOWN, 0), (DY, 2), (SYNC, 0)]);
        wsmux_do_close(mux);
        drop(mux.sc_base.set_evp(None));
        evar.wsevent_fini();

        // Out of the mux, back in through WSMUXIO_ADD_DEVICE (wsmouse_add_mux).
        mux_ioctl(mux, WSMUXIO_REMOVE_DEVICE, unit).unwrap();
        assert!(list(mux).is_empty());
        mux_ioctl(mux, WSMUXIO_ADD_DEVICE, unit).unwrap();
        assert_eq!(list(mux), [(WSMUX_MOUSE, unit)]);
        assert_eq!(mux_ioctl(mux, WSMUXIO_ADD_DEVICE, unit), Err(Errno::EBUSY));
        assert_eq!(
            mux_ioctl(mux, WSMUXIO_ADD_DEVICE, unit + 1),
            Err(Errno::ENXIO)
        );

        // Opening /dev/wsmouseN takes the mouse out of its mux; closing puts it back.
        let d = makedev(68, unit as u32);
        let before = UNIT30_ENABLED.load(Ordering::Relaxed);
        wsmouseopen::<Kg>(d, FREAD, 0, p).unwrap();
        assert!(list(mux).is_empty());
        assert_eq!(wsmouseopen::<Kg>(d, FREAD, 0, p), Err(Errno::EBUSY));
        assert_eq!(UNIT30_ENABLED.load(Ordering::Relaxed), before + 1);
        let mut t = [0u8; 4];
        wsmouseioctl::<Kg>(d, WSMOUSEIO_GTYPE, &mut t, FREAD, p).unwrap();
        wsmouseclose::<Kg>(d, FREAD, 0, None).unwrap();
        assert_eq!(UNIT30_ENABLED.load(Ordering::Relaxed), before);
        assert_eq!(list(mux), [(WSMUX_MOUSE, unit)]);
        assert_eq!(
            wsmouseopen::<Kg>(makedev(68, 99), FREAD, 0, p),
            Err(Errno::ENXIO)
        );
        assert_eq!(
            wsmouse_softc::<Kg>(&dev).map(|s| s.sc_base.unit()),
            Some(30)
        );
    }

    #[test]
    fn mt_codes() {
        assert!(!wsmouse_is_mt_code(WSMOUSE_TOUCH_WIDTH));
        assert!(wsmouse_is_mt_code(WSMOUSE_MT_REL_X));
        assert!(wsmouse_is_mt_code(WSMOUSE_MT_PRESSURE));
        assert!(!wsmouse_is_mt_code(WSMOUSE_MT_PRESSURE + 1));
    }

    /// `wsmousedevprint` leaves a parent's unconfigured child unconfigured, named or not.
    #[test]
    fn devprint_answers_unconf() {
        let aux = Aux::Typed(&());
        assert_eq!(wsmousedevprint(&aux, Some(b"ums0\0")), UNCONF);
        assert_eq!(wsmousedevprint(&aux, None), UNCONF);
    }

    /// The constants against `<dev/wscons/wsmousevar.h>`.
    #[test]
    #[ignore = "needs OPENBSD_SRC"]
    fn constants_match_the_c_header() {
        let defs = crate::reftest::defines("sys/dev/wscons/wsmousevar.h");
        let _ = crate::reftest::assert_defines!(defs;
            WSMOUSE_DEFAULT_PRESSURE, WSMOUSE_MT_SLOTS_MAX, WSMOUSE_MT_INIT_TRACKING,
            WSMOUSEHW_LR_DOWN, WSMOUSEHW_MT_TRACKING,
        );
        // The enumerations, in the order of the header.
        let text = std::fs::read_to_string(
            crate::reftest::openbsd_src().join("sys/dev/wscons/wsmousevar.h"),
        )
        .unwrap();
        let enum_names = |name: &str| -> std::vec::Vec<std::string::String> {
            let start = text.find(name).unwrap();
            let body = &text[start..start + text[start..].find("};").unwrap()];
            body.lines()
                .skip(1)
                .map(|l| l.trim().trim_end_matches(','))
                .filter(|l| !l.is_empty())
                .map(std::string::String::from)
                .collect()
        };
        assert_eq!(
            enum_names("enum wsmouseval {"),
            [
                "WSMOUSE_REL_X",
                "WSMOUSE_ABS_X",
                "WSMOUSE_REL_Y",
                "WSMOUSE_ABS_Y",
                "WSMOUSE_PRESSURE",
                "WSMOUSE_CONTACTS",
                "WSMOUSE_TOUCH_WIDTH",
                "WSMOUSE_MT_REL_X",
                "WSMOUSE_MT_ABS_X",
                "WSMOUSE_MT_REL_Y",
                "WSMOUSE_MT_ABS_Y",
                "WSMOUSE_MT_PRESSURE",
            ]
        );
        assert_eq!(WSMOUSE_MT_PRESSURE, 11);
        assert_eq!(
            enum_names("enum wsmousehw_type {"),
            [
                "WSMOUSEHW_RAW",
                "WSMOUSEHW_MOUSE",
                "WSMOUSEHW_TOUCHPAD",
                "WSMOUSEHW_CLICKPAD",
                "WSMOUSEHW_TPANEL",
            ]
        );
        assert_eq!(WSMOUSEHW_TPANEL, 4);
    }
}
/* </TESTS> */
