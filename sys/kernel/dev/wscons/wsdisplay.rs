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
 * Copyright (c) 2001 Jean-Baptiste Marchand, Julien Montagne and Jerome Verdon
 *
 * All rights reserved.
 *
 * This code is for mouse console support under the wscons console driver.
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
 *	This product includes software developed by
 *	Hellmuth Michaelis, Brian Dunford-Shore, Joerg Wunsch, Scott Turner
 *	and Charles Hannum.
 * 4. The name authors may not be used to endorse or promote products
 *    derived from this software without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHORS ``AS IS'' AND ANY EXPRESS OR
 * IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES
 * OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED.
 * IN NO EVENT SHALL THE AUTHORS BE LIABLE FOR ANY DIRECT, INDIRECT,
 * INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT
 * NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
 * DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
 * THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
 * (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF
 * THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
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
/* </LICENSES> */

/* <CODE> */
//! `wsdisplay(4)`: the display half of wscons, with `<dev/wscons/wsdisplayvar.h>`'s
//! interface between a display driver and wsdisplay, `<dev/wscons/wsmoused.h>`'s mouse
//! console helpers and `<dev/wscons/wscons_callbacks.h>`'s calls into wsdisplay.
//!
//! Upstream: sys/dev/wscons/wsdisplay.c @ 3ce1f3f79392
//! Upstream: sys/dev/wscons/wsmoused.h @ 3ce1f3f79392
//! Upstream: sys/dev/wscons/wsdisplayvar.h @ 3ce1f3f79392
//! Upstream: sys/dev/wscons/wscons_callbacks.h @ 3ce1f3f79392
//! LZ: sys/dev/wscons/wsdisplay.rs@e8249449d905
//! LZ: sys/dev/wscons/wsdisplayvar.rs@e8249449d905
//! LZ: sys/dev/wscons/wscons_callbacks.rs@e8249449d905
//!
//! A display driver (`simplefb`, `viogpu(4)`, ...) attaches a `wsdisplay` child with its
//! screen types and its operations ([`WsDisplayArgs`]). wsdisplay makes virtual screens on it
//! (`WSDISPLAY_DEFAULTSCREENS`, 6 in GENERIC), each a terminal emulation (`vt100` by default)
//! drawing through the screen type's text operations, and each a tty: `/dev/ttyC0` ..
//! `/dev/ttyCb` are character major 12, minor `unit << 8 | screen`, and minor 255
//! (`/dev/ttyCcfg`) is the control device. As the console ([`wsdisplay_cnattach`], from the
//! display driver's console attach) the first screen gets the kernel's messages through
//! [`wsdisplay_cnputc`]. The keyboard reaches the focused screen through
//! [`wsdisplay_kbdinput`] (wskbd), and screens are switched with `WSDISPLAYIO_SETSCREEN` or
//! the USL `VT_*` ioctls (`wsdisplay_compat_usl`); the `wsmoused(8)` selection code
//! (`WSDISPLAYIO_WSMOUSED`) copies and pastes text with the mouse.
//!
//! The image runs it since the flip (N7.9b5, U59); its display drivers (simplefb and
//! viogpu over rasops) are the kernel's since N7.9ac4 and attach to it natively.
//!
//! ## Deviations
//! - The kernel configuration is GENERIC's: `wsmux` and `wskbd` are configured, so are
//!   `DDB`, `HAVE_BURNER_SUPPORT`, `HAVE_SCROLLBACK_SUPPORT`, `HAVE_WSMOUSED_SUPPORT` and the
//!   options `WSDISPLAY_COMPAT_USL` and `WSDISPLAY_COMPAT_RAWKBD` (the cargo features
//!   `wsdisplay_compat_usl` and `wsdisplay_compat_rawkbd`); the `#if NWSMUX == 0` code
//!   (`wsdisplay_set_kbd`, the non-mux keyboard binding of the attach) is not compiled, as
//!   in the C. `wsdisplay_defaultscreens` and `wsdisplay_clearonclose` are GENERIC's values
//!   (6, 0) in atomics; `WS_DEFAULT_FG`/`WS_DEFAULT_BG` are the non-sparc64 values (white
//!   on black).
//! - The entry points answer `ENXIO` for a display or a screen that is not there, where the
//!   C reads `wsdisplay_cd.cd_devs[unit]` and `sc_scr[screen]` unchecked in `close`, `read`,
//!   `write`, `ioctl`, `mmap` and `kqfilter` (a NULL softc, or `sc_scr[]` indexed up to 254
//!   past its 12 slots, from a device node of a display not attached or a minor out of
//!   range); `wsdisplaytty` answers none (LZ's).
//! - `wsdisplay_closescreen` without `DIAGNOSTIC` revokes nothing for a screen not in its
//!   display's table, where the C revokes the minor of the index past the table.
//! - `allocate_copybuffer` keeps a buffer big enough, emptied, and replaces a smaller one,
//!   wiped and let go, with a zeroed one (LZ's wipe and zeroing): the C allocates a new
//!   buffer each time and leaks the old one of the same size, and a paste could read
//!   uninitialised bytes. With no copy buffer (its allocation failed)
//!   the selection is not copied, where the C writes through the NULL pointer; a write past
//!   the buffer is dropped.
//! - A C bug fixed: `mouse_copy_selection` writes its NUL at `buf_end`, one byte past the
//!   buffer, when the whole of the largest screen is selected and its last character is not
//!   blank (the last column's `'\r'` lands in the buffer's last byte), and `mouse_paste`
//!   then reads past the buffer for its NUL. Here that write is dropped and the paste stops
//!   at the buffer's end.
//! - A C slip fixed: `mouse_moverel` adds the user's deltas (a `wscons_event` value, negated
//!   for the vertical axis) to the pointer's column and row in `int`, which overflows for a
//!   value near `INT_MAX` or `INT_MIN` (and `-INT_MIN` overflows itself). Here they are added
//!   in `i64` and clamped to the screen as the C intends: the pointer stops at the edge.
//! - A C slip fixed: `WSDISPLAYIO_LDFONT` refuses (`EINVAL`) a negative `numchars` and a
//!   `firstchar + numchars` past `INT_MAX` (summed in `i64`): the C adds them in `int`, and a
//!   negative count or a wrapped sum passes its test that the font holds `'?'`.
//! - A display without `getchar` reads no cell in the selection code (`GETCHAR` is called
//!   unchecked in the C, after `ctrl_event` refused to start without it); a screen type of
//!   no column or row has no selection (the C divides by its width).
//! - Without `WSDISPLAY_COMPAT_USL`, `wsdisplay_switch3` ends the switch with `ENXIO` when
//!   the wanted screen has gone, where the C dereferences the NULL slot. The screen can go
//!   only while the switch sleeps, which without USL is the `rw_enter_read` of the keyboard
//!   mux under `WSDISPLAY_COMPAT_RAWKBD` (`wsdisplay_update_rawkbd`).
//! - The C's `malloc(M_NOWAIT)` of a screen and its NULL return (`wsscreen_attach`) are the
//!   bell task's allocation; the screen's counted handle sleeps for its memory, as its tty
//!   (`ttymalloc`) does, and a failure there panics. A display's task queue name lives as
//!   long as the kernel (16 bytes an attach): `taskq_create` keeps a `&'static` name where
//!   the C keeps the softc's `dv_xname`, freed with the softc.
//! - `wsmoused`'s -1 (an event that is neither motion, button nor control) is `ERESTART`,
//!   the C's -1 as the ioctl's caller sees it, and `ctrl_event`'s `return (1)` is `EPERM`
//!   (errno 1), as in the C. `wsdisplay_param`'s -1 (no driver took it) is `ERESTART` too.
//! - The console keyboard's routines ([`wsdisplay_set_cons_kbd`]) are installed once and
//!   switched on and off: only wskbd sets them, always the same three.
//! - `wsdisplay_cnattach` keeps up to four console configurations (a later display taking
//!   the console over); a fifth call prints and keeps the fourth.
//!
//! ## Redesign
//! - N8.8b: [`WsdisplayDev`] is its row of the device switch, its entries the functions
//!   below, `d_stop`, `d_tty` (a counted handle) and `d_mmap` with them.
//! - `struct wsdisplay_accessops` with its `accesscookie` -> the [`WsDisplay`] trait, the
//!   driver's object made for the wsdisplay that attaches ([`WsDisplayArgs::ops`], the
//!   virtio transport's shape): its twelve entries, a default and a presence test (`has_*`)
//!   for each one the C tests for NULL. The emulation's `emulops` with its `emulcookie` are
//!   `wsemul`'s [`WsEmulOps`] object, one per screen ([`NewScreen`]); `free_screen` is a
//!   notice, the object freed with the screen's last handle. `ShowScreenCb` and its `void *`
//!   -> [`WsSwitchCb`], the display's unit and the next step, monomorphised for the glue.
//! - `struct wscons_syncops` is not a table: the USL code is its only implementation, so a
//!   screen holds its process's [`UslSyncdata`] (`scr_syncops` with `scr_synccookie`) as an
//!   `Option` under a `Mutexed`, and the switch calls `usl_detachproc`, `usl_attachproc` and
//!   `usl_sync_check` directly. `wsscreen_lookup_sync`'s `ops` (the ID) has nothing to name.
//! - `cbcookie` with `wsdisplay_emulbell` and `wsdisplay_emulinput` -> `wsemul`'s
//!   [`WsEmulHost`], implemented by [`WsScreen`] and passed to each output.
//! - `wsdisplay_cd.cd_devs[]` with each display's `sc_scr[]` and `sc_focus`/`sc_focusidx`
//!   -> [`DISPLAYS`], a table by unit under one `Mutexed` at `IPL_TTY` (the C's `spltty()`),
//!   each slot a display's counted softc, its twelve screens' counted handles and the
//!   focus's index. The output's start runs from the tty's restart timeout and a keyboard's
//!   echo, in interrupt context, where the unit table's lock (`IPL_NONE`) cannot be taken;
//!   the table is entered by the attach and left by the detach. A caller works on a screen
//!   through a handle taken in one section of the lock (never held across a display's or an
//!   emulation's operation, or a sleep), so a screen deleted meanwhile stays valid until
//!   the caller lets it go: the C's "sleepers must check whether the screen still exists"
//!   is kept, and a dangling screen is not possible.
//! - The softc's and the screens' plain members are relaxed atomics, as the C's members
//!   written under the kernel lock or `spltty()`; their read-modify-writes that the C makes
//!   in one `spltty()` section are one atomic operation (the switch's `SC_SWITCHPENDING`,
//!   the resume's `sc_resumescreen`). A test before a `tsleep` is kept from its wakeup by the
//!   kernel lock both sides hold, as the C's sleeps under `spltty()` are. Wait channels are
//!   the C's addresses (the screen, the softc, `sc_resumescreen`), lent by handles held
//!   across the sleep.
//! - The console: `wsdisplay_console_conf` -> [`CONSOLE_CONF`], static slots the latest
//!   [`wsdisplay_cnattach`] fills (it runs before the allocator and allocates nothing), the
//!   console emulation's state a `&'static` of the emulation's own; `wsdisplay_cons` ->
//!   [`WsdisplayCons`], registered in the console table; `wsdisplay_console_device` and its
//!   screen 0 -> [`OnceStatic`]s set by the console display's attach. `db_resize` is
//!   ddb's.
//! - [`wsdisplay_cnputc`]'s cost against the C's: a relaxed load of `wsdisplay_console_initted`,
//!   one `OnceStatic` load and a `TypeId` comparison for the console screen, its flags'
//!   load, the configuration slot's index load and slot read, then the emulation's output
//!   (one dynamic call, as the C's pointer call): no lock and no spl transition, as the C.
//! - `wsdisplaystart`: the C's two `spltty()` sections, the first finding the display and
//!   the screen in [`DISPLAYS`] (its lock nested at the same level: no further spl
//!   transition); the output queue's runs are copied out through a 512-byte buffer on the
//!   stack (LZ's), the emulation taking them with the queue's lock let go. The keyboard's
//!   input takes the table's lock once for the focus (the C reads `sc_focus` bare).
//! - `wsdisplay_update_rawkbd`'s mode ioctl runs outside the C's `spltty()` (the mux's
//!   ioctl takes its own locks); the focus is read once before it.
//! - `ws_get_param`/`ws_set_param` -> [`OnceStatic`] hooks ([`ws_set_param_hooks`]) whose
//!   result is a `Result`; `wsdisplay_set_cons_kbd` -> a [`WsConsKbd`] value.
//! - `sc_copybuffer` -> a counted array of bytes under a `Mutexed`, lent to a copy or a
//!   paste: one section of its lock each, where the C reads the pointer bare under the
//!   kernel lock (one spl pair more per copy or paste, a mouse event's, kept because an
//!   `ADDSCREEN` may replace the buffer meanwhile); the selection code works on a view of a screen and its display ([`Sel`]) with
//!   the screen's size read once.
//! - `wsemuldisplaydevcf_*` -> the row's locators read by [`wsdisplay_match`] and
//!   [`wsdisplay_attach`]; the bus's arguments are [`WsDisplayArgs`], a typed
//!   [`crate::dev::device::Aux`].
//! - Every entry point is generic over the glue ([`ProcGlue`]), as `pluart`'s (scaffolding,
//!   N8, `docs/SCAFFOLDING.md`); [`DISPLAYS`] erases the softcs' glue type and names it back
//!   by type.
//! - N7.14b (U92, U493): `wsdisplay_ca` is a [`Driver`] on the `wsemuldisplaydev` attribute's
//!   bus, [`WsEmulDisplayDev`], whose arguments are [`WsDisplayArgs`]; its `Typed` static is
//!   the machine's (`kernel::dev::arm64::ioconf`). The softc is made in `softc()`: the burner's timeout block
//!   first, `config_make_softc`'s panic when it fails, then `Typed`'s `M_NOWAIT` block, as the
//!   hand-written `make_softc` did.

use alloc::boxed::Box;
use core::marker::PhantomData;
use core::ptr;
use core::sync::atomic::{AtomicBool, AtomicI32, AtomicU8, AtomicU32, AtomicUsize, Ordering};

use hal::cpu::intr::{IPL_TTY, splraise};
use hal::mem::malloc::{M_NOWAIT, M_WAITOK, MArc, MArray, MBox};
use hal::mem::pool::AnyArc;
use hal::sync::mutex::Mutexed;
use hal::sync::once::OnceStatic;
use hal::sync::sleep::{INFSLP, PCATCH};
use hal::user::UserPtr;
use sysdefs::base::errno::Errno;
use sysdefs::base::pod::AbiPod;
use sysdefs::base::types::{Dev, Off, Paddr, major, makedev, minor};
use sysdefs::dev::wscons::io::{
    WSCONS_EVENT_MOUSE_DELTA_X, WSCONS_EVENT_MOUSE_DELTA_Y, WSCONS_EVENT_MOUSE_DELTA_Z,
    WSCONS_EVENT_MOUSE_DOWN, WSCONS_EVENT_WSMOUSED_OFF, WSCONS_EVENT_WSMOUSED_ON,
    WSDISPLAY_BURN_KBD, WSDISPLAY_BURN_MOUSE, WSDISPLAY_BURN_OUTPUT, WSDISPLAY_BURN_VBLANK,
    WSDISPLAY_DELSCR_FORCE, WSDISPLAY_DELSCR_QUIET, WSDISPLAY_MAXFONTSZ, WSDISPLAYIO_ADDSCREEN,
    WSDISPLAYIO_DELSCREEN, WSDISPLAYIO_GBURNER, WSDISPLAYIO_GETEMULTYPE, WSDISPLAYIO_GETPARAM,
    WSDISPLAYIO_GETSCREEN, WSDISPLAYIO_GETSCREENTYPE, WSDISPLAYIO_GMODE, WSDISPLAYIO_GTYPE,
    WSDISPLAYIO_GVIDEO, WSDISPLAYIO_LDFONT, WSDISPLAYIO_LSFONT, WSDISPLAYIO_MODE_DUMBFB,
    WSDISPLAYIO_MODE_EMUL, WSDISPLAYIO_MODE_MAPPED, WSDISPLAYIO_PARAM_BACKLIGHT,
    WSDISPLAYIO_PARAM_BRIGHTNESS, WSDISPLAYIO_PARAM_CONTRAST, WSDISPLAYIO_SBURNER,
    WSDISPLAYIO_SETPARAM, WSDISPLAYIO_SETSCREEN, WSDISPLAYIO_SMODE, WSDISPLAYIO_SVIDEO,
    WSDISPLAYIO_USEFONT, WSDISPLAYIO_VIDEO_OFF, WSDISPLAYIO_VIDEO_ON, WSDISPLAYIO_WSMOUSED,
    WSEMUL_NAME_SIZE, WSKBDIO_BELL, WSMUX_KBD, WSMUXIO_ADD_DEVICE, WSMUXIO_INJECTEVENT,
    WSMUXIO_LIST_DEVICES, WSMUXIO_REMOVE_DEVICE, WSSCREEN_NAME_SIZE, WsconsEvent,
    WsdisplayAddscreendata, WsdisplayBurner, WsdisplayDelscreendata, WsdisplayEmultype,
    WsdisplayFont, WsdisplayParam, WsdisplayScreentype, WsmuxDevice, is_button_event,
    is_ctrl_event, is_motion_event,
};
#[cfg(feature = "wsdisplay_compat_rawkbd")]
use sysdefs::dev::wscons::io::{WSKBD_RAW, WSKBD_TRANSLATED, WSKBDIO_GETMODE, WSKBDIO_SETMODE};
use sysdefs::dev::wscons::ksym::{KbdT, KeysymT};
use sysdefs::file::fcntl::FWRITE;

use crate::assert::{kassert, kpanic};
use crate::base::prf::printf;
use crate::base::task::{Task, TaskqRef, task_add, taskq_create, taskq_del_barrier, taskq_destroy};
use crate::ddb::output::db_resize;
use crate::ddb::var::ddb;
use crate::dev::conf::{CharDevice, DevKind};
use crate::dev::cons::{CN_LOWPRI, ConsDev, ConsReg, cn_is, cn_register, cn_select, cn_tab};
use crate::dev::device::{
    Aux, Bus, DV_TTY, DevRef, Devclass, Driver, Ident, M_DEVBUF, Match, UnitTable,
};
#[cfg(feature = "wsdisplay_compat_usl")]
use crate::dev::wscons::wsdisplay_compat_usl::{
    UslSyncdata, usl_attachproc, usl_detachproc, usl_sync_check, usl_sync_done,
    wsdisplay_usl_ioctl1, wsdisplay_usl_ioctl2,
};
use crate::dev::wscons::wsemul::{
    WSATTR_REVERSE, WSATTR_UNDERLINE, WSATTR_WSCOLORS, WSCOL_BLACK, WSCOL_WHITE, WSSCREEN_REVERSE,
    WSSCREEN_WSCOLORS, WsEmulCookie, WsEmulHost, WsEmulOps, WsEmulState, WsEmulator,
    WsemulResetops, WsscreenDescr, wsemul_getname, wsemul_pick,
};
use crate::dev::wscons::wskbd::{wskbd_pickfree, wskbd_set_console_display};
use crate::dev::wscons::wsmux::{
    WsevsrcRef, WsmuxSoftc, wsmux_attach_sc, wsmux_create, wsmux_do_displayioctl, wsmux_do_ioctl,
    wsmux_getmux, wsmux_set_display,
};
use crate::file::event::Knote;
use crate::file::uio::{Uio, UioMove};
use crate::fs::spec::{chr_major_of, try_devsw};
use crate::fs::subr::vdevgone;
use crate::fs::vnode::VCHR;
use crate::proc::{ProcGlue, Thread, suser};
use crate::sched::{tsleep_nsec, wakeup_all};
use crate::time::timeout::{KCLOCK_NONE, Timeout, hz};
use crate::tty::clist::Clist;
use crate::tty::{
    Tty, TtyDriver, TtyRef, linesw, ttioctl, ttkqfilter, ttsetwater, ttwakeupwr, ttychars,
    ttyclose, ttyfree, ttymalloc,
};
use sysdefs::dev::termios::{
    TTYDEF_CFLAG, TTYDEF_IFLAG, TTYDEF_LFLAG, TTYDEF_OFLAG, TTYDEF_SPEED, Termios,
};
use sysdefs::dev::tty::{
    TS_BUSY, TS_CARR_ON, TS_FLUSH, TS_ISOPEN, TS_TIMEOUT, TS_TTSTOP, TS_XCLUDE,
};

/// `WS_DEFAULT_FG`: white on black, except on Sun hardware (black on white there, to match
/// the firmware console).
pub const WS_DEFAULT_FG: i32 = WSCOL_WHITE;
/// `WS_DEFAULT_BG`.
pub const WS_DEFAULT_BG: i32 = WSCOL_BLACK;

/// `WSDISPLAY_MAXSCREEN`: the virtual screens of a display.
pub const WSDISPLAY_MAXSCREEN: i32 = 12;
/// [`WSDISPLAY_MAXSCREEN`] as an array length.
const MAXSCREEN: usize = WSDISPLAY_MAXSCREEN as usize;
/// `WSDISPLAY_NULLSCREEN`: no screen.
pub const WSDISPLAY_NULLSCREEN: i32 = -1;
/// `WSDISPLAY_DEFAULTSCREENS`: the screens an attach makes, GENERIC's option on amd64 and
/// arm64.
pub const WSDISPLAY_DEFAULTSCREENS: u32 = 6;
/// `WSDISPLAY_SCROLL_BACKWARD`.
pub const WSDISPLAY_SCROLL_BACKWARD: i32 = 0;
/// `WSDISPLAY_SCROLL_FORWARD`.
pub const WSDISPLAY_SCROLL_FORWARD: i32 = 1;
/// `WSDISPLAY_SCROLL_RESET`.
pub const WSDISPLAY_SCROLL_RESET: i32 = 2;
/// `WSDISPLAY_DEFBURNOUT_MSEC`: the delay before blanking, disabled.
pub const WSDISPLAY_DEFBURNOUT_MSEC: i32 = 0;
/// `WSDISPLAY_DEFBURNIN_MSEC`: the delay before unblanking, in milliseconds.
pub const WSDISPLAY_DEFBURNIN_MSEC: i32 = 250;
/// `WSEMULDISPLAYDEVCF_CONSOLE`: the locator "console".
pub const WSEMULDISPLAYDEVCF_CONSOLE: usize = 0;
/// `WSEMULDISPLAYDEVCF_CONSOLE_UNK`: "console ?".
pub const WSEMULDISPLAYDEVCF_CONSOLE_UNK: i64 = -1;
/// `WSEMULDISPLAYDEVCF_PRIMARY`: the locator "primary".
pub const WSEMULDISPLAYDEVCF_PRIMARY: usize = 1;
/// `WSEMULDISPLAYDEVCF_PRIMARY_UNK`: "primary ?".
pub const WSEMULDISPLAYDEVCF_PRIMARY_UNK: i64 = -1;
/// `WSEMULDISPLAYDEVCF_MUX`: the locator "mux".
pub const WSEMULDISPLAYDEVCF_MUX: usize = 2;

/// `SCR_OPEN`: is it open?
pub const SCR_OPEN: i32 = 1;
/// `SCR_WAITACTIVE`: someone waiting on activation.
pub const SCR_WAITACTIVE: i32 = 2;
/// `SCR_GRAPHICS`: graphics mode, no text (emulation) output.
pub const SCR_GRAPHICS: i32 = 4;
/// `SCR_DUMBFB`: in use as dumb fb (iff `SCR_GRAPHICS`).
pub const SCR_DUMBFB: i32 = 8;

/// `SC_SWITCHPENDING`.
pub const SC_SWITCHPENDING: i32 = 0x01;
/// `SC_PASTE_AVAIL`.
pub const SC_PASTE_AVAIL: i32 = 0x02;

/// `MOUSE_VISIBLE`: the mouse cursor is visible.
pub const MOUSE_VISIBLE: u32 = 0x01;
/// `SEL_EXISTS`: a selection exists.
pub const SEL_EXISTS: u32 = 0x02;
/// `SEL_IN_PROGRESS`: a selection is in progress.
pub const SEL_IN_PROGRESS: u32 = 0x04;
/// `SEL_EXT_AFTER`: selection is extended after.
pub const SEL_EXT_AFTER: u32 = 0x08;
/// `BLANK_TO_EOL`: there are only blanks characters to eol.
pub const BLANK_TO_EOL: u32 = 0x10;
/// `SEL_BY_CHAR`: select character by character.
pub const SEL_BY_CHAR: u32 = 0x20;
/// `SEL_BY_WORD`: select word by word.
pub const SEL_BY_WORD: u32 = 0x40;
/// `SEL_BY_LINE`: select line by line.
pub const SEL_BY_LINE: u32 = 0x80;

/// `NO_BORDER` (`wsmoused.h`).
pub const NO_BORDER: i32 = 0;
/// `BORDER` (`wsmoused.h`).
pub const BORDER: i32 = 1;
/// `MOUSE_COPY_BUTTON` (`wsmoused.h`).
pub const MOUSE_COPY_BUTTON: i32 = 0;
/// `MOUSE_PASTE_BUTTON` (`wsmoused.h`).
pub const MOUSE_PASTE_BUTTON: i32 = 1;
/// `MOUSE_EXTEND_BUTTON` (`wsmoused.h`).
pub const MOUSE_EXTEND_BUTTON: i32 = 2;

/// The console table entries a kernel registers for wsdisplay: `wsdisplay_console_conf`
/// can be replaced by a later `wsdisplay_cnattach` (a display that takes the console from
/// the early one), each replacement a slot.
const NCONSCONF: usize = 4;

/// `WSDISPLAYUNIT(dev)`.
pub const fn wsdisplayunit(dev: Dev) -> i32 {
    (minor(dev) >> 8) as i32
}

/// `WSDISPLAYSCREEN(dev)`.
pub const fn wsdisplayscreen(dev: Dev) -> i32 {
    (minor(dev) & 0xff) as i32
}

/// `ISWSDISPLAYCTL(dev)`: the control device, `/dev/ttyCcfg`.
pub const fn iswsdisplayctl(dev: Dev) -> bool {
    wsdisplayscreen(dev) == 255
}

/// `WSDISPLAYMINOR(unit, screen)`.
pub const fn wsdisplayminor(unit: i32, screen: i32) -> u32 {
    ((unit as u32) << 8) | screen as u32
}

/// `struct wsdisplay_charcell`: what a display shows in one cell.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WsdisplayCharcell {
    /// `uc`.
    pub uc: u32,
    /// `attr`.
    pub attr: u32,
}

/// `enum wsdisplay_resetops` (`wscons_callbacks.h`): what [`wsdisplay_reset`] does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(non_camel_case_types)] // OpenBSD names, verbatim, for grep-ability
pub enum WsdisplayResetops {
    /// `WSDISPLAY_RESETEMUL`.
    WSDISPLAY_RESETEMUL,
    /// `WSDISPLAY_RESETCLOSE`.
    WSDISPLAY_RESETCLOSE,
}

/// The C's `void (*)(void *, int, int)` and its `void *` of the screen switch: the next
/// step of display `unit`'s switch, called by a display's `show_screen` or the USL
/// process when it finishes a step it took asynchronously (`EAGAIN`).
#[derive(Clone, Copy)]
pub struct WsSwitchCb {
    /// The display's unit (`wsdisplay_cd.cd_devs[unit]`, the C's `void *`).
    unit: i32,
    /// The step, monomorphised for the display's glue.
    f: fn(i32, Result<(), Errno>, bool) -> Result<(), Errno>,
}

impl WsSwitchCb {
    /// `(*cb)(cbarg, error, waitok)`.
    pub fn call(self, error: Result<(), Errno>, waitok: bool) -> Result<(), Errno> {
        (self.f)(self.unit, error, waitok)
    }

    /// Host tests: the callback of display `unit`'s step `f`, as a switch makes one (rasops's
    /// tests hold one across a driver's asynchronous switch).
    #[cfg(any(test, feature = "doubles"))]
    pub fn test_new(unit: i32, f: fn(i32, Result<(), Errno>, bool) -> Result<(), Errno>) -> Self {
        Self { unit, f }
    }
}

/// What `alloc_screen` gives: the new screen's text operations (the C's `emulcookie` with
/// its type's `textops`) and where its cursor is.
pub struct NewScreen {
    /// `textops` over `emulcookie`.
    pub ops: Box<dyn WsEmulOps + Send>,
    /// `ccol`.
    pub ccol: i32,
    /// `crow`.
    pub crow: i32,
    /// `defattr`.
    pub defattr: u32,
}

/// `struct wsemuldisplaydev_attach_args`: what a display driver hands the wsdisplay it
/// attaches (as [`Aux::Typed`]).
pub struct WsDisplayArgs {
    /// `console`: is it console?
    pub console: bool,
    /// `primary`: is it primary?
    pub primary: bool,
    /// `scrdata`: the screen types, the first the default (`struct wsscreen_list`).
    pub scrdata: &'static [&'static WsscreenDescr],
    /// `accessops` with `accesscookie`: the display's operations, made for the wsdisplay
    /// that attaches, given the parent's node.
    pub ops: fn(&DevRef) -> Box<dyn WsDisplay>,
    /// `defaultscreens`: screens to create (0: [`wsdisplay_defaultscreens`]).
    pub defaultscreens: u32,
}

/// config(8)'s `wsemuldisplaydev` attribute: the bus a display driver offers its wsdisplay on, for its
/// [`Driver`](crate::dev::device::Driver)'s `type Bus`; its arguments are [`WsDisplayArgs`].
pub struct WsEmulDisplayDev;

impl Bus for WsEmulDisplayDev {
    type Args = WsDisplayArgs;
    const MISS: &'static str = "not a display";
}

/// `wsdisplay_console_conf`: the console screen's text operations, type, emulation and
/// emulation state, as `wsdisplay_cnattach` set them (static: the console attaches before
/// the allocator).
pub struct ConsoleConf {
    /// `emulops` over `emulcookie`.
    ops: &'static dyn WsEmulOps,
    /// `scrdata`.
    scrdata: &'static WsscreenDescr,
    /// `wsemul`.
    wsemul: &'static dyn WsEmulator,
    /// `wsemulcookie`: the emulation's console state.
    state: &'static dyn WsEmulState,
}

/// `struct wsscreen_internal`: a screen's text operations, type, emulation and its state.
/// The console screen's is the console's ([`console_conf`]), which a later
/// `wsdisplay_cnattach` may replace, as the C's screen points at the one global.
enum Dconf {
    /// `&wsdisplay_console_conf`.
    Console,
    /// A screen's own, from `alloc_screen` and the emulation's `attach`.
    Own {
        /// `emulops` over `emulcookie`.
        ops: Box<dyn WsEmulOps + Send>,
        /// `scrdata`.
        scrdata: &'static WsscreenDescr,
        /// `wsemul`.
        wsemul: &'static dyn WsEmulator,
        /// `wsemulcookie`.
        cookie: WsEmulCookie,
    },
}

/// A view of a screen's [`Dconf`].
struct DconfView<'a> {
    /// `emulops` over `emulcookie`.
    ops: &'a dyn WsEmulOps,
    /// `scrdata`.
    scrdata: &'static WsscreenDescr,
    /// `wsemul`.
    wsemul: &'static dyn WsEmulator,
    /// `wsemulcookie`.
    state: &'a dyn WsEmulState,
}

/// One word of the selection state: a relaxed atomic, as the C's plain `u_int` written
/// under the kernel lock (the module's Redesign).
struct Word(AtomicU32);

impl Word {
    /// Zero.
    const fn new() -> Self {
        Self(AtomicU32::new(0))
    }

    /// The word.
    fn get(&self) -> u32 {
        self.0.load(Ordering::Relaxed)
    }

    /// The word set to `v`.
    fn set(&self, v: u32) {
        self.0.store(v, Ordering::Relaxed);
    }
}

/// A screen's `wsmoused(8)` state: the positions as cell numbers (`row * ncols + col`).
struct MouseSel {
    /// `mouse`: mouse cursor position.
    mouse: Word,
    /// `cursor`: selection cursor position (if different from mouse cursor pos).
    cursor: Word,
    /// `cpy_start`: position of the copy start mark.
    cpy_start: Word,
    /// `cpy_end`: position of the copy end mark.
    cpy_end: Word,
    /// `orig_start`: position of the original sel. start.
    orig_start: Word,
    /// `orig_end`: position of the original sel. end.
    orig_end: Word,
    /// `mouse_flags`: flags, status of the mouse.
    flags: Word,
}

impl MouseSel {
    /// Everything zero, as `malloc(M_ZERO)` leaves it.
    const fn new() -> Self {
        Self {
            mouse: Word::new(),
            cursor: Word::new(),
            cpy_start: Word::new(),
            cpy_end: Word::new(),
            orig_start: Word::new(),
            orig_end: Word::new(),
            flags: Word::new(),
        }
    }

    /// `ISSET(mouse_flags, f)`.
    fn isset(&self, f: u32) -> bool {
        self.flags.get() & f != 0
    }

    /// `SET(mouse_flags, f)`.
    fn set(&self, f: u32) {
        self.flags.0.fetch_or(f, Ordering::Relaxed);
    }

    /// `CLR(mouse_flags, f)`.
    fn clr(&self, f: u32) {
        self.flags.0.fetch_and(!f, Ordering::Relaxed);
    }
}

/// `struct wsscreen`: one virtual screen of a display, counted: its display's table holds
/// it, and a caller that works on it outside the table's lock holds a handle.
pub struct WsScreen<G: ProcGlue> {
    /// `scr_dconf`.
    dconf: Dconf,
    /// `scr_emulbell_task`: the bell, rung from a task.
    emulbell_task: MBox<Task>,
    /// `scr_tty`: never NULL (`ttymalloc` sleeps for memory).
    tty: TtyRef<G>,
    /// `scr_hold_screen`: hold tty output.
    hold_screen: AtomicBool,
    /// `scr_flags`: `SCR_*`.
    flags: AtomicI32,
    /// `scr_syncops` with `scr_synccookie`: the USL process that switches the screen.
    #[cfg(feature = "wsdisplay_compat_usl")]
    sync: Mutexed<Option<MArc<UslSyncdata<G>>>>,
    /// `scr_rawkbd`.
    #[cfg(feature = "wsdisplay_compat_rawkbd")]
    rawkbd: AtomicBool,
    /// `sc`: its display's unit, which finds the display.
    unit: i32,
    /// `sc->sc_taskq`: its display's task queue.
    taskq: TaskqRef,
    /// The `wsmoused(8)` state.
    ms: MouseSel,
}

impl<G: ProcGlue> WsScreen<G> {
    /// The screen's `scr_dconf`.
    fn dconf(&self) -> DconfView<'_> {
        match &self.dconf {
            Dconf::Console => match console_conf() {
                Some(c) => DconfView {
                    ops: c.ops,
                    scrdata: c.scrdata,
                    wsemul: c.wsemul,
                    state: c.state,
                },
                None => kpanic(format_args!("wsdisplay: a console screen without console")),
            },
            Dconf::Own {
                ops,
                scrdata,
                wsemul,
                cookie,
            } => DconfView {
                ops: &**ops,
                scrdata,
                wsemul: *wsemul,
                state: &**cookie,
            },
        }
    }

    /// `scr_dconf == &wsdisplay_console_conf`.
    fn is_console(&self) -> bool {
        matches!(self.dconf, Dconf::Console)
    }

    /// `scr_tty`.
    pub fn tty(&self) -> &TtyRef<G> {
        &self.tty
    }

    /// `scr_flags`.
    pub fn flags(&self) -> i32 {
        self.flags.load(Ordering::Relaxed)
    }

    /// `scr_flags |= f`.
    fn flags_set(&self, f: i32) {
        self.flags.fetch_or(f, Ordering::Relaxed);
    }

    /// `scr_flags &= ~f`.
    fn flags_clr(&self, f: i32) {
        self.flags.fetch_and(!f, Ordering::Relaxed);
    }

    /// `scr_flags & SCR_GRAPHICS`.
    fn graphics(&self) -> bool {
        self.flags() & SCR_GRAPHICS != 0
    }

    /// `(*scr_dconf->wsemul->reset)(scr_dconf->wsemulcookie, op)`.
    fn reset(&self, op: WsemulResetops) {
        let d = self.dconf();
        d.state.reset(d.ops, op);
    }

    /// `(*scr_dconf->wsemul->output)(scr_dconf->wsemulcookie, data, n, kernel)`, the
    /// emulation calling back this screen.
    fn output(&self, data: &[u8], kernel: bool) -> u32 {
        let d = self.dconf();
        d.state.output(d.ops, Some(self), data, kernel)
    }

    /// `N_COLS(scr_dconf)`.
    fn ncols(&self) -> u32 {
        self.dconf().scrdata.ncols as u32
    }

    /// `N_ROWS(scr_dconf)`.
    fn nrows(&self) -> u32 {
        self.dconf().scrdata.nrows as u32
    }

    /// `scr_syncops` with its cookie, a handle on it.
    #[cfg(feature = "wsdisplay_compat_usl")]
    pub fn sync(&self) -> Option<MArc<UslSyncdata<G>>> {
        self.sync.lock().clone()
    }

    /// `scr_syncops != NULL`.
    #[cfg(feature = "wsdisplay_compat_usl")]
    fn has_sync(&self) -> bool {
        self.sync.lock().is_some()
    }
}

/// The selection code's view of one screen of a display: the display (whose `getchar`
/// reads the visible cells), the screen (whose emulops draw), its mouse state and its size
/// read once (the C's `WS_NCOLS`/`N_COLS`, a screen type's, fixed). A screen type of no
/// column or row has no cells to select: no view (the C divides by it).
struct Sel<'a, G: ProcGlue> {
    /// `scr->sc`.
    sc: &'a WsdisplaySoftc<G>,
    /// `scr`.
    scr: &'a WsScreen<G>,
    /// The screen's mouse state.
    ms: &'a MouseSel,
    /// `N_COLS(scr->scr_dconf)`.
    ncols: u32,
    /// `N_ROWS(scr->scr_dconf)`.
    nrows: u32,
}

impl<'a, G: ProcGlue> Sel<'a, G> {
    /// The view of screen `scr` of display `sc`.
    fn new(sc: &'a WsdisplaySoftc<G>, scr: &'a WsScreen<G>) -> Option<Self> {
        let t = scr.dconf().scrdata;
        let ncols = u32::try_from(t.ncols).ok().filter(|&n| n > 0)?;
        let nrows = u32::try_from(t.nrows).ok().filter(|&n| n > 0)?;
        Some(Self {
            sc,
            scr,
            ms: &scr.ms,
            ncols,
            nrows,
        })
    }

    /// `GETCHAR(scr, pos, &cell)`: the visible cell at `pos`; `None` for an error or a
    /// display without `getchar` (`ctrl_event` refuses those).
    fn getchar(&self, pos: u32) -> Option<WsdisplayCharcell> {
        let ops = self.sc.accessops.get()?;
        if !ops.has_getchar() {
            return None;
        }
        ops.getchar((pos / self.ncols) as i32, (pos % self.ncols) as i32)
            .ok()
    }

    /// `PUTCHAR(dconf, pos, uc, attr)`: the emulops clip a position off the screen.
    fn putchar(&self, pos: u32, uc: u32, attr: u32) {
        let _ = self.scr.dconf().ops.putchar(
            (pos / self.ncols) as i32,
            (pos % self.ncols) as i32,
            uc,
            attr,
        );
    }
}

/// One attached display in [`DISPLAYS`]: the display (its softc, the type erased), its
/// screens (`sc_scr[]`, each a `WsScreen` of the display's glue, erased) and which has the
/// focus (`sc_focus` with `sc_focusidx`: an index, `None` for NULL).
struct DisplaySlot {
    /// The display's softc.
    sc: AnyArc,
    /// `sc_scr[]`.
    scr: [Option<AnyArc>; MAXSCREEN],
    /// `sc_focusidx`, valid with `sc_focus`.
    focus: Option<usize>,
}

/// wsdisplay(4)'s row of the device switch, `cdev_wsdisplay_init(NWSDISPLAY,wsdisplay)`.
pub struct WsdisplayDev<G>(PhantomData<fn() -> G>);

impl<G> WsdisplayDev<G> {
    /// The row (zero-sized), for the machine's table.
    pub const NEW: Self = Self(PhantomData);
}

/// `struct wsdisplay_softc`.
pub struct WsdisplaySoftc<G: ProcGlue> {
    /// `sc_dv.dv_xname`, NUL-padded.
    xname: [u8; 16],
    /// `sc_dv.dv_unit`.
    unit: i32,
    /// `sc_accessops` with `sc_accesscookie`: the display's, from the attach.
    accessops: OnceStatic<Box<dyn WsDisplay>>,
    /// `sc_scrdata`: the screen types the display offers.
    scrdata: OnceStatic<&'static [&'static WsscreenDescr]>,
    /// `sc_taskq`.
    taskq: OnceStatic<TaskqRef>,
    /// `sc_burner`, boxed so it stays where its wheel links it.
    burner: MBox<Timeout>,
    /// `sc_burnoutintvl`: delay before blanking (ms).
    burnoutintvl: AtomicI32,
    /// `sc_burninintvl`: delay before unblanking (ms).
    burninintvl: AtomicI32,
    /// `sc_burnout`: current `sc_burner` delay (ms).
    burnout: AtomicI32,
    /// `sc_burnman`: nonzero if screen blanked.
    burnman: AtomicBool,
    /// `sc_burnflags`.
    burnflags: AtomicU32,
    /// `sc_isconsole`.
    isconsole: AtomicBool,
    /// `sc_flags`: `SC_*`.
    flags: AtomicI32,
    /// `sc_screenwanted`: valid with `SC_SWITCHPENDING`.
    screenwanted: AtomicI32,
    /// `sc_oldscreen`: valid with `SC_SWITCHPENDING`.
    oldscreen: AtomicI32,
    /// `sc_resumescreen`: if set, can't switch until resume.
    resumescreen: AtomicI32,
    /// `sc_input`: the mux the display reads its keyboards from (never freed).
    input: OnceStatic<&'static WsmuxSoftc<G>>,
    /// `sc_rawkbd`.
    #[cfg(feature = "wsdisplay_compat_rawkbd")]
    rawkbd: AtomicBool,
    /// `sc_copybuffer` (its length the C's `sc_copybuffer_size`), a handle lent to a copy
    /// or a paste.
    copybuffer: Mutexed<Option<MArc<MArray<AtomicU8>>>>,
}

impl<G: ProcGlue> WsdisplaySoftc<G> {
    /// A display named `xname`, unit `unit`, not attached yet (the C's zeroed softc).
    fn new(xname: [u8; 16], unit: i32, burner: MBox<Timeout>) -> Self {
        Self {
            xname,
            unit,
            accessops: OnceStatic::new(),
            scrdata: OnceStatic::new(),
            taskq: OnceStatic::new(),
            burner,
            burnoutintvl: AtomicI32::new(0),
            burninintvl: AtomicI32::new(0),
            burnout: AtomicI32::new(0),
            burnman: AtomicBool::new(false),
            burnflags: AtomicU32::new(0),
            isconsole: AtomicBool::new(false),
            flags: AtomicI32::new(0),
            screenwanted: AtomicI32::new(0),
            oldscreen: AtomicI32::new(0),
            resumescreen: AtomicI32::new(0),
            input: OnceStatic::new(),
            #[cfg(feature = "wsdisplay_compat_rawkbd")]
            rawkbd: AtomicBool::new(false),
            copybuffer: Mutexed::new(IPL_TTY, None),
        }
    }

    /// `sc_dv.dv_xname`.
    pub fn xname(&self) -> &str {
        let n = self.xname.iter().position(|&c| c == 0).unwrap_or(16);
        core::str::from_utf8(&self.xname[..n]).unwrap_or("wsdisplay")
    }

    /// `sc_dv.dv_unit`.
    pub fn unit(&self) -> i32 {
        self.unit
    }

    /// `sc_accessops` with its cookie: `panic(9)` before the attach set them.
    fn ops(&self) -> &dyn WsDisplay {
        match self.accessops.get() {
            Some(o) => &**o,
            None => kpanic(format_args!("{}: no display operations", self.xname())),
        }
    }

    /// `sc_scrdata`.
    fn scrdata(&self) -> &'static [&'static WsscreenDescr] {
        self.scrdata.get().copied().unwrap_or(&[])
    }

    /// `sc_scr[idx]`, a handle on it; `None` for NULL or an index out of range.
    pub fn scr(&self, idx: i32) -> Option<MArc<WsScreen<G>>> {
        let i = usize::try_from(idx).ok().filter(|&i| i < MAXSCREEN)?;
        self.with_slot(|d| d.scr[i].clone())?
            .and_then(AnyArc::downcast_arc)
    }

    /// `sc_focus`, a handle on it.
    pub fn focus(&self) -> Option<MArc<WsScreen<G>>> {
        self.with_slot(|d| d.focus.and_then(|i| d.scr[i].clone()))?
            .and_then(AnyArc::downcast_arc)
    }

    /// `sc_focusidx` with `sc_focus`, a handle on it, read in one section of the lock.
    fn focus_both(&self) -> (Option<usize>, Option<MArc<WsScreen<G>>>) {
        let (idx, scr) = self
            .with_slot(|d| (d.focus, d.focus.and_then(|i| d.scr[i].clone())))
            .unwrap_or((None, None));
        (idx, scr.and_then(AnyArc::downcast_arc))
    }

    /// `sc_focusidx` of a focused screen, `None` for no focus (`sc_focus == NULL`).
    fn focusidx(&self) -> Option<usize> {
        self.with_slot(|d| d.focus).flatten()
    }

    /// `f` of the display's slot in [`DISPLAYS`], under its lock (the C's `spltty()`);
    /// `None` before the attach entered it or after the detach took it out.
    fn with_slot<R>(&self, f: impl FnOnce(&mut DisplaySlot) -> R) -> Option<R> {
        let mut g = DISPLAYS.lock();
        let slot = g
            .as_mut()?
            .get_mut(usize::try_from(self.unit).ok()?)?
            .as_mut()?;
        Some(f(slot))
    }

    /// `ISSET(sc_flags, f)`.
    pub(crate) fn flag(&self, f: i32) -> bool {
        self.flags.load(Ordering::Relaxed) & f != 0
    }

    /// `SET(sc_flags, f)`.
    fn set_flag(&self, f: i32) {
        self.flags.fetch_or(f, Ordering::Relaxed);
    }

    /// `CLR(sc_flags, f)`.
    fn clr_flag(&self, f: i32) {
        self.flags.fetch_and(!f, Ordering::Relaxed);
    }

    /// `sc_input`.
    fn input(&self) -> Option<&'static WsmuxSoftc<G>> {
        self.input.get().copied()
    }

    /// `sc_taskq`.
    fn taskq(&self) -> Option<&TaskqRef> {
        self.taskq.get()
    }
}

/// `ws_get_param`'s and `ws_set_param`'s type: firmware-provided display brightness
/// control.
pub type WsParamFn = fn(&mut WsdisplayParam) -> Result<(), Errno>;

/// A handle on a display and one on a screen of it.
type ScreenOf<G> = (MArc<WsdisplaySoftc<G>>, MArc<WsScreen<G>>);

/// [`wsdisplay_sc_scr`]'s answer: a handle on a display, one on its screen if there, and
/// whether that screen has the focus.
type StartOf<G> = (MArc<WsdisplaySoftc<G>>, Option<MArc<WsScreen<G>>>, bool);

/// The console keyboard's polled routines (`wsdisplay_set_cons_kbd`'s triple).
#[derive(Clone, Copy)]
pub struct WsConsKbd {
    /// `cn_getc`.
    pub getc: fn(Dev) -> i32,
    /// `wsdisplay_cons_kbd_pollc`.
    pub pollc: fn(Dev, bool),
    /// `cn_bell`.
    pub bell: fn(Dev, u32, u32, u32),
}

/// The driver: `wsdisplay_cd` (`"wsdisplay"`, `DV_TTY`) with `wsdisplay_ca`, for the glue
/// `G` of its ttys.
pub struct WsdisplayDriver<G: ProcGlue>(PhantomData<fn() -> G>);

/// `wsdisplaystart` and `wsdisplayparam`: a screen's tty driver, one for every screen of
/// every display of the glue `G`, which finds the screen by the tty's device number.
pub struct WsdisplayTty<G: ProcGlue>(PhantomData<fn() -> G>);

impl<G: ProcGlue> WsdisplayTty<G> {
    /// The driver every screen's tty is given.
    const THIS: Self = Self(PhantomData);
}

/// `wsdisplay_cons`'s routines: the console table's view of the console display.
pub struct WsdisplayCons<G: ProcGlue>(PhantomData<fn() -> G>);

impl<G: ProcGlue> WsdisplayCons<G> {
    /// The routines `wsdisplay_cnattach::<G>` registers.
    const THIS: Self = Self(PhantomData);
}

/// `wsdisplay_cd`'s `cd_devs`: the attached displays, as autoconf keeps them.
pub static WSDISPLAY_UNITS: UnitTable = UnitTable::new();

/// `wsdisplay_cd.cd_devs[]` with each display's `sc_scr[]` and `sc_focus`, by unit, under
/// one lock at `IPL_TTY`, the C's `spltty()`: the output's start (from the tty's restart
/// timeout and a keyboard's echo, in interrupt context) finds its display and screen here
/// in the section the C's `spltty()` opens, where the unit table's lock (`IPL_NONE`) cannot
/// be taken (the module's Redesign). Never held across a display's or an emulation's
/// operation, or a sleep.
static DISPLAYS: Mutexed<Option<MArray<Option<DisplaySlot>>>> = Mutexed::new(IPL_TTY, None);

/// `wsdisplay_console_conf`: the slots `wsdisplay_cnattach` fills, the current one named by
/// [`CONSOLE_CONF_CUR`].
static CONSOLE_CONF: [OnceStatic<ConsoleConf>; NCONSCONF] =
    [const { OnceStatic::new() }; NCONSCONF];

/// The current slot of [`CONSOLE_CONF`] plus one, 0 before the first `wsdisplay_cnattach`.
static CONSOLE_CONF_CUR: AtomicUsize = AtomicUsize::new(0);

/// `wsdisplay_console_initted`.
static CONSOLE_INITTED: AtomicBool = AtomicBool::new(false);

/// `wsdisplay_console_device`: the console display's node.
static CONSOLE_DEVICE: OnceStatic<DevRef> = OnceStatic::new();

/// `wsdisplay_console_device->sc_scr[0]`: the console screen, its type erased (`delscreen`
/// refuses it, so it is the console display's screen 0 for ever).
static CONSOLE_SCREEN: OnceStatic<AnyArc> = OnceStatic::new();

/// `wsdisplay_cons_pollmode`.
static CONS_POLLMODE: AtomicBool = AtomicBool::new(false);

/// `wsdisplay_cons.cn_getc`, `cn_bell` and `wsdisplay_cons_kbd_pollc` as the console
/// keyboard set them ([`wsdisplay_set_cons_kbd`]).
static CONS_KBD: OnceStatic<WsConsKbd> = OnceStatic::new();

/// Whether [`CONS_KBD`] is installed (`wsdisplay_unset_cons_kbd` clears it).
static CONS_KBD_SET: AtomicBool = AtomicBool::new(false);

/// `wsdisplay_cons`'s entry in the console table.
pub static WSDISPLAYCN: ConsReg = ConsReg::new();

/// `ws_get_param`: firmware-provided display brightness control, read.
static WS_GET_PARAM: OnceStatic<WsParamFn> = OnceStatic::new();

/// `ws_set_param`: firmware-provided display brightness control, written.
static WS_SET_PARAM: OnceStatic<WsParamFn> = OnceStatic::new();

/// `wsdisplay_defaultscreens`, a variable a kernel can be patched in.
static DEFAULTSCREENS: AtomicU32 = AtomicU32::new(WSDISPLAY_DEFAULTSCREENS);

/// `wsdisplay_clearonclose`, a variable a kernel can be patched in.
static CLEARONCLOSE: AtomicBool = AtomicBool::new(false);

/// `struct wsdisplay_accessops` with its `accesscookie`: a display's operations. The
/// entries the C tests for NULL have a default and, where the C's test decides a result,
/// a presence test (`has_*`).
pub trait WsDisplay: Send + Sync {
    /// `ioctl`: `Ok(false)` for the C's -1 (not the display's).
    fn ioctl(&self, cmd: u64, data: &mut [u8], flag: i32) -> Result<bool, Errno>;
    /// `mmap`: the physical address behind `off`, `None` for the C's -1.
    fn mmap(&self, off: i64, prot: i32) -> Option<u64>;
    /// `alloc_screen`: a screen of type `type_`.
    fn alloc_screen(&self, type_: &'static WsscreenDescr) -> Result<NewScreen, Errno>;
    /// `free_screen`: the screen `alloc_screen` made is given up (the display's screen
    /// object itself is freed by its drop, with the screen's last handle).
    fn free_screen(&self, ops: &dyn WsEmulOps) {
        let _ = ops;
    }
    /// `show_screen`: show the screen drawn through `ops`; `Err(EAGAIN)` when the switch
    /// finishes later, by `cb` (none: the switch must not wait, the console polling).
    fn show_screen(
        &self,
        ops: &dyn WsEmulOps,
        waitok: bool,
        cb: Option<WsSwitchCb>,
    ) -> Result<(), Errno>;
    /// `load_font != NULL`.
    fn has_load_font(&self) -> bool {
        false
    }
    /// `load_font`: add `font` (`glyphs`, copied in from the user's `data`: the display
    /// keeps them, or drops them on failure), or with no glyphs select it by name for the
    /// screen drawn through `ops`.
    fn load_font(
        &self,
        ops: Option<&dyn WsEmulOps>,
        font: &mut WsdisplayFont,
        glyphs: Option<MArray<u8>>,
    ) -> Result<(), Errno> {
        let _ = (ops, font, glyphs);
        Err(Errno::EINVAL)
    }
    /// `list_font != NULL`.
    fn has_list_font(&self) -> bool {
        false
    }
    /// `list_font`: the font `font.index` names.
    fn list_font(&self, font: &mut WsdisplayFont) -> Result<(), Errno> {
        let _ = font;
        Err(Errno::EINVAL)
    }
    /// `scrollback`: scroll the screen drawn through `ops` by `lines` (a NULL one does
    /// nothing).
    fn scrollback(&self, ops: &dyn WsEmulOps, lines: i32) {
        let _ = (ops, lines);
    }
    /// `getchar != NULL`.
    fn has_getchar(&self) -> bool {
        false
    }
    /// `getchar`: the cell at (`row`, `col`) of the visible screen.
    fn getchar(&self, row: i32, col: i32) -> Result<WsdisplayCharcell, Errno> {
        let _ = (row, col);
        Err(Errno::ENODEV)
    }
    /// `burn_screen != NULL`.
    fn has_burn_screen(&self) -> bool {
        false
    }
    /// `burn_screen`: video `on` or off (`WSDISPLAY_BURN_*` `flags`).
    fn burn_screen(&self, on: bool, flags: u32) {
        let _ = (on, flags);
    }
    /// `pollc`: the console polls (a NULL one does nothing).
    fn pollc(&self, on: bool) {
        let _ = on;
    }
    /// `enter_ddb != NULL`.
    fn has_enter_ddb(&self) -> bool {
        false
    }
    /// `enter_ddb`: show the screen drawn through `ops` for the debugger.
    fn enter_ddb(&self, ops: &dyn WsEmulOps) {
        let _ = ops;
    }
}

/// A NUL-terminated name as the C prints it with `%s`.
fn cstr(b: &[u8]) -> &str {
    let n = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    core::str::from_utf8(&b[..n]).unwrap_or("?")
}

/// `strlcpy(dst, src, sizeof(dst))`: `src` up to its NUL, cut to leave room for the NUL the
/// rest of `dst` is filled with.
fn strlcpy_into(dst: &mut [u8], src: &[u8]) {
    let n = src.iter().position(|&c| c == 0).unwrap_or(src.len());
    let n = n.min(dst.len().saturating_sub(1));
    dst[..n].copy_from_slice(&src[..n]);
    dst[n..].fill(0);
}

/// `*(T *)data`: the ioctl's argument, `EINVAL` for a request too short.
pub fn ioctl_arg<T: AbiPod>(data: &[u8]) -> Result<T, Errno> {
    hal::mem::pod::at(data, 0).ok_or(Errno::EINVAL)
}

/// `*(T *)data = v`: the ioctl's answer, `EINVAL` for a request too short.
pub fn ioctl_ret<T: AbiPod>(data: &mut [u8], v: &T) -> Result<(), Errno> {
    if hal::mem::pod::put(data, 0, v) {
        Ok(())
    } else {
        Err(Errno::EINVAL)
    }
}

/// `wsdisplay_cd.cd_devs[unit]`: a handle on the display of unit `unit`, `None` outside
/// the table, for an empty slot or for a display of another glue.
fn wsdisplay_sc<G: ProcGlue>(unit: i32) -> Option<MArc<WsdisplaySoftc<G>>> {
    let sc = {
        let g = DISPLAYS.lock();
        g.as_ref()?
            .get(usize::try_from(unit).ok()?)?
            .as_ref()?
            .sc
            .clone()
    };
    sc.downcast_arc()
}

/// The display of unit `unit` and its screen `idx` (the focused one with whether it has
/// the focus), in one section of the table's lock: the output's start.
fn wsdisplay_sc_scr<G: ProcGlue>(unit: i32, idx: i32) -> Option<StartOf<G>> {
    let i = usize::try_from(idx).ok();
    let (sc, scr, focus) = {
        let g = DISPLAYS.lock();
        let d = g.as_ref()?.get(usize::try_from(unit).ok()?)?.as_ref()?;
        let scr = i.filter(|&i| i < MAXSCREEN).and_then(|i| d.scr[i].clone());
        (d.sc.clone(), scr, i.is_some() && d.focus == i)
    };
    Some((
        sc.downcast_arc()?,
        scr.and_then(AnyArc::downcast_arc),
        focus,
    ))
}

/// The display `sc` (of unit `unit`) entered in [`DISPLAYS`], the table grown to hold it
/// (`config_make_softc`'s "expand the array", done again for the table at `IPL_TTY`).
fn displays_enter(unit: i32, sc: AnyArc) {
    let Ok(i) = usize::try_from(unit) else {
        kpanic(format_args!("wsdisplay: unit {unit}"));
    };
    let mut sc = Some(sc);
    loop {
        let len = {
            let mut g = DISPLAYS.lock();
            match g.as_mut() {
                Some(t) if i < t.len() => {
                    t[i] = sc.take().map(|sc| DisplaySlot {
                        sc,
                        scr: [const { None }; MAXSCREEN],
                        focus: None,
                    });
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
            kpanic(format_args!("wsdisplay: no memory for the display table"));
        };
        let old = {
            let mut g = DISPLAYS.lock();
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

/// The display of unit `unit` taken out of [`DISPLAYS`] (its detach), its slot given back
/// to drop after the lock.
fn displays_leave(unit: i32) {
    let old = {
        let mut g = DISPLAYS.lock();
        g.as_mut()
            .and_then(|t| t.get_mut(usize::try_from(unit).ok()?))
            .and_then(Option::take)
    };
    drop(old);
}

/// `(struct wsdisplay_softc *)dev`: the display behind its node, `None` for another
/// driver's node.
pub fn wsdisplay_softc<G: ProcGlue>(dev: &DevRef) -> Option<&WsdisplaySoftc<G>> {
    dev.softc().downcast_ref()
}

/// `&wsdisplay_console_conf`: what the latest `wsdisplay_cnattach` set, `None` before the
/// first.
fn console_conf() -> Option<&'static ConsoleConf> {
    let cur = CONSOLE_CONF_CUR.load(Ordering::Acquire);
    CONSOLE_CONF.get(cur.checked_sub(1)?)?.get()
}

/// The console screen (`wsdisplay_console_device->sc_scr[0]`), once the console display
/// attached.
fn console_screen<G: ProcGlue>() -> Option<&'static WsScreen<G>> {
    CONSOLE_SCREEN.get()?.downcast_ref()
}

/// The console display (`wsdisplay_console_device`), once attached.
fn console_device<G: ProcGlue>() -> Option<&'static WsdisplaySoftc<G>> {
    wsdisplay_softc(CONSOLE_DEVICE.get()?)
}

/// "locate the major number": the device switch's row of [`WsdisplayDev`], its
/// `nchrdev` when none is (as the C's loop leaves it), 0 before the switch is registered.
fn wsdisplay_major<G: ProcGlue>() -> u32 {
    try_devsw::<G>().map_or(0, |sw| {
        chr_major_of::<G, WsdisplayDev<G>>().unwrap_or_else(|| sw.nchrdev())
    })
}

/// `wsscreen_attach`: a screen of the display `sc`: the console's when `new` is `None` (the
/// console configuration `wsdisplay_cnattach` set), otherwise one of type `type_` drawn
/// through `new`'s operations with the emulation `emul` (the default for `None` or an empty
/// name). When it cannot be made (the C's `NULL`) the operations come back, for the caller
/// to give to `free_screen`.
fn wsscreen_attach<G: ProcGlue>(
    sc: &WsdisplaySoftc<G>,
    emul: Option<&[u8]>,
    new: Option<(&'static WsscreenDescr, NewScreen)>,
) -> Result<MArc<WsScreen<G>>, Option<Box<dyn WsEmulOps + Send>>> {
    let give_back = |new: Option<(&'static WsscreenDescr, NewScreen)>| new.map(|(_, n)| n.ops);
    // The screen's first allocation, the C's `malloc(sizeof(*scr), M_NOWAIT)`.
    let Some(emulbell_task) = MBox::new(M_DEVBUF, M_NOWAIT, Task::unset()) else {
        return Err(give_back(new));
    };
    let Some(taskq) = sc.taskq().cloned() else {
        return Err(give_back(new));
    };

    let dconf = match new {
        None => {
            let Some(conf) = console_conf() else {
                kpanic(format_args!("wsscreen_attach: no console configuration"));
            };
            // Tell the emulation the console screen is attached; the callback argument
            // (the C's `cbcookie`) is passed with each output here (`WsEmulHost`).
            drop(conf.wsemul.attach(true, None, conf.ops, 0, 0, 0));
            Dconf::Console
        }
        Some((type_, n)) => {
            let Some(wsemul) = wsemul_pick(emul) else {
                return Err(Some(n.ops));
            };
            let Some(cookie) =
                wsemul.attach(false, Some(type_), &*n.ops, n.ccol, n.crow, n.defattr)
            else {
                return Err(Some(n.ops));
            };
            Dconf::Own {
                ops: n.ops,
                scrdata: type_,
                wsemul,
                cookie,
            }
        }
    };

    let scr = WsScreen {
        dconf,
        emulbell_task,
        tty: ttymalloc::<G>(0),
        hold_screen: AtomicBool::new(false),
        flags: AtomicI32::new(0),
        #[cfg(feature = "wsdisplay_compat_usl")]
        sync: Mutexed::new(IPL_TTY, None),
        #[cfg(feature = "wsdisplay_compat_rawkbd")]
        rawkbd: AtomicBool::new(false),
        unit: sc.unit,
        taskq,
        ms: MouseSel::new(),
    };
    // The handle sleeps for its memory, as `ttymalloc` above and `taskq_create` before it
    // (the module's deviations).
    let Some(scr) = MArc::new(M_DEVBUF, M_WAITOK, scr) else {
        kpanic(format_args!("wsscreen_attach: no memory"));
    };
    scr.emulbell_task
        .set_shared(wsdisplay_emulbell_task::<G>, MArc::erase(scr.clone()));
    Ok(scr)
}

/// `wsscreen_detach`: the screen's tty retired, its emulation detached and its bell task
/// gone (the handle the task held given back); its memory and its operations go with its
/// last handle.
fn wsscreen_detach<G: ProcGlue>(scr: &WsScreen<G>) {
    scr.tty.restart_cancel();
    ttyfree(&scr.tty);
    let _ = scr.dconf().state.detach();
    taskq_del_barrier(&scr.taskq, &scr.emulbell_task);
    scr.emulbell_task.clear();
}

/// `wsdisplay_screentype_pick`: the screen type called `name` (up to its NUL, at most
/// `WSSCREEN_NAME_SIZE` bytes compared), the first for `None` or an empty name.
pub fn wsdisplay_screentype_pick(
    scrdata: &[&'static WsscreenDescr],
    name: Option<&[u8]>,
) -> Option<&'static WsscreenDescr> {
    kassert!(!scrdata.is_empty());

    let name = name.map(|n| &n[..n.iter().position(|&c| c == 0).unwrap_or(n.len())]);
    let Some(name) = name.filter(|n| !n.is_empty()) else {
        return scrdata.first().copied();
    };

    // strncmp(name, scr->name, WSSCREEN_NAME_SIZE) == 0
    let key = &name[..name.len().min(WSSCREEN_NAME_SIZE)];
    scrdata.iter().copied().find(|scr| {
        let n = scr
            .name
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(WSSCREEN_NAME_SIZE);
        &scr.name[..n] == key
    })
}

/// `wsdisplay_addscreen_print`: print info about attached screen.
fn wsdisplay_addscreen_print<G: ProcGlue>(sc: &WsdisplaySoftc<G>, idx: i32, count: i32) {
    let Some(scr) = sc.scr(idx) else {
        return;
    };
    let d = scr.dconf();
    if count > 1 {
        printf(format_args!(
            "{}: screen {}-{} added ({}, {} emulation)\n",
            sc.xname(),
            idx,
            idx + (count - 1),
            cstr(&d.scrdata.name),
            cstr(d.wsemul.name())
        ));
    } else {
        printf(format_args!(
            "{}: screen {} added ({}, {} emulation)\n",
            sc.xname(),
            idx,
            cstr(&d.scrdata.name),
            cstr(d.wsemul.name())
        ));
    }
}

/// `wsdisplay_addscreen`: screen `idx` of type `screentype` with emulation `emul` (the
/// defaults for `None`); the first screen made gets the focus.
fn wsdisplay_addscreen<G: ProcGlue>(
    sc: &WsdisplaySoftc<G>,
    idx: i32,
    screentype: Option<&[u8]>,
    emul: Option<&[u8]>,
) -> Result<(), Errno> {
    if !(0..WSDISPLAY_MAXSCREEN).contains(&idx) {
        return Err(Errno::EINVAL);
    }
    let i = idx as usize;
    if sc.with_slot(|d| d.scr[i].is_some()).unwrap_or(true) {
        return Err(Errno::EBUSY);
    }

    let scrdesc = wsdisplay_screentype_pick(sc.scrdata(), screentype).ok_or(Errno::ENXIO)?;
    let new = sc.ops().alloc_screen(scrdesc)?;

    let scr = match wsscreen_attach(sc, emul, Some((scrdesc, new))) {
        Ok(scr) => scr,
        Err(ops) => {
            if let Some(ops) = ops {
                sc.ops().free_screen(&*ops);
            }
            return Err(Errno::ENXIO);
        }
    };

    // The slot is taken under the lock that the C's spltty() and the test above share: a
    // racing ADDSCREEN of the same index finds it taken and gets EBUSY, as the C's second
    // caller would once the first returned.
    let taken = sc.with_slot(|d| {
        if d.scr[i].is_some() {
            return None;
        }
        d.scr[i] = Some(MArc::erase(scr.clone()));

        // if no screen has focus yet, activate the first we get
        if d.focus.is_none() {
            d.focus = Some(i);
            Some(true)
        } else {
            Some(false)
        }
    });
    let Some(Some(show)) = taken else {
        wsscreen_detach(&scr);
        sc.ops().free_screen(scr.dconf().ops);
        return Err(Errno::EBUSY);
    };
    if show {
        let _ = sc.ops().show_screen(scr.dconf().ops, false, None);
    }

    allocate_copybuffer(sc); // enlarge the copy buffer if necessary
    Ok(())
}

/// `wsdisplay_getscreen`: the type and emulation of screen `sd.idx` (the focused one for a
/// negative index).
fn wsdisplay_getscreen<G: ProcGlue>(
    sc: &WsdisplaySoftc<G>,
    sd: &mut WsdisplayAddscreendata,
) -> Result<(), Errno> {
    if sd.idx < 0
        && let Some(f) = sc.focusidx()
    {
        sd.idx = f as i32;
    }

    if !(0..WSDISPLAY_MAXSCREEN).contains(&sd.idx) {
        return Err(Errno::EINVAL);
    }

    let scr = sc.scr(sd.idx).ok_or(Errno::ENXIO)?;
    let d = scr.dconf();
    strlcpy_into(&mut sd.screentype, &d.scrdata.name);
    strlcpy_into(&mut sd.emul, d.wsemul.name());

    Ok(())
}

/// `wsdisplay_closescreen`: hang up the screen's tty and revoke its vnodes.
fn wsdisplay_closescreen<G: ProcGlue>(sc: &WsdisplaySoftc<G>, scr: &MArc<WsScreen<G>>) {
    // hangup
    let tp = &scr.tty;
    let _ = linesw(tp).modem(tp, false);

    // locate the major number
    let maj = wsdisplay_major::<G>();
    // locate the screen index
    let me = ptr::from_ref::<WsScreen<G>>(scr);
    let idx = sc.with_slot(|d| {
        d.scr.iter().position(|s| {
            s.as_ref()
                .and_then(|s| s.downcast_ref::<WsScreen<G>>())
                .is_some_and(|s| ptr::eq(s, me))
        })
    });
    let Some(idx) = idx.flatten() else {
        // The C's DIAGNOSTIC panic; without it, the C revokes the minor past the table
        // (fixed: the deviations).
        #[cfg(feature = "diagnostic")]
        kpanic(format_args!("wsdisplay_forceclose: bad screen"));
        #[cfg(not(feature = "diagnostic"))]
        return;
    };

    // nuke the vnodes
    let mn = wsdisplayminor(sc.unit, idx as i32);
    vdevgone::<G>(maj, mn, mn, VCHR);
}

/// `wsdisplay_delscreen`: delete screen `idx` (`WSDISPLAY_DELSCR_*` `flags`).
fn wsdisplay_delscreen<G: ProcGlue>(
    sc: &WsdisplaySoftc<G>,
    idx: i32,
    flags: i32,
) -> Result<(), Errno> {
    if !(0..WSDISPLAY_MAXSCREEN).contains(&idx) {
        return Err(Errno::EINVAL);
    }
    let scr = sc.scr(idx).ok_or(Errno::ENXIO)?;

    #[cfg(feature = "wsdisplay_compat_usl")]
    let synced = scr.has_sync();
    #[cfg(not(feature = "wsdisplay_compat_usl"))]
    let synced = false;
    if scr.is_console()
        || synced
        || (scr.flags() & SCR_OPEN != 0 && flags & WSDISPLAY_DELSCR_FORCE == 0)
    {
        return Err(Errno::EBUSY);
    }

    wsdisplay_closescreen(sc, &scr);

    // delete pointers, so neither device entries nor keyboard input can reference it
    // anymore
    let (was_focus, old) = sc
        .with_slot(|d| {
            let i = idx as usize;
            let was_focus = d.focus == Some(i);
            if was_focus {
                d.focus = None;
            }
            (was_focus, d.scr[i].take())
        })
        .unwrap_or((false, None));
    drop(old);
    #[cfg(feature = "wsdisplay_compat_rawkbd")]
    if was_focus {
        let _ = wsdisplay_update_rawkbd(sc, None);
    }
    #[cfg(not(feature = "wsdisplay_compat_rawkbd"))]
    let _ = was_focus;

    // Wake up processes waiting for the screen to be activated. Sleepers must check
    // whether the screen still exists.
    if scr.flags() & SCR_WAITACTIVE != 0 {
        wakeup_all::<G>(screen_chan(&scr));
    }

    wsscreen_detach(&scr);

    // the graphics screen: the display is told now; it is freed with the last handle
    sc.ops().free_screen(scr.dconf().ops);

    if flags & WSDISPLAY_DELSCR_QUIET == 0 {
        printf(format_args!("{}: screen {} deleted\n", sc.xname(), idx));
    }
    Ok(())
}

/// The wait channel of a screen (the C's `scr`).
fn screen_chan<G: ProcGlue>(scr: &WsScreen<G>) -> usize {
    ptr::from_ref(scr).addr()
}

/// The wait channel of a display (the C's `sc`).
fn display_chan<G: ProcGlue>(sc: &WsdisplaySoftc<G>) -> usize {
    ptr::from_ref(sc).addr()
}

/// `wsdisplay_match`: a row with `console` or `primary` set matches only a display that is
/// it (at high priority); one with neither wins.
pub fn wsdisplay_match(row: &dyn crate::dev::device::ConfigRow, ap: &WsDisplayArgs) -> i32 {
    let console = row
        .loc(WSEMULDISPLAYDEVCF_CONSOLE)
        .unwrap_or(WSEMULDISPLAYDEVCF_CONSOLE_UNK);
    if console != WSEMULDISPLAYDEVCF_CONSOLE_UNK {
        // If console-ness of device specified, either match exactly (at high priority),
        // or fail.
        return if console != 0 && ap.console { 10 } else { 0 };
    }

    let primary = row
        .loc(WSEMULDISPLAYDEVCF_PRIMARY)
        .unwrap_or(WSEMULDISPLAYDEVCF_PRIMARY_UNK);
    if primary != WSEMULDISPLAYDEVCF_PRIMARY_UNK {
        // If primary-ness of device specified, either match exactly (at high priority),
        // or fail.
        return if primary != 0 && ap.primary { 10 } else { 0 };
    }

    // If console-ness and primary-ness unspecified, it wins.
    1
}

/// `wsdisplay_activate`: power down switches to the console screen.
pub fn wsdisplay_activate<G: ProcGlue>(act: i32) -> Result<(), Errno> {
    if act == crate::dev::device::DVACT_POWERDOWN {
        wsdisplay_switchtoconsole::<G>();
    }
    Ok(())
}

/// `wsdisplay_detach`: detach a display: its screens deleted, its burner stopped, its
/// keyboards disconnected from it, its task queue destroyed.
pub fn wsdisplay_detach<G: ProcGlue>(dev: &DevRef, flags: i32) -> Result<(), Errno> {
    let Some(sc) = wsdisplay_softc::<G>(dev) else {
        return Err(Errno::ENXIO);
    };

    // We don't support detaching the console display yet.
    if sc.isconsole.load(Ordering::Relaxed) {
        return Err(Errno::EBUSY);
    }

    // Delete all screens managed by this display
    let force = if flags & crate::dev::device::DETACH_FORCE != 0 {
        WSDISPLAY_DELSCR_FORCE
    } else {
        0
    };
    for i in 0..WSDISPLAY_MAXSCREEN {
        if sc.scr(i).is_some() {
            wsdisplay_delscreen(sc, i, WSDISPLAY_DELSCR_QUIET | force)?;
        }
    }

    let _ = sc.burner.del_barrier();
    sc.burner.clear();

    if let Some(input) = sc.input() {
        // If we are the display of the mux we are attached to, disconnect all input
        // devices from us.
        if input.displaydv().is_some_and(|d| MArc::ptr_eq(&d, dev)) {
            wsmux_set_display(input, None)?;
        }
        // XXX If we created a standalone mux (dmux), we should destroy it there, but there
        // is currently no support for this in wsmux.
    }

    if let Some(tq) = sc.taskq.get() {
        taskq_destroy(tq.clone());
    }

    displays_leave(sc.unit);

    Ok(())
}

/// `wsemuldisplaydevprint`: print function (for parent devices).
pub fn wsemuldisplaydevprint(_aux: &Aux<'_>, pnp: Option<&[u8]>) -> i32 {
    if let Some(pnp) = pnp {
        printf(format_args!("wsdisplay at {}", cstr(pnp)));
    }
    crate::dev::device::UNCONF
}

/// `wsemuldisplaydevsubmatch`: submatch function (for parent devices): only allow
/// wsdisplay to attach.
pub fn wsemuldisplaydevsubmatch(parent: Option<&DevRef>, m: &Match, aux: &Aux<'_>) -> i32 {
    let drv = m.row().driver();
    if drv.name() == b"wsdisplay" {
        drv.probe(parent, m, aux)
    } else {
        0
    }
}

/// The name of a display's task queue (`taskq_create(sc->sc_dv.dv_xname, ..)`), which lives
/// as long as the queue's threads: kept for good (16 bytes a display attach, the module's
/// deviations).
fn taskq_name(xname: &[u8; 16]) -> &'static [u8] {
    let n = xname.iter().position(|&c| c == 0).unwrap_or(16);
    match MBox::new(M_DEVBUF, M_WAITOK, *xname) {
        Some(b) => &MBox::leak(b)[..n],
        None => b"wsdisplay",
    }
}

/// `wsdisplay_attach`: the display's input mux (the row's `mux`, or a new `dmux`), its task
/// queue, the console screen when it is the console, its operations and screen types, the
/// default screens, the burner; the console's device number.
fn wsdisplay_attach<G: ProcGlue>(parent: Option<&DevRef>, dev: &DevRef, ap: &WsDisplayArgs) {
    let Some(sc) = wsdisplay_softc::<G>(dev) else {
        kpanic(format_args!("{}: not a wsdisplay", dev.xname()));
    };
    let mut defaultscreens = ap.defaultscreens;

    let kbdmux = dev.row().loc(WSEMULDISPLAYDEVCF_MUX).unwrap_or(-1);
    let mux = if kbdmux >= 0 {
        wsmux_getmux::<G>(kbdmux as i32)
    } else {
        wsmux_create::<G>(b"dmux", sc.unit)
    };
    // XXX panic()ing isn't nice, but attach cannot fail
    let Some(mux) = mux else {
        kpanic(format_args!("wsdisplay_common_attach: no memory"));
    };
    let _ = sc.input.set(mux);

    if kbdmux >= 0 {
        printf(format_args!(" mux {kbdmux}"));
    }

    sc.isconsole.store(ap.console, Ordering::Relaxed);
    sc.resumescreen
        .store(WSDISPLAY_NULLSCREEN, Ordering::Relaxed);

    let Some(tq) = taskq_create(taskq_name(&sc.xname), 1, IPL_TTY, 0) else {
        kpanic(format_args!("{}: no task queue", sc.xname()));
    };
    let _ = sc.taskq.set(tq);

    // `cd_devs[unit] = sc` for the paths at IPL_TTY (autoconf filled the unit table).
    displays_enter(sc.unit, dev.softc().clone());

    // The display's operations and screen types (the C sets them after the console screen
    // and the mux, which use neither).
    let Some(parent) = parent else {
        kpanic(format_args!("{}: a display without its device", sc.xname()));
    };
    let _ = sc.accessops.set((ap.ops)(parent));
    let _ = sc.scrdata.set(ap.scrdata);

    let mut start = 0;
    if ap.console {
        kassert!(CONSOLE_INITTED.load(Ordering::Relaxed));
        kassert!(!CONSOLE_DEVICE.is_set());

        let Ok(scr) = wsscreen_attach(sc, None, None) else {
            return;
        };
        let _ = sc.with_slot(|d| d.scr[0] = Some(MArc::erase(scr.clone())));
        let _ = CONSOLE_SCREEN.set(MArc::erase(scr));
        let _ = CONSOLE_DEVICE.set(dev.clone());

        if let Some(conf) = console_conf() {
            printf(format_args!(
                ": console ({}, {} emulation)",
                cstr(&conf.scrdata.name),
                cstr(conf.wsemul.name())
            ));
        }

        if let Some(kme) = wskbd_set_console_display::<G>(dev, mux) {
            printf(format_args!(", using {}", kme.evsrc().xname()));
        }

        let _ = sc.with_slot(|d| d.focus = Some(0));
        start = 1;
    }
    printf(format_args!("\n"));

    // If this mux did not have a display device yet, volunteer for the job.
    if mux.displaydv().is_none() {
        let _ = wsmux_set_display(mux, Some(dev));
    }

    // Set up a number of virtual screens if wanted. The WSDISPLAYIO_ADDSCREEN ioctl is more
    // flexible, so this code is for special cases like installation kernels, as well as
    // sane multihead defaults.
    if defaultscreens == 0 {
        defaultscreens = DEFAULTSCREENS.load(Ordering::Relaxed);
    }
    let mut i = start;
    while i < defaultscreens as i32 {
        if wsdisplay_addscreen(sc, i, None, None).is_err() {
            break;
        }
        i += 1;
    }

    if i > start {
        wsdisplay_addscreen_print(sc, start, i - start);
    }

    sc.burnoutintvl
        .store(WSDISPLAY_DEFBURNOUT_MSEC, Ordering::Relaxed);
    sc.burninintvl
        .store(WSDISPLAY_DEFBURNIN_MSEC, Ordering::Relaxed);
    sc.burnflags.store(
        WSDISPLAY_BURN_OUTPUT | WSDISPLAY_BURN_KBD | WSDISPLAY_BURN_MOUSE,
        Ordering::Relaxed,
    );
    sc.burner.set_shared(
        wsdisplay_burner_to::<G>,
        dev.softc().clone(),
        KCLOCK_NONE,
        0,
    );
    sc.burnout
        .store(sc.burnoutintvl.load(Ordering::Relaxed), Ordering::Relaxed);
    wsdisplay_burn(sc, sc.burnflags.load(Ordering::Relaxed));

    if ap.console
        && cn_is(&WSDISPLAYCN)
        && let Some(cn) = cn_tab()
    {
        // locate the major number
        let maj = wsdisplay_major::<G>();
        cn.cn_dev.set(makedev(maj, wsdisplayminor(dev.unit(), 0)));
    }
}

/// `wsdisplay_cnattach`: the console is the screen of type `type_` drawn through `ops`, the
/// cursor at (`crow`, `ccol`), default attribute `defattr`; the default emulation (`dumb`
/// for a display that lacks the cursor, copy or erase operations) set up for it, and
/// `wsdisplay_cons` made the console the first time. Allocates nothing: it runs before the
/// allocator. A later call replaces the configuration (a display that takes the console
/// over), up to [`NCONSCONF`] times.
pub fn wsdisplay_cnattach<G: ProcGlue>(
    type_: &'static WsscreenDescr,
    ops: &'static dyn WsEmulOps,
    ccol: i32,
    crow: i32,
    defattr: u32,
) {
    kassert!(type_.nrows > 0);
    kassert!(type_.ncols > 0);
    kassert!(crow < type_.nrows);
    kassert!(ccol < type_.ncols);

    // If the emulops structure is crippled, force a dumb emulation.
    #[cfg(feature = "wsemul_dumb")]
    let wsemul = if ops.crippled() {
        wsemul_pick(Some(b"dumb"))
    } else {
        wsemul_pick(Some(b""))
    };
    #[cfg(not(feature = "wsemul_dumb"))]
    let wsemul = wsemul_pick(Some(b""));
    let Some(wsemul) = wsemul else {
        kpanic(format_args!("wsdisplay_cnattach: no emulation"));
    };

    let WsEmulCookie::Console(state) = wsemul.cnattach(type_, ops, ccol, crow, defattr) else {
        kpanic(format_args!(
            "wsdisplay_cnattach: a console emulation allocated"
        ));
    };

    // The emulation's console state was set up again above for this call, as the C's
    // `cnattach` does on every call. A fifth call has no slot left: it keeps the fourth
    // configuration (its operations and screen type). An emulation has one console state,
    // so when the fourth used the same emulation its state is the one just set up for this
    // call's screen, as the C's one `wsdisplay_console_conf` is (the module's deviations).
    let next = CONSOLE_CONF_CUR.load(Ordering::Relaxed);
    let conf = ConsoleConf {
        ops,
        scrdata: type_,
        wsemul,
        state,
    };
    match CONSOLE_CONF.get(next) {
        Some(slot) if slot.set(conf).is_ok() => {
            CONSOLE_CONF_CUR.store(next + 1, Ordering::Release);
        }
        _ => printf(format_args!(
            "wsdisplay_cnattach: console configuration kept, no slot left\n"
        )),
    }

    if !CONSOLE_INITTED.load(Ordering::Relaxed) {
        let id = cn_register(&WSDISPLAYCN, &WsdisplayCons::<G>::THIS, CN_LOWPRI);
        cn_select(id);
    }

    CONSOLE_INITTED.store(true, Ordering::Release);

    db_resize(ddb(), type_.ncols, type_.nrows);
}

impl<G: ProcGlue> Driver for WsdisplayDriver<G> {
    const NAME: &'static [u8] = b"wsdisplay";
    const CLASS: Devclass = DV_TTY;
    type Bus = WsEmulDisplayDev;
    type Softc = WsdisplaySoftc<G>;

    fn units() -> &'static UnitTable {
        &WSDISPLAY_UNITS
    }
    fn softc(id: &Ident<'_>) -> WsdisplaySoftc<G> {
        let Some(burner) = MBox::new(M_DEVBUF, M_NOWAIT, Timeout::unset()) else {
            kpanic(format_args!(
                "config_make_softc: allocation for device softc failed"
            ));
        };
        WsdisplaySoftc::<G>::new(*id.xname, id.unit, burner)
    }
    fn probe(_parent: Option<&DevRef>, m: &Match, ap: &WsDisplayArgs) -> i32 {
        wsdisplay_match(m.row(), ap)
    }
    fn attach(parent: Option<&DevRef>, dev: &DevRef, _sc: &WsdisplaySoftc<G>, ap: &WsDisplayArgs) {
        wsdisplay_attach::<G>(parent, dev, ap);
    }
    fn detach(dev: &DevRef, _sc: &WsdisplaySoftc<G>, flags: i32) -> Result<(), Errno> {
        wsdisplay_detach::<G>(dev, flags)
    }
    fn activate(_dev: &DevRef, _sc: &WsdisplaySoftc<G>, act: i32) -> Option<Result<(), Errno>> {
        Some(wsdisplay_activate::<G>(act))
    }
}

/// The display and screen of a device number (`WSDISPLAYUNIT(dev)`,
/// `WSDISPLAYSCREEN(dev)`): `ENXIO` for a display not attached (the C reads `cd_devs[unit]`
/// unchecked in close, read, write, ioctl, mmap and kqfilter: the deviations) or a screen
/// not there (past the table too, which the C indexes unchecked).
fn dev_screen<G: ProcGlue>(dev: Dev) -> Result<ScreenOf<G>, Errno> {
    let sc = wsdisplay_sc::<G>(wsdisplayunit(dev)).ok_or(Errno::ENXIO)?;
    let scr = sc.scr(wsdisplayscreen(dev)).ok_or(Errno::ENXIO)?;
    Ok((sc, scr))
}

/// `wsdisplayopen`: open a screen's tty; the first open gives it the default termios and
/// the screen's size.
pub fn wsdisplayopen<G: ProcGlue>(
    dev: Dev,
    _flag: i32,
    _mode: i32,
    p: &Thread<G>,
) -> Result<(), Errno> {
    // make sure it was attached
    let sc = wsdisplay_sc::<G>(wsdisplayunit(dev)).ok_or(Errno::ENXIO)?;

    if iswsdisplayctl(dev) {
        return Ok(());
    }

    if wsdisplayscreen(dev) >= WSDISPLAY_MAXSCREEN {
        return Err(Errno::ENXIO);
    }
    let scr = sc.scr(wsdisplayscreen(dev)).ok_or(Errno::ENXIO)?;

    let tp = &scr.tty;
    // tp->t_oproc = wsdisplaystart; tp->t_param = wsdisplayparam
    tp.set_driver(&WsdisplayTty::<G>::THIS);
    tp.t_dev.set(dev);
    let newopen = !tp.t_state_isset(TS_ISOPEN);
    if newopen {
        ttychars(tp);
        tp.set_t_iflag(TTYDEF_IFLAG);
        tp.set_t_oflag(TTYDEF_OFLAG);
        tp.set_t_cflag(TTYDEF_CFLAG);
        tp.set_t_lflag(TTYDEF_LFLAG);
        tp.set_t_ispeed(TTYDEF_SPEED as i32);
        tp.set_t_ospeed(TTYDEF_SPEED as i32);
        let _ = WsdisplayTty::<G>::THIS.param(tp, &tp.termios());
        ttsetwater(tp);
    } else if tp.t_state_isset(TS_XCLUDE) && suser(p).is_err() {
        return Err(Errno::EBUSY);
    }
    tp.t_state_set(TS_CARR_ON);

    linesw(tp).open(dev, tp, p)?;

    if newopen {
        // set window sizes as appropriate, and reset the emulation
        let d = scr.dconf();
        let mut ws = tp.winsize();
        ws.ws_row = d.scrdata.nrows as u16;
        ws.ws_col = d.scrdata.ncols as u16;
        tp.set_winsize(ws);
    }

    scr.flags_set(SCR_OPEN);
    Ok(())
}

/// `wsdisplayclose`: close a screen's tty: the hold let go, the USL process released, the
/// emulation reset (and the screen cleared with `wsdisplay_clearonclose`), the keyboard back
/// to translated, the selection removed.
pub fn wsdisplayclose<G: ProcGlue>(
    dev: Dev,
    flag: i32,
    _mode: i32,
    p: Option<&Thread<G>>,
) -> Result<(), Errno> {
    if iswsdisplayctl(dev) {
        return match wsdisplay_sc::<G>(wsdisplayunit(dev)) {
            Some(_) => Ok(()),
            None => Err(Errno::ENXIO),
        };
    }
    let (sc, scr) = dev_screen::<G>(dev)?;

    if scr.hold_screen.load(Ordering::Relaxed) {
        // XXX RESET KEYBOARD LEDS, etc.
        let _s = splraise(IPL_TTY); // avoid conflict with keyboard
        wsdisplay_kbdholdscr(&scr, false);
    }
    let tp = &scr.tty;
    let _ = linesw(tp).close(tp, flag, p);
    let _ = ttyclose(tp);

    #[cfg(feature = "wsdisplay_compat_usl")]
    if let Some(sd) = scr.sync() {
        usl_sync_done(&sd);
    }

    scr.flags_clr(SCR_GRAPHICS);
    scr.reset(WsemulResetops::WSEMUL_RESET);
    if CLEARONCLOSE.load(Ordering::Relaxed) {
        scr.reset(WsemulResetops::WSEMUL_CLEARSCREEN);
    }

    #[cfg(feature = "wsdisplay_compat_rawkbd")]
    if scr.rawkbd.load(Ordering::Relaxed) {
        let mut kbmode = WSKBD_TRANSLATED.to_ne_bytes();
        let _ = wsdisplay_internal_ioctl(&sc, &scr, WSKBDIO_SETMODE, &mut kbmode, FWRITE, p);
    }

    scr.flags_clr(SCR_OPEN);

    // remove the selection at logout
    let buf = sc.copybuffer.lock().clone();
    if let Some(buf) = buf {
        for b in buf.iter() {
            b.store(0, Ordering::Relaxed);
        }
    }
    sc.clr_flag(SC_PASTE_AVAIL);

    Ok(())
}

/// `wsdisplayread`.
pub fn wsdisplayread<G: ProcGlue>(dev: Dev, uio: &mut dyn UioMove, flag: i32) -> Result<(), Errno> {
    if iswsdisplayctl(dev) {
        return Ok(());
    }
    let (_sc, scr) = dev_screen::<G>(dev)?;

    let tp = &scr.tty;
    linesw(tp).read(tp, uio, flag)
}

/// `wsdisplaywrite`.
pub fn wsdisplaywrite<G: ProcGlue>(
    dev: Dev,
    uio: &mut dyn UioMove,
    flag: i32,
) -> Result<(), Errno> {
    if iswsdisplayctl(dev) {
        return Ok(());
    }
    let (_sc, scr) = dev_screen::<G>(dev)?;

    let tp = &scr.tty;
    linesw(tp).write(tp, uio, flag)
}

/// `wsdisplaytty`: the tty of a screen, a handle on it.
pub fn wsdisplaytty<G: ProcGlue>(dev: Dev) -> Option<TtyRef<G>> {
    if iswsdisplayctl(dev) {
        kpanic(format_args!("wsdisplaytty() on ctl device"));
    }
    let (_sc, scr) = dev_screen::<G>(dev).ok()?;
    Some(scr.tty.clone())
}

/// `wsdisplayioctl`: the USL ioctls of the display, the control device's, then the
/// screen's: its line discipline's, its tty's, the USL ones of a screen, wsdisplay's own and
/// the display driver's (`ENOTTY` when none takes it).
pub fn wsdisplayioctl<G: ProcGlue>(
    dev: Dev,
    cmd: u64,
    data: &mut [u8],
    flag: i32,
    p: &Thread<G>,
) -> Result<(), Errno> {
    let unit = wsdisplayunit(dev);
    let sc = wsdisplay_sc::<G>(unit).ok_or(Errno::ENXIO)?;

    #[cfg(feature = "wsdisplay_compat_usl")]
    if wsdisplay_usl_ioctl1(&sc, cmd, data, flag)? {
        return Ok(());
    }

    let mut dev = dev;
    if iswsdisplayctl(dev) {
        match cmd {
            WSDISPLAYIO_GTYPE | WSDISPLAYIO_GETSCREENTYPE => {
                // pass to the first screen
                dev = makedev(major(dev), wsdisplayminor(unit, 0));
            }
            _ => return wsdisplay_cfg_ioctl(&sc, cmd, data, flag, Some(p)),
        }
    }

    if wsdisplayscreen(dev) >= WSDISPLAY_MAXSCREEN {
        return Err(Errno::ENODEV);
    }

    let scr = sc.scr(wsdisplayscreen(dev)).ok_or(Errno::ENXIO)?;

    let tp = &scr.tty;
    // do the line discipline ioctls first
    if linesw(tp).ioctl(tp, cmd, data, flag, p)? {
        return Ok(());
    }
    // then the tty ioctls
    if ttioctl(tp, cmd, data, flag, p)? {
        return Ok(());
    }

    #[cfg(feature = "wsdisplay_compat_usl")]
    if wsdisplay_usl_ioctl2(&sc, &scr, cmd, data, flag, p)? {
        return Ok(());
    }

    if wsdisplay_internal_ioctl(&sc, &scr, cmd, data, flag, Some(p))? {
        Ok(())
    } else {
        Err(Errno::ENOTTY)
    }
}

/// `wsdisplay_param`: a `WSDISPLAYIO_GETPARAM` or `SETPARAM` of the display behind `dev`
/// (`ERESTART`, the C's -1, when its driver does not take it).
pub fn wsdisplay_param<G: ProcGlue>(
    dev: &DevRef,
    cmd: u64,
    dp: &mut WsdisplayParam,
) -> Result<(), Errno> {
    let sc = wsdisplay_softc::<G>(dev).ok_or(Errno::ENXIO)?;
    wsdisplay_param_sc(sc, cmd, dp)
}

/// [`wsdisplay_param`] of a display.
fn wsdisplay_param_sc<G: ProcGlue>(
    sc: &WsdisplaySoftc<G>,
    cmd: u64,
    dp: &mut WsdisplayParam,
) -> Result<(), Errno> {
    let mut buf = [0u8; size_of::<WsdisplayParam>()];
    ioctl_ret(&mut buf, dp)?;
    let r = wsdisplay_driver_ioctl(sc, cmd, &mut buf, 0);
    *dp = ioctl_arg(&buf)?;
    if r? { Ok(()) } else { Err(Errno::ERESTART) }
}

/// `wsdisplay_internal_ioctl`: wsdisplay's own ioctls of screen `scr` (after the keyboards'
/// display ioctls through the input mux), then the display driver's. `Ok(false)`: the C's
/// -1, no one took it.
pub fn wsdisplay_internal_ioctl<G: ProcGlue>(
    sc: &WsdisplaySoftc<G>,
    scr: &MArc<WsScreen<G>>,
    cmd: u64,
    data: &mut [u8],
    flag: i32,
    p: Option<&Thread<G>>,
) -> Result<bool, Errno> {
    #[cfg(feature = "wsdisplay_compat_rawkbd")]
    match cmd {
        WSKBDIO_SETMODE => {
            if flag & FWRITE == 0 {
                return Err(Errno::EACCES);
            }
            scr.rawkbd
                .store(ioctl_arg::<i32>(data)? == WSKBD_RAW, Ordering::Relaxed);
            return wsdisplay_update_rawkbd(sc, Some(scr));
        }
        WSKBDIO_GETMODE => {
            let mode = if scr.rawkbd.load(Ordering::Relaxed) {
                WSKBD_RAW
            } else {
                WSKBD_TRANSLATED
            };
            ioctl_ret(data, &mode)?;
            return Ok(true);
        }
        _ => {}
    }
    if let Some(inp) = sc.input()
        && wsmux_do_displayioctl(inp, cmd, data, flag, p)?
    {
        return Ok(true);
    }

    match cmd {
        WSDISPLAYIO_SMODE
        | WSDISPLAYIO_USEFONT
        | WSDISPLAYIO_SVIDEO
        | WSDISPLAYIO_SBURNER
        | WSDISPLAYIO_SETSCREEN
            if flag & FWRITE == 0 =>
        {
            return Err(Errno::EACCES);
        }
        _ => {}
    }

    match cmd {
        WSDISPLAYIO_GMODE => {
            let mode = if scr.graphics() {
                if scr.flags() & SCR_DUMBFB != 0 {
                    WSDISPLAYIO_MODE_DUMBFB
                } else {
                    WSDISPLAYIO_MODE_MAPPED
                }
            } else {
                WSDISPLAYIO_MODE_EMUL
            };
            ioctl_ret(data, &mode)?;
            return Ok(true);
        }

        WSDISPLAYIO_SMODE => {
            let d = ioctl_arg::<u32>(data)?;
            if d != WSDISPLAYIO_MODE_EMUL
                && d != WSDISPLAYIO_MODE_MAPPED
                && d != WSDISPLAYIO_MODE_DUMBFB
            {
                return Err(Errno::EINVAL);
            }

            scr.flags_clr(SCR_GRAPHICS);
            if d == WSDISPLAYIO_MODE_MAPPED || d == WSDISPLAYIO_MODE_DUMBFB {
                scr.flags_set(
                    SCR_GRAPHICS
                        | if d == WSDISPLAYIO_MODE_DUMBFB {
                            SCR_DUMBFB
                        } else {
                            0
                        },
                );

                // clear cursor
                scr.reset(WsemulResetops::WSEMUL_CLEARCURSOR);
            }

            wsdisplay_burner_setup(sc, scr);

            let _ = sc.ops().ioctl(cmd, data, flag);

            return Ok(true);
        }

        WSDISPLAYIO_USEFONT => {
            if !sc.ops().has_load_font() {
                return Err(Errno::EINVAL);
            }
            let mut d = ioctl_arg::<WsdisplayFont>(data)?;
            d.data = 0;
            let r = sc.ops().load_font(Some(scr.dconf().ops), &mut d, None);
            ioctl_ret(data, &d)?;
            r?;
            scr.reset(WsemulResetops::WSEMUL_SYNCFONT);
            return Ok(true);
        }

        WSDISPLAYIO_GVIDEO => {
            let on = u32::from(!sc.burnman.load(Ordering::Relaxed));
            ioctl_ret(data, &on)?;
        }

        WSDISPLAYIO_SVIDEO => {
            let v = ioctl_arg::<u32>(data)?;
            if v != WSDISPLAYIO_VIDEO_OFF && v != WSDISPLAYIO_VIDEO_ON {
                return Err(Errno::EINVAL);
            }
            if !sc.ops().has_burn_screen() {
                return Err(Errno::EOPNOTSUPP);
            }
            sc.ops().burn_screen(
                v == WSDISPLAYIO_VIDEO_ON,
                sc.burnflags.load(Ordering::Relaxed),
            );
            sc.burnman
                .store(v == WSDISPLAYIO_VIDEO_OFF, Ordering::Relaxed);
        }

        WSDISPLAYIO_GBURNER => {
            let d = WsdisplayBurner {
                on: sc.burninintvl.load(Ordering::Relaxed) as u32,
                off: sc.burnoutintvl.load(Ordering::Relaxed) as u32,
                flags: sc.burnflags.load(Ordering::Relaxed),
            };
            ioctl_ret(data, &d)?;
            return Ok(true);
        }

        WSDISPLAYIO_SBURNER => {
            let d = ioctl_arg::<WsdisplayBurner>(data)?;
            if d.flags
                & !(WSDISPLAY_BURN_VBLANK
                    | WSDISPLAY_BURN_KBD
                    | WSDISPLAY_BURN_MOUSE
                    | WSDISPLAY_BURN_OUTPUT)
                != 0
            {
                return Err(Errno::EINVAL);
            }

            sc.burnflags.store(d.flags, Ordering::Relaxed);
            // disable timeout if necessary
            if (d.off == 0
                || d.flags & (WSDISPLAY_BURN_OUTPUT | WSDISPLAY_BURN_KBD | WSDISPLAY_BURN_MOUSE)
                    == 0)
                && sc.burnout.load(Ordering::Relaxed) != 0
            {
                let _ = sc.burner.del();
            }

            let active = sc.focus().unwrap_or_else(|| scr.clone());

            if d.on != 0 {
                sc.burninintvl.store(d.on as i32, Ordering::Relaxed);
                if sc.burnman.load(Ordering::Relaxed) {
                    sc.burnout
                        .store(sc.burninintvl.load(Ordering::Relaxed), Ordering::Relaxed);
                    // reinit timeout if changed
                    if !active.graphics() {
                        wsdisplay_burn(sc, sc.burnflags.load(Ordering::Relaxed));
                    }
                }
            }
            sc.burnoutintvl.store(d.off as i32, Ordering::Relaxed);
            if !sc.burnman.load(Ordering::Relaxed) {
                sc.burnout
                    .store(sc.burnoutintvl.load(Ordering::Relaxed), Ordering::Relaxed);
                // reinit timeout if changed
                if !active.graphics() {
                    wsdisplay_burn(sc, sc.burnflags.load(Ordering::Relaxed));
                }
            }
            return Ok(true);
        }

        WSDISPLAYIO_GETSCREEN => {
            let mut sd = ioctl_arg::<WsdisplayAddscreendata>(data)?;
            let r = wsdisplay_getscreen(sc, &mut sd);
            ioctl_ret(data, &sd)?;
            r?;
            return Ok(true);
        }

        WSDISPLAYIO_SETSCREEN => {
            wsdisplay_switch(sc, ioctl_arg::<i32>(data)?, true)?;
            return Ok(true);
        }

        WSDISPLAYIO_GETSCREENTYPE => {
            let mut d = ioctl_arg::<WsdisplayScreentype>(data)?;
            let scrdata = sc.scrdata();
            let Some(t) = usize::try_from(d.idx).ok().and_then(|i| scrdata.get(i)) else {
                return Err(Errno::EINVAL);
            };

            d.nidx = scrdata.len() as i32;
            strlcpy_into(&mut d.name, &t.name);
            d.ncols = t.ncols;
            d.nrows = t.nrows;
            d.fontwidth = t.fontwidth;
            d.fontheight = t.fontheight;
            ioctl_ret(data, &d)?;
            return Ok(true);
        }

        WSDISPLAYIO_GETEMULTYPE => {
            let mut d = ioctl_arg::<WsdisplayEmultype>(data)?;
            let Some(name) = wsemul_getname(d.idx) else {
                return Err(Errno::EINVAL);
            };
            strlcpy_into(&mut d.name[..WSEMUL_NAME_SIZE], name);
            ioctl_ret(data, &d)?;
            return Ok(true);
        }

        _ => {}
    }

    // check ioctls for display
    wsdisplay_driver_ioctl(sc, cmd, data, flag)
}

/// `wsdisplay_driver_ioctl`: the display driver's ioctls; a parameter whose range is empty
/// is not reported to userland (`ENOTTY`).
fn wsdisplay_driver_ioctl<G: ProcGlue>(
    sc: &WsdisplaySoftc<G>,
    cmd: u64,
    data: &mut [u8],
    flag: i32,
) -> Result<bool, Errno> {
    let r = sc.ops().ioctl(cmd, data, flag);
    // Do not report parameters with empty ranges to userland.
    if r == Ok(true) && cmd == WSDISPLAYIO_GETPARAM {
        let dp = ioctl_arg::<WsdisplayParam>(data)?;
        match dp.param {
            WSDISPLAYIO_PARAM_BACKLIGHT
            | WSDISPLAYIO_PARAM_BRIGHTNESS
            | WSDISPLAYIO_PARAM_CONTRAST
                if dp.min == dp.max =>
            {
                return Err(Errno::ENOTTY);
            }
            _ => {}
        }
    }

    r
}

/// `wsdisplay_cfg_ioctl`: the control device's ioctls (`/dev/ttyCcfg`): the screens, the
/// fonts, `wsmoused(8)` and the input mux.
fn wsdisplay_cfg_ioctl<G: ProcGlue>(
    sc: &WsdisplaySoftc<G>,
    cmd: u64,
    data: &mut [u8],
    flag: i32,
    p: Option<&Thread<G>>,
) -> Result<(), Errno> {
    match cmd {
        WSDISPLAYIO_WSMOUSED => wsmoused(sc, data, flag, p),

        WSDISPLAYIO_ADDSCREEN => {
            let d = ioctl_arg::<WsdisplayAddscreendata>(data)?;
            wsdisplay_addscreen(sc, d.idx, Some(&d.screentype), Some(&d.emul))?;
            wsdisplay_addscreen_print(sc, d.idx, 0);
            Ok(())
        }

        WSDISPLAYIO_DELSCREEN => {
            let d = ioctl_arg::<WsdisplayDelscreendata>(data)?;
            wsdisplay_delscreen(sc, d.idx, d.flags)
        }

        WSDISPLAYIO_GETSCREEN => {
            let mut sd = ioctl_arg::<WsdisplayAddscreendata>(data)?;
            let r = wsdisplay_getscreen(sc, &mut sd);
            ioctl_ret(data, &sd)?;
            r
        }

        WSDISPLAYIO_SETSCREEN => wsdisplay_switch(sc, ioctl_arg::<i32>(data)?, true),

        WSDISPLAYIO_LDFONT => {
            let mut d = ioctl_arg::<WsdisplayFont>(data)?;
            if !sc.ops().has_load_font() {
                return Err(Errno::EINVAL);
            }
            if d.fontheight > 64 || d.stride > 8 {
                // 64x64 pixels
                return Err(Errno::EINVAL);
            }
            if d.numchars > 65536 {
                // unicode plane
                return Err(Errno::EINVAL);
            }
            // A negative count, or a range past `INT_MAX`, is refused: the C adds them in
            // `int`, and a wrapped sum passes its test below (the module's deviations).
            let end = i64::from(d.firstchar) + i64::from(d.numchars);
            if d.numchars < 0 || end > i64::from(i32::MAX) {
                return Err(Errno::EINVAL);
            }
            // Some mapchar emulops, such as rasops_mapchar, require the availability of
            // the question mark character to use for missing glyphs, so make sure it
            // exists.
            let q = i32::from(b'?');
            if d.firstchar > q || end <= i64::from(q) {
                return Err(Errno::EINVAL);
            }
            // The C's product in `u_int`: with each factor bounded above (64, 8 and 65536)
            // it is at most 2^25, which no `u_int` wraps.
            let numchars = u32::try_from(d.numchars).map_err(|_| Errno::EINVAL)?;
            let fontsz = d.fontheight * d.stride * numchars;
            if fontsz > WSDISPLAY_MAXFONTSZ {
                return Err(Errno::EINVAL);
            }

            let Some(mut buf) = MArray::new(M_DEVBUF, M_WAITOK, fontsz as usize, |_| 0u8) else {
                return Err(Errno::ENOMEM);
            };
            UserPtr::<u8>::new(d.data).copyin_slice(&mut buf)?;
            let r = sc.ops().load_font(None, &mut d, Some(buf));
            ioctl_ret(data, &d)?;
            r
        }

        WSDISPLAYIO_LSFONT => {
            if !sc.ops().has_list_font() {
                return Err(Errno::EINVAL);
            }
            let mut d = ioctl_arg::<WsdisplayFont>(data)?;
            let r = sc.ops().list_font(&mut d);
            ioctl_ret(data, &d)?;
            r
        }

        // WSDISPLAYIO_DELFONT: EINVAL, the default's answer.
        WSMUXIO_ADD_DEVICE | WSMUXIO_INJECTEVENT | WSMUXIO_REMOVE_DEVICE | WSMUXIO_LIST_DEVICES => {
            if cmd == WSMUXIO_ADD_DEVICE {
                let mut d = ioctl_arg::<WsmuxDevice>(data)?;
                if d.idx == -1 && d.type_ == WSMUX_KBD {
                    d.idx = wskbd_pickfree::<G>();
                    ioctl_ret(data, &d)?;
                }
            }
            let inp = sc.input().ok_or(Errno::ENXIO)?;
            wsmux_do_ioctl(inp, cmd, data, flag, p)
        }

        _ => Err(Errno::EINVAL),
    }
}

/// `wsdisplaymmap`: a graphics screen's mapping, the display driver's.
pub fn wsdisplaymmap<G: ProcGlue>(dev: Dev, offset: i64, prot: i32) -> Option<u64> {
    if iswsdisplayctl(dev) {
        return None;
    }

    let (sc, scr) = dev_screen::<G>(dev).ok()?;

    if !scr.graphics() {
        return None;
    }

    // pass mmap to display
    sc.ops().mmap(offset, prot)
}

/// `wsdisplaykqfilter`: a screen's tty's.
pub fn wsdisplaykqfilter<G: ProcGlue>(dev: Dev, kn: &Knote<G>) -> Result<(), Errno> {
    if iswsdisplayctl(dev) {
        return Err(Errno::ENXIO);
    }

    let (_sc, scr) = dev_screen::<G>(dev)?;

    ttkqfilter(&scr.tty, kn)
}

/// The bytes `wsdisplaystart` copies out of the output queue at a time (its stack buffer).
const OUTQ_CHUNK: usize = 512;

/// Copies the contiguous bytes at the head of a tty's output queue `q` (`ndqb(q, 0)` of
/// them at `q->c_cf`, at most `buf.len()`) into `buf`: how many. They are output with the
/// queue's lock let go (the emulation may answer back into the tty's input, whose echo takes
/// the output queue); while `TS_BUSY` is set only this driver takes them off the queue, and
/// writers append past them.
fn outq_chunk(q: &Clist, buf: &mut [u8]) -> usize {
    q.peek_with(buf.len(), |d| {
        buf[..d.len()].copy_from_slice(d);
        d.len()
    })
}

/// One of `wsdisplaystart`'s two outputs: the contiguous run at the head of the output
/// queue `q` (`n = ndqb(q, 0)` bytes at `c_cf`) through `output` (the emulation's, which
/// says how many it took), each piece taken off by `ndflush(q, done)`. The run is copied out
/// in pieces of `buf`'s size ([`outq_chunk`]), so the whole run still goes out as the C's
/// one call does; whether every byte of it went out (the C's `done == n`).
fn outq_run(q: &Clist, buf: &mut [u8], output: &mut impl FnMut(&[u8]) -> u32) -> bool {
    let mut left = q.peek_with(usize::MAX, <[u8]>::len);
    while left > 0 {
        let piece = left.min(buf.len());
        let len = outq_chunk(q, &mut buf[..piece]);
        if len == 0 {
            break;
        }
        let done = output(&buf[..len]);
        q.ndflush(done as i32);
        if done as usize != len {
            return false;
        }
        left -= len;
    }
    true
}

impl<G: ProcGlue> TtyDriver<G> for WsdisplayTty<G> {
    /// `wsdisplaystart`: drain a screen's output queue into its emulation.
    fn start(&self, tp: &Tty<G>) {
        let s = splraise(IPL_TTY);
        if tp.t_state_isset(TS_TIMEOUT | TS_BUSY | TS_TTSTOP) {
            return;
        }
        if tp.t_outq.c_cc.get() == 0 {
            // low:
            ttwakeupwr(tp);
            return;
        }

        let t_dev = tp.t_dev.get();
        let Some((sc, Some(scr), focus)) =
            wsdisplay_sc_scr::<G>(wsdisplayunit(t_dev), wsdisplayscreen(t_dev))
        else {
            return;
        };
        if scr.hold_screen.load(Ordering::Relaxed) {
            tp.t_state_set(TS_TIMEOUT);
            return;
        }
        tp.t_state_set(TS_BUSY);
        drop(s);

        // Drain output from ring buffer. The output will normally be in one contiguous
        // chunk, but when the ring wraps, it will be in two pieces.. one at the end of the
        // ring, the other at the start. For performance, rather than loop here, we output
        // one chunk, see if there's another one, and if so, output it too.

        let graphics = scr.graphics();
        if !graphics {
            wsdisplay_burn(&sc, WSDISPLAY_BURN_OUTPUT);
            if focus {
                mouse_remove(&sc, &scr);
            }
        }
        let mut chunk = [0u8; OUTQ_CHUNK];
        let mut output = |buf: &[u8]| {
            if graphics {
                buf.len() as u32
            } else {
                scr.output(buf, false)
            }
        };
        if outq_run(&tp.t_outq, &mut chunk, &mut output) {
            let _ = outq_run(&tp.t_outq, &mut chunk, &mut output);
        }

        let _s = splraise(IPL_TTY);
        tp.t_state_clr(TS_BUSY);
        // Come back if there's more to do
        if tp.t_outq.c_cc.get() != 0 {
            tp.t_state_set(TS_TIMEOUT);
            let h = hz();
            tp.restart_in(if h > 128 { h / 128 } else { 1 });
        }
        ttwakeupwr(tp);
    }

    /// `wsdisplayparam`: set line parameters.
    fn param(&self, tp: &Tty<G>, t: &Termios) -> Result<(), Errno> {
        tp.set_t_ispeed(t.c_ispeed);
        tp.set_t_ospeed(t.c_ospeed);
        tp.set_t_cflag(t.c_cflag);
        Ok(())
    }
}

/// `wsdisplaystop`: a busy output is flushed unless stopped.
pub fn wsdisplaystop<G: ProcGlue>(tp: &Tty<G>, _flag: i32) -> Result<(), Errno> {
    let _s = splraise(IPL_TTY);
    if tp.t_state_isset(TS_BUSY) && !tp.t_state_isset(TS_TTSTOP) {
        tp.t_state_set(TS_FLUSH);
    }

    Ok(())
}

impl<G: ProcGlue> WsEmulHost for WsScreen<G> {
    /// `wsdisplay_emulbell`: the bell, rung from the display's task queue.
    fn bell(&self) {
        if self.graphics() {
            // can this happen?
            return;
        }

        task_add(&self.taskq, self.emulbell_task.as_pin());
    }

    /// `wsdisplay_emulinput`: the emulation's answer, into the screen's tty as if typed.
    fn input(&self, data: &[u8]) {
        if self.graphics() {
            // XXX can't happen
            return;
        }

        let tp = &self.tty;
        for &c in data {
            let _ = linesw(tp).rint(i32::from(c), tp);
        }
    }
}

/// `wsdisplay_emulbell_task`: the bell through the keyboards (`WSKBDIO_BELL`).
fn wsdisplay_emulbell_task<G: ProcGlue>(arg: &AnyArc) {
    let Some(scr) = arg.clone().downcast_arc::<WsScreen<G>>() else {
        return;
    };
    let Some(sc) = wsdisplay_sc::<G>(scr.unit) else {
        return;
    };

    let _ = wsdisplay_internal_ioctl(&sc, &scr, WSKBDIO_BELL, &mut [], FWRITE, None);
}

/// `wsdisplay_kbdinput`: calls from the keyboard interface: the keysyms `ks` of keyboard
/// layout `layout` into the focused screen's tty, as the emulation translates them.
pub fn wsdisplay_kbdinput<G: ProcGlue>(dev: &DevRef, layout: KbdT, ks: &[KeysymT]) {
    let Some(sc) = wsdisplay_softc::<G>(dev) else {
        return;
    };
    let Some(scr) = sc.focus() else {
        return;
    };

    let tp = &scr.tty;
    let d = scr.dconf();
    let mut buf = [0u8; crate::dev::wscons::wsemul::WSEMUL_TRANSLATE_SIZE];
    for &k in ks {
        for &c in d.state.translate(layout, k, &mut buf) {
            let _ = linesw(tp).rint(i32::from(c), tp);
        }
    }
}

/// `wsdisplay_rawkbdinput`: raw keyboard bytes into the focused screen's tty.
#[cfg(feature = "wsdisplay_compat_rawkbd")]
pub fn wsdisplay_rawkbdinput<G: ProcGlue>(dev: &DevRef, buf: &[u8]) {
    let Some(sc) = wsdisplay_softc::<G>(dev) else {
        return;
    };
    let Some(scr) = sc.focus() else {
        return;
    };

    let tp = &scr.tty;
    for &c in buf {
        let _ = linesw(tp).rint(i32::from(c), tp);
    }
}

/// `wsdisplay_update_rawkbd`: the keyboards raw or translated as screen `scr` (`None`: the
/// C's NULL) wants, when it has the focus. `Ok(false)`: the C's -1, no keyboard took the
/// mode.
#[cfg(feature = "wsdisplay_compat_rawkbd")]
fn wsdisplay_update_rawkbd<G: ProcGlue>(
    sc: &WsdisplaySoftc<G>,
    scr: Option<&MArc<WsScreen<G>>>,
) -> Result<bool, Errno> {
    let raw = scr.is_some_and(|s| s.rawkbd.load(Ordering::Relaxed));

    let focus = sc.focus();
    let same = match (scr, focus.as_ref()) {
        (Some(a), Some(b)) => MArc::ptr_eq(a, b),
        (None, None) => true,
        _ => false,
    };
    if !same || sc.rawkbd.load(Ordering::Relaxed) == raw {
        return Ok(true);
    }

    let data = if raw { WSKBD_RAW } else { WSKBD_TRANSLATED };
    let inp = sc.input().ok_or(Errno::ENXIO)?;
    let mut buf = data.to_ne_bytes();
    let r = wsmux_do_displayioctl(inp, WSKBDIO_SETMODE, &mut buf, FWRITE, None);
    if r == Ok(true) {
        sc.rawkbd.store(raw, Ordering::Relaxed);
    }
    r
}

/// The next step `f` of display `sc`'s switch as the callback a display or the USL process
/// calls when it finishes its part later: none while the console display polls
/// (`sc_isconsole && wsdisplay_cons_pollmode`), where the step must not wait.
fn switch_cb<G: ProcGlue>(
    sc: &WsdisplaySoftc<G>,
    f: fn(i32, Result<(), Errno>, bool) -> Result<(), Errno>,
) -> Option<WsSwitchCb> {
    if sc.isconsole.load(Ordering::Relaxed) && CONS_POLLMODE.load(Ordering::Relaxed) {
        None
    } else {
        Some(WsSwitchCb { unit: sc.unit, f })
    }
}

/// `wsswitch_cb1`: [`wsdisplay_switch1`] of display `unit` as a callback.
#[cfg(feature = "wsdisplay_compat_usl")]
fn switch_cb1<G: ProcGlue>(unit: i32, error: Result<(), Errno>, waitok: bool) -> Result<(), Errno> {
    let sc = wsdisplay_sc::<G>(unit).ok_or(Errno::ENXIO)?;
    wsdisplay_switch1(&sc, error, waitok)
}

/// `wsswitch_cb2`: [`wsdisplay_switch2`] of display `unit` as a callback.
fn switch_cb2<G: ProcGlue>(unit: i32, error: Result<(), Errno>, waitok: bool) -> Result<(), Errno> {
    let sc = wsdisplay_sc::<G>(unit).ok_or(Errno::ENXIO)?;
    wsdisplay_switch2(&sc, error, waitok)
}

/// `wsswitch_cb3`: [`wsdisplay_switch3`] of display `unit` as a callback.
#[cfg(feature = "wsdisplay_compat_usl")]
fn switch_cb3<G: ProcGlue>(unit: i32, error: Result<(), Errno>, waitok: bool) -> Result<(), Errno> {
    let sc = wsdisplay_sc::<G>(unit).ok_or(Errno::ENXIO)?;
    wsdisplay_switch3(&sc, error, waitok)
}

/// The screen a switch step works on (`sc_screenwanted`'s): `panic(9)` for an index out of
/// range, as the C's; `None` (printed) for a screen gone meanwhile.
fn switch_screen<G: ProcGlue>(
    sc: &WsdisplaySoftc<G>,
    step: &str,
    no: i32,
) -> Option<MArc<WsScreen<G>>> {
    if !(0..WSDISPLAY_MAXSCREEN).contains(&no) {
        kpanic(format_args!("{step}: invalid screen {no}"));
    }
    let scr = sc.scr(no);
    if scr.is_none() {
        printf(format_args!("{step}: screen {no} disappeared\n"));
    }
    scr
}

/// `wsdisplay_switch3`: the last step of a screen switch: the new screen's USL process has
/// acknowledged, or there is none.
fn wsdisplay_switch3<G: ProcGlue>(
    sc: &WsdisplaySoftc<G>,
    error: Result<(), Errno>,
    #[cfg_attr(not(feature = "wsdisplay_compat_usl"), allow(unused_variables))] waitok: bool,
) -> Result<(), Errno> {
    #[cfg(feature = "wsdisplay_compat_usl")]
    let scr = {
        if !sc.flag(SC_SWITCHPENDING) {
            printf(format_args!("wsdisplay_switch3: not switching\n"));
            return Err(Errno::EINVAL);
        }

        let no = sc.screenwanted.load(Ordering::Relaxed);
        let scr = switch_screen(sc, "wsdisplay_switch3", no);
        let error = if scr.is_none() {
            Err(Errno::ENXIO)
        } else {
            error
        };

        match (scr, error) {
            (Some(scr), Ok(())) => scr,
            (_, error) => {
                // try to recover, avoid recursion

                if sc.oldscreen.load(Ordering::Relaxed) == WSDISPLAY_NULLSCREEN {
                    printf(format_args!("wsdisplay_switch3: giving up\n"));
                    let _ = sc.with_slot(|d| d.focus = None);
                    #[cfg(feature = "wsdisplay_compat_rawkbd")]
                    let _ = wsdisplay_update_rawkbd(sc, None);
                    sc.clr_flag(SC_SWITCHPENDING);
                    return error;
                }

                sc.screenwanted
                    .store(sc.oldscreen.load(Ordering::Relaxed), Ordering::Relaxed);
                sc.oldscreen.store(WSDISPLAY_NULLSCREEN, Ordering::Relaxed);
                return wsdisplay_switch1(sc, Ok(()), waitok);
            }
        }
    };
    // If we do not have syncops support, we come straight from wsdisplay_switch2 which has
    // already validated our arguments and did not sleep. (The screen is looked up again; a
    // NULL one, which the C would dereference, ends the switch with `ENXIO`.)
    #[cfg(not(feature = "wsdisplay_compat_usl"))]
    let Some(scr) = sc.scr(sc.screenwanted.load(Ordering::Relaxed)) else {
        sc.clr_flag(SC_SWITCHPENDING);
        return Err(Errno::ENXIO);
    };

    sc.clr_flag(SC_SWITCHPENDING);

    if error.is_ok() {
        wsdisplay_burner_setup(sc, &scr);
    }

    if error.is_ok() && scr.flags() & SCR_WAITACTIVE != 0 {
        wakeup_all::<G>(screen_chan(&scr));
    }
    error
}

/// `wsdisplay_switch2`: the new screen is shown: it takes the focus, and its USL process
/// is told.
fn wsdisplay_switch2<G: ProcGlue>(
    sc: &WsdisplaySoftc<G>,
    error: Result<(), Errno>,
    waitok: bool,
) -> Result<(), Errno> {
    if !sc.flag(SC_SWITCHPENDING) {
        printf(format_args!("wsdisplay_switch2: not switching\n"));
        return Err(Errno::EINVAL);
    }

    let no = sc.screenwanted.load(Ordering::Relaxed);
    let scr = switch_screen(sc, "wsdisplay_switch2", no);
    let error = if scr.is_none() {
        Err(Errno::ENXIO)
    } else {
        error
    };

    #[cfg_attr(
        not(any(feature = "wsdisplay_compat_usl", feature = "wsdisplay_compat_rawkbd")),
        allow(unused_variables)
    )]
    let scr = match (scr, error) {
        (Some(scr), Ok(())) => scr,
        (_, error) => {
            // try to recover, avoid recursion

            if sc.oldscreen.load(Ordering::Relaxed) == WSDISPLAY_NULLSCREEN {
                printf(format_args!("wsdisplay_switch2: giving up\n"));
                let _ = sc.with_slot(|d| d.focus = None);
                sc.clr_flag(SC_SWITCHPENDING);
                return error;
            }

            sc.screenwanted
                .store(sc.oldscreen.load(Ordering::Relaxed), Ordering::Relaxed);
            sc.oldscreen.store(WSDISPLAY_NULLSCREEN, Ordering::Relaxed);
            return wsdisplay_switch1(sc, Ok(()), waitok);
        }
    };

    let _ = sc.with_slot(|d| d.focus = Some(no as usize));

    #[cfg(feature = "wsdisplay_compat_rawkbd")]
    let _ = wsdisplay_update_rawkbd(sc, Some(&scr));
    // keyboard map???

    #[cfg(feature = "wsdisplay_compat_usl")]
    if let Some(sd) = scr.sync() {
        let r = usl_attachproc(&sd, waitok, switch_cb(sc, switch_cb3::<G>));
        if r == Err(Errno::EAGAIN) {
            // switch will be done asynchronously
            return Ok(());
        }
        return wsdisplay_switch3(sc, r, waitok);
    }

    wsdisplay_switch3(sc, Ok(()), waitok)
}

/// `wsdisplay_switch1`: the old screen is let go: the new one is shown (or, for the null
/// screen, the focus dropped).
fn wsdisplay_switch1<G: ProcGlue>(
    sc: &WsdisplaySoftc<G>,
    error: Result<(), Errno>,
    waitok: bool,
) -> Result<(), Errno> {
    if !sc.flag(SC_SWITCHPENDING) {
        printf(format_args!("wsdisplay_switch1: not switching\n"));
        return Err(Errno::EINVAL);
    }

    let no = sc.screenwanted.load(Ordering::Relaxed);
    if no == WSDISPLAY_NULLSCREEN {
        sc.clr_flag(SC_SWITCHPENDING);
        if error.is_ok() {
            let _ = sc.with_slot(|d| d.focus = None);
        }
        wakeup_all::<G>(display_chan(sc));
        return error;
    }
    let scr = switch_screen(sc, "wsdisplay_switch1", no);
    let error = if scr.is_none() {
        Err(Errno::ENXIO)
    } else {
        error
    };

    let (Some(scr), Ok(())) = (scr, error) else {
        sc.clr_flag(SC_SWITCHPENDING);
        return error;
    };

    let r = sc
        .ops()
        .show_screen(scr.dconf().ops, waitok, switch_cb(sc, switch_cb2::<G>));
    if r == Err(Errno::EAGAIN) {
        // switch will be done asynchronously
        return Ok(());
    }

    wsdisplay_switch2(sc, r, waitok)
}

/// `wsdisplay_switch`: switch display `sc` to screen `no` (`WSDISPLAY_NULLSCREEN`: none):
/// the old screen's USL process asked to let go, the new screen shown, its process told,
/// each step finishing now or, when it waits (`EAGAIN`), through its callback. Waits for a
/// resume in progress when `waitok`.
pub fn wsdisplay_switch<G: ProcGlue>(
    sc: &WsdisplaySoftc<G>,
    no: i32,
    waitok: bool,
) -> Result<(), Errno> {
    if no != WSDISPLAY_NULLSCREEN {
        if !(0..WSDISPLAY_MAXSCREEN).contains(&no) {
            return Err(Errno::EINVAL);
        }
        if sc.scr(no).is_none() {
            return Err(Errno::ENXIO);
        }
    }

    // The C's spltty() section: the resume's screen and the switch's flag are atomics, the
    // focus is the table's, and the test before the sleep is kept from the wakeup by the
    // kernel lock (the module's Redesign).
    if sc.resumescreen.load(Ordering::Relaxed) != WSDISPLAY_NULLSCREEN && !waitok {
        return Err(Errno::EBUSY);
    }

    while sc.resumescreen.load(Ordering::Relaxed) != WSDISPLAY_NULLSCREEN {
        tsleep_nsec::<G>(
            ptr::from_ref(&sc.resumescreen).addr(),
            PCATCH,
            "wsrestore",
            INFSLP,
        )?;
    }

    let (focusidx, focus) = sc.focus_both();
    if focusidx.is_some_and(|f| no == f as i32)
        || (focusidx.is_none() && no == WSDISPLAY_NULLSCREEN)
    {
        return Ok(());
    }

    if sc.flags.fetch_or(SC_SWITCHPENDING, Ordering::Relaxed) & SC_SWITCHPENDING != 0 {
        return Err(Errno::EBUSY);
    }
    sc.screenwanted.store(no, Ordering::Relaxed);

    let (Some(old), Some(scr)) = (focusidx, focus) else {
        sc.oldscreen.store(WSDISPLAY_NULLSCREEN, Ordering::Relaxed);
        return wsdisplay_switch1(sc, Ok(()), waitok);
    };
    sc.oldscreen.store(old as i32, Ordering::Relaxed);

    #[cfg_attr(not(feature = "wsdisplay_compat_usl"), allow(unused_mut))]
    let mut res = Ok(());
    #[cfg(feature = "wsdisplay_compat_usl")]
    if let Some(sd) = scr.sync() {
        res = usl_detachproc(&sd, waitok, switch_cb(sc, switch_cb1::<G>));
        if res == Err(Errno::EAGAIN) {
            // switch will be done asynchronously
            return Ok(());
        }
    } else if scr.graphics() {
        // no way to save state
        res = Err(Errno::EBUSY);
    }

    mouse_remove(sc, &scr);

    wsdisplay_switch1(sc, res, waitok)
}

/// `wsdisplay_reset`: reset the focused screen's emulation, or hang it up.
pub fn wsdisplay_reset<G: ProcGlue>(sc: &WsdisplaySoftc<G>, op: WsdisplayResetops) {
    let Some(scr) = sc.focus() else {
        return;
    };

    match op {
        WsdisplayResetops::WSDISPLAY_RESETEMUL => scr.reset(WsemulResetops::WSEMUL_RESET),
        WsdisplayResetops::WSDISPLAY_RESETCLOSE => wsdisplay_closescreen(sc, &scr),
    }
}

/// `wsscreen_attach_sync`: screen `scr` switched by the USL process `sd`; `EBUSY` while
/// the process that claimed it is alive.
#[cfg(feature = "wsdisplay_compat_usl")]
pub fn wsscreen_attach_sync<G: ProcGlue>(
    scr: &WsScreen<G>,
    sd: MArc<UslSyncdata<G>>,
) -> Result<(), Errno> {
    if let Some(cur) = scr.sync() {
        // The screen is already claimed. Check if the owner is still alive.
        if usl_sync_check(&cur) {
            return Err(Errno::EBUSY);
        }
    }
    let old = scr.sync.lock().replace(sd);
    drop(old);
    Ok(())
}

/// `wsscreen_detach_sync`: the screen's USL process let go of (`EINVAL` for none).
#[cfg(feature = "wsdisplay_compat_usl")]
pub fn wsscreen_detach_sync<G: ProcGlue>(scr: &WsScreen<G>) -> Result<(), Errno> {
    let old = scr.sync.lock().take();
    match old {
        Some(sd) => {
            drop(sd);
            Ok(())
        }
        None => Err(Errno::EINVAL),
    }
}

/// `wsscreen_lookup_sync`: the screen's USL process (the C's `ops` as the ID: the USL code
/// is the only one), `EINVAL` for none.
#[cfg(feature = "wsdisplay_compat_usl")]
pub fn wsscreen_lookup_sync<G: ProcGlue>(scr: &WsScreen<G>) -> Result<MArc<UslSyncdata<G>>, Errno> {
    scr.sync().ok_or(Errno::EINVAL)
}

/// `wsdisplay_maxscreenidx`: interface to virtual screen stuff.
pub fn wsdisplay_maxscreenidx<G: ProcGlue>(_sc: &WsdisplaySoftc<G>) -> i32 {
    WSDISPLAY_MAXSCREEN - 1
}

/// `wsdisplay_screenstate`: `EBUSY` for an open screen, `ENXIO` for none, `EINVAL` for an
/// index out of range.
pub fn wsdisplay_screenstate<G: ProcGlue>(sc: &WsdisplaySoftc<G>, idx: i32) -> Result<(), Errno> {
    if !(0..WSDISPLAY_MAXSCREEN).contains(&idx) {
        return Err(Errno::EINVAL);
    }
    let scr = sc.scr(idx).ok_or(Errno::ENXIO)?;
    if scr.flags() & SCR_OPEN != 0 {
        Err(Errno::EBUSY)
    } else {
        Ok(())
    }
}

/// `wsdisplay_getactivescreen`: the focused screen's index, `WSDISPLAY_NULLSCREEN` for
/// none.
pub fn wsdisplay_getactivescreen<G: ProcGlue>(sc: &WsdisplaySoftc<G>) -> i32 {
    sc.focusidx().map_or(WSDISPLAY_NULLSCREEN, |i| i as i32)
}

/// `wsscreen_switchwait`: wait until screen `no` has the focus (no screen has it, for
/// `WSDISPLAY_NULLSCREEN`); `ENXIO` when it goes meanwhile.
pub fn wsscreen_switchwait<G: ProcGlue>(sc: &WsdisplaySoftc<G>, no: i32) -> Result<(), Errno> {
    if no == WSDISPLAY_NULLSCREEN {
        while sc.focusidx().is_some() {
            tsleep_nsec::<G>(display_chan(sc), PCATCH, "wswait", INFSLP)?;
        }
        return Ok(());
    }

    if !(0..WSDISPLAY_MAXSCREEN).contains(&no) {
        return Err(Errno::ENXIO);
    }
    let scr = sc.scr(no).ok_or(Errno::ENXIO)?;

    if sc.focusidx() != Some(no as usize) {
        scr.flags_set(SCR_WAITACTIVE);
        let res = tsleep_nsec::<G>(screen_chan(&scr), PCATCH, "wswait2", INFSLP);
        if !sc.scr(no).is_some_and(|s| MArc::ptr_eq(&s, &scr)) {
            return Err(Errno::ENXIO); // disappeared in the meantime
        }
        scr.flags_clr(SCR_WAITACTIVE);
        return res;
    }
    Ok(())
}

/// `wsdisplay_kbdholdscr`: hold the screen's output (scroll lock), or let it go and
/// restart it.
fn wsdisplay_kbdholdscr<G: ProcGlue>(scr: &WsScreen<G>, hold: bool) {
    scr.hold_screen.store(hold, Ordering::Relaxed);
    if !hold {
        scr.tty.restart_in(0); // "immediate"
    }
}

/// `wsdisplay_kbdholdscreen`: the focused screen's output held or let go.
pub fn wsdisplay_kbdholdscreen<G: ProcGlue>(dev: &DevRef, hold: bool) {
    let Some(sc) = wsdisplay_softc::<G>(dev) else {
        return;
    };
    // A screen always has its tty (`WSSCREEN_HAS_TTY`).
    if let Some(scr) = sc.focus() {
        wsdisplay_kbdholdscr(&scr, hold);
    }
}

/// `wsdisplay_set_console_kbd`: the console keyboard `src` joins the console display's
/// input mux, and names the display (none before the console display attached, or when the
/// mux refuses it).
pub fn wsdisplay_set_console_kbd<G: ProcGlue>(src: &WsevsrcRef<G>) {
    let (Some(dev), Some(sc)) = (CONSOLE_DEVICE.get(), console_device::<G>()) else {
        drop(src.evsrc().set_dispdv(None));
        return;
    };
    if wsmux_attach_sc(sc.input(), src.clone()).is_err() {
        drop(src.evsrc().set_dispdv(None));
        return;
    }
    drop(src.evsrc().set_dispdv(Some(dev.clone())));
}

/// `wsdisplay_cnputc`: console interface: a character of the kernel's output, through the
/// console's emulation, unless the console screen is in graphics mode. Takes no lock and
/// allocates nothing (the module's Redesign gives its cost against the C's).
pub fn wsdisplay_cnputc<G: ProcGlue>(_dev: Dev, i: i32) {
    if !CONSOLE_INITTED.load(Ordering::Acquire) {
        return;
    }

    let scr = console_screen::<G>();
    if scr.is_some_and(WsScreen::graphics) {
        return;
    }

    let Some(dc) = console_conf() else {
        return;
    };
    // HAVE_BURNER_SUPPORT: wsdisplay_burn(wsdisplay_console_device, WSDISPLAY_BURN_OUTPUT)
    // is commented out in the C.
    let c = [i as u8];
    let host = scr.map(|s| s as &dyn WsEmulHost);
    let _ = dc.state.output(dc.ops, host, &c, true);
}

/// `wsdisplay_getc_dummy`: no console keyboard.
pub fn wsdisplay_getc_dummy(_dev: Dev) -> i32 {
    // panic?
    0
}

/// The console keyboard's routines, while installed.
fn cons_kbd() -> Option<&'static WsConsKbd> {
    if CONS_KBD_SET.load(Ordering::Acquire) {
        CONS_KBD.get()
    } else {
        None
    }
}

/// `wsdisplay_pollc`: polling on or off, for the frame buffer and keyboard drivers.
pub fn wsdisplay_pollc<G: ProcGlue>(dev: Dev, on: bool) {
    CONS_POLLMODE.store(on, Ordering::Relaxed);

    // notify to fb drivers
    if let Some(cd) = console_device::<G>()
        && let Some(ops) = cd.accessops.get()
    {
        ops.pollc(on);
    }

    // notify to kbd drivers
    if let Some(k) = cons_kbd() {
        (k.pollc)(dev, on);
    }
}

/// `wsdisplay_set_cons_kbd`: the console keyboard's polled `getc`, `pollc` and `bell`. The
/// first set installed is kept (only wskbd sets them, always the same routines).
pub fn wsdisplay_set_cons_kbd(k: WsConsKbd) {
    let _ = CONS_KBD.set(k);
    CONS_KBD_SET.store(true, Ordering::Release);
}

/// `wsdisplay_unset_cons_kbd`: back to [`wsdisplay_getc_dummy`], no bell, no poll.
pub fn wsdisplay_unset_cons_kbd() {
    CONS_KBD_SET.store(false, Ordering::Release);
}

impl<G: ProcGlue> ConsDev for WsdisplayCons<G> {
    /// `wsdisplay_cons.cn_getc`: the console keyboard's, or the dummy.
    fn getc(&self, dev: Dev) -> i32 {
        match cons_kbd() {
            Some(k) => (k.getc)(dev),
            None => wsdisplay_getc_dummy(dev),
        }
    }

    /// `wsdisplay_cnputc`.
    fn putc(&self, dev: Dev, c: i32) {
        wsdisplay_cnputc::<G>(dev, c);
    }

    /// `wsdisplay_pollc`.
    fn pollc(&self, dev: Dev, on: bool) {
        wsdisplay_pollc::<G>(dev, on);
    }

    /// `wsdisplay_cons.cn_bell`: the console keyboard's, if it set one.
    fn bell(&self, dev: Dev, pitch: u32, period: u32, volume: u32) {
        if let Some(k) = cons_kbd() {
            (k.bell)(dev, pitch, period, volume);
        }
    }
}

/// `wsdisplay_switchtoconsole`: switch the console display to its first screen.
pub fn wsdisplay_switchtoconsole<G: ProcGlue>() {
    if let Some(sc) = console_device::<G>()
        && cn_is(&WSDISPLAYCN)
    {
        let Some(scr) = console_screen::<G>() else {
            return;
        };
        let _ = sc.ops().show_screen(scr.dconf().ops, false, None);
    }
}

/// `wsdisplay_enter_ddb`: switch the console display to its ddb screen, avoiding locking
/// where we can.
pub fn wsdisplay_enter_ddb<G: ProcGlue>() {
    if let Some(sc) = console_device::<G>()
        && cn_is(&WSDISPLAYCN)
    {
        let Some(scr) = console_screen::<G>() else {
            return;
        };
        if sc.ops().has_enter_ddb() {
            sc.ops().enter_ddb(scr.dconf().ops);
        } else {
            let _ = sc.ops().show_screen(scr.dconf().ops, false, None);
        }
    }
}

/// The units [`DISPLAYS`] has room for: an attached display's unit is below.
fn displays_len() -> usize {
    DISPLAYS.lock().as_ref().map_or(0, |t| t.len())
}

/// `wsdisplay_suspend`: deal with the xserver doing driver in userland and thus screwing up
/// suspend and resume by switching away from it at suspend/resume time.
///
/// These functions must be called from the MD suspend callback, since we may need to sleep
/// if we have a user (probably an X server) on a vt. therefore this can't be a
/// `config_suspend()` hook.
pub fn wsdisplay_suspend<G: ProcGlue>() {
    for i in 0..displays_len() {
        if let Some(sc) = wsdisplay_sc::<G>(i as i32) {
            wsdisplay_suspend_device(&sc);
        }
    }
}

/// `wsdisplay_suspend_device`: switch out of graphics mode for the suspend, and block other
/// switches until the resume.
fn wsdisplay_suspend_device<G: ProcGlue>(sc: &WsdisplaySoftc<G>) {
    let active = wsdisplay_getactivescreen(sc);
    if active == WSDISPLAY_NULLSCREEN {
        return;
    }

    let Some(scr) = sc.scr(active) else {
        return;
    };
    // We want to switch out of graphics mode for the suspend
    let idx = loop {
        let mut idx = WSDISPLAY_MAXSCREEN;
        if scr.graphics() {
            idx = (0..WSDISPLAY_MAXSCREEN)
                .find(|&i| {
                    sc.scr(i)
                        .is_some_and(|other| !MArc::ptr_eq(&other, &scr) && !other.graphics())
                })
                .unwrap_or(WSDISPLAY_MAXSCREEN);
        }

        // if we don't have anything to switch to, we can't do anything
        if idx == WSDISPLAY_MAXSCREEN {
            return;
        }

        // we do a lot of magic here because we need to know that the switch has completed
        // before we return
        match wsdisplay_switch(sc, idx, true) {
            Err(Errno::EBUSY) => {} // XXX sleep on what's going on
            Err(_) => return,
            Ok(()) => break idx,
        }
    };

    // block other vt switches until resume
    sc.resumescreen.store(active, Ordering::Relaxed);
    // This will either return ENXIO (invalid (shouldn't happen) or wsdisplay disappeared
    // (problem solved)), or EINTR/ERESTART. Not much we can do about the latter since we
    // can't return to userland.
    let _ = wsscreen_switchwait(sc, idx);
}

/// `wsdisplay_resume`: back to the screens the suspend switched away from.
pub fn wsdisplay_resume<G: ProcGlue>() {
    for i in 0..displays_len() {
        if let Some(sc) = wsdisplay_sc::<G>(i as i32) {
            wsdisplay_resume_device(&sc);
        }
    }
}

/// `wsdisplay_resume_device`: the switches let go, and the display back to its screen.
fn wsdisplay_resume_device<G: ProcGlue>(sc: &WsdisplaySoftc<G>) {
    let idx = sc
        .resumescreen
        .swap(WSDISPLAY_NULLSCREEN, Ordering::Relaxed);
    if idx != WSDISPLAY_NULLSCREEN {
        wakeup_all::<G>(ptr::from_ref(&sc.resumescreen).addr());
        let _ = wsdisplay_switch(sc, idx, true);
    }
}

/// `wsscrollback`: the focused screen scrolled back or forward a page, or reset
/// (`WSDISPLAY_SCROLL_*`).
pub fn wsscrollback<G: ProcGlue>(sc: &WsdisplaySoftc<G>, op: i32) {
    let Some(scr) = sc.focus() else {
        return;
    };

    let lines = if op == WSDISPLAY_SCROLL_RESET {
        0
    } else {
        let lines = scr.dconf().scrdata.nrows - 1;
        if op == WSDISPLAY_SCROLL_BACKWARD {
            -lines
        } else {
            lines
        }
    };

    sc.ops().scrollback(scr.dconf().ops, lines);
}

/// `wsdisplay_burner_setup`: update screen burner behaviour after either a screen focus
/// change or a screen mode change. This is needed to allow X11 to manage screen blanking
/// without any interference from the kernel.
fn wsdisplay_burner_setup<G: ProcGlue>(sc: &WsdisplaySoftc<G>, scr: &WsScreen<G>) {
    if scr.graphics() {
        // enable video _immediately_ if it needs to be...
        if sc.burnman.load(Ordering::Relaxed) {
            wsdisplay_burner(sc);
        }
        // ...and disable the burner while X is running
        if sc.burnout.load(Ordering::Relaxed) != 0 {
            let _ = sc.burner.del();
            sc.burnout.store(0, Ordering::Relaxed);
        }
    } else {
        // reenable the burner after exiting from X
        if !sc.burnman.load(Ordering::Relaxed) {
            sc.burnout
                .store(sc.burnoutintvl.load(Ordering::Relaxed), Ordering::Relaxed);
            wsdisplay_burn(sc, sc.burnflags.load(Ordering::Relaxed));
        }
    }
}

/// `burn_screen != NULL` of a display whose operations are set.
fn has_burn_screen<G: ProcGlue>(sc: &WsdisplaySoftc<G>) -> bool {
    sc.accessops.get().is_some_and(|o| o.has_burn_screen())
}

/// `wsdisplay_burn`: activity of the kinds `flags` names (`WSDISPLAY_BURN_*`): the blanking
/// timer started again.
pub fn wsdisplay_burn<G: ProcGlue>(sc: &WsdisplaySoftc<G>, flags: u32) {
    if flags
        & sc.burnflags.load(Ordering::Relaxed)
        & (WSDISPLAY_BURN_OUTPUT | WSDISPLAY_BURN_KBD | WSDISPLAY_BURN_MOUSE)
        != 0
        && has_burn_screen(sc)
    {
        let burnout = sc.burnout.load(Ordering::Relaxed);
        if burnout != 0 {
            let _ = sc.burner.as_pin().add_msec(burnout as u64);
        }
        if sc.burnman.load(Ordering::Relaxed) {
            sc.burnout.store(0, Ordering::Relaxed);
        }
    }
}

/// `wsdisplay_burner`: blank the screen, or unblank it.
fn wsdisplay_burner<G: ProcGlue>(sc: &WsdisplaySoftc<G>) {
    if has_burn_screen(sc) {
        let burnman = sc.burnman.load(Ordering::Relaxed);
        sc.ops()
            .burn_screen(burnman, sc.burnflags.load(Ordering::Relaxed));
        let _s = splraise(IPL_TTY);
        if burnman {
            let burnout = sc.burnoutintvl.load(Ordering::Relaxed);
            sc.burnout.store(burnout, Ordering::Relaxed);
            let _ = sc.burner.as_pin().add_msec(burnout as u64);
        } else {
            sc.burnout
                .store(sc.burninintvl.load(Ordering::Relaxed), Ordering::Relaxed);
        }
        sc.burnman.store(!burnman, Ordering::Relaxed);
    }
}

/// The burner's timeout: [`wsdisplay_burner`] of the display it was set with.
fn wsdisplay_burner_to<G: ProcGlue>(arg: &AnyArc) {
    if let Some(sc) = arg.downcast_ref::<WsdisplaySoftc<G>>() {
        wsdisplay_burner(sc);
    }
}

/// `ws_get_param` and `ws_set_param` set by the firmware's display brightness control,
/// once.
pub fn ws_set_param_hooks(get: WsParamFn, set: WsParamFn) {
    let _ = WS_GET_PARAM.set(get);
    let _ = WS_SET_PARAM.set(set);
}

/// `ws_get_param`, when set.
pub fn ws_get_param() -> Option<WsParamFn> {
    WS_GET_PARAM.get().copied()
}

/// `ws_set_param`, when set.
pub fn ws_set_param() -> Option<WsParamFn> {
    WS_SET_PARAM.get().copied()
}

/// A display driver's `WSDISPLAYIO_GETPARAM` or `SETPARAM`: `ws_get_param` or
/// `ws_set_param` (`f`) on the request's `struct wsdisplay_param`; not the driver's
/// (`Ok(false)`, the C's -1) without a hook.
pub fn ws_param_ioctl(f: Option<WsParamFn>, data: &mut [u8]) -> Result<bool, Errno> {
    let Some(f) = f else {
        return Ok(false);
    };
    let mut dp: WsdisplayParam = ioctl_arg(data)?;
    let r = f(&mut dp);
    ioctl_ret(data, &dp)?;
    r.map(|()| true)
}

/// `wsdisplay_get_param` and `wsdisplay_set_param` (`cmd`): the parameter of display
/// `sc`, or of the first display that has it, then of the firmware's hook.
fn wsdisplay_getset_param<G: ProcGlue>(
    sc: Option<&WsdisplaySoftc<G>>,
    cmd: u64,
    dp: &mut WsdisplayParam,
) -> Result<(), Errno> {
    if let Some(sc) = sc {
        return wsdisplay_param_sc(sc, cmd, dp);
    }

    let mut error = Err(Errno::ENXIO);
    for i in 0..displays_len() {
        let Some(sc) = wsdisplay_sc::<G>(i as i32) else {
            continue;
        };
        error = wsdisplay_param_sc(&sc, cmd, dp);
        if error.is_ok() {
            break;
        }
    }

    let hook = if cmd == WSDISPLAYIO_GETPARAM {
        ws_get_param()
    } else {
        ws_set_param()
    };
    if error.is_err()
        && let Some(f) = hook
    {
        error = f(dp);
    }

    error
}

/// `wsdisplay_get_param`.
pub fn wsdisplay_get_param<G: ProcGlue>(
    sc: Option<&WsdisplaySoftc<G>>,
    dp: &mut WsdisplayParam,
) -> Result<(), Errno> {
    wsdisplay_getset_param(sc, WSDISPLAYIO_GETPARAM, dp)
}

/// `wsdisplay_set_param`.
pub fn wsdisplay_set_param<G: ProcGlue>(
    sc: Option<&WsdisplaySoftc<G>>,
    dp: &mut WsdisplayParam,
) -> Result<(), Errno> {
    wsdisplay_getset_param(sc, WSDISPLAYIO_SETPARAM, dp)
}

/// The brightness `wsdisplay_brightness_step` sets from `dp`'s range and value: a step of
/// about 5% up (`dir > 0`) or down (`dir < 0`), clamped to the range (the C's `int`
/// arithmetic, its products widened so a wide range cannot overflow).
fn brightness_step(dp: &WsdisplayParam, dir: i32) -> i32 {
    // Use a step size of approximately 5%.
    let range = i64::from(dp.max) - i64::from(dp.min);
    let delta = (range * 5 / 100).max(1);
    let cur = i64::from(dp.curval);

    let new = match dir.cmp(&0) {
        core::cmp::Ordering::Greater if delta > i64::from(dp.max) - cur => i64::from(dp.max),
        core::cmp::Ordering::Greater => cur + delta,
        core::cmp::Ordering::Less if delta > cur - i64::from(dp.min) => i64::from(dp.min),
        core::cmp::Ordering::Less => cur - delta,
        core::cmp::Ordering::Equal => cur,
    };
    new as i32
}

/// The brightness parameter, read (`None` when no display or hook has it).
fn brightness<G: ProcGlue>(sc: Option<&WsdisplaySoftc<G>>) -> Option<WsdisplayParam> {
    let mut dp = WsdisplayParam {
        param: WSDISPLAYIO_PARAM_BRIGHTNESS,
        ..WsdisplayParam::default()
    };
    wsdisplay_get_param(sc, &mut dp).ok().map(|()| dp)
}

/// `wsdisplay_brightness_step`: the brightness keys, on display `sc` (`None`: the first
/// that has a brightness).
pub fn wsdisplay_brightness_step<G: ProcGlue>(sc: Option<&WsdisplaySoftc<G>>, dir: i32) {
    let Some(mut dp) = brightness(sc) else {
        return;
    };

    let new = brightness_step(&dp, dir);

    if dp.curval == new {
        return;
    }

    dp.curval = new;
    let _ = wsdisplay_set_param(sc, &mut dp);
}

/// `wsdisplay_brightness_zero`.
pub fn wsdisplay_brightness_zero<G: ProcGlue>(sc: Option<&WsdisplaySoftc<G>>) {
    let Some(mut dp) = brightness(sc) else {
        return;
    };

    dp.curval = dp.min;
    let _ = wsdisplay_set_param(sc, &mut dp);
}

/// `wsdisplay_brightness_cycle`.
pub fn wsdisplay_brightness_cycle<G: ProcGlue>(sc: Option<&WsdisplaySoftc<G>>) {
    let Some(dp) = brightness(sc) else {
        return;
    };

    if dp.curval == dp.max {
        wsdisplay_brightness_zero(sc);
    } else {
        wsdisplay_brightness_step(sc, 1);
    }
}

/// `IS_ALPHANUM(c)` (`wsmoused.h`).
const fn is_alphanum(c: u32) -> bool {
    c != b' ' as u32
}

/// `IS_SPACE(c)` (`wsmoused.h`).
const fn is_space(c: u32) -> bool {
    c == b' ' as u32
}

/// `wsmoused`: `wsmoused(8)` support functions. Main function, called from
/// `wsdisplay_cfg_ioctl`: a mouse event of the daemon's on the focused screen. An event
/// of no kind: the C's -1, which the ioctl's caller sees as `ERESTART`.
fn wsmoused<G: ProcGlue>(
    sc: &WsdisplaySoftc<G>,
    data: &[u8],
    _flag: i32,
    p: Option<&Thread<G>>,
) -> Result<(), Errno> {
    let mouse_event = ioctl_arg::<WsconsEvent>(data)?;

    if is_motion_event(mouse_event.type_) {
        if let Some(focus) = sc.focus()
            && let Some(scr) = Sel::new(sc, &focus)
        {
            motion_event(&scr, mouse_event.type_, mouse_event.value);
        }
        return Ok(());
    }
    if is_button_event(mouse_event.type_) {
        if let Some(focus) = sc.focus()
            && let Some(scr) = Sel::new(sc, &focus)
        {
            // XXX tv_sec contains the number of clicks
            if mouse_event.type_ == WSCONS_EVENT_MOUSE_DOWN {
                button_event(&scr, mouse_event.value, mouse_event.time.tv_sec as i32);
            } else {
                button_event(&scr, mouse_event.value, 0);
            }
        }
        return Ok(());
    }
    if is_ctrl_event(mouse_event.type_) {
        return ctrl_event(sc, mouse_event.type_, mouse_event.value, p);
    }
    Err(Errno::ERESTART)
}

/// `motion_event`: mouse motion events.
fn motion_event<G: ProcGlue>(scr: &Sel<'_, G>, type_: u32, value: i32) {
    match type_ {
        WSCONS_EVENT_MOUSE_DELTA_X => mouse_moverel(scr, i64::from(value), 0),
        WSCONS_EVENT_MOUSE_DELTA_Y => mouse_moverel(scr, 0, -i64::from(value)),
        WSCONS_EVENT_MOUSE_DELTA_Z => mouse_zaxis(scr, value),
        _ => {}
    }
}

/// `button_event`: button clicks events.
fn button_event<G: ProcGlue>(scr: &Sel<'_, G>, button: i32, clicks: i32) {
    match button {
        MOUSE_COPY_BUTTON => match clicks % 4 {
            0 => {
                // button is up
                mouse_copy_end(scr);
                mouse_copy_selection(scr);
            }
            1 => {
                // single click
                mouse_copy_start(scr);
                mouse_copy_selection(scr);
            }
            2 => {
                // double click
                mouse_copy_word(scr);
                mouse_copy_selection(scr);
            }
            3 => {
                // triple click
                mouse_copy_line(scr);
                mouse_copy_selection(scr);
            }
            _ => {}
        },
        MOUSE_PASTE_BUTTON if clicks != 0 => mouse_paste(scr),
        MOUSE_EXTEND_BUTTON if clicks != 0 => mouse_copy_extend_after(scr),
        _ => {}
    }
}

/// `ctrl_event`: control events (`wsmoused(8)` starting and stopping); the C's `return (1)`
/// for a display without `getchar` is `EPERM` (errno 1).
fn ctrl_event<G: ProcGlue>(
    sc: &WsdisplaySoftc<G>,
    type_: u32,
    _value: i32,
    _p: Option<&Thread<G>>,
) -> Result<(), Errno> {
    match type_ {
        WSCONS_EVENT_WSMOUSED_OFF => {
            sc.clr_flag(SC_PASTE_AVAIL);
            Ok(())
        }
        WSCONS_EVENT_WSMOUSED_ON => {
            if !sc.ops().has_getchar() {
                // no wsmoused(8) support in the display driver
                return Err(Errno::EPERM);
            }
            allocate_copybuffer(sc);
            sc.clr_flag(SC_PASTE_AVAIL);

            for i in 0..WSDISPLAY_DEFAULTSCREENS as i32 {
                if let Some(scr) = sc.scr(i) {
                    let ms = &scr.ms;
                    ms.mouse.set(scr.ncols().wrapping_mul(scr.nrows()) / 2);
                    ms.cursor.set(ms.mouse.get());
                    ms.cpy_start.set(0);
                    ms.cpy_end.set(0);
                    ms.orig_start.set(0);
                    ms.orig_end.set(0);
                    ms.flags.set(0);
                }
            }
            Ok(())
        }
        _ => Ok(()), // can't happen, really
    }
}

/// `mouse_moverel`: move the mouse cursor by (`dx`, `dy`) cells, extending the selection
/// when one is in progress. The deltas are the user's event values (an `int`, negated for
/// the vertical axis), added in `i64` and clamped to the screen: the C adds them in `int`,
/// which overflows for a value near `INT_MAX` or `INT_MIN` (the module's deviations).
fn mouse_moverel<G: ProcGlue>(scr: &Sel<'_, G>, dx: i64, dy: i64) {
    let old_mouse = scr.ms.mouse.get();
    let n = scr.ncols;

    // update position: the cell `pos + d`, kept between 0 and `max`
    let moved = |pos: u32, d: i64, max: u32| -> u32 {
        let want = i64::from(pos) + d;
        if want >= i64::from(max) {
            max
        } else if want <= 0 {
            0
        } else {
            u32::try_from(want).unwrap_or(max)
        }
    };
    let mouse_col = moved(old_mouse % n, dx, scr.ncols - 1);
    let mouse_row = moved(old_mouse / n, dy, scr.nrows - 1);
    scr.ms.mouse.set(mouse_row * n + mouse_col);

    // if we have moved
    if old_mouse != scr.ms.mouse.get() {
        // XXX unblank screen if display.ms_act
        if scr.ms.isset(SEL_IN_PROGRESS) {
            // selection in progress
            mouse_copy_extend(scr);
        } else {
            inverse_char(scr, scr.ms.mouse.get());
            if scr.ms.isset(MOUSE_VISIBLE) {
                inverse_char(scr, old_mouse);
            } else {
                scr.ms.set(MOUSE_VISIBLE);
            }
        }
    }
}

/// `inverse_char`: show the cell at `pos` colour-inverted (or in reverse video).
fn inverse_char<G: ProcGlue>(scr: &Sel<'_, G>, pos: u32) {
    let d = scr.scr.dconf();
    let mut cell = scr.getchar(pos).unwrap_or_default();

    let (mut fg, mut bg, ul) = d.ops.unpack_attr(cell.attr);

    // Display the mouse cursor as a color inverted cell whenever possible. If this is not
    // possible, ask for the video reverse attribute.
    let mut flags = 0;
    if d.scrdata.capabilities & WSSCREEN_WSCOLORS != 0 {
        flags |= WSATTR_WSCOLORS;
        core::mem::swap(&mut fg, &mut bg);
    } else if d.scrdata.capabilities & WSSCREEN_REVERSE != 0 {
        flags |= WSATTR_REVERSE;
    }
    let ulflag = if ul != 0 { WSATTR_UNDERLINE } else { 0 };
    if let Ok(attr) = d.ops.pack_attr(fg, bg, flags | ulflag) {
        cell.attr = attr;
        scr.putchar(pos, cell.uc, cell.attr);
    }
}

/// `inverse_region`: [`inverse_char`] from `start` to `end`.
fn inverse_region<G: ProcGlue>(scr: &Sel<'_, G>, start: u32, end: u32) {
    // sanity check, useful because 'end' can be (u_int)-1
    let abs_end = scr.ncols.wrapping_mul(scr.nrows);
    if end > abs_end {
        return;
    }
    let mut current_pos = start;
    while current_pos <= end {
        inverse_char(scr, current_pos);
        current_pos = current_pos.wrapping_add(1);
    }
}

/// `skip_spc_right`: the number of contiguous blank characters between the right margin if
/// `border == BORDER` or between the next non-blank character and the current mouse cursor
/// if `border == NO_BORDER`.
fn skip_spc_right<G: ProcGlue>(scr: &Sel<'_, G>, border: i32) -> u32 {
    let mut current = scr.ms.cpy_end.get();
    let mouse_col = scr.ms.cpy_end.get() % scr.ncols;
    let limit = current.wrapping_add(scr.ncols - mouse_col - 1);
    let mut res: u32 = 0;

    while scr
        .getchar(current)
        .is_some_and(|c| c.uc == u32::from(b' '))
        && current <= limit
    {
        current = current.wrapping_add(1);
        res = res.wrapping_add(1);
    }
    if border == BORDER {
        if current > limit {
            res.wrapping_sub(1)
        } else {
            0
        }
    } else if res != 0 {
        res - 1
    } else {
        res
    }
}

/// `skip_spc_left`: the number of contiguous blank characters between the first of the
/// contiguous blank characters and the current mouse cursor.
fn skip_spc_left<G: ProcGlue>(scr: &Sel<'_, G>) -> u32 {
    let mut current = scr.ms.cpy_start.get();
    let mouse_col = scr.ms.mouse.get() % scr.ncols;
    let limit = current.wrapping_sub(mouse_col);
    let mut res: u32 = 0;

    while scr
        .getchar(current)
        .is_some_and(|c| c.uc == u32::from(b' '))
        && current >= limit
    {
        current = current.wrapping_sub(1);
        res = res.wrapping_add(1);
    }
    res.saturating_sub(1)
}

/// `charClass`: class of characters. Stolen from xterm sources of the Xfree project (see
/// cvs tag below); `$TOG: button.c /main/76 1997/07/30 16:56:19 kaleb $`.
#[rustfmt::skip]
static CHAR_CLASS: [u8; 256] = [
// NUL  SOH  STX  ETX  EOT  ENQ  ACK  BEL
    32,   1,   1,   1,   1,   1,   1,   1,
//  BS   HT   NL   VT   NP   CR   SO   SI
     1,  32,   1,   1,   1,   1,   1,   1,
// DLE  DC1  DC2  DC3  DC4  NAK  SYN  ETB
     1,   1,   1,   1,   1,   1,   1,   1,
// CAN   EM  SUB  ESC   FS   GS   RS   US
     1,   1,   1,   1,   1,   1,   1,   1,
//  SP    !    "    #    $    %    &    '
    32,  33,  34,  35,  36,  37,  38,  39,
//   (    )    *    +    ,    -    .    /
    40,  41,  42,  43,  44,  45,  46,  47,
//   0    1    2    3    4    5    6    7
    48,  48,  48,  48,  48,  48,  48,  48,
//   8    9    :    ;    <    =    >    ?
    48,  48,  58,  59,  60,  61,  62,  63,
//   @    A    B    C    D    E    F    G
    64,  48,  48,  48,  48,  48,  48,  48,
//   H    I    J    K    L    M    N    O
    48,  48,  48,  48,  48,  48,  48,  48,
//   P    Q    R    S    T    U    V    W
    48,  48,  48,  48,  48,  48,  48,  48,
//   X    Y    Z    [    \    ]    ^    _
    48,  48,  48,  91,  92,  93,  94,  48,
//   `    a    b    c    d    e    f    g
    96,  48,  48,  48,  48,  48,  48,  48,
//   h    i    j    k    l    m    n    o
    48,  48,  48,  48,  48,  48,  48,  48,
//   p    q    r    s    t    u    v    w
    48,  48,  48,  48,  48,  48,  48,  48,
//   x    y    z    {    |    }    ~  DEL
    48,  48,  48, 123, 124, 125, 126,   1,
// x80  x81  x82  x83  IND  NEL  SSA  ESA
     1,   1,   1,   1,   1,   1,   1,   1,
// HTS  HTJ  VTS  PLD  PLU   RI  SS2  SS3
     1,   1,   1,   1,   1,   1,   1,   1,
// DCS  PU1  PU2  STS  CCH   MW  SPA  EPA
     1,   1,   1,   1,   1,   1,   1,   1,
// x98  x99  x9A  CSI   ST  OSC   PM  APC
     1,   1,   1,   1,   1,   1,   1,   1,
//   -    i   c/    L   ox   Y-    |   So
   160, 161, 162, 163, 164, 165, 166, 167,
//  ..   c0   ip   <<    _        R0    -
   168, 169, 170, 171, 172, 173, 174, 175,
//   o   +-    2    3    '    u   q|    .
   176, 177, 178, 179, 180, 181, 182, 183,
//   ,    1    2   >>  1/4  1/2  3/4    ?
   184, 185, 186, 187, 188, 189, 190, 191,
//  A`   A'   A^   A~   A:   Ao   AE   C,
    48,  48,  48,  48,  48,  48,  48,  48,
//  E`   E'   E^   E:   I`   I'   I^   I:
    48,  48,  48,  48,  48,  48,  48,  48,
//  D-   N~   O`   O'   O^   O~   O:    X
    48,  48,  48,  48,  48,  48,  48, 216,
//  O/   U`   U'   U^   U:   Y'    P    B
    48,  48,  48,  48,  48,  48,  48,  48,
//  a`   a'   a^   a~   a:   ao   ae   c,
    48,  48,  48,  48,  48,  48,  48,  48,
//  e`   e'   e^   e:    i`  i'   i^   i:
    48,  48,  48,  48,  48,  48,  48,  48,
//   d   n~   o`   o'   o^   o~   o:   -:
    48,  48,  48,  48,  48,  48,  48,  248,
//  o/   u`   u'   u^   u:   y'    P   y:
    48,  48,  48,  48,  48,  48,  48,  48,
];

/// `charClass[c & 0xff]`.
fn char_class(uc: u32) -> u8 {
    CHAR_CLASS[(uc & 0xff) as usize]
}

/// `skip_char_right`: find the first blank beginning after the current cursor position.
fn skip_char_right<G: ProcGlue>(scr: &Sel<'_, G>, offset: u32) -> u32 {
    let mut current = offset;
    let limit = current.wrapping_add(scr.ncols - (scr.ms.mouse.get() % scr.ncols) - 1);
    let mut res: u32 = 0;

    let class = char_class(scr.getchar(current).unwrap_or_default().uc);
    while scr
        .getchar(current)
        .is_some_and(|c| char_class(c.uc) == class)
        && current <= limit
    {
        current = current.wrapping_add(1);
        res = res.wrapping_add(1);
    }
    res.saturating_sub(1)
}

/// `skip_char_left`: find the first non-blank character before the cursor position.
fn skip_char_left<G: ProcGlue>(scr: &Sel<'_, G>, offset: u32) -> u32 {
    let mut current = offset;
    let limit = current.wrapping_sub(scr.ms.mouse.get() % scr.ncols);
    let mut res: u32 = 0;

    let class = char_class(scr.getchar(current).unwrap_or_default().uc);
    while scr
        .getchar(current)
        .is_some_and(|c| char_class(c.uc) == class)
        && current >= limit
    {
        current = current.wrapping_sub(1);
        res = res.wrapping_add(1);
    }
    res.saturating_sub(1)
}

/// `class_cmp`: compare character classes: 1 when they differ (or a cell cannot be read).
fn class_cmp<G: ProcGlue>(scr: &Sel<'_, G>, first: u32, second: u32) -> u32 {
    let Some(a) = scr.getchar(first) else {
        return 1;
    };
    let Some(b) = scr.getchar(second) else {
        return 1;
    };

    u32::from(char_class(a.uc) != char_class(b.uc))
}

/// `mouse_copy_start`: beginning of a copy operation.
fn mouse_copy_start<G: ProcGlue>(scr: &Sel<'_, G>) {
    // if no selection, then that's the first one
    scr.sc.set_flag(SC_PASTE_AVAIL);

    // remove the previous selection
    if scr.ms.isset(SEL_EXISTS) {
        remove_selection(scr);
    }

    // initial show of the cursor
    if !scr.ms.isset(MOUSE_VISIBLE) {
        inverse_char(scr, scr.ms.mouse.get());
    }

    scr.ms.cpy_start.set(scr.ms.mouse.get());
    scr.ms.cpy_end.set(scr.ms.mouse.get());
    scr.ms.orig_start.set(scr.ms.cpy_start.get());
    scr.ms.orig_end.set(scr.ms.cpy_end.get());
    scr.ms.cursor.set(scr.ms.cpy_end.get().wrapping_add(1)); // init value

    // useful later, in mouse_copy_extend
    let right = skip_spc_right(scr, BORDER);
    if right != 0 {
        scr.ms.set(BLANK_TO_EOL);
    }

    scr.ms.set(SEL_IN_PROGRESS | SEL_EXISTS | SEL_BY_CHAR);
    scr.ms.clr(SEL_BY_WORD | SEL_BY_LINE);
    scr.ms.clr(MOUSE_VISIBLE); // cursor hidden in selection
}

/// `mouse_copy_word`: copy of the word under the cursor.
fn mouse_copy_word<G: ProcGlue>(scr: &Sel<'_, G>) {
    if scr.ms.isset(SEL_EXISTS) {
        remove_selection(scr);
    }

    if scr.ms.isset(MOUSE_VISIBLE) {
        inverse_char(scr, scr.ms.mouse.get());
    }

    scr.ms.cpy_start.set(scr.ms.mouse.get());
    scr.ms.cpy_end.set(scr.ms.mouse.get());

    let (right, left) = if scr
        .getchar(scr.ms.mouse.get())
        .is_some_and(|c| is_alphanum(c.uc))
    {
        (
            skip_char_right(scr, scr.ms.cpy_end.get()),
            skip_char_left(scr, scr.ms.cpy_start.get()),
        )
    } else {
        (skip_spc_right(scr, NO_BORDER), skip_spc_left(scr))
    };

    scr.ms
        .cpy_start
        .set(scr.ms.cpy_start.get().wrapping_sub(left));
    scr.ms.cpy_end.set(scr.ms.cpy_end.get().wrapping_add(right));
    scr.ms.orig_start.set(scr.ms.cpy_start.get());
    scr.ms.orig_end.set(scr.ms.cpy_end.get());
    scr.ms.cursor.set(scr.ms.cpy_end.get().wrapping_add(1)); // init value, never happen
    inverse_region(scr, scr.ms.cpy_start.get(), scr.ms.cpy_end.get());

    scr.ms.set(SEL_IN_PROGRESS | SEL_EXISTS | SEL_BY_WORD);
    scr.ms.clr(SEL_BY_CHAR | SEL_BY_LINE);
    // mouse cursor hidden in the selection
    scr.ms.clr(BLANK_TO_EOL | MOUSE_VISIBLE);
}

/// `mouse_copy_line`: copy of the current line.
fn mouse_copy_line<G: ProcGlue>(scr: &Sel<'_, G>) {
    let row = scr.ms.mouse.get() / scr.ncols;

    if scr.ms.isset(SEL_EXISTS) {
        remove_selection(scr);
    }

    if scr.ms.isset(MOUSE_VISIBLE) {
        inverse_char(scr, scr.ms.mouse.get());
    }

    scr.ms.cpy_start.set(row * scr.ncols);
    scr.ms.cpy_end.set(scr.ms.cpy_start.get() + (scr.ncols - 1));
    scr.ms.orig_start.set(scr.ms.cpy_start.get());
    scr.ms.orig_end.set(scr.ms.cpy_end.get());
    scr.ms.cursor.set(scr.ms.cpy_end.get().wrapping_add(1));
    inverse_region(scr, scr.ms.cpy_start.get(), scr.ms.cpy_end.get());

    scr.ms.set(SEL_IN_PROGRESS | SEL_EXISTS | SEL_BY_LINE);
    scr.ms.clr(SEL_BY_CHAR | SEL_BY_WORD);
    // mouse cursor hidden in the selection
    scr.ms.clr(BLANK_TO_EOL | MOUSE_VISIBLE);
}

/// `mouse_copy_end`: end of a copy operation.
fn mouse_copy_end<G: ProcGlue>(scr: &Sel<'_, G>) {
    scr.ms.clr(SEL_IN_PROGRESS);
    if scr.ms.isset(SEL_BY_WORD) || scr.ms.isset(SEL_BY_LINE) {
        if scr.ms.cursor.get() != scr.ms.cpy_end.get().wrapping_add(1) {
            inverse_char(scr, scr.ms.cursor.get());
        }
        scr.ms.cursor.set(scr.ms.cpy_end.get().wrapping_add(1));
    }
}

/// `mouse_copy_extend`: generic selection extend function.
fn mouse_copy_extend<G: ProcGlue>(scr: &Sel<'_, G>) {
    if scr.ms.isset(SEL_BY_CHAR) {
        mouse_copy_extend_char(scr);
    }
    if scr.ms.isset(SEL_BY_WORD) {
        mouse_copy_extend_word(scr);
    }
    if scr.ms.isset(SEL_BY_LINE) {
        mouse_copy_extend_line(scr);
    }
}

/// `mouse_copy_extend_char`: extend a selected region, character by character.
fn mouse_copy_extend_char<G: ProcGlue>(scr: &Sel<'_, G>) {
    if !scr.ms.isset(SEL_EXT_AFTER) {
        if scr.ms.isset(BLANK_TO_EOL) {
            // First extension of selection. We handle special cases of blank characters to
            // eol

            let right = skip_spc_right(scr, BORDER);
            if scr.ms.mouse.get() > scr.ms.orig_start.get() {
                // the selection goes to the lower part of the screen

                // remove the previous cursor, start of selection is now next line
                inverse_char(scr, scr.ms.cpy_start.get());
                scr.ms
                    .cpy_start
                    .set(scr.ms.cpy_start.get().wrapping_add(right.wrapping_add(1)));
                scr.ms.cpy_end.set(scr.ms.cpy_start.get());
                scr.ms.orig_start.set(scr.ms.cpy_start.get());
                // simulate the initial mark
                inverse_char(scr, scr.ms.cpy_start.get());
            } else {
                // the selection goes to the upper part of the screen
                // remove the previous cursor, start of selection is now at the eol
                inverse_char(scr, scr.ms.cpy_start.get());
                scr.ms
                    .orig_start
                    .set(scr.ms.orig_start.get().wrapping_add(right.wrapping_add(1)));
                scr.ms
                    .cpy_start
                    .set(scr.ms.orig_start.get().wrapping_sub(1));
                scr.ms.cpy_end.set(scr.ms.orig_start.get().wrapping_sub(1));
                // simulate the initial mark
                inverse_char(scr, scr.ms.cpy_start.get());
            }
            scr.ms.clr(BLANK_TO_EOL);
        }

        if scr.ms.mouse.get() < scr.ms.orig_start.get()
            && scr.ms.cpy_end.get() >= scr.ms.orig_start.get()
        {
            // we go to the upper part of the screen

            // reverse the old selection region
            remove_selection(scr);
            scr.ms.cpy_end.set(scr.ms.orig_start.get().wrapping_sub(1));
            scr.ms.cpy_start.set(scr.ms.orig_start.get());
        }
        if scr.ms.cpy_start.get() < scr.ms.orig_start.get()
            && scr.ms.mouse.get() >= scr.ms.orig_start.get()
        {
            // we go to the lower part of the screen

            // reverse the old selection region

            remove_selection(scr);
            scr.ms.cpy_start.set(scr.ms.orig_start.get());
            scr.ms.cpy_end.set(scr.ms.orig_start.get().wrapping_sub(1));
        }
        // restore flags cleared in remove_selection()
        scr.ms.set(SEL_IN_PROGRESS | SEL_EXISTS);
    }

    if scr.ms.mouse.get() >= scr.ms.orig_start.get() {
        // lower part of the screen
        if scr.ms.mouse.get() > scr.ms.cpy_end.get() {
            // extending selection
            inverse_region(
                scr,
                scr.ms.cpy_end.get().wrapping_add(1),
                scr.ms.mouse.get(),
            );
        } else {
            // reducing selection
            inverse_region(
                scr,
                scr.ms.mouse.get().wrapping_add(1),
                scr.ms.cpy_end.get(),
            );
        }
        scr.ms.cpy_end.set(scr.ms.mouse.get());
    } else {
        // upper part of the screen
        if scr.ms.mouse.get() < scr.ms.cpy_start.get() {
            // extending selection
            inverse_region(
                scr,
                scr.ms.mouse.get(),
                scr.ms.cpy_start.get().wrapping_sub(1),
            );
        } else {
            // reducing selection
            inverse_region(
                scr,
                scr.ms.cpy_start.get(),
                scr.ms.mouse.get().wrapping_sub(1),
            );
        }
        scr.ms.cpy_start.set(scr.ms.mouse.get());
    }
}

/// `mouse_copy_extend_word`: extend a selected region, word by word.
fn mouse_copy_extend_word<G: ProcGlue>(scr: &Sel<'_, G>) {
    if !scr.ms.isset(SEL_EXT_AFTER) {
        // remove cursor in selection (black one)
        if scr.ms.cursor.get() != scr.ms.cpy_end.get().wrapping_add(1) {
            inverse_char(scr, scr.ms.cursor.get());
        }

        // now, switch between lower and upper part of the screen
        if scr.ms.mouse.get() < scr.ms.orig_start.get()
            && scr.ms.cpy_end.get() >= scr.ms.orig_start.get()
        {
            // going to the upper part of the screen
            inverse_region(
                scr,
                scr.ms.orig_end.get().wrapping_add(1),
                scr.ms.cpy_end.get(),
            );
            scr.ms.cpy_end.set(scr.ms.orig_end.get());
        }

        if scr.ms.mouse.get() > scr.ms.orig_end.get()
            && scr.ms.cpy_start.get() <= scr.ms.orig_start.get()
        {
            // going to the lower part of the screen
            inverse_region(
                scr,
                scr.ms.cpy_start.get(),
                scr.ms.orig_start.get().wrapping_sub(1),
            );
            scr.ms.cpy_start.set(scr.ms.orig_start.get());
        }
    }

    let mouse = scr.ms.mouse.get();
    if mouse >= scr.ms.orig_start.get() {
        // lower part of the screen
        if mouse > scr.ms.cpy_end.get() {
            // extending selection
            let old_cpy_end = scr.ms.cpy_end.get();
            scr.ms
                .cpy_end
                .set(mouse.wrapping_add(skip_char_right(scr, mouse)));
            inverse_region(scr, old_cpy_end.wrapping_add(1), scr.ms.cpy_end.get());
        } else if class_cmp(scr, mouse, mouse.wrapping_add(1)) != 0 {
            // reducing selection (remove last word)
            let old_cpy_end = scr.ms.cpy_end.get();
            scr.ms.cpy_end.set(mouse);
            inverse_region(scr, scr.ms.cpy_end.get().wrapping_add(1), old_cpy_end);
        } else {
            let old_cpy_end = scr.ms.cpy_end.get();
            scr.ms
                .cpy_end
                .set(mouse.wrapping_add(skip_char_right(scr, mouse)));
            if scr.ms.cpy_end.get() != old_cpy_end {
                // reducing selection, from the end of next word
                inverse_region(scr, scr.ms.cpy_end.get().wrapping_add(1), old_cpy_end);
            }
        }
    } else {
        // upper part of the screen
        if mouse < scr.ms.cpy_start.get() {
            // extending selection
            let old_cpy_start = scr.ms.cpy_start.get();
            scr.ms
                .cpy_start
                .set(mouse.wrapping_sub(skip_char_left(scr, mouse)));
            inverse_region(scr, scr.ms.cpy_start.get(), old_cpy_start.wrapping_sub(1));
        } else if class_cmp(scr, mouse.wrapping_sub(1), mouse) != 0 {
            // reducing selection (remove last word)
            let old_cpy_start = scr.ms.cpy_start.get();
            scr.ms.cpy_start.set(mouse);
            inverse_region(scr, old_cpy_start, scr.ms.cpy_start.get().wrapping_sub(1));
        } else {
            let old_cpy_start = scr.ms.cpy_start.get();
            scr.ms
                .cpy_start
                .set(mouse.wrapping_sub(skip_char_left(scr, mouse)));
            if scr.ms.cpy_start.get() != old_cpy_start {
                inverse_region(scr, old_cpy_start, scr.ms.cpy_start.get().wrapping_sub(1));
            }
        }
    }

    if !scr.ms.isset(SEL_EXT_AFTER) {
        // display new cursor
        scr.ms.cursor.set(scr.ms.mouse.get());
        inverse_char(scr, scr.ms.cursor.get());
    }
}

/// `mouse_copy_extend_line`: extend a selected region, line by line.
fn mouse_copy_extend_line<G: ProcGlue>(scr: &Sel<'_, G>) {
    let n = scr.ncols;

    if !scr.ms.isset(SEL_EXT_AFTER) {
        // remove cursor in selection (black one)
        if scr.ms.cursor.get() != scr.ms.cpy_end.get().wrapping_add(1) {
            inverse_char(scr, scr.ms.cursor.get());
        }

        // now, switch between lower and upper part of the screen
        if scr.ms.mouse.get() < scr.ms.orig_start.get()
            && scr.ms.cpy_end.get() >= scr.ms.orig_start.get()
        {
            // going to the upper part of the screen
            inverse_region(
                scr,
                scr.ms.orig_end.get().wrapping_add(1),
                scr.ms.cpy_end.get(),
            );
            scr.ms.cpy_end.set(scr.ms.orig_end.get());
        }

        if scr.ms.mouse.get() > scr.ms.orig_end.get()
            && scr.ms.cpy_start.get() <= scr.ms.orig_start.get()
        {
            // going to the lower part of the screen
            inverse_region(
                scr,
                scr.ms.cpy_start.get(),
                scr.ms.orig_start.get().wrapping_sub(1),
            );
            scr.ms.cpy_start.set(scr.ms.orig_start.get());
        }
    }

    if scr.ms.mouse.get() >= scr.ms.orig_start.get() {
        // lower part of the screen
        if scr.ms.cursor.get() == scr.ms.cpy_end.get().wrapping_add(1) {
            scr.ms.cursor.set(scr.ms.cpy_end.get());
        }
        let old_row = scr.ms.cursor.get() / n;
        let new_row = scr.ms.mouse.get() / n;
        let old_cpy_end = scr.ms.cpy_end.get();
        scr.ms.cpy_end.set(new_row * n + (scr.ncols - 1));
        if new_row > old_row {
            inverse_region(scr, old_cpy_end.wrapping_add(1), scr.ms.cpy_end.get());
        } else if new_row < old_row {
            inverse_region(scr, scr.ms.cpy_end.get().wrapping_add(1), old_cpy_end);
        }
    } else {
        // upper part of the screen
        let old_row = scr.ms.cursor.get() / n;
        let new_row = scr.ms.mouse.get() / n;
        let old_cpy_start = scr.ms.cpy_start.get();
        scr.ms.cpy_start.set(new_row * n);
        if new_row < old_row {
            inverse_region(scr, scr.ms.cpy_start.get(), old_cpy_start.wrapping_sub(1));
        } else if new_row > old_row {
            inverse_region(scr, old_cpy_start, scr.ms.cpy_start.get().wrapping_sub(1));
        }
    }

    if !scr.ms.isset(SEL_EXT_AFTER) {
        // display new cursor
        scr.ms.cursor.set(scr.ms.mouse.get());
        inverse_char(scr, scr.ms.cursor.get());
    }
}

/// `mouse_copy_extend_after`: add an extension to a selected region, word by word.
fn mouse_copy_extend_after<G: ProcGlue>(scr: &Sel<'_, G>) {
    if scr.ms.isset(SEL_EXISTS) {
        scr.ms.set(SEL_EXT_AFTER);
        mouse_hide(scr); // hide current cursor

        let mouse = scr.ms.mouse.get();
        let start_dist = scr.ms.cpy_start.get().abs_diff(mouse);
        let end_dist = mouse.abs_diff(scr.ms.cpy_end.get());
        if start_dist < end_dist {
            // upper part of the screen
            scr.ms.orig_start.set(mouse.wrapping_add(1));
            // only used in mouse_copy_extend_line()
            scr.ms.cursor.set(scr.ms.cpy_start.get());
        } else {
            // lower part of the screen
            scr.ms.orig_start.set(mouse);
            // only used in mouse_copy_extend_line()
            scr.ms.cursor.set(scr.ms.cpy_end.get());
        }
        if scr.ms.isset(SEL_BY_CHAR) {
            mouse_copy_extend_char(scr);
        }
        if scr.ms.isset(SEL_BY_WORD) {
            mouse_copy_extend_word(scr);
        }
        if scr.ms.isset(SEL_BY_LINE) {
            mouse_copy_extend_line(scr);
        }
        mouse_copy_selection(scr);
    }
}

/// `mouse_hide`.
fn mouse_hide<G: ProcGlue>(scr: &Sel<'_, G>) {
    if scr.ms.isset(MOUSE_VISIBLE) {
        inverse_char(scr, scr.ms.mouse.get());
        scr.ms.clr(MOUSE_VISIBLE);
    }
}

/// `remove_selection`: remove a previously selected region.
fn remove_selection<G: ProcGlue>(scr: &Sel<'_, G>) {
    if scr.ms.isset(SEL_EXT_AFTER) {
        // reset the flag indicating an extension of selection
        scr.ms.clr(SEL_EXT_AFTER);
    }
    inverse_region(scr, scr.ms.cpy_start.get(), scr.ms.cpy_end.get());
    scr.ms.clr(SEL_IN_PROGRESS | SEL_EXISTS);
}

/// `mouse_copy_selection`: put the current visual selection in the selection buffer
/// (none without one: the C's writes are past a NULL buffer then).
fn mouse_copy_selection<G: ProcGlue>(scr: &Sel<'_, G>) {
    let Some(buf) = scr.sc.copybuffer.lock().clone() else {
        return;
    };
    let n = scr.ncols;
    let mut current: u32 = 0;
    let mut blank = current;
    let buf_end = (n + 1).wrapping_mul(scr.nrows);

    let mut sel_cur = scr.ms.cpy_start.get();
    let sel_end = scr.ms.cpy_end.get();

    // The C writes inside `(cols + 1) * rows` bytes of a buffer `allocate_copybuffer` made
    // as big as the largest screen type's: a write past the buffer is dropped.
    let put = |i: u32, c: u8| {
        if let Some(b) = buf.get(i as usize) {
            b.store(c, Ordering::Relaxed);
        }
    };
    while sel_cur <= sel_end && current < buf_end.wrapping_sub(1) {
        let Some(cell) = scr.getchar(sel_cur) else {
            break;
        };
        put(current, cell.uc as u8);
        if !is_space(cell.uc) {
            blank = current + 1; // first blank after non-blank
        }
        current += 1;
        if sel_cur % n == n - 1 {
            // If we are on the last column of the screen, insert a carriage return.
            put(blank, b'\r');
            blank += 1;
            current = blank;
        }
        sel_cur = sel_cur.wrapping_add(1);
    }

    put(current, 0);
}

/// `mouse_paste`: paste the current selection into the screen's tty, up to its NUL.
fn mouse_paste<G: ProcGlue>(scr: &Sel<'_, G>) {
    let sc = scr.sc;
    if sc.flag(SC_PASTE_AVAIL) {
        let Some(buf) = sc.copybuffer.lock().clone() else {
            return;
        };

        let tp = &scr.scr.tty;
        for b in buf.iter() {
            let c = b.load(Ordering::Relaxed);
            if c == 0 {
                break;
            }
            let _ = linesw(tp).rint(i32::from(c), tp);
        }
    }
}

/// `mouse_zaxis`: handle the z axis. The z axis (roller or wheel) is mapped by default to
/// scrollback.
fn mouse_zaxis<G: ProcGlue>(scr: &Sel<'_, G>, z: i32) {
    if z < 0 {
        wsscrollback(scr.sc, WSDISPLAY_SCROLL_BACKWARD);
    } else {
        wsscrollback(scr.sc, WSDISPLAY_SCROLL_FORWARD);
    }
}

/// `allocate_copybuffer`: allocate the copy buffer. The size is `(cols + 1) * rows` (+1
/// for `'\n'` at the end of lines), where cols and rows are the maximum of column and rows
/// of all screens, and never less than the buffer's. A buffer held that is big enough is
/// emptied and kept (the C's new buffer of the same size); a smaller one is replaced, wiped
/// and let go (freed with its last handle): the module's deviations. One section of the
/// lock, the C's one `spltty()`.
fn allocate_copybuffer<G: ProcGlue>(sc: &WsdisplaySoftc<G>) {
    let need = sc
        .scrdata()
        .iter()
        .map(|t| usize::try_from(t.ncols.wrapping_add(1).wrapping_mul(t.nrows)).unwrap_or(0))
        .max()
        .unwrap_or(0);

    // Made before the lock (the C allocates `M_NOWAIT` under `spltty()`), dropped unused
    // when the buffer held is big enough.
    let mut new = if need == 0 {
        None
    } else {
        MArray::new(M_DEVBUF, M_NOWAIT, need, |_| AtomicU8::new(0))
            .and_then(|a| MArc::new(M_DEVBUF, M_NOWAIT, a))
    };
    let (prev, failed) = {
        let mut g = sc.copybuffer.lock();
        if let Some(b) = g.as_ref().filter(|b| b.len() >= need) {
            for c in b.iter() {
                c.store(0, Ordering::Relaxed);
            }
            (None, false)
        } else {
            let failed = need > 0 && new.is_none();
            (core::mem::replace(&mut *g, new.take()), failed)
        }
    };
    if let Some(prev) = prev {
        for c in prev.iter() {
            c.store(0, Ordering::Relaxed);
        }
    }
    drop(new);
    if failed {
        printf(format_args!(
            "{}: couldn't allocate copy buffer\n",
            sc.xname()
        ));
    }
}

/// `mouse_remove`: remove selection and cursor on screen `scr` of display `sc`.
fn mouse_remove<G: ProcGlue>(sc: &WsdisplaySoftc<G>, scr: &WsScreen<G>) {
    let Some(scr) = Sel::new(sc, scr) else {
        return;
    };
    if scr.ms.isset(SEL_EXISTS) {
        remove_selection(&scr);
    }

    mouse_hide(&scr);
}

impl<G: ProcGlue> CharDevice<G> for WsdisplayDev<G> {
    fn open(&self, dev: Dev, oflags: i32, devtype: i32, p: &Thread<G>) -> Result<(), Errno> {
        wsdisplayopen::<G>(dev, oflags, devtype, p)
    }

    fn close(
        &self,
        dev: Dev,
        fflag: i32,
        devtype: i32,
        p: Option<&Thread<G>>,
    ) -> Result<(), Errno> {
        wsdisplayclose::<G>(dev, fflag, devtype, p)
    }

    fn read(&self, dev: Dev, uio: &mut Uio<'_, G>, ioflag: i32) -> Result<(), Errno> {
        wsdisplayread::<G>(dev, uio, ioflag)
    }

    fn write(&self, dev: Dev, uio: &mut Uio<'_, G>, ioflag: i32) -> Result<(), Errno> {
        wsdisplaywrite::<G>(dev, uio, ioflag)
    }

    fn ioctl(
        &self,
        dev: Dev,
        cmd: u64,
        data: &mut [u8],
        fflag: i32,
        p: &Thread<G>,
    ) -> Result<(), Errno> {
        wsdisplayioctl::<G>(dev, cmd, data, fflag, p)
    }

    fn stop(&self, tp: &Tty<G>, rw: i32) -> Result<(), Errno> {
        wsdisplaystop::<G>(tp, rw)
    }

    fn tty(&self, dev: Dev) -> Option<TtyRef<G>> {
        wsdisplaytty::<G>(dev)
    }

    /// The driver's address, `None` for the C's -1 and for one no `paddr_t` holds.
    fn mmap(&self, dev: Dev, off: Off, prot: i32) -> Option<Paddr> {
        wsdisplaymmap::<G>(dev, off, prot)
            .and_then(|pa| usize::try_from(pa).ok())
            .map(Paddr::new)
    }

    fn kind(&self) -> DevKind {
        DevKind::Tty
    }

    fn kqfilter(&self, dev: Dev, kn: &Knote<G>) -> Result<(), Errno> {
        wsdisplaykqfilter::<G>(dev, kn)
    }
}

/// Host tests: the display table emptied and the console's flags cleared, as the displays
/// in it are an earlier test's memory when a test gives each test fresh kernel memory
/// (`bsd`'s `setup_real_memory`, once the image runs the kernel's wscons); the table is
/// forgotten, never freed (`testing.md`). The console's configurations, screen and device
/// and the parameter hooks are set once for the process and stay. The kernel's own tests
/// share the table and number their displays apart instead, as the mux's do.
#[cfg(any(test, feature = "doubles"))]
pub fn wsdisplay_test_reset() {
    let old = DISPLAYS.lock().take();
    core::mem::forget(old);
    CONSOLE_INITTED.store(false, Ordering::Relaxed);
    CONS_POLLMODE.store(false, Ordering::Relaxed);
    CONS_KBD_SET.store(false, Ordering::Relaxed);
    DEFAULTSCREENS.store(WSDISPLAY_DEFAULTSCREENS, Ordering::Relaxed);
    CLEARONCLOSE.store(false, Ordering::Relaxed);
}

/* </CODE> */

/* <TESTS> */
#[cfg(test)]
pub(crate) mod tests {
    // Host tests of the display: the output queue's runs, the minor numbers, the screen
    // types, switching (at once and through a display that finishes later), the screen
    // state and display ioctls, the display table growing, the copy buffer, the mouse
    // selection on a fake display, and the C's constants.
    //
    // The display table is the process's and the tests run in parallel, so each test that
    // enters a display uses unit numbers of its own (here 0 to 11, 40 and 77; the USL
    // tests', in `wsdisplay_compat_usl`, 12 to 14).

    use std::boxed::Box;
    use std::format;
    use std::sync::{Mutex, OnceLock};
    use std::vec::Vec;

    use super::*;
    use crate::dev::wscons::testutil::{FakeScreen, attr, descr};
    use crate::file::event::tests::Kg;
    use crate::testutil;

    pub(crate) type Sc = WsdisplaySoftc<Kg>;

    /// The columns of the fake display's grid.
    const COLS: usize = 16;
    /// The rows of the fake display's grid.
    const ROWS: usize = 4;

    /// The address of a screen's text operations: which screen a display was told to show.
    fn addr(ops: &dyn WsEmulOps) -> usize {
        ptr::from_ref(ops).cast::<()>().addr()
    }

    /// What the fake display shows and saw.
    struct State {
        /// The one grid every screen draws on.
        grid: &'static FakeScreen,
        /// The address of the operations `show_screen` was last called with.
        shown: AtomicUsize,
        /// `show_screen` answers `EAGAIN` and keeps the callback.
        defer: AtomicBool,
        /// The callback a deferred `show_screen` kept.
        pending: Mutex<Option<WsSwitchCb>>,
    }

    /// A screen's text operations: the display's grid.
    struct Grid(&'static FakeScreen);

    impl WsEmulOps for Grid {
        fn cursor(&self, on: bool, row: i32, col: i32) -> Result<(), Errno> {
            self.0.cursor(on, row, col)
        }

        fn mapchar(&self, c: i32) -> (u32, i32) {
            self.0.mapchar(c)
        }

        fn putchar(&self, row: i32, col: i32, uc: u32, attr: u32) -> Result<(), Errno> {
            self.0.putchar(row, col, uc, attr)
        }

        fn copycols(&self, row: i32, src: i32, dst: i32, n: i32) -> Result<(), Errno> {
            self.0.copycols(row, src, dst, n)
        }

        fn erasecols(&self, row: i32, col: i32, n: i32, attr: u32) -> Result<(), Errno> {
            self.0.erasecols(row, col, n, attr)
        }

        fn copyrows(&self, src: i32, dst: i32, n: i32) -> Result<(), Errno> {
            self.0.copyrows(src, dst, n)
        }

        fn eraserows(&self, row: i32, n: i32, attr: u32) -> Result<(), Errno> {
            self.0.eraserows(row, n, attr)
        }

        fn pack_attr(&self, fg: i32, bg: i32, flags: i32) -> Result<u32, Errno> {
            self.0.pack_attr(fg, bg, flags)
        }

        fn unpack_attr(&self, a: u32) -> (i32, i32, i32) {
            self.0.unpack_attr(a)
        }
    }

    /// A display whose screens all draw on one grid, which `getchar` reads back.
    struct FakeDisplay(&'static State);

    impl WsDisplay for FakeDisplay {
        fn ioctl(&self, _cmd: u64, _data: &mut [u8], _flag: i32) -> Result<bool, Errno> {
            Ok(false)
        }

        fn mmap(&self, off: i64, _prot: i32) -> Option<u64> {
            u64::try_from(off).ok().map(|off| 0x4000_0000 + off)
        }

        fn alloc_screen(&self, _type_: &'static WsscreenDescr) -> Result<NewScreen, Errno> {
            Ok(NewScreen {
                ops: Box::new(Grid(self.0.grid)),
                ccol: 0,
                crow: 0,
                defattr: attr(7, 0, 0),
            })
        }

        fn show_screen(
            &self,
            ops: &dyn WsEmulOps,
            _waitok: bool,
            cb: Option<WsSwitchCb>,
        ) -> Result<(), Errno> {
            self.0.shown.store(addr(ops), Ordering::Relaxed);
            if self.0.defer.load(Ordering::Relaxed) {
                *self.0.pending.lock().unwrap() = cb;
                return Err(Errno::EAGAIN);
            }
            Ok(())
        }

        fn has_load_font(&self) -> bool {
            true
        }

        fn load_font(
            &self,
            _ops: Option<&dyn WsEmulOps>,
            _font: &mut WsdisplayFont,
            _glyphs: Option<MArray<u8>>,
        ) -> Result<(), Errno> {
            Ok(())
        }

        fn has_getchar(&self) -> bool {
            true
        }

        fn getchar(&self, row: i32, col: i32) -> Result<WsdisplayCharcell, Errno> {
            let s = self.0.grid.lock();
            let (r, c) = (usize::try_from(row), usize::try_from(col));
            match (r, c) {
                (Ok(r), Ok(c)) if r < s.rows && c < s.cols => {
                    let (uc, attr) = s.cell(r, c);
                    Ok(WsdisplayCharcell { uc, attr })
                }
                _ => Err(Errno::EINVAL),
            }
        }
    }

    /// The task queue of every test display (its worker a host thread).
    fn taskq() -> TaskqRef {
        static TQ: OnceLock<TaskqRef> = OnceLock::new();
        TQ.get_or_init(|| taskq_create(b"wsdisptest", 1, IPL_TTY, 0).unwrap())
            .clone()
    }

    /// The screen types of the test displays: `fake`, the grid's size, and a bigger `big`.
    fn types() -> &'static [&'static WsscreenDescr] {
        static TYPES: OnceLock<&'static [&'static WsscreenDescr]> = OnceLock::new();
        TYPES.get_or_init(|| {
            let fake: &'static WsscreenDescr =
                Box::leak(Box::new(descr(ROWS, COLS, WSSCREEN_WSCOLORS)));
            let mut big = descr(2 * ROWS, 2 * COLS, WSSCREEN_WSCOLORS);
            big.name = [0; 16];
            big.name[..3].copy_from_slice(b"big");
            let big: &'static WsscreenDescr = Box::leak(Box::new(big));
            Box::leak(Box::new([fake, big]))
        })
    }

    /// Display `unit` with screens 0 .. `n` of type `fake` (vt100), screen 0 focused, all
    /// drawing on one fake grid, entered in the display table (the USL tests' too).
    pub(crate) struct Fixture {
        pub(crate) sc: MArc<Sc>,
        st: &'static State,
    }

    impl Fixture {
        pub(crate) fn new(unit: i32, n: i32) -> Self {
            testutil::install();
            let st: &'static State = Box::leak(Box::new(State {
                grid: Box::leak(Box::new(FakeScreen::new(ROWS, COLS))),
                shown: AtomicUsize::new(0),
                defer: AtomicBool::new(false),
                pending: Mutex::new(None),
            }));
            let mut xname = [0u8; 16];
            let name = format!("wsdisplay{unit}");
            xname[..name.len()].copy_from_slice(name.as_bytes());
            let burner = MBox::new(M_DEVBUF, M_WAITOK, Timeout::unset()).unwrap();
            let sc = MArc::new(M_DEVBUF, M_WAITOK, Sc::new(xname, unit, burner)).unwrap();
            assert!(sc.accessops.set(Box::new(FakeDisplay(st))).is_ok());
            assert!(sc.scrdata.set(types()).is_ok());
            assert!(sc.taskq.set(taskq()).is_ok());
            sc.resumescreen
                .store(WSDISPLAY_NULLSCREEN, Ordering::Relaxed);
            displays_enter(unit, MArc::erase(sc.clone()));
            for i in 0..n {
                assert_eq!(
                    wsdisplay_addscreen(&sc, i, Some(b"fake"), None),
                    Ok(()),
                    "{i}"
                );
            }
            Self { sc, st }
        }

        pub(crate) fn scr(&self, idx: i32) -> MArc<WsScreen<Kg>> {
            self.sc.scr(idx).expect("screen")
        }

        /// Writes `text` at the start of `row` of the grid.
        fn put(&self, row: usize, text: &[u8]) {
            let mut s = self.st.grid.lock();
            for (i, &c) in text.iter().enumerate() {
                s.cells[row * COLS + i].0 = u32::from(c);
            }
        }

        /// The attribute of the cell at `pos`.
        fn attr(&self, pos: usize) -> u32 {
            self.st.grid.lock().cells[pos].1
        }

        /// The copy buffer up to its NUL.
        fn copied(&self) -> Vec<u8> {
            let buf = self.sc.copybuffer.lock().clone().expect("copy buffer");
            buf.iter()
                .map(|b| b.load(Ordering::Relaxed))
                .take_while(|&b| b != 0)
                .collect()
        }
    }

    #[test]
    fn the_output_queue_drains_whole_runs_in_pieces() {
        testutil::install();
        let q: &'static Clist = Box::leak(Box::new(Clist::new()));
        q.clalloc(2048, false);
        let data: Vec<u8> = (0..1500u32).map(|i| (i % 251) as u8).collect();
        assert_eq!(q.b_to_q(&data), 0);
        let mut buf = [0u8; OUTQ_CHUNK];
        // the whole contiguous run, in three pieces of at most 512
        let mut seen = Vec::new();
        let mut pieces = 0;
        let mut all = |b: &[u8]| {
            pieces += 1;
            seen.extend_from_slice(b);
            b.len() as u32
        };
        assert!(outq_run(q, &mut buf, &mut all));
        assert_eq!((pieces, &seen[..]), (3, &data[..]));
        assert_eq!(q.c_cc.get(), 0);
        // an emulation that stops early: the rest stays queued, and the run says so
        assert_eq!(q.b_to_q(&data), 0);
        let mut first = true;
        let mut part = |b: &[u8]| {
            if first {
                first = false;
                b.len() as u32
            } else {
                10
            }
        };
        assert!(!outq_run(q, &mut buf, &mut part));
        assert_eq!(q.c_cc.get(), 1500 - 512 - 10);
        // wrapped: the run up to the ring's end (in two pieces), then the start
        q.ndflush(1500 - 522 - 100);
        let tail: Vec<u8> = (0..1000u32).map(|i| (i % 13) as u8).collect();
        assert_eq!(q.b_to_q(&tail), 0);
        let mut seen = Vec::new();
        let mut take = |b: &[u8]| {
            seen.extend_from_slice(b);
            b.len() as u32
        };
        assert!(outq_run(q, &mut buf, &mut take));
        assert!(q.c_cc.get() > 0, "the ring wrapped");
        assert!(outq_run(q, &mut buf, &mut take));
        assert_eq!(q.c_cc.get(), 0);
        let mut want = data[1400..].to_vec();
        want.extend_from_slice(&tail);
        assert_eq!(seen, want);
        q.clfree();
    }

    /// `d_tty` and `d_mmap` of the switch's row are the screen's tty and, in graphics mode,
    /// the display's mapping.
    #[test]
    fn the_row_answers_the_screens_tty_and_maps() {
        static ROW: WsdisplayDev<Kg> = WsdisplayDev::NEW;
        let f = Fixture::new(20, 1);
        let row: &dyn CharDevice<Kg> = &ROW;
        let dev = makedev(12, wsdisplayminor(20, 0));
        let scr = f.scr(0);
        let tp = row.tty(dev).expect("the screen's tty");
        assert!(core::ptr::eq(&*tp, &*scr.tty));
        assert_eq!(row.mmap(dev, 0x1000, 0), None, "a text screen");
        scr.flags_set(SCR_GRAPHICS);
        assert_eq!(row.mmap(dev, 0x1000, 0), Some(Paddr::new(0x4000_1000)));
    }

    #[test]
    fn minor_numbers() {
        let dev = makedev(12, wsdisplayminor(1, 3));
        assert_eq!(wsdisplayminor(1, 3), 0x103);
        assert_eq!(wsdisplayunit(dev), 1);
        assert_eq!(wsdisplayscreen(dev), 3);
        assert!(!iswsdisplayctl(dev));
        assert!(iswsdisplayctl(makedev(12, wsdisplayminor(0, 255))));
    }

    #[test]
    fn screen_types_are_picked_by_name() {
        let list = types();
        let first = wsdisplay_screentype_pick(list, None).expect("default");
        assert!(ptr::eq(first, list[0]));
        let pick = |n: &[u8]| wsdisplay_screentype_pick(list, Some(n)).map(ptr::from_ref);
        assert_eq!(pick(b""), Some(ptr::from_ref(first)));
        assert_eq!(pick(b"fake\0junk"), Some(ptr::from_ref(first)));
        assert_eq!(pick(b"big"), Some(ptr::from_ref(list[1])));
        assert_eq!(pick(b"80x25"), None);
    }

    #[test]
    fn switching_screens_moves_the_focus() {
        let f = Fixture::new(0, 3);
        let sc = &*f.sc;
        assert_eq!(wsdisplay_getactivescreen(sc), 0);
        assert_eq!(
            f.st.shown.load(Ordering::Relaxed),
            addr(f.scr(0).dconf().ops),
            "the first screen added is shown"
        );

        assert_eq!(wsdisplay_switch(sc, 2, true), Ok(()));
        assert_eq!(wsdisplay_getactivescreen(sc), 2);
        assert_eq!(
            f.st.shown.load(Ordering::Relaxed),
            addr(f.scr(2).dconf().ops)
        );
        assert!(!sc.flag(SC_SWITCHPENDING));

        // Already there: nothing to show.
        f.st.shown.store(0, Ordering::Relaxed);
        assert_eq!(wsdisplay_switch(sc, 2, true), Ok(()));
        assert_eq!(f.st.shown.load(Ordering::Relaxed), 0);

        assert_eq!(wsdisplay_switch(sc, 5, true), Err(Errno::ENXIO));
        assert_eq!(
            wsdisplay_switch(sc, WSDISPLAY_MAXSCREEN, true),
            Err(Errno::EINVAL)
        );
        assert_eq!(wsdisplay_switch(sc, -2, true), Err(Errno::EINVAL));

        // A switch pending elsewhere refuses another one.
        sc.set_flag(SC_SWITCHPENDING);
        assert_eq!(wsdisplay_switch(sc, 0, true), Err(Errno::EBUSY));
        sc.clr_flag(SC_SWITCHPENDING);

        // A screen in graphics mode cannot be saved (WSDISPLAY_COMPAT_USL).
        f.scr(2).flags_set(SCR_GRAPHICS);
        let r = wsdisplay_switch(sc, 0, true);
        if cfg!(feature = "wsdisplay_compat_usl") {
            assert_eq!(r, Err(Errno::EBUSY));
            assert_eq!(wsdisplay_getactivescreen(sc), 2);
        } else {
            assert_eq!(r, Ok(()));
        }
        assert!(!sc.flag(SC_SWITCHPENDING));
    }

    #[test]
    fn a_display_may_finish_a_switch_later() {
        let f = Fixture::new(1, 3);
        let sc = &*f.sc;
        f.st.defer.store(true, Ordering::Relaxed);

        // show_screen answers EAGAIN: the switch is pending, the focus not moved yet.
        assert_eq!(wsdisplay_switch(sc, 1, true), Ok(()));
        assert!(sc.flag(SC_SWITCHPENDING));
        assert_eq!(wsdisplay_getactivescreen(sc), 0);
        // The focused screen asked for: nothing to do, before the pending test (the C's
        // order); another one: busy.
        assert_eq!(wsdisplay_switch(sc, 0, true), Ok(()));
        assert_eq!(wsdisplay_switch(sc, 2, true), Err(Errno::EBUSY));

        // The display finishes: the focus moves and the switch ends.
        let cb = f.st.pending.lock().unwrap().take().expect("a callback");
        assert_eq!(cb.call(Ok(()), true), Ok(()));
        assert_eq!(wsdisplay_getactivescreen(sc), 1);
        assert!(!sc.flag(SC_SWITCHPENDING));

        // The display fails the next one: the old screen is shown again.
        assert_eq!(wsdisplay_switch(sc, 0, true), Ok(()));
        let cb = f.st.pending.lock().unwrap().take().expect("a callback");
        f.st.defer.store(false, Ordering::Relaxed);
        assert_eq!(cb.call(Err(Errno::EIO), true), Ok(()));
        assert_eq!(wsdisplay_getactivescreen(sc), 1);
        assert_eq!(
            f.st.shown.load(Ordering::Relaxed),
            addr(f.scr(1).dconf().ops)
        );
        assert!(!sc.flag(SC_SWITCHPENDING));

        // A step called with no switch pending refuses.
        assert_eq!(cb.call(Ok(()), true), Err(Errno::EINVAL));
    }

    #[test]
    fn screen_state_for_the_usl_ioctls() {
        let f = Fixture::new(2, 2);
        let sc = &*f.sc;
        assert_eq!(wsdisplay_maxscreenidx(sc), 11);
        assert_eq!(wsdisplay_screenstate(sc, 0), Ok(()));
        f.scr(1).flags_set(SCR_OPEN);
        assert_eq!(wsdisplay_screenstate(sc, 1), Err(Errno::EBUSY));
        assert_eq!(wsdisplay_screenstate(sc, 2), Err(Errno::ENXIO));
        assert_eq!(wsdisplay_screenstate(sc, 12), Err(Errno::EINVAL));

        let mut sd = WsdisplayAddscreendata {
            idx: -1,
            ..WsdisplayAddscreendata::default()
        };
        assert_eq!(wsdisplay_getscreen(sc, &mut sd), Ok(()));
        assert_eq!(sd.idx, 0);
        assert_eq!(cstr(&sd.screentype), "fake");
        assert_eq!(cstr(&sd.emul), "vt100");

        // The index taken: EBUSY; out of range: EINVAL; an unknown type: ENXIO.
        assert_eq!(wsdisplay_addscreen(sc, 1, None, None), Err(Errno::EBUSY));
        assert_eq!(
            wsdisplay_addscreen(sc, WSDISPLAY_MAXSCREEN, None, None),
            Err(Errno::EINVAL)
        );
        assert_eq!(
            wsdisplay_addscreen(sc, 5, Some(b"80x25"), None),
            Err(Errno::ENXIO)
        );
        assert_eq!(
            wsdisplay_addscreen(sc, 5, None, Some(b"nosuchemul")),
            Err(Errno::ENXIO)
        );
        assert!(sc.scr(5).is_none());
    }

    /// A display driver's `WSDISPLAYIO_GETPARAM`/`SETPARAM` through [`ws_param_ioctl`]: not
    /// the driver's without a hook (the C's -1), the hook's answer written back over the
    /// request (also on its error, as the C's hook writes through the pointer), `EINVAL` for
    /// a request too short.
    #[test]
    fn driver_param_ioctl() {
        fn bright(dp: &mut WsdisplayParam) -> Result<(), Errno> {
            if dp.param != 1 {
                dp.curval = -1;
                return Err(Errno::ENOTTY);
            }
            dp.curval = 42;
            Ok(())
        }
        let mut data = [0u8; size_of::<WsdisplayParam>()];
        let q = WsdisplayParam {
            param: 1,
            ..Default::default()
        };
        assert_eq!(ioctl_ret(&mut data, &q), Ok(()));
        assert_eq!(ws_param_ioctl(None, &mut data), Ok(false));
        assert_eq!(ioctl_arg::<WsdisplayParam>(&data), Ok(q));

        assert_eq!(ws_param_ioctl(Some(bright), &mut data), Ok(true));
        assert_eq!(ioctl_arg::<WsdisplayParam>(&data).map(|d| d.curval), Ok(42));

        let q = WsdisplayParam {
            param: 2,
            ..Default::default()
        };
        assert_eq!(ioctl_ret(&mut data, &q), Ok(()));
        assert_eq!(ws_param_ioctl(Some(bright), &mut data), Err(Errno::ENOTTY));
        assert_eq!(ioctl_arg::<WsdisplayParam>(&data).map(|d| d.curval), Ok(-1));

        assert_eq!(
            ws_param_ioctl(Some(bright), &mut [0u8; 3]),
            Err(Errno::EINVAL)
        );
    }

    #[test]
    fn display_ioctls() {
        let f = Fixture::new(3, 1);
        let (sc, scr) = (&*f.sc, f.scr(0));

        let mut mode = [0u8; 4];
        assert_eq!(
            wsdisplay_internal_ioctl(sc, &scr, WSDISPLAYIO_GMODE, &mut mode, 0, None),
            Ok(true)
        );
        assert_eq!(ioctl_arg::<u32>(&mode), Ok(WSDISPLAYIO_MODE_EMUL));
        scr.flags_set(SCR_GRAPHICS | SCR_DUMBFB);
        let _ = wsdisplay_internal_ioctl(sc, &scr, WSDISPLAYIO_GMODE, &mut mode, 0, None);
        assert_eq!(ioctl_arg::<u32>(&mode), Ok(WSDISPLAYIO_MODE_DUMBFB));

        // Setting the mode needs the descriptor open for writing.
        assert_eq!(
            wsdisplay_internal_ioctl(sc, &scr, WSDISPLAYIO_SMODE, &mut mode, 0, None),
            Err(Errno::EACCES)
        );

        let mut st = [0u8; size_of::<WsdisplayScreentype>()];
        assert_eq!(
            wsdisplay_internal_ioctl(sc, &scr, WSDISPLAYIO_GETSCREENTYPE, &mut st, 0, None),
            Ok(true)
        );
        let st: WsdisplayScreentype = ioctl_arg(&st).unwrap();
        assert_eq!((st.nidx, st.ncols, st.nrows), (2, COLS as i32, ROWS as i32));
        assert_eq!(cstr(&st.name), "fake");

        let mut et = [0u8; size_of::<WsdisplayEmultype>()];
        let d = WsdisplayEmultype {
            idx: 100,
            ..Default::default()
        };
        assert_eq!(ioctl_ret(&mut et, &d), Ok(()));
        assert_eq!(
            wsdisplay_internal_ioctl(sc, &scr, WSDISPLAYIO_GETEMULTYPE, &mut et, 0, None),
            Err(Errno::EINVAL)
        );

        // A request too short for its argument.
        assert_eq!(
            wsdisplay_internal_ioctl(sc, &scr, WSDISPLAYIO_GMODE, &mut [0u8; 2], 0, None),
            Err(Errno::EINVAL)
        );

        // Not the display's, and the fake driver has no ioctl: the C's -1.
        assert_eq!(
            wsdisplay_internal_ioctl(sc, &scr, WSDISPLAYIO_GTYPE, &mut mode, 0, None),
            Ok(false)
        );
    }

    #[test]
    fn the_display_table_grows_and_keeps_its_slots() {
        let a = Fixture::new(40, 0);
        assert!(wsdisplay_sc::<Kg>(40).is_some_and(|sc| MArc::ptr_eq(&sc, &a.sc)));
        let b = Fixture::new(77, 0);
        assert!(wsdisplay_sc::<Kg>(77).is_some_and(|sc| MArc::ptr_eq(&sc, &b.sc)));
        assert!(
            wsdisplay_sc::<Kg>(40).is_some_and(|sc| MArc::ptr_eq(&sc, &a.sc)),
            "the slots moved into the grown table"
        );
        displays_leave(77);
        assert!(wsdisplay_sc::<Kg>(77).is_none());
        assert!(wsdisplay_sc::<Kg>(-1).is_none());
        assert!(wsdisplay_sc::<Kg>(100_000).is_none());
    }

    #[test]
    fn the_copy_buffer_is_kept_when_big_enough_and_replaced_wiped_when_not() {
        let f = Fixture::new(4, 1);
        let sc = &*f.sc;
        // As big as the biggest screen type: (2 * COLS + 1) * 2 * ROWS.
        let first = sc.copybuffer.lock().clone().expect("a buffer");
        assert_eq!(first.len(), (2 * COLS + 1) * 2 * ROWS);
        first[0].store(b'x', Ordering::Relaxed);
        allocate_copybuffer(sc);
        let kept = sc.copybuffer.lock().clone().expect("a buffer");
        assert!(MArc::ptr_eq(&first, &kept), "big enough: kept");
        assert_eq!(kept[0].load(Ordering::Relaxed), 0, "and emptied");

        // A smaller buffer is replaced, and the old one wiped.
        let small = MArc::new(
            M_DEVBUF,
            M_WAITOK,
            MArray::new(M_DEVBUF, M_WAITOK, 3, |_| AtomicU8::new(b'y')).unwrap(),
        )
        .unwrap();
        *sc.copybuffer.lock() = Some(small.clone());
        allocate_copybuffer(sc);
        let new = sc.copybuffer.lock().clone().expect("a buffer");
        assert_eq!(new.len(), (2 * COLS + 1) * 2 * ROWS);
        assert!(small.iter().all(|b| b.load(Ordering::Relaxed) == 0));
    }

    #[test]
    fn word_selection_is_inverted_copied_and_removed() {
        let f = Fixture::new(5, 1);
        let scr = f.scr(0);
        let sel = Sel::new(&f.sc, &scr).expect("a view");
        f.put(0, b"hello world");
        let orig: Vec<u32> = (0..6).map(|p| f.attr(p)).collect();

        sel.ms.mouse.set(1); // on the 'e'
        mouse_copy_word(&sel);
        assert_eq!((sel.ms.cpy_start.get(), sel.ms.cpy_end.get()), (0, 4));
        // Inverted: fg and bg swapped, with WSATTR_WSCOLORS.
        for (pos, &o) in orig.iter().enumerate().take(5) {
            let (fg, bg) = ((o >> 24) as i32, ((o >> 16) & 0xff) as i32);
            assert_eq!(f.attr(pos), attr(bg, fg, WSATTR_WSCOLORS), "{pos}");
        }
        assert_eq!(f.attr(5), orig[5]);

        mouse_copy_selection(&sel);
        assert_eq!(f.copied(), b"hello");

        mouse_copy_end(&sel);
        remove_selection(&sel);
        for (pos, &o) in orig.iter().enumerate().take(5) {
            // Inverted back: the original colours.
            assert_eq!(f.attr(pos) & 0xffff_0000, o & 0xffff_0000, "{pos}");
        }
        assert!(!sel.ms.isset(SEL_EXISTS));
    }

    #[test]
    fn line_selection_ends_with_a_carriage_return() {
        let f = Fixture::new(6, 1);
        let scr = f.scr(0);
        let sel = Sel::new(&f.sc, &scr).expect("a view");
        f.put(1, b"hello world");

        sel.ms.mouse.set(COLS as u32 + 3); // row 1
        mouse_copy_line(&sel);
        assert_eq!(
            (sel.ms.cpy_start.get(), sel.ms.cpy_end.get()),
            (COLS as u32, 2 * COLS as u32 - 1)
        );
        mouse_copy_selection(&sel);
        assert_eq!(f.copied(), b"hello world\r");
    }

    #[test]
    fn mouse_motion_stays_on_the_grid() {
        let f = Fixture::new(7, 1);
        let scr = f.scr(0);
        let sel = Sel::new(&f.sc, &scr).expect("a view");
        sel.ms.mouse.set(0);
        mouse_moverel(&sel, 3, 1);
        assert_eq!(sel.ms.mouse.get(), COLS as u32 + 3);
        assert!(sel.ms.isset(MOUSE_VISIBLE));
        mouse_moverel(&sel, 1000, 1000);
        assert_eq!(sel.ms.mouse.get(), (ROWS * COLS - 1) as u32);
        mouse_moverel(&sel, -1000, -1000);
        assert_eq!(sel.ms.mouse.get(), 0);
        mouse_hide(&sel);
        assert!(!sel.ms.isset(MOUSE_VISIBLE));

        // A screen being switched away from loses its cursor.
        mouse_moverel(&sel, 2, 0);
        assert!(sel.ms.isset(MOUSE_VISIBLE));
        mouse_remove(&f.sc, &scr);
        assert!(!sel.ms.isset(MOUSE_VISIBLE));
    }

    #[test]
    fn mouse_deltas_at_the_int_limits_stop_at_the_edges() {
        let f = Fixture::new(9, 1);
        let scr = f.scr(0);
        let sel = Sel::new(&f.sc, &scr).expect("a view");
        let (cols, rows) = (COLS as u32, ROWS as u32);
        let at = |col: u32, row: u32| row * cols + col;
        let moved = |type_: u32, value: i32| {
            motion_event(&sel, type_, value);
            sel.ms.mouse.get()
        };

        // From inside the screen, each limit on each axis stops at that edge.
        sel.ms.mouse.set(at(5, 2));
        assert_eq!(moved(WSCONS_EVENT_MOUSE_DELTA_X, i32::MAX), at(cols - 1, 2));
        assert_eq!(moved(WSCONS_EVENT_MOUSE_DELTA_X, i32::MIN), at(0, 2));
        // The vertical delta is negated: `INT_MAX` moves up, `INT_MIN` (whose negation no
        // `int` holds) down.
        assert_eq!(moved(WSCONS_EVENT_MOUSE_DELTA_Y, i32::MAX), at(0, 0));
        assert_eq!(moved(WSCONS_EVENT_MOUSE_DELTA_Y, i32::MIN), at(0, rows - 1));

        // From the edge already reached, the same limit keeps the pointer there.
        sel.ms.mouse.set(at(cols - 1, rows - 1));
        assert_eq!(
            moved(WSCONS_EVENT_MOUSE_DELTA_X, i32::MAX),
            at(cols - 1, rows - 1)
        );
        assert_eq!(
            moved(WSCONS_EVENT_MOUSE_DELTA_Y, i32::MIN),
            at(cols - 1, rows - 1)
        );
        sel.ms.mouse.set(at(0, 0));
        assert_eq!(moved(WSCONS_EVENT_MOUSE_DELTA_X, i32::MIN), at(0, 0));
        assert_eq!(moved(WSCONS_EVENT_MOUSE_DELTA_Y, i32::MAX), at(0, 0));

        // An ordinary step still moves one cell.
        assert_eq!(moved(WSCONS_EVENT_MOUSE_DELTA_X, 1), at(1, 0));
        assert_eq!(moved(WSCONS_EVENT_MOUSE_DELTA_Y, -1), at(1, 1));
    }

    #[test]
    fn a_whole_screen_selection_fills_the_buffer_and_stops_at_its_end() {
        let f = Fixture::new(10, 1);
        let scr = f.scr(0);
        let sel = Sel::new(&f.sc, &scr).expect("a view");
        // The buffer of a display whose largest screen type is this one: `(cols + 1) * rows`.
        let buf = MArc::new(
            M_DEVBUF,
            M_WAITOK,
            MArray::new(M_DEVBUF, M_WAITOK, (COLS + 1) * ROWS, |_| AtomicU8::new(0)).unwrap(),
        )
        .unwrap();
        *f.sc.copybuffer.lock() = Some(buf.clone());
        for row in 0..ROWS {
            f.put(row, &[b'x'; COLS]);
        }

        sel.ms.cpy_start.set(0);
        sel.ms.cpy_end.set((ROWS * COLS - 1) as u32);
        mouse_copy_selection(&sel);

        // Every line with its carriage return, the last in the buffer's last byte; the C's
        // NUL one byte past the buffer is not written, and the copy ends at the buffer's end.
        let mut want = Vec::new();
        for _ in 0..ROWS {
            want.extend_from_slice(&[b'x'; COLS]);
            want.push(b'\r');
        }
        assert_eq!(buf.len(), want.len());
        assert_eq!(f.copied(), want);
    }

    #[test]
    fn a_font_of_a_negative_count_or_a_wrapping_range_is_refused() {
        let f = Fixture::new(11, 1);
        let ldfont = |firstchar: i32, numchars: i32| {
            let d = WsdisplayFont {
                firstchar,
                numchars,
                fontheight: 64,
                stride: 8,
                ..Default::default()
            };
            let mut data = [0u8; size_of::<WsdisplayFont>()];
            ioctl_ret(&mut data, &d).unwrap();
            wsdisplay_cfg_ioctl(&f.sc, WSDISPLAYIO_LDFONT, &mut data, 0, None)
        };

        // The C's `int` sum of `INT_MIN` and `INT_MIN + 64` wraps to 64, which holds '?',
        // and its `u_int` size wraps to 32768 bytes: refused here for the negative count.
        assert_eq!(ldfont(i32::MIN, i32::MIN + 64), Err(Errno::EINVAL));
        assert_eq!(ldfont(i32::MIN, -1), Err(Errno::EINVAL));
        assert_eq!(ldfont(0, -1), Err(Errno::EINVAL));
        // The C's own tests: no '?' in the range, too many characters.
        assert_eq!(ldfont(i32::from(b'?') + 1, 10), Err(Errno::EINVAL));
        assert_eq!(ldfont(0, i32::from(b'?')), Err(Errno::EINVAL));
        assert_eq!(ldfont(0, 65537), Err(Errno::EINVAL));
        // A font that holds '?' passes the checks and goes on to copy its glyphs in.
        assert_ne!(ldfont(i32::from(b' '), 95), Err(Errno::EINVAL));
    }

    #[test]
    fn character_classes_follow_xterm() {
        assert_eq!(char_class(u32::from(b'a')), 48);
        assert_eq!(char_class(u32::from(b'7')), 48);
        assert_eq!(char_class(u32::from(b'_')), 48);
        assert_eq!(char_class(u32::from(b' ')), 32);
        assert_eq!(char_class(u32::from(b'\t')), 32);
        assert_eq!(char_class(u32::from(b'[')), 91);
        assert_eq!(char_class(0x7f), 1);
        assert_eq!(char_class(0xd7), 216);
        assert_eq!(
            char_class(0x100 | u32::from(b'a')),
            48,
            "only the low byte counts"
        );
    }

    #[test]
    fn brightness_steps_of_five_percent() {
        let dp = |min, max, curval| WsdisplayParam {
            param: WSDISPLAYIO_PARAM_BRIGHTNESS,
            min,
            max,
            curval,
            ..WsdisplayParam::default()
        };
        assert_eq!(brightness_step(&dp(0, 100, 50), 1), 55);
        assert_eq!(brightness_step(&dp(0, 100, 98), 1), 100);
        assert_eq!(brightness_step(&dp(0, 100, 3), -1), 0);
        assert_eq!(brightness_step(&dp(0, 10, 5), 1), 6, "at least one step");
        assert_eq!(brightness_step(&dp(0, 100, 40), 0), 40);
    }

    #[test]
    fn emulation_callbacks_ignore_a_screen_in_graphics_mode() {
        let f = Fixture::new(8, 1);
        let scr = f.scr(0);
        scr.flags_set(SCR_GRAPHICS);
        scr.input(b"\x1b[0n");
        scr.bell();
        assert_eq!(scr.tty().t_rawq.c_cc.get(), 0);
    }

    #[test]
    fn names_are_cut_like_strlcpy() {
        let mut dst = [0xffu8; 4];
        strlcpy_into(&mut dst, b"vt100");
        assert_eq!(&dst, b"vt1\0");
        strlcpy_into(&mut dst, b"a");
        assert_eq!(&dst, b"a\0\0\0");
        strlcpy_into(&mut dst, b"ab\0cd");
        assert_eq!(&dst, b"ab\0\0");
    }

    /// The flags and constants `wsdisplay.c` and `wsmoused.h` define, and both GENERICs'
    /// `WSDISPLAY_DEFAULTSCREENS`, against the C.
    #[test]
    #[ignore = "needs OPENBSD_SRC"]
    fn constants_match_the_c_sources() {
        let defs = crate::reftest::defines("sys/dev/wscons/wsdisplay.c");
        crate::reftest::assert_defines!(defs;
            SCR_OPEN,
            SCR_WAITACTIVE,
            SCR_GRAPHICS,
            SCR_DUMBFB,
            MOUSE_VISIBLE,
            SEL_EXISTS,
            SEL_IN_PROGRESS,
            SEL_EXT_AFTER,
            BLANK_TO_EOL,
            SEL_BY_CHAR,
            SEL_BY_WORD,
            SEL_BY_LINE,
            SC_SWITCHPENDING,
            SC_PASTE_AVAIL,
        );
        let defs = crate::reftest::defines("sys/dev/wscons/wsmoused.h");
        crate::reftest::assert_defines!(defs;
            NO_BORDER,
            BORDER,
            MOUSE_COPY_BUTTON,
            MOUSE_PASTE_BUTTON,
            MOUSE_EXTEND_BUTTON,
        );
        let defs = crate::reftest::defines("sys/dev/wscons/wsdisplayvar.h");
        crate::reftest::assert_defines!(defs;
            WSDISPLAY_MAXSCREEN,
            WSDISPLAY_NULLSCREEN,
            WSDISPLAY_SCROLL_BACKWARD,
            WSDISPLAY_SCROLL_FORWARD,
            WSDISPLAY_SCROLL_RESET,
        );
        for arch in ["amd64", "arm64"] {
            let path = crate::reftest::openbsd_src().join(format!("sys/arch/{arch}/conf/GENERIC"));
            let text = std::fs::read_to_string(path).unwrap();
            let want = format!("WSDISPLAY_DEFAULTSCREENS={WSDISPLAY_DEFAULTSCREENS}");
            assert!(
                text.lines()
                    .any(|l| l.starts_with("option") && l.contains(&want)),
                "{arch}"
            );
        }
    }
}
/* </TESTS> */
