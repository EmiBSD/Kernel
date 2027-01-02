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
 * Keysym translator:
 * Contributed to The NetBSD Foundation by Juergen Hannken-Illjes.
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
 *	@(#)kbd.c	8.2 (Berkeley) 10/30/93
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
//! `wskbd(4)`: the wscons keyboard driver (`wskbd* at ukbd? mux 1`, `/dev/wskbd*`), with
//! `<dev/wscons/wskbdvar.h>`'s interface between a keyboard driver and wskbd. Translates
//! incoming key codes to keysyms or to `wscons_event`s and passes them up to the
//! appropriate reader.
//!
//! Upstream: sys/dev/wscons/wskbd.c @ 3ce1f3f79392
//! Upstream: sys/dev/wscons/wskbdvar.h @ 3ce1f3f79392
//! LZ: sys/dev/wscons/wskbd.rs@e8249449d905
//! LZ: sys/dev/wscons/wskbdvar.rs@e8249449d905
//!
//! A keyboard driver (`ukbd(4)` through `hidkbd`) attaches a `wskbd` child with a
//! [`WsKbdArgs`] and calls [`wskbd_input`] with each key press and release. While nobody
//! has the keyboard open as `/dev/wskbdN` (`sc_translating`), [`wskbd_translate`] turns the
//! key code into keysyms through the layout's keymap (`wskbdutil`), with the modifiers,
//! Caps and Num Lock, the compose key and dead accents, the control and meta mappings, and
//! the commands (`KS_Cmd_Screen*`, scrollback, ...), and hands the keysyms to the display
//! the keyboard is the input of (`wsdisplay_kbdinput`), repeating a held key
//! (`wskbd_repeat`). A keyboard joins the mux its `mux` locator names (`mux 1`, the one
//! `wsdisplay0` attaches to), which connects it to the mux's display; opened directly or
//! through an opened mux, it delivers raw [`WsconsEvent`]s to the reader's queue instead
//! ([`wskbd_deliver_event`]). The console keyboard ([`wskbd_cnattach`]) feeds the console's
//! `cngetc` by polling.
//!
//! Uncalled until the image flips to the kernel's wscons (N7.9b5): `bsd`'s copy is the one
//! that runs until then (U59).
//!
//! ## Deviations
//! - The kernel configuration is GENERIC's on arm64: `NWSDISPLAY > 0`, `NWSMUX > 0`,
//!   `NAUDIO > 0`, `DDB`, `SUSPEND`, `HAVE_BURNER_SUPPORT` and `HAVE_SCROLLBACK_SUPPORT`,
//!   option `WSDISPLAY_COMPAT_RAWKBD` as the cargo feature `wsdisplay_compat_rawkbd`; the
//!   `#if NWSMUX == 0` path of `wskbd_attach` (wskbd0 bound to wsdisplay0 without a mux) is
//!   not compiled, as in the C.
//! - `KS_Cmd_Sleep` (`SUSPEND`) reports the visible stub `unported!("request_sleep")`:
//!   `subr_suspend.c` is not ported. The key is still consumed (inherited from LZ).
//! - `KS_Cmd_KbdReset` is a command of the machines whose `machdep` has [`KBD_RESET`]: amd64 (the
//!   C's `#if defined(__i386__) || defined(__amd64__)`, `wskbd.c:1634-1650`). On arm64 the
//!   keysym falls to the end of `internal_command` and is not consumed, as the C preprocessed for
//!   it. LZ consumed it there (closed here).
//! - `change_displayparam` gives up on any error of the parameter's read, where the C goes
//!   on after any error but `EINVAL` with `dp` uninitialised but for `param`
//!   (`wskbd.c:1497-1500`: a display whose driver answers -1 then had its stack's garbage
//!   written back); and its step is taken without overflow, where the C's `dp.curval +=
//!   updown` overflows an `int` at `INT_MAX` (`wskbd.c:1502`).
//! - `wskbd_attach`, when the mux's layout (taken for a driver's default one) does not
//!   load, falls back to the driver's own layout, as its message says, and panics when that
//!   does not load either; the C's fallback sets the mux's layout again and loops for ever
//!   printing the message (`wskbd.c:451-471`).
//! - `wskbd_detach` posts its wake-up event only when the reader's queue has room, and the
//!   event is zeroed: the C bumps `ws_put` blind (`wskbd.c:654-655`), which hands the reader
//!   a stale slot and, on a full queue, makes the queue look empty. It also takes the repeat
//!   timeout and the two tasks off their queues before the softc goes, which the C does not
//!   (a pending backlight or brightness task ran on a freed softc).
//! - The keyboard backlight task's arithmetic is the C's intent in 64 bits: the C's
//!   `u_int` sums wrap where the driver's range is inverted (`wskbd.c:1955-1960`).
//! - `wskbd_debugger` of a console keyboard whose console routines are gone
//!   (`wskbd_cndetach` ran) asks for the debugger through `console_break()`, where the C
//!   dereferences the cleared `t_consops` (`wskbd.c:1920-1922`).
//! - An audio key typed on the console keyboard before it attaches (polled through
//!   `wskbd_cngetc`, no softc yet) is consumed with the cookie 0, where the C reads
//!   `sc->sc_audiocookie` through the NULL `t_sc` (`wskbd.c:1820-1831`).
//! - The compose LED (`WSKBD_LED_COMPOSE`, `MOD_COMPOSE`) is lit while a compose sequence
//!   or a dead accent waits for its keys, and goes off when it ends (composed, or left for
//!   AltGr). The C never lights it: it starts the sequence with `update_modifier(id, 1, 0,
//!   MOD_COMPOSE)`, the 1 being `WSCONS_EVENT_KEY_UP`, which clears the modifier
//!   (`wskbd.c:1850`, `:1857`), and ends it with the type 0, which clears it too (`:1883`).
//!   What userland sees: `WSKBDIO_GETLEDS` reports `WSKBD_LED_COMPOSE` during a sequence,
//!   and a keyboard with that LED shows it (OPENBSD_BUGS, row 23, the user's
//!   decision of 2026-12-11).
//! - `WSKBD_DEBUG`'s `DPRINTF`s and `DEBUG`'s key code range message are not carried; the
//!   `DIAGNOSTIC` checks of `wskbdread` and `wskbd_deliver_event` are behind the
//!   `diagnostic` feature.
//! - The device entry points answer `ENXIO` for a minor without a keyboard where the C
//!   indexes `wskbd_cd.cd_devs` unchecked (only `wskbdopen` checks there).
//! - `WSKBDIO_GETENCODINGS` copies each name out with its user address checked for
//!   overflow (`EFAULT`), where the C's pointer arithmetic wraps into the same fault.
//!
//! ## Redesign
//! - N8.8b: [`WskbdDev`] is its row of the device switch, its entries the functions
//!   below.
//! - `struct wskbd_accessops` with its cookie -> [`WsKbd`], the driver's object made for the
//!   wskbd that attaches ([`WsKbdArgs::ops`], given the parent's node) and owned by the
//!   softc; `struct wskbd_consops` with its cookie -> [`WsKbdCons`], a `&'static` the console
//!   driver hands [`wskbd_cnattach`]. `ioctl` answers `Ok(false)` for the C's -1 and takes
//!   the kernel copy of the argument as bytes, without the `struct proc *` no driver reads;
//!   `getc` returns its two out-parameters. `debugger`, which the C tests for NULL before
//!   `db_enter()`, is a defaulted method whose default is
//!   `kernel::ddb::trap::console_break()`; [`wskbd_debugger`] tests `db_console` before
//!   either, as the C does, so a driver's own routine needs no test of its own.
//! - `struct wskbddev_attach_args` -> [`WsKbdArgs`], the bus's typed `Aux` (as
//!   `WsDisplayArgs`): the keymap is a [`Mapdata`] value the attach copies, as the C's
//!   `bcopy`.
//! - `wssrcops` -> the [`WsSource`] trait on the softc; the mux holds the keyboard as a
//!   counted handle ([`WsevsrcRef::of`]).
//! - `struct wskbd_internal` -> [`WskbdInternal`], relaxed atomics (U67): the console's
//!   `cngetc` translates through it without a lock, as the C barges in under the kernel lock,
//!   and finds the console keyboard's display in [`CONSOLE_DISPDV`], a copy of its
//!   `me_dispdv` kept beside the mux's locked links for that read (no lock on the console
//!   path: a CPU the debugger stopped, or the panicking one, may hold the links' mutex).
//!   `t_keymap` is the layouts in a `ReadMostly` slot and the layout in an atomic; `t_sc`,
//!   the back pointer, is the softc the translation is given (the console's is the console
//!   keyboard's softc, [`CONSOLE_DEVICE`]); `t_consops` is [`CONSOLE_OPS`], the one internal
//!   that has them being the console's.
//! - `sc_map`/`sc_maplen` -> one `ReadMostly<Option<MArc<MArray<WsconsKeymap>>>>`: a key's
//!   lookup reads the slot (two atomics, no lock, no spl), `WSKBDIO_GETMAP` counts the map
//!   and copies it out after leaving the slot, and `wskbd_set_keymap` replaces it with every
//!   interrupt held off its CPU ([`replace_hard`]: a keyboard interrupt, or the debugger's
//!   polling, on the writer's CPU would spin on the claimed slot for ever), the old map freed
//!   by its last handle after. The map and its length are one value: the C's two stores let
//!   an interrupt read the new map with the old length. The console's slots
//!   ([`CONSOLE_OPS`], [`CONSOLE_DEVICE`], [`CONSOLE_DISPDV`], the console's layouts) are
//!   written the same way.
//! - The repeat state, the bell and key repeat data (the softc's and the defaults), the
//!   LED state and the flags are relaxed atomics, written where the C writes them: the
//!   keyboard's interrupt, the repeat timeout (not `TIMEOUT_MPSAFE`) and the ioctls run under
//!   the kernel lock, as the C's, and `wskbd_repeat` and the raw mode's switch raise to
//!   `IPL_TTY` as the C's `spltty()`.
//! - `wskbd_console_initted`, `wskbd_console_device` and `wskbd_console_data` ->
//!   [`CONSOLE_INITTED`], [`CONSOLE_DEVICE`] (the console keyboard's softc as an erased
//!   counted handle) and [`CONSOLE_DATA`]; `wskbd_cngetc`'s static `num` and `pos` are
//!   atomics. `wsdisplay_set_cons_kbd`'s triple is a [`WsConsKbd`] of this file's
//!   [`wskbd_cngetc`], [`wskbd_cnpollc`] and [`wskbd_cnbell`] (no trait: one caller,
//!   constant routines).
//! - `sc_repeat_ch`, `sc_kbd_backlight_task` and `sc_brightness_task` are boxed (they stay
//!   where their queues link them) and hold the softc's counted handle, a cycle the detach
//!   breaks (`del_barrier`, `clear`).
//! - `sc_refcnt` is an atomic; the detach's sleep is `sleep_setup` and `sleep_finish` with
//!   the count tested between them, so a reader's wake-up cannot fall between the test and
//!   the sleep (the C relies on the kernel lock for it).
//! - `wskbd_set_mixervolume_dev` and `audio_kbdcontrol_enable` are the kernel's audio(4)'s
//!   (`crate::dev::audio`, N7.12a; until then a bridge to `bsd`'s): an audio key with no
//!   audio device is consumed and changes nothing, as `audio_kbdcontrol_enable` off.
//! - `wskbd_get_backlight`/`wskbd_set_backlight` -> `OnceStatic` hooks
//!   ([`wskbd_set_backlight_hooks`]), as `ws_get_param`'s.
//! - `WSKBDIO_SETMAP` copies the user's map straight into the new map (`M_DEVBUF`), where
//!   the C copies it into an `M_TEMP` buffer first and then into a map it allocates: one
//!   allocation and one copy fewer. `WsconsKeymap` is `AbiPod` (`sysdefs`) for it.
//! - Every entry point is generic over the glue ([`ProcGlue`]), as wsmux's (scaffolding,
//!   N8, `docs/SCAFFOLDING.md`).
//! - Cost against the C: a key in translating mode reads the softc's display link once (the
//!   mux member's links mutex, `Wsevsrc::dispdv`: +1 lock and spl pair, where the C reads
//!   `sc_displaydv` bare), the map's slot (two atomics), and wsdisplay's input takes the
//!   display's focus (wsdisplay's +1, N7.9b3); in event mode it reads the queue link (the
//!   same mutex, +1) and takes the queue's mutex once, as the C. The links mutex is wsmux's
//!   (N7.9b3): reading the links without it is a change of wsmux's shape, left for N12's
//!   deferred list (reported with this slice). The console's polling (`wskbd_cngetc`)
//!   reads [`CONSOLE_DISPDV`] instead (two atomics, no lock), as the C. A replacement of a slot an interrupt reads
//!   ([`replace_hard`]: `WSKBDIO_SETMAP`, `_SETENCODING`, the attach, the detach, the
//!   console's attach and detach) is +1 spl pair, none on a key's path.
//!   `wskbd_pickfree` takes the unit table's lock once per unit where the C reads
//!   `cd_devs` bare (an ioctl's path, not a key's).
//! - N7.14b (U92, U493): `wskbd_ca` is a [`Driver`] on the `wskbddev` attribute's bus,
//!   [`WsKbdDev`], whose arguments are [`WsKbdArgs`]; its `Typed` static is the machine's
//!   (`kernel::dev::machine::ioconf`). The softc's own `M_NOWAIT` blocks are made in `softc()`, which panics with
//!   `config_make_softc`'s text when one fails, then `Typed`'s block, as the hand-written
//!   `make_softc` did. The `log(9)` it calls is `crate::base::prf::log`, the kernel's re-export
//!   of `hal::prf::log`.

use alloc::boxed::Box;
use core::marker::PhantomData;
use core::ptr;
use core::sync::atomic::{AtomicBool, AtomicI32, AtomicU16, AtomicU32, AtomicUsize, Ordering};

use hal::cpu::intr::{IPL_HIGH, IPL_TTY, splraise};
use hal::mem::malloc::{M_NOWAIT, M_WAITOK, MArc, MArray, MBox};
use hal::mem::pool::AnyArc;
use hal::sync::once::OnceStatic;
use hal::sync::slot::ReadMostly;
use hal::user::UserPtr;
use sysdefs::base::errno::Errno;
use sysdefs::base::param::PZERO;
use sysdefs::base::pod::AbiPod;
use sysdefs::base::syslog::LOG_WARNING;
use sysdefs::base::types::{Dev, minor};
use sysdefs::dev::termios::{TIOCGPGRP, TIOCSPGRP};
use sysdefs::dev::wscons::io::{
    WSCONS_EVENT_ALL_KEYS_UP, WSCONS_EVENT_KEY_DOWN, WSCONS_EVENT_KEY_UP, WSDISPLAY_BURN_KBD,
    WSDISPLAYIO_GETPARAM, WSDISPLAYIO_PARAM_BACKLIGHT, WSDISPLAYIO_PARAM_CONTRAST,
    WSDISPLAYIO_SETPARAM, WSKBD_BELL_DOALL, WSKBD_BELL_DOPERIOD, WSKBD_BELL_DOPITCH,
    WSKBD_BELL_DOVOLUME, WSKBD_KEYREPEAT_DOALL, WSKBD_KEYREPEAT_DODEL1, WSKBD_KEYREPEAT_DODELN,
    WSKBD_LED_CAPS, WSKBD_LED_COMPOSE, WSKBD_LED_NUM, WSKBD_LED_SCROLL, WSKBDIO_BELL,
    WSKBDIO_COMPLEXBELL, WSKBDIO_GETBACKLIGHT, WSKBDIO_GETBELL, WSKBDIO_GETDEFAULTBELL,
    WSKBDIO_GETDEFAULTKEYREPEAT, WSKBDIO_GETENCODING, WSKBDIO_GETENCODINGS, WSKBDIO_GETKEYREPEAT,
    WSKBDIO_GETMAP, WSKBDIO_MAXMAPLEN, WSKBDIO_SETBACKLIGHT, WSKBDIO_SETBELL,
    WSKBDIO_SETDEFAULTBELL, WSKBDIO_SETDEFAULTKEYREPEAT, WSKBDIO_SETENCODING, WSKBDIO_SETKEYREPEAT,
    WSKBDIO_SETMAP, WSMUX_KBD, WsconsEvent, WsdisplayParam, WskbdBacklight, WskbdBellData,
    WskbdEncodingData, WskbdKeyrepeatData, WskbdMapData,
};
#[cfg(feature = "wsdisplay_compat_rawkbd")]
use sysdefs::dev::wscons::io::{WSKBD_RAW, WSKBDIO_SETMODE};
use sysdefs::dev::wscons::ksym::{
    KB_DEFAULT, KB_HANDLEDBYWSKBD, KB_METAESC, KB_NOENCODING, KB_NONE, KB_USER, KS_2, KS_3, KS_7,
    KS_8, KS_Alt_L, KS_Alt_R, KS_AudioLower, KS_AudioMute, KS_AudioRaise, KS_Caps_Lock, KS_Cmd,
    KS_Cmd_BacklightOff, KS_Cmd_BacklightOn, KS_Cmd_BacklightToggle, KS_Cmd_BrightnessDown,
    KS_Cmd_BrightnessRotate, KS_Cmd_BrightnessUp, KS_Cmd_ContrastDown, KS_Cmd_ContrastRotate,
    KS_Cmd_ContrastUp, KS_Cmd_Debugger, KS_Cmd_KbdBacklightDown, KS_Cmd_KbdBacklightToggle,
    KS_Cmd_KbdBacklightUp, KS_Cmd_KbdReset, KS_Cmd_ResetClose, KS_Cmd_ResetEmul, KS_Cmd_Screen0,
    KS_Cmd_Screen11, KS_Cmd_ScrollBack, KS_Cmd_ScrollFwd, KS_Cmd_Sleep, KS_Cmd1, KS_Cmd2,
    KS_Control_L, KS_Control_R, KS_Delete, KS_Escape, KS_GROUP_Ascii, KS_GROUP_Dead,
    KS_GROUP_Function, KS_GROUP_Keypad, KS_GROUP_Mod, KS_Hold_Screen, KS_Mode_Lock, KS_Mode_switch,
    KS_Multi_key, KS_Num_Lock, KS_Print_Screen, KS_Shift_L, KS_Shift_Lock, KS_Shift_R, KS_at,
    KS_space, KS_voidSymbol, KS_z, KbdT, KeysymT, WsconsKeydesc, WsconsKeymap, kb_encoding,
    kb_variant, ks_group, ks_value,
};
use sysdefs::file::fcntl::{FREAD, FWRITE};
use sysdefs::file::filio::{FIOASYNC, FIOGETOWN, FIOSETOWN};
use sysdefs::sig::signal::SIGUSR1;
use sysdefs::time::_time::Timespec;

use crate::assert::{kassert, kpanic};
use crate::base::machine::machdep::KBD_RESET;
use crate::base::panic::DB_CONSOLE;
use crate::base::prf::{printf, unported};
use crate::base::task::{SYSTQ, Task, task_add, taskq_del_barrier};
use crate::ddb::trap::console_break;
use crate::dev::conf::CharDevice;
use crate::dev::device::{
    Aux, Bus, ConfigRow, DV_TTY, DVACT_DEACTIVATE, DevRef, Devclass, Driver, Ident, M_DEVBUF,
    Match, UNCONF, UnitTable,
};
use crate::dev::wscons::wsdisplay::{
    WSDISPLAY_SCROLL_BACKWARD, WSDISPLAY_SCROLL_FORWARD, WSDISPLAY_SCROLL_RESET, WsConsKbd,
    WsdisplayResetops, wsdisplay_brightness_cycle, wsdisplay_brightness_step, wsdisplay_burn,
    wsdisplay_kbdholdscreen, wsdisplay_kbdinput, wsdisplay_param, wsdisplay_reset,
    wsdisplay_set_cons_kbd, wsdisplay_set_console_kbd, wsdisplay_softc, wsdisplay_switch,
    wsdisplay_unset_cons_kbd, wsscrollback,
};
use crate::dev::wscons::wsevent::{Wseventvar, wsevent_kqfilter};
use crate::dev::wscons::wskbdutil::{
    Mapdata, ksym_upcase, wskbd_compose_value, wskbd_get_mapentry, wskbd_load_keymap,
};
use crate::dev::wscons::wsmux::{
    WsSource, Wsevsrc, WsevsrcRef, WsmuxSoftc, wsmux_attach_sc, wsmux_detach_sc, wsmux_get_layout,
    wsmux_getmux, wsmux_set_layout,
};
use crate::file::event::Knote;
use crate::file::uio::{Uio, UioMove};
use crate::fs::spec::{chr_major_of, try_devsw};
use crate::fs::subr::vdevgone;
use crate::fs::vnode::VCHR;
use crate::proc::{ProcGlue, Thread, suser};
use crate::sched::{sleep_finish, sleep_setup, wakeup_all};
use crate::sig::prsignal;
use crate::sig::sigio::{sigio_getown, sigio_setown};
use crate::time::clock::sec_to_nsec;
use crate::time::tc::nanotime;
use crate::time::timeout::{KCLOCK_NONE, Timeout};

/// `WSKBDDEVCF_CONSOLE`: the index of `wskbddev`'s `console` locator.
pub const WSKBDDEVCF_CONSOLE: usize = 0;
/// `WSKBDDEVCF_CONSOLE_UNK`: "console ?".
pub const WSKBDDEVCF_CONSOLE_UNK: i64 = -1;
/// `WSKBDDEVCF_MUX`: the index of `wskbddev`'s `mux` locator.
pub const WSKBDDEVCF_MUX: usize = 1;

/// `WSKBD_DEFAULT_BELL_PITCH`: 400Hz.
const WSKBD_DEFAULT_BELL_PITCH: u32 = 400;
/// `WSKBD_DEFAULT_BELL_PERIOD`: 100ms.
const WSKBD_DEFAULT_BELL_PERIOD: u32 = 100;
/// `WSKBD_DEFAULT_BELL_VOLUME`: 50% volume.
const WSKBD_DEFAULT_BELL_VOLUME: u32 = 50;
/// `WSKBD_DEFAULT_KEYREPEAT_DEL1`: 400ms to start repeating.
const WSKBD_DEFAULT_KEYREPEAT_DEL1: u32 = 400;
/// `WSKBD_DEFAULT_KEYREPEAT_DELN`: 100ms to between repeats.
const WSKBD_DEFAULT_KEYREPEAT_DELN: u32 = 100;

/// `WSKFL_METAESC`: Meta sends ESC and the key.
const WSKFL_METAESC: i32 = 1;
/// `MAXKEYSYMSPERKEY`: ESC <key> at max.
const MAXKEYSYMSPERKEY: usize = 2;

/// `MOD_SHIFT_L`.
const MOD_SHIFT_L: i32 = 1 << 0;
/// `MOD_SHIFT_R`.
const MOD_SHIFT_R: i32 = 1 << 1;
/// `MOD_SHIFTLOCK`.
const MOD_SHIFTLOCK: i32 = 1 << 2;
/// `MOD_CAPSLOCK`.
const MOD_CAPSLOCK: i32 = 1 << 3;
/// `MOD_CONTROL_L`.
const MOD_CONTROL_L: i32 = 1 << 4;
/// `MOD_CONTROL_R`.
const MOD_CONTROL_R: i32 = 1 << 5;
/// `MOD_META_L`.
const MOD_META_L: i32 = 1 << 6;
/// `MOD_META_R`.
const MOD_META_R: i32 = 1 << 7;
/// `MOD_MODESHIFT`.
const MOD_MODESHIFT: i32 = 1 << 8;
/// `MOD_NUMLOCK`.
const MOD_NUMLOCK: i32 = 1 << 9;
/// `MOD_COMPOSE`.
const MOD_COMPOSE: i32 = 1 << 10;
/// `MOD_HOLDSCREEN`.
const MOD_HOLDSCREEN: i32 = 1 << 11;
/// `MOD_COMMAND`.
const MOD_COMMAND: i32 = 1 << 12;
/// `MOD_COMMAND1`.
const MOD_COMMAND1: i32 = 1 << 13;
/// `MOD_COMMAND2`.
const MOD_COMMAND2: i32 = 1 << 14;
/// `MOD_MODELOCK`.
const MOD_MODELOCK: i32 = 1 << 15;
/// `MOD_ANYSHIFT`.
const MOD_ANYSHIFT: i32 = MOD_SHIFT_L | MOD_SHIFT_R | MOD_SHIFTLOCK;
/// `MOD_ANYCONTROL`.
const MOD_ANYCONTROL: i32 = MOD_CONTROL_L | MOD_CONTROL_R;
/// `MOD_ANYMETA`.
const MOD_ANYMETA: i32 = MOD_META_L | MOD_META_R;
/// `MOD_ANYLED`.
const MOD_ANYLED: i32 = MOD_SHIFTLOCK | MOD_CAPSLOCK | MOD_NUMLOCK | MOD_COMPOSE | MOD_HOLDSCREEN;

/// The modifiers a raw mode switch and an all-keys-up drop (the held ones, the C's lists).
const MOD_HELD: i32 = MOD_SHIFT_L
    | MOD_SHIFT_R
    | MOD_CONTROL_L
    | MOD_CONTROL_R
    | MOD_META_L
    | MOD_META_R
    | MOD_COMMAND
    | MOD_COMMAND1
    | MOD_COMMAND2;

/// `KBD_BACKLIGHT_NONE` (`enum wskbd_kbd_backlight_cmds`).
const KBD_BACKLIGHT_NONE: u32 = 0;
/// `KBD_BACKLIGHT_UP`.
const KBD_BACKLIGHT_UP: u32 = 1;
/// `KBD_BACKLIGHT_DOWN`.
const KBD_BACKLIGHT_DOWN: u32 = 2;
/// `KBD_BACKLIGHT_TOGGLE`.
const KBD_BACKLIGHT_TOGGLE: u32 = 3;

/// `struct wskbd_internal`: the translation state of a keyboard (the console's, or an
/// attached keyboard's own), relaxed atomics (the module's Redesign).
pub struct WskbdInternal {
    /// `t_keymap.keydesc`: the layouts the keyboard knows.
    keydesc: ReadMostly<&'static [WsconsKeydesc]>,
    /// `t_keymap.layout`: the layout in force.
    layout: AtomicU32,
    /// `t_modifiers`: `MOD_*`.
    modifiers: AtomicI32,
    /// `t_composelen`: remaining entries in `t_composebuf`.
    composelen: AtomicI32,
    /// `t_composebuf`.
    composebuf: [AtomicU16; 2],
    /// `t_flags`: `WSKFL_*`.
    flags: AtomicI32,
    /// `t_symbols`: the keysyms of the last translation.
    symbols: [AtomicU16; MAXKEYSYMSPERKEY],
}

impl WskbdInternal {
    /// A zeroed internal (the C's `M_ZERO` allocation, the console's static).
    pub const fn new() -> Self {
        Self {
            keydesc: ReadMostly::new(&[]),
            layout: AtomicU32::new(KB_NONE),
            modifiers: AtomicI32::new(0),
            composelen: AtomicI32::new(0),
            composebuf: [AtomicU16::new(0), AtomicU16::new(0)],
            flags: AtomicI32::new(0),
            symbols: [AtomicU16::new(0), AtomicU16::new(0)],
        }
    }

    /// `t_keymap`: the layouts and the layout in force, by value.
    pub fn keymap(&self) -> Mapdata {
        Mapdata {
            keydesc: *self.keydesc.read(),
            layout: self.layout(),
        }
    }

    /// `t_keymap.layout`.
    pub fn layout(&self) -> KbdT {
        self.layout.load(Ordering::Relaxed)
    }

    /// `t_modifiers`.
    fn mods(&self) -> i32 {
        self.modifiers.load(Ordering::Relaxed)
    }

    /// `MOD_ONESET(id, mask)`.
    fn oneset(&self, mask: i32) -> bool {
        self.mods() & mask != 0
    }

    /// `MOD_ALLSET(id, mask)`.
    fn allset(&self, mask: i32) -> bool {
        self.mods() & mask == mask
    }

    /// `t_symbols[0..n]`.
    fn symbols(&self, n: usize) -> ([KeysymT; MAXKEYSYMSPERKEY], usize) {
        let s = [
            self.symbols[0].load(Ordering::Relaxed),
            self.symbols[1].load(Ordering::Relaxed),
        ];
        (s, n.min(MAXKEYSYMSPERKEY))
    }

    /// `t_symbols[i] = ks`.
    fn set_symbol(&self, i: usize, ks: KeysymT) {
        if let Some(s) = self.symbols.get(i) {
            s.store(ks, Ordering::Relaxed);
        }
    }
}

impl Default for WskbdInternal {
    fn default() -> Self {
        Self::new()
    }
}

/// `struct wskbd_bell_data` kept by wskbd (the softc's and the default), relaxed atomics
/// written bare as the C writes the fields.
struct BellCell {
    /// `pitch`.
    pitch: AtomicU32,
    /// `period`.
    period: AtomicU32,
    /// `volume`.
    volume: AtomicU32,
}

impl BellCell {
    /// A cell holding the C's defaults.
    const fn default_bell() -> Self {
        Self {
            pitch: AtomicU32::new(WSKBD_DEFAULT_BELL_PITCH),
            period: AtomicU32::new(WSKBD_DEFAULT_BELL_PERIOD),
            volume: AtomicU32::new(WSKBD_DEFAULT_BELL_VOLUME),
        }
    }

    /// The data, `which` `WSKBD_BELL_DOALL`.
    fn get(&self) -> WskbdBellData {
        WskbdBellData {
            which: WSKBD_BELL_DOALL,
            pitch: self.pitch.load(Ordering::Relaxed),
            period: self.period.load(Ordering::Relaxed),
            volume: self.volume.load(Ordering::Relaxed),
        }
    }

    /// The data `d` stored (its `which` is always `WSKBD_BELL_DOALL` here).
    fn set(&self, d: &WskbdBellData) {
        self.pitch.store(d.pitch, Ordering::Relaxed);
        self.period.store(d.period, Ordering::Relaxed);
        self.volume.store(d.volume, Ordering::Relaxed);
    }
}

/// `struct wskbd_keyrepeat_data` kept by wskbd, relaxed atomics as [`BellCell`].
struct KeyrepeatCell {
    /// `del1`: delay before first, ms.
    del1: AtomicU32,
    /// `delN`: delay before rest, ms.
    del_n: AtomicU32,
}

impl KeyrepeatCell {
    /// A cell with delays `del1` and `del_n`.
    const fn new(del1: u32, del_n: u32) -> Self {
        Self {
            del1: AtomicU32::new(del1),
            del_n: AtomicU32::new(del_n),
        }
    }

    /// The data, `which` `WSKBD_KEYREPEAT_DOALL`.
    fn get(&self) -> WskbdKeyrepeatData {
        WskbdKeyrepeatData {
            which: WSKBD_KEYREPEAT_DOALL,
            del1: self.del1.load(Ordering::Relaxed),
            delN: self.del_n.load(Ordering::Relaxed),
        }
    }

    /// The data `d` stored.
    fn set(&self, d: &WskbdKeyrepeatData) {
        self.del1.store(d.del1, Ordering::Relaxed);
        self.del_n.store(d.delN, Ordering::Relaxed);
    }
}

/// A keyboard's map: its entries by key code, counted so a copy-out holds it outside the
/// slot.
type Keymap = MArc<MArray<WsconsKeymap>>;

/// wskbd(4)'s row of the device switch, `cdev_mouse_init(NWSKBD,wskbd)`.
pub struct WskbdDev<G>(PhantomData<fn() -> G>);

impl<G> WskbdDev<G> {
    /// The row (zero-sized), for the machine's table.
    pub const NEW: Self = Self(PhantomData);
}

/// `struct wskbd_softc`.
pub struct WskbdSoftc<G: ProcGlue> {
    /// `sc_base`.
    pub sc_base: Wsevsrc<G>,
    /// The `wskbd_internal` of a keyboard that is not the console (`id` points at it).
    own: WskbdInternal,
    /// `sc_accessops` with `sc_accesscookie`, set at attach.
    accessops: OnceStatic<Box<dyn WsKbd>>,
    /// `sc_ledstate`.
    ledstate: AtomicI32,
    /// `sc_isconsole`.
    isconsole: AtomicBool,
    /// `sc_bell_data`.
    bell: BellCell,
    /// `sc_keyrepeat_data`.
    keyrepeat: KeyrepeatCell,
    /// `sc_repeating`: we've called timeout() (the number of keysyms to repeat).
    repeating: AtomicI32,
    /// `sc_repkey`.
    repkey: AtomicI32,
    /// `sc_repeat_ch`, boxed so it stays where its wheel links it.
    repeat_ch: MBox<Timeout>,
    /// `sc_repeat_type`.
    repeat_type: AtomicU32,
    /// `sc_repeat_value`.
    repeat_value: AtomicI32,
    /// `sc_translating`: xlate to chars for emulation.
    translating: AtomicBool,
    /// `sc_map` with `sc_maplen`: the current translation map.
    map: ReadMostly<Option<Keymap>>,
    /// `sc_refcnt`.
    refcnt: AtomicI32,
    /// `sc_dying`: device is being detached.
    dying: AtomicBool,
    /// `sc_audiocookie`.
    audiocookie: AtomicUsize,
    /// `sc_kbd_backlight_task`.
    kbd_backlight_task: MBox<Task>,
    /// `sc_kbd_backlight_cmd`.
    kbd_backlight_cmd: AtomicU32,
    /// `sc_brightness_task`.
    brightness_task: MBox<Task>,
    /// `sc_brightness_steps`.
    brightness_steps: AtomicI32,
}

impl<G: ProcGlue> WskbdSoftc<G> {
    /// A detached keyboard named `xname` of unit `unit`, as `config_make_softc` zeroes it,
    /// its boxes and queue allocated with `flags`; `None` without the memory.
    pub fn new(xname: [u8; 16], unit: i32, flags: i32) -> Option<Self> {
        Some(Self {
            sc_base: Wsevsrc::new(xname, unit, flags)?,
            own: WskbdInternal::new(),
            accessops: OnceStatic::new(),
            ledstate: AtomicI32::new(0),
            isconsole: AtomicBool::new(false),
            bell: BellCell::default_bell(),
            keyrepeat: KeyrepeatCell::new(0, 0),
            repeating: AtomicI32::new(0),
            repkey: AtomicI32::new(0),
            repeat_ch: MBox::new(M_DEVBUF, flags, Timeout::unset())?,
            repeat_type: AtomicU32::new(0),
            repeat_value: AtomicI32::new(0),
            translating: AtomicBool::new(false),
            map: ReadMostly::new(None),
            refcnt: AtomicI32::new(0),
            dying: AtomicBool::new(false),
            audiocookie: AtomicUsize::new(0),
            kbd_backlight_task: MBox::new(M_DEVBUF, flags, Task::unset())?,
            kbd_backlight_cmd: AtomicU32::new(KBD_BACKLIGHT_NONE),
            brightness_task: MBox::new(M_DEVBUF, flags, Task::unset())?,
            brightness_steps: AtomicI32::new(0),
        })
    }

    /// `sc->id`: the console's internal for the console keyboard, its own otherwise.
    pub fn id(&self) -> &WskbdInternal {
        if self.isconsole.load(Ordering::Relaxed) {
            &CONSOLE_DATA
        } else {
            &self.own
        }
    }

    /// `sc_translating`.
    pub fn translating(&self) -> bool {
        self.translating.load(Ordering::Relaxed)
    }

    /// `sc_maplen`.
    pub fn maplen(&self) -> usize {
        self.map.read().as_ref().map_or(0, |m| m.len())
    }

    /// `sc_map[kc]`: `None` outside the map.
    fn map_entry(&self, kc: i32) -> Option<WsconsKeymap> {
        let i = usize::try_from(kc).ok()?;
        self.map.read().as_ref()?.get(i).copied()
    }

    /// The driver's operations (set at attach).
    fn ops(&self) -> &dyn WsKbd {
        match self.accessops.get() {
            Some(o) => &**o,
            None => kpanic(format_args!(
                "{}: no keyboard operations",
                self.sc_base.xname()
            )),
        }
    }

    /// `sc_repeating = 0; timeout_del(&sc_repeat_ch)` when repeating.
    fn stop_repeat(&self) {
        if self.repeating.swap(0, Ordering::Relaxed) != 0 {
            let _ = self.repeat_ch.del();
        }
    }

    /// `wskbd_cd.cd_devs[]`'s wait channel of this softc (`tsleep(sc, ...)`).
    fn chan(&self) -> usize {
        ptr::from_ref(self).addr()
    }
}

/// `struct wskbddev_attach_args`: attachment information provided by wskbddev devices when
/// attaching wskbd units (as [`Aux::Typed`]).
pub struct WsKbdArgs {
    /// `console`: is it console?
    pub console: bool,
    /// `keymap`: the layouts the keyboard offers and the one in force (copied by the
    /// attach).
    pub keymap: Mapdata,
    /// `accessops` with `accesscookie`: the keyboard's operations, made for the wskbd that
    /// attaches, given the parent's node.
    pub ops: fn(&DevRef) -> Box<dyn WsKbd>,
    /// `audiocookie`: the audio device the volume keys control
    /// (`crate::dev::audio::wskbd_set_mixervolume_dev`).
    pub audiocookie: usize,
}

/// config(8)'s `wskbddev` attribute: the bus a keyboard driver offers its wskbd on, for its
/// [`Driver`](crate::dev::device::Driver)'s `type Bus`; its arguments are [`WsKbdArgs`].
pub struct WsKbdDev;

impl Bus for WsKbdDev {
    type Args = WsKbdArgs;
    const MISS: &'static str = "not a keyboard";
}

/// The driver: `wskbd_cd` (`"wskbd"`, `DV_TTY`) with `wskbd_ca`, for the glue `G`.
pub struct WskbdDriver<G: ProcGlue>(PhantomData<fn() -> G>);

/// The type of the backlight hooks (`wskbd_get_backlight`, `wskbd_set_backlight`).
pub type WskbdBacklightFn = fn(&mut WskbdBacklight) -> Result<(), Errno>;

/// The console keyboard's routines while it is the console (`t_consops` with
/// `t_consaccesscookie` of [`CONSOLE_DATA`]).
pub type ConsOps = Option<&'static dyn WsKbdCons>;

/// `wskbd_cd`'s `cd_devs`: the attached keyboards, as autoconf keeps them.
pub static WSKBD_UNITS: UnitTable = UnitTable::new();

/// `wskbd_default_bell_data`.
static DEFAULT_BELL: BellCell = BellCell::default_bell();

/// `wskbd_default_keyrepeat_data`.
static DEFAULT_KEYREPEAT: KeyrepeatCell =
    KeyrepeatCell::new(WSKBD_DEFAULT_KEYREPEAT_DEL1, WSKBD_DEFAULT_KEYREPEAT_DELN);

/// `wskbd_console_initted`.
static CONSOLE_INITTED: AtomicBool = AtomicBool::new(false);

/// `wskbd_console_device`: the console keyboard's softc, its glue erased.
static CONSOLE_DEVICE: ReadMostly<Option<AnyArc>> = ReadMostly::new(None);

/// The console keyboard's display (`wskbd_console_device->sc_base.me_dispdv`), written
/// where that is ([`wskbd_attach`], [`wskbd_set_console_display`]) and read by
/// [`wskbd_cngetc`] without the mux's lock, as the C reads `sc_displaydv` bare: the console
/// path takes no lock (U67), since a CPU stopped by the debugger may hold one.
static CONSOLE_DISPDV: ReadMostly<Option<DevRef>> = ReadMostly::new(None);

/// `wskbd_console_data`: the console's translation state.
static CONSOLE_DATA: WskbdInternal = WskbdInternal::new();

/// `wskbd_console_data.t_consops` with its cookie.
static CONSOLE_OPS: ReadMostly<ConsOps> = ReadMostly::new(None);

/// `wskbd_cngetc`'s static `num`: the keysyms left of the last translation.
static CNGETC_NUM: AtomicI32 = AtomicI32::new(0);

/// `wskbd_cngetc`'s static `pos`: the next of them.
static CNGETC_POS: AtomicUsize = AtomicUsize::new(0);

/// `wskbd_get_backlight`.
static GET_BACKLIGHT: OnceStatic<WskbdBacklightFn> = OnceStatic::new();

/// `wskbd_set_backlight`.
static SET_BACKLIGHT: OnceStatic<WskbdBacklightFn> = OnceStatic::new();

/// `struct wskbd_accessops`: keyboard access functions (must be provided by all
/// keyboards), on the driver's object for its wskbd.
pub trait WsKbd: Send + Sync {
    /// `enable`: turn the keyboard on or off.
    fn enable(&self, on: bool) -> Result<(), Errno>;
    /// `set_leds`: set the keyboard's LEDs (`WSKBD_LED_*`).
    fn set_leds(&self, leds: i32);
    /// `ioctl`: driver-specific ioctls; `Ok(false)` for the C's -1 (not the driver's).
    fn ioctl(&self, cmd: u64, data: &mut [u8], flag: i32) -> Result<bool, Errno>;
}

/// `struct wskbd_consops`: keyboard console functions (must be provided by console input
/// keyboards).
pub trait WsKbdCons: Sync {
    /// `getc`: the next key event, `(type, key code)`, when polling.
    fn getc(&self) -> (u32, i32);
    /// `pollc`: switch polling on or off.
    fn pollc(&self, on: bool);
    /// `bell != NULL`.
    fn has_bell(&self) -> bool {
        false
    }
    /// `bell`: ring the bell (pitch, period, volume).
    fn bell(&self, _pitch: u32, _period: u32, _volume: u32) {}
    /// `debugger`, called only once `db_console` allowed it ([`wskbd_debugger`], the C's
    /// test before the routine). The default, `db_enter()` where the C's is NULL, is
    /// [`console_break`], whose `ddb.console` test is the same gate again. A driver's own routine tests nothing.
    fn debugger(&self) {
        console_break();
    }
}

/// `wskbd_get_backlight = get; wskbd_set_backlight = set`: a backlight driver's hooks, the
/// first pair kept (one driver sets them).
pub fn wskbd_set_backlight_hooks(get: WskbdBacklightFn, set: WskbdBacklightFn) {
    let _ = GET_BACKLIGHT.set(get);
    let _ = SET_BACKLIGHT.set(set);
}

/// `SETBELL(dst, src, dflt)`: each value from `src` where its `which` says so, from `dflt`
/// otherwise; `which` all.
fn setbell(src: &WskbdBellData, dflt: &WskbdBellData) -> WskbdBellData {
    let pick = |bit: u32, s: u32, d: u32| if src.which & bit != 0 { s } else { d };
    WskbdBellData {
        which: WSKBD_BELL_DOALL,
        pitch: pick(WSKBD_BELL_DOPITCH, src.pitch, dflt.pitch),
        period: pick(WSKBD_BELL_DOPERIOD, src.period, dflt.period),
        volume: pick(WSKBD_BELL_DOVOLUME, src.volume, dflt.volume),
    }
}

/// `SETKEYREPEAT(dst, src, dflt)`.
fn setkeyrepeat(src: &WskbdKeyrepeatData, dflt: &WskbdKeyrepeatData) -> WskbdKeyrepeatData {
    let pick = |bit: u32, s: u32, d: u32| if src.which & bit != 0 { s } else { d };
    WskbdKeyrepeatData {
        which: WSKBD_KEYREPEAT_DOALL,
        del1: pick(WSKBD_KEYREPEAT_DODEL1, src.del1, dflt.del1),
        delN: pick(WSKBD_KEYREPEAT_DODELN, src.delN, dflt.delN),
    }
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

/// `(struct wskbd_softc *)dev`: the keyboard behind its node, `None` for another driver's.
pub fn wskbd_softc<G: ProcGlue>(dev: &DevRef) -> Option<&WskbdSoftc<G>> {
    dev.softc().downcast_ref()
}

/// The keyboard's counted handle behind its node.
fn wskbd_arc<G: ProcGlue>(dev: &DevRef) -> Option<MArc<WskbdSoftc<G>>> {
    dev.softc().clone().downcast_arc()
}

/// The keyboard of unit `unit` (`wskbd_cd.cd_devs[unit]`) with its node.
fn wskbd_unit<G: ProcGlue>(unit: i32) -> Result<(DevRef, MArc<WskbdSoftc<G>>), Errno> {
    let dv = WSKBD_UNITS.get(unit).ok_or(Errno::ENXIO)?;
    let sc = wskbd_arc::<G>(&dv).ok_or(Errno::ENXIO)?;
    Ok((dv, sc))
}

/// The console keyboard's softc (`wskbd_console_device`), counted, once it attached.
fn console_device<G: ProcGlue>() -> Option<MArc<WskbdSoftc<G>>> {
    let a = CONSOLE_DEVICE.read().as_ref().cloned()?;
    a.downcast_arc()
}

/// `slot.replace(value)` with every interrupt held off this CPU for the write: the slot is
/// read from the keyboard's interrupt and by the console's polling (the debugger's, at any
/// level), and `ReadMostly`'s rule is that no reader interrupts its own CPU's writer, which
/// would spin on the claimed slot for ever. The old value is returned, to be dropped (freed)
/// after the level is back. One spl pair the C has not: its stores are bare (the module's
/// Redesign).
fn replace_hard<T>(slot: &ReadMostly<T>, value: T) -> T {
    let _s = splraise(IPL_HIGH);
    slot.replace(value)
}

/// `wskbd_update_layout`: layout `enc` in force for `id`, with its meta-escape flag.
fn wskbd_update_layout(id: &WskbdInternal, enc: KbdT) {
    if enc & KB_METAESC != 0 {
        id.flags.fetch_or(WSKFL_METAESC, Ordering::Relaxed);
    } else {
        id.flags.fetch_and(!WSKFL_METAESC, Ordering::Relaxed);
    }
    id.layout.store(enc, Ordering::Relaxed);
}

/// `wskbddevprint`: print function (for parent devices).
pub fn wskbddevprint(_aux: &Aux<'_>, pnp: Option<&[u8]>) -> i32 {
    if let Some(pnp) = pnp {
        let n = pnp.iter().position(|&c| c == 0).unwrap_or(pnp.len());
        printf(format_args!(
            "wskbd at {}",
            core::str::from_utf8(&pnp[..n]).unwrap_or("?")
        ));
    }
    UNCONF
}

/// `wskbd_match`: a row with `console` set matches only the console keyboard (at high
/// priority); one without wins.
pub fn wskbd_match(row: &dyn ConfigRow, ap: &WsKbdArgs) -> i32 {
    let console = row
        .loc(WSKBDDEVCF_CONSOLE)
        .unwrap_or(WSKBDDEVCF_CONSOLE_UNK);
    if console != WSKBDDEVCF_CONSOLE_UNK {
        // If console-ness of device specified, either match exactly (at high priority), or
        // fail.
        return if console != 0 && ap.console { 10 } else { 0 };
    }

    // If console-ness unspecified, it wins.
    1
}

/// `wskbd_attach`: the keyboard's state, its keymap (the mux's layout for a driver's
/// default one), and its mux or, for the console keyboard, the console display.
fn wskbd_attach<G: ProcGlue>(parent: Option<&DevRef>, dev: &DevRef, ap: &WsKbdArgs) {
    let Some(arc) = wskbd_arc::<G>(dev) else {
        kpanic(format_args!("{}: not a keyboard", dev.xname()));
    };
    let sc = &*arc;

    sc.isconsole.store(ap.console, Ordering::Relaxed);

    let mux = dev.row().loc(WSKBDDEVCF_MUX).unwrap_or(-1);
    let wsmux_sc = if mux >= 0 {
        i32::try_from(mux).ok().and_then(wsmux_getmux::<G>)
    } else {
        None
    };

    if !ap.console {
        let id = &sc.own;
        let _ = id.keydesc.replace(ap.keymap.keydesc);
        id.layout.store(ap.keymap.layout, Ordering::Relaxed);
    }
    let id = sc.id();

    sc.kbd_backlight_task
        .set_shared(wskbd_kbd_backlight_task::<G>, dev.softc().clone());
    sc.repeat_ch
        .set_shared(wskbd_repeat::<G>, dev.softc().clone(), KCLOCK_NONE, 0);
    sc.brightness_task
        .set_shared(wskbd_brightness_task::<G>, dev.softc().clone());

    sc.audiocookie.store(ap.audiocookie, Ordering::Relaxed);

    let Some(parent) = parent else {
        kpanic(format_args!(
            "{}: a keyboard without its device",
            dev.xname()
        ));
    };
    let _ = sc.accessops.set((ap.ops)(parent));
    sc.repeating.store(0, Ordering::Relaxed);
    sc.translating.store(true, Ordering::Relaxed);
    sc.ledstate.store(-1, Ordering::Relaxed); // force update

    // If this layout is the default choice of the driver (i.e. the driver doesn't know
    // better), pick the existing layout of the current mux, if any.
    let mut layout = id.layout();
    if layout & KB_DEFAULT != 0
        && let Some(m) = wsmux_sc
        && wsmux_get_layout(m) != KB_NONE
    {
        layout = wsmux_get_layout(m);
    }

    loop {
        if let Ok(map) = wskbd_load_keymap(&id.keymap(), layout) {
            wskbd_set_keymap(sc, map);
            break;
        }
        // The driver's own layout failing is a panic; the mux's falls back to the driver's
        // (the module's deviations: the C sets the mux's again).
        if layout == id.layout() {
            kpanic(format_args!("cannot load keymap"));
        }
        match wsmux_sc {
            Some(m) if wsmux_get_layout(m) != KB_NONE => {
                printf(format_args!(
                    "\n{}: cannot load keymap, falling back to default\n{}",
                    sc.sc_base.xname(),
                    sc.sc_base.xname()
                ));
                layout = id.layout();
            }
            _ => kpanic(format_args!("cannot load keymap")),
        }
    }

    wskbd_update_layout(id, layout);

    // set default bell and key repeat data
    sc.bell.set(&DEFAULT_BELL.get());
    sc.keyrepeat.set(&DEFAULT_KEYREPEAT.get());

    if ap.console {
        kassert!(CONSOLE_INITTED.load(Ordering::Acquire));
        kassert!(CONSOLE_DEVICE.read().is_none());
        drop(replace_hard(&CONSOLE_DEVICE, Some(dev.softc().clone())));
        printf(format_args!(": console keyboard"));
        wsdisplay_set_console_kbd::<G>(&WsevsrcRef::of(&arc)); // sets sc_displaydv
        let dispdv = sc.sc_base.dispdv();
        if let Some(d) = &dispdv {
            printf(format_args!(", using {}", d.xname()));
        }
        drop(replace_hard(&CONSOLE_DISPDV, dispdv));
    }

    // Ignore mux for console; it always goes to the console mux.
    match wsmux_sc {
        Some(m) if !ap.console => {
            printf(format_args!(" mux {mux}\n"));
            if let Err(e) = wsmux_attach_sc(Some(m), WsevsrcRef::of(&arc)) {
                printf(format_args!(
                    "{}: attach error={}\n",
                    sc.sc_base.xname(),
                    e as i32
                ));
            }

            // Try and set this encoding as the mux default if it hasn't any yet, and if
            // this is not a driver default layout (i.e. parent driver pretends to know
            // better). Note that wsmux_set_layout() rejects layouts with KB_DEFAULT set.
            if wsmux_get_layout(m) == KB_NONE {
                wsmux_set_layout(m, layout);
            }
        }
        _ => printf(format_args!("\n")),
    }
}

/// `wskbd_cnattach`: the console keyboard's routines and layouts, before it attaches; the
/// console display polls it through this file's `wskbd_cngetc`, `wskbd_cnpollc` and
/// `wskbd_cnbell` for the glue `G`.
pub fn wskbd_cnattach<G: ProcGlue>(consops: &'static dyn WsKbdCons, mapdata: Mapdata) {
    kassert!(!CONSOLE_INITTED.load(Ordering::Acquire));

    let _ = replace_hard(&CONSOLE_DATA.keydesc, mapdata.keydesc);
    wskbd_update_layout(&CONSOLE_DATA, mapdata.layout);

    let _ = replace_hard(&CONSOLE_OPS, Some(consops));

    wsdisplay_set_cons_kbd(WsConsKbd {
        getc: wskbd_cngetc::<G>,
        pollc: wskbd_cnpollc::<G>,
        bell: wskbd_cnbell,
    });

    CONSOLE_INITTED.store(true, Ordering::Release);
}

/// `wskbd_cndetach`: the console keyboard's routines and layouts forgotten.
pub fn wskbd_cndetach() {
    kassert!(CONSOLE_INITTED.load(Ordering::Acquire));

    let _ = replace_hard(&CONSOLE_DATA.keydesc, &[]);
    CONSOLE_DATA.layout.store(KB_NONE, Ordering::Relaxed);
    let _ = replace_hard(&CONSOLE_OPS, None);

    wsdisplay_unset_cons_kbd();

    drop(replace_hard(&CONSOLE_DEVICE, None));
    drop(replace_hard(&CONSOLE_DISPDV, None));
    CONSOLE_INITTED.store(false, Ordering::Release);
}

/// `wskbd_repeat`: the repeat timeout: the held key's keysyms again (or its event), and the
/// next repeat.
fn wskbd_repeat<G: ProcGlue>(a: &AnyArc) {
    let Some(sc) = a.downcast_ref::<WskbdSoftc<G>>() else {
        return;
    };
    let _s = splraise(IPL_TTY);

    let n = sc.repeating.load(Ordering::Relaxed);
    if n == 0 {
        // race condition: a "key up" event came in when wskbd_repeat() was already called
        // but not yet spltty()'d
        return;
    }
    if sc.translating() {
        // deliver keys
        if let Some(d) = sc.sc_base.dispdv() {
            let id = sc.id();
            let (syms, n) = id.symbols(usize::try_from(n).unwrap_or(0));
            wsdisplay_kbdinput::<G>(&d, id.layout(), &syms[..n]);
        }
    } else {
        // queue event
        wskbd_deliver_event(
            sc,
            sc.repeat_type.load(Ordering::Relaxed),
            sc.repeat_value.load(Ordering::Relaxed),
        );
    }
    let del_n = sc.keyrepeat.del_n.load(Ordering::Relaxed);
    if del_n != 0 {
        let _ = sc.repeat_ch.as_pin().add_msec(u64::from(del_n));
    }
}

/// `wskbd_activate`: deactivation marks the keyboard dying.
pub fn wskbd_activate<G: ProcGlue>(dev: &DevRef, act: i32) -> Result<(), Errno> {
    if act == DVACT_DEACTIVATE
        && let Some(sc) = wskbd_softc::<G>(dev)
    {
        sc.dying.store(true, Ordering::Relaxed);
    }
    Ok(())
}

/// "locate the major number": the device switch's row whose open is `wskbdopen`, its
/// `nchrdev` when none is, 0 before the switch is registered.
fn wskbd_major<G: ProcGlue>() -> u32 {
    try_devsw::<G>().map_or(0, |sw| {
        chr_major_of::<G, WskbdDev<G>>().unwrap_or_else(|| sw.nchrdev())
    })
}

/// `wskbd_detach`: detach a keyboard. To keep track of users of the softc we keep a
/// reference count that's incremented while inside, e.g., read. If the keyboard is active
/// and the reference count is > 0 (0 is the normal state) we post an event and then wait
/// for the process that had the reference to wake us up again. Then we blow away the vnode
/// (the softc goes with its last handle).
pub fn wskbd_detach<G: ProcGlue>(dev: &DevRef, _flags: i32) -> Result<(), Errno> {
    let Some(arc) = wskbd_arc::<G>(dev) else {
        return Err(Errno::ENXIO);
    };
    let sc = &*arc;

    // Tell parent mux we're leaving.
    if sc.sc_base.parent().is_some() {
        wsmux_detach_sc(&WsevsrcRef::of(&arc));
    }

    sc.stop_repeat();

    if sc.isconsole.load(Ordering::Relaxed) {
        kassert!(
            CONSOLE_DEVICE
                .read()
                .as_ref()
                .is_some_and(|c| AnyArc::ptr_eq(c, dev.softc()))
        );
        wskbd_cndetach();
    }

    if let Some(evar) = sc.sc_base.evp()
        && sc.refcnt.fetch_sub(1, Ordering::AcqRel) > 0
    {
        // Wake everyone by generating a dummy event.
        let posted = evar.lock().push(WsconsEvent {
            type_: 0,
            value: 0,
            time: Timespec::ZERO,
        });
        if posted {
            evar.wsevent_wakeup();
        }
        // Wait for processes to go away.
        sleep_setup::<G>(sc.chan(), PZERO, "wskdet");
        let readers = sc.refcnt.load(Ordering::Acquire) >= 0;
        if sleep_finish::<G>(sec_to_nsec(60), readers).is_err() {
            printf(format_args!(
                "wskbd_detach: {} didn't detach\n",
                sc.sc_base.xname()
            ));
        }
    }

    // The repeat timeout and the tasks hold the softc: off their queues, then let go (the
    // module's deviations).
    let _ = sc.repeat_ch.del_barrier();
    sc.repeat_ch.clear();
    taskq_del_barrier(&SYSTQ, &sc.kbd_backlight_task);
    sc.kbd_backlight_task.clear();
    taskq_del_barrier(&SYSTQ, &sc.brightness_task);
    sc.brightness_task.clear();

    drop(replace_hard(&sc.map, None));

    // locate the major number
    let maj = wskbd_major::<G>();

    // Nuke the vnodes for any open instances.
    let mn = u32::try_from(dev.unit()).unwrap_or(0);
    vdevgone::<G>(maj, mn, mn, VCHR);

    Ok(())
}

/// `wskbd_input`: the keyboard driver's key event (`WSCONS_EVENT_KEY_UP`, `_KEY_DOWN`,
/// `_ALL_KEYS_UP` of key code `value`): translated for the display, or queued for the
/// reader.
pub fn wskbd_input<G: ProcGlue>(dev: &DevRef, type_: u32, value: i32) {
    let Some(sc) = wskbd_softc::<G>(dev) else {
        return;
    };

    sc.stop_repeat();

    // If /dev/wskbdN is not connected in event mode translate and send upstream.
    if sc.translating() {
        let dispdv = sc.sc_base.dispdv();
        let display = dispdv.as_ref().and_then(wsdisplay_softc::<G>);
        if type_ == WSCONS_EVENT_KEY_DOWN
            && let Some(ds) = display
        {
            wsdisplay_burn(ds, WSDISPLAY_BURN_KBD);
        }
        let id = sc.id();
        let num = wskbd_translate(Some(sc), dispdv.as_ref(), id, type_, value);
        if num > 0 {
            if let Some(d) = &dispdv {
                let (syms, n) = id.symbols(num);
                // XXX - Shift_R+PGUP(release) emits PrtSc
                if syms[0] != KS_Print_Screen
                    && let Some(ds) = display
                {
                    wsscrollback(ds, WSDISPLAY_SCROLL_RESET);
                }
                wsdisplay_kbdinput::<G>(d, id.layout(), &syms[..n]);
            }

            let del1 = sc.keyrepeat.del1.load(Ordering::Relaxed);
            if del1 != 0 {
                sc.repeating
                    .store(i32::try_from(num).unwrap_or(0), Ordering::Relaxed);
                let _ = sc.repeat_ch.as_pin().add_msec(u64::from(del1));
            }
        }
        return;
    }

    wskbd_deliver_event(sc, type_, value);

    // Repeat key presses if enabled.
    let del1 = sc.keyrepeat.del1.load(Ordering::Relaxed);
    if type_ == WSCONS_EVENT_KEY_DOWN && del1 != 0 {
        sc.repeat_type.store(type_, Ordering::Relaxed);
        sc.repeat_value.store(value, Ordering::Relaxed);
        sc.repeating.store(1, Ordering::Relaxed);
        let _ = sc.repeat_ch.as_pin().add_msec(u64::from(del1));
    }
}

/// `wskbd_deliver_event`: keyboard is generating events. Turn this keystroke into an event
/// and put it in the queue. If the queue is full, the keystroke is lost (sorry!).
pub fn wskbd_deliver_event<G: ProcGlue>(sc: &WskbdSoftc<G>, type_: u32, value: i32) {
    let Some(evar) = sc.sc_base.evp() else {
        return;
    };

    let put = {
        let mut ring = evar.lock();
        if !ring.is_open() {
            drop(ring);
            #[cfg(feature = "diagnostic")]
            printf(format_args!("wskbd_input: evar->q=NULL\n"));
            return;
        }
        ring.push(WsconsEvent {
            type_,
            value,
            time: nanotime(),
        })
    };
    if !put {
        crate::base::prf::log(
            LOG_WARNING,
            format_args!("{}: event queue overflow\n", sc.sc_base.xname()),
        );
        return;
    }
    evar.wsevent_wakeup();
}

/// `wskbd_rawinput`: raw scancodes `buf` into the display the keyboard is the input of.
#[cfg(feature = "wsdisplay_compat_rawkbd")]
pub fn wskbd_rawinput<G: ProcGlue>(dev: &DevRef, buf: &[u8]) {
    let Some(sc) = wskbd_softc::<G>(dev) else {
        return;
    };
    if let Some(d) = sc.sc_base.dispdv() {
        crate::dev::wscons::wsdisplay::wsdisplay_rawkbdinput::<G>(&d, buf);
    }
}

/// `wskbd_enable`: the driver's keyboard on or off, unless it is a display's input (which
/// stays on); auto repeat cancelled.
pub fn wskbd_enable<G: ProcGlue>(sc: &WskbdSoftc<G>, on: bool) -> Result<(), Errno> {
    if sc.sc_base.has_dispdv() {
        return Ok(());
    }

    // Always cancel auto repeat when fiddling with the kbd.
    sc.stop_repeat();

    sc.ops().enable(on)
}

/// `wskbd_mux_open`: a mux opens the keyboard on its queue.
fn wskbd_mux_open<G: ProcGlue>(sc: &WskbdSoftc<G>, evp: &MArc<Wseventvar<G>>) -> Result<(), Errno> {
    if sc.dying.load(Ordering::Relaxed) {
        return Err(Errno::EIO);
    }

    wskbd_do_open(sc, evp)
}

/// `wskbdopen`: open `/dev/wskbdN`: the keyboard taken from its mux, onto its own queue.
pub fn wskbdopen<G: ProcGlue>(
    dev: Dev,
    flags: i32,
    _mode: i32,
    _p: &Thread<G>,
) -> Result<(), Errno> {
    let (_dv, arc) = wskbd_unit::<G>(minor(dev) as i32)?;
    let sc = &*arc;

    if sc.dying.load(Ordering::Relaxed) {
        return Err(Errno::EIO);
    }

    if flags & (FREAD | FWRITE) == FWRITE {
        // Not opening for read, only ioctl is available.
        return Ok(());
    }

    if sc.sc_base.parent().is_some() {
        // Grab the keyboard out of the greedy hands of the mux.
        wsmux_detach_sc(&WsevsrcRef::of(&arc));
    }

    if sc.sc_base.is_open() {
        return Err(Errno::EBUSY);
    }

    let evar = sc.sc_base.me_evar();
    if evar.wsevent_init().is_err() {
        return Err(Errno::EBUSY);
    }

    let r = wskbd_do_open(sc, evar);
    if r.is_err() {
        evar.wsevent_fini();
    }
    r
}

/// `wskbd_do_open`: deliver to `evp` from now on, in event mode.
pub fn wskbd_do_open<G: ProcGlue>(
    sc: &WskbdSoftc<G>,
    evp: &MArc<Wseventvar<G>>,
) -> Result<(), Errno> {
    // The device could already be attached to a mux.
    sc.sc_base.open_evp(evp)?;
    sc.translating.store(false, Ordering::Relaxed);

    let r = wskbd_enable(sc, true);
    if r.is_err() {
        drop(sc.sc_base.set_evp(None));
    }
    r
}

/// `wskbdclose`: close `/dev/wskbdN`: back to translating, and back to its mux.
pub fn wskbdclose<G: ProcGlue>(
    dev: Dev,
    flags: i32,
    _mode: i32,
    _p: Option<&Thread<G>>,
) -> Result<(), Errno> {
    let (dv, arc) = wskbd_unit::<G>(minor(dev) as i32)?;
    let sc = &*arc;

    if flags & (FREAD | FWRITE) == FWRITE {
        // not open for read
        return Ok(());
    }

    let evar = sc.sc_base.set_evp(None);
    sc.translating.store(true, Ordering::Relaxed);
    let _ = wskbd_enable(sc, false);
    if let Some(evar) = evar {
        evar.wsevent_fini();
    }

    if sc.sc_base.parent().is_none() {
        let mux = dv.row().loc(WSKBDDEVCF_MUX).unwrap_or(-1);
        if mux >= 0 {
            let m = i32::try_from(mux).ok().and_then(wsmux_getmux::<G>);
            if let Err(e) = wsmux_attach_sc(m, WsevsrcRef::of(&arc)) {
                printf(format_args!(
                    "{}: can't attach mux (error={})\n",
                    sc.sc_base.xname(),
                    e as i32
                ));
            }
        }
    }

    Ok(())
}

/// `wskbd_mux_close`: the mux lets the keyboard go: back to translating.
fn wskbd_mux_close<G: ProcGlue>(sc: &WskbdSoftc<G>) {
    let _ = wskbd_enable(sc, false);
    sc.translating.store(true, Ordering::Relaxed);
    drop(sc.sc_base.set_evp(None));
}

/// `sc_refcnt++` for a call, `--sc_refcnt < 0` (the detach waits) waking it: `f`'s result,
/// or `EIO` when the detach is waiting (`eio`, the read's) .
fn with_ref<G: ProcGlue, R>(
    sc: &WskbdSoftc<G>,
    eio: bool,
    f: impl FnOnce() -> Result<R, Errno>,
) -> Result<R, Errno> {
    sc.refcnt.fetch_add(1, Ordering::AcqRel);
    let r = f();
    if sc.refcnt.fetch_sub(1, Ordering::AcqRel) <= 0 {
        wakeup_all::<G>(sc.chan());
        if eio {
            return Err(Errno::EIO);
        }
    }
    r
}

/// `wskbdread`: read events from `/dev/wskbdN`.
pub fn wskbdread<G: ProcGlue>(dev: Dev, uio: &mut dyn UioMove, flags: i32) -> Result<(), Errno> {
    let (_dv, arc) = wskbd_unit::<G>(minor(dev) as i32)?;
    let sc = &*arc;

    if sc.dying.load(Ordering::Relaxed) {
        return Err(Errno::EIO);
    }

    #[cfg(feature = "diagnostic")]
    if !sc.sc_base.is_open() {
        printf(format_args!("wskbdread: evp == NULL\n"));
        return Err(Errno::EINVAL);
    }

    with_ref(sc, true, || sc.sc_base.me_evar().wsevent_read(uio, flags))
}

/// `wskbdioctl`: ioctl of `/dev/wskbdN`.
pub fn wskbdioctl<G: ProcGlue>(
    dev: Dev,
    cmd: u64,
    data: &mut [u8],
    flag: i32,
    p: &Thread<G>,
) -> Result<(), Errno> {
    let (_dv, arc) = wskbd_unit::<G>(minor(dev) as i32)?;
    let sc = &*arc;
    with_ref(sc, false, || {
        wskbd_do_ioctl_sc(sc, cmd, data, flag, Some(p), false)
    })
}

/// `wskbd_do_ioctl`: a wrapper around the ioctl() workhorse to make reference counting
/// easy (a mux's).
pub fn wskbd_do_ioctl<G: ProcGlue>(
    sc: &WskbdSoftc<G>,
    cmd: u64,
    data: &mut [u8],
    flag: i32,
    p: Option<&Thread<G>>,
) -> Result<(), Errno> {
    with_ref(sc, false, || {
        wskbd_do_ioctl_sc(sc, cmd, data, flag, p, true)
    })
}

/// `wskbd_do_ioctl_sc`: the generic ioctls of the event queue, then the keyboard's
/// (`ENOTTY` for none's).
pub fn wskbd_do_ioctl_sc<G: ProcGlue>(
    sc: &WskbdSoftc<G>,
    cmd: u64,
    data: &mut [u8],
    flag: i32,
    p: Option<&Thread<G>>,
    evsrc: bool,
) -> Result<(), Errno> {
    // Try the generic ioctls that the wskbd interface supports.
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
        _ => {}
    }

    // Try the keyboard driver for WSKBDIO ioctls. It returns -1 if it didn't recognize the
    // request.
    match wskbd_displayioctl_sc(sc, cmd, data, flag, p, evsrc) {
        Ok(true) => Ok(()),
        Ok(false) => Err(Errno::ENOTTY),
        Err(e) => Err(e),
    }
}

/// `wskbd_displayioctl`: a display's ioctl through the mux (`Ok(false)`: not the
/// keyboard's).
pub fn wskbd_displayioctl<G: ProcGlue>(
    sc: &WskbdSoftc<G>,
    cmd: u64,
    data: &mut [u8],
    flag: i32,
    p: Option<&Thread<G>>,
) -> Result<bool, Errno> {
    wskbd_displayioctl_sc(sc, cmd, data, flag, p, true)
}

/// `suser(p)` of a keyboard ioctl: a mux's call without a thread is no superuser.
fn wskbd_suser<G: ProcGlue>(p: Option<&Thread<G>>) -> Result<(), Errno> {
    p.map_or(Err(Errno::EPERM), suser)
}

/// `wskbd_displayioctl_sc`: WSKBDIO ioctls, handled in both emulation mode and in ``raw''
/// mode. Some of these have no real effect in raw mode, however. `Ok(true)` for the C's 0,
/// `Ok(false)` for its -1 (not the keyboard's).
pub fn wskbd_displayioctl_sc<G: ProcGlue>(
    sc: &WskbdSoftc<G>,
    cmd: u64,
    data: &mut [u8],
    flag: i32,
    p: Option<&Thread<G>>,
    evsrc: bool,
) -> Result<bool, Errno> {
    if matches!(
        cmd,
        WSKBDIO_BELL
            | WSKBDIO_COMPLEXBELL
            | WSKBDIO_SETBELL
            | WSKBDIO_SETKEYREPEAT
            | WSKBDIO_SETDEFAULTKEYREPEAT
            | WSKBDIO_SETMAP
            | WSKBDIO_SETENCODING
            | WSKBDIO_SETBACKLIGHT
    ) && flag & FWRITE == 0
    {
        return Err(Errno::EACCES);
    }

    match cmd {
        WSKBDIO_BELL => {
            let mut b = [0u8; size_of::<WskbdBellData>()];
            ret(&mut b, &sc.bell.get())?;
            return sc.ops().ioctl(WSKBDIO_COMPLEXBELL, &mut b, flag);
        }
        WSKBDIO_COMPLEXBELL => {
            let ubd = setbell(&arg::<WskbdBellData>(data)?, &sc.bell.get());
            ret(data, &ubd)?;
            return sc.ops().ioctl(WSKBDIO_COMPLEXBELL, data, flag);
        }
        WSKBDIO_SETBELL => {
            let kbd = sc.bell.get();
            sc.bell.set(&setbell(&arg(data)?, &kbd));
            return Ok(true);
        }
        WSKBDIO_GETBELL => {
            ret(data, &sc.bell.get())?;
            return Ok(true);
        }
        WSKBDIO_SETDEFAULTBELL => {
            wskbd_suser(p)?;
            let kbd = DEFAULT_BELL.get();
            DEFAULT_BELL.set(&setbell(&arg(data)?, &kbd));
            return Ok(true);
        }
        WSKBDIO_GETDEFAULTBELL => {
            ret(data, &DEFAULT_BELL.get())?;
            return Ok(true);
        }
        WSKBDIO_SETKEYREPEAT => {
            let kkd = sc.keyrepeat.get();
            sc.keyrepeat.set(&setkeyrepeat(&arg(data)?, &kkd));
            return Ok(true);
        }
        WSKBDIO_GETKEYREPEAT => {
            ret(data, &sc.keyrepeat.get())?;
            return Ok(true);
        }
        WSKBDIO_SETDEFAULTKEYREPEAT => {
            wskbd_suser(p)?;
            let kkd = DEFAULT_KEYREPEAT.get();
            DEFAULT_KEYREPEAT.set(&setkeyrepeat(&arg(data)?, &kkd));
            return Ok(true);
        }
        WSKBDIO_GETDEFAULTKEYREPEAT => {
            ret(data, &DEFAULT_KEYREPEAT.get())?;
            return Ok(true);
        }
        WSKBDIO_SETMAP => {
            let umd: WskbdMapData = arg(data)?;
            if umd.maplen > WSKBDIO_MAXMAPLEN {
                return Err(Errno::EINVAL);
            }
            let Some(mut map) = MArray::new(M_DEVBUF, M_WAITOK, umd.maplen as usize, |_| {
                WsconsKeymap::default()
            }) else {
                return Err(Errno::ENOMEM);
            };
            UserPtr::<WsconsKeymap>::new(umd.map).copyin_slice(&mut map)?;
            wskbd_set_keymap(sc, map);
            // drop the variant bits handled by the map
            let id = sc.id();
            let enc = KB_USER | (kb_variant(id.layout()) & KB_HANDLEDBYWSKBD);
            wskbd_update_layout(id, enc);
            return Ok(true);
        }
        WSKBDIO_GETMAP => {
            let mut umd: WskbdMapData = arg(data)?;
            let map: Option<Keymap> = sc.map.read().as_ref().cloned();
            let entries: &[WsconsKeymap] = map.as_ref().map_or(&[], |m| &m[..]);
            let len = u32::try_from(entries.len()).unwrap_or(u32::MAX);
            if umd.maplen > len {
                umd.maplen = len;
            }
            let n = (umd.maplen as usize).min(entries.len());
            UserPtr::<WsconsKeymap>::new(umd.map).copyout_slice(&entries[..n])?;
            ret(data, &umd)?;
            return Ok(true);
        }
        WSKBDIO_GETENCODING => {
            let layout = sc.id().layout();
            // Do not advertise encoding to the parent mux.
            if evsrc && layout & KB_NOENCODING != 0 {
                return Err(Errno::ENOTTY);
            }
            ret(data, &(layout & !KB_DEFAULT))?;
            return Ok(true);
        }
        WSKBDIO_SETENCODING => {
            let enc: KbdT = arg(data)?;
            let id = sc.id();
            if kb_encoding(enc) == KB_USER {
                // user map must already be loaded
                if kb_encoding(id.layout()) != KB_USER {
                    return Err(Errno::EINVAL);
                }
                // map variants make no sense
                if kb_variant(enc) & !KB_HANDLEDBYWSKBD != 0 {
                    return Err(Errno::EINVAL);
                }
            } else if id.layout() & KB_NOENCODING != 0 {
                return Ok(true);
            } else {
                let map = wskbd_load_keymap(&id.keymap(), enc)?;
                wskbd_set_keymap(sc, map);
            }
            wskbd_update_layout(id, enc);
            // Update mux default layout
            if let Some(m) = sc.sc_base.parent() {
                wsmux_set_layout(m, enc);
            }
            return Ok(true);
        }
        WSKBDIO_GETENCODINGS => {
            let mut ued: WskbdEncodingData = arg(data)?;
            let keydesc = *sc.id().keydesc.read();
            let count = keydesc.iter().take_while(|k| k.name != 0).count();
            let count = i32::try_from(count).unwrap_or(i32::MAX);
            if ued.nencodings > count {
                ued.nencodings = count;
            }
            let base = UserPtr::<KbdT>::new(ued.encodings);
            let n = usize::try_from(ued.nencodings).unwrap_or(0);
            for (i, k) in keydesc.iter().take(n).enumerate() {
                base.checked_add(i).ok_or(Errno::EFAULT)?.copyout(&k.name)?;
            }
            ret(data, &ued)?;
            return Ok(true);
        }
        WSKBDIO_GETBACKLIGHT => {
            if let Some(get) = GET_BACKLIGHT.get() {
                let mut d: WskbdBacklight = arg(data)?;
                get(&mut d)?;
                ret(data, &d)?;
                return Ok(true);
            }
        }
        WSKBDIO_SETBACKLIGHT => {
            if let Some(set) = SET_BACKLIGHT.get() {
                let mut d: WskbdBacklight = arg(data)?;
                set(&mut d)?;
                return Ok(true);
            }
        }
        _ => {}
    }

    // Try the keyboard driver for WSKBDIO ioctls. It returns -1 if it didn't recognize the
    // request, and in turn we return -1 if we didn't recognize the request.
    let r = sc.ops().ioctl(cmd, data, flag);
    #[cfg(feature = "wsdisplay_compat_rawkbd")]
    if r == Ok(true) && cmd == WSKBDIO_SETMODE && arg::<i32>(data) == Ok(WSKBD_RAW) {
        let _s = splraise(IPL_TTY);
        sc.id().modifiers.fetch_and(!MOD_HELD, Ordering::Relaxed);
        sc.stop_repeat();
    }
    r
}

/// `wskbdkqfilter`: the kevent filter of `/dev/wskbdN`'s queue.
pub fn wskbdkqfilter<G: ProcGlue>(dev: Dev, kn: &Knote<G>) -> Result<(), Errno> {
    let (_dv, arc) = wskbd_unit::<G>(minor(dev) as i32)?;
    let evar = arc.sc_base.evp().ok_or(Errno::ENXIO)?;
    wsevent_kqfilter(&evar, kn)
}

/// `wskbd_pickfree`: the first keyboard that is no display's input, -1 if none.
pub fn wskbd_pickfree<G: ProcGlue>() -> i32 {
    let n = i32::try_from(WSKBD_UNITS.len()).unwrap_or(i32::MAX);
    for i in 0..n {
        let Some(dv) = WSKBD_UNITS.get(i) else {
            continue;
        };
        if let Some(sc) = wskbd_softc::<G>(&dv)
            && !sc.sc_base.has_dispdv()
        {
            return i;
        }
    }
    -1
}

/// `wskbd_set_console_display`: the console keyboard becomes the input of the console
/// display `displaydv` and joins its mux `me`; the console keyboard's source, `None` when
/// it has not attached.
pub fn wskbd_set_console_display<G: ProcGlue>(
    displaydv: &DevRef,
    me: &'static WsmuxSoftc<G>,
) -> Option<WsevsrcRef<G>> {
    let arc = console_device::<G>()?;
    drop(arc.sc_base.set_dispdv(Some(displaydv.clone())));
    drop(replace_hard(&CONSOLE_DISPDV, Some(displaydv.clone())));
    let src = WsevsrcRef::of(&arc);
    let _ = wsmux_attach_sc(Some(me), src.clone());
    Some(src)
}

/// `wskbd_set_display`: the keyboard becomes the input of display `displaydv`, or stops
/// being one for `None`.
pub fn wskbd_set_display<G: ProcGlue>(
    sc: &WskbdSoftc<G>,
    displaydv: Option<&DevRef>,
) -> Result<(), Errno> {
    if sc.isconsole.load(Ordering::Relaxed) {
        return Err(Errno::EBUSY);
    }

    match displaydv {
        Some(_) if sc.sc_base.has_dispdv() => return Err(Errno::EBUSY),
        None if !sc.sc_base.has_dispdv() => return Err(Errno::ENXIO),
        _ => {}
    }

    let odisplaydv = sc.sc_base.set_dispdv(None);
    if let Err(e) = wskbd_enable(sc, displaydv.is_some()) {
        drop(sc.sc_base.set_dispdv(odisplaydv));
        return Err(e);
    }
    drop(sc.sc_base.set_dispdv(displaydv.cloned()));

    match (displaydv, odisplaydv) {
        (Some(d), _) => printf(format_args!(
            "{}: connecting to {}\n",
            sc.sc_base.xname(),
            d.xname()
        )),
        (None, Some(o)) => printf(format_args!(
            "{}: disconnecting from {}\n",
            sc.sc_base.xname(),
            o.xname()
        )),
        (None, None) => {}
    }

    Ok(())
}

/// `wskbd_add_mux`: add keyboard `unit` as a child to `muxsc`.
pub fn wskbd_add_mux<G: ProcGlue>(unit: i32, muxsc: &'static WsmuxSoftc<G>) -> Result<(), Errno> {
    if unit < 0 {
        return Err(Errno::ENXIO);
    }
    let (_dv, arc) = wskbd_unit::<G>(unit)?;

    if arc.sc_base.parent().is_some() || arc.sc_base.is_open() {
        return Err(Errno::EBUSY);
    }

    wsmux_attach_sc(Some(muxsc), WsevsrcRef::of(&arc))
}

/// Whether the console keyboard, when attached, is in event mode (`!sc_translating`): the
/// console then reads nothing from it.
fn console_in_event_mode<G: ProcGlue>() -> bool {
    console_device::<G>().is_some_and(|sc| !sc.translating())
}

/// `wskbd_cngetc`: console interface: the next ASCII character typed on the console
/// keyboard, polling its driver.
pub fn wskbd_cngetc<G: ProcGlue>(_dev: Dev) -> i32 {
    if !CONSOLE_INITTED.load(Ordering::Acquire) {
        return 0;
    }

    if console_in_event_mode::<G>() {
        return 0;
    }

    loop {
        if CNGETC_NUM.fetch_sub(1, Ordering::Relaxed) > 0 {
            let pos = CNGETC_POS.fetch_add(1, Ordering::Relaxed);
            let (syms, n) = CONSOLE_DATA.symbols(MAXKEYSYMSPERKEY);
            let ks = syms[..n].get(pos).copied().unwrap_or(KS_voidSymbol);
            if ks_group(u32::from(ks)) == KS_GROUP_Ascii {
                return i32::from(ks_value(u32::from(ks)) as u16);
            }
        } else {
            let Some(ops) = *CONSOLE_OPS.read() else {
                CNGETC_NUM.store(0, Ordering::Relaxed);
                return 0;
            };
            let (type_, data) = ops.getc();
            let sc = console_device::<G>();
            let dispdv = sc.as_ref().and_then(|_| CONSOLE_DISPDV.read().clone());
            let num = wskbd_translate(sc.as_deref(), dispdv.as_ref(), &CONSOLE_DATA, type_, data);
            CNGETC_NUM.store(i32::try_from(num).unwrap_or(0), Ordering::Relaxed);
            CNGETC_POS.store(0, Ordering::Relaxed);
        }
    }
}

/// `wskbd_cnpollc`: console polling on or off, in the keyboard's driver.
pub fn wskbd_cnpollc<G: ProcGlue>(_dev: Dev, poll: bool) {
    if !CONSOLE_INITTED.load(Ordering::Acquire) {
        return;
    }

    if console_in_event_mode::<G>() {
        return;
    }

    if let Some(ops) = *CONSOLE_OPS.read() {
        ops.pollc(poll);
    }
}

/// `wskbd_cnbell`: the console keyboard's bell.
pub fn wskbd_cnbell(_dev: Dev, pitch: u32, period: u32, volume: u32) {
    if !CONSOLE_INITTED.load(Ordering::Acquire) {
        return;
    }

    if let Some(ops) = *CONSOLE_OPS.read()
        && ops.has_bell()
    {
        ops.bell(pitch, period, volume);
    }
}

/// `update_leds`: the keyboard's LEDs after `id`'s lock modifiers, when they changed.
fn update_leds<G: ProcGlue>(sc: Option<&WskbdSoftc<G>>, id: &WskbdInternal) {
    let m = id.mods();
    let mut new_state = 0;
    if m & (MOD_SHIFTLOCK | MOD_CAPSLOCK) != 0 {
        new_state |= WSKBD_LED_CAPS;
    }
    if m & MOD_NUMLOCK != 0 {
        new_state |= WSKBD_LED_NUM;
    }
    if m & MOD_COMPOSE != 0 {
        new_state |= WSKBD_LED_COMPOSE;
    }
    if m & MOD_HOLDSCREEN != 0 {
        new_state |= WSKBD_LED_SCROLL;
    }

    if let Some(sc) = sc
        && new_state != sc.ledstate.load(Ordering::Relaxed)
    {
        sc.ops().set_leds(new_state);
        sc.ledstate.store(new_state, Ordering::Relaxed);
    }
}

/// `update_modifier`: modifier `mask` toggled (a lock) or held for event `type_`.
fn update_modifier<G: ProcGlue>(
    sc: Option<&WskbdSoftc<G>>,
    id: &WskbdInternal,
    type_: u32,
    toggle: bool,
    mask: i32,
) {
    if toggle {
        if type_ == WSCONS_EVENT_KEY_DOWN {
            id.modifiers.fetch_xor(mask, Ordering::Relaxed);
        }
    } else if type_ == WSCONS_EVENT_KEY_DOWN {
        id.modifiers.fetch_or(mask, Ordering::Relaxed);
    } else {
        id.modifiers.fetch_and(!mask, Ordering::Relaxed);
    }
    if mask & MOD_ANYLED != 0 {
        update_leds(sc, id);
    }
}

/// The value after one step `updown` of a display parameter `dp` (wrapping around to the
/// other end when `wraparound`), without overflow.
fn displayparam_step(dp: &WsdisplayParam, updown: i32, wraparound: bool) -> i32 {
    let v = i64::from(dp.curval) + i64::from(updown);
    if i64::from(dp.max) < v {
        if wraparound { dp.min } else { dp.max }
    } else if v < i64::from(dp.min) {
        if wraparound { dp.max } else { dp.min }
    } else {
        // Between min and max: an `i32`.
        i32::try_from(v).unwrap_or(dp.curval)
    }
}

/// `change_displayparam`: display parameter `param` of the keyboard's display stepped by
/// `updown`.
fn change_displayparam<G: ProcGlue>(dispdv: &DevRef, param: i32, updown: i32, wraparound: bool) {
    let mut dp = WsdisplayParam {
        param,
        ..WsdisplayParam::default()
    };
    if wsdisplay_param::<G>(dispdv, WSDISPLAYIO_GETPARAM, &mut dp).is_err() {
        return; // no such parameter (the module's deviations)
    }

    dp.curval = displayparam_step(&dp, updown, wraparound);
    let _ = wsdisplay_param::<G>(dispdv, WSDISPLAYIO_SETPARAM, &mut dp);
}

/// `internal_command`: the command `ksym` of a key (`ksym2` its first symbol, for
/// `KS_Cmd`): whether it was one (the key is then done); `type_` set to a release for the
/// debugger key, whose command modifiers ddb discarded.
#[allow(non_upper_case_globals)] // the keysym names (`KS_Cmd_Screen0`), verbatim, as patterns
fn internal_command<G: ProcGlue>(
    sc: &WskbdSoftc<G>,
    dispdv: Option<&DevRef>,
    type_: &mut u32,
    ksym: KeysymT,
    ksym2: KeysymT,
) -> bool {
    let id = sc.id();
    let mut ksym = ksym;
    match ksym {
        KS_Cmd => {
            update_modifier(Some(sc), id, *type_, false, MOD_COMMAND);
            ksym = ksym2;
        }
        KS_Cmd1 => update_modifier(Some(sc), id, *type_, false, MOD_COMMAND1),
        KS_Cmd2 => update_modifier(Some(sc), id, *type_, false, MOD_COMMAND2),
        _ => {}
    }

    if *type_ != WSCONS_EVENT_KEY_DOWN {
        return false;
    }

    if ksym == KS_Cmd_Sleep {
        let _ = unported!("request_sleep (kern/subr_suspend.c)");
        return true;
    }

    let display = dispdv.and_then(wsdisplay_softc::<G>);

    match ksym {
        KS_Cmd_ScrollBack | KS_Cmd_ScrollFwd if id.oneset(MOD_ANYSHIFT) => {
            if let Some(ds) = display {
                let op = if ksym == KS_Cmd_ScrollBack {
                    WSDISPLAY_SCROLL_BACKWARD
                } else {
                    WSDISPLAY_SCROLL_FORWARD
                };
                wsscrollback(ds, op);
            }
            return true;
        }
        _ => {}
    }

    let backlight = match ksym {
        KS_Cmd_KbdBacklightUp => Some(KBD_BACKLIGHT_UP),
        KS_Cmd_KbdBacklightDown => Some(KBD_BACKLIGHT_DOWN),
        KS_Cmd_KbdBacklightToggle => Some(KBD_BACKLIGHT_TOGGLE),
        _ => None,
    };
    if let Some(cmd) = backlight {
        sc.kbd_backlight_cmd.store(cmd, Ordering::Relaxed);
        task_add(&SYSTQ, sc.kbd_backlight_task.as_pin());
        return true;
    }

    match ksym {
        KS_Cmd_BrightnessUp | KS_Cmd_BrightnessDown => {
            let step = if ksym == KS_Cmd_BrightnessUp { 1 } else { -1 };
            sc.brightness_steps.fetch_add(step, Ordering::Relaxed);
            task_add(&SYSTQ, sc.brightness_task.as_pin());
            return true;
        }
        KS_Cmd_BrightnessRotate => {
            wsdisplay_brightness_cycle::<G>(display);
            return true;
        }
        _ => {}
    }

    if !id.oneset(MOD_COMMAND) && !id.allset(MOD_COMMAND1 | MOD_COMMAND2) {
        return false;
    }

    if ksym == KS_Cmd_Debugger {
        wskbd_debugger(sc);
        // discard this key (ddb discarded command modifiers)
        *type_ = WSCONS_EVENT_KEY_UP;
        return true;
    }

    let (Some(d), Some(ds)) = (dispdv, display) else {
        return false;
    };

    match ksym {
        KS_Cmd_Screen0..=KS_Cmd_Screen11 => {
            let _ = wsdisplay_switch(ds, i32::from(ksym - KS_Cmd_Screen0), false);
            true
        }
        KS_Cmd_ResetEmul => {
            wsdisplay_reset(ds, WsdisplayResetops::WSDISPLAY_RESETEMUL);
            true
        }
        KS_Cmd_ResetClose => {
            wsdisplay_reset(ds, WsdisplayResetops::WSDISPLAY_RESETCLOSE);
            true
        }
        KS_Cmd_KbdReset => KBD_RESET.is_some_and(|kbd_reset| {
            reset_command(sc, kbd_reset, type_);
            true
        }),
        KS_Cmd_BacklightOn | KS_Cmd_BacklightOff | KS_Cmd_BacklightToggle => {
            change_displayparam::<G>(
                d,
                WSDISPLAYIO_PARAM_BACKLIGHT,
                if ksym == KS_Cmd_BacklightOff { -1 } else { 1 },
                ksym == KS_Cmd_BacklightToggle,
            );
            true
        }
        KS_Cmd_ContrastUp | KS_Cmd_ContrastDown | KS_Cmd_ContrastRotate => {
            change_displayparam::<G>(
                d,
                WSDISPLAYIO_PARAM_CONTRAST,
                if ksym == KS_Cmd_ContrastDown { -1 } else { 1 },
                ksym == KS_Cmd_ContrastRotate,
            );
            true
        }
        _ => false,
    }
}

/// `wskbd_translate`: key event `type_` of key code `value` through `id` (the keyboard
/// `sc`'s, the C's `t_sc`, whose display is `dispdv`): the number of keysyms it left in
/// `id`'s symbols.
#[allow(non_upper_case_globals)] // the keysym names (`KS_Shift_L`), verbatim, as patterns
pub fn wskbd_translate<G: ProcGlue>(
    sc: Option<&WskbdSoftc<G>>,
    dispdv: Option<&DevRef>,
    id: &WskbdInternal,
    type_: u32,
    value: i32,
) -> usize {
    let mut type_ = type_;

    if type_ == WSCONS_EVENT_ALL_KEYS_UP {
        if let Some(sc) = sc {
            sc.stop_repeat();
        }
        id.modifiers.fetch_and(
            !(MOD_HELD | MOD_MODESHIFT | MOD_MODELOCK),
            Ordering::Relaxed,
        );
        return 0;
    }

    let kp = match sc {
        Some(sc) => match sc.map_entry(value) {
            Some(e) => e,
            None => return 0,
        },
        None => wskbd_get_mapentry(&id.keymap(), value),
    };

    // if this key has a command, process it first
    let mut iscommand = false;
    if let Some(sc) = sc
        && kp.command != KS_voidSymbol
    {
        iscommand = internal_command(sc, dispdv, &mut type_, kp.command, kp.group1[0]);
    }

    // Now update modifiers
    let modifier = match kp.group1[0] {
        KS_Shift_L => Some((false, MOD_SHIFT_L)),
        KS_Shift_R => Some((false, MOD_SHIFT_R)),
        KS_Shift_Lock => Some((true, MOD_SHIFTLOCK)),
        KS_Caps_Lock => Some((true, MOD_CAPSLOCK)),
        KS_Control_L => Some((false, MOD_CONTROL_L)),
        KS_Control_R => Some((false, MOD_CONTROL_R)),
        KS_Alt_L => Some((false, MOD_META_L)),
        KS_Alt_R => Some((false, MOD_META_R)),
        KS_Mode_switch => Some((false, MOD_MODESHIFT)),
        KS_Mode_Lock => Some((true, MOD_MODELOCK)),
        KS_Num_Lock => Some((true, MOD_NUMLOCK)),
        _ => None,
    };
    if let Some((toggle, mask)) = modifier {
        update_modifier(sc, id, type_, toggle, mask);
    } else if kp.group1[0] == KS_Hold_Screen {
        if let Some(sc) = sc {
            update_modifier(Some(sc), id, type_, true, MOD_HOLDSCREEN);
            if let Some(d) = dispdv {
                wsdisplay_kbdholdscreen::<G>(d, id.oneset(MOD_HOLDSCREEN));
            }
        }
    } else if let Some(sc) = sc
        && sc.repeating.load(Ordering::Relaxed) != 0
    {
        let repkey = sc.repkey.load(Ordering::Relaxed);
        if (type_ == WSCONS_EVENT_KEY_UP && value != repkey)
            || (type_ == WSCONS_EVENT_KEY_DOWN && value == repkey)
        {
            return 0;
        }
    }

    if let Some(sc) = sc {
        sc.stop_repeat();
        sc.repkey.store(value, Ordering::Relaxed);
    }

    // If this is a key release or we are in command mode, we are done
    if type_ != WSCONS_EVENT_KEY_DOWN || iscommand {
        return 0;
    }

    // Get the keysym
    let in_group2 = id.mods() & (MOD_MODESHIFT | MOD_MODELOCK) != 0 && !id.oneset(MOD_ANYCONTROL);
    let group = if in_group2 { kp.group2 } else { kp.group1 };

    let gindex;
    let ksym;
    if id.mods() & MOD_NUMLOCK != 0 && ks_group(u32::from(group[1])) == KS_GROUP_Keypad {
        gindex = usize::from(!id.oneset(MOD_ANYSHIFT));
        ksym = group[gindex];
    } else if id.mods() & (MOD_CAPSLOCK | MOD_ANYSHIFT) == MOD_CAPSLOCK {
        // CAPS alone should only affect letter keys
        gindex = 0;
        ksym = ksym_upcase(group[0]);
    } else {
        gindex = usize::from(id.oneset(MOD_ANYSHIFT));
        ksym = group[gindex];
    }

    // Submit Audio keys for hotkey processing
    if ks_group(u32::from(ksym)) == KS_GROUP_Function {
        let dir = match ksym {
            KS_AudioMute => Some(0),
            KS_AudioLower => Some(-1),
            KS_AudioRaise => Some(1),
            _ => None,
        };
        if let Some(dir) = dir {
            if crate::dev::audio::kbdcontrol_enabled() {
                // Before the console keyboard attaches there is no softc (the module's
                // deviations): the cookie of none.
                let cookie = sc.map_or(0, |s| s.audiocookie.load(Ordering::Relaxed));
                let _ = crate::dev::audio::wskbd_set_mixervolume_dev::<G>(cookie, dir, 1);
            }
            return 0;
        }
    }

    // Process compose sequence and dead accents
    let mut res = KS_voidSymbol;

    let g = ks_group(u32::from(ksym));
    if g == KS_GROUP_Ascii || g == KS_GROUP_Keypad || g == KS_GROUP_Function {
        res = ksym;
    } else if g == KS_GROUP_Mod {
        if ksym == KS_Multi_key {
            // Not in the C (OPENBSD_BUGS, row 23): a key down sets the modifier and
            // lights the compose LED; the C passes 1, `WSCONS_EVENT_KEY_UP`, which clears it.
            update_modifier(sc, id, WSCONS_EVENT_KEY_DOWN, false, MOD_COMPOSE);
            id.composelen.store(2, Ordering::Relaxed);
        }
    } else if g == KS_GROUP_Dead {
        if id.composelen.load(Ordering::Relaxed) == 0 {
            update_modifier(sc, id, WSCONS_EVENT_KEY_DOWN, false, MOD_COMPOSE);
            id.composelen.store(1, Ordering::Relaxed);
            id.composebuf[0].store(ksym, Ordering::Relaxed);
        } else {
            res = ksym;
        }
    }

    if res == KS_voidSymbol {
        return 0;
    }

    let mut composelen = id.composelen.load(Ordering::Relaxed);
    if composelen > 0 {
        // If the compose key also serves as AltGr (i.e. set to both KS_Multi_key and
        // KS_Mode_switch), and would provide a valid, distinct combination as AltGr, leave
        // compose mode.
        if composelen == 2 && in_group2 && kp.group1[gindex] != kp.group2[gindex] {
            composelen = 0;
            id.composelen.store(0, Ordering::Relaxed);
            // The sequence ends here too (row 23): its LED goes off, as at a composition's
            // end below.
            update_modifier(sc, id, 0, false, MOD_COMPOSE);
        }

        if composelen != 0 {
            let at = usize::try_from(2 - composelen).unwrap_or(0).min(1);
            id.composebuf[at].store(res, Ordering::Relaxed);
            composelen -= 1;
            id.composelen.store(composelen, Ordering::Relaxed);
            if composelen == 0 {
                let buf = [
                    id.composebuf[0].load(Ordering::Relaxed),
                    id.composebuf[1].load(Ordering::Relaxed),
                ];
                res = wskbd_compose_value(&buf);
                update_modifier(sc, id, 0, false, MOD_COMPOSE);
            } else {
                return 0;
            }
        }
    }

    // We are done, return the symbol
    if ks_group(u32::from(res)) == KS_GROUP_Ascii {
        if id.oneset(MOD_ANYCONTROL) {
            if (KS_at..=KS_z).contains(&res) || res == KS_space {
                res &= 0x1f;
            } else if res == KS_2 {
                res = 0x00;
            } else if (KS_3..=KS_7).contains(&res) {
                res = KS_Escape + (res - KS_3);
            } else if res == KS_8 {
                res = KS_Delete;
            }
        }
        if id.oneset(MOD_ANYMETA) {
            if id.flags.load(Ordering::Relaxed) & WSKFL_METAESC != 0 {
                id.set_symbol(0, KS_Escape);
                id.set_symbol(1, res);
                return 2;
            }
            res |= 0x80;
        }
    }

    id.set_symbol(0, res);
    1
}

/// The reset key, where `machdep.kbdreset`, `kbd_reset`, says what it does: 1 asks init to halt the
/// machine (`SIGUSR1`), once; 2 enters the debugger, which discards the key as its own does; any other
/// is nothing.
fn reset_command<G: ProcGlue>(sc: &WskbdSoftc<G>, kbd_reset: &AtomicI32, type_: &mut u32) {
    match kbd_reset.load(Ordering::Relaxed) {
        2 => {
            wskbd_debugger(sc);
            *type_ = WSCONS_EVENT_KEY_UP;
        }
        1 => {
            kbd_reset.store(0, Ordering::Relaxed);
            if let Some(init) = G::tables().initprocess.get() {
                prsignal::<G>(init, SIGUSR1);
            }
        }
        _ => {}
    }
}

/// `wskbd_debugger`: the console keyboard's debugger key: its driver's routine, or
/// `db_enter()`, when `db_console` (`ddb.console`) allows it ([`WsKbdCons::debugger`]).
fn wskbd_debugger<G: ProcGlue>(sc: &WskbdSoftc<G>) {
    wskbd_debugger_gated(sc, DB_CONSOLE.load(Ordering::Relaxed) != 0);
}

/// [`wskbd_debugger`] with `db_console` read: nothing unless the keyboard is the console's
/// and `db_console` is set, the C's one test before either way into the debugger.
fn wskbd_debugger_gated<G: ProcGlue>(sc: &WskbdSoftc<G>, db_console: bool) {
    if !sc.isconsole.load(Ordering::Relaxed) || !db_console {
        return;
    }
    let ops = *CONSOLE_OPS.read();
    match ops {
        Some(ops) => ops.debugger(),
        None => console_break(),
    }
}

/// `wskbd_set_keymap`: `map` in force (`sc_map`, `sc_maplen`), the old one freed with its
/// last handle, after the slot's write ([`replace_hard`]).
fn wskbd_set_keymap<G: ProcGlue>(sc: &WskbdSoftc<G>, map: MArray<WsconsKeymap>) {
    let Some(new) = MArc::new(M_DEVBUF, M_WAITOK, map) else {
        kpanic(format_args!("wskbd_set_keymap: malloc M_WAITOK failed"));
    };
    drop(replace_hard(&sc.map, Some(new)));
}

/// `wskbd_kbd_backlight_task`: the keyboard backlight key's step, through the hooks.
fn wskbd_kbd_backlight_task<G: ProcGlue>(a: &AnyArc) {
    let Some(sc) = a.downcast_ref::<WskbdSoftc<G>>() else {
        return;
    };
    let (Some(get), Some(set)) = (GET_BACKLIGHT.get(), SET_BACKLIGHT.get()) else {
        return;
    };

    let cmd = sc
        .kbd_backlight_cmd
        .swap(KBD_BACKLIGHT_NONE, Ordering::Relaxed);
    if cmd != KBD_BACKLIGHT_UP && cmd != KBD_BACKLIGHT_DOWN && cmd != KBD_BACKLIGHT_TOGGLE {
        return;
    }

    let mut data = WskbdBacklight::default();
    let _ = get(&mut data);
    data.curval = kbd_backlight_value(&data, cmd);
    let _ = set(&mut data);
}

/// The keyboard backlight's next value for command `cmd`: an eighth of the range up or
/// down, or half of it toggled on, clamped to 0..=255 (64-bit arithmetic: the module's
/// deviations).
fn kbd_backlight_value(data: &WskbdBacklight, cmd: u32) -> u32 {
    let range = i64::from(data.max) - i64::from(data.min) + 1;
    let step = range / 8;
    let cur = i64::from(data.curval);
    let val = match cmd {
        KBD_BACKLIGHT_UP => cur + step,
        KBD_BACKLIGHT_DOWN => cur - step,
        _ if cur != 0 => 0,
        _ => range / 2,
    };
    // Clamped to 0..=0xff: a `u32`.
    u32::try_from(val.clamp(0, 0xff)).unwrap_or(0)
}

/// `wskbd_brightness_task`: the brightness keys' steps, on the default display.
fn wskbd_brightness_task<G: ProcGlue>(a: &AnyArc) {
    let Some(sc) = a.downcast_ref::<WskbdSoftc<G>>() else {
        return;
    };
    let steps = sc.brightness_steps.swap(0, Ordering::Relaxed);
    let dir = if steps < 0 { -1 } else { 1 };

    for _ in 0..steps.unsigned_abs() {
        wsdisplay_brightness_step::<G>(None, dir);
    }
}

impl<G: ProcGlue> WsSource<G> for WskbdSoftc<G> {
    fn src_type(&self) -> i32 {
        WSMUX_KBD
    }
    fn evsrc(&self) -> &Wsevsrc<G> {
        &self.sc_base
    }
    fn dopen(&self, evp: &MArc<Wseventvar<G>>) -> Result<(), Errno> {
        wskbd_mux_open(self, evp)
    }
    fn dclose(&self) -> Result<(), Errno> {
        wskbd_mux_close(self);
        Ok(())
    }
    fn dioctl(
        &self,
        cmd: u64,
        data: &mut [u8],
        flag: i32,
        p: Option<&Thread<G>>,
    ) -> Result<(), Errno> {
        wskbd_do_ioctl(self, cmd, data, flag, p)
    }
    fn has_ddispioctl(&self) -> bool {
        true
    }
    fn ddispioctl(
        &self,
        cmd: u64,
        data: &mut [u8],
        flag: i32,
        p: Option<&Thread<G>>,
    ) -> Result<bool, Errno> {
        wskbd_displayioctl(self, cmd, data, flag, p)
    }
    fn has_dsetdisplay(&self) -> bool {
        true
    }
    fn dsetdisplay(&self, displaydv: Option<&DevRef>) -> Result<(), Errno> {
        wskbd_set_display(self, displaydv)
    }
}

impl<G: ProcGlue> Driver for WskbdDriver<G> {
    const NAME: &'static [u8] = b"wskbd";
    const CLASS: Devclass = DV_TTY;
    type Bus = WsKbdDev;
    type Softc = WskbdSoftc<G>;

    fn units() -> &'static UnitTable {
        &WSKBD_UNITS
    }
    fn softc(id: &Ident<'_>) -> WskbdSoftc<G> {
        match WskbdSoftc::<G>::new(*id.xname, id.unit, M_NOWAIT) {
            Some(sc) => sc,
            None => kpanic(format_args!(
                "config_make_softc: allocation for device softc failed"
            )),
        }
    }
    fn probe(_parent: Option<&DevRef>, m: &Match, ap: &WsKbdArgs) -> i32 {
        wskbd_match(m.row(), ap)
    }
    fn attach(parent: Option<&DevRef>, dev: &DevRef, _sc: &WskbdSoftc<G>, ap: &WsKbdArgs) {
        wskbd_attach::<G>(parent, dev, ap);
    }
    fn detach(dev: &DevRef, _sc: &WskbdSoftc<G>, flags: i32) -> Result<(), Errno> {
        wskbd_detach::<G>(dev, flags)
    }
    fn activate(dev: &DevRef, _sc: &WskbdSoftc<G>, act: i32) -> Option<Result<(), Errno>> {
        Some(wskbd_activate::<G>(dev, act))
    }
}

impl<G: ProcGlue> CharDevice<G> for WskbdDev<G> {
    fn open(&self, dev: Dev, oflags: i32, devtype: i32, p: &Thread<G>) -> Result<(), Errno> {
        wskbdopen::<G>(dev, oflags, devtype, p)
    }

    fn close(
        &self,
        dev: Dev,
        fflag: i32,
        devtype: i32,
        p: Option<&Thread<G>>,
    ) -> Result<(), Errno> {
        wskbdclose::<G>(dev, fflag, devtype, p)
    }

    fn read(&self, dev: Dev, uio: &mut Uio<'_, G>, ioflag: i32) -> Result<(), Errno> {
        wskbdread::<G>(dev, uio, ioflag)
    }

    fn ioctl(
        &self,
        dev: Dev,
        cmd: u64,
        data: &mut [u8],
        fflag: i32,
        p: &Thread<G>,
    ) -> Result<(), Errno> {
        wskbdioctl::<G>(dev, cmd, data, fflag, p)
    }

    fn kqfilter(&self, dev: Dev, kn: &Knote<G>) -> Result<(), Errno> {
        wskbdkqfilter::<G>(dev, kn)
    }
}

/// Test hook: the console keyboard's state forgotten (`wskbd_console_*`, `wskbd_cngetc`'s
/// position, the defaults). The console device's handle is forgotten, not dropped: it may
/// be an earlier test's memory (`testing.md`). The backlight hooks are set once for the
/// process and stay.
#[cfg(any(test, feature = "doubles"))]
pub fn wskbd_test_reset() {
    core::mem::forget(CONSOLE_DEVICE.replace(None));
    core::mem::forget(CONSOLE_DISPDV.replace(None));
    let _ = CONSOLE_OPS.replace(None);
    let _ = CONSOLE_DATA.keydesc.replace(&[]);
    CONSOLE_DATA.layout.store(KB_NONE, Ordering::Relaxed);
    CONSOLE_DATA.modifiers.store(0, Ordering::Relaxed);
    CONSOLE_DATA.composelen.store(0, Ordering::Relaxed);
    CONSOLE_DATA.flags.store(0, Ordering::Relaxed);
    CONSOLE_INITTED.store(false, Ordering::Relaxed);
    CNGETC_NUM.store(0, Ordering::Relaxed);
    CNGETC_POS.store(0, Ordering::Relaxed);
    DEFAULT_BELL.set(&BellCell::default_bell().get());
    DEFAULT_KEYREPEAT
        .set(&KeyrepeatCell::new(WSKBD_DEFAULT_KEYREPEAT_DEL1, WSKBD_DEFAULT_KEYREPEAT_DELN).get());
}

/* </CODE> */

/* <TESTS> */
#[cfg(test)]
pub(crate) mod tests {
    // Host tests of the keyboard: the keysym translation (modifiers, locks, control and meta,
    // the keypad, dead keys and compose) through the console's path and through an attached
    // keyboard's map, the LEDs, event mode, the ioctls and their bounds (the bell, key repeat,
    // the map, the encodings), binding to a display and to a mux, the console's polled
    // routines, the audio keys, and the commands the C compiles for arm64.
    //
    // The keyboards are attached by hand on nodes of their own, so the tests run in
    // parallel; the ones that need `wskbd_cd.cd_devs` (the unit table) hold the page system's
    // lock as autoconf's tests do, and the ones that need the console keyboard hold
    // `CONSOLE`.

    use core::cell::Cell;
    use std::collections::VecDeque;
    use std::sync::{Mutex, MutexGuard, PoisonError};
    use std::vec::Vec;

    use super::*;
    use crate::dev::autoconf::config_attach;
    use crate::dev::autoconf::tests::row_loc;
    use crate::dev::device::{DV_TTY, Device, DriverOps, FSTATE_NOTFOUND, Typed};
    use crate::dev::pv::virtio::test_node;
    use crate::dev::wscons::wsdisplay::tests::Fixture;
    use crate::dev::wscons::wsdisplay::wsdisplay_getactivescreen;
    use crate::dev::wscons::wskbdutil::tests::mapdata;
    use crate::dev::wscons::wsmux::wsmux_create;
    use crate::file::event::tests::Kg;
    use crate::testutil::{self, USER_BASE};
    use sysdefs::dev::wscons::ksym::{
        KB_APPLE, KB_DE, KB_HU, KB_NODEAD, KB_PT, KB_US, KS_1, KS_A, KS_B, KS_Cmd_Screen1, KS_KP_1,
        KS_KP_End, KS_Return, KS_a, KS_b, KS_eacute, KS_exclam, KS_f1, KS_f2,
    };

    type Sc = WskbdSoftc<Kg>;

    /// What the fake keyboard driver was told.
    #[derive(Default)]
    struct FakeState {
        /// The LEDs last lit.
        leds: AtomicI32,
        /// Enables minus disables.
        enabled: AtomicI32,
        /// The ioctls it saw.
        ioctls: Mutex<Vec<u64>>,
    }

    std::thread_local! {
        /// The state the next fake driver reports to (`WsKbdArgs::ops` is a `fn`).
        static NEXT: Cell<Option<&'static FakeState>> = const { Cell::new(None) };
    }

    /// The fake driver's operations for one keyboard.
    struct FakeOps(&'static FakeState);

    impl WsKbd for FakeOps {
        fn enable(&self, on: bool) -> Result<(), Errno> {
            self.0
                .enabled
                .fetch_add(if on { 1 } else { -1 }, Ordering::Relaxed);
            Ok(())
        }
        fn set_leds(&self, leds: i32) {
            self.0.leds.store(leds, Ordering::Relaxed);
        }
        fn ioctl(&self, cmd: u64, _data: &mut [u8], _flag: i32) -> Result<bool, Errno> {
            self.0.ioctls.lock().unwrap().push(cmd);
            Ok(cmd == WSKBDIO_COMPLEXBELL)
        }
    }

    fn fake_ops(_parent: &DevRef) -> Box<dyn WsKbd> {
        Box::new(FakeOps(NEXT.with(Cell::get).unwrap()))
    }

    static DRIVER: Typed<WskbdDriver<Kg>> = Typed::NEW;

    /// An attached keyboard with its node, its softc and its fake driver's state.
    struct Kbd {
        dev: DevRef,
        sc: MArc<Sc>,
        fake: &'static FakeState,
    }

    /// The arguments of a keyboard of `layout` over the fake driver.
    fn args(console: bool, layout: KbdT) -> WsKbdArgs {
        WsKbdArgs {
            console,
            keymap: mapdata(layout),
            ops: fake_ops,
            audiocookie: 7,
        }
    }

    /// A keyboard of `layout` attached by hand (no unit table, no mux), with no key repeat.
    fn keyboard(layout: KbdT) -> Kbd {
        keyboard_at(layout, &[-1, -1])
    }

    /// A keyboard of `layout` attached by hand with the locators `locs` (`console`, `mux`),
    /// with no key repeat.
    fn keyboard_at(layout: KbdT, locs: &'static [i64]) -> Kbd {
        testutil::install();
        let fake: &'static FakeState = Box::leak(Box::default());
        NEXT.with(|n| n.set(Some(fake)));
        let row = row_loc(&DRIVER, &[], locs, 0, FSTATE_NOTFOUND, 0);
        let mut xname = [0u8; 16];
        xname[..6].copy_from_slice(b"wskbd0");
        let id = Ident {
            class: DV_TTY,
            unit: 0,
            xname: &xname,
            row,
            parent: None,
        };
        let dev = Device::new(&id, 0, DRIVER.make_softc(&id));
        let parent = test_node(row, "ukbd0");
        DRIVER.attach(Some(&parent), &dev, &Aux::Typed(&args(false, layout)));
        let sc = wskbd_arc::<Kg>(&dev).unwrap();
        sc.keyrepeat.set(&WskbdKeyrepeatData::default());
        Kbd { dev, sc, fake }
    }

    /// A translation state over the test layouts, as the console keyboard's before it
    /// attaches.
    fn state(layout: KbdT) -> WskbdInternal {
        let id = WskbdInternal::new();
        let _ = id.keydesc.replace(mapdata(layout).keydesc);
        wskbd_update_layout(&id, layout);
        id
    }

    /// `wskbd_translate` of `id` alone (the console's path) or of `sc`'s.
    fn xlate(sc: Option<&Sc>, id: &WskbdInternal, type_: u32, kc: i32) -> usize {
        wskbd_translate(sc, None, id, type_, kc)
    }

    /// Presses and releases key `kc`: the keysyms the press produced.
    fn tap_sc(sc: Option<&Sc>, id: &WskbdInternal, kc: i32) -> Vec<KeysymT> {
        let n = xlate(sc, id, WSCONS_EVENT_KEY_DOWN, kc);
        let (syms, n) = id.symbols(n);
        let syms = syms[..n].to_vec();
        assert_eq!(xlate(sc, id, WSCONS_EVENT_KEY_UP, kc), 0);
        syms
    }

    fn tap(id: &WskbdInternal, kc: i32) -> Vec<KeysymT> {
        tap_sc(None, id, kc)
    }

    fn down_sc(sc: Option<&Sc>, id: &WskbdInternal, kc: i32) {
        assert_eq!(xlate(sc, id, WSCONS_EVENT_KEY_DOWN, kc), 0, "a modifier");
    }

    fn up_sc(sc: Option<&Sc>, id: &WskbdInternal, kc: i32) {
        assert_eq!(xlate(sc, id, WSCONS_EVENT_KEY_UP, kc), 0);
    }

    fn down(id: &WskbdInternal, kc: i32) {
        down_sc(None, id, kc);
    }

    fn up(id: &WskbdInternal, kc: i32) {
        up_sc(None, id, kc);
    }

    /// An ioctl argument of `T` as bytes.
    fn bytes<T: AbiPod>(v: &T) -> Vec<u8> {
        let mut b = std::vec![0u8; size_of::<T>()];
        ret(&mut b, v).unwrap();
        b
    }

    // USB key codes (usage page 7), as the test layouts have them.
    const A: i32 = 4;
    const C: i32 = 6;
    const E: i32 = 8;
    const Y: i32 = 28;
    const ONE: i32 = 30;
    const TWO: i32 = 31;
    const THREE: i32 = 32;
    const RET: i32 = 40;
    const DEAD_ACUTE_DE: i32 = 46;
    const CAPS: i32 = 57;
    const NUMLOCK: i32 = 83;
    const KP1: i32 = 89;
    const MUTE: i32 = 127;
    const CTRL_L: i32 = 224;
    const SHIFT_L: i32 = 225;
    const ALT_L: i32 = 226;
    const ALT_R: i32 = 230;

    #[test]
    fn plain_and_shifted_keys() {
        let id = state(KB_US | KB_DEFAULT);
        assert_eq!(tap(&id, A), [KS_a]);
        assert_eq!(tap(&id, ONE), [KS_1]);
        assert_eq!(tap(&id, RET), [KS_Return]);
        down(&id, SHIFT_L);
        assert_eq!(tap(&id, A), [KS_A]);
        assert_eq!(tap(&id, ONE), [KS_exclam]);
        up(&id, SHIFT_L);
        assert_eq!(tap(&id, A), [KS_a]);
        assert_eq!(tap(&id, 1000), [], "a code no layout has");
    }

    #[test]
    fn caps_lock_changes_letters_only() {
        let id = state(KB_US);
        assert_eq!(tap(&id, CAPS), []);
        assert_eq!(id.mods() & MOD_CAPSLOCK, MOD_CAPSLOCK);
        assert_eq!(tap(&id, A), [KS_A]);
        assert_eq!(tap(&id, ONE), [KS_1]);
        down(&id, SHIFT_L);
        assert_eq!(tap(&id, A), [KS_A], "shift and caps: the shifted symbol");
        assert_eq!(tap(&id, ONE), [KS_exclam]);
        up(&id, SHIFT_L);
        assert_eq!(tap(&id, CAPS), []);
        assert_eq!(tap(&id, A), [KS_a]);
    }

    #[test]
    fn control_and_meta() {
        let id = state(KB_US);
        down(&id, CTRL_L);
        assert_eq!(tap(&id, C), [0x03]);
        assert_eq!(tap(&id, TWO), [0x00]);
        assert_eq!(tap(&id, THREE), [KS_Escape]);
        up(&id, CTRL_L);

        down(&id, ALT_L);
        assert_eq!(tap(&id, A), [KS_a | 0x80]);
        up(&id, ALT_L);

        let id = state(KB_US | KB_METAESC);
        down(&id, ALT_L);
        assert_eq!(tap(&id, A), [KS_Escape, KS_a]);
        // All keys up drops the held modifiers.
        assert_eq!(xlate(None, &id, WSCONS_EVENT_ALL_KEYS_UP, 0), 0);
        assert_eq!(tap(&id, A), [KS_a]);
    }

    #[test]
    fn num_lock_picks_the_keypad_digit() {
        let id = state(KB_US);
        assert_eq!(tap(&id, KP1), [KS_KP_End]);
        assert_eq!(tap(&id, NUMLOCK), []);
        assert_eq!(tap(&id, KP1), [KS_KP_1]);
        down(&id, SHIFT_L);
        assert_eq!(tap(&id, KP1), [KS_KP_End]);
    }

    #[test]
    fn dead_accent_and_compose() {
        // German: the acute dead key, then e.
        let id = state(KB_DE);
        assert_eq!(tap(&id, Y), [KS_z]);
        assert_eq!(tap(&id, DEAD_ACUTE_DE), []);
        assert_eq!(id.composelen.load(Ordering::Relaxed), 1);
        // Row 23 (the C clears it here): `MOD_COMPOSE` is set while the sequence waits, and
        // cleared at its end.
        assert_eq!(id.mods() & MOD_COMPOSE, MOD_COMPOSE);
        assert_eq!(tap(&id, E), [KS_eacute]);
        assert_eq!(id.composelen.load(Ordering::Relaxed), 0);
        assert_eq!(id.mods() & MOD_COMPOSE, 0);

        // US: shifted right Alt is Multi_key; a a composes to @.
        let id = state(KB_US);
        down(&id, SHIFT_L);
        assert_eq!(tap(&id, ALT_R), []);
        up(&id, SHIFT_L);
        assert_eq!(id.composelen.load(Ordering::Relaxed), 2);
        assert_eq!(tap(&id, A), []);
        assert_eq!(tap(&id, A), [KS_at]);
    }

    #[test]
    fn attached_keyboard_uses_its_map_and_lights_its_leds() {
        let k = keyboard(KB_US | KB_DEFAULT);
        let sc = Some(&*k.sc);
        let id = k.sc.id();
        assert!(ptr::eq(id, &k.sc.own), "not the console's");
        assert_eq!(k.sc.maplen(), 232);
        assert_eq!(tap_sc(sc, id, A), [KS_a]);
        assert_eq!(
            xlate(sc, id, WSCONS_EVENT_KEY_DOWN, 232),
            0,
            "out of the map"
        );
        assert_eq!(xlate(sc, id, WSCONS_EVENT_KEY_DOWN, -1), 0);

        assert_eq!(tap_sc(sc, id, CAPS), []);
        assert_eq!(k.fake.leds.load(Ordering::Relaxed), WSKBD_LED_CAPS);
        assert_eq!(tap_sc(sc, id, CAPS), []);
        assert_eq!(k.fake.leds.load(Ordering::Relaxed), 0);
        assert_eq!(tap_sc(sc, id, NUMLOCK), []);
        assert_eq!(k.fake.leds.load(Ordering::Relaxed), WSKBD_LED_NUM);
        assert_eq!(tap_sc(sc, id, NUMLOCK), []);

        // Row 23 (not in the C, which never lights it): the compose LED while a compose
        // sequence (shifted right Alt, US's Multi_key) waits for its two keys, off once they
        // compose; the state `WSKBDIO_GETLEDS` reports.
        down_sc(sc, id, SHIFT_L);
        assert_eq!(tap_sc(sc, id, ALT_R), []);
        up_sc(sc, id, SHIFT_L);
        assert_eq!(k.fake.leds.load(Ordering::Relaxed), WSKBD_LED_COMPOSE);
        assert_eq!(k.sc.ledstate.load(Ordering::Relaxed), WSKBD_LED_COMPOSE);
        assert_eq!(tap_sc(sc, id, A), []);
        assert_eq!(k.fake.leds.load(Ordering::Relaxed), WSKBD_LED_COMPOSE);
        assert_eq!(tap_sc(sc, id, A), [KS_at]);
        assert_eq!(k.fake.leds.load(Ordering::Relaxed), 0);
        assert_eq!(k.sc.ledstate.load(Ordering::Relaxed), 0);

        // Ctrl_L carries KS_Cmd1, Alt_L KS_Cmd2: both held is command mode, where a key that
        // is no command is swallowed.
        down_sc(sc, id, CTRL_L);
        down_sc(sc, id, ALT_L);
        assert_eq!(
            id.mods() & (MOD_COMMAND1 | MOD_COMMAND2),
            MOD_COMMAND1 | MOD_COMMAND2
        );
        up_sc(sc, id, ALT_L);
        up_sc(sc, id, CTRL_L);
        assert_eq!(id.mods() & (MOD_COMMAND1 | MOD_COMMAND2), 0);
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

    #[test]
    fn event_mode_queues_the_raw_key_codes() {
        let k = keyboard(KB_US);
        let sc = &*k.sc;
        let evar = sc.sc_base.me_evar();
        evar.wsevent_init().unwrap();
        wskbd_do_open(sc, evar).unwrap();
        assert_eq!(k.fake.enabled.load(Ordering::Relaxed), 1);
        assert!(!sc.translating());
        assert_eq!(wskbd_do_open(sc, evar), Err(Errno::EBUSY));

        wskbd_input::<Kg>(&k.dev, WSCONS_EVENT_KEY_DOWN, A);
        wskbd_input::<Kg>(&k.dev, WSCONS_EVENT_KEY_UP, A);
        let mut r = Reader {
            room: 1024,
            got: Vec::new(),
        };
        evar.wsevent_read(&mut r, 0).unwrap();
        assert_eq!(r.got.len(), 2 * size_of::<WsconsEvent>());
        let ev = |i: usize| -> WsconsEvent { arg(&r.got[i * size_of::<WsconsEvent>()..]).unwrap() };
        assert_eq!((ev(0).type_, ev(0).value), (WSCONS_EVENT_KEY_DOWN, A));
        assert_eq!((ev(1).type_, ev(1).value), (WSCONS_EVENT_KEY_UP, A));

        wskbd_mux_close(sc);
        assert_eq!(k.fake.enabled.load(Ordering::Relaxed), 0);
        assert!(sc.translating());
        evar.wsevent_fini();
    }

    #[test]
    fn bell_repeat_and_encoding_ioctls() {
        let k = keyboard(KB_US | KB_DEFAULT);
        let sc = &*k.sc;
        let ioctl = |cmd, data: &mut [u8], flag| {
            wskbd_displayioctl_sc::<Kg>(sc, cmd, data, flag, None, false)
        };

        let mut b = [0u8; size_of::<WskbdBellData>()];
        assert_eq!(ioctl(WSKBDIO_GETBELL, &mut b, FREAD), Ok(true));
        let bell: WskbdBellData = arg(&b).unwrap();
        assert_eq!(
            (bell.which, bell.pitch, bell.period, bell.volume),
            (WSKBD_BELL_DOALL, 400, 100, 50)
        );
        ret(
            &mut b,
            &WskbdBellData {
                which: WSKBD_BELL_DOPITCH,
                pitch: 1000,
                period: 1,
                volume: 1,
            },
        )
        .unwrap();
        assert_eq!(ioctl(WSKBDIO_SETBELL, &mut b, FREAD), Err(Errno::EACCES));
        assert_eq!(ioctl(WSKBDIO_SETBELL, &mut b, FWRITE), Ok(true));
        assert_eq!(ioctl(WSKBDIO_GETBELL, &mut b, FREAD), Ok(true));
        let bell: WskbdBellData = arg(&b).unwrap();
        assert_eq!((bell.pitch, bell.period, bell.volume), (1000, 100, 50));
        assert_eq!(
            ioctl(WSKBDIO_BELL, &mut [], FWRITE),
            Ok(true),
            "the driver rings it"
        );
        assert_eq!(*k.fake.ioctls.lock().unwrap(), [WSKBDIO_COMPLEXBELL]);
        assert_eq!(
            ioctl(WSKBDIO_SETDEFAULTBELL, &mut b, FWRITE),
            Err(Errno::EPERM)
        );

        let mut r = [0u8; size_of::<WskbdKeyrepeatData>()];
        assert_eq!(ioctl(WSKBDIO_GETKEYREPEAT, &mut r, FREAD), Ok(true));
        let rep: WskbdKeyrepeatData = arg(&r).unwrap();
        assert_eq!(
            (rep.which, rep.del1, rep.delN),
            (WSKBD_KEYREPEAT_DOALL, 0, 0)
        );
        assert_eq!(ioctl(WSKBDIO_GETDEFAULTKEYREPEAT, &mut r, FREAD), Ok(true));
        let rep: WskbdKeyrepeatData = arg(&r).unwrap();
        assert_eq!((rep.del1, rep.delN), (400, 100));

        let mut e = [0u8; 4];
        assert_eq!(ioctl(WSKBDIO_GETENCODING, &mut e, FREAD), Ok(true));
        assert_eq!(arg::<KbdT>(&e), Ok(KB_US), "without KB_DEFAULT");
        ret(&mut e, &KB_DE).unwrap();
        assert_eq!(ioctl(WSKBDIO_SETENCODING, &mut e, FWRITE), Ok(true));
        assert_eq!(sc.id().layout(), KB_DE);
        assert_eq!(
            tap_sc(Some(sc), sc.id(), Y),
            [KS_z],
            "the German map is loaded"
        );
        ret(&mut e, &(KB_HU | KB_APPLE)).unwrap();
        assert_eq!(
            ioctl(WSKBDIO_SETENCODING, &mut e, FWRITE),
            Err(Errno::EINVAL)
        );
        ret(&mut e, &KB_USER).unwrap();
        assert_eq!(
            ioctl(WSKBDIO_SETENCODING, &mut e, FWRITE),
            Err(Errno::EINVAL)
        );

        // Not wskbd's and not the driver's.
        assert_eq!(ioctl(0x1234, &mut e, FREAD), Ok(false));
        assert_eq!(
            wskbd_do_ioctl_sc::<Kg>(sc, 0x1234, &mut e, FREAD, None, false),
            Err(Errno::ENOTTY)
        );
        // FIOASYNC needs an open queue.
        assert_eq!(
            wskbd_do_ioctl_sc::<Kg>(sc, FIOASYNC, &mut e, FREAD, None, false),
            Err(Errno::EINVAL)
        );
        // A request shorter than its structure.
        assert_eq!(ioctl(WSKBDIO_GETBELL, &mut e, FREAD), Err(Errno::EINVAL));
    }

    #[test]
    fn key_repeat_and_bell_take_any_user_value() {
        let k = keyboard(KB_US);
        let sc = &*k.sc;
        let mut r = bytes(&WskbdKeyrepeatData {
            which: WSKBD_KEYREPEAT_DOALL,
            del1: u32::MAX,
            delN: u32::MAX,
        });
        let ioctl =
            |cmd, data: &mut [u8]| wskbd_displayioctl_sc::<Kg>(sc, cmd, data, FWRITE, None, false);
        assert_eq!(ioctl(WSKBDIO_SETKEYREPEAT, &mut r), Ok(true));
        assert_eq!(ioctl(WSKBDIO_GETKEYREPEAT, &mut r), Ok(true));
        let rep: WskbdKeyrepeatData = arg(&r).unwrap();
        assert_eq!((rep.del1, rep.delN), (u32::MAX, u32::MAX));
        // Only DODELN: the first delay kept.
        let mut r = bytes(&WskbdKeyrepeatData {
            which: WSKBD_KEYREPEAT_DODELN,
            del1: 1,
            delN: 0,
        });
        assert_eq!(ioctl(WSKBDIO_SETKEYREPEAT, &mut r), Ok(true));
        assert_eq!(
            (
                sc.keyrepeat.del1.load(Ordering::Relaxed),
                sc.keyrepeat.del_n.load(Ordering::Relaxed)
            ),
            (u32::MAX, 0)
        );

        let mut b = bytes(&WskbdBellData {
            which: WSKBD_BELL_DOALL,
            pitch: u32::MAX,
            period: u32::MAX,
            volume: u32::MAX,
        });
        assert_eq!(ioctl(WSKBDIO_COMPLEXBELL, &mut b), Ok(true));
        let rung: WskbdBellData = arg(&b).unwrap();
        assert_eq!(rung.pitch, u32::MAX, "the driver gets the user's values");
        assert_eq!(sc.bell.get().pitch, 400, "a complex bell sets nothing");
    }

    #[test]
    fn set_map_is_bounded_and_get_map_clamps() {
        let k = keyboard(KB_US | KB_DEFAULT);
        let sc = &*k.sc;
        let ioctl =
            |cmd, data: &mut [u8]| wskbd_displayioctl_sc::<Kg>(sc, cmd, data, FWRITE, None, false);
        let uaddr = USER_BASE + 0x4800;

        // Over WSKBDIO_MAXMAPLEN: refused before any allocation or copy.
        let mut m = bytes(&WskbdMapData {
            maplen: WSKBDIO_MAXMAPLEN + 1,
            _pad0: [0; 4],
            map: uaddr,
        });
        assert_eq!(ioctl(WSKBDIO_SETMAP, &mut m), Err(Errno::EINVAL));
        assert_eq!(sc.maplen(), 232);
        // A map the user cannot give.
        let mut m = bytes(&WskbdMapData {
            maplen: 4,
            _pad0: [0; 4],
            map: 0x10,
        });
        assert_eq!(ioctl(WSKBDIO_SETMAP, &mut m), Err(Errno::EFAULT));
        assert_eq!(sc.maplen(), 232, "the old map stays");

        // Three keys: key 2 is `b`.
        let mut ent = [VOID_KEY; 3];
        ent[2] = WsconsKeymap {
            command: KS_voidSymbol,
            group1: [KS_b, KS_B],
            group2: [KS_b, KS_B],
        };
        UserPtr::<WsconsKeymap>::new(uaddr)
            .copyout_slice(&ent)
            .unwrap();
        let mut m = bytes(&WskbdMapData {
            maplen: 3,
            _pad0: [0; 4],
            map: uaddr,
        });
        assert_eq!(ioctl(WSKBDIO_SETMAP, &mut m), Ok(true));
        assert_eq!(sc.maplen(), 3);
        assert_eq!(
            sc.id().layout(),
            KB_USER | KB_DEFAULT,
            "the variant bits wskbd handles kept"
        );
        assert_eq!(tap_sc(Some(sc), sc.id(), 2), [KS_b]);
        assert_eq!(tap_sc(Some(sc), sc.id(), A), [], "past the user's map");
        // The user's map is in force: KB_USER may be set now.
        let mut e = bytes(&KB_USER);
        assert_eq!(ioctl(WSKBDIO_SETENCODING, &mut e), Ok(true));

        // GETMAP of more than the map: the length clamped to it.
        let back = uaddr + 0x100;
        let mut m = bytes(&WskbdMapData {
            maplen: 100,
            _pad0: [0; 4],
            map: back,
        });
        assert_eq!(ioctl(WSKBDIO_GETMAP, &mut m), Ok(true));
        assert_eq!(arg::<WskbdMapData>(&m).unwrap().maplen, 3);
        let mut got = [VOID_KEY; 3];
        UserPtr::<WsconsKeymap>::new(back)
            .copyin_slice(&mut got)
            .unwrap();
        assert_eq!(got, ent);

        // An empty map: no key means anything.
        let mut m = bytes(&WskbdMapData {
            maplen: 0,
            _pad0: [0; 4],
            map: uaddr,
        });
        assert_eq!(ioctl(WSKBDIO_SETMAP, &mut m), Ok(true));
        assert_eq!(sc.maplen(), 0);
        assert_eq!(tap_sc(Some(sc), sc.id(), 2), []);
        assert_eq!(ioctl(WSKBDIO_GETMAP, &mut m), Ok(true));
        assert_eq!(arg::<WskbdMapData>(&m).unwrap().maplen, 0);
    }

    /// A void map entry.
    const VOID_KEY: WsconsKeymap = WsconsKeymap {
        command: KS_voidSymbol,
        group1: [KS_voidSymbol; 2],
        group2: [KS_voidSymbol; 2],
    };

    #[test]
    fn get_encodings_lists_the_layouts_and_faults_past_the_user() {
        let k = keyboard(KB_US);
        let sc = &*k.sc;
        let ioctl = |data: &mut [u8]| {
            wskbd_displayioctl_sc::<Kg>(sc, WSKBDIO_GETENCODINGS, data, FREAD, None, false)
        };
        let uaddr = USER_BASE + 0x4c00;
        let mut d = bytes(&WskbdEncodingData {
            nencodings: 100,
            _pad0: [0; 4],
            encodings: uaddr,
        });
        assert_eq!(ioctl(&mut d), Ok(true));
        let got: WskbdEncodingData = arg(&d).unwrap();
        assert_eq!(got.nencodings, 4, "the layouts before the table's end");
        let mut names = [0u32; 4];
        UserPtr::<KbdT>::new(uaddr)
            .copyin_slice(&mut names)
            .unwrap();
        assert_eq!(names, [KB_US, KB_DE, KB_DE | KB_NODEAD, KB_PT]);

        // An address whose names would wrap.
        let mut d = bytes(&WskbdEncodingData {
            nencodings: 2,
            _pad0: [0; 4],
            encodings: usize::MAX - 4,
        });
        assert_eq!(ioctl(&mut d), Err(Errno::EFAULT));
        // A negative count copies nothing.
        let mut d = bytes(&WskbdEncodingData {
            nencodings: -5,
            _pad0: [0; 4],
            encodings: 0,
        });
        assert_eq!(ioctl(&mut d), Ok(true));
        assert_eq!(arg::<WskbdEncodingData>(&d).unwrap().nencodings, -5);
    }

    #[test]
    fn display_binding() {
        let k = keyboard(KB_US);
        let sc = &*k.sc;
        let disp = test_node(k.dev.row(), "wsdisplay9");

        assert_eq!(wskbd_set_display(sc, None), Err(Errno::ENXIO));
        assert_eq!(wskbd_set_display(sc, Some(&disp)), Ok(()));
        assert_eq!(k.fake.enabled.load(Ordering::Relaxed), 1);
        assert!(sc.sc_base.dispdv().is_some_and(|d| MArc::ptr_eq(&d, &disp)));
        assert_eq!(wskbd_set_display(sc, Some(&disp)), Err(Errno::EBUSY));
        // A display's keyboard stays on whatever its users do.
        assert_eq!(wskbd_enable(sc, false), Ok(()));
        assert_eq!(k.fake.enabled.load(Ordering::Relaxed), 1);
        assert_eq!(wskbd_set_display(sc, None), Ok(()));
        assert_eq!(k.fake.enabled.load(Ordering::Relaxed), 0);
        assert!(!sc.sc_base.has_dispdv());

        sc.isconsole.store(true, Ordering::Relaxed);
        assert_eq!(wskbd_set_display(sc, Some(&disp)), Err(Errno::EBUSY));
        sc.isconsole.store(false, Ordering::Relaxed);
    }

    #[test]
    fn attach_locators_match_like_the_c() {
        testutil::install();
        let any = row_loc(&DRIVER, &[], &[-1, 1], 0, FSTATE_NOTFOUND, 0);
        let cons = row_loc(&DRIVER, &[], &[1, 1], 0, FSTATE_NOTFOUND, 0);
        let not_cons = row_loc(&DRIVER, &[], &[0, 1], 0, FSTATE_NOTFOUND, 0);
        let a = args(false, KB_US);
        assert_eq!(wskbd_match(any, &a), 1);
        assert_eq!(wskbd_match(cons, &a), 0);
        assert_eq!(wskbd_match(not_cons, &a), 0);
        let a = args(true, KB_US);
        assert_eq!(wskbd_match(cons, &a), 10);
        assert_eq!(wskbd_match(not_cons, &a), 0);
        assert_eq!(DRIVER.probe(None, &Match::Row(cons), &Aux::Typed(&a)), 10);
        assert_eq!(DRIVER.probe(None, &Match::Row(cons), &Aux::Typed(&7u32)), 0);
        assert_eq!(wskbddevprint(&Aux::Typed(&a), Some(b"ukbd0")), UNCONF);
    }

    #[test]
    fn display_parameters_step_without_overflow() {
        let dp = |min, max, curval| WsdisplayParam {
            param: WSDISPLAYIO_PARAM_BACKLIGHT,
            min,
            max,
            curval,
            ..WsdisplayParam::default()
        };
        // (min, max, cur, step, wrap) -> new
        let cases = [
            (0, 10, 5, 1, false, 6),
            (0, 10, 10, 1, false, 10),
            (0, 10, 10, 1, true, 0),
            (0, 10, 0, -1, false, 0),
            (0, 10, 0, -1, true, 10),
            (0, i32::MAX, i32::MAX, 1, false, i32::MAX),
            (0, i32::MAX, i32::MAX, 1, true, 0),
            (i32::MIN, 0, i32::MIN, -1, false, i32::MIN),
            (i32::MIN, 0, i32::MIN, -1, true, 0),
        ];
        for (min, max, cur, step, wrap, want) in cases {
            assert_eq!(
                displayparam_step(&dp(min, max, cur), step, wrap),
                want,
                "{min}..{max} at {cur} by {step}, wrap {wrap}"
            );
        }
    }

    #[test]
    fn keyboard_backlight_steps_by_an_eighth() {
        let d = |min, max, curval| WskbdBacklight { min, max, curval };
        let cases = [
            (0, 255, 0, KBD_BACKLIGHT_UP, 32),
            (0, 255, 250, KBD_BACKLIGHT_UP, 255),
            (0, 255, 10, KBD_BACKLIGHT_DOWN, 0),
            (0, 255, 0, KBD_BACKLIGHT_TOGGLE, 128),
            (0, 255, 7, KBD_BACKLIGHT_TOGGLE, 0),
            // An inverted range: the C's `u_int` sums wrap; here the step is negative.
            (10, 0, 5, KBD_BACKLIGHT_UP, 4),
            (0, u32::MAX, u32::MAX, KBD_BACKLIGHT_UP, 255),
        ];
        for (min, max, cur, cmd, want) in cases {
            assert_eq!(
                kbd_backlight_value(&d(min, max, cur), cmd),
                want,
                "{min}..{max} {cur} {cmd}"
            );
        }
    }

    /// A console keyboard: the events it is polled for, its polling and its bells.
    struct FakeCons {
        keys: Mutex<VecDeque<(u32, i32)>>,
        polling: AtomicBool,
        bells: Mutex<Vec<(u32, u32, u32)>>,
        debuggers: AtomicUsize,
    }

    impl WsKbdCons for FakeCons {
        fn getc(&self) -> (u32, i32) {
            self.keys
                .lock()
                .unwrap()
                .pop_front()
                .expect("polled past the test's keys")
        }
        fn pollc(&self, on: bool) {
            self.polling.store(on, Ordering::Relaxed);
        }
        fn has_bell(&self) -> bool {
            true
        }
        fn bell(&self, pitch: u32, period: u32, volume: u32) {
            self.bells.lock().unwrap().push((pitch, period, volume));
        }
        fn debugger(&self) {
            self.debuggers.fetch_add(1, Ordering::Relaxed);
        }
    }

    static CONS: FakeCons = FakeCons {
        keys: Mutex::new(VecDeque::new()),
        polling: AtomicBool::new(false),
        bells: Mutex::new(Vec::new()),
        debuggers: AtomicUsize::new(0),
    };

    /// The console keyboard's globals, one test at a time.
    static CONSOLE: Mutex<()> = Mutex::new(());

    /// The lock audio(4)'s tests attach their units under (the page system's), with the
    /// volume keys' table forgotten: an audio key goes to audio(4)'s unit 0 when no unit has
    /// the keyboard's cookie, and must neither step a test's unit nor queue the task of a
    /// unit an earlier test left in the table.
    fn audio_keys() -> MutexGuard<'static, ()> {
        let g = crate::testutil::memory();
        crate::dev::audio::audio_test_reset();
        g
    }

    /// The console keyboard's globals for this test (ukbd's console tests too), reset.
    pub(crate) fn console() -> MutexGuard<'static, ()> {
        let g = CONSOLE.lock().unwrap_or_else(PoisonError::into_inner);
        testutil::install();
        wskbd_test_reset();
        g
    }

    #[test]
    fn the_console_keyboard_is_polled_through_its_driver() {
        // Its audio key reaches audio(4)'s unit 0, which audio's tests attach under this lock.
        let _mem = audio_keys();
        let _g = console();
        assert_eq!(wskbd_cngetc::<Kg>(0), 0, "no console keyboard yet");
        wskbd_cnbell(0, 1, 2, 3);
        assert!(CONS.bells.lock().unwrap().is_empty());

        wskbd_cnattach::<Kg>(&CONS, mapdata(KB_US | KB_METAESC));
        CONS.keys.lock().unwrap().extend([
            (WSCONS_EVENT_KEY_DOWN, A),
            (WSCONS_EVENT_KEY_UP, A),
            (WSCONS_EVENT_KEY_DOWN, SHIFT_L),
            (WSCONS_EVENT_KEY_DOWN, A),
            (WSCONS_EVENT_KEY_UP, SHIFT_L),
            (WSCONS_EVENT_KEY_DOWN, ALT_L),
            (WSCONS_EVENT_KEY_DOWN, ONE),
            (WSCONS_EVENT_KEY_UP, ALT_L),
            (WSCONS_EVENT_KEY_DOWN, MUTE),
            (WSCONS_EVENT_KEY_DOWN, CAPS),
            (WSCONS_EVENT_KEY_DOWN, RET),
        ]);
        assert_eq!(wskbd_cngetc::<Kg>(0), i32::from(b'a'));
        assert_eq!(wskbd_cngetc::<Kg>(0), i32::from(b'A'));
        // Meta with KB_METAESC: ESC, then the key, one per call.
        assert_eq!(wskbd_cngetc::<Kg>(0), 0x1b);
        assert_eq!(wskbd_cngetc::<Kg>(0), i32::from(b'1'));
        // The audio key gives nothing (no softc yet: the cookie of none), Caps Lock nothing.
        assert_eq!(wskbd_cngetc::<Kg>(0), 0x0d);
        assert!(CONS.keys.lock().unwrap().is_empty());

        wskbd_cnpollc::<Kg>(0, true);
        assert!(CONS.polling.load(Ordering::Relaxed));
        wskbd_cnpollc::<Kg>(0, false);
        assert!(!CONS.polling.load(Ordering::Relaxed));
        wskbd_cnbell(0, 1, 2, 3);
        assert_eq!(*CONS.bells.lock().unwrap(), [(1, 2, 3)]);

        wskbd_cndetach();
        assert_eq!(wskbd_cngetc::<Kg>(0), 0);
        wskbd_cnbell(0, 4, 5, 6);
        assert_eq!(CONS.bells.lock().unwrap().len(), 1);
        CONS.bells.lock().unwrap().clear();
        wskbd_test_reset();
    }

    #[test]
    fn the_console_keyboard_attaches_on_the_console_data() {
        let _g = console();
        wskbd_cnattach::<Kg>(&CONS, mapdata(KB_US));
        let fake: &'static FakeState = Box::leak(Box::default());
        NEXT.with(|n| n.set(Some(fake)));
        let row = row_loc(&DRIVER, &[], &[1, 1], 0, FSTATE_NOTFOUND, 0);
        let mut xname = [0u8; 16];
        xname[..6].copy_from_slice(b"wskbd0");
        let id = Ident {
            class: DV_TTY,
            unit: 0,
            xname: &xname,
            row,
            parent: None,
        };
        let dev = Device::new(&id, 0, DRIVER.make_softc(&id));
        let parent = test_node(row, "ukbd0");
        DRIVER.attach(Some(&parent), &dev, &Aux::Typed(&args(true, KB_US)));
        let sc = wskbd_arc::<Kg>(&dev).unwrap();
        assert!(ptr::eq(sc.id(), &CONSOLE_DATA));
        assert!(console_device::<Kg>().is_some_and(|c| ptr::eq(&*c, &*sc)));

        // The console's state is the keyboard's: its map and its LEDs.
        CONS.keys
            .lock()
            .unwrap()
            .extend([(WSCONS_EVENT_KEY_DOWN, CAPS), (WSCONS_EVENT_KEY_DOWN, A)]);
        assert_eq!(wskbd_cngetc::<Kg>(0), i32::from(b'A'));
        assert_eq!(fake.leds.load(Ordering::Relaxed), WSKBD_LED_CAPS);

        // In event mode the console reads nothing from it.
        sc.translating.store(false, Ordering::Relaxed);
        assert_eq!(wskbd_cngetc::<Kg>(0), 0);
        sc.translating.store(true, Ordering::Relaxed);

        // No console display yet: none for the polling either. Once the console display
        // names it, the polling's own copy names that display too (read without the
        // mux's links mutex).
        assert!(sc.sc_base.dispdv().is_none());
        assert!(CONSOLE_DISPDV.read().is_none());
        let disp = test_node(row, "wsdisplay9");
        let mux = wsmux_create::<Kg>(b"kbdmux", 0).unwrap();
        assert!(wskbd_set_console_display::<Kg>(&disp, mux).is_some());
        assert!(sc.sc_base.dispdv().is_some_and(|d| MArc::ptr_eq(&d, &disp)));
        assert!(
            CONSOLE_DISPDV
                .read()
                .as_ref()
                .is_some_and(|d| MArc::ptr_eq(d, &disp))
        );
        CONS.keys
            .lock()
            .unwrap()
            .extend([(WSCONS_EVENT_KEY_DOWN, A)]);
        assert_eq!(wskbd_cngetc::<Kg>(0), i32::from(b'A'));
        wsmux_detach_sc(&WsevsrcRef::of(&sc));
        wskbd_cndetach();
        assert!(
            CONSOLE_DISPDV.read().is_none(),
            "forgotten with the console"
        );
        wskbd_test_reset();
    }

    #[test]
    fn the_debugger_key_waits_for_ddb_console() {
        let _switches = crate::base::panic::tests::switches();
        let _g = console();
        wskbd_cnattach::<Kg>(&CONS, mapdata(KB_US));
        let k = keyboard(KB_US);
        let sc = &*k.sc;
        sc.isconsole.store(true, Ordering::Relaxed);
        let calls = || CONS.debuggers.load(Ordering::Relaxed);
        let before = calls();

        assert_eq!(DB_CONSOLE.load(Ordering::Relaxed), 0);
        wskbd_debugger(sc);
        assert_eq!(
            calls(),
            before,
            "ddb.console=0: the driver's routine is not called"
        );
        wskbd_debugger_gated(sc, false);
        assert_eq!(calls(), before);
        wskbd_debugger_gated(sc, true);
        assert_eq!(calls(), before + 1, "ddb.console=1: the driver's routine");

        // Not the console keyboard: never, whatever `db_console` says.
        sc.isconsole.store(false, Ordering::Relaxed);
        wskbd_debugger_gated(sc, true);
        assert_eq!(calls(), before + 1);
        wskbd_cndetach();
        wskbd_test_reset();
    }

    #[test]
    fn audio_keys_are_consumed() {
        // With no audio device of the keyboard's cookie (none attached here) the key changes
        // nothing (`ENODEV`, ignored) and gives no character, as the C's.
        let _mem = audio_keys();
        let k = keyboard(KB_US);
        let sc = Some(&*k.sc);
        let id = k.sc.id();
        assert!(crate::dev::audio::kbdcontrol_enabled());
        assert_eq!(tap_sc(sc, id, MUTE), []);
    }

    #[test]
    fn commands_of_another_machine_are_not_consumed() {
        let k = keyboard(KB_US);
        let sc = &*k.sc;
        sc.id().modifiers.fetch_or(MOD_COMMAND, Ordering::Relaxed);
        let mut t = WSCONS_EVENT_KEY_DOWN;
        // `KS_Cmd_KbdReset` is one of amd64's only, and one of its display's.
        assert!(!internal_command(
            sc,
            None,
            &mut t,
            KS_Cmd_KbdReset,
            KS_voidSymbol
        ));
        // `KS_Cmd_Sleep` is the visible stub, consumed.
        assert!(internal_command(
            sc,
            None,
            &mut t,
            KS_Cmd_Sleep,
            KS_voidSymbol
        ));
        // A screen switch without a display: not consumed.
        assert!(!internal_command(sc, None, &mut t, KS_Cmd_Screen0, KS_f1));

        // With a display (wsdisplay15, two screens): `KS_Cmd_KbdReset` passes the display's
        // commands too and is not consumed (the arm64 preprocessing of wskbd.c:1634-1650),
        // where a screen switch is.
        let f = Fixture::new(15, 2);
        let mut xname = [0u8; 16];
        xname[..11].copy_from_slice(b"wsdisplay15");
        let did = Ident {
            class: DV_TTY,
            unit: 15,
            xname: &xname,
            row: k.dev.row(),
            parent: None,
        };
        let disp = Device::new(&did, 0, MArc::erase(f.sc.clone()));
        assert!(wsdisplay_softc::<Kg>(&disp).is_some());
        let mut t = WSCONS_EVENT_KEY_DOWN;
        assert!(!internal_command(
            sc,
            Some(&disp),
            &mut t,
            KS_Cmd_KbdReset,
            KS_voidSymbol
        ));
        assert_eq!(wsdisplay_getactivescreen(&*f.sc), 0, "no switch");
        assert!(internal_command(
            sc,
            Some(&disp),
            &mut t,
            KS_Cmd_Screen1,
            KS_f2
        ));
        assert_eq!(wsdisplay_getactivescreen(&*f.sc), 1, "the display is there");
        // A release is never a command.
        let mut t = WSCONS_EVENT_KEY_UP;
        assert!(!internal_command(
            sc,
            None,
            &mut t,
            KS_Cmd_Sleep,
            KS_voidSymbol
        ));
        // The debugger key on a keyboard that is not the console: swallowed, made a release.
        let mut t = WSCONS_EVENT_KEY_DOWN;
        assert!(internal_command(
            sc,
            None,
            &mut t,
            KS_Cmd_Debugger,
            KS_Escape
        ));
        assert_eq!(t, WSCONS_EVENT_KEY_UP);
    }

    /// `machdep.kbdreset`: 1 tells init, and is 0 after it; 2 is the debugger's key.
    #[test]
    #[cfg(feature = "wsdisplay_compat_usl")]
    fn the_reset_key_does_what_the_machine_says() {
        use crate::dev::wscons::wsdisplay_compat_usl::tests::{process, take_signal};

        let init = process(1);
        let k = keyboard(KB_US);
        let press = |reset: i32| {
            let knob = AtomicI32::new(reset);
            let mut t = WSCONS_EVENT_KEY_DOWN;
            reset_command(&*k.sc, &knob, &mut t);
            let told = take_signal(init, SIGUSR1);
            (knob.load(Ordering::Relaxed), t, told)
        };
        assert_eq!(press(1), (0, WSCONS_EVENT_KEY_DOWN, false), "no init yet");
        let tables = Kg::tables();
        assert!(tables.initprocess.set(init.process_ref().clone()).is_ok());
        assert_eq!(press(1), (0, WSCONS_EVENT_KEY_DOWN, true));
        assert_eq!(press(2), (2, WSCONS_EVENT_KEY_UP, false));
        for other in [0, 3, -1] {
            assert_eq!(press(other), (other, WSCONS_EVENT_KEY_DOWN, false));
        }
    }

    #[test]
    fn a_mux_opens_and_closes_the_keyboard_as_its_source() {
        let k = keyboard(KB_US);
        let sc = &*k.sc;
        testutil::install();
        let mux = wsmux_create::<Kg>(b"kbdmux", 0).unwrap();
        wsmux_attach_sc(Some(mux), WsevsrcRef::of(&k.sc)).unwrap();
        assert!(sc.sc_base.parent().is_some_and(|p| ptr::eq(p, mux)));

        let evar = mux.sc_base.me_evar();
        assert_eq!(WsSource::dopen(sc, evar), Ok(()));
        assert!(!sc.translating());
        assert_eq!(k.fake.enabled.load(Ordering::Relaxed), 1);
        assert!(sc.sc_base.evp().is_some_and(|e| MArc::ptr_eq(&e, evar)));
        assert_eq!(WsSource::dclose(sc), Ok(()));
        assert!(sc.translating());
        assert!(!sc.sc_base.is_open());
        assert_eq!(k.fake.enabled.load(Ordering::Relaxed), 0);

        // A dying keyboard cannot be opened.
        sc.dying.store(true, Ordering::Relaxed);
        assert_eq!(WsSource::dopen(sc, evar), Err(Errno::EIO));
        sc.dying.store(false, Ordering::Relaxed);
        wsmux_detach_sc(&WsevsrcRef::of(&k.sc));
        assert!(sc.sc_base.parent().is_none());
    }

    #[test]
    fn a_mux_layout_that_does_not_load_falls_back_to_the_drivers() {
        // Mux 31 is this test's (wsmux's tests keep to 2..30).
        testutil::install();
        let mux = wsmux_getmux::<Kg>(31).unwrap();
        wsmux_set_layout(mux, KB_HU);
        // A driver's default layout takes the mux's, which the test layouts lack: the
        // driver's own is loaded (the C set the mux's again, for ever).
        let k = keyboard_at(KB_US | KB_DEFAULT, &[-1, 31]);
        assert_eq!(k.sc.id().layout(), KB_US | KB_DEFAULT);
        assert_eq!(k.sc.maplen(), 232);
        assert!(k.sc.sc_base.parent().is_some_and(|p| ptr::eq(p, mux)));
        assert_eq!(wsmux_get_layout(mux), KB_HU, "the mux keeps its layout");
        wsmux_detach_sc(&WsevsrcRef::of(&k.sc));

        // A mux without a layout takes the keyboard's, its driver's default bit dropped.
        let mux = wsmux_create::<Kg>(b"kbdmux", 2).unwrap();
        assert_eq!(wsmux_get_layout(mux), KB_NONE);
        let k = keyboard(KB_DE);
        wsmux_attach_sc(Some(mux), WsevsrcRef::of(&k.sc)).unwrap();
        let mut e = bytes(&KB_US);
        assert_eq!(
            wskbd_displayioctl_sc::<Kg>(&k.sc, WSKBDIO_SETENCODING, &mut e, FWRITE, None, false),
            Ok(true)
        );
        assert_eq!(
            wsmux_get_layout(mux),
            KB_US,
            "SETENCODING updates the mux's default"
        );
        wsmux_detach_sc(&WsevsrcRef::of(&k.sc));
    }

    #[test]
    fn units_join_muxes_and_the_free_one_is_picked() {
        // The page system's lock, the tree empty, autoconf's glue (its tests' machine).
        let _mem = crate::dev::autoconf::tests::setup_root(&DRIVER);
        let fake: &'static FakeState = Box::leak(Box::default());
        NEXT.with(|n| n.set(Some(fake)));
        let row0 = row_loc(&DRIVER, &[], &[-1, -1], 0, FSTATE_NOTFOUND, 0);
        let row1 = row_loc(&DRIVER, &[], &[-1, -1], 1, FSTATE_NOTFOUND, 0);
        let parent = test_node(row0, "ukbd0");
        let a = args(false, KB_US);
        let d0 = config_attach(Some(&parent), Match::Row(row0), &Aux::Typed(&a), None);
        let d1 = config_attach(Some(&parent), Match::Row(row1), &Aux::Typed(&a), None);
        let (sc0, sc1) = (wskbd_arc::<Kg>(&d0).unwrap(), wskbd_arc::<Kg>(&d1).unwrap());

        // Both free: the first.
        assert_eq!(wskbd_pickfree::<Kg>(), 0);
        let disp = test_node(row0, "wsdisplay9");
        wskbd_set_display(&sc0, Some(&disp)).unwrap();
        assert_eq!(wskbd_pickfree::<Kg>(), 1);
        wskbd_set_display(&sc1, Some(&disp)).unwrap();
        assert_eq!(wskbd_pickfree::<Kg>(), -1, "none free");

        let mux = wsmux_create::<Kg>(b"kbdmux", 1).unwrap();
        assert_eq!(wskbd_add_mux::<Kg>(-1, mux), Err(Errno::ENXIO));
        assert_eq!(wskbd_add_mux::<Kg>(2, mux), Err(Errno::ENXIO));
        assert_eq!(wskbd_add_mux::<Kg>(1, mux), Ok(()));
        assert!(sc1.sc_base.parent().is_some_and(|p| ptr::eq(p, mux)));
        assert_eq!(
            wskbd_add_mux::<Kg>(1, mux),
            Err(Errno::EBUSY),
            "a parent already"
        );
        wsmux_detach_sc(&WsevsrcRef::of(&sc1));
        // An open keyboard is no mux's.
        drop(sc0.sc_base.set_evp(Some(sc0.sc_base.me_evar().clone())));
        assert_eq!(wskbd_add_mux::<Kg>(0, mux), Err(Errno::EBUSY));
        drop(sc0.sc_base.set_evp(None));

        // The device entry points find the units by minor.
        assert!(matches!(wskbd_unit::<Kg>(5), Err(Errno::ENXIO)));
        assert!(wskbd_unit::<Kg>(1).is_ok_and(|(_, s)| MArc::ptr_eq(&s, &sc1)));
        crate::dev::autoconf::autoconf_test_reset();
    }

    /// The defaults and `MOD_*` bits against `wskbd.c`.
    #[test]
    #[ignore = "needs OPENBSD_SRC"]
    fn constants_match_the_c() {
        let defs = crate::reftest::defines("sys/dev/wscons/wskbd.c");
        let mut ours = crate::reftest::assert_defines!(defs;
            MOD_SHIFT_L, MOD_SHIFT_R, MOD_SHIFTLOCK, MOD_CAPSLOCK, MOD_CONTROL_L, MOD_CONTROL_R,
            MOD_META_L, MOD_META_R, MOD_MODESHIFT, MOD_NUMLOCK, MOD_COMPOSE, MOD_HOLDSCREEN,
            MOD_COMMAND, MOD_COMMAND1, MOD_COMMAND2, MOD_MODELOCK, MOD_ANYSHIFT, MOD_ANYCONTROL,
            MOD_ANYMETA, WSKBD_DEFAULT_BELL_PITCH, WSKBD_DEFAULT_BELL_PERIOD,
            WSKBD_DEFAULT_BELL_VOLUME, WSKBD_DEFAULT_KEYREPEAT_DEL1, WSKBD_DEFAULT_KEYREPEAT_DELN,
            WSKFL_METAESC, MAXKEYSYMSPERKEY,
        );
        // `MOD_ANYLED` spans two lines (a `\` continuation), which the parser does not read.
        assert_eq!(MOD_ANYLED, 3596);
        ours.push("MOD_ANYLED");
        crate::reftest::assert_complete(&defs, "MOD_", &ours);
    }
}
/* </TESTS> */
