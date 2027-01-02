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

/*-
 * Copyright (c) 1998 The NetBSD Foundation, Inc.
 * All rights reserved.
 *
 * This code is derived from software contributed to The NetBSD Foundation
 * by Charles M. Hannum.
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

/*-
 * Copyright (c) 1990 The Regents of the University of California.
 * All rights reserved.
 *
 * This code is derived from software contributed to Berkeley by
 * William Jolitz and Don Ahn.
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
 *	@(#)pccons.c	5.11 (Berkeley) 5/21/91
 */
/* </LICENSES> */

/* <CODE> */
//! pckbd(4), the PC's keyboard on pckbc(4), for wskbd(4).
//!
//! Upstream: sys/dev/pckbc/pckbd.c @ 3ce1f3f79392
//! Upstream: sys/dev/pckbc/pckbdvar.h @ 3ce1f3f79392
//! LZ: sys/dev/pckbc/pckbd.rs@e8249449d905
//! LZ: sys/dev/pckbc/pckbdvar.rs@e8249449d905
//!
//! The probe resets the keyboard and waits for its self test. The attach asks the controller to
//! translate what the keyboard says to scan code set 1, the XT's, or else the keyboard to use a set
//! that is understood here, turns the keyboard off until wskbd wants it, and attaches wskbd with the
//! layouts of `wskbdmap_mfii`. From then on each byte is translated if nobody did ([`Keys::translate`])
//! and is a part of a key going down or up ([`Keys::decode`]).
//!
//! The keyboard has no bell: a beeper (pcppi(4)) offers its own with [`pckbd_hookup_bell`].
//!
//! [`pckbd_enable`] asks for the keyboard's answers by polling with its interrupt on. They are the
//! command's, whatever processor the interrupt is on: an open fails only when the keyboard does not
//! answer, or refuses ("pckbd_enable: command error").
//!
//! ## Deviations
//! - sparc64's scan code set 3 is not carried, and the parts that are a PC's alone (the second chance
//!   of a Chromebook, the machine with no such keyboard at all) are always in: pckbc is amd64's.
//! - `PCKBD_LAYOUT` is no option here: the layout is `KB_US | KB_DEFAULT`.
//! - An extended key of set 2 that nobody translates is looked up by its code (OPENBSD_BUGS 1833).
//! - A key that arrives before wskbd is attached is dropped.
//! - The interrupt leaves the answers of [`pckbd_enable`] and of the search for a scan code set to
//!   them (OPENBSD_BUGS 1843).
//!
//! ## Redesign
//! - `struct pckbd_internal` is an [`Internal`]: whose keyboard it is, and what the next byte means
//!   ([`Keys`]), a value of eight bytes in one atomic word. The interrupt, whoever polls and the search
//!   for a scan code set each change it with one compare and exchange, with nothing to wait for: ddb
//!   polls with the other processors stopped wherever they were.
//! - The console's is a static that [`pckbd_cnattach`] sets, any other a softc's, made once.
//! - `struct pckbd_softc` is a counted [`PckbdCore`], which the controller's input handler and wskbd's
//!   operations hold.
//! - The bell's function and its argument are one hook, as hidkbd's.

use alloc::boxed::Box;
use core::marker::PhantomData;
use core::ptr;
#[cfg(feature = "wsdisplay_compat_rawkbd")]
use core::sync::atomic::AtomicU32;
use core::sync::atomic::{AtomicBool, AtomicI32, AtomicU64, Ordering};

use hal::cpu::intr::{IPL_HIGH, splraise};
use hal::mem::malloc::{M_WAITOK, MArc, MBox};
use hal::mem::pool::AnyArc;
use hal::sync::once::OnceStatic;
use hal::sync::slot::ReadMostly;
use hal::user::pod_from_bytes;
use sysdefs::base::errno::Errno;
use sysdefs::dev::wscons::io::{
    WSCONS_EVENT_KEY_DOWN, WSCONS_EVENT_KEY_UP, WSKBD_LED_CAPS, WSKBD_LED_NUM, WSKBD_LED_SCROLL,
    WSKBD_TYPE_PC_XT, WSKBDIO_COMPLEXBELL, WSKBDIO_GETLEDS, WSKBDIO_GTYPE, WSKBDIO_SETLEDS,
    WskbdBellData,
};
#[cfg(feature = "wsdisplay_compat_rawkbd")]
use sysdefs::dev::wscons::io::{WSKBD_RAW, WSKBDIO_SETMODE};
use sysdefs::dev::wscons::ksym::{KB_DEFAULT, KB_US};

use crate::base::prf::printf;
use crate::dev::autoconf::{config_activate_children, config_found_sm};
use crate::dev::device::{
    Aux, DV_DULL, DVACT_RESUME, DevRef, Devclass, Driver, Ident, M_DEVBUF, Match, UnitTable,
};
use crate::dev::ic::pckbc::{
    PCKBCF_FORCE_KEYBOARD_PRESENT, Pckbc, PckbcAttachArgs, PckbcBus, PckbcInput, PckbcSlot,
};
use crate::dev::pckbc::pckbdreg::{
    KBC_DISABLE, KBC_ENABLE, KBC_GETID, KBC_MODEIND, KBC_RESET, KBC_SETTABLE, KBR_BREAK,
    KBR_EXTENDED0, KBR_EXTENDED1, KBR_RSTDONE,
};
use crate::dev::pckbc::wskbdmap_mfii::PCKBD_KEYDESCTAB;
use crate::dev::wscons::wskbd::{
    WsKbd, WsKbdArgs, WsKbdCons, wskbd_cnattach, wskbd_input, wskbddevprint,
};
#[allow(
    clippy::wildcard_imports,
    reason = "the X codes of every key, named as wskbdraw.h names them"
)]
use crate::dev::wscons::wskbdraw::*;
use crate::dev::wscons::wskbdutil::Mapdata;
use crate::proc::ProcGlue;

/// `PCKBCCF_SLOT`: the locator that names a slot.
const PCKBCCF_SLOT: usize = 0;
/// `PCKBCCF_SLOT_DEFAULT`: any slot.
const PCKBCCF_SLOT_DEFAULT: i64 = -1;

/// `pckbd_keymapdata`.
const PCKBD_KEYMAPDATA: Mapdata = Mapdata {
    keydesc: &PCKBD_KEYDESCTAB,
    layout: KB_US | KB_DEFAULT,
};

/// What the keyboard's next byte means: `t_translating` to `t_releasing` of
/// `struct pckbd_internal`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Keys {
    /// `t_translating`: the controller translates to set 1.
    translating: bool,
    /// `t_table`: the scan code set in use, 0 until it is asked for.
    table: u8,
    /// `t_lastchar`: the key that went down last, 0 for none.
    lastchar: u8,
    /// `t_extended`: 0x80 after an `E0`.
    extended: u8,
    /// `t_extended1`: how much of the BREAK sequence is still to come after an `E1`.
    extended1: u8,
    /// `t_releasing`: 0x80 when the next key goes up.
    releasing: u8,
}

/// What `pckbd_decode` made of a byte: `WSCONS_EVENT_KEY_DOWN` or `_UP` and the key.
type KeyEvent = (u32, i32);

impl Keys {
    /// The word that [`Internal`] keeps.
    fn pack(self) -> u64 {
        u64::from_ne_bytes([
            u8::from(self.translating),
            self.table,
            self.lastchar,
            self.extended,
            self.extended1,
            self.releasing,
            0,
            0,
        ])
    }

    /// The value of [`pack`](Self::pack)'s word.
    fn unpack(word: u64) -> Self {
        let [
            translating,
            table,
            lastchar,
            extended,
            extended1,
            releasing,
            _,
            _,
        ] = word.to_ne_bytes();
        Self {
            translating: translating != 0,
            table,
            lastchar,
            extended,
            extended1,
            releasing,
        }
    }

    /// Whether what arrives is set 1 already.
    fn is_xt(self) -> bool {
        self.translating || self.table == 1
    }

    /// `pckbd_scancode_translate`: `datain` in set 1; `None` for one that is not a key's: the next one
    /// is a release.
    fn translate(&mut self, datain: u8) -> Option<u8> {
        if self.is_xt() {
            // The C's callers take 0 for nothing.
            return (datain != 0).then_some(datain);
        }
        if datain == KBR_BREAK {
            self.releasing = 0x80;
            return None;
        }

        let mut code = datain;
        if self.table == 2 {
            // Convert BREAK sequence (14 77 -> 1D 45)
            match (self.extended1, datain) {
                (2, 0x14) => return Some(0x1d | self.releasing),
                (1, 0x77) => return Some(0x45 | self.releasing),
                _ => {}
            }
            let i = usize::from(datain);
            code = if core::mem::take(&mut self.extended) != 0 {
                // it already has the upper bit set
                PCKBD_XTBL2_EXT.get(i).copied().unwrap_or(0)
            } else {
                PCKBD_XTBL2.get(i).copied().unwrap_or(0) & !0x80
            };
        }

        // An unknown code cannot be eaten silently, since the byte of an extended key may have been
        // handed on already; 0xff should do no harm.
        Some(if code == 0 {
            0xff
        } else {
            code | self.releasing
        })
    }

    /// `pckbd_decode`: the key that `datain`, of set 1, completes; `None` when there is more to come
    /// and for a key that repeats.
    fn decode(&mut self, datain: u8) -> Option<KeyEvent> {
        match datain {
            KBR_EXTENDED0 => {
                self.extended = 0x80;
                return None;
            }
            KBR_EXTENDED1 => {
                self.extended1 = 2;
                return None;
            }
            _ => {}
        }

        let mut code = datain & 0x7f;
        // process BREAK key sequence (EXT1 1D 45 / EXT1 9D C5): map to (unused) code 7F
        match (self.extended1, code) {
            (2, 0x1d) => {
                self.extended1 = 1;
                return None;
            }
            (1, 0x45) => code = 0x7f,
            _ => {}
        }
        self.extended1 = 0;

        if self.is_xt() {
            self.releasing = datain & 0x80;
        } // else translate() knows

        // map extended keys to (unused) codes 128-254
        let key = code | core::mem::take(&mut self.extended);
        if core::mem::take(&mut self.releasing) != 0 {
            self.lastchar = 0;
            return Some((WSCONS_EVENT_KEY_UP, i32::from(key)));
        }
        // Always ignore typematic keys
        if key == self.lastchar {
            return None;
        }
        self.lastchar = key;
        Some((WSCONS_EVENT_KEY_DOWN, i32::from(key)))
    }
}

/// `struct pckbd_internal`: a keyboard, whether or not it has a device.
struct Internal {
    /// `t_kbctag`.
    tag: &'static Pckbc,
    /// `t_kbcslot`.
    slot: PckbcSlot,
    /// [`Keys`], packed.
    keys: AtomicU64,
}

/// `pckbd_consdata`: the console's keyboard.
static PCKBD_CONSDATA: OnceStatic<Internal> = OnceStatic::new();

impl Internal {
    /// `pckbd_init`.
    const fn new(tag: &'static Pckbc, slot: PckbcSlot) -> Self {
        Self {
            tag,
            slot,
            keys: AtomicU64::new(0),
        }
    }

    /// `f` on what the next byte means, once more if somebody changed it meanwhile: the interrupt
    /// comes while a scan code set is looked for.
    fn keys<R>(&self, f: impl Fn(&mut Keys) -> R) -> R {
        let mut was = self.keys.load(Ordering::Relaxed);
        loop {
            let mut keys = Keys::unpack(was);
            let r = f(&mut keys);
            match self.keys.compare_exchange_weak(
                was,
                keys.pack(),
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => return r,
                Err(now) => was = now,
            }
        }
    }

    /// The scan code set in use, 0 until it is asked for.
    fn table(&self) -> u8 {
        Keys::unpack(self.keys.load(Ordering::Relaxed)).table
    }

    /// The command `cmd`, polled for, whose answer nobody looks at.
    fn poll_cmd(&self, cmd: &[u8]) -> Result<(), Errno> {
        self.tag.poll_cmd(self.slot, cmd, &mut [], false)
    }

    /// `pckbd_set_xtscancode`: the keyboard's codes will be set 1's, translated by the controller, or
    /// ones that [`Keys::translate`] knows. `EPERM`, the C's 1, when the keyboard takes no set.
    fn set_xtscancode(&self) -> Result<(), Errno> {
        // The controller may not translate, and then the keyboard is asked for set 1 itself. It may
        // not have it: set 2, which is known here, is tried before.
        let translating = self.tag.xt_translation();
        let known = self.keys(|k| {
            k.translating = translating;
            if translating && k.table == 0 {
                // Don't bother explicitly setting into set 2, it's the default.
                k.table = 2;
                return true;
            }
            false
        });
        if known {
            return Ok(());
        }

        // keep falling back until we hit a table that looks usable.
        for table in (1..=if translating { 3 } else { 2 }).rev() {
            if self.poll_cmd(&[KBC_SETTABLE, table]).is_err() && table > 1 {
                let _ = self.tag.poll_cmd(self.slot, &[KBC_RESET], &mut [0], true);
                self.tag.flush(self.slot);
                continue;
            }
            // Not every keyboard that takes set 3 works with it, so ask which one it is in.
            if table == 3 {
                let mut resp = [0];
                let asked = self
                    .tag
                    .poll_cmd(self.slot, &[KBC_SETTABLE, 0], &mut resp, false);
                if asked.is_err() || resp != [3] {
                    continue;
                }
            }
            self.keys(|k| k.table = table);
            return Ok(());
        }
        Err(Errno::EPERM)
    }
}

/// `pckbd_is_console`: the console's keyboard, if it is the one on `slot` of `tag`.
fn pckbd_is_console(tag: &Pckbc, slot: PckbcSlot) -> Option<&'static Internal> {
    PCKBD_CONSDATA
        .get()
        .filter(|t| ptr::eq(t.tag, tag) && t.slot == slot)
}

/// `struct pckbd_softc` less its device.
pub struct PckbdCore {
    /// `id`.
    id: &'static Internal,
    /// `id->t_isconsole`.
    isconsole: bool,
    /// `sc_enabled`.
    enabled: AtomicBool,
    /// `sc_ledstate`.
    ledstate: AtomicI32,
    /// `sc_wskbddev`.
    wskbddev: OnceStatic<DevRef>,
    /// `rawkbd`.
    #[cfg(feature = "wsdisplay_compat_rawkbd")]
    rawkbd: AtomicBool,
    /// `sc_rawcnt` and `sc_rawbuf`, the interrupt's alone: a count and three bytes.
    #[cfg(feature = "wsdisplay_compat_rawkbd")]
    raw: AtomicU32,
}

/// `struct pckbd_softc`: the keyboard, once the attach made it.
pub struct PckbdSoftc {
    core: OnceStatic<MArc<PckbdCore>>,
}

/// `pckbd_cd`, `pckbd_ca`.
pub struct PckbdDriver<G: ProcGlue>(PhantomData<fn() -> G>);

/// `pckbd_input` and its argument.
struct PckbdHandler<G: ProcGlue>(MArc<PckbdCore>, PhantomData<fn() -> G>);

/// `pckbd_accessops`, on the keyboard.
struct PckbdOps(Option<MArc<PckbdCore>>);

/// `pckbd_consops`, on [`PCKBD_CONSDATA`].
struct PckbdCons;

/// `pckbd_consops`.
static PCKBD_CONSOPS: PckbdCons = PckbdCons;

/// `pckbd_cd.cd_devs`.
pub static PCKBD_UNITS: UnitTable = UnitTable::new();

/// The type of `pckbd_bell_fn`: argument, pitch, period, volume, and whether to wait for the end.
pub type PckbdBellFn = fn(&AnyArc, u32, u32, u32, i32);

/// `pckbd_bell_fn` and `pckbd_bell_fn_arg`.
struct BellHook {
    func: PckbdBellFn,
    arg: AnyArc,
}

/// Hackish support for a bell on the PC Keyboard; when a suitable beeper is found, it attaches itself
/// into the pckbd driver here.
static PCKBD_BELL: ReadMostly<Option<BellHook>> = ReadMostly::new(None);

impl<G: ProcGlue> Driver for PckbdDriver<G> {
    const NAME: &'static [u8] = b"pckbd";
    const CLASS: Devclass = DV_DULL;
    type Bus = PckbcBus;
    type Softc = PckbdSoftc;

    fn units() -> &'static UnitTable {
        &PCKBD_UNITS
    }

    fn softc(_id: &Ident<'_>) -> PckbdSoftc {
        PckbdSoftc {
            core: OnceStatic::new(),
        }
    }

    fn probe(parent: Option<&DevRef>, m: &Match, pa: &PckbcAttachArgs) -> i32 {
        let slot = m.row().loc(PCKBCCF_SLOT).unwrap_or(PCKBCCF_SLOT_DEFAULT);
        let forced = parent.is_some_and(|p| p.flags() & PCKBCF_FORCE_KEYBOARD_PRESENT != 0);
        pckbdprobe(pa, slot != PCKBCCF_SLOT_DEFAULT, forced)
    }

    fn attach(_parent: Option<&DevRef>, dev: &DevRef, sc: &PckbdSoftc, pa: &PckbcAttachArgs) {
        pckbdattach::<G>(dev, sc, pa);
    }

    /// `pckbdactivate`.
    fn activate(dev: &DevRef, sc: &PckbdSoftc, act: i32) -> Option<Result<(), Errno>> {
        if act == DVACT_RESUME
            && let Some(core) = sc.core.get()
            && core.enabled.load(Ordering::Relaxed)
        {
            // Some keyboards are not enabled after a reset, so make sure it is enabled now.
            let _ = core.id.poll_cmd(&[KBC_ENABLE]);
            // XXX - also invoke pckbd_set_xtscancode() too?
        }
        Some(config_activate_children(dev, act))
    }
}

/// `pckbdprobe`: 2 for a keyboard that answers, 1 for the console's that does not (it can be
/// connected later), 0 for none. `wired`: the row names its slot. `forced`: the controller's row says
/// that there is a keyboard.
fn pckbdprobe(pa: &PckbcAttachArgs, wired: bool, forced: bool) -> i32 {
    // XXX There are rumours that a keyboard can be connected to the aux port as well. For further
    // experiments, allow it if explicitly wired in the config file.
    if pa.slot != PckbcSlot::Kbd && !wired {
        return 0;
    }

    // Flush any garbage.
    pa.tag.flush(pa.slot);

    // Reset the keyboard.
    let ask = |cmd: u8, resp: &mut [u8], slow| pa.tag.poll_cmd(pa.slot, &[cmd], resp, slow);
    let mut resp = [0; 2];
    let mut res = ask(KBC_RESET, &mut resp[..1], true);
    if res.is_ok() && resp[0] != KBR_RSTDONE {
        res = Err(Errno::EINVAL);
    }
    if res.is_err() {
        // The 8042 emulation on Chromebooks fails the reset command but otherwise appears to work
        // correctly. Try a "get ID" command to give it a second chance.
        res = ask(KBC_GETID, &mut resp, false);
        if res.is_ok() && resp != [0xab, 0x83] {
            res = Err(Errno::EINVAL);
        }
    }

    if let Err(e) = res {
        // On legacy-free PCs, there might really be no PS/2 connector at all; in that case, do not
        // even try to attach; ukbd will take over as console.
        if e == Errno::ENXIO && !forced {
            return 0;
        }
        return i32::from(pckbd_is_console(pa.tag, pa.slot).is_some());
    }

    // Some keyboards seem to leave a second ack byte after the reset.
    pa.tag.flush(pa.slot);
    2
}

/// `pckbdattach`.
fn pckbdattach<G: ProcGlue>(dev: &DevRef, sc: &PckbdSoftc, pa: &PckbcAttachArgs) {
    let console = pckbd_is_console(pa.tag, pa.slot);
    let Some(id) = console.or_else(|| {
        let id = MBox::new(M_DEVBUF, M_WAITOK, Internal::new(pa.tag, pa.slot))?;
        Some(MBox::leak(id))
    }) else {
        printf(format_args!(": no memory\n"));
        return;
    };

    if id.table() == 0 {
        let _ = id.set_xtscancode();
    }
    // The console's is enabled now, since some are not after a reset; no interrupts from any other
    // until it is.
    let _ = id.poll_cmd(&[if console.is_some() {
        KBC_ENABLE
    } else {
        KBC_DISABLE
    }]);

    let core = MArc::new(
        M_DEVBUF,
        M_WAITOK,
        PckbdCore {
            id,
            isconsole: console.is_some(),
            enabled: AtomicBool::new(console.is_some()),
            ledstate: AtomicI32::new(0),
            wskbddev: OnceStatic::new(),
            #[cfg(feature = "wsdisplay_compat_rawkbd")]
            rawkbd: AtomicBool::new(false),
            #[cfg(feature = "wsdisplay_compat_rawkbd")]
            raw: AtomicU32::new(0),
        },
    );
    let Some(core) = core else {
        printf(format_args!(": no memory\n"));
        return;
    };
    let _ = sc.core.set(core.clone());
    pa.tag.set_inputhandler(
        pa.slot,
        Box::new(PckbdHandler::<G>(core.clone(), PhantomData)),
    );

    printf(format_args!("\n"));

    // Attach the wskbd, saving a handle to it.
    let a = WsKbdArgs {
        console: console.is_some(),
        keymap: PCKBD_KEYMAPDATA,
        ops: pckbd_accessops,
        audiocookie: 0,
    };
    if let Some(d) = config_found_sm(dev, &Aux::Typed(&a), Some(&wskbddevprint), None) {
        let _ = core.wskbddev.set(d);
    }
}

/// `pckbd_accessops` for wskbd, the child of the keyboard `parent`.
fn pckbd_accessops(parent: &DevRef) -> Box<dyn WsKbd> {
    let core = parent
        .softc()
        .downcast_ref::<PckbdSoftc>()
        .and_then(|sc| sc.core.get().cloned());
    Box::new(PckbdOps(core))
}

/// `pckbd_enable`. `EBUSY` for a keyboard that is on, and to turn the console's off.
fn pckbd_enable(sc: &PckbdCore, on: bool) -> Result<(), Errno> {
    let Internal { tag, slot, .. } = *sc.id;
    if on {
        if sc.enabled.load(Ordering::Relaxed) {
            return Err(Errno::EBUSY);
        }
        tag.slot_enable(slot, true);
        sc.id
            .poll_cmd(&[KBC_ENABLE])
            .inspect_err(|_| printf(format_args!("pckbd_enable: command error\n")))?;
        sc.id.set_xtscancode()?;
    } else {
        if sc.isconsole {
            return Err(Errno::EBUSY);
        }
        tag.enqueue_cmd(slot, &[KBC_DISABLE], &mut [], true)
            .inspect_err(|_| printf(format_args!("pckbd_disable: command error\n")))?;
        tag.slot_enable(slot, false);
    }
    sc.enabled.store(on, Ordering::Relaxed);
    Ok(())
}

/// `pckbd_led_encode`: `WSKBD_LED_*` as the argument of `KBC_MODEIND`.
fn pckbd_led_encode(led: i32) -> u8 {
    [
        (WSKBD_LED_SCROLL, 1),
        (WSKBD_LED_NUM, 2),
        (WSKBD_LED_CAPS, 4),
    ]
    .iter()
    .fold(
        0,
        |res, &(l, bit)| if led & l != 0 { res | bit } else { res },
    )
}

impl PckbdCore {
    /// `KBC_MODEIND`: the lights `leds`, waited for with `sync`.
    fn modeind(&self, leds: i32, sync: bool) -> Result<(), Errno> {
        let cmd = [KBC_MODEIND, pckbd_led_encode(leds)];
        self.id.tag.enqueue_cmd(self.id.slot, &cmd, &mut [], sync)
    }

    /// The raw mode's half of `pckbd_input`: `data` kept for wsdisplay, which has what was kept when
    /// it completes a key or there is no room for more. Whether the mode is on.
    #[cfg(feature = "wsdisplay_compat_rawkbd")]
    fn rawinput<G: ProcGlue>(&self, data: u8, complete: bool) -> bool {
        if !self.rawkbd.load(Ordering::Relaxed) {
            return false;
        }
        let [n, buf @ ..] = &mut self.raw.load(Ordering::Relaxed).to_ne_bytes();
        if let Some(b) = buf.get_mut(usize::from(*n)) {
            *b = data;
            *n += 1;
        }
        let full = complete || usize::from(*n) == buf.len();
        let kept = if full {
            [0; 4]
        } else {
            [*n, buf[0], buf[1], buf[2]]
        };
        self.raw.store(u32::from_ne_bytes(kept), Ordering::Relaxed);
        if full
            && let Some(dev) = self.wskbddev.get()
            && let Some(b) = buf.get(..usize::from(*n))
        {
            crate::dev::wscons::wskbd::wskbd_rawinput::<G>(dev, b);
        }
        true
    }
}

impl<G: ProcGlue> PckbcInput for PckbdHandler<G> {
    /// `pckbd_input`: got a receive interrupt: the keyboard wants to give us a character.
    fn input(&self, data: u8) {
        let sc = &self.0;
        let Some((data, key)) = sc
            .id
            .keys(|k| k.translate(data).map(|data| (data, k.decode(data))))
        else {
            return;
        };

        // Pass audio keys to wskbd_input anyway.
        #[cfg(feature = "wsdisplay_compat_rawkbd")]
        if sc.rawinput::<G>(data, key.is_some()) && !matches!(key, Some((_, 160 | 174 | 176))) {
            return;
        }
        #[cfg(not(feature = "wsdisplay_compat_rawkbd"))]
        let _: u8 = data;
        if let (Some((ty, key)), Some(dev)) = (key, sc.wskbddev.get()) {
            wskbd_input::<G>(dev, ty, key);
        }
    }
}

/// The `i32` that an ioctl's argument is.
fn arg_i32(data: &[u8]) -> Result<i32, Errno> {
    pod_from_bytes(data).ok_or(Errno::EINVAL)
}

/// `v` as an ioctl's answer.
fn answer_i32(data: &mut [u8], v: i32) -> Result<bool, Errno> {
    let d = data.get_mut(..4).ok_or(Errno::EINVAL)?;
    d.copy_from_slice(&v.to_ne_bytes());
    Ok(true)
}

/// `pckbd_ioctl`; `false` for one that is not this driver's.
fn pckbd_ioctl(sc: &PckbdCore, cmd: u64, data: &mut [u8]) -> Result<bool, Errno> {
    match cmd {
        WSKBDIO_GTYPE => answer_i32(data, WSKBD_TYPE_PC_XT as i32),
        WSKBDIO_SETLEDS => {
            let leds = arg_i32(data)?;
            sc.ledstate.store(
                leds & (WSKBD_LED_SCROLL | WSKBD_LED_NUM | WSKBD_LED_CAPS),
                Ordering::Relaxed,
            );
            sc.modeind(leds, true).map(|()| true)
        }
        WSKBDIO_GETLEDS => answer_i32(data, sc.ledstate.load(Ordering::Relaxed)),
        WSKBDIO_COMPLEXBELL => {
            // Keyboard can't beep directly; we have an externally-provided global hook to do this.
            let d: WskbdBellData = pod_from_bytes(data).ok_or(Errno::EINVAL)?;
            pckbd_bell(d.pitch, d.period, d.volume, 0);
            Ok(true)
        }
        #[cfg(feature = "wsdisplay_compat_rawkbd")]
        WSKBDIO_SETMODE => {
            sc.rawkbd
                .store(arg_i32(data)? == WSKBD_RAW, Ordering::Relaxed);
            Ok(true)
        }
        _ => Ok(false),
    }
}

impl WsKbd for PckbdOps {
    fn enable(&self, on: bool) -> Result<(), Errno> {
        pckbd_enable(self.0.as_ref().ok_or(Errno::EIO)?, on)
    }

    /// `pckbd_set_leds`.
    fn set_leds(&self, leds: i32) {
        if let Some(sc) = &self.0 {
            sc.ledstate.store(leds, Ordering::Relaxed);
            let _ = sc.modeind(leds, false);
        }
    }

    fn ioctl(&self, cmd: u64, data: &mut [u8], _flag: i32) -> Result<bool, Errno> {
        self.0
            .as_ref()
            .map_or(Ok(false), |sc| pckbd_ioctl(sc, cmd, data))
    }
}

/// `pckbd_bell`: the beeper's bell, if there is a beeper.
pub fn pckbd_bell(pitch: u32, period: u32, volume: u32, poll: i32) {
    if let Some(hook) = PCKBD_BELL.read().as_ref() {
        (hook.func)(&hook.arg, pitch, period, volume, poll);
    }
}

/// `pckbd_hookup_bell`: the bell is `func`'s, unless there is one already.
pub fn pckbd_hookup_bell(func: PckbdBellFn, arg: AnyArc) {
    let s = splraise(IPL_HIGH);
    let refused = PCKBD_BELL.update(|h| {
        if h.is_none() {
            *h = Some(BellHook { func, arg });
            None
        } else {
            Some(arg)
        }
    });
    drop(s);
    drop(refused);
}

/// `pckbd_cnattach`: the keyboard of `tag` is the console's. It is
/// [`pckbc_cnattach`](crate::dev::ic::pckbc::pckbc_cnattach)'s `kbd`.
pub fn pckbd_cnattach<G: ProcGlue>(tag: &'static Pckbc) -> Result<(), Errno> {
    if let Err(_again) = PCKBD_CONSDATA.set(Internal::new(tag, PckbcSlot::Kbd))
        && let Some(t) = PCKBD_CONSDATA.get()
    {
        // Its scan code set is asked for again, as the controller's command byte is set again.
        t.keys(|k| *k = Keys::default());
    }
    wskbd_cnattach::<G>(&PCKBD_CONSOPS, PCKBD_KEYMAPDATA);
    Ok(())
}

impl WsKbdCons for PckbdCons {
    /// `pckbd_cngetc`: the next key, however long it takes; none without a console keyboard.
    fn getc(&self) -> (u32, i32) {
        let Some(t) = PCKBD_CONSDATA.get() else {
            return (0, 0);
        };
        loop {
            if let Some(val) = t.tag.poll_data(t.slot)
                && let Some(key) = t.keys(|k| k.translate(val).and_then(|val| k.decode(val)))
            {
                return key;
            }
        }
    }

    /// `pckbd_cnpollc`.
    fn pollc(&self, on: bool) {
        let Some(t) = PCKBD_CONSDATA.get() else {
            return;
        };
        t.tag.set_poll(t.slot, on);

        // If we enter ukc or ddb before having attached the console keyboard we need to probe its
        // scan code set.
        if t.table() == 0 {
            t.tag.flush(t.slot);
            let _ = t.set_xtscancode();
            // Just to be sure.
            let _ = t.poll_cmd(&[KBC_ENABLE]);
        }
    }

    fn has_bell(&self) -> bool {
        true
    }

    /// `pckbd_cnbell`.
    fn bell(&self, pitch: u32, period: u32, volume: u32) {
        pckbd_bell(pitch, period, volume, 1);
    }
}

/// Host tests: the bell of an earlier test forgotten, never freed.
#[cfg(test)]
pub(crate) fn pckbd_test_reset() {
    core::mem::forget(PCKBD_BELL.replace(None));
}

/// `pckbd_xtbl2`: scan code set #2 to XT (set #1) codes, by set #2 code.
#[rustfmt::skip]
static PCKBD_XTBL2: [u8; 133] = [
    // 0x00
    0,
    RAWKEY_f9,
    0,
    RAWKEY_f5,
    RAWKEY_f3,
    RAWKEY_f1,
    RAWKEY_f2,
    RAWKEY_f12,
    RAWKEY_f6, // F6 according to documentation
    RAWKEY_f10,
    RAWKEY_f8,
    RAWKEY_f6, // F6 according to experimentation
    RAWKEY_f4,
    RAWKEY_Tab,
    RAWKEY_grave,
    0,
    // 0x10
    0,
    RAWKEY_Alt_L,
    RAWKEY_Shift_L,
    0,
    RAWKEY_Control_L,
    RAWKEY_q,
    RAWKEY_1,
    0,
    0,
    0,
    RAWKEY_z,
    RAWKEY_s,
    RAWKEY_a,
    RAWKEY_w,
    RAWKEY_2,
    RAWKEY_Meta_L,
    // 0x20
    0,
    RAWKEY_c,
    RAWKEY_x,
    RAWKEY_d,
    RAWKEY_e,
    RAWKEY_4,
    RAWKEY_3,
    0,
    RAWKEY_Meta_R,
    RAWKEY_space,
    RAWKEY_v,
    RAWKEY_f,
    RAWKEY_t,
    RAWKEY_r,
    RAWKEY_5,
    0,
    // 0x30
    0,
    RAWKEY_n,
    RAWKEY_b,
    RAWKEY_h,
    RAWKEY_g,
    RAWKEY_y,
    RAWKEY_6,
    0,
    0,
    0,
    RAWKEY_m,
    RAWKEY_j,
    RAWKEY_u,
    RAWKEY_7,
    RAWKEY_8,
    0,
    // 0x40
    0,
    RAWKEY_comma,
    RAWKEY_k,
    RAWKEY_i,
    RAWKEY_o,
    RAWKEY_0,
    RAWKEY_9,
    0,
    0,
    RAWKEY_period,
    RAWKEY_slash,
    RAWKEY_l,
    RAWKEY_semicolon,
    RAWKEY_p,
    RAWKEY_minus,
    0,
    // 0x50
    0,
    0,
    RAWKEY_apostrophe,
    0,
    RAWKEY_bracketleft,
    RAWKEY_equal,
    0,
    0,
    RAWKEY_Caps_Lock,
    RAWKEY_Shift_R,
    RAWKEY_Return,
    RAWKEY_bracketright,
    0,
    RAWKEY_backslash,
    0,
    0,
    // 0x60
    0,
    0,
    0,
    0,
    0,
    0,
    RAWKEY_BackSpace,
    0,
    0,
    RAWKEY_KP_End,
    0,
    RAWKEY_KP_Left,
    RAWKEY_KP_Home,
    0,
    0,
    0,
    // 0x70
    RAWKEY_KP_Insert,
    RAWKEY_KP_Delete,
    RAWKEY_KP_Down,
    RAWKEY_KP_Begin,
    RAWKEY_KP_Right,
    RAWKEY_KP_Up,
    RAWKEY_Escape,
    RAWKEY_Num_Lock,
    RAWKEY_f11,
    RAWKEY_KP_Add,
    RAWKEY_KP_Next,
    RAWKEY_KP_Subtract,
    RAWKEY_KP_Multiply,
    RAWKEY_KP_Prior,
    RAWKEY_Hold_Screen,
    0,
    // 0x80
    0,
    0,
    0,
    RAWKEY_f7,
    0, // Alt-Print Screen
];

/// `pckbd_xtbl2_ext`: the extended (`E0`-prefixed) set #2 codes; they already have the
/// upper bit set. Indexed by the code itself (OPENBSD_BUGS 1833).
#[rustfmt::skip]
static PCKBD_XTBL2_EXT: [u8; 127] = [
    // 0x00
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    // 0x10
    0,
    RAWKEY_Alt_R,
    0, // E0 12, to be ignored
    0,
    RAWKEY_Control_R,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    // 0x20
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    // 0x30
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    // 0x40
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    RAWKEY_KP_Divide,
    0,
    0,
    0,
    0,
    0,
    // 0x50
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    RAWKEY_KP_Enter,
    0,
    0,
    0,
    0,
    0,
    // 0x60
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    RAWKEY_End,
    0,
    RAWKEY_Left,
    RAWKEY_Home,
    0,
    0,
    0,
    // 0x70
    RAWKEY_Insert,
    RAWKEY_Delete,
    RAWKEY_Down,
    0,
    RAWKEY_Right,
    RAWKEY_Up,
    0,
    0,
    0,
    0,
    RAWKEY_Next,
    0,
    RAWKEY_Print_Screen,
    RAWKEY_Prior,
    0xc6, // Ctrl-Break
    0,
];
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // The decoding alone, and a keyboard with its wskbd over pckbc's scripted controller
    // (`testkbc`).

    use core::cell::Cell;
    use std::sync::Mutex;
    use std::vec::Vec;
    use std::{assert_eq, vec};

    use super::*;
    use crate::dev::autoconf::tests::{add_row, row_loc};
    use crate::dev::device::{FSTATE_STAR, Typed};
    use crate::dev::ic::i8042reg::{KC8_CPU, KC8_TRANS};
    use crate::dev::ic::pckbc::testkbc::{ADDR, Machine, at_steps, no_steps};
    use crate::dev::ic::pckbc::{pckbc_cnattach, pckbc_release_console};
    use crate::dev::wscons::wskbd::{WskbdDriver, wskbd_do_open, wskbd_softc};
    use crate::dev::wscons::wsmouse::tests::read_all;
    use crate::file::event::tests::Kg;
    use crate::testutil::{self, printf_count_here};
    use PckbcSlot::Kbd;

    const DOWN: u32 = WSCONS_EVENT_KEY_DOWN;
    const UP: u32 = WSCONS_EVENT_KEY_UP;

    fn keys(translating: bool, table: u8) -> Keys {
        Keys {
            translating,
            table,
            ..Keys::default()
        }
    }

    /// The keys that `bytes` are, each byte's state going through the word it is kept in.
    fn events(k: &mut Keys, bytes: &[u8]) -> Vec<KeyEvent> {
        bytes
            .iter()
            .filter_map(|&b| {
                *k = Keys::unpack(k.pack());
                k.translate(b).and_then(|b| k.decode(b))
            })
            .collect()
    }

    #[test]
    fn translated_set1_keys_and_releases() {
        // 'h' (0x23), its release (0xa3), 'i' (0x17) and Return (0x1c) pressed and released.
        assert_eq!(
            events(&mut keys(true, 2), &[0x23, 0xa3, 0x17, 0x97, 0x1c, 0x9c]),
            [
                (DOWN, 0x23),
                (UP, 0x23),
                (DOWN, 0x17),
                (UP, 0x17),
                (DOWN, 0x1c),
                (UP, 0x1c)
            ]
        );
        assert_eq!(events(&mut keys(true, 2), &[0]), [], "0 is no key");
    }

    #[test]
    fn typematic_repeats_are_dropped_and_extended_keys_moved_up() {
        let mut k = keys(true, 2);
        assert_eq!(
            events(&mut k, &[0x1e, 0x1e, 0x1e, 0x9e]),
            [(DOWN, 0x1e), (UP, 0x1e)]
        );
        // Right Control: E0 1D, E0 9D.
        assert_eq!(
            events(&mut k, &[0xe0, 0x1d, 0xe0, 0x9d]),
            [(DOWN, 0x9d), (UP, 0x9d)]
        );
        // Pause: E1 1D 45 E1 9D C5 is code 7F down, then up.
        assert_eq!(
            events(&mut k, &[0xe1, 0x1d, 0x45, 0xe1, 0x9d, 0xc5]),
            [(DOWN, 0x7f), (UP, 0x7f)]
        );
        // A sequence that breaks off is forgotten.
        assert_eq!(
            events(&mut k, &[0xe1, 0x1d, 0x1e, 0x9e, 0x45]),
            [(DOWN, 0x1e), (UP, 0x1e), (DOWN, 0x45)]
        );
    }

    #[test]
    fn untranslated_set2_codes() {
        // 'a' is 1C in set 2, F0 1C its release.
        assert_eq!(
            events(&mut keys(false, 2), &[0x1c, 0xf0, 0x1c]),
            [(DOWN, i32::from(RAWKEY_a)), (UP, i32::from(RAWKEY_a))]
        );
        // The BREAK sequence, once its E1 is known.
        let mut k = keys(false, 2);
        k.extended1 = 2;
        assert_eq!(events(&mut k, &[0x14, 0x77]), [(DOWN, 0x7f)]);
        // An unknown code is 0xff, not silence, whatever its value; so is a prefix.
        for b in (0x85..=0xff).filter(|&b| b != KBR_BREAK) {
            assert_eq!(keys(false, 2).translate(b), Some(0xff), "{b:#x}");
        }
        // After an E0 the other table is asked.
        let mut k = keys(false, 2);
        k.extended = 0x80;
        assert_eq!(k.translate(0x10), Some(RAWKEY_Alt_R));
        k.extended = 0x80;
        assert_eq!(k.translate(0x7f), Some(0xff));
        // Set 1 keyboards are not translated.
        assert_eq!(keys(false, 1).translate(0x1c), Some(0x1c));
    }

    #[test]
    fn led_encoding() {
        let all = WSKBD_LED_SCROLL | WSKBD_LED_NUM | WSKBD_LED_CAPS;
        for (leds, want) in [
            (0, 0),
            (WSKBD_LED_SCROLL, 1),
            (WSKBD_LED_NUM, 2),
            (WSKBD_LED_CAPS, 4),
            (all, 7),
            (!all, 0),
        ] {
            assert_eq!(pckbd_led_encode(leds), want, "{leds:#x}");
        }
    }

    #[test]
    fn the_tables_have_the_c_sizes() {
        assert_eq!(PCKBD_XTBL2.len(), 0x85);
        assert_eq!(PCKBD_XTBL2_EXT.len(), 127);
        assert_eq!(PCKBD_XTBL2_EXT[0x7d], 0xc6);
    }

    /// Both translation tables against `pckbd.c`, entry by entry, with the `RAWKEY_*`
    /// names evaluated from `wskbdraw.h`.
    #[test]
    #[ignore = "needs OPENBSD_SRC (just test-ref)"]
    fn tables_match_the_c() {
        let path = crate::reftest::openbsd_src().join("sys/dev/pckbc/pckbd.c");
        let text = std::fs::read_to_string(path).unwrap();
        let defs = crate::reftest::defines("sys/dev/wscons/wskbdraw.h");
        for (name, ours) in [
            ("pckbd_xtbl2[]", &PCKBD_XTBL2[..]),
            ("pckbd_xtbl2_ext[]", &PCKBD_XTBL2_EXT[..]),
        ] {
            let body = &text[text.find(name).unwrap()..];
            let body = &body[body.find('{').unwrap() + 1..body.find("};").unwrap()];
            let vals: Vec<i64> = body
                .lines()
                .flat_map(|line| line.split("/*").next().unwrap().split(','))
                .map(str::trim)
                .filter(|t| !t.is_empty())
                .map(|tok| match tok.strip_prefix("0x") {
                    Some(h) => i64::from_str_radix(h, 16).unwrap(),
                    None if tok == "0" => 0,
                    None => crate::reftest::int(&defs, tok).unwrap_or_else(|| panic!("{tok}")),
                })
                .collect();
            let ours: Vec<i64> = ours.iter().map(|&b| i64::from(b)).collect();
            assert_eq!(ours, vals, "{name}");
        }
    }

    static PCKBD: Typed<PckbdDriver<Kg>> = Typed::NEW;
    static WSKBD: Typed<WskbdDriver<Kg>> = Typed::NEW;

    /// A keyboard's answers: `set3` when it has that set, and its set 1 when `set1`.
    fn answers(set3: bool, set1: bool) -> impl FnMut(PckbcSlot, u8) -> Vec<u8> {
        let mut last = 0;
        let mut table = 2;
        move |slot, b| {
            if slot != Kbd {
                return vec![];
            }
            let arg = core::mem::replace(&mut last, b) == KBC_SETTABLE;
            match b {
                0 if arg => vec![0xfa, table],
                1 if arg && !set1 => vec![0xfe],
                3 if arg && !set3 => vec![0xfa],
                1..=3 if arg => {
                    table = b;
                    vec![0xfa]
                }
                KBC_RESET => vec![0xfa, KBR_RSTDONE],
                KBC_GETID => vec![0xfa, 0xab, 0x83],
                _ => vec![0xfa],
            }
        }
    }

    /// A machine with `pckbd* at pckbc?` and `wskbd* at pckbd?`, whose keyboard answers.
    fn machine() -> Machine {
        let m = Machine::root();
        pckbd_test_reset();
        let w = &mut crate::dev::autoconf::TREE.lock();
        PCKBD_UNITS.forget(w);
        <WskbdDriver<Kg> as Driver>::units().forget(w);
        add_row(row_loc(&PCKBD, &[0], &[-1], 0, FSTATE_STAR, 0));
        add_row(row_loc(&WSKBD, &[1], &[-1, -1], 0, FSTATE_STAR, 0));
        m.kbc().answer = Box::new(answers(true, true));
        m
    }

    /// `pckbd0`'s keyboard.
    fn pckbd0() -> Option<MArc<PckbdCore>> {
        let dev = PCKBD_UNITS.get(0)?;
        dev.softc()
            .downcast_ref::<PckbdSoftc>()?
            .core
            .get()
            .cloned()
    }

    fn table(k: &PckbdCore) -> (bool, u8) {
        let keys = Keys::unpack(k.id.keys.load(Ordering::Relaxed));
        (keys.translating, keys.table)
    }

    #[test]
    fn a_probe_resets_and_asks_twice() {
        let m = Machine::new();
        let t = m.pckbc();
        let probe =
            |slot, wired, forced| pckbdprobe(&PckbcAttachArgs { tag: t, slot }, wired, forced);
        let answer = |reset: &'static [u8], id: &'static [u8]| {
            m.kbc().said.clear();
            m.kbc().out.clear();
            m.kbc().answer = Box::new(move |_, b| match b {
                KBC_RESET => reset.to_vec(),
                _ => id.to_vec(),
            });
        };
        const OK: &[u8] = &[0xfa, KBR_RSTDONE, 0xfa];
        const ID: &[u8] = &[0xfa, 0xab, 0x83];

        answer(OK, ID);
        assert_eq!(probe(PckbcSlot::Aux, false, false), 0);
        assert!(m.kbc().said.is_empty(), "not asked");
        assert_eq!(probe(PckbcSlot::Aux, true, false), 2);
        assert_eq!(probe(Kbd, false, false), 2);
        assert!(m.kbc().out.is_empty(), "the second ACK read");

        for (reset, id, want) in [
            (&[0xfa, 0xfc][..], ID, 2),              // no self test, but an id
            (&[], ID, 2),                            // no answer at first
            (&[0xfa, 0xfc], &[0xfa, 0xab, 0x41], 0), // another id
            (&[0xfe], &[0xfe], 0),                   // always once more
            (&[], &[], 0),
        ] {
            answer(reset, id);
            assert_eq!(probe(Kbd, false, true), want, "{reset:x?} {id:x?}");
        }
    }

    #[test]
    fn a_keyboard_attaches_off_and_its_wskbd_turns_it_on() {
        let m = machine();
        let (_dev, t) = m.attach();
        let k = pckbd0().expect("pckbd0");
        assert_eq!(table(&k), (true, 2));
        assert_eq!(
            m.kbc().heard(Kbd),
            [KBC_RESET, KBC_DISABLE],
            "nobody asks for the set that is the default"
        );
        let wsk = k.wskbddev.get().expect("wskbd0");
        let sc = wskbd_softc::<Kg>(wsk).expect("wskbd's softc");
        let evar = sc.sc_base.me_evar();
        evar.wsevent_init().expect("wsevent");
        wskbd_do_open(sc, evar).expect("open");
        assert!(k.enabled.load(Ordering::Relaxed));
        assert_eq!(
            m.kbc().heard(Kbd),
            [KBC_ENABLE, KBC_SETTABLE, 3, KBC_SETTABLE, 0]
        );
        assert_eq!(table(&k), (true, 3));
        assert_eq!(pckbd_enable(&k, true), Err(Errno::EBUSY));

        m.kbc().say(Kbd, &[0x1e, 0x9e, 0xe0, 0x1d]);
        m.interrupt(t);
        let seen: Vec<_> = read_all(evar).iter().map(|e| (e.type_, e.value)).collect();
        assert_eq!(seen, [(DOWN, 0x1e), (UP, 0x1e), (DOWN, 0x9d)]);

        // The LEDs do not wait for the keyboard.
        PckbdOps(Some(k.clone())).set_leds(WSKBD_LED_CAPS);
        m.interrupt(t);
        assert_eq!(m.kbc().heard(Kbd), [KBC_MODEIND, 4]);

        // Off again: asleep until the keyboard says so.
        testutil::set_cold(false);
        let kbc = m.shared();
        testutil::on_sleep(Some(Box::new(move || {
            while !kbc.borrow().out.is_empty() {
                let _ = crate::dev::ic::pckbc::testkbc::service(t);
            }
        })));
        assert_eq!(pckbd_enable(&k, false), Ok(()));
        testutil::on_sleep(None);
        testutil::set_cold(true);
        assert_eq!(m.kbc().heard(Kbd), [KBC_DISABLE]);
        assert!(!k.enabled.load(Ordering::Relaxed));
        evar.wsevent_fini();
    }

    #[test]
    fn a_keyboard_is_turned_on_wherever_the_interrupt_comes() {
        let m = machine();
        // It does not translate, so the keyboard is asked for a set and which one it has.
        m.kbc().translates = false;
        let (_dev, t) = m.attach();
        let k = pckbd0().expect("pckbd0");
        let _ = m.kbc().heard(Kbd);
        for at in 0..60 {
            k.enabled.store(false, Ordering::Relaxed);
            k.id.keys(|k| *k = Keys::default());
            at_steps(move |n| {
                if n >= at {
                    let _ = crate::dev::ic::pckbc::testkbc::service(t);
                }
            });
            assert_eq!(pckbd_enable(&k, true), Ok(()), "{at}");
            no_steps();
            assert_eq!(table(&k), (false, 2), "{at}");
            assert_eq!(m.kbc().heard(Kbd), [KBC_ENABLE, KBC_SETTABLE, 2], "{at}");
        }
        // One that does, asked for set 3.
        m.kbc().translates = true;
        for at in 0..60 {
            k.enabled.store(false, Ordering::Relaxed);
            k.id.keys(|k| k.table = 2);
            at_steps(move |n| {
                if n >= at {
                    let _ = crate::dev::ic::pckbc::testkbc::service(t);
                }
            });
            assert_eq!(pckbd_enable(&k, true), Ok(()), "{at}");
            no_steps();
            assert_eq!(table(&k), (true, 3), "{at}");
        }
    }

    #[test]
    fn a_keyboard_that_does_not_answer_is_not_turned_on() {
        let m = machine();
        let _ = m.attach();
        let k = pckbd0().expect("pckbd0");
        m.kbc().answer = Box::new(|_, _| vec![]);
        let said = printf_count_here("pckbd_enable: command error\n");
        assert_eq!(pckbd_enable(&k, true), Err(Errno::EIO));
        assert_eq!(printf_count_here("pckbd_enable: command error\n"), said + 1);
        assert!(!k.enabled.load(Ordering::Relaxed));
    }

    #[test]
    fn the_scan_code_set_that_a_keyboard_ends_with() {
        let m = Machine::new();
        let t = m.pckbc();
        // One that takes no set but set 1, reset before each lower one, and one that takes none.
        for (set1, want) in [(true, Ok(1)), (false, Ok(1))] {
            m.kbc().translates = false;
            m.kbc().said.clear();
            let mut last = 0;
            m.kbc().answer = Box::new(move |_, b| {
                let arg = core::mem::replace(&mut last, b) == KBC_SETTABLE;
                match b {
                    2 if arg => vec![],
                    1 if arg && !set1 => vec![],
                    KBC_RESET => vec![0xfa, KBR_RSTDONE],
                    _ => vec![0xfa],
                }
            });
            let id = Internal::new(t, Kbd);
            assert_eq!(id.set_xtscancode().map(|()| id.table()), want);
            assert_eq!(
                m.kbc().heard(Kbd),
                [KBC_SETTABLE, 2, KBC_RESET, KBC_SETTABLE, 1]
            );
        }

        // A controller that translates goes on doing it, so those come last:
        // (translated, has set 3, has set 1, set before) -> (translating, set)
        for ((translates, set3, set1, before), want) in [
            ((false, true, true, 0), Ok((false, 2))),
            ((true, true, true, 0), Ok((true, 2))),
            ((true, true, true, 2), Ok((true, 3))),
            ((true, false, true, 2), Ok((true, 2))),
        ] {
            m.kbc().translates = translates;
            m.kbc().answer = Box::new(answers(set3, set1));
            let id = Internal::new(t, Kbd);
            id.keys(|k| k.table = before);
            let got = id.set_xtscancode().map(|()| {
                let k = Keys::unpack(id.keys.load(Ordering::Relaxed));
                (k.translating, k.table)
            });
            assert_eq!(got, want, "{translates} {set3} {set1} {before}");
        }
    }

    #[test]
    fn an_interrupt_s_change_is_not_lost() {
        let m = machine();
        let id = Internal::new(m.pckbc(), Kbd);
        id.keys(|k| k.table = 1);
        // A key's prefix comes while the set in use is being written.
        let interrupted = Cell::new(false);
        id.keys(|k| {
            k.table = 2;
            if !interrupted.replace(true) {
                assert_eq!(id.keys(|k| k.decode(0xe0)), None);
            }
        });
        assert_eq!(id.table(), 2);
        assert_eq!(
            id.keys(|k| core::mem::take(&mut k.extended)),
            0x80,
            "the prefix that came meanwhile"
        );
    }

    #[cfg(feature = "wsdisplay_compat_rawkbd")]
    #[test]
    fn raw_mode_keeps_three_bytes_and_passes_the_audio_keys() {
        let m = machine();
        let (_dev, t) = m.attach();
        let k = pckbd0().expect("pckbd0");
        let sc = wskbd_softc::<Kg>(k.wskbddev.get().unwrap()).unwrap();
        let evar = sc.sc_base.me_evar();
        evar.wsevent_init().expect("wsevent");
        wskbd_do_open(sc, evar).expect("open");
        let mut arg = WSKBD_RAW.to_ne_bytes();
        assert_eq!(pckbd_ioctl(&k, WSKBDIO_SETMODE, &mut arg), Ok(true));

        let kept = || k.raw.load(Ordering::Relaxed).to_ne_bytes();
        for (say, want) in [
            (0xe0, [1, 0xe0, 0, 0]),
            (0x1d, [0; 4]), // a key
            (0xe1, [1, 0xe1, 0, 0]),
            (0x1d, [2, 0xe1, 0x1d, 0]),
            (0xe0, [0; 4]), // no more room
            (0x20, [0; 4]), // E0 20: mute
        ] {
            m.kbc().say(Kbd, &[say]);
            m.interrupt(t);
            assert_eq!(kept(), want, "after {say:#x}");
        }
        let seen: Vec<_> = read_all(evar).iter().map(|e| (e.type_, e.value)).collect();
        assert_eq!(seen, [(DOWN, 160)], "the audio key alone");
        evar.wsevent_fini();
    }

    /// The bells of [`ring`].
    static BELLS: Mutex<Vec<(u32, u32, u32, i32)>> = Mutex::new(Vec::new());
    fn ring(_: &AnyArc, pitch: u32, period: u32, volume: u32, poll: i32) {
        BELLS.lock().unwrap().push((pitch, period, volume, poll));
    }
    fn silent(_: &AnyArc, _: u32, _: u32, _: u32, _: i32) {}

    #[test]
    fn ioctls_and_the_bell() {
        let m = machine();
        let (_dev, _t) = m.attach();
        let k = pckbd0().expect("pckbd0");
        let mut d = [0u8; 16];
        assert_eq!(pckbd_ioctl(&k, WSKBDIO_GTYPE, &mut d), Ok(true));
        assert_eq!(arg_i32(&d), Ok(WSKBD_TYPE_PC_XT as i32));
        // While cold nobody sleeps: the command is sent and the answer is not waited for.
        d[..4].copy_from_slice(&(WSKBD_LED_NUM | 0x100).to_ne_bytes());
        let _ = m.kbc().heard(Kbd);
        let _ = pckbd_ioctl(&k, WSKBDIO_SETLEDS, &mut d);
        assert_eq!(m.kbc().heard(Kbd), [KBC_MODEIND]);
        assert_eq!(pckbd_ioctl(&k, WSKBDIO_GETLEDS, &mut d), Ok(true));
        assert_eq!(arg_i32(&d), Ok(WSKBD_LED_NUM));

        let bell = WskbdBellData {
            pitch: 440,
            period: 100,
            volume: 50,
            ..WskbdBellData::default()
        };
        d.copy_from_slice(hal::user::bytes_of(core::slice::from_ref(&bell)));
        assert_eq!(
            pckbd_ioctl(&k, WSKBDIO_COMPLEXBELL, &mut d),
            Ok(true),
            "no beeper"
        );
        let arg = || {
            MArc::new(M_DEVBUF, M_WAITOK, 0u32)
                .map(MArc::erase)
                .unwrap()
        };
        pckbd_hookup_bell(ring, arg());
        pckbd_hookup_bell(silent, arg());
        assert_eq!(pckbd_ioctl(&k, WSKBDIO_COMPLEXBELL, &mut d), Ok(true));
        PCKBD_CONSOPS.bell(1, 2, 3);
        let bells = core::mem::take(&mut *BELLS.lock().unwrap());
        assert_eq!(bells, [(440, 100, 50, 0), (1, 2, 3, 1)], "the first one's");

        assert_eq!(
            pckbd_ioctl(&k, WSKBDIO_GTYPE, &mut [0; 3]),
            Err(Errno::EINVAL)
        );
        assert_eq!(
            pckbd_ioctl(&k, WSKBDIO_SETLEDS, &mut [0; 3]),
            Err(Errno::EINVAL)
        );
        assert_eq!(
            pckbd_ioctl(&k, WSKBDIO_COMPLEXBELL, &mut [0; 3]),
            Err(Errno::EINVAL)
        );
        assert_eq!(pckbd_ioctl(&k, 0, &mut d), Ok(false));
    }

    #[test]
    fn a_keyboard_that_was_on_is_enabled_when_the_machine_resumes() {
        let m = machine();
        let _ = m.attach();
        let k = pckbd0().expect("pckbd0");
        let dev = PCKBD_UNITS.get(0).unwrap();
        let sc = dev.softc().downcast_ref::<PckbdSoftc>().unwrap();
        let resume = || <PckbdDriver<Kg> as Driver>::activate(&dev, sc, DVACT_RESUME);
        let _ = m.kbc().heard(Kbd);
        assert_eq!(resume(), Some(Ok(())));
        assert_eq!(m.kbc().heard(Kbd), []);
        assert_eq!(pckbd_enable(&k, true), Ok(()));
        let _ = m.kbc().heard(Kbd);
        assert_eq!(resume(), Some(Ok(())));
        assert_eq!(m.kbc().heard(Kbd), [KBC_ENABLE]);
    }

    /// The console's keyboard from the boot on: polled before it is attached, attached on what the
    /// polling knows, and given up. One test, since there is one such controller for the process.
    #[test]
    fn the_console_s_keyboard() {
        let m = machine();
        let _g = crate::dev::wscons::wskbd::tests::console();
        let _h = crate::dev::hid::hidkbd::tests::globals();
        const CONS: u16 = 0x260;
        assert_ne!(CONS, ADDR);
        m.answers_at(CONS);
        // Nobody's console yet.
        assert_eq!(PCKBD_CONSOPS.getc(), (0, 0));
        PCKBD_CONSOPS.pollc(true);

        assert_eq!(pckbc_cnattach(CONS, 4, 0, pckbd_cnattach::<Kg>), Ok(()));
        PCKBD_CONSOPS.pollc(true);
        assert_eq!(m.kbc().heard(Kbd), [KBC_ENABLE], "ddb before the attach");
        m.kbc().say(Kbd, &[0x23, 0x23, 0xa3]);
        assert_eq!(PCKBD_CONSOPS.getc(), (DOWN, 0x23));
        assert_eq!(PCKBD_CONSOPS.getc(), (UP, 0x23));
        PCKBD_CONSOPS.pollc(false);
        assert_eq!(m.kbc().cmdbyte, KC8_CPU | KC8_TRANS);

        // Looked at once more, the controller has its command byte as at the first time, and the
        // keyboard's scan code set is asked for again.
        crate::dev::wscons::wskbd::wskbd_cndetach();
        assert_eq!(pckbc_cnattach(CONS, 4, 0, pckbd_cnattach::<Kg>), Ok(()));
        assert_eq!(m.kbc().cmdbyte, KC8_CPU);
        PCKBD_CONSOPS.pollc(true);
        assert_eq!(m.kbc().cmdbyte, KC8_CPU | KC8_TRANS);
        assert_eq!(m.kbc().heard(Kbd), [KBC_ENABLE]);
        m.kbc().say(Kbd, &[0x23]);
        assert_eq!(PCKBD_CONSOPS.getc(), (DOWN, 0x23));
        PCKBD_CONSOPS.pollc(false);

        // A controller that says for ever that a self test ended has no keyboard: the console is for
        // USB's, unless the machine's configuration says that there is one.
        m.kbc().answer = Box::new(|_, _| vec![]);
        let tag = PCKBD_CONSDATA.get().expect("the console's").tag;
        let pa = PckbcAttachArgs { tag, slot: Kbd };
        for byte in [0xaa, 0xfc] {
            m.kbc().babble = Some((false, byte));
            assert_eq!(pckbdprobe(&pa, false, false), 0, "{byte:#x}");
            assert_eq!(pckbdprobe(&pa, false, true), 1, "{byte:#x}");
        }
        m.kbc().babble = None;

        // It is attached even though it does not answer now, and is on.
        let (_dev, _t) = m.attach();
        let k = pckbd0().expect("pckbd0");
        assert!(k.isconsole && k.enabled.load(Ordering::Relaxed));
        assert!(ptr::eq(k.id, PCKBD_CONSDATA.get().unwrap()));
        assert_eq!(pckbd_enable(&k, false), Err(Errno::EBUSY));
        // A bell and polling later on ask the keyboard nothing.
        let _ = m.kbc().heard(Kbd);
        PCKBD_CONSOPS.pollc(true);
        PCKBD_CONSOPS.pollc(false);
        assert_eq!(m.kbc().heard(Kbd), []);

        pckbc_release_console();
        assert_eq!(crate::dev::wscons::wskbd::wskbd_cngetc::<Kg>(0), 0);
        pckbc_release_console(); // once
        crate::dev::usb::ukbd::ukbd_test_reset();
        crate::dev::wscons::wskbd::wskbd_test_reset();
    }
}
/* </TESTS> */
