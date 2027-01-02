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
 * Copyright (c) 2001 Aaron Campbell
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
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR ``AS IS'' AND ANY EXPRESS OR
 * IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES
 * OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED.
 * IN NO EVENT SHALL THE AUTHOR OR HIS RELATIVES BE LIABLE FOR ANY DIRECT,
 * INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
 * (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
 * SERVICES; LOSS OF MIND, USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT,
 * STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING
 * IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF
 * THE POSSIBILITY OF SUCH DAMAGE.
 */
/* </LICENSES> */

/* <CODE> */
//! The screen and the keyboard as amd64's console: `arch/amd64/amd64/wscons_machdep.c`, the first
//! entry of `constab[]`.
//!
//! Upstream: sys/arch/amd64/amd64/wscons_machdep.c @ 3ce1f3f79392
//!
//! [`ws_constab`] is the console of a machine whose loader named no serial port: `cninit` takes the
//! entry of the highest priority, com(4)'s when boot(8) says `tty com0` and the port is there, and
//! this one otherwise. Turned on, it looks for a display that it can draw on now, without a driver's
//! attach, and then for a keyboard to read: the PS/2 controller's whenever there is one, with or
//! without a keyboard in it, since one may be plugged in later; else the first USB keyboard to attach.
//! `wsdisplay_cnattach` puts an entry of its own in the place of this one, whose device is ttyC0 once
//! `wsdisplay0` has attached.
//!
//! The display is, in the C's order, the frame buffer that EFI names, a VGA card, the frame buffer of
//! coreboot's tables. With none there is a console that prints nothing, and what the kernel says is in
//! the message buffer.
//!
//! ## Deviations
//! - vga(4) is a visible gap where the C has it (N10.6.15). pcdisplay(4), the C's last, is not in
//!   GENERIC.
//! - `wscn_input_init(1)`, the choice again when the PS/2 keyboard turns out to be the emulation of a
//!   USB one, is where it is called, in `pckbc_release_console` (`kernel::dev::ic::pckbc`): all that
//!   is left of it there is `ukbd_cnattach`.
//! - `wscnprobe` looks through `cdevsw[]` for wsdisplay's row, and panics without it. The switch is
//!   not made yet when the console is chosen, so the major is a constant of the table's file, which
//!   the table's test holds to the row.
//! - The screen is mapped by `hal`'s `map_early` until there is a pmap, and by the kernel's map after:
//!   the console is made that late when the loader names a serial port whose registers are memory
//!   (`init_x86_64`) and the port is not there.
//!
//! ## Redesign
//! - `cons_decl(ws)`'s functions are [`WsCons`]'s [`ConsDev`], over the kernel's glue.

use core::sync::atomic::{AtomicBool, Ordering};

use hal::arch::current::pmap::map_early;
use hal::dev::mmio::{DevCache, Mmio, Untyped};
use sysdefs::base::errno::Errno;
use sysdefs::base::types::{Dev, Paddr, makedev};

use crate::base::prf::unported;
use crate::dev::amd64::conf::WSDISPLAYMAJOR;
use crate::dev::amd64::efifb::{efifb_cb_cnattach, efifb_cnattach};
use crate::dev::cons::{CN_DEAD, CN_MIDPRI, ConsDev, ConsEntry, ConsId, ConsReg, cn_register};
use crate::dev::ic::i8042reg::KBCMDP;
use crate::dev::ic::pckbc::pckbc_cnattach;
use crate::dev::isa::isareg::IO_KBD;
use crate::dev::pckbc::pckbd::pckbd_cnattach;
use crate::dev::usb::ukbd::ukbd_cnattach;
use crate::dev::wscons::wsdisplay::wsdisplay_cnputc;
use crate::dev::wscons::wskbd::{wskbd_cngetc, wskbd_cnpollc};
use crate::kern::Kern;
use crate::vm::km::map_device;

/// `cons_init(ws)`'s functions.
struct WsCons;

/// `ws`'s record in `constab[]`.
static WSCN: ConsReg = ConsReg::new();

/// `wscninit`'s `initted`: a display was found.
static INITTED: AtomicBool = AtomicBool::new(false);

/// wscons(4)'s entry of `constab[]`.
pub fn ws_constab() -> ConsId {
    cn_register(&WSCN, &WsCons, CN_DEAD)
}

impl ConsDev for WsCons {
    /// `wscnprobe`.
    fn probe(&self, cp: &ConsEntry) {
        cp.cn_dev.set(makedev(WSDISPLAYMAJOR, 0));
        cp.cn_pri.set(CN_MIDPRI);
    }

    /// `wscninit`.
    fn init(&self, _cp: &ConsEntry) {
        if INITTED.load(Ordering::Relaxed) {
            return;
        }
        if wscn_video_init().is_ok() {
            INITTED.store(true, Ordering::Relaxed);
            wscn_input_init();
        }
    }

    /// `wscngetc`.
    fn getc(&self, dev: Dev) -> i32 {
        wskbd_cngetc::<Kern>(dev)
    }

    /// `wscnputc`.
    fn putc(&self, dev: Dev, c: i32) {
        wsdisplay_cnputc::<Kern>(dev, c);
    }

    /// `wscnpollc`.
    fn pollc(&self, dev: Dev, on: bool) {
        wskbd_cnpollc::<Kern>(dev, on);
    }
}

/// `wscn_video_init`: the display part of the console; the error when there is no display.
fn wscn_video_init() -> Result<(), Errno> {
    efifb_cnattach::<Kern>(map_screen)
        .map_err(|_| unported!("amd64 gap N10.6.15: vga_cnattach"))
        .or_else(|_| efifb_cb_cnattach::<Kern>(map_screen))
}

/// `efifb_early_map`: the screen's `len` bytes at `pa`, whether there is a pmap yet or not.
fn map_screen(pa: Paddr, len: usize) -> Result<Mmio<Untyped>, Errno> {
    map_early(pa, len).or_else(|e| match e {
        Errno::EBUSY => map_device(pa, len, DevCache::Uncached),
        e => Err(e),
    })
}

/// `wscn_input_init(0)`: the keyboard part of the console.
///
/// A machine without a PS/2 controller has the first USB keyboard that attaches. With one the
/// controller's slot is the console's even if it is empty. What answers there may be a USB controller
/// that emulates it until its driver attaches: pckbc(4) finds the keyboard gone and asks USB
/// (`pckbc_release_console`).
fn wscn_input_init() {
    if pckbc_cnattach(IO_KBD, KBCMDP, 0, pckbd_cnattach::<Kern>).is_err() {
        ukbd_cnattach();
    }
}
/* </CODE> */
