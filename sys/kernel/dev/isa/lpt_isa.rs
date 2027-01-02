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
 * Copyright (c) 1993, 1994 Charles Hannum.
 * Copyright (c) 1990 William F. Jolitz, TeleMuse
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
 * 3. All advertising materials mentioning features or use of this software
 *    must display the following acknowledgement:
 *	This software is a component of "386BSD" developed by
 *	William F. Jolitz, TeleMuse.
 * 4. Neither the name of the developer nor the name "386BSD"
 *    may be used to endorse or promote products derived from this software
 *    without specific prior written permission.
 *
 * THIS SOFTWARE IS A COMPONENT OF 386BSD DEVELOPED BY WILLIAM F. JOLITZ
 * AND IS INTENDED FOR RESEARCH AND EDUCATIONAL PURPOSES ONLY. THIS
 * SOFTWARE SHOULD NOT BE CONSIDERED TO BE A COMMERCIAL PRODUCT.
 * THE DEVELOPER URGES THAT USERS WHO REQUIRE A COMMERCIAL PRODUCT
 * NOT MAKE USE OF THIS WORK.
 *
 * FOR USERS WHO WISH TO UNDERSTAND THE 386BSD SYSTEM DEVELOPED
 * BY WILLIAM F. JOLITZ, WE RECOMMEND THE USER STUDY WRITTEN
 * REFERENCES SUCH AS THE  "PORTING UNIX TO THE 386" SERIES
 * (BEGINNING JANUARY 1991 "DR. DOBBS JOURNAL", USA AND BEGINNING
 * JUNE 1991 "UNIX MAGAZIN", GERMANY) BY WILLIAM F. JOLITZ AND
 * LYNNE GREER JOLITZ, AS WELL AS OTHER BOOKS ON UNIX AND THE
 * ON-LINE 386BSD USER MANUAL BEFORE USE. A BOOK DISCUSSING THE INTERNALS
 * OF 386BSD ENTITLED "386BSD FROM THE INSIDE OUT" WILL BE AVAILABLE LATE 1992.
 *
 * THIS SOFTWARE IS PROVIDED BY THE DEVELOPER ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL THE DEVELOPER BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 */
/* </LICENSES> */

/* <CODE> */
//! lpt(4) at isa(4): a PC's parallel port where it has always been.
//!
//! Upstream: sys/dev/isa/lpt_isa.c @ 3ce1f3f79392
//! LZ: sys/dev/isa/lpt_isa.rs@e8249449d905
//!
//! ## Deviations
//! - None in what is printed or attached. What `DEBUG` prints of a probe that fails is not carried.
//!
//! ## Redesign
//! - `lpt_isa_ca` is the typed driver [`LptIsa`]. The test of the port is the port's own
//!   ([`lpt_probe`]); the resources that the probe repairs are claimed as a value
//!   ([`IsaArgs::claim`]), and a port without an interrupt is one that has none there.

use hal::cpu::intr::IPL_TTY;
use hal::dev::mmio::Untyped;
use hal::dev::regs::BusRegs;
use hal::mem::malloc::MArc;
use sysdefs::base::errno::Errno;

use crate::assert::kpanic;
use crate::base::prf::printf;
use crate::dev::device::{DV_TTY, DevRef, Devclass, Driver, Ident, Match, UnitTable};
use crate::dev::ic::lpt::{LPT_POLLED, LPT_UNITS, Lpt, LptSoftc, lpt_probe, lptintr};
use crate::dev::ic::lptreg::LPT_NPORTS;
use crate::dev::intr::IntrHandler;
use crate::dev::isa::isa::{Isa, IsaArgs, IsaRes};
use crate::dev::machine::intr::Ist;
use crate::dev::machine::isa_machdep::{isa_intr_check, isa_intr_establish};
use crate::dev::pio;
use crate::dev::subregion::Subregion;

/// `lpt_isa_ca` with `lpt_cd`: lpt(4) at isa(4).
pub struct LptIsa;

/// The registers of the port that `res` names; `None` without one, or when somebody has them.
fn regs_of(res: &IsaRes) -> Option<Subregion> {
    let size = usize::try_from(res.iosize.unwrap_or(LPT_NPORTS as i32)).ok()?;
    let io = pio::map::<Untyped>(u64::try_from(res.iobase?).ok()?, size).ok()?;
    // The three registers are there, or the port is nobody's.
    Subregion::new(BusRegs::Port(io)).part(0, LPT_NPORTS - 1)
}

impl Driver for LptIsa {
    const NAME: &'static [u8] = b"lpt";
    const CLASS: Devclass = DV_TTY;
    type Bus = Isa;
    type Softc = LptSoftc;

    fn units() -> &'static UnitTable {
        &LPT_UNITS
    }
    fn softc(_id: &Ident<'_>) -> LptSoftc {
        LptSoftc::new()
    }
    /// `lpt_isa_probe`.
    fn probe(_parent: Option<&DevRef>, _m: &Match, ia: &IsaArgs) -> i32 {
        let res = *ia.res();
        if !regs_of(&res).is_some_and(|regs| lpt_probe(&regs)) {
            return 0;
        }
        ia.claim(IsaRes {
            iosize: Some(res.iosize.unwrap_or(LPT_NPORTS as i32)),
            msize: 0,
            // Check if the specified IRQ is available. If not revert to polled mode.
            irq: res.irq.filter(|&irq| isa_intr_check(irq)),
            ..res
        });
        1
    }
    /// `lpt_isa_attach`.
    fn attach(_parent: Option<&DevRef>, dev: &DevRef, sc: &LptSoftc, ia: &IsaArgs) {
        let Some(regs) = regs_of(ia.res()) else {
            kpanic(format_args!("lpt_isa_attach: couldn't map I/O ports"));
        };
        let irq = ia.res().irq.and_then(|irq| u8::try_from(irq).ok());
        if irq.is_none() {
            printf(format_args!(": polled"));
        }
        let lpt = Lpt::new(dev, regs, if irq.is_none() { LPT_POLLED } else { 0 });
        lpt.attach_common();
        if let Some(irq) = irq {
            let h = IntrHandler::Shared(lptintr, MArc::erase(lpt.clone()));
            let _ = isa_intr_establish(irq, Ist::Edge, IPL_TTY, h, lpt.xname());
        }
        sc.attached(lpt);
    }
    /// `lpt_activate`.
    fn activate(_dev: &DevRef, sc: &LptSoftc, act: i32) -> Option<Result<(), Errno>> {
        if let Some(lpt) = sc.port() {
            lpt.activate(act);
        }
        Some(Ok(()))
    }
}
/* </CODE> */
