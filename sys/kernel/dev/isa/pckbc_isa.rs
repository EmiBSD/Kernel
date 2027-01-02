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
 */
/* </LICENSES> */

/* <CODE> */
//! pckbc(4) at isa(4): a PC's keyboard controller where it has always been, with its two interrupts,
//! the keyboard's 1 and the mouse's 12.
//!
//! Upstream: sys/dev/isa/pckbc_isa.c @ 3ce1f3f79392
//! LZ: sys/dev/isa/pckbc_isa.rs@e8249449d905
//!
//! ## Deviations
//! - None in what is printed or attached. `pckbc_acpi.c`, the other way to find the controller, is
//!   not in LandingZone: no `pckbc* at acpi?` row.
//!
//! ## Redesign
//! - `pckbc_isa_ca` is the typed driver [`PckbcIsa`]. The probe and the claim of the ports, or of the
//!   console's controller, are the controller's own ([`Pckbc::probe`], [`Pckbc::claim`]).

use hal::cpu::intr::IPL_TTY;
use sysdefs::base::errno::Errno;

use crate::assert::kpanic;
use crate::base::prf::printf;
use crate::dev::autoconf::config_activate_children;
use crate::dev::device::{
    DV_DULL, DVACT_RESUME, DVACT_SUSPEND, DevRef, Devclass, Driver, Ident, Match, UnitTable,
};
use crate::dev::ic::i8042reg::KBCMDP;
use crate::dev::ic::pckbc::{PCKBC_UNITS, Pckbc, PckbcSoftc, pckbcintr};
use crate::dev::intr::IntrHandler;
use crate::dev::isa::isa::{Isa, IsaArgs, IsaRes};
use crate::dev::isa::isareg::IO_KBD;
use crate::dev::machine::intr::Ist;
use crate::dev::machine::isa_machdep::isa_intr_establish;

/// The keyboard's interrupt and the mouse's.
const IRQS: [u8; 2] = [1, 12];

/// `pckbc_isa_ca` with `pckbc_cd`: pckbc(4) at isa(4).
pub struct PckbcIsa;

/// The first half of `pckbc_isa_match`: whether what the row asks for can be the controller.
fn may_be(asked: &IsaRes) -> bool {
    asked.iobase.is_none_or(|p| p == i32::from(IO_KBD))
        && asked.maddr.is_none()
        && asked.irq.is_none_or(|irq| irq == i32::from(IRQS[0])) // XXX
        && asked.drq[0].is_none()
}

impl Driver for PckbcIsa {
    const NAME: &'static [u8] = b"pckbc";
    const CLASS: Devclass = DV_DULL;
    type Bus = Isa;
    type Softc = PckbcSoftc;

    fn units() -> &'static UnitTable {
        &PCKBC_UNITS
    }
    fn softc(_id: &Ident<'_>) -> PckbcSoftc {
        PckbcSoftc::new()
    }
    /// `pckbc_isa_match`.
    fn probe(_parent: Option<&DevRef>, _m: &Match, ia: &IsaArgs) -> i32 {
        // If values are hardwired to something that they can't be, punt.
        if !may_be(ia.res()) || !Pckbc::probe(IO_KBD, KBCMDP) {
            return 0;
        }
        ia.claim(IsaRes {
            iobase: Some(IO_KBD.into()),
            iosize: Some(5),
            msize: 0,
            irq: Some(IRQS[0].into()),
            irq2: Some(IRQS[1].into()),
            ..*ia.res()
        });
        1
    }
    /// `pckbc_isa_attach`.
    fn attach(_parent: Option<&DevRef>, dev: &DevRef, sc: &PckbcSoftc, _ia: &IsaArgs) {
        printf(format_args!("\n"));

        let Some(t) = Pckbc::claim(IO_KBD, KBCMDP) else {
            kpanic(format_args!("pckbc_attach: couldn't map"));
        };
        t.name(dev);
        for irq in IRQS {
            let ih = t.handle().and_then(|t_arg| {
                let h = IntrHandler::Shared(pckbcintr, t_arg);
                isa_intr_establish(irq, Ist::Edge, IPL_TTY, h, t.xname())
            });
            if ih.is_none() {
                printf(format_args!(
                    "{}: unable to establish interrupt for irq {irq}\n",
                    dev.xname()
                ));
                // XXX fail attach?
            }
        }

        // Finish off the attach.
        t.attach(dev, sc, dev.flags());
    }
    /// `pckbc_isa_activate`: the controller stops after its children do and is reset before they go
    /// on.
    fn activate(dev: &DevRef, sc: &PckbcSoftc, act: i32) -> Option<Result<(), Errno>> {
        let t = sc.id();
        if act == DVACT_RESUME
            && let Some(t) = t
        {
            t.reset();
        }
        let rv = config_activate_children(dev, act);
        if act == DVACT_SUSPEND
            && let Some(t) = t
        {
            t.stop();
        }
        Some(rv)
    }
}
/* </CODE> */
