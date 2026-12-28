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
 * Copyright (c) 1997 - 1999, Jason Downs.  All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 * 3. Neither the name(s) of the author(s) nor the name OpenBSD
 *    may be used to endorse or promote products derived from this software
 *    without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR(S) ``AS IS'' AND ANY EXPRESS
 * OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
 * WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
 * DISCLAIMED.  IN NO EVENT SHALL THE AUTHOR(S) BE LIABLE FOR ANY DIRECT,
 * INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
 * (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
 * SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
 * CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 */

/*-
 * Copyright (c) 1993, 1994, 1995, 1996
 *	Charles M. Hannum.  All rights reserved.
 * Copyright (c) 1991 The Regents of the University of California.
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
 *	@(#)com.c	7.5 (Berkeley) 5/16/91
 */
/* </LICENSES> */

/* <CODE> */
//! com(4) at isa(4): a PC's serial ports where they have always been.
//!
//! Upstream: sys/dev/isa/com_isa.c @ 3ce1f3f79392
//! LZ: sys/dev/isa/com_isa.rs@e8249449d905
//!
//! ## Deviations
//! - None in what is printed or attached.
//!
//! ## Redesign
//! - `com_isa_ca` is the typed driver [`ComIsa`], whose softc is com(4)'s; the resources that the
//!   probe repairs are claimed as a value ([`IsaArgs::claim`]).

use core::marker::PhantomData;

use hal::cpu::intr::IPL_TTY;
use sysdefs::base::errno::Errno;

use crate::assert::kpanic;
use crate::dev::device::{CD_COCOVM, DV_TTY, DevRef, Devclass, Driver, Ident, Match, UnitTable};
use crate::dev::ic::com::{Place, Uart, com_map, com_probe};
use crate::dev::ic::com_tty::{COM_UNITS, Com, ComHw, ComSoftc, comintr};
use crate::dev::ic::comreg::{COM_FREQ, COM_NPORTS};
use crate::dev::intr::IntrHandler;
use crate::dev::isa::isa::{Isa, IsaArgs, IsaRes};
use crate::dev::machine::intr::Ist;
use crate::dev::machine::isa_machdep::isa_intr_establish;
use crate::proc::ProcGlue;

/// `com_isa_ca` with `com_cd`: com(4) at isa(4), over `G`'s processes (the tty's).
pub struct ComIsa<G>(PhantomData<fn() -> G>);

/// The ports at the address the row has, if it has one.
fn place_of(ia: &IsaArgs) -> Option<Place> {
    Some(Place::at(u64::try_from(ia.res().iobase?).ok()?))
}

impl<G: ProcGlue> Driver for ComIsa<G> {
    const NAME: &'static [u8] = b"com";
    const CLASS: Devclass = DV_TTY;
    const MODE: i32 = CD_COCOVM;
    type Bus = Isa;
    type Softc = ComSoftc<G>;

    fn units() -> &'static UnitTable {
        &COM_UNITS
    }
    fn softc(_id: &Ident<'_>) -> ComSoftc<G> {
        ComSoftc::new()
    }
    /// `com_isa_probe`.
    fn probe(_parent: Option<&DevRef>, _m: &Match, ia: &IsaArgs) -> i32 {
        if !place_of(ia).is_some_and(|p| com_probe(&p)) {
            return 0;
        }
        ia.claim(IsaRes {
            iosize: Some(COM_NPORTS as i32),
            msize: 0,
            ..*ia.res()
        });
        1
    }
    /// `com_isa_attach`.
    fn attach(_parent: Option<&DevRef>, dev: &DevRef, sc: &ComSoftc<G>, ia: &IsaArgs) {
        let Some((port, console)) = place_of(ia).and_then(|p| com_map(&p).ok()) else {
            kpanic(format_args!("com_isa_attach: mapping failed"));
        };
        let com = Com::new(
            dev.xname_bytes(),
            dev.unit(),
            ComHw {
                port,
                uart: Uart::Unknown,
                freq: COM_FREQ,
                fifolen: 0,
                console,
            },
        );
        com.attach_subr(sc);

        // The bus checked that the interrupt is one of the ISA's.
        if let Some(irq) = ia.res().irq.and_then(|irq| u8::try_from(irq).ok())
            && let Some(ih) = isa_intr_establish(
                irq,
                Ist::Edge,
                IPL_TTY,
                IntrHandler::Shared(comintr::<G>, com.handle().clone()),
                com.xname(),
            )
        {
            com.set_intr(ih);
        }
    }
    fn activate(_dev: &DevRef, sc: &ComSoftc<G>, act: i32) -> Option<Result<(), Errno>> {
        Some(sc.activate(act))
    }
}
/* </CODE> */
