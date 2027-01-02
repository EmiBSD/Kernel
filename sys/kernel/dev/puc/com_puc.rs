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
/* </LICENSES> */

/* <CODE> */
//! com(4) at puc(4): the serial ports of a card.
//!
//! Upstream: sys/dev/puc/com_puc.c @ 3ce1f3f79392
//! LZ: sys/dev/puc/com_puc.rs@e8249449d905
//!
//! ## Deviations
//! - None in what is printed or attached.
//!
//! ## Redesign
//! - `com_puc_ca` is the typed driver [`ComPuc`], whose softc is com(4)'s: the line is made and
//!   attached by the same calls as at isa(4), over the card's registers or the console's.

use core::marker::PhantomData;

use hal::cpu::intr::IPL_TTY;
use sysdefs::base::errno::Errno;

use crate::base::prf::printf;
use crate::dev::device::{CD_COCOVM, DV_TTY, DevRef, Devclass, Driver, Ident, Match, UnitTable};
use crate::dev::ic::com::{ComConsole, Port, Uart, com_console};
use crate::dev::ic::com_tty::{COM_UNITS, Com, ComHw, ComSoftc, comintr};
use crate::dev::pci::puc::{PucArgs, PucBus, PucRegs};
use crate::dev::pci::pucvar::PortKind;
use crate::proc::ProcGlue;

/// `com_puc_ca` with `com_cd`: com(4) at puc(4), over `G`'s processes (the tty's).
pub struct ComPuc<G>(PhantomData<fn() -> G>);

/// The port's registers, and the console when they are its.
fn port_of(pa: &PucArgs) -> Option<(Port, Option<ComConsole>)> {
    match pa.regs() {
        PucRegs::Card(regs) => Some((Port::part(regs.clone())?, None)),
        PucRegs::Console(place) => com_console(place).map(|(c, port)| (port, Some(c))),
    }
}

impl<G: ProcGlue> Driver for ComPuc<G> {
    const NAME: &'static [u8] = b"com";
    const CLASS: Devclass = DV_TTY;
    const MODE: i32 = CD_COCOVM;
    type Bus = PucBus;
    type Softc = ComSoftc<G>;

    fn units() -> &'static UnitTable {
        &COM_UNITS
    }
    fn softc(_id: &Ident<'_>) -> ComSoftc<G> {
        ComSoftc::new()
    }
    /// `com_puc_match`.
    fn probe(_parent: Option<&DevRef>, _m: &Match, pa: &PucArgs) -> i32 {
        pa.kind().is_com().into()
    }
    /// `com_puc_attach`.
    fn attach(_parent: Option<&DevRef>, dev: &DevRef, sc: &ComSoftc<G>, pa: &PucArgs) {
        // puc(4) gives the whole of a port or none.
        let Some((port, console)) = port_of(pa) else {
            printf(format_args!(": no registers\n"));
            return;
        };
        let uart = if pa.kind() == PortKind::ComXr17V35X {
            Uart::Xr17V35X
        } else {
            Uart::Unknown
        };
        let com = Com::new(
            dev.xname_bytes(),
            dev.unit(),
            ComHw {
                port,
                uart,
                freq: pa.kind().freq(),
                fifolen: 0,
                console,
            },
        );

        // Grab a PCI interrupt.
        let intrstr = pa.intr_string();
        if !pa.intr_establish(IPL_TTY, comintr::<G>, com.handle().clone(), com.xname()) {
            pa.print_no_intr();
            com.release();
            return;
        }
        printf(format_args!(" {intrstr}"));

        com.attach_subr(sc);
    }
    /// `com_puc_detach`.
    fn detach(_dev: &DevRef, sc: &ComSoftc<G>, _flags: i32) -> Result<(), Errno> {
        if let Some(com) = sc.com() {
            com.detach();
        }
        Ok(())
    }
    fn activate(_dev: &DevRef, sc: &ComSoftc<G>, act: i32) -> Option<Result<(), Errno>> {
        Some(sc.activate(act))
    }
}
/* </CODE> */
