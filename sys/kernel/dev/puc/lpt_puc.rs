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
 * Copyright (c) 1998 Christopher G. Demetriou.  All rights reserved.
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
 * Machine-independent parallel port ('lpt') driver attachment to "PCI 
 * Universal Communications" controller driver.
 *
 * Author: Christopher G. Demetriou, May 17, 1998.
 */
/* </LICENSES> */

/* <CODE> */
//! lpt(4) at puc(4): the parallel ports of a card.
//!
//! Upstream: sys/dev/puc/lpt_puc.c @ 3ce1f3f79392
//!
//! LandingZone never ported it: written here from the C.
//!
//! Its declaration in `mod.rs` is `#[rustfmt::skip]`: a notice of the C ends a line with a
//! space that rustfmt would strip, and a notice is kept as the C has it.
//!
//! ## Deviations
//! - A port whose card goes ends with it: its opens, its tick and its registers (OPENBSD_BUGS 2151).
//!
//! ## Redesign
//! - `lpt_puc_ca` is the typed driver [`LptPuc`], whose softc is lpt(4)'s: a port that could not have
//!   its interrupt is no port at all, and its opens answer `ENXIO`.

use core::marker::PhantomData;

use hal::cpu::intr::IPL_TTY;
use hal::mem::malloc::MArc;
use sysdefs::base::errno::Errno;

use crate::base::prf::printf;
use crate::dev::device::{DV_TTY, DevRef, Devclass, Driver, Ident, Match, UnitTable};
use crate::dev::ic::lpt::{LPT_UNITS, Lpt, LptSoftc, lptintr};
use crate::dev::pci::puc::{PucArgs, PucBus, PucRegs};
use crate::proc::ProcGlue;

/// `lpt_puc_ca` with `lpt_cd`: lpt(4) at puc(4), over `G`'s processes (who has it open).
pub struct LptPuc<G>(PhantomData<fn() -> G>);

impl<G: ProcGlue> Driver for LptPuc<G> {
    const NAME: &'static [u8] = b"lpt";
    const CLASS: Devclass = DV_TTY;
    type Bus = PucBus;
    type Softc = LptSoftc;

    fn units() -> &'static UnitTable {
        &LPT_UNITS
    }
    fn softc(_id: &Ident<'_>) -> LptSoftc {
        LptSoftc::new()
    }
    /// `lpt_puc_probe`: the row's locators matched, so only the port's type is left.
    fn probe(_parent: Option<&DevRef>, _m: &Match, aa: &PucArgs) -> i32 {
        aa.kind().is_lpt().into()
    }
    /// `lpt_puc_attach`.
    fn attach(_parent: Option<&DevRef>, dev: &DevRef, sc: &LptSoftc, aa: &PucArgs) {
        // The console is a serial port: puc(4) gives its registers to no other.
        let PucRegs::Card(regs) = aa.regs() else {
            printf(format_args!(": no registers\n"));
            return;
        };
        let lpt = Lpt::new(dev, regs.clone(), 0);
        let intrstr = aa.intr_string();
        if !aa.intr_establish(IPL_TTY, lptintr, MArc::erase(lpt.clone()), lpt.xname()) {
            aa.print_no_intr();
            lpt.detach::<G>(dev.unit());
            return;
        }
        printf(format_args!(" {intrstr}"));

        lpt.attach_common();
        sc.attached(lpt);
    }
    /// `lpt_puc_detach`.
    fn detach(dev: &DevRef, sc: &LptSoftc, _flags: i32) -> Result<(), Errno> {
        if let Some(lpt) = sc.port() {
            lpt.detach::<G>(dev.unit());
        }
        Ok(())
    }
}
/* </CODE> */
