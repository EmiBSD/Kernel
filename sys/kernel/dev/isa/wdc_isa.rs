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
 * by Charles M. Hannum and by Onno van der Linden.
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
/* </LICENSES> */

/* <CODE> */
//! wdc(4) at isa(4): an IDE controller at the ports that the PC/AT gave it, 0x1f0 and 0x170, with
//! their interrupts, 14 and 15, which LandingZone never ported, written here from the C (an
//! `[[extra]]` with `upstream`, `lineage.md`).
//!
//! Upstream: sys/dev/isa/wdc_isa.c @ 3ce1f3f79392
//!
//! GENERIC has both rows disabled, since pciide(4) finds the same controller through PCI: they are
//! for a machine without it, by `enable wdc0` at `boot -c`.
//!
//! ## Deviations
//! - A channel's DMA is isadma(4)'s, which is not here (N10.6.12): a row with a `drq` is told that it
//!   is not used, as by the C without `isadma`, and everything goes by programmed I/O.
//! - A controller whose ports cannot be had says so and is left there, with no drives
//!   (OPENBSD_BUGS 2214).
//! - `WDC_OPTION_PROBE_VERBOSE` in a row's `flags` is not looked at: it only chose what `option
//!   WDCDEBUG` printed while it probed.
//!
//! ## Redesign
//! - `wdc_isa_ca` with `wdc_cd` is the typed driver [`WdcIsa`]. The probe makes a channel of its own
//!   ([`Channel::new`]), asks it ([`Channel::probe`]) and gives its ports back; the attachment makes
//!   the one that stays, which its queue owns.

use alloc::boxed::Box;
use hal::cpu::intr::IPL_BIO;
use hal::dev::regs::BusRegs;
use hal::sync::once::OnceStatic;

use crate::base::prf::printf;
use crate::dev::device::{DV_DULL, DevRef, Devclass, Driver, Ident, Match, UnitTable};
use crate::dev::ic::wdc::{Channel, ChannelRef, WdcQueue, wdc_intrname, wdcattach, wdcintr};
use crate::dev::ic::wdcvar::{
    NoHooks, WDC_CAPABILITY_DATA16, WDC_CAPABILITY_DATA32, WDC_CAPABILITY_PREATA, WDC_NREG,
    WdcCaps, WdcPorts,
};
use crate::dev::intr::IntrHandler;
use crate::dev::isa::isa::{Isa, IsaArgs, IsaRes};
use crate::dev::machine::intr::{IntrHandle, Ist};
use crate::dev::machine::isa_machdep::isa_intr_establish;
use crate::dev::pio;

/// `WDC_ISA_AUXREG_OFFSET`: where the control register is, from the first port.
const WDC_ISA_AUXREG_OFFSET: u64 = 0x206;
/// `WDC_ISA_AUXREG_NPORTS`: how many ports it has.
const WDC_ISA_AUXREG_NPORTS: usize = 1; // XXX "fdc" owns ports 0x3f7/0x377
/// `WDC_OPTIONS_32`, of a row's `flags`: try to use 32bit data I/O.
const WDC_OPTIONS_32: i32 = 0x01;

/// `wdc_isa_ca` with `wdc_cd`: wdc(4) at isa(4).
pub struct WdcIsa;

/// `struct wdc_isa_softc`. Its channel is its queue's, which the interrupt and the drives hold.
#[derive(Default)]
pub struct WdcIsaSoftc {
    /// `sc_ih`: its interrupt.
    ih: OnceStatic<IntrHandle>,
}

/// `wdc_cd`'s `cd_devs`.
static WDC_UNITS: UnitTable = UnitTable::new();

/// Where the controller of a row is: its first port.
fn base_of(ia: &IsaArgs) -> Option<u64> {
    u64::try_from(ia.res().iobase?).ok()
}

/// The ports of the controller at `base`, the caller's until it gives them back.
fn map(base: u64) -> Option<WdcPorts> {
    let cmd = pio::map(base, WDC_NREG).ok()?;
    let Ok(ctl) = pio::map(base + WDC_ISA_AUXREG_OFFSET, WDC_ISA_AUXREG_NPORTS) else {
        pio::unmap(cmd);
        return None;
    };
    Some(WdcPorts {
        cmd: BusRegs::Port(cmd),
        ctl: BusRegs::Port(ctl),
    })
}

/// The ports that [`map`] gave, given back.
fn unmap(regs: WdcPorts) {
    if let BusRegs::Port(ctl) = regs.ctl {
        pio::unmap(ctl);
    }
    if let BusRegs::Port(cmd) = regs.cmd {
        pio::unmap(cmd);
    }
}

/// The ports of the controller at `base` for a moment, while the caller holds them.
fn lend(base: u64) -> Option<WdcPorts> {
    Some(WdcPorts {
        cmd: BusRegs::Port(pio::lend(base, WDC_NREG).ok()?),
        ctl: BusRegs::Port(pio::lend(base + WDC_ISA_AUXREG_OFFSET, WDC_ISA_AUXREG_NPORTS).ok()?),
    })
}

/// The controller's channel, over `regs`.
fn channel(name: &[u8; 16], regs: WdcPorts, cap: u32) -> Option<Box<Channel>> {
    let caps = WdcCaps {
        cap,
        ..WdcCaps::default()
    };
    Channel::new(name, 0, Box::new(regs), Box::new(NoHooks), caps)
}

impl Driver for WdcIsa {
    const NAME: &'static [u8] = b"wdc";
    const CLASS: Devclass = DV_DULL;
    type Bus = Isa;
    type Softc = WdcIsaSoftc;

    fn units() -> &'static UnitTable {
        &WDC_UNITS
    }
    fn softc(_id: &Ident<'_>) -> WdcIsaSoftc {
        WdcIsaSoftc::default()
    }
    /// `wdc_isa_probe`.
    fn probe(_parent: Option<&DevRef>, _m: &Match, ia: &IsaArgs) -> i32 {
        let Some(base) = base_of(ia) else {
            return 0;
        };
        let Some(held) = map(base) else {
            return 0;
        };
        // The channel that asks has the same ports lent, and goes before they are given back.
        let found = lend(base)
            .and_then(|regs| channel(&[0; 16], regs, 0))
            .map_or(0, |mut ch| ch.probe());
        if found != 0 {
            ia.claim(IsaRes {
                iosize: Some(WDC_NREG as i32),
                msize: 0,
                ..*ia.res()
            });
        }
        unmap(held);
        found.into()
    }
    /// `wdc_isa_attach`.
    fn attach(_parent: Option<&DevRef>, dev: &DevRef, sc: &WdcIsaSoftc, ia: &IsaArgs) {
        printf(format_args!("\n"));

        let Some(regs) = base_of(ia).and_then(map) else {
            printf(format_args!("{}: couldn't map registers\n", dev.xname()));
            return;
        };
        if ia.res().drq[0].is_some() {
            printf(format_args!(
                "{}: ignoring drq, isa dma not supported\n",
                dev.xname()
            ));
        }
        let mut cap = WDC_CAPABILITY_DATA16 | WDC_CAPABILITY_PREATA;
        if dev.row().flags() & WDC_OPTIONS_32 != 0 {
            cap |= WDC_CAPABILITY_DATA32;
        }
        let Some((queue, c)) = WdcQueue::new().zip(channel(dev.xname_bytes(), regs, cap)) else {
            printf(format_args!(
                "{}: cannot allocate channel queue\n",
                dev.xname()
            ));
            return;
        };
        let ch = ChannelRef::new(&queue, 0);

        // The bus checked that the interrupt is one of the ISA's. One that comes before the channel
        // is in its place finds nothing to do.
        if let Some(irq) = ia.res().irq.and_then(|irq| u8::try_from(irq).ok())
            && let Some(arg) = ch.intr_arg()
            && let Some(ih) = isa_intr_establish(
                irq,
                Ist::Edge,
                IPL_BIO,
                IntrHandler::Shared(wdcintr, arg),
                wdc_intrname(dev),
            )
        {
            let _ = sc.ih.set(ih);
        }

        wdcattach(dev, &ch, c);
        ch.print_current_modes();
    }
}
/* </CODE> */
