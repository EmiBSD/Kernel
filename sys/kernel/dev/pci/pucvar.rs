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
 * Copyright (c) 1998, 1999 Christopher G. Demetriou.  All rights reserved.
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
//! What the cards with serial and parallel ports are to puc(4) (`puc`): which a description names,
//! and where its ports are. The table of them is `pucdata`.
//!
//! Upstream: sys/dev/pci/pucvar.h @ 3ce1f3f79392
//! LZ: sys/dev/pci/pucvar.rs@e8249449d905
//!
//! ## Deviations
//! - None.
//!
//! ## Redesign
//! - A port's type is [`PortKind`], and `puc_port_types[]`, the clock of each, its method: there is no
//!   type without a clock, and none that is neither serial nor parallel. A description has the ports
//!   there are, where the C's has sixteen of which some are of type 0.
//! - `struct puc_attach_args` and `struct puc_softc` are puc(4)'s own ([`crate::dev::pci::puc`]): what
//!   a port's driver is given is a value, with its registers and the card's interrupt in it.

use crate::dev::ic::comreg::{COM_FREQ, COM_NPORTS};
use crate::dev::ic::lptreg::lpt_control;
use crate::dev::pci::pcireg::PCI_MAPREG_START;

/// `PUC_MAX_PORTS`.
pub const PUC_MAX_PORTS: usize = 16;
/// `PUC_NBARS`.
pub const PUC_NBARS: usize = 6;

/// `PUC_PORT_*`: what a port is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PortKind {
    /// `PUC_PORT_LPT`.
    Lpt,
    /// `PUC_PORT_COM`: a UART with the usual clock.
    Com,
    /// `PUC_PORT_COM_MUL4`: one 4 times as fast.
    ComMul4,
    /// `PUC_PORT_COM_MUL8`.
    ComMul8,
    /// `PUC_PORT_COM_MUL10`.
    ComMul10,
    /// `PUC_PORT_COM_MUL128`.
    ComMul128,
    /// `PUC_PORT_COM_XR17V35X`: one of an Exar XR17V35x's.
    ComXr17V35X,
}

impl PortKind {
    /// `PUC_IS_LPT(type)`.
    pub const fn is_lpt(self) -> bool {
        matches!(self, Self::Lpt)
    }

    /// `PUC_IS_COM(type)`.
    pub const fn is_com(self) -> bool {
        !self.is_lpt()
    }

    /// `puc_port_type_name(type)`: its driver.
    pub const fn name(self) -> &'static str {
        if self.is_lpt() { "lpt" } else { "com" }
    }

    /// `puc_port_types[].freq`: the clock of its UART, in hertz; 0 without one.
    pub const fn freq(self) -> i32 {
        match self {
            Self::Lpt => 0,
            Self::Com => COM_FREQ,
            Self::ComMul4 => COM_FREQ * 4,
            Self::ComMul8 => COM_FREQ * 8,
            Self::ComMul10 => COM_FREQ * 10,
            Self::ComMul128 => COM_FREQ * 128,
            Self::ComXr17V35X => 125_000_000,
        }
    }

    /// How many registers its driver uses whatever the chip is.
    pub const fn nports(self) -> usize {
        if self.is_lpt() {
            lpt_control + 1
        } else {
            COM_NPORTS
        }
    }
}

/// A port of a card.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PucPort {
    /// `type`.
    pub kind: PortKind,
    /// `bar`: the base address register that says where it is, by its place in the configuration
    /// space.
    pub bar: u8,
    /// `offset`: how far from there.
    pub offset: u16,
}

impl PucPort {
    /// `PUC_PORT_BAR_INDEX(bar)`.
    pub const fn bar_index(&self) -> usize {
        (self.bar as usize - PCI_MAPREG_START as usize) / 4
    }
}

/// `struct puc_device_description`: a kind of card. A function is one when its vendor, its product,
/// its subsystem's vendor and its subsystem's product are `rval` where `rmask` has a bit.
#[derive(Debug)]
pub struct PucDeviceDescription {
    /// `rval`.
    pub rval: [u16; 4],
    /// `rmask`.
    pub rmask: [u16; 4],
    /// `ports`, [`PUC_MAX_PORTS`] of them at most.
    pub ports: &'static [PucPort],
}

impl PucDeviceDescription {
    /// Whether a function with these four identities is one of these cards.
    pub fn is(&self, id: [u16; 4]) -> bool {
        id.iter()
            .zip(&self.rmask)
            .zip(&self.rval)
            .all(|((id, mask), val)| id & mask == *val)
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_kind_has_its_driver_and_its_clock() {
        use PortKind::*;
        for (kind, name, freq, nports) in [
            (Lpt, "lpt", 0, 3),
            (Com, "com", 1_843_200, 8),
            (ComMul4, "com", 7_372_800, 8),
            (ComMul8, "com", 14_745_600, 8),
            (ComMul10, "com", 18_432_000, 8),
            (ComMul128, "com", 235_929_600, 8),
            (ComXr17V35X, "com", 125_000_000, 8),
        ] {
            assert_eq!(
                (kind.name(), kind.freq(), kind.nports()),
                (name, freq, nports)
            );
            assert_eq!(
                (kind.is_lpt(), kind.is_com()),
                (name == "lpt", name == "com")
            );
        }
    }

    #[test]
    fn a_card_is_one_where_its_mask_has_a_bit() {
        let d = PucDeviceDescription {
            rval: [0x1b36, 0x0002, 0, 0x0010],
            rmask: [0xffff, 0xffff, 0, 0x00f0],
            ports: &[],
        };
        assert!(d.is([0x1b36, 2, 0, 0x10]));
        // What the mask leaves out may be anything.
        assert!(d.is([0x1b36, 2, 0xffff, 0xff1f]));
        for other in [
            [0x1b37, 2, 0, 0x10],
            [0x1b36, 3, 0, 0x10],
            [0x1b36, 2, 0, 0x20],
            [0x1b36, 2, 0, 0],
        ] {
            assert!(!d.is(other), "{other:x?}");
        }
    }

    #[test]
    fn a_register_is_a_bar_by_its_place() {
        for (bar, index) in [(0x10, 0), (0x14, 1), (0x18, 2), (0x24, 5)] {
            let port = PucPort {
                kind: PortKind::Com,
                bar,
                offset: 0,
            };
            assert_eq!(port.bar_index(), index);
        }
    }
}
/* </TESTS> */
