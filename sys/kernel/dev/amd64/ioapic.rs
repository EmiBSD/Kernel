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
 * Copyright (c) 2000 The NetBSD Foundation, Inc.
 * All rights reserved.
 *
 * This code is derived from software contributed to The NetBSD Foundation
 * by RedBack Networks Inc.
 *
 * Author: Bill Sommerfeld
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

/*
 * Copyright (c) 1999 Stefan Grefen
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
 *      This product includes software developed by the NetBSD
 *      Foundation, Inc. and its contributors.
 * 4. Neither the name of The NetBSD Foundation nor the names of its
 *    contributors may be used to endorse or promote products derived
 *    from this software without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY AUTHOR AND CONTRIBUTORS ``AS IS'' AND ANY
 * EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL THE AUTHOR AND CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 */

/*-
 * Copyright (c) 2000 The NetBSD Foundation, Inc.
 * All rights reserved.
 *
 * This code is derived from software contributed to The NetBSD Foundation
 * by RedBack Networks Inc.
 *
 * Author: Bill Sommerfeld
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
//! ioapic(4), the I/O APIC: the interrupt lines of the machine, each with an entry that says which
//! processor has it and by which vector.
//!
//! Upstream: sys/arch/amd64/amd64/ioapic.c @ 3ce1f3f79392
//! Upstream: sys/arch/amd64/include/i82093reg.h @ 3ce1f3f79392
//! Upstream: sys/arch/amd64/include/i82093var.h @ 3ce1f3f79392
//! Upstream: sys/arch/amd64/include/apicvar.h @ 3ce1f3f79392
//! LZ: sys/arch/amd64/amd64/ioapic.rs@e8249449d905
//! LZ: sys/arch/amd64/include/i82093reg.rs@e8249449d905
//! LZ: sys/arch/amd64/include/i82093var.rs@e8249449d905
//! LZ: sys/arch/amd64/include/apicvar.rs@e8249449d905
//!
//! acpimadt(4) lists them ([`ApicArgs`]) and says how the ISA's interrupts are wired to their pins
//! ([`wire_isa`]); other interrupts are wired when somebody establishes them ([`Ioapic::wire`]).
//! Until [`ioapic_enable`] nothing is written in an entry, only noted: the firmware's stay.
//!
//! ## Deviations
//! - One that cannot be mapped, or whose address is the kernel's memory, prints `, map failed` and is
//!   nobody's: it is not on the list (OPENBSD_BUGS 1577).
//! - A pin that an override gave a wire keeps it when an interrupt of the ISA that no override moved
//!   has that pin's number ([`wire_isa_rest`]; OPENBSD_BUGS 1611).
//! - A pin that nobody has is never unmasked ([`Chip::unmask`]), whatever a CPU was still doing with
//!   it.
//! - `mpbios(4)`'s ways (`IOAPIC_PICMODE`, the delivery modes that are not of a source, an interrupt
//!   of all ioapics) come with it: it is not of N10. `mp_verbose`'s lines, and `option DDB`'s
//!   `ioapic_dump`, which nothing calls, are not here.
//! - `ioapic_activate` puts the number back after a suspend, which is not ported.
//!
//! ## Redesign
//! - `struct ioapic_softc` is [`Ioapic`]: what does not change, and under one lock the two registers
//!   by which all the others are reached, with the pins ([`Chip`]). `ioapics`, a list, is a table
//!   that an interrupt reads with no lock.
//! - `struct mp_intr_map`, one of each kind of record that says what a pin is wired to, is a
//!   [`Wire`], which the pin has, and the ISA's table [`ISA`]. What the C keeps as bits of the
//!   redirection entry in it is computed once, by [`redirection`], which the host runs.
//! - `ip_type`, `ip_vector` and `ip_cpu` are one `Option` of [`Target`].

use core::ops::Range;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};

use hal::cpu::intr::{IPL_HIGH, IPL_NONE};
use hal::cpu::intr_disable;
use hal::dev::mmio::{DevCache, Mmio, Reg, RegBlock};
use hal::mem::malloc::{M_WAITOK, MArray, MBox};
use hal::sync::mutex::Mutexed;
use hal::sync::once::OnceStatic;
use sysdefs::base::malloc::M_DEVBUF;
use sysdefs::base::types::Paddr;

use crate::assert::kpanic;
use crate::base::prf::{Str, printf};
use crate::dev::amd64::i8259::ICU_LEN;
use crate::dev::amd64::intr::{Ist, Target};
use crate::vm::km;

/// The registers: `IOAPIC_REG` chooses which of the others `IOAPIC_DATA` is.
struct Window;

impl RegBlock for Window {
    const SIZE: usize = 0x1000;
}

/// `IOAPIC_REG`.
const REG: Reg<Window, u32> = Reg::new(0x00);
/// `IOAPIC_DATA`.
const DATA: Reg<Window, u32> = Reg::new(0x10);

/// `IOAPIC_ID`, whose number is from bit 24 on.
const ID: u32 = 0x00;
/// `IOAPIC_ID_SHIFT`.
const ID_SHIFT: u32 = 24;
/// `IOAPIC_ID_MASK`.
const ID_MASK: u32 = 0x0f00_0000;
/// `IOAPIC_VER`: the version, and the number of the last pin.
const VER: u32 = 0x01;

/// `IOAPIC_REDLO(pin)`.
const fn redlo(pin: u32) -> u32 {
    0x10 + 2 * pin
}
/// `IOAPIC_REDHI(pin)`.
const fn redhi(pin: u32) -> u32 {
    0x11 + 2 * pin
}

/// `IOAPIC_REDHI_DEST_SHIFT`.
const REDHI_DEST_SHIFT: u32 = 24;
/// `IOAPIC_REDLO_MASK`.
const REDLO_MASK: u32 = 0x1_0000;
/// `IOAPIC_REDLO_LEVEL`.
const REDLO_LEVEL: u32 = 0x8000;
/// `IOAPIC_REDLO_RIRR`.
const REDLO_RIRR: u32 = 0x4000;
/// `IOAPIC_REDLO_ACTLO`.
const REDLO_ACTLO: u32 = 0x2000;
/// `IOAPIC_REDLO_DEL_NMI`, at its place.
const REDLO_DEL_NMI: u32 = 4 << 8;

/// `MPS_INTPO_*`: which voltage of a line is an interrupt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Polarity {
    /// `MPS_INTPO_DEF`: as its bus has it: high for an edge, low for a level.
    Default,
    /// `MPS_INTPO_ACTHI`.
    High,
    /// `MPS_INTPO_ACTLO`.
    Low,
}

/// `struct mp_intr_map`'s flags: how the firmware says that a line signals.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Wire {
    /// `MPS_INTPO_MASK`'s.
    pub polarity: Polarity,
    /// `MPS_INTTR_LEVEL`.
    pub level: bool,
}

impl Wire {
    /// A line of a bus as it always is: the ISA's.
    pub const DEFAULT: Self = Self {
        polarity: Polarity::Default,
        level: false,
    };

    /// `acpimadt_cfg_intr(flags, &redir)`: what the `flags` of a table say, `None` for the values that
    /// are kept.
    pub fn from_mps(flags: u16) -> Option<Self> {
        let polarity = match flags & 3 {
            0 => Polarity::Default,
            1 => Polarity::High,
            3 => Polarity::Low,
            _ => return None,
        };
        let level = match flags >> 2 & 3 {
            0 | 1 => false,
            3 => true,
            _ => return None,
        };
        Some(Self { polarity, level })
    }

    /// The entry of a local APIC's own pin that an NMI comes by: this one, delivered so.
    pub fn nmi(self) -> u32 {
        let low = if self.polarity == Polarity::Low {
            REDLO_ACTLO
        } else {
            0
        };
        REDLO_DEL_NMI | low | if self.level { REDLO_LEVEL } else { 0 }
    }
}

/// `apic_set_redir`'s entry, its high half and its low: a pin wired as `wire` that signals `to`.
/// Masked for nobody, and where no table says how the pin is wired.
fn redirection(wire: Option<Wire>, to: Option<&Target>) -> (u32, u32) {
    let Some(to) = to.filter(|to| to.ist != Ist::None) else {
        return (0, REDLO_MASK);
    };
    let level = to.ist == Ist::Level;
    let low = match wire.map(|w| w.polarity) {
        Some(Polarity::Default) => level,
        Some(Polarity::Low) => true,
        Some(Polarity::High) | None => false,
    };
    // Fixed delivery, to one processor by its number.
    let bits = [
        (wire.is_none(), REDLO_MASK),
        (level, REDLO_LEVEL),
        (low, REDLO_ACTLO),
    ];
    let lo = bits.iter().fold(
        u32::from(to.vector),
        |lo, &(on, bit)| {
            if on { lo | bit } else { lo }
        },
    );
    (to.apicid << REDHI_DEST_SHIFT, lo)
}

/// `struct ioapic_pin`.
#[derive(Clone, Copy, Debug)]
struct Pin {
    /// `ip_map`: how it is wired.
    wire: Option<Wire>,
    /// `ip_type`, `ip_vector`, `ip_cpu`: whom it signals.
    to: Option<Target>,
}

impl Pin {
    /// Wired as the ISA's lines are, unless an override said how.
    fn wire_isa(&mut self) {
        self.wire.get_or_insert(Wire::DEFAULT);
    }
}

/// What the lock of an ioapic guards.
struct Chip {
    regs: Mmio<Window>,
    /// `sc_pins`.
    pins: MArray<Pin>,
}

impl Chip {
    /// `ioapic_read_ul(sc, regid)`.
    fn read(regs: &Mmio<Window>, reg: u32) -> u32 {
        regs.write(REG, reg);
        regs.read(DATA)
    }

    /// `ioapic_write_ul(sc, regid, val)`.
    fn write(regs: &Mmio<Window>, reg: u32, val: u32) {
        regs.write(REG, reg);
        regs.write(DATA, val);
    }

    /// `apic_set_redir(sc, pin, idt_vec, ci)`: masked while its two halves do not agree.
    fn set_redir(&self, pin: u32) {
        let p = &self.pins[pin as usize];
        let (hi, lo) = redirection(p.wire, p.to.as_ref());
        Self::write(&self.regs, redlo(pin), REDLO_MASK);
        Self::write(&self.regs, redhi(pin), hi);
        Self::write(&self.regs, redlo(pin), lo);
    }

    /// `ioapic_hwmask(pic, pin)`.
    fn mask(&self, pin: u32) {
        let lo = Self::read(&self.regs, redlo(pin));
        Self::write(&self.regs, redlo(pin), (lo | REDLO_MASK) & !REDLO_RIRR);
    }

    /// `ioapic_hwunmask(pic, pin)`, of a pin that somebody has.
    fn unmask(&self, pin: u32) {
        if self.pins[pin as usize].to.is_some() {
            let lo = Self::read(&self.regs, redlo(pin));
            Self::write(&self.regs, redlo(pin), lo & !(REDLO_MASK | REDLO_RIRR));
        }
    }
}

/// `struct ioapic_softc`: one of them, for ever.
pub struct Ioapic {
    /// Its place in [`IOAPICS`].
    unit: u8,
    /// `sc_apicid`.
    apicid: u8,
    /// `sc_apic_vecbase` and `sc_apic_sz`: the interrupts of the machine that are its pins.
    vectors: Range<u32>,
    /// `pic_name`: `dv_xname`.
    name: [u8; 16],
    /// The registers and the pins. At no level of its own ([`Ioapic::with`]).
    chip: Mutexed<Chip>,
}

/// How many there may be: their numbers are bytes, all different.
const MAXIOAPICS: usize = 256;

/// `ioapics`, in the order that they attached.
static IOAPICS: [OnceStatic<&'static Ioapic>; MAXIOAPICS] =
    [const { OnceStatic::new() }; MAXIOAPICS];
/// `nioapics`.
static NIOAPICS: AtomicUsize = AtomicUsize::new(0);
/// `ioapic_vecbase`: the first interrupt of the next one that no table gives a base to.
static IOAPIC_VECBASE: AtomicU32 = AtomicU32::new(0);
/// `ioapic_cold`: nothing is written in the entries yet.
static IOAPIC_COLD: AtomicBool = AtomicBool::new(true);

/// `mp_isa_bus->mb_intrs`: the pin of each of the ISA's interrupts, as an ioapic and a pin of it.
static ISA: Mutexed<[Option<(&'static Ioapic, u32)>; ICU_LEN as usize]> =
    Mutexed::new(IPL_HIGH, [None; ICU_LEN as usize]);

impl Ioapic {
    /// `ioapic_lock(sc)`, around `f`: with this CPU's interrupts masked, since the way in and out of
    /// one takes the lock.
    fn with<R>(&self, f: impl FnOnce(&mut Chip) -> R) -> R {
        let _masked = intr_disable();
        f(&mut self.chip.lock())
    }

    /// `f` on `pin`, once the entries are the kernel's. `panic(9)` for a pin that there is not.
    fn on_pin(&self, pin: u32, note: impl FnOnce(&mut Pin), then: impl FnOnce(&Chip)) {
        self.with(|chip| {
            let Some(p) = chip.pins.get_mut(pin as usize) else {
                kpanic(format_args!("{}: no pin {pin}", Str(&self.name)));
            };
            note(p);
            if !IOAPIC_COLD.load(Ordering::Relaxed) {
                then(chip);
            }
        });
    }

    /// Its place, which `Pic::Ioapic` names it by.
    pub fn unit(&self) -> u8 {
        self.unit
    }

    /// `sc_apicid`.
    pub fn apicid(&self) -> u8 {
        self.apicid
    }

    /// `pic_name`.
    pub fn name(&self) -> Str<'_> {
        Str(&self.name)
    }

    /// `sc_pins[pin].ip_map = map`: how `pin` is wired; what it signals from its next route on.
    pub fn wire(&self, pin: u32, wire: Wire) {
        self.on_pin(pin, |p| p.wire = Some(wire), |_| ());
    }

    /// `ioapic_hwmask(pic, pin)`.
    pub fn hwmask(&self, pin: u32) {
        self.on_pin(pin, |_| (), |chip| chip.mask(pin));
    }

    /// `ioapic_hwunmask(pic, pin)`.
    pub fn hwunmask(&self, pin: u32) {
        self.on_pin(pin, |_| (), |chip| chip.unmask(pin));
    }

    /// `ioapic_addroute(pic, ci, pin, idtvec, type)`.
    pub fn addroute(&self, pin: u32, to: &Target) {
        self.on_pin(pin, |p| p.to = Some(*to), |chip| chip.set_redir(pin));
    }

    /// `ioapic_delroute(pic, ci, pin, idtvec, type)`.
    pub fn delroute(&self, pin: u32) {
        self.on_pin(pin, |p| p.to = None, |chip| chip.mask(pin));
    }
}

/// `nioapics > 0`: the machine's interrupts come by ioapics, not by the i8259s.
pub fn present() -> bool {
    NIOAPICS.load(Ordering::Acquire) != 0
}

/// The ones that attached.
fn all() -> impl DoubleEndedIterator<Item = &'static Ioapic> {
    IOAPICS[..NIOAPICS.load(Ordering::Acquire)]
        .iter()
        .filter_map(|i| i.get().copied())
}

/// The one at `unit`, which attached.
pub fn get(unit: u8) -> &'static Ioapic {
    match IOAPICS[usize::from(unit)].get() {
        Some(i) => i,
        None => kpanic(format_args!("ioapic{unit}: not attached")),
    }
}

/// `ioapic_find(apicid)`: the one of that number.
pub fn ioapic_find(apicid: u8) -> Option<&'static Ioapic> {
    all().find(|i| i.apicid == apicid)
}

/// `ioapic_find_bybase(vec)`: the one that has the machine's interrupt `vec`, and which of its pins it
/// is.
pub fn ioapic_find_bybase(vec: u32) -> Option<(&'static Ioapic, u32)> {
    // The last that attached is the first of the C's list.
    let found = all().rev().find(|i| i.vectors.contains(&vec))?;
    Some((found, vec - found.vectors.start))
}

/// `acpimadt_attach`'s map of an override: the ISA's interrupt `irq` comes by the machine's `vec`,
/// wired as `wire`. False when no ioapic has it.
pub fn wire_isa(irq: u8, vec: u32, wire: Wire) -> bool {
    let Some((ioapic, pin)) = ioapic_find_bybase(vec) else {
        return false;
    };
    ioapic.wire(pin, wire);
    if let Some(at) = ISA.lock().get_mut(usize::from(irq)) {
        *at = Some((ioapic, pin));
    }
    true
}

/// `acpimadt_attach`'s last loop: an interrupt of the ISA that no override moved comes by the pin of
/// its number. A pin that an override gave another one keeps its wire.
pub fn wire_isa_rest() {
    for irq in 0..ICU_LEN {
        if ISA.lock()[irq as usize].is_some() {
            continue;
        }
        if let Some((ioapic, pin)) = ioapic_find_bybase(irq) {
            ioapic.on_pin(pin, Pin::wire_isa, |_| ());
            ISA.lock()[irq as usize] = Some((ioapic, pin));
        }
    }
}

/// Where the ISA's interrupt `irq` comes in; `None` when nothing says it.
pub fn isa_pin(irq: u8) -> Option<(&'static Ioapic, u32)> {
    ISA.lock().get(usize::from(irq)).copied().flatten()
}

/// `struct apic_attach_args`: an ioapic as the firmware's table has it.
#[derive(Clone, Copy, Debug)]
pub struct ApicArgs {
    /// `apic_id`.
    pub apicid: u8,
    /// `apic_address`.
    pub address: Paddr,
    /// `apic_vecbase`: the machine's interrupt that its first pin is; -1 is after the last one's.
    pub vecbase: u32,
}

/// `ioapic_set_id(sc)`: gives it the number that the table has, and says whether it took it.
fn set_id(regs: &Mmio<Window>, apicid: u8) {
    let had = Chip::read(regs, ID);
    let id = u32::from(apicid) << ID_SHIFT;
    Chip::write(regs, ID, had & !ID_MASK | id);
    if (Chip::read(regs, ID) & ID_MASK) >> ID_SHIFT == apicid.into() {
        printf(format_args!(", remapped"));
    } else {
        printf(format_args!(", can't remap"));
    }
}

/// `ioapic_attach(parent, self, aux)`: the one of `args`, which autoconf(9) calls `name`; it is
/// `is_device` that says that no memory of the kernel's is where it is.
pub fn ioapic_attach(
    name: &[u8; 16],
    args: &ApicArgs,
    is_device: impl FnOnce(Paddr, usize) -> bool,
) {
    let ApicArgs {
        apicid,
        address,
        vecbase,
    } = *args;
    printf(format_args!(": apid {apicid}"));
    if ioapic_find(apicid).is_some() {
        printf(format_args!(", duplicate apic id (ignored)\n"));
        return;
    }
    printf(format_args!(" pa 0x{:x}", address.as_usize()));

    let regs = is_device(address, Window::SIZE)
        .then(|| km::map_device::<Window>(address, Window::SIZE, DevCache::Device));
    let Some(Ok(regs)) = regs else {
        printf(format_args!(", map failed\n"));
        return;
    };

    let ver = Chip::read(&regs, VER);
    let (version, npins) = (ver & 0xff, (ver >> 16 & 0xff) + 1);
    let base = if vecbase == u32::MAX {
        IOAPIC_VECBASE.fetch_add(npins, Ordering::Relaxed)
    } else {
        vecbase
    };
    printf(format_args!(", version {version:x}, {npins} pins"));

    // In case the APIC is not initialized to the correct ID do it now.
    if (Chip::read(&regs, ID) & ID_MASK) >> ID_SHIFT != apicid.into() {
        set_id(&regs, apicid);
    }
    printf(format_args!("\n"));

    let pins = MArray::new(M_DEVBUF, M_WAITOK, npins as usize, |_| Pin {
        wire: None,
        to: None,
    });
    let unit = NIOAPICS.load(Ordering::Relaxed);
    let sc = pins.and_then(|pins| {
        let sc = Ioapic {
            unit: unit as u8,
            apicid,
            vectors: base..base.saturating_add(npins),
            name: *name,
            chip: Mutexed::new(IPL_NONE, Chip { regs, pins }),
        };
        MBox::new(M_DEVBUF, M_WAITOK, sc)
    });
    // Autoconfiguration attaches one at a time, and M_WAITOK gets its memory.
    let set = sc.map(|sc| IOAPICS[unit].set(MBox::leak(sc)).is_ok());
    if set == Some(true) {
        NIOAPICS.store(unit + 1, Ordering::Release);
    }
}

/// `ioapic_enable()`: from here on the entries are the kernel's; writes those of who has come.
pub fn ioapic_enable() {
    IOAPIC_COLD.store(false, Ordering::Relaxed);
    for sc in all().rev() {
        sc.with(|chip| {
            for pin in 0..chip.pins.len() as u32 {
                if chip.pins[pin as usize].to.is_some() {
                    chip.set_redir(pin);
                }
            }
        });
    }
}

#[cfg(target_arch = "x86_64")]
pub use attach::IOAPIC;

/// The driver, at the root that only amd64 has.
#[cfg(target_arch = "x86_64")]
mod attach {
    use super::ioapic_attach;
    use crate::dev::amd64::acpi_machdep::is_device;
    use crate::dev::amd64::mainbus::{MainbusArgs, MainbusBus};
    use crate::dev::device::{
        CD_COCOVM, DV_DULL, DevRef, Devclass, Driver, Ident, Match, Typed, UnitTable,
    };

    /// `ioapic_ca` with `ioapic_cd`'s constants.
    pub struct IoapicDriver;

    /// The driver `cfdata[]`'s `ioapic* at mainbus?` row names.
    pub static IOAPIC: Typed<IoapicDriver> = Typed::NEW;

    /// `ioapic_cd`'s `cd_devs`.
    static IOAPIC_UNITS: UnitTable = UnitTable::new();

    impl Driver for IoapicDriver {
        const NAME: &'static [u8] = b"ioapic";
        const CLASS: Devclass = DV_DULL;
        const MODE: i32 = CD_COCOVM;
        type Bus = MainbusBus;
        type Softc = ();

        fn units() -> &'static UnitTable {
            &IOAPIC_UNITS
        }
        fn softc(_id: &Ident<'_>) {}
        /// `ioapic_match`: what is offered is an ioapic.
        fn probe(_parent: Option<&DevRef>, _m: &Match, args: &MainbusArgs) -> i32 {
            i32::from(matches!(args, MainbusArgs::Ioapic(_)))
        }
        fn attach(_parent: Option<&DevRef>, dev: &DevRef, _sc: &(), args: &MainbusArgs) {
            if let MainbusArgs::Ioapic(args) = args {
                ioapic_attach(dev.xname_bytes(), args, is_device);
            }
        }
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;

    fn to(apicid: u32, vector: u8, ist: Ist) -> Target {
        Target {
            apicid,
            vector,
            ist,
        }
    }

    #[test]
    fn an_entry_says_the_line_and_the_vector() {
        let wire = |polarity| {
            Some(Wire {
                polarity,
                level: false,
            })
        };
        let (def, high, low) = (
            wire(Polarity::Default),
            wire(Polarity::High),
            wire(Polarity::Low),
        );
        for (wire, ist, lo) in [
            (def, Ist::Edge, 0x91),
            (def, Ist::Pulse, 0x91),
            (def, Ist::Level, 0xa091),
            (high, Ist::Level, 0x8091),
            (high, Ist::Edge, 0x91),
            (low, Ist::Edge, 0x2091),
            (low, Ist::Level, 0xa091),
            // No table says how it is wired.
            (None, Ist::Level, 0x1_8091),
        ] {
            let entry = redirection(wire, Some(&to(3, 0x91, ist)));
            assert_eq!(entry, (0x0300_0000, lo), "{wire:?} {ist:?}");
        }
        assert_eq!(redirection(def, None), (0, 0x1_0000));
        assert_eq!(
            redirection(low, Some(&to(3, 0x91, Ist::None))),
            (0, 0x1_0000)
        );
    }

    #[test]
    fn the_flags_of_a_table() {
        let w = |polarity, level| Some(Wire { polarity, level });
        for (flags, want) in [
            (0b0000, w(Polarity::Default, false)),
            (0b0101, w(Polarity::High, false)),
            (0b1101, w(Polarity::High, true)),
            (0b1111, w(Polarity::Low, true)),
            (0b0011, w(Polarity::Low, false)),
            (0b0010, None),
            (0b1000, None),
        ] {
            assert_eq!(Wire::from_mps(flags), want, "{flags:#b}");
        }
        assert_eq!(Wire::DEFAULT.nmi(), 0x400);
        assert_eq!(Wire::from_mps(0b1111).unwrap().nmi(), 0xa400);
    }

    #[test]
    fn an_override_keeps_its_wire() {
        // QEMU's: line 0 comes by pin 2, and line 2, which nobody moved, has that pin's number.
        let moved = Wire::from_mps(0b1111);
        for (wire, want) in [(moved, moved), (None, Some(Wire::DEFAULT))] {
            let mut pin = Pin { wire, to: None };
            pin.wire_isa();
            assert_eq!(pin.wire, want);
        }
    }

    #[test]
    fn a_pin_has_two_registers() {
        assert_eq!((redlo(0), redhi(0)), (0x10, 0x11));
        assert_eq!((redlo(23), redhi(23)), (0x3e, 0x3f));
    }
}
/* </TESTS> */
