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
 * Copyright 2002 (c) Wasabi Systems, Inc.
 * All rights reserved.
 *
 * Written by Frank van der Linden for Wasabi Systems, Inc.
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
 *      This product includes software developed for the NetBSD Project by
 *      Wasabi Systems, Inc.
 * 4. The name of Wasabi Systems, Inc. may not be used to endorse
 *    or promote products derived from this software without specific prior
 *    written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY WASABI SYSTEMS, INC. ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED
 * TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR
 * PURPOSE ARE DISCLAIMED.  IN NO EVENT SHALL WASABI SYSTEMS, INC
 * BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
 * CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 * SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 * INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 * CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 * ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 */
/*
 * Copyright (c) 2003 Wasabi Systems, Inc.
 * All rights reserved.
 *
 * Written by Frank van der Linden for Wasabi Systems, Inc.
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
 *      This product includes software developed for the NetBSD Project by
 *      Wasabi Systems, Inc.
 * 4. The name of Wasabi Systems, Inc. may not be used to endorse
 *    or promote products derived from this software without specific prior
 *    written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY WASABI SYSTEMS, INC. ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED
 * TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR
 * PURPOSE ARE DISCLAIMED.  IN NO EVENT SHALL WASABI SYSTEMS, INC
 * BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
 * CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 * SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 * INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 * CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 * ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 */

/*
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
 * Copyright (c) 1998, 2001 The NetBSD Foundation, Inc.
 * All rights reserved.
 *
 * This code is derived from software contributed to The NetBSD Foundation
 * by Charles M. Hannum, and by Jason R. Thorpe.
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
//! amd64's interrupts: `spl(9)`, the sources of each CPU, who gets which vector, and what an
//! interrupt does from its vector to the `iretq`.
//!
//! Upstream: sys/arch/amd64/amd64/intr.c @ 3ce1f3f79392
//! Upstream: sys/arch/amd64/amd64/spl.S @ 3ce1f3f79392
//! Upstream: sys/arch/amd64/include/intr.h @ 3ce1f3f79392
//! Upstream: sys/arch/amd64/include/pic.h @ 3ce1f3f79392
//! Upstream: sys/arch/amd64/include/intrdefs.h @ 3ce1f3f79392
//! LZ: sys/arch/amd64/amd64/intr.rs@e8249449d905
//! LZ: sys/arch/amd64/amd64/spl.rs@e8249449d905
//! LZ: sys/arch/amd64/include/intr.rs@e8249449d905
//! LZ: sys/arch/amd64/include/pic.rs@e8249449d905
//! LZ: sys/arch/amd64/include/intrdefs.rs@e8249449d905
//!
//! **The level.** `splraise` writes a number (`ci_ilevel`) and nothing else: no controller is told.
//! An interrupt whose level is not over that number has its bit set in `ci_ipending` and goes back.
//! Whoever lowers the level looks at the word again, and runs what may run.
//!
//! **The window.** The test of the word and the write of the lower level are one step for this CPU:
//! both are made with its interrupts masked ([`Intr::lower`], [`Intr::replay`]). An interrupt that
//! came before the mask has left its bit, which the test sees; one that comes after it waits in the
//! controller until the mask goes, and finds the lower level. Nobody else sets a bit that this CPU
//! may lose: another CPU's `softintr` is an atomic `or`, on its own word.
//!
//! **A source** is a slot of 64 on one CPU: a pin of a controller, with the handlers that share it,
//! highest level first. Its bit in `ci_ipending` is the slot's. The highest eight are the CPU's own:
//! its interprocessor interrupts, its timer, the soft interrupts.
//!
//! **An interrupt** ([`Intr::dispatch`]) comes masked, with the vector. The source's highest level
//! decides if it runs now. Its handlers run with the CPU's interrupts on, each at its own level, and
//! at the end what became runnable at the interrupted level runs too (`Xdoreti`), before the
//! `iretq`. A handler whose level the interrupted code had already masked is left for later, with
//! the source's bit.
//!
//! **The configuration** is under one lock; the dispatch takes none. What it reads of a source is
//! one word ([`Route`]), written whole, and a list whose links are atomic and whose records live for
//! ever. So an interrupt that crosses a change sees the source before it or after it.
//!
//! ## Deviations
//! - `intr_disestablish` leaves the record of the handler, as arm64's controllers do: a CPU may be
//!   running it. `intr_barrier` waits for that (OPENBSD_BUGS 1570). When other handlers stay, the
//!   source's bit is set, so that an interrupt that waited, or that was going through them, is seen
//!   by all (OPENBSD_BUGS 1612).
//! - An interrupt that waited is acknowledged once, when it comes (OPENBSD_BUGS 1571).
//! - `spllower` with this CPU's interrupts masked runs what waited and comes back with them masked
//!   (OPENBSD_BUGS 1572).
//! - A failed `intr_establish` gives back the vector it had taken and leaves every source as it was
//!   (OPENBSD_BUGS 1573, 1610).
//! - The type that a controller is told is the source's: a handler that asks for none has the
//!   others' (OPENBSD_BUGS 1574).
//! - Every vector has a gate, and an interrupt on one that is nobody's is counted ([`strays`]) and
//!   acknowledged: the firmware's spurious one too, 0xff, until `lapic_enable` gives it ours.
//! - The vectors of a TLB shootdown never come here but the ones that nobody sends, which are strays:
//!   `hal`'s entries do all of them. `xcall`, Xen's and Hyper-V's have their
//!   slots kept, and nobody in them (N10.6). `intr_enable_wakeup` and `intr_disable_wakeup` are
//!   `option SUSPEND`'s, which is not ported (`kernel::dev::amd64::acpi_machdep`).
//! - `intr_printconfig` is `INTRDEBUG`'s alone: nothing here.
//!
//! ## Redesign
//! - The C has a stub for each slot of each kind of controller, which spells out the two ways in
//!   (from the vector, from the replay), and `spl.S`'s two loops jump from one to the next. Here is
//!   one way in ([`Intr::hard`]) and one loop ([`Intr::replay`]), over the frame of whoever runs it.
//!   Where the kinds differ, [`Pic`] has the function: what comes before the handlers, after them,
//!   and when the interrupt has to wait.
//! - `struct pic`, a table of functions with a lock, is [`Pic`], a closed list: a source names its
//!   controller by a value that fits in its word.
//! - `struct intrsource` is made with its CPU, not by `malloc`: a source with no handler is a word
//!   of 0. That a slot is shared by one pin alone, which the C checks at each `intr_establish`, is
//!   how [`Intr::slot_for`] finds it.
//! - `intr_shared_edge`, `idt_allocmap` and the IDT's gates are this module's too: every vector has
//!   its entry from the start (`hal`), and [`Intr::vectors`] says whose it is.
//! - The fake handlers of the CPU's own sources are the constant [`FIXED`].

use core::sync::atomic::{AtomicBool, AtomicI32, AtomicU8, AtomicU64, AtomicUsize, Ordering};

use hal::cpu::clock::ClockFrame;
use hal::cpu::intr::{
    IPL_CLOCK, IPL_HIGH, IPL_IPI, IPL_MPSAFE, IPL_NONE, IPL_SOFTCLOCK, IPL_SOFTNET, IPL_SOFTTTY,
    IPL_TTY, IPL_WAKEUP, InIrq, IntrHardware, NIPL, recurse, softintr_bit, unmasked,
};
use hal::cpu::{
    CpuCore, LAPIC_HYPERV_VECTOR, LAPIC_IPI_OFFSET, LAPIC_IPI_VECTOR, LAPIC_SPURIOUS_VECTOR,
    LAPIC_TIMER_VECTOR, LAPIC_XEN_VECTOR, MAXCPUS, cores, cpu_number, curcpu, intr_disable,
};
use hal::ds::list::{List, ListEntry};
use hal::mem::malloc::{M_NOWAIT, M_WAITOK, MBox};
use hal::sync::klock::{kernel_lock, kernel_unlock};
use hal::sync::mutex::Mutexed;
use hal::sync::once::OnceStatic;
use sysdefs::base::malloc::M_DEVBUF;
use sysdefs::dev::softintr::{SOFTINTR_CLOCK, SOFTINTR_NET, SOFTINTR_TTY};

use crate::assert::{kassert, kpanic};
use crate::base::prf::{Str, printf};
use crate::base::reboot::COLD;
use crate::dev::amd64::i8259::{self, ICU_OFFSET};
use crate::dev::amd64::{ioapic, ipi, lapic, pci_machdep};
use crate::dev::evcount::{Evcount, evcount_attach, evcount_detach, evcount_revector};
use crate::dev::intr::{BarrierWait, IntrHandler};

/// `MAX_INTR_SOURCES`: a CPU's sources.
const MAX_INTR_SOURCES: usize = 64;
/// `NUM_LEGACY_IRQS`: the i8259s' lines, whose slots on the boot CPU are their numbers.
const NUM_LEGACY_IRQS: usize = 16;
/// `LIR_IPI`: the slot of the interprocessor interrupts.
const LIR_IPI: usize = 63;
/// `LIR_TIMER`: the local APIC's timer's.
const LIR_TIMER: usize = 62;
/// The first of the slots that are the CPU's own (`LIR_HYPERV`).
const FIRST_FIXED: usize = 56;

/// `IDT_INTR_LOW`: the first vector after theirs.
const IDT_INTR_LOW: u8 = 0x30;
/// `IDT_INTR_HIGH`: the last vector that is looked at for a source.
const IDT_INTR_HIGH: u8 = 0xef;
/// The local APIC's timer's.
const TIMER_VECTOR: u8 = LAPIC_TIMER_VECTOR as u8;
/// The other processors' interrupt.
const IPI_VECTOR: u8 = LAPIC_IPI_VECTOR as u8;
/// The first of theirs that have a handler of their own, and of the vectors kept for them.
const IPI_FAST: u8 = LAPIC_IPI_OFFSET as u8;

/// The CPU's own sources and their levels (`fake_*_intrhand`).
const FIXED: [(usize, i32); 5] = [
    (LIR_IPI, IPL_IPI),
    (LIR_TIMER, IPL_CLOCK),
    (softintr_bit(SOFTINTR_CLOCK as usize), IPL_SOFTCLOCK),
    (softintr_bit(SOFTINTR_NET as usize), IPL_SOFTNET),
    (softintr_bit(SOFTINTR_TTY as usize), IPL_SOFTTTY),
];

/// `IST_*`: how an interrupt is signalled.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Ist {
    /// `IST_NONE`: what the others that share it say.
    None = 0,
    /// `IST_PULSE`: by an edge, and shared with nobody.
    Pulse = 1,
    /// `IST_EDGE`.
    Edge = 2,
    /// `IST_LEVEL`.
    Level = 3,
}

impl Ist {
    /// The type of [`Route`]'s two bits.
    fn from_bits(bits: u64) -> Self {
        match bits & 3 {
            1 => Self::Pulse,
            2 => Self::Edge,
            3 => Self::Level,
            _ => Self::None,
        }
    }
}

/// Where a controller sends an interrupt: what a redirection entry and an MSI's message have.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Target {
    /// `ci_apicid`: the processor's local APIC.
    pub apicid: u32,
    /// The vector.
    pub vector: u8,
    /// `IST_*`, the source's.
    pub ist: Ist,
}

/// `struct pic`: who signals an interrupt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Pic {
    /// `i8259_pic`: the two i8259s. A pin is a line, 0 to 15.
    I8259,
    /// An `ioapic_softc`'s: the ioapic, by its place among them. A pin is one of its own.
    Ioapic(u8),
    /// `msi_pic`: a device by a message. Nothing here tells the device: `pci_machdep` writes the
    /// message in it once its handler is there, and stops it before that goes. A pin is a tag of the
    /// configuration space with the message's number in its low eight bits (`PCI_MSI_PIN`).
    Msi,
    /// `msix_pic`: the same, by a message of its table.
    Msix,
    /// A controller whose interrupts come by the local APIC and that notes what it is told.
    #[cfg(test)]
    Double,
}

impl Pic {
    /// `pic_name`.
    fn name(self) -> Str<'static> {
        match self {
            Self::I8259 => Str(b"i8259"),
            Self::Ioapic(unit) => ioapic::get(unit).name(),
            Self::Msi => Str(b"msi"),
            Self::Msix => Str(b"msix"),
            #[cfg(test)]
            Self::Double => Str(b"double"),
        }
    }

    /// `pic_hwmask`: `pin` signals nothing until [`Pic::hwunmask`].
    fn hwmask(self, pin: u32) {
        match self {
            Self::I8259 => i8259::hwmask(pin),
            Self::Ioapic(unit) => ioapic::get(unit).hwmask(pin),
            Self::Msi | Self::Msix => {}
            #[cfg(test)]
            Self::Double => tests::did(tests::Did::Mask),
        }
    }

    /// `pic_hwunmask`.
    fn hwunmask(self, pin: u32) {
        match self {
            Self::I8259 => i8259::hwunmask(pin),
            Self::Ioapic(unit) => ioapic::get(unit).hwunmask(pin),
            Self::Msi | Self::Msix => {}
            #[cfg(test)]
            Self::Double => tests::did(tests::Did::Unmask),
        }
    }

    /// `pic_addroute`: `pin` signals `to` from now on.
    fn addroute(self, pin: u32, to: Target) {
        match self {
            Self::I8259 => i8259::route(pin, true),
            Self::Ioapic(unit) => ioapic::get(unit).addroute(pin, to),
            Self::Msi | Self::Msix => {}
            #[cfg(test)]
            Self::Double => tests::did(tests::Did::Route),
        }
    }

    /// `pic_delroute`: `pin` has no handler left.
    fn delroute(self, pin: u32) {
        match self {
            Self::I8259 => i8259::route(pin, false),
            Self::Ioapic(unit) => ioapic::get(unit).delroute(pin),
            Self::Msi | Self::Msix => {}
            #[cfg(test)]
            Self::Double => tests::did(tests::Did::Mask),
        }
    }

    /// Whether the i8259s signal it, which are acknowledged before the handlers and masked while they
    /// run; the others' interrupts are the local APIC's to end, after them.
    fn is_legacy(self) -> bool {
        self == Self::I8259
    }
}

/// `idt_allocmap[]`: the vectors that are somebody's.
pub struct VectorMap([u64; 4]);

impl VectorMap {
    /// The exceptions', the i8259s' and the local APIC's are taken.
    const fn new() -> Self {
        let mut map = Self([0; 4]);
        let mut v = 0;
        while v < IDT_INTR_LOW as usize {
            map.0[v / 64] |= 1 << (v % 64);
            v += 1;
        }
        let mut v = IPI_FAST as usize;
        while v < 256 {
            map.0[v / 64] |= 1 << (v % 64);
            v += 1;
        }
        let own = [
            LAPIC_XEN_VECTOR as u8,
            LAPIC_HYPERV_VECTOR as u8,
            TIMER_VECTOR,
            IPI_VECTOR,
            LAPIC_SPURIOUS_VECTOR as u8,
        ];
        let mut i = 0;
        while i < own.len() {
            map.0[own[i] as usize / 64] |= 1 << (own[i] % 64);
            i += 1;
        }
        map
    }

    /// Whether `v` is free.
    fn is_free(&self, v: u8) -> bool {
        self.0[usize::from(v) / 64] & 1 << (v % 64) == 0
    }

    /// `idt_vec_alloc(low, high)`: the first free vector from `low` to `high`, taken.
    pub fn alloc(&mut self, low: u8, high: u8) -> Option<u8> {
        self.alloc_range(low, high, 1)
    }

    /// `idt_vec_alloc_range(low, high, num)`: the first of `num` free vectors, taken, `num` a power
    /// of two that divides it, as a device with as many messages wants them.
    pub fn alloc_range(&mut self, low: u8, high: u8, num: u8) -> Option<u8> {
        kassert!(num.is_power_of_two());
        let first = u16::from(low).next_multiple_of(num.into());
        let mut starts = (first..=u16::from(high)).step_by(num.into());
        let v = starts.find(|&v| {
            let range = v..v + u16::from(num);
            range.end - 1 <= u16::from(high) && range.clone().all(|v| self.is_free(v as u8))
        })? as u8;
        for v in v..=v + (num - 1) {
            self.take(v);
        }
        Some(v)
    }

    /// `v`, taken.
    fn take(&mut self, v: u8) -> u8 {
        self.0[usize::from(v) / 64] |= 1 << (v % 64);
        v
    }

    /// `idt_vec_free(vec)`.
    fn free(&mut self, v: u8) {
        self.0[usize::from(v) / 64] &= !(1 << (v % 64));
    }
}

/// What the dispatch asks of a source, in one word: who signals it, and at which level it runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Route {
    /// `is_pic`.
    pic: Pic,
    /// `is_pin`.
    pin: u32,
    /// `is_type`.
    ist: Ist,
    /// `is_maxlevel`: its handlers' highest level.
    maxlevel: i32,
    /// `is_idtvec`.
    vector: u8,
}

impl Route {
    /// The word; never 0, which is a source with no handler.
    fn pack(self) -> u64 {
        let (kind, unit): (u64, u8) = match self.pic {
            Pic::I8259 => (1, 0),
            Pic::Ioapic(unit) => (2, unit),
            Pic::Msi => (3, 0),
            Pic::Msix => (4, 0),
            #[cfg(test)]
            Pic::Double => (5, 0),
        };
        u64::from(self.pin)
            | u64::from(self.vector) << 32
            | u64::from(unit) << 40
            | u64::from(self.ist as u8) << 48
            | (self.maxlevel as u64 & 0xf) << 52
            | kind << 56
    }

    /// The other way.
    fn unpack(word: u64) -> Option<Self> {
        let pic = match word >> 56 {
            1 => Pic::I8259,
            2 => Pic::Ioapic((word >> 40) as u8),
            3 => Pic::Msi,
            4 => Pic::Msix,
            #[cfg(test)]
            5 => Pic::Double,
            _ => return None,
        };
        Some(Self {
            pic,
            pin: word as u32,
            ist: Ist::from_bits(word >> 48),
            maxlevel: (word >> 52 & 0xf) as i32,
            vector: (word >> 32) as u8,
        })
    }

    /// The interrupt waits for a lower level (`level_mask`): a line that stays asserted would come
    /// back as soon as it is acknowledged, so it is masked. An i8259's is already.
    fn hold(&self) {
        if self.is_level_apic() {
            self.pic.hwmask(self.pin);
        }
    }

    /// The handlers have run (`unmask`): what masked the pin is undone. `waited`: they ran for an
    /// interrupt that [`Route::hold`] had kept.
    fn release(&self, waited: bool) {
        if self.pic.is_legacy() || waited && self.is_level_apic() {
            self.pic.hwunmask(self.pin);
        }
    }

    /// Whether it is a line that a local APIC is told the level of (`ioapic_level_stubs`).
    fn is_level_apic(&self) -> bool {
        !self.pic.is_legacy() && self.ist == Ist::Level
    }
}

/// `struct intrhand`: an established handler. It lives for ever, and only its flags change once it is
/// on its source's list.
pub struct Intrhand {
    /// `ih_next`.
    link: ListEntry<Intrhand>,
    /// `ih_fun` and `ih_arg`.
    h: IntrHandler,
    /// `ih_level`.
    level: i32,
    /// `ih_flags`: `IPL_MPSAFE` and `IPL_WAKEUP`.
    flags: AtomicI32,
    /// `ih_pin`.
    pin: u32,
    /// `ih_slot`, set with `cpu` before the record is on its list.
    slot: AtomicUsize,
    /// `ih_cpu`, by number.
    cpu: AtomicUsize,
    /// `ih_count`.
    count: Evcount,
    /// Disestablished.
    dead: AtomicBool,
}

impl Intrhand {
    /// Its CPU and its slot there.
    fn place(&self) -> (usize, usize) {
        let [cpu, slot] = [&self.cpu, &self.slot].map(|n| n.load(Ordering::Relaxed));
        (cpu, slot)
    }
}

hal::list_adapter!(
    /// `is_handlers`.
    IhList: Intrhand, link
);

/// `struct intrsource`: a slot of a CPU.
struct Source {
    /// [`Route::pack`]; 0 is a free slot.
    route: AtomicU64,
    /// `is_handlers`: the highest level first, and among equals the last that came.
    handlers: List<IhList>,
}

impl Source {
    /// A free slot.
    const fn new() -> Self {
        Self {
            route: AtomicU64::new(0),
            handlers: List::new(),
        }
    }

    /// What it is, if it is somebody's.
    #[inline]
    fn route(&self) -> Option<Route> {
        Route::unpack(self.route.load(Ordering::Acquire))
    }

    /// The levels of its handlers, a bit each.
    fn levels(&self) -> u32 {
        self.handlers.iter().fold(0, |l, ih| l | 1 << ih.level)
    }
}

/// What a CPU has of its own (`ci_isources`, `ci_iunmask`, `ci_handled_intr_level`); its level, its
/// pending word and its depth are `hal`'s core's.
struct CpuIntr {
    /// Whose it is.
    core: OnceStatic<&'static CpuCore>,
    sources: [Source; MAX_INTR_SOURCES],
    /// `ci_iunmask[]`: the sources that each level lets run.
    iunmask: [AtomicU64; NIPL],
    /// `ci_handled_intr_level`: the level of the handler that runs.
    handled: AtomicI32,
}

impl CpuIntr {
    /// No source; nothing runs by any level until [`CpuIntr::calculatemasks`].
    const fn new() -> Self {
        Self {
            core: OnceStatic::new(),
            sources: [const { Source::new() }; MAX_INTR_SOURCES],
            iunmask: [const { AtomicU64::new(0) }; NIPL],
            handled: AtomicI32::new(IPL_NONE),
        }
    }

    /// `IUNMASK(ci, level)`.
    #[inline]
    fn unmasked(&self, level: i32) -> u64 {
        self.iunmask[level as usize & (NIPL - 1)].load(Ordering::Relaxed)
    }

    /// `intr_calculatemasks(ci)`: a level lets a source run when all its handlers are over the level;
    /// one with no handler, never.
    fn calculatemasks(&self) {
        let mut runs = [0u64; NIPL];
        let own = FIXED.iter().map(|&(slot, level)| (slot, 1 << level));
        let given = self.sources[..FIRST_FIXED].iter().map(Source::levels);
        for (slot, levels) in given.enumerate().chain(own) {
            // The lowest of its levels, or NIPL and over for no handler.
            let lowest = levels.trailing_zeros() as usize;
            if lowest < NIPL {
                for r in &mut runs[..lowest] {
                    *r |= 1 << slot;
                }
            }
        }
        for (word, r) in self.iunmask.iter().zip(runs) {
            word.store(r, Ordering::Release);
        }
    }

    /// The slot that `pin` of `pic` has, among `slots`.
    fn find(&self, slots: core::ops::Range<usize>, pic: Pic, pin: u32) -> Option<usize> {
        self.sources[slots.clone()]
            .iter()
            .position(|s| s.route().is_some_and(|r| r.pic == pic && r.pin == pin))
            .map(|i| slots.start + i)
    }

    /// `intr_allocate_slot_cpu(ci, pic, pin, &index)`: the slot of `pin`, or a free one; on the boot
    /// CPU the i8259s' are for them.
    fn slot(&self, primary: bool, pic: Pic, pin: u32) -> Option<usize> {
        let start = if primary { NUM_LEGACY_IRQS } else { 0 };
        self.find(0..FIRST_FIXED, pic, pin)
            .or_else(|| (start..FIRST_FIXED).find(|&i| self.sources[i].route().is_none()))
    }
}

/// What an `intr_establish` asks for.
pub struct Establish {
    /// `legacy_irq`: the ISA's number of the interrupt, 0 to 15, for one that has it.
    pub legacy_irq: Option<u8>,
    /// Who signals it, and by which pin.
    pub pic: Pic,
    /// The pin.
    pub pin: u32,
    /// How.
    pub ist: Ist,
    /// The handler's level, with `IPL_MPSAFE` and `IPL_WAKEUP`.
    pub level: i32,
    /// The CPU that is to have it; `None` is the boot CPU, or another when that is full.
    pub cpu: Option<usize>,
}

/// Why there is no handler.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Refused {
    /// No slot or no vector.
    Full,
    /// The others that share the pin have this type.
    Shared(Ist),
}

/// What the lock guards: who has which vector. The sources change under it too.
struct Config {
    vectors: VectorMap,
    /// The MSI that a vector was taken for ([`Establish::pin`]: the function and the message), with a
    /// handler or before it has one.
    messages: [Option<u32>; 256],
}

impl Config {
    /// `v` is nobody's.
    fn give_up(&mut self, v: u8) {
        self.messages[usize::from(v)] = None;
        self.vectors.free(v);
    }
}

/// The machine's interrupts.
struct Intr {
    config: Mutexed<Config>,
    /// The slot of each vector, and one more; 0 is nobody's. A vector is of one CPU.
    vectors: [AtomicU8; 256],
    /// `cpu_info_primary`'s.
    boot: CpuIntr,
    /// The other CPUs'.
    others: [OnceStatic<&'static CpuIntr>; MAXCPUS],
    /// `intr_shared_edge`: an interrupt by an edge has more than one handler, so that all are called
    /// whatever one answers.
    shared_edge: AtomicBool,
    /// Interrupts that no handler was there for.
    strays: AtomicU64,
}

/// The one of the running machine.
static INTR: Intr = Intr::new();

/// How an interrupt gets to its handlers.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Entry {
    /// `Xintr_*`: now, from its vector, which acknowledges it after them.
    Vector,
    /// `Xresume_*`, `Xrecurse_*`: later, from [`Intr::replay`]; it was acknowledged when it came.
    Waited,
}

/// The local APIC may give the next interrupt.
fn lapic_eoi() {
    #[cfg(test)]
    tests::did(tests::Did::Eoi);
    lapic::eoi();
}

impl Intr {
    /// No source, but each CPU's own.
    const fn new() -> Self {
        Self {
            config: Mutexed::new(
                IPL_HIGH,
                Config {
                    vectors: VectorMap::new(),
                    messages: [None; 256],
                },
            ),
            vectors: [const { AtomicU8::new(0) }; 256],
            boot: CpuIntr::new(),
            others: [const { OnceStatic::new() }; MAXCPUS],
            shared_edge: AtomicBool::new(false),
            strays: AtomicU64::new(0),
        }
    }

    /// CPU `n`'s, once [`cpu_intr_init`] made it.
    #[inline]
    fn cpu(&self, n: usize) -> Option<&CpuIntr> {
        if n == 0 {
            return Some(&self.boot);
        }
        self.others.get(n)?.get().copied()
    }

    /// The running CPU's.
    #[inline]
    fn here(&self) -> &CpuIntr {
        match self.cpu(cpu_number()) {
            Some(c) => c,
            None => kpanic(format_args!("intr: cpu{} has no sources", cpu_number())),
        }
    }

    /// `spllower(ipl)`, `splx(ipl)`, on `core`, the running CPU, whose sources `cpu` has.
    #[inline]
    fn lower(&self, cpu: &CpuIntr, core: &CpuCore, ipl: i32) {
        // From the test to the write no interrupt of this CPU comes in: the module's window.
        let _masked = intr_disable();
        if core.ipending() & cpu.unmasked(ipl) == 0 {
            core.set_cpl(ipl);
            return;
        }
        // Xspllower
        recurse(|frame, irq| self.replay(cpu, core, ipl, frame, irq));
    }

    /// The loop of `Xspllower` and `Xdoreti`: runs what waits and `ipl` lets run, the highest slot
    /// first, and leaves the level at `ipl`. Masked in, masked out; each runs with interrupts on.
    fn replay(&self, cpu: &CpuIntr, core: &CpuCore, ipl: i32, frame: &ClockFrame, irq: &InIrq) {
        loop {
            let ready = core.ipending() & cpu.unmasked(ipl);
            let Some(slot) = ready.checked_ilog2() else {
                break;
            };
            let slot = slot as usize;
            core.clear_pending(1 << slot);
            match FIXED.iter().find(|&&(s, _)| s == slot) {
                Some(&(_, level)) => Self::own(cpu, core, slot, level, frame, irq),
                // The last handler may have gone while it waited.
                None => {
                    if let Some(route) = cpu.sources[slot].route() {
                        self.hard(cpu, core, (slot, route), ipl, Entry::Waited, frame, irq);
                    }
                }
            }
        }
        core.set_cpl(ipl);
    }

    /// One of the CPU's own sources runs, at its level.
    fn own(
        cpu: &CpuIntr,
        core: &CpuCore,
        slot: usize,
        level: i32,
        frame: &ClockFrame,
        irq: &InIrq,
    ) {
        core.set_cpl(level);
        core.idepth_add(1);
        unmasked(irq, || {
            // dosoftint, lapic_clockintr
            let floor = cpu.handled.swap(level, Ordering::Relaxed);
            match slot {
                LIR_IPI => ipi::x86_ipi_handler(),
                LIR_TIMER => lapic::clockintr(frame),
                // The bit of a soft interrupt and its number are each other's by the one function.
                _ => hal::cpu::softintr::dispatch(softintr_bit(slot)),
            }
            cpu.handled.store(floor, Ordering::Relaxed);
        });
        core.idepth_add(-1);
    }

    /// `INTRSTUB` from its label 1 on: the handlers of `slot`, which this CPU's level, `ipl`, lets run,
    /// by the route that its interrupt was found with. There may be none any more.
    #[allow(
        clippy::too_many_arguments,
        reason = "what a stub has in its registers"
    )]
    fn hard(
        &self,
        cpu: &CpuIntr,
        core: &CpuCore,
        (slot, route): (usize, Route),
        ipl: i32,
        entry: Entry,
        frame: &ClockFrame,
        irq: &InIrq,
    ) {
        let source = &cpu.sources[slot];
        core.set_cpl(route.maxlevel);
        core.idepth_add(1);
        let done = unmasked(irq, || {
            for ih in &source.handlers {
                if ih.level <= ipl {
                    // The interrupted code has masked this one, and those after it.
                    return false;
                }
                core.set_cpl(ih.level);
                let rc = handler(cpu, ih, frame, irq);
                if rc != 0 {
                    ih.count.ec_count.fetch_add(1, Ordering::Relaxed);
                    // 1 means stop trying; with a shared edge there may be another's.
                    if rc > 0 && !self.shared_edge.load(Ordering::Relaxed) {
                        break;
                    }
                }
            }
            true
        });
        if done {
            route.release(entry == Entry::Waited);
        } else {
            core.mark_pending(1 << slot);
            route.hold();
        }
        core.idepth_add(-1);
    }

    /// An interrupt, from its vector (`Xintr_*`): masked, and masked it goes back.
    fn dispatch(&self, cpu: &CpuIntr, core: &CpuCore, frame: &ClockFrame, irq: &InIrq) {
        let ipl = core.cpl();
        match irq.vector() {
            TIMER_VECTOR => {
                // Xintr_lapic_ltimer
                lapic_eoi();
                if ipl >= IPL_CLOCK {
                    core.mark_pending(1 << LIR_TIMER);
                    return;
                }
                Self::own(cpu, core, LIR_TIMER, IPL_CLOCK, frame, irq);
            }
            IPI_VECTOR => {
                // Xintr_lapic_ipi
                lapic_eoi();
                if ipl >= IPL_IPI {
                    core.mark_pending(1 << LIR_IPI);
                    return;
                }
                Self::own(cpu, core, LIR_IPI, IPL_IPI, frame, irq);
            }
            vector => {
                let found = self.found(cpu, vector);
                if !self.source(cpu, core, vector, found, ipl, frame, irq) {
                    return;
                }
            }
        }
        // Xdoreti
        self.replay(cpu, core, ipl, frame, irq);
    }

    /// The source that `vector` is of and its route, read once for the whole of an interrupt: another
    /// CPU may take its handlers away meanwhile.
    fn found(&self, cpu: &CpuIntr, vector: u8) -> Option<(usize, Route)> {
        let slot = self.vectors[usize::from(vector)].load(Ordering::Acquire);
        let slot = usize::from(slot).checked_sub(1)?;
        Some((slot, cpu.sources[slot].route()?))
    }

    /// `Xintr_*` of the source `found` by `vector`: whether its handlers ran. Whatever became of it, the
    /// interrupt is acknowledged here, once: an i8259's before anything else, any other last.
    #[allow(
        clippy::too_many_arguments,
        reason = "what a stub has in its registers"
    )]
    fn source(
        &self,
        cpu: &CpuIntr,
        core: &CpuCore,
        vector: u8,
        found: Option<(usize, Route)>,
        ipl: i32,
        frame: &ClockFrame,
        irq: &InIrq,
    ) -> bool {
        // The vector alone says how it is acknowledged: the i8259s' are never another's.
        let line = vector
            .checked_sub(ICU_OFFSET)
            .filter(|_| vector < IDT_INTR_LOW)
            .map(u32::from);
        if let Some(line) = line {
            // mask it in hardware, and allow other intrs
            i8259::hwmask(line);
            i8259::eoi(line);
        }
        let ran = match found {
            None => {
                // stray
                self.strays.fetch_add(1, Ordering::Relaxed);
                if let Some(line) = line {
                    i8259::hwunmask(line);
                }
                false
            }
            Some((slot, route)) if ipl >= route.maxlevel => {
                // currently masked; hold it
                core.mark_pending(1 << slot);
                route.hold();
                false
            }
            Some(at) => {
                self.hard(cpu, core, at, ipl, Entry::Vector, frame, irq);
                true
            }
        };
        if line.is_none() {
            lapic_eoi();
        }
        ran
    }

    /// `intr_allocate_slot(pic, legacy_irq, pin, level, &ci, &slot, &idt_vec)`: the CPU, the slot and
    /// the vector of `want`, the vector taken unless the source keeps the one it had. A legacy
    /// interrupt has the slot of its number on the boot CPU, unless another pin was there first.
    fn slot_for(&self, c: &mut Config, want: &Establish) -> Option<(usize, usize, u8)> {
        let Establish { pic, pin, .. } = *want;
        let level = want.level & 0xf;
        // APIC_LEVEL: the higher the level, the higher the vector's class.
        let low = (level as u8) << 4;
        let boot = &self.boot;

        if let Some(irq) = want.legacy_irq {
            let slot = boot.find(0..FIRST_FIXED, pic, pin).or_else(|| {
                let fixed = usize::from(irq);
                boot.sources[fixed].route().is_none().then_some(fixed)
            });
            match slot {
                Some(_) if pic.is_legacy() => return Some((0, slot?, ICU_OFFSET + irq)),
                Some(slot) => {
                    let source = &boot.sources[slot];
                    let lowest = source.levels().trailing_zeros();
                    let vector = match source.route() {
                        Some(r) if level.cast_unsigned() >= lowest => r.vector,
                        _ => c.vectors.alloc(low, IDT_INTR_HIGH)?,
                    };
                    return Some((0, slot, vector));
                }
                None if pic.is_legacy() => return None,
                None => {}
            }
        }

        let on = |n: usize| Some((n, self.cpu(n)?.slot(n == 0, pic, pin)?));
        let (cpu, slot) = match want.cpu {
            Some(n) => on(n)?,
            None => on(0).or_else(|| {
                cores()
                    .map(CpuCore::number)
                    .filter(|&n| n != 0)
                    .find_map(on)
            })?,
        };
        let vector = match pic {
            Pic::Msi => self.msi_vector(c, cpu, pin, low, pci_machdep::msi_messages(pin)?)?,
            _ => c.vectors.alloc(low, IDT_INTR_HIGH)?,
        };
        Some((cpu, slot, vector))
    }

    /// `msi_allocidtvec(pic, pin, low, high)`: the vector on CPU `n` of the message `pin`, of a function
    /// that has `all` on. They are in a row, from the first one's, which has to be there before the
    /// others and on the same CPU: the function adds its number to what the first one's message has.
    /// The first one takes the vectors of all, each for its message.
    fn msi_vector(&self, c: &mut Config, n: usize, pin: u32, low: u8, all: u8) -> Option<u8> {
        let cpu = self.cpu(n)?;
        let of = |pin| cpu.sources[cpu.find(0..FIRST_FIXED, Pic::Msi, pin)?].route();
        if let Some(r) = of(pin) {
            // It is shared with nobody, which `link` says.
            return Some(r.vector);
        }
        match (pin & 0xff) as u8 {
            0 => {
                let first = c.vectors.alloc_range(low, IDT_INTR_HIGH, all)?;
                for vec in 0..all {
                    c.messages[usize::from(first + vec)] = Some(pin | u32::from(vec));
                }
                Some(first)
            }
            vec if vec < all => {
                let v = of(pin & !0xff)?.vector.checked_add(vec)?;
                let whose = &mut c.messages[usize::from(v)];
                // One that was given back while the first stayed may be another's by now.
                if c.vectors.is_free(v) {
                    c.vectors.take(v);
                    *whose = Some(pin);
                }
                (*whose == Some(pin)).then_some(v)
            }
            _ => None,
        }
    }

    /// `intr_establish`'s work once the record is made.
    fn link(
        &self,
        want: &Establish,
        ih: MBox<Intrhand>,
        what: &'static str,
    ) -> Result<&'static Intrhand, Refused> {
        let mut c = self.config.lock();
        let (n, slot, vector) = self.slot_for(&mut c, want).ok_or(Refused::Full)?;
        let Some(cpu) = self.cpu(n) else {
            return Err(Refused::Full);
        };
        let source = &cpu.sources[slot];
        let had = source.route();

        let ist = match had.map(|r| r.ist) {
            None | Some(Ist::None) => Ok(want.ist),
            Some(had) => {
                if had == Ist::Edge {
                    self.shared_edge.store(true, Ordering::Relaxed);
                }
                if want.ist == Ist::None || had != Ist::Pulse && had == want.ist {
                    Ok(had)
                } else {
                    Err(Refused::Shared(had))
                }
            }
        };
        let old = had.map(|r| r.vector).filter(|&v| v != vector);
        let ist = ist.inspect_err(|_| {
            if old.is_some() {
                c.give_up(vector);
            }
        })?;

        let cold = COLD.load(Ordering::Relaxed);
        if !cold {
            want.pic.hwmask(want.pin);
        }

        ih.cpu.store(n, Ordering::Relaxed);
        ih.slot.store(slot, Ordering::Relaxed);
        let ih: &'static Intrhand = MBox::leak(ih);
        // The order is by level; among equals the last that came is the first.
        match source.handlers.iter().find(|q| q.level <= ih.level) {
            Some(q) => source.handlers.insert_before(q, ih),
            None => source.handlers.insert_tail(ih),
        }
        let route = Route {
            pic: want.pic,
            pin: want.pin,
            ist,
            maxlevel: had.map_or(ih.level, |r| r.maxlevel.max(ih.level)),
            vector,
        };
        if had.is_none()
            && let Some(core) = cpu.core.get()
        {
            // Of who had the slot before.
            core.clear_pending(1 << slot);
        }
        source.route.store(route.pack(), Ordering::Release);
        self.vectors[usize::from(vector)].store(slot as u8 + 1, Ordering::Release);
        cpu.calculatemasks();
        if let Some(old) = old {
            self.vectors[usize::from(old)].store(0, Ordering::Release);
            c.give_up(old);
        }

        // evcount_attach(&ih->ih_count, what, &source->is_idtvec): the counters of a source all say
        // the vector that it has now.
        evcount_attach(&ih.count, what, Some(vector.into()));
        for ih in &source.handlers {
            evcount_revector(&ih.count, vector.into());
        }

        want.pic.addroute(want.pin, target(cpu, &route));
        if !cold {
            want.pic.hwunmask(want.pin);
        }
        Ok(ih)
    }

    /// `intr_disestablish(ih)`'s work.
    fn unlink(&self, ih: &'static Intrhand) {
        let mut c = self.config.lock();
        let (n, slot) = ih.place();
        let source = self.cpu(n).map(|cpu| (cpu, &cpu.sources[slot]));
        let Some((cpu, source, route)) = source.and_then(|(c, s)| Some((c, s, s.route()?))) else {
            kpanic(format_args!("intr_disestablish: handler not registered"));
        };
        route.pic.hwmask(ih.pin);
        source.handlers.remove(ih);
        cpu.calculatemasks();
        let bit = 1 << slot;
        let core = cpu.core.get();

        if let Some(first) = source.handlers.first() {
            let maxlevel = first.level;
            source
                .route
                .store(Route { maxlevel, ..route }.pack(), Ordering::Release);
            // An interrupt that was on its way through the list may have missed the rest of it.
            if let Some(core) = core {
                core.mark_pending(bit);
            }
            route.pic.hwunmask(ih.pin);
            return;
        }
        // Its interrupts are strays from here on; one that had to wait is forgotten.
        source.route.store(0, Ordering::Release);
        if let Some(core) = core {
            core.clear_pending(bit);
        }
        route.pic.delroute(ih.pin);
        self.vectors[usize::from(route.vector)].store(0, Ordering::Release);
        if !route.pic.is_legacy() {
            self.give_up(&mut c, route);
        }
    }

    /// The vector of `route`, which has no handler any more, is nobody's; and with the first of a
    /// function's messages, so are those that it took for the others and that have no handler.
    fn give_up(&self, c: &mut Config, route: Route) {
        c.give_up(route.vector);
        if route.pic != Pic::Msi || route.pin & 0xff != 0 {
            return;
        }
        for vec in 1..32 {
            let Some(v) = route.vector.checked_add(vec) else {
                return;
            };
            let i = usize::from(v);
            if c.messages[i] == Some(route.pin | u32::from(vec))
                && self.vectors[i].load(Ordering::Relaxed) == 0
            {
                c.give_up(v);
            }
        }
    }
}

/// What `route`'s controller is told, for `cpu`.
fn target(cpu: &CpuIntr, route: &Route) -> Target {
    Target {
        apicid: cpu.core.get().map_or(0, |c| c.hwid() as u32),
        vector: route.vector,
        ist: route.ist,
    }
}

/// `intr_handler(frame, ih)`: one handler, under the kernel lock unless it is `IPL_MPSAFE`.
fn handler(cpu: &CpuIntr, ih: &Intrhand, frame: &ClockFrame, irq: &InIrq) -> i32 {
    let need_lock = ih.flags.load(Ordering::Relaxed) & IPL_MPSAFE == 0;
    if need_lock {
        kernel_lock();
    }
    let floor = cpu.handled.swap(ih.level, Ordering::Relaxed);
    let rc = ih.h.call(frame, irq);
    cpu.handled.store(floor, Ordering::Relaxed);
    if need_lock {
        kernel_unlock();
    }
    rc
}

impl IntrHardware for Intr {
    fn spllower(&self, ipl: i32) -> i32 {
        let old = curcpu().cpl();
        self.lower(self.here(), curcpu(), ipl);
        old
    }
    fn splx(&self, ipl: i32) {
        self.lower(self.here(), curcpu(), ipl);
    }
    fn splassert(&self, wantipl: i32, func: &str) {
        let (level, floor) = (curcpu().cpl(), self.here().handled.load(Ordering::Relaxed));
        if level < wantipl {
            hal::prf::splassert_fail(wantipl, level, func);
        }
        if floor > wantipl {
            hal::prf::splassert_fail(wantipl, floor, func);
        }
    }
    fn dispatch_irq(&self, frame: &mut ClockFrame, irq: &InIrq) {
        self.dispatch(self.here(), curcpu(), frame, irq);
    }
}

/// `intr_default_setup()`: the i8259s say nothing until somebody asks for one of their lines, and
/// `spl(9)` is this module's from here on, on the boot CPU, which runs this. The vectors have their
/// entries already.
pub fn intr_default_setup() {
    i8259::default_setup();
    if INTR.boot.core.set(curcpu()).is_err() || hal::cpu::intr::install(&INTR).is_err() {
        kpanic(format_args!("intr_default_setup: called twice"));
    }
}

/// `cpu_intr_init(ci)`: the sources of `core` that nobody establishes: before it, no level lets
/// anything run there.
pub fn cpu_intr_init(core: &'static CpuCore) {
    let n = core.number();
    if n != 0 {
        let Some(cpu) = MBox::new(M_DEVBUF, M_WAITOK, CpuIntr::new()) else {
            kpanic(format_args!("can't allocate fixed interrupt source"));
        };
        let cpu = MBox::leak(cpu);
        if cpu.core.set(core).is_err() || INTR.others[n].set(cpu).is_err() {
            kpanic(format_args!("cpu_intr_init: cpu{n} twice"));
        }
    }
    if let Some(cpu) = INTR.cpu(n) {
        let _c = INTR.config.lock();
        cpu.calculatemasks();
    }
}

/// An established handler (`struct intrhand *`).
#[derive(Clone, Copy)]
pub struct IntrHandle(&'static Intrhand);

impl IntrHandle {
    /// Who signals it, by which pin, and where that goes: what the message of a function has.
    pub fn route(self) -> (Pic, u32, Target) {
        let (n, slot) = self.0.place();
        let route = INTR
            .cpu(n)
            .and_then(|c| Some((c, c.sources[slot].route()?)));
        let Some((cpu, route)) = route else {
            kpanic(format_args!("intr_handle: handler not registered"));
        };
        (route.pic, route.pin, target(cpu, &route))
    }
}

impl core::fmt::Debug for IntrHandle {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let (cpu, slot) = self.0.place();
        write!(f, "cpu{cpu} slot {slot}")
    }
}

/// The record of `h`, on no list.
fn intrhand(want: &Establish, h: IntrHandler) -> Intrhand {
    Intrhand {
        link: ListEntry::new(),
        h,
        level: want.level & !(IPL_MPSAFE | IPL_WAKEUP),
        flags: AtomicI32::new(want.level & (IPL_MPSAFE | IPL_WAKEUP)),
        pin: want.pin,
        slot: AtomicUsize::new(0),
        cpu: AtomicUsize::new(0),
        count: Evcount::new(),
        dead: AtomicBool::new(false),
    }
}

/// `intr_establish(legacy_irq, pic, pin, type, level, ci, handler, arg, what)`: `h` is called at each
/// interrupt that `want` says, and its calls counted as `what`'s. `None`, said on the console, when
/// there is no room or the pin's others do not agree.
pub fn intr_establish(want: &Establish, h: IntrHandler, what: &'static str) -> Option<IntrHandle> {
    if want.legacy_irq.is_some_and(|irq| irq > 15) {
        kpanic(format_args!("intr_establish: bad legacy IRQ value"));
    }
    if want.legacy_irq.is_none() && want.pic.is_legacy() {
        kpanic(format_args!("intr_establish: non-legacy IRQ on i8259"));
    }
    let level = want.level & !(IPL_MPSAFE | IPL_WAKEUP);
    kassert!((IPL_NONE..NIPL as i32).contains(&level));
    kassert!(level <= IPL_TTY || level >= IPL_CLOCK || want.level & IPL_MPSAFE != 0);

    let wait = if COLD.load(Ordering::Relaxed) {
        M_NOWAIT
    } else {
        M_WAITOK
    };
    let Some(ih) = MBox::new(M_DEVBUF, wait, intrhand(want, h)) else {
        printf(format_args!(
            "intr_establish: can't allocate handler info\n"
        ));
        return None;
    };
    let (pic, pin) = (want.pic.name(), want.pin);
    match INTR.link(want, ih, what) {
        Ok(ih) => Some(IntrHandle(ih)),
        Err(Refused::Full) => {
            printf(format_args!(
                "failed to allocate interrupt slot for PIC {pic} pin {pin}\n"
            ));
            None
        }
        Err(Refused::Shared(had)) => {
            printf(format_args!(
                "intr_establish: pic {pic} pin {pin}: can't share type {} with {}\n",
                had as u8, want.ist as u8
            ));
            None
        }
    }
}

/// `intr_disestablish(ih)`: `ih` is called no more, but by a CPU that is on its way to it, which
/// [`intr_barrier_target`] waits for. Of one that is no more, `panic(9)`.
pub fn intr_disestablish(ih: IntrHandle) {
    if ih.0.dead.swap(true, Ordering::AcqRel) {
        kpanic(format_args!("intr_disestablish: handler not registered"));
    }
    INTR.unlink(ih.0);
    evcount_detach(&ih.0.count);
}

/// `intr_barrier(cookie)`'s first half: the CPU the handler of `ih` runs on.
pub fn intr_barrier_target(ih: IntrHandle) -> BarrierWait {
    BarrierWait::Cpu(ih.0.place().0)
}

/// `intr_set_wakeup(cookie)`: `ih`'s interrupt may wake the machine.
pub fn intr_set_wakeup(ih: IntrHandle) {
    ih.0.flags.fetch_or(IPL_WAKEUP, Ordering::Relaxed);
}

/// The interrupts that came by a vector that had no handler.
pub fn strays() -> u64 {
    INTR.strays.load(Ordering::Relaxed)
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;

    /// The last vector of the shootdowns.
    const IPI_FAST_LAST: u8 = hal::cpu::LAPIC_IPI_INVEPT as u8;
    use hal::cpu::intr::{IPL_BIO, IPL_NET};
    use hal::mem::malloc::MArc;
    use hal::mem::pool::AnyArc;
    use std::sync::{Mutex, MutexGuard};
    use std::vec::Vec;

    /// The i8259s are the process's.
    static LOCK: Mutex<()> = Mutex::new(());

    /// A test's turn, whose handlers' counters leave the process's list with it.
    struct Turn {
        m: &'static Intr,
        _turn: MutexGuard<'static, ()>,
        _counters: MutexGuard<'static, ()>,
    }

    impl Drop for Turn {
        fn drop(&mut self) {
            for ih in self.m.boot.sources.iter().flat_map(|s| &s.handlers) {
                evcount_detach(&ih.count);
            }
            curcpu().clear_pending(u64::MAX);
        }
    }

    /// A machine of one CPU, the test's thread, with nothing on its lines.
    fn machine() -> (Turn, &'static Intr) {
        let _turn = LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let _counters = crate::dev::evcount::evcount_test_turn();
        crate::testutil::install();
        i8259::default_setup();
        let m: &'static Intr = std::boxed::Box::leak(std::boxed::Box::new(Intr::new()));
        assert!(m.boot.core.set(curcpu()).is_ok());
        m.boot.calculatemasks();
        curcpu().clear_pending(u64::MAX);
        let turn = Turn {
            m,
            _turn,
            _counters,
        };
        (turn, m)
    }

    /// What each handler saw: its name, the level, the depth.
    static SEEN: Mutex<Vec<(u32, i32, u32)>> = Mutex::new(Vec::new());

    fn seen() -> Vec<(u32, i32, u32)> {
        core::mem::take(&mut *SEEN.lock().unwrap())
    }

    /// What the double of a controller and the local APIC were told, and that a handler ran.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Did {
        Mask,
        Unmask,
        Route,
        Ran,
        Eoi,
    }

    std::thread_local! {
        static DID: std::cell::RefCell<Vec<Did>> = const { std::cell::RefCell::new(Vec::new()) };
    }

    pub fn did(what: Did) {
        DID.with_borrow_mut(|d| d.push(what));
    }

    /// What was done since the last time.
    fn done() -> Vec<Did> {
        DID.with_borrow_mut(core::mem::take)
    }

    /// A handler's argument: its name, its answer, what it does.
    struct Arg {
        name: u32,
        rc: i32,
        act: std::boxed::Box<dyn Fn() + Send + Sync>,
    }

    fn on_intr(arg: &AnyArc, _irq: &InIrq) -> i32 {
        let arg = arg.downcast_ref::<Arg>().unwrap();
        let core = curcpu();
        assert!(!hal::cpu::intr_masked(), "a handler runs unmasked");
        SEEN.lock()
            .unwrap()
            .push((arg.name, core.cpl(), core.idepth()));
        (arg.act)();
        arg.rc
    }

    fn acting(name: u32, rc: i32, act: impl Fn() + Send + Sync + 'static) -> IntrHandler {
        let act = std::boxed::Box::new(act);
        let arg = MArc::new(127, M_WAITOK, Arg { name, rc, act }).unwrap();
        IntrHandler::Shared(on_intr, MArc::erase(arg))
    }

    impl Intr {
        /// `intr_establish` on line `irq`.
        fn line(
            &self,
            irq: u8,
            ist: Ist,
            level: i32,
            h: IntrHandler,
        ) -> Result<&'static Intrhand, Refused> {
            let want = Establish {
                legacy_irq: Some(irq),
                pic: Pic::I8259,
                pin: irq.into(),
                ist,
                level,
                cpu: None,
            };
            let ih = MBox::new(M_DEVBUF, M_WAITOK, intrhand(&want, h)).unwrap();
            self.link(&want, ih, "test")
        }

        /// `intr_establish` on a pin of the double: the handler and its vector.
        fn pin(&self, ist: Ist, level: i32, h: IntrHandler) -> (&'static Intrhand, u8) {
            let want = Establish {
                legacy_irq: None,
                pic: Pic::Double,
                pin: 7,
                ist,
                level,
                cpu: None,
            };
            let ih = MBox::new(M_DEVBUF, M_WAITOK, intrhand(&want, h)).unwrap();
            let ih = self.link(&want, ih, "test").unwrap();
            (ih, self.boot.sources[ih.place().1].route().unwrap().vector)
        }

        /// An interrupt by `vector`, as the machine takes it: masked.
        fn take(&self, vector: u8) {
            let masked = intr_disable();
            let frame = ClockFrame::default();
            self.dispatch(&self.boot, curcpu(), &frame, &InIrq::host_vector(vector));
            assert!(hal::cpu::intr_masked(), "masked it goes back");
            drop(masked);
        }

        fn at(&self, ipl: i32) {
            curcpu().set_cpl(ipl);
        }

        fn down(&self, ipl: i32) {
            self.lower(&self.boot, curcpu(), ipl);
            assert_eq!(curcpu().cpl(), ipl);
        }
    }

    #[test]
    fn a_vector_is_the_first_free_of_its_class() {
        let mut v = VectorMap::new();
        assert_eq!(v.alloc(0, IDT_INTR_HIGH), Some(0x30), "over the i8259s'");
        assert_eq!(v.alloc(0x60, IDT_INTR_HIGH), Some(0x60));
        assert_eq!(v.alloc(0x60, IDT_INTR_HIGH), Some(0x61));
        assert_eq!(v.alloc(0x70, IDT_INTR_HIGH), Some(0x72), "the upcalls'");
        assert_eq!(v.alloc(0xc0, IDT_INTR_HIGH), Some(0xc1), "the timer's");
        assert_eq!(v.alloc(0xe0, IDT_INTR_HIGH), Some(0xe1), "the IPIs'");
        v.free(0x60);
        assert_eq!(v.alloc(0x60, IDT_INTR_HIGH), Some(0x60));
        // No more than up to the spurious one's.
        for n in 0xe2..0xef {
            assert_eq!(v.alloc(0xe0, IDT_INTR_HIGH), Some(n));
        }
        assert_eq!(v.alloc(0xe0, IDT_INTR_HIGH), None);
    }

    #[test]
    fn a_range_of_vectors_starts_at_a_multiple() {
        let mut v = VectorMap::new();
        assert_eq!(v.alloc(0x60, IDT_INTR_HIGH), Some(0x60));
        assert_eq!(v.alloc_range(0x60, IDT_INTR_HIGH, 4), Some(0x64));
        assert_eq!(v.alloc_range(0x60, IDT_INTR_HIGH, 32), Some(0x80));
        assert_eq!(v.alloc(0x60, IDT_INTR_HIGH), Some(0x61), "the gap is left");
        assert_eq!(
            v.alloc_range(0xe0, IDT_INTR_HIGH, 16),
            None,
            "0xe0 is taken"
        );
        assert_eq!(v.alloc_range(0xe0, IDT_INTR_HIGH, 8), None, "and 0xef");
        assert_eq!(v.alloc_range(0xe0, IDT_INTR_HIGH, 4), Some(0xe4));
    }

    #[test]
    fn the_messages_of_a_function_are_in_a_row_after_the_first_one_s() {
        const PIN: u32 = 0x8000_1800;
        let (_turn, m) = machine();
        let vector = |vec: u32| {
            let mut c = m.config.lock();
            m.msi_vector(&mut c, 0, PIN | vec, 0x60, 4)
        };
        assert_eq!(vector(1), None, "the first has no handler yet");
        assert_eq!(vector(0), Some(0x60));
        let first = Route {
            pic: Pic::Msi,
            pin: PIN,
            ist: Ist::Pulse,
            maxlevel: IPL_BIO,
            vector: 0x60,
        };
        m.boot.sources[20]
            .route
            .store(first.pack(), Ordering::Release);
        assert_eq!(
            [0, 1, 3, 4].map(vector),
            [Some(0x60), Some(0x61), Some(0x63), None]
        );
        // The four are taken; the next function's are after them.
        let mut c = m.config.lock();
        assert_eq!(m.msi_vector(&mut c, 0, PIN + 0x800, 0x60, 1), Some(0x64));
        // The second's handler went, and its vector is another's: it has none, until that goes too.
        c.give_up(0x61);
        assert_eq!(c.vectors.alloc(0x60, IDT_INTR_HIGH), Some(0x61));
        assert_eq!(m.msi_vector(&mut c, 0, PIN | 1, 0x60, 4), None);
        c.give_up(0x61);
        // Or it is another function's, taken for a message that has no handler yet.
        assert_eq!(m.msi_vector(&mut c, 0, PIN + 0x1000, 0x60, 1), Some(0x61));
        assert_eq!(m.msi_vector(&mut c, 0, PIN | 1, 0x60, 4), None);
        c.give_up(0x61);
        assert_eq!(m.msi_vector(&mut c, 0, PIN | 1, 0x60, 4), Some(0x61));
        assert!(!c.vectors.is_free(0x61));

        // The first one goes: with it the others' but the last's, which has a handler, and nobody
        // else's.
        m.vectors[0x63].store(9, Ordering::Release);
        m.give_up(&mut c, first);
        assert_eq!(
            [0x60, 0x61, 0x62, 0x63, 0x64].map(|v| c.vectors.is_free(v)),
            [true, true, true, false, false]
        );
    }

    #[test]
    fn a_route_is_a_word() {
        for pic in [
            Pic::I8259,
            Pic::Ioapic(0),
            Pic::Ioapic(255),
            Pic::Msi,
            Pic::Msix,
        ] {
            for ist in [Ist::None, Ist::Pulse, Ist::Edge, Ist::Level] {
                for (pin, maxlevel, vector) in [(0, 0, 0), (u32::MAX, 15, 0xff), (7, 9, 0x91)] {
                    let r = Route {
                        pic,
                        pin,
                        ist,
                        maxlevel,
                        vector,
                    };
                    assert_ne!(r.pack(), 0);
                    assert_eq!(Route::unpack(r.pack()), Some(r));
                }
            }
        }
        assert_eq!(Route::unpack(0), None);
    }

    #[test]
    fn a_level_lets_run_what_is_wholly_over_it() {
        let (_turn, m) = machine();
        let (clock, net) = (1 << 60, 1 << 59);
        assert_eq!(m.boot.unmasked(IPL_HIGH), 1 << LIR_IPI, "over them all");
        assert_eq!(m.boot.unmasked(IPL_CLOCK), 1 << LIR_IPI);
        assert_eq!(m.boot.unmasked(IPL_TTY) & (clock | net), 0);
        assert_eq!(m.boot.unmasked(IPL_SOFTCLOCK) & (clock | net), net);
        assert_eq!(m.boot.unmasked(IPL_NONE) & (clock | net), clock | net);
        // Two handlers on a line: the lower one's level masks it.
        m.line(5, Ist::Level, IPL_BIO, acting(1, 1, || {})).unwrap();
        assert_eq!(m.boot.unmasked(IPL_BIO) & 1 << 5, 0);
        assert_ne!(m.boot.unmasked(IPL_BIO - 1) & 1 << 5, 0);
        m.line(5, Ist::Level, IPL_TTY, acting(2, 1, || {})).unwrap();
        assert_eq!(m.boot.unmasked(IPL_BIO) & 1 << 5, 0);
        // Nobody's never runs.
        assert_eq!(m.boot.unmasked(IPL_NONE) & 1 << 6, 0);
    }

    #[test]
    fn an_interrupt_runs_its_handlers_the_highest_first() {
        let (_turn, m) = machine();
        seen();
        for (name, level) in [(1, IPL_BIO), (2, IPL_TTY), (3, IPL_BIO)] {
            m.line(5, Ist::Level, level, acting(name, 0, || {}))
                .unwrap();
        }
        let ih = m.line(5, Ist::None, IPL_NET, acting(4, 1, || {})).unwrap();
        m.take(0x25);
        // 4 answers that it was its own: nobody after it is asked.
        assert_eq!(seen(), [(2, IPL_TTY, 1), (4, IPL_NET, 1)]);
        assert_eq!((curcpu().cpl(), curcpu().idepth()), (IPL_NONE, 0));
        assert_eq!((ih.count.count(), ih.count.vector()), (1, Some(0x25)));
        assert_eq!(m.boot.handled.load(Ordering::Relaxed), IPL_NONE);
    }

    #[test]
    fn a_shared_edge_asks_everybody() {
        let (_turn, m) = machine();
        seen();
        m.line(5, Ist::Edge, IPL_BIO, acting(1, 1, || {})).unwrap();
        m.line(5, Ist::Edge, IPL_BIO, acting(2, 1, || {})).unwrap();
        m.take(0x25);
        assert_eq!(seen().len(), 2);
    }

    #[test]
    fn a_masked_interrupt_waits_for_the_level() {
        let (_turn, m) = machine();
        seen();
        m.line(5, Ist::Level, IPL_BIO, acting(1, 1, || {})).unwrap();
        m.line(4, Ist::Edge, IPL_TTY, acting(2, 1, || {})).unwrap();
        m.at(IPL_TTY);
        m.take(0x25);
        m.take(0x24);
        assert_eq!(seen(), []);
        assert_eq!(curcpu().ipending(), 1 << 5 | 1 << 4);
        // Not over the first's: it waits on. Line 5 stays masked until it has run.
        m.down(IPL_BIO);
        assert_eq!(seen(), [(2, IPL_TTY, 1)]);
        assert_eq!(hal::dev::pio::peek(0x21) & 0x30, 0x20);
        m.down(IPL_NONE);
        assert_eq!(seen(), [(1, IPL_BIO, 1)]);
        assert_eq!(curcpu().ipending(), 0);
        assert_eq!(hal::dev::pio::peek(0x21) & 0x30, 0);
        assert!(!hal::cpu::intr_masked());
    }

    #[test]
    fn what_waited_runs_from_the_highest_source() {
        let (_turn, m) = machine();
        seen();
        for line in [3, 9, 6] {
            let h = acting(line.into(), 1, || {});
            m.line(line, Ist::Edge, IPL_BIO, h).unwrap();
        }
        m.at(IPL_HIGH);
        for line in [3, 9, 6] {
            m.take(0x20 + line);
        }
        // A caller that has the machine's interrupts masked has them so when it comes back.
        let masked = intr_disable();
        m.down(IPL_NONE);
        assert!(hal::cpu::intr_masked());
        drop(masked);
        assert_eq!(seen().iter().map(|s| s.0).collect::<Vec<_>>(), [9, 6, 3]);
    }

    #[test]
    fn an_interrupt_nests_in_a_lower_one_and_not_in_a_higher() {
        let (_turn, m) = machine();
        seen();
        m.line(4, Ist::Edge, IPL_TTY, acting(2, 1, || {})).unwrap();
        m.line(6, Ist::Edge, IPL_BIO, acting(3, 1, || {})).unwrap();
        let nested = acting(1, 1, move || {
            m.take(0x24);
            m.take(0x26);
        });
        m.line(5, Ist::Edge, IPL_BIO, nested).unwrap();
        m.take(0x25);
        assert_eq!(
            seen(),
            [(1, IPL_BIO, 1), (2, IPL_TTY, 2), (3, IPL_BIO, 1)],
            "the third after the first, on its way out"
        );
    }

    #[test]
    fn a_handler_that_the_interrupted_level_masks_is_left_for_later() {
        let (_turn, m) = machine();
        seen();
        m.line(5, Ist::Level, IPL_TTY, acting(1, 0, || {})).unwrap();
        m.line(5, Ist::Level, IPL_BIO, acting(2, 0, || {})).unwrap();
        m.at(IPL_BIO);
        m.take(0x25);
        assert_eq!(seen(), [(1, IPL_TTY, 1)]);
        assert_eq!(curcpu().ipending(), 1 << 5);
        m.down(IPL_NONE);
        assert_eq!(seen(), [(1, IPL_TTY, 1), (2, IPL_BIO, 1)]);
    }

    #[test]
    fn a_handler_that_goes_is_not_called() {
        let (_turn, m) = machine();
        seen();
        let one = m.line(5, Ist::Level, IPL_BIO, acting(1, 0, || {})).unwrap();
        let two = m.line(5, Ist::Level, IPL_TTY, acting(2, 0, || {})).unwrap();
        m.unlink(two);
        // The interrupt that was on its way asks again.
        assert_eq!(curcpu().ipending(), 1 << 5);
        assert_eq!(m.boot.sources[5].route().unwrap().maxlevel, IPL_BIO);
        m.down(IPL_NONE);
        assert_eq!(seen(), [(1, IPL_BIO, 1)]);

        m.at(IPL_HIGH);
        m.take(0x25);
        m.unlink(one);
        assert_eq!(curcpu().ipending(), 0, "it does not wait for nobody");
        m.down(IPL_NONE);
        m.take(0x25);
        assert_eq!((seen(), m.strays.load(Ordering::Relaxed)), (Vec::new(), 1));
        assert_eq!(hal::dev::pio::peek(0x21), 0xff, "the line is shut");
        for ih in [one, two] {
            evcount_detach(&ih.count);
        }
    }

    /// Each way through an interrupt of the local APIC's ends it once, after the pin is masked if it has
    /// to be, and before anything that waited runs.
    #[test]
    fn an_interrupt_is_acknowledged_once() {
        use Did::{Eoi, Mask, Ran, Unmask};
        let (_turn, m) = machine();
        let ran = || acting(1, 0, || did(Ran));
        for (ist, held, late) in [
            (Ist::Edge, &[Eoi][..], &[Ran][..]),
            (Ist::Level, &[Mask, Eoi], &[Ran, Unmask]),
        ] {
            let (high, first) = m.pin(ist, IPL_TTY, ran());
            let (low, vector) = m.pin(ist, IPL_BIO, ran());
            done();

            m.take(vector);
            assert_eq!(done(), [Ran, Ran, Eoi], "{ist:?}: it runs");

            m.at(IPL_TTY);
            m.take(vector);
            assert_eq!(done(), held, "{ist:?}: the level masks it");
            m.down(IPL_NONE);
            assert_eq!(done(), [&[Ran], late].concat(), "{ist:?}: it waited");

            m.at(IPL_BIO);
            m.take(vector);
            assert_eq!(done(), [&[Ran], held].concat(), "{ist:?}: half of it runs");
            m.down(IPL_NONE);
            assert_eq!(done(), [&[Ran], late].concat(), "{ist:?}: the rest waited");

            // The last handlers go between the look at the source and the walk through them, as
            // another CPU may do it.
            let found = m.found(&m.boot, vector);
            for ih in [high, low] {
                m.unlink(ih);
                evcount_detach(&ih.count);
            }
            curcpu().clear_pending(u64::MAX);
            done();
            let masked = intr_disable();
            let (frame, irq) = (ClockFrame::default(), InIrq::host_vector(vector));
            m.source(&m.boot, curcpu(), vector, found, IPL_NONE, &frame, &irq);
            drop(masked);
            curcpu().set_cpl(IPL_NONE);
            assert_eq!(done(), [Eoi], "{ist:?}: nobody is there any more");

            // One that waited, and whose source is nobody's when the level goes down.
            curcpu().mark_pending(1 << high.place().1);
            m.down(IPL_NONE);
            assert_eq!(done(), [], "{ist:?}: it was acknowledged when it came");

            let strays = m.strays.load(Ordering::Relaxed);
            for vector in [first, vector] {
                m.take(vector);
            }
            assert_eq!(done(), [Eoi, Eoi], "{ist:?}: nobody's");
            assert_eq!(m.strays.load(Ordering::Relaxed), strays + 2);
        }
    }

    #[test]
    fn a_vector_that_nobody_sends_is_a_stray() {
        let (_turn, m) = machine();
        done();
        let kept = (IPI_FAST_LAST + 1..=u8::MAX).chain([LAPIC_SPURIOUS_VECTOR as u8]);
        for (n, vector) in kept.enumerate() {
            assert!(!m.config.lock().vectors.is_free(vector));
            m.take(vector);
            assert_eq!(done(), [Did::Eoi], "{vector:#x}");
            assert_eq!(m.strays.load(Ordering::Relaxed), n as u64 + 1);
        }
        // An i8259's is its own to end.
        m.take(ICU_OFFSET + 5);
        assert_eq!(done(), []);
    }

    /// Another processor's interrupt is taken at `IPL_HIGH` too, and one that comes while another is
    /// dealt with waits for it. A vector of a shootdown, whose entry is `hal`'s, is nobody's here.
    #[test]
    fn another_processors_interrupt_is_taken_over_every_level() {
        use hal::cpu::ipi::{X86_IPI_NOP, waiting, x86_send_ipi};
        let (_turn, m) = machine();
        done();
        let me = curcpu();
        m.at(IPL_HIGH);
        x86_send_ipi(me, X86_IPI_NOP);
        m.take(IPI_VECTOR);
        assert_eq!(done(), [Did::Eoi]);
        assert!(!waiting(me));

        m.at(IPL_IPI);
        x86_send_ipi(me, X86_IPI_NOP);
        m.take(IPI_VECTOR);
        assert_eq!(done(), [Did::Eoi], "it may come again");
        assert!(waiting(me), "and waits");
        m.down(IPL_NONE);
        assert!(!waiting(me));

        let strays = m.strays.load(Ordering::Relaxed);
        for vector in IPI_FAST..=IPI_FAST_LAST {
            m.take(vector);
        }
        let vectors = u64::from(IPI_FAST_LAST - IPI_FAST) + 1;
        assert_eq!(m.strays.load(Ordering::Relaxed), strays + vectors);
        done();
    }

    #[test]
    fn an_edge_that_waited_is_still_the_others() {
        let (_turn, m) = machine();
        seen();
        let one = m.line(5, Ist::Edge, IPL_BIO, acting(1, 0, || {})).unwrap();
        let two = m.line(5, Ist::Edge, IPL_BIO, acting(2, 0, || {})).unwrap();
        m.at(IPL_HIGH);
        m.take(0x25);
        m.unlink(two);
        assert_eq!(seen(), [], "it waits");
        m.down(IPL_NONE);
        assert_eq!(seen(), [(1, IPL_BIO, 1)], "an edge does not come again");
        m.unlink(one);
        for ih in [one, two] {
            evcount_detach(&ih.count);
        }
    }

    #[test]
    fn a_handler_with_no_vector_leaves_the_source() {
        let (_turn, m) = machine();
        let pic = Pic::Ioapic(0);
        let had = Route {
            pic,
            pin: 9,
            ist: Ist::Level,
            maxlevel: IPL_BIO,
            vector: 0x61,
        };
        {
            let mut c = m.config.lock();
            while c.vectors.alloc(0, IDT_INTR_HIGH).is_some() {}
        }
        // By the ISA's number, and by the pin alone.
        for (legacy_irq, slot) in [(Some(9), 9), (None, NUM_LEGACY_IRQS)] {
            let source = &m.boot.sources[slot];
            source.route.store(had.pack(), Ordering::Release);
            let want = Establish {
                legacy_irq,
                pic,
                pin: 9,
                ist: Ist::Level,
                level: IPL_TTY,
                cpu: None,
            };
            let h = acting(1, 0, || {});
            let ih = MBox::new(M_DEVBUF, M_WAITOK, intrhand(&want, h)).unwrap();
            let got = m.link(&want, ih, "test").map(|ih| ih.level);
            assert_eq!(got, Err(Refused::Full));
            assert_eq!(source.route(), Some(had), "{legacy_irq:?}");
            source.route.store(0, Ordering::Release);
        }
    }

    #[test]
    fn who_shares_a_line_agrees_on_its_type() {
        let (_turn, m) = machine();
        for (had, asked, ok) in [
            (Ist::None, Ist::Level, Ok(Ist::Level)),
            (Ist::Level, Ist::None, Ok(Ist::Level)),
            (Ist::Edge, Ist::Edge, Ok(Ist::Edge)),
            (Ist::Pulse, Ist::None, Ok(Ist::Pulse)),
            (Ist::Pulse, Ist::Pulse, Err(Refused::Shared(Ist::Pulse))),
            (Ist::Edge, Ist::Level, Err(Refused::Shared(Ist::Edge))),
        ] {
            let one = m.line(7, had, IPL_BIO, acting(1, 0, || {})).unwrap();
            let two = m.line(7, asked, IPL_BIO, acting(2, 0, || {}));
            let got = two.map(|_| m.boot.sources[7].route().unwrap().ist);
            assert_eq!(got, ok, "{had:?} and {asked:?}");
            for ih in [Some(one), two.ok()].into_iter().flatten() {
                m.unlink(ih);
                evcount_detach(&ih.count);
            }
            curcpu().clear_pending(u64::MAX);
        }
    }
}
/* </TESTS> */
