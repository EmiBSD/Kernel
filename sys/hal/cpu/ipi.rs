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

/*-
 * Copyright (c) 1998 The NetBSD Foundation, Inc.
 * All rights reserved.
 *
 * This code is derived from software contributed to The NetBSD Foundation
 * by Frank van der Linden.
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
//! The interrupts that a processor of amd64 gives another: the local APIC's command register, the
//! reasons that wait for each processor, and which of them answer.
//!
//! Upstream: sys/arch/amd64/amd64/ipi.c @ 3ce1f3f79392
//! Upstream: sys/arch/amd64/amd64/lapic.c @ 3ce1f3f79392
//! Upstream: sys/arch/amd64/include/i82489reg.h @ 3ce1f3f79392
//! Upstream: sys/arch/amd64/include/intrdefs.h @ 3ce1f3f79392
//! LZ: sys/arch/amd64/amd64/ipi.rs@e8249449d905
//! LZ: sys/arch/amd64/amd64/lapic.rs@e8249449d905
//! LZ: sys/arch/amd64/include/i82489reg.rs@e8249449d905
//! LZ: sys/arch/amd64/include/intrdefs.rs@e8249449d905
//!
//! **The command register** makes another processor take an interrupt, forget what it does, or start
//! at an address, so nobody writes it with a number: what it may be told is [`Command`]'s, a closed
//! list, and only `hal` sends one. The kernel, whose driver finds the APIC, says once which it is
//! ([`install`]).
//!
//! **Who is online.** [`online`] is a processor's word that it answers interrupts and that its TLB has
//! nothing from before. It says so first and then drops its whole TLB; a shootdown writes the page
//! table's entry first and then asks who is online. So either the shooter sees it, or the processor
//! forgets the old entry by itself: both are full barriers.
//!
//! **A machine that goes down** ([`going_down`], or a panic) waits for no answer longer than
//! [`PATIENCE`]: each wait has its own, until one ends without its answer. From there on nobody waits
//! for any, since a wait for each page would never end either, but everybody is still told: whoever
//! takes the interrupt ([`X86_IPI_FLUSH`]) drops its whole TLB, the silent one too should it wake.
//! What is trusted meanwhile is in `hal::mem::trust`.
//!
//! ## Deviations
//! - A command is sent with the interrupts masked, where the C is at `splhigh()`: the interrupts of the
//!   TLB are let in at every level. A non-maskable one that sends in the middle of another's command
//!   leaves its first half as it was ([`target`], [`restore_target`]; OPENBSD_BUGS 1770).
//! - An APIC that never takes a command is a panic on every kernel, `DIAGNOSTIC` or not, but for a CPU
//!   that has panicked or is in ddb, or on a machine that goes down, which goes on.
//! - The wait for the others' answers to a shootdown ends on a machine that goes down (OPENBSD_BUGS
//!   1748).
//! - The commands and the reasons of `vmm(4)`, `pctr(4)`, `MTRR`, `hw.setperf` and `xcall(9)` are not
//!   here: this machine has none of their users.
//!
//! ## Redesign
//! - `ci_ipis`, a word of `cpu_info`, is this file's, a word for each CPU. `x86_ipi`, a function of any
//!   vector, any destination and any mode, chosen at boot between two, is [`send`] of a [`Command`].
//! - `CPUF_RUNNING` answered both whether a processor runs threads and whether it is to be
//!   interrupted. The second is [`is_online`], which the shootdown can rely on.
//! - `x86_fast_ipi`'s `ENOENT` is not here: its one caller asks who is online first.

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};

use crate::arch::current::cpu::forget_tlb;
use crate::arch::current::include::i82489var::{
    LAPIC_IPI_INVLPG, LAPIC_IPI_INVLRANGE, LAPIC_IPI_INVLTLB, LAPIC_IPI_VECTOR,
};
use crate::arch::current::msr::x2apic_command;
use crate::cpu::{CpuCore, MAXCPUS, cores, cpu_number, intr_disable};
use crate::dev::mmio::{Mmio, Reg, RegBlock};
use crate::sync::once::OnceStatic;

/// `X86_IPI_HALT`: the processor stops for good.
pub const X86_IPI_HALT: u32 = 0x0000_0001;
/// `X86_IPI_NOP`: nothing but the interrupt itself, which wakes one that sleeps.
pub const X86_IPI_NOP: u32 = 0x0000_0002;
/// `X86_IPI_DDB`: the processor stops in ddb.
pub const X86_IPI_DDB: u32 = 0x0000_0080;
/// `X86_IPI_WBINVD`: its caches written back and forgotten.
pub const X86_IPI_WBINVD: u32 = 0x0000_0400;

/// Not in the C: the processor drops its whole TLB, and nobody waits for it ([`shoot`]).
pub const X86_IPI_FLUSH: u32 = 0x8000_0000;

/// `LAPIC_ICRLO`: the command, low half. RW.
const LAPIC_ICRLO: Reg<LocalApic, u32> = Reg::new(0x300);
/// `LAPIC_ICRHI`: its high half: the destination. RW.
const LAPIC_ICRHI: Reg<LocalApic, u32> = Reg::new(0x310);
/// `LAPIC_EOI`, for the assembly.
const LAPIC_EOI: usize = 0x0b0;
/// `LAPIC_ID_SHIFT`: where the destination is in the high half.
const LAPIC_ID_SHIFT: u32 = 24;
/// `LAPIC_DLMODE_FIXED`: the vector.
const LAPIC_DLMODE_FIXED: u32 = 0x0000_0000;
/// `LAPIC_DLMODE_INIT`: the processor is as after a reset, and waits.
const LAPIC_DLMODE_INIT: u32 = 0x0000_0500;
/// `LAPIC_DLMODE_STARTUP`: one that waits so starts at the page of the vector.
const LAPIC_DLMODE_STARTUP: u32 = 0x0000_0600;
/// `LAPIC_DLSTAT_BUSY`: the last command is not taken yet.
const LAPIC_DLSTAT_BUSY: u32 = 0x0000_1000;
/// `LAPIC_LVL_ASSERT`.
const LAPIC_LVL_ASSERT: u32 = 0x0000_4000;
/// `LAPIC_LVL_DEASSERT`.
const LAPIC_LVL_DEASSERT: u32 = 0x0000_0000;
/// `LAPIC_LVL_TRIG`.
const LAPIC_LVL_TRIG: u32 = 0x0000_8000;
/// `LAPIC_DEST_ALLEXCL`: everybody but the one that sends.
const LAPIC_DEST_ALLEXCL: u32 = 0x000c_0000;

/// How many times [`icr_wait`] looks.
const ICR_LOOKS: u32 = 100_000;

/// How long a processor may take to answer another on a machine that goes down, by the time stamp
/// counter: a second or two at most.
const PATIENCE: u64 = 1 << 31;

/// The local APIC's registers: `local_apic`, a page.
pub struct LocalApic;

impl RegBlock for LocalApic {
    const SIZE: usize = 0x1000;
}

/// How the machine's local APICs answer.
pub enum Apic {
    /// By a page, at one address for every processor.
    Page(&'static Mmio<LocalApic>),
    /// By model specific registers.
    X2apic,
}

/// What a TLB shootdown asks for: `LAPIC_IPI_INVLPG`, `LAPIC_IPI_INVLRANGE`, `LAPIC_IPI_INVLTLB`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TlbIpi {
    /// One page.
    #[cfg_attr(
        not(target_os = "none"),
        allow(dead_code, reason = "amd64's shootdown sends it")
    )]
    Page,
    /// A range.
    #[cfg_attr(
        not(target_os = "none"),
        allow(dead_code, reason = "amd64's shootdown sends it")
    )]
    Range,
    /// The whole TLB, but what is global.
    #[cfg_attr(
        not(target_os = "none"),
        allow(dead_code, reason = "amd64's shootdown sends it")
    )]
    Tlb,
}

/// Everything that a processor may be told by another.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Command {
    /// `LAPIC_IPI_VECTOR`: it has reasons to look at ([`take`]).
    Ipi,
    /// A shootdown's vector, whose entry is `vector.S`'s own.
    #[cfg_attr(
        not(target_os = "none"),
        allow(dead_code, reason = "amd64's shootdown sends it")
    )]
    Tlb(TlbIpi),
    /// INIT: it stops wherever it is and waits for a start.
    #[cfg_attr(
        not(target_os = "none"),
        allow(dead_code, reason = "amd64's start sends it")
    )]
    Init,
    /// The end of INIT's level, which processors before the P6 wait for.
    #[cfg_attr(
        not(target_os = "none"),
        allow(dead_code, reason = "amd64's start sends it")
    )]
    InitDeassert,
    /// STARTUP: one that waits after INIT runs, in real mode, the page of this number. `mptramp.rs`
    /// alone sends it, with the number of the page that it has filled.
    #[cfg_attr(
        not(target_os = "none"),
        allow(dead_code, reason = "amd64's start sends it")
    )]
    Startup(u8),
}

impl Command {
    /// The low half of the register.
    fn icr(self) -> u32 {
        let fixed = |vec: i32| vec as u32 | LAPIC_DLMODE_FIXED | LAPIC_LVL_ASSERT;
        match self {
            Self::Ipi => fixed(LAPIC_IPI_VECTOR),
            Self::Tlb(TlbIpi::Page) => fixed(LAPIC_IPI_INVLPG),
            Self::Tlb(TlbIpi::Range) => fixed(LAPIC_IPI_INVLRANGE),
            Self::Tlb(TlbIpi::Tlb) => fixed(LAPIC_IPI_INVLTLB),
            Self::Init => LAPIC_DLMODE_INIT | LAPIC_LVL_ASSERT,
            Self::InitDeassert => LAPIC_DLMODE_INIT | LAPIC_LVL_TRIG | LAPIC_LVL_DEASSERT,
            Self::Startup(page) => u32::from(page) | LAPIC_DLMODE_STARTUP | LAPIC_LVL_ASSERT,
        }
    }
}

/// Who a command is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Dest {
    /// The processor whose local APIC has this number.
    One(u32),
    /// Every other one, whatever it is doing.
    Others,
}

/// The command register's two halves for `command` to `dest`: the number of a local APIC, and the
/// rest.
pub(crate) fn words(dest: Dest, command: Command) -> (u32, u32) {
    match dest {
        Dest::One(id) => (id, command.icr()),
        Dest::Others => (0, command.icr() | LAPIC_DEST_ALLEXCL),
    }
}

/// The machine's, once its driver has found it.
static APIC: OnceStatic<Apic> = OnceStatic::new();

/// Where the entries of the shootdowns end their interrupt (`vector.S`): the address of the page's
/// register, or 0 for an x2APIC. Written before any of those interrupts can come.
pub(crate) static APIC_EOI: AtomicUsize = AtomicUsize::new(0);

/// `ci_ipis`, by CPU: the reasons that nobody has taken yet.
static REASONS: [AtomicU32; MAXCPUS] = [const { AtomicU32::new(0) }; MAXCPUS];

/// The CPUs that answer, by number (the module's docs).
static ONLINE: [AtomicBool; MAXCPUS] = [const { AtomicBool::new(false) }; MAXCPUS];

/// Who still waits for whom.
struct Patience {
    /// The machine goes down: no answer is worth more than [`PATIENCE`].
    limited: AtomicBool,
    /// It was spent once: no answer is waited for.
    spent: AtomicBool,
}

impl Patience {
    const fn new() -> Self {
        Self {
            limited: AtomicBool::new(false),
            spent: AtomicBool::new(false),
        }
    }

    /// Until `done`, or, when the machine goes down or has `panicked`, for [`PATIENCE`] by the clock
    /// `now` and never again: whether it is done.
    fn wait(
        &self,
        panicked: impl Fn() -> bool,
        now: impl Fn() -> u64,
        done: impl Fn() -> bool,
    ) -> bool {
        let mut since = None;
        while !done() {
            if self.spent.load(Ordering::Relaxed) {
                return false;
            }
            if self.limited.load(Ordering::Relaxed) || panicked() {
                let t = now();
                if t.wrapping_sub(*since.get_or_insert(t)) > PATIENCE {
                    self.spent.store(true, Ordering::Relaxed);
                }
            }
            core::hint::spin_loop();
        }
        true
    }

    /// Tells the others to forget a mapping: by `send`, exactly, once `lock` has the words that it
    /// needs; or else, when no answer is waited for or `lock` gave up, everybody to forget everything.
    fn shoot(&self, lock: impl FnOnce() -> bool, send: impl FnOnce()) {
        if !self.spent.load(Ordering::Relaxed) && lock() {
            send();
        } else {
            x86_broadcast_ipi(X86_IPI_FLUSH);
        }
    }
}

/// The machine's.
static PATIENT: Patience = Patience::new();

/// The machine goes down, and never comes back from it: the word of `boot(9)`, which never returns,
/// before it stops its devices. A processor that hangs with its interrupts masked, which may be why
/// somebody asked, is not waited for as long as it takes. What is given up is that a frame is used
/// again only when every processor has forgotten where it was: `hal::mem::trust` says what that is
/// worth, as after a panic.
pub fn going_down() {
    PATIENT.limited.store(true, Ordering::Relaxed);
}

/// Until `done`, which the other processors' answers make true, by the clock `now`; whether it is. It
/// is not only on a machine that goes down, with a processor that does not answer.
#[cfg_attr(
    not(target_os = "none"),
    allow(dead_code, reason = "amd64's shootdown waits")
)]
pub(crate) fn answered(now: impl Fn() -> u64, done: impl Fn() -> bool) -> bool {
    PATIENT.wait(crate::panic::panicking, now, done)
}

/// Whether a wait for an answer has an end now, so that who has its interrupts masked may wait too.
#[cfg_attr(
    not(target_os = "none"),
    allow(dead_code, reason = "amd64's shootdown asks")
)]
pub(crate) fn wait_ends() -> bool {
    PATIENT.limited.load(Ordering::Relaxed)
}

/// A shootdown's word to the others: `send`, once `lock` is had, or [`X86_IPI_FLUSH`] to everybody.
#[cfg_attr(
    not(target_os = "none"),
    allow(dead_code, reason = "amd64's shootdown sends by it")
)]
pub(crate) fn shoot(lock: impl FnOnce() -> bool, send: impl FnOnce()) {
    PATIENT.shoot(lock, send);
}

/// The machine's local APICs are `apic`: commands go by it from now on. Once; whether it was the
/// first.
pub fn install(apic: Apic) -> bool {
    if let Apic::Page(io) = apic {
        APIC_EOI.store(io.vaddr().as_usize() + LAPIC_EOI, Ordering::Release);
    }
    APIC.set(apic).is_ok()
}

/// Whether commands can be sent at all.
#[cfg_attr(
    not(target_os = "none"),
    allow(dead_code, reason = "amd64's start asks")
)]
pub(crate) fn installed() -> bool {
    APIC.is_set()
}

/// `i82489_icr_wait()`: until the APIC has taken the command it was given.
fn icr_wait(io: &Mmio<LocalApic>) {
    for _ in 0..ICR_LOOKS {
        if io.read(LAPIC_ICRLO) & LAPIC_DLSTAT_BUSY == 0 {
            return;
        }
        core::hint::spin_loop();
    }
    if !crate::panic::past_caring() && !wait_ends() {
        crate::assert::hal_panic(format_args!("i82489_icr_wait: busy"));
    }
}

/// `x86_ipi`, `x86_ipi_init`, `x86_ipi_startup`: `command` to `dest`. Every store of the caller is seen
/// by the processor that it makes act: a page's register is written in order after them, and an
/// x2APIC's is fenced. Nothing, on a machine where no driver found an APIC: there is one processor.
pub(crate) fn send(dest: Dest, command: Command) {
    let io = match APIC.get() {
        Some(Apic::Page(io)) => io,
        Some(Apic::X2apic) => return x2apic_command(dest, command),
        None => return,
    };
    let (target, low) = words(dest, command);
    let _masked = intr_disable();
    icr_wait(io);
    if dest != Dest::Others {
        io.write(LAPIC_ICRHI, target << LAPIC_ID_SHIFT);
    }
    io.write(LAPIC_ICRLO, low);
    icr_wait(io);
}

/// The destination that this processor's register has now, for a trap that no mask keeps out and that
/// may send a command of its own ([`restore_target`]).
#[cfg_attr(
    not(target_os = "none"),
    allow(dead_code, reason = "amd64's traps ask")
)]
pub(crate) fn target() -> Option<u32> {
    match APIC.get()? {
        Apic::Page(io) => Some(io.read(LAPIC_ICRHI)),
        // One write has both halves.
        Apic::X2apic => None,
    }
}

/// Puts back what [`target`] found: the command that the trap came in the middle of goes where it was
/// going.
#[cfg_attr(
    not(target_os = "none"),
    allow(dead_code, reason = "amd64's traps call it")
)]
pub(crate) fn restore_target(target: Option<u32>) {
    if let (Some(Apic::Page(io)), Some(target)) = (APIC.get(), target) {
        icr_wait(io);
        io.write(LAPIC_ICRHI, target);
    }
}

/// `core`'s local APIC, as a command names it.
fn apicid(core: &CpuCore) -> u32 {
    core.hwid() as u32
}

/// The running processor answers interrupts from here on, and forgets whatever its TLB had (the
/// module's docs). It is about to let them in: nothing may wait for a lock in between.
pub fn online() {
    ONLINE[cpu_number()].store(true, Ordering::SeqCst);
    forget_tlb();
}

/// The running processor answers no more: it is about to stop for good, with its interrupts masked.
pub fn offline() {
    ONLINE[cpu_number()].store(false, Ordering::SeqCst);
}

/// Whether `core`'s processor answers.
pub fn is_online(core: &CpuCore) -> bool {
    ONLINE[core.number()].load(Ordering::SeqCst)
}

/// The cores of the other processors that answer.
pub fn others() -> impl Iterator<Item = &'static CpuCore> {
    let me = cpu_number();
    cores().filter(move |c| c.number() != me && is_online(c))
}

/// `x86_send_ipi(ci, ipimask)`: `reasons` to `core`'s processor, which is interrupted if it answers
/// yet; one that does not finds them at its first interrupt.
pub fn x86_send_ipi(core: &CpuCore, reasons: u32) {
    REASONS[core.number()].fetch_or(reasons, Ordering::SeqCst);
    if is_online(core) {
        send(Dest::One(apicid(core)), Command::Ipi);
    }
}

/// `x86_broadcast_ipi(ipimask)`: `reasons` to every other processor that answers, by one command.
pub fn x86_broadcast_ipi(reasons: u32) {
    let mut any = false;
    for core in others() {
        REASONS[core.number()].fetch_or(reasons, Ordering::SeqCst);
        any = true;
    }
    if any {
        send(Dest::Others, Command::Ipi);
    }
}

/// `x86_ipi_handler`'s first act: the reasons that the running processor was given, its own to deal
/// with from here on.
pub fn take() -> u32 {
    REASONS[cpu_number()].swap(0, Ordering::SeqCst)
}

/// Whether `core` has reasons that it has not taken yet, for the boot's self-tests.
#[cfg(any(feature = "qemu", not(target_os = "none")))]
pub fn waiting(core: &CpuCore) -> bool {
    REASONS[core.number()].load(Ordering::SeqCst) != 0
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use std::boxed::Box;

    use super::*;
    use crate::arch::current::msr::x2apic_written;
    use crate::cpu::{attach, set_current};

    /// A CPU of the test's own, at `n` (distinct in the crate's tests: the registry is the process's),
    /// whose local APIC is `apicid`.
    fn cpu(n: usize, apicid: u64) -> &'static CpuCore {
        let core: &'static CpuCore = Box::leak(Box::new(CpuCore::new()));
        attach(core, n);
        core.set_hwid(apicid);
        core
    }

    /// The low half of each command is the C's: `x86_ipi(vec, ..)`'s `vec | LAPIC_LVL_ASSERT`, the two
    /// of `x86_ipi_init` and `x86_ipi_startup`'s.
    #[test]
    fn each_command_is_the_c_s_word() {
        for (command, word) in [
            (Command::Ipi, 0x40e0),
            (Command::Tlb(TlbIpi::Tlb), 0x40f0),
            (Command::Tlb(TlbIpi::Page), 0x40f1),
            (Command::Tlb(TlbIpi::Range), 0x40f2),
            (Command::Init, 0x4500),
            (Command::InitDeassert, 0x8500),
            (Command::Startup(0x9a), 0x469a),
        ] {
            assert_eq!(command.icr(), word, "{command:?}");
        }
    }

    /// The command register's places and bits are the header's (`just test-ref`).
    #[test]
    #[ignore = "reads the OpenBSD tree: just test-ref"]
    fn the_command_register_matches_reference() {
        let defs = crate::reftest::defines("sys/arch/amd64/include/i82489reg.h");
        for (name, value) in [
            ("LAPIC_ICRLO", LAPIC_ICRLO.offset() as i64),
            ("LAPIC_ICRHI", LAPIC_ICRHI.offset() as i64),
            ("LAPIC_EOI", LAPIC_EOI as i64),
            ("LAPIC_ID_SHIFT", LAPIC_ID_SHIFT.into()),
            ("LAPIC_DLMODE_FIXED", LAPIC_DLMODE_FIXED.into()),
            ("LAPIC_DLMODE_INIT", LAPIC_DLMODE_INIT.into()),
            ("LAPIC_DLMODE_STARTUP", LAPIC_DLMODE_STARTUP.into()),
            ("LAPIC_DLSTAT_BUSY", LAPIC_DLSTAT_BUSY.into()),
            ("LAPIC_LVL_ASSERT", LAPIC_LVL_ASSERT.into()),
            ("LAPIC_LVL_DEASSERT", LAPIC_LVL_DEASSERT.into()),
            ("LAPIC_LVL_TRIG", LAPIC_LVL_TRIG.into()),
            ("LAPIC_DEST_ALLEXCL", LAPIC_DEST_ALLEXCL.into()),
        ] {
            assert_eq!(crate::reftest::int(&defs, name), Some(value), "{name}");
        }
    }

    /// A wait ends with the answer, however late, while the machine lives; on one that goes down, or
    /// that panicked, it ends after [`PATIENCE`] too, and every later one at once, unless its answer is
    /// there already.
    #[test]
    fn a_machine_that_goes_down_waits_once() {
        let clock = std::cell::Cell::new(u64::MAX - PATIENCE);
        let tick = || {
            clock.set(clock.get().wrapping_add(PATIENCE / 4));
            clock.get()
        };
        let looks = std::cell::Cell::new(0u32);
        let after = |n: u32| {
            looks.set(0);
            let looks = &looks;
            move || {
                looks.set(looks.get() + 1);
                looks.get() > n
            }
        };
        let (alive, dead) = (|| false, || true);

        let p = Patience::new();
        assert!(p.wait(alive, || unreachable!("nobody counts"), after(1000)));

        for (limited, panicked) in [(true, false), (false, true)] {
            let p = Patience::new();
            p.limited.store(limited, Ordering::Relaxed);
            assert!(p.wait(|| panicked, tick, after(4)), "in time");
            assert!(!p.spent.load(Ordering::Relaxed));
            assert!(!p.wait(|| panicked, tick, || false), "silent");
            assert!(!p.wait(|| panicked, || unreachable!("spent"), || false));
            assert!(p.wait(dead, || unreachable!("spent"), || true), "answered");
        }
    }

    /// Who gets the interrupt and the reasons: one that answers has both, one that does not has the
    /// reasons alone, a broadcast leaves out the one that sends, and with nobody else there is no
    /// command. The test's one thread is the only one of the crate that installs an APIC.
    #[test]
    fn a_reason_waits_and_an_interrupt_goes_to_who_answers() {
        assert!(install(Apic::X2apic) && !install(Apic::X2apic));
        let (me, up, down) = (cpu(200, 0x10), cpu(201, 0x21), cpu(202, 0x32));
        set_current(me);
        x2apic_written();

        x86_broadcast_ipi(X86_IPI_NOP);
        assert!(x2apic_written().is_empty(), "nobody answers");

        // `up` says it answers, on a thread that is its processor.
        std::thread::spawn(move || {
            set_current(up);
            online();
        })
        .join()
        .unwrap();
        assert!(is_online(up) && !is_online(down));

        x86_send_ipi(up, X86_IPI_DDB);
        x86_send_ipi(down, X86_IPI_NOP);
        assert_eq!(x2apic_written(), [(0x310, 0x21), (0x300, 0x40e0)]);
        assert!(waiting(up) && waiting(down));

        x86_broadcast_ipi(X86_IPI_NOP);
        assert_eq!(x2apic_written(), [(0x310, 0), (0x300, 0xc_40e0)]);

        assert_eq!(take(), 0, "none of them is for the sender");

        // A shootdown whose lock is had is sent as it is; without the lock, or once no answer is
        // waited for, whoever answers is still told, to forget everything.
        let p = Patience::new();
        let sent = std::cell::Cell::new(0);
        let send = || sent.set(sent.get() + 1);
        p.shoot(|| true, send);
        assert_eq!((sent.get(), x2apic_written().len()), (1, 0));
        p.shoot(|| false, send);
        assert_eq!(x2apic_written(), [(0x310, 0), (0x300, 0xc_40e0)]);
        p.spent.store(true, Ordering::Relaxed);
        p.shoot(|| unreachable!("a lock that may be shut"), send);
        assert_eq!(x2apic_written(), [(0x310, 0), (0x300, 0xc_40e0)]);
        assert_eq!(sent.get(), 1);
        let taken = std::thread::spawn(move || {
            set_current(up);
            let taken = (take(), take());
            offline();
            taken
        });
        assert_eq!(
            taken.join().unwrap(),
            (X86_IPI_DDB | X86_IPI_NOP | X86_IPI_FLUSH, 0)
        );
        assert_eq!(others().count(), 0);
    }
}
/* </TESTS> */
