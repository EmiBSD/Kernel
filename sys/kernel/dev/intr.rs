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
 * Copyright (c) 2011 Dale Rahn <drahn@openbsd.org>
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
 * Copyright (c) 2001-2004 Opsycon AB  (www.opsycon.se / www.opsycon.com)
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
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR ``AS IS'' AND ANY EXPRESS
 * OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
 * WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY
 * DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 *
 */
/* </LICENSES> */

/* <CODE> */
//! An interrupt handler, as every interrupt controller is handed one: the machine-independent
//! half of `<machine/intr.h>`'s establish interface; and the wait of `intr_barrier`.
//!
//! Upstream: sys/arch/arm64/arm64/intr.c @ 3ce1f3f79392
//! Upstream: sys/arch/arm64/include/intr.h @ 3ce1f3f79392
//! LZ: sys/arch/arm64/arm64/intr.rs@e8249449d905
//! LZ: sys/arch/arm64/include/intr.rs@e8249449d905
//!
//! The C hands a controller `int (*func)(void *)` and its `void *arg`; a controller that
//! finds `arg == NULL` passes the interrupt's frame instead (`ampintc.c:675-706`,
//! `agintc.c:1113-1116`, amd64's `intr.c:564`): the clock's handler reads the frame that way.
//! [`IntrHandler`] carries the pair and [`IntrHandler::call`] applies that rule, so every
//! controller calls a handler the same way and none repeats the test: the rule is the
//! choice of arm, a handler of the `NULL` argument ([`IntrHandler::Frame`]) or one of a softc
//! ([`IntrHandler::Shared`]). The rule is the same on both machines, hence this module
//! beside `kernel::dev::arm64` (amd64 adds its own policy around the call: `intr_suspended`,
//! `ci_handled_intr_level`; N10).
//!
//! ## Redesign
//! - `int (*func)(void *)` and `void *arg`, kept apart by every controller (`ih_func`,
//!   `ih_arg`, `ip_func`, `ip_arg`) -> one [`IntrHandler`] value. Its first arm is
//!   `IntrHandler::Raw`, a handler of `bsd`'s, with its argument as an exposed address
//!   (scaffolding, `docs/SCAFFOLDING.md`: a `bsd` driver's softc is a raw pointer until the
//!   driver moves). N7.2a2 adds the other two arms of P11: [`IntrHandler::Frame`], a native
//!   handler of the C's `NULL` argument, which reads the frame (its first user is the
//!   generic timer, N7.2b2), and [`IntrHandler::Shared`], a native handler and its softc's
//!   counted handle (first user: `ampintc`'s IPI handler), which the handler names back by
//!   its type (`AnyArc::downcast_ref`). `raw_arg` went: a legacy controller took the `Raw`
//!   arm's two members itself and refused the others (`bsd`'s `LegacyIc`, gone at N7.2a3 with
//!   the last legacy registration).
//! - N7.2a3: [`IntrHandler::call`] takes the dispatch's token (`hal::cpu::intr::InIrq`) and
//!   lends it to a [`IntrHandler::Shared`] handler: `agintc`'s IPI handler ends its interrupt
//!   itself before it halts the CPU (`agintc_ipi_halt`), and the end of interrupt asks for the
//!   token (`hal::cpu::icc::eoir1`). A `bsd` handler and a frame handler do not see it.
//! - N7.14a: `IntrHandler::Raw` and LZ's `IntrFn` (`sys/arch/arm64/include/intr.rs`, the
//!   handler type of `<machine/intr.h>`) went with their last maker, `bsd`'s establish half
//!   (`arch/arm64/arm64/intr.rs`'s `raw`, and the PCI edge's): every handler is a native one,
//!   so [`IntrHandler::call`] is a match of two arms, the C's `ih_arg ? ih_arg : frame` read
//!   from the arm the handler was established with, and no address is exposed any more.
//! - N10.2: [`BarrierWait`] and [`intr_barrier_wait`] are here, not in arm64's `intr`: every
//!   machine's `intr_barrier` is a `sched_barrier` on the handler's CPU (amd64's `intr.c:724`
//!   on `ih_cpu`, arm64's controllers on `ih_ci`). Which CPU that is stays the machine's
//!   (`intr_barrier_target`).
//! - N10.4.13: [`softintr_disestablish`], usb(4)'s until com(4) was its second user, is here:
//!   its wait is this module's.

use hal::cpu::clock::ClockFrame;
use hal::cpu::intr::InIrq;
use hal::cpu::softintr::SoftHandle;
use hal::mem::pool::AnyArc;

use crate::assert::kpanic;

/// What a controller calls when its interrupt arrives (`ih_func` and `ih_arg`).
#[derive(Clone)]
pub enum IntrHandler {
    /// A native handler established with a `NULL` argument: it reads the frame.
    Frame(fn(&ClockFrame) -> i32),
    /// A native handler and its softc's counted handle, named back by its type.
    Shared(fn(&AnyArc, &InIrq) -> i32, AnyArc),
}

impl IntrHandler {
    /// Runs the handler for an interrupt taken with `frame`, inside the dispatch `irq`:
    /// `(*ih_func)(ih_arg ? ih_arg : frame)`, a shared handler given the dispatch's token.
    /// Returns what the handler returned (nonzero: it was the device's).
    #[inline]
    pub fn call(&self, frame: &ClockFrame, irq: &InIrq) -> i32 {
        match self {
            IntrHandler::Frame(func) => func(frame),
            IntrHandler::Shared(func, arg) => func(arg, irq),
        }
    }
}

/// What `intr_barrier` waits for (`sched_barrier(ih->ih_ci)`), as the machine's
/// `intr_barrier_target` answers it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BarrierWait {
    /// Nothing: the handler is on no CPU yet, or the controller waited itself.
    Nothing,
    /// The primary CPU (the C's `ih_ci == NULL`).
    Primary,
    /// That CPU, by number.
    Cpu(usize),
}

/// `intr_barrier`'s second half, for a caller with no glue: waits on the CPU the machine's
/// `intr_barrier_target` named, through the scheduler's barrier `sched_init` published
/// (`crate::sched::SCHED_BARRIER`; docs/SCAFFOLDING.md). Panics when there is a CPU to wait
/// for and the scheduler was never initialised, which no driver's detach can see.
pub fn intr_barrier_wait(target: BarrierWait) {
    let wait = match target {
        BarrierWait::Nothing => return,
        BarrierWait::Primary => None,
        BarrierWait::Cpu(n) => Some(n),
    };
    match crate::sched::SCHED_BARRIER.get() {
        Some(barrier) => barrier(wait),
        None => kpanic(format_args!("intr_barrier: no scheduler")),
    }
}

/// `softintr_disestablish(sih)`, for a detach, which has no glue: the handler dying, waited for
/// on the CPU that runs it, then released.
pub fn softintr_disestablish(soft: SoftHandle) {
    if let Some(cpu) = soft.disestablish() {
        intr_barrier_wait(BarrierWait::Cpu(cpu));
    }
    soft.release();
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // The C's rule: a `NULL` argument gets the frame, any other is passed as it is; the
    // arm the handler was established with carries the choice.

    use core::ptr;
    use core::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    /// A handler that runs on no CPU is waited for nowhere: no scheduler is asked for.
    #[test]
    fn nothing_to_wait_for_is_no_wait() {
        intr_barrier_wait(BarrierWait::Nothing);
    }

    static SEEN: AtomicUsize = AtomicUsize::new(0);
    /// What the first test's handlers saw: their own slots, so the tests run in parallel.
    static FRAME_AT: AtomicUsize = AtomicUsize::new(0);
    static SOFTC_AT: AtomicUsize = AtomicUsize::new(0);

    fn record_frame(frame: &ClockFrame) -> i32 {
        FRAME_AT.store(ptr::from_ref(frame).addr(), Ordering::Relaxed);
        2
    }

    fn record_softc(arg: &AnyArc, _irq: &InIrq) -> i32 {
        match arg.downcast_ref::<[u64; 4]>() {
            Some(softc) => {
                SOFTC_AT.store(ptr::from_ref(softc).addr(), Ordering::Relaxed);
                1
            }
            None => -1,
        }
    }

    #[test]
    fn a_null_argument_gets_the_frame_and_another_is_passed_as_it_is() {
        use hal::mem::malloc::{M_WAITOK, MArc};

        crate::testutil::install();
        let frame = ClockFrame::default();
        let at = ptr::from_ref(&frame).addr();
        let irq = InIrq::host();

        // `NULL`: the handler reads the very frame the interrupt was taken with.
        assert_eq!(IntrHandler::Frame(record_frame).call(&frame, &irq), 2);
        assert_eq!(FRAME_AT.load(Ordering::Relaxed), at);

        // Another argument: the handler gets that softc, not the frame.
        let softc = MArc::new(127, M_WAITOK, [0u64; 4]).unwrap();
        let addr = ptr::from_ref(&*softc).addr();
        let h = IntrHandler::Shared(record_softc, MArc::erase(softc));
        assert_eq!(h.call(&frame, &irq), 1);
        assert_eq!(SOFTC_AT.load(Ordering::Relaxed), addr);
        assert_ne!(addr, at);
    }

    fn by_frame(frame: &ClockFrame) -> i32 {
        SEEN.store(ptr::from_ref(frame).addr(), Ordering::Relaxed);
        2
    }

    fn by_softc(arg: &AnyArc, _irq: &InIrq) -> i32 {
        match arg.downcast_ref::<u64>() {
            Some(v) => *v as i32,
            None => -1,
        }
    }

    #[test]
    fn a_native_handler_gets_the_frame_or_its_softc() {
        use hal::mem::malloc::{M_WAITOK, MArc};

        crate::testutil::install();
        let frame = ClockFrame::default();
        let irq = InIrq::host();
        assert_eq!(IntrHandler::Frame(by_frame).call(&frame, &irq), 2);
        let softc = MArc::erase(MArc::new(127, M_WAITOK, 7u64).unwrap());
        let h = IntrHandler::Shared(by_softc, softc);
        assert_eq!(h.clone().call(&frame, &irq), 7);
        let other = MArc::erase(MArc::new(127, M_WAITOK, 7u32).unwrap());
        assert_eq!(IntrHandler::Shared(by_softc, other).call(&frame, &irq), -1);
    }
}
/* </TESTS> */
