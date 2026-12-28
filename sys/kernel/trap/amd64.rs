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
 * Copyright (c) 1998, 2000 The NetBSD Foundation, Inc.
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
 * Copyright (c) 1990 The Regents of the University of California.
 * All rights reserved.
 *
 * This code is derived from software contributed to Berkeley by
 * the University of Utah, and William Jolitz.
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
 *	@(#)trap.c	7.4 (Berkeley) 5/13/91
 */
/* </LICENSES> */

/* <CODE> */
//! amd64's half of the kernel's door for a trap from user mode: what `trap.c`'s `usertrap` does with
//! an exception ([`usertrap`]), the registers of a system call ([`svc`]), and the three events that
//! have a stack of their own ([`nmi`], [`double_fault`], [`machine_check`]). `entry` says which way
//! the CPU came in and calls these by name; the door they go through is `mi.rs`'s ([`enter`],
//! [`fault`], [`signal`]).
//!
//! Upstream: sys/arch/amd64/amd64/trap.c @ 3ce1f3f79392
//! LZ: sys/arch/amd64/amd64/trap.rs@e8249449d905
//!
//! ## Deviations
//! - `verify_smap` and `verify_pkru`, the checks of two protections that no program runs under yet,
//!   are gaps that `dev::amd64::cpu` names at boot (N10.7.1, N10.7.2). `T_VC`, a guest's of SEV-ES
//!   (`vctrap`), is N10.7's too: until then nothing gives that vector, and one that came would be
//!   the "impossible trap" it is without the option `AMDSEV`. dt(4)'s `debug_trap` is not ported.
//! - `frame_dump`, the C's print of the registers under an option of its own, is not here.
//! - The code of the `SIGKILL` of a fault that found no memory is arm64's 0, where the C passes
//!   `SEGV_MAPERR`: no handler and no core dump is ever told it.
//!
//! ## Redesign
//! - As arm64's (decision 56): each function spends the trap's token, so one trap cannot be
//!   handled twice.
//! - The C's `switch` is a table ([`answer`]), a function of two numbers that the host tests read
//!   case by case; what needs the machine or the running thread is done with what it says.
//! - An event with its own stack is [`SpecialTrap`](hal::arch::current::usertrap::SpecialTrap)'s:
//!   its type has no way to an AST or a signal.

#[cfg(target_os = "none")]
use core::pin::Pin;

use hal::arch::current::include::trap::{
    T_ALIGNFLT, T_ARITHTRAP, T_BPTFLT, T_CP, T_DIVIDE, T_PAGEFLT, T_PRIVINFLT, T_PROTFLT,
    T_SEGNPFLT, T_STKFLT, T_TRCTRAP, T_TSSFLT, T_XMM,
};
#[cfg(target_os = "none")]
use hal::arch::current::usertrap::{Arrival, SyncTrap, Syndrome, tells_fetches};
#[cfg(target_os = "none")]
use hal::cpu::usertrap::UserExit;
#[cfg(target_os = "none")]
use hal::syscall::UserRegs;
#[cfg(target_os = "none")]
use hal::vm::param::trunc_page;
#[cfg(target_os = "none")]
use hal::vm::pmap::VmProt;
#[cfg(target_os = "none")]
use sysdefs::base::errno::Errno;
use sysdefs::sig::siginfo::{
    BUS_ADRALN, BUS_OBJERR, FPE_INTDIV, ILL_BADSTK, ILL_BTCFI, ILL_PRVOPC, SEGV_MAPERR, TRAP_BRKPT,
};
use sysdefs::sig::signal::{SIGBUS, SIGFPE, SIGILL, SIGSEGV, SIGTRAP};
#[cfg(target_os = "none")]
use sysdefs::vm::mman::{PROT_EXEC, PROT_READ};

#[cfg(target_os = "none")]
use super::{UserFault, enter, fault, signal};
#[cfg(target_os = "none")]
use crate::assert::kpanic;
#[cfg(target_os = "none")]
use crate::base::prf::{Str, printf};
#[cfg(target_os = "none")]
use crate::kern::Kern;
#[cfg(target_os = "none")]
use crate::proc::Thread;

/// What `usertrap`'s `switch` makes of an exception.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Answer {
    /// A signal and its code.
    Signal(i32, i32),
    /// `SIGFPE`, with the code that the floating-point unit's state gives.
    Arithmetic,
    /// A page to be found.
    Page,
    /// None that a program can take.
    Impossible,
}

/// `usertrap`'s `switch`: the exception `trapno`, whose error code is `err`.
const fn answer(trapno: i32, err: u64) -> Answer {
    match trapno {
        T_TSSFLT => Answer::Signal(SIGBUS, BUS_OBJERR),
        // protection fault
        T_PROTFLT | T_SEGNPFLT | T_STKFLT => Answer::Signal(SIGSEGV, SEGV_MAPERR),
        T_ALIGNFLT => Answer::Signal(SIGBUS, BUS_ADRALN),
        // privileged instruction fault
        T_PRIVINFLT => Answer::Signal(SIGILL, ILL_PRVOPC),
        T_DIVIDE => Answer::Signal(SIGFPE, FPE_INTDIV),
        // real arithmetic exceptions
        T_ARITHTRAP | T_XMM => Answer::Arithmetic,
        // bpt instruction fault, trace trap
        T_BPTFLT | T_TRCTRAP => Answer::Signal(SIGTRAP, TRAP_BRKPT),
        // The error code's low bits say what was missing: a return address that agrees with the
        // shadow stack (1, 2 for a far one), an `endbr64` (3), or a shadow stack that is one.
        T_CP => Answer::Signal(
            SIGILL,
            if err & 0x7fff < 4 {
                ILL_BTCFI
            } else {
                ILL_BADSTK
            },
        ),
        T_PAGEFLT => Answer::Page,
        _ => Answer::Impossible,
    }
}

/// `usertrap`'s prologue (trap.c:580): `hal`'s half on the token the stub passed, then
/// `refreshcreds` ([`enter`]).
#[cfg(target_os = "none")]
pub fn begin(a: Arrival) -> (SyncTrap, Syndrome) {
    let r = a.begin();
    enter();
    r
}

/// The rest of `usertrap`: the page fault served, or the signal that [`answer`] gives sent, with the
/// program's `%rip` as its address. An exception that no program can take is `panic(9)`.
#[cfg(target_os = "none")]
#[allow(
    clippy::needless_pass_by_value,
    reason = "the SyncTrap is one trap's token: its handler spends it, so one trap cannot be handed to two handlers"
)]
pub fn usertrap(t: SyncTrap, s: Syndrome) {
    let (sig, code) = match answer(s.trapno.cast_signed(), s.err) {
        Answer::Signal(sig, code) => (sig, code),
        Answer::Arithmetic => (SIGFPE, t.fputrap(s.trapno)),
        Answer::Page => return upageflttrap(&t, &s),
        Answer::Impossible => {
            t.print(&s);
            kpanic(format_args!("impossible trap"))
        }
    };
    signal(sig, u64::from(s.trapno), code, t.pc());
}

/// `upageflttrap`, after the `MAP_STACK` check of the stack pointer, which [`fault`] makes first.
#[cfg(target_os = "none")]
#[allow(
    clippy::cast_possible_truncation,
    reason = "%cr2 is an address: 64 bits on the only machine this function is built for"
)]
fn upageflttrap(t: &SyncTrap, s: &Syndrome) {
    let addr = s.cr2 as usize;
    fault(UserFault {
        sp: t.sp(),
        va: trunc_page(addr),
        access: s.access(),
        trapno: u64::from(s.trapno),
        addr,
    });
}

/// `upageflttrap`'s second try: the access to ask for after `access` came to `r`, on a processor that
/// says of a fetch that it is a read.
#[cfg(target_os = "none")]
pub(super) fn other_access(access: VmProt, r: Result<(), Errno>) -> Option<VmProt> {
    (r == Err(Errno::EACCES) && access == PROT_READ && !tells_fetches()).then_some(PROT_EXEC)
}

/// `upageflttrap`'s report of a process that a fault with no memory left is about to kill.
#[cfg(target_os = "none")]
pub(super) fn out_of_swap(p: Pin<&Thread<Kern>>) {
    let pr = p.process();
    printf(format_args!(
        "UVM: pid {} ({}), uid {} killed: out of swap\n",
        pr.ps_pid,
        Str(&pr.comm()),
        p.ucred().cr_uid.get().cast_signed()
    ));
}

/// `syscall`'s machine half (trap.c:765): the trapping thread's registers, which `entry` gives
/// the ABI's handler (`abi::arch::current::svc`): the convention is the ABI's, decision 53. The
/// credentials are refreshed later, by `mi_syscall` (syscall_mi.h:140).
#[cfg(target_os = "none")]
pub fn svc(a: Arrival) -> UserRegs {
    a.syscall()
}

/// A non-maskable interrupt while a program ran: `kerntrap`'s `T_NMI`, the debugger's or a line in the
/// log. The program goes on as it was; a signal or an AST waits for its next way out.
#[cfg(target_os = "none")]
pub fn nmi(a: Arrival) -> UserExit {
    a.special().serve().resume()
}

/// A double fault while a program ran: `kerntrap`'s `T_DOUBLEFLT`, `panic(9)` unless the debugger
/// goes on.
#[cfg(target_os = "none")]
pub fn double_fault(a: Arrival) -> UserExit {
    a.special().serve().resume()
}

/// A machine check while a program ran: `kerntrap`'s `T_MCA`, as a double fault.
#[cfg(target_os = "none")]
pub fn machine_check(a: Arrival) -> UserExit {
    a.special().serve().resume()
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use hal::arch::current::include::trap::{
        T_BOUND, T_DNA, T_DOUBLEFLT, T_FPOPFLT, T_MCA, T_NMI, T_OFLOW, T_RESERVED, T_VC, T_VE,
    };

    use super::*;

    /// `usertrap`'s `switch`, case by case (trap.c:601-656): each number the table of the vectors
    /// can give, and what a program is told.
    #[test]
    fn each_exception_is_the_cs_signal() {
        use Answer::{Arithmetic, Impossible, Page, Signal};
        let want = [
            (T_PRIVINFLT, Signal(SIGILL, ILL_PRVOPC)),
            (T_BPTFLT, Signal(SIGTRAP, TRAP_BRKPT)),
            (T_ARITHTRAP, Arithmetic),
            (T_RESERVED, Impossible),
            (T_PROTFLT, Signal(SIGSEGV, SEGV_MAPERR)),
            (T_TRCTRAP, Signal(SIGTRAP, TRAP_BRKPT)),
            (T_PAGEFLT, Page),
            (T_ALIGNFLT, Signal(SIGBUS, BUS_ADRALN)),
            (T_DIVIDE, Signal(SIGFPE, FPE_INTDIV)),
            (T_NMI, Impossible),
            (T_OFLOW, Impossible),
            (T_BOUND, Impossible),
            (T_DNA, Impossible),
            (T_DOUBLEFLT, Impossible),
            (T_FPOPFLT, Impossible),
            (T_TSSFLT, Signal(SIGBUS, BUS_OBJERR)),
            (T_SEGNPFLT, Signal(SIGSEGV, SEGV_MAPERR)),
            (T_STKFLT, Signal(SIGSEGV, SEGV_MAPERR)),
            (T_MCA, Impossible),
            (T_XMM, Arithmetic),
            (T_VE, Impossible),
            (T_VC, Impossible),
            (-1, Impossible),
            (30, Impossible),
        ];
        for (trapno, answered) in want {
            for err in [0, 7, u64::MAX] {
                assert_eq!(answer(trapno, err), answered, "trap {trapno} code {err:#x}");
            }
        }
    }

    /// A control protection exception: the C's `(tf_err & 0x7fff) < 4`, the bits above it an
    /// enclave's, which say nothing of the kind.
    #[test]
    fn a_control_protection_code_says_which() {
        for (err, code) in [
            (1, ILL_BTCFI),
            (2, ILL_BTCFI),
            (3, ILL_BTCFI),
            (4, ILL_BADSTK),
            (5, ILL_BADSTK),
            (0x7fff, ILL_BADSTK),
            (0x8003, ILL_BTCFI),
            (0x8004, ILL_BADSTK),
        ] {
            assert_eq!(answer(T_CP, err), Answer::Signal(SIGILL, code), "{err:#x}");
        }
    }
}
/* </TESTS> */
