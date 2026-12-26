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
 * Copyright (c) 1982, 1986, 1993
 *	The Regents of the University of California.  All rights reserved.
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
 *	@(#)subr_prof.c	8.3 (Berkeley) 9/23/93
 */
/* </LICENSES> */

/* <CODE> */
//! Profiling support: `kern/subr_prof.c`, the profiling clock's interrupt and `profil(2)`'s
//! checks.
//!
//! Upstream: sys/kern/subr_prof.c @ 3ce1f3f79392
//! LZ: sys/kern/subr_prof.rs@3c62ede68802
//!
//! `GPROF` and `DDBPROF` are not configured.
//!
//! ## Deviations
//! - Nothing profiles: `struct uprof` (`ps_prof`), `prof_fork`, `prof_exec`, `prof_write`,
//!   `addupc_intr`/`addupc_task` and `startprofclock`/`stopprofclock` (`kern_clock.c`) are not
//!   ported, so `PS_PROFIL` is never set and the scheduler never starts the clock.
//!   [`sys_profil`] makes the C's checks (`EPERM` for a binary not linked for profiling,
//!   `EINVAL` for a scale above 1.0, scale 0 stops profiling) and reports the rest with
//!   `ENOSYS`; [`profclock`] reports a tick it cannot record.
//!
//! ## Redesign
//! - N9.5: moved from `bsd` as it was, generic over the process glue; `profclock_period` is
//!   `kernel::time::clock`'s (N4.8a), with `initclocks`, which sets it.

use hal::cpu::clock::ClockFrame;
use sysdefs::base::errno::Errno;
use sysdefs::proc::proc_::PSI_PROFILE;

use crate::base::prf::unported;
use crate::proc::{ProcGlue, Thread};
use crate::time::clock::profclock_period;
use crate::time::clockintr::{Clockrequest, clockrequest_advance};

/// `profclock`: the profiling clock interrupt.
pub fn profclock(cr: &Clockrequest, frame: &ClockFrame) {
    // if (count > ULONG_MAX) count = ULONG_MAX: a no-op on LP64.
    let _count = clockrequest_advance(cr, profclock_period());

    if frame.usermode() || crate::sched::curproc_is_set() {
        // ISSET(p->p_p->ps_flags, PS_PROFIL): addupc_intr(p, CLKF_PC(frame) or PROC_PC(p),
        // count).
        let _ = unported!("profclock: addupc_intr (struct process, M5-b)");
    }
}

/// `profil(2)`, of whose arguments the checks read only `scale`, a fixed point number with 16
/// bits of fraction (1.0 is 0x10000); a scale of 0 turns off profiling.
pub fn sys_profil<G: ProcGlue>(p: &Thread<G>, scale: u32) -> Result<(), Errno> {
    // Only binaries linked for profiling can do profil()
    if p.process().ps_iflags.get() & PSI_PROFILE == 0 {
        return Err(Errno::EPERM);
    }

    if scale > 1 << 16 {
        return Err(Errno::EINVAL);
    }
    if scale == 0 {
        // stopprofclock(pr): kern_clock.c's is not ported, and nothing starts profiling.
        hal::cpu::thread::need_resched_here();
        return Ok(());
    }

    // ps_prof (struct uprof): the buffer, the output directory (pr_cdir, from dirfd or the
    // current directory) and credentials, the scale and offset, then startprofclock.
    Err(unported!(
        "sys_profil: struct uprof and startprofclock (subr_prof.c, kern_clock.c)"
    ))
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use std::boxed::Box;

    use super::*;
    use crate::proc::Process;

    crate::test_file_glue!(Pf, Pg);
    crate::test_proc_glue!(Pg, Pf);

    /// `profil(2)`'s checks in the C's order: the binary first, then the scale; 0 stops
    /// profiling and asks the CPU to reschedule; the rest is the visible gap.
    #[test]
    fn profil_checks_the_binary_then_the_scale() {
        crate::testutil::install();
        let pr: &'static Process<Pg> = Box::leak(Box::new(Process::new(1)));
        let p: &'static Thread<Pg> = Box::leak(Box::new(Thread::new_static(pr)));
        let cpu = hal::cpu::curcpu();
        cpu.set_want_resched(0);

        for scale in [0, 1, 1 << 16, (1 << 16) + 1] {
            assert_eq!(sys_profil(p, scale), Err(Errno::EPERM), "scale {scale:#x}");
        }
        pr.ps_iflags.set(PSI_PROFILE);
        for scale in [(1 << 16) + 1, u32::MAX] {
            assert_eq!(sys_profil(p, scale), Err(Errno::EINVAL), "scale {scale:#x}");
        }
        for scale in [1, 1 << 16] {
            assert_eq!(sys_profil(p, scale), Err(Errno::ENOSYS), "scale {scale:#x}");
        }
        assert_eq!(cpu.want_resched(), 0);

        assert_eq!(sys_profil(p, 0), Ok(()));
        assert_eq!(cpu.want_resched(), 1);
        cpu.set_want_resched(0);
    }
}
/* </TESTS> */
