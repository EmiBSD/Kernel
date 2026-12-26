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
 * Copyright (c) 1986, 1989, 1991, 1993
 *	The Regents of the University of California.  All rights reserved.
 * (c) UNIX System Laboratories, Inc.
 * All or some portions of this file are derived from material licensed
 * to the University of California by American Telephone and Telegraph
 * Co. or Unix System Laboratories, Inc. and are reproduced herein with
 * the permission of UNIX System Laboratories, Inc.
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
 *	@(#)proc.h	8.8 (Berkeley) 1/21/94
 */
/* </LICENSES> */

/* <CODE> */
//! `<sys/proc.h>`: the flags and states of processes and threads that `ps(1)` and `top(1)` read
//! through `kern.proc`, and the clock hits a `struct tusage` counts apart.
//!
//! Upstream: sys/sys/proc.h @ 3ce1f3f79392
//! LZ: sys/sys/proc.rs@e8249449d905
//!
//! `struct process`, `struct proc` and what the header keeps for the kernel (`PID_MAX`,
//! `TID_MASK`, `FORK_*`, `SINGLE_*`, ...) are `kernel::proc`'s.
//!
//! ## Redesign
//! - N9.0.10b: moved from `kernel::proc` into `sysdefs` (decision 54), values unchanged; the
//!   thread states had three definitions (`hal`'s switch and `kernel::vm::meter` had theirs). A
//!   constant has the type of the field it is written to: `ps_flags` an `unsigned int`,
//!   `p_flag` an `int`, `p_stat` a `char`.
//! - N9.0.10b: the base of [`PS_BITS`] and [`P_BITS`] is the header's `"\20"`, 16 in octal; LZ
//!   wrote 32. Their one reader in the C, ddb's `proc_printit`, is a stub here.
//! - `c_abi!` binds every public item to its C name, and `crate::check` holds its value to the
//!   header's in every build.
//! - N9.0.11: `PSI_*` and `BOGO_PC`, which the header shows a program that defines
//!   `__need_process`, from `kernel::proc` and `kernel::vm::proc` (two definitions of the
//!   second), values and types unchanged.

use crate::base::types::Pid;

crate::c_abi! {
    // What kvm(3) and pstat(8) define to see `struct process`, with `PSI_*` and `BOGO_PC`.
    defines "__need_process";
    after "sys/param.h";
}

/// `TU_UTICKS`: statclock hits in user mode.
pub const TU_UTICKS: usize = 0;
/// `TU_STICKS`: statclock hits in system mode.
pub const TU_STICKS: usize = 1;
/// `TU_ITICKS`: statclock hits processing intr.
pub const TU_ITICKS: usize = 2;
/// `TU_TICKS_COUNT`.
pub const TU_TICKS_COUNT: usize = 3;

/// `PS_CONTROLT`: has a controlling terminal.
pub const PS_CONTROLT: u32 = 0x0000_0001;
/// `PS_EXEC`: process called exec.
pub const PS_EXEC: u32 = 0x0000_0002;
/// `PS_INEXEC`: process is doing an exec right now.
pub const PS_INEXEC: u32 = 0x0000_0004;
/// `PS_EXITING`: process is exiting.
pub const PS_EXITING: u32 = 0x0000_0008;
/// `PS_SUGID`: had set id privs since last exec.
pub const PS_SUGID: u32 = 0x0000_0010;
/// `PS_SUGIDEXEC`: last execve() was set[ug]id.
pub const PS_SUGIDEXEC: u32 = 0x0000_0020;
/// `PS_PPWAIT`: parent waits for exec/exit.
pub const PS_PPWAIT: u32 = 0x0000_0040;
/// `PS_ISPWAIT`: is parent of PPWAIT child.
pub const PS_ISPWAIT: u32 = 0x0000_0080;
/// `PS_PROFIL`: has started profiling.
pub const PS_PROFIL: u32 = 0x0000_0100;
/// `PS_TRACED`: being ptraced.
pub const PS_TRACED: u32 = 0x0000_0200;
/// `PS_WAITED`: stopped proc was waited for.
pub const PS_WAITED: u32 = 0x0000_0400;
/// `PS_COREDUMP`: busy coredumping.
pub const PS_COREDUMP: u32 = 0x0000_0800;
/// `PS_SINGLEEXIT`: other threads must die.
pub const PS_SINGLEEXIT: u32 = 0x0000_1000;
/// `PS_SINGLEUNWIND`: other threads must unwind.
pub const PS_SINGLEUNWIND: u32 = 0x0000_2000;
/// `PS_NOZOMBIE`: no signal or zombie at exit.
pub const PS_NOZOMBIE: u32 = 0x0000_4000;
/// `PS_STOPPING`: just stopped, need sig to parent.
pub const PS_STOPPING: u32 = 0x0000_8000;
/// `PS_SYSTEM`: no sigs, stats or swapping.
pub const PS_SYSTEM: u32 = 0x0001_0000;
/// `PS_EMBRYO`: new process, not yet fledged.
pub const PS_EMBRYO: u32 = 0x0002_0000;
/// `PS_ZOMBIE`: dead and ready to be waited for.
pub const PS_ZOMBIE: u32 = 0x0004_0000;
/// `PS_NOBROADCASTKILL`: process excluded from kill -1.
pub const PS_NOBROADCASTKILL: u32 = 0x0008_0000;
/// `PS_PLEDGE`: has called pledge(2).
pub const PS_PLEDGE: u32 = 0x0010_0000;
/// `PS_EXECPLEDGE`: has exec pledges.
pub const PS_EXECPLEDGE: u32 = 0x0040_0000;
/// `PS_ORPHAN`: process is on an orphan list.
pub const PS_ORPHAN: u32 = 0x0080_0000;
/// `PS_CHROOT`: process is chrooted.
pub const PS_CHROOT: u32 = 0x0100_0000;
/// `PS_ITIMER`: virtual interval timers running.
pub const PS_ITIMER: u32 = 0x0400_0000;
/// `PS_WAITEVENT`: wait(2) event pending.
pub const PS_WAITEVENT: u32 = 0x1000_0000;
/// `PS_CONTINUED`: continued proc not yet waited for.
pub const PS_CONTINUED: u32 = 0x2000_0000;
/// `PS_STOPPED`: stopped process.
pub const PS_STOPPED: u32 = 0x4000_0000;
/// `PS_TRAPPED`: stopped due to tracing event.
pub const PS_TRAPPED: u32 = 0x8000_0000;

/// `PS_BITS`: the `%b` format of `ps_flags`: the base, then each flag's bit and name.
pub const PS_BITS: &[u8] =
    b"\x10\x01CONTROLT\x02EXEC\x03INEXEC\x04EXITING\x05SUGID\x06SUGIDEXEC\x07PPWAIT\
    \x08ISPWAIT\x09PROFIL\x0aTRACED\x0bWAITED\x0cCOREDUMP\x0dSINGLEEXIT\x0eSINGLEUNWIND\
    \x0fNOZOMBIE\x10STOPPING\x11SYSTEM\x12EMBRYO\x13ZOMBIE\x14NOBROADCASTKILL\x15PLEDGE\
    \x17EXECPLEDGE\x18ORPHAN\x19CHROOT\x1bITIMER\x1dWAITEVENT\x1eCONTINUED\x1fSTOPPED\
    \x20TRAPPED";

/// `PS_FLAGS_INHERITED_ON_FORK`.
pub const PS_FLAGS_INHERITED_ON_FORK: u32 =
    PS_SUGID | PS_SUGIDEXEC | PS_PLEDGE | PS_EXECPLEDGE | PS_CHROOT;

// Flags set at exec time (`ps_iflags`).

/// `PSI_WXNEEDED`: process allowed to violate W^X (`ps_iflags`).
pub const PSI_WXNEEDED: u16 = 0x0001;
/// `PSI_NOBTCFI`: no Branch Target CFI.
pub const PSI_NOBTCFI: u16 = 0x0002;
/// `PSI_PROFILE`: linked with -pg: allow profile(2).
pub const PSI_PROFILE: u16 = 0x0004;

/// `BOGO_PC`: an address that can't be in userspace or kernelspace (`ps_kbind_addr`).
pub const BOGO_PC: usize = usize::MAX;

/// `SIDL`: thread being created by fork.
pub const SIDL: u8 = 1;
/// `SRUN`: currently runnable.
pub const SRUN: u8 = 2;
/// `SSLEEP`: sleeping on an address.
pub const SSLEEP: u8 = 3;
/// `SSTOP`: debugging or suspension.
pub const SSTOP: u8 = 4;
/// `SZOMB`: unused.
pub const SZOMB: u8 = 5;
/// `SDEAD`: thread is almost gone.
pub const SDEAD: u8 = 6;
/// `SONPROC`: thread is currently on a CPU.
pub const SONPROC: u8 = 7;

/// `P_INKTR`: in a ktrace op, don't recurse.
pub const P_INKTR: i32 = 0x0000_0001;
/// `P_PROFPEND`: SIGPROF needs to be posted.
pub const P_PROFPEND: i32 = 0x0000_0002;
/// `P_ALRMPEND`: SIGVTALRM needs to be posted.
pub const P_ALRMPEND: i32 = 0x0000_0004;
/// `P_SIGSUSPEND`: need to restore before-suspend mask.
pub const P_SIGSUSPEND: i32 = 0x0000_0008;
/// `P_CANTSLEEP`: insomniac thread.
pub const P_CANTSLEEP: i32 = 0x0000_0010;
/// `P_INSCHED`: switching scheduler state.
pub const P_INSCHED: i32 = 0x0000_0020;
/// `P_SINTR`: sleep is interruptible.
pub const P_SINTR: i32 = 0x0000_0080;
/// `P_SYSTEM`: no sigs, stats or swapping.
pub const P_SYSTEM: i32 = 0x0000_0200;
/// `P_TIMEOUT`: timing out during sleep.
pub const P_TIMEOUT: i32 = 0x0000_0400;
/// `P_TIMEOUTRAN`: timeout handler has finished.
pub const P_TIMEOUTRAN: i32 = 0x0000_0800;
/// `P_TRACESINGLE`: ptrace: keep single threaded.
pub const P_TRACESINGLE: i32 = 0x0000_1000;
/// `P_WEXIT`: working on exiting.
pub const P_WEXIT: i32 = 0x0000_2000;
/// `P_OWEUPC`: owe proc an addupc() at next ast.
pub const P_OWEUPC: i32 = 0x0000_8000;
/// `P_SUSPSINGLE`: need to stop for single threading.
pub const P_SUSPSINGLE: i32 = 0x0008_0000;
/// `P_THREAD`: only a thread, not a real process.
pub const P_THREAD: i32 = 0x0400_0000;
/// `P_SUSPSIG`: stopped from signal.
pub const P_SUSPSIG: i32 = 0x0800_0000;
/// `P_CPUPEG`: do not move to another cpu.
pub const P_CPUPEG: i32 = 0x4000_0000;

/// `P_BITS`: the `%b` format of `p_flag`.
pub const P_BITS: &[u8] =
    b"\x10\x01INKTR\x02PROFPEND\x03ALRMPEND\x04SIGSUSPEND\x05CANTSLEEP\x06INSCHED\x08SINTR\
    \x0aSYSTEM\x0bTIMEOUT\x0cTIMEOUTRAN\x0dTRACESINGLE\x0eWEXIT\x10OWEUPC\x14SUSPSINGLE\
    \x1bTHREAD\x1cSUSPSIG\x1fCPUPEG";

/// `THREAD_PID_OFFSET`.
pub const THREAD_PID_OFFSET: Pid = 100_000;
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;

    /// The flags are bits of their own; the inherited ones are some of them.
    #[test]
    fn each_flag_is_a_bit_of_its_own() {
        let ps = [
            PS_CONTROLT,
            PS_EXEC,
            PS_INEXEC,
            PS_EXITING,
            PS_SUGID,
            PS_SUGIDEXEC,
            PS_PPWAIT,
            PS_ISPWAIT,
            PS_PROFIL,
            PS_TRACED,
            PS_WAITED,
            PS_COREDUMP,
            PS_SINGLEEXIT,
            PS_SINGLEUNWIND,
            PS_NOZOMBIE,
            PS_STOPPING,
            PS_SYSTEM,
            PS_EMBRYO,
            PS_ZOMBIE,
            PS_NOBROADCASTKILL,
            PS_PLEDGE,
            PS_EXECPLEDGE,
            PS_ORPHAN,
            PS_CHROOT,
            PS_ITIMER,
            PS_WAITEVENT,
            PS_CONTINUED,
            PS_STOPPED,
            PS_TRAPPED,
        ];
        assert!(ps.iter().all(|b| b.is_power_of_two()));
        let all = ps.iter().fold(0, |a, b| a | b);
        assert_eq!(all.count_ones() as usize, ps.len());
        assert_eq!(PS_FLAGS_INHERITED_ON_FORK & !all, 0);
        let p = [
            P_INKTR,
            P_PROFPEND,
            P_ALRMPEND,
            P_SIGSUSPEND,
            P_CANTSLEEP,
            P_INSCHED,
            P_SINTR,
            P_SYSTEM,
            P_TIMEOUT,
            P_TIMEOUTRAN,
            P_TRACESINGLE,
            P_WEXIT,
            P_OWEUPC,
            P_SUSPSINGLE,
            P_THREAD,
            P_SUSPSIG,
            P_CPUPEG,
        ];
        assert!(p.iter().all(|b| b.count_ones() == 1));
        let all = p.iter().fold(0, |a, b| a | b);
        assert_eq!(all.count_ones() as usize, p.len());
    }

    /// The names a `%b` format gives the bits set in `v`, as `kprintf` reads it: the base, then
    /// for each bit its number from 1 and its name.
    fn names(bits: &[u8], v: u32) -> std::vec::Vec<&str> {
        assert_eq!(bits[0], 16, "printed in hexadecimal");
        let mut out = std::vec::Vec::new();
        let mut rest = &bits[1..];
        while let [bit, tail @ ..] = rest {
            let end = tail.iter().position(|&c| c <= 32).unwrap_or(tail.len());
            if v & (1 << (bit - 1)) != 0 {
                out.push(core::str::from_utf8(&tail[..end]).unwrap());
            }
            rest = &tail[end..];
        }
        out
    }

    #[test]
    fn the_formats_name_the_flags() {
        assert_eq!(names(PS_BITS, PS_CONTROLT), ["CONTROLT"]);
        assert_eq!(
            names(
                PS_BITS,
                PS_ISPWAIT | PS_COREDUMP | PS_EXECPLEDGE | PS_TRAPPED
            ),
            ["ISPWAIT", "COREDUMP", "EXECPLEDGE", "TRAPPED"]
        );
        assert_eq!(names(PS_BITS, u32::MAX).len(), 29);
        assert_eq!(
            names(P_BITS, (P_INKTR | P_SINTR | P_SYSTEM | P_CPUPEG) as u32),
            ["INKTR", "SINTR", "SYSTEM", "CPUPEG"]
        );
        assert_eq!(names(P_BITS, u32::MAX).len(), 17);
    }

    #[test]
    fn the_states_are_numbered_from_one() {
        assert_eq!(
            [SIDL, SRUN, SSLEEP, SSTOP, SZOMB, SDEAD, SONPROC],
            [1, 2, 3, 4, 5, 6, 7]
        );
    }
}
/* </TESTS> */
