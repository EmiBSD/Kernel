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
 * Copyright (c) 1982, 1986, 1989, 1993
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
 *	@(#)kern_time.c	8.4 (Berkeley) 5/26/95
 */
/* </LICENSES> */

/* <CODE> */
//! `kern_time.c`'s ten system calls as the `sysent[]` rows that call `kernel::time`'s, and the
//! periodic `resettodr`'s start for `main`. The interval timers are `kernel::time::itimer`'s
//! since N9.5; `profil(2)`'s row (`subr_prof.c`, `kernel::time::prof`) is here with them.
//!
//! Upstream: sys/kern/kern_time.c @ 3ce1f3f79392

use hal::user::UserPtr;

use crate::sys::errno::Errno;
use crate::sys::proc::Proc;
use crate::sys::syscallargs::{
    SysAdjfreqArgs, SysAdjtimeArgs, SysClockGetresArgs, SysClockGettimeArgs, SysClockSettimeArgs,
    SysGetitimerArgs, SysGettimeofdayArgs, SysNanosleepArgs, SysProfilArgs, SysSetitimerArgs,
    SysSettimeofdayArgs,
};
use crate::sys::systm::{SysArgs, sysargs};
use crate::sys::types::Register;

/// `clock_gettime(2)`'s `sysent[]` row: the kernel's ([`kernel::time::sys_clock_gettime`]).
pub fn sys_clock_gettime(p: &Proc, v: &SysArgs, _retval: &mut [Register; 2]) -> Result<(), Errno> {
    let uap: &SysClockGettimeArgs = sysargs(v);
    kernel::time::sys_clock_gettime(p, uap.clock_id.get(), UserPtr::new(uap.tp.get() as usize))
}

/// `clock_settime(2)`'s `sysent[]` row: the kernel's ([`kernel::time::sys_clock_settime`]).
pub fn sys_clock_settime(p: &Proc, v: &SysArgs, _retval: &mut [Register; 2]) -> Result<(), Errno> {
    let uap: &SysClockSettimeArgs = sysargs(v);
    kernel::time::sys_clock_settime(p, uap.clock_id.get(), UserPtr::new(uap.tp.get() as usize))
}

/// `clock_getres(2)`'s `sysent[]` row: the kernel's ([`kernel::time::sys_clock_getres`]).
pub fn sys_clock_getres(p: &Proc, v: &SysArgs, _retval: &mut [Register; 2]) -> Result<(), Errno> {
    let uap: &SysClockGetresArgs = sysargs(v);
    kernel::time::sys_clock_getres(p, uap.clock_id.get(), UserPtr::new(uap.tp.get() as usize))
}

/// `nanosleep(2)`'s `sysent[]` row: the kernel's ([`kernel::time::sys_nanosleep`]).
pub fn sys_nanosleep(p: &Proc, v: &SysArgs, _retval: &mut [Register; 2]) -> Result<(), Errno> {
    let uap: &SysNanosleepArgs = sysargs(v);
    kernel::time::sys_nanosleep(
        p,
        UserPtr::new(uap.rqtp.get() as usize),
        UserPtr::new(uap.rmtp.get() as usize),
    )
}

/// `gettimeofday(2)`'s `sysent[]` row: the kernel's ([`kernel::time::sys_gettimeofday`]).
pub fn sys_gettimeofday(p: &Proc, v: &SysArgs, _retval: &mut [Register; 2]) -> Result<(), Errno> {
    let uap: &SysGettimeofdayArgs = sysargs(v);
    kernel::time::sys_gettimeofday(
        p,
        UserPtr::new(uap.tp.get() as usize),
        UserPtr::new(uap.tzp.get() as usize),
    )
}

/// `settimeofday(2)`'s `sysent[]` row: the kernel's ([`kernel::time::sys_settimeofday`]).
pub fn sys_settimeofday(p: &Proc, v: &SysArgs, _retval: &mut [Register; 2]) -> Result<(), Errno> {
    let uap: &SysSettimeofdayArgs = sysargs(v);
    kernel::time::sys_settimeofday(
        p,
        UserPtr::new(uap.tv.get() as usize),
        UserPtr::new(uap.tzp.get() as usize),
    )
}

/// `adjfreq(2)`'s `sysent[]` row: the kernel's ([`kernel::time::sys_adjfreq`]).
pub fn sys_adjfreq(p: &Proc, v: &SysArgs, _retval: &mut [Register; 2]) -> Result<(), Errno> {
    let uap: &SysAdjfreqArgs = sysargs(v);
    kernel::time::sys_adjfreq(
        p,
        UserPtr::new(uap.freq.get() as usize),
        UserPtr::new(uap.oldfreq.get() as usize),
    )
}

/// `adjtime(2)`'s `sysent[]` row: the kernel's ([`kernel::time::sys_adjtime`]).
pub fn sys_adjtime(p: &Proc, v: &SysArgs, _retval: &mut [Register; 2]) -> Result<(), Errno> {
    let uap: &SysAdjtimeArgs = sysargs(v);
    kernel::time::sys_adjtime(
        p,
        UserPtr::new(uap.delta.get() as usize),
        UserPtr::new(uap.olddelta.get() as usize),
    )
}

/// `getitimer(2)`'s `sysent[]` row: the kernel's ([`kernel::time::sys_getitimer`]).
pub fn sys_getitimer(p: &Proc, v: &SysArgs, _retval: &mut [Register; 2]) -> Result<(), Errno> {
    let uap: &SysGetitimerArgs = sysargs(v);
    kernel::time::sys_getitimer(p, uap.which.get(), UserPtr::new(uap.itv.get() as usize))
}

/// `setitimer(2)`'s `sysent[]` row: the kernel's ([`kernel::time::sys_setitimer`]).
pub fn sys_setitimer(p: &Proc, v: &SysArgs, _retval: &mut [Register; 2]) -> Result<(), Errno> {
    let uap: &SysSetitimerArgs = sysargs(v);
    kernel::time::sys_setitimer(
        p,
        uap.which.get(),
        UserPtr::new(uap.itv.get() as usize),
        UserPtr::new(uap.oitv.get() as usize),
    )
}

/// `profil(2)`'s `sysent[]` row: the kernel's ([`kernel::time::prof::sys_profil`]).
pub fn sys_profil(p: &Proc, v: &SysArgs, _retval: &mut [Register; 2]) -> Result<(), Errno> {
    let uap: &SysProfilArgs = sysargs(v);
    kernel::time::prof::sys_profil(p, uap.scale.get())
}

/// `start_periodic_resettodr`: the kernel's.
pub fn start_periodic_resettodr() {
    kernel::time::start_periodic_resettodr();
}
/* </CODE> */
