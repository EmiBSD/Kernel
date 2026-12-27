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
//! amd64's system call convention: the ABI's half of `trap.c`'s `syscall`, from the number on, and
//! what `child_return`'s two frame writes write.
//!
//! Upstream: sys/arch/amd64/amd64/trap.c @ 3ce1f3f79392
//! LZ: sys/arch/amd64/amd64/trap.rs@e8249449d905
//!
//! libc loads the number into `rax` and the arguments into `rdi`, `rsi`, `rdx`, `r10`, `r8` and
//! `r9` (the C function call's registers but for the fourth: `syscall` puts the return address in
//! `rcx`) and executes `syscall`; `hal`'s entry counts the call and hands the registers here as a
//! `hal::syscall::UserRegs`. [`svc`] reads them, runs the table's entry
//! ([`crate::sysent::dispatch`]), writes the result as the C's switch does (`rax` and the carry
//! clear; an errno in `rax` and the carry set; the pc back to the `syscall` for `ERESTART`;
//! nothing for `EJUSTRETURN`, whose call rewrote the frame itself) and only then calls
//! `mi_syscall_return` (`kernel::api::syscall_return`), whose `userret` may save the frame for a
//! signal. [`CHILD_RETURN`] is a forked child's `fork` return of 0, carry clear.
//!
//! The number is `rax` whole (`register_t code = frame->tf_rax`, `trap.c:781`): one whose high
//! half is not zero is out of range, `ENOSYS`, where arm64's entry reads the low half alone.
//!
//! ## Redesign
//! - As arm64's (`arch/arm64.rs`, decisions 53 and 56): the convention is here, out of LZ's
//!   `syscall`, which keeps the machine's half in `hal`; the frame is reached only through
//!   `UserRegs`; a number without an entry is [`crate::sysent::dispatch`]'s to refuse, the C's
//!   `goto bad`; and `child_return`'s writes are the constant [`CHILD_RETURN`].

use hal::syscall::{ChildReturn, Gpr, Register, Rval, SysResult, UserRegs};
use sysdefs::base::errno::Errno;

use crate::sysent::{SYSENT, Sysent, dispatch};

/// `ERESTART` as a system call's result carries it.
const ERESTART: i32 = Errno::ERESTART.as_i32();
/// `EJUSTRETURN` as a system call's result carries it.
const EJUSTRETURN: i32 = Errno::EJUSTRETURN.as_i32();

/// `syscall` from the number on: the system call the registers name, over `sysent[]`, its result
/// written, then `mi_syscall_return`. The ABI's one entry function: the crate `entry` calls it on
/// a system call's trap (decision 56), nothing registers it.
pub fn svc(regs: &UserRegs) {
    let (nr, error, rval) = call(&SYSENT, regs);
    kernel::api::syscall_return(nr, error, &rval);
}

/// The call and its writes over `table`: the number (`rax`) and the six arguments read, the entry
/// run, the result written as the C's switch writes it. Returns what `mi_syscall_return` takes:
/// the number, the result and the return registers.
pub fn call(table: &[Sysent], regs: &UserRegs) -> (Register, SysResult, Rval) {
    let [rdi, rsi, rdx, r10, r8, r9, nr] = regs.gprs([
        Gpr::Rdi,
        Gpr::Rsi,
        Gpr::Rdx,
        Gpr::R10,
        Gpr::R8,
        Gpr::R9,
        Gpr::Rax,
    ]);
    let mut rval: Rval = [0, 0];
    let error = dispatch(table, nr, &[rdi, rsi, rdx, r10, r8, r9], &mut rval);
    match error {
        Ok(()) => regs.set_return(Gpr::Rax, rval[0], false),
        // Back up over the syscall instruction.
        Err(ERESTART) => regs.restart(),
        // nothing to do
        Err(EJUSTRETURN) => {}
        Err(e) => regs.set_return(Gpr::Rax, e as Register, true),
    }
    (nr, error, rval)
}

/// `child_return`'s frame writes: a forked child's `fork` returns 0 in `rax`, carry clear
/// (`tf_rax = 0`, `tf_rflags &= ~PSL_C`).
pub const CHILD_RETURN: ChildReturn = ChildReturn {
    reg: Gpr::Rax,
    value: 0,
    error: false,
};
/* </CODE> */
