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
//! A trap from user mode, classified: which way the CPU came in, and where that goes. Behind the
//! one function `hal`'s stubs call (`entry_user_trap`, the file `arch/trap.rs`), with the frame
//! they saved as a `hal::arch::amd64::usertrap::Arrival`.
//!
//! Upstream: sys/arch/amd64/amd64/trap.c @ 3ce1f3f79392
//! LZ: sys/arch/amd64/amd64/trap.rs@e8249449d905
//!
//! **The lock** (docs/ENTRY.md, section 5, R6): the match is closed and fixed when the kernel is
//! built, six arms and no default (the vector is `hal`'s enum, one value for each kind of stub).
//! The `syscall` instruction goes to the ABI's one entry function, with the registers
//! `kernel::trap::svc` hands out; an exception to `kernel::trap::usertrap`, the C's `usertrap`,
//! which chooses by the trap's number as the C's `switch` does; an interrupt to `hal` (the
//! `Arrival`'s `intr`); a non-maskable interrupt, a double fault and a machine check to
//! `kernel::trap::{nmi, double_fault, machine_check}`. No table, no function pointer, no
//! registration.
//!
//! The exit token is the kernel's loop's, `kernel::trap::leave` after a system call or an
//! exception and `kernel::trap::exit` after an interrupt, and, of the last three, the one that
//! goes back as it came: they are on the CPU's stacks, where no AST runs.
//!
//! ## Redesign
//! - As arm64's (decisions 56 and 58): LZ's assembly called `usertrap` and `syscall` by name from
//!   each stub, `syscall` the ABI's table through a registration, and the return of each stub
//!   looped on `ast`. Here each stub calls one symbol and says which it is.
//! - amd64 has no class match: the exceptions have a vector each, so the choice by number is the
//!   kernel's `usertrap`, as in the C.

use hal::arch::amd64::usertrap::{Arrival, UserVector};
use hal::cpu::usertrap::UserExit;

/// The trap `hal`'s stubs took from user mode, after the save: the vector's destination, then the
/// exit token for the restore.
#[inline]
pub(crate) fn user_trap(a: Arrival, v: UserVector) -> UserExit {
    match v {
        UserVector::Syscall => {
            abi::arch::current::svc(&kernel::trap::svc(a));
            kernel::trap::leave()
        }
        UserVector::Trap => {
            let (t, s) = kernel::trap::begin(a);
            kernel::trap::usertrap(t, s);
            kernel::trap::leave()
        }
        UserVector::Intr => {
            a.intr();
            kernel::trap::exit()
        }
        UserVector::Nmi => kernel::trap::nmi(a),
        UserVector::DoubleFault => kernel::trap::double_fault(a),
        UserVector::MachineCheck => kernel::trap::machine_check(a),
    }
}
/* </CODE> */
