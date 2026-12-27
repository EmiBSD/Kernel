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
//! A trap from user mode on amd64, as `hal`'s entry stubs hand it to the image (decision 56):
//! the token of the frame they saved and the way the CPU came in.
//!
//! Upstream: sys/arch/amd64/amd64/trap.c @ 3ce1f3f79392
//! LZ: sys/arch/amd64/amd64/trap.rs@e8249449d905
//!
//! ## Redesign
//! - arm64's file of this name is the shape: the stub calls the one symbol of `entry` with an
//!   [`Arrival`] and a [`UserVector`], and gets back the exit token. amd64 has more ways in:
//!   the `syscall` instruction is one of its own, and three vectors have their own stacks
//!   (the interrupt stack table).
//!
//! ## Deviations
//! - The types are what the entry will use; no stub makes an `Arrival` yet, and what one can
//!   do is a panic that names its step (N10.4.11).

use super::syscall::UserRegs;
use super::trap::UserFrame;
use crate::assert::hal_panic;
use crate::cpu::usertrap::UserExit;

/// A trap from user mode, not classified yet: the frame its stub saved. Made by the stubs alone.
#[repr(transparent)]
pub struct Arrival(#[allow(dead_code, reason = "N10.4.11's stubs make one")] UserFrame);

/// How the CPU entered the kernel.
#[repr(u64)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UserVector {
    /// The `syscall` instruction (`Xsyscall`).
    Syscall = 0,
    /// An exception (`alltraps`), whose number the frame has.
    Trap = 1,
    /// A device's or another CPU's interrupt.
    Intr = 2,
    /// The non-maskable interrupt, on its own stack.
    Nmi = 3,
    /// A double fault, on its own stack.
    DoubleFault = 4,
    /// A machine check, on its own stack.
    MachineCheck = 5,
}

/// The type of the image's trap function, which the stubs assume.
pub type UserTrapFn = extern "C" fn(Arrival, UserVector) -> UserExit;

/// An exception from user mode under way: its frame is the running thread's.
pub struct SyncTrap(#[allow(dead_code, reason = "N10.4.11's `begin` makes one")] UserFrame);

/// What the CPU said of the exception.
#[derive(Clone, Copy, Debug)]
pub struct Syndrome {
    /// `tf_trapno`: a `T_*` of `<machine/trap.h>`.
    pub trapno: u32,
    /// `tf_err`.
    pub err: u64,
    /// `%cr2`.
    pub cr2: u64,
}

impl Arrival {
    /// `usertrap()`'s and `syscall()`'s prologue.
    pub fn begin(self) -> (SyncTrap, Syndrome) {
        hal_panic(format_args!("amd64 gap N10.4.11: usertrap's prologue"))
    }

    /// An interrupt taken in user mode.
    pub fn intr(self) {
        hal_panic(format_args!(
            "amd64 gap N10.4.11: an interrupt from user mode"
        ))
    }

    /// A non-maskable interrupt taken in user mode.
    pub fn nmi(self) {
        hal_panic(format_args!("amd64 gap N10.4.11: an NMI from user mode"))
    }

    /// A double fault that user mode was the origin of.
    pub fn double_fault(self) -> ! {
        hal_panic(format_args!(
            "amd64 gap N10.4.11: a double fault from user mode"
        ))
    }

    /// A machine check taken in user mode.
    pub fn machine_check(self) -> ! {
        hal_panic(format_args!(
            "amd64 gap N10.4.11: a machine check from user mode"
        ))
    }
}

impl SyncTrap {
    /// The registers of a system call, for the ABI's handler.
    pub fn svc(self) -> UserRegs {
        hal_panic(format_args!("amd64 gap N10.4.11: syscall's prologue"))
    }
}
/* </CODE> */
