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
//! A fault of the kernel's that comes back as data on amd64: what it was, the registers of its
//! trap, and the lines the C prints for it.
//!
//! Upstream: sys/arch/amd64/amd64/trap.c @ 3ce1f3f79392
//! LZ: sys/arch/amd64/amd64/trap.rs@e8249449d905
//!
//! ## Redesign
//! - What `kpageflttrap` and `kerntrap` say of a fault, as a value (arm64's `fault.rs` is the
//!   same for its own trap). `hal::cpu::trap` re-exports the types; what makes one is
//!   `trap.rs`. It prints what the C prints when a command of ddb's faults: `kpageflttrap`'s line
//!   for a user address, then `db_ktrap`'s [`db_printtrap`]. ddb says that it goes on.
//!
//! ## Deviations
//! - The C's `trap_type[]` has the name of `T_VC` at 22, and its trap is 29 (`<machine/trap.h>`),
//!   so it calls that trap unknown. Here the trap 29 has its name and 22 has none
//!   (OPENBSD_BUGS 1530).

use core::fmt;

/// The trap (`<machine/trap.h>`) of a kernel that cannot go on, in the C's words (`trap_type[]`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KernelException(pub u32);

impl KernelException {
    /// `trap_type[type]`, `None` for a trap without a name.
    pub const fn name(self) -> Option<&'static str> {
        Some(match self.0 {
            0 => "privileged instruction fault",
            1 => "breakpoint trap",
            2 => "arithmetic trap",
            3 => "reserved trap",
            4 => "protection fault",
            5 => "trace trap",
            6 => "page fault",
            7 => "alignment fault",
            8 => "integer divide fault",
            9 => "non-maskable interrupt",
            10 => "overflow trap",
            11 => "bounds check fault",
            12 => "FPU not available fault",
            13 => "double fault",
            14 => "FPU operand fetch fault",
            15 => "invalid TSS fault",
            16 => "segment not present fault",
            17 => "stack fault",
            18 => "machine check",
            19 => "SSE FP exception",
            20 => "virtualization exception",
            21 => "control protection exception",
            29 => "VMM communication exception",
            _ => return None,
        })
    }
}

impl fmt::Display for KernelException {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.name() {
            Some(name) => write!(f, "fatal {name}")?,
            None => write!(f, "unknown trap {}", self.0)?,
        }
        f.write_str(" in supervisor mode")
    }
}

/// Why the fault ended what ran.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FaultCause {
    /// A user address touched from the kernel outside a user copy (SMEP's and SMAP's).
    UserAddress {
        /// It was to be executed.
        exe: bool,
    },
    /// A page fault that `uvm_fault` refused.
    Abort,
    /// Any other trap.
    Exception(KernelException),
}

/// A fault recovered into the call it ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Faulted {
    /// Why.
    pub cause: FaultCause,
    /// `tf_trapno`.
    pub trapno: u64,
    /// `tf_err`: the error code the CPU pushed.
    pub err: u64,
    /// `%cr2`: the address of a page fault.
    pub cr2: u64,
    /// `tf_rip`: the instruction.
    pub rip: u64,
}

impl fmt::Display for Faulted {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let FaultCause::UserAddress { exe } = self.cause {
            writeln!(
                f,
                "attempt to {} user address {:#x} in supervisor mode",
                if exe { "execute" } else { "access" },
                self.cr2
            )?;
        }
        db_printtrap(f, KernelException(self.trapno as u32), self.err)
    }
}

/// `db_printtrap(type, code)` (db_interface.c:96): the trap that ddb was entered with, or took,
/// as one line of `out`.
pub fn db_printtrap(out: &mut dyn fmt::Write, kind: KernelException, code: u64) -> fmt::Result {
    match kind.name() {
        Some(name) => writeln!(out, "kernel: {name} trap, code={code:x}"),
        None => writeln!(out, "kernel: type {} trap, code={code:x}", kind.0),
    }
}
/* </CODE> */
