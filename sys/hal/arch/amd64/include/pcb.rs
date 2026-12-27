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
 * Copyright (c) 1998 The NetBSD Foundation, Inc.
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
 * William Jolitz.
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
 *	@(#)pcb.h	5.10 (Berkeley) 5/12/91
 */
/* </LICENSES> */

/* <CODE> */
//! amd64 `<machine/pcb.h>`: the process control block.
//!
//! Upstream: sys/arch/amd64/include/pcb.h @ 3ce1f3f79392
//! LZ: sys/arch/amd64/include/pcb.rs@e8249449d905
//!
//! ## Deviations
//! - `pcb_savefpu` is the bytes of the C's `struct savefpu`, as words: its members, and
//!   `reset_segs`, come with who uses them (N10.4.6, N10.4.11).
//!
//! ## Redesign
//! - The fields are cells, the save area's words too, so a copy needs no `unsafe` and the
//!   structure no promise of its own: it is reached only through the running thread's u-area
//!   (`switch.rs`).
//! - Three members after the C's, `hal`'s own, as arm64's (U28): the debugger's recoverable
//!   call's checkpoint, the interrupt depth it started at and the fault it ended with
//!   (`trap.rs`). Zero bytes are none, as a fresh u-area is, and a fork gives its child none.

use core::cell::Cell;
use core::ptr;

use crate::arch::amd64::trap::db_fault_target;
use crate::vm::pmap::Pmap;

/// `sizeof(struct savefpu)`, in words: `fxsave`'s 512 bytes, the `xsave` header's 64, the upper
/// halves of the sixteen `%ymm` and 1,856 bytes for the components after them.
const SAVEFPU_WORDS: usize = (512 + 64 + 256 + 1856) / size_of::<u64>();

/// `struct pcb`. Please note that the `pcb_savefpu` field in struct below must be on a
/// 64-byte boundary.
#[repr(C, align(64))]
pub struct Pcb {
    /// `pcb_savefpu`: floating point state.
    pub pcb_savefpu: [Cell<u64>; SAVEFPU_WORDS],
    /// `pcb_cr3`.
    pub pcb_cr3: Cell<u64>,
    /// `pcb_rsp`.
    pub pcb_rsp: Cell<u64>,
    /// `pcb_rbp`.
    pub pcb_rbp: Cell<u64>,
    /// `pcb_kstack`: kernel stack address.
    pub pcb_kstack: Cell<u64>,
    /// `pcb_fsbase`: per-thread offset: %fs.
    pub pcb_fsbase: Cell<u64>,
    /// `pcb_onfault`: copyin/out fault recovery.
    pub pcb_onfault: Cell<usize>,
    /// `pcb_pmap`: back pointer to our pmap.
    pub pcb_pmap: Cell<*const Pmap>,
    /// `hal`'s, not the C's: the checkpoint of this thread's innermost live debugger's call, the
    /// address of the trampoline's frame on its stack, 0 for none.
    pub(crate) db_link: Cell<usize>,
    /// `hal`'s: the `ci_idepth` that call started at, the depth its fault target is good for.
    pub(crate) db_idepth: Cell<u32>,
    /// `hal`'s: the fault that call ended with, as `trap.rs`'s words; the first 0 for none.
    pub(crate) db_fault: Cell<[u64; 5]>,
}

impl Pcb {
    /// An all-zero pcb.
    pub const fn new() -> Self {
        Self {
            pcb_savefpu: [const { Cell::new(0) }; SAVEFPU_WORDS],
            pcb_cr3: Cell::new(0),
            pcb_rsp: Cell::new(0),
            pcb_rbp: Cell::new(0),
            pcb_kstack: Cell::new(0),
            pcb_fsbase: Cell::new(0),
            pcb_onfault: Cell::new(0),
            pcb_pmap: Cell::new(ptr::null()),
            db_link: Cell::new(0),
            db_idepth: Cell::new(0),
            db_fault: Cell::new([0; 5]),
        }
    }

    /// `*pcb = *pcb1`: copies the whole block (`cpu_fork`), but the debugger's call: its
    /// checkpoint is on the parent's stack, so the child has neither it nor its fault target.
    pub fn copy_from(&self, other: &Pcb) {
        for (to, from) in self.pcb_savefpu.iter().zip(&other.pcb_savefpu) {
            to.set(from.get());
        }
        self.pcb_cr3.set(other.pcb_cr3.get());
        self.pcb_rsp.set(other.pcb_rsp.get());
        self.pcb_rbp.set(other.pcb_rbp.get());
        self.pcb_kstack.set(other.pcb_kstack.get());
        self.pcb_fsbase.set(other.pcb_fsbase.get());
        let onfault = other.pcb_onfault.get();
        self.pcb_onfault.set(if onfault == db_fault_target() {
            0
        } else {
            onfault
        });
        self.pcb_pmap.set(other.pcb_pmap.get());
        self.db_link.set(0);
        self.db_idepth.set(0);
        self.db_fault.set([0; 5]);
    }
}

impl Default for Pcb {
    fn default() -> Self {
        Self::new()
    }
}

const _: () = {
    assert!(core::mem::offset_of!(Pcb, pcb_savefpu) == 0);
    assert!(SAVEFPU_WORDS * size_of::<u64>() == 2688 && align_of::<Pcb>() == 64);
};
/* </CODE> */
