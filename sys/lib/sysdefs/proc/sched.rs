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
 * Copyright (c) 1999 The NetBSD Foundation, Inc.
 * All rights reserved.
 *
 * This code is derived from software contributed to The NetBSD Foundation
 * by Ross Harvey.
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
 * Copyright (c) 1982, 1986, 1991, 1993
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
 *	@(#)kern_clock.c	8.5 (Berkeley) 1/21/94
 */
/* </LICENSES> */

/* <CODE> */
//! `<sys/sched.h>`'s part userland sees: the CPU states (`CP_*`), which index
//! `kern.cp_time`'s and `kern.cp_time2`'s arrays, and `struct cpustats` (`kern.cpustats`).
//!
//! Upstream: sys/sys/sched.h @ 3ce1f3f79392
//! LZ: sys/sys/sched.rs@e8249449d905
//!
//! The rest of the header is under `_KERNEL`: `struct schedstate_percpu` and its flags are the
//! kernel's (`kernel::sched`, `hal::sync::smr`) and, until N9.5, `bsd`'s `sys/sched.rs`, which
//! re-exports the names of this module.
//!
//! ## Redesign
//! - N9.0.1: the user-visible half of LZ's header, moved out of `bsd` before it is deleted.
//!   `Cpustats` is `AbiPod` beside its definition (it was declared so in `bsd`'s
//!   `sys/sysctl.rs`); the names, types and values are LZ's.
//! - N9.0.7: `c_abi!` binds every public item to its C name, and `crate::check` holds its value
//!   or layout to the header's in every build.

crate::c_abi! {
    after "sys/types.h";
    struct cpustats = Cpustats;
}

/// `CP_USER`.
pub const CP_USER: usize = 0;
/// `CP_NICE`.
pub const CP_NICE: usize = 1;
/// `CP_SYS`.
pub const CP_SYS: usize = 2;
/// `CP_SPIN`.
pub const CP_SPIN: usize = 3;
/// `CP_INTR`.
pub const CP_INTR: usize = 4;
/// `CP_IDLE`.
pub const CP_IDLE: usize = 5;
/// `CPUSTATES`: how many states there are.
pub const CPUSTATES: usize = 6;

/// `CPUSTATS_ONLINE`: CPU is schedulable.
pub const CPUSTATS_ONLINE: u64 = 0x0001;

/// `struct cpustats`: what `kern.cpustats` copies out.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Cpustats {
    /// `cs_time`: CPU state statistics.
    pub cs_time: [u64; CPUSTATES],
    /// `cs_flags`: `CPUSTATS_*`.
    pub cs_flags: u64,
}

crate::abi_pod!(Cpustats {
    cs_time: [u64; CPUSTATES],
    cs_flags: u64,
});
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cpustats_has_the_c_layout() {
        use core::mem::offset_of;
        assert_eq!((size_of::<Cpustats>(), align_of::<Cpustats>()), (56, 8));
        assert_eq!(offset_of!(Cpustats, cs_time), 0);
        assert_eq!(offset_of!(Cpustats, cs_flags), 48);
    }

    #[test]
    #[ignore = "needs OPENBSD_SRC (just test-ref)"]
    fn values_match_the_c_header() {
        use crate::base::reftest::{assert_complete, assert_defines, defines};
        let defs = defines("sys/sys/sched.h");
        let cp = assert_defines!(defs; CP_USER, CP_NICE, CP_SYS, CP_SPIN, CP_INTR, CP_IDLE);
        assert_complete(&defs, "CP_", &cp);
        assert_defines!(defs; CPUSTATES, CPUSTATS_ONLINE);
    }
}
/* </TESTS> */
