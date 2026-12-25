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
 * Copyright (c) 1994 Christopher G. Demetriou
 * Copyright (c) 1993 Theo de Raadt
 * Copyright (c) 1992, 1993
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
 *	@(#)exec.h	8.3 (Berkeley) 1/21/94
 */
/* </LICENSES> */

/* <CODE> */
//! `<sys/exec.h>`'s one structure userland reads: `struct ps_strings`, at the top of every
//! process's stack. The rest of the header is the kernel's (`kernel::proc::exec`).
//!
//! Upstream: sys/sys/exec.h @ 3ce1f3f79392
//! LZ: sys/sys/exec.rs@e8249449d905
//!
//! ## Redesign
//! - N8.9b: `AbiPod` through [`crate::abi_pod!`]: the four bytes the C compiler leaves after
//!   each `int` are members, so the structure is copied out as the bytes it is and those
//!   bytes are zero (LZ's `to_bytes` built them by hand).
//! - N9.0.7: `c_abi!` binds every public item to its C name, and `crate::check` holds its value
//!   or layout to the header's in every build.

crate::c_abi! {
    after "sys/types.h";
    struct ps_strings = PsStrings;
}

/// `struct ps_strings`: the array of argument and environment strings a process starts with,
/// at `ps_strings`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PsStrings {
    /// `ps_argvstr`: first of 0 or more argument strings.
    pub ps_argvstr: usize,
    /// `ps_nargvstr`: the number of argument strings.
    pub ps_nargvstr: i32,
    /// The hole after `ps_nargvstr`, zero.
    pub _pad0: u32,
    /// `ps_envstr`: first of 0 or more environment strings.
    pub ps_envstr: usize,
    /// `ps_nenvstr`: the number of environment strings.
    pub ps_nenvstr: i32,
    /// The hole after `ps_nenvstr`, zero.
    pub _pad1: u32,
}

crate::abi_pod!(PsStrings {
    ps_argvstr: usize,
    ps_nargvstr: i32,
    _pad0: u32,
    ps_envstr: usize,
    ps_nenvstr: i32,
    _pad1: u32,
});

const _: () = {
    assert!(size_of::<PsStrings>() == 32);
    assert!(core::mem::offset_of!(PsStrings, ps_envstr) == 16);
};
/* </CODE> */
