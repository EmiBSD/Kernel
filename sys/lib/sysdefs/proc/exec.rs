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
//! `<sys/exec.h>`: `struct ps_strings`, at the top of every process's stack, which programs
//! read, the flags of the kernel's exec that the header shows them too, and the machine that a crash
//! dump is of.
//!
//! `struct exec_package` and `struct exec_vmcmd` are the kernel's insides, shown too, and have
//! shapes of their own in `kernel::proc::exec` and `kernel::proc::exec_subr`;
//! `ELF_RANDOMIZE_LIMIT`, under `_KERNEL`, is `kernel::proc::exec`'s. `EXEC_HASFD`,
//! `EXEC_HASARGL` and `EXEC_SKIPARG` have no user in the kernel.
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
//! - N9.0.11: `VMCMD_*`, `EXEC_DEFAULT_VMCMD_SETSIZE` and `EXEC_*`, from
//!   `kernel::proc::exec_subr` and `kernel::proc::exec`, values and types unchanged.
//! - N10.4.14: `MID_AMD64`, for the headers of amd64's crash dump; the other `MID_*` have no user.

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

// An exec command's flags (`struct exec_vmcmd`'s `ev_flags`).

/// `VMCMD_RELATIVE`: `ev_addr` is relative to the base entry.
pub const VMCMD_RELATIVE: u32 = 0x0001;
/// `VMCMD_BASE`: marks the base entry.
pub const VMCMD_BASE: u32 = 0x0002;
/// `VMCMD_STACK`: create with `UVM_FLAG_STACK`.
pub const VMCMD_STACK: u32 = 0x0004;
/// `VMCMD_IMMUTABLE`: immutable mapping.
pub const VMCMD_IMMUTABLE: u32 = 0x0010;
/// `VMCMD_TEXTREL`: text relocations.
pub const VMCMD_TEXTREL: u32 = 0x0020;

/// `EXEC_DEFAULT_VMCMD_SETSIZE`: the commands a set holds before it allocates.
pub const EXEC_DEFAULT_VMCMD_SETSIZE: usize = 12;

// An exec package's flags (`struct exec_package`'s `ep_flags`).

/// `EXEC_INDIR`: script handling already done.
pub const EXEC_INDIR: u32 = 0x0001;
/// `EXEC_DESTR`: destructive ops performed.
pub const EXEC_DESTR: u32 = 0x0010;
/// `EXEC_WXNEEDED`: executable will violate W^X.
pub const EXEC_WXNEEDED: u32 = 0x0020;
/// `EXEC_NOBTCFI`: no branch CFI.
pub const EXEC_NOBTCFI: u32 = 0x0040;
/// `EXEC_PROFILE`: `NT_OPENBSD_PROF`.
pub const EXEC_PROFILE: u32 = 0x0080;

/// `MID_AMD64`: amd64's `MID_MACHINE`, in the headers of a crash dump.
pub const MID_AMD64: u32 = 157;

/* </CODE> */
