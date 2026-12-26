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
 * Copyright (c) 1982, 1986, 1989, 1993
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
 */
/* </LICENSES> */

/* <CODE> */
//! `<sys/param.h>` as userland sees it: the system's versions, the limits, the sizes of a
//! disk block and of a file system's, the scale of the load averages; and the machine's page
//! size for the headers of this crate.
//!
//! Upstream: sys/sys/param.h @ 3ce1f3f79392
//! LZ: sys/sys/param.rs@e8249449d905
//!
//! `PAGE_SIZE` and its two kin are `<machine/param.h>`'s, the same number on arm64, amd64 and
//! the host (`hal::vm::param` asserts the machine's equal): `ioccom.h`'s `IOCPARM_MAX` needs
//! it. What the header has only under `_KERNEL` (the priorities, `MAXPHYS`) is the kernel's,
//! where it is used, but `DEV_BSHIFT` and `FSHIFT`, names of a constant here.
//!
//! ## Redesign
//! - N9.0.1: moved out of `bsd` before it is deleted, unchanged; `_DEV_BSHIFT` came along
//!   because `dbtob` is written over it. The page size was an inline module of `base/mod.rs`.
//! - The function-like macros are `const fn`s of the C's name, as LZ had them.
//! - N9.0.10b: the kernel's copies of the limits, `NODEV`, `PZERO`, `ALIGNBYTES`, `MAXBSIZE` and
//!   `FSCALE` came here. The macros over a caller's own type (`roundup`, `setbit`, `btodb`, ...)
//!   stay functions of the modules that use them, each of its type.
//! - N9.0.7: `c_abi!` binds every public item to its C name, and `crate::check` holds its value
//!   or layout to the header's in every build.

use core::ffi::c_long;

use crate::base::syslimits::{
    _MAXCOMLEN, ARG_MAX, CHILD_MAX, LOGIN_NAME_MAX, NGROUPS_MAX, OPEN_MAX, PATH_MAX, SYMLOOP_MAX,
};
use crate::base::types::{Dev, Fixpt, Gid};

crate::c_abi! {
    after "sys/types.h";
    kernel DEV_BSHIFT, FSHIFT;
}

/// `BSD`: system version (year & month).
pub const BSD: u32 = 199306;

/// `OpenBSD`: OpenBSD version (year & month).
#[allow(non_upper_case_globals)] // OpenBSD's own spelling of its version macro
pub const OpenBSD: u32 = 202610;

/// `MAXCOMLEN`: max command name remembered, without NUL.
pub const MAXCOMLEN: usize = _MAXCOMLEN - 1;
/// `MAXINTERP`: max interpreter file name length.
pub const MAXINTERP: usize = 128;
/// `MAXLOGNAME`: max login name length with NUL.
pub const MAXLOGNAME: usize = LOGIN_NAME_MAX;
/// `MAXUPRC`: max simultaneous processes.
pub const MAXUPRC: usize = CHILD_MAX;
/// `NCARGS`: max bytes for an exec function.
pub const NCARGS: usize = ARG_MAX;
/// `NGROUPS`: max number groups.
pub const NGROUPS: usize = NGROUPS_MAX;
/// `NOFILE`: max open files per process (soft).
pub const NOFILE: usize = OPEN_MAX;
/// `NOFILE_MAX`: max open files per process (hard).
pub const NOFILE_MAX: usize = 1024;
/// `NOGROUP`: marker for empty group set member.
pub const NOGROUP: Gid = 65535;
/// `MAXHOSTNAMELEN`: max hostname length with NUL.
pub const MAXHOSTNAMELEN: usize = 256;

/// `PZERO`: the priority below which a sleep cannot be interrupted by a signal, in the
/// scale of the kernel's (`kernel::sched`, the header's part under `_KERNEL`).
pub const PZERO: i32 = 22;

/// `NODEV`: non-existent device.
pub const NODEV: Dev = -1;

/// `ALIGNBYTES` (`_ALIGNBYTES`): the bits below the strictest alignment of a data type.
pub const ALIGNBYTES: usize = size_of::<c_long>() - 1;

/// `PAGE_SHIFT`: log2 of `PAGE_SIZE`.
pub const PAGE_SHIFT: usize = 12;
/// `PAGE_SIZE`: 4096 on arm64, amd64 and the host.
pub const PAGE_SIZE: usize = 1 << PAGE_SHIFT;
/// `PAGE_MASK`: the offset bits of an address in a page.
pub const PAGE_MASK: usize = PAGE_SIZE - 1;

/// `MAXBSIZE`: the largest block of a file system's buffer.
pub const MAXBSIZE: usize = 64 * 1024;

/// `MAXPATHLEN`: the longest permissible path length after expanding symbolic links.
pub const MAXPATHLEN: usize = PATH_MAX;
/// `MAXSYMLINKS`: the most symbolic links that may be expanded in a path name.
pub const MAXSYMLINKS: usize = SYMLOOP_MAX;

/// `_FSHIFT`: bits to right of fixed binary point.
pub const _FSHIFT: u32 = 11;
/// `FSHIFT`: the kernel's name of `_FSHIFT`.
pub const FSHIFT: u32 = _FSHIFT;
/// `FSCALE`: one, as the load averages and `p_pctcpu` are scaled.
pub const FSCALE: Fixpt = 1 << _FSHIFT;

/// `_DEV_BSHIFT`: log2(DEV_BSIZE).
pub const _DEV_BSHIFT: usize = 9;

/// `DEV_BSHIFT`: log2(`DEV_BSIZE`).
pub const DEV_BSHIFT: u32 = _DEV_BSHIFT as u32;

/// `DEV_BSIZE`: the size of a disk block, `<sys/param.h>`'s `(1 << _DEV_BSHIFT)`.
pub const DEV_BSIZE: usize = 1 << _DEV_BSHIFT;

/// `dbtob(x)`: disk blocks to bytes.
pub const fn dbtob(x: usize) -> usize {
    x << _DEV_BSHIFT
}

/// `powerof2(x)`: whether `x` is a power of two. As in C, `powerof2(0)` is true.
pub const fn powerof2(x: usize) -> bool {
    (x.wrapping_sub(1) & x) == 0
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_macros_are_the_cs() {
        assert_eq!((dbtob(0), dbtob(1), dbtob(2)), (0, 512, 1024));
        for (x, is) in [
            (0, true),
            (1, true),
            (4096, true),
            (6, false),
            (usize::MAX, false),
        ] {
            assert_eq!(powerof2(x), is, "{x}");
        }
        assert_eq!((MAXCOMLEN, MAXLOGNAME), (23, 32));
    }

    #[test]
    #[ignore = "needs OPENBSD_SRC (just test-ref)"]
    fn values_match_the_c_header() {
        use crate::base::reftest::{assert_defines, defines};
        let mut defs = defines("sys/sys/param.h");
        defs.extend(defines("sys/sys/syslimits.h"));
        assert_defines!(defs; BSD, OpenBSD, MAXCOMLEN, MAXLOGNAME, _DEV_BSHIFT);
    }
}
/* </TESTS> */
