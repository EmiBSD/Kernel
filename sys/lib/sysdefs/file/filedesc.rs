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
 * Copyright (c) 1990, 1993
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
 *	@(#)filedesc.h	8.1 (Berkeley) 6/2/93
 */
/* </LICENSES> */

/* <CODE> */
//! `<sys/filedesc.h>`: the sizes of a descriptor table, the flags of a descriptor and of the
//! table.
//!
//! Upstream: sys/sys/filedesc.h @ 3ce1f3f79392
//! LZ: sys/sys/filedesc.rs@e8249449d905
//!
//! `struct filedesc` and `NDREDUCE()`, `NDHISLOTS()` and `NDLOSLOTS()` are
//! `kernel::file::descrip`'s: the kernel's own table and the arithmetic of its bit maps.
//!
//! ## Redesign
//! - N9.0.1: `OFILESIZE` moved out of `bsd` before it is deleted, unchanged (`bsd`'s `sys/filedesc.rs`
//!   re-exports it).
//! - N9.0.10b: the other constants moved from `kernel::file::descrip`, values unchanged.
//! - N9.0.7: `c_abi!` binds every public item to its C name, and `crate::check` holds its value
//!   or layout to the header's in every build.

crate::c_abi! {
    after "sys/types.h", "sys/queue.h", "sys/mutex.h", "sys/rwlock.h";
}

/// `NDFILE`: descriptors in the initial table.
pub const NDFILE: usize = 20;
/// `NDEXTENT`: the first expansion (250 bytes in 256-byte alloc).
pub const NDEXTENT: usize = 50;
/// `NDENTRIES`: 32 fds per entry.
pub const NDENTRIES: usize = 32;
/// `NDENTRYMASK`.
pub const NDENTRYMASK: usize = NDENTRIES - 1;
/// `NDENTRYSHIFT`: bits per entry.
pub const NDENTRYSHIFT: usize = 5;

/// `UF_EXCLOSE`: auto-close on exec.
pub const UF_EXCLOSE: u8 = 0x01;
/// `UF_PLEDGED`: opened after `pledge(2)`.
pub const UF_PLEDGED: u8 = 0x02;
/// `UF_FORKCLOSE`: auto-close on fork.
pub const UF_FORKCLOSE: u8 = 0x04;
/// `UF_PLEDGEOPEN`: opened with `__pledge_open()`.
pub const UF_PLEDGEOPEN: u8 = 0x08;

/// `FD_ADVLOCK`: may hold a POSIX adv. lock (`fd_flags`).
pub const FD_ADVLOCK: i32 = 0x01;

/// `OFILESIZE`: storage required per open file descriptor (`struct file *` and its flags'
/// `char`).
pub const OFILESIZE: usize = size_of::<*const ()>() + size_of::<u8>();
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_descriptor_takes_a_pointer_and_a_char() {
        assert_eq!(OFILESIZE, 9);
    }

    #[test]
    #[ignore = "needs OPENBSD_SRC (just test-ref)"]
    fn the_c_header_says_the_same() {
        // A `sizeof` is more than `reftest` evaluates: the text is compared.
        let defs = crate::base::reftest::defines("sys/sys/filedesc.h");
        assert_eq!(
            defs.get("OFILESIZE").map(std::string::String::as_str),
            Some("(sizeof(struct file *) + sizeof(char))")
        );
    }
}
/* </TESTS> */
