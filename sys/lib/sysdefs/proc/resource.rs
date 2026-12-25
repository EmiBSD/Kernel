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
 * Copyright (c) 1982, 1986, 1993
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
 *	@(#)resource.h	8.2 (Berkeley) 1/4/94
 */
/* </LICENSES> */

/* <CODE> */
//! `<sys/resource.h>`: `struct loadavg`, what `vm.loadavg` reports.
//!
//! Upstream: sys/sys/resource.h @ 3ce1f3f79392
//! LZ: sys/sys/resource.rs@e8249449d905
//!
//! The rest of the header is still the kernel's (`kernel::proc::resource`: `struct rusage`,
//! `struct rlimit`, `RLIMIT_*`) and `bsd`'s (`sys/resource.rs`: `PRIO_*`, `RUSAGE_*`), and
//! comes here with N9.0's batch from `kernel`.
//!
//! ## Redesign
//! - N9.0.1: moved out of `bsd` before it is deleted. LZ's structure had Rust's layout and no
//!   byte form; it is the C's image. `kernel::vm::meter`'s `loadavg_bytes` still writes the
//!   sysctl's bytes by hand, the same 24.
//! - The holes the C compiler leaves are members (`_pad0`, ...), so a record is `AbiPod`: its
//!   bytes are the record's image, and a zeroed hole leaks nothing, as the C's `memset` before
//!   it fills one.
//! - N9.0.7: `c_abi!` binds every public item to its C name, and `crate::check` holds its value
//!   or layout to the header's in every build.

use crate::base::types::Fixpt;

crate::c_abi! {
    after "sys/types.h";
    struct loadavg = Loadavg;
}

/// `struct loadavg`: load average structure.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Loadavg {
    /// `ldavg`: the averages over 1, 5 and 15 minutes, scaled by `fscale`.
    pub ldavg: [Fixpt; 3],
    /// The C compiler's hole before `fscale`.
    pub _pad0: u32,
    /// `fscale`: one, as the averages are scaled.
    pub fscale: i64,
}

crate::abi_pod!(Loadavg {
    ldavg: [Fixpt; 3],
    _pad0: u32,
    fscale: i64,
});
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loadavg_has_the_c_layout() {
        use core::mem::offset_of;
        assert_eq!((size_of::<Loadavg>(), align_of::<Loadavg>()), (24, 8));
        assert_eq!(offset_of!(Loadavg, ldavg), 0);
        assert_eq!(offset_of!(Loadavg, fscale), 16);
    }
}
/* </TESTS> */
