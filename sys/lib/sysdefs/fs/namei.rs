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
 * Copyright (c) 1985, 1989, 1991, 1993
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
 *	@(#)namei.h	8.4 (Berkeley) 8/20/94
 */
/* </LICENSES> */

/* <CODE> */
//! `<sys/namei.h>`: what the name cache reports to `sysctl(3)` (`struct nchstats`, the
//! `KERN_NCHSTATS_*` names), and the permissions of `unveil(2)` as the kernel keeps them.
//!
//! Upstream: sys/sys/namei.h @ 3ce1f3f79392
//! LZ: sys/sys/namei.rs@e8249449d905
//!
//! `struct nameidata`, `struct componentname`, `struct namecache` and the operations and flags
//! of a lookup (under `_KERNEL`) are `kernel::fs::namei`'s and `kernel::fs::cache`'s.
//!
//! ## Redesign
//! - N9.0.10b: the constants moved from `kernel::fs::namei` into `sysdefs` (decision 54), values
//!   unchanged. LZ's `struct nchstats` was the live counters alone, whose twelve words the
//!   sysctl wrote by hand; the record here is what userland reads, and the counters are
//!   `kernel::fs::cache::NchstatsAtomic`.
//! - `c_abi!` binds every public item to its C name, and `crate::check` holds its value or
//!   layout to the header's in every build.

crate::c_abi! {
    after "sys/types.h";
    struct nchstats = Nchstats;
}

/// `NAMECACHE_MAXLEN`: maximum name segment length we bother with.
pub const NAMECACHE_MAXLEN: usize = 31;

/// `struct nchstats`: stats on usefulness of namei caches (`kern.nchstats`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Nchstats {
    /// `ncs_goodhits`: hits that we can really use.
    pub ncs_goodhits: u64,
    /// `ncs_neghits`: negative hits that we can use.
    pub ncs_neghits: u64,
    /// `ncs_badhits`: hits we must drop.
    pub ncs_badhits: u64,
    /// `ncs_falsehits`: hits with id mismatch.
    pub ncs_falsehits: u64,
    /// `ncs_miss`: misses.
    pub ncs_miss: u64,
    /// `ncs_long`: long names that ignore cache.
    pub ncs_long: u64,
    /// `ncs_pass2`: names found with passes == 2.
    pub ncs_pass2: u64,
    /// `ncs_2passes`: number of times we attempt it.
    pub ncs_2passes: u64,
    /// `ncs_revhits`: reverse-cache hits.
    pub ncs_revhits: u64,
    /// `ncs_revmiss`: reverse-cache misses.
    pub ncs_revmiss: u64,
    /// `ncs_dothits`: hits on `.` lookups.
    pub ncs_dothits: u64,
    /// `ncs_dotdothits`: hits on `..` lookups.
    pub ncs_dotdothits: u64,
}

crate::abi_pod!(Nchstats {
    ncs_goodhits: u64,
    ncs_neghits: u64,
    ncs_badhits: u64,
    ncs_falsehits: u64,
    ncs_miss: u64,
    ncs_long: u64,
    ncs_pass2: u64,
    ncs_2passes: u64,
    ncs_revhits: u64,
    ncs_revmiss: u64,
    ncs_dothits: u64,
    ncs_dotdothits: u64,
});

/// `KERN_NCHSTATS_GOODHITS`.
pub const KERN_NCHSTATS_GOODHITS: i32 = 1;
/// `KERN_NCHSTATS_NEGHITS`.
pub const KERN_NCHSTATS_NEGHITS: i32 = 2;
/// `KERN_NCHSTATS_BADHITS`.
pub const KERN_NCHSTATS_BADHITS: i32 = 3;
/// `KERN_NCHSTATS_FALSEHITS`.
pub const KERN_NCHSTATS_FALSEHITS: i32 = 4;
/// `KERN_NCHSTATS_MISS`.
pub const KERN_NCHSTATS_MISS: i32 = 5;
/// `KERN_NCHSTATS_LONG`.
pub const KERN_NCHSTATS_LONG: i32 = 6;
/// `KERN_NCHSTATS_PASS2`.
pub const KERN_NCHSTATS_PASS2: i32 = 7;
/// `KERN_NCHSTATS_2PASSES`.
pub const KERN_NCHSTATS_2PASSES: i32 = 8;
/// `KERN_NCHSTATS_REVHITS`.
pub const KERN_NCHSTATS_REVHITS: i32 = 9;
/// `KERN_NCHSTATS_REVMISS`.
pub const KERN_NCHSTATS_REVMISS: i32 = 10;
/// `KERN_NCHSTATS_DOTHITS`.
pub const KERN_NCHSTATS_DOTHITS: i32 = 11;
/// `KERN_NCHSTATS_DOTDOTHITS`.
pub const KERN_NCHSTATS_DOTDOTHITS: i32 = 12;
/// `KERN_NCHSTATS_MAXID`.
pub const KERN_NCHSTATS_MAXID: i32 = 13;

/// `UNVEIL_READ`.
pub const UNVEIL_READ: u8 = 0x01;
/// `UNVEIL_WRITE`.
pub const UNVEIL_WRITE: u8 = 0x02;
/// `UNVEIL_CREATE`.
pub const UNVEIL_CREATE: u8 = 0x04;
/// `UNVEIL_EXEC`.
pub const UNVEIL_EXEC: u8 = 0x08;
/// `UNVEIL_USERSET`.
pub const UNVEIL_USERSET: u8 = 0x10;
/// `UNVEIL_PLEDGEOPEN`.
pub const UNVEIL_PLEDGEOPEN: u8 = 0x20;
/// `UNVEIL_MASK`.
pub const UNVEIL_MASK: u8 = 0x0f;
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;
    use core::mem::offset_of;

    #[test]
    fn the_mib_numbers_the_members_of_nchstats() {
        // `kern.nchstats.<n>` is the member at word n - 1.
        let at = |id: i32| (id as usize - 1) * size_of::<u64>();
        assert_eq!(
            offset_of!(Nchstats, ncs_goodhits),
            at(KERN_NCHSTATS_GOODHITS)
        );
        assert_eq!(offset_of!(Nchstats, ncs_2passes), at(KERN_NCHSTATS_2PASSES));
        assert_eq!(
            offset_of!(Nchstats, ncs_dotdothits),
            at(KERN_NCHSTATS_DOTDOTHITS)
        );
        assert_eq!(size_of::<Nchstats>(), at(KERN_NCHSTATS_MAXID));
    }

    #[test]
    fn the_unveil_mask_is_the_four_permissions() {
        assert_eq!(
            UNVEIL_READ | UNVEIL_WRITE | UNVEIL_CREATE | UNVEIL_EXEC,
            UNVEIL_MASK
        );
        assert_eq!(UNVEIL_MASK & (UNVEIL_USERSET | UNVEIL_PLEDGEOPEN), 0);
    }
}
/* </TESTS> */
