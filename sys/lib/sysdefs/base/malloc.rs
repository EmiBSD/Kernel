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
 * Copyright (c) 1987, 1993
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
 *	@(#)malloc.h	8.5 (Berkeley) 5/3/95
 */
/* </LICENSES> */

/* <CODE> */
//! `<sys/malloc.h>`'s part userland sees and the kernel serves: the `kern.malloc` names
//! (`KERN_MALLOC_*`), the records they give, `struct kmemstats` and `struct kmembuckets`, and
//! the two bounds a reader walks them with, `M_LAST` and `MINBUCKET`.
//!
//! Upstream: sys/sys/malloc.h @ 3ce1f3f79392
//! LZ: sys/sys/malloc.rs@e8249449d905
//!
//! The flags, the types' numbers and names, `struct kmemusage` and the allocator's own
//! counters stay in `bsd`'s `sys/malloc.rs` until N9.3; it re-exports the constants of this
//! module. `INITKMEMNAMES` and `CTL_KERN_MALLOC_NAMES` are C initialisers, the header's text.
//!
//! ## Redesign
//! - N9.0.1: the records `kern.malloc` copies out, moved out of `bsd` before it is deleted. LZ
//!   had one type for the allocator's live counters (`Cell`s, a list head) and for the record,
//!   written by a `to_bytes`; here is the record alone, a `#[repr(C)]` image that the
//!   allocator's `Kmemstats::image` and `Kmembuckets::image` fill under `malloc_mtx`.
//! - The holes the C compiler leaves are members (`_pad0`, ...), so a record is `AbiPod`: its
//!   bytes are the record's image, and a zeroed hole leaks nothing, as the C's `memset` before
//!   it fills one.
//! - N9.0.7: `c_abi!` binds every public item to its C name, and `crate::check` holds its value
//!   or layout to the header's in every build.

crate::c_abi! {
    after "sys/types.h";
    struct kmemstats = Kmemstats;
    struct kmembuckets = Kmembuckets;
}

/// `KERN_MALLOC_BUCKETS`.
pub const KERN_MALLOC_BUCKETS: i32 = 1;
/// `KERN_MALLOC_BUCKET`.
pub const KERN_MALLOC_BUCKET: i32 = 2;
/// `KERN_MALLOC_KMEMNAMES`.
pub const KERN_MALLOC_KMEMNAMES: i32 = 3;
/// `KERN_MALLOC_KMEMSTATS`.
pub const KERN_MALLOC_KMEMSTATS: i32 = 4;
/// `KERN_MALLOC_MAXID`.
pub const KERN_MALLOC_MAXID: i32 = 5;

/// `M_LAST`: Must be last type + 1.
pub const M_LAST: i32 = 146;

/// `MINBUCKET`: 4 => min allocation of 16 bytes.
pub const MINBUCKET: u32 = 4;

/// `struct kmemstats`: the statistics of one memory type (`kern.malloc.kmemstat.<type>`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Kmemstats {
    /// `ks_inuse`: # of packets of this type currently in use.
    pub ks_inuse: i64,
    /// `ks_calls`: total packets of this type ever allocated.
    pub ks_calls: i64,
    /// `ks_memuse`: total memory held in bytes.
    pub ks_memuse: i64,
    /// `ks_limblocks`: number of times blocked for hitting limit.
    pub ks_limblocks: u16,
    /// The C compiler's hole before `ks_maxused`.
    pub _pad0: [u8; 6],
    /// `ks_maxused`: maximum number ever used.
    pub ks_maxused: i64,
    /// `ks_limit`: most that are allowed to exist.
    pub ks_limit: i64,
    /// `ks_size`: sizes of this thing that are allocated.
    pub ks_size: i64,
    /// `ks_spare`: spare.
    pub ks_spare: i64,
}

crate::abi_pod!(Kmemstats {
    ks_inuse: i64,
    ks_calls: i64,
    ks_memuse: i64,
    ks_limblocks: u16,
    _pad0: [u8; 6],
    ks_maxused: i64,
    ks_limit: i64,
    ks_size: i64,
    ks_spare: i64,
});

/// `struct kmembuckets`: set of buckets for each size of memory block that is retained
/// (`kern.malloc.bucket.<size>`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Kmembuckets {
    /// `kb_freelist`: the list of free blocks, an `XSIMPLEQ_HEAD` (two pointers and a cookie);
    /// zero, as `sysctl_malloc` clears it before the copy.
    pub kb_freelist: [u64; 3],
    /// `kb_calls`: total calls to allocate this size.
    pub kb_calls: u64,
    /// `kb_total`: total number of blocks allocated.
    pub kb_total: u64,
    /// `kb_totalfree`: # of free elements in this bucket.
    pub kb_totalfree: u64,
    /// `kb_elmpercl`: # of elements in this sized allocation.
    pub kb_elmpercl: u64,
    /// `kb_highwat`: high water mark.
    pub kb_highwat: u64,
    /// `kb_couldfree`: over high water mark and could free.
    pub kb_couldfree: u64,
}

crate::abi_pod!(Kmembuckets {
    kb_freelist: [u64; 3],
    kb_calls: u64,
    kb_total: u64,
    kb_totalfree: u64,
    kb_elmpercl: u64,
    kb_highwat: u64,
    kb_couldfree: u64,
});
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kmemstats_has_the_c_layout() {
        use core::mem::offset_of;
        assert_eq!((size_of::<Kmemstats>(), align_of::<Kmemstats>()), (64, 8));
        assert_eq!(offset_of!(Kmemstats, ks_inuse), 0);
        assert_eq!(offset_of!(Kmemstats, ks_calls), 8);
        assert_eq!(offset_of!(Kmemstats, ks_memuse), 16);
        assert_eq!(offset_of!(Kmemstats, ks_limblocks), 24);
        assert_eq!(offset_of!(Kmemstats, ks_maxused), 32);
        assert_eq!(offset_of!(Kmemstats, ks_limit), 40);
        assert_eq!(offset_of!(Kmemstats, ks_size), 48);
        assert_eq!(offset_of!(Kmemstats, ks_spare), 56);
    }

    #[test]
    fn kmembuckets_has_the_c_layout() {
        use core::mem::offset_of;
        assert_eq!(
            (size_of::<Kmembuckets>(), align_of::<Kmembuckets>()),
            (72, 8)
        );
        assert_eq!(offset_of!(Kmembuckets, kb_freelist), 0);
        assert_eq!(offset_of!(Kmembuckets, kb_calls), 24);
        assert_eq!(offset_of!(Kmembuckets, kb_total), 32);
        assert_eq!(offset_of!(Kmembuckets, kb_totalfree), 40);
        assert_eq!(offset_of!(Kmembuckets, kb_elmpercl), 48);
        assert_eq!(offset_of!(Kmembuckets, kb_highwat), 56);
        assert_eq!(offset_of!(Kmembuckets, kb_couldfree), 64);
    }

    #[test]
    #[ignore = "needs OPENBSD_SRC (just test-ref)"]
    fn values_match_the_c_header() {
        use crate::base::reftest::{assert_complete, assert_defines, defines};
        let defs = defines("sys/sys/malloc.h");
        let ours = assert_defines!(defs;
            KERN_MALLOC_BUCKETS, KERN_MALLOC_BUCKET, KERN_MALLOC_KMEMNAMES,
            KERN_MALLOC_KMEMSTATS, KERN_MALLOC_MAXID);
        assert_complete(&defs, "KERN_MALLOC_", &ours);
        assert_defines!(defs; M_LAST, MINBUCKET);
    }
}
/* </TESTS> */
