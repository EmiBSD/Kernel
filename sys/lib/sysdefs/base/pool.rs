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
 * Copyright (c) 1997, 1998, 1999, 2000 The NetBSD Foundation, Inc.
 * All rights reserved.
 *
 * This code is derived from software contributed to The NetBSD Foundation
 * by Paul Kranenburg; by Jason R. Thorpe of the Numerical Aerospace
 * Simulation Facility, NASA Ames Research Center.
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
/* </LICENSES> */

/* <CODE> */
//! `<sys/pool.h>`'s part userland sees: the `kern.pool` names (`KERN_POOL_*`) and the records
//! they give, `struct kinfo_pool`, `struct kinfo_pool_cache` and `struct kinfo_pool_cache_cpu`.
//!
//! Upstream: sys/sys/pool.h @ 3ce1f3f79392
//! LZ: sys/sys/pool.rs@e8249449d905
//!
//! The rest of the header (`struct pool`, the allocators, `PR_*`) is under `_KERNEL`: it is
//! `hal::mem::poolcore`, which fills these records, and `kernel::base::pool`, which copies them.
//!
//! ## Redesign
//! - N9.0.1: the user-visible half of LZ's header, moved out of `bsd` before it is deleted. The
//!   three records were plain Rust structures written by a `to_bytes` each, field by field;
//!   they are `#[repr(C)]` images.
//! - The holes the C compiler leaves are members (`_pad0`, ...), so a record is `AbiPod`: its
//!   bytes are the record's image, and a zeroed hole leaks nothing, as the C's `memset` before
//!   it fills one.
//! - N9.0.7: `c_abi!` binds every public item to its C name, and `crate::check` holds its value
//!   or layout to the header's in every build.

// sysctls: kern.pool.npools, kern.pool.name.<number>, kern.pool.pool.<number>

crate::c_abi! {
    after "sys/types.h";
    struct kinfo_pool = KinfoPool;
    struct kinfo_pool_cache = KinfoPoolCache;
    struct kinfo_pool_cache_cpu = KinfoPoolCacheCpu;
}

/// `KERN_POOL_NPOOLS`.
pub const KERN_POOL_NPOOLS: i32 = 1;
/// `KERN_POOL_NAME`.
pub const KERN_POOL_NAME: i32 = 2;
/// `KERN_POOL_POOL`.
pub const KERN_POOL_POOL: i32 = 3;
/// `KERN_POOL_CACHE`: global pool cache info.
pub const KERN_POOL_CACHE: i32 = 4;
/// `KERN_POOL_CACHE_CPUS`: all cpus cache info.
pub const KERN_POOL_CACHE_CPUS: i32 = 5;

/// `struct kinfo_pool`: what `kern.pool.pool.<serial>` reports about a pool.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct KinfoPool {
    /// `pr_size`: size of a pool item.
    pub pr_size: u32,
    /// `pr_pgsize`: size of a "page".
    pub pr_pgsize: u32,
    /// `pr_itemsperpage`: number of items per "page".
    pub pr_itemsperpage: u32,
    /// `pr_minpages`: same in page units.
    pub pr_minpages: u32,
    /// `pr_maxpages`: maximum # of idle pages to keep.
    pub pr_maxpages: u32,
    /// `pr_hardlimit`: hard limit to number of allocated items.
    pub pr_hardlimit: u32,
    /// `pr_npages`: # of pages allocated.
    pub pr_npages: u32,
    /// `pr_nout`: # items currently allocated.
    pub pr_nout: u32,
    /// `pr_nitems`: # items in the pool.
    pub pr_nitems: u32,
    /// The C compiler's hole before `pr_nget`.
    pub _pad0: u32,
    /// `pr_nget`: # of successful requests.
    pub pr_nget: u64,
    /// `pr_nput`: # of releases.
    pub pr_nput: u64,
    /// `pr_nfail`: # of unsuccessful requests.
    pub pr_nfail: u64,
    /// `pr_npagealloc`: # of pages allocated.
    pub pr_npagealloc: u64,
    /// `pr_npagefree`: # of pages released.
    pub pr_npagefree: u64,
    /// `pr_hiwat`: max # of pages in pool.
    pub pr_hiwat: u32,
    /// The C compiler's hole before `pr_nidle`.
    pub _pad1: u32,
    /// `pr_nidle`: # of idle pages.
    pub pr_nidle: u64,
}

crate::abi_pod!(KinfoPool {
    pr_size: u32,
    pr_pgsize: u32,
    pr_itemsperpage: u32,
    pr_minpages: u32,
    pr_maxpages: u32,
    pr_hardlimit: u32,
    pr_npages: u32,
    pr_nout: u32,
    pr_nitems: u32,
    _pad0: u32,
    pr_nget: u64,
    pr_nput: u64,
    pr_nfail: u64,
    pr_npagealloc: u64,
    pr_npagefree: u64,
    pr_hiwat: u32,
    _pad1: u32,
    pr_nidle: u64,
});

/// `struct kinfo_pool_cache`: `kern.pool.cache.<serial>`, the pool's global cache state.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct KinfoPoolCache {
    /// `pr_ngc`: # of times a list has been gc'ed.
    pub pr_ngc: u64,
    /// `pr_len`: current target for list len.
    pub pr_len: u32,
    /// `pr_nitems`: # of idle items in the depot.
    pub pr_nitems: u32,
    /// `pr_contention`: # of times mtx was busy.
    pub pr_contention: u32,
    /// The C compiler's hole at the end.
    pub _pad0: u32,
}

crate::abi_pod!(KinfoPoolCache {
    pr_ngc: u64,
    pr_len: u32,
    pr_nitems: u32,
    pr_contention: u32,
    _pad0: u32,
});

/// `struct kinfo_pool_cache_cpu`: one CPU's entry of `kern.pool.cache_cpus.<serial>`, which
/// provides an array of `ncpusfound` of them, not a single struct.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct KinfoPoolCacheCpu {
    /// `pr_cpu`: which cpu this cache is on.
    pub pr_cpu: u32,
    /// The C compiler's hole before `pr_nget`.
    pub _pad0: u32,
    // counters for times items were handled by the cache
    /// `pr_nget`: # of requests.
    pub pr_nget: u64,
    /// `pr_nfail`: # of unsuccessful requests.
    pub pr_nfail: u64,
    /// `pr_nput`: # of releases.
    pub pr_nput: u64,
    // counters for times the cache interacted with the pool
    /// `pr_nlget`: # of list requests.
    pub pr_nlget: u64,
    /// `pr_nlfail`: # of unsuccessful list requests.
    pub pr_nlfail: u64,
    /// `pr_nlput`: # of list releases.
    pub pr_nlput: u64,
}

crate::abi_pod!(KinfoPoolCacheCpu {
    pr_cpu: u32,
    _pad0: u32,
    pr_nget: u64,
    pr_nfail: u64,
    pr_nput: u64,
    pr_nlget: u64,
    pr_nlfail: u64,
    pr_nlput: u64,
});
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kinfo_pool_has_the_c_layout() {
        use core::mem::offset_of;
        assert_eq!((size_of::<KinfoPool>(), align_of::<KinfoPool>()), (96, 8));
        assert_eq!(offset_of!(KinfoPool, pr_size), 0);
        assert_eq!(offset_of!(KinfoPool, pr_pgsize), 4);
        assert_eq!(offset_of!(KinfoPool, pr_itemsperpage), 8);
        assert_eq!(offset_of!(KinfoPool, pr_minpages), 12);
        assert_eq!(offset_of!(KinfoPool, pr_maxpages), 16);
        assert_eq!(offset_of!(KinfoPool, pr_hardlimit), 20);
        assert_eq!(offset_of!(KinfoPool, pr_npages), 24);
        assert_eq!(offset_of!(KinfoPool, pr_nout), 28);
        assert_eq!(offset_of!(KinfoPool, pr_nitems), 32);
        assert_eq!(offset_of!(KinfoPool, pr_nget), 40);
        assert_eq!(offset_of!(KinfoPool, pr_nput), 48);
        assert_eq!(offset_of!(KinfoPool, pr_nfail), 56);
        assert_eq!(offset_of!(KinfoPool, pr_npagealloc), 64);
        assert_eq!(offset_of!(KinfoPool, pr_npagefree), 72);
        assert_eq!(offset_of!(KinfoPool, pr_hiwat), 80);
        assert_eq!(offset_of!(KinfoPool, pr_nidle), 88);
    }

    #[test]
    fn kinfo_pool_cache_has_the_c_layout() {
        use core::mem::offset_of;
        assert_eq!(
            (size_of::<KinfoPoolCache>(), align_of::<KinfoPoolCache>()),
            (24, 8)
        );
        assert_eq!(offset_of!(KinfoPoolCache, pr_ngc), 0);
        assert_eq!(offset_of!(KinfoPoolCache, pr_len), 8);
        assert_eq!(offset_of!(KinfoPoolCache, pr_nitems), 12);
        assert_eq!(offset_of!(KinfoPoolCache, pr_contention), 16);
    }

    #[test]
    fn kinfo_pool_cache_cpu_has_the_c_layout() {
        use core::mem::offset_of;
        assert_eq!(
            (
                size_of::<KinfoPoolCacheCpu>(),
                align_of::<KinfoPoolCacheCpu>()
            ),
            (56, 8)
        );
        assert_eq!(offset_of!(KinfoPoolCacheCpu, pr_cpu), 0);
        assert_eq!(offset_of!(KinfoPoolCacheCpu, pr_nget), 8);
        assert_eq!(offset_of!(KinfoPoolCacheCpu, pr_nfail), 16);
        assert_eq!(offset_of!(KinfoPoolCacheCpu, pr_nput), 24);
        assert_eq!(offset_of!(KinfoPoolCacheCpu, pr_nlget), 32);
        assert_eq!(offset_of!(KinfoPoolCacheCpu, pr_nlfail), 40);
        assert_eq!(offset_of!(KinfoPoolCacheCpu, pr_nlput), 48);
    }

    #[test]
    #[ignore = "needs OPENBSD_SRC (just test-ref)"]
    fn values_match_the_c_header() {
        use crate::base::reftest::{assert_complete, assert_defines, defines};
        let defs = defines("sys/sys/pool.h");
        let ours = assert_defines!(defs;
            KERN_POOL_NPOOLS, KERN_POOL_NAME, KERN_POOL_POOL, KERN_POOL_CACHE,
            KERN_POOL_CACHE_CPUS);
        assert_complete(&defs, "KERN_POOL_", &ours);
    }
}
/* </TESTS> */
