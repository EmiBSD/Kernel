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
 * Copyright (c) 2010 Theo de Raadt <deraadt@openbsd.org>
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
/* </LICENSES> */

/* <CODE> */
//! `dma_alloc(9)`: small physically contiguous, DMA-reachable buffers from a set of pools,
//! one per power of two from 16 bytes to 64 KB.
//!
//! Upstream: sys/kern/dma_alloc.c @ 3ce1f3f79392
//! LZ: sys/kern/dma_alloc.rs@e8249449d905
//!
//! `dma_alloc_init` (from `uvm_init`, after `kmeminit`) makes the pools `dma16` ..
//! `dma65536`, which `vmstat -m` lists. Nothing takes a buffer from them yet: the drivers whose
//! C does (scsi(4), ata(4), softraid(4), ahci(4)) hold a `DmaBuf`, and say so in their
//! deviations.
//!
//! ## Redesign
//! - `dmapools[]`, thirteen pools picked by an index the size gives -> a pool for each size that
//!   is a type ([`DmaSize`]): [`dma_alloc`] of `N` bytes returns a [`PoolBox<[u8; N]>`], whose
//!   drop is `dma_free`. A size without a pool does not compile, where the C returns `NULL`
//!   above 64 KB, and the caller names the pool's size, where the C rounds up.
//! - `pool_set_constraints(pp, &kp_dma_contig)` -> the pools' page source, [`DmaPages`].
//!
//! ## Deviations
//! - The names are written out where the C formats them at boot.
//! - Every buffer comes zeroed (`PR_ZERO`), asked for or not.

use core::ptr::NonNull;

use hal::arch::current::param::PAGE_SIZE;
use hal::cpu::intr::IPL_VM;
use hal::mem::memhost::PoolPages;
use hal::mem::pool::{BoxPool, PageSource, PoolBox};

use crate::base::pool::KmPages;
use crate::vm::km::{KmemPaMode, pa_mode};

/// `kp_dma_contig`: one segment of memory every device reaches.
pub(crate) fn kp_dma_contig() -> KmemPaMode {
    KmemPaMode {
        kp_maxseg: 1,
        ..pa_mode(crate::vm::init::machine().dma_constraint)
    }
}

/// The pages of the pools: `pool_allocator_single`'s for one page, `pool_allocator_multi`'s for
/// more, as `pool_init` picks them.
struct DmaPages;

/// The two.
static ONE: KmPages = KmPages::new(PoolPages::Single, kp_dma_contig);
static MORE: KmPages = KmPages::new(PoolPages::Multi, kp_dma_contig);

impl DmaPages {
    fn of(len: usize) -> &'static KmPages {
        if len == PAGE_SIZE { &ONE } else { &MORE }
    }
}

impl PageSource for DmaPages {
    fn alloc(&self, len: usize, aligned: bool, wait: bool) -> Option<NonNull<u8>> {
        Self::of(len).alloc(len, aligned, wait)
    }

    fn free(&self, page: NonNull<u8>, len: usize, aligned: bool) {
        Self::of(len).free(page, len, aligned);
    }

    fn sizes(&self) -> usize {
        MORE.sizes()
    }
}

/// A size `dma_alloc(9)` has a pool of.
pub trait DmaSize: Sized + 'static {
    /// The size's pool.
    fn pool() -> &'static BoxPool<Self>;
}

/// The pools (`dmapools`, `dmanames`) and what makes them.
macro_rules! dma_pools {
    ($($size:literal $name:literal,)*) => {
        $(impl DmaSize for [u8; $size] {
            fn pool() -> &'static BoxPool<Self> {
                static POOL: BoxPool<[u8; $size]> = BoxPool::new();
                &POOL
            }
        })*

        /// Makes every pool.
        fn make_pools() {
            $(let _ = <[u8; $size]>::pool().init_with_source(IPL_VM, 0, $name, &DmaPages);)*
        }
    };
}

dma_pools! {
    16 "dma16",
    32 "dma32",
    64 "dma64",
    128 "dma128",
    256 "dma256",
    512 "dma512",
    1024 "dma1024",
    2048 "dma2048",
    4096 "dma4096",
    8192 "dma8192",
    16384 "dma16384",
    32768 "dma32768",
    65536 "dma65536",
}

/// `dma_alloc_init`: makes the pools. A second call changes nothing.
pub fn dma_alloc_init() {
    make_pools();
}

/// `dma_alloc`: `N` zeroed bytes of DMA-reachable, physically contiguous memory; `prflags` are
/// `pool_get`'s (`PR_WAITOK`, `PR_NOWAIT`). Dropping them is `dma_free`.
pub fn dma_alloc<const N: usize>(prflags: i32) -> Option<PoolBox<[u8; N]>>
where
    [u8; N]: DmaSize,
{
    <[u8; N]>::pool().get_zeroed(prflags)
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use std::{assert, assert_eq};

    use hal::mem::pool::PR_NOWAIT;

    use super::*;
    use crate::testutil;

    #[test]
    fn a_buffer_comes_zeroed_from_its_sizes_pool_and_goes_back() {
        let _g = testutil::pages_install(16 << 20);
        testutil::kernel_maps_install();
        dma_alloc_init();
        assert_eq!(<[u8; 16]>::pool().item_size(), Some(16));
        assert_eq!(<[u8; 65536]>::pool().item_size(), Some(65536));

        let out = <[u8; 512]>::pool().nout();
        let mut b = dma_alloc::<512>(PR_NOWAIT).expect("a buffer");
        b.fill(0xff);
        drop(b);
        let b = dma_alloc::<512>(PR_NOWAIT).expect("a buffer");
        assert!(b.iter().all(|b| *b == 0));
        assert_eq!(<[u8; 512]>::pool().nout(), out + 1);
        drop(b);
        assert_eq!(<[u8; 512]>::pool().nout(), out);
    }

    #[test]
    fn a_pool_s_pages_are_one_segment_the_devices_reach() {
        let _g = testutil::pages_install(16 << 20);
        testutil::kernel_maps_install();
        let pa = kp_dma_contig();
        assert_eq!(pa.kp_maxseg, 1);
        assert_eq!(DmaPages.sizes(), 0xffff_f001);
        for len in [PAGE_SIZE, 16 * PAGE_SIZE] {
            let page = DmaPages.alloc(len, false, false).expect("a page");
            DmaPages.free(page, len, false);
        }
    }
}
/* </TESTS> */
