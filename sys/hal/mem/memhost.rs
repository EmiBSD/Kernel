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
/* </LICENSES> */

/* <CODE> */
//! [`MemHost`]: what the kernel's allocators ask of the kernel above them.
//!
//! `pool(9)` is `hal`'s ([`crate::mem::poolcore`]): its lists, its locks and the memory of its
//! items. Three things it needs are decisions or services of the kernel: where a page comes from
//! (`km_alloc(9)`, `kernel::vm::km`), what time it is (`getnsecuptime`, which dates an idle page)
//! and the scheduler's `yield()`. The kernel implements them once (`kernel::base::pool`) and the
//! boot path registers the implementation with the runtime's other slots
//! ([`crate::bridges::register_mem_host`]), before the first pool is made.
//!
//! It is no bridge to legacy code (no row of `bridges.toml`): its implementation is the
//! `kernel` crate's, for good. A page it hands out is checked for size and alignment
//! ([`crate::mem::pool::source_page`]) as every [`PageSource`]'s is.
//!
//! **Before registration** nothing can be allocated: a pool made before it is `panic(9)`.

use crate::assert::hal_panic;
use crate::bridges;
use crate::mem::pool::PageSource;

/// Which of `pool_init`'s default page allocators a pool takes its pages from.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PoolPages {
    /// `pool_allocator_single`: one page (`kv_page`), safe from interrupts.
    Single,
    /// `pool_allocator_multi`: several pages in a row (`kv_intrsafe`, at `splvm`).
    Multi,
    /// `pool_allocator_multi_ni`: several pages in a row from the kernel map, for a pool that
    /// is never used from an interrupt (`PR_WAITOK`; `kv_any`, under the kernel lock).
    MultiNi,
}

/// The kernel's services the allocators use.
pub trait MemHost: Sync {
    /// The page source of a pool that names none.
    fn pool_pages(&self, which: PoolPages) -> &'static dyn PageSource;
    /// `getnsecuptime()`: nanoseconds since boot, as of the last clock tick.
    fn uptime_nsec(&self) -> u64;
    /// `yield()`: gives the CPU up; the caller holds no mutex.
    fn yield_now(&self);
    /// Whether the running thread may sleep for memory: autoconfiguration is over and it is a
    /// thread other than `proc0`.
    fn may_wait(&self) -> bool;
}

/// The registered host; `panic(9)` when there is none.
pub(crate) fn mem_host() -> &'static dyn MemHost {
    match bridges::mem_host() {
        Some(h) => h,
        None => hal_panic(format_args!("pool(9), malloc(9): no MemHost registered")),
    }
}
/* </CODE> */
