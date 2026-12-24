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
 * Copyright (c) 1997, 1999, 2000 The NetBSD Foundation, Inc.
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
//! The kernel's side of `pool(9)`: where its pages come from, `kern.pool` and
//! `kern.pool_debug`, and the task that gives back what is idle.
//!
//! Upstream: sys/kern/subr_pool.c @ 3ce1f3f79392
//! LZ: sys/kern/subr_pool.rs@e8249449d905
//!
//! The pools themselves are `hal`'s (`hal::mem::pool`): they own memory. What needs the rest of
//! the kernel is here: [`PoolHost`] answers what the pools ask (a page of the kernel's map, the
//! uptime, `yield()`), [`sysctl_dopool`] copies their numbers out for `vmstat -m` and
//! `systat pool`, and [`pool_gc_start`] sweeps them once a second.
//!
//! ## Redesign
//! - `pool_allocator_single`, `_multi` and `_multi_ni`, structures of two function pointers and
//!   the page sizes, are one type, [`KmPages`]: a [`PageSource`] that is a value of
//!   [`PoolPages`] and the physical memory it asks for (`pr_crange`, which `pool_set_constraints`
//!   changed under the pool: here a pool with a constraint names a source that has it).
//! - `sysctl_dopool` asks `hal` for a copy of each record by the pool's serial, so it holds no
//!   reference on a pool.
//!
//! ## Deviations
//! - `kd_slowdown` is not passed: the thread that would set it, `uvm_km_page`'s, is not used on
//!   a machine with a direct map.

use core::ffi::c_void;
use core::marker::PhantomData;
use core::ptr::{self, NonNull};
use core::sync::atomic::{AtomicI32, Ordering};

use hal::arch::current::param::PAGE_SIZE;
use hal::bridges::AlreadyRegistered;
use hal::cpu::intr::{IPL_VM, splraise};
use hal::cpu::ncpus;
use hal::ds::pin::pin_static;
use hal::mem::malloc::{M_CANFAIL, M_WAITOK, MArray};
use hal::mem::memhost::{MemHost, PoolPages};
use hal::mem::pool::{self, PageSource};
use hal::sync::klock::{kernel_lock, kernel_unlock};
use hal::sync::sleep;
use hal::user::AbiBytes;
use sysdefs::base::errno::Errno;
use sysdefs::base::pool::{
    KERN_POOL_CACHE, KERN_POOL_CACHE_CPUS, KERN_POOL_NAME, KERN_POOL_NPOOLS, KERN_POOL_POOL,
    KinfoPoolCacheCpu,
};
use sysdefs::base::types::Vaddr;

use crate::base::sysctl::{self, M_TEMP, SysctlReq};
use crate::base::task::{SYSTQMP, Task, task_add};
use crate::proc::ProcGlue;
use crate::time::tc::getnsecuptime;
use crate::time::timeout::Timeout;
use crate::vm::km::{
    KMEM_DYN_INITIALIZER, KP_DIRTY, KV_ANY, KV_INTRSAFE, KV_PAGE, KmemDynMode, KmemPaMode,
    KmemVaMode, km_alloc, km_free,
};

/// Pages of the kernel's map for a pool, all of it memory `pa` allows.
pub struct KmPages {
    /// Which of the C's three allocators it is.
    which: PoolPages,
    /// The physical memory it takes.
    pa: fn() -> KmemPaMode,
}

impl KmPages {
    /// The source `which` with the constraint `pa`.
    pub const fn new(which: PoolPages, pa: fn() -> KmemPaMode) -> Self {
        Self { which, pa }
    }

    /// Runs `f` with the virtual mode of a page of `len` bytes, under what the C's allocator
    /// takes around `km_alloc` and `km_free`.
    fn with_mode<R>(&self, len: usize, aligned: bool, f: impl FnOnce(&KmemVaMode) -> R) -> R {
        let mode = |space| KmemVaMode {
            kv_align: if aligned { len } else { 0 },
            ..space
        };
        match self.which {
            PoolPages::Single => f(&KV_PAGE),
            PoolPages::Multi => {
                let _s = splraise(IPL_VM);
                f(&mode(KV_INTRSAFE))
            }
            PoolPages::MultiNi => {
                kernel_lock();
                let r = f(&mode(KV_ANY));
                kernel_unlock();
                r
            }
        }
    }
}

impl PageSource for KmPages {
    /// `pool_page_alloc`, `pool_multi_alloc` or `pool_multi_alloc_ni`.
    fn alloc(&self, len: usize, aligned: bool, wait: bool) -> Option<NonNull<u8>> {
        let kd = KmemDynMode {
            kd_waitok: wait,
            ..KMEM_DYN_INITIALIZER
        };
        let va = self.with_mode(len, aligned, |kv| km_alloc(len, kv, &(self.pa)(), &kd))?;
        NonNull::new(ptr::with_exposed_provenance_mut(va.as_usize()))
    }

    /// `pool_page_free`, `pool_multi_free` or `pool_multi_free_ni`.
    fn free(&self, page: NonNull<u8>, len: usize, aligned: bool) {
        let va = Vaddr::new(page.as_ptr().expose_provenance());
        self.with_mode(len, aligned, |kv| km_free(va, len, kv, &(self.pa)()));
    }

    /// `POOL_ALLOC_SIZES`: `pool_allocator_single`'s one page, or every power of two from one
    /// page to 2 GB; aligned to its size when the pool asks.
    fn sizes(&self) -> usize {
        const MAX: usize = 1 << 31;
        1 | match self.which {
            PoolPages::Single => PAGE_SIZE,
            PoolPages::Multi | PoolPages::MultiNi => (MAX | (MAX - 1)) & !(PAGE_SIZE - 1),
        }
    }
}

/// `kp_dirty`.
fn any_memory() -> KmemPaMode {
    KP_DIRTY
}

/// The source of a pool that names none.
pub(crate) fn pages(which: PoolPages) -> &'static KmPages {
    static SINGLE: KmPages = KmPages::new(PoolPages::Single, any_memory);
    static MULTI: KmPages = KmPages::new(PoolPages::Multi, any_memory);
    static MULTI_NI: KmPages = KmPages::new(PoolPages::MultiNi, any_memory);
    match which {
        PoolPages::Single => &SINGLE,
        PoolPages::Multi => &MULTI,
        PoolPages::MultiNi => &MULTI_NI,
    }
}

/// What `hal`'s allocators ask of the kernel, whose threads are `G`'s.
struct PoolHost<G>(PhantomData<fn() -> G>);

impl<G: ProcGlue> MemHost for PoolHost<G> {
    fn pool_pages(&self, which: PoolPages) -> &'static dyn PageSource {
        pages(which)
    }

    fn uptime_nsec(&self) -> u64 {
        getnsecuptime()
    }

    fn yield_now(&self) {
        crate::sched::r#yield::<G>();
    }

    /// The C asks `curproc != &proc0`; a thread-less host test may not wait either.
    fn may_wait(&self) -> bool {
        !sleep::cold()
            && G::with_curproc(|p| p.is_some_and(|p| !ptr::eq(p, G::tables().proc0().get_ref())))
    }
}

/// Gives `hal`'s allocators their [`MemHost`]. Once, before the first pool is made.
pub fn install<G: ProcGlue>() -> Result<(), AlreadyRegistered> {
    hal::bridges::register_mem_host(&PoolHost::<G>(PhantomData))
}

/// `pool_gc_tick`: hands the work to `systqmp`.
static POOL_GC_TICK: Timeout = Timeout::new(pool_gc_sched, ptr::null_mut());

/// `pool_gc_task`.
static POOL_GC_TASK: Task = Task::new(pool_gc_pages, ptr::null_mut());

/// `pool_gc_sched`.
fn pool_gc_sched(_null: *mut c_void) {
    task_add(&SYSTQMP, pin_static(&POOL_GC_TASK));
}

/// `pool_gc_pages`: every pool gives back one page, and one list of its caches, that has been
/// idle for eight seconds; again in a second.
fn pool_gc_pages(_null: *mut c_void) {
    pool::gc_sweep();
    pin_static(&POOL_GC_TICK).add_sec(1);
}

/// Starts the idle pool page garbage collector (`main`'s `pool_gc_pages(NULL)`).
pub fn pool_gc_start() {
    pool_gc_pages(ptr::null_mut());
}

/// `sysctl_dopool`: `kern.pool.npools`, and by a pool's serial number `kern.pool.name`,
/// `kern.pool.pool` (`struct kinfo_pool`), `kern.pool.cache` and `kern.pool.cache_cpus`. A new
/// value is not looked at, as in the C.
pub fn sysctl_dopool(name: &[i32], req: &mut SysctlReq<'_>) -> Result<(), Errno> {
    let req = &mut SysctlReq {
        oldp: req.oldp,
        oldlenp: &mut *req.oldlenp,
        newp: 0,
        newlen: 0,
    };
    let Some(&what) = name.first() else {
        return Err(Errno::EOPNOTSUPP);
    };
    match what {
        KERN_POOL_NPOOLS if name.len() == 1 => {
            return sysctl::rdint(req, pool::npools() as i32);
        }
        KERN_POOL_NPOOLS | KERN_POOL_NAME | KERN_POOL_POOL | KERN_POOL_CACHE
        | KERN_POOL_CACHE_CPUS => {}
        _ => return Err(Errno::EOPNOTSUPP),
    }
    let &[_, serial] = name else {
        return Err(Errno::ENOTDIR);
    };
    if what == KERN_POOL_NPOOLS {
        return Err(Errno::ENOTDIR);
    }
    let serial = u32::try_from(serial).map_err(|_| Errno::ENOENT)?;

    match what {
        KERN_POOL_NAME => {
            let name = pool::name(serial).ok_or(Errno::ENOENT)?;
            sysctl::rdstring(req, name.as_bytes())
        }
        KERN_POOL_POOL => {
            let pi = pool::info(serial).ok_or(Errno::ENOENT)?;
            sysctl::rdstruct(req, pi.as_bytes())
        }
        KERN_POOL_CACHE => {
            let kpc = pool::cache_info(serial).ok_or(Errno::ENOENT)?;
            sysctl::rdstruct(req, kpc.ok_or(Errno::EOPNOTSUPP)?.as_bytes())
        }
        _ => cache_cpus(serial, req),
    }
}

/// `pool_cache_cpus_info`: an entry for each CPU found.
fn cache_cpus(serial: u32, req: &mut SysctlReq<'_>) -> Result<(), Errno> {
    // Whether there is such a pool, and with caches, comes before the room's length.
    pool::cache_cpus(serial, &mut [])
        .ok_or(Errno::ENOENT)?
        .ok_or(Errno::EOPNOTSUPP)?;
    if !req.oldlenp.is_multiple_of(size_of::<KinfoPoolCacheCpu>()) {
        return Err(Errno::EINVAL);
    }
    let mut kpcc = MArray::new(M_TEMP, M_WAITOK | M_CANFAIL, ncpus(), |_| {
        KinfoPoolCacheCpu::default()
    })
    .ok_or(Errno::EIO)?;
    pool::cache_cpus(serial, &mut kpcc);
    sysctl::rdstruct(req, hal::user::bytes_of(&*kpcc))
}

/// `kern.pool_debug`: a change gives back every pool's empty pages.
pub fn sysctl_pool_debug(req: &mut SysctlReq<'_>) -> Result<(), Errno> {
    let old = pool::POOL_DEBUG.load(Ordering::Relaxed);
    let new = AtomicI32::new(old);
    sysctl::int(req, &new)?;
    let new = new.into_inner();
    if new != old
        && pool::POOL_DEBUG
            .compare_exchange(old, new, Ordering::Relaxed, Ordering::Relaxed)
            .is_ok()
    {
        pool::reclaim_all();
    }
    Ok(())
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use std::{assert, assert_eq};

    use sysdefs::base::pool::KinfoPool;

    use super::*;
    use crate::testutil;

    /// This module's range of the user-copy double.
    const U: usize = testutil::USER_BASE + 0xE800;

    /// `kern.pool.<name>` read into `room` bytes at [`U`]: the length answered.
    fn read(name: &[i32], room: usize) -> Result<usize, Errno> {
        let mut len = room;
        let req = &mut SysctlReq {
            oldp: if room == 0 { 0 } else { U },
            oldlenp: &mut len,
            newp: 0,
            newlen: 0,
        };
        sysctl_dopool(name, req).map(|()| len)
    }

    #[test]
    fn the_sources_give_the_pages_the_c_s_allocators_do() {
        let _g = testutil::pages_install(16 << 20);
        testutil::kernel_maps_install();
        let all = !(PAGE_SIZE - 1) & 0xffff_ffff | 1;
        for (which, sizes, len) in [
            (PoolPages::Single, PAGE_SIZE | 1, PAGE_SIZE),
            (PoolPages::Multi, all, 4 * PAGE_SIZE),
            (PoolPages::MultiNi, all, 8 * PAGE_SIZE),
        ] {
            let src = pages(which);
            assert_eq!(src.sizes(), sizes, "{which:?}");
            let page = src.alloc(len, true, false).expect("a page");
            assert!(page.as_ptr().addr().is_multiple_of(len), "{which:?}");
            // Locks and level are as they were.
            assert_eq!(testutil::kernel_lock_depth(), 0);
            assert_eq!(hal::cpu::curcpu().cpl(), 0);
            src.free(page, len, true);
        }
    }

    #[test]
    fn kern_pool_answers_by_serial_with_the_c_s_errors() {
        testutil::install();
        pool::percpu_init();
        let n = read(&[KERN_POOL_NPOOLS], 4).expect("npools");
        assert_eq!(n, 4);
        let npools = pool::npools();
        assert!(npools >= 2);

        // `hal`'s own two pools are the first made.
        let serial = (1..=npools as i32 + 1)
            .find(|s| pool::name(*s as u32) == Some("percpumem"))
            .expect("percpumem");
        assert_eq!(read(&[KERN_POOL_NAME, serial], 64), Ok(10));
        assert_eq!(
            testutil::user_bytes(U, 10).expect("the name"),
            b"percpumem\0"
        );
        assert_eq!(read(&[KERN_POOL_NAME, serial], 5), Err(Errno::ENOMEM));
        let size = size_of::<KinfoPool>();
        assert_eq!(read(&[KERN_POOL_POOL, serial], 0), Ok(size));
        assert_eq!(read(&[KERN_POOL_POOL, serial], size), Ok(size));
        let pi = pool::info(serial as u32).expect("its record");
        assert_eq!(
            testutil::user_bytes(U, size).expect("the record"),
            pi.as_bytes()
        );
        assert_eq!(pi.pr_size as usize, 8 * ncpus());

        for (name, want) in [
            (&[][..], Errno::EOPNOTSUPP),
            (&[0], Errno::EOPNOTSUPP),
            (&[99, 1], Errno::EOPNOTSUPP),
            (&[KERN_POOL_NPOOLS, 1], Errno::ENOTDIR),
            (&[KERN_POOL_NAME], Errno::ENOTDIR),
            (&[KERN_POOL_POOL, 1, 1], Errno::ENOTDIR),
            (&[KERN_POOL_POOL, 0], Errno::ENOENT),
            (&[KERN_POOL_POOL, -1], Errno::ENOENT),
            (&[KERN_POOL_NAME, i32::MAX], Errno::ENOENT),
            (&[KERN_POOL_CACHE, i32::MAX], Errno::ENOENT),
            (&[KERN_POOL_CACHE_CPUS, i32::MAX], Errno::ENOENT),
            // A pool with no caches says so before it looks at the room.
            (&[KERN_POOL_CACHE, serial], Errno::EOPNOTSUPP),
            (&[KERN_POOL_CACHE_CPUS, serial], Errno::EOPNOTSUPP),
        ] {
            assert_eq!(read(name, 7), Err(want), "{name:?}");
        }
    }
}
/* </TESTS> */
