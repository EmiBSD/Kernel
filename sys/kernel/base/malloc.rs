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
 * Copyright (c) 1987, 1991, 1993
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
 *	@(#)kern_malloc.c	8.3 (Berkeley) 1/4/94
 */
/* </LICENSES> */

/* <CODE> */
//! The kernel's side of `malloc(9)`: how large its map is, what `kmeminit` needs of the VM
//! system, and `kern.malloc`.
//!
//! Upstream: sys/kern/kern_malloc.c @ 3ce1f3f79392
//! LZ: sys/kern/kern_malloc.rs@e8249449d905
//!
//! The allocator is `hal`'s (`hal::mem::kmem`): it owns memory. [`kmeminit`] makes `kmem_map`
//! and hands its bounds over; [`sysctl_malloc`] copies the numbers out for `vmstat -m`.
//!
//! ## Redesign
//! - `kmeminit_nkmempages`, which left its number in a global for `kmeminit` and the machine's
//!   bootstrap, gives it: [`nkmempages`]. `physmem` is what both compute it from, and is
//!   complete before the first asks.
//! - `buckstring`, printed by `kmeminit`, is a constant: the bucket sizes are.
//!
//! ## Deviations
//! - `option NKMEMPAGES`, and a patched `nkmempages`: `config(8)`'s, not here.
//! - On a machine without an MMU (`PMAP_NOMMU`: the host test double) `kmem_map` is not made:
//!   the arena is the direct map of the loaded memory, from the lowest frame to the highest.

use hal::mem::kmbuf::KmBuf;
use hal::mem::kmem::{self, KMEMSTATS, Kmemusage};
use hal::mem::malloc::MArray;
use hal::sync::once::OnceStatic;
use hal::user::AbiBytes;
use hal::vm::param::{atop, ptoa, round_page};
use hal::vm::pmap::{PMAP_NOMMU, direct_map};
use sysdefs::base::errno::Errno;
use sysdefs::base::malloc::{
    INITKMEMNAMES, KERN_MALLOC_BUCKET, KERN_MALLOC_BUCKETS, KERN_MALLOC_KMEMNAMES,
    KERN_MALLOC_KMEMSTATS, M_LAST, M_SYSCTL, M_WAITOK,
};
use sysdefs::base::types::Paddr;

use core::sync::atomic::Ordering;

use crate::assert::kpanic;
use crate::base::sysctl::{self, SysctlReq};
use crate::vm::km::{
    KvMap, VM_KERNEL_SPACE_SIZE, install_submap, kernel_map, page_memory, uvm_km_suballoc,
};
use crate::vm::map::{VM_MAP_INTRSAFE, VmMap};
use crate::vm::page::{PHYSMEM, vm_physmem};

/// `kmem_map_store`.
static KMEM_MAP_STORE: VmMap = VmMap::new(0, 0);

/// `buckstring`: the sizes of the buckets, `KMEMSTATS`' alone.
const BUCKSTRING: &str = if KMEMSTATS {
    "16,32,64,128,256,512,1024,2048,4096,8192,16384,32768,65536,131072,262144,524288"
} else {
    ""
};

/// `memall`: the names of the types, in the order of their numbers.
static MEMALL: OnceStatic<&'static [u8]> = OnceStatic::new();

/// `kmeminit_nkmempages`: the pages of `kmem_map` for a machine of `physmem` pages and a kernel
/// address space of `space` bytes.
///
/// Up to 1 GB of memory, a quarter of it; above, 16 MB more for each GB. No more than 64 MB of
/// a space of up to 512 MB, 128 MB of one of up to 1 GB, or a quarter of a larger one.
const fn nkmempages_for(physmem: usize, space: usize) -> usize {
    const MB: usize = 1 << 20;
    let one_g = atop(1024 * MB);
    let npages = if physmem > one_g {
        one_g / 4 + (physmem - one_g) / 64
    } else {
        physmem / 4
    };
    let most = if space <= 512 * MB {
        atop(64 * MB)
    } else if space <= 1024 * MB {
        atop(128 * MB)
    } else {
        atop(space) / 4
    };
    if npages < most { npages } else { most }
}

/// `nkmempages`: the pages of this machine's `kmem_map`, once `physmem` is known.
pub fn nkmempages() -> usize {
    nkmempages_for(PHYSMEM.load(Ordering::Relaxed), VM_KERNEL_SPACE_SIZE)
}

/// `kmeminit`: `malloc(9)` may be used after it. Once, with the page system and `kernel_map` up.
pub fn kmeminit() {
    let npages = nkmempages();
    let (base, limit) = if PMAP_NOMMU {
        direct_arena()
    } else {
        let (mut base, mut limit) = (kernel_map().min_offset(), 0);
        let map = uvm_km_suballoc(
            kernel_map(),
            &mut base,
            &mut limit,
            ptoa(npages),
            VM_MAP_INTRSAFE,
            false,
            Some(&KMEM_MAP_STORE),
        );
        install_submap(KvMap::Kmem, map);
        (base, limit)
    };
    let pages = atop(limit - base);
    let len = round_page(pages * size_of::<Kmemusage>());
    let Some(usage) = KmBuf::alloc_wired(page_memory(), len, true) else {
        kpanic(format_args!("kmeminit: no memory for kmemusage"));
    };
    let usage = usage.leak_slice(|_| Kmemusage::new());
    kmem::kmem_init(base, limit, npages, usage);

    if KMEMSTATS || cfg!(feature = "diagnostic") {
        // The same names whenever it is made: a host test's second call keeps the first.
        let _ = MEMALL.set(memall());
    }
}

/// `PMAP_NOMMU`'s arena: the direct map from the lowest loaded frame to the highest.
fn direct_arena() -> (usize, usize) {
    let segs = vm_physmem();
    let first = segs.iter().map(|seg| seg.start).min();
    let end = segs.iter().map(|seg| seg.end).max();
    let (Some(first), Some(end)) = (first, end) else {
        kpanic(format_args!("kmeminit: no physical memory"));
    };
    let base = direct_map(Paddr::new(ptoa(first))).as_usize();
    (base, base + ptoa(end - first))
}

/// `memall`'s making: "free,,devbuf,,pcb,...", a comma after each name but the last, spaces
/// made underscores, in a block as long as the C's (`M_LAST` bytes more than the string).
fn memall() -> &'static [u8] {
    let mut names = INITKMEMNAMES
        .iter()
        .enumerate()
        .flat_map(|(i, name)| {
            let comma = if i == 0 { "" } else { "," };
            comma.bytes().chain(name.unwrap_or("").bytes())
        })
        .map(|c| if c == b' ' { b'_' } else { c });
    let totlen: usize = INITKMEMNAMES
        .iter()
        .map(|name| name.map_or(0, str::len) + 1)
        .sum();
    let len = totlen + M_LAST as usize;
    match MArray::new(M_SYSCTL, M_WAITOK, len, |_| names.next().unwrap_or(0)) {
        Some(memall) => MArray::leak(memall),
        None => kpanic(format_args!("kmeminit: no memory for memall")),
    }
}

/// `sysctl_malloc`: `kern.malloc`, whose names after `buckets` and `kmemnames` take one number.
pub fn sysctl_malloc(name: &[i32], req: &mut SysctlReq<'_>) -> Result<(), Errno> {
    match *name {
        [] => Err(Errno::ENOTDIR),
        [KERN_MALLOC_BUCKETS, ..] => sysctl::rdstring(req, BUCKSTRING.as_bytes()),
        [KERN_MALLOC_KMEMNAMES, ..] if KMEMSTATS || cfg!(feature = "diagnostic") => {
            sysctl::rdstring(req, MEMALL.get().copied().unwrap_or_default())
        }
        [KERN_MALLOC_KMEMNAMES, ..] => Err(Errno::EOPNOTSUPP),
        [KERN_MALLOC_BUCKET, size] => {
            // A negative size is a very large `size_t`, as in the C: the last bucket.
            sysctl::rdstruct(req, kmem::bucket_info(size as usize).as_bytes())
        }
        [KERN_MALLOC_KMEMSTATS, ty] if KMEMSTATS => {
            let ks = kmem::type_info(ty).ok_or(Errno::EINVAL)?;
            sysctl::rdstruct(req, ks.as_bytes())
        }
        [_, _] => Err(Errno::EOPNOTSUPP),
        _ => Err(Errno::ENOTDIR),
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil;
    use hal::arch::current::param::PAGE_SIZE;
    use hal::mem::malloc::MBox;
    use hal::vm::uvmexp::UVMEXP;
    use std::string::String;
    use sysdefs::base::malloc::{Kmembuckets, Kmemstats, M_NOWAIT, M_TEMP};

    /// This module's range of the user-copy double, used under the memory's lock.
    const U: usize = testutil::USER_BASE + 0x2_C100;

    const MB: usize = 1 << 20;
    const GB: usize = 1 << 30;

    #[test]
    fn a_quarter_of_the_memory_and_a_sixty_fourth_past_1_gb() {
        for (physmem, space, bytes) in [
            (256 * MB, 512 * GB, 64 * MB),
            (GB, 512 * GB, 256 * MB),
            (2 * GB, 512 * GB, 272 * MB),
            (64 * GB, 512 * GB, 256 * MB + 63 * 16 * MB),
            // Clamped by the address space.
            (GB, 512 * MB, 64 * MB),
            (GB, 512 * MB + PAGE_SIZE, 128 * MB),
            (GB, GB, 128 * MB),
            (64 * GB, 2 * GB, 512 * MB),
            (128 * MB, GB, 32 * MB),
        ] {
            let pages = nkmempages_for(atop(physmem), space);
            assert_eq!(pages, atop(bytes), "{physmem:#x} {space:#x}");
        }
    }

    /// `kern.malloc.<name>` read into `room` bytes at [`U`]: the length answered.
    fn read(name: &[i32], room: usize, newp: usize) -> Result<usize, Errno> {
        let mut len = room;
        let req = &mut SysctlReq {
            oldp: if room == 0 { 0 } else { U },
            oldlenp: &mut len,
            newp,
            newlen: 0,
        };
        sysctl_malloc(name, req).map(|()| len)
    }

    /// The string `name` answers with, without its NUL.
    fn string(name: &[i32]) -> String {
        let len = read(name, 4096, 0).expect("a string");
        assert_eq!(read(name, 0, 0), Ok(len));
        let mut s = testutil::user_bytes(U, len).expect("the string");
        assert_eq!(s.pop(), Some(0));
        String::from_utf8(s).expect("ASCII")
    }

    /// Kernel memory and `malloc(9)` over it.
    fn setup() -> std::sync::MutexGuard<'static, ()> {
        testutil::install();
        let g = testutil::pages_install(16 << 20);
        PHYSMEM.store(4096, Ordering::Relaxed);
        kmeminit();
        PHYSMEM.store(0, Ordering::Relaxed);
        g
    }

    #[test]
    fn kern_malloc_answers_with_the_c_s_errors() {
        let _g = setup();
        // No number, or too many, is not a leaf; the two strings do not look.
        for name in [
            &[][..],
            &[KERN_MALLOC_BUCKET],
            &[KERN_MALLOC_BUCKET, 16, 0],
            &[KERN_MALLOC_KMEMSTATS],
            &[99],
        ] {
            assert_eq!(read(name, 128, 0), Err(Errno::ENOTDIR), "{name:?}");
        }
        assert_eq!(read(&[99, 0], 128, 0), Err(Errno::EOPNOTSUPP));
        assert_eq!(read(&[0, 0], 128, 0), Err(Errno::EOPNOTSUPP));
        // Read-only, and all or nothing.
        let bucket = &[KERN_MALLOC_BUCKET, 16];
        assert_eq!(read(bucket, 72, 1), Err(Errno::EPERM));
        assert_eq!(read(bucket, 71, 0), Err(Errno::ENOMEM));
        assert_eq!(read(bucket, 72, 0), Ok(72));
        assert_eq!(read(bucket, 0, 0), Ok(72));
        let names = [KERN_MALLOC_BUCKETS, KERN_MALLOC_KMEMNAMES];
        for name in names.into_iter().take(if KMEMSTATS { 2 } else { 1 }) {
            assert_eq!(read(&[name], 4096, 1), Err(Errno::EPERM));
            let len = string(&[name]).len();
            assert_eq!(
                read(&[name], len, 0),
                if len == 0 { Ok(1) } else { Err(Errno::ENOMEM) }
            );
            assert_eq!(string(&[name, 1, 2]).len(), len);
        }
    }

    #[test]
    fn a_bucket_is_named_by_any_size_it_serves() {
        let _g = setup();
        for (size, pages) in [
            (0, 256),
            (1, 256),
            (16, 256),
            (17, 128),
            (4096, 1),
            (i32::MAX, 1),
            (-1, 1),
            (i32::MIN, 1),
        ] {
            assert_eq!(read(&[KERN_MALLOC_BUCKET, size], 72, 0), Ok(72));
            let mut kb = Kmembuckets::default();
            let bytes = testutil::user_bytes(U, 72).expect("the record");
            kb.as_bytes_mut().copy_from_slice(&bytes);
            assert_eq!(kb.kb_freelist, [0; 3]);
            let want = if KMEMSTATS { pages } else { 0 };
            assert_eq!(kb.kb_elmpercl, want, "{size}");
        }
    }

    /// The string of the sizes is the buckets' own: a request of each has its bucket, whose
    /// last block is its size.
    #[test]
    fn the_sizes_are_the_buckets() {
        if !KMEMSTATS {
            return;
        }
        let _g = setup();
        let sizes = string(&[KERN_MALLOC_BUCKETS]);
        let sizes: std::vec::Vec<usize> = sizes
            .split(',')
            .map(|s| s.parse().expect("a size"))
            .collect();
        let want: std::vec::Vec<usize> = (4..20).map(|b| 1 << b).collect();
        assert_eq!(sizes, want);
    }

    #[test]
    fn the_names_and_the_records_go_by_type() {
        if !KMEMSTATS {
            return assert_eq!(
                read(&[KERN_MALLOC_KMEMSTATS, 2], 64, 0),
                Err(Errno::EOPNOTSUPP)
            );
        }
        let _g = setup();
        let names = string(&[KERN_MALLOC_KMEMNAMES]);
        assert!(names.starts_with("free,,devbuf,,pcb,rtable,"));
        assert!(names.ends_with(",DRM"));
        let names: std::vec::Vec<&str> = names.split(',').collect();
        assert_eq!(names.len(), M_LAST as usize);
        for (ty, (name, want)) in names.iter().zip(INITKMEMNAMES).enumerate() {
            assert_eq!(*name, want.unwrap_or("").replace(' ', "_"), "{ty}");
        }
        for ty in [-1, i32::MIN, M_LAST, i32::MAX] {
            assert_eq!(
                read(&[KERN_MALLOC_KMEMSTATS, ty], 64, 0),
                Err(Errno::EINVAL)
            );
        }
        assert_eq!(read(&[KERN_MALLOC_KMEMSTATS, M_LAST - 1], 64, 0), Ok(64));
        assert_eq!(read(&[KERN_MALLOC_KMEMSTATS, M_TEMP], 64, 0), Ok(64));
        let mut ks = Kmemstats::default();
        let bytes = testutil::user_bytes(U, 64).expect("the record");
        ks.as_bytes_mut().copy_from_slice(&bytes);
        // 60 % of a quarter of the 16 MB.
        assert_eq!(ks.ks_limit, 1024 * PAGE_SIZE as i64 * 6 / 10);
    }

    /// What `kmeminit` made serves: boxes of `malloc(9)` itself, the tests' double beside it.
    /// The kernel's own pages back them, are counted under their type and go back when they
    /// should.
    #[test]
    fn the_arena_serves_boxes() {
        let _g = setup();
        let of = |ty| kmem::type_info(ty).expect("a type");
        let segs = vm_physmem();
        let ours = ptoa(segs[0].start)..ptoa(segs[0].end);
        let free = UVMEXP.free.load(Ordering::Relaxed);
        let doubles = testutil::malloc_out(M_TEMP);

        let mut small: std::vec::Vec<MBox<[u64; 8]>> = (0..65)
            .map(|i| MBox::new_native(M_TEMP, M_WAITOK, [i; 8]).expect("a block"))
            .collect();
        for (i, b) in small.iter_mut().enumerate() {
            assert!(ours.contains(&core::ptr::from_ref(&**b).addr()));
            assert_eq!(**b, [i as u64; 8]);
            b[7] = 0;
        }
        // 64 to a page.
        assert_eq!(free - UVMEXP.free.load(Ordering::Relaxed), 2);
        let large = MBox::new_native(M_TEMP, M_NOWAIT, [7u8; 3 * PAGE_SIZE]).expect("pages");
        assert_eq!(free - UVMEXP.free.load(Ordering::Relaxed), 5);
        if KMEMSTATS {
            assert_eq!(of(M_TEMP).ks_inuse, 66);
            assert_eq!(of(M_TEMP).ks_memuse, (65 * 64 + 3 * PAGE_SIZE) as i64);
            assert_eq!(kmem::bucket_info(64).kb_calls, 65);
        }
        assert_eq!(MBox::into_inner(large)[3 * PAGE_SIZE - 1], 7);
        drop(small);
        assert_eq!((of(M_TEMP).ks_inuse, of(M_TEMP).ks_memuse), (0, 0));
        assert_eq!(free - UVMEXP.free.load(Ordering::Relaxed), 2);
        assert_eq!(testutil::malloc_out(M_TEMP), doubles);
    }

    /// The two records byte for byte as `kern.malloc` has always given them: the literals are
    /// what LZ's field-by-field encoders gave.
    #[test]
    fn the_records_bytes_are_userlands() {
        // Eight bytes that differ, the first being `k`.
        let long = |k: u8| 0x0807_0605_0403_0200 + u64::from(k);
        let kb = Kmembuckets {
            kb_calls: long(1),
            kb_total: long(2),
            kb_totalfree: long(3),
            kb_elmpercl: long(4),
            kb_highwat: long(5),
            kb_couldfree: long(6),
            ..Default::default()
        };
        let kmembuckets: [[u8; 8]; 9] = [
            [0; 8],
            [0; 8],
            [0; 8],
            [1, 2, 3, 4, 5, 6, 7, 8],
            [2, 2, 3, 4, 5, 6, 7, 8],
            [3, 2, 3, 4, 5, 6, 7, 8],
            [4, 2, 3, 4, 5, 6, 7, 8],
            [5, 2, 3, 4, 5, 6, 7, 8],
            [6, 2, 3, 4, 5, 6, 7, 8],
        ];
        assert_eq!(kb.as_bytes(), kmembuckets.as_flattened());

        let slong = |k: u8| long(k).cast_signed();
        let ks = Kmemstats {
            ks_inuse: slong(1),
            ks_calls: slong(2),
            ks_memuse: slong(3),
            ks_limblocks: 0x0204,
            ks_maxused: slong(5),
            ks_limit: slong(6),
            ks_size: slong(7),
            ks_spare: -2,
            ..Default::default()
        };
        let kmemstats: [[u8; 8]; 8] = [
            [1, 2, 3, 4, 5, 6, 7, 8],
            [2, 2, 3, 4, 5, 6, 7, 8],
            [3, 2, 3, 4, 5, 6, 7, 8],
            [4, 2, 0, 0, 0, 0, 0, 0],
            [5, 2, 3, 4, 5, 6, 7, 8],
            [6, 2, 3, 4, 5, 6, 7, 8],
            [7, 2, 3, 4, 5, 6, 7, 8],
            [0xfe, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
        ];
        assert_eq!(ks.as_bytes(), kmemstats.as_flattened());
    }
}
/* </TESTS> */
