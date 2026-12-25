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
//! `<uvm/uvmexp.h>`'s interface to userland: the `vm` MIBs and `struct uvmexp` as `sysctl(2)`
//! copies it out. The live counters (`uvmexp`, `uvmexp_counters`) are `hal::vm::uvmexp`'s.
//!
//! Upstream: sys/uvm/uvmexp.h @ 3ce1f3f79392
//! LZ: sys/uvm/uvmexp.rs@3c62ede68802
//!
//! ## Deviations
//! - The structure's name is `UvmexpCopy`: the kernel's live `struct uvmexp` is atomics
//!   (`hal::vm::uvmexp::Uvmexp`), and its `snapshot` fills this one.
//!
//! ## Redesign
//! - N9.0.10a: moved from `hal::vm::uvmexp` into `sysdefs` (decision 54); `c_abi!` binds it
//!   and `crate::check` holds it to the header's. It is `crate::abi_pod!`, so its bytes are
//!   read with `hal::user::bytes_of` (N3.5's field-by-field `to_ne_bytes` is gone).

crate::c_abi! {
    after "sys/types.h";
    struct uvmexp = UvmexpCopy;
}

/// `struct vmmeter`.
pub const VM_METER: i32 = 1;

/// `struct loadavg`.
pub const VM_LOADAVG: i32 = 2;

/// `PSSTRINGS`.
pub const VM_PSSTRINGS: i32 = 3;

/// `struct uvmexp`.
pub const VM_UVMEXP: i32 = 4;

/// `int`.
pub const VM_SWAPENCRYPT: i32 = 5;

/// `int` - # kmem_map pages.
pub const VM_NKMEMPAGES: i32 = 6;

/// `anonmin`.
pub const VM_ANONMIN: i32 = 7;

/// `vtextmin`.
pub const VM_VTEXTMIN: i32 = 8;

/// `vnodemin`.
pub const VM_VNODEMIN: i32 = 9;

/// `maxslp`.
pub const VM_MAXSLP: i32 = 10;

/// `uspace`.
pub const VM_USPACE: i32 = 11;

/// Config for userland malloc.
pub const VM_MALLOC_CONF: i32 = 12;

/// Number of valid vm ids.
pub const VM_MAXID: i32 = 13;

/// `struct uvmexp`, the plain structure of `int`s that `sysctl({CTL_VM, VM_UVMEXP})`
/// copies out. Locks, as in the C: `a` atomic, `I` immutable after creation, `K` kernel
/// lock, `F` `uvm_lock_fpageq`, `L` `uvm_lock_pageq`, `S` `uvm_swap_data_lock`, `p` per-CPU
/// copies, `o` page daemon only. The one instance, atomics, is `hal::vm::uvmexp::Uvmexp`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct UvmexpCopy {
    // vm_page constants
    /// Size of a page (`PAGE_SIZE`): must be power of 2.
    pub pagesize: i32,
    /// Page mask.
    pub pagemask: i32,
    /// Page shift.
    pub pageshift: i32,

    // vm_page counters
    /// \[I\] number of pages we manage.
    pub npages: i32,
    /// \[aF\] number of free pages.
    pub free: i32,
    /// \[aL\] # of active pages.
    pub active: i32,
    /// \[aL\] # of pages that we free'd but may want back.
    pub inactive: i32,
    /// \[a\] # number of pages in the process of being paged out.
    pub paging: i32,
    /// \[a\] # number of wired pages.
    pub wired: i32,

    /// \[aF\] number of zero'd pages.
    pub zeropages: i32,
    /// \[I\] # of pages reserved for pagedaemon.
    pub reserve_pagedaemon: i32,
    /// \[I\] # of pages reserved for kernel.
    pub reserve_kernel: i32,
    /// \[a\] # of pages in per-CPU caches.
    pub percpucaches: i32,
    /// XXX # of pages used by vnode page cache.
    pub vnodepages: i32,
    /// XXX # of pages used by vtext vnodes.
    pub vtextpages: i32,

    // pageout params
    /// \[I\] min number of free pages.
    pub freemin: i32,
    /// \[I\] target number of free pages.
    pub freetarg: i32,
    /// Target number of inactive pages.
    pub inactarg: i32,
    /// \[I\] max number of wired pages.
    pub wiredmax: i32,
    /// Min threshold for anon pages.
    pub anonmin: i32,
    /// Min threshold for vtext pages.
    pub vtextmin: i32,
    /// Min threshold for vnode pages.
    pub vnodemin: i32,
    /// Min percent anon pages.
    pub anonminpct: i32,
    /// Min percent vtext pages.
    pub vtextminpct: i32,
    /// Min percent vnode pages.
    pub vnodeminpct: i32,

    // swap
    /// \[aS\] number of configured swap devices in system.
    pub nswapdev: i32,
    /// \[aS\] number of PAGE_SIZE'ed swap pages.
    pub swpages: i32,
    /// \[aS\] number of swap pages in use.
    pub swpginuse: i32,
    /// \[a\] number of swap pages in use, not also in RAM.
    pub swpgonly: i32,
    /// \[a\] number of swap pages moved from disk to RAM.
    pub nswget: i32,
    /// XXX number total of anon's in system.
    pub nanon: i32,
    /// Formerly nanonneeded.
    pub unused05: i32,
    /// Formerly nfreeanon.
    pub unused06: i32,

    // stat counters
    /// \[p\] page fault count.
    pub faults: i32,
    /// \[a\] trap count.
    pub traps: i32,
    /// \[a\] interrupt count.
    pub intrs: i32,
    /// Context switch count.
    pub swtch: i32,
    /// \[a\] software interrupt count.
    pub softs: i32,
    /// \[a\] system calls.
    pub syscalls: i32,
    /// \[p\] pagein operation count (pageouts are in pdpageouts below).
    pub pageins: i32,
    /// \[a\] # of pagealloc from per-CPU cache.
    pub pcphit: i32,
    /// \[a\] # of times a per-CPU cache was empty.
    pub pcpmiss: i32,
    /// Pages swapped in.
    pub pgswapin: i32,
    /// \[a\] pages swapped out.
    pub pgswapout: i32,
    /// Forks.
    pub forks: i32,
    /// Forks where parent waits.
    pub forks_ppwait: i32,
    /// Forks where vmspace is shared.
    pub forks_sharevm: i32,
    /// \[a\] pagealloc where zero wanted and zero was available.
    pub pga_zerohit: i32,
    /// \[a\] pagealloc where zero wanted and zero not available.
    pub pga_zeromiss: i32,
    /// Formerly zeroaborts.
    pub unused09: i32,

    // fault subcounters
    /// \[p\] # of times fault was out of ram.
    pub fltnoram: i32,
    /// \[p\] # of times fault was out of anons.
    pub fltnoanon: i32,
    /// \[p\] # of times fault was out of amap chunks.
    pub fltnoamap: i32,
    /// \[p\] # of times fault had to wait on a page.
    pub fltpgwait: i32,
    /// \[p\] # of times fault found a released page.
    pub fltpgrele: i32,
    /// \[p\] # of times fault relock is a success.
    pub fltrelck: i32,
    /// \[p\] # of times fault relock failed.
    pub fltnorelck: i32,
    /// \[p\] # of times fault gets anon page.
    pub fltanget: i32,
    /// \[p\] # of times fault retrys an anon get.
    pub fltanretry: i32,
    /// \[p\] # of times fault clears "needs copy".
    pub fltamcopy: i32,
    /// \[p\] # of times fault maps a neighbor anon page.
    pub fltnamap: i32,
    /// \[p\] # of times fault maps a neighbor obj page.
    pub fltnomap: i32,
    /// \[p\] # of times fault does a locked pgo_get.
    pub fltlget: i32,
    /// \[p\] # of times fault does an unlocked get.
    pub fltget: i32,
    /// \[p\] # of times fault anon (case 1a).
    pub flt_anon: i32,
    /// \[p\] # of times fault anon cow (case 1b).
    pub flt_acow: i32,
    /// \[p\] # of times fault is on object page (2a).
    pub flt_obj: i32,
    /// \[p\] # of times fault promotes with copy (2b).
    pub flt_prcopy: i32,
    /// \[p\] # of times fault promotes with zerofill (2b).
    pub flt_przero: i32,
    /// \[p\] # of times fault upgrade is a success.
    pub fltup: i32,
    /// \[p\] # of times fault upgrade failed.
    pub fltnoup: i32,

    // daemon counters
    /// \[ao\] # of times daemon woke up.
    pub pdwoke: i32,
    /// \[ao\] # of times daemon scanned for free pages.
    pub pdrevs: i32,
    /// \[o\] # of times daemon called for swapout.
    pub pdswout: i32,
    /// \[ao\] # of pages daemon freed since boot.
    pub pdfreed: i32,
    /// \[ao\] # of pages daemon scanned since boot.
    pub pdscans: i32,
    /// \[ao\] # of anonymous pages scanned by daemon.
    pub pdanscan: i32,
    /// \[ao\] # of object pages scanned by daemon.
    pub pdobscan: i32,
    /// \[ao\] # of pages daemon reactivated since boot.
    pub pdreact: i32,
    /// \[ao\] # of times daemon found a busy page.
    pub pdbusy: i32,
    /// \[ao\] # of times daemon started a pageout.
    pub pdpageouts: i32,
    /// \[ao\] # of times daemon got a pending pagout.
    pub pdpending: i32,
    /// \[ao\] # of pages daemon deactivates.
    pub pddeact: i32,
    /// \[ao\] # of pages delayed because swap crypt busy.
    pub swpskip: i32,

    /// \[a\] FPU context switches.
    pub fpswtch: i32,
    /// \[a\] number of kernel map entries.
    pub kmapent: i32,
}

crate::abi_pod!(UvmexpCopy {
    pagesize: i32,
    pagemask: i32,
    pageshift: i32,
    npages: i32,
    free: i32,
    active: i32,
    inactive: i32,
    paging: i32,
    wired: i32,
    zeropages: i32,
    reserve_pagedaemon: i32,
    reserve_kernel: i32,
    percpucaches: i32,
    vnodepages: i32,
    vtextpages: i32,
    freemin: i32,
    freetarg: i32,
    inactarg: i32,
    wiredmax: i32,
    anonmin: i32,
    vtextmin: i32,
    vnodemin: i32,
    anonminpct: i32,
    vtextminpct: i32,
    vnodeminpct: i32,
    nswapdev: i32,
    swpages: i32,
    swpginuse: i32,
    swpgonly: i32,
    nswget: i32,
    nanon: i32,
    unused05: i32,
    unused06: i32,
    faults: i32,
    traps: i32,
    intrs: i32,
    swtch: i32,
    softs: i32,
    syscalls: i32,
    pageins: i32,
    pcphit: i32,
    pcpmiss: i32,
    pgswapin: i32,
    pgswapout: i32,
    forks: i32,
    forks_ppwait: i32,
    forks_sharevm: i32,
    pga_zerohit: i32,
    pga_zeromiss: i32,
    unused09: i32,
    fltnoram: i32,
    fltnoanon: i32,
    fltnoamap: i32,
    fltpgwait: i32,
    fltpgrele: i32,
    fltrelck: i32,
    fltnorelck: i32,
    fltanget: i32,
    fltanretry: i32,
    fltamcopy: i32,
    fltnamap: i32,
    fltnomap: i32,
    fltlget: i32,
    fltget: i32,
    flt_anon: i32,
    flt_acow: i32,
    flt_obj: i32,
    flt_prcopy: i32,
    flt_przero: i32,
    fltup: i32,
    fltnoup: i32,
    pdwoke: i32,
    pdrevs: i32,
    pdswout: i32,
    pdfreed: i32,
    pdscans: i32,
    pdanscan: i32,
    pdobscan: i32,
    pdreact: i32,
    pdbusy: i32,
    pdpageouts: i32,
    pdpending: i32,
    pddeact: i32,
    swpskip: i32,
    fpswtch: i32,
    kmapent: i32,
});

const _: () = {
    // `struct uvmexp` is 86 `int`s.
    assert!(core::mem::size_of::<UvmexpCopy>() == 86 * 4);
};
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_members_are_in_the_c_order() {
        assert_eq!(core::mem::offset_of!(UvmexpCopy, pagesize), 0);
        assert_eq!(core::mem::offset_of!(UvmexpCopy, pagemask), 4);
        assert_eq!(core::mem::offset_of!(UvmexpCopy, kmapent), 85 * 4);
        assert_eq!(VM_MAXID, 13);
    }
}
/* </TESTS> */
