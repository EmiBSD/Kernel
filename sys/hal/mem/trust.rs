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
//! The trust boundary of the memory bridges: the checks `hal` makes on every block the
//! kernel's allocators hand it, before it trusts the block.
//!
//! The memory bridges (`PoolBackend`/`RawPool`, `Malloc`) and the kernel map's page provider
//! (`PageMemory`) are safe traits (decision 30): their implementations (the bridges registered
//! once by the kernel's boot path with the kernel's own `pool(9)` and `malloc(9)`; the
//! provider the kernel's own `km` is and passes down as a value, N3.2) build nothing unsafe;
//! they return a pointer and the size they granted. That the block is the kernel's memory,
//! exclusively the caller's until it is freed through the same implementation, is the
//! **registration contract** (`sys/hal/bridges.rs`; for the page provider, the contract of
//! `crate::mem::kmbuf::PageMemory`), on which the `// SAFETY:` of every site that makes a
//! reference or a slice of such a block rests. It is a documented trust boundary, not a
//! compile-time proof, and it goes with the bridges (N9) and, for the pages, when the kernel
//! map's record is typed (N3.5). Since the page provider is a value and not a slot, the
//! boundary is chosen at each call: every caller of `KmBuf::alloc_pageable`/`alloc_wired` and
//! of `kernel::file::pipe::Pipes::new` names its provider, and in a kernel image the one production
//! choice is `sys/kern/pipe_glue.rs`'s `PIPES`, which passes the kernel's
//! `kernel::vm::km::page_memory()` (the test doubles are `cfg(test)` code).
//!
//! What can be checked is checked here, on every answer: the pointer is not null (it is a
//! `NonNull`), it is aligned as the request needs, and the size granted covers the request.
//! A failed check is `panic(9)` naming the bridge: a kernel whose allocator lies about its
//! memory cannot continue. Under `diagnostic` a fresh block is also probed: its first and
//! last bytes are written and read back (then restored), so a block that is not memory, or
//! not writable, fails at its first use instead of corrupting something later.
//!
//! The machine's `kcopy` (`kcopy_in`/`kcopy_out` of `arch/<machine>/copy.rs`, `hal`'s own since
//! N4.8b; the `UserCopy` bridge's before) writes and reads kernel memory named by an address.
//! `hal` calls it for two holders only. One is the `hal::user::KcopyToken`, taken once by
//! `bsd`'s boot (`hal_bridges_register`'s first step, before any user process runs; an
//! earlier take panics the boot, so no `forbid` crate can hold it) for
//! `uiomove`'s `UIO_SYSSPACE` leg and
//! `/dev/mem`: its holder vouches that every address it
//! passes is a kernel buffer of the length copied that its builder owns for the copy
//! (`struct uio`'s contract), nothing here checks it, and it goes with `UioMove` (N7). A
//! second, separate right is the `hal::cpu::trap::DbCallToken` (U28), taken once by the
//! same boot step for ddb alone (`bsd`'s `db_call_take`, its `DB_CALL`), which reaches no
//! `kcopy`. Its `call` takes only the address the operator typed after `call`, which `hal`
//! calls as a function of ten words through a per-thread checkpoint whose faults come back
//! as data; what that function does is the operator's, and nothing here checks it. Its
//! `peek` takes the addresses ddb reads (arm64's `db_get_value`, `db_trace`'s: the words of
//! a frame chain that starts at a trap frame, at a panic's own frame or at the address the
//! operator typed after `trace`), each read by `hal`'s own one-load function through the
//! same checkpoint. Nobody vouches for those addresses: ddb trusts its operator, as the C's
//! `db_read_bytes` does, and the load only reads, into a register, as bytes (an address that
//! is device memory is read like any other, as in the C); a page that is not mapped is a
//! fault recovered at the session's depth, so a bad address ends the trace instead of the
//! kernel (with no thread running nothing is armed, and the load is a plain one, as the
//! C's). The token goes with ddb when the debugger moves into `hal` (N9). The
//! other holder of `kcopy` is a `hal::user::ForeignWindow`, which the kernel map's token
//! alone mints
//! (`KernelMapper::foreign_window`): nothing checks the range, so a window is a write to any
//! kernel address its maker names, the strongest primitive the token gives. The token's
//! contract (as for `kenter`'s addresses, which no check here could establish either): its
//! holder mints a window only over a range its own `uvm_map_extract` returned into the
//! kernel map, onto foreign pages no Rust object occupies, or (N5.9t1) over a range its own
//! `uvm_map(kernel_map, .., uobj, ..)` of a memory object returned (tmpfs's aobj: an aobj
//! not marked as viewed by `hal`, `kernel::vm::aobj::UAO_FLAG_HALVIEW`, whose pages hold no
//! Rust object and fault in on first touch), and unmaps that range only after the
//! window is gone (N3.5 S1 makes this a type: windows minted only from the extract's or the
//! map's result, `kernel::vm::km`'s `KernelWindow` and `ObjectWindow`). The window bounds
//! every copy (a range past it is `panic(9)`); the fault on an unmapped page is the machine's
//! `pcb_onfault`, an `EFAULT`. A window's raw legs (`copyout_at`, `copyin_at`, `kcopy_to`,
//! `kcopy_from`, over the machine's `copy_raw`) copy between its pages and a user address the
//! routine checks, or a kernel buffer named by the one holder of `hal::user::WindowKcopyToken`
//! (taken once at boot by `kernel::file::uio`, which the two kernel legs require): only a
//! `UIO_SYSSPACE` iovec's, which its builder vouches for (`struct uio`'s contract, the
//! `KcopyToken`'s trust), so holding a window gives no copy onto a kernel address.
//!
//! The pmap's page provider (`hal::vm::pmap::PhysPages`, N3.1, passed to `pmap_bootstrap` as a
//! value by the same boot path) is under the same contract for the frames it hands out, and a
//! machine's pmap views a frame through the direct map only after [`check_frame`]: the frame
//! page-aligned, its whole page inside the direct map the boot glue described.
//!
//! The "past caring" flags (`hal::cpu::set_panicking`, `set_db_active`, N4.5a) are a third
//! boundary: set, they turn off the kernel lock's witness check on release
//! (`hal::sync::klock::release_all`, `bsd`'s `kern_lock` checks alike) and make every CPU own every
//! mutex for the assertions, as the C gives up its checks after a panic or in ddb. Their only
//! callers are `bsd`'s `panic` and ddb's entry and exit; a soundness argument that reads them
//! rests on that until `panic(9)` and ddb move into `hal` (N9).
//!
//! The u-area provider (`hal::cpu::thread::UAreaMemory`, N4.5a; the kernel's
//! `kernel::vm::glue::UAREAS`, registered once by the boot path) is under the same contract
//! for the u-areas it hands out: `USPACE` bytes of zeroed, wired kernel memory, mapped and
//! writable, nothing else's until `free` gets the address back. `hal` writes a thread's frames
//! and reads its pcb there (`hal::cpu::thread`'s E4); it checks the alignment of every answer, and
//! no other address reaches a slot's `p_addr`.
//!
//! A pool's page source (`hal::mem::pool::PageSource`, N6.0) is a value the kernel passes when it
//! makes the pool (`BoxPool::init_with_source`, `TypedPool::init_with_source`): its pages
//! are kernel memory the pool may write its items into, nothing else's until `free` takes them
//! back. `bsd`'s pool backend asks for them through `hal::mem::pool::source_page`, which runs
//! every page through [`check_block`] (the length asked for, aligned to it when the pool
//! wants it aligned) before `pool(9)` writes a header into it. The one production source is
//! the kernel's (N6.1's mbuf pages over `km_alloc`).
//!
//! The SMR CPU walk (`hal::sync::smr::CpuWalk`, N6.0) is a value the SMR thread passes to
//! `hal::sync::smr::Batch::run`: the kernel's scheduler (`kernel::base::smr::SchedCpus`), the one
//! production walk. Its contract: `running(n)` answers `true` for every CPU that may run a
//! thread, since a CPU it skips is not waited for and a read section open there could still
//! see an object the batch then frees. `hal` checks what it can see: a skipped CPU found inside
//! a read section, and a `peg(n)` after which CPU `n` has not passed a quiescent state, are
//! `panic(9)`; a skipped CPU that enters a section after the check is what the contract
//! covers. The `// SAFETY:` of `hal::sync::smr::SmrPtr::load` rests on it.
//!
//! A socket address lent by an interface address (`hal::ds::link::SaLink`, N6.3a) is a fifth
//! boundary: `struct ifaddr`'s `ifa_addr`, `ifa_dstaddr`, `ifa_netmask` name storage `bsd`
//! owns (since N6.5e only enc(4)'s fake address's, `kernel::net::if_var::IfaddrLinked`: the
//! internet records are the kernel's and read their own words), and the kernel copies their
//! bytes (`IfaddrRef::ifa_addr` of a linked address) through `SaLink::read`. What the types give: a link names a
//! storage only through `SaLink::set`, which takes a `&'static Cell<T>` of an `AbiPod` image
//! (so the storage is `size_of::<T>()` initialised bytes that live for ever, and the copy is
//! cut at that size whatever `sa_len` says) and the `hal::ds::link::SaToken`, taken once by
//! `bsd`'s boot (`hal_bridges_register`'s first steps, before any code of the kernel or ABI
//! crates runs; a later take is `None`, and `bsd`'s own take panics the boot if someone took
//! it first, so no `forbid` crate can publish a storage); the storage's address and size
//! change and are read as one pair (a sequence); and the copy takes a proof that the net lock
//! is held (`hal::sync::netlock::NetHeld`, review 2's S-a): kernel code makes it from a witness of
//! the lock (`NetHeld::of`, exact) or borrows it for a closure from its own detached write
//! holding (`hal::sync::netlock::lend_detached`, exact, the holding kept until the closure returns:
//! N6.3b2), and the token holder, for its holdings that no witness exists of, is lent one for
//! a guard's life (`SaToken::lend_net`, N6.5e's review 1: before, a check of `rw_status` that
//! made a `NetHeld<'static>` and that another process's read holding satisfied): of the
//! running process's write holding, whose release paths refuse to run while it is lent, or
//! of a read share the guard joins and owns, so every proof, the net cells' witnesses made from it
//! included (`NetHeld::reader`, `NetHeld::writer`), lives no longer than a holding of the
//! running process, by `hal::sync::netlock`'s own checks and with no premise. The token holder's
//! contract, the C's own invariant: the bytes of a storage it published are written only
//! while it holds the net lock exclusively (`in_ifinit`, `in6_update_ifa`; `bsd`'s
//! `in_ifaddr`, `in_multi` and `in6_ifaddr` are `Sync` by `bsd`'s own `unsafe impl`, so this,
//! not the cells' type, keeps writers out); and the storage behind its `&'static` lives while
//! the interface address naming it lives (it is freed only after `ifa_del` has unlinked the
//! address and its last reference is gone, `ifafree`: `bsd`'s `'static`, a lie of the family
//! its `&'static Ifnet` belongs to).
//! The `// SAFETY:` of `SaLink::read` rests on these; the boundary goes with enc(4)'s
//! softc-embedded address (N8). Since N6.4a and N6.5a the internet records' storage is the
//! kernel's (`hal::ds::link::SaWords`), and since N6.5e no link names it: the records are counted
//! handles that copy their own words by atomic loads (`SaWords::read`), and `bsd`'s legacy
//! readers take that copy, so no premise is left on that side.
//!
//! A device mapping (`hal::dev::mmio::Mmio`, N7.0) is a sixth: the kernel map's token maps a
//! physical range as device registers (`KernelMapper::map_device`) at a virtual range its
//! holder names, the space `KernelMapper::device_va` handed out or the holder's own
//! `km_alloc(kv_any, kp_none)`. What `hal` checks: no frame of it is a managed page (the page
//! provider's `md_of`), before the page system is up no frame of a segment loaded so far (its
//! `loaded`; the provider's contract: no segment is loaded after an early device mapping has
//! asked whether a frame is loaded), and none holds the kernel image (the bootstrap's record of
//! it), so RAM the page system hands out and the kernel's own text and data are never device
//! memory; the mapping
//! is read and write and never executable; it is made only there and removed only by
//! `unmap_device`, which consumes the value. What it cannot check is the caller's word, as
//! for `kenter`: that the virtual range is the holder's and unmapped, and that the physical
//! range is a device's registers as the firmware describes them (a device tree's `reg`, a PCI
//! BAR), not RAM outside the managed pages and the image (the pages stolen at boot, the boot
//! page tables among them: the provider hands them out one by one and nothing records them),
//! whose bytes Rust objects occupy. The `// SAFETY:` of `Mmio`'s load and store rests on both: the
//! accesses touch memory outside every Rust allocation, and do not trap. The boundary narrows
//! when the boot memory map is a type (N9).
//!
//! A bus's DMA memory provider (`hal::dev::dma::DmaMemory`, N7.0) is a seventh, a value the kernel
//! passes (`kernel::vm::km::bus_dma_memory`; the kernel's bus tags,
//! `kernel::dev::arm64::bus_dma::BusDmaTag`, over it since N7.11c, where `bsd`'s
//! `LegacyDmaMemory` was from N7.3a; the SMMU's since N7.11b): a block
//! it answers is `len` bytes at `va` of kernel memory mapped read and write
//! for the CPU, holding no Rust object (pages of the page system no pool, `KmBuf` or `malloc`
//! holds), whose frames are the bus addresses of its one segment, the caller's alone until
//! `free` takes it back unchanged. `DmaBuf::alloc` checks what it can on every answer: the
//! mapping page-aligned and covering the request ([`check_block`], probed under
//! `diagnostic`), the segment as long as the request, aligned as asked, inside the range and
//! not across the boundary. That the mapping's frames are the segment's, and that nothing else
//! holds them, is the provider's word. The `// SAFETY:` of `DmaBuf`'s load and store and of
//! arm64's `cpu_dcache_inv_dma` rest on it: the bytes are outside every Rust allocation, so a
//! device's writes race nothing the language sees, and a discarded line loses nothing a
//! reference observes.
//!
//! The bootloader's device tree (`hal::mem::fdtblob`, N7.2b0) is an eighth, the machine's boot's
//! word, as `PhysPages::steal`'s frames are the provider's: the first pointer given to
//! `fdtblob::probe` is the device tree the bootloader handed over, with the provenance the boot
//! made it with, which allows writes (made from an address, or from a `&mut`/`*mut` of the
//! memory, never from a `&[u8]`: `with_boot_mut` writes through it), its 40-byte header mapped there when `probe` is called and all its `fh_size`
//! bytes when `fdtblob::with_boot_mut` or `fdtblob::adopt` is, for the kernel's whole run (the
//! direct map, never torn down, or `stand`'s `FDT_COPY` static in the kernel image, whose one
//! `&mut`, `stand`'s `get_mut` in `_start`, ends before the boot names the tree), and none of
//! its frames given to an allocator. It is written once, by the boot, before `adopt`: boot(8)'s
//! path (arm64's `getbootinfo`) takes `with_boot_mut`'s one mutable view to copy the softraid
//! boot UUID and key out of `/chosen` and zero them (the C's `explicit_bzero` in `initarm`),
//! with the blob mapped read-write (efiboot's `EfiLoaderData` copy through the direct map), and
//! nothing writes it after `adopt` (the kernel has no write side of the tree). What `fdtblob`
//! enforces: one mutable view ever, refused once `adopt` has run or the seal is set, and no
//! `probe` or `adopt` while it lives, so it never aliases a shared view; the address not null,
//! the range not wrapping and at most `isize::MAX` bytes, the magic FDT's. Who upholds the rest:
//! the machine's boot, on the boot CPU, which names the tree first (arm64's `getbootinfo` and
//! `initarm`, through `bsd`'s `fdt_get_size`/`fdt_init`); a later caller gets that blob or
//! `panic(9)` (another address), and `fdtblob::seal`, the first step of `bsd`'s
//! `hal_bridges_register` (before which no `forbid` crate's code picks an address), makes a
//! first address or a mutable view `panic(9)` too, so on amd64, whose boot names none, no tree
//! is ever viewed. What arm64's `initarm` checks: the blob's physical range (through the
//! direct map or the image, each bounded by its map's end) overlaps no usable region, so the
//! page allocator never hands out its frames; that `fh_size` is no larger than what the boot
//! mapped is the boot's word (boot(8)'s path maps exactly `fh_size` bytes, `getbootinfo`). The
//! `// SAFETY:` of `fdtblob`'s two views rests on it. The boundary goes when the blob is
//! relocated into memory the kernel owns (the C's copy into stolen pages, N9's `initarm`).
//!
//! ## Redesign
//! - Not a port: the C trusts `km_alloc`, `pool_get` and `malloc` silently. Here the trust is
//!   one function every memory piece calls, so it is audited in one place.

use core::ptr::NonNull;

use crate::assert::hal_panic;

/// Checks a frame `pa` (from `PhysPages`, or a caller's `Paddr`) before a pmap views it through
/// the direct map `[base, end)` that the boot glue described: `pa` page-aligned (`page` a
/// power of two), the map set (`base` not 0), and the whole page inside it. Its direct-map
/// address; panics naming the frame otherwise.
#[cfg_attr(
    not(all(target_os = "none", target_arch = "x86_64")),
    allow(dead_code, reason = "amd64's pmap views frames through its direct map")
)]
pub(crate) fn check_frame(pa: usize, page: usize, base: usize, end: usize) -> usize {
    let va = base.checked_add(pa).filter(|va| {
        base != 0 && pa & (page - 1) == 0 && va.checked_add(page).is_some_and(|e| e <= end)
    });
    match va {
        Some(va) => va,
        None => hal_panic(format_args!(
            "PhysPages: frame {pa:#x} outside the direct map [{base:#x}, {end:#x})"
        )),
    }
}

/// Checks a block `bridge` returned for a request of `requested` bytes aligned to `align`:
/// aligned, and `granted` covering the request; probes it under `diagnostic`. Panics naming
/// the bridge when a check fails.
pub(crate) fn check_block(
    bridge: &'static str,
    ptr: NonNull<u8>,
    granted: usize,
    requested: usize,
    align: usize,
) {
    if !ptr.as_ptr().addr().is_multiple_of(align.max(1)) {
        hal_panic(format_args!(
            "{bridge}: block {ptr:p} not aligned to {align} bytes"
        ));
    }
    if granted < requested {
        hal_panic(format_args!(
            "{bridge}: block of {granted} bytes for a request of {requested}"
        ));
    }
    if ptr.as_ptr().addr().checked_add(granted).is_none() {
        hal_panic(format_args!(
            "{bridge}: block {ptr:p} of {granted} bytes ends past the address space"
        ));
    }
    #[cfg(feature = "diagnostic")]
    probe(bridge, ptr, requested);
}

/// Writes the complement of the first and the last byte of a fresh block, reads it back and
/// restores it: a block that is not writable memory fails here, at its first use.
#[cfg(feature = "diagnostic")]
fn probe(bridge: &'static str, ptr: NonNull<u8>, len: usize) {
    if len == 0 {
        return;
    }
    let first = ptr.as_ptr();
    let last = first.wrapping_add(len - 1);
    for p in [first, last] {
        // SAFETY: the registration contract (module docs): `ptr` is a fresh block of at least
        // `len` bytes of kernel memory that nothing else references yet, so its first and last
        // bytes are writable and owned by the caller; the byte is restored before the block is
        // used, so its contents (zeroed or not) are as the allocator left them.
        let ok = unsafe {
            let old = p.read_volatile();
            p.write_volatile(!old);
            let back = p.read_volatile();
            p.write_volatile(old);
            back == !old
        };
        if !ok {
            hal_panic(format_args!(
                "{bridge}: block {ptr:p} is not writable memory"
            ));
        }
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_good_block_passes() {
        let mut b = [0u64; 4];
        let p = NonNull::from(&mut b).cast::<u8>();
        check_block("test", p, 32, 32, 8);
        assert_eq!(b, [0; 4]);
    }

    #[test]
    #[should_panic(expected = "test: block of 16 bytes for a request of 32")]
    fn a_short_block_panics() {
        let mut b = [0u64; 4];
        check_block("test", NonNull::from(&mut b).cast::<u8>(), 16, 32, 8);
    }

    #[test]
    #[should_panic(expected = "ends past the address space")]
    fn a_block_past_the_end_of_memory_panics() {
        let mut b = [0u64; 4];
        let p = NonNull::from(&mut b).cast::<u8>();
        check_block("test", p, usize::MAX, 32, 8);
    }

    #[test]
    #[should_panic(expected = "not aligned to 8 bytes")]
    fn a_misaligned_block_panics() {
        let mut b = [0u64; 4];
        let p = NonNull::from(&mut b).cast::<u8>();
        let odd = NonNull::new(p.as_ptr().wrapping_add(1)).unwrap();
        check_block("test", odd, 31, 8, 8);
    }
}
/* </TESTS> */
