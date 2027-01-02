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
//! The trust boundary of the memory providers: the checks `hal` makes on every block the
//! kernel's allocators hand it, before it trusts the block.
//!
//! What gives `hal` memory from outside is a safe trait (decision 30): the pages of `pool(9)`
//! and `malloc(9)` (`PageSource`: the kernel's `KmPages`, and the mbufs' own) and the kernel
//! map's page provider (`PageMemory`), which the kernel's own `km` is and passes down as a
//! value (N3.2). They build nothing unsafe; they return a pointer and the size they granted.
//! `pool(9)` and `malloc(9)` were bridges too (`PoolBackend`, `Malloc`) until N9.2 and N9.3:
//! they are `hal::mem::poolcore` and `hal::mem::kmem` now, so an item and a block are argued
//! there and only their pages cross the boundary. What is left of `RawPool` here is the static
//! arena, and off the target the doubles tests register, of both. That the block is the
//! kernel's memory, exclusively the caller's until it is freed through the same implementation,
//! is the **registration contract** (`sys/hal/bridges.rs`; for the page provider, the contract of
//! `crate::mem::kmbuf::PageMemory`), on which the `// SAFETY:` of every site that makes a
//! reference or a slice of such a block rests. It is a documented trust boundary, not a
//! compile-time proof, and it goes with the bridges (N9) and, for the pages, when the kernel
//! map's record is typed (N3.5). Since the page provider is a value and not a slot, the
//! boundary is chosen at each call: every caller of `KmBuf::alloc_pageable`/`alloc_wired` and
//! of `kernel::file::pipe::Pipes::new` names its provider, and in a kernel image the one production
//! choice is `kernel::file::pipe`'s `PIPES`, which passes the kernel's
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
//! `hal` calls it for the holders of `hal::user`'s take-once tokens and for its windows.
//! Every token is taken at boot (`kernel::base::init::register_early`, the image's first act,
//! before any user process runs; a token already gone panics the boot) and kept by one module in
//! a private static.
//!
//! The `hal::user::KcopyToken` is `uiomove`'s, for its `UIO_SYSSPACE` leg: held by
//! `kernel::file::uio` (decision 74, D3), which gives no other module the token nor a function
//! that takes an address. What it copies onto is a `UIO_SYSSPACE` iovec's buffer: whoever builds
//! the uio vouches that the address is a kernel buffer of the iovec's length that it owns
//! for the copy (`struct uio`'s contract), and nothing here checks it. The builders are safe code
//! of the kernel crate, and an iovec is an address (`Iovec`'s fields are public), so this is a
//! trust in that crate's code that its `forbid` does not carry: it is written down here
//! instead, and it ends when a `UIO_SYSSPACE` iovec is a type that lends its buffer.
//!
//! The `hal::user::PhysKcopyToken` is `/dev/mem`'s (mm(4) alone, N9.7; `uiomove`'s token served
//! both before). Its holder names a physical address, which `hal` maps itself: outside the
//! direct map it is `EFAULT`, so no other kernel address can be named. Inside, nobody vouches for
//! what is there: a superuser who may open `/dev/mem` (`mmopen`: below securelevel 1, or with
//! `kern.allowkmem`) may read and write all of physical memory, the kernel's objects included, as
//! in the C. That is the operator's word, as ddb's below, and no soundness argument covers a
//! kernel written over from outside. A read takes bytes and only bytes.
//!
//! The `hal::user::DumpBounce` is the crash dump's (`kernel::base::amd64::dump`, N10.4.14), made once
//! by the machine's start of memory that it took for good, which is what it vouches for, with the
//! ranges that it says are memory. The slot is closed before the first thread runs. A dump reads any
//! page of those ranges, as `/dev/mem` does, and writes the memory it was made of alone.
//!
//! The SCSI data's and the buffers' tokens (`XsKcopyToken`, `BufKcopyToken`) state their
//! holders' contracts in their own docs.
//!
//! Another, separate right is the `hal::cpu::trap::DbCallToken` (U28), taken once by the
//! same boot step for ddb alone (`kernel::ddb::command`'s `db_call_take`), which reaches no
//! `kcopy`. Its `call` takes only the address the operator typed after `call`, which `hal`
//! calls as a function of ten words through a per-thread checkpoint whose faults come back
//! as data; what that function does is the operator's, and nothing here checks it. Its
//! `peek` takes the addresses ddb reads (arm64's `db_get_value`, `db_trace`'s: the words of
//! a frame chain that starts at a trap frame, at a panic's own frame or at the address the
//! operator typed after `trace`; and the members of the mbuf, socket or route at the address
//! typed after `show mbuf`, `socket` or `route`, and at the addresses those members hold,
//! `hal::mem::peek`), each read by `hal`'s own one-load function through the
//! same checkpoint. Nobody vouches for those addresses: ddb trusts its operator, as the C's
//! `db_read_bytes` does, and the load only reads, into a register, as bytes (an address that
//! is device memory is read like any other, as in the C); a page that is not mapped is a
//! fault recovered at the session's depth, so a bad address ends the command instead of the
//! kernel (with no thread running nothing is armed, and the load is a plain one, as the
//! C's). Nothing refuses a user address either: a CPU without PAN reads a mapped one, as the
//! C's does.
//!
//! amd64's debugger writes too, by the same token (`hal::arch::current::trap::db_store`,
//! `hal::arch::current::pmap::write_text`): the bytes and the address that its operator typed after
//! `write`, anywhere in the kernel, its text included. It is no more than what a `call` may do, and
//! as the C's `db_write_bytes` nothing here checks what they hold.
//!
//! The debugger itself (`hal::cpu::trap::Debugger`, registered once by the same boot step) is
//! trusted with more than that token: `ktrap` lends it the trap's frame, and the CPU resumes at
//! EL1 from whatever pc, stack pointer, status and registers it leaves there. That is what `set
//! $elr`, `$sp` and `$spsr` are for, as in the C (`db_ktrap`'s `*regs = ddb_regs`), and nothing
//! here checks it: it is the operator's word again, passed on by safe code of the kernel crate
//! (`kernel::ddb`), which its `forbid` does not carry.
//!
//! The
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
//! back. `pool(9)` (`hal::mem::poolcore`) asks for them through `hal::mem::pool::source_page`,
//! which runs every page through [`check_block`] (the length asked for, aligned to it when the
//! page's header goes in it, else to the pool's items) before it writes into the page. The
//! production sources are the kernel's: the default ones (`kernel::base::pool`) and the mbufs'.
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
//! A socket address lent by an interface address was a fifth boundary (`hal::ds::link::SaLink`,
//! N6.3a: storage `bsd` owned and published with the `hal::ds::link::SaToken`, written only
//! under the exclusive net lock on its word). It is gone since N8.7, when enc(4), the last
//! address `bsd` owned, became the kernel's: every record copies its own words by atomic loads
//! (`SaWords::read`); the token went at N9.14, with `bsd`'s last use of it.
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
//! amd64's screen (`map_early`, N10.6.2) is mapped before the bootstrap, when no page system can be
//! asked: that its range is a screen is the loader's word. `hal` refuses the kernel's own block then,
//! and any range once memory has been given out; afterwards it stops the machine before a frame of
//! the screen becomes free memory or a page table (`not_the_screen`), so the word that is left is
//! that no device but the screen answers there.
//! A range of I/O ports (`hal::dev::pio::PortIo`, N10.3.2) is the same boundary. A port is not
//! memory, so an access itself reaches nothing that a Rust object occupies, but a device can: ports
//! 0xcf8 and 0xcfc write the configuration space of every PCI function, where a transfer into
//! any memory can be allowed and a BAR moved over it.
//! The holder of the one `PortSpace` is believed that the ports are the device's that the layout
//! describes; `hal` checks that the range ends inside the space. What a device then does with
//! what it is told, a DMA transfer above all, is its driver's, as with a mapped register.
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
//! What the boot loader passed is an eighth (`hal::boot`, N9.10; the device tree alone since
//! N7.2b0). The loader is trusted, as in the C; no caller is. The words efiboot leaves in
//! registers reach Rust once, in the boot CPU's landing (`arch/arm64/boot.rs`), before any code
//! above `hal` runs, so nobody else can name an address the loader left. Taken on its word:
//! that the image, its symbols and free memory fill the 64 MB block it runs in, and that the
//! address in `x2` is a flattened device tree of `fh_size` bytes in memory of the loader's own
//! (`EfiLoaderData`), which no firmware or device writes any more. The landing maps the header,
//! reads the size, maps the rest (the direct map, never torn down) and refuses a tree without
//! FDT's magic, past the direct map or inside the block. The tree is written once, before
//! `fdtblob::adopt`: the boot takes `with_boot_mut`'s one mutable view to copy the softraid boot
//! UUID and key out of `/chosen` and zero them (the C's `explicit_bzero` in `initarm`), and
//! `fdtblob` refuses that view once the shared one exists, and the shared one while it lives. That
//! its frames go to no allocator is a check of arm64's `initarm` (they overlap no usable
//! region), which `hal` cannot see. Other memory of the loader's is only copied out
//! (`LoaderArgs::read_phys`: the EFI memory map), through gigabytes `direct_map` mapped, never
//! from the block or the tree, and never after the pmap's bootstrap, the first time any of it
//! may hold a Rust object. The `// SAFETY:` of `fdtblob`'s two views and of `read_phys` rest on
//! it. The boundary narrows to the landing when the blob is relocated into memory the kernel
//! owns (the C's copy into stolen pages; N9's `initarm`).
//!
//! Which processors answer (`hal::cpu::ipi`, N10.4.15 and N10.4.14) is a ninth, amd64's: a frame that
//! left a page table is used again once every processor that is online has forgotten where it was, so
//! three safe functions are believed. `online()` is the word of the processor that calls it, that it
//! lets interrupts in at once and holds no lock that they may want: the boot one's
//! `kernel::dev::amd64::autoconf` and another's `cpu_hatch` (`kernel::dev::amd64::cpu`). `hal` drops
//! that processor's TLB there, so nothing from before is believed. `offline()` is its word that it
//! runs nothing of the kernel's any more: `x86_64_ipi_halt` alone, with its interrupts masked, which
//! ends in a loop. `going_down()` is `boot(9)`'s (`kernel::base::amd64::boot`), which never returns:
//! from there on, as after a panic, a processor that is silent for 2^31 cycles, a second or two at most,
//! is not waited for, and then nobody is. The others are still told, and forget as soon as they take the
//! interrupt. What is given up is the premise itself, for that long: a processor may still read or write
//! by an address whose frame is somebody else's already. No `// SAFETY:` covers that; it is what a
//! machine that panicked accepts of its mutexes too (`hal::panic`'s past caring), and it ends with the
//! reset.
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
/// the bridge when a check fails. `align` is a power of two, as every alignment here (0 counts
/// as 1), so the test needs no division.
#[inline]
pub(crate) fn check_block(
    bridge: &'static str,
    ptr: NonNull<u8>,
    granted: usize,
    requested: usize,
    align: usize,
) {
    let addr = ptr.as_ptr().addr();
    let aligned = addr & (align.max(1) - 1) == 0;
    if !aligned || granted < requested || addr.checked_add(granted).is_none() {
        bad_block(bridge, ptr, granted, requested, align);
    }
    #[cfg(feature = "diagnostic")]
    probe(bridge, ptr, requested);
}

/// What [`check_block`] has against the block, the first of its three tests that fails. Out of
/// the way, so that the check of a good block, one a `pool_get` from a double, is a few
/// instructions.
#[cold]
#[inline(never)]
fn bad_block(
    bridge: &'static str,
    ptr: NonNull<u8>,
    granted: usize,
    requested: usize,
    align: usize,
) -> ! {
    if ptr.as_ptr().addr() & (align.max(1) - 1) != 0 {
        hal_panic(format_args!(
            "{bridge}: block {ptr:p} not aligned to {align} bytes"
        ));
    }
    if granted < requested {
        hal_panic(format_args!(
            "{bridge}: block of {granted} bytes for a request of {requested}"
        ));
    }
    hal_panic(format_args!(
        "{bridge}: block {ptr:p} of {granted} bytes ends past the address space"
    ))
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
