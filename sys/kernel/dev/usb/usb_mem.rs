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
 * Copyright (c) 1998 The NetBSD Foundation, Inc.
 * All rights reserved.
 *
 * This code is derived from software contributed to The NetBSD Foundation
 * by Lennart Augustsson (lennart@augustsson.net) at
 * Carlstedt Research & Technology.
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

/*
 * Copyright (c) 1998 The NetBSD Foundation, Inc.
 * All rights reserved.
 *
 * This code is derived from software contributed to The NetBSD Foundation
 * by Lennart Augustsson (lennart@augustsson.net) at
 * Carlstedt Research & Technology.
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
//! USB DMA memory (`usb_mem.c`, `usb_mem.h`): a transfer's buffer, a whole block for a large
//! request and a 64-byte fragment of a shared block for a small one, both kept for ever on
//! free lists once given back.
//!
//! Upstream: sys/dev/usb/usb_mem.h @ 3ce1f3f79392, sys/dev/usb/usb_mem.c @ 3ce1f3f79392
//! LZ: sys/dev/usb/usb_mem.rs@e8249449d905
//!
//! ## Deviations
//! - None userland sees. The C's "XXX should have different free list for different tags"
//!   stays: one list of blocks and one of fragment blocks for every tag, searched by tag.
//! - A block of the free list reused for fragments (a large block given back, at least
//!   `USB_MEM_BLOCK` bytes and aligned to `USB_MEM_SMALL`) gives `size / 64` fragments, not
//!   the C's 64 (the C leaves the rest of such a block unused). The fragment path does not
//!   take a free block larger than `DmaBuf::split` can carve (`DMA_CHUNKS_MAX` fragments,
//!   16 KiB): it allocates a block of its own instead, so a small request never fails for
//!   want of a block the C would have used whole; that block stays for a large request.
//!
//! ## Redesign
//! - N7.10a.c1. LZ's `usb_dma` (a `&'static` block and an offset), its `UsbFragDma` records on
//!   an intrusive global free list behind two `unsafe impl Sync`, and `KERNADDR`'s raw pointer
//!   become [`UsbDma`]: a whole block ([`UsbDmaBlock`], an owned `DmaBuf`) or an owned
//!   fragment (`hal::dev::dma::DmaFrag`, U112), reached through bounds-checked copies; the
//!   fragments' free list is each block's own free map (`DmaChunks`, `docs/IDIOMS.md`, "a
//!   block of DMA memory carved into equal fragments"), and this module keeps the list of
//!   blocks the C's fragments point into ([`USB_FRAG_BLOCKS`]), searched by tag and flags as
//!   the C searches its fragments. Fragments go back by their drop, not by `usb_freemem`'s
//!   list insert.
//! - The C's `bus_dmamem_alloc`, `bus_dmamem_map`, `bus_dmamap_create` and `bus_dmamap_load`
//!   of one segment are `DmaBuf::alloc` through the tag's memory (`DmaTag::memory`, U121):
//!   the segment is the buffer's own, no map is made.
//! - The locks: the C's `splusb()` sections are one `Mutexed` per list at `IPL_SOFTUSB`; the
//!   allocation of a new block runs with no lock held (the C holds `splusb` across it: two
//!   CPUs may each add a block, which only grows the lists), so `DmaBuf::alloc`'s provider
//!   never runs under a spin lock.
//! - Costs: the C's fragment search walks the free fragments (O(free)); here it walks the
//!   blocks (O(blocks)) and takes a fragment in O(1). One lock pair a small allocation, as the
//!   C's one spl pair; none to give a fragment back (the C's one).
//! - N7.10a.e: [`usb_allocmem_chunks`] gives a controller driver one block carved into its
//!   descriptors' chunks (ehci's qTDs, QHs and iTDs), which the C reaches as offsets of one
//!   `usb_allocmem` block (`KERNADDR(&dma, offs)`); the driver keeps the chunks for ever.

use alloc::vec::Vec;

use hal::dev::dma::{DMA_CHUNKS_MAX, DmaBuf, DmaChunks, DmaFrag, DmaReq, DmaSeg, DmaSync};
use hal::mem::malloc::M_NOWAIT;
use hal::sync::mutex::Mutexed;
use sysdefs::base::pod::AbiPod;

use crate::dev::bus_dma::DmaTag;
use crate::dev::usb::usbdi::{IPL_SOFTUSB, USBD_NOMEM, UsbdStatus};
use crate::dev::usb::usbdivar::{M_USB, M_USBHC, USB_DMA_COHERENT, UsbdBus};

/// `USB_MEM_SMALL`: the largest request served by a fragment, and the fragments' size.
pub const USB_MEM_SMALL: usize = 64;
/// `USB_MEM_CHUNKS`: the fragments of a block.
pub const USB_MEM_CHUNKS: usize = 64;
/// `USB_MEM_BLOCK`: a block's size, and the unit large requests are rounded to.
pub const USB_MEM_BLOCK: usize = USB_MEM_SMALL * USB_MEM_CHUNKS;

/// `BUS_DMA_COHERENT` in a block's flags (the key the lists compare).
const DMA_COHERENT: i32 = 0x0004;
/// `BUS_DMA_64BIT` in a block's flags.
const DMA_64BIT: i32 = 0x2000;

/// `struct usb_dma_block` of a large request: the buffer, the tag that made it, and what it
/// was asked with (`size` is the buffer's length).
pub struct UsbDmaBlock {
    /// `tag`.
    tag: &'static dyn DmaTag,
    /// `map`, `kaddr`, `segs`, `size`: the buffer.
    buf: DmaBuf,
    /// `align`.
    align: usize,
    /// `flags`: `BUS_DMA_COHERENT` and `BUS_DMA_64BIT`.
    flags: i32,
}

/// `struct usb_dma`: a transfer's DMA memory, owned.
pub enum UsbDma {
    /// A large request's whole block (`p->block->frags == NULL`).
    Block(UsbDmaBlock),
    /// A small request's fragment of a shared block.
    Frag(DmaFrag),
}

impl UsbDma {
    /// The memory's length (a block's size, or `USB_MEM_SMALL`).
    pub fn len(&self) -> usize {
        match self {
            UsbDma::Block(b) => b.buf.len(),
            UsbDma::Frag(f) => f.len(),
        }
    }

    /// Never: a request of 0 bytes gets a fragment.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The memory's bus addresses (`DMAADDR(dma, 0)` and its length).
    pub fn seg(&self) -> DmaSeg {
        match self {
            UsbDma::Block(b) => b.buf.seg(),
            UsbDma::Frag(f) => f.seg(),
        }
    }

    /// `DMAADDR(dma, o)`: the bus address of byte `o`.
    pub fn dmaaddr(&self, o: usize) -> u64 {
        self.seg().addr + o as u64
    }

    /// The `T` at byte `off`; `panic(9)` past the end.
    pub fn read<T: AbiPod>(&self, off: usize) -> T {
        match self {
            UsbDma::Block(b) => b.buf.read(off),
            UsbDma::Frag(f) => f.read(off),
        }
    }

    /// `v` written at byte `off`; `panic(9)` past the end.
    pub fn write<T: AbiPod>(&mut self, off: usize, v: T) {
        match self {
            UsbDma::Block(b) => b.buf.write(off, v),
            UsbDma::Frag(f) => f.write(off, v),
        }
    }

    /// `dst.len()` bytes from byte `off` (`memcpy(dst, KERNADDR(dma, off), ..)`); `panic(9)`
    /// past the end.
    pub fn copy_out(&self, off: usize, dst: &mut [u8]) {
        match self {
            UsbDma::Block(b) => b.buf.copy_out(off, dst),
            UsbDma::Frag(f) => f.copy_out(off, dst),
        }
    }

    /// `src` written from byte `off` (`memcpy(KERNADDR(dma, off), src, ..)`); `panic(9)` past
    /// the end.
    pub fn copy_in(&mut self, off: usize, src: &[u8]) {
        match self {
            UsbDma::Block(b) => b.buf.copy_in(off, src),
            UsbDma::Frag(f) => f.copy_in(off, src),
        }
    }

    /// `len` zero bytes from byte `off`; `panic(9)` past the end.
    pub fn zero(&mut self, off: usize, len: usize) {
        match self {
            UsbDma::Block(b) => b.buf.zero(off, len),
            UsbDma::Frag(f) => f.zero(off, len),
        }
    }
}

/// A block carved into fragments, with the tag and flags the fragment search compares.
struct FragBlock {
    /// `block->tag`.
    tag: &'static dyn DmaTag,
    /// `block->flags`.
    flags: i32,
    /// The block's chunks (the C's `block->frags`, on `usb_frag_freelist` while free).
    chunks: DmaChunks,
}

/// `usb_blk_freelist` (and `usb_blk_nfree`, its length): the blocks given back, newest last
/// (the C inserts at the head and searches from it).
static USB_BLK_FREELIST: Mutexed<Vec<UsbDmaBlock>> = Mutexed::new(IPL_SOFTUSB, Vec::new());

/// The blocks carved into fragments (the C reaches them through `usb_frag_freelist`'s
/// fragments); kept for ever, as the C never frees a block.
static USB_FRAG_BLOCKS: Mutexed<Vec<FragBlock>> = Mutexed::new(IPL_SOFTUSB, Vec::new());

/// Whether two tags are the same (`p->tag == tag`).
fn same_tag(a: &'static dyn DmaTag, b: &'static dyn DmaTag) -> bool {
    core::ptr::addr_eq(core::ptr::from_ref(a), core::ptr::from_ref(b))
}

/// The size `usb_allocmem` asks a block of for `size` bytes aligned to `align`: `None` for a
/// request a fragment serves, the size rounded up to `USB_MEM_BLOCK` otherwise.
pub const fn usb_mem_round(size: usize, align: usize) -> Option<usize> {
    if size > USB_MEM_SMALL || align > USB_MEM_SMALL {
        Some((size + USB_MEM_BLOCK - 1) & !(USB_MEM_BLOCK - 1))
    } else {
        None
    }
}

/// `usb_block_allocmem(tag, size, align, &dmap, flags)`: a block of the free list with the
/// same tag and flags that is large and aligned enough, or a new one (`M_NOWAIT`,
/// `BUS_DMA_NOWAIT`); `USBD_NOMEM` when there is no memory.
pub fn usb_block_allocmem(
    tag: &'static dyn DmaTag,
    size: usize,
    align: usize,
    flags: i32,
) -> Result<UsbDmaBlock, UsbdStatus> {
    block_allocmem(tag, size, usize::MAX, align, flags)
}

/// [`usb_block_allocmem`], a block of the free list taken only when it is at most `max`
/// bytes long (the fragment path's bound, what `DmaBuf::split` can carve).
fn block_allocmem(
    tag: &'static dyn DmaTag,
    size: usize,
    max: usize,
    align: usize,
    flags: i32,
) -> Result<UsbDmaBlock, UsbdStatus> {
    {
        // First check the free list.
        let mut fl = USB_BLK_FREELIST.lock();
        let hit = fl.iter().rposition(|p| {
            same_tag(p.tag, tag)
                && p.buf.len() >= size
                && p.buf.len() <= max
                && p.align >= align
                && p.flags == flags
        });
        if let Some(i) = hit {
            return Ok(fl.remove(i));
        }
    }
    let req = DmaReq {
        size,
        align,
        boundary: 0,
        range: None,
        nowait: true,
        zero: false,
        coherent: flags & DMA_COHERENT != 0,
        nocache: false,
        dma64: flags & DMA_64BIT != 0,
    };
    match DmaBuf::alloc(tag.memory(), &req) {
        Ok(buf) => Ok(UsbDmaBlock {
            tag,
            buf,
            align,
            flags,
        }),
        Err(_) => Err(USBD_NOMEM),
    }
}

/// `usb_block_freemem(p)`: the block back on the free list, never freed ("we might be called
/// from an interrupt context"). A block the list has no room for (`malloc` refused it) is
/// freed instead.
pub fn usb_block_freemem(p: UsbDmaBlock) {
    let mut fl = USB_BLK_FREELIST.lock();
    if fl.try_reserve(1).is_ok() {
        fl.push(p);
        return;
    }
    drop(fl);
    drop(p);
}

/// `usb_allocmem(bus, size, align, flags, &p)`: DMA memory for a transfer of `size` bytes
/// aligned to `align` (`USB_DMA_COHERENT` in `flags` for coherent memory, the bus's
/// `BUS_DMA_64BIT` added): a whole block rounded up to `USB_MEM_BLOCK` for a large request, a
/// fragment of `USB_MEM_SMALL` bytes otherwise; `USBD_NOMEM` when there is no memory.
pub fn usb_allocmem(
    bus: &UsbdBus,
    size: usize,
    align: usize,
    flags: i32,
) -> Result<UsbDma, UsbdStatus> {
    let tag = bus.dmatag();
    let flags = block_flags(bus, flags);

    // If the request is large then just use a full block.
    if let Some(size) = usb_mem_round(size, align) {
        return usb_block_allocmem(tag, size, align, flags).map(UsbDma::Block);
    }

    // Check for free fragments.
    {
        let blocks = USB_FRAG_BLOCKS.lock();
        for b in blocks.iter() {
            if same_tag(b.tag, tag)
                && b.flags == flags
                && let Some(f) = b.chunks.take()
            {
                return Ok(UsbDma::Frag(f));
            }
        }
    }

    // Add a block of fragments (a free block `split` can carve whole, or a new one).
    let b = block_allocmem(
        tag,
        USB_MEM_BLOCK,
        USB_MEM_SMALL * DMA_CHUNKS_MAX,
        USB_MEM_SMALL,
        flags,
    )?;
    let UsbDmaBlock {
        tag: btag,
        buf,
        align: balign,
        flags: bflags,
    } = b;
    let chunks = match buf.split(USB_MEM_SMALL, M_USB, M_NOWAIT) {
        Ok(c) => c,
        Err(buf) => {
            usb_block_freemem(UsbDmaBlock {
                tag: btag,
                buf,
                align: balign,
                flags: bflags,
            });
            return Err(USBD_NOMEM);
        }
    };
    let Some(f) = chunks.take() else {
        // A fresh block has every chunk free.
        return Err(USBD_NOMEM);
    };
    let mut blocks = USB_FRAG_BLOCKS.lock();
    if blocks.try_reserve(1).is_ok() {
        blocks.push(FragBlock {
            tag: btag,
            flags: bflags,
            chunks,
        });
    }
    // With no room to list it, the block lives as long as `f` and is freed with it.
    Ok(UsbDma::Frag(f))
}

/// A block's `bus_dmamem_alloc` flags for `usb_allocmem`'s `flags` on `bus`:
/// `BUS_DMA_COHERENT` for `USB_DMA_COHERENT`, `BUS_DMA_64BIT` when the bus says so.
fn block_flags(bus: &UsbdBus, flags: i32) -> i32 {
    let mut f = if flags & USB_DMA_COHERENT != 0 {
        DMA_COHERENT
    } else {
        0
    };
    if bus.dma64 {
        f |= DMA_64BIT;
    }
    f
}

/// A controller driver's pool of `chunk`-byte descriptors carved from one block (`ehci.c`'s
/// `usb_allocmem(&sc->sc_bus, EHCI_SQTD_SIZE * EHCI_SQTD_CHUNK, EHCI_PAGE_SIZE,
/// USB_DMA_COHERENT, &dma)`, then `KERNADDR(&dma, offs)` per descriptor): a block of
/// `USB_MEM_BLOCK` bytes aligned to `align` (one of the free list `split` can carve, or a new
/// one), split into `chunk`-byte chunks, each aligned to `chunk` within it. `chunk` is a power
/// of two that divides `USB_MEM_BLOCK`; `USBD_NOMEM` when there is no memory. The driver
/// takes the chunks and keeps them for ever, as the C keeps its descriptors on its free lists.
pub fn usb_allocmem_chunks(
    bus: &UsbdBus,
    chunk: usize,
    align: usize,
    flags: i32,
) -> Result<DmaChunks, UsbdStatus> {
    let tag = bus.dmatag();
    let flags = block_flags(bus, flags);
    let UsbDmaBlock {
        tag: btag,
        buf,
        align: balign,
        flags: bflags,
    } = block_allocmem(tag, USB_MEM_BLOCK, chunk * DMA_CHUNKS_MAX, align, flags)?;
    match buf.split(chunk, M_USBHC, M_NOWAIT) {
        Ok(c) => Ok(c),
        Err(buf) => {
            usb_block_freemem(UsbDmaBlock {
                tag: btag,
                buf,
                align: balign,
                flags: bflags,
            });
            Err(USBD_NOMEM)
        }
    }
}

/// `usb_freemem(bus, p)`: a block back on the free list, a fragment back to its block.
pub fn usb_freemem(_bus: &UsbdBus, p: UsbDma) {
    match p {
        UsbDma::Block(b) => usb_block_freemem(b),
        UsbDma::Frag(f) => drop(f),
    }
}

/// `usb_syncmem(p, offset, len, ops)`: `bus_dmamap_sync` of `[offset, offset + len)` of the
/// memory.
pub fn usb_syncmem(p: &UsbDma, offset: usize, len: usize, ops: DmaSync) {
    match p {
        UsbDma::Block(b) => b.buf.sync(offset, len, ops),
        UsbDma::Frag(f) => f.sync(offset, len, ops),
    }
}

/// Test setup: both lists forgotten (their blocks leaked, never freed: a block of an earlier
/// test's memory is neither given to nor freed by a later test).
#[cfg(test)]
pub(crate) fn usb_mem_test_reset() {
    core::mem::forget(core::mem::take(&mut *USB_BLK_FREELIST.lock()));
    core::mem::forget(core::mem::take(&mut *USB_FRAG_BLOCKS.lock()));
}

/// How many blocks of fragments and free blocks the lists hold.
#[cfg(test)]
pub(crate) fn usb_mem_counts() -> (usize, usize) {
    (USB_FRAG_BLOCKS.lock().len(), USB_BLK_FREELIST.lock().len())
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use alloc::vec::Vec;
    use core::sync::atomic::Ordering;

    use super::*;
    use crate::dev::usb::usbdi::fake_hc::{FakeHc, attach, serialize};

    #[test]
    fn small_requests_share_blocks() {
        assert_eq!(usb_mem_round(0, 0), None);
        assert_eq!(usb_mem_round(8, 0), None);
        assert_eq!(usb_mem_round(USB_MEM_SMALL, USB_MEM_SMALL), None);
    }

    #[test]
    fn large_requests_round_up_to_a_block() {
        assert_eq!(USB_MEM_BLOCK, 4096);
        assert_eq!(usb_mem_round(65, 0), Some(4096));
        assert_eq!(usb_mem_round(4096, 0), Some(4096));
        assert_eq!(usb_mem_round(4097, 0), Some(8192));
        // A small request with a large alignment gets a block of its own.
        assert_eq!(usb_mem_round(8, 128), Some(4096));
    }

    /// The memory's bus address.
    fn addr(p: &UsbDma) -> u64 {
        p.seg().addr
    }

    #[test]
    fn a_block_gives_64_fragments_then_another_block_is_carved() {
        let _g = serialize();
        usb_mem_test_reset();
        let a = attach(FakeHc::make());
        let mut frags: Vec<UsbDma> = (0..USB_MEM_CHUNKS)
            .map(|_| usb_allocmem(&a.bus, 8, 0, 0).expect("fragment"))
            .collect();
        assert_eq!(usb_mem_counts().0, 1);
        assert_eq!(a.tag.mem.allocs.load(Ordering::Relaxed), 1);
        let base = frags.iter().map(addr).min().expect("one");
        let mut offs: Vec<u64> = frags.iter().map(|f| addr(f) - base).collect();
        offs.sort_unstable();
        let want: Vec<u64> = (0..USB_MEM_CHUNKS as u64).map(|i| i * 64).collect();
        assert_eq!(offs, want);
        for f in &frags {
            assert!(matches!(f, UsbDma::Frag(_)));
            assert_eq!(f.len(), USB_MEM_SMALL);
            assert_eq!(f.seg().len, USB_MEM_SMALL);
            assert_eq!(f.dmaaddr(8), addr(f) + 8);
        }
        // The block is exhausted: the next request carves a second one.
        let extra = usb_allocmem(&a.bus, 1, 0, 0).expect("fragment");
        assert_eq!(usb_mem_counts().0, 2);
        assert_eq!(a.tag.mem.allocs.load(Ordering::Relaxed), 2);
        // A fragment given back is taken again, from the first block.
        let gone = frags.swap_remove(17);
        let at = addr(&gone);
        usb_freemem(&a.bus, gone);
        let again = usb_allocmem(&a.bus, 64, 0, 0).expect("fragment");
        assert_eq!(addr(&again), at);
        assert_eq!(usb_mem_counts().0, 2);
        assert_eq!(a.tag.mem.allocs.load(Ordering::Relaxed), 2);
        drop(extra);
        drop(again);
        drop(frags);
    }

    #[test]
    fn fragments_are_disjoint_and_outlive_their_list() {
        let _g = serialize();
        usb_mem_test_reset();
        let a = attach(FakeHc::make());
        let mut f1 = usb_allocmem(&a.bus, 64, 0, 0).expect("f1");
        let mut f2 = usb_allocmem(&a.bus, 64, 0, 0).expect("f2");
        f1.copy_in(0, &[0x11; 64]);
        f2.copy_in(0, &[0x22; 64]);
        f1.write::<u32>(60, 0xdead_beef);
        let mut b = [0u8; 64];
        f2.copy_out(0, &mut b);
        assert_eq!(b, [0x22; 64]);
        assert_eq!(f1.read::<u32>(60), 0xdead_beef);
        f2.zero(0, 64);
        f1.copy_out(0, &mut b);
        assert_eq!(&b[..60], &[0x11; 60]);
        usb_syncmem(&f1, 0, 64, DmaSync::POSTWRITE);
        // The list's block dropped: a live fragment keeps its memory.
        drop(core::mem::take(&mut *USB_FRAG_BLOCKS.lock()));
        assert_eq!(a.tag.mem.frees.load(Ordering::Relaxed), 0);
        assert_eq!(f1.read::<u32>(60), 0xdead_beef);
        drop(f1);
        assert_eq!(a.tag.mem.frees.load(Ordering::Relaxed), 0);
        drop(f2);
        // The last fragment gone, the block is freed with it.
        assert_eq!(a.tag.mem.frees.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn large_requests_reuse_freed_blocks_of_the_same_kind() {
        let _g = serialize();
        usb_mem_test_reset();
        let a = attach(FakeHc::make());
        let p = usb_allocmem(&a.bus, 100, 0, 0).expect("block");
        assert!(matches!(p, UsbDma::Block(_)));
        assert_eq!(p.len(), USB_MEM_BLOCK);
        let at = addr(&p);
        usb_freemem(&a.bus, p);
        assert_eq!(usb_mem_counts().1, 1);
        // A coherent request does not take the non-coherent block.
        let c = usb_allocmem(&a.bus, 100, 0, USB_DMA_COHERENT).expect("coherent");
        assert_ne!(addr(&c), at);
        // A request it fits takes it back (the C's search: tag, size, alignment, flags).
        let q = usb_allocmem(&a.bus, 4000, 0, 0).expect("block");
        assert_eq!(addr(&q), at);
        assert_eq!(usb_mem_counts().1, 0);
        // A larger one gets a new block, rounded up.
        let r = usb_allocmem(&a.bus, 5000, 0, 0).expect("block");
        assert_eq!(r.len(), 2 * USB_MEM_BLOCK);
        assert_eq!(a.tag.mem.allocs.load(Ordering::Relaxed), 3);
        usb_freemem(&a.bus, c);
        usb_freemem(&a.bus, q);
        usb_freemem(&a.bus, r);
        // Blocks are kept, never freed.
        assert_eq!(usb_mem_counts().1, 3);
        assert_eq!(a.tag.mem.frees.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn no_memory_is_usbd_nomem() {
        let _g = serialize();
        usb_mem_test_reset();
        let a = attach(FakeHc::make());
        a.tag.mem.fail.store(2, Ordering::Relaxed);
        assert!(matches!(usb_allocmem(&a.bus, 8, 0, 0), Err(USBD_NOMEM)));
        assert!(matches!(usb_allocmem(&a.bus, 4096, 0, 0), Err(USBD_NOMEM)));
        assert!(usb_allocmem(&a.bus, 8, 0, 0).is_ok());
    }
    #[test]
    fn fragments_take_a_free_block_split_can_carve_and_leave_a_larger_one() {
        let _g = serialize();
        usb_mem_test_reset();
        let a = attach(FakeHc::make());
        // A 32 KiB block aligned to 64, given back: too large to carve into fragments.
        let big = usb_allocmem(&a.bus, 32 * 1024, USB_MEM_SMALL, 0).expect("big");
        usb_freemem(&a.bus, big);
        assert_eq!(usb_mem_counts(), (0, 1));
        let f = usb_allocmem(&a.bus, 8, 0, 0).expect("fragment");
        // A block of its own was made; the large one waits for a large request.
        assert_eq!(a.tag.mem.allocs.load(Ordering::Relaxed), 2);
        assert_eq!(usb_mem_counts(), (1, 1));
        let again = usb_allocmem(&a.bus, 32 * 1024, 0, 0).expect("reused");
        assert_eq!(a.tag.mem.allocs.load(Ordering::Relaxed), 2);
        assert_eq!(usb_mem_counts(), (1, 0));
        // An 8 KiB block aligned to 64, given back, is carved for fragments (128 of them) once
        // the first block's are gone.
        let mid = usb_allocmem(&a.bus, 8 * 1024, USB_MEM_SMALL, 0).expect("mid");
        usb_freemem(&a.bus, mid);
        let rest: Vec<UsbDma> = (1..USB_MEM_CHUNKS)
            .map(|_| usb_allocmem(&a.bus, 8, 0, 0).expect("fragment"))
            .collect();
        let allocs = a.tag.mem.allocs.load(Ordering::Relaxed);
        let carved = usb_allocmem(&a.bus, 8, 0, 0).expect("fragment");
        assert_eq!(a.tag.mem.allocs.load(Ordering::Relaxed), allocs);
        assert_eq!(usb_mem_counts(), (2, 0));
        drop(carved);
        drop(rest);
        drop(again);
        drop(f);
    }

    #[test]
    fn a_controller_pool_is_one_block_in_equal_aligned_chunks() {
        let _g = serialize();
        usb_mem_test_reset();
        let a = attach(FakeHc::make());
        let c = usb_allocmem_chunks(&a.bus, 128, USB_MEM_BLOCK, USB_DMA_COHERENT).expect("pool");
        let frags: Vec<DmaFrag> = core::iter::from_fn(|| c.take()).collect();
        assert_eq!(frags.len(), USB_MEM_BLOCK / 128);
        let base = frags[0].seg().addr;
        assert_eq!(base % USB_MEM_BLOCK as u64, 0);
        for f in &frags {
            assert_eq!(f.len(), 128);
            assert_eq!(f.seg().addr % 128, 0);
            assert!(f.seg().addr >= base && f.seg().addr < base + USB_MEM_BLOCK as u64);
        }
        // Not listed among the fragment blocks: the controller owns them.
        assert_eq!(usb_mem_counts(), (0, 0));
        a.tag.mem.fail.store(1, Ordering::Relaxed);
        assert!(matches!(
            usb_allocmem_chunks(&a.bus, 64, USB_MEM_BLOCK, 0),
            Err(USBD_NOMEM)
        ));
    }
}
/* </TESTS> */
