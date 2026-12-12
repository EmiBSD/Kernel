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
//!   the C's 64 (the C leaves the rest of such a block unused); one too large for
//!   `DmaBuf::split`'s `DMA_CHUNKS_MAX` (more than 16 KiB) goes back to the list and the
//!   request answers `USBD_NOMEM`, as the C's `mallocarray` failure does.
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

use alloc::vec::Vec;

use hal::dev::dma::{DmaBuf, DmaChunks, DmaFrag, DmaReq, DmaSeg, DmaSync};
use hal::mem::malloc::M_NOWAIT;
use hal::sync::mutex::Mutexed;
use sysdefs::base::pod::AbiPod;

use crate::dev::bus_dma::DmaTag;
use crate::dev::usb::usbdi::{IPL_SOFTUSB, USBD_NOMEM, UsbdStatus};
use crate::dev::usb::usbdivar::{M_USB, USB_DMA_COHERENT, UsbdBus};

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
    core::ptr::addr_eq(a as *const dyn DmaTag, b as *const dyn DmaTag)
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
    {
        // First check the free list.
        let mut fl = USB_BLK_FREELIST.lock();
        let hit = fl.iter().rposition(|p| {
            same_tag(p.tag, tag) && p.buf.len() >= size && p.align >= align && p.flags == flags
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
    let mut flags = if flags & USB_DMA_COHERENT != 0 {
        DMA_COHERENT
    } else {
        0
    };
    if bus.dma64 {
        flags |= DMA_64BIT;
    }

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

    // Add a block of fragments.
    let b = usb_block_allocmem(tag, USB_MEM_BLOCK, USB_MEM_SMALL, flags)?;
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
