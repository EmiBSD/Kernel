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
//! A frame buffer: the pixels a display scans out, mapped for the CPU, as a value
//! ([`FrameBuf`]) whose bytes are written and read in checked runs of words.
//!
//! rasops(9) draws into `ri_bits`, a pointer into the frame buffer's mapping, with no check
//! and no lock: a glyph is a few rows of stores (`rasops32_putchar` writes two pixels per
//! 64-bit word), a scroll or an erase a rectangle of scanlines `ri_stride` bytes apart, and the
//! console's `cnputc` reaches the same code from any CPU at any IPL while userland may map the
//! same pages (`wsdisplay`'s `mmap`). Here the frame buffer is one value over either backing
//! the drivers have: a device's memory mapped by the kernel map's token ([`Mmio`], simplefb's
//! `bus_space_map`) or memory the kernel owns and a device reads ([`DmaBuf`], viogpu's
//! `bus_dmamem_alloc`). Every method takes `&self`, as the C's console path needs; every run
//! is checked once against the buffer, a row ([`FrameBuf::put`], [`FrameBuf::get`]) or a
//! rectangle of rows ([`FbRows`]: [`FrameBuf::fill`], [`FrameBuf::copy`]), with checked
//! arithmetic, and a run that does not fit writes nothing and answers `false`, never panics:
//! a console write racing a reconfiguration may compute a stale offset, and the `WsEmulOps`
//! contract (`kernel::dev::wscons::wsemul`) is that a draw clips and never panics.
//!
//! A run moves words of one width ([`FbWord`]: `u8`, `u16`, `u32`, `u64`), each one volatile
//! load or store where its address is aligned for the width, which is the C's store count.
//! The kernel's arm64 target refuses unaligned accesses (`strict-align`: an unaligned `u64`
//! store compiles to eight byte stores), and rasops's rows start at a multiple of 4 bytes, not
//! 8 (`ri_bits` is moved by `& ~3`): a run of `n` words that starts half a word off its
//! alignment is stored as a half word, `n - 1` whole words re-paired from their neighbours'
//! halves, and a half word, so `n + 1` aligned stores where the C makes `n` unaligned ones; a
//! run off by less than half a word goes byte by byte. A copy moves the widest unit both
//! addresses are aligned for.
//!
//! The trust boundary is the backing's (`sys/hal/mem/trust.rs`): that the mapping is the
//! device's frame buffer is the token holder's word ([`Mmio`]), that the buffer is kernel memory
//! holding no Rust object the provider's ([`DmaBuf`]). The physical address `mmap` returns is
//! not here: simplefb computes its own from the device's registers and viogpu's is
//! [`FrameBuf::dma_seg`]'s, as the C.
//!
//! ## Redesign
//! - LZ's rasops keeps `ri_bits` and `ri_origbits` as raw pointers into the mapping and stores
//!   one pixel at a time through `fb_w32`, `fb_w16` and `fb_w8` (and reads through `fb_r*`),
//!   each an `unsafe fn` whose caller vouches that the address lies inside the mapped frame
//!   buffer (`sys/dev/rasops/rasops.rs`). Here the frame buffer is a value that owns its
//!   backing, its bytes reached only by the runs above, checked once each: the C's word count
//!   (half LZ's pixel-at-a-time stores for 32 bpp), and no caller vouches for an address.
//! - The backing's own accessors stay as they are: [`Mmio::read_at`] checks every word and
//!   panics, [`DmaBuf::write`] needs `&mut self` (the exclusive owner of a ring). A frame buffer
//!   takes the backing by value and reaches its bytes through the crate's address of it, so
//!   neither premise changes for any other mapping or buffer.

use core::mem::size_of;
use core::ptr;

use self::seal::FbSealed as _;
use crate::dev::dma::{DmaBuf, DmaSeg, DmaSync};
use crate::dev::mmio::{Mmio, Untyped};

/// The widths a frame buffer is read and written in: `u8`, `u16`, `u32` and `u64`, every bit
/// pattern of which is a value, little-endian in memory on both machines. Sealed.
pub trait FbWord: seal::FbSealed {}

impl FbWord for u8 {}
impl FbWord for u16 {}
impl FbWord for u32 {}
impl FbWord for u64 {}

/// The seal of [`FbWord`] and what a run needs of a word.
mod seal {
    /// An integer of a frame buffer word's width.
    pub trait FbSealed: Copy + 'static {
        /// The word of half this width (a byte's is itself): a run half a word off its
        /// alignment starts and ends with one.
        type Half: super::FbWord;
        /// The word zero-extended.
        fn to_u64(self) -> u64;
        /// The word of the low bits of `v`.
        fn from_u64(v: u64) -> Self;
    }

    impl FbSealed for u8 {
        type Half = u8;
        #[inline(always)]
        fn to_u64(self) -> u64 {
            u64::from(self)
        }
        #[inline(always)]
        fn from_u64(v: u64) -> Self {
            v as u8
        }
    }

    impl FbSealed for u16 {
        type Half = u8;
        #[inline(always)]
        fn to_u64(self) -> u64 {
            u64::from(self)
        }
        #[inline(always)]
        fn from_u64(v: u64) -> Self {
            v as u16
        }
    }

    impl FbSealed for u32 {
        type Half = u16;
        #[inline(always)]
        fn to_u64(self) -> u64 {
            u64::from(self)
        }
        #[inline(always)]
        fn from_u64(v: u64) -> Self {
            v as u32
        }
    }

    impl FbSealed for u64 {
        type Half = u32;
        #[inline(always)]
        fn to_u64(self) -> u64 {
            self
        }
        #[inline(always)]
        fn from_u64(v: u64) -> Self {
            v
        }
    }
}

/// A rectangle of a frame buffer, in bytes: `rows` runs of `len` bytes, the first at `off`,
/// each `stride` bytes after the one before (`ri_stride`, a scanline's pitch). Its runs never
/// overlap one another: a rectangle of more than one row whose `stride` is below `len` is
/// refused.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FbRows {
    /// The first run's first byte.
    pub off: usize,
    /// The bytes from one run's start to the next's.
    pub stride: usize,
    /// How many runs.
    pub rows: usize,
    /// Each run's length, a whole number of the operation's words.
    pub len: usize,
}

/// What a frame buffer's bytes are: the backing it owns, held for its mapping and given back
/// by the drop (a [`DmaBuf`]'s to its provider; an [`Mmio`]'s mapping stays, as a softc that
/// never detaches).
enum Backing {
    /// A device's memory, mapped by the kernel map's token.
    Mmio(
        #[allow(
            dead_code,
            reason = "held for its mapping, which lives as long as the value; never read"
        )]
        Mmio<Untyped>,
    ),
    /// Memory the kernel owns and a device reads.
    Dma(DmaBuf),
}

/// A frame buffer mapped for the CPU: `len` bytes from `base`, which the backing it owns keeps
/// mapped. Every access lies inside them, checked once per run; `Send` and `Sync` by its
/// fields: every access is a volatile load or store of memory outside every Rust allocation,
/// which several CPUs, the device and userland's mapping may make at once, as in the C.
pub struct FrameBuf {
    /// The first byte (the backing's address).
    base: usize,
    /// The bytes every access lies within (the backing's length).
    len: usize,
    back: Backing,
}

impl FrameBuf {
    /// The frame buffer of a device's memory (`bus_space_map`'s mapping, simplefb's): the
    /// block's bytes, wherever in its first page it starts.
    pub fn from_mmio(m: Mmio<Untyped>) -> FrameBuf {
        FrameBuf {
            base: m.addr(),
            len: m.len(),
            back: Backing::Mmio(m),
        }
    }

    /// The frame buffer of memory the kernel owns and a device reads (`bus_dmamem_alloc` and
    /// `bus_dmamem_map`, viogpu's): the bytes asked for.
    pub fn from_dma(d: DmaBuf) -> FrameBuf {
        FrameBuf {
            base: d.addr(),
            len: d.len(),
            back: Backing::Dma(d),
        }
    }

    /// Its length in bytes.
    pub fn len(&self) -> usize {
        self.len
    }

    /// Whether it has no byte (an empty device block).
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// `row.len()` words stored from byte `off`, in order: one range check, then one store a
    /// word where `off`'s address is aligned for `T` (see the module's alignment paragraph
    /// otherwise). `false`, and nothing written, when the run does not fit.
    pub fn put<T: FbWord>(&self, off: usize, row: &[T]) -> bool {
        let Some(a) = self.run(off, row.len(), size_of::<T>()) else {
            return false;
        };
        self.store_run(a, row.len(), |i| row[i]);
        true
    }

    /// `row.len()` words loaded from byte `off`: one range check, then one load a word where
    /// aligned. `false`, and `row` left as it was, when the run does not fit.
    pub fn get<T: FbWord>(&self, off: usize, row: &mut [T]) -> bool {
        let Some(a) = self.run(off, row.len(), size_of::<T>()) else {
            return false;
        };
        self.load_run(a, row);
        true
    }

    /// Every word of the rectangle `r` set to `v`: one check for the whole rectangle, then
    /// each run as [`FrameBuf::put`] stores it. `false`, and nothing written, when the
    /// rectangle does not fit, its runs overlap or its `len` is not a whole number of words.
    pub fn fill<T: FbWord>(&self, r: FbRows, v: T) -> bool {
        let Some(first) = self.rect(r, size_of::<T>()) else {
            return false;
        };
        let n = r.len / size_of::<T>();
        for i in 0..r.rows {
            // Inside the rectangle `rect` checked: no overflow.
            self.store_run(first + i * r.stride, n, |_| v);
        }
        true
    }

    /// The rectangle of `dst`'s shape whose first run starts at byte `src` copied onto `dst`,
    /// as `memmove` would copy it: every byte read before the copy overwrites it, the runs
    /// walked by address and the words inside a run in the same direction (down when `dst`
    /// lies above `src`). One check for each rectangle; each run moved in the widest unit up to
    /// `T` both its addresses are aligned for. `false`, and nothing written, when either
    /// rectangle does not fit, or as [`FrameBuf::fill`] refuses.
    pub fn copy<T: FbWord>(&self, src: usize, dst: FbRows) -> bool {
        let from = FbRows { off: src, ..dst };
        let (Some(s), Some(d)) = (
            self.rect(from, size_of::<T>()),
            self.rect(dst, size_of::<T>()),
        ) else {
            return false;
        };
        let down = d > s;
        for k in 0..dst.rows {
            let i = if down { dst.rows - 1 - k } else { k };
            // Inside both rectangles `rect` checked: no overflow.
            let at = i * dst.stride;
            self.move_run::<T>(s + at, d + at, dst.len, down);
        }
        true
    }

    /// The segment a device is told (viogpu's `ATTACH_BACKING`), for memory the kernel owns;
    /// `None` for a device's memory.
    pub fn dma_seg(&self) -> Option<DmaSeg> {
        match &self.back {
            Backing::Dma(d) => Some(d.seg()),
            Backing::Mmio(_) => None,
        }
    }

    /// `bus_dmamap_sync(t, map, off, len, ops)` of memory the kernel owns ([`DmaBuf::sync`],
    /// which panics past the end as the C's `ran off map`); nothing for a device's memory,
    /// which no cache holds for a device.
    pub fn dma_sync(&self, off: usize, len: usize, ops: DmaSync) {
        match &self.back {
            Backing::Dma(d) => d.sync(off, len, ops),
            Backing::Mmio(_) => {}
        }
    }

    /// The address of byte `off` once `n` words of `size` bytes from there lie inside the
    /// buffer; `None` otherwise (an overflow included).
    #[inline]
    fn run(&self, off: usize, n: usize, size: usize) -> Option<usize> {
        let end = n.checked_mul(size).and_then(|b| off.checked_add(b))?;
        (end <= self.len).then_some(self.base + off)
    }

    /// The address of `r`'s first byte once every run of it lies inside the buffer, the runs
    /// do not overlap and `len` is whole words of `size` bytes; `None` otherwise.
    #[inline]
    fn rect(&self, r: FbRows, size: usize) -> Option<usize> {
        if !r.len.is_multiple_of(size) || (r.rows > 1 && r.stride < r.len) {
            return None;
        }
        let span = match r.rows {
            0 => 0,
            rows => (rows - 1)
                .checked_mul(r.stride)
                .and_then(|s| s.checked_add(r.len))?,
        };
        let end = r.off.checked_add(span)?;
        (end <= self.len).then_some(self.base + r.off)
    }

    /// `n` words, the `i`th `word(i)`, stored from address `a`, whose run [`FrameBuf::run`] or
    /// [`FrameBuf::rect`] checked inside the buffer: one store a word where `a` is aligned for
    /// `T`; a half word, `n - 1` whole words re-paired and a half word where `a` is half a word
    /// off; byte by byte otherwise (little-endian, as both machines lay a word out).
    #[inline(always)]
    fn store_run<T: FbWord>(&self, a: usize, n: usize, word: impl Fn(usize) -> T) {
        let size = size_of::<T>();
        if n == 0 {
            return;
        }
        if a.is_multiple_of(size) {
            for i in 0..n {
                self.store(a + i * size, word(i));
            }
        } else if size > 1 && a.is_multiple_of(size / 2) {
            let bits = 4 * size as u32;
            let low = (1u64 << bits) - 1;
            let mut prev = word(0).to_u64();
            // `a` is aligned for the half word, and `a + size / 2` for a whole one.
            self.store(a, T::Half::from_u64(prev & low));
            let mut p = a + size / 2;
            for i in 1..n {
                let w = word(i).to_u64();
                self.store(p, T::from_u64((prev >> bits) | ((w & low) << bits)));
                prev = w;
                p += size;
            }
            self.store(p, T::Half::from_u64(prev >> bits));
        } else {
            for i in 0..n {
                let w = word(i).to_u64();
                for k in 0..size {
                    self.store(a + i * size + k, (w >> (8 * k)) as u8);
                }
            }
        }
    }

    /// `out.len()` words loaded from address `a`, checked as for [`FrameBuf::store_run`] and
    /// in the same shapes.
    #[inline(always)]
    fn load_run<T: FbWord>(&self, a: usize, out: &mut [T]) {
        let size = size_of::<T>();
        let Some(last) = out.len().checked_sub(1) else {
            return;
        };
        if a.is_multiple_of(size) {
            for (i, w) in out.iter_mut().enumerate() {
                *w = self.load(a + i * size);
            }
        } else if size > 1 && a.is_multiple_of(size / 2) {
            let bits = 4 * size as u32;
            let low = (1u64 << bits) - 1;
            // The low half of the word being assembled.
            let mut lo = self.load::<T::Half>(a).to_u64();
            let mut p = a + size / 2;
            for w in &mut out[..last] {
                let x = self.load::<T>(p).to_u64();
                *w = T::from_u64(lo | ((x & low) << bits));
                lo = x >> bits;
                p += size;
            }
            out[last] = T::from_u64(lo | (self.load::<T::Half>(p).to_u64() << bits));
        } else {
            for (i, w) in out.iter_mut().enumerate() {
                let mut v = 0u64;
                for k in 0..size {
                    v |= u64::from(self.load::<u8>(a + i * size + k)) << (8 * k);
                }
                *w = T::from_u64(v);
            }
        }
    }

    /// `len` bytes (whole `T` words) moved from address `s` to address `d`, both runs checked
    /// inside the buffer, in the widest unit up to `T` both addresses are aligned for,
    /// descending when `down`.
    #[inline(always)]
    fn move_run<T: FbWord>(&self, s: usize, d: usize, len: usize, down: bool) {
        // `size_of::<T>()` is a power of two, so the lowest bit set of the three is one too, at
        // most the word's size, and it divides `len`.
        let unit = 1usize << (s | d | size_of::<T>()).trailing_zeros();
        match unit {
            8 => self.move_units::<u64>(s, d, len / 8, down),
            4 => self.move_units::<u32>(s, d, len / 4, down),
            2 => self.move_units::<u16>(s, d, len / 2, down),
            _ => self.move_units::<u8>(s, d, len, down),
        }
    }

    /// `n` words of `U` moved from `s` to `d`, both aligned for `U`, last first when `down`.
    #[inline(always)]
    fn move_units<U: FbWord>(&self, s: usize, d: usize, n: usize, down: bool) {
        let size = size_of::<U>();
        if down {
            for i in (0..n).rev() {
                let v = self.load::<U>(s + i * size);
                self.store(d + i * size, v);
            }
        } else {
            for i in 0..n {
                let v = self.load::<U>(s + i * size);
                self.store(d + i * size, v);
            }
        }
    }

    /// The one load: a `T` at address `a`, which the caller proved inside `[base, base + len)`
    /// ([`FrameBuf::run`] or [`FrameBuf::rect`] for the whole run it belongs to) and aligned
    /// for `T` (the shapes of [`FrameBuf::store_run`]).
    #[inline(always)]
    #[allow(
        clippy::unused_self,
        reason = "the load is made through the frame buffer so that it runs only while the frame buffer, and so its backing's mapping, is alive"
    )]
    fn load<T: FbWord>(&self, a: usize) -> T {
        let p = ptr::with_exposed_provenance::<T>(a);
        // SAFETY: the invariant: `[base, base + len)` is the backing's block, which stays
        // mapped read and write for the CPU while this value lives: an `Mmio`'s mapping is
        // removed only by `unmap_device`, which consumes the `Mmio`, and this value holds it
        // and never gives it back; a `DmaBuf`'s block is given back only by its drop, which runs
        // only when this value is dropped, after every `&self` borrow has ended. Both
        // constructors read `base` and `len` from the backing (`Mmio::addr`, `DmaBuf::addr`,
        // their `len`), and nothing changes them after. The caller proved the `T` at `a` inside
        // `[base, base + len)` (one checked run or rectangle covering it, overflow refused) and
        // `a` aligned for `T`. The block is device memory or kernel pages outside every Rust
        // allocation (the backings' contracts, the trust paragraph of `sys/hal/mem/trust.rs`),
        // to which no reference is ever made (this value hands none out, and the backing is
        // private: neither `DmaBuf::read`/`write` nor `Mmio::read_at` is reachable through it),
        // so the volatile load needs no provenance and races nothing the language sees, the
        // device's, userland's or another CPU's accesses included. On the host doubles the
        // block is a Rust allocation of the test's own whose address the backing exposed; there
        // the volatile access is an ordinary one, so the host tests touch each buffer from one
        // thread. Any bit pattern is a `T` (`FbWord`: the four unsigned integers).
        unsafe { p.read_volatile() }
    }

    /// The one store: `v` at address `a`, proved as for [`FrameBuf::load`].
    #[inline(always)]
    #[allow(
        clippy::unused_self,
        reason = "as for `load`: the store runs only while the backing's mapping is alive"
    )]
    fn store<T: FbWord>(&self, a: usize, v: T) {
        let p = ptr::with_exposed_provenance_mut::<T>(a);
        // SAFETY: as for `load`: the `T` at `a` lies inside the backing's block, aligned, in
        // memory mapped writable that no Rust reference covers, alive while this value is; a
        // store from another CPU, the device or userland at the same time changes nothing the
        // language sees (a racing pixel is a value, as in the C). On the host doubles the block
        // is the test's own allocation, which no reference covers either, used from one thread.
        unsafe { p.write_volatile(v) }
    }
}

// The console draws from any CPU at any IPL: a frame buffer is shared by `&self` across CPUs
// and owned by whichever display holds it.
const _: fn() = || {
    fn shared<T: Send + Sync>() {}
    shared::<FrameBuf>();
};
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use std::vec;
    use std::vec::Vec;

    use super::*;
    use crate::arch::current::param::PAGE_SIZE;
    use crate::dev::dma::{DmaBlock, DmaMemory, DmaReq};
    use core::ptr::NonNull;
    use sysdefs::base::errno::Errno;

    /// A page of the double's memory.
    #[derive(Clone, Copy)]
    #[repr(C, align(4096))]
    struct Page([u8; 4096]);

    /// A DMA provider of leaked host pages, the bus address the host address.
    struct Double;

    impl DmaMemory for Double {
        fn alloc(&self, req: &DmaReq) -> Result<DmaBlock, Errno> {
            let pages = req.size.div_ceil(PAGE_SIZE);
            let mem: &'static mut [Page] =
                Vec::from_iter(core::iter::repeat_n(Page([0; 4096]), pages)).leak();
            let va = NonNull::new(mem.as_mut_ptr().cast::<u8>()).expect("leaked memory");
            Ok(DmaBlock {
                va,
                len: pages * PAGE_SIZE,
                seg: DmaSeg {
                    addr: va.as_ptr().expose_provenance() as u64,
                    len: pages * PAGE_SIZE,
                },
                coherent: true,
                cookie: 0,
            })
        }

        fn free(&self, _block: DmaBlock) {}
    }

    static DOUBLE: Double = Double;

    /// A frame buffer of `len` bytes over the double, every byte 0xa5 (the canary).
    fn fb(len: usize) -> FrameBuf {
        let d = DmaBuf::alloc(
            &DOUBLE,
            &DmaReq {
                size: len,
                ..DmaReq::default()
            },
        )
        .expect("allocated");
        let f = FrameBuf::from_dma(d);
        assert!(f.put(0, &vec![0xa5u8; len]));
        f
    }

    /// The buffer's bytes.
    fn bytes(f: &FrameBuf) -> Vec<u8> {
        let mut v = vec![0u8; f.len()];
        assert!(f.get(0, &mut v));
        v
    }

    #[test]
    fn every_width_round_trips_at_every_offset() {
        let f = fb(64);
        for off in 0..16 {
            let w8 = [0x11u8, 0x22, 0x33];
            assert!(f.put(off, &w8));
            let mut r8 = [0u8; 3];
            assert!(f.get(off, &mut r8));
            assert_eq!(r8, w8);

            let w16 = [0x1122u16, 0x3344, 0x5566];
            assert!(f.put(off, &w16));
            let mut r16 = [0u16; 3];
            assert!(f.get(off, &mut r16));
            assert_eq!(r16, w16, "u16 at {off}");

            let w32 = [0x1122_3344u32, 0x5566_7788, 0x99aa_bbcc];
            assert!(f.put(off, &w32));
            let mut r32 = [0u32; 3];
            assert!(f.get(off, &mut r32));
            assert_eq!(r32, w32, "u32 at {off}");

            let w64 = [
                0x0102_0304_0506_0708u64,
                0x1112_1314_1516_1718,
                0x2122_2324_2526_2728,
            ];
            assert!(f.put(off, &w64));
            let mut r64 = [0u64; 3];
            assert!(f.get(off, &mut r64));
            assert_eq!(r64, w64, "u64 at {off}");
        }
    }

    /// A run of `u64`s at every offset lays its bytes out little-endian, exactly over its own
    /// bytes: the canaries on both sides stay.
    #[test]
    fn a_run_writes_its_bytes_and_no_other() {
        for off in 0..16 {
            let f = fb(64);
            let row = [0x0807_0605_0403_0201u64, 0x100f_0e0d_0c0b_0a09];
            assert!(f.put(off, &row));
            let b = bytes(&f);
            let mut want = vec![0xa5u8; 64];
            for (i, x) in (1..=16u8).enumerate() {
                want[off + i] = x;
            }
            assert_eq!(b, want, "u64 run at {off}");
        }
    }

    /// The case rasops's 32 bpp rows take (`ri_bits` moved by `& ~3`): a `u64` run 4 bytes off
    /// its alignment, as the C's pair table writes a glyph row of 8 pixels.
    #[test]
    fn a_four_aligned_u64_run_holds_its_pixels() {
        let f = fb(64);
        let (b, g) = (0x0000_0000u64, 0x00ff_ffffu64);
        let row = [b | (g << 32), g | (b << 32), g | (g << 32), b];
        assert!(f.put(4, &row));
        let mut px = [0u32; 8];
        assert!(f.get(4, &mut px));
        assert_eq!(
            px,
            [
                0,
                0x00ff_ffff,
                0x00ff_ffff,
                0,
                0x00ff_ffff,
                0x00ff_ffff,
                0,
                0
            ]
        );
        let mut back = [0u64; 4];
        assert!(f.get(4, &mut back));
        assert_eq!(back, row);
        let all = bytes(&f);
        assert_eq!(all[..4], [0xa5; 4]);
        assert_eq!(all[36..], [0xa5; 28]);
    }

    #[test]
    fn a_run_past_the_end_writes_nothing() {
        let f = fb(32);
        assert!(!f.put(25, &[0u64]));
        assert!(!f.put(0, &[0u32; 9]));
        assert!(!f.put(33, &[0u8; 0]));
        assert!(!f.put(usize::MAX, &[0u8]));
        assert!(!f.put(usize::MAX - 3, &[0u64]));
        assert!(f.put(32, &[0u8; 0]), "an empty run at the end fits");
        assert_eq!(bytes(&f), vec![0xa5u8; 32]);
        let mut r = [7u32; 2];
        assert!(!f.get(28, &mut r));
        assert_eq!(r, [7, 7], "a refused read leaves the row");
    }

    #[test]
    fn a_fill_sets_its_rectangle_and_no_other_byte() {
        for off in [0usize, 4, 8, 12] {
            let f = fb(128);
            let r = FbRows {
                off,
                stride: 32,
                rows: 3,
                len: 16,
            };
            assert!(f.fill(r, 0x1111_2222_3333_4444u64));
            let b = bytes(&f);
            for (i, &x) in b.iter().enumerate() {
                let inside = i >= off && (i - off) % 32 < 16 && (i - off) / 32 < 3;
                if inside {
                    let k = (i - off) % 8;
                    assert_eq!(x, 0x1111_2222_3333_4444u64.to_le_bytes()[k], "byte {i}");
                } else {
                    assert_eq!(x, 0xa5, "byte {i} outside the rectangle");
                }
            }
        }
    }

    #[test]
    fn a_bad_rectangle_is_refused() {
        let f = fb(128);
        let ok = FbRows {
            off: 0,
            stride: 32,
            rows: 4,
            len: 32,
        };
        assert!(f.fill(ok, 0xa5u8));
        // One row too many, a ragged length, overlapping runs, overflows.
        assert!(!f.fill(FbRows { rows: 5, ..ok }, 0u32));
        assert!(!f.fill(FbRows { len: 6, ..ok }, 0u32));
        assert!(!f.fill(FbRows { stride: 16, ..ok }, 0u32));
        assert!(!f.fill(
            FbRows {
                rows: usize::MAX,
                ..ok
            },
            0u8
        ));
        assert!(!f.fill(
            FbRows {
                stride: usize::MAX,
                rows: 2,
                ..ok
            },
            0u8
        ));
        assert!(!f.fill(
            FbRows {
                off: usize::MAX,
                rows: 1,
                ..ok
            },
            0u8
        ));
        assert!(!f.copy::<u32>(usize::MAX - 8, ok));
        assert!(!f.copy::<u32>(4, ok), "the source runs past the end");
        assert!(f.fill(FbRows { rows: 0, ..ok }, 0u8), "no row fits");
        assert!(f.fill(
            FbRows {
                rows: 1,
                stride: 0,
                ..ok
            },
            0xa5u8
        ));
        assert_eq!(bytes(&f), vec![0xa5u8; 128]);
    }

    /// A rectangle copy against a model that reads every source byte before writing any:
    /// every alignment and overlap of source and destination, both directions.
    #[test]
    fn a_copy_moves_as_memmove() {
        let len = 256;
        for src in 0..24 {
            for dst in 0..24 {
                for (stride, rows, rlen) in [(40, 4, 32), (32, 3, 32), (64, 2, 16), (8, 1, 8)] {
                    let f = fb(len);
                    let pattern: Vec<u8> = (0..len).map(|i| (i * 7 + 3) as u8).collect();
                    assert!(f.put(0, &pattern));
                    let r = FbRows {
                        off: dst,
                        stride,
                        rows,
                        len: rlen,
                    };
                    assert!(f.copy::<u64>(src, r));
                    let mut model = pattern.clone();
                    for i in 0..rows {
                        for j in 0..rlen {
                            model[dst + i * stride + j] = pattern[src + i * stride + j];
                        }
                    }
                    assert_eq!(
                        bytes(&f),
                        model,
                        "copy {src} -> {dst}, stride {stride}, rows {rows}, len {rlen}"
                    );
                }
            }
        }
    }

    #[test]
    fn a_copy_of_narrower_words_keeps_their_order() {
        let f = fb(64);
        let data: Vec<u32> = (0..16).collect();
        assert!(f.put(0, &data));
        // Overlapping, inside one run: down and up.
        let r = FbRows {
            off: 8,
            stride: 0,
            rows: 1,
            len: 40,
        };
        assert!(f.copy::<u32>(0, r));
        let mut got = [0u32; 16];
        assert!(f.get(0, &mut got));
        assert_eq!(got, [0, 1, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 12, 13, 14, 15]);
        assert!(f.copy::<u32>(8, FbRows { off: 0, ..r }));
        assert!(f.get(0, &mut got));
        assert_eq!(got, [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 8, 9, 12, 13, 14, 15]);
    }

    #[test]
    fn the_dma_backing_lends_its_segment_and_syncs() {
        let f = fb(PAGE_SIZE + 8);
        let seg = f.dma_seg().expect("a DMA buffer");
        assert_eq!(seg.len, 2 * PAGE_SIZE);
        assert_eq!(f.len(), PAGE_SIZE + 8);
        assert!(!f.is_empty());
        f.dma_sync(0, f.len(), DmaSync::PREWRITE);
    }

    #[cfg(target_arch = "aarch64")]
    #[test]
    fn a_device_block_is_a_frame_buffer_too() {
        use crate::dev::mmio::DevCache;
        use crate::testutil;
        use std::boxed::Box;
        use sysdefs::base::types::Paddr;

        #[repr(C, align(4096))]
        struct DevPage([u8; 4096]);
        let page = Box::leak(Box::new(DevPage([0; 4096])));
        let pa = Paddr::new(core::ptr::from_mut(page).expose_provenance());
        let m = &testutil::pmap_boot().mapper;
        let va = m.device_va(PAGE_SIZE).expect("the host's device window");
        let regs = m
            .map_device::<Untyped>(va, pa, 4, 64, DevCache::Uncached)
            .expect("mapped");
        let f = FrameBuf::from_mmio(regs);
        assert_eq!(f.len(), 64);
        assert!(f.dma_seg().is_none());
        f.dma_sync(0, 64, DmaSync::PREWRITE);
        assert!(f.put(4, &[0x0102_0304_0506_0708u64]));
        let mut b = [0u8; 8];
        assert!(f.get(4, &mut b));
        assert_eq!(b, [8, 7, 6, 5, 4, 3, 2, 1]);
        assert!(!f.put(60, &[0u64]));
        // The block starts 4 bytes into its page: the bytes went there.
        assert_eq!(page.0[8..16], [8, 7, 6, 5, 4, 3, 2, 1]);
    }
}
/* </TESTS> */
