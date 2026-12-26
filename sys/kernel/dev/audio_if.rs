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
 * Copyright (c) 1994 Havard Eidnes.
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 * 3. All advertising materials mentioning features or use of this software
 *    must display the following acknowledgement:
 *	This product includes software developed by the Computer Systems
 *	Engineering Group at Lawrence Berkeley Laboratory.
 * 4. Neither the name of the University nor of the Laboratory may be used
 *    to endorse or promote products derived from this software without
 *    specific prior written permission.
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
 */
/* </LICENSES> */

/* <CODE> */
//! `<dev/audio_if.h>`: the interface between audio(4) and the hardware drivers.
//!
//! Upstream: sys/dev/audio_if.h @ 3ce1f3f79392
//! LZ: sys/dev/audio_if.rs@e8249449d905
//!
//! A hardware driver (azalia(4), uaudio(4)) implements [`AudioHw`] and offers it to audio(4)
//! on the [`AudioBus`]: its attach calls `config_found` with an [`AudioArgs`] whose `hw` makes
//! the driver's object for the new audio device. audio(4) (`kernel::dev::audio`) then calls
//! the driver through the trait. The functions this header declares beside the table
//! (`audio_attach_mi`, `audioprint`, `audio_blksz_bytes`) and `audio_lock` live in
//! `kernel::dev::audio`, where the C defines them.
//!
//! ## Deviations
//! - None in what userland sees: the encodings and the device types are the header's values,
//!   and no structure here crosses the system call edge.
//!
//! ## Redesign
//! - `struct audio_hw_if` and its `void *hdl` are the trait [`AudioHw`], implemented by the
//!   driver's own object (decision 46: a driver's operations are a trait, not a table of
//!   function pointers over an opaque handle). The C's NULL members are the trait's default
//!   methods, which return what audio(4) does when the member is NULL, and the NULL tests
//!   audio(4) makes are [`AudioHw::caps`], read once at attach: [`HwCaps`] names the members
//!   that are not NULL.
//! - `freem` is not a method: the ring an `allocm` returns is a [`RingMem`] object, and its
//!   `Drop` gives the memory back. `allocm` returns `None` for the C's NULL entry and for a
//!   failed allocation alike; audio(4) tells them apart by [`HwCaps::ALLOCM`].
//! - The ring is reached through [`RingMem`]'s copies (`copy_in`, `copy_out`, `fill`) by
//!   offset, never lent as a pointer: the C's `void *start, *end, *block` are offsets into
//!   it, and `trigger_output`/`trigger_input` get the ring's length (`end - start`) only.
//!   audio(4)'s own ring (the C's `malloc(M_DEVBUF)` when `allocm` is NULL) is [`OwnRing`].
//! - The block call-back `void (*intr)(void *)` with its `void *arg` is [`BlockIntr`]: the
//!   function and the counted handle of the softc it runs for, called with the witness of
//!   `audio_lock` ([`AudioGuard`]), which the C only states in a comment. The methods the C
//!   calls with `audio_lock` held (`start_output`, `start_input`, `underrun`) take that
//!   witness; every other method may sleep and is never called under the lock.
//! - `struct audio_attach_args`' `hwif`/`hdl` pair is [`AudioArgs::hw`], the constructor of
//!   the driver's object; `cookie` (wskbd(4)'s key for the volume keys) is a `usize` compared
//!   only for identity. midi(4)'s `midi_hw_if` is not a member: midi(4) is in `sys/frozen/`
//!   until N10.
//! - The `int` returns that are an errno are `Result<(), Errno>`; `display_name` takes the
//!   name buffer as a slice.

use alloc::boxed::Box;

use hal::mem::malloc::{M_WAITOK, MArray};
use hal::mem::pool::AnyArc;
use hal::sync::mutex::MutexedGuard;
use sysdefs::base::errno::Errno;
use sysdefs::dev::audioio::{MixerCtrl, MixerDevinfo};

use crate::dev::device::{Bus, DevRef, M_DEVBUF};

/// `AUDIO_BPS(bits)`: the bytes a sample of `bits` bits takes.
pub const fn audio_bps(bits: u32) -> u32 {
    if bits <= 8 {
        1
    } else if bits <= 16 {
        2
    } else {
        4
    }
}

/// `AUDIO_ENCODING_NONE`: no encoding assigned.
pub const AUDIO_ENCODING_NONE: u32 = 0;
/// `AUDIO_ENCODING_ULAW`: ITU G.711 mu-law.
pub const AUDIO_ENCODING_ULAW: u32 = 1;
/// `AUDIO_ENCODING_ALAW`: ITU G.711 A-law.
pub const AUDIO_ENCODING_ALAW: u32 = 2;
/// `AUDIO_ENCODING_SLINEAR_LE`.
pub const AUDIO_ENCODING_SLINEAR_LE: u32 = 6;
/// `AUDIO_ENCODING_SLINEAR_BE`.
pub const AUDIO_ENCODING_SLINEAR_BE: u32 = 7;
/// `AUDIO_ENCODING_ULINEAR_LE`.
pub const AUDIO_ENCODING_ULINEAR_LE: u32 = 8;
/// `AUDIO_ENCODING_ULINEAR_BE`.
pub const AUDIO_ENCODING_ULINEAR_BE: u32 = 9;

/// `SPKR_ON`.
pub const SPKR_ON: i32 = 1;
/// `SPKR_OFF`.
pub const SPKR_OFF: i32 = 0;

/// `AUDIODEV_TYPE_AUDIO`.
pub const AUDIODEV_TYPE_AUDIO: i32 = 0;
/// `AUDIODEV_TYPE_MIDI`.
pub const AUDIODEV_TYPE_MIDI: i32 = 1;
/// `AUDIODEV_TYPE_OPL`.
pub const AUDIODEV_TYPE_OPL: i32 = 2;
/// `AUDIODEV_TYPE_MPU`.
pub const AUDIODEV_TYPE_MPU: i32 = 3;
/// `AUDIODEV_TYPE_RADIO`.
pub const AUDIODEV_TYPE_RADIO: i32 = 4;

/// The witness of `audio_lock` (`kernel::dev::audio::AUDIO_LOCK`): what the C's comments
/// require of the block call-back and of `start_output`, `start_input` and `underrun`.
pub type AudioGuard<'a> = MutexedGuard<'a, ()>;

/// `struct audio_params`: the encoding parameters audio(4) and the driver negotiate.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AudioParams {
    /// `sample_rate` (a `u_long` in the C).
    pub sample_rate: u64,
    /// `encoding`: mu-law, linear, etc (`AUDIO_ENCODING_*`).
    pub encoding: u32,
    /// `precision`: bits/sample.
    pub precision: u32,
    /// `bps`: bytes/sample.
    pub bps: u32,
    /// `msb`: data alignment.
    pub msb: u32,
    /// `channels`: mono(1), stereo(2).
    pub channels: u32,
}

/// The members of `struct audio_hw_if` a driver fills (the C's "not NULL" tests audio(4)
/// makes), as [`AudioHw::caps`] reports them; the required members are not listed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HwCaps(u16);

impl HwCaps {
    /// No optional member.
    pub const NONE: Self = Self(0);
    /// `round_buffersize`.
    pub const ROUND_BUFFERSIZE: Self = Self(1 << 0);
    /// `allocm` (with `freem`: the ring's `Drop`).
    pub const ALLOCM: Self = Self(1 << 1);
    /// `underrun`.
    pub const UNDERRUN: Self = Self(1 << 2);
    /// `trigger_output`.
    pub const TRIGGER_OUTPUT: Self = Self(1 << 3);
    /// `trigger_input`.
    pub const TRIGGER_INPUT: Self = Self(1 << 4);
    /// `start_output`.
    pub const START_OUTPUT: Self = Self(1 << 5);
    /// `start_input`.
    pub const START_INPUT: Self = Self(1 << 6);
    /// `set_blksz`.
    pub const SET_BLKSZ: Self = Self(1 << 7);
    /// `round_blocksize`.
    pub const ROUND_BLOCKSIZE: Self = Self(1 << 8);
    /// `set_nblks`.
    pub const SET_NBLKS: Self = Self(1 << 9);
    /// `commit_settings`.
    pub const COMMIT_SETTINGS: Self = Self(1 << 10);
    /// `init_output`.
    pub const INIT_OUTPUT: Self = Self(1 << 11);
    /// `init_input`.
    pub const INIT_INPUT: Self = Self(1 << 12);
    /// `copy_output`.
    pub const COPY_OUTPUT: Self = Self(1 << 13);
    /// `display_name`.
    pub const DISPLAY_NAME: Self = Self(1 << 14);

    /// The members of both sets.
    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Whether every member of `other` is in `self`.
    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }

    /// Whether some member of `other` is in `self`.
    pub const fn intersects(self, other: Self) -> bool {
        self.0 & other.0 != 0
    }

    /// The bits, for a test or a debug line.
    pub const fn bits(self) -> u16 {
        self.0
    }
}

impl core::ops::BitOr for HwCaps {
    type Output = Self;

    fn bitor(self, rhs: Self) -> Self {
        self.union(rhs)
    }
}

/// The function of a [`BlockIntr`]: `audio_pintr`, `audio_rintr`, or what a test counts.
/// It gets the handle it runs from, so it can hand that same handle to the next block's
/// `start_output` without a copy.
pub type BlockFn = fn(&BlockIntr, &mut AudioGuard<'_>);

/// The C's `void (*intr)(void *), void *arg` pair of `start_*` and `trigger_*`: called by the
/// driver after each block, with `audio_lock` held (the witness it passes).
#[derive(Clone)]
pub struct BlockIntr {
    f: BlockFn,
    arg: AnyArc,
}

impl BlockIntr {
    /// The call-back `f` for the object `arg` (audio(4)'s softc, a counted handle: the C's
    /// `void *` with the device's reference it lives under).
    pub fn new(f: BlockFn, arg: AnyArc) -> Self {
        Self { f, arg }
    }

    /// `intr(arg)`: one block done.
    pub fn block(&self, lk: &mut AudioGuard<'_>) {
        (self.f)(self, lk);
    }

    /// The object the call-back runs for.
    pub fn arg(&self) -> &AnyArc {
        &self.arg
    }
}

impl core::fmt::Debug for BlockIntr {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("BlockIntr").finish_non_exhaustive()
    }
}

/// `audio_fill_sil` over a slice: as many whole copies of the sample `pat` as `dst` holds;
/// the bytes of a last partial sample are left as they are, as the C's loop over
/// `count / bps` samples leaves them.
pub fn fill_sil(dst: &mut [u8], pat: &[u8]) {
    if pat.is_empty() {
        return;
    }
    for s in dst.chunks_exact_mut(pat.len()) {
        s.copy_from_slice(pat);
    }
}

/// `struct audio_hw_if`: the generic interface to a hardware driver (decision 46).
///
/// Every method but `start_output`, `start_input` and `underrun` may sleep and is called
/// with `audio_lock` not held; a driver takes the lock itself where its interrupt handler
/// shares data with the method. The defaults are what audio(4) does when the C's member is
/// NULL; [`AudioHw::caps`] says which members the driver fills.
pub trait AudioHw: Send + Sync {
    /// The members the driver fills (the C's non-NULL tests), read once at attach.
    fn caps(&self) -> HwCaps;

    /// `open(hdl, flags)`: open the hardware.
    fn open(&self, flags: i32) -> Result<(), Errno>;

    /// `close(hdl)`: close the hardware.
    fn close(&self);

    /// `set_params(hdl, setmode, usemode, play, rec)`: set the encoding parameters (play and
    /// record); an error if they are impossible. The parameters may be changed (rounding to
    /// the nearest sample rate, ...).
    fn set_params(
        &self,
        setmode: i32,
        usemode: i32,
        play: &mut AudioParams,
        rec: &mut AudioParams,
    ) -> Result<(), Errno>;

    /// `round_blocksize(hdl, blksz)`: the hardware's say in the block size.
    fn round_blocksize(&self, blk: i32) -> i32 {
        blk
    }

    /// `commit_settings(hdl)`: the end of a series of settings (`audio_setpar`), so the
    /// device leaves "data mode" once.
    fn commit_settings(&self) -> Result<(), Errno> {
        Ok(())
    }

    /// `init_output(hdl, buffer, size)`: the play ring of `len` bytes is about to start.
    fn init_output(&self, _len: usize) -> Result<(), Errno> {
        Ok(())
    }

    /// `init_input(hdl, buffer, size)`: the record ring of `len` bytes is about to start.
    fn init_input(&self, _len: usize) -> Result<(), Errno> {
        Ok(())
    }

    /// `start_output(hdl, block, blksz, intr, arg)`: play the block of `blksz` bytes at
    /// `off` in the ring, then call `intr`. Called with `audio_lock` held; audio(4) calls
    /// it only when [`HwCaps::START_OUTPUT`] is set and `trigger_output` is not.
    fn start_output(
        &self,
        _off: usize,
        _blksz: usize,
        _intr: &BlockIntr,
        _lk: &mut AudioGuard<'_>,
    ) -> Result<(), Errno> {
        Err(Errno::ENODEV)
    }

    /// `start_input(hdl, block, blksz, intr, arg)`: record one block; as `start_output`.
    fn start_input(
        &self,
        _off: usize,
        _blksz: usize,
        _intr: &BlockIntr,
        _lk: &mut AudioGuard<'_>,
    ) -> Result<(), Errno> {
        Err(Errno::ENODEV)
    }

    /// `halt_output(hdl)`: stop playing. The driver drops the [`BlockIntr`] it keeps, so no
    /// block call-back runs after it returns.
    fn halt_output(&self) -> Result<(), Errno>;

    /// `halt_input(hdl)`: stop recording; as `halt_output`.
    fn halt_input(&self) -> Result<(), Errno>;

    /// `set_port(hdl, ctrl)`: set a mixer control.
    fn set_port(&self, ctrl: &mut MixerCtrl) -> Result<(), Errno>;

    /// `get_port(hdl, ctrl)`: read a mixer control.
    fn get_port(&self, ctrl: &mut MixerCtrl) -> Result<(), Errno>;

    /// `query_devinfo(hdl, devinfo)`: describe mixer control `devinfo.index`; an error past
    /// the last one.
    fn query_devinfo(&self, info: &mut MixerDevinfo) -> Result<(), Errno>;

    /// `allocm(hdl, direction, size, M_DEVBUF, M_WAITOK)`: the ring's memory, or `None` (a
    /// failure when the driver has [`HwCaps::ALLOCM`], the C's NULL member otherwise). The
    /// ring's `Drop` is the C's `freem`.
    fn allocm(&self, _dir: i32, _size: usize) -> Option<Box<dyn RingMem>> {
        None
    }

    /// `round_buffersize(hdl, direction, size)`.
    fn round_buffersize(&self, _dir: i32, size: usize) -> usize {
        size
    }

    /// `trigger_output(hdl, start, end, blksz, intr, arg, params)`: run the whole play ring
    /// (`len` bytes from offset 0) and call `intr` after each block of `blksz` bytes. The
    /// driver keeps `intr` until `halt_output`.
    fn trigger_output(
        &self,
        _len: usize,
        _blksz: usize,
        _intr: BlockIntr,
        _par: &AudioParams,
    ) -> Result<(), Errno> {
        Err(Errno::ENODEV)
    }

    /// `trigger_input(hdl, start, end, blksz, intr, arg, params)`: as `trigger_output`, for
    /// the record ring.
    fn trigger_input(
        &self,
        _len: usize,
        _blksz: usize,
        _intr: BlockIntr,
        _par: &AudioParams,
    ) -> Result<(), Errno> {
        Err(Errno::ENODEV)
    }

    /// `copy_output(hdl, count)`: `count` new bytes were written to the play ring.
    fn copy_output(&self, _todo: usize) {}

    /// `underrun(hdl)`: the play ring ran empty and the driver inserts silence itself.
    /// Called with `audio_lock` held.
    fn underrun(&self, _lk: &mut AudioGuard<'_>) {}

    /// `set_blksz(hdl, mode, play, rec, blksz)`: the block size (frames) the hardware
    /// takes, close to `blksz`.
    fn set_blksz(
        &self,
        _mode: i32,
        _play: &mut AudioParams,
        _rec: &mut AudioParams,
        blksz: u32,
    ) -> u32 {
        blksz
    }

    /// `set_nblks(hdl, mode, params, blksz, nblks)`: the number of blocks the hardware
    /// takes, close to `nblks`.
    fn set_nblks(&self, _mode: i32, _par: &mut AudioParams, _blksz: u32, nblks: u32) -> u32 {
        nblks
    }

    /// `display_name(hdl, buf, size)`: the device's name into `out`, NUL-terminated; its
    /// length, 0 for none.
    fn display_name(&self, _out: &mut [u8]) -> usize {
        0
    }
}

/// The bytes of a ring (the C's `allocm` memory or audio(4)'s `malloc`): reached by offset,
/// through copies, never lent. An offset or a length past the ring is a broken caller and
/// panics.
pub trait RingMem: Send + Sync {
    /// The ring's size in bytes.
    fn len(&self) -> usize;

    /// Whether the ring has no byte.
    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Copies `src` into the ring at `off`.
    fn copy_in(&mut self, off: usize, src: &[u8]);

    /// Copies the ring's bytes at `off` into `dst`.
    fn copy_out(&self, off: usize, dst: &mut [u8]);

    /// `audio_fill_sil` over `len` bytes at `off`: whole copies of the sample `pat`
    /// ([`fill_sil`]).
    fn fill(&mut self, off: usize, len: usize, pat: &[u8]);
}

/// audio(4)'s own ring, `malloc(size, M_DEVBUF, M_WAITOK)` when the driver has no `allocm`
/// (audio.c's `audio_buf_init`).
pub struct OwnRing(MArray<u8>);

impl OwnRing {
    /// A ring of `size` zeroed bytes; `None` when the memory could not be had.
    pub fn new(size: usize) -> Option<Self> {
        MArray::new(M_DEVBUF, M_WAITOK, size, |_| 0u8).map(Self)
    }
}

impl RingMem for OwnRing {
    fn len(&self) -> usize {
        self.0.len()
    }

    fn copy_in(&mut self, off: usize, src: &[u8]) {
        self.0[off..off + src.len()].copy_from_slice(src);
    }

    fn copy_out(&self, off: usize, dst: &mut [u8]) {
        dst.copy_from_slice(&self.0[off..off + dst.len()]);
    }

    fn fill(&mut self, off: usize, len: usize, pat: &[u8]) {
        fill_sil(&mut self.0[off..off + len], pat);
    }
}

/// config(8)'s `audio` attribute: the bus a hardware driver offers its audio(4) child on.
pub struct AudioBus;

impl Bus for AudioBus {
    type Args = AudioArgs;
    const MISS: &'static str = "not an audio device";
}

/// `struct audio_attach_args`: what a hardware driver hands to audio(4) through
/// `config_found`.
pub struct AudioArgs {
    /// `type`: `AUDIODEV_TYPE_*`.
    pub type_: i32,
    /// `hwif` and `hdl`: makes the driver's object for the audio device attaching, which is
    /// given to the constructor.
    pub hw: fn(&DevRef) -> Box<dyn AudioHw>,
    /// `cookie`: what names this device for wskbd(4)'s volume keys, compared for identity.
    pub cookie: usize,
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use core::sync::atomic::{AtomicUsize, Ordering};

    use hal::cpu::intr::IPL_AUDIO;
    use hal::mem::malloc::MArc;
    use hal::sync::mutex::Mutexed;

    use super::*;

    #[test]
    fn bytes_per_sample() {
        for (bits, bps) in [
            (1, 1),
            (8, 1),
            (9, 2),
            (12, 2),
            (16, 2),
            (17, 4),
            (24, 4),
            (32, 4),
        ] {
            assert_eq!(audio_bps(bits), bps, "bits {bits}");
        }
    }

    #[test]
    fn caps_sets() {
        let c = HwCaps::TRIGGER_OUTPUT | HwCaps::TRIGGER_INPUT | HwCaps::ALLOCM;
        assert!(c.contains(HwCaps::ALLOCM));
        assert!(c.contains(HwCaps::TRIGGER_OUTPUT | HwCaps::TRIGGER_INPUT));
        assert!(!c.contains(HwCaps::ALLOCM | HwCaps::UNDERRUN));
        assert!(c.intersects(HwCaps::ALLOCM | HwCaps::UNDERRUN));
        assert!(!c.intersects(HwCaps::START_OUTPUT | HwCaps::START_INPUT));
        assert!(HwCaps::NONE.contains(HwCaps::NONE));
        // Fifteen distinct members, one bit each.
        let all = [
            HwCaps::ROUND_BUFFERSIZE,
            HwCaps::ALLOCM,
            HwCaps::UNDERRUN,
            HwCaps::TRIGGER_OUTPUT,
            HwCaps::TRIGGER_INPUT,
            HwCaps::START_OUTPUT,
            HwCaps::START_INPUT,
            HwCaps::SET_BLKSZ,
            HwCaps::ROUND_BLOCKSIZE,
            HwCaps::SET_NBLKS,
            HwCaps::COMMIT_SETTINGS,
            HwCaps::INIT_OUTPUT,
            HwCaps::INIT_INPUT,
            HwCaps::COPY_OUTPUT,
            HwCaps::DISPLAY_NAME,
        ];
        let mut acc = HwCaps::NONE;
        for m in all {
            assert_eq!(m.bits().count_ones(), 1);
            assert!(!acc.intersects(m));
            acc = acc | m;
        }
        assert_eq!(acc.bits().count_ones(), 15);
    }

    #[test]
    fn silence_fills_whole_samples_only() {
        let mut b = [0xaau8; 7];
        fill_sil(&mut b, &[0x80, 0x00]);
        assert_eq!(b, [0x80, 0, 0x80, 0, 0x80, 0, 0xaa]);
        let mut b = [1u8; 4];
        fill_sil(&mut b, &[]);
        assert_eq!(b, [1; 4]);
    }

    #[test]
    fn own_ring_copies_by_offset() {
        crate::testutil::install();
        let mut r = OwnRing::new(16).expect("ring");
        assert_eq!(r.len(), 16);
        assert!(!r.is_empty());
        r.copy_in(14, &[1, 2]);
        r.fill(0, 8, &[0x7f]);
        let mut out = [9u8; 4];
        r.copy_out(12, &mut out);
        assert_eq!(out, [0, 0, 1, 2]);
        r.copy_out(6, &mut out);
        assert_eq!(out, [0x7f, 0x7f, 0, 0]);
    }

    #[test]
    #[should_panic(expected = "out of range")]
    fn own_ring_refuses_a_copy_past_its_end() {
        crate::testutil::install();
        let mut r = OwnRing::new(8).expect("ring");
        r.copy_in(6, &[1, 2, 3]);
    }

    static LOCK: Mutexed<()> = Mutexed::new(IPL_AUDIO, ());

    struct Counter(AtomicUsize);

    fn count(b: &BlockIntr, _lk: &mut AudioGuard<'_>) {
        let c = b.arg().downcast_ref::<Counter>().expect("counter");
        c.0.fetch_add(1, Ordering::Relaxed);
    }

    #[test]
    fn block_handle_calls_its_function_with_its_object() {
        crate::testutil::install();
        let c = MArc::new(M_DEVBUF, M_WAITOK, Counter(AtomicUsize::new(0))).expect("arc");
        let b = BlockIntr::new(count, MArc::erase(c.clone()));
        let b2 = b.clone();
        let mut lk = LOCK.lock();
        b.block(&mut lk);
        b2.block(&mut lk);
        drop(lk);
        assert_eq!(c.0.load(Ordering::Relaxed), 2);
        assert!(MArc::ptr_eq(
            &b.arg().clone().downcast_arc::<Counter>().expect("same"),
            &c
        ));
    }

    struct Bare;

    impl AudioHw for Bare {
        fn caps(&self) -> HwCaps {
            HwCaps::NONE
        }
        fn open(&self, _flags: i32) -> Result<(), Errno> {
            Ok(())
        }
        fn close(&self) {}
        fn set_params(
            &self,
            _s: i32,
            _u: i32,
            _p: &mut AudioParams,
            _r: &mut AudioParams,
        ) -> Result<(), Errno> {
            Ok(())
        }
        fn halt_output(&self) -> Result<(), Errno> {
            Ok(())
        }
        fn halt_input(&self) -> Result<(), Errno> {
            Ok(())
        }
        fn set_port(&self, _c: &mut MixerCtrl) -> Result<(), Errno> {
            Err(Errno::ENXIO)
        }
        fn get_port(&self, _c: &mut MixerCtrl) -> Result<(), Errno> {
            Err(Errno::ENXIO)
        }
        fn query_devinfo(&self, _i: &mut MixerDevinfo) -> Result<(), Errno> {
            Err(Errno::ENXIO)
        }
    }

    #[test]
    fn defaults_are_what_the_null_members_mean() {
        let h = Bare;
        let mut p = AudioParams::default();
        let mut r = AudioParams::default();
        assert_eq!(h.round_blocksize(480), 480);
        assert_eq!(h.commit_settings(), Ok(()));
        assert_eq!(h.init_output(4096), Ok(()));
        assert_eq!(h.init_input(4096), Ok(()));
        assert!(h.allocm(0, 4096).is_none());
        assert_eq!(h.round_buffersize(0, 65536), 65536);
        assert_eq!(h.set_blksz(3, &mut p, &mut r, 960), 960);
        assert_eq!(h.set_nblks(1, &mut p, 960, 2), 2);
        let mut name = [0u8; 16];
        assert_eq!(h.display_name(&mut name), 0);
        h.copy_output(10);
    }

    #[test]
    #[ignore = "needs OPENBSD_SRC (just test-ref)"]
    fn values_match_the_c_header() {
        let defs = crate::reftest::defines("sys/dev/audio_if.h");
        let ours = crate::reftest::assert_defines!(defs;
            AUDIO_ENCODING_NONE, AUDIO_ENCODING_ULAW, AUDIO_ENCODING_ALAW,
            AUDIO_ENCODING_SLINEAR_LE, AUDIO_ENCODING_SLINEAR_BE, AUDIO_ENCODING_ULINEAR_LE,
            AUDIO_ENCODING_ULINEAR_BE, SPKR_ON, SPKR_OFF, AUDIODEV_TYPE_AUDIO,
            AUDIODEV_TYPE_MIDI, AUDIODEV_TYPE_OPL, AUDIODEV_TYPE_MPU, AUDIODEV_TYPE_RADIO);
        crate::reftest::assert_complete(&defs, "AUDIO", &ours);
    }
}
/* </TESTS> */
