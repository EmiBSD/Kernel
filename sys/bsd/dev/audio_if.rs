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
//! `<dev/audio_if.h>`: the interface between audio(4) and the hardware drivers, and the
//! legacy edge that puts `bsd`'s drivers under the kernel's audio(4).
//!
//! Upstream: sys/dev/audio_if.h @ 3ce1f3f79392
//! LZ: sys/dev/audio_if.rs@e8249449d905
//!
//! A hardware driver still in `bsd` (azalia(4), uaudio(4); auich(4) and eap(4) with amd64)
//! fills a `static` [`AudioHwIf`] and hands it, with its own softc as the opaque handle, to
//! [`audio_attach_mi`]. The kernel's audio(4) (`kernel::dev::audio`) then reaches the driver
//! through [`LegacyHw`], the kernel's `AudioHw` over that table, and the driver's DMA runs
//! over a [`LegacyRing`]. The driver's interrupt takes `kernel::dev::audio::AUDIO_LOCK` and
//! calls back the [`AudioIntr`] it was handed with the lock's guard.
//!
//! ## Deviations
//! - The operations are `unsafe fn`s over the `void *` handle (`docs/C_TO_RUST.md`, a
//!   table of function pointers over an opaque `void *`): only the driver knows the type
//!   behind it, and the caller vouches that it is the handle the driver attached with this
//!   table. Every member is an `Option` because the C allows NULL for each (audio(4) checks
//!   the mandatory ones under `DIAGNOSTIC`). A required member the table lacks panics with
//!   its name when called (the C calls through NULL).
//! - The `int` returns that are an errno are `Result<(), Errno>`; `allocm` returns
//!   `Option<NonNull<u8>>` (NULL is `None`); `display_name` takes the name buffer as a
//!   slice instead of a pointer and a size.
//! - The interrupt call-back `void (*)(void *)` is [`AudioIntr`], an `unsafe fn` that also
//!   takes the guard of `AUDIO_LOCK` the driver holds: the driver must call it with the
//!   argument audio(4) passed with it.
//! - The DMA buffer pointers (`void *start`, `void *end`, `void *block`) stay raw
//!   `*mut u8`: they are hardware addresses' kernel mappings shared with the device.
//! - `struct audio_attach_args`' `hwif` is `*const c_void` as in C (an `audio_hw_if` or a
//!   `midi_hw_if`, told apart by `type`); midi(4) attaches with it, audio(4) with the
//!   kernel's typed arguments.
//!
//! ## Redesign
//! - N7.12a (the flip): audio(4) is the kernel's; this file is its legacy edge, gone with
//!   the last legacy audio driver (azalia at N7.12c, uaudio at N7.10d; auich and eap at
//!   N10), `docs/SCAFFOLDING.md`. `struct audio_params`, the encodings, `SPKR_*`,
//!   `AUDIODEV_TYPE_*` and `AUDIO_BPS` are the kernel's (`kernel::dev::audio_if`), named
//!   here again so the drivers' paths stay.
//! - [`audio_attach_mi`] files the table and the handle under the parent's node (the
//!   offers, as wscons's `legacy.rs`: the kernel's constructor `fn(&DevRef) -> Box<dyn
//!   AudioHw>` cannot capture them) and calls the kernel's `audio_attach_mi`; the kernel's
//!   attach takes the offer back by its parent ([`LegacyHw`]).
//! - [`LegacyHw`] calls each member through one macro (`legacy!`), whose `SAFETY` is the
//!   table's contract. Its [`HwCaps`] are the table's non-NULL members, always with
//!   `ALLOCM`: a legacy `trigger_*` takes the ring's addresses, so the ring is always the
//!   edge's [`LegacyRing`] (the table's `allocm`, else `malloc(M_DEVBUF)`, as the C's
//!   `audio_buf_init`), freed by `freem`, else `free`, as `audio_buf_done`. Under
//!   `DIAGNOSTIC` a table that misses one of the C's required members reports no start or
//!   trigger member, so the kernel's attach prints the C's "missing method" line.
//! - The block call-back: the kernel's `BlockIntr` is kept in the edge's slot of its
//!   direction, under `AUDIO_LOCK`; the driver gets [`legacy_intr`] with the slot's
//!   address, which takes the handle out, runs it with the guard and puts it back (unless
//!   a `start_*` of the call-back stored a new one). `halt_*` empties the slot, so no
//!   call-back runs after it returns.
//! - `MixerCtrl` and `MixerDevinfo` cross between the kernel's (`sysdefs`) and `bsd`'s
//!   layouts (byte-identical, `<sys/audioio.h>`) in place: the kernel's value seen as
//!   `bsd`'s (`cross`, one `unsafe`), never copied to the stack.

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::ffi::c_void;
use core::mem::{align_of, size_of};
use core::ptr::{self, NonNull};
use core::sync::atomic::{AtomicUsize, Ordering};

use hal::cpu::intr::IPL_NONE;
use hal::sync::mutex::Mutexed;
use hal::sync::rwlock::Guarded;
use kernel::dev::audio::AUDIO_LOCK;
pub use kernel::dev::audio_if::{
    AUDIO_ENCODING_ALAW, AUDIO_ENCODING_NONE, AUDIO_ENCODING_SLINEAR_BE, AUDIO_ENCODING_SLINEAR_LE,
    AUDIO_ENCODING_ULAW, AUDIO_ENCODING_ULINEAR_BE, AUDIO_ENCODING_ULINEAR_LE, AUDIODEV_TYPE_AUDIO,
    AUDIODEV_TYPE_MIDI, AUDIODEV_TYPE_MPU, AUDIODEV_TYPE_OPL, AUDIODEV_TYPE_RADIO, AudioGuard,
    AudioParams, SPKR_OFF, SPKR_ON, audio_bps,
};
use kernel::dev::audio_if::{AudioHw, BlockIntr, HwCaps, RingMem};
use kernel::dev::device::DevRef;
use sysdefs::dev::audioio::{AUMODE_PLAY, MixerCtrl as KMixerCtrl, MixerDevinfo as KMixerDevinfo};

use crate::kern::kern_malloc::{free, malloc};
use crate::kern::subr_autoconf::{legacy_device, node_of};
use crate::kern::subr_prf::panic;
use crate::machine::copy::AbiPod;
use crate::sys::audioio::{MixerCtrl, MixerDevinfo};
use crate::sys::device::Device;
use crate::sys::errno::Errno;
use crate::sys::malloc::{M_DEVBUF, M_WAITOK};

/// `void (*intr)(void *)`: the block call-back audio(4) hands to `start_output`,
/// `start_input`, `trigger_output` and `trigger_input` ([`legacy_intr`]).
///
/// # Safety
///
/// The argument is the `void *` audio(4) passed together with the function, and the guard
/// is the caller's of `AUDIO_LOCK` (`audio_lock`).
pub type AudioIntr = unsafe fn(*mut c_void, &mut AudioGuard<'_>);

/// `int (*open)(void *, int)`.
pub type AudioOpenFn = unsafe fn(*mut c_void, i32) -> Result<(), Errno>;
/// `void (*close)(void *)`, and the other methods with only the handle and no result
/// (`underrun`).
pub type AudioVoidFn = unsafe fn(*mut c_void);
/// `int (*set_params)(void *, int, int, struct audio_params *, struct audio_params *)`.
pub type AudioSetParamsFn =
    unsafe fn(*mut c_void, i32, i32, &mut AudioParams, &mut AudioParams) -> Result<(), Errno>;
/// `int (*round_blocksize)(void *, int)`.
pub type AudioRoundBlocksizeFn = unsafe fn(*mut c_void, i32) -> i32;
/// `int (*f)(void *)`: `commit_settings`, `halt_output`, `halt_input`.
pub type AudioHandleFn = unsafe fn(*mut c_void) -> Result<(), Errno>;
/// `int (*init_output)(void *, void *, int)`, and `init_input`.
pub type AudioInitFn = unsafe fn(*mut c_void, *mut u8, i32) -> Result<(), Errno>;
/// `int (*start_output)(void *, void *, int, void (*)(void *), void *)`, and `start_input`.
pub type AudioStartFn =
    unsafe fn(*mut c_void, *mut u8, i32, AudioIntr, *mut c_void) -> Result<(), Errno>;
/// `int (*set_port)(void *, struct mixer_ctrl *)`, and `get_port`.
pub type AudioPortFn = unsafe fn(*mut c_void, &mut MixerCtrl) -> Result<(), Errno>;
/// `int (*query_devinfo)(void *, struct mixer_devinfo *)`.
pub type AudioQueryDevinfoFn = unsafe fn(*mut c_void, &mut MixerDevinfo) -> Result<(), Errno>;
/// `void *(*allocm)(void *, int, size_t, int, int)`.
pub type AudioAllocmFn = unsafe fn(*mut c_void, i32, usize, i32, i32) -> Option<NonNull<u8>>;
/// `void (*freem)(void *, void *, int)`.
pub type AudioFreemFn = unsafe fn(*mut c_void, NonNull<u8>, i32);
/// `size_t (*round_buffersize)(void *, int, size_t)`.
pub type AudioRoundBuffersizeFn = unsafe fn(*mut c_void, i32, usize) -> usize;
/// `int (*trigger_output)(void *, void *, void *, int, void (*)(void *), void *, struct
/// audio_params *)`, and `trigger_input`.
pub type AudioTriggerFn = unsafe fn(
    *mut c_void,
    *mut u8,
    *mut u8,
    i32,
    AudioIntr,
    *mut c_void,
    &AudioParams,
) -> Result<(), Errno>;
/// `void (*copy_output)(void *, size_t)`.
pub type AudioCopyOutputFn = unsafe fn(*mut c_void, usize);
/// `unsigned int (*set_blksz)(void *, int, struct audio_params *, struct audio_params *,
/// unsigned int)`.
pub type AudioSetBlkszFn =
    unsafe fn(*mut c_void, i32, &mut AudioParams, &mut AudioParams, u32) -> u32;
/// `unsigned int (*set_nblks)(void *, int, struct audio_params *, unsigned int, unsigned
/// int)`.
pub type AudioSetNblksFn = unsafe fn(*mut c_void, i32, &mut AudioParams, u32, u32) -> u32;
/// `size_t (*display_name)(void *, char *, size_t)`.
pub type AudioDisplayNameFn = unsafe fn(*mut c_void, &mut [u8]) -> usize;

/// `struct audio_hw_if`: the generic interface to a hardware driver.
///
/// Every operation takes the driver's opaque handle first. They are `unsafe fn`s whose
/// contract is that this handle is the `hdl` the driver gave to `audio_attach_mi` together
/// with this table.
///
/// Driver methods may sleep (e.g. in `malloc`); audio(4) calls them with `AUDIO_LOCK`
/// unlocked, and they lock it themselves when they touch data their interrupt handler
/// uses.
#[derive(Clone, Copy)]
pub struct AudioHwIf {
    /// `open(hdl, flags)`: open hardware.
    pub open: Option<AudioOpenFn>,
    /// `close(hdl)`: close hardware.
    pub close: Option<AudioVoidFn>,
    /// `set_params(hdl, setmode, usemode, play, rec)`: set the audio encoding parameters
    /// (record and play). An error if the requested parameters are impossible. The values
    /// in the params may be changed (e.g. rounding to the nearest sample rate).
    pub set_params: Option<AudioSetParamsFn>,
    /// `round_blocksize(hdl, blksz)`: hardware may have some say in the blocksize to
    /// choose.
    pub round_blocksize: Option<AudioRoundBlocksizeFn>,
    /// `commit_settings(hdl)`: changing settings may require taking device out of "data
    /// mode", which can be quite expensive. Also, `audiosetinfo()` may change several
    /// settings in quick succession. To avoid having to take the device in/out of "data
    /// mode", this indicates completion of settings adjustment.
    pub commit_settings: Option<AudioHandleFn>,
    /// `init_output(hdl, buffer, size)`.
    pub init_output: Option<AudioInitFn>,
    /// `init_input(hdl, buffer, size)`.
    pub init_input: Option<AudioInitFn>,
    /// `start_output(hdl, block, blksize, intr, intrarg)`: start one output block (these
    /// usually control DMA).
    pub start_output: Option<AudioStartFn>,
    /// `start_input(hdl, block, blksize, intr, intrarg)`: start one input block.
    pub start_input: Option<AudioStartFn>,
    /// `halt_output(hdl)`.
    pub halt_output: Option<AudioHandleFn>,
    /// `halt_input(hdl)`.
    pub halt_input: Option<AudioHandleFn>,
    /// `set_port(hdl, ctrl)`: mixer (in/out ports).
    pub set_port: Option<AudioPortFn>,
    /// `get_port(hdl, ctrl)`.
    pub get_port: Option<AudioPortFn>,
    /// `query_devinfo(hdl, devinfo)`: describe mixer control `devinfo.index`; an error
    /// past the last one.
    pub query_devinfo: Option<AudioQueryDevinfoFn>,
    /// `allocm(hdl, direction, size, type, flags)`: allocate memory for the ring buffer.
    /// Usually `malloc`.
    pub allocm: Option<AudioAllocmFn>,
    /// `freem(hdl, addr, type)`: free what `allocm` gave. Usually `free`.
    pub freem: Option<AudioFreemFn>,
    /// `round_buffersize(hdl, direction, size)`.
    pub round_buffersize: Option<AudioRoundBuffersizeFn>,
    /// `trigger_output(hdl, start, end, blksize, intr, intrarg, params)`: run the ring
    /// `[start, end)` and call `intr(intrarg)` after each block.
    pub trigger_output: Option<AudioTriggerFn>,
    /// `trigger_input(hdl, start, end, blksize, intr, intrarg, params)`.
    pub trigger_input: Option<AudioTriggerFn>,
    /// `copy_output(hdl, count)`: `count` new bytes were written to the play ring.
    pub copy_output: Option<AudioCopyOutputFn>,
    /// `underrun(hdl)`: the play ring ran empty; the driver inserts silence itself.
    pub underrun: Option<AudioVoidFn>,
    /// `set_blksz(hdl, mode, play, rec, blksz)`: the block size (frames) the hardware
    /// takes, close to `blksz`.
    pub set_blksz: Option<AudioSetBlkszFn>,
    /// `set_nblks(hdl, mode, params, blksz, nblks)`: the number of blocks the hardware
    /// takes, close to `nblks`.
    pub set_nblks: Option<AudioSetNblksFn>,
    /// `display_name(hdl, buf)`: the device's name into `buf`, NUL-terminated; its length,
    /// 0 for none.
    pub display_name: Option<AudioDisplayNameFn>,
}

impl AudioHwIf {
    /// A table with every member NULL, which a driver's `static` completes with struct
    /// update syntax (`..AudioHwIf::new()`), as C's designated initialisers leave the
    /// unnamed members zero.
    pub const fn new() -> Self {
        Self {
            open: None,
            close: None,
            set_params: None,
            round_blocksize: None,
            commit_settings: None,
            init_output: None,
            init_input: None,
            start_output: None,
            start_input: None,
            halt_output: None,
            halt_input: None,
            set_port: None,
            get_port: None,
            query_devinfo: None,
            allocm: None,
            freem: None,
            round_buffersize: None,
            trigger_output: None,
            trigger_input: None,
            copy_output: None,
            underrun: None,
            set_blksz: None,
            set_nblks: None,
            display_name: None,
        }
    }
}

impl Default for AudioHwIf {
    fn default() -> Self {
        Self::new()
    }
}

/// `struct audio_attach_args`: what a hardware driver hands to midi(4) through
/// `config_found` (audio(4) takes the kernel's `AudioArgs`, [`audio_attach_mi`]).
#[derive(Clone, Copy, Debug)]
pub struct AudioAttachArgs {
    /// `type`: `AUDIODEV_TYPE_*`.
    pub type_: i32,
    /// `hwif`: either an `audio_hw_if *` or a `midi_hw_if *`.
    pub hwif: *const c_void,
    /// `hdl`: the driver's handle, first argument of every `hwif` operation.
    pub hdl: *mut c_void,
    /// `cookie`: the wskbd(4) cookie that names this device for the volume keys.
    pub cookie: *mut c_void,
}

/// The member `f` of a table, or `panic(9)` with its name: a required member the driver
/// left NULL (the C calls through it).
fn required<F: Copy>(f: Option<F>, name: &str) -> F {
    match f {
        Some(f) => f,
        None => panic(format_args!("audio: driver has no {name} method")),
    }
}

/// Calls the table function `$f` of the [`LegacyHw`] `$hw` with the driver's handle first
/// and the arguments `$a`.
macro_rules! legacy {
    ($hw:expr, $f:expr $(, $a:expr)* $(,)?) => {
        // SAFETY: `$f` is a member of `$hw.ops`, the table the driver handed to
        // `audio_attach_mi` together with the handle `$hw.hdl()`, and `LegacyHw::new` is
        // only reached through that offer (`legacy_hw`), so the pair is the driver's own,
        // and the table's contract (`AudioHwIf`) is that its functions take that handle.
        // The handle names the parent driver's softc, which `bsd`'s autoconf frees once the
        // parent's detach (and so its audio(4) child's) has returned. This `LegacyHw` does
        // NOT die with it: the kernel's softc owns it, and that softc outlives the detach
        // through the counted handles its knotes and its `BlockIntr`s hold. What keeps a
        // call from reaching a freed handle is who calls, and when: (a) audio(4)'s device
        // switch entries are not MPSAFE, so they run under the kernel lock, which
        // `config_detach` also holds: the parent cannot detach while such an entry runs
        // without sleeping. A new entry finds the unit gone from the device lookup
        // (`ENXIO`); one that slept on the ring (`read`, `write`, `audio_drain`, the mixer's
        // read) or in `uiomove` tests `DVF_ACTIVE` (cleared by `config_deactivate`
        // before the detach) or `dying` (set first by `audio_detach`) under the lock before
        // its next table call. (b) `audio_detach` itself runs before its parent's softc is
        // freed. (c) The block call-backs run from the driver's own interrupt, which its
        // halt stops. (d) The volume keys' task is cancelled and waited for by
        // `audio_detach` (`taskq_del_barrier`). The window left is the C's own and stays
        // open, as there: when a table function itself sleeps, or an entry sleeps while
        // quiesced, the kernel lock is given up, and the next table call of the same entry
        // (`audio_start_do`'s record start after its play start, `audio_stop_do`'s second
        // halt, `audio_close` after `audio_drain`, `audio_mixer_set`'s `commit_settings`,
        // an ioctl after the quiesce sleep) is made with no new test. Such a call is sound
        // only while the parent does not free the handle under a thread inside one of
        // those entries, which neither the C nor `bsd`'s autoconf enforces (a hot unplug of
        // uaudio(4) during a sleeping table call; latent on arm64's QEMU machines, where
        // nothing detaches). The pointer arguments some members take are the edge's ring
        // (`LegacyRing`, alive while the kernel's softc holds it, which is past every halt)
        // and the slot of `legacy_intr`, inside `$hw` itself.
        unsafe { ($f)($hw.hdl() $(, $a)*) }
    };
}

/// A ring of the edge: the table's `allocm` memory, or `malloc(M_DEVBUF)`'s, the driver's
/// DMA running over it from the address `trigger_*` hands it. Its `Drop` is the C's
/// `audio_buf_done`: the table's `freem`, else `free`.
pub struct LegacyRing {
    /// The memory's address (exposed: a pointer again only for the copies and the free).
    addr: usize,
    /// Its size in bytes.
    len: usize,
    /// The table's `freem`.
    freem: Option<AudioFreemFn>,
    /// The driver's handle for `freem`.
    hdl: usize,
}

impl LegacyRing {
    /// The address of the `n` bytes at `off`; `panic(9)` past the ring (a broken caller,
    /// `RingMem`'s contract).
    fn span(&self, off: usize, n: usize) -> *mut u8 {
        if off.checked_add(n).is_none_or(|end| end > self.len) {
            panic(format_args!(
                "audio: ring access {off}+{n} past {}",
                self.len
            ));
        }
        ptr::with_exposed_provenance_mut::<u8>(self.addr).wrapping_add(off)
    }
}

impl RingMem for LegacyRing {
    fn len(&self) -> usize {
        self.len
    }

    fn copy_in(&mut self, off: usize, src: &[u8]) {
        let dst = self.span(off, src.len());
        // SAFETY: `dst` starts `src.len()` bytes that lie inside the ring (`span` checked
        // `off + len <= self.len`), memory the allocator gave this ring and that stays
        // allocated until its `Drop`; `src` is a borrowed slice, not the ring, so the two do
        // not overlap. The device may read those bytes concurrently, as in the C: they are
        // plain bytes, never a Rust reference.
        unsafe { ptr::copy_nonoverlapping(src.as_ptr(), dst, src.len()) };
    }

    fn copy_out(&self, off: usize, dst: &mut [u8]) {
        let src = self.span(off, dst.len());
        // SAFETY: as for `copy_in`, the other way: `dst.len()` bytes of the ring, read into a
        // borrowed slice outside it.
        unsafe { ptr::copy_nonoverlapping(src, dst.as_mut_ptr(), dst.len()) };
    }

    fn fill(&mut self, off: usize, len: usize, pat: &[u8]) {
        let n = pat.len();
        if n == 0 {
            return;
        }
        let dst = self.span(off, len);
        for k in 0..len / n {
            // SAFETY: the sample `k` of the `len` bytes `span` checked inside the ring
            // (`k * n + n <= len`); `pat` is a borrowed slice outside it.
            unsafe { ptr::copy_nonoverlapping(pat.as_ptr(), dst.add(k * n), n) };
        }
    }
}

impl Drop for LegacyRing {
    fn drop(&mut self) {
        let Some(p) = NonNull::new(ptr::with_exposed_provenance_mut::<u8>(self.addr)) else {
            return;
        };
        match self.freem {
            // SAFETY: `freem` is the table's, called with the handle the driver attached it
            // with (as `legacy!`) and the memory its `allocm` (or `malloc`, the C's mix)
            // returned for this ring, which nothing uses any more: the kernel's softc drops
            // its rings after the halt.
            Some(f) => unsafe { f(ptr::with_exposed_provenance_mut(self.hdl), p, M_DEVBUF) },
            None => free(p, M_DEVBUF, self.len),
        }
    }
}

/// The kernel's block call-back of one direction, under `AUDIO_LOCK`: what the driver calls
/// through [`legacy_intr`] with this slot's address.
type IntrSlot = Guarded<Option<BlockIntr>>;

/// The kernel's `AudioHw` over a legacy driver's table and handle.
pub struct LegacyHw {
    /// The driver's table.
    ops: &'static AudioHwIf,
    /// The driver's handle (an exposed address: a pointer again only for the call).
    hdl: usize,
    /// The play ring's address, from `allocm`.
    play_ring: AtomicUsize,
    /// The record ring's address, from `allocm`.
    rec_ring: AtomicUsize,
    /// The play call-back.
    play_intr: IntrSlot,
    /// The record call-back.
    rec_intr: IntrSlot,
}

impl LegacyHw {
    /// The adapter of the driver's table `ops` and handle `hdl`.
    fn new(ops: &'static AudioHwIf, hdl: usize) -> Self {
        Self {
            ops,
            hdl,
            play_ring: AtomicUsize::new(0),
            rec_ring: AtomicUsize::new(0),
            play_intr: Guarded::new_mutexed(&AUDIO_LOCK, None),
            rec_intr: Guarded::new_mutexed(&AUDIO_LOCK, None),
        }
    }

    /// The driver's handle.
    fn hdl(&self) -> *mut c_void {
        ptr::with_exposed_provenance_mut(self.hdl)
    }

    /// The ring of direction `play` and the call-back slot.
    fn dir(&self, play: bool) -> (*mut u8, &IntrSlot) {
        let (ring, slot) = if play {
            (&self.play_ring, &self.play_intr)
        } else {
            (&self.rec_ring, &self.rec_intr)
        };
        (
            ptr::with_exposed_provenance_mut(ring.load(Ordering::Relaxed)),
            slot,
        )
    }

    /// The slot's address, the argument [`legacy_intr`] gets.
    fn slot_arg(slot: &IntrSlot) -> *mut c_void {
        ptr::from_ref(slot).cast_mut().cast()
    }

    /// `start_output`/`start_input`: the block at `off` of the ring, its call-back stored.
    fn start(
        &self,
        play: bool,
        off: usize,
        blksz: usize,
        intr: &BlockIntr,
        lk: &mut AudioGuard<'_>,
    ) -> Result<(), Errno> {
        let (ring, slot) = self.dir(play);
        *slot.get_mut(lk) = Some(intr.clone());
        let f = if play {
            required(self.ops.start_output, "start_output")
        } else {
            required(self.ops.start_input, "start_input")
        };
        legacy!(
            self,
            f,
            ring.wrapping_add(off),
            blksz as i32,
            legacy_intr as AudioIntr,
            Self::slot_arg(slot)
        )
    }

    /// `trigger_output`/`trigger_input`: the whole ring, its call-back stored first.
    fn trigger(
        &self,
        play: bool,
        len: usize,
        blksz: usize,
        intr: BlockIntr,
        par: &AudioParams,
    ) -> Result<(), Errno> {
        let (ring, slot) = self.dir(play);
        let old = slot.get_mut(&mut AUDIO_LOCK.lock()).replace(intr);
        drop(old);
        let f = if play {
            required(self.ops.trigger_output, "trigger_output")
        } else {
            required(self.ops.trigger_input, "trigger_input")
        };
        legacy!(
            self,
            f,
            ring,
            ring.wrapping_add(len),
            blksz as i32,
            legacy_intr as AudioIntr,
            Self::slot_arg(slot),
            par
        )
    }

    /// `halt_output`/`halt_input`, then the call-back dropped (the trait's contract).
    fn halt(&self, play: bool) -> Result<(), Errno> {
        let f = if play {
            required(self.ops.halt_output, "halt_output")
        } else {
            required(self.ops.halt_input, "halt_input")
        };
        let r = legacy!(self, f);
        let (_, slot) = self.dir(play);
        let old = slot.get_mut(&mut AUDIO_LOCK.lock()).take();
        // The kernel's handle dropped with the lock released.
        drop(old);
        r
    }
}

impl AudioHw for LegacyHw {
    fn caps(&self) -> HwCaps {
        let o = self.ops;
        let mut c = HwCaps::ALLOCM;
        let complete = o.open.is_some()
            && o.close.is_some()
            && o.set_params.is_some()
            && o.halt_output.is_some()
            && o.halt_input.is_some()
            && o.set_port.is_some()
            && o.get_port.is_some()
            && o.query_devinfo.is_some();
        if complete || !cfg!(feature = "diagnostic") {
            for (has, cap) in [
                (o.start_output.is_some(), HwCaps::START_OUTPUT),
                (o.start_input.is_some(), HwCaps::START_INPUT),
                (o.trigger_output.is_some(), HwCaps::TRIGGER_OUTPUT),
                (o.trigger_input.is_some(), HwCaps::TRIGGER_INPUT),
            ] {
                if has {
                    c = c | cap;
                }
            }
        }
        for (has, cap) in [
            (o.round_buffersize.is_some(), HwCaps::ROUND_BUFFERSIZE),
            (o.underrun.is_some(), HwCaps::UNDERRUN),
            (o.set_blksz.is_some(), HwCaps::SET_BLKSZ),
            (o.round_blocksize.is_some(), HwCaps::ROUND_BLOCKSIZE),
            (o.set_nblks.is_some(), HwCaps::SET_NBLKS),
            (o.commit_settings.is_some(), HwCaps::COMMIT_SETTINGS),
            (o.init_output.is_some(), HwCaps::INIT_OUTPUT),
            (o.init_input.is_some(), HwCaps::INIT_INPUT),
            (o.copy_output.is_some(), HwCaps::COPY_OUTPUT),
            (o.display_name.is_some(), HwCaps::DISPLAY_NAME),
        ] {
            if has {
                c = c | cap;
            }
        }
        c
    }

    fn open(&self, flags: i32) -> Result<(), Errno> {
        legacy!(self, required(self.ops.open, "open"), flags)
    }

    fn close(&self) {
        legacy!(self, required(self.ops.close, "close"));
    }

    fn set_params(
        &self,
        setmode: i32,
        usemode: i32,
        play: &mut AudioParams,
        rec: &mut AudioParams,
    ) -> Result<(), Errno> {
        let f = required(self.ops.set_params, "set_params");
        legacy!(self, f, setmode, usemode, play, rec)
    }

    fn round_blocksize(&self, blk: i32) -> i32 {
        match self.ops.round_blocksize {
            Some(f) => legacy!(self, f, blk),
            None => blk,
        }
    }

    fn commit_settings(&self) -> Result<(), Errno> {
        match self.ops.commit_settings {
            Some(f) => legacy!(self, f),
            None => Ok(()),
        }
    }

    fn init_output(&self, len: usize) -> Result<(), Errno> {
        match self.ops.init_output {
            Some(f) => legacy!(self, f, self.dir(true).0, len as i32),
            None => Ok(()),
        }
    }

    fn init_input(&self, len: usize) -> Result<(), Errno> {
        match self.ops.init_input {
            Some(f) => legacy!(self, f, self.dir(false).0, len as i32),
            None => Ok(()),
        }
    }

    fn start_output(
        &self,
        off: usize,
        blksz: usize,
        intr: &BlockIntr,
        lk: &mut AudioGuard<'_>,
    ) -> Result<(), Errno> {
        self.start(true, off, blksz, intr, lk)
    }

    fn start_input(
        &self,
        off: usize,
        blksz: usize,
        intr: &BlockIntr,
        lk: &mut AudioGuard<'_>,
    ) -> Result<(), Errno> {
        self.start(false, off, blksz, intr, lk)
    }

    fn halt_output(&self) -> Result<(), Errno> {
        self.halt(true)
    }

    fn halt_input(&self) -> Result<(), Errno> {
        self.halt(false)
    }

    fn set_port(&self, ctrl: &mut KMixerCtrl) -> Result<(), Errno> {
        let f = required(self.ops.set_port, "set_port");
        cross::<KMixerCtrl, MixerCtrl, _>(ctrl, |c| legacy!(self, f, c))
    }

    fn get_port(&self, ctrl: &mut KMixerCtrl) -> Result<(), Errno> {
        let f = required(self.ops.get_port, "get_port");
        cross::<KMixerCtrl, MixerCtrl, _>(ctrl, |c| legacy!(self, f, c))
    }

    fn query_devinfo(&self, info: &mut KMixerDevinfo) -> Result<(), Errno> {
        let f = required(self.ops.query_devinfo, "query_devinfo");
        cross::<KMixerDevinfo, MixerDevinfo, _>(info, |i| legacy!(self, f, i))
    }

    fn allocm(&self, dir: i32, size: usize) -> Option<Box<dyn RingMem>> {
        let p = match self.ops.allocm {
            Some(f) => legacy!(self, f, dir, size, M_DEVBUF, M_WAITOK),
            None => malloc(size, M_DEVBUF, M_WAITOK),
        }?;
        let addr = p.as_ptr().expose_provenance();
        let ring = if dir == AUMODE_PLAY {
            &self.play_ring
        } else {
            &self.rec_ring
        };
        ring.store(addr, Ordering::Relaxed);
        Some(Box::new(LegacyRing {
            addr,
            len: size,
            freem: self.ops.freem,
            hdl: self.hdl,
        }))
    }

    fn round_buffersize(&self, dir: i32, size: usize) -> usize {
        match self.ops.round_buffersize {
            Some(f) => legacy!(self, f, dir, size),
            None => size,
        }
    }

    fn trigger_output(
        &self,
        len: usize,
        blksz: usize,
        intr: BlockIntr,
        par: &AudioParams,
    ) -> Result<(), Errno> {
        self.trigger(true, len, blksz, intr, par)
    }

    fn trigger_input(
        &self,
        len: usize,
        blksz: usize,
        intr: BlockIntr,
        par: &AudioParams,
    ) -> Result<(), Errno> {
        self.trigger(false, len, blksz, intr, par)
    }

    fn copy_output(&self, todo: usize) {
        if let Some(f) = self.ops.copy_output {
            legacy!(self, f, todo);
        }
    }

    fn underrun(&self, _lk: &mut AudioGuard<'_>) {
        if let Some(f) = self.ops.underrun {
            legacy!(self, f);
        }
    }

    fn set_blksz(
        &self,
        mode: i32,
        play: &mut AudioParams,
        rec: &mut AudioParams,
        blksz: u32,
    ) -> u32 {
        match self.ops.set_blksz {
            Some(f) => legacy!(self, f, mode, play, rec, blksz),
            None => blksz,
        }
    }

    fn set_nblks(&self, mode: i32, par: &mut AudioParams, blksz: u32, nblks: u32) -> u32 {
        match self.ops.set_nblks {
            Some(f) => legacy!(self, f, mode, par, blksz, nblks),
            None => nblks,
        }
    }

    fn display_name(&self, out: &mut [u8]) -> usize {
        match self.ops.display_name {
            Some(f) => legacy!(self, f, out),
            None => 0,
        }
    }
}

/// `k` seen in place as `bsd`'s layout `B` of the same structure (`<sys/audioio.h>`, byte
/// for byte) and handed to `f`: the mixer's structures between the kernel's `sysdefs` and
/// the drivers' `sys::audioio`, with no copy of either on the stack (`MixerDevinfo` is 812
/// bytes, and amd64's kernel stacks are tight).
fn cross<K: sysdefs::base::pod::AbiPod, B: AbiPod, R>(k: &mut K, f: impl FnOnce(&mut B) -> R) -> R {
    const {
        assert!(size_of::<K>() == size_of::<B>());
        assert!(align_of::<K>() >= align_of::<B>());
    }
    // SAFETY: the invariant is that a `B` may live where `k` lives. `k` is a valid, aligned,
    // exclusive reference to `size_of::<K>()` bytes, all initialised (`sysdefs`'s `AbiPod`:
    // no padding); the `const` block above proves at compile time that a `B` has exactly
    // that size and needs no stricter alignment, and `B: AbiPod` (`bsd`'s contract,
    // `machine::copy`) makes every byte pattern a valid `B`, so the bytes are a valid `B`;
    // and whatever `f` writes through it is a valid `K` again, every pattern being valid for
    // `K` too. The new reference borrows `k` exclusively for `f`'s call alone (it is moved
    // into `f` and `k` is not touched until `f` returns), so no alias of either type exists
    // meanwhile.
    let b = unsafe { &mut *ptr::from_mut(k).cast::<B>() };
    f(b)
}

/// [`AudioIntr`] of the edge: the kernel's call-back in the slot `arg` (a [`LegacyHw`]'s),
/// run with the driver's guard of `AUDIO_LOCK`, then put back unless a new one replaced it
/// meanwhile (a `start_*` from inside the call-back).
///
/// # Safety
///
/// `arg` is the slot address [`LegacyHw`] handed to the driver with this function, and the
/// call is made while that `LegacyHw` lives (between the trigger or start that handed it and
/// the halt after which the driver calls it no more).
unsafe fn legacy_intr(arg: *mut c_void, lk: &mut AudioGuard<'_>) {
    // SAFETY: the contract: `arg` is the address of an `IntrSlot` inside a live `LegacyHw`
    // (`slot_arg`), which is never moved (the kernel's softc owns the box), and the slot is
    // only reached through shared references (its data through `AUDIO_LOCK`'s guard).
    let slot = unsafe { &*arg.cast_const().cast::<IntrSlot>() };
    let Some(b) = slot.get_mut(lk).take() else {
        return;
    };
    b.block(lk);
    let s = slot.get_mut(lk);
    if s.is_none() {
        *s = Some(b);
    }
}

/// What a legacy driver's `audio_attach_mi` offers its child: its table and its handle.
struct Offer {
    /// The table.
    ops: &'static AudioHwIf,
    /// The handle, an exposed address.
    hdl: usize,
}

/// The offers made and not yet taken, each under its parent node's address: filed by
/// [`audio_attach_mi`] and taken by the kernel's attach inside it, in process context.
static OFFERS: Mutexed<Vec<(usize, Offer)>> = Mutexed::new(IPL_NONE, Vec::new());

/// The address of the node `n`, the offers' key.
fn key(n: &DevRef) -> usize {
    ptr::from_ref(&**n).cast::<()>().addr()
}

/// The offer under `parent`, taken.
fn take_offer(parent: &DevRef) -> Option<Offer> {
    let k = key(parent);
    let mut o = OFFERS.lock();
    let i = o.iter().position(|(p, _)| *p == k)?;
    Some(o.swap_remove(i).1)
}

/// `AudioArgs::hw` of a legacy driver: the adapter of the offer its parent filed.
fn legacy_hw(dev: &DevRef) -> Box<dyn AudioHw> {
    match dev.parent().and_then(take_offer) {
        Some(o) => Box::new(LegacyHw::new(o.ops, o.hdl)),
        None => panic(format_args!("audio: no legacy offer for {}", dev.xname())),
    }
}

/// `audio_attach_mi(ops, arg, cookie, dev)`: the kernel's audio(4) attached below the
/// legacy driver `dev`, over its table `ops` and handle `arg`, with the wskbd(4) cookie
/// `cookie`; its legacy header.
pub fn audio_attach_mi(
    ops: &'static AudioHwIf,
    arg: *mut c_void,
    cookie: *mut c_void,
    dev: &Device,
) -> Option<NonNull<Device>> {
    let p = node_of(dev);
    OFFERS.lock().push((
        key(&p),
        Offer {
            ops,
            hdl: arg.expose_provenance(),
        },
    ));
    let d = kernel::dev::audio::audio_attach_mi(&p, legacy_hw, cookie.expose_provenance());
    // Nothing is left when the child took the offer; a table and a handle otherwise.
    let _ = take_offer(&p);
    let d = d?;
    Some(NonNull::from(legacy_device(&d)))
}

const _: () = {
    assert!(size_of::<MixerCtrl>() == size_of::<KMixerCtrl>());
    assert!(size_of::<MixerDevinfo>() == size_of::<KMixerDevinfo>());
};
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use core::sync::atomic::AtomicUsize;
    use std::sync::Mutex;
    use std::vec::Vec;
    use std::{assert, assert_eq, vec};

    use hal::mem::malloc::MArc;
    use sysdefs::dev::audioio::{AUMODE_RECORD, MixerLevel as KMixerLevel};

    use super::*;
    use crate::kern::subr_pool::tests::setup_real_memory;

    /// What the fake driver's table was asked: (member, handle, a number).
    static CALLS: Mutex<Vec<(&'static str, usize, usize)>> = Mutex::new(Vec::new());

    /// The last trigger: the call-back, its argument, the ring's start and end.
    static TRIGGERED: Mutex<Option<(AudioIntr, usize, usize, usize)>> = Mutex::new(None);

    fn record(m: &'static str, h: *mut c_void, n: usize) {
        CALLS.lock().unwrap().push((m, h.addr(), n));
    }

    fn calls(m: &str) -> Vec<(usize, usize)> {
        CALLS
            .lock()
            .unwrap()
            .iter()
            .filter(|c| c.0 == m)
            .map(|c| (c.1, c.2))
            .collect()
    }

    unsafe fn f_open(h: *mut c_void, flags: i32) -> Result<(), Errno> {
        record("open", h, flags as usize);
        Ok(())
    }
    unsafe fn f_void(h: *mut c_void) {
        record("void", h, 0);
    }
    unsafe fn f_set_params(
        _h: *mut c_void,
        _s: i32,
        _u: i32,
        p: &mut AudioParams,
        _r: &mut AudioParams,
    ) -> Result<(), Errno> {
        p.sample_rate = 44_100;
        Ok(())
    }
    unsafe fn f_halt(h: *mut c_void) -> Result<(), Errno> {
        record("halt", h, 0);
        Ok(())
    }
    unsafe fn f_get_port(_h: *mut c_void, mc: &mut MixerCtrl) -> Result<(), Errno> {
        mc.type_ = 3;
        let v = mc.un.value_mut();
        v.num_channels = 2;
        v.level = [200, 100, 0, 0, 0, 0, 0, 0];
        Ok(())
    }
    unsafe fn f_set_port(h: *mut c_void, mc: &mut MixerCtrl) -> Result<(), Errno> {
        let v = mc.un.value();
        record(
            "set_port",
            h,
            usize::from(v.level[0]) << 8 | mc.dev as usize,
        );
        Ok(())
    }
    unsafe fn f_query_devinfo(_h: *mut c_void, di: &mut MixerDevinfo) -> Result<(), Errno> {
        if di.index > 0 {
            return Err(Errno::ENXIO);
        }
        di.label.name[..6].copy_from_slice(b"master");
        Ok(())
    }
    unsafe fn f_trigger(
        h: *mut c_void,
        start: *mut u8,
        end: *mut u8,
        blk: i32,
        intr: AudioIntr,
        arg: *mut c_void,
        p: &AudioParams,
    ) -> Result<(), Errno> {
        record("trigger", h, blk as usize);
        assert_eq!(p.channels, 2);
        *TRIGGERED.lock().unwrap() = Some((intr, arg.addr(), start.addr(), end.addr()));
        Ok(())
    }
    unsafe fn f_allocm(
        h: *mut c_void,
        _dir: i32,
        size: usize,
        _ty: i32,
        _flags: i32,
    ) -> Option<NonNull<u8>> {
        let p = malloc(size, M_DEVBUF, M_WAITOK)?;
        record("allocm", h, p.as_ptr().addr());
        Some(p)
    }
    unsafe fn f_freem(h: *mut c_void, addr: NonNull<u8>, _ty: i32) {
        record("freem", h, addr.as_ptr().addr());
        free(addr, M_DEVBUF, 0);
    }

    /// A trigger driver with no `allocm` (uaudio's shape).
    static PLAIN: AudioHwIf = AudioHwIf {
        open: Some(f_open),
        close: Some(f_void),
        set_params: Some(f_set_params),
        halt_output: Some(f_halt),
        halt_input: Some(f_halt),
        set_port: Some(f_set_port),
        get_port: Some(f_get_port),
        query_devinfo: Some(f_query_devinfo),
        trigger_output: Some(f_trigger),
        trigger_input: Some(f_trigger),
        underrun: Some(f_void),
        ..AudioHwIf::new()
    };

    /// The same with `allocm` and `freem` (azalia's shape).
    static ALLOCM: AudioHwIf = AudioHwIf {
        allocm: Some(f_allocm),
        freem: Some(f_freem),
        underrun: None,
        ..PLAIN
    };

    /// `PLAIN` without `get_port`, one of the C's required members.
    static PARTIAL: AudioHwIf = AudioHwIf {
        get_port: None,
        ..PLAIN
    };

    struct Counter(AtomicUsize);

    fn count(b: &BlockIntr, _lk: &mut AudioGuard<'_>) {
        let c = b.arg().downcast_ref::<Counter>().unwrap();
        c.0.fetch_add(1, Ordering::Relaxed);
    }

    #[test]
    fn the_caps_are_the_table_s_members_and_always_allocm() {
        let c = LegacyHw::new(&PLAIN, 1).caps();
        assert!(c.contains(HwCaps::ALLOCM | HwCaps::UNDERRUN));
        assert!(c.contains(HwCaps::TRIGGER_OUTPUT | HwCaps::TRIGGER_INPUT));
        assert!(!c.intersects(HwCaps::START_OUTPUT | HwCaps::START_INPUT));
        assert!(!c.intersects(HwCaps::SET_BLKSZ | HwCaps::COPY_OUTPUT | HwCaps::DISPLAY_NAME));
        assert!(!LegacyHw::new(&ALLOCM, 1).caps().contains(HwCaps::UNDERRUN));
        // A missing required member hides the transfers under DIAGNOSTIC: the kernel's
        // attach then prints the C's "missing method".
        let p = LegacyHw::new(&PARTIAL, 1).caps();
        assert_eq!(
            p.contains(HwCaps::TRIGGER_OUTPUT),
            !cfg!(feature = "diagnostic")
        );
    }

    #[test]
    fn a_ring_without_allocm_is_malloced_and_runs_the_kernel_s_block_handle() {
        let _g = setup_real_memory();
        let hw = LegacyHw::new(&PLAIN, 0x50);
        assert_eq!(hw.open(3), Ok(()));
        assert_eq!(calls("open").last(), Some(&(0x50, 3)));
        let mut p = AudioParams::default();
        let mut r = AudioParams::default();
        assert_eq!(hw.set_params(1, 1, &mut p, &mut r), Ok(()));
        assert_eq!(p.sample_rate, 44_100);

        let mut ring = hw.allocm(AUMODE_PLAY, 64).unwrap();
        assert_eq!(ring.len(), 64);
        ring.copy_in(60, &[1, 2, 3, 4]);
        ring.fill(0, 8, &[0x80, 0]);
        let mut out = [0u8; 4];
        ring.copy_out(60, &mut out);
        assert_eq!(out, [1, 2, 3, 4]);
        ring.copy_out(0, &mut out);
        assert_eq!(out, [0x80, 0, 0x80, 0]);

        let c = MArc::new(M_DEVBUF, M_WAITOK, Counter(AtomicUsize::new(0))).unwrap();
        let par = AudioParams {
            channels: 2,
            ..AudioParams::default()
        };
        let b = BlockIntr::new(count, MArc::erase(c.clone()));
        assert_eq!(hw.trigger_output(64, 16, b, &par), Ok(()));
        let (intr, arg, start, end) = TRIGGERED.lock().unwrap().take().unwrap();
        assert_eq!(start, hw.play_ring.load(Ordering::Relaxed));
        assert_eq!(end - start, 64);
        let call = |n: usize| {
            for _ in 0..n {
                let mut lk = AUDIO_LOCK.lock();
                // SAFETY: the pair the edge handed to the fake trigger, `hw` alive, the
                // guard of `AUDIO_LOCK` held.
                unsafe { intr(ptr::with_exposed_provenance_mut(arg), &mut lk) };
            }
        };
        call(2);
        assert_eq!(c.0.load(Ordering::Relaxed), 2);
        // After the halt the call-back is gone: a late block changes nothing.
        assert_eq!(hw.halt_output(), Ok(()));
        call(1);
        assert_eq!(c.0.load(Ordering::Relaxed), 2);
        drop(ring);
        assert!(calls("freem").iter().all(|&(h, _)| h != 0x50));
    }

    #[test]
    fn a_ring_from_allocm_goes_back_to_freem() {
        let _g = setup_real_memory();
        let hw = LegacyHw::new(&ALLOCM, 0x60);
        let ring = hw.allocm(AUMODE_RECORD, 32).unwrap();
        let addr = hw.rec_ring.load(Ordering::Relaxed);
        assert!(calls("allocm").contains(&(0x60, addr)));
        assert_eq!(hw.play_ring.load(Ordering::Relaxed), 0);
        drop(ring);
        assert!(calls("freem").contains(&(0x60, addr)));
    }

    #[test]
    fn the_mixer_crosses_by_bytes() {
        let hw = LegacyHw::new(&PLAIN, 0x70);
        let mut kc = KMixerCtrl {
            dev: 4,
            type_: 0,
            un: sysdefs::dev::audioio::MixerCtrlUn::zeroed(),
        };
        assert_eq!(hw.get_port(&mut kc), Ok(()));
        assert_eq!((kc.dev, kc.type_), (4, 3));
        let v = kc.un.value();
        assert_eq!((v.num_channels, v.level[..2].to_vec()), (2, vec![200, 100]));
        kc.un.set_value(&KMixerLevel {
            num_channels: 1,
            level: [9, 0, 0, 0, 0, 0, 0, 0],
        });
        assert_eq!(hw.set_port(&mut kc), Ok(()));
        assert_eq!(calls("set_port").last(), Some(&(0x70, 9 << 8 | 4)));

        let mut di = KMixerDevinfo::zeroed();
        assert_eq!(hw.query_devinfo(&mut di), Ok(()));
        assert_eq!(&di.label.name[..6], b"master");
        di.index = 1;
        assert_eq!(hw.query_devinfo(&mut di), Err(Errno::ENXIO));
    }
}
/* </TESTS> */
