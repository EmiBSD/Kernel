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
 * Copyright (c) 2015 Alexandre Ratchov <alex@caoua.org>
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
//! audio(4): the machine-independent audio layer between the hardware drivers (azalia(4),
//! uaudio(4)) and `/dev/audioN` and `/dev/audioctlN`.
//!
//! Upstream: sys/dev/audio.c @ 3ce1f3f79392
//! LZ: sys/dev/audio.rs@e8249449d905
//!
//! A hardware driver offers an [`AudioHw`] with [`audio_attach_mi`]; `audio* at <driver>?`
//! then attaches an `audio` device whose two rings (`play` and `rec`) the driver runs over.
//! The driver's interrupt handler takes [`AUDIO_LOCK`] and calls the [`BlockIntr`] it was
//! given once per block ([`audio_pintr`], [`audio_rintr`]); those advance the rings, insert
//! silence on underrun, and wake the readers, writers and knotes. `read(2)`/`write(2)` copy
//! between user space and the rings, starting the transfers on their own when the rings are
//! ready, so `/dev/audio0` works from scripts; sndio's `sio_sun` backend drives it with
//! `AUDIO_SETPAR`/`AUDIO_GETPAR`, `AUDIO_START`/`AUDIO_STOP` and `AUDIO_GETPOS`. The minor's
//! high nibble picks `/dev/audioN` (0) or `/dev/audioctlN` (0xc0), the mixer: the
//! `AUDIO_MIXER_*` ioctls, and `read(2)` of the indices of the controls that changed.
//!
//! Locking is the C's: [`AUDIO_LOCK`] (`audio_lock`, `IPL_AUDIO`) protects what both the
//! interrupt handler and the system calls touch; the driver's methods are called with it
//! unlocked (they may sleep), except `start_output`, `start_input` and `underrun`, which
//! the C calls with it held. The device switch entries are not `D_MPSAFE`: the system
//! calls run under the kernel lock, as the C's.
//!
//! ## Deviations
//! - `AUDIO_DEBUG` is not configured: the `DPRINTF`/`DPRINTFN` messages, the debug-only
//!   `panic`s of `audio_buf_rdiscard`/`audio_buf_wcommit` and the encoding check of
//!   `audio_calc_sil` are not carried over.
//! - `#if NWSKBD > 0` (the volume keys and `kern.audio.kbdcontrol`) is compiled, as GENERIC
//!   has wskbd(4) on both archs; the kernel's wskbd(4) calls [`kbdcontrol_enabled`] and
//!   [`wskbd_set_mixervolume_dev`] directly.
//! - `audiokqfilter` on a minor that is neither audio nor audioctl returns `ENXIO`; the C
//!   inserts the knote on an unset klist pointer (`audioopen` refuses such minors first;
//!   LZ's fix kept).
//! - The volume keys of a unit whose attach failed answer `ENODEV` (the C queues a task that
//!   does nothing, `sc->ops` being NULL): wskbd(4) ignores the answer.
//! - `mix_ents` is zeroed: the C leaves the class entries uninitialised and saves and
//!   restores them on suspend anyway; `audio_setpar_blksz`'s `np`/`nr` start at 1 instead of
//!   unset (the C reads them only for the directions `sc->mode` has, never 0 there).
//! - The C's bugs, each a row of docs/OPENBSD_BUGS.md: `audio_start_do` returns the first
//!   error, a failed playback start's, not the record start's that overwrote it (B1, fixed,
//!   the user's decision); `audio_mixer_set` posts the mixer event after a driver's
//!   `commit_settings` succeeds, where the C returned before posting it (B2, fixed, latent: no
//!   driver here has `commit_settings`); `audio_read` converts the bytes on the bounce chunk,
//!   so a fault in `uiomove` no longer leaves the ring converted twice (B3, closed by the
//!   shape); `audio_write` returns the error of a faulting `uiomove` (`EFAULT`), where the C
//!   returned 0 (B4, fixed, the user's decision); the record overrun's accounting is the C's,
//!   a reader's `rdiscard` counting bytes an overrun discarded meanwhile (B5, kept, the
//!   user's decision); `wskbd_mixer_update` touches at most the 8 levels a `mixer_ctrl`
//!   holds (B6, fixed); a frame of zero bytes (a driver's `set_blksz` answering 0, a channel
//!   count of 0) is `EINVAL` from `audio_setpar` instead of a division by zero (B7, fixed);
//!   `audio_detach` revokes the vnodes only when the switch has an audio row (B8, fixed); a
//!   queued volume key's task is cancelled and waited for at detach before the parent goes
//!   (B9, fixed); a thread in `read`/`write` while the device detaches finds `EIO` after its
//!   chunk instead of the freed ring, and so does a mixer reader (B10, closed by the shape);
//!   two threads that read or write one descriptor at once (a forked child's) discard or
//!   commit at most what the ring holds, where the C's `size_t` wraps (B11, fixed);
//!   `audio_event` posts nothing for an index outside the controls, where the C writes
//!   outside `mix_evbuf` (B12, fixed, latent); a driver method that sleeps, or a quiesced
//!   entry's sleep, lets the device detach, and the C's next driver call of the same entry
//!   reached the detached driver: `DVF_ACTIVE` is tested again before it, and the entry
//!   returns `EIO` (`audio_start_do`'s record start, `audio_stop_do`'s record halt, the
//!   rest of `audio_close` after `audio_drain` and the halts, `audio_open` after the
//!   driver's `open`, `audio_mixer_set`'s `commit_settings`; a quiesced sleeper of a
//!   detached device returns `EIO` where the C slept again), while the calls of the
//!   parameters' negotiation (`audio_setpar`), none of which gives the kernel lock up in the
//!   drivers here, run in a row as the C's (B13, fixed). B1 to B12 are rows 183 to 194 of
//!   docs/OPENBSD_BUGS.md, the `audiokqfilter` slip row 195, B13 row 196.
//! - A play underrun with a driver that has `underrun` (uaudio(4)) commits a block of the
//!   encoding's silence: the C skips the fill for such drivers, so uaudio sent the audio of one
//!   ring lap before (row 240, fixed, the user's answer of 2026-12-17).
//!
//! ## Redesign
//! - The softc's mutable words (the rings' counters, the parameters, `mode`, `active`,
//!   `pause`, `quiesce`, the mixer's events and saved state, the volume keys' pending words)
//!   are one `State` inside a `Guarded` keyed to [`AUDIO_LOCK`]: a borrow is one scoped
//!   `get_mut` and ends before a driver call, a `knote_locked`, a `wakeup` or a sleep. The
//!   quiesce flag the C reads unlocked is set under the lock with an atomic mirror the
//!   system calls test first, unlocked as the C, and slept on under the lock (`lk.sleep`, same
//!   channel, message and priority).
//! - The ring is a [`RingMem`] (the driver's `allocm`, or audio(4)'s own [`OwnRing`]) inside
//!   `State`, never lent: user data crosses a bounce chunk of [`AUDIO_CHUNK`] bytes, copied
//!   into or out of the ring under the lock and moved with `uiomove` with the lock dropped
//!   (docs/IDIOMS.md). The C's `audio_buf_*getblk` return offsets.
//! - `audio_pintr`/`audio_rintr` are [`BlockFn`](crate::dev::audio_if::BlockFn)s behind a
//!   [`BlockIntr`] whose object is the softc's counted handle (the C's `void *arg`), called
//!   with the lock's guard.
//! - The `conv_enc`/`conv_dec` pair is an enum, `Conv`, over [`crate::dev::mulaw`].
//! - The pending mixer events are the C's list threaded through `mix_evbuf` by index
//!   (`next: Option<u32>`), pushed and popped at its head.
//! - The knote filters read three mirrors of the C's predicates (`rd_ready`, `wr_ready`,
//!   `mix_ready`), stored under the lock before every `knote_locked` and in `modify` and
//!   `process`, since `f_event` gets no guard to read `State` with.
//! - `audio_cd`/`audio_ca` are [`Audio<G>`], a [`Driver`] on [`AudioBus`]; the units are
//!   [`AUDIO_UNITS`]; the device switch entries are the six `audio*` functions over the
//!   kernel's device lookup. Detach sets `dying`, the kernel's form of the C's
//!   `sc->ops == NULL`, which the C tests but never sets after attach.
//! - The volume keys reach a unit through a table kept under [`AUDIO_LOCK`] (unit -> its
//!   cookie and softc), not `device_lookup`: wskbd(4) calls them from the keyboard's
//!   interrupt, where the device tree's lock (`IPL_NONE`) may not be taken. The task holds
//!   the softc's handle (the C's `device_ref`/`device_unref` pair) until detach.
//! - Lock holds against the C's: `read(2)` and `write(2)` take one hold and one pair per
//!   chunk, `AUDIO_GETPOS` one, a mixer ioctl the C's (none, or `audio_event`'s), as the C.
//!   Above it: the bounce chunk's allocation, one pair once per direction while the device
//!   is open; one more pair per chunk when the driver has `copy_output` (uaudio's: the
//!   ring is written under the lock, `copy_output` called without it), and the paths once per
//!   stream (`open`, `close`, `audio_start`, `audio_stop`, `AUDIO_SETPAR`), whose words the
//!   C reads under the kernel lock and these under [`AUDIO_LOCK`]. The per-chunk pair and the
//!   bounce are the N12 row of docs/ROADMAP.md (a ring lent under a hal window would remove
//!   both; a hal piece, the user's).
//! - `kern.audio` is [`AudioNode`], a node of `kern`'s table, over the two atomics
//!   [`AUDIO_RECORD_ENABLE`] and [`AUDIO_KBDCONTROL_ENABLE`].
//! - N8.8a: the six entries are the row [`AudioDev`], audio(4)'s role of the device switch
//!   (`kernel::dev::conf::CharDevice`), the first row the kernel's switch dispatches to
//!   without `bsd`'s table. The detach's search of the switch for its major (the C's loop
//!   over `cdevsw[maj].d_open == audioopen`, B8's search of the switch by name until then) asks
//!   for the row's type, `chr_major_of::<G, AudioDev<G>>()`: the first major whose row is
//!   audio(4)'s, `None` without one, as the C's loop that ends at `nchrdev`.

use alloc::boxed::Box;
use core::marker::PhantomData;
use core::mem::offset_of;
use core::ptr;
use core::sync::atomic::{AtomicBool, AtomicI32, Ordering};

use hal::cpu::intr::IPL_AUDIO;
use hal::mem::malloc::{M_WAITOK, MArray, MBox};
use hal::mem::pod::view_mut;
use hal::mem::pool::AnyArc;
use hal::sync::mutex::{Mutexed, SharedMutex};
use hal::sync::once::OnceStatic;
use hal::sync::rwlock::Guarded;
use hal::sync::sleep::{PCATCH, PWAIT, wakeup};
use libkern::string::strlcpy::strlcpy;
use sysdefs::base::errno::Errno;
use sysdefs::base::pod::AbiPod;
use sysdefs::base::types::{Dev, minor};
use sysdefs::dev::audioio::{
    AUDIO_GETDEV, AUDIO_GETPAR, AUDIO_GETPOS, AUDIO_GETSTATUS, AUDIO_MAX_GAIN, AUDIO_MIN_GAIN,
    AUDIO_MIXER_CLASS, AUDIO_MIXER_DEVINFO, AUDIO_MIXER_ENUM, AUDIO_MIXER_READ, AUDIO_MIXER_SET,
    AUDIO_MIXER_VALUE, AUDIO_MIXER_WRITE, AUDIO_SETPAR, AUDIO_START, AUDIO_STOP, AUMODE_PLAY,
    AUMODE_RECORD, AudioCinputs, AudioCoutputs, AudioCrecord, AudioDevice, AudioMixerEnum,
    AudioMixerEnumMember, AudioMixerName, AudioNdac, AudioNinput, AudioNmaster, AudioNmute,
    AudioNoutput, AudioNrecord, AudioNvolume, AudioPos, AudioStatus, AudioSwpar, MAX_AUDIO_DEV_LEN,
    MixerCtrl, MixerCtrlUn, MixerDevinfo, MixerLevel,
};
use sysdefs::file::fcntl::{FREAD, FWRITE};
use sysdefs::proc::sysctl::{KERN_AUDIO_KBDCONTROL, KERN_AUDIO_RECORD};

use crate::assert::{kassert, kpanic};
use crate::base::prf::{Str, printf};
use crate::base::sysctl::{SysctlNode, SysctlReq, int};
use crate::base::task::{SYSTQ, Task, task_add, taskq_del_barrier};
use crate::dev::audio_if::{
    AUDIO_ENCODING_ALAW, AUDIO_ENCODING_SLINEAR_BE, AUDIO_ENCODING_SLINEAR_LE, AUDIO_ENCODING_ULAW,
    AUDIO_ENCODING_ULINEAR_BE, AUDIO_ENCODING_ULINEAR_LE, AUDIODEV_TYPE_AUDIO, AUDIODEV_TYPE_MPU,
    AUDIODEV_TYPE_OPL, AudioArgs, AudioBus, AudioGuard, AudioHw, AudioParams, BlockIntr, HwCaps,
    OwnRing, RingMem,
};
use crate::dev::autoconf::{config_found_sm, device_lookup};
use crate::dev::conf::CharDevice;
use crate::dev::device::{
    Aux, DV_DULL, DVACT_QUIESCE, DVACT_WAKEUP, DVF_ACTIVE, DevRef, Devclass, Driver, Ident,
    M_DEVBUF, Match, UNCONF, UnitTable,
};
use crate::dev::mulaw::{
    mulaw_to_slinear8, mulaw24_to_slinear24, slinear8_to_mulaw, slinear24_to_mulaw24,
};
use crate::file::event::{
    EVFILT_READ, EVFILT_WRITE, FILTEROP_ISFD, FILTEROP_MPSAFE, Filter, Filterops, Kevent, Klist,
    Knote, knote_modify, knote_process,
};
use crate::file::uio::{Uio, UioMove};
use crate::fs::spec::chr_major_of;
use crate::fs::subr::vdevgone;
use crate::fs::vnode::{IO_NDELAY, VCHR};
use crate::proc::{ProcGlue, Thread, suser};
use crate::time::clock::sec_to_nsec;

/// `NAUDIO`'s minors: `AUDIO_DEV_AUDIO`, the minor of `/dev/audio0`.
const AUDIO_DEV_AUDIO: u32 = 0;
/// `AUDIO_DEV_AUDIOCTL`: the minor of `/dev/audioctl0`.
const AUDIO_DEV_AUDIOCTL: u32 = 0xc0;
/// `AUDIO_BUFSZ`: the ring's size in bytes, before the driver rounds it.
pub const AUDIO_BUFSZ: usize = 65536;
/// The bounce chunk: the most bytes one lock section of `read(2)`/`write(2)` copies (a
/// sndiod block, 3,840 bytes, is one chunk).
pub const AUDIO_CHUNK: usize = 4096;

/// `MIXER_RECORD`: the record class audio(4) adds after the driver's controls.
const MIXER_RECORD: i32 = 0;
/// `MIXER_RECORD_ENABLE`: the `record.enable` control.
const MIXER_RECORD_ENABLE: i32 = 1;
/// `MIXER_RECORD_ENABLE_OFF`: `record.enable=off`.
const MIXER_RECORD_ENABLE_OFF: i32 = 0;
/// `MIXER_RECORD_ENABLE_ON`: `record.enable=on`.
const MIXER_RECORD_ENABLE_ON: i32 = 1;
/// `MIXER_RECORD_ENABLE_SYSCTL`: `record.enable=sysctl`.
const MIXER_RECORD_ENABLE_SYSCTL: i32 = 2;

/// `WSKBD_MUTE_TOGGLE`.
const WSKBD_MUTE_TOGGLE: i32 = 1;
/// `WSKBD_MUTE_DISABLE`.
const WSKBD_MUTE_DISABLE: i32 = 2;
/// `WSKBD_MUTE_ENABLE`.
const WSKBD_MUTE_ENABLE: i32 = 3;

/// The sleep channels: `&sc->play.blocking`, `&sc->rec.blocking`, `&sc->mix_blocking`,
/// `&sc->quiesce`.
const CH_PLAY: usize = 0;
/// `&sc->rec.blocking`.
const CH_REC: usize = 1;
/// `&sc->mix_blocking`.
const CH_MIX: usize = 2;
/// `&sc->quiesce`.
const CH_QUIESCE: usize = 3;

/// `AUDIO_UNIT(dev)`.
const fn audio_unit(dev: Dev) -> i32 {
    (minor(dev) & 0x0f) as i32
}

/// `AUDIO_DEV(dev)`.
const fn audio_dev(dev: Dev) -> u32 {
    minor(dev) & 0xf0
}

/// `struct audio_buf`: a ring, the user's FIFO its first `ulen` bytes of `klen`.
struct AudioBuf {
    /// `data`: the ring's memory.
    mem: Option<Box<dyn RingMem>>,
    /// The bounce chunk of `read(2)`/`write(2)`, kept between calls; `None` while a call
    /// has it (a second caller makes its own).
    bounce: Option<MArray<u8>>,
    /// `datalen`: size of the memory.
    datalen: usize,
    /// `klen`: size of the ring.
    klen: usize,
    /// `ulen`: size of the userland FIFO.
    ulen: usize,
    /// `start`: first byte used in the FIFO.
    start: usize,
    /// `used`: bytes used in the FIFO.
    used: usize,
    /// `blksz`: block size.
    blksz: usize,
    /// `pos`: bytes transferred.
    pos: u32,
    /// `xrun`: bytes lost by xruns.
    xrun: u32,
    /// `blocking`: a reader or writer sleeps on the ring.
    blocking: bool,
}

impl AudioBuf {
    /// A ring with no memory.
    const fn new() -> Self {
        Self {
            mem: None,
            bounce: None,
            datalen: 0,
            klen: 0,
            ulen: 0,
            start: 0,
            used: 0,
            blksz: 0,
            pos: 0,
            xrun: 0,
            blocking: false,
        }
    }

    /// `audio_buf_rgetblk`: the reader's offset and the bytes readable there.
    fn rgetblk(&self) -> (usize, usize) {
        // `start` may be past `ulen` (the play ring's `klen` is larger): the C's `size_t`
        // difference wraps and `used` bounds it.
        let count = self.ulen.wrapping_sub(self.start).min(self.used);
        (self.start, count)
    }

    /// `audio_buf_rdiscard`: discards `count` bytes at the start.
    fn rdiscard(&mut self, count: usize) {
        self.used -= count;
        self.start += count;
        if self.start >= self.klen {
            self.start -= self.klen;
        }
    }

    /// `audio_buf_wcommit`: advances the writer by `count` bytes.
    fn wcommit(&mut self, count: usize) {
        self.used += count;
    }

    /// `audio_buf_wgetblk`: the writer's offset and the bytes writable there.
    fn wgetblk(&self) -> (usize, usize) {
        let mut end = self.start + self.used;
        if end >= self.klen {
            end -= self.klen;
        }
        let avail = self.ulen - self.used;
        let count = (self.klen - end).min(avail);
        (end, count)
    }
}

/// `conv_enc`/`conv_dec`: the conversion between the user's encoding and the hardware's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Conv {
    /// Both NULL.
    None,
    /// `slinear8_to_mulaw`/`mulaw_to_slinear8`.
    Mulaw8,
    /// `slinear24_to_mulaw24`/`mulaw24_to_slinear24`.
    Mulaw24,
}

impl Conv {
    /// `conv_enc`: the user's samples into the hardware's encoding, in place.
    fn enc(self, b: &mut [u8]) {
        match self {
            Conv::None => {}
            Conv::Mulaw8 => slinear8_to_mulaw(b),
            Conv::Mulaw24 => slinear24_to_mulaw24(b),
        }
    }

    /// `conv_dec`: the hardware's samples into the user's encoding, in place.
    fn dec(self, b: &mut [u8]) {
        match self {
            Conv::None => {}
            Conv::Mulaw8 => mulaw_to_slinear8(b),
            Conv::Mulaw24 => mulaw24_to_slinear24(b),
        }
    }
}

/// The parameters of `struct audio_softc`, negotiated by `audio_setpar` (with the two
/// rings' `nblks`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Par {
    /// `sw_enc`: the user's `AUDIO_ENCODING_*`.
    sw_enc: u32,
    /// `hw_enc`: the hardware's `AUDIO_ENCODING_*`.
    hw_enc: u32,
    /// `bits`: bits per sample.
    bits: u32,
    /// `bps`: bytes per sample.
    bps: u32,
    /// `msb`: samples are MSB aligned.
    msb: u32,
    /// `rate`: in Hz.
    rate: u32,
    /// `pchan`.
    pchan: u32,
    /// `rchan`.
    rchan: u32,
    /// `round`: block size in frames.
    round: u32,
    /// `play.nblks`.
    pnblks: u32,
    /// `rec.nblks`.
    rnblks: u32,
    /// `conv_enc`/`conv_dec`.
    conv: Conv,
    /// `silence`: a sample of silence.
    silence: [u8; 4],
}

impl Par {
    /// Zero, as the softc before `audio_attach` sets the defaults.
    const fn new() -> Self {
        Self {
            sw_enc: 0,
            hw_enc: 0,
            bits: 0,
            bps: 0,
            msb: 0,
            rate: 0,
            pchan: 0,
            rchan: 0,
            round: 0,
            pnblks: 0,
            rnblks: 0,
            conv: Conv::None,
            silence: [0; 4],
        }
    }

    /// The defaults `audio_attach` sets.
    fn defaults(&mut self) {
        self.sw_enc = if cfg!(target_endian = "little") {
            AUDIO_ENCODING_SLINEAR_LE
        } else {
            AUDIO_ENCODING_SLINEAR_BE
        };
        self.bits = 16;
        self.bps = 2;
        self.msb = 1;
        self.rate = 48000;
        self.pchan = 2;
        self.rchan = 2;
        self.round = 960;
        self.pnblks = 2;
    }

    /// The sample of silence `audio_fill_sil` repeats: `bps` bytes of `silence` (at most
    /// the four it holds).
    fn sil(&self) -> ([u8; 4], usize) {
        (self.silence, (self.bps as usize).min(4))
    }
}

/// `struct wskbd_vol`: a volume control the keyboard keys drive.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct WskbdVol {
    /// `val`: index of the value control.
    val: i32,
    /// `mute`: index of the mute control.
    mute: i32,
    /// `step`: increment/decrement step.
    step: i32,
    /// `nch`: channels in the value control.
    nch: i32,
    /// `val_pending`: pending change of val.
    val_pending: i32,
    /// `mute_pending`: pending change of mute (`WSKBD_MUTE_*`).
    mute_pending: i32,
}

impl WskbdVol {
    /// No control found (`val` and `mute` -1).
    const fn none() -> Self {
        Self {
            val: -1,
            mute: -1,
            step: 0,
            nch: 0,
            val_pending: 0,
            mute_pending: 0,
        }
    }
}

/// `struct mixer_ev`: a changed control, linked by index on the pending list.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct MixerEv {
    /// `next`.
    next: Option<u32>,
    /// `pending`.
    pending: bool,
}

/// The softc's words under [`AUDIO_LOCK`].
#[allow(
    clippy::struct_excessive_bools,
    reason = "the flags mirror the C's struct audio_softc, each a state the C tests on its own"
)]
struct State {
    /// The parameters.
    par: Par,
    /// `play`.
    play: AudioBuf,
    /// `rec`.
    rec: AudioBuf,
    /// `mode`: bitmask of `AUMODE_*`.
    mode: i32,
    /// `active`: DMA in process.
    active: bool,
    /// `pause`: not trying to start DMA.
    pause: bool,
    /// `quiesce`: device suspended.
    quiesce: bool,
    /// The device is detaching: the driver is not called any more (the C's
    /// `sc->ops == NULL`).
    dying: bool,
    /// `offs`: offset between play and rec dir.
    offs: i32,
    /// `record_enable`: the mixer's `record.enable` value.
    record_enable: i32,
    /// `mix_isopen`: mixer open for reading.
    mix_isopen: bool,
    /// `mix_blocking`: `read()` blocking.
    mix_blocking: bool,
    /// `mix_ents`: mixer state for suspend/resume; `None` while a quiesce or wakeup has it.
    mix_ents: Option<MArray<MixerCtrl>>,
    /// `mix_evbuf`: per mixer-control event.
    mix_evbuf: Option<MArray<MixerEv>>,
    /// `mix_pending`: list of changed controls.
    mix_pending: Option<u32>,
    /// `spkr`.
    spkr: WskbdVol,
    /// `mic`.
    mic: WskbdVol,
}

impl State {
    /// The zeroed softc.
    const fn new() -> Self {
        Self {
            par: Par::new(),
            play: AudioBuf::new(),
            rec: AudioBuf::new(),
            mode: 0,
            active: false,
            pause: false,
            quiesce: false,
            dying: false,
            offs: 0,
            record_enable: 0,
            mix_isopen: false,
            mix_blocking: false,
            mix_ents: None,
            mix_evbuf: None,
            mix_pending: None,
            spkr: WskbdVol::none(),
            mic: WskbdVol::none(),
        }
    }

    /// The ring of a direction.
    fn buf(&mut self, play: bool) -> &mut AudioBuf {
        if play { &mut self.play } else { &mut self.rec }
    }
}

/// What `audio_attach` keeps of the driver: `ops` with `arg`, and `mix_nent` (the
/// wskbd(4) `cookie` is the volume keys' table's).
struct Hw {
    /// `ops` with `arg`.
    ops: Box<dyn AudioHw>,
    /// The members `ops` fills.
    caps: HwCaps,
    /// `mix_nent`: the driver's mixer controls.
    mix_nent: i32,
}

/// `struct audio_softc`.
pub struct AudioSoftc<G: ProcGlue> {
    /// `dev.dv_xname`.
    xname: [u8; 16],
    /// The driver, once attached.
    hw: OnceStatic<Hw>,
    /// The words [`AUDIO_LOCK`] protects.
    st: Guarded<State>,
    /// `play.klist`, of [`AUDIO_LOCK`].
    play_klist: Klist<G>,
    /// `rec.klist`, of [`AUDIO_LOCK`].
    rec_klist: Klist<G>,
    /// `mix_klist`, of [`AUDIO_LOCK`].
    mix_klist: Klist<G>,
    /// `filt_audioread`'s predicate, stored under the lock.
    rd_ready: AtomicBool,
    /// `filt_audiowrite`'s.
    wr_ready: AtomicBool,
    /// `filt_audioctlread`'s.
    mix_ready: AtomicBool,
    /// `State::quiesce`'s mirror, stored under the lock beside it: the system calls' first
    /// test, unlocked as the C's, so that a device not quiesced costs them no lock hold.
    quiescing: AtomicBool,
    /// The sleep channels ([`CH_PLAY`], ...): stable addresses.
    chan: [u8; 4],
    /// `wskbd_task`, boxed so it stays where the queue links it; made at attach.
    wskbd_task: OnceStatic<MBox<Task>>,
}

impl<G: ProcGlue> AudioSoftc<G> {
    /// The softc of `audio` device `xname`, as `config_make_softc` zeroes it.
    pub fn new(xname: [u8; 16]) -> Self {
        Self {
            xname,
            hw: OnceStatic::new(),
            st: Guarded::new_static_mutexed(&AUDIO_LOCK, State::new()),
            play_klist: Klist::owner(),
            rec_klist: Klist::owner(),
            mix_klist: Klist::owner(),
            rd_ready: AtomicBool::new(false),
            wr_ready: AtomicBool::new(false),
            mix_ready: AtomicBool::new(false),
            quiescing: AtomicBool::new(false),
            chan: [0; 4],
            wskbd_task: OnceStatic::new(),
        }
    }

    /// `DEVNAME(sc)`.
    fn name(&self) -> Str<'_> {
        Str(&self.xname)
    }

    /// The sleep channel `i`.
    fn chan(&self, i: usize) -> *const u8 {
        ptr::from_ref(&self.chan[i])
    }

    /// The filters' predicates of `st`, stored for `f_event`.
    fn refresh(&self, st: &State) {
        self.rd_ready.store(
            st.mode & AUMODE_RECORD != 0 && st.rec.used > 0,
            Ordering::Relaxed,
        );
        self.wr_ready.store(
            st.mode & AUMODE_PLAY != 0 && st.play.used < st.play.ulen,
            Ordering::Relaxed,
        );
        self.mix_ready
            .store(st.mix_isopen && st.mix_pending.is_some(), Ordering::Relaxed);
    }

    /// `audio_buf_wakeup(&sc->play)` (`play`) or `(&sc->rec)`.
    fn buf_wakeup(&self, play: bool, lk: &mut AudioGuard<'_>) {
        kassert!(AUDIO_LOCK.owned());
        let st = self.st.get_mut(lk);
        let wake = core::mem::replace(&mut st.buf(play).blocking, false);
        self.refresh(st);
        if wake {
            wakeup(self.chan(if play { CH_PLAY } else { CH_REC }));
        }
        let kl = if play {
            &self.play_klist
        } else {
            &self.rec_klist
        };
        kl.knote_locked(&*lk, 0);
    }

    /// `audio_mixer_wakeup`.
    fn mixer_wakeup(&self, lk: &mut AudioGuard<'_>) {
        kassert!(AUDIO_LOCK.owned());
        let st = self.st.get_mut(lk);
        let wake = core::mem::replace(&mut st.mix_blocking, false);
        self.refresh(st);
        if wake {
            wakeup(self.chan(CH_MIX));
        }
        self.mix_klist.knote_locked(&*lk, 0);
    }

    /// `while (sc->quiesce) tsleep_nsec(&sc->quiesce, 0, wmesg, INFSLP)`: the mirror read
    /// first, unlocked as the C reads the flag (a caller that reads it a moment stale is one
    /// that passed the test just before the quiesce, as in the C); while it says quiesced,
    /// the flag itself is read and slept on under the lock it is set under, so no wakeup is
    /// lost. B13: a device detached while quiesced is `EIO` to its sleepers (the C slept
    /// again, the flag still set, or went on into the detached driver).
    fn quiesce_wait(&self, wmesg: &'static str) -> Result<(), Errno> {
        if !self.quiescing.load(Ordering::Relaxed) {
            return Ok(());
        }
        let mut lk = AUDIO_LOCK.lock();
        loop {
            let st = self.st.get(&lk);
            if !st.quiesce {
                return Ok(());
            }
            if st.dying {
                return Err(Errno::EIO);
            }
            let _ = lk.sleep(self.chan(CH_QUIESCE), 0, wmesg);
        }
    }
}

/// An attached unit: its node, softc and driver.
struct Au<'a, G: ProcGlue> {
    /// The node.
    dv: &'a DevRef,
    /// Its softc.
    sc: &'a AudioSoftc<G>,
    /// The driver.
    hw: &'a Hw,
}

/// `audio_lock`: protects what both the interrupt handler and the system calls touch
/// (including the driver's registers its interrupt shares). The driver's methods may sleep,
/// so audio(4) calls them with the lock unlocked; a driver takes it around what its
/// interrupt handler uses, and calls the block call-backs with it held.
pub static AUDIO_LOCK: SharedMutex = Mutexed::new(IPL_AUDIO, ());

/// `audio_record_enable`: whether recording is enabled when the mixer's `record.enable` is
/// `sysctl` (`kern.audio.record`).
pub static AUDIO_RECORD_ENABLE: AtomicI32 = AtomicI32::new(0);

/// `audio_kbdcontrol_enable`: whether the keyboard's volume keys drive the mixer
/// (`kern.audio.kbdcontrol`).
pub static AUDIO_KBDCONTROL_ENABLE: AtomicI32 = AtomicI32::new(1);

/// A unit's entry of [`AUDIO_KEYS`]: the driver's cookie and the softc's handle.
type KeySlot = Option<(usize, AnyArc)>;

/// `audio_cd`'s units.
pub static AUDIO_UNITS: UnitTable = UnitTable::new();

/// \[AUDIO_LOCK\] The attached units the volume keys reach, by unit number: the cookie and
/// the softc's handle.
static AUDIO_KEYS: Guarded<Option<MArray<KeySlot>>> =
    Guarded::new_static_mutexed(&AUDIO_LOCK, None);

/// `audio_gcd`.
pub fn audio_gcd(mut a: u32, mut b: u32) -> u32 {
    while b > 0 {
        let r = a % b;
        a = b;
        b = r;
    }
    a
}

/// `audio_blksz_bytes`: the least block size (in frames) such that both the play and/or
/// record block sizes (in bytes) are multiples of `bytes`.
pub fn audio_blksz_bytes(mode: i32, p: &AudioParams, r: &AudioParams, bytes: i32) -> i32 {
    let bytes = bytes as u32;
    let (mut np, mut nr) = (1u32, 1u32);
    if mode & AUMODE_PLAY != 0 {
        np = bytes / audio_gcd(p.bps.wrapping_mul(p.channels), bytes);
        if mode & AUMODE_RECORD == 0 {
            nr = np;
        }
    }
    if mode & AUMODE_RECORD != 0 {
        nr = bytes / audio_gcd(r.bps.wrapping_mul(r.channels), bytes);
        if mode & AUMODE_PLAY == 0 {
            np = nr;
        }
    }
    (nr.wrapping_mul(np) / audio_gcd(nr, np)) as i32
}

/// `audio_calc_sil`: a sample of silence in the user's encoding, then converted.
fn audio_calc_sil(par: &mut Par) {
    let e = par.sw_enc;
    let bps = (par.bps as usize).min(4);
    let be = e == AUDIO_ENCODING_SLINEAR_BE || e == AUDIO_ENCODING_ULINEAR_BE;
    let mut s: u32 = if e == AUDIO_ENCODING_SLINEAR_LE || e == AUDIO_ENCODING_SLINEAR_BE {
        0
    } else {
        let shift = if par.msb != 0 {
            32 - 8 * bps as u32
        } else {
            32u32.wrapping_sub(par.bits)
        };
        0x8000_0000u32.checked_shr(shift).unwrap_or(0)
    };
    let mut sil = [0u8; 4];
    for i in 0..bps {
        let q = if be { bps - 1 - i } else { i };
        sil[q] = s as u8;
        s >>= 8;
    }
    par.conv.enc(&mut sil[..bps]);
    par.silence = sil;
}

/// `audio_buf_init`'s memory: the driver's `allocm` or audio(4)'s own, of the size the
/// driver rounds `AUDIO_BUFSZ` to; `ENOMEM` without it.
fn audio_buf_init(
    hw: &dyn AudioHw,
    caps: HwCaps,
    dir: i32,
) -> Result<(Box<dyn RingMem>, usize), Errno> {
    let datalen = if caps.contains(HwCaps::ROUND_BUFFERSIZE) {
        hw.round_buffersize(dir, AUDIO_BUFSZ)
    } else {
        AUDIO_BUFSZ
    };
    let mem = if caps.contains(HwCaps::ALLOCM) {
        hw.allocm(dir, datalen)
    } else {
        OwnRing::new(datalen).map(|r| Box::new(r) as Box<dyn RingMem>)
    };
    match mem {
        Some(m) if m.len() >= datalen => Ok((m, datalen)),
        _ => Err(Errno::ENOMEM),
    }
}

/// `audio_fill_sil` over a whole ring (`audio_clear`'s, the wakeup's), the device stopped:
/// one slice of at most [`AUDIO_CHUNK`] bytes per lock section.
fn fill_ring<G: ProcGlue>(sc: &AudioSoftc<G>, play: bool) {
    let mut off = 0;
    loop {
        let mut lk = AUDIO_LOCK.lock();
        let st = sc.st.get_mut(&mut lk);
        let (sil, n) = st.par.sil();
        let b = st.buf(play);
        if off >= b.klen || n == 0 {
            return;
        }
        let len = (AUDIO_CHUNK - AUDIO_CHUNK % n).min(b.klen - off);
        if let Some(m) = b.mem.as_deref_mut() {
            m.fill(off, len, &sil[..n]);
        }
        off += len;
    }
}

/// `audio_pintr`: a play block was consumed by the driver. Called with [`AUDIO_LOCK`] held.
pub fn audio_pintr<G: ProcGlue>(b: &BlockIntr, lk: &mut AudioGuard<'_>) {
    let Some(sc) = b.arg().downcast_ref::<AudioSoftc<G>>() else {
        kpanic(format_args!("audio_pintr: not an audio device"));
    };
    if let Some(hw) = sc.hw.get() {
        pintr(sc, hw, b, lk);
    }
}

/// `audio_pintr`'s body.
fn pintr<G: ProcGlue>(sc: &AudioSoftc<G>, hw: &Hw, b: &BlockIntr, lk: &mut AudioGuard<'_>) {
    kassert!(AUDIO_LOCK.owned());
    let caps = hw.caps;

    let todo = {
        let st = sc.st.get_mut(lk);
        if st.mode & AUMODE_PLAY == 0 || !st.active {
            printf(format_args!(
                "{}: play interrupt but not playing\n",
                sc.name()
            ));
            return;
        }
        if st.quiesce {
            return;
        }

        // check if record pointer wrapped, see explanation in audio_rintr()
        let mut todo = 0;
        if st.mode & AUMODE_RECORD != 0 && !caps.contains(HwCaps::UNDERRUN) {
            st.offs -= 1;
            let nblk = (st.rec.klen / st.rec.blksz.max(1)) as i32;
            todo = -st.offs;
            if nblk > 0 && todo >= nblk {
                todo -= todo % nblk;
            } else {
                todo = 0;
            }
        }
        todo
    };
    if todo > 0 {
        let rb = BlockIntr::new(audio_rintr::<G>, b.arg().clone());
        for _ in 0..todo {
            rintr(sc, hw, &rb, lk);
        }
    }

    let st = sc.st.get_mut(lk);
    let blksz = st.play.blksz;
    st.play.pos = st.play.pos.wrapping_add(blksz as u32);
    if !caps.contains(HwCaps::UNDERRUN) {
        let (sil, n) = st.par.sil();
        let start = st.play.start;
        if let Some(m) = st.play.mem.as_deref_mut() {
            m.fill(start, blksz, &sil[..n]);
        }
    }
    st.play.rdiscard(blksz);
    let underrun = st.play.used < blksz;
    if underrun {
        // A driver with `underrun` plays the block committed here (uaudio(4) copies it):
        // silence, not what the ring held one lap before (docs/OPENBSD_BUGS.md row 240,
        // the user's answer of 2026-12-17; the C commits the stale block).
        if caps.contains(HwCaps::UNDERRUN) {
            let (end, _) = st.play.wgetblk();
            let (sil, n) = st.par.sil();
            if let Some(m) = st.play.mem.as_deref_mut() {
                m.fill(end, blksz, &sil[..n]);
            }
        }
        st.play.xrun = st.play.xrun.wrapping_add(blksz as u32);
        st.play.wcommit(blksz);
    }
    let restart = (!caps.contains(HwCaps::TRIGGER_OUTPUT)).then(|| st.play.rgetblk().0);
    let wake = st.play.used < st.play.ulen;

    if underrun && caps.contains(HwCaps::UNDERRUN) {
        hw.ops.underrun(lk);
    }
    if let Some(off) = restart
        && let Err(e) = hw.ops.start_output(off, blksz, b, lk)
    {
        printf(format_args!(
            "{}: play restart failed: {}\n",
            sc.name(),
            e as i32
        ));
    }
    if wake {
        sc.buf_wakeup(true, lk);
    }
}

/// `audio_rintr`: a record block was produced by the driver. Called with [`AUDIO_LOCK`]
/// held.
pub fn audio_rintr<G: ProcGlue>(b: &BlockIntr, lk: &mut AudioGuard<'_>) {
    let Some(sc) = b.arg().downcast_ref::<AudioSoftc<G>>() else {
        kpanic(format_args!("audio_rintr: not an audio device"));
    };
    if let Some(hw) = sc.hw.get() {
        rintr(sc, hw, b, lk);
    }
}

/// `audio_rintr`'s body.
fn rintr<G: ProcGlue>(sc: &AudioSoftc<G>, hw: &Hw, b: &BlockIntr, lk: &mut AudioGuard<'_>) {
    kassert!(AUDIO_LOCK.owned());
    let caps = hw.caps;

    let todo = {
        let st = sc.st.get_mut(lk);
        if st.mode & AUMODE_RECORD == 0 || !st.active {
            printf(format_args!(
                "{}: rec interrupt but not recording\n",
                sc.name()
            ));
            return;
        }
        if st.quiesce {
            return;
        }

        // Interrupts may be masked by other sub-systems during 320ms and more. During such
        // a delay the hardware doesn't stop playing and the play buffer pointers may wrap,
        // this can't be detected and corrected by low level drivers. This makes the record
        // stream ahead of the play stream; this is detected as a hardware anomaly by
        // userland and cause programs to misbehave.
        //
        // We fix this by advancing play position by an integer count of full buffers, so
        // it reaches the record position.
        let mut todo = 0;
        if st.mode & AUMODE_PLAY != 0 && !caps.contains(HwCaps::UNDERRUN) {
            st.offs += 1;
            let nblk = (st.play.klen / st.play.blksz.max(1)) as i32;
            todo = st.offs;
            if nblk > 0 && todo >= nblk {
                todo -= todo % nblk;
            } else {
                todo = 0;
            }
        }
        todo
    };
    if todo > 0 {
        let pb = BlockIntr::new(audio_pintr::<G>, b.arg().clone());
        for _ in 0..todo {
            pintr(sc, hw, &pb, lk);
        }
    }

    let st = sc.st.get_mut(lk);
    let blksz = st.rec.blksz;
    st.rec.pos = st.rec.pos.wrapping_add(blksz as u32);
    let re = st.record_enable;
    if (re == MIXER_RECORD_ENABLE_SYSCTL && AUDIO_RECORD_ENABLE.load(Ordering::Relaxed) == 0)
        || re == MIXER_RECORD_ENABLE_OFF
    {
        let (sil, n) = st.par.sil();
        let (off, _) = st.rec.wgetblk();
        if let Some(m) = st.rec.mem.as_deref_mut() {
            m.fill(off, blksz, &sil[..n]);
        }
    }
    st.rec.wcommit(blksz);
    if st.rec.used > st.rec.ulen.wrapping_sub(blksz) {
        st.rec.xrun = st.rec.xrun.wrapping_add(blksz as u32);
        st.rec.rdiscard(blksz);
    }
    let restart = (!caps.contains(HwCaps::TRIGGER_INPUT)).then(|| st.rec.wgetblk().0);
    let wake = st.rec.used > 0;

    if let Some(off) = restart
        && let Err(e) = hw.ops.start_input(off, blksz, b, lk)
    {
        printf(format_args!(
            "{}: rec restart failed: {}\n",
            sc.name(),
            e as i32
        ));
    }
    if wake {
        sc.buf_wakeup(false, lk);
    }
}

/// The ring sizes `audio_setpar` sets: `blksz`, `ulen`, `klen` of each direction in `mode`.
struct Sizes {
    /// The play ring's.
    play: Option<(usize, usize, usize)>,
    /// The record ring's.
    rec: Option<(usize, usize, usize)>,
}

/// `a / b`, a frame count over a frame size; a frame of zero bytes is `EINVAL` (B7).
fn per_frame(a: usize, frame: u32) -> Result<usize, Errno> {
    if frame == 0 {
        return Err(Errno::EINVAL);
    }
    Ok(a / frame as usize)
}

/// `audio_setpar_blksz`: the block size (`round`, in frames).
fn audio_setpar_blksz(
    hw: &Hw,
    name: &[u8],
    mode: i32,
    par: &mut Par,
    datalen: (usize, usize),
    p: &mut AudioParams,
    r: &mut AudioParams,
) -> Result<(), Errno> {
    let ops = &*hw.ops;
    let play = mode & AUMODE_PLAY != 0;
    let rec = mode & AUMODE_RECORD != 0;

    if hw.caps.contains(HwCaps::SET_BLKSZ) {
        // Don't allow block size of exceed half the buffer size
        if play {
            let max = per_frame(datalen.0 / 2, par.pchan.wrapping_mul(par.bps))? as u32;
            par.round = par.round.min(max);
        }
        if rec {
            let max = per_frame(datalen.1 / 2, par.rchan.wrapping_mul(par.bps))? as u32;
            par.round = par.round.min(max);
        }
        par.round = ops.set_blksz(mode, p, r, par.round);
        return Ok(());
    }

    // get least multiplier of the number of frames per block
    let blk_mult = if hw.caps.contains(HwCaps::ROUND_BLOCKSIZE) {
        let m = ops.round_blocksize(1) as u32;
        if m == 0 {
            printf(format_args!(
                "{}: 0x{:x}: bad block size multiplier\n",
                Str(name),
                m
            ));
            return Err(Errno::ENODEV);
        }
        m
    } else {
        1
    };
    let (mut np, mut nr) = (1u32, 1u32);
    if play {
        np = blk_mult / audio_gcd(par.pchan.wrapping_mul(par.bps), blk_mult);
        if !rec {
            nr = np;
        }
    }
    if rec {
        nr = blk_mult / audio_gcd(par.rchan.wrapping_mul(par.bps), blk_mult);
        if !play {
            np = nr;
        }
    }
    let mult = nr.wrapping_mul(np) / audio_gcd(nr, np);

    // get minimum and maximum frames per block
    let mut blk_max = if hw.caps.contains(HwCaps::ROUND_BLOCKSIZE) {
        ops.round_blocksize(AUDIO_BUFSZ as i32) as u32 as usize
    } else {
        AUDIO_BUFSZ
    };
    if play && blk_max > datalen.0 / 2 {
        blk_max = datalen.0 / 2;
    }
    if rec && blk_max > datalen.1 / 2 {
        blk_max = datalen.1 / 2;
    }
    if play {
        np = per_frame(blk_max, par.pchan.wrapping_mul(par.bps))? as u32;
        if !rec {
            nr = np;
        }
    }
    if rec {
        nr = per_frame(blk_max, par.rchan.wrapping_mul(par.bps))? as u32;
        if !play {
            np = nr;
        }
    }
    let mut max = np.min(nr);
    max -= max % mult;
    let mut min = (par.rate / 1000).wrapping_add(mult).wrapping_sub(1);
    min -= min % mult;
    if max < min {
        printf(format_args!(
            "{}: {}: bad max frame number\n",
            Str(name),
            max
        ));
        return Err(Errno::EIO);
    }

    // adjust the frame per block to match our constraints
    par.round = par.round.wrapping_add(mult / 2);
    par.round -= par.round % mult;
    if par.round > max {
        par.round = max;
    } else if par.round < min {
        par.round = min;
    }
    Ok(())
}

/// `audio_setpar_nblks`: the buffer sizes (number of blocks).
fn audio_setpar_nblks(
    hw: &Hw,
    mode: i32,
    par: &mut Par,
    datalen: (usize, usize),
    p: &mut AudioParams,
    r: &mut AudioParams,
) -> Result<(), Errno> {
    if mode & AUMODE_PLAY != 0 {
        let frame = par.round.wrapping_mul(par.pchan).wrapping_mul(par.bps);
        let max = per_frame(datalen.0, frame)? as u32;
        if par.pnblks > max {
            par.pnblks = max;
        } else if par.pnblks < 2 {
            par.pnblks = 2;
        }
        if hw.caps.contains(HwCaps::SET_NBLKS) {
            par.pnblks = hw.ops.set_nblks(mode, p, par.round, par.pnblks);
        }
    }
    if mode & AUMODE_RECORD != 0 {
        // for recording, buffer size is not the latency (it's exactly one block), so let's
        // get the maximum buffer size of maximum reliability during xruns
        let frame = par.round.wrapping_mul(par.rchan).wrapping_mul(par.bps);
        let mut max = per_frame(datalen.1, frame)? as u32;
        if hw.caps.contains(HwCaps::SET_NBLKS) {
            max = hw.ops.set_nblks(mode, r, par.round, max);
        }
        par.rnblks = max;
    }
    Ok(())
}

/// `audio_setpar` on the parameters `par` of a device opened in `mode` whose rings have
/// `datalen` bytes (play, record): negotiates them with the hardware and gives the rings'
/// sizes. `par` keeps what the C leaves in the softc on an error too.
fn audio_setpar_par(
    hw: &Hw,
    name: &[u8],
    mode: i32,
    par: &mut Par,
    datalen: (usize, usize),
) -> Result<Sizes, Errno> {
    // check if requested parameters are in the allowed ranges
    if mode & AUMODE_PLAY != 0 {
        par.pchan = par.pchan.clamp(1, 64);
    }
    if mode & AUMODE_RECORD != 0 {
        par.rchan = par.rchan.clamp(1, 64);
    }
    match par.sw_enc {
        AUDIO_ENCODING_ULAW
        | AUDIO_ENCODING_ALAW
        | AUDIO_ENCODING_SLINEAR_LE
        | AUDIO_ENCODING_SLINEAR_BE
        | AUDIO_ENCODING_ULINEAR_LE
        | AUDIO_ENCODING_ULINEAR_BE => {}
        _ => par.sw_enc = AUDIO_ENCODING_SLINEAR_LE,
    }
    par.bits = par.bits.clamp(8, 32);
    par.bps = par.bps.clamp(1, 4);
    par.rate = par.rate.clamp(4000, 192000);

    // copy into struct audio_params, required by drivers
    let mut p = AudioParams {
        sample_rate: u64::from(par.rate),
        encoding: par.sw_enc,
        precision: par.bits,
        bps: par.bps,
        msb: par.msb,
        channels: par.pchan,
    };
    let mut r = AudioParams {
        channels: par.rchan,
        ..p
    };

    // set parameters
    hw.ops.set_params(mode, mode, &mut p, &mut r)?;
    if mode == AUMODE_PLAY | AUMODE_RECORD
        && (p.encoding != r.encoding
            || p.precision != r.precision
            || p.bps != r.bps
            || p.msb != r.msb
            || p.sample_rate != r.sample_rate)
    {
        printf(format_args!(
            "{}: different play and record parameters returned by hardware\n",
            Str(name)
        ));
        return Err(Errno::ENODEV);
    }
    if mode & AUMODE_PLAY != 0 {
        par.hw_enc = p.encoding;
        par.bits = p.precision;
        par.bps = p.bps;
        par.msb = p.msb;
        par.rate = p.sample_rate as u32;
        par.pchan = p.channels;
    }
    if mode & AUMODE_RECORD != 0 {
        par.hw_enc = r.encoding;
        par.bits = r.precision;
        par.bps = r.bps;
        par.msb = r.msb;
        par.rate = r.sample_rate as u32;
        par.rchan = r.channels;
    }
    if par.rate == 0 || par.bps == 0 || par.bits == 0 {
        printf(format_args!(
            "{}: invalid parameters returned by hardware\n",
            Str(name)
        ));
        return Err(Errno::ENODEV);
    }
    if hw.caps.contains(HwCaps::COMMIT_SETTINGS) {
        hw.ops.commit_settings()?;
    }

    // conversion from/to exotic/dead encoding, for drivers not supporting linear
    match par.hw_enc {
        AUDIO_ENCODING_SLINEAR_LE
        | AUDIO_ENCODING_SLINEAR_BE
        | AUDIO_ENCODING_ULINEAR_LE
        | AUDIO_ENCODING_ULINEAR_BE => {
            par.sw_enc = par.hw_enc;
            par.conv = Conv::None;
        }
        AUDIO_ENCODING_ULAW => {
            par.sw_enc = if cfg!(target_endian = "little") {
                AUDIO_ENCODING_SLINEAR_LE
            } else {
                AUDIO_ENCODING_SLINEAR_BE
            };
            par.conv = match par.bits {
                8 => Conv::Mulaw8,
                24 => Conv::Mulaw24,
                _ => {
                    par.sw_enc = par.hw_enc;
                    Conv::None
                }
            };
        }
        _ => {
            printf(format_args!(
                "{}: setpar: enc = {}, bits = {}: emulation skipped\n",
                Str(name),
                par.hw_enc as i32,
                par.bits as i32
            ));
            par.sw_enc = par.hw_enc;
            par.conv = Conv::None;
        }
    }
    audio_calc_sil(par);

    audio_setpar_blksz(hw, name, mode, par, datalen, &mut p, &mut r)?;
    audio_setpar_nblks(hw, mode, par, datalen, &mut p, &mut r)?;

    // set buffer
    let size = |datalen: usize, chan: u32, nblks: u32| {
        let blksz = par.round.wrapping_mul(chan).wrapping_mul(par.bps) as usize;
        (blksz, nblks as usize * blksz, datalen - datalen % blksz)
    };
    Ok(Sizes {
        play: (mode & AUMODE_PLAY != 0).then(|| size(datalen.0, par.pchan, par.pnblks)),
        rec: (mode & AUMODE_RECORD != 0).then(|| size(datalen.1, par.rchan, par.rnblks)),
    })
}

impl<'a, G: ProcGlue> Au<'a, G> {
    /// The unit `dv` is, once its driver is attached.
    fn of(dv: &'a DevRef) -> Option<Self> {
        let sc = dv.softc().downcast_ref::<AudioSoftc<G>>()?;
        Some(Self {
            dv,
            sc,
            hw: sc.hw.get()?,
        })
    }

    /// The softc's counted handle, the block call-backs' object.
    fn arg(&self) -> &AnyArc {
        self.dv.softc()
    }

    /// `!(sc->dev.dv_flags & DVF_ACTIVE)`.
    fn gone(&self) -> bool {
        self.dv.flags() & DVF_ACTIVE == 0
    }

    /// `audio_clear`: empties the rings and fills them with silence.
    fn clear(&self) {
        let mode = {
            let mut lk = AUDIO_LOCK.lock();
            let st = self.sc.st.get_mut(&mut lk);
            for (bit, b) in [(AUMODE_PLAY, &mut st.play), (AUMODE_RECORD, &mut st.rec)] {
                if st.mode & bit != 0 {
                    b.used = 0;
                    b.start = 0;
                    b.pos = 0;
                    b.xrun = 0;
                }
            }
            st.mode
        };
        if mode & AUMODE_PLAY != 0 {
            fill_ring(self.sc, true);
        }
        if mode & AUMODE_RECORD != 0 {
            fill_ring(self.sc, false);
        }
    }

    /// `audio_setpar`: the parameters negotiated with the hardware and the rings sized.
    fn setpar(&self) -> Result<(), Errno> {
        let (mode, mut par, datalen) = {
            let lk = AUDIO_LOCK.lock();
            let st = self.sc.st.get(&lk);
            (st.mode, st.par, (st.play.datalen, st.rec.datalen))
        };
        let r = audio_setpar_par(self.hw, &self.sc.xname, mode, &mut par, datalen);
        let mut lk = AUDIO_LOCK.lock();
        let st = self.sc.st.get_mut(&mut lk);
        st.par = par;
        let sizes = r?;
        for (b, s) in [(&mut st.play, sizes.play), (&mut st.rec, sizes.rec)] {
            if let Some((blksz, ulen, klen)) = s {
                b.blksz = blksz;
                b.ulen = ulen;
                b.klen = klen;
            }
        }
        Ok(())
    }

    /// `audio_start_do`: starts the transfers of the directions open. The first error is
    /// returned (B1: the C returned the record start's over a failed playback start's).
    fn start_do(&self) -> Result<(), Errno> {
        let caps = self.hw.caps;
        let (mode, par, play, rec) = {
            let mut lk = AUDIO_LOCK.lock();
            let st = self.sc.st.get_mut(&mut lk);
            st.offs = 0;
            (
                st.mode,
                st.par,
                (st.play.klen, st.play.blksz),
                (st.rec.klen, st.rec.blksz),
            )
        };
        let params = |chan: u32| AudioParams {
            sample_rate: u64::from(par.rate),
            encoding: par.hw_enc,
            precision: par.bits,
            bps: par.bps,
            msb: par.msb,
            channels: chan,
        };

        let mut error = Ok(());
        if mode & AUMODE_PLAY != 0 {
            let intr = BlockIntr::new(audio_pintr::<G>, self.arg().clone());
            let r = if caps.contains(HwCaps::TRIGGER_OUTPUT) {
                self.hw
                    .ops
                    .trigger_output(play.0, play.1, intr, &params(par.pchan))
            } else {
                let mut lk = AUDIO_LOCK.lock();
                let (off, _) = self.sc.st.get(&lk).play.rgetblk();
                self.hw.ops.start_output(off, play.1, &intr, &mut lk)
            };
            if r.is_err() {
                printf(format_args!(
                    "{}: failed to start playback\n",
                    self.sc.name()
                ));
            }
            error = r;
        }
        if mode & AUMODE_RECORD != 0 {
            // B13: the playback start may have slept, and the device detached meanwhile.
            if mode & AUMODE_PLAY != 0 && self.gone() {
                return error.and(Err(Errno::EIO));
            }
            let intr = BlockIntr::new(audio_rintr::<G>, self.arg().clone());
            let r = if caps.contains(HwCaps::TRIGGER_INPUT) {
                self.hw
                    .ops
                    .trigger_input(rec.0, rec.1, intr, &params(par.rchan))
            } else {
                let mut lk = AUDIO_LOCK.lock();
                let (off, _) = self.sc.st.get(&lk).rec.wgetblk();
                self.hw.ops.start_input(off, rec.1, &intr, &mut lk)
            };
            if r.is_err() {
                printf(format_args!(
                    "{}: failed to start recording\n",
                    self.sc.name()
                ));
            }
            if error.is_ok() {
                error = r;
            }
        }
        error
    }

    /// `audio_stop_do`: halts the transfers of the directions open. `live` for every
    /// caller but `audio_detach`: B13, the playback halt may have slept and the device
    /// detached meanwhile (its own halts made), so the record halt is not made and the
    /// call is `EIO`.
    fn stop_do(&self, live: bool) -> Result<(), Errno> {
        let mode = self.sc.st.get(&AUDIO_LOCK.lock()).mode;
        if mode & AUMODE_PLAY != 0 {
            let _ = self.hw.ops.halt_output();
        }
        if mode & AUMODE_RECORD != 0 {
            if live && mode & AUMODE_PLAY != 0 && self.gone() {
                return Err(Errno::EIO);
            }
            let _ = self.hw.ops.halt_input();
        }
        Ok(())
    }

    /// `audio_start`.
    fn start(&self) -> Result<(), Errno> {
        {
            let mut lk = AUDIO_LOCK.lock();
            let st = self.sc.st.get_mut(&mut lk);
            st.active = true;
            st.play.xrun = 0;
            st.play.pos = 0;
            st.rec.xrun = 0;
            st.rec.pos = 0;
        }
        self.start_do()
    }

    /// `audio_stop`; `live` as [`Self::stop_do`]'s, whose error it returns after the
    /// rings are cleared.
    fn stop(&self, live: bool) -> Result<(), Errno> {
        let r = self.stop_do(live);
        self.clear();
        self.sc.st.get_mut(&mut AUDIO_LOCK.lock()).active = false;
        r
    }

    /// `audio_ioc_start`.
    fn ioc_start(&self) -> Result<(), Errno> {
        {
            let mut lk = AUDIO_LOCK.lock();
            let st = self.sc.st.get_mut(&mut lk);
            if !st.pause {
                return Err(Errno::EBUSY);
            }
            if st.mode & AUMODE_PLAY != 0 && st.play.used != st.play.ulen {
                return Err(Errno::EBUSY);
            }
            if st.mode & AUMODE_RECORD != 0 && st.rec.used != 0 {
                return Err(Errno::EBUSY);
            }
            st.pause = false;
        }
        self.start()
    }

    /// `audio_ioc_stop`.
    fn ioc_stop(&self) -> Result<(), Errno> {
        let active = {
            let mut lk = AUDIO_LOCK.lock();
            let st = self.sc.st.get_mut(&mut lk);
            if st.pause {
                return Err(Errno::EBUSY);
            }
            st.pause = true;
            st.active
        };
        if active {
            self.stop(true)?;
        }
        Ok(())
    }

    /// `audio_ioc_getpar`.
    fn ioc_getpar(&self, p: &mut AudioSwpar) {
        let lk = AUDIO_LOCK.lock();
        let par = self.sc.st.get(&lk).par;
        p.rate = par.rate;
        p.sig = u32::from(
            par.sw_enc == AUDIO_ENCODING_SLINEAR_LE || par.sw_enc == AUDIO_ENCODING_SLINEAR_BE,
        );
        p.le = u32::from(
            par.sw_enc == AUDIO_ENCODING_SLINEAR_LE || par.sw_enc == AUDIO_ENCODING_ULINEAR_LE,
        );
        p.bits = par.bits;
        p.bps = par.bps;
        p.msb = par.msb;
        p.pchan = par.pchan;
        p.rchan = par.rchan;
        p.nblks = par.pnblks;
        p.round = par.round;
    }

    /// `audio_ioc_setpar`.
    fn ioc_setpar(&self, p: &AudioSwpar) -> Result<(), Errno> {
        {
            let mut lk = AUDIO_LOCK.lock();
            let st = self.sc.st.get_mut(&mut lk);
            if st.active {
                return Err(Errno::EBUSY);
            }

            // copy desired parameters into the softc structure
            let par = &mut st.par;
            if p.sig != !0 || p.le != !0 || p.bits != !0 {
                let mut sig = 1;
                let mut le = u32::from(cfg!(target_endian = "little"));
                par.bits = 16;
                par.bps = 2;
                par.msb = 1;
                if p.sig != !0 {
                    sig = p.sig;
                }
                if p.le != !0 {
                    le = p.le;
                }
                if p.bits != !0 {
                    par.bits = p.bits;
                    par.bps = if par.bits <= 8 {
                        1
                    } else if par.bits <= 16 {
                        2
                    } else {
                        4
                    };
                    if p.bps != !0 {
                        par.bps = p.bps;
                    }
                    if p.msb != !0 {
                        par.msb = u32::from(p.msb != 0);
                    }
                }
                par.sw_enc = match (sig != 0, le != 0) {
                    (true, true) => AUDIO_ENCODING_SLINEAR_LE,
                    (true, false) => AUDIO_ENCODING_SLINEAR_BE,
                    (false, true) => AUDIO_ENCODING_ULINEAR_LE,
                    (false, false) => AUDIO_ENCODING_ULINEAR_BE,
                };
            }
            if p.rate != !0 {
                par.rate = p.rate;
            }
            if p.pchan != !0 {
                par.pchan = p.pchan;
            }
            if p.rchan != !0 {
                par.rchan = p.rchan;
            }
            if p.round != !0 {
                par.round = p.round;
            }
            if p.nblks != !0 {
                par.pnblks = p.nblks;
            }

            // if the device is not opened for playback or recording don't touch the
            // hardware yet (ex. if this is /dev/audioctlN)
            if st.mode == 0 {
                return Ok(());
            }
        }

        // negotiate parameters with the hardware
        self.setpar()?;
        self.clear();
        let (mode, pk, rk) = {
            let lk = AUDIO_LOCK.lock();
            let st = self.sc.st.get(&lk);
            (st.mode, st.play.klen, st.rec.klen)
        };
        if mode & AUMODE_PLAY != 0 && self.hw.caps.contains(HwCaps::INIT_OUTPUT) {
            self.hw.ops.init_output(pk)?;
        }
        if mode & AUMODE_RECORD != 0 && self.hw.caps.contains(HwCaps::INIT_INPUT) {
            self.hw.ops.init_input(rk)?;
        }
        Ok(())
    }

    /// `audio_ioc_getstatus`.
    fn ioc_getstatus(&self, p: &mut AudioStatus) {
        let lk = AUDIO_LOCK.lock();
        let st = self.sc.st.get(&lk);
        p.mode = st.mode;
        p.pause = i32::from(st.pause);
        p.active = i32::from(st.active);
    }

    /// `audio_open`.
    fn open(&self, flags: i32) -> Result<(), Errno> {
        if self.sc.st.get(&AUDIO_LOCK.lock()).mode != 0 {
            return Err(Errno::EBUSY);
        }
        self.hw.ops.open(flags)?;
        // B13: the driver's open may have slept, and the device detached meanwhile.
        if self.gone() {
            return Err(Errno::EIO);
        }
        {
            let mut lk = AUDIO_LOCK.lock();
            let st = self.sc.st.get_mut(&mut lk);
            st.active = false;
            st.pause = true;
            st.rec.blocking = false;
            st.play.blocking = false;
            st.mode = 0;
            if flags & FWRITE != 0 {
                st.mode |= AUMODE_PLAY;
            }
            if flags & FREAD != 0 {
                st.mode |= AUMODE_RECORD;
            }
        }
        if let Err(e) = self.setpar() {
            self.hw.ops.close();
            self.sc.st.get_mut(&mut AUDIO_LOCK.lock()).mode = 0;
            return Err(e);
        }
        self.clear();

        // allow read(2)/write(2) to automatically start DMA, without the need for
        // ioctl(), to make /dev/audio usable in scripts
        self.sc.st.get_mut(&mut AUDIO_LOCK.lock()).pause = false;
        Ok(())
    }

    /// `audio_drain`: waits for the play ring to be played.
    fn drain(&self) -> Result<(), Errno> {
        let mut lk = AUDIO_LOCK.lock();
        let active = {
            let st = self.sc.st.get_mut(&mut lk);
            if st.mode & AUMODE_PLAY == 0 || st.pause {
                return Ok(());
            }

            // discard partial samples, required by audio_fill_sil()
            let bpf = st.par.pchan as usize * st.par.bps as usize;
            if bpf != 0 {
                st.play.used -= st.play.used % bpf;
            }
            if st.play.used == 0 {
                return Ok(());
            }
            if !st.active {
                // dma not started yet because buffer was not full enough to start
                // automatically. Pad it and start now.
                let (sil, n) = st.par.sil();
                loop {
                    let (off, count) = st.play.wgetblk();
                    if count == 0 {
                        break;
                    }
                    if let Some(m) = st.play.mem.as_deref_mut() {
                        m.fill(off, count, &sil[..n]);
                    }
                    st.play.wcommit(count);
                }
            }
            st.active
        };
        if !active {
            drop(lk);
            self.start()?;
            lk = AUDIO_LOCK.lock();
        }
        let xrun = self.sc.st.get(&lk).play.xrun;
        while self.sc.st.get(&lk).play.xrun == xrun {
            // set a 5 second timeout, in case interrupts don't work, useful only for
            // debugging drivers
            self.sc.st.get_mut(&mut lk).play.blocking = true;
            let mut r = lk.sleep_nsec(
                self.sc.chan(CH_PLAY),
                PWAIT | PCATCH,
                "au_dr",
                sec_to_nsec(5),
            );
            if self.gone() {
                r = Err(Errno::EIO);
            }
            r?;
        }
        Ok(())
    }

    /// `audio_close`. B13: `audio_drain` and the halts may sleep; a device detached
    /// meanwhile was halted and closed by `audio_detach`, so nothing more is asked of its
    /// driver.
    fn close(&self) {
        let _ = self.drain();
        if self.gone() {
            return;
        }
        if self.sc.st.get(&AUDIO_LOCK.lock()).active && self.stop(true).is_err() {
            return;
        }
        if self.gone() {
            return;
        }
        self.hw.ops.close();
        self.sc.st.get_mut(&mut AUDIO_LOCK.lock()).mode = 0;
    }

    /// The bounce chunk of a direction: the ring's, or one of its own when another call
    /// has it (allocated with the lock dropped). `None` with the lock held again: the
    /// caller looks at the ring once more.
    fn bounce(&self, play: bool, lk: &mut Option<AudioGuard<'static>>) -> Option<MArray<u8>> {
        let g = lk.as_mut()?;
        if let Some(b) = self.sc.st.get_mut(g).buf(play).bounce.take() {
            return Some(b);
        }
        *lk = None;
        let b = MArray::new(M_DEVBUF, M_WAITOK, AUDIO_CHUNK, |_| 0u8);
        *lk = Some(AUDIO_LOCK.lock());
        b
    }

    /// Gives the bounce chunk back to its ring, if the ring has none.
    fn stash(&self, play: bool, lk: &mut AudioGuard<'_>, b: Option<MArray<u8>>) {
        let slot = &mut self.sc.st.get_mut(lk).buf(play).bounce;
        if slot.is_none() {
            *slot = b;
        }
    }

    /// `audio_read`.
    fn read(&self, uio: &mut dyn UioMove, ioflag: i32) -> Result<(), Errno> {
        let ndelay = ioflag & IO_NDELAY != 0;

        // block if quiesced
        self.sc.quiesce_wait("au_qrd")?;

        // start automatically if audio_ioc_start() was never called; the test is made in
        // the hold the transfer goes on in (the C reads under the kernel lock), so a stream
        // already started costs one hold, as the C's
        let mut lk = AUDIO_LOCK.lock();
        if audio_canstart(self.sc.st.get(&lk)) {
            drop(lk);
            self.start()?;
            lk = AUDIO_LOCK.lock();
        }

        // if there is no data then sleep
        while self.sc.st.get(&lk).rec.used == 0 {
            if ndelay {
                return Err(Errno::EWOULDBLOCK);
            }
            self.sc.st.get_mut(&mut lk).rec.blocking = true;
            let mut r = lk.sleep(self.sc.chan(CH_REC), PWAIT | PCATCH, "au_rd");
            if self.gone() {
                r = Err(Errno::EIO);
            }
            r?;
        }

        // at this stage, there is data to transfer
        let mut g = Some(lk);
        let mut bounce: Option<MArray<u8>> = None;
        loop {
            let Some(lk) = g.as_mut() else {
                return Err(Errno::ENOMEM);
            };
            let st = self.sc.st.get(lk);
            if uio.resid() == 0 || st.rec.used == 0 {
                break;
            }
            if bounce.is_none() {
                bounce = self.bounce(false, &mut g);
                if bounce.is_none() {
                    return Err(Errno::ENOMEM);
                }
                continue;
            }
            let Some(b) = bounce.as_mut() else {
                break;
            };
            let st = self.sc.st.get_mut(lk);
            let (off, count) = st.rec.rgetblk();
            let count = count.min(uio.resid()).min(b.len());
            let conv = st.par.conv;
            let Some(m) = st.rec.mem.as_deref() else {
                return Err(Errno::EIO);
            };
            m.copy_out(off, &mut b[..count]);
            drop(g.take());

            conv.dec(&mut b[..count]);
            uio.uiomove(&mut b[..count])?;

            let mut lk = AUDIO_LOCK.lock();
            let st = self.sc.st.get_mut(&mut lk);
            if st.dying || st.rec.mem.is_none() {
                return Err(Errno::EIO);
            }
            // B11: what another reader discarded meanwhile is not discarded twice.
            let count = count.min(st.rec.used);
            st.rec.rdiscard(count);
            self.sc.refresh(st);
            g = Some(lk);
        }
        if let Some(lk) = g.as_mut() {
            self.stash(false, lk, bounce);
        }
        Ok(())
    }

    /// `audio_write`.
    fn write(&self, uio: &mut dyn UioMove, ioflag: i32) -> Result<(), Errno> {
        let ndelay = ioflag & IO_NDELAY != 0;
        let copy_output = self.hw.caps.contains(HwCaps::COPY_OUTPUT);

        // block if quiesced
        self.sc.quiesce_wait("au_qwr")?;

        // if IO_NDELAY flag is set then check if there is enough room in the buffer to
        // store at least one byte. If not then don't start the write process.
        let mut g = Some(AUDIO_LOCK.lock());
        if let Some(lk) = g.as_ref() {
            let st = self.sc.st.get(lk);
            if uio.resid() > 0 && ndelay && st.play.used == st.play.ulen {
                return Err(Errno::EWOULDBLOCK);
            }
        }

        let mut bounce: Option<MArray<u8>> = None;
        while uio.resid() > 0 {
            let Some(lk) = g.as_mut() else {
                return Err(Errno::ENOMEM);
            };
            let (off, count) = self.sc.st.get(lk).play.wgetblk();
            if count == 0 {
                if ndelay {
                    // At this stage at least one byte is already moved so we do not
                    // return EWOULDBLOCK
                    self.stash(true, lk, bounce);
                    return Ok(());
                }
                self.sc.st.get_mut(lk).play.blocking = true;
                let mut r = lk.sleep(self.sc.chan(CH_PLAY), PWAIT | PCATCH, "au_wr");
                if self.gone() {
                    r = Err(Errno::EIO);
                }
                r?;
                continue;
            }
            if bounce.is_none() {
                bounce = self.bounce(true, &mut g);
                if bounce.is_none() {
                    return Err(Errno::ENOMEM);
                }
                continue;
            }
            let Some(b) = bounce.as_mut() else {
                break;
            };
            let count = count.min(uio.resid()).min(b.len());
            let conv = self.sc.st.get(lk).par.conv;
            drop(g.take());

            // B4: a fault is the error (the C returned 0).
            uio.uiomove(&mut b[..count])?;
            conv.enc(&mut b[..count]);

            let mut lk = AUDIO_LOCK.lock();
            {
                let st = self.sc.st.get_mut(&mut lk);
                if st.dying {
                    return Err(Errno::EIO);
                }
                let Some(m) = st.play.mem.as_deref_mut() else {
                    return Err(Errno::EIO);
                };
                m.copy_in(off, &b[..count]);
            }
            if copy_output {
                drop(lk);
                self.hw.ops.copy_output(count);
                lk = AUDIO_LOCK.lock();
                if self.sc.st.get(&lk).dying {
                    return Err(Errno::EIO);
                }
            }
            let start = {
                let st = self.sc.st.get_mut(&mut lk);
                // B11: at most what the ring has room for, should another writer have
                // committed meanwhile.
                let count = count.min(st.play.ulen - st.play.used);
                st.play.wcommit(count);
                self.sc.refresh(st);

                // start automatically if audio_ioc_start() was never called
                audio_canstart(st)
            };
            if start {
                drop(lk);
                self.start()?;
                lk = AUDIO_LOCK.lock();
            }
            g = Some(lk);
        }
        if let Some(lk) = g.as_mut() {
            self.stash(true, lk, bounce);
        }
        Ok(())
    }
}

/// `audio_canstart`.
fn audio_canstart(st: &State) -> bool {
    if st.active || st.pause {
        return false;
    }
    if st.mode & AUMODE_RECORD != 0 && st.rec.used != 0 {
        return false;
    }
    if st.mode & AUMODE_PLAY != 0 && st.play.used != st.play.ulen {
        return false;
    }
    true
}

/// The ioctl argument `data` as a `T`: in place when it is aligned, otherwise viewed in a
/// copy of its bytes on the heap written back after `f` (malloc's blocks are aligned to
/// [`MALLOC_ALIGN`](hal::mem::malloc::MALLOC_ALIGN), more than any argument asks), so that
/// no `T` (`MixerDevinfo`'s 812 bytes) sits on the stack; `EINVAL` when `data` is shorter
/// than a `T`.
fn with_arg<T: AbiPod, R>(data: &mut [u8], f: impl FnOnce(&mut T) -> R) -> Result<R, Errno> {
    if let Some(v) = view_mut::<T>(data, 0) {
        return Ok(f(v));
    }
    let n = size_of::<T>();
    let src = data.get(..n).ok_or(Errno::EINVAL)?;
    let mut copy = MArray::new(M_DEVBUF, M_WAITOK, n, |i| src[i]).ok_or(Errno::ENOMEM)?;
    let r = f(view_mut::<T>(&mut copy, 0).ok_or(Errno::EINVAL)?);
    data[..n].copy_from_slice(&copy);
    Ok(r)
}

/// Whether the NUL-terminated `name` is the string `s` (`strcmp(name, s) == 0`).
fn name_is(name: &[u8], s: &[u8]) -> bool {
    let n = name.iter().position(|&b| b == 0).unwrap_or(name.len());
    &name[..n] == s
}

impl<G: ProcGlue> Au<'_, G> {
    /// `audio_getdev`: the driver's display name, or the parent's device name.
    fn getdev(&self, p: &mut AudioDevice) -> Result<(), Errno> {
        p.name = [0; MAX_AUDIO_DEV_LEN];
        p.version = [0; MAX_AUDIO_DEV_LEN];
        p.config = [0; MAX_AUDIO_DEV_LEN];
        let mut sz = 0;
        if self.hw.caps.contains(HwCaps::DISPLAY_NAME) {
            sz = self.hw.ops.display_name(&mut p.name);
        }
        if sz == 0 {
            let parent = self.dv.parent().ok_or(Errno::EIO)?;
            strlcpy(&mut p.name, parent.xname_bytes());
        }
        Ok(())
    }

    /// `audio_ioctl`: the ioctls of `/dev/audioN` (and those `/dev/audioctlN` shares).
    fn ioctl(&self, cmd: u64, data: &mut [u8]) -> Result<(), Errno> {
        // block if quiesced
        self.sc.quiesce_wait("au_qio")?;

        match cmd {
            AUDIO_GETPOS => with_arg::<AudioPos, _>(data, |ap| {
                let lk = AUDIO_LOCK.lock();
                let st = self.sc.st.get(&lk);
                ap.play_pos = st.play.pos;
                ap.play_xrun = st.play.xrun;
                ap.rec_pos = st.rec.pos;
                ap.rec_xrun = st.rec.xrun;
            }),
            AUDIO_START => self.ioc_start(),
            AUDIO_STOP => self.ioc_stop(),
            AUDIO_SETPAR => with_arg::<AudioSwpar, _>(data, |p| self.ioc_setpar(p))?,
            AUDIO_GETPAR => with_arg::<AudioSwpar, _>(data, |p| self.ioc_getpar(p)),
            AUDIO_GETSTATUS => with_arg::<AudioStatus, _>(data, |p| self.ioc_getstatus(p)),
            AUDIO_GETDEV => with_arg::<AudioDevice, _>(data, |p| self.getdev(p))?,
            _ => Err(Errno::ENOTTY),
        }
    }

    /// `audio_mixer_devinfo`: the driver's controls, then audio(4)'s `record` class and its
    /// `record.enable`.
    fn mixer_devinfo(&self, d: &mut MixerDevinfo) -> Result<(), Errno> {
        let nent = self.hw.mix_nent;
        if d.index < nent {
            return self.hw.ops.query_devinfo(d);
        }

        d.next = -1;
        d.prev = -1;
        match d.index - nent {
            MIXER_RECORD => {
                strlcpy(&mut d.label.name, AudioCrecord);
                d.type_ = AUDIO_MIXER_CLASS;
                d.mixer_class = -1;
            }
            MIXER_RECORD_ENABLE => {
                strlcpy(&mut d.label.name, b"enable");
                d.type_ = AUDIO_MIXER_ENUM;
                d.mixer_class = MIXER_RECORD + nent;
                // `un.e` written in place: the members' offsets in the union's bytes.
                let b = &mut d.un.bytes;
                let num = offset_of!(AudioMixerEnum, num_mem);
                b[num..num + 4].copy_from_slice(&3i32.to_ne_bytes());
                let members: [(i32, &[u8]); 3] = [
                    (MIXER_RECORD_ENABLE_OFF, b"off"),
                    (MIXER_RECORD_ENABLE_ON, b"on"),
                    (MIXER_RECORD_ENABLE_SYSCTL, b"sysctl"),
                ];
                for (i, (ord, label)) in members.into_iter().enumerate() {
                    let m =
                        offset_of!(AudioMixerEnum, member) + i * size_of::<AudioMixerEnumMember>();
                    let o = m + offset_of!(AudioMixerEnumMember, ord);
                    b[o..o + 4].copy_from_slice(&ord.to_ne_bytes());
                    let n = m
                        + offset_of!(AudioMixerEnumMember, label)
                        + offset_of!(AudioMixerName, name);
                    strlcpy(&mut b[n..n + MAX_AUDIO_DEV_LEN], label);
                }
            }
            _ => return Err(Errno::EINVAL),
        }
        Ok(())
    }

    /// `audio_mixer_get`.
    fn mixer_get(&self, c: &mut MixerCtrl) -> Result<(), Errno> {
        let nent = self.hw.mix_nent;
        if c.dev < nent {
            return self.hw.ops.get_port(c);
        }

        match c.dev - nent {
            MIXER_RECORD => Err(Errno::EBADF),
            MIXER_RECORD_ENABLE => {
                let lk = AUDIO_LOCK.lock();
                c.un.set_ord(self.sc.st.get(&lk).record_enable);
                Ok(())
            }
            _ => Err(Errno::EINVAL),
        }
    }

    /// `audio_mixer_set`. B2: a driver's `commit_settings` that succeeds is followed by the
    /// control's event (the C returned before posting it).
    fn mixer_set(&self, c: &mut MixerCtrl, p: &Thread<G>) -> Result<(), Errno> {
        let nent = self.hw.mix_nent;
        if c.dev < nent {
            self.hw.ops.set_port(c)?;
            if self.hw.caps.contains(HwCaps::COMMIT_SETTINGS) {
                // B13: `set_port` may have slept, and the device detached meanwhile.
                if self.gone() {
                    return Err(Errno::EIO);
                }
                self.hw.ops.commit_settings()?;
            }
            audio_event(self.sc, c.dev);
            return Ok(());
        }

        match c.dev - nent {
            MIXER_RECORD => Err(Errno::EBADF),
            MIXER_RECORD_ENABLE => {
                let ord = c.un.ord();
                match ord {
                    MIXER_RECORD_ENABLE_OFF
                    | MIXER_RECORD_ENABLE_ON
                    | MIXER_RECORD_ENABLE_SYSCTL => {}
                    _ => return Err(Errno::EINVAL),
                }
                // Only root changes it; anyone else's write is silently ignored.
                if suser(p).is_ok() {
                    self.sc.st.get_mut(&mut AUDIO_LOCK.lock()).record_enable = ord;
                }
                Ok(())
            }
            _ => Err(Errno::EINVAL),
        }
    }

    /// `audio_ioctl_mixer`.
    fn ioctl_mixer(&self, cmd: u64, data: &mut [u8], p: &Thread<G>) -> Result<(), Errno> {
        // block if quiesced
        self.sc.quiesce_wait("mix_qio")?;

        match cmd {
            AUDIO_MIXER_DEVINFO => with_arg::<MixerDevinfo, _>(data, |d| self.mixer_devinfo(d))?,
            AUDIO_MIXER_READ => with_arg::<MixerCtrl, _>(data, |c| self.mixer_get(c))?,
            AUDIO_MIXER_WRITE => with_arg::<MixerCtrl, _>(data, |c| self.mixer_set(c, p))?,
            _ => Err(Errno::ENOTTY),
        }
    }

    /// `audio_mixer_read`: the indices of the controls that changed, one native `int` each.
    fn mixer_read(&self, uio: &mut dyn UioMove, ioflag: i32) -> Result<(), Errno> {
        // block if quiesced
        self.sc.quiesce_wait("mix_qrd")?;

        let mut lk = AUDIO_LOCK.lock();

        // if there are no events then sleep
        while self.sc.st.get(&lk).mix_pending.is_none() {
            if ioflag & IO_NDELAY != 0 {
                return Err(Errno::EWOULDBLOCK);
            }
            self.sc.st.get_mut(&mut lk).mix_blocking = true;
            let mut r = lk.sleep(self.sc.chan(CH_MIX), PWAIT | PCATCH, "mix_rd");
            if self.gone() {
                r = Err(Errno::EIO);
            }
            r?;
        }

        // at this stage, there is an event to transfer
        while uio.resid() >= size_of::<i32>() {
            let st = self.sc.st.get_mut(&mut lk);
            if st.dying {
                return Err(Errno::EIO);
            }
            let Some(i) = st.mix_pending else {
                break;
            };
            let Some(e) = st
                .mix_evbuf
                .as_deref_mut()
                .and_then(|v| v.get_mut(i as usize))
            else {
                return Err(Errno::EIO);
            };
            st.mix_pending = e.next;
            e.pending = false;
            self.sc.refresh(st);
            drop(lk);
            let mut data = (i as i32).to_ne_bytes();
            uio.uiomove(&mut data)?;
            lk = AUDIO_LOCK.lock();
        }
        Ok(())
    }

    /// `audio_mixer_open`.
    fn mixer_open(&self, flags: i32) -> Result<(), Errno> {
        if flags & FREAD != 0 {
            let mut lk = AUDIO_LOCK.lock();
            let st = self.sc.st.get_mut(&mut lk);
            if st.mix_isopen {
                return Err(Errno::EBUSY);
            }
            st.mix_isopen = true;
            self.sc.refresh(st);
        }
        Ok(())
    }

    /// `audio_mixer_close`.
    fn mixer_close(&self, flags: i32) {
        if flags & FREAD != 0 {
            let mut lk = AUDIO_LOCK.lock();
            let st = self.sc.st.get_mut(&mut lk);
            st.mix_isopen = false;
            st.mix_pending = None;
            if let Some(ev) = st.mix_evbuf.as_deref_mut() {
                for e in ev.iter_mut() {
                    e.pending = false;
                }
            }
            self.sc.refresh(st);
        }
    }
}

/// `audio_event`: control `addr` changed; queued for the mixer's reader, if one is open.
/// An index outside the controls posts nothing (B12: the C writes outside `mix_evbuf`).
fn audio_event<G: ProcGlue>(sc: &AudioSoftc<G>, addr: i32) {
    let mut lk = AUDIO_LOCK.lock();
    let st = sc.st.get_mut(&mut lk);
    if !st.mix_isopen {
        return;
    }
    if let Ok(i) = u32::try_from(addr)
        && let Some(e) = st
            .mix_evbuf
            .as_deref_mut()
            .and_then(|v| v.get_mut(i as usize))
        && !e.pending
    {
        e.pending = true;
        e.next = st.mix_pending;
        st.mix_pending = Some(i);
    }
    sc.mixer_wakeup(&mut lk);
}

/// The attached unit of `dev`'s minor: `ENXIO` when there is none or its attach failed (the
/// C's `sc->ops == NULL`).
fn audio_lookup(dev: Dev) -> Result<DevRef, Errno> {
    device_lookup(&AUDIO_UNITS, audio_unit(dev)).ok_or(Errno::ENXIO)
}

/// `audioopen`.
pub fn audioopen<G: ProcGlue>(
    dev: Dev,
    flags: i32,
    _mode: i32,
    _p: &Thread<G>,
) -> Result<(), Errno> {
    let dv = audio_lookup(dev)?;
    let au = Au::<G>::of(&dv).ok_or(Errno::ENXIO)?;
    match audio_dev(dev) {
        AUDIO_DEV_AUDIO => au.open(flags),
        AUDIO_DEV_AUDIOCTL => au.mixer_open(flags),
        _ => Err(Errno::ENXIO),
    }
}

/// `audioclose`.
pub fn audioclose<G: ProcGlue>(
    dev: Dev,
    flags: i32,
    _ifmt: i32,
    _p: Option<&Thread<G>>,
) -> Result<(), Errno> {
    let dv = audio_lookup(dev)?;
    let au = Au::<G>::of(&dv).ok_or(Errno::ENXIO)?;
    match audio_dev(dev) {
        AUDIO_DEV_AUDIO => {
            au.close();
            Ok(())
        }
        AUDIO_DEV_AUDIOCTL => {
            au.mixer_close(flags);
            Ok(())
        }
        _ => Err(Errno::ENXIO),
    }
}

/// `audioread`.
pub fn audioread<G: ProcGlue>(dev: Dev, uio: &mut dyn UioMove, ioflag: i32) -> Result<(), Errno> {
    let dv = audio_lookup(dev)?;
    let au = Au::<G>::of(&dv).ok_or(Errno::ENXIO)?;
    match audio_dev(dev) {
        AUDIO_DEV_AUDIO => au.read(uio, ioflag),
        AUDIO_DEV_AUDIOCTL => au.mixer_read(uio, ioflag),
        _ => Err(Errno::ENXIO),
    }
}

/// `audiowrite`.
pub fn audiowrite<G: ProcGlue>(dev: Dev, uio: &mut dyn UioMove, ioflag: i32) -> Result<(), Errno> {
    let dv = audio_lookup(dev)?;
    let au = Au::<G>::of(&dv).ok_or(Errno::ENXIO)?;
    match audio_dev(dev) {
        AUDIO_DEV_AUDIO => au.write(uio, ioflag),
        AUDIO_DEV_AUDIOCTL => Err(Errno::ENODEV),
        _ => Err(Errno::ENXIO),
    }
}

/// `audioioctl`.
pub fn audioioctl<G: ProcGlue>(
    dev: Dev,
    cmd: u64,
    data: &mut [u8],
    _flag: i32,
    p: &Thread<G>,
) -> Result<(), Errno> {
    let dv = audio_lookup(dev)?;
    let au = Au::<G>::of(&dv).ok_or(Errno::ENXIO)?;
    match audio_dev(dev) {
        AUDIO_DEV_AUDIO => au.ioctl(cmd, data),
        AUDIO_DEV_AUDIOCTL => {
            if cmd == AUDIO_SETPAR && au.sc.st.get(&AUDIO_LOCK.lock()).mode != 0 {
                return Err(Errno::EBUSY);
            }
            if cmd == AUDIO_START || cmd == AUDIO_STOP {
                return Err(Errno::ENXIO);
            }
            if cmd == AUDIO_MIXER_DEVINFO || cmd == AUDIO_MIXER_READ || cmd == AUDIO_MIXER_WRITE {
                au.ioctl_mixer(cmd, data, p)
            } else {
                au.ioctl(cmd, data)
            }
        }
        _ => Err(Errno::ENXIO),
    }
}

/// `audiokqfilter`: `EVFILT_READ` (the record ring, or the mixer's events) and
/// `EVFILT_WRITE` (the play ring); the knote holds the softc.
pub fn audiokqfilter<G: ProcGlue>(dev: Dev, kn: &Knote<G>) -> Result<(), Errno> {
    let dv = audio_lookup(dev)?;
    let sc = dv
        .softc()
        .downcast_ref::<AudioSoftc<G>>()
        .ok_or(Errno::ENXIO)?;
    let (klist, fop) = match (audio_dev(dev), kn.kn_filter().get()) {
        (AUDIO_DEV_AUDIO, EVFILT_READ) => (&sc.rec_klist, &AudioSoftc::<G>::READ_FILTOPS),
        (AUDIO_DEV_AUDIO, EVFILT_WRITE) => (&sc.play_klist, &AudioSoftc::<G>::WRITE_FILTOPS),
        (AUDIO_DEV_AUDIOCTL, EVFILT_READ) => (&sc.mix_klist, &AudioSoftc::<G>::CTLREAD_FILTOPS),
        (AUDIO_DEV_AUDIO | AUDIO_DEV_AUDIOCTL, _) => return Err(Errno::EINVAL),
        // The C inserts on an unset klist here (the module's deviations).
        _ => return Err(Errno::ENXIO),
    };
    kn.kn_fop.set(Some(fop));

    // kn->kn_hook = sc
    if kn.set_hook_shared(dv.softc().clone()).is_err() {
        kpanic(format_args!("audiokqfilter: knote {kn:p} has a hook"));
    }
    let mut lk = AUDIO_LOCK.lock();
    sc.refresh(sc.st.get(&lk));
    klist.insert_locked(&mut lk, kn);
    Ok(())
}

/// audio(4)'s row of the device switch (`cdev_audio_init`, `conf.h:294`): `open`, `close`,
/// `read`, `write`, `ioctl` and `kqfilter` are the six `audio*` entries above; `stop` and
/// `mmap` are the C's `enodev` (the role's defaults), no `tty`, type and flags 0. Its type
/// is the row's identity: pledge(2)'s audio arm and the detach's search of the switch ask
/// for it (`cdev_is`, `chr_major_of`), where the C compares `d_open` with `audioopen`.
pub struct AudioDev<G>(PhantomData<fn() -> G>);

impl<G> AudioDev<G> {
    /// The row (zero-sized), for the machine's table.
    pub const NEW: Self = Self(PhantomData);
}

impl<G: ProcGlue> CharDevice<G> for AudioDev<G> {
    fn open(&self, dev: Dev, oflags: i32, devtype: i32, p: &Thread<G>) -> Result<(), Errno> {
        audioopen(dev, oflags, devtype, p)
    }

    fn close(
        &self,
        dev: Dev,
        fflag: i32,
        devtype: i32,
        p: Option<&Thread<G>>,
    ) -> Result<(), Errno> {
        audioclose(dev, fflag, devtype, p)
    }

    fn read(&self, dev: Dev, uio: &mut Uio<'_, G>, ioflag: i32) -> Result<(), Errno> {
        audioread::<G>(dev, uio, ioflag)
    }

    fn write(&self, dev: Dev, uio: &mut Uio<'_, G>, ioflag: i32) -> Result<(), Errno> {
        audiowrite::<G>(dev, uio, ioflag)
    }

    fn ioctl(
        &self,
        dev: Dev,
        cmd: u64,
        data: &mut [u8],
        fflag: i32,
        p: &Thread<G>,
    ) -> Result<(), Errno> {
        audioioctl(dev, cmd, data, fflag, p)
    }

    fn kqfilter(&self, dev: Dev, kn: &Knote<G>) -> Result<(), Errno> {
        audiokqfilter(dev, kn)
    }
}

/// `audioread_filtops`.
struct AudioRead;
/// `audiowrite_filtops`.
struct AudioWrite;
/// `audioctlread_filtops`.
struct AudioCtlRead;

impl<G: ProcGlue> AudioSoftc<G> {
    /// `&audioread_filtops`.
    const READ_FILTOPS: Filterops<G> = Filterops::of::<AudioRead>();
    /// `&audiowrite_filtops`.
    const WRITE_FILTOPS: Filterops<G> = Filterops::of::<AudioWrite>();
    /// `&audioctlread_filtops`.
    const CTLREAD_FILTOPS: Filterops<G> = Filterops::of::<AudioCtlRead>();
}

/// `kn->kn_hook` of an audio knote: its softc.
fn kn_audio<G: ProcGlue>(kn: &Knote<G>) -> &AudioSoftc<G> {
    match kn.hook_shared::<AudioSoftc<G>>() {
        Some(sc) => sc,
        None => kpanic(format_args!("knote {kn:p}: no audio device")),
    }
}

/// `filt_audiomodify`.
fn filt_audiomodify<G: ProcGlue>(kev: &mut Kevent, kn: &Knote<G>) -> bool {
    let sc = kn_audio(kn);
    let lk = AUDIO_LOCK.lock();
    sc.refresh(sc.st.get(&lk));
    knote_modify(kev, kn)
}

/// `filt_audioprocess`.
fn filt_audioprocess<G: ProcGlue>(kn: &Knote<G>, kev: Option<&mut Kevent>) -> bool {
    let sc = kn_audio(kn);
    let lk = AUDIO_LOCK.lock();
    sc.refresh(sc.st.get(&lk));
    knote_process(kn, kev)
}

impl<G: ProcGlue> Filter<G> for AudioRead {
    const FLAGS: i32 = FILTEROP_ISFD | FILTEROP_MPSAFE;

    /// `filt_audiordetach`.
    fn detach(kn: &Knote<G>) {
        let sc = kn_audio(kn);
        let mut lk = AUDIO_LOCK.lock();
        sc.rec_klist.remove_locked(&mut lk, kn);
    }

    /// `filt_audioread`: readable when recording with data in the ring.
    fn event(kn: &Knote<G>, _hint: i64) -> bool {
        kassert!(AUDIO_LOCK.owned());
        kn_audio(kn).rd_ready.load(Ordering::Relaxed)
    }

    fn modify(kev: &mut Kevent, kn: &Knote<G>) -> bool {
        filt_audiomodify(kev, kn)
    }

    fn process(kn: &Knote<G>, kev: Option<&mut Kevent>) -> bool {
        filt_audioprocess(kn, kev)
    }
}

impl<G: ProcGlue> Filter<G> for AudioWrite {
    const FLAGS: i32 = FILTEROP_ISFD | FILTEROP_MPSAFE;

    /// `filt_audiowdetach`.
    fn detach(kn: &Knote<G>) {
        let sc = kn_audio(kn);
        let mut lk = AUDIO_LOCK.lock();
        sc.play_klist.remove_locked(&mut lk, kn);
    }

    /// `filt_audiowrite`: writable when playing with room in the ring.
    fn event(kn: &Knote<G>, _hint: i64) -> bool {
        kassert!(AUDIO_LOCK.owned());
        kn_audio(kn).wr_ready.load(Ordering::Relaxed)
    }

    fn modify(kev: &mut Kevent, kn: &Knote<G>) -> bool {
        filt_audiomodify(kev, kn)
    }

    fn process(kn: &Knote<G>, kev: Option<&mut Kevent>) -> bool {
        filt_audioprocess(kn, kev)
    }
}

impl<G: ProcGlue> Filter<G> for AudioCtlRead {
    const FLAGS: i32 = FILTEROP_ISFD | FILTEROP_MPSAFE;

    /// `filt_audioctlrdetach`.
    fn detach(kn: &Knote<G>) {
        let sc = kn_audio(kn);
        let mut lk = AUDIO_LOCK.lock();
        sc.mix_klist.remove_locked(&mut lk, kn);
    }

    /// `filt_audioctlread`: readable when the mixer is open with events pending.
    fn event(kn: &Knote<G>, _hint: i64) -> bool {
        kassert!(AUDIO_LOCK.owned());
        kn_audio(kn).mix_ready.load(Ordering::Relaxed)
    }

    fn modify(kev: &mut Kevent, kn: &Knote<G>) -> bool {
        filt_audiomodify(kev, kn)
    }

    fn process(kn: &Knote<G>, kev: Option<&mut Kevent>) -> bool {
        filt_audioprocess(kn, kev)
    }
}

/// `wskbd_initmute`: the index of the `mute` control on `vol`'s list, -1 if none.
fn wskbd_initmute(ops: &dyn AudioHw, vol: &MixerDevinfo) -> i32 {
    let mut mi = Box::new(MixerDevinfo::zeroed());
    mi.index = vol.next;
    while mi.index != -1 {
        if ops.query_devinfo(&mut mi).is_err() {
            break;
        }
        if name_is(&mi.label.name, AudioNmute) {
            return mi.index;
        }
        mi.index = mi.next;
    }
    -1
}

/// `wskbd_initvol`: the value control `dn` of class `cn`, if the driver has one.
fn wskbd_initvol(ops: &dyn AudioHw, cn: &[u8], dn: &[u8]) -> Option<WskbdVol> {
    let mut dev = Box::new(MixerDevinfo::zeroed());
    let mut cls = Box::new(MixerDevinfo::zeroed());
    dev.index = 0;
    loop {
        if ops.query_devinfo(&mut dev).is_err() {
            return None;
        }
        if dev.type_ == AUDIO_MIXER_VALUE {
            cls.index = dev.mixer_class;
            if ops.query_devinfo(&mut cls).is_ok()
                && name_is(&cls.label.name, cn)
                && name_is(&dev.label.name, dn)
            {
                let v = dev.un.v();
                return Some(WskbdVol {
                    val: dev.index,
                    mute: wskbd_initmute(ops, &dev),
                    step: if v.delta > 8 { v.delta } else { 8 },
                    nch: v.num_channels,
                    val_pending: 0,
                    mute_pending: 0,
                });
            }
        }
        dev.index += 1;
    }
}

/// `wskbd_mixer_init`: the controls the volume keys drive, the speaker's and the
/// microphone's, by the C's lists of well-known names.
fn wskbd_mixer_init(ops: &dyn AudioHw) -> (WskbdVol, WskbdVol) {
    let spkr_names: [(&[u8], &[u8]); 4] = [
        (AudioCoutputs, AudioNmaster),
        (AudioCinputs, AudioNdac),
        (AudioCoutputs, AudioNdac),
        (AudioCoutputs, AudioNoutput),
    ];
    let mic_names: [(&[u8], &[u8]); 5] = [
        (AudioCrecord, AudioNrecord),
        (AudioCrecord, AudioNvolume),
        (AudioCinputs, AudioNrecord),
        (AudioCinputs, AudioNvolume),
        (AudioCinputs, AudioNinput),
    ];
    let find = |names: &[(&[u8], &[u8])]| {
        names
            .iter()
            .find_map(|&(cn, dn)| wskbd_initvol(ops, cn, dn))
            .unwrap_or(WskbdVol::none())
    };
    (find(&spkr_names), find(&mic_names))
}

/// `wskbd_mixer_update`: applies the pending mute and volume changes of the speaker
/// (`out`) or the microphone, with the lock dropped around the driver's ports.
fn wskbd_mixer_update<G: ProcGlue>(sc: &AudioSoftc<G>, hw: &Hw, out: bool) {
    let (vol, val_pending, mute_pending) = {
        let mut lk = AUDIO_LOCK.lock();
        let st = sc.st.get_mut(&mut lk);
        if st.dying {
            return;
        }
        let v = if out { &mut st.spkr } else { &mut st.mic };
        let val = core::mem::take(&mut v.val_pending);
        let mute = core::mem::take(&mut v.mute_pending);
        (*v, val, mute)
    };

    let mut ctrl = MixerCtrl {
        dev: 0,
        type_: 0,
        un: MixerCtrlUn::zeroed(),
    };
    if vol.mute >= 0 && mute_pending != 0 {
        ctrl.dev = vol.mute;
        ctrl.type_ = AUDIO_MIXER_ENUM;
        if hw.ops.get_port(&mut ctrl).is_err() {
            return;
        }
        match mute_pending {
            WSKBD_MUTE_TOGGLE => ctrl.un.set_ord(i32::from(ctrl.un.ord() == 0)),
            WSKBD_MUTE_DISABLE => ctrl.un.set_ord(0),
            WSKBD_MUTE_ENABLE => ctrl.un.set_ord(1),
            _ => {}
        }
        if hw.ops.set_port(&mut ctrl).is_err() {
            return;
        }
        audio_event(sc, vol.mute);
    }
    if vol.val >= 0 && val_pending != 0 {
        ctrl.dev = vol.val;
        ctrl.type_ = AUDIO_MIXER_VALUE;
        ctrl.un.set_value(&MixerLevel {
            num_channels: vol.nch,
            level: [0; 8],
        });
        if hw.ops.get_port(&mut ctrl).is_err() {
            return;
        }
        let mut lv = ctrl.un.value();
        // B6: at most the levels a `mixer_ctrl` holds.
        let nch = usize::try_from(vol.nch).unwrap_or(0).min(lv.level.len());
        for l in &mut lv.level[..nch] {
            let gain = i32::from(*l).wrapping_add(vol.step.wrapping_mul(val_pending));
            *l = gain.clamp(AUDIO_MIN_GAIN, AUDIO_MAX_GAIN) as u8;
        }
        ctrl.un.set_value(&lv);
        if hw.ops.set_port(&mut ctrl).is_err() {
            return;
        }
        audio_event(sc, vol.val);
    }
}

/// `wskbd_mixer_cb`: the task of the volume keys, on the softc's handle.
fn wskbd_mixer_cb<G: ProcGlue>(arg: &AnyArc) {
    let Some(sc) = arg.downcast_ref::<AudioSoftc<G>>() else {
        return;
    };
    let Some(hw) = sc.hw.get() else {
        return;
    };
    wskbd_mixer_update(sc, hw, true);
    wskbd_mixer_update(sc, hw, false);
}

/// Enters the unit `unit` in the volume keys' table, which grows with the lock dropped.
fn keys_register(unit: i32, cookie: usize, sc: AnyArc) {
    let Ok(u) = usize::try_from(unit) else {
        return;
    };
    let mut sc = Some(sc);
    loop {
        {
            let mut lk = AUDIO_LOCK.lock();
            let t = AUDIO_KEYS.get_mut(&mut lk);
            if let Some(slot) = t.as_deref_mut().and_then(|a| a.get_mut(u)) {
                *slot = sc.take().map(|a| (cookie, a));
                return;
            }
        }
        let Some(mut new) = MArray::new(M_DEVBUF, M_WAITOK, u + 1, |_| None) else {
            kpanic(format_args!("audio: no memory for the volume keys' table"));
        };
        let old = {
            let mut lk = AUDIO_LOCK.lock();
            let t = AUDIO_KEYS.get_mut(&mut lk);
            let len = t.as_deref().map_or(0, <[_]>::len);
            if len < new.len() {
                if let Some(old) = t.as_deref_mut() {
                    for (d, s) in new.iter_mut().zip(old.iter_mut()) {
                        *d = s.take();
                    }
                }
                t.replace(new)
            } else {
                Some(new)
            }
        };
        // Emptied (its handles moved) or not needed: freed with the lock dropped.
        drop(old);
    }
}

/// Removes the unit `unit` from the volume keys' table if the softc there is `sc`.
fn keys_unregister(unit: i32, sc: &AnyArc) {
    let old = {
        let mut lk = AUDIO_LOCK.lock();
        let slot = usize::try_from(unit)
            .ok()
            .and_then(|u| AUDIO_KEYS.get_mut(&mut lk).as_deref_mut()?.get_mut(u));
        match slot {
            Some(s) if s.as_ref().is_some_and(|(_, a)| AnyArc::ptr_eq(a, sc)) => s.take(),
            _ => None,
        }
    };
    // The handle dropped with the lock released.
    drop(old);
}

/// The volume keys' common part: the unit `unit` picks in the table, its pending words
/// changed by `f` and its task queued, all under [`AUDIO_LOCK`] (wskbd(4) calls it from the
/// keyboard's interrupt; `IPL_AUDIO` covers the C's `spltty`). `ENODEV` without that unit.
fn volume_key<G: ProcGlue>(
    out: i64,
    unit: impl FnOnce(&[Option<(usize, AnyArc)>]) -> usize,
    f: impl FnOnce(&mut WskbdVol),
) -> Result<(), Errno> {
    let mut lk = AUDIO_LOCK.lock();
    let arc = {
        let t = AUDIO_KEYS.get(&lk).as_deref().unwrap_or(&[]);
        t.get(unit(t))
            .and_then(Option::as_ref)
            .map(|(_, a)| a.clone())
    };
    // The C's `device_lookup` reference (`device_ref`, an atomic increment, as this clone):
    // a borrow of the table's handle cannot outlive the guard's shared use while `st` is
    // borrowed mutably under the same guard. The table keeps a handle under this lock:
    // this one is never the last.
    let arc = arc.ok_or(Errno::ENODEV)?;
    let sc = arc.downcast_ref::<AudioSoftc<G>>().ok_or(Errno::ENODEV)?;
    {
        let st = sc.st.get_mut(&mut lk);
        f(if out != 0 { &mut st.spkr } else { &mut st.mic });
    }
    if let Some(t) = sc.wskbd_task.get() {
        let _ = task_add(&SYSTQ, t.as_pin());
    }
    Ok(())
}

/// `wskbd_set_mixermute`: mutes (`mute`) or unmutes the speaker (`out`) or the microphone
/// of audio0.
pub fn wskbd_set_mixermute<G: ProcGlue>(mute: i64, out: i64) -> Result<(), Errno> {
    volume_key::<G>(
        out,
        |_| 0,
        |vol| {
            vol.mute_pending = if mute != 0 {
                WSKBD_MUTE_ENABLE
            } else {
                WSKBD_MUTE_DISABLE
            };
        },
    )
}

/// `wskbd_set_mixervolume_dev`: the volume of the audio device of wskbd(4)'s `cookie`,
/// otherwise of audio0, stepped by `dir` (-1, 1; 0 toggles the mute).
pub fn wskbd_set_mixervolume_dev<G: ProcGlue>(
    cookie: usize,
    dir: i64,
    out: i64,
) -> Result<(), Errno> {
    let unit = move |t: &[Option<(usize, AnyArc)>]| {
        t.iter()
            .position(|e| e.as_ref().is_some_and(|(c, _)| *c == cookie))
            .unwrap_or(0)
    };
    volume_key::<G>(out, unit, move |vol| mixervolume(vol, dir))
}

/// `wskbd_set_mixervolume`: as [`wskbd_set_mixervolume_dev`], on audio0.
pub fn wskbd_set_mixervolume<G: ProcGlue>(dir: i64, out: i64) -> Result<(), Errno> {
    wskbd_set_mixervolume_unit::<G>(0, dir, out)
}

/// `wskbd_set_mixervolume_unit`: as [`wskbd_set_mixervolume_dev`], on unit `unit`.
pub fn wskbd_set_mixervolume_unit<G: ProcGlue>(unit: i32, dir: i64, out: i64) -> Result<(), Errno> {
    let u = usize::try_from(unit).map_err(|_| Errno::ENODEV)?;
    volume_key::<G>(out, move |_| u, move |vol| mixervolume(vol, dir))
}

/// The pending words of one key: `dir` 0 toggles the mute, otherwise steps the volume.
fn mixervolume(vol: &mut WskbdVol, dir: i64) {
    if dir == 0 {
        vol.mute_pending ^= WSKBD_MUTE_TOGGLE;
    } else {
        vol.val_pending = vol.val_pending.wrapping_add(dir as i32);
    }
}

/// `audio_kbdcontrol_enable == 1`: the volume keys drive the mixer (`kern.audio.kbdcontrol`).
pub fn kbdcontrol_enabled() -> bool {
    AUDIO_KBDCONTROL_ENABLE.load(Ordering::Relaxed) == 1
}

/// `kern.audio` (`sysctl_audio`, kern_sysctl.c): `kern.audio.record` and
/// `kern.audio.kbdcontrol`; a [`SysctlNode`] of `kern`'s table.
pub struct AudioNode;

impl SysctlNode for AudioNode {
    fn sysctl(&self, name: &[i32], req: &mut SysctlReq<'_>) -> Result<(), Errno> {
        let [n] = *name else {
            return Err(Errno::ENOTDIR);
        };
        let intptr = match n {
            KERN_AUDIO_RECORD => &AUDIO_RECORD_ENABLE,
            KERN_AUDIO_KBDCONTROL => &AUDIO_KBDCONTROL_ENABLE,
            _ => return Err(Errno::ENOENT),
        };
        int(req, intptr)
    }
}

/// `audio_cd` with `audio_ca`: the driver of `audio* at <hardware driver>?`, its softc
/// generic over the glue `G` the switch entries run under.
pub struct Audio<G>(PhantomData<fn() -> G>);

impl<G: ProcGlue> Driver for Audio<G> {
    const NAME: &'static [u8] = b"audio";
    const CLASS: Devclass = DV_DULL;
    type Bus = AudioBus;
    type Softc = AudioSoftc<G>;
    fn units() -> &'static UnitTable {
        &AUDIO_UNITS
    }
    fn softc(id: &Ident<'_>) -> AudioSoftc<G> {
        AudioSoftc::new(*id.xname)
    }
    fn probe(_parent: Option<&DevRef>, _m: &Match, args: &AudioArgs) -> i32 {
        audio_match(args)
    }
    fn attach(_parent: Option<&DevRef>, dev: &DevRef, sc: &AudioSoftc<G>, args: &AudioArgs) {
        audio_attach(dev, sc, args);
    }
    fn detach(dev: &DevRef, sc: &AudioSoftc<G>, _flags: i32) -> Result<(), Errno> {
        audio_detach(dev, sc);
        Ok(())
    }
    fn activate(dev: &DevRef, sc: &AudioSoftc<G>, act: i32) -> Option<Result<(), Errno>> {
        audio_activate(dev, sc, act);
        Some(Ok(()))
    }
}

/// `audio_match`.
fn audio_match(args: &AudioArgs) -> i32 {
    i32::from(args.type_ == AUDIODEV_TYPE_AUDIO)
}

/// `audio_attach`: the driver's object made, the rings allocated, the defaults set and the
/// mixer's state prepared. A failure leaves the device without a driver (`ENXIO` to open).
fn audio_attach<G: ProcGlue>(dev: &DevRef, sc: &AudioSoftc<G>, args: &AudioArgs) {
    printf(format_args!("\n"));

    let ops = (args.hw)(dev);
    let caps = ops.caps();

    #[cfg(feature = "diagnostic")]
    if !caps.intersects(HwCaps::START_OUTPUT | HwCaps::TRIGGER_OUTPUT)
        || !caps.intersects(HwCaps::START_INPUT | HwCaps::TRIGGER_INPUT)
    {
        printf(format_args!("{}: missing method\n", sc.name()));
        return;
    }

    let (spkr, mic) = wskbd_mixer_init(&*ops);

    let Ok(play) = audio_buf_init(&*ops, caps, AUMODE_PLAY) else {
        printf(format_args!(
            "{}: could not allocate play buffer\n",
            sc.name()
        ));
        return;
    };
    let Ok(rec) = audio_buf_init(&*ops, caps, AUMODE_RECORD) else {
        drop(play);
        printf(format_args!(
            "{}: could not allocate record buffer\n",
            sc.name()
        ));
        return;
    };

    // allocate an array of mixer_ctrl structures to save the mixer state and prefill them.
    let mut mi = Box::new(MixerDevinfo::zeroed());
    mi.index = 0;
    while ops.query_devinfo(&mut mi).is_ok() {
        mi.index += 1;
    }
    let mix_nent = mi.index;
    let n = usize::try_from(mix_nent).unwrap_or(0);
    let zero = MixerCtrl {
        dev: 0,
        type_: 0,
        un: MixerCtrlUn::zeroed(),
    };
    let (Some(mut ents), Some(evbuf)) = (
        MArray::new(M_DEVBUF, M_WAITOK, n, |_| zero),
        MArray::new(M_DEVBUF, M_WAITOK, n, |_| MixerEv::default()),
    ) else {
        kpanic(format_args!("{}: no memory for the mixer", sc.name()));
    };
    mi.index = 0;
    for ent in ents.iter_mut() {
        if ops.query_devinfo(&mut mi).is_err() {
            break;
        }
        if mi.type_ == AUDIO_MIXER_VALUE {
            ent.un.set_value(&MixerLevel {
                num_channels: mi.un.v().num_channels,
                level: [0; 8],
            });
        }
        if matches!(
            mi.type_,
            AUDIO_MIXER_VALUE | AUDIO_MIXER_SET | AUDIO_MIXER_ENUM
        ) {
            ent.dev = mi.index;
            ent.type_ = mi.type_;
        }
        mi.index += 1;
    }
    drop(mi);

    // the volume keys' task, on the softc's handle until detach
    let Some(task) = MBox::new(M_DEVBUF, M_WAITOK, Task::unset()) else {
        kpanic(format_args!("{}: no memory for the volume keys", sc.name()));
    };
    task.set_shared(wskbd_mixer_cb::<G>, dev.softc().clone());
    let _ = sc.wskbd_task.set(task);

    {
        let mut lk = AUDIO_LOCK.lock();
        let st = sc.st.get_mut(&mut lk);
        st.play.mem = Some(play.0);
        st.play.datalen = play.1;
        st.rec.mem = Some(rec.0);
        st.rec.datalen = rec.1;

        // set defaults
        st.par.defaults();
        st.play.pos = 0;
        st.play.xrun = 0;
        st.rec.pos = 0;
        st.rec.xrun = 0;
        st.record_enable = MIXER_RECORD_ENABLE_SYSCTL;
        st.spkr = spkr;
        st.mic = mic;
        st.mix_ents = Some(ents);
        st.mix_evbuf = Some(evbuf);
    }
    let _ = sc.hw.set(Hw {
        ops,
        caps,
        mix_nent,
    });
    keys_register(dev.unit(), args.cookie, dev.softc().clone());
}

/// `audio_activate`: `DVACT_QUIESCE` stops the transfers and saves the mixer,
/// `DVACT_WAKEUP` restores it and restarts them.
fn audio_activate<G: ProcGlue>(dev: &DevRef, sc: &AudioSoftc<G>, act: i32) {
    let Some(au) = Au::<G>::of(dev) else {
        return;
    };
    let ports = |save: bool| {
        let ents = sc.st.get_mut(&mut AUDIO_LOCK.lock()).mix_ents.take();
        if let Some(mut ents) = ents {
            for e in ents.iter_mut() {
                let _ = if save {
                    au.hw.ops.get_port(e)
                } else {
                    au.hw.ops.set_port(e)
                };
            }
            sc.st.get_mut(&mut AUDIO_LOCK.lock()).mix_ents = Some(ents);
        }
    };
    match act {
        DVACT_QUIESCE => {
            // good drivers run play and rec handlers in a single interrupt: under the lock
            // both see the same quiesce value
            let (mode, active) = {
                let mut lk = AUDIO_LOCK.lock();
                let st = sc.st.get_mut(&mut lk);
                st.quiesce = true;
                sc.quiescing.store(true, Ordering::Relaxed);
                (st.mode, st.active)
            };

            // once quiesce is set, interrupts may occur, but counters are not advanced and
            // consequently processes keep sleeping.
            if mode != 0 && active {
                let _ = au.stop_do(true);
            }

            // save mixer state
            ports(true);
        }
        DVACT_WAKEUP => {
            // restore mixer state
            ports(false);

            // keep buffer usage the same, but set start pointer to the beginning of the
            // buffer.
            let (mode, active) = {
                let mut lk = AUDIO_LOCK.lock();
                let st = sc.st.get_mut(&mut lk);
                st.quiesce = false;
                sc.quiescing.store(false, Ordering::Relaxed);
                (st.mode, st.active)
            };
            wakeup(sc.chan(CH_QUIESCE));

            if mode != 0 {
                if au.setpar().is_err() {
                    return;
                }
                {
                    let mut lk = AUDIO_LOCK.lock();
                    let st = sc.st.get_mut(&mut lk);
                    if mode & AUMODE_PLAY != 0 {
                        st.play.start = 0;
                    }
                    if mode & AUMODE_RECORD != 0 {
                        st.rec.start = st.rec.ulen.saturating_sub(st.rec.used);
                    }
                }
                if mode & AUMODE_PLAY != 0 {
                    fill_ring(sc, true);
                }
                if mode & AUMODE_RECORD != 0 {
                    fill_ring(sc, false);
                }
                if active {
                    let _ = au.start_do();
                }
            }
        }
        _ => {}
    }
}

/// `audio_detach`: the vnodes revoked, the transfers halted, the sleepers woken (they find
/// `EIO`) and the rings and the mixer's arrays freed.
fn audio_detach<G: ProcGlue>(dev: &DevRef, sc: &AudioSoftc<G>) {
    sc.st.get_mut(&mut AUDIO_LOCK.lock()).dying = true;
    wakeup(sc.chan(CH_QUIESCE));

    // B9: the volume keys reach the unit no more, and their task has run its last.
    keys_unregister(dev.unit(), dev.softc());
    if let Some(t) = sc.wskbd_task.get() {
        taskq_del_barrier(&SYSTQ, t);
        t.clear();
    }

    // Nuke the vnodes for any open instances, calls close but as close uses device_lookup,
    // it returns ENXIO and does nothing. B8: only with an audio row in the switch.
    if let Some(maj) = chr_major_of::<G, AudioDev<G>>() {
        let mn = dev.unit() as u32;
        vdevgone::<G>(maj, mn | AUDIO_DEV_AUDIO, mn | AUDIO_DEV_AUDIO, VCHR);
        vdevgone::<G>(maj, mn | AUDIO_DEV_AUDIOCTL, mn | AUDIO_DEV_AUDIOCTL, VCHR);
    }

    // The close() method did nothing, quickly halt DMA (normally parent is already gone,
    // and code below is no-op), and wake-up user-land blocked in read/write/ioctl, which
    // return EIO.
    if let Some(au) = Au::<G>::of(dev) {
        let (mode, active) = {
            let lk = AUDIO_LOCK.lock();
            let st = sc.st.get(&lk);
            (st.mode, st.active)
        };
        if mode != 0 {
            if active {
                wakeup(sc.chan(CH_PLAY));
                wakeup(sc.chan(CH_REC));
                let _ = au.stop(false);
            }
            au.hw.ops.close();
            sc.st.get_mut(&mut AUDIO_LOCK.lock()).mode = 0;
        }
    }
    if sc.st.get(&AUDIO_LOCK.lock()).mix_isopen {
        wakeup(sc.chan(CH_MIX));
    }
    sc.play_klist.invalidate_with(|| AUDIO_LOCK.lock());
    sc.rec_klist.invalidate_with(|| AUDIO_LOCK.lock());
    sc.mix_klist.invalidate_with(|| AUDIO_LOCK.lock());

    // free resources, with the lock dropped
    let freed = {
        let mut lk = AUDIO_LOCK.lock();
        let st = sc.st.get_mut(&mut lk);
        (
            st.mix_evbuf.take(),
            st.mix_ents.take(),
            st.play.mem.take(),
            st.play.bounce.take(),
            st.rec.mem.take(),
            st.rec.bounce.take(),
        )
    };
    drop(freed);
}

/// `audio_submatch`: only audio(4) attaches through [`audio_attach_mi`].
fn audio_submatch(_parent: Option<&DevRef>, m: &Match, _aux: &Aux<'_>) -> i32 {
    i32::from(m.row().driver().name() == b"audio")
}

/// `audio_attach_mi`: attaches an audio(4) device to the hardware driver `parent`, whose
/// object for it `hw` makes, its wskbd(4) cookie `cookie`.
pub fn audio_attach_mi(
    parent: &DevRef,
    hw: fn(&DevRef) -> Box<dyn AudioHw>,
    cookie: usize,
) -> Option<DevRef> {
    let args = AudioArgs {
        type_: AUDIODEV_TYPE_AUDIO,
        hw,
        cookie,
    };

    // attach this driver to the caller (hardware driver), this checks the kernel config and
    // possibly calls audio_attach()
    config_found_sm(
        parent,
        &Aux::Typed(&args),
        Some(&audioprint),
        Some(&audio_submatch),
    )
}

/// `audioprint`.
pub fn audioprint(aux: &Aux<'_>, pnp: Option<&[u8]>) -> i32 {
    if let Some(pnp) = pnp {
        let ty = aux.downcast_ref::<AudioArgs>().map_or(-1, |a| a.type_);
        let name = match ty {
            AUDIODEV_TYPE_AUDIO => "audio",
            AUDIODEV_TYPE_OPL => "opl",
            AUDIODEV_TYPE_MPU => "mpu",
            _ => kpanic(format_args!("audioprint: unknown type {ty}")),
        };
        printf(format_args!("{name} at {}", Str(pnp)));
    }
    UNCONF
}

/// Host tests: forgets the volume keys' table, whose handles are an earlier test's softcs
/// (its memory, when a test of `bsd`'s gives each test fresh kernel memory, its
/// `setup_real_memory`): never dropped, as their tasks would be queued from it. Called by
/// audio(4)'s tests, by wskbd(4)'s tests that press a volume key and by `bsd`'s
/// `setup_real_memory`.
#[cfg(any(test, feature = "doubles"))]
pub fn audio_test_reset() {
    let mut lk = AUDIO_LOCK.lock();
    if let Some(t) = AUDIO_KEYS.get_mut(&mut lk).take() {
        core::mem::forget(t);
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // Host tests of audio(4) over a fake hardware driver: the ring's arithmetic and the
    // parameters' negotiation against the C's numbers, then units attached through
    // autoconfiguration (its tests' machine) and driven through the switch entries: the
    // automatic start, the block call-backs, the bounce chunks, the C's bugs fixed or closed
    // by the shape (B1 to B4 and B6 to B13, each by a test that fails in the C's order), the
    // mixer with its own `record` class, the three knote filters,
    // quiesce and wakeup, detach, the volume keys and `kern.audio`.

    use std::cell::Cell;
    use std::sync::Mutex;
    use std::vec::Vec;

    use super::*;
    use crate::dev::autoconf::config_attach;
    use crate::dev::autoconf::config_detach;
    use crate::dev::autoconf::tests::{row_loc, setup_root};
    use crate::dev::device::{FSTATE_NOTFOUND, Typed};
    use crate::dev::pv::virtio::test_node;
    use crate::file::event::tests::{Kg, T, new_kqueue, setup, thread_of};
    use crate::file::event::{test_knote, test_knote_drop};
    use hal::mem::pod::{at, put};
    use sysdefs::base::types::makedev;
    use sysdefs::dev::audioio::MixerCtrlUn;

    type Sc = AudioSoftc<Kg>;

    static DRIVER: Typed<Audio<Kg>> = Typed::NEW;

    /// The minor of `/dev/audioctlN`.
    const CTL: u32 = AUDIO_DEV_AUDIOCTL;

    /// What the fake driver does and what it was asked.
    struct FakeState {
        /// The optional members it fills.
        caps: HwCaps,
        /// `(method, argument)` in call order.
        calls: Mutex<Vec<(&'static str, usize)>>,
        /// `start_output` fails.
        fail_play: bool,
        /// `set_blksz`'s answer.
        blksz: u32,
        /// `round_blocksize(1)`'s answer.
        rbs: i32,
        /// The hardware's encoding is mu-law.
        ulaw: bool,
        /// `outputs.master`'s two levels.
        level: Mutex<[u8; 2]>,
        /// `outputs.mute`.
        mute: AtomicI32,
        /// `outputs.master`'s channel count (its levels past the second read as 0).
        nch: i32,
        /// What the method of that name runs first, once: another thread's work while the
        /// driver sleeps there (a detach).
        hook: Mutex<Option<(&'static str, Box<dyn FnOnce() + Send>)>>,
    }

    impl FakeState {
        fn new(caps: HwCaps) -> &'static Self {
            Self::make(caps, |_| {})
        }

        /// A fake with `caps`, its settings changed by `f`.
        fn make(caps: HwCaps, f: impl FnOnce(&mut Self)) -> &'static Self {
            let mut s = Self {
                caps,
                calls: Mutex::new(Vec::new()),
                fail_play: false,
                blksz: 0,
                rbs: 1,
                ulaw: false,
                level: Mutex::new([100, 100]),
                mute: AtomicI32::new(0),
                nch: 2,
                hook: Mutex::new(None),
            };
            f(&mut s);
            Box::leak(Box::new(s))
        }

        fn log(&self, m: &'static str, a: usize) {
            self.calls.lock().unwrap().push((m, a));
        }

        /// `f` run by the next call of the method `m`, before it does anything.
        fn on(&self, m: &'static str, f: impl FnOnce() + Send + 'static) {
            *self.hook.lock().unwrap() = Some((m, Box::new(f)));
        }

        /// Runs the hook of `m`, if one is set.
        fn fire(&self, m: &str) {
            let h = {
                let mut g = self.hook.lock().unwrap();
                if g.as_ref().is_some_and(|h| h.0 == m) {
                    g.take()
                } else {
                    None
                }
            };
            if let Some((_, f)) = h {
                f();
            }
        }

        /// How many times `m` was called.
        fn count(&self, m: &str) -> usize {
            self.calls
                .lock()
                .unwrap()
                .iter()
                .filter(|c| c.0 == m)
                .count()
        }

        /// The arguments of the calls of `m`.
        fn args(&self, m: &str) -> Vec<usize> {
            self.calls
                .lock()
                .unwrap()
                .iter()
                .filter(|c| c.0 == m)
                .map(|c| c.1)
                .collect()
        }
    }

    std::thread_local! {
        /// The state the next fake driver reports to (`AudioArgs::hw` is a `fn`).
        static NEXT: Cell<Option<&'static FakeState>> = const { Cell::new(None) };
    }

    struct FakeOps(&'static FakeState);

    /// The fake's mixer: `outputs` (a class), `outputs.master` (two channels, its mute
    /// next) and `outputs.mute`.
    const CONTROLS: [(&[u8], i32, i32, i32); 3] = [
        (b"outputs", AUDIO_MIXER_CLASS, -1, -1),
        (b"master", AUDIO_MIXER_VALUE, 0, 2),
        (b"mute", AUDIO_MIXER_ENUM, 0, -1),
    ];

    impl AudioHw for FakeOps {
        fn caps(&self) -> HwCaps {
            self.0.caps
        }
        fn open(&self, flags: i32) -> Result<(), Errno> {
            self.0.fire("open");
            self.0.log("open", flags as usize);
            Ok(())
        }
        fn close(&self) {
            self.0.log("close", 0);
        }
        fn set_params(
            &self,
            _setmode: i32,
            _usemode: i32,
            p: &mut AudioParams,
            r: &mut AudioParams,
        ) -> Result<(), Errno> {
            self.0.log("set_params", 0);
            if self.0.ulaw {
                for a in [p, r] {
                    a.encoding = AUDIO_ENCODING_ULAW;
                    a.precision = 8;
                    a.bps = 1;
                }
            }
            Ok(())
        }
        fn round_blocksize(&self, blk: i32) -> i32 {
            if blk == 1 { self.0.rbs } else { blk }
        }
        fn start_output(
            &self,
            off: usize,
            _blksz: usize,
            _intr: &BlockIntr,
            _lk: &mut AudioGuard<'_>,
        ) -> Result<(), Errno> {
            self.0.log("start_output", off);
            if self.0.fail_play {
                return Err(Errno::EIO);
            }
            Ok(())
        }
        fn start_input(
            &self,
            off: usize,
            _blksz: usize,
            _intr: &BlockIntr,
            _lk: &mut AudioGuard<'_>,
        ) -> Result<(), Errno> {
            self.0.log("start_input", off);
            Ok(())
        }
        fn trigger_output(
            &self,
            len: usize,
            _blksz: usize,
            _intr: BlockIntr,
            _par: &AudioParams,
        ) -> Result<(), Errno> {
            self.0.fire("trigger_output");
            self.0.log("trigger_output", len);
            Ok(())
        }
        fn trigger_input(
            &self,
            len: usize,
            _blksz: usize,
            _intr: BlockIntr,
            _par: &AudioParams,
        ) -> Result<(), Errno> {
            self.0.log("trigger_input", len);
            Ok(())
        }
        fn halt_output(&self) -> Result<(), Errno> {
            self.0.fire("halt_output");
            self.0.log("halt_output", 0);
            Ok(())
        }
        fn halt_input(&self) -> Result<(), Errno> {
            self.0.log("halt_input", 0);
            Ok(())
        }
        fn set_port(&self, c: &mut MixerCtrl) -> Result<(), Errno> {
            self.0.fire("set_port");
            self.0.log("set_port", c.dev as usize);
            match c.dev {
                1 => {
                    let v = c.un.value();
                    self.0.level.lock().unwrap().copy_from_slice(&v.level[..2]);
                }
                2 => self.0.mute.store(c.un.ord(), Ordering::Relaxed),
                _ => return Err(Errno::EINVAL),
            }
            Ok(())
        }
        fn get_port(&self, c: &mut MixerCtrl) -> Result<(), Errno> {
            self.0.log("get_port", c.dev as usize);
            match c.dev {
                1 => {
                    let mut level = [0; 8];
                    level[..2].copy_from_slice(&*self.0.level.lock().unwrap());
                    c.un.set_value(&MixerLevel {
                        num_channels: self.0.nch,
                        level,
                    });
                }
                2 => c.un.set_ord(self.0.mute.load(Ordering::Relaxed)),
                _ => return Err(Errno::EINVAL),
            }
            Ok(())
        }
        fn query_devinfo(&self, d: &mut MixerDevinfo) -> Result<(), Errno> {
            let i = usize::try_from(d.index).map_err(|_| Errno::ENXIO)?;
            let &(name, type_, class, next) = CONTROLS.get(i).ok_or(Errno::ENXIO)?;
            d.label.name = [0; MAX_AUDIO_DEV_LEN];
            strlcpy(&mut d.label.name, name);
            d.type_ = type_;
            d.mixer_class = class;
            d.next = next;
            d.prev = -1;
            if type_ == AUDIO_MIXER_VALUE {
                let mut v = d.un.v();
                v.num_channels = self.0.nch;
                v.delta = 4;
                d.un.set_v(&v);
            }
            Ok(())
        }
        fn set_blksz(
            &self,
            _mode: i32,
            _p: &mut AudioParams,
            _r: &mut AudioParams,
            blksz: u32,
        ) -> u32 {
            self.0.log("set_blksz", blksz as usize);
            self.0.blksz
        }
        fn copy_output(&self, todo: usize) {
            self.0.log("copy_output", todo);
        }
        fn commit_settings(&self) -> Result<(), Errno> {
            self.0.log("commit_settings", 0);
            Ok(())
        }
        fn underrun(&self, _lk: &mut AudioGuard<'_>) {
            self.0.log("underrun", 0);
        }
    }

    fn fake_hw(_dev: &DevRef) -> Box<dyn AudioHw> {
        Box::new(FakeOps(NEXT.with(Cell::get).unwrap()))
    }

    /// The default fake's members: blocks started one at a time.
    fn caps() -> HwCaps {
        HwCaps::START_OUTPUT | HwCaps::START_INPUT
    }

    /// An attached unit.
    struct Unit {
        dev: DevRef,
    }

    impl Unit {
        fn sc(&self) -> &Sc {
            self.dev.softc().downcast_ref::<Sc>().unwrap()
        }
        /// A copy of a word of its state.
        fn st<R>(&self, f: impl FnOnce(&State) -> R) -> R {
            let lk = AUDIO_LOCK.lock();
            f(self.sc().st.get(&lk))
        }
        /// Its state changed by `f`, as the hardware or another thread would.
        fn st_mut<R>(&self, f: impl FnOnce(&mut State) -> R) -> R {
            let mut lk = AUDIO_LOCK.lock();
            f(self.sc().st.get_mut(&mut lk))
        }
        /// The device number of its minor `kind` (0 or [`CTL`]).
        fn dev_t(&self, kind: u32) -> Dev {
            makedev(42, kind | self.dev.unit() as u32)
        }
        /// One play block consumed, as the driver's interrupt calls it.
        fn pintr(&self) {
            let b = BlockIntr::new(audio_pintr::<Kg>, self.dev.softc().clone());
            b.block(&mut AUDIO_LOCK.lock());
        }
        /// One record block produced.
        fn rintr(&self) {
            let b = BlockIntr::new(audio_rintr::<Kg>, self.dev.softc().clone());
            b.block(&mut AUDIO_LOCK.lock());
        }
    }

    /// The machine (autoconf's tests' glue, the page system's lock held), the process tables
    /// with a root thread, the system queues running and the volume keys' table forgotten.
    fn machine() -> std::sync::MutexGuard<'static, ()> {
        let mem = setup_root(&DRIVER);
        let t = setup(9301);
        ROOT.with(|r| r.set(Some(t)));
        crate::base::task::taskq_init_once();
        audio_test_reset();
        mem
    }

    /// `audio<unit> at fake0` over `fake`, its cookie `cookie`.
    fn attach(unit: i16, fake: &'static FakeState, cookie: usize) -> Unit {
        NEXT.with(|n| n.set(Some(fake)));
        let row = row_loc(&DRIVER, &[], &[], unit, FSTATE_NOTFOUND, 0);
        let parent = test_node(row, "fake0");
        let args = AudioArgs {
            type_: AUDIODEV_TYPE_AUDIO,
            hw: fake_hw,
            cookie,
        };
        let dev = config_attach(Some(&parent), Match::Row(row), &Aux::Typed(&args), None);
        Unit { dev }
    }

    /// A user buffer for `read(2)`/`write(2)`, faulting from byte `fault_at`.
    struct Buf {
        data: Vec<u8>,
        pos: usize,
        source: bool,
        fault_at: usize,
    }

    impl Buf {
        fn src(data: Vec<u8>) -> Self {
            Self {
                data,
                pos: 0,
                source: true,
                fault_at: usize::MAX,
            }
        }
        fn dst(n: usize) -> Self {
            Self {
                data: std::vec![0xaa; n],
                pos: 0,
                source: false,
                fault_at: usize::MAX,
            }
        }
    }

    impl UioMove for Buf {
        fn resid(&self) -> usize {
            self.data.len() - self.pos
        }
        fn uiomove(&mut self, buf: &mut [u8]) -> Result<(), Errno> {
            let n = buf.len().min(self.resid());
            if self.pos + n > self.fault_at {
                return Err(Errno::EFAULT);
            }
            let user = &mut self.data[self.pos..self.pos + n];
            if self.source {
                buf[..n].copy_from_slice(user);
            } else {
                user.copy_from_slice(&buf[..n]);
            }
            self.pos += n;
            Ok(())
        }
        fn nonblock(&self) -> bool {
            false
        }
        fn is_write(&self) -> bool {
            self.source
        }
        fn set_resid(&mut self, resid: usize) {
            self.pos = self.data.len().saturating_sub(resid);
        }
    }

    /// A user buffer whose first `uiomove` runs `f` first, with audio(4)'s lock dropped: the
    /// thread that runs while this one copies (another reader or writer, a detach).
    struct Hook<F: FnOnce()> {
        buf: Buf,
        f: Option<F>,
    }

    impl<F: FnOnce()> Hook<F> {
        fn new(buf: Buf, f: F) -> Self {
            Self { buf, f: Some(f) }
        }
    }

    impl<F: FnOnce()> UioMove for Hook<F> {
        fn resid(&self) -> usize {
            self.buf.resid()
        }
        fn uiomove(&mut self, buf: &mut [u8]) -> Result<(), Errno> {
            assert!(!AUDIO_LOCK.owned(), "uiomove under audio_lock");
            if let Some(f) = self.f.take() {
                f();
            }
            self.buf.uiomove(buf)
        }
        fn nonblock(&self) -> bool {
            self.buf.nonblock()
        }
        fn is_write(&self) -> bool {
            self.buf.is_write()
        }
        fn set_resid(&mut self, resid: usize) {
            self.buf.set_resid(resid);
        }
    }

    /// The ioctl `cmd` of `u`'s minor `kind` with the argument `v`, given back.
    fn ioctl<T: AbiPod>(u: &Unit, kind: u32, cmd: u64, p: T, v: &mut T) -> Result<(), Errno> {
        let t = thread_of_root();
        let mut data = std::vec![0u8; size_of::<T>()];
        assert!(put(&mut data, 0, &p));
        let r = audioioctl::<Kg>(u.dev_t(kind), cmd, &mut data, FREAD | FWRITE, t);
        *v = at(&data, 0).unwrap();
        r
    }

    std::thread_local! {
        /// The running test's root thread ([`machine`]'s).
        static ROOT: Cell<Option<T>> = const { Cell::new(None) };
    }

    /// The running test's thread of a root process.
    fn thread_of_root() -> T {
        ROOT.with(Cell::get).unwrap()
    }

    /// `AUDIO_STOP`: paused, so that `close` does not wait for the ring to play.
    fn stop(u: &Unit) {
        let mut s = AudioStatus::default();
        ioctl(u, 0, AUDIO_STOP, s, &mut s).unwrap();
    }

    #[test]
    fn the_ring_s_offsets_follow_the_c() {
        let mut b = AudioBuf::new();
        b.klen = 100;
        b.ulen = 60;
        assert_eq!(b.wgetblk(), (0, 60));
        b.wcommit(50);
        assert_eq!(b.rgetblk(), (0, 50));
        b.rdiscard(40);
        assert_eq!((b.start, b.used), (40, 10));
        // the writer's end wraps at klen, its room is ulen - used
        assert_eq!(b.wgetblk(), (50, 50));
        b.wcommit(50);
        assert_eq!(b.wgetblk(), (0, 0), "full");
        b.rdiscard(60);
        assert_eq!((b.start, b.used), (0, 0), "start wraps at klen");
        // a start past ulen (the play ring's klen is larger): the C's size_t difference
        b.start = 80;
        b.used = 10;
        assert_eq!(b.rgetblk(), (80, 10));
    }

    #[test]
    fn gcd_and_the_block_size_multiple() {
        for (a, b, g) in [
            (12, 18, 6),
            (7, 0, 7),
            (0, 5, 5),
            (17, 5, 1),
            (3840, 4096, 256),
        ] {
            assert_eq!(audio_gcd(a, b), g, "gcd({a}, {b})");
        }
        let p = AudioParams {
            bps: 2,
            channels: 2,
            ..AudioParams::default()
        };
        let r = AudioParams {
            bps: 2,
            channels: 3,
            ..AudioParams::default()
        };
        assert_eq!(audio_blksz_bytes(AUMODE_PLAY, &p, &r, 64), 16);
        assert_eq!(audio_blksz_bytes(AUMODE_RECORD, &p, &r, 64), 32);
        assert_eq!(
            audio_blksz_bytes(AUMODE_PLAY | AUMODE_RECORD, &p, &r, 64),
            32
        );
    }

    #[test]
    fn silence_is_the_middle_of_the_encoding() {
        let sil = |enc, bits, bps, msb, conv| {
            let mut p = Par::new();
            p.sw_enc = enc;
            p.bits = bits;
            p.bps = bps;
            p.msb = msb;
            p.conv = conv;
            audio_calc_sil(&mut p);
            p.silence[..bps as usize].to_vec()
        };
        assert_eq!(sil(AUDIO_ENCODING_SLINEAR_LE, 16, 2, 1, Conv::None), [0, 0]);
        assert_eq!(
            sil(AUDIO_ENCODING_ULINEAR_LE, 16, 2, 1, Conv::None),
            [0, 0x80]
        );
        assert_eq!(
            sil(AUDIO_ENCODING_ULINEAR_BE, 16, 2, 1, Conv::None),
            [0x80, 0]
        );
        assert_eq!(sil(AUDIO_ENCODING_ULINEAR_LE, 8, 1, 1, Conv::None), [0x80]);
        // 24 bits LSB-aligned in 4 bytes
        assert_eq!(
            sil(AUDIO_ENCODING_ULINEAR_LE, 24, 4, 0, Conv::None),
            [0, 0, 0x80, 0]
        );
        let mut mu = [0u8];
        slinear8_to_mulaw(&mut mu);
        assert_eq!(sil(AUDIO_ENCODING_SLINEAR_LE, 8, 1, 1, Conv::Mulaw8), mu);
    }

    #[test]
    fn setpar_negotiates_the_c_s_sizes_and_clamps() {
        let _m = machine();
        let u = attach(0, FakeState::new(caps()), 1);
        let hw = u.sc().hw.get().unwrap();
        let mut par = u.st(|st| st.par);
        let s = audio_setpar_par(
            hw,
            b"audio0",
            AUMODE_PLAY | AUMODE_RECORD,
            &mut par,
            (65536, 65536),
        )
        .unwrap();
        assert_eq!(par.round, 960);
        assert_eq!((par.pnblks, par.rnblks), (2, 17));
        assert_eq!(s.play, Some((3840, 7680, 65280)));
        assert_eq!(s.rec, Some((3840, 65280, 65280)));

        // out of range: clamped, an unknown encoding is signed little-endian
        par.rate = 1;
        par.pchan = 100;
        par.bits = 99;
        par.bps = 9;
        par.sw_enc = 0x77;
        let s = audio_setpar_par(hw, b"audio0", AUMODE_PLAY, &mut par, (65536, 65536)).unwrap();
        assert_eq!((par.rate, par.pchan, par.bits, par.bps), (4000, 64, 32, 4));
        assert_eq!(par.sw_enc, AUDIO_ENCODING_SLINEAR_LE);
        assert!(s.rec.is_none());
        // the minimum is a block of a millisecond, a multiple of the frame
        assert_eq!(par.round, 65536 / 2 / (64 * 4));
    }

    #[test]
    fn a_driver_s_block_size_is_bounded_and_a_zero_frame_is_einval() {
        let _m = machine();
        let fake = FakeState::new(caps() | HwCaps::SET_BLKSZ);
        let u = attach(0, fake, 1);
        let hw = u.sc().hw.get().unwrap();
        let mut par = u.st(|st| st.par);
        par.round = 100_000;
        // B7: the driver answers 0 frames: EINVAL, where the C divided by zero
        assert_eq!(
            audio_setpar_par(hw, b"audio0", AUMODE_PLAY, &mut par, (65536, 65536)).err(),
            Some(Errno::EINVAL)
        );
        // asked at most half the ring
        assert_eq!(fake.args("set_blksz"), [65536 / 2 / 4]);

        let fake = FakeState::make(caps() | HwCaps::ROUND_BLOCKSIZE, |f| f.rbs = 0);
        let u = attach(1, fake, 2);
        let hw = u.sc().hw.get().unwrap();
        let mut par = u.st(|st| st.par);
        assert_eq!(
            audio_setpar_par(hw, b"audio1", AUMODE_PLAY, &mut par, (65536, 65536)).err(),
            Some(Errno::ENODEV),
            "a block size multiplier of 0"
        );
    }

    #[test]
    fn writes_fill_the_ring_and_start_it_and_blocks_advance_it() {
        let _m = machine();
        let fake = FakeState::new(caps());
        let u = attach(0, fake, 1);
        let t = thread_of_root();
        audioopen::<Kg>(u.dev_t(0), FREAD | FWRITE, 0, t).unwrap();
        assert_eq!(fake.args("open"), [(FREAD | FWRITE) as usize]);
        assert_eq!(
            u.st(|st| (st.mode, st.pause, st.active)),
            (AUMODE_PLAY | AUMODE_RECORD, false, false)
        );
        assert_eq!(audioopen::<Kg>(u.dev_t(0), FWRITE, 0, t), Err(Errno::EBUSY));

        // less than the FIFO: not started
        let mut w = Buf::src(std::vec![1; 3000]);
        audiowrite::<Kg>(u.dev_t(0), &mut w, IO_NDELAY).unwrap();
        assert_eq!(fake.count("start_output"), 0);
        // the FIFO full (7680 bytes): both directions started at the readers' offsets
        let mut w = Buf::src(std::vec![2; 10000]);
        audiowrite::<Kg>(u.dev_t(0), &mut w, IO_NDELAY).unwrap();
        assert_eq!(
            w.resid(),
            10000 - 4680,
            "at least one byte moved: no EWOULDBLOCK"
        );
        assert_eq!(fake.args("start_output"), [0]);
        assert_eq!(fake.args("start_input"), [0]);
        assert!(u.st(|st| st.active));
        let mut w = Buf::src(std::vec![3; 10]);
        assert_eq!(
            audiowrite::<Kg>(u.dev_t(0), &mut w, IO_NDELAY),
            Err(Errno::EWOULDBLOCK)
        );

        // a play block: the next started, silence where it was
        u.pintr();
        assert_eq!(
            u.st(|st| (st.play.used, st.play.pos, st.play.start)),
            (3840, 3840, 3840)
        );
        assert_eq!(fake.args("start_output"), [0, 3840]);
        assert!(u.sc().wr_ready.load(Ordering::Relaxed));
        // the ring's bytes: the first block silenced, the user's data after it
        let mut head = [9u8; 4];
        u.st(|st| st.play.mem.as_deref().unwrap().copy_out(0, &mut head));
        assert_eq!(head, [0; 4]);
        let mut next = [9u8; 4];
        u.st(|st| st.play.mem.as_deref().unwrap().copy_out(3840, &mut next));
        assert_eq!(next, [2; 4]);

        // a record block, recording disabled by kern.audio.record: silence to read
        u.rintr();
        assert_eq!(u.st(|st| st.rec.used), 3840);
        assert!(u.sc().rd_ready.load(Ordering::Relaxed));
        let mut r = Buf::dst(5000);
        audioread::<Kg>(u.dev_t(0), &mut r, IO_NDELAY).unwrap();
        assert_eq!(r.resid(), 5000 - 3840);
        assert!(r.data[..3840].iter().all(|&b| b == 0));
        assert_eq!(
            audioread::<Kg>(u.dev_t(0), &mut Buf::dst(10), IO_NDELAY),
            Err(Errno::EWOULDBLOCK)
        );

        // the last queued block played: an underrun counted and a block of silence queued
        u.pintr();
        assert_eq!(u.st(|st| (st.play.xrun, st.play.used)), (3840, 3840));
        assert_eq!(fake.count("underrun"), 0, "not a member of the fake");

        stop(&u);
        audioclose::<Kg>(u.dev_t(0), FREAD | FWRITE, 0, None).unwrap();
        assert_eq!(fake.count("halt_output"), 1);
        assert_eq!(fake.count("close"), 1);
        assert_eq!(u.st(|st| (st.mode, st.active)), (0, false));
        config_detach(u.dev, 0).unwrap();
    }

    #[test]
    fn a_play_underrun_with_a_driver_underrun_commits_silence() {
        let _m = machine();
        let fake = FakeState::new(caps() | HwCaps::UNDERRUN);
        let u = attach(0, fake, 1);
        let t = thread_of_root();
        audioopen::<Kg>(u.dev_t(0), FWRITE, 0, t).unwrap();
        // the ring holds an earlier lap's audio everywhere
        {
            let mut lk = AUDIO_LOCK.lock();
            let st = u.sc().st.get_mut(&mut lk);
            let klen = st.play.klen;
            st.play.mem.as_deref_mut().unwrap().fill(0, klen, &[7]);
        }
        // the FIFO full: started
        let blksz = u.st(|st| st.play.blksz);
        let mut w = Buf::src(std::vec![2; 2 * blksz]);
        audiowrite::<Kg>(u.dev_t(0), &mut w, IO_NDELAY).unwrap();
        assert_eq!(fake.count("start_output"), 1);
        // a block played: one left, no underrun
        u.pintr();
        assert_eq!(u.st(|st| (st.play.used, st.play.xrun)), (blksz, 0));
        assert_eq!(fake.count("underrun"), 0);
        // the last block played: the block committed for the driver is silence (row 240)
        let end = u.st(|st| st.play.wgetblk().0);
        u.pintr();
        assert_eq!(u.st(|st| st.play.xrun), blksz as u32);
        assert_eq!(fake.count("underrun"), 1);
        let mut blk = std::vec![9u8; blksz];
        u.st(|st| st.play.mem.as_deref().unwrap().copy_out(end, &mut blk));
        assert!(blk.iter().all(|&b| b == 0), "silence, not the earlier lap");
        audioclose::<Kg>(u.dev_t(0), FWRITE, 0, None).unwrap();
        config_detach(u.dev, 0).unwrap();
    }

    #[test]
    fn a_record_overrun_discards_the_oldest_block() {
        let _m = machine();
        let fake = FakeState::new(caps() | HwCaps::UNDERRUN);
        let u = attach(0, fake, 1);
        let t = thread_of_root();
        audioopen::<Kg>(u.dev_t(0), FREAD, 0, t).unwrap();
        // the reader starts the recording
        assert_eq!(
            audioread::<Kg>(u.dev_t(0), &mut Buf::dst(4), IO_NDELAY),
            Err(Errno::EWOULDBLOCK)
        );
        assert_eq!(fake.args("start_input"), [0]);
        let (ulen, blksz) = u.st(|st| (st.rec.ulen, st.rec.blksz));
        for _ in 0..ulen / blksz {
            u.rintr();
        }
        assert_eq!(
            u.st(|st| (st.rec.used, st.rec.xrun)),
            (ulen - blksz, blksz as u32)
        );
        audioclose::<Kg>(u.dev_t(0), FREAD, 0, None).unwrap();
        config_detach(u.dev, 0).unwrap();
    }

    #[test]
    fn recording_follows_record_enable_and_the_sysctl() {
        let _m = machine();
        let u = attach(0, FakeState::new(caps()), 1);
        let t = thread_of_root();
        audioopen::<Kg>(u.dev_t(0), FREAD, 0, t).unwrap();
        let _ = audioread::<Kg>(u.dev_t(0), &mut Buf::dst(4), IO_NDELAY);
        // fill the ring with a pattern, as the hardware would
        let mark = |v: u8| {
            let mut lk = AUDIO_LOCK.lock();
            let st = u.sc().st.get_mut(&mut lk);
            let klen = st.rec.klen;
            st.rec.mem.as_deref_mut().unwrap().fill(0, klen, &[v]);
        };
        let blk = |u: &Unit| {
            let mut b = [0u8; 2];
            let start = u.st(|st| st.rec.start);
            u.st(|st| st.rec.mem.as_deref().unwrap().copy_out(start, &mut b));
            let mut lk = AUDIO_LOCK.lock();
            let st = u.sc().st.get_mut(&mut lk);
            let used = st.rec.used;
            st.rec.rdiscard(used);
            b
        };
        for (re, sysctl, kept) in [
            (MIXER_RECORD_ENABLE_SYSCTL, 0, false),
            (MIXER_RECORD_ENABLE_SYSCTL, 1, true),
            (MIXER_RECORD_ENABLE_ON, 0, true),
            (MIXER_RECORD_ENABLE_OFF, 1, false),
        ] {
            u.sc().st.get_mut(&mut AUDIO_LOCK.lock()).record_enable = re;
            AUDIO_RECORD_ENABLE.store(sysctl, Ordering::Relaxed);
            mark(7);
            u.rintr();
            assert_eq!(blk(&u), if kept { [7, 7] } else { [0, 0] }, "{re} {sysctl}");
        }
        AUDIO_RECORD_ENABLE.store(0, Ordering::Relaxed);
        audioclose::<Kg>(u.dev_t(0), FREAD, 0, None).unwrap();
        config_detach(u.dev, 0).unwrap();
    }

    #[test]
    fn a_failed_playback_start_is_the_error_returned() {
        // B1: the C returned the record start's result over it.
        let _m = machine();
        let fake = FakeState::make(caps(), |f| f.fail_play = true);
        let u = attach(0, fake, 1);
        let t = thread_of_root();
        audioopen::<Kg>(u.dev_t(0), FREAD | FWRITE, 0, t).unwrap();
        let mut v = AudioStatus::default();
        stop(&u);
        // the play ring full and the record ring empty: AUDIO_START may start
        let ulen = u.st(|st| st.play.ulen);
        u.sc().st.get_mut(&mut AUDIO_LOCK.lock()).play.used = ulen;
        assert_eq!(ioctl(&u, 0, AUDIO_START, v, &mut v), Err(Errno::EIO));
        assert_eq!(
            fake.count("start_input"),
            1,
            "the record start was still made"
        );
        stop(&u);
        audioclose::<Kg>(u.dev_t(0), FREAD | FWRITE, 0, None).unwrap();
        config_detach(u.dev, 0).unwrap();
    }

    #[test]
    fn a_faulting_write_is_efault_and_a_large_one_goes_by_chunks() {
        let _m = machine();
        let fake = FakeState::new(caps() | HwCaps::COPY_OUTPUT);
        let u = attach(0, fake, 1);
        let t = thread_of_root();
        audioopen::<Kg>(u.dev_t(0), FWRITE, 0, t).unwrap();

        // B4: the C returned 0
        let mut w = Buf::src(std::vec![5; 100]);
        w.fault_at = 50;
        assert_eq!(
            audiowrite::<Kg>(u.dev_t(0), &mut w, IO_NDELAY),
            Err(Errno::EFAULT)
        );
        assert_eq!(u.st(|st| st.play.used), 0, "nothing committed");

        // four blocks of FIFO: 10000 bytes in chunks of AUDIO_CHUNK, each handed to
        // copy_output before its commit
        let mut p = AudioSwpar::initpar();
        p.nblks = 4;
        let mut back = p;
        ioctl(&u, 0, AUDIO_SETPAR, p, &mut back).unwrap();
        assert_eq!(u.st(|st| st.play.ulen), 4 * 3840);
        let mut w = Buf::src((0..10000).map(|i| i as u8).collect());
        audiowrite::<Kg>(u.dev_t(0), &mut w, IO_NDELAY).unwrap();
        assert_eq!(w.resid(), 0);
        assert_eq!(fake.args("copy_output"), [4096, 4096, 1808]);
        let mut b = [0u8; 3];
        u.st(|st| st.play.mem.as_deref().unwrap().copy_out(4095, &mut b));
        assert_eq!(b, [4095u16 as u8, 4096u16 as u8, 4097u16 as u8]);

        stop(&u);
        audioclose::<Kg>(u.dev_t(0), FWRITE, 0, None).unwrap();
        config_detach(u.dev, 0).unwrap();
    }

    #[test]
    fn a_mu_law_device_converts_the_user_s_linear_samples() {
        let _m = machine();
        let fake = FakeState::make(caps(), |f| f.ulaw = true);
        let u = attach(0, fake, 1);
        let t = thread_of_root();
        audioopen::<Kg>(u.dev_t(0), FWRITE, 0, t).unwrap();
        assert_eq!(
            u.st(|st| (st.par.conv, st.par.sw_enc)),
            (Conv::Mulaw8, AUDIO_ENCODING_SLINEAR_LE)
        );
        let mut w = Buf::src(std::vec![0x40, 0xc0]);
        audiowrite::<Kg>(u.dev_t(0), &mut w, IO_NDELAY).unwrap();
        let mut want = [0x40, 0xc0];
        slinear8_to_mulaw(&mut want);
        let mut got = [0u8; 2];
        u.st(|st| st.play.mem.as_deref().unwrap().copy_out(0, &mut got));
        assert_eq!(got, want);
        stop(&u);
        audioclose::<Kg>(u.dev_t(0), FWRITE, 0, None).unwrap();
        config_detach(u.dev, 0).unwrap();
    }

    #[test]
    fn the_ioctls_report_the_parameters_the_position_and_the_device() {
        let _m = machine();
        let u = attach(0, FakeState::new(caps()), 1);
        let mut p = AudioSwpar::default();
        ioctl(&u, 0, AUDIO_GETPAR, p, &mut p).unwrap();
        assert_eq!(
            (p.rate, p.bits, p.bps, p.pchan, p.round, p.nblks),
            (48000, 16, 2, 2, 960, 2)
        );
        assert_eq!((p.sig, p.le), (1, 1));

        // AUDIO_SETPAR on the control device: kept for the next open
        let mut q = AudioSwpar::initpar();
        q.rate = 44100;
        let mut back = q;
        ioctl(&u, CTL, AUDIO_SETPAR, q, &mut back).unwrap();
        assert_eq!(u.st(|st| st.par.rate), 44100);
        let mut s = AudioStatus::default();
        assert_eq!(ioctl(&u, CTL, AUDIO_START, s, &mut s), Err(Errno::ENXIO));
        ioctl(&u, CTL, AUDIO_GETSTATUS, s, &mut s).unwrap();
        assert_eq!((s.mode, s.pause, s.active), (0, 0, 0));

        let mut d = AudioDevice {
            name: [1; MAX_AUDIO_DEV_LEN],
            version: [1; MAX_AUDIO_DEV_LEN],
            config: [1; MAX_AUDIO_DEV_LEN],
        };
        ioctl(&u, 0, AUDIO_GETDEV, d, &mut d).unwrap();
        assert_eq!(&d.name[..6], b"fake0\0", "the parent's name");
        assert_eq!(d.version, [0; MAX_AUDIO_DEV_LEN]);

        let mut pos = AudioPos::default();
        ioctl(&u, 0, AUDIO_GETPOS, pos, &mut pos).unwrap();
        assert_eq!(pos.play_pos, 0);
        let mut x = 0u32;
        assert_eq!(ioctl(&u, 0, 0x2000_4100, 0u32, &mut x), Err(Errno::ENOTTY));
        config_detach(u.dev, 0).unwrap();
    }

    #[test]
    fn the_mixer_adds_record_enable_and_queues_the_changed_controls() {
        let _m = machine();
        let fake = FakeState::new(caps());
        let u = attach(0, fake, 1);
        let t = thread_of_root();
        assert_eq!(u.sc().hw.get().unwrap().mix_nent, 3);
        audioopen::<Kg>(u.dev_t(CTL), FREAD, 0, t).unwrap();
        assert_eq!(
            audioopen::<Kg>(u.dev_t(CTL), FREAD, 0, t),
            Err(Errno::EBUSY)
        );

        // the driver's three controls, then record and record.enable
        let mut d = MixerDevinfo::zeroed();
        d.index = 1;
        let q = d;
        ioctl(&u, CTL, AUDIO_MIXER_DEVINFO, q, &mut d).unwrap();
        assert!(name_is(&d.label.name, b"master"));
        let mut d = MixerDevinfo::zeroed();
        d.index = 3;
        ioctl(&u, CTL, AUDIO_MIXER_DEVINFO, d, &mut d).unwrap();
        assert!(name_is(&d.label.name, AudioCrecord));
        assert_eq!(
            (d.type_, d.mixer_class, d.next, d.prev),
            (AUDIO_MIXER_CLASS, -1, -1, -1)
        );
        let mut d = MixerDevinfo::zeroed();
        d.index = 4;
        ioctl(&u, CTL, AUDIO_MIXER_DEVINFO, d, &mut d).unwrap();
        assert!(name_is(&d.label.name, b"enable"));
        assert_eq!((d.type_, d.mixer_class), (AUDIO_MIXER_ENUM, 3));
        let e = d.un.e();
        assert_eq!(e.num_mem, 3);
        for (m, (ord, name)) in e
            .member
            .iter()
            .zip([(0, &b"off"[..]), (1, b"on"), (2, b"sysctl")])
        {
            assert_eq!(m.ord, ord);
            assert!(name_is(&m.label.name, name));
        }
        let mut d = MixerDevinfo::zeroed();
        d.index = 5;
        assert_eq!(
            ioctl(&u, CTL, AUDIO_MIXER_DEVINFO, d, &mut d),
            Err(Errno::EINVAL)
        );

        // record.enable: root sets it; record is a class
        let ctrl = |dev: i32, ord: i32| {
            let mut un = MixerCtrlUn::zeroed();
            un.set_ord(ord);
            MixerCtrl {
                dev,
                type_: AUDIO_MIXER_ENUM,
                un,
            }
        };
        let mut c = ctrl(4, 1);
        ioctl(&u, CTL, AUDIO_MIXER_WRITE, c, &mut c).unwrap();
        assert_eq!(u.st(|st| st.record_enable), 1);
        let mut c = ctrl(4, 0);
        ioctl(&u, CTL, AUDIO_MIXER_READ, c, &mut c).unwrap();
        assert_eq!(c.un.ord(), 1);
        let mut c = ctrl(4, 7);
        assert_eq!(
            ioctl(&u, CTL, AUDIO_MIXER_WRITE, c, &mut c),
            Err(Errno::EINVAL)
        );
        let mut c = ctrl(3, 0);
        assert_eq!(
            ioctl(&u, CTL, AUDIO_MIXER_WRITE, c, &mut c),
            Err(Errno::EBADF)
        );
        assert_eq!(
            ioctl(&u, CTL, AUDIO_MIXER_READ, c, &mut c),
            Err(Errno::EBADF)
        );
        // anyone else's write is silently ignored
        let user = thread_of(9302);
        let mut ids = crate::proc::cred::Ucred::new();
        ids.cr_uid.set(1000);
        drop(user.set_cred(crate::proc::cred::CredRef::new(ids)));
        let mut data = std::vec![0u8; size_of::<MixerCtrl>()];
        assert!(put(&mut data, 0, &ctrl(4, 2)));
        assert_eq!(
            audioioctl::<Kg>(u.dev_t(CTL), AUDIO_MIXER_WRITE, &mut data, FWRITE, user),
            Ok(())
        );
        assert_eq!(u.st(|st| st.record_enable), 1);

        // a driver control written: its event queued once, read as a native int
        assert!(!u.sc().mix_ready.load(Ordering::Relaxed));
        let mut c = ctrl(2, 1);
        ioctl(&u, CTL, AUDIO_MIXER_WRITE, c, &mut c).unwrap();
        let mut c = ctrl(2, 0);
        ioctl(&u, CTL, AUDIO_MIXER_WRITE, c, &mut c).unwrap();
        let mut c = ctrl(1, 0);
        c.un.set_value(&MixerLevel {
            num_channels: 2,
            level: [1, 2, 0, 0, 0, 0, 0, 0],
        });
        ioctl(&u, CTL, AUDIO_MIXER_WRITE, c, &mut c).unwrap();
        assert!(u.sc().mix_ready.load(Ordering::Relaxed));
        let mut r = Buf::dst(12);
        audioread::<Kg>(u.dev_t(CTL), &mut r, IO_NDELAY).unwrap();
        assert_eq!(r.resid(), 4, "two events");
        assert_eq!(
            &r.data[..8],
            [1i32.to_ne_bytes(), 2i32.to_ne_bytes()].concat()
        );
        assert!(!u.sc().mix_ready.load(Ordering::Relaxed));
        assert_eq!(
            audioread::<Kg>(u.dev_t(CTL), &mut Buf::dst(4), IO_NDELAY),
            Err(Errno::EWOULDBLOCK)
        );
        assert_eq!(
            audiowrite::<Kg>(u.dev_t(CTL), &mut Buf::src(std::vec![0; 4]), 0),
            Err(Errno::ENODEV)
        );

        // B12: an index past the events posts none
        audio_event(u.sc(), 99);
        audio_event(u.sc(), -1);
        assert!(u.st(|st| st.mix_pending.is_none()));

        // closed: the pending events forgotten
        audio_event(u.sc(), 0);
        audioclose::<Kg>(u.dev_t(CTL), FREAD, 0, None).unwrap();
        assert!(u.st(|st| st.mix_pending.is_none() && !st.mix_isopen));
        audio_event(u.sc(), 0);
        assert!(u.st(|st| st.mix_pending.is_none()), "no reader: no event");
        config_detach(u.dev, 0).unwrap();
    }

    #[test]
    fn the_filters_read_the_rings_and_the_mixer() {
        let _m = machine();
        let u = attach(0, FakeState::new(caps()), 1);
        let p = thread_of_root();
        let (_kfd, kq) = new_kqueue(p);
        audioopen::<Kg>(u.dev_t(0), FREAD | FWRITE, 0, p).unwrap();

        let cases = [
            (0, EVFILT_READ, &u.sc().rec_klist),
            (0, EVFILT_WRITE, &u.sc().play_klist),
            (CTL, EVFILT_READ, &u.sc().mix_klist),
        ];
        let mut held = Vec::new();
        for (i, &(kind, filter, kl)) in cases.iter().enumerate() {
            let h = test_knote(&kq, 10 + i);
            let kn = h.kn();
            kn.kn_kevent.filter.set(filter);
            audiokqfilter::<Kg>(u.dev_t(kind), kn).unwrap();
            assert!(!kl.is_empty());
            assert_eq!(kn.fop().f_flags, FILTEROP_ISFD | FILTEROP_MPSAFE);
            held.push(h);
        }
        let h = test_knote(&kq, 20);
        h.kn().kn_kevent.filter.set(EVFILT_WRITE);
        assert_eq!(
            audiokqfilter::<Kg>(u.dev_t(CTL), h.kn()),
            Err(Errno::EINVAL)
        );
        assert_eq!(
            audiokqfilter::<Kg>(u.dev_t(0x30), h.kn()),
            Err(Errno::ENXIO)
        );
        test_knote_drop(&kq, h);

        let ev = |i: usize| {
            let kn = held[i].kn();
            let f = kn.fop().f_event.unwrap();
            let _lk = AUDIO_LOCK.lock();
            f(kn, 0)
        };
        assert!(!ev(0), "nothing recorded");
        assert!(ev(1), "room to write");
        assert!(!ev(2), "the mixer not open");
        let ulen = u.st(|st| st.play.ulen);
        let mut w = Buf::src(std::vec![0; ulen]);
        audiowrite::<Kg>(u.dev_t(0), &mut w, IO_NDELAY).unwrap();
        assert!(!ev(1), "full");
        u.rintr();
        assert!(ev(0));
        audioopen::<Kg>(u.dev_t(CTL), FREAD, 0, p).unwrap();
        audio_event(u.sc(), 1);
        assert!(ev(2));

        for (h, &(_, _, kl)) in held.into_iter().zip(&cases) {
            (h.kn().fop().f_detach.unwrap())(h.kn());
            assert!(kl.is_empty());
            test_knote_drop(&kq, h);
        }
        audioclose::<Kg>(u.dev_t(CTL), FREAD, 0, None).unwrap();
        stop(&u);
        audioclose::<Kg>(u.dev_t(0), FREAD | FWRITE, 0, None).unwrap();
        config_detach(u.dev, 0).unwrap();
    }

    #[test]
    fn quiesce_saves_the_mixer_and_wakeup_restarts() {
        let _m = machine();
        let fake = FakeState::new(caps());
        let u = attach(0, fake, 1);
        let t = thread_of_root();
        audioopen::<Kg>(u.dev_t(0), FWRITE, 0, t).unwrap();
        let ulen = u.st(|st| st.play.ulen);
        audiowrite::<Kg>(u.dev_t(0), &mut Buf::src(std::vec![1; ulen]), IO_NDELAY).unwrap();
        assert!(u.st(|st| st.active));

        audio_activate(&u.dev, u.sc(), DVACT_QUIESCE);
        assert!(u.st(|st| st.quiesce));
        assert_eq!(fake.count("halt_output"), 1);
        assert_eq!(fake.args("get_port"), [0, 1, 2], "every control saved");
        // a block while quiesced advances nothing
        let pos = u.st(|st| st.play.pos);
        u.pintr();
        assert_eq!(u.st(|st| st.play.pos), pos);

        audio_activate(&u.dev, u.sc(), DVACT_WAKEUP);
        assert!(!u.st(|st| st.quiesce));
        assert_eq!(fake.args("set_port"), [0, 1, 2]);
        assert_eq!(u.st(|st| st.play.start), 0);
        assert_eq!(fake.count("start_output"), 2, "restarted");
        stop(&u);
        audioclose::<Kg>(u.dev_t(0), FWRITE, 0, None).unwrap();
        config_detach(u.dev, 0).unwrap();
    }

    #[test]
    fn detach_halts_frees_and_forgets_the_unit() {
        let _m = machine();
        let fake = FakeState::new(caps());
        let u = attach(0, fake, 77);
        let t = thread_of_root();
        audioopen::<Kg>(u.dev_t(0), FWRITE, 0, t).unwrap();
        let ulen = u.st(|st| st.play.ulen);
        audiowrite::<Kg>(u.dev_t(0), &mut Buf::src(std::vec![1; ulen]), IO_NDELAY).unwrap();
        let sc = u.dev.softc().clone();
        config_detach(u.dev, 0).unwrap();

        let s = sc.downcast_ref::<Sc>().unwrap();
        let lk = AUDIO_LOCK.lock();
        let st = s.st.get(&lk);
        assert!(st.dying);
        assert_eq!(st.mode, 0);
        assert!(st.play.mem.is_none() && st.rec.mem.is_none());
        assert!(st.mix_ents.is_none() && st.mix_evbuf.is_none());
        drop(lk);
        assert_eq!(fake.count("halt_output"), 1);
        assert_eq!(fake.count("close"), 1);
        // the volume keys reach it no more
        assert_eq!(
            wskbd_set_mixervolume_dev::<Kg>(77, 1, 1),
            Err(Errno::ENODEV)
        );
        assert_eq!(
            audioopen::<Kg>(makedev(42, 0), FWRITE, 0, t),
            Err(Errno::ENXIO)
        );
    }

    #[test]
    fn the_volume_keys_step_the_master_of_the_cookie_s_unit() {
        let _m = machine();
        let f0 = FakeState::new(caps());
        let f1 = FakeState::new(caps());
        let u0 = attach(0, f0, 10);
        let u1 = attach(1, f1, 11);
        assert_eq!(
            u1.st(|st| (st.spkr.val, st.spkr.mute, st.spkr.step, st.spkr.nch)),
            (1, 2, 8, 2)
        );
        assert_eq!(u1.st(|st| (st.mic.val, st.mic.mute)), (-1, -1));

        let settle = |u: &Unit| {
            crate::base::task::taskq_barrier(&SYSTQ);
            wskbd_mixer_cb::<Kg>(u.dev.softc());
        };
        // unit 1 by its cookie: up twice
        wskbd_set_mixervolume_dev::<Kg>(11, 1, 1).unwrap();
        settle(&u1);
        wskbd_set_mixervolume_dev::<Kg>(11, 1, 1).unwrap();
        settle(&u1);
        assert_eq!(*f1.level.lock().unwrap(), [116, 116]);
        assert_eq!(*f0.level.lock().unwrap(), [100, 100]);
        // an unknown cookie: audio0, down; clamped at 0
        *f0.level.lock().unwrap() = [4, 250];
        wskbd_set_mixervolume_dev::<Kg>(99, -1, 1).unwrap();
        settle(&u0);
        assert_eq!(*f0.level.lock().unwrap(), [0, 242]);
        // mute toggles, then mute set
        wskbd_set_mixervolume::<Kg>(0, 1).unwrap();
        settle(&u0);
        assert_eq!(f0.mute.load(Ordering::Relaxed), 1);
        wskbd_set_mixermute::<Kg>(0, 1).unwrap();
        settle(&u0);
        assert_eq!(f0.mute.load(Ordering::Relaxed), 0);
        // no microphone control: nothing asked of the driver
        let before = f0.calls.lock().unwrap().len();
        wskbd_set_mixervolume_unit::<Kg>(0, 1, 0).unwrap();
        settle(&u0);
        assert_eq!(f0.calls.lock().unwrap().len(), before);
        assert_eq!(
            wskbd_set_mixervolume_unit::<Kg>(5, 1, 1),
            Err(Errno::ENODEV)
        );
        assert_eq!(
            wskbd_set_mixervolume_unit::<Kg>(-1, 1, 1),
            Err(Errno::ENODEV)
        );

        config_detach(u1.dev, 0).unwrap();
        config_detach(u0.dev, 0).unwrap();
        assert_eq!(wskbd_set_mixermute::<Kg>(1, 1), Err(Errno::ENODEV));
    }

    #[test]
    fn kern_audio_names_its_two_integers() {
        let n = AudioNode;
        let mut len = 0;
        let mut req = SysctlReq {
            oldp: 0,
            oldlenp: &mut len,
            newp: 0,
            newlen: 0,
        };
        assert_eq!(n.sysctl(&[], &mut req), Err(Errno::ENOTDIR));
        assert_eq!(n.sysctl(&[1, 2], &mut req), Err(Errno::ENOTDIR));
        assert_eq!(n.sysctl(&[3], &mut req), Err(Errno::ENOENT));
        assert_eq!(n.sysctl(&[KERN_AUDIO_RECORD], &mut req), Ok(()));
        assert_eq!(*req.oldlenp, 4);
        assert_eq!(n.sysctl(&[KERN_AUDIO_KBDCONTROL], &mut req), Ok(()));
        assert!(kbdcontrol_enabled());
    }

    #[test]
    fn the_attach_line_and_the_submatch() {
        let args = AudioArgs {
            type_: AUDIODEV_TYPE_AUDIO,
            hw: fake_hw,
            cookie: 0,
        };
        assert_eq!(audio_match(&args), 1);
        assert_eq!(
            audio_match(&AudioArgs {
                type_: AUDIODEV_TYPE_MPU,
                ..args
            }),
            0
        );
        crate::testutil::install();
        assert_eq!(audioprint(&Aux::Typed(&args), None), UNCONF);
        assert_eq!(audioprint(&Aux::Typed(&args), Some(b"azalia0")), UNCONF);
        assert!(crate::testutil::printf_count("audio at azalia0") >= 1);
    }

    #[test]
    fn b2_a_committed_mixer_write_queues_its_event() {
        let _m = machine();
        let fake = FakeState::new(caps() | HwCaps::COMMIT_SETTINGS);
        let u = attach(0, fake, 1);
        audioopen::<Kg>(u.dev_t(CTL), FREAD, 0, thread_of_root()).unwrap();
        let mut un = MixerCtrlUn::zeroed();
        un.set_ord(1);
        let mut c = MixerCtrl {
            dev: 2,
            type_: AUDIO_MIXER_ENUM,
            un,
        };
        ioctl(&u, CTL, AUDIO_MIXER_WRITE, c, &mut c).unwrap();
        assert_eq!(fake.count("commit_settings"), 1);
        // the C returned commit_settings's result before audio_event: no event
        assert_eq!(u.st(|st| st.mix_pending), Some(2));
        assert!(u.sc().mix_ready.load(Ordering::Relaxed));
        config_detach(u.dev, 0).unwrap();
    }

    #[test]
    fn b3_a_faulting_read_leaves_the_mu_law_ring_unconverted() {
        let _m = machine();
        let fake = FakeState::make(caps(), |f| f.ulaw = true);
        let u = attach(0, fake, 1);
        audioopen::<Kg>(u.dev_t(0), FREAD, 0, thread_of_root()).unwrap();
        u.st_mut(|st| st.record_enable = MIXER_RECORD_ENABLE_ON);
        // the reader starts the recording; the hardware writes mu-law bytes and a block ends
        assert_eq!(
            audioread::<Kg>(u.dev_t(0), &mut Buf::dst(4), IO_NDELAY),
            Err(Errno::EWOULDBLOCK)
        );
        let orig = [0x00u8, 0x7f, 0x80, 0xff, 0x10, 0x90, 0x55, 0xd5];
        u.st_mut(|st| st.rec.mem.as_deref_mut().unwrap().copy_in(0, &orig));
        u.rintr();
        let used = u.st(|st| st.rec.used);
        assert!(used >= orig.len());

        let mut r = Buf::dst(4);
        r.fault_at = 0;
        assert_eq!(
            audioread::<Kg>(u.dev_t(0), &mut r, IO_NDELAY),
            Err(Errno::EFAULT)
        );
        // the C decoded the ring in place before its uiomove: these bytes would be linear now
        let mut ring = [0u8; 8];
        u.st(|st| st.rec.mem.as_deref().unwrap().copy_out(0, &mut ring));
        assert_eq!(ring, orig);
        assert_eq!(u.st(|st| st.rec.used), used, "nothing discarded");
        // read again: decoded once
        let mut r = Buf::dst(8);
        audioread::<Kg>(u.dev_t(0), &mut r, IO_NDELAY).unwrap();
        let mut want = orig;
        mulaw_to_slinear8(&mut want);
        assert_eq!(r.data, want);

        stop(&u);
        audioclose::<Kg>(u.dev_t(0), FREAD, 0, None).unwrap();
        config_detach(u.dev, 0).unwrap();
    }

    #[test]
    fn b6_a_master_of_ten_channels_steps_the_eight_levels_a_control_holds() {
        let _m = machine();
        let fake = FakeState::make(caps(), |f| f.nch = 10);
        let u = attach(0, fake, 10);
        assert_eq!(u.st(|st| st.spkr.nch), 10);
        wskbd_set_mixervolume_dev::<Kg>(10, 1, 1).unwrap();
        crate::base::task::taskq_barrier(&SYSTQ);
        // the C's loop indexed level[8] and level[9]: past `struct mixer_ctrl`
        wskbd_mixer_cb::<Kg>(u.dev.softc());
        assert_eq!(*fake.level.lock().unwrap(), [108, 108]);
        assert_eq!(fake.args("set_port"), [1]);
        config_detach(u.dev, 0).unwrap();
    }

    /// A device switch whose row `audio` is audio(4)'s (`u32::MAX`: no audio row); the
    /// names it was asked for by `chr_major`.
    struct Sw {
        audio: core::sync::atomic::AtomicU32,
        asked: Mutex<Vec<&'static [u8]>>,
    }

    impl crate::fs::spec::Devsw<Kg> for Sw {
        fn nchrdev(&self) -> u32 {
            100
        }
        fn nblkdev(&self) -> u32 {
            0
        }
        fn cdev(&self, maj: u32) -> &dyn crate::dev::conf::CharDevice<Kg> {
            if maj == self.audio.load(Ordering::Relaxed) {
                &AudioDev::<Kg>::NEW
            } else {
                &crate::dev::conf::NotDef
            }
        }
        fn bdev(&self, _maj: u32) -> &dyn crate::dev::conf::BlockDevice<Kg> {
            &crate::dev::conf::NotDef
        }
        fn chrtoblk(&self, _dev: Dev) -> Dev {
            crate::fs::bio::NODEV
        }
        fn iskmemdev(&self, _dev: Dev) -> bool {
            false
        }
        fn iszerodev(&self, _dev: Dev) -> bool {
            false
        }
        fn chr_major(&self, name: &'static [u8]) -> Option<u32> {
            self.asked.lock().unwrap().push(name);
            None
        }
    }

    #[test]
    fn b8_detach_revokes_vnodes_only_with_an_audio_row() {
        use crate::fs::subr::{cdevvp, vfinddev};
        let _m = machine();
        crate::fs::init::vfsinit::<Kg>(&[], 64);
        let sw: &'static Sw = Box::leak(Box::new(Sw {
            audio: core::sync::atomic::AtomicU32::new(u32::MAX),
            asked: Mutex::new(Vec::new()),
        }));
        assert!(crate::fs::spec::register_devsw::<Kg>(sw));

        // no audio row: the C's loop ended at nchrdev and revoked that major's vnodes
        let u = attach(0, FakeState::new(caps()), 1);
        let _vp = cdevvp::<Kg>(makedev(100, 0)).unwrap().unwrap();
        assert!(vfinddev::<Kg>(makedev(100, 0), VCHR).is_some());
        config_detach(u.dev, 0).unwrap();
        // the row is found by its type, never by name
        assert!(sw.asked.lock().unwrap().is_empty());
        assert!(vfinddev::<Kg>(makedev(100, 0), VCHR).is_some());

        // with the row: the unit's vnodes revoked
        sw.audio.store(42, Ordering::Relaxed);
        let u = attach(0, FakeState::new(caps()), 1);
        let _vp = cdevvp::<Kg>(makedev(42, 0)).unwrap().unwrap();
        assert!(vfinddev::<Kg>(makedev(42, 0), VCHR).is_some());
        config_detach(u.dev, 0).unwrap();
        assert!(vfinddev::<Kg>(makedev(42, 0), VCHR).is_none());
        assert!(sw.asked.lock().unwrap().is_empty());
    }

    /// audio(4)'s row is the six `audio*` entries, the rest the C's `enodev`, type and
    /// flags 0 (`cdev_audio_init`), and its type is the one the switch is searched for.
    #[test]
    fn the_audio_row_is_cdev_audio_init() {
        use crate::dev::conf::{CharDevice, DevKind, NotDef};
        let row = AudioDev::<Kg>::NEW;
        assert_eq!(row.kind(), DevKind::Other);
        assert_eq!(row.flags(), 0);
        assert!(row.tty(makedev(42, 0)).is_none());
        assert!(row.mmap(makedev(42, 0), 0, 0).is_none());
        assert_eq!(
            CharDevice::<Kg>::driver(&row),
            core::any::TypeId::of::<AudioDev<Kg>>()
        );
        assert_ne!(
            CharDevice::<Kg>::driver(&row),
            CharDevice::<Kg>::driver(&NotDef)
        );
        // the entries are the driver's: a unit that is not there answers its ENXIO, not
        // the role's ENODEV, and an attached one opens and closes
        let _m = machine();
        let t = thread_of_root();
        let none = makedev(42, 7);
        assert_eq!(row.open(none, FREAD, 0, t), Err(Errno::ENXIO));
        assert_eq!(row.close(none, FREAD, 0, Some(t)), Err(Errno::ENXIO));
        assert_eq!(
            row.ioctl(none, AUDIO_GETPAR, &mut [], 0, t),
            Err(Errno::ENXIO)
        );
        let fake = FakeState::new(caps());
        let u = attach(0, fake, 1);
        row.open(u.dev_t(0), FWRITE, 0, t).unwrap();
        assert_eq!(fake.args("open"), [FWRITE as usize]);
        row.close(u.dev_t(0), FWRITE, 0, Some(t)).unwrap();
        config_detach(u.dev, 0).unwrap();
    }

    /// audio(4)'s row moves bytes through the uio the switch hands it (`Uio` as the
    /// driver's `UioMove`, through the glue's `uiomove`): a write fills the play ring, a
    /// read takes the recorded block, with `uio_resid` and `uio_offset` as the shim's
    /// `TtyUio` over `bsd`'s `uiomove` left them; `kqfilter` is the driver's.
    #[test]
    fn the_audio_row_reads_and_writes_through_the_uio() {
        use crate::dev::conf::CharDevice;
        use crate::file::uio::Iovec;
        let _m = machine();
        crate::testutil::set_copy_kernel(true);
        let fake = FakeState::new(caps());
        let u = attach(0, fake, 1);
        let t = thread_of_root();
        let row = AudioDev::<Kg>::NEW;
        row.open(u.dev_t(0), FREAD | FWRITE, 0, t).unwrap();

        // less than the FIFO: every byte moved, not started
        let src = std::vec![1u8; 3000];
        let mut iov = [Iovec::default()];
        let mut uio = Uio::kernel_write(&mut iov, &src, Some(t));
        row.write(u.dev_t(0), &mut uio, IO_NDELAY).unwrap();
        assert_eq!((uio.uio_resid, uio.uio_offset), (0, 3000));
        assert_eq!(fake.count("start_output"), 0);
        // the FIFO full (7680 bytes): 4680 moved, both directions started
        let src = std::vec![2u8; 10000];
        let mut uio = Uio::kernel_write(&mut iov, &src, Some(t));
        row.write(u.dev_t(0), &mut uio, IO_NDELAY).unwrap();
        assert_eq!((uio.uio_resid, uio.uio_offset), (10000 - 4680, 4680));
        assert_eq!(fake.args("start_output"), [0]);
        let mut uio = Uio::kernel_write(&mut iov, &src[..10], Some(t));
        assert_eq!(
            row.write(u.dev_t(0), &mut uio, IO_NDELAY),
            Err(Errno::EWOULDBLOCK)
        );
        assert_eq!(uio.uio_resid, 10);

        // a record block (recording disabled: silence) read through the row
        u.rintr();
        let mut dst = std::vec![7u8; 5000];
        let mut uio = Uio::kernel_read(&mut iov, &mut dst, Some(t));
        row.read(u.dev_t(0), &mut uio, IO_NDELAY).unwrap();
        assert_eq!((uio.uio_resid, uio.uio_offset), (5000 - 3840, 3840));
        assert!(dst[..3840].iter().all(|&b| b == 0));
        assert!(dst[3840..].iter().all(|&b| b == 7));

        // kqfilter through the row: the play ring's klist
        let (_kfd, kq) = new_kqueue(t);
        let h = test_knote(&kq, 30);
        h.kn().kn_kevent.filter.set(EVFILT_WRITE);
        row.kqfilter(u.dev_t(0), h.kn()).unwrap();
        assert!(!u.sc().play_klist.is_empty());
        (h.kn().fop().f_detach.unwrap())(h.kn());
        test_knote_drop(&kq, h);

        crate::testutil::set_copy_kernel(false);
        stop(&u);
        row.close(u.dev_t(0), FREAD | FWRITE, 0, None).unwrap();
        config_detach(u.dev, 0).unwrap();
    }

    /// The system queue's gate: [`blocker`] holds the queue's thread until it opens.
    static GATE: (Mutex<bool>, std::sync::Condvar) = (Mutex::new(false), std::sync::Condvar::new());
    /// [`blocker`] runs.
    static BLOCKING: AtomicBool = AtomicBool::new(false);
    /// [`blocker`]'s argument, unused.
    static NOTHING: () = ();

    /// A task that keeps the system queue busy until [`GATE`] opens, so that the tasks
    /// queued after it wait.
    fn blocker(_: &'static (dyn core::any::Any + Send + Sync)) {
        BLOCKING.store(true, Ordering::Relaxed);
        let mut open = GATE.0.lock().unwrap();
        while !*open {
            open = GATE.1.wait(open).unwrap();
        }
    }

    #[test]
    fn b9_a_key_pressed_before_detach_reaches_the_driver_no_more() {
        let _m = machine();
        let fake = FakeState::new(caps());
        let u = attach(0, fake, 12);
        let calls = || (fake.count("get_port"), fake.count("set_port"));
        let before = calls();

        // the queue's thread held, the key's task queued behind it
        *GATE.0.lock().unwrap() = false;
        BLOCKING.store(false, Ordering::Relaxed);
        let blk: &'static Task = Box::leak(Box::new(Task::unset()));
        blk.set_ref(blocker, &NOTHING);
        assert!(task_add(&SYSTQ, core::pin::Pin::static_ref(blk)));
        while !BLOCKING.load(Ordering::Relaxed) {
            std::thread::yield_now();
        }
        wskbd_set_mixervolume_dev::<Kg>(12, 1, 1).unwrap();
        let task = u.sc().wskbd_task.get().unwrap();
        assert!(task.pending());

        // the gate opens while detach waits for the queue
        let opener = std::thread::spawn(|| {
            std::thread::sleep(std::time::Duration::from_millis(200));
            *GATE.0.lock().unwrap() = true;
            GATE.1.notify_all();
        });
        let sc = u.dev.softc().clone();
        config_detach(u.dev, 0).unwrap();
        opener.join().unwrap();
        crate::base::task::taskq_barrier(&SYSTQ);

        // the C neither cancelled nor waited for the task, and its `sc->ops` test never
        // stopped it: run after the detach, it called get_port and set_port on the
        // detached driver
        let s = sc.downcast_ref::<Sc>().unwrap();
        assert!(!s.wskbd_task.get().unwrap().pending());
        assert_eq!(calls(), before);
        // and its function, were it run late, finds the device dying
        wskbd_mixer_cb::<Kg>(&sc);
        assert_eq!(calls(), before);
        assert_eq!(*fake.level.lock().unwrap(), [100, 100]);
    }

    #[test]
    fn b10_a_detach_during_uiomove_is_eio_and_the_freed_ring_is_untouched() {
        let _m = machine();
        let t = thread_of_root();
        // a writer: its chunk moved, the device detached meanwhile
        let fake = FakeState::new(caps());
        let u = attach(0, fake, 1);
        let dev = u.dev_t(0);
        audioopen::<Kg>(dev, FWRITE, 0, t).unwrap();
        let dv = u.dev.clone();
        let mut w = Hook::new(Buf::src(std::vec![7; 100]), move || {
            config_detach(dv, 0).unwrap();
        });
        // the C wrote the chunk into the ring audio_detach had freed
        assert_eq!(audiowrite::<Kg>(dev, &mut w, IO_NDELAY), Err(Errno::EIO));
        assert!(u.st(|st| st.dying && st.play.mem.is_none()));

        // a reader: the same
        let fake = FakeState::new(caps());
        let u = attach(1, fake, 2);
        let dev = u.dev_t(0);
        audioopen::<Kg>(dev, FREAD, 0, t).unwrap();
        assert_eq!(
            audioread::<Kg>(dev, &mut Buf::dst(4), IO_NDELAY),
            Err(Errno::EWOULDBLOCK)
        );
        u.rintr();
        let dv = u.dev.clone();
        let mut r = Hook::new(Buf::dst(100), move || {
            config_detach(dv, 0).unwrap();
        });
        assert_eq!(audioread::<Kg>(dev, &mut r, IO_NDELAY), Err(Errno::EIO));
        assert!(u.st(|st| st.dying && st.rec.mem.is_none()));
    }

    #[test]
    fn b11_interleaved_commits_and_discards_stay_within_the_ring() {
        let _m = machine();
        let t = thread_of_root();
        let fake = FakeState::new(caps());
        let u = attach(0, fake, 1);
        let dev = u.dev_t(0);
        audioopen::<Kg>(dev, FREAD | FWRITE, 0, t).unwrap();
        let ulen = u.st(|st| st.play.ulen);

        // writer A's chunk computed on an empty ring; writer B fills it meanwhile
        let mut a = Hook::new(Buf::src(std::vec![1; 100]), || {
            let mut b = Buf::src(std::vec![2; ulen]);
            audiowrite::<Kg>(dev, &mut b, IO_NDELAY).unwrap();
            assert_eq!(b.resid(), 0);
        });
        audiowrite::<Kg>(dev, &mut a, IO_NDELAY).unwrap();
        // the C committed A's 100 bytes too: used = ulen + 100
        assert_eq!(u.st(|st| st.play.used), ulen);

        // reader A's chunk taken from a block; reader B reads it all meanwhile
        u.st_mut(|st| st.rec.used = 0);
        u.rintr();
        let blk = u.st(|st| st.rec.used);
        assert!(blk > 100);
        let mut a = Hook::new(Buf::dst(100), || {
            let mut b = Buf::dst(blk);
            audioread::<Kg>(dev, &mut b, IO_NDELAY).unwrap();
            assert_eq!(b.resid(), 0);
        });
        audioread::<Kg>(dev, &mut a, IO_NDELAY).unwrap();
        // the C discarded A's 100 bytes from an empty FIFO: `used` wrapped
        assert_eq!(u.st(|st| st.rec.used), 0);

        stop(&u);
        audioclose::<Kg>(dev, FREAD | FWRITE, 0, None).unwrap();
        config_detach(u.dev, 0).unwrap();
    }

    /// `fake` detaches `u` when its method `m` is called, as a hot unplug while it sleeps.
    fn detach_in(fake: &FakeState, m: &'static str, u: &Unit) {
        let dv = u.dev.clone();
        fake.on(m, move || config_detach(dv, 0).unwrap());
    }

    #[test]
    fn b13_a_detach_in_the_playback_start_skips_the_record_start() {
        let _m = machine();
        let fake = FakeState::new(HwCaps::TRIGGER_OUTPUT | HwCaps::TRIGGER_INPUT);
        let u = attach(0, fake, 1);
        let dev = u.dev_t(0);
        audioopen::<Kg>(dev, FREAD | FWRITE, 0, thread_of_root()).unwrap();
        detach_in(fake, "trigger_output", &u);
        let ulen = u.st(|st| st.play.ulen);
        // the ring full: started; the C then triggered the record of the detached driver
        let mut w = Buf::src(std::vec![1; ulen]);
        assert_eq!(audiowrite::<Kg>(dev, &mut w, IO_NDELAY), Err(Errno::EIO));
        assert_eq!(fake.count("trigger_output"), 1);
        assert_eq!(fake.count("trigger_input"), 0);
        assert!(u.st(|st| st.dying));
    }

    #[test]
    fn b13_a_detach_in_the_playback_halt_skips_the_record_halt() {
        let _m = machine();
        let fake = FakeState::new(caps());
        let u = attach(0, fake, 1);
        let dev = u.dev_t(0);
        audioopen::<Kg>(dev, FREAD | FWRITE, 0, thread_of_root()).unwrap();
        let ulen = u.st(|st| st.play.ulen);
        audiowrite::<Kg>(dev, &mut Buf::src(std::vec![1; ulen]), IO_NDELAY).unwrap();
        assert!(u.st(|st| st.active));
        detach_in(fake, "halt_output", &u);
        // AUDIO_STOP: detach halts both directions; the C halted the record a second time
        let mut s = AudioStatus::default();
        assert_eq!(ioctl(&u, 0, AUDIO_STOP, s, &mut s), Err(Errno::EIO));
        assert_eq!(fake.count("halt_output"), 2);
        assert_eq!(fake.count("halt_input"), 1);
        assert_eq!(fake.count("close"), 1);
    }

    #[test]
    fn b13_a_detach_during_close_leaves_the_driver_closed_once() {
        let _m = machine();
        let fake = FakeState::new(caps());
        let u = attach(0, fake, 1);
        let dev = u.dev_t(0);
        audioopen::<Kg>(dev, FWRITE, 0, thread_of_root()).unwrap();
        let ulen = u.st(|st| st.play.ulen);
        audiowrite::<Kg>(dev, &mut Buf::src(std::vec![1; ulen]), IO_NDELAY).unwrap();
        // played out: the drain returns at once, then the halt sleeps and the device goes
        u.st_mut(|st| st.play.used = 0);
        detach_in(fake, "halt_output", &u);
        audioclose::<Kg>(dev, FWRITE, 0, None).unwrap();
        // closed by audio_detach alone: the C's audio_close closed the detached driver again
        assert_eq!(fake.count("close"), 1);
        assert_eq!(u.st(|st| st.mode), 0);
    }

    #[test]
    fn b13_a_detach_in_the_driver_s_open_is_eio_before_its_parameters() {
        let _m = machine();
        let fake = FakeState::new(caps());
        let u = attach(0, fake, 1);
        detach_in(fake, "open", &u);
        assert_eq!(
            audioopen::<Kg>(u.dev_t(0), FWRITE, 0, thread_of_root()),
            Err(Errno::EIO)
        );
        // the C's audio_setpar asked the detached driver for its parameters
        assert_eq!(fake.count("set_params"), 0);
        assert_eq!(u.st(|st| st.mode), 0);
    }

    #[test]
    fn b13_a_detach_in_set_port_skips_commit_settings() {
        let _m = machine();
        let fake = FakeState::new(caps() | HwCaps::COMMIT_SETTINGS);
        let u = attach(0, fake, 1);
        detach_in(fake, "set_port", &u);
        let mut un = MixerCtrlUn::zeroed();
        un.set_ord(1);
        let mut c = MixerCtrl {
            dev: 2,
            type_: AUDIO_MIXER_ENUM,
            un,
        };
        assert_eq!(
            ioctl(&u, CTL, AUDIO_MIXER_WRITE, c, &mut c),
            Err(Errno::EIO)
        );
        assert_eq!(fake.count("commit_settings"), 0);
    }

    #[test]
    fn b13_a_quiesced_sleeper_of_a_detached_device_is_eio() {
        let _m = machine();
        let u = attach(0, FakeState::new(caps()), 1);
        // quiesced, then detached: the C's sleeper slept again, the flag still set
        u.st_mut(|st| {
            st.quiesce = true;
            st.dying = true;
        });
        u.sc().quiescing.store(true, Ordering::Relaxed);
        let mut p = AudioPos::default();
        assert_eq!(ioctl(&u, 0, AUDIO_GETPOS, p, &mut p), Err(Errno::EIO));
        assert_eq!(
            audioread::<Kg>(u.dev_t(0), &mut Buf::dst(4), IO_NDELAY),
            Err(Errno::EIO)
        );
        u.st_mut(|st| {
            st.quiesce = false;
            st.dying = false;
        });
        u.sc().quiescing.store(false, Ordering::Relaxed);
        config_detach(u.dev, 0).unwrap();
    }
}
/* </TESTS> */
