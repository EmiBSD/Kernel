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
 * Copyright (c) 1990 Eric S. Raymond (esr@snark.thyrsus.com)
 * Copyright (c) 1990 Andrew A. Chernov (ache@astral.msk.su)
 * Copyright (c) 1990 Lennart Augustsson (lennart@augustsson.net)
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
 *	This product includes software developed by Eric S. Raymond
 * 4. The name of the author may not be used to endorse or promote products
 *    derived from this software without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR ``AS IS'' AND ANY EXPRESS OR
 * IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
 * WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
 * DISCLAIMED.  IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY DIRECT,
 * INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
 * (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
 * SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT,
 * STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN
 * ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 */
/* </LICENSES> */

/* <CODE> */
//! spkr(4), a program's way to the PC speaker (`/dev/speaker`).
//!
//! Upstream: sys/dev/isa/spkr.c @ 3ce1f3f79392
//! LZ: sys/dev/isa/spkr.rs@e8249449d905
//!
//! v1.1 by Eric S. Raymond (esr@snark.thyrsus.com) Feb 1990; modified for 386bsd by Andrew A. Chernov.
//!
//! What is written is a tune, in the notation of IBM BASIC 2.0's PLAY statement without its `M[LNS]`
//! and with `~` for a pause and octave tracking: `A` to `G` with `#`, `+` or `-`, a length and dots;
//! `O` an octave (`ON` and `OL` turn tracking off and on), `<` and `>` one less and one more; `N` a
//! note by its number; `L` the length of those that say none; `P` or `~` a pause; `T` the tempo; `MN`,
//! `ML` and `MS` how much of a note is heard. Anything else is passed over. A tone is pcppi(4)'s bell,
//! slept for, and so is a pause. The ioctls are a tone, or a list of them that ends with one of no
//! length.
//!
//! ## Deviations
//! - A number too big for an `int` is the biggest `int`, and dots after a note's 24th add nothing
//!   (OPENBSD_BUGS 1834).
//! - The speaker is the opener's before anything that sleeps (OPENBSD_BUGS 1835).
//! - A write has its own copy of its string for as long as it plays (OPENBSD_BUGS 1842). Two writes at
//!   once share the octave and the tempo.
//! - `SPKRDEBUG` is not carried.
//!
//! ## Redesign
//! - The interpreter is a value, [`Play`], what the C has in six statics, and [`Play::next`] reads the
//!   string up to its next [`Note`], with nothing slept for and no lock held but the state's own: a
//!   program's bytes meet no device there.
//! - `spkr_active` is behind the same mutex; `ppicookie` and `spkr_attached` are one counted handle.

use core::marker::PhantomData;
use core::ptr;

use hal::cpu::intr::IPL_NONE;
use hal::mem::malloc::{M_WAITOK, MArc, MArray};
use hal::sync::mutex::Mutexed;
use hal::sync::sleep::{PCATCH, tsleep_nsec};
use hal::sync::slot::ReadMostly;
use hal::user::{UserPtr, pod_from_bytes};
use sysdefs::base::errno::Errno;
use sysdefs::base::param::{DEV_BSIZE, PZERO};
use sysdefs::base::types::{Dev, minor};
use sysdefs::dev::spkrio::{SPKRTONE, SPKRTUNE, ToneT};
use sysdefs::file::fcntl::FWRITE;

use crate::base::prf::printf;
use crate::dev::conf::CharDevice;
use crate::dev::device::{DV_DULL, DevRef, Devclass, Driver, Ident, M_DEVBUF, Match, UnitTable};
use crate::dev::isa::pcppi::{Pcppi, PcppiAttachArgs, PcppiBus, Until};
use crate::file::uio::{Uio, UioMove};
use crate::proc::{ProcGlue, Thread};

/// `SPKRPRI`.
const SPKRPRI: i32 = PZERO - 1;

/// `SECS_PER_MIN`: seconds per minute.
const SECS_PER_MIN: i32 = 60;
/// `WHOLE_NOTE`: quarter notes per whole note.
const WHOLE_NOTE: i32 = 4;
/// `MIN_VALUE`: the most we can divide a note by.
const MIN_VALUE: i32 = 64;
/// `DFLT_VALUE`: default value (quarter-note).
const DFLT_VALUE: i32 = 4;
/// `FILLTIME`: for articulation, break note in parts.
const FILLTIME: i32 = 8;
/// `STACCATO`: 6/8 = 3/4 of note is filled.
const STACCATO: i32 = 6;
/// `NORMAL`: 7/8ths of note interval is filled.
const NORMAL: i32 = 7;
/// `LEGATO`: all of note interval is filled.
const LEGATO: i32 = 8;
/// `DFLT_OCTAVE`: default octave.
const DFLT_OCTAVE: i32 = 4;
/// `MIN_TEMPO`: minimum tempo.
const MIN_TEMPO: i32 = 32;
/// `DFLT_TEMPO`: default tempo.
const DFLT_TEMPO: i32 = 120;
/// `MAX_TEMPO`: max tempo.
const MAX_TEMPO: i32 = 255;
/// `NUM_MULT`: numerator of dot multiplier.
const NUM_MULT: i64 = 3;
/// `DENOM_MULT`: denominator of dot multiplier.
const DENOM_MULT: i64 = 2;
/// The dots that count: with them the longest note's arithmetic is far from an `i64`'s end.
const MAX_DOTS: u32 = 24;

/// `notetab[]`: letter to half-tone:  A   B  C  D  E  F  G.
const NOTETAB: [i32; 7] = [9, 11, 0, 2, 4, 5, 7];

/// `OCTAVE_NOTES`: semitones per octave.
const OCTAVE_NOTES: i32 = 12;
/// `pitchtab[]`: the American Standard A440 Equal-Tempered scale with frequencies rounded to nearest
/// integer; our octave 0 is standard octave 2.
#[rustfmt::skip]
const PITCHTAB: [i32; 84] = [
//    C     C#    D     D#    E     F     F#    G     G#    A     A#    B
     65,   69,   73,   78,   82,   87,   93,   98,  103,  110,  117,  123,
    131,  139,  147,  156,  165,  175,  185,  196,  208,  220,  233,  247,
    262,  277,  294,  311,  330,  349,  370,  392,  415,  440,  466,  494,
    523,  554,  587,  622,  659,  698,  740,  784,  831,  880,  932,  988,
   1047, 1109, 1175, 1245, 1319, 1397, 1480, 1568, 1661, 1760, 1865, 1975,
   2093, 2217, 2349, 2489, 2637, 2794, 2960, 3136, 3322, 3520, 3729, 3951,
   4186, 4435, 4698, 4978, 5274, 5588, 5920, 6272, 6644, 7040, 7459, 7902,
];
/// `NOCTAVES`.
const NOCTAVES: i32 = PITCHTAB.len() as i32 / OCTAVE_NOTES;

/// What a part of a tune sounds like: a tone, then a silence.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Note {
    /// The tone, its frequency in hertz and its milliseconds.
    tone: Option<(i32, i32)>,
    /// The milliseconds of silence, 0 for none.
    rest: i32,
}

/// A tune: what is left of a string, and the last note's pitch, which octave tracking wants.
struct Tune<'a> {
    left: &'a [u8],
    lastpitch: i32,
}

impl<'a> Tune<'a> {
    /// The tune that `notes` are.
    fn new(notes: &'a [u8]) -> Self {
        Self {
            left: notes,
            lastpitch: OCTAVE_NOTES * DFLT_OCTAVE,
        }
    }

    /// The next character, read, if `is` wants it.
    fn eat(&mut self, is: impl FnOnce(u8) -> bool) -> Option<u8> {
        let (&c, left) = self.left.split_first()?;
        if !is(c) {
            return None;
        }
        self.left = left;
        Some(c)
    }

    /// Whether the next character is `c`, of either case; then it is read.
    fn is(&mut self, c: u8) -> bool {
        self.eat(|next| next.to_ascii_uppercase() == c).is_some()
    }

    /// `GETNUM`: the number that comes next, 0 without one.
    fn number(&mut self) -> i32 {
        let mut v = 0i32;
        while let Some(c) = self.eat(|c| c.is_ascii_digit()) {
            v = v.saturating_mul(10).saturating_add(i32::from(c - b'0'));
        }
        v
    }

    /// The sustain dots that come next.
    fn dots(&mut self) -> u32 {
        let mut n = 0;
        while self.is(b'.') {
            n += 1;
        }
        n
    }
}

/// How a tune is played: what the C keeps from one write to the next.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Play {
    /// `octave`: currently selected octave.
    octave: i32,
    /// `whole`: whole-note time at current tempo, in milliseconds.
    whole: i32,
    /// `value`: whole divisor for note time, quarter note = 1.
    value: i32,
    /// `fill`: controls spacing of notes.
    fill: i32,
    /// `octtrack`: octave-tracking on?
    octtrack: bool,
    /// `octprefix`: override current octave-tracking state?
    octprefix: bool,
}

/// `whole` for `tempo` quarter notes in a minute.
const fn whole_note(tempo: i32) -> i32 {
    1000 * SECS_PER_MIN * WHOLE_NOTE / tempo
}

impl Play {
    /// `playinit`.
    const INIT: Self = Self {
        octave: DFLT_OCTAVE,
        whole: whole_note(DFLT_TEMPO),
        value: DFLT_VALUE,
        fill: NORMAL,
        octtrack: false,
        octprefix: true, // act as though there was an initial O(n)
    };

    /// `playtone`: what a note of `pitch`, a semitone of `PITCHTAB`, is for the current rhythm
    /// signature: a part `value` of the whole with `sustain` dots. A pitch of -1 is a pause; any
    /// other outside of the table is nothing.
    fn sound(&self, pitch: i32, value: i32, sustain: u32) -> Option<Note> {
        // this weirdness avoids floating-point arithmetic
        let dots = sustain.min(MAX_DOTS);
        let (snum, sdenom) = (NUM_MULT.pow(dots), DENOM_MULT.pow(dots));
        let (whole, value) = (i64::from(self.whole), i64::from(value));
        let (filltime, gap) = (i64::from(FILLTIME), i64::from(FILLTIME - self.fill));
        let ms = |v: i64| i32::try_from(v).unwrap_or(i32::MAX);

        let length = whole * snum / (value * sdenom);
        if pitch == -1 {
            return Some(Note {
                tone: None,
                rest: ms(length),
            });
        }
        let hz = *PITCHTAB.get(usize::try_from(pitch).ok()?)?;
        Some(Note {
            tone: Some((hz, ms(length - whole * gap / (value * filltime)))),
            rest: ms(whole * gap * snum / (filltime * value * sdenom)),
        })
    }

    /// A length: the number that comes next, or `or` when it is none that a note has.
    fn length(tune: &mut Tune<'_>, or: i32) -> i32 {
        let v = tune.number();
        if (1..=MIN_VALUE).contains(&v) { v } else { or }
    }

    /// The pitch of the letter `c`, with the accidental sign that may follow, in the octave that is
    /// selected or, when it is tracked, in the one closest to the last note's.
    fn pitch(&mut self, c: u8, tune: &mut Tune<'_>) -> i32 {
        let mut pitch = NOTETAB
            .get(usize::from(c - b'A'))
            .copied()
            .unwrap_or(0)
            .saturating_add(self.octave.saturating_mul(OCTAVE_NOTES));
        if tune.is(b'#') || tune.is(b'+') {
            pitch = pitch.saturating_add(1);
        } else if tune.is(b'-') {
            pitch = pitch.saturating_sub(1);
        }

        // If octave-tracking mode is on, and there has been no octave-setting prefix, find the version
        // of the current letter note closest to the last regardless of octave.
        if self.octtrack && !self.octprefix {
            let last = i64::from(tune.lastpitch);
            let far = |pitch: i32| (i64::from(pitch) - last).abs();
            let (up, down) = (OCTAVE_NOTES, -OCTAVE_NOTES);
            for (octave, by) in [(1, up), (-1, down)] {
                let other = pitch.saturating_add(by);
                if far(pitch) > far(other) {
                    self.octave = self.octave.saturating_add(octave);
                    pitch = other;
                }
            }
        }
        self.octprefix = false;
        tune.lastpitch = pitch;
        pitch
    }

    /// `playstring`, up to the next thing to hear: interpret an item from a notation string. `None`
    /// at its end.
    fn next(&mut self, tune: &mut Tune<'_>) -> Option<Note> {
        while let Some(c) = tune.eat(|_| true) {
            let note = match c.to_ascii_uppercase() {
                c @ b'A'..=b'G' => {
                    let pitch = self.pitch(c, tune);
                    // this may be followed by an override time value and/or sustain dots
                    let value = Self::length(tune, self.value);
                    self.sound(pitch, value, tune.dots())
                }
                b'O' => {
                    if tune.is(b'N') {
                        self.octtrack = false;
                        self.octprefix = false;
                    } else if tune.is(b'L') {
                        self.octtrack = true;
                    } else {
                        let v = tune.number();
                        self.octave = if v < NOCTAVES { v } else { DFLT_OCTAVE };
                        self.octprefix = true;
                    }
                    None
                }
                b'>' => {
                    // One that tracking took below the table stays there.
                    if (0..NOCTAVES - 1).contains(&self.octave) {
                        self.octave += 1;
                    }
                    self.octprefix = true;
                    None
                }
                b'<' => {
                    if self.octave > 0 {
                        self.octave -= 1;
                    }
                    self.octprefix = true;
                    None
                }
                b'N' => {
                    let n = tune.number();
                    self.sound(n - 1, self.value, tune.dots())
                }
                b'L' => {
                    self.value = Self::length(tune, DFLT_VALUE);
                    None
                }
                b'P' | b'~' => {
                    let value = Self::length(tune, self.value);
                    self.sound(-1, value, tune.dots())
                }
                b'T' => {
                    let tempo = tune.number();
                    let known = (MIN_TEMPO..=MAX_TEMPO).contains(&tempo);
                    self.whole = whole_note(if known { tempo } else { DFLT_TEMPO });
                    None
                }
                b'M' => {
                    if tune.is(b'N') {
                        self.fill = NORMAL;
                    } else if tune.is(b'L') {
                        self.fill = LEGATO;
                    } else if tune.is(b'S') {
                        self.fill = STACCATO;
                    }
                    None
                }
                _ => None,
            };
            if note.is_some() {
                return note;
            }
        }
        None
    }
}

/// The speaker as its programs have it.
struct Spkr {
    /// `spkr_active`: exclusion flag.
    active: bool,
    /// How a tune is played.
    play: Play,
}

/// `spkr_active` and what `playinit` sets.
static SPKR: Mutexed<Spkr> = Mutexed::new(
    IPL_NONE,
    Spkr {
        active: false,
        play: Play::INIT,
    },
);
/// `ppicookie`, and `spkr_attached`: there is one.
static PPICOOKIE: ReadMostly<Option<MArc<Pcppi>>> = ReadMostly::new(None);

/// `spkr_ca` with `spkr_cd`: spkr(4) at pcppi(4).
pub struct SpkrDriver;

/// `spkr_cd.cd_devs`.
pub static SPKR_UNITS: UnitTable = UnitTable::new();

/// spkr(4)'s row of the device switch, `cdev_spkr_init(NSPKR,spkr)`.
pub struct SpkrDev<G>(PhantomData<fn() -> G>);

impl<G> SpkrDev<G> {
    /// The row (zero-sized), for the machine's table.
    pub const NEW: Self = Self(PhantomData);
}

impl Driver for SpkrDriver {
    const NAME: &'static [u8] = b"spkr";
    const CLASS: Devclass = DV_DULL;
    type Bus = PcppiBus;
    type Softc = ();

    fn units() -> &'static UnitTable {
        &SPKR_UNITS
    }

    fn softc(_id: &Ident<'_>) {}

    /// `spkrprobe`: there is one.
    fn probe(_parent: Option<&DevRef>, _m: &Match, _pa: &PcppiAttachArgs) -> i32 {
        i32::from(PPICOOKIE.read().is_none())
    }

    /// `spkrattach`.
    fn attach(_parent: Option<&DevRef>, _dev: &DevRef, _sc: &(), pa: &PcppiAttachArgs) {
        printf(format_args!("\n"));
        drop(PPICOOKIE.replace(Some(pa.cookie.clone())));
    }
}

/// `tone`: emit tone of frequency freq for given number of milliseconds.
fn tone(freq: i32, ms: i32) {
    let cookie = PPICOOKIE.read().clone();
    if let Some(ppi) = cookie {
        ppi.bell(freq, ms, Until::Asleep);
    }
}

/// `rest`: rest for given number of milliseconds, giving up the timeslice so that other processes can
/// execute.
fn rest(ms: i32) {
    if ms > 0 {
        let nsecs = u64::from(ms.unsigned_abs()) * 1_000_000;
        let _ = tsleep_nsec(ptr::from_ref(&PPICOOKIE), SPKRPRI | PCATCH, "rest", nsecs);
    }
}

/// `ENXIO` for any other than the first.
fn first(dev: Dev) -> Result<(), Errno> {
    if minor(dev) == 0 {
        Ok(())
    } else {
        Err(Errno::ENXIO)
    }
}

/// `spkropen`.
fn spkropen(dev: Dev) -> Result<(), Errno> {
    first(dev)?;
    if PPICOOKIE.read().is_none() {
        return Err(Errno::ENXIO);
    }
    let mut s = SPKR.lock();
    if s.active {
        return Err(Errno::EBUSY);
    }
    *s = Spkr {
        active: true,
        play: Play::INIT,
    };
    Ok(())
}

/// `spkrwrite`: a block of a tune, played.
fn spkrwrite(dev: Dev, uio: &mut dyn UioMove) -> Result<(), Errno> {
    first(dev)?;
    let n = uio.resid().min(DEV_BSIZE);
    let mut inbuf = MArray::new(M_DEVBUF, M_WAITOK, n, |_| 0u8).ok_or(Errno::ENOMEM)?;
    uio.uiomove(&mut inbuf)?;
    let mut tune = Tune::new(&inbuf);
    loop {
        let note = SPKR.lock().play.next(&mut tune);
        let Some(note) = note else {
            return Ok(());
        };
        if let Some((hz, ms)) = note.tone {
            tone(hz, ms);
        }
        rest(note.rest);
    }
}

/// `spkrclose`.
fn spkrclose(dev: Dev) -> Result<(), Errno> {
    first(dev)?;
    tone(0, 0);
    SPKR.lock().active = false;
    Ok(())
}

/// A tone of an ioctl's: `EINVAL` for a negative one.
fn play_tone(t: &ToneT) -> Result<(), Errno> {
    if t.duration < 0 || t.frequency < 0 {
        return Err(Errno::EINVAL);
    }
    if t.frequency == 0 {
        rest(t.duration);
    } else {
        tone(t.frequency, t.duration);
    }
    Ok(())
}

/// `spkrioctl`.
fn spkrioctl(dev: Dev, cmd: u64, data: &[u8], flag: i32) -> Result<(), Errno> {
    first(dev)?;
    if matches!(cmd, SPKRTONE | SPKRTUNE) && flag & FWRITE == 0 {
        return Err(Errno::EACCES);
    }
    match cmd {
        SPKRTONE => play_tone(&pod_from_bytes(data).ok_or(Errno::EINVAL)?),
        SPKRTUNE => {
            let mut tp: usize = pod_from_bytes(data).ok_or(Errno::EINVAL)?;
            loop {
                let t = UserPtr::<ToneT>::new(tp).copyin()?;
                // One of no length ends the list, unless it is no tone at all.
                if t.duration == 0 && t.frequency >= 0 {
                    return Ok(());
                }
                play_tone(&t)?;
                tp = tp.wrapping_add(size_of::<ToneT>());
            }
        }
        _ => Err(Errno::ENOTTY),
    }
}

impl<G: ProcGlue> CharDevice<G> for SpkrDev<G> {
    fn open(&self, dev: Dev, _oflags: i32, _devtype: i32, _p: &Thread<G>) -> Result<(), Errno> {
        spkropen(dev)
    }

    fn close(
        &self,
        dev: Dev,
        _fflag: i32,
        _devtype: i32,
        _p: Option<&Thread<G>>,
    ) -> Result<(), Errno> {
        spkrclose(dev)
    }

    fn write(&self, dev: Dev, uio: &mut Uio<'_, G>, _ioflag: i32) -> Result<(), Errno> {
        spkrwrite(dev, uio)
    }

    fn ioctl(
        &self,
        dev: Dev,
        cmd: u64,
        data: &mut [u8],
        fflag: i32,
        _p: &Thread<G>,
    ) -> Result<(), Errno> {
        spkrioctl(dev, cmd, data, fflag)
    }
}

/// Host tests: the speaker of an earlier test forgotten, never freed, and closed.
#[cfg(test)]
fn spkr_test_reset() {
    core::mem::forget(PPICOOKIE.replace(None));
    SPKR.lock().active = false;
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // The interpreter alone, against what the C's arithmetic gives; the device over pcppi's chips.

    use std::boxed::Box;
    use std::vec::Vec;
    use std::{assert_eq, vec};

    use super::*;
    use crate::dev::isa::pcppi::tests::{Speaker, div};
    use crate::testutil;

    fn run(s: &str) -> (Play, Vec<Note>) {
        let mut play = Play::INIT;
        let mut tune = Tune::new(s.as_bytes());
        let notes = core::iter::from_fn(|| play.next(&mut tune)).collect();
        (play, notes)
    }

    fn note(hz: i32, ms: i32, rest: i32) -> Note {
        Note {
            tone: Some((hz, ms)),
            rest,
        }
    }

    fn pause(rest: i32) -> Note {
        Note { tone: None, rest }
    }

    #[test]
    fn a_tune_is_what_the_c_plays() {
        // T120: whole = 2000 ms, quarter = 500 ms, 7/8 sounded.
        let cases: &[(&str, &[Note])] = &[
            ("c", &[note(1047, 438, 62)]),
            ("C", &[note(1047, 438, 62)]),
            // A# in octave 2 is 466 Hz; an eighth (250 ms) dotted is 375 ms.
            ("o2a#8.", &[note(466, 344, 46)]),
            ("o2a+8.", &[note(466, 344, 46)]),
            ("c-", &[note(988, 438, 62)]),
            ("ml l16 t240 n1", &[note(65, 62, 0)]),
            ("ms c", &[note(1047, 375, 125)]),
            ("mx c", &[note(1047, 438, 62)]),
            ("p2 n0", &[pause(1000), pause(500)]),
            ("~64", &[pause(31)]),
            ("p..", &[pause(1125)]),
            ("n84 n85", &[note(7902, 438, 62)]),
            // Below the first octave: a pause for the semitone before, nothing below it.
            ("o0c-", &[pause(500)]),
            ("xyz!\n\0\u{e9}", &[]),
            ("", &[]),
            ("o", &[]),
            ("n", &[pause(500)]),
            ("c65", &[note(1047, 438, 62)]),
            ("c0", &[note(1047, 438, 62)]),
            ("c1", &[note(1047, 1750, 250)]),
        ];
        for (tune, want) in cases {
            assert_eq!(run(tune).1, *want, "{tune:?}");
        }
    }

    #[test]
    fn what_a_tune_leaves_for_the_next() {
        assert_eq!(run(">>>>").0.octave, NOCTAVES - 1);
        assert_eq!(run("<<<<<<").0.octave, 0);
        let p = run("ml l16 t240").0;
        assert_eq!((p.fill, p.value, p.whole), (LEGATO, 16, 1000));
        let p = run("o9 l99 t999").0;
        assert_eq!(
            (p.octave, p.value, p.whole),
            (DFLT_OCTAVE, DFLT_VALUE, 2000)
        );
        assert_eq!(run("t31").0.whole, 2000);
        assert_eq!(run("t32").0.whole, 7500);
        let p = run("ol").0;
        assert!(p.octtrack && p.octprefix);
        let p = run("olon").0;
        assert!(!p.octtrack && !p.octprefix);
    }

    #[test]
    fn octave_tracking() {
        // With tracking on, B after C goes down to the closest B, and C after it up again.
        let (p, out) = run("olcbc");
        assert_eq!(p.octave, DFLT_OCTAVE);
        let hz: Vec<_> = out.iter().map(|n| n.tone.unwrap().0).collect();
        assert_eq!(hz, [1047, 988, 1047]);
        // A prefix is stronger.
        let (_, out) = run("olco4b");
        assert_eq!(out[1].tone.unwrap().0, 1975);
        // Down and down it is out of the table, and says nothing.
        let (p, out) = run(&std::format!("ol{}", "cgdaebf+c+g+d+a+f".repeat(40)));
        assert!(p.octave < 0 && out.len() < 40, "{} {}", p.octave, out.len());

        // Just below the table, `>` and `<` leave it there.
        let fall = "cgdaebf+c+g+d+a+f".repeat(40);
        let (tune, heard) = (0..fall.len())
            .map(|n| std::format!("ol{}", &fall[..n]))
            .find_map(|tune| {
                let (p, out) = run(&tune);
                (p.octave == -1).then_some((tune, out.len()))
            })
            .expect("it falls one octave at a time");
        for up in [">c", ">>c", "<c", ">c>d"] {
            let (p, out) = run(&std::format!("{tune}{up}"));
            assert_eq!((p.octave, out.len()), (-1, heard), "{up}");
        }
        // An octave of its own is the way back.
        let (p, out) = run(&std::format!("{tune}o0>c"));
        assert_eq!((p.octave, out.last()), (1, run("o1c").1.last()));
    }

    #[test]
    fn numbers_and_dots_without_end() {
        for tune in [
            "c99999999999999999999",
            "o99999999999999999999c",
            "l99999999999999999999c",
            "t99999999999999999999c",
        ] {
            assert_eq!(run(tune).1, [note(1047, 438, 62)], "{tune}");
        }
        assert_eq!(run("n99999999999999999999").1, []);
        // Each dot is half as much again, as far as there is a length to say.
        let dots = |n: usize| run(&std::format!("p1{}", ".".repeat(n))).1[0].rest;
        assert_eq!(
            [dots(0), dots(1), dots(2), dots(3)],
            [2000, 3000, 4500, 6750]
        );
        assert_eq!(dots(11), 172_995);
        assert!(dots(24) > dots(23));
        assert_eq!(dots(510), dots(24));
        // The longest of all, at the slowest tempo.
        let (_, out) = run(&std::format!("t32mlc1{}", ".".repeat(500)));
        assert!(out[0].tone.unwrap().1 > 0);
        let (_, out) = run(&std::format!("t32msc1{}", ".".repeat(500)));
        assert!(out[0].rest > 0);
    }

    /// A program's write.
    struct Written(&'static [u8]);
    impl UioMove for Written {
        fn resid(&self) -> usize {
            self.0.len()
        }
        fn uiomove(&mut self, buf: &mut [u8]) -> Result<(), Errno> {
            let (now, later) = self.0.split_at(buf.len());
            buf.copy_from_slice(now);
            self.0 = later;
            Ok(())
        }
        fn nonblock(&self) -> bool {
            false
        }
        fn is_write(&self) -> bool {
            true
        }
        fn set_resid(&mut self, _resid: usize) {}
    }

    /// `/dev/speaker` over pcppi's chips; a sleep ends the tone that it is for.
    fn speaker() -> Speaker {
        let s = Speaker::new();
        spkr_test_reset();
        assert_eq!(spkropen(0), Err(Errno::ENXIO), "none attached");
        let ppi = s.pcppi();
        drop(PPICOOKIE.replace(Some(ppi.clone())));
        testutil::set_cold(false);
        testutil::on_sleep(Some(Box::new(move || ppi.bell(0, 0, Until::Rung))));
        s
    }

    #[test]
    fn a_program_has_the_speaker_to_itself() {
        let s = speaker();
        assert_eq!(spkropen(1), Err(Errno::ENXIO));
        assert_eq!(spkropen(0), Ok(()));
        assert_eq!(spkropen(0), Err(Errno::EBUSY));
        let mut tune = Written(b"o3 l64 a");
        assert_eq!(spkrwrite(0, &mut tune), Ok(()));
        assert_eq!(s.heard(), [div(880), 0]);
        // The next write goes on where this one was.
        assert_eq!(spkrwrite(0, &mut Written(b"a")), Ok(()));
        assert_eq!(s.heard(), [div(880), 0]);
        // A block at a time.
        let long: &'static [u8] = Box::leak(vec![b' '; DEV_BSIZE + 1].into_boxed_slice());
        let mut tune = Written(long);
        assert_eq!(spkrwrite(0, &mut tune), Ok(()));
        assert_eq!(tune.resid(), 1);
        assert_eq!(spkrwrite(1, &mut Written(b"a")), Err(Errno::ENXIO));

        assert_eq!(spkrclose(0), Ok(()));
        // The next opener starts afresh.
        assert_eq!(spkropen(0), Ok(()));
        assert_eq!(SPKR.lock().play, Play::INIT);
        assert_eq!(spkrclose(0), Ok(()));
        assert_eq!(s.heard(), []);
        spkr_test_reset();
    }

    #[test]
    fn the_ioctls_are_a_tone_and_a_list_of_them() {
        let s = speaker();
        let arg = |frequency, duration| {
            let mut d = [0u8; 8];
            d[..4].copy_from_slice(&i32::to_ne_bytes(frequency));
            d[4..].copy_from_slice(&i32::to_ne_bytes(duration));
            d
        };
        let ioctl = |cmd, d: &[u8]| spkrioctl(0, cmd, d, FWRITE);
        assert_eq!(ioctl(SPKRTONE, &arg(440, 1)), Ok(()));
        assert_eq!(s.heard(), [div(440), 0]);
        assert_eq!(ioctl(SPKRTONE, &arg(0, 1)), Ok(()));
        assert_eq!(s.heard(), []);
        for (hz, ms) in [(-1, 1), (1, -1)] {
            assert_eq!(ioctl(SPKRTONE, &arg(hz, ms)), Err(Errno::EINVAL));
        }
        assert_eq!(ioctl(SPKRTONE, &[0; 7]), Err(Errno::EINVAL));
        assert_eq!(ioctl(0, &arg(1, 1)), Err(Errno::ENOTTY));
        assert_eq!(spkrioctl(0, 0, &[], 0), Err(Errno::ENOTTY));
        for cmd in [SPKRTONE, SPKRTUNE] {
            assert_eq!(spkrioctl(0, cmd, &arg(1, 1), 0), Err(Errno::EACCES));
            assert_eq!(spkrioctl(1, cmd, &arg(1, 1), FWRITE), Err(Errno::ENXIO));
        }

        let page = testutil::USER_BASE + 0x3_5000;
        let put = |i: usize, hz, ms| {
            let t = ToneT {
                frequency: hz,
                duration: ms,
            };
            UserPtr::<ToneT>::new(page + 8 * i).copyout(&t).unwrap();
        };
        put(0, 440, 1);
        put(1, 0, 1);
        put(2, 880, 1);
        put(3, 5, 0);
        assert_eq!(ioctl(SPKRTUNE, &page.to_ne_bytes()), Ok(()));
        assert_eq!(s.heard(), [div(440), 0, div(880), 0]);
        put(3, -5, 0);
        assert_eq!(ioctl(SPKRTUNE, &page.to_ne_bytes()), Err(Errno::EINVAL));
        assert_eq!(ioctl(SPKRTUNE, &0usize.to_ne_bytes()), Err(Errno::EFAULT));
        spkr_test_reset();
    }
}
/* </TESTS> */
