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
//! audio(4)'s `bsd` side, `dev/audio.c`: the names the device switch (`cdevsw[42]`) and
//! `cfdata[]` know, bound to the kernel's driver (`kernel::dev::audio`, N7.12a): `NAUDIO`,
//! `audio_cd`, [`AUDIO`] (`cfdata[]`'s row, `Cfdata::native`) and `audioopen` ..
//! `audiokqfilter`.
//!
//! Upstream: sys/dev/audio.c @ 3ce1f3f79392
//! LZ: sys/dev/audio.rs@e8249449d905
//!
//! ## Deviations
//! - None of its own; the driver's are the kernel module's.
//!
//! ## Redesign
//! - N7.12a (the flip): the midlayer, its softc, the rings, the mixer, the filters, the
//!   volume keys and `kern.audio` are the kernel's (`kernel::dev::audio`'s documentation has
//!   the shape); LZ's `bsd` copy and its `unsafe` are gone. What stays is what the device
//!   switch (N8) and `cfdata[]` (N9) name, in the shape of wskbd's
//!   (`dev/wscons/wskbd.rs`): the switch's entry points over the kernel's with `bsd`'s glue
//!   (`BsdProcGlue`), a read or a write lent as a `TtyUio`. The hardware drivers' side
//!   (`audio_attach_mi`, `AudioHw`) is the kernel's `dev::audio_if`; `bsd`'s legacy edge
//!   (`dev/audio_if.rs`) went with azalia at N7.12c.
//! - N8.8a: [`AUDIO_ROW`] is audio(4)'s row of the device switch, the kernel's
//!   `AudioDev` over `bsd`'s glue, which `sys::specdev::cdev_role_native` (arm64's and the
//!   host's `Conf::cdev_role`) answers for major 42: the kernel's switch dispatches to it
//!   directly. `cdevsw[42]` and the six thunks below stay
//!   for what still reads `bsd`'s table (N8.8b).

use kernel::dev::audio as kaudio;
use kernel::dev::audio::{Audio, AudioDev};
use kernel::dev::device::Typed;

use crate::kern::proc_glue::BsdProcGlue;
use crate::kern::tty::TtyUio;
use crate::sys::device::{Cfdriver, DV_DULL};
use crate::sys::errno::Errno;
use crate::sys::event::Knote;
use crate::sys::proc::Proc;
use crate::sys::types::Dev;
use crate::sys::uio::Uio;

/// `NAUDIO`: `audio* at ...` is configured (`needs-flag`).
pub const NAUDIO: i32 = 1;

/// `audio_cd`'s name, which `cfdata[]`'s `audio*` row prints (UKC); the row's driver is the
/// kernel's ([`AUDIO`], `Cfdata::native`).
pub static AUDIO_CD: Cfdriver = Cfdriver::new(b"audio", DV_DULL, 0);

/// audio(4), the kernel's driver over `bsd`'s glue: `cfdata[]`'s row.
pub static AUDIO: Typed<Audio<BsdProcGlue>> = Typed::NEW;

/// audio(4)'s row of the device switch over `bsd`'s glue (`cdev_audio_init(NAUDIO, audio)`),
/// the role the machine's `cdev_role` answers for audio's major.
pub static AUDIO_ROW: AudioDev<BsdProcGlue> = AudioDev::NEW;

/// `audioopen`: open `/dev/audioN` or `/dev/audioctlN` (the kernel's).
pub fn audioopen(dev: Dev, flags: i32, mode: i32, p: &Proc) -> Result<(), Errno> {
    kaudio::audioopen::<BsdProcGlue>(dev, flags, mode, p)
}

/// `audioclose`.
pub fn audioclose(dev: Dev, flags: i32, ifmt: i32, p: Option<&Proc>) -> Result<(), Errno> {
    kaudio::audioclose::<BsdProcGlue>(dev, flags, ifmt, p)
}

/// `audioread`.
pub fn audioread(dev: Dev, uio: &mut Uio<'_>, ioflag: i32) -> Result<(), Errno> {
    kaudio::audioread::<BsdProcGlue>(dev, &mut TtyUio { uio }, ioflag)
}

/// `audiowrite`.
pub fn audiowrite(dev: Dev, uio: &mut Uio<'_>, ioflag: i32) -> Result<(), Errno> {
    kaudio::audiowrite::<BsdProcGlue>(dev, &mut TtyUio { uio }, ioflag)
}

/// `audioioctl`.
pub fn audioioctl(dev: Dev, cmd: u64, data: &mut [u8], flag: i32, p: &Proc) -> Result<(), Errno> {
    kaudio::audioioctl::<BsdProcGlue>(dev, cmd, data, flag, p)
}

/// `audiokqfilter`.
pub fn audiokqfilter(dev: Dev, kn: &Knote) -> Result<(), Errno> {
    kaudio::audiokqfilter::<BsdProcGlue>(dev, kn)
}
/* </CODE> */
