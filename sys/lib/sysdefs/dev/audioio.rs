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
 * Copyright (c) 1991-1993 Regents of the University of California.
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
//! `<sys/audioio.h>`: the audio(4) and mixer ioctls and the structures they carry, shared
//! between the kernel and the processes that use `/dev/audioN` and `/dev/audioctlN`.
//!
//! Upstream: sys/sys/audioio.h @ 3ce1f3f79392
//! LZ: sys/sys/audioio.rs@e8249449d905
//!
//! Every structure here crosses the `ioctl(2)` boundary, so each is `#[repr(C)]` with the C
//! layout (no implicit padding, which `abi_pod!` and a test pin).
//!
//! ## Deviations
//! - `AUDIO_INITPAR(p)` (a `memset` to `0xff`) is [`AudioSwpar::initpar`]; the C macro has
//!   no other meaning.
//! - The typedef names (`audio_device_t`, `mixer_level_t`, `mixer_devinfo_t`,
//!   `mixer_ctrl_t`, `audio_mixer_name_t`) and the struct tags are one Rust type each.
//! - The `AudioN*`/`AudioC*` names are byte strings without the NUL; `strlcpy` adds it.
//!
//! ## Redesign
//! - N7.12a: the header is `sysdefs`' (decision 54), for the kernel's audio(4); `bsd`'s
//!   `sys/audioio.rs`, LZ's copy for the legacy hardware drivers, went at N7.12c with
//!   azalia(4) (uaudio(4) at N7.10d; x86's auich, eap and ac97 name it until N10), and
//!   pledge(2)'s ioctl list reads its codes here. Every structure is `AbiPod`
//!   through [`crate::abi_pod!`] (LZ: 7 `unsafe impl AbiPod`).
//! - The two unions (`mixer_devinfo.un`, `mixer_ctrl.un`; LZ: byte arrays read through an
//!   `unsafe trait UnionView` and `unsafe` reference casts) are their bytes in a
//!   `#[repr(C, align(4))]` structure with one accessor pair per member, as cdio's
//!   (`crate::dev::cdio`) and `docs/IDIOMS.md`'s union row: the getter copies the member out
//!   of the bytes, the setter copies it back, field by field at the member's own offsets
//!   (the private `Image` trait), so a store leaves the bytes past the member as the C's
//!   does. Every member is `AbiPod`, so a large one (`un.e`, `un.s`: 772 bytes) is also
//!   reachable in place through `hal::mem::pod::view_mut` of the bytes, which the alignment
//!   allows.
//! - Sizes, member offsets and every ioctl number are pinned by table tests; LZ's tests are
//!   kept.
//! - N9.0.7: `c_abi!` binds every public item to its C name, and `crate::check` holds its value
//!   or layout to the header's in every build.

use core::mem::size_of;

use crate::base::ioccom::{_io, _ior, _iowr};

crate::c_abi! {
    after "sys/types.h", "sys/ioccom.h";
    rust MIXER_DEVINFO_UN_SIZE, MIXER_CTRL_UN_SIZE;
    struct audio_swpar = AudioSwpar;
    struct audio_status = AudioStatus;
    struct audio_device = AudioDevice;
    struct audio_pos = AudioPos;
    struct mixer_level = MixerLevel;
    struct audio_mixer_name = AudioMixerName;
    struct audio_mixer_enum.member[] = AudioMixerEnumMember;
    struct audio_mixer_enum = AudioMixerEnum;
    struct audio_mixer_set.member[] = AudioMixerSetMember;
    struct audio_mixer_set = AudioMixerSet;
    struct audio_mixer_value = AudioMixerValue;
    struct mixer_devinfo.un = MixerDevinfoUn { bytes = "e" };
    struct mixer_devinfo = MixerDevinfo;
    struct mixer_ctrl.un = MixerCtrlUn { bytes = "value" };
    struct mixer_ctrl = MixerCtrl;
}

/// Implements [`Image`] for a union member: each listed field read from and written to its
/// offset in the structure (the fields as `abi_pod!` lists them, so the image is the whole
/// structure).
macro_rules! image {
    ($t:ident { $($f:ident : $ft:ty),+ $(,)? }) => {
        impl Image for $t {
            #[inline]
            fn read(b: &[u8]) -> Self {
                Self {
                    $($f: <$ft as Image>::read(&b[core::mem::offset_of!($t, $f)..]),)+
                }
            }

            #[inline]
            fn write(&self, b: &mut [u8]) {
                $(self.$f.write(&mut b[core::mem::offset_of!($t, $f)..]);)+
            }
        }
    };
}

/// `AUMODE_PLAY`.
pub const AUMODE_PLAY: i32 = 0x01;
/// `AUMODE_RECORD`.
pub const AUMODE_RECORD: i32 = 0x02;

/// `struct audio_swpar`: argument to `AUDIO_SETPAR` and `AUDIO_GETPAR`. A member left at
/// `~0` (see [`AudioSwpar::initpar`]) is not changed by `AUDIO_SETPAR`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AudioSwpar {
    /// `sig`: if 1, encoding is signed.
    pub sig: u32,
    /// `le`: if 1, encoding is little-endian.
    pub le: u32,
    /// `bits`: bits per sample.
    pub bits: u32,
    /// `bps`: bytes per sample.
    pub bps: u32,
    /// `msb`: if 1, bits are msb-aligned.
    pub msb: u32,
    /// `rate`: common play & rec sample rate.
    pub rate: u32,
    /// `pchan`: play channels.
    pub pchan: u32,
    /// `rchan`: rec channels.
    pub rchan: u32,
    /// `nblks`: number of blocks in play buffer.
    pub nblks: u32,
    /// `round`: common frames per block.
    pub round: u32,
    /// `_spare`.
    pub _spare: [u32; 6],
}

impl AudioSwpar {
    /// `AUDIO_INITPAR(p)`: every member set to all ones, "not specified".
    pub const fn initpar() -> Self {
        Self {
            sig: !0,
            le: !0,
            bits: !0,
            bps: !0,
            msb: !0,
            rate: !0,
            pchan: !0,
            rchan: !0,
            nblks: !0,
            round: !0,
            _spare: [!0; 6],
        }
    }
}

crate::abi_pod!(AudioSwpar {
    sig: u32,
    le: u32,
    bits: u32,
    bps: u32,
    msb: u32,
    rate: u32,
    pchan: u32,
    rchan: u32,
    nblks: u32,
    round: u32,
    _spare: [u32; 6],
});

/// `struct audio_status`: argument to `AUDIO_GETSTATUS`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AudioStatus {
    /// `mode`: `AUMODE_*`.
    pub mode: i32,
    /// `pause`.
    pub pause: i32,
    /// `active`.
    pub active: i32,
    /// `_spare`.
    pub _spare: [i32; 5],
}

crate::abi_pod!(AudioStatus {
    mode: i32,
    pause: i32,
    active: i32,
    _spare: [i32; 5],
});

/// `MAX_AUDIO_DEV_LEN`.
pub const MAX_AUDIO_DEV_LEN: usize = 16;

/// `struct audio_device` (`audio_device_t`): parameter for the `AUDIO_GETDEV` ioctl, to
/// determine current audio devices.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AudioDevice {
    /// `name`.
    pub name: [u8; MAX_AUDIO_DEV_LEN],
    /// `version`.
    pub version: [u8; MAX_AUDIO_DEV_LEN],
    /// `config`.
    pub config: [u8; MAX_AUDIO_DEV_LEN],
}

crate::abi_pod!(AudioDevice {
    name: [u8; MAX_AUDIO_DEV_LEN],
    version: [u8; MAX_AUDIO_DEV_LEN],
    config: [u8; MAX_AUDIO_DEV_LEN],
});

/// `struct audio_pos`: argument to `AUDIO_GETPOS`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AudioPos {
    /// `play_pos`: total bytes played.
    pub play_pos: u32,
    /// `play_xrun`: bytes of silence inserted.
    pub play_xrun: u32,
    /// `rec_pos`: total bytes recorded.
    pub rec_pos: u32,
    /// `rec_xrun`: bytes dropped.
    pub rec_xrun: u32,
}

crate::abi_pod!(AudioPos {
    play_pos: u32,
    play_xrun: u32,
    rec_pos: u32,
    rec_xrun: u32,
});

// Audio device operations

/// `AUDIO_GETDEV`.
pub const AUDIO_GETDEV: u64 = _ior::<AudioDevice>(b'A', 27);
/// `AUDIO_GETPOS`.
pub const AUDIO_GETPOS: u64 = _ior::<AudioPos>(b'A', 35);
/// `AUDIO_GETPAR`.
pub const AUDIO_GETPAR: u64 = _ior::<AudioSwpar>(b'A', 36);
/// `AUDIO_SETPAR`.
pub const AUDIO_SETPAR: u64 = _iowr::<AudioSwpar>(b'A', 37);
/// `AUDIO_START`.
pub const AUDIO_START: u64 = _io(b'A', 38);
/// `AUDIO_STOP`.
pub const AUDIO_STOP: u64 = _io(b'A', 39);
/// `AUDIO_GETSTATUS`.
pub const AUDIO_GETSTATUS: u64 = _ior::<AudioStatus>(b'A', 40);

// Mixer device

/// `AUDIO_MIN_GAIN`.
pub const AUDIO_MIN_GAIN: i32 = 0;
/// `AUDIO_MAX_GAIN`.
pub const AUDIO_MAX_GAIN: i32 = 255;

/// `struct mixer_level` (`mixer_level_t`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MixerLevel {
    /// `num_channels`.
    pub num_channels: i32,
    /// `level[num_channels]`.
    pub level: [u8; 8],
}

crate::abi_pod!(MixerLevel {
    num_channels: i32,
    level: [u8; 8],
});
image!(MixerLevel {
    num_channels: i32,
    level: [u8; 8],
});

/// `AUDIO_MIXER_LEVEL_MONO`.
pub const AUDIO_MIXER_LEVEL_MONO: usize = 0;
/// `AUDIO_MIXER_LEVEL_LEFT`.
pub const AUDIO_MIXER_LEVEL_LEFT: usize = 0;
/// `AUDIO_MIXER_LEVEL_RIGHT`.
pub const AUDIO_MIXER_LEVEL_RIGHT: usize = 1;

// Device operations

/// `struct audio_mixer_name` (`audio_mixer_name_t`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AudioMixerName {
    /// `name`.
    pub name: [u8; MAX_AUDIO_DEV_LEN],
    /// `msg_id`.
    pub msg_id: i32,
}

crate::abi_pod!(AudioMixerName {
    name: [u8; MAX_AUDIO_DEV_LEN],
    msg_id: i32,
});
image!(AudioMixerName {
    name: [u8; MAX_AUDIO_DEV_LEN],
    msg_id: i32,
});

/// `AUDIO_MIXER_CLASS`.
pub const AUDIO_MIXER_CLASS: i32 = 0;
/// `AUDIO_MIXER_ENUM`.
pub const AUDIO_MIXER_ENUM: i32 = 1;
/// `AUDIO_MIXER_SET`.
pub const AUDIO_MIXER_SET: i32 = 2;
/// `AUDIO_MIXER_VALUE`.
pub const AUDIO_MIXER_VALUE: i32 = 3;
/// `AUDIO_MIXER_LAST`.
pub const AUDIO_MIXER_LAST: i32 = -1;

/// A member of `struct audio_mixer_enum`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AudioMixerEnumMember {
    /// `label`.
    pub label: AudioMixerName,
    /// `ord`.
    pub ord: i32,
}

crate::abi_pod!(AudioMixerEnumMember {
    label: AudioMixerName,
    ord: i32,
});
image!(AudioMixerEnumMember {
    label: AudioMixerName,
    ord: i32,
});

/// `struct audio_mixer_enum`: the members of an `AUDIO_MIXER_ENUM` control.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AudioMixerEnum {
    /// `num_mem`.
    pub num_mem: i32,
    /// `member`.
    pub member: [AudioMixerEnumMember; 32],
}

crate::abi_pod!(AudioMixerEnum {
    num_mem: i32,
    member: [AudioMixerEnumMember; 32],
});
image!(AudioMixerEnum {
    num_mem: i32,
    member: [AudioMixerEnumMember; 32],
});

/// A member of `struct audio_mixer_set`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AudioMixerSetMember {
    /// `label`.
    pub label: AudioMixerName,
    /// `mask`.
    pub mask: i32,
}

crate::abi_pod!(AudioMixerSetMember {
    label: AudioMixerName,
    mask: i32,
});
image!(AudioMixerSetMember {
    label: AudioMixerName,
    mask: i32,
});

/// `struct audio_mixer_set`: the members of an `AUDIO_MIXER_SET` control.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AudioMixerSet {
    /// `num_mem`.
    pub num_mem: i32,
    /// `member`.
    pub member: [AudioMixerSetMember; 32],
}

crate::abi_pod!(AudioMixerSet {
    num_mem: i32,
    member: [AudioMixerSetMember; 32],
});
image!(AudioMixerSet {
    num_mem: i32,
    member: [AudioMixerSetMember; 32],
});

/// `struct audio_mixer_value`: the shape of an `AUDIO_MIXER_VALUE` control.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AudioMixerValue {
    /// `units`.
    pub units: AudioMixerName,
    /// `num_channels`.
    pub num_channels: i32,
    /// `delta`.
    pub delta: i32,
}

crate::abi_pod!(AudioMixerValue {
    units: AudioMixerName,
    num_channels: i32,
    delta: i32,
});
image!(AudioMixerValue {
    units: AudioMixerName,
    num_channels: i32,
    delta: i32,
});

/// The size of `mixer_devinfo.un`: its largest member.
pub const MIXER_DEVINFO_UN_SIZE: usize = size_of::<AudioMixerEnum>();

/// `union { e, s, v } un` of `struct mixer_devinfo`: the union's bytes, 4-aligned as in C,
/// with one accessor pair per member (a member copied out and back; in place, `view_mut` of
/// [`MixerDevinfoUn::bytes`]).
#[repr(C, align(4))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MixerDevinfoUn {
    /// The union's bytes.
    pub bytes: [u8; MIXER_DEVINFO_UN_SIZE],
}

impl MixerDevinfoUn {
    /// All zeros.
    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            bytes: [0; MIXER_DEVINFO_UN_SIZE],
        }
    }

    /// `un.e`.
    #[inline]
    pub fn e(&self) -> AudioMixerEnum {
        Image::read(&self.bytes)
    }

    /// `un.e = *v`.
    #[inline]
    pub fn set_e(&mut self, v: &AudioMixerEnum) {
        v.write(&mut self.bytes);
    }

    /// `un.s`.
    #[inline]
    pub fn s(&self) -> AudioMixerSet {
        Image::read(&self.bytes)
    }

    /// `un.s = *v`.
    #[inline]
    pub fn set_s(&mut self, v: &AudioMixerSet) {
        v.write(&mut self.bytes);
    }

    /// `un.v`.
    #[inline]
    pub fn v(&self) -> AudioMixerValue {
        Image::read(&self.bytes)
    }

    /// `un.v = *v`.
    #[inline]
    pub fn set_v(&mut self, v: &AudioMixerValue) {
        v.write(&mut self.bytes);
    }
}

crate::abi_pod!(MixerDevinfoUn {
    bytes: [u8; MIXER_DEVINFO_UN_SIZE],
});

/// `struct mixer_devinfo` (`mixer_devinfo_t`): one mixer control, as `AUDIO_MIXER_DEVINFO`
/// and the drivers' `query_devinfo` describe it.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MixerDevinfo {
    /// `index`.
    pub index: i32,
    /// `label`.
    pub label: AudioMixerName,
    /// `type`: `AUDIO_MIXER_*`.
    pub type_: i32,
    /// `mixer_class`.
    pub mixer_class: i32,
    /// `next`.
    pub next: i32,
    /// `prev`.
    pub prev: i32,
    /// `un`.
    pub un: MixerDevinfoUn,
}

impl MixerDevinfo {
    /// All zeros.
    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            index: 0,
            label: AudioMixerName {
                name: [0; MAX_AUDIO_DEV_LEN],
                msg_id: 0,
            },
            type_: 0,
            mixer_class: 0,
            next: 0,
            prev: 0,
            un: MixerDevinfoUn::zeroed(),
        }
    }
}

crate::abi_pod!(MixerDevinfo {
    index: i32,
    label: AudioMixerName,
    type_: i32,
    mixer_class: i32,
    next: i32,
    prev: i32,
    un: MixerDevinfoUn,
});

/// The size of `mixer_ctrl.un`: its largest member.
pub const MIXER_CTRL_UN_SIZE: usize = size_of::<MixerLevel>();

/// `union { ord, mask, value } un` of `struct mixer_ctrl`: the union's bytes, 4-aligned as
/// in C, with one accessor pair per member.
#[repr(C, align(4))]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MixerCtrlUn {
    /// The union's bytes.
    pub bytes: [u8; MIXER_CTRL_UN_SIZE],
}

impl MixerCtrlUn {
    /// All zeros.
    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            bytes: [0; MIXER_CTRL_UN_SIZE],
        }
    }

    /// `un.ord`: an enum control's value.
    #[inline]
    pub fn ord(&self) -> i32 {
        Image::read(&self.bytes)
    }

    /// `un.ord = ord`.
    #[inline]
    pub fn set_ord(&mut self, ord: i32) {
        ord.write(&mut self.bytes);
    }

    /// `un.mask`: a set control's value.
    #[inline]
    pub fn mask(&self) -> i32 {
        Image::read(&self.bytes)
    }

    /// `un.mask = mask`.
    #[inline]
    pub fn set_mask(&mut self, mask: i32) {
        mask.write(&mut self.bytes);
    }

    /// `un.value`: a value control's levels.
    #[inline]
    pub fn value(&self) -> MixerLevel {
        Image::read(&self.bytes)
    }

    /// `un.value = *v`.
    #[inline]
    pub fn set_value(&mut self, v: &MixerLevel) {
        v.write(&mut self.bytes);
    }
}

crate::abi_pod!(MixerCtrlUn {
    bytes: [u8; MIXER_CTRL_UN_SIZE],
});

/// `struct mixer_ctrl` (`mixer_ctrl_t`): the value of one mixer control.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MixerCtrl {
    /// `dev`: the control's index.
    pub dev: i32,
    /// `type`: `AUDIO_MIXER_*`.
    pub type_: i32,
    /// `un`.
    pub un: MixerCtrlUn,
}

crate::abi_pod!(MixerCtrl {
    dev: i32,
    type_: i32,
    un: MixerCtrlUn,
});

// Mixer operations

/// `AUDIO_MIXER_READ`.
pub const AUDIO_MIXER_READ: u64 = _iowr::<MixerCtrl>(b'M', 0);
/// `AUDIO_MIXER_WRITE`.
pub const AUDIO_MIXER_WRITE: u64 = _iowr::<MixerCtrl>(b'M', 1);
/// `AUDIO_MIXER_DEVINFO`.
pub const AUDIO_MIXER_DEVINFO: u64 = _iowr::<MixerDevinfo>(b'M', 2);

// Well known device names

/// `AudioNmicrophone`.
#[allow(non_upper_case_globals)] // the C name
pub const AudioNmicrophone: &[u8] = b"mic";
/// `AudioNline`.
#[allow(non_upper_case_globals)] // the C name
pub const AudioNline: &[u8] = b"line";
/// `AudioNcd`.
#[allow(non_upper_case_globals)] // the C name
pub const AudioNcd: &[u8] = b"cd";
/// `AudioNdac`.
#[allow(non_upper_case_globals)] // the C name
pub const AudioNdac: &[u8] = b"dac";
/// `AudioNaux`.
#[allow(non_upper_case_globals)] // the C name
pub const AudioNaux: &[u8] = b"aux";
/// `AudioNrecord`.
#[allow(non_upper_case_globals)] // the C name
pub const AudioNrecord: &[u8] = b"record";
/// `AudioNvolume`.
#[allow(non_upper_case_globals)] // the C name
pub const AudioNvolume: &[u8] = b"volume";
/// `AudioNmonitor`.
#[allow(non_upper_case_globals)] // the C name
pub const AudioNmonitor: &[u8] = b"monitor";
/// `AudioNtreble`.
#[allow(non_upper_case_globals)] // the C name
pub const AudioNtreble: &[u8] = b"treble";
/// `AudioNmid`.
#[allow(non_upper_case_globals)] // the C name
pub const AudioNmid: &[u8] = b"mid";
/// `AudioNbass`.
#[allow(non_upper_case_globals)] // the C name
pub const AudioNbass: &[u8] = b"bass";
/// `AudioNbassboost`.
#[allow(non_upper_case_globals)] // the C name
pub const AudioNbassboost: &[u8] = b"bassboost";
/// `AudioNspeaker`.
#[allow(non_upper_case_globals)] // the C name
pub const AudioNspeaker: &[u8] = b"spkr";
/// `AudioNheadphone`.
#[allow(non_upper_case_globals)] // the C name
pub const AudioNheadphone: &[u8] = b"hp";
/// `AudioNoutput`.
#[allow(non_upper_case_globals)] // the C name
pub const AudioNoutput: &[u8] = b"output";
/// `AudioNinput`.
#[allow(non_upper_case_globals)] // the C name
pub const AudioNinput: &[u8] = b"input";
/// `AudioNmaster`.
#[allow(non_upper_case_globals)] // the C name
pub const AudioNmaster: &[u8] = b"master";
/// `AudioNstereo`.
#[allow(non_upper_case_globals)] // the C name
pub const AudioNstereo: &[u8] = b"stereo";
/// `AudioNmono`.
#[allow(non_upper_case_globals)] // the C name
pub const AudioNmono: &[u8] = b"mono";
/// `AudioNloudness`.
#[allow(non_upper_case_globals)] // the C name
pub const AudioNloudness: &[u8] = b"loudness";
/// `AudioNspatial`.
#[allow(non_upper_case_globals)] // the C name
pub const AudioNspatial: &[u8] = b"spatial";
/// `AudioNsurround`.
#[allow(non_upper_case_globals)] // the C name
pub const AudioNsurround: &[u8] = b"surround";
/// `AudioNpseudo`.
#[allow(non_upper_case_globals)] // the C name
pub const AudioNpseudo: &[u8] = b"pseudo";
/// `AudioNmute`.
#[allow(non_upper_case_globals)] // the C name
pub const AudioNmute: &[u8] = b"mute";
/// `AudioNenhanced`.
#[allow(non_upper_case_globals)] // the C name
pub const AudioNenhanced: &[u8] = b"enhanced";
/// `AudioNpreamp`.
#[allow(non_upper_case_globals)] // the C name
pub const AudioNpreamp: &[u8] = b"preamp";
/// `AudioNon`.
#[allow(non_upper_case_globals)] // the C name
pub const AudioNon: &[u8] = b"on";
/// `AudioNoff`.
#[allow(non_upper_case_globals)] // the C name
pub const AudioNoff: &[u8] = b"off";
/// `AudioNmode`.
#[allow(non_upper_case_globals)] // the C name
pub const AudioNmode: &[u8] = b"mode";
/// `AudioNsource`.
#[allow(non_upper_case_globals)] // the C name
pub const AudioNsource: &[u8] = b"source";
/// `AudioNfmsynth`.
#[allow(non_upper_case_globals)] // the C name
pub const AudioNfmsynth: &[u8] = b"fmsynth";
/// `AudioNwave`.
#[allow(non_upper_case_globals)] // the C name
pub const AudioNwave: &[u8] = b"wave";
/// `AudioNmidi`.
#[allow(non_upper_case_globals)] // the C name
pub const AudioNmidi: &[u8] = b"midi";
/// `AudioNmixerout`.
#[allow(non_upper_case_globals)] // the C name
pub const AudioNmixerout: &[u8] = b"mixerout";
/// `AudioNswap`: swap left and right channels.
#[allow(non_upper_case_globals)] // the C name
pub const AudioNswap: &[u8] = b"swap";
/// `AudioNagc`.
#[allow(non_upper_case_globals)] // the C name
pub const AudioNagc: &[u8] = b"agc";
/// `AudioNdelay`.
#[allow(non_upper_case_globals)] // the C name
pub const AudioNdelay: &[u8] = b"delay";
/// `AudioNselect`: select destination.
#[allow(non_upper_case_globals)] // the C name
pub const AudioNselect: &[u8] = b"select";
/// `AudioNvideo`.
#[allow(non_upper_case_globals)] // the C name
pub const AudioNvideo: &[u8] = b"video";
/// `AudioNcenter`.
#[allow(non_upper_case_globals)] // the C name
pub const AudioNcenter: &[u8] = b"center";
/// `AudioNdepth`.
#[allow(non_upper_case_globals)] // the C name
pub const AudioNdepth: &[u8] = b"depth";
/// `AudioNlfe`.
#[allow(non_upper_case_globals)] // the C name
pub const AudioNlfe: &[u8] = b"lfe";
/// `AudioNextamp`.
#[allow(non_upper_case_globals)] // the C name
pub const AudioNextamp: &[u8] = b"extamp";

/// `AudioCinputs`.
#[allow(non_upper_case_globals)] // the C name
pub const AudioCinputs: &[u8] = b"inputs";
/// `AudioCoutputs`.
#[allow(non_upper_case_globals)] // the C name
pub const AudioCoutputs: &[u8] = b"outputs";
/// `AudioCrecord`.
#[allow(non_upper_case_globals)] // the C name
pub const AudioCrecord: &[u8] = b"record";
/// `AudioCmonitor`.
#[allow(non_upper_case_globals)] // the C name
pub const AudioCmonitor: &[u8] = b"monitor";
/// `AudioCequalization`.
#[allow(non_upper_case_globals)] // the C name
pub const AudioCequalization: &[u8] = b"equalization";

/// A union member's image in the union's bytes: read from and written to its front, field by
/// field at the structure's own offsets, so a write leaves the bytes past the member as they
/// were, as a store to a C union member does.
trait Image: Sized {
    /// The value at the front of `b`.
    fn read(b: &[u8]) -> Self;
    /// The value written at the front of `b`.
    fn write(&self, b: &mut [u8]);
}

impl Image for u8 {
    #[inline]
    fn read(b: &[u8]) -> Self {
        b[0]
    }

    #[inline]
    fn write(&self, b: &mut [u8]) {
        b[0] = *self;
    }
}

impl Image for i32 {
    #[inline]
    fn read(b: &[u8]) -> Self {
        i32::from_ne_bytes([b[0], b[1], b[2], b[3]])
    }

    #[inline]
    fn write(&self, b: &mut [u8]) {
        b[..4].copy_from_slice(&self.to_ne_bytes());
    }
}

impl<T: Image, const N: usize> Image for [T; N] {
    #[inline]
    fn read(b: &[u8]) -> Self {
        let n = size_of::<T>();
        core::array::from_fn(|i| T::read(&b[i * n..]))
    }

    fn write(&self, b: &mut [u8]) {
        let n = size_of::<T>();
        for (i, v) in self.iter().enumerate() {
            v.write(&mut b[i * n..]);
        }
    }
}

const _: () = {
    assert!(size_of::<AudioSwpar>() == 64);
    assert!(size_of::<AudioStatus>() == 32);
    assert!(size_of::<AudioDevice>() == 48);
    assert!(size_of::<AudioPos>() == 16);
    assert!(size_of::<MixerLevel>() == 12);
    assert!(size_of::<AudioMixerName>() == 20);
    assert!(size_of::<AudioMixerEnum>() == 772);
    assert!(size_of::<AudioMixerSet>() == 772);
    assert!(size_of::<AudioMixerValue>() == 28);
    assert!(size_of::<MixerDevinfo>() == 812);
    assert!(size_of::<MixerCtrl>() == 20);
};
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use core::mem::{align_of, offset_of, size_of};

    use super::*;

    #[test]
    fn ioctl_numbers_match_openbsd() {
        // Values of the OpenBSD amd64 and arm64 headers (both LP64, same encoding).
        assert_eq!(AUDIO_GETDEV, 0x4030_411b);
        assert_eq!(AUDIO_GETPOS, 0x4010_4123);
        assert_eq!(AUDIO_GETPAR, 0x4040_4124);
        assert_eq!(AUDIO_SETPAR, 0xc040_4125);
        assert_eq!(AUDIO_START, 0x2000_4126);
        assert_eq!(AUDIO_STOP, 0x2000_4127);
        assert_eq!(AUDIO_GETSTATUS, 0x4020_4128);
        assert_eq!(AUDIO_MIXER_READ, 0xc014_4d00);
        assert_eq!(AUDIO_MIXER_WRITE, 0xc014_4d01);
        assert_eq!(AUDIO_MIXER_DEVINFO, 0xc32c_4d02);
    }

    #[test]
    fn layouts_match_the_c() {
        assert_eq!(offset_of!(AudioSwpar, round), 36);
        assert_eq!(offset_of!(AudioSwpar, _spare), 40);
        assert_eq!(offset_of!(AudioDevice, config), 32);
        assert_eq!(offset_of!(MixerLevel, level), 4);
        assert_eq!(offset_of!(AudioMixerName, msg_id), 16);
        assert_eq!(offset_of!(AudioMixerEnumMember, ord), 20);
        assert_eq!(size_of::<AudioMixerEnumMember>(), 24);
        assert_eq!(offset_of!(AudioMixerValue, num_channels), 20);
        assert_eq!(offset_of!(MixerDevinfo, label), 4);
        assert_eq!(offset_of!(MixerDevinfo, type_), 24);
        assert_eq!(offset_of!(MixerDevinfo, mixer_class), 28);
        assert_eq!(offset_of!(MixerDevinfo, next), 32);
        assert_eq!(offset_of!(MixerDevinfo, prev), 36);
        assert_eq!(offset_of!(MixerDevinfo, un), 40);
        assert_eq!(offset_of!(MixerCtrl, un), 8);
    }

    #[test]
    fn union_members_share_the_bytes() {
        let mut c = MixerCtrl::default();
        c.un.set_value(&MixerLevel {
            num_channels: 2,
            level: [0, 200, 0, 0, 0, 0, 0, 0],
        });
        assert_eq!(c.un.ord(), 2);
        assert_eq!(c.un.mask(), 2);
        c.un.set_ord(1);
        // A store to `ord` leaves the levels after it as they were.
        assert_eq!(c.un.value().num_channels, 1);
        assert_eq!(c.un.value().level[1], 200);
        c.un.set_mask(5);
        assert_eq!(c.un.ord(), 5);

        let mut d = MixerDevinfo::zeroed();
        let mut e = d.un.e();
        e.num_mem = 3;
        e.member[2].ord = 7;
        d.un.set_e(&e);
        assert_eq!(d.un.s().num_mem, 3);
        assert_eq!(d.un.s().member[2].mask, 7);
        let mut v = d.un.v();
        v.num_channels = 2;
        d.un.set_v(&v);
        // `v.num_channels` (offset 20) overlays the first member's `label.msg_id`, and the
        // bytes past `v` keep what `e` wrote.
        assert_eq!(d.un.e().member[0].label.msg_id, 2);
        assert_eq!(d.un.e().num_mem, 3);
        assert_eq!(d.un.e().member[2].ord, 7);
        let mut s = d.un.s();
        s.member[1].label.name[0] = b'x';
        d.un.set_s(&s);
        assert_eq!(d.un.e().member[1].label.name[0], b'x');
    }

    #[test]
    fn union_members_read_the_c_offsets() {
        // The bytes the C's union holds, read through the getters at the C's offsets.
        let mut c = MixerCtrl::default();
        c.un.bytes[..4].copy_from_slice(&3i32.to_ne_bytes());
        c.un.bytes[4] = 17;
        c.un.bytes[11] = 99;
        assert_eq!(c.un.ord(), 3);
        assert_eq!(c.un.value().level, [17, 0, 0, 0, 0, 0, 0, 99]);
        let mut d = MixerDevinfo::zeroed();
        // e.member[1].label.name[0] at 4 + 24, e.member[1].ord at 4 + 24 + 20; the same
        // bytes are s.member[1].label.name[0] and s.member[1].mask.
        d.un.bytes[28] = b'x';
        d.un.bytes[48..52].copy_from_slice(&(-4i32).to_ne_bytes());
        assert_eq!(d.un.e().member[1].label.name[0], b'x');
        assert_eq!(d.un.e().member[1].ord, -4);
        assert_eq!(d.un.s().member[1].mask, -4);
        // v.delta at 24.
        d.un.bytes[24..28].copy_from_slice(&9i32.to_ne_bytes());
        assert_eq!(d.un.v().delta, 9);
    }

    #[test]
    fn sizes_and_alignments_table() {
        // (expression, ours, the C's for LP64).
        let rows: &[(&str, usize, usize)] = &[
            ("sizeof(struct audio_swpar)", size_of::<AudioSwpar>(), 64),
            ("sizeof(struct audio_status)", size_of::<AudioStatus>(), 32),
            ("sizeof(struct audio_device)", size_of::<AudioDevice>(), 48),
            ("sizeof(struct audio_pos)", size_of::<AudioPos>(), 16),
            ("sizeof(mixer_level_t)", size_of::<MixerLevel>(), 12),
            ("sizeof(mixer_devinfo_t)", size_of::<MixerDevinfo>(), 812),
            ("sizeof(mixer_ctrl_t)", size_of::<MixerCtrl>(), 20),
            ("alignof(mixer_devinfo_t)", align_of::<MixerDevinfo>(), 4),
            ("alignof(mixer_ctrl_t)", align_of::<MixerCtrl>(), 4),
            ("alignof(mixer_devinfo.un)", align_of::<MixerDevinfoUn>(), 4),
            (
                "offsetof(struct audio_pos, rec_xrun)",
                offset_of!(AudioPos, rec_xrun),
                12,
            ),
            (
                "offsetof(struct audio_status, _spare)",
                offset_of!(AudioStatus, _spare),
                12,
            ),
            (
                "offsetof(struct audio_mixer_value, delta)",
                offset_of!(AudioMixerValue, delta),
                24,
            ),
            (
                "offsetof(struct audio_mixer_set, member)",
                offset_of!(AudioMixerSet, member),
                4,
            ),
            (
                "offsetof(struct mixer_ctrl, type)",
                offset_of!(MixerCtrl, type_),
                4,
            ),
        ];
        for &(what, ours, c) in rows {
            assert_eq!(ours, c, "{what}");
        }
    }

    #[test]
    fn initpar_is_all_ones() {
        let p = AudioSwpar::initpar();
        assert_eq!(p.rate, !0);
        assert_eq!(p._spare, [!0; 6]);
    }

    /// `_IOR('A', 27, struct audio_device)` -> (direction, group, number, struct name).
    fn parse_ioctl(text: &str) -> (&str, u8, u8, &str) {
        let (dir, rest) = text.split_once('(').expect("an _IO macro");
        let args: std::vec::Vec<&str> = rest
            .trim_end_matches(')')
            .split(',')
            .map(str::trim)
            .collect();
        let group = args[0].as_bytes()[1];
        let num = args[1].parse().expect("a number");
        (dir, group, num, args.get(2).copied().unwrap_or(""))
    }

    #[test]
    #[ignore = "needs OPENBSD_SRC (just test-ref)"]
    fn values_match_the_c_header() {
        let defs = crate::reftest::defines("sys/sys/audioio.h");
        let ours = crate::reftest::assert_defines!(defs;
        AUMODE_PLAY, AUMODE_RECORD, MAX_AUDIO_DEV_LEN, AUDIO_MIN_GAIN, AUDIO_MAX_GAIN,
        AUDIO_MIXER_LEVEL_MONO, AUDIO_MIXER_LEVEL_LEFT, AUDIO_MIXER_LEVEL_RIGHT,
        AUDIO_MIXER_CLASS, AUDIO_MIXER_ENUM, AUDIO_MIXER_SET, AUDIO_MIXER_VALUE,
        AUDIO_MIXER_LAST);

        let ioctls: &[(&str, u64, &str, usize)] = &[
            (
                "AUDIO_GETDEV",
                AUDIO_GETDEV,
                "struct audio_device",
                size_of::<AudioDevice>(),
            ),
            (
                "AUDIO_GETPOS",
                AUDIO_GETPOS,
                "struct audio_pos",
                size_of::<AudioPos>(),
            ),
            (
                "AUDIO_GETPAR",
                AUDIO_GETPAR,
                "struct audio_swpar",
                size_of::<AudioSwpar>(),
            ),
            (
                "AUDIO_SETPAR",
                AUDIO_SETPAR,
                "struct audio_swpar",
                size_of::<AudioSwpar>(),
            ),
            ("AUDIO_START", AUDIO_START, "", 0),
            ("AUDIO_STOP", AUDIO_STOP, "", 0),
            (
                "AUDIO_GETSTATUS",
                AUDIO_GETSTATUS,
                "struct audio_status",
                size_of::<AudioStatus>(),
            ),
            (
                "AUDIO_MIXER_READ",
                AUDIO_MIXER_READ,
                "mixer_ctrl_t",
                size_of::<MixerCtrl>(),
            ),
            (
                "AUDIO_MIXER_WRITE",
                AUDIO_MIXER_WRITE,
                "mixer_ctrl_t",
                size_of::<MixerCtrl>(),
            ),
            (
                "AUDIO_MIXER_DEVINFO",
                AUDIO_MIXER_DEVINFO,
                "mixer_devinfo_t",
                size_of::<MixerDevinfo>(),
            ),
        ];
        let mut names = ours;
        for &(name, value, ty, size) in ioctls {
            let text = defs.get(name).unwrap_or_else(|| panic!("{name} missing"));
            let (dir, group, num, cty) = parse_ioctl(text);
            let want = match dir {
                "_IO" => 0x2000_0000 | (u64::from(group) << 8) | u64::from(num),
                "_IOR" => {
                    0x4000_0000 | ((size as u64) << 16) | (u64::from(group) << 8) | u64::from(num)
                }
                "_IOWR" => {
                    0xc000_0000 | ((size as u64) << 16) | (u64::from(group) << 8) | u64::from(num)
                }
                other => panic!("{name}: {other}"),
            };
            assert_eq!(value, want, "{name}");
            assert_eq!(cty, ty, "{name}");
            names.push(name);
        }

        let strings: &[(&str, &[u8])] = &[
            ("AudioNmicrophone", AudioNmicrophone),
            ("AudioNline", AudioNline),
            ("AudioNcd", AudioNcd),
            ("AudioNdac", AudioNdac),
            ("AudioNaux", AudioNaux),
            ("AudioNrecord", AudioNrecord),
            ("AudioNvolume", AudioNvolume),
            ("AudioNmonitor", AudioNmonitor),
            ("AudioNtreble", AudioNtreble),
            ("AudioNmid", AudioNmid),
            ("AudioNbass", AudioNbass),
            ("AudioNbassboost", AudioNbassboost),
            ("AudioNspeaker", AudioNspeaker),
            ("AudioNheadphone", AudioNheadphone),
            ("AudioNoutput", AudioNoutput),
            ("AudioNinput", AudioNinput),
            ("AudioNmaster", AudioNmaster),
            ("AudioNstereo", AudioNstereo),
            ("AudioNmono", AudioNmono),
            ("AudioNloudness", AudioNloudness),
            ("AudioNspatial", AudioNspatial),
            ("AudioNsurround", AudioNsurround),
            ("AudioNpseudo", AudioNpseudo),
            ("AudioNmute", AudioNmute),
            ("AudioNenhanced", AudioNenhanced),
            ("AudioNpreamp", AudioNpreamp),
            ("AudioNon", AudioNon),
            ("AudioNoff", AudioNoff),
            ("AudioNmode", AudioNmode),
            ("AudioNsource", AudioNsource),
            ("AudioNfmsynth", AudioNfmsynth),
            ("AudioNwave", AudioNwave),
            ("AudioNmidi", AudioNmidi),
            ("AudioNmixerout", AudioNmixerout),
            ("AudioNswap", AudioNswap),
            ("AudioNagc", AudioNagc),
            ("AudioNdelay", AudioNdelay),
            ("AudioNselect", AudioNselect),
            ("AudioNvideo", AudioNvideo),
            ("AudioNcenter", AudioNcenter),
            ("AudioNdepth", AudioNdepth),
            ("AudioNlfe", AudioNlfe),
            ("AudioNextamp", AudioNextamp),
            ("AudioCinputs", AudioCinputs),
            ("AudioCoutputs", AudioCoutputs),
            ("AudioCrecord", AudioCrecord),
            ("AudioCmonitor", AudioCmonitor),
            ("AudioCequalization", AudioCequalization),
        ];
        for &(name, value) in strings {
            let text = defs.get(name).unwrap_or_else(|| panic!("{name} missing"));
            let quoted = text.trim().trim_matches('"');
            assert_eq!(quoted.as_bytes(), value, "{name}");
            names.push(name);
        }
        crate::reftest::assert_complete(&defs, "AUDIO", &names);
        crate::reftest::assert_complete(&defs, "Audio", &names);
        crate::reftest::assert_complete(&defs, "AUMODE", &names);
    }
}
/* </TESTS> */
