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
 * Copyright (c) 1994, 1995, 1997 Charles M. Hannum.  All rights reserved.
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
 *	This product includes software developed by Charles M. Hannum.
 * 4. The name of the author may not be used to endorse or promote products
 *    derived from this software without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR ``AS IS'' AND ANY EXPRESS OR
 * IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES
 * OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED.
 * IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT,
 * INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT
 * NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
 * DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
 * THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
 * (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF
 * THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */

/*
 * Originally written by Julian Elischer (julian@tfs.com)
 * for TRW Financial Systems for use under the MACH(2.5) operating system.
 *
 * TRW Financial Systems, in accordance with their agreement with Carnegie
 * Mellon University, makes this software available to CMU to distribute
 * or use in any manner that they see fit as long as this message is kept with
 * the software. For this reason TFS also grants any other persons or
 * organisations permission to use or modify this software.
 *
 * TFS supplies this software to be publicly redistributed
 * on the understanding that TFS is not responsible for the correct
 * functioning of this software in any circumstances.
 *
 * Ported to run under 386BSD by Julian Elischer (julian@tfs.com) Sept 1992
 */
/*
 * Written by Julian Elischer (julian@tfs.com)
 * for TRW Financial Systems.
 *
 * TRW Financial Systems, in accordance with their agreement with Carnegie
 * Mellon University, makes this software available to CMU to distribute
 * or use in any manner that they see fit as long as this message is kept with
 * the software. For this reason TFS also grants any other persons or
 * organisations permission to use or modify this software.
 *
 * TFS supplies this software to be publicly redistributed
 * on the understanding that TFS is not responsible for the correct
 * functioning of this software in any circumstances.
 *
 * Ported to run under 386BSD by Julian Elischer (julian@tfs.com) Sept 1992
 */
/* </LICENSES> */

/* <CODE> */
//! `<scsi/cd.h>`: the commands and mode pages of CD and DVD drives: BLANK, CLOSE TRACK,
//! PAUSE, the PLAY commands, READ HEADER, READ SUB-CHANNEL, READ TOC, READ TRACK INFO,
//! LOAD/UNLOAD, SET CD SPEED and READ DVD STRUCTURE, the audio control mode page and the CD-DA
//! frame constants. cd(4) itself (`cd.c`) is still `bsd`'s, which keeps its own copy of these
//! until the SCSI flip moves the driver here.
//!
//! Upstream: sys/scsi/cd.c @ 3ce1f3f79392, sys/scsi/cd.h @ 3ce1f3f79392
//! LZ: sys/scsi/cd.rs@e8249449d905
//!
//! ## Redesign
//! - N7.4d: `cd.h`'s part of LZ's `cd.rs` (which ports `cd.c` and `cd.h` together) is written
//!   into the kernel first. The structures are `AbiPod` through `sysdefs::abi_pod!` instead of
//!   LZ's `unsafe impl ScsiWire` (one per type), read and written with `hal::mem::pod`; LZ's
//!   compile-time size assertions are table tests of sizes, alignments and member offsets
//!   against the C compiler's values for arm64.

/// `CD_RELADDR`: two bits always in the same place in byte 2 (flag byte).
pub const CD_RELADDR: u8 = 0x01;
/// `CD_MSF`.
pub const CD_MSF: u8 = 0x02;

/// `struct scsi_blank`: BLANK.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct ScsiBlank {
    /// `opcode`.
    pub opcode: u8,
    /// `byte2`: `BLANK_*`.
    pub byte2: u8,
    /// `addr`.
    pub addr: [u8; 4],
    /// `unused`.
    pub unused: [u8; 5],
    /// `control`.
    pub control: u8,
}

sysdefs::abi_pod!(ScsiBlank {
    opcode: u8,
    byte2: u8,
    addr: [u8; 4],
    unused: [u8; 5],
    control: u8,
});

/// `BLANK_DISC`.
pub const BLANK_DISC: u8 = 0;
/// `BLANK_MINIMAL`.
pub const BLANK_MINIMAL: u8 = 1;

/// `struct scsi_close_track`: CLOSE TRACK.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct ScsiCloseTrack {
    /// `opcode`.
    pub opcode: u8,
    /// `flags`: `CT_IMMED`.
    pub flags: u8,
    /// `closefunc`: `CT_CLOSE_*`.
    pub closefunc: u8,
    /// `unused`.
    pub unused: u8,
    /// `track`.
    pub track: [u8; 2],
    /// `unused1`.
    pub unused1: [u8; 3],
    /// `control`.
    pub control: u8,
}

sysdefs::abi_pod!(ScsiCloseTrack {
    opcode: u8,
    flags: u8,
    closefunc: u8,
    unused: u8,
    track: [u8; 2],
    unused1: [u8; 3],
    control: u8,
});

/// `CT_IMMED`.
pub const CT_IMMED: u8 = 1;
/// `CT_CLOSE_TRACK`.
pub const CT_CLOSE_TRACK: u8 = 1;
/// `CT_CLOSE_SESS`.
pub const CT_CLOSE_SESS: u8 = 2;
/// `CT_CLOSE_BORDER`.
pub const CT_CLOSE_BORDER: u8 = 3;

/// `struct scsi_pause`: PAUSE.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct ScsiPause {
    /// `opcode`.
    pub opcode: u8,
    /// `byte2`.
    pub byte2: u8,
    /// `unused`.
    pub unused: [u8; 6],
    /// `resume`: `PA_PAUSE` or `PA_RESUME`.
    pub resume: u8,
    /// `control`.
    pub control: u8,
}

sysdefs::abi_pod!(ScsiPause {
    opcode: u8,
    byte2: u8,
    unused: [u8; 6],
    resume: u8,
    control: u8,
});

/// `PA_PAUSE`.
pub const PA_PAUSE: u8 = 1;
/// `PA_RESUME`.
pub const PA_RESUME: u8 = 0;

/// `struct scsi_play_msf`: PLAY MSF.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct ScsiPlayMsf {
    /// `opcode`.
    pub opcode: u8,
    /// `byte2`.
    pub byte2: u8,
    /// `unused`.
    pub unused: u8,
    /// `start_m`.
    pub start_m: u8,
    /// `start_s`.
    pub start_s: u8,
    /// `start_f`.
    pub start_f: u8,
    /// `end_m`.
    pub end_m: u8,
    /// `end_s`.
    pub end_s: u8,
    /// `end_f`.
    pub end_f: u8,
    /// `control`.
    pub control: u8,
}

sysdefs::abi_pod!(ScsiPlayMsf {
    opcode: u8,
    byte2: u8,
    unused: u8,
    start_m: u8,
    start_s: u8,
    start_f: u8,
    end_m: u8,
    end_s: u8,
    end_f: u8,
    control: u8,
});

/// `struct scsi_play_track`: PLAY TRACK.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct ScsiPlayTrack {
    /// `opcode`.
    pub opcode: u8,
    /// `byte2`.
    pub byte2: u8,
    /// `unused`.
    pub unused: [u8; 2],
    /// `start_track`.
    pub start_track: u8,
    /// `start_index`.
    pub start_index: u8,
    /// `unused1`.
    pub unused1: u8,
    /// `end_track`.
    pub end_track: u8,
    /// `end_index`.
    pub end_index: u8,
    /// `control`.
    pub control: u8,
}

sysdefs::abi_pod!(ScsiPlayTrack {
    opcode: u8,
    byte2: u8,
    unused: [u8; 2],
    start_track: u8,
    start_index: u8,
    unused1: u8,
    end_track: u8,
    end_index: u8,
    control: u8,
});

/// `struct scsi_play`: PLAY.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct ScsiPlay {
    /// `opcode`.
    pub opcode: u8,
    /// `byte2`.
    pub byte2: u8,
    /// `blk_addr`.
    pub blk_addr: [u8; 4],
    /// `unused`.
    pub unused: u8,
    /// `xfer_len`.
    pub xfer_len: [u8; 2],
    /// `control`.
    pub control: u8,
}

sysdefs::abi_pod!(ScsiPlay {
    opcode: u8,
    byte2: u8,
    blk_addr: [u8; 4],
    unused: u8,
    xfer_len: [u8; 2],
    control: u8,
});

/// `struct scsi_play_big`: PLAY (12).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct ScsiPlayBig {
    /// `opcode`.
    pub opcode: u8,
    /// `byte2`: same as above.
    pub byte2: u8,
    /// `blk_addr`.
    pub blk_addr: [u8; 4],
    /// `xfer_len`.
    pub xfer_len: [u8; 4],
    /// `unused`.
    pub unused: u8,
    /// `control`.
    pub control: u8,
}

sysdefs::abi_pod!(ScsiPlayBig {
    opcode: u8,
    byte2: u8,
    blk_addr: [u8; 4],
    xfer_len: [u8; 4],
    unused: u8,
    control: u8,
});

/// `struct scsi_play_rel_big`: PLAY TRACK RELATIVE (12).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct ScsiPlayRelBig {
    /// `opcode`.
    pub opcode: u8,
    /// `byte2`: same as above.
    pub byte2: u8,
    /// `blk_addr`.
    pub blk_addr: [u8; 4],
    /// `xfer_len`.
    pub xfer_len: [u8; 4],
    /// `track`.
    pub track: u8,
    /// `control`.
    pub control: u8,
}

sysdefs::abi_pod!(ScsiPlayRelBig {
    opcode: u8,
    byte2: u8,
    blk_addr: [u8; 4],
    xfer_len: [u8; 4],
    track: u8,
    control: u8,
});

/// `struct scsi_read_header`: READ HEADER.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct ScsiReadHeader {
    /// `opcode`.
    pub opcode: u8,
    /// `byte2`.
    pub byte2: u8,
    /// `blk_addr`.
    pub blk_addr: [u8; 4],
    /// `unused`.
    pub unused: u8,
    /// `data_len`.
    pub data_len: [u8; 2],
    /// `control`.
    pub control: u8,
}

sysdefs::abi_pod!(ScsiReadHeader {
    opcode: u8,
    byte2: u8,
    blk_addr: [u8; 4],
    unused: u8,
    data_len: [u8; 2],
    control: u8,
});

/// `struct scsi_read_subchannel`: READ SUB-CHANNEL.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct ScsiReadSubchannel {
    /// `opcode`.
    pub opcode: u8,
    /// `byte2`.
    pub byte2: u8,
    /// `byte3`: `SRS_SUBQ`.
    pub byte3: u8,
    /// `subchan_format`.
    pub subchan_format: u8,
    /// `unused`.
    pub unused: [u8; 2],
    /// `track`.
    pub track: u8,
    /// `data_len`.
    pub data_len: [u8; 2],
    /// `control`.
    pub control: u8,
}

sysdefs::abi_pod!(ScsiReadSubchannel {
    opcode: u8,
    byte2: u8,
    byte3: u8,
    subchan_format: u8,
    unused: [u8; 2],
    track: u8,
    data_len: [u8; 2],
    control: u8,
});

/// `SRS_SUBQ`.
pub const SRS_SUBQ: u8 = 0x40;

/// `struct scsi_read_toc`: READ TOC.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct ScsiReadToc {
    /// `opcode`.
    pub opcode: u8,
    /// `byte2`.
    pub byte2: u8,
    /// `unused`.
    pub unused: [u8; 4],
    /// `from_track`.
    pub from_track: u8,
    /// `data_len`.
    pub data_len: [u8; 2],
    /// `control`.
    pub control: u8,
}

sysdefs::abi_pod!(ScsiReadToc {
    opcode: u8,
    byte2: u8,
    unused: [u8; 4],
    from_track: u8,
    data_len: [u8; 2],
    control: u8,
});

/// `struct scsi_read_track_info`: READ TRACK INFORMATION.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct ScsiReadTrackInfo {
    /// `opcode`.
    pub opcode: u8,
    /// `addrtype`: `RTI_*`.
    pub addrtype: u8,
    /// `addr`.
    pub addr: [u8; 4],
    /// `unused`.
    pub unused: u8,
    /// `data_len`.
    pub data_len: [u8; 2],
    /// `control`.
    pub control: u8,
}

sysdefs::abi_pod!(ScsiReadTrackInfo {
    opcode: u8,
    addrtype: u8,
    addr: [u8; 4],
    unused: u8,
    data_len: [u8; 2],
    control: u8,
});

/// `RTI_LBA`.
pub const RTI_LBA: u8 = 0;
/// `RTI_TRACK`.
pub const RTI_TRACK: u8 = 1;
/// `RTI_BORDER`.
pub const RTI_BORDER: u8 = 2;

/// `struct scsi_load_unload`: LOAD/UNLOAD MEDIUM.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct ScsiLoadUnload {
    /// `opcode`.
    pub opcode: u8,
    /// `reserved`: `IMMED`.
    pub reserved: u8,
    /// `reserved2`.
    pub reserved2: [u8; 2],
    /// `options`: `START`, `LOUNLO`.
    pub options: u8,
    /// `reserved4`.
    pub reserved4: [u8; 3],
    /// `slot`.
    pub slot: u8,
    /// `reserved5`.
    pub reserved5: [u8; 2],
    /// `control`.
    pub control: u8,
}

sysdefs::abi_pod!(ScsiLoadUnload {
    opcode: u8,
    reserved: u8,
    reserved2: [u8; 2],
    options: u8,
    reserved4: [u8; 3],
    slot: u8,
    reserved5: [u8; 2],
    control: u8,
});

/// `IMMED`.
pub const IMMED: u8 = 0x1;
/// `START`.
pub const START: u8 = 0x1;
/// `LOUNLO`.
pub const LOUNLO: u8 = 0x2;

/// `struct scsi_set_cd_speed`: SET CD SPEED.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct ScsiSetCdSpeed {
    /// `opcode`.
    pub opcode: u8,
    /// `rotation`: `ROTATE_*`.
    pub rotation: u8,
    /// `read`.
    pub read: [u8; 2],
    /// `write`.
    pub write: [u8; 2],
    /// `reserved`.
    pub reserved: [u8; 5],
    /// `control`.
    pub control: u8,
}

sysdefs::abi_pod!(ScsiSetCdSpeed {
    opcode: u8,
    rotation: u8,
    read: [u8; 2],
    write: [u8; 2],
    reserved: [u8; 5],
    control: u8,
});

/// `ROTATE_CLV`.
pub const ROTATE_CLV: u8 = 0;
/// `ROTATE_CAV`.
pub const ROTATE_CAV: u8 = 1;

// Opcodes

/// `READ_SUBCHANNEL`: cdrom read Subchannel.
pub const READ_SUBCHANNEL: u8 = 0x42;
/// `READ_TOC`: cdrom read TOC.
pub const READ_TOC: u8 = 0x43;
/// `READ_HEADER`: cdrom read header.
pub const READ_HEADER: u8 = 0x44;
/// `PLAY`: cdrom play 'play audio' mode.
pub const PLAY: u8 = 0x45;
/// `PLAY_MSF`: cdrom play Min,Sec,Frames mode.
pub const PLAY_MSF: u8 = 0x47;
/// `PLAY_TRACK`: cdrom play track/index mode.
pub const PLAY_TRACK: u8 = 0x48;
/// `PLAY_TRACK_REL`: cdrom play track/index mode.
pub const PLAY_TRACK_REL: u8 = 0x49;
/// `PAUSE`: cdrom pause in 'play audio' mode.
pub const PAUSE: u8 = 0x4b;
/// `READ_TRACK_INFO`: read track/rzone info.
pub const READ_TRACK_INFO: u8 = 0x52;
/// `CLOSE_TRACK`: close track/rzone/session/border.
pub const CLOSE_TRACK: u8 = 0x5b;
/// `BLANK`: cdrom blank.
pub const BLANK: u8 = 0xa1;
/// `PLAY_BIG`: cdrom pause in 'play audio' mode.
pub const PLAY_BIG: u8 = 0xa5;
/// `LOAD_UNLOAD`: cdrom load/unload media.
pub const LOAD_UNLOAD: u8 = 0xa6;
/// `PLAY_TRACK_REL_BIG`: cdrom play track/index mode.
pub const PLAY_TRACK_REL_BIG: u8 = 0xa9;
/// `SET_CD_SPEED`: set cdrom read/write speed.
pub const SET_CD_SPEED: u8 = 0xbb;

// Mode pages

/// `ERR_RECOVERY_PAGE`.
pub const ERR_RECOVERY_PAGE: u8 = 0x01;
/// `WRITE_PARAM_PAGE`.
pub const WRITE_PARAM_PAGE: u8 = 0x05;
/// `AUDIO_PAGE`.
pub const AUDIO_PAGE: u8 = 0x0e;
/// `CDVD_CAPABILITIES_PAGE`.
pub const CDVD_CAPABILITIES_PAGE: u8 = 0x2a;

/// `struct port_control` (the anonymous `port[4]` member of `struct cd_audio_page`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct PortControl {
    /// `channels`: `CHANNEL*`.
    pub channels: u8,
    /// `volume`.
    pub volume: u8,
}

sysdefs::abi_pod!(PortControl {
    channels: u8,
    volume: u8,
});

/// `struct cd_audio_page`: the audio control mode page.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct CdAudioPage {
    /// `page_code`: `CD_PAGE_CODE`, `CD_PAGE_PS`.
    pub page_code: u8,
    /// `param_len`.
    pub param_len: u8,
    /// `flags`: `CD_PA_SOTC`, `CD_PA_IMMED`.
    pub flags: u8,
    /// `unused`.
    pub unused: [u8; 2],
    /// `format_lba`: `CD_PA_FORMAT_LBA`, `CD_PA_APR_VALID`.
    pub format_lba: u8,
    /// `lb_per_sec`.
    pub lb_per_sec: [u8; 2],
    /// `port`.
    pub port: [PortControl; 4],
}

sysdefs::abi_pod!(CdAudioPage {
    page_code: u8,
    param_len: u8,
    flags: u8,
    unused: [u8; 2],
    format_lba: u8,
    lb_per_sec: [u8; 2],
    port: [PortControl; 4],
});

/// `CD_PAGE_CODE`.
pub const CD_PAGE_CODE: u8 = 0x3F;
/// `CD_PAGE_PS`.
pub const CD_PAGE_PS: u8 = 0x80;
/// `CD_PA_SOTC`.
pub const CD_PA_SOTC: u8 = 0x02;
/// `CD_PA_IMMED`.
pub const CD_PA_IMMED: u8 = 0x04;
/// `CD_PA_FORMAT_LBA`.
pub const CD_PA_FORMAT_LBA: u8 = 0x0F;
/// `CD_PA_APR_VALID`.
pub const CD_PA_APR_VALID: u8 = 0x80;
/// `CHANNEL`.
pub const CHANNEL: u8 = 0x0F;
/// `CHANNEL_0`.
pub const CHANNEL_0: u8 = 1;
/// `CHANNEL_1`.
pub const CHANNEL_1: u8 = 2;
/// `CHANNEL_2`.
pub const CHANNEL_2: u8 = 4;
/// `CHANNEL_3`.
pub const CHANNEL_3: u8 = 8;
/// `LEFT_CHANNEL`.
pub const LEFT_CHANNEL: u8 = CHANNEL_0;
/// `RIGHT_CHANNEL`.
pub const RIGHT_CHANNEL: u8 = CHANNEL_1;
/// `MUTE_CHANNEL`.
pub const MUTE_CHANNEL: u8 = 0x0;
/// `BOTH_CHANNEL`: `LEFT_CHANNEL | RIGHT_CHANNEL`.
pub const BOTH_CHANNEL: u8 = LEFT_CHANNEL | RIGHT_CHANNEL;
/// `LEFT_PORT`.
pub const LEFT_PORT: usize = 0;
/// `RIGHT_PORT`.
pub const RIGHT_PORT: usize = 1;

// There are 2352 bytes in a CD digital audio frame. One frame is 1/75 of a second, at 44.1kHz
// sample rate, 16 bits/sample, 2 channels.
//
// The frame data have the two channels interleaved, with the left channel first. Samples
// are little endian 16-bit signed values.

/// `CD_DA_BLKSIZ`: # bytes in CD-DA frame.
pub const CD_DA_BLKSIZ: u32 = 2352;
/// `CD_NORMAL_DENSITY_CODE`: from Toshiba CD-ROM specs.
pub const CD_NORMAL_DENSITY_CODE: u8 = 0x00;
/// `CD_DA_DENSITY_CODE`: from Toshiba CD-ROM specs.
pub const CD_DA_DENSITY_CODE: u8 = 0x82;

/// `struct scsi_read_dvd_structure`: READ DVD STRUCTURE.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct ScsiReadDvdStructure {
    /// `opcode`: `GPCMD_READ_DVD_STRUCTURE`.
    pub opcode: u8,
    /// `reserved`.
    pub reserved: u8,
    /// `address`.
    pub address: [u8; 4],
    /// `layer`.
    pub layer: u8,
    /// `format`.
    pub format: u8,
    /// `length`.
    pub length: [u8; 2],
    /// `agid`: bottom 6 bits reserved.
    pub agid: u8,
    /// `control`.
    pub control: u8,
}

sysdefs::abi_pod!(ScsiReadDvdStructure {
    opcode: u8,
    reserved: u8,
    address: [u8; 4],
    layer: u8,
    format: u8,
    length: [u8; 2],
    agid: u8,
    control: u8,
});

/// `struct scsi_read_dvd_structure_data`: the reply of READ DVD STRUCTURE.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct ScsiReadDvdStructureData {
    /// `len`: big-endian length of valid data.
    pub len: [u8; 2],
    /// `reserved`.
    pub reserved: [u8; 2],
    /// `data`.
    pub data: [u8; 2048],
}

sysdefs::abi_pod!(ScsiReadDvdStructureData {
    len: [u8; 2],
    reserved: [u8; 2],
    data: [u8; 2048],
});
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // Host tests for `<scsi/cd.h>`: the layouts against the C, the defines and the audio
    // page's ports.

    use core::mem::{align_of, offset_of, size_of};
    use std::assert_eq;

    use super::*;

    macro_rules! c {
        ($e:expr, $v:expr) => {
            (stringify!($e), $e, $v)
        };
    }

    /// Every structure's size, alignment and member offsets: the C compiler's values for
    /// `sys/scsi/cd.h` on arm64 (LZ's size assertions, and the offsets besides).
    #[test]
    fn layouts_match_the_c() {
        let rows: &[(&str, usize, usize)] = &[
            c!(size_of::<ScsiBlank>(), 12),
            c!(align_of::<ScsiBlank>(), 1),
            c!(offset_of!(ScsiBlank, opcode), 0),
            c!(offset_of!(ScsiBlank, byte2), 1),
            c!(offset_of!(ScsiBlank, addr), 2),
            c!(offset_of!(ScsiBlank, unused), 6),
            c!(offset_of!(ScsiBlank, control), 11),
            c!(size_of::<ScsiCloseTrack>(), 10),
            c!(align_of::<ScsiCloseTrack>(), 1),
            c!(offset_of!(ScsiCloseTrack, opcode), 0),
            c!(offset_of!(ScsiCloseTrack, flags), 1),
            c!(offset_of!(ScsiCloseTrack, closefunc), 2),
            c!(offset_of!(ScsiCloseTrack, unused), 3),
            c!(offset_of!(ScsiCloseTrack, track), 4),
            c!(offset_of!(ScsiCloseTrack, unused1), 6),
            c!(offset_of!(ScsiCloseTrack, control), 9),
            c!(size_of::<ScsiPause>(), 10),
            c!(align_of::<ScsiPause>(), 1),
            c!(offset_of!(ScsiPause, opcode), 0),
            c!(offset_of!(ScsiPause, byte2), 1),
            c!(offset_of!(ScsiPause, unused), 2),
            c!(offset_of!(ScsiPause, resume), 8),
            c!(offset_of!(ScsiPause, control), 9),
            c!(size_of::<ScsiPlayMsf>(), 10),
            c!(align_of::<ScsiPlayMsf>(), 1),
            c!(offset_of!(ScsiPlayMsf, opcode), 0),
            c!(offset_of!(ScsiPlayMsf, byte2), 1),
            c!(offset_of!(ScsiPlayMsf, unused), 2),
            c!(offset_of!(ScsiPlayMsf, start_m), 3),
            c!(offset_of!(ScsiPlayMsf, start_s), 4),
            c!(offset_of!(ScsiPlayMsf, start_f), 5),
            c!(offset_of!(ScsiPlayMsf, end_m), 6),
            c!(offset_of!(ScsiPlayMsf, end_s), 7),
            c!(offset_of!(ScsiPlayMsf, end_f), 8),
            c!(offset_of!(ScsiPlayMsf, control), 9),
            c!(size_of::<ScsiPlayTrack>(), 10),
            c!(align_of::<ScsiPlayTrack>(), 1),
            c!(offset_of!(ScsiPlayTrack, opcode), 0),
            c!(offset_of!(ScsiPlayTrack, byte2), 1),
            c!(offset_of!(ScsiPlayTrack, unused), 2),
            c!(offset_of!(ScsiPlayTrack, start_track), 4),
            c!(offset_of!(ScsiPlayTrack, start_index), 5),
            c!(offset_of!(ScsiPlayTrack, unused1), 6),
            c!(offset_of!(ScsiPlayTrack, end_track), 7),
            c!(offset_of!(ScsiPlayTrack, end_index), 8),
            c!(offset_of!(ScsiPlayTrack, control), 9),
            c!(size_of::<ScsiPlay>(), 10),
            c!(align_of::<ScsiPlay>(), 1),
            c!(offset_of!(ScsiPlay, opcode), 0),
            c!(offset_of!(ScsiPlay, byte2), 1),
            c!(offset_of!(ScsiPlay, blk_addr), 2),
            c!(offset_of!(ScsiPlay, unused), 6),
            c!(offset_of!(ScsiPlay, xfer_len), 7),
            c!(offset_of!(ScsiPlay, control), 9),
            c!(size_of::<ScsiPlayBig>(), 12),
            c!(align_of::<ScsiPlayBig>(), 1),
            c!(offset_of!(ScsiPlayBig, opcode), 0),
            c!(offset_of!(ScsiPlayBig, byte2), 1),
            c!(offset_of!(ScsiPlayBig, blk_addr), 2),
            c!(offset_of!(ScsiPlayBig, xfer_len), 6),
            c!(offset_of!(ScsiPlayBig, unused), 10),
            c!(offset_of!(ScsiPlayBig, control), 11),
            c!(size_of::<ScsiPlayRelBig>(), 12),
            c!(align_of::<ScsiPlayRelBig>(), 1),
            c!(offset_of!(ScsiPlayRelBig, opcode), 0),
            c!(offset_of!(ScsiPlayRelBig, byte2), 1),
            c!(offset_of!(ScsiPlayRelBig, blk_addr), 2),
            c!(offset_of!(ScsiPlayRelBig, xfer_len), 6),
            c!(offset_of!(ScsiPlayRelBig, track), 10),
            c!(offset_of!(ScsiPlayRelBig, control), 11),
            c!(size_of::<ScsiReadHeader>(), 10),
            c!(align_of::<ScsiReadHeader>(), 1),
            c!(offset_of!(ScsiReadHeader, opcode), 0),
            c!(offset_of!(ScsiReadHeader, byte2), 1),
            c!(offset_of!(ScsiReadHeader, blk_addr), 2),
            c!(offset_of!(ScsiReadHeader, unused), 6),
            c!(offset_of!(ScsiReadHeader, data_len), 7),
            c!(offset_of!(ScsiReadHeader, control), 9),
            c!(size_of::<ScsiReadSubchannel>(), 10),
            c!(align_of::<ScsiReadSubchannel>(), 1),
            c!(offset_of!(ScsiReadSubchannel, opcode), 0),
            c!(offset_of!(ScsiReadSubchannel, byte2), 1),
            c!(offset_of!(ScsiReadSubchannel, byte3), 2),
            c!(offset_of!(ScsiReadSubchannel, subchan_format), 3),
            c!(offset_of!(ScsiReadSubchannel, unused), 4),
            c!(offset_of!(ScsiReadSubchannel, track), 6),
            c!(offset_of!(ScsiReadSubchannel, data_len), 7),
            c!(offset_of!(ScsiReadSubchannel, control), 9),
            c!(size_of::<ScsiReadToc>(), 10),
            c!(align_of::<ScsiReadToc>(), 1),
            c!(offset_of!(ScsiReadToc, opcode), 0),
            c!(offset_of!(ScsiReadToc, byte2), 1),
            c!(offset_of!(ScsiReadToc, unused), 2),
            c!(offset_of!(ScsiReadToc, from_track), 6),
            c!(offset_of!(ScsiReadToc, data_len), 7),
            c!(offset_of!(ScsiReadToc, control), 9),
            c!(size_of::<ScsiReadTrackInfo>(), 10),
            c!(align_of::<ScsiReadTrackInfo>(), 1),
            c!(offset_of!(ScsiReadTrackInfo, opcode), 0),
            c!(offset_of!(ScsiReadTrackInfo, addrtype), 1),
            c!(offset_of!(ScsiReadTrackInfo, addr), 2),
            c!(offset_of!(ScsiReadTrackInfo, unused), 6),
            c!(offset_of!(ScsiReadTrackInfo, data_len), 7),
            c!(offset_of!(ScsiReadTrackInfo, control), 9),
            c!(size_of::<ScsiLoadUnload>(), 12),
            c!(align_of::<ScsiLoadUnload>(), 1),
            c!(offset_of!(ScsiLoadUnload, opcode), 0),
            c!(offset_of!(ScsiLoadUnload, reserved), 1),
            c!(offset_of!(ScsiLoadUnload, reserved2), 2),
            c!(offset_of!(ScsiLoadUnload, options), 4),
            c!(offset_of!(ScsiLoadUnload, reserved4), 5),
            c!(offset_of!(ScsiLoadUnload, slot), 8),
            c!(offset_of!(ScsiLoadUnload, reserved5), 9),
            c!(offset_of!(ScsiLoadUnload, control), 11),
            c!(size_of::<ScsiSetCdSpeed>(), 12),
            c!(align_of::<ScsiSetCdSpeed>(), 1),
            c!(offset_of!(ScsiSetCdSpeed, opcode), 0),
            c!(offset_of!(ScsiSetCdSpeed, rotation), 1),
            c!(offset_of!(ScsiSetCdSpeed, read), 2),
            c!(offset_of!(ScsiSetCdSpeed, write), 4),
            c!(offset_of!(ScsiSetCdSpeed, reserved), 6),
            c!(offset_of!(ScsiSetCdSpeed, control), 11),
            c!(size_of::<PortControl>(), 2),
            c!(align_of::<PortControl>(), 1),
            c!(offset_of!(PortControl, channels), 0),
            c!(offset_of!(PortControl, volume), 1),
            c!(size_of::<CdAudioPage>(), 16),
            c!(align_of::<CdAudioPage>(), 1),
            c!(offset_of!(CdAudioPage, page_code), 0),
            c!(offset_of!(CdAudioPage, param_len), 1),
            c!(offset_of!(CdAudioPage, flags), 2),
            c!(offset_of!(CdAudioPage, unused), 3),
            c!(offset_of!(CdAudioPage, format_lba), 5),
            c!(offset_of!(CdAudioPage, lb_per_sec), 6),
            c!(offset_of!(CdAudioPage, port), 8),
            c!(size_of::<ScsiReadDvdStructure>(), 12),
            c!(align_of::<ScsiReadDvdStructure>(), 1),
            c!(offset_of!(ScsiReadDvdStructure, opcode), 0),
            c!(offset_of!(ScsiReadDvdStructure, reserved), 1),
            c!(offset_of!(ScsiReadDvdStructure, address), 2),
            c!(offset_of!(ScsiReadDvdStructure, layer), 6),
            c!(offset_of!(ScsiReadDvdStructure, format), 7),
            c!(offset_of!(ScsiReadDvdStructure, length), 8),
            c!(offset_of!(ScsiReadDvdStructure, agid), 10),
            c!(offset_of!(ScsiReadDvdStructure, control), 11),
            c!(size_of::<ScsiReadDvdStructureData>(), 2052),
            c!(align_of::<ScsiReadDvdStructureData>(), 1),
            c!(offset_of!(ScsiReadDvdStructureData, len), 0),
            c!(offset_of!(ScsiReadDvdStructureData, reserved), 2),
            c!(offset_of!(ScsiReadDvdStructureData, data), 4),
        ];
        for &(what, ours, c) in rows {
            assert_eq!(ours, c, "{what}");
        }
    }

    #[test]
    #[ignore = "needs OPENBSD_SRC (just test-ref)"]
    fn values_match_the_c_header() {
        let mut defs = crate::reftest::defines("sys/scsi/cd.h");
        // The include guard is no constant.
        defs.remove("_SCSI_CD_H");
        let ours = crate::reftest::assert_defines!(defs;
                CD_RELADDR, CD_MSF, BLANK_DISC, BLANK_MINIMAL, CT_IMMED, CT_CLOSE_TRACK,
                CT_CLOSE_SESS, CT_CLOSE_BORDER, PA_PAUSE, PA_RESUME, SRS_SUBQ, RTI_LBA,
                RTI_TRACK, RTI_BORDER, IMMED, START, LOUNLO, ROTATE_CLV, ROTATE_CAV,
                READ_SUBCHANNEL, READ_TOC, READ_HEADER, PLAY, PLAY_MSF, PLAY_TRACK,
                PLAY_TRACK_REL, PAUSE, READ_TRACK_INFO, CLOSE_TRACK, BLANK, PLAY_BIG,
                LOAD_UNLOAD, PLAY_TRACK_REL_BIG, SET_CD_SPEED, ERR_RECOVERY_PAGE,
                WRITE_PARAM_PAGE, AUDIO_PAGE, CDVD_CAPABILITIES_PAGE, CD_PAGE_CODE,
                CD_PAGE_PS, CD_PA_SOTC, CD_PA_IMMED, CD_PA_FORMAT_LBA, CD_PA_APR_VALID,
                CHANNEL, CHANNEL_0, CHANNEL_1, CHANNEL_2, CHANNEL_3, LEFT_CHANNEL,
                RIGHT_CHANNEL, MUTE_CHANNEL, BOTH_CHANNEL, LEFT_PORT, RIGHT_PORT,
                CD_DA_BLKSIZ, CD_NORMAL_DENSITY_CODE, CD_DA_DENSITY_CODE,
        );
        crate::reftest::assert_complete(&defs, "", &ours);
    }

    #[test]
    fn audio_page_has_the_ports_after_eight_bytes() {
        let mut page = [0u8; 16];
        let p = hal::mem::pod::view_mut::<CdAudioPage>(&mut page, 0).expect("16 bytes");
        p.port[LEFT_PORT].channels = LEFT_CHANNEL;
        p.port[RIGHT_PORT].volume = 0x7f;
        assert_eq!(page[8], 1);
        assert_eq!(page[11], 0x7f);
    }
}
/* </TESTS> */
