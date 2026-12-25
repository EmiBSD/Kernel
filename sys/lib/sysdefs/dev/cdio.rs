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
//! `<sys/cdio.h>`: the CD-ROM and DVD ioctls, shared between kernel and process: the audio
//! play, table of contents, sub-channel and volume requests of `cd(4)` and the DVD
//! structure and authentication requests.
//!
//! Upstream: sys/sys/cdio.h @ 3ce1f3f79392
//! LZ: sys/sys/cdio.rs@e8249449d905
//!
//! ## Deviations
//! - The header has no licence text, only its `$OpenBSD$` and `$NetBSD$` lines (not kept).
//! - Every structure is `#[repr(C)]` with the C's LP64 size and alignment, made of integers
//!   and byte arrays only, with the compiler's holes named `_pad*`.
//! - `union msf_lba` is [`MsfLba`], four bytes aligned as the C union (its `u_int32_t lba`),
//!   with the `msf`, `lba` and `addr` views as methods (`lba` in the CPU's byte order, as the
//!   C union shares its bytes).
//! - The bit-fields (`addr_type:4`, `control:4`, `mc_valid:1`, `ti_valid:1`) are the byte
//!   that holds them, with accessor methods; both archs are little-endian, so `control` is the
//!   low nibble (the `_BYTE_ORDER == _LITTLE_ENDIAN` arm of the C). Their `u_int` type makes
//!   the C structures 4-aligned: the Rust ones say `align(4)`.
//! - `struct ioc_read_subchannel`'s and `struct ioc_read_toc_entry`'s `data` pointers are
//!   `usize` user addresses, only handed to `copyout`; the hole before `data_len` and `data`
//!   is `_pad0`.
//! - `u_char`/`u_int8_t` are `u8`, `u_short` is `u16`, `int` is `i32`.
//!
//! ## Redesign
//! - N7.4d: the header is `sysdefs`' (decision 54), for the kernel's cd(4); `bsd`'s
//!   `sys/cdio.rs` stays as LZ wrote it for `bsd`'s cd until the SCSI flip deletes both.
//!   Every structure is `AbiPod` through [`crate::abi_pod!`] (LZ: 25 `unsafe impl AbiPod`).
//! - The three unions (`what` of `struct cd_sub_channel_info`, `union dvd_struct`, `union
//!   dvd_authinfo`; LZ: Rust `union`s read through `unsafe` accessors returning `&mut`
//!   members) are their bytes in a `#[repr(C, align(4))]` structure, with one accessor pair
//!   per member, as `ifreq`'s `ifr_ifru` (`crate::net::if_`) and `docs/IDIOMS.md`'s union row:
//!   the getter copies the member out of the bytes, the setter copies it back, field by field
//!   at the member's own offsets (the private `Image` trait), so a store leaves the bytes
//!   past the member as the C's does. A large member is also reachable in place through
//!   `hal::mem::pod::view_mut` of the bytes, which the alignment allows.
//! - Sizes, alignments, member offsets and every ioctl number are pinned by table tests
//!   against the C compiler's values for arm64; LZ's tests are kept.
//! - N9.0.7: `c_abi!` binds every public item to its C name, and `crate::check` holds its value
//!   or layout to the header's in every build.

use crate::base::ioccom::{_io, _ior, _iow, _iowr};

crate::c_abi! {
    union msf_lba = MsfLba { addr };
    struct cd_toc_entry = CdTocEntry { ac: bits "control addr_type" };
    struct cd_sub_channel_header = CdSubChannelHeader;
    struct cd_sub_channel_q_data = CdSubChannelQData { ac: bits "control addr_type", mc_flags: bits "mc_valid", ti_flags: bits "ti_valid" };
    struct cd_sub_channel_position_data = CdSubChannelPositionData { ac: bits "control addr_type" };
    struct cd_sub_channel_media_catalog = CdSubChannelMediaCatalog { mc_flags: bits "mc_valid" };
    struct cd_sub_channel_track_info = CdSubChannelTrackInfo { ti_flags: bits "ti_valid" };
    struct cd_sub_channel_info = CdSubChannelInfo;
    struct ioc_play_track = IocPlayTrack;
    struct ioc_play_blocks = IocPlayBlocks;
    struct ioc_read_subchannel = IocReadSubchannel;
    struct ioc_toc_header = IocTocHeader;
    struct ioc_read_toc_entry = IocReadTocEntry;
    struct ioc_patch = IocPatch;
    struct ioc_vol = IocVol;
    struct ioc_play_msf = IocPlayMsf;
    struct ioc_load_unload = IocLoadUnload;
    struct dvd_layer = DvdLayer;
    struct dvd_physical = DvdPhysical;
    struct dvd_copyright = DvdCopyright;
    struct dvd_disckey = DvdDisckey;
    struct dvd_bca = DvdBca;
    struct dvd_manufact = DvdManufact;
    union dvd_struct = DvdStruct { bytes = "manufact" };
    struct dvd_lu_send_agid = DvdLuSendAgid;
    struct dvd_host_send_challenge = DvdHostSendChallenge;
    struct dvd_send_key = DvdSendKey;
    struct dvd_lu_send_challenge = DvdLuSendChallenge;
    struct dvd_lu_send_title_key = DvdLuSendTitleKey;
    struct dvd_lu_send_asf = DvdLuSendAsf;
    struct dvd_host_send_rpcstate = DvdHostSendRpcstate;
    struct dvd_lu_send_rpcstate = DvdLuSendRpcstate;
    union dvd_authinfo = DvdAuthinfo { bytes = "lstk" };
}

/// Implements [`Image`] for a union member: each listed field read from and written to its
/// offset in the structure (the fields as `abi_pod!` lists them, so the image is the whole
/// structure).
macro_rules! image {
    ($t:ident { $($f:ident : $ft:ty),+ $(,)? }) => {
        #[allow(
            clippy::used_underscore_binding,
            reason = "the image copies the named holes too, so a member keeps the C's bytes"
        )]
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

/// `union msf_lba`: a track address as minute, second and frame, or as a logical block
/// address, or as four bytes (`addr`).
#[repr(C, align(4))]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MsfLba {
    /// `addr`: the four bytes all the views share.
    pub addr: [u8; 4],
}

impl MsfLba {
    /// `msf.unused`.
    #[inline]
    pub const fn unused(&self) -> u8 {
        self.addr[0]
    }

    /// `msf.minute`.
    #[inline]
    pub const fn minute(&self) -> u8 {
        self.addr[1]
    }

    /// `msf.second`.
    #[inline]
    pub const fn second(&self) -> u8 {
        self.addr[2]
    }

    /// `msf.frame`.
    #[inline]
    pub const fn frame(&self) -> u8 {
        self.addr[3]
    }

    /// `lba`: the same four bytes as a `u_int32_t` in the CPU's byte order.
    #[inline]
    pub const fn lba(&self) -> u32 {
        u32::from_ne_bytes(self.addr)
    }

    /// `lba = v`.
    #[inline]
    pub const fn set_lba(&mut self, v: u32) {
        self.addr = v.to_ne_bytes();
    }
}

crate::abi_pod!(MsfLba { addr: [u8; 4] });

/// `struct cd_toc_entry`: one track of the table of contents. `addr_type` and `control` are
/// the two nibbles of `ac`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CdTocEntry {
    /// `nothing1`.
    pub nothing1: u8,
    /// The byte holding the bit-fields `control:4` (low) and `addr_type:4` (high).
    pub ac: u8,
    /// `track`.
    pub track: u8,
    /// `nothing2`.
    pub nothing2: u8,
    /// `addr`.
    pub addr: MsfLba,
}

impl CdTocEntry {
    /// `control`.
    #[inline]
    pub const fn control(&self) -> u8 {
        self.ac & 0x0f
    }

    /// `addr_type`.
    #[inline]
    pub const fn addr_type(&self) -> u8 {
        self.ac >> 4
    }

    /// `control = v`.
    #[inline]
    pub const fn set_control(&mut self, v: u8) {
        self.ac = (self.ac & 0xf0) | (v & 0x0f);
    }

    /// `addr_type = v`.
    #[inline]
    pub const fn set_addr_type(&mut self, v: u8) {
        self.ac = (self.ac & 0x0f) | ((v & 0x0f) << 4);
    }
}

crate::abi_pod!(CdTocEntry {
    nothing1: u8,
    ac: u8,
    track: u8,
    nothing2: u8,
    addr: MsfLba,
});

/// `CD_AS_AUDIO_INVALID`.
pub const CD_AS_AUDIO_INVALID: u8 = 0x00;
/// `CD_AS_PLAY_IN_PROGRESS`.
pub const CD_AS_PLAY_IN_PROGRESS: u8 = 0x11;
/// `CD_AS_PLAY_PAUSED`.
pub const CD_AS_PLAY_PAUSED: u8 = 0x12;
/// `CD_AS_PLAY_COMPLETED`.
pub const CD_AS_PLAY_COMPLETED: u8 = 0x13;
/// `CD_AS_PLAY_ERROR`.
pub const CD_AS_PLAY_ERROR: u8 = 0x14;
/// `CD_AS_NO_STATUS`.
pub const CD_AS_NO_STATUS: u8 = 0x15;

/// `struct cd_sub_channel_header`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CdSubChannelHeader {
    /// `nothing1`.
    pub nothing1: u8,
    /// `audio_status`: `CD_AS_*`.
    pub audio_status: u8,
    /// `data_len`: big-endian.
    pub data_len: [u8; 2],
}

crate::abi_pod!(CdSubChannelHeader {
    nothing1: u8,
    audio_status: u8,
    data_len: [u8; 2],
});

/// `struct cd_sub_channel_q_data`. `control` and `addr_type` share `ac` as in
/// [`CdTocEntry`]; `mc_valid` and `ti_valid` are bit 7 of `mc_flags` and `ti_flags`.
#[repr(C, align(4))]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CdSubChannelQData {
    /// `data_format`.
    pub data_format: u8,
    /// `control:4` (low) and `addr_type:4` (high).
    pub ac: u8,
    /// `track_number`.
    pub track_number: u8,
    /// `index_number`.
    pub index_number: u8,
    /// `absaddr`.
    pub absaddr: [u8; 4],
    /// `reladdr`.
    pub reladdr: [u8; 4],
    /// The byte of `:7` and `mc_valid:1` (bit 7).
    pub mc_flags: u8,
    /// `mc_number`.
    pub mc_number: [u8; 15],
    /// The byte of `:7` and `ti_valid:1` (bit 7).
    pub ti_flags: u8,
    /// `ti_number`.
    pub ti_number: [u8; 15],
}

crate::abi_pod!(CdSubChannelQData {
    data_format: u8,
    ac: u8,
    track_number: u8,
    index_number: u8,
    absaddr: [u8; 4],
    reladdr: [u8; 4],
    mc_flags: u8,
    mc_number: [u8; 15],
    ti_flags: u8,
    ti_number: [u8; 15],
});

image!(CdSubChannelQData {
    data_format: u8,
    ac: u8,
    track_number: u8,
    index_number: u8,
    absaddr: [u8; 4],
    reladdr: [u8; 4],
    mc_flags: u8,
    mc_number: [u8; 15],
    ti_flags: u8,
    ti_number: [u8; 15],
});

/// `struct cd_sub_channel_position_data`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CdSubChannelPositionData {
    /// `data_format`.
    pub data_format: u8,
    /// `control:4` (low) and `addr_type:4` (high).
    pub ac: u8,
    /// `track_number`.
    pub track_number: u8,
    /// `index_number`.
    pub index_number: u8,
    /// `absaddr`.
    pub absaddr: MsfLba,
    /// `reladdr`.
    pub reladdr: MsfLba,
}

crate::abi_pod!(CdSubChannelPositionData {
    data_format: u8,
    ac: u8,
    track_number: u8,
    index_number: u8,
    absaddr: MsfLba,
    reladdr: MsfLba,
});

image!(CdSubChannelPositionData {
    data_format: u8,
    ac: u8,
    track_number: u8,
    index_number: u8,
    absaddr: MsfLba,
    reladdr: MsfLba,
});

/// `struct cd_sub_channel_media_catalog`.
#[repr(C, align(4))]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CdSubChannelMediaCatalog {
    /// `data_format`.
    pub data_format: u8,
    /// `nothing1`.
    pub nothing1: u8,
    /// `nothing2`.
    pub nothing2: u8,
    /// `nothing3`.
    pub nothing3: u8,
    /// The byte of `:7` and `mc_valid:1` (bit 7).
    pub mc_flags: u8,
    /// `mc_number`.
    pub mc_number: [u8; 15],
}

crate::abi_pod!(CdSubChannelMediaCatalog {
    data_format: u8,
    nothing1: u8,
    nothing2: u8,
    nothing3: u8,
    mc_flags: u8,
    mc_number: [u8; 15],
});

image!(CdSubChannelMediaCatalog {
    data_format: u8,
    nothing1: u8,
    nothing2: u8,
    nothing3: u8,
    mc_flags: u8,
    mc_number: [u8; 15],
});

/// `struct cd_sub_channel_track_info`.
#[repr(C, align(4))]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CdSubChannelTrackInfo {
    /// `data_format`.
    pub data_format: u8,
    /// `nothing1`.
    pub nothing1: u8,
    /// `track_number`.
    pub track_number: u8,
    /// `nothing2`.
    pub nothing2: u8,
    /// The byte of `:7` and `ti_valid:1` (bit 7).
    pub ti_flags: u8,
    /// `ti_number`.
    pub ti_number: [u8; 15],
}

crate::abi_pod!(CdSubChannelTrackInfo {
    data_format: u8,
    nothing1: u8,
    track_number: u8,
    nothing2: u8,
    ti_flags: u8,
    ti_number: [u8; 15],
});

image!(CdSubChannelTrackInfo {
    data_format: u8,
    nothing1: u8,
    track_number: u8,
    nothing2: u8,
    ti_flags: u8,
    ti_number: [u8; 15],
});

/// The size of the union `what` of `struct cd_sub_channel_info`: its largest member's.
const CD_SUB_CHANNEL_WHAT_SIZE: usize = size_of::<CdSubChannelQData>();

/// `struct cd_sub_channel_info`: the reply of READ SUB-CHANNEL. The anonymous union `what`
/// (one of four formats, the largest 44 bytes) is its bytes, read and written through one
/// accessor pair per member; the structure is 4-aligned, as the C's.
#[repr(C, align(4))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CdSubChannelInfo {
    /// `header`.
    pub header: CdSubChannelHeader,
    /// `what`: the union's bytes.
    pub what: [u8; CD_SUB_CHANNEL_WHAT_SIZE],
}

crate::abi_pod!(CdSubChannelInfo {
    header: CdSubChannelHeader,
    what: [u8; CD_SUB_CHANNEL_WHAT_SIZE],
});

impl CdSubChannelInfo {
    /// All zeros (`PR_ZERO`).
    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            header: CdSubChannelHeader {
                nothing1: 0,
                audio_status: 0,
                data_len: [0; 2],
            },
            what: [0; CD_SUB_CHANNEL_WHAT_SIZE],
        }
    }

    /// `what.q_data`.
    #[inline]
    pub fn q_data(&self) -> CdSubChannelQData {
        Image::read(&self.what)
    }

    /// `what.q_data = v`.
    #[inline]
    pub fn set_q_data(&mut self, v: &CdSubChannelQData) {
        v.write(&mut self.what);
    }

    /// `what.position`.
    #[inline]
    pub fn position(&self) -> CdSubChannelPositionData {
        Image::read(&self.what)
    }

    /// `what.position = v`.
    #[inline]
    pub fn set_position(&mut self, v: &CdSubChannelPositionData) {
        v.write(&mut self.what);
    }

    /// `what.media_catalog`.
    #[inline]
    pub fn media_catalog(&self) -> CdSubChannelMediaCatalog {
        Image::read(&self.what)
    }

    /// `what.media_catalog = v`.
    #[inline]
    pub fn set_media_catalog(&mut self, v: &CdSubChannelMediaCatalog) {
        v.write(&mut self.what);
    }

    /// `what.track_info`.
    #[inline]
    pub fn track_info(&self) -> CdSubChannelTrackInfo {
        Image::read(&self.what)
    }

    /// `what.track_info = v`.
    #[inline]
    pub fn set_track_info(&mut self, v: &CdSubChannelTrackInfo) {
        v.write(&mut self.what);
    }
}

/// `struct ioc_play_track`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IocPlayTrack {
    /// `start_track`.
    pub start_track: u8,
    /// `start_index`.
    pub start_index: u8,
    /// `end_track`.
    pub end_track: u8,
    /// `end_index`.
    pub end_index: u8,
}

crate::abi_pod!(IocPlayTrack {
    start_track: u8,
    start_index: u8,
    end_track: u8,
    end_index: u8,
});

/// `CDIOCPLAYTRACKS`.
pub const CDIOCPLAYTRACKS: u64 = _iow::<IocPlayTrack>(b'c', 1);

/// `struct ioc_play_blocks`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IocPlayBlocks {
    /// `blk`.
    pub blk: i32,
    /// `len`.
    pub len: i32,
}

crate::abi_pod!(IocPlayBlocks { blk: i32, len: i32 });

/// `CDIOCPLAYBLOCKS`.
pub const CDIOCPLAYBLOCKS: u64 = _iow::<IocPlayBlocks>(b'c', 2);

/// `CD_LBA_FORMAT`: `address_format` of the sub-channel and table of contents requests.
pub const CD_LBA_FORMAT: u8 = 1;
/// `CD_MSF_FORMAT`.
pub const CD_MSF_FORMAT: u8 = 2;
/// `CD_SUBQ_DATA`: `data_format` of `struct ioc_read_subchannel`.
pub const CD_SUBQ_DATA: u8 = 0;
/// `CD_CURRENT_POSITION`.
pub const CD_CURRENT_POSITION: u8 = 1;
/// `CD_MEDIA_CATALOG`.
pub const CD_MEDIA_CATALOG: u8 = 2;
/// `CD_TRACK_INFO`.
pub const CD_TRACK_INFO: u8 = 3;

/// `struct ioc_read_subchannel`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IocReadSubchannel {
    /// `address_format`: `CD_LBA_FORMAT` or `CD_MSF_FORMAT`.
    pub address_format: u8,
    /// `data_format`: `CD_SUBQ_DATA` ...
    pub data_format: u8,
    /// `track`.
    pub track: u8,
    /// The C compiler's padding before `data_len`.
    pub _pad0: u8,
    /// `data_len`.
    pub data_len: i32,
    /// `data`: user address of a `struct cd_sub_channel_info`.
    pub data: usize,
}

crate::abi_pod!(IocReadSubchannel {
    address_format: u8,
    data_format: u8,
    track: u8,
    _pad0: u8,
    data_len: i32,
    data: usize,
});

/// `CDIOCREADSUBCHANNEL`.
pub const CDIOCREADSUBCHANNEL: u64 = _iowr::<IocReadSubchannel>(b'c', 3);

/// `struct ioc_toc_header`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IocTocHeader {
    /// `len`.
    pub len: u16,
    /// `starting_track`.
    pub starting_track: u8,
    /// `ending_track`.
    pub ending_track: u8,
}

crate::abi_pod!(IocTocHeader {
    len: u16,
    starting_track: u8,
    ending_track: u8,
});

/// `CDIOREADTOCHEADER`.
pub const CDIOREADTOCHEADER: u64 = _ior::<IocTocHeader>(b'c', 4);

/// `CD_TRACK_LEADOUT`: `starting_track` of the lead-out.
pub const CD_TRACK_LEADOUT: u8 = 0xaa;

/// `struct ioc_read_toc_entry`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IocReadTocEntry {
    /// `address_format`.
    pub address_format: u8,
    /// `starting_track`.
    pub starting_track: u8,
    /// `data_len`.
    pub data_len: u16,
    /// The C compiler's padding before `data`.
    pub _pad0: u32,
    /// `data`: user address of the `struct cd_toc_entry` array.
    pub data: usize,
}

crate::abi_pod!(IocReadTocEntry {
    address_format: u8,
    starting_track: u8,
    data_len: u16,
    _pad0: u32,
    data: usize,
});

/// `CDIOREADTOCENTRIES`.
pub const CDIOREADTOCENTRIES: u64 = _iowr::<IocReadTocEntry>(b'c', 5);
/// `CDIOREADTOCENTRYS`.
pub const CDIOREADTOCENTRYS: u64 = CDIOREADTOCENTRIES;

/// `CDIOREADMSADDR`: read LBA start of a given session; 0=last, others not yet supported.
pub const CDIOREADMSADDR: u64 = _iowr::<i32>(b'c', 6);

/// `struct ioc_patch`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IocPatch {
    /// `patch`: one for each channel.
    pub patch: [u8; 4],
}

crate::abi_pod!(IocPatch { patch: [u8; 4] });

/// `CDIOCSETPATCH`.
pub const CDIOCSETPATCH: u64 = _iow::<IocPatch>(b'c', 9);

/// `struct ioc_vol`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IocVol {
    /// `vol`: one for each channel.
    pub vol: [u8; 4],
}

crate::abi_pod!(IocVol { vol: [u8; 4] });

/// `CDIOCGETVOL`.
pub const CDIOCGETVOL: u64 = _ior::<IocVol>(b'c', 10);
/// `CDIOCSETVOL`.
pub const CDIOCSETVOL: u64 = _iow::<IocVol>(b'c', 11);
/// `CDIOCSETMONO`.
pub const CDIOCSETMONO: u64 = _io(b'c', 12);
/// `CDIOCSETSTEREO`.
pub const CDIOCSETSTEREO: u64 = _io(b'c', 13);
/// `CDIOCSETMUTE`.
pub const CDIOCSETMUTE: u64 = _io(b'c', 14);
/// `CDIOCSETLEFT`.
pub const CDIOCSETLEFT: u64 = _io(b'c', 15);
/// `CDIOCSETRIGHT`.
pub const CDIOCSETRIGHT: u64 = _io(b'c', 16);
/// `CDIOCSETDEBUG`.
pub const CDIOCSETDEBUG: u64 = _io(b'c', 17);
/// `CDIOCCLRDEBUG`.
pub const CDIOCCLRDEBUG: u64 = _io(b'c', 18);
/// `CDIOCPAUSE`.
pub const CDIOCPAUSE: u64 = _io(b'c', 19);
/// `CDIOCRESUME`.
pub const CDIOCRESUME: u64 = _io(b'c', 20);
/// `CDIOCRESET`.
pub const CDIOCRESET: u64 = _io(b'c', 21);
/// `CDIOCSTART`.
pub const CDIOCSTART: u64 = _io(b'c', 22);
/// `CDIOCSTOP`.
pub const CDIOCSTOP: u64 = _io(b'c', 23);
/// `CDIOCEJECT`.
pub const CDIOCEJECT: u64 = _io(b'c', 24);
/// `CDIOCALLOW`.
pub const CDIOCALLOW: u64 = _io(b'c', 25);
/// `CDIOCPREVENT`.
pub const CDIOCPREVENT: u64 = _io(b'c', 26);
/// `CDIOCCLOSE`.
pub const CDIOCCLOSE: u64 = _io(b'c', 27);

/// `struct ioc_play_msf`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IocPlayMsf {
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
}

crate::abi_pod!(IocPlayMsf {
    start_m: u8,
    start_s: u8,
    start_f: u8,
    end_m: u8,
    end_s: u8,
    end_f: u8,
});

/// `CDIOCPLAYMSF`.
pub const CDIOCPLAYMSF: u64 = _iow::<IocPlayMsf>(b'c', 25);

/// `CD_LU_ABORT`: these are the same as the ATAPI op values for the LOAD_UNLOAD command.
pub const CD_LU_ABORT: u8 = 0x1;
/// `CD_LU_UNLOAD`.
pub const CD_LU_UNLOAD: u8 = 0x2;
/// `CD_LU_LOAD`.
pub const CD_LU_LOAD: u8 = 0x3;

/// `struct ioc_load_unload`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IocLoadUnload {
    /// `options`: `CD_LU_*`.
    pub options: u8,
    /// `slot`.
    pub slot: u8,
}

crate::abi_pod!(IocLoadUnload {
    options: u8,
    slot: u8,
});

/// `CDIOCLOADUNLOAD`.
pub const CDIOCLOADUNLOAD: u64 = _iow::<IocLoadUnload>(b'c', 26);

// DVD definitions

/// `DVD_READ_STRUCT`: DVD-ROM specific ioctl.
pub const DVD_READ_STRUCT: u64 = _iowr::<DvdStruct>(b'd', 0);
/// `DVD_WRITE_STRUCT`.
pub const DVD_WRITE_STRUCT: u64 = _iowr::<DvdStruct>(b'd', 1);
/// `DVD_AUTH`.
pub const DVD_AUTH: u64 = _iowr::<DvdAuthinfo>(b'd', 2);

/// `GPCMD_READ_DVD_STRUCTURE`.
pub const GPCMD_READ_DVD_STRUCTURE: u8 = 0xad;
/// `GPCMD_SEND_DVD_STRUCTURE`.
pub const GPCMD_SEND_DVD_STRUCTURE: u8 = 0xad;
/// `GPCMD_REPORT_KEY`.
pub const GPCMD_REPORT_KEY: u8 = 0xa4;
/// `GPCMD_SEND_KEY`.
pub const GPCMD_SEND_KEY: u8 = 0xa3;

/// `DVD_STRUCT_PHYSICAL`: DVD struct types.
pub const DVD_STRUCT_PHYSICAL: u8 = 0x00;
/// `DVD_STRUCT_COPYRIGHT`.
pub const DVD_STRUCT_COPYRIGHT: u8 = 0x01;
/// `DVD_STRUCT_DISCKEY`.
pub const DVD_STRUCT_DISCKEY: u8 = 0x02;
/// `DVD_STRUCT_BCA`.
pub const DVD_STRUCT_BCA: u8 = 0x03;
/// `DVD_STRUCT_MANUFACT`.
pub const DVD_STRUCT_MANUFACT: u8 = 0x04;

/// `struct dvd_layer`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DvdLayer {
    /// `book_version`.
    pub book_version: u8,
    /// `book_type`.
    pub book_type: u8,
    /// `min_rate`.
    pub min_rate: u8,
    /// `disc_size`.
    pub disc_size: u8,
    /// `layer_type`.
    pub layer_type: u8,
    /// `track_path`.
    pub track_path: u8,
    /// `nlayers`.
    pub nlayers: u8,
    /// `track_density`.
    pub track_density: u8,
    /// `linear_density`.
    pub linear_density: u8,
    /// `bca`.
    pub bca: u8,
    /// The C compiler's padding before `start_sector`.
    pub _pad0: [u8; 2],
    /// `start_sector`.
    pub start_sector: u32,
    /// `end_sector`.
    pub end_sector: u32,
    /// `end_sector_l0`.
    pub end_sector_l0: u32,
}

crate::abi_pod!(DvdLayer {
    book_version: u8,
    book_type: u8,
    min_rate: u8,
    disc_size: u8,
    layer_type: u8,
    track_path: u8,
    nlayers: u8,
    track_density: u8,
    linear_density: u8,
    bca: u8,
    _pad0: [u8; 2],
    start_sector: u32,
    end_sector: u32,
    end_sector_l0: u32,
});

image!(DvdLayer {
    book_version: u8,
    book_type: u8,
    min_rate: u8,
    disc_size: u8,
    layer_type: u8,
    track_path: u8,
    nlayers: u8,
    track_density: u8,
    linear_density: u8,
    bca: u8,
    _pad0: [u8; 2],
    start_sector: u32,
    end_sector: u32,
    end_sector_l0: u32,
});

/// `struct dvd_physical`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DvdPhysical {
    /// `type`.
    pub r#type: u8,
    /// `layer_num`.
    pub layer_num: u8,
    /// The C compiler's padding before `layer`.
    pub _pad0: [u8; 2],
    /// `layer`.
    pub layer: [DvdLayer; 4],
}

crate::abi_pod!(DvdPhysical {
    r#type: u8,
    layer_num: u8,
    _pad0: [u8; 2],
    layer: [DvdLayer; 4],
});

image!(DvdPhysical {
    r#type: u8,
    layer_num: u8,
    _pad0: [u8; 2],
    layer: [DvdLayer; 4],
});

/// `struct dvd_copyright`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DvdCopyright {
    /// `type`.
    pub r#type: u8,
    /// `layer_num`.
    pub layer_num: u8,
    /// `cpst`.
    pub cpst: u8,
    /// `rmi`.
    pub rmi: u8,
}

crate::abi_pod!(DvdCopyright {
    r#type: u8,
    layer_num: u8,
    cpst: u8,
    rmi: u8,
});

image!(DvdCopyright {
    r#type: u8,
    layer_num: u8,
    cpst: u8,
    rmi: u8,
});

/// `struct dvd_disckey`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DvdDisckey {
    /// `type`.
    pub r#type: u8,
    /// `agid`.
    pub agid: u8,
    /// `value`.
    pub value: [u8; 2048],
}

crate::abi_pod!(DvdDisckey {
    r#type: u8,
    agid: u8,
    value: [u8; 2048],
});

image!(DvdDisckey {
    r#type: u8,
    agid: u8,
    value: [u8; 2048],
});

/// `struct dvd_bca`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DvdBca {
    /// `type`.
    pub r#type: u8,
    /// The C compiler's padding before `len`.
    pub _pad0: [u8; 3],
    /// `len`.
    pub len: i32,
    /// `value`.
    pub value: [u8; 188],
}

crate::abi_pod!(DvdBca {
    r#type: u8,
    _pad0: [u8; 3],
    len: i32,
    value: [u8; 188],
});

image!(DvdBca {
    r#type: u8,
    _pad0: [u8; 3],
    len: i32,
    value: [u8; 188],
});

/// `struct dvd_manufact`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DvdManufact {
    /// `type`.
    pub r#type: u8,
    /// `layer_num`.
    pub layer_num: u8,
    /// The C compiler's padding before `len`.
    pub _pad0: [u8; 2],
    /// `len`.
    pub len: i32,
    /// `value`.
    pub value: [u8; 2048],
}

crate::abi_pod!(DvdManufact {
    r#type: u8,
    layer_num: u8,
    _pad0: [u8; 2],
    len: i32,
    value: [u8; 2048],
});

image!(DvdManufact {
    r#type: u8,
    layer_num: u8,
    _pad0: [u8; 2],
    len: i32,
    value: [u8; 2048],
});

/// The size of `union dvd_struct`: its largest member's, `struct dvd_manufact`.
const DVD_STRUCT_SIZE: usize = size_of::<DvdManufact>();

/// `union dvd_struct`: the argument of `DVD_READ_STRUCT`, its 2056 bytes aligned as the C
/// union (4). Every member starts with `type`; each member is read and written through one
/// accessor pair, a copy (a large member is also reachable in place: `hal::mem::pod::view_mut`
/// of `bytes` at offset 0, which the alignment allows).
#[repr(C, align(4))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DvdStruct {
    /// The union's bytes.
    pub bytes: [u8; DVD_STRUCT_SIZE],
}

crate::abi_pod!(DvdStruct {
    bytes: [u8; DVD_STRUCT_SIZE],
});

impl DvdStruct {
    /// All zeros.
    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            bytes: [0; DVD_STRUCT_SIZE],
        }
    }

    /// `s->type`: the first byte of every member.
    #[inline]
    pub const fn r#type(&self) -> u8 {
        self.bytes[0]
    }

    /// `s->type = v`.
    #[inline]
    pub const fn set_type(&mut self, v: u8) {
        self.bytes[0] = v;
    }

    /// `s->physical`.
    #[inline]
    pub fn physical(&self) -> DvdPhysical {
        Image::read(&self.bytes)
    }

    /// `s->physical = v`.
    #[inline]
    pub fn set_physical(&mut self, v: &DvdPhysical) {
        v.write(&mut self.bytes);
    }

    /// `s->copyright`.
    #[inline]
    pub fn copyright(&self) -> DvdCopyright {
        Image::read(&self.bytes)
    }

    /// `s->copyright = v`.
    #[inline]
    pub fn set_copyright(&mut self, v: &DvdCopyright) {
        v.write(&mut self.bytes);
    }

    /// `s->disckey`.
    #[inline]
    pub fn disckey(&self) -> DvdDisckey {
        Image::read(&self.bytes)
    }

    /// `s->disckey = v`.
    #[inline]
    pub fn set_disckey(&mut self, v: &DvdDisckey) {
        v.write(&mut self.bytes);
    }

    /// `s->bca`.
    #[inline]
    pub fn bca(&self) -> DvdBca {
        Image::read(&self.bytes)
    }

    /// `s->bca = v`.
    #[inline]
    pub fn set_bca(&mut self, v: &DvdBca) {
        v.write(&mut self.bytes);
    }

    /// `s->manufact`.
    #[inline]
    pub fn manufact(&self) -> DvdManufact {
        Image::read(&self.bytes)
    }

    /// `s->manufact = v`.
    #[inline]
    pub fn set_manufact(&mut self, v: &DvdManufact) {
        v.write(&mut self.bytes);
    }
}

// Authentication states

/// `DVD_LU_SEND_AGID`.
pub const DVD_LU_SEND_AGID: u8 = 0;
/// `DVD_HOST_SEND_CHALLENGE`.
pub const DVD_HOST_SEND_CHALLENGE: u8 = 1;
/// `DVD_LU_SEND_KEY1`.
pub const DVD_LU_SEND_KEY1: u8 = 2;
/// `DVD_LU_SEND_CHALLENGE`.
pub const DVD_LU_SEND_CHALLENGE: u8 = 3;
/// `DVD_HOST_SEND_KEY2`.
pub const DVD_HOST_SEND_KEY2: u8 = 4;

// Termination states

/// `DVD_AUTH_ESTABLISHED`.
pub const DVD_AUTH_ESTABLISHED: u8 = 5;
/// `DVD_AUTH_FAILURE`.
pub const DVD_AUTH_FAILURE: u8 = 6;

// Other functions

/// `DVD_LU_SEND_TITLE_KEY`.
pub const DVD_LU_SEND_TITLE_KEY: u8 = 7;
/// `DVD_LU_SEND_ASF`.
pub const DVD_LU_SEND_ASF: u8 = 8;
/// `DVD_INVALIDATE_AGID`.
pub const DVD_INVALIDATE_AGID: u8 = 9;
/// `DVD_LU_SEND_RPC_STATE`.
pub const DVD_LU_SEND_RPC_STATE: u8 = 10;
/// `DVD_HOST_SEND_RPC_STATE`.
pub const DVD_HOST_SEND_RPC_STATE: u8 = 11;

/// `DVD_KEY_SIZE`.
pub const DVD_KEY_SIZE: usize = 5;
/// `DVD_CHALLENGE_SIZE`.
pub const DVD_CHALLENGE_SIZE: usize = 10;

/// `struct dvd_lu_send_agid`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DvdLuSendAgid {
    /// `type`.
    pub r#type: u8,
    /// `agid`.
    pub agid: u8,
}

crate::abi_pod!(DvdLuSendAgid {
    r#type: u8,
    agid: u8,
});

image!(DvdLuSendAgid {
    r#type: u8,
    agid: u8,
});

/// `struct dvd_host_send_challenge`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DvdHostSendChallenge {
    /// `type`.
    pub r#type: u8,
    /// `agid`.
    pub agid: u8,
    /// `chal`.
    pub chal: [u8; DVD_CHALLENGE_SIZE],
}

crate::abi_pod!(DvdHostSendChallenge {
    r#type: u8,
    agid: u8,
    chal: [u8; DVD_CHALLENGE_SIZE],
});

image!(DvdHostSendChallenge {
    r#type: u8,
    agid: u8,
    chal: [u8; DVD_CHALLENGE_SIZE],
});

/// `struct dvd_send_key`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DvdSendKey {
    /// `type`.
    pub r#type: u8,
    /// `agid`.
    pub agid: u8,
    /// `key`.
    pub key: [u8; DVD_KEY_SIZE],
}

crate::abi_pod!(DvdSendKey {
    r#type: u8,
    agid: u8,
    key: [u8; DVD_KEY_SIZE],
});

image!(DvdSendKey {
    r#type: u8,
    agid: u8,
    key: [u8; DVD_KEY_SIZE],
});

/// `struct dvd_lu_send_challenge`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DvdLuSendChallenge {
    /// `type`.
    pub r#type: u8,
    /// `agid`.
    pub agid: u8,
    /// `chal`.
    pub chal: [u8; DVD_CHALLENGE_SIZE],
}

crate::abi_pod!(DvdLuSendChallenge {
    r#type: u8,
    agid: u8,
    chal: [u8; DVD_CHALLENGE_SIZE],
});

image!(DvdLuSendChallenge {
    r#type: u8,
    agid: u8,
    chal: [u8; DVD_CHALLENGE_SIZE],
});

/// `DVD_CPM_NO_COPYRIGHT`.
pub const DVD_CPM_NO_COPYRIGHT: u8 = 0;
/// `DVD_CPM_COPYRIGHTED`.
pub const DVD_CPM_COPYRIGHTED: u8 = 1;

/// `DVD_CP_SEC_NONE`.
pub const DVD_CP_SEC_NONE: u8 = 0;
/// `DVD_CP_SEC_EXIST`.
pub const DVD_CP_SEC_EXIST: u8 = 1;

/// `DVD_CGMS_UNRESTRICTED`.
pub const DVD_CGMS_UNRESTRICTED: u8 = 0;
/// `DVD_CGMS_SINGLE`.
pub const DVD_CGMS_SINGLE: u8 = 2;
/// `DVD_CGMS_RESTRICTED`.
pub const DVD_CGMS_RESTRICTED: u8 = 3;

/// `struct dvd_lu_send_title_key`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DvdLuSendTitleKey {
    /// `type`.
    pub r#type: u8,
    /// `agid`.
    pub agid: u8,
    /// `title_key`.
    pub title_key: [u8; DVD_KEY_SIZE],
    /// The C compiler's padding before `lba`.
    pub _pad0: u8,
    /// `lba`.
    pub lba: i32,
    /// `cpm`.
    pub cpm: u8,
    /// `cp_sec`.
    pub cp_sec: u8,
    /// `cgms`.
    pub cgms: u8,
    /// The C compiler's trailing padding.
    pub _pad1: u8,
}

crate::abi_pod!(DvdLuSendTitleKey {
    r#type: u8,
    agid: u8,
    title_key: [u8; DVD_KEY_SIZE],
    _pad0: u8,
    lba: i32,
    cpm: u8,
    cp_sec: u8,
    cgms: u8,
    _pad1: u8,
});

image!(DvdLuSendTitleKey {
    r#type: u8,
    agid: u8,
    title_key: [u8; DVD_KEY_SIZE],
    _pad0: u8,
    lba: i32,
    cpm: u8,
    cp_sec: u8,
    cgms: u8,
    _pad1: u8,
});

/// `struct dvd_lu_send_asf`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DvdLuSendAsf {
    /// `type`.
    pub r#type: u8,
    /// `agid`.
    pub agid: u8,
    /// `asf`.
    pub asf: u8,
}

crate::abi_pod!(DvdLuSendAsf {
    r#type: u8,
    agid: u8,
    asf: u8,
});

image!(DvdLuSendAsf {
    r#type: u8,
    agid: u8,
    asf: u8,
});

/// `struct dvd_host_send_rpcstate`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DvdHostSendRpcstate {
    /// `type`.
    pub r#type: u8,
    /// `pdrc`.
    pub pdrc: u8,
}

crate::abi_pod!(DvdHostSendRpcstate {
    r#type: u8,
    pdrc: u8,
});

image!(DvdHostSendRpcstate {
    r#type: u8,
    pdrc: u8,
});

/// `struct dvd_lu_send_rpcstate`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DvdLuSendRpcstate {
    /// `type`.
    pub r#type: u8,
    /// `vra`.
    pub vra: u8,
    /// `ucca`.
    pub ucca: u8,
    /// `region_mask`.
    pub region_mask: u8,
    /// `rpc_scheme`.
    pub rpc_scheme: u8,
}

crate::abi_pod!(DvdLuSendRpcstate {
    r#type: u8,
    vra: u8,
    ucca: u8,
    region_mask: u8,
    rpc_scheme: u8,
});

image!(DvdLuSendRpcstate {
    r#type: u8,
    vra: u8,
    ucca: u8,
    region_mask: u8,
    rpc_scheme: u8,
});

/// The size of `union dvd_authinfo`: its largest member's, `struct dvd_lu_send_title_key`.
const DVD_AUTHINFO_SIZE: usize = size_of::<DvdLuSendTitleKey>();

/// `union dvd_authinfo`: the argument of `DVD_AUTH`, its 16 bytes aligned as the C union (4).
/// Every member starts with `type`; each member is read and written through one accessor
/// pair.
#[repr(C, align(4))]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DvdAuthinfo {
    /// The union's bytes.
    pub bytes: [u8; DVD_AUTHINFO_SIZE],
}

crate::abi_pod!(DvdAuthinfo {
    bytes: [u8; DVD_AUTHINFO_SIZE],
});

/// Defines the accessor pair of a member of [`DvdAuthinfo`].
macro_rules! authinfo_member {
    ($($(#[$doc:meta])* $get:ident, $set:ident => $ty:ty;)*) => {
        $(
            $(#[$doc])*
            pub fn $get(&self) -> $ty {
                Image::read(&self.bytes)
            }

            $(#[$doc])*
            pub fn $set(&mut self, v: &$ty) {
                v.write(&mut self.bytes);
            }
        )*
    };
}

impl DvdAuthinfo {
    /// All zeros.
    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            bytes: [0; DVD_AUTHINFO_SIZE],
        }
    }

    /// `a->type`: the first byte of every member.
    #[inline]
    pub const fn r#type(&self) -> u8 {
        self.bytes[0]
    }

    /// `a->type = v`.
    #[inline]
    pub const fn set_type(&mut self, v: u8) {
        self.bytes[0] = v;
    }

    authinfo_member! {
        /// `a->lsa` (read, and written by its setter).
        lsa, set_lsa => DvdLuSendAgid;
        /// `a->hsc` (read, and written by its setter).
        hsc, set_hsc => DvdHostSendChallenge;
        /// `a->lsk` (read, and written by its setter).
        lsk, set_lsk => DvdSendKey;
        /// `a->lsc` (read, and written by its setter).
        lsc, set_lsc => DvdLuSendChallenge;
        /// `a->hsk` (read, and written by its setter).
        hsk, set_hsk => DvdSendKey;
        /// `a->lstk` (read, and written by its setter).
        lstk, set_lstk => DvdLuSendTitleKey;
        /// `a->lsasf` (read, and written by its setter).
        lsasf, set_lsasf => DvdLuSendAsf;
        /// `a->hrpcs` (read, and written by its setter).
        hrpcs, set_hrpcs => DvdHostSendRpcstate;
        /// `a->lrpcs` (read, and written by its setter).
        lrpcs, set_lrpcs => DvdLuSendRpcstate;
    }
}

/// A union member's image in the union's bytes: read from and written to its front, field by
/// field at the structure's own offsets (padding included), so a write leaves the bytes past
/// the member as they were, as a store to a C union member does.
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

impl Image for u32 {
    #[inline]
    fn read(b: &[u8]) -> Self {
        u32::from_ne_bytes([b[0], b[1], b[2], b[3]])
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

impl Image for MsfLba {
    #[inline]
    fn read(b: &[u8]) -> Self {
        Self {
            addr: Image::read(b),
        }
    }

    #[inline]
    fn write(&self, b: &mut [u8]) {
        self.addr.write(b);
    }
}

/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use core::mem::{align_of, offset_of, size_of};

    use super::*;

    /// A row of a layout or ioctl table: the expression as written, its value, the C's.
    macro_rules! c {
        ($e:expr, $c:expr) => {
            (stringify!($e), $e, $c)
        };
    }

    #[test]
    fn layouts_match_the_c() {
        // (what, ours, the C compiler's for aarch64-unknown-openbsd)
        let table: &[(&str, usize, usize)] = &[
            c!(size_of::<MsfLba>(), 4),
            c!(align_of::<MsfLba>(), 4),
            c!(offset_of!(MsfLba, addr), 0),
            c!(size_of::<CdTocEntry>(), 8),
            c!(align_of::<CdTocEntry>(), 4),
            c!(offset_of!(CdTocEntry, nothing1), 0),
            c!(offset_of!(CdTocEntry, track), 2),
            c!(offset_of!(CdTocEntry, nothing2), 3),
            c!(offset_of!(CdTocEntry, addr), 4),
            c!(size_of::<CdSubChannelHeader>(), 4),
            c!(align_of::<CdSubChannelHeader>(), 1),
            c!(offset_of!(CdSubChannelHeader, nothing1), 0),
            c!(offset_of!(CdSubChannelHeader, audio_status), 1),
            c!(offset_of!(CdSubChannelHeader, data_len), 2),
            c!(size_of::<CdSubChannelQData>(), 44),
            c!(align_of::<CdSubChannelQData>(), 4),
            c!(offset_of!(CdSubChannelQData, data_format), 0),
            c!(offset_of!(CdSubChannelQData, track_number), 2),
            c!(offset_of!(CdSubChannelQData, index_number), 3),
            c!(offset_of!(CdSubChannelQData, absaddr), 4),
            c!(offset_of!(CdSubChannelQData, reladdr), 8),
            c!(offset_of!(CdSubChannelQData, mc_number), 13),
            c!(offset_of!(CdSubChannelQData, ti_number), 29),
            c!(size_of::<CdSubChannelPositionData>(), 12),
            c!(align_of::<CdSubChannelPositionData>(), 4),
            c!(offset_of!(CdSubChannelPositionData, data_format), 0),
            c!(offset_of!(CdSubChannelPositionData, track_number), 2),
            c!(offset_of!(CdSubChannelPositionData, index_number), 3),
            c!(offset_of!(CdSubChannelPositionData, absaddr), 4),
            c!(offset_of!(CdSubChannelPositionData, reladdr), 8),
            c!(size_of::<CdSubChannelMediaCatalog>(), 20),
            c!(align_of::<CdSubChannelMediaCatalog>(), 4),
            c!(offset_of!(CdSubChannelMediaCatalog, data_format), 0),
            c!(offset_of!(CdSubChannelMediaCatalog, nothing1), 1),
            c!(offset_of!(CdSubChannelMediaCatalog, nothing2), 2),
            c!(offset_of!(CdSubChannelMediaCatalog, nothing3), 3),
            c!(offset_of!(CdSubChannelMediaCatalog, mc_number), 5),
            c!(size_of::<CdSubChannelTrackInfo>(), 20),
            c!(align_of::<CdSubChannelTrackInfo>(), 4),
            c!(offset_of!(CdSubChannelTrackInfo, data_format), 0),
            c!(offset_of!(CdSubChannelTrackInfo, nothing1), 1),
            c!(offset_of!(CdSubChannelTrackInfo, track_number), 2),
            c!(offset_of!(CdSubChannelTrackInfo, nothing2), 3),
            c!(offset_of!(CdSubChannelTrackInfo, ti_number), 5),
            c!(size_of::<CdSubChannelInfo>(), 48),
            c!(align_of::<CdSubChannelInfo>(), 4),
            c!(offset_of!(CdSubChannelInfo, header), 0),
            c!(offset_of!(CdSubChannelInfo, what), 4),
            c!(size_of::<IocPlayTrack>(), 4),
            c!(align_of::<IocPlayTrack>(), 1),
            c!(offset_of!(IocPlayTrack, start_track), 0),
            c!(offset_of!(IocPlayTrack, start_index), 1),
            c!(offset_of!(IocPlayTrack, end_track), 2),
            c!(offset_of!(IocPlayTrack, end_index), 3),
            c!(size_of::<IocPlayBlocks>(), 8),
            c!(align_of::<IocPlayBlocks>(), 4),
            c!(offset_of!(IocPlayBlocks, blk), 0),
            c!(offset_of!(IocPlayBlocks, len), 4),
            c!(size_of::<IocReadSubchannel>(), 16),
            c!(align_of::<IocReadSubchannel>(), 8),
            c!(offset_of!(IocReadSubchannel, address_format), 0),
            c!(offset_of!(IocReadSubchannel, data_format), 1),
            c!(offset_of!(IocReadSubchannel, track), 2),
            c!(offset_of!(IocReadSubchannel, data_len), 4),
            c!(offset_of!(IocReadSubchannel, data), 8),
            c!(size_of::<IocTocHeader>(), 4),
            c!(align_of::<IocTocHeader>(), 2),
            c!(offset_of!(IocTocHeader, len), 0),
            c!(offset_of!(IocTocHeader, starting_track), 2),
            c!(offset_of!(IocTocHeader, ending_track), 3),
            c!(size_of::<IocReadTocEntry>(), 16),
            c!(align_of::<IocReadTocEntry>(), 8),
            c!(offset_of!(IocReadTocEntry, address_format), 0),
            c!(offset_of!(IocReadTocEntry, starting_track), 1),
            c!(offset_of!(IocReadTocEntry, data_len), 2),
            c!(offset_of!(IocReadTocEntry, data), 8),
            c!(size_of::<IocPatch>(), 4),
            c!(align_of::<IocPatch>(), 1),
            c!(offset_of!(IocPatch, patch), 0),
            c!(size_of::<IocVol>(), 4),
            c!(align_of::<IocVol>(), 1),
            c!(offset_of!(IocVol, vol), 0),
            c!(size_of::<IocPlayMsf>(), 6),
            c!(align_of::<IocPlayMsf>(), 1),
            c!(offset_of!(IocPlayMsf, start_m), 0),
            c!(offset_of!(IocPlayMsf, start_s), 1),
            c!(offset_of!(IocPlayMsf, start_f), 2),
            c!(offset_of!(IocPlayMsf, end_m), 3),
            c!(offset_of!(IocPlayMsf, end_s), 4),
            c!(offset_of!(IocPlayMsf, end_f), 5),
            c!(size_of::<IocLoadUnload>(), 2),
            c!(align_of::<IocLoadUnload>(), 1),
            c!(offset_of!(IocLoadUnload, options), 0),
            c!(offset_of!(IocLoadUnload, slot), 1),
            c!(size_of::<DvdLayer>(), 24),
            c!(align_of::<DvdLayer>(), 4),
            c!(offset_of!(DvdLayer, book_version), 0),
            c!(offset_of!(DvdLayer, book_type), 1),
            c!(offset_of!(DvdLayer, min_rate), 2),
            c!(offset_of!(DvdLayer, disc_size), 3),
            c!(offset_of!(DvdLayer, layer_type), 4),
            c!(offset_of!(DvdLayer, track_path), 5),
            c!(offset_of!(DvdLayer, nlayers), 6),
            c!(offset_of!(DvdLayer, track_density), 7),
            c!(offset_of!(DvdLayer, linear_density), 8),
            c!(offset_of!(DvdLayer, bca), 9),
            c!(offset_of!(DvdLayer, start_sector), 12),
            c!(offset_of!(DvdLayer, end_sector), 16),
            c!(offset_of!(DvdLayer, end_sector_l0), 20),
            c!(size_of::<DvdPhysical>(), 100),
            c!(align_of::<DvdPhysical>(), 4),
            c!(offset_of!(DvdPhysical, r#type), 0),
            c!(offset_of!(DvdPhysical, layer_num), 1),
            c!(offset_of!(DvdPhysical, layer), 4),
            c!(size_of::<DvdCopyright>(), 4),
            c!(align_of::<DvdCopyright>(), 1),
            c!(offset_of!(DvdCopyright, r#type), 0),
            c!(offset_of!(DvdCopyright, layer_num), 1),
            c!(offset_of!(DvdCopyright, cpst), 2),
            c!(offset_of!(DvdCopyright, rmi), 3),
            c!(size_of::<DvdDisckey>(), 2050),
            c!(align_of::<DvdDisckey>(), 1),
            c!(offset_of!(DvdDisckey, r#type), 0),
            c!(offset_of!(DvdDisckey, agid), 1),
            c!(offset_of!(DvdDisckey, value), 2),
            c!(size_of::<DvdBca>(), 196),
            c!(align_of::<DvdBca>(), 4),
            c!(offset_of!(DvdBca, r#type), 0),
            c!(offset_of!(DvdBca, len), 4),
            c!(offset_of!(DvdBca, value), 8),
            c!(size_of::<DvdManufact>(), 2056),
            c!(align_of::<DvdManufact>(), 4),
            c!(offset_of!(DvdManufact, r#type), 0),
            c!(offset_of!(DvdManufact, layer_num), 1),
            c!(offset_of!(DvdManufact, len), 4),
            c!(offset_of!(DvdManufact, value), 8),
            c!(size_of::<DvdStruct>(), 2056),
            c!(align_of::<DvdStruct>(), 4),
            c!(size_of::<DvdLuSendAgid>(), 2),
            c!(align_of::<DvdLuSendAgid>(), 1),
            c!(offset_of!(DvdLuSendAgid, r#type), 0),
            c!(offset_of!(DvdLuSendAgid, agid), 1),
            c!(size_of::<DvdHostSendChallenge>(), 12),
            c!(align_of::<DvdHostSendChallenge>(), 1),
            c!(offset_of!(DvdHostSendChallenge, r#type), 0),
            c!(offset_of!(DvdHostSendChallenge, agid), 1),
            c!(offset_of!(DvdHostSendChallenge, chal), 2),
            c!(size_of::<DvdSendKey>(), 7),
            c!(align_of::<DvdSendKey>(), 1),
            c!(offset_of!(DvdSendKey, r#type), 0),
            c!(offset_of!(DvdSendKey, agid), 1),
            c!(offset_of!(DvdSendKey, key), 2),
            c!(size_of::<DvdLuSendChallenge>(), 12),
            c!(align_of::<DvdLuSendChallenge>(), 1),
            c!(offset_of!(DvdLuSendChallenge, r#type), 0),
            c!(offset_of!(DvdLuSendChallenge, agid), 1),
            c!(offset_of!(DvdLuSendChallenge, chal), 2),
            c!(size_of::<DvdLuSendTitleKey>(), 16),
            c!(align_of::<DvdLuSendTitleKey>(), 4),
            c!(offset_of!(DvdLuSendTitleKey, r#type), 0),
            c!(offset_of!(DvdLuSendTitleKey, agid), 1),
            c!(offset_of!(DvdLuSendTitleKey, title_key), 2),
            c!(offset_of!(DvdLuSendTitleKey, lba), 8),
            c!(offset_of!(DvdLuSendTitleKey, cpm), 12),
            c!(offset_of!(DvdLuSendTitleKey, cp_sec), 13),
            c!(offset_of!(DvdLuSendTitleKey, cgms), 14),
            c!(size_of::<DvdLuSendAsf>(), 3),
            c!(align_of::<DvdLuSendAsf>(), 1),
            c!(offset_of!(DvdLuSendAsf, r#type), 0),
            c!(offset_of!(DvdLuSendAsf, agid), 1),
            c!(offset_of!(DvdLuSendAsf, asf), 2),
            c!(size_of::<DvdHostSendRpcstate>(), 2),
            c!(align_of::<DvdHostSendRpcstate>(), 1),
            c!(offset_of!(DvdHostSendRpcstate, r#type), 0),
            c!(offset_of!(DvdHostSendRpcstate, pdrc), 1),
            c!(size_of::<DvdLuSendRpcstate>(), 5),
            c!(align_of::<DvdLuSendRpcstate>(), 1),
            c!(offset_of!(DvdLuSendRpcstate, r#type), 0),
            c!(offset_of!(DvdLuSendRpcstate, vra), 1),
            c!(offset_of!(DvdLuSendRpcstate, ucca), 2),
            c!(offset_of!(DvdLuSendRpcstate, region_mask), 3),
            c!(offset_of!(DvdLuSendRpcstate, rpc_scheme), 4),
            c!(size_of::<DvdAuthinfo>(), 16),
            c!(align_of::<DvdAuthinfo>(), 4),
        ];
        for &(what, ours, c) in table {
            assert_eq!(ours, c, "{what}");
        }
    }

    #[test]
    fn every_ioctl_has_the_c_value() {
        let table: &[(&str, u64, u64)] = &[
            c!(CDIOCPLAYTRACKS, 0x80046301),
            c!(CDIOCPLAYBLOCKS, 0x80086302),
            c!(CDIOCREADSUBCHANNEL, 0xc0106303),
            c!(CDIOREADTOCHEADER, 0x40046304),
            c!(CDIOREADTOCENTRIES, 0xc0106305),
            c!(CDIOREADTOCENTRYS, 0xc0106305),
            c!(CDIOREADMSADDR, 0xc0046306),
            c!(CDIOCSETPATCH, 0x80046309),
            c!(CDIOCGETVOL, 0x4004630a),
            c!(CDIOCSETVOL, 0x8004630b),
            c!(CDIOCSETMONO, 0x2000630c),
            c!(CDIOCSETSTEREO, 0x2000630d),
            c!(CDIOCSETMUTE, 0x2000630e),
            c!(CDIOCSETLEFT, 0x2000630f),
            c!(CDIOCSETRIGHT, 0x20006310),
            c!(CDIOCSETDEBUG, 0x20006311),
            c!(CDIOCCLRDEBUG, 0x20006312),
            c!(CDIOCPAUSE, 0x20006313),
            c!(CDIOCRESUME, 0x20006314),
            c!(CDIOCRESET, 0x20006315),
            c!(CDIOCSTART, 0x20006316),
            c!(CDIOCSTOP, 0x20006317),
            c!(CDIOCEJECT, 0x20006318),
            c!(CDIOCALLOW, 0x20006319),
            c!(CDIOCPREVENT, 0x2000631a),
            c!(CDIOCCLOSE, 0x2000631b),
            c!(CDIOCPLAYMSF, 0x80066319),
            c!(CDIOCLOADUNLOAD, 0x8002631a),
            c!(DVD_READ_STRUCT, 0xc8086400),
            c!(DVD_WRITE_STRUCT, 0xc8086401),
            c!(DVD_AUTH, 0xc0106402),
        ];
        for &(name, ours, c) in table {
            assert_eq!(ours, c, "{name}");
        }
    }

    #[test]
    fn cdioreadmsaddr_is_an_inout_int_request() {
        // _IOWR('c', 6, int): IOC_INOUT | sizeof(int) << 16 | 'c' << 8 | 6.
        assert_eq!(CDIOREADMSADDR, 0xc004_6306);
    }

    #[test]
    fn ioctl_numbers_encode_the_argument_sizes() {
        assert_eq!(CDIOCPLAYTRACKS, 0x8004_6301);
        assert_eq!(CDIOCPLAYBLOCKS, 0x8008_6302);
        assert_eq!(CDIOCREADSUBCHANNEL, 0xc010_6303);
        assert_eq!(CDIOREADTOCHEADER, 0x4004_6304);
        assert_eq!(CDIOREADTOCENTRIES, 0xc010_6305);
        assert_eq!(CDIOCEJECT, 0x2000_6318);
        assert_eq!(CDIOCALLOW, 0x2000_6319);
        assert_eq!(CDIOCPLAYMSF, 0x8006_6319);
        assert_eq!(CDIOCLOADUNLOAD, 0x8002_631a);
        assert_eq!(DVD_READ_STRUCT, 0xc808_6400);
        assert_eq!(DVD_AUTH, 0xc010_6402);
    }

    #[test]
    fn toc_entry_nibbles_and_msf_views() {
        let mut e = CdTocEntry::default();
        e.set_control(4);
        e.set_addr_type(1);
        assert_eq!((e.control(), e.addr_type(), e.ac), (4, 1, 0x14));
        e.addr.set_lba(0x0102_0304);
        assert_eq!(e.addr.lba(), 0x0102_0304);
        let m = MsfLba {
            addr: [0, 12, 34, 56],
        };
        assert_eq!((m.minute(), m.second(), m.frame()), (12, 34, 56));
    }

    #[test]
    fn unions_start_with_the_type_byte() {
        let mut s = DvdStruct::zeroed();
        let mut k = s.disckey();
        k.r#type = DVD_STRUCT_DISCKEY;
        s.set_disckey(&k);
        assert_eq!(s.r#type(), DVD_STRUCT_DISCKEY);
        let mut a = DvdAuthinfo::zeroed();
        a.set_type(DVD_LU_SEND_AGID);
        let mut lsa = a.lsa();
        lsa.agid = 3;
        a.set_lsa(&lsa);
        assert_eq!(a.r#type(), DVD_LU_SEND_AGID);
        assert_eq!(a.lsa().agid, 3);
        assert_eq!(a.bytes[..2], [DVD_LU_SEND_AGID, 3]);
    }

    #[test]
    fn a_member_store_leaves_the_bytes_past_it() {
        // A C store to the 2-byte `lsa` leaves the rest of the union's 16 bytes alone.
        let mut a = DvdAuthinfo {
            bytes: [0xee; DVD_AUTHINFO_SIZE],
        };
        a.set_lsa(&DvdLuSendAgid { r#type: 1, agid: 2 });
        assert_eq!(a.bytes[..3], [1, 2, 0xee]);
        assert!(a.bytes[2..].iter().all(|&b| b == 0xee));
        // And the title key's `lba` lands at its C offset, 8, in the CPU's order.
        let mut t = a.lstk();
        t.lba = 0x0102_0304;
        t.cgms = 9;
        a.set_lstk(&t);
        assert_eq!(a.bytes[8..12], 0x0102_0304i32.to_ne_bytes());
        assert_eq!(a.bytes[14], 9);
        assert_eq!(a.lstk(), t);
    }

    #[test]
    fn dvd_physical_layers_sit_at_the_c_offsets() {
        let mut s = DvdStruct::zeroed();
        let mut p = s.physical();
        p.r#type = DVD_STRUCT_PHYSICAL;
        p.layer_num = 1;
        p.layer[1].book_type = 2;
        p.layer[1].start_sector = 0x3_0000;
        p.layer[3].end_sector_l0 = 7;
        s.set_physical(&p);
        // layer[1] starts at 4 + 24; its start_sector 12 bytes further.
        assert_eq!(s.bytes[4 + 24 + 1], 2);
        assert_eq!(s.bytes[4 + 24 + 12..4 + 24 + 16], 0x3_0000u32.to_ne_bytes());
        assert_eq!(
            s.bytes[4 + 3 * 24 + 20..4 + 3 * 24 + 24],
            7u32.to_ne_bytes()
        );
        assert_eq!(s.physical(), p);
        // The manufacturer's data share the bytes: its `len` is at 4.
        let mut m = s.manufact();
        m.len = 2048;
        m.value[2047] = 0x5a;
        s.set_manufact(&m);
        assert_eq!(s.bytes[4..8], 2048i32.to_ne_bytes());
        assert_eq!(s.bytes[DVD_STRUCT_SIZE - 1], 0x5a);
        assert_eq!(s.bca().len, 2048);
    }

    #[test]
    fn sub_channel_members_share_the_what_bytes() {
        let mut info = CdSubChannelInfo::zeroed();
        let mut pos = info.position();
        pos.data_format = CD_CURRENT_POSITION;
        pos.track_number = 5;
        pos.absaddr.set_lba(150);
        pos.reladdr = MsfLba { addr: [0, 1, 2, 3] };
        info.set_position(&pos);
        assert_eq!(info.what[0], CD_CURRENT_POSITION);
        assert_eq!(info.what[4..8], 150u32.to_ne_bytes());
        assert_eq!(info.what[8..12], [0, 1, 2, 3]);
        let q = info.q_data();
        assert_eq!((q.track_number, q.absaddr), (5, 150u32.to_ne_bytes()));
        assert_eq!(info.position(), pos);
    }

    #[test]
    #[ignore = "needs OPENBSD_SRC (just test-ref)"]
    fn values_match_the_c_header() {
        let defs = crate::reftest::defines("sys/sys/cdio.h");
        crate::reftest::assert_defines!(defs;
            CD_AS_AUDIO_INVALID, CD_AS_PLAY_IN_PROGRESS, CD_AS_PLAY_PAUSED,
            CD_AS_PLAY_COMPLETED, CD_AS_PLAY_ERROR, CD_AS_NO_STATUS, CD_LBA_FORMAT,
            CD_MSF_FORMAT, CD_SUBQ_DATA, CD_CURRENT_POSITION, CD_MEDIA_CATALOG, CD_TRACK_INFO,
            CD_TRACK_LEADOUT, CD_LU_ABORT, CD_LU_UNLOAD, CD_LU_LOAD, GPCMD_READ_DVD_STRUCTURE,
            GPCMD_SEND_DVD_STRUCTURE, GPCMD_REPORT_KEY, GPCMD_SEND_KEY, DVD_STRUCT_PHYSICAL,
            DVD_STRUCT_COPYRIGHT, DVD_STRUCT_DISCKEY, DVD_STRUCT_BCA, DVD_STRUCT_MANUFACT,
            DVD_LU_SEND_AGID, DVD_HOST_SEND_CHALLENGE, DVD_LU_SEND_KEY1, DVD_LU_SEND_CHALLENGE,
            DVD_HOST_SEND_KEY2, DVD_AUTH_ESTABLISHED, DVD_AUTH_FAILURE, DVD_LU_SEND_TITLE_KEY,
            DVD_LU_SEND_ASF, DVD_INVALIDATE_AGID, DVD_LU_SEND_RPC_STATE,
            DVD_HOST_SEND_RPC_STATE, DVD_KEY_SIZE, DVD_CHALLENGE_SIZE, DVD_CPM_NO_COPYRIGHT,
            DVD_CPM_COPYRIGHTED, DVD_CP_SEC_NONE, DVD_CP_SEC_EXIST, DVD_CGMS_UNRESTRICTED,
            DVD_CGMS_SINGLE, DVD_CGMS_RESTRICTED,
        );
    }
}
/* </TESTS> */
