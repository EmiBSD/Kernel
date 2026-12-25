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
//! cd(4), the SCSI CD-ROM driver (`cd.c`), and `<scsi/cd.h>`: the commands and mode pages
//! of CD and DVD drives (BLANK, CLOSE TRACK, PAUSE, the PLAY commands, READ HEADER, READ
//! SUB-CHANNEL, READ TOC, READ TRACK INFO, LOAD/UNLOAD, SET CD SPEED and READ DVD STRUCTURE,
//! the audio control mode page and the CD-DA frame constants). The driver attaches to a link
//! of a scsibus ([`CdDriver`]), queues its buffers (`cdstrategy`) and starts them when the
//! link has an opening (`cdstart`, `cd_buf_done`), fabricates a label from the TOC and reads
//! the disk's, and answers the CD, DVD, disk, tape-eject and SCSI ioctls (`cdioctl`). It is
//! the kernel's beside `bsd`'s copy until the SCSI flip (N7.4f) switches the device switch's
//! rows to it.
//!
//! Upstream: sys/scsi/cd.c @ 3ce1f3f79392, sys/scsi/cd.h @ 3ce1f3f79392
//! LZ: sys/scsi/cd.rs@e8249449d905
//!
//! ## Deviations
//! - `dma_alloc(9)` stays unported (U104): a reply (the TOC, the sub-channel, the DVD
//!   structures, the READ CAPACITY data) goes through the transfer's own buffer
//!   (`XsData::Owned`, `scsi_xs_sync_data`) and is copied into the caller's: the table of
//!   contents ([`CdToc`]) and the 2052-byte DVD replies in blocks of `malloc(9)`, the small
//!   ones (at most 254 bytes: the mode sense buffer, the sub-channel, the DVD keys) locals.
//!   `cd_setchan`'s `PR_NOWAIT` buffer is a local, so its `ENOMEM` cannot happen.
//! - `cd_getvol` keeps the C's `return 0` after a failed mode sense (the C ignores `error`).
//! - The in-core label: `cdgetdisklabel` builds the label in a local (a Rust `&mut` may not
//!   alias the label `cdstrategy` reads), first publishing the initialised label when no
//!   partition is open (what the C's in-core label holds while `readdisklabel` reads into
//!   it), and `cdopen`/`DIOCRLDINFO` install the result; `DIOCGPDINFO` builds its answer in a
//!   local and copies it into the ioctl buffer.
//! - The C's slips, fixed (docs/OPENBSD_BUGS.md): `cd_load_toc` clamps the length it asks
//!   for to the 804 bytes of [`CdToc`] (cd.c:1570: the C asks for as many entries as the
//!   track numbers the device wrote span, so a range wider than 99 tracks overruns its
//!   buffer); `CDIOREADTOCENTRYS` skips an entry index past
//!   the table and `cdgetdisklabel`'s scan stops at it (the C writes and reads beyond it);
//!   `cd_play_tracks` fails with `EINVAL` where the C would read past the table;
//!   `dvd_read_bca` returns `EIO` on a bad length as the C does, without the C's leak of its
//!   buffer (cd.c:1958: a local here). `CDIOREADTOCENTRYS` takes `min(len, th->len - 2)` over
//!   unsigned integers, as the C's `min(9)` does (a `th->len` below 2 copies `len` bytes).
//!   `CDIOCREADSUBCHANNEL`'s reply buffer is zeroed (the C's is not: bytes the device did not
//!   write but claimed could reach userland).
//! - `th->len` and `cte->addr.lba` are converted in place by the C (`betoh16`, `betoh32`;
//!   `letoh16` for `ADEV_LITTLETOC` drives); here the decoded values are locals or written
//!   back to the table. The `swap16_multi` of a big-endian `ADEV_LITTLETOC` is not needed:
//!   both archs are little-endian.
//! - `SCSIDEBUG` is not configured: the `SC_DEBUG` sites are comments. `cd_eject` is the C's
//!   `__macppc__` code: written, called by nothing on arm64. The C at the pin has no
//!   `cd_powerhook`. `cddump` is `ENXIO`, `cdsize` -1, as in the C.
//!
//! ## Redesign
//! - N7.4d: `cd.h`'s part of LZ's `cd.rs` (which ports `cd.c` and `cd.h` together) is written
//!   into the kernel first. The structures are `AbiPod` through `sysdefs::abi_pod!` instead of
//!   LZ's `unsafe impl ScsiWire` (one per type), read and written with `hal::mem::pod`; LZ's
//!   compile-time size assertions are table tests of sizes, alignments and member offsets
//!   against the C compiler's values for arm64.
//! - N7.4b2: `cd.c`. The softc ([`CdSoftc`]) is the node's counted block (`Driver::Softc`,
//!   through [`CdDriver`] and `Typed<D>`): the link a `LinkRef` set once, the disk a `DiskRef`
//!   and the queue a `BufqRef` made with it, the flags an atomic, `params` under a `Mutexed`,
//!   the transfer handler pinned in the block. LZ's `Cfattach`, `*mut c_void` aux, raw
//!   `NonNull<Device>` and `&'static` softc and link go (18 `unsafe` sites of LZ's file).
//! - The transfer is an owned box (U97): `cdstart` gets the handler's owner (the softc, an
//!   `AnyArc`) and the transfer, moves the buffer's token (`BufRef`) and a counted handle of
//!   the softc into it (`xs.bp`, `xs.owner`) and the transfer into the adapter; `cd_buf_done`
//!   takes them back out, puts them back for a retry, and gives the token to `biodone` and
//!   the transfer to `scsi_xs_put`. The C's `xs->cookie` and `link->device_softc` reads
//!   become the owner. Costs against the C, per buffer: one clone of the softc's handle in
//!   `cdstart` (the owner moves into the transfer and the tail still needs the softc pinned),
//!   one in `cdstrategy` (`AnyArc` lends no pin, so the handler is reached through a counted
//!   handle), two downcasts (`AnyArc`'s type check); the lock and spl transitions are the
//!   C's (the queue's mutex, the pool's, `disk_busy`'s, one `splbio` pair around each
//!   `biodone`).
//! - The device entry points are free functions with the C's names, generic over the
//!   process glue where the disk's label code, physio and the device vnodes are
//!   (scaffolding: docs/SCAFFOLDING.md); `cdstrategy` takes the buffer's token; `cdread` and
//!   `cdwrite` take the thread physio(9) runs for (the C's `curproc`); `cdopen` and
//!   `cdclose` drop the unused thread. `cddetach`'s `disk_gone(cdopen, unit)` is `vdevgone`
//!   over `findblkmajor` and `chr_major_of` of [`CdDev`], the two rows the C's loops
//!   find, and gives back the handler's hold on the softc (`scsi_xsh_clear`). `cdminphys`
//!   calls the adapter's `dev_minphys`, or `minphys` when the adapter has none (the trait
//!   method's answer), as sd's.
//! - N8.8b: [`CdDev`] is cd(4)'s row in both tables of the device switch, its entries the
//!   functions below; its read and write name the current thread for physio(9).
//! - The ioctls read and write the kernel's copy of the argument with `hal::mem::pod`; the
//!   DVD structure is filled in place in the ioctl buffer (`DVD_READ_STRUCT`'s 2056 bytes are
//!   never copied out to the stack), the authentication union is a 16-byte copy.

use core::marker::PhantomData;
use core::mem::{offset_of, size_of};
use core::sync::atomic::{AtomicI32, Ordering};

use hal::cpu::intr::{IPL_BIO, IPL_NONE, splraise};
use hal::ds::pin::project;
use hal::mem::malloc::{M_WAITOK, MArc, MArray};
use hal::mem::pod;
use hal::mem::pool::AnyArc;
use hal::sync::mutex::Mutexed;
use hal::sync::once::OnceStatic;
use hal::user::UserPtr;
use sysdefs::base::errno::Errno;
use sysdefs::base::pod::AbiPod;
use sysdefs::base::types::{Daddr, Dev};
use sysdefs::dev::cdio::{
    CD_LBA_FORMAT, CD_MSF_FORMAT, CDIOCALLOW, CDIOCCLOSE, CDIOCCLRDEBUG, CDIOCEJECT, CDIOCGETVOL,
    CDIOCLOADUNLOAD, CDIOCPAUSE, CDIOCPLAYBLOCKS, CDIOCPLAYMSF, CDIOCPLAYTRACKS, CDIOCPREVENT,
    CDIOCREADSUBCHANNEL, CDIOCRESET, CDIOCRESUME, CDIOCSETDEBUG, CDIOCSETLEFT, CDIOCSETMONO,
    CDIOCSETMUTE, CDIOCSETPATCH, CDIOCSETRIGHT, CDIOCSETSTEREO, CDIOCSETVOL, CDIOCSTART, CDIOCSTOP,
    CDIOREADMSADDR, CDIOREADTOCENTRYS, CDIOREADTOCHEADER, CdSubChannelHeader, CdSubChannelInfo,
    CdTocEntry, DVD_AUTH, DVD_AUTH_ESTABLISHED, DVD_AUTH_FAILURE, DVD_CHALLENGE_SIZE,
    DVD_HOST_SEND_CHALLENGE, DVD_HOST_SEND_KEY2, DVD_HOST_SEND_RPC_STATE, DVD_INVALIDATE_AGID,
    DVD_KEY_SIZE, DVD_LU_SEND_AGID, DVD_LU_SEND_ASF, DVD_LU_SEND_CHALLENGE, DVD_LU_SEND_KEY1,
    DVD_LU_SEND_RPC_STATE, DVD_LU_SEND_TITLE_KEY, DVD_READ_STRUCT, DVD_STRUCT_BCA,
    DVD_STRUCT_COPYRIGHT, DVD_STRUCT_DISCKEY, DVD_STRUCT_MANUFACT, DVD_STRUCT_PHYSICAL,
    DvdAuthinfo, DvdBca, DvdCopyright, DvdDisckey, DvdLayer, DvdManufact, DvdPhysical,
    GPCMD_READ_DVD_STRUCTURE, GPCMD_REPORT_KEY, GPCMD_SEND_KEY, IocLoadUnload, IocPatch,
    IocPlayBlocks, IocPlayMsf, IocPlayTrack, IocReadSubchannel, IocReadTocEntry, IocTocHeader,
    IocVol,
};
use sysdefs::dev::disk::DKF_NOLABELREAD;
use sysdefs::dev::disklabel::{
    DISKMAGIC, DTYPE_ATAPI, DTYPE_SCSI, Disklabel, MAXPARTITIONS, RAW_PART, disklabeldev,
    diskminor, diskpart, diskunit, dl_setdsize,
};
use sysdefs::dev::dkio::{
    DIOCEJECT, DIOCGDINFO, DIOCGPART, DIOCGPDINFO, DIOCLOCK, DIOCRLDINFO, DIOCSDINFO, DIOCWDINFO,
    Partinfo,
};
use sysdefs::dev::mtio::{MTIOCTOP, MTOFFL, MTRETEN, Mtop};
use sysdefs::dev::scsiio::{SCIOCCOMMAND, SCIOCDEBUG, SCIOCIDENTIFY, SCIOCRESET};
use sysdefs::file::fcntl::FWRITE;
use sysdefs::file::stat::S_IFCHR;

use crate::assert::kpanic;
use crate::base::prf::printf;
use crate::dev::autoconf::device_lookup;
use crate::dev::conf::{BlockDevice, CharDevice, DevKind};
use crate::dev::device::{
    CD_COCOVM, DV_DISK, DVACT_DEACTIVATE, DVACT_RESUME, DevRef, Devclass, Driver, Ident, M_DEVBUF,
    Match, UnitTable,
};
use crate::dev::disk::{
    Disk, DiskRef, bounds_check_with_label, disk_attach, disk_busy, disk_closepart, disk_detach,
    disk_openpart, disk_unbusy, dkcksum, findblkmajor, initdisklabel, setdisklabel,
};
use crate::dev::disksubr::readdisklabel;
use crate::dev::scsi::scsi_all::{
    PR_ALLOW, PR_PREVENT, SENSE_NOT_READY_BECOMING_READY, SKEY_NOT_READY, SMS_PAGE_CTRL_CHANGEABLE,
    SMS_PF, SSD_ERRCODE, SSD_ERRCODE_CURRENT, SSD_ERRCODE_DEFERRED, SSD_KEY, ScsiGeneric,
    ScsiModeSenseBuf, ScsiReadCapData, ScsiReadCapData16, T_CDROM, T_DIRECT, T_FIXED, T_REMOV,
    T_WORM, asc_ascq,
};
use crate::dev::scsi::scsi_base::{
    scsi_data_buf, scsi_delay, scsi_do_mode_sense, scsi_interpret_sense, scsi_mode_select,
    scsi_mode_select_big, scsi_prevent, scsi_read_cap_10, scsi_read_cap_16, scsi_start,
    scsi_test_unit_ready, scsi_xs_exec, scsi_xs_get, scsi_xs_put, scsi_xs_sync, scsi_xs_sync_data,
    scsi_xsh_add, scsi_xsh_clear, scsi_xsh_del, scsi_xsh_set,
};
use crate::dev::scsi::scsi_debug::{SDEV_DB1, SDEV_DB2};
use crate::dev::scsi::scsi_disk::{
    READ_10, READ_12, READ_COMMAND, SSS_LOEJ, SSS_START, SSS_STOP, ScsiRw, ScsiRw10, ScsiRw12,
    WRITE_10, WRITE_12, WRITE_COMMAND,
};
use crate::dev::scsi::scsi_ioctl::scsi_do_ioctl;
use crate::dev::scsi::scsiconf::{
    _2btol, _4btol, _8btol, _lto2b, _lto3b, _lto4b, ADEV_LITTLETOC, ADEV_NOCAPACITY, Done, LinkRef,
    SCSI_AUTOCONF, SCSI_DATA_IN, SCSI_DATA_OUT, SCSI_IGNORE_ILLEGAL_REQUEST,
    SCSI_IGNORE_MEDIA_CHANGE, SCSI_IGNORE_NOT_READY, SCSI_RESET, SCSI_REV_2, SCSI_REV_SPC,
    SCSI_SILENT, SDEV_ATAPI, SDEV_EJECTING, SDEV_MEDIA_LOADED, SDEV_OPEN, SDEV_UMASS,
    ScsiAttachArgs, ScsiInquiryPattern, ScsiLink, ScsiXfer, ScsiXshandler, Scsibus,
    TEST_READY_RETRIES, XS_BUSY, XS_NOERROR, XS_SENSE, XS_SHORTSENSE, XS_TIMEOUT, XsBox, XsData,
    scsi_inqmatch, sid_ansii_rev,
};
use crate::file::uio::Uio;
use crate::fs::bio::{biodone, biowait};
use crate::fs::buf::{B_ERROR, B_READ, B_WRITE, BUFQ_DEFAULT, Buf, BufRef};
use crate::fs::bufq::{
    BufqRef, bufq_dequeue, bufq_destroy, bufq_drain, bufq_init, bufq_peek, bufq_queue,
};
use crate::fs::physio::{minphys, physio};
use crate::fs::spec::chr_major_of;
use crate::fs::subr::vdevgone;
use crate::fs::vnode::Vtype;
use crate::fs::vops::IoBuf;
use crate::proc::{ProcGlue, Thread};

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

// `cd.c`

/// `CDOUTSTANDING`: the most commands cd keeps on a link.
pub const CDOUTSTANDING: u16 = 4;

/// `MAXTRACK`.
pub const MAXTRACK: usize = 99;
/// `CD_FRAMES`.
pub const CD_FRAMES: u8 = 75;
/// `CD_SECS`.
pub const CD_SECS: u8 = 60;

/// The size of the table of contents `struct cd_toc`: the header and `MAXTRACK + 1` entries
/// (one more for the lead-out).
pub const CD_TOC_SIZE: usize = size_of::<IocTocHeader>() + (MAXTRACK + 1) * size_of::<CdTocEntry>();

/// `sizeof(toc->entries)`.
const CD_TOC_ENTRIES_SIZE: usize = CD_TOC_SIZE - size_of::<IocTocHeader>();

/// `struct cd_toc`: the table of contents as the device writes it, header first, in a block
/// of its own (the C's `dma_alloc`, `PR_WAITOK | PR_ZERO`).
pub struct CdToc {
    /// The `struct ioc_toc_header` and the `entries[MAXTRACK + 1]`, as bytes.
    bytes: MArray<u8>,
}

impl CdToc {
    /// A zeroed table; `ENOMEM` when no block can be had.
    pub fn new() -> Result<Self, Errno> {
        MArray::new(M_DEVBUF, M_WAITOK, CD_TOC_SIZE, |_| 0)
            .map(|bytes| Self { bytes })
            .ok_or(Errno::ENOMEM)
    }

    /// `toc->header`, as the device wrote it (`len` still in the device's byte order).
    pub fn header(&self) -> IocTocHeader {
        pod::at(&self.bytes, 0).unwrap_or_default()
    }

    /// `toc->entries[i]`; `None` past the table.
    pub fn entry(&self, i: usize) -> Option<CdTocEntry> {
        if i > MAXTRACK {
            return None;
        }
        pod::at(
            &self.bytes,
            size_of::<IocTocHeader>() + i * size_of::<CdTocEntry>(),
        )
    }

    /// `toc->entries[i] = e`; nothing past the table.
    pub fn set_entry(&mut self, i: usize, e: &CdTocEntry) {
        if i <= MAXTRACK {
            let _ = pod::put(
                &mut self.bytes,
                size_of::<IocTocHeader>() + i * size_of::<CdTocEntry>(),
                e,
            );
        }
    }

    /// `toc->entries`, as bytes.
    pub fn entries(&self) -> &[u8] {
        &self.bytes[size_of::<IocTocHeader>()..]
    }

    /// The whole table, header first, for a READ TOC into it.
    pub fn bytes_mut(&mut self) -> &mut [u8] {
        &mut self.bytes
    }
}

/// `CDF_DYING`: dying, when deactivated.
pub const CDF_DYING: i32 = 0x40;

/// `struct cd_parms`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CdParms {
    /// `secsize`.
    pub secsize: u32,
    /// `disksize`: total number sectors.
    pub disksize: u64,
}

/// `struct cd_softc`: the node's softc ([`CdDriver`]'s), counted by the node and, while a
/// transfer for a buffer is out, by that transfer (`xs.owner`).
pub struct CdSoftc {
    /// `sc_dk`: the disk, made with the softc (the C's `disk_construct` in `cdattach`).
    pub sc_dk: DiskRef,
    /// `sc_flags`: `CDF_*`.
    sc_flags: AtomicI32,
    /// `sc_link`: contains our targ, lun, etc.; set once by `cdattach`.
    sc_link: OnceStatic<LinkRef>,
    /// `params`: written by `cd_get_parms` under the disk lock, read by the label code.
    params: Mutexed<CdParms>,
    /// `sc_bufq`: the buffers `cdstrategy` queued for `cdstart`.
    pub sc_bufq: BufqRef,
    /// `sc_xsh`: runs `cdstart` when the link has an opening; pinned in the softc's block.
    sc_xsh: ScsiXshandler,
}

impl CdSoftc {
    /// The softc of the unit `xname`: its disk and its queue made (`M_NOWAIT`, as autoconf
    /// allocates), no link yet.
    pub fn new(xname: &[u8]) -> Self {
        Self {
            sc_dk: Disk::new(xname, DKF_NOLABELREAD),
            sc_flags: AtomicI32::new(0),
            sc_link: OnceStatic::new(),
            params: Mutexed::new(IPL_NONE, CdParms::default()),
            sc_bufq: bufq_init(BUFQ_DEFAULT),
            sc_xsh: ScsiXshandler::new(),
        }
    }

    /// `sc->sc_link`: the link `cdattach` stored. Panics before `cdattach`, where the C
    /// would dereference NULL.
    pub fn link(&self) -> &LinkRef {
        match self.sc_link.get() {
            Some(link) => link,
            None => kpanic(format_args!("{}: no scsi_link", disk_name(&self.sc_dk))),
        }
    }

    /// `ISSET(sc->sc_flags, f)`.
    pub fn isset(&self, f: i32) -> bool {
        self.sc_flags.load(Ordering::Relaxed) & f != 0
    }

    /// `SET(sc->sc_flags, f)`.
    pub fn set(&self, f: i32) {
        self.sc_flags.fetch_or(f, Ordering::Relaxed);
    }

    /// `sc->params`.
    pub fn params(&self) -> CdParms {
        *self.params.lock()
    }
}

/// cd(4): `cd_ca` with `cd_cd`, typed by its bus and its softc; generic over the process glue
/// its disk's label code, physio and the device vnodes still name (scaffolding,
/// docs/SCAFFOLDING.md). The machine's tables name its `Typed` (`kernel::dev::arm64::ioconf`).
pub struct CdDriver<G: ProcGlue>(PhantomData<fn() -> G>);

/// cd(4)'s two rows of the device switch, `cdev_disk_init(NCD,cd)` and
/// `bdev_disk_init(NCD,cd)`: one driver, one type, both roles.
pub struct CdDev<G>(PhantomData<fn() -> G>);

impl<G> CdDev<G> {
    /// The row (zero-sized), for the machine's table.
    pub const NEW: Self = Self(PhantomData);
}

/// `cd_cd.cd_devs`, `cd_ndevs`.
static CD_UNITS: UnitTable = UnitTable::new();

/// `cd_patterns`: the device types cd drives. The `#if 0` Pioneer entry is not written
/// (dead code in the C as well).
pub static CD_PATTERNS: [ScsiInquiryPattern; 5] = [
    pattern(T_CDROM, T_REMOV, b""),
    pattern(T_CDROM, T_FIXED, b""),
    pattern(T_WORM, T_REMOV, b""),
    pattern(T_WORM, T_FIXED, b""),
    pattern(T_DIRECT, T_REMOV, b"NEC                 CD-ROM DRIVE:260"),
];

/// `{type, removable, vendor, "", ""}`: an entry of [`CD_PATTERNS`].
const fn pattern(r#type: u8, removable: i32, vendor: &'static [u8]) -> ScsiInquiryPattern {
    ScsiInquiryPattern {
        r#type,
        removable,
        vendor,
        product: b"",
        revision: b"",
    }
}

/// The disk's name, for a message.
fn disk_name(dk: &Disk) -> &str {
    core::str::from_utf8(dk.name()).unwrap_or("cd?")
}

/// The softc of a cd node: [`CdDriver`] made every node of [`CD_UNITS`] with a
/// [`CdSoftc`], so a miss is a broken tree and panics.
fn cd_softc(dv: &DevRef) -> &CdSoftc {
    match dv.softc().downcast_ref::<CdSoftc>() {
        Some(sc) => sc,
        None => kpanic(format_args!("{}: not a cd", dv.xname())),
    }
}

/// `disk_lookup(&cd_cd, unit)`: the unit's node, referenced (the handle's drop is
/// `device_unref`), when its disk is attached.
fn cdlookup(unit: u32) -> Option<DevRef> {
    let dv = device_lookup(&CD_UNITS, i32::try_from(unit).ok()?)?;
    if cd_softc(&dv).sc_dk.is_attached() {
        Some(dv)
    } else {
        None
    }
}

/// The softc's transfer handler, pinned: the softc lives in the node's counted block, which
/// never moves; the handle is a counted clone of the node's (`AnyArc` lends no pin).
fn cd_xsh(dv: &DevRef) -> MArc<CdSoftc> {
    match dv.softc().clone().downcast_arc::<CdSoftc>() {
        Some(sc) => sc,
        None => kpanic(format_args!("{}: not a cd", dv.xname())),
    }
}

/// `cdmatch`: the priority of the best [`CD_PATTERNS`] match for the device.
pub fn cdmatch(sa: &ScsiAttachArgs) -> i32 {
    let inq = sa.sa_sc_link.inqdata();
    let (_, priority) = scsi_inqmatch(&inq, &CD_PATTERNS);
    priority
}

/// `cdattach`: the routine called by the low level scsi routine when it discovers a device
/// suitable for this driver.
pub fn cdattach<G: ProcGlue>(dev: &DevRef, sc: &CdSoftc, sa: &ScsiAttachArgs) {
    let link = &sa.sa_sc_link;

    // SC_DEBUG(link, SDEV_DB2, ("cdattach:\n")): SCSIDEBUG is not configured.

    // Store information needed to contact our base driver.
    if sc.sc_link.set(link.clone()).is_err() {
        kpanic(format_args!("{}: attached twice", dev.xname()));
    }
    link.set_interpret_sense(cd_interpret_sense);
    drop(link.set_dev(Some(dev.clone())));
    if link.openings() > CDOUTSTANDING {
        link.openings.store(CDOUTSTANDING, Ordering::Relaxed);
    }

    // The disk (`dk_name`, `DKF_NOLABELREAD`) and the queue were made with the softc.

    printf(format_args!("\n"));

    scsi_xsh_set(&sc.sc_xsh, link, cdstart, dev.softc().clone());

    // Attach disk.
    disk_attach::<G>(Some(dev), &sc.sc_dk);
}

/// `cdactivate`.
pub fn cdactivate(sc: &CdSoftc, act: i32) -> Result<(), Errno> {
    match act {
        DVACT_RESUME => {
            // When resuming, hardware may have forgotten we locked it. So if there are any
            // open partitions, lock the CD.
            if sc.sc_dk.openmask() != 0 {
                let _ = scsi_prevent(
                    sc.link(),
                    i32::from(PR_PREVENT),
                    SCSI_IGNORE_ILLEGAL_REQUEST
                        | SCSI_IGNORE_MEDIA_CHANGE
                        | SCSI_SILENT
                        | SCSI_AUTOCONF,
                );
            }
        }
        DVACT_DEACTIVATE => {
            sc.set(CDF_DYING);
            scsi_xsh_del(&sc.sc_xsh);
        }
        _ => {}
    }
    Ok(())
}

/// `cddetach`: the queued buffers failed, the unit's device vnodes revoked (the C's
/// `disk_gone(cdopen, unit)`: the block major from `nam2blk`, the character major from the
/// switch, the same two rows its loops find), the queue and the disk gone, and the
/// handler's hold on the softc given back.
pub fn cddetach<G: ProcGlue>(dev: &DevRef, sc: &CdSoftc) -> Result<(), Errno> {
    bufq_drain(&sc.sc_bufq);

    // Locate the lowest minor number to be detached.
    let unit = u32::try_from(dev.unit()).unwrap_or(0);
    let mn = diskminor(unit, 0);
    let mx = mn + MAXPARTITIONS as u32 - 1;
    if let Ok(bmaj) = u32::try_from(findblkmajor(dev)) {
        vdevgone::<G>(bmaj, mn, mx, Vtype::VBLK);
    }
    if let Some(cmaj) = chr_major_of::<G, CdDev<G>>() {
        vdevgone::<G>(cmaj, mn, mx, Vtype::VCHR);
    }

    // Detach disk.
    bufq_destroy(&sc.sc_bufq);
    disk_detach(&sc.sc_dk);

    // The handler held the softc (its owner): the cycle broken.
    scsi_xsh_clear(&sc.sc_xsh);

    Ok(())
}

impl<G: ProcGlue> Driver for CdDriver<G> {
    const NAME: &'static [u8] = b"cd";
    const CLASS: Devclass = DV_DISK;
    const MODE: i32 = CD_COCOVM;
    type Bus = Scsibus;
    type Softc = CdSoftc;
    fn units() -> &'static UnitTable {
        &CD_UNITS
    }
    fn softc(id: &Ident<'_>) -> CdSoftc {
        CdSoftc::new(id.xname)
    }
    fn probe(_parent: Option<&DevRef>, _m: &Match, sa: &ScsiAttachArgs) -> i32 {
        cdmatch(sa)
    }
    fn attach(_parent: Option<&DevRef>, dev: &DevRef, sc: &CdSoftc, sa: &ScsiAttachArgs) {
        cdattach::<G>(dev, sc, sa);
    }
    fn detach(dev: &DevRef, sc: &CdSoftc, _flags: i32) -> Result<(), Errno> {
        cddetach::<G>(dev, sc)
    }
    fn activate(_dev: &DevRef, sc: &CdSoftc, act: i32) -> Option<Result<(), Errno>> {
        Some(cdactivate(sc, act))
    }
}

/// `cdopen`: opens the device. Make sure the partition info is as up-to-date as can be.
pub fn cdopen<G: ProcGlue>(dev: Dev, _flag: i32, fmt: i32) -> Result<(), Errno> {
    let unit = diskunit(dev);
    let part = diskpart(dev);

    let rawopen = part == RAW_PART && fmt == S_IFCHR as i32;

    let dv = cdlookup(unit).ok_or(Errno::ENXIO)?;
    let sc = cd_softc(&dv);
    if sc.isset(CDF_DYING) {
        return Err(Errno::ENXIO);
    }
    let link = sc.link();

    // SC_DEBUG(link, SDEV_DB1, ...): SCSIDEBUG is not configured.

    let lock = sc.sc_dk.lock()?;

    // `true`: go to `out`; `false`: go to `bad` with `error`.
    let mut error = Ok(());
    let out = if sc.sc_dk.openmask() != 0 {
        // If any partition is open, but the disk has been invalidated, disallow further
        // opens.
        if !link.flags_isset(SDEV_MEDIA_LOADED) && !rawopen {
            error = Err(Errno::EIO);
            false
        } else {
            true
        }
    } else {
        // Check that it is still responding and ok. Drive can be in progress of loading
        // media so use increased retries number and don't ignore NOT_READY.

        // Use cd_interpret_sense() now.
        link.flags_set(SDEV_OPEN);

        let silent = if rawopen { SCSI_SILENT } else { 0 };
        error = scsi_test_unit_ready(
            link,
            TEST_READY_RETRIES,
            silent | SCSI_IGNORE_ILLEGAL_REQUEST | SCSI_IGNORE_MEDIA_CHANGE,
        );

        // Start the cd spinning if necessary.
        if error == Err(Errno::EIO) {
            error = scsi_start(
                link,
                i32::from(SSS_START),
                SCSI_IGNORE_ILLEGAL_REQUEST | SCSI_IGNORE_MEDIA_CHANGE | SCSI_SILENT,
            );
        }

        if error.is_err() {
            if rawopen {
                error = Ok(());
                true
            } else {
                false
            }
        } else {
            // Lock the cd in.
            error = scsi_prevent(
                link,
                i32::from(PR_PREVENT),
                SCSI_IGNORE_ILLEGAL_REQUEST | SCSI_IGNORE_MEDIA_CHANGE | SCSI_SILENT,
            );
            if error.is_err() {
                false
            } else {
                // Load the physical device parameters.
                link.flags_set(SDEV_MEDIA_LOADED);
                if cd_get_parms(
                    sc,
                    silent | SCSI_IGNORE_ILLEGAL_REQUEST | SCSI_IGNORE_MEDIA_CHANGE,
                )
                .is_err()
                {
                    link.flags_clr(SDEV_MEDIA_LOADED);
                    error = Err(Errno::ENXIO);
                    false
                } else {
                    // SC_DEBUG(link, SDEV_DB3, ("Params loaded\n")).

                    // Fabricate a disk label.
                    let mut lp = Disklabel::zeroed();
                    let _ = cdgetdisklabel::<G>(dev, sc, &mut lp, false);
                    sc.sc_dk.label_store(&lp);
                    // SC_DEBUG(link, SDEV_DB3, ("Disklabel fabricated\n")).
                    true
                }
            }
        }
    };

    if out {
        // out:
        error = disk_openpart(&sc.sc_dk, part, fmt, true);
        if error.is_ok() {
            link.flags_set(SDEV_OPEN);
            // SC_DEBUG(link, SDEV_DB3, ("open complete\n")).
        }
        // It's OK to fall through because dk_openmask is now non-zero.
    }

    // bad:
    if sc.sc_dk.openmask() == 0 {
        let _ = scsi_prevent(
            link,
            i32::from(PR_ALLOW),
            SCSI_IGNORE_ILLEGAL_REQUEST | SCSI_IGNORE_MEDIA_CHANGE | SCSI_SILENT,
        );
        link.flags_clr(SDEV_OPEN | SDEV_MEDIA_LOADED);
    }

    drop(lock);
    error
}

/// `cdclose`: closes the device. Only called if we are the last occurrence of an open
/// device.
pub fn cdclose(dev: Dev, _flag: i32, fmt: i32) -> Result<(), Errno> {
    let part = diskpart(dev);

    let dv = cdlookup(diskunit(dev)).ok_or(Errno::ENXIO)?;
    let sc = cd_softc(&dv);
    if sc.isset(CDF_DYING) {
        return Err(Errno::ENXIO);
    }
    let link = sc.link();

    let lock = sc.sc_dk.lock_nointr();

    disk_closepart(&sc.sc_dk, part, fmt);

    if sc.sc_dk.openmask() == 0 {
        // XXXX Must wait for I/O to complete!

        let _ = scsi_prevent(
            link,
            i32::from(PR_ALLOW),
            SCSI_IGNORE_ILLEGAL_REQUEST | SCSI_IGNORE_NOT_READY | SCSI_SILENT,
        );
        link.flags_clr(SDEV_OPEN | SDEV_MEDIA_LOADED);

        if link.flags_isset(SDEV_EJECTING) {
            let _ = scsi_start(link, i32::from(SSS_STOP | SSS_LOEJ), 0);
            link.flags_clr(SDEV_EJECTING);
        }

        scsi_xsh_del(&sc.sc_xsh);
    }

    drop(lock);
    Ok(())
}

/// `cdstrategy`: actually translates the requested transfer into one the physical driver
/// can understand. The transfer is described by a buf and will include only one physical
/// transfer. The token goes on the disk's queue, or back through `biodone` at once.
pub fn cdstrategy(bp: BufRef) {
    let dv = cdlookup(diskunit(bp.buf().dev()));

    let error = 'bad: {
        let Some(dv) = &dv else {
            break 'bad Errno::ENXIO;
        };
        let sc = cd_softc(dv);
        if sc.isset(CDF_DYING) {
            break 'bad Errno::ENXIO;
        }

        // SC_DEBUG(sc->sc_link, SDEV_DB2, ...): SCSIDEBUG is not configured.

        // If the device has been made invalid, error out; maybe the media changed, or no
        // media loaded.
        if !sc.link().flags_isset(SDEV_MEDIA_LOADED) {
            break 'bad Errno::EIO;
        }

        // Validate the request.
        if !bounds_check_with_label(bp.buf(), &sc.sc_dk.geom(diskpart(bp.buf().dev()))) {
            cd_biodone(bp);
            return;
        }

        // Place it in the queue of disk activities for this disk.
        bufq_queue(&sc.sc_bufq, bp);

        // Tell the device to get going on the transfer if it's not doing anything, otherwise
        // just wait for completion.
        let sc = cd_xsh(dv);
        scsi_xsh_add(project(sc.as_pin(), |s| &s.sc_xsh));
        return;
    };

    // bad:
    let b = bp.buf();
    b.set_error(Some(error));
    b.set(B_ERROR);
    b.set_resid(usize::try_from(b.bcount()).unwrap_or(0));
    // done:
    cd_biodone(bp);
}

/// `s = splbio(); biodone(bp); splx(s);`.
fn cd_biodone(bp: BufRef) {
    let s = splraise(IPL_BIO);
    biodone(bp);
    drop(s);
}

/// `cd_cmd_rw6`: READ (6) or WRITE (6) of `nsecs` sectors at `secno` into the transfer's
/// CDB, and its length.
pub fn cd_cmd_rw6(xs: &mut ScsiXfer, read: bool, secno: u64, nsecs: u32) {
    let cmd = xs.cmd_mut::<ScsiRw>();
    cmd.opcode = if read { READ_COMMAND } else { WRITE_COMMAND };
    _lto3b(secno as u32, &mut cmd.addr);
    cmd.length = (nsecs & 0xff) as u8;
    xs.cmdlen = size_of::<ScsiRw>();
}

/// `cd_cmd_rw10`: READ (10) or WRITE (10).
pub fn cd_cmd_rw10(xs: &mut ScsiXfer, read: bool, secno: u64, nsecs: u32) {
    let cmd = xs.cmd_mut::<ScsiRw10>();
    cmd.opcode = if read { READ_10 } else { WRITE_10 };
    _lto4b(secno as u32, &mut cmd.addr);
    _lto2b(nsecs, &mut cmd.length);
    xs.cmdlen = size_of::<ScsiRw10>();
}

/// `cd_cmd_rw12`: READ (12) or WRITE (12).
pub fn cd_cmd_rw12(xs: &mut ScsiXfer, read: bool, secno: u64, nsecs: u32) {
    let cmd = xs.cmd_mut::<ScsiRw12>();
    cmd.opcode = if read { READ_12 } else { WRITE_12 };
    _lto4b(secno as u32, &mut cmd.addr);
    _lto4b(nsecs, &mut cmd.length);
    xs.cmdlen = size_of::<ScsiRw12>();
}

/// `cdstart`: looks to see if there is a buf waiting for the device and that the device is
/// not already busy. If both are true, it dequeues the buf and creates a scsi command to
/// perform the transfer in the buf. The transfer request will call `scsi_done` on
/// completion, which will in turn call this routine again so that the next queued transfer
/// is performed. The bufs are queued by the strategy routine (`cdstrategy`).
///
/// This routine is also called after other non-queued requests have been made of the scsi
/// driver, to ensure that the queue continues to be drained. The handler's owner is the
/// softc; the transfer is the pool's, owned here until `scsi_xs_exec` moves it on.
pub fn cdstart(owner: AnyArc, mut xs: XsBox) {
    let Some(sc) = owner.downcast_arc::<CdSoftc>() else {
        kpanic(format_args!("cdstart: a handler that is not a cd's"));
    };
    let link = sc.link();

    // SC_DEBUG(link, SDEV_DB2, ("cdstart\n")).

    if sc.isset(CDF_DYING) {
        scsi_xs_put(xs);
        return;
    }

    if !link.flags_isset(SDEV_MEDIA_LOADED) {
        bufq_drain(&sc.sc_bufq);
        scsi_xs_put(xs);
        return;
    }

    let Some(bp) = bufq_dequeue(&sc.sc_bufq) else {
        scsi_xs_put(xs);
        return;
    };
    let b = bp.buf();
    let read = b.isset(B_READ);

    xs.flags |= if read { SCSI_DATA_IN } else { SCSI_DATA_OUT };
    xs.timeout = 30000;
    xs.datalen = usize::try_from(b.bcount()).unwrap_or(0);
    xs.data = XsData::Buf;
    xs.done = Done::Call(cd_buf_done);

    let g = sc.sc_dk.geom(diskpart(b.dev()));
    let secno = g.poffset + g.blktosec(b.blkno() as u64);
    let nsecs = xs.datalen.div_ceil(g.secsize.max(1) as usize) as u32;

    if !link.flags_isset(SDEV_ATAPI | SDEV_UMASS)
        && sid_ansii_rev(&link.inqdata()) < SCSI_REV_2
        && (secno & 0x1f_ffff) == secno
        && (nsecs & 0xff) == nsecs
    {
        cd_cmd_rw6(&mut xs, read, secno, nsecs);
    } else if (secno & 0xffff_ffff) == secno && (nsecs & 0xffff) == nsecs {
        cd_cmd_rw10(&mut xs, read, secno, nsecs);
    } else {
        cd_cmd_rw12(&mut xs, read, secno, nsecs);
    }

    xs.bp = Some(bp);
    xs.owner = Some(MArc::erase(sc.clone()));

    disk_busy(&sc.sc_dk);
    scsi_xs_exec(xs);

    // Move onto the next io.
    if bufq_peek(&sc.sc_bufq) {
        scsi_xsh_add(project(sc.as_pin(), |s| &s.sc_xsh));
    }
}

/// `cd_buf_done`: the completion of a `cdstart` transfer: retries it, or finishes its
/// buffer and gives the transfer back.
pub fn cd_buf_done(mut xs: XsBox) {
    let Some(owner) = xs.owner.take() else {
        kpanic(format_args!("cd_buf_done: a transfer without its softc"));
    };
    let Some(bp) = xs.bp.take() else {
        kpanic(format_args!("cd_buf_done: a transfer without its buf"));
    };

    // `None`: done; `Some(true)`: go to `retry`; `Some(false)`: the default case.
    let retry = match xs.error {
        XS_NOERROR => None,
        XS_SENSE | XS_SHORTSENSE => {
            // SC_DEBUG_SENSE(xs): SCSIDEBUG is not configured.
            match cd_interpret_sense(&mut xs) {
                Ok(()) => None,
                Err(error) => {
                    if error != Errno::ERESTART {
                        xs.retries = 0;
                    }
                    Some(true)
                }
            }
        }
        XS_BUSY => {
            if xs.retries != 0 && scsi_delay(&xs, 1) != Err(Errno::ERESTART) {
                xs.retries = 0;
            }
            Some(true)
        }
        XS_TIMEOUT => Some(true),
        _ => Some(false),
    };

    let b = bp.buf();
    match retry {
        None => {
            b.set_error(None);
            b.clr(B_ERROR);
            b.set_resid(xs.resid);
        }
        Some(retry) => {
            if retry {
                // retry:
                let retries = xs.retries;
                xs.retries -= 1;
                if retries != 0 {
                    xs.bp = Some(bp);
                    xs.owner = Some(owner);
                    scsi_xs_exec(xs);
                    return;
                }
            }
            // FALLTHROUGH, default:
            b.set_error(Some(Errno::EIO));
            b.set(B_ERROR);
            b.set_resid(usize::try_from(b.bcount()).unwrap_or(0));
        }
    }

    let Some(sc) = owner.downcast_ref::<CdSoftc>() else {
        kpanic(format_args!("cd_buf_done: a transfer that is not a cd's"));
    };
    disk_unbusy(
        &sc.sc_dk,
        b.bcount() - xs.resid as i64,
        b.blkno(),
        b.isset(B_READ),
    );

    cd_biodone(bp);
    scsi_xs_put(xs);
}

/// `cdminphys`: trims a transfer to what the device and its adapter can do.
///
/// The adapter's `dev_minphys` or, when it has none ([`ScsiAdapter::dev_minphys`] answers
/// `false`), `minphys`, as the C tests the pointer.
pub fn cdminphys(bp: &Buf) {
    let Some(dv) = cdlookup(diskunit(bp.dev())) else {
        return;
    };
    let sc = cd_softc(&dv);
    let link = sc.link();

    // If the device is ancient, we want to make sure that the transfer fits into a 6-byte
    // cdb.
    //
    // XXX Note that the SCSI-I spec says that 256-block transfers are allowed in a 6-byte
    // read/write, and are specified by setting the "length" to 0. However, we're
    // conservative here, allowing only 255-block transfers in case an ancient device gets
    // confused by length == 0. A length of 0 in a 10-byte read/write actually means 0
    // blocks.
    if !link.flags_isset(SDEV_ATAPI | SDEV_UMASS) && sid_ansii_rev(&link.inqdata()) < SCSI_REV_2 {
        let max = i64::from(sc.sc_dk.geom(0).secsize) * 0xff;
        if bp.bcount() > max {
            bp.set_bcount(max);
        }
    }

    adapter_minphys(bp, link);
}

/// The last step of [`cdminphys`]: the adapter's `dev_minphys`, or `minphys` when the
/// adapter has none.
fn adapter_minphys(bp: &Buf, link: &ScsiLink) {
    if !link.bus.adapter.dev_minphys(bp, link) {
        minphys(bp);
    }
}

/// `cdread`: the raw device's read, straight into the user thread `p`'s buffer (physio(9)).
pub fn cdread<G: ProcGlue>(
    dev: Dev,
    uio: &mut Uio<'_, G>,
    _ioflag: i32,
    p: &Thread<G>,
) -> Result<(), Errno> {
    physio(&mut cdstrategy, dev, B_READ, cdminphys, uio, p)
}

/// `cdwrite`: the raw device's write, straight from the user thread `p`'s buffer.
pub fn cdwrite<G: ProcGlue>(
    dev: Dev,
    uio: &mut Uio<'_, G>,
    _ioflag: i32,
    p: &Thread<G>,
) -> Result<(), Errno> {
    physio(&mut cdstrategy, dev, B_WRITE, cdminphys, uio, p)
}

/// `*(T *)addr`: an `ioctl` argument (the switch sized the buffer from the command).
fn ioctl_arg<T: AbiPod>(addr: &[u8]) -> Result<T, Errno> {
    pod::at(addr, 0).ok_or(Errno::EINVAL)
}

/// `*(T *)addr = v`: an `ioctl` result into its buffer.
fn ioctl_ret<T: AbiPod>(addr: &mut [u8], v: &T) -> Result<(), Errno> {
    if pod::put(addr, 0, v) {
        Ok(())
    } else {
        Err(Errno::EINVAL)
    }
}

/// `cdioctl`: performs special action on behalf of the user. Knows about the internals of
/// this device.
pub fn cdioctl<G: ProcGlue>(dev: Dev, cmd: u64, addr: &mut [u8], flag: i32) -> Result<(), Errno> {
    let part = diskpart(dev);

    let dv = cdlookup(diskunit(dev)).ok_or(Errno::ENXIO)?;
    let sc = cd_softc(&dv);
    if sc.isset(CDF_DYING) {
        return Err(Errno::ENXIO);
    }
    // exit: the reference `cdlookup` took goes with `dv`.
    cdioctl_sc::<G>(sc, dev, part, cmd, addr, flag)
}

/// `case CDIOCCLOSE:` (also `MTIOCTOP`'s `MTRETEN`, the C's `close_tray`).
fn cd_close_tray(link: &LinkRef) -> Result<(), Errno> {
    scsi_start(
        link,
        i32::from(SSS_START | SSS_LOEJ),
        SCSI_IGNORE_NOT_READY | SCSI_IGNORE_MEDIA_CHANGE,
    )
}

/// The commands a raw open may run without media (the C's first switch of `cdioctl`).
const fn cd_raw_ok(cmd: u64) -> bool {
    matches!(
        cmd,
        DIOCLOCK
            | DIOCEJECT
            | SCIOCIDENTIFY
            | SCIOCCOMMAND
            | SCIOCDEBUG
            | CDIOCLOADUNLOAD
            | SCIOCRESET
            | CDIOCGETVOL
            | CDIOCSETVOL
            | CDIOCSETMONO
            | CDIOCSETSTEREO
            | CDIOCSETMUTE
            | CDIOCSETLEFT
            | CDIOCSETRIGHT
            | CDIOCCLOSE
            | CDIOCEJECT
            | CDIOCALLOW
            | CDIOCPREVENT
            | CDIOCSETDEBUG
            | CDIOCCLRDEBUG
            | CDIOCRESET
            | DVD_AUTH
            | DVD_READ_STRUCT
            | MTIOCTOP
    )
}

/// `th->len = letoh16(th->len)` for `ADEV_LITTLETOC` drives, `betoh16(th->len)` for the
/// others: the length as the device wrote it, in the CPU's order.
fn toc_len(link: &ScsiLink, len: u16) -> u16 {
    if link.quirks() & ADEV_LITTLETOC != 0 {
        u16::from_le(len)
    } else {
        u16::from_be(len)
    }
}

/// `cte->addr.lba = betoh32(cte->addr.lba)` for the drives without `ADEV_LITTLETOC` (whose
/// little-endian address a little-endian CPU reads as it is).
fn toc_lba(link: &ScsiLink, cte: &mut CdTocEntry) {
    if link.quirks() & ADEV_LITTLETOC == 0 {
        let lba = cte.addr.lba();
        cte.addr.set_lba(u32::from_be(lba));
    }
}

/// `strncpy(dst, src, sizeof(dst))`: `src`, then NULs to the end of `dst`.
fn strncpy(dst: &mut [u8], src: &[u8]) {
    let n = src.len().min(dst.len());
    dst[..n].copy_from_slice(&src[..n]);
    dst[n..].fill(0);
}

/// The body of [`cdioctl`], the softc found and alive.
fn cdioctl_sc<G: ProcGlue>(
    sc: &CdSoftc,
    dev: Dev,
    part: u32,
    cmd: u64,
    addr: &mut [u8],
    flag: i32,
) -> Result<(), Errno> {
    let link = sc.link();

    // SC_DEBUG(sc->sc_link, SDEV_DB2, ("cdioctl 0x%lx\n", cmd)).

    // If the device is not valid.. abandon ship.
    if !(link.flags_isset(SDEV_MEDIA_LOADED) || (cd_raw_ok(cmd) && part == RAW_PART)) {
        return Err(if link.flags_isset(SDEV_OPEN) {
            Errno::EIO
        } else {
            Errno::ENODEV
        });
    }

    match cmd {
        DIOCRLDINFO => {
            let mut lp = Disklabel::zeroed();
            let _ = cdgetdisklabel::<G>(dev, sc, &mut lp, false);
            sc.sc_dk.label_store(&lp);
            Ok(())
        }

        DIOCGPDINFO => {
            let mut lp = Disklabel::zeroed();
            let _ = cdgetdisklabel::<G>(dev, sc, &mut lp, true);
            ioctl_ret(addr, &lp)
        }

        DIOCGDINFO => {
            let mut lp = Disklabel::zeroed();
            sc.sc_dk.label(&mut lp);
            ioctl_ret(addr, &lp)
        }

        DIOCGPART => {
            let pi = Partinfo {
                disklab: sc.sc_dk.label_ptr().addr(),
                part: sc.sc_dk.partition_ptr(part).addr(),
            };
            ioctl_ret(addr, &pi)
        }

        DIOCWDINFO | DIOCSDINFO => {
            if flag & FWRITE == 0 {
                return Err(Errno::EBADF);
            }

            let lock = sc.sc_dk.lock()?;

            let mut nlp: Disklabel = ioctl_arg(addr)?;
            let mut olp = Disklabel::zeroed();
            sc.sc_dk.label(&mut olp);
            let error = setdisklabel(&mut olp, &mut nlp, sc.sc_dk.openmask());
            if error.is_ok() {
                sc.sc_dk.label_store(&olp);
            }
            // The C's `if (error == 0) { }`: cd(4) never writes the label back.

            drop(lock);
            error
        }

        CDIOCPLAYTRACKS => {
            let args: IocPlayTrack = ioctl_arg(addr)?;

            cd_set_pa_immed(sc, 0)?;
            cd_play_tracks(
                sc,
                i32::from(args.start_track),
                i32::from(args.start_index),
                i32::from(args.end_track),
                i32::from(args.end_index),
            )
        }

        CDIOCPLAYMSF => {
            let args: IocPlayMsf = ioctl_arg(addr)?;

            cd_set_pa_immed(sc, 0)?;
            cd_play_msf(
                sc,
                args.start_m,
                args.start_s,
                args.start_f,
                args.end_m,
                args.end_s,
                args.end_f,
            )
        }

        CDIOCPLAYBLOCKS => {
            let args: IocPlayBlocks = ioctl_arg(addr)?;

            cd_set_pa_immed(sc, 0)?;
            cd_play(sc, args.blk, args.len)
        }

        CDIOCREADSUBCHANNEL => {
            let args: IocReadSubchannel = ioctl_arg(addr)?;
            let len = args.data_len;

            if len > size_of::<CdSubChannelInfo>() as i32
                || len < size_of::<CdSubChannelHeader>() as i32
            {
                return Err(Errno::EINVAL);
            }
            let mut data = [0u8; size_of::<CdSubChannelInfo>()];
            cd_read_subchannel(
                sc,
                args.address_format,
                args.data_format,
                args.track,
                &mut data[..len as usize],
            )?;
            let hdr: CdSubChannelHeader = pod::at(&data, 0).unwrap_or_default();
            let len = (len as u32)
                .min(_2btol(&hdr.data_len) + size_of::<CdSubChannelHeader>() as u32)
                as usize;
            UserPtr::<u8>::new(args.data).copyout_slice(&data[..len])
        }

        CDIOREADTOCHEADER => {
            let mut th = [0u8; size_of::<IocTocHeader>()];

            cd_read_toc(sc, 0, 0, &mut th, 0)?;
            let mut hdr: IocTocHeader = pod::at(&th, 0).unwrap_or_default();
            hdr.len = toc_len(link, hdr.len);
            if hdr.len > 0 {
                ioctl_ret(addr, &hdr)
            } else {
                Err(Errno::EIO)
            }
        }

        CDIOREADTOCENTRYS => {
            let te: IocReadTocEntry = ioctl_arg(addr)?;
            let len = usize::from(te.data_len);

            if len > CD_TOC_ENTRIES_SIZE || len < size_of::<CdTocEntry>() {
                return Err(Errno::EINVAL);
            }
            let mut toc = CdToc::new()?;
            cd_read_toc(
                sc,
                i32::from(te.address_format),
                i32::from(te.starting_track),
                &mut toc.bytes_mut()[..len + size_of::<IocTocHeader>()],
                0,
            )?;
            let mut th = toc.header();
            if te.address_format == CD_LBA_FORMAT {
                let ntracks = i32::from(th.ending_track) - i32::from(th.starting_track) + 1;
                // An index past the table is skipped (the C writes beyond it: the module's
                // deviations).
                for i in (0..=ntracks.max(-1)).rev() {
                    if let Some(mut cte) = toc.entry(i as usize) {
                        cte.set_addr_type(CD_LBA_FORMAT);
                        toc_lba(link, &mut cte);
                        toc.set_entry(i as usize, &cte);
                    }
                }
            }
            th.len = toc_len(link, th.len);
            // `min(len, th->len - 2)`: unsigned, as min(9).
            let len = (len as u32).min(i32::from(th.len).wrapping_sub(2) as u32) as usize;

            UserPtr::<u8>::new(te.data).copyout_slice(&toc.entries()[..len])
        }

        CDIOREADMSADDR => {
            let sessno: i32 = ioctl_arg(addr)?;

            if sessno != 0 {
                return Err(Errno::EINVAL);
            }

            let mut toc = [0u8; size_of::<IocTocHeader>() + size_of::<CdTocEntry>()];
            // 0x40: control word for "get MS info".
            cd_read_toc(sc, 0, 0, &mut toc, 0x40)?;

            let mut cte: CdTocEntry = pod::at(&toc, size_of::<IocTocHeader>()).unwrap_or_default();
            toc_lba(link, &mut cte);
            let th: IocTocHeader = pod::at(&toc, 0).unwrap_or_default();

            let msaddr = if toc_len(link, th.len) >= 10 && cte.track > 1 {
                cte.addr.lba() as i32
            } else {
                0
            };
            ioctl_ret(addr, &msaddr)
        }

        CDIOCSETPATCH => {
            let arg: IocPatch = ioctl_arg(addr)?;
            let [p0, p1, p2, p3] = arg.patch;
            cd_setchan(sc, p0, p1, p2, p3, 0)
        }

        CDIOCGETVOL => {
            let mut arg: IocVol = ioctl_arg(addr)?;
            let error = cd_getvol(sc, &mut arg, 0);
            ioctl_ret(addr, &arg)?;
            error
        }

        CDIOCSETVOL => {
            let arg: IocVol = ioctl_arg(addr)?;
            cd_setvol(sc, &arg, 0)
        }

        CDIOCSETMONO => cd_setchan(
            sc,
            BOTH_CHANNEL,
            BOTH_CHANNEL,
            MUTE_CHANNEL,
            MUTE_CHANNEL,
            0,
        ),

        CDIOCSETSTEREO => cd_setchan(
            sc,
            LEFT_CHANNEL,
            RIGHT_CHANNEL,
            MUTE_CHANNEL,
            MUTE_CHANNEL,
            0,
        ),

        CDIOCSETMUTE => cd_setchan(
            sc,
            MUTE_CHANNEL,
            MUTE_CHANNEL,
            MUTE_CHANNEL,
            MUTE_CHANNEL,
            0,
        ),

        CDIOCSETLEFT => cd_setchan(
            sc,
            LEFT_CHANNEL,
            LEFT_CHANNEL,
            MUTE_CHANNEL,
            MUTE_CHANNEL,
            0,
        ),

        CDIOCSETRIGHT => cd_setchan(
            sc,
            RIGHT_CHANNEL,
            RIGHT_CHANNEL,
            MUTE_CHANNEL,
            MUTE_CHANNEL,
            0,
        ),

        CDIOCRESUME => cd_pause(sc, 1),

        CDIOCPAUSE => cd_pause(sc, 0),

        CDIOCSTART => scsi_start(link, i32::from(SSS_START), 0),

        CDIOCSTOP => scsi_start(link, i32::from(SSS_STOP), 0),

        CDIOCCLOSE => cd_close_tray(link),

        MTIOCTOP | CDIOCEJECT | DIOCEJECT => {
            if cmd == MTIOCTOP {
                let op: Mtop = ioctl_arg(addr)?;
                if op.mt_op == MTRETEN {
                    return cd_close_tray(link);
                }
                if op.mt_op != MTOFFL {
                    return Err(Errno::EIO);
                }
                // FALLTHROUGH
            }
            // case CDIOCEJECT: FALLTHROUGH, case DIOCEJECT:
            link.flags_set(SDEV_EJECTING);
            Ok(())
        }

        CDIOCALLOW => scsi_prevent(link, i32::from(PR_ALLOW), 0),

        CDIOCPREVENT => scsi_prevent(link, i32::from(PR_PREVENT), 0),

        DIOCLOCK => {
            let lock: i32 = ioctl_arg(addr)?;
            let how = if lock != 0 { PR_PREVENT } else { PR_ALLOW };
            scsi_prevent(link, i32::from(how), 0)
        }

        CDIOCSETDEBUG => {
            link.flags_set(SDEV_DB1 | SDEV_DB2);
            Ok(())
        }

        CDIOCCLRDEBUG => {
            link.flags_clr(SDEV_DB1 | SDEV_DB2);
            Ok(())
        }

        CDIOCRESET | SCIOCRESET => cd_reset(sc),

        CDIOCLOADUNLOAD => {
            let args: IocLoadUnload = ioctl_arg(addr)?;
            cd_load_unload(sc, i32::from(args.options), i32::from(args.slot))
        }

        DVD_AUTH => {
            let mut a: DvdAuthinfo = ioctl_arg(addr)?;
            let error = dvd_auth(sc, &mut a);
            ioctl_ret(addr, &a)?;
            error
        }

        DVD_READ_STRUCT => dvd_read_struct(sc, addr),

        _ => {
            if part != RAW_PART {
                return Err(Errno::ENOTTY);
            }
            scsi_do_ioctl(link, cmd, addr, flag)
        }
    }
}

/// `cdgetdisklabel`: loads the label information on the named device. Actually fabricates a
/// disklabel.
///
/// EVENTUALLY take information about different data tracks from the TOC and put it in the
/// disklabel.
pub fn cdgetdisklabel<G: ProcGlue>(
    dev: Dev,
    sc: &CdSoftc,
    lp: &mut Disklabel,
    spoofonly: bool,
) -> Result<(), Errno> {
    let dp = sc.params();

    *lp = Disklabel::zeroed();

    lp.d_secsize = dp.secsize;
    lp.d_ntracks = 1;
    lp.d_nsectors = 100;
    lp.d_secpercyl = 100;
    lp.d_ncylinders = ((dp.disksize / 100) + 1) as u32;

    if sc.link().flags_isset(SDEV_ATAPI) {
        strncpy(&mut lp.d_typename, b"ATAPI CD-ROM");
        lp.d_type = DTYPE_ATAPI;
    } else {
        strncpy(&mut lp.d_typename, b"SCSI CD-ROM");
        lp.d_type = DTYPE_SCSI;
    }

    strncpy(&mut lp.d_packname, b"fictitious");
    dl_setdsize(lp, dp.disksize);
    lp.d_version = 1;

    lp.d_magic = DISKMAGIC;
    lp.d_magic2 = DISKMAGIC;
    lp.d_checksum = dkcksum(lp);

    let mut audioonly = true;
    match CdToc::new().and_then(|mut toc| cd_load_toc(sc, &mut toc, CD_LBA_FORMAT).map(|()| toc)) {
        // No valid TOC found == not an audio CD.
        Err(_) => audioonly = false,
        Ok(toc) => {
            let th = toc.header();
            let n = i32::from(th.ending_track) - i32::from(th.starting_track) + 1;
            // An index past the table reads as a data track's absence (the C reads beyond
            // it: the module's deviations).
            if (0..n.max(0) as usize).any(|i| toc.entry(i).is_some_and(|e| e.control() & 4 != 0)) {
                audioonly = false; // Found a non-audio track.
            }
        }
    }

    if audioonly {
        return Ok(());
    }

    // The label cdstrategy checks the reads below against (the module's deviations): the
    // C's `readdisklabel` initialises the in-core label itself, which it is filling.
    if sc.sc_dk.openmask() == 0 {
        let mut incore = *lp;
        if initdisklabel(&mut incore).is_ok() {
            sc.sc_dk.label_store(&incore);
        }
    }

    let mut io = |t: BufRef| {
        let Some(r) = t.counted() else {
            kpanic(format_args!(
                "cdgetdisklabel: a label buffer not of the cache"
            ));
        };
        cdstrategy(t);
        biowait(r)
    };
    readdisklabel::<G>(disklabeldev(dev), &mut io, lp, spoofonly)
}

/// Senses the audio mode page `pg_code` (`AUDIO_PAGE`, possibly with a page control): the
/// mode sense buffer, the page's offset in it and whether the reply is MODE SENSE (10)'s.
/// `EIO` when the device has no such page (the C's `error == 0 && audio == NULL`).
fn cd_sense_audio(
    sc: &CdSoftc,
    pg_code: u8,
    flags: i32,
) -> Result<(ScsiModeSenseBuf, usize, bool), Errno> {
    let mut data = ScsiModeSenseBuf::new();

    let (audio, big) = scsi_do_mode_sense(
        sc.link(),
        i32::from(pg_code),
        &mut data,
        size_of::<CdAudioPage>() as i32,
        flags,
    )?;
    let audio = audio.ok_or(Errno::EIO)?;
    Ok((data, audio, big))
}

/// The audio page at `off` of a mode sense reply.
fn audio_page(data: &mut ScsiModeSenseBuf, off: usize) -> Result<&mut CdAudioPage, Errno> {
    pod::view_mut::<CdAudioPage>(&mut data.buf, off).ok_or(Errno::EIO)
}

/// `scsi_mode_select(_big)(link, SMS_PF, &data->hdr(_big), flags, 20000)`.
fn cd_mode_select(
    sc: &CdSoftc,
    data: &mut ScsiModeSenseBuf,
    big: bool,
    flags: i32,
) -> Result<(), Errno> {
    if big {
        scsi_mode_select_big(sc.link(), i32::from(SMS_PF), &mut data.buf, flags, 20000)
    } else {
        scsi_mode_select(sc.link(), i32::from(SMS_PF), &mut data.buf, flags, 20000)
    }
}

/// `cd_setchan`: routes the audio channels of the four ports.
pub fn cd_setchan(sc: &CdSoftc, p0: u8, p1: u8, p2: u8, p3: u8, flags: i32) -> Result<(), Errno> {
    let (mut data, off, big) = cd_sense_audio(sc, AUDIO_PAGE, flags)?;

    let audio = audio_page(&mut data, off)?;
    audio.port[LEFT_PORT].channels = p0;
    audio.port[RIGHT_PORT].channels = p1;
    audio.port[2].channels = p2;
    audio.port[3].channels = p3;
    cd_mode_select(sc, &mut data, big, flags)
}

/// `cd_getvol`: the volume of the four ports. As the C, it answers success even when the
/// mode sense failed (and leaves `arg` alone).
pub fn cd_getvol(sc: &CdSoftc, arg: &mut IocVol, flags: i32) -> Result<(), Errno> {
    if let Ok((mut data, off, _big)) = cd_sense_audio(sc, AUDIO_PAGE, flags)
        && let Ok(audio) = audio_page(&mut data, off)
    {
        for (vol, port) in arg.vol.iter_mut().zip(audio.port.iter()) {
            *vol = port.volume;
        }
    }

    Ok(())
}

/// `cd_setvol`: sets the volume of the four ports, as far as the device lets each change.
pub fn cd_setvol(sc: &CdSoftc, arg: &IocVol, flags: i32) -> Result<(), Errno> {
    let (mut data, off, _big) = cd_sense_audio(sc, AUDIO_PAGE | SMS_PAGE_CTRL_CHANGEABLE, flags)?;
    let mut mask_volume = [0u8; 4];
    for (m, port) in mask_volume
        .iter_mut()
        .zip(audio_page(&mut data, off)?.port.iter())
    {
        *m = port.volume;
    }

    let (mut data, off, big) = cd_sense_audio(sc, AUDIO_PAGE, flags)?;

    let audio = audio_page(&mut data, off)?;
    for (i, port) in audio.port.iter_mut().enumerate() {
        port.volume = arg.vol[i] & mask_volume[i];
    }

    cd_mode_select(sc, &mut data, big, flags)
}

/// `cd_load_unload`: LOAD/UNLOAD MEDIUM.
pub fn cd_load_unload(sc: &CdSoftc, options: i32, slot: i32) -> Result<(), Errno> {
    let mut xs = scsi_xs_get(sc.link(), 0).ok_or(Errno::ENOMEM)?;
    xs.cmdlen = size_of::<ScsiLoadUnload>();
    xs.timeout = 200000;

    let cmd = xs.cmd_mut::<ScsiLoadUnload>();
    cmd.opcode = LOAD_UNLOAD;
    cmd.options = options as u8; // ioctl uses ATAPI values
    cmd.slot = slot as u8;

    let (xs, error) = scsi_xs_sync(xs);
    scsi_xs_put(xs);
    error
}

/// `cd_set_pa_immed`: makes the audio page's play commands return at once (`CD_PA_IMMED`,
/// not `CD_PA_SOTC`).
pub fn cd_set_pa_immed(sc: &CdSoftc, flags: i32) -> Result<(), Errno> {
    if sc.link().flags_isset(SDEV_ATAPI) {
        // XXX Noop?
        return Ok(());
    }

    let (mut data, off, big) = cd_sense_audio(sc, AUDIO_PAGE, flags)?;

    let audio = audio_page(&mut data, off)?;
    let oflags = audio.flags;
    audio.flags &= !CD_PA_SOTC;
    audio.flags |= CD_PA_IMMED;
    if audio.flags != oflags {
        return cd_mode_select(sc, &mut data, big, flags);
    }
    Ok(())
}

/// `cd_play`: gets the scsi driver to send a "start playing" command.
pub fn cd_play(sc: &CdSoftc, secno: i32, nsecs: i32) -> Result<(), Errno> {
    let mut xs = scsi_xs_get(sc.link(), 0).ok_or(Errno::ENOMEM)?;
    xs.cmdlen = size_of::<ScsiPlay>();
    xs.timeout = 200000;

    let cmd = xs.cmd_mut::<ScsiPlay>();
    cmd.opcode = PLAY;
    _lto4b(secno as u32, &mut cmd.blk_addr);
    _lto2b(nsecs as u32, &mut cmd.xfer_len);

    let (xs, error) = scsi_xs_sync(xs);
    scsi_xs_put(xs);
    error
}

/// `cd_msf_prev`: the MSF address one frame before `(m, s, f)`, where a track ends: one frame
/// before the next begins (`cd_play_tracks`' borrow); `EINVAL` before 00:00:00.
pub fn cd_msf_prev(m: u8, s: u8, f: u8) -> Result<(u8, u8, u8), Errno> {
    if f != 0 {
        return Ok((m, s, f - 1));
    }
    if s != 0 {
        return Ok((m, s - 1, CD_FRAMES - 1));
    }
    if m != 0 {
        return Ok((m - 1, CD_SECS - 1, CD_FRAMES - 1));
    }
    Err(Errno::EINVAL)
}

/// `cd_play_tracks`: gets the scsi driver to send a "start playing" command for tracks.
pub fn cd_play_tracks(
    sc: &CdSoftc,
    mut strack: i32,
    _sindex: i32,
    mut etrack: i32,
    _eindex: i32,
) -> Result<(), Errno> {
    if etrack == 0 {
        return Err(Errno::EIO);
    }
    if strack > etrack {
        return Err(Errno::EINVAL);
    }

    let mut toc = CdToc::new()?;
    cd_load_toc(sc, &mut toc, CD_MSF_FORMAT)?;
    let th = toc.header();

    etrack += 1;
    if etrack > i32::from(th.ending_track) + 1 {
        etrack = i32::from(th.ending_track) + 1;
    }

    strack -= i32::from(th.starting_track);
    etrack -= i32::from(th.starting_track);
    if strack < 0 {
        return Err(Errno::EINVAL);
    }

    // The track ends one frame before the next begins. The last track is taken care of by
    // the leadoff track. An index past the table is `EINVAL` (the C reads beyond it: the
    // module's deviations).
    let end = toc.entry(etrack as usize).ok_or(Errno::EINVAL)?;
    let start = toc.entry(strack as usize).ok_or(Errno::EINVAL)?;
    let (endm, ends, endf) = cd_msf_prev(end.addr.minute(), end.addr.second(), end.addr.frame())?;

    cd_play_msf(
        sc,
        start.addr.minute(),
        start.addr.second(),
        start.addr.frame(),
        endm,
        ends,
        endf,
    )
}

/// `cd_play_msf`: gets the scsi driver to send a "play msf" command.
pub fn cd_play_msf(
    sc: &CdSoftc,
    startm: u8,
    starts: u8,
    startf: u8,
    endm: u8,
    ends: u8,
    endf: u8,
) -> Result<(), Errno> {
    let mut xs = scsi_xs_get(sc.link(), 0).ok_or(Errno::ENOMEM)?;
    xs.cmdlen = size_of::<ScsiPlayMsf>();
    xs.timeout = 20000;

    let cmd = xs.cmd_mut::<ScsiPlayMsf>();
    cmd.opcode = PLAY_MSF;
    cmd.start_m = startm;
    cmd.start_s = starts;
    cmd.start_f = startf;
    cmd.end_m = endm;
    cmd.end_s = ends;
    cmd.end_f = endf;

    let (xs, error) = scsi_xs_sync(xs);
    scsi_xs_put(xs);
    error
}

/// `cd_pause`: gets the scsi driver to send a "start up" command.
pub fn cd_pause(sc: &CdSoftc, go: i32) -> Result<(), Errno> {
    let mut xs = scsi_xs_get(sc.link(), 0).ok_or(Errno::ENOMEM)?;
    xs.cmdlen = size_of::<ScsiPause>();
    xs.timeout = 2000;

    let cmd = xs.cmd_mut::<ScsiPause>();
    cmd.opcode = PAUSE;
    cmd.resume = go as u8;

    let (xs, error) = scsi_xs_sync(xs);
    scsi_xs_put(xs);
    error
}

/// `cd_reset`: gets the scsi driver to send a "RESET" command.
pub fn cd_reset(sc: &CdSoftc) -> Result<(), Errno> {
    let mut xs = scsi_xs_get(sc.link(), SCSI_RESET).ok_or(Errno::ENOMEM)?;
    xs.timeout = 2000;

    let (xs, error) = scsi_xs_sync(xs);
    scsi_xs_put(xs);
    error
}

/// `cd_read_subchannel`: reads the sub-channel into `data` (its length the command's).
pub fn cd_read_subchannel(
    sc: &CdSoftc,
    mode: u8,
    format: u8,
    track: u8,
    data: &mut [u8],
) -> Result<(), Errno> {
    let buf =
        scsi_data_buf(SCSI_DATA_IN | SCSI_SILENT, data.len(), |i| data[i]).ok_or(Errno::ENOMEM)?;
    let mut xs = scsi_xs_get(sc.link(), SCSI_DATA_IN | SCSI_SILENT).ok_or(Errno::ENOMEM)?;
    xs.cmdlen = size_of::<ScsiReadSubchannel>();
    xs.timeout = 5000;

    let cmd = xs.cmd_mut::<ScsiReadSubchannel>();
    cmd.opcode = READ_SUBCHANNEL;
    if mode == CD_MSF_FORMAT {
        cmd.byte2 |= CD_MSF;
    }
    cmd.byte3 = SRS_SUBQ;
    cmd.subchan_format = format;
    cmd.track = track;
    _lto2b(data.len() as u32, &mut cmd.data_len);

    scsi_xs_sync_data(xs, buf, data)
}

/// `cd_read_toc`: reads the table of contents into `data` (zeroed first; its length the
/// command's).
pub fn cd_read_toc(
    sc: &CdSoftc,
    mode: i32,
    start: i32,
    data: &mut [u8],
    control: u8,
) -> Result<(), Errno> {
    data.fill(0);
    let buf = scsi_data_buf(
        SCSI_DATA_IN | SCSI_IGNORE_ILLEGAL_REQUEST,
        data.len(),
        |_| 0,
    )
    .ok_or(Errno::ENOMEM)?;
    let mut xs =
        scsi_xs_get(sc.link(), SCSI_DATA_IN | SCSI_IGNORE_ILLEGAL_REQUEST).ok_or(Errno::ENOMEM)?;
    xs.cmdlen = size_of::<ScsiReadToc>();
    xs.timeout = 5000;

    let cmd = xs.cmd_mut::<ScsiReadToc>();
    cmd.opcode = READ_TOC;
    if mode == i32::from(CD_MSF_FORMAT) {
        cmd.byte2 |= CD_MSF;
    }
    cmd.from_track = start as u8;
    _lto2b(data.len() as u32, &mut cmd.data_len);
    cmd.control = control;

    scsi_xs_sync_data(xs, buf, data)
}

/// `cd_load_toc`: reads the header, then the whole table of contents in format `fmt`, at
/// most the table's size (the C's slip, the module's deviations).
pub fn cd_load_toc(sc: &CdSoftc, toc: &mut CdToc, fmt: u8) -> Result<(), Errno> {
    cd_read_toc(
        sc,
        0,
        0,
        &mut toc.bytes_mut()[..size_of::<IocTocHeader>()],
        0,
    )?;

    let th = toc.header();
    if th.ending_track < th.starting_track {
        return Err(Errno::EIO);
    }
    // +2 to account for leading out track.
    let n = usize::from(th.ending_track - th.starting_track) + 2;
    let len = (n * size_of::<CdTocEntry>() + size_of::<IocTocHeader>()).min(CD_TOC_SIZE);
    cd_read_toc(sc, i32::from(fmt), 0, &mut toc.bytes_mut()[..len], 0)
}

/// `cd_get_parms`: gets the scsi driver to send a full inquiry to the device and uses the
/// results to fill out the disk parameter structure.
pub fn cd_get_parms(sc: &CdSoftc, flags: i32) -> Result<(), Errno> {
    // Reasonable defaults for drives that don't support READ_CAPACITY.
    let mut dp = CdParms {
        secsize: 2048,
        disksize: 400000,
    };
    *sc.params.lock() = dp;

    if sc.link().quirks() & ADEV_NOCAPACITY != 0 {
        return Ok(());
    }

    let mut secsize = dp.secsize;
    dp.disksize = cd_size(sc.link(), flags, Some(&mut secsize));
    dp.secsize = secsize;

    if dp.secsize < 512 || (dp.secsize & 511) != 0 {
        dp.secsize = 2048; // some drives lie !
    }

    if dp.disksize < 100 {
        dp.disksize = 400000;
    }

    *sc.params.lock() = dp;
    Ok(())
}

/// `cdsize`: CD-ROMs are read-only, so there is no swap: -1.
pub fn cdsize(_dev: Dev) -> Daddr {
    -1
}

/// `cddump`: not implemented, as in the C.
pub fn cddump(_dev: Dev, _blkno: Daddr, _va: usize, _size: usize) -> Result<(), Errno> {
    Err(Errno::ENXIO)
}

/// `DVD_AUTH_BUFSIZE`.
pub const DVD_AUTH_BUFSIZE: usize = 20;

/// `cmd->bytes[8] = len; cmd->bytes[9] = format | (agid << 6)` of a REPORT KEY or SEND KEY
/// (`opcode`).
fn dvd_key_cmd(xs: &mut ScsiXfer, opcode: u8, len: u8, format: u8, agid: u8) {
    let cmd = xs.cmd_mut::<ScsiGeneric>();
    cmd.opcode = opcode;
    cmd.bytes[8] = len;
    cmd.bytes[9] = format | (agid << 6);
}

/// Runs the key transfer `xs` over `dma`, the buffer `dvd_auth` took before the transfer
/// (the C's `dma_alloc` of `DVD_AUTH_BUFSIZE`), moving its first `len` bytes in `dir`
/// (`SCSI_DATA_IN` or `SCSI_DATA_OUT`): out from `buf`, or in to `buf`.
fn dvd_key_run(
    mut xs: XsBox,
    dir: i32,
    mut dma: MArray<u8>,
    buf: &mut [u8],
    len: usize,
) -> Result<(), Errno> {
    xs.flags |= dir;
    if dir == SCSI_DATA_OUT {
        dma[..len].copy_from_slice(&buf[..len]);
    }
    xs.datalen = len;
    xs.data = XsData::Owned(dma);
    let (xs, error) = scsi_xs_sync(xs);
    if dir == SCSI_DATA_IN
        && let Some(d) = xs.data_bytes()
    {
        buf[..d.len()].copy_from_slice(d);
    }
    scsi_xs_put(xs);
    error
}

/// `dvd_auth`: a step of the DVD authentication (`DVD_AUTH`).
pub fn dvd_auth(sc: &CdSoftc, a: &mut DvdAuthinfo) -> Result<(), Errno> {
    let mut buf = [0u8; DVD_AUTH_BUFSIZE];

    let dma = scsi_data_buf(0, DVD_AUTH_BUFSIZE, |_| 0).ok_or(Errno::ENOMEM)?;
    let mut xs = scsi_xs_get(sc.link(), 0).ok_or(Errno::ENOMEM)?;
    xs.cmdlen = size_of::<ScsiGeneric>();
    xs.timeout = 30000;

    match a.r#type() {
        DVD_LU_SEND_AGID => {
            dvd_key_cmd(&mut xs, GPCMD_REPORT_KEY, 8, 0, 0);
            dvd_key_run(xs, SCSI_DATA_IN, dma, &mut buf, 8)?;
            let mut v = a.lsa();
            v.agid = buf[7] >> 6;
            a.set_lsa(&v);
            Ok(())
        }

        DVD_LU_SEND_CHALLENGE => {
            let mut v = a.lsc();
            dvd_key_cmd(&mut xs, GPCMD_REPORT_KEY, 16, 1, v.agid);
            dvd_key_run(xs, SCSI_DATA_IN, dma, &mut buf, 16)?;
            v.chal.copy_from_slice(&buf[4..4 + DVD_CHALLENGE_SIZE]);
            a.set_lsc(&v);
            Ok(())
        }

        DVD_LU_SEND_KEY1 => {
            let mut v = a.lsk();
            dvd_key_cmd(&mut xs, GPCMD_REPORT_KEY, 12, 2, v.agid);
            dvd_key_run(xs, SCSI_DATA_IN, dma, &mut buf, 12)?;
            v.key.copy_from_slice(&buf[4..4 + DVD_KEY_SIZE]);
            a.set_lsk(&v);
            Ok(())
        }

        DVD_LU_SEND_TITLE_KEY => {
            let mut v = a.lstk();
            dvd_key_cmd(&mut xs, GPCMD_REPORT_KEY, 12, 4, v.agid);
            _lto4b(v.lba as u32, &mut xs.cmd_mut::<ScsiGeneric>().bytes[1..5]);
            dvd_key_run(xs, SCSI_DATA_IN, dma, &mut buf, 12)?;
            v.cpm = (buf[4] >> 7) & 1;
            v.cp_sec = (buf[4] >> 6) & 1;
            v.cgms = (buf[4] >> 4) & 3;
            v.title_key.copy_from_slice(&buf[5..5 + DVD_KEY_SIZE]);
            a.set_lstk(&v);
            Ok(())
        }

        DVD_LU_SEND_ASF => {
            let mut v = a.lsasf();
            dvd_key_cmd(&mut xs, GPCMD_REPORT_KEY, 8, 5, v.agid);
            dvd_key_run(xs, SCSI_DATA_IN, dma, &mut buf, 8)?;
            v.asf = buf[7] & 1;
            a.set_lsasf(&v);
            Ok(())
        }

        DVD_HOST_SEND_CHALLENGE => {
            let v = a.hsc();
            dvd_key_cmd(&mut xs, GPCMD_SEND_KEY, 16, 1, v.agid);
            buf[1] = 14;
            buf[4..4 + DVD_CHALLENGE_SIZE].copy_from_slice(&v.chal);
            dvd_key_run(xs, SCSI_DATA_OUT, dma, &mut buf, 16)?;
            a.set_type(DVD_LU_SEND_KEY1);
            Ok(())
        }

        DVD_HOST_SEND_KEY2 => {
            let v = a.hsk();
            dvd_key_cmd(&mut xs, GPCMD_SEND_KEY, 12, 3, v.agid);
            buf[1] = 10;
            buf[4..4 + DVD_KEY_SIZE].copy_from_slice(&v.key);
            let error = dvd_key_run(xs, SCSI_DATA_OUT, dma, &mut buf, 12);
            a.set_type(if error.is_ok() {
                DVD_AUTH_ESTABLISHED
            } else {
                DVD_AUTH_FAILURE
            });
            error
        }

        DVD_INVALIDATE_AGID => {
            let agid = a.lsa().agid;
            dvd_key_cmd(&mut xs, GPCMD_REPORT_KEY, 0, 0x3f, agid);
            let (xs, error) = scsi_xs_sync(xs);
            scsi_xs_put(xs);
            error
        }

        DVD_LU_SEND_RPC_STATE => {
            dvd_key_cmd(&mut xs, GPCMD_REPORT_KEY, 8, 8, 0);
            dvd_key_run(xs, SCSI_DATA_IN, dma, &mut buf, 8)?;
            let mut v = a.lrpcs();
            v.r#type = (buf[4] >> 6) & 3;
            v.vra = (buf[4] >> 3) & 7;
            v.ucca = buf[4] & 7;
            v.region_mask = buf[5];
            v.rpc_scheme = buf[6];
            a.set_lrpcs(&v);
            Ok(())
        }

        DVD_HOST_SEND_RPC_STATE => {
            let pdrc = a.hrpcs().pdrc;
            dvd_key_cmd(&mut xs, GPCMD_SEND_KEY, 8, 6, 0);
            buf[1] = 6;
            buf[4] = pdrc;
            dvd_key_run(xs, SCSI_DATA_OUT, dma, &mut buf, 8)
        }

        _ => {
            scsi_xs_put(xs);
            Err(Errno::ENOTTY)
        }
    }
}

/// `DVD_READ_PHYSICAL_BUFSIZE`.
pub const DVD_READ_PHYSICAL_BUFSIZE: usize = 4 + 4 * 20;

/// `DVD_READ_COPYRIGHT_BUFSIZE`.
pub const DVD_READ_COPYRIGHT_BUFSIZE: usize = 8;

/// `DVD_READ_BCA_BUFLEN`.
pub const DVD_READ_BCA_BUFLEN: usize = 4 + 188;

/// `sizeof(struct scsi_read_dvd_structure_data)`.
const DVD_STRUCTURE_DATA_SIZE: usize = size_of::<ScsiReadDvdStructureData>();

/// READ DVD STRUCTURE through a generic CDB (`cmd->bytes[6]` the structure type, `[7..9]`
/// the length, `[5]` the layer) into `buf`.
fn dvd_read_generic(
    sc: &CdSoftc,
    buf: &mut [u8],
    r#type: u8,
    layer: Option<u8>,
) -> Result<(), Errno> {
    let own = scsi_data_buf(SCSI_DATA_IN, buf.len(), |i| buf[i]).ok_or(Errno::ENOMEM)?;
    let mut xs = scsi_xs_get(sc.link(), SCSI_DATA_IN).ok_or(Errno::ENOMEM)?;
    xs.cmdlen = size_of::<ScsiGeneric>();
    xs.timeout = 30000;

    let cmd = xs.cmd_mut::<ScsiGeneric>();
    cmd.opcode = GPCMD_READ_DVD_STRUCTURE;
    cmd.bytes[6] = r#type;
    _lto2b(buf.len() as u32, &mut cmd.bytes[7..9]);
    if let Some(layer) = layer {
        cmd.bytes[5] = layer;
    }

    scsi_xs_sync_data(xs, own, buf)
}

/// READ DVD STRUCTURE through its own 12-byte CDB (`struct scsi_read_dvd_structure`) into
/// `buf`, a `struct scsi_read_dvd_structure_data`.
fn dvd_read_structure_cmd(
    sc: &CdSoftc,
    buf: &mut [u8],
    format: u8,
    agid: Option<u8>,
) -> Result<(), Errno> {
    let own = scsi_data_buf(SCSI_DATA_IN, buf.len(), |i| buf[i]).ok_or(Errno::ENOMEM)?;
    let mut xs = scsi_xs_get(sc.link(), SCSI_DATA_IN).ok_or(Errno::ENOMEM)?;
    xs.cmdlen = size_of::<ScsiReadDvdStructure>();
    xs.timeout = 30000;

    let cmd = xs.cmd_mut::<ScsiReadDvdStructure>();
    cmd.opcode = GPCMD_READ_DVD_STRUCTURE;
    cmd.format = format;
    if let Some(agid) = agid {
        cmd.agid = agid << 6;
    }
    _lto2b(buf.len() as u32, &mut cmd.length);

    scsi_xs_sync_data(xs, own, buf)
}

/// `sizeof(s->disckey.value)`.
const DVD_DISCKEY_VALUE_SIZE: usize = 2048;

/// A reply buffer of `len` zeroed bytes in a block of its own (the C's `dma_alloc`).
fn dvd_buf(len: usize) -> Result<MArray<u8>, Errno> {
    MArray::new(M_DEVBUF, M_WAITOK, len, |_| 0).ok_or(Errno::ENOMEM)
}

/// `dvd_read_physical`: the physical format information of the four layers, into the
/// `union dvd_struct` `s`.
pub fn dvd_read_physical(sc: &CdSoftc, s: &mut [u8]) -> Result<(), Errno> {
    let mut physical: DvdPhysical = ioctl_arg(s)?;
    let mut buf = [0u8; DVD_READ_PHYSICAL_BUFSIZE];

    dvd_read_generic(sc, &mut buf, physical.r#type, Some(physical.layer_num))?;

    let (records, _) = buf[4..].as_chunks::<20>();
    for (layer, bufp) in physical.layer.iter_mut().zip(records) {
        *layer = DvdLayer::default();
        layer.book_version = bufp[0] & 0xf;
        layer.book_type = bufp[0] >> 4;
        layer.min_rate = bufp[1] & 0xf;
        layer.disc_size = bufp[1] >> 4;
        layer.layer_type = bufp[2] & 0xf;
        layer.track_path = (bufp[2] >> 4) & 1;
        layer.nlayers = (bufp[2] >> 5) & 3;
        layer.track_density = bufp[3] & 0xf;
        layer.linear_density = bufp[3] >> 4;
        layer.start_sector = _4btol(&bufp[4..8]);
        layer.end_sector = _4btol(&bufp[8..12]);
        layer.end_sector_l0 = _4btol(&bufp[12..16]);
        layer.bca = bufp[16] >> 7;
    }
    ioctl_ret(s, &physical)
}

/// `dvd_read_copyright`: the copyright information.
pub fn dvd_read_copyright(sc: &CdSoftc, s: &mut [u8]) -> Result<(), Errno> {
    let mut copyright: DvdCopyright = ioctl_arg(s)?;
    let mut buf = [0u8; DVD_READ_COPYRIGHT_BUFSIZE];

    dvd_read_generic(sc, &mut buf, copyright.r#type, Some(copyright.layer_num))?;

    copyright.cpst = buf[4];
    copyright.rmi = buf[5];
    ioctl_ret(s, &copyright)
}

/// `dvd_read_disckey`: the disc key, 2048 bytes copied in place into `s`'s `disckey.value`.
pub fn dvd_read_disckey(sc: &CdSoftc, s: &mut [u8]) -> Result<(), Errno> {
    let agid = s.get(offset_of!(DvdDisckey, agid)).copied().unwrap_or(0);
    let r#type = s.first().copied().unwrap_or(0);
    let mut buf = dvd_buf(DVD_STRUCTURE_DATA_SIZE)?;

    dvd_read_structure_cmd(sc, &mut buf, r#type, Some(agid))?;

    let off = offset_of!(DvdDisckey, value);
    let n = DVD_DISCKEY_VALUE_SIZE;
    let data = offset_of!(ScsiReadDvdStructureData, data);
    s.get_mut(off..off + n)
        .ok_or(Errno::EINVAL)?
        .copy_from_slice(&buf[data..data + n]);
    Ok(())
}

/// `dvd_read_bca`: the burst cutting area. A length out of 12..=188 is `EIO` after `bca.len`
/// was set, as the C; its buffer is freed on that path too (the C's leak, the module's
/// deviations).
pub fn dvd_read_bca(sc: &CdSoftc, s: &mut [u8]) -> Result<(), Errno> {
    let r#type = s.first().copied().unwrap_or(0);
    let mut buf = [0u8; DVD_READ_BCA_BUFLEN];

    dvd_read_generic(sc, &mut buf, r#type, None)?;

    let len = _2btol(&buf[0..2]);
    let lenoff = offset_of!(DvdBca, len);
    s.get_mut(lenoff..lenoff + 4)
        .ok_or(Errno::EINVAL)?
        .copy_from_slice(&(len as i32).to_ne_bytes());
    if !(12..=188).contains(&len) {
        return Err(Errno::EIO);
    }
    let len = len as usize;
    let off = offset_of!(DvdBca, value);
    s.get_mut(off..off + len)
        .ok_or(Errno::EINVAL)?
        .copy_from_slice(&buf[4..4 + len]);
    Ok(())
}

/// `dvd_read_manufact`: the manufacturing information, copied in place into `s`'s
/// `manufact.value`.
pub fn dvd_read_manufact(sc: &CdSoftc, s: &mut [u8]) -> Result<(), Errno> {
    let r#type = s.first().copied().unwrap_or(0);
    let mut buf = dvd_buf(DVD_STRUCTURE_DATA_SIZE)?;

    dvd_read_structure_cmd(sc, &mut buf, r#type, None)?;

    let len = _2btol(&buf[0..2]) as i32;
    let lenoff = offset_of!(DvdManufact, len);
    s.get_mut(lenoff..lenoff + 4)
        .ok_or(Errno::EINVAL)?
        .copy_from_slice(&len.to_ne_bytes());
    if !(0..=2048).contains(&len) {
        return Err(Errno::EIO);
    }
    let len = len as usize;
    let off = offset_of!(DvdManufact, value);
    let data = offset_of!(ScsiReadDvdStructureData, data);
    s.get_mut(off..off + len)
        .ok_or(Errno::EINVAL)?
        .copy_from_slice(&buf[data..data + len]);
    Ok(())
}

/// `dvd_read_struct`: `DVD_READ_STRUCT`, by the structure's type, in place in the `union
/// dvd_struct` `s` (the ioctl's buffer).
pub fn dvd_read_struct(sc: &CdSoftc, s: &mut [u8]) -> Result<(), Errno> {
    match s.first().copied() {
        Some(DVD_STRUCT_PHYSICAL) => dvd_read_physical(sc, s),
        Some(DVD_STRUCT_COPYRIGHT) => dvd_read_copyright(sc, s),
        Some(DVD_STRUCT_DISCKEY) => dvd_read_disckey(sc, s),
        Some(DVD_STRUCT_BCA) => dvd_read_bca(sc, s),
        Some(DVD_STRUCT_MANUFACT) => dvd_read_manufact(sc, s),
        _ => Err(Errno::EINVAL),
    }
}

/// `cd_interpret_sense`: checks errors. Lets the generic code handle everything except the
/// unit becoming ready on open devices.
pub fn cd_interpret_sense(xs: &mut ScsiXfer) -> Result<(), Errno> {
    let sense = xs.sense;
    let skey = sense.flags & SSD_KEY;
    let serr = sense.error_code & SSD_ERRCODE;

    if !xs.link().flags_isset(SDEV_OPEN)
        || (serr != SSD_ERRCODE_CURRENT && serr != SSD_ERRCODE_DEFERRED)
    {
        return scsi_interpret_sense(xs);
    }

    // We do custom processing in cd for the unit becoming ready case. We do not allow
    // xs->retries to be decremented on the "Unit Becoming Ready" case. This is because CD
    // drives report "Unit Becoming Ready" when loading media and can take a long time.
    // Rather than having a massive timeout for all operations (which would cause other
    // problems), we allow operations to wait (but be interruptible with Ctrl-C) forever as
    // long as the drive is reporting that it is becoming ready. All other cases of not
    // being ready are handled by the default handler.
    if skey == SKEY_NOT_READY {
        if xs.flags & SCSI_IGNORE_NOT_READY != 0 {
            return Ok(());
        }
        if asc_ascq(&sense) == SENSE_NOT_READY_BECOMING_READY {
            // SC_DEBUG(link, SDEV_DB1, ("not ready: busy (%#x)\n", ...)).
            // don't count this as a retry
            xs.retries += 1;
            return scsi_delay(xs, 1);
        }
        // XXX more to come here for a few other cases
    }
    scsi_interpret_sense(xs)
}

/// `cd_size`: finds out from the device what its capacity is: the number of sectors (0 when
/// it cannot tell), and the sector size in `blksize`.
pub fn cd_size(link: &LinkRef, flags: i32, mut blksize: Option<&mut u32>) -> u64 {
    if let Some(b) = blksize.as_deref_mut() {
        *b = 0;
    }

    let flags = flags & !SCSI_IGNORE_ILLEGAL_REQUEST;

    // Start with a READ CAPACITY(10).
    let mut rdcap = ScsiReadCapData::default();
    if scsi_read_cap_10(link, &mut rdcap, flags).is_err() {
        return 0;
    }

    let max_addr = u64::from(_4btol(&rdcap.addr));
    if let Some(b) = blksize.as_deref_mut() {
        *b = _4btol(&rdcap.length);
    }

    // pre-SPC (i.e. pre-SCSI-3) devices reporting less than 2^32-1 sectors can stop here.
    let stop = sid_ansii_rev(&link.inqdata()) < SCSI_REV_SPC && max_addr != 0xffff_ffff;

    if !stop {
        let mut rdcap16 = ScsiReadCapData16::default();
        if scsi_read_cap_16(link, &mut rdcap16, flags).is_ok() {
            if let Some(b) = blksize.as_deref_mut() {
                *b = _4btol(&rdcap16.length);
            }
            // XXX The other READ CAPACITY(16) info could be stored away.
            return _8btol(&rdcap16.addr) + 1;
        }
    }

    // exit: return READ CAPACITY 10 values.
    if max_addr != 0xffff_ffff {
        return max_addr + 1;
    } else if let Some(b) = blksize {
        *b = 0;
    }
    0
}

/// `cd_eject` (`__macppc__` only in the C: the power button's eject of `cd0`, which no
/// arm64 code calls): stops and ejects the first unit when nothing has it open.
pub fn cd_eject() -> Result<(), Errno> {
    let dv = device_lookup(&CD_UNITS, 0).ok_or(Errno::ENXIO)?;
    let sc = cd_softc(&dv);

    let lock = sc.sc_dk.lock()?;

    if sc.sc_dk.openmask() == 0 {
        let link = sc.link();
        link.flags_set(SDEV_EJECTING);

        let _ = scsi_prevent(
            link,
            i32::from(PR_ALLOW),
            SCSI_IGNORE_ILLEGAL_REQUEST
                | SCSI_IGNORE_NOT_READY
                | SCSI_SILENT
                | SCSI_IGNORE_MEDIA_CHANGE,
        );
        link.flags_clr(SDEV_MEDIA_LOADED);

        let _ = scsi_start(link, i32::from(SSS_STOP | SSS_LOEJ), 0);

        link.flags_clr(SDEV_EJECTING);
    }
    drop(lock);

    Ok(())
}

/// `f` of the current thread, the C's `curproc` of `physio`.
fn cd_curproc<G: ProcGlue, R>(f: impl FnOnce(&Thread<G>) -> R) -> R {
    G::with_curproc(|p| match p {
        Some(p) => f(p),
        None => kpanic(format_args!("physio: no curproc")),
    })
}

impl<G: ProcGlue> CharDevice<G> for CdDev<G> {
    fn open(&self, dev: Dev, oflags: i32, devtype: i32, _p: &Thread<G>) -> Result<(), Errno> {
        cdopen::<G>(dev, oflags, devtype)
    }

    fn close(
        &self,
        dev: Dev,
        fflag: i32,
        devtype: i32,
        _p: Option<&Thread<G>>,
    ) -> Result<(), Errno> {
        cdclose(dev, fflag, devtype)
    }

    fn read(&self, dev: Dev, uio: &mut Uio<'_, G>, ioflag: i32) -> Result<(), Errno> {
        cd_curproc::<G, _>(|p| cdread(dev, uio, ioflag, p))
    }

    fn write(&self, dev: Dev, uio: &mut Uio<'_, G>, ioflag: i32) -> Result<(), Errno> {
        cd_curproc::<G, _>(|p| cdwrite(dev, uio, ioflag, p))
    }

    fn ioctl(
        &self,
        dev: Dev,
        cmd: u64,
        data: &mut [u8],
        fflag: i32,
        _p: &Thread<G>,
    ) -> Result<(), Errno> {
        cdioctl::<G>(dev, cmd, data, fflag)
    }

    fn kind(&self) -> DevKind {
        DevKind::Disk
    }
}

impl<G: ProcGlue> BlockDevice<G> for CdDev<G> {
    fn open(&self, dev: Dev, oflags: i32, devtype: i32, _p: &Thread<G>) -> Result<(), Errno> {
        cdopen::<G>(dev, oflags, devtype)
    }

    fn close(
        &self,
        dev: Dev,
        fflag: i32,
        devtype: i32,
        _p: Option<&Thread<G>>,
    ) -> Result<(), Errno> {
        cdclose(dev, fflag, devtype)
    }

    fn strategy(&self, bp: IoBuf) {
        cdstrategy(bp.into_owned());
    }

    fn ioctl(
        &self,
        dev: Dev,
        cmd: u64,
        data: &mut [u8],
        fflag: i32,
        _p: &Thread<G>,
    ) -> Result<(), Errno> {
        cdioctl::<G>(dev, cmd, data, fflag)
    }

    fn dump(&self, dev: Dev, blkno: Daddr, data: &[u8]) -> Result<(), Errno> {
        cddump(dev, blkno, data.as_ptr().expose_provenance(), data.len())
    }

    fn psize(&self, dev: Dev) -> Daddr {
        cdsize(dev)
    }

    fn kind(&self) -> DevKind {
        DevKind::Disk
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // Host tests for `<scsi/cd.h>`: the layouts against the C, the defines and the audio
    // page's ports. For `cd.c`: the CDBs, the TOC and its accessors, the capacity and the
    // parameters, the audio and DVD commands and the sense hook over N7.4a1's fake adapter,
    // and the strategy protocol (a queued buffer, `cdstart`, the adapter, `cd_buf_done`,
    // `biodone`).

    use core::mem::{align_of, offset_of, size_of};
    use std::sync::MutexGuard;
    use std::{assert_eq, boxed::Box, vec, vec::Vec};

    use super::*;
    use crate::dev::scsi::scsi_all::{MODE_SELECT, MODE_SENSE, SKEY_UNIT_ATTENTION};
    use crate::dev::scsi::scsi_base::scsi_done;
    use crate::dev::scsi::scsi_base::tests::{FakeState, Reply, fake_link, link_with, sense};
    use crate::dev::scsi::scsi_disk::{READ_CAPACITY, READ_CAPACITY_16};
    use crate::dev::scsi::scsiconf::{SCSI_NOSLEEP, ScsiAdapter, XS_DRIVER_STUFFUP};
    use crate::fs::bio::{brelse, geteblk};
    use crate::fs::buf::MAXPHYS;
    use sysdefs::base::types::makedev;
    use sysdefs::dev::cdio::CD_LU_LOAD;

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

    /// The kernel memory, the kernel lock and an empty buffer cache, one test at a time
    /// (`bufq_init` and the strategy test use the cache's queues).
    fn setup() -> MutexGuard<'static, ()> {
        crate::testutil::bufcache_install(4 << 20, 256)
    }

    /// A fake link named `xname` whose INQUIRY says `version`.
    fn link(xname: &[u8], version: u8) -> (MArc<FakeState>, LinkRef) {
        let (st, link) = fake_link(xname, 0);
        link.inqdata.lock().version = version;
        (st, link)
    }

    /// A cd softc on `link`, as `cdattach` leaves it (no node, no disk attached).
    fn test_cd(link: &LinkRef) -> MArc<CdSoftc> {
        let sc = MArc::new(M_DEVBUF, M_WAITOK, CdSoftc::new(b"cd0")).expect("softc");
        assert!(sc.sc_link.set(link.clone()).is_ok());
        sc
    }

    fn data(d: Vec<u8>) -> Reply {
        Reply {
            data: d,
            ..Reply::default()
        }
    }

    fn fails() -> Reply {
        Reply {
            error: XS_DRIVER_STUFFUP,
            ..Reply::default()
        }
    }

    /// The opcodes the adapter was given, which it then forgets.
    fn opcodes(st: &FakeState) -> Vec<u8> {
        let v = st.cmds().iter().map(|c| c.cdb[0]).collect();
        st.cmds.lock().expect("cmds").clear();
        v
    }

    /// READ CAPACITY (10) data: last block `last`, `secsize` bytes per block.
    fn cap10(last: u32, secsize: u32) -> Reply {
        let mut d = vec![0u8; 8];
        _lto4b(last, &mut d[0..4]);
        _lto4b(secsize, &mut d[4..8]);
        data(d)
    }

    /// READ CAPACITY (16) data.
    fn cap16(last: u64, secsize: u32) -> Reply {
        let mut d = vec![0u8; 32];
        d[0..8].copy_from_slice(&last.to_be_bytes());
        _lto4b(secsize, &mut d[8..12]);
        data(d)
    }

    /// The bytes of a table of contents with tracks `first..=last` plus the lead-out, each
    /// entry's address the `(m, s, f)` of `msf[i]`, as the device writes it (the header's
    /// length big-endian).
    fn toc_bytes(first: u8, last: u8, msf: &[(u8, u8, u8)]) -> Vec<u8> {
        let n = usize::from(last - first) + 2;
        let mut d = vec![0u8; size_of::<IocTocHeader>() + n * size_of::<CdTocEntry>()];
        let len = (d.len() - 2) as u16;
        d[0..2].copy_from_slice(&len.to_be_bytes());
        d[2] = first;
        d[3] = last;
        for (i, &(m, s, f)) in msf.iter().enumerate().take(n) {
            let off = size_of::<IocTocHeader>() + i * size_of::<CdTocEntry>();
            d[off + 2] = first + i as u8;
            d[off + 4..off + 8].copy_from_slice(&[0, m, s, f]);
        }
        d
    }

    /// The CDB the transfer holds.
    fn cdb(xs: &ScsiXfer) -> Vec<u8> {
        hal::user::bytes_of(core::slice::from_ref(&xs.cmd))[..xs.cmdlen].to_vec()
    }

    #[test]
    fn rw_cdbs() {
        let _g = setup();
        let (_st, link) = link(b"cdrw0", SCSI_REV_2);
        let mut xs = scsi_xs_get(&link, 0).expect("xs");

        cd_cmd_rw6(&mut xs, true, 0x12_3456, 0x80);
        assert_eq!(cdb(&xs), [READ_COMMAND, 0x12, 0x34, 0x56, 0x80, 0]);

        xs.cmd = ScsiGeneric::default();
        cd_cmd_rw10(&mut xs, false, 0x0102_0304, 0x0506);
        assert_eq!(cdb(&xs), [WRITE_10, 0, 1, 2, 3, 4, 0, 5, 6, 0]);

        xs.cmd = ScsiGeneric::default();
        cd_cmd_rw12(&mut xs, true, 7, 0x0001_0000);
        assert_eq!(cdb(&xs), [READ_12, 0, 0, 0, 0, 7, 0, 1, 0, 0, 0, 0]);
        scsi_xs_put(xs);
    }

    #[test]
    fn msf_prev_borrows_across_frames_seconds_and_minutes() {
        assert_eq!(cd_msf_prev(1, 2, 3), Ok((1, 2, 2)));
        assert_eq!(cd_msf_prev(1, 2, 0), Ok((1, 1, 74)));
        assert_eq!(cd_msf_prev(1, 0, 0), Ok((0, 59, 74)));
        assert_eq!(cd_msf_prev(0, 0, 0), Err(Errno::EINVAL));
    }

    #[test]
    fn toc_accessors_decode_the_device_layout() {
        let _g = setup();
        let mut toc = CdToc::new().expect("toc");
        assert_eq!(toc.bytes_mut().len(), CD_TOC_SIZE);
        toc.bytes_mut()[..12].copy_from_slice(&toc_bytes(1, 1, &[(0, 2, 0), (3, 4, 5)])[..12]);
        let th = toc.header();
        assert_eq!((th.starting_track, th.ending_track), (1, 1));
        assert_eq!(u16::from_be(th.len), 18);
        let e = toc.entry(0).expect("entry 0");
        assert_eq!((e.track, e.addr.minute(), e.addr.second()), (1, 0, 2));
        assert!(toc.entry(MAXTRACK).is_some() && toc.entry(MAXTRACK + 1).is_none());

        let mut e = CdTocEntry::default();
        e.set_addr_type(CD_LBA_FORMAT);
        e.addr.set_lba(0x1234);
        toc.set_entry(3, &e);
        assert_eq!(toc.entry(3), Some(e));
        // Past the table: nothing written, nothing read.
        toc.set_entry(MAXTRACK + 1, &e);
        assert_eq!(
            toc.entries().len(),
            (MAXTRACK + 1) * size_of::<CdTocEntry>()
        );
    }

    #[test]
    fn cd_size_reads_capacity_10_then_16_for_spc_devices() {
        let _g = setup();

        // SCSI-2 device: READ CAPACITY (10) and done.
        let (st, l) = link(b"cdsz0", SCSI_REV_2);
        st.reply(cap10(0x0002_bf1f, 2048));
        let mut secsize = 0;
        assert_eq!(cd_size(&l, 0, Some(&mut secsize)), 0x2_bf20);
        assert_eq!(secsize, 2048);
        assert_eq!(opcodes(&st), [READ_CAPACITY]);

        // SPC device: then READ CAPACITY (16), whose values win.
        let (st, l) = link(b"cdsz1", SCSI_REV_SPC);
        st.reply(cap10(0x0002_bf1f, 2048));
        st.reply(cap16(0x0002_bf1f, 2048));
        assert_eq!(cd_size(&l, 0, Some(&mut secsize)), 0x2_bf20);
        assert_eq!(opcodes(&st), [READ_CAPACITY, READ_CAPACITY_16]);

        // SPC device whose READ CAPACITY (16) fails: the (10) values stand.
        st.reply(cap10(99, 512));
        st.reply(fails());
        assert_eq!(cd_size(&l, 0, Some(&mut secsize)), 100);
        assert_eq!(secsize, 512);
        opcodes(&st);

        // A device that cannot say: 0.
        st.reply(fails());
        assert_eq!(cd_size(&l, 0, None), 0);
        opcodes(&st);

        // More than 2^32 - 1 sectors and no (16): nothing.
        st.reply(cap10(0xffff_ffff, 2048));
        st.reply(fails());
        assert_eq!(cd_size(&l, 0, Some(&mut secsize)), 0);
        assert_eq!(secsize, 0);
    }

    #[test]
    fn get_parms_has_defaults_for_lying_drives() {
        let _g = setup();
        let (st, l) = link(b"cdgp0", SCSI_REV_2);
        let sc = test_cd(&l);
        let parms = |secsize, disksize| CdParms { secsize, disksize };

        st.reply(cap10(0x0002_bf1f, 2048));
        assert_eq!(cd_get_parms(&sc, 0), Ok(()));
        assert_eq!(sc.params(), parms(2048, 0x2_bf20));

        // A sector size that is not a multiple of 512 is a lie; so is a tiny disc.
        st.reply(cap10(5, 300));
        assert_eq!(cd_get_parms(&sc, 0), Ok(()));
        assert_eq!(sc.params(), parms(2048, 400000));

        // A failed READ CAPACITY leaves the defaults.
        st.reply(fails());
        assert_eq!(cd_get_parms(&sc, 0), Ok(()));
        assert_eq!(sc.params(), parms(2048, 400000));

        // ADEV_NOCAPACITY: no command at all.
        opcodes(&st);
        l.quirks.store(ADEV_NOCAPACITY, Ordering::Relaxed);
        assert_eq!(cd_get_parms(&sc, 0), Ok(()));
        assert!(st.cmds().is_empty());
    }

    #[test]
    fn load_toc_asks_for_the_header_then_every_entry() {
        let _g = setup();
        let (st, l) = link(b"cdlt0", SCSI_REV_2);
        let sc = test_cd(&l);
        let full = toc_bytes(1, 2, &[(0, 2, 0), (3, 0, 0), (7, 30, 10)]);

        st.reply(data(full[..4].to_vec()));
        st.reply(data(full.clone()));
        let mut toc = CdToc::new().expect("toc");
        assert_eq!(cd_load_toc(&sc, &mut toc, CD_MSF_FORMAT), Ok(()));
        let cmds = st.cmds();
        assert_eq!(cmds.len(), 2);
        // READ TOC: opcode, MSF bit (second command only), data_len.
        assert_eq!(
            (cmds[0].cdb[0], cmds[0].cdb[1], cmds[0].datalen),
            (READ_TOC, 0, 4)
        );
        assert_eq!((cmds[1].cdb[1], cmds[1].datalen), (CD_MSF, 4 + 3 * 8));
        assert_eq!(&cmds[1].cdb[7..9], &[0, 28]);
        assert_eq!(toc.entry(2).expect("lead-out").addr.minute(), 7);

        // An ending track before the starting one: EIO after the first command.
        opcodes(&st);
        st.reply(data(vec![0, 2, 5, 4]));
        assert_eq!(cd_load_toc(&sc, &mut toc, CD_LBA_FORMAT), Err(Errno::EIO));
        assert_eq!(st.cmds().len(), 1);

        // A header spanning more tracks than the table: the second command asks for the
        // table's size, not past it (the C's slip, the module's deviations).
        opcodes(&st);
        st.reply(data(vec![0, 2, 0, 200]));
        assert_eq!(cd_load_toc(&sc, &mut toc, CD_MSF_FORMAT), Ok(()));
        let cmds = st.cmds();
        assert_eq!(cmds[1].datalen, CD_TOC_SIZE);
        assert_eq!(_2btol(&cmds[1].cdb[7..9]) as usize, CD_TOC_SIZE);
    }

    #[test]
    fn play_tracks_ends_one_frame_before_the_next_track() {
        let _g = setup();
        let (st, l) = link(b"cdpt0", SCSI_REV_2);
        let sc = test_cd(&l);
        let full = toc_bytes(1, 2, &[(0, 2, 0), (3, 0, 0), (7, 30, 10)]);

        // Tracks 1 to 1: from entry 0 to just before entry 1.
        st.reply(data(full[..4].to_vec()));
        st.reply(data(full.clone()));
        assert_eq!(cd_play_tracks(&sc, 1, 0, 1, 0), Ok(()));
        let cmds = st.cmds();
        let play = &cmds[2].cdb;
        assert_eq!(play[0], PLAY_MSF);
        assert_eq!(&play[3..9], &[0, 2, 0, 2, 59, 74]);

        // No end track, a backwards range, and a start before the first track.
        assert_eq!(cd_play_tracks(&sc, 1, 0, 0, 0), Err(Errno::EIO));
        assert_eq!(cd_play_tracks(&sc, 3, 0, 2, 0), Err(Errno::EINVAL));
        st.reply(data(full[..4].to_vec()));
        st.reply(data(full));
        assert_eq!(cd_play_tracks(&sc, 0, 0, 2, 0), Err(Errno::EINVAL));

        // A table whose tracks run past MAXTRACK: EINVAL, where the C reads beyond it.
        opcodes(&st);
        st.reply(data(vec![0, 2, 0, 150]));
        assert_eq!(cd_play_tracks(&sc, 0, 0, 120, 0), Err(Errno::EINVAL));
        assert_eq!(opcodes(&st), [READ_TOC, READ_TOC]);
    }

    #[test]
    fn simple_commands_have_their_cdbs() {
        let _g = setup();
        let (st, l) = link(b"cdsc0", SCSI_REV_2);
        let sc = test_cd(&l);

        assert_eq!(cd_play(&sc, 0x0102_0304, 0x0506), Ok(()));
        assert_eq!(cd_pause(&sc, 1), Ok(()));
        assert_eq!(cd_load_unload(&sc, i32::from(CD_LU_LOAD), 3), Ok(()));
        assert_eq!(cd_play_msf(&sc, 1, 2, 3, 4, 5, 6), Ok(()));
        assert_eq!(cd_reset(&sc), Ok(()));
        let cmds = st.cmds();
        assert_eq!(cmds[0].cdb, [PLAY, 0, 1, 2, 3, 4, 0, 5, 6, 0]);
        assert_eq!((cmds[1].cdb[0], cmds[1].cdb[8]), (PAUSE, 1));
        assert_eq!(
            (cmds[2].cdb[0], cmds[2].cdb[4], cmds[2].cdb[8]),
            (LOAD_UNLOAD, CD_LU_LOAD, 3)
        );
        assert_eq!(cmds[3].cdb, [PLAY_MSF, 0, 0, 1, 2, 3, 4, 5, 6, 0]);
        // RESET: the flag, no CDB of its own.
        assert_eq!(cmds.len(), 5);
        assert_ne!(cmds[4].flags & SCSI_RESET, 0);
    }

    #[test]
    fn setchan_reads_the_audio_page_and_selects_it_back() {
        let _g = setup();
        let (st, l) = link(b"cdch0", SCSI_REV_2);
        let sc = test_cd(&l);

        // MODE SENSE (6) reply: header (no block descriptor) and the audio page.
        let mut page = vec![0u8; size_of::<CdAudioPage>()];
        page[0] = AUDIO_PAGE;
        page[1] = 14;
        let mut d = vec![0u8, 0, 0, 0];
        d.extend_from_slice(&page);
        d[0] = (d.len() - 1) as u8;
        st.reply(data(d));
        assert_eq!(
            cd_setchan(
                &sc,
                BOTH_CHANNEL,
                BOTH_CHANNEL,
                MUTE_CHANNEL,
                MUTE_CHANNEL,
                0
            ),
            Ok(())
        );
        let cmds = st.cmds();
        assert_eq!(opcodes(&st), [MODE_SENSE, MODE_SELECT]);
        // The page goes back with the channels routed: the ports 8 bytes into the page.
        let out = &cmds[1].out;
        assert_eq!((out[4 + 8], out[4 + 10]), (BOTH_CHANNEL, BOTH_CHANNEL));

        // A device without the page: EIO, no select.
        st.reply(data(vec![3, 0, 0, 0]));
        assert_eq!(cd_setchan(&sc, 1, 2, 0, 0, 0), Err(Errno::EIO));
        assert_eq!(opcodes(&st), [MODE_SENSE]);

        // cd_getvol answers success even then.
        let mut v = IocVol::default();
        st.reply(fails());
        assert_eq!(cd_getvol(&sc, &mut v, 0), Ok(()));
    }

    #[test]
    fn dvd_requests_check_their_type_and_parse_the_replies() {
        let _g = setup();
        let (st, l) = link(b"cddv0", SCSI_REV_2);
        let sc = test_cd(&l);
        let mut s = vec![0u8; size_of::<DvdDisckey>().max(size_of::<DvdManufact>())];

        // Unknown types: EINVAL for a structure, ENOTTY for an authentication step, no command.
        s[0] = 0x40;
        assert_eq!(dvd_read_struct(&sc, &mut s), Err(Errno::EINVAL));
        let mut a = DvdAuthinfo::zeroed();
        a.set_type(0x40);
        assert_eq!(dvd_auth(&sc, &mut a), Err(Errno::ENOTTY));
        assert!(st.cmds().is_empty());

        // REPORT KEY, AGID: the AGID is in the top two bits of byte 7.
        let mut reply = vec![0u8; 8];
        reply[7] = 2 << 6;
        st.reply(data(reply));
        let mut a = DvdAuthinfo::zeroed();
        a.set_type(DVD_LU_SEND_AGID);
        assert_eq!(dvd_auth(&sc, &mut a), Ok(()));
        assert_eq!(a.lsa().agid, 2);
        let cmds = st.cmds();
        assert_eq!(cmds[0].cdb[0], GPCMD_REPORT_KEY);
        // cmd->bytes[8] is the length (8), bytes[9] the AGID/format byte (0).
        assert_eq!(
            (cmds[0].cdb[9], cmds[0].cdb[10], cmds[0].datalen),
            (8, 0, 8)
        );
        opcodes(&st);

        // The challenge goes out with its length bytes set; success moves the state on.
        let mut a = DvdAuthinfo::zeroed();
        a.set_type(DVD_HOST_SEND_CHALLENGE);
        let mut hsc = a.hsc();
        hsc.agid = 1;
        hsc.chal = [9; DVD_CHALLENGE_SIZE];
        a.set_hsc(&hsc);
        assert_eq!(dvd_auth(&sc, &mut a), Ok(()));
        assert_eq!(a.r#type(), DVD_LU_SEND_KEY1);
        let cmds = st.cmds();
        assert_eq!(cmds[0].cdb[0], GPCMD_SEND_KEY);
        assert_eq!(
            &cmds[0].out[4..4 + DVD_CHALLENGE_SIZE],
            &[9; DVD_CHALLENGE_SIZE]
        );
        opcodes(&st);

        // A failed KEY2 exchange ends in DVD_AUTH_FAILURE.
        st.reply(fails());
        let mut a = DvdAuthinfo::zeroed();
        a.set_type(DVD_HOST_SEND_KEY2);
        assert!(dvd_auth(&sc, &mut a).is_err());
        assert_eq!(a.r#type(), DVD_AUTH_FAILURE);
        opcodes(&st);

        // READ DVD STRUCTURE, physical: the layers' fields come out of the 20-byte records.
        let mut reply = vec![0u8; DVD_READ_PHYSICAL_BUFSIZE];
        reply[4] = 0x21; // book type 2, version 1
        reply[4 + 4..4 + 8].copy_from_slice(&0x0003_0000u32.to_be_bytes());
        st.reply(data(reply));
        s.fill(0);
        s[0] = DVD_STRUCT_PHYSICAL;
        s[1] = 1; // layer_num
        assert_eq!(dvd_read_struct(&sc, &mut s), Ok(()));
        let p: DvdPhysical = ioctl_arg(&s).expect("physical");
        assert_eq!((p.layer[0].book_type, p.layer[0].book_version), (2, 1));
        assert_eq!(p.layer[0].start_sector, 0x3_0000);
        let cmds = st.cmds();
        assert_eq!((cmds[0].cdb[6], cmds[0].cdb[7]), (1, DVD_STRUCT_PHYSICAL));
        opcodes(&st);

        // BCA: a length outside 12..=188 is EIO, the length written as the C does.
        let mut reply = vec![0u8; DVD_READ_BCA_BUFLEN];
        reply[1] = 4;
        st.reply(data(reply));
        s.fill(0);
        s[0] = DVD_STRUCT_BCA;
        assert_eq!(dvd_read_struct(&sc, &mut s), Err(Errno::EIO));
        let b: DvdBca = ioctl_arg(&s).expect("bca");
        assert_eq!(b.len, 4);

        // A good BCA: its bytes after the length.
        let mut reply = vec![0u8; DVD_READ_BCA_BUFLEN];
        reply[1] = 12;
        reply[4..16].copy_from_slice(&[7; 12]);
        st.reply(data(reply));
        s.fill(0);
        s[0] = DVD_STRUCT_BCA;
        assert_eq!(dvd_read_struct(&sc, &mut s), Ok(()));
        let b: DvdBca = ioctl_arg(&s).expect("bca");
        assert_eq!(b.len, 12);
        assert_eq!(&b.value[..13], &[7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 0]);
    }

    #[test]
    fn interpret_sense_counts_becoming_ready_as_no_retry() {
        let _g = setup();
        let (_st, l) = link(b"cdis0", SCSI_REV_2);
        l.flags_set(SDEV_OPEN);

        let mut xs = scsi_xs_get(&l, SCSI_NOSLEEP).expect("xs");
        let mut ys = scsi_xs_get(&l, SCSI_NOSLEEP).expect("ys");
        xs.flags = SCSI_NOSLEEP;
        xs.retries = 2;
        xs.sense = sense(SKEY_NOT_READY, SENSE_NOT_READY_BECOMING_READY);
        // `retries` is incremented (the caller's decrement cancels it) and the command retried.
        assert_eq!(cd_interpret_sense(&mut xs), Err(Errno::ERESTART));
        assert_eq!(xs.retries, 3);

        // SCSI_IGNORE_NOT_READY: success.
        xs.flags = SCSI_IGNORE_NOT_READY;
        assert_eq!(cd_interpret_sense(&mut xs), Ok(()));

        // Anything else is the generic code's (a unit attention is retried).
        xs.sense = sense(SKEY_UNIT_ATTENTION, 0x2800);
        xs.flags = 0;
        ys.sense = xs.sense;
        ys.flags = 0;
        assert_eq!(cd_interpret_sense(&mut xs), scsi_interpret_sense(&mut ys));

        // A closed device: the generic code's, even for a unit becoming ready.
        l.flags_clr(SDEV_OPEN);
        xs.sense = sense(SKEY_NOT_READY, SENSE_NOT_READY_BECOMING_READY);
        xs.flags = SCSI_NOSLEEP;
        xs.retries = 2;
        ys.sense = xs.sense;
        ys.flags = xs.flags;
        ys.retries = 2;
        assert_eq!(cd_interpret_sense(&mut xs), scsi_interpret_sense(&mut ys));
        assert_eq!(xs.retries, 2);
        scsi_xs_put(xs);
        scsi_xs_put(ys);
    }

    /// The label of a 2048-byte-sector disc whose raw partition covers `secs` sectors.
    fn store_label(sc: &CdSoftc, secs: u32) {
        let mut lp = Disklabel::zeroed();
        lp.d_secsize = 2048;
        lp.d_npartitions = MAXPARTITIONS as u16;
        lp.d_partitions[RAW_PART as usize].p_size = secs;
        sc.sc_dk.label_store(&lp);
    }

    /// The strategy protocol: a queued buffer is started by the handler (`cdstart`: the
    /// CDB from the label's geometry, the transfer owning the buffer and the softc), the
    /// adapter answers, `cd_buf_done` finishes the buffer and gives the transfer back; a
    /// failed transfer ends in EIO with the whole count as residual, a timeout is retried;
    /// with no media the queue is drained.
    #[test]
    fn a_queued_buffer_goes_through_cdstart_and_cd_buf_done() {
        let _g = setup();
        let (st, l) = link(b"cdst0", SCSI_REV_2);
        l.flags_set(SDEV_MEDIA_LOADED);
        let sc = test_cd(&l);
        store_label(&sc, 1000);
        scsi_xsh_set(&sc.sc_xsh, &l, cdstart, MArc::erase(sc.clone()));
        let dev = makedev(6, diskminor(0, RAW_PART));

        let io = |blkno: Daddr| {
            let t = geteblk(4096);
            t.buf().set_dev(dev);
            t.buf().set_blkno(blkno);
            t.buf().set_bcount(4096);
            t.buf().set(B_READ);
            let r = t.counted().expect("a cache buffer");
            bufq_queue(&sc.sc_bufq, t);
            scsi_xsh_add(project(sc.as_pin(), |s| &s.sc_xsh));
            let (t, rv) = biowait(r);
            let resid = t.buf().resid();
            brelse(t);
            (rv, resid)
        };

        // Block 8 of 512 bytes is sector 2 of 2048; 4096 bytes are two sectors: READ (10)
        // for a SCSI-2 device. The residual is the adapter's, passed through: the fake
        // moves no data into a buffer, so `scsi_xs_exec`'s `resid = datalen` stands.
        assert_eq!(io(8), (Ok(()), 4096));
        let cmds = st.cmds();
        assert_eq!(cmds[0].cdb, [READ_10, 0, 0, 0, 0, 2, 0, 0, 2, 0]);
        assert_eq!((cmds[0].datalen, cmds[0].timeout), (4096, 30000));
        assert_ne!(cmds[0].flags & SCSI_DATA_IN, 0);
        opcodes(&st);

        // A SCSI-1 device gets READ (6).
        l.inqdata.lock().version = 1;
        assert_eq!(io(8), (Ok(()), 4096));
        assert_eq!(st.cmds()[0].cdb, [READ_COMMAND, 0, 0, 2, 2, 0]);
        opcodes(&st);

        // The adapter fails it: EIO, nothing transferred, no retry.
        st.reply(fails());
        assert_eq!(io(8), (Err(Errno::EIO), 4096));
        assert_eq!(st.cmds().len(), 1);
        opcodes(&st);

        // A timeout is retried while the transfer has retries.
        st.reply(Reply {
            error: XS_TIMEOUT,
            ..Reply::default()
        });
        assert_eq!(io(8), (Ok(()), 4096));
        assert_eq!(st.cmds().len(), 2);
        opcodes(&st);

        // No media: cdstart drains the queue without a command.
        l.flags_clr(SDEV_MEDIA_LOADED);
        assert!(io(8).0.is_err());
        assert!(st.cmds().is_empty());

        // The handler held the softc: the cycle broken as cddetach does.
        scsi_xsh_clear(&sc.sc_xsh);
        assert_eq!(MArc::count(&sc), 1);
    }

    /// An adapter whose `dev_minphys` entry is there (`Some`: it trims to that count, above
    /// `MAXPHYS` to show `minphys` is not applied after it) or missing (`None`).
    struct Minphys(Option<i64>);

    impl ScsiAdapter for Minphys {
        fn scsi_cmd(&self, xs: XsBox) {
            scsi_done(xs);
        }

        fn dev_minphys(&self, bp: &Buf, _link: &ScsiLink) -> bool {
            match self.0 {
                Some(count) => {
                    bp.set_bcount(count);
                    true
                }
                None => false,
            }
        }
    }

    /// `cdminphys`'s last step, as cd.c tests the pointer: the adapter's entry alone when it
    /// has one, `minphys` when it has none.
    #[test]
    fn cdminphys_applies_minphys_only_without_the_adapters_entry() {
        let _g = setup();
        let big = MAXPHYS as i64 * 2;
        for (entry, want) in [
            (Some(MAXPHYS as i64 + 512), MAXPHYS as i64 + 512),
            (None, MAXPHYS as i64),
        ] {
            let link = link_with(1, None, Box::new(Minphys(entry)), b"cdmp0", 0);
            let t = geteblk(4096);
            t.buf().set_bcount(big);
            adapter_minphys(t.buf(), &link);
            assert_eq!(t.buf().bcount(), want, "{entry:?}");
            t.buf().set_bcount(4096);
            brelse(t);
        }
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

    /// cd(4) is no swap device: no size, no dump.
    #[test]
    fn a_cd_has_no_size_and_does_not_dump() {
        assert_eq!(cdsize(0), -1);
        assert_eq!(cddump(0, 0, 0, 0), Err(Errno::ENXIO));
    }
}
/* </TESTS> */
