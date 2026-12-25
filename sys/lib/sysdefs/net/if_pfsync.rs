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
 * Copyright (c) 2001 Michael Shalayeff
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
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR ``AS IS'' AND ANY EXPRESS OR
 * IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES
 * OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED.
 * IN NO EVENT SHALL THE AUTHOR OR HIS RELATIVES BE LIABLE FOR ANY DIRECT,
 * INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
 * (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
 * SERVICES; LOSS OF MIND, USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT,
 * STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING
 * IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF
 * THE POSSIBILITY OF SUCH DAMAGE.
 */

/*
 * Copyright (c) 2008 David Gwynne <dlg@openbsd.org>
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
 * Copyright (c) 2002 Michael Shalayeff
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
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR ``AS IS'' AND ANY EXPRESS OR
 * IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES
 * OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED.
 * IN NO EVENT SHALL THE AUTHOR OR HIS RELATIVES BE LIABLE FOR ANY DIRECT,
 * INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
 * (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
 * SERVICES; LOSS OF MIND, USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT,
 * STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING
 * IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF
 * THE POSSIBILITY OF SUCH DAMAGE.
 */

/*
 * Copyright (c) 2009, 2022, 2023 David Gwynne <dlg@openbsd.org>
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
//! `<net/if_pfsync.h>`: the wire format of `pfsync(4)`, the protocol that keeps pf's state
//! tables of two firewalls in step: the frame header, the subheader every section opens with,
//! the action numbers and their names (`tcpdump(8)` prints them), the records of the actions
//! that are not a whole state (`struct pfsync_state` is `pfvar`'s), the two
//! subheader-and-message pairs `if_pfsync.c` sends at once, `struct pfsyncstats`
//! (`net.inet.pfsync.stats`, read by `netstat(1)`) and `struct pfsyncreq`, the argument of
//! `SIOCSETPFSYNC` and `SIOCGETPFSYNC` (`ifconfig(8)`). Peers parse the records off the wire,
//! so they keep the C layout to the byte.
//!
//! Upstream: sys/net/if_pfsync.h @ 3ce1f3f79392
//! Upstream: sys/net/if_pfsync.c @ 3ce1f3f79392
//! LZ: sys/net/if_pfsync.rs@e8249449d905
//!
//! ## Deviations
//! - [`PfsyncSubhClr`] and [`PfsyncSubhBus`] stand for structures `if_pfsync.c` declares
//!   `__packed __aligned(4)` in place; they are byte aligned (LZ's). Their sizes and offsets are
//!   the C's, and they are only copied in and out of mbuf data.
//! - `struct pfsync_tdb`'s `dst`, a `union sockaddr_union` (4-byte aligned, which a packed
//!   structure cannot hold), is its 28 bytes, the size of its largest member.
//! - `PFSYNC_ACTIONS` is an array of strings, which `c_abi!` cannot compare with the C's
//!   initializer (`unchecked`); a test-ref test does.
//!
//! ## Redesign
//! - N8.0d: the frame header, subheader, action numbers and names, the action records, the
//!   two subheader-and-message pairs of `if_pfsync.c`, `PFSYNC_HDRLEN`, `PFSYNCCTL_*`, `struct
//!   pfsyncstats` and `struct pfsyncreq` moved here from `bsd`'s `sys/bsd/net/if_pfsync.rs`,
//!   which re-exports them under LZ's path (the two pairs privately, as before), so that the
//!   kernel's pfsync(4) (N8.5) and `bsd`'s speak one protocol. Nothing was renamed and no size
//!   or offset changed; the two pairs' fields became `pub`. What `_KERNEL` guards in the
//!   header (the counters' indices, the `PFSYNC_S_*` queues, the `PFSYNC_SI_*` flags) stays in
//!   `bsd`.
//! - The twelve `unsafe impl AbiPod` are `abi_pod!`, which proves at compile time that the
//!   listed fields tile each structure; `struct pfsyncstats` is `abi_pod!` too. Compile-time
//!   checks of every structure's size, alignment and field offsets, the literals of the C
//!   header on LP64 (checked against it with clang, as were the 23 numeric constants; the
//!   three alignments above excepted, as the deviation says).
//! - N9.0.7: `c_abi!` binds every public item to its C name, and `crate::check` holds its value
//!   or layout to the header's in every build.
//!   It found `PfsyncUpdReq` byte aligned where the C's is `__aligned(4)`: it has the C's now
//!   (12 bytes either way, the same offsets).

use core::mem::size_of;

use crate::net::if_::IFNAMSIZ;
use crate::net::pfvar::PfsyncStatePeer;
use crate::netinet::in_::InAddr;
use crate::netinet6::in6::SockaddrIn6;

crate::c_abi! {
    after "sys/types.h", "sys/ioctl.h", "sys/socket.h", "net/if.h", "netinet/in.h", "netinet/ip_ipsp.h", "netinet/tcp_fsm.h", "net/pfvar.h";
    struct pfsync_header = PfsyncHeader { _pad };
    struct pfsync_subheader = PfsyncSubheader;
    struct pfsync_clr = PfsyncClr;
    struct pfsync_ins_ack = PfsyncInsAck;
    struct pfsync_upd_c = PfsyncUpdC { _pad };
    struct pfsync_upd_req = PfsyncUpdReq;
    struct pfsync_del_c = PfsyncDelC;
    struct pfsync_bus = PfsyncBus { _pad };
    struct pfsync_tdb = PfsyncTdb;
    rust PfsyncSubhClr, PfsyncSubhBus;
    struct pfsyncstats = Pfsyncstats;
    struct pfsyncreq = Pfsyncreq;
    unchecked PFSYNC_ACTIONS "a table of strings, the C's an initializer; a test-ref test compares it";
    kernel after "sys/param.h", "sys/refcnt.h", "sys/mutex.h", "sys/ioctl.h", "sys/socket.h", "net/if.h", "netinet/in.h", "netinet/ip_ipsp.h", "netinet/tcp_fsm.h", "net/pfvar.h";
}

/// `PFSYNC_VERSION`.
pub const PFSYNC_VERSION: u8 = 6;
/// `PFSYNC_DFLTTL`.
pub const PFSYNC_DFLTTL: u8 = 255;

/// `PFSYNC_ACT_CLR`: clear all states.
pub const PFSYNC_ACT_CLR: u8 = 0;
/// `PFSYNC_ACT_OINS`: old insert state.
pub const PFSYNC_ACT_OINS: u8 = 1;
/// `PFSYNC_ACT_INS_ACK`: ack of inserted state.
pub const PFSYNC_ACT_INS_ACK: u8 = 2;
/// `PFSYNC_ACT_OUPD`: old update state.
pub const PFSYNC_ACT_OUPD: u8 = 3;
/// `PFSYNC_ACT_UPD_C`: "compressed" update state.
pub const PFSYNC_ACT_UPD_C: u8 = 4;
/// `PFSYNC_ACT_UPD_REQ`: request "uncompressed" state.
pub const PFSYNC_ACT_UPD_REQ: u8 = 5;
/// `PFSYNC_ACT_DEL`: delete state.
pub const PFSYNC_ACT_DEL: u8 = 6;
/// `PFSYNC_ACT_DEL_C`: "compressed" delete state.
pub const PFSYNC_ACT_DEL_C: u8 = 7;
/// `PFSYNC_ACT_INS_F`: insert fragment.
pub const PFSYNC_ACT_INS_F: u8 = 8;
/// `PFSYNC_ACT_DEL_F`: delete fragments.
pub const PFSYNC_ACT_DEL_F: u8 = 9;
/// `PFSYNC_ACT_BUS`: bulk update status.
pub const PFSYNC_ACT_BUS: u8 = 10;
/// `PFSYNC_ACT_OTDB`: old TDB replay counter update.
pub const PFSYNC_ACT_OTDB: u8 = 11;
/// `PFSYNC_ACT_EOF`: end of frame - DEPRECATED.
pub const PFSYNC_ACT_EOF: u8 = 12;
/// `PFSYNC_ACT_INS`: insert state.
pub const PFSYNC_ACT_INS: u8 = 13;
/// `PFSYNC_ACT_UPD`: update state.
pub const PFSYNC_ACT_UPD: u8 = 14;
/// `PFSYNC_ACT_TDB`: TDB replay counter update.
pub const PFSYNC_ACT_TDB: u8 = 15;
/// `PFSYNC_ACT_MAX`.
pub const PFSYNC_ACT_MAX: u8 = 16;

/// `PFSYNC_ACTIONS`: the actions' names, by number.
pub const PFSYNC_ACTIONS: [&str; PFSYNC_ACT_MAX as usize] = [
    "CLR ST",
    "INS ST OLD",
    "INS ST ACK",
    "UPD ST OLD",
    "UPD ST COMP",
    "UPD ST REQ",
    "DEL ST",
    "DEL ST COMP",
    "INS FR",
    "DEL FR",
    "BULK UPD STAT",
    "UPD TDB OLD",
    "EOF",
    "INS ST",
    "UPD ST",
    "UPD TDB",
];

// A pfsync frame is built from a header followed by several sections which are all prefixed
// with their own subheaders:
//
// | ...                    |
// | IP header              |
// +========================+
// | pfsync_header          |
// +------------------------+
// | pfsync_subheader       |
// +------------------------+
// | first action fields    |
// | ...                    |
// +------------------------+
// | pfsync_subheader       |
// +------------------------+
// | second action fields   |
// | ...                    |
// +========================+

/// `struct pfsync_header` (`__packed`): the frame header.
#[repr(C, packed)]
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct PfsyncHeader {
    /// `version`.
    pub version: u8,
    /// `_pad`.
    pub _pad: u8,
    /// `len`: in bytes, network order.
    pub len: u16,
    /// `spare[16]`.
    pub spare: [u8; 16],
}

crate::abi_pod!(PfsyncHeader {
    version: u8,
    _pad: u8,
    len: u16,
    spare: [u8; 16],
});

/// `struct pfsync_subheader` (`__packed`): the frame region subheader.
#[repr(C, packed)]
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct PfsyncSubheader {
    /// `action`.
    pub action: u8,
    /// `len`: in dwords.
    pub len: u8,
    /// `count`: network order.
    pub count: u16,
}

crate::abi_pod!(PfsyncSubheader {
    action: u8,
    len: u8,
    count: u16,
});

/// `struct pfsync_clr` (`__packed`): CLR.
#[repr(C, packed)]
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct PfsyncClr {
    /// `ifname`.
    pub ifname: [u8; IFNAMSIZ],
    /// `creatorid`.
    pub creatorid: u32,
}

crate::abi_pod!(PfsyncClr {
    ifname: [u8; IFNAMSIZ],
    creatorid: u32,
});

// OINS, OUPD: these messages are deprecated.
// INS, UPD, DEL: these use struct pfsync_state in pfvar.h.

/// `struct pfsync_ins_ack` (`__packed`): INS_ACK.
#[repr(C, packed)]
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct PfsyncInsAck {
    /// `id`.
    pub id: u64,
    /// `creatorid`.
    pub creatorid: u32,
}

crate::abi_pod!(PfsyncInsAck {
    id: u64,
    creatorid: u32,
});

/// `struct pfsync_upd_c` (`__packed`): UPD_C.
#[repr(C, packed)]
#[derive(Clone, Copy, Default)]
pub struct PfsyncUpdC {
    /// `id`.
    pub id: u64,
    /// `src`.
    pub src: PfsyncStatePeer,
    /// `dst`.
    pub dst: PfsyncStatePeer,
    /// `creatorid`.
    pub creatorid: u32,
    /// `expire`.
    pub expire: u32,
    /// `timeout`.
    pub timeout: u8,
    /// `state_flags`.
    pub state_flags: u8,
    /// `_pad[2]`.
    pub _pad: [u8; 2],
}

crate::abi_pod!(PfsyncUpdC {
    id: u64,
    src: PfsyncStatePeer,
    dst: PfsyncStatePeer,
    creatorid: u32,
    expire: u32,
    timeout: u8,
    state_flags: u8,
    _pad: [u8; 2],
});

/// `struct pfsync_upd_req` (`__packed __aligned(4)`): UPD_REQ.
#[repr(C, packed(4))]
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct PfsyncUpdReq {
    /// `id`.
    pub id: u64,
    /// `creatorid`.
    pub creatorid: u32,
}

crate::abi_pod!(PfsyncUpdReq {
    id: u64,
    creatorid: u32,
});

/// `struct pfsync_del_c` (`__packed`): DEL_C.
#[repr(C, packed)]
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct PfsyncDelC {
    /// `id`.
    pub id: u64,
    /// `creatorid`.
    pub creatorid: u32,
}

crate::abi_pod!(PfsyncDelC {
    id: u64,
    creatorid: u32,
});

// INS_F, DEL_F: not implemented (yet).

/// `struct pfsync_bus` (`__packed`): BUS.
#[repr(C, packed)]
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct PfsyncBus {
    /// `creatorid`.
    pub creatorid: u32,
    /// `endtime`: network order.
    pub endtime: u32,
    /// `status`: `PFSYNC_BUS_START` or `PFSYNC_BUS_END`.
    pub status: u8,
    /// `_pad[3]`.
    pub _pad: [u8; 3],
}

crate::abi_pod!(PfsyncBus {
    creatorid: u32,
    endtime: u32,
    status: u8,
    _pad: [u8; 3],
});

/// `PFSYNC_BUS_START`.
pub const PFSYNC_BUS_START: u8 = 1;
/// `PFSYNC_BUS_END`.
pub const PFSYNC_BUS_END: u8 = 2;

/// `struct pfsync_tdb` (`__packed`): TDB. `dst` is the bytes of a `union sockaddr_union`
/// (whose 4-byte alignment a packed structure cannot hold).
#[repr(C, packed)]
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct PfsyncTdb {
    /// `spi`.
    pub spi: u32,
    /// `dst`.
    pub dst: [u8; size_of::<SockaddrIn6>()],
    /// `rpl`: network order.
    pub rpl: u64,
    /// `cur_bytes`: network order.
    pub cur_bytes: u64,
    /// `sproto`.
    pub sproto: u8,
    /// `updates`.
    pub updates: u8,
    /// `rdomain`: network order.
    pub rdomain: u16,
}

crate::abi_pod!(PfsyncTdb {
    spi: u32,
    dst: [u8; size_of::<SockaddrIn6>()],
    rpl: u64,
    cur_bytes: u64,
    sproto: u8,
    updates: u8,
    rdomain: u16,
});

// EOF: this message is deprecated.

/// `struct pfsync_subh_clr` (`__packed __aligned(4)`): the subheader and the CLR message.
#[repr(C, packed)]
#[derive(Clone, Copy, Default)]
pub struct PfsyncSubhClr {
    /// `subh`.
    pub subh: PfsyncSubheader,
    /// `clr`.
    pub clr: PfsyncClr,
}

crate::abi_pod!(PfsyncSubhClr {
    subh: PfsyncSubheader,
    clr: PfsyncClr,
});

/// `struct pfsync_subh_bus` (`__packed __aligned(4)`): the subheader and the BUS message.
#[repr(C, packed)]
#[derive(Clone, Copy, Default)]
pub struct PfsyncSubhBus {
    /// `subh`.
    pub subh: PfsyncSubheader,
    /// `bus`.
    pub bus: PfsyncBus,
}

crate::abi_pod!(PfsyncSubhBus {
    subh: PfsyncSubheader,
    bus: PfsyncBus,
});

/// `PFSYNC_HDRLEN`.
pub const PFSYNC_HDRLEN: usize = size_of::<PfsyncHeader>();

/// `PFSYNCCTL_STATS`: PFSYNC stats.
pub const PFSYNCCTL_STATS: i32 = 1;
/// `PFSYNCCTL_MAXID`.
pub const PFSYNCCTL_MAXID: i32 = 2;

/// `struct pfsyncstats`: `net.inet.pfsync.stats`.
#[repr(C)]
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct Pfsyncstats {
    /// `pfsyncs_ipackets`: total input packets, IPv4.
    pub pfsyncs_ipackets: u64,
    /// `pfsyncs_ipackets6`: total input packets, IPv6.
    pub pfsyncs_ipackets6: u64,
    /// `pfsyncs_badif`: not the right interface.
    pub pfsyncs_badif: u64,
    /// `pfsyncs_badttl`: TTL is not `PFSYNC_DFLTTL`.
    pub pfsyncs_badttl: u64,
    /// `pfsyncs_hdrops`: packets shorter than hdr.
    pub pfsyncs_hdrops: u64,
    /// `pfsyncs_badver`: bad (incl unsupp) version.
    pub pfsyncs_badver: u64,
    /// `pfsyncs_badact`: bad action.
    pub pfsyncs_badact: u64,
    /// `pfsyncs_badlen`: data length does not match.
    pub pfsyncs_badlen: u64,
    /// `pfsyncs_badauth`: bad authentication.
    pub pfsyncs_badauth: u64,
    /// `pfsyncs_stale`: stale state.
    pub pfsyncs_stale: u64,
    /// `pfsyncs_badval`: bad values.
    pub pfsyncs_badval: u64,
    /// `pfsyncs_badstate`: insert/lookup failed.
    pub pfsyncs_badstate: u64,
    /// `pfsyncs_opackets`: total output packets, IPv4.
    pub pfsyncs_opackets: u64,
    /// `pfsyncs_opackets6`: total output packets, IPv6.
    pub pfsyncs_opackets6: u64,
    /// `pfsyncs_onomem`: no memory for an mbuf.
    pub pfsyncs_onomem: u64,
    /// `pfsyncs_oerrors`: ip output error.
    pub pfsyncs_oerrors: u64,
}

crate::abi_pod!(Pfsyncstats {
    pfsyncs_ipackets: u64,
    pfsyncs_ipackets6: u64,
    pfsyncs_badif: u64,
    pfsyncs_badttl: u64,
    pfsyncs_hdrops: u64,
    pfsyncs_badver: u64,
    pfsyncs_badact: u64,
    pfsyncs_badlen: u64,
    pfsyncs_badauth: u64,
    pfsyncs_stale: u64,
    pfsyncs_badval: u64,
    pfsyncs_badstate: u64,
    pfsyncs_opackets: u64,
    pfsyncs_opackets6: u64,
    pfsyncs_onomem: u64,
    pfsyncs_oerrors: u64,
});

/// `struct pfsyncreq`: the configuration `SIOCSETPFSYNC` and `SIOCGETPFSYNC` carry.
#[repr(C)]
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct Pfsyncreq {
    /// `pfsyncr_syncdev`.
    pub pfsyncr_syncdev: [u8; IFNAMSIZ],
    /// `pfsyncr_syncpeer`.
    pub pfsyncr_syncpeer: InAddr,
    /// `pfsyncr_maxupdates`.
    pub pfsyncr_maxupdates: i32,
    /// `pfsyncr_defer`.
    pub pfsyncr_defer: i32,
}

crate::abi_pod!(Pfsyncreq {
    pfsyncr_syncdev: [u8; IFNAMSIZ],
    pfsyncr_syncpeer: InAddr,
    pfsyncr_maxupdates: i32,
    pfsyncr_defer: i32,
});

const _: () = {
    use core::mem::{align_of, offset_of};

    assert!(size_of::<PfsyncHeader>() == 20 && align_of::<PfsyncHeader>() == 1);
    assert!(offset_of!(PfsyncHeader, version) == 0);
    assert!(offset_of!(PfsyncHeader, _pad) == 1);
    assert!(offset_of!(PfsyncHeader, len) == 2);
    assert!(offset_of!(PfsyncHeader, spare) == 4);

    assert!(size_of::<PfsyncSubheader>() == 4 && align_of::<PfsyncSubheader>() == 1);
    assert!(offset_of!(PfsyncSubheader, action) == 0);
    assert!(offset_of!(PfsyncSubheader, len) == 1);
    assert!(offset_of!(PfsyncSubheader, count) == 2);

    assert!(size_of::<PfsyncClr>() == 20 && align_of::<PfsyncClr>() == 1);
    assert!(offset_of!(PfsyncClr, ifname) == 0);
    assert!(offset_of!(PfsyncClr, creatorid) == 16);

    assert!(size_of::<PfsyncInsAck>() == 12 && align_of::<PfsyncInsAck>() == 1);
    assert!(offset_of!(PfsyncInsAck, id) == 0);
    assert!(offset_of!(PfsyncInsAck, creatorid) == 8);

    assert!(size_of::<PfsyncUpdC>() == 84 && align_of::<PfsyncUpdC>() == 1);
    assert!(offset_of!(PfsyncUpdC, id) == 0);
    assert!(offset_of!(PfsyncUpdC, src) == 8);
    assert!(offset_of!(PfsyncUpdC, dst) == 40);
    assert!(offset_of!(PfsyncUpdC, creatorid) == 72);
    assert!(offset_of!(PfsyncUpdC, expire) == 76);
    assert!(offset_of!(PfsyncUpdC, timeout) == 80);
    assert!(offset_of!(PfsyncUpdC, state_flags) == 81);
    assert!(offset_of!(PfsyncUpdC, _pad) == 82);

    assert!(size_of::<PfsyncUpdReq>() == 12 && align_of::<PfsyncUpdReq>() == 4);
    assert!(offset_of!(PfsyncUpdReq, id) == 0);
    assert!(offset_of!(PfsyncUpdReq, creatorid) == 8);

    assert!(size_of::<PfsyncDelC>() == 12 && align_of::<PfsyncDelC>() == 1);
    assert!(offset_of!(PfsyncDelC, id) == 0);
    assert!(offset_of!(PfsyncDelC, creatorid) == 8);

    assert!(size_of::<PfsyncBus>() == 12 && align_of::<PfsyncBus>() == 1);
    assert!(offset_of!(PfsyncBus, creatorid) == 0);
    assert!(offset_of!(PfsyncBus, endtime) == 4);
    assert!(offset_of!(PfsyncBus, status) == 8);
    assert!(offset_of!(PfsyncBus, _pad) == 9);

    assert!(size_of::<PfsyncTdb>() == 52 && align_of::<PfsyncTdb>() == 1);
    assert!(offset_of!(PfsyncTdb, spi) == 0);
    assert!(offset_of!(PfsyncTdb, dst) == 4);
    assert!(offset_of!(PfsyncTdb, rpl) == 32);
    assert!(offset_of!(PfsyncTdb, cur_bytes) == 40);
    assert!(offset_of!(PfsyncTdb, sproto) == 48);
    assert!(offset_of!(PfsyncTdb, updates) == 49);
    assert!(offset_of!(PfsyncTdb, rdomain) == 50);

    assert!(size_of::<PfsyncSubhClr>() == 24 && align_of::<PfsyncSubhClr>() == 1);
    assert!(offset_of!(PfsyncSubhClr, subh) == 0);
    assert!(offset_of!(PfsyncSubhClr, clr) == 4);

    assert!(size_of::<PfsyncSubhBus>() == 16 && align_of::<PfsyncSubhBus>() == 1);
    assert!(offset_of!(PfsyncSubhBus, subh) == 0);
    assert!(offset_of!(PfsyncSubhBus, bus) == 4);

    assert!(size_of::<Pfsyncstats>() == 128 && align_of::<Pfsyncstats>() == 8);
    assert!(offset_of!(Pfsyncstats, pfsyncs_ipackets) == 0);
    assert!(offset_of!(Pfsyncstats, pfsyncs_ipackets6) == 8);
    assert!(offset_of!(Pfsyncstats, pfsyncs_badif) == 16);
    assert!(offset_of!(Pfsyncstats, pfsyncs_badttl) == 24);
    assert!(offset_of!(Pfsyncstats, pfsyncs_hdrops) == 32);
    assert!(offset_of!(Pfsyncstats, pfsyncs_badver) == 40);
    assert!(offset_of!(Pfsyncstats, pfsyncs_badact) == 48);
    assert!(offset_of!(Pfsyncstats, pfsyncs_badlen) == 56);
    assert!(offset_of!(Pfsyncstats, pfsyncs_badauth) == 64);
    assert!(offset_of!(Pfsyncstats, pfsyncs_stale) == 72);
    assert!(offset_of!(Pfsyncstats, pfsyncs_badval) == 80);
    assert!(offset_of!(Pfsyncstats, pfsyncs_badstate) == 88);
    assert!(offset_of!(Pfsyncstats, pfsyncs_opackets) == 96);
    assert!(offset_of!(Pfsyncstats, pfsyncs_opackets6) == 104);
    assert!(offset_of!(Pfsyncstats, pfsyncs_onomem) == 112);
    assert!(offset_of!(Pfsyncstats, pfsyncs_oerrors) == 120);

    assert!(size_of::<Pfsyncreq>() == 28 && align_of::<Pfsyncreq>() == 4);
    assert!(offset_of!(Pfsyncreq, pfsyncr_syncdev) == 0);
    assert!(offset_of!(Pfsyncreq, pfsyncr_syncpeer) == 16);
    assert!(offset_of!(Pfsyncreq, pfsyncr_maxupdates) == 20);
    assert!(offset_of!(Pfsyncreq, pfsyncr_defer) == 24);

    assert!(size_of::<SockaddrIn6>() == 28);
};
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "needs OPENBSD_SRC (just test-ref)"]
    fn values_match_the_c_header() {
        let defs = crate::base::reftest::defines("sys/net/if_pfsync.h");
        let ours = crate::base::reftest::assert_defines!(defs;
            PFSYNC_VERSION, PFSYNC_DFLTTL, PFSYNC_ACT_CLR, PFSYNC_ACT_OINS, PFSYNC_ACT_INS_ACK,
            PFSYNC_ACT_OUPD, PFSYNC_ACT_UPD_C, PFSYNC_ACT_UPD_REQ, PFSYNC_ACT_DEL,
            PFSYNC_ACT_DEL_C, PFSYNC_ACT_INS_F, PFSYNC_ACT_DEL_F, PFSYNC_ACT_BUS, PFSYNC_ACT_OTDB,
            PFSYNC_ACT_EOF, PFSYNC_ACT_INS, PFSYNC_ACT_UPD, PFSYNC_ACT_TDB, PFSYNC_ACT_MAX,
            PFSYNC_BUS_START, PFSYNC_BUS_END, PFSYNCCTL_STATS, PFSYNCCTL_MAXID,
        );
        // The names tables and the header's length are no integers in the C. `PFSYNC_S_*` and
        // `PFSYNC_SI_*` are the kernel's (`net::if_pfsync`, `net::pf::export`), whose tests
        // check them.
        let elsewhere: std::vec::Vec<&str> = defs
            .keys()
            .map(|name| name.as_str())
            .filter(|name| name.starts_with("PFSYNC_S_") || name.starts_with("PFSYNC_SI_"))
            .chain(["PFSYNC_ACTIONS", "PFSYNC_HDRLEN", "PFSYNCCTL_NAMES"])
            .collect();
        crate::base::reftest::assert_complete(&defs, "PFSYNC", &[&ours[..], &elsewhere].concat());
    }

    /// `PFSYNC_ACTIONS` string by string against the header's text.
    #[test]
    #[ignore = "needs OPENBSD_SRC (just test-ref)"]
    fn the_action_names_match_the_c_header() {
        let path = crate::base::reftest::openbsd_src().join("sys/net/if_pfsync.h");
        let text = std::fs::read_to_string(path).unwrap();
        let start = text.find("#define PFSYNC_ACTIONS").unwrap();
        let mut names = std::vec::Vec::new();
        for line in text[start..].lines() {
            names.extend(line.split('"').skip(1).step_by(2));
            if !line.ends_with('\\') {
                break;
            }
        }
        assert_eq!(names, PFSYNC_ACTIONS);
    }
}
/* </TESTS> */
