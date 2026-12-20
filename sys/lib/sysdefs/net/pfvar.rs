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
 * Copyright (c) 2001 Daniel Hartmeier
 * Copyright (c) 2002 - 2013 Henning Brauer <henning@openbsd.org>
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 *
 *    - Redistributions of source code must retain the above copyright
 *      notice, this list of conditions and the following disclaimer.
 *    - Redistributions in binary form must reproduce the above
 *      copyright notice, this list of conditions and the following
 *      disclaimer in the documentation and/or other materials provided
 *      with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
 * "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
 * LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS
 * FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE
 * COPYRIGHT HOLDERS OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT,
 * INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING,
 * BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
 * LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
 * CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN
 * ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 *
 */
/* </LICENSES> */

/* <CODE> */
//! `<net/pfvar.h>`'s plain ioctl interface, the part of the packet filter's header that
//! `pfctl(8)`, `pflogd(8)`, `tcpdump(8)` and `authpf(8)` share with the kernel and that holds no
//! kernel object: `struct pf_addr`, the address and statistics records of pf's tables (`struct
//! pfr_addr`, `struct pfr_astats`), the fingerprint (`struct pf_osfp_ioctl`), the state as
//! `pfsync(4)` and `DIOCGETSTATE(S)` carry it (`struct pfsync_state` and its parts), the
//! `struct pfioc_*` arguments whose members are integers, the constants their members need,
//! and the `DIOC*` numbers whose argument is one of them, an integer or none. See `pf(4)`.
//!
//! Upstream: sys/net/pfvar.h @ 3ce1f3f79392
//! LZ: sys/net/pfvar.rs@e8249449d905
//!
//! ## Deviations
//! - The members of the union `struct pf_addr` (`v4`, `v6`, `addr16`, `addr32`) and of
//!   `pfra_u` (`pfra_ip4addr`, `pfra_ip6addr`) are accessor methods over the union's bytes.
//! - [`PfAddr`] is byte aligned where the C's is 4-byte aligned, so that the `__packed`
//!   `pfsync_state` may contain it and a header in an mbuf may be read as one (LZ's choice);
//!   the structures that embed it name the holes the C's alignment leaves, so every size and
//!   offset is the C's. Two of them, [`PfsyncStateKey`] and [`PfiocNatlook`], are therefore
//!   2-byte aligned where the C's are 4-byte aligned; the bytes a copy moves are the same.
//! - The `struct pf_osfp_entry` inside a `struct pf_osfp_ioctl` is [`PfOsfpIoctlEntry`], its
//!   list link a plain word (user space neither reads nor writes it); the anonymous `rate`
//!   member of the limiter ioctls is [`PfiocRate`].
//!
//! ## Redesign
//! - N8.0d: moved here from `bsd`'s `sys/bsd/net/pfvar.rs`, which re-exports them under LZ's
//!   path, so that the kernel's pf (N8.5) and `bsd`'s speak one ABI: the 21 structures `bsd`
//!   marked with a hand-written `unsafe impl AbiPod`, the five they embed (`struct
//!   pf_osfp_entry`'s image, `struct pfsync_state_scrub`, `_peer` and `_key`, the limiters'
//!   `rate`), the types `pf_osfp_t` and `pf_tcpopts_t`, the constants their members need (the
//!   name sizes, `PFR_DIR_*`, `PFR_OP_*`, the state and source limiter bounds) and 41 `DIOC*`
//!   numbers. Nothing was renamed and no size, offset or number changed. The 13 structures
//!   that hold `Cell`s or kernel objects (`PfAbi`) and their 34 `DIOC*` numbers stay in `bsd`
//!   until N8.5a types their payloads.
//! - The 21 `unsafe impl AbiPod` are `abi_pod!`, which proves at compile time that the listed
//!   fields tile each structure; the five embedded structures are `abi_pod!` too. Compile-time
//!   checks of every structure's size, alignment and field offsets and of the 41 numbers, the
//!   literals of the C header on LP64 (checked against it with clang; the three alignments
//!   above excepted, as the deviation says).

use crate::base::ioccom::{_io, _iow, _iowr};
use crate::base::syslimits::PATH_MAX;
use crate::base::types::{SaFamily, Time};
use crate::net::if_::IFNAMSIZ;
use crate::netinet::in_::InAddr;
use crate::netinet6::in6::In6Addr;

/// `struct pf_addr`: a 128-bit address, IPv4 in the first word. The union of `v4`, `v6`,
/// `addr8`, `addr16` and `addr32` is its 16 bytes; the views are methods. The bytes are in
/// network order, as in C, so `addr16(i)`/`addr32(i)` are the native-endian reading of the
/// bytes, exactly what the C's union members read. The C type is 4-byte aligned; this one is
/// byte aligned (so that the `__packed` `pfsync_state` may contain it and a header in an mbuf
/// may be read as one), and the structures that embed it name the holes the C alignment
/// leaves, which the `layout` test checks.
#[repr(C)]
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub struct PfAddr {
    /// `addr8`.
    pub addr8: [u8; 16],
}

crate::abi_pod!(PfAddr { addr8: [u8; 16] });

impl PfAddr {
    /// The all-zero address.
    pub const fn zeroed() -> Self {
        Self { addr8: [0; 16] }
    }

    /// `addr32[i]`.
    pub const fn addr32(&self, i: usize) -> u32 {
        let b = &self.addr8;
        u32::from_ne_bytes([b[4 * i], b[4 * i + 1], b[4 * i + 2], b[4 * i + 3]])
    }

    /// `addr32[i] = v`.
    pub fn set_addr32(&mut self, i: usize, v: u32) {
        self.addr8[4 * i..4 * i + 4].copy_from_slice(&v.to_ne_bytes());
    }

    /// `addr16[i]`.
    pub const fn addr16(&self, i: usize) -> u16 {
        let b = &self.addr8;
        u16::from_ne_bytes([b[2 * i], b[2 * i + 1]])
    }

    /// `addr16[i] = v`.
    pub fn set_addr16(&mut self, i: usize, v: u16) {
        self.addr8[2 * i..2 * i + 2].copy_from_slice(&v.to_ne_bytes());
    }

    /// `v4`: the IPv4 address in the first word.
    pub const fn v4(&self) -> InAddr {
        InAddr {
            s_addr: self.addr32(0),
        }
    }

    /// `v4 = a`.
    pub fn set_v4(&mut self, a: InAddr) {
        self.set_addr32(0, a.s_addr);
    }

    /// An address whose first word is `a` and the rest zero (`pf_addr` of an IPv4 address).
    pub fn from_v4(a: InAddr) -> Self {
        let mut p = Self::zeroed();
        p.set_v4(a);
        p
    }

    /// `v6`: the IPv6 address, all 16 bytes.
    pub const fn v6(&self) -> In6Addr {
        In6Addr::new(self.addr8)
    }

    /// `v6 = a`.
    pub fn set_v6(&mut self, a: In6Addr) {
        self.addr8 = a.s6_addr;
    }

    /// The `pf_addr` of an IPv6 address.
    pub const fn from_v6(a: In6Addr) -> Self {
        Self { addr8: a.s6_addr }
    }
}

/// `PF_TABLE_NAME_SIZE`.
pub const PF_TABLE_NAME_SIZE: usize = 32;

/// `pf_osfp_t`: a packed operating system description for fingerprinting.
pub type PfOsfp = u32;

/// `PF_OSFP_LEN`.
pub const PF_OSFP_LEN: usize = 32;

/// `pf_tcpopts_t`: packed TCP options.
pub type PfTcpopts = u64;

/// `struct pf_osfp_ioctl`: a fingerprint as `DIOCOSFPADD`/`DIOCOSFPGET` carry it.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct PfOsfpIoctl {
    /// `fp_os`.
    pub fp_os: PfOsfpIoctlEntry,
    /// `fp_tcpopts`: packed TCP options.
    pub fp_tcpopts: PfTcpopts,
    /// `fp_wsize`: TCP window size.
    pub fp_wsize: u16,
    /// `fp_psize`: `ip->ip_len`.
    pub fp_psize: u16,
    /// `fp_mss`: TCP MSS.
    pub fp_mss: u16,
    /// `fp_flags`.
    pub fp_flags: u16,
    /// `fp_optcnt`: TCP option count.
    pub fp_optcnt: u8,
    /// `fp_wscale`: TCP window scaling.
    pub fp_wscale: u8,
    /// `fp_ttl`: IPv4 TTL.
    pub fp_ttl: u8,
    /// A hole the C compiler leaves.
    pub _pad: u8,
    /// `fp_getnum`: `DIOCOSFPGET` number.
    pub fp_getnum: i32,
}

crate::abi_pod!(PfOsfpIoctl {
    fp_os: PfOsfpIoctlEntry,
    fp_tcpopts: PfTcpopts,
    fp_wsize: u16,
    fp_psize: u16,
    fp_mss: u16,
    fp_flags: u16,
    fp_optcnt: u8,
    fp_wscale: u8,
    fp_ttl: u8,
    _pad: u8,
    fp_getnum: i32,
});

/// The `struct pf_osfp_entry` inside a `struct pf_osfp_ioctl`: the same layout with the list
/// link as a plain word (user space neither reads nor writes it).
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct PfOsfpIoctlEntry {
    /// `fp_entry`.
    pub fp_entry: usize,
    /// `fp_os`.
    pub fp_os: PfOsfp,
    /// `fp_enflags`.
    pub fp_enflags: i32,
    /// `fp_class_nm`.
    pub fp_class_nm: [u8; PF_OSFP_LEN],
    /// `fp_version_nm`.
    pub fp_version_nm: [u8; PF_OSFP_LEN],
    /// `fp_subtype_nm`.
    pub fp_subtype_nm: [u8; PF_OSFP_LEN],
}

crate::abi_pod!(PfOsfpIoctlEntry {
    fp_entry: usize,
    fp_os: PfOsfp,
    fp_enflags: i32,
    fp_class_nm: [u8; PF_OSFP_LEN],
    fp_version_nm: [u8; PF_OSFP_LEN],
    fp_subtype_nm: [u8; PF_OSFP_LEN],
});

/// `PF_ANCHOR_NAME_SIZE`.
pub const PF_ANCHOR_NAME_SIZE: usize = 64;

/// `struct pfsync_state_scrub` (`__packed`).
#[repr(C, packed)]
#[derive(Clone, Copy, Default)]
pub struct PfsyncStateScrub {
    /// `pfss_flags`.
    pub pfss_flags: u16,
    /// `pfss_ttl`: stashed TTL.
    pub pfss_ttl: u8,
    /// `scrub_flag`.
    pub scrub_flag: u8,
    /// `pfss_ts_mod`: timestamp modulation.
    pub pfss_ts_mod: u32,
}

crate::abi_pod!(PfsyncStateScrub {
    pfss_flags: u16,
    pfss_ttl: u8,
    scrub_flag: u8,
    pfss_ts_mod: u32,
});

/// `struct pfsync_state_peer` (`__packed`): a state peer in network order.
#[repr(C, packed)]
#[derive(Clone, Copy, Default)]
pub struct PfsyncStatePeer {
    /// `scrub`: the state is scrubbed.
    pub scrub: PfsyncStateScrub,
    /// `seqlo`: max sequence number sent.
    pub seqlo: u32,
    /// `seqhi`: max the other end ACKd + win.
    pub seqhi: u32,
    /// `seqdiff`: sequence number modulator.
    pub seqdiff: u32,
    /// `max_win`: largest window (pre scaling).
    pub max_win: u16,
    /// `mss`: maximum segment size option.
    pub mss: u16,
    /// `state`: active state level.
    pub state: u8,
    /// `wscale`: window scaling factor.
    pub wscale: u8,
    /// `pad[6]`.
    pub pad: [u8; 6],
}

crate::abi_pod!(PfsyncStatePeer {
    scrub: PfsyncStateScrub,
    seqlo: u32,
    seqhi: u32,
    seqdiff: u32,
    max_win: u16,
    mss: u16,
    state: u8,
    wscale: u8,
    pad: [u8; 6],
});

/// `struct pfsync_state_key`.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct PfsyncStateKey {
    /// `addr[2]`.
    pub addr: [PfAddr; 2],
    /// `port[2]`.
    pub port: [u16; 2],
    /// `rdomain`.
    pub rdomain: u16,
    /// `af`.
    pub af: SaFamily,
    /// `pad`.
    pub pad: u8,
}

crate::abi_pod!(PfsyncStateKey {
    addr: [PfAddr; 2],
    port: [u16; 2],
    rdomain: u16,
    af: SaFamily,
    pad: u8,
});

/// `struct pfsync_state` (`__packed`): a state as pfsync(4) and `DIOCGETSTATE(S)` carry it.
#[repr(C, packed)]
#[derive(Clone, Copy, Default)]
pub struct PfsyncState {
    /// `id`.
    pub id: u64,
    /// `ifname`.
    pub ifname: [u8; IFNAMSIZ],
    /// `key[2]`.
    pub key: [PfsyncStateKey; 2],
    /// `src`.
    pub src: PfsyncStatePeer,
    /// `dst`.
    pub dst: PfsyncStatePeer,
    /// `rt_addr`.
    pub rt_addr: PfAddr,
    /// `rule`.
    pub rule: u32,
    /// `anchor`.
    pub anchor: u32,
    /// `nat_rule`.
    pub nat_rule: u32,
    /// `creation`.
    pub creation: u32,
    /// `expire`.
    pub expire: u32,
    /// `packets[2][2]`.
    pub packets: [[u32; 2]; 2],
    /// `bytes[2][2]`.
    pub bytes: [[u32; 2]; 2],
    /// `creatorid`.
    pub creatorid: u32,
    /// `rtableid[2]`.
    pub rtableid: [i32; 2],
    /// `max_mss`.
    pub max_mss: u16,
    /// `af`.
    pub af: SaFamily,
    /// `proto`.
    pub proto: u8,
    /// `direction`.
    pub direction: u8,
    /// `log`.
    pub log: u8,
    /// `rt`.
    pub rt: u8,
    /// `timeout`.
    pub timeout: u8,
    /// `sync_flags`.
    pub sync_flags: u8,
    /// `updates`.
    pub updates: u8,
    /// `min_ttl`.
    pub min_ttl: u8,
    /// `set_tos`.
    pub set_tos: u8,
    /// `state_flags`.
    pub state_flags: u16,
    /// `set_prio[2]`.
    pub set_prio: [u8; 2],
}

crate::abi_pod!(PfsyncState {
    id: u64,
    ifname: [u8; IFNAMSIZ],
    key: [PfsyncStateKey; 2],
    src: PfsyncStatePeer,
    dst: PfsyncStatePeer,
    rt_addr: PfAddr,
    rule: u32,
    anchor: u32,
    nat_rule: u32,
    creation: u32,
    expire: u32,
    packets: [[u32; 2]; 2],
    bytes: [[u32; 2]; 2],
    creatorid: u32,
    rtableid: [i32; 2],
    max_mss: u16,
    af: SaFamily,
    proto: u8,
    direction: u8,
    log: u8,
    rt: u8,
    timeout: u8,
    sync_flags: u8,
    updates: u8,
    min_ttl: u8,
    set_tos: u8,
    state_flags: u16,
    set_prio: [u8; 2],
});

/// `struct pfr_addr`: a table address as user space passes it.
#[repr(C)]
#[derive(Clone, Copy, Default, Debug)]
pub struct PfrAddr {
    /// `pfra_u`: `pfra_ip4addr` or `pfra_ip6addr`, 16 bytes.
    pub pfra_u: PfAddr,
    /// `pfra_ifname`.
    pub pfra_ifname: [u8; IFNAMSIZ],
    /// `pfra_states`.
    pub pfra_states: u32,
    /// `pfra_weight`.
    pub pfra_weight: u16,
    /// `pfra_af`.
    pub pfra_af: u8,
    /// `pfra_net`.
    pub pfra_net: u8,
    /// `pfra_not`.
    pub pfra_not: u8,
    /// `pfra_fback`.
    pub pfra_fback: u8,
    /// `pfra_type`.
    pub pfra_type: u8,
    /// `pad[7]`.
    pub pad: [u8; 7],
    /// A hole the C compiler leaves.
    pub _pad: [u8; 2],
}

crate::abi_pod!(PfrAddr {
    pfra_u: PfAddr,
    pfra_ifname: [u8; IFNAMSIZ],
    pfra_states: u32,
    pfra_weight: u16,
    pfra_af: u8,
    pfra_net: u8,
    pfra_not: u8,
    pfra_fback: u8,
    pfra_type: u8,
    pad: [u8; 7],
    _pad: [u8; 2],
});

impl PfrAddr {
    /// `pfra_ip4addr`.
    pub fn pfra_ip4addr(&self) -> InAddr {
        self.pfra_u.v4()
    }

    /// `pfra_ip6addr`.
    pub fn pfra_ip6addr(&self) -> In6Addr {
        self.pfra_u.v6()
    }
}

/// `PFR_DIR_IN`.
pub const PFR_DIR_IN: usize = 0;
/// `PFR_DIR_OUT`.
pub const PFR_DIR_OUT: usize = 1;
/// `PFR_DIR_MAX`.
pub const PFR_DIR_MAX: usize = 2;
/// `PFR_OP_BLOCK`.
pub const PFR_OP_BLOCK: usize = 0;
/// `PFR_OP_MATCH`.
pub const PFR_OP_MATCH: usize = 1;
/// `PFR_OP_PASS`.
pub const PFR_OP_PASS: usize = 2;
/// `PFR_OP_ADDR_MAX`.
pub const PFR_OP_ADDR_MAX: usize = 3;
/// `PFR_OP_TABLE_MAX`.
pub const PFR_OP_TABLE_MAX: usize = 4;
/// `PFR_OP_XPASS`.
pub const PFR_OP_XPASS: usize = PFR_OP_ADDR_MAX;

/// `struct pfr_astats`: an address with its counters.
#[repr(C)]
#[derive(Clone, Copy, Default, Debug)]
pub struct PfrAstats {
    /// `pfras_a`.
    pub pfras_a: PfrAddr,
    /// A hole the C compiler leaves.
    pub _pad: [u8; 4],
    /// `pfras_packets[PFR_DIR_MAX][PFR_OP_ADDR_MAX]`.
    pub pfras_packets: [[u64; PFR_OP_ADDR_MAX]; PFR_DIR_MAX],
    /// `pfras_bytes[PFR_DIR_MAX][PFR_OP_ADDR_MAX]`.
    pub pfras_bytes: [[u64; PFR_OP_ADDR_MAX]; PFR_DIR_MAX],
    /// `pfras_tzero`.
    pub pfras_tzero: Time,
}

crate::abi_pod!(PfrAstats {
    pfras_a: PfrAddr,
    _pad: [u8; 4],
    pfras_packets: [[u64; PFR_OP_ADDR_MAX]; PFR_DIR_MAX],
    pfras_bytes: [[u64; PFR_OP_ADDR_MAX]; PFR_DIR_MAX],
    pfras_tzero: Time,
});

/// `struct pfioc_natlook`.
#[repr(C)]
#[derive(Clone, Copy, Default, Debug)]
pub struct PfiocNatlook {
    /// `saddr`.
    pub saddr: PfAddr,
    /// `daddr`.
    pub daddr: PfAddr,
    /// `rsaddr`.
    pub rsaddr: PfAddr,
    /// `rdaddr`.
    pub rdaddr: PfAddr,
    /// `rdomain`.
    pub rdomain: u16,
    /// `rrdomain`.
    pub rrdomain: u16,
    /// `sport`.
    pub sport: u16,
    /// `dport`.
    pub dport: u16,
    /// `rsport`.
    pub rsport: u16,
    /// `rdport`.
    pub rdport: u16,
    /// `af`.
    pub af: SaFamily,
    /// `proto`.
    pub proto: u8,
    /// `direction`.
    pub direction: u8,
    /// A hole the C compiler leaves.
    pub _pad: u8,
}

crate::abi_pod!(PfiocNatlook {
    saddr: PfAddr,
    daddr: PfAddr,
    rsaddr: PfAddr,
    rdaddr: PfAddr,
    rdomain: u16,
    rrdomain: u16,
    sport: u16,
    dport: u16,
    rsport: u16,
    rdport: u16,
    af: SaFamily,
    proto: u8,
    direction: u8,
    _pad: u8,
});

/// `struct pfioc_state`.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct PfiocState {
    /// `state`.
    pub state: PfsyncState,
}

crate::abi_pod!(PfiocState { state: PfsyncState });

/// `struct pfioc_states`.
#[repr(C)]
#[derive(Clone, Copy, Default, Debug)]
pub struct PfiocStates {
    /// `ps_len`.
    pub ps_len: usize,
    /// `ps_buf` / `ps_states`: a user address.
    pub ps_buf: usize,
}

crate::abi_pod!(PfiocStates {
    ps_len: usize,
    ps_buf: usize,
});

/// `struct pfioc_src_nodes`.
#[repr(C)]
#[derive(Clone, Copy, Default, Debug)]
pub struct PfiocSrcNodes {
    /// `psn_len`.
    pub psn_len: usize,
    /// `psn_buf` / `psn_src_nodes`: a user address.
    pub psn_buf: usize,
}

crate::abi_pod!(PfiocSrcNodes {
    psn_len: usize,
    psn_buf: usize,
});

/// `struct pfioc_tm`.
#[repr(C)]
#[derive(Clone, Copy, Default, Debug)]
pub struct PfiocTm {
    /// `timeout`.
    pub timeout: i32,
    /// `seconds`.
    pub seconds: i32,
}

crate::abi_pod!(PfiocTm {
    timeout: i32,
    seconds: i32,
});

/// `struct pfioc_limit`.
#[repr(C)]
#[derive(Clone, Copy, Default, Debug)]
pub struct PfiocLimit {
    /// `index`.
    pub index: i32,
    /// `limit`.
    pub limit: u32,
}

crate::abi_pod!(PfiocLimit {
    index: i32,
    limit: u32,
});

/// `struct pfioc_ruleset`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct PfiocRuleset {
    /// `nr`.
    pub nr: u32,
    /// `path`.
    pub path: [u8; PATH_MAX],
    /// `name`.
    pub name: [u8; PF_ANCHOR_NAME_SIZE],
}

crate::abi_pod!(PfiocRuleset {
    nr: u32,
    path: [u8; PATH_MAX],
    name: [u8; PF_ANCHOR_NAME_SIZE],
});

/// `struct pfioc_trans`.
#[repr(C)]
#[derive(Clone, Copy, Default, Debug)]
pub struct PfiocTrans {
    /// `size`: number of elements.
    pub size: i32,
    /// `esize`: size of each element in bytes.
    pub esize: i32,
    /// `array`: a user address of `size` `struct pfioc_trans_e`.
    pub array: usize,
}

crate::abi_pod!(PfiocTrans {
    size: i32,
    esize: i32,
    array: usize,
});

/// `struct pfioc_trans_e`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct PfiocTransE {
    /// `type`: `PF_TRANS_*`.
    pub type_: i32,
    /// `anchor`.
    pub anchor: [u8; PATH_MAX],
    /// `ticket`.
    pub ticket: u32,
}

crate::abi_pod!(PfiocTransE {
    type_: i32,
    anchor: [u8; PATH_MAX],
    ticket: u32,
});

/// `struct pfioc_iface`.
#[repr(C)]
#[derive(Clone, Copy, Default, Debug)]
pub struct PfiocIface {
    /// `pfiio_name`.
    pub pfiio_name: [u8; IFNAMSIZ],
    /// `pfiio_buffer`: a user address.
    pub pfiio_buffer: usize,
    /// `pfiio_esize`.
    pub pfiio_esize: i32,
    /// `pfiio_size`.
    pub pfiio_size: i32,
    /// `pfiio_nzero`.
    pub pfiio_nzero: i32,
    /// `pfiio_flags`.
    pub pfiio_flags: i32,
}

crate::abi_pod!(PfiocIface {
    pfiio_name: [u8; IFNAMSIZ],
    pfiio_buffer: usize,
    pfiio_esize: i32,
    pfiio_size: i32,
    pfiio_nzero: i32,
    pfiio_flags: i32,
});

/// `struct pfioc_synflwats`.
#[repr(C)]
#[derive(Clone, Copy, Default, Debug)]
pub struct PfiocSynflwats {
    /// `hiwat`.
    pub hiwat: u32,
    /// `lowat`.
    pub lowat: u32,
}

crate::abi_pod!(PfiocSynflwats {
    hiwat: u32,
    lowat: u32,
});

/// `PF_STATELIM_NAME_LEN`: kstat istr.
pub const PF_STATELIM_NAME_LEN: usize = 16;
/// `PF_STATELIM_DESCR_LEN`.
pub const PF_STATELIM_DESCR_LEN: usize = 64;
/// `PF_STATELIM_ID_NONE`.
pub const PF_STATELIM_ID_NONE: u32 = 0;
/// `PF_STATELIM_ID_MIN`.
pub const PF_STATELIM_ID_MIN: u32 = 1;
/// `PF_STATELIM_ID_MAX`: fits in pf_state's uint8_t.
pub const PF_STATELIM_ID_MAX: u32 = 255;
/// `PF_STATELIM_LIMIT_MIN`.
pub const PF_STATELIM_LIMIT_MIN: u32 = 1;
/// `PF_STATELIM_LIMIT_MAX`: pf is pretty scalable.
pub const PF_STATELIM_LIMIT_MAX: u32 = 1 << 24;

/// The `rate` member of the limiter ioctls.
#[repr(C)]
#[derive(Clone, Copy, Default, Debug)]
pub struct PfiocRate {
    /// `limit`.
    pub limit: u32,
    /// `seconds`.
    pub seconds: u32,
}

crate::abi_pod!(PfiocRate {
    limit: u32,
    seconds: u32,
});

/// `struct pfioc_statelim`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct PfiocStatelim {
    /// `ticket`.
    pub ticket: u32,
    /// `name`.
    pub name: [u8; PF_STATELIM_NAME_LEN],
    /// `id`.
    pub id: u32,
    /// `limit`: limit on the total number of states.
    pub limit: u32,
    /// `rate`: rate limit on the creation of states.
    pub rate: PfiocRate,
    /// `description`.
    pub description: [u8; PF_STATELIM_DESCR_LEN],
    /// `inuse`: gauge (kernel state for GET ioctls).
    pub inuse: u32,
    /// `admitted`: counter.
    pub admitted: u64,
    /// `hardlimited`: counter.
    pub hardlimited: u64,
    /// `ratelimited`: counter.
    pub ratelimited: u64,
}

crate::abi_pod!(PfiocStatelim {
    ticket: u32,
    name: [u8; PF_STATELIM_NAME_LEN],
    id: u32,
    limit: u32,
    rate: PfiocRate,
    description: [u8; PF_STATELIM_DESCR_LEN],
    inuse: u32,
    admitted: u64,
    hardlimited: u64,
    ratelimited: u64,
});

/// `PF_SOURCELIM_NAME_LEN`: kstat istr.
pub const PF_SOURCELIM_NAME_LEN: usize = 16;
/// `PF_SOURCELIM_DESCR_LEN`.
pub const PF_SOURCELIM_DESCR_LEN: usize = 64;
/// `PF_SOURCELIM_ID_NONE`.
pub const PF_SOURCELIM_ID_NONE: u32 = 0;
/// `PF_SOURCELIM_ID_MIN`.
pub const PF_SOURCELIM_ID_MIN: u32 = 1;
/// `PF_SOURCELIM_ID_MAX`: fits in pf_state's uint8_t.
pub const PF_SOURCELIM_ID_MAX: u32 = 255;

/// `struct pfioc_sourcelim`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct PfiocSourcelim {
    /// `ticket`.
    pub ticket: u32,
    /// `name`.
    pub name: [u8; PF_SOURCELIM_NAME_LEN],
    /// `id`.
    pub id: u32,
    /// `entries`: limit on the total number of address entries.
    pub entries: u32,
    /// `limit`: limit on the number of states per address entry.
    pub limit: u32,
    /// `rate`: rate limit on the creation of states by an address entry.
    pub rate: PfiocRate,
    /// `overload_tblname`: when the number of states on an entry exceeds hwm, add the address
    /// to this table; when it goes below lwm, remove it.
    pub overload_tblname: [u8; PF_TABLE_NAME_SIZE],
    /// `overload_hwm`.
    pub overload_hwm: u32,
    /// `overload_lwm`.
    pub overload_lwm: u32,
    /// `inet_prefix`: mask addresses before they're used for entries.
    pub inet_prefix: u32,
    /// `inet6_prefix`.
    pub inet6_prefix: u32,
    /// `description`.
    pub description: [u8; PF_SOURCELIM_DESCR_LEN],
    /// `nentries`: gauge.
    pub nentries: u32,
    /// `inuse`: gauge.
    pub inuse: u32,
    /// `addrallocs`: counter.
    pub addrallocs: u64,
    /// `addrnomem`: counter.
    pub addrnomem: u64,
    /// `admitted`: counter.
    pub admitted: u64,
    /// `addrlimited`: counter.
    pub addrlimited: u64,
    /// `hardlimited`: counter.
    pub hardlimited: u64,
    /// `ratelimited`: counter.
    pub ratelimited: u64,
}

crate::abi_pod!(PfiocSourcelim {
    ticket: u32,
    name: [u8; PF_SOURCELIM_NAME_LEN],
    id: u32,
    entries: u32,
    limit: u32,
    rate: PfiocRate,
    overload_tblname: [u8; PF_TABLE_NAME_SIZE],
    overload_hwm: u32,
    overload_lwm: u32,
    inet_prefix: u32,
    inet6_prefix: u32,
    description: [u8; PF_SOURCELIM_DESCR_LEN],
    nentries: u32,
    inuse: u32,
    addrallocs: u64,
    addrnomem: u64,
    admitted: u64,
    addrlimited: u64,
    hardlimited: u64,
    ratelimited: u64,
});

/// `struct pfioc_source_entry`.
#[repr(C)]
#[derive(Clone, Copy, Default, Debug)]
pub struct PfiocSourceEntry {
    /// `af`.
    pub af: SaFamily,
    /// A hole the C compiler leaves.
    pub _pad0: [u8; 3],
    /// `rdomain`.
    pub rdomain: u32,
    /// `addr`.
    pub addr: PfAddr,
    /// `inuse`: gauge.
    pub inuse: u32,
    /// A hole the C compiler leaves.
    pub _pad1: [u8; 4],
    /// `admitted`: counter.
    pub admitted: u64,
    /// `hardlimited`: counter.
    pub hardlimited: u64,
    /// `ratelimited`: counter.
    pub ratelimited: u64,
}

crate::abi_pod!(PfiocSourceEntry {
    af: SaFamily,
    _pad0: [u8; 3],
    rdomain: u32,
    addr: PfAddr,
    inuse: u32,
    _pad1: [u8; 4],
    admitted: u64,
    hardlimited: u64,
    ratelimited: u64,
});

/// `struct pfioc_source`.
#[repr(C)]
#[derive(Clone, Copy, Default, Debug)]
pub struct PfiocSource {
    /// `name`.
    pub name: [u8; PF_SOURCELIM_NAME_LEN],
    /// `id`.
    pub id: u32,
    /// `inet_prefix`: copied from the parent source limiter.
    pub inet_prefix: u32,
    /// `inet6_prefix`.
    pub inet6_prefix: u32,
    /// `limit`.
    pub limit: u32,
    /// `entry_size`: `sizeof(struct pfioc_source_entry)`.
    pub entry_size: usize,
    /// `key`: a user address.
    pub key: usize,
    /// `entries`: a user address.
    pub entries: usize,
    /// `entrieslen`: bytes.
    pub entrieslen: usize,
}

crate::abi_pod!(PfiocSource {
    name: [u8; PF_SOURCELIM_NAME_LEN],
    id: u32,
    inet_prefix: u32,
    inet6_prefix: u32,
    limit: u32,
    entry_size: usize,
    key: usize,
    entries: usize,
    entrieslen: usize,
});

/// `struct pfioc_source_kill`.
#[repr(C)]
#[derive(Clone, Copy, Default, Debug)]
pub struct PfiocSourceKill {
    /// `name`.
    pub name: [u8; PF_SOURCELIM_NAME_LEN],
    /// `id`.
    pub id: u32,
    /// `rdomain`.
    pub rdomain: u32,
    /// `af`.
    pub af: SaFamily,
    /// A hole the C compiler leaves.
    pub _pad: [u8; 3],
    /// `addr`.
    pub addr: PfAddr,
    /// `rmstates`: kill the states too?
    pub rmstates: u32,
}

crate::abi_pod!(PfiocSourceKill {
    name: [u8; PF_SOURCELIM_NAME_LEN],
    id: u32,
    rdomain: u32,
    af: SaFamily,
    _pad: [u8; 3],
    addr: PfAddr,
    rmstates: u32,
});

/// `_IO('D', n)`.
const fn dio(n: u8) -> u64 {
    _io(b'D', n)
}

/// `_IOWR('D', n, T)`.
const fn diowr<T>(n: u8) -> u64 {
    _iowr::<T>(b'D', n)
}

/// `_IOW('D', n, T)`.
const fn diow<T>(n: u8) -> u64 {
    _iow::<T>(b'D', n)
}

/// `DIOCSTART`.
pub const DIOCSTART: u64 = dio(1);

/// `DIOCSTOP`.
pub const DIOCSTOP: u64 = dio(2);

/// `DIOCGETSTATE`.
pub const DIOCGETSTATE: u64 = diowr::<PfiocState>(19);

/// `DIOCSETSTATUSIF`.
pub const DIOCSETSTATUSIF: u64 = diowr::<PfiocIface>(20);

/// `DIOCCLRSTATUS`.
pub const DIOCCLRSTATUS: u64 = diowr::<PfiocIface>(22);

/// `DIOCNATLOOK`.
pub const DIOCNATLOOK: u64 = diowr::<PfiocNatlook>(23);

/// `DIOCSETDEBUG`.
pub const DIOCSETDEBUG: u64 = diowr::<u32>(24);

/// `DIOCGETSTATES`.
pub const DIOCGETSTATES: u64 = diowr::<PfiocStates>(25);

/// `DIOCSETTIMEOUT`.
pub const DIOCSETTIMEOUT: u64 = diowr::<PfiocTm>(29);

/// `DIOCGETTIMEOUT`.
pub const DIOCGETTIMEOUT: u64 = diowr::<PfiocTm>(30);

/// `DIOCADDSTATE`.
pub const DIOCADDSTATE: u64 = diowr::<PfiocState>(37);

/// `DIOCGETLIMIT`.
pub const DIOCGETLIMIT: u64 = diowr::<PfiocLimit>(39);

/// `DIOCSETLIMIT`.
pub const DIOCSETLIMIT: u64 = diowr::<PfiocLimit>(40);

/// `DIOCGETRULESETS`.
pub const DIOCGETRULESETS: u64 = diowr::<PfiocRuleset>(58);

/// `DIOCGETRULESET`.
pub const DIOCGETRULESET: u64 = diowr::<PfiocRuleset>(59);

/// `DIOCOSFPFLUSH`.
pub const DIOCOSFPFLUSH: u64 = dio(78);

/// `DIOCOSFPADD`.
pub const DIOCOSFPADD: u64 = diowr::<PfOsfpIoctl>(79);

/// `DIOCOSFPGET`.
pub const DIOCOSFPGET: u64 = diowr::<PfOsfpIoctl>(80);

/// `DIOCXBEGIN`.
pub const DIOCXBEGIN: u64 = diowr::<PfiocTrans>(81);

/// `DIOCXCOMMIT`.
pub const DIOCXCOMMIT: u64 = diowr::<PfiocTrans>(82);

/// `DIOCXROLLBACK`.
pub const DIOCXROLLBACK: u64 = diowr::<PfiocTrans>(83);

/// `DIOCGETSRCNODES`.
pub const DIOCGETSRCNODES: u64 = diowr::<PfiocSrcNodes>(84);

/// `DIOCCLRSRCNODES`.
pub const DIOCCLRSRCNODES: u64 = dio(85);

/// `DIOCSETHOSTID`.
pub const DIOCSETHOSTID: u64 = diowr::<u32>(86);

/// `DIOCIGETIFACES`.
pub const DIOCIGETIFACES: u64 = diowr::<PfiocIface>(87);

/// `DIOCSETIFFLAG`.
pub const DIOCSETIFFLAG: u64 = diowr::<PfiocIface>(89);

/// `DIOCCLRIFFLAG`.
pub const DIOCCLRIFFLAG: u64 = diowr::<PfiocIface>(90);

/// `DIOCSETREASS`.
pub const DIOCSETREASS: u64 = diowr::<u32>(92);

/// `DIOCSETSYNFLWATS`.
pub const DIOCSETSYNFLWATS: u64 = diowr::<PfiocSynflwats>(97);

/// `DIOCSETSYNCOOKIES`.
pub const DIOCSETSYNCOOKIES: u64 = diowr::<u8>(98);

/// `DIOCGETSYNFLWATS`.
pub const DIOCGETSYNFLWATS: u64 = diowr::<PfiocSynflwats>(99);

/// `DIOCXEND`.
pub const DIOCXEND: u64 = diowr::<u32>(100);

/// `DIOCADDSTATELIM`.
pub const DIOCADDSTATELIM: u64 = diow::<PfiocStatelim>(101);

/// `DIOCADDSOURCELIM`.
pub const DIOCADDSOURCELIM: u64 = diow::<PfiocSourcelim>(102);

/// `DIOCGETSTATELIM`.
pub const DIOCGETSTATELIM: u64 = diowr::<PfiocStatelim>(103);

/// `DIOCGETSOURCELIM`.
pub const DIOCGETSOURCELIM: u64 = diowr::<PfiocSourcelim>(104);

/// `DIOCGETSOURCE`.
pub const DIOCGETSOURCE: u64 = diowr::<PfiocSource>(105);

/// `DIOCGETNSTATELIM`.
pub const DIOCGETNSTATELIM: u64 = diowr::<PfiocStatelim>(106);

/// `DIOCGETNSOURCELIM`.
pub const DIOCGETNSOURCELIM: u64 = diowr::<PfiocSourcelim>(107);

/// `DIOCGETNSOURCE`.
pub const DIOCGETNSOURCE: u64 = diowr::<PfiocSource>(108);

/// `DIOCCLRSOURCE`.
pub const DIOCCLRSOURCE: u64 = diowr::<PfiocSourceKill>(109);

// The layouts of `<net/pfvar.h>`'s plain structures on LP64 (amd64 and arm64 alike; the C's
// alignment of `struct pf_addr`, `struct pfsync_state_key` and `struct pfioc_natlook` is 4, see
// the deviations), and the `DIOC*` numbers.
const _: () = {
    use core::mem::{align_of, offset_of, size_of};

    assert!(size_of::<PfAddr>() == 16 && align_of::<PfAddr>() == 1);
    assert!(offset_of!(PfAddr, addr8) == 0);

    assert!(size_of::<PfOsfpIoctl>() == 136 && align_of::<PfOsfpIoctl>() == 8);
    assert!(offset_of!(PfOsfpIoctl, fp_os) == 0);
    assert!(offset_of!(PfOsfpIoctl, fp_tcpopts) == 112);
    assert!(offset_of!(PfOsfpIoctl, fp_wsize) == 120);
    assert!(offset_of!(PfOsfpIoctl, fp_psize) == 122);
    assert!(offset_of!(PfOsfpIoctl, fp_mss) == 124);
    assert!(offset_of!(PfOsfpIoctl, fp_flags) == 126);
    assert!(offset_of!(PfOsfpIoctl, fp_optcnt) == 128);
    assert!(offset_of!(PfOsfpIoctl, fp_wscale) == 129);
    assert!(offset_of!(PfOsfpIoctl, fp_ttl) == 130);
    assert!(offset_of!(PfOsfpIoctl, _pad) == 131);
    assert!(offset_of!(PfOsfpIoctl, fp_getnum) == 132);

    assert!(size_of::<PfOsfpIoctlEntry>() == 112 && align_of::<PfOsfpIoctlEntry>() == 8);
    assert!(offset_of!(PfOsfpIoctlEntry, fp_entry) == 0);
    assert!(offset_of!(PfOsfpIoctlEntry, fp_os) == 8);
    assert!(offset_of!(PfOsfpIoctlEntry, fp_enflags) == 12);
    assert!(offset_of!(PfOsfpIoctlEntry, fp_class_nm) == 16);
    assert!(offset_of!(PfOsfpIoctlEntry, fp_version_nm) == 48);
    assert!(offset_of!(PfOsfpIoctlEntry, fp_subtype_nm) == 80);

    assert!(size_of::<PfsyncStateScrub>() == 8 && align_of::<PfsyncStateScrub>() == 1);
    assert!(offset_of!(PfsyncStateScrub, pfss_flags) == 0);
    assert!(offset_of!(PfsyncStateScrub, pfss_ttl) == 2);
    assert!(offset_of!(PfsyncStateScrub, scrub_flag) == 3);
    assert!(offset_of!(PfsyncStateScrub, pfss_ts_mod) == 4);

    assert!(size_of::<PfsyncStatePeer>() == 32 && align_of::<PfsyncStatePeer>() == 1);
    assert!(offset_of!(PfsyncStatePeer, scrub) == 0);
    assert!(offset_of!(PfsyncStatePeer, seqlo) == 8);
    assert!(offset_of!(PfsyncStatePeer, seqhi) == 12);
    assert!(offset_of!(PfsyncStatePeer, seqdiff) == 16);
    assert!(offset_of!(PfsyncStatePeer, max_win) == 20);
    assert!(offset_of!(PfsyncStatePeer, mss) == 22);
    assert!(offset_of!(PfsyncStatePeer, state) == 24);
    assert!(offset_of!(PfsyncStatePeer, wscale) == 25);
    assert!(offset_of!(PfsyncStatePeer, pad) == 26);

    assert!(size_of::<PfsyncStateKey>() == 40 && align_of::<PfsyncStateKey>() == 2);
    assert!(offset_of!(PfsyncStateKey, addr) == 0);
    assert!(offset_of!(PfsyncStateKey, port) == 32);
    assert!(offset_of!(PfsyncStateKey, rdomain) == 36);
    assert!(offset_of!(PfsyncStateKey, af) == 38);
    assert!(offset_of!(PfsyncStateKey, pad) == 39);

    assert!(size_of::<PfsyncState>() == 264 && align_of::<PfsyncState>() == 1);
    assert!(offset_of!(PfsyncState, id) == 0);
    assert!(offset_of!(PfsyncState, ifname) == 8);
    assert!(offset_of!(PfsyncState, key) == 24);
    assert!(offset_of!(PfsyncState, src) == 104);
    assert!(offset_of!(PfsyncState, dst) == 136);
    assert!(offset_of!(PfsyncState, rt_addr) == 168);
    assert!(offset_of!(PfsyncState, rule) == 184);
    assert!(offset_of!(PfsyncState, anchor) == 188);
    assert!(offset_of!(PfsyncState, nat_rule) == 192);
    assert!(offset_of!(PfsyncState, creation) == 196);
    assert!(offset_of!(PfsyncState, expire) == 200);
    assert!(offset_of!(PfsyncState, packets) == 204);
    assert!(offset_of!(PfsyncState, bytes) == 220);
    assert!(offset_of!(PfsyncState, creatorid) == 236);
    assert!(offset_of!(PfsyncState, rtableid) == 240);
    assert!(offset_of!(PfsyncState, max_mss) == 248);
    assert!(offset_of!(PfsyncState, af) == 250);
    assert!(offset_of!(PfsyncState, proto) == 251);
    assert!(offset_of!(PfsyncState, direction) == 252);
    assert!(offset_of!(PfsyncState, log) == 253);
    assert!(offset_of!(PfsyncState, rt) == 254);
    assert!(offset_of!(PfsyncState, timeout) == 255);
    assert!(offset_of!(PfsyncState, sync_flags) == 256);
    assert!(offset_of!(PfsyncState, updates) == 257);
    assert!(offset_of!(PfsyncState, min_ttl) == 258);
    assert!(offset_of!(PfsyncState, set_tos) == 259);
    assert!(offset_of!(PfsyncState, state_flags) == 260);
    assert!(offset_of!(PfsyncState, set_prio) == 262);

    assert!(size_of::<PfrAddr>() == 52 && align_of::<PfrAddr>() == 4);
    assert!(offset_of!(PfrAddr, pfra_u) == 0);
    assert!(offset_of!(PfrAddr, pfra_ifname) == 16);
    assert!(offset_of!(PfrAddr, pfra_states) == 32);
    assert!(offset_of!(PfrAddr, pfra_weight) == 36);
    assert!(offset_of!(PfrAddr, pfra_af) == 38);
    assert!(offset_of!(PfrAddr, pfra_net) == 39);
    assert!(offset_of!(PfrAddr, pfra_not) == 40);
    assert!(offset_of!(PfrAddr, pfra_fback) == 41);
    assert!(offset_of!(PfrAddr, pfra_type) == 42);
    assert!(offset_of!(PfrAddr, pad) == 43);
    assert!(offset_of!(PfrAddr, _pad) == 50);

    assert!(size_of::<PfrAstats>() == 160 && align_of::<PfrAstats>() == 8);
    assert!(offset_of!(PfrAstats, pfras_a) == 0);
    assert!(offset_of!(PfrAstats, _pad) == 52);
    assert!(offset_of!(PfrAstats, pfras_packets) == 56);
    assert!(offset_of!(PfrAstats, pfras_bytes) == 104);
    assert!(offset_of!(PfrAstats, pfras_tzero) == 152);

    assert!(size_of::<PfiocNatlook>() == 80 && align_of::<PfiocNatlook>() == 2);
    assert!(offset_of!(PfiocNatlook, saddr) == 0);
    assert!(offset_of!(PfiocNatlook, daddr) == 16);
    assert!(offset_of!(PfiocNatlook, rsaddr) == 32);
    assert!(offset_of!(PfiocNatlook, rdaddr) == 48);
    assert!(offset_of!(PfiocNatlook, rdomain) == 64);
    assert!(offset_of!(PfiocNatlook, rrdomain) == 66);
    assert!(offset_of!(PfiocNatlook, sport) == 68);
    assert!(offset_of!(PfiocNatlook, dport) == 70);
    assert!(offset_of!(PfiocNatlook, rsport) == 72);
    assert!(offset_of!(PfiocNatlook, rdport) == 74);
    assert!(offset_of!(PfiocNatlook, af) == 76);
    assert!(offset_of!(PfiocNatlook, proto) == 77);
    assert!(offset_of!(PfiocNatlook, direction) == 78);
    assert!(offset_of!(PfiocNatlook, _pad) == 79);

    assert!(size_of::<PfiocState>() == 264 && align_of::<PfiocState>() == 1);
    assert!(offset_of!(PfiocState, state) == 0);

    assert!(size_of::<PfiocStates>() == 16 && align_of::<PfiocStates>() == 8);
    assert!(offset_of!(PfiocStates, ps_len) == 0);
    assert!(offset_of!(PfiocStates, ps_buf) == 8);

    assert!(size_of::<PfiocSrcNodes>() == 16 && align_of::<PfiocSrcNodes>() == 8);
    assert!(offset_of!(PfiocSrcNodes, psn_len) == 0);
    assert!(offset_of!(PfiocSrcNodes, psn_buf) == 8);

    assert!(size_of::<PfiocTm>() == 8 && align_of::<PfiocTm>() == 4);
    assert!(offset_of!(PfiocTm, timeout) == 0);
    assert!(offset_of!(PfiocTm, seconds) == 4);

    assert!(size_of::<PfiocLimit>() == 8 && align_of::<PfiocLimit>() == 4);
    assert!(offset_of!(PfiocLimit, index) == 0);
    assert!(offset_of!(PfiocLimit, limit) == 4);

    assert!(size_of::<PfiocRuleset>() == 1092 && align_of::<PfiocRuleset>() == 4);
    assert!(offset_of!(PfiocRuleset, nr) == 0);
    assert!(offset_of!(PfiocRuleset, path) == 4);
    assert!(offset_of!(PfiocRuleset, name) == 1028);

    assert!(size_of::<PfiocTrans>() == 16 && align_of::<PfiocTrans>() == 8);
    assert!(offset_of!(PfiocTrans, size) == 0);
    assert!(offset_of!(PfiocTrans, esize) == 4);
    assert!(offset_of!(PfiocTrans, array) == 8);

    assert!(size_of::<PfiocTransE>() == 1032 && align_of::<PfiocTransE>() == 4);
    assert!(offset_of!(PfiocTransE, type_) == 0);
    assert!(offset_of!(PfiocTransE, anchor) == 4);
    assert!(offset_of!(PfiocTransE, ticket) == 1028);

    assert!(size_of::<PfiocIface>() == 40 && align_of::<PfiocIface>() == 8);
    assert!(offset_of!(PfiocIface, pfiio_name) == 0);
    assert!(offset_of!(PfiocIface, pfiio_buffer) == 16);
    assert!(offset_of!(PfiocIface, pfiio_esize) == 24);
    assert!(offset_of!(PfiocIface, pfiio_size) == 28);
    assert!(offset_of!(PfiocIface, pfiio_nzero) == 32);
    assert!(offset_of!(PfiocIface, pfiio_flags) == 36);

    assert!(size_of::<PfiocSynflwats>() == 8 && align_of::<PfiocSynflwats>() == 4);
    assert!(offset_of!(PfiocSynflwats, hiwat) == 0);
    assert!(offset_of!(PfiocSynflwats, lowat) == 4);

    assert!(size_of::<PfiocRate>() == 8 && align_of::<PfiocRate>() == 4);
    assert!(offset_of!(PfiocRate, limit) == 0);
    assert!(offset_of!(PfiocRate, seconds) == 4);

    assert!(size_of::<PfiocStatelim>() == 128 && align_of::<PfiocStatelim>() == 8);
    assert!(offset_of!(PfiocStatelim, ticket) == 0);
    assert!(offset_of!(PfiocStatelim, name) == 4);
    assert!(offset_of!(PfiocStatelim, id) == 20);
    assert!(offset_of!(PfiocStatelim, limit) == 24);
    assert!(offset_of!(PfiocStatelim, rate) == 28);
    assert!(offset_of!(PfiocStatelim, description) == 36);
    assert!(offset_of!(PfiocStatelim, inuse) == 100);
    assert!(offset_of!(PfiocStatelim, admitted) == 104);
    assert!(offset_of!(PfiocStatelim, hardlimited) == 112);
    assert!(offset_of!(PfiocStatelim, ratelimited) == 120);

    assert!(size_of::<PfiocSourcelim>() == 208 && align_of::<PfiocSourcelim>() == 8);
    assert!(offset_of!(PfiocSourcelim, ticket) == 0);
    assert!(offset_of!(PfiocSourcelim, name) == 4);
    assert!(offset_of!(PfiocSourcelim, id) == 20);
    assert!(offset_of!(PfiocSourcelim, entries) == 24);
    assert!(offset_of!(PfiocSourcelim, limit) == 28);
    assert!(offset_of!(PfiocSourcelim, rate) == 32);
    assert!(offset_of!(PfiocSourcelim, overload_tblname) == 40);
    assert!(offset_of!(PfiocSourcelim, overload_hwm) == 72);
    assert!(offset_of!(PfiocSourcelim, overload_lwm) == 76);
    assert!(offset_of!(PfiocSourcelim, inet_prefix) == 80);
    assert!(offset_of!(PfiocSourcelim, inet6_prefix) == 84);
    assert!(offset_of!(PfiocSourcelim, description) == 88);
    assert!(offset_of!(PfiocSourcelim, nentries) == 152);
    assert!(offset_of!(PfiocSourcelim, inuse) == 156);
    assert!(offset_of!(PfiocSourcelim, addrallocs) == 160);
    assert!(offset_of!(PfiocSourcelim, addrnomem) == 168);
    assert!(offset_of!(PfiocSourcelim, admitted) == 176);
    assert!(offset_of!(PfiocSourcelim, addrlimited) == 184);
    assert!(offset_of!(PfiocSourcelim, hardlimited) == 192);
    assert!(offset_of!(PfiocSourcelim, ratelimited) == 200);

    assert!(size_of::<PfiocSourceEntry>() == 56 && align_of::<PfiocSourceEntry>() == 8);
    assert!(offset_of!(PfiocSourceEntry, af) == 0);
    assert!(offset_of!(PfiocSourceEntry, _pad0) == 1);
    assert!(offset_of!(PfiocSourceEntry, rdomain) == 4);
    assert!(offset_of!(PfiocSourceEntry, addr) == 8);
    assert!(offset_of!(PfiocSourceEntry, inuse) == 24);
    assert!(offset_of!(PfiocSourceEntry, _pad1) == 28);
    assert!(offset_of!(PfiocSourceEntry, admitted) == 32);
    assert!(offset_of!(PfiocSourceEntry, hardlimited) == 40);
    assert!(offset_of!(PfiocSourceEntry, ratelimited) == 48);

    assert!(size_of::<PfiocSource>() == 64 && align_of::<PfiocSource>() == 8);
    assert!(offset_of!(PfiocSource, name) == 0);
    assert!(offset_of!(PfiocSource, id) == 16);
    assert!(offset_of!(PfiocSource, inet_prefix) == 20);
    assert!(offset_of!(PfiocSource, inet6_prefix) == 24);
    assert!(offset_of!(PfiocSource, limit) == 28);
    assert!(offset_of!(PfiocSource, entry_size) == 32);
    assert!(offset_of!(PfiocSource, key) == 40);
    assert!(offset_of!(PfiocSource, entries) == 48);
    assert!(offset_of!(PfiocSource, entrieslen) == 56);

    assert!(size_of::<PfiocSourceKill>() == 48 && align_of::<PfiocSourceKill>() == 4);
    assert!(offset_of!(PfiocSourceKill, name) == 0);
    assert!(offset_of!(PfiocSourceKill, id) == 16);
    assert!(offset_of!(PfiocSourceKill, rdomain) == 20);
    assert!(offset_of!(PfiocSourceKill, af) == 24);
    assert!(offset_of!(PfiocSourceKill, _pad) == 25);
    assert!(offset_of!(PfiocSourceKill, addr) == 28);
    assert!(offset_of!(PfiocSourceKill, rmstates) == 44);

    assert!(DIOCSTART == 0x20004401);
    assert!(DIOCSTOP == 0x20004402);
    assert!(DIOCGETSTATE == 0xc1084413);
    assert!(DIOCSETSTATUSIF == 0xc0284414);
    assert!(DIOCCLRSTATUS == 0xc0284416);
    assert!(DIOCNATLOOK == 0xc0504417);
    assert!(DIOCSETDEBUG == 0xc0044418);
    assert!(DIOCGETSTATES == 0xc0104419);
    assert!(DIOCSETTIMEOUT == 0xc008441d);
    assert!(DIOCGETTIMEOUT == 0xc008441e);
    assert!(DIOCADDSTATE == 0xc1084425);
    assert!(DIOCGETLIMIT == 0xc0084427);
    assert!(DIOCSETLIMIT == 0xc0084428);
    assert!(DIOCGETRULESETS == 0xc444443a);
    assert!(DIOCGETRULESET == 0xc444443b);
    assert!(DIOCOSFPFLUSH == 0x2000444e);
    assert!(DIOCOSFPADD == 0xc088444f);
    assert!(DIOCOSFPGET == 0xc0884450);
    assert!(DIOCXBEGIN == 0xc0104451);
    assert!(DIOCXCOMMIT == 0xc0104452);
    assert!(DIOCXROLLBACK == 0xc0104453);
    assert!(DIOCGETSRCNODES == 0xc0104454);
    assert!(DIOCCLRSRCNODES == 0x20004455);
    assert!(DIOCSETHOSTID == 0xc0044456);
    assert!(DIOCIGETIFACES == 0xc0284457);
    assert!(DIOCSETIFFLAG == 0xc0284459);
    assert!(DIOCCLRIFFLAG == 0xc028445a);
    assert!(DIOCSETREASS == 0xc004445c);
    assert!(DIOCSETSYNFLWATS == 0xc0084461);
    assert!(DIOCSETSYNCOOKIES == 0xc0014462);
    assert!(DIOCGETSYNFLWATS == 0xc0084463);
    assert!(DIOCXEND == 0xc0044464);
    assert!(DIOCADDSTATELIM == 0x80804465);
    assert!(DIOCADDSOURCELIM == 0x80d04466);
    assert!(DIOCGETSTATELIM == 0xc0804467);
    assert!(DIOCGETSOURCELIM == 0xc0d04468);
    assert!(DIOCGETSOURCE == 0xc0404469);
    assert!(DIOCGETNSTATELIM == 0xc080446a);
    assert!(DIOCGETNSOURCELIM == 0xc0d0446b);
    assert!(DIOCGETNSOURCE == 0xc040446c);
    assert!(DIOCCLRSOURCE == 0xc030446d);
};
/* </CODE> */
