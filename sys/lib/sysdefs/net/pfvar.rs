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
//! kernel object: `struct pf_addr`, the address, table and statistics records of pf's tables
//! (`struct pfr_addr`, `pfr_astats`, `pfr_table`, `pfr_tstats`), the fingerprint (`struct
//! pf_osfp_ioctl`), the state as `pfsync(4)` and `DIOCGETSTATE(S)` carry it (`struct
//! pfsync_state` and its parts), the
//! `struct pfioc_*` arguments whose members are integers, the constants their members need,
//! and the `DIOC*` numbers; and (N8.5a) the
//! header's constants and the wire images of the five structures that are also kernel objects
//! (`struct pf_rule`, `pf_src_node`, `pfi_kif`, `pf_status`, `pf_queuespec`, with the parts
//! they embed). See `pf(4)`.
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
//! - [`PfSnTypes`] is a `usize` (it indexes) and [`PfiKifRefs`] an `i32`, where a C compiler
//!   gives `enum pf_sn_types` and `enum pfi_kif_refs` four unsigned bytes. The kernel passes them
//!   as arguments; no structure holds either, so neither width reaches userland.
//! - The `struct pf_osfp_entry` inside a `struct pf_osfp_ioctl` is [`PfOsfpIoctlEntry`], its
//!   list link a plain word (user space neither reads nor writes it); the anonymous `rate`
//!   member of the limiter ioctls is [`PfiocRate`].
//! - The wire images name every kernel pointer of their C structure as a `u64` word. Inward
//!   the words are ignored; outward they are zero, but `skip[i]` and `pf_src_node`'s `rule`,
//!   which carry a rule's number as the C writes it into the union, and an address operand's
//!   `p`, which carries its count. The C leaves the high half of a `skip[i]` word as the
//!   pointer's when it writes the 32-bit `nr`; the image writes the whole word (LZ's choice,
//!   kept). [`PfiKifWire`]'s pointer words carry no address where the C copies the kernel's
//!   out (decision 59, 5a-D4; `docs/OPENBSD_BUGS.md`): zero, but `pfik_ifp`, 1 for a kif that
//!   has an interface.
//!
//! ## Redesign
//! - N8.0d: moved here from `bsd`'s `sys/bsd/net/pfvar.rs`, which re-exports them under LZ's
//!   path, so that the kernel's pf (N8.5) and `bsd`'s speak one ABI: the 21 structures `bsd`
//!   marked with a hand-written `unsafe impl AbiPod`, the five they embed (`struct
//!   pf_osfp_entry`'s image, `struct pfsync_state_scrub`, `_peer` and `_key`, the limiters'
//!   `rate`), the types `pf_osfp_t` and `pf_tcpopts_t`, the constants their members need (the
//!   name sizes, `PFR_DIR_*`, `PFR_OP_*`, the state and source limiter bounds) and 41 `DIOC*`
//!   numbers. Nothing was renamed and no size, offset or number changed. The 13 structures
//!   that hold `Cell`s or kernel objects (`PfAbi`) and their 28 `DIOC*` numbers came later
//!   (N8.5a, N8.5h).
//! - The 21 `unsafe impl AbiPod` are `abi_pod!`, which proves at compile time that the listed
//!   fields tile each structure; the five embedded structures are `abi_pod!` too. Compile-time
//!   checks of every structure's size, alignment and field offsets and of the 41 numbers, the
//!   literals of the C header on LP64 (checked against it with clang; the three alignments
//!   above excepted, as the deviation says).
//! - N8.5a: the constants of LZ's `sys/net/pfvar.rs` move here (`bsd`'s copies went with its
//!   pf at N8.7). The five structures that are both an ioctl payload and a
//!   kernel object (`PfAbi`'s dual types) split: their wire images are plain structures here
//!   (`PfRuleWire`, `PfSrcNodeWire`, `PfiKifWire`, `PfStatusWire`, `PfQueuespecWire`, and the
//!   parts they embed: `PfAddrWrapWire`, `PfRuleAddrWire`, `PfPoolWire`, `PfThreshold`,
//!   `PfRuleUid`, `PfRuleGid`, ...), `abi_pod!` with the C's sizes and offsets checked at
//!   compile time; the kernel's objects (`kernel::net::pf`) hold one or translate to and from
//!   it.
//! - N8.5b: `struct pfr_table` and `struct pfr_tstats` ([`PfrTable`], [`PfrTstats`]) as plain
//!   images, what the kernel's tables (`kernel::net::pf`) copy in and out whole.
//! - N8.5h: the seven structures left (`struct pfioc_rule`, `pfioc_state_kill` with its `struct
//!   pf_state_cmp`, `pfioc_src_node_kill`, `pfioc_queue`, `pfioc_qstats`, `pfioc_table`) over the
//!   wire images, and the 28 numbers that carry them or `struct pf_status`: the 69 `DIOC*` of
//!   `pf(4)` are all here.
//! - N9.0.6: `c_abi!` binds every public item to its C name, and `crate::check` holds its value
//!   or layout to the header's in every build.
//!   That check found three parts of the wire images looser than the C's 4-byte alignment and
//!   not named above, `PfAddrWrapV`, `PfPoolhashkey` and `PfRuleDivert`: they have the C's now.
//!   No size and no offset moved: each sat at a multiple of 4 inside 8-byte aligned structures.

use crate::base::ioccom::{_io, _iow, _iowr};
use crate::base::syslimits::PATH_MAX;
use crate::base::types::{Pid, SaFamily, Time, Uid};
use crate::net::if_::IFNAMSIZ;
use crate::net::route::RTLABEL_LEN;
use crate::netinet::in_::InAddr;
use crate::netinet::tcp_fsm::TCP_NSTATES;
use crate::netinet6::in6::In6Addr;

crate::c_abi! {
    after "sys/types.h", "sys/ioctl.h", "sys/socket.h", "net/if.h", "netinet/tcp_fsm.h";
    kernel after "sys/param.h", "sys/ioctl.h", "sys/socket.h", "net/if.h", "netinet/tcp_fsm.h";
    struct pf_addr = PfAddr;
    typedef pf_osfp_t = PfOsfp;
    typedef pf_tcpopts_t = PfTcpopts;
    struct pf_osfp_ioctl = PfOsfpIoctl;
    struct pf_osfp_entry = PfOsfpIoctlEntry;
    struct pfsync_state_scrub = PfsyncStateScrub;
    struct pfsync_state_peer = PfsyncStatePeer;
    struct pfsync_state_key = PfsyncStateKey;
    struct pfsync_state = PfsyncState;
    struct pfr_addr = PfrAddr;
    struct pfr_astats = PfrAstats;
    struct pfr_table = PfrTable;
    struct pfr_tstats = PfrTstats;
    struct pfioc_natlook = PfiocNatlook;
    struct pfioc_state = PfiocState;
    struct pfioc_states = PfiocStates;
    struct pfioc_src_nodes = PfiocSrcNodes;
    struct pfioc_tm = PfiocTm;
    struct pfioc_limit = PfiocLimit;
    struct pfioc_ruleset = PfiocRuleset;
    struct pfioc_trans = PfiocTrans;
    struct pfioc_trans_e = PfiocTransE;
    struct pfioc_iface = PfiocIface;
    struct pfioc_synflwats = PfiocSynflwats;
    struct pfioc_statelim.rate = PfiocRate;
    struct pfioc_statelim = PfiocStatelim;
    struct pfioc_sourcelim = PfiocSourcelim;
    struct pfioc_source_entry = PfiocSourceEntry;
    struct pfioc_source = PfiocSource;
    struct pfioc_source_kill = PfiocSourceKill;
    enum pf_sn_types = PfSnTypes;
    enum pfi_kif_refs = PfiKifRefs;
    struct pf_addr_wrap.v = PfAddrWrapV { bytes = "tblname" };
    struct pf_addr_wrap = PfAddrWrapWire;
    struct pf_rule_uid = PfRuleUid;
    struct pf_rule_gid = PfRuleGid;
    struct pf_rule_addr = PfRuleAddrWire;
    struct pf_threshold = PfThreshold;
    struct pf_poolhashkey = PfPoolhashkey;
    struct pf_pool = PfPoolWire;
    struct pf_rule.max_src_conn_rate = PfRuleConnRate;
    struct pf_rule.statelim = PfRuleLimiter;
    struct pf_rule.divert = PfRuleDivert;
    struct pf_rule = PfRuleWire;
    struct pf_src_node = PfSrcNodeWire;
    struct pfi_kif = PfiKifWire;
    struct pf_status = PfStatusWire;
    struct pf_queue_bwspec = PfQueueBwspec;
    struct pf_queue_scspec = PfQueueScspec;
    struct pf_queue_fqspec = PfQueueFqspec;
    struct pf_queuespec = PfQueuespecWire;
    struct pf_state_cmp = PfStateCmp;
    struct pfioc_rule = PfiocRule;
    struct pfioc_src_node_kill = PfiocSrcNodeKill;
    struct pfioc_state_kill = PfiocStateKill;
    struct pfioc_queue = PfiocQueue;
    struct pfioc_qstats = PfiocQstats;
    struct pfioc_table = PfiocTable;
    differs size PfSnTypes "an index of the kernel's tables; no structure holds one";
    differs sign PfiKifRefs "the kernel's argument only; no structure holds one";
    differs align PfAddr "byte aligned, for the packed pfsync_state and for a header in an mbuf";
    differs align PfsyncStateKey "holds a PfAddr; the copies move the same bytes";
    differs align PfiocNatlook "holds PfAddrs; the copies move the same bytes";
    const _FP_RESERVED_BIT = FP_RESERVED_BIT;
    const _FP_UNUSED_BITS = FP_UNUSED_BITS;
    const _FP_CLASS_BITS = FP_CLASS_BITS;
    const _FP_VERSION_BITS = FP_VERSION_BITS;
    const _FP_SUBTYPE_BITS = FP_SUBTYPE_BITS;
    kernel PFR_FLAG_USERIOCTL;
    unchecked PFRES_NAMES "a table of strings, the C's an initializer";
}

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

/// `struct pfr_table`: a table's anchor, name and flags, as `DIOCR*TABLES` carries them and
/// as every table request names its table.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct PfrTable {
    /// `pfrt_anchor`.
    pub pfrt_anchor: [u8; PATH_MAX],
    /// `pfrt_name`.
    pub pfrt_name: [u8; PF_TABLE_NAME_SIZE],
    /// `pfrt_flags`: `PFR_TFLAG_*`.
    pub pfrt_flags: u32,
    /// `pfrt_fback`: `PFR_FB_*`.
    pub pfrt_fback: u8,
    /// A hole the C compiler leaves.
    pub _pad: [u8; 3],
}

crate::abi_pod!(PfrTable {
    pfrt_anchor: [u8; PATH_MAX],
    pfrt_name: [u8; PF_TABLE_NAME_SIZE],
    pfrt_flags: u32,
    pfrt_fback: u8,
    _pad: [u8; 3],
});

impl PfrTable {
    /// All zero.
    pub const fn zeroed() -> Self {
        Self {
            pfrt_anchor: [0; PATH_MAX],
            pfrt_name: [0; PF_TABLE_NAME_SIZE],
            pfrt_flags: 0,
            pfrt_fback: 0,
            _pad: [0; 3],
        }
    }
}

/// `struct pfr_tstats`: a table with its counters (`DIOCRGETTSTATS`).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct PfrTstats {
    /// `pfrts_t`.
    pub pfrts_t: PfrTable,
    /// `pfrts_packets[PFR_DIR_MAX][PFR_OP_TABLE_MAX]`.
    pub pfrts_packets: [[u64; PFR_OP_TABLE_MAX]; PFR_DIR_MAX],
    /// `pfrts_bytes[PFR_DIR_MAX][PFR_OP_TABLE_MAX]`.
    pub pfrts_bytes: [[u64; PFR_OP_TABLE_MAX]; PFR_DIR_MAX],
    /// `pfrts_match`.
    pub pfrts_match: u64,
    /// `pfrts_nomatch`.
    pub pfrts_nomatch: u64,
    /// `pfrts_tzero`.
    pub pfrts_tzero: Time,
    /// `pfrts_cnt`.
    pub pfrts_cnt: i32,
    /// `pfrts_refcnt[PFR_REFCNT_MAX]`.
    pub pfrts_refcnt: [i32; PFR_REFCNT_MAX],
    /// A hole the C compiler leaves.
    pub _pad: [u8; 4],
}

crate::abi_pod!(PfrTstats {
    pfrts_t: PfrTable,
    pfrts_packets: [[u64; PFR_OP_TABLE_MAX]; PFR_DIR_MAX],
    pfrts_bytes: [[u64; PFR_OP_TABLE_MAX]; PFR_DIR_MAX],
    pfrts_match: u64,
    pfrts_nomatch: u64,
    pfrts_tzero: Time,
    pfrts_cnt: i32,
    pfrts_refcnt: [i32; PFR_REFCNT_MAX],
    _pad: [u8; 4],
});

impl PfrTstats {
    /// All zero.
    pub const fn zeroed() -> Self {
        Self {
            pfrts_t: PfrTable::zeroed(),
            pfrts_packets: [[0; PFR_OP_TABLE_MAX]; PFR_DIR_MAX],
            pfrts_bytes: [[0; PFR_OP_TABLE_MAX]; PFR_DIR_MAX],
            pfrts_match: 0,
            pfrts_nomatch: 0,
            pfrts_tzero: 0,
            pfrts_cnt: 0,
            pfrts_refcnt: [0; PFR_REFCNT_MAX],
            _pad: [0; 4],
        }
    }
}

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

/// `PF_TCPS_PROXY_SRC`: synproxy state, talking to the client.
pub const PF_TCPS_PROXY_SRC: u8 = TCP_NSTATES as u8;

/// `PF_TCPS_PROXY_DST`: synproxy state, talking to the server.
pub const PF_TCPS_PROXY_DST: u8 = TCP_NSTATES as u8 + 1;

/// `PF_MD5_DIGEST_LENGTH`: the ruleset checksum's length.
pub const PF_MD5_DIGEST_LENGTH: usize = 16;

/// `PF_INOUT`: both directions.
pub const PF_INOUT: u8 = 0;

/// `PF_IN`.
pub const PF_IN: u8 = 1;

/// `PF_OUT`.
pub const PF_OUT: u8 = 2;

/// `PF_FWD`: forwarded (`ip_output` of a routed packet).
pub const PF_FWD: u8 = 3;

/// `PF_PASS`.
pub const PF_PASS: u8 = 0;

/// `PF_DROP`.
pub const PF_DROP: u8 = 1;

/// `PF_SCRUB`.
pub const PF_SCRUB: u8 = 2;

/// `PF_NOSCRUB`.
pub const PF_NOSCRUB: u8 = 3;

/// `PF_NAT`.
pub const PF_NAT: u8 = 4;

/// `PF_NONAT`.
pub const PF_NONAT: u8 = 5;

/// `PF_BINAT`.
pub const PF_BINAT: u8 = 6;

/// `PF_NOBINAT`.
pub const PF_NOBINAT: u8 = 7;

/// `PF_RDR`.
pub const PF_RDR: u8 = 8;

/// `PF_NORDR`.
pub const PF_NORDR: u8 = 9;

/// `PF_SYNPROXY_DROP`.
pub const PF_SYNPROXY_DROP: u8 = 10;

/// `PF_DEFER`.
pub const PF_DEFER: u8 = 11;

/// `PF_MATCH`.
pub const PF_MATCH: u8 = 12;

/// `PF_DIVERT`.
pub const PF_DIVERT: u8 = 13;

/// `PF_RT`.
pub const PF_RT: u8 = 14;

/// `PF_AFRT`.
pub const PF_AFRT: u8 = 15;

/// `PF_TRANS_RULESET`: a `pfioc_trans_e` for a ruleset.
pub const PF_TRANS_RULESET: i32 = 0;

/// `PF_TRANS_TABLE`: a `pfioc_trans_e` for the tables.
pub const PF_TRANS_TABLE: i32 = 1;

/// `PF_OP_NONE`.
pub const PF_OP_NONE: u8 = 0;

/// `PF_OP_IRG`: inside the range, exclusive (`><`).
pub const PF_OP_IRG: u8 = 1;

/// `PF_OP_EQ`.
pub const PF_OP_EQ: u8 = 2;

/// `PF_OP_NE`.
pub const PF_OP_NE: u8 = 3;

/// `PF_OP_LT`.
pub const PF_OP_LT: u8 = 4;

/// `PF_OP_LE`.
pub const PF_OP_LE: u8 = 5;

/// `PF_OP_GT`.
pub const PF_OP_GT: u8 = 6;

/// `PF_OP_GE`.
pub const PF_OP_GE: u8 = 7;

/// `PF_OP_XRG`: outside the range (`<>`).
pub const PF_OP_XRG: u8 = 8;

/// `PF_OP_RRG`: inside the range, inclusive (`:`).
pub const PF_OP_RRG: u8 = 9;

/// `PF_CHANGE_NONE`.
pub const PF_CHANGE_NONE: u32 = 0;

/// `PF_CHANGE_ADD_HEAD`.
pub const PF_CHANGE_ADD_HEAD: u32 = 1;

/// `PF_CHANGE_ADD_TAIL`.
pub const PF_CHANGE_ADD_TAIL: u32 = 2;

/// `PF_CHANGE_ADD_BEFORE`.
pub const PF_CHANGE_ADD_BEFORE: u32 = 3;

/// `PF_CHANGE_ADD_AFTER`.
pub const PF_CHANGE_ADD_AFTER: u32 = 4;

/// `PF_CHANGE_REMOVE`.
pub const PF_CHANGE_REMOVE: u32 = 5;

/// `PF_CHANGE_GET_TICKET`.
pub const PF_CHANGE_GET_TICKET: u32 = 6;

/// `PF_GET_NONE`.
pub const PF_GET_NONE: u32 = 0;

/// `PF_GET_CLR_CNTR`: clear the rule's counters while reading it.
pub const PF_GET_CLR_CNTR: u32 = 1;

/// `PF_SK_WIRE`: the state key as seen on the wire.
pub const PF_SK_WIRE: usize = 0;

/// `PF_SK_STACK`: the state key as seen by the stack.
pub const PF_SK_STACK: usize = 1;

/// `PF_SK_BOTH`.
pub const PF_SK_BOTH: usize = 2;

/// `PF_PEER_SRC`.
pub const PF_PEER_SRC: i32 = 0;

/// `PF_PEER_DST`.
pub const PF_PEER_DST: i32 = 1;

/// `PF_PEER_BOTH`.
pub const PF_PEER_BOTH: i32 = 2;

// PFTM_*: real indices into pf_rule.timeout[] come before PFTM_MAX, special cases
// afterwards. See pf_state_expires().
/// `PFTM_TCP_FIRST_PACKET`.
pub const PFTM_TCP_FIRST_PACKET: usize = 0;

/// `PFTM_TCP_OPENING`.
pub const PFTM_TCP_OPENING: usize = 1;

/// `PFTM_TCP_ESTABLISHED`.
pub const PFTM_TCP_ESTABLISHED: usize = 2;

/// `PFTM_TCP_CLOSING`.
pub const PFTM_TCP_CLOSING: usize = 3;

/// `PFTM_TCP_FIN_WAIT`.
pub const PFTM_TCP_FIN_WAIT: usize = 4;

/// `PFTM_TCP_CLOSED`.
pub const PFTM_TCP_CLOSED: usize = 5;

/// `PFTM_UDP_FIRST_PACKET`.
pub const PFTM_UDP_FIRST_PACKET: usize = 6;

/// `PFTM_UDP_SINGLE`.
pub const PFTM_UDP_SINGLE: usize = 7;

/// `PFTM_UDP_MULTIPLE`.
pub const PFTM_UDP_MULTIPLE: usize = 8;

/// `PFTM_ICMP_FIRST_PACKET`.
pub const PFTM_ICMP_FIRST_PACKET: usize = 9;

/// `PFTM_ICMP_ERROR_REPLY`.
pub const PFTM_ICMP_ERROR_REPLY: usize = 10;

/// `PFTM_OTHER_FIRST_PACKET`.
pub const PFTM_OTHER_FIRST_PACKET: usize = 11;

/// `PFTM_OTHER_SINGLE`.
pub const PFTM_OTHER_SINGLE: usize = 12;

/// `PFTM_OTHER_MULTIPLE`.
pub const PFTM_OTHER_MULTIPLE: usize = 13;

/// `PFTM_FRAG`.
pub const PFTM_FRAG: usize = 14;

/// `PFTM_INTERVAL`.
pub const PFTM_INTERVAL: usize = 15;

/// `PFTM_ADAPTIVE_START`.
pub const PFTM_ADAPTIVE_START: usize = 16;

/// `PFTM_ADAPTIVE_END`.
pub const PFTM_ADAPTIVE_END: usize = 17;

/// `PFTM_SRC_NODE`.
pub const PFTM_SRC_NODE: usize = 18;

/// `PFTM_TS_DIFF`.
pub const PFTM_TS_DIFF: usize = 19;

/// `PFTM_MAX`: the number of real timeouts.
pub const PFTM_MAX: usize = 20;

/// `PFTM_PURGE`: the state is to be purged.
pub const PFTM_PURGE: usize = 21;

/// `PFTM_UNLINKED`: the state is unlinked from the trees.
pub const PFTM_UNLINKED: usize = 22;

/// `PFTM_TCP_FIRST_PACKET_VAL`: first TCP packet.
pub const PFTM_TCP_FIRST_PACKET_VAL: u32 = 120;

/// `PFTM_TCP_OPENING_VAL`: no response yet.
pub const PFTM_TCP_OPENING_VAL: u32 = 30;

/// `PFTM_TCP_ESTABLISHED_VAL`: established.
pub const PFTM_TCP_ESTABLISHED_VAL: u32 = 24 * 60 * 60;

/// `PFTM_TCP_CLOSING_VAL`: half closed.
pub const PFTM_TCP_CLOSING_VAL: u32 = 15 * 60;

/// `PFTM_TCP_FIN_WAIT_VAL`: got both FINs.
pub const PFTM_TCP_FIN_WAIT_VAL: u32 = 45;

/// `PFTM_TCP_CLOSED_VAL`: got a RST.
pub const PFTM_TCP_CLOSED_VAL: u32 = 90;

/// `PFTM_UDP_FIRST_PACKET_VAL`: first UDP packet.
pub const PFTM_UDP_FIRST_PACKET_VAL: u32 = 60;

/// `PFTM_UDP_SINGLE_VAL`: unidirectional.
pub const PFTM_UDP_SINGLE_VAL: u32 = 30;

/// `PFTM_UDP_MULTIPLE_VAL`: bidirectional.
pub const PFTM_UDP_MULTIPLE_VAL: u32 = 60;

/// `PFTM_ICMP_FIRST_PACKET_VAL`: first ICMP packet.
pub const PFTM_ICMP_FIRST_PACKET_VAL: u32 = 20;

/// `PFTM_ICMP_ERROR_REPLY_VAL`: got error response.
pub const PFTM_ICMP_ERROR_REPLY_VAL: u32 = 10;

/// `PFTM_OTHER_FIRST_PACKET_VAL`: first packet.
pub const PFTM_OTHER_FIRST_PACKET_VAL: u32 = 60;

/// `PFTM_OTHER_SINGLE_VAL`: unidirectional.
pub const PFTM_OTHER_SINGLE_VAL: u32 = 30;

/// `PFTM_OTHER_MULTIPLE_VAL`: bidirectional.
pub const PFTM_OTHER_MULTIPLE_VAL: u32 = 60;

/// `PFTM_FRAG_VAL`: fragment expire.
pub const PFTM_FRAG_VAL: u32 = 60;

/// `PFTM_INTERVAL_VAL`: expire interval.
pub const PFTM_INTERVAL_VAL: u32 = 10;

/// `PFTM_SRC_NODE_VAL`: source tracking.
pub const PFTM_SRC_NODE_VAL: u32 = 0;

/// `PFTM_TS_DIFF_VAL`: allowed TS diff.
pub const PFTM_TS_DIFF_VAL: u32 = 30;

/// `PF_FRAG_STALE`: for each connection (combination of proto, src, dst, af) the number of
/// fragments is limited. Over the `PFTM_FRAG` interval the average rate must be less than
/// `PF_FRAG_STALE` fragments per second; otherwise older fragments are considered stale and
/// are dropped.
pub const PF_FRAG_STALE: u32 = 200;

/// `PF_FRAG_ENTRY_POINTS`: limit the length of the fragment queue traversal; remember search
/// entry points based on the fragment offset.
pub const PF_FRAG_ENTRY_POINTS: usize = 16;

/// `PF_FRAG_ENTRY_LIMIT`: the number of entries in the fragment queue must be limited to
/// avoid DoS by linear searching. Instead of a global limit, use a limit per entry point; for
/// large packets these sum up.
pub const PF_FRAG_ENTRY_LIMIT: u8 = 64;

/// `PF_NOPFROUTE`.
pub const PF_NOPFROUTE: u8 = 0;

/// `PF_ROUTETO`.
pub const PF_ROUTETO: u8 = 1;

/// `PF_DUPTO`.
pub const PF_DUPTO: u8 = 2;

/// `PF_REPLYTO`.
pub const PF_REPLYTO: u8 = 3;

/// `PF_LIMIT_STATES`.
pub const PF_LIMIT_STATES: usize = 0;

/// `PF_LIMIT_SRC_NODES`.
pub const PF_LIMIT_SRC_NODES: usize = 1;

/// `PF_LIMIT_FRAGS`.
pub const PF_LIMIT_FRAGS: usize = 2;

/// `PF_LIMIT_TABLES`.
pub const PF_LIMIT_TABLES: usize = 3;

/// `PF_LIMIT_TABLE_ENTRIES`.
pub const PF_LIMIT_TABLE_ENTRIES: usize = 4;

/// `PF_LIMIT_PKTDELAY_PKTS`.
pub const PF_LIMIT_PKTDELAY_PKTS: usize = 5;

/// `PF_LIMIT_ANCHORS`.
pub const PF_LIMIT_ANCHORS: usize = 6;

/// `PF_LIMIT_MAX`.
pub const PF_LIMIT_MAX: usize = 7;

/// `PF_POOL_IDMASK`.
pub const PF_POOL_IDMASK: u8 = 0x0f;

/// `PF_POOL_NONE`.
pub const PF_POOL_NONE: u8 = 0;

/// `PF_POOL_BITMASK`.
pub const PF_POOL_BITMASK: u8 = 1;

/// `PF_POOL_RANDOM`.
pub const PF_POOL_RANDOM: u8 = 2;

/// `PF_POOL_SRCHASH`.
pub const PF_POOL_SRCHASH: u8 = 3;

/// `PF_POOL_ROUNDROBIN`.
pub const PF_POOL_ROUNDROBIN: u8 = 4;

/// `PF_POOL_LEASTSTATES`.
pub const PF_POOL_LEASTSTATES: u8 = 5;

/// `PF_ADDR_ADDRMASK`.
pub const PF_ADDR_ADDRMASK: u8 = 0;

/// `PF_ADDR_NOROUTE`.
pub const PF_ADDR_NOROUTE: u8 = 1;

/// `PF_ADDR_DYNIFTL`.
pub const PF_ADDR_DYNIFTL: u8 = 2;

/// `PF_ADDR_TABLE`.
pub const PF_ADDR_TABLE: u8 = 3;

/// `PF_ADDR_RTLABEL`.
pub const PF_ADDR_RTLABEL: u8 = 4;

/// `PF_ADDR_URPFFAILED`.
pub const PF_ADDR_URPFFAILED: u8 = 5;

/// `PF_ADDR_RANGE`.
pub const PF_ADDR_RANGE: u8 = 6;

/// `PF_ADDR_NONE`.
pub const PF_ADDR_NONE: u8 = 7;

/// `PF_POOL_TYPEMASK`.
pub const PF_POOL_TYPEMASK: u8 = 0x0f;

/// `PF_POOL_STICKYADDR`.
pub const PF_POOL_STICKYADDR: u8 = 0x20;

/// `PF_WSCALE_FLAG`.
pub const PF_WSCALE_FLAG: u8 = 0x80;

/// `PF_WSCALE_MASK`.
pub const PF_WSCALE_MASK: u8 = 0x0f;

/// `PF_LOG`.
pub const PF_LOG: u8 = 0x01;

/// `PF_LOG_ALL`.
pub const PF_LOG_ALL: u8 = 0x02;

/// `PF_LOG_USER`.
pub const PF_LOG_USER: u8 = 0x04;

/// `PF_LOG_FORCE`.
pub const PF_LOG_FORCE: u8 = 0x08;

/// `PF_LOG_MATCHES`.
pub const PF_LOG_MATCHES: u8 = 0x10;

/// `PFI_AFLAG_NETWORK`.
pub const PFI_AFLAG_NETWORK: u8 = 0x01;

/// `PFI_AFLAG_BROADCAST`.
pub const PFI_AFLAG_BROADCAST: u8 = 0x02;

/// `PFI_AFLAG_PEER`.
pub const PFI_AFLAG_PEER: u8 = 0x04;

/// `PFI_AFLAG_MODEMASK`.
pub const PFI_AFLAG_MODEMASK: u8 = 0x07;

/// `PFI_AFLAG_NOALIAS`.
pub const PFI_AFLAG_NOALIAS: u8 = 0x08;

/// `PF_DEBUGNAME`.
pub const PF_DEBUGNAME: &str = "pf: ";

/// `PF_THRESHOLD_MULT`.
pub const PF_THRESHOLD_MULT: u32 = 1000;

/// `PF_THRESHOLD_MAX`.
pub const PF_THRESHOLD_MAX: u32 = 0xffff_ffff / PF_THRESHOLD_MULT;

/// `PF_OSFP_ANY`.
pub const PF_OSFP_ANY: PfOsfp = 0;

/// `PF_OSFP_UNKNOWN`.
pub const PF_OSFP_UNKNOWN: PfOsfp = -1i32 as u32;

/// `PF_OSFP_NOMATCH`.
pub const PF_OSFP_NOMATCH: PfOsfp = -2i32 as u32;

/// `PF_OSFP_EXPANDED`: expanded entry.
pub const PF_OSFP_EXPANDED: i32 = 0x001;

/// `PF_OSFP_GENERIC`: generic signature.
pub const PF_OSFP_GENERIC: i32 = 0x002;

/// `PF_OSFP_NODETAIL`: no p0f details.
pub const PF_OSFP_NODETAIL: i32 = 0x004;

/// `_FP_RESERVED_BIT`: for the special negative values.
pub const FP_RESERVED_BIT: u32 = 1;

/// `_FP_UNUSED_BITS`.
pub const FP_UNUSED_BITS: u32 = 1;

/// `_FP_CLASS_BITS`: OS class (Windows, Linux).
pub const FP_CLASS_BITS: u32 = 10;

/// `_FP_VERSION_BITS`: OS version (95, 98, NT, 2.4.54, 3.2).
pub const FP_VERSION_BITS: u32 = 10;

/// `_FP_SUBTYPE_BITS`: patch level (NT SP4, SP3, ECN patch).
pub const FP_SUBTYPE_BITS: u32 = 10;

/// `PF_OSFP_WSIZE_MOD`: window modulus.
pub const PF_OSFP_WSIZE_MOD: u16 = 0x0001;

/// `PF_OSFP_WSIZE_DC`: window don't care.
pub const PF_OSFP_WSIZE_DC: u16 = 0x0002;

/// `PF_OSFP_WSIZE_MSS`: window multiple of MSS.
pub const PF_OSFP_WSIZE_MSS: u16 = 0x0004;

/// `PF_OSFP_WSIZE_MTU`: window multiple of MTU.
pub const PF_OSFP_WSIZE_MTU: u16 = 0x0008;

/// `PF_OSFP_PSIZE_MOD`: packet size modulus.
pub const PF_OSFP_PSIZE_MOD: u16 = 0x0010;

/// `PF_OSFP_PSIZE_DC`: packet size don't care.
pub const PF_OSFP_PSIZE_DC: u16 = 0x0020;

/// `PF_OSFP_WSCALE`: TCP window scaling.
pub const PF_OSFP_WSCALE: u16 = 0x0040;

/// `PF_OSFP_WSCALE_MOD`: TCP window scale modulus.
pub const PF_OSFP_WSCALE_MOD: u16 = 0x0080;

/// `PF_OSFP_WSCALE_DC`: TCP window scale don't care.
pub const PF_OSFP_WSCALE_DC: u16 = 0x0100;

/// `PF_OSFP_MSS`: TCP MSS.
pub const PF_OSFP_MSS: u16 = 0x0200;

/// `PF_OSFP_MSS_MOD`: TCP MSS modulus.
pub const PF_OSFP_MSS_MOD: u16 = 0x0400;

/// `PF_OSFP_MSS_DC`: TCP MSS don't care.
pub const PF_OSFP_MSS_DC: u16 = 0x0800;

/// `PF_OSFP_DF`: IPv4 don't fragment bit.
pub const PF_OSFP_DF: u16 = 0x1000;

/// `PF_OSFP_TS0`: zero timestamp.
pub const PF_OSFP_TS0: u16 = 0x2000;

/// `PF_OSFP_INET6`: IPv6.
pub const PF_OSFP_INET6: u16 = 0x4000;

/// `PF_OSFP_MAXTTL_OFFSET`.
pub const PF_OSFP_MAXTTL_OFFSET: u8 = 40;

/// `PF_OSFP_TCPOPT_NOP`: TCP NOP option.
pub const PF_OSFP_TCPOPT_NOP: u64 = 0x0;

/// `PF_OSFP_TCPOPT_WSCALE`: TCP window scaling option.
pub const PF_OSFP_TCPOPT_WSCALE: u64 = 0x1;

/// `PF_OSFP_TCPOPT_MSS`: TCP max segment size option.
pub const PF_OSFP_TCPOPT_MSS: u64 = 0x2;

/// `PF_OSFP_TCPOPT_SACK`: TCP SACK OK option.
pub const PF_OSFP_TCPOPT_SACK: u64 = 0x3;

/// `PF_OSFP_TCPOPT_TS`: TCP timestamp option.
pub const PF_OSFP_TCPOPT_TS: u64 = 0x4;

/// `PF_OSFP_TCPOPT_BITS`: bits used by each option.
pub const PF_OSFP_TCPOPT_BITS: u32 = 3;

/// `PF_OSFP_MAX_OPTS`.
pub const PF_OSFP_MAX_OPTS: usize = (PfTcpopts::BITS / PF_OSFP_TCPOPT_BITS) as usize;

/// `PF_ANCHOR_STACK_MAX`.
pub const PF_ANCHOR_STACK_MAX: usize = 64;

/// `PF_ANCHOR_MAXPATH`.
pub const PF_ANCHOR_MAXPATH: usize = PATH_MAX - PF_ANCHOR_NAME_SIZE - 1;

/// `PF_ANCHOR_HIWAT`.
pub const PF_ANCHOR_HIWAT: u32 = 512;

/// `PF_OPTIMIZER_TABLE_PFX`.
pub const PF_OPTIMIZER_TABLE_PFX: &[u8] = b"__automatic_";

/// `PF_LIMITER_NOMATCH`.
pub const PF_LIMITER_NOMATCH: i32 = 0;

/// `PF_LIMITER_BLOCK`.
pub const PF_LIMITER_BLOCK: i32 = 1;

/// `PF_LIMITER_DEFAULT`.
pub const PF_LIMITER_DEFAULT: i32 = PF_LIMITER_BLOCK;

/// `PF_SKIP_IFP`.
pub const PF_SKIP_IFP: usize = 0;

/// `PF_SKIP_DIR`.
pub const PF_SKIP_DIR: usize = 1;

/// `PF_SKIP_RDOM`.
pub const PF_SKIP_RDOM: usize = 2;

/// `PF_SKIP_AF`.
pub const PF_SKIP_AF: usize = 3;

/// `PF_SKIP_PROTO`.
pub const PF_SKIP_PROTO: usize = 4;

/// `PF_SKIP_SRC_ADDR`.
pub const PF_SKIP_SRC_ADDR: usize = 5;

/// `PF_SKIP_DST_ADDR`.
pub const PF_SKIP_DST_ADDR: usize = 6;

/// `PF_SKIP_SRC_PORT`.
pub const PF_SKIP_SRC_PORT: usize = 7;

/// `PF_SKIP_DST_PORT`.
pub const PF_SKIP_DST_PORT: usize = 8;

/// `PF_SKIP_COUNT`.
pub const PF_SKIP_COUNT: usize = 9;

/// `PF_RULE_LABEL_SIZE`.
pub const PF_RULE_LABEL_SIZE: usize = 64;

/// `PF_QNAME_SIZE`.
pub const PF_QNAME_SIZE: usize = 64;

/// `PF_TAG_NAME_SIZE`.
pub const PF_TAG_NAME_SIZE: usize = 64;

/// `PF_STATE_NORMAL`.
pub const PF_STATE_NORMAL: u8 = 0x1;

/// `PF_STATE_MODULATE`.
pub const PF_STATE_MODULATE: u8 = 0x2;

/// `PF_STATE_SYNPROXY`.
pub const PF_STATE_SYNPROXY: u8 = 0x3;

/// `PF_FLUSH`.
pub const PF_FLUSH: u8 = 0x01;

/// `PF_FLUSH_GLOBAL`.
pub const PF_FLUSH_GLOBAL: u8 = 0x02;

/// `PFRULE_DROP`.
pub const PFRULE_DROP: u32 = 0x0000;

/// `PFRULE_RETURNRST`.
pub const PFRULE_RETURNRST: u32 = 0x0001;

/// `PFRULE_FRAGMENT`.
pub const PFRULE_FRAGMENT: u32 = 0x0002;

/// `PFRULE_RETURNICMP`.
pub const PFRULE_RETURNICMP: u32 = 0x0004;

/// `PFRULE_RETURN`.
pub const PFRULE_RETURN: u32 = 0x0008;

/// `PFRULE_NOSYNC`.
pub const PFRULE_NOSYNC: u32 = 0x0010;

/// `PFRULE_SRCTRACK`: track source states.
pub const PFRULE_SRCTRACK: u32 = 0x0020;

/// `PFRULE_RULESRCTRACK`: per rule.
pub const PFRULE_RULESRCTRACK: u32 = 0x0040;

/// `PFRULE_SETDELAY`.
pub const PFRULE_SETDELAY: u32 = 0x0080;

/// `PFRULE_IFBOUND`: if-bound.
pub const PFRULE_IFBOUND: u32 = 0x0001_0000;

/// `PFRULE_STATESLOPPY`: sloppy state tracking.
pub const PFRULE_STATESLOPPY: u32 = 0x0002_0000;

/// `PFRULE_PFLOW`.
pub const PFRULE_PFLOW: u32 = 0x0004_0000;

/// `PFRULE_ONCE`: one shot rule.
pub const PFRULE_ONCE: u32 = 0x0010_0000;

/// `PFRULE_AFTO`: af-to rule.
pub const PFRULE_AFTO: u32 = 0x0020_0000;

/// `PFRULE_EXPIRED`: one shot rule hit by a packet.
pub const PFRULE_EXPIRED: u32 = 0x0040_0000;

/// `PFSTATE_HIWAT`: default state table size.
pub const PFSTATE_HIWAT: u32 = 100_000;

/// `PFSTATE_ADAPT_START`: default adaptive timeout start.
pub const PFSTATE_ADAPT_START: u32 = 60_000;

/// `PFSTATE_ADAPT_END`: default adaptive timeout end.
pub const PFSTATE_ADAPT_END: u32 = 120_000;

/// `PF_PKTDELAY_MAXPKTS`: max number of packets held in the delay queue.
pub const PF_PKTDELAY_MAXPKTS: u32 = 10_000;

/// `enum pf_sn_types`.
pub type PfSnTypes = usize;

/// `PF_SN_NONE`.
pub const PF_SN_NONE: PfSnTypes = 0;

/// `PF_SN_NAT`.
pub const PF_SN_NAT: PfSnTypes = 1;

/// `PF_SN_RDR`.
pub const PF_SN_RDR: PfSnTypes = 2;

/// `PF_SN_ROUTE`.
pub const PF_SN_ROUTE: PfSnTypes = 3;

/// `PF_SN_MAX`.
pub const PF_SN_MAX: PfSnTypes = 4;

/// `PFSNODE_HIWAT`: default source node table size.
pub const PFSNODE_HIWAT: u32 = 10_000;

/// `PFSS_TIMESTAMP`: modulate timestamp.
pub const PFSS_TIMESTAMP: u16 = 0x0001;

/// `PFSS_PAWS`: stricter PAWS checks.
pub const PFSS_PAWS: u16 = 0x0010;

/// `PFSS_PAWS_IDLED`: was idle too long, no PAWS.
pub const PFSS_PAWS_IDLED: u16 = 0x0020;

/// `PFSS_DATA_TS`: timestamp on data packets.
pub const PFSS_DATA_TS: u16 = 0x0040;

/// `PFSS_DATA_NOTS`: no timestamp on data packets.
pub const PFSS_DATA_NOTS: u16 = 0x0080;

/// `PFSTATE_ALLOWOPTS`.
pub const PFSTATE_ALLOWOPTS: u16 = 0x0001;

/// `PFSTATE_SLOPPY`.
pub const PFSTATE_SLOPPY: u16 = 0x0002;

/// `PFSTATE_PFLOW`.
pub const PFSTATE_PFLOW: u16 = 0x0004;

/// `PFSTATE_NOSYNC`.
pub const PFSTATE_NOSYNC: u16 = 0x0008;

/// `PFSTATE_ACK`.
pub const PFSTATE_ACK: u16 = 0x0010;

/// `PFSTATE_NODF`.
pub const PFSTATE_NODF: u16 = 0x0020;

/// `PFSTATE_SETTOS`.
pub const PFSTATE_SETTOS: u16 = 0x0040;

/// `PFSTATE_RANDOMID`.
pub const PFSTATE_RANDOMID: u16 = 0x0080;

/// `PFSTATE_SCRUB_TCP`.
pub const PFSTATE_SCRUB_TCP: u16 = 0x0100;

/// `PFSTATE_SETPRIO`.
pub const PFSTATE_SETPRIO: u16 = 0x0200;

/// `PFSTATE_INP_UNLINKED`.
pub const PFSTATE_INP_UNLINKED: u16 = 0x0400;

/// `PFSTATE_SCRUBMASK`.
pub const PFSTATE_SCRUBMASK: u16 = PFSTATE_NODF | PFSTATE_RANDOMID | PFSTATE_SCRUB_TCP;

/// `PFSTATE_SETMASK`.
pub const PFSTATE_SETMASK: u16 = PFSTATE_SETTOS | PFSTATE_SETPRIO;

/// `PFSYNC_SCRUB_FLAG_VALID`.
pub const PFSYNC_SCRUB_FLAG_VALID: u8 = 0x01;

/// `PFSYNC_FLAG_SRCNODE`.
pub const PFSYNC_FLAG_SRCNODE: u8 = 0x04;

/// `PFSYNC_FLAG_NATSRCNODE`.
pub const PFSYNC_FLAG_NATSRCNODE: u8 = 0x08;

/// `PF_RESERVED_ANCHOR`.
pub const PF_RESERVED_ANCHOR: &[u8] = b"_pf";

/// `PFR_TFLAG_PERSIST`.
pub const PFR_TFLAG_PERSIST: u32 = 0x0000_0001;

/// `PFR_TFLAG_CONST`.
pub const PFR_TFLAG_CONST: u32 = 0x0000_0002;

/// `PFR_TFLAG_ACTIVE`.
pub const PFR_TFLAG_ACTIVE: u32 = 0x0000_0004;

/// `PFR_TFLAG_INACTIVE`.
pub const PFR_TFLAG_INACTIVE: u32 = 0x0000_0008;

/// `PFR_TFLAG_REFERENCED`.
pub const PFR_TFLAG_REFERENCED: u32 = 0x0000_0010;

/// `PFR_TFLAG_REFDANCHOR`.
pub const PFR_TFLAG_REFDANCHOR: u32 = 0x0000_0020;

/// `PFR_TFLAG_COUNTERS`.
pub const PFR_TFLAG_COUNTERS: u32 = 0x0000_0040;

/// `PFR_TFLAG_USRMASK`.
pub const PFR_TFLAG_USRMASK: u32 = 0x0000_0043;

/// `PFR_TFLAG_SETMASK`.
pub const PFR_TFLAG_SETMASK: u32 = 0x0000_003C;

/// `PFR_TFLAG_ALLMASK`.
pub const PFR_TFLAG_ALLMASK: u32 = 0x0000_007F;

/// `PFR_FB_NONE`.
pub const PFR_FB_NONE: u8 = 0;

/// `PFR_FB_MATCH`.
pub const PFR_FB_MATCH: u8 = 1;

/// `PFR_FB_ADDED`.
pub const PFR_FB_ADDED: u8 = 2;

/// `PFR_FB_DELETED`.
pub const PFR_FB_DELETED: u8 = 3;

/// `PFR_FB_CHANGED`.
pub const PFR_FB_CHANGED: u8 = 4;

/// `PFR_FB_CLEARED`.
pub const PFR_FB_CLEARED: u8 = 5;

/// `PFR_FB_DUPLICATE`.
pub const PFR_FB_DUPLICATE: u8 = 6;

/// `PFR_FB_NOTMATCH`.
pub const PFR_FB_NOTMATCH: u8 = 7;

/// `PFR_FB_CONFLICT`.
pub const PFR_FB_CONFLICT: u8 = 8;

/// `PFR_FB_NOCOUNT`.
pub const PFR_FB_NOCOUNT: u8 = 9;

/// `PFR_FB_MAX`.
pub const PFR_FB_MAX: u8 = 10;

/// `PFR_REFCNT_RULE`.
pub const PFR_REFCNT_RULE: usize = 0;

/// `PFR_REFCNT_ANCHOR`.
pub const PFR_REFCNT_ANCHOR: usize = 1;

/// `PFR_REFCNT_MAX`.
pub const PFR_REFCNT_MAX: usize = 2;

/// `PFRKE_FLAG_NOT`.
pub const PFRKE_FLAG_NOT: u8 = 0x01;

/// `PFRKE_FLAG_MARK`.
pub const PFRKE_FLAG_MARK: u8 = 0x02;

/// `PFRKE_PLAIN`.
pub const PFRKE_PLAIN: u8 = 0;

/// `PFRKE_ROUTE`.
pub const PFRKE_ROUTE: u8 = 1;

/// `PFRKE_COST`.
pub const PFRKE_COST: u8 = 2;

/// `PFRKE_MAX`.
pub const PFRKE_MAX: u8 = 3;

/// `enum pfi_kif_refs`.
pub type PfiKifRefs = i32;

/// `PFI_KIF_REF_NONE`.
pub const PFI_KIF_REF_NONE: PfiKifRefs = 0;

/// `PFI_KIF_REF_STATE`.
pub const PFI_KIF_REF_STATE: PfiKifRefs = 1;

/// `PFI_KIF_REF_RULE`.
pub const PFI_KIF_REF_RULE: PfiKifRefs = 2;

/// `PFI_KIF_REF_ROUTE`.
pub const PFI_KIF_REF_ROUTE: PfiKifRefs = 3;

/// `PFI_KIF_REF_SRCNODE`.
pub const PFI_KIF_REF_SRCNODE: PfiKifRefs = 4;

/// `PFI_KIF_REF_FLAG`.
pub const PFI_KIF_REF_FLAG: PfiKifRefs = 5;

/// `PFI_IFLAG_SKIP`: skip filtering on interface.
pub const PFI_IFLAG_SKIP: i32 = 0x0100;

/// `PFI_IFLAG_ANY`: match any non-loopback interface.
pub const PFI_IFLAG_ANY: i32 = 0x0200;

/// `PF_DPORT_RANGE`: dest port uses range.
pub const PF_DPORT_RANGE: u8 = 0x01;

/// `PF_RPORT_RANGE`: RDR'ed port uses range.
pub const PF_RPORT_RANGE: u8 = 0x02;

/// `PFRES_MATCH`: explicit match of a rule.
pub const PFRES_MATCH: u16 = 0;

/// `PFRES_BADOFF`: bad offset for pull_hdr.
pub const PFRES_BADOFF: u16 = 1;

/// `PFRES_FRAG`: dropping following fragment.
pub const PFRES_FRAG: u16 = 2;

/// `PFRES_SHORT`: dropping short packet.
pub const PFRES_SHORT: u16 = 3;

/// `PFRES_NORM`: dropping by normalizer.
pub const PFRES_NORM: u16 = 4;

/// `PFRES_MEMORY`: dropped due to lacking mem.
pub const PFRES_MEMORY: u16 = 5;

/// `PFRES_TS`: bad TCP timestamp (RFC1323).
pub const PFRES_TS: u16 = 6;

/// `PFRES_CONGEST`: congestion.
pub const PFRES_CONGEST: u16 = 7;

/// `PFRES_IPOPTIONS`: IP option.
pub const PFRES_IPOPTIONS: u16 = 8;

/// `PFRES_PROTCKSUM`: protocol checksum invalid.
pub const PFRES_PROTCKSUM: u16 = 9;

/// `PFRES_BADSTATE`: state mismatch.
pub const PFRES_BADSTATE: u16 = 10;

/// `PFRES_STATEINS`: state insertion failure.
pub const PFRES_STATEINS: u16 = 11;

/// `PFRES_MAXSTATES`: state limit.
pub const PFRES_MAXSTATES: u16 = 12;

/// `PFRES_SRCLIMIT`: source node/conn limit.
pub const PFRES_SRCLIMIT: u16 = 13;

/// `PFRES_SYNPROXY`: SYN proxy.
pub const PFRES_SYNPROXY: u16 = 14;

/// `PFRES_TRANSLATE`: no translation address available.
pub const PFRES_TRANSLATE: u16 = 15;

/// `PFRES_NOROUTE`: no route found for PBR action.
pub const PFRES_NOROUTE: u16 = 16;

/// `PFRES_MAX`: total + 1.
pub const PFRES_MAX: usize = 17;

/// `PFRES_NAMES`.
pub const PFRES_NAMES: [&str; PFRES_MAX] = [
    "match",
    "bad-offset",
    "fragment",
    "short",
    "normalize",
    "memory",
    "bad-timestamp",
    "congestion",
    "ip-option",
    "proto-cksum",
    "state-mismatch",
    "state-insert",
    "state-limit",
    "src-limit",
    "synproxy",
    "translate",
    "no-route",
];

/// `LCNT_STATES`: states.
pub const LCNT_STATES: usize = 0;

/// `LCNT_SRCSTATES`: max-src-states.
pub const LCNT_SRCSTATES: usize = 1;

/// `LCNT_SRCNODES`: max-src-nodes.
pub const LCNT_SRCNODES: usize = 2;

/// `LCNT_SRCCONN`: max-src-conn.
pub const LCNT_SRCCONN: usize = 3;

/// `LCNT_SRCCONNRATE`: max-src-conn-rate.
pub const LCNT_SRCCONNRATE: usize = 4;

/// `LCNT_OVERLOAD_TABLE`: entry added to overload table.
pub const LCNT_OVERLOAD_TABLE: usize = 5;

/// `LCNT_OVERLOAD_FLUSH`: state entries flushed.
pub const LCNT_OVERLOAD_FLUSH: usize = 6;

/// `LCNT_SYNFLOODS`: synfloods detected.
pub const LCNT_SYNFLOODS: usize = 7;

/// `LCNT_SYNCOOKIES_SENT`: syncookies sent.
pub const LCNT_SYNCOOKIES_SENT: usize = 8;

/// `LCNT_SYNCOOKIES_VALID`: syncookies validated.
pub const LCNT_SYNCOOKIES_VALID: usize = 9;

/// `LCNT_MAX`: total + 1.
pub const LCNT_MAX: usize = 10;

/// `PFUDPS_NO_TRAFFIC`.
pub const PFUDPS_NO_TRAFFIC: u8 = 0;

/// `PFUDPS_SINGLE`.
pub const PFUDPS_SINGLE: u8 = 1;

/// `PFUDPS_MULTIPLE`.
pub const PFUDPS_MULTIPLE: u8 = 2;

/// `PFUDPS_NSTATES`: number of state levels.
pub const PFUDPS_NSTATES: u8 = 3;

/// `PFOTHERS_NO_TRAFFIC`.
pub const PFOTHERS_NO_TRAFFIC: u8 = 0;

/// `PFOTHERS_SINGLE`.
pub const PFOTHERS_SINGLE: u8 = 1;

/// `PFOTHERS_MULTIPLE`.
pub const PFOTHERS_MULTIPLE: u8 = 2;

/// `PFOTHERS_NSTATES`: number of state levels.
pub const PFOTHERS_NSTATES: u8 = 3;

/// `FCNT_STATE_SEARCH`.
pub const FCNT_STATE_SEARCH: usize = 0;

/// `FCNT_STATE_INSERT`.
pub const FCNT_STATE_INSERT: usize = 1;

/// `FCNT_STATE_REMOVALS`.
pub const FCNT_STATE_REMOVALS: usize = 2;

/// `FCNT_MAX`.
pub const FCNT_MAX: usize = 3;

/// `SCNT_SRC_NODE_SEARCH`.
pub const SCNT_SRC_NODE_SEARCH: usize = 0;

/// `SCNT_SRC_NODE_INSERT`.
pub const SCNT_SRC_NODE_INSERT: usize = 1;

/// `SCNT_SRC_NODE_REMOVALS`.
pub const SCNT_SRC_NODE_REMOVALS: usize = 2;

/// `SCNT_MAX`.
pub const SCNT_MAX: usize = 3;

/// `NCNT_FRAG_SEARCH`.
pub const NCNT_FRAG_SEARCH: usize = 0;

/// `NCNT_FRAG_INSERT`.
pub const NCNT_FRAG_INSERT: usize = 1;

/// `NCNT_FRAG_REMOVALS`.
pub const NCNT_FRAG_REMOVALS: usize = 2;

/// `NCNT_MAX`.
pub const NCNT_MAX: usize = 3;

/// `PF_REASS_ENABLED`.
pub const PF_REASS_ENABLED: u32 = 0x01;

/// `PF_REASS_NODF`.
pub const PF_REASS_NODF: u32 = 0x02;

/// `PF_SYNCOOKIES_NEVER`.
pub const PF_SYNCOOKIES_NEVER: u8 = 0;

/// `PF_SYNCOOKIES_ALWAYS`.
pub const PF_SYNCOOKIES_ALWAYS: u8 = 1;

/// `PF_SYNCOOKIES_ADAPTIVE`.
pub const PF_SYNCOOKIES_ADAPTIVE: u8 = 2;

/// `PF_SYNCOOKIES_MODE_MAX`.
pub const PF_SYNCOOKIES_MODE_MAX: u8 = PF_SYNCOOKIES_ADAPTIVE;

/// `PF_SYNCOOKIES_HIWATPCT`.
pub const PF_SYNCOOKIES_HIWATPCT: u32 = 25;

/// `PF_SYNCOOKIES_LOWATPCT`.
pub const PF_SYNCOOKIES_LOWATPCT: u32 = PF_SYNCOOKIES_HIWATPCT / 2;

/// `PF_PRIO_ZERO`: match "prio 0" packets.
pub const PF_PRIO_ZERO: u8 = 0xff;

/// `PFQS_FLOWQUEUE`.
pub const PFQS_FLOWQUEUE: u32 = 0x0001;

/// `PFQS_ROOTCLASS`.
pub const PFQS_ROOTCLASS: u32 = 0x0002;

/// `PFQS_DEFAULT`: maps to `HFSC_DEFAULTCLASS`.
pub const PFQS_DEFAULT: u32 = 0x1000;

/// `PF_DIVERT_NONE`.
pub const PF_DIVERT_NONE: u8 = 0;

/// `PF_DIVERT_TO`.
pub const PF_DIVERT_TO: u8 = 1;

/// `PF_DIVERT_REPLY`.
pub const PF_DIVERT_REPLY: u8 = 2;

/// `PF_DIVERT_PACKET`.
pub const PF_DIVERT_PACKET: u8 = 3;

/// `PFR_KTABLE_HIWAT`: number of tables.
pub const PFR_KTABLE_HIWAT: u32 = 1000;

/// `PFR_KENTRY_HIWAT`: number of table entries.
pub const PFR_KENTRY_HIWAT: u32 = 200_000;

/// `PFR_KENTRY_HIWAT_SMALL`: number of entries for tiny hosts.
pub const PFR_KENTRY_HIWAT_SMALL: u32 = 100_000;

/// `PFR_FLAG_DUMMY`.
pub const PFR_FLAG_DUMMY: i32 = 0x0000_0002;

/// `PFR_FLAG_FEEDBACK`.
pub const PFR_FLAG_FEEDBACK: i32 = 0x0000_0004;

/// `PFR_FLAG_CLSTATS`.
pub const PFR_FLAG_CLSTATS: i32 = 0x0000_0008;

/// `PFR_FLAG_ADDRSTOO`.
pub const PFR_FLAG_ADDRSTOO: i32 = 0x0000_0010;

/// `PFR_FLAG_REPLACE`.
pub const PFR_FLAG_REPLACE: i32 = 0x0000_0020;

/// `PFR_FLAG_ALLRSETS`.
pub const PFR_FLAG_ALLRSETS: i32 = 0x0000_0040;

/// `PFR_FLAG_ALLMASK`.
pub const PFR_FLAG_ALLMASK: i32 = 0x0000_007F;

/// `PFR_FLAG_USERIOCTL`.
pub const PFR_FLAG_USERIOCTL: i32 = 0x1000_0000;

/// `struct pf_addr_wrap`'s union `v`: an address and mask, an interface name, a table name, a
/// route label name or a route label id, by the wrap's `type`. Its 32 bytes; the members are
/// methods.
#[repr(C, align(4))]
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub struct PfAddrWrapV {
    /// The union's bytes.
    pub bytes: [u8; 32],
}

crate::abi_pod!(PfAddrWrapV { bytes: [u8; 32] });

impl PfAddrWrapV {
    /// `v.a.addr`.
    pub fn addr(&self) -> PfAddr {
        let mut a = PfAddr::zeroed();
        a.addr8.copy_from_slice(&self.bytes[..16]);
        a
    }

    /// `v.a.addr = a`.
    pub fn set_addr(&mut self, a: &PfAddr) {
        self.bytes[..16].copy_from_slice(&a.addr8);
    }

    /// `v.a.mask`.
    pub fn mask(&self) -> PfAddr {
        let mut a = PfAddr::zeroed();
        a.addr8.copy_from_slice(&self.bytes[16..]);
        a
    }

    /// `v.a.mask = a`.
    pub fn set_mask(&mut self, a: &PfAddr) {
        self.bytes[16..].copy_from_slice(&a.addr8);
    }

    /// `v.ifname`.
    pub fn ifname(&self) -> &[u8] {
        &self.bytes[..IFNAMSIZ]
    }

    /// `v.ifname`, writable.
    pub fn ifname_mut(&mut self) -> &mut [u8] {
        &mut self.bytes[..IFNAMSIZ]
    }

    /// `v.tblname`.
    pub fn tblname(&self) -> &[u8] {
        &self.bytes[..PF_TABLE_NAME_SIZE]
    }

    /// `v.tblname`, writable.
    pub fn tblname_mut(&mut self) -> &mut [u8] {
        &mut self.bytes[..PF_TABLE_NAME_SIZE]
    }

    /// `v.rtlabelname`.
    pub fn rtlabelname(&self) -> &[u8] {
        &self.bytes[..RTLABEL_LEN]
    }

    /// `v.rtlabelname`, writable.
    pub fn rtlabelname_mut(&mut self) -> &mut [u8] {
        &mut self.bytes[..RTLABEL_LEN]
    }

    /// `v.rtlabel`.
    pub fn rtlabel(&self) -> u32 {
        u32::from_ne_bytes([self.bytes[0], self.bytes[1], self.bytes[2], self.bytes[3]])
    }

    /// `v.rtlabel = l`.
    pub fn set_rtlabel(&mut self, l: u32) {
        self.bytes[..4].copy_from_slice(&l.to_ne_bytes());
    }
}

/// `struct pf_addr_wrap` as it crosses the ioctl boundary: an address operand of a rule or a
/// pool. Its union `p` (`struct pfi_dynaddr *dyn`, `struct pfr_ktable *tbl`, `int dyncnt`,
/// `int tblcnt`) is the word `p`: the kernel's object holds the operand's dynamic address or
/// table as a typed handle beside its wire image, and the word it copies out carries the count
/// alone, never an address.
#[repr(C)]
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub struct PfAddrWrapWire {
    /// `v`: the operand, by `type_`.
    pub v: PfAddrWrapV,
    /// `p`: a count outward (`dyncnt`, `tblcnt`), ignored inward (the C's pointer).
    pub p: u64,
    /// `type`: `PF_ADDR_*`.
    pub type_: u8,
    /// `iflags`: `PFI_AFLAG_*`.
    pub iflags: u8,
    /// The hole the C compiler leaves.
    pub _pad: [u8; 6],
}

crate::abi_pod!(PfAddrWrapWire {
    v: PfAddrWrapV,
    p: u64,
    type_: u8,
    iflags: u8,
    _pad: [u8; 6],
});

impl PfAddrWrapWire {
    /// `p.dyncnt` / `p.tblcnt`, the count a copy for user space carries.
    pub const fn cnt(&self) -> i32 {
        self.p as i32
    }

    /// `p.dyncnt = n` / `p.tblcnt = n`: the whole word, sign-extended, as LZ writes it (the C
    /// stores the `int` over the low half of the pointer it copied and leaves the high half;
    /// the image holds no pointer, so its word is the count alone).
    pub const fn set_cnt(&mut self, n: i32) {
        self.p = n as i64 as u64;
    }
}

/// `struct pf_rule_uid`.
#[repr(C)]
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub struct PfRuleUid {
    /// `uid[2]`.
    pub uid: [Uid; 2],
    /// `op`: `PF_OP_*`.
    pub op: u8,
    /// The hole the C compiler leaves.
    pub _pad: [u8; 3],
}

crate::abi_pod!(PfRuleUid {
    uid: [Uid; 2],
    op: u8,
    _pad: [u8; 3],
});

/// `struct pf_rule_gid`.
#[repr(C)]
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub struct PfRuleGid {
    /// `gid[2]` (`uid_t` in the C, as written).
    pub gid: [Uid; 2],
    /// `op`: `PF_OP_*`.
    pub op: u8,
    /// The hole the C compiler leaves.
    pub _pad: [u8; 3],
}

crate::abi_pod!(PfRuleGid {
    gid: [Uid; 2],
    op: u8,
    _pad: [u8; 3],
});

/// `struct pf_rule_addr` as it crosses: an address operand and its ports.
#[repr(C)]
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub struct PfRuleAddrWire {
    /// `addr`.
    pub addr: PfAddrWrapWire,
    /// `port[2]`.
    pub port: [u16; 2],
    /// `neg`.
    pub neg: u8,
    /// `port_op`: `PF_OP_*`.
    pub port_op: u8,
    /// `weight`.
    pub weight: u16,
}

crate::abi_pod!(PfRuleAddrWire {
    addr: PfAddrWrapWire,
    port: [u16; 2],
    neg: u8,
    port_op: u8,
    weight: u16,
});

/// `struct pf_threshold`: a rate (`limit` events in `seconds`), its running count scaled by
/// [`PF_THRESHOLD_MULT`] and the time of the last event.
#[repr(C)]
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub struct PfThreshold {
    /// `limit`.
    pub limit: u32,
    /// `seconds`.
    pub seconds: u32,
    /// `count`.
    pub count: u32,
    /// `last`.
    pub last: u32,
}

crate::abi_pod!(PfThreshold {
    limit: u32,
    seconds: u32,
    count: u32,
    last: u32,
});

/// `struct pf_poolhashkey`: a 128-bit hash key; `key16` and `key32` are views of `key8`.
#[repr(C, align(4))]
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub struct PfPoolhashkey {
    /// `key8`.
    pub key8: [u8; 16],
}

crate::abi_pod!(PfPoolhashkey { key8: [u8; 16] });

impl PfPoolhashkey {
    /// `key32[i]`.
    pub const fn key32(&self, i: usize) -> u32 {
        let b = &self.key8;
        u32::from_ne_bytes([b[4 * i], b[4 * i + 1], b[4 * i + 2], b[4 * i + 3]])
    }
}

/// `struct pf_pool` as it crosses: a translation or route-to pool of a rule. `kif` is a word
/// zero outward and ignored inward; the running members (`counter`, `tblidx`, `states`,
/// `curweight`) are a snapshot outward.
#[repr(C)]
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub struct PfPoolWire {
    /// `addr`.
    pub addr: PfAddrWrapWire,
    /// `key`.
    pub key: PfPoolhashkey,
    /// `counter`.
    pub counter: PfAddr,
    /// `ifname`.
    pub ifname: [u8; IFNAMSIZ],
    /// `kif`: the C's `struct pfi_kif *`, zero here.
    pub kif: u64,
    /// `tblidx`.
    pub tblidx: i32,
    /// The hole the C compiler leaves.
    pub _pad0: [u8; 4],
    /// `states`.
    pub states: u64,
    /// `curweight`.
    pub curweight: i32,
    /// `weight`.
    pub weight: u16,
    /// `proxy_port[2]`.
    pub proxy_port: [u16; 2],
    /// `port_op`.
    pub port_op: u8,
    /// `opts`: `PF_POOL_*`.
    pub opts: u8,
    /// The hole at the end.
    pub _pad1: [u8; 4],
}

crate::abi_pod!(PfPoolWire {
    addr: PfAddrWrapWire,
    key: PfPoolhashkey,
    counter: PfAddr,
    ifname: [u8; IFNAMSIZ],
    kif: u64,
    tblidx: i32,
    _pad0: [u8; 4],
    states: u64,
    curweight: i32,
    weight: u16,
    proxy_port: [u16; 2],
    port_op: u8,
    opts: u8,
    _pad1: [u8; 4],
});

/// `struct pf_rule`'s anonymous `max_src_conn_rate`.
#[repr(C)]
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub struct PfRuleConnRate {
    /// `limit`.
    pub limit: u32,
    /// `seconds`.
    pub seconds: u32,
}

crate::abi_pod!(PfRuleConnRate {
    limit: u32,
    seconds: u32,
});

/// `struct pf_rule`'s anonymous `statelim` and `sourcelim`.
#[repr(C)]
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub struct PfRuleLimiter {
    /// `id`.
    pub id: u8,
    /// The hole the C compiler leaves.
    pub _pad: [u8; 3],
    /// `limiter_action`: `PF_LIMITER_*`.
    pub limiter_action: i32,
}

crate::abi_pod!(PfRuleLimiter {
    id: u8,
    _pad: [u8; 3],
    limiter_action: i32,
});

/// `struct pf_rule`'s anonymous `divert`.
#[repr(C, align(4))]
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub struct PfRuleDivert {
    /// `addr`.
    pub addr: PfAddr,
    /// `port`.
    pub port: u16,
    /// `type`: `PF_DIVERT_*`.
    pub type_: u8,
    /// The hole the C compiler leaves.
    pub _pad: u8,
}

crate::abi_pod!(PfRuleDivert {
    addr: PfAddr,
    port: u16,
    type_: u8,
    _pad: u8,
});

/// `struct pf_rule` as it crosses the ioctl boundary (`struct pfioc_rule`'s `rule`), and the
/// immutable part of the kernel's rule (`kernel::net::pf::pfvar::PfRule`): every member, its
/// pointers (`skip[]`'s, `entries`, `kif`, `rcv_kif`, `anchor`, `overload_tbl`, the pools'
/// `kif`) as words. Inward they are ignored; outward they are zero but `skip[i]`, which carries
/// the target rule's number (`pf_ioctl.c`'s `DIOCGETRULE`), and the counters are the kernel
/// object's at the copy.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct PfRuleWire {
    /// `src`.
    pub src: PfRuleAddrWire,
    /// `dst`.
    pub dst: PfRuleAddrWire,
    /// `skip[PF_SKIP_COUNT]` (`union pf_rule_ptr`: the next rule that differs, or its `nr`).
    pub skip: [u64; PF_SKIP_COUNT],
    /// `label`.
    pub label: [u8; PF_RULE_LABEL_SIZE],
    /// `ifname`.
    pub ifname: [u8; IFNAMSIZ],
    /// `rcv_ifname`.
    pub rcv_ifname: [u8; IFNAMSIZ],
    /// `qname`.
    pub qname: [u8; PF_QNAME_SIZE],
    /// `pqname`.
    pub pqname: [u8; PF_QNAME_SIZE],
    /// `tagname`.
    pub tagname: [u8; PF_TAG_NAME_SIZE],
    /// `match_tagname`.
    pub match_tagname: [u8; PF_TAG_NAME_SIZE],
    /// `overload_tblname`.
    pub overload_tblname: [u8; PF_TABLE_NAME_SIZE],
    /// `entries` (`TAILQ_ENTRY`: two pointers).
    pub entries: [u64; 2],
    /// `nat`.
    pub nat: PfPoolWire,
    /// `rdr`.
    pub rdr: PfPoolWire,
    /// `route`.
    pub route: PfPoolWire,
    /// `pktrate`.
    pub pktrate: PfThreshold,
    /// `evaluations`.
    pub evaluations: u64,
    /// `packets[2]`.
    pub packets: [u64; 2],
    /// `bytes[2]`.
    pub bytes: [u64; 2],
    /// `kif`.
    pub kif: u64,
    /// `rcv_kif`.
    pub rcv_kif: u64,
    /// `anchor`.
    pub anchor: u64,
    /// `overload_tbl`.
    pub overload_tbl: u64,
    /// `os_fingerprint`.
    pub os_fingerprint: PfOsfp,
    /// `rtableid`.
    pub rtableid: i32,
    /// `onrdomain`.
    pub onrdomain: i32,
    /// `timeout[PFTM_MAX]`.
    pub timeout: [u32; PFTM_MAX],
    /// `states_cur`.
    pub states_cur: u32,
    /// `states_tot`.
    pub states_tot: u32,
    /// `max_states`.
    pub max_states: u32,
    /// `src_nodes`.
    pub src_nodes: u32,
    /// `max_src_nodes`.
    pub max_src_nodes: u32,
    /// `max_src_states`.
    pub max_src_states: u32,
    /// `max_src_conn`.
    pub max_src_conn: u32,
    /// `max_src_conn_rate`.
    pub max_src_conn_rate: PfRuleConnRate,
    /// `qid`.
    pub qid: u32,
    /// `pqid`.
    pub pqid: u32,
    /// `rt_listid`.
    pub rt_listid: u32,
    /// `nr`.
    pub nr: u32,
    /// `prob`.
    pub prob: u32,
    /// `cuid`.
    pub cuid: Uid,
    /// `cpid`.
    pub cpid: Pid,
    /// `return_icmp`.
    pub return_icmp: u16,
    /// `return_icmp6`.
    pub return_icmp6: u16,
    /// `max_mss`.
    pub max_mss: u16,
    /// `tag`.
    pub tag: u16,
    /// `match_tag`.
    pub match_tag: u16,
    /// `scrub_flags`.
    pub scrub_flags: u16,
    /// `delay`.
    pub delay: u16,
    /// The hole the C compiler leaves.
    pub _pad0: [u8; 2],
    /// `uid`.
    pub uid: PfRuleUid,
    /// `gid`.
    pub gid: PfRuleGid,
    /// `rule_flag`: `PFRULE_*`.
    pub rule_flag: u32,
    /// `action`.
    pub action: u8,
    /// `direction`.
    pub direction: u8,
    /// `log`.
    pub log: u8,
    /// `logif`.
    pub logif: u8,
    /// `quick`.
    pub quick: u8,
    /// `ifnot`.
    pub ifnot: u8,
    /// `match_tag_not`.
    pub match_tag_not: u8,
    /// `keep_state`: `PF_STATE_*`.
    pub keep_state: u8,
    /// `af`.
    pub af: SaFamily,
    /// `proto`.
    pub proto: u8,
    /// `type`: aux. value 256 is legit.
    pub type_: u16,
    /// `code`: aux. value 256 is legit.
    pub code: u16,
    /// `flags`.
    pub flags: u8,
    /// `flagset`.
    pub flagset: u8,
    /// `min_ttl`.
    pub min_ttl: u8,
    /// `allow_opts`.
    pub allow_opts: u8,
    /// `rt`.
    pub rt: u8,
    /// `return_ttl`.
    pub return_ttl: u8,
    /// `tos`.
    pub tos: u8,
    /// `set_tos`.
    pub set_tos: u8,
    /// `anchor_relative`.
    pub anchor_relative: u8,
    /// `anchor_wildcard`.
    pub anchor_wildcard: u8,
    /// `flush`: `PF_FLUSH*`.
    pub flush: u8,
    /// `prio`.
    pub prio: u8,
    /// `set_prio[2]`.
    pub set_prio: [u8; 2],
    /// `naf`.
    pub naf: SaFamily,
    /// `rcvifnot`.
    pub rcvifnot: u8,
    /// The hole the C compiler leaves.
    pub _pad1: [u8; 2],
    /// `statelim`.
    pub statelim: PfRuleLimiter,
    /// `sourcelim`.
    pub sourcelim: PfRuleLimiter,
    /// `divert`.
    pub divert: PfRuleDivert,
    /// The hole the C compiler leaves.
    pub _pad2: [u8; 4],
    /// `exptime`.
    pub exptime: Time,
}

crate::abi_pod!(PfRuleWire {
    src: PfRuleAddrWire,
    dst: PfRuleAddrWire,
    skip: [u64; PF_SKIP_COUNT],
    label: [u8; PF_RULE_LABEL_SIZE],
    ifname: [u8; IFNAMSIZ],
    rcv_ifname: [u8; IFNAMSIZ],
    qname: [u8; PF_QNAME_SIZE],
    pqname: [u8; PF_QNAME_SIZE],
    tagname: [u8; PF_TAG_NAME_SIZE],
    match_tagname: [u8; PF_TAG_NAME_SIZE],
    overload_tblname: [u8; PF_TABLE_NAME_SIZE],
    entries: [u64; 2],
    nat: PfPoolWire,
    rdr: PfPoolWire,
    route: PfPoolWire,
    pktrate: PfThreshold,
    evaluations: u64,
    packets: [u64; 2],
    bytes: [u64; 2],
    kif: u64,
    rcv_kif: u64,
    anchor: u64,
    overload_tbl: u64,
    os_fingerprint: PfOsfp,
    rtableid: i32,
    onrdomain: i32,
    timeout: [u32; PFTM_MAX],
    states_cur: u32,
    states_tot: u32,
    max_states: u32,
    src_nodes: u32,
    max_src_nodes: u32,
    max_src_states: u32,
    max_src_conn: u32,
    max_src_conn_rate: PfRuleConnRate,
    qid: u32,
    pqid: u32,
    rt_listid: u32,
    nr: u32,
    prob: u32,
    cuid: Uid,
    cpid: Pid,
    return_icmp: u16,
    return_icmp6: u16,
    max_mss: u16,
    tag: u16,
    match_tag: u16,
    scrub_flags: u16,
    delay: u16,
    _pad0: [u8; 2],
    uid: PfRuleUid,
    gid: PfRuleGid,
    rule_flag: u32,
    action: u8,
    direction: u8,
    log: u8,
    logif: u8,
    quick: u8,
    ifnot: u8,
    match_tag_not: u8,
    keep_state: u8,
    af: SaFamily,
    proto: u8,
    type_: u16,
    code: u16,
    flags: u8,
    flagset: u8,
    min_ttl: u8,
    allow_opts: u8,
    rt: u8,
    return_ttl: u8,
    tos: u8,
    set_tos: u8,
    anchor_relative: u8,
    anchor_wildcard: u8,
    flush: u8,
    prio: u8,
    set_prio: [u8; 2],
    naf: SaFamily,
    rcvifnot: u8,
    _pad1: [u8; 2],
    statelim: PfRuleLimiter,
    sourcelim: PfRuleLimiter,
    divert: PfRuleDivert,
    _pad2: [u8; 4],
    exptime: Time,
});

impl PfRuleWire {
    /// The all-zero rule (`memset(rule, 0, sizeof(*rule))`, `PR_ZERO`).
    pub const fn zeroed() -> Self {
        let a = PfAddrWrapWire {
            v: PfAddrWrapV { bytes: [0; 32] },
            p: 0,
            type_: 0,
            iflags: 0,
            _pad: [0; 6],
        };
        let ra = PfRuleAddrWire {
            addr: a,
            port: [0; 2],
            neg: 0,
            port_op: 0,
            weight: 0,
        };
        let pool = PfPoolWire {
            addr: a,
            key: PfPoolhashkey { key8: [0; 16] },
            counter: PfAddr::zeroed(),
            ifname: [0; IFNAMSIZ],
            kif: 0,
            tblidx: 0,
            _pad0: [0; 4],
            states: 0,
            curweight: 0,
            weight: 0,
            proxy_port: [0; 2],
            port_op: 0,
            opts: 0,
            _pad1: [0; 4],
        };
        let lim = PfRuleLimiter {
            id: 0,
            _pad: [0; 3],
            limiter_action: 0,
        };
        Self {
            src: ra,
            dst: ra,
            skip: [0; PF_SKIP_COUNT],
            label: [0; PF_RULE_LABEL_SIZE],
            ifname: [0; IFNAMSIZ],
            rcv_ifname: [0; IFNAMSIZ],
            qname: [0; PF_QNAME_SIZE],
            pqname: [0; PF_QNAME_SIZE],
            tagname: [0; PF_TAG_NAME_SIZE],
            match_tagname: [0; PF_TAG_NAME_SIZE],
            overload_tblname: [0; PF_TABLE_NAME_SIZE],
            entries: [0; 2],
            nat: pool,
            rdr: pool,
            route: pool,
            pktrate: PfThreshold {
                limit: 0,
                seconds: 0,
                count: 0,
                last: 0,
            },
            evaluations: 0,
            packets: [0; 2],
            bytes: [0; 2],
            kif: 0,
            rcv_kif: 0,
            anchor: 0,
            overload_tbl: 0,
            os_fingerprint: 0,
            rtableid: 0,
            onrdomain: 0,
            timeout: [0; PFTM_MAX],
            states_cur: 0,
            states_tot: 0,
            max_states: 0,
            src_nodes: 0,
            max_src_nodes: 0,
            max_src_states: 0,
            max_src_conn: 0,
            max_src_conn_rate: PfRuleConnRate {
                limit: 0,
                seconds: 0,
            },
            qid: 0,
            pqid: 0,
            rt_listid: 0,
            nr: 0,
            prob: 0,
            cuid: 0,
            cpid: 0,
            return_icmp: 0,
            return_icmp6: 0,
            max_mss: 0,
            tag: 0,
            match_tag: 0,
            scrub_flags: 0,
            delay: 0,
            _pad0: [0; 2],
            uid: PfRuleUid {
                uid: [0; 2],
                op: 0,
                _pad: [0; 3],
            },
            gid: PfRuleGid {
                gid: [0; 2],
                op: 0,
                _pad: [0; 3],
            },
            rule_flag: 0,
            action: 0,
            direction: 0,
            log: 0,
            logif: 0,
            quick: 0,
            ifnot: 0,
            match_tag_not: 0,
            keep_state: 0,
            af: 0,
            proto: 0,
            type_: 0,
            code: 0,
            flags: 0,
            flagset: 0,
            min_ttl: 0,
            allow_opts: 0,
            rt: 0,
            return_ttl: 0,
            tos: 0,
            set_tos: 0,
            anchor_relative: 0,
            anchor_wildcard: 0,
            flush: 0,
            prio: 0,
            set_prio: [0; 2],
            naf: 0,
            rcvifnot: 0,
            _pad1: [0; 2],
            statelim: lim,
            sourcelim: lim,
            divert: PfRuleDivert {
                addr: PfAddr::zeroed(),
                port: 0,
                type_: 0,
                _pad: 0,
            },
            _pad2: [0; 4],
            exptime: 0,
        }
    }
}

impl Default for PfRuleWire {
    fn default() -> Self {
        Self::zeroed()
    }
}

/// `struct pf_src_node` as `DIOCGETSRCNODES` copies it out: the tree entry, `rule` (a rule
/// pointer the C leaves in the copy) and `kif` are words; the kernel's object
/// (`kernel::net::pf::pfvar::PfSrcNode`) writes the rule's number into `rule` and zeroes the
/// others.
#[repr(C)]
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub struct PfSrcNodeWire {
    /// `entry` (`RB_ENTRY`: three pointers and the colour).
    pub entry: [u64; 4],
    /// `addr`.
    pub addr: PfAddr,
    /// `raddr`.
    pub raddr: PfAddr,
    /// `rule` (`union pf_rule_ptr`).
    pub rule: u64,
    /// `kif`.
    pub kif: u64,
    /// `bytes[2]`.
    pub bytes: [u64; 2],
    /// `packets[2]`.
    pub packets: [u64; 2],
    /// `states`.
    pub states: u32,
    /// `conn`.
    pub conn: u32,
    /// `conn_rate`.
    pub conn_rate: PfThreshold,
    /// `creation`.
    pub creation: i32,
    /// `expire`.
    pub expire: i32,
    /// `af`.
    pub af: SaFamily,
    /// `naf`.
    pub naf: SaFamily,
    /// `type`: `PF_SN_*`.
    pub type_: u8,
    /// The hole at the end.
    pub _pad: [u8; 5],
}

crate::abi_pod!(PfSrcNodeWire {
    entry: [u64; 4],
    addr: PfAddr,
    raddr: PfAddr,
    rule: u64,
    kif: u64,
    bytes: [u64; 2],
    packets: [u64; 2],
    states: u32,
    conn: u32,
    conn_rate: PfThreshold,
    creation: i32,
    expire: i32,
    af: SaFamily,
    naf: SaFamily,
    type_: u8,
    _pad: [u8; 5],
});

/// `struct pfi_kif` as `DIOCIGETIFACES` copies it out (`pfi_get_ifaces`): the name, the
/// counters and the counts. The C copies the kernel's object whole, its tree links, the
/// interface, group and hook pointers and its list head included (`pf_if.c`'s
/// `pfi_get_ifaces`); those words hold no address here (decision 59, 5a-D4: no kernel address
/// reaches user space; `docs/OPENBSD_BUGS.md`): all zero but `pfik_ifp`.
#[repr(C)]
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub struct PfiKifWire {
    /// `pfik_name`.
    pub pfik_name: [u8; IFNAMSIZ],
    /// `pfik_tree` (`RB_ENTRY`), zero.
    pub pfik_tree: [u64; 4],
    /// `pfik_packets[2][2][2]`: \[af\]\[in, out\]\[pass, block\].
    pub pfik_packets: [[[u64; 2]; 2]; 2],
    /// `pfik_bytes[2][2][2]`.
    pub pfik_bytes: [[[u64; 2]; 2]; 2],
    /// `pfik_tzero`.
    pub pfik_tzero: Time,
    /// `pfik_flags`.
    pub pfik_flags: i32,
    /// `pfik_flags_new`.
    pub pfik_flags_new: i32,
    /// `pfik_ah_cookie`, zero.
    pub pfik_ah_cookie: u64,
    /// `pfik_ifp`: 1 when the kif has an interface, 0 when it has none (a group, a name
    /// nothing has attached): `snmpd_metrics(8)` compares the word with NULL.
    pub pfik_ifp: u64,
    /// `pfik_group`, zero.
    pub pfik_group: u64,
    /// `pfik_states`.
    pub pfik_states: i32,
    /// `pfik_rules`.
    pub pfik_rules: i32,
    /// `pfik_routes`.
    pub pfik_routes: i32,
    /// `pfik_srcnodes`.
    pub pfik_srcnodes: i32,
    /// `pfik_flagrefs`.
    pub pfik_flagrefs: i32,
    /// The hole the C compiler leaves.
    pub _pad: [u8; 4],
    /// `pfik_dynaddrs` (`TAILQ_HEAD`: two pointers), zero.
    pub pfik_dynaddrs: [u64; 2],
}

crate::abi_pod!(PfiKifWire {
    pfik_name: [u8; IFNAMSIZ],
    pfik_tree: [u64; 4],
    pfik_packets: [[[u64; 2]; 2]; 2],
    pfik_bytes: [[[u64; 2]; 2]; 2],
    pfik_tzero: Time,
    pfik_flags: i32,
    pfik_flags_new: i32,
    pfik_ah_cookie: u64,
    pfik_ifp: u64,
    pfik_group: u64,
    pfik_states: i32,
    pfik_rules: i32,
    pfik_routes: i32,
    pfik_srcnodes: i32,
    pfik_flagrefs: i32,
    _pad: [u8; 4],
    pfik_dynaddrs: [u64; 2],
});

/// `struct pf_status` as `DIOCGETSTATUS` copies it out (`pf_status_read`): the snapshot of
/// the kernel's counters (`kernel::net::pf::pfvar::PfStatus`), which are atomics written as
/// the C writes its members.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct PfStatusWire {
    /// `counters[PFRES_MAX]`.
    pub counters: [u64; PFRES_MAX],
    /// `lcounters[LCNT_MAX]`: limit counters.
    pub lcounters: [u64; LCNT_MAX],
    /// `fcounters[FCNT_MAX]`.
    pub fcounters: [u64; FCNT_MAX],
    /// `scounters[SCNT_MAX]`.
    pub scounters: [u64; SCNT_MAX],
    /// `ncounters[NCNT_MAX]`.
    pub ncounters: [u64; NCNT_MAX],
    /// `pcounters[2][2][3]`.
    pub pcounters: [[[u64; 3]; 2]; 2],
    /// `bcounters[2][2]`.
    pub bcounters: [[u64; 2]; 2],
    /// `stateid`.
    pub stateid: u64,
    /// `syncookies_inflight[2]`: unACKed SYNcookies.
    pub syncookies_inflight: [u64; 2],
    /// `since`.
    pub since: Time,
    /// `running`.
    pub running: u32,
    /// `states`.
    pub states: u32,
    /// `states_halfopen`.
    pub states_halfopen: u32,
    /// `src_nodes`.
    pub src_nodes: u32,
    /// `fragments`.
    pub fragments: u32,
    /// `debug`.
    pub debug: u32,
    /// `hostid`.
    pub hostid: u32,
    /// `reass`: reassembly.
    pub reass: u32,
    /// `syncookies_active`.
    pub syncookies_active: u8,
    /// `syncookies_mode`: never/always/adaptive.
    pub syncookies_mode: u8,
    /// `pad[2]`.
    pub pad: [u8; 2],
    /// `ifname`.
    pub ifname: [u8; IFNAMSIZ],
    /// `pf_chksum`.
    pub pf_chksum: [u8; PF_MD5_DIGEST_LENGTH],
    /// The hole at the end.
    pub _pad: [u8; 4],
}

crate::abi_pod!(PfStatusWire {
    counters: [u64; PFRES_MAX],
    lcounters: [u64; LCNT_MAX],
    fcounters: [u64; FCNT_MAX],
    scounters: [u64; SCNT_MAX],
    ncounters: [u64; NCNT_MAX],
    pcounters: [[[u64; 3]; 2]; 2],
    bcounters: [[u64; 2]; 2],
    stateid: u64,
    syncookies_inflight: [u64; 2],
    since: Time,
    running: u32,
    states: u32,
    states_halfopen: u32,
    src_nodes: u32,
    fragments: u32,
    debug: u32,
    hostid: u32,
    reass: u32,
    syncookies_active: u8,
    syncookies_mode: u8,
    pad: [u8; 2],
    ifname: [u8; IFNAMSIZ],
    pf_chksum: [u8; PF_MD5_DIGEST_LENGTH],
    _pad: [u8; 4],
});

impl PfStatusWire {
    /// All zero.
    pub const fn zeroed() -> Self {
        Self {
            counters: [0; PFRES_MAX],
            lcounters: [0; LCNT_MAX],
            fcounters: [0; FCNT_MAX],
            scounters: [0; SCNT_MAX],
            ncounters: [0; NCNT_MAX],
            pcounters: [[[0; 3]; 2]; 2],
            bcounters: [[0; 2]; 2],
            stateid: 0,
            syncookies_inflight: [0; 2],
            since: 0,
            running: 0,
            states: 0,
            states_halfopen: 0,
            src_nodes: 0,
            fragments: 0,
            debug: 0,
            hostid: 0,
            reass: 0,
            syncookies_active: 0,
            syncookies_mode: 0,
            pad: [0; 2],
            ifname: [0; IFNAMSIZ],
            pf_chksum: [0; PF_MD5_DIGEST_LENGTH],
            _pad: [0; 4],
        }
    }
}

impl Default for PfStatusWire {
    fn default() -> Self {
        Self::zeroed()
    }
}

/// `struct pf_queue_bwspec`.
#[repr(C)]
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub struct PfQueueBwspec {
    /// `absolute`.
    pub absolute: u64,
    /// `percent`.
    pub percent: u32,
    /// The hole at the end.
    pub _pad: [u8; 4],
}

crate::abi_pod!(PfQueueBwspec {
    absolute: u64,
    percent: u32,
    _pad: [u8; 4],
});

/// `struct pf_queue_scspec`: a service curve.
#[repr(C)]
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub struct PfQueueScspec {
    /// `m1`.
    pub m1: PfQueueBwspec,
    /// `m2`.
    pub m2: PfQueueBwspec,
    /// `d`.
    pub d: u32,
    /// The hole at the end.
    pub _pad: [u8; 4],
}

crate::abi_pod!(PfQueueScspec {
    m1: PfQueueBwspec,
    m2: PfQueueBwspec,
    d: u32,
    _pad: [u8; 4],
});

/// `struct pf_queue_fqspec`.
#[repr(C)]
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub struct PfQueueFqspec {
    /// `flows`.
    pub flows: u32,
    /// `quantum`.
    pub quantum: u32,
    /// `target`.
    pub target: u32,
    /// `interval`.
    pub interval: u32,
}

crate::abi_pod!(PfQueueFqspec {
    flows: u32,
    quantum: u32,
    target: u32,
    interval: u32,
});

/// `struct pf_queuespec` as it crosses (`struct pfioc_queue`'s `queue`): the list entry and
/// `kif` are words, ignored inward and zero outward.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct PfQueuespecWire {
    /// `entries` (`TAILQ_ENTRY`: two pointers).
    pub entries: [u64; 2],
    /// `qname`.
    pub qname: [u8; PF_QNAME_SIZE],
    /// `parent`.
    pub parent: [u8; PF_QNAME_SIZE],
    /// `ifname`.
    pub ifname: [u8; IFNAMSIZ],
    /// `realtime`.
    pub realtime: PfQueueScspec,
    /// `linkshare`.
    pub linkshare: PfQueueScspec,
    /// `upperlimit`.
    pub upperlimit: PfQueueScspec,
    /// `flowqueue`.
    pub flowqueue: PfQueueFqspec,
    /// `kif`.
    pub kif: u64,
    /// `flags`: `PFQS_*`.
    pub flags: u32,
    /// `qlimit`.
    pub qlimit: u32,
    /// `qid`.
    pub qid: u32,
    /// `parent_qid`.
    pub parent_qid: u32,
}

crate::abi_pod!(PfQueuespecWire {
    entries: [u64; 2],
    qname: [u8; PF_QNAME_SIZE],
    parent: [u8; PF_QNAME_SIZE],
    ifname: [u8; IFNAMSIZ],
    realtime: PfQueueScspec,
    linkshare: PfQueueScspec,
    upperlimit: PfQueueScspec,
    flowqueue: PfQueueFqspec,
    kif: u64,
    flags: u32,
    qlimit: u32,
    qid: u32,
    parent_qid: u32,
});

impl PfQueuespecWire {
    /// All zero.
    pub const fn zeroed() -> Self {
        let bw = PfQueueBwspec {
            absolute: 0,
            percent: 0,
            _pad: [0; 4],
        };
        let sc = PfQueueScspec {
            m1: bw,
            m2: bw,
            d: 0,
            _pad: [0; 4],
        };
        Self {
            entries: [0; 2],
            qname: [0; PF_QNAME_SIZE],
            parent: [0; PF_QNAME_SIZE],
            ifname: [0; IFNAMSIZ],
            realtime: sc,
            linkshare: sc,
            upperlimit: sc,
            flowqueue: PfQueueFqspec {
                flows: 0,
                quantum: 0,
                target: 0,
                interval: 0,
            },
            kif: 0,
            flags: 0,
            qlimit: 0,
            qid: 0,
            parent_qid: 0,
        }
    }
}

impl Default for PfQueuespecWire {
    fn default() -> Self {
        Self::zeroed()
    }
}

/// `struct pf_state_cmp`: the key of a state by id, as `struct pfioc_state_kill` carries it.
#[repr(C)]
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub struct PfStateCmp {
    /// `id`.
    pub id: u64,
    /// `creatorid`.
    pub creatorid: u32,
    /// `direction`.
    pub direction: u8,
    /// `pad[3]`.
    pub pad: [u8; 3],
}

crate::abi_pod!(PfStateCmp {
    id: u64,
    creatorid: u32,
    direction: u8,
    pad: [u8; 3],
});

/// `struct pfioc_rule`: a rule and where it goes. Its two paths and its rule make 3,424
/// bytes: never a local of the kernel.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct PfiocRule {
    /// `action`: `PF_CHANGE_*`, `PF_GET_*`.
    pub action: u32,
    /// `ticket`.
    pub ticket: u32,
    /// `nr`.
    pub nr: u32,
    /// `anchor`.
    pub anchor: [u8; PATH_MAX],
    /// `anchor_call`.
    pub anchor_call: [u8; PATH_MAX],
    /// A hole the C compiler leaves.
    pub _pad: [u8; 4],
    /// `rule`.
    pub rule: PfRuleWire,
}

crate::abi_pod!(PfiocRule {
    action: u32,
    ticket: u32,
    nr: u32,
    anchor: [u8; PATH_MAX],
    anchor_call: [u8; PATH_MAX],
    _pad: [u8; 4],
    rule: PfRuleWire,
});

/// `struct pfioc_src_node_kill`.
#[repr(C)]
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub struct PfiocSrcNodeKill {
    /// `psnk_af`.
    pub psnk_af: SaFamily,
    /// A hole the C compiler leaves.
    pub _pad0: [u8; 7],
    /// `psnk_src`.
    pub psnk_src: PfRuleAddrWire,
    /// `psnk_dst`.
    pub psnk_dst: PfRuleAddrWire,
    /// `psnk_killed`.
    pub psnk_killed: u32,
    /// A hole the C compiler leaves.
    pub _pad1: [u8; 4],
}

crate::abi_pod!(PfiocSrcNodeKill {
    psnk_af: SaFamily,
    _pad0: [u8; 7],
    psnk_src: PfRuleAddrWire,
    psnk_dst: PfRuleAddrWire,
    psnk_killed: u32,
    _pad1: [u8; 4],
});

/// `struct pfioc_state_kill`.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct PfiocStateKill {
    /// `psk_pfcmp`.
    pub psk_pfcmp: PfStateCmp,
    /// `psk_af`.
    pub psk_af: SaFamily,
    /// A hole the C compiler leaves.
    pub _pad0: [u8; 3],
    /// `psk_proto`.
    pub psk_proto: i32,
    /// `psk_src`.
    pub psk_src: PfRuleAddrWire,
    /// `psk_dst`.
    pub psk_dst: PfRuleAddrWire,
    /// `psk_ifname`.
    pub psk_ifname: [u8; IFNAMSIZ],
    /// `psk_label`.
    pub psk_label: [u8; PF_RULE_LABEL_SIZE],
    /// `psk_killed`.
    pub psk_killed: u32,
    /// `psk_rdomain`.
    pub psk_rdomain: u16,
    /// A hole the C compiler leaves.
    pub _pad1: [u8; 2],
}

crate::abi_pod!(PfiocStateKill {
    psk_pfcmp: PfStateCmp,
    psk_af: SaFamily,
    _pad0: [u8; 3],
    psk_proto: i32,
    psk_src: PfRuleAddrWire,
    psk_dst: PfRuleAddrWire,
    psk_ifname: [u8; IFNAMSIZ],
    psk_label: [u8; PF_RULE_LABEL_SIZE],
    psk_killed: u32,
    psk_rdomain: u16,
    _pad1: [u8; 2],
});

/// `struct pfioc_queue`.
#[repr(C)]
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub struct PfiocQueue {
    /// `ticket`.
    pub ticket: u32,
    /// `nr`.
    pub nr: u32,
    /// `queue`.
    pub queue: PfQueuespecWire,
}

crate::abi_pod!(PfiocQueue {
    ticket: u32,
    nr: u32,
    queue: PfQueuespecWire,
});

/// `struct pfioc_qstats`.
#[repr(C)]
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub struct PfiocQstats {
    /// `ticket`.
    pub ticket: u32,
    /// `nr`.
    pub nr: u32,
    /// `queue`.
    pub queue: PfQueuespecWire,
    /// `buf`: a user address.
    pub buf: usize,
    /// `nbytes`.
    pub nbytes: i32,
    /// A hole the C compiler leaves.
    pub _pad: [u8; 4],
}

crate::abi_pod!(PfiocQstats {
    ticket: u32,
    nr: u32,
    queue: PfQueuespecWire,
    buf: usize,
    nbytes: i32,
    _pad: [u8; 4],
});

/// `struct pfioc_table`. The header names three members twice or more: the other names are in
/// each member's line.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct PfiocTable {
    /// `pfrio_table`.
    pub pfrio_table: PfrTable,
    /// `pfrio_buffer`: a user address.
    pub pfrio_buffer: usize,
    /// `pfrio_esize`.
    pub pfrio_esize: i32,
    /// `pfrio_size`.
    pub pfrio_size: i32,
    /// `pfrio_size2`, also `pfrio_naddr` and `pfrio_setflag`.
    pub pfrio_size2: i32,
    /// `pfrio_nadd`, also `pfrio_exists`, `pfrio_nzero`, `pfrio_nmatch` and
    /// `pfrio_clrflag`.
    pub pfrio_nadd: i32,
    /// `pfrio_ndel`.
    pub pfrio_ndel: i32,
    /// `pfrio_nchange`.
    pub pfrio_nchange: i32,
    /// `pfrio_flags`.
    pub pfrio_flags: i32,
    /// `pfrio_ticket`.
    pub pfrio_ticket: u32,
}

crate::abi_pod!(PfiocTable {
    pfrio_table: PfrTable,
    pfrio_buffer: usize,
    pfrio_esize: i32,
    pfrio_size: i32,
    pfrio_size2: i32,
    pfrio_nadd: i32,
    pfrio_ndel: i32,
    pfrio_nchange: i32,
    pfrio_flags: i32,
    pfrio_ticket: u32,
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

/// `DIOCADDRULE`.
pub const DIOCADDRULE: u64 = diowr::<PfiocRule>(4);

/// `DIOCGETRULES`.
pub const DIOCGETRULES: u64 = diowr::<PfiocRule>(6);

/// `DIOCGETRULE`.
pub const DIOCGETRULE: u64 = diowr::<PfiocRule>(7);

/// `DIOCCLRSTATES`.
pub const DIOCCLRSTATES: u64 = diowr::<PfiocStateKill>(18);

/// `DIOCGETSTATE`.
pub const DIOCGETSTATE: u64 = diowr::<PfiocState>(19);

/// `DIOCSETSTATUSIF`.
pub const DIOCSETSTATUSIF: u64 = diowr::<PfiocIface>(20);

/// `DIOCGETSTATUS`.
pub const DIOCGETSTATUS: u64 = diowr::<PfStatusWire>(21);

/// `DIOCCLRSTATUS`.
pub const DIOCCLRSTATUS: u64 = diowr::<PfiocIface>(22);

/// `DIOCNATLOOK`.
pub const DIOCNATLOOK: u64 = diowr::<PfiocNatlook>(23);

/// `DIOCSETDEBUG`.
pub const DIOCSETDEBUG: u64 = diowr::<u32>(24);

/// `DIOCGETSTATES`.
pub const DIOCGETSTATES: u64 = diowr::<PfiocStates>(25);

/// `DIOCCHANGERULE`.
pub const DIOCCHANGERULE: u64 = diowr::<PfiocRule>(26);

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

/// `DIOCKILLSTATES`.
pub const DIOCKILLSTATES: u64 = diowr::<PfiocStateKill>(41);

/// `DIOCGETRULESETS`.
pub const DIOCGETRULESETS: u64 = diowr::<PfiocRuleset>(58);

/// `DIOCGETRULESET`.
pub const DIOCGETRULESET: u64 = diowr::<PfiocRuleset>(59);

/// `DIOCRCLRTABLES`.
pub const DIOCRCLRTABLES: u64 = diowr::<PfiocTable>(60);

/// `DIOCRADDTABLES`.
pub const DIOCRADDTABLES: u64 = diowr::<PfiocTable>(61);

/// `DIOCRDELTABLES`.
pub const DIOCRDELTABLES: u64 = diowr::<PfiocTable>(62);

/// `DIOCRGETTABLES`.
pub const DIOCRGETTABLES: u64 = diowr::<PfiocTable>(63);

/// `DIOCRGETTSTATS`.
pub const DIOCRGETTSTATS: u64 = diowr::<PfiocTable>(64);

/// `DIOCRCLRTSTATS`.
pub const DIOCRCLRTSTATS: u64 = diowr::<PfiocTable>(65);

/// `DIOCRCLRADDRS`.
pub const DIOCRCLRADDRS: u64 = diowr::<PfiocTable>(66);

/// `DIOCRADDADDRS`.
pub const DIOCRADDADDRS: u64 = diowr::<PfiocTable>(67);

/// `DIOCRDELADDRS`.
pub const DIOCRDELADDRS: u64 = diowr::<PfiocTable>(68);

/// `DIOCRSETADDRS`.
pub const DIOCRSETADDRS: u64 = diowr::<PfiocTable>(69);

/// `DIOCRGETADDRS`.
pub const DIOCRGETADDRS: u64 = diowr::<PfiocTable>(70);

/// `DIOCRGETASTATS`.
pub const DIOCRGETASTATS: u64 = diowr::<PfiocTable>(71);

/// `DIOCRCLRASTATS`.
pub const DIOCRCLRASTATS: u64 = diowr::<PfiocTable>(72);

/// `DIOCRTSTADDRS`.
pub const DIOCRTSTADDRS: u64 = diowr::<PfiocTable>(73);

/// `DIOCRSETTFLAGS`.
pub const DIOCRSETTFLAGS: u64 = diowr::<PfiocTable>(74);

/// `DIOCRINADEFINE`.
pub const DIOCRINADEFINE: u64 = diowr::<PfiocTable>(77);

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

/// `DIOCKILLSRCNODES`.
pub const DIOCKILLSRCNODES: u64 = diowr::<PfiocSrcNodeKill>(91);

/// `DIOCSETREASS`.
pub const DIOCSETREASS: u64 = diowr::<u32>(92);

/// `DIOCADDQUEUE`.
pub const DIOCADDQUEUE: u64 = diowr::<PfiocQueue>(93);

/// `DIOCGETQUEUES`.
pub const DIOCGETQUEUES: u64 = diowr::<PfiocQueue>(94);

/// `DIOCGETQUEUE`.
pub const DIOCGETQUEUE: u64 = diowr::<PfiocQueue>(95);

/// `DIOCGETQSTATS`.
pub const DIOCGETQSTATS: u64 = diowr::<PfiocQstats>(96);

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

    assert!(size_of::<PfrTable>() == 1064 && align_of::<PfrTable>() == 4);
    assert!(offset_of!(PfrTable, pfrt_anchor) == 0);
    assert!(offset_of!(PfrTable, pfrt_name) == 1024);
    assert!(offset_of!(PfrTable, pfrt_flags) == 1056);
    assert!(offset_of!(PfrTable, pfrt_fback) == 1060);
    assert!(offset_of!(PfrTable, _pad) == 1061);

    assert!(size_of::<PfrTstats>() == 1232 && align_of::<PfrTstats>() == 8);
    assert!(offset_of!(PfrTstats, pfrts_t) == 0);
    assert!(offset_of!(PfrTstats, pfrts_packets) == 1064);
    assert!(offset_of!(PfrTstats, pfrts_bytes) == 1128);
    assert!(offset_of!(PfrTstats, pfrts_match) == 1192);
    assert!(offset_of!(PfrTstats, pfrts_nomatch) == 1200);
    assert!(offset_of!(PfrTstats, pfrts_tzero) == 1208);
    assert!(offset_of!(PfrTstats, pfrts_cnt) == 1216);
    assert!(offset_of!(PfrTstats, pfrts_refcnt) == 1220);
    assert!(offset_of!(PfrTstats, _pad) == 1228);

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
// The wire images of the five structures that are also kernel objects (N8.5a) and of the
// structures inside them, complete: every size and member's offset, padding included, worked out
// from the declarations of `<net/pfvar.h>` on LP64.
const _: () = {
    use core::mem::{align_of, offset_of, size_of};

    assert!(size_of::<PfAddrWrapV>() == 32);
    assert!(offset_of!(PfAddrWrapV, bytes) == 0);

    assert!(size_of::<PfAddrWrapWire>() == 48 && align_of::<PfAddrWrapWire>() == 8);
    assert!(offset_of!(PfAddrWrapWire, v) == 0);
    assert!(offset_of!(PfAddrWrapWire, p) == 32);
    assert!(offset_of!(PfAddrWrapWire, type_) == 40);
    assert!(offset_of!(PfAddrWrapWire, iflags) == 41);
    assert!(offset_of!(PfAddrWrapWire, _pad) == 42);

    assert!(size_of::<PfRuleUid>() == 12 && align_of::<PfRuleUid>() == 4);
    assert!(offset_of!(PfRuleUid, uid) == 0);
    assert!(offset_of!(PfRuleUid, op) == 8);
    assert!(offset_of!(PfRuleUid, _pad) == 9);

    assert!(size_of::<PfRuleGid>() == 12 && align_of::<PfRuleGid>() == 4);
    assert!(offset_of!(PfRuleGid, gid) == 0);
    assert!(offset_of!(PfRuleGid, op) == 8);
    assert!(offset_of!(PfRuleGid, _pad) == 9);

    assert!(size_of::<PfRuleAddrWire>() == 56 && align_of::<PfRuleAddrWire>() == 8);
    assert!(offset_of!(PfRuleAddrWire, addr) == 0);
    assert!(offset_of!(PfRuleAddrWire, port) == 48);
    assert!(offset_of!(PfRuleAddrWire, neg) == 52);
    assert!(offset_of!(PfRuleAddrWire, port_op) == 53);
    assert!(offset_of!(PfRuleAddrWire, weight) == 54);

    assert!(size_of::<PfThreshold>() == 16 && align_of::<PfThreshold>() == 4);
    assert!(offset_of!(PfThreshold, limit) == 0);
    assert!(offset_of!(PfThreshold, seconds) == 4);
    assert!(offset_of!(PfThreshold, count) == 8);
    assert!(offset_of!(PfThreshold, last) == 12);

    assert!(size_of::<PfPoolhashkey>() == 16);
    assert!(offset_of!(PfPoolhashkey, key8) == 0);

    assert!(size_of::<PfPoolWire>() == 136 && align_of::<PfPoolWire>() == 8);
    assert!(offset_of!(PfPoolWire, addr) == 0);
    assert!(offset_of!(PfPoolWire, key) == 48);
    assert!(offset_of!(PfPoolWire, counter) == 64);
    assert!(offset_of!(PfPoolWire, ifname) == 80);
    assert!(offset_of!(PfPoolWire, kif) == 96);
    assert!(offset_of!(PfPoolWire, tblidx) == 104);
    assert!(offset_of!(PfPoolWire, _pad0) == 108);
    assert!(offset_of!(PfPoolWire, states) == 112);
    assert!(offset_of!(PfPoolWire, curweight) == 120);
    assert!(offset_of!(PfPoolWire, weight) == 124);
    assert!(offset_of!(PfPoolWire, proxy_port) == 126);
    assert!(offset_of!(PfPoolWire, port_op) == 130);
    assert!(offset_of!(PfPoolWire, opts) == 131);
    assert!(offset_of!(PfPoolWire, _pad1) == 132);

    assert!(size_of::<PfRuleConnRate>() == 8 && align_of::<PfRuleConnRate>() == 4);
    assert!(offset_of!(PfRuleConnRate, limit) == 0);
    assert!(offset_of!(PfRuleConnRate, seconds) == 4);

    assert!(size_of::<PfRuleLimiter>() == 8 && align_of::<PfRuleLimiter>() == 4);
    assert!(offset_of!(PfRuleLimiter, id) == 0);
    assert!(offset_of!(PfRuleLimiter, _pad) == 1);
    assert!(offset_of!(PfRuleLimiter, limiter_action) == 4);

    assert!(size_of::<PfRuleDivert>() == 20);
    assert!(offset_of!(PfRuleDivert, addr) == 0);
    assert!(offset_of!(PfRuleDivert, port) == 16);
    assert!(offset_of!(PfRuleDivert, type_) == 18);
    assert!(offset_of!(PfRuleDivert, _pad) == 19);

    assert!(size_of::<PfRuleWire>() == 1360 && align_of::<PfRuleWire>() == 8);
    assert!(offset_of!(PfRuleWire, src) == 0);
    assert!(offset_of!(PfRuleWire, dst) == 56);
    assert!(offset_of!(PfRuleWire, skip) == 112);
    assert!(offset_of!(PfRuleWire, label) == 184);
    assert!(offset_of!(PfRuleWire, ifname) == 248);
    assert!(offset_of!(PfRuleWire, rcv_ifname) == 264);
    assert!(offset_of!(PfRuleWire, qname) == 280);
    assert!(offset_of!(PfRuleWire, pqname) == 344);
    assert!(offset_of!(PfRuleWire, tagname) == 408);
    assert!(offset_of!(PfRuleWire, match_tagname) == 472);
    assert!(offset_of!(PfRuleWire, overload_tblname) == 536);
    assert!(offset_of!(PfRuleWire, entries) == 568);
    assert!(offset_of!(PfRuleWire, nat) == 584);
    assert!(offset_of!(PfRuleWire, rdr) == 720);
    assert!(offset_of!(PfRuleWire, route) == 856);
    assert!(offset_of!(PfRuleWire, pktrate) == 992);
    assert!(offset_of!(PfRuleWire, evaluations) == 1008);
    assert!(offset_of!(PfRuleWire, packets) == 1016);
    assert!(offset_of!(PfRuleWire, bytes) == 1032);
    assert!(offset_of!(PfRuleWire, kif) == 1048);
    assert!(offset_of!(PfRuleWire, rcv_kif) == 1056);
    assert!(offset_of!(PfRuleWire, anchor) == 1064);
    assert!(offset_of!(PfRuleWire, overload_tbl) == 1072);
    assert!(offset_of!(PfRuleWire, os_fingerprint) == 1080);
    assert!(offset_of!(PfRuleWire, rtableid) == 1084);
    assert!(offset_of!(PfRuleWire, onrdomain) == 1088);
    assert!(offset_of!(PfRuleWire, timeout) == 1092);
    assert!(offset_of!(PfRuleWire, states_cur) == 1172);
    assert!(offset_of!(PfRuleWire, states_tot) == 1176);
    assert!(offset_of!(PfRuleWire, max_states) == 1180);
    assert!(offset_of!(PfRuleWire, src_nodes) == 1184);
    assert!(offset_of!(PfRuleWire, max_src_nodes) == 1188);
    assert!(offset_of!(PfRuleWire, max_src_states) == 1192);
    assert!(offset_of!(PfRuleWire, max_src_conn) == 1196);
    assert!(offset_of!(PfRuleWire, max_src_conn_rate) == 1200);
    assert!(offset_of!(PfRuleWire, qid) == 1208);
    assert!(offset_of!(PfRuleWire, pqid) == 1212);
    assert!(offset_of!(PfRuleWire, rt_listid) == 1216);
    assert!(offset_of!(PfRuleWire, nr) == 1220);
    assert!(offset_of!(PfRuleWire, prob) == 1224);
    assert!(offset_of!(PfRuleWire, cuid) == 1228);
    assert!(offset_of!(PfRuleWire, cpid) == 1232);
    assert!(offset_of!(PfRuleWire, return_icmp) == 1236);
    assert!(offset_of!(PfRuleWire, return_icmp6) == 1238);
    assert!(offset_of!(PfRuleWire, max_mss) == 1240);
    assert!(offset_of!(PfRuleWire, tag) == 1242);
    assert!(offset_of!(PfRuleWire, match_tag) == 1244);
    assert!(offset_of!(PfRuleWire, scrub_flags) == 1246);
    assert!(offset_of!(PfRuleWire, delay) == 1248);
    assert!(offset_of!(PfRuleWire, _pad0) == 1250);
    assert!(offset_of!(PfRuleWire, uid) == 1252);
    assert!(offset_of!(PfRuleWire, gid) == 1264);
    assert!(offset_of!(PfRuleWire, rule_flag) == 1276);
    assert!(offset_of!(PfRuleWire, action) == 1280);
    assert!(offset_of!(PfRuleWire, direction) == 1281);
    assert!(offset_of!(PfRuleWire, log) == 1282);
    assert!(offset_of!(PfRuleWire, logif) == 1283);
    assert!(offset_of!(PfRuleWire, quick) == 1284);
    assert!(offset_of!(PfRuleWire, ifnot) == 1285);
    assert!(offset_of!(PfRuleWire, match_tag_not) == 1286);
    assert!(offset_of!(PfRuleWire, keep_state) == 1287);
    assert!(offset_of!(PfRuleWire, af) == 1288);
    assert!(offset_of!(PfRuleWire, proto) == 1289);
    assert!(offset_of!(PfRuleWire, type_) == 1290);
    assert!(offset_of!(PfRuleWire, code) == 1292);
    assert!(offset_of!(PfRuleWire, flags) == 1294);
    assert!(offset_of!(PfRuleWire, flagset) == 1295);
    assert!(offset_of!(PfRuleWire, min_ttl) == 1296);
    assert!(offset_of!(PfRuleWire, allow_opts) == 1297);
    assert!(offset_of!(PfRuleWire, rt) == 1298);
    assert!(offset_of!(PfRuleWire, return_ttl) == 1299);
    assert!(offset_of!(PfRuleWire, tos) == 1300);
    assert!(offset_of!(PfRuleWire, set_tos) == 1301);
    assert!(offset_of!(PfRuleWire, anchor_relative) == 1302);
    assert!(offset_of!(PfRuleWire, anchor_wildcard) == 1303);
    assert!(offset_of!(PfRuleWire, flush) == 1304);
    assert!(offset_of!(PfRuleWire, prio) == 1305);
    assert!(offset_of!(PfRuleWire, set_prio) == 1306);
    assert!(offset_of!(PfRuleWire, naf) == 1308);
    assert!(offset_of!(PfRuleWire, rcvifnot) == 1309);
    assert!(offset_of!(PfRuleWire, _pad1) == 1310);
    assert!(offset_of!(PfRuleWire, statelim) == 1312);
    assert!(offset_of!(PfRuleWire, sourcelim) == 1320);
    assert!(offset_of!(PfRuleWire, divert) == 1328);
    assert!(offset_of!(PfRuleWire, _pad2) == 1348);
    assert!(offset_of!(PfRuleWire, exptime) == 1352);

    assert!(size_of::<PfSrcNodeWire>() == 152 && align_of::<PfSrcNodeWire>() == 8);
    assert!(offset_of!(PfSrcNodeWire, entry) == 0);
    assert!(offset_of!(PfSrcNodeWire, addr) == 32);
    assert!(offset_of!(PfSrcNodeWire, raddr) == 48);
    assert!(offset_of!(PfSrcNodeWire, rule) == 64);
    assert!(offset_of!(PfSrcNodeWire, kif) == 72);
    assert!(offset_of!(PfSrcNodeWire, bytes) == 80);
    assert!(offset_of!(PfSrcNodeWire, packets) == 96);
    assert!(offset_of!(PfSrcNodeWire, states) == 112);
    assert!(offset_of!(PfSrcNodeWire, conn) == 116);
    assert!(offset_of!(PfSrcNodeWire, conn_rate) == 120);
    assert!(offset_of!(PfSrcNodeWire, creation) == 136);
    assert!(offset_of!(PfSrcNodeWire, expire) == 140);
    assert!(offset_of!(PfSrcNodeWire, af) == 144);
    assert!(offset_of!(PfSrcNodeWire, naf) == 145);
    assert!(offset_of!(PfSrcNodeWire, type_) == 146);
    assert!(offset_of!(PfSrcNodeWire, _pad) == 147);

    assert!(size_of::<PfiKifWire>() == 256 && align_of::<PfiKifWire>() == 8);
    assert!(offset_of!(PfiKifWire, pfik_name) == 0);
    assert!(offset_of!(PfiKifWire, pfik_tree) == 16);
    assert!(offset_of!(PfiKifWire, pfik_packets) == 48);
    assert!(offset_of!(PfiKifWire, pfik_bytes) == 112);
    assert!(offset_of!(PfiKifWire, pfik_tzero) == 176);
    assert!(offset_of!(PfiKifWire, pfik_flags) == 184);
    assert!(offset_of!(PfiKifWire, pfik_flags_new) == 188);
    assert!(offset_of!(PfiKifWire, pfik_ah_cookie) == 192);
    assert!(offset_of!(PfiKifWire, pfik_ifp) == 200);
    assert!(offset_of!(PfiKifWire, pfik_group) == 208);
    assert!(offset_of!(PfiKifWire, pfik_states) == 216);
    assert!(offset_of!(PfiKifWire, pfik_rules) == 220);
    assert!(offset_of!(PfiKifWire, pfik_routes) == 224);
    assert!(offset_of!(PfiKifWire, pfik_srcnodes) == 228);
    assert!(offset_of!(PfiKifWire, pfik_flagrefs) == 232);
    assert!(offset_of!(PfiKifWire, _pad) == 236);
    assert!(offset_of!(PfiKifWire, pfik_dynaddrs) == 240);

    assert!(size_of::<PfStatusWire>() == 520 && align_of::<PfStatusWire>() == 8);
    assert!(offset_of!(PfStatusWire, counters) == 0);
    assert!(offset_of!(PfStatusWire, lcounters) == 136);
    assert!(offset_of!(PfStatusWire, fcounters) == 216);
    assert!(offset_of!(PfStatusWire, scounters) == 240);
    assert!(offset_of!(PfStatusWire, ncounters) == 264);
    assert!(offset_of!(PfStatusWire, pcounters) == 288);
    assert!(offset_of!(PfStatusWire, bcounters) == 384);
    assert!(offset_of!(PfStatusWire, stateid) == 416);
    assert!(offset_of!(PfStatusWire, syncookies_inflight) == 424);
    assert!(offset_of!(PfStatusWire, since) == 440);
    assert!(offset_of!(PfStatusWire, running) == 448);
    assert!(offset_of!(PfStatusWire, states) == 452);
    assert!(offset_of!(PfStatusWire, states_halfopen) == 456);
    assert!(offset_of!(PfStatusWire, src_nodes) == 460);
    assert!(offset_of!(PfStatusWire, fragments) == 464);
    assert!(offset_of!(PfStatusWire, debug) == 468);
    assert!(offset_of!(PfStatusWire, hostid) == 472);
    assert!(offset_of!(PfStatusWire, reass) == 476);
    assert!(offset_of!(PfStatusWire, syncookies_active) == 480);
    assert!(offset_of!(PfStatusWire, syncookies_mode) == 481);
    assert!(offset_of!(PfStatusWire, pad) == 482);
    assert!(offset_of!(PfStatusWire, ifname) == 484);
    assert!(offset_of!(PfStatusWire, pf_chksum) == 500);
    assert!(offset_of!(PfStatusWire, _pad) == 516);

    assert!(size_of::<PfQueueBwspec>() == 16 && align_of::<PfQueueBwspec>() == 8);
    assert!(offset_of!(PfQueueBwspec, absolute) == 0);
    assert!(offset_of!(PfQueueBwspec, percent) == 8);
    assert!(offset_of!(PfQueueBwspec, _pad) == 12);

    assert!(size_of::<PfQueueScspec>() == 40 && align_of::<PfQueueScspec>() == 8);
    assert!(offset_of!(PfQueueScspec, m1) == 0);
    assert!(offset_of!(PfQueueScspec, m2) == 16);
    assert!(offset_of!(PfQueueScspec, d) == 32);
    assert!(offset_of!(PfQueueScspec, _pad) == 36);

    assert!(size_of::<PfQueueFqspec>() == 16 && align_of::<PfQueueFqspec>() == 4);
    assert!(offset_of!(PfQueueFqspec, flows) == 0);
    assert!(offset_of!(PfQueueFqspec, quantum) == 4);
    assert!(offset_of!(PfQueueFqspec, target) == 8);
    assert!(offset_of!(PfQueueFqspec, interval) == 12);

    assert!(size_of::<PfQueuespecWire>() == 320 && align_of::<PfQueuespecWire>() == 8);
    assert!(offset_of!(PfQueuespecWire, entries) == 0);
    assert!(offset_of!(PfQueuespecWire, qname) == 16);
    assert!(offset_of!(PfQueuespecWire, parent) == 80);
    assert!(offset_of!(PfQueuespecWire, ifname) == 144);
    assert!(offset_of!(PfQueuespecWire, realtime) == 160);
    assert!(offset_of!(PfQueuespecWire, linkshare) == 200);
    assert!(offset_of!(PfQueuespecWire, upperlimit) == 240);
    assert!(offset_of!(PfQueuespecWire, flowqueue) == 280);
    assert!(offset_of!(PfQueuespecWire, kif) == 296);
    assert!(offset_of!(PfQueuespecWire, flags) == 304);
    assert!(offset_of!(PfQueuespecWire, qlimit) == 308);
    assert!(offset_of!(PfQueuespecWire, qid) == 312);
    assert!(offset_of!(PfQueuespecWire, parent_qid) == 316);
};
// The seven structures of pf's ioctls that carry a wire image, and the 28 `DIOC*` numbers of
// them and of `struct pf_status` (N8.5h), complete: every member's offset, the literals of the C
// header on LP64 (checked against it with clang).
const _: () = {
    use core::mem::{align_of, offset_of, size_of};

    assert!(size_of::<PfStateCmp>() == 16 && align_of::<PfStateCmp>() == 8);
    assert!(offset_of!(PfStateCmp, id) == 0);
    assert!(offset_of!(PfStateCmp, creatorid) == 8);
    assert!(offset_of!(PfStateCmp, direction) == 12);
    assert!(offset_of!(PfStateCmp, pad) == 13);

    assert!(size_of::<PfiocRule>() == 3424 && align_of::<PfiocRule>() == 8);
    assert!(offset_of!(PfiocRule, action) == 0);
    assert!(offset_of!(PfiocRule, ticket) == 4);
    assert!(offset_of!(PfiocRule, nr) == 8);
    assert!(offset_of!(PfiocRule, anchor) == 12);
    assert!(offset_of!(PfiocRule, anchor_call) == 1036);
    assert!(offset_of!(PfiocRule, _pad) == 2060);
    assert!(offset_of!(PfiocRule, rule) == 2064);

    assert!(size_of::<PfiocSrcNodeKill>() == 128 && align_of::<PfiocSrcNodeKill>() == 8);
    assert!(offset_of!(PfiocSrcNodeKill, psnk_af) == 0);
    assert!(offset_of!(PfiocSrcNodeKill, _pad0) == 1);
    assert!(offset_of!(PfiocSrcNodeKill, psnk_src) == 8);
    assert!(offset_of!(PfiocSrcNodeKill, psnk_dst) == 64);
    assert!(offset_of!(PfiocSrcNodeKill, psnk_killed) == 120);
    assert!(offset_of!(PfiocSrcNodeKill, _pad1) == 124);

    assert!(size_of::<PfiocStateKill>() == 224 && align_of::<PfiocStateKill>() == 8);
    assert!(offset_of!(PfiocStateKill, psk_pfcmp) == 0);
    assert!(offset_of!(PfiocStateKill, psk_af) == 16);
    assert!(offset_of!(PfiocStateKill, _pad0) == 17);
    assert!(offset_of!(PfiocStateKill, psk_proto) == 20);
    assert!(offset_of!(PfiocStateKill, psk_src) == 24);
    assert!(offset_of!(PfiocStateKill, psk_dst) == 80);
    assert!(offset_of!(PfiocStateKill, psk_ifname) == 136);
    assert!(offset_of!(PfiocStateKill, psk_label) == 152);
    assert!(offset_of!(PfiocStateKill, psk_killed) == 216);
    assert!(offset_of!(PfiocStateKill, psk_rdomain) == 220);
    assert!(offset_of!(PfiocStateKill, _pad1) == 222);

    assert!(size_of::<PfiocQueue>() == 328 && align_of::<PfiocQueue>() == 8);
    assert!(offset_of!(PfiocQueue, ticket) == 0);
    assert!(offset_of!(PfiocQueue, nr) == 4);
    assert!(offset_of!(PfiocQueue, queue) == 8);

    assert!(size_of::<PfiocQstats>() == 344 && align_of::<PfiocQstats>() == 8);
    assert!(offset_of!(PfiocQstats, ticket) == 0);
    assert!(offset_of!(PfiocQstats, nr) == 4);
    assert!(offset_of!(PfiocQstats, queue) == 8);
    assert!(offset_of!(PfiocQstats, buf) == 328);
    assert!(offset_of!(PfiocQstats, nbytes) == 336);
    assert!(offset_of!(PfiocQstats, _pad) == 340);

    assert!(size_of::<PfiocTable>() == 1104 && align_of::<PfiocTable>() == 8);
    assert!(offset_of!(PfiocTable, pfrio_table) == 0);
    assert!(offset_of!(PfiocTable, pfrio_buffer) == 1064);
    assert!(offset_of!(PfiocTable, pfrio_esize) == 1072);
    assert!(offset_of!(PfiocTable, pfrio_size) == 1076);
    assert!(offset_of!(PfiocTable, pfrio_size2) == 1080);
    assert!(offset_of!(PfiocTable, pfrio_nadd) == 1084);
    assert!(offset_of!(PfiocTable, pfrio_ndel) == 1088);
    assert!(offset_of!(PfiocTable, pfrio_nchange) == 1092);
    assert!(offset_of!(PfiocTable, pfrio_flags) == 1096);
    assert!(offset_of!(PfiocTable, pfrio_ticket) == 1100);

    assert!(DIOCADDRULE == 0xcd604404);
    assert!(DIOCGETRULES == 0xcd604406);
    assert!(DIOCGETRULE == 0xcd604407);
    assert!(DIOCCLRSTATES == 0xc0e04412);
    assert!(DIOCGETSTATUS == 0xc2084415);
    assert!(DIOCCHANGERULE == 0xcd60441a);
    assert!(DIOCKILLSTATES == 0xc0e04429);
    assert!(DIOCRCLRTABLES == 0xc450443c);
    assert!(DIOCRADDTABLES == 0xc450443d);
    assert!(DIOCRDELTABLES == 0xc450443e);
    assert!(DIOCRGETTABLES == 0xc450443f);
    assert!(DIOCRGETTSTATS == 0xc4504440);
    assert!(DIOCRCLRTSTATS == 0xc4504441);
    assert!(DIOCRCLRADDRS == 0xc4504442);
    assert!(DIOCRADDADDRS == 0xc4504443);
    assert!(DIOCRDELADDRS == 0xc4504444);
    assert!(DIOCRSETADDRS == 0xc4504445);
    assert!(DIOCRGETADDRS == 0xc4504446);
    assert!(DIOCRGETASTATS == 0xc4504447);
    assert!(DIOCRCLRASTATS == 0xc4504448);
    assert!(DIOCRTSTADDRS == 0xc4504449);
    assert!(DIOCRSETTFLAGS == 0xc450444a);
    assert!(DIOCRINADEFINE == 0xc450444d);
    assert!(DIOCKILLSRCNODES == 0xc080445b);
    assert!(DIOCADDQUEUE == 0xc148445d);
    assert!(DIOCGETQUEUES == 0xc148445e);
    assert!(DIOCGETQUEUE == 0xc148445f);
    assert!(DIOCGETQSTATS == 0xc1584460);
};
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "needs OPENBSD_SRC (just test-ref)"]
    fn values_match_the_c_header() {
        let defs = crate::base::reftest::defines("sys/net/pfvar.h");
        let _ = crate::base::reftest::assert_defines!(defs;
            PF_MD5_DIGEST_LENGTH, PFTM_TCP_FIRST_PACKET_VAL, PFTM_TCP_OPENING_VAL,
            PFTM_TCP_FIN_WAIT_VAL, PFTM_TCP_CLOSED_VAL, PFTM_UDP_FIRST_PACKET_VAL,
            PFTM_UDP_SINGLE_VAL, PFTM_UDP_MULTIPLE_VAL, PFTM_ICMP_FIRST_PACKET_VAL,
            PFTM_ICMP_ERROR_REPLY_VAL, PFTM_OTHER_FIRST_PACKET_VAL, PFTM_OTHER_SINGLE_VAL,
            PFTM_OTHER_MULTIPLE_VAL, PFTM_FRAG_VAL, PFTM_INTERVAL_VAL, PFTM_SRC_NODE_VAL,
            PFTM_TS_DIFF_VAL, PF_FRAG_STALE, PF_FRAG_ENTRY_POINTS, PF_FRAG_ENTRY_LIMIT,
            PF_POOL_IDMASK, PF_POOL_TYPEMASK, PF_POOL_STICKYADDR, PF_WSCALE_FLAG, PF_WSCALE_MASK,
            PF_LOG, PF_LOG_ALL, PF_LOG_USER, PF_LOG_FORCE, PF_LOG_MATCHES, PF_TABLE_NAME_SIZE,
            PFI_AFLAG_NETWORK, PFI_AFLAG_BROADCAST, PFI_AFLAG_PEER, PFI_AFLAG_MODEMASK,
            PFI_AFLAG_NOALIAS, PF_THRESHOLD_MULT, PF_OSFP_EXPANDED, PF_OSFP_GENERIC,
            PF_OSFP_NODETAIL, PF_OSFP_LEN, PF_OSFP_WSIZE_MOD, PF_OSFP_WSIZE_DC, PF_OSFP_WSIZE_MSS,
            PF_OSFP_WSIZE_MTU, PF_OSFP_PSIZE_MOD, PF_OSFP_PSIZE_DC, PF_OSFP_WSCALE,
            PF_OSFP_WSCALE_MOD, PF_OSFP_WSCALE_DC, PF_OSFP_MSS, PF_OSFP_MSS_MOD, PF_OSFP_MSS_DC,
            PF_OSFP_DF, PF_OSFP_TS0, PF_OSFP_INET6, PF_OSFP_MAXTTL_OFFSET, PF_OSFP_TCPOPT_NOP,
            PF_OSFP_TCPOPT_WSCALE, PF_OSFP_TCPOPT_MSS, PF_OSFP_TCPOPT_SACK, PF_OSFP_TCPOPT_TS,
            PF_OSFP_TCPOPT_BITS, PF_ANCHOR_STACK_MAX, PF_ANCHOR_NAME_SIZE, PF_ANCHOR_HIWAT,
            PF_SKIP_IFP, PF_SKIP_DIR, PF_SKIP_RDOM, PF_SKIP_AF, PF_SKIP_PROTO, PF_SKIP_SRC_ADDR,
            PF_SKIP_DST_ADDR, PF_SKIP_SRC_PORT, PF_SKIP_DST_PORT, PF_SKIP_COUNT,
            PF_RULE_LABEL_SIZE, PF_QNAME_SIZE, PF_TAG_NAME_SIZE, PF_STATE_NORMAL,
            PF_STATE_MODULATE, PF_STATE_SYNPROXY, PF_FLUSH, PF_FLUSH_GLOBAL, PFRULE_DROP,
            PFRULE_RETURNRST, PFRULE_FRAGMENT, PFRULE_RETURNICMP, PFRULE_RETURN, PFRULE_NOSYNC,
            PFRULE_SRCTRACK, PFRULE_RULESRCTRACK, PFRULE_SETDELAY, PFRULE_IFBOUND,
            PFRULE_STATESLOPPY, PFRULE_PFLOW, PFRULE_ONCE, PFRULE_AFTO, PFRULE_EXPIRED,
            PFSTATE_HIWAT, PFSTATE_ADAPT_START, PFSTATE_ADAPT_END, PF_PKTDELAY_MAXPKTS,
            PFSNODE_HIWAT, PFSS_TIMESTAMP, PFSS_PAWS, PFSS_PAWS_IDLED, PFSS_DATA_TS,
            PFSS_DATA_NOTS, PFSTATE_ALLOWOPTS, PFSTATE_SLOPPY, PFSTATE_PFLOW, PFSTATE_NOSYNC,
            PFSTATE_ACK, PFSTATE_NODF, PFSTATE_SETTOS, PFSTATE_RANDOMID, PFSTATE_SCRUB_TCP,
            PFSTATE_SETPRIO, PFSTATE_INP_UNLINKED, PFSYNC_SCRUB_FLAG_VALID, PFSYNC_FLAG_SRCNODE,
            PFSYNC_FLAG_NATSRCNODE, PFR_TFLAG_PERSIST, PFR_TFLAG_CONST, PFR_TFLAG_ACTIVE,
            PFR_TFLAG_INACTIVE, PFR_TFLAG_REFERENCED, PFR_TFLAG_REFDANCHOR, PFR_TFLAG_COUNTERS,
            PFR_TFLAG_USRMASK, PFR_TFLAG_SETMASK, PFR_TFLAG_ALLMASK, PFRKE_FLAG_NOT,
            PFRKE_FLAG_MARK, PFI_IFLAG_SKIP, PFI_IFLAG_ANY, PF_DPORT_RANGE, PF_RPORT_RANGE,
            PFRES_MATCH, PFRES_BADOFF, PFRES_FRAG, PFRES_SHORT, PFRES_NORM, PFRES_MEMORY, PFRES_TS,
            PFRES_CONGEST, PFRES_IPOPTIONS, PFRES_PROTCKSUM, PFRES_BADSTATE, PFRES_STATEINS,
            PFRES_MAXSTATES, PFRES_SRCLIMIT, PFRES_SYNPROXY, PFRES_TRANSLATE, PFRES_NOROUTE,
            PFRES_MAX, LCNT_STATES, LCNT_SRCSTATES, LCNT_SRCNODES, LCNT_SRCCONN, LCNT_SRCCONNRATE,
            LCNT_OVERLOAD_TABLE, LCNT_OVERLOAD_FLUSH, LCNT_SYNFLOODS, LCNT_SYNCOOKIES_SENT,
            LCNT_SYNCOOKIES_VALID, LCNT_MAX, PFUDPS_NO_TRAFFIC, PFUDPS_SINGLE, PFUDPS_MULTIPLE,
            PFUDPS_NSTATES, PFOTHERS_NO_TRAFFIC, PFOTHERS_SINGLE, PFOTHERS_MULTIPLE,
            PFOTHERS_NSTATES, FCNT_STATE_SEARCH, FCNT_STATE_INSERT, FCNT_STATE_REMOVALS, FCNT_MAX,
            SCNT_SRC_NODE_SEARCH, SCNT_SRC_NODE_INSERT, SCNT_SRC_NODE_REMOVALS, SCNT_MAX,
            NCNT_FRAG_SEARCH, NCNT_FRAG_INSERT, NCNT_FRAG_REMOVALS, NCNT_MAX, PF_REASS_ENABLED,
            PF_REASS_NODF, PF_SYNCOOKIES_NEVER, PF_SYNCOOKIES_ALWAYS, PF_SYNCOOKIES_ADAPTIVE,
            PF_SYNCOOKIES_HIWATPCT, PF_PRIO_ZERO, PFQS_FLOWQUEUE, PFQS_ROOTCLASS, PFQS_DEFAULT,
            PFR_KTABLE_HIWAT, PFR_KENTRY_HIWAT, PFR_KENTRY_HIWAT_SMALL, PFR_FLAG_DUMMY,
            PFR_FLAG_FEEDBACK, PFR_FLAG_CLSTATS, PFR_FLAG_ADDRSTOO, PFR_FLAG_REPLACE,
            PFR_FLAG_ALLRSETS, PFR_FLAG_ALLMASK, PFR_FLAG_USERIOCTL, PF_STATELIM_NAME_LEN,
            PF_STATELIM_DESCR_LEN, PF_STATELIM_ID_NONE, PF_STATELIM_ID_MIN, PF_STATELIM_ID_MAX,
            PF_STATELIM_LIMIT_MIN, PF_SOURCELIM_NAME_LEN, PF_SOURCELIM_DESCR_LEN,
            PF_SOURCELIM_ID_NONE, PF_SOURCELIM_ID_MIN, PF_SOURCELIM_ID_MAX,
        );
        // Spelled as expressions in the C.
        assert_eq!(PFTM_TCP_ESTABLISHED_VAL, 24 * 60 * 60);
        assert_eq!(PFTM_TCP_CLOSING_VAL, 15 * 60);
        assert_eq!(PF_STATELIM_LIMIT_MAX, 1 << 24);
    }
}
/* </TESTS> */
