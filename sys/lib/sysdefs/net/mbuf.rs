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
 * Copyright (c) 1982, 1986, 1988, 1993
 *	The Regents of the University of California.  All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 * 3. Neither the name of the University nor the names of its contributors
 *    may be used to endorse or promote products derived from this software
 *    without specific prior written permission.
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
 *	@(#)mbuf.h	8.5 (Berkeley) 2/19/95
 */
/* </LICENSES> */

/* <CODE> */
//! `<sys/mbuf.h>`: `struct mbstat`, which `kern.mbstat` copies out (`netstat -m`), with the
//! mbuf types that index it, and the sizes and flags of an mbuf that the header shows a program.
//!
//! `struct mbuf` and the structures inside it, shown too, are the kernel's insides and have a
//! shape of their own in `kernel::net::mbuf`. What the header keeps under `_KERNEL` is defined
//! there too (`MPF_BITS`, `M_BITS`, `MCS_BITS`, `M_MAXLOOP`, `PACKET_TAG_*`).
//!
//! Upstream: sys/sys/mbuf.h @ 3ce1f3f79392
//! LZ: sys/sys/mbuf.rs@3c62ede68802
//!
//! ## Redesign
//! - N6.1: moved from `bsd`'s `sys/sys/mbuf.rs` with the mbuf's redesign
//!   (`kernel::net::mbuf`), so `kernel::base::sysctl` and `bsd` name one copy (the N4.6b
//!   `sysctl.h` precedent): `Mbstat` is `AbiPod` through [`crate::abi_pod!`] (its bytes are
//!   `kern.mbstat`'s), no `unsafe`.
//! - N9.0.7: `c_abi!` binds every public item to its C name, and `crate::check` holds its value
//!   or layout to the header's in every build.
//! - N9.0.11: the sizes (`MSIZE`, `MLEN`, `MHLEN`, `MINCLSIZE`, `MCLBYTES`, ...),
//!   `PF_TAG_*`, `M_*` and `enum mbstat_counters`, from `kernel::net::mbuf`, values and
//!   types unchanged but the enumeration's, which has the C's four bytes (a `usize` there);
//!   the sizes of `struct m_hdr` and `struct pkthdr` are numbers here, held through `MLEN`
//!   and `MHLEN`; `kernel::net::mbuf` asserts that its `Mbuf` has them.

use crate::base::malloc::{M_NOWAIT, M_WAITOK};

crate::c_abi! {
    after "sys/types.h";
    struct mbstat = Mbstat;
    enum mbstat_counters = MbstatCounters;
}

// Constants related to network buffer management. MCLBYTES must be no larger than PAGE_SIZE
// (the software page size) and, on machines that exchange pages of input or output buffers
// with mbuf clusters (MAPPED_MBUFS), MCLBYTES must also be an integral multiple of the hardware
// page size.

/// `sizeof(struct m_hdr)` on LP64, what an mbuf keeps before its data.
const M_HDR_SIZE: usize = 32;
/// `sizeof(struct pkthdr)` on LP64, what a packet's first mbuf keeps before its data too.
const PKTHDR_SIZE: usize = 80;
/// `MSIZE`: size of an mbuf.
pub const MSIZE: usize = 256;
/// `MLEN`: normal data len.
pub const MLEN: usize = MSIZE - M_HDR_SIZE;
/// `MHLEN`: data len w/pkthdr.
pub const MHLEN: usize = MLEN - PKTHDR_SIZE;
/// `MAXMCLBYTES`: largest cluster from the stack.
pub const MAXMCLBYTES: usize = 64 * 1024;
/// `MINCLSIZE`: smallest amount to put in cluster.
pub const MINCLSIZE: usize = MHLEN + MLEN + 1;
/// `MCLSHIFT`: convert bytes to m_buf clusters; a 2K cluster can hold an Ethernet frame.
pub const MCLSHIFT: usize = 11;
/// `MCLBYTES`: size of a m_buf cluster.
pub const MCLBYTES: usize = 1 << MCLSHIFT;

// pkthdr_pf.flags

/// `PF_TAG_GENERATED`.
pub const PF_TAG_GENERATED: u8 = 0x01;
/// `PF_TAG_SYNCOOKIE_RECREATED`.
pub const PF_TAG_SYNCOOKIE_RECREATED: u8 = 0x02;
/// `PF_TAG_TRANSLATE_LOCALHOST`.
pub const PF_TAG_TRANSLATE_LOCALHOST: u8 = 0x04;
/// `PF_TAG_DIVERTED`.
pub const PF_TAG_DIVERTED: u8 = 0x08;
/// `PF_TAG_DIVERTED_PACKET`.
pub const PF_TAG_DIVERTED_PACKET: u8 = 0x10;
/// `PF_TAG_REROUTE`.
pub const PF_TAG_REROUTE: u8 = 0x20;
/// `PF_TAG_REFRAGMENTED`: refragmented ipv6 packet.
pub const PF_TAG_REFRAGMENTED: u8 = 0x40;
/// `PF_TAG_PROCESSED`: packet was checked by pf.
pub const PF_TAG_PROCESSED: u8 = 0x80;

// mbuf flags

/// `M_EXT`: has associated external storage.
pub const M_EXT: u16 = 0x0001;
/// `M_PKTHDR`: start of record.
pub const M_PKTHDR: u16 = 0x0002;
/// `M_EOR`: end of record.
pub const M_EOR: u16 = 0x0004;
/// `M_EXTWR`: external storage is writable.
pub const M_EXTWR: u16 = 0x0008;
/// `M_PROTO1`: protocol-specific.
pub const M_PROTO1: u16 = 0x0010;

// mbuf pkthdr flags, also in m_flags

/// `M_VLANTAG`: `ether_vtag` is valid.
pub const M_VLANTAG: u16 = 0x0020;
/// `M_LOOP`: packet has been sent from local machine.
pub const M_LOOP: u16 = 0x0040;
/// `M_BCAST`: sent/received as link-level broadcast.
pub const M_BCAST: u16 = 0x0100;
/// `M_MCAST`: sent/received as link-level multicast.
pub const M_MCAST: u16 = 0x0200;
/// `M_CONF`: payload was encrypted (ESP-transport).
pub const M_CONF: u16 = 0x0400;
/// `M_AUTH`: payload was authenticated (AH or ESP auth).
pub const M_AUTH: u16 = 0x0800;
/// `M_TUNNEL`: IP-in-IP added by tunnel mode IPsec.
pub const M_TUNNEL: u16 = 0x1000;
/// `M_ZEROIZE`: zeroize data part on free.
pub const M_ZEROIZE: u16 = 0x2000;
/// `M_COMP`: header was decompressed.
pub const M_COMP: u16 = 0x4000;
/// `M_LINK0`: link layer specific flag.
pub const M_LINK0: u16 = 0x8000;

/// `M_COPYFLAGS`: flags copied when copying `m_pkthdr`.
pub const M_COPYFLAGS: u16 = M_PKTHDR
    | M_EOR
    | M_PROTO1
    | M_BCAST
    | M_MCAST
    | M_CONF
    | M_COMP
    | M_AUTH
    | M_LOOP
    | M_TUNNEL
    | M_LINK0
    | M_VLANTAG
    | M_ZEROIZE;

// Checksumming flags

/// `M_IPV4_CSUM_OUT`: IPv4 checksum needed.
pub const M_IPV4_CSUM_OUT: u16 = 0x0001;
/// `M_TCP_CSUM_OUT`: TCP checksum needed.
pub const M_TCP_CSUM_OUT: u16 = 0x0002;
/// `M_UDP_CSUM_OUT`: UDP checksum needed.
pub const M_UDP_CSUM_OUT: u16 = 0x0004;
/// `M_IPV4_CSUM_IN_OK`: IPv4 checksum verified.
pub const M_IPV4_CSUM_IN_OK: u16 = 0x0008;
/// `M_IPV4_CSUM_IN_BAD`: IPv4 checksum bad.
pub const M_IPV4_CSUM_IN_BAD: u16 = 0x0010;
/// `M_TCP_CSUM_IN_OK`: TCP checksum verified.
pub const M_TCP_CSUM_IN_OK: u16 = 0x0020;
/// `M_TCP_CSUM_IN_BAD`: TCP checksum bad.
pub const M_TCP_CSUM_IN_BAD: u16 = 0x0040;
/// `M_UDP_CSUM_IN_OK`: UDP checksum verified.
pub const M_UDP_CSUM_IN_OK: u16 = 0x0080;
/// `M_UDP_CSUM_IN_BAD`: UDP checksum bad.
pub const M_UDP_CSUM_IN_BAD: u16 = 0x0100;
/// `M_ICMP_CSUM_OUT`: ICMP/ICMPv6 checksum needed.
pub const M_ICMP_CSUM_OUT: u16 = 0x0200;
/// `M_ICMP_CSUM_IN_OK`: ICMP/ICMPv6 checksum verified.
pub const M_ICMP_CSUM_IN_OK: u16 = 0x0400;
/// `M_ICMP_CSUM_IN_BAD`: ICMP/ICMPv6 checksum bad.
pub const M_ICMP_CSUM_IN_BAD: u16 = 0x0800;
/// `M_IPV6_DF_OUT`: don't fragment outgoing IPv6.
pub const M_IPV6_DF_OUT: u16 = 0x1000;
/// `M_TIMESTAMP`: `ph_timestamp` is set.
pub const M_TIMESTAMP: u16 = 0x2000;
/// `M_FLOWID`: `ph_flowid` is set.
pub const M_FLOWID: u16 = 0x4000;
/// `M_TCP_TSO`: TCP Segmentation Offload needed.
pub const M_TCP_TSO: u16 = 0x8000;

// mbuf types

/// `MT_FREE`: should be on free list.
pub const MT_FREE: i32 = 0;
/// `MT_DATA`: dynamic (data) allocation.
pub const MT_DATA: i32 = 1;
/// `MT_HEADER`: packet header.
pub const MT_HEADER: i32 = 2;
/// `MT_SONAME`: socket name.
pub const MT_SONAME: i32 = 3;
/// `MT_SOOPTS`: socket options.
pub const MT_SOOPTS: i32 = 4;
/// `MT_FTABLE`: fragment reassembly header.
pub const MT_FTABLE: i32 = 5;
/// `MT_CONTROL`: extra-data protocol message.
pub const MT_CONTROL: i32 = 6;
/// `MT_OOBDATA`: expedited data.
pub const MT_OOBDATA: i32 = 7;
/// `MT_NTYPES`.
pub const MT_NTYPES: usize = 8;

// flags to m_get/MGET

/// `M_DONTWAIT`: `M_NOWAIT`.
pub const M_DONTWAIT: i32 = M_NOWAIT;
/// `M_WAIT`: `M_WAITOK`.
pub const M_WAIT: i32 = M_WAITOK;
/// `M_COPYALL`: length to `m_copym` to copy all.
pub const M_COPYALL: i32 = 1_000_000_000;

/// `enum mbstat_counters`: the counters after the per-type ones in `mbstat`.
#[repr(u32)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum MbstatCounters {
    /// `mbs_drops`.
    MbsDrops = MT_NTYPES as u32,
    /// `mbs_wait`.
    MbsWait,
    /// `mbs_drain`.
    MbsDrain,
    /// `mbs_defrag_alloc`.
    MbsDefragAlloc,
    /// `mbs_prepend_alloc`.
    MbsPrependAlloc,
    /// `mbs_pullup_alloc`.
    MbsPullupAlloc,
    /// `mbs_pullup_copy`.
    MbsPullupCopy,
    /// `mbs_pulldown_alloc`.
    MbsPulldownAlloc,
    /// `mbs_pulldown_copy`.
    MbsPulldownCopy,
    /// `mbs_ncounters`.
    MbsNcounters,
}

/// `struct mbstat`: mbuf statistics. For statistics related to mbuf and cluster allocations,
/// see also the pool headers (`mbufpl` and the `mcl*` pools). `#[repr(C)]`: `kern.mbstat`
/// copies it out.
#[repr(C)]
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct Mbstat {
    /// `m_drops`: times failed to find space.
    pub m_drops: u64,
    /// `m_wait`: times waited for space.
    pub m_wait: u64,
    /// `m_drain`: times drained protocols for space.
    pub m_drain: u64,
    /// `m_mtypes`: type specific mbuf allocations.
    pub m_mtypes: [u64; MT_NTYPES],
    /// `m_defrag_alloc`.
    pub m_defrag_alloc: u64,
    /// `m_prepend_alloc`.
    pub m_prepend_alloc: u64,
    /// `m_pullup_alloc`.
    pub m_pullup_alloc: u64,
    /// `m_pullup_copy`.
    pub m_pullup_copy: u64,
    /// `m_pulldown_alloc`.
    pub m_pulldown_alloc: u64,
    /// `m_pulldown_copy`.
    pub m_pulldown_copy: u64,
}

// The members tile the structure: its bytes are `kern.mbstat`'s.
crate::abi_pod!(Mbstat {
    m_drops: u64,
    m_wait: u64,
    m_drain: u64,
    m_mtypes: [u64; MT_NTYPES],
    m_defrag_alloc: u64,
    m_prepend_alloc: u64,
    m_pullup_alloc: u64,
    m_pullup_copy: u64,
    m_pulldown_alloc: u64,
    m_pulldown_copy: u64,
});

const _: () = {
    // struct mbstat on LP64: 17 u_int64_t.
    assert!(size_of::<Mbstat>() == 17 * 8);
};
/* </CODE> */
