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
 * Copyright (c) 2008 Henning Brauer <henning@openbsd.org>
 * Copyright (c) 2008 Joerg Goltermann <jg@osn.de>
 *
 * Permission to use, copy, modify, and distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF MIND, USE, DATA OR PROFITS, WHETHER IN
 * AN ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT
 * OF OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 */

/*
 * Copyright (c) 2011 Florian Obser <florian@narrans.de>
 * Copyright (c) 2011 Sebastian Benoit <benoit-lists@fb12.de>
 * Copyright (c) 2008 Henning Brauer <henning@openbsd.org>
 * Copyright (c) 2008 Joerg Goltermann <jg@osn.de>
 *
 * Permission to use, copy, modify, and distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF MIND, USE, DATA OR PROFITS, WHETHER IN
 * AN ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT
 * OF OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 */
/* </LICENSES> */

/* <CODE> */
//! `<net/if_pflow.h>`: the wire format of `pflow(4)`, the flow records pf's states become when
//! they are exported to a collector, NetFlow version 5 (`struct pflow_header`, `struct
//! pflow_flow`) and IPFIX (`struct pflow_v10_header`, the set header, the templates and their
//! field specifiers, the IPv4, NAT and IPv6 flow records), the IPFIX information element
//! numbers, `struct pflowreq` with its protocol and mask constants, what `ifconfig(8)` asks of
//! the interface, and `struct pflowstats`, what `net.pflow.stats` returns to `netstat(1)`.
//! Collectors parse the records off the wire, so they keep the C layout to the byte.
//!
//! Upstream: sys/net/if_pflow.h @ 3ce1f3f79392
//! Upstream: sys/net/if_pflow.c @ 3ce1f3f79392
//! LZ: sys/net/if_pflow.rs@e8249449d905
//!
//! ## Redesign
//! - N8.0d: the records, headers, templates, `struct pflowstats` and their constants moved here
//!   from `bsd`'s `sys/bsd/net/if_pflow.rs`, which re-exports them under LZ's path, so that the
//!   kernel's pflow(4) (N8.5) and `bsd`'s write one format. Nothing was renamed and no size or
//!   offset changed. `struct pflow_protos` (a string member) and the counters' indices
//!   (`_KERNEL`) are each driver's.
//! - N8.5i: `struct pflowreq` ([`Pflowreq`]), whose addresses are this crate's
//!   [`SockaddrStorage`], and [`PFLOW_MINMTU`] moved here the same way. `PFLOW_MINMTU` is
//!   `sizeof(struct pflow_header) + sizeof(struct pflow_flow)`, 72.
//! - The eight `unsafe impl AbiPod` are `abi_pod!`, which proves at compile time that the
//!   listed fields tile each structure; the template parts and `struct pflowstats` are
//!   `abi_pod!` too. Compile-time checks of every structure's size, alignment and field
//!   offsets, the literals of the C header on LP64 (checked against it with clang, as were the
//!   40 constants).
//! - N9.0.7: `c_abi!` binds every public item to its C name, and `crate::check` holds its value
//!   or layout to the header's in every build.

use core::mem::size_of;

use crate::net::socket::SockaddrStorage;
use crate::netinet6::in6::In6Addr;

crate::c_abi! {
    after "sys/types.h", "sys/socket.h", "net/if.h", "netinet/in.h";
    struct pflow_flow = PflowFlow;
    struct pflow_set_header = PflowSetHeader;
    struct pflow_tmpl_hdr = PflowTmplHdr;
    struct pflow_tmpl_fspec = PflowTmplFspec;
    struct pflow_ipfix_tmpl_ipv4 = PflowIpfixTmplIpv4;
    struct pflow_ipfix_tmpl_nat_ipv4 = PflowIpfixTmplNatIpv4;
    struct pflow_ipfix_tmpl_ipv6 = PflowIpfixTmplIpv6;
    struct pflow_ipfix_tmpl = PflowIpfixTmpl;
    struct pflow_ipfix_flow4 = PflowIpfixFlow4;
    struct pflow_ipfix_nat_flow4 = PflowIpfixNatFlow4;
    struct pflow_ipfix_flow6 = PflowIpfixFlow6;
    struct pflow_header = PflowHeader;
    struct pflow_v10_header = PflowV10Header;
    struct pflowstats = Pflowstats;
    struct pflowreq = Pflowreq;
    rust PFLOW_MINMTU;
    kernel after "sys/param.h", "sys/mutex.h", "sys/rwlock.h", "sys/timeout.h", "sys/task.h", "sys/mbuf.h", "sys/socket.h", "net/if.h", "net/if_var.h", "netinet/in.h";
}

/// `PFLOW_ID_LEN`.
pub const PFLOW_ID_LEN: usize = size_of::<u64>();

/// `PFLOW_MAXFLOWS`.
pub const PFLOW_MAXFLOWS: u32 = 30;
/// `PFLOW_ENGINE_TYPE`.
pub const PFLOW_ENGINE_TYPE: u8 = 42;
/// `PFLOW_ENGINE_ID`.
pub const PFLOW_ENGINE_ID: u8 = 42;
/// `PFLOW_MAXBYTES`.
pub const PFLOW_MAXBYTES: u64 = 0xffff_ffff;
/// `PFLOW_TIMEOUT`.
pub const PFLOW_TIMEOUT: i32 = 30;
/// `PFLOW_TMPL_TIMEOUT`: rfc 5101 10.3.6 (p.40) recommends 600.
pub const PFLOW_TMPL_TIMEOUT: i32 = 30;

/// `PFLOW_IPFIX_TMPL_SET_ID`.
pub const PFLOW_IPFIX_TMPL_SET_ID: u16 = 2;

// RFC 5102 Information Element Identifiers

/// `PFIX_IE_octetDeltaCount`.
#[allow(non_upper_case_globals)] // the C name
pub const PFIX_IE_octetDeltaCount: u16 = 1;
/// `PFIX_IE_packetDeltaCount`.
#[allow(non_upper_case_globals)] // the C name
pub const PFIX_IE_packetDeltaCount: u16 = 2;
/// `PFIX_IE_protocolIdentifier`.
#[allow(non_upper_case_globals)] // the C name
pub const PFIX_IE_protocolIdentifier: u16 = 4;
/// `PFIX_IE_ipClassOfService`.
#[allow(non_upper_case_globals)] // the C name
pub const PFIX_IE_ipClassOfService: u16 = 5;
/// `PFIX_IE_sourceTransportPort`.
#[allow(non_upper_case_globals)] // the C name
pub const PFIX_IE_sourceTransportPort: u16 = 7;
/// `PFIX_IE_sourceIPv4Address`.
#[allow(non_upper_case_globals)] // the C name
pub const PFIX_IE_sourceIPv4Address: u16 = 8;
/// `PFIX_IE_ingressInterface`.
#[allow(non_upper_case_globals)] // the C name
pub const PFIX_IE_ingressInterface: u16 = 10;
/// `PFIX_IE_destinationTransportPort`.
#[allow(non_upper_case_globals)] // the C name
pub const PFIX_IE_destinationTransportPort: u16 = 11;
/// `PFIX_IE_destinationIPv4Address`.
#[allow(non_upper_case_globals)] // the C name
pub const PFIX_IE_destinationIPv4Address: u16 = 12;
/// `PFIX_IE_egressInterface`.
#[allow(non_upper_case_globals)] // the C name
pub const PFIX_IE_egressInterface: u16 = 14;
/// `PFIX_IE_flowEndSysUpTime`.
#[allow(non_upper_case_globals)] // the C name
pub const PFIX_IE_flowEndSysUpTime: u16 = 21;
/// `PFIX_IE_flowStartSysUpTime`.
#[allow(non_upper_case_globals)] // the C name
pub const PFIX_IE_flowStartSysUpTime: u16 = 22;
/// `PFIX_IE_sourceIPv6Address`.
#[allow(non_upper_case_globals)] // the C name
pub const PFIX_IE_sourceIPv6Address: u16 = 27;
/// `PFIX_IE_destinationIPv6Address`.
#[allow(non_upper_case_globals)] // the C name
pub const PFIX_IE_destinationIPv6Address: u16 = 28;
/// `PFIX_IE_flowStartMilliseconds`.
#[allow(non_upper_case_globals)] // the C name
pub const PFIX_IE_flowStartMilliseconds: u16 = 152;
/// `PFIX_IE_flowEndMilliseconds`.
#[allow(non_upper_case_globals)] // the C name
pub const PFIX_IE_flowEndMilliseconds: u16 = 153;
/// `PFIX_IE_postNATSourceIPv4Address`.
#[allow(non_upper_case_globals)] // the C name
pub const PFIX_IE_postNATSourceIPv4Address: u16 = 225;
/// `PFIX_IE_postNATDestinationIPv4Address`.
#[allow(non_upper_case_globals)] // the C name
pub const PFIX_IE_postNATDestinationIPv4Address: u16 = 226;
/// `PFIX_IE_postNAPTSourceTransportPort`.
#[allow(non_upper_case_globals)] // the C name
pub const PFIX_IE_postNAPTSourceTransportPort: u16 = 227;
/// `PFIX_IE_postNAPTDestinationTransportPort`.
#[allow(non_upper_case_globals)] // the C name
pub const PFIX_IE_postNAPTDestinationTransportPort: u16 = 228;

/// `struct pflow_flow` (`__packed`): a NetFlow version 5 record.
#[repr(C, packed)]
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct PflowFlow {
    /// `src_ip`.
    pub src_ip: u32,
    /// `dest_ip`.
    pub dest_ip: u32,
    /// `nexthop_ip`.
    pub nexthop_ip: u32,
    /// `if_index_in`.
    pub if_index_in: u16,
    /// `if_index_out`.
    pub if_index_out: u16,
    /// `flow_packets`.
    pub flow_packets: u32,
    /// `flow_octets`.
    pub flow_octets: u32,
    /// `flow_start`.
    pub flow_start: u32,
    /// `flow_finish`.
    pub flow_finish: u32,
    /// `src_port`.
    pub src_port: u16,
    /// `dest_port`.
    pub dest_port: u16,
    /// `pad1`.
    pub pad1: u8,
    /// `tcp_flags`.
    pub tcp_flags: u8,
    /// `protocol`.
    pub protocol: u8,
    /// `tos`.
    pub tos: u8,
    /// `src_as`.
    pub src_as: u16,
    /// `dest_as`.
    pub dest_as: u16,
    /// `src_mask`.
    pub src_mask: u8,
    /// `dest_mask`.
    pub dest_mask: u8,
    /// `pad2`.
    pub pad2: u16,
}

crate::abi_pod!(PflowFlow {
    src_ip: u32,
    dest_ip: u32,
    nexthop_ip: u32,
    if_index_in: u16,
    if_index_out: u16,
    flow_packets: u32,
    flow_octets: u32,
    flow_start: u32,
    flow_finish: u32,
    src_port: u16,
    dest_port: u16,
    pad1: u8,
    tcp_flags: u8,
    protocol: u8,
    tos: u8,
    src_as: u16,
    dest_as: u16,
    src_mask: u8,
    dest_mask: u8,
    pad2: u16,
});

/// `struct pflow_set_header` (`__packed`).
#[repr(C, packed)]
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct PflowSetHeader {
    /// `set_id`.
    pub set_id: u16,
    /// `set_length`: total length of the set, in octets, including the set header.
    pub set_length: u16,
}

crate::abi_pod!(PflowSetHeader {
    set_id: u16,
    set_length: u16,
});

/// `PFLOW_SET_HDRLEN`.
pub const PFLOW_SET_HDRLEN: usize = size_of::<PflowSetHeader>();

/// `struct pflow_tmpl_hdr` (`__packed`).
#[repr(C, packed)]
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct PflowTmplHdr {
    /// `tmpl_id`.
    pub tmpl_id: u16,
    /// `field_count`.
    pub field_count: u16,
}

crate::abi_pod!(PflowTmplHdr {
    tmpl_id: u16,
    field_count: u16,
});

/// `struct pflow_tmpl_fspec` (`__packed`).
#[repr(C, packed)]
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct PflowTmplFspec {
    /// `field_id`.
    pub field_id: u16,
    /// `len`.
    pub len: u16,
}

crate::abi_pod!(PflowTmplFspec {
    field_id: u16,
    len: u16,
});

/// `struct pflow_ipfix_tmpl_ipv4` (`__packed`): update `pflow_clone_create` when changing it.
#[repr(C, packed)]
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct PflowIpfixTmplIpv4 {
    /// `h`.
    pub h: PflowTmplHdr,
    /// `src_ip`.
    pub src_ip: PflowTmplFspec,
    /// `dest_ip`.
    pub dest_ip: PflowTmplFspec,
    /// `if_index_in`.
    pub if_index_in: PflowTmplFspec,
    /// `if_index_out`.
    pub if_index_out: PflowTmplFspec,
    /// `packets`.
    pub packets: PflowTmplFspec,
    /// `octets`.
    pub octets: PflowTmplFspec,
    /// `start`.
    pub start: PflowTmplFspec,
    /// `finish`.
    pub finish: PflowTmplFspec,
    /// `src_port`.
    pub src_port: PflowTmplFspec,
    /// `dest_port`.
    pub dest_port: PflowTmplFspec,
    /// `tos`.
    pub tos: PflowTmplFspec,
    /// `protocol`.
    pub protocol: PflowTmplFspec,
}

crate::abi_pod!(PflowIpfixTmplIpv4 {
    h: PflowTmplHdr,
    src_ip: PflowTmplFspec,
    dest_ip: PflowTmplFspec,
    if_index_in: PflowTmplFspec,
    if_index_out: PflowTmplFspec,
    packets: PflowTmplFspec,
    octets: PflowTmplFspec,
    start: PflowTmplFspec,
    finish: PflowTmplFspec,
    src_port: PflowTmplFspec,
    dest_port: PflowTmplFspec,
    tos: PflowTmplFspec,
    protocol: PflowTmplFspec,
});

/// `PFLOW_IPFIX_TMPL_IPV4_FIELD_COUNT`.
pub const PFLOW_IPFIX_TMPL_IPV4_FIELD_COUNT: u16 = 12;
/// `PFLOW_IPFIX_TMPL_IPV4_ID`.
pub const PFLOW_IPFIX_TMPL_IPV4_ID: u16 = 256;

/// `struct pflow_ipfix_tmpl_nat_ipv4` (`__packed`).
#[repr(C, packed)]
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct PflowIpfixTmplNatIpv4 {
    /// `h`.
    pub h: PflowTmplHdr,
    /// `src_ip`.
    pub src_ip: PflowTmplFspec,
    /// `dest_ip`.
    pub dest_ip: PflowTmplFspec,
    /// `if_index_in`.
    pub if_index_in: PflowTmplFspec,
    /// `if_index_out`.
    pub if_index_out: PflowTmplFspec,
    /// `packets`.
    pub packets: PflowTmplFspec,
    /// `octets`.
    pub octets: PflowTmplFspec,
    /// `start`.
    pub start: PflowTmplFspec,
    /// `finish`.
    pub finish: PflowTmplFspec,
    /// `post_src_ip`.
    pub post_src_ip: PflowTmplFspec,
    /// `post_dest_ip`.
    pub post_dest_ip: PflowTmplFspec,
    /// `post_src_port`.
    pub post_src_port: PflowTmplFspec,
    /// `post_dest_port`.
    pub post_dest_port: PflowTmplFspec,
    /// `src_port`.
    pub src_port: PflowTmplFspec,
    /// `dest_port`.
    pub dest_port: PflowTmplFspec,
    /// `tos`.
    pub tos: PflowTmplFspec,
    /// `protocol`.
    pub protocol: PflowTmplFspec,
}

crate::abi_pod!(PflowIpfixTmplNatIpv4 {
    h: PflowTmplHdr,
    src_ip: PflowTmplFspec,
    dest_ip: PflowTmplFspec,
    if_index_in: PflowTmplFspec,
    if_index_out: PflowTmplFspec,
    packets: PflowTmplFspec,
    octets: PflowTmplFspec,
    start: PflowTmplFspec,
    finish: PflowTmplFspec,
    post_src_ip: PflowTmplFspec,
    post_dest_ip: PflowTmplFspec,
    post_src_port: PflowTmplFspec,
    post_dest_port: PflowTmplFspec,
    src_port: PflowTmplFspec,
    dest_port: PflowTmplFspec,
    tos: PflowTmplFspec,
    protocol: PflowTmplFspec,
});

/// `PFLOW_IPFIX_TMPL_NAT_IPV4_FIELD_COUNT`.
pub const PFLOW_IPFIX_TMPL_NAT_IPV4_FIELD_COUNT: u16 = 16;
/// `PFLOW_IPFIX_TMPL_NAT_IPV4_ID`.
pub const PFLOW_IPFIX_TMPL_NAT_IPV4_ID: u16 = 257;

/// `struct pflow_ipfix_tmpl_ipv6` (`__packed`): update `pflow_clone_create` when changing it.
#[repr(C, packed)]
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct PflowIpfixTmplIpv6 {
    /// `h`.
    pub h: PflowTmplHdr,
    /// `src_ip`.
    pub src_ip: PflowTmplFspec,
    /// `dest_ip`.
    pub dest_ip: PflowTmplFspec,
    /// `if_index_in`.
    pub if_index_in: PflowTmplFspec,
    /// `if_index_out`.
    pub if_index_out: PflowTmplFspec,
    /// `packets`.
    pub packets: PflowTmplFspec,
    /// `octets`.
    pub octets: PflowTmplFspec,
    /// `start`.
    pub start: PflowTmplFspec,
    /// `finish`.
    pub finish: PflowTmplFspec,
    /// `src_port`.
    pub src_port: PflowTmplFspec,
    /// `dest_port`.
    pub dest_port: PflowTmplFspec,
    /// `tos`.
    pub tos: PflowTmplFspec,
    /// `protocol`.
    pub protocol: PflowTmplFspec,
}

crate::abi_pod!(PflowIpfixTmplIpv6 {
    h: PflowTmplHdr,
    src_ip: PflowTmplFspec,
    dest_ip: PflowTmplFspec,
    if_index_in: PflowTmplFspec,
    if_index_out: PflowTmplFspec,
    packets: PflowTmplFspec,
    octets: PflowTmplFspec,
    start: PflowTmplFspec,
    finish: PflowTmplFspec,
    src_port: PflowTmplFspec,
    dest_port: PflowTmplFspec,
    tos: PflowTmplFspec,
    protocol: PflowTmplFspec,
});

/// `PFLOW_IPFIX_TMPL_IPV6_FIELD_COUNT`.
pub const PFLOW_IPFIX_TMPL_IPV6_FIELD_COUNT: u16 = 12;
/// `PFLOW_IPFIX_TMPL_IPV6_ID`.
pub const PFLOW_IPFIX_TMPL_IPV6_ID: u16 = 258;

/// `struct pflow_ipfix_tmpl` (`__packed`): the template set.
#[repr(C, packed)]
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct PflowIpfixTmpl {
    /// `set_header`.
    pub set_header: PflowSetHeader,
    /// `ipv4_tmpl`.
    pub ipv4_tmpl: PflowIpfixTmplIpv4,
    /// `ipv4_nat_tmpl`.
    pub ipv4_nat_tmpl: PflowIpfixTmplNatIpv4,
    /// `ipv6_tmpl`.
    pub ipv6_tmpl: PflowIpfixTmplIpv6,
}

crate::abi_pod!(PflowIpfixTmpl {
    set_header: PflowSetHeader,
    ipv4_tmpl: PflowIpfixTmplIpv4,
    ipv4_nat_tmpl: PflowIpfixTmplNatIpv4,
    ipv6_tmpl: PflowIpfixTmplIpv6,
});

/// `struct pflow_ipfix_flow4` (`__packed`).
#[repr(C, packed)]
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct PflowIpfixFlow4 {
    /// `src_ip`: sourceIPv4Address.
    pub src_ip: u32,
    /// `dest_ip`: destinationIPv4Address.
    pub dest_ip: u32,
    /// `if_index_in`: ingressInterface.
    pub if_index_in: u32,
    /// `if_index_out`: egressInterface.
    pub if_index_out: u32,
    /// `flow_packets`: packetDeltaCount.
    pub flow_packets: u64,
    /// `flow_octets`: octetDeltaCount.
    pub flow_octets: u64,
    /// `flow_start`: flowStartMilliseconds.
    pub flow_start: i64,
    /// `flow_finish`: flowEndMilliseconds.
    pub flow_finish: i64,
    /// `src_port`: sourceTransportPort.
    pub src_port: u16,
    /// `dest_port`: destinationTransportPort.
    pub dest_port: u16,
    /// `tos`: ipClassOfService.
    pub tos: u8,
    /// `protocol`: protocolIdentifier.
    pub protocol: u8,
    // XXX padding needed?
}

crate::abi_pod!(PflowIpfixFlow4 {
    src_ip: u32,
    dest_ip: u32,
    if_index_in: u32,
    if_index_out: u32,
    flow_packets: u64,
    flow_octets: u64,
    flow_start: i64,
    flow_finish: i64,
    src_port: u16,
    dest_port: u16,
    tos: u8,
    protocol: u8,
});

/// `struct pflow_ipfix_nat_flow4` (`__packed`).
#[repr(C, packed)]
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct PflowIpfixNatFlow4 {
    /// `src_ip`: sourceIPv4Address.
    pub src_ip: u32,
    /// `dest_ip`: destinationIPv4Address.
    pub dest_ip: u32,
    /// `if_index_in`: ingressInterface.
    pub if_index_in: u32,
    /// `if_index_out`: egressInterface.
    pub if_index_out: u32,
    /// `flow_packets`: packetDeltaCount.
    pub flow_packets: u64,
    /// `flow_octets`: octetDeltaCount.
    pub flow_octets: u64,
    /// `flow_start`: flowStartMilliseconds.
    pub flow_start: i64,
    /// `flow_finish`: flowEndMilliseconds.
    pub flow_finish: i64,
    /// `post_src_ip`: postNATSourceIPv4Address.
    pub post_src_ip: u32,
    /// `post_dest_ip`: postNATDestinationIPv4Address.
    pub post_dest_ip: u32,
    /// `post_src_port`: postNAPTSourceTransportPort.
    pub post_src_port: u16,
    /// `post_dest_port`: postNAPTDestinationTransportPort.
    pub post_dest_port: u16,
    /// `src_port`: sourceTransportPort.
    pub src_port: u16,
    /// `dest_port`: destinationTransportPort.
    pub dest_port: u16,
    /// `tos`: ipClassOfService.
    pub tos: u8,
    /// `protocol`: protocolIdentifier.
    pub protocol: u8,
    // XXX padding needed?
}

crate::abi_pod!(PflowIpfixNatFlow4 {
    src_ip: u32,
    dest_ip: u32,
    if_index_in: u32,
    if_index_out: u32,
    flow_packets: u64,
    flow_octets: u64,
    flow_start: i64,
    flow_finish: i64,
    post_src_ip: u32,
    post_dest_ip: u32,
    post_src_port: u16,
    post_dest_port: u16,
    src_port: u16,
    dest_port: u16,
    tos: u8,
    protocol: u8,
});

/// `struct pflow_ipfix_flow6` (`__packed`).
#[repr(C, packed)]
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct PflowIpfixFlow6 {
    /// `src_ip`: sourceIPv6Address.
    pub src_ip: In6Addr,
    /// `dest_ip`: destinationIPv6Address.
    pub dest_ip: In6Addr,
    /// `if_index_in`: ingressInterface.
    pub if_index_in: u32,
    /// `if_index_out`: egressInterface.
    pub if_index_out: u32,
    /// `flow_packets`: packetDeltaCount.
    pub flow_packets: u64,
    /// `flow_octets`: octetDeltaCount.
    pub flow_octets: u64,
    /// `flow_start`: flowStartMilliseconds.
    pub flow_start: i64,
    /// `flow_finish`: flowEndMilliseconds.
    pub flow_finish: i64,
    /// `src_port`: sourceTransportPort.
    pub src_port: u16,
    /// `dest_port`: destinationTransportPort.
    pub dest_port: u16,
    /// `tos`: ipClassOfService.
    pub tos: u8,
    /// `protocol`: protocolIdentifier.
    pub protocol: u8,
    // XXX padding needed?
}

crate::abi_pod!(PflowIpfixFlow6 {
    src_ip: In6Addr,
    dest_ip: In6Addr,
    if_index_in: u32,
    if_index_out: u32,
    flow_packets: u64,
    flow_octets: u64,
    flow_start: i64,
    flow_finish: i64,
    src_port: u16,
    dest_port: u16,
    tos: u8,
    protocol: u8,
});

/// `struct pflow_header` (`__packed`): the NetFlow version 5 header.
#[repr(C, packed)]
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct PflowHeader {
    /// `version`.
    pub version: u16,
    /// `count`.
    pub count: u16,
    /// `uptime_ms`.
    pub uptime_ms: u32,
    /// `time_sec`.
    pub time_sec: u32,
    /// `time_nanosec`.
    pub time_nanosec: u32,
    /// `flow_sequence`.
    pub flow_sequence: u32,
    /// `engine_type`.
    pub engine_type: u8,
    /// `engine_id`.
    pub engine_id: u8,
    /// `reserved1`.
    pub reserved1: u8,
    /// `reserved2`.
    pub reserved2: u8,
}

crate::abi_pod!(PflowHeader {
    version: u16,
    count: u16,
    uptime_ms: u32,
    time_sec: u32,
    time_nanosec: u32,
    flow_sequence: u32,
    engine_type: u8,
    engine_id: u8,
    reserved1: u8,
    reserved2: u8,
});

/// `PFLOW_HDRLEN`.
pub const PFLOW_HDRLEN: usize = size_of::<PflowHeader>();

/// `struct pflow_v10_header` (`__packed`): the IPFIX message header.
#[repr(C, packed)]
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct PflowV10Header {
    /// `version`.
    pub version: u16,
    /// `length`.
    pub length: u16,
    /// `time_sec`.
    pub time_sec: u32,
    /// `flow_sequence`.
    pub flow_sequence: u32,
    /// `observation_dom`.
    pub observation_dom: u32,
}

crate::abi_pod!(PflowV10Header {
    version: u16,
    length: u16,
    time_sec: u32,
    flow_sequence: u32,
    observation_dom: u32,
});

/// `PFLOW_IPFIX_HDRLEN`.
pub const PFLOW_IPFIX_HDRLEN: usize = size_of::<PflowV10Header>();

/// `struct pflowstats`: `net.pflow.stats`.
#[repr(C)]
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct Pflowstats {
    /// `pflow_flows`.
    pub pflow_flows: u64,
    /// `pflow_packets`.
    pub pflow_packets: u64,
    /// `pflow_onomem`.
    pub pflow_onomem: u64,
    /// `pflow_oerrors`.
    pub pflow_oerrors: u64,
}

crate::abi_pod!(Pflowstats {
    pflow_flows: u64,
    pflow_packets: u64,
    pflow_onomem: u64,
    pflow_oerrors: u64,
});

// Supported flow protocols
/// `PFLOW_PROTO_5`: original pflow.
pub const PFLOW_PROTO_5: u8 = 5;
/// `PFLOW_PROTO_10`: ipfix.
pub const PFLOW_PROTO_10: u8 = 10;
/// `PFLOW_PROTO_MAX`.
pub const PFLOW_PROTO_MAX: u8 = 11;

/// `PFLOW_PROTO_DEFAULT`.
pub const PFLOW_PROTO_DEFAULT: u8 = PFLOW_PROTO_5;

/// `PFLOW_MASK_SRCIP`.
pub const PFLOW_MASK_SRCIP: u16 = 0x01;
/// `PFLOW_MASK_DSTIP`.
pub const PFLOW_MASK_DSTIP: u16 = 0x02;
/// `PFLOW_MASK_VERSION`.
pub const PFLOW_MASK_VERSION: u16 = 0x04;

/// `PFLOW_MINMTU`: the smallest MTU `SIOCSIFMTU` accepts, one NetFlow version 5 record.
pub const PFLOW_MINMTU: usize = size_of::<PflowHeader>() + size_of::<PflowFlow>();

/// `struct pflowreq`: the configuration `SIOCSETPFLOW` and `SIOCGETPFLOW` carry.
#[repr(C)]
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct Pflowreq {
    /// `flowsrc`: the address the datagrams come from.
    pub flowsrc: SockaddrStorage,
    /// `flowdst`: the collector's address and port.
    pub flowdst: SockaddrStorage,
    /// `addrmask`: which members a set changes, `PFLOW_MASK_*`.
    pub addrmask: u16,
    /// `version`: `PFLOW_PROTO_*`.
    pub version: u8,
    /// The tail padding the C compiler adds (to the 8-byte alignment).
    pub _pad: [u8; 5],
}

crate::abi_pod!(Pflowreq {
    flowsrc: SockaddrStorage,
    flowdst: SockaddrStorage,
    addrmask: u16,
    version: u8,
    _pad: [u8; 5],
});

const _: () = {
    use core::mem::{align_of, offset_of};

    assert!(size_of::<PflowFlow>() == 48 && align_of::<PflowFlow>() == 1);
    assert!(offset_of!(PflowFlow, src_ip) == 0);
    assert!(offset_of!(PflowFlow, dest_ip) == 4);
    assert!(offset_of!(PflowFlow, nexthop_ip) == 8);
    assert!(offset_of!(PflowFlow, if_index_in) == 12);
    assert!(offset_of!(PflowFlow, if_index_out) == 14);
    assert!(offset_of!(PflowFlow, flow_packets) == 16);
    assert!(offset_of!(PflowFlow, flow_octets) == 20);
    assert!(offset_of!(PflowFlow, flow_start) == 24);
    assert!(offset_of!(PflowFlow, flow_finish) == 28);
    assert!(offset_of!(PflowFlow, src_port) == 32);
    assert!(offset_of!(PflowFlow, dest_port) == 34);
    assert!(offset_of!(PflowFlow, pad1) == 36);
    assert!(offset_of!(PflowFlow, tcp_flags) == 37);
    assert!(offset_of!(PflowFlow, protocol) == 38);
    assert!(offset_of!(PflowFlow, tos) == 39);
    assert!(offset_of!(PflowFlow, src_as) == 40);
    assert!(offset_of!(PflowFlow, dest_as) == 42);
    assert!(offset_of!(PflowFlow, src_mask) == 44);
    assert!(offset_of!(PflowFlow, dest_mask) == 45);
    assert!(offset_of!(PflowFlow, pad2) == 46);

    assert!(size_of::<PflowSetHeader>() == 4 && align_of::<PflowSetHeader>() == 1);
    assert!(offset_of!(PflowSetHeader, set_id) == 0);
    assert!(offset_of!(PflowSetHeader, set_length) == 2);

    assert!(size_of::<PflowTmplHdr>() == 4 && align_of::<PflowTmplHdr>() == 1);
    assert!(offset_of!(PflowTmplHdr, tmpl_id) == 0);
    assert!(offset_of!(PflowTmplHdr, field_count) == 2);

    assert!(size_of::<PflowTmplFspec>() == 4 && align_of::<PflowTmplFspec>() == 1);
    assert!(offset_of!(PflowTmplFspec, field_id) == 0);
    assert!(offset_of!(PflowTmplFspec, len) == 2);

    assert!(size_of::<PflowIpfixTmplIpv4>() == 52 && align_of::<PflowIpfixTmplIpv4>() == 1);
    assert!(offset_of!(PflowIpfixTmplIpv4, h) == 0);
    assert!(offset_of!(PflowIpfixTmplIpv4, src_ip) == 4);
    assert!(offset_of!(PflowIpfixTmplIpv4, dest_ip) == 8);
    assert!(offset_of!(PflowIpfixTmplIpv4, if_index_in) == 12);
    assert!(offset_of!(PflowIpfixTmplIpv4, if_index_out) == 16);
    assert!(offset_of!(PflowIpfixTmplIpv4, packets) == 20);
    assert!(offset_of!(PflowIpfixTmplIpv4, octets) == 24);
    assert!(offset_of!(PflowIpfixTmplIpv4, start) == 28);
    assert!(offset_of!(PflowIpfixTmplIpv4, finish) == 32);
    assert!(offset_of!(PflowIpfixTmplIpv4, src_port) == 36);
    assert!(offset_of!(PflowIpfixTmplIpv4, dest_port) == 40);
    assert!(offset_of!(PflowIpfixTmplIpv4, tos) == 44);
    assert!(offset_of!(PflowIpfixTmplIpv4, protocol) == 48);

    assert!(size_of::<PflowIpfixTmplNatIpv4>() == 68 && align_of::<PflowIpfixTmplNatIpv4>() == 1);
    assert!(offset_of!(PflowIpfixTmplNatIpv4, h) == 0);
    assert!(offset_of!(PflowIpfixTmplNatIpv4, src_ip) == 4);
    assert!(offset_of!(PflowIpfixTmplNatIpv4, dest_ip) == 8);
    assert!(offset_of!(PflowIpfixTmplNatIpv4, if_index_in) == 12);
    assert!(offset_of!(PflowIpfixTmplNatIpv4, if_index_out) == 16);
    assert!(offset_of!(PflowIpfixTmplNatIpv4, packets) == 20);
    assert!(offset_of!(PflowIpfixTmplNatIpv4, octets) == 24);
    assert!(offset_of!(PflowIpfixTmplNatIpv4, start) == 28);
    assert!(offset_of!(PflowIpfixTmplNatIpv4, finish) == 32);
    assert!(offset_of!(PflowIpfixTmplNatIpv4, post_src_ip) == 36);
    assert!(offset_of!(PflowIpfixTmplNatIpv4, post_dest_ip) == 40);
    assert!(offset_of!(PflowIpfixTmplNatIpv4, post_src_port) == 44);
    assert!(offset_of!(PflowIpfixTmplNatIpv4, post_dest_port) == 48);
    assert!(offset_of!(PflowIpfixTmplNatIpv4, src_port) == 52);
    assert!(offset_of!(PflowIpfixTmplNatIpv4, dest_port) == 56);
    assert!(offset_of!(PflowIpfixTmplNatIpv4, tos) == 60);
    assert!(offset_of!(PflowIpfixTmplNatIpv4, protocol) == 64);

    assert!(size_of::<PflowIpfixTmplIpv6>() == 52 && align_of::<PflowIpfixTmplIpv6>() == 1);
    assert!(offset_of!(PflowIpfixTmplIpv6, h) == 0);
    assert!(offset_of!(PflowIpfixTmplIpv6, src_ip) == 4);
    assert!(offset_of!(PflowIpfixTmplIpv6, dest_ip) == 8);
    assert!(offset_of!(PflowIpfixTmplIpv6, if_index_in) == 12);
    assert!(offset_of!(PflowIpfixTmplIpv6, if_index_out) == 16);
    assert!(offset_of!(PflowIpfixTmplIpv6, packets) == 20);
    assert!(offset_of!(PflowIpfixTmplIpv6, octets) == 24);
    assert!(offset_of!(PflowIpfixTmplIpv6, start) == 28);
    assert!(offset_of!(PflowIpfixTmplIpv6, finish) == 32);
    assert!(offset_of!(PflowIpfixTmplIpv6, src_port) == 36);
    assert!(offset_of!(PflowIpfixTmplIpv6, dest_port) == 40);
    assert!(offset_of!(PflowIpfixTmplIpv6, tos) == 44);
    assert!(offset_of!(PflowIpfixTmplIpv6, protocol) == 48);

    assert!(size_of::<PflowIpfixTmpl>() == 176 && align_of::<PflowIpfixTmpl>() == 1);
    assert!(offset_of!(PflowIpfixTmpl, set_header) == 0);
    assert!(offset_of!(PflowIpfixTmpl, ipv4_tmpl) == 4);
    assert!(offset_of!(PflowIpfixTmpl, ipv4_nat_tmpl) == 56);
    assert!(offset_of!(PflowIpfixTmpl, ipv6_tmpl) == 124);

    assert!(size_of::<PflowIpfixFlow4>() == 54 && align_of::<PflowIpfixFlow4>() == 1);
    assert!(offset_of!(PflowIpfixFlow4, src_ip) == 0);
    assert!(offset_of!(PflowIpfixFlow4, dest_ip) == 4);
    assert!(offset_of!(PflowIpfixFlow4, if_index_in) == 8);
    assert!(offset_of!(PflowIpfixFlow4, if_index_out) == 12);
    assert!(offset_of!(PflowIpfixFlow4, flow_packets) == 16);
    assert!(offset_of!(PflowIpfixFlow4, flow_octets) == 24);
    assert!(offset_of!(PflowIpfixFlow4, flow_start) == 32);
    assert!(offset_of!(PflowIpfixFlow4, flow_finish) == 40);
    assert!(offset_of!(PflowIpfixFlow4, src_port) == 48);
    assert!(offset_of!(PflowIpfixFlow4, dest_port) == 50);
    assert!(offset_of!(PflowIpfixFlow4, tos) == 52);
    assert!(offset_of!(PflowIpfixFlow4, protocol) == 53);

    assert!(size_of::<PflowIpfixNatFlow4>() == 66 && align_of::<PflowIpfixNatFlow4>() == 1);
    assert!(offset_of!(PflowIpfixNatFlow4, src_ip) == 0);
    assert!(offset_of!(PflowIpfixNatFlow4, dest_ip) == 4);
    assert!(offset_of!(PflowIpfixNatFlow4, if_index_in) == 8);
    assert!(offset_of!(PflowIpfixNatFlow4, if_index_out) == 12);
    assert!(offset_of!(PflowIpfixNatFlow4, flow_packets) == 16);
    assert!(offset_of!(PflowIpfixNatFlow4, flow_octets) == 24);
    assert!(offset_of!(PflowIpfixNatFlow4, flow_start) == 32);
    assert!(offset_of!(PflowIpfixNatFlow4, flow_finish) == 40);
    assert!(offset_of!(PflowIpfixNatFlow4, post_src_ip) == 48);
    assert!(offset_of!(PflowIpfixNatFlow4, post_dest_ip) == 52);
    assert!(offset_of!(PflowIpfixNatFlow4, post_src_port) == 56);
    assert!(offset_of!(PflowIpfixNatFlow4, post_dest_port) == 58);
    assert!(offset_of!(PflowIpfixNatFlow4, src_port) == 60);
    assert!(offset_of!(PflowIpfixNatFlow4, dest_port) == 62);
    assert!(offset_of!(PflowIpfixNatFlow4, tos) == 64);
    assert!(offset_of!(PflowIpfixNatFlow4, protocol) == 65);

    assert!(size_of::<PflowIpfixFlow6>() == 78 && align_of::<PflowIpfixFlow6>() == 1);
    assert!(offset_of!(PflowIpfixFlow6, src_ip) == 0);
    assert!(offset_of!(PflowIpfixFlow6, dest_ip) == 16);
    assert!(offset_of!(PflowIpfixFlow6, if_index_in) == 32);
    assert!(offset_of!(PflowIpfixFlow6, if_index_out) == 36);
    assert!(offset_of!(PflowIpfixFlow6, flow_packets) == 40);
    assert!(offset_of!(PflowIpfixFlow6, flow_octets) == 48);
    assert!(offset_of!(PflowIpfixFlow6, flow_start) == 56);
    assert!(offset_of!(PflowIpfixFlow6, flow_finish) == 64);
    assert!(offset_of!(PflowIpfixFlow6, src_port) == 72);
    assert!(offset_of!(PflowIpfixFlow6, dest_port) == 74);
    assert!(offset_of!(PflowIpfixFlow6, tos) == 76);
    assert!(offset_of!(PflowIpfixFlow6, protocol) == 77);

    assert!(size_of::<PflowHeader>() == 24 && align_of::<PflowHeader>() == 1);
    assert!(offset_of!(PflowHeader, version) == 0);
    assert!(offset_of!(PflowHeader, count) == 2);
    assert!(offset_of!(PflowHeader, uptime_ms) == 4);
    assert!(offset_of!(PflowHeader, time_sec) == 8);
    assert!(offset_of!(PflowHeader, time_nanosec) == 12);
    assert!(offset_of!(PflowHeader, flow_sequence) == 16);
    assert!(offset_of!(PflowHeader, engine_type) == 20);
    assert!(offset_of!(PflowHeader, engine_id) == 21);
    assert!(offset_of!(PflowHeader, reserved1) == 22);
    assert!(offset_of!(PflowHeader, reserved2) == 23);

    assert!(size_of::<PflowV10Header>() == 16 && align_of::<PflowV10Header>() == 1);
    assert!(offset_of!(PflowV10Header, version) == 0);
    assert!(offset_of!(PflowV10Header, length) == 2);
    assert!(offset_of!(PflowV10Header, time_sec) == 4);
    assert!(offset_of!(PflowV10Header, flow_sequence) == 8);
    assert!(offset_of!(PflowV10Header, observation_dom) == 12);

    assert!(size_of::<Pflowstats>() == 32 && align_of::<Pflowstats>() == 8);
    assert!(offset_of!(Pflowstats, pflow_flows) == 0);
    assert!(offset_of!(Pflowstats, pflow_packets) == 8);
    assert!(offset_of!(Pflowstats, pflow_onomem) == 16);
    assert!(offset_of!(Pflowstats, pflow_oerrors) == 24);

    assert!(size_of::<Pflowreq>() == 520 && align_of::<Pflowreq>() == 8);
    assert!(offset_of!(Pflowreq, flowsrc) == 0);
    assert!(offset_of!(Pflowreq, flowdst) == 256);
    assert!(offset_of!(Pflowreq, addrmask) == 512);
    assert!(offset_of!(Pflowreq, version) == 514);

    assert!(PFLOW_MINMTU == 72);
};
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "needs OPENBSD_SRC (just test-ref)"]
    fn values_match_the_c_header() {
        let defs = crate::base::reftest::defines("sys/net/if_pflow.h");
        let pflow = crate::base::reftest::assert_defines!(defs;
            PFLOW_MAXFLOWS, PFLOW_ENGINE_TYPE, PFLOW_ENGINE_ID, PFLOW_MAXBYTES, PFLOW_TIMEOUT,
            PFLOW_TMPL_TIMEOUT, PFLOW_IPFIX_TMPL_SET_ID, PFLOW_IPFIX_TMPL_IPV4_FIELD_COUNT,
            PFLOW_IPFIX_TMPL_IPV4_ID, PFLOW_IPFIX_TMPL_NAT_IPV4_FIELD_COUNT,
            PFLOW_IPFIX_TMPL_NAT_IPV4_ID, PFLOW_IPFIX_TMPL_IPV6_FIELD_COUNT,
            PFLOW_IPFIX_TMPL_IPV6_ID, PFLOW_PROTO_5, PFLOW_PROTO_10, PFLOW_PROTO_MAX,
            PFLOW_PROTO_DEFAULT, PFLOW_MASK_SRCIP, PFLOW_MASK_DSTIP, PFLOW_MASK_VERSION,
        );
        // The C spells the lengths with `sizeof` and `PFLOW_PROTOS` as an initialiser.
        let spelled = [
            "PFLOW_ID_LEN",
            "PFLOW_SET_HDRLEN",
            "PFLOW_HDRLEN",
            "PFLOW_IPFIX_HDRLEN",
            "PFLOW_PROTOS",
        ];
        crate::base::reftest::assert_complete(&defs, "PFLOW_", &[&pflow[..], &spelled].concat());
        let ie = crate::base::reftest::assert_defines!(defs;
            PFIX_IE_octetDeltaCount, PFIX_IE_packetDeltaCount, PFIX_IE_protocolIdentifier,
            PFIX_IE_ipClassOfService, PFIX_IE_sourceTransportPort, PFIX_IE_sourceIPv4Address,
            PFIX_IE_ingressInterface, PFIX_IE_destinationTransportPort,
            PFIX_IE_destinationIPv4Address, PFIX_IE_egressInterface, PFIX_IE_flowEndSysUpTime,
            PFIX_IE_flowStartSysUpTime, PFIX_IE_sourceIPv6Address, PFIX_IE_destinationIPv6Address,
            PFIX_IE_flowStartMilliseconds, PFIX_IE_flowEndMilliseconds,
            PFIX_IE_postNATSourceIPv4Address, PFIX_IE_postNATDestinationIPv4Address,
            PFIX_IE_postNAPTSourceTransportPort, PFIX_IE_postNAPTDestinationTransportPort,
        );
        crate::base::reftest::assert_complete(&defs, "PFIX_IE_", &ie);
    }
}
/* </TESTS> */
