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
 * The authors of this code are John Ioannidis (ji@tla.org),
 * Angelos D. Keromytis (kermit@csd.uch.gr) and
 * Niels Provos (provos@physnet.uni-hamburg.de).
 *
 * This code was written by John Ioannidis for BSD/OS in Athens, Greece,
 * in November 1995.
 *
 * Ported to OpenBSD and NetBSD, with additional transforms, in December 1996,
 * by Angelos D. Keromytis.
 *
 * Additional transforms and features in 1997 and 1998 by Angelos D. Keromytis
 * and Niels Provos.
 *
 * Additional features in 1999 by Angelos D. Keromytis.
 *
 * Copyright (C) 1995, 1996, 1997, 1998, 1999 by John Ioannidis,
 * Angelos D. Keromytis and Niels Provos.
 * Copyright (c) 2001, Angelos D. Keromytis.
 *
 * Permission to use, copy, and modify this software with or without fee
 * is hereby granted, provided that this entire notice is included in
 * all copies of any software which is or includes a copy or
 * modification of this software.
 * You may use this code under the GNU public license if you so wish. Please
 * contribute changes back to the authors under this freer than GPL license
 * so that we may further the use of strong encryption without limitations to
 * all.
 *
 * THIS SOFTWARE IS BEING PROVIDED "AS IS", WITHOUT ANY EXPRESS OR
 * IMPLIED WARRANTY. IN PARTICULAR, NONE OF THE AUTHORS MAKES ANY
 * REPRESENTATION OR WARRANTY OF ANY KIND CONCERNING THE
 * MERCHANTABILITY OF THIS SOFTWARE OR ITS FITNESS FOR ANY PARTICULAR
 * PURPOSE.
 */
/* </LICENSES> */

/* <CODE> */
//! IPsec input processing: `netinet/ipsec_input.c`. A packet that says it is protected goes to
//! [`ipsec_common_input`], which finds the SA it names and has the SA's transform open it; what
//! comes out gets its headers put right, the record of what protected it, and pf's judgement
//! (`ipsec_common_input_cb`), and goes on as the protocol it carried. Then the policy checks of
//! what is forwarded or delivered ([`ipsec_forward_check`], [`ipsec_local_check`],
//! [`spd_check_in`]), what an ICMP message teaches an SA about its path, the sysctls of
//! IPsec, ESP, AH and IPComp, and the walk over the extension headers of an IPv6 packet,
//! [`ipsec_protoff`].
//!
//! Upstream: sys/netinet/ipsec_input.c @ 3ce1f3f79392
//! LZ: sys/netinet/ipsec_input.rs@e8249449d905
//!
//! ## Deviations
//! - A header chain that ends past the packet is a malformed packet (-1): the C's
//!   `m_copydata` is `panic(9)` there. No caller reaches it: `ip_deliver` drops a packet
//!   shorter than its offset (ip_input.c:809), and every header the walk crosses to reach
//!   that offset is 8 bytes at least, so each two-byte copy is inside the packet.
//! - Fixed, row 710 of docs/OPENBSD_BUGS.md: the length written in the IPv6 header of an opened
//!   packet counts what follows that header, extension headers included; the C leaves them
//!   out, `len - skip`. The largest packet accepted follows: one whose payload does not fit
//!   the 16 bits is counted in `*_toobig`.
//! - Fixed, row 712: a transport checksum that cannot be written drops the packet
//!   (`*_hdrops`); the C goes on with the stale one, which the protocol's input refuses unless
//!   the network card's mark for the outer UDP header is still on the packet, as it is in
//!   transport mode, where no outer IP header goes (row 572).
//! - Fixed, row 715: a checksum of UDP over IPv6 that comes out as 0 is written as 0xffff (RFC
//!   8200, 8.1); the C writes the 0, which `udp_input` takes for none and refuses.
//! - Fixed, row 711: an ICMP message about an AH packet names the SA by AH's SPI, its second
//!   word; the C reads the first, so an AH SA never learns the MTU of its path.
//! - Fixed, row 714: a message about a UDP datagram lowers the MTU of the SAs with UDP
//!   encapsulation between its two addresses that send to the port it went to; the C's does so
//!   whatever that port.
//! - Fixed, row 716 (decision 67): the protocol of ESP in UDP is written where the header chain
//!   names ESP, as for the other three entries. The C writes it in the IPv6 header itself, over
//!   the number of its first extension header, and pf then reads the ports from that header.
//! - Fixed, row 963 (decision 70): the SA's `tdb_ibytes` counts a received packet once, whole,
//!   here. The C's transforms add their payload to it again (`ip_esp.c:426`, `ip_ah.c:620`,
//!   `ip_ipcomp.c:194`), which nothing does on output.
//! - Fixed, row 950: the walk over the extension headers takes a fragment header for the 8 bytes
//!   it always is, as `frag6_input` and pf do; the C reads its reserved byte as a length.
//! - An ICMP message cut before the bytes read from it changes nothing: the C reads on.
//!   `icmp_input` hands over none.
//! - Four refusals the C does not write, of packets no caller hands over: an IP header not
//!   before `skip` or a `protoff` past the packet (the C's `m_copydata` is `panic(9)`), a
//!   shared cluster that cannot be copied where the C writes into it, all counted in
//!   `*_hdrops`, and an SA of neither family in the callback (`*_nopf`).
//! - sec(4) is not configured (`NSEC` 0): a packet of an SA with `TDBF_IFACE` is dropped once
//!   opened, as the C without it does.
//! - `option ENCDEBUG` (its `DPRINTF`s) is not configured, as in GENERIC.
//! - Fixed, row 713: a sysctl takes the whole name of an algorithm, in capitals or not; the C
//!   takes any beginning of one for the first in its list that begins so.
//!
//! ## Redesign
//! - `struct mbuf **`, freed at a `drop:` or `baddone:` label -> the packet taken out of `*mp`
//!   and owned (`MbufBox`): `inbound_sa` only looks at it, the transform and the callback
//!   take it and give it back or drop it, and `*mp` gets it again when it is to go on.
//! - The transforms' tail call of `ipsec_common_input_cb` -> `IpsecXform::input` gives the
//!   packet back and [`ipsec_common_input`] makes the call, under the same kernel lock and
//!   with the same reference to the SA (decision D1 of N8.6c1). `struct netstack *`, which the
//!   C hands down for sec(4) alone, stops at the protocol's input.
//! - The one function's checks -> `inbound_sa`, whose `Ok` is the SA and its transform; the
//!   callback's per family -> `fix_ip4`, `fix_ip6`, `fix_transport_cksum`, whose `Err` is the
//!   counter to move. `IPSEC_ISTAT`'s three names -> one, [`Stat`].
//! - The net lock is an argument (`NetHeld`), its cells read through one reader per packet,
//!   which goes before pf gets the packet.
//! - The C's `do` .. `while` over a `struct ip6_ext` copied out of the chain at each step ->
//!   the same walk with the bound checked before the copy; one function for both families.
//! - The counters are the protocols' own statics, per CPU (`ESPCOUNTERS`, `AHCOUNTERS`,
//!   `IPCOMPCOUNTERS`, `IPSEC_COUNTERS`): [`ipsec_init`] has only the SA database to make.
//! - `ah46_input`, `esp46_input` and `ipcomp46_input`, one body three times -> three names for
//!   `ipsec46_input` with the protocol's number and switch. `udp_input`'s two lines for ESP in
//!   UDP -> [`udpencap_input`], here.
//! - The `struct icmp *` found from the quoted header by going back -> the message's bytes
//!   (`CtlArg::Ip`), each field by its offset. `ipsec_set_mtu`'s `tdb_inext` -> a closure,
//!   since `udpencap_ctlinput` follows it with the SA database held.
//! - The lookup of the SA a packet's tag names and the SPD's, written in both checks and in
//!   `tcp_input` and `udp_input` -> `ipsec_in_check`; those two inputs' blocks are
//!   [`spd_check_in`] and [`spd_check_in_flow`], here. The tag's `struct tdb_ident *` -> a copy,
//!   checked against the tag's length: a tag that holds none is a packet with no SA.
//! - Three `*_sysctl` functions of one body -> one, [`protocol_sysctl`], over each protocol's
//!   table and counters; the lists of algorithms end where the slice does, not at a `NULL`.
//!
//! **Cost.** Against the C, per packet: the same one lookup of the SA and one reference, one
//! pair of the kernel lock, one tag (none for IPComp), one look at enc(4)'s table; one status
//! read for the reader, the C's `NET_ASSERT_LOCKED`. ESP in UDP over IPv6 walks its extension
//! headers once more, as the C does for the other entries; without any it is one comparison
//! (row 716).

use core::mem::{offset_of, size_of};
use core::sync::atomic::{AtomicI32, Ordering};

use hal::mem::malloc::M_NOWAIT;
use hal::mem::pod;
use hal::mem::pool::PoolArc;
use hal::sync::klock::{kernel_lock, kernel_unlock};
use hal::sync::netlock::{NetHeld, NetReader};
use hal::sync::percpu::Counters;
use libkern::string::strlcpy::strlcpy;
use libkern::string::strnlen::strnlen;
use sysdefs::base::endian::htons;
use sysdefs::base::errno::Errno;
use sysdefs::base::types::SaFamily;
use sysdefs::net::bpf::BPF_DIRECTION_IN;
use sysdefs::net::if_enc::Enchdr;
use sysdefs::net::mbuf::{M_AUTH, M_COMP, M_CONF, M_TUNNEL, PF_TAG_DIVERTED};
use sysdefs::net::pfvar::{PF_IN, PF_PASS};
use sysdefs::net::socket::{AF_INET, AF_INET6};
use sysdefs::netinet::in_::{
    IPCTL_IPSEC_AUTH_ALGORITHM, IPCTL_IPSEC_ENC_ALGORITHM, IPCTL_IPSEC_IPCOMP_ALGORITHM,
    IPCTL_IPSEC_STATS, IPPROTO_AH, IPPROTO_DONE, IPPROTO_DSTOPTS, IPPROTO_ESP, IPPROTO_FRAGMENT,
    IPPROTO_IPCOMP, IPPROTO_IPV4, IPPROTO_IPV6, IPPROTO_ROUTING, IPPROTO_TCP, IPPROTO_UDP, InAddr,
    SockaddrIn,
};
use sysdefs::netinet::ip::{IP_MAXPACKET, Ip};
use sysdefs::netinet::ip_ah::{AHCTL_ENABLE, AHCTL_STATS, Ahstat, AhstatCounters};
use sysdefs::netinet::ip_esp::{
    ESPCTL_ENABLE, ESPCTL_STATS, ESPCTL_UDPENCAP_ENABLE, ESPCTL_UDPENCAP_PORT, Espstat,
    EspstatCounters,
};
use sysdefs::netinet::ip_icmp::ICMP_MINLEN;
use sysdefs::netinet::ip_ipcomp::{IPCOMPCTL_ENABLE, IPCOMPCTL_STATS, IpcompCounters, Ipcompstat};
use sysdefs::netinet::ip_ipsp as mib;
use sysdefs::netinet::ip_ipsp::{
    IPSEC_AUTH_HMAC_SHA1, IPSEC_COMP_DEFLATE, IPSEC_DEFAULT_EMBRYONIC_SA_TIMEOUT,
    IPSEC_DEFAULT_EXP_ALLOCATIONS, IPSEC_DEFAULT_EXP_BYTES, IPSEC_DEFAULT_EXP_FIRST_USE,
    IPSEC_DEFAULT_EXP_TIMEOUT, IPSEC_DEFAULT_EXPIRE_ACQUIRE, IPSEC_DEFAULT_PFS,
    IPSEC_DEFAULT_SOFT_ALLOCATIONS, IPSEC_DEFAULT_SOFT_BYTES, IPSEC_DEFAULT_SOFT_FIRST_USE,
    IPSEC_DEFAULT_SOFT_TIMEOUT, IPSEC_ENC_AES, IPSP_DIRECTION_IN, IpsecCounters, Ipsecstat,
    SockaddrUnion, TDBF_IFACE, TDBF_INVALID, TDBF_TUNNELING, TDBF_UDPENCAP, TdbCounters, TdbIdent,
};
use sysdefs::netinet::ip6::{IPV6_MAXPACKET, Ip6Ext, Ip6Hdr};
use sysdefs::netinet::tcp::Tcphdr;
use sysdefs::netinet::udp::Udphdr;
use sysdefs::netinet6::in6::{In6Addr, SockaddrIn6};
use sysdefs::proc::sysctl::SysctlBoundedArgs;

use crate::assert::{kassert, kpanic};
use crate::base::sysctl::{SysctlReq, bounded_arr, rdstruct, tstring};
use crate::net::bpf::bpf_mtap_hdr;
use crate::net::if_::{IfRef, unhandled_af};
use crate::net::if_enc::enc_getif;
use crate::net::if_var::Netstack;
use crate::net::mbuf::{Mbuf, MbufBox, PACKET_TAG_IPSEC_IN_DONE, m_copyback, m_copydata};
use crate::net::mbuf2::{m_tag_find, m_tag_get, m_tag_prepend};
use crate::net::pf::divert::pf_tag_packet;
use crate::net::pf::link::pf_pkt_addr_changed;
use crate::net::pf::pf_test::pf_test_net;
use crate::net::proto::{CtlArg, PRC_MSGSIZE, SockaddrView};
use crate::net::rtable::rtable_l2;
use crate::netinet::in4_cksum::in4_cksum;
use crate::netinet::ip_ah::{AHCOUNTERS, ahstat_inc};
use crate::netinet::ip_esp::{ESPCOUNTERS, espstat_inc};
use crate::netinet::ip_input::IP_MTUDISC_TIMEOUT;
use crate::netinet::ip_ipcomp::{IPCOMPCOUNTERS, ipcompstat_inc};
use crate::netinet::ip_ipsp::{
    IPSEC_COUNTERS, IPSEC_IN_USE, IpsecLevel, IpsecXform, Tdb, gettdb, gettdb_rev, ipsecstat_add,
    ipsecstat_inc, ipsecstat_pkt, ipsp_init, tdb_arm_firstuse, tdb_inext, tdb_walk_srcdst,
    tdbstat_add, tdbstat_inc, tdbstat_pkt,
};
use crate::netinet::ip_output::{in_hdr_cksum_out, ip_load, ip_store};
use crate::netinet::ip_spd::{SpdError, ipsp_spd_lookup};
use crate::netinet::ip_var::ip_mtudisc;
use crate::netinet::ipsec_output::{UDPENCAP_ENABLE, UDPENCAP_PORT, ipsec_hdrsz, pullup};
use crate::netinet::raw_ip::rip_input;
use crate::netinet6::in6_cksum::in6_cksum;
use crate::netinet6::in6_src::in6_recoverscope;
use crate::netinet6::ip6_output::{ip6_load, ip6_store};
use crate::netinet6::raw_ip6::rip6_input;
use crate::proc::ProcGlue;
use crate::time::tc::gettime;

/// `AF_INET` and `AF_INET6`, as the input functions name a family.
const INET: i32 = AF_INET as i32;
const INET6: i32 = AF_INET6 as i32;
/// `sizeof(struct ip)`, as the mbuf functions take it.
const IP_HDR_LEN: i32 = size_of::<Ip>() as i32;
/// `sizeof(struct ip6_hdr)`.
const IP6_HDR_LEN: i32 = size_of::<Ip6Hdr>() as i32;
/// `offsetof(struct icmp, icmp_nextmtu)`.
const ICMP_NEXTMTU: usize = 6;

// sysctl variables

/// \[a\] `esp_enable`: ESP accepted on input (`net.inet.esp.enable`).
pub(crate) static ESP_ENABLE: AtomicI32 = AtomicI32::new(1);

/// \[a\] `ah_enable`: AH allowed (`net.inet.ah.enable`).
pub(crate) static AH_ENABLE: AtomicI32 = AtomicI32::new(1);

/// \[a\] `ipcomp_enable`: IPComp allowed, not by default (`net.inet.ipcomp.enable`).
pub(crate) static IPCOMP_ENABLE: AtomicI32 = AtomicI32::new(0);

/// \[a\] `ipsec_keep_invalid`: lifetime of embryonic SAs, in seconds
/// (`net.inet.ip.ipsec-invalid-life`).
pub(crate) static IPSEC_KEEP_INVALID: AtomicI32 =
    AtomicI32::new(IPSEC_DEFAULT_EMBRYONIC_SA_TIMEOUT);

/// \[a\] `ipsec_expire_acquire`: how long an acquire waits for its SA, in seconds
/// (`net.inet.ip.ipsec-expire-acquire`).
pub(crate) static IPSEC_EXPIRE_ACQUIRE: AtomicI32 = AtomicI32::new(IPSEC_DEFAULT_EXPIRE_ACQUIRE);

/// \[a\] `encdebug`: IPsec's messages, of a kernel with `option ENCDEBUG` only
/// (`net.inet.ip.encdebug`).
pub(crate) static ENCDEBUG: AtomicI32 = AtomicI32::new(0);

/// \[a\] `ipsec_require_pfs`: use Perfect Forward Secrecy (`net.inet.ip.ipsec-pfs`).
pub(crate) static IPSEC_REQUIRE_PFS: AtomicI32 = AtomicI32::new(IPSEC_DEFAULT_PFS);

/// \[a\] `ipsec_soft_allocations`: flows/SA before renegotiation
/// (`net.inet.ip.ipsec-soft-allocs`).
pub(crate) static IPSEC_SOFT_ALLOCATIONS: AtomicI32 =
    AtomicI32::new(IPSEC_DEFAULT_SOFT_ALLOCATIONS);

/// \[a\] `ipsec_exp_allocations`: num. of flows/SA before it expires
/// (`net.inet.ip.ipsec-allocs`).
pub(crate) static IPSEC_EXP_ALLOCATIONS: AtomicI32 = AtomicI32::new(IPSEC_DEFAULT_EXP_ALLOCATIONS);

/// \[a\] `ipsec_soft_bytes`: bytes/SA before renegotiation (`net.inet.ip.ipsec-soft-bytes`).
pub(crate) static IPSEC_SOFT_BYTES: AtomicI32 = AtomicI32::new(IPSEC_DEFAULT_SOFT_BYTES);

/// \[a\] `ipsec_exp_bytes`: num of bytes/SA before it expires (`net.inet.ip.ipsec-bytes`).
pub(crate) static IPSEC_EXP_BYTES: AtomicI32 = AtomicI32::new(IPSEC_DEFAULT_EXP_BYTES);

/// \[a\] `ipsec_soft_timeout`: seconds/SA before renegotiation
/// (`net.inet.ip.ipsec-soft-timeout`).
pub(crate) static IPSEC_SOFT_TIMEOUT: AtomicI32 = AtomicI32::new(IPSEC_DEFAULT_SOFT_TIMEOUT);

/// \[a\] `ipsec_exp_timeout`: seconds/SA before it expires (`net.inet.ip.ipsec-timeout`).
pub(crate) static IPSEC_EXP_TIMEOUT: AtomicI32 = AtomicI32::new(IPSEC_DEFAULT_EXP_TIMEOUT);

/// \[a\] `ipsec_soft_first_use`: seconds between 1st asso & renego
/// (`net.inet.ip.ipsec-soft-firstuse`).
pub(crate) static IPSEC_SOFT_FIRST_USE: AtomicI32 = AtomicI32::new(IPSEC_DEFAULT_SOFT_FIRST_USE);

/// \[a\] `ipsec_exp_first_use`: seconds between 1st asso & expire
/// (`net.inet.ip.ipsec-firstuse`).
pub(crate) static IPSEC_EXP_FIRST_USE: AtomicI32 = AtomicI32::new(IPSEC_DEFAULT_EXP_FIRST_USE);

/// \[a\] `ipsec_def_enc`: the cipher proposed, an `IPSEC_ENC_*`
/// (`net.inet.ip.ipsec-enc-alg`, by name).
pub(crate) static IPSEC_DEF_ENC: AtomicI32 = AtomicI32::new(IPSEC_ENC_AES);

/// \[a\] `ipsec_def_auth`: the authenticator proposed, an `IPSEC_AUTH_*`
/// (`net.inet.ip.ipsec-auth-alg`, by name).
pub(crate) static IPSEC_DEF_AUTH: AtomicI32 = AtomicI32::new(IPSEC_AUTH_HMAC_SHA1);

/// \[a\] `ipsec_def_comp`: the compressor proposed, an `IPSEC_COMP_*`
/// (`net.inet.ip.ipsec-comp-alg`, by name).
pub(crate) static IPSEC_DEF_COMP: AtomicI32 = AtomicI32::new(IPSEC_COMP_DEFLATE);

/// `espctl_vars`.
static ESPCTL_VARS: [SysctlBoundedArgs; 3] = [
    SysctlBoundedArgs::new(ESPCTL_ENABLE, &ESP_ENABLE, 0, 1),
    SysctlBoundedArgs::new(ESPCTL_UDPENCAP_ENABLE, &UDPENCAP_ENABLE, 0, 1),
    SysctlBoundedArgs::new(ESPCTL_UDPENCAP_PORT, &UDPENCAP_PORT, 0, 65535),
];

/// `ahctl_vars`.
static AHCTL_VARS: [SysctlBoundedArgs; 1] =
    [SysctlBoundedArgs::new(AHCTL_ENABLE, &AH_ENABLE, 0, 1)];

/// `ipcompctl_vars`.
static IPCOMPCTL_VARS: [SysctlBoundedArgs; 1] = [SysctlBoundedArgs::new(
    IPCOMPCTL_ENABLE,
    &IPCOMP_ENABLE,
    0,
    1,
)];

/// `ipsecctl_vars`.
static IPSECCTL_VARS: [SysctlBoundedArgs; 12] = {
    const MAX: i32 = i32::MAX;
    const fn var(mib: i32, var: &'static AtomicI32, max: i32) -> SysctlBoundedArgs {
        SysctlBoundedArgs::new(mib, var, 0, max)
    }
    [
        var(mib::IPSEC_ENCDEBUG, &ENCDEBUG, 1),
        var(mib::IPSEC_EXPIRE_ACQUIRE, &IPSEC_EXPIRE_ACQUIRE, MAX),
        var(mib::IPSEC_EMBRYONIC_SA_TIMEOUT, &IPSEC_KEEP_INVALID, MAX),
        var(mib::IPSEC_REQUIRE_PFS, &IPSEC_REQUIRE_PFS, 1),
        var(mib::IPSEC_SOFT_ALLOCATIONS, &IPSEC_SOFT_ALLOCATIONS, MAX),
        var(mib::IPSEC_ALLOCATIONS, &IPSEC_EXP_ALLOCATIONS, MAX),
        var(mib::IPSEC_SOFT_BYTES, &IPSEC_SOFT_BYTES, MAX),
        var(mib::IPSEC_BYTES, &IPSEC_EXP_BYTES, MAX),
        var(mib::IPSEC_TIMEOUT, &IPSEC_EXP_TIMEOUT, MAX),
        var(mib::IPSEC_SOFT_TIMEOUT, &IPSEC_SOFT_TIMEOUT, MAX),
        var(mib::IPSEC_SOFT_FIRSTUSE, &IPSEC_SOFT_FIRST_USE, MAX),
        var(mib::IPSEC_FIRSTUSE, &IPSEC_EXP_FIRST_USE, MAX),
    ]
};

/// `struct ipsec_sysctl_algorithm`: the name userland gives an algorithm, and its number.
type Algorithm = (&'static [u8], i32);

/// `ipsec_sysctl_enc_algs`.
static ENC_ALGS: [Algorithm; 5] = [
    (b"aes", mib::IPSEC_ENC_AES),
    (b"aesctr", mib::IPSEC_ENC_AESCTR),
    (b"3des", mib::IPSEC_ENC_3DES),
    (b"blowfish", mib::IPSEC_ENC_BLOWFISH),
    (b"cast128", mib::IPSEC_ENC_CAST128),
];

/// `ipsec_sysctl_auth_algs`.
static AUTH_ALGS: [Algorithm; 6] = [
    (b"hmac-sha1", mib::IPSEC_AUTH_HMAC_SHA1),
    (b"hmac-ripemd160", mib::IPSEC_AUTH_HMAC_RIPEMD160),
    (b"hmac-md5", mib::IPSEC_AUTH_MD5),
    (b"hmac-sha2-256", mib::IPSEC_AUTH_SHA2_256),
    (b"hmac-sha2-384", mib::IPSEC_AUTH_SHA2_384),
    (b"hmac-sha2-512", mib::IPSEC_AUTH_SHA2_512),
];

/// `ipsec_sysctl_comp_algs`.
static COMP_ALGS: [Algorithm; 1] = [(b"deflate", mib::IPSEC_COMP_DEFLATE)];

/// `ipsec_init()`: the SA database, at boot (`ip_init`).
pub(crate) fn ipsec_init() {
    ipsp_init();
}

/// What `IPSEC_ISTAT` counts, whatever the protocol: `esps_*`, `ahs_*` and `ipcomps_*`.
#[derive(Clone, Copy)]
enum Stat {
    /// `*_input`: a packet.
    Input,
    /// `*_hdrops`: a header shorter than it should be.
    Hdrops,
    /// `*_nopf`: a family there is no support for.
    Nopf,
    /// `*_notdb`: no SA.
    Notdb,
    /// `*_invalid`: an SA not to be used (`TDBF_INVALID`).
    Invalid,
    /// `*_noxform`: an SA without its transform.
    Noxform,
    /// `*_toobig`: the packet is larger than IP allows.
    Toobig,
}

/// `IPSEC_ISTAT(x, y, z)`: `stat` of the security protocol `sproto`.
fn ipsec_istat(sproto: i32, stat: Stat) {
    use {AhstatCounters as A, EspstatCounters as E, IpcompCounters as C};
    let (esp, ah, ipcomp) = match stat {
        Stat::Input => (E::EspsInput, A::AhsInput, C::IpcompsInput),
        Stat::Hdrops => (E::EspsHdrops, A::AhsHdrops, C::IpcompsHdrops),
        Stat::Nopf => (E::EspsNopf, A::AhsNopf, C::IpcompsNopf),
        Stat::Notdb => (E::EspsNotdb, A::AhsNotdb, C::IpcompsNotdb),
        Stat::Invalid => (E::EspsInvalid, A::AhsInvalid, C::IpcompsInvalid),
        Stat::Noxform => (E::EspsNoxform, A::AhsNoxform, C::IpcompsNoxform),
        Stat::Toobig => (E::EspsToobig, A::AhsToobig, C::IpcompsToobig),
    };
    match sproto {
        IPPROTO_ESP => espstat_inc(esp),
        IPPROTO_AH => ahstat_inc(ah),
        _ => ipcompstat_inc(ipcomp),
    }
}

/// `ipsec_common_input(mp, skip, protoff, af, sproto, udpencap)`: gets called when we receive an
/// IPsec-protected packet in IPv4 or IPv6. All it does is find the right TDB and call the
/// appropriate transform; the callback takes care of further processing (like ingress
/// filtering).
///
/// `skip` is where the header of `sproto` (`IPPROTO_ESP`, `_AH` or `_IPCOMP`; `panic(9)` for
/// another) begins, behind an IP header of family `af`, and `protoff` the offset of the byte
/// that named it. `udpencap`: the packet came in a UDP datagram, whose header is gone. The
/// answer is the protocol that was inside, the opened packet in `*mp`, or `IPPROTO_DONE`, the
/// packet dropped or taken by pf (both are counted as drops).
pub(crate) fn ipsec_common_input(
    mp: &mut Option<MbufBox>,
    skip: i32,
    protoff: i32,
    af: i32,
    sproto: i32,
    udpencap: bool,
    net: &NetHeld<'_>,
) -> i32 {
    let Some(m) = mp.take() else {
        return IPPROTO_DONE;
    };
    let len = m.m_pkthdr().len.get() as u64;
    ipsecstat_pkt(
        IpsecCounters::IpsecIpackets,
        IpsecCounters::IpsecIbytes,
        len,
    );
    ipsec_istat(sproto, Stat::Input);

    let r = net.reader();
    let (tdb, xf) = match inbound_sa(&m, skip, af, sproto, udpencap, &r) {
        Ok(found) => found,
        Err(tdb) => {
            drop(m);
            ipsec_in_dropped(tdb.as_deref());
            return IPPROTO_DONE;
        }
    };

    kernel_lock();
    // Register first use, setup expiration timer.
    tdb_arm_firstuse(&r, &tdb);
    tdbstat_pkt(&tdb, TdbCounters::TdbIpackets, TdbCounters::TdbIbytes, len);

    // Call appropriate transform; the callback takes care of everything else.
    let opened = xf
        .input(m, &tdb, skip, protoff, &r)
        .and_then(|m| ipsec_common_input_cb(m, &tdb, skip, protoff, r, net));
    let prot = if let Some((m, prot)) = opened {
        *mp = Some(m);
        i32::from(prot)
    } else {
        ipsec_in_dropped(Some(&tdb));
        IPPROTO_DONE
    };
    drop(tdb);
    kernel_unlock();
    prot
}

/// An incoming packet counted as dropped, for its SA too when it had one.
fn ipsec_in_dropped(tdb: Option<&Tdb>) {
    ipsecstat_inc(IpsecCounters::IpsecIdrops);
    if let Some(tdb) = tdb {
        tdbstat_inc(tdb, TdbCounters::TdbIdrops);
    }
}

/// What opens a packet: its SA, with a reference, and the SA's transform.
type Opening = (PoolArc<Tdb>, &'static dyn IpsecXform);

/// The SA that the packet `m` names, with a reference, and its transform. `Err`: the packet is
/// refused, the reason counted; with the SA, if it was that one's to refuse.
fn inbound_sa(
    m: &Mbuf,
    skip: i32,
    af: i32,
    sproto: i32,
    udpencap: bool,
    r: &NetReader<'_>,
) -> Result<Opening, Option<PoolArc<Tdb>>> {
    let refuse = |stat| {
        ipsec_istat(sproto, stat);
        None
    };

    // No repeated decompression.
    if sproto == IPPROTO_IPCOMP && m.flags() & M_COMP != 0 {
        ipcompstat_inc(IpcompCounters::IpcompsPdrops);
        return Err(None);
    }

    // Everything read below is before `skip` or in the 8 bytes after it.
    let iphlen = if af == INET6 { IP6_HDR_LEN } else { IP_HDR_LEN };
    if skip < iphlen || m.m_pkthdr().len.get() - skip < 2 * size_of::<u32>() as i32 {
        return Err(refuse(Stat::Hdrops));
    }

    // Retrieve the SPI from the relevant IPsec header.
    let field = |off| {
        let mut b = [0u8; 4];
        m_copydata(m, skip + off, &mut b);
        b
    };
    let spi = match sproto {
        IPPROTO_ESP => u32::from_ne_bytes(field(0)),
        IPPROTO_AH => u32::from_ne_bytes(field(4)),
        IPPROTO_IPCOMP => {
            // The CPI, 16 bits, is the SPI's lower half.
            let [_, _, hi, lo] = field(0);
            u32::from_ne_bytes([0, 0, hi, lo])
        }
        _ => kpanic(format_args!(
            "ipsec_common_input: unknown/unsupported security protocol {sproto}"
        )),
    };

    // Find tunnel control block. The packet that its transform makes is a valid IP packet ready
    // to go through input processing.
    let dst = match af {
        INET => {
            let mut b = [0u8; size_of::<InAddr>()];
            m_copydata(m, offset_of!(Ip, ip_dst) as i32, &mut b);
            sin(InAddr {
                s_addr: u32::from_ne_bytes(b),
            })
        }
        INET6 => {
            let mut b = [0u8; size_of::<In6Addr>()];
            m_copydata(m, offset_of!(Ip6Hdr, ip6_dst) as i32, &mut b);
            let mut sin6 = SockaddrIn6 {
                sin6_len: size_of::<SockaddrIn6>() as u8,
                sin6_family: AF_INET6,
                ..SockaddrIn6::default()
            };
            in6_recoverscope(&mut sin6, &In6Addr::new(b));
            SockaddrUnion::from_sin6(&sin6)
        }
        _ => return Err(refuse(Stat::Nopf)),
    };
    let rdomain = rtable_l2(m.m_pkthdr().ph_rtableid.get());
    let Some(tdb) = gettdb(r, rdomain, spi, &dst, sproto as u8) else {
        return Err(refuse(Stat::Notdb));
    };

    if tdb.has_flags(TDBF_INVALID) {
        ipsec_istat(sproto, Stat::Invalid);
        return Err(Some(tdb));
    }
    // An SA with UDP encapsulation takes no packet without it, nor the other way round.
    if udpencap != tdb.has_flags(TDBF_UDPENCAP) {
        espstat_inc(if udpencap {
            EspstatCounters::EspsUdpinval
        } else {
            EspstatCounters::EspsUdpneeded
        });
        return Err(Some(tdb));
    }
    let Some(xf) = tdb.n.get(r).tdb_xform else {
        ipsec_istat(sproto, Stat::Noxform);
        return Err(Some(tdb));
    };
    Ok((tdb, xf))
}

/// The IPv4 address `a` as the SA database looks one up.
fn sin(a: InAddr) -> SockaddrUnion {
    SockaddrUnion::from_sin(&SockaddrIn {
        sin_len: size_of::<SockaddrIn>() as u8,
        sin_family: AF_INET,
        sin_addr: a,
        ..SockaddrIn::default()
    })
}

/// `ipsec_common_input_cb(mp, tdb, skip, protoff)`: IPsec input callback, for the packet a
/// transform opened. Takes care of filtering and other sanity checks on the processed packet.
/// The packet and the protocol it carries, or `None`: dropped, or taken by pf.
///
/// `r` is the reader the transform had, gone before pf gets the packet.
fn ipsec_common_input_cb(
    m: MbufBox,
    tdb: &Tdb,
    skip: i32,
    protoff: i32,
    r: NetReader<'_>,
    net: &NetHeld<'_>,
) -> Option<(MbufBox, u8)> {
    let n = tdb.n.get(&r);
    let af = n.tdb_dst.sa_family();
    let sproto = i32::from(n.tdb_sproto);
    let tunneled = tdb.has_flags(TDBF_TUNNELING);

    tdb.tdb_last_used.store(gettime(), Ordering::Relaxed);

    let fixed = match af {
        AF_INET => fix_ip4(m, skip),
        AF_INET6 => fix_ip6(m, protoff),
        _ => Err(Stat::Nopf),
    };
    let fixed = fixed.and_then(|(mut m, prot)| {
        if tdb.has_flags(TDBF_UDPENCAP) && !tunneled {
            fix_transport_cksum(&mut m, af, prot, skip)?;
        }

        // Record what we've done to the packet (under what SA it was processed).
        if sproto != IPPROTO_IPCOMP {
            let len = size_of::<TdbIdent>() as i32;
            let mut mtag =
                m_tag_get(PACKET_TAG_IPSEC_IN_DONE, len, M_NOWAIT).ok_or(Stat::Hdrops)?;
            pod::put(mtag.data_mut(), 0, &tdb.ident(n));
            m_tag_prepend(&mut m, mtag);
        }
        Ok((m, prot))
    });
    let (m, prot) = match fixed {
        Ok(fixed) => fixed,
        Err(stat) => {
            ipsec_istat(sproto, stat);
            return None;
        }
    };

    let mut done = match sproto {
        IPPROTO_ESP => {
            // Packet is confidential?
            let conf = n.tdb_encalgxform.map_or(0, |_| M_CONF);
            // Check if we had authenticated ESP.
            conf | n.tdb_authalgxform.map_or(0, |_| M_AUTH)
        }
        IPPROTO_AH => M_AUTH,
        IPPROTO_IPCOMP => M_COMP,
        _ => kpanic(format_args!(
            "ipsec_common_input_cb: unknown/unsupported security protocol {sproto}"
        )),
    };
    if tunneled {
        done |= M_TUNNEL;
    }
    m.m_flags().set(m.flags() | done);

    let ph = m.m_pkthdr();
    // Add pf tag if requested.
    pf_tag_packet(&m, i32::from(n.tdb_tag()), -1);
    pf_pkt_addr_changed(&m.m_pkthdr().pf);
    if tdb.tdb_rdomain != n.tdb_rdomain_post {
        ph.ph_rtableid.set(n.tdb_rdomain_post);
    }

    let len = ph.len.get() as u64;
    ipsecstat_add(IpsecCounters::IpsecIdecompbytes, len);
    tdbstat_add(tdb, TdbCounters::TdbIdecompbytes, len);

    if let Some(encif) = enc_getif(&r, n.tdb_rdomain_post, n.tdb_tap) {
        let (packets, bytes) = (encif.if_ipackets(), encif.if_ibytes());
        packets.set(packets.get().wrapping_add(1));
        bytes.set(bytes.get().wrapping_add(len));

        if sproto != IPPROTO_IPCOMP {
            // XXX This conflicts with the scoped nature of IPv6
            ph.ph_ifidx.set(encif.if_index.get());
        }
        if encif.if_bpf.is_set() {
            let hdr = Enchdr {
                af: u32::from(af).to_be(),
                spi: n.tdb_spi,
                flags: u32::from(m.flags() & (M_AUTH | M_CONF)).to_be(),
            };
            let _ = bpf_mtap_hdr(&encif.if_bpf, &hdr.to_bytes(), &m, BPF_DIRECTION_IN);
        }
    }

    if tdb.has_flags(TDBF_IFACE) {
        // NSEC > 0: sec_input of a tunnel mode packet on its sec(4) interface; not configured.
        return None;
    }

    // The ip_deliver() shortcut avoids running through ip_input() with the same IP header
    // twice. Packets in transport mode have to be passed to pf explicitly. In tunnel mode the
    // inner IP header will run through ip_input() and pf anyway.
    if tunneled {
        return Some((m, prot));
    }
    // This is the enc0 interface unless for ipcomp.
    let ifp = IfRef::get(ph.ph_ifidx.get())?;
    drop(r);
    match pf_test_net(af, PF_IN, ifp.ifp(), m, net) {
        // Return to the appropriate protocol handler in deliver loop.
        (PF_PASS, left) => left.map(|m| (m, prot)),
        _ => None,
    }
}

/// The IPv4 header of the packet `m`, `skip` bytes with its options, put right after a
/// transform: its length and its checksum. The packet and the protocol after the header.
fn fix_ip4(m: MbufBox, skip: i32) -> Result<(MbufBox, u8), Stat> {
    let mut m = pullup(m, skip.max(IP_HDR_LEN)).map_err(|_| Stat::Hdrops)?;
    let len = m.m_pkthdr().len.get();
    if len > IP_MAXPACKET as i32 {
        return Err(Stat::Toobig);
    }

    let mut ip = ip_load(&m);
    ip.ip_len = htons(len as u16);
    if !ip_store(&mut m, &ip) {
        return Err(Stat::Hdrops);
    }
    in_hdr_cksum_out(&mut m, None);
    Ok((m, ip.ip_p))
}

/// As [`fix_ip4`] for IPv6: the payload length. The protocol is the byte at `protoff`, which
/// the transform wrote.
fn fix_ip6(m: MbufBox, protoff: i32) -> Result<(MbufBox, u8), Stat> {
    let mut m = pullup(m, IP6_HDR_LEN).map_err(|_| Stat::Hdrops)?;
    let len = m.m_pkthdr().len.get();
    let plen = len - IP6_HDR_LEN;
    if plen > IPV6_MAXPACKET as i32 {
        return Err(Stat::Toobig);
    }

    let mut ip6 = ip6_load(&m);
    ip6.ip6_plen = htons(plen as u16);
    if !ip6_store(&mut m, &ip6) || !(0..len).contains(&protoff) {
        return Err(Stat::Hdrops);
    }

    // Save protocol
    let mut prot = [0u8; 1];
    m_copydata(&m, protoff, &mut prot);
    Ok((m, prot[0]))
}

/// Fix TCP/UDP checksum of UDP encapsulated transport mode ESP packet (RFC3948 3.1.2): the
/// peer's was made with the addresses it had before the NAT. `m`, of family `af`, has a header
/// of `prot` at `skip`; another protocol's packet is left alone.
fn fix_transport_cksum(m: &mut Mbuf, af: SaFamily, prot: u8, skip: i32) -> Result<(), Stat> {
    let (hdr, sum_off) = match i32::from(prot) {
        IPPROTO_UDP => (size_of::<Udphdr>(), offset_of!(Udphdr, uh_sum)),
        IPPROTO_TCP => (size_of::<Tcphdr>(), offset_of!(Tcphdr, th_sum)),
        _ => return Ok(()),
    };
    let len = m.m_pkthdr().len.get() - skip;
    if len < hdr as i32 {
        return Err(Stat::Hdrops);
    }
    let put = |m: &mut Mbuf, sum: u16| {
        m_copyback(m, skip + sum_off as i32, &sum.to_ne_bytes(), M_NOWAIT).map_err(|_| Stat::Hdrops)
    };

    put(m, 0)?;
    let sum = match (af, i32::from(prot)) {
        // UDP over IPv4 goes without one.
        (AF_INET, IPPROTO_UDP) => return Ok(()),
        (AF_INET, _) => in4_cksum(m, prot, skip, len),
        // 0 would say that there is none, which UDP over IPv6 may not (RFC 8200, 8.1).
        (_, IPPROTO_UDP) => match in6_cksum(m, prot, skip as u32, len as u32) {
            0 => 0xffff,
            sum => sum,
        },
        _ => in6_cksum(m, prot, skip as u32, len as u32),
    };
    put(m, sum)
}

/// `ipsec_sysctl(name, ..)`: the names of `net.inet.ip` that are IPsec's (`ipsec-*`,
/// `encdebug`). `name` is what follows `net.inet.ip`, one component or more.
pub(crate) fn ipsec_sysctl(name: &[i32], req: &mut SysctlReq<'_>) -> Result<(), Errno> {
    match name.first() {
        Some(&IPCTL_IPSEC_ENC_ALGORITHM) => algorithm_sysctl(&ENC_ALGS, &IPSEC_DEF_ENC, req),
        Some(&IPCTL_IPSEC_AUTH_ALGORITHM) => algorithm_sysctl(&AUTH_ALGS, &IPSEC_DEF_AUTH, req),
        Some(&IPCTL_IPSEC_IPCOMP_ALGORITHM) => algorithm_sysctl(&COMP_ALGS, &IPSEC_DEF_COMP, req),
        Some(&IPCTL_IPSEC_STATS) => stats_sysctl(&IPSEC_COUNTERS, req),
        _ => bounded_arr(&IPSECCTL_VARS, name, req),
    }
}

/// `ipsec_sysctl_algorithm`: which of `algs` PF_KEY proposes, `var`, read and set by its name.
fn algorithm_sysctl(
    algs: &[Algorithm],
    var: &AtomicI32,
    req: &mut SysctlReq<'_>,
) -> Result<(), Errno> {
    let mut buf = [0u8; 20];
    let old = var.load(Ordering::Relaxed);
    let current = algs.iter().find(|(_, val)| *val == old);
    kassert!(current.is_some());
    if let Some((name, _)) = current {
        strlcpy(&mut buf, name);
    }

    tstring(req, &mut buf)?;
    if req.newp == 0 {
        return Ok(());
    }

    let given = &buf[..strnlen(&buf, buf.len())];
    let (_, new) = algs
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case(given))
        .ok_or(Errno::EINVAL)?;
    if *new != old {
        var.store(*new, Ordering::Relaxed);
    }
    Ok(())
}

/// `esp_sysctl(name, ..)`: `net.inet.esp`.
pub(crate) fn esp_sysctl(name: &[i32], req: &mut SysctlReq<'_>) -> Result<(), Errno> {
    protocol_sysctl(name, ESPCTL_STATS, &ESPCOUNTERS, &ESPCTL_VARS, req)
}

/// `ah_sysctl(name, ..)`: `net.inet.ah`.
pub(crate) fn ah_sysctl(name: &[i32], req: &mut SysctlReq<'_>) -> Result<(), Errno> {
    protocol_sysctl(name, AHCTL_STATS, &AHCOUNTERS, &AHCTL_VARS, req)
}

/// `ipcomp_sysctl(name, ..)`: `net.inet.ipcomp`.
pub(crate) fn ipcomp_sysctl(name: &[i32], req: &mut SysctlReq<'_>) -> Result<(), Errno> {
    protocol_sysctl(name, IPCOMPCTL_STATS, &IPCOMPCOUNTERS, &IPCOMPCTL_VARS, req)
}

/// The names of a protocol: `stats`, its counters, and the variables `vars`.
fn protocol_sysctl<const N: usize>(
    name: &[i32],
    stats: i32,
    counters: &Counters<N>,
    vars: &[SysctlBoundedArgs],
    req: &mut SysctlReq<'_>,
) -> Result<(), Errno> {
    // All sysctl names at this level are terminal.
    let [leaf] = name else {
        return Err(Errno::ENOTDIR);
    };
    if *leaf == stats {
        return stats_sysctl(counters, req);
    }
    bounded_arr(vars, name, req)
}

/// `ipsec_sysctl_ipsecstat`, `esp_sysctl_espstat`, `ah_sysctl_ahstat` and
/// `ipcomp_sysctl_ipcompstat`: the counters as their C structure, one `u_int64_t` each, read
/// only.
fn stats_sysctl<const N: usize>(
    counters: &Counters<N>,
    req: &mut SysctlReq<'_>,
) -> Result<(), Errno> {
    let mut bytes = [[0u8; size_of::<u64>()]; N];
    for (b, c) in bytes.iter_mut().zip(counters.read()) {
        *b = c.to_ne_bytes();
    }
    rdstruct(req, bytes.as_flattened())
}

/// A set of counters has the size of the structure userland reads.
const fn covers<const N: usize>(_: &Counters<N>, structure: usize) -> bool {
    N * size_of::<u64>() == structure
}
const _: () = assert!(
    covers(&ESPCOUNTERS, size_of::<Espstat>())
        && covers(&AHCOUNTERS, size_of::<Ahstat>())
        && covers(&IPCOMPCOUNTERS, size_of::<Ipcompstat>())
        && covers(&IPSEC_COUNTERS, size_of::<Ipsecstat>())
);

/// `ipsec_input_disabled`: a packet that IPsec leaves alone is the raw sockets'.
fn ipsec_input_disabled<G: ProcGlue>(
    mp: &mut Option<MbufBox>,
    offp: &mut i32,
    proto: i32,
    af: i32,
    ns: Option<&mut Netstack>,
    net: &NetHeld<'_>,
) -> i32 {
    match af {
        INET => rip_input::<G>(mp, offp, proto, af, ns, net),
        INET6 => rip6_input::<G>(mp, offp, proto, af, ns, net),
        _ => unhandled_af(af),
    }
}

/// [`ipsec_common_input`] of the packet `*mp`, whose header chain says where its protocol
/// `sproto`, at `skip`, is named.
fn input_named(
    mp: &mut Option<MbufBox>,
    skip: i32,
    af: i32,
    sproto: i32,
    udpencap: bool,
    net: &NetHeld<'_>,
) -> i32 {
    let protoff = mp.as_deref().map_or(-1, |m| ipsec_protoff(m, skip, af));
    if protoff < 0 {
        // bad packet header chain
        ipsec_istat(sproto, Stat::Hdrops);
        drop(mp.take());
        return IPPROTO_DONE;
    }
    ipsec_common_input(mp, skip, protoff, af, sproto, udpencap, net)
}

/// The three `*46_input`s: a packet of `proto` whose header is at `*offp`, opened, or the raw
/// sockets' when the protocol is not enabled (`enable`) or pf diverted it to them.
fn ipsec46_input<G: ProcGlue>(
    mp: &mut Option<MbufBox>,
    offp: &mut i32,
    (proto, enable): (i32, &AtomicI32),
    af: i32,
    ns: Option<&mut Netstack>,
    net: &NetHeld<'_>,
) -> i32 {
    let Some(m) = mp.as_deref() else {
        return IPPROTO_DONE;
    };
    if m.m_pkthdr().pf.flags.get() & PF_TAG_DIVERTED != 0 || enable.load(Ordering::Relaxed) == 0 {
        return ipsec_input_disabled::<G>(mp, offp, proto, af, ns, net);
    }

    input_named(mp, *offp, af, proto, false, net)
}

/// `ah46_input`: AH's `pr_input`, over IPv4 and IPv6.
pub(crate) fn ah46_input<G: ProcGlue>(
    mp: &mut Option<MbufBox>,
    offp: &mut i32,
    _proto: i32,
    af: i32,
    ns: Option<&mut Netstack>,
    net: &NetHeld<'_>,
) -> i32 {
    ipsec46_input::<G>(mp, offp, (IPPROTO_AH, &AH_ENABLE), af, ns, net)
}

/// `esp46_input`: ESP's.
pub(crate) fn esp46_input<G: ProcGlue>(
    mp: &mut Option<MbufBox>,
    offp: &mut i32,
    _proto: i32,
    af: i32,
    ns: Option<&mut Netstack>,
    net: &NetHeld<'_>,
) -> i32 {
    ipsec46_input::<G>(mp, offp, (IPPROTO_ESP, &ESP_ENABLE), af, ns, net)
}

/// `ipcomp46_input`: IPComp's.
pub(crate) fn ipcomp46_input<G: ProcGlue>(
    mp: &mut Option<MbufBox>,
    offp: &mut i32,
    _proto: i32,
    af: i32,
    ns: Option<&mut Netstack>,
    net: &NetHeld<'_>,
) -> i32 {
    ipsec46_input::<G>(mp, offp, (IPPROTO_IPCOMP, &IPCOMP_ENABLE), af, ns, net)
}

/// The end of `udp_input`'s decapsulation of ESP: the datagram `*mp`, whose UDP header is gone
/// (the headers before it, whole in the first mbuf, moved over it) and whose ESP is at `skip`,
/// counted and opened. The answer is [`ipsec_common_input`]'s.
///
/// Where ESP is named is looked for here, not told: `udp_input` knows only the IP header.
pub(crate) fn udpencap_input(
    mp: &mut Option<MbufBox>,
    skip: i32,
    af: i32,
    net: &NetHeld<'_>,
) -> i32 {
    espstat_inc(EspstatCounters::EspsUdpencin);
    input_named(mp, skip, af, IPPROTO_ESP, true, net)
}

/// `ipsec_set_mtu(tdbp, mtu)`: `mtu` is the largest packet that `tdb` made and the path takes:
/// `tdb`, then each SA before it in its bundle (`inext`), learns what it may be given, and for
/// how long to believe it. It stops at an SA that is not to be used, or whose size nothing
/// says.
fn ipsec_set_mtu(
    tdb: &Tdb,
    mut mtu: u32,
    r: &NetReader<'_>,
    inext: impl Fn(&Tdb) -> Option<PoolArc<Tdb>>,
) {
    let mut before: Option<PoolArc<Tdb>> = None;
    loop {
        // Walk the chain backwards to the first tdb
        let tdb = before.as_deref().unwrap_or(tdb);
        if tdb.has_flags(TDBF_INVALID) {
            return;
        }
        let Some(adjust) = ipsec_hdrsz(tdb, r) else {
            return;
        };

        // As the C: an MTU smaller than the headers wraps, and limits nothing (row 705).
        mtu = mtu.wrapping_sub(adjust as u32);
        tdb.tdb_mtu.store(mtu, Ordering::Relaxed);
        let life = i64::from(IP_MTUDISC_TIMEOUT.load(Ordering::Relaxed));
        tdb.tdb_mtutimeout
            .store(gettime() + life, Ordering::Relaxed);

        let next = inext(tdb);
        if next.is_none() {
            return;
        }
        before = next;
    }
}

/// What the ICMP message `icmp` ("fragmentation needed", from its type byte) says: the MTU of
/// the next hop, and the IP header of the packet that did not fit. `None`: a message cut before
/// that header's end, or an MTU not given or too small to be acceptable.
fn icmp_too_big(icmp: &[u8]) -> Option<(u32, Ip)> {
    let mtu = u16::from_be_bytes(pod::at(icmp, ICMP_NEXTMTU)?);
    if mtu < 296 {
        return None;
    }
    Some((mtu.into(), pod::at(icmp, ICMP_MINLEN)?))
}

/// `ipsec_common_ctlinput`: an ICMP error `cmd` about a packet of `sproto` sent to `sa`, `arg`
/// the message: the SA that made the packet learns the path's MTU.
fn ipsec_common_ctlinput(
    cmd: i32,
    sa: SockaddrView<'_>,
    rdomain: u32,
    arg: CtlArg<'_>,
    sproto: i32,
    net: &NetHeld<'_>,
) {
    if sa.family() != AF_INET || usize::from(sa.len()) != size_of::<SockaddrIn>() {
        return;
    }
    let CtlArg::Ip(icmp) = arg else {
        return;
    };
    if cmd != PRC_MSGSIZE || ip_mtudisc.load(Ordering::Relaxed) == 0 {
        return;
    }
    let Some((mtu, ip)) = icmp_too_big(icmp).filter(|(_, ip)| ip.ip_v() == 4) else {
        return;
    };

    // The SPI, in the eight bytes a message quotes of what follows the IP header: ESP's first
    // word, AH's second.
    let hlen = usize::from(ip.ip_hl()) << 2;
    let field = if sproto == IPPROTO_AH { 4 } else { 0 };
    let Some(spi) = pod::at(icmp, ICMP_MINLEN + hlen + field).map(u32::from_ne_bytes) else {
        return;
    };

    let r = net.reader();
    if let Some(tdb) = gettdb_rev(&r, rdomain, spi, &sin(ip.ip_dst), sproto as u8) {
        ipsec_set_mtu(&tdb, mtu, &r, tdb_inext);
    }
}

/// `ah4_ctlinput`: AH's `pr_ctlinput`, over IPv4.
pub(crate) fn ah4_ctlinput(
    cmd: i32,
    sa: SockaddrView<'_>,
    rdomain: u32,
    arg: CtlArg<'_>,
    net: &NetHeld<'_>,
) {
    ipsec_common_ctlinput(cmd, sa, rdomain, arg, IPPROTO_AH, net);
}

/// `esp4_ctlinput`: ESP's.
pub(crate) fn esp4_ctlinput(
    cmd: i32,
    sa: SockaddrView<'_>,
    rdomain: u32,
    arg: CtlArg<'_>,
    net: &NetHeld<'_>,
) {
    ipsec_common_ctlinput(cmd, sa, rdomain, arg, IPPROTO_ESP, net);
}

/// `udpencap_ctlinput`: the ICMP message `icmp` (from its type byte) says that a UDP datagram
/// with ESP inside did not fit; `udp_ctlinput` looked at the command and at the port it left
/// from. Every SA with UDP encapsulation between the addresses of that datagram that sends to
/// the port it went to learns the MTU: the message does not reach the SPI.
pub(crate) fn udpencap_ctlinput(rdomain: u32, icmp: &[u8], net: &NetHeld<'_>) {
    let Some((mtu, ip)) = icmp_too_big(icmp) else {
        return;
    };
    let uh = ICMP_MINLEN + (usize::from(ip.ip_hl()) << 2);
    let Some(dport) = pod::at(icmp, uh + offset_of!(Udphdr, uh_dport)).map(u16::from_ne_bytes)
    else {
        return;
    };
    let port = htons(UDPENCAP_PORT.load(Ordering::Relaxed) as u16);
    let r = net.reader();
    let (src, dst) = (sin(ip.ip_src), sin(ip.ip_dst));
    tdb_walk_srcdst(&r, rdomain, &src, &dst, IPPROTO_ESP as u8, |walk, tdb| {
        // The port `ipsp_process_done` sends its packets to.
        let to = match tdb.n.get(&r).tdb_udpencap_port {
            0 => port,
            peer => peer,
        };
        if tdb.tdb_flags() & (TDBF_INVALID | TDBF_UDPENCAP) == TDBF_UDPENCAP && to == dport {
            ipsec_set_mtu(tdb, mtu, &r, |tdb| walk.tdb_inext(tdb));
        }
    });
}

/// The SA that opened `m` last, the inner-most one, with a reference; `None` for a packet that
/// came in the clear, and for one whose SA is gone.
fn ipsec_in_tdb(m: &Mbuf, r: &NetReader<'_>) -> Option<PoolArc<Tdb>> {
    let tag = m_tag_find(m, PACKET_TAG_IPSEC_IN_DONE, None)?;
    let id = pod::at::<TdbIdent>(&tag.bytes(), 0)?;
    gettdb(r, id.rdomain, id.spi, &id.dst, id.proto)
}

/// The inbound policy check of `m`, whose headers up to the transport's are `hlen` bytes,
/// against the SA that opened it, for a socket of levels `seclevel` if it has one. The answer
/// is that SA.
fn ipsec_in_check(
    m: &Mbuf,
    hlen: i32,
    af: i32,
    seclevel: Option<&IpsecLevel>,
    r: &NetReader<'_>,
) -> Result<Option<PoolArc<Tdb>>, SpdError> {
    let tdb = ipsec_in_tdb(m, r);
    ipsp_spd_lookup(
        r,
        m,
        af,
        hlen,
        IPSP_DIRECTION_IN,
        tdb.as_deref(),
        seclevel,
        false,
        None,
    )?;
    Ok(tdb)
}

/// `ipsec_forward_check(m, hlen, af)`: IPsec policy check for forwarded packets. The caller
/// looks at `IPSEC_IN_USE` first.
pub(crate) fn ipsec_forward_check(
    m: &Mbuf,
    hlen: i32,
    af: i32,
    net: &NetHeld<'_>,
) -> Result<(), SpdError> {
    ipsec_in_check(m, hlen, af, None, &net.reader()).map(drop)
}

/// `ipsec_local_check(m, hlen, proto, af)`: IPsec policy check for a packet delivered here, to
/// the protocol `proto` behind `hlen` bytes of headers. The caller looks at `IPSEC_IN_USE`
/// first.
///
/// The SA looked at is the inner-most one: packets that follow the policy through some bundles
/// are refused, which the C takes as the price of not keeping track of the tunnels in between.
pub(crate) fn ipsec_local_check(
    m: &Mbuf,
    hlen: i32,
    proto: i32,
    af: i32,
    net: &NetHeld<'_>,
) -> Result<(), SpdError> {
    let later = match proto {
        // Still protected: what counts is the packet inside, whose turn comes once opened, not
        // the versions in between. That leaves room for nested tunnels in the policies.
        IPPROTO_ESP | IPPROTO_AH | IPPROTO_IPCOMP
        // Tunneled: the policy is of the packet inside, not of the external headers, and the
        // record of its SAs goes with it to the encapsulation's input.
        | IPPROTO_IPV4 | IPPROTO_IPV6
        // Their own input asks, which knows the socket and whether it is a bypass one:
        // [`spd_check_in`], [`spd_check_in_flow`].
        | IPPROTO_TCP | IPPROTO_UDP => true,
        // Not the end of the header chain: the delivery loop asks again for what is there.
        IPPROTO_DSTOPTS | IPPROTO_ROUTING | IPPROTO_FRAGMENT => af == INET6,
        _ => false,
    };
    if later {
        return Ok(());
    }
    ipsec_in_check(m, hlen, af, None, &net.reader()).map(drop)
}

/// `tcp_input`'s IPsec block: the policy check of a segment for the socket of levels
/// `seclevel`, `None` without one. Nothing is refused while there is no flow, whatever the
/// socket asks for.
pub(crate) fn spd_check_in(
    m: &Mbuf,
    af: i32,
    hlen: i32,
    seclevel: Option<&IpsecLevel>,
    net: &NetHeld<'_>,
) -> Result<(), SpdError> {
    if IPSEC_IN_USE.load(Ordering::Relaxed) == 0 {
        return Ok(());
    }
    ipsec_in_check(m, hlen, af, seclevel, &net.reader()).map(drop)
}

/// `udp_input`'s IPsec block: [`spd_check_in`]'s check, then the number of the identities of
/// the datagram's SA (`id_flow`), by which its answer finds the same peer; 0 without any.
pub(crate) fn spd_check_in_flow(
    m: &Mbuf,
    af: i32,
    hlen: i32,
    seclevel: Option<&IpsecLevel>,
    net: &NetHeld<'_>,
) -> Result<u32, SpdError> {
    if IPSEC_IN_USE.load(Ordering::Relaxed) == 0 {
        return Ok(0);
    }
    let r = net.reader();
    let tdb = ipsec_in_check(m, hlen, af, seclevel, &r)?;
    // The identities' number is not modified after creation.
    Ok(tdb
        .and_then(|tdb| Some(tdb.n.get(&r).tdb_ids.as_ref()?.id_flow()))
        .unwrap_or(0))
}

/// `ipsec_protoff(m, off, af)`: find the offset of the next protocol field in the header
/// before the one at `off`: the IPv4 header's `ip_p`, or the `ip6_nxt` or `ip6e_nxt` that
/// leads to `off` in the packet's IPv6 header chain; -1 for a chain with no header there.
/// The IPv6 header is in the first mbuf.
pub(crate) fn ipsec_protoff(m: &Mbuf, off: i32, af: i32) -> i32 {
    const HDR: i32 = IP6_HDR_LEN;
    const EXT: i32 = size_of::<Ip6Ext>() as i32;

    match af {
        INET => return offset_of!(Ip, ip_p) as i32,
        INET6 => {}
        _ => unhandled_af(af),
    }

    if off < HDR {
        return -1;
    }

    if off == HDR {
        return offset_of!(Ip6Hdr, ip6_nxt) as i32;
    }

    // Chase down the header chain...
    let mut protoff = HDR;
    let mut nxt = i32::from(ip6_load(m).ip6_nxt);

    loop {
        if m.m_pkthdr().len.get() - protoff < EXT {
            return -1;
        }
        let mut ext = [0u8; size_of::<Ip6Ext>()];
        m_copydata(m, protoff, &mut ext);
        let len = i32::from(ext[offset_of!(Ip6Ext, ip6e_len)]);

        // Never less than 8: the walk ends.
        let end = protoff
            + match nxt {
                IPPROTO_AH => (len + 2) << 2,
                // Its second byte is reserved, not a length (RFC 8200, 4.5; row 950).
                IPPROTO_FRAGMENT => 8,
                _ => (len + 1) << 3,
            };
        if end == off {
            return protoff + offset_of!(Ip6Ext, ip6e_nxt) as i32;
        }
        // Malformed packet check
        if end > off {
            return -1;
        }

        nxt = i32::from(ext[offset_of!(Ip6Ext, ip6e_nxt)]);
        protoff = end;
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // Host tests: `ipsec_protoff` over the chains of LZ's test and over random chains against a
    // walk over the packet's bytes; every name of the sysctls with its bounds, its default and
    // its errors, the numbers written from the C's headers. Then the input over a transform that
    // takes eight known bytes out of a packet: each refusal with its counter, what an opened
    // packet looks like against bytes made here, the limits of its size, the checksums of UDP
    // encapsulated packets against a sum of their own, pf's say, enc(4) and bpf(4), failed
    // allocations, and random lengths and offsets. The ICMP messages cut at every byte, and the
    // entries of both switches by what each does.

    use std::boxed::Box;
    use std::cell::RefCell;
    use std::rc::Rc;
    use std::vec::Vec;

    use hal::mem::malloc::M_WAITOK;
    use hal::sync::netlock::{self, NETLOCK, NetWriter, lend_detached};
    use hal::user::UserPtr;
    use sysdefs::base::types::makedev;
    use sysdefs::net::bpf::{BIOCGBLEN, BIOCIMMEDIATE, BIOCSETIF, BpfHdr};
    use sysdefs::net::pfvar::PF_DROP;
    use sysdefs::netinet::in_::{
        IPPROTO_HOPOPTS, IPSEC_LEVEL_AVAIL, IPSEC_LEVEL_BYPASS, IPSEC_LEVEL_REQUIRE,
    };
    use sysdefs::netinet::ip_ipip::{Ipipstat, IpipstatCounters};
    use sysdefs::netinet::ip_ipsp::{
        IPSP_DENY, IPSP_IDENTITY_FQDN, IPSP_IPSEC_REQUIRE, IPSP_IPSEC_USE, IPSP_PERMIT, XF_ESP,
    };

    use super::*;
    use crate::crypto::xform::{auth_hash_hmac_sha1_96, enc_xform_aes, enc_xform_null};
    use crate::file::uio::Uio;
    use crate::fs::spec::CLONE_SHIFT;
    use crate::fs::vnode::IO_NDELAY;
    use crate::net::bpf::{bpf_test_reset, bpfclose, bpfioctl, bpfopen, bpfread};
    use crate::net::if_::tests::ioctl_setup;
    use crate::net::mbuf::{
        MBUFPL, m_adj, m_cat, m_copym, m_devget, m_pullup, m_removehdr, m_split,
    };
    use crate::net::pf::link::pf_mbuf_link_state_key;
    use crate::net::pf::pf_test::testverdict;
    use crate::net::pf::pfvar_priv::testpf;
    use crate::net::pf::tag::{pf_tag_test_setup, pf_tag_unref, pf_tagname2tag};
    use crate::net::proto::{PRC_UNREACH_PORT, Protocol};
    use crate::net::rtable::{rtable_add, rtable_l2set};
    use crate::net::unix::tests::G as U;
    use crate::netinet::in_proto::EncapProtocol;
    use crate::netinet::ip_input::tests::{self as testsw, G, bytes as whole, cksum, header};
    use crate::netinet::ip_input::{ip_input_if, ipintr};
    use crate::netinet::ip_ipip::IPIPSTAT;
    use crate::netinet::ip_ipsp::testipsec::{self, su};
    use crate::netinet::ip_ipsp::{
        IdsRef, IpsecId, IpsecIdsNew, IpsecInit, TdbN, ipsp_ids_insert, puttdb, tdb_alloc,
        tdb_bundle, tdb_delete, tdb_set_tag,
    };
    use crate::netinet::ip_spd::ipsec_delete_policy;
    use crate::netinet::ip_var::{IPCOUNTERS, IpstatCounters};
    use crate::netinet::ipsec_output::testout::{
        enc, policy_in, sa, setup, su6, tag_in, view, wire, writing,
    };
    use crate::netinet6::in6::sin6_of;
    use crate::netinet6::in6::tests::a6;
    use crate::netinet6::in6_proto::{Encap6Protocol, testsw6};
    use crate::netinet6::ip6_input::{ip6_input_if, ip6intr};
    use crate::netinet6::raw_ip6::{RIP6COUNTERS, Rip6statCounters};
    use crate::testutil::{USER_BASE, fail_pool, user_bytes};
    use sysdefs::file::uio::{Iovec, UioRw, UioSeg};
    use sysdefs::net::mbuf::M_COPYALL;

    const V6: i32 = INET6;

    /// An IPv6 header whose next header is `nxt`, then `rest`.
    fn bytes(nxt: i32, rest: &[u8]) -> Vec<u8> {
        let mut b = std::vec![0u8; 40];
        b[0] = 0x60;
        b[4..6].copy_from_slice(&(rest.len() as u16).to_be_bytes());
        b[6] = nxt as u8;
        b.extend_from_slice(rest);
        b
    }

    /// The packet `b`, its IP header (or all of a shorter packet) in the first mbuf.
    fn packet(b: &[u8]) -> MbufBox {
        let hdr = b.len().min(40) as i32;
        m_pullup(m_devget(b, 0).expect("a packet"), hdr).expect("a header")
    }

    /// An extension header of `len` bytes (a multiple of 8, or of 4 for AH) before `nxt`.
    fn ext(nxt: i32, len: usize, ah: bool) -> Vec<u8> {
        let mut e = std::vec![0xaa; len];
        e[0] = nxt as u8;
        e[1] = if ah { len / 4 - 2 } else { len / 8 - 1 } as u8;
        e
    }

    /// The header of a fragment that is the whole packet, before `nxt`, with `reserved` in the
    /// byte where the other headers have their length.
    fn fragment(nxt: i32, reserved: u8) -> [u8; 8] {
        [nxt as u8, reserved, 0, 0, 1, 2, 3, 4]
    }

    /// `f` under the kernel lock.
    fn klocked<R>(f: impl FnOnce() -> R) -> R {
        kernel_lock();
        let r = f();
        kernel_unlock();
        r
    }

    /// `m` as the rest of another packet.
    fn chained(mut m: MbufBox) -> MbufBox {
        m_removehdr(&mut m);
        m
    }

    /// A `*_sysctl` function of this file.
    type Node = fn(&[i32], &mut SysctlReq<'_>) -> Result<(), Errno>;

    const OLD: usize = USER_BASE + 0xc000;
    const NEW: usize = USER_BASE + 0xc800;

    /// `sysctl(2)` of `name`: its old value with room for `room` bytes, `new` for a new one.
    fn ask(node: Node, name: &[i32], room: usize, new: Option<&[u8]>) -> Result<Vec<u8>, Errno> {
        if let Some(new) = new {
            UserPtr::<u8>::new(NEW)
                .copyout_slice(new)
                .expect("user memory");
        }
        let mut len = room;
        node(
            name,
            &mut SysctlReq {
                oldp: if room == 0 { 0 } else { OLD },
                oldlenp: &mut len,
                newp: new.map_or(0, |_| NEW),
                newlen: new.map_or(0, <[u8]>::len),
            },
        )?;
        if room == 0 {
            return Ok(Vec::new());
        }
        assert!(len <= room);
        Ok(user_bytes(OLD, len).expect("user memory"))
    }

    #[test]
    fn every_variable_has_its_number_its_default_and_its_bounds() {
        let _g = setup();
        const MAX: i32 = i32::MAX;
        // in.h:670-687, ip_esp.h, ip_ah.h, ip_ipcomp.h; ip_ipsp.h's IPSEC_DEFAULT_*.
        let vars: [(Node, i32, &AtomicI32, i32, i32); 17] = [
            (ipsec_sysctl, 12, &ENCDEBUG, 0, 1),
            (ipsec_sysctl, 14, &IPSEC_EXPIRE_ACQUIRE, 30, MAX),
            (ipsec_sysctl, 15, &IPSEC_KEEP_INVALID, 60, MAX),
            (ipsec_sysctl, 16, &IPSEC_REQUIRE_PFS, 1, 1),
            (ipsec_sysctl, 17, &IPSEC_SOFT_ALLOCATIONS, 0, MAX),
            (ipsec_sysctl, 18, &IPSEC_EXP_ALLOCATIONS, 0, MAX),
            (ipsec_sysctl, 19, &IPSEC_SOFT_BYTES, 0, MAX),
            (ipsec_sysctl, 20, &IPSEC_EXP_BYTES, 0, MAX),
            (ipsec_sysctl, 21, &IPSEC_EXP_TIMEOUT, 86400, MAX),
            (ipsec_sysctl, 22, &IPSEC_SOFT_TIMEOUT, 80000, MAX),
            (ipsec_sysctl, 23, &IPSEC_SOFT_FIRST_USE, 3600, MAX),
            (ipsec_sysctl, 24, &IPSEC_EXP_FIRST_USE, 7200, MAX),
            (esp_sysctl, 1, &ESP_ENABLE, 1, 1),
            (esp_sysctl, 2, &UDPENCAP_ENABLE, 1, 1),
            (esp_sysctl, 3, &UDPENCAP_PORT, 4500, 65535),
            (ah_sysctl, 1, &AH_ENABLE, 1, 1),
            (ipcomp_sysctl, 1, &IPCOMP_ENABLE, 0, 1),
        ];
        for (node, mib, var, default, max) in vars {
            let set = |v: i32| ask(node, &[mib], 4, Some(&v.to_ne_bytes()));
            assert_eq!(
                ask(node, &[mib], 4, None),
                Ok(default.to_ne_bytes().to_vec())
            );
            assert_eq!(set(max), Ok(default.to_ne_bytes().to_vec()), "{mib}");
            assert_eq!(var.load(Ordering::Relaxed), max, "{mib}");
            assert_eq!(set(-1), Err(Errno::EINVAL), "{mib}");
            if max != MAX {
                assert_eq!(set(max + 1), Err(Errno::EINVAL), "{mib}");
            }
            assert_eq!(var.load(Ordering::Relaxed), max, "{mib}");
            assert_eq!(set(0), Ok(max.to_ne_bytes().to_vec()), "{mib}");
            var.store(default, Ordering::Relaxed);
            // A name with more below it, or a room too short.
            assert_eq!(ask(node, &[mib, 0], 4, None), Err(Errno::ENOTDIR));
            assert_eq!(ask(node, &[mib], 3, None), Err(Errno::ENOMEM));
        }
        let nodes: [(Node, [i32; 3]); 4] = [
            (ipsec_sysctl, [11, 27, 30]),
            (esp_sysctl, [0, 5, -1]),
            (ah_sysctl, [0, 3, -1]),
            (ipcomp_sysctl, [0, 3, -1]),
        ];
        for (node, unknown) in nodes {
            assert_eq!(ask(node, &[], 4, None), Err(Errno::ENOTDIR));
            for mib in unknown {
                assert_eq!(ask(node, &[mib], 4, None), Err(Errno::EOPNOTSUPP), "{mib}");
            }
        }
    }

    #[test]
    fn the_counters_are_read_as_their_structures_and_never_written() {
        let _g = setup();
        fn same<const N: usize>(node: Node, mib: i32, counters: &Counters<N>) {
            counters.add(N - 1, 3);
            let want = counters
                .read()
                .map(u64::to_ne_bytes)
                .as_flattened()
                .to_vec();
            assert_eq!(ask(node, &[mib], N * 8, None), Ok(want));
            assert_eq!(ask(node, &[mib], N * 8 - 1, None), Err(Errno::ENOMEM));
            assert_eq!(ask(node, &[mib], 0, Some(&[0; 8])), Err(Errno::EPERM));
        }
        same(ipsec_sysctl, 13, &IPSEC_COUNTERS);
        same(esp_sysctl, 4, &ESPCOUNTERS);
        same(ah_sysctl, 2, &AHCOUNTERS);
        same(ipcomp_sysctl, 2, &IPCOMPCOUNTERS);
        assert_eq!(ask(esp_sysctl, &[4, 0], 8, None), Err(Errno::ENOTDIR));
    }

    #[test]
    fn a_wrong_address_is_efault_and_only_a_good_number_is_set() {
        let _g = setup();
        // No memory of the process is there.
        const BAD: usize = 8;
        let name: &[u8] = b"cast128\0";
        let nodes: [(Node, i32, &AtomicI32, &[u8], usize); 5] = [
            (ipsec_sysctl, 16, &IPSEC_REQUIRE_PFS, &[0; 4], 4),
            (ipsec_sysctl, 25, &IPSEC_DEF_ENC, name, 20),
            (esp_sysctl, 1, &ESP_ENABLE, &[0; 4], 4),
            (ah_sysctl, 1, &AH_ENABLE, &[0; 4], 4),
            (ipcomp_sysctl, 1, &IPCOMP_ENABLE, &1i32.to_ne_bytes(), 4),
        ];
        let call = |node: Node, mib, (oldp, room), (newp, newlen)| {
            let mut len = room;
            let mut req = SysctlReq {
                oldp,
                oldlenp: &mut len,
                newp,
                newlen,
            };
            node(&[mib], &mut req)
        };
        for (node, mib, var, new, room) in nodes {
            UserPtr::<u8>::new(NEW)
                .copyout_slice(new)
                .expect("user memory");
            let was = var.load(Ordering::Relaxed);
            let (none, good) = ((0, 0), (NEW, new.len()));
            for (old, new) in [
                ((BAD, room), none),
                (none, (BAD, new.len())),
                ((OLD, room), (BAD, new.len())),
            ] {
                assert_eq!(call(node, mib, old, new), Err(Errno::EFAULT), "{mib}");
                assert_eq!(var.load(Ordering::Relaxed), was, "{mib}");
            }
            // As the C: a number is set before the old one goes out, "although user gets error"
            // (kern_sysctl.c:1286-1289); a name after.
            let r = call(node, mib, (BAD, room), good);
            assert_eq!(r, Err(Errno::EFAULT), "{mib}");
            let set = var.swap(was, Ordering::Relaxed) != was;
            assert_eq!(set, new.len() == 4, "{mib}");
            // The same with the right ones is taken.
            assert_eq!(call(node, mib, (OLD, room), good), Ok(()), "{mib}");
            assert_ne!(var.swap(was, Ordering::Relaxed), was, "{mib}");
        }
        // And each structure of counters.
        for (node, mib) in [
            (ipsec_sysctl as Node, 13),
            (esp_sysctl, 4),
            (ah_sysctl, 2),
            (ipcomp_sysctl, 2),
        ] {
            let r = call(node, mib, (BAD, 0x400), (0, 0));
            assert_eq!(r, Err(Errno::EFAULT), "{mib}");
        }
    }

    // Row 713: the C takes the beginning of a name too.
    #[test]
    fn an_algorithm_is_set_by_its_whole_name() {
        let _g = setup();
        let set = |mib: i32, name: &[u8]| ask(ipsec_sysctl, &[mib], 0, Some(name)).map(|_| ());
        let get = |mib: i32| ask(ipsec_sysctl, &[mib], 20, None).expect("a name");
        // Its number, its variable, the default's name, and the names with their values.
        type Names<'a> = &'a [(&'a [u8], i32)];
        let tables: [(i32, &AtomicI32, &[u8], Names<'_>); 3] = [
            (
                25,
                &IPSEC_DEF_ENC,
                b"aes\0",
                &[
                    (b"aesctr", 1),
                    (b"3des", 2),
                    (b"blowfish", 3),
                    (b"cast128", 4),
                    (b"aes", 0),
                    // Whatever the case.
                    (b"AesCTR", 1),
                    (b"AES", 0),
                ],
            ),
            (
                26,
                &IPSEC_DEF_AUTH,
                b"hmac-sha1\0",
                &[
                    (b"hmac-ripemd160", 1),
                    (b"hmac-md5", 2),
                    (b"hmac-sha2-256", 3),
                    (b"hmac-sha2-384", 4),
                    (b"hmac-sha2-512", 5),
                    (b"hmac-sha1", 0),
                    (b"HMAC-SHA2-256", 3),
                ],
            ),
            (
                29,
                &IPSEC_DEF_COMP,
                b"deflate\0",
                &[(b"deflate", 0), (b"Deflate", 0)],
            ),
        ];
        for (mib, var, default, names) in tables {
            assert_eq!(get(mib), default);
            for (name, val) in names {
                assert_eq!(set(mib, name), Ok(()), "{name:?}");
                assert_eq!(var.load(Ordering::Relaxed), *val, "{name:?}");
                let shown = get(mib);
                assert!(shown.len() > name.len() && shown.last() == Some(&0));
                assert!(shown[..name.len()].eq_ignore_ascii_case(name));
            }
            // None, one longer than any, one of another list, one with no room for its NUL, and
            // the beginnings of names.
            let was = var.load(Ordering::Relaxed);
            for name in [
                &b""[..],
                b"\0aes",
                b"aesctrl",
                b"deflate-9",
                b"lzs",
                &[b'a'; 20],
                b"a",
                b"AESC",
                b"hmac-",
                b"hmac-sha2",
                b"hmac-sha2-25",
                b"deflat",
            ] {
                assert_eq!(set(mib, name), Err(Errno::EINVAL), "{name:?}");
                assert_eq!(var.load(Ordering::Relaxed), was);
            }
            var.store(0, Ordering::Relaxed);
            // A short room gets what fits, and nothing none.
            assert_eq!(
                ask(ipsec_sysctl, &[mib], 3, None),
                Ok([&default[..2], b"\0"].concat())
            );
        }
    }

    #[test]
    fn the_field_that_leads_to_an_offset_is_found() {
        let _g = crate::net::mbuf::tests::setup();
        let m = packet(&bytes(IPPROTO_ESP, &[0; 16]));
        assert_eq!(ipsec_protoff(&m, 20, i32::from(AF_INET)), 9);
        assert_eq!(ipsec_protoff(&m, 40, V6), 6);
        for off in [i32::MIN, -1, 0, 20, 39] {
            assert_eq!(ipsec_protoff(&m, off, V6), -1, "{off}");
        }

        let mut rest = ext(IPPROTO_DSTOPTS, 8, false);
        rest.extend(ext(IPPROTO_AH, 16, false));
        rest.extend(ext(IPPROTO_ROUTING, 24, true));
        rest.extend(ext(IPPROTO_ESP, 8, false));
        rest.extend([0; 16]);
        let m = packet(&bytes(IPPROTO_HOPOPTS, &rest));
        for (off, want) in [(48, 40), (64, 48), (88, 64), (96, 88)] {
            assert_eq!(ipsec_protoff(&m, off, V6), want, "{off}");
        }
        for off in [41, 44, 47, 52, 56, 63, 80, 95] {
            assert_eq!(ipsec_protoff(&m, off, V6), -1, "{off}");
        }
        // Row 950: a fragment header is 8 bytes, whatever its reserved byte says.
        for reserved in [0, 1, 255] {
            let mut rest = fragment(IPPROTO_DSTOPTS, reserved).to_vec();
            rest.extend(ext(IPPROTO_ESP, 8, false));
            rest.extend([0; 16]);
            let m = packet(&bytes(IPPROTO_FRAGMENT, &rest));
            assert_eq!(ipsec_protoff(&m, 48, V6), 40, "{reserved}");
            assert_eq!(ipsec_protoff(&m, 56, V6), 48, "{reserved}");
        }
        // A chain that runs past the packet, which the C's m_copydata would panic on.
        let m = packet(&bytes(IPPROTO_HOPOPTS, &ext(IPPROTO_ESP, 8, false)));
        assert_eq!(ipsec_protoff(&m, 48, V6), 40);
        assert_eq!(ipsec_protoff(&m, 100, V6), -1);
        assert_eq!(ipsec_protoff(&m, i32::MAX, V6), -1);
        let m = packet(&bytes(IPPROTO_HOPOPTS, &[IPPROTO_ESP as u8]));
        assert_eq!(ipsec_protoff(&m, 48, V6), -1, "half a header");
    }

    #[test]
    #[should_panic(expected = "unhandled af")]
    fn another_family_is_a_panic() {
        let _g = crate::net::mbuf::tests::setup();
        let _ = ipsec_protoff(&packet(&bytes(0, &[])), 40, 17);
    }

    #[test]
    fn random_chains_agree_with_a_list_of_their_headers() {
        let _g = crate::net::mbuf::tests::setup();
        crate::testutil::set_random_seed(0x0ff5e7);
        let rnd = |n: usize| hal::random::arc4random() as usize % n;
        for _ in 0..1000 {
            let kinds = [
                IPPROTO_HOPOPTS,
                IPPROTO_DSTOPTS,
                IPPROTO_ROUTING,
                IPPROTO_AH,
                IPPROTO_FRAGMENT,
            ];
            let n = 1 + rnd(6);
            let mut types: Vec<i32> = (0..n).map(|_| kinds[rnd(5)]).collect();
            types.push(IPPROTO_ESP);
            // Where each header starts, and the field that names it.
            let mut rest = Vec::new();
            let mut at = std::vec![(40usize, 6i32)];
            for w in types.windows(2) {
                let ah = w[0] == IPPROTO_AH;
                let field = (40 + rest.len()) as i32;
                if w[0] == IPPROTO_FRAGMENT {
                    rest.extend(fragment(w[1], rnd(256) as u8));
                } else {
                    let len = if ah { 8 + 4 * rnd(9) } else { 8 + 8 * rnd(5) };
                    rest.extend(ext(w[1], len, ah));
                }
                at.push((40 + rest.len(), field));
            }
            rest.extend([0; 8]);
            let b = bytes(types[0], &rest);
            let m = packet(&b);
            for off in 0..b.len() {
                let want = at.iter().find(|h| h.0 == off).map_or(-1, |h| h.1);
                // Inside the last header the walk reads the ESP header's bytes as an
                // extension's; the C does as well: only an offset that is a header is asked
                // for there.
                if off <= at[at.len() - 1].0 {
                    assert_eq!(ipsec_protoff(&m, off as i32, V6), want, "{off} in {b:?}");
                }
            }
        }
    }

    /// What [`Opener`] does with the packet it opened.
    type Then = Box<dyn FnOnce(MbufBox) -> Option<MbufBox>>;

    std::thread_local! {
        /// The packets [`Opener`] got on this thread: the SPI, `skip` and `protoff`.
        static OPENED: RefCell<Vec<(u32, i32, i32)>> = const { RefCell::new(Vec::new()) };
        static THEN: RefCell<Option<Then>> = const { RefCell::new(None) };
    }

    /// A transform that opens a packet by taking [`sealed`]'s eight bytes out of it, and
    /// writes the protocol they name where the packet named the transform's, as the real ones
    /// do.
    struct Opener;

    static OPENER: Opener = Opener;

    impl IpsecXform for Opener {
        fn xf_type(&self) -> u16 {
            XF_ESP
        }

        fn init(&self, _: &mut NetWriter<'_>, _: &Tdb, _: &IpsecInit<'_>) -> Result<(), Errno> {
            Ok(())
        }

        fn zeroize(&self, _: &mut TdbN) -> Result<(), Errno> {
            Ok(())
        }

        fn input(
            &self,
            mut m: MbufBox,
            tdb: &Tdb,
            skip: i32,
            protoff: i32,
            net: &NetReader<'_>,
        ) -> Option<MbufBox> {
            let n = tdb.n.get(net);
            OPENED.with(|o| {
                o.borrow_mut()
                    .push((u32::from_be(n.tdb_spi), skip, protoff));
            });
            let (mut head, mut sec) = (std::vec![0u8; skip as usize], [0u8; 8]);
            m_copydata(&m, 0, &mut head);
            m_copydata(&m, skip, &mut sec);
            m_adj(&m, 8);
            m_copyback(&mut m, 0, &head, M_NOWAIT).expect("the headers");
            let inner = sec[if n.tdb_sproto == ESP { 4 } else { 0 }];
            m_copyback(&mut m, protoff, &[inner], M_NOWAIT).expect("the protocol");
            match THEN.take() {
                Some(then) => then(m),
                None => Some(m),
            }
        }

        fn output(
            &self,
            m: MbufBox,
            _: &Tdb,
            _: i32,
            _: i32,
            _: &NetReader<'_>,
        ) -> Result<MbufBox, Errno> {
            Ok(m)
        }
    }

    /// What was opened since the last call.
    fn opened() -> Vec<(u32, i32, i32)> {
        OPENED.with(|o| core::mem::take(&mut *o.borrow_mut()))
    }

    /// `f` gets the next packet the transform opened, and answers for it.
    fn then(f: impl FnOnce(MbufBox) -> Option<MbufBox> + 'static) {
        THEN.set(Some(Box::new(f)));
    }

    const ESP: u8 = IPPROTO_ESP as u8;
    const AH: u8 = IPPROTO_AH as u8;
    const IPCOMP: u8 = IPPROTO_IPCOMP as u8;
    const UDP: u8 = IPPROTO_UDP as u8;
    const TCP: u8 = IPPROTO_TCP as u8;
    /// A protocol whose packets nobody looks into.
    const OTHER: u8 = 99;

    /// The eight bytes a packet of `sproto` has where its header would be: the SPI where the
    /// protocol has it, and the protocol inside.
    fn seal(sproto: u8, spi: u32, inner: u8) -> [u8; 8] {
        let [a, b, c, d] = spi.to_be_bytes();
        match sproto {
            ESP => [a, b, c, d, inner, 0, 0, 0],
            AH => [inner, 4, 0, 0, a, b, c, d],
            _ => [inner, 0, c, d, 0, 0, 0, 0],
        }
    }

    /// A packet from [`far`] to [`near`]: its IP header, `opts` (options, or extension headers
    /// the first of which is `first`), the header of `sproto` and `body`, of protocol `inner`.
    /// The packet, `skip` and `protoff`.
    fn sealed(
        af: SaFamily,
        first: Option<u8>,
        opts: &[u8],
        (sproto, spi, inner): (u8, u32, u8),
        body: &[u8],
    ) -> (Vec<u8>, i32, i32) {
        let rest = [opts, &seal(sproto, spi, inner), body].concat();
        if af == AF_INET {
            let skip = 20 + opts.len();
            let vhl = 0x40 | (skip / 4) as u8;
            let b = [
                &header(vhl, (20 + rest.len()) as u16, 7, 0, sproto, 0)[..],
                &rest,
            ]
            .concat();
            return (b, skip as i32, 9);
        }
        let mut b = bytes(i32::from(first.unwrap_or(sproto)), &rest);
        b[8..24].copy_from_slice(&a6("2001:db8::2").s6_addr);
        b[24..40].copy_from_slice(&a6("2001:db8::1").s6_addr);
        let skip = 40 + opts.len() as i32;
        let m = packet(&b);
        let protoff = ipsec_protoff(&m, skip, V6);
        (b, skip, protoff)
    }

    /// The addresses of [`sealed`]'s packets.
    fn far(af: SaFamily) -> SockaddrUnion {
        if af == AF_INET {
            su(0x0a00_0202)
        } else {
            su6("2001:db8::2")
        }
    }

    fn near(af: SaFamily) -> SockaddrUnion {
        if af == AF_INET {
            su(0x0a00_020f)
        } else {
            su6("2001:db8::1")
        }
    }

    /// The SA of the packets `sealed` as `spi` of `sproto`, opened by [`Opener`], in the SADB.
    fn sa_in(af: SaFamily, sproto: u8, spi: u32, f: impl FnOnce(&mut TdbN)) -> PoolArc<Tdb> {
        let tdb = sa(spi, far(af), near(af), i32::from(sproto));
        writing(|w| {
            let n = tdb.n.get_mut(w);
            n.tdb_xform = Some(&OPENER);
            f(n);
            puttdb(w, &tdb);
        });
        tdb
    }

    /// As [`sa_in`], with `flags`.
    fn sa_flags(af: SaFamily, sproto: u8, spi: u32, flags: u32) -> PoolArc<Tdb> {
        let tdb = sa_in(af, sproto, spi, |_| {});
        tdb.lock().set_flags(flags);
        tdb
    }

    /// `ipsec_common_input` of `m`, as `ip_deliver` calls it.
    fn input(
        m: MbufBox,
        (skip, protoff): (i32, i32),
        af: SaFamily,
        sproto: u8,
        udpencap: bool,
    ) -> (i32, Option<MbufBox>) {
        let lock = NETLOCK.read();
        let net = NetHeld::of(&lock).expect("the net lock's witness");
        input_held(m, (skip, protoff), af, sproto, udpencap, &net)
    }

    fn input_held(
        m: MbufBox,
        (skip, protoff): (i32, i32),
        af: SaFamily,
        sproto: u8,
        udpencap: bool,
        net: &NetHeld<'_>,
    ) -> (i32, Option<MbufBox>) {
        let mut mp = Some(m);
        let r = ipsec_common_input(
            &mut mp,
            skip,
            protoff,
            i32::from(af),
            i32::from(sproto),
            udpencap,
            net,
        );
        assert_eq!(r == IPPROTO_DONE, mp.is_none());
        (r, mp)
    }

    /// Which protocol's counter, its number, and by how much it moved.
    type Moved = Vec<(&'static str, usize, u64)>;

    /// What `f` counted for IPsec, ESP, AH and IPComp.
    fn counted<R>(f: impl FnOnce() -> R) -> (R, Moved) {
        fn all() -> [(&'static str, Vec<u64>); 4] {
            [
                ("ipsec", IPSEC_COUNTERS.read().to_vec()),
                ("esp", ESPCOUNTERS.read().to_vec()),
                ("ah", AHCOUNTERS.read().to_vec()),
                ("ipcomp", IPCOMPCOUNTERS.read().to_vec()),
            ]
        }
        let before = all();
        let r = f();
        let mut moved = Vec::new();
        for ((name, a), (_, b)) in before.iter().zip(&all()) {
            for (i, (a, b)) in a.iter().zip(b).enumerate() {
                if a != b {
                    moved.push((*name, i, b.wrapping_sub(*a)));
                }
            }
        }
        (r, moved)
    }

    /// `(name, counter)` of `stat` for `sproto`, its numbers written from the C's enums
    /// (ip_esp.h, ip_ah.h, ip_ipcomp.h).
    fn stat(sproto: u8, stat: Stat) -> (&'static str, usize) {
        use {AhstatCounters as A, EspstatCounters as E, IpcompCounters as C};
        let of = |e: E, a: A, c: C| match sproto {
            ESP => ("esp", e as usize),
            AH => ("ah", a as usize),
            _ => ("ipcomp", c as usize),
        };
        match stat {
            Stat::Input => of(E::EspsInput, A::AhsInput, C::IpcompsInput),
            Stat::Hdrops => of(E::EspsHdrops, A::AhsHdrops, C::IpcompsHdrops),
            Stat::Nopf => of(E::EspsNopf, A::AhsNopf, C::IpcompsNopf),
            Stat::Notdb => of(E::EspsNotdb, A::AhsNotdb, C::IpcompsNotdb),
            Stat::Invalid => of(E::EspsInvalid, A::AhsInvalid, C::IpcompsInvalid),
            Stat::Noxform => of(E::EspsNoxform, A::AhsNoxform, C::IpcompsNoxform),
            Stat::Toobig => of(E::EspsToobig, A::AhsToobig, C::IpcompsToobig),
        }
    }

    /// What a packet of `len` bytes of `sproto` counts: its arrival, then `more`.
    fn arrival(sproto: u8, len: usize, more: &[(&'static str, usize, u64)]) -> Moved {
        let (name, at) = stat(sproto, Stat::Input);
        let mut v = std::vec![
            ("ipsec", IpsecCounters::IpsecIpackets as usize, 1),
            ("ipsec", IpsecCounters::IpsecIbytes as usize, len as u64),
            (name, at, 1),
        ];
        v.extend_from_slice(more);
        sorted(v)
    }

    fn sorted(mut v: Moved) -> Moved {
        v.sort_unstable();
        v
    }

    const DROP: (&str, usize, u64) = ("ipsec", IpsecCounters::IpsecIdrops as usize, 1);

    /// The counters of `tdb` that are the input's: packets, bytes, drops, bytes opened.
    fn sa_counts(tdb: &Tdb) -> [u64; 4] {
        [
            tdb.counter(TdbCounters::TdbIpackets),
            tdb.counter(TdbCounters::TdbIbytes),
            tdb.counter(TdbCounters::TdbIdrops),
            tdb.counter(TdbCounters::TdbIdecompbytes),
        ]
    }

    /// The SAs a packet's tags say opened it, the last one first.
    fn in_done(m: &Mbuf) -> Vec<TdbIdent> {
        let mut v = Vec::new();
        let mut t = None;
        while let Some(tag) = m_tag_find(m, PACKET_TAG_IPSEC_IN_DONE, t) {
            assert_eq!(usize::from(tag.m_tag_len.get()), size_of::<TdbIdent>());
            v.push(pod::at::<TdbIdent>(&tag.bytes(), 0).expect("a tdb_ident"));
            t = Some(tag);
        }
        v
    }

    const PROTOCOLS: [u8; 3] = [ESP, AH, IPCOMP];
    const FAMILIES: [SaFamily; 2] = [AF_INET, AF_INET6];

    #[test]
    fn every_refusal_has_its_counter_and_keeps_nothing() {
        let _g = setup();
        let mbufs = MBUFPL.nout();
        let mut spi = 0x1000;
        for (af, sproto) in FAMILIES.iter().flat_map(|f| PROTOCOLS.map(|p| (*f, p))) {
            let hdr = if af == AF_INET { 20 } else { 40 };
            let mut fresh = || {
                spi += 1;
                spi
            };
            // The packet `b` is refused with `want` beside its arrival, and so is counted for
            // `tdb` when there is one.
            let refused = |b: &[u8], at, af, udp, want: &[_], tdb: Option<&Tdb>, flags: u16| {
                let m = packet(b);
                m.m_flags().set(m.flags() | flags);
                let ((r, m), moved) = counted(|| input(m, at, af, sproto, udp));
                assert_eq!((r, m.is_none()), (IPPROTO_DONE, true));
                let want = [want, &[DROP]].concat();
                assert_eq!(sorted(moved), arrival(sproto, b.len(), &want));
                assert_eq!(opened(), []);
                if let Some(tdb) = tdb {
                    assert_eq!(sa_counts(tdb), [0, 0, 1, 0]);
                    assert_eq!(tdb.tdb_first_use.load(Ordering::Relaxed), 0);
                }
            };
            let one = |s| {
                let (name, at) = stat(sproto, s);
                [(name, at, 1)]
            };

            // Too short for a header, or a header before the IP header's end.
            let id = fresh();
            let good = sa_in(af, sproto, id, |_| {});
            let (b, skip, protoff) = sealed(af, None, &[], (sproto, id, OTHER), &[1; 16]);
            let at = (skip, protoff);
            for len in [hdr, hdr + 1, hdr + 7] {
                refused(&b[..len], at, af, false, &one(Stat::Hdrops), None, 0);
            }
            for skip in [
                i32::MIN,
                -1,
                0,
                hdr as i32 - 1,
                b.len() as i32 - 7,
                i32::MAX,
            ] {
                refused(&b, (skip, 9), af, false, &one(Stat::Hdrops), None, 0);
            }
            // A family there is none of.
            refused(&b, at, 17, false, &one(Stat::Nopf), None, 0);

            // No SA: of another number, for another address, in another routing domain.
            let notdb = one(Stat::Notdb);
            let (b2, ..) = sealed(af, None, &[], (sproto, id ^ 0x8000, OTHER), &[1; 16]);
            refused(&b2, at, af, false, &notdb, None, 0);
            let mut b2 = b.clone();
            b2[hdr - 1] ^= 1;
            refused(&b2, at, af, false, &notdb, None, 0);
            assert_eq!(sa_counts(&good), [0; 4], "not the SA's to count");

            // An SA of the same number that is another protocol's.
            let id = fresh();
            let other = if sproto == ESP { AH } else { ESP };
            let tdb = sa_in(af, other, id, |_| {});
            let (b, ..) = sealed(af, None, &[], (sproto, id, OTHER), &[1; 16]);
            refused(&b, at, af, false, &notdb, None, 0);
            assert_eq!(sa_counts(&tdb), [0; 4]);

            // One not to be used, whatever else it lacks.
            let id = fresh();
            let tdb = sa_flags(af, sproto, id, TDBF_INVALID | TDBF_UDPENCAP);
            let (b, ..) = sealed(af, None, &[], (sproto, id, OTHER), &[1; 16]);
            refused(&b, at, af, false, &one(Stat::Invalid), Some(&tdb), 0);

            // UDP encapsulation where there is none, and none where there is: ESP's to count.
            let id = fresh();
            let tdb = sa_in(af, sproto, id, |n| n.tdb_xform = None);
            let (b, ..) = sealed(af, None, &[], (sproto, id, OTHER), &[1; 16]);
            let udpinval = [("esp", EspstatCounters::EspsUdpinval as usize, 1)];
            refused(&b, at, af, true, &udpinval, Some(&tdb), 0);
            let id = fresh();
            let tdb = sa_flags(af, sproto, id, TDBF_UDPENCAP);
            let (b, ..) = sealed(af, None, &[], (sproto, id, OTHER), &[1; 16]);
            let udpneeded = [("esp", EspstatCounters::EspsUdpneeded as usize, 1)];
            refused(&b, at, af, false, &udpneeded, Some(&tdb), 0);

            // An SA whose transform was never made.
            let id = fresh();
            let tdb = sa_in(af, sproto, id, |n| n.tdb_xform = None);
            let (b, ..) = sealed(af, None, &[], (sproto, id, OTHER), &[1; 16]);
            refused(&b, at, af, false, &one(Stat::Noxform), Some(&tdb), 0);

            // A packet that was decompressed is not decompressed again.
            if sproto == IPCOMP {
                let pdrops = [("ipcomp", IpcompCounters::IpcompsPdrops as usize, 1)];
                refused(&b, at, af, false, &pdrops, None, M_COMP);
            }
        }
        assert_eq!(MBUFPL.nout(), mbufs, "every packet is freed");
    }

    #[test]
    fn a_routing_table_s_packets_find_the_sas_of_its_domain() {
        let _g = setup();
        klocked(|| {
            rtable_add(3).expect("a table");
            rtable_add(4).expect("a table");
            rtable_l2set(3, 3, 0);
            rtable_l2set(4, 3, 0);
        });
        let zero = sa_in(AF_INET, ESP, 0x77, |_| {});
        let three = tdb_alloc(3);
        writing(|w| {
            let n = three.n.get_mut(w);
            (n.tdb_spi, n.tdb_sproto) = (0x77u32.to_be(), ESP);
            (n.tdb_src, n.tdb_dst) = (far(AF_INET), near(AF_INET));
            n.tdb_xform = Some(&OPENER);
            // It comes out in domain 0, in a tunnel, with pf's tag.
            n.tdb_rdomain_post = 0;
            puttdb(w, &three);
        });
        for tdb in [&zero, &three] {
            tdb.lock().set_flags(TDBF_TUNNELING);
        }
        let (b, skip, protoff) = sealed(AF_INET, None, &[], (ESP, 0x77, OTHER), &[1; 16]);
        for (table, hit, after, ident) in [(0, &zero, 0, 0), (4, &three, 0, 3), (3, &three, 0, 3)] {
            let m = packet(&b);
            m.m_pkthdr().ph_rtableid.set(table);
            let before = sa_counts(hit)[0];
            let (r, m) = input(m, (skip, protoff), AF_INET, ESP, false);
            assert_eq!(r, i32::from(OTHER));
            assert_eq!(sa_counts(hit)[0], before + 1);
            let m = m.expect("a packet");
            assert_eq!(m.m_pkthdr().ph_rtableid.get(), after);
            assert_eq!(in_done(&m)[0].rdomain, ident);
        }
        // An SA that leaves a packet where it was leaves it its own table.
        writing(|w| three.n.get_mut(w).tdb_rdomain_post = 3);
        let m = packet(&b);
        m.m_pkthdr().ph_rtableid.set(4);
        let (_, m) = input(m, (skip, protoff), AF_INET, ESP, false);
        assert_eq!(m.expect("a packet").m_pkthdr().ph_rtableid.get(), 4);
    }

    #[test]
    #[should_panic(expected = "unknown/unsupported security protocol 6")]
    fn another_protocol_is_a_panic() {
        let _g = setup();
        let (b, ..) = sealed(AF_INET, None, &[], (ESP, 1, OTHER), &[1; 16]);
        let _ = input(packet(&b), (20, 9), AF_INET, TCP, false);
    }

    #[test]
    fn an_opened_packet_has_its_headers_its_flags_and_its_record() {
        let _g = setup();
        let mut spi = 0x2000;
        // The kinds of SA: the protocol, whether it encrypts and authenticates, and the flags
        // of the packet.
        let kinds = [
            (ESP, true, true, M_CONF | M_AUTH),
            (ESP, true, false, M_CONF),
            (ESP, false, true, M_AUTH),
            (ESP, false, false, 0),
            (AH, true, true, M_AUTH),
            (IPCOMP, true, true, M_COMP),
        ];
        let (ifp, _) = wire(1500);
        for (af, tunnel) in FAMILIES.iter().flat_map(|f| [false, true].map(|t| (*f, t))) {
            for with_opts in [false, true] {
                for (sproto, enc_alg, auth_alg, flags) in kinds {
                    spi += 1;
                    let tdb = sa_in(af, sproto, spi, |n| {
                        n.tdb_encalgxform = enc_alg.then_some(&enc_xform_aes);
                        n.tdb_authalgxform = auth_alg.then_some(&auth_hash_hmac_sha1_96);
                    });
                    if tunnel {
                        tdb.lock().set_flags(TDBF_TUNNELING);
                    }
                    let (first, opts) = match (with_opts, af) {
                        (false, _) => (None, Vec::new()),
                        (_, AF_INET) => (None, std::vec![1; 8]),
                        _ => {
                            let mut e = ext(IPPROTO_DSTOPTS, 8, false);
                            e.extend(ext(i32::from(sproto), 16, false));
                            (Some(IPPROTO_HOPOPTS as u8), e)
                        }
                    };
                    let body: Vec<u8> = (0..50).collect();
                    let (b, skip, protoff) = sealed(af, first, &opts, (sproto, spi, OTHER), &body);
                    let m = packet(&b);
                    // The interface it came by: pf's for a packet with no enc(4).
                    m.m_pkthdr().ph_ifidx.set(ifp.if_index.get());

                    let ((r, m), moved) = counted(|| input(m, (skip, protoff), af, sproto, false));
                    let m = m.expect("a packet");
                    assert_eq!(r, i32::from(OTHER));
                    assert_eq!(opened(), [(spi, skip, protoff)]);

                    // The bytes: the outer headers without the security header, their length
                    // and their protocol right.
                    let mut want = b.clone();
                    want.drain(skip as usize..skip as usize + 8);
                    want[protoff as usize] = OTHER;
                    let len = want.len();
                    if af == AF_INET {
                        want[2..4].copy_from_slice(&(len as u16).to_be_bytes());
                        want[10..12].fill(0);
                        let sum = cksum(&want[..skip as usize]);
                        want[10..12].copy_from_slice(&sum.to_be_bytes());
                    } else {
                        // What follows the IPv6 header, extension headers and all (row 710).
                        want[4..6].copy_from_slice(&(len as u16 - 40).to_be_bytes());
                    }
                    assert_eq!(whole(&m), want);

                    let all = M_CONF | M_AUTH | M_COMP | M_TUNNEL;
                    let tunnel = if tunnel { M_TUNNEL } else { 0 };
                    assert_eq!(m.flags() & all, flags | tunnel);
                    let ids = in_done(&m);
                    if sproto == IPCOMP {
                        assert_eq!(ids, []);
                    } else {
                        assert_eq!(ids.len(), 1);
                        assert_eq!((ids[0].spi, ids[0].proto), (spi.to_be(), sproto));
                        assert_eq!((ids[0].dst, ids[0].rdomain), (near(af), 0));
                    }
                    let (len, full) = (len as u64, b.len());
                    let opened = ("ipsec", IpsecCounters::IpsecIdecompbytes as usize, len);
                    assert_eq!(sorted(moved), arrival(sproto, full, &[opened]));
                    assert_eq!(sa_counts(&tdb), [1, full as u64, 0, len]);
                    assert_ne!(tdb.tdb_first_use.load(Ordering::Relaxed), 0);
                    assert_ne!(tdb.tdb_last_used.load(Ordering::Relaxed), 0);
                    // The routing table is the packet's and pf's tag none, unless asked for.
                    let ph = m.m_pkthdr();
                    assert_eq!((ph.ph_rtableid.get(), ph.pf.tag.get()), (0, 0));
                }
            }
        }
    }

    #[test]
    fn a_link_local_destination_is_looked_up_with_its_scope() {
        let _g = setup();
        let scoped = |zone: u32| {
            let mut sin6 = sin6_of(a6("fe80::1"));
            sin6.sin6_scope_id = zone;
            SockaddrUnion::from_sin6(&sin6)
        };
        let tdb = sa_in(AF_INET6, ESP, 0x88, |n| n.tdb_dst = scoped(5));
        tdb.lock().set_flags(TDBF_TUNNELING);
        let (mut b, skip, protoff) = sealed(AF_INET6, None, &[], (ESP, 0x88, OTHER), &[1; 16]);
        for (zone, prot) in [(5, i32::from(OTHER)), (6, IPPROTO_DONE)] {
            // The kernel's form of an address: its zone inside.
            b[24..40].copy_from_slice(&a6("fe80::1").s6_addr);
            b[27] = zone;
            let (r, _) = input(packet(&b), (skip, protoff), AF_INET6, ESP, false);
            assert_eq!(r, prot, "{zone}");
        }
        assert_eq!(sa_counts(&tdb)[0], 1);
    }

    #[test]
    fn the_largest_packet_is_the_header_s_and_no_larger() {
        let _g = setup();
        for sproto in PROTOCOLS {
            // The opened packet has `len` bytes; IPv6 counts them without its header.
            for (af, opts, len, fits) in [
                (AF_INET, 0, 65535, true),
                (AF_INET, 0, 65536, false),
                (AF_INET, 40, 65535, true),
                (AF_INET, 40, 65536, false),
                (AF_INET6, 0, 65575, true),
                (AF_INET6, 0, 65576, false),
                // The C takes these 16 bytes for more room (row 710).
                (AF_INET6, 16, 65575, true),
                (AF_INET6, 16, 65576, false),
                (AF_INET6, 16, 65591, false),
            ] {
                let id = 0x3000 + len + opts as u32 + (u32::from(af) << 8);
                let tdb = sa_in(af, sproto, id & 0xffff, |_| {});
                tdb.lock().set_flags(TDBF_TUNNELING);
                let hdr = if af == AF_INET { 20 } else { 40 };
                let (first, e) = if af == AF_INET {
                    (None, std::vec![1; opts])
                } else if opts > 0 {
                    let e = ext(i32::from(sproto), opts, false);
                    (Some(IPPROTO_HOPOPTS as u8), e)
                } else {
                    (None, Vec::new())
                };
                let body = std::vec![3; 100];
                let (b, skip, protoff) = sealed(af, first, &e, (sproto, id & 0xffff, OTHER), &body);
                // The transform gives back more than it got, as IPComp's does.
                then(move |mut m| {
                    let more = len as usize - m.m_pkthdr().len.get() as usize;
                    let tail = m_devget(&std::vec![9; more], 0).expect("a packet");
                    let tail = chained(tail);
                    m_cat(&mut m, Some(tail));
                    m.m_pkthdr().len.set(len as i32);
                    Some(m)
                });
                let ((r, m), moved) =
                    counted(|| input(packet(&b), (skip, protoff), af, sproto, false));
                let (name, at) = stat(sproto, Stat::Toobig);
                if !fits {
                    assert_eq!(r, IPPROTO_DONE, "{len}");
                    assert!(moved.contains(&(name, at, 1)) && moved.contains(&DROP));
                    assert_eq!(sa_counts(&tdb), [1, b.len() as u64, 1, 0]);
                    continue;
                }
                assert_eq!(r, i32::from(OTHER), "{len}");
                let b = whole(&m.expect("a packet"));
                let at = if af == AF_INET { 2 } else { 4 };
                let field = usize::from(u16::from_be_bytes([b[at], b[at + 1]]));
                let counts = if af == AF_INET {
                    b.len()
                } else {
                    b.len() - hdr
                };
                assert_eq!(field, counts, "{len}");
            }
        }
    }

    #[test]
    fn a_transform_s_short_or_scattered_packet_is_checked_again() {
        let _g = setup();
        let mbufs = MBUFPL.nout();
        for (af, sproto) in FAMILIES.iter().flat_map(|f| PROTOCOLS.map(|p| (*f, p))) {
            let hdr = if af == AF_INET { 20 } else { 40 };
            let tdb = sa_in(af, sproto, 0x99, |_| {});
            tdb.lock().set_flags(TDBF_TUNNELING);
            let (first, e) = if af == AF_INET {
                (None, std::vec![1; 8])
            } else {
                (
                    Some(IPPROTO_HOPOPTS as u8),
                    ext(i32::from(sproto), 8, false),
                )
            };
            let (b, skip, protoff) = sealed(af, first, &e, (sproto, 0x99, OTHER), &[7; 60]);
            let at = (skip, protoff);
            let (name, hdrops) = stat(sproto, Stat::Hdrops);

            // Cut to `len` bytes: no header, no options, or (IPv6) no byte at `protoff`.
            for len in [0, 1, hdr - 1, hdr, hdr + 7] {
                then(move |m| {
                    m_adj(&m, len - m.m_pkthdr().len.get());
                    Some(m)
                });
                let ((r, _), moved) = counted(|| input(packet(&b), at, af, sproto, false));
                if af == AF_INET6 && len > hdr {
                    assert_eq!(r, i32::from(OTHER));
                    continue;
                }
                assert_eq!(r, IPPROTO_DONE, "{af} {len}");
                assert!(moved.contains(&(name, hdrops, 1)) && moved.contains(&DROP));
            }

            // Its headers over two mbufs: put together, and dropped when they cannot be.
            for (cut, fail) in [(1, false), (hdr - 1, false), (hdr - 1, true)] {
                then(move |mut m| {
                    let tail = m_split(&mut m, cut, M_NOWAIT).expect("a tail");
                    let len = m.m_pkthdr().len.get() + tail.m_pkthdr().len.get();
                    let tail = chained(tail);
                    drop(m.m_next.set(tail));
                    m.m_pkthdr().len.set(len);
                    if fail {
                        fail_pool("mbufpl", 1);
                    }
                    Some(m)
                });
                let ((r, m), moved) = counted(|| input(packet(&b), at, af, sproto, false));
                fail_pool("mbufpl", 0);
                if r == IPPROTO_DONE {
                    assert!(fail);
                    assert!(moved.contains(&(name, hdrops, 1)) && moved.contains(&DROP));
                    continue;
                }
                let m = m.expect("a packet");
                let len = m.m_pkthdr().len.get() as usize;
                assert_eq!((r, len), (i32::from(OTHER), b.len() - 8));
                assert_eq!(whole(&m)[skip as usize..], [7; 60]);
            }

            // No memory for the record of what opened it: IPComp makes none.
            fail_pool("mtagpl", 1);
            let ((r, _), moved) = counted(|| input(packet(&b), at, af, sproto, false));
            fail_pool("mtagpl", 0);
            if sproto == IPCOMP {
                assert_eq!(r, i32::from(OTHER));
            } else {
                assert_eq!(r, IPPROTO_DONE);
                assert!(moved.contains(&(name, hdrops, 1)) && moved.contains(&DROP));
            }

            // What the transform refuses is counted by it, and here as a drop.
            let was = sa_counts(&tdb);
            then(|_| None);
            let ((r, _), moved) = counted(|| input(packet(&b), at, af, sproto, false));
            assert_eq!(r, IPPROTO_DONE);
            assert_eq!(sorted(moved), arrival(sproto, b.len(), &[DROP]));
            let now = sa_counts(&tdb);
            let len = b.len() as u64;
            assert_eq!(now, [was[0] + 1, was[1] + len, was[2] + 1, was[3]]);
            writing(|w| tdb_delete(w, &tdb));
        }
        assert_eq!(MBUFPL.nout(), mbufs, "every packet is freed");
    }

    /// The one's complement sum over `body` of `prot` and the pseudo header of the IP header
    /// `ip`, folded: 0xffff when the checksum in `body` is right.
    fn transport_sum(ip: &[u8], prot: u8, body: &[u8]) -> u32 {
        let addrs = if ip[0] >> 4 == 4 {
            &ip[12..20]
        } else {
            &ip[8..40]
        };
        let mut b = addrs.to_vec();
        b.extend([0, prot]);
        b.extend((body.len() as u16).to_be_bytes());
        b.extend_from_slice(body);
        if b.len() % 2 != 0 {
            b.push(0);
        }
        u32::from(!cksum(&b))
    }

    #[test]
    fn a_checksum_made_before_the_nat_is_made_again() {
        let _g = setup();
        let (ifp, _) = wire(1500);
        let mut spi = 0x4000;
        for (af, udpencap, tunnel, prot, opts) in FAMILIES.iter().flat_map(|af| {
            [(true, false), (true, true), (false, false)]
                .into_iter()
                .flat_map(move |(u, t)| {
                    [UDP, TCP, OTHER]
                        .into_iter()
                        .flat_map(move |p| [false, true].map(|o| (*af, u, t, p, o)))
                })
        }) {
            let hdr = if prot == TCP { 20 } else { 8 };
            let at = if prot == TCP { 16 } else { 6 };
            // The shortest that has its header, and what is shorter.
            for len in [0, 7, 8, 9, 19, 20, 21, 700] {
                spi += 1;
                let mut flags = 0;
                if udpencap {
                    flags |= TDBF_UDPENCAP;
                }
                if tunnel {
                    flags |= TDBF_TUNNELING;
                }
                let tdb = sa_flags(af, ESP, spi, flags);
                let body: Vec<u8> = (0..len).map(|i| (i * 7 + 1) as u8).collect();
                let (first, e) = match (opts, af) {
                    (false, _) => (None, Vec::new()),
                    (_, AF_INET) => (None, std::vec![1; 12]),
                    _ => (Some(IPPROTO_DSTOPTS as u8), ext(i32::from(ESP), 16, false)),
                };
                let (b, skip, protoff) = sealed(af, first, &e, (ESP, spi, prot), &body);
                let m = packet(&b);
                m.m_pkthdr().ph_ifidx.set(ifp.if_index.get());
                let ((r, m), moved) = counted(|| input(m, (skip, protoff), af, ESP, udpencap));

                let fixes = udpencap && !tunnel && prot != OTHER;
                if fixes && len < hdr {
                    assert_eq!(r, IPPROTO_DONE, "{len}");
                    let hdrops = ("esp", EspstatCounters::EspsHdrops as usize, 1);
                    assert!(moved.contains(&hdrops) && moved.contains(&DROP));
                    assert_eq!(sa_counts(&tdb)[2], 1);
                    continue;
                }
                assert_eq!(r, i32::from(prot));
                let got = whole(&m.expect("a packet"));
                let (ip, got) = got.split_at(skip as usize);
                if !fixes {
                    assert_eq!(got, body, "left alone");
                    continue;
                }
                // Nothing but the checksum changes; UDP over IPv4 goes without one.
                let mut want = body.clone();
                want[at..at + 2].copy_from_slice(&got[at..at + 2]);
                assert_eq!(got, want);
                if (af, prot) == (AF_INET, UDP) {
                    assert_eq!(got[at..at + 2], [0, 0]);
                } else {
                    assert_eq!(transport_sum(ip, prot, got), 0xffff, "{af} {prot} {len}");
                }
            }
        }
    }

    #[test]
    fn a_checksum_of_udp_over_ipv6_is_never_zero() {
        // Row 715: the C writes a 0 as it is, and RFC 8200 8.1 has 0xffff there; for UDP alone.
        let _g = setup();
        let (ifp, _) = wire(1500);
        let _tdb = sa_flags(AF_INET6, ESP, 0x5000, TDBF_UDPENCAP);
        for (prot, len, at, want) in [(UDP, 10, 46, [0xff; 2]), (TCP, 22, 56, [0; 2])] {
            let mut body = std::vec![0u8; len];
            let (b, ..) = sealed(AF_INET6, None, &[], (ESP, 0x5000, prot), &body);
            // The word that makes the sum of the rest 0xffff.
            let sum = transport_sum(&b[..40], prot, &body);
            body[len - 2..].copy_from_slice(&(0xffff - sum as u16).to_be_bytes());
            let (b, skip, protoff) = sealed(AF_INET6, None, &[], (ESP, 0x5000, prot), &body);
            let m = packet(&b);
            m.m_pkthdr().ph_ifidx.set(ifp.if_index.get());
            let (r, m) = input(m, (skip, protoff), AF_INET6, ESP, true);
            assert_eq!(r, i32::from(prot));
            assert_eq!(whole(&m.expect("a packet"))[at..at + 2], want);
        }
    }

    #[test]
    fn a_checksum_that_cannot_be_written_drops_the_packet() {
        // Row 712. The datagram is in a cluster another packet shares.
        let _g = setup();
        let (ifp, _) = wire(1500);
        for (af, prot, skip) in FAMILIES
            .iter()
            .flat_map(|af| [(*af, UDP, 0), (*af, TCP, 0), (*af, TCP, 1)])
        {
            let spi = 0x6000 + u32::from(af) * 256 + u32::from(prot) + skip;
            let tdb = sa_flags(af, ESP, spi, TDBF_UDPENCAP);
            let (b, hlen, protoff) = sealed(af, None, &[], (ESP, spi, prot), &[5; 900]);
            let m = packet(&b);
            m.m_pkthdr().ph_ifidx.set(ifp.if_index.get());
            let shared = Rc::new(RefCell::new(None));
            let keep = Rc::clone(&shared);
            then(move |mut m| {
                let mut tail = m_split(&mut m, hlen, M_NOWAIT).expect("a tail");
                let len = m.m_pkthdr().len.get() + tail.m_pkthdr().len.get();
                let copy = m_copym(&mut tail, 0, M_COPYALL, M_NOWAIT).expect("a copy");
                *keep.borrow_mut() = Some(copy);
                drop(m.m_next.set(chained(tail)));
                m.m_pkthdr().len.set(len);
                fail_pool("mcl2k", 1);
                Some(m)
            });
            let ((r, _), moved) = counted(|| input(m, (hlen, protoff), af, ESP, true));
            fail_pool("mcl2k", 0);
            assert_eq!(r, IPPROTO_DONE);
            let hdrops = ("esp", EspstatCounters::EspsHdrops as usize, 1);
            assert!(moved.contains(&hdrops) && moved.contains(&DROP));
            assert_eq!(sa_counts(&tdb)[2], 1);
            // And the other packet has its bytes as they were.
            let other = shared.borrow_mut().take().expect("the copy");
            assert!(whole(&other).iter().all(|b| *b == 5));
        }
    }

    #[test]
    fn pf_judges_what_comes_out_of_transport_mode_alone() {
        let _g = setup();
        let (ifp, _) = wire(1500);
        let enc0 = enc(0);
        let mbufs = MBUFPL.nout();
        for (af, sproto) in FAMILIES.iter().flat_map(|f| PROTOCOLS.map(|p| (*f, p))) {
            let hdr = if af == AF_INET { 20usize } else { 40 };
            let tdb = sa_in(af, sproto, 0xaa, |_| {});
            let (b, skip, protoff) = sealed(af, None, &[], (sproto, 0xaa, OTHER), &[1; 16]);
            let run = || {
                let m = packet(&b);
                m.m_pkthdr().ph_ifidx.set(ifp.if_index.get());
                counted(|| input(m, (skip, protoff), af, sproto, false))
            };
            // It sees the opened packet, on enc0, and for IPComp on the interface it came by.
            let calls = Rc::new(RefCell::new(Vec::new()));
            let on = if sproto == IPCOMP { ifp } else { enc0 }.if_index.get();
            let judge = |verdict: u8, keep: bool, new_len: i32| {
                let calls = Rc::clone(&calls);
                testverdict::answer(Some(Box::new(move |af, dir, ifp, m| {
                    let idx = ifp.if_index.get();
                    calls.borrow_mut().push((af, dir, idx, whole(&m).len()));
                    m_adj(&m, new_len);
                    (verdict, keep.then_some(m))
                })));
            };
            let len = hdr + 16;

            // Passed, and what pf made of it goes on.
            judge(PF_PASS, true, -4);
            let ((r, m), moved) = run();
            assert_eq!(r, i32::from(OTHER));
            assert_eq!(whole(&m.expect("a packet")).len(), len - 4);
            assert!(!moved.contains(&DROP));
            // Blocked, or taken: both are drops.
            for (verdict, keep) in [(PF_DROP, true), (PF_DROP, false), (PF_PASS, false)] {
                judge(verdict, keep, 0);
                let was = sa_counts(&tdb);
                let ((r, _), moved) = run();
                assert_eq!(r, IPPROTO_DONE);
                assert!(moved.contains(&DROP));
                assert_eq!(sa_counts(&tdb)[2], was[2] + 1);
            }
            let seen = core::mem::take(&mut *calls.borrow_mut());
            assert_eq!(seen, [(af, PF_IN, on, len); 4]);

            // In tunnel mode the packet inside goes through pf by itself.
            tdb.lock().set_flags(TDBF_TUNNELING);
            judge(PF_DROP, false, 0);
            assert_eq!(run().0.0, i32::from(OTHER));
            assert_eq!(calls.borrow().len(), 0);
            testverdict::answer(None);

            // An SA of sec(4), which is not configured: in either mode there is no way on.
            tdb.lock().set_flags(TDBF_IFACE);
            assert_eq!(run().0.0, IPPROTO_DONE);
            tdb.lock().clr_flags(TDBF_TUNNELING);
            assert_eq!(run().0.0, IPPROTO_DONE);
            writing(|w| tdb_delete(w, &tdb));
        }
        assert_eq!(MBUFPL.nout(), mbufs, "every packet is freed");
    }

    #[test]
    fn pf_finds_the_sa_s_tag_and_no_state_of_the_sealed_packet() {
        crate::netinet::ip_ipsp::testipsec::clock();
        let _tags = pf_tag_test_setup();
        let _pf = testpf::setup();
        let _g = setup();
        let (ifp, _) = wire(1500);
        enc(0);
        let mut name = [0; sysdefs::net::pfvar::PF_TAG_NAME_SIZE];
        name[..3].copy_from_slice(b"vpn");
        // A reference of the test's, and one for each time the SA has the tag.
        let named = || pf_tagname2tag(&name, true);
        let tag = named();
        assert!(tag != 0 && tag != 3);
        for (af, sproto) in FAMILIES.iter().flat_map(|f| PROTOCOLS.map(|p| (*f, p))) {
            let tdb = sa_in(af, sproto, 0xab, |_| {});
            let (b, skip, protoff) = sealed(af, None, &[], (sproto, 0xab, OTHER), &[1; 16]);
            for tunnel in [false, true] {
                if tunnel {
                    tdb.lock().set_flags(TDBF_TUNNELING);
                }
                // An SA without a tag leaves the packet's; its own goes in that one's place.
                for want in [3, tag] {
                    let own = if want == tag { named() } else { 0 };
                    writing(|w| tdb_set_tag(w, &tdb, own));
                    let asked = Rc::new(RefCell::new(Vec::new()));
                    let asks = Rc::clone(&asked);
                    // The sealed packet's state key, which it lets go before pf has it again.
                    let sk = testpf::key(1, 2, 3, 4, 5);
                    let of = sk.clone();
                    testverdict::answer(Some(Box::new(move |_, _, _, m| {
                        let tag = m.m_pkthdr().pf.tag.get();
                        asks.borrow_mut().push((tag, PoolArc::count(&of)));
                        (PF_PASS, Some(m))
                    })));
                    let m = packet(&b);
                    pf_mbuf_link_state_key(&m.m_pkthdr().pf, sk.clone());
                    assert_eq!(PoolArc::count(&sk), 3);
                    m.m_pkthdr().pf.tag.set(3);
                    // Where an IPComp packet stays: pf is asked on it.
                    m.m_pkthdr().ph_ifidx.set(ifp.if_index.get());
                    let (r, m) = input(m, (skip, protoff), af, sproto, false);
                    assert_eq!(r, i32::from(OTHER));
                    assert_eq!(PoolArc::count(&sk), 2, "the packet names it no more");
                    testverdict::answer(None);
                    assert_eq!(m.expect("a packet").m_pkthdr().pf.tag.get(), want);
                    let asked = core::mem::take(&mut *asked.borrow_mut());
                    if tunnel {
                        assert_eq!(asked, []);
                    } else {
                        assert_eq!(asked, [(want, 2)]);
                    }
                    writing(|w| tdb_set_tag(w, &tdb, 0));
                }
            }
            writing(|w| tdb_delete(w, &tdb));
        }
        pf_tag_unref(tag);
    }

    #[test]
    fn no_reader_is_out_while_pf_has_the_packet() {
        let _g = setup();
        enc(0);
        let _tdb = sa_in(AF_INET, ESP, 0xad, |_| {});
        let (b, skip, protoff) = sealed(AF_INET, None, &[], (ESP, 0xad, OTHER), &[1; 16]);
        // pf may answer the packet itself, and what it sends writes under the net lock.
        testverdict::answer(Some(Box::new(|_, _, _, m| {
            lend_detached(|net| drop(net.writer()));
            (PF_PASS, Some(m))
        })));
        netlock::lock();
        let (r, _) =
            lend_detached(|net| input_held(packet(&b), (skip, protoff), AF_INET, ESP, false, net));
        netlock::unlock();
        testverdict::answer(None);
        assert_eq!(r, i32::from(OTHER));
    }

    #[test]
    fn without_an_interface_nothing_leaves_transport_mode() {
        let _g = setup();
        let tdb = sa_in(AF_INET, ESP, 0xab, |_| {});
        let (b, skip, protoff) = sealed(AF_INET, None, &[], (ESP, 0xab, OTHER), &[1; 16]);
        let (r, _) = input(packet(&b), (skip, protoff), AF_INET, ESP, false);
        assert_eq!((r, sa_counts(&tdb)[2]), (IPPROTO_DONE, 1));
    }

    #[test]
    fn enc_counts_it_shows_it_and_becomes_its_interface() {
        testipsec::clock();
        let (_g, p) = ioctl_setup();
        let _t = testipsec::setup_held(&_g);
        testverdict::answer(None);
        klocked(bpf_test_reset);
        let (enc0, enc7) = (enc(0), enc(7));
        let dev = makedev(23, 9 << CLONE_SHIFT);
        let request = |cmd, arg: [u8; 4]| {
            let mut b = [0u8; 32];
            b[..4].copy_from_slice(&arg);
            klocked(|| bpfioctl::<U>(dev, cmd, &mut b, 0, p)).expect("bpfioctl");
            u32::from_ne_bytes([b[0], b[1], b[2], b[3]])
        };
        klocked(|| bpfopen::<U>(dev, 0, 0, p)).expect("bpfopen");
        request(BIOCSETIF, *b"enc7");
        request(BIOCIMMEDIATE, 1i32.to_ne_bytes());
        let blen = request(BIOCGBLEN, [0; 4]) as usize;

        for (af, sproto) in FAMILIES.iter().flat_map(|f| PROTOCOLS.map(|p| (*f, p))) {
            let tdb = sa_in(af, sproto, 0xac, |n| {
                n.tdb_tap = 7;
                n.tdb_encalgxform = Some(&enc_xform_aes);
            });
            tdb.lock().set_flags(TDBF_TUNNELING);
            let (b, skip, protoff) = sealed(af, None, &[], (sproto, 0xac, OTHER), &[1; 16]);
            let m = packet(&b);
            m.m_pkthdr().ph_ifidx.set(12345);
            let was = (enc7.if_ipackets().get(), enc7.if_ibytes().get());
            let (r, m) = input(m, (skip, protoff), af, sproto, false);
            assert_eq!(r, i32::from(OTHER));
            let m = m.expect("a packet");
            let len = b.len() - 8;
            let now = (enc7.if_ipackets().get(), enc7.if_ibytes().get());
            assert_eq!(now, (was.0 + 1, was.1 + len as u64));
            // Not IPComp's.
            let idx = if sproto == IPCOMP {
                12345
            } else {
                enc7.if_index.get()
            };
            assert_eq!(m.m_pkthdr().ph_ifidx.get(), idx);

            // The header tcpdump(8) reads, its three words in network order: the family, the
            // SPI and what protected the packet; then the packet.
            let read = klocked(|| {
                let mut iov = [Iovec {
                    iov_base: core::ptr::without_provenance_mut(OLD),
                    iov_len: blen,
                }];
                let mut uio = Uio {
                    uio_iov: &mut iov,
                    uio_offset: 0,
                    uio_resid: blen,
                    uio_segflg: UioSeg::UIO_USERSPACE,
                    uio_rw: UioRw::UIO_READ,
                    uio_procp: Some(p),
                };
                bpfread::<U>(dev, &mut uio, IO_NDELAY).expect("bpfread");
                user_bytes(OLD, blen - uio.uio_resid).expect("the buffer")
            });
            let bh: BpfHdr = pod::at(&read, 0).expect("a header");
            assert_eq!(bh.bh_datalen as usize, 12 + len);
            let flags: u32 = match sproto {
                ESP => 0x0400,
                AH => 0x0800,
                _ => 0,
            };
            let shown = &read[usize::from(bh.bh_hdrlen)..][..12 + len];
            let hdr = [u32::from(af), 0xac, flags].map(u32::to_be_bytes);
            assert_eq!(shown[..12], *hdr.as_flattened());
            assert_eq!(shown[12..], whole(&m));
            writing(|w| tdb_delete(w, &tdb));
        }
        assert_eq!(enc0.if_ipackets().get(), 0);
        klocked(|| bpfclose::<U>(dev, 0, 0, None)).expect("bpfclose");
    }

    #[test]
    fn no_length_or_offset_reaches_past_a_packet() {
        let _g = setup();
        let (ifp, _) = wire(1500);
        crate::testutil::set_random_seed(0x1b5ec);
        let rnd = |n: usize| hal::random::arc4random() as usize % n;
        let mbufs = MBUFPL.nout();
        for (af, sproto) in FAMILIES.iter().flat_map(|f| PROTOCOLS.map(|p| (*f, p))) {
            for (i, flags) in [0, TDBF_TUNNELING, TDBF_UDPENCAP].into_iter().enumerate() {
                let _ = sa_flags(af, sproto, 0x7000 + i as u32, flags);
            }
        }
        let mut good = 0;
        for _ in 0..4000 {
            let (af, sproto) = (FAMILIES[rnd(2)], PROTOCOLS[rnd(3)]);
            let (kind, inner) = (rnd(3), [UDP, TCP, OTHER][rnd(3)]);
            let hdr = if af == AF_INET { 20 } else { 40 };
            let body: Vec<u8> = (0..rnd(64)).map(|_| rnd(256) as u8).collect();
            let sec = (sproto, 0x7000 + kind as u32, inner);
            let (mut b, mut skip, mut protoff) = sealed(af, None, &[], sec, &body);
            b.truncate(hdr.max(rnd(b.len() + 40)));
            if rnd(2) == 0 {
                skip = hdr as i32 + rnd(b.len()) as i32 - 4;
            }
            if rnd(4) == 0 && af == AF_INET6 {
                protoff = rnd(skip.max(1) as usize) as i32;
            }
            let cut = rnd(3) == 0;
            let by = rnd(b.len()) as i32;
            then(move |m| {
                if cut {
                    m_adj(&m, -by);
                }
                Some(m)
            });
            let m = packet(&b);
            m.m_pkthdr().ph_ifidx.set(ifp.if_index.get());
            let (r, m) = input(m, (skip, protoff), af, sproto, kind == 2);
            THEN.set(None);
            if let Some(m) = m {
                good += 1;
                assert_eq!(whole(&m).len(), m.m_pkthdr().len.get() as usize);
                assert!((0..256).contains(&r));
            }
        }
        assert!(good > 400, "{good}");
        assert_eq!(MBUFPL.nout(), mbufs, "every packet is freed");
    }

    /// A protocol's `pr_input`.
    type Input =
        fn(&mut Option<MbufBox>, &mut i32, i32, i32, Option<&mut Netstack>, &NetHeld<'_>) -> i32;

    /// `pr_input` as `ip_deliver` calls it, the net lock held alone.
    fn deliver(input: Input, m: MbufBox, off: i32, proto: u8, af: SaFamily) -> i32 {
        let lock = NETLOCK.write();
        let net = NetHeld::of(&lock).expect("the net lock's witness");
        let mut mp = Some(m);
        let mut off = off;
        let r = input(&mut mp, &mut off, proto.into(), af.into(), None, &net);
        assert_eq!(r == IPPROTO_DONE, mp.is_none());
        r
    }

    /// The entries of both switches for the three protocols, with what enables each.
    const INPUTS: [(u8, Input, &AtomicI32); 3] = [
        (AH, ah46_input::<G>, &AH_ENABLE),
        (ESP, esp46_input::<G>, &ESP_ENABLE),
        (IPCOMP, ipcomp46_input::<G>, &IPCOMP_ENABLE),
    ];

    #[test]
    fn a_protocol_that_is_off_or_a_diverted_packet_is_the_raw_sockets() {
        let _g = setup();
        let raw = || {
            [
                IPCOUNTERS.read()[IpstatCounters::IpsNoproto as usize],
                RIP6COUNTERS.read()[Rip6statCounters::Rip6sNosock as usize],
            ]
        };
        for (sproto, entry, enable) in INPUTS {
            for (i, af) in FAMILIES.into_iter().enumerate() {
                let tdb = sa_in(af, sproto, 0xb0, |_| {});
                tdb.lock().set_flags(TDBF_TUNNELING);
                let (b, skip, _) = sealed(af, None, &[], (sproto, 0xb0, OTHER), &[1; 16]);

                enable.store(1, Ordering::Relaxed);
                let was = raw();
                assert_eq!(deliver(entry, packet(&b), skip, sproto, af), OTHER.into());
                assert_eq!((raw(), sa_counts(&tdb)[0]), (was, 1));

                // Off: no socket wants it, and IPsec does not count it.
                let mut want = was;
                want[i] += 1;
                enable.store(0, Ordering::Relaxed);
                let (r, moved) = counted(|| deliver(entry, packet(&b), skip, sproto, af));
                assert_eq!((r, moved), (IPPROTO_DONE, Vec::new()));
                assert_eq!((raw(), sa_counts(&tdb)[0]), (want, 1));

                // Diverted by pf. A diagnostic kernel looks for the rule that did it.
                enable.store(1, Ordering::Relaxed);
                if !cfg!(feature = "diagnostic") {
                    let m = packet(&b);
                    m.m_pkthdr().pf.flags.set(PF_TAG_DIVERTED);
                    want[i] += 1;
                    let (r, moved) = counted(|| deliver(entry, m, skip, sproto, af));
                    assert_eq!((r, moved), (IPPROTO_DONE, Vec::new()));
                    assert_eq!((raw(), sa_counts(&tdb)[0]), (want, 1));
                }
                writing(|w| tdb_delete(w, &tdb));
            }
        }
        IPCOMP_ENABLE.store(0, Ordering::Relaxed);
    }

    #[test]
    fn a_header_chain_that_misses_the_header_is_dropped_and_counted() {
        let _g = setup();
        IPCOMP_ENABLE.store(1, Ordering::Relaxed);
        for (sproto, entry, _) in INPUTS {
            let e = ext(i32::from(sproto), 16, false);
            let first = Some(IPPROTO_HOPOPTS as u8);
            let (b, skip, _) = sealed(AF_INET6, first, &e, (sproto, 1, OTHER), &[1; 40]);
            let (name, hdrops) = stat(sproto, Stat::Hdrops);
            for off in [skip - 8, skip - 1, 39] {
                let (r, moved) = counted(|| deliver(entry, packet(&b), off, sproto, AF_INET6));
                assert_eq!((r, moved), (IPPROTO_DONE, std::vec![(name, hdrops, 1)]));
            }
        }
        IPCOMP_ENABLE.store(0, Ordering::Relaxed);
    }

    #[test]
    fn a_datagram_s_esp_is_counted_and_opened() {
        let _g = setup();
        for af in FAMILIES {
            let tdb = sa_flags(af, ESP, 0xb1, TDBF_UDPENCAP | TDBF_TUNNELING);
            let (b, skip, _) = sealed(af, None, &[], (ESP, 0xb1, OTHER), &[1; 16]);
            let lock = NETLOCK.read();
            let net = NetHeld::of(&lock).expect("the net lock's witness");
            let mut mp = Some(packet(&b));
            let (r, moved) = counted(|| udpencap_input(&mut mp, skip, af.into(), &net));
            assert_eq!((r, mp.is_some()), (OTHER.into(), true));
            assert!(moved.contains(&("esp", EspstatCounters::EspsUdpencin as usize, 1)));
            assert_eq!(sa_counts(&tdb)[0], 1);
        }
    }

    /// What a reader of the packet `b` finds by its headers alone, as pf and bpf(4) do: the
    /// transport protocol and its destination port (RFC 8200, 4).
    fn by_its_headers(b: &[u8]) -> (i32, u16) {
        let (mut nxt, mut off) = (i32::from(b[6]), 40);
        let kinds = [
            IPPROTO_HOPOPTS,
            IPPROTO_DSTOPTS,
            IPPROTO_ROUTING,
            IPPROTO_FRAGMENT,
        ];
        while kinds.contains(&nxt) {
            let units = if nxt == IPPROTO_FRAGMENT {
                0
            } else {
                b[off + 1]
            };
            nxt = b[off].into();
            off += 8 * (usize::from(units) + 1);
        }
        (nxt, u16::from_be_bytes([b[off + 2], b[off + 3]]))
    }

    // Row 716 (decision 67): the C names the IPv6 header's own protocol byte whatever comes
    // between that header and UDP. Row 950: a fragment header's reserved byte does not hide
    // the header that names UDP.
    #[test]
    fn esp_in_udp_behind_extension_headers_is_read_at_its_ports() {
        let _g = setup();
        enc(0);
        let udp = IPPROTO_UDP;
        let hop = Some(IPPROTO_HOPOPTS as u8);
        let dst = Some(IPPROTO_DSTOPTS as u8);
        let frag = Some(IPPROTO_FRAGMENT as u8);
        let after = |reserved| {
            let mut e = fragment(IPPROTO_DSTOPTS, reserved).to_vec();
            e.extend(ext(udp, 8, false));
            e
        };
        // The extension headers before UDP, whose bytes the sender chooses.
        let chains = [
            (None, std::vec![]),
            (hop, ext(udp, 8, false)),
            (dst, ext(udp, 24, false)),
            (
                hop,
                [ext(IPPROTO_DSTOPTS, 16, false), ext(udp, 8, false)].concat(),
            ),
            (frag, after(0)),
            (frag, after(1)),
            (frag, fragment(udp, 1).to_vec()),
        ];
        let tcp = |port: u16| {
            let mut t = [0; 20];
            t[2..4].copy_from_slice(&port.to_be_bytes());
            t[12] = 0x50;
            t
        };
        for (i, (first, opts)) in (0u32..).zip(chains) {
            let spi = 0xb20 + i;
            let tdb = sa_flags(AF_INET6, ESP, spi, TDBF_UDPENCAP);
            let what = (ESP, spi, IPPROTO_TCP as u8);
            // As `udp_input` leaves the packet: ESP where UDP was, still named UDP.
            let (mut b, skip, protoff) = sealed(AF_INET6, first, &opts, what, &tcp(22));
            b[protoff as usize] = udp as u8;
            assert_eq!(protoff == 6, opts.is_empty());

            // What pf gets on enc(4), before the packet goes on.
            let seen = Rc::new(RefCell::new(Vec::new()));
            let saw = Rc::clone(&seen);
            testverdict::answer(Some(Box::new(move |_, _, _, m| {
                saw.borrow_mut().push(by_its_headers(&whole(&m)));
                (PF_PASS, Some(m))
            })));
            let lock = NETLOCK.read();
            let net = NetHeld::of(&lock).expect("the net lock's witness");
            let mut mp = Some(packet(&b));
            let r = udpencap_input(&mut mp, skip, V6, &net);
            testverdict::answer(None);
            assert_eq!(r, IPPROTO_TCP);
            assert_eq!(seen.borrow()[..], [(IPPROTO_TCP, 22)]);

            // Of the headers, that byte and the length changed.
            let got = whole(&mp.expect("the opened packet"));
            let mut want = b[..skip as usize].to_vec();
            want[protoff as usize] = IPPROTO_TCP as u8;
            want[4..6].copy_from_slice(&(got.len() as u16 - 40).to_be_bytes());
            assert_eq!(got[..skip as usize], want);
            assert_eq!(sa_counts(&tdb)[0], 1);
        }

        // A chain whose lengths do not end at ESP (the walk, as the C's, looks at nothing else):
        // refused, before any SA is looked for.
        let opts = ext(udp, 16, false);
        let (b, skip, _) = sealed(AF_INET6, hop, &opts, (ESP, 0xb20, OTHER), &[1; 16]);
        let lock = NETLOCK.read();
        let net = NetHeld::of(&lock).expect("the net lock's witness");
        for skip in [skip - 8, skip + 4] {
            let mut mp = Some(packet(&b));
            let (r, moved) = counted(|| udpencap_input(&mut mp, skip, V6, &net));
            assert_eq!((r, mp.is_none()), (IPPROTO_DONE, true));
            let of = |c: EspstatCounters| ("esp", c as usize, 1);
            let want = [
                of(EspstatCounters::EspsHdrops),
                of(EspstatCounters::EspsUdpencin),
            ];
            assert!(
                moved.len() == 2 && want.iter().all(|w| moved.contains(w)),
                "{moved:?}"
            );
        }
    }

    const US: [u8; 4] = [10, 0, 2, 15];
    const PEER: [u8; 4] = [10, 0, 2, 2];

    /// "Fragmentation needed": the packet from [`US`] to [`PEER`] whose IP header has `opts`
    /// bytes of options and is followed by `rest` did not fit `mtu`.
    fn too_big(mtu: u16, proto: u8, opts: usize, rest: [u8; 8]) -> Vec<u8> {
        let mut ip = header(0x45 + (opts / 4) as u8, 1500, 1, 0x4000, proto, 0);
        ip[12..16].copy_from_slice(&US);
        ip[16..].copy_from_slice(&PEER);
        let [hi, lo] = mtu.to_be_bytes();
        [
            &[3, 4, 0, 0, 0, 0, hi, lo][..],
            &ip,
            &std::vec![1; opts],
            &rest,
        ]
        .concat()
    }

    /// An SA `spi` of `sproto` from [`US`] to [`PEER`], with its algorithms, and what it adds
    /// to a packet: 24 bytes for AH, 24 (ESP, UDP's 8 apart).
    fn sa_out(sproto: u8, spi: u32, flags: u32) -> PoolArc<Tdb> {
        let tdb = sa(spi, su(0x0a00_020f), su(0x0a00_0202), sproto.into());
        writing(|w| {
            let n = tdb.n.get_mut(w);
            n.tdb_authalgxform = Some(&auth_hash_hmac_sha1_96);
            if sproto == ESP {
                n.tdb_encalgxform = Some(&enc_xform_null);
            }
            puttdb(w, &tdb);
        });
        tdb.lock().set_flags(flags);
        tdb
    }

    /// What the SA learnt, forgotten: the MTU, and whether it is to be believed for a while.
    fn learnt(tdb: &Tdb) -> Option<u32> {
        let mtu = tdb.tdb_mtu.swap(0, Ordering::Relaxed);
        let until = tdb.tdb_mtutimeout.swap(0, Ordering::Relaxed);
        assert_eq!(mtu != 0, until != 0);
        if until != 0 {
            let life = i64::from(IP_MTUDISC_TIMEOUT.load(Ordering::Relaxed));
            assert!((until - gettime() - life).abs() <= 2);
        }
        (mtu != 0).then_some(mtu)
    }

    /// A `*4_ctlinput`.
    type Ctlinput = fn(i32, SockaddrView<'_>, u32, CtlArg<'_>, &NetHeld<'_>);

    /// `pr_ctlinput` as `icmp_input` calls it.
    fn control(entry: Ctlinput, cmd: i32, sa: &SockaddrUnion, rdomain: u32, arg: CtlArg<'_>) {
        let lock = NETLOCK.read();
        let net = NetHeld::of(&lock).expect("the net lock's witness");
        entry(cmd, view(sa), rdomain, arg, &net);
    }

    /// The first eight bytes of a packet of `sproto`.
    fn quoted(sproto: u8, spi: u32) -> [u8; 8] {
        let [a, b, c, d] = spi.to_be_bytes();
        match sproto {
            ESP => [a, b, c, d, 0, 0, 0, 9],
            _ => [OTHER, 4, 0, 0, a, b, c, d],
        }
    }

    const CTLINPUTS: [(u8, Ctlinput); 2] = [(ESP, esp4_ctlinput), (AH, ah4_ctlinput)];

    #[test]
    fn the_sa_whose_packet_did_not_fit_learns_the_mtu() {
        let _g = setup();
        let peer = su(0x0a00_0202);
        for (sproto, entry) in CTLINPUTS {
            let adds = 24;
            // An SA whose SPI is what the C reads of an AH packet: its first word (row 711).
            let decoy = sa_out(sproto, u32::from_be_bytes([OTHER, 4, 0, 0]), 0);
            let tdb = sa_out(sproto, 0xc0c0, 0);
            let run = |cmd, sa: &SockaddrUnion, icmp: &[u8]| {
                control(entry, cmd, sa, 0, CtlArg::Ip(icmp));
                assert_eq!(learnt(&decoy), None);
                learnt(&tdb)
            };
            for opts in [0, 4, 40] {
                let msg = too_big(1400, sproto, opts, quoted(sproto, 0xc0c0));
                assert_eq!(run(PRC_MSGSIZE, &peer, &msg), Some(1400 - adds));
                // Every shorter message, down to what the SPI needs, and none beyond.
                let spi_end = 8 + 20 + opts + if sproto == AH { 8 } else { 4 };
                for len in 0..=msg.len() {
                    let want = (len >= spi_end).then_some(1400 - adds);
                    assert_eq!(run(PRC_MSGSIZE, &peer, &msg[..len]), want, "{len}");
                }
            }
            // The smallest MTU that is believed, and what is not one.
            for (mtu, want) in [
                (0, None),
                (295, None),
                (296, Some(296)),
                (65535, Some(65535)),
            ] {
                let msg = too_big(mtu, sproto, 0, quoted(sproto, 0xc0c0));
                assert_eq!(run(PRC_MSGSIZE, &peer, &msg), want.map(|m| m - adds));
            }

            let msg = too_big(1400, sproto, 0, quoted(sproto, 0xc0c0));
            // Another error, another SPI, another destination, another version.
            assert_eq!(run(PRC_UNREACH_PORT, &peer, &msg), None);
            let other = too_big(1400, sproto, 0, quoted(sproto, 0xc0c1));
            assert_eq!(run(PRC_MSGSIZE, &peer, &other), None);
            let mut other = msg.clone();
            other[8 + 19] ^= 1;
            assert_eq!(run(PRC_MSGSIZE, &peer, &other), None);
            let mut other = msg.clone();
            other[8] = 0x65;
            assert_eq!(run(PRC_MSGSIZE, &peer, &other), None);
            // An address that is not IPv4's, or not of its size.
            assert_eq!(run(PRC_MSGSIZE, &su6("2001:db8::2"), &msg), None);
            let mut short = [0u8; 16];
            short.copy_from_slice(&peer.sa_bytes()[..16]);
            short[0] = 8;
            let lock = NETLOCK.read();
            let net = NetHeld::of(&lock).expect("the net lock's witness");
            let sa8 = SockaddrView::new(&short).expect("an address");
            entry(PRC_MSGSIZE, sa8, 0, CtlArg::Ip(&msg), &net);
            drop(lock);
            assert_eq!(learnt(&tdb), None);
            // No message, path MTU discovery off, an SA not to be used.
            control(entry, PRC_MSGSIZE, &peer, 0, CtlArg::None);
            assert_eq!(learnt(&tdb), None);
            ip_mtudisc.store(0, Ordering::Relaxed);
            assert_eq!(run(PRC_MSGSIZE, &peer, &msg), None);
            ip_mtudisc.store(1, Ordering::Relaxed);
            tdb.lock().set_flags(TDBF_INVALID);
            assert_eq!(run(PRC_MSGSIZE, &peer, &msg), None);
            tdb.lock().clr_flags(TDBF_INVALID);
            // The domain is the one its packets go out in.
            writing(|w| tdb.n.get_mut(w).tdb_rdomain_post = 5);
            assert_eq!(run(PRC_MSGSIZE, &peer, &msg), None);
            control(entry, PRC_MSGSIZE, &peer, 5, CtlArg::Ip(&msg));
            assert_eq!(learnt(&tdb), Some(1400 - adds));
        }
    }

    #[test]
    fn the_sas_before_it_in_a_bundle_learn_what_is_left() {
        let _g = setup();
        // Applied in this order; the last one's packet is what did not fit.
        let first = sa_out(ESP, 0xd1, 0);
        let second = sa_out(AH, 0xd2, TDBF_TUNNELING);
        let third = sa_out(ESP, 0xd3, 0);
        writing(|w| {
            tdb_bundle(w, &first, &second).expect("a bundle");
            tdb_bundle(w, &second, &third).expect("a bundle");
        });
        let all = [&third, &second, &first];
        let msg = too_big(1400, ESP, 0, quoted(ESP, 0xd3));
        let run = || {
            let peer = su(0x0a00_0202);
            control(esp4_ctlinput, PRC_MSGSIZE, &peer, 0, CtlArg::Ip(&msg));
            all.map(|tdb| learnt(tdb))
        };
        // AH's tunnel adds an IP header.
        assert_eq!(run(), [Some(1376), Some(1332), Some(1308)]);
        // The walk ends at one that is not to be used, or whose size nothing says.
        second.lock().set_flags(TDBF_INVALID);
        assert_eq!(run(), [Some(1376), None, None]);
        second.lock().clr_flags(TDBF_INVALID);
        writing(|w| first.n.get_mut(w).tdb_encalgxform = None);
        assert_eq!(run(), [Some(1376), Some(1332), None]);
        // As the C: three SAs of this size and the smallest MTU go below 0 (row 705).
        writing(|w| {
            first.n.get_mut(w).tdb_encalgxform = Some(&enc_xform_null);
            third.n.get_mut(w).tdb_ivlen = 250;
        });
        let msg = too_big(296, ESP, 0, quoted(ESP, 0xd3));
        let peer = su(0x0a00_0202);
        control(esp4_ctlinput, PRC_MSGSIZE, &peer, 0, CtlArg::Ip(&msg));
        let below = 22u32.wrapping_sub(44);
        assert_eq!(
            all.map(|tdb| learnt(tdb)),
            [Some(22), Some(below), Some(below.wrapping_sub(24))]
        );
        writing(|w| all.map(|tdb| tdb_delete(w, tdb)));
    }

    #[test]
    fn an_sa_in_udp_learns_the_mtu_of_the_port_it_sends_to() {
        let _g = setup();
        let one = sa_out(ESP, 0xe1, TDBF_UDPENCAP);
        let two = sa_out(ESP, 0xe2, TDBF_UDPENCAP | TDBF_TUNNELING);
        let bare = sa_out(ESP, 0xe3, 0);
        let gone = sa_out(ESP, 0xe4, TDBF_UDPENCAP | TDBF_INVALID);
        let ah = sa_out(AH, 0xe5, TDBF_UDPENCAP);
        // The way back, and a bundle's SA before `one`.
        let back = sa_in(AF_INET, ESP, 0xe6, |_| {});
        back.lock().set_flags(TDBF_UDPENCAP);
        let before = sa_out(AH, 0xe7, 0);
        writing(|w| tdb_bundle(w, &before, &one)).expect("a bundle");
        let all = [&one, &two, &bare, &gone, &ah, &back, &before];
        let run = |rdomain, msg: &[u8]| {
            let lock = NETLOCK.read();
            let net = NetHeld::of(&lock).expect("the net lock's witness");
            udpencap_ctlinput(rdomain, msg, &net);
            drop(lock);
            all.map(|tdb| learnt(tdb))
        };
        let nothing = [None; 7];
        // The datagram went to `port`; with options, which UDP's header comes after.
        let about = |port: u16, opts| {
            let [hi, lo] = port.to_be_bytes();
            too_big(1400, UDP, opts, [0x11, 0x94, hi, lo, 0, 0, 0, 0])
        };
        // UDP's header is 8 bytes, a tunnel's IP header 20.
        let want = [Some(1368), Some(1348), None, None, None, None, Some(1344)];
        assert_eq!(run(0, &about(4500, 0)), want);
        assert_eq!(run(0, &about(4500, 8)), want);
        // Row 714: the C asks for no port. It is the peer's as key management gave it, behind
        // its NAT, or `udpencap_port`.
        for port in [0, 0x9411, 4501, 40000] {
            assert_eq!(run(0, &about(port, 0)), nothing, "{port}");
        }
        writing(|w| two.n.get_mut(w).tdb_udpencap_port = htons(40000));
        let first = [Some(1368), None, None, None, None, None, Some(1344)];
        assert_eq!(run(0, &about(4500, 0)), first);
        let second = [None, Some(1348), None, None, None, None, None];
        assert_eq!(run(0, &about(40000, 0)), second);
        writing(|w| two.n.get_mut(w).tdb_udpencap_port = 0);
        UDPENCAP_PORT.store(5000, Ordering::Relaxed);
        assert_eq!(run(0, &about(4500, 0)), nothing);
        assert_eq!(run(0, &about(5000, 0)), want);
        UDPENCAP_PORT.store(4500, Ordering::Relaxed);
        let msg = about(4500, 0);
        for len in 0..=msg.len() {
            // Up to the port.
            let want = if len >= 32 { want } else { nothing };
            assert_eq!(run(0, &msg[..len]), want, "{len}");
        }
        let small = too_big(295, UDP, 0, [0x11, 0x94, 0x11, 0x94, 0, 0, 0, 0]);
        assert_eq!(run(0, &small), nothing);
        assert_eq!(run(9, &msg), nothing);
        for at in [8 + 15, 8 + 19] {
            let mut other = msg.clone();
            other[at] ^= 1;
            assert_eq!(run(0, &other), nothing, "{at}");
        }
        writing(|w| all.map(|tdb| tdb_delete(w, tdb)));
    }

    /// What tells an entry's functions from another's: the size of its statistics (0 without
    /// them), what it counts of a packet with no SA, and whether an ICMP message reaches the
    /// SA of its number.
    fn functions(pr: &dyn Protocol<G>, af: SaFamily) -> (usize, Moved, bool) {
        let sproto = pr.protocol() as u8;
        let stats = if sproto == ESP { ESPCTL_STATS } else { 2 };
        let mut len = 0;
        let r = pr.sysctl(
            &[stats],
            &mut SysctlReq {
                oldp: 0,
                oldlenp: &mut len,
                newp: 0,
                newlen: 0,
            },
        );
        assert_eq!(r, Ok(()));

        let (b, skip, _) = sealed(af, None, &[], (sproto, 0xf0f0, OTHER), &[1; 16]);
        let lock = NETLOCK.write();
        let net = NetHeld::of(&lock).expect("the net lock's witness");
        let mut mp = Some(packet(&b));
        let mut off = skip;
        let pdrops = || IPIPSTAT.read()[IpipstatCounters::IpipsPdrops as usize];
        let was = pdrops();
        let (r, mut moved) =
            counted(|| pr.input(&mut mp, &mut off, sproto.into(), af.into(), None, &net));
        assert_eq!((r, mp.is_none()), (IPPROTO_DONE, true));
        moved.retain(|(name, at, _)| *name != "ipsec" && *at == stat(sproto, Stat::Notdb).1);
        if pdrops() != was {
            moved.push(("ipip", 0, pdrops() - was));
        }
        drop(lock);

        let tdb = sa_out(if sproto == AH { AH } else { ESP }, 0xf1, 0);
        let msg = too_big(1400, sproto, 0, quoted(sproto, 0xf1));
        let lock = NETLOCK.read();
        let net = NetHeld::of(&lock).expect("the net lock's witness");
        let peer = su(0x0a00_0202);
        pr.ctlinput(PRC_MSGSIZE, view(&peer), 0, CtlArg::Ip(&msg), &net);
        drop(lock);
        let told = learnt(&tdb).is_some();
        writing(|w| tdb_delete(w, &tdb));
        (len, moved, told)
    }

    #[test]
    fn each_entry_of_both_switches_has_its_own_functions() {
        let _g = setup();
        IPCOMP_ENABLE.store(1, Ordering::Relaxed);
        let ipip = (size_of::<Ipipstat>(), "ipip", 0);
        let notdb = |sproto, size| {
            let (name, at) = stat(sproto, Stat::Notdb);
            (size, name, at)
        };
        let ah = notdb(AH, size_of::<Ahstat>());
        let esp = notdb(ESP, size_of::<Espstat>());
        let ipcomp = notdb(IPCOMP, size_of::<Ipcompstat>());
        type P4 = EncapProtocol<G>;
        type P6 = Encap6Protocol<G>;
        let rows: [(SaFamily, &dyn Protocol<G>, _, bool); 10] = [
            (AF_INET, &P4::IPV4, ipip, false),
            (AF_INET, &P4::IPV6, ipip, false),
            (AF_INET, &P4::AH, ah, true),
            (AF_INET, &P4::ESP, esp, true),
            (AF_INET, &P4::IPCOMP, ipcomp, false),
            (AF_INET6, &P6::AH, ah, false),
            (AF_INET6, &P6::ESP, esp, false),
            (AF_INET6, &P6::IPCOMP, ipcomp, false),
            (AF_INET6, &P6::IPV4, ipip, false),
            (AF_INET6, &P6::IPV6, ipip, false),
        ];
        for (af, pr, (size, name, at), told) in rows {
            let want = (size, std::vec![(name, at, 1)], told);
            assert_eq!(functions(pr, af), want, "{af} {}", pr.protocol());
        }
        IPCOMP_ENABLE.store(0, Ordering::Relaxed);
    }

    #[test]
    fn a_packet_of_the_wire_reaches_what_it_carries() {
        use sysdefs::netinet6::in6_var::IN6_IFF_TENTATIVE;

        for af in FAMILIES {
            let _g = setup();
            testsw6::install();
            let (ifp, _) = wire(1500);
            // Duplicate address detection has found it unique: until then it takes nothing.
            let ifa = crate::netinet6::in6::tests::withaddr(ifp, &a6("2001:db8::1"));
            let ifa = ifa.expect("our address");
            let ia6 = crate::netinet6::in6_var::ifatoia6(&ifa);
            ia6.ia6_flags.set(ia6.ia6_flags.get() & !IN6_IFF_TENTATIVE);
            drop(ifa);
            enc(0);
            let tdb = sa_in(af, ESP, 0x77, |_| {});
            let (b, skip, protoff) = sealed(af, None, &[], (ESP, 0x77, UDP), &[0; 16]);
            let udp = || {
                let (v4, v6) = (&testsw::UDP.inputs, &testsw6::UDP6.inputs);
                [v4, v6].map(|n| n.load(Ordering::Relaxed))
            };
            let before = udp();
            let m = packet(&b);
            m.m_pkthdr().ph_ifidx.set(ifp.if_index.get());
            let (mut mp, mut off) = (Some(m), 0);
            let r = reading(|net| {
                if af == AF_INET {
                    ip_input_if::<G>(&mut mp, &mut off, 4, 0, ifp, None, net)
                } else {
                    ip6_input_if::<G>(&mut mp, &mut off, 41, 0, ifp, None, net)
                }
            });
            assert_eq!((r, mp.is_none()), (IPPROTO_DONE, true));
            assert_eq!(opened(), [], "it waits for the net lock alone");
            let lock = NETLOCK.write();
            let net = NetHeld::of(&lock).expect("the net lock's witness");
            if af == AF_INET {
                ipintr::<G>(&net);
            } else {
                ip6intr::<G>(&net);
            }
            drop(lock);
            assert_eq!(opened(), [(0x77, skip, protoff)], "{af}");
            assert_eq!(sa_counts(&tdb)[..2], [1, b.len() as u64], "{af}");
            let after = udp();
            let v6 = u32::from(af == AF_INET6);
            let got = [0, 1].map(|i| after[i] - before[i]);
            assert_eq!(got, [1 - v6, v6], "{af}: UDP's entry");
        }
    }

    /// A packet in the clear from [`far`] to [`near`], of protocol [`OTHER`].
    fn clear(af: SaFamily) -> MbufBox {
        let body = [5; 16];
        let b = if af == AF_INET {
            [&header(0x45, 36, 7, 0, OTHER, 0)[..], &body].concat()
        } else {
            let mut b = bytes(i32::from(OTHER), &body);
            b[8..24].copy_from_slice(&a6("2001:db8::2").s6_addr);
            b[24..40].copy_from_slice(&a6("2001:db8::1").s6_addr);
            b
        };
        packet(&b)
    }

    fn ident(tdb: &Tdb) -> TdbIdent {
        reading(|net| tdb.ident(tdb.n.get(&net.reader())))
    }

    /// `f` with the net lock shared, as the inputs run.
    fn reading<R>(f: impl FnOnce(&NetHeld<'_>) -> R) -> R {
        let lock = NETLOCK.read();
        f(&NetHeld::of(&lock).expect("the net lock's witness"))
    }

    /// `sizeof` the IP header of `af`.
    fn hlen(af: SaFamily) -> i32 {
        if af == AF_INET { 20 } else { 40 }
    }

    /// What the checks of a packet forwarded and of one delivered to [`OTHER`] say.
    fn verdicts(m: &Mbuf, af: SaFamily) -> [Result<(), SpdError>; 2] {
        let (hlen, family) = (hlen(af), i32::from(af));
        reading(|net| {
            [
                ipsec_forward_check(m, hlen, family, net),
                ipsec_local_check(m, hlen, i32::from(OTHER), family, net),
            ]
        })
    }

    const REFUSED: [Result<(), SpdError>; 2] = [Err(SpdError::Drop); 2];

    #[test]
    fn a_packet_answers_for_the_sa_that_opened_it() {
        let _g = setup();
        let (ifp, _) = wire(1500);
        for af in FAMILIES {
            assert_eq!(verdicts(&clear(af), af), [Ok(()); 2], "no flow");

            let ipo = policy_in(af, IPSP_IPSEC_REQUIRE, far(af));
            assert_eq!(verdicts(&clear(af), af), REFUSED, "in the clear");

            // Through the peer's SA, from the wire to the check.
            let good = sa_in(af, ESP, 0x5001, |_| {});
            let (b, skip, protoff) = sealed(af, None, &[], (ESP, 0x5001, OTHER), &[5; 16]);
            let m = packet(&b);
            m.m_pkthdr().ph_ifidx.set(ifp.if_index.get());
            let (r, m) = input(m, (skip, protoff), af, ESP, false);
            assert_eq!(r, i32::from(OTHER));
            let mut m = m.expect("a packet");
            assert_eq!(verdicts(&m, af), [Ok(()); 2], "opened");

            // Another peer's SA, and the peer's of another protocol.
            let stranger = if af == AF_INET {
                su(0x0a00_0209)
            } else {
                su6("2001:db8::9")
            };
            let other = sa(0x5002, stranger, near(af), IPPROTO_ESP);
            writing(|w| puttdb(w, &other));
            let ah = sa_in(af, AH, 0x5003, |_| {});
            for bad in [&other, &ah] {
                let mut m = clear(af);
                tag_in(&mut m, &ident(bad));
                assert_eq!(verdicts(&m, af), REFUSED);
                // The SA that counts is the last one that opened the packet.
                tag_in(&mut m, &ident(&good));
                assert_eq!(verdicts(&m, af), [Ok(()); 2]);
            }
            tag_in(&mut m, &ident(&other));
            assert_eq!(verdicts(&m, af), REFUSED);

            // The name of an SA of another routing domain, of none, and of one that is gone.
            let id = ident(&good);
            let strange = [
                TdbIdent { rdomain: 1, ..id },
                TdbIdent {
                    spi: 0x5009u32.to_be(),
                    ..id
                },
                TdbIdent { proto: AH, ..id },
            ];
            for id in &strange {
                let mut m = clear(af);
                tag_in(&mut m, id);
                assert_eq!(verdicts(&m, af), REFUSED);
            }
            writing(|w| tdb_delete(w, &good));
            let mut m = clear(af);
            tag_in(&mut m, &id);
            assert_eq!(verdicts(&m, af), REFUSED, "deleted");

            writing(|w| {
                tdb_delete(w, &other);
                tdb_delete(w, &ah);
                ipsec_delete_policy(w, &ipo).expect("out of the SPD");
            });

            // What the policy says is what the check says.
            for (ty, want) in [
                (IPSP_DENY, Err(SpdError::Errno(Errno::EHOSTUNREACH))),
                (IPSP_PERMIT, Ok(())),
                (IPSP_IPSEC_USE, Ok(())),
            ] {
                let ipo = policy_in(af, ty, far(af));
                assert_eq!(verdicts(&clear(af), af), [want; 2], "{ty}");
                writing(|w| ipsec_delete_policy(w, &ipo)).expect("out of the SPD");
            }
        }
    }

    #[test]
    fn a_packet_that_cannot_be_looked_up_is_refused() {
        let _g = setup();
        let ipo = policy_in(AF_INET, IPSP_PERMIT, far(AF_INET));
        let m = clear(AF_INET);
        let ask = |hlen, af| reading(|net| ipsec_forward_check(&m, hlen, af, net));
        assert_eq!(ask(20, INET), Ok(()));
        for hlen in [-1, 0, 19, 37, i32::MAX] {
            assert_eq!(ask(hlen, INET), Err(SpdError::Errno(Errno::EINVAL)));
        }
        for af in [0, -1, 1] {
            assert_eq!(ask(20, af), Err(SpdError::Errno(Errno::EAFNOSUPPORT)));
        }
        writing(|w| ipsec_delete_policy(w, &ipo)).expect("out of the SPD");
    }

    #[test]
    fn what_is_checked_later_is_not_checked_at_the_delivery() {
        let _g = setup();
        // From the C's lists: ESP, AH, IPComp; IP in IP; TCP and UDP; then the headers of an
        // IPv6 chain, routing, fragment and destination options.
        let later = [50, 51, 108, 4, 41, 6, 17];
        let chain = [43, 44, 60];
        for af in FAMILIES {
            let ipo = policy_in(af, IPSP_IPSEC_REQUIRE, far(af));
            let m = clear(af);
            for proto in 0..256 {
                let r = reading(|net| ipsec_local_check(&m, hlen(af), proto, af.into(), net));
                let skipped = later.contains(&proto) || (af == AF_INET6 && chain.contains(&proto));
                let want = if skipped { Ok(()) } else { Err(SpdError::Drop) };
                assert_eq!(r, want, "{proto} of {af}");
            }
            writing(|w| ipsec_delete_policy(w, &ipo)).expect("out of the SPD");
        }
    }

    /// Two identities no other test has.
    fn identities() -> IdsRef {
        let id = |name| IpsecId::new(IPSP_IDENTITY_FQDN, name, M_WAITOK).expect("an identity");
        let pair = IpsecIdsNew {
            id_local: id(b"near.input.example"),
            id_remote: id(b"far.input.example"),
        };
        ipsp_ids_insert(pair, M_WAITOK).expect("the identities")
    }

    #[test]
    fn a_socket_s_levels_and_its_sa_s_identities_are_those_of_the_check() {
        let _g = setup();
        let level = |l: i32| IpsecLevel {
            sl_auth: l as u8,
            sl_esp_trans: l as u8,
            sl_esp_network: l as u8,
            sl_ipcomp: 0,
        };
        let (bypass, avail, require) = (
            level(IPSEC_LEVEL_BYPASS),
            level(IPSEC_LEVEL_AVAIL),
            level(IPSEC_LEVEL_REQUIRE),
        );
        for af in FAMILIES {
            // Both blocks say the same; the answer is the flow of the datagram's.
            let ask = |m: &Mbuf, sl: Option<&IpsecLevel>| {
                reading(|net| {
                    let tcp = spd_check_in(m, af.into(), hlen(af), sl, net);
                    let udp = spd_check_in_flow(m, af.into(), hlen(af), sl, net);
                    assert_eq!(tcp, udp.map(drop));
                    udp
                })
            };
            let ids = identities();
            let flow = ids.id_flow();
            assert_ne!(flow, 0);
            let with = sa_in(af, ESP, 0x6001, |n| n.tdb_ids = Some(ids));
            let without = sa_in(af, ESP, 0x6002, |_| {});
            let through = |tdb: &Tdb| {
                let mut m = clear(af);
                tag_in(&mut m, &ident(tdb));
                m
            };

            // Without a flow nobody asks, not even a socket that requires IPsec.
            for sl in [None, Some(&bypass), Some(&avail), Some(&require)] {
                assert_eq!(ask(&clear(af), sl), Ok(0));
                assert_eq!(ask(&through(&with), sl), Ok(0));
            }

            let ipo = policy_in(af, IPSP_IPSEC_REQUIRE, far(af));
            let rows = [
                (None, Err(SpdError::Drop), Ok(flow), Ok(0)),
                (Some(&bypass), Ok(0), Ok(flow), Ok(0)),
                (Some(&avail), Err(SpdError::Drop), Ok(flow), Ok(0)),
                // "Require" is not supported: every packet of such a socket is dropped.
                (
                    Some(&require),
                    Err(SpdError::Drop),
                    Err(SpdError::Drop),
                    Err(SpdError::Drop),
                ),
            ];
            for (sl, plain, named, nameless) in rows {
                assert_eq!(ask(&clear(af), sl), plain, "{sl:?}");
                assert_eq!(ask(&through(&with), sl), named, "{sl:?}");
                assert_eq!(ask(&through(&without), sl), nameless, "{sl:?}");
            }

            writing(|w| {
                ipsec_delete_policy(w, &ipo).expect("out of the SPD");
                tdb_delete(w, &with);
                tdb_delete(w, &without);
            });
        }
    }
}
/* </TESTS> */
