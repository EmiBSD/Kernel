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
//! IPsec input processing: `netinet/ipsec_input.c`. The protocol switch hands AH, ESP and
//! IPComp packets to `ah46_input`, `esp46_input` and `ipcomp46_input`; `ipsec_common_input`
//! finds the SA by SPI and destination and calls its transform, whose callback
//! `ipsec_common_input_cb` fixes the decapsulated header up, tags the packet with the SA and
//! returns the next protocol to the delivery loop. Also here: the IPsec sysctl variables and
//! handlers (`net.inet.ip.ipsec-*`, `net.inet.esp`, `net.inet.ah`, `net.inet.ipcomp`), the
//! path MTU feedback from ICMP (`*_ctlinput`) and the policy checks of `ip_input`.
//!
//! Upstream: sys/netinet/ipsec_input.c @ 3ce1f3f79392
//!
//! Status: `ported` (M9c).
//!
//! ## Deviations
//! - `espcounters`, `ahcounters`, `ipcompcounters` and `ipseccounters` (`struct cpumem *`)
//!   are static arrays of atomics; the sysctl variables are `AtomicI32`s.
//! - The packet is `&mut Option<&'static Mbuf>` (`struct mbuf **`); IP headers are read and
//!   written as copies (`mtod_ip`/`mtod_ip_store`). The `IPSEC_ISTAT` macro is a local helper
//!   that picks the counter by security protocol.
//! - `struct tcphdr` is not ported: its size and the offset of its checksum are constants
//!   here, as in `ip_output.rs`.
//! - The `*_ctlinput` functions keep `pr_ctlinput`'s `unsafe` signature: `v` points at the
//!   IP header returned in an ICMP message, which is read unaligned.
//! - `ipsec_forward_check`/`ipsec_local_check` return `Result<(), SpdError>` (any error
//!   drops the packet, as the C's non-zero).
//! - `NPF` (pf(4)) is configured: `pf_test` of transport mode packets, `pf_tag_packet`,
//!   `pf_pkt_addr_changed`, and `PF_TAG_DIVERTED` packets go to raw sockets.
//! - The raw sockets are the kernel's (N6.6b1): `ipsec_input_disabled`'s `rip_input` and
//!   `rip6_input` are private wrappers that unpark the packet for the kernel's, lend it the
//!   net lock's proof (`net_held`, one lend per packet on this tail, until IPsec moves at
//!   N8) and park what it hands back.
//! - `NBPFILTER` is configured: the `enc(4)` interface of the SA counts a decapsulated
//!   packet, becomes its `ph_ifidx` (but for IPComp) and taps it.
//! - `INET6` is configured (feature `inet6`): the IPv6 destination of `ipsec_common_input`,
//!   the IPv6 header fix and `in6_cksum` of `ipsec_common_input_cb`, `rip6_input` for a
//!   disabled protocol and the extension header chain of `ipsec_protoff` (`ipsec_forward_check`
//!   and `ipsec_local_check` are the same for both families). `ipsec_protoff` copies each
//!   extension header with `m_copydata` as the C does and reads `ip6_nxt` of the first
//!   mbuf through `mtod_ip6`.
//! - Not configured, each a comment at its site: `NSEC` (`sec(4)`).

use core::ffi::c_void;
use core::mem::{offset_of, size_of};
use core::ptr;
use core::sync::atomic::{AtomicI32, AtomicU64, Ordering};

use crate::kassert;
use crate::kern::kern_lock::{mtx_enter, mtx_leave};
use crate::kern::kern_sysctl::{sysctl_bounded_arr, sysctl_rdstruct, sysctl_tstring};
use crate::kern::kern_tc::gettime;
use crate::kern::kern_timeout::timeout_add_sec;
use crate::kern::proc_glue::BsdProcGlue;
use crate::kern::subr_prf::panic;
use crate::kern::uipc_mbuf::{m_copyback, m_copydata, m_pullup};
use crate::kern::uipc_mbuf2::{m_tag_find, m_tag_get, m_tag_prepend};
use crate::net::bpf::{BPF_DIRECTION_IN, bpf_mtap_hdr};
use crate::net::if_::{if_get, if_put, net_held, unhandled_af};
use crate::net::if_enc::{Enchdr, enc_getif};
use crate::net::if_var::Netstack;
use crate::net::pf::{pf_pkt_addr_changed, pf_tag_packet, pf_test};
use crate::net::pfvar::{PF_IN, PF_PASS};
use crate::net::rtable::rtable_l2;
use crate::netinet::in_::{
    IPCTL_IPSEC_AUTH_ALGORITHM, IPCTL_IPSEC_ENC_ALGORITHM, IPCTL_IPSEC_IPCOMP_ALGORITHM,
    IPCTL_IPSEC_STATS, IPPROTO_AH, IPPROTO_DONE, IPPROTO_DSTOPTS, IPPROTO_ESP, IPPROTO_FRAGMENT,
    IPPROTO_IPCOMP, IPPROTO_IPV4, IPPROTO_IPV6, IPPROTO_ROUTING, IPPROTO_TCP, IPPROTO_UDP, InAddr,
    SockaddrIn,
};
use crate::netinet::in4_cksum::in4_cksum;
use crate::netinet::ip::{IP_MAXPACKET, Ip};
use crate::netinet::ip_ah::{AHCTL_ENABLE, AHCTL_STATS, AhstatCounters, ahstat_inc};
use crate::netinet::ip_esp::{
    ESPCTL_ENABLE, ESPCTL_STATS, ESPCTL_UDPENCAP_ENABLE, ESPCTL_UDPENCAP_PORT, EspstatCounters,
    espstat_inc,
};
use crate::netinet::ip_input::{IP_MTUDISC_TIMEOUT, ip_mtudisc};
use crate::netinet::ip_ipcomp::{
    IPCOMPCTL_ENABLE, IPCOMPCTL_STATS, IpcompCounters, ipcompstat_inc,
};
use crate::netinet::ip_ipsp::{
    IPSEC_ALLOCATIONS, IPSEC_AUTH_HMAC_RIPEMD160, IPSEC_AUTH_HMAC_SHA1, IPSEC_AUTH_MD5,
    IPSEC_AUTH_SHA2_256, IPSEC_AUTH_SHA2_384, IPSEC_AUTH_SHA2_512, IPSEC_BYTES, IPSEC_COMP_DEFLATE,
    IPSEC_EMBRYONIC_SA_TIMEOUT, IPSEC_ENC_3DES, IPSEC_ENC_AES, IPSEC_ENC_AESCTR,
    IPSEC_ENC_BLOWFISH, IPSEC_ENC_CAST128, IPSEC_ENCDEBUG,
    IPSEC_EXPIRE_ACQUIRE as IPSEC_EXPIRE_ACQUIRE_MIB, IPSEC_FIRSTUSE,
    IPSEC_REQUIRE_PFS as IPSEC_REQUIRE_PFS_MIB,
    IPSEC_SOFT_ALLOCATIONS as IPSEC_SOFT_ALLOCATIONS_MIB, IPSEC_SOFT_BYTES as IPSEC_SOFT_BYTES_MIB,
    IPSEC_SOFT_FIRSTUSE, IPSEC_SOFT_TIMEOUT as IPSEC_SOFT_TIMEOUT_MIB, IPSEC_TIMEOUT,
    IPSP_DIRECTION_IN, IpsecCounters, SockaddrUnion, TDB_SADB_MTX, TDBF_FIRSTUSE, TDBF_IFACE,
    TDBF_INVALID, TDBF_SOFT_FIRSTUSE, TDBF_TUNNELING, TDBF_UDPENCAP, Tdb, TdbCounters, TdbIdent,
    gettdb, gettdb_rev, gettdbbysrcdst_rev, ipsecstat_add, ipsecstat_inc, ipsecstat_pkt,
    ipsp_address, ipsp_init, tdb_ref, tdb_unref, tdbstat_add, tdbstat_inc, tdbstat_pkt,
};
use crate::netinet::ip_output::in_hdr_cksum_out;
use crate::netinet::ip_spd::{SpdError, ipsp_spd_lookup};
use crate::netinet::ip_var::{mtod_ip, mtod_ip_store};
#[cfg(feature = "inet6")]
use crate::netinet::ip6::{IPV6_MAXPACKET, Ip6Ext, Ip6Hdr};
use crate::netinet::ipsec_output::{UDPENCAP_ENABLE, UDPENCAP_PORT};
use crate::netinet::udp::Udphdr;
#[cfg(feature = "inet6")]
use crate::netinet6::in6::{In6Addr, SockaddrIn6};
#[cfg(feature = "inet6")]
use crate::netinet6::in6_cksum::in6_cksum;
#[cfg(feature = "inet6")]
use crate::netinet6::in6_src::in6_recoverscope;
#[cfg(feature = "inet6")]
use crate::netinet6::ip6_var::{mtod_ip6, mtod_ip6_store};
use crate::sys::endian::{htons, ntohl, ntohs};
use crate::sys::errno::Errno;
use crate::sys::malloc::M_NOWAIT;
use crate::sys::mbuf::{
    M_AUTH, M_COMP, M_CONF, M_TUNNEL, Mbuf, PACKET_TAG_IPSEC_IN_DONE, PF_TAG_DIVERTED, m_freemp,
    park, unpark,
};
use crate::sys::protosw::PRC_MSGSIZE;
use crate::sys::socket::{AF_INET, AF_INET6, Sockaddr};
use crate::sys::sysctl::SysctlBoundedArgs;
use crate::sys::systm::{kernel_lock, kernel_unlock, net_assert_locked};
use libkern::string::strlcpy::strlcpy;
use libkern::string::strncasecmp::strncasecmp;
use libkern::string::strnlen::strnlen;

/// `sizeof(struct tcphdr)` (`<netinet/tcp.h>` is not ported).
const SIZEOF_TCPHDR: usize = 20;
/// `offsetof(struct tcphdr, th_sum)`.
const TH_SUM_OFFSET: usize = 16;

// sysctl variables

/// \[a\] The sysctls' words are the kernel's, re-exported: `ipsec_keep_invalid` and
/// `ipsec_expire_acquire` since N8.6b1 (its SA database reads them), the others since N8.6c2b
/// (its own sysctls and PF_KEY do).
pub use kernel::net::ipsec_hooks::{
    ENCDEBUG, IPSEC_DEF_AUTH, IPSEC_DEF_COMP, IPSEC_DEF_ENC, IPSEC_EXP_ALLOCATIONS,
    IPSEC_EXP_BYTES, IPSEC_EXP_FIRST_USE, IPSEC_EXP_TIMEOUT, IPSEC_EXPIRE_ACQUIRE,
    IPSEC_KEEP_INVALID, IPSEC_REQUIRE_PFS, IPSEC_SOFT_ALLOCATIONS, IPSEC_SOFT_BYTES,
    IPSEC_SOFT_FIRST_USE, IPSEC_SOFT_TIMEOUT,
};

/// \[a\] `esp_enable`: the kernel's since N6.6b0 (its `udp_input` loads it), re-exported.
pub use kernel::net::ipsec_hooks::ESP_ENABLE;
/// \[a\] `ah_enable` and `ipcomp_enable`: the kernel's since N8.6c2c (its
/// `ipsp_process_packet` loads them), re-exported.
pub use kernel::net::ipsec_hooks::{AH_ENABLE, IPCOMP_ENABLE};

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

/// `esps_ncounters`.
const ESPS_NCOUNTERS: usize = EspstatCounters::EspsNcounters as usize;
/// `ahs_ncounters`.
const AHS_NCOUNTERS: usize = AhstatCounters::AhsNcounters as usize;
/// `ipcomps_ncounters`.
const IPCOMPS_NCOUNTERS: usize = IpcompCounters::IpcompsNcounters as usize;
/// `ipsec_ncounters`.
const IPSEC_NCOUNTERS: usize = IpsecCounters::IpsecNcounters as usize;

/// `espcounters`.
pub static ESPCOUNTERS: [AtomicU64; ESPS_NCOUNTERS] = [const { AtomicU64::new(0) }; ESPS_NCOUNTERS];
/// `ahcounters`.
pub static AHCOUNTERS: [AtomicU64; AHS_NCOUNTERS] = [const { AtomicU64::new(0) }; AHS_NCOUNTERS];
/// `ipcompcounters`.
pub static IPCOMPCOUNTERS: [AtomicU64; IPCOMPS_NCOUNTERS] =
    [const { AtomicU64::new(0) }; IPCOMPS_NCOUNTERS];
/// `ipseccounters`.
pub static IPSECCOUNTERS: [AtomicU64; IPSEC_NCOUNTERS] =
    [const { AtomicU64::new(0) }; IPSEC_NCOUNTERS];

/// `struct ipsec_sysctl_algorithm`.
struct IpsecSysctlAlgorithm {
    /// `name`.
    name: &'static [u8],
    /// `val`.
    val: i32,
}

/// `ipsec_sysctl_enc_algs` (without the C's NULL terminator).
static IPSEC_SYSCTL_ENC_ALGS: [IpsecSysctlAlgorithm; 5] = [
    IpsecSysctlAlgorithm {
        name: b"aes",
        val: IPSEC_ENC_AES,
    },
    IpsecSysctlAlgorithm {
        name: b"aesctr",
        val: IPSEC_ENC_AESCTR,
    },
    IpsecSysctlAlgorithm {
        name: b"3des",
        val: IPSEC_ENC_3DES,
    },
    IpsecSysctlAlgorithm {
        name: b"blowfish",
        val: IPSEC_ENC_BLOWFISH,
    },
    IpsecSysctlAlgorithm {
        name: b"cast128",
        val: IPSEC_ENC_CAST128,
    },
];

/// `ipsec_sysctl_auth_algs`.
static IPSEC_SYSCTL_AUTH_ALGS: [IpsecSysctlAlgorithm; 6] = [
    IpsecSysctlAlgorithm {
        name: b"hmac-sha1",
        val: IPSEC_AUTH_HMAC_SHA1,
    },
    IpsecSysctlAlgorithm {
        name: b"hmac-ripemd160",
        val: IPSEC_AUTH_HMAC_RIPEMD160,
    },
    IpsecSysctlAlgorithm {
        name: b"hmac-md5",
        val: IPSEC_AUTH_MD5,
    },
    IpsecSysctlAlgorithm {
        name: b"hmac-sha2-256",
        val: IPSEC_AUTH_SHA2_256,
    },
    IpsecSysctlAlgorithm {
        name: b"hmac-sha2-384",
        val: IPSEC_AUTH_SHA2_384,
    },
    IpsecSysctlAlgorithm {
        name: b"hmac-sha2-512",
        val: IPSEC_AUTH_SHA2_512,
    },
];

/// `ipsec_sysctl_comp_algs`.
static IPSEC_SYSCTL_COMP_ALGS: [IpsecSysctlAlgorithm; 1] = [IpsecSysctlAlgorithm {
    name: b"deflate",
    val: IPSEC_COMP_DEFLATE,
}];

/// `ipsecctl_vars`.
static IPSECCTL_VARS: [SysctlBoundedArgs; 12] = [
    SysctlBoundedArgs::new(IPSEC_ENCDEBUG, &ENCDEBUG, 0, 1),
    SysctlBoundedArgs::new(IPSEC_EXPIRE_ACQUIRE_MIB, &IPSEC_EXPIRE_ACQUIRE, 0, i32::MAX),
    SysctlBoundedArgs::new(IPSEC_EMBRYONIC_SA_TIMEOUT, &IPSEC_KEEP_INVALID, 0, i32::MAX),
    SysctlBoundedArgs::new(IPSEC_REQUIRE_PFS_MIB, &IPSEC_REQUIRE_PFS, 0, 1),
    SysctlBoundedArgs::new(
        IPSEC_SOFT_ALLOCATIONS_MIB,
        &IPSEC_SOFT_ALLOCATIONS,
        0,
        i32::MAX,
    ),
    SysctlBoundedArgs::new(IPSEC_ALLOCATIONS, &IPSEC_EXP_ALLOCATIONS, 0, i32::MAX),
    SysctlBoundedArgs::new(IPSEC_SOFT_BYTES_MIB, &IPSEC_SOFT_BYTES, 0, i32::MAX),
    SysctlBoundedArgs::new(IPSEC_BYTES, &IPSEC_EXP_BYTES, 0, i32::MAX),
    SysctlBoundedArgs::new(IPSEC_TIMEOUT, &IPSEC_EXP_TIMEOUT, 0, i32::MAX),
    SysctlBoundedArgs::new(IPSEC_SOFT_TIMEOUT_MIB, &IPSEC_SOFT_TIMEOUT, 0, i32::MAX),
    SysctlBoundedArgs::new(IPSEC_SOFT_FIRSTUSE, &IPSEC_SOFT_FIRST_USE, 0, i32::MAX),
    SysctlBoundedArgs::new(IPSEC_FIRSTUSE, &IPSEC_EXP_FIRST_USE, 0, i32::MAX),
];

/// `ipsec_init`: the counters (static arrays here) and the SA database.
pub fn ipsec_init() {
    ipsp_init();
}

/// `IPSEC_ISTAT(x, y, z)`: bumps the ESP, AH or IPComp counter of `sproto`.
fn ipsec_istat(sproto: i32, x: EspstatCounters, y: AhstatCounters, z: IpcompCounters) {
    if sproto == IPPROTO_ESP {
        espstat_inc(x);
    } else if sproto == IPPROTO_AH {
        ahstat_inc(y);
    } else {
        ipcompstat_inc(z);
    }
}

/// `ipsec_common_input`: called when we receive an IPsec-protected packet in IPv4 or IPv6.
/// All it does is find the right TDB and call the appropriate transform. The callback takes
/// care of further processing (like ingress filtering).
pub fn ipsec_common_input(
    mp: &mut Option<&'static Mbuf>,
    skip: i32,
    protoff: i32,
    af: i32,
    sproto: i32,
    udpencap: bool,
    ns: Option<&mut Netstack>,
) -> i32 {
    let Some(m) = *mp else {
        return IPPROTO_DONE;
    };
    let mut tdbp: Option<&'static Tdb> = None;

    net_assert_locked("ipsec_common_input");

    ipsecstat_pkt(
        IpsecCounters::IpsecIpackets,
        IpsecCounters::IpsecIbytes,
        m.m_pkthdr().len.get() as u64,
    );
    ipsec_istat(
        sproto,
        EspstatCounters::EspsInput,
        AhstatCounters::AhsInput,
        IpcompCounters::IpcompsInput,
    );

    'drop: {
        if sproto == IPPROTO_IPCOMP && m.m_flags().get() & M_COMP != 0 {
            crate::ipsec_dprintf!("ipsec_common_input", "repeated decompression");
            ipcompstat_inc(IpcompCounters::IpcompsPdrops);
            break 'drop;
        }

        if m.m_pkthdr().len.get() - skip < 2 * 4 {
            crate::ipsec_dprintf!("ipsec_common_input", "packet too small");
            ipsec_istat(
                sproto,
                EspstatCounters::EspsHdrops,
                AhstatCounters::AhsHdrops,
                IpcompCounters::IpcompsHdrops,
            );
            break 'drop;
        }

        // Retrieve the SPI from the relevant IPsec header
        let spi: u32 = match sproto {
            IPPROTO_ESP => {
                let mut b = [0u8; 4];
                m_copydata(m, skip, &mut b);
                u32::from_ne_bytes(b)
            }
            IPPROTO_AH => {
                let mut b = [0u8; 4];
                m_copydata(m, skip + 4, &mut b);
                u32::from_ne_bytes(b)
            }
            IPPROTO_IPCOMP => {
                let mut b = [0u8; 2];
                m_copydata(m, skip + 2, &mut b);
                let cpi = u16::from_ne_bytes(b);
                ntohl(u32::from(htons(cpi)))
            }
            _ => panic(format_args!(
                "ipsec_common_input: unknown/unsupported security protocol {sproto}"
            )),
        };

        // Find tunnel control block and (indirectly) call the appropriate kernel crypto
        // routine. The resulting mbuf chain is a valid IP packet ready to go through input
        // processing.

        let mut dst_address = SockaddrUnion::new();
        dst_address.set_sa_family(af as u8);

        match af {
            x if x == i32::from(AF_INET) => {
                let mut b = [0u8; 4];
                m_copydata(m, offset_of!(Ip, ip_dst) as i32, &mut b);
                dst_address.set_sin(&SockaddrIn {
                    sin_len: size_of::<SockaddrIn>() as u8,
                    sin_family: AF_INET,
                    sin_addr: InAddr {
                        s_addr: u32::from_ne_bytes(b),
                    },
                    ..SockaddrIn::default()
                });
            }
            #[cfg(feature = "inet6")]
            x if x == i32::from(AF_INET6) => {
                let mut b = [0u8; 16];
                m_copydata(m, offset_of!(Ip6Hdr, ip6_dst) as i32, &mut b);
                let mut sin6 = SockaddrIn6 {
                    sin6_len: size_of::<SockaddrIn6>() as u8,
                    sin6_family: AF_INET6,
                    sin6_addr: In6Addr::new(b),
                    ..SockaddrIn6::default()
                };
                in6_recoverscope(&mut sin6, &In6Addr::new(b));
                dst_address.set_sin6(&sin6);
            }
            _ => {
                crate::ipsec_dprintf!("ipsec_common_input", "unsupported protocol family {}", af);
                ipsec_istat(
                    sproto,
                    EspstatCounters::EspsNopf,
                    AhstatCounters::AhsNopf,
                    IpcompCounters::IpcompsNopf,
                );
                break 'drop;
            }
        }

        tdbp = gettdb(
            rtable_l2(m.m_pkthdr().ph_rtableid.get()),
            spi,
            &dst_address,
            sproto as u8,
        );
        let Some(t) = tdbp else {
            crate::ipsec_dprintf!(
                "ipsec_common_input",
                "could not find SA for packet to {}, spi {:08x}",
                ipsp_address(&dst_address),
                ntohl(spi)
            );
            ipsec_istat(
                sproto,
                EspstatCounters::EspsNotdb,
                AhstatCounters::AhsNotdb,
                IpcompCounters::IpcompsNotdb,
            );
            break 'drop;
        };

        if t.has_flags(TDBF_INVALID) {
            crate::ipsec_dprintf!(
                "ipsec_common_input",
                "attempted to use invalid SA {}/{:08x}/{}",
                ipsp_address(&dst_address),
                ntohl(spi),
                t.tdb_sproto.get()
            );
            ipsec_istat(
                sproto,
                EspstatCounters::EspsInvalid,
                AhstatCounters::AhsInvalid,
                IpcompCounters::IpcompsInvalid,
            );
            break 'drop;
        }

        if udpencap && !t.has_flags(TDBF_UDPENCAP) {
            crate::ipsec_dprintf!(
                "ipsec_common_input",
                "attempted to use non-udpencap SA {}/{:08x}/{}",
                ipsp_address(&dst_address),
                ntohl(spi),
                t.tdb_sproto.get()
            );
            espstat_inc(EspstatCounters::EspsUdpinval);
            break 'drop;
        }

        if !udpencap && t.has_flags(TDBF_UDPENCAP) {
            crate::ipsec_dprintf!(
                "ipsec_common_input",
                "attempted to use udpencap SA {}/{:08x}/{}",
                ipsp_address(&dst_address),
                ntohl(spi),
                t.tdb_sproto.get()
            );
            espstat_inc(EspstatCounters::EspsUdpneeded);
            break 'drop;
        }

        let Some(xf) = t.tdb_xform.get() else {
            crate::ipsec_dprintf!(
                "ipsec_common_input",
                "attempted to use uninitialized SA {}/{:08x}/{}",
                ipsp_address(&dst_address),
                ntohl(spi),
                t.tdb_sproto.get()
            );
            ipsec_istat(
                sproto,
                EspstatCounters::EspsNoxform,
                AhstatCounters::AhsNoxform,
                IpcompCounters::IpcompsNoxform,
            );
            break 'drop;
        };

        kernel_lock();
        // Register first use, setup expiration timer.
        if t.tdb_first_use.get() == 0 {
            t.tdb_first_use.set(gettime() as u64);
            if t.has_flags(TDBF_FIRSTUSE)
                && timeout_add_sec(&t.tdb_first_tmo, t.tdb_exp_first_use.get() as i32)
            {
                tdb_ref(Some(t));
            }
            if t.has_flags(TDBF_SOFT_FIRSTUSE)
                && timeout_add_sec(&t.tdb_sfirst_tmo, t.tdb_soft_first_use.get() as i32)
            {
                tdb_ref(Some(t));
            }
        }

        tdbstat_pkt(
            t,
            TdbCounters::TdbIpackets,
            TdbCounters::TdbIbytes,
            m.m_pkthdr().len.get() as u64,
        );

        // Call appropriate transform and return -- callback takes care of everything else.
        let prot = (xf.xf_input)(mp, t, skip, protoff, ns);
        if prot == IPPROTO_DONE {
            ipsecstat_inc(IpsecCounters::IpsecIdrops);
            tdbstat_inc(t, TdbCounters::TdbIdrops);
        }
        tdb_unref(Some(t));
        kernel_unlock();
        return prot;
    }
    // drop:
    m_freemp(mp);
    ipsecstat_inc(IpsecCounters::IpsecIdrops);
    if let Some(t) = tdbp {
        tdbstat_inc(t, TdbCounters::TdbIdrops);
    }
    tdb_unref(tdbp);
    IPPROTO_DONE
}

/// `ipsec_common_input_cb`: IPsec input callback, called by the transform callback. Takes
/// care of filtering and other sanity checks on the processed packet.
pub fn ipsec_common_input_cb(
    mp: &mut Option<&'static Mbuf>,
    tdbp: &'static Tdb,
    skip: i32,
    protoff: i32,
    _ns: Option<&mut Netstack>,
) -> i32 {
    let Some(mut m) = *mp else {
        return IPPROTO_DONE;
    };

    #[cfg(not(feature = "inet6"))]
    let _ = protoff;
    let af = tdbp.tdb_dst.get().sa_family();
    let sproto = i32::from(tdbp.tdb_sproto.get());
    let istat = |x, y, z| ipsec_istat(sproto, x, y, z);

    tdbp.tdb_last_used.set(gettime() as u64);

    'baddone: {
        let mut prot: u8 = 0;

        // Fix IPv4 header
        if af == AF_INET {
            if (m.m_len().get() as i32) < skip {
                *mp = m_pullup(m, skip);
                match *mp {
                    Some(mm) => m = mm,
                    None => {
                        crate::ipsec_dprintf!(
                            "ipsec_common_input_cb",
                            "processing failed for SA {}/{:08x}",
                            ipsp_address(&tdbp.tdb_dst.get()),
                            ntohl(tdbp.tdb_spi.get())
                        );
                        istat(
                            EspstatCounters::EspsHdrops,
                            AhstatCounters::AhsHdrops,
                            IpcompCounters::IpcompsHdrops,
                        );
                        break 'baddone;
                    }
                }
            }
            if m.m_pkthdr().len.get() > IP_MAXPACKET as i32 {
                istat(
                    EspstatCounters::EspsToobig,
                    AhstatCounters::AhsToobig,
                    IpcompCounters::IpcompsToobig,
                );
                break 'baddone;
            }

            let mut ip = mtod_ip(m);
            ip.ip_len = htons(m.m_pkthdr().len.get() as u16);
            mtod_ip_store(m, &ip);
            in_hdr_cksum_out(m, None);
            prot = ip.ip_p;
        }

        // Fix IPv6 header
        #[cfg(feature = "inet6")]
        if af == AF_INET6 {
            if (m.m_len().get() as usize) < size_of::<Ip6Hdr>() {
                *mp = m_pullup(m, size_of::<Ip6Hdr>() as i32);
                match *mp {
                    Some(mm) => m = mm,
                    None => {
                        crate::ipsec_dprintf!(
                            "ipsec_common_input_cb",
                            "processing failed for SA {}/{:08x}",
                            ipsp_address(&tdbp.tdb_dst.get()),
                            ntohl(tdbp.tdb_spi.get())
                        );
                        istat(
                            EspstatCounters::EspsHdrops,
                            AhstatCounters::AhsHdrops,
                            IpcompCounters::IpcompsHdrops,
                        );
                        break 'baddone;
                    }
                }
            }
            if m.m_pkthdr().len.get() as usize > IPV6_MAXPACKET + skip as usize {
                istat(
                    EspstatCounters::EspsToobig,
                    AhstatCounters::AhsToobig,
                    IpcompCounters::IpcompsToobig,
                );
                break 'baddone;
            }

            let mut ip6 = mtod_ip6(m);
            ip6.ip6_plen = htons((m.m_pkthdr().len.get() - skip) as u16);
            mtod_ip6_store(m, &ip6);

            // Save protocol
            let mut p = [0u8; 1];
            m_copydata(m, protoff, &mut p);
            prot = p[0];
        }

        // Fix TCP/UDP checksum of UDP encapsulated transport mode ESP packet. (RFC3948
        // 3.1.2)
        if (af == AF_INET || af == AF_INET6)
            && tdbp.has_flags(TDBF_UDPENCAP)
            && !tdbp.has_flags(TDBF_TUNNELING)
        {
            match i32::from(prot) {
                IPPROTO_UDP => {
                    if (m.m_pkthdr().len.get() as usize) < skip as usize + size_of::<Udphdr>() {
                        istat(
                            EspstatCounters::EspsHdrops,
                            AhstatCounters::AhsHdrops,
                            IpcompCounters::IpcompsHdrops,
                        );
                        break 'baddone;
                    }
                    let cksum: u16 = 0;
                    let _ = m_copyback(
                        m,
                        skip + offset_of!(Udphdr, uh_sum) as i32,
                        &cksum.to_ne_bytes(),
                        M_NOWAIT,
                    );
                    #[cfg(feature = "inet6")]
                    if af == AF_INET6 {
                        let cksum = in6_cksum(
                            m,
                            IPPROTO_UDP as u8,
                            skip as u32,
                            (m.m_pkthdr().len.get() - skip) as u32,
                        );
                        let _ = m_copyback(
                            m,
                            skip + offset_of!(Udphdr, uh_sum) as i32,
                            &cksum.to_ne_bytes(),
                            M_NOWAIT,
                        );
                    }
                }
                IPPROTO_TCP => {
                    if (m.m_pkthdr().len.get() as usize) < skip as usize + SIZEOF_TCPHDR {
                        istat(
                            EspstatCounters::EspsHdrops,
                            AhstatCounters::AhsHdrops,
                            IpcompCounters::IpcompsHdrops,
                        );
                        break 'baddone;
                    }
                    let mut cksum: u16 = 0;
                    let _ = m_copyback(
                        m,
                        skip + TH_SUM_OFFSET as i32,
                        &cksum.to_ne_bytes(),
                        M_NOWAIT,
                    );
                    if af == AF_INET {
                        cksum =
                            in4_cksum(m, IPPROTO_TCP as u8, skip, m.m_pkthdr().len.get() - skip);
                    }
                    #[cfg(feature = "inet6")]
                    if af == AF_INET6 {
                        cksum = in6_cksum(
                            m,
                            IPPROTO_TCP as u8,
                            skip as u32,
                            (m.m_pkthdr().len.get() - skip) as u32,
                        );
                    }
                    let _ = m_copyback(
                        m,
                        skip + TH_SUM_OFFSET as i32,
                        &cksum.to_ne_bytes(),
                        M_NOWAIT,
                    );
                }
                _ => {}
            }
        }

        // Record what we've done to the packet (under what SA it was processed).
        if sproto != IPPROTO_IPCOMP {
            let Some(mtag) = m_tag_get(
                PACKET_TAG_IPSEC_IN_DONE,
                size_of::<TdbIdent>() as i32,
                M_NOWAIT,
            ) else {
                crate::ipsec_dprintf!("ipsec_common_input_cb", "failed to get tag");
                istat(
                    EspstatCounters::EspsHdrops,
                    AhstatCounters::AhsHdrops,
                    IpcompCounters::IpcompsHdrops,
                );
                break 'baddone;
            };

            // SAFETY: the tag was allocated with `size_of::<TdbIdent>()` bytes of data.
            unsafe { TdbIdent::of(tdbp).write(mtag.data()) };

            m_tag_prepend(m, mtag);
        }

        match sproto {
            IPPROTO_ESP => {
                // Packet is confidential ?
                if tdbp.tdb_encalgxform.get().is_some() {
                    m.m_flags().set(m.m_flags().get() | M_CONF);
                }

                // Check if we had authenticated ESP.
                if tdbp.tdb_authalgxform.get().is_some() {
                    m.m_flags().set(m.m_flags().get() | M_AUTH);
                }
            }
            IPPROTO_AH => m.m_flags().set(m.m_flags().get() | M_AUTH),
            IPPROTO_IPCOMP => m.m_flags().set(m.m_flags().get() | M_COMP),
            _ => panic(format_args!(
                "ipsec_common_input_cb: unknown/unsupported security protocol {sproto}"
            )),
        }

        // Add pf tag if requested.
        pf_tag_packet(m, i32::from(tdbp.tdb_tag.get()), -1);
        pf_pkt_addr_changed(m);
        if tdbp.tdb_rdomain.get() != tdbp.tdb_rdomain_post.get() {
            m.m_pkthdr().ph_rtableid.set(tdbp.tdb_rdomain_post.get());
        }

        if tdbp.has_flags(TDBF_TUNNELING) {
            m.m_flags().set(m.m_flags().get() | M_TUNNEL);
        }

        ipsecstat_add(
            IpsecCounters::IpsecIdecompbytes,
            m.m_pkthdr().len.get() as u64,
        );
        tdbstat_add(
            tdbp,
            TdbCounters::TdbIdecompbytes,
            m.m_pkthdr().len.get() as u64,
        );

        if let Some(encif) = enc_getif(tdbp.tdb_rdomain_post.get(), tdbp.tdb_tap.get()) {
            encif.if_ipackets().set(encif.if_ipackets().get() + 1);
            encif
                .if_ibytes()
                .set(encif.if_ibytes().get() + m.m_pkthdr().len.get() as u64);

            if sproto != IPPROTO_IPCOMP {
                // XXX This conflicts with the scoped nature of IPv6
                m.m_pkthdr().ph_ifidx.set(encif.if_index.get());
            }
            let if_bpf = &encif.if_bpf;
            if if_bpf.is_set() {
                let hdr = Enchdr {
                    af: u32::from(af).to_be(),
                    spi: tdbp.tdb_spi.get(),
                    flags: u32::from(m.m_flags().get() & (M_AUTH | M_CONF)).to_be(),
                };

                let _ = bpf_mtap_hdr(if_bpf, &hdr.to_bytes(), m, BPF_DIRECTION_IN);
            }
        }

        if tdbp.has_flags(TDBF_IFACE) {
            // NSEC > 0: sec_input of a tunnel mode packet on its sec(4) interface; not
            // configured.
            break 'baddone;
        }

        // The ip_deliver() shortcut avoids running through ip_input() with the same IP
        // header twice. Packets in transport mode have to be be passed to pf explicitly. In
        // tunnel mode the inner IP header will run through ip_input() and pf anyway.
        if !tdbp.has_flags(TDBF_TUNNELING) {
            // This is the enc0 interface unless for ipcomp.
            let Some(ifp) = if_get(m.m_pkthdr().ph_ifidx.get()) else {
                break 'baddone;
            };
            if pf_test(af, PF_IN, ifp, mp) != PF_PASS {
                if_put(Some(ifp));
                break 'baddone;
            }
            if_put(Some(ifp));
            if mp.is_none() {
                return IPPROTO_DONE;
            }
        }

        // Return to the appropriate protocol handler in deliver loop.
        return i32::from(prot);
    }
    // baddone:
    m_freemp(mp);
    IPPROTO_DONE
}

/// `ipsec_sysctl`: `net.inet.ip.ipsec-*` and `net.inet.ip.encdebug`.
pub fn ipsec_sysctl(
    name: &[i32],
    oldp: usize,
    oldlenp: &mut usize,
    newp: usize,
    newlen: usize,
) -> Result<(), Errno> {
    let Some(&name0) = name.first() else {
        return Err(Errno::ENOTDIR);
    };
    match name0 {
        IPCTL_IPSEC_ENC_ALGORITHM | IPCTL_IPSEC_AUTH_ALGORITHM | IPCTL_IPSEC_IPCOMP_ALGORITHM => {
            ipsec_sysctl_algorithm(name0, oldp, oldlenp, newp, newlen)
        }
        IPCTL_IPSEC_STATS => ipsec_sysctl_ipsecstat(oldp, oldlenp, newp),
        _ => sysctl_bounded_arr(&IPSECCTL_VARS, name, oldp, oldlenp, newp, newlen),
    }
}

/// `ipsec_sysctl_algorithm`: the default cipher, authenticator or compressor, by name.
fn ipsec_sysctl_algorithm(
    name: i32,
    oldp: usize,
    oldlenp: &mut usize,
    newp: usize,
    newlen: usize,
) -> Result<(), Errno> {
    let mut buf = [0u8; 20];

    let (algs, var): (&[IpsecSysctlAlgorithm], &AtomicI32) = match name {
        IPCTL_IPSEC_ENC_ALGORITHM => (&IPSEC_SYSCTL_ENC_ALGS, &IPSEC_DEF_ENC),
        IPCTL_IPSEC_AUTH_ALGORITHM => (&IPSEC_SYSCTL_AUTH_ALGS, &IPSEC_DEF_AUTH),
        IPCTL_IPSEC_IPCOMP_ALGORITHM => (&IPSEC_SYSCTL_COMP_ALGS, &IPSEC_DEF_COMP),
        _ => return Err(Errno::EOPNOTSUPP),
    };

    let oldval = var.load(Ordering::Relaxed);

    let p = algs.iter().find(|p| p.val == oldval);
    kassert!(p.is_some());
    if let Some(p) = p {
        strlcpy(&mut buf, p.name);
    }

    sysctl_tstring(oldp, oldlenp, newp, newlen, &mut buf)?;

    if newp != 0 {
        let buflen = strnlen(&buf, buf.len());
        if buflen == 0 {
            return Err(Errno::EINVAL);
        }

        let Some(p) = algs.iter().find(|p| strncasecmp(&buf, p.name, buflen) == 0) else {
            return Err(Errno::EINVAL);
        };

        if p.val != oldval {
            var.store(p.val, Ordering::Relaxed);
        }
    }

    Ok(())
}

/// The counters of `c` as the bytes of their C structure.
fn counters_bytes<const N: usize>(c: &[AtomicU64; N], bytes: &mut [u8]) {
    for (i, c) in c.iter().enumerate() {
        bytes[i * 8..i * 8 + 8].copy_from_slice(&c.load(Ordering::Relaxed).to_ne_bytes());
    }
}

/// `esp_sysctl`: `net.inet.esp`.
pub fn esp_sysctl(
    name: &[i32],
    oldp: usize,
    oldlenp: &mut usize,
    newp: usize,
    newlen: usize,
) -> Result<(), Errno> {
    // All sysctl names at this level are terminal.
    let [name0] = name else {
        return Err(Errno::ENOTDIR);
    };

    match *name0 {
        ESPCTL_STATS => esp_sysctl_espstat(oldp, oldlenp, newp),
        _ => sysctl_bounded_arr(&ESPCTL_VARS, name, oldp, oldlenp, newp, newlen),
    }
}

/// `esp_sysctl_espstat`.
fn esp_sysctl_espstat(oldp: usize, oldlenp: &mut usize, newp: usize) -> Result<(), Errno> {
    let mut bytes = [0u8; ESPS_NCOUNTERS * 8];
    counters_bytes(&ESPCOUNTERS, &mut bytes);
    sysctl_rdstruct(oldp, oldlenp, newp, &bytes)
}

/// `ah_sysctl`: `net.inet.ah`.
pub fn ah_sysctl(
    name: &[i32],
    oldp: usize,
    oldlenp: &mut usize,
    newp: usize,
    newlen: usize,
) -> Result<(), Errno> {
    // All sysctl names at this level are terminal.
    let [name0] = name else {
        return Err(Errno::ENOTDIR);
    };

    match *name0 {
        AHCTL_STATS => ah_sysctl_ahstat(oldp, oldlenp, newp),
        _ => sysctl_bounded_arr(&AHCTL_VARS, name, oldp, oldlenp, newp, newlen),
    }
}

/// `ah_sysctl_ahstat`.
fn ah_sysctl_ahstat(oldp: usize, oldlenp: &mut usize, newp: usize) -> Result<(), Errno> {
    let mut bytes = [0u8; AHS_NCOUNTERS * 8];
    counters_bytes(&AHCOUNTERS, &mut bytes);
    sysctl_rdstruct(oldp, oldlenp, newp, &bytes)
}

/// `ipcomp_sysctl`: `net.inet.ipcomp`.
pub fn ipcomp_sysctl(
    name: &[i32],
    oldp: usize,
    oldlenp: &mut usize,
    newp: usize,
    newlen: usize,
) -> Result<(), Errno> {
    // All sysctl names at this level are terminal.
    let [name0] = name else {
        return Err(Errno::ENOTDIR);
    };

    match *name0 {
        IPCOMPCTL_STATS => ipcomp_sysctl_ipcompstat(oldp, oldlenp, newp),
        _ => sysctl_bounded_arr(&IPCOMPCTL_VARS, name, oldp, oldlenp, newp, newlen),
    }
}

/// `ipcomp_sysctl_ipcompstat`.
fn ipcomp_sysctl_ipcompstat(oldp: usize, oldlenp: &mut usize, newp: usize) -> Result<(), Errno> {
    let mut bytes = [0u8; IPCOMPS_NCOUNTERS * 8];
    counters_bytes(&IPCOMPCOUNTERS, &mut bytes);
    sysctl_rdstruct(oldp, oldlenp, newp, &bytes)
}

/// `ipsec_sysctl_ipsecstat`.
fn ipsec_sysctl_ipsecstat(oldp: usize, oldlenp: &mut usize, newp: usize) -> Result<(), Errno> {
    let mut bytes = [0u8; IPSEC_NCOUNTERS * 8];
    counters_bytes(&IPSECCOUNTERS, &mut bytes);
    sysctl_rdstruct(oldp, oldlenp, newp, &bytes)
}

/// `ipsec_input_disabled`: a disabled protocol's packets go to raw sockets.
pub fn ipsec_input_disabled(
    mp: &mut Option<&'static Mbuf>,
    offp: &mut i32,
    proto: i32,
    af: i32,
    ns: Option<&mut Netstack>,
) -> i32 {
    match af {
        x if x == i32::from(AF_INET) => rip_input(mp, offp, proto, af, ns),
        #[cfg(feature = "inet6")]
        x if x == i32::from(AF_INET6) => rip6_input(mp, offp, proto, af, ns),
        _ => unhandled_af(af),
    }
}

/// `rip_input(mp, offp, proto, af)` of a parked packet: the kernel's raw IP input (N6.6b1),
/// the packet unparked for it and what it hands back parked again, under the caller's net
/// lock (its proof made by check, `net_held`).
fn rip_input(
    mp: &mut Option<&'static Mbuf>,
    offp: &mut i32,
    proto: i32,
    af: i32,
    ns: Option<&mut Netstack>,
) -> i32 {
    let mut m = mp.take().map(unpark);
    let nxt = kernel::netinet::raw_ip::rip_input::<BsdProcGlue>(
        &mut m,
        offp,
        proto,
        af,
        ns,
        net_held("rip_input").net(),
    );
    *mp = m.map(park);
    nxt
}

/// `rip6_input(mp, offp, proto, af)` of a parked packet: the kernel's raw IPv6 input
/// (N6.6b1), as [`rip_input`].
#[cfg(feature = "inet6")]
fn rip6_input(
    mp: &mut Option<&'static Mbuf>,
    offp: &mut i32,
    proto: i32,
    af: i32,
    ns: Option<&mut Netstack>,
) -> i32 {
    let mut m = mp.take().map(unpark);
    let nxt = kernel::netinet6::raw_ip6::rip6_input::<BsdProcGlue>(
        &mut m,
        offp,
        proto,
        af,
        ns,
        net_held("rip6_input").net(),
    );
    *mp = m.map(park);
    nxt
}

/// `(*mp)->m_pkthdr.pf.flags & PF_TAG_DIVERTED`: pf(4) diverted the packet to a socket.
fn pf_diverted(mp: &Option<&'static Mbuf>) -> bool {
    mp.is_some_and(|m| m.m_pkthdr().pf.flags.get() & PF_TAG_DIVERTED != 0)
}

/// `ah46_input`: the protocol switch's AH input.
pub fn ah46_input(
    mp: &mut Option<&'static Mbuf>,
    offp: &mut i32,
    proto: i32,
    af: i32,
    ns: Option<&mut Netstack>,
) -> i32 {
    if pf_diverted(mp) || AH_ENABLE.load(Ordering::Relaxed) == 0 {
        return ipsec_input_disabled(mp, offp, proto, af, ns);
    }

    let Some(m) = *mp else {
        return IPPROTO_DONE;
    };
    let protoff = ipsec_protoff(m, *offp, af);
    if protoff < 0 {
        crate::ipsec_dprintf!("ah46_input", "bad packet header chain");
        ahstat_inc(AhstatCounters::AhsHdrops);
        m_freemp(mp);
        return IPPROTO_DONE;
    }

    ipsec_common_input(mp, *offp, protoff, af, proto, false, ns)
}

/// `ah4_ctlinput`: ICMP feedback for AH.
///
/// # Safety
///
/// `pr_ctlinput`'s contract: `sa` is a socket address of its `sa_len`; `v` is NULL or the IP
/// header returned in an ICMP message, readable with what follows it (see
/// `ipsec_common_ctlinput`).
pub unsafe fn ah4_ctlinput(cmd: i32, sa: *const Sockaddr, rdomain: u32, v: *mut c_void) {
    // SAFETY: the caller's contract.
    let (family, len) = unsafe { ((*sa).sa_family, (*sa).sa_len) };
    if family != AF_INET || usize::from(len) != size_of::<SockaddrIn>() {
        return;
    }

    // SAFETY: the caller's contract.
    unsafe { ipsec_common_ctlinput(rdomain, cmd, sa, v, IPPROTO_AH) };
}

/// `esp46_input`: the protocol switch's ESP input.
pub fn esp46_input(
    mp: &mut Option<&'static Mbuf>,
    offp: &mut i32,
    proto: i32,
    af: i32,
    ns: Option<&mut Netstack>,
) -> i32 {
    if pf_diverted(mp) || ESP_ENABLE.load(Ordering::Relaxed) == 0 {
        return ipsec_input_disabled(mp, offp, proto, af, ns);
    }

    let Some(m) = *mp else {
        return IPPROTO_DONE;
    };
    let protoff = ipsec_protoff(m, *offp, af);
    if protoff < 0 {
        crate::ipsec_dprintf!("esp46_input", "bad packet header chain");
        espstat_inc(EspstatCounters::EspsHdrops);
        m_freemp(mp);
        return IPPROTO_DONE;
    }

    ipsec_common_input(mp, *offp, protoff, af, proto, false, ns)
}

/// `ipcomp46_input`: IPv4 IPCOMP wrapper.
pub fn ipcomp46_input(
    mp: &mut Option<&'static Mbuf>,
    offp: &mut i32,
    proto: i32,
    af: i32,
    ns: Option<&mut Netstack>,
) -> i32 {
    if pf_diverted(mp) || IPCOMP_ENABLE.load(Ordering::Relaxed) == 0 {
        return ipsec_input_disabled(mp, offp, proto, af, ns);
    }

    let Some(m) = *mp else {
        return IPPROTO_DONE;
    };
    let protoff = ipsec_protoff(m, *offp, af);
    if protoff < 0 {
        crate::ipsec_dprintf!("ipcomp46_input", "bad packet header chain");
        ipcompstat_inc(IpcompCounters::IpcompsHdrops);
        m_freemp(mp);
        return IPPROTO_DONE;
    }

    ipsec_common_input(mp, *offp, protoff, af, proto, false, ns)
}

/// `ipsec_set_mtu`: stores the path MTU `mtu`, less each SA's overhead, in the TDB and the
/// ones bundled before it.
pub fn ipsec_set_mtu(tdbp: Option<&'static Tdb>, mtu: u32) {
    net_assert_locked("ipsec_set_mtu");

    let mut mtu = mtu;
    // Walk the chain backwards to the first tdb
    let mut tdbp = tdbp;
    while let Some(t) = tdbp {
        if t.has_flags(TDBF_INVALID) {
            return;
        }
        let adjust = crate::netinet::ipsec_output::ipsec_hdrsz(t);
        if adjust == -1 {
            return;
        }

        mtu = mtu.wrapping_sub(adjust as u32);

        // Store adjusted MTU in tdb
        t.tdb_mtu.set(mtu);
        t.tdb_mtutimeout
            .set(gettime() as u64 + IP_MTUDISC_TIMEOUT.load(Ordering::Relaxed) as u64);
        crate::ipsec_dprintf!(
            "ipsec_set_mtu",
            "spi {:08x} mtu {} adjust {}",
            ntohl(t.tdb_spi.get()),
            t.tdb_mtu.get(),
            adjust
        );
        tdbp = t.tdb_inext.get();
    }
}

/// `offsetof(struct icmp, icmp_ip)`: where the returned IP header starts in an ICMP message.
const ICMP_IP_OFFSET: usize = 8;
/// `offsetof(struct icmp, icmp_nextmtu)`.
const ICMP_NEXTMTU_OFFSET: usize = 6;

/// The `icmp_nextmtu` of the ICMP message whose returned IP header is at `ip`.
///
/// # Safety
///
/// `ip` points at the `icmp_ip` member of an ICMP message in readable memory.
unsafe fn icmp_nextmtu(ip: *const u8) -> u16 {
    // SAFETY: the caller's contract: the message's start is `ICMP_IP_OFFSET` bytes before.
    unsafe {
        let icp = ip.sub(ICMP_IP_OFFSET);
        ntohs(ptr::read_unaligned(
            icp.add(ICMP_NEXTMTU_OFFSET).cast::<u16>(),
        ))
    }
}

/// `ipsec_common_ctlinput`: a "fragmentation needed" for an IPsec packet lowers the MTU of
/// the SA it went out through.
///
/// # Safety
///
/// `v` is NULL or the `icmp_ip` of an ICMP message, readable for the IP header, its options
/// and the 4 bytes of the SPI after them.
unsafe fn ipsec_common_ctlinput(
    rdomain: u32,
    cmd: i32,
    _sa: *const Sockaddr,
    v: *mut c_void,
    proto: i32,
) {
    if v.is_null() || cmd != PRC_MSGSIZE || ip_mtudisc.load(Ordering::Relaxed) == 0 {
        return;
    }
    // SAFETY: the caller's contract.
    let ip: Ip = unsafe { ptr::read_unaligned(v.cast::<Ip>()) };
    if ip.ip_v() != 4 {
        return;
    }

    let hlen = usize::from(ip.ip_hl()) << 2;

    // Find the right MTU.
    // SAFETY: the caller's contract.
    let mtu = u32::from(unsafe { icmp_nextmtu(v.cast::<u8>()) });

    // Ignore the packet, if we do not receive a MTU or the MTU is too small to be
    // acceptable.
    if mtu < 296 {
        return;
    }

    let dst = SockaddrUnion::from_sin(&SockaddrIn {
        sin_family: AF_INET,
        sin_len: size_of::<SockaddrIn>() as u8,
        sin_addr: ip.ip_dst,
        ..SockaddrIn::default()
    });

    // SAFETY: the caller's contract: the SPI follows the returned header.
    let spi = unsafe { ptr::read_unaligned(v.cast::<u8>().add(hlen).cast::<u32>()) };

    let tdbp = gettdb_rev(rdomain, spi, &dst, proto as u8);
    ipsec_set_mtu(tdbp, mtu);
    tdb_unref(tdbp);
}

/// `udpencap_ctlinput`: the same for ESP in UDP: every UDP-encapsulated SA between the two
/// addresses. `icmp` is the ICMP message from its type byte (the kernel's `CtlArg::Ip`
/// bytes, through the `Ipsec` leg since N6.6b0): its `icmp_nextmtu` and the IP header it
/// returns are read from it, each length checked (the C reads them through `v` and the
/// message before it); a message too short for them changes nothing (`icmp_input` hands on
/// none such).
pub fn udpencap_ctlinput(rdomain: u32, icmp: &[u8]) {
    net_assert_locked("udpencap_ctlinput");

    let Some(ip) = hal::mem::pod::at::<Ip>(icmp, ICMP_IP_OFFSET) else {
        return;
    };
    let Some(&[hi, lo]) = icmp.get(ICMP_NEXTMTU_OFFSET..ICMP_NEXTMTU_OFFSET + 2) else {
        return;
    };
    let mtu = u32::from(ntohs(u16::from_ne_bytes([hi, lo])));

    // Ignore the packet, if we do not receive a MTU or the MTU is too small to be
    // acceptable.
    if mtu < 296 {
        return;
    }

    let su_dst = SockaddrUnion::from_sin(&SockaddrIn {
        sin_family: AF_INET,
        sin_len: size_of::<SockaddrIn>() as u8,
        sin_addr: ip.ip_dst,
        ..SockaddrIn::default()
    });
    let su_src = SockaddrUnion::from_sin(&SockaddrIn {
        sin_family: AF_INET,
        sin_len: size_of::<SockaddrIn>() as u8,
        sin_addr: ip.ip_src,
        ..SockaddrIn::default()
    });

    let first = gettdbbysrcdst_rev(rdomain, 0, &su_src, &su_dst, IPPROTO_ESP as u8);

    mtx_enter(&TDB_SADB_MTX);
    let mut tdbp = first;
    while let Some(t) = tdbp {
        let ds = su_dst.sa_bytes().len();
        let ss = su_src.sa_bytes().len();
        if i32::from(t.tdb_sproto.get()) == IPPROTO_ESP
            && t.tdb_flags.get() & (TDBF_INVALID | TDBF_UDPENCAP) == TDBF_UDPENCAP
            && t.tdb_dst.get().as_bytes()[..ds] == su_dst.as_bytes()[..ds]
            && t.tdb_src.get().as_bytes()[..ss] == su_src.as_bytes()[..ss]
        {
            ipsec_set_mtu(Some(t), mtu);
        }
        tdbp = t.tdb_snext.get();
    }
    mtx_leave(&TDB_SADB_MTX);
    tdb_unref(first);
}

/// `esp4_ctlinput`: ICMP feedback for ESP.
///
/// # Safety
///
/// As for [`ah4_ctlinput`].
pub unsafe fn esp4_ctlinput(cmd: i32, sa: *const Sockaddr, rdomain: u32, v: *mut c_void) {
    // SAFETY: the caller's contract.
    let (family, len) = unsafe { ((*sa).sa_family, (*sa).sa_len) };
    if family != AF_INET || usize::from(len) != size_of::<SockaddrIn>() {
        return;
    }

    // SAFETY: the caller's contract.
    unsafe { ipsec_common_ctlinput(rdomain, cmd, sa, v, IPPROTO_ESP) };
}

/// `ipsec_protoff`: find the offset of the next protocol field in the previous header.
pub fn ipsec_protoff(m: &Mbuf, off: i32, af: i32) -> i32 {
    match af {
        x if x == i32::from(AF_INET) => offset_of!(Ip, ip_p) as i32,
        #[cfg(feature = "inet6")]
        x if x == i32::from(AF_INET6) => ipsec_protoff6(m, off),
        _ => {
            let _ = (m, off);
            unhandled_af(af)
        }
    }
}

/// The `AF_INET6` half of `ipsec_protoff`: chase down the header chain.
#[cfg(feature = "inet6")]
fn ipsec_protoff6(m: &Mbuf, off: i32) -> i32 {
    if (off as usize) < size_of::<Ip6Hdr>() {
        return -1;
    }

    if off as usize == size_of::<Ip6Hdr>() {
        return offset_of!(Ip6Hdr, ip6_nxt) as i32;
    }

    // Chase down the header chain...
    let mut protoff = size_of::<Ip6Hdr>() as i32;
    let mut nxt = i32::from(mtod_ip6(m).ip6_nxt);
    let mut l: i32 = 0;

    loop {
        protoff += l;
        let mut b = [0u8; size_of::<Ip6Ext>()];
        m_copydata(m, protoff, &mut b);
        let ip6e = Ip6Ext {
            ip6e_nxt: b[offset_of!(Ip6Ext, ip6e_nxt)],
            ip6e_len: b[offset_of!(Ip6Ext, ip6e_len)],
        };

        if nxt == IPPROTO_AH {
            l = (i32::from(ip6e.ip6e_len) + 2) << 2;
        } else {
            l = (i32::from(ip6e.ip6e_len) + 1) << 3;
        }
        #[cfg(feature = "diagnostic")]
        if l <= 0 {
            panic(format_args!("ipsec_protoff: l went zero or negative"));
        }

        nxt = i32::from(ip6e.ip6e_nxt);
        if protoff + l >= off {
            break;
        }
    }

    // Malformed packet check
    if protoff + l != off {
        return -1;
    }

    protoff + offset_of!(Ip6Ext, ip6e_nxt) as i32
}

/// The SA an `IPSEC_IN_DONE` tag of `m` names (the inner-most one), with a reference.
fn tagged_tdb(m: &Mbuf) -> Option<&'static Tdb> {
    let mtag = m_tag_find(m, PACKET_TAG_IPSEC_IN_DONE, None)?;
    // SAFETY: `IPSEC_IN_DONE` tags carry a `struct tdb_ident` (`ipsec_common_input_cb`).
    let tdbi = unsafe { TdbIdent::read(mtag.data()) };
    gettdb(tdbi.rdomain, tdbi.spi, &tdbi.dst, tdbi.proto)
}

/// The `#ifdef IPSEC` block of `tcp_input` (the kernel's `Ipsec` leg, N6.6a0; `udp_input`'s
/// is [`ipsec_input_check_flow`], N6.6b0): the inbound policy check of a segment against the inner-most IPsec SA it went
/// through and the socket's levels (`seclevel`, `None` without a pcb); the caller checks
/// `ipsec_in_use` first.
pub fn ipsec_input_check(
    m: &Mbuf,
    hlen: i32,
    af: i32,
    seclevel: Option<&crate::netinet::ip_ipsp::IpsecLevel>,
) -> Result<(), SpdError> {
    let tdb = tagged_tdb(m);
    let error = ipsp_spd_lookup(m, af, hlen, IPSP_DIRECTION_IN, tdb, seclevel, None, None);
    tdb_unref(tdb);

    error
}

/// `udp_input`'s `#ifdef IPSEC` block (the kernel's `Ipsec::spd_check_in_flow` leg,
/// N6.6b0): [`ipsec_input_check`]'s lookup, then the flow id of the SA the tag names
/// (`tdb->tdb_ids->id_flow`; 0 without an SA or ids), read before the lookup's `tdb_unref`;
/// the caller checks `ipsec_in_use` first.
pub fn ipsec_input_check_flow(
    m: &Mbuf,
    hlen: i32,
    af: i32,
    seclevel: Option<&crate::netinet::ip_ipsp::IpsecLevel>,
) -> Result<u32, SpdError> {
    let tdb = tagged_tdb(m);
    if let Err(e) = ipsp_spd_lookup(m, af, hlen, IPSP_DIRECTION_IN, tdb, seclevel, None, None) {
        tdb_unref(tdb);
        return Err(e);
    }
    // create ipsec options, id is not modified after creation
    let flow = tdb
        .and_then(|t| t.tdb_ids.get())
        .map_or(0, |ids| ids.id_flow.get());
    tdb_unref(tdb);
    Ok(flow)
}

/// `ipsec_forward_check`: IPsec policy check for forwarded packets. Look at inner-most IPsec
/// SA used.
pub fn ipsec_forward_check(m: &Mbuf, hlen: i32, af: i32) -> Result<(), SpdError> {
    let tdb = tagged_tdb(m);
    let error = ipsp_spd_lookup(m, af, hlen, IPSP_DIRECTION_IN, tdb, None, None, None);
    tdb_unref(tdb);

    error
}

/// `ipsec_local_check`: the inbound policy check of a packet delivered locally.
pub fn ipsec_local_check(m: &Mbuf, hlen: i32, proto: i32, af: i32) -> Result<(), SpdError> {
    // If it's a protected packet for us, skip the policy check. That's because we really
    // only care about the properties of the protected packet, and not the intermediate
    // versions. While this is not the most paranoid setting, it allows some flexibility in
    // handling nested tunnels (in setting up the policies).
    if proto == IPPROTO_ESP || proto == IPPROTO_AH || proto == IPPROTO_IPCOMP {
        return Ok(());
    }

    // If the protected packet was tunneled, then we need to verify the protected packet's
    // information, not the external headers. Thus, skip the policy lookup for the external
    // packet, and keep the IPsec information linked on the packet header (the encapsulation
    // routines know how to deal with that).
    if proto == IPPROTO_IPV4 || proto == IPPROTO_IPV6 {
        return Ok(());
    }

    // When processing IPv6 header chains, do not look at the outer header. The inner
    // protocol is relevant and will be checked by the local delivery loop later.
    if af == i32::from(AF_INET6)
        && (proto == IPPROTO_DSTOPTS || proto == IPPROTO_ROUTING || proto == IPPROTO_FRAGMENT)
    {
        return Ok(());
    }

    // If the protected packet is TCP or UDP, we'll do the policy check in the respective
    // input routine, so we can check for bypass sockets.
    if proto == IPPROTO_TCP || proto == IPPROTO_UDP {
        return Ok(());
    }

    // IPsec policy check for local-delivery packets. Look at the inner-most SA that protected
    // the packet. This is in fact a bit too restrictive (it could end up causing packets to
    // be dropped that semantically follow the policy, e.g., in certain SA-bundle
    // configurations); but the alternative is very complicated (and requires keeping track
    // of what kinds of tunneling headers have been seen in-between the IPsec headers), and I
    // don't think we lose much functionality that's needed in the real world (who uses
    // bundles anyway ?).
    let tdb = tagged_tdb(m);
    let error = ipsp_spd_lookup(m, af, hlen, IPSP_DIRECTION_IN, tdb, None, None, None);
    tdb_unref(tdb);

    error
}

// LP64 sizes of the C structures the statistics are copied out as.
const _: () = {
    assert!(size_of::<crate::netinet::ip_esp::Espstat>() == ESPS_NCOUNTERS * 8);
    assert!(size_of::<crate::netinet::ip_ah::Ahstat>() == AHS_NCOUNTERS * 8);
    assert!(size_of::<crate::netinet::ip_ipcomp::Ipcompstat>() == IPCOMPS_NCOUNTERS * 8);
    assert!(size_of::<crate::netinet::ip_ipsp::Ipsecstat>() == IPSEC_NCOUNTERS * 8);
};
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
#[cfg(feature = "inet6")]
mod tests {
    // Host tests for the IPv6 parts of `ipsec_input.c`: `ipsec_protoff` finds the next-header
    // field that precedes the IPsec header in an IPv6 extension header chain, and
    // `ipsec_local_check` leaves IPv6 option headers to the local delivery loop.

    use std::sync::MutexGuard;
    use std::vec;
    use std::vec::Vec;

    use super::*;
    use crate::kern::uipc_mbuf::m_freem;
    use crate::net::if_::tests::test_packet;
    use crate::netinet::in_::IPPROTO_HOPOPTS;

    fn setup() -> MutexGuard<'static, ()> {
        crate::kern::uipc_mbuf::tests::setup()
    }

    /// An IPv6 header, then `exts` (extension headers as bytes), then 16 bytes of payload.
    fn packet(nxt: u8, exts: &[u8]) -> &'static Mbuf {
        let mut p = vec![0x60, 0, 0, 0];
        p.extend_from_slice(&((exts.len() + 16) as u16).to_be_bytes());
        p.extend_from_slice(&[nxt, 64]);
        p.extend_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        p.extend_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        p.extend_from_slice(exts);
        p.extend_from_slice(&[0; 16]);
        test_packet(&p)
    }

    #[test]
    fn the_next_header_field_of_an_ipv6_packet_is_found() {
        let _g = setup();
        let af = i32::from(AF_INET6);

        // IPv4: ip_p.
        assert_eq!(ipsec_protoff(packet(0, &[]), 20, i32::from(AF_INET)), 9);

        // The IPsec header follows the IPv6 header: ip6_nxt.
        let m = packet(IPPROTO_ESP as u8, &[]);
        assert_eq!(ipsec_protoff(m, 40, af), 6);

        // Less than an IPv6 header before it cannot be a packet.
        assert_eq!(ipsec_protoff(m, 39, af), -1);

        // After a hop-by-hop options header (8 bytes): its next header field, at 40.
        let hbh = [IPPROTO_ESP as u8, 0, 1, 4, 0, 0, 0, 0];
        let m = packet(IPPROTO_HOPOPTS as u8, &hbh);
        assert_eq!(ipsec_protoff(m, 48, af), 40);

        // After a hop-by-hop (8 bytes) and a destination options header (16 bytes).
        let mut chain = vec![IPPROTO_DSTOPTS as u8, 0, 1, 4, 0, 0, 0, 0];
        chain.extend_from_slice(&[
            IPPROTO_ESP as u8,
            1,
            1,
            12,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
        ]);
        let m = packet(IPPROTO_HOPOPTS as u8, &chain);
        assert_eq!(
            ipsec_protoff(m, 64, af),
            48,
            "the destination options' next header"
        );

        // An offset that falls inside a header is a malformed chain.
        let m = packet(IPPROTO_HOPOPTS as u8, &hbh);
        assert_eq!(ipsec_protoff(m, 44, af), -1);
        assert_eq!(ipsec_protoff(m, 52, af), -1);
    }

    #[test]
    fn ipv6_option_headers_are_not_policy_checked_on_their_own() {
        let _g = setup();
        let m = packet(
            IPPROTO_HOPOPTS as u8,
            &[IPPROTO_UDP as u8, 0, 1, 4, 0, 0, 0, 0],
        );
        let af = i32::from(AF_INET6);
        // Destination options, routing and fragment headers are left to the delivery loop, as
        // are tunnelled and IPsec packets and the transport protocols that check their own.
        for proto in [
            IPPROTO_DSTOPTS,
            IPPROTO_ROUTING,
            IPPROTO_FRAGMENT,
            IPPROTO_ESP,
            IPPROTO_AH,
            IPPROTO_IPCOMP,
            IPPROTO_IPV4,
            IPPROTO_IPV6,
            IPPROTO_TCP,
            IPPROTO_UDP,
        ] {
            assert_eq!(ipsec_local_check(m, 40, proto, af), Ok(()), "proto {proto}");
        }
        m_freem(Some(m));
    }

    /// The kernel's `ipsec_protoff` (`kernel::netinet::ipsec_input`, unwired until N8.7)
    /// against this one: random chains, every offset a caller may ask for. But for a fragment
    /// header, whose reserved byte this one takes for a length (docs/OPENBSD_BUGS.md, row 950).
    #[test]
    fn the_kernel_s_protoff_does_the_same() {
        let _g = setup();
        let mut x = 0x0ff5_e7u64;
        let mut rnd = |n: u64| {
            x = x.wrapping_mul(0x5851_f42d_4c95_7f2d).wrapping_add(0x1405);
            (x >> 33) % n
        };
        let mut found = 0;
        for _ in 0..1000 {
            let kinds = [
                IPPROTO_HOPOPTS as u8,
                IPPROTO_DSTOPTS as u8,
                IPPROTO_AH as u8,
                IPPROTO_ESP as u8,
            ];
            let mut exts: Vec<u8> = (0..8 * (1 + rnd(8))).map(|_| rnd(256) as u8).collect();
            // Small lengths and known protocols where a header may start.
            for h in exts.chunks_mut(4) {
                if rnd(2) == 0 {
                    h[0] = kinds[rnd(4) as usize];
                    h[1] = rnd(3) as u8;
                }
            }
            // Any of these bytes may be read as the number of a header.
            for b in &mut exts {
                if i32::from(*b) == IPPROTO_FRAGMENT {
                    *b = IPPROTO_ESP as u8;
                }
            }
            let m = packet(kinds[rnd(3) as usize], &exts);
            for af in [AF_INET, AF_INET6].map(i32::from) {
                // Up to the last header, behind which the packet has 16 bytes.
                for off in 0..=(40 + exts.len()) as i32 {
                    let a = ipsec_protoff(m, off, af);
                    let b = kernel::netinet::ipsec_input::ipsec_protoff(m, off, af);
                    assert_eq!(a, b, "{off} {af} {exts:?}");
                    found += u32::from(af == i32::from(AF_INET6) && a > 6);
                }
            }
            m_freem(Some(m));
        }
        assert!(found > 500, "{found}");
    }
}

#[cfg(test)]
#[cfg(feature = "inet6")]
mod ipsec_diff {
    // The kernel's input processing (`kernel::netinet::ipsec_input`, unwired until N8.7)
    // against this file's, which runs the image: the same random packets given to the same
    // SAs come out as the same bytes, flags and tags, for the same protocol, with the same
    // counters and marks on the SAs. The transform is a double on both sides, since the real
    // ones have their own tests. The one difference left in is `ip6_plen` behind extension
    // headers (docs/OPENBSD_BUGS.md, row 710), undone before the comparison. Then the ICMP
    // messages, about ESP in UDP and about ESP and AH, the policy checks of what came in, and
    // the sysctls. Goes with this file.

    use std::cell::Cell;
    use std::vec::Vec;

    use hal::cpu::intr::IPL_SOFTNET;
    use hal::mem::pool::{PR_WAITOK, PoolArc};
    use hal::sync::netlock::{NetReader, NetWriter, lend_detached};
    use hal::user::UserPtr;
    use kernel::base::sysctl::SysctlReq;
    use kernel::net::if_var::{Cloner as _, Ifnet};
    use kernel::net::ipsec_hooks::SpdError as KSpdError;
    use kernel::net::mbuf::{self as nm, MBUFPL, MbufBox};
    use kernel::net::mbuf2::{m_tag_first, m_tag_next};
    use kernel::net::proto::{CtlArg, Protocol, SockaddrView};
    use kernel::netinet::ip_ipsp as ki;
    use kernel::netinet::ip_spd as kspd;
    use kernel::netinet::ipsec_input as native;
    use sysdefs::netinet::ip_ipsp::TdbIdent as KTdbIdent;

    use super::*;
    use crate::crypto::xform::{auth_hash_hmac_sha1_96, enc_xform_aes};
    use crate::kern::uipc_mbuf::{m_adj, m_copyback, m_freem};
    use crate::netinet::in_::IPPROTO_HOPOPTS;
    use crate::netinet::in_proto::INETSW;
    use crate::netinet::ip_input::tests::bytes;
    use crate::netinet::ip_ipip::{ipe4_attach, ipe4_init, ipe4_zeroize};
    use crate::netinet::ip_ipsp::{
        IPSP_DENY, IPSP_IPSEC_DONTACQ, IPSP_IPSEC_REQUIRE, IPSP_IPSEC_USE, IPSP_PERMIT, IpsecId,
        IpsecIds, IpsecLevel, IpsecPolicy, SENT_IP4, SENT_IP6, SENT_LEN, SockaddrEncap, XF_ESP,
        Xformsw, ipsp_reset, puttdb, tdb_alloc,
    };
    use crate::netinet::ip_spd::{spd_reset, spd_table_add, spd_table_mut};
    use crate::netinet::ipsec_output::ipsec_diff::{
        chain, legacy_marks, legacy_stats, locked, marks, random, since, stats, su4, su6, wire,
        writing,
    };
    use crate::netinet6::in6::tests::a6;
    use crate::sys::malloc::M_WAITOK;
    use crate::sys::mbuf::M_DONTWAIT;
    use crate::sys::socket::PF_KEY;

    const INET: i32 = AF_INET as i32;
    const INET6: i32 = AF_INET6 as i32;

    std::thread_local! {
        /// Whether the double refuses its next packet.
        static REFUSE: Cell<bool> = const { Cell::new(false) };
    }

    /// The protocol the eight bytes of the double's header name: the byte ESP has its padding's
    /// at, for no SPI is there.
    fn inner(sproto: i32, sec: &[u8; 8]) -> u8 {
        sec[if sproto == IPPROTO_ESP { 4 } else { 0 }]
    }

    /// The double as `bsd`'s transform: takes the eight bytes out, writes the protocol they
    /// name where theirs was named, and like the C's ends in [`ipsec_common_input_cb`].
    fn double_input(
        mp: &mut Option<&'static Mbuf>,
        tdb: &'static Tdb,
        skip: i32,
        protoff: i32,
        ns: Option<&mut Netstack>,
    ) -> i32 {
        let m = (*mp).unwrap();
        if REFUSE.take() {
            m_freemp(mp);
            return IPPROTO_DONE;
        }
        let (mut head, mut sec) = (std::vec![0; skip as usize], [0; 8]);
        m_copydata(m, 0, &mut head);
        m_copydata(m, skip, &mut sec);
        m_adj(m, 8);
        m_copyback(m, 0, &head, M_DONTWAIT).unwrap();
        let prot = inner(tdb.tdb_sproto.get().into(), &sec);
        m_copyback(m, protoff, &[prot], M_DONTWAIT).unwrap();
        ipsec_common_input_cb(mp, tdb, skip, protoff, ns)
    }

    static LEGACY: Xformsw = Xformsw {
        xf_type: XF_ESP,
        xf_flags: 0,
        xf_name: "double",
        xf_attach: ipe4_attach,
        xf_init: ipe4_init,
        xf_zeroize: ipe4_zeroize,
        xf_input: double_input,
        xf_output: None,
    };

    /// The double as the kernel's transform.
    struct Double;

    static DOUBLE: Double = Double;

    impl ki::IpsecXform for Double {
        fn xf_type(&self) -> u16 {
            XF_ESP
        }

        fn init(
            &self,
            _: &mut NetWriter<'_>,
            _: &ki::Tdb,
            _: &ki::IpsecInit<'_>,
        ) -> Result<(), Errno> {
            Err(Errno::EINVAL)
        }

        fn zeroize(&self, _: &mut ki::TdbN) -> Result<(), Errno> {
            Ok(())
        }

        fn input(
            &self,
            mut m: MbufBox,
            tdb: &ki::Tdb,
            skip: i32,
            protoff: i32,
            net: &NetReader<'_>,
        ) -> Option<MbufBox> {
            if REFUSE.take() {
                return None;
            }
            let (mut head, mut sec) = (std::vec![0; skip as usize], [0; 8]);
            nm::m_copydata(&m, 0, &mut head);
            nm::m_copydata(&m, skip, &mut sec);
            nm::m_adj(&m, 8);
            nm::m_copyback(&mut m, 0, &head, M_DONTWAIT).unwrap();
            let prot = inner(tdb.n.get(net).tdb_sproto.into(), &sec);
            nm::m_copyback(&mut m, protoff, &[prot], M_DONTWAIT).unwrap();
            Some(m)
        }

        fn output(
            &self,
            _: MbufBox,
            _: &ki::Tdb,
            _: i32,
            _: i32,
            _: &NetReader<'_>,
        ) -> Result<MbufBox, Errno> {
            Err(Errno::EINVAL)
        }
    }

    const PROTOCOLS: [i32; 3] = [IPPROTO_ESP, IPPROTO_AH, IPPROTO_IPCOMP];
    /// The SPI of the SA of each protocol; IPComp's fits its 16 bits.
    const SPI: u32 = 0x1234;

    /// The far end and this one.
    fn ends(af: i32) -> [SockaddrUnion; 2] {
        if af == INET {
            [su4([10, 0, 2, 2]), su4([10, 0, 2, 15])]
        } else {
            [su6(a6("fd00:77::2"), 0), su6(a6("fd00:77::1"), 0)]
        }
    }

    /// The same SA on the tables of both sides.
    fn pair(af: i32, sproto: i32, spi: u32) -> (&'static Tdb, PoolArc<ki::Tdb>) {
        let [src, dst] = ends(af);
        let a = tdb_alloc(0);
        a.tdb_spi.set(spi.to_be());
        a.tdb_sproto.set(sproto as u8);
        a.tdb_src.set(src);
        a.tdb_dst.set(dst);
        puttdb(a);
        let b = ki::tdb_alloc(0);
        writing(|w| {
            let n = b.n.get_mut(w);
            n.tdb_spi = spi.to_be();
            n.tdb_sproto = sproto as u8;
            n.tdb_src = src;
            n.tdb_dst = dst;
            ki::puttdb(w, &b);
        });
        (a, b)
    }

    /// The same random marks, algorithms and flags for both of a [`pair`]; `taps` are the
    /// units of each side's enc(4).
    fn vary(rnd: &mut impl FnMut(u64) -> u64, a: &Tdb, b: &ki::Tdb, taps: [u32; 2]) {
        let mut flags = 0;
        for (f, n) in [
            (TDBF_TUNNELING, 3),
            (TDBF_UDPENCAP, 2),
            (TDBF_INVALID, 32),
            (TDBF_IFACE, 32),
        ] {
            if rnd(n) == 0 {
                flags |= f;
            }
        }
        let xf = rnd(32) != 0;
        let enc = (rnd(3) != 0).then_some(&enc_xform_aes);
        let auth = (rnd(3) != 0).then_some(&auth_hash_hmac_sha1_96);
        let tag = [0, 7][rnd(2) as usize];
        let post = u32::from(rnd(8) == 0);
        let used = [0, 77][rnd(2) as usize];
        // Its interface, or the unit of none.
        let taps = if rnd(3) == 0 { [9; 2] } else { taps };

        a.clr_flags(!0);
        a.set_flags(flags);
        a.tdb_xform.set(xf.then_some(&LEGACY));
        a.tdb_encalgxform.set(enc);
        a.tdb_authalgxform.set(auth);
        a.tdb_tag.set(tag);
        a.tdb_rdomain_post.set(post);
        a.tdb_tap.set(taps[0]);
        a.tdb_first_use.set(used as u64);
        a.tdb_last_used.set(0);

        b.lock().clr_flags(!0);
        b.lock().set_flags(flags);
        writing(|w| {
            ki::tdb_set_tag(w, b, tag);
            let n = b.n.get_mut(w);
            n.tdb_xform = xf.then_some(&DOUBLE);
            n.tdb_encalgxform = enc;
            n.tdb_authalgxform = auth;
            n.tdb_rdomain_post = post;
            n.tdb_tap = taps[1];
        });
        b.tdb_first_use.store(used, Ordering::Relaxed);
        b.tdb_last_used.store(0, Ordering::Relaxed);
    }

    /// A random packet of `sproto` for the SA `spi`: the bytes, `skip` and `protoff`.
    fn any_packet(
        rnd: &mut impl FnMut(u64) -> u64,
        af: i32,
        sproto: i32,
        spi: u32,
    ) -> (Vec<u8>, i32, i32) {
        // Larger than IP allows, by little; in these the limit is the C's too: with no
        // extension headers.
        let giant = rnd(400) == 0;
        let host = 15 + u8::from(rnd(16) == 0);
        let (mut p, protoff);
        if af == INET {
            let opts = if giant { 0 } else { 4 * rnd(3) as usize };
            p = std::vec![0; 20];
            p[0] = 0x45 + (opts / 4) as u8;
            p[4..6].copy_from_slice(&(rnd(1 << 16) as u16).to_be_bytes());
            (p[8], p[9]) = (64, sproto as u8);
            p[12..16].copy_from_slice(&[10, 0, 2, 2]);
            p[16..20].copy_from_slice(&[10, 0, 2, host]);
            p.resize(20 + opts, 1);
            protoff = 9;
        } else {
            p = std::vec![0; 40];
            (p[0], p[7]) = (0x60, 64);
            p[8..24].copy_from_slice(&a6("fd00:77::2").s6_addr);
            p[24..40].copy_from_slice(&a6("fd00:77::").s6_addr);
            p[39] = host - 14;
            let mut last = 6;
            for _ in 0..if giant { 0 } else { rnd(3) } {
                p[last] = [IPPROTO_HOPOPTS, IPPROTO_DSTOPTS][rnd(2) as usize] as u8;
                last = p.len();
                let words = rnd(3);
                p.extend_from_slice(&[0, words as u8]);
                p.resize(last + 8 * (words as usize + 1), 0);
            }
            p[last] = sproto as u8;
            protoff = last as i32;
        }
        let skip = p.len();

        let spi = if rnd(16) == 0 {
            rnd(1 << 16) as u32
        } else {
            spi
        };
        let [a, b, c, d] = spi.to_be_bytes();
        let prot = [IPPROTO_UDP as u8, IPPROTO_TCP as u8, 99][rnd(3) as usize];
        p.extend_from_slice(&match sproto {
            IPPROTO_ESP => [a, b, c, d, prot, 0, 0, 0],
            IPPROTO_AH => [prot, 4, 0, 0, a, b, c, d],
            _ => [prot, 0, c, d, 0, 0, 0, 0],
        });
        let data = if giant {
            0xffff - 4 + rnd(9) as usize - if af == INET { 20 } else { 0 }
        } else {
            rnd(200) as usize
        };
        p.extend((0..data).map(|_| rnd(256) as u8));
        // Cut anywhere, in a few.
        if rnd(16) == 0 {
            p.truncate(rnd(p.len().min(120) as u64 + 1) as usize);
        }
        (p, skip as i32, protoff)
    }

    /// What came out: the bytes, the flags, the tags, pf's tag, the routing table, the flags
    /// of the checksums, and the interface, as the number of its place in `ifps`.
    type Out = (
        Vec<u8>,
        u16,
        Vec<(u16, Vec<u8>)>,
        (u16, u32, u16, Option<usize>),
    );

    fn out(m: &Mbuf, ifps: [u32; 2]) -> Out {
        let mut tags = Vec::new();
        let mut t = m_tag_first(m);
        while let Some(tag) = t {
            tags.push((tag.m_tag_id.get(), tag.bytes().to_vec()));
            t = m_tag_next(m, tag);
        }
        let ph = m.m_pkthdr();
        let ifp = ifps.iter().position(|&i| i == ph.ph_ifidx.get());
        let what = (
            ph.pf.tag.get(),
            ph.ph_rtableid.get(),
            ph.csum_flags.get(),
            ifp,
        );
        (bytes(m), m.m_flags().get(), tags, what)
    }

    /// The fixture, an interface, and the enc(4) of each side: units 1 and 2.
    fn machine() -> (impl Sized, &'static Ifnet, [&'static Ifnet; 2]) {
        let g = crate::netinet::ip_input::tests::setup();
        ipsp_reset();
        // Made once for the process: a later call's EBUSY leaves the pool as it is.
        let _ = ki::TDB_POOL.init_recorded(hal::cpu::intr::IPL_SOFTNET, 0, "tdb");
        ki::tdb_test_reset();
        assert_eq!(kernel::net::rtable::rtable_add(1), Ok(()));
        let (ifp, _) = wire();
        kernel_lock();
        let made = crate::net::if_enc::enc_clone_create(&crate::net::if_enc::ENC_CLONER, 1);
        assert_eq!(made, Ok(()));
        assert_eq!(kernel::net::if_enc::ENC_CLONER.create(2), Ok(()));
        kernel_unlock();
        let encs = locked(|| {
            [
                enc_getif(0, 1).unwrap(),
                lend_detached(|net| kernel::net::if_enc::enc_getif(&net.reader(), 0, 2)).unwrap(),
            ]
        });
        (g, ifp, encs)
    }

    #[test]
    fn the_same_packets_come_in_through_the_same_sas() {
        let (_g, ifp, encs) = machine();
        let wir = ifp.if_index.get();
        let enc = encs.map(|e| e.if_index.get());
        let mut rnd = random(0x6c2b);
        let mut sas = Vec::new();
        for af in [INET, INET6] {
            for sproto in PROTOCOLS {
                sas.push((af, sproto, pair(af, sproto, SPI)));
            }
        }

        // How the packets ended: what came out, dropped; and with a checksum made here.
        let mut ends = [0; 3];
        let mbufs = MBUFPL.nout();
        for i in 0..20_000 {
            let (af, sproto, (a, b)) = &sas[rnd(6) as usize];
            let (af, sproto) = (*af, *sproto);
            vary(&mut rnd, a, b, [1, 2]);
            let (p, skip, protoff) = any_packet(&mut rnd, af, sproto, SPI);
            let encap = a.has_flags(TDBF_UDPENCAP) != (rnd(16) == 0);
            let refuse = rnd(32) == 0;
            let table = u32::from(rnd(16) == 0);
            let before = if rnd(8) == 0 { M_COMP | M_AUTH } else { 0 };
            let get = || {
                let m = chain(&p);
                m.m_flags().set(m.m_flags().get() | before);
                m.m_pkthdr().ph_ifidx.set(wir);
                m.m_pkthdr().ph_rtableid.set(table);
                m
            };
            let what = || {
                std::format!(
                    "packet {i}: {} bytes {:02x?} {skip} {protoff} {af} {sproto} {encap} {:#x}",
                    p.len(),
                    &p[..p.len().min(120)],
                    a.tdb_flags.get()
                )
            };
            let passed = |ifp: &Ifnet| (ifp.if_ipackets().get(), ifp.if_ibytes().get());
            let was = encs.map(passed);

            REFUSE.set(refuse);
            let counters = legacy_stats();
            let mut mp = Some(get());
            let theirs =
                locked(|| ipsec_common_input(&mut mp, skip, protoff, af, sproto, encap, None));
            let counted = since(&counters, &legacy_stats());
            let mut left = mp.map(|m| {
                let o = out(m, [wir, enc[0]]);
                m_freem(m);
                o
            });
            if let Some((bytes, ..)) = &mut left
                && af == INET6
            {
                // Row 710: the C's length leaves the extension headers out.
                let plen = u16::from_be_bytes([bytes[4], bytes[5]]) + (skip - 40) as u16;
                bytes[4..6].copy_from_slice(&plen.to_be_bytes());
            }

            REFUSE.set(refuse);
            let counters = stats();
            let mut mp = Some(unpark(get()));
            let ours = locked(|| {
                lend_detached(|net| {
                    native::ipsec_common_input(&mut mp, skip, protoff, af, sproto, encap, net)
                })
            });
            REFUSE.set(false);
            assert_eq!(ours, theirs, "{}", what());
            assert_eq!(since(&counters, &stats()), counted, "{}", what());
            let came = mp.map(|m| out(&m, [wir, enc[1]]));
            assert_eq!(came, left, "{}", what());
            assert_eq!(marks(b), legacy_marks(a), "{}", what());
            let now = encs.map(passed);
            let [x, y] = [0, 1].map(|i| (now[i].0 - was[i].0, now[i].1 - was[i].1));
            assert_eq!(x, y, "{}", what());

            match &came {
                Some(_) => {
                    ends[0] += 1;
                    let fixed = encap && !a.has_flags(TDBF_TUNNELING) && ours != 99;
                    ends[2] += u32::from(fixed);
                }
                None => ends[1] += 1,
            }
        }
        assert!(
            ends[0] > 8_000 && ends[1] > 3_000 && ends[2] > 1_000,
            "{ends:?}"
        );
        assert_eq!(MBUFPL.nout(), mbufs, "no packet is kept");
        close(sas.into_iter().map(|(_, _, pair)| pair).collect());
    }

    /// The SAs of both sides gone: `bsd`'s are this test's memory, the kernel's go back to the
    /// process's pool.
    fn close(sas: Vec<(&'static Tdb, PoolArc<ki::Tdb>)>) {
        let (used, n) = (ki::TDB_POOL.nout(), sas.len() as u64);
        writing(|w| {
            for (_, b) in &sas {
                ki::tdb_set_tag(w, b, 0);
                ki::tdb_delete(w, b);
            }
        });
        locked(|| drop(sas));
        assert_eq!(ki::TDB_POOL.nout() + n, used, "the kernel's SAs went back");
        ki::tdb_test_reset();
        ipsp_reset();
    }

    // Every SA sends to one port, the one the messages are about: `bsd`'s copy asks for none
    // (docs/OPENBSD_BUGS.md, row 714), and there the kernel's learns nothing of another.
    #[test]
    fn the_same_messages_teach_the_same_sas_in_udp() {
        let _g = machine();
        let mut rnd = random(0x7c2b);
        // Five for ESP and one for AH, taken here for what goes out, since the messages are
        // about what was sent.
        let sas: Vec<_> = (0..6u32)
            .map(|i| {
                let (a, b) = pair(INET, if i == 5 { IPPROTO_AH } else { IPPROTO_ESP }, SPI + i);
                (a, b)
            })
            .collect();
        let mut learnt = 0;
        for i in 0..4_000 {
            // As key management gave it, or `udpencap_port`.
            let port = [0, 4500, 40000][rnd(3) as usize];
            writing(|w| {
                for (_, b) in &sas {
                    b.n.get_mut(w).tdb_udpencap_port = htons(port);
                }
            });
            let port = if port == 0 { 4500 } else { port };
            for (a, b) in &sas {
                vary(&mut rnd, a, b, [1, 2]);
                a.tdb_mtu.set(0);
                a.tdb_mtutimeout.set(0);
                b.tdb_mtu.store(0, Ordering::Relaxed);
                b.tdb_mtutimeout.store(0, Ordering::Relaxed);
            }
            // The message: 8 bytes, then the header it returns and 8 bytes more.
            let mut icmp = std::vec![3, 4, 0, 0, 0, 0];
            icmp.extend_from_slice(&(rnd(1500) as u16).to_be_bytes());
            icmp.extend_from_slice(&[0x45, 0, 0, 0, 0, 0, 0, 0, 64, IPPROTO_UDP as u8, 0, 0]);
            icmp.extend_from_slice(&[10, 0, 2, 2]);
            icmp.extend_from_slice(&[10, 0, 2, 15 + u8::from(rnd(8) == 0)]);
            icmp.extend((0..8).map(|_| rnd(256) as u8));
            let to = icmp.len() - 6;
            icmp[to..to + 2].copy_from_slice(&(port ^ 1).to_be_bytes());
            let rdomain = u32::from(rnd(16) == 0);
            locked(|| lend_detached(|net| native::udpencap_ctlinput(rdomain, &icmp, net)));
            for (_, b) in &sas {
                assert_eq!(b.tdb_mtu.load(Ordering::Relaxed), 0, "another port");
            }
            icmp[to..to + 2].copy_from_slice(&port.to_be_bytes());
            if rnd(8) == 0 {
                // Cut anywhere but inside the ports, which `bsd`'s does not read.
                let len = rnd(icmp.len() as u64) as usize;
                icmp.truncate(if len < to + 2 { len.min(27) } else { len });
            }
            locked(|| {
                udpencap_ctlinput(rdomain, &icmp);
                lend_detached(|net| native::udpencap_ctlinput(rdomain, &icmp, net));
            });
            for (a, b) in &sas {
                let ours = (
                    b.tdb_mtu.load(Ordering::Relaxed),
                    b.tdb_mtutimeout.load(Ordering::Relaxed),
                );
                let theirs = (a.tdb_mtu.get(), a.tdb_mtutimeout.get() as i64);
                assert_eq!(ours, theirs, "message {i}: {rdomain} {icmp:02x?}");
                learnt += u32::from(ours.0 != 0);
            }
        }
        assert!(learnt > 1_000, "{learnt}");
        close(sas);
    }

    /// What an SA of each side learnt from a message: the MTU, and until when.
    fn learnt(a: &Tdb, b: &ki::Tdb) -> [(u32, i64); 2] {
        [
            (a.tdb_mtu.get(), a.tdb_mtutimeout.get() as i64),
            (
                b.tdb_mtu.load(Ordering::Relaxed),
                b.tdb_mtutimeout.load(Ordering::Relaxed),
            ),
        ]
    }

    /// `second` comes in before `first` and goes out after it, on both sides (`SADB_X_GRPSPIS`).
    fn bundle(first: &(&'static Tdb, PoolArc<ki::Tdb>), second: &(&'static Tdb, PoolArc<ki::Tdb>)) {
        first.0.tdb_onext.set(tdb_ref(Some(second.0)));
        second.0.tdb_inext.set(tdb_ref(Some(first.0)));
        writing(|w| ki::tdb_bundle(w, &first.1, &second.1)).unwrap();
    }

    // The messages as `pr_ctlinput` gives them, through `bsd`'s row of the protocol. The one
    // difference is where AH's SPI is read (docs/OPENBSD_BUGS.md, row 711): both of the words
    // it can be read from hold it.
    #[test]
    fn the_same_messages_teach_the_same_sas() {
        let _g = machine();
        let mut rnd = random(0x8c2b);
        let sas = [
            (IPPROTO_ESP, SPI),
            (IPPROTO_ESP, SPI + 1),
            (IPPROTO_AH, SPI),
            (IPPROTO_AH, SPI + 1),
            (IPPROTO_IPCOMP, SPI),
        ]
        .map(|(sproto, spi)| pair(INET, sproto, spi));
        // IPComp inside ESP inside AH: what one is told, those before it are.
        bundle(&sas[4], &sas[0]);
        bundle(&sas[0], &sas[2]);
        let discovery = ip_mtudisc.load(Ordering::Relaxed);

        let mut taught = [0; 3];
        for i in 0..16_000 {
            for (a, b) in &sas {
                vary(&mut rnd, a, b, [1, 2]);
                a.tdb_mtu.set(0);
                a.tdb_mtutimeout.set(0);
                b.tdb_mtu.store(0, Ordering::Relaxed);
                b.tdb_mtutimeout.store(0, Ordering::Relaxed);
            }
            let sproto = [IPPROTO_ESP, IPPROTO_AH][rnd(2) as usize];
            // The message: 8 bytes, the header it returns with its options, and 8 bytes more.
            let words = 5 + if rnd(3) == 0 { rnd(11) as u8 } else { 0 };
            let version = if rnd(16) == 0 { 0x60 } else { 0x40 };
            let mut icmp = std::vec![3, 4, 0, 0, 0, 0];
            icmp.extend_from_slice(&(rnd(1500) as u16).to_be_bytes());
            icmp.extend_from_slice(&[version | words, 0, 0, 0, 0, 0, 0, 0, 64, sproto as u8]);
            icmp.extend_from_slice(&[0, 0, 10, 0, 2, 2]);
            icmp.extend_from_slice(&[10, 0, 2, 15 + u8::from(rnd(8) == 0)]);
            icmp.resize(8 + 4 * usize::from(words), 1);
            let spi = (SPI + rnd(3) as u32).to_be_bytes();
            icmp.extend_from_slice(&[spi, spi].concat());

            let cmd = if rnd(8) == 0 {
                rnd(22) as i32
            } else {
                PRC_MSGSIZE
            };
            let to = if rnd(16) == 0 {
                su6(a6("fd00:77::1"), 0)
            } else {
                su4([10, 0, 2, 15])
            };
            let sa = SockaddrView::new(to.sa_bytes()).unwrap();
            let arg = if rnd(16) == 0 {
                CtlArg::None
            } else {
                CtlArg::Ip(&icmp)
            };
            let rdomain = u32::from(rnd(16) == 0);
            ip_mtudisc.store(i32::from(rnd(16) != 0), Ordering::Relaxed);

            let row = INETSW.iter().find(|p| i32::from(p.pr_protocol) == sproto);
            let theirs: &dyn Protocol<BsdProcGlue> = row.unwrap();
            let ours = if sproto == IPPROTO_ESP {
                native::esp4_ctlinput
            } else {
                native::ah4_ctlinput
            };
            locked(|| {
                lend_detached(|net| {
                    theirs.ctlinput(cmd, sa, rdomain, arg, net);
                    ours(cmd, sa, rdomain, arg, net);
                });
            });
            let mut n = 0;
            for (a, b) in &sas {
                let [x, y] = learnt(a, b);
                assert_eq!(y, x, "message {i}: {cmd} {sproto} {rdomain} {icmp:02x?}");
                n += usize::from(x.0 != 0);
            }
            taught[n.min(2)] += 1;
        }
        ip_mtudisc.store(discovery, Ordering::Relaxed);
        assert!(taught.iter().all(|&n| n > 400), "{taught:?}");
        close(sas.into_iter().collect());
    }

    /// The flow of a policy for the packets of `af` that come in, all or only those of TCP to
    /// port 22: its addresses and their mask.
    fn flow(af: i32, ssh: bool) -> [SockaddrEncap; 2] {
        [false, true].map(|mask| {
            let mut e = SockaddrEncap::new();
            e.set_sen_len(SENT_LEN as u8);
            e.set_sen_family(PF_KEY);
            let of = |v: u8| if mask { 0xff } else { v };
            let port = if mask { !0 } else { 22u16.to_be() };
            if af == INET {
                e.set_sen_type(SENT_IP4);
                e.set_sen_direction(of(IPSP_DIRECTION_IN));
                if ssh {
                    e.set_sen_proto(of(IPPROTO_TCP as u8));
                    e.set_sen_dport(port);
                }
            } else {
                e.set_sen_type(SENT_IP6);
                e.set_sen_ip6_direction(of(IPSP_DIRECTION_IN));
                if ssh {
                    e.set_sen_ip6_proto(of(IPPROTO_TCP as u8));
                    e.set_sen_ip6_dport(port);
                }
            }
            e
        })
    }

    /// The same policy in the SPD of both sides, of no type yet.
    fn policy(af: i32, ssh: bool) -> (&'static IpsecPolicy, PoolArc<ki::IpsecPolicy>) {
        let [addr, mask] = flow(af, ssh);
        let a: &'static IpsecPolicy = std::boxed::Box::leak(std::boxed::Box::default());
        a.ipo_addr.set(addr);
        a.ipo_mask.set(mask);
        a.ipo_acquires.init();
        locked(|| {
            assert!(spd_table_add(0).is_some());
            let added =
                spd_table_mut(0)
                    .unwrap()
                    .add(&a.ipo_addr_key(), Some(&a.ipo_mask_key()), a);
            assert!(added.is_ok());
        });
        crate::netinet::ip_ipsp::IPSEC_IN_USE.fetch_add(1, Ordering::Relaxed);

        let n = ki::IpoN {
            ipo_src: SockaddrUnion::new(),
            ipo_dst: SockaddrUnion::new(),
            ipo_flags: 0,
            ipo_type: 0,
            ipo_sproto: 0,
            ipo_ids: None,
        };
        let b = kspd::IPSEC_POLICY_POOL
            .get_homed(PR_WAITOK, || ki::IpsecPolicy::new(addr, mask, 0, n))
            .unwrap();
        writing(|w| kspd::ipsec_policy_insert(w, b.clone())).unwrap();
        (a, b)
    }

    /// The same identities for both of a [`pair`]: what matters of them here is their number.
    fn identify((a, b): &(&'static Tdb, PoolArc<ki::Tdb>), who: u8) {
        let id = |who: &[u8]| ki::IpsecId::new(1, who, M_WAITOK).unwrap();
        let ids = ki::IpsecIdsNew {
            id_local: id(b"near"),
            id_remote: id(&[who]),
        };
        let ids = ki::ipsp_ids_insert(ids, M_WAITOK).unwrap();
        let nobody: &'static IpsecId = std::boxed::Box::leak(std::boxed::Box::default());
        let theirs = IpsecIds::new(nobody.into(), nobody.into());
        theirs.id_flow.set(ids.id_flow());
        a.tdb_ids
            .set(Some(std::boxed::Box::leak(std::boxed::Box::new(theirs))));
        writing(|w| b.n.get_mut(w).tdb_ids = Some(ids));
    }

    /// What a check said, its number if it has one: `None` for a silent drop.
    type Verdict = Result<u32, Option<Errno>>;

    #[test]
    fn the_same_policies_let_the_same_packets_in() {
        let _g = machine();
        // Made once for the process, as the SAs' pool.
        let _ = kspd::IPSEC_POLICY_POOL.init_recorded(IPL_SOFTNET, 0, "ipsec policy");
        let _ = kspd::IPSEC_ACQUIRE_POOL.init_recorded(IPL_SOFTNET, 0, "ipsec acquire");
        kspd::spd_test_reset();
        locked(spd_reset);
        let policies = kspd::IPSEC_POLICY_POOL.nout();
        let mbufs = MBUFPL.nout();
        let mut rnd = random(0x9c2b);

        // For each family, the SAs of a peer; IPComp's comes with ESP's (a bundle).
        let sas: Vec<_> = [INET, INET6]
            .iter()
            .flat_map(|&af| PROTOCOLS.map(|sproto| pair(af, sproto, SPI)))
            .collect();
        for (i, of) in sas.chunks(3).enumerate() {
            bundle(&of[2], &of[0]);
            identify(&of[0], i as u8);
        }
        let flows = [INET, INET6].map(|af| [policy(af, false), policy(af, true)]);

        // Let in, dropped in silence, refused; and with the number of its identities.
        let mut said = [0; 4];
        let mut cached = 0;
        let (mut v6, mut named) = (0, true);
        for i in 0..48_000 {
            // Two packets for the same SAs and policies: the second finds what they remember.
            let first = i % 2 == 0;
            if first {
                v6 = rnd(2) as usize;
            }
            let af = [INET, INET6][v6];
            let mine = &sas[3 * v6..][..3];
            if first {
                for (a, b) in mine {
                    vary(&mut rnd, a, b, [1, 2]);
                    // `bsd`'s changed policy would keep the SA (docs/OPENBSD_BUGS.md, row 625).
                    locked(|| crate::netinet::ip_ipsp::tdb_cleanspd(a));
                }
                named = true;
            }
            let esp_is_valid = !mine[0].0.has_flags(TDBF_INVALID);
            let peer = |other: bool| match (af, other) {
                (INET, false) => ends(af)[0],
                (INET, true) => su4([10, 0, 2, 3]),
                (_, false) => ends(af)[0],
                (_, true) => su6(a6("fd00:77::3"), 0),
            };
            // The policies of the family, changed as `SADB_X_ADDFLOW` changes one.
            for (a, b) in flows[v6].iter().filter(|_| first) {
                // Never one of no family, which names a peer for `bsd` alone (row 627).
                let gw = match (rnd(6), v6) {
                    (0, _) => peer(true),
                    (1, 0) => su4([255; 4]),
                    (2, 0) => su4([0; 4]),
                    (1 | 2, _) => su6(a6("::"), 0),
                    _ => peer(false),
                };
                named &=
                    [peer(true), peer(false)].map(|p| p.sa_bytes() == gw.sa_bytes()) != [false; 2];
                let sproto = PROTOCOLS[rnd(3) as usize] as u8;
                // One that requires an SA asks key management for it when there is none: only
                // where there is one, for that arms a timeout.
                let there = gw.sa_bytes() == peer(false).sa_bytes()
                    && i32::from(sproto) == IPPROTO_ESP
                    && esp_is_valid;
                let ty = match rnd(8) {
                    0 => IPSP_PERMIT,
                    1 => IPSP_DENY,
                    2 | 3 => IPSP_IPSEC_USE,
                    4 | 5 => IPSP_IPSEC_DONTACQ,
                    _ if there => IPSP_IPSEC_REQUIRE,
                    _ => IPSP_IPSEC_DONTACQ,
                };
                a.ipo_dst.set(gw);
                a.ipo_type.set(ty);
                a.ipo_sproto.set(sproto);
                a.ipo_last_searched.set(0);
                writing(|w| {
                    let n = b.n.get_mut(w);
                    (n.ipo_dst, n.ipo_type, n.ipo_sproto) = (gw, ty, sproto);
                    kspd::ipsec_policy_changed(w, b);
                });
            }

            // The packet: its addresses, what follows them, and what opened it.
            let proto = [
                IPPROTO_TCP,
                IPPROTO_UDP,
                IPPROTO_ESP,
                IPPROTO_IPV4,
                IPPROTO_DSTOPTS,
                99,
            ][rnd(6) as usize];
            // Where a policy names no peer, `bsd` takes another host's through the SA it
            // remembers (row 628).
            let (src, dst) = (peer(named && rnd(4) == 0), ends(af)[1]);
            let mut p = if af == INET {
                let mut p = std::vec![0; 20];
                (p[0], p[9]) = (0x45, proto as u8);
                p[12..16].copy_from_slice(&src.sin_addr().s_addr.to_ne_bytes());
                p[16..20].copy_from_slice(&dst.sin_addr().s_addr.to_ne_bytes());
                p
            } else {
                let mut p = std::vec![0; 40];
                (p[0], p[6]) = (0x60, proto as u8);
                p[8..24].copy_from_slice(&src.sin6_addr().s6_addr);
                p[24..40].copy_from_slice(&dst.sin6_addr().s6_addr);
                p
            };
            let mut hlen = p.len() as i32;
            p.extend_from_slice(&[0, 80, 0, [22, 80][rnd(2) as usize], 1, 2, 3, 4]);
            if rnd(16) == 0 {
                // Never cut inside the addresses: a header is whole when a check is made.
                p.truncate(hlen as usize + rnd(9) as usize);
            }
            if rnd(16) == 0 {
                hlen = rnd(p.len() as u64 + 8) as i32;
            }
            let mut m = unpark(chain(&p));
            m.m_pkthdr().ph_rtableid.set(u32::from(rnd(16) == 0));
            if rnd(4) != 0 {
                let a = mine[rnd(3) as usize].0;
                let id = KTdbIdent {
                    spi: a.tdb_spi.get() ^ u32::from(rnd(8) == 0),
                    dst: a.tdb_dst.get(),
                    proto: a.tdb_sproto.get(),
                    _pad: [0; 3],
                    rdomain: u32::from(rnd(16) == 0),
                };
                let len = size_of::<KTdbIdent>() as i32;
                let mut t =
                    kernel::net::mbuf2::m_tag_get(PACKET_TAG_IPSEC_IN_DONE, len, M_WAITOK).unwrap();
                assert!(hal::mem::pod::put(t.data_mut(), 0, &id));
                kernel::net::mbuf2::m_tag_prepend(&mut m, t);
            }
            let mut level = || rnd([1, 2, 5][i % 3]) as u8;
            let levels = IpsecLevel {
                sl_auth: level(),
                sl_esp_trans: level(),
                sl_esp_network: level(),
                sl_ipcomp: level(),
            };
            let levels = (rnd(3) != 0).then_some(&levels);

            let which = rnd(4);
            let legacy = |e: SpdError| match e {
                SpdError::Drop => None,
                SpdError::Errno(e) => Some(e),
            };
            let new = |e: KSpdError| match e {
                KSpdError::Drop => None,
                KSpdError::Errno(e) => Some(e),
            };
            let theirs: Verdict = locked(|| match which {
                0 => ipsec_forward_check(&m, hlen, af).map(|()| 0),
                1 => ipsec_local_check(&m, hlen, proto, af).map(|()| 0),
                2 => ipsec_input_check(&m, hlen, af, levels).map(|()| 0),
                _ => ipsec_input_check_flow(&m, hlen, af, levels),
            })
            .map_err(legacy);
            let ours: Verdict = locked(|| {
                lend_detached(|net| match which {
                    0 => native::ipsec_forward_check(&m, hlen, af, net).map(|()| 0),
                    1 => native::ipsec_local_check(&m, hlen, proto, af, net).map(|()| 0),
                    2 => native::spd_check_in(&m, af, hlen, levels, net).map(|()| 0),
                    _ => native::spd_check_in_flow(&m, af, hlen, levels, net),
                })
            })
            .map_err(new);
            let what = std::format!("packet {i}: check {which} {af} {hlen} {p:02x?} {levels:?}");
            assert_eq!(ours, theirs, "{what}");
            // Each policy remembers the same SA.
            for (a, b) in &flows[v6] {
                let x = a.ipo_tdb.get();
                let x = x.map(|t| sas.iter().position(|(a, _)| ptr::eq(*a, t)).unwrap());
                let g = ki::IPO_TDB_MTX.lock();
                let y = b.ipo_tdb.get(&g);
                let y = y.map(|t| {
                    sas.iter()
                        .position(|(_, b)| ptr::eq(&raw const **b, t))
                        .unwrap()
                });
                assert_eq!(y, x, "{what}");
                cached += usize::from(x.is_some());
            }
            match ours {
                Ok(id) => {
                    said[0] += 1;
                    said[3] += u32::from(id != 0);
                }
                Err(None) => said[1] += 1,
                Err(Some(_)) => said[2] += 1,
            }
        }
        assert!(
            said.iter().all(|&n| n > 500) && cached > 5_000,
            "{said:?} {cached}"
        );
        assert_eq!(MBUFPL.nout(), mbufs, "no packet is kept");

        writing(|w| {
            for (_, b) in flows.iter().flatten() {
                kspd::ipsec_delete_policy(w, b).unwrap();
            }
        });
        locked(|| drop(flows));
        assert_eq!(kspd::IPSEC_POLICY_POOL.nout(), policies);
        kspd::spd_test_reset();
        locked(spd_reset);
        close(sas);
    }

    /// A `*_sysctl` of each side, over the same request.
    type Legacy = fn(&[i32], usize, &mut usize, usize, usize) -> Result<(), Errno>;
    type Native = fn(&[i32], &mut SysctlReq<'_>) -> Result<(), Errno>;

    const NODES: [(Legacy, Native); 4] = [
        (ipsec_sysctl, native::ipsec_sysctl),
        (esp_sysctl, native::esp_sysctl),
        (ah_sysctl, native::ah_sysctl),
        (ipcomp_sysctl, native::ipcomp_sysctl),
    ];

    /// The variables, one set for both sides.
    fn variables() -> Vec<&'static AtomicI32> {
        let tables = [
            &IPSECCTL_VARS[..],
            &ESPCTL_VARS,
            &AHCTL_VARS,
            &IPCOMPCTL_VARS,
        ];
        let vars = tables.iter().flat_map(|t| t.iter().map(|v| v.var));
        vars.chain([&IPSEC_DEF_ENC, &IPSEC_DEF_AUTH, &IPSEC_DEF_COMP])
            .collect()
    }

    /// Where the requests' memory is: no other test's.
    const OLD: usize = kernel::testutil::USER_BASE + 0x3_4000;
    const NEW: usize = OLD + 0x800;

    #[test]
    fn the_same_requests_read_and_write_the_same_variables() {
        let _g = machine();
        let mut rnd = random(0xac2b);
        let vars = variables();
        let read = || -> Vec<i32> { vars.iter().map(|v| v.load(Ordering::Relaxed)).collect() };
        let write = |to: &[i32]| {
            for (v, to) in vars.iter().zip(to) {
                v.store(*to, Ordering::Relaxed);
            }
        };
        let first = read();
        let names: Vec<&[u8]> = [
            &IPSEC_SYSCTL_ENC_ALGS[..],
            &IPSEC_SYSCTL_AUTH_ALGS,
            &IPSEC_SYSCTL_COMP_ALGS,
        ]
        .iter()
        .flat_map(|t| t.iter().map(|a| a.name))
        .collect();

        let (mut done, mut changed) = (0, 0);
        for i in 0..100_000 {
            let node = rnd(4) as usize;
            let (legacy, new) = NODES[node];
            // `net.inet.ip` has IPsec's names from 12 to 27.
            let leaf = match (node, rnd(16)) {
                (_, 0) => rnd(40) as i32 - 2,
                (0, _) => 11 + rnd(18) as i32,
                _ => rnd(6) as i32,
            };
            let name = match rnd(32) {
                0 => std::vec![],
                1 => std::vec![leaf, 0],
                _ => std::vec![leaf],
            };
            let value = match rnd(4) {
                0 => (rnd(5) as i32 - 1).to_ne_bytes().to_vec(),
                1 => (rnd(1 << 32) as u32).to_ne_bytes().to_vec(),
                2 => (0..rnd(24)).map(|_| rnd(256) as u8).collect(),
                // A name, in capitals or not, with its NUL or not.
                _ => {
                    let mut v = names[rnd(names.len() as u64) as usize].to_vec();
                    if rnd(4) == 0 {
                        v.make_ascii_uppercase();
                    }
                    v.resize(v.len() + rnd(3) as usize, 0);
                    v
                }
            };
            // The beginning of a name is one for `bsd` alone (docs/OPENBSD_BUGS.md, row 713).
            let given = value.split(|b| *b == 0).next().unwrap();
            let begins = |n: &&[u8]| {
                n.get(..given.len())
                    .is_some_and(|n| n.eq_ignore_ascii_case(given))
            };
            let whole = |n: &&[u8]| n.eq_ignore_ascii_case(given);
            if !given.is_empty() && names.iter().any(begins) && !names.iter().any(whole) {
                continue;
            }
            // Always memory of the process or none: `bsd`'s host `copyout` faults for real.
            let newp = match rnd(16) {
                n if n < 9 => 0,
                _ => NEW,
            };
            let oldp = match rnd(16) {
                n if n < 4 => 0,
                _ => OLD,
            };
            let room = [0, 3, 4, 8, 19, 20, 0x400, rnd(24) as usize][rnd(8) as usize];

            // A structure of counters is each side's own: here only its size.
            let stats = [13, 4, 2, 2][node];
            let before = read();
            let user = UserPtr::<u8>::new(OLD);
            let ask = |f: &dyn Fn(&mut usize) -> Result<(), Errno>| {
                write(&before);
                user.copyout_slice(&[0xa5; 0x400]).unwrap();
                UserPtr::<u8>::new(NEW).copyout_slice(&value).unwrap();
                let mut len = room;
                let r = f(&mut len);
                let mut old = kernel::testutil::user_bytes(OLD, 0x400).unwrap();
                if leaf == stats && r.is_ok() && oldp == OLD {
                    old[..len].fill(0);
                }
                (r, len, old, read())
            };
            let theirs = ask(&|len| legacy(&name, oldp, len, newp, value.len()));
            let ours = ask(&|oldlenp| {
                let mut req = SysctlReq {
                    oldp,
                    oldlenp,
                    newp,
                    newlen: value.len(),
                };
                new(&name, &mut req)
            });
            assert_eq!(
                ours, theirs,
                "request {i}: {node} {name:?} {oldp:#x} {room} {newp:#x} {value:02x?}"
            );
            done += usize::from(ours.0.is_ok());
            changed += usize::from(ours.3 != before);
        }
        write(&first);
        assert!(done > 10_000 && changed > 2_000, "{done} {changed}");
    }

    #[test]
    fn the_counters_are_in_the_same_places() {
        let _g = machine();
        let theirs = [
            &IPSECCOUNTERS[..],
            &ESPCOUNTERS,
            &AHCOUNTERS,
            &IPCOMPCOUNTERS,
        ];
        type Add = fn(usize, u64);
        let ours: [Add; 4] = [
            |c, n| ki::IPSEC_COUNTERS.add(c, n),
            |c, n| kernel::netinet::ip_esp::ESPCOUNTERS.add(c, n),
            |c, n| kernel::netinet::ip_ah::AHCOUNTERS.add(c, n),
            |c, n| kernel::netinet::ip_ipcomp::IPCOMPCOUNTERS.add(c, n),
        ];
        for (node, stats) in [13, 4, 2, 2].into_iter().enumerate() {
            let (legacy, new) = NODES[node];
            let read = || {
                let take = |r: Result<(), Errno>, len: usize| {
                    assert_eq!((r, len), (Ok(()), 8 * theirs[node].len()));
                    let b = kernel::testutil::user_bytes(OLD, len).unwrap();
                    b.chunks(8)
                        .map(|b| u64::from_ne_bytes(b.try_into().unwrap()))
                        .collect::<Vec<_>>()
                };
                let mut len = 0x400;
                let r = legacy(&[stats], OLD, &mut len, 0, 0);
                let a = take(r, len);
                let mut len = 0x400;
                let mut req = SysctlReq {
                    oldp: OLD,
                    oldlenp: &mut len,
                    newp: 0,
                    newlen: 0,
                };
                let r = new(&[stats], &mut req);
                [a, take(r, len)]
            };
            for c in 0..theirs[node].len() {
                let was = read();
                theirs[node][c].fetch_add(5, Ordering::Relaxed);
                ours[node](c, 5);
                let now = read();
                for (was, now) in was.iter().zip(&now) {
                    let moved: Vec<_> = (0..was.len()).filter(|&i| now[i] != was[i]).collect();
                    assert_eq!(moved, [c], "{node}");
                    assert_eq!(now[c] - was[c], 5, "{node} {c}");
                }
            }
        }
    }
}
/* </TESTS> */
