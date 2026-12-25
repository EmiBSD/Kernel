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
 * Angelos D. Keromytis (kermit@csd.uch.gr),
 * Niels Provos (provos@physnet.uni-hamburg.de) and
 * Niklas Hallqvist (niklas@appli.se).
 *
 * The original version of this code was written by John Ioannidis
 * for BSD/OS in Athens, Greece, in November 1995.
 *
 * Ported to OpenBSD and NetBSD, with additional transforms, in December 1996,
 * by Angelos D. Keromytis.
 *
 * Additional transforms and features in 1997 and 1998 by Angelos D. Keromytis
 * and Niels Provos.
 *
 * Additional features in 1999 by Angelos D. Keromytis and Niklas Hallqvist.
 *
 * Copyright (c) 1995, 1996, 1997, 1998, 1999 by John Ioannidis,
 * Angelos D. Keromytis and Niels Provos.
 * Copyright (c) 1999 Niklas Hallqvist.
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

/*
 * The authors of this code are John Ioannidis (ji@tla.org),
 * Angelos D. Keromytis (kermit@csd.uch.gr),
 * Niels Provos (provos@physnet.uni-hamburg.de) and
 * Niklas Hallqvist (niklas@appli.se).
 *
 * The original version of this code was written by John Ioannidis
 * for BSD/OS in Athens, Greece, in November 1995.
 *
 * Ported to OpenBSD and NetBSD, with additional transforms, in December 1996,
 * by Angelos D. Keromytis.
 *
 * Additional transforms and features in 1997 and 1998 by Angelos D. Keromytis
 * and Niels Provos.
 *
 * Additional features in 1999 by Angelos D. Keromytis and Niklas Hallqvist.
 *
 * Copyright (c) 1995, 1996, 1997, 1998, 1999 by John Ioannidis,
 * Angelos D. Keromytis and Niels Provos.
 * Copyright (c) 1999 Niklas Hallqvist.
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
//! `<netinet/ip_ipsp.h>`'s plain data: the socket address union IPsec keeps its endpoints in
//! (`union sockaddr_union`), the key of a flow in the SPD (`struct sockaddr_encap`, its
//! `SENT_*` types and directions), the policy types (`IPSP_IPSEC_*`, `IPSP_PERMIT`,
//! `IPSP_DENY`), the IPsec counters as `net.inet.ip.ipsec-stats` returns them (`struct
//! ipsecstat`) and the counter indices the kernel's per-CPU counters use (`enum
//! ipsec_counters`, under `_KERNEL` in the C).
//!
//! Upstream: sys/netinet/ip_ipsp.h @ 3ce1f3f79392
//! Upstream: sys/netinet/ip_ipsp.c @ 3ce1f3f79392
//! LZ: sys/netinet/ip_ipsp.rs@e8249449d905
//!
//! ## Deviations
//! - `union sockaddr_union` is [`SockaddrUnion`], a byte image of the C union's size (28
//!   bytes, the `sockaddr_in6` member) with accessors for the `sa`, `sin` and `sin6` views.
//!   Every byte is always initialised, so the C's `memcmp`s over `sa_len` bytes are slice
//!   comparisons.
//! - `struct sockaddr_encap` is [`SockaddrEncap`], the 48 bytes of the C structure (the radix
//!   tree key of a policy) with getters and setters named after the `sen_*` macros at the C
//!   offsets, so the padding the C `bzero`s is part of the image and `bcmp` is `==`.
//! - `c_abi!` cannot compare [`SockaddrEncap`] as a whole with `struct sockaddr_encap`
//!   (`unchecked`): [`SockaddrEncapLayout`], [`SockaddrEncapSip4`] and [`SockaddrEncapSip6`]
//!   give its offsets, and its size and alignment are asserted theirs.
//! - `TDBF_BITS` differs from the C's string in two names (`docs/OPENBSD_BUGS.md`, 580), so it
//!   is `unchecked`; a test-ref test compares the rest.
//!
//! ## Redesign
//! - N8.0d: `struct ipsecstat` and the indices of its per-CPU counters (`enum ipsec_counters`)
//!   moved here from `bsd`'s `sys/bsd/netinet/ip_ipsp.rs`, gone since N8.7.
//!   Nothing was renamed and no size, offset or value changed; the rest of the header is the
//!   kernel's `ip_ipsp.rs`.
//! - The statistics are `abi_pod!` (LZ had no `AbiPod` impl), with compile-time checks of the
//!   size, alignment and every field offset, the literals the C header gives on LP64.
//! - N8.6a: [`SockaddrUnion`] (with `SIZEOF_SOCKADDR_IN6`), [`SockaddrEncap`] (with
//!   `SENT_LEN`, its offsets and the `sen_*` accessor macros), `SENT_IP4`, `SENT_IP6`,
//!   `IPSP_DIRECTION_*` and the six policy types moved here from `bsd`'s file. The union's `sa`,
//!   `sin` and `sin6` views, which LZ read and wrote with unaligned pointer copies (`unsafe`),
//!   are assembled and taken apart field by field from the bytes at the C offsets (no `unsafe`;
//!   the offsets are checked below against the structures'). LZ's `copy_from_sa`, an `unsafe fn`
//!   copying a socket address from a raw pointer, had no caller and is gone (`lineage.toml`);
//!   its safe equivalent is a slice copy into [`SockaddrUnion::as_bytes_mut`]. LZ's writable
//!   raw-pointer view, `as_sockaddr_mut_ptr`, had no caller either and is gone (`lineage.toml`).
//!   The read-only one, `as_sockaddr_ptr`, went with its last caller, `bsd`'s IPsec output
//!   (N8.7).
//! - N8.6b1: the header's remaining plain constants moved here from `bsd`'s file: the
//!   authenticator lengths, the reserved SPIs and CPIs, the sysctl defaults and names,
//!   `IPSP_POLICY_*`, `IPSP_IDENTITY_*`, `TDBF_*` with `TDBF_BITS`, the anti-replay window's
//!   sizes, `enum tdb_counters`, `XF_*`, `XFT_*` and `IPSP_DF_*`. No name or value changed but
//!   `TDBF_BITS`' two last names (`docs/OPENBSD_BUGS.md`, 580).
//! - N8.6c2c: [`TdbIdent`], the data of an `IPSEC_IN_DONE` or `IPSEC_OUT_DONE` packet tag, for
//!   the kernel's IPsec input and output. LZ's three methods, two of them raw pointer copies
//!   (`unsafe`), went with `bsd`'s own copy at N8.7: a tag's bytes are read and
//!   written here with `hal::mem::pod`.
//! - N9.0.7: `c_abi!` binds every public item to its C name, and `crate::check` holds its value
//!   or layout to the header's in every build. [`SockaddrEncap`] stays its bytes; its offsets
//!   come from [`SockaddrEncapLayout`], [`SockaddrEncapSip4`] and [`SockaddrEncapSip6`], which
//!   are held to the header's, as are the offsets into [`SockaddrUnion`]'s bytes.

use core::mem::size_of;

use crate::base::types::SaFamily;
use crate::net::socket::Sockaddr;
use crate::netinet::in_::{InAddr, SockaddrIn};
use crate::netinet6::in6::{In6Addr, SockaddrIn6};

crate::c_abi! {
    after "sys/types.h", "sys/socket.h", "netinet/in.h";
    kernel after "sys/param.h", "sys/mutex.h", "sys/refcnt.h", "sys/socket.h", "netinet/in.h";
    union sockaddr_union = SockaddrUnion { bytes = "sin6" };
    struct sockaddr_encap = SockaddrEncapLayout { sen = "Sen" };
    struct sockaddr_encap.Sen.Sip4 = SockaddrEncapSip4 { direction = "Direction", src = "Src", dst = "Dst", proto = "Proto", sport = "Sport", dport = "Dport" };
    struct sockaddr_encap.Sen.Sip6 = SockaddrEncapSip6 { direction = "Direction", src = "Src", dst = "Dst", proto = "Proto", sport = "Sport", dport = "Dport" };
    unchecked struct sockaddr_encap = SockaddrEncap "kept as bytes; its offsets are those of SockaddrEncapLayout and of Sip4/Sip6, held to the header, and its size and alignment are asserted the layout's";
    struct ipsecstat = Ipsecstat;
    kernel enum ipsec_counters = IpsecCounters;
    kernel enum tdb_counters = TdbCounters;
    kernel struct tdb_ident = TdbIdent;
    kernel SENT_LEN, SENT_IP4, SENT_IP6, IPSP_IPSEC_USE, IPSP_IPSEC_ACQUIRE, IPSP_IPSEC_REQUIRE, IPSP_PERMIT, IPSP_DENY, IPSP_IPSEC_DONTACQ, IPSP_POLICY_NONE, IPSP_POLICY_STATIC, IPSP_IDENTITY_NONE, IPSP_IDENTITY_PREFIX, IPSP_IDENTITY_FQDN, IPSP_IDENTITY_USERFQDN, IPSP_IDENTITY_ASN1_DN, TDBF_UNIQUE, TDBF_TIMER, TDBF_BYTES, TDBF_ALLOCATIONS, TDBF_INVALID, TDBF_FIRSTUSE, TDBF_DELETED, TDBF_SOFT_TIMER, TDBF_SOFT_BYTES, TDBF_SOFT_ALLOCATIONS, TDBF_SOFT_FIRSTUSE, TDBF_PFS, TDBF_TUNNELING, TDBF_USEDTUNNEL, TDBF_UDPENCAP, TDBF_PFSYNC, TDBF_PFSYNC_RPL, TDBF_ESN, TDBF_PFSYNC_SNAPPED, TDBF_IFACE, TDB_REPLAYWASTE, TDB_REPLAYMAX, XF_IP4, XF_AH, XF_ESP, XF_TCPSIGNATURE, XF_IPCOMP, XFT_AUTH, XFT_CONF, XFT_COMP, IPSEC_ZEROES_SIZE, IPSEC_ENCDEBUG, IPSEC_STATS, IPSEC_EXPIRE_ACQUIRE, IPSEC_EMBRYONIC_SA_TIMEOUT, IPSEC_REQUIRE_PFS, IPSEC_SOFT_ALLOCATIONS, IPSEC_ALLOCATIONS, IPSEC_SOFT_BYTES, IPSEC_BYTES, IPSEC_TIMEOUT, IPSEC_SOFT_TIMEOUT, IPSEC_SOFT_FIRSTUSE, IPSEC_FIRSTUSE, IPSEC_MAXID, IPSEC_ENC_AES, IPSEC_ENC_AESCTR, IPSEC_ENC_3DES, IPSEC_ENC_BLOWFISH, IPSEC_ENC_CAST128, IPSEC_AUTH_HMAC_SHA1, IPSEC_AUTH_HMAC_RIPEMD160, IPSEC_AUTH_MD5, IPSEC_AUTH_SHA2_256, IPSEC_AUTH_SHA2_384, IPSEC_AUTH_SHA2_512, IPSEC_COMP_DEFLATE, IPSP_DF_INHERIT, IPSP_DF_OFF, IPSP_DF_ON;
    rust SIZEOF_SOCKADDR_IN6, TDB_SEEN_WORDS;
    kernel const tdb_ncounters = TDB_NCOUNTERS;
    kernel unchecked TDBF_BITS "ours names PFSYNC_SNAPPED and moves IFACE (OPENBSD_BUGS 580); a test-ref test compares the rest";
}

/// `sizeof(struct sockaddr_in6)`, the largest member of `union sockaddr_union`.
pub const SIZEOF_SOCKADDR_IN6: usize = size_of::<SockaddrIn6>();

/// `union sockaddr_union`: a `struct sockaddr`, `struct sockaddr_in` or `struct
/// sockaddr_in6`, as the bytes of the largest (see the deviations).
#[repr(C, align(4))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SockaddrUnion {
    /// The union's bytes: those of `sin6`, its largest member.
    pub bytes: [u8; SIZEOF_SOCKADDR_IN6],
}

// A `#[repr(C)]` byte array: no holes, so `struct tdb_ident` can be read out of a packet
// tag's bytes with `hal::mem::pod`.
crate::abi_pod!(SockaddrUnion {
    bytes: [u8; SIZEOF_SOCKADDR_IN6]
});

/// Byte offsets of the `sin` and `sin6` members inside the union (checked below against
/// `offset_of!` of the structures).
mod su_off {
    use super::{SockaddrIn, SockaddrIn6};
    use core::mem::offset_of;

    /// `sa_len`, `sin_len`, `sin6_len`.
    pub const LEN: usize = 0;
    /// `sa_family`, `sin_family`, `sin6_family`.
    pub const FAMILY: usize = 1;
    /// `sa_data`.
    pub const SA_DATA: usize = 2;
    /// `sin_port`, `sin6_port`.
    pub const PORT: usize = offset_of!(SockaddrIn, sin_port);
    /// `sin_addr`.
    pub const SIN_ADDR: usize = offset_of!(SockaddrIn, sin_addr);
    /// `sin_zero`.
    pub const SIN_ZERO: usize = offset_of!(SockaddrIn, sin_zero);
    /// `sin6_flowinfo`.
    pub const SIN6_FLOWINFO: usize = offset_of!(SockaddrIn6, sin6_flowinfo);
    /// `sin6_addr`.
    pub const SIN6_ADDR: usize = offset_of!(SockaddrIn6, sin6_addr);
    /// `sin6_scope_id`.
    pub const SIN6_SCOPE_ID: usize = offset_of!(SockaddrIn6, sin6_scope_id);
}

impl SockaddrUnion {
    /// An all-zero union (`memset(&su, 0, sizeof(su))`).
    pub const fn new() -> Self {
        Self {
            bytes: [0; SIZEOF_SOCKADDR_IN6],
        }
    }

    /// A union holding `sin` (the rest zero).
    pub fn from_sin(sin: &SockaddrIn) -> Self {
        let mut su = Self::new();
        su.set_sin(sin);
        su
    }

    /// The bytes of the union.
    pub const fn as_bytes(&self) -> &[u8; SIZEOF_SOCKADDR_IN6] {
        &self.bytes
    }

    /// The bytes of the union, writable.
    pub fn as_bytes_mut(&mut self) -> &mut [u8; SIZEOF_SOCKADDR_IN6] {
        &mut self.bytes
    }

    /// `sa.sa_len`.
    pub const fn sa_len(&self) -> u8 {
        self.bytes[su_off::LEN]
    }

    /// Sets `sa.sa_len`.
    pub fn set_sa_len(&mut self, len: u8) {
        self.bytes[su_off::LEN] = len;
    }

    /// `sa.sa_family`.
    pub const fn sa_family(&self) -> SaFamily {
        self.bytes[su_off::FAMILY]
    }

    /// Sets `sa.sa_family`.
    pub fn set_sa_family(&mut self, family: SaFamily) {
        self.bytes[su_off::FAMILY] = family;
    }

    /// The first `sa_len` bytes (at most the union's size), what the C's `memcmp(a, b,
    /// b->sa.sa_len)` and `SipHash24_Update(.., dst, dst->sa.sa_len)` read.
    pub fn sa_bytes(&self) -> &[u8] {
        &self.bytes[..usize::from(self.sa_len()).min(SIZEOF_SOCKADDR_IN6)]
    }

    /// The `u16` at `off`, in host order (as the C reads the field; ports stay in network
    /// order, the bytes as they are).
    const fn u16_at(&self, off: usize) -> u16 {
        u16::from_ne_bytes([self.bytes[off], self.bytes[off + 1]])
    }

    /// The `u32` at `off`, in host order.
    const fn u32_at(&self, off: usize) -> u32 {
        u32::from_ne_bytes([
            self.bytes[off],
            self.bytes[off + 1],
            self.bytes[off + 2],
            self.bytes[off + 3],
        ])
    }

    /// The `N` bytes at `off`.
    fn array_at<const N: usize>(&self, off: usize) -> [u8; N] {
        let mut a = [0u8; N];
        a.copy_from_slice(&self.bytes[off..off + N]);
        a
    }

    /// The `sa` member.
    pub fn sa(&self) -> Sockaddr {
        Sockaddr {
            sa_len: self.sa_len(),
            sa_family: self.sa_family(),
            sa_data: self.array_at(su_off::SA_DATA),
        }
    }

    /// The `sin` member.
    pub fn sin(&self) -> SockaddrIn {
        SockaddrIn {
            sin_len: self.sa_len(),
            sin_family: self.sa_family(),
            sin_port: self.u16_at(su_off::PORT),
            sin_addr: InAddr {
                s_addr: self.u32_at(su_off::SIN_ADDR),
            },
            sin_zero: self.array_at::<8>(su_off::SIN_ZERO).map(u8::cast_signed),
        }
    }

    /// Writes the `sin` member (its 16 bytes; the rest of the union is left as it was).
    pub fn set_sin(&mut self, sin: &SockaddrIn) {
        let b = &mut self.bytes;
        b[su_off::LEN] = sin.sin_len;
        b[su_off::FAMILY] = sin.sin_family;
        b[su_off::PORT..su_off::PORT + 2].copy_from_slice(&sin.sin_port.to_ne_bytes());
        b[su_off::SIN_ADDR..su_off::SIN_ADDR + 4]
            .copy_from_slice(&sin.sin_addr.s_addr.to_ne_bytes());
        for (d, s) in b[su_off::SIN_ZERO..su_off::SIN_ZERO + 8]
            .iter_mut()
            .zip(sin.sin_zero)
        {
            *d = s.cast_unsigned();
        }
    }

    /// `sin.sin_addr`.
    pub fn sin_addr(&self) -> InAddr {
        self.sin().sin_addr
    }

    /// A union holding `sin6`.
    pub fn from_sin6(sin6: &SockaddrIn6) -> Self {
        let mut su = Self::new();
        su.set_sin6(sin6);
        su
    }

    /// The `sin6` member.
    pub fn sin6(&self) -> SockaddrIn6 {
        SockaddrIn6 {
            sin6_len: self.sa_len(),
            sin6_family: self.sa_family(),
            sin6_port: self.u16_at(su_off::PORT),
            sin6_flowinfo: self.u32_at(su_off::SIN6_FLOWINFO),
            sin6_addr: In6Addr::new(self.array_at(su_off::SIN6_ADDR)),
            sin6_scope_id: self.u32_at(su_off::SIN6_SCOPE_ID),
        }
    }

    /// Writes the `sin6` member (the whole union).
    pub fn set_sin6(&mut self, sin6: &SockaddrIn6) {
        let b = &mut self.bytes;
        b[su_off::LEN] = sin6.sin6_len;
        b[su_off::FAMILY] = sin6.sin6_family;
        b[su_off::PORT..su_off::PORT + 2].copy_from_slice(&sin6.sin6_port.to_ne_bytes());
        b[su_off::SIN6_FLOWINFO..su_off::SIN6_FLOWINFO + 4]
            .copy_from_slice(&sin6.sin6_flowinfo.to_ne_bytes());
        b[su_off::SIN6_ADDR..su_off::SIN6_ADDR + 16].copy_from_slice(&sin6.sin6_addr.s6_addr);
        b[su_off::SIN6_SCOPE_ID..su_off::SIN6_SCOPE_ID + 4]
            .copy_from_slice(&sin6.sin6_scope_id.to_ne_bytes());
    }

    /// `sin6.sin6_addr`.
    pub fn sin6_addr(&self) -> In6Addr {
        self.sin6().sin6_addr
    }
}

impl Default for SockaddrUnion {
    fn default() -> Self {
        Self::new()
    }
}

/// `SENT_LEN`: `sizeof(struct sockaddr_encap)`.
pub const SENT_LEN: usize = 48;

/// `struct sockaddr_encap`: the key of a flow in the SPD, `PF_KEY` family. The union `Sen`
/// holds `Sip4` (`SENT_IP4`) or `Sip6` (`SENT_IP6`); the accessors below are the `sen_*`
/// macros (see the deviations).
#[repr(C, align(4))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SockaddrEncap {
    bytes: [u8; SENT_LEN],
}

/// The members of `struct sockaddr_encap`, `Sen` as its bytes: the layout the header check
/// holds to the C's, and from which the offsets of [`SockaddrEncap`]'s bytes come.
#[repr(C, align(4))]
pub struct SockaddrEncapLayout {
    /// `sen_len`.
    pub sen_len: u8,
    /// `sen_family`.
    pub sen_family: u8,
    /// `sen_type`.
    pub sen_type: u16,
    /// `Sen`: `Sip4` or `Sip6`.
    pub sen: [u8; 44],
}

/// `Sen.Sip4` (`SENT_IP4`).
#[repr(C)]
pub struct SockaddrEncapSip4 {
    /// `Direction`.
    pub direction: u8,
    /// `Src`.
    pub src: InAddr,
    /// `Dst`.
    pub dst: InAddr,
    /// `Proto`.
    pub proto: u8,
    /// `Sport`.
    pub sport: u16,
    /// `Dport`.
    pub dport: u16,
}

/// `Sen.Sip6` (`SENT_IP6`).
#[repr(C, align(4))]
pub struct SockaddrEncapSip6 {
    /// `Direction`.
    pub direction: u8,
    /// The C compiler's hole before `Src` (`struct in6_addr` is 4-byte aligned).
    pub _pad0: [u8; 3],
    /// `Src`.
    pub src: In6Addr,
    /// `Dst`.
    pub dst: In6Addr,
    /// `Proto`.
    pub proto: u8,
    /// `Sport`.
    pub sport: u16,
    /// `Dport`.
    pub dport: u16,
}

const _: () = assert!(
    size_of::<SockaddrEncap>() == size_of::<SockaddrEncapLayout>()
        && align_of::<SockaddrEncap>() == align_of::<SockaddrEncapLayout>()
);

/// Byte offsets inside `struct sockaddr_encap`, those of the layouts above.
mod sen_off {
    use super::{SockaddrEncapLayout as L, SockaddrEncapSip4 as V4, SockaddrEncapSip6 as V6};
    use core::mem::offset_of;

    pub const LEN: usize = offset_of!(L, sen_len);
    pub const FAMILY: usize = offset_of!(L, sen_family);
    pub const TYPE: usize = offset_of!(L, sen_type);
    /// `Sen` starts at 4 (4-byte aligned: `struct in_addr`).
    pub const SEN: usize = offset_of!(L, sen);
    pub const DIRECTION: usize = SEN + offset_of!(V4, direction);
    pub const IP_SRC: usize = SEN + offset_of!(V4, src);
    pub const IP_DST: usize = SEN + offset_of!(V4, dst);
    pub const PROTO: usize = SEN + offset_of!(V4, proto);
    pub const SPORT: usize = SEN + offset_of!(V4, sport);
    pub const DPORT: usize = SEN + offset_of!(V4, dport);
    pub const IP6_SRC: usize = SEN + offset_of!(V6, src);
    pub const IP6_DST: usize = SEN + offset_of!(V6, dst);
    pub const IP6_PROTO: usize = SEN + offset_of!(V6, proto);
    pub const IP6_SPORT: usize = SEN + offset_of!(V6, sport);
    pub const IP6_DPORT: usize = SEN + offset_of!(V6, dport);
}

macro_rules! sen_u8 {
    ($get:ident, $set:ident, $off:expr, $doc:literal) => {
        #[doc = $doc]
        pub const fn $get(&self) -> u8 {
            self.bytes[$off]
        }

        #[doc = concat!("Sets ", $doc)]
        pub fn $set(&mut self, v: u8) {
            self.bytes[$off] = v;
        }
    };
}

macro_rules! sen_u16 {
    ($get:ident, $set:ident, $off:expr, $doc:literal) => {
        #[doc = $doc]
        pub const fn $get(&self) -> u16 {
            u16::from_ne_bytes([self.bytes[$off], self.bytes[$off + 1]])
        }

        #[doc = concat!("Sets ", $doc)]
        pub fn $set(&mut self, v: u16) {
            self.bytes[$off..$off + 2].copy_from_slice(&v.to_ne_bytes());
        }
    };
}

macro_rules! sen_in_addr {
    ($get:ident, $set:ident, $off:expr, $doc:literal) => {
        #[doc = $doc]
        pub const fn $get(&self) -> InAddr {
            InAddr {
                s_addr: u32::from_ne_bytes([
                    self.bytes[$off],
                    self.bytes[$off + 1],
                    self.bytes[$off + 2],
                    self.bytes[$off + 3],
                ]),
            }
        }

        #[doc = concat!("Sets ", $doc)]
        pub fn $set(&mut self, v: InAddr) {
            self.bytes[$off..$off + 4].copy_from_slice(&v.s_addr.to_ne_bytes());
        }
    };
}

macro_rules! sen_in6_addr {
    ($get:ident, $set:ident, $off:expr, $doc:literal) => {
        #[doc = $doc]
        pub fn $get(&self) -> In6Addr {
            let mut a = [0u8; 16];
            a.copy_from_slice(&self.bytes[$off..$off + 16]);
            In6Addr::new(a)
        }

        #[doc = concat!("Sets ", $doc)]
        pub fn $set(&mut self, v: In6Addr) {
            self.bytes[$off..$off + 16].copy_from_slice(&v.s6_addr);
        }
    };
}

impl SockaddrEncap {
    /// An all-zero `struct sockaddr_encap` (`bzero`).
    pub const fn new() -> Self {
        Self {
            bytes: [0; SENT_LEN],
        }
    }

    /// The structure's bytes: the radix key.
    pub const fn as_bytes(&self) -> &[u8; SENT_LEN] {
        &self.bytes
    }

    sen_u8!(sen_len, set_sen_len, sen_off::LEN, "`sen_len`: length.");
    sen_u8!(
        sen_family,
        set_sen_family,
        sen_off::FAMILY,
        "`sen_family`: `PF_KEY`."
    );
    sen_u16!(
        sen_type,
        set_sen_type,
        sen_off::TYPE,
        "`sen_type`: see `SENT_*`."
    );
    sen_u8!(
        sen_direction,
        set_sen_direction,
        sen_off::DIRECTION,
        "`sen_direction` (`Sen.Sip4.Direction`)."
    );
    sen_in_addr!(
        sen_ip_src,
        set_sen_ip_src,
        sen_off::IP_SRC,
        "`sen_ip_src` (`Sen.Sip4.Src`)."
    );
    sen_in_addr!(
        sen_ip_dst,
        set_sen_ip_dst,
        sen_off::IP_DST,
        "`sen_ip_dst` (`Sen.Sip4.Dst`)."
    );
    sen_u8!(
        sen_proto,
        set_sen_proto,
        sen_off::PROTO,
        "`sen_proto` (`Sen.Sip4.Proto`)."
    );
    sen_u16!(
        sen_sport,
        set_sen_sport,
        sen_off::SPORT,
        "`sen_sport` (`Sen.Sip4.Sport`), network order."
    );
    sen_u16!(
        sen_dport,
        set_sen_dport,
        sen_off::DPORT,
        "`sen_dport` (`Sen.Sip4.Dport`), network order."
    );
    sen_u8!(
        sen_ip6_direction,
        set_sen_ip6_direction,
        sen_off::DIRECTION,
        "`sen_ip6_direction` (`Sen.Sip6.Direction`)."
    );
    sen_in6_addr!(
        sen_ip6_src,
        set_sen_ip6_src,
        sen_off::IP6_SRC,
        "`sen_ip6_src` (`Sen.Sip6.Src`)."
    );
    sen_in6_addr!(
        sen_ip6_dst,
        set_sen_ip6_dst,
        sen_off::IP6_DST,
        "`sen_ip6_dst` (`Sen.Sip6.Dst`)."
    );
    sen_u8!(
        sen_ip6_proto,
        set_sen_ip6_proto,
        sen_off::IP6_PROTO,
        "`sen_ip6_proto` (`Sen.Sip6.Proto`)."
    );
    sen_u16!(
        sen_ip6_sport,
        set_sen_ip6_sport,
        sen_off::IP6_SPORT,
        "`sen_ip6_sport` (`Sen.Sip6.Sport`)."
    );
    sen_u16!(
        sen_ip6_dport,
        set_sen_ip6_dport,
        sen_off::IP6_DPORT,
        "`sen_ip6_dport` (`Sen.Sip6.Dport`)."
    );
}

impl Default for SockaddrEncap {
    fn default() -> Self {
        Self::new()
    }
}

/// `IPSP_DIRECTION_IN`.
pub const IPSP_DIRECTION_IN: u8 = 0x1;
/// `IPSP_DIRECTION_OUT`.
pub const IPSP_DIRECTION_OUT: u8 = 0x2;

/// `SENT_IP4`: data is two `struct in_addr`. The "type" is really part of the address as far
/// as the routing system is concerned. By using only one bit in the type field for each type,
/// we sort-of make sure that different types of encapsulation addresses won't be matched
/// against the wrong type.
pub const SENT_IP4: u16 = 0x0001;
/// `SENT_IP6`.
pub const SENT_IP6: u16 = 0x0002;

/// `IPSP_IPSEC_USE`: use if existing, don't acquire.
pub const IPSP_IPSEC_USE: u8 = 0;
/// `IPSP_IPSEC_ACQUIRE`: try acquire, let packet through.
pub const IPSP_IPSEC_ACQUIRE: u8 = 1;
/// `IPSP_IPSEC_REQUIRE`: require SA.
pub const IPSP_IPSEC_REQUIRE: u8 = 2;
/// `IPSP_PERMIT`: permit traffic through.
pub const IPSP_PERMIT: u8 = 3;
/// `IPSP_DENY`: deny traffic.
pub const IPSP_DENY: u8 = 4;
/// `IPSP_IPSEC_DONTACQ`: require, but don't acquire.
pub const IPSP_IPSEC_DONTACQ: u8 = 5;

/// `struct ipsecstat`: the IPsec statistics as `net.inet.ip.ipsec-stats` returns them.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct Ipsecstat {
    /// Number of active tunnels.
    pub ipsec_tunnels: u64,
    /// Past number of tunnels.
    pub ipsec_prevtunnels: u64,
    /// Input IPsec packets.
    pub ipsec_ipackets: u64,
    /// Output IPsec packets.
    pub ipsec_opackets: u64,
    /// Input bytes.
    pub ipsec_ibytes: u64,
    /// Output bytes.
    pub ipsec_obytes: u64,
    /// Input bytes, decompressed.
    pub ipsec_idecompbytes: u64,
    /// Output bytes, uncompressed.
    pub ipsec_ouncompbytes: u64,
    /// Dropped on input.
    pub ipsec_idrops: u64,
    /// Dropped on output.
    pub ipsec_odrops: u64,
    /// Crypto processing failure.
    pub ipsec_crypto: u64,
    /// No TDB was found.
    pub ipsec_notdb: u64,
    /// Crypto error.
    pub ipsec_noxform: u64,
    /// TDBs with hardlimit excess.
    pub ipsec_exctdb: u64,
}

crate::abi_pod!(Ipsecstat {
    ipsec_tunnels: u64,
    ipsec_prevtunnels: u64,
    ipsec_ipackets: u64,
    ipsec_opackets: u64,
    ipsec_ibytes: u64,
    ipsec_obytes: u64,
    ipsec_idecompbytes: u64,
    ipsec_ouncompbytes: u64,
    ipsec_idrops: u64,
    ipsec_odrops: u64,
    ipsec_crypto: u64,
    ipsec_notdb: u64,
    ipsec_noxform: u64,
    ipsec_exctdb: u64,
});

/// `enum ipsec_counters`: one per field of [`Ipsecstat`], in the same order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum IpsecCounters {
    /// `ipsec_tunnels`.
    IpsecTunnels,
    /// `ipsec_prevtunnels`.
    IpsecPrevtunnels,
    /// `ipsec_ipackets`.
    IpsecIpackets,
    /// `ipsec_opackets`.
    IpsecOpackets,
    /// `ipsec_ibytes`.
    IpsecIbytes,
    /// `ipsec_obytes`.
    IpsecObytes,
    /// `ipsec_idecompbytes`.
    IpsecIdecompbytes,
    /// `ipsec_ouncompbytes`.
    IpsecOuncompbytes,
    /// `ipsec_idrops`.
    IpsecIdrops,
    /// `ipsec_odrops`.
    IpsecOdrops,
    /// `ipsec_crypto`.
    IpsecCrypto,
    /// `ipsec_notdb`.
    IpsecNotdb,
    /// `ipsec_noxform`.
    IpsecNoxform,
    /// `ipsec_exctdb`.
    IpsecExctdb,
    /// `ipsec_ncounters`.
    IpsecNcounters,
}

/// `AH_HMAC_MAX_HASHLEN`: 256 bits of authenticator for SHA512.
pub const AH_HMAC_MAX_HASHLEN: usize = 32;
/// `AH_HMAC_RPLENGTH`: 32 bits of replay counter.
pub const AH_HMAC_RPLENGTH: usize = 4;
/// `AH_HMAC_INITIAL_RPL`: replay counter initial value.
pub const AH_HMAC_INITIAL_RPL: u64 = 1;

// Authenticator lengths

/// `AH_MD5_ALEN`.
pub const AH_MD5_ALEN: usize = 16;
/// `AH_SHA1_ALEN`.
pub const AH_SHA1_ALEN: usize = 20;
/// `AH_RMD160_ALEN`.
pub const AH_RMD160_ALEN: usize = 20;
/// `AH_SHA2_256_ALEN`.
pub const AH_SHA2_256_ALEN: usize = 32;
/// `AH_SHA2_384_ALEN`.
pub const AH_SHA2_384_ALEN: usize = 48;
/// `AH_SHA2_512_ALEN`.
pub const AH_SHA2_512_ALEN: usize = 64;
/// `AH_ALEN_MAX`: keep updated.
pub const AH_ALEN_MAX: usize = 64;

// Reserved SPI numbers

/// `SPI_LOCAL_USE`.
pub const SPI_LOCAL_USE: u32 = 0;
/// `SPI_RESERVED_MIN`.
pub const SPI_RESERVED_MIN: u32 = 1;
/// `SPI_RESERVED_MAX`.
pub const SPI_RESERVED_MAX: u32 = 255;

// Reserved CPI numbers

/// `CPI_RESERVED_MIN`.
pub const CPI_RESERVED_MIN: u32 = 1;
/// `CPI_RESERVED_MAX`.
pub const CPI_RESERVED_MAX: u32 = 255;
/// `CPI_PRIVATE_MIN`.
pub const CPI_PRIVATE_MIN: u32 = 61440;
/// `CPI_PRIVATE_MAX`.
pub const CPI_PRIVATE_MAX: u32 = 65535;

// sysctl default values

/// `IPSEC_DEFAULT_EMBRYONIC_SA_TIMEOUT`: 1 minute.
pub const IPSEC_DEFAULT_EMBRYONIC_SA_TIMEOUT: i32 = 60;
/// `IPSEC_DEFAULT_PFS`.
pub const IPSEC_DEFAULT_PFS: i32 = 1;
/// `IPSEC_DEFAULT_SOFT_ALLOCATIONS`.
pub const IPSEC_DEFAULT_SOFT_ALLOCATIONS: i32 = 0;
/// `IPSEC_DEFAULT_EXP_ALLOCATIONS`.
pub const IPSEC_DEFAULT_EXP_ALLOCATIONS: i32 = 0;
/// `IPSEC_DEFAULT_SOFT_BYTES`.
pub const IPSEC_DEFAULT_SOFT_BYTES: i32 = 0;
/// `IPSEC_DEFAULT_EXP_BYTES`.
pub const IPSEC_DEFAULT_EXP_BYTES: i32 = 0;
/// `IPSEC_DEFAULT_SOFT_TIMEOUT`.
pub const IPSEC_DEFAULT_SOFT_TIMEOUT: i32 = 80000;
/// `IPSEC_DEFAULT_EXP_TIMEOUT`.
pub const IPSEC_DEFAULT_EXP_TIMEOUT: i32 = 86400;
/// `IPSEC_DEFAULT_SOFT_FIRST_USE`.
pub const IPSEC_DEFAULT_SOFT_FIRST_USE: i32 = 3600;
/// `IPSEC_DEFAULT_EXP_FIRST_USE`.
pub const IPSEC_DEFAULT_EXP_FIRST_USE: i32 = 7200;
/// `IPSEC_DEFAULT_DEF_ENC`.
pub const IPSEC_DEFAULT_DEF_ENC: &[u8] = b"aes";
/// `IPSEC_DEFAULT_DEF_AUTH`.
pub const IPSEC_DEFAULT_DEF_AUTH: &[u8] = b"hmac-sha1";
/// `IPSEC_DEFAULT_EXPIRE_ACQUIRE`.
pub const IPSEC_DEFAULT_EXPIRE_ACQUIRE: i32 = 30;
/// `IPSEC_DEFAULT_DEF_COMP`.
pub const IPSEC_DEFAULT_DEF_COMP: &[u8] = b"deflate";

/// `IPSP_POLICY_NONE`: no flags set.
pub const IPSP_POLICY_NONE: u8 = 0x0000;
/// `IPSP_POLICY_STATIC`: static policy.
pub const IPSP_POLICY_STATIC: u8 = 0x0002;

// Identity types

/// `IPSP_IDENTITY_NONE`.
pub const IPSP_IDENTITY_NONE: u16 = 0;
/// `IPSP_IDENTITY_PREFIX`.
pub const IPSP_IDENTITY_PREFIX: u16 = 1;
/// `IPSP_IDENTITY_FQDN`.
pub const IPSP_IDENTITY_FQDN: u16 = 2;
/// `IPSP_IDENTITY_USERFQDN`.
pub const IPSP_IDENTITY_USERFQDN: u16 = 3;
/// `IPSP_IDENTITY_ASN1_DN`.
pub const IPSP_IDENTITY_ASN1_DN: u16 = 4;

/// `TDBF_UNIQUE`: this should not be used by others.
pub const TDBF_UNIQUE: u32 = 0x00001;
/// `TDBF_TIMER`: absolute expiration timer in use.
pub const TDBF_TIMER: u32 = 0x00002;
/// `TDBF_BYTES`: check the byte counters.
pub const TDBF_BYTES: u32 = 0x00004;
/// `TDBF_ALLOCATIONS`: check the flows counters.
pub const TDBF_ALLOCATIONS: u32 = 0x00008;
/// `TDBF_INVALID`: this SPI is not valid yet/anymore.
pub const TDBF_INVALID: u32 = 0x00010;
/// `TDBF_FIRSTUSE`: expire after first use.
pub const TDBF_FIRSTUSE: u32 = 0x00020;
/// `TDBF_DELETED`: this TDB has already been deleted.
pub const TDBF_DELETED: u32 = 0x00040;
/// `TDBF_SOFT_TIMER`: soft expiration.
pub const TDBF_SOFT_TIMER: u32 = 0x00080;
/// `TDBF_SOFT_BYTES`: soft expiration.
pub const TDBF_SOFT_BYTES: u32 = 0x00100;
/// `TDBF_SOFT_ALLOCATIONS`: soft expiration.
pub const TDBF_SOFT_ALLOCATIONS: u32 = 0x00200;
/// `TDBF_SOFT_FIRSTUSE`: soft expiration.
pub const TDBF_SOFT_FIRSTUSE: u32 = 0x00400;
/// `TDBF_PFS`: ask for PFS from Key Mgmt.
pub const TDBF_PFS: u32 = 0x00800;
/// `TDBF_TUNNELING`: force IP-IP encapsulation.
pub const TDBF_TUNNELING: u32 = 0x01000;
/// `TDBF_USEDTUNNEL`: appended a tunnel header in past.
pub const TDBF_USEDTUNNEL: u32 = 0x10000;
/// `TDBF_UDPENCAP`: UDP encapsulation.
pub const TDBF_UDPENCAP: u32 = 0x20000;
/// `TDBF_PFSYNC`: TDB will be synced.
pub const TDBF_PFSYNC: u32 = 0x40000;
/// `TDBF_PFSYNC_RPL`: replay counter should be bumped.
pub const TDBF_PFSYNC_RPL: u32 = 0x80000;
/// `TDBF_ESN`: 64-bit sequence numbers (ESN).
pub const TDBF_ESN: u32 = 0x100000;
/// `TDBF_PFSYNC_SNAPPED`: entry is being dispatched to peer.
pub const TDBF_PFSYNC_SNAPPED: u32 = 0x200000;
/// `TDBF_IFACE`: entry policy is via `sec(4)`.
pub const TDBF_IFACE: u32 = 0x400000;

/// `TDBF_BITS`: the `%b` description of `tdb_flags`. The C's string gives `IFACE` the position
/// of `TDBF_PFSYNC_SNAPPED` and does not name the latter; each flag has its own here
/// (`docs/OPENBSD_BUGS.md`, 580).
pub const TDBF_BITS: &[u8] = b"\x10\x01UNIQUE\x02TIMER\x03BYTES\x04ALLOCATIONS\
\x05INVALID\x06FIRSTUSE\x07DELETED\x08SOFT_TIMER\
\x09SOFT_BYTES\x0aSOFT_ALLOCATIONS\x0bSOFT_FIRSTUSE\x0cPFS\
\x0dTUNNELING\
\x11USEDTUNNEL\x12UDPENCAP\x13PFSYNC\x14PFSYNC_RPL\
\x15ESN\x16PFSYNC_SNAPPED\x17IFACE";

/// `TDB_REPLAYWASTE`.
pub const TDB_REPLAYWASTE: u32 = 32;
/// `TDB_REPLAYMAX`.
pub const TDB_REPLAYMAX: u32 = 2100 + TDB_REPLAYWASTE;
/// `howmany(TDB_REPLAYMAX, 32)`: the words of the anti-replay window (`SEEN_SIZE` in
/// `ip_esp.c`).
pub const TDB_SEEN_WORDS: usize = TDB_REPLAYMAX.div_ceil(32) as usize;

/// `enum tdb_counters`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum TdbCounters {
    /// Input IPsec packets.
    TdbIpackets,
    /// Output IPsec packets.
    TdbOpackets,
    /// Input bytes.
    TdbIbytes,
    /// Output bytes.
    TdbObytes,
    /// Dropped on input.
    TdbIdrops,
    /// Dropped on output.
    TdbOdrops,
    /// Input bytes, decompressed.
    TdbIdecompbytes,
    /// Output bytes, uncompressed.
    TdbOuncompbytes,
    /// `tdb_ncounters`.
    TdbNcounters,
}

/// `tdb_ncounters`.
pub const TDB_NCOUNTERS: usize = TdbCounters::TdbNcounters as usize;

// xform IDs

/// `XF_IP4`: IP inside IP.
pub const XF_IP4: u16 = 1;
/// `XF_AH`: AH.
pub const XF_AH: u16 = 2;
/// `XF_ESP`: ESP.
pub const XF_ESP: u16 = 3;
/// `XF_TCPSIGNATURE`: TCP MD5 Signature option, RFC 2358.
pub const XF_TCPSIGNATURE: u16 = 5;
/// `XF_IPCOMP`: IPCOMP.
pub const XF_IPCOMP: u16 = 6;

// xform attributes

/// `XFT_AUTH`.
pub const XFT_AUTH: u16 = 0x0001;
/// `XFT_CONF`.
pub const XFT_CONF: u16 = 0x0100;
/// `XFT_COMP`.
pub const XFT_COMP: u16 = 0x1000;

/// `IPSEC_ZEROES_SIZE`: larger than an IP6 extension hdr.
pub const IPSEC_ZEROES_SIZE: usize = 256;

// Names for IPsec sysctl objects

/// `IPSEC_ENCDEBUG` (`IPCTL_ENCDEBUG`, 12).
pub const IPSEC_ENCDEBUG: i32 = 12;
/// `IPSEC_STATS` (`IPCTL_IPSEC_STATS`, 13).
pub const IPSEC_STATS: i32 = 13;
/// `IPSEC_EXPIRE_ACQUIRE` (14).
pub const IPSEC_EXPIRE_ACQUIRE: i32 = 14;
/// `IPSEC_EMBRYONIC_SA_TIMEOUT` (15).
pub const IPSEC_EMBRYONIC_SA_TIMEOUT: i32 = 15;
/// `IPSEC_REQUIRE_PFS` (16).
pub const IPSEC_REQUIRE_PFS: i32 = 16;
/// `IPSEC_SOFT_ALLOCATIONS` (17).
pub const IPSEC_SOFT_ALLOCATIONS: i32 = 17;
/// `IPSEC_ALLOCATIONS` (18).
pub const IPSEC_ALLOCATIONS: i32 = 18;
/// `IPSEC_SOFT_BYTES` (19).
pub const IPSEC_SOFT_BYTES: i32 = 19;
/// `IPSEC_BYTES` (20).
pub const IPSEC_BYTES: i32 = 20;
/// `IPSEC_TIMEOUT` (21).
pub const IPSEC_TIMEOUT: i32 = 21;
/// `IPSEC_SOFT_TIMEOUT` (22).
pub const IPSEC_SOFT_TIMEOUT: i32 = 22;
/// `IPSEC_SOFT_FIRSTUSE` (23).
pub const IPSEC_SOFT_FIRSTUSE: i32 = 23;
/// `IPSEC_FIRSTUSE` (24).
pub const IPSEC_FIRSTUSE: i32 = 24;
/// `IPSEC_MAXID`.
pub const IPSEC_MAXID: i32 = 25;

/// `IPSEC_ENC_AES`.
pub const IPSEC_ENC_AES: i32 = 0;
/// `IPSEC_ENC_AESCTR`.
pub const IPSEC_ENC_AESCTR: i32 = 1;
/// `IPSEC_ENC_3DES`.
pub const IPSEC_ENC_3DES: i32 = 2;
/// `IPSEC_ENC_BLOWFISH`.
pub const IPSEC_ENC_BLOWFISH: i32 = 3;
/// `IPSEC_ENC_CAST128`.
pub const IPSEC_ENC_CAST128: i32 = 4;

/// `IPSEC_AUTH_HMAC_SHA1`.
pub const IPSEC_AUTH_HMAC_SHA1: i32 = 0;
/// `IPSEC_AUTH_HMAC_RIPEMD160`.
pub const IPSEC_AUTH_HMAC_RIPEMD160: i32 = 1;
/// `IPSEC_AUTH_MD5`.
pub const IPSEC_AUTH_MD5: i32 = 2;
/// `IPSEC_AUTH_SHA2_256`.
pub const IPSEC_AUTH_SHA2_256: i32 = 3;
/// `IPSEC_AUTH_SHA2_384`.
pub const IPSEC_AUTH_SHA2_384: i32 = 4;
/// `IPSEC_AUTH_SHA2_512`.
pub const IPSEC_AUTH_SHA2_512: i32 = 5;

/// `IPSEC_COMP_DEFLATE`.
pub const IPSEC_COMP_DEFLATE: i32 = 0;

// Packet processing

/// `struct tdb_ident`: the data of a `PACKET_TAG_IPSEC_IN_DONE` or `_OUT_DONE` tag, which names
/// the SA the packet went through.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TdbIdent {
    /// `spi`: network order.
    pub spi: u32,
    /// `dst`.
    pub dst: SockaddrUnion,
    /// `proto`.
    pub proto: u8,
    /// The C compiler's padding after `proto`, named so that a tag has no byte unset.
    pub _pad: [u8; 3],
    /// `rdomain`.
    pub rdomain: u32,
}

crate::abi_pod!(TdbIdent {
    spi: u32,
    dst: SockaddrUnion,
    proto: u8,
    _pad: [u8; 3],
    rdomain: u32,
});

/// `IPSP_DF_INHERIT`.
pub const IPSP_DF_INHERIT: i32 = -1;
/// `IPSP_DF_OFF`.
pub const IPSP_DF_OFF: i32 = 0;
/// `IPSP_DF_ON`.
pub const IPSP_DF_ON: i32 = 1;

// The layout of `struct ipsecstat` on LP64 (amd64 and arm64 alike).
const _: () = {
    use core::mem::{align_of, offset_of, size_of};

    assert!(size_of::<Ipsecstat>() == 112 && align_of::<Ipsecstat>() == 8);
    assert!(offset_of!(Ipsecstat, ipsec_tunnels) == 0);
    assert!(offset_of!(Ipsecstat, ipsec_prevtunnels) == 8);
    assert!(offset_of!(Ipsecstat, ipsec_ipackets) == 16);
    assert!(offset_of!(Ipsecstat, ipsec_opackets) == 24);
    assert!(offset_of!(Ipsecstat, ipsec_ibytes) == 32);
    assert!(offset_of!(Ipsecstat, ipsec_obytes) == 40);
    assert!(offset_of!(Ipsecstat, ipsec_idecompbytes) == 48);
    assert!(offset_of!(Ipsecstat, ipsec_ouncompbytes) == 56);
    assert!(offset_of!(Ipsecstat, ipsec_idrops) == 64);
    assert!(offset_of!(Ipsecstat, ipsec_odrops) == 72);
    assert!(offset_of!(Ipsecstat, ipsec_crypto) == 80);
    assert!(offset_of!(Ipsecstat, ipsec_notdb) == 88);
    assert!(offset_of!(Ipsecstat, ipsec_noxform) == 96);
    assert!(offset_of!(Ipsecstat, ipsec_exctdb) == 104);
};

// The layout of `union sockaddr_union` and `struct sockaddr_encap` on LP64: the offsets the
// accessors use are the structures' own.
const _: () = {
    use core::mem::{align_of, offset_of};

    assert!(size_of::<SockaddrUnion>() == 28 && align_of::<SockaddrUnion>() == 4);
    assert!(size_of::<Sockaddr>() <= SIZEOF_SOCKADDR_IN6);
    assert!(offset_of!(Sockaddr, sa_len) == su_off::LEN);
    assert!(offset_of!(Sockaddr, sa_family) == su_off::FAMILY);
    assert!(offset_of!(Sockaddr, sa_data) == su_off::SA_DATA);
    assert!(size_of::<SockaddrIn>() == 16);
    assert!(offset_of!(SockaddrIn, sin_port) == su_off::PORT);
    assert!(offset_of!(SockaddrIn, sin_addr) == su_off::SIN_ADDR);
    assert!(offset_of!(SockaddrIn, sin_zero) == su_off::SIN_ZERO);
    assert!(size_of::<SockaddrIn6>() == 28);
    assert!(offset_of!(SockaddrIn6, sin6_port) == su_off::PORT);
    assert!(offset_of!(SockaddrIn6, sin6_flowinfo) == su_off::SIN6_FLOWINFO);
    assert!(offset_of!(SockaddrIn6, sin6_addr) == su_off::SIN6_ADDR);
    assert!(offset_of!(SockaddrIn6, sin6_scope_id) == su_off::SIN6_SCOPE_ID);
    assert!(size_of::<SockaddrEncap>() == SENT_LEN && align_of::<SockaddrEncap>() == 4);
};

// The layout of `struct tdb_ident` on LP64.
const _: () = {
    use core::mem::{align_of, offset_of};

    assert!(size_of::<TdbIdent>() == 40 && align_of::<TdbIdent>() == 4);
    assert!(offset_of!(TdbIdent, spi) == 0);
    assert!(offset_of!(TdbIdent, dst) == 4);
    assert!(offset_of!(TdbIdent, proto) == 32);
    assert!(offset_of!(TdbIdent, rdomain) == 36);
};
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;

    /// The `sin` view reads and writes the C's offsets: port and address in network order as
    /// the bytes stand, `sin_zero` last; the rest of the union is left as it was.
    #[test]
    fn sin_round_trip_at_the_c_offsets() {
        let sin = SockaddrIn {
            sin_len: 16,
            sin_family: 2,
            sin_port: u16::from_ne_bytes([0x12, 0x34]),
            sin_addr: InAddr {
                s_addr: u32::from_ne_bytes([10, 0, 0, 1]),
            },
            sin_zero: [1, 2, 3, 4, 5, 6, 7, -1],
        };
        let mut su = SockaddrUnion::new();
        su.as_bytes_mut()[16..].fill(0xaa);
        su.set_sin(&sin);
        assert_eq!(
            su.as_bytes()[..16],
            [16, 2, 0x12, 0x34, 10, 0, 0, 1, 1, 2, 3, 4, 5, 6, 7, 0xff]
        );
        assert!(su.as_bytes()[16..].iter().all(|&b| b == 0xaa));
        assert_eq!(su.sin(), sin);
        assert_eq!(su.sin_addr(), sin.sin_addr);
        assert_eq!(su.sa_bytes().len(), 16);
        let sa = su.sa();
        assert_eq!((sa.sa_len, sa.sa_family), (16, 2));
        assert_eq!(sa.sa_data[..6], [0x12, 0x34, 10, 0, 0, 1]);
        assert_eq!(SockaddrUnion::from_sin(&sin).sin(), sin);
    }

    /// The `sin6` view covers the whole union at the C's offsets.
    #[test]
    fn sin6_round_trip_at_the_c_offsets() {
        let mut addr = [0u8; 16];
        for (i, b) in addr.iter_mut().enumerate() {
            *b = 0x20 + i as u8;
        }
        let sin6 = SockaddrIn6 {
            sin6_len: 28,
            sin6_family: 24,
            sin6_port: u16::from_ne_bytes([0, 80]),
            sin6_flowinfo: u32::from_ne_bytes([1, 2, 3, 4]),
            sin6_addr: In6Addr::new(addr),
            sin6_scope_id: u32::from_ne_bytes([9, 8, 7, 6]),
        };
        let su = SockaddrUnion::from_sin6(&sin6);
        let b = su.as_bytes();
        assert_eq!(b[..8], [28, 24, 0, 80, 1, 2, 3, 4]);
        assert_eq!(b[8..24], addr);
        assert_eq!(b[24..], [9, 8, 7, 6]);
        assert_eq!(su.sin6(), sin6);
        assert_eq!(su.sin6_addr(), sin6.sin6_addr);
        assert_eq!(su.sa_bytes(), &b[..]);
    }

    /// `sa_bytes` never reads past the union, whatever `sa_len` says.
    #[test]
    fn sa_bytes_is_bounded_by_the_union() {
        let mut su = SockaddrUnion::new();
        su.set_sa_len(200);
        su.set_sa_family(0);
        assert_eq!(su.sa_bytes().len(), SIZEOF_SOCKADDR_IN6);
        assert_eq!(su.sa_family(), 0);
    }

    /// The `sen_*` accessors land on the C's offsets of both members of `Sen`.
    #[test]
    fn sockaddr_encap_offsets() {
        let mut e = SockaddrEncap::new();
        e.set_sen_len(SENT_LEN as u8);
        e.set_sen_family(30);
        e.set_sen_type(SENT_IP4);
        e.set_sen_direction(IPSP_DIRECTION_OUT);
        e.set_sen_ip_src(InAddr {
            s_addr: u32::from_ne_bytes([1, 2, 3, 4]),
        });
        e.set_sen_ip_dst(InAddr {
            s_addr: u32::from_ne_bytes([5, 6, 7, 8]),
        });
        e.set_sen_proto(17);
        e.set_sen_sport(u16::from_ne_bytes([0xab, 0xcd]));
        e.set_sen_dport(u16::from_ne_bytes([0xef, 0x01]));
        let b = e.as_bytes();
        assert_eq!(b[0..2], [48, 30]);
        assert_eq!(b[2..4], SENT_IP4.to_ne_bytes());
        assert_eq!(b[4], IPSP_DIRECTION_OUT);
        assert_eq!(b[8..16], [1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(b[16], 17);
        assert_eq!(b[18..22], [0xab, 0xcd, 0xef, 0x01]);

        let mut e6 = SockaddrEncap::new();
        e6.set_sen_type(SENT_IP6);
        e6.set_sen_ip6_direction(IPSP_DIRECTION_IN);
        e6.set_sen_ip6_src(In6Addr::new([0x11; 16]));
        e6.set_sen_ip6_dst(In6Addr::new([0x22; 16]));
        e6.set_sen_ip6_proto(6);
        e6.set_sen_ip6_sport(u16::from_ne_bytes([1, 2]));
        e6.set_sen_ip6_dport(u16::from_ne_bytes([3, 4]));
        let b = e6.as_bytes();
        assert_eq!(b[4], IPSP_DIRECTION_IN);
        assert!(b[8..24].iter().all(|&x| x == 0x11));
        assert!(b[24..40].iter().all(|&x| x == 0x22));
        assert_eq!(b[40], 6);
        assert_eq!(b[42..46], [1, 2, 3, 4]);
        assert_eq!(e6.sen_ip6_src(), In6Addr::new([0x11; 16]));
        assert_eq!(e6.sen_ip6_dport(), u16::from_ne_bytes([3, 4]));
        assert_eq!(SockaddrEncap::default(), SockaddrEncap::new());
    }

    /// `TDBF_BITS` names each flag at its bit (`%b`'s 1-origin position before the name).
    #[test]
    fn tdbf_bits_name_the_flags() {
        assert_eq!(TDBF_BITS[0], 16, "printed in hexadecimal");
        for (flag, name) in [
            (TDBF_UNIQUE, "UNIQUE"),
            (TDBF_TIMER, "TIMER"),
            (TDBF_BYTES, "BYTES"),
            (TDBF_ALLOCATIONS, "ALLOCATIONS"),
            (TDBF_INVALID, "INVALID"),
            (TDBF_FIRSTUSE, "FIRSTUSE"),
            (TDBF_DELETED, "DELETED"),
            (TDBF_SOFT_TIMER, "SOFT_TIMER"),
            (TDBF_SOFT_BYTES, "SOFT_BYTES"),
            (TDBF_SOFT_ALLOCATIONS, "SOFT_ALLOCATIONS"),
            (TDBF_SOFT_FIRSTUSE, "SOFT_FIRSTUSE"),
            (TDBF_PFS, "PFS"),
            (TDBF_TUNNELING, "TUNNELING"),
            (TDBF_USEDTUNNEL, "USEDTUNNEL"),
            (TDBF_UDPENCAP, "UDPENCAP"),
            (TDBF_PFSYNC, "PFSYNC"),
            (TDBF_PFSYNC_RPL, "PFSYNC_RPL"),
            (TDBF_ESN, "ESN"),
            (TDBF_PFSYNC_SNAPPED, "PFSYNC_SNAPPED"),
            (TDBF_IFACE, "IFACE"),
        ] {
            assert!(flag.is_power_of_two());
            let bit = u8::try_from(flag.trailing_zeros() + 1).unwrap();
            let mut fields = TDBF_BITS[1..].iter().enumerate().filter(|(_, b)| **b <= 32);
            let at = fields.find(|(_, b)| **b == bit).unwrap().0 + 2;
            assert!(TDBF_BITS[at..].starts_with(name.as_bytes()), "{name}");
        }
        assert_eq!(TDB_SEEN_WORDS, 67);
        assert_eq!(TDB_NCOUNTERS, 8);
    }

    /// `TDBF_BITS` is the header's string but for the fix of OPENBSD_BUGS 580: the flag at
    /// `TDBF_PFSYNC_SNAPPED`'s bit has its name, and `IFACE` moves to its own.
    #[test]
    #[ignore = "needs OPENBSD_SRC (just test-ref)"]
    fn tdbf_bits_match_the_c_header_but_for_the_fix() {
        let path = crate::base::reftest::openbsd_src().join("sys/netinet/ip_ipsp.h");
        let text = std::fs::read_to_string(path).unwrap();
        let start = text.find("#define TDBF_BITS").unwrap();
        let mut theirs = std::vec::Vec::new();
        for line in text[start..].lines() {
            for literal in line.split('"').skip(1).step_by(2) {
                let mut rest = literal.bytes().peekable();
                while let Some(b) = rest.next() {
                    if b != b'\\' {
                        theirs.push(b);
                        continue;
                    }
                    let mut n = 0;
                    while let Some(d @ b'0'..=b'7') = rest.peek().copied() {
                        n = n * 8 + (d - b'0');
                        rest.next();
                    }
                    theirs.push(n);
                }
            }
            if !line.ends_with('\\') {
                break;
            }
        }
        let iface = theirs.windows(6).position(|w| w == b"\x16IFACE").unwrap();
        theirs.splice(iface..iface + 6, *b"\x16PFSYNC_SNAPPED\x17IFACE");
        assert_eq!(theirs, TDBF_BITS);
    }
}
/* </TESTS> */
