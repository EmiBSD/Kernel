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
//!
//! ## Redesign
//! - N8.0d: `struct ipsecstat` and the indices of its per-CPU counters (`enum ipsec_counters`)
//!   moved here from `bsd`'s `sys/bsd/netinet/ip_ipsp.rs`, which re-exports them under LZ's path,
//!   so that the kernel's IPsec (N8.6) and `bsd`'s speak one ABI. Nothing was renamed and no size,
//!   offset or value changed; the rest of the header stays in `bsd`'s file.
//! - The statistics are `abi_pod!` (LZ had no `AbiPod` impl), with compile-time checks of the
//!   size, alignment and every field offset, the literals the C header gives on LP64.
//! - N8.6a: [`SockaddrUnion`] (with `SIZEOF_SOCKADDR_IN6`), [`SockaddrEncap`] (with
//!   `SENT_LEN`, its offsets and the `sen_*` accessor macros), `SENT_IP4`, `SENT_IP6`,
//!   `IPSP_DIRECTION_*` and the six policy types moved here from `bsd`'s file, which
//!   re-exports them, so that the kernel's PF_KEY conversions and `bsd`'s IPsec name one
//!   type. The union's `sa`, `sin` and `sin6` views, which LZ read and wrote with unaligned
//!   pointer copies (`unsafe`), are assembled and taken apart field by field from the bytes at
//!   the C offsets (no `unsafe`; the offsets are checked below against the structures').
//!   LZ's `copy_from_sa`, an `unsafe fn` copying a socket address from a raw pointer, had no
//!   caller and is gone (`lineage.toml`); its safe equivalent is a slice copy into
//!   [`SockaddrUnion::as_bytes_mut`]. The two raw-pointer views (`as_sockaddr_ptr`,
//!   `as_sockaddr_mut_ptr`) stay for `bsd`'s routing calls until N8.7 (`docs/SCAFFOLDING.md`).

use core::mem::size_of;

use crate::base::types::SaFamily;
use crate::net::socket::Sockaddr;
use crate::netinet::in_::{InAddr, SockaddrIn};
use crate::netinet6::in6::{In6Addr, SockaddrIn6};

/// `sizeof(struct sockaddr_in6)`, the largest member of `union sockaddr_union`.
pub const SIZEOF_SOCKADDR_IN6: usize = size_of::<SockaddrIn6>();

/// `union sockaddr_union`: a `struct sockaddr`, `struct sockaddr_in` or `struct
/// sockaddr_in6`, as the bytes of the largest (see the deviations).
#[repr(C, align(4))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SockaddrUnion {
    bytes: [u8; SIZEOF_SOCKADDR_IN6],
}

// A `#[repr(C)]` byte array: no holes, so `struct tdb_ident` can be read out of a packet
// tag's bytes with `hal::mem::pod`.
crate::abi_pod!(SockaddrUnion {
    bytes: [u8; SIZEOF_SOCKADDR_IN6]
});

/// Byte offsets of the `sin` and `sin6` members inside the union (checked below against
/// `offset_of!` of the structures).
mod su_off {
    /// `sa_len`, `sin_len`, `sin6_len`.
    pub const LEN: usize = 0;
    /// `sa_family`, `sin_family`, `sin6_family`.
    pub const FAMILY: usize = 1;
    /// `sa_data`.
    pub const SA_DATA: usize = 2;
    /// `sin_port`, `sin6_port`.
    pub const PORT: usize = 2;
    /// `sin_addr`.
    pub const SIN_ADDR: usize = 4;
    /// `sin_zero`.
    pub const SIN_ZERO: usize = 8;
    /// `sin6_flowinfo`.
    pub const SIN6_FLOWINFO: usize = 4;
    /// `sin6_addr`.
    pub const SIN6_ADDR: usize = 8;
    /// `sin6_scope_id`.
    pub const SIN6_SCOPE_ID: usize = 24;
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
            sin_zero: self
                .array_at::<8>(su_off::SIN_ZERO)
                .map(|b| b.cast_signed()),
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

    /// The union as a `struct sockaddr *`, for `bsd`'s routing calls (a raw pointer made
    /// without `unsafe`; dereferencing it is the caller's).
    pub fn as_sockaddr_ptr(&self) -> *const Sockaddr {
        self.bytes.as_ptr().cast()
    }

    /// The union as a writable `struct sockaddr *` (`&su.sa`), as [`Self::as_sockaddr_ptr`].
    pub fn as_sockaddr_mut_ptr(&mut self) -> *mut Sockaddr {
        self.bytes.as_mut_ptr().cast()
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

/// Byte offsets inside `struct sockaddr_encap` (LP64, as the C compiler lays it out).
mod sen_off {
    pub const LEN: usize = 0;
    pub const FAMILY: usize = 1;
    pub const TYPE: usize = 2;
    /// `Sen` starts at 4 (4-byte aligned: `struct in_addr`).
    pub const SEN: usize = 4;
    pub const DIRECTION: usize = SEN;
    pub const IP_SRC: usize = SEN + 4;
    pub const IP_DST: usize = SEN + 8;
    pub const PROTO: usize = SEN + 12;
    pub const SPORT: usize = SEN + 14;
    pub const DPORT: usize = SEN + 16;
    pub const IP6_SRC: usize = SEN + 4;
    pub const IP6_DST: usize = SEN + 20;
    pub const IP6_PROTO: usize = SEN + 36;
    pub const IP6_SPORT: usize = SEN + 38;
    pub const IP6_DPORT: usize = SEN + 40;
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
        assert_eq!(su.as_sockaddr_ptr(), su.as_bytes().as_ptr().cast());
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
}
/* </TESTS> */
