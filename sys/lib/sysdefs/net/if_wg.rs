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
 * Copyright (C) 2015-2020 Jason A. Donenfeld <Jason@zx2c4.com>. All Rights Reserved.
 * Copyright (C) 2019-2020 Matt Dunwoodie <ncon@noconroy.net>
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
//! `<net/if_wg.h>`: the public interface to the WireGuard network interface, `wg(4)`, used by
//! tools such as ifconfig(8) and wg(8): `SIOCSWG`/`SIOCGWG` carry a [`WgDataIo`] whose
//! `wgd_interface` points at a [`WgInterfaceIo`] followed by its peers ([`WgPeerIo`]), each
//! followed by its allowed IPs ([`WgAipIo`]).
//!
//! Upstream: sys/net/if_wg.h @ 3ce1f3f79392
//! Upstream: sys/net/if_wg.c @ 3ce1f3f79392
//! LZ: sys/net/if_wg.rs@e8249449d905
//!
//! ## Deviations
//! - The C unions are byte images with accessors: [`WgAipAddr`] (an `in_addr` or an
//!   `in6_addr`) and [`WgPeerEndpoint`] (a `sockaddr`, `sockaddr_in` or `sockaddr_in6`), both
//!   4-aligned as the C's. Holes the C compiler leaves are named `_pad0` fields.
//! - The flexible arrays `p_aips[]` and `i_peers[]` are not members: the records follow the
//!   structure in the caller's memory, and `wgd_interface` is a user address (`usize`).
//!
//! ## Redesign
//! - N8.0d: the header's data (`WG_KEY_LEN`, `SIOCSWG`, `SIOCGWG`, `struct wg_aip_io`,
//!   `union wg_aip_addr`, the `WG_PEER_*` flags, `struct wg_peer_io`, `union
//!   wg_peer_endpoint`, the `WG_INTERFACE_*` flags, `struct wg_interface_io`, `struct
//!   wg_data_io`) moved here from `bsd`'s `if_wg.rs` for the kernel's `wg(4)`
//!   (`kernel::net::if_wg`, N8.4b, which took that file's place). Nothing was
//!   renamed and no size, offset or number changed.
//! - The three hand-written `unsafe impl AbiPod` (`WgAipIo`, `WgPeerIo`, `WgInterfaceIo`) are
//!   `abi_pod!`, which proves at compile time that the listed fields tile each structure;
//!   `WgAipAddr`, `WgPeerEndpoint` and `WgDataIo` are `abi_pod!` too, as the fields of the
//!   others or the ioctls' argument.
//! - `WgPeerEndpoint`'s views (`sa_sa`, `sa_sin`, `set_sa_sin`, `sa_sin6`, `set_sa_sin6`), five
//!   unaligned reads and writes through a cast pointer in LZ, are field-wise decoders and
//!   encoders over the union's bytes, in native order, as `Ifreq`'s accessors
//!   (`crate::net::if_`): the same bytes, no `unsafe`. LZ's `as_storage`, a `struct
//!   sockaddr_storage` for the cookie functions, went at N8.4a: they take the union itself.
//! - Compile-time checks of every structure's size, alignment and field offsets and of the two
//!   ioctl numbers, the literals the C header gives on LP64.
//! - N9.0.7: `c_abi!` binds every public item to its C name, and `crate::check` holds its value
//!   or layout to the header's in every build.
//!   The C's flexible members `p_aips[]` and `i_peers[]` are zero-length arrays now (the check
//!   asks for them); no size and no offset moved.

use crate::base::ioccom::_iowr;
use crate::base::types::{InPort, SaFamily};
use crate::net::if_::{IFDESCRSIZE, IFNAMSIZ};
use crate::net::socket::Sockaddr;
use crate::netinet::in_::{InAddr, SockaddrIn};
use crate::netinet6::in6::{In6Addr, SockaddrIn6};
use crate::time::_time::Timespec;

crate::c_abi! {
    after "sys/types.h", "sys/ioctl.h", "sys/socket.h", "netinet/in.h";
    union wg_aip_addr = WgAipAddr { addr_bytes = "addr_ipv6" };
    struct wg_aip_io = WgAipIo;
    union wg_peer_endpoint = WgPeerEndpoint { sa_bytes = "sa_sin6" };
    struct wg_peer_io = WgPeerIo { p_aips: flex "p_aips" };
    struct wg_interface_io = WgInterfaceIo { i_peers: flex "i_peers" };
    struct wg_data_io = WgDataIo;
}

/// `WG_KEY_LEN`.
pub const WG_KEY_LEN: usize = 32;

// These ioctls do not need a NETLOCK as they use their own locks to serialise access.

/// `SIOCSWG`: configure the interface and its peers.
pub const SIOCSWG: u64 = _iowr::<WgDataIo>(b'i', 210);
/// `SIOCGWG`: read the configuration back.
pub const SIOCGWG: u64 = _iowr::<WgDataIo>(b'i', 211);

/// `union wg_aip_addr`: `addr_bytes` (the first byte of the others), `addr_ipv4` (`struct
/// in_addr`) and `addr_ipv6` (`struct in6_addr`), as the bytes of the longest.
#[repr(C, align(4))]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WgAipAddr {
    /// The union's bytes, network order.
    pub addr_bytes: [u8; 16],
}

crate::abi_pod!(WgAipAddr {
    addr_bytes: [u8; 16]
});

impl WgAipAddr {
    /// `a_ipv4` (`a_addr.addr_ipv4`).
    pub fn addr_ipv4(&self) -> InAddr {
        InAddr {
            s_addr: u32::from_ne_bytes([
                self.addr_bytes[0],
                self.addr_bytes[1],
                self.addr_bytes[2],
                self.addr_bytes[3],
            ]),
        }
    }

    /// Stores `a_ipv4`.
    pub fn set_addr_ipv4(&mut self, a: InAddr) {
        self.addr_bytes[..4].copy_from_slice(&a.s_addr.to_ne_bytes());
    }

    /// `a_ipv6` (`a_addr.addr_ipv6`).
    pub fn addr_ipv6(&self) -> In6Addr {
        In6Addr::new(self.addr_bytes)
    }

    /// Stores `a_ipv6`.
    pub fn set_addr_ipv6(&mut self, a: In6Addr) {
        self.addr_bytes = a.s6_addr;
    }
}

/// `struct wg_aip_io`: an allowed IP of a peer.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WgAipIo {
    /// `a_af`.
    pub a_af: SaFamily,
    /// The C compiler's hole before `a_cidr`.
    pub _pad0: [u8; 3],
    /// `a_cidr`: the prefix length.
    pub a_cidr: i32,
    /// `a_addr`.
    pub a_addr: WgAipAddr,
}

crate::abi_pod!(WgAipIo {
    a_af: SaFamily,
    _pad0: [u8; 3],
    a_cidr: i32,
    a_addr: WgAipAddr,
});

/// `WG_PEER_HAS_PUBLIC`.
pub const WG_PEER_HAS_PUBLIC: i32 = 1 << 0;
/// `WG_PEER_HAS_PSK`.
pub const WG_PEER_HAS_PSK: i32 = 1 << 1;
/// `WG_PEER_HAS_PKA`.
pub const WG_PEER_HAS_PKA: i32 = 1 << 2;
/// `WG_PEER_HAS_ENDPOINT`.
pub const WG_PEER_HAS_ENDPOINT: i32 = 1 << 3;
/// `WG_PEER_REPLACE_AIPS`.
pub const WG_PEER_REPLACE_AIPS: i32 = 1 << 4;
/// `WG_PEER_REMOVE`.
pub const WG_PEER_REMOVE: i32 = 1 << 5;
/// `WG_PEER_UPDATE`.
pub const WG_PEER_UPDATE: i32 = 1 << 6;
/// `WG_PEER_SET_DESCRIPTION`.
pub const WG_PEER_SET_DESCRIPTION: i32 = 1 << 7;

/// `sizeof(union wg_peer_endpoint)`: a `struct sockaddr_in6`, its longest member.
const WG_PEER_ENDPOINT_LEN: usize = size_of::<SockaddrIn6>();

/// `union wg_peer_endpoint`: `sa_sa` (`struct sockaddr`), `sa_sin` (`struct sockaddr_in`) and
/// `sa_sin6` (`struct sockaddr_in6`), as the bytes of the longest.
#[repr(C, align(4))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WgPeerEndpoint {
    /// The union's bytes.
    pub sa_bytes: [u8; WG_PEER_ENDPOINT_LEN],
}

crate::abi_pod!(WgPeerEndpoint {
    sa_bytes: [u8; WG_PEER_ENDPOINT_LEN]
});

impl WgPeerEndpoint {
    /// `p_sa`: the `struct sockaddr` view (the union's first 16 bytes).
    pub const fn sa_sa(&self) -> Sockaddr {
        let b = &self.sa_bytes;
        let mut sa_data = [0u8; 14];
        let mut i = 0;
        while i < 14 {
            sa_data[i] = b[2 + i];
            i += 1;
        }
        Sockaddr {
            sa_len: b[0],
            sa_family: b[1],
            sa_data,
        }
    }

    /// `p_sin`: the `struct sockaddr_in` view (the union's first 16 bytes).
    pub const fn sa_sin(&self) -> SockaddrIn {
        let b = &self.sa_bytes;
        let mut sin_zero = [0i8; 8];
        let mut i = 0;
        while i < 8 {
            sin_zero[i] = i8::from_ne_bytes([b[8 + i]]);
            i += 1;
        }
        SockaddrIn {
            sin_len: b[0],
            sin_family: b[1],
            sin_port: ne_u16(b, 2),
            sin_addr: InAddr {
                s_addr: ne_u32(b, 4),
            },
            sin_zero,
        }
    }

    /// Stores a `struct sockaddr_in` (`memcpy(&p_sin, ...)`): the union's first 16 bytes, the
    /// rest unchanged.
    pub fn set_sa_sin(&mut self, sin: &SockaddrIn) {
        let b = &mut self.sa_bytes;
        b[0] = sin.sin_len;
        b[1] = sin.sin_family;
        b[2..4].copy_from_slice(&sin.sin_port.to_ne_bytes());
        b[4..8].copy_from_slice(&sin.sin_addr.s_addr.to_ne_bytes());
        for (d, z) in b[8..16].iter_mut().zip(sin.sin_zero) {
            *d = z.to_ne_bytes()[0];
        }
    }

    /// `p_sin6`: the `struct sockaddr_in6` view (the whole union).
    pub const fn sa_sin6(&self) -> SockaddrIn6 {
        let b = &self.sa_bytes;
        let mut s6_addr = [0u8; 16];
        let mut i = 0;
        while i < 16 {
            s6_addr[i] = b[8 + i];
            i += 1;
        }
        SockaddrIn6 {
            sin6_len: b[0],
            sin6_family: b[1],
            sin6_port: ne_u16(b, 2),
            sin6_flowinfo: ne_u32(b, 4),
            sin6_addr: In6Addr::new(s6_addr),
            sin6_scope_id: ne_u32(b, 24),
        }
    }

    /// Stores a `struct sockaddr_in6`: the whole union.
    pub fn set_sa_sin6(&mut self, sin6: &SockaddrIn6) {
        let b = &mut self.sa_bytes;
        b[0] = sin6.sin6_len;
        b[1] = sin6.sin6_family;
        b[2..4].copy_from_slice(&sin6.sin6_port.to_ne_bytes());
        b[4..8].copy_from_slice(&sin6.sin6_flowinfo.to_ne_bytes());
        b[8..24].copy_from_slice(&sin6.sin6_addr.s6_addr);
        b[24..28].copy_from_slice(&sin6.sin6_scope_id.to_ne_bytes());
    }

    /// `p_sa.sa_len`.
    pub const fn sa_len(&self) -> u8 {
        self.sa_bytes[0]
    }

    /// `p_sa.sa_family`.
    pub const fn sa_family(&self) -> SaFamily {
        self.sa_bytes[1]
    }
}

impl Default for WgPeerEndpoint {
    fn default() -> Self {
        Self {
            sa_bytes: [0; WG_PEER_ENDPOINT_LEN],
        }
    }
}

/// `struct wg_peer_io`: a peer, followed in memory by its `p_aips_count` allowed IPs.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WgPeerIo {
    /// `p_flags`: `WG_PEER_*`.
    pub p_flags: i32,
    /// `p_protocol_version`.
    pub p_protocol_version: i32,
    /// `p_public`.
    pub p_public: [u8; WG_KEY_LEN],
    /// `p_psk`.
    pub p_psk: [u8; WG_KEY_LEN],
    /// `p_pka`: the persistent keepalive interval.
    pub p_pka: u16,
    /// The C compiler's hole before `p_endpoint`.
    pub _pad0: [u8; 2],
    /// `p_endpoint` (`p_sa`, `p_sin`, `p_sin6`).
    pub p_endpoint: WgPeerEndpoint,
    /// `p_txbytes`.
    pub p_txbytes: u64,
    /// `p_rxbytes`.
    pub p_rxbytes: u64,
    /// `p_last_handshake`: nanotime.
    pub p_last_handshake: Timespec,
    /// `p_description`.
    pub p_description: [u8; IFDESCRSIZE],
    /// `p_aips_count`.
    pub p_aips_count: usize,
    /// `p_aips[]`: the allowed IPs follow.
    pub p_aips: [WgAipIo; 0],
}

crate::abi_pod!(WgPeerIo {
    p_flags: i32,
    p_protocol_version: i32,
    p_public: [u8; WG_KEY_LEN],
    p_psk: [u8; WG_KEY_LEN],
    p_pka: u16,
    _pad0: [u8; 2],
    p_endpoint: WgPeerEndpoint,
    p_txbytes: u64,
    p_rxbytes: u64,
    p_last_handshake: Timespec,
    p_description: [u8; IFDESCRSIZE],
    p_aips_count: usize,
    p_aips: [WgAipIo; 0],
});

impl Default for WgPeerIo {
    fn default() -> Self {
        Self {
            p_flags: 0,
            p_protocol_version: 0,
            p_public: [0; WG_KEY_LEN],
            p_psk: [0; WG_KEY_LEN],
            p_pka: 0,
            _pad0: [0; 2],
            p_endpoint: WgPeerEndpoint::default(),
            p_txbytes: 0,
            p_rxbytes: 0,
            p_last_handshake: Timespec::default(),
            p_description: [0; IFDESCRSIZE],
            p_aips_count: 0,
            p_aips: [],
        }
    }
}

/// `WG_INTERFACE_HAS_PUBLIC`.
pub const WG_INTERFACE_HAS_PUBLIC: u8 = 1 << 0;
/// `WG_INTERFACE_HAS_PRIVATE`.
pub const WG_INTERFACE_HAS_PRIVATE: u8 = 1 << 1;
/// `WG_INTERFACE_HAS_PORT`.
pub const WG_INTERFACE_HAS_PORT: u8 = 1 << 2;
/// `WG_INTERFACE_HAS_RTABLE`.
pub const WG_INTERFACE_HAS_RTABLE: u8 = 1 << 3;
/// `WG_INTERFACE_REPLACE_PEERS`.
pub const WG_INTERFACE_REPLACE_PEERS: u8 = 1 << 4;

/// `struct wg_interface_io`: the interface, followed in memory by its `i_peers_count` peers.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WgInterfaceIo {
    /// `i_flags`: `WG_INTERFACE_*`.
    pub i_flags: u8,
    /// The C compiler's hole before `i_port`.
    pub _pad0: u8,
    /// `i_port`: host order.
    pub i_port: InPort,
    /// `i_rtable`.
    pub i_rtable: i32,
    /// `i_public`.
    pub i_public: [u8; WG_KEY_LEN],
    /// `i_private`.
    pub i_private: [u8; WG_KEY_LEN],
    /// `i_peers_count`.
    pub i_peers_count: usize,
    /// `i_peers[]`: the peers follow.
    pub i_peers: [WgPeerIo; 0],
}

crate::abi_pod!(WgInterfaceIo {
    i_flags: u8,
    _pad0: u8,
    i_port: InPort,
    i_rtable: i32,
    i_public: [u8; WG_KEY_LEN],
    i_private: [u8; WG_KEY_LEN],
    i_peers_count: usize,
    i_peers: [WgPeerIo; 0],
});

/// `struct wg_data_io`: the argument of `SIOCSWG`/`SIOCGWG`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WgDataIo {
    /// `wgd_name`: the interface.
    pub wgd_name: [u8; IFNAMSIZ],
    /// `wgd_size`: total size of the memory pointed to by `wgd_interface`.
    pub wgd_size: usize,
    /// `wgd_interface`: a user address (`struct wg_interface_io *`).
    pub wgd_interface: usize,
}

crate::abi_pod!(WgDataIo {
    wgd_name: [u8; IFNAMSIZ],
    wgd_size: usize,
    wgd_interface: usize,
});

/// The two bytes at `b[o..o + 2]`, native order.
const fn ne_u16(b: &[u8; WG_PEER_ENDPOINT_LEN], o: usize) -> u16 {
    u16::from_ne_bytes([b[o], b[o + 1]])
}

/// The four bytes at `b[o..o + 4]`, native order.
const fn ne_u32(b: &[u8; WG_PEER_ENDPOINT_LEN], o: usize) -> u32 {
    u32::from_ne_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}

// The layouts of `<net/if_wg.h>` on LP64 (amd64 and arm64 alike) and the two ioctl numbers.
const _: () = {
    use core::mem::{align_of, offset_of, size_of};

    assert!(size_of::<WgAipAddr>() == 16 && align_of::<WgAipAddr>() == 4);
    assert!(offset_of!(WgAipAddr, addr_bytes) == 0);

    assert!(size_of::<WgAipIo>() == 24 && align_of::<WgAipIo>() == 4);
    assert!(offset_of!(WgAipIo, a_af) == 0);
    assert!(offset_of!(WgAipIo, _pad0) == 1);
    assert!(offset_of!(WgAipIo, a_cidr) == 4);
    assert!(offset_of!(WgAipIo, a_addr) == 8);

    assert!(size_of::<WgPeerEndpoint>() == 28 && align_of::<WgPeerEndpoint>() == 4);
    assert!(offset_of!(WgPeerEndpoint, sa_bytes) == 0);

    assert!(size_of::<WgPeerIo>() == 208 && align_of::<WgPeerIo>() == 8);
    assert!(offset_of!(WgPeerIo, p_flags) == 0);
    assert!(offset_of!(WgPeerIo, p_protocol_version) == 4);
    assert!(offset_of!(WgPeerIo, p_public) == 8);
    assert!(offset_of!(WgPeerIo, p_psk) == 40);
    assert!(offset_of!(WgPeerIo, p_pka) == 72);
    assert!(offset_of!(WgPeerIo, _pad0) == 74);
    assert!(offset_of!(WgPeerIo, p_endpoint) == 76);
    assert!(offset_of!(WgPeerIo, p_txbytes) == 104);
    assert!(offset_of!(WgPeerIo, p_rxbytes) == 112);
    assert!(offset_of!(WgPeerIo, p_last_handshake) == 120);
    assert!(offset_of!(WgPeerIo, p_description) == 136);
    assert!(offset_of!(WgPeerIo, p_aips_count) == 200);

    assert!(size_of::<WgInterfaceIo>() == 80 && align_of::<WgInterfaceIo>() == 8);
    assert!(offset_of!(WgInterfaceIo, i_flags) == 0);
    assert!(offset_of!(WgInterfaceIo, _pad0) == 1);
    assert!(offset_of!(WgInterfaceIo, i_port) == 2);
    assert!(offset_of!(WgInterfaceIo, i_rtable) == 4);
    assert!(offset_of!(WgInterfaceIo, i_public) == 8);
    assert!(offset_of!(WgInterfaceIo, i_private) == 40);
    assert!(offset_of!(WgInterfaceIo, i_peers_count) == 72);

    assert!(size_of::<WgDataIo>() == 32 && align_of::<WgDataIo>() == 8);
    assert!(offset_of!(WgDataIo, wgd_name) == 0);
    assert!(offset_of!(WgDataIo, wgd_size) == 16);
    assert!(offset_of!(WgDataIo, wgd_interface) == 24);

    assert!(SIOCSWG == 0xc020_69d2);
    assert!(SIOCGWG == 0xc020_69d3);
};
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn peer_endpoint_views_round_trip() {
        // A `sockaddr_in6` fills the union; its view gives it back, and the `sockaddr`
        // view reads its first 16 bytes.
        let mut e = WgPeerEndpoint::default();
        let sin6 = SockaddrIn6 {
            sin6_len: 28,
            sin6_family: 24,
            sin6_port: 0x1234,
            sin6_flowinfo: 0x0506_0708,
            sin6_addr: In6Addr::new([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16]),
            sin6_scope_id: 0x0a0b_0c0d,
        };
        e.set_sa_sin6(&sin6);
        assert_eq!(e.sa_sin6(), sin6);
        assert_eq!(e.sa_len(), 28);
        assert_eq!(e.sa_family(), 24);
        assert_eq!(e.sa_bytes[2..4], 0x1234u16.to_ne_bytes());
        assert_eq!(e.sa_bytes[24..28], 0x0a0b_0c0du32.to_ne_bytes());
        let sa = e.sa_sa();
        assert_eq!((sa.sa_len, sa.sa_family), (28, 24));
        assert_eq!(sa.sa_data, e.sa_bytes[2..16]);

        // A `sockaddr_in` writes the first 16 bytes and leaves the rest as it was.
        let sin = SockaddrIn {
            sin_len: 16,
            sin_family: 2,
            sin_port: 0x5678,
            sin_addr: InAddr {
                s_addr: 0x0a00_0001,
            },
            sin_zero: [-1, 0, 1, 2, 3, 4, 5, 6],
        };
        e.set_sa_sin(&sin);
        assert_eq!(e.sa_sin(), sin);
        assert_eq!(e.sa_bytes[8], 0xff);
        assert_eq!(e.sa_bytes[16..24], [9, 10, 11, 12, 13, 14, 15, 16]);
        assert_eq!(e.sa_bytes[24..28], 0x0a0b_0c0du32.to_ne_bytes());
    }

    #[test]
    fn aip_addr_views_round_trip() {
        let mut a = WgAipAddr::default();
        a.set_addr_ipv4(InAddr {
            s_addr: 0x0102_0304,
        });
        assert_eq!(a.addr_ipv4().s_addr, 0x0102_0304);
        let v6 = In6Addr::new([0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        a.set_addr_ipv6(v6);
        assert_eq!(a.addr_ipv6(), v6);
    }
}
/* </TESTS> */
