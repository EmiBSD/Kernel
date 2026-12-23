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
//! IPsec input processing: `netinet/ipsec_input.c`. The sysctls of IPsec, ESP, AH and IPComp,
//! and the walk over the extension headers of an IPv6 packet, [`ipsec_protoff`].
//!
//! Upstream: sys/netinet/ipsec_input.c @ 3ce1f3f79392
//! LZ: sys/netinet/ipsec_input.rs@e8249449d905
//!
//! Status: unwired until N8.7 (decision 59).
//!
//! ## Deviations
//! - A header chain that ends past the packet is a malformed packet (-1): the C's
//!   `m_copydata` is `panic(9)` there. No caller reaches it: `ip_deliver` drops a packet
//!   shorter than its offset (ip_input.c:809), and every header the walk crosses to reach
//!   that offset is 8 bytes at least, so each two-byte copy is inside the packet.
//! - Kept as the C, docs/OPENBSD_BUGS.md row 713: the name of an algorithm given to a sysctl
//!   may be cut short, the first that begins with it is taken.
//!
//! ## Redesign
//! - The C's `do` .. `while` over a `struct ip6_ext` copied out of the chain at each step ->
//!   the same walk with the bound checked before the copy; one function for both families.
//! - The counters are the protocols' own statics, per CPU (`ESPCOUNTERS`, `AHCOUNTERS`,
//!   `IPCOMPCOUNTERS`, `IPSEC_COUNTERS`): [`ipsec_init`] has only the SA database to make.
//! - Three `*_sysctl` functions of one body -> one, [`protocol_sysctl`], over each protocol's
//!   table and counters; the lists of algorithms end where the slice does, not at a `NULL`.

use core::mem::{offset_of, size_of};
use core::sync::atomic::{AtomicI32, Ordering};

use hal::sync::percpu::Counters;
use libkern::string::strlcpy::strlcpy;
use libkern::string::strncasecmp::strncasecmp;
use libkern::string::strnlen::strnlen;
use sysdefs::base::errno::Errno;
use sysdefs::net::socket::{AF_INET, AF_INET6};
use sysdefs::netinet::in_::{
    IPCTL_IPSEC_AUTH_ALGORITHM, IPCTL_IPSEC_ENC_ALGORITHM, IPCTL_IPSEC_IPCOMP_ALGORITHM,
    IPCTL_IPSEC_STATS, IPPROTO_AH,
};
use sysdefs::netinet::ip::Ip;
use sysdefs::netinet::ip_ah::{AHCTL_ENABLE, AHCTL_STATS, Ahstat};
use sysdefs::netinet::ip_esp::{
    ESPCTL_ENABLE, ESPCTL_STATS, ESPCTL_UDPENCAP_ENABLE, ESPCTL_UDPENCAP_PORT, Espstat,
};
use sysdefs::netinet::ip_ipcomp::{IPCOMPCTL_ENABLE, IPCOMPCTL_STATS, Ipcompstat};
use sysdefs::netinet::ip_ipsp::{self as mib, Ipsecstat};
use sysdefs::netinet::ip6::{Ip6Ext, Ip6Hdr};
use sysdefs::proc::sysctl::SysctlBoundedArgs;

use crate::assert::kassert;
use crate::base::sysctl::{SysctlReq, bounded_arr, rdstruct, tstring};
use crate::net::if_::unhandled_af;
use crate::net::ipsec_hooks::{
    AH_ENABLE, ENCDEBUG, ESP_ENABLE, IPCOMP_ENABLE, IPSEC_DEF_AUTH, IPSEC_DEF_COMP, IPSEC_DEF_ENC,
    IPSEC_EXP_ALLOCATIONS, IPSEC_EXP_BYTES, IPSEC_EXP_FIRST_USE, IPSEC_EXP_TIMEOUT,
    IPSEC_EXPIRE_ACQUIRE, IPSEC_KEEP_INVALID, IPSEC_REQUIRE_PFS, IPSEC_SOFT_ALLOCATIONS,
    IPSEC_SOFT_BYTES, IPSEC_SOFT_FIRST_USE, IPSEC_SOFT_TIMEOUT, UDPENCAP_ENABLE, UDPENCAP_PORT,
};
use crate::net::mbuf::{Mbuf, m_copydata};
use crate::netinet::ip_ah::AHCOUNTERS;
use crate::netinet::ip_esp::ESPCOUNTERS;
use crate::netinet::ip_ipcomp::IPCOMPCOUNTERS;
use crate::netinet::ip_ipsp::{IPSEC_COUNTERS, ipsp_init};
use crate::netinet6::ip6_output::ip6_load;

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
pub fn ipsec_init() {
    ipsp_init();
}

/// `ipsec_sysctl(name, ..)`: the names of `net.inet.ip` that are IPsec's (`ipsec-*`,
/// `encdebug`). `name` is what follows `net.inet.ip`, one component or more.
pub fn ipsec_sysctl(name: &[i32], req: &mut SysctlReq<'_>) -> Result<(), Errno> {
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

    let len = strnlen(&buf, buf.len());
    if len == 0 {
        return Err(Errno::EINVAL);
    }
    let (_, new) = algs
        .iter()
        .find(|(name, _)| strncasecmp(&buf, name, len) == 0)
        .ok_or(Errno::EINVAL)?;
    if *new != old {
        var.store(*new, Ordering::Relaxed);
    }
    Ok(())
}

/// `esp_sysctl(name, ..)`: `net.inet.esp`.
pub fn esp_sysctl(name: &[i32], req: &mut SysctlReq<'_>) -> Result<(), Errno> {
    protocol_sysctl(name, ESPCTL_STATS, &ESPCOUNTERS, &ESPCTL_VARS, req)
}

/// `ah_sysctl(name, ..)`: `net.inet.ah`.
pub fn ah_sysctl(name: &[i32], req: &mut SysctlReq<'_>) -> Result<(), Errno> {
    protocol_sysctl(name, AHCTL_STATS, &AHCOUNTERS, &AHCTL_VARS, req)
}

/// `ipcomp_sysctl(name, ..)`: `net.inet.ipcomp`.
pub fn ipcomp_sysctl(name: &[i32], req: &mut SysctlReq<'_>) -> Result<(), Errno> {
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

/// `ipsec_protoff(m, off, af)`: find the offset of the next protocol field in the header
/// before the one at `off`: the IPv4 header's `ip_p`, or the `ip6_nxt` or `ip6e_nxt` that
/// leads to `off` in the packet's IPv6 header chain; -1 for a chain with no header there.
/// The IPv6 header is in the first mbuf.
pub fn ipsec_protoff(m: &Mbuf, off: i32, af: i32) -> i32 {
    const INET: i32 = AF_INET as i32;
    const INET6: i32 = AF_INET6 as i32;
    const HDR: i32 = size_of::<Ip6Hdr>() as i32;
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
            + if nxt == IPPROTO_AH {
                (len + 2) << 2
            } else {
                (len + 1) << 3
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
    // its errors, the numbers written from the C's headers.

    use std::vec::Vec;

    use hal::user::UserPtr;
    use sysdefs::netinet::in_::{IPPROTO_DSTOPTS, IPPROTO_ESP, IPPROTO_HOPOPTS, IPPROTO_ROUTING};

    use super::*;
    use crate::net::mbuf::m_pullup;
    use crate::net::mbuf::{MbufBox, m_devget};
    use crate::netinet::ipsec_output::testout::setup;
    use crate::testutil::{USER_BASE, user_bytes};

    const V6: i32 = AF_INET6 as i32;

    /// An IPv6 header whose next header is `nxt`, then `rest`.
    fn bytes(nxt: i32, rest: &[u8]) -> Vec<u8> {
        let mut b = std::vec![0u8; 40];
        b[0] = 0x60;
        b[4..6].copy_from_slice(&(rest.len() as u16).to_be_bytes());
        b[6] = nxt as u8;
        b.extend_from_slice(rest);
        b
    }

    fn packet(b: &[u8]) -> MbufBox {
        m_pullup(m_devget(b, 0).expect("a packet"), 40).expect("a header")
    }

    /// An extension header of `len` bytes (a multiple of 8, or of 4 for AH) before `nxt`.
    fn ext(nxt: i32, len: usize, ah: bool) -> Vec<u8> {
        let mut e = std::vec![0xaa; len];
        e[0] = nxt as u8;
        e[1] = if ah { len / 4 - 2 } else { len / 8 - 1 } as u8;
        e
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
    fn an_algorithm_is_named_by_the_beginning_of_its_name() {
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
                    // The first that begins so, whatever the case.
                    (b"AESC", 1),
                    (b"a", 0),
                    (b"C", 4),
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
                    (b"hmac-sha2", 3),
                    (b"HMAC-", 0),
                ],
            ),
            (
                29,
                &IPSEC_DEF_COMP,
                b"deflate\0",
                &[(b"deflate", 0), (b"d", 0)],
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
            // None, one longer than any, one of another list, one with no room for its NUL.
            let was = var.load(Ordering::Relaxed);
            for name in [
                &b""[..],
                b"\0aes",
                b"aesctrl",
                b"deflate-9",
                b"lzs",
                &[b'a'; 20],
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
            ];
            let n = 1 + rnd(6);
            let mut types: Vec<i32> = (0..n).map(|_| kinds[rnd(4)]).collect();
            types.push(IPPROTO_ESP);
            // Where each header starts, and the field that names it.
            let mut rest = Vec::new();
            let mut at = std::vec![(40usize, 6i32)];
            for w in types.windows(2) {
                let ah = w[0] == IPPROTO_AH;
                let len = if ah { 8 + 4 * rnd(9) } else { 8 + 8 * rnd(5) };
                let field = (40 + rest.len()) as i32;
                rest.extend(ext(w[1], len, ah));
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
}
/* </TESTS> */
