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
 *	@(#)COPYRIGHT	1.1 (NRL) January 1998
 *
 * NRL grants permission for redistribution and use in source and binary
 * forms, with or without modification, of the software and documentation
 * created at NRL provided that the following conditions are met:
 *
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 * 3. All advertising materials mentioning features or use of this software
 *    must display the following acknowledgements:
 *	This product includes software developed by the University of
 *	California, Berkeley and its contributors.
 *	This product includes software developed at the Information
 *	Technology Division, US Naval Research Laboratory.
 * 4. Neither the name of the NRL nor the names of its contributors
 *    may be used to endorse or promote products derived from this software
 *    without specific prior written permission.
 *
 * THE SOFTWARE PROVIDED BY NRL IS PROVIDED BY NRL AND CONTRIBUTORS ``AS
 * IS'' AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED
 * TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A
 * PARTICULAR PURPOSE ARE DISCLAIMED.  IN NO EVENT SHALL NRL OR
 * CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL,
 * EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO,
 * PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR
 * PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF
 * LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING
 * NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
 * SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 *
 * The views and conclusions contained in the software and documentation
 * are those of the authors and should not be interpreted as representing
 * official policies, either expressed or implied, of the US Naval
 * Research Laboratory (NRL).
 */

/*
 *	@(#)COPYRIGHT	1.1 (NRL) 17 January 1995
 *
 * NRL grants permission for redistribution and use in source and binary
 * forms, with or without modification, of the software and documentation
 * created at NRL provided that the following conditions are met:
 *
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 * 3. All advertising materials mentioning features or use of this software
 *    must display the following acknowledgements:
 *	This product includes software developed by the University of
 *	California, Berkeley and its contributors.
 *	This product includes software developed at the Information
 *	Technology Division, US Naval Research Laboratory.
 * 4. Neither the name of the NRL nor the names of its contributors
 *    may be used to endorse or promote products derived from this software
 *    without specific prior written permission.
 *
 * THE SOFTWARE PROVIDED BY NRL IS PROVIDED BY NRL AND CONTRIBUTORS ``AS
 * IS'' AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED
 * TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A
 * PARTICULAR PURPOSE ARE DISCLAIMED.  IN NO EVENT SHALL NRL OR
 * CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL,
 * EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO,
 * PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR
 * PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF
 * LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING
 * NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
 * SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 *
 * The views and conclusions contained in the software and documentation
 * are those of the authors and should not be interpreted as representing
 * official policies, either expressed or implied, of the US Naval
 * Research Laboratory (NRL).
 */

/*
 * Copyright (c) 1995, 1996, 1997, 1998, 1999 Craig Metz. All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 * 3. Neither the name of the author nor the names of any contributors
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
 */
/* </LICENSES> */

/* <CODE> */
//! `PF_KEY`'s messages about security associations (the SA half of `net/pfkeyv2.c`): the
//! requests that reserve, delete, flush and bundle them, over the SA database
//! (`ip_ipsp.rs`). [`pfkeyv2_dosend`](super::pfkeyv2) hands each its parsed message and sends
//! what it leaves in the [`Reply`].
//!
//! Upstream: sys/net/pfkeyv2.h @ 3ce1f3f79392
//! Upstream: sys/net/pfkeyv2.c @ 3ce1f3f79392
//! LZ: sys/net/pfkeyv2.rs@e8249449d905
//!
//! Every function here that reads or changes an SA has the exclusive net lock, as the C's
//! `NET_LOCK()` around each: the SA database stays still from the lookup to the answer.
//!
//! What a handler takes for granted is what the parser checked: the extensions its message
//! type must have (`SADB_EXTS_REQUIRED_IN`), whole and of their length. One that is missing
//! all the same is `EINVAL`, where the C would read through `NULL`.
//!
//! Status: unwired until N8.7 (decision 59): `bsd`'s copy runs the image.
//!
//! ## Deviations
//! - Not here yet, each a visible `unported!`: a `SADB_FLUSH` of every type
//!   (`SADB_SATYPE_UNSPEC`), which flushes the policies first (N8.6d's run C), and the SA types
//!   AH and IPComp of a `SADB_GETSPI` or a new SA, whose switches `ah_enable` and
//!   `ipcomp_enable` are still `bsd`'s (N8.6c2c moves them). Such a message is answered with
//!   `ENOSYS` in `sadb_msg_errno`, and nothing was changed.
//! - The answer to a `SADB_GETSPI` says the SA is mature, though it is larval until its
//!   `SADB_UPDATE`: the C exports an SA of its own making, all zero but the SPI
//!   (`pfkeyv2.c:1233-1240`; docs/OPENBSD_BUGS.md row 782).
//!
//! ## Redesign
//! - The arms of `pfkeyv2_dosend`'s `switch` are functions of the request, the routing domain
//!   it is about and the [`Reply`]; the net lock is a closure's ([`net_locked`]), so no path
//!   leaves with it held, and the references to the SAs found are given back inside it. The
//!   C takes the net lock once more at the end of every message for that (`:2106-2108`).
//! - `struct tdb *sa1`, an SA allocated to carry a `SADB_GETSPI`'s SPI into its answer, is the
//!   extension itself, written by hand.
//! - The bundle of `SADB_X_GRPSPIS` is `tdb_bundle` (`ip_ipsp.rs`), which gives back the
//!   references that the C leaks (docs/OPENBSD_BUGS.md row 585).

use core::sync::atomic::Ordering;

use hal::mem::malloc::M_NOWAIT;
use hal::mem::pool::PoolArc;
use hal::sync::netlock::{NETLOCK, NetHeld, NetWriter};
use sysdefs::base::errno::Errno;
use sysdefs::net::pfkeyv2::{
    SADB_EXT_SA, SADB_EXT_SPIRANGE, SADB_SASTATE_MATURE, SADB_SATYPE_AH, SADB_SATYPE_ESP,
    SADB_SATYPE_UNSPEC, SADB_X_SATYPE_IPCOMP, SADB_X_SATYPE_IPIP, SADB_X_SATYPE_TCPSIGNATURE,
    SadbMsg, SadbSa,
};
use sysdefs::netinet::in_::{IPPROTO_AH, IPPROTO_ESP, IPPROTO_IPCOMP, IPPROTO_IPIP, IPPROTO_TCP};
use sysdefs::netinet::ip_ipsp::{SockaddrUnion, XF_ESP, XF_IP4, XF_TCPSIGNATURE};

use super::ipsec_hooks::ESP_ENABLE;
use super::pfkeyv2::Reply;
use super::pfkeyv2_convert::{ExtSizer, ExtWriter, PfkeyBuf, import_address, put, sunion_of};
use super::pfkeyv2_parsemessage::{AddrSlot, AddressExt, Headers, ProtocolSlot, SaSlot};
use crate::assert::kpanic;
use crate::base::prf::unported;
use crate::netinet::ip_ipsp::{Tdb, gettdb, reserve_spi, tdb_bundle, tdb_delete, tdb_walk};

/// `f` with the net lock written (`NET_LOCK()` .. `NET_UNLOCK()`).
fn net_locked<R>(f: impl FnOnce(&mut NetWriter<'_>) -> R) -> R {
    let w = NETLOCK.write();
    let Some(net) = NetHeld::of(&w) else {
        kpanic(format_args!("pfkeyv2: no net lock"));
    };
    f(&mut net.writer())
}

/// `SADB_X_GETSPROTO(satype)`: the IPsec protocol of the SAs of an SA type, `IPPROTO_IPIP` for
/// any that is not one of the other four.
pub const fn sadb_x_getsproto(satype: u8) -> u8 {
    let proto = match satype {
        SADB_SATYPE_AH => IPPROTO_AH,
        SADB_SATYPE_ESP => IPPROTO_ESP,
        SADB_X_SATYPE_TCPSIGNATURE => IPPROTO_TCP,
        SADB_X_SATYPE_IPCOMP => IPPROTO_IPCOMP,
        _ => IPPROTO_IPIP,
    };
    proto as u8
}

/// `pfkeyv2_get_proto_alg(satype, sproto, alg)`: the IPsec protocol and the transform (`XF_*`)
/// of a new SA of type `satype`; `EOPNOTSUPP` for a type there is none of, or that a sysctl
/// switches off.
fn pfkeyv2_get_proto_alg(satype: u8) -> Result<(u8, u16), Errno> {
    let alg = match satype {
        SADB_SATYPE_ESP if ESP_ENABLE.load(Ordering::Relaxed) != 0 => XF_ESP,
        SADB_X_SATYPE_IPIP => XF_IP4,
        SADB_X_SATYPE_TCPSIGNATURE => XF_TCPSIGNATURE,
        // N8.6c2c moves their switches here: `ah_enable` and `ipcomp_enable`.
        SADB_SATYPE_AH => return Err(unported!("pfkeyv2: a new SA of type AH")),
        SADB_X_SATYPE_IPCOMP => return Err(unported!("pfkeyv2: a new SA of type IPComp")),
        _ => return Err(Errno::EOPNOTSUPP),
    };
    Ok((sadb_x_getsproto(satype), alg))
}

/// The address extension `a` as a new SA's address (`import_address` over zeros).
fn imported(a: &AddressExt<'_>) -> SockaddrUnion {
    let mut sa = SockaddrUnion::new();
    import_address(&mut sa, a);
    sa
}

/// The SA that `request` names: the SPI of its extension `sa` with the destination `dst` and
/// the protocol of `satype`, in `rdomain`; with a reference, and `None` when there is none.
fn find_sa(
    net: &NetWriter<'_>,
    request: &Headers<'_>,
    rdomain: u32,
    (sa, dst, satype): (SaSlot, AddrSlot, u8),
) -> Result<Option<PoolArc<Tdb>>, Errno> {
    let (Some(ssa), Some(dst)) = (request.sa(sa), request.address(dst)) else {
        return Err(Errno::EINVAL);
    };
    let sproto = sadb_x_getsproto(satype);
    Ok(gettdb(
        net,
        rdomain,
        ssa.sadb_sa_spi,
        &sunion_of(&dst),
        sproto,
    ))
}

/// The SA a request is about, by its `SADB_EXT_SA` and `SADB_EXT_ADDRESS_DST`; as [`find_sa`].
fn find_requested(
    net: &NetWriter<'_>,
    request: &Headers<'_>,
    rdomain: u32,
) -> Result<Option<PoolArc<Tdb>>, Errno> {
    let satype = request.msg().sadb_msg_satype;
    find_sa(net, request, rdomain, (SaSlot::Sa, AddrSlot::Dst, satype))
}

/// `SADB_GETSPI`: reserves an SPI of the range asked for, a larval SA that waits for its
/// `SADB_UPDATE`; answered with it. `EEXIST` when the range has none free, `EINVAL` when it has
/// only reserved ones. Without the memory for the answer the SPI stays reserved, as in the C.
pub(super) fn pfkeyv2_getspi<'a>(
    request: &Headers<'a>,
    rdomain: u32,
    reply: &mut Reply<'a>,
    freeme: &'a mut Option<PfkeyBuf>,
) -> Result<(), Errno> {
    let (sproto, _) = pfkeyv2_get_proto_alg(request.msg().sadb_msg_satype)?;
    let (Some(src), Some(dst), Some(range)) = (
        request.address(AddrSlot::Src),
        request.address(AddrSlot::Dst),
        request.spirange(),
    ) else {
        return Err(Errno::EINVAL);
    };
    let (min, max) = (range.sadb_spirange_min, range.sadb_spirange_max);
    let (src, dst) = (imported(&src), imported(&dst));

    // Find an unused SA identifier.
    let spi = net_locked(|net| reserve_spi(net, rdomain, min, max, &src, &dst, sproto))?;

    // Send a message back telling what the SA (the SPI really) is.
    let sa = SadbSa {
        sadb_sa_spi: spi,
        sadb_sa_state: SADB_SASTATE_MATURE,
        ..SadbSa::default()
    };
    let mut size = ExtSizer::new();
    put(&mut size, SADB_EXT_SA, &sa, &[])?;
    let buffer = freeme.insert(PfkeyBuf::new(size.total(), M_NOWAIT)?);
    let mut out = ExtWriter::new(buffer)?;
    put(&mut out, SADB_EXT_SA, &sa, &[])?;
    reply.clear(SADB_EXT_SPIRANGE);
    reply.take(&out.finish(&SadbMsg::default()));
    Ok(())
}

/// `SADB_DELETE`: takes the SA out of the database; `ESRCH` when there is none.
pub(super) fn pfkeyv2_delete(request: &Headers<'_>, rdomain: u32) -> Result<(), Errno> {
    net_locked(|net| {
        let tdb = find_requested(net, request, rdomain)?.ok_or(Errno::ESRCH)?;
        tdb_delete(net, &tdb);
        Ok(())
    })
}

/// `SADB_FLUSH`: deletes the SAs of type `satype` of `rdomain`, and for `SADB_SATYPE_UNSPEC`
/// its policies and then every SA; `EINVAL` for a type that has none.
pub(super) fn pfkeyv2_flush(satype: u8, rdomain: u32) -> Result<(), Errno> {
    match satype {
        // The policies go first (`spd_table_walk(rdomain, pfkeyv2_policy_flush, NULL)`): N8.6d's
        // run C.
        SADB_SATYPE_UNSPEC => return Err(unported!("pfkeyv2: SADB_FLUSH of the policies")),
        SADB_SATYPE_AH
        | SADB_SATYPE_ESP
        | SADB_X_SATYPE_IPIP
        | SADB_X_SATYPE_IPCOMP
        | SADB_X_SATYPE_TCPSIGNATURE => {}
        _ => return Err(Errno::EINVAL),
    }
    net_locked(|net| {
        // As the C, no answer of the walk is looked at: `pfkeyv2_sa_flush` never refuses.
        let _ = tdb_walk(net, rdomain, |net, tdb, _last| {
            pfkeyv2_sa_flush(net, tdb, satype);
            Ok(())
        });
    });
    Ok(())
}

/// `pfkeyv2_sa_flush(tdb, satype_vp, last)`: deletes `tdb` when it is of type `satype`, or
/// whatever its type for `SADB_SATYPE_UNSPEC`.
fn pfkeyv2_sa_flush(net: &NetWriter<'_>, tdb: &Tdb, satype: u8) {
    if satype == SADB_SATYPE_UNSPEC || tdb.n.get(net).tdb_satype == satype {
        tdb_delete(net, tdb);
    }
}

/// `SADB_X_GRPSPIS`: bundles two SAs, the second to be applied after the first on output. The
/// second is looked up in the message's second routing domain, when it names them. `ESRCH`
/// without either, or when the first comes after the second already.
pub(super) fn pfkeyv2_grpspis(request: &Headers<'_>, rdomain: u32) -> Result<(), Errno> {
    let Some(satype2) = request.protocol(ProtocolSlot::Satype2) else {
        return Err(Errno::EINVAL);
    };
    let rdomain2 = request
        .rdomain()
        .map_or(rdomain, |r| r.sadb_x_rdomain_dom2.into());
    let second = (SaSlot::Sa2, AddrSlot::Dst2, satype2.sadb_protocol_proto);
    net_locked(|net| {
        // Both are on the tables until this hold of the net lock ends, as `tdb_bundle` asks.
        let tdb1 = find_requested(net, request, rdomain)?.ok_or(Errno::ESRCH)?;
        let tdb2 = find_sa(net, request, rdomain2, second)?.ok_or(Errno::ESRCH)?;
        tdb_bundle(net, &tdb1, &tdb2)
    })
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    //! The messages as a process writes them to a `PF_KEY` socket, over the socket's fixture
    //! ([`Fix`]) and an empty SA database: what each answers, byte by byte from the C's
    //! structures, and what it leaves on the tables. Every test gives back the SAs, the mbufs
    //! and the message buffers it took ([`Fix::done`]).

    use std::vec::Vec;
    use std::{assert, assert_eq, vec};

    use sysdefs::base::endian::htonl;
    use sysdefs::net::pfkeyv2::{
        SADB_DELETE, SADB_EXT_ADDRESS_DST, SADB_EXT_ADDRESS_SRC, SADB_FLUSH, SADB_GETSPI,
        SADB_X_EXT_DST2, SADB_X_EXT_RDOMAIN, SADB_X_EXT_SA2, SADB_X_EXT_SATYPE2, SADB_X_GRPSPIS,
        SadbAddress, SadbProtocol, SadbSpirange, SadbXRdomain,
    };
    use sysdefs::netinet::ip_ipsp::TDBF_INVALID;

    use super::super::pfkeyv2::tests::{Fix, drain, header};
    use super::super::pfkeyv2_parsemessage::testmsg::Builder;
    use super::*;
    use crate::net::unix::tests::{So, send};
    use crate::netinet::ip_ipsp::testipsec::su;
    use crate::netinet::ip_ipsp::{TDB_POOL, puttdb, tdb_alloc, tdb_onext};
    use crate::testutil::fail_pages;

    const A: u32 = 0x0a00_0001;
    const B: u32 = 0x0a00_0002;
    const C: u32 = 0x0a00_0003;
    /// The SA type whose transform the kernel has whatever slice is merged.
    const TCP: u8 = SADB_X_SATYPE_TCPSIGNATURE;
    const ESP: u8 = SADB_SATYPE_ESP;

    /// `EEXIST`, `ESRCH`, `EOPNOTSUPP` and `ENOSYS` in `sadb_msg_errno`.
    const E_EXIST: u8 = 17;
    const E_SRCH: u8 = 3;
    const E_OPNOTSUPP: u8 = 45;
    const E_NOSYS: u8 = 78;

    /// A process of routing table 0 with one socket.
    struct Proc {
        f: Fix,
        so: So,
    }

    impl Proc {
        fn new() -> Proc {
            let f = Fix::new();
            let so = f.open(0);
            Proc { f, so }
        }

        /// A message of this process's, numbered 7.
        fn msg(&self, ty: u8, satype: u8) -> Builder {
            Builder::new(ty, satype, self.f.p.process().ps_pid)
        }

        /// The answer to a message of type `ty`: its header with `errno`, then `exts`.
        fn answer(&self, ty: u8, errno: u8, satype: u8, exts: &[Vec<u8>]) -> Vec<u8> {
            let len = 16 + exts.iter().map(Vec::len).sum::<usize>();
            let pid = self.f.p.process().ps_pid.cast_unsigned();
            let mut v = header(ty, errno, satype, len, 7, pid);
            v.extend(exts.concat());
            v
        }

        /// `m` written, whose answer is `want`.
        #[track_caller]
        fn answered(&self, m: Builder, want: Vec<u8>) {
            let m = m.build();
            assert_eq!(send(self.f.p, &self.so, &m, 0), Ok(m.len()));
            assert_eq!(drain(&self.f, &self.so), vec![want]);
            self.f.no_buffers();
        }

        /// `m` written, answered with itself.
        #[track_caller]
        fn echoed(&self, m: Builder) {
            let m = m.build();
            assert_eq!(send(self.f.p, &self.so, &m, 0), Ok(m.len()));
            assert_eq!(drain(&self.f, &self.so), vec![m]);
            self.f.no_buffers();
        }

        /// `m` written, refused with `e` and not answered.
        #[track_caller]
        fn refused(&self, m: Builder, e: Errno) {
            assert_eq!(send(self.f.p, &self.so, &m.build(), 0), Err(e));
            assert!(drain(&self.f, &self.so).is_empty());
            self.f.no_buffers();
        }

        fn done(self) {
            self.f.done(vec![self.so]);
        }
    }

    /// The `sockaddr_in` of the address `a`.
    fn sin(a: u32) -> Vec<u8> {
        su(a).sa_bytes().to_vec()
    }

    /// An extension by its bytes after `sadb_ext_len` and `sadb_ext_type`.
    fn ext(t: u16, parts: &[&[u8]]) -> Vec<u8> {
        let body = parts.concat();
        assert_eq!((4 + body.len()) % 8, 0);
        let units = u16::try_from((4 + body.len()) / 8).expect("a short extension");
        [&units.to_ne_bytes()[..], &t.to_ne_bytes(), &body].concat()
    }

    /// A `sadb_sa` extension: SPI (host order), replay window, state, algorithms, flags.
    fn sa_ext(t: u16, spi: u32, [wnd, state, auth, encrypt]: [u8; 4], flags: u32) -> Vec<u8> {
        let algs = [wnd, state, auth, encrypt];
        ext(t, &[&spi.to_be_bytes(), &algs, &flags.to_ne_bytes()])
    }

    /// An address extension of the address `a`.
    fn addr_ext(t: u16, a: u32) -> Vec<u8> {
        ext(t, &[&[0; 4], &sin(a)])
    }

    fn addr(b: Builder, t: u16, a: u32) -> Builder {
        b.ext(t, &SadbAddress::default(), &sin(a))
    }

    /// The SA extension of a request about the SA `spi`.
    fn sa(b: Builder, t: u16, spi: u32) -> Builder {
        let sa = SadbSa {
            sadb_sa_spi: htonl(spi),
            sadb_sa_state: SADB_SASTATE_MATURE,
            ..SadbSa::default()
        };
        b.ext(t, &sa, &[])
    }

    fn rdomain(b: Builder, dom1: u16, dom2: u16) -> Builder {
        let r = SadbXRdomain {
            sadb_x_rdomain_dom1: dom1,
            sadb_x_rdomain_dom2: dom2,
            ..SadbXRdomain::default()
        };
        b.ext(SADB_X_EXT_RDOMAIN, &r, &[])
    }

    /// An SA `spi` to `dst` put on the tables of `domain` without a message.
    fn put_sa(domain: u32, satype: u8, spi: u32, dst: u32) -> PoolArc<Tdb> {
        net_locked(|net| {
            let tdb = tdb_alloc(domain);
            let n = tdb.n.get_mut(net);
            n.tdb_satype = satype;
            n.tdb_sproto = sadb_x_getsproto(satype);
            n.tdb_spi = htonl(spi);
            n.tdb_src = su(A);
            n.tdb_dst = su(dst);
            puttdb(net, &tdb);
            tdb
        })
    }

    /// The SPIs on the tables of `domain`, in order.
    fn spis(domain: u32) -> Vec<u32> {
        let mut v = Vec::new();
        net_locked(|net| {
            tdb_walk(net, domain, |net, tdb, _| {
                v.push(u32::from_be(tdb.n.get(net).tdb_spi));
                Ok(())
            })
        })
        .expect("a walk that refuses nothing");
        v.sort_unstable();
        v
    }

    /// Every SA of `domain` deleted.
    fn empty(domain: u32) {
        net_locked(|net| {
            let _ = tdb_walk(net, domain, |net, tdb, _| {
                tdb_delete(net, tdb);
                Ok(())
            });
        });
    }

    #[test]
    fn an_sa_type_has_its_protocol_and_transform() {
        let _f = Fix::new();
        // (SA type, IPPROTO_*, the transform or the answer): netinet/in.h and ip_ipsp.h.
        for (satype, proto, alg) in [
            (0u8, 4u8, Err(Errno::EOPNOTSUPP)),
            (1, 51, Err(Errno::ENOSYS)),
            (2, 50, Ok(3)),
            (3, 4, Err(Errno::EOPNOTSUPP)),
            (7, 4, Ok(1)),
            (8, 6, Ok(5)),
            (9, 108, Err(Errno::ENOSYS)),
            (10, 4, Err(Errno::EOPNOTSUPP)),
            (255, 4, Err(Errno::EOPNOTSUPP)),
        ] {
            assert_eq!(sadb_x_getsproto(satype), proto, "{satype}");
            let want = alg.map(|a: u16| (proto, a));
            assert_eq!(pfkeyv2_get_proto_alg(satype), want, "{satype}");
        }
        let on = ESP_ENABLE.swap(0, Ordering::Relaxed);
        assert_eq!(pfkeyv2_get_proto_alg(2), Err(Errno::EOPNOTSUPP));
        ESP_ENABLE.store(on, Ordering::Relaxed);
    }

    #[test]
    fn an_spi_is_reserved_and_told() {
        let p = Proc::new();
        let ask = |satype: u8, min: u32, max: u32| {
            let r = SadbSpirange {
                sadb_spirange_min: min,
                sadb_spirange_max: max,
                ..SadbSpirange::default()
            };
            let b = addr(p.msg(SADB_GETSPI, satype), SADB_EXT_ADDRESS_SRC, A);
            addr(b, SADB_EXT_ADDRESS_DST, B).ext(SADB_EXT_SPIRANGE, &r, &[])
        };
        let told = |spi: u32| {
            [
                sa_ext(1, spi, [0, 1, 0, 0], 0),
                addr_ext(5, A),
                addr_ext(6, B),
            ]
        };
        let error = |satype: u8, errno: u8| p.answer(SADB_GETSPI, errno, satype, &[]);

        // A range of one: that SPI, without the range, then no more of them.
        p.answered(
            ask(TCP, 0x1000, 0x1000),
            p.answer(SADB_GETSPI, 0, TCP, &told(0x1000)),
        );
        p.answered(ask(TCP, 0x1000, 0x1000), error(TCP, E_EXIST));
        // Another protocol's SPIs are its own.
        p.answered(
            ask(ESP, 0x1000, 0x1000),
            p.answer(SADB_GETSPI, 0, ESP, &told(0x1000)),
        );
        // The SA waits for its update: larval, of no type yet, between the two addresses.
        let tdb = net_locked(|net| gettdb(net, 0, htonl(0x1000), &su(B), 6)).expect("the SA");
        assert!(tdb.has_flags(TDBF_INVALID));
        net_locked(|net| {
            let n = tdb.n.get(net);
            assert_eq!((n.tdb_satype, n.tdb_src, n.tdb_dst), (0, su(A), su(B)));
            tdb_delete(net, &tdb);
        });
        drop(tdb);

        // Reserved numbers alone, and a range backwards: the write's own error.
        for (min, max) in [(0, 255), (1, 1), (0x2000, 0x1000)] {
            p.refused(ask(TCP, min, max), Errno::EINVAL);
        }
        // A type without SAs, or switched off.
        p.answered(ask(0, 0x1000, 0x1000), error(0, E_OPNOTSUPP));
        let on = ESP_ENABLE.swap(0, Ordering::Relaxed);
        p.answered(ask(ESP, 0x1001, 0x1001), error(ESP, E_OPNOTSUPP));
        ESP_ENABLE.store(on, Ordering::Relaxed);
        for satype in [SADB_SATYPE_AH, SADB_X_SATYPE_IPCOMP] {
            p.answered(ask(satype, 0x1000, 0x1000), error(satype, E_NOSYS));
        }

        // Without memory for the answer the SPI stays reserved, as in the C: the message's
        // buffer is the first allocation, the answer's the second.
        assert_eq!(spis(0), [0x1000]);
        fail_pages(1, 1);
        p.refused(ask(TCP, 0x2000, 0x2000), Errno::ENOMEM);
        fail_pages(0, 0);
        assert_eq!(spis(0), [0x1000, 0x2000]);
        empty(0);
        p.done();
    }

    #[test]
    fn a_deleted_sa_is_gone() {
        let p = Proc::new();
        let ask = |satype: u8, spi: u32, dst: u32| {
            let b = sa(p.msg(SADB_DELETE, satype), SADB_EXT_SA, spi);
            addr(b, SADB_EXT_ADDRESS_DST, dst)
        };
        let gone = |satype: u8| p.answer(SADB_DELETE, E_SRCH, satype, &[]);
        let out = TDB_POOL.nout();
        for (domain, satype, spi, dst) in [
            (0, ESP, 0x1000, B),
            (0, TCP, 0x1000, B),
            (0, ESP, 0x1000, C),
            (1, ESP, 0x1000, B),
        ] {
            drop(put_sa(domain, satype, spi, dst));
        }
        assert_eq!(TDB_POOL.nout(), out + 4);

        // The protocol, the SPI and the destination name it.
        p.answered(ask(ESP, 0x1001, B), gone(ESP));
        p.answered(ask(SADB_X_SATYPE_IPIP, 0x1000, B), gone(SADB_X_SATYPE_IPIP));
        p.echoed(ask(ESP, 0x1000, B));
        assert_eq!(TDB_POOL.nout(), out + 3);
        p.answered(ask(ESP, 0x1000, B), gone(ESP));
        // The message's own domain, not the sender's.
        p.echoed(rdomain(ask(ESP, 0x1000, B), 1, 0));
        p.answered(rdomain(ask(ESP, 0x1000, B), 1, 0), gone(ESP));
        assert_eq!((spis(0), spis(1)), (vec![0x1000; 2], vec![]));
        // A type with no protocol of its own is looked up as IPIP.
        drop(put_sa(0, SADB_X_SATYPE_IPIP, 0x1000, B));
        p.echoed(ask(3, 0x1000, B));
        empty(0);
        p.done();
    }

    #[test]
    fn a_flush_deletes_the_sas_of_its_type() {
        let p = Proc::new();
        let types = [SADB_SATYPE_AH, ESP, SADB_X_SATYPE_IPIP, TCP, 9];
        let fill = || {
            for (i, satype) in (0x1000..).zip(types) {
                drop(put_sa(0, satype, i, B));
                drop(put_sa(0, satype, i + 0x100, B));
                drop(put_sa(1, satype, i, B));
            }
        };
        fill();
        let other = spis(1);
        for (n, satype) in types.into_iter().enumerate() {
            p.echoed(p.msg(SADB_FLUSH, satype));
            assert_eq!(spis(0).len(), 2 * (types.len() - n - 1), "{satype}");
            assert!(!spis(0).contains(&(0x1000 + n as u32)));
        }
        assert_eq!(spis(1), other, "the other domain's stay");
        // Nothing to flush is no error; a type without SAs is.
        p.echoed(p.msg(SADB_FLUSH, ESP));
        p.refused(p.msg(SADB_FLUSH, 3), Errno::EINVAL);
        p.refused(p.msg(SADB_FLUSH, 10), Errno::EINVAL);
        // The flush of everything waits for the policies': nothing is touched.
        let one = put_sa(0, ESP, 0x1000, B);
        p.answered(p.msg(SADB_FLUSH, 0), p.answer(SADB_FLUSH, E_NOSYS, 0, &[]));
        assert_eq!(spis(0), [0x1000]);
        net_locked(|net| pfkeyv2_sa_flush(net, &one, 0));
        assert!(spis(0).is_empty());
        drop(one);
        empty(1);
        p.done();
    }

    #[test]
    fn two_sas_are_bundled_once_and_never_in_a_circle() {
        let p = Proc::new();
        let group = |(satype, spi): (u8, u32), (satype2, spi2): (u8, u32)| {
            let b = sa(p.msg(SADB_X_GRPSPIS, satype), SADB_EXT_SA, spi);
            let b = addr(b, SADB_EXT_ADDRESS_DST, B);
            let b = sa(b, SADB_X_EXT_SA2, spi2);
            let proto = SadbProtocol {
                sadb_protocol_proto: satype2,
                ..SadbProtocol::default()
            };
            let b = addr(b, SADB_X_EXT_DST2, B);
            b.ext(SADB_X_EXT_SATYPE2, &proto, &[])
        };
        let out = TDB_POOL.nout();
        let (esp, ah) = (put_sa(0, ESP, 0x1000, B), put_sa(0, 1, 0x1001, B));
        let far = put_sa(1, 1, 0x1002, B);
        let next = |tdb: &Tdb| tdb_onext(tdb).map(|t| core::ptr::from_ref(&*t));
        let gone = || p.answer(SADB_X_GRPSPIS, E_SRCH, ESP, &[]);

        for (one, two) in [
            ((ESP, 0x1001), (1, 0x1001)),
            ((ESP, 0x1000), (1, 0x1000)),
            ((ESP, 0x1000), (1, 0x1002)),
            // An SA after itself.
            ((ESP, 0x1000), (ESP, 0x1000)),
        ] {
            p.answered(group(one, two), gone());
            assert_eq!(next(&esp), None);
        }
        // Answered with the message as sent, its extensions being in the order of their types.
        p.echoed(group((ESP, 0x1000), (1, 0x1001)));
        assert_eq!(next(&esp), Some(core::ptr::from_ref(&*ah)));
        // The circle: ESRCH, and the bundle stays.
        p.answered(
            group((1, 0x1001), (ESP, 0x1000)),
            p.answer(SADB_X_GRPSPIS, E_SRCH, 1, &[]),
        );
        assert_eq!(next(&esp), Some(core::ptr::from_ref(&*ah)));
        assert_eq!(next(&ah), None);
        // The same bundle again leaks no reference (OPENBSD_BUGS row 585).
        p.echoed(group((ESP, 0x1000), (1, 0x1001)));
        // The second SA in the message's second domain.
        p.echoed(rdomain(group((ESP, 0x1000), (1, 0x1002)), 0, 1));
        assert_eq!(next(&esp), Some(core::ptr::from_ref(&*far)));

        drop((esp, ah, far));
        empty(0);
        empty(1);
        assert_eq!(TDB_POOL.nout(), out);
        p.done();
    }
}
/* </TESTS> */
